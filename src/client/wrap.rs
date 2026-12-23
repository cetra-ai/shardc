use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::fs;
use std::io::{IsTerminal, Write};
#[cfg(unix)]
use std::path::Component;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::Context;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};

use crate::action_key::{validate_clippy_args, validate_clippy_disable_docs_links};
use crate::client::cache::{BinaryBaseLogicalKey, BinaryBaseStatEntry, BinaryFileIdentity};
use crate::client::cargo_cmd::{
    SPLIT_DEBUGINFO_MARKER_FILE, THINLTO_SCOPE_MARKER_FILE,
    check_or_write_default_thinlto_scope_marker, check_or_write_split_debuginfo_marker,
    check_or_write_thinlto_scope_marker,
};
use crate::client::classify::{
    Classification, ClassifiedLocalLink, ClassifiedRemote, CrateTimeKind, DagLocalContext,
    RemoteLinkKind, args_contain_link_arg_b, args_contain_target_cpu_native,
    classify_driver_args_for_host, classify_driver_args_for_host_with_sysroot, crate_time_key,
    derive_target_root_from_out_dir, expand_response_files, lexical_normalize,
    rewrite_target_cpu_native_args, strip_incremental_codegen_args,
};
use crate::client::collect::{
    ClippyConfigSource, CollectOptions, WorkspaceExtraFile, WorkspaceRootManifest,
    append_in_target_native_so_stubs_daemon, attach_ws_extra_entries, attach_ws_manifest_entry,
    detect_is_workspace_crate, discover_clippy_config, discover_workspace_extra_files,
    discover_workspace_root_manifest, remove_ws_extra_entries,
    try_collect_cargo_inputs_with_daemon_options, try_collect_cargo_inputs_with_options,
};
#[cfg(unix)]
use crate::client::daemon::{ClientShardsEvent, LocalPermitHandle, WireRemapOverride};
use crate::client::daemon::{
    BinaryDeltaCandidate, ClusterCapabilities, DaemonClient, ExecuteRemoteStreamEvent,
};
use crate::client::dag::{
    ArtifactKind, BUILD_RECIPE_VERSION, BuildRecipe, DagStore, DepEntry, NativeLibSpec,
    RecipeExtern, SHADOW_TAINT_RECORD_VERSION, ShadowTaintRecord,
    filter_native_libs_for_dag_record,
};
use crate::client::shadow::{
    ShadowResolveContext, apply_shadow_substitutions_to_resolved_deps, resolve_shadow_proc_macros,
};
use crate::client::env::{
    ClippyEnvOptions, EnvDiscoveryOptions, can_use_real_manifest_dir_mount,
    can_use_real_manifest_dir_mount_any_crate, can_use_real_out_dir_mount,
    collect_normalized_env_with_clippy_options, collect_normalized_env_with_options,
    detect_direct_manifest_env_macro_key, is_auto_forward_allowed_env, is_hard_denied_env,
    is_secret_env, real_manifest_and_out_dir_mounts_overlap,
};
use crate::client::hydrate::{
    HYDRATION_RUN_ID_ENV, HydrationEventRecord, LocalInvocationHydration, LocalInvocationKind,
    LocalInvocationOverlay, append_hydration_event, current_unix_ms, format_hydration_reason,
    hydrate_for_local_invocation_isolated, parse_local_invocation_inputs,
    resolve_hydration_log_target_root,
};
#[cfg(unix)]
use crate::client::rewrite::{
    extract_missing_compile_env_keys, find_manifest_path_env_dep_in_lines, rewrite_stderr,
    should_fallback_on_compile_error, verify_env_dep_lines,
};
use crate::client::rewrite::{
    PathMapping, build_extra_filename_emit_renames, rewrite_dep_info_paths,
    rewrite_stderr_with_rules,
};
#[cfg(target_os = "linux")]
use crate::client::local_dtlto::{
    ActiveLocalDtltoBridge, LocalDtltoSessionConfig, probe_local_dtlto_prereqs,
};
use crate::client::trace::TraceSession;
use crate::config::{ClientConfig, Config, SplitDebuginfoMode, ThinLtoLeaderMode, ThinLtoScope};
use crate::proto::execution_service_client::ExecutionServiceClient;
use crate::proto::identity_service_client::IdentityServiceClient;
#[cfg(unix)]
use crate::proto::{CANONICAL_PREFIX, OutputFile};
use crate::proto::{
    ClusterStatus, DriverKind, ExecuteRequest, GetClusterStatusRequest, GlibcVersion, InputFile,
    InputKind, LinkMode, MAX_GRPC_MESSAGE_BYTES, PROTOCOL_VERSION, WhoAmIRequest,
};
use crate::stub::read_stub_file;
use crate::toolchain::{detect_glibc_version, is_nightly_release};
#[cfg(unix)]
use crate::toolchain::is_safe_filename;
#[cfg(unix)]
use crate::worker::codegen_plugin::{
    AssembleIpcBarrier, BarrierDecision, ENV_CGU_IPC_SOCKET, ENV_CGU_MODE, ENV_CGU_SENTINEL,
    ENV_CGU_SHARD, ENV_CGU_SHARD_DIR, IMPORTED_MANIFEST_FILENAME, ShardManifestModule,
    ensure_plugin_built_async, format_imported_manifest, read_plugin_sentinel,
};
#[cfg(unix)]
use crate::worker::executor::is_plugin_loader_error;

pub use crate::client::wrap_common::WrapOutput;
pub(crate) use crate::client::wrap_common::resolve_local_program;
use crate::client::remote_exec::{
    DirectManifestEnvCtx, EmittedPipelinedMetadata, FinalizeRemoteOutcome, MaterializedOutputInfo,
    PipelinedLearnedHints, RemoteExecuteOutcome, append_emit_dir_remap_arg,
    canonical_manifest_dir_for_ws_rel, connect_coordinator_channel, finalize_remote_normalized_args,
    handle_pipelined_metadata, host_equivalent_remap_args, portable_canonical_remap_args,
    record_emitted_rmeta_pairs, try_finalize_remote, try_remote_execute, workspace_relative_subdir,
};
use crate::client::remote_link::{
    DaemonSysrootRequest, LocalDtltoDecision, SysrootManifestDigests, build_extra_dep_args,
    build_proactive_external_lib_requests, collect_crates_io_hints, collect_mapping_dep_dirs,
    compute_needs_external_sysroot, decide_local_dtlto_leader, forced_remote_split_debuginfo_mode,
    has_non_portable_local_so_dep, is_remote_link_target_eligible,
    is_split_debuginfo_remote_supported, prepare_daemon_remote_link_sysroot,
    resolve_transitive_deps, rewrite_direct_extern_args, should_allow_cgu_sharding,
    should_prefer_remote_queue, should_set_no_cache_for_remote_link,
    try_reactive_daemon_sysroot_upgrade, upsert_sysroot_manifest_entries,
    validated_linux_split_dwarf_emit_remap_target,
};
use crate::client::wrap_common::{
    ProbedToolchain, error_wrap_output, exit_code_from_status, finish_trace_and_upload_span,
    missing_stub_wrap_output, probe_driver_with_daemon_or_local,
    probe_native_target_cpu_with_daemon_or_local, start_trace_session_for_invocation,
};

fn is_known_two_arg_flag(arg: &str) -> bool {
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

/// Returns `true` when `args` (up to `--`) is a fast compiler probe/help/stdin
/// invocation that should bypass the local daemon and jobserver permit.
pub fn is_fast_probe(args: &[String]) -> bool {
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if matches!(
            arg,
            "-vV"
                | "-Vv"
                | "-V"
                | "--version"
                | "--print"
                | "--explain"
                | "-h"
                | "--help"
                | "-Chelp"
                | "--codegen=help"
                | "-Whelp"
                | "-Zhelp"
                | "-"
        ) || arg.starts_with("--print=")
            || arg.starts_with("--explain=")
        {
            return true;
        }
        if matches!(arg, "-C" | "--codegen" | "-W" | "-Z")
            && args.get(i + 1).map(String::as_str) == Some("help")
        {
            return true;
        }
        if is_known_two_arg_flag(arg) {
            i += 2;
            continue;
        }
        i += 1;
    }
    false
}

/// Returns `true` when `args` specifies `--out-dir` equal to or nested under
/// `client_env["OUT_DIR"]` (a `build.rs` compiler capability probe such as
/// `anyhow`/`thiserror`/`proc-macro2` probing `#![feature(...)]` into `$OUT_DIR/probe`,
/// or `autocfg` probing into `$OUT_DIR`). Normal Cargo crate builds pass
/// `--out-dir <target>/<profile>/deps`, which is disjoint from `$OUT_DIR`.
pub fn is_build_script_probe(
    args: &[String],
    cwd: &Path,
    client_env: &HashMap<String, String>,
) -> bool {
    let Some(env_out_dir) = client_env.get("OUT_DIR").filter(|s| !s.is_empty()) else {
        return false;
    };
    let env_out_norm = lexical_normalize(&cwd.join(env_out_dir));

    let mut last_out_dir: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if arg == "--out-dir" {
            if let Some(val) = args.get(i + 1) {
                last_out_dir = Some(val.as_str());
            }
            i += 2;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--out-dir=") {
            last_out_dir = Some(val);
            i += 1;
            continue;
        }
        if is_known_two_arg_flag(arg) {
            i += 2;
            continue;
        }
        i += 1;
    }

    let Some(arg_out_dir) = last_out_dir.filter(|s| !s.is_empty()) else {
        return false;
    };
    let arg_out_norm = lexical_normalize(&cwd.join(arg_out_dir));
    arg_out_norm.starts_with(&env_out_norm)
}

/// Returns `true` when `args` + `client_env` represent a fast compiler probe
/// (version/help/print/stdin OR build-script capability probe) that should bypass
/// the local daemon, jobserver permit, remote coordinator, and build telemetry.
pub fn is_fast_probe_with_env(
    args: &[String],
    cwd: &Path,
    client_env: &HashMap<String, String>,
) -> bool {
    is_fast_probe(args) || is_build_script_probe(args, cwd, client_env)
}

fn start_trace_session(
    config: &Config,
    args: &[String],
    cwd: &Path,
    client_env: &HashMap<String, String>,
    daemon: Option<&DaemonClient>,
) -> Option<TraceSession> {
    start_trace_session_for_invocation(
        config,
        args,
        daemon,
        is_fast_probe_with_env(args, cwd, client_env),
    )
}

fn args_specify_explicit_color(args: &[String]) -> bool {
    let mut explicit = false;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if matches!(arg, "--color=always" | "--color=never") {
            explicit = true;
            i += 1;
            continue;
        }
        if arg == "--color=auto" {
            explicit = false;
            i += 1;
            continue;
        }
        if arg == "--color"
            && let Some(val) = args.get(i + 1).map(String::as_str)
        {
            if val == "--" {
                break;
            }
            explicit = matches!(val, "always" | "never");
            i += 2;
            continue;
        }
        i += 1;
    }
    explicit
}

fn is_artifact_json_line(line: &[u8]) -> bool {
    let trimmed = line
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map(|start| &line[start..])
        .unwrap_or(&[]);
    if !trimmed.starts_with(b"{") {
        return false;
    }
    serde_json::from_slice::<serde_json::Value>(trimmed).is_ok_and(|val| {
        val.get("$message_type").and_then(|v| v.as_str()) == Some("artifact")
    })
}

#[allow(clippy::too_many_arguments)]
async fn run_local_early_traced(
    config: &Config,
    rustc_path: &Path,
    args: &[String],
    cwd: &Path,
    client_env: &HashMap<String, String>,
    daemon: Option<&DaemonClient>,
    outcome: &str,
    reason: &str,
) -> anyhow::Result<WrapOutput> {
    let mut trace = start_trace_session(config, args, cwd, client_env, None);
    let dag_store = DagStore::new(config.client_dag_dir());
    let is_clippy = crate::toolchain::driver_basename_matches(rustc_path, "clippy-driver");
    if let Some(t) = trace.as_mut() {
        t.set_is_clippy(is_clippy);
    }
    let exec_started = trace.is_some().then(Instant::now);
    match run_local_with_dag(
        config,
        rustc_path,
        args,
        cwd,
        client_env,
        true,
        true,
        &dag_store,
        None,
        daemon,
        None,
        false,
        None,
        None,
        Some(reason),
        None,
        None,
    )
    .await
    {
        Ok(out) => {
            if let Some(mut t) = trace.take() {
                if let Some(started) = exec_started {
                    t.add_local_exec_ms(started.elapsed().as_millis() as u64);
                }
                t.set_outcome(outcome, Some(reason.to_string()));
                t.finish_and_write(out.exit_code);
            }
            Ok(out)
        }
        Err(err) => {
            if let Some(mut t) = trace.take() {
                if let Some(started) = exec_started {
                    t.add_local_exec_ms(started.elapsed().as_millis() as u64);
                }
                t.set_outcome("error", Some(err.to_string()));
                t.finish_and_write(1);
            }
            Err(err)
        }
    }
}

pub async fn run_wrap(
    config: &Config,
    rustc_path: &Path,
    args: &[String],
    cwd: &Path,
) -> anyhow::Result<i32> {
    let has_non_utf8_critical_env = ["CARGO_MANIFEST_DIR", "OUT_DIR", "CARGO_TARGET_DIR"]
        .iter()
        .any(|key| std::env::var_os(key).is_some_and(|v| v.into_string().is_err()));
    let client_env: HashMap<String, String> = std::env::vars_os()
        .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
        .filter(|(k, _)| k != "SHARDC_AUTH_TOKEN")
        .collect();
    let out = if config.client.disable || is_fast_probe_with_env(args, cwd, &client_env) {
        let (outcome, reason) = if config.client.disable {
            ("disabled", "disabled")
        } else {
            ("local_only", "fast_probe")
        };
        run_local_early_traced(config, rustc_path, args, cwd, &client_env, None, outcome, reason)
            .await?
    } else {
        let daemon = DaemonClient::connect_or_spawn(config).await.ok();
        if has_non_utf8_critical_env {
            tracing::debug!(
                "non-UTF-8 CARGO_MANIFEST_DIR, OUT_DIR, or CARGO_TARGET_DIR; forcing local rustc"
            );
            run_local_early_traced(
                config,
                rustc_path,
                args,
                cwd,
                &client_env,
                daemon.as_ref(),
                "local_only",
                "non_utf8_critical_env",
            )
            .await?
        } else {
            run_wrap_inner(
                config,
                rustc_path,
                args,
                cwd,
                &client_env,
                true,
                true,
                daemon.as_ref(),
            )
            .await?
        }
    };

    if !out.stdout.is_empty() {
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(&out.stdout)?;
        stdout.flush()?;
    }
    if !out.stderr.is_empty() {
        let mut stderr = std::io::stderr().lock();
        stderr.write_all(&out.stderr)?;
        stderr.flush()?;
    }

    Ok(out.exit_code)
}

pub async fn run_wrap_captured(
    config: &Config,
    rustc_path: &Path,
    args: &[String],
    cwd: &Path,
    manifest_dir: Option<&Path>,
) -> anyhow::Result<WrapOutput> {
    let mut client_env = HashMap::new();
    for key in [
        "HOME",
        "PATH",
        "RUSTUP_TOOLCHAIN",
        "RUSTUP_HOME",
        "CARGO_HOME",
        "TMPDIR",
        "LD_LIBRARY_PATH",
    ] {
        if let Ok(val) = std::env::var(key) {
            client_env.insert(key.to_string(), val);
        }
    }
    if let Some(mdir) = manifest_dir {
        client_env.insert(
            "CARGO_MANIFEST_DIR".to_string(),
            mdir.to_string_lossy().into_owned(),
        );
    }

    run_wrap_with_env(config, rustc_path, args, cwd, &client_env).await
}

/// Returns whether the user explicitly opted into local incremental compilation via env.
fn should_keep_incremental_local(client_env: &HashMap<String, String>) -> bool {
    [
        "CARGO_INCREMENTAL",
        "CARGO_BUILD_INCREMENTAL",
        "SHARDC_KEEP_INCREMENTAL",
    ]
    .iter()
    .any(|key| {
        client_env.get(*key).is_some_and(|v| {
            let trimmed = v.trim();
            trimmed == "1" || trimmed.eq_ignore_ascii_case("true")
        })
    })
}

/// Returns whether speculative local hedging is permitted for a remote-eligible invocation.
fn should_allow_speculative_hedge(
    colocated_worker: bool,
    speculative_hedge_delay_ms: u64,
    thin_target_enabled: bool,
    thin_target_local_overflow: bool,
    stub_bytes_to_hydrate: u64,
    has_direct_externs: bool,
    any_direct_extern_stub: bool,
) -> bool {
    !colocated_worker
        && speculative_hedge_delay_ms > 0
        && stub_bytes_to_hydrate == 0
        && !(thin_target_enabled && !thin_target_local_overflow)
        && !(thin_target_enabled && has_direct_externs)
        && !any_direct_extern_stub
}

fn crate_matches_hydrate_list(
    crate_name: Option<&str>,
    thin_target_hydrate_crates: &[String],
) -> bool {
    let Some(name) = crate_name else {
        return false;
    };
    let norm = name.trim().replace('-', "_");
    thin_target_hydrate_crates
        .iter()
        .any(|entry| entry.trim().replace('-', "_") == norm)
}

/// Returns whether remote execution should omit stub-eligible output blobs (`.rlib`/`.rmeta`),
/// returning `false` when thin `./target` is disabled, for non-proc-macro remote links, or when
/// `crate_name` matches an entry in `thin_target_hydrate_crates`.
fn should_omit_output_blobs(
    thin_target_enabled: bool,
    is_remote_link: bool,
    is_proc_macro_crate: bool,
    crate_name: Option<&str>,
    thin_target_hydrate_crates: &[String],
) -> bool {
    if !thin_target_enabled || (is_remote_link && !is_proc_macro_crate) {
        return false;
    }
    !crate_matches_hydrate_list(crate_name, thin_target_hydrate_crates)
}

fn is_codegen_off_value(v: &str) -> bool {
    matches!(v.to_ascii_lowercase().as_str(), "no" | "off" | "false" | "n")
}

/// Returns `(strip_this_opt, is_embed_bitcode_no)` for the value after `-C` / `--codegen`.
fn classify_thinlto_codegen_opt(opt: &str) -> (bool, bool) {
    let (raw_key, rhs) = match opt.split_once('=') {
        Some((k, v)) => (k, Some(v)),
        None => (opt, None),
    };
    let norm_key = raw_key.replace('_', "-");
    match norm_key.as_str() {
        "lto" => {
            let strip = rhs.is_none_or(|v| !is_codegen_off_value(v));
            (strip, false)
        }
        "linker-plugin-lto" => {
            let strip = rhs.is_none_or(|v| !is_codegen_off_value(v));
            (strip, false)
        }
        "embed-bitcode" => match rhs {
            Some(v) if is_codegen_off_value(v) => (false, true),
            _ => (true, false),
        },
        _ => (false, false),
    }
}

fn parse_prefer_dynamic_opt(opt: &str) -> Option<bool> {
    let (raw_key, rhs) = match opt.split_once('=') {
        Some((k, v)) => (k, Some(v)),
        None => (opt, None),
    };
    (raw_key.replace('_', "-") == "prefer-dynamic")
        .then(|| rhs.is_none_or(|v| !is_codegen_off_value(v)))
}

/// Rewrites `rustc` arguments according to `config.thinlto_scope`:
/// - `FullLibs`: keeps all `lib`/`rlib` crates (workspace and third-party) untouched, and
///   rewrites `bin` crates when `-C linker-plugin-lto` is active (so LLD still runs ThinLTO across
///   `.rlib` bitcode without importing into the binary's own codegen units / `#[global_allocator]`).
/// - `Full`: never rewrites.
/// - `Workspace`: rewrites third-party `lib`/`rlib` crates (not workspace, not allowlisted).
/// - `WorkspaceLibs`: rewrites third-party `lib`/`rlib` crates (not allowlisted), plus `bin`
///   crates when `-C linker-plugin-lto` is active (even if a `lib` with the same `--crate-name`
///   is allowlisted, so LLD still runs ThinLTO across workspace `.rlib` bitcode without
///   importing into the binary's own codegen units / `#[global_allocator]`).
/// - `Allowlist`: rewrites all non-allowlisted `lib`/`rlib` crates (workspace and third-party),
///   plus `bin` crates when `-C linker-plugin-lto` is active.
///
/// Returns `None` when no rewrite applies (scope is `Full`, standalone rustc without
/// `CARGO_MANIFEST_DIR`, lib/rlib crate matches `thinlto_crates`, `@response` file present, `--test`,
/// `-C prefer-dynamic` with `lib`, proc-macro, build script, or invocation emitting non-eligible
/// linkable crate types such as `cdylib`/`dylib`/`staticlib`/`sdylib`).
pub(crate) fn rewrite_thinlto_scope_args(
    args: &[String],
    config: &ClientConfig,
    manifest_dir: Option<&Path>,
    client_env: &HashMap<String, String>,
) -> Option<Vec<String>> {
    if config.thinlto_scope == ThinLtoScope::Full || manifest_dir.is_none() {
        return None;
    }
    if config.thinlto_scope == ThinLtoScope::FullLibs
        && !crate::action_key::args_have_linker_plugin_lto(args)
    {
        return None;
    }

    let mut double_dash_idx: Option<usize> = None;
    let mut crate_name: Option<&str> = None;
    let mut crate_types: Vec<&str> = Vec::new();
    let mut prefer_dynamic = false;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            double_dash_idx = Some(i);
            break;
        }
        if arg.starts_with('@') || arg == "--test" {
            return None;
        }
        if arg == "--crate-name" {
            if let Some(val) = args.get(i + 1) {
                if val == "--" {
                    double_dash_idx = Some(i + 1);
                    break;
                }
                crate_name = Some(val.as_str());
                i += 2;
                continue;
            }
            break;
        }
        if let Some(val) = arg.strip_prefix("--crate-name=") {
            crate_name = Some(val);
            i += 1;
            continue;
        }
        if arg == "--crate-type" {
            if let Some(val) = args.get(i + 1) {
                if val == "--" {
                    double_dash_idx = Some(i + 1);
                    break;
                }
                crate_types.extend(val.split(','));
                i += 2;
                continue;
            }
            break;
        }
        if let Some(val) = arg.strip_prefix("--crate-type=") {
            crate_types.extend(val.split(','));
            i += 1;
            continue;
        }
        if arg == "-C" || arg == "--codegen" {
            if let Some(opt) = args.get(i + 1) {
                if opt == "--" {
                    double_dash_idx = Some(i + 1);
                    break;
                }
                if let Some(val) = parse_prefer_dynamic_opt(opt) {
                    prefer_dynamic = val;
                }
                i += 2;
                continue;
            }
            break;
        }
        if let Some(opt) = arg
            .strip_prefix("-C")
            .filter(|s| !s.is_empty())
            .or_else(|| arg.strip_prefix("--codegen="))
        {
            if let Some(val) = parse_prefer_dynamic_opt(opt) {
                prefer_dynamic = val;
            }
            i += 1;
            continue;
        }
        if is_known_two_arg_flag(arg) {
            if args.get(i + 1).is_some_and(|v| v == "--") {
                double_dash_idx = Some(i + 1);
                break;
            }
            i += 2;
            continue;
        }
        i += 1;
    }

    if crate_types.is_empty() {
        return None;
    }
    if crate_name.is_some_and(|n| n.starts_with("build_script_")) {
        return None;
    }
    let is_rlib_only = crate_types.iter().all(|ct| matches!(*ct, "lib" | "rlib"));
    let is_bin_only = crate_types.iter().all(|ct| *ct == "bin");
    if is_rlib_only && prefer_dynamic && crate_types.contains(&"lib") {
        return None;
    }
    let is_allowlisted = crate_matches_hydrate_list(crate_name, &config.thinlto_crates);
    let should_rewrite = match config.thinlto_scope {
        ThinLtoScope::Full => false,
        ThinLtoScope::FullLibs => is_bin_only,
        ThinLtoScope::Workspace => {
            is_rlib_only && !is_allowlisted && !detect_is_workspace_crate(manifest_dir, client_env)
        }
        ThinLtoScope::WorkspaceLibs => {
            (is_rlib_only
                && !is_allowlisted
                && !detect_is_workspace_crate(manifest_dir, client_env))
                || (is_bin_only && crate::action_key::args_have_linker_plugin_lto(args))
        }
        ThinLtoScope::Allowlist => {
            (is_rlib_only && !is_allowlisted)
                || (is_bin_only && crate::action_key::args_have_linker_plugin_lto(args))
        }
    };
    if !should_rewrite {
        return None;
    }

    let scan_end = double_dash_idx.unwrap_or(args.len());
    let mut rewritten = Vec::with_capacity(args.len() + 2);
    let mut stripped_any = false;
    let mut already_has_embed_bitcode_no = false;
    let mut j = 0;
    while j < scan_end {
        let arg = args[j].as_str();
        if arg == "-C" || arg == "--codegen" {
            if j + 1 < scan_end {
                let opt = args[j + 1].as_str();
                let (strip, is_eb_no) = classify_thinlto_codegen_opt(opt);
                if strip {
                    stripped_any = true;
                } else {
                    rewritten.push(args[j].clone());
                    rewritten.push(args[j + 1].clone());
                    already_has_embed_bitcode_no |= is_eb_no;
                }
                j += 2;
                continue;
            }
            rewritten.push(args[j].clone());
            j += 1;
            continue;
        }
        if let Some(opt) = arg
            .strip_prefix("-C")
            .filter(|s| !s.is_empty())
            .or_else(|| arg.strip_prefix("--codegen="))
        {
            let (strip, is_eb_no) = classify_thinlto_codegen_opt(opt);
            if strip {
                stripped_any = true;
            } else {
                rewritten.push(args[j].clone());
                already_has_embed_bitcode_no |= is_eb_no;
            }
            j += 1;
            continue;
        }
        if is_known_two_arg_flag(arg) {
            rewritten.push(args[j].clone());
            if j + 1 < scan_end {
                rewritten.push(args[j + 1].clone());
                j += 2;
            } else {
                j += 1;
            }
            continue;
        }
        rewritten.push(args[j].clone());
        j += 1;
    }

    if !already_has_embed_bitcode_no {
        rewritten.push("-C".to_string());
        rewritten.push("embed-bitcode=no".to_string());
    }
    if let Some(dd_idx) = double_dash_idx {
        rewritten.extend_from_slice(&args[dd_idx..]);
    }
    if !stripped_any && already_has_embed_bitcode_no {
        return None;
    }
    Some(rewritten)
}

fn is_codegen_units_opt(opt: &str) -> bool {
    opt.split_once('=')
        .map_or(opt, |(k, _)| k)
        .replace('_', "-")
        == "codegen-units"
}

/// Rewrites `-C codegen-units=<N>` on Cargo-invoked optimized `lib`/`rlib` crates that still
/// emit ThinLTO bitcode:
/// - `ThinLtoCodegenUnits::Auto`: rewrites only when an explicit `-C codegen-units=<C>` with
///   `C < 32` is present.
/// - `ThinLtoCodegenUnits::Off`: never rewrites.
/// - `ThinLtoCodegenUnits::Fixed(N)`: rewrites when the existing CGU count is absent or `< N`.
pub(crate) fn rewrite_thinlto_codegen_units_args(
    args: &[String],
    config: &ClientConfig,
    manifest_dir: Option<&Path>,
) -> Option<Vec<String>> {
    let target_cgu = config.thinlto_codegen_units.target_cgu()?;
    let rewrite_when_absent = config.thinlto_codegen_units.rewrite_when_absent();
    manifest_dir?;

    let mut double_dash_idx: Option<usize> = None;
    let mut crate_name: Option<&str> = None;
    let mut crate_types: Vec<&str> = Vec::new();
    let mut emit_kinds: Vec<&str> = Vec::new();
    let mut prefer_dynamic = false;
    let mut embed_bitcode = true;
    let mut has_linker_plugin_lto = false;
    let mut has_lto_thin = false;
    let mut is_optimized_opt_level = false;
    let mut existing_cgu: Option<u32> = None;

    fn apply_codegen_opt(
        opt: &str,
        prefer_dynamic: &mut bool,
        embed_bitcode: &mut bool,
        has_linker_plugin_lto: &mut bool,
        has_lto_thin: &mut bool,
        is_optimized_opt_level: &mut bool,
        existing_cgu: &mut Option<u32>,
    ) -> bool {
        let (raw_key, rhs) = match opt.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (opt, None),
        };
        match raw_key.replace('_', "-").as_str() {
            "prefer-dynamic" => {
                *prefer_dynamic = rhs.is_none_or(|v| !is_codegen_off_value(v));
            }
            "embed-bitcode" => {
                *embed_bitcode = rhs.is_none_or(|v| !is_codegen_off_value(v));
            }
            "linker-plugin-lto" => {
                *has_linker_plugin_lto = rhs.is_none_or(|v| !is_codegen_off_value(v));
            }
            "lto" => {
                *has_lto_thin = rhs.is_some_and(|v| v.eq_ignore_ascii_case("thin"));
            }
            "opt-level" => {
                *is_optimized_opt_level =
                    rhs.is_some_and(|v| matches!(v, "1" | "2" | "3" | "s" | "z"));
            }
            "codegen-units" => {
                match rhs.and_then(|v| v.parse::<u32>().ok()).filter(|&n| n >= 1) {
                    Some(n) => *existing_cgu = Some(n),
                    None => return false,
                }
            }
            _ => {}
        }
        true
    }

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            double_dash_idx = Some(i);
            break;
        }
        if arg.starts_with('@') || arg == "--test" {
            return None;
        }
        if arg == "--crate-name" {
            if let Some(val) = args.get(i + 1) {
                if val == "--" {
                    double_dash_idx = Some(i + 1);
                    break;
                }
                crate_name = Some(val.as_str());
                i += 2;
                continue;
            }
            break;
        }
        if let Some(val) = arg.strip_prefix("--crate-name=") {
            crate_name = Some(val);
            i += 1;
            continue;
        }
        if arg == "--crate-type" {
            if let Some(val) = args.get(i + 1) {
                if val == "--" {
                    double_dash_idx = Some(i + 1);
                    break;
                }
                crate_types.extend(val.split(','));
                i += 2;
                continue;
            }
            break;
        }
        if let Some(val) = arg.strip_prefix("--crate-type=") {
            crate_types.extend(val.split(','));
            i += 1;
            continue;
        }
        if arg == "--emit" {
            if let Some(val) = args.get(i + 1) {
                if val == "--" {
                    double_dash_idx = Some(i + 1);
                    break;
                }
                for part in val.split(',') {
                    let kind = part.split_once('=').map_or(part, |(k, _)| k);
                    if !kind.is_empty() {
                        emit_kinds.push(kind);
                    }
                }
                i += 2;
                continue;
            }
            break;
        }
        if let Some(val) = arg.strip_prefix("--emit=") {
            for part in val.split(',') {
                let kind = part.split_once('=').map_or(part, |(k, _)| k);
                if !kind.is_empty() {
                    emit_kinds.push(kind);
                }
            }
            i += 1;
            continue;
        }
        if arg == "-O" {
            is_optimized_opt_level = true;
            i += 1;
            continue;
        }
        if arg == "-C" || arg == "--codegen" {
            if let Some(opt) = args.get(i + 1) {
                if opt == "--" {
                    double_dash_idx = Some(i + 1);
                    break;
                }
                if !apply_codegen_opt(
                    opt,
                    &mut prefer_dynamic,
                    &mut embed_bitcode,
                    &mut has_linker_plugin_lto,
                    &mut has_lto_thin,
                    &mut is_optimized_opt_level,
                    &mut existing_cgu,
                ) {
                    return None;
                }
                i += 2;
                continue;
            }
            break;
        }
        if let Some(opt) = arg
            .strip_prefix("-C")
            .filter(|s| !s.is_empty())
            .or_else(|| arg.strip_prefix("--codegen="))
        {
            if !apply_codegen_opt(
                opt,
                &mut prefer_dynamic,
                &mut embed_bitcode,
                &mut has_linker_plugin_lto,
                &mut has_lto_thin,
                &mut is_optimized_opt_level,
                &mut existing_cgu,
            ) {
                return None;
            }
            i += 1;
            continue;
        }
        if is_known_two_arg_flag(arg) {
            if args.get(i + 1).is_some_and(|v| v == "--") {
                double_dash_idx = Some(i + 1);
                break;
            }
            i += 2;
            continue;
        }
        i += 1;
    }

    if crate_types.is_empty() || crate_name.is_some_and(|n| n.starts_with("build_script_")) {
        return None;
    }
    if !crate_types.iter().all(|ct| matches!(*ct, "lib" | "rlib")) {
        return None;
    }
    if prefer_dynamic && crate_types.contains(&"lib") {
        return None;
    }
    if !emit_kinds.is_empty() && emit_kinds.iter().all(|k| matches!(*k, "metadata" | "dep-info")) {
        return None;
    }
    if !embed_bitcode && !has_linker_plugin_lto {
        return None;
    }
    if !(has_linker_plugin_lto || has_lto_thin || is_optimized_opt_level) {
        return None;
    }
    match existing_cgu {
        Some(c) if c >= target_cgu => return None,
        None if !rewrite_when_absent => return None,
        _ => {}
    }

    let scan_end = double_dash_idx.unwrap_or(args.len());
    let mut rewritten = Vec::with_capacity(args.len() + 2);
    let mut j = 0;
    while j < scan_end {
        let arg = args[j].as_str();
        if arg == "-C" || arg == "--codegen" {
            if j + 1 < scan_end {
                let opt = args[j + 1].as_str();
                if !is_codegen_units_opt(opt) {
                    rewritten.push(args[j].clone());
                    rewritten.push(args[j + 1].clone());
                }
                j += 2;
                continue;
            }
            rewritten.push(args[j].clone());
            j += 1;
            continue;
        }
        if let Some(opt) = arg
            .strip_prefix("-C")
            .filter(|s| !s.is_empty())
            .or_else(|| arg.strip_prefix("--codegen="))
        {
            if !is_codegen_units_opt(opt) {
                rewritten.push(args[j].clone());
            }
            j += 1;
            continue;
        }
        if is_known_two_arg_flag(arg) {
            rewritten.push(args[j].clone());
            if j + 1 < scan_end {
                rewritten.push(args[j + 1].clone());
                j += 2;
            } else {
                j += 1;
            }
            continue;
        }
        rewritten.push(args[j].clone());
        j += 1;
    }

    rewritten.push("-C".to_string());
    rewritten.push(format!("codegen-units={target_cgu}"));
    if let Some(dd_idx) = double_dash_idx {
        rewritten.extend_from_slice(&args[dd_idx..]);
    }
    Some(rewritten)
}

/// Transparently appends `-C split-debuginfo=unpacked` (inserted before `"--"` if present)
/// on Linux `rustc` invocations with debuginfo enabled when `client.split_debuginfo` is
/// `Auto` or `Unpacked`. Returns `None` (leaving `args` unmodified) when:
/// - `client.split_debuginfo == SplitDebuginfoMode::Off`, `!is_rustc_driver`, or `!host_is_linux`;
/// - any arg before `"--"` is an `@rsp` response file or `-o` / `-o...`;
/// - an explicit `-C`/`--codegen` `split-debuginfo` / `split_debuginfo` option is already set;
/// - target is not Linux (`explicit_target.or(default_target_triple)` is `Some(t)` without `"linux"`);
/// - debuginfo is not enabled (`-g` / `-C debuginfo` last-flag-wins, `0`/`none` disables);
/// - `-Z codegen-backend=cranelift` is active (`parse_effective_codegen_backend(args).effective == CodegenBackend::Cranelift`);
/// - `--emit` is present and either omits `"link"` or contains any kind outside `{"dep-info", "metadata", "link"}` (comma-separated, optional `=<path>` stripped);
/// - `--crate-name` starts with `"build_script_"`;
/// - `--out-dir` is empty or resolved `--out-dir` (or `cwd`) fails `validated_linux_split_dwarf_emit_remap_target`;
/// - `client.split_debuginfo == SplitDebuginfoMode::Auto`,
///   `client.thinlto_leader != ThinLtoLeaderMode::Remote`, the crate is linkable
///   (`bin`/`cdylib`/`dylib`/`proc-macro`, `lib` with `-C prefer-dynamic`, `--test`, or no `--crate-type`), and
///   `original_had_linker_plugin_lto` is true (deferring so explicit `--thinlto-leader local|auto`
///   users stay on local leader);
/// - `is_rlib_only` (`!has_test_flag && !lib_is_dylib && !crate_types.is_empty()` with all crate types in `{"lib", "rlib"}`)
///   and `-C linker-plugin-lto` is active (rustc emits raw LLVM IR bitcode with zero `.dwo`s, so
///   `-C split-debuginfo=unpacked` is a no-op that only breaks CGU sharding and AC key portability);
/// - `client.split_debuginfo == SplitDebuginfoMode::Auto`, `is_rlib_only`, and `embed_bitcode` is true
///   (ThinLTO `.rlib` crates where Cargo omits `-C embed-bitcode=no`; their native `.rcgu.o`/`.rcgu.dwo`
///   are discarded at DTLTO link time when clang emits fresh `.dwo`s, so skipping transparent injection
///   restores bitcode CGU sharding and cross-checkout AC portability while native non-LTO Cargo `.rlib`s
///   passing `-C embed-bitcode=no` and all linkable binaries still receive `-C split-debuginfo=unpacked`).
fn rewrite_split_debuginfo_args(
    args: &[String],
    client: &ClientConfig,
    cwd: &Path,
    is_rustc_driver: bool,
    default_target_triple: Option<&str>,
    host_is_linux: bool,
    original_had_linker_plugin_lto: bool,
) -> Option<Vec<String>> {
    if client.split_debuginfo == SplitDebuginfoMode::Off || !is_rustc_driver || !host_is_linux {
        return None;
    }
    if crate::action_key::parse_effective_codegen_backend(args).effective
        == crate::action_key::CodegenBackend::Cranelift
    {
        return None;
    }

    let mut dashdash_pos: usize = args.len();
    let mut has_explicit_split_debuginfo = false;
    let mut debuginfo_enabled = false;
    let mut explicit_target: Option<&str> = None;
    let mut crate_name: Option<&str> = None;
    let mut out_dir: Option<&str> = None;
    let mut emit_kinds: Vec<&str> = Vec::new();
    let mut has_test_flag = false;
    let mut crate_types: Vec<&str> = Vec::new();
    let mut prefer_dynamic = false;
    let mut embed_bitcode = true;
    let mut has_linker_plugin_lto = false;

    fn handle_codegen_opt(
        opt: &str,
        has_explicit_split_debuginfo: &mut bool,
        debuginfo_enabled: &mut bool,
        prefer_dynamic: &mut bool,
        embed_bitcode: &mut bool,
        has_linker_plugin_lto: &mut bool,
    ) {
        let (raw_key, rhs) = match opt.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (opt, None),
        };
        match raw_key.replace('_', "-").as_str() {
            "split-debuginfo" => {
                *has_explicit_split_debuginfo = true;
            }
            "prefer-dynamic" => {
                *prefer_dynamic = rhs.is_none_or(|v| !is_codegen_off_value(v));
            }
            "embed-bitcode" => {
                *embed_bitcode = rhs.is_none_or(|v| !is_codegen_off_value(v));
            }
            "linker-plugin-lto" => {
                *has_linker_plugin_lto = rhs.is_none_or(|v| !is_codegen_off_value(v));
            }
            _ => {}
        }
        crate::client::classify::maybe_update_debuginfo(opt, debuginfo_enabled);
    }

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            dashdash_pos = i;
            break;
        }
        if arg.starts_with('@') {
            return None;
        }
        if arg == "-g" {
            debuginfo_enabled = true;
            i += 1;
            continue;
        }
        if arg == "--test" {
            has_test_flag = true;
            i += 1;
            continue;
        }
        if arg == "-C" || arg == "--codegen" {
            if let Some(opt) = args.get(i + 1) {
                if opt == "--" {
                    dashdash_pos = i + 1;
                    break;
                }
                handle_codegen_opt(
                    opt,
                    &mut has_explicit_split_debuginfo,
                    &mut debuginfo_enabled,
                    &mut prefer_dynamic,
                    &mut embed_bitcode,
                    &mut has_linker_plugin_lto,
                );
                i += 2;
                continue;
            }
            break;
        }
        if let Some(opt) = arg
            .strip_prefix("--codegen=")
            .or_else(|| arg.strip_prefix("-C").filter(|s| !s.is_empty()))
        {
            handle_codegen_opt(
                opt,
                &mut has_explicit_split_debuginfo,
                &mut debuginfo_enabled,
                &mut prefer_dynamic,
                &mut embed_bitcode,
                &mut has_linker_plugin_lto,
            );
            i += 1;
            continue;
        }
        if arg == "--target" {
            if let Some(val) = args.get(i + 1) {
                if val == "--" {
                    dashdash_pos = i + 1;
                    break;
                }
                explicit_target = Some(val.as_str());
                i += 2;
                continue;
            }
            break;
        }
        if let Some(val) = arg.strip_prefix("--target=") {
            explicit_target = Some(val);
            i += 1;
            continue;
        }
        if arg == "--crate-name" {
            if let Some(val) = args.get(i + 1) {
                if val == "--" {
                    dashdash_pos = i + 1;
                    break;
                }
                crate_name = Some(val.as_str());
                i += 2;
                continue;
            }
            break;
        }
        if let Some(val) = arg.strip_prefix("--crate-name=") {
            crate_name = Some(val);
            i += 1;
            continue;
        }
        if arg == "--out-dir" {
            if let Some(val) = args.get(i + 1) {
                if val == "--" {
                    dashdash_pos = i + 1;
                    break;
                }
                if val.is_empty() {
                    return None;
                }
                out_dir = Some(val.as_str());
                i += 2;
                continue;
            }
            break;
        }
        if let Some(val) = arg.strip_prefix("--out-dir=") {
            if val.is_empty() {
                return None;
            }
            out_dir = Some(val);
            i += 1;
            continue;
        }
        if arg == "--emit" {
            if let Some(val) = args.get(i + 1) {
                if val == "--" {
                    dashdash_pos = i + 1;
                    break;
                }
                for part in val.split(',') {
                    let kind = part.split_once('=').map_or(part, |(k, _)| k);
                    if !kind.is_empty() {
                        emit_kinds.push(kind);
                    }
                }
                i += 2;
                continue;
            }
            break;
        }
        if let Some(val) = arg.strip_prefix("--emit=") {
            for part in val.split(',') {
                let kind = part.split_once('=').map_or(part, |(k, _)| k);
                if !kind.is_empty() {
                    emit_kinds.push(kind);
                }
            }
            i += 1;
            continue;
        }
        if arg == "--crate-type" {
            if let Some(val) = args.get(i + 1) {
                if val == "--" {
                    dashdash_pos = i + 1;
                    break;
                }
                for ct in val.split(',') {
                    if !ct.is_empty() {
                        crate_types.push(ct);
                    }
                }
                i += 2;
                continue;
            }
            break;
        }
        if let Some(val) = arg.strip_prefix("--crate-type=") {
            for ct in val.split(',') {
                if !ct.is_empty() {
                    crate_types.push(ct);
                }
            }
            i += 1;
            continue;
        }
        if arg.starts_with("-o") {
            return None;
        }
        if is_known_two_arg_flag(arg) {
            if args.get(i + 1).is_some_and(|v| v == "--") {
                dashdash_pos = i + 1;
                break;
            }
            if i + 1 < args.len() {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        i += 1;
    }

    if has_explicit_split_debuginfo {
        return None;
    }
    let is_linux_target = explicit_target
        .or(default_target_triple)
        .is_none_or(|t| t.contains("linux"));
    if !is_linux_target {
        return None;
    }
    if !debuginfo_enabled {
        return None;
    }
    if !emit_kinds.is_empty()
        && !(emit_kinds
            .iter()
            .all(|k| matches!(*k, "dep-info" | "metadata" | "link"))
            && emit_kinds.iter().any(|k| *k == "link"))
    {
        return None;
    }
    if crate_name.is_some_and(|n| n.starts_with("build_script_")) {
        return None;
    }
    let resolved_out_dir = out_dir.map(PathBuf::from).unwrap_or_else(|| cwd.to_path_buf());
    if validated_linux_split_dwarf_emit_remap_target(&resolved_out_dir, cwd).is_none() {
        return None;
    }
    let lib_is_dylib = prefer_dynamic && crate_types.contains(&"lib");
    let is_linkable = has_test_flag
        || crate_types.is_empty()
        || lib_is_dylib
        || crate_types
            .iter()
            .any(|ct| matches!(*ct, "bin" | "cdylib" | "dylib" | "proc-macro"));
    if client.split_debuginfo == SplitDebuginfoMode::Auto
        && client.thinlto_leader != ThinLtoLeaderMode::Remote
        && is_linkable
        && original_had_linker_plugin_lto
    {
        return None;
    }
    let is_rlib_only = !has_test_flag
        && !lib_is_dylib
        && !crate_types.is_empty()
        && crate_types.iter().all(|ct| matches!(*ct, "lib" | "rlib"));
    if (is_rlib_only && has_linker_plugin_lto)
        || (client.split_debuginfo == SplitDebuginfoMode::Auto && is_rlib_only && embed_bitcode)
    {
        return None;
    }

    let mut rewritten = args.to_vec();
    rewritten.splice(
        dashdash_pos..dashdash_pos,
        ["-C".to_string(), "split-debuginfo=unpacked".to_string()],
    );
    Some(rewritten)
}

/// Derives Cargo's `<target_dir>` root (NOT `<target_dir>/<profile>`) for `.shardc-thinlto-scope`
/// marker validation in direct `RUSTC_WRAPPER` mode.
/// Returns `None` if no target root can be derived (standalone `rustc` skips marker check).
fn resolve_thinlto_scope_target_dir(
    args: &[String],
    cwd: &Path,
    client_env: &HashMap<String, String>,
) -> Option<PathBuf> {
    let mut out_dir_raw: Option<&str> = None;
    let mut target_raw: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if arg == "--out-dir" {
            if let Some(val) = args.get(i + 1).map(String::as_str) {
                if val == "--" {
                    break;
                }
                if !val.is_empty() {
                    out_dir_raw = Some(val);
                }
                i += 2;
                continue;
            }
            break;
        }
        if let Some(val) = arg.strip_prefix("--out-dir=") {
            if !val.is_empty() {
                out_dir_raw = Some(val);
            }
            i += 1;
            continue;
        }
        if arg == "--target" {
            if let Some(val) = args.get(i + 1).map(String::as_str) {
                if val == "--" {
                    break;
                }
                if !val.is_empty() {
                    target_raw = Some(val);
                }
                i += 2;
                continue;
            }
            break;
        }
        if let Some(val) = arg.strip_prefix("--target=") {
            if !val.is_empty() {
                target_raw = Some(val);
            }
            i += 1;
            continue;
        }
        if is_known_two_arg_flag(arg) {
            if args.get(i + 1).is_some_and(|v| v != "--") {
                i += 2;
                continue;
            }
            break;
        }
        i += 1;
    }

    let is_forbidden_marker_dir = |p: &Path| -> bool {
        p.parent().is_none()
            || p.as_os_str().is_empty()
            || p == Path::new("/tmp")
            || p == Path::new("/var/tmp")
            || p == lexical_normalize(&std::env::temp_dir())
    };

    let out_dir = lexical_normalize(&cwd.join(out_dir_raw?));

    for anc in out_dir.ancestors().skip(1).take(6) {
        if is_forbidden_marker_dir(anc) {
            break;
        }
        if anc.join(THINLTO_SCOPE_MARKER_FILE).is_file()
            || anc.join(SPLIT_DEBUGINFO_MARKER_FILE).is_file()
            || anc.join("CACHEDIR.TAG").is_file()
            || anc.join(".rustc_info.json").is_file()
        {
            return Some(anc.to_path_buf());
        }
    }

    if let Some(env_td) = client_env
        .get("CARGO_TARGET_DIR")
        .filter(|s| !s.is_empty())
        .or_else(|| {
            client_env
                .get("CARGO_BUILD_TARGET_DIR")
                .filter(|s| !s.is_empty())
        })
    {
        let td = lexical_normalize(&cwd.join(env_td));
        if out_dir.starts_with(&td) && !is_forbidden_marker_dir(&td) {
            return Some(td);
        }
    }

    let profile_root = derive_target_root_from_out_dir(&out_dir)?;
    let is_cargo_new_build_dir = out_dir.parent().is_some_and(|p| p != profile_root);
    let is_cargo_classic_dir = matches!(
        out_dir.file_name().and_then(|s| s.to_str()),
        Some("deps" | "examples" | "incremental")
    );
    if !is_cargo_new_build_dir && !is_cargo_classic_dir {
        return None;
    }
    let parent = profile_root
        .parent()
        .filter(|p| !is_forbidden_marker_dir(p))?;
    if let Some(target) = target_raw {
        let target_path = Path::new(target);
        let matches_target = parent.file_name() == Some(OsStr::new(target))
            || (target_path.extension() == Some(OsStr::new("json"))
                && parent.file_name().is_some()
                && parent.file_name() == target_path.file_stem());
        if matches_target {
            return parent
                .parent()
                .filter(|gp| !is_forbidden_marker_dir(gp))
                .map(Path::to_path_buf);
        }
    }
    Some(parent.to_path_buf())
}

/// Returns whether a daemon-executed remote-linked binary should emit a lazy
/// executable stub (`SHARDC_EXEC_STUB_V1` on Unix or `SHARDC_PE_STUB_V1` on Windows)
/// instead of downloading the linked binary eagerly.
fn should_stub_linked_binary(
    thin_target_enabled: bool,
    mode: crate::config::ThinBinariesMode,
    link_kind: RemoteLinkKind,
    target_triple: &str,
    no_cache: bool,
    crate_name: Option<&str>,
    thin_target_hydrate_crates: &[String],
) -> bool {
    use crate::config::ThinBinariesMode;
    let host_target_compatible = if cfg!(windows) {
        crate::toolchain::is_windows_msvc_target(target_triple)
            && crate::stub::EMBEDDED_PE_TRAMPOLINE.is_some()
    } else {
        !target_triple.contains("-windows-")
    };
    if !host_target_compatible
        || !thin_target_enabled
        || no_cache
        || mode == ThinBinariesMode::Off
        || crate::toolchain::is_self_contained_wasm_target(target_triple)
    {
        return false;
    }
    if crate_name.is_some_and(|n| n.starts_with("build_script_")) {
        return false;
    }
    let kind_eligible = match mode {
        ThinBinariesMode::Tests => matches!(link_kind, RemoteLinkKind::Test),
        ThinBinariesMode::All => matches!(link_kind, RemoteLinkKind::Test | RemoteLinkKind::Bin),
        ThinBinariesMode::Off => false,
    };
    if !kind_eligible {
        return false;
    }
    !crate_matches_hydrate_list(crate_name, thin_target_hydrate_crates)
}

#[cfg(not(windows))]
pub(crate) fn resolve_shardc_exec_stub_shebang_path_only(config: &Config) -> Option<PathBuf> {
    let bin_dir = config.client_bin_dir();
    if let Err(err) = fs::create_dir_all(&bin_dir) {
        tracing::debug!(
            error = %err,
            bin_dir = %bin_dir.display(),
            "failed to create client bin dir for shardc-exec-stub; falling back to eager binary"
        );
        return None;
    }
    let abs_bin_dir = match fs::canonicalize(&bin_dir) {
        Ok(p) => p,
        Err(_) if bin_dir.is_absolute() => bin_dir,
        Err(_) => match std::env::current_dir() {
            Ok(cwd) => cwd.join(&bin_dir),
            Err(err) => {
                tracing::debug!(error = %err, "failed to absolutize client bin dir for shardc-exec-stub");
                return None;
            }
        },
    };
    let exe = match std::env::current_exe().and_then(fs::canonicalize) {
        Ok(p) => p,
        Err(err) => {
            tracing::debug!(
                error = %err,
                "failed to resolve canonical current_exe for shardc-exec-stub; falling back to eager binary"
            );
            return None;
        }
    };
    let link_path = match crate::client::cargo_cmd::ensure_exec_stub_symlink(&abs_bin_dir, &exe) {
        Ok(p) => p,
        Err(err) => {
            tracing::debug!(
                error = %err,
                "failed to install shardc-exec-stub symlink; falling back to eager binary"
            );
            return None;
        }
    };
    if !crate::stub::is_valid_exec_stub_shebang_path(&link_path) {
        tracing::debug!(
            shebang = %link_path.display(),
            "shardc-exec-stub shebang path is invalid or exceeds {} bytes; falling back to eager binary",
            crate::stub::MAX_EXEC_STUB_SHEBANG_PATH_BYTES
        );
        return None;
    }
    Some(link_path)
}

#[cfg(not(windows))]
fn resolve_exec_stub_shebang_path(config: &Config) -> Option<PathBuf> {
    let coordinator_url = config.client.coordinator_url.as_str();
    if coordinator_url.is_empty()
        || coordinator_url
            .chars()
            .any(|c| c.is_ascii_whitespace() || c.is_ascii_control() || c.is_whitespace() || c.is_control())
    {
        tracing::debug!(
            coordinator_url = %coordinator_url,
            "coordinator_url is empty or contains ASCII whitespace/control chars for SHARDC_EXEC_STUB_V1; falling back to eager binary"
        );
        return None;
    }

    let link_path = resolve_shardc_exec_stub_shebang_path_only(config)?;
    let Some(shebang_str) = link_path.to_str() else {
        return None;
    };
    let worst_case_len = format!(
        "#!{shebang_str}\n{}\n# digest={}\n# size={}\n# coordinator={coordinator_url}\n# checksum={}\n",
        crate::stub::EXEC_STUB_HEADER,
        "0".repeat(64),
        u64::MAX,
        "0".repeat(32),
    )
    .len();
    if worst_case_len > crate::stub::MAX_EXEC_STUB_BYTES {
        tracing::debug!(
            worst_case_len,
            max_bytes = crate::stub::MAX_EXEC_STUB_BYTES,
            "worst-case SHARDC_EXEC_STUB_V1 size exceeds MAX_EXEC_STUB_BYTES; falling back to eager binary"
        );
        return None;
    }
    Some(link_path)
}

async fn resolve_rustc_sysroot_from_probed_or_local(
    probed: &ProbedToolchain,
    rustc_path: &Path,
    cwd: &Path,
    client_env: &HashMap<String, String>,
    inherit_os_env: bool,
) -> Option<PathBuf> {
    if let Some(p) = probed
        .sysroot_rustc
        .as_deref()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
    {
        return Some(p);
    }
    let program = resolve_local_program(rustc_path, cwd, client_env, inherit_os_env);
    let mut cmd = tokio::process::Command::new(&program);
    cmd.arg("--print")
        .arg("sysroot")
        .current_dir(cwd)
        .stdin(Stdio::null());
    if !inherit_os_env {
        cmd.env_clear().envs(client_env);
    }
    cmd.env_remove("SHARDC_AUTH_TOKEN");
    let output = cmd.output().await.ok()?;
    if !output.status.success() {
        return None;
    }
    let s = std::str::from_utf8(&output.stdout).ok()?;
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(PathBuf::from(trimmed))
}

#[cfg(any(
    test,
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))
))]
fn is_build_script_crate_name_in_args(args: &[String]) -> bool {
    let mut last_crate_name: Option<&str> = None;
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if arg == "--crate-name" {
            if let Some(val) = args.get(i + 1) {
                last_crate_name = Some(val.as_str());
                i += 2;
                continue;
            }
        } else if let Some(val) = arg.strip_prefix("--crate-name=") {
            last_crate_name = Some(val);
        }
        i += 1;
    }
    last_crate_name.is_some_and(|n| n.starts_with("build_script_"))
}

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
#[allow(clippy::too_many_arguments)]
async fn maybe_install_build_script_trampoline(
    daemon: Option<&DaemonClient>,
    config: &Config,
    rustc_path: &Path,
    args: &[String],
    cwd: &Path,
    client_env: &HashMap<String, String>,
    inherit_os_env: bool,
    dag_store: &DagStore,
    manifest_dir: &Path,
    pre_probed_driver: Option<(ProbedToolchain, Option<Option<GlibcVersion>>)>,
) {
    let Some(pkg_info) = crate::client::collect::detect_crates_io_package_sha256(
        manifest_dir,
        client_env,
        config.client.max_source_bytes,
    ) else {
        return;
    };

    let probed = match pre_probed_driver {
        Some((tc, _)) => tc,
        None => match probe_driver_with_daemon_or_local(
            daemon,
            rustc_path,
            cwd,
            client_env,
            inherit_os_env,
        )
        .await
        {
            Ok((tc, _)) => tc,
            Err(_) => return,
        },
    };

    let Some(sysroot) = resolve_rustc_sysroot_from_probed_or_local(
        &probed,
        rustc_path,
        cwd,
        client_env,
        inherit_os_env,
    )
    .await
    else {
        return;
    };

    let Some(shebang_path) = resolve_shardc_exec_stub_shebang_path_only(config) else {
        return;
    };
    let Some(eligible) = crate::client::build_script_cache::analyze_eligible_build_script_compile(
        args,
        cwd,
        manifest_dir,
        &pkg_info.package_sha256,
        &probed.release,
        &probed.commit_hash,
        &probed.host_triple,
        dag_store,
    ) else {
        return;
    };

    let Ok(real_binary_digest) = DagStore::hash_file(&eligible.binary_path) else {
        return;
    };
    let Some(binary_file_name) = eligible.binary_path.file_name().and_then(|n| n.to_str()) else {
        return;
    };
    let real_sibling_filename = format!("{binary_file_name}.shardc-real");
    let real_path = eligible.binary_path.with_file_name(&real_sibling_filename);
    let Some(original_real_abs_path) = real_path.to_str().map(str::to_string) else {
        return;
    };
    let Some(host_target_profile_dir) = eligible
        .host_target_profile_dir
        .to_str()
        .map(str::to_string)
    else {
        return;
    };
    let Some(rustc_sysroot_str) = sysroot.to_str().map(str::to_string) else {
        return;
    };

    let meta = crate::stub::BuildScriptStubMetadata {
        real_sibling_filename,
        original_real_abs_path,
        real_binary_digest,
        build_script_compile_digest: eligible.build_script_compile_digest,
        package_sha256: pkg_info.package_sha256,
        crate_name: pkg_info.crate_name,
        crate_version: pkg_info.crate_version,
        rustc_release: probed.release,
        rustc_commit_hash: probed.commit_hash,
        host_triple: probed.host_triple,
        host_target_profile_dir,
        rustc_sysroot: Some(rustc_sysroot_str),
    };

    if let Err(err) = fs::rename(&eligible.binary_path, &real_path) {
        tracing::debug!(
            error = %err,
            binary = %eligible.binary_path.display(),
            real_path = %real_path.display(),
            "failed to rename build-script binary to .shardc-real; leaving unwrapped"
        );
        return;
    }
    if let Err(err) =
        crate::stub::write_build_script_stub_atomic(&eligible.binary_path, &shebang_path, &meta)
    {
        tracing::debug!(
            error = %err,
            binary = %eligible.binary_path.display(),
            "failed to write SHARDC_BUILD_SCRIPT_STUB_V1; rolling back .shardc-real"
        );
        let _ = fs::rename(&real_path, &eligible.binary_path);
    }
}

enum OwnedExecStubTarget {
    #[cfg(not(windows))]
    UnixShebang {
        shebang: PathBuf,
        coordinator_url: String,
    },
    #[cfg(windows)]
    WindowsPe {
        trampoline: &'static [u8],
        coordinator_url: String,
        target_hint: Option<String>,
    },
}

impl OwnedExecStubTarget {
    fn as_target(&self) -> crate::stub::ExecStubTarget<'_> {
        match self {
            #[cfg(not(windows))]
            Self::UnixShebang {
                shebang,
                coordinator_url,
            } => crate::stub::ExecStubTarget::UnixShebang {
                shebang: shebang.as_path(),
                coordinator_url: coordinator_url.as_str(),
            },
            #[cfg(windows)]
            Self::WindowsPe {
                trampoline,
                coordinator_url,
                target_hint,
            } => crate::stub::ExecStubTarget::WindowsPe {
                trampoline,
                coordinator_url: coordinator_url.as_str(),
                target_hint: target_hint.as_deref(),
            },
        }
    }
}

fn resolve_exec_stub_target(config: &Config, target_triple: &str) -> Option<OwnedExecStubTarget> {
    #[cfg(windows)]
    {
        let coordinator_url = config.client.coordinator_url.as_str();
        if !crate::stub::is_valid_exec_stub_coordinator_url(coordinator_url) {
            tracing::debug!(
                coordinator_url = %coordinator_url,
                "coordinator_url is empty or contains whitespace/control chars for SHARDC_PE_STUB_V1; falling back to eager binary"
            );
            return None;
        }
        let trampoline = crate::stub::EMBEDDED_PE_TRAMPOLINE?;
        let worst_case_meta = crate::stub::ExecStubMetadata {
            digest: "0".repeat(64),
            size_bytes: u64::MAX,
            coordinator_url: coordinator_url.to_string(),
        };
        if let Err(err) = crate::stub::encode_pe_exec_stub_bytes(
            trampoline,
            &worst_case_meta,
            Some(target_triple),
        ) {
            tracing::debug!(
                error = %err,
                "worst-case SHARDC_PE_STUB_V1 size or metadata invalid; falling back to eager binary"
            );
            return None;
        }
        Some(OwnedExecStubTarget::WindowsPe {
            trampoline,
            coordinator_url: coordinator_url.to_string(),
            target_hint: Some(target_triple.to_string()),
        })
    }
    #[cfg(not(windows))]
    {
        let _ = target_triple;
        resolve_exec_stub_shebang_path(config).map(|shebang| OwnedExecStubTarget::UnixShebang {
            shebang,
            coordinator_url: config.client.coordinator_url.clone(),
        })
    }
}

/// Canonicalizes `path` if it exists; otherwise canonicalizes the nearest existing ancestor
/// and re-joins the remaining relative components, always stripping Windows `\\?\` verbatim
/// prefixes via `crate::platform::strip_verbatim_prefix` so Build #1 (before `emit_root`
/// exists) and Build #2 (after creation) always produce identical paths on macOS (`/var` ->
/// `/private/var`), symlinked workspaces, and Windows.
fn canonicalize_best_effort(path: &Path) -> PathBuf {
    if let Ok(canon) = crate::platform::canonicalize_clean(path) {
        return canon;
    }
    let normalized = lexical_normalize(path);
    let mut missing_suffix: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = normalized.as_path();
    while let Some(parent) = cur.parent() {
        let Some(name) = cur.file_name() else {
            break;
        };
        missing_suffix.push(name.to_os_string());
        if parent.as_os_str().is_empty() {
            if let Ok(mut canon) = crate::platform::canonicalize_clean(Path::new(".")) {
                for seg in missing_suffix.iter().rev() {
                    canon.push(seg);
                }
                return crate::platform::strip_verbatim_prefix(canon);
            }
            break;
        }
        if let Ok(mut canon) = crate::platform::canonicalize_clean(parent) {
            for seg in missing_suffix.iter().rev() {
                canon.push(seg);
            }
            return crate::platform::strip_verbatim_prefix(canon);
        }
        cur = parent;
    }
    crate::platform::strip_verbatim_prefix(normalized)
}

/// Derives the primary linked-binary `BinaryDeltaCandidate` and logical key for `rustc` args.
pub fn derive_primary_binary_delta_candidate(
    emit_root: &Path,
    crate_name: &str,
    remote_link_kind: RemoteLinkKind,
    target_triple: &str,
    normalized_args: &[String],
    omit_output_blobs: bool,
) -> Option<BinaryDeltaCandidate> {
    if omit_output_blobs
        || crate_name.is_empty()
        || crate_name.starts_with("build_script_")
        || matches!(
            remote_link_kind,
            RemoteLinkKind::None | RemoteLinkKind::ProcMacro
        )
    {
        return None;
    }

    let mut extra = String::new();
    let mut i = 0;
    while i < normalized_args.len() {
        let arg = normalized_args[i].as_str();
        if arg == "--" {
            break;
        }
        if arg == "-C" || arg == "--codegen" {
            if let Some(val) = normalized_args.get(i + 1).map(String::as_str) {
                if val == "--" {
                    break;
                }
                if let Some(ef) = val
                    .strip_prefix("extra-filename=")
                    .or_else(|| val.strip_prefix("extra_filename="))
                {
                    extra = ef.to_string();
                }
                i += 2;
                continue;
            }
            break;
        }
        if let Some(val) = arg
            .strip_prefix("-C")
            .filter(|s| !s.is_empty())
            .or_else(|| arg.strip_prefix("--codegen="))
            && let Some(ef) = val
                .strip_prefix("extra-filename=")
                .or_else(|| val.strip_prefix("extra_filename="))
        {
            extra = ef.to_string();
            i += 1;
            continue;
        }
        if is_known_two_arg_flag(arg) {
            if normalized_args.get(i + 1).is_some_and(|v| v == "--") {
                break;
            }
            i += 2;
            continue;
        }
        i += 1;
    }

    let (crate_type, file_name) = match remote_link_kind {
        RemoteLinkKind::Bin | RemoteLinkKind::Test => {
            let crate_type = if remote_link_kind == RemoteLinkKind::Bin {
                "bin"
            } else {
                "test"
            };
            let name = if target_triple.contains("-windows-") {
                format!("{crate_name}{extra}.exe")
            } else if crate::toolchain::is_self_contained_wasm_target(target_triple) {
                format!("{crate_name}{extra}.wasm")
            } else {
                format!("{crate_name}{extra}")
            };
            (crate_type, name)
        }
        RemoteLinkKind::Cdylib => {
            let name = if crate::toolchain::is_darwin_target(target_triple) {
                format!("lib{crate_name}{extra}.dylib")
            } else if target_triple.contains("-windows-") {
                format!("{crate_name}{extra}.dll")
            } else {
                format!("lib{crate_name}{extra}.so")
            };
            ("cdylib", name)
        }
        RemoteLinkKind::None | RemoteLinkKind::ProcMacro => return None,
    };

    let may_mutate_on_materialize = cfg!(target_os = "macos")
        && crate::toolchain::is_darwin_target(target_triple)
        && matches!(remote_link_kind, RemoteLinkKind::Bin | RemoteLinkKind::Test);

    let emit_dir = canonicalize_best_effort(emit_root);
    let emit_path = emit_dir.join(file_name);
    Some(BinaryDeltaCandidate {
        emit_path,
        logical_key: BinaryBaseLogicalKey {
            emit_dir,
            crate_name: crate_name.to_string(),
            crate_type: crate_type.to_string(),
            target_triple: target_triple.to_string(),
        },
        may_mutate_on_materialize,
    })
}

fn is_excluded_delta_base_path(path: &Path) -> bool {
    if path
        .components()
        .any(|c| c.as_os_str().to_string_lossy().ends_with(".dSYM"))
    {
        return true;
    }
    matches!(
        path.extension().and_then(|e| e.to_str()),
        Some("d" | "rlib" | "rmeta" | "o" | "bc" | "dwp" | "dwo" | "pdb" | "exp" | "lib" | "a")
    )
}

pub async fn run_wrap_with_env(
    config: &Config,
    rustc_path: &Path,
    args: &[String],
    cwd: &Path,
    client_env: &HashMap<String, String>,
) -> anyhow::Result<WrapOutput> {
    run_wrap_inner(config, rustc_path, args, cwd, client_env, false, false, None).await
}

pub async fn run_wrap_with_daemon(
    config: &Config,
    rustc_path: &Path,
    args: &[String],
    cwd: &Path,
    client_env: &HashMap<String, String>,
    daemon: Option<&DaemonClient>,
) -> anyhow::Result<WrapOutput> {
    run_wrap_inner(
        config,
        rustc_path,
        args,
        cwd,
        client_env,
        false,
        false,
        daemon,
    )
    .await
}

fn dag_context_from_classified(classified: &ClassifiedRemote) -> DagLocalContext {
    DagLocalContext {
        is_proc_macro_crate: classified.is_proc_macro_crate,
        json_artifacts_requested: classified.json_artifacts_requested,
        direct_extern_paths: classified
            .direct_externs
            .iter()
            .map(|e| e.path.clone())
            .collect(),
        out_dir: classified.client_out_dir.clone(),
        has_untracked_externs: false,
        cli_native_libs: classified.cli_native_libs.clone(),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_host_recipe_from_classified(
    classified: &ClassifiedRemote,
    toolchain: &ProbedToolchain,
    target_triple: &str,
    has_untracked_externs: bool,
    cwd: &Path,
    manifest_dir: Option<&Path>,
    out_dir_env: Option<&Path>,
    client_env: &HashMap<String, String>,
    config: &Config,
) -> Option<BuildRecipe> {
    let shadow_recipes_enabled = !toolchain.host_triple.contains("linux")
        || client_env.contains_key("SHARDC_ENABLE_SHADOW_RECIPES")
        || std::env::var_os("SHARDC_ENABLE_SHADOW_RECIPES").is_some();
    if target_triple != toolchain.host_triple
        || classified.crate_time_kind == CrateTimeKind::Test
        || !shadow_recipes_enabled
    {
        return None;
    }

    let direct_extern_crates: Vec<&str> = classified
        .direct_externs
        .iter()
        .map(|e| e.crate_name.as_str())
        .collect();
    let env_res = collect_normalized_env_with_options(
        client_env,
        manifest_dir,
        out_dir_env,
        &config.client.forward_env,
        &EnvDiscoveryOptions {
            input_rs: Some(&classified.input_rs_abs),
            direct_extern_crates: &direct_extern_crates,
            learned_keys: &[],
            auto_discovery: config.client.auto_env_discovery,
            preserve_manifest_env_paths: false,
            canonical_manifest_dir: None,
            ..Default::default()
        },
    );
    let normalized_env: Vec<(String, String)> = env_res
        .env_vars
        .into_iter()
        .map(|ev| (ev.key, ev.value))
        .collect();
    let mut direct_externs = Vec::with_capacity(classified.direct_externs.len());
    for ext in &classified.direct_externs {
        let filename = ext.path.file_name().and_then(|n| n.to_str())?;
        let info = crate::client::cache::inspect_dep_file_uncached(&ext.path).ok()?;
        direct_externs.push(RecipeExtern {
            arg_idx: ext.arg_idx,
            attached_eq: ext.attached_eq,
            prefix_with_eq: ext.prefix_with_eq.clone(),
            filename: filename.to_string(),
            digest: info.digest,
            artifact_kind: ArtifactKind::from_path(&ext.path),
        });
    }
    Some(BuildRecipe {
        version: BUILD_RECIPE_VERSION,
        crate_name: classified.crate_name.clone().unwrap_or_default(),
        is_proc_macro: classified.is_proc_macro_crate,
        host_triple: toolchain.host_triple.clone(),
        target_triple: target_triple.to_string(),
        rustc_release: toolchain.release.clone(),
        rustc_commit_hash: toolchain.commit_hash.clone(),
        rustc_commit_date: toolchain.commit_date.clone(),
        llvm_version: toolchain.llvm_version.clone(),
        normalized_args: classified.normalized_args.clone(),
        input_rs_abs: classified.input_rs_abs.clone(),
        input_rs_arg_idx: classified.input_rs_arg_idx,
        input_rs_is_relative: classified.input_rs_is_relative,
        manifest_dir: manifest_dir.map(Path::to_path_buf),
        cwd: cwd.to_path_buf(),
        out_dir_env: out_dir_env.map(Path::to_path_buf),
        normalized_env,
        direct_externs,
        cli_native_libs: classified.cli_native_libs.clone(),
        has_untracked_externs,
        has_native_search_dirs: !classified.native_search_dirs.is_empty()
            || !classified.external_native_search_dirs.is_empty()
            || !classified.external_framework_search_dirs.is_empty(),
    })
}

fn strip_clippy_lint_flags_from_recipe(recipe: &mut BuildRecipe) {
    let args = &recipe.normalized_args;
    let mut remove = vec![false; args.len()];
    let mut any_removed = false;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if matches!(
            arg,
            "-W" | "-A"
                | "-D"
                | "-F"
                | "--warn"
                | "--allow"
                | "--deny"
                | "--forbid"
                | "--force-warn"
        ) {
            if args.get(i + 1).is_some_and(|next| next.starts_with("clippy::")) {
                remove[i] = true;
                remove[i + 1] = true;
                any_removed = true;
            }
            i += 2;
            continue;
        }
        if (arg.starts_with("-W")
            || arg.starts_with("-A")
            || arg.starts_with("-D")
            || arg.starts_with("-F"))
            && arg.len() > 2
        {
            let rest = &arg[2..];
            let val = rest.strip_prefix('=').unwrap_or(rest);
            if val.starts_with("clippy::") {
                remove[i] = true;
                any_removed = true;
            }
            i += 1;
            continue;
        }
        if let Some(val) = arg
            .strip_prefix("--warn=")
            .or_else(|| arg.strip_prefix("--allow="))
            .or_else(|| arg.strip_prefix("--deny="))
            .or_else(|| arg.strip_prefix("--forbid="))
            .or_else(|| arg.strip_prefix("--force-warn="))
        {
            if val.starts_with("clippy::") {
                remove[i] = true;
                any_removed = true;
            }
            i += 1;
            continue;
        }
        if is_known_two_arg_flag(arg) {
            i += 2;
            continue;
        }
        i += 1;
    }

    if !any_removed {
        return;
    }

    let mut new_args = Vec::with_capacity(args.len());
    let mut old_to_new: Vec<Option<usize>> = Vec::with_capacity(args.len());
    for (old_idx, arg) in args.iter().enumerate() {
        if remove[old_idx] {
            old_to_new.push(None);
        } else {
            old_to_new.push(Some(new_args.len()));
            new_args.push(arg.clone());
        }
    }
    recipe.normalized_args = new_args;
    if let Some(Some(new_idx)) = old_to_new.get(recipe.input_rs_arg_idx).copied() {
        recipe.input_rs_arg_idx = new_idx;
    }
    for ext in &mut recipe.direct_externs {
        if let Some(Some(new_idx)) = old_to_new.get(ext.arg_idx).copied() {
            ext.arg_idx = new_idx;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_local_fallback_traced(
    config: &Config,
    rustc_path: &Path,
    args: &[String],
    cwd: &Path,
    client_env: &HashMap<String, String>,
    inherit_os_env: bool,
    stream_stdio: bool,
    dag_store: &DagStore,
    dag_ctx: Option<&DagLocalContext>,
    daemon: Option<&DaemonClient>,
    emitted_pipelined_metadata: Option<&EmittedPipelinedMetadata>,
    suppress_metadata_artifact_line: bool,
    crate_time_key: Option<&str>,
    local_reason: Option<&str>,
    host_build_recipe: Option<&BuildRecipe>,
    trace: Option<&mut TraceSession>,
) -> anyhow::Result<WrapOutput> {
    let exec_started = trace.is_some().then(Instant::now);
    let mut captured_telemetry_stderr = Vec::new();
    let res = run_local_with_dag(
        config,
        rustc_path,
        args,
        cwd,
        client_env,
        inherit_os_env,
        stream_stdio,
        dag_store,
        dag_ctx,
        daemon,
        emitted_pipelined_metadata,
        suppress_metadata_artifact_line,
        crate_time_key,
        trace.as_ref().map(|_| &mut captured_telemetry_stderr),
        local_reason,
        host_build_recipe,
        None,
    )
    .await;
    if let Some(t) = trace {
        if let Some(started) = exec_started {
            t.add_local_exec_ms(started.elapsed().as_millis() as u64);
        }
        if t.outcome() != "local_only" {
            let reason = t
                .fallback_reason()
                .unwrap_or("local_fallback")
                .to_string();
            t.set_fallback(reason);
        }
        if matches!(&res, Ok(out) if out.exit_code != 0) && !captured_telemetry_stderr.is_empty() {
            t.set_telemetry_stderr(captured_telemetry_stderr);
        }
    }
    res
}

#[allow(clippy::too_many_arguments)]
async fn run_shardable_or_local_fallback(
    shardable_fallback: Option<ClassifiedLocalLink>,
    fallback_dag_ctx: DagLocalContext,
    daemon: Option<&DaemonClient>,
    config: &Config,
    rustc_path: &Path,
    args: &[String],
    cwd: &Path,
    client_env: &HashMap<String, String>,
    inherit_os_env: bool,
    stream_stdio: bool,
    dag_store: &DagStore,
    manifest_dir: Option<&Path>,
    out_dir_env: Option<&Path>,
    emitted_pipelined_metadata: Option<&EmittedPipelinedMetadata>,
    suppress_metadata_artifact_line: bool,
    fallback_crate_time_key: Option<&str>,
    local_reason: Option<&str>,
    host_build_recipe: Option<&BuildRecipe>,
    mut trace: Option<&mut TraceSession>,
) -> anyhow::Result<WrapOutput> {
    let dag_ctx_opt = if fallback_dag_ctx.has_untracked_externs
        && !fallback_dag_ctx.is_proc_macro_crate
    {
        tracing::debug!("skipping local DAG recording for invocation with untracked externs");
        None
    } else {
        Some(&fallback_dag_ctx)
    };

    if let Some(local_link) = shardable_fallback
        && emitted_pipelined_metadata.is_none()
        && let Some(dc) = daemon
        && (crate::toolchain::driver_basename_matches(rustc_path, "rustc")
            || crate::toolchain::driver_basename_matches(rustc_path, "clippy-driver"))
    {
        let (toolchain, daemon_glibc) = match dc.probe_driver(rustc_path, cwd, client_env).await {
            Ok((Some(tc), glibc)) => (
                ProbedToolchain {
                    release: tc.release,
                    commit_hash: tc.commit_hash,
                    commit_date: tc.commit_date,
                    host_triple: tc.host_triple,
                    llvm_version: tc.llvm_version,
                    sysroot_rustc: Some(tc.sysroot_rustc),
                },
                glibc,
            ),
            Ok((None, _)) => {
                return run_local_fallback_traced(
                    config,
                    rustc_path,
                    args,
                    cwd,
                    client_env,
                    inherit_os_env,
                    stream_stdio,
                    dag_store,
                    dag_ctx_opt,
                    daemon,
                    emitted_pipelined_metadata,
                    suppress_metadata_artifact_line,
                    fallback_crate_time_key,
                    local_reason,
                    host_build_recipe,
                    trace,
                )
                .await;
            }
            Err(err) => {
                tracing::debug!(
                    error = %err,
                    "daemon ProbeDriver failed for ShardableLocalLink; falling back locally"
                );
                return run_local_fallback_traced(
                    config,
                    rustc_path,
                    args,
                    cwd,
                    client_env,
                    inherit_os_env,
                    stream_stdio,
                    dag_store,
                    dag_ctx_opt,
                    daemon,
                    emitted_pipelined_metadata,
                    suppress_metadata_artifact_line,
                    fallback_crate_time_key,
                    local_reason,
                    host_build_recipe,
                    trace,
                )
                .await;
            }
        };

        if let Some(t) = trace.as_deref_mut() {
            t.set_target_triple_if_missing(&toolchain.host_triple);
        }

        let target_triple = local_link
            .remote_shard
            .target_triple
            .clone()
            .unwrap_or_else(|| toolchain.host_triple.clone());
        let local_crate_time_key = local_link.remote_shard.crate_name.as_deref().map(|n| {
            crate_time_key(
                n,
                local_link.crate_time_kind,
                &local_link.remote_shard.opt_level,
                &target_triple,
                false,
            )
        });

        let mut shard_fallback_reason: Option<String> = None;
        if config.client.cgu_sharding
            && is_nightly_release(&toolchain.release)
            && let Some(ref sysroot_rustc) = toolchain.sysroot_rustc
        {
            match try_client_assembler_sharding(
                config,
                rustc_path,
                args,
                cwd,
                client_env,
                inherit_os_env,
                stream_stdio,
                dag_store,
                dag_ctx_opt,
                dc,
                &toolchain,
                sysroot_rustc,
                daemon_glibc,
                target_triple,
                manifest_dir,
                out_dir_env,
                out_dir_env.map(Path::to_path_buf),
                local_crate_time_key.as_deref(),
                local_link,
                &mut shard_fallback_reason,
                trace.as_deref_mut(),
            )
            .await
            {
                Ok(Some(out)) => return Ok(out),
                Ok(None) => {}
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "client-assembler sharding failed; falling back to local rustc"
                    );
                }
            }
        }
        if let (Some(t), Some(reason)) = (trace.as_deref_mut(), shard_fallback_reason.as_deref()) {
            if t.outcome() == "local_only" {
                t.set_outcome("local_only", Some(reason.to_string()));
            } else {
                t.set_fallback(reason);
            }
        }

        let effective_reason = shard_fallback_reason.as_deref().or(local_reason);
        return run_local_fallback_traced(
            config,
            rustc_path,
            args,
            cwd,
            client_env,
            inherit_os_env,
            stream_stdio,
            dag_store,
            dag_ctx_opt,
            daemon,
            emitted_pipelined_metadata,
            suppress_metadata_artifact_line,
            local_crate_time_key
                .as_deref()
                .or(fallback_crate_time_key),
            effective_reason,
            host_build_recipe,
            trace,
        )
        .await;
    }

    run_local_fallback_traced(
        config,
        rustc_path,
        args,
        cwd,
        client_env,
        inherit_os_env,
        stream_stdio,
        dag_store,
        dag_ctx_opt,
        daemon,
        emitted_pipelined_metadata,
        suppress_metadata_artifact_line,
        fallback_crate_time_key,
        local_reason,
        host_build_recipe,
        trace,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_wrap_inner(
    config: &Config,
    rustc_path: &Path,
    args: &[String],
    cwd: &Path,
    client_env: &HashMap<String, String>,
    inherit_os_env: bool,
    stream_stdio: bool,
    daemon: Option<&DaemonClient>,
) -> anyhow::Result<WrapOutput> {
    let mut trace = start_trace_session(config, args, cwd, client_env, daemon);
    let res = run_wrap_traced(
        config,
        rustc_path,
        args,
        cwd,
        client_env,
        inherit_os_env,
        stream_stdio,
        daemon,
        &mut trace,
    )
    .await;
    match res {
        Ok(out) => {
            let fast_probe = is_fast_probe_with_env(args, cwd, client_env);
            #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
            {
                let is_clippy =
                    crate::toolchain::driver_basename_matches(rustc_path, "clippy-driver");
                let manifest_dir = client_env
                    .get("CARGO_MANIFEST_DIR")
                    .filter(|s| !s.is_empty())
                    .map(|p| lexical_normalize(&cwd.join(p)));
                if !is_clippy
                    && !fast_probe
                    && out.exit_code == 0
                    && config.client.cache_build_scripts
                    && !config.client.no_cache
                    && !config.client.disable
                    && is_build_script_crate_name_in_args(args)
                    && let Some(ref manifest_dir) = manifest_dir
                {
                    let dag_store = crate::client::dag::DagStore::new(config.client_dag_dir());
                    maybe_install_build_script_trampoline(
                        daemon,
                        config,
                        rustc_path,
                        args,
                        cwd,
                        client_env,
                        inherit_os_env,
                        &dag_store,
                        manifest_dir,
                        None,
                    )
                    .await;
                }
            }
            finish_trace_and_upload_span(
                trace.take(),
                &out,
                config,
                cwd,
                client_env,
                daemon,
                fast_probe,
            )
            .await;
            Ok(out)
        }
        Err(err) => {
            if let Some(mut t) = trace.take() {
                t.set_outcome("error", Some(err.to_string()));
                t.finish_and_write(1);
            }
            Err(err)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RemoteLinkRouting {
    effective_linker_plugin_lto: bool,
    #[cfg(test)]
    want_local_dtlto_candidate: bool,
    allow_remote_link_fallback: bool,
    effective_leader_mode: ThinLtoLeaderMode,
    early_fallback_reason: Option<&'static str>,
}

fn compute_remote_link_routing(
    is_linux: bool,
    leader_mode: ThinLtoLeaderMode,
    remote_link_kind: RemoteLinkKind,
    remote_linker_plugin_lto: bool,
    stripped_linker_plugin_lto: bool,
    want_remote_link: bool,
) -> RemoteLinkRouting {
    let effective_linker_plugin_lto = remote_linker_plugin_lto || stripped_linker_plugin_lto;
    let want_local_dtlto_candidate = is_linux
        && leader_mode != ThinLtoLeaderMode::Remote
        && effective_linker_plugin_lto
        && matches!(
            remote_link_kind,
            RemoteLinkKind::Bin | RemoteLinkKind::Test | RemoteLinkKind::Cdylib
        );
    let allow_remote_link_fallback = want_remote_link
        && (!stripped_linker_plugin_lto
            || (is_linux
                && matches!(
                    remote_link_kind,
                    RemoteLinkKind::Bin | RemoteLinkKind::Test | RemoteLinkKind::Cdylib
                )));
    let effective_leader_mode =
        if !allow_remote_link_fallback && leader_mode == ThinLtoLeaderMode::Auto {
            ThinLtoLeaderMode::Local
        } else {
            leader_mode
        };
    let early_fallback_reason = if !allow_remote_link_fallback && !want_local_dtlto_candidate {
        Some(if want_remote_link && stripped_linker_plugin_lto {
            "stripped_linker_plugin_lto_local_only"
        } else {
            "remote_link_disabled"
        })
    } else {
        None
    };
    RemoteLinkRouting {
        effective_linker_plugin_lto,
        #[cfg(test)]
        want_local_dtlto_candidate,
        allow_remote_link_fallback,
        effective_leader_mode,
        early_fallback_reason,
    }
}

fn want_remote_link_for_classified(
    remote: &ClassifiedRemote,
    thin_target_enabled: bool,
) -> bool {
    match remote.remote_link_kind {
        RemoteLinkKind::ProcMacro => true,
        RemoteLinkKind::Bin => {
            thin_target_enabled
                || remote
                    .crate_name
                    .as_deref()
                    .is_some_and(|n| n.starts_with("build_script_"))
        }
        RemoteLinkKind::Test | RemoteLinkKind::Cdylib => thin_target_enabled,
        RemoteLinkKind::None => false,
    }
}

fn compute_linux_unpacked_emit_remap(
    is_metadata_only: bool,
    target_triple: &str,
    debuginfo_enabled: bool,
    split_debuginfo: Option<&str>,
    client_out_dir: &Path,
    cwd: &Path,
) -> Option<String> {
    if !is_metadata_only
        && target_triple.contains("linux")
        && debuginfo_enabled
        && split_debuginfo == Some("unpacked")
    {
        validated_linux_split_dwarf_emit_remap_target(client_out_dir, cwd)
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_wrap_traced(
    config: &Config,
    rustc_path: &Path,
    args: &[String],
    cwd: &Path,
    client_env: &HashMap<String, String>,
    inherit_os_env: bool,
    stream_stdio: bool,
    daemon: Option<&DaemonClient>,
    trace: &mut Option<TraceSession>,
) -> anyhow::Result<WrapOutput> {
    let dag_store = DagStore::new(config.client_dag_dir());
    let is_clippy = crate::toolchain::driver_basename_matches(rustc_path, "clippy-driver");
    if let Some(t) = trace.as_mut() {
        t.set_is_clippy(is_clippy);
    }

    if config.client.disable || is_fast_probe_with_env(args, cwd, client_env) {
        let local_reason = if config.client.disable {
            "disabled"
        } else {
            "fast_probe"
        };
        if let Some(t) = trace.as_mut() {
            if config.client.disable {
                t.set_outcome("disabled", Some("disabled".to_string()));
            } else {
                t.set_outcome("local_only", Some("fast_probe".to_string()));
            }
        }
        let exec_started = trace.is_some().then(Instant::now);
        let res = run_local_with_dag(
            config,
            rustc_path,
            args,
            cwd,
            client_env,
            inherit_os_env,
            stream_stdio,
            &dag_store,
            None,
            None,
            None,
            false,
            None,
            None,
            Some(local_reason),
            None,
            None,
        )
        .await;
        if let (Some(t), Some(started)) = (trace.as_mut(), exec_started) {
            t.add_local_exec_ms(started.elapsed().as_millis() as u64);
        }
        return res;
    }

    if let Some(target_dir) = resolve_thinlto_scope_target_dir(args, cwd, client_env) {
        let marker_res = if config.client.has_thinlto_rewrites()
            || target_dir.join(THINLTO_SCOPE_MARKER_FILE).exists()
        {
            check_or_write_thinlto_scope_marker(
                &target_dir,
                &config.client.thinlto_scope_fingerprint(),
            )
        } else if config.client.thinlto_scope == ThinLtoScope::WorkspaceLibs {
            check_or_write_default_thinlto_scope_marker(
                &target_dir,
                &config.client.thinlto_scope_fingerprint(),
            )
        } else {
            Ok(())
        };
        if let Err(err) = marker_res {
            if let Some(t) = trace.as_mut() {
                t.set_outcome("error", Some(err.to_string()));
            }
            return Ok(error_wrap_output(format!("{err:#}\n"), stream_stdio));
        }
        if let Err(err) = check_or_write_split_debuginfo_marker(
            &target_dir,
            config.client.split_debuginfo_marker_value(),
        ) {
            if let Some(t) = trace.as_mut() {
                t.set_outcome("error", Some(err.to_string()));
            }
            return Ok(error_wrap_output(format!("{err:#}\n"), stream_stdio));
        }
    }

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

    let original_had_linker_plugin_lto = crate::action_key::args_have_linker_plugin_lto(args);
    let scoped_args: Cow<'_, [String]> = match rewrite_thinlto_scope_args(
        args,
        &config.client,
        manifest_dir,
        client_env,
    ) {
        Some(rewritten) => Cow::Owned(rewritten),
        None => Cow::Borrowed(args),
    };
    let cgu_args: Cow<'_, [String]> = match rewrite_thinlto_codegen_units_args(
        &scoped_args,
        &config.client,
        manifest_dir,
    ) {
        Some(rewritten) => Cow::Owned(rewritten),
        None => scoped_args,
    };
    let split_debuginfo_args: Cow<'_, [String]> = match rewrite_split_debuginfo_args(
        &cgu_args,
        &config.client,
        cwd,
        crate::toolchain::driver_basename_matches(rustc_path, "rustc"),
        crate::toolchain::native_host_default_target_triple(),
        cfg!(target_os = "linux"),
        original_had_linker_plugin_lto,
    ) {
        Some(rewritten) => Cow::Owned(rewritten),
        None => cgu_args,
    };
    let args: &[String] = &split_debuginfo_args;
    let stripped_linker_plugin_lto = original_had_linker_plugin_lto
        && !crate::action_key::args_have_linker_plugin_lto(args);

    let thin_target_enabled = config.resolved_thin_target(false);

    let mut pre_probed_driver: Option<(ProbedToolchain, Option<Option<GlibcVersion>>)> = None;
    let mut classify_args: Cow<'_, [String]> = if args_contain_target_cpu_native(args) {
        match probe_driver_with_daemon_or_local(
            daemon,
            rustc_path,
            cwd,
            client_env,
            inherit_os_env,
        )
        .await
        {
            Ok(pair) => {
                let host_triple = pair.0.host_triple.clone();
                pre_probed_driver = Some(pair);
                if let Some(resolution) = probe_native_target_cpu_with_daemon_or_local(
                    daemon,
                    rustc_path,
                    cwd,
                    client_env,
                    inherit_os_env,
                )
                .await
                    && let Some(rewritten) =
                        rewrite_target_cpu_native_args(args, &host_triple, &resolution)
                {
                    Cow::Owned(rewritten)
                } else {
                    Cow::Borrowed(args)
                }
            }
            Err(_) => Cow::Borrowed(args),
        }
    } else {
        Cow::Borrowed(args)
    };
    if !should_keep_incremental_local(client_env)
        && let Some(stripped) = strip_incremental_codegen_args(&classify_args)
    {
        classify_args = Cow::Owned(stripped);
    }

    let rustc_sysroot = if !is_clippy && args_contain_link_arg_b(&classify_args, cwd) {
        if pre_probed_driver.is_none()
            && let Ok(pair) = probe_driver_with_daemon_or_local(
                daemon,
                rustc_path,
                cwd,
                client_env,
                inherit_os_env,
            )
            .await
        {
            pre_probed_driver = Some(pair);
        }
        if let Some((ref probed, _)) = pre_probed_driver {
            resolve_rustc_sysroot_from_probed_or_local(
                probed,
                rustc_path,
                cwd,
                client_env,
                inherit_os_env,
            )
            .await
        } else {
            None
        }
    } else {
        None
    };

    let classify_started = trace.is_some().then(Instant::now);
    let classification = classify_driver_args_for_host_with_sysroot(
        &classify_args,
        cwd,
        manifest_dir,
        out_dir_env,
        cargo_target_dir_env,
        &config.client.exclude_crates,
        crate::toolchain::native_host_default_target_triple(),
        is_clippy,
        rustc_sysroot.as_deref(),
    );
    if let (Some(t), Some(started)) = (trace.as_mut(), classify_started) {
        t.set_classify_ms(started.elapsed().as_millis() as u64);
    }

    let (
        classified,
        mut shardable_fallback,
        fallback_dag_ctx,
        is_remote_link,
        allow_remote_link_fallback,
        effective_leader_mode,
        effective_linker_plugin_lto,
    ) = match classification {
        Classification::RemoteEligible(c) => {
            let dag_ctx = dag_context_from_classified(&c);
            let lplto = c.linker_plugin_lto;
            (
                c,
                None,
                dag_ctx,
                false,
                true,
                config.client.thinlto_leader,
                lplto,
            )
        }
        Classification::RemoteLinkable {
            remote,
            shardable_fallback,
            dag_ctx,
        } => {
            let want_remote_link = want_remote_link_for_classified(&remote, thin_target_enabled);
            let routing = compute_remote_link_routing(
                cfg!(target_os = "linux"),
                config.client.thinlto_leader,
                remote.remote_link_kind,
                remote.linker_plugin_lto,
                stripped_linker_plugin_lto,
                want_remote_link,
            );
            if let Some(default_reason) = routing.early_fallback_reason {
                let (fallback_arg, reason) = if default_reason == "remote_link_disabled"
                    && remote.crate_time_kind == CrateTimeKind::Test
                    && let Some(key) =
                        detect_direct_manifest_env_macro_key(manifest_dir, &remote.input_rs_abs)
                {
                    tracing::debug!(
                        key,
                        "test crate uses compile-time manifest path env macro with remote linking disabled; falling back to unsharded local rustc"
                    );
                    (None, format!("test_manifest_env_dep:{key}"))
                } else {
                    (shardable_fallback, default_reason.to_string())
                };
                if let Some(t) = trace.as_mut() {
                    t.set_outcome("local_only", Some(reason.clone()));
                }
                return run_shardable_or_local_fallback(
                    fallback_arg,
                    dag_ctx,
                    daemon,
                    config,
                    rustc_path,
                    args,
                    cwd,
                    client_env,
                    inherit_os_env,
                    stream_stdio,
                    &dag_store,
                    manifest_dir,
                    out_dir_env,
                    None,
                    false,
                    None,
                    Some(&reason),
                    None,
                    trace.as_mut(),
                )
                .await;
            }
            (
                remote,
                shardable_fallback,
                dag_ctx,
                true,
                routing.allow_remote_link_fallback,
                routing.effective_leader_mode,
                routing.effective_linker_plugin_lto,
            )
        }
        Classification::ShardableLocalLink(local_link) => {
            let fallback_dag_ctx = local_link.dag_ctx.clone();
            if local_link.is_test_crate
                && let Some(key) = detect_direct_manifest_env_macro_key(
                    manifest_dir,
                    &local_link.remote_shard.input_rs_abs,
                )
            {
                let reason = format!("test_manifest_env_dep:{key}");
                tracing::debug!(
                    key,
                    "shardable test crate uses compile-time manifest path env macro; falling back to unsharded local rustc"
                );
                if let Some(t) = trace.as_mut() {
                    t.set_outcome("local_only", Some(reason.clone()));
                }
                return run_shardable_or_local_fallback(
                    None,
                    fallback_dag_ctx,
                    daemon,
                    config,
                    rustc_path,
                    args,
                    cwd,
                    client_env,
                    inherit_os_env,
                    stream_stdio,
                    &dag_store,
                    manifest_dir,
                    out_dir_env,
                    None,
                    false,
                    None,
                    Some(&reason),
                    None,
                    trace.as_mut(),
                )
                .await;
            }
            if let Some(t) = trace.as_mut() {
                t.set_outcome("local_only", Some("shardable_local_link".to_string()));
            }
            return run_shardable_or_local_fallback(
                Some(local_link),
                fallback_dag_ctx,
                daemon,
                config,
                rustc_path,
                args,
                cwd,
                client_env,
                inherit_os_env,
                stream_stdio,
                &dag_store,
                manifest_dir,
                out_dir_env,
                None,
                false,
                None,
                Some("shardable_local_link"),
                None,
                trace.as_mut(),
            )
            .await;
        }
        Classification::LocalOnly { reason, dag_ctx } => {
            tracing::debug!(reason, "rustc invocation classified as local-only");
            let clippy_host_recipe: Option<BuildRecipe> = if is_clippy
                && reason == "clippy linking invocation"
                && !config.client.disable
                && let Ok(mut expanded) = expand_response_files(&classify_args, cwd)
            {
                if expanded.first().is_some_and(|a| {
                    !a.is_empty()
                        && !a.starts_with('-')
                        && !a.starts_with('@')
                        && !a.ends_with(".rs")
                }) {
                    expanded.remove(0);
                }
                let default_target = crate::toolchain::native_host_default_target_triple();
                let reclass = classify_driver_args_for_host(
                    &expanded,
                    cwd,
                    manifest_dir,
                    out_dir_env,
                    cargo_target_dir_env,
                    &config.client.exclude_crates,
                    default_target,
                    false,
                );
                let classified_candidate = match reclass {
                    Classification::RemoteEligible(c) if !c.is_metadata_only => Some(c),
                    Classification::RemoteLinkable { remote: c, .. }
                        if c.remote_link_kind == RemoteLinkKind::ProcMacro =>
                    {
                        Some(c)
                    }
                    _ => None,
                };
                if let Some(c) = classified_candidate {
                    let probe_res = match pre_probed_driver.take() {
                        Some(pair) => Ok(pair),
                        None => {
                            probe_driver_with_daemon_or_local(
                                daemon,
                                rustc_path,
                                cwd,
                                client_env,
                                inherit_os_env,
                            )
                            .await
                        }
                    };
                    match probe_res {
                        Ok((toolchain, _)) => {
                            let target_triple =
                                c.target_triple.as_deref().unwrap_or(&toolchain.host_triple);
                            let mut recipe = build_host_recipe_from_classified(
                                &c,
                                &toolchain,
                                target_triple,
                                dag_ctx.has_untracked_externs,
                                cwd,
                                manifest_dir,
                                out_dir_env,
                                client_env,
                                config,
                            );
                            if let Some(ref mut r) = recipe {
                                strip_clippy_lint_flags_from_recipe(r);
                            }
                            recipe
                        }
                        Err(_) => None,
                    }
                } else {
                    None
                }
            } else {
                None
            };
            if let Some(t) = trace.as_mut() {
                t.set_outcome("local_only", Some(reason.to_string()));
            }
            let out = run_shardable_or_local_fallback(
                None,
                dag_ctx,
                daemon,
                config,
                rustc_path,
                args,
                cwd,
                client_env,
                inherit_os_env,
                stream_stdio,
                &dag_store,
                manifest_dir,
                out_dir_env,
                None,
                false,
                None,
                Some(reason),
                clippy_host_recipe.as_ref(),
                trace.as_mut(),
            )
            .await?;

            return Ok(out);
        }
    };

    if is_clippy {
        let clippy_fallback_reason: Option<&'static str> = if !config.client.remote_clippy {
            Some("remote_clippy_disabled")
        } else if client_env.contains_key("__CARGO_FIX_PLZ")
            || (inherit_os_env && std::env::var_os("__CARGO_FIX_PLZ").is_some())
        {
            Some("clippy_fix_local")
        } else if (inherit_os_env
            && std::env::var_os("CLIPPY_ARGS").is_some_and(|v| v.into_string().is_err()))
            || client_env
                .get("CLIPPY_ARGS")
                .is_some_and(|v| validate_clippy_args(v).is_err())
        {
            Some("unsupported_clippy_args")
        } else if (inherit_os_env
            && (std::env::var_os("CLIPPY_DISABLE_DOCS_LINKS")
                .is_some_and(|v| v.into_string().is_err())
                || std::env::var_os("CLIPPY_CONF_DIR")
                    .is_some_and(|v| v.into_string().is_err())))
            || client_env
                .get("CLIPPY_CONF_DIR")
                .is_some_and(String::is_empty)
            || client_env
                .get("CLIPPY_DISABLE_DOCS_LINKS")
                .is_some_and(|v| validate_clippy_disable_docs_links(v).is_err())
        {
            Some("unsupported_clippy_env")
        } else {
            None
        };
        if let Some(reason) = clippy_fallback_reason {
            if let Some(t) = trace.as_mut() {
                t.set_fallback(reason);
            }
            return run_shardable_or_local_fallback(
                shardable_fallback,
                fallback_dag_ctx,
                daemon,
                config,
                rustc_path,
                args,
                cwd,
                client_env,
                inherit_os_env,
                stream_stdio,
                &dag_store,
                manifest_dir,
                out_dir_env,
                None,
                false,
                None,
                Some(reason),
                None,
                trace.as_mut(),
            )
            .await;
        }
    }

    if let Some(t) = trace.as_mut() {
        t.set_debuginfo_enabled(classified.debuginfo_enabled);
    }

    let is_workspace_crate = detect_is_workspace_crate(manifest_dir, client_env);
    let real_manifest_mount_eligible =
        can_use_real_manifest_dir_mount(manifest_dir, client_env);
    let real_manifest_mount_any_crate_eligible =
        can_use_real_manifest_dir_mount_any_crate(manifest_dir, client_env);
    let real_out_dir_mount_eligible = can_use_real_out_dir_mount(out_dir_env, client_env);
    let is_test_crate = classified.crate_time_kind == CrateTimeKind::Test;
    let proactive_manifest_env_key = if is_workspace_crate || is_test_crate {
        detect_direct_manifest_env_macro_key(manifest_dir, &classified.input_rs_abs)
    } else {
        None
    };
    if is_test_crate && let Some(key) = proactive_manifest_env_key {
        // A --test reading CARGO_MANIFEST_DIR/PATH must never fall back to
        // client-assembler CGU sharding (which compiles shards at /__shardc__/src).
        shardable_fallback = None;
        if !real_manifest_mount_eligible {
            let reason = format!("test_manifest_env_dep:{key}");
            if let Some(t) = trace.as_mut() {
                t.set_outcome("local_only", Some(reason.clone()));
            }
            return run_shardable_or_local_fallback(
                None,
                fallback_dag_ctx,
                daemon,
                config,
                rustc_path,
                args,
                cwd,
                client_env,
                inherit_os_env,
                stream_stdio,
                &dag_store,
                manifest_dir,
                out_dir_env,
                None,
                false,
                None,
                Some(&reason),
                None,
                trace.as_mut(),
            )
            .await;
        }
    }

    if !crate::toolchain::driver_basename_matches(rustc_path, "rustc")
        && !crate::toolchain::driver_basename_matches(rustc_path, "clippy-driver")
    {
        let reason = "probe_driver_unsupported";
        if let Some(t) = trace.as_mut() {
            t.set_fallback(reason);
        }
        return run_shardable_or_local_fallback(
            None,
            fallback_dag_ctx,
            daemon,
            config,
            rustc_path,
            args,
            cwd,
            client_env,
            inherit_os_env,
            stream_stdio,
            &dag_store,
            manifest_dir,
            out_dir_env,
            None,
            false,
            None,
            Some(reason),
            None,
            trace.as_mut(),
        )
        .await;
    }

    let (toolchain, daemon_glibc) = match match pre_probed_driver.take() {
        Some(pair) => Ok(pair),
        None => {
            probe_driver_with_daemon_or_local(
                daemon,
                rustc_path,
                cwd,
                client_env,
                inherit_os_env,
            )
            .await
        }
    } {
        Ok(pair) => pair,
        Err(reason) => {
            if let Some(t) = trace.as_mut() {
                t.set_fallback(reason);
            }
            return run_shardable_or_local_fallback(
                shardable_fallback,
                fallback_dag_ctx,
                daemon,
                config,
                rustc_path,
                args,
                cwd,
                client_env,
                inherit_os_env,
                stream_stdio,
                &dag_store,
                manifest_dir,
                out_dir_env,
                None,
                false,
                None,
                Some(reason),
                None,
                trace.as_mut(),
            )
            .await;
        }
    };

    if let Some(t) = trace.as_mut() {
        t.set_target_triple_if_missing(&toolchain.host_triple);
    }

    let target_triple = classified
        .target_triple
        .clone()
        .unwrap_or_else(|| toolchain.host_triple.clone());

    let host_build_recipe: Option<BuildRecipe> = if !is_clippy {
        build_host_recipe_from_classified(
            &classified,
            &toolchain,
            &target_triple,
            fallback_dag_ctx.has_untracked_externs,
            cwd,
            manifest_dir,
            out_dir_env,
            client_env,
            config,
        )
    } else {
        None
    };

    if !is_split_debuginfo_remote_supported(
        classified.split_debuginfo.as_deref(),
        &target_triple,
        classified.is_metadata_only,
        true,
    ) {
        tracing::debug!(
            split_debuginfo = ?classified.split_debuginfo,
            %target_triple,
            is_metadata_only = classified.is_metadata_only,
            "split-debuginfo mode unsupported for remote target; falling back locally"
        );
        if let Some(t) = trace.as_mut() {
            t.set_fallback("unsupported_split_debuginfo");
        }
        return run_shardable_or_local_fallback(
            shardable_fallback,
            fallback_dag_ctx,
            daemon,
            config,
            rustc_path,
            args,
            cwd,
            client_env,
            inherit_os_env,
            stream_stdio,
            &dag_store,
            manifest_dir,
            out_dir_env,
            None,
            false,
            None,
            Some("unsupported_split_debuginfo"),
            host_build_recipe.as_ref(),
            trace.as_mut(),
        )
        .await;
    }

    let daemon_caps: Option<ClusterCapabilities> = if let Some(dc) = daemon {
        dc.cluster_capabilities(&config.client.coordinator_url)
            .await
            .ok()
            .flatten()
    } else {
        None
    };
    if is_clippy
        && let Some(caps) = daemon_caps.as_ref()
        && !caps.has_clippy_worker
        && !caps.has_auto_install_worker
    {
        tracing::debug!("cluster has no clippy-capable or auto-install worker; falling back locally");
        if let Some(t) = trace.as_mut() {
            t.set_fallback("no_clippy_worker");
        }
        return run_shardable_or_local_fallback(
            shardable_fallback,
            fallback_dag_ctx,
            daemon,
            config,
            rustc_path,
            args,
            cwd,
            client_env,
            inherit_os_env,
            stream_stdio,
            &dag_store,
            manifest_dir,
            out_dir_env,
            None,
            false,
            None,
            Some("no_clippy_worker"),
            host_build_recipe.as_ref(),
            trace.as_mut(),
        )
        .await;
    }
    let client_glibc = match daemon_glibc {
        Some(g) => g,
        None => detect_glibc_version(),
    };
    let has_darwin_dsymutil_worker = daemon_caps
        .as_ref()
        .map_or(daemon.is_none(), |c| c.has_darwin_dsymutil_worker);
    if is_remote_link
        && let Err(reason) = is_remote_link_target_eligible(
            &toolchain.host_triple,
            &target_triple,
            client_glibc,
            classified.remote_link_kind,
            classified.debuginfo_enabled,
            classified.split_debuginfo.as_deref(),
            has_darwin_dsymutil_worker,
            effective_linker_plugin_lto,
        )
    {
        tracing::debug!(
            host_triple = %toolchain.host_triple,
            %target_triple,
            ?client_glibc,
            remote_link_kind = ?classified.remote_link_kind,
            debuginfo_enabled = classified.debuginfo_enabled,
            reason,
            "target not eligible for remote linking; falling back"
        );
        if let Some(t) = trace.as_mut() {
            t.set_fallback(reason);
        }
        return run_shardable_or_local_fallback(
            shardable_fallback,
            fallback_dag_ctx,
            daemon,
            config,
            rustc_path,
            args,
            cwd,
            client_env,
            inherit_os_env,
            stream_stdio,
            &dag_store,
            manifest_dir,
            out_dir_env,
            None,
            false,
            None,
            Some(reason),
            host_build_recipe.as_ref(),
            trace.as_mut(),
        )
        .await;
    }

    let min_macos_version_override: Option<String> =
        if crate::toolchain::is_darwin_target(&target_triple) {
            client_env
                .get("MACOSX_DEPLOYMENT_TARGET")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        } else {
            None
        };

    let prefer_rmeta = !is_remote_link;
    let resolved_deps_opt = resolve_transitive_deps(
        &dag_store,
        daemon,
        &classified.direct_externs,
        &classified.dep_search_dirs,
        prefer_rmeta,
    )
    .await;
    let Some(mut resolved_deps) = resolved_deps_opt else {
        tracing::debug!("transitive DAG closure incomplete; falling back to local rustc");
        if let Some(t) = trace.as_mut() {
            t.set_fallback("dag_closure_incomplete");
        }
        return run_shardable_or_local_fallback(
            shardable_fallback,
            fallback_dag_ctx,
            daemon,
            config,
            rustc_path,
            args,
            cwd,
            client_env,
            inherit_os_env,
            stream_stdio,
            &dag_store,
            manifest_dir,
            out_dir_env,
            None,
            false,
            None,
            Some("dag_closure_incomplete"),
            host_build_recipe.as_ref(),
            trace.as_mut(),
        )
        .await;
    };

    if resolved_deps.has_so_inputs && has_non_portable_local_so_dep(&resolved_deps.files) {
        if let Some(t) = trace.as_mut() {
            t.set_fallback("non_portable_local_so_dep");
        }
        return run_shardable_or_local_fallback(
            None,
            fallback_dag_ctx,
            daemon,
            config,
            rustc_path,
            args,
            cwd,
            client_env,
            inherit_os_env,
            stream_stdio,
            &dag_store,
            manifest_dir,
            out_dir_env,
            None,
            false,
            None,
            Some("non_portable_local_so_dep"),
            host_build_recipe.as_ref(),
            trace.as_mut(),
        )
        .await;
    }

    let dag_native_libs = filter_native_libs_for_dag_record(
        &classified.cli_native_libs,
        classified.is_proc_macro_crate,
    );
    let proactive_libs = build_proactive_external_lib_requests(
        &classified.cli_native_libs,
        &resolved_deps.native_libs,
    );
    let (needs_external_sysroot, proc_macro_has_external_dylib) =
        compute_needs_external_sysroot(&classified, &proactive_libs, &target_triple);
    if is_remote_link && proc_macro_has_external_dylib {
        tracing::debug!(
            "proc-macro crate has external dynamic library dependency; falling back locally"
        );
        if let Some(t) = trace.as_mut() {
            t.set_fallback("proc_macro_external_dylib");
        }
        return run_shardable_or_local_fallback(
            shardable_fallback,
            fallback_dag_ctx,
            daemon,
            config,
            rustc_path,
            args,
            cwd,
            client_env,
            inherit_os_env,
            stream_stdio,
            &dag_store,
            manifest_dir,
            out_dir_env,
            None,
            false,
            None,
            Some("proc_macro_external_dylib"),
            host_build_recipe.as_ref(),
            trace.as_mut(),
        )
        .await;
    }

    let mut effective_host_triple = toolchain.host_triple.clone();
    let mut shadow_so_to_macos: HashMap<String, String> = HashMap::new();
    let mut shadow_worker_host: Option<String> = None;
    let mut shadow_fallback_reason: Option<String> = None;

    let shadow_proc_macros_disabled = client_env
        .get("SHARDC_DISABLE_SHADOW_PROC_MACROS")
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));

    if resolved_deps.has_dylib_inputs && shadow_proc_macros_disabled {
        tracing::debug!(
            "SHARDC_DISABLE_SHADOW_PROC_MACROS set; skipping shadow proc-macro substitution"
        );
        shadow_fallback_reason = Some("shadow_proc_macro_disabled".to_string());
    } else if resolved_deps.has_dylib_inputs
        && (!is_remote_link
            || ((crate::toolchain::is_darwin_target(&target_triple)
                || crate::toolchain::is_windows_msvc_target(&target_triple)
                || crate::toolchain::is_self_contained_wasm_target(&target_triple))
                && !classified.is_proc_macro_crate))
        && let Some(dc) = daemon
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
                &target_triple,
                is_remote_link && crate::toolchain::is_darwin_target(&target_triple),
                is_remote_link && crate::toolchain::is_windows_msvc_target(&target_triple),
                is_remote_link
                    && crate::toolchain::is_darwin_target(&target_triple)
                    && classified.debuginfo_enabled,
                is_remote_link
                    && crate::toolchain::is_self_contained_wasm_target(&target_triple),
                is_clippy,
                false,
            )
            .await
    {
        let shadow_ctx = ShadowResolveContext {
            config,
            daemon: dc,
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
                            "shadow dependency substitution failed; falling back locally"
                        );
                        shadow_fallback_reason = Some(format!("shadow_proc_macro:{reason}"));
                    }
                }
            }
            Err(reason) => {
                tracing::debug!(
                    reason,
                    "shadow proc-macro resolution failed; falling back locally"
                );
                shadow_fallback_reason = Some(format!("shadow_proc_macro:{reason}"));
            }
        }
    }

    let is_shadow_tainted = !shadow_so_to_macos.is_empty() || resolved_deps.has_shadow_tainted_inputs;
    let shadow_taint_record = if is_shadow_tainted && !is_remote_link {
        let raw_args = expand_response_files(args, cwd).unwrap_or_else(|_| args.to_vec());
        let mut filtered_env_map: HashMap<String, String> = if inherit_os_env {
            let mut m: HashMap<String, String> = std::env::vars().collect();
            for (k, v) in client_env {
                m.insert(k.clone(), v.clone());
            }
            m
        } else {
            client_env.clone()
        };
        for excluded in [
            "SHARDC_AUTH_TOKEN",
            "RUSTC_WRAPPER",
            "RUSTC_WORKSPACE_WRAPPER",
            "MAKEFLAGS",
            "CARGO_MAKEFLAGS",
            "MFLAGS",
        ] {
            filtered_env_map.remove(excluded);
        }
        let mut filtered_env: Vec<(String, String)> = filtered_env_map.into_iter().collect();
        filtered_env.sort_by(|a, b| a.0.cmp(&b.0));
        let emit_root = lexical_normalize(&classified.client_out_dir);
        Some(ShadowTaintRecord {
            version: SHADOW_TAINT_RECORD_VERSION,
            crate_name: classified
                .crate_name
                .clone()
                .unwrap_or_else(|| "unknown".to_string()),
            rustc_path: rustc_path.to_path_buf(),
            raw_args,
            cwd: cwd.to_path_buf(),
            emit_root,
            client_env: filtered_env,
        })
    } else {
        None
    };

    let min_worker_glibc = if resolved_deps.has_so_inputs {
        let Some(g) = resolved_deps.min_worker_glibc(client_glibc) else {
            tracing::debug!("proc-macro .so inputs require glibc detection; falling back locally");
            if let Some(t) = trace.as_mut() {
                t.set_fallback("missing_client_glibc");
            }
            return run_shardable_or_local_fallback(
                shardable_fallback,
                fallback_dag_ctx,
                daemon,
                config,
                rustc_path,
                args,
                cwd,
                client_env,
                inherit_os_env,
                stream_stdio,
                &dag_store,
                manifest_dir,
                out_dir_env,
                None,
                false,
                None,
                Some("missing_client_glibc"),
                host_build_recipe.as_ref(),
                trace.as_mut(),
            )
            .await;
        };
        Some(g)
    } else {
        None
    };

    if resolved_deps.has_host_dylib_inputs()
        && let Some(dc) = daemon
        && matches!(
            dc.has_matching_host_worker(&config.client.coordinator_url, &effective_host_triple)
                .await,
            Ok(Some(false))
        )
    {
        tracing::debug!(
            host_triple = %effective_host_triple,
            "proc-macro host-dylib input has no matching-host online worker; short-circuiting locally"
        );
        let fallback_reason = shadow_fallback_reason
            .as_deref()
            .unwrap_or("no_matching_host_worker");
        if let Some(t) = trace.as_mut() {
            t.set_fallback(fallback_reason);
        }
        return run_shardable_or_local_fallback(
            shardable_fallback,
            fallback_dag_ctx,
            daemon,
            config,
            rustc_path,
            args,
            cwd,
            client_env,
            inherit_os_env,
            stream_stdio,
            &dag_store,
            manifest_dir,
            out_dir_env,
            None,
            false,
            None,
            Some(fallback_reason),
            host_build_recipe.as_ref(),
            trace.as_mut(),
        )
        .await;
    }

    let in_target_native_dirs: Vec<PathBuf> = classified
        .native_search_dirs
        .iter()
        .map(|d| d.path.clone())
        .collect();

    let daemon_can_mount_real_manifest = daemon_caps
        .as_ref()
        .is_some_and(|c| real_manifest_mount_eligible && c.has_manifest_dir_mount_worker);
    let daemon_can_mount_real_manifest_any_crate = daemon_caps
        .as_ref()
        .is_some_and(|c| real_manifest_mount_any_crate_eligible && c.has_manifest_dir_mount_worker);
    let daemon_can_mount_real_out_dir = daemon_caps
        .as_ref()
        .is_some_and(|c| real_out_dir_mount_eligible && c.has_out_dir_mount_worker);
    if daemon.is_some()
        && let Some(key) = proactive_manifest_env_key
        && is_test_crate
        && !daemon_can_mount_real_manifest
    {
        // No mount-capable worker online: preserve existing --test local_only
        // fallback BEFORE sysroot setup / remote-link capability selection.
        let reason = format!("test_manifest_env_dep:{key}");
        if let Some(t) = trace.as_mut() {
            t.set_outcome("local_only", Some(reason.clone()));
        }
        return run_shardable_or_local_fallback(
            None,
            fallback_dag_ctx,
            daemon,
            config,
            rustc_path,
            args,
            cwd,
            client_env,
            inherit_os_env,
            stream_stdio,
            &dag_store,
            manifest_dir,
            out_dir_env,
            None,
            false,
            None,
            Some(&reason),
            host_build_recipe.as_ref(),
            trace.as_mut(),
        )
        .await;
    }

    if is_remote_link && effective_leader_mode != ThinLtoLeaderMode::Remote {
        let effective_caps: Option<ClusterCapabilities> = if daemon.is_some() {
            daemon_caps.clone()
        } else if !classified.is_proc_macro_crate && effective_linker_plugin_lto {
            match connect_coordinator_channel(config, Duration::from_secs(5)).await {
                Ok(channel) => {
                    let mut exec_client = ExecutionServiceClient::new(channel)
                        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
                    match tokio::time::timeout(
                        Duration::from_secs(5),
                        exec_client.get_cluster_status(GetClusterStatusRequest { host_triple: None }),
                    )
                    .await
                    {
                        Ok(Ok(resp)) => Some(ClusterCapabilities::from_status(&resp.into_inner())),
                        Ok(Err(err)) => {
                            tracing::debug!(
                                error = %err,
                                "non-daemon GetClusterStatus failed for local-leader DTLTO check"
                            );
                            None
                        }
                        Err(_) => {
                            tracing::debug!(
                                "non-daemon GetClusterStatus timed out for local-leader DTLTO check"
                            );
                            None
                        }
                    }
                }
                Err(err) => {
                    tracing::debug!(
                        error = %err,
                        "failed connecting coordinator channel for non-daemon local-leader DTLTO check"
                    );
                    None
                }
            }
        } else {
            None
        };

        let linux_split_debuginfo_unpacked = target_triple.contains("linux")
            && classified.debuginfo_enabled
            && classified.split_debuginfo.as_deref() == Some("unpacked");
        match decide_local_dtlto_leader(
            effective_leader_mode,
            cfg!(target_os = "linux"),
            is_remote_link,
            classified.is_proc_macro_crate,
            effective_linker_plugin_lto,
            linux_split_debuginfo_unpacked,
            &toolchain.host_triple,
            &target_triple,
            &toolchain.llvm_version,
            resolved_deps.has_stub_inputs(),
            effective_caps.as_ref(),
        ) {
            LocalDtltoDecision::UseRemoteLeader(reason) => {
                if !allow_remote_link_fallback {
                    if let Some(t) = trace.as_mut() {
                        t.set_outcome("local_only", Some(reason.to_string()));
                    }
                    return run_shardable_or_local_fallback(
                        shardable_fallback,
                        fallback_dag_ctx,
                        daemon,
                        config,
                        rustc_path,
                        args,
                        cwd,
                        client_env,
                        inherit_os_env,
                        stream_stdio,
                        &dag_store,
                        manifest_dir,
                        out_dir_env,
                        None,
                        false,
                        None,
                        Some(reason),
                        host_build_recipe.as_ref(),
                        trace.as_mut(),
                    )
                    .await;
                }
                tracing::debug!(reason, "declined local-leader DTLTO; using remote leader");
            }
            LocalDtltoDecision::UseLocalLeader { hydrate_stubs } => {
                tracing::debug!(hydrate_stubs, "selected local-leader DTLTO");
                let local_reason = if hydrate_stubs {
                    "local_dtlto_leader_hydrate"
                } else {
                    "local_dtlto_leader"
                };

                #[cfg(target_os = "linux")]
                {
                    let mut fallback_reason: Option<&'static str> = None;
                    let host_sysroot = if let Some(s) = rustc_sysroot.clone() {
                        Some(s)
                    } else {
                        resolve_rustc_sysroot_from_probed_or_local(
                            &toolchain,
                            rustc_path,
                            cwd,
                            client_env,
                            inherit_os_env,
                        )
                        .await
                    };
                    let prereqs_res = match host_sysroot {
                        Some(ref sysroot) => {
                            let llvm_major =
                                crate::dtlto_validate::parse_llvm_major(&toolchain.llvm_version);
                            probe_local_dtlto_prereqs(sysroot, &toolchain.host_triple, llvm_major)
                        }
                        None => Err("local_dtlto_missing_sysroot"),
                    };
                    let bridge_opt = match prereqs_res {
                        Ok(prereqs) => {
                            let mut precomputed_rlib_digests: HashMap<PathBuf, String> =
                                HashMap::new();
                            for dep in &resolved_deps.files {
                                if !dep.is_stub
                                    && dep
                                        .local_path
                                        .extension()
                                        .and_then(|e| e.to_str())
                                        .is_some_and(|e| e.eq_ignore_ascii_case("rlib"))
                                {
                                    let canon = fs::canonicalize(&dep.local_path)
                                        .unwrap_or_else(|_| dep.local_path.clone());
                                    precomputed_rlib_digests.insert(canon, dep.digest.clone());
                                }
                            }
                            let rlib_cache_dir = if config.data_dir.is_some() {
                                config.resolved_data_dir().join("client")
                            } else {
                                client_env
                                    .get("XDG_CACHE_HOME")
                                    .filter(|s| !s.is_empty())
                                    .map(PathBuf::from)
                                    .or_else(|| {
                                        inherit_os_env
                                            .then(|| std::env::var("XDG_CACHE_HOME").ok())
                                            .flatten()
                                            .filter(|s| !s.is_empty())
                                            .map(PathBuf::from)
                                    })
                                    .or_else(dirs::cache_dir)
                                    .map(|c| c.join("shardc").join("client"))
                                    .unwrap_or_else(|| {
                                        std::env::temp_dir().join("shardc-client-cache")
                                    })
                            };
                            let session_cfg = LocalDtltoSessionConfig {
                                config: config.clone(),
                                prereqs,
                                target_triple: target_triple.clone(),
                                llvm_major: crate::dtlto_validate::parse_llvm_major(
                                    &toolchain.llvm_version,
                                ),
                                precomputed_rlib_digests,
                                rlib_cache_dir,
                            };
                            match ActiveLocalDtltoBridge::start(session_cfg).await {
                                Ok(bridge) => Some(bridge),
                                Err(err) => {
                                    tracing::warn!(
                                        error = %err,
                                        "failed starting local-leader DTLTO bridge; falling back"
                                    );
                                    fallback_reason = Some("local_dtlto_bridge_error");
                                    None
                                }
                            }
                        }
                        Err(reason) => {
                            if config.client.thinlto_leader == ThinLtoLeaderMode::Local {
                                tracing::warn!(
                                    reason,
                                    "local-leader DTLTO prerequisites unavailable; falling back"
                                );
                            } else {
                                tracing::debug!(
                                    reason,
                                    "local-leader DTLTO prerequisites unavailable; falling back"
                                );
                            }
                            fallback_reason = Some(reason);
                            None
                        }
                    };

                    if let Some(bridge) = bridge_opt {
                        let dag_ctx_opt = if fallback_dag_ctx.has_untracked_externs
                            && !fallback_dag_ctx.is_proc_macro_crate
                        {
                            None
                        } else {
                            Some(&fallback_dag_ctx)
                        };
                        let exec_started = trace.is_some().then(Instant::now);
                        let mut captured_telemetry_stderr = Vec::new();
                        let local_res = run_local_with_dag(
                            config,
                            rustc_path,
                            args,
                            cwd,
                            client_env,
                            inherit_os_env,
                            stream_stdio,
                            &dag_store,
                            dag_ctx_opt,
                            daemon,
                            None,
                            false,
                            None,
                            trace.as_ref().map(|_| &mut captured_telemetry_stderr),
                            Some(local_reason),
                            host_build_recipe.as_ref(),
                            Some(&bridge),
                        )
                        .await;
                        let dtlto_telemetry = bridge.shutdown().await;
                        if let Some(t) = trace.as_mut() {
                            if let Some(started) = exec_started {
                                t.add_local_exec_ms(started.elapsed().as_millis() as u64);
                            }
                            t.set_link_mode(Some("local_dtlto_leader"));
                            if let Some(dt) = dtlto_telemetry.clone() {
                                t.merge_remote_stats(&crate::client::trace::RemoteTraceStats {
                                    dtlto_telemetry: Some(dt),
                                    ..Default::default()
                                });
                            }
                            if dtlto_telemetry
                                .as_ref()
                                .is_some_and(|dt| dt.jobs > 0 && dt.fallback_reason.is_empty())
                            {
                                t.set_outcome("remote_miss", None);
                            } else {
                                t.set_outcome(
                                    "local_only",
                                    dtlto_telemetry.and_then(|dt| {
                                        (!dt.fallback_reason.is_empty())
                                            .then_some(dt.fallback_reason)
                                    }),
                                );
                            }
                            if matches!(&local_res, Ok(out) if out.exit_code != 0)
                                && !captured_telemetry_stderr.is_empty()
                            {
                                t.set_telemetry_stderr(captured_telemetry_stderr);
                            }
                        }
                        return local_res;
                    }

                    if !allow_remote_link_fallback {
                        let reason = fallback_reason.unwrap_or("local_dtlto_unavailable");
                        if let Some(t) = trace.as_mut() {
                            t.set_outcome("local_only", Some(reason.to_string()));
                        }
                        return run_shardable_or_local_fallback(
                            shardable_fallback,
                            fallback_dag_ctx,
                            daemon,
                            config,
                            rustc_path,
                            args,
                            cwd,
                            client_env,
                            inherit_os_env,
                            stream_stdio,
                            &dag_store,
                            manifest_dir,
                            out_dir_env,
                            None,
                            false,
                            None,
                            Some(reason),
                            host_build_recipe.as_ref(),
                            trace.as_mut(),
                        )
                        .await;
                    }
                }

                #[cfg(not(target_os = "linux"))]
                {
                    let _ = local_reason;
                }
            }
        }
    }

    let (base_sysroot_meta, selected_link_mode) = if is_remote_link
        && let Some(dc) = daemon
    {
        let sysroot_req = DaemonSysrootRequest {
            daemon: dc,
            caps: daemon_caps.as_ref(),
            client_glibc,
            is_proc_macro_crate: classified.is_proc_macro_crate,
            target_triple: &target_triple,
            external_native_search_dirs: &classified.external_native_search_dirs,
            external_framework_search_dirs: &classified.external_framework_search_dirs,
            in_target_native_dirs: &in_target_native_dirs,
            needs_external_sysroot,
            requires_bundled_rust_lld: classified.linker_plugin_lto || stripped_linker_plugin_lto,
            proactive_libs: &proactive_libs,
            max_external_static_bytes: config.client.thin_target_max_external_static_bytes,
            min_macos_version_override: min_macos_version_override.as_deref(),
        };
        let Some(prepared) = prepare_daemon_remote_link_sysroot(&sysroot_req).await else {
            if let Some(t) = trace.as_mut() {
                t.set_fallback("no_compatible_link_worker");
            }
            return run_shardable_or_local_fallback(
                shardable_fallback,
                fallback_dag_ctx,
                daemon,
                config,
                rustc_path,
                args,
                cwd,
                client_env,
                inherit_os_env,
                stream_stdio,
                &dag_store,
                manifest_dir,
                out_dir_env,
                None,
                false,
                None,
                Some("no_compatible_link_worker"),
                host_build_recipe.as_ref(),
                trace.as_mut(),
            )
            .await;
        };
        (prepared.base_sysroot_meta, Some(prepared.link_mode))
    } else {
        (None, None)
    };

    let mut base_normalized_args = classified.normalized_args.clone();
    if !rewrite_direct_extern_args(
        &mut base_normalized_args,
        &classified.direct_externs,
        &resolved_deps.direct_extern_canonical,
    ) {
        if let Some(t) = trace.as_mut() {
            t.set_fallback("missing_direct_extern_canonical");
        }
        return run_shardable_or_local_fallback(
            shardable_fallback,
            fallback_dag_ctx,
            daemon,
            config,
            rustc_path,
            args,
            cwd,
            client_env,
            inherit_os_env,
            stream_stdio,
            &dag_store,
            manifest_dir,
            out_dir_env,
            None,
            false,
            None,
            Some("missing_direct_extern_canonical"),
            host_build_recipe.as_ref(),
            trace.as_mut(),
        )
        .await;
    }

    let extra_dep_args = build_extra_dep_args(&resolved_deps.extra_dep_dirs);

    let direct_extern_crates: Vec<&str> = classified
        .direct_externs
        .iter()
        .map(|e| e.crate_name.as_str())
        .collect();
    let learned_env_key = crate_learned_env_key(
        manifest_dir,
        &classified.input_rs_abs,
        classified.crate_name.as_deref(),
        classified.crate_time_kind,
    );
    let mut learned_keys = if let Some(dc) = daemon {
        dc.get_learned_env(&learned_env_key)
            .await
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let learned_manifest_env = learned_keys
        .iter()
        .any(|k| k == "CARGO_MANIFEST_DIR" || k == "CARGO_MANIFEST_PATH");
    let learned_out_dir_env = learned_keys.iter().any(|k| k == "OUT_DIR");
    let mut preserve_manifest_env_paths = daemon.is_some()
        && ((daemon_can_mount_real_manifest && proactive_manifest_env_key.is_some())
            || (daemon_can_mount_real_manifest_any_crate && learned_manifest_env));
    let mut preserve_out_dir_env_path = daemon.is_some()
        && daemon_can_mount_real_out_dir
        && learned_out_dir_env
        && !(preserve_manifest_env_paths
            && real_manifest_and_out_dir_mounts_overlap(manifest_dir, out_dir_env));
    let daemon_has_ws_layout_worker = daemon_caps
        .as_ref()
        .is_some_and(|c| c.has_workspace_layout_worker);
    let active_ws_rel_for = |client_src_root: &Path,
                             preserve_manifest: bool,
                             has_ws_worker: bool|
     -> Option<String> {
        if preserve_manifest
            || !has_ws_worker
            || classified.has_user_src_remap
            || !is_workspace_crate
        {
            return None;
        }
        workspace_relative_subdir(
            manifest_dir,
            classified.input_rs_is_relative,
            client_src_root,
            cwd,
        )
    };
    let initial_ws_rel = if daemon.is_some() {
        active_ws_rel_for(
            manifest_dir.unwrap_or(cwd),
            preserve_manifest_env_paths,
            daemon_has_ws_layout_worker,
        )
    } else {
        None
    };
    let (canonical_clippy_conf_dir, clippy_conf_root, clippy_conf_external) = if is_clippy {
        match discover_clippy_config(
            manifest_dir,
            cwd,
            client_env,
            config.client.max_source_bytes,
        ) {
            Ok(ClippyConfigSource::None) => (None, None, None),
            Ok(ClippyConfigSource::EmptyOverride) => {
                (Some("/__shardc__/clippy_conf"), None, None)
            }
            Ok(ClippyConfigSource::InSrcDir) => (Some("/__shardc__/src"), None, None),
            Ok(ClippyConfigSource::External {
                host_dir,
                canonical_path,
                digest,
                bytes,
                source_path,
            }) => (
                Some("/__shardc__/clippy_conf"),
                Some(host_dir),
                Some((canonical_path, digest, bytes, source_path)),
            ),
            Err(err) => {
                tracing::debug!(error = %err, "clippy config discovery failed; falling back locally");
                if let Some(t) = trace.as_mut() {
                    t.set_fallback("clippy_conf_error");
                }
                return run_shardable_or_local_fallback(
                    shardable_fallback,
                    fallback_dag_ctx,
                    daemon,
                    config,
                    rustc_path,
                    args,
                    cwd,
                    client_env,
                    inherit_os_env,
                    stream_stdio,
                    &dag_store,
                    manifest_dir,
                    out_dir_env,
                    None,
                    false,
                    None,
                    Some("clippy_conf_error"),
                    host_build_recipe.as_ref(),
                    trace.as_mut(),
                )
                .await;
            }
        }
    } else {
        (None, None, None)
    };
    let clippy_env_options = is_clippy.then_some(ClippyEnvOptions {
        canonical_clippy_conf_dir,
    });
    let initial_canon_mdir = canonical_manifest_dir_for_ws_rel(initial_ws_rel.as_deref());
    let env_result = collect_normalized_env_with_clippy_options(
        client_env,
        manifest_dir,
        out_dir_env,
        &config.client.forward_env,
        &EnvDiscoveryOptions {
            input_rs: Some(&classified.input_rs_abs),
            direct_extern_crates: &direct_extern_crates,
            learned_keys: &learned_keys,
            auto_discovery: config.client.auto_env_discovery,
            preserve_manifest_env_paths,
            preserve_out_dir_env_path,
            canonical_manifest_dir: initial_canon_mdir.as_deref(),
            ..Default::default()
        },
        clippy_env_options,
    );
    for k in &env_result.blocked_secret_keys {
        tracing::warn!(
            key = %k,
            "crate references env var blocked from automatic remote forwarding as a potential secret; add it to client.forward_env to opt in, or compile locally"
        );
    }
    let mut normalized_env = env_result.env_vars;
    let mut uses_canonical_path_env_macro = env_result.uses_canonical_path_env_macro;
    let mut env_scan_truncated = env_result.env_scan_truncated;
    let mut has_blocked_unforwardable_env = !env_result.blocked_unforwardable_env_keys.is_empty();

    let crate_time_key: Option<String> = classified.crate_name.as_deref().map(|name| {
        crate_time_key(
            name,
            classified.crate_time_kind,
            &classified.opt_level,
            &target_triple,
            classified.is_metadata_only,
        )
    });

    let thinlto_mode = crate::client::remote_link::select_request_thinlto_mode(
        config.client.transparent_thinlto,
        classified.transparent_thinlto_eligible_args,
        stripped_linker_plugin_lto,
        matches!(
            config.client.thinlto_scope,
            ThinLtoScope::FullLibs | ThinLtoScope::WorkspaceLibs | ThinLtoScope::Allowlist
        ),
        selected_link_mode,
        &target_triple,
        &toolchain.llvm_version,
        daemon_caps.as_ref(),
    );
    if is_remote_link
        && daemon.is_some()
        && stripped_linker_plugin_lto
        && thinlto_mode == crate::proto::ThinLtoMode::Default as i32
    {
        if let Some(t) = trace.as_mut() {
            t.set_fallback("stripped_linker_plugin_lto_requires_dtlto_leader");
        }
        return run_shardable_or_local_fallback(
            shardable_fallback,
            fallback_dag_ctx,
            daemon,
            config,
            rustc_path,
            args,
            cwd,
            client_env,
            inherit_os_env,
            stream_stdio,
            &dag_store,
            manifest_dir,
            out_dir_env,
            None,
            false,
            None,
            Some("stripped_linker_plugin_lto_requires_dtlto_leader"),
            host_build_recipe.as_ref(),
            trace.as_mut(),
        )
        .await;
    }
    let candidate_emit_remap = compute_linux_unpacked_emit_remap(
        classified.is_metadata_only,
        &target_triple,
        classified.debuginfo_enabled,
        classified.split_debuginfo.as_deref(),
        &classified.client_out_dir,
        cwd,
    );
    let allow_linux_unpacked = candidate_emit_remap.is_some();

    let allow_cgu_sharding = (!is_remote_link
        || (selected_link_mode == Some(LinkMode::ClientVirtualSysroot)
            && !classified.is_proc_macro_crate
            && (!crate::toolchain::is_darwin_target(&target_triple)
                || !classified.debuginfo_enabled)))
        && !allow_linux_unpacked
        && should_allow_cgu_sharding(config.client.cgu_sharding, classified.is_metadata_only);
    let forced_split_debuginfo = forced_remote_split_debuginfo_mode(
        classified.split_debuginfo.as_deref(),
        &target_triple,
        classified.is_metadata_only,
        is_remote_link,
        classified.debuginfo_enabled,
        allow_linux_unpacked,
    );

    let rustup_toolchain_hint = client_env
        .get("RUSTUP_TOOLCHAIN")
        .filter(|s| !s.is_empty())
        .cloned();

    let dep_dirs =
        collect_mapping_dep_dirs(&classified.dep_search_dirs, &resolved_deps.extra_dep_dirs);
    let native_dirs: Vec<(usize, PathBuf)> = classified
        .native_search_dirs
        .iter()
        .map(|d| (d.idx, d.path.clone()))
        .collect();

    let is_proc_macro_crate = classified.is_proc_macro_crate;
    let no_cache = should_set_no_cache_for_remote_link(
        is_remote_link,
        is_proc_macro_crate,
        selected_link_mode,
        config.client.no_cache,
        config.client.cache_linked_binaries,
    );
    let emit_stubs = should_omit_output_blobs(
        thin_target_enabled,
        is_remote_link,
        is_proc_macro_crate,
        classified.crate_name.as_deref(),
        &config.client.thin_target_hydrate_crates,
    );
    let owned_exec_stub_target = if daemon.is_some()
        && should_stub_linked_binary(
            thin_target_enabled,
            config.client.thin_binaries,
            classified.remote_link_kind,
            &target_triple,
            no_cache,
            classified.crate_name.as_deref(),
            &config.client.thin_target_hydrate_crates,
        ) {
        resolve_exec_stub_target(config, &target_triple)
    } else {
        None
    };
    let exec_stub_target = owned_exec_stub_target
        .as_ref()
        .map(OwnedExecStubTarget::as_target);
    let omit_output_blobs = emit_stubs || exec_stub_target.is_some();
    let link_mode = match selected_link_mode {
        Some(mode) => mode as i32,
        None if is_remote_link => LinkMode::WorkerNativeLibc as i32,
        None => LinkMode::None as i32,
    };
    if let Some(t) = trace.as_mut() {
        let mode_str = match selected_link_mode {
            Some(LinkMode::WorkerNativeLibc) => Some("worker_native_libc"),
            Some(LinkMode::ClientVirtualSysroot) => Some("client_virtual_sysroot"),
            Some(LinkMode::SelfContained) => Some("self_contained"),
            Some(LinkMode::None) => None,
            None if is_remote_link => Some("worker_native_libc"),
            None => None,
        };
        t.set_link_mode(mode_str);
    }
    let max_worker_glibc = if selected_link_mode == Some(LinkMode::WorkerNativeLibc) {
        client_glibc
    } else {
        None
    };
    let stub_bytes_to_hydrate = resolved_deps.stub_bytes_to_hydrate;
    let prefer_remote_queue = should_prefer_remote_queue(
        thin_target_enabled,
        config.client.thin_target_local_overflow,
        stub_bytes_to_hydrate,
        config.client.thin_target_max_local_hydrate_bytes,
    );

    if let Some(dc) = daemon {
        enum AttemptOutcome {
            Completed {
                output: WrapOutput,
                pipelined_learned_hints: PipelinedLearnedHints,
                materialized_outputs: Vec<MaterializedOutputInfo>,
            },
            RetryWithoutTreeBundles,
            Fallback {
                missing_native_libs: Vec<String>,
                missing_env_keys: Vec<String>,
                manifest_env_key: Option<&'static str>,
                disable_shardable_fallback: bool,
                canonical_src_path_leak: bool,
                canonical_out_path_leak: bool,
                reason: Option<String>,
                user_notice: Option<String>,
            },
        }

        let mut final_pipelined_emitted: Option<EmittedPipelinedMetadata> = None;
        let mut disable_shardable_fallback = false;
        let mut fallback_reason: Option<String> = None;
        let mut current_env_ws_rel = initial_ws_rel;
        let mut cached_ws_manifest: Option<Option<WorkspaceRootManifest>> = None;
        let mut cached_ws_extra_files: Option<Vec<WorkspaceExtraFile>> = None;
        let delta_candidate = derive_primary_binary_delta_candidate(
            &classified.client_out_dir,
            classified.crate_name.as_deref().unwrap_or(""),
            classified.remote_link_kind,
            &target_triple,
            &classified.normalized_args,
            omit_output_blobs,
        );

        for bundle_attempt in 0..2 {
            let use_bundles_this_attempt = daemon_caps
                .as_ref()
                .is_none_or(|c| c.has_tree_bundle_worker)
                && bundle_attempt == 0;
            let collect_started = trace.is_some().then(Instant::now);
            let collected_res = try_collect_cargo_inputs_with_daemon_options(
                &classified,
                &resolved_deps,
                manifest_dir,
                out_dir_env,
                config.client.max_source_bytes,
                dc,
                CollectOptions {
                    use_tree_bundles: use_bundles_this_attempt,
                    out_dir_hygiene: config.client.out_dir_hygiene,
                },
            )
            .await;
            if let (Some(t), Some(started)) = (trace.as_mut(), collect_started) {
                t.add_collect_ms(started.elapsed().as_millis() as u64);
            }
            let mut collected = match collected_res {
                Ok(c) => c,
                Err(err) => {
                    let reason = err.fallback_reason().to_string();
                    tracing::debug!(
                        reason = %reason,
                        "input collection failed or exceeded budget; falling back to local rustc"
                    );
                    if let Some(t) = trace.as_mut() {
                        t.set_fallback(reason.clone());
                    }
                    fallback_reason = Some(reason);
                    break;
                }
            };
            if let Some((canonical_path, digest, bytes, source_path)) =
                clippy_conf_external.as_ref()
            {
                collected.input_manifest.push(InputFile {
                    canonical_path: canonical_path.clone(),
                    digest: digest.clone(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    symlink_target: String::new(),
                });
                collected
                    .input_manifest
                    .sort_by(|a, b| a.canonical_path.cmp(&b.canonical_path));
                collected
                    .blob_paths
                    .insert(digest.clone(), source_path.clone());
                collected.source_bytes =
                    collected.source_bytes.saturating_add(bytes.len() as u64);
            }
            if let Some(t) = trace.as_mut() {
                t.set_input_files(collected.input_manifest.len() as u32);
            }

            if selected_link_mode == Some(LinkMode::ClientVirtualSysroot)
                && let Some(ref sysroot_meta) = base_sysroot_meta
            {
                let initial_digests = SysrootManifestDigests::from_cached_meta(sysroot_meta);
                upsert_sysroot_manifest_entries(
                    &mut collected.input_manifest,
                    &initial_digests,
                );
            }
            if selected_link_mode == Some(LinkMode::ClientVirtualSysroot)
                && !classified.is_proc_macro_crate
                && !classified.native_search_dirs.is_empty()
                && let Err(err) = append_in_target_native_so_stubs_daemon(
                    &mut collected,
                    &classified.native_search_dirs,
                    dc,
                )
                .await
            {
                tracing::debug!(
                    error = %err,
                    "failed to collect in-target native .so stubs; falling back locally"
                );
                let reason = "in_target_native_stubs_failed".to_string();
                if let Some(t) = trace.as_mut() {
                    t.set_fallback(reason.clone());
                }
                fallback_reason = Some(reason);
                break;
            }

            let crates_io_hints = collect_crates_io_hints(
                manifest_dir,
                &collected.input_manifest,
                client_env,
                config.client.max_source_bytes,
                use_bundles_this_attempt
                    && daemon_caps
                        .as_ref()
                        .is_some_and(|c| c.supports_crates_io_fetch),
            );

            let mut ws_rel = active_ws_rel_for(
                &collected.client_src_root,
                preserve_manifest_env_paths,
                daemon_has_ws_layout_worker,
            );
            if ws_rel != current_env_ws_rel {
                let canon_mdir = canonical_manifest_dir_for_ws_rel(ws_rel.as_deref());
                let updated = collect_normalized_env_with_clippy_options(
                    client_env,
                    manifest_dir,
                    out_dir_env,
                    &config.client.forward_env,
                    &EnvDiscoveryOptions {
                        input_rs: Some(&classified.input_rs_abs),
                        direct_extern_crates: &direct_extern_crates,
                        learned_keys: &learned_keys,
                        auto_discovery: config.client.auto_env_discovery,
                        preserve_manifest_env_paths,
                        preserve_out_dir_env_path,
                        canonical_manifest_dir: canon_mdir.as_deref(),
                        ..Default::default()
                    },
                    clippy_env_options,
                );
                normalized_env = updated.env_vars;
                uses_canonical_path_env_macro = updated.uses_canonical_path_env_macro;
                env_scan_truncated = updated.env_scan_truncated;
                has_blocked_unforwardable_env = !updated.blocked_unforwardable_env_keys.is_empty();
                current_env_ws_rel = ws_rel.clone();
            }

            let mut ws_manifest_bytes_len: Option<u64> = None;
            let mut ws_manifest_host_path: Option<PathBuf> = None;
            let mut real_ws_manifest_root = String::new();
            let mut ws_extra_bytes_len: u64 = 0;
            if preserve_manifest_env_paths {
                crate::client::remote_exec::sync_preserved_real_ws_manifest(
                    &mut collected.input_manifest,
                    &mut collected.source_bytes,
                    &mut real_ws_manifest_root,
                    &mut collected.blob_paths,
                    &mut ws_manifest_host_path,
                    &mut ws_manifest_bytes_len,
                    &mut cached_ws_manifest,
                    daemon_caps
                        .as_ref()
                        .is_some_and(|c| c.has_real_ws_manifest_worker),
                    is_workspace_crate,
                    classified.has_user_src_remap,
                    manifest_dir,
                    cwd,
                    out_dir_env,
                    preserve_out_dir_env_path,
                    config.client.max_source_bytes,
                    trace.as_mut(),
                );
            } else if daemon_caps
                .as_ref()
                .is_some_and(|c| c.has_ws_manifest_worker)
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
                && daemon_caps
                    .as_ref()
                    .is_some_and(|c| c.has_ws_extra_files_worker)
                && let Some(rel) = ws_rel.as_deref().filter(|r| !r.is_empty())
                && let Some(mdir) = manifest_dir
            {
                let cached = cached_ws_extra_files.get_or_insert_with(|| {
                    discover_workspace_extra_files(
                        mdir,
                        cwd,
                        rel,
                        Some(&classified.input_rs_abs),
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

            let mut current_remap_args = portable_canonical_remap_args(
                manifest_dir,
                classified.input_rs_is_relative,
                is_workspace_crate,
                &collected.client_src_root,
                cwd,
                ws_rel.is_some(),
                out_dir_env.is_some() && !preserve_out_dir_env_path,
            );
            append_emit_dir_remap_arg(&mut current_remap_args, candidate_emit_remap.as_deref());
            let normalized_args = finalize_remote_normalized_args(
                base_normalized_args.clone(),
                classified.input_rs_arg_idx,
                &collected.rel_rs_canonical,
                ws_rel.as_deref(),
                &current_remap_args,
                &extra_dep_args,
                forced_split_debuginfo,
            );

            let mut req = ExecuteRequest {
                protocol_version: PROTOCOL_VERSION,
                rustc_release: toolchain.release.clone(),
                rustc_commit_hash: toolchain.commit_hash.clone(),
                rustc_commit_date: toolchain.commit_date.clone(),
                host_triple: effective_host_triple.clone(),
                target_triple: target_triple.clone(),
                llvm_version: toolchain.llvm_version.clone(),
                normalized_args,
                normalized_env: normalized_env.clone(),
                input_manifest: collected.input_manifest,
                no_cache,
                client_glibc,
                local_idle_slots: 0,
                rustup_toolchain_hint: rustup_toolchain_hint.clone(),
                local_speed_score: 0.0,
                inline_inputs: Vec::new(),
                estimated_duration_ms: 0,
                allow_cgu_sharding: if is_clippy { false } else { allow_cgu_sharding },
                crates_io_hints,
                omit_output_blobs,
                session_id: String::new(),
                prefer_remote_queue,
                link_mode,
                min_worker_glibc,
                max_worker_glibc,
                source_bytes: collected.source_bytes,
                is_workspace_crate,
                parallel_frontend_threads: if is_clippy {
                    0
                } else {
                    config.client.parallel_frontend_threads
                },
                driver_kind: if is_clippy {
                    DriverKind::Clippy as i32
                } else {
                    DriverKind::Rustc as i32
                },
                rustdoc_merge_mode: crate::proto::RustdocMergeMode::RustdocMergeDefault as i32,
                real_ws_manifest_root,
                thinlto_mode,
                delta_base_digest: String::new(),
            };

            let mut mapping = PathMapping {
                src_root: collected.client_src_root,
                out_dir_root: out_dir_env_norm.clone(),
                emit_root: classified.client_out_dir.clone(),
                dep_dirs: dep_dirs.clone(),
                native_dirs: native_dirs.clone(),
                canonical_manifest_dir: canonical_manifest_dir_for_ws_rel(ws_rel.as_deref()),
                canonical_ws_root: ws_rel.as_ref().map(|_| lexical_normalize(cwd)),
                ws_manifest_host_path,
                clippy_conf_root: clippy_conf_root.clone(),
                synthetic_clippy_conf_dir: canonical_clippy_conf_dir.map(str::to_string),
                emit_renames: build_extra_filename_emit_renames(
                    classified.crate_name.as_deref(),
                    classified.extra_filename.as_deref(),
                ),
            };
            let canon_emit_root = canonicalize_best_effort(&mapping.emit_root);

            const MAX_REACTIVE_ENV_RETRIES: u8 = 2;
            let mut reactive_retry_count: u8 = 0;
            let mut env_retry_count: u8 = 0;
            let mut manifest_retry_done = false;
            let mut out_dir_retry_done = false;
            let mut effective_libs = proactive_libs.clone();
            let mut current_sysroot_digests =
                base_sysroot_meta.as_ref().map(SysrootManifestDigests::from_cached_meta);
            let mut pipelined_emitted: Option<EmittedPipelinedMetadata> = None;
            let mut transparent_dtlto_retry_done = false;

            let attempt_outcome = 'reactive: loop {
                let reject_manifest_path_env_dep = !preserve_manifest_env_paths
                    && (is_test_crate || daemon_can_mount_real_manifest);
                let cwd_norm = lexical_normalize(cwd);
                let src_root_is_strict_ancestor_of_cwd = ws_rel.is_none()
                    && cwd_norm != mapping.src_root
                    && cwd_norm.starts_with(&mapping.src_root);
                let defer_pipelined_metadata_reason: Option<&'static str> =
                    if has_blocked_unforwardable_env {
                        Some("blocked_unforwardable_env")
                    } else if preserve_manifest_env_paths {
                        Some("preserve_manifest_env_paths")
                    } else if preserve_out_dir_env_path {
                        Some("preserve_out_dir_env_path")
                    } else if uses_canonical_path_env_macro {
                        Some("uses_canonical_path_env_macro")
                    } else if env_scan_truncated {
                        Some("env_scan_truncated")
                    } else if forced_split_debuginfo.is_some() {
                        Some("forced_split_debuginfo")
                    } else if classified.has_any_user_remap_prefix {
                        Some("has_any_user_remap_prefix")
                    } else if src_root_is_strict_ancestor_of_cwd {
                        Some("src_root_is_strict_ancestor_of_cwd")
                    } else {
                        None
                    };
                if let Some(t) = trace.as_mut() {
                    t.set_pipelined_metadata_deferred_reason(defer_pipelined_metadata_reason);
                }
                let (stream_tx, mut stream_rx) =
                    tokio::sync::mpsc::channel::<ExecuteRemoteStreamEvent>(8);
                let mut stream_closed = false;

                let allow_speculative_hedge = !is_remote_link
                    && !is_shadow_tainted
                    && pipelined_emitted.is_none()
                    && !resolved_deps.has_stub_inputs()
                    && should_allow_speculative_hedge(
                        config.client.colocated_worker,
                        config.client.speculative_hedge_delay_ms,
                        thin_target_enabled,
                        config.client.thin_target_local_overflow,
                        stub_bytes_to_hydrate,
                        !classified.direct_externs.is_empty(),
                        false,
                    )
                    && !classified
                        .direct_externs
                        .iter()
                        .any(|ext| read_stub_file(&ext.path).ok().flatten().is_some());
                let inner_outcome = if allow_speculative_hedge {
                    let hedge_delay =
                        Duration::from_millis(config.client.speculative_hedge_delay_ms);
                    let hedge_started = Arc::new(AtomicBool::new(false));
                    let (hedge_cancel_tx, hedge_cancel_rx) = tokio::sync::oneshot::channel();
                    let mut hedge_cancel_tx = Some(hedge_cancel_tx);
                    let (spillover_tx, spillover_rx) = tokio::sync::oneshot::channel::<()>();
                    let mut spillover_tx = Some(spillover_tx);
                    let (estimate_tx, estimate_rx) =
                        tokio::sync::oneshot::channel::<(u64, u64)>();
                    let mut estimate_tx = Some(estimate_tx);
                    let mut hedge_done = false;
                    let mut remote_fut = Box::pin(dc.execute_remote_streaming_with_delta_and_emit(
                        &config.client.coordinator_url,
                        &req,
                        &collected.blob_paths,
                        &collected.tree_bundle_specs,
                        &collected.stub_input_paths,
                        config.client.colocated_worker,
                        crate_time_key.as_deref(),
                        Some(stream_tx),
                        Some(&mapping.emit_root),
                        delta_candidate.as_ref(),
                        Some(&canon_emit_root),
                        &mapping.emit_renames,
                    ));
                    let mut hedge_fut = Box::pin(run_speculative_local(
                        rustc_path,
                        args,
                        cwd,
                        client_env,
                        inherit_os_env,
                        &mapping.emit_root,
                        dc,
                        hedge_delay,
                        hedge_cancel_rx,
                        spillover_rx,
                        estimate_rx,
                        Arc::clone(&hedge_started),
                    ));

                    loop {
                        tokio::select! {
                            biased;
                            msg = stream_rx.recv(), if !stream_closed => {
                                match msg {
                                    Some(ExecuteRemoteStreamEvent::SlowSpillover) => {
                                        if let Some(tx) = spillover_tx.take() {
                                            let _ = tx.send(());
                                        }
                                    }
                                    Some(ExecuteRemoteStreamEvent::PipelinedMetadata(delivery)) => {
                                        if pipelined_emitted.is_none()
                                            && defer_pipelined_metadata_reason.is_none()
                                            && let Some(emitted) = handle_pipelined_metadata(
                                                delivery,
                                                &mapping,
                                                &dag_store,
                                                &resolved_deps.direct_dep_entries,
                                                &dag_native_libs,
                                                host_build_recipe.as_ref(),
                                                shadow_taint_record.as_ref(),
                                                stream_stdio,
                                                host_equivalent_remap_args(
                                                    &current_remap_args,
                                                    &mapping,
                                                    cwd,
                                                ),
                                            )
                                        {
                                            if let Some(t) = trace.as_mut() {
                                                t.record_pipelined_metadata_emitted();
                                            }
                                            pipelined_emitted = Some(emitted);
                                            if let Some(tx) = hedge_cancel_tx.take() {
                                                let _ = tx.send(());
                                            }
                                            if !hedge_done {
                                                let _ = (&mut hedge_fut).await;
                                                hedge_done = true;
                                            }
                                        }
                                    }
                                    Some(ExecuteRemoteStreamEvent::EstimatedDuration {
                                        estimated_duration_ms,
                                        min_worker_rtt_ms,
                                    }) => {
                                        if let Some(tx) = estimate_tx.take() {
                                            let _ = tx.send((estimated_duration_ms, min_worker_rtt_ms));
                                        }
                                    }
                                    Some(ExecuteRemoteStreamEvent::ShardedAccepted) => {
                                        if let Some(tx) = hedge_cancel_tx.take() {
                                            let _ = tx.send(());
                                        }
                                        if !hedge_done {
                                            let _ = (&mut hedge_fut).await;
                                            hedge_done = true;
                                        }
                                    }
                                    None => {
                                        stream_closed = true;
                                    }
                                }
                            }
                            remote_res = &mut remote_fut => {
                                match try_finalize_remote(
                                    remote_res,
                                    &mapping,
                                    manifest_dir,
                                    cwd,
                                    client_env,
                                    &dag_store,
                                    &resolved_deps.direct_dep_entries,
                                    &dag_native_libs,
                                    pipelined_emitted.as_ref(),
                                    stream_stdio,
                                    emit_stubs,
                                    exec_stub_target,
                                    is_proc_macro_crate,
                                    is_test_crate,
                                    reject_manifest_path_env_dep,
                                    !preserve_manifest_env_paths,
                                    !preserve_out_dir_env_path,
                                    host_build_recipe.as_ref(),
                                    shadow_taint_record.as_ref(),
                                    resolved_deps.has_shadow_tainted_inputs,
                                    &shadow_so_to_macos,
                                    shadow_worker_host.as_deref(),
                                    trace.as_mut(),
                                ) {
                                    FinalizeRemoteOutcome::Completed {
                                        output,
                                        pipelined_learned_hints,
                                        materialized_outputs,
                                    } => {
                                        if let Some(tx) = hedge_cancel_tx.take() {
                                            let _ = tx.send(());
                                        }
                                        if !hedge_done {
                                            let _ = (&mut hedge_fut).await;
                                        }
                                        break AttemptOutcome::Completed {
                                            output,
                                            pipelined_learned_hints,
                                            materialized_outputs,
                                        };
                                    }
                                    FinalizeRemoteOutcome::RetryWithoutTreeBundles
                                        if use_bundles_this_attempt
                                            && !matches!(
                                                selected_link_mode,
                                                Some(
                                                    LinkMode::ClientVirtualSysroot
                                                        | LinkMode::SelfContained
                                                )
                                            )
                                            && pipelined_emitted.is_none()
                                            && !hedge_started.load(Ordering::Acquire) =>
                                    {
                                        if let Some(tx) = hedge_cancel_tx.take() {
                                            let _ = tx.send(());
                                        }
                                        if !hedge_done {
                                            let _ = (&mut hedge_fut).await;
                                        }
                                        drop(remote_fut);
                                        break AttemptOutcome::RetryWithoutTreeBundles;
                                    }
                                    outcome @ (FinalizeRemoteOutcome::RetryWithoutTreeBundles
                                    | FinalizeRemoteOutcome::Fallback { .. }) => {
                                        drop(remote_fut);
                                        let (
                                            missing_native_libs,
                                            missing_env_keys,
                                            manifest_env_key,
                                            outcome_disable_shardable_fallback,
                                            outcome_canonical_src_path_leak,
                                            outcome_canonical_out_path_leak,
                                            outcome_reason,
                                            mut outcome_user_notice,
                                        ) = match outcome {
                                            FinalizeRemoteOutcome::RetryWithoutTreeBundles => {
                                                let _ = dc
                                                    .invalidate_cluster_status(
                                                        &config.client.coordinator_url,
                                                    )
                                                    .await;
                                                (
                                                    Vec::new(),
                                                    Vec::new(),
                                                    None,
                                                    false,
                                                    false,
                                                    false,
                                                    Some(
                                                        "retry_without_tree_bundles_exhausted"
                                                            .to_string(),
                                                    ),
                                                    None,
                                                )
                                            }
                                            FinalizeRemoteOutcome::Fallback {
                                                missing_native_libs,
                                                missing_env_keys,
                                                manifest_env_key,
                                                disable_shardable_fallback,
                                                canonical_src_path_leak,
                                                canonical_out_path_leak,
                                                reason,
                                                user_notice,
                                            } => (
                                                missing_native_libs,
                                                missing_env_keys,
                                                manifest_env_key,
                                                disable_shardable_fallback,
                                                canonical_src_path_leak,
                                                canonical_out_path_leak,
                                                reason,
                                                user_notice,
                                            ),
                                            FinalizeRemoteOutcome::Completed { .. } => {
                                                unreachable!()
                                            }
                                        };
                                        if pipelined_emitted.is_none()
                                            && !hedge_done
                                            && hedge_started.load(Ordering::Acquire)
                                        {
                                            match (&mut hedge_fut).await {
                                                Ok(spec_res) => {
                                                    let spec_duration_ms = spec_res.duration_ms;
                                                    match promote_speculative_result(
                                                        spec_res,
                                                        &mapping.emit_root,
                                                        &dag_store,
                                                        &resolved_deps.direct_dep_entries,
                                                        &dag_native_libs,
                                                        host_build_recipe.as_ref(),
                                                    ) {
                                                        Ok(out) => {
                                                            if let Some(t) = trace.as_mut() {
                                                                let r = t
                                                                    .fallback_reason()
                                                                    .unwrap_or("remote_fallback")
                                                                    .to_string();
                                                                t.set_fallback(r);
                                                                t.add_local_exec_ms(
                                                                    spec_duration_ms,
                                                                );
                                                            }
                                                            if out.exit_code == 0
                                                                && let Some(ref key) = crate_time_key
                                                            {
                                                                let _ = dc
                                                                    .record_crate_time(
                                                                        key,
                                                                        spec_duration_ms,
                                                                    )
                                                                    .await;
                                                            }
                                                            if config.client.auto_env_discovery
                                                                && !missing_env_keys.is_empty()
                                                            {
                                                                let _ = record_learned_env_and_warn_secrets(
                                                                    dc,
                                                                    &learned_env_key,
                                                                    &missing_env_keys,
                                                                    &learned_keys,
                                                                    client_env,
                                                                )
                                                                .await;
                                                            }
                                                            if daemon_can_mount_real_manifest
                                                                && let Some(key) = manifest_env_key
                                                            {
                                                                let _ = dc
                                                                    .record_learned_env(
                                                                        &learned_env_key,
                                                                        &[key.to_string()],
                                                                    )
                                                                    .await;
                                                            }
                                                            if outcome_canonical_src_path_leak {
                                                                let _ = dc
                                                                    .record_learned_env(
                                                                        &learned_env_key,
                                                                        &["CARGO_MANIFEST_DIR"
                                                                            .to_string()],
                                                                    )
                                                                    .await;
                                                            }
                                                            if daemon_can_mount_real_out_dir
                                                                && outcome_canonical_out_path_leak
                                                            {
                                                                let _ = dc
                                                                    .record_learned_env(
                                                                        &learned_env_key,
                                                                        &["OUT_DIR".to_string()],
                                                                    )
                                                                    .await;
                                                            }
                                                            if let Some(notice) =
                                                                outcome_user_notice.take()
                                                            {
                                                                eprintln!("shardc: {notice}");
                                                            }
                                                            break AttemptOutcome::Completed {
                                                                output: out,
                                                                pipelined_learned_hints:
                                                                    PipelinedLearnedHints::default(),
                                                                materialized_outputs: Vec::new(),
                                                            };
                                                        }
                                                        Err(err) => {
                                                            tracing::warn!(
                                                                error = %err,
                                                                "failed to promote speculative local outputs; falling back locally"
                                                            );
                                                            if let Some(t) = trace.as_mut()
                                                                && t.outcome() != "local_fallback"
                                                            {
                                                                t.set_fallback(
                                                                    "speculative_promote_failed",
                                                                );
                                                            }
                                                            break AttemptOutcome::Fallback {
                                                                missing_native_libs,
                                                                missing_env_keys,
                                                                manifest_env_key: None,
                                                                disable_shardable_fallback: outcome_disable_shardable_fallback,
                                                                canonical_src_path_leak: false,
                                                                canonical_out_path_leak: false,
                                                                reason: Some("speculative_promote_failed".to_string()),
                                                                user_notice: outcome_user_notice,
                                                            };
                                                        }
                                                    }
                                                }
                                                Err(err) => {
                                                    tracing::debug!(
                                                        error = %err,
                                                        "speculative local compilation failed after remote fallback; falling back locally"
                                                    );
                                                    break AttemptOutcome::Fallback {
                                                        missing_native_libs,
                                                        missing_env_keys,
                                                        manifest_env_key,
                                                        disable_shardable_fallback: outcome_disable_shardable_fallback,
                                                        canonical_src_path_leak: outcome_canonical_src_path_leak,
                                                        canonical_out_path_leak: outcome_canonical_out_path_leak,
                                                        reason: outcome_reason,
                                                        user_notice: outcome_user_notice,
                                                    };
                                                }
                                            }
                                        } else {
                                            if let Some(tx) = hedge_cancel_tx.take() {
                                                let _ = tx.send(());
                                            }
                                            if !hedge_done {
                                                let _ = (&mut hedge_fut).await;
                                            }
                                            break AttemptOutcome::Fallback {
                                                missing_native_libs,
                                                missing_env_keys,
                                                manifest_env_key,
                                                disable_shardable_fallback: outcome_disable_shardable_fallback,
                                                canonical_src_path_leak: outcome_canonical_src_path_leak,
                                                canonical_out_path_leak: outcome_canonical_out_path_leak,
                                                reason: outcome_reason,
                                                user_notice: outcome_user_notice,
                                            };
                                        }
                                    }
                                }
                            }
                            hedge_res = &mut hedge_fut, if !hedge_done => {
                                hedge_done = true;
                                match hedge_res {
                                    Ok(spec_res) => {
                                        drop(remote_fut);
                                        let spec_duration_ms = spec_res.duration_ms;
                                        match promote_speculative_result(
                                            spec_res,
                                            &mapping.emit_root,
                                            &dag_store,
                                            &resolved_deps.direct_dep_entries,
                                            &dag_native_libs,
                                            host_build_recipe.as_ref(),
                                        ) {
                                            Ok(out) => {
                                                if let Some(t) = trace.as_mut() {
                                                    t.set_fallback("speculative_hedge_won");
                                                    t.add_local_exec_ms(spec_duration_ms);
                                                }
                                                if out.exit_code == 0
                                                    && let Some(ref key) = crate_time_key
                                                {
                                                    let _ = dc
                                                        .record_crate_time(key, spec_duration_ms)
                                                        .await;
                                                }
                                                break AttemptOutcome::Completed {
                                                    output: out,
                                                    pipelined_learned_hints:
                                                        PipelinedLearnedHints::default(),
                                                    materialized_outputs: Vec::new(),
                                                };
                                            }
                                            Err(err) => {
                                                tracing::warn!(
                                                    error = %err,
                                                    "failed to promote speculative local outputs; falling back locally"
                                                );
                                                if let Some(t) = trace.as_mut()
                                                    && t.outcome() != "local_fallback"
                                                {
                                                    t.set_fallback("speculative_promote_failed");
                                                }
                                                break AttemptOutcome::Fallback {
                                                    missing_native_libs: Vec::new(),
                                                    missing_env_keys: Vec::new(),
                                                    manifest_env_key: None,
                                                    disable_shardable_fallback: false,
                                                    canonical_src_path_leak: false,
                                                    canonical_out_path_leak: false,
                                                    reason: Some("speculative_promote_failed".to_string()),
                                                    user_notice: None,
                                                };
                                            }
                                        }
                                    }
                                    Err(err) => {
                                        tracing::debug!(
                                            error = %err,
                                            "speculative local compilation failed; awaiting remote result"
                                        );
                                    }
                                }
                            }
                        }
                    }
                } else {
                    let mut remote_fut = Box::pin(dc.execute_remote_streaming_with_delta_and_emit(
                        &config.client.coordinator_url,
                        &req,
                        &collected.blob_paths,
                        &collected.tree_bundle_specs,
                        &collected.stub_input_paths,
                        config.client.colocated_worker,
                        crate_time_key.as_deref(),
                        Some(stream_tx),
                        Some(&mapping.emit_root),
                        delta_candidate.as_ref(),
                        Some(&canon_emit_root),
                        &mapping.emit_renames,
                    ));
                    loop {
                        tokio::select! {
                            biased;
                            msg = stream_rx.recv(), if !stream_closed => {
                                match msg {
                                    Some(ExecuteRemoteStreamEvent::SlowSpillover) => {}
                                    Some(ExecuteRemoteStreamEvent::PipelinedMetadata(delivery)) => {
                                        if pipelined_emitted.is_none()
                                            && defer_pipelined_metadata_reason.is_none()
                                            && let Some(emitted) = handle_pipelined_metadata(
                                                delivery,
                                                &mapping,
                                                &dag_store,
                                                &resolved_deps.direct_dep_entries,
                                                &dag_native_libs,
                                                host_build_recipe.as_ref(),
                                                shadow_taint_record.as_ref(),
                                                stream_stdio,
                                                host_equivalent_remap_args(
                                                    &current_remap_args,
                                                    &mapping,
                                                    cwd,
                                                ),
                                            )
                                        {
                                            if let Some(t) = trace.as_mut() {
                                                t.record_pipelined_metadata_emitted();
                                            }
                                            pipelined_emitted = Some(emitted);
                                        }
                                    }
                                    Some(ExecuteRemoteStreamEvent::EstimatedDuration { .. }) => {}
                                    Some(ExecuteRemoteStreamEvent::ShardedAccepted) => {}
                                    None => {
                                        stream_closed = true;
                                    }
                                }
                            }
                            remote_res = &mut remote_fut => {
                                match try_finalize_remote(
                                    remote_res,
                                    &mapping,
                                    manifest_dir,
                                    cwd,
                                    client_env,
                                    &dag_store,
                                    &resolved_deps.direct_dep_entries,
                                    &dag_native_libs,
                                    pipelined_emitted.as_ref(),
                                    stream_stdio,
                                    emit_stubs,
                                    exec_stub_target,
                                    is_proc_macro_crate,
                                    is_test_crate,
                                    reject_manifest_path_env_dep,
                                    !preserve_manifest_env_paths,
                                    !preserve_out_dir_env_path,
                                    host_build_recipe.as_ref(),
                                    shadow_taint_record.as_ref(),
                                    resolved_deps.has_shadow_tainted_inputs,
                                    &shadow_so_to_macos,
                                    shadow_worker_host.as_deref(),
                                    trace.as_mut(),
                                ) {
                                    FinalizeRemoteOutcome::Completed {
                                        output,
                                        pipelined_learned_hints,
                                        materialized_outputs,
                                    } => {
                                        break AttemptOutcome::Completed {
                                            output,
                                            pipelined_learned_hints,
                                            materialized_outputs,
                                        };
                                    }
                                    FinalizeRemoteOutcome::RetryWithoutTreeBundles
                                        if use_bundles_this_attempt
                                            && !matches!(
                                                selected_link_mode,
                                                Some(
                                                    LinkMode::ClientVirtualSysroot
                                                        | LinkMode::SelfContained
                                                )
                                            )
                                            && pipelined_emitted.is_none() =>
                                    {
                                        break AttemptOutcome::RetryWithoutTreeBundles;
                                    }
                                    FinalizeRemoteOutcome::RetryWithoutTreeBundles => {
                                        let _ = dc
                                            .invalidate_cluster_status(
                                                &config.client.coordinator_url,
                                            )
                                            .await;
                                        break AttemptOutcome::Fallback {
                                            missing_native_libs: Vec::new(),
                                            missing_env_keys: Vec::new(),
                                            manifest_env_key: None,
                                            disable_shardable_fallback: false,
                                            canonical_src_path_leak: false,
                                            canonical_out_path_leak: false,
                                            reason: Some(
                                                "retry_without_tree_bundles_exhausted".to_string(),
                                            ),
                                            user_notice: None,
                                        };
                                    }
                                    FinalizeRemoteOutcome::Fallback {
                                        missing_native_libs,
                                        missing_env_keys,
                                        manifest_env_key,
                                        disable_shardable_fallback,
                                        canonical_src_path_leak,
                                        canonical_out_path_leak,
                                        reason,
                                        user_notice,
                                    } => {
                                        break AttemptOutcome::Fallback {
                                            missing_native_libs,
                                            missing_env_keys,
                                            manifest_env_key,
                                            disable_shardable_fallback,
                                            canonical_src_path_leak,
                                            canonical_out_path_leak,
                                            reason,
                                            user_notice,
                                        };
                                    }
                                }
                            }
                        }
                    }
                };

                match inner_outcome {
                    AttemptOutcome::Completed {
                        output,
                        pipelined_learned_hints,
                        materialized_outputs,
                    } => {
                        let mut keys = Vec::new();
                        if let Some(key) = pipelined_learned_hints.manifest_env_key
                            && daemon_can_mount_real_manifest
                        {
                            keys.push(key.to_string());
                        }
                        if pipelined_learned_hints.canonical_src_path_leak
                            && daemon_can_mount_real_manifest_any_crate
                        {
                            keys.push("CARGO_MANIFEST_DIR".to_string());
                        }
                        if pipelined_learned_hints.canonical_out_path_leak
                            && daemon_can_mount_real_out_dir
                        {
                            keys.push("OUT_DIR".to_string());
                        }
                        if !pipelined_learned_hints.env_dep_mismatch_keys.is_empty() {
                            let _ = record_learned_env_and_warn_secrets(
                                dc,
                                &learned_env_key,
                                &pipelined_learned_hints.env_dep_mismatch_keys,
                                &learned_keys,
                                client_env,
                            )
                            .await;
                            for k in &pipelined_learned_hints.env_dep_mismatch_keys {
                                if crate::client::env::get_env_for_platform(client_env, k)
                                    .is_some()
                                    && !crate::client::env::is_auto_forward_allowed_env(k)
                                {
                                    keys.push(k.clone());
                                }
                            }
                        }
                        keys.sort();
                        keys.dedup();
                        if !keys.is_empty() {
                            let _ = dc.record_learned_env(&learned_env_key, &keys).await;
                        }
                        break 'reactive AttemptOutcome::Completed {
                            output,
                            pipelined_learned_hints,
                            materialized_outputs,
                        };
                    }
                    AttemptOutcome::RetryWithoutTreeBundles => {
                        break 'reactive AttemptOutcome::RetryWithoutTreeBundles;
                    }
                    AttemptOutcome::Fallback {
                        missing_native_libs,
                        missing_env_keys,
                        manifest_env_key: Some(key),
                        reason,
                        user_notice,
                        ..
                    } => {
                        if daemon_can_mount_real_manifest {
                            let _ = dc
                                .record_learned_env(&learned_env_key, &[key.to_string()])
                                .await;
                        }
                        if daemon_can_mount_real_manifest
                            && !preserve_manifest_env_paths
                            && !manifest_retry_done
                            && pipelined_emitted.is_none()
                            && !(preserve_out_dir_env_path
                                && real_manifest_and_out_dir_mounts_overlap(
                                    manifest_dir,
                                    out_dir_env,
                                ))
                        {
                            preserve_manifest_env_paths = true;
                            manifest_retry_done = true;
                            ws_rel = None;
                            current_env_ws_rel = None;
                            let updated = collect_normalized_env_with_clippy_options(
                                client_env,
                                manifest_dir,
                                out_dir_env,
                                &config.client.forward_env,
                                &EnvDiscoveryOptions {
                                    input_rs: Some(&classified.input_rs_abs),
                                    direct_extern_crates: &direct_extern_crates,
                                    learned_keys: &learned_keys,
                                    auto_discovery: config.client.auto_env_discovery,
                                    preserve_manifest_env_paths: true,
                                    preserve_out_dir_env_path,
                                    canonical_manifest_dir: None,
                                    ..Default::default()
                                },
                                clippy_env_options,
                            );
                            normalized_env = updated.env_vars;
                            uses_canonical_path_env_macro = updated.uses_canonical_path_env_macro;
                            env_scan_truncated = updated.env_scan_truncated;
                            has_blocked_unforwardable_env =
                                !updated.blocked_unforwardable_env_keys.is_empty();
                            req.normalized_env = normalized_env.clone();
                            current_remap_args = portable_canonical_remap_args(
                                manifest_dir,
                                classified.input_rs_is_relative,
                                is_workspace_crate,
                                &mapping.src_root,
                                cwd,
                                false,
                                out_dir_env.is_some() && !preserve_out_dir_env_path,
                            );
                            append_emit_dir_remap_arg(
                                &mut current_remap_args,
                                candidate_emit_remap.as_deref(),
                            );
                            req.normalized_args = finalize_remote_normalized_args(
                                base_normalized_args.clone(),
                                classified.input_rs_arg_idx,
                                &collected.rel_rs_canonical,
                                None,
                                &current_remap_args,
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
                            crate::client::remote_exec::sync_preserved_real_ws_manifest(
                                &mut req.input_manifest,
                                &mut req.source_bytes,
                                &mut req.real_ws_manifest_root,
                                &mut collected.blob_paths,
                                &mut mapping.ws_manifest_host_path,
                                &mut ws_manifest_bytes_len,
                                &mut cached_ws_manifest,
                                daemon_caps
                                    .as_ref()
                                    .is_some_and(|c| c.has_real_ws_manifest_worker),
                                is_workspace_crate,
                                classified.has_user_src_remap,
                                manifest_dir,
                                cwd,
                                out_dir_env,
                                preserve_out_dir_env_path,
                                config.client.max_source_bytes,
                                trace.as_mut(),
                            );
                            continue 'reactive;
                        }
                        break 'reactive AttemptOutcome::Fallback {
                            missing_native_libs,
                            missing_env_keys,
                            manifest_env_key: Some(key),
                            disable_shardable_fallback: true,
                            canonical_src_path_leak: false,
                            canonical_out_path_leak: false,
                            reason,
                            user_notice,
                        };
                    }
                    AttemptOutcome::Fallback {
                        missing_native_libs,
                        missing_env_keys,
                        manifest_env_key: None,
                        canonical_out_path_leak: true,
                        user_notice,
                        ..
                    } => {
                        if daemon_can_mount_real_out_dir {
                            let _ = dc
                                .record_learned_env(&learned_env_key, &["OUT_DIR".to_string()])
                                .await;
                        }
                        if daemon_can_mount_real_out_dir
                            && !preserve_out_dir_env_path
                            && !out_dir_retry_done
                            && pipelined_emitted.is_none()
                            && !(preserve_manifest_env_paths
                                && real_manifest_and_out_dir_mounts_overlap(
                                    manifest_dir,
                                    out_dir_env,
                                ))
                        {
                            preserve_out_dir_env_path = true;
                            out_dir_retry_done = true;
                            let canon_mdir = canonical_manifest_dir_for_ws_rel(ws_rel.as_deref());
                            let updated = collect_normalized_env_with_clippy_options(
                                client_env,
                                manifest_dir,
                                out_dir_env,
                                &config.client.forward_env,
                                &EnvDiscoveryOptions {
                                    input_rs: Some(&classified.input_rs_abs),
                                    direct_extern_crates: &direct_extern_crates,
                                    learned_keys: &learned_keys,
                                    auto_discovery: config.client.auto_env_discovery,
                                    preserve_manifest_env_paths,
                                    preserve_out_dir_env_path: true,
                                    canonical_manifest_dir: canon_mdir.as_deref(),
                                    ..Default::default()
                                },
                                clippy_env_options,
                            );
                            normalized_env = updated.env_vars;
                            uses_canonical_path_env_macro = updated.uses_canonical_path_env_macro;
                            env_scan_truncated = updated.env_scan_truncated;
                            has_blocked_unforwardable_env =
                                !updated.blocked_unforwardable_env_keys.is_empty();
                            req.normalized_env = normalized_env.clone();
                            current_remap_args = portable_canonical_remap_args(
                                manifest_dir,
                                classified.input_rs_is_relative,
                                is_workspace_crate,
                                &mapping.src_root,
                                cwd,
                                ws_rel.is_some(),
                                out_dir_env.is_some() && !preserve_out_dir_env_path,
                            );
                            append_emit_dir_remap_arg(
                                &mut current_remap_args,
                                candidate_emit_remap.as_deref(),
                            );
                            req.normalized_args = finalize_remote_normalized_args(
                                base_normalized_args.clone(),
                                classified.input_rs_arg_idx,
                                &collected.rel_rs_canonical,
                                ws_rel.as_deref(),
                                &current_remap_args,
                                &extra_dep_args,
                                forced_split_debuginfo,
                            );
                            if preserve_manifest_env_paths && !req.real_ws_manifest_root.is_empty()
                            {
                                crate::client::remote_exec::sync_preserved_real_ws_manifest(
                                    &mut req.input_manifest,
                                    &mut req.source_bytes,
                                    &mut req.real_ws_manifest_root,
                                    &mut collected.blob_paths,
                                    &mut mapping.ws_manifest_host_path,
                                    &mut ws_manifest_bytes_len,
                                    &mut cached_ws_manifest,
                                    daemon_caps
                                        .as_ref()
                                        .is_some_and(|c| c.has_real_ws_manifest_worker),
                                    is_workspace_crate,
                                    classified.has_user_src_remap,
                                    manifest_dir,
                                    cwd,
                                    out_dir_env,
                                    preserve_out_dir_env_path,
                                    config.client.max_source_bytes,
                                    trace.as_mut(),
                                );
                            }
                            continue 'reactive;
                        }
                        break 'reactive AttemptOutcome::Fallback {
                            missing_native_libs,
                            missing_env_keys,
                            manifest_env_key: None,
                            disable_shardable_fallback: true,
                            canonical_src_path_leak: false,
                            canonical_out_path_leak: false,
                            reason: Some("out_dir_path_baked_in_output".to_string()),
                            user_notice,
                        };
                    }
                    AttemptOutcome::Fallback {
                        missing_native_libs,
                        missing_env_keys,
                        manifest_env_key: None,
                        canonical_src_path_leak: true,
                        user_notice,
                        ..
                    } => {
                        let _ = dc
                            .record_learned_env(
                                &learned_env_key,
                                &["CARGO_MANIFEST_DIR".to_string()],
                            )
                            .await;
                        if daemon_can_mount_real_manifest_any_crate
                            && !preserve_manifest_env_paths
                            && !manifest_retry_done
                            && pipelined_emitted.is_none()
                            && !(preserve_out_dir_env_path
                                && real_manifest_and_out_dir_mounts_overlap(
                                    manifest_dir,
                                    out_dir_env,
                                ))
                        {
                            preserve_manifest_env_paths = true;
                            manifest_retry_done = true;
                            ws_rel = None;
                            current_env_ws_rel = None;
                            let updated = collect_normalized_env_with_clippy_options(
                                client_env,
                                manifest_dir,
                                out_dir_env,
                                &config.client.forward_env,
                                &EnvDiscoveryOptions {
                                    input_rs: Some(&classified.input_rs_abs),
                                    direct_extern_crates: &direct_extern_crates,
                                    learned_keys: &learned_keys,
                                    auto_discovery: config.client.auto_env_discovery,
                                    preserve_manifest_env_paths: true,
                                    preserve_out_dir_env_path,
                                    canonical_manifest_dir: None,
                                    ..Default::default()
                                },
                                clippy_env_options,
                            );
                            normalized_env = updated.env_vars;
                            uses_canonical_path_env_macro = updated.uses_canonical_path_env_macro;
                            env_scan_truncated = updated.env_scan_truncated;
                            has_blocked_unforwardable_env =
                                !updated.blocked_unforwardable_env_keys.is_empty();
                            req.normalized_env = normalized_env.clone();
                            current_remap_args = portable_canonical_remap_args(
                                manifest_dir,
                                classified.input_rs_is_relative,
                                is_workspace_crate,
                                &mapping.src_root,
                                cwd,
                                false,
                                out_dir_env.is_some() && !preserve_out_dir_env_path,
                            );
                            append_emit_dir_remap_arg(
                                &mut current_remap_args,
                                candidate_emit_remap.as_deref(),
                            );
                            req.normalized_args = finalize_remote_normalized_args(
                                base_normalized_args.clone(),
                                classified.input_rs_arg_idx,
                                &collected.rel_rs_canonical,
                                None,
                                &current_remap_args,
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
                            crate::client::remote_exec::sync_preserved_real_ws_manifest(
                                &mut req.input_manifest,
                                &mut req.source_bytes,
                                &mut req.real_ws_manifest_root,
                                &mut collected.blob_paths,
                                &mut mapping.ws_manifest_host_path,
                                &mut ws_manifest_bytes_len,
                                &mut cached_ws_manifest,
                                daemon_caps
                                    .as_ref()
                                    .is_some_and(|c| c.has_real_ws_manifest_worker),
                                is_workspace_crate,
                                classified.has_user_src_remap,
                                manifest_dir,
                                cwd,
                                out_dir_env,
                                preserve_out_dir_env_path,
                                config.client.max_source_bytes,
                                trace.as_mut(),
                            );
                            continue 'reactive;
                        }
                        break 'reactive AttemptOutcome::Fallback {
                            missing_native_libs,
                            missing_env_keys,
                            manifest_env_key: None,
                            disable_shardable_fallback: true,
                            canonical_src_path_leak: false,
                            canonical_out_path_leak: false,
                            reason: Some("src_dir_path_baked_in_output".to_string()),
                            user_notice,
                        };
                    }
                    AttemptOutcome::Fallback {
                        missing_native_libs,
                        missing_env_keys,
                        manifest_env_key: None,
                        disable_shardable_fallback: true,
                        canonical_src_path_leak: false,
                        canonical_out_path_leak: false,
                        reason,
                        user_notice,
                    } => {
                        break 'reactive AttemptOutcome::Fallback {
                            missing_native_libs,
                            missing_env_keys,
                            manifest_env_key: None,
                            disable_shardable_fallback: true,
                            canonical_src_path_leak: false,
                            canonical_out_path_leak: false,
                            reason,
                            user_notice,
                        };
                    }
                    AttemptOutcome::Fallback {
                        missing_native_libs,
                        missing_env_keys,
                        manifest_env_key: None,
                        disable_shardable_fallback: false,
                        canonical_src_path_leak: false,
                        canonical_out_path_leak: false,
                        reason,
                        user_notice,
                    } => {
                        if config.client.auto_env_discovery && !missing_env_keys.is_empty() {
                            let learnable = record_learned_env_and_warn_secrets(
                                dc,
                                &learned_env_key,
                                &missing_env_keys,
                                &learned_keys,
                                client_env,
                            )
                            .await;
                            if !learnable.is_empty()
                                && env_retry_count < MAX_REACTIVE_ENV_RETRIES
                                && pipelined_emitted.is_none()
                            {
                                learned_keys.extend(learnable);
                                let canon_mdir =
                                    canonical_manifest_dir_for_ws_rel(ws_rel.as_deref());
                                let updated = collect_normalized_env_with_clippy_options(
                                    client_env,
                                    manifest_dir,
                                    out_dir_env,
                                    &config.client.forward_env,
                                    &EnvDiscoveryOptions {
                                        input_rs: Some(&classified.input_rs_abs),
                                        direct_extern_crates: &direct_extern_crates,
                                        learned_keys: &learned_keys,
                                        auto_discovery: config.client.auto_env_discovery,
                                        preserve_manifest_env_paths,
                                        preserve_out_dir_env_path,
                                        canonical_manifest_dir: canon_mdir.as_deref(),
                                        ..Default::default()
                                    },
                                    clippy_env_options,
                                );
                                if updated.env_vars != req.normalized_env {
                                    normalized_env = updated.env_vars;
                                    uses_canonical_path_env_macro =
                                        updated.uses_canonical_path_env_macro;
                                    env_scan_truncated = updated.env_scan_truncated;
                                    has_blocked_unforwardable_env =
                                        !updated.blocked_unforwardable_env_keys.is_empty();
                                    req.normalized_env = normalized_env.clone();
                                    env_retry_count += 1;
                                    continue 'reactive;
                                }
                            }
                        }
                        if selected_link_mode == Some(LinkMode::ClientVirtualSysroot)
                            && !missing_native_libs.is_empty()
                            && reactive_retry_count == 0
                            && try_reactive_daemon_sysroot_upgrade(
                                &DaemonSysrootRequest {
                                    daemon: dc,
                                    caps: daemon_caps.as_ref(),
                                    client_glibc,
                                    is_proc_macro_crate: classified.is_proc_macro_crate,
                                    target_triple: &target_triple,
                                    external_native_search_dirs: &classified
                                        .external_native_search_dirs,
                                    external_framework_search_dirs: &classified
                                        .external_framework_search_dirs,
                                    in_target_native_dirs: &in_target_native_dirs,
                                    needs_external_sysroot,
                                    requires_bundled_rust_lld: classified.linker_plugin_lto
                                        || stripped_linker_plugin_lto,
                                    proactive_libs: &proactive_libs,
                                    max_external_static_bytes: config
                                        .client
                                        .thin_target_max_external_static_bytes,
                                    min_macos_version_override: min_macos_version_override
                                        .as_deref(),
                                },
                                &mut effective_libs,
                                &missing_native_libs,
                                &mut req.input_manifest,
                                &mut current_sysroot_digests,
                            )
                            .await
                        {
                            reactive_retry_count = 1;
                            continue 'reactive;
                        }
                        if matches!(
                            req.thinlto_mode,
                            x if x == crate::proto::ThinLtoMode::TransparentDtlto as i32
                                || x == crate::proto::ThinLtoMode::ScopedRlibDtlto as i32
                        ) && !transparent_dtlto_retry_done
                            && !stripped_linker_plugin_lto
                            && pipelined_emitted.is_none()
                            && reason
                                .as_deref()
                                .is_some_and(|r| r.to_ascii_lowercase().contains("no eligible"))
                        {
                            let _ = dc
                                .invalidate_cluster_status(&config.client.coordinator_url)
                                .await;
                            req.thinlto_mode = crate::proto::ThinLtoMode::Default as i32;
                            transparent_dtlto_retry_done = true;
                            continue 'reactive;
                        }
                        break 'reactive AttemptOutcome::Fallback {
                            missing_native_libs,
                            missing_env_keys,
                            manifest_env_key: None,
                            disable_shardable_fallback: false,
                            canonical_src_path_leak: false,
                            canonical_out_path_leak: false,
                            reason,
                            user_notice,
                        };
                    }
                }
            };

            match attempt_outcome {
                AttemptOutcome::Completed {
                    output,
                    materialized_outputs,
                    ..
                } => {
                    if output.exit_code == 0 {
                        let dwo_entries: Vec<(PathBuf, BinaryFileIdentity, String)> =
                            materialized_outputs
                                .iter()
                                .filter(|m| {
                                    crate::stub::is_dwo_output(&m.dest_path.to_string_lossy())
                                })
                                .filter_map(|m| {
                                    let rel_from_emit_root =
                                        m.dest_path.strip_prefix(&mapping.emit_root).ok()?;
                                    let stat_key = canon_emit_root.join(rel_from_emit_root);
                                    let identity =
                                        BinaryFileIdentity::from_path_no_follow(&stat_key).ok()??;
                                    Some((stat_key, identity, m.digest.clone()))
                                })
                                .collect();
                        if !dwo_entries.is_empty() {
                            let _ = tokio::time::timeout(
                                Duration::from_millis(500),
                                dc.record_output_stats(&dwo_entries),
                            )
                            .await;
                        }
                    }
                    if output.exit_code == 0
                        && let Some(ref cand) = delta_candidate
                    {
                        let exact_match = materialized_outputs
                            .iter()
                            .filter(|m| m.size_bytes >= crate::proto::MIN_BINARY_DELTA_BYTES)
                            .find_map(|m| {
                                let canon = canonicalize_best_effort(&m.dest_path);
                                (canon == cand.emit_path).then_some((m, canon))
                            });
                        let selected = exact_match.or_else(|| {
                            materialized_outputs
                                .iter()
                                .filter(|m| {
                                    m.size_bytes >= crate::proto::MIN_BINARY_DELTA_BYTES
                                        && !is_excluded_delta_base_path(&m.dest_path)
                                })
                                .max_by_key(|m| m.size_bytes)
                                .map(|m| (m, canonicalize_best_effort(&m.dest_path)))
                        });
                        if let Some((mat, canon_dest)) = selected
                            && let Ok(Some(identity)) =
                                BinaryFileIdentity::from_path_no_follow(&canon_dest)
                        {
                            let logical_key = BinaryBaseLogicalKey {
                                emit_dir: canonicalize_best_effort(&mapping.emit_root),
                                ..cand.logical_key.clone()
                            };
                            let entry = BinaryBaseStatEntry {
                                emit_path: canon_dest,
                                logical_key,
                                identity,
                                digest: mat.digest.clone(),
                                size_bytes: mat.size_bytes,
                                mutated_by_postprocess: mat.mutated_by_postprocess,
                                is_executable: mat.is_executable,
                                last_used_seq: 0,
                            };
                            let _ = tokio::time::timeout(
                                Duration::from_millis(500),
                                dc.record_binary_base(&entry),
                            )
                            .await;
                        }
                    }
                    return Ok(output);
                }
                AttemptOutcome::RetryWithoutTreeBundles => {
                    let _ = dc
                        .invalidate_cluster_status(&config.client.coordinator_url)
                        .await;
                    continue;
                }
                AttemptOutcome::Fallback {
                    disable_shardable_fallback: no_shard,
                    reason,
                    user_notice,
                    ..
                } => {
                    if let Some(notice) = user_notice {
                        eprintln!("shardc: {notice}");
                    }
                    disable_shardable_fallback =
                        no_shard || preserve_manifest_env_paths || preserve_out_dir_env_path;
                    if (preserve_manifest_env_paths
                        || preserve_out_dir_env_path
                        || ws_rel.is_some()
                        || is_clippy
                        || stripped_linker_plugin_lto)
                        && reason
                            .as_deref()
                            .is_some_and(|r| r.to_ascii_lowercase().contains("no eligible"))
                    {
                        let _ = dc
                            .invalidate_cluster_status(&config.client.coordinator_url)
                            .await;
                    }
                    fallback_reason = reason;
                    final_pipelined_emitted = pipelined_emitted;
                    break;
                }
            }
        }

        if let (Some(t), Some(reason)) = (trace.as_mut(), fallback_reason.as_deref())
            && t.outcome() != "local_fallback"
        {
            t.set_fallback(reason);
        }
        let suppress_metadata_artifact_line = stream_stdio && final_pipelined_emitted.is_some();
        return run_shardable_or_local_fallback(
            if disable_shardable_fallback {
                None
            } else {
                shardable_fallback
            },
            fallback_dag_ctx,
            daemon,
            config,
            rustc_path,
            args,
            cwd,
            client_env,
            inherit_os_env,
            stream_stdio,
            &dag_store,
            manifest_dir,
            out_dir_env,
            final_pipelined_emitted.as_ref(),
            suppress_metadata_artifact_line,
            crate_time_key.as_deref(),
            fallback_reason.as_deref(),
            host_build_recipe.as_ref(),
            trace.as_mut(),
        )
        .await;
    }

    let collect_started = trace.is_some().then(Instant::now);
    let collected_res = try_collect_cargo_inputs_with_options(
        &classified,
        &resolved_deps,
        manifest_dir,
        out_dir_env,
        config.client.max_source_bytes,
        CollectOptions {
            use_tree_bundles: false,
            out_dir_hygiene: config.client.out_dir_hygiene,
        },
    );
    if let (Some(t), Some(started)) = (trace.as_mut(), collect_started) {
        t.add_collect_ms(started.elapsed().as_millis() as u64);
    }
    let mut collected = match collected_res {
        Ok(c) => c,
        Err(err) => {
            let reason = err.fallback_reason();
            tracing::debug!(
                reason,
                "input collection failed or exceeded budget; falling back to local rustc"
            );
            if let Some(t) = trace.as_mut() {
                t.set_fallback(reason);
            }
            return run_shardable_or_local_fallback(
                shardable_fallback,
                fallback_dag_ctx,
                daemon,
                config,
                rustc_path,
                args,
                cwd,
                client_env,
                inherit_os_env,
                stream_stdio,
                &dag_store,
                manifest_dir,
                out_dir_env,
                None,
                false,
                None,
                Some(reason),
                host_build_recipe.as_ref(),
                trace.as_mut(),
            )
            .await;
        }
    };
    if let Some((canonical_path, digest, bytes, _source_path)) = clippy_conf_external {
        collected.input_manifest.push(InputFile {
            canonical_path,
            digest: digest.clone(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            symlink_target: String::new(),
        });
        collected
            .input_manifest
            .sort_by(|a, b| a.canonical_path.cmp(&b.canonical_path));
        collected.source_bytes = collected.source_bytes.saturating_add(bytes.len() as u64);
        collected.blob_bytes.insert(digest, bytes);
    }
    if let Some(t) = trace.as_mut() {
        t.set_input_files(collected.input_manifest.len() as u32);
    }

    let mut initial_direct_remap_args = portable_canonical_remap_args(
        manifest_dir,
        classified.input_rs_is_relative,
        is_workspace_crate,
        &collected.client_src_root,
        cwd,
        false,
        out_dir_env.is_some(),
    );
    append_emit_dir_remap_arg(
        &mut initial_direct_remap_args,
        candidate_emit_remap.as_deref(),
    );
    let normalized_args = finalize_remote_normalized_args(
        base_normalized_args.clone(),
        classified.input_rs_arg_idx,
        &collected.rel_rs_canonical,
        None,
        &initial_direct_remap_args,
        &extra_dep_args,
        forced_split_debuginfo,
    );

    let req = ExecuteRequest {
        protocol_version: PROTOCOL_VERSION,
        rustc_release: toolchain.release,
        rustc_commit_hash: toolchain.commit_hash,
        rustc_commit_date: toolchain.commit_date,
        host_triple: effective_host_triple,
        target_triple,
        llvm_version: toolchain.llvm_version,
        normalized_args,
        normalized_env,
        input_manifest: collected.input_manifest,
        no_cache,
        client_glibc,
        local_idle_slots: 0,
        rustup_toolchain_hint,
        local_speed_score: 0.0,
        inline_inputs: Vec::new(),
        estimated_duration_ms: 0,
        allow_cgu_sharding: if is_clippy { false } else { allow_cgu_sharding },
        crates_io_hints: Vec::new(),
        omit_output_blobs,
        session_id: String::new(),
        prefer_remote_queue,
        link_mode,
        min_worker_glibc,
        max_worker_glibc,
        source_bytes: collected.source_bytes,
        is_workspace_crate,
        parallel_frontend_threads: if is_clippy {
            0
        } else {
            config.client.parallel_frontend_threads
        },
        driver_kind: if is_clippy {
            DriverKind::Clippy as i32
        } else {
            DriverKind::Rustc as i32
        },
        rustdoc_merge_mode: crate::proto::RustdocMergeMode::RustdocMergeDefault as i32,
        real_ws_manifest_root: String::new(),
        thinlto_mode: 0,
        delta_base_digest: String::new(),
    };

    let emit_renames = build_extra_filename_emit_renames(
        classified.crate_name.as_deref(),
        classified.extra_filename.as_deref(),
    );
    let ws_manifest = if is_workspace_crate && !classified.has_user_src_remap {
        manifest_dir
            .and_then(|mdir| {
                discover_workspace_root_manifest(mdir, cwd, config.client.max_source_bytes)
            })
            .filter(|wm| {
                collected.source_bytes.saturating_add(wm.bytes.len() as u64)
                    <= config.client.max_source_bytes
            })
    } else {
        None
    };
    let direct_ws_rel = if is_workspace_crate && !classified.has_user_src_remap {
        workspace_relative_subdir(
            manifest_dir,
            classified.input_rs_is_relative,
            &collected.client_src_root,
            cwd,
        )
    } else {
        None
    };
    let ws_extra_files = if is_workspace_crate
        && !classified.has_user_src_remap
        && let Some(rel) = direct_ws_rel.as_deref().filter(|r| !r.is_empty())
        && let Some(mdir) = manifest_dir
    {
        discover_workspace_extra_files(
            mdir,
            cwd,
            rel,
            Some(&classified.input_rs_abs),
            config.client.max_source_bytes,
        )
    } else {
        Vec::new()
    };
    let mut mapping = PathMapping {
        src_root: collected.client_src_root,
        out_dir_root: out_dir_env_norm.clone(),
        emit_root: classified.client_out_dir,
        dep_dirs,
        native_dirs,
        canonical_manifest_dir: None,
        canonical_ws_root: None,
        ws_manifest_host_path: None,
        clippy_conf_root,
        synthetic_clippy_conf_dir: canonical_clippy_conf_dir.map(str::to_string),
        emit_renames,
    };

    let direct_manifest_env_ctx = DirectManifestEnvCtx {
        real_manifest_mount_eligible,
        real_manifest_mount_any_crate_eligible,
        real_out_dir_mount_eligible,
        proactive_manifest_env_key,
        out_dir_env,
        input_rs_abs: &classified.input_rs_abs,
        direct_extern_crates: &direct_extern_crates,
        base_normalized_args: &base_normalized_args,
        input_rs_arg_idx: classified.input_rs_arg_idx,
        rel_rs_canonical: &collected.rel_rs_canonical,
        extra_dep_args: &extra_dep_args,
        input_rs_is_relative: classified.input_rs_is_relative,
        is_workspace_crate,
        has_user_src_remap: classified.has_user_src_remap,
        forced_split_debuginfo,
        clippy_env_options,
        ws_manifest: ws_manifest.as_ref(),
        ws_extra_files: &ws_extra_files,
        transparent_thinlto_eligible_args: classified.transparent_thinlto_eligible_args,
        stripped_linker_plugin_lto,
        emit_remap_target: candidate_emit_remap.as_deref(),
    };

    match try_remote_execute(
        config,
        req,
        &mut collected.blob_bytes,
        &collected.stub_input_paths,
        emit_stubs,
        is_remote_link,
        is_proc_macro_crate,
        is_test_crate,
        classified.debuginfo_enabled,
        &direct_manifest_env_ctx,
        &classified.external_native_search_dirs,
        &classified.external_framework_search_dirs,
        &classified.native_search_dirs,
        &proactive_libs,
        needs_external_sysroot,
        min_macos_version_override.as_deref(),
        &dag_native_libs,
        &mut mapping,
        manifest_dir,
        cwd,
        client_env,
        &dag_store,
        &resolved_deps.direct_dep_entries,
        host_build_recipe.as_ref(),
        shadow_taint_record.as_ref(),
        resolved_deps.has_shadow_tainted_inputs,
    )
    .await
    {
        Ok(RemoteExecuteOutcome::Completed(out)) => {
            if let Some(t) = trace.as_mut() {
                t.set_outcome("remote_miss", None);
            }
            Ok(out)
        }
        Ok(RemoteExecuteOutcome::MissingStubs(missing_stubs)) => {
            if let Some(t) = trace.as_mut() {
                t.set_outcome("error", Some("missing_stubs".to_string()));
            }
            Ok(missing_stub_wrap_output(&missing_stubs, &dag_store, stream_stdio))
        }
        Ok(RemoteExecuteOutcome::Fallback {
            disable_shardable_fallback,
            reason,
        }) => {
            let reason_str = reason.unwrap_or_else(|| "direct_remote_fallback".to_string());
            if let Some(t) = trace.as_mut() {
                t.set_fallback(reason_str.clone());
            }
            run_shardable_or_local_fallback(
                if disable_shardable_fallback {
                    None
                } else {
                    shardable_fallback
                },
                fallback_dag_ctx,
                daemon,
                config,
                rustc_path,
                args,
                cwd,
                client_env,
                inherit_os_env,
                stream_stdio,
                &dag_store,
                manifest_dir,
                out_dir_env,
                None,
                false,
                crate_time_key.as_deref(),
                Some(&reason_str),
                host_build_recipe.as_ref(),
                trace.as_mut(),
            )
            .await
        }
        Err(err) => {
            let trial_notice = err
                .chain()
                .find_map(|c| c.downcast_ref::<tonic::Status>())
                .and_then(crate::client::daemon::parse_trial_limit_notice);
            let effective_shardable_fallback = if let Some(notice) = trial_notice {
                eprintln!("shardc: {notice}");
                None
            } else {
                tracing::warn!(error = %err, "remote execution failed; falling back to local rustc");
                shardable_fallback
            };
            let reason_str = format!("direct_remote_error: {err}");
            if let Some(t) = trace.as_mut() {
                t.set_fallback(reason_str.clone());
            }
            run_shardable_or_local_fallback(
                effective_shardable_fallback,
                fallback_dag_ctx,
                daemon,
                config,
                rustc_path,
                args,
                cwd,
                client_env,
                inherit_os_env,
                stream_stdio,
                &dag_store,
                manifest_dir,
                out_dir_env,
                None,
                false,
                crate_time_key.as_deref(),
                Some(&reason_str),
                host_build_recipe.as_ref(),
                trace.as_mut(),
            )
            .await
        }
    }
}

pub fn format_human_bytes(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * KIB;
    const GIB: u64 = 1024 * MIB;
    if bytes < KIB {
        format!("{bytes} B")
    } else if bytes < MIB {
        format!("{:.2} KiB", (bytes as f64) / (KIB as f64))
    } else if bytes < GIB {
        format!("{:.2} MiB", (bytes as f64) / (MIB as f64))
    } else {
        format!("{:.2} GiB", (bytes as f64) / (GIB as f64))
    }
}

pub fn format_cluster_status(coordinator_url: &str, status: &ClusterStatus) -> String {
    use std::fmt::Write;

    let total_lookups = status
        .action_cache_hits
        .saturating_add(status.action_cache_misses);
    let hit_rate = if total_lookups == 0 {
        0.0
    } else {
        (status.action_cache_hits as f64) * 100.0 / (total_lookups as f64)
    };

    let mut out = String::new();
    let _ = writeln!(out, "Coordinator: {coordinator_url}");
    let _ = writeln!(out, "Online workers: {}", status.workers.len());
    let _ = writeln!(out, "Cluster cores: {}", status.cluster_cores);
    let _ = writeln!(out, "Active jobs: {}", status.total_active_jobs);
    let _ = writeln!(
        out,
        "CAS: {} blobs ({})",
        status.cas_blob_count,
        format_human_bytes(status.cas_total_bytes)
    );
    let _ = writeln!(
        out,
        "Action Cache: {} entries (hits: {}, misses: {}, hit rate: {:.1}%)",
        status.action_cache_entries,
        status.action_cache_hits,
        status.action_cache_misses,
        hit_rate
    );

    if !status.workers.is_empty() {
        let _ = writeln!(out, "Workers:");
        for w in &status.workers {
            let glibc = match w.glibc_version {
                Some(g) => format!("{}.{}", g.major, g.minor),
                None => "n/a".to_string(),
            };
            let auto_install = if w.auto_install_toolchains {
                "on"
            } else {
                "off"
            };
            let hb = if w.last_heartbeat_ms_ago < 1000 {
                format!("{}ms", w.last_heartbeat_ms_ago)
            } else {
                format!("{:.1}s", (w.last_heartbeat_ms_ago as f64) / 1000.0)
            };
            let toolchains = if w.toolchains.is_empty() {
                "none".to_string()
            } else {
                w.toolchains
                    .iter()
                    .map(|tc| {
                        let extras: Vec<&str> = tc
                            .target_triples
                            .iter()
                            .filter(|t| t.as_str() != tc.host_triple)
                            .map(String::as_str)
                            .collect();
                        let mut badges = String::new();
                        if tc.cgu_sharding_supported {
                            badges.push_str(", cgu-shard");
                        }
                        if tc.bitcode_sharding_supported {
                            badges.push_str(", bc-shard");
                        }
                        if tc.cranelift_supported {
                            badges.push_str(", cranelift");
                        }
                        if extras.is_empty() {
                            format!("{} ({}{})", tc.rustc_release, tc.host_triple, badges)
                        } else {
                            format!(
                                "{} ({} [+{}]{})",
                                tc.rustc_release,
                                tc.host_triple,
                                extras.join(","),
                                badges
                            )
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let rtt = if w.rtt_ms.is_finite() && w.rtt_ms > 0.0 {
                format!(", rtt={:.1}ms", w.rtt_ms)
            } else {
                String::new()
            };
            let sandbox = if !w.sandbox_mode.is_empty() {
                format!(", sandbox={}", w.sandbox_mode)
            } else {
                String::new()
            };
            let _ = writeln!(
                out,
                "  - {}: {}/{} jobs, {} cores, speed={:.2}{}, glibc={}, auto-install={}, hb={}{}, toolchains=[{}]",
                w.worker_id,
                w.active_jobs,
                w.max_concurrent_jobs,
                w.cpu_cores,
                w.speed_score,
                rtt,
                glibc,
                auto_install,
                hb,
                sandbox,
                toolchains
            );
        }
    }

    out
}

#[derive(Debug, Clone, Copy, Default)]
pub struct StatusOptions {
    pub verbose: bool,
    pub json: bool,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct LocalDaemonStatusJson {
    pub state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uptime_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_builds: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_scripts: Option<crate::client::daemon::BuildScriptCacheStats>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct LocalCargoStatusJson {
    pub shim_active: bool,
    pub shim_summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_rustc: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_rustc_supported: Option<bool>,
}

#[derive(Debug, Clone)]
struct StatusCardData {
    coordinator_url: String,
    rtt_ms: u64,
    status: ClusterStatus,
    whoami: Option<crate::proto::WhoAmIResponse>,
    local_cargo: LocalCargoStatusJson,
    local_daemon: LocalDaemonStatusJson,
    now_unix_secs: u64,
}

fn format_uptime_compact(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m{}s", secs / 60, secs % 60)
    } else if secs < 86_400 {
        format!("{}h{}m", secs / 3600, (secs % 3600) / 60)
    } else {
        format!("{}d{}h", secs / 86_400, (secs % 86_400) / 3600)
    }
}

fn format_isolation_label(raw: &str) -> Option<&str> {
    match raw.trim() {
        "" => None,
        "kvm-microvm" => Some("KVM microVM (zero-network)"),
        "linux-ns" => Some("Linux namespace sandbox"),
        "sandboxed" => Some("Sandboxed"),
        "mixed" => Some("Mixed isolation"),
        "none" => Some("Unsandboxed"),
        other => Some(other),
    }
}

fn effective_burst_cores(
    status: &ClusterStatus,
    whoami: Option<&crate::proto::WhoAmIResponse>,
) -> u32 {
    let tenant_cap = whoami
        .and_then(|w| w.quotas.as_ref())
        .map(|q| q.max_concurrent_jobs)
        .unwrap_or(0);
    let cluster_burst = status.advertised_burst_cores;
    match (tenant_cap, cluster_burst) {
        (t, c) if t > 0 && c > 0 => t.min(c),
        (t, 0) if t > 0 => t,
        (0, c) => c,
        _ => 0,
    }
}

fn probe_local_cargo_status(
    config: &Config,
    cwd: &Path,
    status: &ClusterStatus,
    local_rustc_release: Option<String>,
) -> LocalCargoStatusJson {
    let disabled_by_env = std::env::var("SHARDC_DISABLE")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));

    let (shim_active, shim_summary) = if disabled_by_env {
        (false, "disabled via SHARDC_DISABLE=1".to_string())
    } else if config.client.cargo_shim == Some(false) {
        (false, "shim disabled (run `shardc enable`)".to_string())
    } else {
        let path_env = std::env::var_os("PATH");
        let first_cargo =
            crate::client::onboard::first_executable_cargo_on_path(cwd, path_env.as_deref());
        let current_exe = std::env::current_exe().ok();
        let points_to_shardc = first_cargo
            .as_deref()
            .zip(current_exe.as_deref())
            .is_some_and(|(fc, ce)| {
                let canon_match = crate::platform::canonicalize_clean(fc)
                    .ok()
                    .zip(crate::platform::canonicalize_clean(ce).ok())
                    .is_some_and(|(a, b)| a == b);
                canon_match
                    || (cfg!(not(unix))
                        && crate::platform::files_match_by_identity_or_hash(fc, ce))
            });
        if points_to_shardc {
            (true, "shim active".to_string())
        } else {
            (false, "shim not on PATH (use `shardc cargo`)".to_string())
        }
    };

    let local_rustc_supported = local_rustc_release.as_deref().and_then(|rel| {
        if status.workers.is_empty() {
            return None;
        }
        let matched = status
            .workers
            .iter()
            .any(|w| w.toolchains.iter().any(|tc| tc.rustc_release == rel));
        Some(matched)
    });

    LocalCargoStatusJson {
        shim_active,
        shim_summary,
        local_rustc: local_rustc_release,
        local_rustc_supported,
    }
}

async fn probe_local_daemon_status(config: &Config) -> LocalDaemonStatusJson {
    let Ok((socket_path, _)) = config.daemon_socket_path_readonly() else {
        return LocalDaemonStatusJson {
            state: "idle",
            pid: None,
            uptime_secs: None,
            active_builds: None,
            detail: Some("starts automatically on next build".to_string()),
            build_scripts: None,
        };
    };

    match crate::client::daemon::DaemonClient::for_socket(&socket_path)
        .get_info(Duration::from_millis(500))
        .await
    {
        Ok(info) => {
            let build_scripts = if info.build_script_stats.total_activity() > 0 {
                Some(info.build_script_stats)
            } else {
                None
            };
            LocalDaemonStatusJson {
                state: "running",
                pid: Some(info.pid),
                uptime_secs: Some(info.uptime_secs),
                active_builds: Some(info.active_builds),
                detail: None,
                build_scripts,
            }
        }
        Err(
            crate::client::daemon::DaemonGetInfoError::NotRunning(_)
            | crate::client::daemon::DaemonGetInfoError::Io(_),
        ) => LocalDaemonStatusJson {
            state: "idle",
            pid: None,
            uptime_secs: None,
            active_builds: None,
            detail: Some("starts automatically on next build".to_string()),
            build_scripts: None,
        },
        Err(crate::client::daemon::DaemonGetInfoError::ProtocolMismatch(detail)) => {
            LocalDaemonStatusJson {
                state: "mismatch",
                pid: None,
                uptime_secs: None,
                active_builds: None,
                detail: Some(detail),
                build_scripts: None,
            }
        }
    }
}

fn format_status_card(data: &StatusCardData, style: &crate::client::onboard::CliStyle) -> String {
    use std::fmt::Write;

    let status = &data.status;
    let whoami = data.whoami.as_ref();
    let is_cloud = crate::client::onboard::is_cloud_coordinator_url(&data.coordinator_url);
    let host_display = crate::client::onboard::coordinator_display_host(&data.coordinator_url);

    let suspended = whoami.is_some_and(|w| w.suspended);
    let trial_limit_reached = whoami.is_some_and(|w| w.trial_limit_reached);

    let (pill_plain, pill_ansi, dot_color) = if suspended {
        (" SUSPENDED ", style.pill_fail, style.red)
    } else if trial_limit_reached {
        (" TRIAL LIMIT ", style.pill_warn, style.yellow)
    } else if !status.workers.is_empty() {
        (" READY ", style.pill_ready, style.green)
    } else if status.advertised_burst_cores > 0 {
        (" STANDBY ", style.pill_info, style.cyan)
    } else {
        (" NO WORKERS ", style.pill_warn, style.yellow)
    };
    let pill_styled = format!("{pill_ansi}{pill_plain}{}", style.reset);

    let burst_cores = effective_burst_cores(status, whoami);
    let compute_sub = if burst_cores > status.cluster_cores {
        format!(
            "{} warm CPUs (bursts to {burst_cores})",
            status.cluster_cores
        )
    } else if status.workers.is_empty() {
        "0 workers online".to_string()
    } else {
        format!("{} CPUs online", status.cluster_cores)
    };
    let subtitle = format!("{host_display} · {}ms · {compute_sub}", data.rtt_ms);

    let mut out = String::new();
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "{}",
        crate::client::onboard::render_cli_card_banner(
            "shardc status",
            env!("CARGO_PKG_VERSION"),
            pill_plain,
            &pill_styled,
            Some(&subtitle),
            78,
            style,
        )
    );

    // 1. Coordinator
    let _ = writeln!(
        out,
        "  {}●{} Coordinator     {}  {}· {}ms{}",
        dot_color, style.reset, host_display, style.dim, data.rtt_ms, style.reset
    );

    // 2. Compute
    let jobs_label = if status.total_active_jobs == 1 {
        "1 active job".to_string()
    } else {
        format!("{} active jobs", status.total_active_jobs)
    };
    if burst_cores > status.cluster_cores {
        let _ = writeln!(
            out,
            "  {}✓{} Compute         {} warm CPUs · bursts up to {} CPUs  {}· {}{}",
            style.green,
            style.reset,
            status.cluster_cores,
            burst_cores,
            style.dim,
            jobs_label,
            style.reset
        );
    } else {
        let workers_label = if status.workers.len() == 1 {
            "1 worker".to_string()
        } else {
            format!("{} workers", status.workers.len())
        };
        let icon = if status.workers.is_empty() {
            format!("{}!{}", style.yellow, style.reset)
        } else {
            format!("{}✓{}", style.green, style.reset)
        };
        let _ = writeln!(
            out,
            "  {icon} Compute         {} cores  {}· {workers_label} online · {jobs_label}{}",
            status.cluster_cores, style.dim, style.reset
        );
    }

    // 3. Cache
    let total_lookups = status
        .action_cache_hits
        .saturating_add(status.action_cache_misses);
    let hit_rate = if total_lookups == 0 {
        0.0
    } else {
        (status.action_cache_hits as f64) * 100.0 / (total_lookups as f64)
    };
    let cas_quota_bytes = whoami
        .and_then(|w| w.quotas.as_ref())
        .map(|q| q.max_private_cas_bytes)
        .filter(|&b| b > 0)
        .or(status.cas_max_bytes.filter(|&b| b > 0));
    let used_str = format_human_bytes(status.cas_total_bytes);
    let size_part = match cas_quota_bytes {
        Some(quota) if status.cas_total_bytes > 0 => {
            let pct = (status.cas_total_bytes as f64) * 100.0 / (quota as f64);
            format!(
                "{used_str} / {} ({pct:.1}%)",
                crate::client::onboard::format_cas_gib(quota)
            )
        }
        Some(quota) => format!(
            "{used_str} / {}",
            crate::client::onboard::format_cas_gib(quota)
        ),
        None => format!("{used_str} ({} blobs)", status.cas_blob_count),
    };
    let hit_part = if total_lookups == 0 && status.cas_total_bytes == 0 {
        format!("{}no cached builds yet{}", style.dim, style.reset)
    } else {
        format!(
            "{:.1}% hit rate {}({} hits, {} misses){}",
            hit_rate, style.dim, status.action_cache_hits, status.action_cache_misses, style.reset
        )
    };
    let _ = writeln!(
        out,
        "  {}✓{} Cache           {size_part} · {hit_part}",
        style.green, style.reset
    );

    // 4. Local cargo + rustc
    let rustc_mismatch = data.local_cargo.local_rustc_supported == Some(false)
        && !status.supports_auto_install;
    let cargo_warn = !data.local_cargo.shim_active || rustc_mismatch;
    let cargo_icon = if cargo_warn {
        format!("{}!{}", style.yellow, style.reset)
    } else {
        format!("{}✓{}", style.green, style.reset)
    };
    let rustc_part = match (
        data.local_cargo.local_rustc.as_deref(),
        data.local_cargo.local_rustc_supported,
    ) {
        (Some(rel), Some(true)) => format!(" · rustc {rel} supported"),
        (Some(rel), Some(false)) if status.supports_auto_install => {
            format!(" · rustc {rel} {}(auto-installs on build){}", style.dim, style.reset)
        }
        (Some(rel), Some(false)) => {
            format!(
                " · {}rustc {rel} not on cluster (local fallback){}",
                style.yellow, style.reset
            )
        }
        (Some(rel), None) => format!(" · rustc {rel}"),
        (None, _) => String::new(),
    };
    let _ = writeln!(
        out,
        "  {cargo_icon} Local cargo     {}{rustc_part}",
        data.local_cargo.shim_summary
    );

    // 5. Local daemon
    match data.local_daemon.state {
        "running" => {
            let pid = data.local_daemon.pid.unwrap_or(0);
            let up = format_uptime_compact(data.local_daemon.uptime_secs.unwrap_or(0));
            let active = data.local_daemon.active_builds.unwrap_or(0);
            let b_label = if active == 1 {
                "1 active build".to_string()
            } else {
                format!("{active} active builds")
            };
            let _ = writeln!(
                out,
                "  {}✓{} Local daemon    running  {}· pid {pid} · up {up} · {b_label}{}",
                style.green, style.reset, style.dim, style.reset
            );
        }
        "mismatch" => {
            let _ = writeln!(
                out,
                "  {}!{} Local daemon    {}version mismatch (run `shardc daemon restart`){}",
                style.yellow, style.reset, style.yellow, style.reset
            );
        }
        _ => {
            let _ = writeln!(
                out,
                "  {}✓{} Local daemon    {}idle · starts automatically on next build{}",
                style.green, style.reset, style.dim, style.reset
            );
        }
    }

    if let Some(s) = data
        .local_daemon
        .build_scripts
        .as_ref()
        .filter(|s| s.total_activity() > 0)
    {
        let _ = writeln!(
            out,
            "  {}✓{} Build scripts   {} hits ({} local, {} remote) {}· {} miss · {} pub · {} disqual{}",
            style.green,
            style.reset,
            s.local_hits + s.remote_hits,
            s.local_hits,
            s.remote_hits,
            style.dim,
            s.misses,
            s.published,
            s.disqualifications,
            style.reset
        );
    }

    // 6. Isolation & Priority
    let isolation_label = format_isolation_label(&status.isolation_mode);
    let priority_weight = whoami
        .and_then(|w| w.quotas.as_ref())
        .map(|q| q.fair_share_weight)
        .filter(|&w| w > 1);
    if isolation_label.is_some() || priority_weight.is_some() {
        let mut parts = Vec::new();
        if let Some(iso) = isolation_label {
            parts.push(iso.to_string());
        }
        if let Some(w) = priority_weight {
            parts.push(format!("{w}x priority"));
        }
        let _ = writeln!(
            out,
            "  {}✓{} Isolation       {}",
            style.green,
            style.reset,
            parts.join(" · ")
        );
    }

    // 7. Trial & Suspended warnings (if applicable)
    if let Some(w) = whoami {
        if let Some(line) = crate::client::onboard::format_trial_status_line(
            w.trial_active_compile_ms,
            w.trial_max_active_compile_ms,
            w.trial_expires_at_unix_secs,
            w.trial_limit_reached,
            data.now_unix_secs,
        ) {
            let icon = if w.trial_limit_reached {
                format!("{}!{}", style.yellow, style.reset)
            } else {
                format!("{}✓{}", style.green, style.reset)
            };
            let _ = writeln!(out, "  {icon} Trial           {line}");
        }
        if w.suspended {
            let _ = writeln!(
                out,
                "  {}!{} Warning         {}account is suspended (check billing: https://shardc.dev/dashboard#billing){}",
                style.yellow, style.reset, style.yellow, style.reset
            );
        }
    }

    let _ = writeln!(out);
    if is_cloud {
        let _ = writeln!(
            out,
            "{}Dashboard →{} {}https://shardc.dev/dashboard{}  {}·  run `shardc status --verbose` or `shardc doctor`{}",
            style.dim, style.reset, style.cyan, style.reset, style.dim, style.reset
        );
    } else {
        let _ = writeln!(
            out,
            "{}Tip: run `shardc status --verbose` or `shardc doctor` for full diagnostics.{}",
            style.dim, style.reset
        );
    }

    out
}

pub async fn run_status(config: &Config) -> anyhow::Result<()> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    run_status_with_options(config, &cwd, StatusOptions::default()).await
}

pub async fn run_status_with_options(
    config: &Config,
    cwd: &Path,
    opts: StatusOptions,
) -> anyhow::Result<()> {
    let t0 = Instant::now();
    let channel = connect_coordinator_channel(config, Duration::from_secs(5)).await?;
    let mut identity_client = IdentityServiceClient::new(channel.clone())
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
    let mut client = ExecutionServiceClient::new(channel)
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

    let cwd_owned = cwd.to_path_buf();
    let rustc_fut = tokio::task::spawn_blocking(move || {
        let rustc_bin = std::env::var_os("RUSTC")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("rustc"));
        crate::toolchain::probe_rustc_binary_in_dir(&rustc_bin, Some(&cwd_owned))
            .ok()
            .flatten()
            .map(|tc| tc.info.rustc_release)
    });
    let daemon_fut = probe_local_daemon_status(config);
    let status_fut = async {
        let res = client
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await;
        let elapsed_ms = t0.elapsed().as_millis() as u64;
        (res, elapsed_ms)
    };
    let whoami_fut = tokio::time::timeout(
        Duration::from_secs(5),
        identity_client.who_am_i(WhoAmIRequest {}),
    );

    let ((status_res, rtt_ms), whoami_res, local_daemon, rustc_res) =
        tokio::join!(status_fut, whoami_fut, daemon_fut, rustc_fut);

    let status = status_res?.into_inner();
    let whoami = whoami_res.ok().and_then(|r| r.ok()).map(|r| r.into_inner());
    let local_rustc_release = rustc_res.ok().flatten();
    let local_cargo = probe_local_cargo_status(config, cwd, &status, local_rustc_release);
    let now_unix_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    if opts.json {
        let total_lookups = status
            .action_cache_hits
            .saturating_add(status.action_cache_misses);
        let hit_rate_pct = if total_lookups == 0 {
            0.0
        } else {
            (status.action_cache_hits as f64) * 100.0 / (total_lookups as f64)
        };
        let trial_status = whoami.as_ref().and_then(|w| {
            crate::client::onboard::format_trial_status_line(
                w.trial_active_compile_ms,
                w.trial_max_active_compile_ms,
                w.trial_expires_at_unix_secs,
                w.trial_limit_reached,
                now_unix_secs,
            )
        });
        let workers: Vec<StatusWorkerSummaryJson> = status
            .workers
            .iter()
            .map(|w| StatusWorkerSummaryJson {
                worker_id: w.worker_id.clone(),
                cpu_cores: w.cpu_cores,
                max_concurrent_jobs: w.max_concurrent_jobs,
                active_jobs: w.active_jobs,
                toolchains: w.toolchains.iter().map(|t| t.rustc_release.clone()).collect(),
                sandbox_mode: w.sandbox_mode.clone(),
                last_heartbeat_ms_ago: w.last_heartbeat_ms_ago,
            })
            .collect();
        let payload = serde_json::json!({
            "coordinator_url": config.client.coordinator_url,
            "rtt_ms": rtt_ms,
            "workers_online": status.workers.len(),
            "warm_cores": status.cluster_cores,
            "burst_cores": effective_burst_cores(&status, whoami.as_ref()),
            "active_jobs": status.total_active_jobs,
            "isolation_mode": status.isolation_mode,
            "cas_blob_count": status.cas_blob_count,
            "cas_total_bytes": status.cas_total_bytes,
            "cas_quota_bytes": whoami.as_ref().and_then(|w| w.quotas.as_ref()).map(|q| q.max_private_cas_bytes).filter(|&b| b > 0).or(status.cas_max_bytes),
            "action_cache_entries": status.action_cache_entries,
            "action_cache_hits": status.action_cache_hits,
            "action_cache_misses": status.action_cache_misses,
            "hit_rate_pct": hit_rate_pct,
            "local_cargo": local_cargo,
            "local_daemon": local_daemon,
            "trial": trial_status,
            "suspended": whoami.as_ref().map(|w| w.suspended),
            "workers": workers,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
        return Ok(());
    }

    let style = crate::client::onboard::CliStyle::for_tty(std::io::stdout().is_terminal());
    let data = StatusCardData {
        coordinator_url: config.client.coordinator_url.clone(),
        rtt_ms,
        status,
        whoami,
        local_cargo,
        local_daemon,
        now_unix_secs,
    };

    print!("{}", format_status_card(&data, &style));

    if opts.verbose {
        println!();
        print!(
            "{}",
            format_cluster_status(&data.coordinator_url, &data.status)
        );
    }

    Ok(())
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct StatusWorkerSummaryJson {
    pub worker_id: String,
    pub cpu_cores: u32,
    pub max_concurrent_jobs: u32,
    pub active_jobs: u32,
    pub toolchains: Vec<String>,
    pub sandbox_mode: String,
    pub last_heartbeat_ms_ago: u64,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct StatusReportJson {
    pub reachable: bool,
    pub coordinator_url: Option<String>,
    pub config_path: Option<String>,
    pub config_loaded: bool,
    pub config_error: Option<String>,
    pub error: Option<String>,
    pub workers_online: usize,
    pub cluster_cores: u32,
    pub advertised_burst_cores: u32,
    pub total_active_jobs: u32,
    pub cas_blob_count: u64,
    pub cas_total_bytes: u64,
    pub action_cache_entries: u64,
    pub action_cache_hits: u64,
    pub action_cache_misses: u64,
    pub workers: Vec<StatusWorkerSummaryJson>,
    pub auth_authenticated: bool,
    pub auth_role: Option<String>,
    pub auth_tenant_id: Option<String>,
    pub auth_suspended: Option<bool>,
    pub trial_status: Option<String>,
    pub trial_limit_reached: Option<bool>,
    pub cargo_shim_active: bool,
    pub cargo_shim_detail: String,
    pub rustc_wrapper_warning: Option<String>,
}

pub async fn collect_status_report(
    cli_config_path: Option<&Path>,
    coordinator_override: Option<&str>,
    tls_ca_cert_override: Option<&Path>,
    auth_token_file_override: Option<&Path>,
) -> StatusReportJson {
    let env_config_path = std::env::var("SHARDC_CONFIG")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let default_config_path = Config::default_config_path();
    let explicit_config = cli_config_path.is_some() || env_config_path.is_some();
    let default_exists = default_config_path.as_ref().is_some_and(|p| p.exists());
    let resolved_config_path = if explicit_config || default_exists {
        cli_config_path
            .map(PathBuf::from)
            .or(env_config_path)
            .or(default_config_path)
    } else {
        None
    };
    let config_path = resolved_config_path.as_ref().map(|p| p.display().to_string());

    let mut cfg = match Config::load(cli_config_path) {
        Ok(cfg) => cfg,
        Err(e) => {
            let env_assessment = crate::client::doctor::inspect_agent_env(None, false);
            return StatusReportJson {
                reachable: false,
                coordinator_url: None,
                config_path,
                config_loaded: false,
                config_error: Some(e.to_string()),
                error: Some("failed to load shardc config".to_string()),
                workers_online: 0,
                cluster_cores: 0,
                advertised_burst_cores: 0,
                total_active_jobs: 0,
                cas_blob_count: 0,
                cas_total_bytes: 0,
                action_cache_entries: 0,
                action_cache_hits: 0,
                action_cache_misses: 0,
                workers: Vec::new(),
                auth_authenticated: false,
                auth_role: None,
                auth_tenant_id: None,
                auth_suspended: None,
                trial_status: None,
                trial_limit_reached: None,
                cargo_shim_active: env_assessment.cargo_shim_active,
                cargo_shim_detail: env_assessment.cargo_shim_detail,
                rustc_wrapper_warning: env_assessment.rustc_wrapper_warning,
            };
        }
    };

    let config_loaded = explicit_config || default_exists;
    if let Some(url) = coordinator_override {
        cfg.client.coordinator_url = url.to_string();
    }
    if let Some(ca) = tls_ca_cert_override {
        cfg.client.tls_ca_cert = Some(ca.to_path_buf());
    }
    if let Some(tf) = auth_token_file_override {
        cfg.client.auth_token_file = Some(tf.to_path_buf());
        cfg.client.auth_token_env = None;
    }

    let has_coordinator_env = std::env::var_os("SHARDC_COORDINATOR").is_some_and(|v| !v.is_empty());
    let env_assessment = crate::client::doctor::inspect_agent_env(
        Some(&cfg),
        config_loaded || coordinator_override.is_some() || has_coordinator_env,
    );

    if !config_loaded && coordinator_override.is_none() && !has_coordinator_env {
        return StatusReportJson {
            reachable: false,
            coordinator_url: None,
            config_path,
            config_loaded: false,
            config_error: None,
            error: Some("no config.toml found; run `shardc login` or pass --config".to_string()),
            workers_online: 0,
            cluster_cores: 0,
            advertised_burst_cores: 0,
            total_active_jobs: 0,
            cas_blob_count: 0,
            cas_total_bytes: 0,
            action_cache_entries: 0,
            action_cache_hits: 0,
            action_cache_misses: 0,
            workers: Vec::new(),
            auth_authenticated: false,
            auth_role: None,
            auth_tenant_id: None,
            auth_suspended: None,
            trial_status: None,
            trial_limit_reached: None,
            cargo_shim_active: env_assessment.cargo_shim_active,
            cargo_shim_detail: env_assessment.cargo_shim_detail,
            rustc_wrapper_warning: env_assessment.rustc_wrapper_warning,
        };
    }

    let coordinator_url = Some(cfg.client.coordinator_url.clone());
    let channel = match connect_coordinator_channel(&cfg, Duration::from_secs(5)).await {
        Ok(ch) => ch,
        Err(e) => {
            return StatusReportJson {
                reachable: false,
                coordinator_url,
                config_path,
                config_loaded,
                config_error: None,
                error: Some(format!("{e:#}")),
                workers_online: 0,
                cluster_cores: 0,
                advertised_burst_cores: 0,
                total_active_jobs: 0,
                cas_blob_count: 0,
                cas_total_bytes: 0,
                action_cache_entries: 0,
                action_cache_hits: 0,
                action_cache_misses: 0,
                workers: Vec::new(),
                auth_authenticated: false,
                auth_role: None,
                auth_tenant_id: None,
                auth_suspended: None,
                trial_status: None,
                trial_limit_reached: None,
                cargo_shim_active: env_assessment.cargo_shim_active,
                cargo_shim_detail: env_assessment.cargo_shim_detail,
                rustc_wrapper_warning: env_assessment.rustc_wrapper_warning,
            };
        }
    };

    let mut exec_client = ExecutionServiceClient::new(channel.clone())
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
    let mut identity_client = IdentityServiceClient::new(channel)
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

    let cluster_res = tokio::time::timeout(
        Duration::from_secs(5),
        exec_client.get_cluster_status(GetClusterStatusRequest { host_triple: None }),
    )
    .await;

    let (
        reachable,
        error,
        workers_online,
        cluster_cores,
        advertised_burst_cores,
        total_active_jobs,
        cas_blob_count,
        cas_total_bytes,
        action_cache_entries,
        action_cache_hits,
        action_cache_misses,
        workers,
    ) = match cluster_res {
        Ok(Ok(resp)) => {
            let status = resp.into_inner();
            let workers: Vec<StatusWorkerSummaryJson> = status
                .workers
                .iter()
                .map(|w| StatusWorkerSummaryJson {
                    worker_id: w.worker_id.clone(),
                    cpu_cores: w.cpu_cores,
                    max_concurrent_jobs: w.max_concurrent_jobs,
                    active_jobs: w.active_jobs,
                    toolchains: w
                        .toolchains
                        .iter()
                        .map(|tc| format!("{} ({})", tc.rustc_release, tc.host_triple))
                        .collect(),
                    sandbox_mode: w.sandbox_mode.clone(),
                    last_heartbeat_ms_ago: w.last_heartbeat_ms_ago,
                })
                .collect();
            (
                true,
                None,
                workers.len(),
                status.cluster_cores,
                status.advertised_burst_cores,
                status.total_active_jobs,
                status.cas_blob_count,
                status.cas_total_bytes,
                status.action_cache_entries,
                status.action_cache_hits,
                status.action_cache_misses,
                workers,
            )
        }
        Ok(Err(e)) => (
            false,
            Some(format!("GetClusterStatus failed: {e}")),
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            Vec::new(),
        ),
        Err(_) => (
            false,
            Some("GetClusterStatus timed out after 5s".to_string()),
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            Vec::new(),
        ),
    };

    let whoami_res = tokio::time::timeout(
        Duration::from_secs(5),
        identity_client.who_am_i(WhoAmIRequest {}),
    )
    .await;

    let (
        auth_authenticated,
        auth_role,
        auth_tenant_id,
        auth_suspended,
        trial_status,
        trial_limit_reached,
    ) = match whoami_res {
        Ok(Ok(resp)) => {
            let resp = resp.into_inner();
            let auth_authenticated = !resp.token_id.trim().is_empty() || !resp.multi_tenant;
            let auth_role = crate::proto::TokenRole::try_from(resp.role)
                .ok()
                .and_then(|r| crate::coordinator::auth::AuthRole::from_proto(r).ok())
                .map(|r| r.as_str().to_string());
            let auth_tenant_id = (!resp.tenant_id.is_empty()).then_some(resp.tenant_id);
            let auth_suspended = Some(resp.suspended);
            let now_unix_secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let trial_status = crate::client::onboard::format_trial_status_line(
                resp.trial_active_compile_ms,
                resp.trial_max_active_compile_ms,
                resp.trial_expires_at_unix_secs,
                resp.trial_limit_reached,
                now_unix_secs,
            );
            let trial_limit_reached = (resp.trial_expires_at_unix_secs > 0
                || resp.trial_max_active_compile_ms > 0
                || resp.trial_limit_reached)
                .then_some(resp.trial_limit_reached);
            (
                auth_authenticated,
                auth_role,
                auth_tenant_id,
                auth_suspended,
                trial_status,
                trial_limit_reached,
            )
        }
        Ok(Err(_)) | Err(_) => (false, None, None, None, None, None),
    };

    StatusReportJson {
        reachable,
        coordinator_url,
        config_path,
        config_loaded,
        config_error: None,
        error,
        workers_online,
        cluster_cores,
        advertised_burst_cores,
        total_active_jobs,
        cas_blob_count,
        cas_total_bytes,
        action_cache_entries,
        action_cache_hits,
        action_cache_misses,
        workers,
        auth_authenticated,
        auth_role,
        auth_tenant_id,
        auth_suspended,
        trial_status,
        trial_limit_reached,
        cargo_shim_active: env_assessment.cargo_shim_active,
        cargo_shim_detail: env_assessment.cargo_shim_detail,
        rustc_wrapper_warning: env_assessment.rustc_wrapper_warning,
    }
}

#[cfg(all(test, unix))]
fn pre_hash_direct_externs(dag_ctx: &DagLocalContext) -> Option<Vec<DepEntry>> {
    pre_hash_direct_externs_with_overlay(dag_ctx, None)
}

fn pre_hash_direct_externs_with_overlay(
    dag_ctx: &DagLocalContext,
    overlay: Option<&LocalInvocationOverlay>,
) -> Option<Vec<DepEntry>> {
    if dag_ctx.is_proc_macro_crate {
        return Some(Vec::new());
    }
    if dag_ctx.has_untracked_externs {
        return None;
    }

    let mut entries = Vec::with_capacity(dag_ctx.direct_extern_paths.len());
    let mut seen = HashSet::new();
    for path in &dag_ctx.direct_extern_paths {
        let filename = path.file_name()?.to_str()?.to_string();
        if filename.is_empty() || filename.contains('\0') {
            return None;
        }
        let effective_path = if let Some(ov) = overlay
            && let Some(parent) = path.parent()
            && let Some(overlay_dir) = ov.resolve_overlay_dir(parent)
        {
            overlay_dir.join(&filename)
        } else {
            path.clone()
        };
        let digest =
            match crate::client::cache::inspect_dep_file_uncached(&effective_path).map(|i| i.digest)
            {
                Ok(d) => d,
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        path = %effective_path.display(),
                        "failed to pre-hash direct extern; skipping local DAG recording"
                    );
                    return None;
                }
            };
        if seen.insert((filename.clone(), digest.clone())) {
            entries.push(DepEntry {
                filename,
                digest,
                artifact_kind: ArtifactKind::from_path(path),
            });
        }
    }
    Some(entries)
}

fn resolve_local_so_linked_glibc(
    so_path: &Path,
    fallback_glibc: Option<(u32, u32)>,
) -> Option<(u32, u32)> {
    match crate::elf::parse_max_glibc_version_file(so_path) {
        Ok(Some(ver)) => Some(ver),
        Ok(None) | Err(_) => fallback_glibc,
    }
}

fn maybe_record_local_json_artifact(
    line: &[u8],
    cwd: &Path,
    dag_store: &DagStore,
    entries: &[DepEntry],
    local_glibc: Option<(u32, u32)>,
    cli_native_libs: &[NativeLibSpec],
    is_proc_macro_crate: bool,
) -> Option<(PathBuf, ArtifactKind, String)> {
    let trimmed = line.trim_ascii();
    if !trimmed.starts_with(b"{") {
        return None;
    }
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(trimmed) else {
        return None;
    };
    if val.get("$message_type").and_then(|v| v.as_str()) != Some("artifact") {
        return None;
    }
    let artifact_str = val.get("artifact").and_then(|v| v.as_str())?;
    if artifact_str.is_empty() {
        return None;
    }

    let artifact_path = lexical_normalize(&cwd.join(artifact_str));
    let kind = ArtifactKind::from_path(&artifact_path);
    if !matches!(
        kind,
        ArtifactKind::Rmeta
            | ArtifactKind::Rlib
            | ArtifactKind::So
            | ArtifactKind::Dylib
            | ArtifactKind::Dll
    ) {
        return None;
    }

    let digest =
        match crate::client::cache::inspect_dep_file_uncached(&artifact_path).map(|i| i.digest) {
            Ok(d) => d,
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    path = %artifact_path.display(),
                    "failed to hash local emitted artifact for DAG"
                );
                return None;
            }
        };
    if let Err(err) = dag_store.record(&digest, entries) {
        tracing::warn!(
            error = %err,
            path = %artifact_path.display(),
            %digest,
            "failed to record local DAG entry"
        );
    }
    let dag_native_libs = filter_native_libs_for_dag_record(
        cli_native_libs,
        is_proc_macro_crate || kind.is_host_dylib(),
    );
    if let Err(err) = dag_store.record_native_libs(&digest, &dag_native_libs) {
        tracing::warn!(
            error = %err,
            path = %artifact_path.display(),
            %digest,
            "failed to record local DAG native_libs"
        );
    }
    if kind == ArtifactKind::So {
        let fallback_glibc = local_glibc.or_else(|| detect_glibc_version().map(|g| (g.major, g.minor)));
        let glibc = resolve_local_so_linked_glibc(&artifact_path, fallback_glibc);
        if let Some(g) = glibc
            && let Err(err) = dag_store.record_linked_glibc(&digest, g)
        {
            tracing::warn!(
                error = %err,
                path = %artifact_path.display(),
                %digest,
                "failed to record local .so linked_glibc"
            );
        }
    }
    Some((artifact_path, kind, digest))
}

struct AbortTaskGuard<T>(Option<tokio::task::JoinHandle<T>>);

impl<T> Drop for AbortTaskGuard<T> {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

pub(crate) fn rewrite_args_for_staging_out_dir(
    args: &[String],
    cwd: &Path,
    staging_out_dir: &Path,
) -> Option<Vec<String>> {
    let expanded = expand_response_files(args, cwd).ok()?;
    let staging_str = staging_out_dir.to_str()?;

    let mut rewritten_args = Vec::with_capacity(expanded.len() + 2);
    let mut double_dash_idx: Option<usize> = None;
    let mut found = false;
    let mut i = 0;

    while i < expanded.len() {
        let arg = &expanded[i];
        if arg == "--" {
            double_dash_idx = Some(rewritten_args.len());
            rewritten_args.extend(expanded[i..].iter().cloned());
            break;
        } else if arg == "--out-dir" {
            if i + 1 >= expanded.len() {
                return None;
            }
            rewritten_args.push("--out-dir".to_string());
            rewritten_args.push(staging_str.to_string());
            found = true;
            i += 2;
        } else if arg.starts_with("--out-dir=") {
            rewritten_args.push(format!("--out-dir={staging_str}"));
            found = true;
            i += 1;
        } else if is_known_two_arg_flag(arg) {
            rewritten_args.push(expanded[i].clone());
            if i + 1 < expanded.len() {
                rewritten_args.push(expanded[i + 1].clone());
            }
            i += 2;
        } else {
            rewritten_args.push(expanded[i].clone());
            i += 1;
        }
    }

    if !found {
        let insert_at = double_dash_idx.unwrap_or(0);
        rewritten_args.splice(
            insert_at..insert_at,
            ["--out-dir".to_string(), staging_str.to_string()],
        );
    }

    Some(rewritten_args)
}

/// Absolutizes relative positional `.rs` input arguments against `cwd` so that
/// `<cwd>=<to>` followed by `<src_root>=<to>` maps the crate root via `<src_root>=<to>`
/// instead of joining `<to>` with `<to>/...`.
fn absolutize_positional_input_rs_in_args(args: &mut [String], cwd: &Path) {
    let mut after_double_dash = false;
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if !after_double_dash && arg == "--" {
            after_double_dash = true;
            i += 1;
            continue;
        }
        if !after_double_dash && is_known_two_arg_flag(arg) {
            i += 2;
            continue;
        }
        if (after_double_dash || !arg.starts_with('-'))
            && arg.ends_with(".rs")
            && Path::new(arg).is_relative()
        {
            args[i] = lexical_normalize(&cwd.join(arg))
                .to_string_lossy()
                .into_owned();
        }
        i += 1;
    }
}

struct SpeculativeProcessGuard {
    pid: Option<u32>,
    stdout_abort: Option<tokio::task::AbortHandle>,
    stderr_abort: Option<tokio::task::AbortHandle>,
}

impl SpeculativeProcessGuard {
    fn new(
        pid: Option<u32>,
        stdout_abort: tokio::task::AbortHandle,
        stderr_abort: tokio::task::AbortHandle,
    ) -> Self {
        Self {
            pid,
            stdout_abort: Some(stdout_abort),
            stderr_abort: Some(stderr_abort),
        }
    }

    fn disarm_process(&mut self) {
        self.pid = None;
    }

    fn disarm_readers(&mut self) {
        self.stdout_abort = None;
        self.stderr_abort = None;
    }
}

impl Drop for SpeculativeProcessGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(pid) = self.pid.take()
            && pid > 0
        {
            unsafe {
                libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
            }
        }
        #[cfg(not(unix))]
        {
            let _ = self.pid.take();
        }
        if let Some(h) = self.stdout_abort.take() {
            h.abort();
        }
        if let Some(h) = self.stderr_abort.take() {
            h.abort();
        }
    }
}

struct SpeculativeCompileResult {
    staging_dir: tempfile::TempDir,
    exit_code: i32,
    stdout: Vec<u8>,
    stderr_raw: Vec<u8>,
    duration_ms: u64,
}

fn promote_speculative_result(
    res: SpeculativeCompileResult,
    emit_root: &Path,
    dag_store: &DagStore,
    direct_dep_entries: &[DepEntry],
    dag_native_libs: &[NativeLibSpec],
    host_build_recipe: Option<&BuildRecipe>,
) -> anyhow::Result<WrapOutput> {
    let staging_path = res.staging_dir.path().to_path_buf();
    let emit_bytes = emit_root.as_os_str().as_encoded_bytes();
    let mut owned_pairs: Vec<(Vec<u8>, Vec<u8>)> = vec![(
        staging_path.as_os_str().as_encoded_bytes().to_vec(),
        emit_bytes.to_vec(),
    )];
    if let Ok(canon_staging) = fs::canonicalize(&staging_path)
        && canon_staging != staging_path
    {
        owned_pairs.push((
            canon_staging.as_os_str().as_encoded_bytes().to_vec(),
            emit_bytes.to_vec(),
        ));
    }
    let rules: Vec<(&[u8], &[u8])> = owned_pairs
        .iter()
        .map(|(from, to)| (from.as_slice(), to.as_slice()))
        .collect();

    let stderr = rewrite_stderr_with_rules(&res.stderr_raw, &rules);

    if res.exit_code == 0 {
        let mut emitted = Vec::new();
        let mut recipe_targets = Vec::new();
        for entry in walkdir::WalkDir::new(&staging_path).follow_links(false) {
            let entry = entry?;
            if !entry.file_type().is_file() {
                continue;
            }
            let rel_path = entry.path().strip_prefix(&staging_path)?;
            let dest = emit_root.join(rel_path);
            let dest_parent = dest
                .parent()
                .ok_or_else(|| anyhow::anyhow!("output path {} has no parent", dest.display()))?;
            fs::create_dir_all(dest_parent)?;

            if rel_path.extension().and_then(|e| e.to_str()) == Some("d") {
                let raw = fs::read(entry.path())?;
                let rewritten = rewrite_dep_info_paths(&raw, &rules);
                let perms = fs::metadata(entry.path())?.permissions();
                let mut tmp = tempfile::NamedTempFile::new_in(dest_parent)?;
                tmp.write_all(&rewritten)?;
                tmp.as_file().flush()?;
                tmp.as_file().set_permissions(perms)?;
                tmp.into_temp_path().persist(&dest).map_err(|e| e.error)?;
            } else {
                let kind = ArtifactKind::from_path(rel_path);
                let hash_for_dag = matches!(kind, ArtifactKind::Rmeta | ArtifactKind::Rlib);
                let hash_for_recipe = host_build_recipe.is_some()
                    && matches!(
                        kind,
                        ArtifactKind::Rmeta
                            | ArtifactKind::Rlib
                            | ArtifactKind::Dylib
                            | ArtifactKind::Dll
                    );
                let digest = if hash_for_dag || hash_for_recipe {
                    DagStore::hash_file(entry.path()).ok()
                } else {
                    None
                };
                fs::rename(entry.path(), &dest)?;
                if let Some(d) = digest {
                    if hash_for_dag {
                        if let Err(err) = dag_store.record(&d, direct_dep_entries) {
                            tracing::warn!(
                                error = %err,
                                output = %rel_path.display(),
                                digest = %d,
                                "failed to record speculative local DAG entry"
                            );
                        }
                        if let Err(err) = dag_store.record_native_libs(&d, dag_native_libs) {
                            tracing::warn!(
                                error = %err,
                                output = %rel_path.display(),
                                digest = %d,
                                "failed to record speculative local DAG native_libs"
                            );
                        }
                        emitted.push((rel_path.to_path_buf(), kind, d.clone()));
                    }
                    if hash_for_recipe {
                        recipe_targets.push((rel_path.to_path_buf(), d));
                    }
                }
            }
        }
        record_emitted_rmeta_pairs(dag_store, &emitted);
        if let Some(recipe) = host_build_recipe {
            for (rel_path, digest) in &recipe_targets {
                if let Err(err) = dag_store.record_build_recipe(digest, recipe) {
                    tracing::warn!(
                        error = %err,
                        output = %rel_path.display(),
                        %digest,
                        "failed to record speculative local host BuildRecipe"
                    );
                }
            }
        }
    }

    drop(res.staging_dir);
    Ok(WrapOutput {
        exit_code: res.exit_code,
        stdout: res.stdout,
        stderr,
    })
}

const SPILLOVER_HEDGE_FLOOR: Duration = Duration::from_millis(200);
const ADAPTIVE_HEDGE_MIN_MS: u64 = 400;
const ADAPTIVE_HEDGE_MAX_MS: u64 = 5_000;
const WAN_HEDGE_RTT_THRESHOLD_MS: u64 = 25;
const WAN_HEDGE_RTT_MULTIPLIER: u64 = 20;

fn compute_adaptive_hedge_delay(
    base_delay_ms: u64,
    estimated_duration_ms: u64,
    min_worker_rtt_ms: u64,
) -> Duration {
    let rtt_floor_ms = if min_worker_rtt_ms >= WAN_HEDGE_RTT_THRESHOLD_MS {
        min_worker_rtt_ms
            .saturating_mul(WAN_HEDGE_RTT_MULTIPLIER)
            .min(ADAPTIVE_HEDGE_MAX_MS)
    } else {
        0
    };
    if estimated_duration_ms == 0 {
        return Duration::from_millis(base_delay_ms.max(rtt_floor_ms));
    }
    let scaled = ((estimated_duration_ms as f64) * 1.25).round() as u64;
    let low = ADAPTIVE_HEDGE_MIN_MS.min(base_delay_ms).max(rtt_floor_ms);
    let high = ADAPTIVE_HEDGE_MAX_MS.max(base_delay_ms).max(low);
    Duration::from_millis(scaled.clamp(low, high))
}

async fn recv_signal(rx: tokio::sync::oneshot::Receiver<()>) {
    if rx.await.is_err() {
        std::future::pending::<()>().await;
    }
}

async fn recv_estimate_signal(
    rx: tokio::sync::oneshot::Receiver<(u64, u64)>,
) -> (u64, u64) {
    match rx.await {
        Ok(val) => val,
        Err(_) => std::future::pending::<(u64, u64)>().await,
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_speculative_local(
    rustc_path: &Path,
    args: &[String],
    cwd: &Path,
    client_env: &HashMap<String, String>,
    inherit_os_env: bool,
    emit_root: &Path,
    dc: &DaemonClient,
    hedge_delay: Duration,
    cancel_rx: tokio::sync::oneshot::Receiver<()>,
    spillover_rx: tokio::sync::oneshot::Receiver<()>,
    estimate_rx: tokio::sync::oneshot::Receiver<(u64, u64)>,
    hedge_started: Arc<AtomicBool>,
) -> anyhow::Result<SpeculativeCompileResult> {
    let cancel_fut = recv_signal(cancel_rx);
    tokio::pin!(cancel_fut);
    let spillover_fut = recv_signal(spillover_rx);
    tokio::pin!(spillover_fut);
    let estimate_fut = recv_estimate_signal(estimate_rx);
    tokio::pin!(estimate_fut);

    let started_at = tokio::time::Instant::now();
    let base_delay_ms = u64::try_from(hedge_delay.as_millis()).unwrap_or(u64::MAX);
    let mut estimate_applied = false;
    let mut delay_sleep = Box::pin(tokio::time::sleep_until(started_at + hedge_delay));
    loop {
        tokio::select! {
            biased;
            _ = &mut cancel_fut => {
                anyhow::bail!("hedge cancelled before delay");
            }
            _ = &mut delay_sleep => break,
            (est_ms, min_worker_rtt_ms) = &mut estimate_fut, if !estimate_applied => {
                estimate_applied = true;
                let adapted = compute_adaptive_hedge_delay(base_delay_ms, est_ms, min_worker_rtt_ms);
                delay_sleep.as_mut().reset(started_at + adapted);
            }
            _ = &mut spillover_fut => {
                let floor_deadline = started_at + hedge_delay.min(SPILLOVER_HEDGE_FLOOR);
                tokio::select! {
                    biased;
                    _ = &mut cancel_fut => {
                        anyhow::bail!("hedge cancelled before spillover floor");
                    }
                    _ = tokio::time::sleep_until(floor_deadline) => break,
                }
            }
        }
    }

    let permit = tokio::select! {
        biased;
        _ = &mut cancel_fut => {
            anyhow::bail!("hedge cancelled while waiting for speculative permit");
        }
        res = dc.acquire_speculative_permit() => res?,
    };

    hedge_started.store(true, Ordering::Release);

    if let Err(err) = fs::create_dir_all(emit_root) {
        permit.release(false).await;
        return Err(err.into());
    }
    let staging_dir = match tempfile::Builder::new()
        .prefix(".shardc-hedge-")
        .tempdir_in(emit_root)
    {
        Ok(dir) => dir,
        Err(err) => {
            permit.release(false).await;
            return Err(err.into());
        }
    };

    let Some(staged_args) = rewrite_args_for_staging_out_dir(args, cwd, staging_dir.path()) else {
        drop(staging_dir);
        permit.release(false).await;
        anyhow::bail!("failed to rewrite args for speculative staging out-dir");
    };

    let program = resolve_local_program(rustc_path, cwd, client_env, inherit_os_env);
    let mut cmd = tokio::process::Command::new(&program);
    let _driver_args_guard =
        match crate::client::wrap_common::apply_local_driver_args(&mut cmd, &program, &staged_args)
        {
            Ok(guard) => guard,
            Err(err) => {
                drop(staging_dir);
                permit.release(false).await;
                return Err(err);
            }
        };
    cmd.current_dir(cwd);
    #[cfg(unix)]
    cmd.process_group(0);
    #[cfg(not(unix))]
    cmd.kill_on_drop(true);
    if !inherit_os_env {
        cmd.env_clear().envs(client_env);
    }
    cmd.env_remove("SHARDC_AUTH_TOKEN");
    cmd.env_remove("MAKEFLAGS")
        .env_remove("CARGO_MAKEFLAGS")
        .env_remove("MFLAGS")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if !permit.fifo_path().as_os_str().is_empty() {
        let mut makeflags = std::ffi::OsString::from("--jobserver-auth=fifo:");
        makeflags.push(permit.fifo_path());
        cmd.env("CARGO_MAKEFLAGS", makeflags);
    }

    #[cfg(unix)]
    {
        let parent_pid = unsafe { libc::getpid() };
        unsafe {
            cmd.pre_exec(move || {
                #[cfg(target_os = "linux")]
                {
                    if libc::prctl(
                        libc::PR_SET_PDEATHSIG,
                        libc::SIGKILL as libc::c_ulong,
                        0 as libc::c_ulong,
                        0 as libc::c_ulong,
                        0 as libc::c_ulong,
                    ) != 0
                    {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                if libc::getppid() != parent_pid {
                    libc::_exit(1);
                }
                Ok(())
            });
        }
    }

    let compile_started = Instant::now();
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            drop(staging_dir);
            permit.release(false).await;
            return Err(err).with_context(|| {
                format!(
                    "failed to execute speculative local rustc {}",
                    program.display()
                )
            });
        }
    };

    let pid = child.id();
    let mut stdout_pipe = child.stdout.take().expect("stdout piped");
    let mut stderr_pipe = child.stderr.take().expect("stderr piped");

    let stdout_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        stdout_pipe.read_to_end(&mut buf).await.map(|_| buf)
    });
    let stderr_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        stderr_pipe.read_to_end(&mut buf).await.map(|_| buf)
    });
    let mut pg_guard = SpeculativeProcessGuard::new(
        pid,
        stdout_task.abort_handle(),
        stderr_task.abort_handle(),
    );

    enum SpeculativeWaitBranch {
        Exited(std::io::Result<std::process::ExitStatus>),
        Cancelled,
    }

    let wait_branch = tokio::select! {
        biased;
        _ = &mut cancel_fut => SpeculativeWaitBranch::Cancelled,
        res = child.wait() => SpeculativeWaitBranch::Exited(res),
    };

    let (status, duration_ms) = match wait_branch {
        SpeculativeWaitBranch::Cancelled => {
            #[cfg(unix)]
            if let Some(p) = pid
                && p > 0
            {
                unsafe {
                    libc::kill(-(p as libc::pid_t), libc::SIGKILL);
                }
            }
            #[cfg(not(unix))]
            {
                let _ = pid;
                let _ = child.start_kill();
            }
            let _ = child.wait().await;
            pg_guard.disarm_process();
            drop(pg_guard);
            drop(staging_dir);
            permit.release(true).await;
            anyhow::bail!("hedge cancelled");
        }
        SpeculativeWaitBranch::Exited(Err(err)) => {
            drop(pg_guard);
            drop(staging_dir);
            permit.release(true).await;
            return Err(err.into());
        }
        SpeculativeWaitBranch::Exited(Ok(status)) => {
            let duration_ms =
                u64::try_from(compile_started.elapsed().as_millis()).unwrap_or(u64::MAX);
            pg_guard.disarm_process();
            let signal_killed = crate::platform::exit_status_signal_killed(&status);
            permit.release(signal_killed).await;
            if signal_killed {
                drop(pg_guard);
                drop(staging_dir);
                anyhow::bail!("speculative local rustc terminated by signal");
            }
            (status, duration_ms)
        }
    };

    let stdout_res = tokio::select! {
        biased;
        _ = &mut cancel_fut => {
            drop(pg_guard);
            drop(staging_dir);
            anyhow::bail!("hedge cancelled while reading stdout");
        }
        res = stdout_task => res,
    };
    let stdout = match stdout_res {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(err)) => return Err(err).context("failed reading speculative stdout"),
        Err(err) => return Err(err).context("speculative stdout reader task failed"),
    };

    let stderr_res = tokio::select! {
        biased;
        _ = &mut cancel_fut => {
            drop(pg_guard);
            drop(staging_dir);
            anyhow::bail!("hedge cancelled while reading stderr");
        }
        res = stderr_task => res,
    };
    pg_guard.disarm_readers();
    let stderr_raw = match stderr_res {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(err)) => return Err(err).context("failed reading speculative stderr"),
        Err(err) => return Err(err).context("speculative stderr reader task failed"),
    };

    Ok(SpeculativeCompileResult {
        staging_dir,
        exit_code: exit_code_from_status(status),
        stdout,
        stderr_raw,
        duration_ms,
    })
}

fn is_matching_metadata_artifact_line(
    line: &[u8],
    cwd: &Path,
    suppressed_norm: &Path,
) -> bool {
    let trimmed = line.trim_ascii();
    if !trimmed.starts_with(b"{") {
        return false;
    }
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(trimmed) else {
        return false;
    };
    if val.get("$message_type").and_then(|v| v.as_str()) != Some("artifact")
        || val.get("emit").and_then(|v| v.as_str()) != Some("metadata")
    {
        return false;
    }
    let Some(artifact_str) = val.get("artifact").and_then(|v| v.as_str()) else {
        return false;
    };
    !artifact_str.is_empty() && lexical_normalize(&cwd.join(artifact_str)) == suppressed_norm
}

fn filter_emitted_metadata_artifact_lines(
    stderr: &[u8],
    cwd: &Path,
    suppressed_norm: &Path,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(stderr.len());
    for line in stderr.split_inclusive(|&b| b == b'\n') {
        if is_matching_metadata_artifact_line(line, cwd, suppressed_norm) {
            continue;
        }
        out.extend_from_slice(line);
    }
    out
}

pub(crate) fn crate_learned_env_key(
    manifest_dir: Option<&Path>,
    input_rs_abs: &Path,
    crate_name: Option<&str>,
    kind: CrateTimeKind,
) -> String {
    let input_norm = lexical_normalize(input_rs_abs);
    let (root, rel) = if let Some(mdir) = manifest_dir {
        let mdir_norm = lexical_normalize(mdir);
        match input_norm.strip_prefix(&mdir_norm) {
            Ok(r) => (mdir_norm, r.to_path_buf()),
            Err(_) => (mdir_norm, input_norm),
        }
    } else {
        (
            input_norm.parent().unwrap_or(Path::new("")).to_path_buf(),
            input_norm,
        )
    };
    format!(
        "{}|{}|{}|{}",
        root.to_string_lossy(),
        rel.to_string_lossy(),
        crate_name.unwrap_or(""),
        kind.as_str(),
    )
}

pub(crate) async fn record_learned_env_and_warn_secrets(
    dc: &DaemonClient,
    learned_env_key: &str,
    missing_env_keys: &[String],
    already_learned: &[String],
    client_env: &HashMap<String, String>,
) -> Vec<String> {
    let mut learnable = Vec::new();
    for k in missing_env_keys {
        if crate::client::env::get_env_for_platform(client_env, k).is_none() {
            continue;
        }
        if is_auto_forward_allowed_env(k) {
            if !already_learned.contains(k) && !learnable.contains(k) {
                learnable.push(k.clone());
            }
        } else if is_secret_env(k) && !is_hard_denied_env(k) {
            tracing::warn!(
                key = %k,
                "crate requires env var blocked from automatic remote forwarding as a potential secret; add it to client.forward_env to opt in, or compile locally"
            );
        }
    }
    if !learnable.is_empty() {
        let _ = dc.record_learned_env(learned_env_key, &learnable).await;
    }
    learnable
}

fn infer_crate_name_and_kind(
    kind: LocalInvocationKind,
    args: &[String],
    cwd: &Path,
    dag_ctx: Option<&DagLocalContext>,
) -> (String, String) {
    let expanded = expand_response_files(args, cwd).unwrap_or_else(|_| args.to_vec());
    let start_idx = if kind == LocalInvocationKind::ClippyDriver
        && let Some(first) = expanded.first()
        && !first.starts_with('-')
        && !first.starts_with('@')
        && !first.ends_with(".rs")
    {
        1
    } else {
        0
    };

    let mut crate_name: Option<String> = None;
    let mut crate_types: Vec<String> = Vec::new();
    let mut has_test_flag = false;

    let mut i = start_idx;
    while i < expanded.len() {
        let arg = &expanded[i];
        if arg == "--" {
            break;
        }
        if arg == "--crate-name" {
            let Some(val) = expanded.get(i + 1) else {
                break;
            };
            if !val.is_empty() {
                crate_name = Some(val.clone());
            }
            i += 2;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--crate-name=") {
            if !val.is_empty() {
                crate_name = Some(val.to_string());
            }
            i += 1;
            continue;
        }
        if arg == "--crate-type" {
            let Some(val) = expanded.get(i + 1) else {
                break;
            };
            for ct in val.split(',').filter(|s| !s.is_empty()) {
                crate_types.push(ct.to_string());
            }
            i += 2;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--crate-type=") {
            for ct in val.split(',').filter(|s| !s.is_empty()) {
                crate_types.push(ct.to_string());
            }
            i += 1;
            continue;
        }
        if arg == "--test" {
            has_test_flag = true;
            i += 1;
            continue;
        }
        if matches!(
            arg.as_str(),
            "-C" | "--codegen"
                | "--cfg"
                | "--check-cfg"
                | "-L"
                | "-l"
                | "--extern"
                | "--out-dir"
                | "--emit"
                | "--target"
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
                | "--print"
                | "--explain"
                | "--edition"
                | "--error-format"
                | "--json"
                | "--color"
                | "--diagnostic-width"
                | "-o"
                | "-Z"
        ) {
            i += if i + 1 < expanded.len() { 2 } else { 1 };
        } else {
            i += 1;
        }
    }

    let name = crate_name.unwrap_or_else(|| "<unknown>".to_string());
    let crate_kind = if name == "build_script_build" || name.starts_with("build_script_") {
        "build.rs".to_string()
    } else if has_test_flag {
        "test".to_string()
    } else if dag_ctx.is_some_and(|c| c.is_proc_macro_crate)
        || crate_types.iter().any(|ct| ct == "proc-macro")
    {
        "proc-macro".to_string()
    } else if let Some(first_ct) = crate_types.first() {
        match first_ct.as_str() {
            "lib" | "rlib" => "lib".to_string(),
            other => other.to_string(),
        }
    } else if kind == LocalInvocationKind::ClippyDriver {
        "clippy".to_string()
    } else {
        "bin".to_string()
    };

    (name, crate_kind)
}

#[allow(clippy::too_many_arguments)]
fn record_local_hydration_event(
    kind: LocalInvocationKind,
    args: &[String],
    cwd: &Path,
    client_env: &HashMap<String, String>,
    inherit_os_env: bool,
    dag_ctx: Option<&DagLocalContext>,
    hint_path: Option<&Path>,
    local_reason: &str,
    hydrated_count: usize,
    hydrated_bytes: u64,
) {
    if hydrated_bytes == 0 {
        return;
    }
    let cargo_target_dir = client_env
        .get("CARGO_TARGET_DIR")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            inherit_os_env
                .then(|| {
                    std::env::var_os("CARGO_TARGET_DIR")
                        .filter(|s| !s.is_empty())
                        .map(PathBuf::from)
                })
                .flatten()
        })
        .map(|p| lexical_normalize(&cwd.join(p)));
    let run_id = client_env
        .get(HYDRATION_RUN_ID_ENV)
        .filter(|s| !s.is_empty())
        .cloned()
        .or_else(|| {
            inherit_os_env
                .then(|| {
                    std::env::var(HYDRATION_RUN_ID_ENV)
                        .ok()
                        .filter(|s| !s.is_empty())
                })
                .flatten()
        });
    let Some(target_root) =
        resolve_hydration_log_target_root(cargo_target_dir.as_deref(), hint_path)
    else {
        return;
    };
    let (crate_name, crate_kind) = infer_crate_name_and_kind(kind, args, cwd, dag_ctx);
    append_hydration_event(
        &target_root,
        &HydrationEventRecord {
            ts_unix_ms: current_unix_ms(),
            run_id,
            crate_name,
            crate_kind,
            reason: format_hydration_reason(local_reason),
            hydrated_count: hydrated_count as u64,
            hydrated_bytes,
        },
    );
}

#[allow(clippy::too_many_arguments)]
async fn run_local_with_dag(
    config: &Config,
    rustc_path: &Path,
    args: &[String],
    cwd: &Path,
    client_env: &HashMap<String, String>,
    inherit_os_env: bool,
    stream_stdio: bool,
    dag_store: &DagStore,
    dag_ctx: Option<&DagLocalContext>,
    daemon: Option<&DaemonClient>,
    emitted_pipelined_metadata: Option<&EmittedPipelinedMetadata>,
    suppress_metadata_artifact_line: bool,
    crate_time_key: Option<&str>,
    telemetry_stderr_out: Option<&mut Vec<u8>>,
    local_reason: Option<&str>,
    host_build_recipe: Option<&BuildRecipe>,
    #[cfg(target_os = "linux")] local_dtlto_hook: Option<&ActiveLocalDtltoBridge>,
    #[cfg(not(target_os = "linux"))] local_dtlto_hook: Option<()>,
) -> anyhow::Result<WrapOutput> {
    const MAX_LOCAL_TELEMETRY_STDERR_BYTES: usize = 16 * 1024;
    let kind = if crate::toolchain::driver_basename_matches(rustc_path, "clippy-driver") {
        LocalInvocationKind::ClippyDriver
    } else {
        LocalInvocationKind::Rustc
    };
    let mut overlay_guard: Option<LocalInvocationOverlay> = None;
    if !config.client.disable && !is_fast_probe_with_env(args, cwd, client_env) {
        match hydrate_for_local_invocation_isolated(config, kind, args, cwd, dag_store, daemon)
            .await
        {
            Ok(LocalInvocationHydration::Hydrated {
                hydrated_count,
                hydrated_bytes,
                overlay,
            }) => {
                overlay_guard = overlay;
                if hydrated_bytes > 0 {
                    let hint_path = dag_ctx.map(|c| c.out_dir.clone()).or_else(|| {
                        parse_local_invocation_inputs(kind, args, cwd)
                            .search_dirs
                            .into_iter()
                            .next()
                    });
                    record_local_hydration_event(
                        kind,
                        args,
                        cwd,
                        client_env,
                        inherit_os_env,
                        dag_ctx,
                        hint_path.as_deref(),
                        local_reason.unwrap_or(""),
                        hydrated_count,
                        hydrated_bytes,
                    );
                }
            }
            Ok(LocalInvocationHydration::MissingStubs { missing }) => {
                return Ok(missing_stub_wrap_output(&missing, dag_store, stream_stdio));
            }
            Err(err) => {
                return Ok(error_wrap_output(
                    format!("shardc: pre-local hydration failed: {err:#}"),
                    stream_stdio,
                ));
            }
        }
    }

    let base_args: &[String] = overlay_guard
        .as_ref()
        .map(|o| o.rewritten_args.as_slice())
        .unwrap_or(args);
    #[cfg(target_os = "linux")]
    let (prepared_dtlto_args, local_dtlto_extra_env): (Option<Vec<String>>, Vec<(String, String)>) =
        if let Some(bridge) = local_dtlto_hook {
            let (rewritten, extra_env) = bridge.prepare_rustc_invocation(base_args, cwd);
            (Some(rewritten), extra_env)
        } else {
            (None, Vec::new())
        };
    #[cfg(not(target_os = "linux"))]
    let (prepared_dtlto_args, local_dtlto_extra_env): (Option<Vec<String>>, Vec<(String, String)>) =
    {
        let _ = local_dtlto_hook;
        (None, Vec::new())
    };
    let base_args: &[String] = prepared_dtlto_args.as_deref().unwrap_or(base_args);
    let published_rmeta_norm = emitted_pipelined_metadata
        .map(|em| lexical_normalize(&cwd.join(&em.rewritten_artifact_path)));
    let suppressed_norm = if suppress_metadata_artifact_line {
        published_rmeta_norm.clone()
    } else {
        None
    };
    let intercept_json = (!config.client.disable
        && dag_ctx.is_some_and(|ctx| ctx.json_artifacts_requested))
        || suppressed_norm.is_some();
    let dep_entries = if intercept_json
        || (!config.client.disable && emitted_pipelined_metadata.is_some())
    {
        dag_ctx.and_then(|ctx| pre_hash_direct_externs_with_overlay(ctx, overlay_guard.as_ref()))
    } else {
        None
    };
    let effective_host_build_recipe = if overlay_guard
        .as_ref()
        .is_some_and(|o| o.has_shadow_tainted_rebuilds)
    {
        None
    } else {
        host_build_recipe
    };

    struct StagedFallbackSetup<'a> {
        emitted_pm: &'a EmittedPipelinedMetadata,
        emit_root: PathBuf,
        staging_dir: tempfile::TempDir,
        staged_args: Vec<String>,
        published_rmeta_norm: PathBuf,
        owned_pairs: Vec<(Vec<u8>, Vec<u8>)>,
    }

    let staged_fallback = if let Some(emitted_pm) = emitted_pipelined_metadata {
        let emit_root_opt = dag_ctx
            .map(|c| lexical_normalize(&cwd.join(&c.out_dir)))
            .or_else(|| {
                lexical_normalize(&cwd.join(&emitted_pm.rewritten_artifact_path))
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .map(Path::to_path_buf)
            });
        match emit_root_opt {
            None => {
                tracing::warn!(
                    artifact = %emitted_pm.rewritten_artifact_path,
                    "could not derive emit_root for pipelined fallback staging; falling back to non-staged local execution"
                );
                None
            }
            Some(emit_root) => {
                fs::create_dir_all(&emit_root)?;
                let staging_dir = tempfile::Builder::new()
                    .prefix(".shardc-pipelined-fallback-")
                    .tempdir_in(&emit_root)?;
                if let Some(mut staged_args) =
                    rewrite_args_for_staging_out_dir(base_args, cwd, staging_dir.path())
                {
                    if !emitted_pm.local_fallback_remap_args.is_empty() {
                        absolutize_positional_input_rs_in_args(&mut staged_args, cwd);
                        staged_args.splice(
                            0..0,
                            emitted_pm.local_fallback_remap_args.iter().cloned(),
                        );
                    }
                    if let Some(ref ov) = overlay_guard {
                        staged_args = ov.compact_args_for_overlay(
                            kind,
                            staged_args,
                            "outer_staged_args.rsp",
                        )?;
                    }
                    let staging_path = staging_dir.path().to_path_buf();
                    let emit_bytes = emit_root.as_os_str().as_encoded_bytes();
                    let mut owned_pairs: Vec<(Vec<u8>, Vec<u8>)> = vec![(
                        staging_path.as_os_str().as_encoded_bytes().to_vec(),
                        emit_bytes.to_vec(),
                    )];
                    if let Ok(canon_staging) = fs::canonicalize(&staging_path)
                        && canon_staging != staging_path
                    {
                        owned_pairs.push((
                            canon_staging.as_os_str().as_encoded_bytes().to_vec(),
                            emit_bytes.to_vec(),
                        ));
                    }
                    if let Some(ref ov) = overlay_guard {
                        owned_pairs.extend(ov.dep_info_rewrite_pairs().iter().cloned());
                    }
                    owned_pairs.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
                    let rmeta_norm = published_rmeta_norm.clone().unwrap_or_else(|| {
                        lexical_normalize(&cwd.join(&emitted_pm.rewritten_artifact_path))
                    });
                    Some(StagedFallbackSetup {
                        emitted_pm,
                        emit_root,
                        staging_dir,
                        staged_args,
                        published_rmeta_norm: rmeta_norm,
                        owned_pairs,
                    })
                } else {
                    tracing::warn!(
                        "failed to rewrite args for pipelined fallback staging out-dir; falling back to non-staged local execution"
                    );
                    None
                }
            }
        }
    } else {
        None
    };

    let permit = if !config.client.disable && !is_fast_probe_with_env(args, cwd, client_env) {
        match daemon {
            Some(dc) => dc.acquire_local_permit().await.ok(),
            None => None,
        }
    } else {
        None
    };

    let program = resolve_local_program(rustc_path, cwd, client_env, inherit_os_env);

    let mut cmd = tokio::process::Command::new(&program);
    let effective_local_args = staged_fallback
        .as_ref()
        .map_or(base_args, |s| s.staged_args.as_slice());
    let _driver_args_guard = match crate::client::wrap_common::apply_local_driver_args(
        &mut cmd,
        &program,
        effective_local_args,
    ) {
        Ok(guard) => guard,
        Err(err) => {
            if let Some(p) = permit {
                p.release(false).await;
            }
            return Err(err);
        }
    };
    cmd.current_dir(cwd)
        .kill_on_drop(true);
    if !inherit_os_env {
        cmd.env_clear().envs(client_env);
    }
    for (k, v) in local_dtlto_extra_env {
        cmd.env(k, v);
    }
    cmd.env_remove("SHARDC_AUTH_TOKEN");
    if let Some(ref p) = permit {
        cmd.env_remove("MAKEFLAGS")
            .env_remove("CARGO_MAKEFLAGS")
            .env_remove("MFLAGS");
        if !p.fifo_path().as_os_str().is_empty() {
            cmd.env(
                "CARGO_MAKEFLAGS",
                format!("--jobserver-auth=fifo:{}", p.fifo_path().display()),
            );
        }
    }

    if let Some(staged) = staged_fallback {
        cmd.stdin(if stream_stdio {
            Stdio::inherit()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

        let compile_started = Instant::now();
        let child = match cmd.spawn() {
            Ok(c) => c,
            Err(err) => {
                if let Some(p) = permit {
                    p.release(false).await;
                }
                return Err(err).with_context(|| {
                    format!("failed to execute local rustc {}", program.display())
                });
            }
        };
        let output = match child.wait_with_output().await {
            Ok(o) => {
                if let Some(p) = permit {
                    p.release(crate::platform::exit_status_signal_killed(&o.status))
                        .await;
                }
                o
            }
            Err(err) => {
                if let Some(p) = permit {
                    p.release(true).await;
                }
                return Err(err).with_context(|| {
                    format!("failed to execute local rustc {}", program.display())
                });
            }
        };
        let compile_ms =
            u64::try_from(compile_started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let exit_code = exit_code_from_status(output.status);

        let rules: Vec<(&[u8], &[u8])> = staged
            .owned_pairs
            .iter()
            .map(|(from, to)| (from.as_slice(), to.as_slice()))
            .collect();

        if exit_code == 0 {
            let native_libs_all = dag_ctx.map(|c| c.cli_native_libs.as_slice()).unwrap_or(&[]);
            let is_pm = dag_ctx.is_some_and(|c| c.is_proc_macro_crate);
            let host_glibc = detect_glibc_version().map(|g| (g.major, g.minor));
            let mut emitted: Vec<(PathBuf, ArtifactKind, String)> = Vec::new();
            let mut recipe_targets: Vec<(ArtifactKind, String)> = Vec::new();

            for entry in walkdir::WalkDir::new(staged.staging_dir.path()).follow_links(false) {
                let entry = entry?;
                if !entry.file_type().is_file() {
                    continue;
                }
                let rel = entry.path().strip_prefix(staged.staging_dir.path())?;
                let dest = lexical_normalize(&staged.emit_root.join(rel));
                if rel == staged.emitted_pm.rel_path || dest == staged.published_rmeta_norm {
                    continue;
                }
                let dest_parent = dest.parent().ok_or_else(|| {
                    anyhow::anyhow!("output path {} has no parent", dest.display())
                })?;
                fs::create_dir_all(dest_parent)?;

                if dest.extension().and_then(|e| e.to_str()) == Some("d") {
                    let raw = fs::read(entry.path())?;
                    let rewritten = rewrite_dep_info_paths(&raw, &rules);
                    let perms = fs::metadata(entry.path())?.permissions();
                    let mut tmp = tempfile::NamedTempFile::new_in(dest_parent)?;
                    tmp.write_all(&rewritten)?;
                    tmp.as_file().flush()?;
                    tmp.as_file().set_permissions(perms)?;
                    tmp.into_temp_path().persist(&dest).map_err(|e| e.error)?;
                } else {
                    let kind = ArtifactKind::from_path(&dest);
                    let is_dag_artifact = matches!(
                        kind,
                        ArtifactKind::Rmeta
                            | ArtifactKind::Rlib
                            | ArtifactKind::So
                            | ArtifactKind::Dylib
                            | ArtifactKind::Dll
                    );
                    let info = if is_dag_artifact
                        && (dep_entries.is_some() || effective_host_build_recipe.is_some())
                    {
                        match crate::client::cache::inspect_dep_file_uncached(entry.path()) {
                            Ok(i) => Some(i),
                            Err(err) => {
                                tracing::warn!(
                                    error = %err,
                                    path = %entry.path().display(),
                                    "failed to hash staged fallback artifact for DAG"
                                );
                                None
                            }
                        }
                    } else {
                        None
                    };
                    fs::rename(entry.path(), &dest)?;
                    if let Some(info) = info {
                        if let Some(entries) = dep_entries.as_deref() {
                            if let Err(err) = dag_store.record(&info.digest, entries) {
                                tracing::warn!(
                                    error = %err,
                                    digest = %info.digest,
                                    "failed to record staged fallback DAG entry"
                                );
                            }
                            let filtered_native = filter_native_libs_for_dag_record(
                                native_libs_all,
                                is_pm || kind.is_host_dylib(),
                            );
                            if let Err(err) =
                                dag_store.record_native_libs(&info.digest, &filtered_native)
                            {
                                tracing::warn!(
                                    error = %err,
                                    digest = %info.digest,
                                    "failed to record staged fallback native_libs"
                                );
                            }
                            if kind == ArtifactKind::So
                                && let Some((maj, min)) =
                                    resolve_local_so_linked_glibc(&dest, host_glibc)
                                && let Err(err) =
                                    dag_store.record_linked_glibc(&info.digest, (maj, min))
                            {
                                tracing::warn!(
                                    error = %err,
                                    digest = %info.digest,
                                    "failed to record staged fallback linked_glibc"
                                );
                            }
                        }
                        emitted.push((dest, kind, info.digest.clone()));
                        if matches!(
                            kind,
                            ArtifactKind::Rlib
                                | ArtifactKind::Dylib
                                | ArtifactKind::Dll
                                | ArtifactKind::So
                        ) {
                            recipe_targets.push((kind, info.digest));
                        }
                    }
                }
            }

            emitted.push((
                staged.published_rmeta_norm.clone(),
                ArtifactKind::Rmeta,
                staged.emitted_pm.digest.clone(),
            ));
            record_emitted_rmeta_pairs(dag_store, &emitted);
            if let Some(recipe) = effective_host_build_recipe {
                for (_, digest) in &recipe_targets {
                    if let Err(err) = dag_store.record_build_recipe(digest, recipe) {
                        tracing::warn!(
                            error = %err,
                            %digest,
                            "failed to record staged fallback host BuildRecipe"
                        );
                    }
                }
            }
            if let (Some(dc), Some(key)) = (daemon, crate_time_key) {
                let _ = dc.record_crate_time(key, compile_ms).await;
            }
        }

        let rewritten_stderr = rewrite_stderr_with_rules(&output.stderr, &rules);
        let final_stderr = if suppress_metadata_artifact_line {
            filter_emitted_metadata_artifact_lines(
                &rewritten_stderr,
                cwd,
                &staged.published_rmeta_norm,
            )
        } else {
            rewritten_stderr
        };

        if exit_code != 0
            && let Some(out_buf) = telemetry_stderr_out
        {
            let mut captured_telemetry = Vec::new();
            for line in final_stderr.split_inclusive(|&b| b == b'\n') {
                if !is_artifact_json_line(line) {
                    let remaining =
                        MAX_LOCAL_TELEMETRY_STDERR_BYTES.saturating_sub(captured_telemetry.len());
                    if remaining > 0 && !(line.len() > remaining && line.starts_with(b"{")) {
                        captured_telemetry.extend_from_slice(&line[..line.len().min(remaining)]);
                    }
                }
            }
            *out_buf = captured_telemetry;
        }

        drop(staged.staging_dir);

        if stream_stdio {
            if !output.stdout.is_empty() {
                let mut stdout = std::io::stdout().lock();
                stdout.write_all(&output.stdout)?;
                stdout.flush()?;
            }
            if !final_stderr.is_empty() {
                let mut stderr = std::io::stderr().lock();
                stderr.write_all(&final_stderr)?;
                stderr.flush()?;
            }
            return Ok(WrapOutput {
                exit_code,
                stdout: Vec::new(),
                stderr: Vec::new(),
            });
        }
        return Ok(WrapOutput {
            exit_code,
            stdout: output.stdout,
            stderr: final_stderr,
        });
    }

    let capture_streamed_stderr = stream_stdio
        && telemetry_stderr_out.is_some()
        && (!std::io::stderr().is_terminal() || args_specify_explicit_color(args));

    let rewrite_overlay_dep_info = || {
        if let Some(ref ov) = overlay_guard
            && let Err(err) = ov.rewrite_emitted_dep_info_files(kind, args, cwd)
        {
            tracing::warn!(error = %err, "failed to rewrite local .d overlay paths");
        }
    };

    if !intercept_json {
        if stream_stdio {
            if !capture_streamed_stderr {
                cmd.stdin(Stdio::inherit())
                    .stdout(Stdio::inherit())
                    .stderr(Stdio::inherit());
                let compile_started = Instant::now();
                let mut child = match cmd.spawn() {
                    Ok(c) => c,
                    Err(err) => {
                        if let Some(p) = permit {
                            p.release(false).await;
                        }
                        return Err(err).with_context(|| {
                            format!("failed to execute local rustc {}", program.display())
                        });
                    }
                };
                return match child.wait().await {
                    Ok(status) => {
                        let compile_ms =
                            u64::try_from(compile_started.elapsed().as_millis()).unwrap_or(u64::MAX);
                        if let Some(p) = permit {
                            p.release(crate::platform::exit_status_signal_killed(&status))
                                .await;
                        }
                        let exit_code = exit_code_from_status(status);
                        if exit_code == 0 {
                            rewrite_overlay_dep_info();
                            if let (Some(dc), Some(key)) = (daemon, crate_time_key) {
                                let _ = dc.record_crate_time(key, compile_ms).await;
                            }
                        }
                        Ok(WrapOutput {
                            exit_code,
                            stdout: Vec::new(),
                            stderr: Vec::new(),
                        })
                    }
                    Err(err) => {
                        if let Some(p) = permit {
                            p.release(true).await;
                        }
                        Err(err).with_context(|| {
                            format!("failed to execute local rustc {}", program.display())
                        })
                    }
                };
            }

            cmd.stdin(Stdio::inherit())
                .stdout(Stdio::inherit())
                .stderr(Stdio::piped());
            let compile_started = Instant::now();
            let mut child = match cmd.spawn() {
                Ok(c) => c,
                Err(err) => {
                    if let Some(p) = permit {
                        p.release(false).await;
                    }
                    return Err(err).with_context(|| {
                        format!("failed to execute local rustc {}", program.display())
                    });
                }
            };
            let mut stderr_pipe = child.stderr.take().expect("stderr piped");
            let mut captured_telemetry = Vec::new();
            let mut buf = [0u8; 8192];
            loop {
                match stderr_pipe.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        let chunk = &buf[..n];
                        {
                            let mut stderr = std::io::stderr().lock();
                            stderr.write_all(chunk)?;
                            stderr.flush()?;
                        }
                        let remaining =
                            MAX_LOCAL_TELEMETRY_STDERR_BYTES.saturating_sub(captured_telemetry.len());
                        if remaining > 0 {
                            captured_telemetry.extend_from_slice(&chunk[..n.min(remaining)]);
                        }
                    }
                    Err(err) => {
                        if let Some(p) = permit {
                            p.release(true).await;
                        }
                        return Err(err.into());
                    }
                }
            }
            return match child.wait().await {
                Ok(status) => {
                    let compile_ms =
                        u64::try_from(compile_started.elapsed().as_millis()).unwrap_or(u64::MAX);
                    if let Some(p) = permit {
                        p.release(crate::platform::exit_status_signal_killed(&status))
                            .await;
                    }
                    let exit_code = exit_code_from_status(status);
                    if exit_code == 0 {
                        rewrite_overlay_dep_info();
                        if let (Some(dc), Some(key)) = (daemon, crate_time_key) {
                            let _ = dc.record_crate_time(key, compile_ms).await;
                        }
                    } else if let Some(out_buf) = telemetry_stderr_out {
                        *out_buf = captured_telemetry;
                    }
                    Ok(WrapOutput {
                        exit_code,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                    })
                }
                Err(err) => {
                    if let Some(p) = permit {
                        p.release(true).await;
                    }
                    Err(err).with_context(|| {
                        format!("failed to execute local rustc {}", program.display())
                    })
                }
            };
        }

        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let compile_started = Instant::now();
        let child = match cmd.spawn() {
            Ok(c) => c,
            Err(err) => {
                if let Some(p) = permit {
                    p.release(false).await;
                }
                return Err(err).with_context(|| {
                    format!("failed to execute local rustc {}", program.display())
                });
            }
        };
        return match child.wait_with_output().await {
            Ok(output) => {
                let compile_ms =
                    u64::try_from(compile_started.elapsed().as_millis()).unwrap_or(u64::MAX);
                if let Some(p) = permit {
                    p.release(crate::platform::exit_status_signal_killed(&output.status))
                        .await;
                }
                let exit_code = exit_code_from_status(output.status);
                if exit_code == 0 {
                    rewrite_overlay_dep_info();
                    if let (Some(dc), Some(key)) = (daemon, crate_time_key) {
                        let _ = dc.record_crate_time(key, compile_ms).await;
                    }
                }
                Ok(WrapOutput {
                    exit_code,
                    stdout: output.stdout,
                    stderr: output.stderr,
                })
            }
            Err(err) => {
                if let Some(p) = permit {
                    p.release(true).await;
                }
                Err(err)
                    .with_context(|| format!("failed to execute local rustc {}", program.display()))
            }
        };
    }

    if stream_stdio {
        cmd.stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
    }

    let compile_started = Instant::now();
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            if let Some(p) = permit {
                p.release(false).await;
            }
            return Err(err)
                .with_context(|| format!("failed to execute local rustc {}", program.display()));
        }
    };

    let mut stdout_guard = AbortTaskGuard(if !stream_stdio {
        let mut stdout_pipe = child.stdout.take().expect("stdout piped");
        Some(tokio::spawn(async move {
            let mut buf = Vec::new();
            stdout_pipe.read_to_end(&mut buf).await.map(|_| buf)
        }))
    } else {
        None
    });

    let stderr_pipe = child.stderr.take().expect("stderr piped");
    let mut reader = BufReader::new(stderr_pipe);
    let mut line_buf = Vec::new();
    let mut captured_stderr = Vec::new();
    let mut captured_telemetry = Vec::new();
    let mut emitted = Vec::new();

    loop {
        line_buf.clear();
        let n = reader.read_until(b'\n', &mut line_buf).await?;
        if n == 0 {
            break;
        }
        if let Some(ref entries) = dep_entries
            && let Some(item) = maybe_record_local_json_artifact(
                &line_buf,
                cwd,
                dag_store,
                entries,
                None,
                dag_ctx.map(|c| c.cli_native_libs.as_slice()).unwrap_or(&[]),
                dag_ctx.is_some_and(|c| c.is_proc_macro_crate),
            )
        {
            emitted.push(item);
        }
        if let Some(ref suppressed) = suppressed_norm
            && is_matching_metadata_artifact_line(&line_buf, cwd, suppressed)
        {
            continue;
        }
        if stream_stdio {
            {
                let mut stderr = std::io::stderr().lock();
                stderr.write_all(&line_buf)?;
                stderr.flush()?;
            }
            if telemetry_stderr_out.is_some() && !is_artifact_json_line(&line_buf) {
                let remaining =
                    MAX_LOCAL_TELEMETRY_STDERR_BYTES.saturating_sub(captured_telemetry.len());
                if remaining > 0 && !(line_buf.len() > remaining && line_buf.starts_with(b"{")) {
                    captured_telemetry.extend_from_slice(&line_buf[..line_buf.len().min(remaining)]);
                }
            }
        } else {
            captured_stderr.extend_from_slice(&line_buf);
        }
    }

    let (status, compile_ms) = match child.wait().await {
        Ok(s) => {
            let compile_ms =
                u64::try_from(compile_started.elapsed().as_millis()).unwrap_or(u64::MAX);
            if let Some(p) = permit {
                p.release(crate::platform::exit_status_signal_killed(&s))
                    .await;
            }
            (s, compile_ms)
        }
        Err(err) => {
            if let Some(p) = permit {
                p.release(true).await;
            }
            return Err(err.into());
        }
    };
    let captured_stdout = match stdout_guard.0.as_mut() {
        Some(task) => task.await??,
        None => Vec::new(),
    };
    stdout_guard.0 = None;

    let exit_code = exit_code_from_status(status);
    if exit_code == 0 {
        rewrite_overlay_dep_info();
        record_emitted_rmeta_pairs(dag_store, &emitted);
        if let Some(recipe) = effective_host_build_recipe {
            for (_, kind, digest) in &emitted {
                if matches!(
                    kind,
                    ArtifactKind::Rlib
                        | ArtifactKind::Rmeta
                        | ArtifactKind::Dylib
                        | ArtifactKind::Dll
                        | ArtifactKind::So
                ) && let Err(err) = dag_store.record_build_recipe(digest, recipe)
                {
                    tracing::warn!(
                        error = %err,
                        %digest,
                        "failed to record local host BuildRecipe"
                    );
                }
            }
        }
        if let (Some(dc), Some(key)) = (daemon, crate_time_key) {
            let _ = dc.record_crate_time(key, compile_ms).await;
        }
    } else if let Some(out_buf) = telemetry_stderr_out {
        *out_buf = captured_telemetry;
    }

    Ok(WrapOutput {
        exit_code,
        stdout: captured_stdout,
        stderr: captured_stderr,
    })
}

#[cfg(unix)]
fn stage_shard_output_file(
    shard_dir: &Path,
    filename: &str,
    out_file: &OutputFile,
    blobs: &HashMap<String, Vec<u8>>,
) -> anyhow::Result<()> {
    let data = blobs
        .get(&out_file.digest)
        .ok_or_else(|| anyhow::anyhow!("missing blob {} for {filename}", out_file.digest))?;
    anyhow::ensure!(
        data.len() as u64 == out_file.size_bytes,
        "blob size mismatch for {filename}: expected {}, got {}",
        out_file.size_bytes,
        data.len()
    );
    let dest = shard_dir.join(filename);
    fs::write(&dest, data)?;
    crate::platform::set_unix_mode(&dest, 0o644)?;
    Ok(())
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
async fn abort_local_shard0(
    decision_tx: &mut Option<tokio::sync::oneshot::Sender<BarrierDecision>>,
    shards_stream: Option<crate::client::daemon::ClientShardsStream>,
    child: &mut tokio::process::Child,
    pid: Option<u32>,
    pg_guard: &mut SpeculativeProcessGuard,
    stdout_task: tokio::task::JoinHandle<std::io::Result<Vec<u8>>>,
    stderr_task: tokio::task::JoinHandle<std::io::Result<Vec<u8>>>,
    barrier_guard: &mut AbortTaskGuard<anyhow::Result<()>>,
    permit: LocalPermitHandle,
    shard_dir: tempfile::TempDir,
    reason: String,
) {
    if let Some(tx) = decision_tx.take() {
        let _ = tx.send(BarrierDecision::Abort(reason));
    }
    drop(shards_stream);
    if let Some(p) = pid
        && p > 0
    {
        unsafe {
            libc::kill(-(p as libc::pid_t), libc::SIGKILL);
        }
    }
    let _ = child.wait().await;
    pg_guard.disarm_process();
    stdout_task.abort();
    let _ = stdout_task.await;
    stderr_task.abort();
    let _ = stderr_task.await;
    pg_guard.disarm_readers();
    if let Some(bt) = barrier_guard.0.take() {
        bt.abort();
        let _ = bt.await;
    }
    permit.release(true).await;
    drop(shard_dir);
}

#[cfg(unix)]
fn resolve_same_cwd_input_rs_arg(input_rs_raw: &str, rel_rs_canonical: &str) -> String {
    if Path::new(input_rs_raw)
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        rel_rs_canonical.to_string()
    } else {
        input_rs_raw.to_string()
    }
}

#[cfg(not(unix))]
#[allow(clippy::too_many_arguments)]
async fn try_client_assembler_sharding(
    _config: &Config,
    _rustc_path: &Path,
    _args: &[String],
    _cwd: &Path,
    _client_env: &HashMap<String, String>,
    _inherit_os_env: bool,
    _stream_stdio: bool,
    _dag_store: &DagStore,
    _dag_ctx_opt: Option<&DagLocalContext>,
    _dc: &DaemonClient,
    _toolchain: &ProbedToolchain,
    _sysroot_rustc: &Path,
    _daemon_glibc: Option<GlibcVersion>,
    _target_triple: String,
    _manifest_dir: Option<&Path>,
    _out_dir_env: Option<&Path>,
    _out_dir_env_norm: Option<PathBuf>,
    _crate_time_key: Option<&str>,
    _local_link: ClassifiedLocalLink,
    _shard_fallback_reason: &mut Option<String>,
    _trace: Option<&mut TraceSession>,
) -> anyhow::Result<Option<WrapOutput>> {
    Ok(None)
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
async fn try_client_assembler_sharding(
    config: &Config,
    rustc_path: &Path,
    args: &[String],
    cwd: &Path,
    client_env: &HashMap<String, String>,
    inherit_os_env: bool,
    stream_stdio: bool,
    dag_store: &DagStore,
    dag_ctx_opt: Option<&DagLocalContext>,
    dc: &DaemonClient,
    toolchain: &ProbedToolchain,
    sysroot_rustc: &Path,
    daemon_glibc: Option<GlibcVersion>,
    target_triple: String,
    manifest_dir: Option<&Path>,
    out_dir_env: Option<&Path>,
    out_dir_env_norm: Option<PathBuf>,
    crate_time_key: Option<&str>,
    local_link: ClassifiedLocalLink,
    shard_fallback_reason: &mut Option<String>,
    mut trace: Option<&mut TraceSession>,
) -> anyhow::Result<Option<WrapOutput>> {
    // 1. Check split-debuginfo compatibility.
    if !is_split_debuginfo_remote_supported(
        local_link.remote_shard.split_debuginfo.as_deref(),
        &target_triple,
        false,
        false,
    ) {
        tracing::debug!(
            split_debuginfo = ?local_link.remote_shard.split_debuginfo,
            %target_triple,
            "split-debuginfo mode unsupported for remote client-assembler sharding; falling back locally"
        );
        return Ok(None);
    }

    // 2. Resolve transitive DAG dependencies BEFORE isolated hydration so shadow-tainted
    //    inputs short-circuit cleanly without double-rebuilding the tainted closure.
    let mut resolved_deps = match resolve_transitive_deps(
        dag_store,
        Some(dc),
        &local_link.remote_shard.direct_externs,
        &local_link.remote_shard.dep_search_dirs,
        false,
    )
    .await
    {
        Some(r) => r,
        None => {
            tracing::debug!("transitive DAG closure incomplete for ShardableLocalLink; falling back");
            return Ok(None);
        }
    };

    if resolved_deps.has_shadow_tainted_inputs {
        tracing::debug!(
            "ShardableLocalLink has shadow-tainted inputs; falling back to isolated local rebuild"
        );
        return Ok(None);
    }

    let overlay_guard: Option<LocalInvocationOverlay> = match hydrate_for_local_invocation_isolated(
        config,
        LocalInvocationKind::Rustc,
        args,
        cwd,
        dag_store,
        Some(dc),
    )
    .await
    {
        Ok(LocalInvocationHydration::Hydrated {
            hydrated_count,
            hydrated_bytes,
            overlay,
        }) => {
            if overlay
                .as_ref()
                .is_some_and(|o| o.has_shadow_tainted_rebuilds)
            {
                tracing::debug!(
                    "isolated local hydration discovered shadow-tainted inputs for ShardableLocalLink; falling back locally"
                );
                return Ok(None);
            }
            if hydrated_bytes > 0 {
                record_local_hydration_event(
                    LocalInvocationKind::Rustc,
                    args,
                    cwd,
                    client_env,
                    inherit_os_env,
                    Some(&local_link.dag_ctx),
                    Some(local_link.dag_ctx.out_dir.as_path()),
                    "local_link_cgu_sharded",
                    hydrated_count,
                    hydrated_bytes,
                );
            }
            if overlay.is_none() && hydrated_count > 0 {
                resolved_deps = match resolve_transitive_deps(
                    dag_store,
                    Some(dc),
                    &local_link.remote_shard.direct_externs,
                    &local_link.remote_shard.dep_search_dirs,
                    false,
                )
                .await
                {
                    Some(r) => r,
                    None => {
                        tracing::debug!(
                            "transitive DAG closure incomplete after hydration for ShardableLocalLink; falling back"
                        );
                        return Ok(None);
                    }
                };
                if resolved_deps.has_shadow_tainted_inputs {
                    return Ok(None);
                }
            }
            overlay
        }
        Ok(LocalInvocationHydration::MissingStubs { missing }) => {
            if let Some(t) = trace.as_deref_mut() {
                t.set_outcome("error", Some("missing_stubs".to_string()));
            }
            return Ok(Some(missing_stub_wrap_output(&missing, dag_store, stream_stdio)));
        }
        Err(err) => {
            if let Some(t) = trace.as_deref_mut() {
                t.set_outcome("error", Some("hydration_failed".to_string()));
            }
            return Ok(Some(error_wrap_output(
                format!("shardc: pre-local hydration failed: {err:#}"),
                stream_stdio,
            )));
        }
    };

    if resolved_deps.has_so_inputs && has_non_portable_local_so_dep(&resolved_deps.files) {
        tracing::debug!(
            "skipping client-assembler sharding because local proc-macro .so has external DT_NEEDED"
        );
        return Ok(None);
    }

    // 3. Host-ABI and glibc checks.
    let client_glibc = daemon_glibc.or_else(detect_glibc_version);
    let min_worker_glibc = if resolved_deps.has_so_inputs {
        let Some(g) = resolved_deps.min_worker_glibc(client_glibc) else {
            tracing::debug!("proc-macro .so inputs require glibc detection; falling back locally");
            return Ok(None);
        };
        Some(g)
    } else {
        None
    };
    if resolved_deps.has_host_dylib_inputs()
        && matches!(
            dc.has_matching_host_worker(&config.client.coordinator_url, &toolchain.host_triple)
                .await,
            Ok(Some(false))
        )
    {
        tracing::debug!(
            host_triple = %toolchain.host_triple,
            "proc-macro host-dylib input has no matching-host online worker; falling back locally"
        );
        return Ok(None);
    }

    // 4-8. Collect cargo inputs (with TreeBundle if supported), pre-flight plugin, open ExecuteShards,
    //      and retry once without TreeBundles if legacy Coordinator/worker rejects them before Shard 0 starts.
    let caps = dc
        .cluster_capabilities(&config.client.coordinator_url)
        .await
        .ok()
        .flatten();
    let cwd_norm = lexical_normalize(cwd);
    let mut base_normalized_args = local_link.remote_shard.normalized_args.clone();
    if !rewrite_direct_extern_args(
        &mut base_normalized_args,
        &local_link.remote_shard.direct_externs,
        &resolved_deps.direct_extern_canonical,
    ) {
        return Ok(None);
    }
    let extra_dep_args = build_extra_dep_args(&resolved_deps.extra_dep_dirs);

    let dep_dirs = collect_mapping_dep_dirs(
        &local_link.remote_shard.dep_search_dirs,
        &resolved_deps.extra_dep_dirs,
    );

    let exclude_worker_id = if config.client.colocated_worker {
        config
            .worker
            .worker_id
            .clone()
            .filter(|s| !s.is_empty())
            .or_else(|| {
                fs::read_to_string(config.worker_id_file_path())
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
    } else {
        None
    };

    let direct_extern_crates: Vec<&str> = local_link
        .remote_shard
        .direct_externs
        .iter()
        .map(|e| e.crate_name.as_str())
        .collect();
    let learned_env_key = crate_learned_env_key(
        manifest_dir,
        &local_link.remote_shard.input_rs_abs,
        local_link.remote_shard.crate_name.as_deref(),
        local_link.crate_time_kind,
    );
    let learned_keys = if config.client.auto_env_discovery {
        dc.get_learned_env(&learned_env_key)
            .await
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    let mut plugin_path_opt: Option<PathBuf> = None;
    let mut accepted_shards: Option<(crate::client::daemon::ClientShardsStream, u32, PathMapping)> =
        None;

    for bundle_attempt in 0..2 {
        let use_bundles_this_attempt =
            caps.as_ref().is_none_or(|c| c.has_tree_bundle_worker) && bundle_attempt == 0;
        let collect_started = trace.is_some().then(Instant::now);
        let collected_res = try_collect_cargo_inputs_with_daemon_options(
            &local_link.remote_shard,
            &resolved_deps,
            manifest_dir,
            out_dir_env,
            config.client.max_source_bytes,
            dc,
            CollectOptions {
                use_tree_bundles: use_bundles_this_attempt,
                out_dir_hygiene: config.client.out_dir_hygiene,
            },
        )
        .await;
        if let (Some(t), Some(started)) = (trace.as_deref_mut(), collect_started) {
            t.add_collect_ms(started.elapsed().as_millis() as u64);
        }
        let collected = match collected_res {
            Ok(c) => c,
            Err(err) => {
                tracing::debug!(
                    reason = err.fallback_reason(),
                    "input collection failed or exceeded budget; falling back locally"
                );
                return Ok(None);
            }
        };
        if let Some(t) = trace.as_deref_mut() {
            t.set_input_files(collected.input_manifest.len() as u32);
        }

        if plugin_path_opt.is_none() {
            let Some(built) = ensure_plugin_built_async(
                config.client_codegen_plugins_dir(),
                sysroot_rustc.to_path_buf(),
                toolchain.release.clone(),
                toolchain.commit_hash.clone(),
                toolchain.host_triple.clone(),
            )
            .await
            .ok()
            .flatten()
            else {
                tracing::debug!(
                    "client CGU codegen plugin unavailable; falling back without ExecuteShards"
                );
                return Ok(None);
            };
            plugin_path_opt = Some(built);
        }

        let mut normalized_args = base_normalized_args.clone();
        let mut remap_overrides = Vec::new();
        if local_link.remote_shard.input_rs_is_relative {
            if collected.client_src_root == cwd_norm {
                normalized_args[local_link.remote_shard.input_rs_arg_idx] =
                    resolve_same_cwd_input_rs_arg(
                        &local_link.input_rs_raw,
                        &collected.rel_rs_canonical,
                    );
                remap_overrides.push(WireRemapOverride {
                    from_canonical: format!("{CANONICAL_PREFIX}/src"),
                    to: collected.client_src_root.to_string_lossy().into_owned(),
                });
            } else if let Ok(rel_dir) = collected.client_src_root.strip_prefix(&cwd_norm) {
                normalized_args[local_link.remote_shard.input_rs_arg_idx] =
                    format!("{CANONICAL_PREFIX}/src/{}", collected.rel_rs_canonical);
                remap_overrides.push(WireRemapOverride {
                    from_canonical: format!("{CANONICAL_PREFIX}/src"),
                    to: rel_dir.to_string_lossy().into_owned(),
                });
            } else {
                normalized_args[local_link.remote_shard.input_rs_arg_idx] =
                    format!("{CANONICAL_PREFIX}/src/{}", collected.rel_rs_canonical);
                remap_overrides.push(WireRemapOverride {
                    from_canonical: format!("{CANONICAL_PREFIX}/src"),
                    to: collected.client_src_root.to_string_lossy().into_owned(),
                });
            }
        } else {
            normalized_args[local_link.remote_shard.input_rs_arg_idx] =
                format!("{CANONICAL_PREFIX}/src/{}", collected.rel_rs_canonical);
            remap_overrides.push(WireRemapOverride {
                from_canonical: format!("{CANONICAL_PREFIX}/src"),
                to: collected.client_src_root.to_string_lossy().into_owned(),
            });
        }
        if let Some(ref od) = out_dir_env_norm {
            remap_overrides.push(WireRemapOverride {
                from_canonical: format!("{CANONICAL_PREFIX}/out"),
                to: od.to_string_lossy().into_owned(),
            });
        }
        if !extra_dep_args.is_empty() {
            let insert_at = normalized_args
                .iter()
                .position(|a| a == "--")
                .unwrap_or(0);
            normalized_args.splice(insert_at..insert_at, extra_dep_args.iter().cloned());
        }

        let input_rs_abs = collected.client_src_root.join(&collected.rel_rs_canonical);
        let env_result = collect_normalized_env_with_options(
            client_env,
            Some(&collected.client_src_root),
            out_dir_env,
            &config.client.forward_env,
            &EnvDiscoveryOptions {
                input_rs: Some(&input_rs_abs),
                direct_extern_crates: &direct_extern_crates,
                learned_keys: &learned_keys,
                auto_discovery: config.client.auto_env_discovery,
                preserve_manifest_env_paths: false,
                canonical_manifest_dir: None,
                ..Default::default()
            },
        );
        if bundle_attempt == 0 {
            for k in &env_result.blocked_secret_keys {
                tracing::warn!(
                    key = %k,
                    "crate references env var blocked from automatic remote forwarding as a potential secret; add it to client.forward_env to opt in, or compile locally"
                );
            }
        }
        let normalized_env = env_result.env_vars;

        let crates_io_hints = collect_crates_io_hints(
            manifest_dir,
            &collected.input_manifest,
            client_env,
            config.client.max_source_bytes,
            use_bundles_this_attempt
                && caps.as_ref().is_some_and(|c| c.supports_crates_io_fetch),
        );

        let req = ExecuteRequest {
            protocol_version: PROTOCOL_VERSION,
            rustc_release: toolchain.release.clone(),
            rustc_commit_hash: toolchain.commit_hash.clone(),
            rustc_commit_date: toolchain.commit_date.clone(),
            host_triple: toolchain.host_triple.clone(),
            target_triple: target_triple.clone(),
            llvm_version: toolchain.llvm_version.clone(),
            normalized_args,
            normalized_env,
            input_manifest: collected.input_manifest,
            no_cache: true,
            client_glibc,
            local_idle_slots: 0,
            rustup_toolchain_hint: client_env
                .get("RUSTUP_TOOLCHAIN")
                .filter(|s| !s.is_empty())
                .cloned(),
            local_speed_score: 0.0,
            inline_inputs: Vec::new(),
            estimated_duration_ms: 0,
            allow_cgu_sharding: true,
            crates_io_hints,
            omit_output_blobs: false,
            session_id: String::new(),
            prefer_remote_queue: false,
            link_mode: LinkMode::None as i32,
            min_worker_glibc,
            max_worker_glibc: None,
            source_bytes: collected.source_bytes,
            is_workspace_crate: detect_is_workspace_crate(manifest_dir, client_env),
            parallel_frontend_threads: config.client.parallel_frontend_threads,
            driver_kind: crate::proto::DriverKind::Rustc as i32,
            rustdoc_merge_mode: crate::proto::RustdocMergeMode::RustdocMergeDefault as i32,
        real_ws_manifest_root: String::new(),
        thinlto_mode: 0,
        delta_base_digest: String::new(),
        };

        let mapping = PathMapping {
            src_root: collected.client_src_root,
            out_dir_root: out_dir_env_norm.clone(),
            emit_root: local_link.remote_shard.client_out_dir.clone(),
            dep_dirs: dep_dirs.clone(),
            native_dirs: Vec::new(),
            canonical_manifest_dir: None,
            canonical_ws_root: None,
            ws_manifest_host_path: None,
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
            emit_renames: Vec::new(),
        };

        let mut shards_stream = match dc
            .open_execute_shards(
                &config.client.coordinator_url,
                &req,
                &collected.blob_paths,
                &collected.tree_bundle_specs,
                &collected.stub_input_paths,
                crate_time_key,
                exclude_worker_id.as_deref(),
                7,
                local_link.explicit_codegen_units,
                local_link.inject_lto_off,
                remap_overrides,
            )
            .await
        {
            Ok(s) => s,
            Err(err) => {
                tracing::debug!(error = %err, "open_execute_shards failed; falling back locally");
                return Ok(None);
            }
        };

        match shards_stream.next_event().await {
            Ok(ClientShardsEvent::Accepted { shard_total }) if shard_total >= 2 => {
                accepted_shards = Some((shards_stream, shard_total, mapping));
                break;
            }
            Ok(ClientShardsEvent::Unavailable {
                reason,
                retry_without_tree_bundles,
                user_notice,
            }) => {
                if let Some(notice) = user_notice {
                    eprintln!("shardc: {notice}");
                }
                tracing::debug!(
                    %reason,
                    retry_without_tree_bundles,
                    "ExecuteShards unavailable"
                );
                if retry_without_tree_bundles && use_bundles_this_attempt {
                    let _ = dc
                        .invalidate_cluster_status(&config.client.coordinator_url)
                        .await;
                    continue;
                }
                return Ok(None);
            }
            Ok(ClientShardsEvent::CompileError {
                exit_code,
                stdout,
                stderr,
            }) => {
                let stderr = rewrite_stderr(&stderr, &mapping);
                if crate::coordinator::admin_events::is_rust_oom_completion(exit_code, &stderr) {
                    tracing::warn!(
                        exit_code,
                        "remote sharded worker exceeded memory limit; falling back locally"
                    );
                    return Ok(None);
                }
                if should_fallback_on_compile_error(&stderr, manifest_dir, cwd, client_env) {
                    if config.client.auto_env_discovery {
                        let missing_env_keys =
                            extract_missing_compile_env_keys(&stderr, client_env);
                        if !missing_env_keys.is_empty() {
                            let _ = record_learned_env_and_warn_secrets(
                                dc,
                                &learned_env_key,
                                &missing_env_keys,
                                &learned_keys,
                                client_env,
                            )
                            .await;
                        }
                    }
                    return Ok(None);
                }
                if let Some(t) = trace.as_deref_mut() {
                    t.set_cgu_sharded(true);
                    t.set_outcome("sharded", None);
                }
                return Ok(Some(WrapOutput {
                    exit_code,
                    stdout,
                    stderr,
                }));
            }
            Ok(ClientShardsEvent::MissingStubs { missing_stubs }) => {
                if let Some(t) = trace.as_deref_mut() {
                    t.set_outcome("error", Some("missing_stubs".to_string()));
                }
                return Ok(Some(missing_stub_wrap_output(
                    &missing_stubs,
                    dag_store,
                    stream_stdio,
                )));
            }
            Ok(other) => {
                tracing::debug!(?other, "unexpected initial ExecuteShards event; falling back locally");
                return Ok(None);
            }
            Err(err) => {
                tracing::debug!(error = %err, "ExecuteShards initial event error; falling back locally");
                return Ok(None);
            }
        }
    }

    let Some((shards_stream, shard_total, mapping)) = accepted_shards else {
        return Ok(None);
    };
    let plugin_path = plugin_path_opt.expect("plugin built before ExecuteShards");

    let permit = match dc.acquire_local_permit().await {
        Ok(p) => p,
        Err(err) => {
            drop(shards_stream);
            tracing::debug!(error = %err, "failed acquiring local permit for Local Shard 0; falling back");
            return Ok(None);
        }
    };

    let shard_dir = match tempfile::TempDir::new() {
        Ok(d) => d,
        Err(err) => {
            drop(shards_stream);
            permit.release(false).await;
            tracing::warn!(error = %err, "failed creating shard_dir TempDir; falling back");
            return Ok(None);
        }
    };
    let sentinel_path = shard_dir.path().join("client_plugin.sentinel");
    let ipc_socket_path = std::env::temp_dir().join(format!(
        "mr-cli-{}.sock",
        &uuid::Uuid::new_v4().simple().to_string()[..16]
    ));
    let barrier = match AssembleIpcBarrier::bind(ipc_socket_path.clone()) {
        Ok(b) => b,
        Err(err) => {
            drop(shards_stream);
            permit.release(false).await;
            drop(shard_dir);
            tracing::warn!(error = %err, "failed binding AssembleIpcBarrier; falling back");
            return Ok(None);
        }
    };

    let (decision_tx, decision_rx) = tokio::sync::oneshot::channel::<BarrierDecision>();
    let mut decision_tx = Some(decision_tx);
    let mut barrier_guard = AbortTaskGuard(Some(tokio::spawn(async move {
        barrier.wait_and_respond(decision_rx).await
    })));

    let effective_args: &[String] = overlay_guard
        .as_ref()
        .map(|o| o.rewritten_args.as_slice())
        .unwrap_or(args);
    let mut local_args = Vec::with_capacity(effective_args.len() + 4);
    local_args.push("-Z".to_string());
    local_args.push(format!("codegen-backend={}", plugin_path.display()));
    if local_link.inject_lto_off {
        local_args.push("-C".to_string());
        local_args.push("lto=off".to_string());
    }
    local_args.extend(effective_args.iter().cloned());
    if let Some(ref ov) = overlay_guard
        && !ov.rewritten_args.iter().any(|a| a.starts_with('@'))
    {
        local_args = ov.compact_args_for_overlay(
            LocalInvocationKind::Rustc,
            local_args,
            "local_shard0_args.rsp",
        )?;
    }

    let program = resolve_local_program(rustc_path, cwd, client_env, inherit_os_env);
    let mut cmd = tokio::process::Command::new(&program);
    let _driver_args_guard =
        crate::client::wrap_common::apply_local_driver_args(&mut cmd, &program, &local_args)?;
    cmd.current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    if !inherit_os_env {
        cmd.env_clear().envs(client_env);
    }
    cmd.env_remove("SHARDC_AUTH_TOKEN");
    let mut makeflags = std::ffi::OsString::from("--jobserver-auth=fifo:");
    makeflags.push(permit.fifo_path());
    cmd.env_remove("MAKEFLAGS")
        .env_remove("CARGO_MAKEFLAGS")
        .env_remove("MFLAGS")
        .env("CARGO_MAKEFLAGS", makeflags)
        .env(ENV_CGU_MODE, "assemble")
        .env(ENV_CGU_SHARD, format!("0/{shard_total}"))
        .env(ENV_CGU_SHARD_DIR, shard_dir.path())
        .env(ENV_CGU_IPC_SOCKET, &ipc_socket_path)
        .env(ENV_CGU_SENTINEL, &sentinel_path);

    #[cfg(unix)]
    {
        let parent_pid = unsafe { libc::getpid() };
        unsafe {
            cmd.pre_exec(move || {
                #[cfg(target_os = "linux")]
                {
                    if libc::prctl(
                        libc::PR_SET_PDEATHSIG,
                        libc::SIGKILL as libc::c_ulong,
                        0 as libc::c_ulong,
                        0 as libc::c_ulong,
                        0 as libc::c_ulong,
                    ) != 0
                    {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                if libc::getppid() != parent_pid {
                    libc::_exit(1);
                }
                Ok(())
            });
        }
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            drop(shards_stream);
            if let Some(bt) = barrier_guard.0.take() {
                bt.abort();
                let _ = bt.await;
            }
            permit.release(false).await;
            drop(shard_dir);
            tracing::warn!(
                error = %err,
                program = %program.display(),
                "failed spawning Local Shard 0 rustc; falling back"
            );
            return Ok(None);
        }
    };

    let pid = child.id();
    let mut stdout_pipe = child.stdout.take().expect("stdout piped");
    let mut stderr_pipe = child.stderr.take().expect("stderr piped");
    let stdout_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        stdout_pipe.read_to_end(&mut buf).await.map(|_| buf)
    });
    let stderr_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        stderr_pipe.read_to_end(&mut buf).await.map(|_| buf)
    });
    let mut pg_guard = SpeculativeProcessGuard::new(
        pid,
        stdout_task.abort_handle(),
        stderr_task.abort_handle(),
    );

    let mut shards_stream = Some(shards_stream);
    let mut received_shards: HashSet<u32> = HashSet::new();
    let mut seen_cgu_names: HashSet<String> = HashSet::new();
    let mut imported_modules: Vec<ShardManifestModule> = Vec::new();
    let mut barrier_ready_sent = false;
    let mut stream_done = false;

    loop {
        tokio::select! {
            ev = async {
                match shards_stream.as_mut() {
                    Some(s) => s.next_event().await,
                    None => std::future::pending().await,
                }
            }, if !stream_done => {
                match ev {
                    Ok(ClientShardsEvent::ShardObjects { event, blobs }) => {
                        if local_link.is_test_crate
                            && let Some(key) =
                                find_manifest_path_env_dep_in_lines(&event.env_dep_lines)
                        {
                            let reason = format!("test_manifest_env_dep:{key}");
                            tracing::warn!(
                                key,
                                shard = event.shard_index,
                                "remote shard for --test depends on compile-time manifest path env var; aborting Local Shard 0"
                            );
                            abort_local_shard0(
                                &mut decision_tx,
                                shards_stream.take(),
                                &mut child,
                                pid,
                                &mut pg_guard,
                                stdout_task,
                                stderr_task,
                                &mut barrier_guard,
                                permit,
                                shard_dir,
                                reason.clone(),
                            )
                            .await;
                            *shard_fallback_reason = Some(reason);
                            return Ok(None);
                        }
                        if let Err(mismatch) = verify_env_dep_lines(&event.env_dep_lines, &mapping, client_env) {
                            tracing::warn!(
                                key = %mismatch.key,
                                shard = event.shard_index,
                                "remote shard failed # env-dep verification; aborting Local Shard 0"
                            );
                            abort_local_shard0(
                                &mut decision_tx,
                                shards_stream.take(),
                                &mut child,
                                pid,
                                &mut pg_guard,
                                stdout_task,
                                stderr_task,
                                &mut barrier_guard,
                                permit,
                                shard_dir,
                                format!("env-dep mismatch for {}", mismatch.key),
                            )
                            .await;
                            if config.client.auto_env_discovery
                                && mismatch.expected_local != mismatch.observed_remote
                                && client_env.contains_key(&mismatch.key)
                            {
                                let _ = record_learned_env_and_warn_secrets(
                                    dc,
                                    &learned_env_key,
                                    std::slice::from_ref(&mismatch.key),
                                    &learned_keys,
                                    client_env,
                                )
                                .await;
                            }
                            return Ok(None);
                        }

                        if !(1..shard_total).contains(&event.shard_index)
                            || !received_shards.insert(event.shard_index)
                        {
                            abort_local_shard0(
                                &mut decision_tx,
                                shards_stream.take(),
                                &mut child,
                                pid,
                                &mut pg_guard,
                                stdout_task,
                                stderr_task,
                                &mut barrier_guard,
                                permit,
                                shard_dir,
                                format!("invalid or duplicate shard_index {}", event.shard_index),
                            )
                            .await;
                            return Ok(None);
                        }

                        for art in &event.artifacts {
                            if !is_safe_filename(&art.cgu_name)
                                || !seen_cgu_names.insert(art.cgu_name.clone())
                            {
                                abort_local_shard0(
                                    &mut decision_tx,
                                    shards_stream.take(),
                                    &mut child,
                                    pid,
                                    &mut pg_guard,
                                    stdout_task,
                                    stderr_task,
                                    &mut barrier_guard,
                                    permit,
                                    shard_dir,
                                    format!("invalid or duplicate cgu_name {:?}", art.cgu_name),
                                )
                                .await;
                                return Ok(None);
                            }
                            let Some(ref obj) = art.object else {
                                abort_local_shard0(
                                    &mut decision_tx,
                                    shards_stream.take(),
                                    &mut child,
                                    pid,
                                    &mut pg_guard,
                                    stdout_task,
                                    stderr_task,
                                    &mut barrier_guard,
                                    permit,
                                    shard_dir,
                                    format!("missing object for cgu {}", art.cgu_name),
                                )
                                .await;
                                return Ok(None);
                            };
                            let obj_filename = format!("{}.o", art.cgu_name);
                            if let Err(err) = stage_shard_output_file(shard_dir.path(), &obj_filename, obj, &blobs) {
                                abort_local_shard0(
                                    &mut decision_tx,
                                    shards_stream.take(),
                                    &mut child,
                                    pid,
                                    &mut pg_guard,
                                    stdout_task,
                                    stderr_task,
                                    &mut barrier_guard,
                                    permit,
                                    shard_dir,
                                    format!("failed staging object {obj_filename}: {err:#}"),
                                )
                                .await;
                                return Ok(None);
                            }

                            let global_asm_filename = if let Some(ref asm) = art.global_asm_object {
                                let name = format!("{}.asm.o", art.cgu_name);
                                if let Err(err) = stage_shard_output_file(shard_dir.path(), &name, asm, &blobs) {
                                    abort_local_shard0(
                                        &mut decision_tx,
                                        shards_stream.take(),
                                        &mut child,
                                        pid,
                                        &mut pg_guard,
                                        stdout_task,
                                        stderr_task,
                                        &mut barrier_guard,
                                        permit,
                                        shard_dir,
                                        format!("failed staging asm object {name}: {err:#}"),
                                    )
                                    .await;
                                    return Ok(None);
                                }
                                Some(name)
                            } else {
                                None
                            };

                            let dwarf_filename = if let Some(ref dwo) = art.dwarf_object {
                                let name = format!("{}.dwo", art.cgu_name);
                                if let Err(err) = stage_shard_output_file(shard_dir.path(), &name, dwo, &blobs) {
                                    abort_local_shard0(
                                        &mut decision_tx,
                                        shards_stream.take(),
                                        &mut child,
                                        pid,
                                        &mut pg_guard,
                                        stdout_task,
                                        stderr_task,
                                        &mut barrier_guard,
                                        permit,
                                        shard_dir,
                                        format!("failed staging dwo {name}: {err:#}"),
                                    )
                                    .await;
                                    return Ok(None);
                                }
                                Some(name)
                            } else {
                                None
                            };

                            imported_modules.push(ShardManifestModule {
                                cgu_name: art.cgu_name.clone(),
                                object_filename: obj_filename,
                                global_asm_filename,
                                dwarf_filename,
                            });
                        }

                        if received_shards.len() == (shard_total - 1) as usize {
                            imported_modules.sort_by(|a, b| a.cgu_name.cmp(&b.cgu_name));
                            let manifest_body = format_imported_manifest(&imported_modules);
                            let tmp_manifest = shard_dir
                                .path()
                                .join(format!(".{IMPORTED_MANIFEST_FILENAME}.tmp"));
                            let final_manifest = shard_dir.path().join(IMPORTED_MANIFEST_FILENAME);
                            if let Err(err) = fs::write(&tmp_manifest, manifest_body.as_bytes())
                                .and_then(|()| fs::rename(&tmp_manifest, &final_manifest))
                            {
                                abort_local_shard0(
                                    &mut decision_tx,
                                    shards_stream.take(),
                                    &mut child,
                                    pid,
                                    &mut pg_guard,
                                    stdout_task,
                                    stderr_task,
                                    &mut barrier_guard,
                                    permit,
                                    shard_dir,
                                    format!("failed writing {IMPORTED_MANIFEST_FILENAME}: {err}"),
                                )
                                .await;
                                return Ok(None);
                            }
                            if let Some(tx) = decision_tx.take() {
                                let _ = tx.send(BarrierDecision::Ready);
                                barrier_ready_sent = true;
                            }
                        }
                    }
                    Ok(ClientShardsEvent::Done { stats }) => {
                        if received_shards.len() == (shard_total - 1) as usize {
                            if let Some(t) = trace.as_deref_mut() {
                                t.merge_remote_stats(&stats);
                            }
                            stream_done = true;
                        } else {
                            abort_local_shard0(
                                &mut decision_tx,
                                shards_stream.take(),
                                &mut child,
                                pid,
                                &mut pg_guard,
                                stdout_task,
                                stderr_task,
                                &mut barrier_guard,
                                permit,
                                shard_dir,
                                "ExecuteShards stream ended before all remote shards arrived"
                                    .to_string(),
                            )
                            .await;
                            return Ok(None);
                        }
                    }
                    Ok(ClientShardsEvent::CompileError {
                        exit_code,
                        stdout,
                        stderr,
                    }) => {
                        abort_local_shard0(
                            &mut decision_tx,
                            shards_stream.take(),
                            &mut child,
                            pid,
                            &mut pg_guard,
                            stdout_task,
                            stderr_task,
                            &mut barrier_guard,
                            permit,
                            shard_dir,
                            "remote shard compile error".to_string(),
                        )
                        .await;
                        let stderr = rewrite_stderr(&stderr, &mapping);
                        if crate::coordinator::admin_events::is_rust_oom_completion(
                            exit_code, &stderr,
                        ) {
                            tracing::warn!(
                                exit_code,
                                "remote sharded worker exceeded memory limit; falling back locally"
                            );
                            return Ok(None);
                        }
                        if should_fallback_on_compile_error(&stderr, manifest_dir, cwd, client_env)
                        {
                            if config.client.auto_env_discovery {
                                let missing_env_keys =
                                    extract_missing_compile_env_keys(&stderr, client_env);
                                if !missing_env_keys.is_empty() {
                                    let _ = record_learned_env_and_warn_secrets(
                                        dc,
                                        &learned_env_key,
                                        &missing_env_keys,
                                        &learned_keys,
                                        client_env,
                                    )
                                    .await;
                                }
                            }
                            return Ok(None);
                        }
                        if let Some(t) = trace.as_deref_mut() {
                            t.set_cgu_sharded(true);
                            t.set_outcome("sharded", None);
                        }
                        return Ok(Some(WrapOutput {
                            exit_code,
                            stdout,
                            stderr,
                        }));
                    }
                    Ok(ClientShardsEvent::Unavailable {
                        reason,
                        user_notice,
                        ..
                    }) => {
                        if let Some(notice) = user_notice {
                            eprintln!("shardc: {notice}");
                        }
                        if barrier_ready_sent {
                            tracing::debug!(
                                %reason,
                                "ExecuteShards unavailable after BarrierDecision::Ready; continuing Local Shard 0"
                            );
                            stream_done = true;
                        } else {
                            tracing::debug!(%reason, "ExecuteShards became unavailable; aborting Local Shard 0");
                            abort_local_shard0(
                                &mut decision_tx,
                                shards_stream.take(),
                                &mut child,
                                pid,
                                &mut pg_guard,
                                stdout_task,
                                stderr_task,
                                &mut barrier_guard,
                                permit,
                                shard_dir,
                                reason,
                            )
                            .await;
                            return Ok(None);
                        }
                    }
                    Ok(ClientShardsEvent::Accepted { .. }) => {
                        abort_local_shard0(
                            &mut decision_tx,
                            shards_stream.take(),
                            &mut child,
                            pid,
                            &mut pg_guard,
                            stdout_task,
                            stderr_task,
                            &mut barrier_guard,
                            permit,
                            shard_dir,
                            "unexpected duplicate ShardsAccepted".to_string(),
                        )
                        .await;
                        return Ok(None);
                    }
                    Ok(ClientShardsEvent::MissingStubs { missing_stubs }) => {
                        let reason = format!(
                            "ExecuteShards reported {} missing stub input(s)",
                            missing_stubs.len()
                        );
                        tracing::warn!(%reason, "aborting Local Shard 0");
                        abort_local_shard0(
                            &mut decision_tx,
                            shards_stream.take(),
                            &mut child,
                            pid,
                            &mut pg_guard,
                            stdout_task,
                            stderr_task,
                            &mut barrier_guard,
                            permit,
                            shard_dir,
                            reason,
                        )
                        .await;
                        if let Some(t) = trace.as_deref_mut() {
                            t.set_outcome("error", Some("missing_stubs".to_string()));
                        }
                        return Ok(Some(missing_stub_wrap_output(
                            &missing_stubs,
                            dag_store,
                            stream_stdio,
                        )));
                    }
                    Err(err) => {
                        if barrier_ready_sent {
                            tracing::debug!(
                                error = %err,
                                "ExecuteShards stream ended after BarrierDecision::Ready; continuing Local Shard 0"
                            );
                            stream_done = true;
                        } else {
                            tracing::debug!(error = %err, "ExecuteShards stream error; aborting Local Shard 0");
                            abort_local_shard0(
                                &mut decision_tx,
                                shards_stream.take(),
                                &mut child,
                                pid,
                                &mut pg_guard,
                                stdout_task,
                                stderr_task,
                                &mut barrier_guard,
                                permit,
                                shard_dir,
                                format!("ExecuteShards stream error: {err:#}"),
                            )
                            .await;
                            return Ok(None);
                        }
                    }
                }
            }
            status_res = child.wait() => {
                if trace.is_some()
                    && barrier_ready_sent
                    && !stream_done
                    && let Some(ref mut s) = shards_stream
                    && let Ok(Ok(ClientShardsEvent::Done { stats })) =
                        tokio::time::timeout(Duration::from_millis(250), s.next_event()).await
                    && let Some(t) = trace.as_deref_mut()
                {
                    t.merge_remote_stats(&stats);
                }
                drop(shards_stream.take());
                let status = match status_res {
                    Ok(s) => {
                        pg_guard.disarm_process();
                        s
                    }
                    Err(err) => {
                        stdout_task.abort();
                        let _ = stdout_task.await;
                        stderr_task.abort();
                        let _ = stderr_task.await;
                        pg_guard.disarm_readers();
                        if let Some(bt) = barrier_guard.0.take() {
                            bt.abort();
                            let _ = bt.await;
                        }
                        permit.release(true).await;
                        drop(shard_dir);
                        return Err(err.into());
                    }
                };
                let stdout_res = stdout_task.await;
                let stderr_res = stderr_task.await;
                pg_guard.disarm_readers();
                if let Some(bt) = barrier_guard.0.take() {
                    bt.abort();
                    let _ = bt.await;
                }
                permit
                    .release(crate::platform::exit_status_signal_killed(&status))
                    .await;

                let stdout = match stdout_res {
                    Ok(Ok(b)) => b,
                    Ok(Err(err)) => {
                        drop(shard_dir);
                        return Err(err).context("failed reading Local Shard 0 stdout");
                    }
                    Err(err) => {
                        drop(shard_dir);
                        return Err(err).context("Local Shard 0 stdout reader failed");
                    }
                };
                let stderr = match stderr_res {
                    Ok(Ok(b)) => b,
                    Ok(Err(err)) => {
                        drop(shard_dir);
                        return Err(err).context("failed reading Local Shard 0 stderr");
                    }
                    Err(err) => {
                        drop(shard_dir);
                        return Err(err).context("Local Shard 0 stderr reader failed");
                    }
                };
                let exit_code = exit_code_from_status(status);
                if exit_code == 0 {
                    if let Some(ref ov) = overlay_guard
                        && let Err(err) =
                            ov.rewrite_emitted_dep_info_files(LocalInvocationKind::Rustc, args, cwd)
                    {
                        tracing::warn!(
                            error = %err,
                            "failed to rewrite ShardableLocalLink .d overlay paths"
                        );
                    }
                    if dag_ctx_opt.is_some() && local_link.dag_ctx.json_artifacts_requested {
                        let mut emitted = Vec::new();
                        for line in stderr.split_inclusive(|&b| b == b'\n') {
                            if let Some(item) = maybe_record_local_json_artifact(
                                line,
                                cwd,
                                dag_store,
                                &resolved_deps.direct_dep_entries,
                                daemon_glibc.map(|g| (g.major, g.minor)),
                                &local_link.dag_ctx.cli_native_libs,
                                local_link.dag_ctx.is_proc_macro_crate,
                            ) {
                                emitted.push(item);
                            }
                        }
                        record_emitted_rmeta_pairs(dag_store, &emitted);
                    }
                    drop(overlay_guard);
                    drop(shard_dir);
                    if let Some(t) = trace.as_deref_mut() {
                        t.set_cgu_sharded(true);
                        t.set_outcome("sharded", None);
                    }
                    return Ok(Some(WrapOutput {
                        exit_code: 0,
                        stdout,
                        stderr,
                    }));
                }

                if read_plugin_sentinel(&sentinel_path).is_some() || is_plugin_loader_error(&stderr)
                {
                    tracing::debug!(
                        exit_code,
                        "Local Shard 0 plugin sentinel or loader error; falling back to local rustc"
                    );
                    drop(shard_dir);
                    return Ok(None);
                }

                drop(shard_dir);
                if let Some(t) = trace.as_deref_mut() {
                    t.set_cgu_sharded(true);
                    t.set_outcome("sharded", None);
                }
                return Ok(Some(WrapOutput {
                    exit_code,
                    stdout,
                    stderr,
                }));
            }
        }
    }
}

#[cfg(test)]
mod exec_stub_target_tests {
    use super::*;
    use crate::client::remote_exec::materialize_remote_outputs_with_cas_pins;
    use crate::config::ThinBinariesMode;
    use crate::proto::{ActionResult, OutputFile};
    use crate::stub::{ExecStubTarget, has_pe_exec_stub_magic_file, read_exec_stub_file};
    use tempfile::TempDir;

    #[test]
    fn should_stub_linked_binary_respects_windows_pe_opt_in_and_unix_host_rules() {
        let win_msvc = "x86_64-pc-windows-msvc";
        let linux = "x86_64-unknown-linux-gnu";
        let wasm = "wasm32-unknown-unknown";
        let hydrate = vec!["pinned-app".to_string()];

        let expected_win =
            cfg!(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"));
        let expected_unix = cfg!(not(windows));

        assert_eq!(
            should_stub_linked_binary(
                true,
                ThinBinariesMode::Tests,
                RemoteLinkKind::Test,
                win_msvc,
                false,
                Some("it_test"),
                &hydrate,
            ),
            expected_win
        );
        assert_eq!(
            should_stub_linked_binary(
                true,
                ThinBinariesMode::All,
                RemoteLinkKind::Bin,
                win_msvc,
                false,
                Some("my_bin"),
                &hydrate,
            ),
            expected_win
        );
        assert!(!should_stub_linked_binary(
            true,
            ThinBinariesMode::Tests,
            RemoteLinkKind::Bin,
            win_msvc,
            false,
            Some("my_bin"),
            &[],
        ));
        assert!(!should_stub_linked_binary(
            true,
            ThinBinariesMode::All,
            RemoteLinkKind::Cdylib,
            win_msvc,
            false,
            Some("my_dll"),
            &[],
        ));
        assert!(!should_stub_linked_binary(
            true,
            ThinBinariesMode::All,
            RemoteLinkKind::ProcMacro,
            win_msvc,
            false,
            Some("my_macro"),
            &[],
        ));
        assert!(!should_stub_linked_binary(
            true,
            ThinBinariesMode::All,
            RemoteLinkKind::Bin,
            win_msvc,
            false,
            Some("build_script_build"),
            &[],
        ));
        assert!(!should_stub_linked_binary(
            true,
            ThinBinariesMode::All,
            RemoteLinkKind::Bin,
            win_msvc,
            false,
            Some("pinned_app"),
            &hydrate,
        ));
        assert!(!should_stub_linked_binary(
            true,
            ThinBinariesMode::Off,
            RemoteLinkKind::Test,
            win_msvc,
            false,
            Some("it_test"),
            &[],
        ));

        assert_eq!(
            should_stub_linked_binary(
                true,
                ThinBinariesMode::Tests,
                RemoteLinkKind::Test,
                linux,
                false,
                Some("it_test"),
                &[],
            ),
            expected_unix
        );
        assert_eq!(
            should_stub_linked_binary(
                true,
                ThinBinariesMode::All,
                RemoteLinkKind::Bin,
                linux,
                false,
                Some("my_bin"),
                &[],
            ),
            expected_unix
        );
        assert!(!should_stub_linked_binary(
            true,
            ThinBinariesMode::All,
            RemoteLinkKind::Bin,
            wasm,
            false,
            Some("my_bin"),
            &[],
        ));

        let tmp = TempDir::new().unwrap();
        let mut config = Config::default();
        config.data_dir = Some(tmp.path().to_path_buf());
        config.client.coordinator_url = "http://127.0.0.1:8080/with space".to_string();
        assert!(resolve_exec_stub_target(&config, win_msvc).is_none());

        config.client.coordinator_url = "http://127.0.0.1:19999".to_string();
        let resolved = resolve_exec_stub_target(&config, if cfg!(windows) { win_msvc } else { linux })
            .expect("valid config should resolve exec stub target");
        assert_eq!(resolved.as_target().coordinator_url(), "http://127.0.0.1:19999");
    }

    #[test]
    fn materialize_remote_outputs_with_cas_pins_writes_windows_pe_exec_stub() {
        let tmp = TempDir::new().unwrap();
        let src_root = tmp.path().join("src");
        let emit_root = tmp.path().join("target/debug");
        fs::create_dir_all(&src_root).unwrap();
        fs::create_dir_all(&emit_root).unwrap();
        let dag_store = DagStore::new(tmp.path().join("dag"));

        let mut trampoline = vec![0u8; 128];
        trampoline[0..2].copy_from_slice(b"MZ");

        let exe_digest = blake3::hash(b"remote-linked-pe-exe").to_hex().to_string();
        let dll_bytes = b"MZ-simulated-dll-bytes".to_vec();
        let dll_digest = blake3::hash(&dll_bytes).to_hex().to_string();

        let result = ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            outputs: vec![
                OutputFile {
                    rel_path: "my_app.exe".to_string(),
                    digest: exe_digest.clone(),
                    size_bytes: 4096,
                    is_executable: true,
                },
                OutputFile {
                    rel_path: "deps/helper.dll".to_string(),
                    digest: dll_digest.clone(),
                    size_bytes: dll_bytes.len() as u64,
                    is_executable: true,
                },
            ],
            linked_glibc: None,
            orig_compile_ms: 0,
            orig_worker_speed_score: 0.0,
            embeds_canonical_src_path: false,
            embeds_canonical_out_path: false,
        };
        let mut output_blobs = HashMap::new();
        output_blobs.insert(dll_digest, dll_bytes.clone());

        let mapping = PathMapping {
            src_root,
            out_dir_root: None,
            emit_root: emit_root.clone(),
            dep_dirs: Vec::new(),
            native_dirs: Vec::new(),
            canonical_manifest_dir: None,
            canonical_ws_root: None,
            ws_manifest_host_path: None,
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
            emit_renames: Vec::new(),
        };

        let out = materialize_remote_outputs_with_cas_pins(
            &result,
            &output_blobs,
            &HashMap::new(),
            &HashSet::new(),
            &mapping,
            &HashMap::new(),
            &dag_store,
            &[],
            None,
            false,
            false,
            Some(ExecStubTarget::WindowsPe {
                trampoline: &trampoline,
                coordinator_url: "http://127.0.0.1:19999",
                target_hint: Some("x86_64-pc-windows-msvc"),
            }),
            false,
            false,
            false,
            false,
            &[],
            None,
            None,
        )
        .unwrap_or_else(|_| panic!("PE exec-stub materialization should succeed"));
        assert_eq!(out.exit_code, 0);

        let exe_dest = emit_root.join("my_app.exe");
        assert!(has_pe_exec_stub_magic_file(&exe_dest));
        let parsed = read_exec_stub_file(&exe_dest)
            .unwrap()
            .expect("materialized .exe should parse as SHARDC_PE_STUB_V1");
        assert_eq!(parsed.digest, exe_digest);
        assert_eq!(parsed.size_bytes, 4096);
        assert_eq!(parsed.coordinator_url, "http://127.0.0.1:19999");

        let dll_dest = emit_root.join("deps/helper.dll");
        assert_eq!(fs::read(&dll_dest).unwrap(), dll_bytes);
        assert!(!has_pe_exec_stub_magic_file(&dll_dest));
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::time::Instant;

    use crate::config::ThinLtoCodegenUnits;

    use crate::client::classify::{SearchDir, classify_rustc_args};
    use crate::client::daemon::{CachedBaseSysrootMeta, RemoteDaemonOutcome};
    use crate::client::dag::{NativeLibKind, ResolvedDeps};
    use crate::client::remote_exec::{
        finalize_remote_success, materialize_remote_outputs,
        materialize_remote_outputs_with_cas_pins, strip_emitted_metadata_json_line,
        upload_missing_blobs,
    };
    use crate::client::remote_link::{
        merge_reactive_lib_requests, missing_lib_token_to_request, select_remote_link_mode,
        select_remote_link_mode_opt, should_prepare_base_sysroot, should_prepare_base_sysroot_opt,
    };
    use crate::client::rewrite::rewrite_dep_info_and_verify_env;
    use crate::client::sysroot::{ExternalLibKind, ExternalLibRequest, SysrootFlavor};
    use crate::client::wrap_common::{
        MaterializeError, build_crate_span_wire, codesign_macho_file_with_runner,
        stderr_indicates_crate_svh_mismatch,
    };
    use crate::coordinator::{CoordinatorState, serve_coordinator_on_listener};
    use crate::proto::cas_service_client::CasServiceClient;
    use crate::proto::{
        ActionResult, CrateKindProto, CrateOutcomeProto, DownloadBlobRequest,
        FindMissingBlobsRequest, GetActionResultRequest, HTTP2_CONN_WINDOW_BYTES,
        HTTP2_STREAM_WINDOW_BYTES, InputKind, OutputFile, execute_event,
    };
    use crate::stub::{StubArtifactKind, StubMetadata, write_stub_atomic};
    use crate::worker::run_worker_with_shutdown;
    use tempfile::TempDir;
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;
    use tonic::transport::Endpoint;

    fn vec_args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    fn base_test_env() -> HashMap<String, String> {
        let mut env = HashMap::new();
        for key in [
            "HOME",
            "PATH",
            "RUSTUP_TOOLCHAIN",
            "RUSTUP_HOME",
            "CARGO_HOME",
            "TMPDIR",
            "LD_LIBRARY_PATH",
        ] {
            if let Ok(val) = std::env::var(key) {
                env.insert(key.to_string(), val);
            }
        }
        env
    }

    #[test]
    fn wrap_eligibility_accepts_rlib_forms_and_rejects_local_flags() {
        let cwd = Path::new("/tmp/wrap_test");

        let Classification::RemoteEligible(ok1) = classify_rustc_args(
            &vec_args(&[
                "--crate-name",
                "foo",
                "--crate-type=rlib",
                "--out-dir=/tmp/x",
                "src/lib.rs",
            ]),
            cwd,
            None,
            None,
            None,
            &[],
        ) else {
            panic!("crate-type=rlib and out-dir=/tmp/x must be accepted");
        };
        assert_eq!(ok1.client_out_dir, PathBuf::from("/tmp/x"));
        assert_eq!(ok1.input_rs_abs, cwd.join("src/lib.rs"));
        assert!(
            ok1.normalized_args
                .windows(2)
                .any(|w| w == ["--out-dir", "/__shardc__/emit"])
        );

        let Classification::RemoteEligible(ok2) = classify_rustc_args(
            &vec_args(&[
                "--crate-type",
                "lib",
                "--emit=dep-info,link",
                "-C",
                "split_debuginfo=off",
                "lib.rs",
            ]),
            cwd,
            None,
            None,
            None,
            &[],
        ) else {
            panic!("crate-type lib must be accepted");
        };
        assert_eq!(ok2.client_out_dir, cwd);
        assert!(
            ok2.normalized_args
                .starts_with(&["--out-dir".to_string(), "/__shardc__/emit".to_string()])
        );
        assert_eq!(ok2.normalized_args[ok2.input_rs_arg_idx], "lib.rs");

        // `--` with omitted `--out-dir` must place `--out-dir` before `--` and shift input_rs_arg_idx.
        let Classification::RemoteEligible(ok_dd) = classify_rustc_args(
            &vec_args(&["--crate-type", "rlib", "--", "lib.rs"]),
            cwd,
            None,
            None,
            None,
            &[],
        ) else {
            panic!("-- with lib.rs must be accepted");
        };
        assert!(
            ok_dd
                .normalized_args
                .starts_with(&["--out-dir".to_string(), "/__shardc__/emit".to_string()])
        );
        let dd_pos = ok_dd
            .normalized_args
            .iter()
            .position(|a| a == "--")
            .expect("-- present");
        assert!(dd_pos > 1);
        assert_eq!(ok_dd.input_rs_arg_idx, dd_pos + 1);

        // --remap-path-scope != all, -C profile-use, -C profile-sample-use -> LocalOnly
        assert!(matches!(
            classify_rustc_args(
                &vec_args(&["--crate-type=rlib", "--remap-path-scope=macro", "lib.rs"]),
                cwd,
                None,
                None,
                None,
                &[],
            ),
            Classification::LocalOnly { .. }
        ));
        assert!(matches!(
            classify_rustc_args(
                &vec_args(&["--crate-type=rlib", "--remap-path-scope", "all", "lib.rs"]),
                cwd,
                None,
                None,
                None,
                &[],
            ),
            Classification::RemoteEligible(_)
        ));
        for local_args in [
            vec_args(&["--crate-type=rlib", "-C", "profile-use=prof.data", "lib.rs"]),
            vec_args(&["--crate-type=rlib", "-Cprofile_sample_use=sample.data", "lib.rs"]),
            vec_args(&["--crate-type=rlib", "-Cincremental=/tmp/inc", "lib.rs"]),
            vec_args(&["--crate-type=rlib", "-o/tmp/a", "lib.rs"]),
            vec_args(&["--crate-type=rlib", "--test", "lib.rs"]),
            vec_args(&["--crate-type=rlib", "--extern=foo", "lib.rs"]),
            vec_args(&["--crate-type=rlib", "-Zthreads=2", "lib.rs"]),
            vec_args(&["--crate-type=rlib", "--emit=asm", "lib.rs"]),
        ] {
            assert!(
                matches!(
                    classify_rustc_args(&local_args, cwd, None, None, None, &[]),
                    Classification::LocalOnly { .. }
                ),
                "expected LocalOnly for {local_args:?}"
            );
        }
        assert!(matches!(
            classify_rustc_args(
                &vec_args(&["--crate-type=bin", "main.rs"]),
                cwd,
                None,
                None,
                None,
                &[]
            ),
            Classification::RemoteLinkable {
                shardable_fallback: Some(_),
                ..
            }
        ));
    }

    #[test]
    fn wrap_rewrites_canonical_paths_in_stderr_and_dep_info() {
        let mapping = PathMapping {
            src_root: PathBuf::from("/tmp/my proj/src"),
            out_dir_root: None,
            emit_root: PathBuf::from("/tmp/my out"),
            dep_dirs: Vec::new(),
            native_dirs: Vec::new(),
            canonical_manifest_dir: None,
            canonical_ws_root: None,
            ws_manifest_host_path: None,
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
            emit_renames: Vec::new(),
        };

        let stderr_in = b"error: mismatch\n --> /__shardc__/src/lib.rs:2:5\n  note: /__shardc__/src2/other.rs /__shardc__/emit/libfoo.rlib\n";
        let stderr_out = rewrite_stderr(stderr_in, &mapping);
        let stderr_str = String::from_utf8(stderr_out).unwrap();
        assert!(stderr_str.contains("/tmp/my proj/src/lib.rs:2:5"));
        assert!(stderr_str.contains("/tmp/my out/libfoo.rlib"));
        assert!(stderr_str.contains("/__shardc__/src2/other.rs"));

        let mut env = HashMap::new();
        env.insert("SRC".to_string(), "/tmp/my proj/src".to_string());
        let dep_in = b"/__shardc__/emit/libfoo.rlib: /__shardc__/src/lib.rs /__shardc__/src2/keep.rs\n\n/__shardc__/src/lib.rs:\n# env-dep:SRC=/__shardc__/src\n";
        let dep_out = rewrite_dep_info_and_verify_env(dep_in, &mapping, &env).unwrap();
        let dep_str = String::from_utf8(dep_out).unwrap();
        assert!(dep_str.contains("/tmp/my\\ out/libfoo.rlib: /tmp/my\\ proj/src/lib.rs"));
        assert!(dep_str.contains("/__shardc__/src2/keep.rs"));
        assert!(dep_str.contains("# env-dep:SRC=/tmp/my proj/src\n"));

        let ansi_stderr = b"\x1b[0m/__shardc__/src/lib.rs:3:1\n";
        let ansi_out = rewrite_stderr(ansi_stderr, &mapping);
        assert_eq!(
            String::from_utf8(ansi_out).unwrap(),
            "\x1b[0m/tmp/my proj/src/lib.rs:3:1\n"
        );
    }

    #[test]
    fn wrap_collect_inputs_normalizes_symlinks_and_skips_ignored_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let mdir = dir.path().join("crate");
        let outside = dir.path().join("outside.rs");
        fs::write(&outside, "// outside\n").unwrap();

        fs::create_dir_all(mdir.join("src/sub")).unwrap();
        fs::create_dir_all(mdir.join("src/target")).unwrap();
        fs::create_dir_all(mdir.join(".git")).unwrap();
        fs::create_dir_all(mdir.join("target")).unwrap();

        let lib_rs = mdir.join("src/lib.rs");
        let mod_rs = mdir.join("src/mod.rs");
        let target_mod_rs = mdir.join("src/target/mod.rs");
        fs::write(&lib_rs, "mod helper;\n").unwrap();
        fs::write(&mod_rs, "pub fn ok() {}\n").unwrap();
        fs::write(&target_mod_rs, "pub fn target_mod() {}\n").unwrap();
        fs::write(mdir.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(mdir.join("target/stale.rlib"), "junk").unwrap();

        // Internal absolute symlink -> must become relative "../mod.rs"
        std::os::unix::fs::symlink(&mod_rs, mdir.join("src/sub/abs_link.rs")).unwrap();
        // Relative symlink that bounces above mdir_norm ("../../../crate/src/mod.rs") -> must be skipped
        std::os::unix::fs::symlink("../../../crate/src/mod.rs", mdir.join("src/sub/bounce.rs"))
            .unwrap();
        // Escaping symlink -> must be skipped
        std::os::unix::fs::symlink(&outside, mdir.join("src/escape.rs")).unwrap();

        let empty_deps = ResolvedDeps {
            files: Vec::new(),
            direct_dep_entries: Vec::new(),
            direct_extern_canonical: HashMap::new(),
            extra_dep_dirs: Vec::new(),
            has_so_inputs: false,
            has_dylib_inputs: false,
            stub_bytes_to_hydrate: 0,
            native_libs: Vec::new(),
            has_shadow_tainted_inputs: false,
        };

        let Classification::RemoteEligible(classified) = classify_rustc_args(
            &vec_args(&["--crate-type", "rlib", "src/../src/lib.rs"]),
            &mdir,
            Some(&mdir),
            None,
            None,
            &[],
        ) else {
            panic!("expected RemoteEligible");
        };

        let collected = crate::client::collect::collect_cargo_inputs(
            &classified,
            &empty_deps,
            Some(&mdir),
            None,
            1024 * 1024,
        )
        .expect("collect_cargo_inputs should succeed");

        assert_eq!(collected.rel_rs_canonical, "src/lib.rs");
        assert_eq!(collected.client_src_root, mdir);

        let paths: Vec<&str> = collected
            .input_manifest
            .iter()
            .map(|f| f.canonical_path.as_str())
            .collect();
        assert!(paths.contains(&"src/src/lib.rs"));
        assert!(paths.contains(&"src/src/mod.rs"));
        assert!(paths.contains(&"src/src/target/mod.rs"));
        assert!(!paths.iter().any(|p| p.contains(".git") || *p == "src/target/stale.rlib"));
        assert!(!paths.iter().any(|p| p.contains("escape.rs")));
        assert!(!paths.iter().any(|p| p.contains("bounce.rs")));

        let abs_sym = collected
            .input_manifest
            .iter()
            .find(|f| f.canonical_path == "src/src/sub/abs_link.rs")
            .expect("internal absolute symlink must be collected");
        assert_eq!(abs_sym.kind, InputKind::Symlink as i32);
        assert_eq!(abs_sym.symlink_target, "../mod.rs");

        // Input outside manifest_dir -> LocalOnly
        assert!(matches!(
            classify_rustc_args(
                &vec_args(&["--crate-type", "rlib", "../outside.rs"]),
                &mdir,
                Some(&mdir),
                None,
                None,
                &[],
            ),
            Classification::LocalOnly { .. }
        ));
        // Exceeding max_source_bytes -> None
        assert!(
            crate::client::collect::collect_cargo_inputs(
                &classified,
                &empty_deps,
                Some(&mdir),
                None,
                4,
            )
            .is_none()
        );
    }

    #[tokio::test]
    async fn wrap_local_json_artifact_interception_records_dag_entry() {
        let tmp = TempDir::new().unwrap();
        let data_dir = tmp.path().join("data");
        let out_dir = tmp.path().join("out");
        let deps_dir = tmp.path().join("deps");
        fs::create_dir_all(&out_dir).unwrap();
        fs::create_dir_all(&deps_dir).unwrap();

        let dep_rs = tmp.path().join("dep.rs");
        let dep_rlib = deps_dir.join("libdep_crate.rlib");
        fs::write(&dep_rs, "pub fn answer() -> i32 { 42 }\n").unwrap();
        let dep_status = std::process::Command::new("rustc")
            .args([
                "--crate-name",
                "dep_crate",
                "--crate-type",
                "rlib",
                "--edition",
                "2021",
                "--out-dir",
            ])
            .arg(&deps_dir)
            .arg(&dep_rs)
            .status()
            .unwrap();
        assert!(dep_status.success());
        let dep_digest = DagStore::hash_file(&dep_rlib).unwrap();

        let lib_rs = tmp.path().join("lib.rs");
        fs::write(&lib_rs, "pub fn val() -> i32 { dep_crate::answer() }\n").unwrap();

        let cfg = Config {
            data_dir: Some(data_dir),
            ..Config::default()
        };
        let dag_store = DagStore::new(cfg.client_dag_dir());
        let client_env = base_test_env();

        let args = vec![
            "--crate-name".to_string(),
            "mycrate".to_string(),
            "--crate-type".to_string(),
            "rlib".to_string(),
            "--edition".to_string(),
            "2021".to_string(),
            "--emit=dep-info,metadata,link".to_string(),
            "--error-format=json".to_string(),
            "--json=artifacts".to_string(),
            "--out-dir".to_string(),
            out_dir.to_string_lossy().into_owned(),
            "--extern".to_string(),
            format!("dep_crate={}", dep_rlib.display()),
            "lib.rs".to_string(),
        ];

        let Classification::RemoteEligible(classified) =
            classify_rustc_args(&args, tmp.path(), None, None, None, &[])
        else {
            panic!("expected RemoteEligible classification");
        };
        let dag_ctx = dag_context_from_classified(&classified);
        assert!(dag_ctx.json_artifacts_requested);

        let out = run_local_with_dag(
            &cfg,
            Path::new("rustc"),
            &args,
            tmp.path(),
            &client_env,
            false,
            false,
            &dag_store,
            Some(&dag_ctx),
            None,
            None,
            false,
            None,
            None,
            None,
            None,
            None,
        )
        .await
        .expect("run_local_with_dag should succeed");
        assert_eq!(
            out.exit_code,
            0,
            "local rustc failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let rmeta_path = out_dir.join("libmycrate.rmeta");
        let rlib_path = out_dir.join("libmycrate.rlib");
        assert!(rmeta_path.is_file());
        assert!(rlib_path.is_file());

        let rmeta_digest = DagStore::hash_file(&rmeta_path).unwrap();
        let rlib_digest = DagStore::hash_file(&rlib_path).unwrap();
        let expected_deps = vec![DepEntry {
            filename: "libdep_crate.rlib".to_string(),
            digest: dep_digest,
            artifact_kind: ArtifactKind::Rlib,
        }];

        assert_eq!(
            dag_store.load(&rmeta_digest).unwrap().as_deref(),
            Some(expected_deps.as_slice())
        );
        assert_eq!(
            dag_store.load(&rlib_digest).unwrap().as_deref(),
            Some(expected_deps.as_slice())
        );

        // Bare non-sysroot `--extern dep_crate` must NOT poison the DAG with an incomplete entry.
        let out_dir_untracked = tmp.path().join("out_untracked");
        fs::create_dir_all(&out_dir_untracked).unwrap();
        let untracked_args = vec![
            "--crate-name".to_string(),
            "mycrate_untracked".to_string(),
            "--crate-type".to_string(),
            "rlib".to_string(),
            "--edition".to_string(),
            "2021".to_string(),
            "--emit=dep-info,metadata,link".to_string(),
            "--error-format=json".to_string(),
            "--json=artifacts".to_string(),
            "--out-dir".to_string(),
            out_dir_untracked.to_string_lossy().into_owned(),
            "-L".to_string(),
            deps_dir.to_string_lossy().into_owned(),
            "--extern".to_string(),
            "dep_crate".to_string(),
            "lib.rs".to_string(),
        ];
        let out_untracked = run_wrap_with_env(
            &cfg,
            Path::new("rustc"),
            &untracked_args,
            tmp.path(),
            &client_env,
        )
        .await
        .expect("run_wrap_with_env should succeed");
        assert_eq!(
            out_untracked.exit_code,
            0,
            "local rustc failed: {}",
            String::from_utf8_lossy(&out_untracked.stderr)
        );
        let untracked_rlib_digest =
            DagStore::hash_file(&out_dir_untracked.join("libmycrate_untracked.rlib")).unwrap();
        assert_eq!(dag_store.load(&untracked_rlib_digest).unwrap(), None);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn wrap_remote_option_env_mismatch_falls_back_locally() {
        let coord_dir = TempDir::new().unwrap();
        let worker_dir = TempDir::new().unwrap();
        let client_data_dir = TempDir::new().unwrap();

        let coord_cfg = Config {
            data_dir: Some(coord_dir.path().to_path_buf()),
            ..Config::default()
        };
        let state = CoordinatorState::open(&coord_cfg).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let coord_url = format!("http://{}", listener.local_addr().unwrap());
        let coord_task = tokio::spawn(async move {
            let _ = serve_coordinator_on_listener(listener, Arc::clone(&state)).await;
        });

        let mut worker_cfg = Config {
            data_dir: Some(worker_dir.path().to_path_buf()),
            ..Config::default()
        };
        worker_cfg.worker.coordinator_url = coord_url.clone();
        worker_cfg.worker.allow_root = true;

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let worker_task =
            tokio::spawn(async move { run_worker_with_shutdown(&worker_cfg, shutdown_rx).await });

        let channel = Endpoint::from_shared(coord_url.clone())
            .unwrap()
            .connect_timeout(Duration::from_secs(5))
            .initial_stream_window_size(HTTP2_STREAM_WINDOW_BYTES)
            .initial_connection_window_size(HTTP2_CONN_WINDOW_BYTES)
            .tcp_nodelay(true)
            .connect()
            .await
            .unwrap();
        let mut exec_client = ExecutionServiceClient::new(channel.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        let mut cas_client =
            CasServiceClient::new(crate::transport::wrap_unauthenticated_channel(channel))
                .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let st = exec_client
                .get_cluster_status(GetClusterStatusRequest { host_triple: None })
                .await
                .unwrap()
                .into_inner();
            if !st.workers.is_empty() {
                break;
            }
            assert!(Instant::now() < deadline, "timed out waiting for worker");
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        let proj_dir = TempDir::new().unwrap();
        fs::write(
            proj_dir.path().join("lib.rs"),
            "pub fn flag_value() -> &'static str { option_env!(\"UNFORWARDED_UNIT_TEST_FLAG\").unwrap_or(\"unset\") }\n",
        )
        .unwrap();

        let mut cfg = Config {
            data_dir: Some(client_data_dir.path().to_path_buf()),
            ..Config::default()
        };
        cfg.client.coordinator_url = coord_url;

        let mut env = base_test_env();
        env.insert(
            "UNFORWARDED_UNIT_TEST_FLAG".to_string(),
            "secret_local".to_string(),
        );

        // 1. Remote Execute produces `# env-dep:UNFORWARDED_UNIT_TEST_FLAG` (unset) ->
        //    client detects EnvDepMismatch and falls back locally.
        let out1 = proj_dir.path().join("out1");
        fs::create_dir_all(&out1).unwrap();
        let args1 = vec![
            "--crate-name".to_string(),
            "flaglib".to_string(),
            "--crate-type".to_string(),
            "rlib".to_string(),
            "--edition".to_string(),
            "2021".to_string(),
            "--emit=dep-info,link".to_string(),
            "--out-dir".to_string(),
            out1.to_string_lossy().into_owned(),
            "lib.rs".to_string(),
        ];
        let res1 = run_wrap_with_env(&cfg, Path::new("rustc"), &args1, proj_dir.path(), &env)
            .await
            .unwrap();
        assert_eq!(res1.exit_code, 0);

        let st1 = exec_client
            .get_cluster_status(GetClusterStatusRequest { host_triple: None })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(st1.action_cache_entries, 1);

        let dep1 = fs::read_to_string(out1.join("flaglib.d")).unwrap();
        assert!(dep1.contains("# env-dep:UNFORWARDED_UNIT_TEST_FLAG=secret_local"));

        // Link a binary against out1/libflaglib.rlib and prove it did not receive stale "unset".
        let bin_rs = proj_dir.path().join("main.rs");
        let bin_exe = proj_dir.path().join("app");
        fs::write(
            &bin_rs,
            "fn main() { println!(\"{}\", flaglib::flag_value()); }\n",
        )
        .unwrap();
        let link_status = std::process::Command::new("rustc")
            .args(["--edition", "2021", "--extern"])
            .arg(format!("flaglib={}", out1.join("libflaglib.rlib").display()))
            .arg("-o")
            .arg(&bin_exe)
            .arg(&bin_rs)
            .status()
            .unwrap();
        assert!(link_status.success());
        let run_out = std::process::Command::new(&bin_exe).output().unwrap();
        assert!(run_out.status.success());
        assert_eq!(String::from_utf8_lossy(&run_out.stdout).trim(), "secret_local");

        // 2. Direct check of finalize_remote_success atomicity: `.rlib` appears BEFORE `.d` in
        //    ActionResult.outputs; `# env-dep:` mismatch must abort BEFORE writing `stale.rlib`!
        let rlib_bytes = b"stale remote rlib";
        let rlib_digest = blake3::hash(rlib_bytes).to_hex().to_string();
        let d_bytes = b"/__shardc__/emit/libstale.rlib: /__shardc__/src/lib.rs\n# env-dep:UNFORWARDED_UNIT_TEST_FLAG\n";
        let d_digest = blake3::hash(d_bytes).to_hex().to_string();

        let mut upload_map = HashMap::new();
        upload_map.insert(rlib_digest.clone(), rlib_bytes.to_vec());
        upload_map.insert(d_digest.clone(), d_bytes.to_vec());
        upload_missing_blobs(
            &mut cas_client,
            &upload_map,
            &[rlib_digest.clone(), d_digest.clone()],
        )
        .await
        .unwrap();

        let out_atomic = proj_dir.path().join("out_atomic");
        fs::create_dir_all(&out_atomic).unwrap();
        let synthetic_result = ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            outputs: vec![
                OutputFile {
                    rel_path: "libstale.rlib".to_string(),
                    digest: rlib_digest,
                    size_bytes: rlib_bytes.len() as u64,
                    is_executable: false,
                },
                OutputFile {
                    rel_path: "libstale.d".to_string(),
                    digest: d_digest,
                    size_bytes: d_bytes.len() as u64,
                    is_executable: false,
                },
            ],
            linked_glibc: None,
            orig_compile_ms: 0,
            orig_worker_speed_score: 0.0,
            embeds_canonical_src_path: false,
            embeds_canonical_out_path: false,
        };
        let mapping = PathMapping {
            src_root: proj_dir.path().to_path_buf(),
            out_dir_root: None,
            emit_root: out_atomic.clone(),
            dep_dirs: Vec::new(),
            native_dirs: Vec::new(),
            canonical_manifest_dir: None,
            canonical_ws_root: None,
            ws_manifest_host_path: None,
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
            emit_renames: Vec::new(),
        };
        let dag_store = DagStore::new(cfg.client_dag_dir());
        let fin_res = finalize_remote_success(
            &cas_client,
            &synthetic_result,
            &[],
            &mapping,
            &env,
            &dag_store,
            &[],
            false,
            false,
            false,
            false,
            false,
            &[],
            None,
            None,
        )
        .await;
        assert!(matches!(fin_res, Err(MaterializeError::EnvDepMismatch(_))));
        assert!(
            !out_atomic.join("libstale.rlib").exists(),
            "stale .rlib must not be written when .d fails # env-dep verification"
        );
        assert!(!out_atomic.join("libstale.d").exists());

        let _ = shutdown_tx.send(());
        let _ = worker_task.await;
        coord_task.abort();
    }

    #[test]
    fn wrap_is_fast_probe_excludes_bare_verbose() {
        assert!(is_fast_probe(&vec_args(&["-vV"])));
        assert!(is_fast_probe(&vec_args(&["-Vv"])));
        assert!(is_fast_probe(&vec_args(&["-V"])));
        assert!(is_fast_probe(&vec_args(&["--version"])));
        assert!(is_fast_probe(&vec_args(&["--print", "cfg"])));
        assert!(is_fast_probe(&vec_args(&["--print=cfg"])));
        assert!(is_fast_probe(&vec_args(&["--explain", "E0001"])));
        assert!(is_fast_probe(&vec_args(&["--explain=E0001"])));
        assert!(is_fast_probe(&vec_args(&["-h"])));
        assert!(is_fast_probe(&vec_args(&["--help"])));
        assert!(is_fast_probe(&vec_args(&["-C", "help"])));
        assert!(is_fast_probe(&vec_args(&["-Chelp"])));
        assert!(is_fast_probe(&vec_args(&["--codegen", "help"])));
        assert!(is_fast_probe(&vec_args(&["--codegen=help"])));
        assert!(is_fast_probe(&vec_args(&["-W", "help"])));
        assert!(is_fast_probe(&vec_args(&["-Whelp"])));
        assert!(is_fast_probe(&vec_args(&["-Z", "help"])));
        assert!(is_fast_probe(&vec_args(&["-Zhelp"])));
        assert!(is_fast_probe(&vec_args(&["-"])));

        assert!(!is_fast_probe(&vec_args(&["-v", "lib.rs"])));
        assert!(!is_fast_probe(&vec_args(&["--verbose", "lib.rs"])));
        assert!(!is_fast_probe(&vec_args(&["--crate-type=rlib", "lib.rs"])));
        assert!(!is_fast_probe(&vec_args(&["--crate-type=rlib", "-o", "-", "lib.rs"])));
        assert!(!is_fast_probe(&vec_args(&["-o", "-"])));
        assert!(!is_fast_probe(&vec_args(&["--", "-V"])));
    }

    #[test]
    fn is_build_script_probe_detects_out_dir_and_subpath_probes() {
        let cwd = Path::new("/ws");
        let mut env = HashMap::new();
        env.insert(
            "OUT_DIR".to_string(),
            "/ws/target/debug/build/anyhow-abc/out".to_string(),
        );

        // Subpath of OUT_DIR (e.g. anyhow/thiserror/proc-macro2 probing into $OUT_DIR/probe)
        assert!(is_build_script_probe(
            &vec_args(&[
                "--crate-name",
                "probe",
                "--out-dir",
                "/ws/target/debug/build/anyhow-abc/out/probe",
                "probe.rs",
            ]),
            cwd,
            &env,
        ));

        // Exact OUT_DIR via --out-dir=... (e.g. autocfg)
        let mut autocfg_env = HashMap::new();
        autocfg_env.insert(
            "OUT_DIR".to_string(),
            "/ws/target/debug/build/autocfg-abc/out".to_string(),
        );
        assert!(is_build_script_probe(
            &vec_args(&[
                "--out-dir=/ws/target/debug/build/autocfg-abc/out",
                "-",
            ]),
            cwd,
            &autocfg_env,
        ));

        // Relative --out-dir and unnormalized .. path resolving inside OUT_DIR
        assert!(is_build_script_probe(
            &vec_args(&[
                "--out-dir",
                "target/debug/build/anyhow-abc/other/../out/probe",
                "probe.rs",
            ]),
            cwd,
            &env,
        ));

        // Normal Cargo compile (--out-dir disjoint from OUT_DIR)
        let mut normal_env = HashMap::new();
        normal_env.insert(
            "OUT_DIR".to_string(),
            "/ws/target/debug/build/foo-abc/out".to_string(),
        );
        assert!(!is_build_script_probe(
            &vec_args(&["--out-dir", "/ws/target/debug/deps", "src/lib.rs"]),
            cwd,
            &normal_env,
        ));

        // Sibling prefix trap: .../out2 is NOT inside .../out
        let mut prefix_env = HashMap::new();
        prefix_env.insert(
            "OUT_DIR".to_string(),
            "/ws/target/debug/build/foo/out".to_string(),
        );
        assert!(!is_build_script_probe(
            &vec_args(&["--out-dir", "/ws/target/debug/build/foo/out2", "lib.rs"]),
            cwd,
            &prefix_env,
        ));

        // Missing or empty OUT_DIR
        assert!(!is_build_script_probe(
            &vec_args(&["--out-dir", "/ws/target/debug/build/anyhow-abc/out/probe"]),
            cwd,
            &HashMap::new(),
        ));
        let mut empty_env = HashMap::new();
        empty_env.insert("OUT_DIR".to_string(), String::new());
        assert!(!is_build_script_probe(
            &vec_args(&["--out-dir", "/ws/target/debug/build/anyhow-abc/out/probe"]),
            cwd,
            &empty_env,
        ));

        // --out-dir appearing only after "--"
        assert!(!is_build_script_probe(
            &vec_args(&[
                "lib.rs",
                "--",
                "--out-dir",
                "/ws/target/debug/build/anyhow-abc/out/probe",
            ]),
            cwd,
            &env,
        ));

        // --cfg --out-dir value skipped without false-matching
        assert!(!is_build_script_probe(
            &vec_args(&[
                "--cfg",
                "--out-dir",
                "/ws/target/debug/build/anyhow-abc/out/probe",
                "lib.rs",
            ]),
            cwd,
            &env,
        ));

        // Last --out-dir wins
        assert!(!is_build_script_probe(
            &vec_args(&[
                "--out-dir",
                "/ws/target/debug/build/anyhow-abc/out/probe",
                "--out-dir",
                "/ws/target/debug/deps",
                "lib.rs",
            ]),
            cwd,
            &env,
        ));
        assert!(is_build_script_probe(
            &vec_args(&[
                "--out-dir",
                "/ws/target/debug/deps",
                "--out-dir=/ws/target/debug/build/anyhow-abc/out/probe",
                "lib.rs",
            ]),
            cwd,
            &env,
        ));
    }

    #[test]
    fn is_fast_probe_with_env_combines_cli_and_build_script_probes() {
        let cwd = Path::new("/ws");
        let empty_env = HashMap::new();
        let mut out_env = HashMap::new();
        out_env.insert(
            "OUT_DIR".to_string(),
            "/ws/target/debug/build/anyhow-abc/out".to_string(),
        );

        // CLI fast probe works even without OUT_DIR
        assert!(is_fast_probe_with_env(
            &vec_args(&["-vV"]),
            cwd,
            &empty_env,
        ));

        // Build-script probe works when OUT_DIR matches --out-dir
        assert!(is_fast_probe_with_env(
            &vec_args(&[
                "--out-dir",
                "/ws/target/debug/build/anyhow-abc/out/probe",
                "probe.rs",
            ]),
            cwd,
            &out_env,
        ));

        // Normal build with OUT_DIR set is NOT a fast probe
        assert!(!is_fast_probe_with_env(
            &vec_args(&["--out-dir", "/ws/target/debug/deps", "src/lib.rs"]),
            cwd,
            &out_env,
        ));
    }

    #[test]
    fn status_formatting_includes_metrics_and_workers() {
        use crate::proto::{GlibcVersion, ToolchainInfo, WorkerSummary};

        assert_eq!(format_human_bytes(0), "0 B");
        assert_eq!(format_human_bytes(1023), "1023 B");
        assert_eq!(format_human_bytes(1024), "1.00 KiB");
        assert_eq!(format_human_bytes(1536), "1.50 KiB");
        assert_eq!(format_human_bytes(1024 * 1024), "1.00 MiB");
        assert_eq!(format_human_bytes(1024 * 1024 * 1024), "1.00 GiB");
        assert_eq!(
            format_human_bytes(3 * 1024 * 1024 * 1024 / 2),
            "1.50 GiB"
        );

        let empty_status = ClusterStatus {
            workers: Vec::new(),
            cluster_cores: 0,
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
        let empty_text = format_cluster_status("http://127.0.0.1:9876", &empty_status);
        assert!(empty_text.contains("Coordinator: http://127.0.0.1:9876\n"));
        assert!(empty_text.contains("Online workers: 0\n"));
        assert!(empty_text.contains("Cluster cores: 0\n"));
        assert!(empty_text.contains("Active jobs: 0\n"));
        assert!(empty_text.contains("CAS: 0 blobs (0 B)\n"));
        assert!(empty_text.contains("Action Cache: 0 entries (hits: 0, misses: 0, hit rate: 0.0%)\n"));
        assert!(!empty_text.contains("Workers:"));

        let populated_status = ClusterStatus {
            workers: vec![
                WorkerSummary {
                    worker_id: "w-fast".to_string(),
                    cpu_cores: 8,
                    max_concurrent_jobs: 8,
                    active_jobs: 2,
                    toolchains: vec![ToolchainInfo {
                        rustc_release: "1.88.0".to_string(),
                        commit_hash: "abc".to_string(),
                        commit_date: "2025-06-26".to_string(),
                        host_triple: "x86_64-unknown-linux-gnu".to_string(),
                        llvm_version: "20.1".to_string(),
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
                    }],
                    glibc_version: Some(GlibcVersion {
                        major: 2,
                        minor: 39,
                    }),
                    speed_score: 4.25,
                    auto_install_toolchains: true,
                    last_heartbeat_ms_ago: 250,
                    rtt_ms: 0.0,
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
                },
                WorkerSummary {
                    worker_id: "w-slow".to_string(),
                    cpu_cores: 4,
                    max_concurrent_jobs: 4,
                    active_jobs: 1,
                    toolchains: Vec::new(),
                    glibc_version: None,
                    speed_score: 0.75,
                    auto_install_toolchains: false,
                    last_heartbeat_ms_ago: 1500,
                    rtt_ms: 0.0,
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
                },
            ],
            cluster_cores: 12,
            total_active_jobs: 3,
            cas_blob_count: 10,
            cas_total_bytes: 2 * 1024 * 1024,
            action_cache_entries: 5,
            action_cache_hits: 3,
            action_cache_misses: 1,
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
        let text = format_cluster_status("http://10.0.0.1:9876", &populated_status);
        assert!(text.contains("Coordinator: http://10.0.0.1:9876\n"));
        assert!(text.contains("Online workers: 2\n"));
        assert!(text.contains("Cluster cores: 12\n"));
        assert!(text.contains("Active jobs: 3\n"));
        assert!(text.contains("CAS: 10 blobs (2.00 MiB)\n"));
        assert!(text.contains("Action Cache: 5 entries (hits: 3, misses: 1, hit rate: 75.0%)\n"));
        assert!(text.contains("Workers:\n"));
        assert!(text.contains("w-fast: 2/8 jobs, 8 cores, speed=4.25, glibc=2.39, auto-install=on, hb=250ms"));
        assert!(text.contains("1.88.0 (x86_64-unknown-linux-gnu)"));
        assert!(text.contains("w-slow: 1/4 jobs, 4 cores, speed=0.75, glibc=n/a, auto-install=off, hb=1.5s"));

        let rtt_status = ClusterStatus {
            workers: vec![WorkerSummary {
                worker_id: "w-wan".to_string(),
                cpu_cores: 16,
                max_concurrent_jobs: 16,
                active_jobs: 0,
                toolchains: Vec::new(),
                glibc_version: None,
                speed_score: 3.62,
                auto_install_toolchains: false,
                last_heartbeat_ms_ago: 120,
                rtt_ms: 191.0,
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
            }],
            cluster_cores: 16,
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
        let rtt_text = format_cluster_status("http://10.0.0.1:9876", &rtt_status);
        assert!(rtt_text.contains("w-wan: 0/16 jobs, 16 cores, speed=3.62, rtt=191.0ms, glibc=n/a"));
    }

    #[test]
    fn format_status_card_renders_option2_health_and_daemon_without_toolchain_dump() {
        use crate::proto::{TenantQuotasProto, WhoAmIResponse, WorkerSummary};

        let status = ClusterStatus {
            workers: vec![WorkerSummary {
                worker_id: "pool-0".to_string(),
                cpu_cores: 4,
                max_concurrent_jobs: 4,
                active_jobs: 0,
                toolchains: Vec::new(),
                glibc_version: None,
                speed_score: 5.38,
                auto_install_toolchains: false,
                last_heartbeat_ms_ago: 0,
                rtt_ms: 0.0,
                supports_tree_bundles: true,
                supports_native_linking: true,
                supports_manifest_dir_mount: true,
                supports_out_dir_mount: true,
                supports_workspace_layout: true,
                supports_ws_manifest: false,
            supports_real_ws_manifest: false,
            supports_self_contained_linking: false,
            supports_ws_extra_files: false,
                clang: None,
                supports_darwin_dsymutil: false,
                supports_darwin_llvm_ar: false,
                sandbox_mode: "kvm-microvm".to_string(),
                dtlto_clang_backends: Vec::new(),
                supports_binary_delta: false,
            }],
            cluster_cores: 4,
            total_active_jobs: 0,
            cas_blob_count: 0,
            cas_total_bytes: 0,
            action_cache_entries: 0,
            action_cache_hits: 0,
            action_cache_misses: 0,
            supports_crates_io_fetch: true,
            advertised_burst_cores: 512,
            supports_auto_install: false,
            isolation_mode: "kvm-microvm".to_string(),
            cas_max_bytes: None,
            latest_client_version: None,
            max_inline_input_file_bytes: 0,
            max_inline_input_total_bytes: 0,
            cas_eviction_seq: 0,
            cas_epoch: String::new(),
            supports_client_dtlto: false,
        };
        let whoami = WhoAmIResponse {
            role: crate::proto::TokenRole::Tenant as i32,
            token_id: "tok_1".to_string(),
            tenant_id: "ten_1".to_string(),
            allowed_pools: vec!["default".to_string()],
            multi_tenant: true,
            suspended: false,
            quotas: Some(TenantQuotasProto {
                fair_share_weight: 4,
                max_concurrent_jobs: 128,
                max_private_cas_bytes: 100 * 1024 * 1024 * 1024,
                max_session_pin_bytes: 0,
                max_active_compile_ms: None,
                trial_expires_at_unix_secs: None,
            }),
            ..Default::default()
        };
        let data = StatusCardData {
            coordinator_url: "https://build.shardc.dev:9876".to_string(),
            rtt_ms: 38,
            status,
            whoami: Some(whoami),
            local_cargo: LocalCargoStatusJson {
                shim_active: true,
                shim_summary: "shim active".to_string(),
                local_rustc: Some("1.99.1".to_string()),
                local_rustc_supported: Some(true),
            },
            local_daemon: LocalDaemonStatusJson {
                state: "running",
                pid: Some(4242),
                uptime_secs: Some(125),
                active_builds: Some(1),
                detail: None,
                build_scripts: None,
            },
            now_unix_secs: 1_800_000_000,
        };
        let plain = crate::client::onboard::CliStyle::for_tty(false);
        let card = format_status_card(&data, &plain);
        assert!(card.contains("◆ shardc status v"));
        assert!(card.contains(" READY "));
        assert!(card.contains("╭"));
        assert!(card.contains("╰"));
        assert!(card.contains("build.shardc.dev:9876  · 38ms"));
        assert!(card.contains("4 warm CPUs · bursts up to 128 CPUs  · 0 active jobs"));
        assert!(card.contains("0 B / 100 GiB · no cached builds yet"));
        assert!(card.contains("shim active · rustc 1.99.1 supported"));
        assert!(card.contains("running  · pid 4242 · up 2m5s · 1 active build"));
        assert!(card.contains("KVM microVM (zero-network) · 4x priority"));
        assert!(card.contains("Dashboard → https://shardc.dev/dashboard"));
        assert!(!card.contains("toolchains=["));
        assert!(!card.contains("speed="));
    }

    #[test]
    fn status_card_renders_build_script_stats_when_non_empty() {
        use crate::client::daemon::BuildScriptCacheStats;
        use std::collections::BTreeMap;

        let empty_daemon = LocalDaemonStatusJson {
            state: "idle",
            pid: None,
            uptime_secs: None,
            active_builds: None,
            detail: Some("starts automatically on next build".to_string()),
            build_scripts: None,
        };
        let empty_json = serde_json::to_value(&empty_daemon).unwrap();
        assert!(
            empty_json.get("build_scripts").is_none(),
            "build_scripts=None must be omitted from JSON: {empty_json}"
        );

        let stats = BuildScriptCacheStats {
            local_hits: 3,
            remote_hits: 4,
            inline_fast_path_hits: 2,
            misses: 1,
            published: 1,
            bypasses: 0,
            disqualifications: 2,
            disqualification_reasons: BTreeMap::from([("network_access".to_string(), 2)]),
        };
        let active_daemon = LocalDaemonStatusJson {
            state: "running",
            pid: Some(4242),
            uptime_secs: Some(60),
            active_builds: Some(0),
            detail: None,
            build_scripts: Some(stats.clone()),
        };
        let active_json = serde_json::to_value(&active_daemon).unwrap();
        assert_eq!(active_json["build_scripts"]["local_hits"], 3);
        assert_eq!(active_json["build_scripts"]["remote_hits"], 4);
        assert_eq!(active_json["build_scripts"]["inline_fast_path_hits"], 2);
        assert_eq!(active_json["build_scripts"]["misses"], 1);
        assert_eq!(active_json["build_scripts"]["published"], 1);
        assert_eq!(active_json["build_scripts"]["disqualifications"], 2);
        assert_eq!(
            active_json["build_scripts"]["disqualification_reasons"]["network_access"],
            2
        );

        let base_status = ClusterStatus {
            workers: Vec::new(),
            cluster_cores: 0,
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
        let plain = crate::client::onboard::CliStyle::for_tty(false);

        let card_without_stats = format_status_card(
            &StatusCardData {
                coordinator_url: "https://build.shardc.dev:9876".to_string(),
                rtt_ms: 10,
                status: base_status.clone(),
                whoami: None,
                local_cargo: LocalCargoStatusJson {
                    shim_active: true,
                    shim_summary: "shim active".to_string(),
                    local_rustc: None,
                    local_rustc_supported: None,
                },
                local_daemon: LocalDaemonStatusJson {
                    build_scripts: Some(BuildScriptCacheStats::default()),
                    ..active_daemon.clone()
                },
                now_unix_secs: 1_800_000_000,
            },
            &plain,
        );
        assert!(
            !card_without_stats.contains("Build scripts"),
            "zero-activity build_scripts should not render a row: {card_without_stats}"
        );

        let card_with_stats = format_status_card(
            &StatusCardData {
                coordinator_url: "https://build.shardc.dev:9876".to_string(),
                rtt_ms: 10,
                status: base_status,
                whoami: None,
                local_cargo: LocalCargoStatusJson {
                    shim_active: true,
                    shim_summary: "shim active".to_string(),
                    local_rustc: None,
                    local_rustc_supported: None,
                },
                local_daemon: active_daemon,
                now_unix_secs: 1_800_000_000,
            },
            &plain,
        );
        assert!(
            card_with_stats.contains(
                "Build scripts   7 hits (3 local, 4 remote) · 1 miss · 1 pub · 2 disqual"
            ),
            "unexpected status card output:\n{card_with_stats}"
        );
    }

    #[test]
    fn format_cluster_status_shows_sandbox_mode_only_when_non_empty() {
        use crate::proto::WorkerSummary;

        let make_worker = |worker_id: &str, sandbox_mode: &str| WorkerSummary {
            worker_id: worker_id.to_string(),
            cpu_cores: 8,
            max_concurrent_jobs: 8,
            active_jobs: 1,
            toolchains: Vec::new(),
            glibc_version: None,
            speed_score: 2.0,
            auto_install_toolchains: false,
            last_heartbeat_ms_ago: 150,
            rtt_ms: 0.0,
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
            sandbox_mode: sandbox_mode.to_string(),
            dtlto_clang_backends: Vec::new(),
            supports_binary_delta: false,
        };

        let status = ClusterStatus {
            workers: vec![
                make_worker("w-anon", ""),
                make_worker("w-ns", "linux-ns"),
                make_worker("w-vm", "kvm-microvm"),
            ],
            cluster_cores: 24,
            total_active_jobs: 3,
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
        let rendered = format_cluster_status("http://127.0.0.1:9876", &status);
        let anon_line = rendered
            .lines()
            .find(|l| l.contains("w-anon:"))
            .expect("missing w-anon line");
        assert!(
            !anon_line.contains("sandbox="),
            "expected empty sandbox_mode to omit sandbox=, got: {anon_line}"
        );
        assert!(
            rendered.contains("w-ns: 1/8 jobs, 8 cores, speed=2.00, glibc=n/a, auto-install=off, hb=150ms, sandbox=linux-ns, toolchains=[none]"),
            "unexpected linux-ns rendering:\n{rendered}"
        );
        assert!(
            rendered.contains("w-vm: 1/8 jobs, 8 cores, speed=2.00, glibc=n/a, auto-install=off, hb=150ms, sandbox=kvm-microvm, toolchains=[none]"),
            "unexpected kvm-microvm rendering:\n{rendered}"
        );
    }

    #[test]
    fn wrap_rewrite_args_for_staging_out_dir_handles_variants_and_rsp() {
        let tmp = TempDir::new().unwrap();
        let cwd = tmp.path();
        let staging = cwd.join("out/.shardc-hedge-xyz");
        let staging_str = staging.to_string_lossy().into_owned();

        // 1. Separate `--out-dir <dir>`
        let out1 = rewrite_args_for_staging_out_dir(
            &vec_args(&["--crate-type", "rlib", "--out-dir", "/orig/out", "lib.rs"]),
            cwd,
            &staging,
        )
        .unwrap();
        assert_eq!(
            out1,
            vec_args(&["--crate-type", "rlib", "--out-dir", &staging_str, "lib.rs"])
        );

        // 2. Attached `--out-dir=<dir>`
        let out2 = rewrite_args_for_staging_out_dir(
            &vec_args(&["--crate-type=rlib", "--out-dir=/orig/out", "lib.rs"]),
            cwd,
            &staging,
        )
        .unwrap();
        assert_eq!(
            out2,
            vec_args(&[
                "--crate-type=rlib",
                &format!("--out-dir={staging_str}"),
                "lib.rs"
            ])
        );

        // 3. Omitted `--out-dir`, no `--`
        let out3 = rewrite_args_for_staging_out_dir(
            &vec_args(&["--crate-type", "rlib", "lib.rs"]),
            cwd,
            &staging,
        )
        .unwrap();
        assert_eq!(
            out3,
            vec_args(&["--out-dir", &staging_str, "--crate-type", "rlib", "lib.rs"])
        );

        // 4. Omitted `--out-dir` with `--` (two-arg flag values like `-o --` or `--crate-name --out-dir` must not be misread)
        let out4 = rewrite_args_for_staging_out_dir(
            &vec_args(&[
                "--crate-name",
                "--out-dir",
                "-C",
                "link-arg=--",
                "--",
                "lib.rs",
                "--out-dir",
                "/ignored",
            ]),
            cwd,
            &staging,
        )
        .unwrap();
        assert_eq!(
            out4,
            vec_args(&[
                "--crate-name",
                "--out-dir",
                "-C",
                "link-arg=--",
                "--out-dir",
                &staging_str,
                "--",
                "lib.rs",
                "--out-dir",
                "/ignored",
            ])
        );

        // 5. `@args.rsp` expansion
        let rsp_path = cwd.join("args.rsp");
        fs::write(&rsp_path, "--crate-type\nrlib\n--out-dir\n/orig/out\nlib.rs\n").unwrap();
        let out5 = rewrite_args_for_staging_out_dir(
            &vec_args(&["@args.rsp"]),
            cwd,
            &staging,
        )
        .unwrap();
        assert_eq!(
            out5,
            vec_args(&["--crate-type", "rlib", "--out-dir", &staging_str, "lib.rs"])
        );

        // 6. Dangling `--out-dir` without value returns None
        assert!(
            rewrite_args_for_staging_out_dir(
                &vec_args(&["--crate-type", "rlib", "--out-dir"]),
                cwd,
                &staging,
            )
            .is_none()
        );
    }

    #[test]
    fn wrap_strip_emitted_metadata_json_line_removes_only_matching_metadata() {
        let meta_match = r#"{"$message_type":"artifact","artifact":"/work/target/debug/deps/libfoo.rmeta","emit":"metadata"}"#;
        let meta_other = r#"{"$message_type":"artifact","artifact":"/work/target/debug/deps/libbar.rmeta","emit":"metadata"}"#;
        let link_line = r#"{"$message_type":"artifact","artifact":"/work/target/debug/deps/libfoo.rlib","emit":"link"}"#;
        let diag_line = r#"{"$message_type":"diagnostic","message":"unused variable"}"#;
        let plain_line = "warning: something else";

        let input = format!("{meta_match}\n{diag_line}\n{meta_other}\n{link_line}\n{plain_line}\n");
        let stripped = strip_emitted_metadata_json_line(
            input.as_bytes(),
            "/work/target/debug/deps/libfoo.rmeta",
        );
        let expected = format!("{diag_line}\n{meta_other}\n{link_line}\n{plain_line}\n");
        assert_eq!(String::from_utf8(stripped).unwrap(), expected);

        // Preserves absence of trailing newline on remaining lines.
        let no_trail = format!("{meta_match}\n{link_line}");
        let stripped_no_trail = strip_emitted_metadata_json_line(
            no_trail.as_bytes(),
            "/work/target/debug/deps/libfoo.rmeta",
        );
        assert_eq!(String::from_utf8(stripped_no_trail).unwrap(), link_line);
    }

    #[test]
    fn wrap_compute_adaptive_hedge_delay_scales_and_clamps() {
        // LAN (min_worker_rtt_ms = 0 and 10 < 25): unchanged behavior.
        for rtt in [0, 10] {
            assert_eq!(
                compute_adaptive_hedge_delay(1_500, 0, rtt),
                Duration::from_millis(1_500)
            );
            assert_eq!(
                compute_adaptive_hedge_delay(1_500, 100, rtt),
                Duration::from_millis(400)
            );
            assert_eq!(
                compute_adaptive_hedge_delay(1_500, 1_000, rtt),
                Duration::from_millis(1_250)
            );
            assert_eq!(
                compute_adaptive_hedge_delay(1_500, 10_000, rtt),
                Duration::from_millis(5_000)
            );
            // Explicit user override outside [400, 5000] widens the clamp range.
            assert_eq!(
                compute_adaptive_hedge_delay(100, 50, rtt),
                Duration::from_millis(100)
            );
            assert_eq!(
                compute_adaptive_hedge_delay(8_000, 10_000, rtt),
                Duration::from_millis(8_000)
            );
        }

        // WAN (min_worker_rtt_ms >= 25): floor = min(rtt * 20, 5000).
        // rtt = 90ms -> floor = 1800ms.
        assert_eq!(
            compute_adaptive_hedge_delay(1_500, 0, 90),
            Duration::from_millis(1_800)
        );
        assert_eq!(
            compute_adaptive_hedge_delay(1_500, 100, 90),
            Duration::from_millis(1_800)
        );
        assert_eq!(
            compute_adaptive_hedge_delay(1_500, 2_000, 90),
            Duration::from_millis(2_500)
        );

        // rtt = 150ms -> floor = 3000ms.
        assert_eq!(
            compute_adaptive_hedge_delay(1_500, 0, 150),
            Duration::from_millis(3_000)
        );
        assert_eq!(
            compute_adaptive_hedge_delay(1_500, 1_000, 150),
            Duration::from_millis(3_000)
        );

        // rtt = 400ms -> floor capped at ADAPTIVE_HEDGE_MAX_MS (5000ms).
        assert_eq!(
            compute_adaptive_hedge_delay(1_500, 0, 400),
            Duration::from_millis(5_000)
        );
        assert_eq!(
            compute_adaptive_hedge_delay(1_500, 1_000, 400),
            Duration::from_millis(5_000)
        );
        assert_eq!(
            compute_adaptive_hedge_delay(8_000, 0, 400),
            Duration::from_millis(8_000)
        );
    }

    #[test]
    fn wrap_split_debuginfo_policy_and_dylib_json_recording_and_status_cross_targets() {
        use crate::proto::{ToolchainInfo, WorkerSummary};

        // 1. is_split_debuginfo_remote_supported policy matrix across
        //    {None, "off", "unpacked", "packed", "bogus"} × {linux, darwin, windows} × {meta, compiled} × {allow_linux_normalize: true/false}.
        for target in [
            "x86_64-unknown-linux-gnu",
            "aarch64-apple-darwin",
            "x86_64-pc-windows-msvc",
        ] {
            for is_meta in [false, true] {
                for allow_linux_norm in [false, true] {
                    assert!(is_split_debuginfo_remote_supported(
                        None,
                        target,
                        is_meta,
                        allow_linux_norm
                    ));
                    assert!(is_split_debuginfo_remote_supported(
                        Some("off"),
                        target,
                        is_meta,
                        allow_linux_norm
                    ));
                    assert!(!is_split_debuginfo_remote_supported(
                        Some("bogus"),
                        target,
                        is_meta,
                        allow_linux_norm
                    ));
                    for mode in ["unpacked", "packed"] {
                        let expected = is_meta
                            || target.contains("-apple-")
                            || (mode == "packed"
                                && crate::toolchain::is_windows_msvc_target(target))
                            || (allow_linux_norm && target.contains("linux"));
                        assert_eq!(
                            is_split_debuginfo_remote_supported(
                                Some(mode),
                                target,
                                is_meta,
                                allow_linux_norm
                            ),
                            expected,
                            "mode={mode} target={target} is_meta={is_meta} allow_linux_norm={allow_linux_norm}"
                        );
                    }
                }
            }
        }

        // 1b. forced_remote_split_debuginfo_mode policy
        assert_eq!(
            forced_remote_split_debuginfo_mode(
                Some("unpacked"),
                "x86_64-unknown-linux-gnu",
                false,
                false,
                true,
                true,
            ),
            None
        );
        assert_eq!(
            forced_remote_split_debuginfo_mode(
                Some("unpacked"),
                "x86_64-unknown-linux-gnu",
                false,
                false,
                true,
                false,
            ),
            Some("off")
        );
        assert_eq!(
            forced_remote_split_debuginfo_mode(
                Some("unpacked"),
                "x86_64-unknown-linux-gnu",
                false,
                false,
                false,
                true,
            ),
            Some("off")
        );
        assert_eq!(
            forced_remote_split_debuginfo_mode(
                Some("packed"),
                "x86_64-unknown-linux-gnu",
                false,
                true,
                true,
                true,
            ),
            Some("off")
        );
        assert_eq!(
            forced_remote_split_debuginfo_mode(
                Some("off"),
                "x86_64-unknown-linux-gnu",
                false,
                true,
                true,
                false,
            ),
            None
        );
        assert_eq!(
            forced_remote_split_debuginfo_mode(
                None,
                "x86_64-unknown-linux-gnu",
                false,
                true,
                true,
                false,
            ),
            None
        );
        assert_eq!(
            forced_remote_split_debuginfo_mode(
                Some("unpacked"),
                "x86_64-unknown-linux-gnu",
                true,
                false,
                true,
                false,
            ),
            None
        );
        assert_eq!(
            forced_remote_split_debuginfo_mode(
                Some("unpacked"),
                "aarch64-apple-darwin",
                false,
                true,
                true,
                false,
            ),
            Some("packed")
        );
        assert_eq!(
            forced_remote_split_debuginfo_mode(
                Some("unpacked"),
                "aarch64-apple-darwin",
                false,
                true,
                false,
                false,
            ),
            None
        );

        // 2. maybe_record_local_json_artifact records .dylib and .dll with empty edges [] for proc-macro crates
        let tmp = TempDir::new().unwrap();
        let cwd = tmp.path();
        let dag_store = DagStore::new(cwd.join("dag"));
        let dylib_path = cwd.join("target/debug/deps/libpm_test.dylib");
        let dll_path = cwd.join("target/debug/deps/pm_win_test.dll");
        fs::create_dir_all(dylib_path.parent().unwrap()).unwrap();
        fs::write(&dylib_path, b"fake mach-o dylib").unwrap();
        fs::write(&dll_path, b"fake pe dll").unwrap();
        let dylib_digest = DagStore::hash_file(&dylib_path).unwrap();
        let dll_digest = DagStore::hash_file(&dll_path).unwrap();

        let pm_ctx = DagLocalContext {
            is_proc_macro_crate: true,
            json_artifacts_requested: true,
            direct_extern_paths: vec![cwd.join("target/debug/deps/libsyn.rlib")],
            out_dir: cwd.join("target/debug/deps"),
            has_untracked_externs: false,
            cli_native_libs: Vec::new(),
        };
        let pm_entries = pre_hash_direct_externs(&pm_ctx).unwrap();
        assert!(pm_entries.is_empty());

        for (label, path, digest) in [
            (".dylib", &dylib_path, &dylib_digest),
            (".dll", &dll_path, &dll_digest),
        ] {
            let json_line = serde_json::json!({
                "$message_type": "artifact",
                "artifact": path.to_string_lossy(),
                "emit": "link",
            })
            .to_string();
            maybe_record_local_json_artifact(
                json_line.as_bytes(),
                cwd,
                &dag_store,
                &pm_entries,
                None,
                &pm_ctx.cli_native_libs,
                pm_ctx.is_proc_macro_crate,
            );
            let recorded = dag_store
                .load(digest)
                .unwrap()
                .unwrap_or_else(|| panic!("{label} DAG entry should be recorded"));
            assert!(recorded.is_empty());
            assert_eq!(
                dag_store.load_native_libs(digest).unwrap(),
                Some(Vec::new())
            );
        }

        // 3. format_cluster_status displays [+extra_targets] when present and omits when only host_triple
        let status = ClusterStatus {
            workers: vec![
                WorkerSummary {
                    worker_id: "w-linux-cross".to_string(),
                    cpu_cores: 16,
                    max_concurrent_jobs: 16,
                    active_jobs: 0,
                    toolchains: vec![ToolchainInfo {
                        rustc_release: "1.90.0".to_string(),
                        commit_hash: "def".to_string(),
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
                    }],
                    glibc_version: None,
                    speed_score: 2.0,
                    auto_install_toolchains: true,
                    last_heartbeat_ms_ago: 100,
                    rtt_ms: 0.0,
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
                },
                WorkerSummary {
                    worker_id: "w-host-only".to_string(),
                    cpu_cores: 8,
                    max_concurrent_jobs: 8,
                    active_jobs: 0,
                    toolchains: vec![ToolchainInfo {
                        rustc_release: "1.90.0".to_string(),
                        commit_hash: "def".to_string(),
                        commit_date: "2025-10-01".to_string(),
                        host_triple: "aarch64-apple-darwin".to_string(),
                        llvm_version: "21.1".to_string(),
                        target_triples: vec!["aarch64-apple-darwin".to_string()],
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
                    }],
                    glibc_version: None,
                    speed_score: 1.5,
                    auto_install_toolchains: false,
                    last_heartbeat_ms_ago: 200,
                    rtt_ms: 0.0,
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
                },
            ],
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
        let rendered = format_cluster_status("http://127.0.0.1:9876", &status);
        assert!(rendered.contains("1.90.0 (x86_64-unknown-linux-gnu [+aarch64-apple-darwin])"));
        assert!(rendered.contains("1.90.0 (aarch64-apple-darwin)"));
        assert!(!rendered.contains("1.90.0 (aarch64-apple-darwin [+"));
    }

    #[test]
    fn status_formatting_includes_cgu_shard_badge_only_when_supported() {
        use crate::proto::{ToolchainInfo, WorkerSummary};

        let status = ClusterStatus {
            workers: vec![
                WorkerSummary {
                    worker_id: "w-nightly-no-extra".to_string(),
                    cpu_cores: 8,
                    max_concurrent_jobs: 8,
                    active_jobs: 0,
                    toolchains: vec![ToolchainInfo {
                        rustc_release: "1.101.0-nightly".to_string(),
                        commit_hash: "1c3a6506".to_string(),
                        commit_date: "2026-11-02".to_string(),
                        host_triple: "x86_64-unknown-linux-gnu".to_string(),
                        llvm_version: "23.1.5".to_string(),
                        target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
                        cgu_sharding_supported: true,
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
                    }],
                    glibc_version: None,
                    speed_score: 2.0,
                    auto_install_toolchains: true,
                    last_heartbeat_ms_ago: 50,
                    rtt_ms: 0.0,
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
                },
                WorkerSummary {
                    worker_id: "w-nightly-cross".to_string(),
                    cpu_cores: 16,
                    max_concurrent_jobs: 16,
                    active_jobs: 0,
                    toolchains: vec![ToolchainInfo {
                        rustc_release: "1.101.0-nightly".to_string(),
                        commit_hash: "1c3a6506".to_string(),
                        commit_date: "2026-11-02".to_string(),
                        host_triple: "x86_64-unknown-linux-gnu".to_string(),
                        llvm_version: "23.1.5".to_string(),
                        target_triples: vec![
                            "x86_64-unknown-linux-gnu".to_string(),
                            "aarch64-apple-darwin".to_string(),
                        ],
                        cgu_sharding_supported: true,
                        supports_sysroot_lld_linking: false,
                        bitcode_sharding_supported: true,
                        llvm_targets: vec!["x86_64".to_string(), "aarch64".to_string()],
                        parallel_frontend_supported: false,
                        cranelift_supported: false,
                        supports_darwin_lld_linking: false,
                        supports_msvc_lld_linking: false,
                        clippy_supported: false,
                        rustdoc_supported: false,
                        supports_bundled_rust_lld: false,
                        supports_dtlto_leader: false,
                    }],
                    glibc_version: None,
                    speed_score: 3.0,
                    auto_install_toolchains: false,
                    last_heartbeat_ms_ago: 50,
                    rtt_ms: 0.0,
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
                },
                WorkerSummary {
                    worker_id: "w-stable".to_string(),
                    cpu_cores: 4,
                    max_concurrent_jobs: 4,
                    active_jobs: 0,
                    toolchains: vec![ToolchainInfo {
                        rustc_release: "1.88.0".to_string(),
                        commit_hash: "6b00bc38".to_string(),
                        commit_date: "2025-06-23".to_string(),
                        host_triple: "x86_64-unknown-linux-gnu".to_string(),
                        llvm_version: "20.1.5".to_string(),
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
                    }],
                    glibc_version: None,
                    speed_score: 1.0,
                    auto_install_toolchains: false,
                    last_heartbeat_ms_ago: 50,
                    rtt_ms: 0.0,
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
                },
                WorkerSummary {
                    worker_id: "w-stable-bc".to_string(),
                    cpu_cores: 4,
                    max_concurrent_jobs: 4,
                    active_jobs: 0,
                    toolchains: vec![ToolchainInfo {
                        rustc_release: "1.99.1".to_string(),
                        commit_hash: "abcdef12".to_string(),
                        commit_date: "2026-08-01".to_string(),
                        host_triple: "x86_64-unknown-linux-gnu".to_string(),
                        llvm_version: "22.1.0".to_string(),
                        target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
                        cgu_sharding_supported: false,
                        supports_sysroot_lld_linking: false,
                        bitcode_sharding_supported: true,
                        llvm_targets: vec!["x86_64".to_string(), "aarch64".to_string()],
                        parallel_frontend_supported: false,
                        cranelift_supported: false,
                        supports_darwin_lld_linking: false,
                        supports_msvc_lld_linking: false,
                        clippy_supported: false,
                        rustdoc_supported: false,
                        supports_bundled_rust_lld: false,
                        supports_dtlto_leader: false,
                    }],
                    glibc_version: None,
                    speed_score: 1.0,
                    auto_install_toolchains: false,
                    last_heartbeat_ms_ago: 50,
                    rtt_ms: 0.0,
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
                },
            ],
            cluster_cores: 32,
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

        let rendered = format_cluster_status("http://127.0.0.1:9876", &status);
        assert!(rendered.contains("1.101.0-nightly (x86_64-unknown-linux-gnu, cgu-shard)"));
        assert!(rendered.contains(
            "1.101.0-nightly (x86_64-unknown-linux-gnu [+aarch64-apple-darwin], cgu-shard, bc-shard)"
        ));
        assert!(rendered.contains("1.88.0 (x86_64-unknown-linux-gnu)"));
        assert!(!rendered.contains("1.88.0 (x86_64-unknown-linux-gnu, cgu-shard)"));
        assert!(!rendered.contains("1.88.0 (x86_64-unknown-linux-gnu, bc-shard)"));
        assert!(rendered.contains("1.99.1 (x86_64-unknown-linux-gnu, bc-shard)"));
    }

    #[test]
    fn status_formatting_includes_cranelift_badge() {
        use crate::proto::{ToolchainInfo, WorkerSummary};

        let status = ClusterStatus {
            workers: vec![
                WorkerSummary {
                    worker_id: "w-no-clif".to_string(),
                    cpu_cores: 8,
                    max_concurrent_jobs: 8,
                    active_jobs: 0,
                    toolchains: vec![ToolchainInfo {
                        rustc_release: "1.101.0-nightly".to_string(),
                        commit_hash: "1c3a6506".to_string(),
                        commit_date: "2026-11-02".to_string(),
                        host_triple: "x86_64-unknown-linux-gnu".to_string(),
                        llvm_version: "23.1.5".to_string(),
                        target_triples: vec!["x86_64-unknown-linux-gnu".to_string()],
                        cgu_sharding_supported: true,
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
                    }],
                    glibc_version: None,
                    speed_score: 2.0,
                    auto_install_toolchains: false,
                    last_heartbeat_ms_ago: 50,
                    rtt_ms: 0.0,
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
                },
                WorkerSummary {
                    worker_id: "w-clif".to_string(),
                    cpu_cores: 8,
                    max_concurrent_jobs: 8,
                    active_jobs: 0,
                    toolchains: vec![ToolchainInfo {
                        rustc_release: "1.101.0-nightly".to_string(),
                        commit_hash: "1c3a6506".to_string(),
                        commit_date: "2026-11-02".to_string(),
                        host_triple: "x86_64-unknown-linux-gnu".to_string(),
                        llvm_version: "23.1.5".to_string(),
                        target_triples: vec![
                            "x86_64-unknown-linux-gnu".to_string(),
                            "aarch64-unknown-linux-gnu".to_string(),
                        ],
                        cgu_sharding_supported: true,
                        supports_sysroot_lld_linking: false,
                        bitcode_sharding_supported: false,
                        llvm_targets: Vec::new(),
                        parallel_frontend_supported: false,
                        cranelift_supported: true,
                        supports_darwin_lld_linking: false,
                        supports_msvc_lld_linking: false,
                        clippy_supported: false,
                        rustdoc_supported: false,
                        supports_bundled_rust_lld: false,
                        supports_dtlto_leader: false,
                    }],
                    glibc_version: None,
                    speed_score: 3.0,
                    auto_install_toolchains: false,
                    last_heartbeat_ms_ago: 50,
                    rtt_ms: 0.0,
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
                },
            ],
            ..Default::default()
        };

        let rendered = format_cluster_status("http://127.0.0.1:9876", &status);
        assert!(rendered.contains("1.101.0-nightly (x86_64-unknown-linux-gnu, cgu-shard)"));
        assert!(!rendered.contains("1.101.0-nightly (x86_64-unknown-linux-gnu, cgu-shard, cranelift)"));
        assert!(rendered.contains(
            "1.101.0-nightly (x86_64-unknown-linux-gnu [+aarch64-unknown-linux-gnu], cgu-shard, cranelift)"
        ));
    }

    #[test]
    fn wrap_allow_cgu_sharding_gates_on_config_and_compiled() {
        let mut cfg = Config::default();
        assert!(cfg.client.cgu_sharding);

        assert!(should_allow_cgu_sharding(cfg.client.cgu_sharding, false));
        assert!(!should_allow_cgu_sharding(cfg.client.cgu_sharding, true));

        cfg.client.cgu_sharding = false;
        assert!(!should_allow_cgu_sharding(cfg.client.cgu_sharding, false));
    }

    #[tokio::test]
    async fn wrap_shardable_local_link_stages_objects_and_builds_bin_locally_on_fallback() {
        let tmp = TempDir::new().unwrap();
        let shard_dir = tmp.path().join("shard");
        fs::create_dir_all(&shard_dir).unwrap();

        let obj_bytes = b"fake-object-code".to_vec();
        let obj_digest = blake3::hash(&obj_bytes).to_hex().to_string();
        let mut blobs = HashMap::new();
        blobs.insert(obj_digest.clone(), obj_bytes.clone());

        let out_file = OutputFile {
            rel_path: "cgu0.o".to_string(),
            digest: obj_digest,
            size_bytes: obj_bytes.len() as u64,
            is_executable: false,
        };
        stage_shard_output_file(&shard_dir, "cgu0.o", &out_file, &blobs).unwrap();
        let staged = fs::read(shard_dir.join("cgu0.o")).unwrap();
        assert_eq!(staged, obj_bytes);
        assert_eq!(
            fs::metadata(shard_dir.join("cgu0.o"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );

        let bad_size = OutputFile {
            size_bytes: out_file.size_bytes + 1,
            ..out_file.clone()
        };
        assert!(stage_shard_output_file(&shard_dir, "cgu0_bad.o", &bad_size, &blobs).is_err());
        assert!(
            stage_shard_output_file(&shard_dir, "cgu0_missing.o", &out_file, &HashMap::new())
                .is_err()
        );

        // Verify ShardableLocalLink invocation without a daemon compiles cleanly locally.
        let proj = TempDir::new().unwrap();
        let out_dir = proj.path().join("out");
        fs::create_dir_all(&out_dir).unwrap();
        fs::write(
            proj.path().join("main.rs"),
            "fn main() { println!(\"hello-m5b\"); }\n",
        )
        .unwrap();

        let cfg = Config {
            data_dir: Some(tmp.path().join("data")),
            ..Config::default()
        };
        let env = base_test_env();
        let args = vec_args(&[
            "--crate-name",
            "hello_bin",
            "--crate-type",
            "bin",
            "--edition",
            "2021",
            "--out-dir",
            &out_dir.to_string_lossy(),
            "main.rs",
        ]);
        let res = run_wrap_with_daemon(&cfg, Path::new("rustc"), &args, proj.path(), &env, None)
            .await
            .unwrap();
        assert_eq!(
            res.exit_code,
            0,
            "local bin fallback failed: {}",
            String::from_utf8_lossy(&res.stderr)
        );
        let run_out = std::process::Command::new(out_dir.join("hello_bin"))
            .output()
            .unwrap();
        assert!(run_out.status.success());
        assert_eq!(String::from_utf8_lossy(&run_out.stdout).trim(), "hello-m5b");
    }

    #[test]
    fn wrap_resolve_same_cwd_input_rs_arg_rejects_parent_dir_escape() {
        assert_eq!(
            resolve_same_cwd_input_rs_arg("src/main.rs", "src/main.rs"),
            "src/main.rs"
        );
        assert_eq!(
            resolve_same_cwd_input_rs_arg("./src/main.rs", "src/main.rs"),
            "./src/main.rs"
        );
        assert_eq!(
            resolve_same_cwd_input_rs_arg("../proj/src/main.rs", "src/main.rs"),
            "src/main.rs"
        );
    }

    #[tokio::test]
    async fn client_retries_without_tree_bundles_on_legacy_coordinator_invalid_argument() {
        use crate::action_key::request_has_tree_bundles;
        use crate::client::daemon::run_daemon_with_shutdown;
        use crate::proto::cas_service_server::{CasService, CasServiceServer};
        use crate::proto::execution_service_server::{ExecutionService, ExecutionServiceServer};
        use crate::proto::{
            BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse,
            BlobChunk, FindMissingBlobsResponse, GetActionResultResponse, InputKind,
            UploadBlobResponse, WorkerSummary,
        };
        use std::sync::atomic::AtomicUsize;
        use tokio::net::TcpListener;
        use tonic::transport::server::TcpIncoming;

        #[derive(Clone)]
        struct LegacyCoordExec {
            status_calls: Arc<AtomicUsize>,
            recorded_executes: Arc<std::sync::Mutex<Vec<ExecuteRequest>>>,
        }

        #[tonic::async_trait]
        impl ExecutionService for LegacyCoordExec {
            async fn get_cluster_status(
                &self,
                _request: tonic::Request<GetClusterStatusRequest>,
            ) -> Result<tonic::Response<ClusterStatus>, tonic::Status> {
                let idx = self.status_calls.fetch_add(1, Ordering::SeqCst);
                Ok(tonic::Response::new(ClusterStatus {
                    workers: vec![WorkerSummary {
                        worker_id: "w-legacy".to_string(),
                        cpu_cores: 4,
                        max_concurrent_jobs: 4,
                        active_jobs: 0,
                        toolchains: Vec::new(),
                        glibc_version: None,
                        speed_score: 1.0,
                        auto_install_toolchains: false,
                        last_heartbeat_ms_ago: 0,
                        rtt_ms: 0.0,
                        supports_tree_bundles: idx == 0,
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
                    }],
                    cluster_cores: 4,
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
                }))
            }

            async fn get_action_result(
                &self,
                _request: tonic::Request<GetActionResultRequest>,
            ) -> Result<tonic::Response<GetActionResultResponse>, tonic::Status> {
                Ok(tonic::Response::new(GetActionResultResponse {
                    hit: false,
                    result: None,
                    inline_blobs: Vec::new(),
                    matched_action_key: None,
                }))
            }

            async fn prepare_action(
                &self,
                _request: tonic::Request<crate::proto::PrepareActionRequest>,
            ) -> Result<tonic::Response<crate::proto::PrepareActionResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "PrepareAction not implemented",
                ))
            }

            async fn verify_and_pin_outputs(
                &self,
                _request: tonic::Request<crate::proto::VerifyAndPinOutputsRequest>,
            ) -> Result<tonic::Response<crate::proto::VerifyAndPinOutputsResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented(
                    "VerifyAndPinOutputs not implemented",
                ))
            }

            async fn get_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::GetCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::GetCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "GetCObjectResult not implemented",
                ))
            }

            async fn put_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::PutCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::PutCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "PutCObjectResult not implemented",
                ))
            }

            async fn execute_c(
                &self,
                _request: tonic::Request<crate::proto::ExecuteCRequest>,
            ) -> Result<tonic::Response<crate::proto::ExecuteCResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("ExecuteC not implemented"))
            }

            type ExecuteStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::ExecuteEvent, tonic::Status>,
            >;

            async fn execute(
                &self,
                request: tonic::Request<ExecuteRequest>,
            ) -> Result<tonic::Response<Self::ExecuteStream>, tonic::Status> {
                let req = request.into_inner();
                let has_bundles = request_has_tree_bundles(&req);
                self.recorded_executes.lock().unwrap().push(req);
                if has_bundles {
                    return Err(tonic::Status::invalid_argument(
                        "legacy coordinator rejects InputKind::TreeBundle",
                    ));
                }
                let (tx, rx) = tokio::sync::mpsc::channel(4);
                tokio::spawn(async move {
                    let _ = tx
                        .send(Ok(crate::proto::ExecuteEvent {
                            event: Some(execute_event::Event::Completed(ActionResult {
                                exit_code: 0,
                                stdout: b"ok-legacy\n".to_vec(),
                                stderr: Vec::new(),
                                outputs: Vec::new(),
                                linked_glibc: None,
                                orig_compile_ms: 0,
                                orig_worker_speed_score: 0.0,
                                embeds_canonical_src_path: false,
                                embeds_canonical_out_path: false,
                            })),
                            inline_blobs: Vec::new(),
                            slow_spillover: false,
                            remote_duration_ms: 10,
                            is_sharded: false,
                            was_sharded: false,
                            executed_speed_score: 0.0,
                            direct_blob_hints: Vec::new(),
                            matched_action_key: None,
                            dtlto_telemetry: None,
                            binary_delta: None,
                            assigned_parallel_frontend_threads: 0,
                            assigned_cpu_slots: 0,
                        }))
                        .await;
                });
                Ok(tonic::Response::new(
                    tokio_stream::wrappers::ReceiverStream::new(rx),
                ))
            }

            type ExecuteShardsStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::ExecuteShardsEvent, tonic::Status>,
            >;

            async fn execute_shards(
                &self,
                _request: tonic::Request<crate::proto::ExecuteShardsRequest>,
            ) -> Result<tonic::Response<Self::ExecuteShardsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("not used"))
            }
        }

        #[derive(Clone)]
        struct LegacyCoordCas;

        #[tonic::async_trait]
        impl CasService for LegacyCoordCas {
            async fn find_missing_blobs(
                &self,
                _request: tonic::Request<FindMissingBlobsRequest>,
            ) -> Result<tonic::Response<FindMissingBlobsResponse>, tonic::Status> {
                Ok(tonic::Response::new(FindMissingBlobsResponse {
                    missing_digests: Vec::new(),
                }))
            }

            async fn upload_blob(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<UploadBlobResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("not used"))
            }

            type UploadBlobLiveStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::UploadBlobLiveAck, tonic::Status>,
            >;

            async fn upload_blob_live(
                &self,
                _request: tonic::Request<tonic::Streaming<crate::proto::BlobChunk>>,
            ) -> Result<tonic::Response<Self::UploadBlobLiveStream>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "UploadBlobLive not implemented",
                ))
            }

            type DownloadBlobStream =
                tokio_stream::wrappers::ReceiverStream<Result<BlobChunk, tonic::Status>>;

            async fn download_blob(
                &self,
                _request: tonic::Request<DownloadBlobRequest>,
            ) -> Result<tonic::Response<Self::DownloadBlobStream>, tonic::Status> {
                Err(tonic::Status::not_found("not used"))
            }

            async fn batch_upload_blobs(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<BatchUploadBlobsResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("not used"))
            }

            type BatchDownloadBlobsStream = tokio_stream::wrappers::ReceiverStream<
                Result<BatchDownloadBlobEvent, tonic::Status>,
            >;

            async fn batch_download_blobs(
                &self,
                _request: tonic::Request<BatchDownloadBlobsRequest>,
            ) -> Result<tonic::Response<Self::BatchDownloadBlobsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn renew_session_lease(
                &self,
                _request: tonic::Request<crate::proto::RenewSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::RenewSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn release_session_lease(
                &self,
                _request: tonic::Request<crate::proto::ReleaseSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::ReleaseSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn get_presigned_download_urls(
                &self,
                _request: tonic::Request<crate::proto::GetPresignedDownloadUrlsRequest>,
            ) -> Result<
                tonic::Response<crate::proto::GetPresignedDownloadUrlsResponse>,
                tonic::Status,
            > {
                Err(tonic::Status::unimplemented(
                    "presigned S3 CAS RPC not implemented",
                ))
            }

            async fn request_presigned_upload_urls(
                &self,
                _request: tonic::Request<crate::proto::RequestPresignedUploadUrlsRequest>,
            ) -> Result<
                tonic::Response<crate::proto::RequestPresignedUploadUrlsResponse>,
                tonic::Status,
            > {
                Err(tonic::Status::unimplemented(
                    "presigned S3 CAS RPC not implemented",
                ))
            }

            async fn confirm_presigned_uploads(
                &self,
                _request: tonic::Request<crate::proto::ConfirmPresignedUploadsRequest>,
            ) -> Result<
                tonic::Response<crate::proto::ConfirmPresignedUploadsResponse>,
                tonic::Status,
            > {
                Err(tonic::Status::unimplemented(
                    "presigned S3 CAS RPC not implemented",
                ))
            }
        }

        let tmp = TempDir::new().unwrap();
        let pkg = tmp.path().join("pkg");
        let out_dir = tmp.path().join("target/debug/deps");
        fs::create_dir_all(pkg.join("src")).unwrap();
        fs::create_dir_all(&out_dir).unwrap();
        fs::write(
            pkg.join("Cargo.toml"),
            "[package]\nname = \"legacy_crate\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        fs::write(pkg.join("src/lib.rs"), "pub fn val() -> i32 { 1 }\n").unwrap();

        let status_calls = Arc::new(AtomicUsize::new(0));
        let recorded_executes = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mock_exec = LegacyCoordExec {
            status_calls: Arc::clone(&status_calls),
            recorded_executes: Arc::clone(&recorded_executes),
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let coord_url = format!("http://{}", listener.local_addr().unwrap());
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let server_task = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(ExecutionServiceServer::new(mock_exec))
                .add_service(CasServiceServer::new(LegacyCoordCas))
                .serve_with_incoming(incoming)
                .await
                .unwrap();
        });

        let sock_path = tmp.path().join("daemon.sock");
        let mut cfg = Config {
            data_dir: Some(tmp.path().join("data")),
            ..Config::default()
        };
        cfg.client.coordinator_url = coord_url.clone();
        cfg.client.speculative_hedge_delay_ms = 0;

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let daemon_cfg = cfg.clone();
        let daemon_sock = sock_path.clone();
        let daemon_task = tokio::spawn(async move {
            run_daemon_with_shutdown(&daemon_cfg, daemon_sock, Duration::from_secs(30), shutdown_rx)
                .await
        });
        let deadline = Instant::now() + Duration::from_secs(3);
        while tokio::net::UnixStream::connect(&sock_path).await.is_err() {
            assert!(Instant::now() < deadline, "daemon socket never became ready");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let daemon_client = DaemonClient::for_socket(&sock_path);

        let mut env = base_test_env();
        env.insert(
            "CARGO_MANIFEST_DIR".to_string(),
            pkg.to_string_lossy().into_owned(),
        );
        let args = vec_args(&[
            "--crate-name",
            "legacy_crate",
            "--crate-type",
            "rlib",
            "--edition",
            "2021",
            "--out-dir",
            &out_dir.to_string_lossy(),
            "src/lib.rs",
        ]);

        // Run 1: initial status advertises supports_tree_bundles=true -> Execute gets INVALID_ARGUMENT
        // -> daemon returns retry_without_tree_bundles=true -> client invalidates cluster status and
        // retries once with per-file InputKind::Regular, succeeding remotely.
        let res1 = run_wrap_with_daemon(
            &cfg,
            Path::new("rustc"),
            &args,
            &pkg,
            &env,
            Some(&daemon_client),
        )
        .await
        .unwrap();
        assert_eq!(res1.exit_code, 0);
        assert_eq!(res1.stdout, b"ok-legacy\n");

        // Run 2: invalidated snapshot forces fresh GetClusterStatus (now supports_tree_bundles=false),
        // so client skips TreeBundle directly and succeeds in 1 Execute call.
        let res2 = run_wrap_with_daemon(
            &cfg,
            Path::new("rustc"),
            &args,
            &pkg,
            &env,
            Some(&daemon_client),
        )
        .await
        .unwrap();
        assert_eq!(res2.exit_code, 0);
        assert_eq!(res2.stdout, b"ok-legacy\n");

        assert_eq!(status_calls.load(Ordering::SeqCst), 2);
        {
            let reqs = recorded_executes.lock().unwrap();
            assert_eq!(reqs.len(), 3);
            assert!(
                reqs[0]
                    .input_manifest
                    .iter()
                    .any(|f| f.kind == InputKind::TreeBundle as i32)
            );
            assert!(
                reqs[1]
                    .input_manifest
                    .iter()
                    .all(|f| f.kind != InputKind::TreeBundle as i32)
            );
            assert!(
                reqs[2]
                    .input_manifest
                    .iter()
                    .all(|f| f.kind != InputKind::TreeBundle as i32)
            );
        }

        let _ = shutdown_tx.send(());
        let _ = daemon_task.await;
        server_task.abort();
    }

    #[test]
    fn collect_crates_io_hints_gate_and_lookup() {
        let tmp = TempDir::new().unwrap();
        let reg = "index.crates.io-6f17d22bba15001f";
        let dir_name = "my-dep-1.2.3";
        let mdir = tmp.path().join("registry/src").join(reg).join(dir_name);
        let cache = tmp
            .path()
            .join("registry/cache")
            .join(reg)
            .join(format!("{dir_name}.crate"));
        fs::create_dir_all(mdir.join("src")).unwrap();
        fs::create_dir_all(cache.parent().unwrap()).unwrap();
        fs::write(mdir.join(".cargo-ok"), "").unwrap();
        fs::write(&cache, b"crate-tarball-bytes").unwrap();

        let digest = blake3::hash(b"tree-bundle-bytes").to_hex().to_string();
        let mut env = HashMap::new();
        env.insert("CARGO_PKG_NAME".to_string(), "my-dep".to_string());
        env.insert("CARGO_PKG_VERSION".to_string(), "1.2.3".to_string());

        let bundle_manifest = vec![InputFile {
            canonical_path: "src".to_string(),
            kind: InputKind::TreeBundle as i32,
            is_executable: false,
            digest: digest.clone(),
            symlink_target: String::new(),
        }];
        let regular_manifest = vec![InputFile {
            canonical_path: "src/lib.rs".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: digest.clone(),
            symlink_target: String::new(),
        }];

        // Disabled gate returns empty even with valid layout & TreeBundle.
        assert!(
            collect_crates_io_hints(Some(&mdir), &bundle_manifest, &env, 64 * 1024, false)
                .is_empty()
        );

        // Enabled gate with non-TreeBundle `"src"` returns empty.
        assert!(
            collect_crates_io_hints(Some(&mdir), &regular_manifest, &env, 64 * 1024, true)
                .is_empty()
        );

        // Enabled gate with valid layout & TreeBundle returns the detected hint.
        let hints = collect_crates_io_hints(Some(&mdir), &bundle_manifest, &env, 64 * 1024, true);
        assert_eq!(hints.len(), 1);
        assert_eq!(hints[0].bundle_digest, digest);
        assert_eq!(hints[0].crate_name, "my-dep");
        assert_eq!(hints[0].crate_version, "1.2.3");
        assert_eq!(hints[0].package_sha256.len(), 64);
    }

    #[test]
    fn materialize_remote_outputs_writes_stubs_and_real_dep_info_with_env_dep_check() {
        let tmp = TempDir::new().unwrap();
        let src_root = tmp.path().join("src");
        let emit_root = tmp.path().join("emit");
        fs::create_dir_all(&src_root).unwrap();
        fs::create_dir_all(&emit_root).unwrap();

        let dag_store = DagStore::new(tmp.path().join("dag"));
        let rlib_bytes = b"remote-rlib-bytes-for-stub".to_vec();
        let rmeta_bytes = b"remote-rmeta-bytes-for-stub".to_vec();
        let rlib_digest = blake3::hash(&rlib_bytes).to_hex().to_string();
        let rmeta_digest = blake3::hash(&rmeta_bytes).to_hex().to_string();

        let dep_bytes =
            b"/__shardc__/emit/libthin_target_dep.rlib: /__shardc__/src/lib.rs\n# env-dep:EXPECTED_FLAG=yes\n"
                .to_vec();
        let dep_digest = blake3::hash(&dep_bytes).to_hex().to_string();

        let mut output_blobs = HashMap::new();
        output_blobs.insert(dep_digest.clone(), dep_bytes);

        let result = ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: b"note: /__shardc__/src/lib.rs\n".to_vec(),
            outputs: vec![
                OutputFile {
                    rel_path: "libthin_target_dep.rlib".to_string(),
                    digest: rlib_digest.clone(),
                    size_bytes: rlib_bytes.len() as u64,
                    is_executable: false,
                },
                OutputFile {
                    rel_path: "libthin_target_dep.rmeta".to_string(),
                    digest: rmeta_digest.clone(),
                    size_bytes: rmeta_bytes.len() as u64,
                    is_executable: false,
                },
                OutputFile {
                    rel_path: "thin_target_dep.d".to_string(),
                    digest: dep_digest.clone(),
                    size_bytes: output_blobs[&dep_digest].len() as u64,
                    is_executable: false,
                },
            ],
            linked_glibc: None,
            orig_compile_ms: 0,
            orig_worker_speed_score: 0.0,
            embeds_canonical_src_path: false,
            embeds_canonical_out_path: false,
        };

        let mapping = PathMapping {
            src_root: src_root.clone(),
            out_dir_root: None,
            emit_root: emit_root.clone(),
            dep_dirs: Vec::new(),
            native_dirs: Vec::new(),
            canonical_manifest_dir: None,
            canonical_ws_root: None,
            ws_manifest_host_path: None,
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
            emit_renames: Vec::new(),
        };
        let direct_deps = vec![DepEntry {
            filename: "libupstream.rlib".to_string(),
            digest: blake3::hash(b"upstream").to_hex().to_string(),
            artifact_kind: ArtifactKind::Rlib,
        }];

        // 1. Env-dep mismatch must fail BEFORE writing any stub or `.d` file!
        let mut wrong_env = HashMap::new();
        wrong_env.insert("EXPECTED_FLAG".to_string(), "no".to_string());
        let empty_staged = HashMap::new();
        let err_res = materialize_remote_outputs(
            &result,
            &output_blobs,
            &empty_staged,
            &mapping,
            &wrong_env,
            &dag_store,
            &direct_deps,
            None,
            false,
            true,
            false,
            false,
            false,
            false,
            &[],
            None,
            None,
        );
        assert!(matches!(err_res, Err(MaterializeError::EnvDepMismatch(_))));
        assert!(!emit_root.join("libthin_target_dep.rlib").exists());
        assert!(!emit_root.join("libthin_target_dep.rmeta").exists());
        assert!(!emit_root.join("thin_target_dep.d").exists());

        // 2. Matching env writes MRSTUB01 stubs for `.rlib`/`.rmeta`, real rewritten `.d`, and bidirectional DAG.
        let mut ok_env = HashMap::new();
        ok_env.insert("EXPECTED_FLAG".to_string(), "yes".to_string());
        let ok_out = materialize_remote_outputs(
            &result,
            &output_blobs,
            &empty_staged,
            &mapping,
            &ok_env,
            &dag_store,
            &direct_deps,
            None,
            false,
            true,
            false,
            false,
            false,
            false,
            &[],
            None,
            None,
        )
        .unwrap_or_else(|_| panic!("materialize_remote_outputs should succeed"));
        assert_eq!(ok_out.exit_code, 0);
        assert_eq!(
            String::from_utf8_lossy(&ok_out.stderr),
            format!("note: {}/lib.rs\n", src_root.display())
        );

        let rlib_stub = read_stub_file(&emit_root.join("libthin_target_dep.rlib"))
            .unwrap()
            .expect(".rlib must be written as MRSTUB01 stub");
        assert_eq!(rlib_stub.digest, rlib_digest);
        assert_eq!(rlib_stub.size_bytes, rlib_bytes.len() as u64);
        assert_eq!(rlib_stub.artifact_kind, StubArtifactKind::Rlib);

        let rmeta_stub = read_stub_file(&emit_root.join("libthin_target_dep.rmeta"))
            .unwrap()
            .expect(".rmeta must be written as MRSTUB01 stub");
        assert_eq!(rmeta_stub.digest, rmeta_digest);
        assert_eq!(rmeta_stub.size_bytes, rmeta_bytes.len() as u64);
        assert_eq!(rmeta_stub.artifact_kind, StubArtifactKind::Rmeta);

        assert_eq!(read_stub_file(&emit_root.join("thin_target_dep.d")).unwrap(), None);
        let written_dep = fs::read_to_string(emit_root.join("thin_target_dep.d")).unwrap();
        assert!(written_dep.contains(&format!("{}/libthin_target_dep.rlib", emit_root.display())));
        assert!(written_dep.contains(&format!("{}/lib.rs", src_root.display())));

        assert_eq!(dag_store.load(&rlib_digest).unwrap(), Some(direct_deps.clone()));
        assert_eq!(dag_store.load(&rmeta_digest).unwrap(), Some(direct_deps));
        let rmeta_pair = dag_store
            .load_rmeta_pair(&rlib_digest)
            .unwrap()
            .expect("rmeta pair recorded");
        assert_eq!(rmeta_pair.digest, rmeta_digest);
        let rlib_pair = dag_store
            .load_rlib_pair(&rmeta_digest)
            .unwrap()
            .expect("rlib pair recorded");
        assert_eq!(rlib_pair.digest, rlib_digest);
    }

    #[tokio::test]
    async fn missing_stub_exits_nonzero_without_running_rustc() {
        let tmp = TempDir::new().unwrap();
        let coord_dir = tmp.path().join("coord");
        let client_dir = tmp.path().join("client");
        let proj_dir = tmp.path().join("proj");
        let deps_dir = proj_dir.join("deps");
        fs::create_dir_all(&deps_dir).unwrap();

        let coord_cfg = Config {
            data_dir: Some(coord_dir),
            ..Config::default()
        };
        let state = CoordinatorState::open(&coord_cfg).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let coord_url = format!("http://{}", listener.local_addr().unwrap());
        let coord_task = tokio::spawn(async move {
            let _ = serve_coordinator_on_listener(listener, Arc::clone(&state)).await;
        });

        // Create a paired .rlib + .rmeta stub whose digests are NOT in Coordinator CAS.
        let stub_path = deps_dir.join("libmissing_dep.rlib");
        let missing_bytes = b"not-in-coordinator-cas";
        let missing_digest = blake3::hash(missing_bytes).to_hex().to_string();
        write_stub_atomic(
            &stub_path,
            &StubMetadata {
                digest: missing_digest.clone(),
                size_bytes: missing_bytes.len() as u64,
                is_executable: false,
                artifact_kind: StubArtifactKind::Rlib,
                linked_glibc: None,
            },
        )
        .unwrap();

        let rmeta_stub_path = deps_dir.join("libmissing_dep.rmeta");
        let missing_rmeta_bytes = b"not-in-coordinator-cas-rmeta";
        let missing_rmeta_digest = blake3::hash(missing_rmeta_bytes).to_hex().to_string();
        write_stub_atomic(
            &rmeta_stub_path,
            &StubMetadata {
                digest: missing_rmeta_digest.clone(),
                size_bytes: missing_rmeta_bytes.len() as u64,
                is_executable: false,
                artifact_kind: StubArtifactKind::Rmeta,
                linked_glibc: None,
            },
        )
        .unwrap();

        // Use a sentinel rustc script to prove rustc is NEVER executed against the unhydrated stub.
        let marker = tmp.path().join("rustc_ran.marker");
        let fake_rustc = tmp.path().join("fake_rustc.sh");
        fs::write(
            &fake_rustc,
            format!("#!/bin/sh\necho RAN > \"{}\"\nexit 0\n", marker.display()),
        )
        .unwrap();
        let mut perms = fs::metadata(&fake_rustc).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&fake_rustc, perms).unwrap();

        fs::write(proj_dir.join("lib.rs"), "pub fn f() {}\n").unwrap();

        let mut cfg = Config {
            data_dir: Some(client_dir),
            ..Config::default()
        };
        cfg.client.coordinator_url = coord_url;
        cfg.client.thin_target = Some(true);

        let dag_store = DagStore::new(cfg.client_dag_dir());
        dag_store
            .record_rmeta_pair(&missing_digest, "libmissing_dep.rmeta", &missing_rmeta_digest)
            .unwrap();

        let env = base_test_env();
        let args = vec_args(&[
            "--crate-name",
            "local_consumer",
            "--crate-type",
            "rlib",
            "--test",
            "-L",
            &format!("dependency={}", deps_dir.display()),
            "--extern",
            &format!("missing_dep={}", stub_path.display()),
            "lib.rs",
        ]);

        let out = run_wrap_with_daemon(&cfg, &fake_rustc, &args, &proj_dir, &env, None)
            .await
            .unwrap();
        assert_ne!(out.exit_code, 0);
        let stderr_str = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr_str.contains("missing CAS stub"),
            "unexpected stderr: {stderr_str}"
        );
        assert!(
            stderr_str.contains(&stub_path.display().to_string()),
            "stderr should name stub path: {stderr_str}"
        );
        assert!(
            stderr_str.contains(&missing_digest),
            "stderr should name missing digest: {stderr_str}"
        );
        assert!(
            stderr_str.contains("removed 2 stale stub(s)"),
            "stderr should report batch cleanup of rlib + rmeta: {stderr_str}"
        );
        assert!(
            !stub_path.exists(),
            "evicted .rlib stub must be removed on disk in single pass"
        );
        assert!(
            !rmeta_stub_path.exists(),
            "paired .rmeta stub must be removed on disk in single pass"
        );
        assert!(
            !marker.exists(),
            "rustc must NOT be executed against an unhydrated stub"
        );

        coord_task.abort();
    }

    #[test]
    fn thin_target_overflow_gate_and_thin_client_hedge_policy() {
        const MIB: u64 = 1024 * 1024;
        const DEFAULT_CAP: u64 = 4 * MIB;

        // 1. thin_target_local_overflow = true, 2 MiB <= 4 MiB -> prefer_remote_queue = false.
        assert!(!should_prefer_remote_queue(true, true, 2 * MIB, DEFAULT_CAP));
        assert!(!should_prefer_remote_queue(true, true, DEFAULT_CAP, DEFAULT_CAP));
        assert!(!should_allow_speculative_hedge(
            false,
            20,
            true,
            true,
            2 * MIB,
            true,
            false
        ));

        // 2. thin_target_local_overflow = true, 5 MiB > 4 MiB -> prefer_remote_queue = true.
        assert!(should_prefer_remote_queue(true, true, 5 * MIB, DEFAULT_CAP));
        assert!(!should_allow_speculative_hedge(
            false,
            20,
            true,
            true,
            5 * MIB,
            true,
            false
        ));

        // 3. Thin-client mode (thin_target_local_overflow = false), 0 stub bytes ->
        //    prefer_remote_queue = true AND speculative hedge suppressed even on 0-extern leaf!
        assert!(should_prefer_remote_queue(true, false, 0, DEFAULT_CAP));
        assert!(!should_allow_speculative_hedge(
            false,
            20,
            true,
            false,
            0,
            false,
            false
        ));

        // 4. Control: thin ./target enabled with local overflow and 0-extern leaf allows hedging;
        //    thin ./target disabled sets prefer_remote_queue = false and allows hedging when delay > 0.
        assert!(!should_prefer_remote_queue(true, true, 0, DEFAULT_CAP));
        assert!(should_allow_speculative_hedge(
            false, 20, true, true, 0, false, false
        ));
        assert!(!should_prefer_remote_queue(false, false, 5 * MIB, DEFAULT_CAP));
        assert!(should_allow_speculative_hedge(
            false, 20, false, false, 0, false, false
        ));
        assert!(!should_allow_speculative_hedge(
            true, 20, false, true, 0, false, false
        ));
        assert!(!should_allow_speculative_hedge(
            false, 0, false, true, 0, false, false
        ));
        assert!(!should_allow_speculative_hedge(
            false, 20, true, true, 0, false, true
        ));
    }

    #[test]
    fn materialize_remote_outputs_records_proc_macro_linked_glibc_and_empty_dag() {
        let tmp = TempDir::new().unwrap();
        let src_root = tmp.path().join("src");
        let emit_root = tmp.path().join("emit");
        fs::create_dir_all(&src_root).unwrap();
        fs::create_dir_all(&emit_root).unwrap();

        let dag_store = DagStore::new(tmp.path().join("dag"));
        let so_bytes = b"\x7fELF-fake-proc-macro-so".to_vec();
        let so_digest = blake3::hash(&so_bytes).to_hex().to_string();

        let result = ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            outputs: vec![OutputFile {
                rel_path: "libmy_macro.so".to_string(),
                digest: so_digest.clone(),
                size_bytes: so_bytes.len() as u64,
                is_executable: true,
            }],
            linked_glibc: Some(GlibcVersion {
                major: 2,
                minor: 35,
            }),
            orig_compile_ms: 0,
            orig_worker_speed_score: 0.0,
            embeds_canonical_src_path: false,
            embeds_canonical_out_path: false,
        };

        let mapping = PathMapping {
            src_root,
            out_dir_root: None,
            emit_root: emit_root.clone(),
            dep_dirs: Vec::new(),
            native_dirs: Vec::new(),
            canonical_manifest_dir: None,
            canonical_ws_root: None,
            ws_manifest_host_path: None,
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
            emit_renames: Vec::new(),
        };
        let direct_deps = vec![DepEntry {
            filename: "libsyn.rlib".to_string(),
            digest: blake3::hash(b"syn").to_hex().to_string(),
            artifact_kind: ArtifactKind::Rlib,
        }];

        // 1. emit_stubs = true (thin ./target proc-macro): stub `.so` carries linked_glibc == (2, 35),
        //    DagStore records empty edges [] and `.glibc.json == (2, 35)`.
        let empty_blobs = HashMap::new();
        let empty_staged = HashMap::new();
        let out_stub = materialize_remote_outputs(
            &result,
            &empty_blobs,
            &empty_staged,
            &mapping,
            &HashMap::new(),
            &dag_store,
            &direct_deps,
            None,
            false,
            true,
            true,
            false,
            false,
            false,
            &[],
            None,
            None,
        )
        .unwrap_or_else(|_| panic!("stub proc-macro materialization should succeed"));
        assert_eq!(out_stub.exit_code, 0);

        let so_path = emit_root.join("libmy_macro.so");
        let stub_meta = read_stub_file(&so_path)
            .unwrap()
            .expect("proc-macro .so should be written as MRSTUB01 stub when emit_stubs=true");
        assert_eq!(stub_meta.digest, so_digest);
        assert_eq!(stub_meta.artifact_kind, StubArtifactKind::So);
        assert!(stub_meta.is_executable);
        assert_eq!(stub_meta.linked_glibc, Some((2, 35)));
        assert_eq!(dag_store.load(&so_digest).unwrap(), Some(Vec::new()));
        assert_eq!(dag_store.load_native_libs(&so_digest).unwrap(), Some(Vec::new()));
        assert_eq!(dag_store.load_linked_glibc(&so_digest).unwrap(), Some((2, 35)));

        // 2. emit_stubs = false (non-thin-target proc-macro): real `.so` written with mode 0o755,
        //    DagStore still records empty edges [] and `.glibc.json == (2, 35)`.
        let dag_store2 = DagStore::new(tmp.path().join("dag2"));
        let emit_root2 = tmp.path().join("emit2");
        fs::create_dir_all(&emit_root2).unwrap();
        let mapping2 = PathMapping {
            emit_root: emit_root2.clone(),
            ..mapping
        };
        let mut real_blobs = HashMap::new();
        real_blobs.insert(so_digest.clone(), so_bytes.clone());
        let out_real = materialize_remote_outputs(
            &result,
            &real_blobs,
            &empty_staged,
            &mapping2,
            &HashMap::new(),
            &dag_store2,
            &direct_deps,
            None,
            false,
            false,
            true,
            false,
            false,
            false,
            &[],
            None,
            None,
        )
        .unwrap_or_else(|_| panic!("real proc-macro materialization should succeed"));
        assert_eq!(out_real.exit_code, 0);

        let so_path2 = emit_root2.join("libmy_macro.so");
        assert_eq!(read_stub_file(&so_path2).unwrap(), None);
        assert_eq!(fs::read(&so_path2).unwrap(), so_bytes);
        assert_eq!(
            fs::metadata(&so_path2).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(dag_store2.load(&so_digest).unwrap(), Some(Vec::new()));
        assert_eq!(
            dag_store2.load_linked_glibc(&so_digest).unwrap(),
            Some((2, 35))
        );
    }

    #[test]
    fn materialize_remote_outputs_writes_real_executable_bin_with_emit_stubs_false() {
        let tmp = TempDir::new().unwrap();
        let src_root = tmp.path().join("src");
        let emit_root = tmp.path().join("emit");
        fs::create_dir_all(&src_root).unwrap();
        fs::create_dir_all(&emit_root).unwrap();

        let dag_store = DagStore::new(tmp.path().join("dag"));
        let bin_bytes = b"\x7fELF-fake-linked-bin".to_vec();
        let bin_digest = blake3::hash(&bin_bytes).to_hex().to_string();

        let result = ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            outputs: vec![OutputFile {
                rel_path: "my_app".to_string(),
                digest: bin_digest.clone(),
                size_bytes: bin_bytes.len() as u64,
                is_executable: true,
            }],
            linked_glibc: Some(GlibcVersion {
                major: 2,
                minor: 35,
            }),
            orig_compile_ms: 0,
            orig_worker_speed_score: 0.0,
            embeds_canonical_src_path: false,
            embeds_canonical_out_path: false,
        };

        let mut output_blobs = HashMap::new();
        output_blobs.insert(bin_digest, bin_bytes.clone());

        let mapping = PathMapping {
            src_root,
            out_dir_root: None,
            emit_root: emit_root.clone(),
            dep_dirs: Vec::new(),
            native_dirs: Vec::new(),
            canonical_manifest_dir: None,
            canonical_ws_root: None,
            ws_manifest_host_path: None,
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
            emit_renames: Vec::new(),
        };

        let empty_staged = HashMap::new();
        let out = materialize_remote_outputs(
            &result,
            &output_blobs,
            &empty_staged,
            &mapping,
            &HashMap::new(),
            &dag_store,
            &[],
            None,
            false,
            false,
            false,
            false,
            false,
            false,
            &[],
            None,
            None,
        )
        .unwrap_or_else(|_| panic!("bin materialization should succeed"));
        assert_eq!(out.exit_code, 0);

        let bin_path = emit_root.join("my_app");
        assert_eq!(read_stub_file(&bin_path).unwrap(), None);
        assert_eq!(fs::read(&bin_path).unwrap(), bin_bytes);
        assert_eq!(
            fs::metadata(&bin_path).unwrap().permissions().mode() & 0o777,
            0o755
        );
    }

    #[test]
    fn select_remote_link_mode_artifact_aware_precedence() {
        let linux_target = "x86_64-unknown-linux-gnu";
        let darwin_target = "aarch64-apple-darwin";
        let windows_target = "x86_64-pc-windows-msvc";
        let client_glibc = Some(GlibcVersion {
            major: 2,
            minor: 35,
        });
        let older_or_equal_caps = ClusterCapabilities {
            has_tree_bundle_worker: true,
            supports_crates_io_fetch: false,
            has_native_linking_worker: true,
            has_sysroot_lld_worker: true,
            has_darwin_lld_worker: false,
            has_msvc_lld_worker: false,
            has_darwin_dsymutil_worker: false,
            min_native_linking_glibc: Some((2, 35)),
            has_manifest_dir_mount_worker: false,
            has_out_dir_mount_worker: false,
            has_workspace_layout_worker: false,
            has_ws_manifest_worker: false,
            has_ws_extra_files_worker: false,
            has_real_ws_manifest_worker: false,
            has_self_contained_linking_worker: false,
            has_clippy_worker: false,
            has_rustdoc_worker: false,
            has_auto_install_worker: false,
            has_bundled_rust_lld_worker: false,
            has_dtlto_leader_worker: false,
            has_dtlto_clang_backend_worker: false,
            dtlto_leader_targets: Vec::new(),
            dtlto_peer_targets: Vec::new(),
            supports_client_dtlto: false,
        };
        let newer_worker_caps = ClusterCapabilities {
            min_native_linking_glibc: Some((2, 39)),
            ..older_or_equal_caps.clone()
        };
        let no_lld_caps = ClusterCapabilities {
            has_sysroot_lld_worker: false,
            ..older_or_equal_caps.clone()
        };
        let no_bundle_caps = ClusterCapabilities {
            has_tree_bundle_worker: false,
            ..older_or_equal_caps.clone()
        };
        let no_native_caps = ClusterCapabilities {
            has_native_linking_worker: false,
            min_native_linking_glibc: None,
            ..older_or_equal_caps.clone()
        };
        let unknown_native_glibc_caps = ClusterCapabilities {
            has_native_linking_worker: true,
            min_native_linking_glibc: None,
            ..older_or_equal_caps.clone()
        };
        let strictly_older_worker_caps = ClusterCapabilities {
            min_native_linking_glibc: Some((2, 31)),
            ..older_or_equal_caps.clone()
        };
        let darwin_lld_caps = ClusterCapabilities {
            has_darwin_lld_worker: true,
            ..older_or_equal_caps.clone()
        };
        let msvc_lld_caps = ClusterCapabilities {
            has_msvc_lld_worker: true,
            ..older_or_equal_caps.clone()
        };

        // 1. bin / --test (`is_proc_macro == false`): prefers CLIENT_VIRTUAL_SYSROOT whenever
        //    sysroot_compatible, even if an equal/older-glibc WORKER_NATIVE_LIBC worker exists.
        assert_eq!(
            select_remote_link_mode(false, linux_target, client_glibc, &older_or_equal_caps, true, false, false),
            Some(LinkMode::ClientVirtualSysroot)
        );
        assert_eq!(
            select_remote_link_mode(false, linux_target, client_glibc, &newer_worker_caps, true, false, false),
            Some(LinkMode::ClientVirtualSysroot)
        );
        assert_eq!(
            select_remote_link_mode(false, linux_target, client_glibc, &no_native_caps, true, false, false),
            Some(LinkMode::ClientVirtualSysroot)
        );

        // Falls back from CLIENT_VIRTUAL_SYSROOT to WORKER_NATIVE_LIBC for bin/--test when
        // sysroot is unavailable or lld/bundles are unsupported, iff worker_glibc <= client_glibc
        // AND requires_virtual_sysroot == false.
        assert_eq!(
            select_remote_link_mode(false, linux_target, client_glibc, &older_or_equal_caps, false, false, false),
            Some(LinkMode::WorkerNativeLibc)
        );
        assert_eq!(
            select_remote_link_mode(false, linux_target, client_glibc, &no_lld_caps, true, false, false),
            Some(LinkMode::WorkerNativeLibc)
        );
        assert_eq!(
            select_remote_link_mode(false, linux_target, client_glibc, &no_bundle_caps, true, false, false),
            Some(LinkMode::WorkerNativeLibc)
        );
        // Newer worker + no sysroot/lld -> None (local fallback).
        assert_eq!(
            select_remote_link_mode(false, linux_target, client_glibc, &newer_worker_caps, false, false, false),
            None
        );
        assert_eq!(
            select_remote_link_mode(
                false,
                linux_target,
                client_glibc,
                &ClusterCapabilities {
                    has_sysroot_lld_worker: false,
                    ..newer_worker_caps.clone()
                },
                true,
                false,
                false,
            ),
            None
        );

        // 2. proc-macro (`is_proc_macro == true`): prefers WORKER_NATIVE_LIBC when
        //    min_native_linking_glibc <= client_glibc, even if sysroot_lld + base_sysroot exist
        //    (when requires_virtual_sysroot == false).
        assert_eq!(
            select_remote_link_mode(true, linux_target, client_glibc, &older_or_equal_caps, true, false, false),
            Some(LinkMode::WorkerNativeLibc)
        );
        assert_eq!(
            select_remote_link_mode(true, linux_target, client_glibc, &older_or_equal_caps, false, false, false),
            Some(LinkMode::WorkerNativeLibc)
        );
        assert_eq!(
            select_remote_link_mode(true, linux_target, client_glibc, &no_lld_caps, false, false, false),
            Some(LinkMode::WorkerNativeLibc)
        );

        // proc-macro falls back to CLIENT_VIRTUAL_SYSROOT when only newer-glibc workers exist
        // (or no native-linking workers exist) and sysroot_compatible is true.
        assert_eq!(
            select_remote_link_mode(true, linux_target, client_glibc, &newer_worker_caps, true, false, false),
            Some(LinkMode::ClientVirtualSysroot)
        );
        assert_eq!(
            select_remote_link_mode(true, linux_target, client_glibc, &no_native_caps, true, false, false),
            Some(LinkMode::ClientVirtualSysroot)
        );

        // proc-macro returns None when neither native_compatible nor sysroot_compatible holds.
        assert_eq!(
            select_remote_link_mode(true, linux_target, client_glibc, &newer_worker_caps, false, false, false),
            None
        );
        assert_eq!(
            select_remote_link_mode(true, linux_target, client_glibc, &no_native_caps, false, false, false),
            None
        );
        assert_eq!(
            select_remote_link_mode(
                true,
                linux_target,
                client_glibc,
                &ClusterCapabilities {
                    has_sysroot_lld_worker: false,
                    ..newer_worker_caps.clone()
                },
                true,
                false,
                false,
            ),
            None
        );
        assert_eq!(
            select_remote_link_mode(true, linux_target, client_glibc, &ClusterCapabilities::default(), true, false, false),
            None
        );

        // Native-linking worker with unknown glibc (`min_native_linking_glibc: None`) is treated as
        // incompatible for native linking and falls back to ClientVirtualSysroot / None.
        assert_eq!(
            select_remote_link_mode(true, linux_target, client_glibc, &unknown_native_glibc_caps, true, false, false),
            Some(LinkMode::ClientVirtualSysroot)
        );
        assert_eq!(
            select_remote_link_mode(true, linux_target, client_glibc, &unknown_native_glibc_caps, false, false, false),
            None
        );
        assert_eq!(
            select_remote_link_mode(false, linux_target, client_glibc, &unknown_native_glibc_caps, true, false, false),
            Some(LinkMode::ClientVirtualSysroot)
        );
        assert_eq!(
            select_remote_link_mode(false, linux_target, client_glibc, &unknown_native_glibc_caps, false, false, false),
            None
        );

        // Strictly older worker glibc (2.31 < 2.35): proc-macro picks WorkerNativeLibc, bin picks ClientVirtualSysroot.
        assert_eq!(
            select_remote_link_mode(true, linux_target, client_glibc, &strictly_older_worker_caps, true, false, false),
            Some(LinkMode::WorkerNativeLibc)
        );
        assert_eq!(
            select_remote_link_mode(false, linux_target, client_glibc, &strictly_older_worker_caps, true, false, false),
            Some(LinkMode::ClientVirtualSysroot)
        );

        // 3. When requires_virtual_sysroot == true, NEVER selects WorkerNativeLibc for either
        //    bin/--test or proc-macro!
        assert_eq!(
            select_remote_link_mode(false, linux_target, client_glibc, &older_or_equal_caps, true, true, false),
            Some(LinkMode::ClientVirtualSysroot)
        );
        assert_eq!(
            select_remote_link_mode(false, linux_target, client_glibc, &older_or_equal_caps, false, true, false),
            None
        );
        assert_eq!(
            select_remote_link_mode(false, linux_target, client_glibc, &no_lld_caps, true, true, false),
            None
        );
        assert_eq!(
            select_remote_link_mode(false, linux_target, client_glibc, &no_bundle_caps, true, true, false),
            None
        );
        assert_eq!(
            select_remote_link_mode(true, linux_target, client_glibc, &older_or_equal_caps, true, true, false),
            Some(LinkMode::ClientVirtualSysroot)
        );
        assert_eq!(
            select_remote_link_mode(true, linux_target, client_glibc, &older_or_equal_caps, false, true, false),
            None
        );
        assert_eq!(
            select_remote_link_mode(true, linux_target, client_glibc, &strictly_older_worker_caps, true, true, false),
            Some(LinkMode::ClientVirtualSysroot)
        );
        assert_eq!(
            select_remote_link_mode(true, linux_target, client_glibc, &no_lld_caps, true, true, false),
            None
        );

        // 4. Lazy base sysroot preparation gate: zero synthesis cost for proc-macros when
        //    native linking is already compatible (unless requires_virtual_sysroot == true),
        //    or when sysroot_lld/tree_bundles are missing.
        assert!(should_prepare_base_sysroot(
            false,
            linux_target,
            client_glibc,
            &older_or_equal_caps,
            false,
            false
        ));
        assert!(should_prepare_base_sysroot(
            false,
            linux_target,
            client_glibc,
            &newer_worker_caps,
            false,
            false
        ));
        assert!(!should_prepare_base_sysroot(
            false,
            linux_target,
            client_glibc,
            &no_lld_caps,
            false,
            false
        ));
        assert!(!should_prepare_base_sysroot(
            false,
            linux_target,
            client_glibc,
            &no_bundle_caps,
            false,
            false
        ));
        assert!(!should_prepare_base_sysroot(
            true,
            linux_target,
            client_glibc,
            &older_or_equal_caps,
            false,
            false
        ));
        assert!(should_prepare_base_sysroot(
            true,
            linux_target,
            client_glibc,
            &older_or_equal_caps,
            true,
            false
        ));
        assert!(!should_prepare_base_sysroot(
            true,
            linux_target,
            client_glibc,
            &no_lld_caps,
            true,
            false
        ));
        assert!(!should_prepare_base_sysroot(
            false,
            linux_target,
            client_glibc,
            &no_bundle_caps,
            true,
            false
        ));
        assert!(should_prepare_base_sysroot(
            true,
            linux_target,
            client_glibc,
            &newer_worker_caps,
            false,
            false
        ));
        assert!(should_prepare_base_sysroot(
            true,
            linux_target,
            client_glibc,
            &no_native_caps,
            false,
            false
        ));
        assert!(!should_prepare_base_sysroot(
            true,
            linux_target,
            client_glibc,
            &ClusterCapabilities {
                has_sysroot_lld_worker: false,
                ..newer_worker_caps.clone()
            },
            false,
            false,
        ));

        // 5. Darwin target with client_glibc = None: uses has_darwin_lld_worker, rejects proc-macro,
        //    and Linux target fails closed when client_glibc = None.
        assert!(!should_prepare_base_sysroot(
            false,
            darwin_target,
            None,
            &older_or_equal_caps,
            false,
            false
        ));
        assert!(should_prepare_base_sysroot(
            false,
            darwin_target,
            None,
            &darwin_lld_caps,
            false,
            false
        ));
        assert!(!should_prepare_base_sysroot(
            true,
            darwin_target,
            None,
            &darwin_lld_caps,
            true,
            false
        ));
        assert_eq!(
            select_remote_link_mode(false, darwin_target, None, &darwin_lld_caps, true, false, false),
            Some(LinkMode::ClientVirtualSysroot)
        );
        assert_eq!(
            select_remote_link_mode(false, darwin_target, None, &older_or_equal_caps, true, false, false),
            None
        );
        assert_eq!(
            select_remote_link_mode(true, darwin_target, None, &darwin_lld_caps, true, false, false),
            None
        );
        assert!(!should_prepare_base_sysroot(
            false,
            linux_target,
            None,
            &older_or_equal_caps,
            false,
            false
        ));
        assert_eq!(
            select_remote_link_mode(false, linux_target, None, &older_or_equal_caps, true, false, false),
            None
        );

        // 5b. Windows MSVC target with client_glibc = None: uses has_msvc_lld_worker, rejects proc-macro.
        assert!(!should_prepare_base_sysroot(
            false,
            windows_target,
            None,
            &older_or_equal_caps,
            false,
            false
        ));
        assert!(should_prepare_base_sysroot(
            false,
            windows_target,
            None,
            &msvc_lld_caps,
            false,
            false
        ));
        assert!(!should_prepare_base_sysroot(
            true,
            windows_target,
            None,
            &msvc_lld_caps,
            true,
            false
        ));
        assert_eq!(
            select_remote_link_mode(false, windows_target, None, &msvc_lld_caps, true, false, false),
            Some(LinkMode::ClientVirtualSysroot)
        );
        assert_eq!(
            select_remote_link_mode(false, windows_target, None, &older_or_equal_caps, true, false, false),
            None
        );
        assert_eq!(
            select_remote_link_mode(true, windows_target, None, &msvc_lld_caps, true, false, false),
            None
        );

        // 6. Self-contained wasm32-unknown-unknown: never prepares base sysroot, selects
        //    LinkMode::SelfContained iff !is_proc_macro && !requires_virtual_sysroot &&
        //    has_self_contained_linking_worker.
        let wasm_target = "wasm32-unknown-unknown";
        let self_contained_caps = ClusterCapabilities {
            has_self_contained_linking_worker: true,
            ..ClusterCapabilities::default()
        };
        assert!(!should_prepare_base_sysroot(
            false,
            wasm_target,
            None,
            &self_contained_caps,
            false,
            false
        ));
        assert!(!should_prepare_base_sysroot(
            false,
            wasm_target,
            client_glibc,
            &self_contained_caps,
            false,
            false
        ));
        assert_eq!(
            select_remote_link_mode(false, wasm_target, None, &self_contained_caps, false, false, false),
            Some(LinkMode::SelfContained)
        );
        assert_eq!(
            select_remote_link_mode(false, wasm_target, None, &older_or_equal_caps, false, false, false),
            None
        );
        assert_eq!(
            select_remote_link_mode(false, wasm_target, None, &self_contained_caps, false, true, false),
            None
        );
        assert_eq!(
            select_remote_link_mode(true, wasm_target, None, &self_contained_caps, false, false, false),
            None
        );
    }

    #[test]
    fn select_remote_link_mode_opt_optimistic_on_unknown_and_respects_external_sysroot() {
        let linux_target = "x86_64-unknown-linux-gnu";
        let darwin_target = "aarch64-apple-darwin";
        let client_glibc = Some(GlibcVersion {
            major: 2,
            minor: 35,
        });

        // Unknown capabilities (None) optimistically prepare base sysroot regardless of
        // is_proc_macro or requires_virtual_sysroot.
        assert!(should_prepare_base_sysroot_opt(
            false,
            linux_target,
            client_glibc,
            None,
            false,
            false
        ));
        assert!(should_prepare_base_sysroot_opt(
            false,
            linux_target,
            client_glibc,
            None,
            true,
            false
        ));
        assert!(should_prepare_base_sysroot_opt(
            true,
            linux_target,
            client_glibc,
            None,
            false,
            false
        ));
        assert!(should_prepare_base_sysroot_opt(
            true,
            linux_target,
            client_glibc,
            None,
            true,
            false
        ));

        // Unknown capabilities (None): ClientVirtualSysroot when base sysroot is ready;
        // WorkerNativeLibc when base sysroot is missing and !requires_virtual_sysroot;
        // None when base sysroot is missing and requires_virtual_sysroot.
        assert_eq!(
            select_remote_link_mode_opt(false, linux_target, client_glibc, None, true, false, false),
            Some(LinkMode::ClientVirtualSysroot)
        );
        assert_eq!(
            select_remote_link_mode_opt(false, linux_target, client_glibc, None, true, true, false),
            Some(LinkMode::ClientVirtualSysroot)
        );
        assert_eq!(
            select_remote_link_mode_opt(true, linux_target, client_glibc, None, true, false, false),
            Some(LinkMode::ClientVirtualSysroot)
        );
        assert_eq!(
            select_remote_link_mode_opt(false, linux_target, client_glibc, None, false, false, false),
            Some(LinkMode::WorkerNativeLibc)
        );
        assert_eq!(
            select_remote_link_mode_opt(true, linux_target, client_glibc, None, false, false, false),
            Some(LinkMode::WorkerNativeLibc)
        );
        assert_eq!(
            select_remote_link_mode_opt(false, linux_target, client_glibc, None, false, true, false),
            None
        );
        assert_eq!(
            select_remote_link_mode_opt(true, linux_target, client_glibc, None, false, true, false),
            None
        );

        // Darwin with unknown capabilities (None): prepares non-proc-macro sysroot, never selects WorkerNativeLibc.
        assert!(should_prepare_base_sysroot_opt(
            false,
            darwin_target,
            None,
            None,
            false,
            false
        ));
        assert!(!should_prepare_base_sysroot_opt(
            true,
            darwin_target,
            None,
            None,
            false,
            false
        ));
        assert_eq!(
            select_remote_link_mode_opt(false, darwin_target, None, None, true, false, false),
            Some(LinkMode::ClientVirtualSysroot)
        );
        assert_eq!(
            select_remote_link_mode_opt(false, darwin_target, None, None, false, false, false),
            None
        );
        assert_eq!(
            select_remote_link_mode_opt(true, darwin_target, None, None, true, false, false),
            None
        );

        // Windows MSVC with unknown capabilities (None): prepares non-proc-macro sysroot, never selects WorkerNativeLibc.
        let windows_target = "x86_64-pc-windows-msvc";
        assert!(should_prepare_base_sysroot_opt(
            false,
            windows_target,
            None,
            None,
            false,
            false
        ));
        assert!(!should_prepare_base_sysroot_opt(
            true,
            windows_target,
            None,
            None,
            false,
            false
        ));
        assert_eq!(
            select_remote_link_mode_opt(false, windows_target, None, None, true, false, false),
            Some(LinkMode::ClientVirtualSysroot)
        );
        assert_eq!(
            select_remote_link_mode_opt(false, windows_target, None, None, false, false, false),
            None
        );
        assert_eq!(
            select_remote_link_mode_opt(true, windows_target, None, None, true, false, false),
            None
        );

        // Known capabilities (Some(default)) still return None / false conservatively.
        let empty_caps = ClusterCapabilities::default();
        assert!(!should_prepare_base_sysroot_opt(
            false,
            linux_target,
            client_glibc,
            Some(&empty_caps),
            false,
            false
        ));
        assert_eq!(
            select_remote_link_mode_opt(false, linux_target, client_glibc, Some(&empty_caps), true, false, false),
            None
        );

        // Self-contained wasm32-unknown-unknown with unknown capabilities (None): never prepares
        // base sysroot, optimistically selects LinkMode::SelfContained iff !is_proc_macro &&
        // !requires_virtual_sysroot.
        let wasm_target = "wasm32-unknown-unknown";
        assert!(!should_prepare_base_sysroot_opt(
            false,
            wasm_target,
            None,
            None,
            false,
            false
        ));
        assert_eq!(
            select_remote_link_mode_opt(false, wasm_target, None, None, false, false, false),
            Some(LinkMode::SelfContained)
        );
        assert_eq!(
            select_remote_link_mode_opt(false, wasm_target, None, None, false, true, false),
            None
        );
        assert_eq!(
            select_remote_link_mode_opt(true, wasm_target, None, None, false, false, false),
            None
        );
        assert_eq!(
            select_remote_link_mode_opt(false, wasm_target, None, Some(&empty_caps), false, false, false),
            None
        );
    }

    #[test]
    fn proactive_external_libs_and_missing_lib_token_mapping() {
        let tmp = TempDir::new().unwrap();
        let in_target_dir = tmp.path().join("out");
        fs::create_dir_all(&in_target_dir).unwrap();
        fs::write(in_target_dir.join("liblocalstat.a"), b"fake archive").unwrap();

        let cli_libs = vec![
            NativeLibSpec {
                kind: NativeLibKind::Dylib,
                name: "m".to_string(),
                verbatim: false,
                bundle: true,
            },
            NativeLibSpec {
                kind: NativeLibKind::Static,
                name: "localstat".to_string(),
                verbatim: false,
                bundle: true,
            },
        ];
        let dag_libs = vec![
            NativeLibSpec {
                kind: NativeLibKind::Dylib,
                name: "m".to_string(),
                verbatim: false,
                bundle: true,
            },
            NativeLibSpec {
                kind: NativeLibKind::Dylib,
                name: "extver".to_string(),
                verbatim: false,
                bundle: true,
            },
            NativeLibSpec {
                kind: NativeLibKind::Static,
                name: "extstat".to_string(),
                verbatim: false,
                bundle: false,
            },
        ];
        let proactive = build_proactive_external_lib_requests(&cli_libs, &dag_libs);
        assert_eq!(
            proactive,
            vec![
                ExternalLibRequest {
                    kind: ExternalLibKind::Dylib,
                    name: "m".to_string(),
                    verbatim: false,
                },
                ExternalLibRequest {
                    kind: ExternalLibKind::Static,
                    name: "localstat".to_string(),
                    verbatim: false,
                },
                ExternalLibRequest {
                    kind: ExternalLibKind::Dylib,
                    name: "extver".to_string(),
                    verbatim: false,
                },
                ExternalLibRequest {
                    kind: ExternalLibKind::Static,
                    name: "extstat".to_string(),
                    verbatim: false,
                },
            ]
        );

        let base_classified = ClassifiedRemote {
            input_rs_abs: tmp.path().join("src/lib.rs"),
            input_rs_arg_idx: 0,
            input_rs_is_relative: true,
            client_out_dir: tmp.path().join("target/debug"),
            derived_target_root: None,
            cargo_target_dir: None,
            target_triple: None,
            crate_name: None,
            opt_level: "0".to_string(),
            split_debuginfo: None,
            is_metadata_only: false,
            is_proc_macro_crate: false,
            crate_time_kind: crate::client::classify::CrateTimeKind::Bin,
            remote_link_kind: RemoteLinkKind::Bin,
            json_artifacts_requested: false,
            direct_externs: Vec::new(),
            dep_search_dirs: Vec::new(),
            native_search_dirs: vec![SearchDir {
                path: in_target_dir,
                idx: 0,
            }],
            verbatim_static_files: Vec::new(),
            cli_native_libs: Vec::new(),
            external_native_search_dirs: Vec::new(),
            external_framework_search_dirs: Vec::new(),
            requires_external_native_linking: false,
            has_user_src_remap: false,
            has_any_user_remap_prefix: false,
            debuginfo_enabled: false,
            linker_plugin_lto: false,
            transparent_thinlto_eligible_args: false,
            extra_filename: None,
            normalized_args: Vec::new(),
        };

        // Standard OS runtime dylib + in-target static archive -> (false, false).
        assert_eq!(
            compute_needs_external_sysroot(
                &base_classified,
                &proactive[..2],
                "x86_64-unknown-linux-gnu",
            ),
            (false, false)
        );
        // Transitive external static archive not in native_search_dirs -> (true, false) even for proc-macro!
        let pm_classified = ClassifiedRemote {
            is_proc_macro_crate: true,
            remote_link_kind: RemoteLinkKind::ProcMacro,
            ..base_classified.clone()
        };
        assert_eq!(
            compute_needs_external_sysroot(
                &pm_classified,
                &proactive[3..4],
                "x86_64-unknown-linux-gnu",
            ),
            (true, false)
        );
        // Transitive external dylib -> (true, false) for bin, (true, true) for proc-macro.
        assert_eq!(
            compute_needs_external_sysroot(
                &base_classified,
                &proactive[2..3],
                "x86_64-unknown-linux-gnu",
            ),
            (true, false)
        );
        assert_eq!(
            compute_needs_external_sysroot(
                &pm_classified,
                &proactive[2..3],
                "x86_64-unknown-linux-gnu",
            ),
            (true, true)
        );
        // Verbatim dylib even named "c" -> (true, true) on proc-macro.
        let verbatim_c = vec![ExternalLibRequest {
            kind: ExternalLibKind::Dylib,
            name: "c".to_string(),
            verbatim: true,
        }];
        assert_eq!(
            compute_needs_external_sysroot(
                &pm_classified,
                &verbatim_c,
                "x86_64-unknown-linux-gnu",
            ),
            (true, true)
        );
        // requires_external_native_linking alone -> (true, false).
        let ext_flag_classified = ClassifiedRemote {
            requires_external_native_linking: true,
            ..base_classified
        };
        assert_eq!(
            compute_needs_external_sysroot(
                &ext_flag_classified,
                &[],
                "x86_64-unknown-linux-gnu",
            ),
            (true, false)
        );

        // missing_lib_token_to_request + deduplicating merge_reactive_lib_requests.
        assert_eq!(
            missing_lib_token_to_request("ssl"),
            ExternalLibRequest {
                kind: ExternalLibKind::AnyHint,
                name: "ssl".to_string(),
                verbatim: false,
            }
        );
        assert_eq!(
            missing_lib_token_to_request(":libcrypto.so.3"),
            ExternalLibRequest {
                kind: ExternalLibKind::AnyHint,
                name: "libcrypto.so.3".to_string(),
                verbatim: true,
            }
        );
        let mut merged = Vec::new();
        assert!(merge_reactive_lib_requests(
            &mut merged,
            &["ssl".to_string(), ":libcrypto.so.3".to_string()]
        ));
        assert!(!merge_reactive_lib_requests(
            &mut merged,
            &["ssl".to_string()]
        ));
        assert_eq!(merged.len(), 2);

        // DAG native_libs recording via maybe_record_local_json_artifact:
        // static:+bundle is skipped on .rlib, while static:-bundle and dylib are preserved.
        let dag_store = DagStore::new(tmp.path().join("dag"));
        let rlib_path = tmp.path().join("libfoo.rlib");
        fs::write(&rlib_path, b"fake-rlib").unwrap();
        let rlib_digest = DagStore::hash_file(&rlib_path).unwrap();
        let json_line = format!(
            r#"{{"$message_type":"artifact","artifact":"{}","emit":"link"}}"#,
            rlib_path.display()
        );
        let cli_libs_for_dag = vec![
            NativeLibSpec {
                kind: NativeLibKind::Static,
                name: "bundled".to_string(),
                verbatim: false,
                bundle: true,
            },
            NativeLibSpec {
                kind: NativeLibKind::Static,
                name: "unbundled".to_string(),
                verbatim: false,
                bundle: false,
            },
            NativeLibSpec {
                kind: NativeLibKind::Dylib,
                name: "extver".to_string(),
                verbatim: false,
                bundle: true,
            },
        ];
        maybe_record_local_json_artifact(
            json_line.as_bytes(),
            tmp.path(),
            &dag_store,
            &[],
            None,
            &cli_libs_for_dag,
            false,
        );
        assert_eq!(
            dag_store.load_native_libs(&rlib_digest).unwrap(),
            Some(cli_libs_for_dag[1..].to_vec())
        );
    }

    #[test]
    fn maybe_record_local_json_artifact_tightens_so_linked_glibc_from_elf_verneed() {
        let tmp = TempDir::new().unwrap();
        let dag_store = DagStore::new(tmp.path().join("dag"));

        // 1. ELF64 .so with GLIBC_2.35 tightens local_glibc (2, 43) -> (2, 35).
        let so_235_path = tmp.path().join("libpm_235.so");
        let so_235_bytes = crate::elf::build_test_elf64_with_verneed(
            &["libc.so.6"],
            &[("libc.so.6", &["GLIBC_2.35"])],
        );
        fs::write(&so_235_path, &so_235_bytes).unwrap();
        let so_235_digest = DagStore::hash_file(&so_235_path).unwrap();
        let json_235 = serde_json::json!({
            "$message_type": "artifact",
            "artifact": so_235_path,
            "emit": "link",
        })
        .to_string();
        maybe_record_local_json_artifact(
            json_235.as_bytes(),
            tmp.path(),
            &dag_store,
            &[],
            Some((2, 43)),
            &[],
            true,
        );
        assert_eq!(
            dag_store.load_linked_glibc(&so_235_digest).unwrap(),
            Some((2, 35))
        );

        // 2. ELF64 .so with GLIBC_PRIVATE fails closed to local_glibc (2, 43).
        let so_priv_path = tmp.path().join("libpm_priv.so");
        let so_priv_bytes = crate::elf::build_test_elf64_with_verneed(
            &["libc.so.6"],
            &[("libc.so.6", &["GLIBC_2.35", "GLIBC_PRIVATE"])],
        );
        fs::write(&so_priv_path, &so_priv_bytes).unwrap();
        let so_priv_digest = DagStore::hash_file(&so_priv_path).unwrap();
        let json_priv = serde_json::json!({
            "$message_type": "artifact",
            "artifact": so_priv_path,
            "emit": "link",
        })
        .to_string();
        maybe_record_local_json_artifact(
            json_priv.as_bytes(),
            tmp.path(),
            &dag_store,
            &[],
            Some((2, 43)),
            &[],
            true,
        );
        assert_eq!(
            dag_store.load_linked_glibc(&so_priv_digest).unwrap(),
            Some((2, 43))
        );
    }

    fn build_test_elf64_so(needed: &[&str]) -> Vec<u8> {
        let mut strtab = vec![0u8];
        let mut name_offs = Vec::with_capacity(needed.len());
        for name in needed {
            name_offs.push(strtab.len() as u64);
            strtab.extend_from_slice(name.as_bytes());
            strtab.push(0);
        }

        let ehdr_size = 64usize;
        let phdr_size = 56usize;
        let phnum = 2usize;
        let ph_off = ehdr_size;
        let strtab_off = ph_off + phnum * phdr_size;
        let dyn_entries = name_offs.len() + 3; // DT_STRTAB, DT_STRSZ, DT_NEEDED..., DT_NULL
        let dyn_off = strtab_off + strtab.len();
        let dyn_size = dyn_entries * 16;
        let total_len = dyn_off + dyn_size;

        let load_vaddr = 0x40_0000u64;
        let strtab_vaddr = load_vaddr + strtab_off as u64;

        let mut buf = vec![0u8; total_len];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELFCLASS64
        buf[5] = 1; // ELFDATA2LSB
        buf[6] = 1; // EV_CURRENT
        buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        buf[32..40].copy_from_slice(&(ph_off as u64).to_le_bytes());
        buf[54..56].copy_from_slice(&(phdr_size as u16).to_le_bytes());
        buf[56..58].copy_from_slice(&(phnum as u16).to_le_bytes());

        // Phdr 0: PT_LOAD covering entire file
        buf[ph_off..ph_off + 4].copy_from_slice(&1u32.to_le_bytes());
        buf[ph_off + 4..ph_off + 8].copy_from_slice(&5u32.to_le_bytes());
        buf[ph_off + 16..ph_off + 24].copy_from_slice(&load_vaddr.to_le_bytes());
        buf[ph_off + 24..ph_off + 32].copy_from_slice(&load_vaddr.to_le_bytes());
        buf[ph_off + 32..ph_off + 40].copy_from_slice(&(total_len as u64).to_le_bytes());
        buf[ph_off + 40..ph_off + 48].copy_from_slice(&(total_len as u64).to_le_bytes());

        // Phdr 1: PT_DYNAMIC
        let ph1 = ph_off + phdr_size;
        buf[ph1..ph1 + 4].copy_from_slice(&2u32.to_le_bytes());
        buf[ph1 + 4..ph1 + 8].copy_from_slice(&6u32.to_le_bytes());
        buf[ph1 + 8..ph1 + 16].copy_from_slice(&(dyn_off as u64).to_le_bytes());
        buf[ph1 + 16..ph1 + 24].copy_from_slice(&(load_vaddr + dyn_off as u64).to_le_bytes());
        buf[ph1 + 24..ph1 + 32].copy_from_slice(&(load_vaddr + dyn_off as u64).to_le_bytes());
        buf[ph1 + 32..ph1 + 40].copy_from_slice(&(dyn_size as u64).to_le_bytes());
        buf[ph1 + 40..ph1 + 48].copy_from_slice(&(dyn_size as u64).to_le_bytes());

        buf[strtab_off..strtab_off + strtab.len()].copy_from_slice(&strtab);

        let mut cur = dyn_off;
        buf[cur..cur + 8].copy_from_slice(&5u64.to_le_bytes()); // DT_STRTAB
        buf[cur + 8..cur + 16].copy_from_slice(&strtab_vaddr.to_le_bytes());
        cur += 16;

        buf[cur..cur + 8].copy_from_slice(&10u64.to_le_bytes()); // DT_STRSZ
        buf[cur + 8..cur + 16].copy_from_slice(&(strtab.len() as u64).to_le_bytes());
        cur += 16;

        for noff in name_offs {
            buf[cur..cur + 8].copy_from_slice(&1u64.to_le_bytes()); // DT_NEEDED
            buf[cur + 8..cur + 16].copy_from_slice(&noff.to_le_bytes());
            cur += 16;
        }

        // DT_NULL already zeroed
        buf
    }

    #[test]
    fn has_non_portable_local_so_dep_detects_external_dt_needed() {
        let tmp = tempfile::tempdir().unwrap();
        let make_dep = |name: &str, is_so: bool, is_stub: bool, needed: &[&str]| {
            let path = tmp.path().join(name);
            fs::write(&path, build_test_elf64_so(needed)).unwrap();
            crate::client::dag::ResolvedDepFile {
                local_path: path,
                canonical_path: format!("/build/deps/{name}"),
                digest: format!("digest-{name}"),
                size_bytes: 0,
                is_executable: false,
                is_so,
                is_stub,
                linked_glibc: None,
            }
        };

        let portable_so = make_dep("libportable_pm.so", true, false, &["libc.so.6"]);
        assert!(!has_non_portable_local_so_dep(std::slice::from_ref(
            &portable_so
        )));

        // Stub .so files are skipped even if they carry external DT_NEEDED.
        let stub_so = make_dep("libstub_pm.so", true, true, &["libextver.so.1"]);
        assert!(!has_non_portable_local_so_dep(&[
            portable_so.clone(),
            stub_so.clone(),
        ]));

        // Local non-stub .so linking an external library triggers fallback.
        let external_so = make_dep(
            "libexternal_pm.so",
            true,
            false,
            &["libc.so.6", "libextver.so.1"],
        );
        assert!(has_non_portable_local_so_dep(&[
            portable_so,
            stub_so,
            external_so,
        ]));

        let make_raw_dep = |name: &str, bytes: &[u8]| {
            let path = tmp.path().join(name);
            fs::write(&path, bytes).unwrap();
            crate::client::dag::ResolvedDepFile {
                local_path: path,
                canonical_path: format!("/build/deps/{name}"),
                digest: format!("digest-{name}"),
                size_bytes: bytes.len() as u64,
                is_executable: false,
                is_so: true,
                is_stub: false,
                linked_glibc: None,
            }
        };

        // Non-ELF bytes are ignored rather than treated as non-portable.
        let non_elf = make_raw_dep("libnonelf_pm.so", b"not an elf");
        assert!(!has_non_portable_local_so_dep(&[non_elf]));

        // Truncated/corrupt ELF bytes trigger conservative local fallback.
        let truncated_elf = make_raw_dep("libtrunc_pm.so", b"\x7fELF\x02\x01\x01\x00");
        assert!(has_non_portable_local_so_dep(&[truncated_elf]));
    }

    #[test]
    fn materialize_remote_outputs_renames_staged_file_and_handles_duplicate_digest_modes() {
        let tmp = TempDir::new().unwrap();
        let src_root = tmp.path().join("src");
        let emit_root = tmp.path().join("emit");
        fs::create_dir_all(&src_root).unwrap();
        fs::create_dir_all(&emit_root).unwrap();
        let dag_store = DagStore::new(tmp.path().join("dag"));

        let single_bytes = b"single-staged-binary".to_vec();
        let single_digest = blake3::hash(&single_bytes).to_hex().to_string();
        let staged_single = emit_root.join(".mr-stage-1-single");
        fs::write(&staged_single, &single_bytes).unwrap();

        let dup_bytes = b"shared-duplicate-payload".to_vec();
        let dup_digest = blake3::hash(&dup_bytes).to_hex().to_string();
        let staged_dup = emit_root.join(".mr-stage-1-dup");
        fs::write(&staged_dup, &dup_bytes).unwrap();

        let dep_bytes = format!(
            "{}/emit/libfoo.rlib: {}/src/lib.rs\n# env-dep:FOO=bar\n",
            CANONICAL_PREFIX, CANONICAL_PREFIX
        )
        .into_bytes();
        let dep_digest = blake3::hash(&dep_bytes).to_hex().to_string();
        let staged_dep = emit_root.join(".mr-stage-1-dep");
        fs::write(&staged_dep, &dep_bytes).unwrap();

        let result = ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            outputs: vec![
                OutputFile {
                    rel_path: "my_bin".to_string(),
                    digest: single_digest.clone(),
                    size_bytes: single_bytes.len() as u64,
                    is_executable: true,
                },
                OutputFile {
                    rel_path: "dup_exec".to_string(),
                    digest: dup_digest.clone(),
                    size_bytes: dup_bytes.len() as u64,
                    is_executable: true,
                },
                OutputFile {
                    rel_path: "dup_nonexec".to_string(),
                    digest: dup_digest.clone(),
                    size_bytes: dup_bytes.len() as u64,
                    is_executable: false,
                },
                OutputFile {
                    rel_path: "libfoo.d".to_string(),
                    digest: dep_digest.clone(),
                    size_bytes: dep_bytes.len() as u64,
                    is_executable: false,
                },
            ],
            linked_glibc: None,
            orig_compile_ms: 0,
            orig_worker_speed_score: 0.0,
            embeds_canonical_src_path: false,
            embeds_canonical_out_path: false,
        };

        let mut staged_output_files = HashMap::new();
        staged_output_files.insert(single_digest, staged_single.clone());
        staged_output_files.insert(dup_digest, staged_dup.clone());
        staged_output_files.insert(dep_digest, staged_dep.clone());

        let mapping = PathMapping {
            src_root: src_root.clone(),
            out_dir_root: None,
            emit_root: emit_root.clone(),
            dep_dirs: Vec::new(),
            native_dirs: Vec::new(),
            canonical_manifest_dir: None,
            canonical_ws_root: None,
            ws_manifest_host_path: None,
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
            emit_renames: Vec::new(),
        };
        let mut client_env = HashMap::new();
        client_env.insert("FOO".to_string(), "bar".to_string());

        let out = materialize_remote_outputs(
            &result,
            &HashMap::new(),
            &staged_output_files,
            &mapping,
            &client_env,
            &dag_store,
            &[],
            None,
            false,
            false,
            false,
            false,
            false,
            false,
            &[],
            None,
            None,
        )
        .unwrap_or_else(|_| panic!("staged materialization should succeed"));
        assert_eq!(out.exit_code, 0);

        let bin_dest = emit_root.join("my_bin");
        assert_eq!(fs::read(&bin_dest).unwrap(), single_bytes);
        assert_eq!(
            fs::metadata(&bin_dest).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert!(
            !staged_single.exists(),
            "single-use staged file must be consumed by atomic rename"
        );

        let dup_exec_dest = emit_root.join("dup_exec");
        let dup_nonexec_dest = emit_root.join("dup_nonexec");
        assert_eq!(fs::read(&dup_exec_dest).unwrap(), dup_bytes);
        assert_eq!(fs::read(&dup_nonexec_dest).unwrap(), dup_bytes);
        assert_eq!(
            fs::metadata(&dup_exec_dest).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(
            fs::metadata(&dup_nonexec_dest).unwrap().permissions().mode() & 0o777,
            0o644
        );
        assert!(
            !staged_dup.exists(),
            "last duplicate-digest output consumes the staged file via rename"
        );

        let dep_written = fs::read_to_string(emit_root.join("libfoo.d")).unwrap();
        assert!(dep_written.contains(&format!("{}/libfoo.rlib", emit_root.display())));
        assert!(dep_written.contains(&format!("{}/lib.rs", src_root.display())));
    }

    #[test]
    fn materialize_remote_outputs_preserves_cas_pinned_file_without_renaming_or_chmod() {
        use std::os::unix::fs::MetadataExt;

        let tmp = TempDir::new().unwrap();
        let src_root = tmp.path().join("src");
        let emit_root = tmp.path().join("emit");
        let cas_dir = tmp.path().join("cas_blobs");
        fs::create_dir_all(&src_root).unwrap();
        fs::create_dir_all(&emit_root).unwrap();
        fs::create_dir_all(&cas_dir).unwrap();
        let dag_store = DagStore::new(tmp.path().join("dag"));

        let bin_bytes = b"cas-pinned-executable-payload".to_vec();
        let bin_digest = blake3::hash(&bin_bytes).to_hex().to_string();
        let cas_bin_path = cas_dir.join(format!("{bin_digest}.x"));
        fs::write(&cas_bin_path, &bin_bytes).unwrap();
        fs::set_permissions(&cas_bin_path, fs::Permissions::from_mode(0o555)).unwrap();
        let cas_bin_ino_before = fs::metadata(&cas_bin_path).unwrap().ino();

        let rlib_bytes = b"cas-pinned-rlib-payload".to_vec();
        let rlib_digest = blake3::hash(&rlib_bytes).to_hex().to_string();
        let cas_rlib_path = cas_dir.join(format!("{rlib_digest}.r"));
        fs::write(&cas_rlib_path, &rlib_bytes).unwrap();
        fs::set_permissions(&cas_rlib_path, fs::Permissions::from_mode(0o444)).unwrap();
        let cas_rlib_ino_before = fs::metadata(&cas_rlib_path).unwrap().ino();

        let result = ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            outputs: vec![
                OutputFile {
                    rel_path: "my_bin".to_string(),
                    digest: bin_digest.clone(),
                    size_bytes: bin_bytes.len() as u64,
                    is_executable: true,
                },
                OutputFile {
                    rel_path: "libfoo.rlib".to_string(),
                    digest: rlib_digest.clone(),
                    size_bytes: rlib_bytes.len() as u64,
                    is_executable: false,
                },
            ],
            linked_glibc: None,
            orig_compile_ms: 0,
            orig_worker_speed_score: 0.0,
            embeds_canonical_src_path: false,
            embeds_canonical_out_path: false,
        };

        let mut staged_output_files = HashMap::new();
        staged_output_files.insert(bin_digest.clone(), cas_bin_path.clone());
        staged_output_files.insert(rlib_digest.clone(), cas_rlib_path.clone());
        let mut cas_pinned_digests = HashSet::new();
        cas_pinned_digests.insert(bin_digest);
        cas_pinned_digests.insert(rlib_digest);

        let mapping = PathMapping {
            src_root: src_root.clone(),
            out_dir_root: None,
            emit_root: emit_root.clone(),
            dep_dirs: Vec::new(),
            native_dirs: Vec::new(),
            canonical_manifest_dir: None,
            canonical_ws_root: None,
            ws_manifest_host_path: None,
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
            emit_renames: Vec::new(),
        };

        let out = materialize_remote_outputs_with_cas_pins(
            &result,
            &HashMap::new(),
            &staged_output_files,
            &cas_pinned_digests,
            &mapping,
            &HashMap::new(),
            &dag_store,
            &[],
            None,
            false,
            false,
            None,
            false,
            false,
            false,
            false,
            &[],
            None,
            None,
        )
        .unwrap_or_else(|_| panic!("CAS-pinned materialization should succeed"));
        assert_eq!(out.exit_code, 0);

        let bin_dest = emit_root.join("my_bin");
        let rlib_dest = emit_root.join("libfoo.rlib");
        assert_eq!(fs::read(&bin_dest).unwrap(), bin_bytes);
        assert_eq!(fs::read(&rlib_dest).unwrap(), rlib_bytes);
        assert_eq!(
            fs::metadata(&bin_dest).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(
            fs::metadata(&rlib_dest).unwrap().permissions().mode() & 0o777,
            0o644
        );
        assert_ne!(fs::metadata(&bin_dest).unwrap().ino(), cas_bin_ino_before);
        assert_ne!(fs::metadata(&rlib_dest).unwrap().ino(), cas_rlib_ino_before);

        // Pinned CAS files must remain intact with original inode and 0o555/0o444 permissions.
        let cas_bin_meta = fs::metadata(&cas_bin_path).unwrap();
        assert_eq!(cas_bin_meta.ino(), cas_bin_ino_before);
        assert_eq!(cas_bin_meta.permissions().mode() & 0o777, 0o555);
        assert_eq!(fs::read(&cas_bin_path).unwrap(), bin_bytes);

        let cas_rlib_meta = fs::metadata(&cas_rlib_path).unwrap();
        assert_eq!(cas_rlib_meta.ino(), cas_rlib_ino_before);
        assert_eq!(cas_rlib_meta.permissions().mode() & 0o777, 0o444);
        assert_eq!(fs::read(&cas_rlib_path).unwrap(), rlib_bytes);
    }

    #[test]
    fn should_set_no_cache_for_remote_link_matrix() {
        let modes = [
            None,
            Some(LinkMode::None),
            Some(LinkMode::WorkerNativeLibc),
            Some(LinkMode::ClientVirtualSysroot),
            Some(LinkMode::SelfContained),
        ];
        for is_remote_link in [false, true] {
            for is_proc_macro_crate in [false, true] {
                for selected_link_mode in modes {
                    for client_no_cache in [false, true] {
                        for cache_linked_binaries in [false, true] {
                            let actual = should_set_no_cache_for_remote_link(
                                is_remote_link,
                                is_proc_macro_crate,
                                selected_link_mode,
                                client_no_cache,
                                cache_linked_binaries,
                            );
                            let expected = if is_remote_link && !is_proc_macro_crate {
                                if matches!(
                                    selected_link_mode,
                                    Some(LinkMode::ClientVirtualSysroot | LinkMode::SelfContained)
                                ) && cache_linked_binaries
                                {
                                    client_no_cache
                                } else {
                                    true
                                }
                            } else {
                                client_no_cache
                            };
                            assert_eq!(
                                actual,
                                expected,
                                "mismatch for remote={is_remote_link}, pm={is_proc_macro_crate}, mode={selected_link_mode:?}, no_cache={client_no_cache}, cache_bin={cache_linked_binaries}"
                            );
                        }
                    }
                }
            }
        }
        // Explicit spot checks for key combinations:
        assert!(!should_set_no_cache_for_remote_link(
            true,
            false,
            Some(LinkMode::ClientVirtualSysroot),
            false,
            true,
        ));
        assert!(!should_set_no_cache_for_remote_link(
            true,
            false,
            Some(LinkMode::SelfContained),
            false,
            true,
        ));
        assert!(should_set_no_cache_for_remote_link(
            true,
            false,
            Some(LinkMode::SelfContained),
            false,
            false,
        ));
        assert!(should_set_no_cache_for_remote_link(
            true,
            false,
            Some(LinkMode::SelfContained),
            true,
            true,
        ));
        assert!(should_set_no_cache_for_remote_link(
            true,
            false,
            Some(LinkMode::ClientVirtualSysroot),
            false,
            false,
        ));
        assert!(should_set_no_cache_for_remote_link(
            true,
            false,
            Some(LinkMode::ClientVirtualSysroot),
            true,
            true,
        ));
        assert!(should_set_no_cache_for_remote_link(
            true,
            false,
            Some(LinkMode::WorkerNativeLibc),
            false,
            true,
        ));
        assert!(!should_set_no_cache_for_remote_link(
            true,
            true,
            Some(LinkMode::WorkerNativeLibc),
            false,
            false,
        ));
        assert!(!should_set_no_cache_for_remote_link(
            true,
            true,
            Some(LinkMode::ClientVirtualSysroot),
            false,
            false,
        ));
    }

    #[test]
    fn crate_learned_env_key_distinguishes_nested_main_targets_and_kinds() {
        let mdir = Path::new("/ws/pkg");
        let a_main = Path::new("/ws/pkg/tests/a/main.rs");
        let b_main = Path::new("/ws/pkg/tests/b/main.rs");

        let key_a = crate_learned_env_key(Some(mdir), a_main, None, CrateTimeKind::Test);
        let key_b = crate_learned_env_key(Some(mdir), b_main, None, CrateTimeKind::Test);
        assert_ne!(key_a, key_b);
        assert_eq!(key_a, "/ws/pkg|tests/a/main.rs||test");
        assert_eq!(key_b, "/ws/pkg|tests/b/main.rs||test");

        let key_lib = crate_learned_env_key(
            Some(mdir),
            Path::new("/ws/pkg/src/lib.rs"),
            Some("my_crate"),
            CrateTimeKind::Lib,
        );
        let key_bin = crate_learned_env_key(
            Some(mdir),
            Path::new("/ws/pkg/src/lib.rs"),
            Some("my_crate"),
            CrateTimeKind::Bin,
        );
        assert_ne!(key_lib, key_bin);
        assert_eq!(key_lib, "/ws/pkg|src/lib.rs|my_crate|lib");
        assert_eq!(key_bin, "/ws/pkg|src/lib.rs|my_crate|bin");
    }

    #[test]
    fn try_finalize_remote_populates_missing_env_keys_on_env_dep_mismatch_and_compile_error() {
        let tmp = TempDir::new().unwrap();
        let src_root = tmp.path().join("src");
        let emit_root = tmp.path().join("emit");
        fs::create_dir_all(&src_root).unwrap();
        fs::create_dir_all(&emit_root).unwrap();
        let dag_store = DagStore::new(tmp.path().join("dag"));
        let mapping = PathMapping {
            src_root: src_root.clone(),
            out_dir_root: None,
            emit_root: emit_root.clone(),
            dep_dirs: Vec::new(),
            native_dirs: Vec::new(),
            canonical_manifest_dir: None,
            canonical_ws_root: None,
            ws_manifest_host_path: None,
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
            emit_renames: Vec::new(),
        };

        let mut client_env = HashMap::new();
        client_env.insert("FOO".to_string(), "bar".to_string());
        client_env.insert("MY_DYN_KEY".to_string(), "dyn_val".to_string());

        // 1. EnvDepMismatch path: worker recorded FOO=wrong while client_env has FOO=bar.
        let dep_bytes = format!(
            "{}/emit/libfoo.rlib: {}/src/lib.rs\n# env-dep:FOO=wrong\n",
            CANONICAL_PREFIX, CANONICAL_PREFIX
        )
        .into_bytes();
        let dep_digest = blake3::hash(&dep_bytes).to_hex().to_string();
        let mut output_blobs = HashMap::new();
        output_blobs.insert(dep_digest.clone(), dep_bytes.clone());
        let env_mismatch_outcome = try_finalize_remote(
            Ok(RemoteDaemonOutcome::Completed {
                result: ActionResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    outputs: vec![OutputFile {
                        rel_path: "libfoo.d".to_string(),
                        digest: dep_digest,
                        size_bytes: dep_bytes.len() as u64,
                        is_executable: false,
                    }],
                    linked_glibc: None,
                    orig_compile_ms: 0,
                    orig_worker_speed_score: 0.0,
                    embeds_canonical_src_path: false,
                    embeds_canonical_out_path: false,
                },
                output_blobs,
                staged_output_files: HashMap::new(),
                cas_pinned_digests: HashSet::new(),
                uds_claim_guard: None,
                from_action_cache: false,
                was_sharded: false,
                cas_retained: false,
                stats: Default::default(),
                disk_skipped_rel_paths: HashSet::new(),
            }),
            &mapping,
            Some(&src_root),
            &src_root,
            &client_env,
            &dag_store,
            &[],
            &[],
            None,
            false,
            false,
            None,
            false,
            false,
            false,
            false,
            false,
            None,
            None,
            false,
            &HashMap::new(),
            None,
            None,
        );
        match env_mismatch_outcome {
            FinalizeRemoteOutcome::Fallback {
                missing_native_libs,
                missing_env_keys,
                manifest_env_key,
                disable_shardable_fallback,
                canonical_src_path_leak: _,
                canonical_out_path_leak: _,
                reason,
                user_notice: _,
            } => {
                assert!(missing_native_libs.is_empty());
                assert_eq!(missing_env_keys, vec!["FOO".to_string()]);
                assert_eq!(manifest_env_key, None);
                assert!(!disable_shardable_fallback);
                assert_eq!(reason.as_deref(), Some("materialize_env_dep_mismatch"));
            }
            _ => panic!("expected Fallback with missing_env_keys on EnvDepMismatch"),
        }

        // 2. CompileError path: rustc reports `MY_DYN_KEY` not defined.
        let compile_err_outcome = try_finalize_remote(
            Ok(RemoteDaemonOutcome::Completed {
                result: ActionResult {
                    exit_code: 1,
                    stdout: Vec::new(),
                    stderr: b"error: environment variable `MY_DYN_KEY` not defined at compile time\n"
                        .to_vec(),
                    outputs: Vec::new(),
                    linked_glibc: None,
                    orig_compile_ms: 0,
                    orig_worker_speed_score: 0.0,
                    embeds_canonical_src_path: false,
                    embeds_canonical_out_path: false,
                },
                output_blobs: HashMap::new(),
                staged_output_files: HashMap::new(),
                cas_pinned_digests: HashSet::new(),
                uds_claim_guard: None,
                from_action_cache: false,
                was_sharded: false,
                cas_retained: false,
                stats: Default::default(),
                disk_skipped_rel_paths: HashSet::new(),
            }),
            &mapping,
            Some(&src_root),
            &src_root,
            &client_env,
            &dag_store,
            &[],
            &[],
            None,
            false,
            false,
            None,
            false,
            false,
            false,
            false,
            false,
            None,
            None,
            false,
            &HashMap::new(),
            None,
            None,
        );
        match compile_err_outcome {
            FinalizeRemoteOutcome::Fallback {
                missing_native_libs,
                missing_env_keys,
                manifest_env_key,
                disable_shardable_fallback,
                canonical_src_path_leak: _,
                canonical_out_path_leak: _,
                reason,
                user_notice: _,
            } => {
                assert!(missing_native_libs.is_empty());
                assert_eq!(missing_env_keys, vec!["MY_DYN_KEY".to_string()]);
                assert_eq!(manifest_env_key, None);
                assert!(!disable_shardable_fallback);
                assert_eq!(reason.as_deref(), Some("compile_error_local_fallback"));
            }
            _ => panic!("expected Fallback with missing_env_keys on CompileError"),
        }

        // 3. ManifestEnvDep path: when reject_manifest_path_env_dep = true,
        //    `.d` referencing CARGO_MANIFEST_DIR triggers disable_shardable_fallback = true
        //    with exact reason even when trace is None and without writing outputs.
        let test_bin_bytes = b"\x7fELF-fake-test-bin".to_vec();
        let test_bin_digest = blake3::hash(&test_bin_bytes).to_hex().to_string();
        let test_dep_bytes = format!(
            "{}/emit/my_test: {}/src/lib.rs\n# env-dep:CARGO_MANIFEST_DIR={}/src\n",
            CANONICAL_PREFIX, CANONICAL_PREFIX, CANONICAL_PREFIX
        )
        .into_bytes();
        let test_dep_digest = blake3::hash(&test_dep_bytes).to_hex().to_string();
        let mut test_blobs = HashMap::new();
        test_blobs.insert(test_bin_digest.clone(), test_bin_bytes.clone());
        test_blobs.insert(test_dep_digest.clone(), test_dep_bytes.clone());
        let mut test_client_env = HashMap::new();
        test_client_env.insert(
            "CARGO_MANIFEST_DIR".to_string(),
            src_root.to_string_lossy().into_owned(),
        );
        let test_result = ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            outputs: vec![
                OutputFile {
                    rel_path: "my_test".to_string(),
                    digest: test_bin_digest,
                    size_bytes: test_bin_bytes.len() as u64,
                    is_executable: true,
                },
                OutputFile {
                    rel_path: "my_test.d".to_string(),
                    digest: test_dep_digest,
                    size_bytes: test_dep_bytes.len() as u64,
                    is_executable: false,
                },
            ],
            linked_glibc: None,
            orig_compile_ms: 0,
            orig_worker_speed_score: 0.0,
            embeds_canonical_src_path: false,
            embeds_canonical_out_path: false,
        };
        let mat_reject = materialize_remote_outputs(
            &test_result,
            &test_blobs,
            &HashMap::new(),
            &mapping,
            &test_client_env,
            &dag_store,
            &[],
            None,
            false,
            false,
            false,
            true,
            false,
            false,
            &[],
            None,
            None,
        );
        assert!(matches!(
            mat_reject,
            Err(MaterializeError::ManifestEnvDep("CARGO_MANIFEST_DIR"))
        ));
        assert!(!emit_root.join("my_test").exists());
        assert!(!emit_root.join("my_test.d").exists());

        let test_finalize_outcome = try_finalize_remote(
            Ok(RemoteDaemonOutcome::Completed {
                result: test_result.clone(),
                output_blobs: test_blobs.clone(),
                staged_output_files: HashMap::new(),
                cas_pinned_digests: HashSet::new(),
                uds_claim_guard: None,
                from_action_cache: false,
                was_sharded: false,
                cas_retained: false,
                stats: Default::default(),
                disk_skipped_rel_paths: HashSet::new(),
            }),
            &mapping,
            Some(&src_root),
            &src_root,
            &test_client_env,
            &dag_store,
            &[],
            &[],
            None,
            false,
            false,
            None,
            false,
            true,
            true,
            false,
            false,
            None,
            None,
            false,
            &HashMap::new(),
            None,
            None,
        );
        match test_finalize_outcome {
            FinalizeRemoteOutcome::Fallback {
                missing_native_libs,
                missing_env_keys,
                manifest_env_key,
                disable_shardable_fallback,
                canonical_src_path_leak: _,
                canonical_out_path_leak: _,
                reason,
                user_notice: _,
            } => {
                assert!(missing_native_libs.is_empty());
                assert!(missing_env_keys.is_empty());
                assert_eq!(manifest_env_key, Some("CARGO_MANIFEST_DIR"));
                assert!(disable_shardable_fallback);
                assert_eq!(
                    reason.as_deref(),
                    Some("test_manifest_env_dep:CARGO_MANIFEST_DIR")
                );
            }
            _ => panic!("expected Fallback with disable_shardable_fallback = true"),
        }

        // Non-test crate uses `manifest_env_dep:*` reason and still carries manifest_env_key.
        let lib_finalize_outcome = try_finalize_remote(
            Ok(RemoteDaemonOutcome::Completed {
                result: test_result,
                output_blobs: test_blobs,
                staged_output_files: HashMap::new(),
                cas_pinned_digests: HashSet::new(),
                uds_claim_guard: None,
                from_action_cache: false,
                was_sharded: false,
                cas_retained: false,
                stats: Default::default(),
                disk_skipped_rel_paths: HashSet::new(),
            }),
            &mapping,
            Some(&src_root),
            &src_root,
            &test_client_env,
            &dag_store,
            &[],
            &[],
            None,
            false,
            false,
            None,
            false,
            false,
            true,
            false,
            false,
            None,
            None,
            false,
            &HashMap::new(),
            None,
            None,
        );
        match lib_finalize_outcome {
            FinalizeRemoteOutcome::Fallback {
                missing_native_libs,
                missing_env_keys,
                manifest_env_key,
                disable_shardable_fallback,
                canonical_src_path_leak: _,
                canonical_out_path_leak: _,
                reason,
                user_notice: _,
            } => {
                assert!(missing_native_libs.is_empty());
                assert!(missing_env_keys.is_empty());
                assert_eq!(manifest_env_key, Some("CARGO_MANIFEST_DIR"));
                assert!(disable_shardable_fallback);
                assert_eq!(
                    reason.as_deref(),
                    Some("manifest_env_dep:CARGO_MANIFEST_DIR")
                );
            }
            _ => panic!("expected Fallback with manifest_env_dep reason"),
        }
    }

    #[test]
    fn materialize_remote_outputs_accepts_real_manifest_dep_when_not_rejected_and_rejects_canonical_when_rejected() {
        let tmp = TempDir::new().unwrap();
        let src_root = tmp.path().join("src");
        let emit_root = tmp.path().join("emit");
        fs::create_dir_all(&src_root).unwrap();
        fs::create_dir_all(&emit_root).unwrap();
        let dag_store = DagStore::new(tmp.path().join("dag"));
        let mapping = PathMapping {
            src_root: src_root.clone(),
            out_dir_root: None,
            emit_root: emit_root.clone(),
            dep_dirs: Vec::new(),
            native_dirs: Vec::new(),
            canonical_manifest_dir: None,
            canonical_ws_root: None,
            ws_manifest_host_path: None,
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
            emit_renames: Vec::new(),
        };

        let real_path = src_root.to_string_lossy().into_owned();
        let mut client_env = HashMap::new();
        client_env.insert("CARGO_MANIFEST_DIR".to_string(), real_path.clone());

        // 1. Canonical `/__shardc__/src` env-dep is rejected when reject_manifest_path_env_dep == true.
        let rlib_bytes = b"fake-rlib".to_vec();
        let rlib_digest = blake3::hash(&rlib_bytes).to_hex().to_string();
        let canonical_dep_bytes = format!(
            "{CANONICAL_PREFIX}/emit/libdemo.rlib: {CANONICAL_PREFIX}/src/lib.rs\n# env-dep:CARGO_MANIFEST_DIR={CANONICAL_PREFIX}/src\n"
        )
        .into_bytes();
        let canonical_dep_digest = blake3::hash(&canonical_dep_bytes).to_hex().to_string();
        let mut canonical_blobs = HashMap::new();
        canonical_blobs.insert(rlib_digest.clone(), rlib_bytes.clone());
        canonical_blobs.insert(canonical_dep_digest.clone(), canonical_dep_bytes.clone());
        let canonical_result = ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            outputs: vec![
                OutputFile {
                    rel_path: "libdemo.rlib".to_string(),
                    digest: rlib_digest.clone(),
                    size_bytes: rlib_bytes.len() as u64,
                    is_executable: false,
                },
                OutputFile {
                    rel_path: "demo.d".to_string(),
                    digest: canonical_dep_digest,
                    size_bytes: canonical_dep_bytes.len() as u64,
                    is_executable: false,
                },
            ],
            linked_glibc: None,
            orig_compile_ms: 0,
            orig_worker_speed_score: 0.0,
            embeds_canonical_src_path: false,
            embeds_canonical_out_path: false,
        };
        let err = materialize_remote_outputs(
            &canonical_result,
            &canonical_blobs,
            &HashMap::new(),
            &mapping,
            &client_env,
            &dag_store,
            &[],
            None,
            false,
            false,
            false,
            true,
            false,
            false,
            &[],
            None,
            None,
        );
        assert!(matches!(
            err,
            Err(MaterializeError::ManifestEnvDep("CARGO_MANIFEST_DIR"))
        ));

        // 2. Real `<real_path>` env-dep is accepted when reject_manifest_path_env_dep == false.
        let real_dep_bytes = format!(
            "{CANONICAL_PREFIX}/emit/libdemo.rlib: {CANONICAL_PREFIX}/src/lib.rs\n# env-dep:CARGO_MANIFEST_DIR={real_path}\n"
        )
        .into_bytes();
        let real_dep_digest = blake3::hash(&real_dep_bytes).to_hex().to_string();
        let mut real_blobs = HashMap::new();
        real_blobs.insert(rlib_digest.clone(), rlib_bytes.clone());
        real_blobs.insert(real_dep_digest.clone(), real_dep_bytes.clone());
        let real_result = ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            outputs: vec![
                OutputFile {
                    rel_path: "libdemo.rlib".to_string(),
                    digest: rlib_digest,
                    size_bytes: rlib_bytes.len() as u64,
                    is_executable: false,
                },
                OutputFile {
                    rel_path: "demo.d".to_string(),
                    digest: real_dep_digest,
                    size_bytes: real_dep_bytes.len() as u64,
                    is_executable: false,
                },
            ],
            linked_glibc: None,
            orig_compile_ms: 0,
            orig_worker_speed_score: 0.0,
            embeds_canonical_src_path: false,
            embeds_canonical_out_path: false,
        };
        let out = materialize_remote_outputs(
            &real_result,
            &real_blobs,
            &HashMap::new(),
            &mapping,
            &client_env,
            &dag_store,
            &[],
            None,
            false,
            false,
            false,
            false,
            false,
            false,
            &[],
            None,
            None,
        )
        .unwrap_or_else(|_| {
            panic!("real CARGO_MANIFEST_DIR env-dep should materialize when not rejected")
        });
        assert_eq!(out.exit_code, 0);
        let written_dep = fs::read_to_string(emit_root.join("demo.d")).unwrap();
        assert!(written_dep.contains(&format!("# env-dep:CARGO_MANIFEST_DIR={real_path}")));
    }

    #[test]
    fn materialize_and_finalize_canonical_path_leak_precedence() {
        let tmp = TempDir::new().unwrap();
        let src_root = tmp.path().join("src");
        let emit_root = tmp.path().join("emit");
        fs::create_dir_all(&src_root).unwrap();
        fs::create_dir_all(&emit_root).unwrap();
        let dag_store = DagStore::new(tmp.path().join("dag"));
        let mapping = PathMapping {
            src_root: src_root.clone(),
            out_dir_root: None,
            emit_root: emit_root.clone(),
            dep_dirs: Vec::new(),
            native_dirs: Vec::new(),
            canonical_manifest_dir: None,
            canonical_ws_root: None,
            ws_manifest_host_path: None,
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
            emit_renames: Vec::new(),
        };

        let mut client_env = HashMap::new();
        client_env.insert(
            "CARGO_MANIFEST_DIR".to_string(),
            src_root.to_string_lossy().into_owned(),
        );

        let rlib_bytes = b"fake-rlib-bytes".to_vec();
        let rlib_digest = blake3::hash(&rlib_bytes).to_hex().to_string();
        let dep_with_manifest = format!(
            "{CANONICAL_PREFIX}/emit/libleak.rlib: {CANONICAL_PREFIX}/src/lib.rs\n# env-dep:CARGO_MANIFEST_DIR={CANONICAL_PREFIX}/src\n"
        )
        .into_bytes();
        let dep_manifest_digest = blake3::hash(&dep_with_manifest).to_hex().to_string();
        let dep_plain = format!(
            "{CANONICAL_PREFIX}/emit/libleak.rlib: {CANONICAL_PREFIX}/src/lib.rs\n"
        )
        .into_bytes();
        let dep_plain_digest = blake3::hash(&dep_plain).to_hex().to_string();

        let mut blobs = HashMap::new();
        blobs.insert(rlib_digest.clone(), rlib_bytes.clone());
        blobs.insert(dep_manifest_digest.clone(), dep_with_manifest.clone());
        blobs.insert(dep_plain_digest.clone(), dep_plain.clone());

        let make_result = |dep_digest: &str, dep_len: usize, src_leak: bool, out_leak: bool| {
            ActionResult {
                exit_code: 0,
                stdout: Vec::new(),
                stderr: Vec::new(),
                outputs: vec![
                    OutputFile {
                        rel_path: "libleak.rlib".to_string(),
                        digest: rlib_digest.clone(),
                        size_bytes: rlib_bytes.len() as u64,
                        is_executable: false,
                    },
                    OutputFile {
                        rel_path: "leak.d".to_string(),
                        digest: dep_digest.to_string(),
                        size_bytes: dep_len as u64,
                        is_executable: false,
                    },
                ],
                linked_glibc: None,
                orig_compile_ms: 0,
                orig_worker_speed_score: 0.0,
                embeds_canonical_src_path: src_leak,
                embeds_canonical_out_path: out_leak,
            }
        };

        // 1. Precedence: ManifestEnvDep > CanonicalOutPathLeak > CanonicalSrcPathLeak.
        let all_three = make_result(&dep_manifest_digest, dep_with_manifest.len(), true, true);
        let res_manifest = materialize_remote_outputs(
            &all_three,
            &blobs,
            &HashMap::new(),
            &mapping,
            &client_env,
            &dag_store,
            &[],
            None,
            false,
            false,
            false,
            true,
            true,
            true,
            &[],
            None,
            None,
        );
        assert!(matches!(
            res_manifest,
            Err(MaterializeError::ManifestEnvDep("CARGO_MANIFEST_DIR"))
        ));
        assert!(!emit_root.join("libleak.rlib").exists());
        assert!(!emit_root.join("leak.d").exists());

        // Without manifest env-dep rejection, CanonicalOutPathLeak beats CanonicalSrcPathLeak.
        let both_leaks = make_result(&dep_plain_digest, dep_plain.len(), true, true);
        let res_out = materialize_remote_outputs(
            &both_leaks,
            &blobs,
            &HashMap::new(),
            &mapping,
            &client_env,
            &dag_store,
            &[],
            None,
            false,
            false,
            false,
            false,
            true,
            true,
            &[],
            None,
            None,
        );
        assert!(matches!(res_out, Err(MaterializeError::CanonicalOutPathLeak)));
        assert!(!emit_root.join("libleak.rlib").exists());

        // Only CanonicalSrcPathLeak with reject_canonical_src_path_leak = true.
        let src_only = make_result(&dep_plain_digest, dep_plain.len(), true, false);
        let res_src = materialize_remote_outputs(
            &src_only,
            &blobs,
            &HashMap::new(),
            &mapping,
            &client_env,
            &dag_store,
            &[],
            None,
            false,
            false,
            false,
            false,
            true,
            true,
            &[],
            None,
            None,
        );
        assert!(matches!(res_src, Err(MaterializeError::CanonicalSrcPathLeak)));
        assert!(!emit_root.join("libleak.rlib").exists());

        // 2. try_finalize_remote maps CanonicalOutPathLeak and CanonicalSrcPathLeak accurately.
        let out_finalize = try_finalize_remote(
            Ok(RemoteDaemonOutcome::Completed {
                result: both_leaks.clone(),
                output_blobs: blobs.clone(),
                staged_output_files: HashMap::new(),
                cas_pinned_digests: HashSet::new(),
                uds_claim_guard: None,
                from_action_cache: false,
                was_sharded: false,
                cas_retained: false,
                stats: Default::default(),
                disk_skipped_rel_paths: HashSet::new(),
            }),
            &mapping,
            Some(&src_root),
            &src_root,
            &client_env,
            &dag_store,
            &[],
            &[],
            None,
            false,
            false,
            None,
            false,
            false,
            false,
            true,
            true,
            None,
            None,
            false,
            &HashMap::new(),
            None,
            None,
        );
        match out_finalize {
            FinalizeRemoteOutcome::Fallback {
                manifest_env_key,
                disable_shardable_fallback,
                canonical_src_path_leak,
                canonical_out_path_leak,
                reason,
                ..
            } => {
                assert_eq!(manifest_env_key, None);
                assert!(disable_shardable_fallback);
                assert!(!canonical_src_path_leak);
                assert!(canonical_out_path_leak);
                assert_eq!(reason.as_deref(), Some("out_dir_path_baked_in_output"));
            }
            _ => panic!("expected Fallback for CanonicalOutPathLeak"),
        }

        let src_finalize = try_finalize_remote(
            Ok(RemoteDaemonOutcome::Completed {
                result: src_only.clone(),
                output_blobs: blobs.clone(),
                staged_output_files: HashMap::new(),
                cas_pinned_digests: HashSet::new(),
                uds_claim_guard: None,
                from_action_cache: false,
                was_sharded: false,
                cas_retained: false,
                stats: Default::default(),
                disk_skipped_rel_paths: HashSet::new(),
            }),
            &mapping,
            Some(&src_root),
            &src_root,
            &client_env,
            &dag_store,
            &[],
            &[],
            None,
            false,
            false,
            None,
            false,
            false,
            false,
            true,
            true,
            None,
            None,
            false,
            &HashMap::new(),
            None,
            None,
        );
        match src_finalize {
            FinalizeRemoteOutcome::Fallback {
                manifest_env_key,
                disable_shardable_fallback,
                canonical_src_path_leak,
                canonical_out_path_leak,
                reason,
                ..
            } => {
                assert_eq!(manifest_env_key, None);
                assert!(disable_shardable_fallback);
                assert!(canonical_src_path_leak);
                assert!(!canonical_out_path_leak);
                assert_eq!(reason.as_deref(), Some("src_dir_path_baked_in_output"));
            }
            _ => panic!("expected Fallback for CanonicalSrcPathLeak"),
        }

        // 3. reject_canonical_src_path_leak = false with reject_canonical_out_path_leak = true
        //    STILL rejects embeds_canonical_out_path = true, while allowing
        //    embeds_canonical_src_path = true to materialize.
        let out_still_rejected = materialize_remote_outputs(
            &both_leaks,
            &blobs,
            &HashMap::new(),
            &mapping,
            &client_env,
            &dag_store,
            &[],
            None,
            false,
            false,
            false,
            false,
            false,
            true,
            &[],
            None,
            None,
        );
        assert!(matches!(
            out_still_rejected,
            Err(MaterializeError::CanonicalOutPathLeak)
        ));

        let src_allowed = materialize_remote_outputs(
            &src_only,
            &blobs,
            &HashMap::new(),
            &mapping,
            &client_env,
            &dag_store,
            &[],
            None,
            false,
            false,
            false,
            false,
            false,
            true,
            &[],
            None,
            None,
        )
        .unwrap_or_else(|_| {
            panic!("embeds_canonical_src_path should materialize when reject_canonical_src_path_leak=false")
        });
        assert_eq!(src_allowed.exit_code, 0);
        assert!(emit_root.join("libleak.rlib").is_file());

        // 4. reject_canonical_out_path_leak = false allows embeds_canonical_out_path = true
        //    to materialize (used when real OUT_DIR bind-mount is active).
        let out_only = make_result(&dep_plain_digest, dep_plain.len(), false, true);
        let out_allowed = materialize_remote_outputs(
            &out_only,
            &blobs,
            &HashMap::new(),
            &mapping,
            &client_env,
            &dag_store,
            &[],
            None,
            false,
            false,
            false,
            false,
            true,
            false,
            &[],
            None,
            None,
        )
        .unwrap_or_else(|_| {
            panic!("embeds_canonical_out_path should materialize when reject_canonical_out_path_leak=false")
        });
        assert_eq!(out_allowed.exit_code, 0);
        assert!(emit_root.join("libleak.rlib").is_file());
    }

    #[tokio::test]
    async fn local_stderr_tee_captures_bounded_error_without_double_printing() {
        // 1. args_specify_explicit_color checks before `--` and excludes `--color=auto`.
        assert!(args_specify_explicit_color(&["--color=always".to_string()]));
        assert!(args_specify_explicit_color(&["--color=never".to_string()]));
        assert!(args_specify_explicit_color(&[
            "--color".to_string(),
            "always".to_string(),
        ]));
        assert!(args_specify_explicit_color(&[
            "--color".to_string(),
            "never".to_string(),
        ]));
        assert!(!args_specify_explicit_color(&["--color=auto".to_string()]));
        assert!(!args_specify_explicit_color(&[
            "--color".to_string(),
            "auto".to_string(),
        ]));
        assert!(!args_specify_explicit_color(&[
            "--".to_string(),
            "--color=always".to_string(),
        ]));

        let tmp = TempDir::new().unwrap();
        let out_dir = tmp.path().join("out");
        fs::create_dir_all(&out_dir).unwrap();
        let bad_rs = tmp.path().join("bad.rs");
        fs::write(&bad_rs, "pub fn broken() -> i32 { undefined_ident }\n").unwrap();
        let ok_rs = tmp.path().join("ok.rs");
        fs::write(&ok_rs, "pub fn ok() -> i32 { 42 }\n").unwrap();

        let mut cfg = Config::default();
        cfg.client.disable = true;
        cfg.data_dir = Some(tmp.path().join("data"));
        let dag_store = DagStore::new(cfg.client_dag_dir());
        let client_env = HashMap::new();

        // 2. Non-JSON streamed compile error: captured in telemetry_stderr_out while WrapOutput.stderr stays empty.
        let bad_args = vec![
            "--crate-name".to_string(),
            "bad".to_string(),
            "--crate-type".to_string(),
            "rlib".to_string(),
            "--color=never".to_string(),
            "--out-dir".to_string(),
            out_dir.to_string_lossy().into_owned(),
            bad_rs.to_string_lossy().into_owned(),
        ];
        let mut captured_err = Vec::new();
        let out_err = run_local_with_dag(
            &cfg,
            Path::new("rustc"),
            &bad_args,
            tmp.path(),
            &client_env,
            true,
            true,
            &dag_store,
            None,
            None,
            None,
            false,
            None,
            Some(&mut captured_err),
            None,
            None,
            None,
        )
        .await
        .unwrap();
        assert_ne!(out_err.exit_code, 0);
        assert!(
            out_err.stderr.is_empty(),
            "stream_stdio=true must leave WrapOutput.stderr empty to avoid double-printing"
        );
        let err_str = String::from_utf8_lossy(&captured_err);
        assert!(
            err_str.contains("undefined_ident"),
            "expected diagnostic in captured_err, got: {err_str}"
        );

        // 3. Successful compile discards telemetry_stderr_out even with --color=never.
        let ok_args = vec![
            "--crate-name".to_string(),
            "ok".to_string(),
            "--crate-type".to_string(),
            "rlib".to_string(),
            "--color=never".to_string(),
            "--out-dir".to_string(),
            out_dir.to_string_lossy().into_owned(),
            ok_rs.to_string_lossy().into_owned(),
        ];
        let mut captured_ok = Vec::new();
        let out_ok = run_local_with_dag(
            &cfg,
            Path::new("rustc"),
            &ok_args,
            tmp.path(),
            &client_env,
            true,
            true,
            &dag_store,
            None,
            None,
            None,
            false,
            None,
            Some(&mut captured_ok),
            None,
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(out_ok.exit_code, 0);
        assert!(out_ok.stderr.is_empty());
        assert!(captured_ok.is_empty());

        // 4. JSON-intercepted compile error skips `$message_type == "artifact"` lines and does not double-print.
        let json_args = vec![
            "--crate-name".to_string(),
            "badjson".to_string(),
            "--crate-type".to_string(),
            "rlib".to_string(),
            "--error-format=json".to_string(),
            "--json=artifacts".to_string(),
            "--out-dir".to_string(),
            out_dir.to_string_lossy().into_owned(),
            bad_rs.to_string_lossy().into_owned(),
        ];
        let mut cfg_enabled = cfg.clone();
        cfg_enabled.client.disable = false;
        let Classification::RemoteEligible(classified) =
            classify_rustc_args(&json_args, tmp.path(), None, None, None, &[])
        else {
            panic!("expected RemoteEligible");
        };
        let dag_ctx = dag_context_from_classified(&classified);
        let mut captured_json = Vec::new();
        let out_json = run_local_with_dag(
            &cfg_enabled,
            Path::new("rustc"),
            &json_args,
            tmp.path(),
            &client_env,
            true,
            true,
            &dag_store,
            Some(&dag_ctx),
            None,
            None,
            false,
            None,
            Some(&mut captured_json),
            None,
            None,
            None,
        )
        .await
        .unwrap();
        assert_ne!(out_json.exit_code, 0);
        assert!(out_json.stderr.is_empty());
        let json_str = String::from_utf8_lossy(&captured_json);
        assert!(json_str.contains("undefined_ident"), "got: {json_str}");
        assert!(!json_str.contains("\"$message_type\":\"artifact\""));

        // 5. Capture buffer is strictly bounded to 16 KiB.
        let noisy_script = tmp.path().join("noisy-rustc.sh");
        fs::write(
            &noisy_script,
            "#!/bin/sh\nhead -c 32768 /dev/zero | tr '\\0' 'E' >&2\nexit 1\n",
        )
        .unwrap();
        fs::set_permissions(&noisy_script, fs::Permissions::from_mode(0o755)).unwrap();
        let mut captured_big = Vec::new();
        let out_big = run_local_with_dag(
            &cfg,
            &noisy_script,
            &["--color=never".to_string()],
            tmp.path(),
            &client_env,
            true,
            true,
            &dag_store,
            None,
            None,
            None,
            false,
            None,
            Some(&mut captured_big),
            None,
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(out_big.exit_code, 1);
        assert!(out_big.stderr.is_empty());
        assert_eq!(captured_big.len(), 16 * 1024);
    }

    #[test]
    fn portable_canonical_remap_args_matrix() {
        // 1. workspace_relative_subdir accepts safe relative paths and rejects unsafe/outside ones.
        assert_eq!(
            workspace_relative_subdir(
                Some(Path::new("/ws/lib/expect-test")),
                true,
                Path::new("/ws/lib/expect-test"),
                Path::new("/ws"),
            ),
            Some("lib/expect-test".to_string())
        );
        assert_eq!(
            workspace_relative_subdir(
                Some(Path::new("/ws")),
                true,
                Path::new("/ws"),
                Path::new("/ws"),
            ),
            Some(String::new())
        );
        assert_eq!(
            workspace_relative_subdir(None, true, Path::new("/ws"), Path::new("/ws")),
            None
        );
        assert_eq!(
            workspace_relative_subdir(
                Some(Path::new("/home/u/.cargo/registry/src/idx/foo-1.0.0")),
                false,
                Path::new("/home/u/.cargo/registry/src/idx/foo-1.0.0"),
                Path::new("/ws"),
            ),
            None
        );
        assert_eq!(
            workspace_relative_subdir(
                Some(Path::new("/other/dep")),
                true,
                Path::new("/other/dep"),
                Path::new("/ws"),
            ),
            None
        );
        assert_eq!(
            workspace_relative_subdir(
                Some(Path::new("/ws/a=b")),
                true,
                Path::new("/ws/a=b"),
                Path::new("/ws"),
            ),
            None
        );
        assert_eq!(
            workspace_relative_subdir(
                Some(Path::new("/ws/a\\b")),
                true,
                Path::new("/ws/a\\b"),
                Path::new("/ws"),
            ),
            None
        );
        for bad_seg in ["a\nb", "a\rb", "a\0b", "__shardc__", "sub/__shardc__foo"] {
            let p = PathBuf::from(format!("/ws/{bad_seg}"));
            assert_eq!(
                workspace_relative_subdir(Some(&p), true, &p, Path::new("/ws")),
                None,
                "expected None for bad segment {bad_seg:?}"
            );
        }
        assert_eq!(
            workspace_relative_subdir(
                Some(Path::new("/ws-other/foo")),
                true,
                Path::new("/ws-other/foo"),
                Path::new("/ws"),
            ),
            None
        );
        assert_eq!(
            workspace_relative_subdir(
                Some(Path::new("/ws/./a/../b")),
                true,
                Path::new("/ws/./a/../b"),
                Path::new("/ws/"),
            ),
            Some("b".to_string())
        );
        #[cfg(unix)]
        {
            use std::ffi::OsStr;
            use std::os::unix::ffi::OsStrExt;
            let non_utf8 = Path::new("/ws").join(OsStr::from_bytes(b"bad_\xff_seg"));
            assert_eq!(
                workspace_relative_subdir(Some(&non_utf8), true, &non_utf8, Path::new("/ws")),
                None
            );
        }

        // 2. portable_canonical_remap_args covers all 5 cases + optional OUT_DIR remap.
        // Workspace ws-layout
        assert_eq!(
            portable_canonical_remap_args(
                Some(Path::new("/ws/testing")),
                true,
                true,
                Path::new("/ws/testing"),
                Path::new("/ws"),
                true,
                false,
            ),
            vec!["--remap-path-prefix", "/__shardc__/ws="]
        );
        // Legacy workspace member + OUT_DIR
        assert_eq!(
            portable_canonical_remap_args(
                Some(Path::new("/ws/lib/expect-test")),
                true,
                true,
                Path::new("/ws/lib/expect-test"),
                Path::new("/ws"),
                false,
                true,
            ),
            vec![
                "--remap-path-prefix",
                "/__shardc__/src=lib/expect-test",
                "--remap-path-prefix",
                "/__shardc__/out=out",
            ]
        );
        // Relative input outside cwd -> falls back to /__shardc__/src=
        assert_eq!(
            portable_canonical_remap_args(
                Some(Path::new("/other/dep")),
                true,
                true,
                Path::new("/other/dep"),
                Path::new("/ws"),
                false,
                false,
            ),
            vec!["--remap-path-prefix", "/__shardc__/src="]
        );
        // Absolute local path dep (e.g. trybuild, is_workspace_crate = true, input_rs_is_relative = false)
        assert_eq!(
            portable_canonical_remap_args(
                Some(Path::new("/tmp/trybuild/test_crate")),
                false,
                true,
                Path::new("/tmp/trybuild/test_crate"),
                Path::new("/ws"),
                false,
                false,
            ),
            vec!["--remap-path-prefix", "/__shardc__/src="]
        );
        // Registry crate (is_workspace_crate = false) -> sanitized directory name
        assert_eq!(
            portable_canonical_remap_args(
                Some(Path::new("/home/u/.cargo/registry/src/idx/serde-1.0.0")),
                false,
                false,
                Path::new("/home/u/.cargo/registry/src/idx/serde-1.0.0"),
                Path::new("/ws"),
                false,
                true,
            ),
            vec![
                "--remap-path-prefix",
                "/__shardc__/src=serde-1.0.0",
                "--remap-path-prefix",
                "/__shardc__/out=out",
            ]
        );
        // Registry crate with unsafe dir name -> fallback "crate"
        for bad_dir in ["bad=crate", "__shardc__pkg", "bad\ncrate"] {
            let p = PathBuf::from(format!("/reg/{bad_dir}"));
            assert_eq!(
                portable_canonical_remap_args(Some(&p), false, false, &p, Path::new("/ws"), false, false),
                vec!["--remap-path-prefix", "/__shardc__/src=crate"],
                "expected fallback to crate for {bad_dir:?}"
            );
        }
        // Raw non-Cargo rustc (manifest_dir = None)
        assert_eq!(
            portable_canonical_remap_args(
                None,
                false,
                false,
                Path::new("/raw"),
                Path::new("/ws"),
                false,
                false,
            ),
            vec!["--remap-path-prefix", "/__shardc__/src="]
        );
    }

    #[test]
    fn finalize_remote_normalized_args_ws_layout_and_legacy() {
        let extra = vec!["-L".to_string(), "dependency=/__shardc__/deps/0".to_string()];
        let legacy_remap = portable_canonical_remap_args(
            Some(Path::new("/ws/lib/expect-test")),
            true,
            true,
            Path::new("/ws/lib/expect-test"),
            Path::new("/ws"),
            false,
            false,
        );
        let with_remap_and_dd = finalize_remote_normalized_args(
            vec![
                "--crate-name".to_string(),
                "my_crate".to_string(),
                "--remap-path-prefix".to_string(),
                "/ws=/custom-ws".to_string(),
                "--".to_string(),
                "src/lib.rs".to_string(),
            ],
            5,
            "src/lib.rs",
            None,
            &legacy_remap,
            &extra,
            None,
        );
        assert_eq!(
            with_remap_and_dd,
            vec![
                "--remap-path-prefix",
                "/__shardc__/src=lib/expect-test",
                "--crate-name",
                "my_crate",
                "--remap-path-prefix",
                "/ws=/custom-ws",
                "-L",
                "dependency=/__shardc__/deps/0",
                "--",
                "/__shardc__/src/src/lib.rs",
            ]
        );

        // ws-layout member ("testing") rewrites input_rs to "testing/src/lib.rs"
        let ws_remap = portable_canonical_remap_args(
            Some(Path::new("/ws/testing")),
            true,
            true,
            Path::new("/ws/testing"),
            Path::new("/ws"),
            true,
            true,
        );
        let ws_member_args = finalize_remote_normalized_args(
            vec![
                "--crate-name".to_string(),
                "my_crate".to_string(),
                "--crate-type".to_string(),
                "lib".to_string(),
                "--out-dir".to_string(),
                "/__shardc__/emit".to_string(),
                "--".to_string(),
                "testing/src/lib.rs".to_string(),
            ],
            7,
            "src/lib.rs",
            Some("testing"),
            &ws_remap,
            &extra,
            None,
        );
        assert_eq!(
            ws_member_args,
            vec![
                "--remap-path-prefix",
                "/__shardc__/ws=",
                "--remap-path-prefix",
                "/__shardc__/out=out",
                "--crate-name",
                "my_crate",
                "--crate-type",
                "lib",
                "--out-dir",
                "/__shardc__/emit",
                "-L",
                "dependency=/__shardc__/deps/0",
                "--",
                "testing/src/lib.rs",
            ]
        );

        // ws-layout root ("") rewrites input_rs to "src/lib.rs"
        let ws_root_args = finalize_remote_normalized_args(
            vec![
                "--crate-name".to_string(),
                "root_crate".to_string(),
                "--crate-type".to_string(),
                "lib".to_string(),
                "--out-dir".to_string(),
                "/__shardc__/emit".to_string(),
                "src/lib.rs".to_string(),
            ],
            6,
            "src/lib.rs",
            Some(""),
            &ws_remap,
            &[],
            None,
        );
        assert_eq!(ws_root_args.last().unwrap(), "src/lib.rs");

        // Verify coordinator validation accepts ws-layout, legacy member, and registry remaps.
        let reg_remap = portable_canonical_remap_args(
            Some(Path::new("/home/u/.cargo/registry/src/idx/serde-1.0.0")),
            false,
            false,
            Path::new("/home/u/.cargo/registry/src/idx/serde-1.0.0"),
            Path::new("/ws"),
            false,
            true,
        );
        let reg_args = finalize_remote_normalized_args(
            vec![
                "--crate-name".to_string(),
                "serde".to_string(),
                "--crate-type".to_string(),
                "lib".to_string(),
                "--out-dir".to_string(),
                "/__shardc__/emit".to_string(),
                "/home/u/.cargo/registry/src/idx/serde-1.0.0/src/lib.rs".to_string(),
            ],
            6,
            "src/lib.rs",
            None,
            &reg_remap,
            &[],
            None,
        );

        for (final_args, mdir) in [
            (ws_member_args, "/__shardc__/ws/testing"),
            (ws_root_args, "/__shardc__/ws"),
            (reg_args, "/__shardc__/src"),
        ] {
            let req = ExecuteRequest {
                protocol_version: PROTOCOL_VERSION,
                rustc_release: "1.88.0".to_string(),
                rustc_commit_hash: "0123456789abcdef".to_string(),
                host_triple: "x86_64-unknown-linux-gnu".to_string(),
                target_triple: "x86_64-unknown-linux-gnu".to_string(),
                llvm_version: "20.1.0".to_string(),
                normalized_args: final_args,
                normalized_env: vec![crate::proto::EnvVar {
                    key: "CARGO_MANIFEST_DIR".to_string(),
                    value: mdir.to_string(),
                }],
                link_mode: LinkMode::None as i32,
                ..Default::default()
            };
            crate::coordinator::validate::validate_execute_request_args_and_env(&req)
                .unwrap_or_else(|e| panic!("validation failed for {mdir}: {e}"));
        }
    }

    #[test]
    fn infer_crate_name_and_kind_handles_rsp_two_arg_flags_double_dash_and_kinds() {
        let dir = tempfile::tempdir().unwrap();
        let rsp = dir.path().join("args.rsp");
        fs::write(
            &rsp,
            "--crate-name=my_test\n--cfg\n--test\n--crate-type\nrlib,dylib\n",
        )
        .unwrap();
        let rsp_arg = format!("@{}", rsp.display());
        assert_eq!(
            infer_crate_name_and_kind(
                LocalInvocationKind::Rustc,
                &[rsp_arg, "--".to_string(), "src/lib.rs".to_string()],
                dir.path(),
                None,
            ),
            ("my_test".to_string(), "lib".to_string())
        );

        assert_eq!(
            infer_crate_name_and_kind(
                LocalInvocationKind::Rustc,
                &[
                    "--crate-name".to_string(),
                    "build_script_build".to_string(),
                    "--test".to_string(),
                ],
                dir.path(),
                None,
            ),
            ("build_script_build".to_string(), "build.rs".to_string())
        );

        assert_eq!(
            infer_crate_name_and_kind(
                LocalInvocationKind::Rustc,
                &[
                    "--crate-name".to_string(),
                    "integration".to_string(),
                    "--test".to_string(),
                ],
                dir.path(),
                None,
            ),
            ("integration".to_string(), "test".to_string())
        );

        assert_eq!(
            infer_crate_name_and_kind(
                LocalInvocationKind::ClippyDriver,
                &[
                    "/usr/bin/rustc".to_string(),
                    "--crate-name".to_string(),
                    "foo".to_string(),
                    "--".to_string(),
                    "--test".to_string(),
                ],
                dir.path(),
                None,
            ),
            ("foo".to_string(), "clippy".to_string())
        );
    }

    #[test]
    fn should_omit_output_blobs_respects_thin_target_hydrate_crates_normalization() {
        let hydrate = vec!["goblin".to_string(), " my-crate ".to_string()];

        // Thin ./target disabled -> always false.
        assert!(!should_omit_output_blobs(
            false,
            false,
            false,
            Some("other"),
            &hydrate
        ));

        // Non-proc-macro remote link -> always false.
        assert!(!should_omit_output_blobs(
            true,
            true,
            false,
            Some("other"),
            &hydrate
        ));

        // Proc-macro remote link still respects thin ./target + hydrate opt-in.
        assert!(should_omit_output_blobs(
            true,
            true,
            true,
            Some("other_macro"),
            &hydrate
        ));
        assert!(!should_omit_output_blobs(
            true,
            true,
            true,
            Some("my_crate"),
            &hydrate
        ));

        // Exact and hyphen/whitespace-normalized matches hydrate (omit = false).
        assert!(!should_omit_output_blobs(
            true,
            false,
            false,
            Some("goblin"),
            &hydrate
        ));
        assert!(!should_omit_output_blobs(
            true,
            false,
            false,
            Some("my_crate"),
            &hydrate
        ));
        assert!(!should_omit_output_blobs(
            true,
            false,
            false,
            Some("my-crate"),
            &hydrate
        ));

        // Non-matching or missing crate name omits output blobs when thin ./target is enabled.
        assert!(should_omit_output_blobs(
            true,
            false,
            false,
            Some("other_crate"),
            &hydrate
        ));
        assert!(should_omit_output_blobs(
            true,
            false,
            false,
            None,
            &hydrate
        ));
    }

    #[test]
    fn should_stub_linked_binary_matrix_excludes_cdylib_proc_macro_and_no_cache() {
        use crate::config::ThinBinariesMode;

        let linux = "x86_64-unknown-linux-gnu";
        let wasm = "wasm32-unknown-unknown";
        let hydrate = vec!["pinned_bin".to_string(), "my-test".to_string()];
        let all_kinds = [
            RemoteLinkKind::None,
            RemoteLinkKind::Bin,
            RemoteLinkKind::Test,
            RemoteLinkKind::ProcMacro,
            RemoteLinkKind::Cdylib,
        ];

        for mode in [
            ThinBinariesMode::Off,
            ThinBinariesMode::Tests,
            ThinBinariesMode::All,
        ] {
            for kind in all_kinds {
                assert!(
                    !should_stub_linked_binary(false, mode, kind, linux, false, Some("app"), &[]),
                    "thin_target_enabled=false must always be false ({mode:?}, {kind:?})"
                );
                assert!(
                    !should_stub_linked_binary(true, mode, kind, linux, true, Some("app"), &[]),
                    "no_cache=true must always be false ({mode:?}, {kind:?})"
                );
                assert!(
                    !should_stub_linked_binary(
                        true,
                        mode,
                        kind,
                        linux,
                        false,
                        Some("build_script_build"),
                        &[],
                    ),
                    "build_script_* must always be false ({mode:?}, {kind:?})"
                );
                assert!(
                    !should_stub_linked_binary(true, mode, kind, wasm, false, Some("app"), &[]),
                    "wasm32-unknown-unknown must never emit exec stubs ({mode:?}, {kind:?})"
                );
            }
        }

        // Off mode disables all binary stubbing.
        for kind in all_kinds {
            assert!(!should_stub_linked_binary(
                true,
                ThinBinariesMode::Off,
                kind,
                linux,
                false,
                Some("app"),
                &[],
            ));
        }

        // Tests mode stubs ONLY RemoteLinkKind::Test (disabled on Windows hosts).
        let tests_expect = cfg!(not(windows));
        assert_eq!(
            should_stub_linked_binary(
                true,
                ThinBinariesMode::Tests,
                RemoteLinkKind::Test,
                linux,
                false,
                Some("it_test"),
                &hydrate,
            ),
            tests_expect
        );
        for kind in [
            RemoteLinkKind::None,
            RemoteLinkKind::Bin,
            RemoteLinkKind::ProcMacro,
            RemoteLinkKind::Cdylib,
        ] {
            assert!(
                !should_stub_linked_binary(
                    true,
                    ThinBinariesMode::Tests,
                    kind,
                    linux,
                    false,
                    Some("app"),
                    &[],
                ),
                "Tests mode must exclude {kind:?}"
            );
        }

        // All mode stubs Test + Bin on non-Windows, strictly excluding Cdylib, ProcMacro, None, and Windows targets.
        assert_eq!(
            should_stub_linked_binary(
                true,
                ThinBinariesMode::All,
                RemoteLinkKind::Test,
                linux,
                false,
                Some("it_test"),
                &hydrate,
            ),
            tests_expect
        );
        assert_eq!(
            should_stub_linked_binary(
                true,
                ThinBinariesMode::All,
                RemoteLinkKind::Bin,
                linux,
                false,
                Some("app_bin"),
                &hydrate,
            ),
            tests_expect
        );
        assert!(!should_stub_linked_binary(
            true,
            ThinBinariesMode::All,
            RemoteLinkKind::Bin,
            "x86_64-pc-windows-msvc",
            false,
            Some("app_bin"),
            &hydrate,
        ));
        assert!(!should_stub_linked_binary(
            true,
            ThinBinariesMode::All,
            RemoteLinkKind::Test,
            "x86_64-pc-windows-msvc",
            false,
            Some("it_test"),
            &hydrate,
        ));
        assert!(!should_stub_linked_binary(
            true,
            ThinBinariesMode::All,
            RemoteLinkKind::Bin,
            wasm,
            false,
            Some("app_bin"),
            &hydrate,
        ));
        for kind in [
            RemoteLinkKind::None,
            RemoteLinkKind::ProcMacro,
            RemoteLinkKind::Cdylib,
        ] {
            assert!(
                !should_stub_linked_binary(
                    true,
                    ThinBinariesMode::All,
                    kind,
                    linux,
                    false,
                    Some("app"),
                    &[],
                ),
                "All mode must exclude {kind:?}"
            );
        }

        // thin_target_hydrate_crates normalization (`-` <-> `_`) opts crates out of stubbing.
        assert!(!should_stub_linked_binary(
            true,
            ThinBinariesMode::All,
            RemoteLinkKind::Bin,
            linux,
            false,
            Some("pinned_bin"),
            &hydrate,
        ));
        assert!(!should_stub_linked_binary(
            true,
            ThinBinariesMode::Tests,
            RemoteLinkKind::Test,
            linux,
            false,
            Some("my_test"),
            &hydrate,
        ));
        assert!(!should_stub_linked_binary(
            true,
            ThinBinariesMode::Tests,
            RemoteLinkKind::Test,
            linux,
            false,
            Some("my-test"),
            &hydrate,
        ));
    }

    #[test]
    fn resolve_exec_stub_shebang_path_rejects_invalid_or_overlong_coordinator_url() {
        let tmp = TempDir::new().unwrap();
        let mut config = Config::default();
        config.data_dir = Some(tmp.path().to_path_buf());

        for bad_url in [
            String::new(),
            "http://127.0.0.1:8080/with space".to_string(),
            "http://127.0.0.1:8080/\n".to_string(),
            format!("http://example.com/{}", "a".repeat(512)),
        ] {
            config.client.coordinator_url = bad_url.clone();
            assert!(
                resolve_exec_stub_shebang_path(&config).is_none(),
                "expected None for invalid coordinator_url {bad_url:?}"
            );
        }

        config.client.coordinator_url = "http://127.0.0.1:19999".to_string();
        assert!(resolve_exec_stub_shebang_path(&config).is_some());
    }

    #[test]
    fn try_finalize_remote_missing_shadow_stub_evicts_mapping_and_falls_back() {
        use crate::client::dag::{SHADOW_MAPPING_VERSION, ShadowArtifactEntry, ShadowMapping};

        let tmp = TempDir::new().unwrap();
        let dag_store = DagStore::new(tmp.path().join("dag"));
        let macos_digest = blake3::hash(b"macos-dylib").to_hex().to_string();
        let shadow_so_digest = blake3::hash(b"linux-shadow-so").to_hex().to_string();
        let worker_host = "x86_64-unknown-linux-gnu";

        let mapping_rec = ShadowMapping {
            version: SHADOW_MAPPING_VERSION,
            worker_host_triple: worker_host.to_string(),
            rustc_release: "1.99.0".to_string(),
            rustc_commit_hash: "abc123".to_string(),
            rlib: None,
            rmeta: None,
            so: Some(ShadowArtifactEntry {
                filename: "libpm.so".to_string(),
                digest: shadow_so_digest.clone(),
                size_bytes: 512,
                is_executable: true,
                artifact_kind: ArtifactKind::So,
                source_macos_digest: macos_digest.clone(),
            }),
            linked_glibc: Some((2, 35)),
            transitive_rlibs: Vec::new(),
        };
        dag_store
            .record_shadow_mapping(&macos_digest, worker_host, &mapping_rec)
            .unwrap();
        assert!(
            dag_store
                .load_shadow_mapping(&macos_digest, worker_host)
                .unwrap()
                .is_some()
        );

        let mut shadow_so_to_macos = HashMap::new();
        shadow_so_to_macos.insert(shadow_so_digest.clone(), macos_digest.clone());

        let path_mapping = PathMapping {
            src_root: tmp.path().join("src"),
            out_dir_root: None,
            emit_root: tmp.path().join("emit"),
            dep_dirs: Vec::new(),
            native_dirs: Vec::new(),
            canonical_manifest_dir: None,
            canonical_ws_root: None,
            ws_manifest_host_path: None,
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
            emit_renames: Vec::new(),
        };
        let cfg = Config {
            data_dir: Some(tmp.path().join("data")),
            client: crate::config::ClientConfig {
                trace_file: Some(tmp.path().join("trace.jsonl")),
                ..Default::default()
            },
            ..Default::default()
        };
        let mut trace = start_trace_session(&cfg, &["lib.rs".to_string()], tmp.path(), &HashMap::new(), None);
        let outcome = try_finalize_remote(
            Ok(RemoteDaemonOutcome::MissingStubs {
                missing_stubs: vec![(shadow_so_digest, tmp.path().join("libpm.dylib"))],
                stats: Default::default(),
            }),
            &path_mapping,
            None,
            tmp.path(),
            &HashMap::new(),
            &dag_store,
            &[],
            &[],
            None,
            false,
            false,
            None,
            false,
            false,
            false,
            false,
            false,
            None,
            None,
            false,
            &shadow_so_to_macos,
            Some(worker_host),
            trace.as_mut(),
        );
        match outcome {
            FinalizeRemoteOutcome::Fallback { reason, .. } => {
                assert_eq!(reason.as_deref(), Some("shadow_proc_macro_cas_evicted"));
            }
            _ => panic!("expected Fallback on evicted shadow proc-macro stub"),
        }
        assert!(
            dag_store
                .load_shadow_mapping(&macos_digest, worker_host)
                .unwrap()
                .is_none()
        );
        let t = trace.unwrap();
        assert_eq!(t.outcome(), "local_fallback");
        assert_eq!(t.fallback_reason(), Some("shadow_proc_macro_cas_evicted"));
    }

    #[test]
    fn promote_speculative_result_records_host_build_recipe() {
        let tmp = TempDir::new().unwrap();
        let dag_dir = tmp.path().join("dag");
        let dag_store = DagStore::new(dag_dir.clone());
        let emit_root = tmp.path().join("emit");
        let staging_dir = tempfile::TempDir::new().unwrap();

        let rlib_path = staging_dir.path().join("libfoo.rlib");
        fs::write(&rlib_path, b"fake-rlib-bytes").unwrap();
        let rlib_digest = DagStore::hash_file(&rlib_path).unwrap();

        let recipe = BuildRecipe {
            version: BUILD_RECIPE_VERSION,
            crate_name: "foo".to_string(),
            is_proc_macro: false,
            host_triple: "aarch64-apple-darwin".to_string(),
            target_triple: "aarch64-apple-darwin".to_string(),
            rustc_release: "1.99.0".to_string(),
            rustc_commit_hash: "abc123".to_string(),
            rustc_commit_date: "2026-10-01".to_string(),
            llvm_version: "22.1".to_string(),
            normalized_args: vec![
                "--crate-name".to_string(),
                "foo".to_string(),
                "/__shardc__/src/lib.rs".to_string(),
            ],
            input_rs_abs: tmp.path().join("src/lib.rs"),
            input_rs_arg_idx: 2,
            input_rs_is_relative: false,
            manifest_dir: Some(tmp.path().to_path_buf()),
            cwd: tmp.path().to_path_buf(),
            out_dir_env: None,
            normalized_env: Vec::new(),
            direct_externs: Vec::new(),
            cli_native_libs: Vec::new(),
            has_untracked_externs: false,
            has_native_search_dirs: false,
        };

        let spec_res = SpeculativeCompileResult {
            staging_dir,
            exit_code: 0,
            stdout: Vec::new(),
            stderr_raw: Vec::new(),
            duration_ms: 12,
        };
        let out = promote_speculative_result(
            spec_res,
            &emit_root,
            &dag_store,
            &[],
            &[],
            Some(&recipe),
        )
        .unwrap();

        assert_eq!(out.exit_code, 0);
        assert!(emit_root.join("libfoo.rlib").is_file());
        let recipe_file = dag_dir
            .join(&rlib_digest[0..2])
            .join(&rlib_digest[2..4])
            .join(format!("{rlib_digest}.recipe.json"));
        assert!(recipe_file.is_file());
        assert_eq!(
            dag_store.load_build_recipe(&rlib_digest).unwrap().as_ref(),
            Some(&recipe)
        );
    }

    #[test]
    fn compute_needs_external_sysroot_uses_darwin_os_runtime_libs_and_framework_token() {
        let tmp = TempDir::new().unwrap();
        let base_classified = ClassifiedRemote {
            input_rs_abs: tmp.path().join("src/main.rs"),
            input_rs_arg_idx: 0,
            input_rs_is_relative: true,
            client_out_dir: tmp.path().join("target/debug"),
            derived_target_root: None,
            cargo_target_dir: None,
            target_triple: Some("aarch64-apple-darwin".to_string()),
            crate_name: Some("app".to_string()),
            opt_level: "0".to_string(),
            split_debuginfo: None,
            is_metadata_only: false,
            is_proc_macro_crate: false,
            crate_time_kind: CrateTimeKind::Bin,
            remote_link_kind: RemoteLinkKind::Bin,
            json_artifacts_requested: false,
            direct_externs: Vec::new(),
            dep_search_dirs: Vec::new(),
            native_search_dirs: Vec::new(),
            verbatim_static_files: Vec::new(),
            cli_native_libs: Vec::new(),
            external_native_search_dirs: Vec::new(),
            external_framework_search_dirs: Vec::new(),
            requires_external_native_linking: false,
            has_user_src_remap: false,
            has_any_user_remap_prefix: false,
            debuginfo_enabled: false,
            linker_plugin_lto: false,
            transparent_thinlto_eligible_args: false,
            extra_filename: None,
            normalized_args: Vec::new(),
        };
        let pm_classified = ClassifiedRemote {
            is_proc_macro_crate: true,
            remote_link_kind: RemoteLinkKind::ProcMacro,
            ..base_classified.clone()
        };

        // Proactive mapping preserves NativeLibKind::Framework -> ExternalLibKind::Framework.
        let proactive_fw = build_proactive_external_lib_requests(
            &[NativeLibSpec {
                kind: NativeLibKind::Framework,
                name: "Security".to_string(),
                verbatim: false,
                bundle: false,
            }],
            &[NativeLibSpec {
                kind: NativeLibKind::Dylib,
                name: "System".to_string(),
                verbatim: false,
                bundle: false,
            }],
        );
        assert_eq!(
            proactive_fw,
            vec![
                ExternalLibRequest {
                    kind: ExternalLibKind::Framework,
                    name: "Security".to_string(),
                    verbatim: false,
                },
                ExternalLibRequest {
                    kind: ExternalLibKind::Dylib,
                    name: "System".to_string(),
                    verbatim: false,
                },
            ]
        );

        // On Darwin: standard OS runtime libs (System/iconv/resolv/objc) and SDK frameworks
        // (with empty external_framework_search_dirs) do NOT trigger external sysroot.
        let darwin_std_libs = build_proactive_external_lib_requests(
            &[
                NativeLibSpec {
                    kind: NativeLibKind::Dylib,
                    name: "System".to_string(),
                    verbatim: false,
                    bundle: false,
                },
                NativeLibSpec {
                    kind: NativeLibKind::Dylib,
                    name: "iconv".to_string(),
                    verbatim: false,
                    bundle: false,
                },
                NativeLibSpec {
                    kind: NativeLibKind::Dylib,
                    name: "resolv".to_string(),
                    verbatim: false,
                    bundle: false,
                },
                NativeLibSpec {
                    kind: NativeLibKind::Dylib,
                    name: "objc".to_string(),
                    verbatim: false,
                    bundle: false,
                },
            ],
            &[],
        );
        assert_eq!(
            compute_needs_external_sysroot(
                &base_classified,
                &darwin_std_libs,
                "aarch64-apple-darwin",
            ),
            (false, false)
        );
        assert_eq!(
            compute_needs_external_sysroot(
                &base_classified,
                &proactive_fw,
                "aarch64-apple-darwin",
            ),
            (false, false)
        );
        // Proc-macro on Darwin treats Framework as disallowed external dylib -> proc_macro_has_external_dylib = true
        // (needs_external remains false when external_framework_search_dirs is empty, and becomes true when non-empty).
        assert_eq!(
            compute_needs_external_sysroot(&pm_classified, &proactive_fw, "aarch64-apple-darwin"),
            (false, true)
        );
        let pm_ext_fw_classified = ClassifiedRemote {
            is_proc_macro_crate: true,
            remote_link_kind: RemoteLinkKind::ProcMacro,
            external_framework_search_dirs: vec![PathBuf::from("/opt/homebrew/Frameworks")],
            ..base_classified.clone()
        };
        assert_eq!(
            compute_needs_external_sysroot(
                &pm_ext_fw_classified,
                &proactive_fw,
                "aarch64-apple-darwin",
            ),
            (true, true)
        );

        // External framework search dir triggers needs_external on Darwin even for Framework dep.
        let ext_fw_classified = ClassifiedRemote {
            external_framework_search_dirs: vec![PathBuf::from("/opt/homebrew/Frameworks")],
            ..base_classified.clone()
        };
        assert_eq!(
            compute_needs_external_sysroot(
                &ext_fw_classified,
                &proactive_fw[..1],
                "aarch64-apple-darwin",
            ),
            (true, false)
        );

        // Linux lib `c` is NOT a Darwin standard runtime lib -> needs_external = true on Darwin.
        let linux_c = vec![ExternalLibRequest {
            kind: ExternalLibKind::Dylib,
            name: "c".to_string(),
            verbatim: false,
        }];
        assert_eq!(
            compute_needs_external_sysroot(&base_classified, &linux_c, "aarch64-apple-darwin"),
            (true, false)
        );
        assert_eq!(
            compute_needs_external_sysroot(&pm_classified, &linux_c, "aarch64-apple-darwin"),
            (true, true)
        );

        // On Linux: Darwin `System` and any stray `Framework` DAG dep require external sysroot
        // (so Linux augmented sysroot fails closed on Framework).
        assert_eq!(
            compute_needs_external_sysroot(
                &base_classified,
                &proactive_fw[1..2],
                "x86_64-unknown-linux-gnu",
            ),
            (true, false)
        );
        assert_eq!(
            compute_needs_external_sysroot(
                &base_classified,
                &proactive_fw[..1],
                "x86_64-unknown-linux-gnu",
            ),
            (true, false)
        );

        // missing_lib_token_to_request parses `framework:<Name>` and ignores empty `framework:`.
        assert_eq!(
            missing_lib_token_to_request("framework:Security"),
            ExternalLibRequest {
                kind: ExternalLibKind::Framework,
                name: "Security".to_string(),
                verbatim: false,
            }
        );
        assert_eq!(
            missing_lib_token_to_request("framework:"),
            ExternalLibRequest {
                kind: ExternalLibKind::AnyHint,
                name: "framework:".to_string(),
                verbatim: false,
            }
        );
    }

    #[test]
    fn compute_needs_external_sysroot_resolves_windows_msvc_static_lib_in_native_dir() {
        let tmp = TempDir::new().unwrap();
        let native_dir = tmp.path().join("native");
        fs::create_dir_all(&native_dir).unwrap();
        fs::write(native_dir.join("FOO.LIB"), b"coff lib").unwrap();
        fs::write(native_dir.join("libbar.a"), b"fallback gnu ar").unwrap();

        let classified = ClassifiedRemote {
            input_rs_abs: tmp.path().join("src/main.rs"),
            input_rs_arg_idx: 0,
            input_rs_is_relative: true,
            client_out_dir: tmp.path().join("target/debug"),
            derived_target_root: None,
            cargo_target_dir: None,
            target_triple: Some("x86_64-pc-windows-msvc".to_string()),
            crate_name: Some("win_app".to_string()),
            opt_level: "0".to_string(),
            split_debuginfo: None,
            is_metadata_only: false,
            is_proc_macro_crate: false,
            crate_time_kind: CrateTimeKind::Bin,
            remote_link_kind: RemoteLinkKind::Bin,
            json_artifacts_requested: false,
            direct_externs: Vec::new(),
            dep_search_dirs: Vec::new(),
            native_search_dirs: vec![SearchDir {
                path: native_dir,
                idx: 0,
            }],
            verbatim_static_files: Vec::new(),
            cli_native_libs: Vec::new(),
            external_native_search_dirs: Vec::new(),
            external_framework_search_dirs: Vec::new(),
            requires_external_native_linking: false,
            has_user_src_remap: false,
            has_any_user_remap_prefix: false,
            debuginfo_enabled: false,
            linker_plugin_lto: false,
            transparent_thinlto_eligible_args: false,
            extra_filename: None,
            normalized_args: Vec::new(),
        };

        let resolved_reqs = vec![
            ExternalLibRequest {
                kind: ExternalLibKind::Static,
                name: "foo".to_string(),
                verbatim: false,
            },
            ExternalLibRequest {
                kind: ExternalLibKind::Static,
                name: "bar".to_string(),
                verbatim: false,
            },
        ];
        assert_eq!(
            compute_needs_external_sysroot(&classified, &resolved_reqs, "x86_64-pc-windows-msvc"),
            (false, false)
        );

        let missing_reqs = vec![ExternalLibRequest {
            kind: ExternalLibKind::Static,
            name: "missing".to_string(),
            verbatim: false,
        }];
        assert_eq!(
            compute_needs_external_sysroot(&classified, &missing_reqs, "x86_64-pc-windows-msvc"),
            (true, false)
        );
    }

    #[test]
    fn is_remote_link_target_eligible_gates_darwin_debuginfo_and_proc_macro() {
        let darwin = "aarch64-apple-darwin";
        let linux = "x86_64-unknown-linux-gnu";
        let musl = "x86_64-unknown-linux-musl";
        let glibc = Some(GlibcVersion {
            major: 2,
            minor: 35,
        });

        // Native Apple Silicon bin/--test with debuginfo=0 is eligible (no glibc needed).
        assert_eq!(
            is_remote_link_target_eligible(
                darwin,
                darwin,
                None,
                RemoteLinkKind::Bin,
                false,
                None,
                false,
                false
            ),
            Ok(())
        );
        assert_eq!(
            is_remote_link_target_eligible(
                darwin,
                darwin,
                None,
                RemoteLinkKind::Test,
                false,
                None,
                false,
                false
            ),
            Ok(())
        );
        // Debuginfo enabled without dsymutil worker falls back locally with darwin_debuginfo_local_link.
        assert_eq!(
            is_remote_link_target_eligible(
                darwin,
                darwin,
                None,
                RemoteLinkKind::Bin,
                true,
                None,
                false,
                false
            ),
            Err("darwin_debuginfo_local_link")
        );
        // Debuginfo enabled WITH dsymutil worker is eligible unless split-debuginfo=off.
        assert_eq!(
            is_remote_link_target_eligible(
                darwin,
                darwin,
                None,
                RemoteLinkKind::Bin,
                true,
                None,
                true,
                false
            ),
            Ok(())
        );
        assert_eq!(
            is_remote_link_target_eligible(
                darwin,
                darwin,
                None,
                RemoteLinkKind::Bin,
                true,
                Some("unpacked"),
                true,
                false
            ),
            Ok(())
        );
        assert_eq!(
            is_remote_link_target_eligible(
                darwin,
                darwin,
                None,
                RemoteLinkKind::Bin,
                true,
                Some("off"),
                true,
                false
            ),
            Err("darwin_debuginfo_local_link")
        );
        // Proc-macros and cdylib on Darwin remain ineligible for remote linking.
        assert_eq!(
            is_remote_link_target_eligible(
                darwin,
                darwin,
                None,
                RemoteLinkKind::ProcMacro,
                false,
                None,
                true,
                false
            ),
            Err("ineligible_remote_link_target")
        );
        assert_eq!(
            is_remote_link_target_eligible(
                darwin,
                darwin,
                None,
                RemoteLinkKind::Cdylib,
                false,
                None,
                true,
                false
            ),
            Err("ineligible_remote_link_target")
        );
        assert_eq!(
            is_remote_link_target_eligible(
                darwin,
                darwin,
                None,
                RemoteLinkKind::None,
                false,
                None,
                true,
                false
            ),
            Err("ineligible_remote_link_target")
        );
        // Non-arm64 Darwin and cross-host Darwin targets are ineligible.
        assert_eq!(
            is_remote_link_target_eligible(
                "x86_64-apple-darwin",
                "x86_64-apple-darwin",
                None,
                RemoteLinkKind::Bin,
                false,
                None,
                true,
                false,
            ),
            Err("ineligible_remote_link_target")
        );
        assert_eq!(
            is_remote_link_target_eligible(
                linux,
                darwin,
                glibc,
                RemoteLinkKind::Bin,
                false,
                None,
                true,
                false
            ),
            Err("ineligible_remote_link_target")
        );

        // Linux glibc: bin, test, proc-macro, and cdylib are eligible; None is ineligible.
        assert_eq!(
            is_remote_link_target_eligible(
                linux,
                linux,
                glibc,
                RemoteLinkKind::Bin,
                true,
                None,
                false,
                false
            ),
            Ok(())
        );
        assert_eq!(
            is_remote_link_target_eligible(
                linux,
                linux,
                glibc,
                RemoteLinkKind::Test,
                true,
                None,
                false,
                false
            ),
            Ok(())
        );
        assert_eq!(
            is_remote_link_target_eligible(
                linux,
                linux,
                glibc,
                RemoteLinkKind::ProcMacro,
                true,
                None,
                false,
                false
            ),
            Ok(())
        );
        assert_eq!(
            is_remote_link_target_eligible(
                linux,
                linux,
                glibc,
                RemoteLinkKind::Cdylib,
                true,
                None,
                false,
                false
            ),
            Ok(())
        );
        assert_eq!(
            is_remote_link_target_eligible(
                linux,
                linux,
                glibc,
                RemoteLinkKind::None,
                true,
                None,
                false,
                false
            ),
            Err("ineligible_remote_link_target")
        );
        assert_eq!(
            is_remote_link_target_eligible(
                linux,
                linux,
                None,
                RemoteLinkKind::Bin,
                false,
                None,
                false,
                false
            ),
            Err("ineligible_remote_link_target")
        );
        assert_eq!(
            is_remote_link_target_eligible(
                musl,
                musl,
                glibc,
                RemoteLinkKind::Bin,
                false,
                None,
                false,
                false
            ),
            Err("ineligible_remote_link_target")
        );
        assert_eq!(
            is_remote_link_target_eligible(
                linux,
                "aarch64-unknown-linux-gnu",
                glibc,
                RemoteLinkKind::Bin,
                false,
                None,
                false,
                false,
            ),
            Err("ineligible_remote_link_target")
        );

        // Self-contained wasm32-unknown-unknown: Bin and Cdylib are eligible from both
        // Linux and macOS hosts (even with client_glibc = None); Test and ProcMacro are not.
        let wasm = "wasm32-unknown-unknown";
        for host in [linux, darwin] {
            assert_eq!(
                is_remote_link_target_eligible(
                    host,
                    wasm,
                    None,
                    RemoteLinkKind::Bin,
                    false,
                    None,
                    false,
                    false,
                ),
                Ok(())
            );
            assert_eq!(
                is_remote_link_target_eligible(
                    host,
                    wasm,
                    None,
                    RemoteLinkKind::Cdylib,
                    false,
                    None,
                    false,
                    false,
                ),
                Ok(())
            );
            assert_eq!(
                is_remote_link_target_eligible(
                    host,
                    wasm,
                    None,
                    RemoteLinkKind::Test,
                    false,
                    None,
                    false,
                    false,
                ),
                Err("ineligible_remote_link_target")
            );
            assert_eq!(
                is_remote_link_target_eligible(
                    host,
                    wasm,
                    None,
                    RemoteLinkKind::ProcMacro,
                    false,
                    None,
                    false,
                    false,
                ),
                Err("ineligible_remote_link_target")
            );
        }

        // Windows MSVC: native x86_64-pc-windows-msvc Bin, Test, and Cdylib are eligible
        // (with or without debuginfo); ProcMacro, None, and cross-host targets are ineligible.
        let win_msvc = "x86_64-pc-windows-msvc";
        for kind in [RemoteLinkKind::Bin, RemoteLinkKind::Test, RemoteLinkKind::Cdylib] {
            for dbg in [false, true] {
                assert_eq!(
                    is_remote_link_target_eligible(
                        win_msvc,
                        win_msvc,
                        None,
                        kind,
                        dbg,
                        None,
                        false,
                        false,
                    ),
                    Ok(())
                );
            }
        }
        for kind in [RemoteLinkKind::ProcMacro, RemoteLinkKind::None] {
            assert_eq!(
                is_remote_link_target_eligible(
                    win_msvc,
                    win_msvc,
                    None,
                    kind,
                    false,
                    None,
                    false,
                    false,
                ),
                Err("ineligible_remote_link_target")
            );
        }
        assert_eq!(
            is_remote_link_target_eligible(
                linux,
                win_msvc,
                glibc,
                RemoteLinkKind::Bin,
                false,
                None,
                false,
                false,
            ),
            Err("ineligible_remote_link_target")
        );
        assert_eq!(
            is_remote_link_target_eligible(
                "aarch64-pc-windows-msvc",
                "aarch64-pc-windows-msvc",
                None,
                RemoteLinkKind::Bin,
                false,
                None,
                false,
                false,
            ),
            Err("ineligible_remote_link_target")
        );
    }

    #[test]
    fn wrap_darwin_debug_link_eligibility_and_packed_split_debuginfo_rewrite() {
        let darwin = "aarch64-apple-darwin";
        assert_eq!(
            is_remote_link_target_eligible(
                darwin,
                darwin,
                None,
                RemoteLinkKind::Bin,
                true,
                Some("unpacked"),
                true,
                false,
            ),
            Ok(())
        );
        assert_eq!(
            is_remote_link_target_eligible(
                darwin,
                darwin,
                None,
                RemoteLinkKind::Bin,
                true,
                Some("packed"),
                true,
                false,
            ),
            Ok(())
        );
        assert_eq!(
            is_remote_link_target_eligible(
                darwin,
                darwin,
                None,
                RemoteLinkKind::Bin,
                true,
                Some("unpacked"),
                false,
                false,
            ),
            Err("darwin_debuginfo_local_link")
        );
        assert_eq!(
            is_remote_link_target_eligible(
                darwin,
                darwin,
                None,
                RemoteLinkKind::Bin,
                true,
                Some("off"),
                true,
                false,
            ),
            Err("darwin_debuginfo_local_link")
        );

        // Verify finalize_remote_normalized_args keeps input_rs_arg_idx intact (pointing at src/main.rs
        // after "--"), strips all split-debuginfo variants before "--" (leaving post-"--" untouched),
        // and inserts "-C", "split-debuginfo=packed" immediately before "--".
        let remap = vec![
            "--remap-path-prefix".to_string(),
            "/__shardc__/src=.".to_string(),
        ];
        let extra = vec!["-L".to_string(), "dependency=/__shardc__/deps/0".to_string()];
        let args = vec![
            "--crate-name".to_string(),
            "my_bin".to_string(),
            "-C".to_string(),
            "debuginfo=2".to_string(),
            "-C".to_string(),
            "split-debuginfo=unpacked".to_string(),
            "--codegen".to_string(),
            "split_debuginfo=off".to_string(),
            "--codegen=split-debuginfo=unpacked".to_string(),
            "-Csplit_debuginfo=off".to_string(),
            "--".to_string(),
            "src/main.rs".to_string(),
        ];
        let rewritten = finalize_remote_normalized_args(
            args,
            11,
            "src/main.rs",
            None,
            &remap,
            &extra,
            Some("packed"),
        );
        assert_eq!(
            rewritten,
            vec![
                "--remap-path-prefix",
                "/__shardc__/src=.",
                "--crate-name",
                "my_bin",
                "-C",
                "debuginfo=2",
                "-L",
                "dependency=/__shardc__/deps/0",
                "-C",
                "split-debuginfo=packed",
                "--",
                "/__shardc__/src/src/main.rs",
            ]
        );

        // Without "--", inserts "-C", "split-debuginfo=packed" at the end after input_rs_arg_idx rewrite.
        let no_dashdash = finalize_remote_normalized_args(
            vec![
                "--crate-name".to_string(),
                "my_bin".to_string(),
                "-Csplit-debuginfo=unpacked".to_string(),
                "src/main.rs".to_string(),
            ],
            3,
            "src/main.rs",
            Some(""),
            &[],
            &[],
            Some("packed"),
        );
        assert_eq!(
            no_dashdash,
            vec![
                "--crate-name",
                "my_bin",
                "src/main.rs",
                "-C",
                "split-debuginfo=packed",
            ]
        );

        // Linux forced split-debuginfo=off strips all variants before "--" and leaves anything after "--".
        let linux_off = finalize_remote_normalized_args(
            vec![
                "--crate-name".to_string(),
                "my_bin".to_string(),
                "-C".to_string(),
                "split-debuginfo=unpacked".to_string(),
                "--codegen=split_debuginfo=packed".to_string(),
                "-Csplit-debuginfo=unpacked".to_string(),
                "--".to_string(),
                "src/main.rs".to_string(),
                "-Csplit-debuginfo=unpacked".to_string(),
            ],
            7,
            "src/main.rs",
            None,
            &remap,
            &extra,
            Some("off"),
        );
        assert_eq!(
            linux_off,
            vec![
                "--remap-path-prefix",
                "/__shardc__/src=.",
                "--crate-name",
                "my_bin",
                "-L",
                "dependency=/__shardc__/deps/0",
                "-C",
                "split-debuginfo=off",
                "--",
                "/__shardc__/src/src/main.rs",
                "-Csplit-debuginfo=unpacked",
            ]
        );
    }

    #[test]
    fn upsert_sysroot_manifest_entries_handles_linux_and_darwin_two_mount_and_reactive_upgrade() {
        let mut manifest = vec![
            InputFile {
                canonical_path: "src/main.rs".to_string(),
                kind: InputKind::Regular as i32,
                is_executable: false,
                digest: "src_digest".to_string(),
                symlink_target: String::new(),
            },
            InputFile {
                canonical_path: "sysroot/ext".to_string(),
                kind: InputKind::TreeBundle as i32,
                is_executable: false,
                digest: "stale_ext".to_string(),
                symlink_target: String::new(),
            },
        ];

        // Linux single-mount: removes stale Darwin entries and inserts `"sysroot"`.
        let linux_meta = CachedBaseSysrootMeta {
            digest: "linux_sysroot_1".to_string(),
            byte_len: 100,
            metadata: crate::client::sysroot::SysrootMetadata {
                version: 1,
                flavor: SysrootFlavor::Linux,
                target_triple: "x86_64-unknown-linux-gnu".to_string(),
                client_glibc: Some((2, 35)),
                pt_interp: Some("/lib64/ld-linux-x86-64.so.2".to_string()),
                has_pie_crt: true,
                has_non_pie_crt: false,
                sdk_version: None,
                min_macos_version: None,
                arch: None,
                ext_dirs: Vec::new(),
                framework_dirs: Vec::new(),
                msvc_version: None,
                sdk_lib_dirs: Vec::new(),
            },
            metadata_digest: None,
            ext_digest: None,
            ext_byte_len: None,
        };
        let linux_digests = SysrootManifestDigests::from_cached_meta(&linux_meta);
        upsert_sysroot_manifest_entries(&mut manifest, &linux_digests);
        assert_eq!(manifest.len(), 2);
        assert_eq!(manifest[0].canonical_path, "src/main.rs");
        assert_eq!(manifest[1].canonical_path, "sysroot");
        assert_eq!(manifest[1].kind, InputKind::TreeBundle as i32);
        assert_eq!(manifest[1].digest, "linux_sysroot_1");

        // Darwin base SDK: removes `"sysroot"`, emits `"sysroot/metadata.json"` + `"sysroot/sdk"`.
        let darwin_base = CachedBaseSysrootMeta {
            digest: "darwin_sdk_digest".to_string(),
            byte_len: 200,
            metadata: crate::client::sysroot::SysrootMetadata {
                version: 1,
                flavor: SysrootFlavor::Darwin,
                target_triple: "aarch64-apple-darwin".to_string(),
                client_glibc: None,
                pt_interp: None,
                has_pie_crt: false,
                has_non_pie_crt: false,
                sdk_version: Some("14.5".to_string()),
                min_macos_version: Some("13.0".to_string()),
                arch: Some("arm64".to_string()),
                ext_dirs: Vec::new(),
                framework_dirs: Vec::new(),
                msvc_version: None,
                sdk_lib_dirs: Vec::new(),
            },
            metadata_digest: Some("darwin_meta_v1".to_string()),
            ext_digest: None,
            ext_byte_len: None,
        };
        let darwin_base_digests = SysrootManifestDigests::from_cached_meta(&darwin_base);
        upsert_sysroot_manifest_entries(&mut manifest, &darwin_base_digests);
        let paths: Vec<(&str, i32, &str)> = manifest
            .iter()
            .map(|e| (e.canonical_path.as_str(), e.kind, e.digest.as_str()))
            .collect();
        assert_eq!(
            paths,
            vec![
                ("src/main.rs", InputKind::Regular as i32, "src_digest"),
                (
                    "sysroot/metadata.json",
                    InputKind::Regular as i32,
                    "darwin_meta_v1"
                ),
                (
                    "sysroot/sdk",
                    InputKind::TreeBundle as i32,
                    "darwin_sdk_digest"
                ),
            ]
        );

        // Darwin reactive upgrade: adds `"sysroot/ext"` + updates `"sysroot/metadata.json"` while
        // keeping `"sysroot/sdk"` digest unchanged; SysrootManifestDigests detects the upgrade.
        let darwin_aug = CachedBaseSysrootMeta {
            metadata: crate::client::sysroot::SysrootMetadata {
                ext_dirs: vec!["ext/0".to_string()],
                ..darwin_base.metadata.clone()
            },
            metadata_digest: Some("darwin_meta_v2".to_string()),
            ext_digest: Some("darwin_ext_v1".to_string()),
            ext_byte_len: Some(64),
            ..darwin_base
        };
        let darwin_aug_digests = SysrootManifestDigests::from_cached_meta(&darwin_aug);
        assert_ne!(darwin_base_digests, darwin_aug_digests);
        assert_eq!(darwin_base_digests.primary, darwin_aug_digests.primary);

        upsert_sysroot_manifest_entries(&mut manifest, &darwin_aug_digests);
        let paths: Vec<(&str, i32, &str)> = manifest
            .iter()
            .map(|e| (e.canonical_path.as_str(), e.kind, e.digest.as_str()))
            .collect();
        assert_eq!(
            paths,
            vec![
                ("src/main.rs", InputKind::Regular as i32, "src_digest"),
                ("sysroot/ext", InputKind::TreeBundle as i32, "darwin_ext_v1"),
                (
                    "sysroot/metadata.json",
                    InputKind::Regular as i32,
                    "darwin_meta_v2"
                ),
                (
                    "sysroot/sdk",
                    InputKind::TreeBundle as i32,
                    "darwin_sdk_digest"
                ),
            ]
        );
    }

    #[test]
    fn codesign_macho_file_with_runner_signs_only_macho_executables_and_propagates_failure() {
        let dir = TempDir::new().unwrap();
        let macho = dir.path().join("app");
        let mut macho_bytes = vec![0xcf, 0xfa, 0xed, 0xfe];
        macho_bytes.extend_from_slice(&[0u8; 8]);
        macho_bytes.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
        macho_bytes.extend_from_slice(&[0u8; 16]);
        fs::write(&macho, &macho_bytes).unwrap();

        let elf = dir.path().join("linux_bin");
        fs::write(&elf, b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x02\x00\x00\x00").unwrap();

        let tiny = dir.path().join("tiny");
        fs::write(&tiny, [0xcf, 0xfa, 0xed, 0xfe, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0]).unwrap();

        // Non-executable Mach-O skips runner.
        let mut called = false;
        assert!(
            !codesign_macho_file_with_runner(&macho, false, |_| {
                called = true;
                Ok(())
            })
            .unwrap()
        );
        assert!(!called);

        // < 16-byte executable skips runner cleanly (no UnexpectedEof).
        assert!(
            !codesign_macho_file_with_runner(&tiny, true, |_| {
                called = true;
                Ok(())
            })
            .unwrap()
        );
        assert!(!called);

        // ELF executable skips runner.
        assert!(
            !codesign_macho_file_with_runner(&elf, true, |_| {
                called = true;
                Ok(())
            })
            .unwrap()
        );
        assert!(!called);

        // Executable MH_MAGIC_64 with MH_EXECUTE invokes runner and returns Ok(true).
        let mut signed_path: Option<PathBuf> = None;
        assert!(
            codesign_macho_file_with_runner(&macho, true, |p| {
                signed_path = Some(p.to_path_buf());
                Ok(())
            })
            .unwrap()
        );
        assert_eq!(signed_path.as_deref(), Some(macho.as_path()));

        // Runner failure propagates as Err (preventing persist/rename of unsigned output).
        let err = codesign_macho_file_with_runner(&macho, true, |_| {
            anyhow::bail!("codesign failed")
        })
        .unwrap_err();
        assert!(err.to_string().contains("codesign failed"));
    }

    #[test]
    fn codesign_macho_file_with_runner_signs_only_mh_execute_and_skips_mh_dsym() {
        let dir = TempDir::new().unwrap();
        let make_macho = |name: &str, filetype: u32| {
            let path = dir.path().join(name);
            let mut bytes = vec![0xcf, 0xfa, 0xed, 0xfe];
            bytes.extend_from_slice(&[0u8; 8]);
            bytes.extend_from_slice(&filetype.to_le_bytes());
            bytes.extend_from_slice(&[0u8; 16]);
            fs::write(&path, &bytes).unwrap();
            path
        };

        let mh_execute = make_macho("app", 2);
        let mh_dsym = make_macho("app.dSYM_dwarf", 10);
        let mh_object = make_macho("obj.o", 1);
        let mh_dylib = make_macho("lib.dylib", 6);

        for skip_path in [&mh_dsym, &mh_object, &mh_dylib] {
            let mut ran = false;
            assert!(
                !codesign_macho_file_with_runner(skip_path, true, |_| {
                    ran = true;
                    Ok(())
                })
                .unwrap(),
                "expected {} to be skipped",
                skip_path.display()
            );
            assert!(!ran);
        }

        let mut signed = false;
        assert!(
            codesign_macho_file_with_runner(&mh_execute, true, |_| {
                signed = true;
                Ok(())
            })
            .unwrap()
        );
        assert!(signed);
    }

    #[test]
    fn build_crate_span_wire_classifies_mac_offload_categories() {
        let cwd = Path::new("/ws");
        let env = HashMap::new();
        let ok_out = WrapOutput {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
        };
        let err_out = WrapOutput {
            exit_code: 1,
            stdout: Vec::new(),
            stderr: b"error[E0425]: cannot find value\n".to_vec(),
        };

        let mut pure = TraceSession::start(
            None,
            &[
                "--crate-name".to_string(),
                "dep".to_string(),
                "--target".to_string(),
                "aarch64-apple-darwin".to_string(),
            ],
        );
        pure.set_outcome("remote_hit", None);
        let pure_span = build_crate_span_wire(&pure, &ok_out, cwd, &env);
        assert_eq!(pure_span.offload_category, "pure_rust");
        assert_eq!(pure_span.target_triple, "aarch64-apple-darwin");
        assert_eq!(pure_span.link_mode, "");
        assert_eq!(pure_span.shadow_proc_macro_count, 0);

        let mut shadow = TraceSession::start(
            None,
            &[
                "--crate-name".to_string(),
                "uses_pm".to_string(),
                "--target".to_string(),
                "aarch64-apple-darwin".to_string(),
            ],
        );
        shadow.set_shadow_proc_macro_count(2);
        shadow.set_outcome("remote_miss", None);
        let shadow_span = build_crate_span_wire(&shadow, &ok_out, cwd, &env);
        assert_eq!(shadow_span.offload_category, "shadow_proc_macro");
        assert_eq!(shadow_span.shadow_proc_macro_count, 2);

        let mut link_nodbg = TraceSession::start(
            None,
            &[
                "--crate-name".to_string(),
                "app".to_string(),
                "--crate-type".to_string(),
                "bin".to_string(),
                "--target".to_string(),
                "aarch64-apple-darwin".to_string(),
            ],
        );
        link_nodbg.set_link_mode(Some("client_virtual_sysroot"));
        link_nodbg.set_debuginfo_enabled(false);
        link_nodbg.set_outcome("remote_miss", None);
        let link_nodbg_span = build_crate_span_wire(&link_nodbg, &ok_out, cwd, &env);
        assert_eq!(link_nodbg_span.offload_category, "remote_macho_link");
        assert_eq!(link_nodbg_span.link_mode, "client_virtual_sysroot");

        let mut link_dsym = TraceSession::start(
            None,
            &[
                "--crate-name".to_string(),
                "app_dbg".to_string(),
                "--crate-type".to_string(),
                "bin".to_string(),
                "--target".to_string(),
                "aarch64-apple-darwin".to_string(),
            ],
        );
        link_dsym.set_link_mode(Some("client_virtual_sysroot"));
        link_dsym.set_debuginfo_enabled(true);
        link_dsym.set_shadow_proc_macro_count(1);
        link_dsym.set_outcome("remote_hit", None);
        let link_dsym_span = build_crate_span_wire(&link_dsym, &ok_out, cwd, &env);
        assert_eq!(link_dsym_span.offload_category, "remote_macho_link_dsym");

        let mut fallback = TraceSession::start(None, &["--crate-name".to_string(), "fb".to_string()]);
        fallback.set_fallback("darwin_debuginfo_local_link");
        let fb_span = build_crate_span_wire(&fallback, &ok_out, cwd, &env);
        assert_eq!(fb_span.offload_category, "local_fallback");
        assert_eq!(fb_span.fallback_reason, "darwin_debuginfo_local_link");

        let err_span = build_crate_span_wire(&fallback, &err_out, cwd, &env);
        assert_eq!(err_span.offload_category, "");

        let mut pe_nodbg = TraceSession::start(
            None,
            &[
                "--crate-name".to_string(),
                "win_app".to_string(),
                "--crate-type".to_string(),
                "bin".to_string(),
                "--target".to_string(),
                "x86_64-pc-windows-msvc".to_string(),
            ],
        );
        pe_nodbg.set_link_mode(Some("client_virtual_sysroot"));
        pe_nodbg.set_debuginfo_enabled(false);
        pe_nodbg.set_outcome("remote_miss", None);
        let pe_nodbg_span = build_crate_span_wire(&pe_nodbg, &ok_out, cwd, &env);
        assert_eq!(pe_nodbg_span.offload_category, "remote_pe_link");

        let mut pe_pdb = TraceSession::start(
            None,
            &[
                "--crate-name".to_string(),
                "win_app_dbg".to_string(),
                "--crate-type".to_string(),
                "bin".to_string(),
                "--target".to_string(),
                "x86_64-pc-windows-msvc".to_string(),
            ],
        );
        pe_pdb.set_link_mode(Some("client_virtual_sysroot"));
        pe_pdb.set_debuginfo_enabled(true);
        pe_pdb.set_outcome("remote_hit", None);
        let pe_pdb_span = build_crate_span_wire(&pe_pdb, &ok_out, cwd, &env);
        assert_eq!(pe_pdb_span.offload_category, "remote_pe_link_pdb");
    }

    #[test]
    fn build_crate_span_wire_marks_clippy_offload_category_and_kind() {
        let cwd = Path::new("/ws");
        let env = HashMap::new();
        let ok_out = WrapOutput {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
        };
        let warn_err_out = WrapOutput {
            exit_code: 101,
            stdout: Vec::new(),
            stderr: b"error: Clippy lint triggered with -D warnings\n".to_vec(),
        };

        let mut clippy_ok = TraceSession::start(
            None,
            &[
                "--crate-name".to_string(),
                "my_crate".to_string(),
                "--crate-type".to_string(),
                "lib".to_string(),
            ],
        );
        clippy_ok.set_is_clippy(true);
        clippy_ok.set_outcome("remote_hit", None);
        let ok_span = build_crate_span_wire(&clippy_ok, &ok_out, cwd, &env);
        assert_eq!(ok_span.kind, CrateKindProto::CrateKindClippy as i32);
        assert_eq!(ok_span.offload_category, "remote_clippy");

        // Even when Clippy exits non-zero (e.g. -D warnings), offload_category stays ""
        // consistently with rustc compile errors while kind remains CRATE_KIND_CLIPPY.
        let err_span = build_crate_span_wire(&clippy_ok, &warn_err_out, cwd, &env);
        assert_eq!(err_span.kind, CrateKindProto::CrateKindClippy as i32);
        assert_eq!(err_span.outcome, CrateOutcomeProto::CrateOutcomeCompileError as i32);
        assert_eq!(err_span.offload_category, "");

        let mut clippy_fb = TraceSession::start(
            None,
            &["--crate-name".to_string(), "my_crate".to_string()],
        );
        clippy_fb.set_is_clippy(true);
        clippy_fb.set_fallback("no_clippy_worker");
        let fb_span = build_crate_span_wire(&clippy_fb, &ok_out, cwd, &env);
        assert_eq!(fb_span.kind, CrateKindProto::CrateKindClippy as i32);
        assert_eq!(fb_span.offload_category, "local_fallback");
        assert_eq!(fb_span.fallback_reason, "no_clippy_worker");
    }

    #[test]
    fn stderr_indicates_crate_svh_mismatch_matches_e0460_e0463_and_e0786() {
        assert!(stderr_indicates_crate_svh_mismatch(
            b"error[E0460]: found possibly newer version of crate `foo` which `bar` depends on"
        ));
        assert!(stderr_indicates_crate_svh_mismatch(
            b"error[E0463]: can't find crate for `foo` which `bar` depends on"
        ));
        assert!(stderr_indicates_crate_svh_mismatch(
            b"error[E0786]: found invalid metadata files for crate `foo`"
        ));
        assert!(stderr_indicates_crate_svh_mismatch(
            b"found possibly newer version of crate `baz`"
        ));
        assert!(stderr_indicates_crate_svh_mismatch(
            b"can't find crate for `baz`"
        ));
        assert!(stderr_indicates_crate_svh_mismatch(
            b"found invalid metadata files for crate `baz`"
        ));
        assert!(!stderr_indicates_crate_svh_mismatch(
            b"error[E0308]: mismatched types"
        ));
    }

    #[test]
    fn try_finalize_remote_falls_back_on_svh_mismatch_only_when_shadow_tainted() {
        let tmp = TempDir::new().unwrap();
        let src_root = tmp.path().join("src");
        let emit_root = tmp.path().join("emit");
        fs::create_dir_all(&src_root).unwrap();
        fs::create_dir_all(&emit_root).unwrap();
        let dag_store = DagStore::new(tmp.path().join("dag"));
        let mapping = PathMapping {
            src_root: src_root.clone(),
            out_dir_root: None,
            emit_root,
            dep_dirs: Vec::new(),
            native_dirs: Vec::new(),
            canonical_manifest_dir: None,
            canonical_ws_root: None,
            ws_manifest_host_path: None,
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
            emit_renames: Vec::new(),
        };
        let client_env = HashMap::new();

        for (code, stderr) in [
            (
                "E0460",
                b"error[E0460]: found possibly newer version of crate `dep_a`\n".to_vec(),
            ),
            (
                "E0463",
                b"error[E0463]: can't find crate for `dep_a`\n".to_vec(),
            ),
            (
                "E0786",
                b"error[E0786]: found invalid metadata files for crate `dep_a`\n".to_vec(),
            ),
        ] {
            let make_outcome = || {
                Ok(RemoteDaemonOutcome::Completed {
                    result: ActionResult {
                        exit_code: 1,
                        stdout: Vec::new(),
                        stderr: stderr.clone(),
                        outputs: Vec::new(),
                        linked_glibc: None,
                        orig_compile_ms: 0,
                        orig_worker_speed_score: 0.0,
                        embeds_canonical_src_path: false,
                        embeds_canonical_out_path: false,
                    },
                    output_blobs: HashMap::new(),
                    staged_output_files: HashMap::new(),
                    cas_pinned_digests: HashSet::new(),
                    uds_claim_guard: None,
                    from_action_cache: false,
                    was_sharded: false,
                    cas_retained: false,
                    stats: Default::default(),
                    disk_skipped_rel_paths: HashSet::new(),
                })
            };

            let tainted_outcome = try_finalize_remote(
                make_outcome(),
                &mapping,
                Some(&src_root),
                &src_root,
                &client_env,
                &dag_store,
                &[],
                &[],
                None,
                false,
                false,
                None,
                false,
                false,
                false,
                false,
                false,
                None,
                None,
                true,
                &HashMap::new(),
                None,
                None,
            );
            match tainted_outcome {
                FinalizeRemoteOutcome::Fallback {
                    disable_shardable_fallback,
                    reason,
                    ..
                } => {
                    assert!(
                        disable_shardable_fallback,
                        "{code} should disable shardable fallback"
                    );
                    assert_eq!(
                        reason.as_deref(),
                        Some("shadow_svh_mismatch_local_fallback"),
                        "{code} reason"
                    );
                }
                _ => panic!("expected Fallback for {code} when has_shadow_tainted_inputs=true"),
            }

            let mut shadow_map = HashMap::new();
            shadow_map.insert(
                blake3::hash(b"shadow_so").to_hex().to_string(),
                blake3::hash(b"macos_dylib").to_hex().to_string(),
            );
            let direct_shadow_outcome = try_finalize_remote(
                make_outcome(),
                &mapping,
                Some(&src_root),
                &src_root,
                &client_env,
                &dag_store,
                &[],
                &[],
                None,
                false,
                false,
                None,
                false,
                false,
                false,
                false,
                false,
                None,
                None,
                false,
                &shadow_map,
                None,
                None,
            );
            match direct_shadow_outcome {
                FinalizeRemoteOutcome::Fallback {
                    disable_shardable_fallback,
                    reason,
                    ..
                } => {
                    assert!(
                        disable_shardable_fallback,
                        "{code} should disable shardable fallback when shadow_so_to_macos is non-empty"
                    );
                    assert_eq!(
                        reason.as_deref(),
                        Some("shadow_svh_mismatch_local_fallback"),
                        "{code} reason"
                    );
                }
                _ => panic!(
                    "expected Fallback for {code} when shadow_so_to_macos is non-empty and has_shadow_tainted_inputs=false"
                ),
            }

            let untainted_outcome = try_finalize_remote(
                make_outcome(),
                &mapping,
                Some(&src_root),
                &src_root,
                &client_env,
                &dag_store,
                &[],
                &[],
                None,
                false,
                false,
                None,
                false,
                false,
                false,
                false,
                false,
                None,
                None,
                false,
                &HashMap::new(),
                None,
                None,
            );
            match untainted_outcome {
                FinalizeRemoteOutcome::Completed { output: out, .. } => {
                    assert_eq!(out.exit_code, 1, "{code} untainted should return Completed");
                }
                _ => panic!("expected Completed for {code} when untainted"),
            }
        }
    }

    #[test]
    fn try_finalize_remote_keeps_consistent_rlib_and_records_hints_when_pipelined_emitted() {
        let tmp = TempDir::new().unwrap();
        let src_root = tmp.path().join("src");
        let emit_root = tmp.path().join("emit");
        let staged_dir = tmp.path().join("staged");
        fs::create_dir_all(&src_root).unwrap();
        fs::create_dir_all(&emit_root).unwrap();
        fs::create_dir_all(&staged_dir).unwrap();

        let dag_store = DagStore::new(tmp.path().join("dag"));
        let rmeta_bytes = b"consistent-pipelined-rmeta";
        let rlib_bytes = b"consistent-pipelined-rlib";
        let dep_bytes =
            b"/__shardc__/emit/libbig.rlib: /__shardc__/src/lib.rs\n# env-dep:CARGO_MANIFEST_DIR=/__shardc__/src\n";

        let rmeta_digest = blake3::hash(rmeta_bytes).to_hex().to_string();
        let rlib_digest = blake3::hash(rlib_bytes).to_hex().to_string();
        let dep_digest = blake3::hash(dep_bytes).to_hex().to_string();

        // Pretend pipelined .rmeta was already written to disk.
        let rmeta_emit_path = emit_root.join("libbig.rmeta");
        fs::write(&rmeta_emit_path, rmeta_bytes).unwrap();
        let pipelined_emitted = EmittedPipelinedMetadata {
            rel_path: PathBuf::from("libbig.rmeta"),
            digest: rmeta_digest.clone(),
            rewritten_artifact_path: rmeta_emit_path.display().to_string(),
            local_fallback_remap_args: Vec::new(),
        };

        // Put .rlib in output_blobs and .d in staged_output_files (and also verify output_blobs .d).
        let mut output_blobs = HashMap::new();
        output_blobs.insert(rmeta_digest.clone(), rmeta_bytes.to_vec());
        output_blobs.insert(rlib_digest.clone(), rlib_bytes.to_vec());

        let staged_dep_path = staged_dir.join("big.d");
        fs::write(&staged_dep_path, dep_bytes).unwrap();
        let mut staged_output_files = HashMap::new();
        staged_output_files.insert(dep_digest.clone(), staged_dep_path);

        let mapping = PathMapping {
            src_root: src_root.clone(),
            out_dir_root: None,
            emit_root: emit_root.clone(),
            dep_dirs: Vec::new(),
            native_dirs: Vec::new(),
            canonical_manifest_dir: None,
            canonical_ws_root: None,
            ws_manifest_host_path: None,
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
            emit_renames: Vec::new(),
        };
        let mut client_env = HashMap::new();
        client_env.insert(
            "CARGO_MANIFEST_DIR".to_string(),
            src_root.display().to_string(),
        );

        let make_outcome = |embeds_out: bool| {
            Ok(RemoteDaemonOutcome::Completed {
                result: ActionResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    outputs: vec![
                        OutputFile {
                            rel_path: "libbig.rmeta".to_string(),
                            digest: rmeta_digest.clone(),
                            size_bytes: rmeta_bytes.len() as u64,
                            is_executable: false,
                        },
                        OutputFile {
                            rel_path: "libbig.rlib".to_string(),
                            digest: rlib_digest.clone(),
                            size_bytes: rlib_bytes.len() as u64,
                            is_executable: false,
                        },
                        OutputFile {
                            rel_path: "big.d".to_string(),
                            digest: dep_digest.clone(),
                            size_bytes: dep_bytes.len() as u64,
                            is_executable: false,
                        },
                    ],
                    linked_glibc: None,
                    orig_compile_ms: 0,
                    orig_worker_speed_score: 0.0,
                    embeds_canonical_src_path: true,
                    embeds_canonical_out_path: embeds_out,
                },
                output_blobs: output_blobs.clone(),
                staged_output_files: staged_output_files.clone(),
                cas_pinned_digests: HashSet::new(),
                uds_claim_guard: None,
                from_action_cache: false,
                was_sharded: false,
                cas_retained: false,
                stats: Default::default(),
                disk_skipped_rel_paths: HashSet::new(),
            })
        };

        // 1. Staged .d + output_blobs .rlib with pipelined_emitted = Some(...) returns Completed with hints.
        let outcome = try_finalize_remote(
            make_outcome(true),
            &mapping,
            Some(&src_root),
            &src_root,
            &client_env,
            &dag_store,
            &[],
            &[],
            Some(&pipelined_emitted),
            false,
            false,
            None,
            false,
            false,
            true,
            true,
            true,
            None,
            None,
            false,
            &HashMap::new(),
            None,
            None,
        );
        match outcome {
            FinalizeRemoteOutcome::Completed {
                output,
                pipelined_learned_hints,
                ..
            } => {
                assert_eq!(output.exit_code, 0);
                assert_eq!(
                    pipelined_learned_hints,
                    PipelinedLearnedHints {
                        manifest_env_key: Some("CARGO_MANIFEST_DIR"),
                        canonical_src_path_leak: true,
                        canonical_out_path_leak: true,
                        env_dep_mismatch_keys: Vec::new(),
                    }
                );
                assert_eq!(
                    fs::read(emit_root.join("libbig.rlib")).unwrap(),
                    rlib_bytes
                );
            }
            _ => panic!("expected Completed when pipelined_emitted is Some"),
        }

        // 2. Also verify .d in output_blobs produces identical hints when pipelined_emitted is Some.
        let mut blob_only_blobs = output_blobs.clone();
        blob_only_blobs.insert(dep_digest.clone(), dep_bytes.to_vec());
        let blob_outcome = try_finalize_remote(
            Ok(RemoteDaemonOutcome::Completed {
                result: ActionResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    outputs: vec![
                        OutputFile {
                            rel_path: "libbig.rmeta".to_string(),
                            digest: rmeta_digest.clone(),
                            size_bytes: rmeta_bytes.len() as u64,
                            is_executable: false,
                        },
                        OutputFile {
                            rel_path: "libbig.rlib".to_string(),
                            digest: rlib_digest.clone(),
                            size_bytes: rlib_bytes.len() as u64,
                            is_executable: false,
                        },
                        OutputFile {
                            rel_path: "big.d".to_string(),
                            digest: dep_digest.clone(),
                            size_bytes: dep_bytes.len() as u64,
                            is_executable: false,
                        },
                    ],
                    linked_glibc: None,
                    orig_compile_ms: 0,
                    orig_worker_speed_score: 0.0,
                    embeds_canonical_src_path: true,
                    embeds_canonical_out_path: false,
                },
                output_blobs: blob_only_blobs,
                staged_output_files: HashMap::new(),
                cas_pinned_digests: HashSet::new(),
                uds_claim_guard: None,
                from_action_cache: false,
                was_sharded: false,
                cas_retained: false,
                stats: Default::default(),
                disk_skipped_rel_paths: HashSet::new(),
            }),
            &mapping,
            Some(&src_root),
            &src_root,
            &client_env,
            &dag_store,
            &[],
            &[],
            Some(&pipelined_emitted),
            false,
            false,
            None,
            false,
            false,
            true,
            true,
            true,
            None,
            None,
            false,
            &HashMap::new(),
            None,
            None,
        );
        match blob_outcome {
            FinalizeRemoteOutcome::Completed {
                output,
                pipelined_learned_hints,
                ..
            } => {
                assert_eq!(output.exit_code, 0);
                assert_eq!(
                    pipelined_learned_hints,
                    PipelinedLearnedHints {
                        manifest_env_key: Some("CARGO_MANIFEST_DIR"),
                        canonical_src_path_leak: true,
                        canonical_out_path_leak: false,
                        env_dep_mismatch_keys: Vec::new(),
                    }
                );
            }
            _ => panic!("expected Completed for output_blobs .d when pipelined_emitted is Some"),
        }
    }

    #[test]
    fn try_finalize_remote_keeps_svh_consistent_rlib_on_env_dep_mismatch_when_pipelined_emitted() {
        let tmp = TempDir::new().unwrap();
        let src_root = tmp.path().join("src");
        let emit_root = tmp.path().join("emit");
        fs::create_dir_all(&src_root).unwrap();
        fs::create_dir_all(&emit_root).unwrap();

        let dag_store = DagStore::new(tmp.path().join("dag"));
        let rmeta_bytes = b"pipelined-rmeta-svh";
        let rlib_bytes = b"remote-rlib-matching-svh";
        let dep_bytes =
            b"/__shardc__/emit/libutil.rlib: /__shardc__/src/lib.rs\n# env-dep:CARGO=/__shardc__/bin/shardc-cargo-locate\n";

        let rmeta_digest = blake3::hash(rmeta_bytes).to_hex().to_string();
        let rlib_digest = blake3::hash(rlib_bytes).to_hex().to_string();
        let dep_digest = blake3::hash(dep_bytes).to_hex().to_string();

        let rmeta_emit_path = emit_root.join("libutil.rmeta");
        fs::write(&rmeta_emit_path, rmeta_bytes).unwrap();
        let pipelined_emitted = EmittedPipelinedMetadata {
            rel_path: PathBuf::from("libutil.rmeta"),
            digest: rmeta_digest.clone(),
            rewritten_artifact_path: rmeta_emit_path.display().to_string(),
            local_fallback_remap_args: Vec::new(),
        };

        let mut output_blobs = HashMap::new();
        output_blobs.insert(rmeta_digest.clone(), rmeta_bytes.to_vec());
        output_blobs.insert(rlib_digest.clone(), rlib_bytes.to_vec());
        output_blobs.insert(dep_digest.clone(), dep_bytes.to_vec());

        let mapping = PathMapping {
            src_root: src_root.clone(),
            out_dir_root: None,
            emit_root: emit_root.clone(),
            dep_dirs: Vec::new(),
            native_dirs: Vec::new(),
            canonical_manifest_dir: None,
            canonical_ws_root: None,
            ws_manifest_host_path: None,
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
            emit_renames: Vec::new(),
        };
        let mut client_env = HashMap::new();
        client_env.insert("CARGO".to_string(), "/usr/bin/cargo".to_string());

        let make_remote_res = || {
            Ok(RemoteDaemonOutcome::Completed {
                result: ActionResult {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    outputs: vec![
                        OutputFile {
                            rel_path: "libutil.rmeta".to_string(),
                            digest: rmeta_digest.clone(),
                            size_bytes: rmeta_bytes.len() as u64,
                            is_executable: false,
                        },
                        OutputFile {
                            rel_path: "libutil.rlib".to_string(),
                            digest: rlib_digest.clone(),
                            size_bytes: rlib_bytes.len() as u64,
                            is_executable: false,
                        },
                        OutputFile {
                            rel_path: "util.d".to_string(),
                            digest: dep_digest.clone(),
                            size_bytes: dep_bytes.len() as u64,
                            is_executable: false,
                        },
                    ],
                    linked_glibc: None,
                    orig_compile_ms: 0,
                    orig_worker_speed_score: 0.0,
                    embeds_canonical_src_path: false,
                    embeds_canonical_out_path: false,
                },
                output_blobs: output_blobs.clone(),
                staged_output_files: HashMap::new(),
                cas_pinned_digests: HashSet::new(),
                uds_claim_guard: None,
                from_action_cache: false,
                was_sharded: false,
                cas_retained: false,
                stats: Default::default(),
                disk_skipped_rel_paths: HashSet::new(),
            })
        };

        // 1. With pipelined_emitted = Some(...), keep SVH-consistent remote .rlib and truthful .d.
        let outcome = try_finalize_remote(
            make_remote_res(),
            &mapping,
            Some(&src_root),
            &src_root,
            &client_env,
            &dag_store,
            &[],
            &[],
            Some(&pipelined_emitted),
            false,
            false,
            None,
            false,
            false,
            true,
            true,
            true,
            None,
            None,
            false,
            &HashMap::new(),
            None,
            None,
        );
        match outcome {
            FinalizeRemoteOutcome::Completed {
                output,
                pipelined_learned_hints,
                ..
            } => {
                assert_eq!(output.exit_code, 0);
                assert_eq!(
                    pipelined_learned_hints.env_dep_mismatch_keys,
                    vec!["CARGO".to_string()]
                );
                assert_eq!(
                    fs::read(emit_root.join("libutil.rlib")).unwrap(),
                    rlib_bytes
                );
                let rewritten_d = fs::read_to_string(emit_root.join("util.d")).unwrap();
                assert!(
                    rewritten_d.contains("# env-dep:CARGO=/__shardc__/bin/shardc-cargo-locate\n"),
                    "unexpected .d contents: {rewritten_d}"
                );
            }
            _ => panic!("expected Completed when pipelined_emitted is Some"),
        }

        // 2. With pipelined_emitted = None, EnvDepMismatch falls back cleanly.
        let fallback_outcome = try_finalize_remote(
            make_remote_res(),
            &mapping,
            Some(&src_root),
            &src_root,
            &client_env,
            &dag_store,
            &[],
            &[],
            None,
            false,
            false,
            None,
            false,
            false,
            true,
            true,
            true,
            None,
            None,
            false,
            &HashMap::new(),
            None,
            None,
        );
        match fallback_outcome {
            FinalizeRemoteOutcome::Fallback {
                reason,
                missing_env_keys,
                ..
            } => {
                assert_eq!(reason.as_deref(), Some("materialize_env_dep_mismatch"));
                assert_eq!(missing_env_keys, vec!["CARGO".to_string()]);
            }
            _ => panic!("expected Fallback when pipelined_emitted is None"),
        }
    }

    #[test]
    fn try_finalize_remote_falls_back_on_worker_oom_with_disable_shardable_fallback() {
        let tmp = TempDir::new().unwrap();
        let src_root = tmp.path().join("src");
        let emit_root = tmp.path().join("emit");
        fs::create_dir_all(&src_root).unwrap();
        fs::create_dir_all(&emit_root).unwrap();

        let dag_store = DagStore::new(tmp.path().join("dag"));
        let mapping = PathMapping {
            src_root: src_root.clone(),
            out_dir_root: None,
            emit_root: emit_root.clone(),
            dep_dirs: Vec::new(),
            native_dirs: Vec::new(),
            canonical_manifest_dir: None,
            canonical_ws_root: None,
            ws_manifest_host_path: None,
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
            emit_renames: Vec::new(),
        };
        let client_env = HashMap::new();
        let mut trace = crate::client::trace::TraceSession::start(None, &[]);

        let outcome = try_finalize_remote(
            Ok(RemoteDaemonOutcome::Completed {
                result: ActionResult {
                    exit_code: 137,
                    stdout: Vec::new(),
                    stderr: b"shardc: compilation exceeded worker memory limit (3584 MiB)\n"
                        .to_vec(),
                    outputs: Vec::new(),
                    linked_glibc: None,
                    orig_compile_ms: 0,
                    orig_worker_speed_score: 0.0,
                    embeds_canonical_src_path: false,
                    embeds_canonical_out_path: false,
                },
                output_blobs: HashMap::new(),
                staged_output_files: HashMap::new(),
                cas_pinned_digests: HashSet::new(),
                uds_claim_guard: None,
                from_action_cache: false,
                was_sharded: false,
                cas_retained: false,
                stats: Default::default(),
                disk_skipped_rel_paths: HashSet::new(),
            }),
            &mapping,
            Some(&src_root),
            &src_root,
            &client_env,
            &dag_store,
            &[],
            &[],
            None,
            false,
            false,
            None,
            false,
            false,
            false,
            false,
            false,
            None,
            None,
            false,
            &HashMap::new(),
            None,
            Some(&mut trace),
        );
        match outcome {
            FinalizeRemoteOutcome::Fallback {
                disable_shardable_fallback,
                reason,
                user_notice,
                ..
            } => {
                assert!(disable_shardable_fallback);
                assert_eq!(reason.as_deref(), Some("worker_oom"));
                assert_eq!(
                    user_notice.as_deref(),
                    Some("remote worker ran out of memory; falling back to local rustc")
                );
            }
            _ => panic!("expected Fallback on worker OOM"),
        }
        let rec = trace.into_record(0);
        assert_eq!(rec.outcome, "local_fallback");
        assert_eq!(rec.fallback_reason.as_deref(), Some("worker_oom"));
    }

    #[test]
    fn materialize_remote_outputs_skips_overwriting_locally_healed_pipelined_crate() {
        use crate::client::dag::SHADOW_TAINT_RECORD_VERSION;

        let tmp = TempDir::new().unwrap();
        let src_root = tmp.path().join("src");
        let emit_root = tmp.path().join("emit");
        fs::create_dir_all(&src_root).unwrap();
        fs::create_dir_all(&emit_root).unwrap();

        let dag_store = DagStore::new(tmp.path().join("dag"));
        let clean_rmeta_bytes = b"clean-healed-rmeta-bytes";
        let clean_rlib_bytes = b"clean-healed-rlib-bytes";
        let clean_rmeta_path = emit_root.join("liba.rmeta");
        let clean_rlib_path = emit_root.join("liba.rlib");
        fs::write(&clean_rmeta_path, clean_rmeta_bytes).unwrap();
        fs::write(&clean_rlib_path, clean_rlib_bytes).unwrap();
        let clean_rmeta_digest = blake3::hash(clean_rmeta_bytes).to_hex().to_string();
        let clean_rlib_digest = blake3::hash(clean_rlib_bytes).to_hex().to_string();
        dag_store.record(&clean_rmeta_digest, &[]).unwrap();
        dag_store.record(&clean_rlib_digest, &[]).unwrap();

        let stale_rmeta_bytes = b"stale-tainted-rmeta-bytes".to_vec();
        let stale_rlib_bytes = b"stale-tainted-rlib-bytes".to_vec();
        let dep_bytes = b"/__shardc__/emit/liba.rlib: /__shardc__/src/lib.rs\n".to_vec();
        let stale_rmeta_digest = blake3::hash(&stale_rmeta_bytes).to_hex().to_string();
        let stale_rlib_digest = blake3::hash(&stale_rlib_bytes).to_hex().to_string();
        let dep_digest = blake3::hash(&dep_bytes).to_hex().to_string();

        let mut output_blobs = HashMap::new();
        output_blobs.insert(stale_rmeta_digest.clone(), stale_rmeta_bytes.clone());
        output_blobs.insert(stale_rlib_digest.clone(), stale_rlib_bytes.clone());
        output_blobs.insert(dep_digest.clone(), dep_bytes.clone());

        let result = ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            outputs: vec![
                OutputFile {
                    rel_path: "liba.rmeta".to_string(),
                    digest: stale_rmeta_digest.clone(),
                    size_bytes: stale_rmeta_bytes.len() as u64,
                    is_executable: false,
                },
                OutputFile {
                    rel_path: "liba.rlib".to_string(),
                    digest: stale_rlib_digest.clone(),
                    size_bytes: stale_rlib_bytes.len() as u64,
                    is_executable: false,
                },
                OutputFile {
                    rel_path: "a.d".to_string(),
                    digest: dep_digest,
                    size_bytes: dep_bytes.len() as u64,
                    is_executable: false,
                },
            ],
            linked_glibc: None,
            orig_compile_ms: 0,
            orig_worker_speed_score: 0.0,
            embeds_canonical_src_path: false,
            embeds_canonical_out_path: false,
        };

        let mapping = PathMapping {
            src_root: src_root.clone(),
            out_dir_root: None,
            emit_root: emit_root.clone(),
            dep_dirs: Vec::new(),
            native_dirs: Vec::new(),
            canonical_manifest_dir: None,
            canonical_ws_root: None,
            ws_manifest_host_path: None,
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
            emit_renames: Vec::new(),
        };
        let pipelined_emitted = EmittedPipelinedMetadata {
            rel_path: PathBuf::from("liba.rmeta"),
            digest: stale_rmeta_digest.clone(),
            rewritten_artifact_path: emit_root.join("liba.rmeta").display().to_string(),
            local_fallback_remap_args: Vec::new(),
        };
        let taint = ShadowTaintRecord {
            version: SHADOW_TAINT_RECORD_VERSION,
            crate_name: "a".to_string(),
            rustc_path: PathBuf::from("rustc"),
            raw_args: vec![
                "--crate-name".to_string(),
                "a".to_string(),
                "--out-dir".to_string(),
                emit_root.display().to_string(),
            ],
            cwd: tmp.path().to_path_buf(),
            emit_root: emit_root.clone(),
            client_env: Vec::new(),
        };
        let client_env = HashMap::new();
        let empty_staged = HashMap::new();

        let out = materialize_remote_outputs(
            &result,
            &output_blobs,
            &empty_staged,
            &mapping,
            &client_env,
            &dag_store,
            &[],
            Some(&pipelined_emitted),
            false,
            false,
            false,
            false,
            false,
            false,
            &[],
            None,
            Some(&taint),
        )
        .unwrap_or_else(|_| {
            panic!("materialize_remote_outputs should succeed while preserving healed crate")
        });
        assert_eq!(out.exit_code, 0);

        // Clean on-disk .rmeta and .rlib must be preserved, NOT overwritten by stale tainted outputs.
        assert_eq!(fs::read(&clean_rmeta_path).unwrap(), clean_rmeta_bytes);
        assert_eq!(fs::read(&clean_rlib_path).unwrap(), clean_rlib_bytes);
        // Non-rlib/rmeta output (.d) must still be written.
        assert!(emit_root.join("a.d").is_file());
        // Stale tainted DAG / pair / taint entries must NOT be recorded.
        assert!(!dag_store.is_shadow_tainted(&stale_rmeta_digest));
        assert!(!dag_store.is_shadow_tainted(&stale_rlib_digest));
        assert!(dag_store.load(&stale_rmeta_digest).unwrap().is_none());
        assert!(dag_store.load(&stale_rlib_digest).unwrap().is_none());
        assert!(dag_store.load_rmeta_pair(&stale_rlib_digest).unwrap().is_none());
        assert!(dag_store.load_rlib_pair(&stale_rmeta_digest).unwrap().is_none());
    }

    #[tokio::test]
    async fn run_wrap_rejects_non_rustc_clippy_driver_basename() {
        let tmp = TempDir::new().unwrap();
        let pkg = tmp.path().join("pkg");
        let out_dir = tmp.path().join("out");
        let bin_dir = tmp.path().join("bin");
        fs::create_dir_all(pkg.join("src")).unwrap();
        fs::create_dir_all(&out_dir).unwrap();
        fs::create_dir_all(&bin_dir).unwrap();
        fs::write(pkg.join("src/lib.rs"), "pub fn f() {}\n").unwrap();
        fs::write(pkg.join("src/main.rs"), "fn main() {}\n").unwrap();

        let probe_marker = tmp.path().join("probe.marker");
        let fake_rustdoc = bin_dir.join("rustdoc");
        fs::write(
            &fake_rustdoc,
            format!(
                "#!/bin/sh\nfor a in \"$@\"; do\n  if [ \"$a\" = \"-V\" ] || [ \"$a\" = \"-vV\" ]; then\n    echo PROBED > \"{}\"\n  fi\ndone\nexit 0\n",
                probe_marker.display()
            ),
        )
        .unwrap();
        let mut perms = fs::metadata(&fake_rustdoc).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&fake_rustdoc, perms).unwrap();

        let mut env = base_test_env();
        env.insert(
            "CARGO_MANIFEST_DIR".to_string(),
            pkg.to_string_lossy().into_owned(),
        );

        // 1. RemoteEligible (--crate-type lib) must reject before probing at wrap.rs:1131.
        let trace_lib = tmp.path().join("trace_lib.jsonl");
        let mut cfg_lib = Config {
            data_dir: Some(tmp.path().join("data_lib")),
            ..Config::default()
        };
        cfg_lib.client.trace_file = Some(trace_lib.clone());
        let args_lib = vec_args(&[
            "--crate-name",
            "demo_lib",
            "--crate-type",
            "lib",
            "--edition",
            "2021",
            "--out-dir",
            &out_dir.to_string_lossy(),
            "src/lib.rs",
        ]);
        let res_lib = run_wrap_with_env(&cfg_lib, &fake_rustdoc, &args_lib, &pkg, &env)
            .await
            .unwrap();
        assert_eq!(res_lib.exit_code, 0);
        assert!(
            !probe_marker.exists(),
            "RemoteEligible path must never probe rustdoc"
        );
        let trace_lib_line = fs::read_to_string(&trace_lib).unwrap();
        let rec_lib: crate::client::trace::TraceRecord =
            serde_json::from_str(trace_lib_line.trim()).unwrap();
        assert_eq!(
            rec_lib.fallback_reason.as_deref(),
            Some("probe_driver_unsupported")
        );

        // 2. ShardableLocalLink (--crate-type bin -L framework=/opt/fw) with a running daemon
        //    must reject before daemon probe_driver at wrap.rs:568.
        let sock_path = tmp.path().join("daemon.sock");
        let trace_bin = tmp.path().join("trace_bin.jsonl");
        let mut cfg_bin = Config {
            data_dir: Some(tmp.path().join("data_bin")),
            ..Config::default()
        };
        cfg_bin.client.coordinator_url = "http://127.0.0.1:1".to_string();
        cfg_bin.client.trace_file = Some(trace_bin.clone());

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let daemon_cfg = cfg_bin.clone();
        let daemon_sock = sock_path.clone();
        let daemon_task = tokio::spawn(async move {
            crate::client::daemon::run_daemon_with_shutdown(
                &daemon_cfg,
                daemon_sock,
                Duration::from_secs(30),
                shutdown_rx,
            )
            .await
        });
        let deadline = Instant::now() + Duration::from_secs(3);
        while tokio::net::UnixStream::connect(&sock_path).await.is_err() {
            assert!(Instant::now() < deadline, "daemon socket never became ready");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let daemon_client = DaemonClient::for_socket(&sock_path);

        let args_bin = vec_args(&[
            "--crate-name",
            "demo_bin",
            "--crate-type",
            "bin",
            "--edition",
            "2021",
            "-L",
            "framework=/opt/fw",
            "--out-dir",
            &out_dir.to_string_lossy(),
            "src/main.rs",
        ]);
        let res_bin = run_wrap_with_daemon(
            &cfg_bin,
            &fake_rustdoc,
            &args_bin,
            &pkg,
            &env,
            Some(&daemon_client),
        )
        .await
        .unwrap();
        assert_eq!(res_bin.exit_code, 0);
        assert!(
            !probe_marker.exists(),
            "ShardableLocalLink path must never probe rustdoc"
        );
        let trace_bin_line = fs::read_to_string(&trace_bin).unwrap();
        let rec_bin: crate::client::trace::TraceRecord =
            serde_json::from_str(trace_bin_line.trim()).unwrap();
        assert_eq!(
            rec_bin.fallback_reason.as_deref(),
            Some("shardable_local_link")
        );

        let _ = shutdown_tx.send(());
        let _ = daemon_task.await;
    }

    #[tokio::test]
    async fn pipelined_fallback_stages_out_dir_preserves_published_rmeta_and_promotes_rlib_and_depfile() {
        use std::os::unix::fs::MetadataExt;

        let tmp = TempDir::new().unwrap();
        let data_dir = tmp.path().join("data");
        let emit_root = tmp.path().join("emit");
        fs::create_dir_all(&emit_root).unwrap();

        let lib_rs = tmp.path().join("lib.rs");
        fs::write(&lib_rs, "pub fn hello() -> i32 { 7 }\n").unwrap();

        let published_rmeta = emit_root.join("libfoo-abc.rmeta");
        let sentinel = b"REMOTE_PIPELINED_RMETA_SENTINEL_BYTES_12345";
        fs::write(&published_rmeta, sentinel).unwrap();
        let meta_before = fs::metadata(&published_rmeta).unwrap();
        let ino_before = meta_before.ino();
        let mtime_before = meta_before.modified().unwrap();

        let emitted_pm = EmittedPipelinedMetadata {
            rel_path: PathBuf::from("libfoo-abc.rmeta"),
            digest: blake3::hash(sentinel).to_hex().to_string(),
            rewritten_artifact_path: published_rmeta.to_string_lossy().into_owned(),
            local_fallback_remap_args: Vec::new(),
        };

        let mut cfg = Config {
            data_dir: Some(data_dir),
            ..Config::default()
        };
        cfg.client.disable = false;
        let dag_store = DagStore::new(cfg.client_dag_dir());
        let client_env = base_test_env();

        let args = vec![
            "--crate-name".to_string(),
            "foo".to_string(),
            "--crate-type".to_string(),
            "lib".to_string(),
            "--edition".to_string(),
            "2021".to_string(),
            "--emit=dep-info,metadata,link".to_string(),
            "-C".to_string(),
            "extra-filename=-abc".to_string(),
            "--error-format=json".to_string(),
            "--json=artifacts".to_string(),
            "--out-dir".to_string(),
            emit_root.to_string_lossy().into_owned(),
            "lib.rs".to_string(),
        ];

        let Classification::RemoteEligible(classified) =
            classify_rustc_args(&args, tmp.path(), None, None, None, &[])
        else {
            panic!("expected RemoteEligible classification");
        };
        let dag_ctx = dag_context_from_classified(&classified);

        let out = run_local_with_dag(
            &cfg,
            Path::new("rustc"),
            &args,
            tmp.path(),
            &client_env,
            false,
            false,
            &dag_store,
            Some(&dag_ctx),
            None,
            Some(&emitted_pm),
            true,
            None,
            None,
            Some("pipelined_fallback_test"),
            None,
            None,
        )
        .await
        .expect("run_local_with_dag should succeed");
        assert_eq!(
            out.exit_code,
            0,
            "staged local fallback failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let meta_after = fs::metadata(&published_rmeta).unwrap();
        assert_eq!(fs::read(&published_rmeta).unwrap(), sentinel);
        assert_eq!(meta_after.ino(), ino_before);
        assert_eq!(meta_after.modified().unwrap(), mtime_before);

        let rlib_path = emit_root.join("libfoo-abc.rlib");
        let depfile_path = emit_root.join("foo-abc.d");
        assert!(rlib_path.is_file());
        assert!(depfile_path.is_file());

        let dep_mode = fs::metadata(&depfile_path).unwrap().permissions().mode();
        assert_ne!(
            dep_mode & 0o777,
            0o600,
            "depfile mode should preserve umask permissions, got {dep_mode:#o}"
        );
        assert_eq!(
            dep_mode & 0o444,
            0o444,
            "depfile mode should remain readable, got {dep_mode:#o}"
        );
        let depfile_str = fs::read_to_string(&depfile_path).unwrap();
        let emit_root_str = emit_root.to_string_lossy();
        assert!(
            depfile_str.contains(emit_root_str.as_ref()),
            "expected emit_root path in depfile, got: {depfile_str}"
        );
        assert!(
            !depfile_str.contains(".shardc-pipelined-fallback-"),
            "staging path leaked into depfile: {depfile_str}"
        );

        let stderr_str = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr_str.contains(".shardc-pipelined-fallback-"),
            "staging path leaked into stderr: {stderr_str}"
        );
        let mut saw_link = false;
        let mut saw_dep_info = false;
        let mut saw_metadata = false;
        for line in stderr_str.lines() {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(line.trim())
                && val.get("$message_type").and_then(|v| v.as_str()) == Some("artifact")
            {
                let emit_kind = val.get("emit").and_then(|v| v.as_str()).unwrap_or("");
                let artifact = val.get("artifact").and_then(|v| v.as_str()).unwrap_or("");
                assert!(artifact.contains(emit_root_str.as_ref()), "got {line}");
                assert!(!artifact.contains(".shardc-pipelined-fallback-"), "got {line}");
                match emit_kind {
                    "link" => saw_link = true,
                    "dep-info" => saw_dep_info = true,
                    "metadata" => saw_metadata = true,
                    _ => {}
                }
            }
        }
        assert!(saw_link, "missing link artifact JSON line in: {stderr_str}");
        assert!(
            saw_dep_info,
            "missing dep-info artifact JSON line in: {stderr_str}"
        );
        assert!(
            !saw_metadata,
            "metadata artifact JSON line should be suppressed when suppress_metadata_artifact_line=true: {stderr_str}"
        );

        let rlib_digest = DagStore::hash_file(&rlib_path).unwrap();
        let rmeta_pair = dag_store
            .load_rmeta_pair(&rlib_digest)
            .unwrap()
            .expect("rmeta pair should be recorded for promoted rlib");
        assert_eq!(rmeta_pair.digest, emitted_pm.digest);
        assert_eq!(rmeta_pair.filename, "libfoo-abc.rmeta");
        let rlib_pair = dag_store
            .load_rlib_pair(&emitted_pm.digest)
            .unwrap()
            .expect("rlib pair should be recorded for pipelined rmeta");
        assert_eq!(rlib_pair.digest, rlib_digest);
        assert_eq!(rlib_pair.filename, "libfoo-abc.rlib");

        for entry in fs::read_dir(&emit_root).unwrap() {
            let name = entry.unwrap().file_name();
            assert!(
                !name
                    .to_string_lossy()
                    .starts_with(".shardc-pipelined-fallback-"),
                "staging dir was not cleaned up: {:?}",
                name
            );
        }

        // Buffered parity: suppress_metadata_artifact_line = false retains the `emit: "metadata"` line.
        let out_unsuppressed = run_local_with_dag(
            &cfg,
            Path::new("rustc"),
            &args,
            tmp.path(),
            &client_env,
            false,
            false,
            &dag_store,
            Some(&dag_ctx),
            None,
            Some(&emitted_pm),
            false,
            None,
            None,
            Some("pipelined_fallback_test"),
            None,
            None,
        )
        .await
        .expect("run_local_with_dag (unsuppressed) should succeed");
        assert_eq!(out_unsuppressed.exit_code, 0);
        let unsuppressed_stderr = String::from_utf8_lossy(&out_unsuppressed.stderr);
        let has_metadata_line = unsuppressed_stderr.lines().any(|line| {
            serde_json::from_str::<serde_json::Value>(line.trim()).is_ok_and(|val| {
                val.get("$message_type").and_then(|v| v.as_str()) == Some("artifact")
                    && val.get("emit").and_then(|v| v.as_str()) == Some("metadata")
                    && val
                        .get("artifact")
                        .and_then(|v| v.as_str())
                        .is_some_and(|a| a.contains(emit_root_str.as_ref()))
            })
        });
        assert!(
            has_metadata_line,
            "expected emit=metadata line when suppress_metadata_artifact_line=false, got: {unsuppressed_stderr}"
        );
        let meta_after_2 = fs::metadata(&published_rmeta).unwrap();
        assert_eq!(fs::read(&published_rmeta).unwrap(), sentinel);
        assert_eq!(meta_after_2.ino(), ino_before);
        assert_eq!(meta_after_2.modified().unwrap(), mtime_before);

        // stream_stdio = true leaves WrapOutput.{stdout, stderr} empty (no double-printing).
        let out_streamed = run_local_with_dag(
            &cfg,
            Path::new("rustc"),
            &args,
            tmp.path(),
            &client_env,
            false,
            true,
            &dag_store,
            Some(&dag_ctx),
            None,
            Some(&emitted_pm),
            true,
            None,
            None,
            Some("pipelined_fallback_test"),
            None,
            None,
        )
        .await
        .expect("run_local_with_dag (stream_stdio) should succeed");
        assert_eq!(out_streamed.exit_code, 0);
        assert!(out_streamed.stdout.is_empty());
        assert!(out_streamed.stderr.is_empty());
        let meta_after_3 = fs::metadata(&published_rmeta).unwrap();
        assert_eq!(fs::read(&published_rmeta).unwrap(), sentinel);
        assert_eq!(meta_after_3.ino(), ino_before);
        assert_eq!(meta_after_3.modified().unwrap(), mtime_before);
    }

    #[tokio::test]
    async fn pipelined_fallback_nonzero_exit_does_not_modify_emit_root_and_rewrites_diagnostics() {
        use std::os::unix::fs::MetadataExt;

        let tmp = TempDir::new().unwrap();
        let data_dir = tmp.path().join("data");
        let emit_root = tmp.path().join("emit");
        fs::create_dir_all(&emit_root).unwrap();

        let lib_rs = tmp.path().join("lib.rs");
        fs::write(&lib_rs, "pub fn broken( { }\n").unwrap();

        let published_rmeta = emit_root.join("libfoo-abc.rmeta");
        let sentinel = b"REMOTE_PIPELINED_RMETA_SENTINEL_ERR";
        fs::write(&published_rmeta, sentinel).unwrap();
        let meta_before = fs::metadata(&published_rmeta).unwrap();
        let ino_before = meta_before.ino();
        let mtime_before = meta_before.modified().unwrap();

        let emitted_pm = EmittedPipelinedMetadata {
            rel_path: PathBuf::from("libfoo-abc.rmeta"),
            digest: blake3::hash(sentinel).to_hex().to_string(),
            rewritten_artifact_path: published_rmeta.to_string_lossy().into_owned(),
            local_fallback_remap_args: Vec::new(),
        };

        let mut cfg = Config {
            data_dir: Some(data_dir),
            ..Config::default()
        };
        cfg.client.disable = false;
        let dag_store = DagStore::new(cfg.client_dag_dir());
        let client_env = base_test_env();

        let args = vec![
            "--crate-name".to_string(),
            "foo".to_string(),
            "--crate-type".to_string(),
            "lib".to_string(),
            "--edition".to_string(),
            "2021".to_string(),
            "--emit=dep-info,metadata,link".to_string(),
            "-C".to_string(),
            "extra-filename=-abc".to_string(),
            "--error-format=json".to_string(),
            "--json=artifacts".to_string(),
            "--out-dir".to_string(),
            emit_root.to_string_lossy().into_owned(),
            "lib.rs".to_string(),
        ];

        let Classification::RemoteEligible(classified) =
            classify_rustc_args(&args, tmp.path(), None, None, None, &[])
        else {
            panic!("expected RemoteEligible classification");
        };
        let dag_ctx = dag_context_from_classified(&classified);

        let mut captured_telemetry = Vec::new();
        let out = run_local_with_dag(
            &cfg,
            Path::new("rustc"),
            &args,
            tmp.path(),
            &client_env,
            false,
            false,
            &dag_store,
            Some(&dag_ctx),
            None,
            Some(&emitted_pm),
            true,
            None,
            Some(&mut captured_telemetry),
            Some("pipelined_fallback_err_test"),
            None,
            None,
        )
        .await
        .expect("run_local_with_dag should return WrapOutput on compiler error");
        assert_ne!(out.exit_code, 0);

        let meta_after = fs::metadata(&published_rmeta).unwrap();
        assert_eq!(fs::read(&published_rmeta).unwrap(), sentinel);
        assert_eq!(meta_after.ino(), ino_before);
        assert_eq!(meta_after.modified().unwrap(), mtime_before);

        assert!(!emit_root.join("libfoo-abc.rlib").exists());
        assert!(!emit_root.join("foo-abc.d").exists());

        for entry in fs::read_dir(&emit_root).unwrap() {
            let name = entry.unwrap().file_name();
            assert!(
                !name
                    .to_string_lossy()
                    .starts_with(".shardc-pipelined-fallback-"),
                "staging dir was not cleaned up: {:?}",
                name
            );
        }

        let stderr_str = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr_str.contains(".shardc-pipelined-fallback-"),
            "staging path leaked into error stderr: {stderr_str}"
        );
        assert!(
            !captured_telemetry.is_empty(),
            "telemetry_stderr_out should be populated on nonzero exit"
        );
        assert!(
            !String::from_utf8_lossy(&captured_telemetry).contains(".shardc-pipelined-fallback-")
        );
    }

    #[test]
    fn strip_clippy_lint_flags_from_recipe_removes_all_clippy_lint_forms_and_remaps_indices() {
        let mut recipe = BuildRecipe {
            version: BUILD_RECIPE_VERSION,
            crate_name: "my_macros".to_string(),
            is_proc_macro: true,
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            rustc_release: "1.99.0".to_string(),
            rustc_commit_hash: "abc123".to_string(),
            rustc_commit_date: "2026-10-01".to_string(),
            llvm_version: "22.1".to_string(),
            normalized_args: vec_args(&[
                "--crate-name",
                "my_macros",
                "-Wclippy::all",
                "-W=clippy::pedantic",
                "-Aclippy::style",
                "-A=clippy::complexity",
                "-Dclippy::perf",
                "-D=clippy::correctness",
                "-Fclippy::unwrap_used",
                "-F=clippy::expect_used",
                "-W",
                "clippy::nursery",
                "-A",
                "clippy::cargo",
                "-D",
                "clippy::suspicious",
                "-F",
                "clippy::restriction",
                "--warn=clippy::enum_glob_use",
                "--allow=clippy::module_name_repetitions",
                "--deny=clippy::dbg_macro",
                "--forbid=clippy::todo",
                "--force-warn=clippy::unimplemented",
                "--warn",
                "clippy::clone_on_copy",
                "--allow",
                "clippy::missing_errors_doc",
                "--deny",
                "clippy::panic",
                "--forbid",
                "clippy::print_stdout",
                "--force-warn",
                "clippy::exit",
                "-D",
                "warnings",
                "-A",
                "dead_code",
                "--extern",
                "pm_helper=/__shardc__/deps/libpm_helper.rlib",
                "--cfg",
                "feature=\"clippy::ignored\"",
                "/__shardc__/src/lib.rs",
                "--",
                "-W",
                "clippy::after_dashdash",
            ]),
            input_rs_abs: PathBuf::from("/tmp/src/lib.rs"),
            input_rs_arg_idx: 41,
            input_rs_is_relative: false,
            manifest_dir: None,
            cwd: PathBuf::from("/tmp"),
            out_dir_env: None,
            normalized_env: Vec::new(),
            direct_externs: vec![RecipeExtern {
                arg_idx: 38,
                attached_eq: false,
                prefix_with_eq: "pm_helper=".to_string(),
                filename: "libpm_helper.rlib".to_string(),
                digest: "0".repeat(64),
                artifact_kind: ArtifactKind::Rlib,
            }],
            cli_native_libs: Vec::new(),
            has_untracked_externs: false,
            has_native_search_dirs: false,
        };

        assert_eq!(
            recipe.normalized_args[recipe.input_rs_arg_idx],
            "/__shardc__/src/lib.rs"
        );
        assert_eq!(
            recipe.normalized_args[recipe.direct_externs[0].arg_idx],
            "pm_helper=/__shardc__/deps/libpm_helper.rlib"
        );

        strip_clippy_lint_flags_from_recipe(&mut recipe);

        assert_eq!(
            recipe.normalized_args,
            vec_args(&[
                "--crate-name",
                "my_macros",
                "-D",
                "warnings",
                "-A",
                "dead_code",
                "--extern",
                "pm_helper=/__shardc__/deps/libpm_helper.rlib",
                "--cfg",
                "feature=\"clippy::ignored\"",
                "/__shardc__/src/lib.rs",
                "--",
                "-W",
                "clippy::after_dashdash",
            ])
        );
        assert_eq!(recipe.input_rs_arg_idx, 10);
        assert_eq!(
            recipe.normalized_args[recipe.input_rs_arg_idx],
            "/__shardc__/src/lib.rs"
        );
        assert_eq!(recipe.direct_externs[0].arg_idx, 7);
        assert_eq!(
            recipe.normalized_args[recipe.direct_externs[0].arg_idx],
            "pm_helper=/__shardc__/deps/libpm_helper.rlib"
        );
    }

    #[tokio::test]
    async fn clippy_linking_proc_macro_and_helper_lib_records_host_build_recipe() {
        let Some(tc) = crate::toolchain::discover_toolchains()
            .into_iter()
            .find(|tc| {
                tc.info.clippy_supported && tc.clippy_bin.as_ref().is_some_and(|p| p.is_file())
            })
        else {
            return;
        };
        let clippy_bin = tc.clippy_bin.expect("checked above");
        let rustc_str = tc.rustc_bin.to_string_lossy().into_owned();

        let tmp = TempDir::new().unwrap();
        let data_dir = tmp.path().join("data");
        let emit_dir = tmp.path().join("target/debug/deps");
        let helper_dir = tmp.path().join("pm_helper");
        let pm_dir = tmp.path().join("my_macros");
        fs::create_dir_all(&emit_dir).unwrap();
        fs::create_dir_all(helper_dir.join("src")).unwrap();
        fs::create_dir_all(pm_dir.join("src")).unwrap();

        let helper_rs = helper_dir.join("src/lib.rs");
        fs::write(&helper_rs, "pub fn suffix() -> &'static str { \"_ok\" }\n").unwrap();

        let pm_rs = pm_dir.join("src/lib.rs");
        fs::write(
            &pm_rs,
            "extern crate proc_macro;\nuse proc_macro::TokenStream;\n#[proc_macro]\npub fn gen(_input: TokenStream) -> TokenStream {\n    let _ = pm_helper::suffix();\n    TokenStream::new()\n}\n",
        )
        .unwrap();

        let mut cfg = Config {
            data_dir: Some(data_dir),
            ..Config::default()
        };
        cfg.client.disable = false;
        let dag_store = DagStore::new(cfg.client_dag_dir());

        let mut helper_env = base_test_env();
        helper_env.insert("SHARDC_ENABLE_SHADOW_RECIPES".to_string(), "1".to_string());
        helper_env.insert(
            "CARGO_MANIFEST_DIR".to_string(),
            helper_dir.to_string_lossy().into_owned(),
        );
        helper_env.insert(
            "CLIPPY_ARGS".to_string(),
            "__CLIPPY_HACKERY__-W__CLIPPY_HACKERY__clippy::all__CLIPPY_HACKERY__".to_string(),
        );

        let emit_str = emit_dir.to_string_lossy().into_owned();
        let helper_args = vec![
            rustc_str.clone(),
            "--crate-name".to_string(),
            "pm_helper".to_string(),
            "--crate-type".to_string(),
            "lib".to_string(),
            "--edition".to_string(),
            "2021".to_string(),
            "--emit=dep-info,metadata,link".to_string(),
            "--error-format=json".to_string(),
            "--json=artifacts".to_string(),
            "-W".to_string(),
            "clippy::all".to_string(),
            "--out-dir".to_string(),
            emit_str.clone(),
            helper_rs.to_string_lossy().into_owned(),
        ];

        let helper_out = run_wrap_with_env(&cfg, &clippy_bin, &helper_args, tmp.path(), &helper_env)
            .await
            .expect("clippy helper lib invocation failed");
        assert_eq!(
            helper_out.exit_code,
            0,
            "helper stderr: {}",
            String::from_utf8_lossy(&helper_out.stderr)
        );

        let helper_rlib = emit_dir.join("libpm_helper.rlib");
        assert!(helper_rlib.is_file());
        let helper_digest = DagStore::hash_file(&helper_rlib).unwrap();
        let helper_recipe = dag_store
            .load_build_recipe(&helper_digest)
            .unwrap()
            .expect("BuildRecipe should be recorded for clippy-linked helper lib");
        assert!(!helper_recipe.is_proc_macro);
        assert!(
            !helper_recipe
                .normalized_env
                .iter()
                .any(|(k, _)| k.to_ascii_uppercase().starts_with("CLIPPY_")),
            "CLIPPY_* env leaked into helper recipe: {:?}",
            helper_recipe.normalized_env
        );
        assert!(
            !helper_recipe
                .normalized_args
                .iter()
                .any(|a| a.contains("clippy::")),
            "clippy::* arg leaked into helper recipe: {:?}",
            helper_recipe.normalized_args
        );
        assert!(
            helper_recipe
                .normalized_args
                .windows(2)
                .any(|w| w == ["--out-dir", "/__shardc__/emit"]),
            "expected canonical --out-dir in helper recipe: {:?}",
            helper_recipe.normalized_args
        );
        assert_eq!(
            crate::client::shadow::check_recipe_shadow_eligibility(&helper_recipe),
            Ok(())
        );

        // Metadata-only clippy invocation must NOT record a BuildRecipe.
        let meta_emit_dir = tmp.path().join("target/debug/meta_only");
        fs::create_dir_all(&meta_emit_dir).unwrap();
        let meta_args = vec![
            rustc_str.clone(),
            "--crate-name".to_string(),
            "pm_helper".to_string(),
            "--crate-type".to_string(),
            "lib".to_string(),
            "--edition".to_string(),
            "2021".to_string(),
            "--emit=dep-info,metadata".to_string(),
            "--error-format=json".to_string(),
            "--json=artifacts".to_string(),
            "--out-dir".to_string(),
            meta_emit_dir.to_string_lossy().into_owned(),
            helper_rs.to_string_lossy().into_owned(),
        ];
        let meta_out = run_wrap_with_env(&cfg, &clippy_bin, &meta_args, tmp.path(), &helper_env)
            .await
            .expect("clippy metadata-only invocation failed");
        assert_eq!(meta_out.exit_code, 0);
        let meta_rmeta = meta_emit_dir.join("libpm_helper.rmeta");
        assert!(meta_rmeta.is_file());
        let meta_digest = DagStore::hash_file(&meta_rmeta).unwrap();
        assert_eq!(
            dag_store.load_build_recipe(&meta_digest).unwrap(),
            None,
            "metadata-only clippy invocation must not record a BuildRecipe"
        );

        // Proc-macro linking under clippy-driver records BuildRecipe referencing helper rlib.
        let mut pm_env = base_test_env();
        pm_env.insert("SHARDC_ENABLE_SHADOW_RECIPES".to_string(), "1".to_string());
        pm_env.insert(
            "CARGO_MANIFEST_DIR".to_string(),
            pm_dir.to_string_lossy().into_owned(),
        );
        pm_env.insert(
            "CLIPPY_ARGS".to_string(),
            "__CLIPPY_HACKERY__-W__CLIPPY_HACKERY__clippy::all__CLIPPY_HACKERY__".to_string(),
        );
        let pm_args = vec![
            rustc_str,
            "--crate-name".to_string(),
            "my_macros".to_string(),
            "--crate-type".to_string(),
            "proc-macro".to_string(),
            "--edition".to_string(),
            "2021".to_string(),
            "--emit=dep-info,link".to_string(),
            "--error-format=json".to_string(),
            "--json=artifacts".to_string(),
            "-W".to_string(),
            "clippy::all".to_string(),
            "-L".to_string(),
            format!("dependency={emit_str}"),
            "--extern".to_string(),
            format!("pm_helper={}", helper_rlib.display()),
            "--out-dir".to_string(),
            emit_str,
            pm_rs.to_string_lossy().into_owned(),
        ];
        let pm_out = run_wrap_with_env(&cfg, &clippy_bin, &pm_args, tmp.path(), &pm_env)
            .await
            .expect("clippy proc-macro invocation failed");
        assert_eq!(
            pm_out.exit_code,
            0,
            "proc-macro stderr: {}",
            String::from_utf8_lossy(&pm_out.stderr)
        );

        let pm_filename = if cfg!(target_os = "macos") {
            "libmy_macros.dylib"
        } else {
            "libmy_macros.so"
        };
        let pm_artifact = emit_dir.join(pm_filename);
        assert!(pm_artifact.is_file(), "missing {}", pm_artifact.display());
        let pm_digest = DagStore::hash_file(&pm_artifact).unwrap();
        let pm_recipe = dag_store
            .load_build_recipe(&pm_digest)
            .unwrap()
            .expect("BuildRecipe should be recorded for clippy-linked proc-macro");
        assert!(pm_recipe.is_proc_macro);
        assert!(
            pm_recipe
                .direct_externs
                .iter()
                .any(|e| e.digest == helper_digest),
            "expected proc-macro recipe to reference helper digest {helper_digest}, got {:?}",
            pm_recipe.direct_externs
        );
        assert!(
            !pm_recipe
                .normalized_env
                .iter()
                .any(|(k, _)| k.to_ascii_uppercase().starts_with("CLIPPY_"))
        );
        assert!(
            !pm_recipe
                .normalized_args
                .iter()
                .any(|a| a.contains("clippy::"))
        );
        assert!(
            pm_recipe
                .normalized_args
                .windows(2)
                .any(|w| w == ["--out-dir", "/__shardc__/emit"])
        );
        assert_eq!(
            crate::client::shadow::check_recipe_shadow_eligibility(&pm_recipe),
            Ok(())
        );
    }

    #[test]
    fn materialize_remote_outputs_writes_108_byte_stub_for_rcgu_o() {
        let tmp = TempDir::new().unwrap();
        let src_root = tmp.path().join("src");
        let emit_root = tmp.path().join("emit");
        fs::create_dir_all(&src_root).unwrap();
        fs::create_dir_all(&emit_root).unwrap();
        let dag_store = DagStore::new(tmp.path().join("dag"));

        let rcgu_bytes = b"macho-cgu0-object-bytes";
        let rcgu_digest = blake3::hash(rcgu_bytes).to_hex().to_string();
        let result = ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            outputs: vec![OutputFile {
                rel_path: "foo-hash.cgu0.rcgu.o".to_string(),
                digest: rcgu_digest.clone(),
                size_bytes: rcgu_bytes.len() as u64,
                is_executable: false,
            }],
            linked_glibc: None,
            orig_compile_ms: 0,
            orig_worker_speed_score: 0.0,
            embeds_canonical_src_path: false,
            embeds_canonical_out_path: false,
        };
        let mapping = PathMapping {
            src_root,
            out_dir_root: None,
            emit_root: emit_root.clone(),
            dep_dirs: Vec::new(),
            native_dirs: Vec::new(),
            canonical_manifest_dir: None,
            canonical_ws_root: None,
            ws_manifest_host_path: None,
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
            emit_renames: Vec::new(),
        };
        let out = materialize_remote_outputs(
            &result,
            &HashMap::new(),
            &HashMap::new(),
            &mapping,
            &HashMap::new(),
            &dag_store,
            &[],
            None,
            false,
            true,
            false,
            false,
            false,
            false,
            &[],
            None,
            None,
        )
        .unwrap_or_else(|_| panic!("emit_stubs=true should stub .rcgu.o"));
        assert_eq!(out.exit_code, 0);

        let rcgu_path = emit_root.join("foo-hash.cgu0.rcgu.o");
        assert_eq!(fs::metadata(&rcgu_path).unwrap().len(), 108);
        let stub = read_stub_file(&rcgu_path)
            .unwrap()
            .expect(".rcgu.o must be an MRSTUB01 stub");
        assert_eq!(stub.digest, rcgu_digest);
        assert_eq!(stub.size_bytes, rcgu_bytes.len() as u64);
        assert_eq!(stub.artifact_kind, StubArtifactKind::Other);
        assert!(!stub.is_executable);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn wrap_rewrites_target_cpu_native_and_preserves_raw_args_on_cross_target_fallback() {
        use crate::client::daemon::run_daemon_with_shutdown;
        use crate::coordinator::validate::validate_execute_request_args_and_env;
        use crate::proto::cas_service_server::{CasService, CasServiceServer};
        use crate::proto::execution_service_server::{ExecutionService, ExecutionServiceServer};
        use crate::proto::{
            BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse,
            BlobChunk, FindMissingBlobsResponse, GetActionResultResponse, UploadBlobResponse,
            WorkerSummary,
        };
        use tokio::net::TcpListener;
        use tonic::transport::server::TcpIncoming;

        #[derive(Clone)]
        struct NativeCpuMockExec {
            recorded_executes: Arc<std::sync::Mutex<Vec<ExecuteRequest>>>,
        }

        #[tonic::async_trait]
        impl ExecutionService for NativeCpuMockExec {
            async fn get_cluster_status(
                &self,
                _request: tonic::Request<GetClusterStatusRequest>,
            ) -> Result<tonic::Response<ClusterStatus>, tonic::Status> {
                Ok(tonic::Response::new(ClusterStatus {
                    workers: vec![WorkerSummary {
                        worker_id: "w-native".to_string(),
                        cpu_cores: 4,
                        max_concurrent_jobs: 4,
                        active_jobs: 0,
                        toolchains: Vec::new(),
                        glibc_version: None,
                        speed_score: 1.0,
                        auto_install_toolchains: false,
                        last_heartbeat_ms_ago: 0,
                        rtt_ms: 0.0,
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
                    }],
                    cluster_cores: 4,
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
                }))
            }

            async fn get_action_result(
                &self,
                _request: tonic::Request<GetActionResultRequest>,
            ) -> Result<tonic::Response<GetActionResultResponse>, tonic::Status> {
                Ok(tonic::Response::new(GetActionResultResponse {
                    hit: false,
                    result: None,
                    inline_blobs: Vec::new(),
                    matched_action_key: None,
                }))
            }

            async fn prepare_action(
                &self,
                _request: tonic::Request<crate::proto::PrepareActionRequest>,
            ) -> Result<tonic::Response<crate::proto::PrepareActionResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn verify_and_pin_outputs(
                &self,
                _request: tonic::Request<crate::proto::VerifyAndPinOutputsRequest>,
            ) -> Result<tonic::Response<crate::proto::VerifyAndPinOutputsResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented(
                    "VerifyAndPinOutputs not implemented",
                ))
            }

            async fn get_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::GetCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::GetCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn put_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::PutCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::PutCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn execute_c(
                &self,
                _request: tonic::Request<crate::proto::ExecuteCRequest>,
            ) -> Result<tonic::Response<crate::proto::ExecuteCResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("not used"))
            }

            type ExecuteStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::ExecuteEvent, tonic::Status>,
            >;

            async fn execute(
                &self,
                request: tonic::Request<ExecuteRequest>,
            ) -> Result<tonic::Response<Self::ExecuteStream>, tonic::Status> {
                self.recorded_executes
                    .lock()
                    .unwrap()
                    .push(request.into_inner());
                let (tx, rx) = tokio::sync::mpsc::channel(4);
                tokio::spawn(async move {
                    let _ = tx
                        .send(Ok(crate::proto::ExecuteEvent {
                            event: Some(execute_event::Event::Completed(ActionResult {
                                exit_code: 0,
                                stdout: b"ok-native-remote\n".to_vec(),
                                stderr: Vec::new(),
                                outputs: Vec::new(),
                                linked_glibc: None,
                                orig_compile_ms: 0,
                                orig_worker_speed_score: 0.0,
                                embeds_canonical_src_path: false,
                                embeds_canonical_out_path: false,
                            })),
                            inline_blobs: Vec::new(),
                            slow_spillover: false,
                            remote_duration_ms: 5,
                            is_sharded: false,
                            was_sharded: false,
                            executed_speed_score: 0.0,
                            direct_blob_hints: Vec::new(),
                            matched_action_key: None,
                            dtlto_telemetry: None,
                            binary_delta: None,
                            assigned_parallel_frontend_threads: 0,
                            assigned_cpu_slots: 0,
                        }))
                        .await;
                });
                Ok(tonic::Response::new(
                    tokio_stream::wrappers::ReceiverStream::new(rx),
                ))
            }

            type ExecuteShardsStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::ExecuteShardsEvent, tonic::Status>,
            >;

            async fn execute_shards(
                &self,
                _request: tonic::Request<crate::proto::ExecuteShardsRequest>,
            ) -> Result<tonic::Response<Self::ExecuteShardsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("not used"))
            }
        }

        #[derive(Clone)]
        struct NativeCpuMockCas;

        #[tonic::async_trait]
        impl CasService for NativeCpuMockCas {
            async fn find_missing_blobs(
                &self,
                _request: tonic::Request<FindMissingBlobsRequest>,
            ) -> Result<tonic::Response<FindMissingBlobsResponse>, tonic::Status> {
                Ok(tonic::Response::new(FindMissingBlobsResponse {
                    missing_digests: Vec::new(),
                }))
            }

            async fn upload_blob(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<UploadBlobResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("not used"))
            }

            type UploadBlobLiveStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::UploadBlobLiveAck, tonic::Status>,
            >;

            async fn upload_blob_live(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<Self::UploadBlobLiveStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("not used"))
            }

            type DownloadBlobStream =
                tokio_stream::wrappers::ReceiverStream<Result<BlobChunk, tonic::Status>>;

            async fn download_blob(
                &self,
                _request: tonic::Request<crate::proto::DownloadBlobRequest>,
            ) -> Result<tonic::Response<Self::DownloadBlobStream>, tonic::Status> {
                Err(tonic::Status::not_found("not used"))
            }

            async fn batch_upload_blobs(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<BatchUploadBlobsResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("not used"))
            }

            type BatchDownloadBlobsStream = tokio_stream::wrappers::ReceiverStream<
                Result<BatchDownloadBlobEvent, tonic::Status>,
            >;

            async fn batch_download_blobs(
                &self,
                _request: tonic::Request<BatchDownloadBlobsRequest>,
            ) -> Result<tonic::Response<Self::BatchDownloadBlobsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn renew_session_lease(
                &self,
                _request: tonic::Request<crate::proto::RenewSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::RenewSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn release_session_lease(
                &self,
                _request: tonic::Request<crate::proto::ReleaseSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::ReleaseSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn get_presigned_download_urls(
                &self,
                _request: tonic::Request<crate::proto::GetPresignedDownloadUrlsRequest>,
            ) -> Result<
                tonic::Response<crate::proto::GetPresignedDownloadUrlsResponse>,
                tonic::Status,
            > {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn request_presigned_upload_urls(
                &self,
                _request: tonic::Request<crate::proto::RequestPresignedUploadUrlsRequest>,
            ) -> Result<
                tonic::Response<crate::proto::RequestPresignedUploadUrlsResponse>,
                tonic::Status,
            > {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn confirm_presigned_uploads(
                &self,
                _request: tonic::Request<crate::proto::ConfirmPresignedUploadsRequest>,
            ) -> Result<tonic::Response<crate::proto::ConfirmPresignedUploadsResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("not used"))
            }
        }

        let tmp = TempDir::new().unwrap();
        let sysroot_dir = tmp.path().join("sysroot");
        let bin_dir = sysroot_dir.join("bin");
        let pkg_dir = tmp.path().join("pkg");
        let out_dir = tmp.path().join("target/debug/deps");
        let local_log = tmp.path().join("local_rustc_args.log");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(pkg_dir.join("src")).unwrap();
        fs::create_dir_all(&out_dir).unwrap();
        fs::write(
            pkg_dir.join("Cargo.toml"),
            "[package]\nname = \"native_cpu_crate\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        fs::write(pkg_dir.join("src/lib.rs"), "pub fn v() -> i32 { 42 }\n").unwrap();

        let fake_rustc = bin_dir.join("rustc");
        let fake_script = format!(
            r#"#!/bin/sh
case "$*" in
  "-V")
    echo "rustc 1.88.0 (0123456789abcdef 2025-05-01)"
    exit 0
    ;;
  "-vV")
    echo "rustc 1.88.0 (0123456789abcdef 2025-05-01)"
    echo "binary: rustc"
    echo "commit-hash: 0123456789abcdef0123456789abcdef01234567"
    echo "commit-date: 2025-05-01"
    echo "host: x86_64-unknown-linux-gnu"
    echo "release: 1.88.0"
    echo "LLVM version: 20.1.0"
    exit 0
    ;;
  "--print sysroot")
    echo "{}"
    exit 0
    ;;
  "--print=target-cpus")
    if [ "${{FAKE_RUSTC_FAIL_NATIVE_PROBE:-0}}" = "1" ]; then
      exit 1
    fi
    echo "Available CPUs for this target:"
    echo "    native - Select the CPU of the current host (currently znver2)."
    exit 0
    ;;
  "-C target-cpu=native --print=cfg")
    echo 'target_feature="sha"'
    exit 0
    ;;
  "-C target-cpu=znver2 --print=cfg")
    echo 'target_feature="avx512f"'
    exit 0
    ;;
esac
if [ -n "${{FAKE_RUSTC_LOG:-}}" ]; then
  printf '%s\n' "$@" > "$FAKE_RUSTC_LOG"
fi
exit 0
"#,
            sysroot_dir.display()
        );
        fs::write(&fake_rustc, fake_script).unwrap();
        fs::set_permissions(&fake_rustc, fs::Permissions::from_mode(0o755)).unwrap();

        let recorded_executes = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mock_exec = NativeCpuMockExec {
            recorded_executes: Arc::clone(&recorded_executes),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let coord_url = format!("http://{}", listener.local_addr().unwrap());
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let server_task = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(ExecutionServiceServer::new(mock_exec))
                .add_service(CasServiceServer::new(NativeCpuMockCas))
                .serve_with_incoming(incoming)
                .await
                .unwrap();
        });

        let sock_path = tmp.path().join("daemon.sock");
        let mut cfg = Config {
            data_dir: Some(tmp.path().join("data")),
            ..Config::default()
        };
        cfg.client.coordinator_url = coord_url;
        cfg.client.speculative_hedge_delay_ms = 0;

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let daemon_cfg = cfg.clone();
        let daemon_sock = sock_path.clone();
        let daemon_task = tokio::spawn(async move {
            run_daemon_with_shutdown(&daemon_cfg, daemon_sock, Duration::from_secs(30), shutdown_rx)
                .await
        });
        let deadline = Instant::now() + Duration::from_secs(3);
        while tokio::net::UnixStream::connect(&sock_path).await.is_err() {
            assert!(Instant::now() < deadline, "daemon socket never became ready");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let daemon_client = DaemonClient::for_socket(&sock_path);

        let mut env = base_test_env();
        env.insert("PATH".to_string(), bin_dir.to_string_lossy().into_owned());
        env.insert(
            "CARGO_MANIFEST_DIR".to_string(),
            pkg_dir.to_string_lossy().into_owned(),
        );
        env.insert(
            "FAKE_RUSTC_LOG".to_string(),
            local_log.to_string_lossy().into_owned(),
        );

        // 1. Host target with -C target-cpu=native and user -C target-feature=-avx2 rewrites and
        //    executes remotely without invoking local rustc for compilation.
        let host_args = vec_args(&[
            "--crate-name",
            "native_cpu_crate",
            "--crate-type",
            "rlib",
            "--edition",
            "2021",
            "-C",
            "target-cpu=native",
            "-C",
            "target-feature=-avx2",
            "--out-dir",
            &out_dir.to_string_lossy(),
            "src/lib.rs",
        ]);
        let host_out = run_wrap_with_daemon(
            &cfg,
            Path::new("rustc"),
            &host_args,
            &pkg_dir,
            &env,
            Some(&daemon_client),
        )
        .await
        .unwrap();
        assert_eq!(host_out.exit_code, 0);
        assert_eq!(host_out.stdout, b"ok-native-remote\n");
        assert!(!local_log.exists(), "host target should have run remotely");
        {
            let reqs = recorded_executes.lock().unwrap();
            assert_eq!(reqs.len(), 1);
            assert_eq!(validate_execute_request_args_and_env(&reqs[0]), Ok(()));
            let norm = &reqs[0].normalized_args;
            assert!(
                !norm.iter().any(|a| a.contains("target-cpu=native")),
                "native should be rewritten before remote execution: {norm:?}"
            );
            let cpu_pos = norm
                .windows(2)
                .position(|w| w == ["-C", "target-cpu=znver2"])
                .expect("rewritten target-cpu=znver2 missing");
            let delta_pos = norm
                .windows(2)
                .position(|w| w == ["-C", "target-feature=-avx512f,+sha"])
                .expect("injected target-feature delta missing");
            let user_feat_pos = norm
                .windows(2)
                .position(|w| w == ["-C", "target-feature=-avx2"])
                .expect("user target-feature=-avx2 missing");
            assert!(cpu_pos < delta_pos && delta_pos < user_feat_pos);
        }

        // 2. Cross-target with -C target-cpu=native falls back locally with raw args untouched.
        let cross_args = vec_args(&[
            "--crate-name",
            "native_cpu_crate",
            "--crate-type",
            "rlib",
            "--edition",
            "2021",
            "--target",
            "aarch64-apple-darwin",
            "-C",
            "target-cpu=native",
            "-C",
            "target-feature=-avx2",
            "--out-dir",
            &out_dir.to_string_lossy(),
            "src/lib.rs",
        ]);
        let cross_out = run_wrap_with_daemon(
            &cfg,
            Path::new("rustc"),
            &cross_args,
            &pkg_dir,
            &env,
            Some(&daemon_client),
        )
        .await
        .unwrap();
        assert_eq!(cross_out.exit_code, 0);
        assert_eq!(
            recorded_executes.lock().unwrap().len(),
            1,
            "cross-target must not execute remotely"
        );
        let logged = fs::read_to_string(&local_log).expect("local fallback must invoke rustc");
        let logged_lines: Vec<String> = logged.lines().map(ToOwned::to_owned).collect();
        assert_eq!(logged_lines, cross_args);
        fs::remove_file(&local_log).unwrap();

        // 3. Probe failure (without daemon cache) falls back locally with raw args untouched.
        let mut fail_env = env.clone();
        fail_env.insert("FAKE_RUSTC_FAIL_NATIVE_PROBE".to_string(), "1".to_string());
        let fail_out = run_wrap_with_env(&cfg, Path::new("rustc"), &host_args, &pkg_dir, &fail_env)
            .await
            .unwrap();
        assert_eq!(fail_out.exit_code, 0);
        let logged_fail =
            fs::read_to_string(&local_log).expect("probe-failure fallback must invoke rustc");
        let logged_fail_lines: Vec<String> = logged_fail.lines().map(ToOwned::to_owned).collect();
        assert_eq!(logged_fail_lines, host_args);

        let _ = shutdown_tx.send(());
        let _ = daemon_task.await;
        server_task.abort();
    }

    #[test]
    fn should_keep_incremental_local_respects_explicit_env_opt_in() {
        let empty = HashMap::new();
        assert!(!should_keep_incremental_local(&empty));

        for key in [
            "CARGO_INCREMENTAL",
            "CARGO_BUILD_INCREMENTAL",
            "SHARDC_KEEP_INCREMENTAL",
        ] {
            for falsy in ["0", "false", "FALSE", "", "   ", "yes", "no"] {
                let env = HashMap::from([(key.to_string(), falsy.to_string())]);
                assert!(
                    !should_keep_incremental_local(&env),
                    "expected false for {key}={falsy:?}"
                );
            }
        }

        for (key, val) in [
            ("CARGO_INCREMENTAL", "1"),
            ("CARGO_INCREMENTAL", "true"),
            ("CARGO_INCREMENTAL", " 1 "),
            ("CARGO_BUILD_INCREMENTAL", "TRUE"),
            ("CARGO_BUILD_INCREMENTAL", " True "),
            ("SHARDC_KEEP_INCREMENTAL", "1"),
            ("SHARDC_KEEP_INCREMENTAL", "true"),
        ] {
            let env = HashMap::from([(key.to_string(), val.to_string())]);
            assert!(
                should_keep_incremental_local(&env),
                "expected true for {key}={val:?}"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn wrap_strips_incremental_unless_explicitly_opted_in() {
        use crate::client::daemon::run_daemon_with_shutdown;
        use crate::coordinator::validate::validate_execute_request_args_and_env;
        use crate::proto::cas_service_server::{CasService, CasServiceServer};
        use crate::proto::execution_service_server::{ExecutionService, ExecutionServiceServer};
        use crate::proto::{
            BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse,
            BlobChunk, FindMissingBlobsResponse, GetActionResultResponse, UploadBlobResponse,
            WorkerSummary,
        };
        use tokio::net::TcpListener;
        use tonic::transport::server::TcpIncoming;

        #[derive(Clone)]
        struct IncrementalMockExec {
            recorded_executes: Arc<std::sync::Mutex<Vec<ExecuteRequest>>>,
        }

        #[tonic::async_trait]
        impl ExecutionService for IncrementalMockExec {
            async fn get_cluster_status(
                &self,
                _request: tonic::Request<GetClusterStatusRequest>,
            ) -> Result<tonic::Response<ClusterStatus>, tonic::Status> {
                Ok(tonic::Response::new(ClusterStatus {
                    workers: vec![WorkerSummary {
                        worker_id: "w-inc".to_string(),
                        cpu_cores: 4,
                        max_concurrent_jobs: 4,
                        active_jobs: 0,
                        toolchains: Vec::new(),
                        glibc_version: None,
                        speed_score: 1.0,
                        auto_install_toolchains: false,
                        last_heartbeat_ms_ago: 0,
                        rtt_ms: 0.0,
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
                    }],
                    cluster_cores: 4,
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
                }))
            }

            async fn get_action_result(
                &self,
                _request: tonic::Request<GetActionResultRequest>,
            ) -> Result<tonic::Response<GetActionResultResponse>, tonic::Status> {
                Ok(tonic::Response::new(GetActionResultResponse {
                    hit: false,
                    result: None,
                    inline_blobs: Vec::new(),
                    matched_action_key: None,
                }))
            }

            async fn prepare_action(
                &self,
                _request: tonic::Request<crate::proto::PrepareActionRequest>,
            ) -> Result<tonic::Response<crate::proto::PrepareActionResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn verify_and_pin_outputs(
                &self,
                _request: tonic::Request<crate::proto::VerifyAndPinOutputsRequest>,
            ) -> Result<tonic::Response<crate::proto::VerifyAndPinOutputsResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented(
                    "VerifyAndPinOutputs not implemented",
                ))
            }

            async fn get_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::GetCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::GetCObjectResultResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn put_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::PutCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::PutCObjectResultResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn execute_c(
                &self,
                _request: tonic::Request<crate::proto::ExecuteCRequest>,
            ) -> Result<tonic::Response<crate::proto::ExecuteCResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("not used"))
            }

            type ExecuteStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::ExecuteEvent, tonic::Status>,
            >;

            async fn execute(
                &self,
                request: tonic::Request<ExecuteRequest>,
            ) -> Result<tonic::Response<Self::ExecuteStream>, tonic::Status> {
                self.recorded_executes
                    .lock()
                    .unwrap()
                    .push(request.into_inner());
                let (tx, rx) = tokio::sync::mpsc::channel(4);
                tokio::spawn(async move {
                    let _ = tx
                        .send(Ok(crate::proto::ExecuteEvent {
                            event: Some(execute_event::Event::Completed(ActionResult {
                                exit_code: 0,
                                stdout: b"ok-inc-remote\n".to_vec(),
                                stderr: Vec::new(),
                                outputs: Vec::new(),
                                linked_glibc: None,
                                orig_compile_ms: 0,
                                orig_worker_speed_score: 0.0,
                                embeds_canonical_src_path: false,
                                embeds_canonical_out_path: false,
                            })),
                            inline_blobs: Vec::new(),
                            slow_spillover: false,
                            remote_duration_ms: 5,
                            is_sharded: false,
                            was_sharded: false,
                            executed_speed_score: 0.0,
                            direct_blob_hints: Vec::new(),
                            matched_action_key: None,
                            dtlto_telemetry: None,
                            binary_delta: None,
                            assigned_parallel_frontend_threads: 0,
                            assigned_cpu_slots: 0,
                        }))
                        .await;
                });
                Ok(tonic::Response::new(
                    tokio_stream::wrappers::ReceiverStream::new(rx),
                ))
            }

            type ExecuteShardsStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::ExecuteShardsEvent, tonic::Status>,
            >;

            async fn execute_shards(
                &self,
                _request: tonic::Request<crate::proto::ExecuteShardsRequest>,
            ) -> Result<tonic::Response<Self::ExecuteShardsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("not used"))
            }
        }

        #[derive(Clone)]
        struct IncrementalMockCas;

        #[tonic::async_trait]
        impl CasService for IncrementalMockCas {
            async fn find_missing_blobs(
                &self,
                _request: tonic::Request<FindMissingBlobsRequest>,
            ) -> Result<tonic::Response<FindMissingBlobsResponse>, tonic::Status> {
                Ok(tonic::Response::new(FindMissingBlobsResponse {
                    missing_digests: Vec::new(),
                }))
            }

            async fn upload_blob(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<UploadBlobResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("not used"))
            }

            type UploadBlobLiveStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::UploadBlobLiveAck, tonic::Status>,
            >;

            async fn upload_blob_live(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<Self::UploadBlobLiveStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("not used"))
            }

            type DownloadBlobStream =
                tokio_stream::wrappers::ReceiverStream<Result<BlobChunk, tonic::Status>>;

            async fn download_blob(
                &self,
                _request: tonic::Request<crate::proto::DownloadBlobRequest>,
            ) -> Result<tonic::Response<Self::DownloadBlobStream>, tonic::Status> {
                Err(tonic::Status::not_found("not used"))
            }

            async fn batch_upload_blobs(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<BatchUploadBlobsResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("not used"))
            }

            type BatchDownloadBlobsStream = tokio_stream::wrappers::ReceiverStream<
                Result<BatchDownloadBlobEvent, tonic::Status>,
            >;

            async fn batch_download_blobs(
                &self,
                _request: tonic::Request<BatchDownloadBlobsRequest>,
            ) -> Result<tonic::Response<Self::BatchDownloadBlobsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn renew_session_lease(
                &self,
                _request: tonic::Request<crate::proto::RenewSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::RenewSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn release_session_lease(
                &self,
                _request: tonic::Request<crate::proto::ReleaseSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::ReleaseSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn get_presigned_download_urls(
                &self,
                _request: tonic::Request<crate::proto::GetPresignedDownloadUrlsRequest>,
            ) -> Result<
                tonic::Response<crate::proto::GetPresignedDownloadUrlsResponse>,
                tonic::Status,
            > {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn request_presigned_upload_urls(
                &self,
                _request: tonic::Request<crate::proto::RequestPresignedUploadUrlsRequest>,
            ) -> Result<
                tonic::Response<crate::proto::RequestPresignedUploadUrlsResponse>,
                tonic::Status,
            > {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn confirm_presigned_uploads(
                &self,
                _request: tonic::Request<crate::proto::ConfirmPresignedUploadsRequest>,
            ) -> Result<tonic::Response<crate::proto::ConfirmPresignedUploadsResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("not used"))
            }
        }

        let tmp = TempDir::new().unwrap();
        let sysroot_dir = tmp.path().join("sysroot");
        let bin_dir = sysroot_dir.join("bin");
        let pkg_dir = tmp.path().join("pkg");
        let out_dir = tmp.path().join("target/debug/deps");
        let local_log = tmp.path().join("local_rustc_args.log");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(pkg_dir.join("src")).unwrap();
        fs::create_dir_all(&out_dir).unwrap();
        fs::write(
            pkg_dir.join("Cargo.toml"),
            "[package]\nname = \"inc_crate\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        fs::write(pkg_dir.join("src/lib.rs"), "pub fn v() -> i32 { 42 }\n").unwrap();

        let fake_rustc = bin_dir.join("rustc");
        let fake_script = format!(
            r#"#!/bin/sh
case "$*" in
  "-V")
    echo "rustc 1.88.0 (0123456789abcdef 2025-05-01)"
    exit 0
    ;;
  "-vV")
    echo "rustc 1.88.0 (0123456789abcdef 2025-05-01)"
    echo "binary: rustc"
    echo "commit-hash: 0123456789abcdef0123456789abcdef01234567"
    echo "commit-date: 2025-05-01"
    echo "host: x86_64-unknown-linux-gnu"
    echo "release: 1.88.0"
    echo "LLVM version: 20.1.0"
    exit 0
    ;;
  "--print sysroot")
    echo "{}"
    exit 0
    ;;
esac
if [ -n "${{FAKE_RUSTC_LOG:-}}" ]; then
  printf '%s\n' "$@" > "$FAKE_RUSTC_LOG"
fi
exit 0
"#,
            sysroot_dir.display()
        );
        fs::write(&fake_rustc, fake_script).unwrap();
        fs::set_permissions(&fake_rustc, fs::Permissions::from_mode(0o755)).unwrap();

        let recorded_executes = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mock_exec = IncrementalMockExec {
            recorded_executes: Arc::clone(&recorded_executes),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let coord_url = format!("http://{}", listener.local_addr().unwrap());
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let server_task = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(ExecutionServiceServer::new(mock_exec))
                .add_service(CasServiceServer::new(IncrementalMockCas))
                .serve_with_incoming(incoming)
                .await
                .unwrap();
        });

        let sock_path = tmp.path().join("daemon.sock");
        let mut cfg = Config {
            data_dir: Some(tmp.path().join("data")),
            ..Config::default()
        };
        cfg.client.coordinator_url = coord_url;
        cfg.client.speculative_hedge_delay_ms = 0;

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let daemon_cfg = cfg.clone();
        let daemon_sock = sock_path.clone();
        let daemon_task = tokio::spawn(async move {
            run_daemon_with_shutdown(&daemon_cfg, daemon_sock, Duration::from_secs(30), shutdown_rx)
                .await
        });
        let deadline = Instant::now() + Duration::from_secs(3);
        while tokio::net::UnixStream::connect(&sock_path).await.is_err() {
            assert!(Instant::now() < deadline, "daemon socket never became ready");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let daemon_client = DaemonClient::for_socket(&sock_path);

        let mut env = base_test_env();
        env.insert("PATH".to_string(), bin_dir.to_string_lossy().into_owned());
        env.insert(
            "CARGO_MANIFEST_DIR".to_string(),
            pkg_dir.to_string_lossy().into_owned(),
        );
        env.insert(
            "FAKE_RUSTC_LOG".to_string(),
            local_log.to_string_lossy().into_owned(),
        );

        let args = vec_args(&[
            "--crate-name",
            "inc_crate",
            "--crate-type",
            "rlib",
            "--edition",
            "2021",
            "-C",
            "incremental=/tmp/inc",
            "--out-dir",
            &out_dir.to_string_lossy(),
            "src/lib.rs",
        ]);

        // 1. With incremental env unset, `-C incremental=/tmp/inc` is stripped and runs remotely.
        let out_remote = run_wrap_with_daemon(
            &cfg,
            Path::new("rustc"),
            &args,
            &pkg_dir,
            &env,
            Some(&daemon_client),
        )
        .await
        .unwrap();
        assert_eq!(out_remote.exit_code, 0);
        assert_eq!(out_remote.stdout, b"ok-inc-remote\n");
        assert!(!local_log.exists(), "should have executed remotely");
        {
            let reqs = recorded_executes.lock().unwrap();
            assert_eq!(reqs.len(), 1);
            assert_eq!(validate_execute_request_args_and_env(&reqs[0]), Ok(()));
            assert!(
                !reqs[0]
                    .normalized_args
                    .iter()
                    .any(|a| a.contains("incremental")),
                "incremental flag must be stripped before remote execution: {:?}",
                reqs[0].normalized_args
            );
        }

        // 2. With CARGO_INCREMENTAL=1, `-C incremental=/tmp/inc` is preserved (`LocalOnly`)
        //    and local rustc receives the untouched raw args.
        let mut opt_in_env = env.clone();
        opt_in_env.insert("CARGO_INCREMENTAL".to_string(), "1".to_string());
        let out_local = run_wrap_with_daemon(
            &cfg,
            Path::new("rustc"),
            &args,
            &pkg_dir,
            &opt_in_env,
            Some(&daemon_client),
        )
        .await
        .unwrap();
        assert_eq!(out_local.exit_code, 0);
        assert_eq!(
            recorded_executes.lock().unwrap().len(),
            1,
            "explicit CARGO_INCREMENTAL=1 must stay LocalOnly"
        );
        let logged = fs::read_to_string(&local_log).expect("local fallback must invoke rustc");
        let logged_lines: Vec<String> = logged.lines().map(ToOwned::to_owned).collect();
        assert_eq!(logged_lines, args);
        fs::remove_file(&local_log).unwrap();

        // 3. Bare `-C incremental` (no `=`) is not stripped even with env unset, staying LocalOnly.
        let bare_args = vec_args(&[
            "--crate-name",
            "inc_crate",
            "--crate-type",
            "rlib",
            "--edition",
            "2021",
            "-C",
            "incremental",
            "--out-dir",
            &out_dir.to_string_lossy(),
            "src/lib.rs",
        ]);
        let out_bare = run_wrap_with_daemon(
            &cfg,
            Path::new("rustc"),
            &bare_args,
            &pkg_dir,
            &env,
            Some(&daemon_client),
        )
        .await
        .unwrap();
        assert_eq!(out_bare.exit_code, 0);
        assert_eq!(
            recorded_executes.lock().unwrap().len(),
            1,
            "bare -C incremental must stay LocalOnly"
        );
        let logged_bare =
            fs::read_to_string(&local_log).expect("bare -C incremental fallback must invoke rustc");
        let logged_bare_lines: Vec<String> = logged_bare.lines().map(ToOwned::to_owned).collect();
        assert_eq!(logged_bare_lines, bare_args);

        let _ = shutdown_tx.send(());
        let _ = daemon_task.await;
        server_task.abort();
    }

    #[test]
    fn rewrite_thinlto_scope_strips_all_codegen_forms_and_inserts_before_double_dash() {
        let tmp = TempDir::new().unwrap();
        let cargo_home = tmp.path().join("cargo-home");
        let reg_manifest = cargo_home.join("registry/src/index.crates.io-123/foo-1.0.0");
        let mut env = HashMap::new();
        env.insert(
            "CARGO_HOME".to_string(),
            cargo_home.to_string_lossy().into_owned(),
        );

        let mut cfg = ClientConfig::default();
        cfg.thinlto_scope = ThinLtoScope::Workspace;

        let args = vec_args(&[
            "--crate-name",
            "foo",
            "--crate-type",
            "lib",
            "-C",
            "linker-plugin-lto",
            "-Clto=thin",
            "--codegen",
            "embed_bitcode=yes",
            "--codegen=linker_plugin_lto=true",
            "-C",
            "opt-level=3",
            "--",
            "src/lib.rs",
        ]);
        let rewritten =
            rewrite_thinlto_scope_args(&args, &cfg, Some(&reg_manifest), &env).unwrap();
        assert_eq!(
            rewritten,
            vec_args(&[
                "--crate-name",
                "foo",
                "--crate-type",
                "lib",
                "-C",
                "opt-level=3",
                "-C",
                "embed-bitcode=no",
                "--",
                "src/lib.rs",
            ])
        );
    }

    #[test]
    fn rewrite_thinlto_scope_preserves_existing_embed_bitcode_no_without_duplicating() {
        let tmp = TempDir::new().unwrap();
        let cargo_home = tmp.path().join("cargo-home");
        let reg_manifest = cargo_home.join("registry/src/index.crates.io-123/bar-1.0.0");
        let mut env = HashMap::new();
        env.insert(
            "CARGO_HOME".to_string(),
            cargo_home.to_string_lossy().into_owned(),
        );

        let mut cfg = ClientConfig::default();
        cfg.thinlto_scope = ThinLtoScope::Workspace;

        let args = vec_args(&[
            "--crate-name=bar",
            "--crate-type=rlib",
            "-C",
            "embed-bitcode=no",
            "-C",
            "lto=off",
            "src/lib.rs",
        ]);
        assert_eq!(
            rewrite_thinlto_scope_args(&args, &cfg, Some(&reg_manifest), &env),
            None
        );

        // If an LTO flag IS also present alongside `-C embed-bitcode=no`, strip LTO without
        // duplicating `-C embed-bitcode=no`.
        let mixed = vec_args(&[
            "--crate-name=bar",
            "--crate-type=rlib",
            "-C",
            "lto=thin",
            "--codegen=embed-bitcode=no",
            "src/lib.rs",
        ]);
        assert_eq!(
            rewrite_thinlto_scope_args(&mixed, &cfg, Some(&reg_manifest), &env),
            Some(vec_args(&[
                "--crate-name=bar",
                "--crate-type=rlib",
                "--codegen=embed-bitcode=no",
                "src/lib.rs",
            ]))
        );
    }

    #[test]
    fn rewrite_thinlto_scope_keeps_workspace_standalone_allowlisted_rsp_test_and_linkable() {
        let tmp = TempDir::new().unwrap();
        let cargo_home = tmp.path().join("cargo-home");
        let reg_manifest = cargo_home.join("registry/src/index.crates.io-123/arrow-arith-54.0.0");
        let ws_manifest = tmp.path().join("workspace/crates/my_crate");
        let sibling_manifest = tmp.path().join("workspace/crates/../other");
        let mut env = HashMap::new();
        env.insert(
            "CARGO_HOME".to_string(),
            cargo_home.to_string_lossy().into_owned(),
        );

        let mut cfg = ClientConfig::default();
        cfg.thinlto_scope = ThinLtoScope::Workspace;
        cfg.thinlto_crates = vec!["arrow-arith".to_string()];

        let base_lib = vec_args(&[
            "--crate-name",
            "some_dep",
            "--crate-type",
            "lib",
            "-C",
            "lto=thin",
            "src/lib.rs",
        ]);

        // (a) Standalone rustc without CARGO_MANIFEST_DIR
        assert_eq!(
            rewrite_thinlto_scope_args(&base_lib, &cfg, None, &env),
            None
        );

        // (b) Workspace crate and sibling `path = "../other"`
        assert_eq!(
            rewrite_thinlto_scope_args(&base_lib, &cfg, Some(&ws_manifest), &env),
            None
        );
        assert_eq!(
            rewrite_thinlto_scope_args(&base_lib, &cfg, Some(&sibling_manifest), &env),
            None
        );

        // (c) Allowlisted crate (un-normalized `arrow-arith` matches `--crate-name arrow_arith`)
        let allowlisted = vec_args(&[
            "--crate-name",
            "arrow_arith",
            "--crate-type",
            "lib",
            "-C",
            "lto=thin",
            "src/lib.rs",
        ]);
        assert_eq!(
            rewrite_thinlto_scope_args(&allowlisted, &cfg, Some(&reg_manifest), &env),
            None
        );

        // (d) @args.rsp
        let rsp = vec_args(&[
            "--crate-name",
            "some_dep",
            "--crate-type",
            "lib",
            "@args.rsp",
            "src/lib.rs",
        ]);
        assert_eq!(
            rewrite_thinlto_scope_args(&rsp, &cfg, Some(&reg_manifest), &env),
            None
        );

        // (e) --test
        let test_args = vec_args(&[
            "--crate-name",
            "some_dep",
            "--crate-type",
            "lib",
            "--test",
            "-C",
            "lto=thin",
            "src/lib.rs",
        ]);
        assert_eq!(
            rewrite_thinlto_scope_args(&test_args, &cfg, Some(&reg_manifest), &env),
            None
        );

        // (f) -C prefer-dynamic with --crate-type lib (kept), vs rlib (rewritten), vs prefer-dynamic=no (rewritten)
        let prefer_dyn_lib = vec_args(&[
            "--crate-name",
            "some_dep",
            "--crate-type",
            "lib",
            "-C",
            "prefer-dynamic",
            "-C",
            "lto=thin",
            "src/lib.rs",
        ]);
        assert_eq!(
            rewrite_thinlto_scope_args(&prefer_dyn_lib, &cfg, Some(&reg_manifest), &env),
            None
        );
        let prefer_dyn_rlib = vec_args(&[
            "--crate-name",
            "some_dep",
            "--crate-type",
            "rlib",
            "-C",
            "prefer-dynamic",
            "-C",
            "lto=thin",
            "src/lib.rs",
        ]);
        assert!(
            rewrite_thinlto_scope_args(&prefer_dyn_rlib, &cfg, Some(&reg_manifest), &env).is_some()
        );
        let prefer_dyn_no = vec_args(&[
            "--crate-name",
            "some_dep",
            "--crate-type",
            "lib",
            "-C",
            "prefer-dynamic",
            "--codegen=prefer_dynamic=no",
            "-C",
            "lto=thin",
            "src/lib.rs",
        ]);
        assert!(
            rewrite_thinlto_scope_args(&prefer_dyn_no, &cfg, Some(&reg_manifest), &env).is_some()
        );

        // (g) proc-macro, bin, rlib+cdylib, build_script_custom, and ThinLtoScope::Full
        for extra in [
            vec_args(&["--crate-name", "pm", "--crate-type", "proc-macro", "src/lib.rs"]),
            vec_args(&["--crate-name", "app", "--crate-type", "bin", "src/main.rs"]),
            vec_args(&[
                "--crate-name",
                "combo",
                "--crate-type",
                "rlib,cdylib",
                "src/lib.rs",
            ]),
            vec_args(&[
                "--crate-name",
                "build_script_custom",
                "--crate-type",
                "lib",
                "build.rs",
            ]),
        ] {
            assert_eq!(
                rewrite_thinlto_scope_args(&extra, &cfg, Some(&reg_manifest), &env),
                None,
                "expected None for {extra:?}"
            );
        }

        let mut full_cfg = cfg.clone();
        full_cfg.thinlto_scope = ThinLtoScope::Full;
        assert_eq!(
            rewrite_thinlto_scope_args(&base_lib, &full_cfg, Some(&reg_manifest), &env),
            None
        );
    }

    #[test]
    fn rewrite_thinlto_scope_workspace_libs_and_allowlist() {
        let tmp = TempDir::new().unwrap();
        let cargo_home = tmp.path().join("cargo-home");
        let reg_manifest = cargo_home.join("registry/src/index.crates.io-123/some_dep-1.0.0");
        let reg_allow_manifest =
            cargo_home.join("registry/src/index.crates.io-123/arrow-arith-54.0.0");
        let ws_manifest = tmp.path().join("workspace/crates/my_crate");
        let mut env = HashMap::new();
        env.insert(
            "CARGO_HOME".to_string(),
            cargo_home.to_string_lossy().into_owned(),
        );

        let ws_lib = vec_args(&[
            "--crate-name",
            "my_lib",
            "--crate-type",
            "lib",
            "-C",
            "linker-plugin-lto",
            "src/lib.rs",
        ]);
        let third_party_lib = vec_args(&[
            "--crate-name",
            "some_dep",
            "--crate-type",
            "rlib",
            "-C",
            "linker-plugin-lto",
            "src/lib.rs",
        ]);
        let allowlisted_third_party_lib = vec_args(&[
            "--crate-name",
            "arrow_arith",
            "--crate-type",
            "lib",
            "-C",
            "linker-plugin-lto",
            "src/lib.rs",
        ]);
        let bin_linker_plugin = vec_args(&[
            "--crate-name",
            "my_app",
            "--crate-type",
            "bin",
            "-C",
            "linker-plugin-lto",
            "--",
            "src/main.rs",
        ]);
        let bin_plain_lto = vec_args(&[
            "--crate-name",
            "my_app",
            "--crate-type",
            "bin",
            "-C",
            "lto=thin",
            "src/main.rs",
        ]);
        let allowlisted_bin_linker_plugin = vec_args(&[
            "--crate-name",
            "arrow_arith",
            "--crate-type",
            "bin",
            "-C",
            "linker-plugin-lto",
            "src/main.rs",
        ]);

        // --- ThinLtoScope::FullLibs ---
        let fl_cfg = ClientConfig {
            thinlto_scope: ThinLtoScope::FullLibs,
            thinlto_crates: vec!["arrow-arith".to_string()],
            ..ClientConfig::default()
        };
        assert_eq!(
            rewrite_thinlto_scope_args(&ws_lib, &fl_cfg, Some(&ws_manifest), &env),
            None
        );
        assert_eq!(
            rewrite_thinlto_scope_args(&third_party_lib, &fl_cfg, Some(&reg_manifest), &env),
            None
        );
        assert_eq!(
            rewrite_thinlto_scope_args(&bin_linker_plugin, &fl_cfg, Some(&ws_manifest), &env),
            Some(vec_args(&[
                "--crate-name",
                "my_app",
                "--crate-type",
                "bin",
                "-C",
                "embed-bitcode=no",
                "--",
                "src/main.rs",
            ]))
        );
        assert_eq!(
            rewrite_thinlto_scope_args(&bin_plain_lto, &fl_cfg, Some(&ws_manifest), &env),
            None
        );
        assert_eq!(
            rewrite_thinlto_scope_args(
                &allowlisted_bin_linker_plugin,
                &fl_cfg,
                Some(&ws_manifest),
                &env
            ),
            Some(vec_args(&[
                "--crate-name",
                "arrow_arith",
                "--crate-type",
                "bin",
                "src/main.rs",
                "-C",
                "embed-bitcode=no",
            ]))
        );
        for kept_fl in [
            vec_args(&[
                "--crate-name",
                "build_script_build",
                "--crate-type",
                "bin",
                "-C",
                "linker-plugin-lto",
                "build.rs",
            ]),
            vec_args(&[
                "--crate-name",
                "my_app",
                "--crate-type",
                "bin",
                "--test",
                "-C",
                "linker-plugin-lto",
                "tests/it.rs",
            ]),
            vec_args(&[
                "--crate-name",
                "pm",
                "--crate-type",
                "proc-macro",
                "-C",
                "linker-plugin-lto",
                "src/lib.rs",
            ]),
            vec_args(&[
                "--crate-name",
                "cdy",
                "--crate-type",
                "cdylib",
                "-C",
                "linker-plugin-lto",
                "src/lib.rs",
            ]),
            vec_args(&[
                "--crate-name",
                "combo_bin",
                "--crate-type",
                "bin,rlib",
                "-C",
                "linker-plugin-lto",
                "src/lib.rs",
            ]),
            vec_args(&[
                "--crate-name",
                "my_app",
                "--crate-type",
                "bin",
                "-C",
                "linker-plugin-lto",
                "-C",
                "linker-plugin-lto=off",
                "src/main.rs",
            ]),
        ] {
            assert_eq!(
                rewrite_thinlto_scope_args(&kept_fl, &fl_cfg, Some(&ws_manifest), &env),
                None,
                "expected FullLibs to keep {kept_fl:?}"
            );
        }

        // --- ThinLtoScope::WorkspaceLibs ---
        let wsl_cfg = ClientConfig {
            thinlto_scope: ThinLtoScope::WorkspaceLibs,
            thinlto_crates: vec!["arrow-arith".to_string()],
            ..ClientConfig::default()
        };

        // Keeps workspace lib/rlib, rewrites third-party lib/rlib, keeps allowlisted third-party lib.
        assert_eq!(
            rewrite_thinlto_scope_args(&ws_lib, &wsl_cfg, Some(&ws_manifest), &env),
            None
        );
        assert_eq!(
            rewrite_thinlto_scope_args(&third_party_lib, &wsl_cfg, Some(&reg_manifest), &env),
            Some(vec_args(&[
                "--crate-name",
                "some_dep",
                "--crate-type",
                "rlib",
                "src/lib.rs",
                "-C",
                "embed-bitcode=no",
            ]))
        );
        assert_eq!(
            rewrite_thinlto_scope_args(
                &allowlisted_third_party_lib,
                &wsl_cfg,
                Some(&reg_allow_manifest),
                &env
            ),
            None
        );

        // Rewrites workspace bin with -C linker-plugin-lto to -C embed-bitcode=no (even when a
        // lib with the same crate name is in thinlto_crates), does NOT rewrite bin with plain
        // -C lto=thin.
        assert_eq!(
            rewrite_thinlto_scope_args(&bin_linker_plugin, &wsl_cfg, Some(&ws_manifest), &env),
            Some(vec_args(&[
                "--crate-name",
                "my_app",
                "--crate-type",
                "bin",
                "-C",
                "embed-bitcode=no",
                "--",
                "src/main.rs",
            ]))
        );
        assert_eq!(
            rewrite_thinlto_scope_args(&bin_plain_lto, &wsl_cfg, Some(&ws_manifest), &env),
            None
        );
        assert_eq!(
            rewrite_thinlto_scope_args(
                &allowlisted_bin_linker_plugin,
                &wsl_cfg,
                Some(&ws_manifest),
                &env
            ),
            Some(vec_args(&[
                "--crate-name",
                "arrow_arith",
                "--crate-type",
                "bin",
                "src/main.rs",
                "-C",
                "embed-bitcode=no",
            ]))
        );

        // Keeps build_script_*, --test, proc-macro, cdylib under WorkspaceLibs.
        for kept in [
            vec_args(&[
                "--crate-name",
                "build_script_build",
                "--crate-type",
                "bin",
                "-C",
                "linker-plugin-lto",
                "build.rs",
            ]),
            vec_args(&[
                "--crate-name",
                "my_app",
                "--crate-type",
                "bin",
                "--test",
                "-C",
                "linker-plugin-lto",
                "tests/it.rs",
            ]),
            vec_args(&[
                "--crate-name",
                "pm",
                "--crate-type",
                "proc-macro",
                "-C",
                "linker-plugin-lto",
                "src/lib.rs",
            ]),
            vec_args(&[
                "--crate-name",
                "cdy",
                "--crate-type",
                "cdylib",
                "-C",
                "linker-plugin-lto",
                "src/lib.rs",
            ]),
        ] {
            assert_eq!(
                rewrite_thinlto_scope_args(&kept, &wsl_cfg, Some(&ws_manifest), &env),
                None,
                "expected WorkspaceLibs to keep {kept:?}"
            );
        }

        // --- ThinLtoScope::Allowlist ---
        let al_cfg = ClientConfig {
            thinlto_scope: ThinLtoScope::Allowlist,
            thinlto_crates: vec!["arrow-arith".to_string()],
            ..ClientConfig::default()
        };

        // Rewrites non-allowlisted workspace AND third-party lib/rlib.
        assert_eq!(
            rewrite_thinlto_scope_args(&ws_lib, &al_cfg, Some(&ws_manifest), &env),
            Some(vec_args(&[
                "--crate-name",
                "my_lib",
                "--crate-type",
                "lib",
                "src/lib.rs",
                "-C",
                "embed-bitcode=no",
            ]))
        );
        assert_eq!(
            rewrite_thinlto_scope_args(&third_party_lib, &al_cfg, Some(&reg_manifest), &env),
            Some(vec_args(&[
                "--crate-name",
                "some_dep",
                "--crate-type",
                "rlib",
                "src/lib.rs",
                "-C",
                "embed-bitcode=no",
            ]))
        );

        // Keeps allowlisted workspace AND third-party lib/rlib.
        assert_eq!(
            rewrite_thinlto_scope_args(
                &allowlisted_third_party_lib,
                &al_cfg,
                Some(&ws_manifest),
                &env
            ),
            None
        );
        assert_eq!(
            rewrite_thinlto_scope_args(
                &allowlisted_third_party_lib,
                &al_cfg,
                Some(&reg_allow_manifest),
                &env
            ),
            None
        );

        // Rewrites bin with -C linker-plugin-lto even when a lib with the same crate name is
        // allowlisted (e.g., `--bin databend-query` vs `lib databend_query`); does NOT rewrite
        // plain -C lto=thin.
        assert_eq!(
            rewrite_thinlto_scope_args(&bin_linker_plugin, &al_cfg, Some(&ws_manifest), &env),
            Some(vec_args(&[
                "--crate-name",
                "my_app",
                "--crate-type",
                "bin",
                "-C",
                "embed-bitcode=no",
                "--",
                "src/main.rs",
            ]))
        );
        assert_eq!(
            rewrite_thinlto_scope_args(&bin_plain_lto, &al_cfg, Some(&ws_manifest), &env),
            None
        );
        assert_eq!(
            rewrite_thinlto_scope_args(
                &allowlisted_bin_linker_plugin,
                &al_cfg,
                Some(&ws_manifest),
                &env
            ),
            Some(vec_args(&[
                "--crate-name",
                "arrow_arith",
                "--crate-type",
                "bin",
                "src/main.rs",
                "-C",
                "embed-bitcode=no",
            ]))
        );

        // Keeps proc-macro, cdylib, build_script_*, --test, mixed bin,rlib,
        // last-flag-wins `-C linker-plugin-lto -C linker-plugin-lto=off` on bin,
        // and `-C prefer-dynamic` + `--crate-type lib` under Allowlist.
        for kept in [
            vec_args(&[
                "--crate-name",
                "pm",
                "--crate-type",
                "proc-macro",
                "-C",
                "linker-plugin-lto",
                "src/lib.rs",
            ]),
            vec_args(&[
                "--crate-name",
                "cdy",
                "--crate-type",
                "cdylib",
                "-C",
                "linker-plugin-lto",
                "src/lib.rs",
            ]),
            vec_args(&[
                "--crate-name",
                "build_script_custom",
                "--crate-type",
                "lib",
                "-C",
                "linker-plugin-lto",
                "build.rs",
            ]),
            vec_args(&[
                "--crate-name",
                "some_dep",
                "--crate-type",
                "lib",
                "--test",
                "-C",
                "linker-plugin-lto",
                "src/lib.rs",
            ]),
            vec_args(&[
                "--crate-name",
                "combo_bin",
                "--crate-type",
                "bin,rlib",
                "-C",
                "linker-plugin-lto",
                "src/lib.rs",
            ]),
            vec_args(&[
                "--crate-name",
                "my_app",
                "--crate-type",
                "bin",
                "-C",
                "linker-plugin-lto",
                "-C",
                "linker-plugin-lto=off",
                "src/main.rs",
            ]),
            vec_args(&[
                "--crate-name",
                "my_lib",
                "--crate-type",
                "lib",
                "-C",
                "prefer-dynamic",
                "-C",
                "linker-plugin-lto",
                "src/lib.rs",
            ]),
        ] {
            assert_eq!(
                rewrite_thinlto_scope_args(&kept, &al_cfg, Some(&ws_manifest), &env),
                None,
                "expected Allowlist to keep {kept:?}"
            );
        }

        // Mixed bin,rlib and last-flag-wins linker-plugin-lto=off are also kept under WorkspaceLibs.
        for kept_wsl in [
            vec_args(&[
                "--crate-name",
                "combo_bin",
                "--crate-type",
                "bin,rlib",
                "-C",
                "linker-plugin-lto",
                "src/lib.rs",
            ]),
            vec_args(&[
                "--crate-name",
                "my_app",
                "--crate-type",
                "bin",
                "-C",
                "linker-plugin-lto",
                "-C",
                "linker-plugin-lto=off",
                "src/main.rs",
            ]),
        ] {
            assert_eq!(
                rewrite_thinlto_scope_args(&kept_wsl, &wsl_cfg, Some(&ws_manifest), &env),
                None,
                "expected WorkspaceLibs to keep {kept_wsl:?}"
            );
        }

        // Bin with both `-C linker-plugin-lto` and `-C lto=thin` strips both and adds `-C embed-bitcode=no`.
        let bin_both_lto = vec_args(&[
            "--crate-name",
            "my_app",
            "--crate-type",
            "bin",
            "-C",
            "linker-plugin-lto",
            "-C",
            "lto=thin",
            "--",
            "src/main.rs",
        ]);
        for cfg in [&wsl_cfg, &al_cfg] {
            assert_eq!(
                rewrite_thinlto_scope_args(&bin_both_lto, cfg, Some(&ws_manifest), &env),
                Some(vec_args(&[
                    "--crate-name",
                    "my_app",
                    "--crate-type",
                    "bin",
                    "-C",
                    "embed-bitcode=no",
                    "--",
                    "src/main.rs",
                ]))
            );
        }
    }

    #[test]
    fn rewrite_thinlto_codegen_units_rewrites_eligible_rlibs_and_skips_excluded_or_higher() {
        let tmp = TempDir::new().unwrap();
        let cargo_home = tmp.path().join("cargo-home");
        let reg_manifest = cargo_home.join("registry/src/index.crates.io-123/some_dep-1.0.0");
        let ws_manifest = tmp.path().join("workspace/crates/my_crate");
        let mut env = HashMap::new();
        env.insert(
            "CARGO_HOME".to_string(),
            cargo_home.to_string_lossy().into_owned(),
        );

        let cfg = ClientConfig {
            thinlto_codegen_units: ThinLtoCodegenUnits::Fixed(64),
            ..ClientConfig::default()
        };

        // 1. Rewrites -C codegen-units=16, -Ccodegen_units=1, --codegen=codegen-units=8, and
        //    omitted CGU on optimized/linker-plugin-lto lib/rlib crates (inserting before --),
        //    including --emit=dep-info,metadata,link.
        let args_16 = vec_args(&[
            "--crate-name",
            "databend_common_functions",
            "--crate-type",
            "lib",
            "--emit=dep-info,metadata,link",
            "-C",
            "opt-level=3",
            "-C",
            "codegen-units=16",
            "--",
            "src/lib.rs",
        ]);
        assert_eq!(
            rewrite_thinlto_codegen_units_args(&args_16, &cfg, Some(&ws_manifest)),
            Some(vec_args(&[
                "--crate-name",
                "databend_common_functions",
                "--crate-type",
                "lib",
                "--emit=dep-info,metadata,link",
                "-C",
                "opt-level=3",
                "-C",
                "codegen-units=64",
                "--",
                "src/lib.rs",
            ]))
        );

        let args_variants = vec_args(&[
            "--crate-name",
            "my_rlib",
            "--crate-type",
            "rlib",
            "-Ccodegen_units=1",
            "--codegen=codegen-units=8",
            "-O",
            "src/lib.rs",
        ]);
        assert_eq!(
            rewrite_thinlto_codegen_units_args(&args_variants, &cfg, Some(&ws_manifest)),
            Some(vec_args(&[
                "--crate-name",
                "my_rlib",
                "--crate-type",
                "rlib",
                "-O",
                "src/lib.rs",
                "-C",
                "codegen-units=64",
            ]))
        );

        let args_omitted = vec_args(&[
            "--crate-name",
            "my_rlib",
            "--crate-type",
            "rlib",
            "-C",
            "lto=thin",
            "src/lib.rs",
        ]);
        assert_eq!(
            rewrite_thinlto_codegen_units_args(&args_omitted, &cfg, Some(&ws_manifest)),
            Some(vec_args(&[
                "--crate-name",
                "my_rlib",
                "--crate-type",
                "rlib",
                "-C",
                "lto=thin",
                "src/lib.rs",
                "-C",
                "codegen-units=64",
            ]))
        );

        // 2. Rewrites -C embed-bitcode=no -C linker-plugin-lto -C codegen-units=16 (Cargo
        //    CARGO_PROFILE_RELEASE_LTO=off + RUSTFLAGS="-C linker-plugin-lto" case), while
        //    skipping -C embed-bitcode=no -C opt-level=3 -C codegen-units=16 without
        //    linker-plugin-lto (including third-party crates after rewrite_thinlto_scope_args
        //    under ThinLtoScope::WorkspaceLibs).
        let embed_no_with_lplto = vec_args(&[
            "--crate-name",
            "my_rlib",
            "--crate-type",
            "rlib",
            "-C",
            "embed-bitcode=no",
            "-C",
            "linker-plugin-lto",
            "-C",
            "codegen-units=16",
            "src/lib.rs",
        ]);
        assert_eq!(
            rewrite_thinlto_codegen_units_args(&embed_no_with_lplto, &cfg, Some(&ws_manifest)),
            Some(vec_args(&[
                "--crate-name",
                "my_rlib",
                "--crate-type",
                "rlib",
                "-C",
                "embed-bitcode=no",
                "-C",
                "linker-plugin-lto",
                "src/lib.rs",
                "-C",
                "codegen-units=64",
            ]))
        );

        let embed_no_plain_opt = vec_args(&[
            "--crate-name",
            "my_rlib",
            "--crate-type",
            "rlib",
            "-C",
            "embed-bitcode=no",
            "-C",
            "opt-level=3",
            "-C",
            "codegen-units=16",
            "src/lib.rs",
        ]);
        assert_eq!(
            rewrite_thinlto_codegen_units_args(&embed_no_plain_opt, &cfg, Some(&ws_manifest)),
            None
        );

        let wsl_cfg = ClientConfig {
            thinlto_scope: ThinLtoScope::WorkspaceLibs,
            thinlto_codegen_units: ThinLtoCodegenUnits::Fixed(64),
            ..ClientConfig::default()
        };
        let third_party_rlib = vec_args(&[
            "--crate-name",
            "some_dep",
            "--crate-type",
            "rlib",
            "-C",
            "opt-level=3",
            "-C",
            "linker-plugin-lto",
            "-C",
            "codegen-units=16",
            "src/lib.rs",
        ]);
        let scoped =
            rewrite_thinlto_scope_args(&third_party_rlib, &wsl_cfg, Some(&reg_manifest), &env)
                .unwrap();
        assert_eq!(
            rewrite_thinlto_codegen_units_args(&scoped, &wsl_cfg, Some(&reg_manifest)),
            None
        );

        // 3. Skips when existing_cgu >= target_cgu (64 or 128).
        for higher in ["64", "128"] {
            let args_higher = vec_args(&[
                "--crate-name",
                "my_rlib",
                "--crate-type",
                "rlib",
                "-C",
                "opt-level=3",
                "-C",
                &format!("codegen-units={higher}"),
                "src/lib.rs",
            ]);
            assert_eq!(
                rewrite_thinlto_codegen_units_args(&args_higher, &cfg, Some(&ws_manifest)),
                None,
                "expected None when existing codegen-units={higher}"
            );
        }

        // 4. Skips metadata-only (--emit=dep-info,metadata), bin, proc-macro, cdylib,
        //    build_script_build, --test, -C opt-level=0, -C prefer-dynamic with lib,
        //    @response, standalone (manifest_dir: None), unparseable -C codegen-units=abc,
        //    and sticky invalid ["-C", "codegen-units=abc", "-C", "codegen-units=16"].
        for skipped in [
            vec_args(&[
                "--crate-name",
                "my_lib",
                "--crate-type",
                "lib",
                "--emit=dep-info,metadata",
                "-C",
                "opt-level=3",
                "-C",
                "codegen-units=16",
                "src/lib.rs",
            ]),
            vec_args(&[
                "--crate-name",
                "my_bin",
                "--crate-type",
                "bin",
                "-C",
                "opt-level=3",
                "-C",
                "codegen-units=16",
                "src/main.rs",
            ]),
            vec_args(&[
                "--crate-name",
                "my_pm",
                "--crate-type",
                "proc-macro",
                "-C",
                "opt-level=3",
                "-C",
                "codegen-units=16",
                "src/lib.rs",
            ]),
            vec_args(&[
                "--crate-name",
                "my_cdylib",
                "--crate-type",
                "cdylib",
                "-C",
                "opt-level=3",
                "-C",
                "codegen-units=16",
                "src/lib.rs",
            ]),
            vec_args(&[
                "--crate-name",
                "build_script_build",
                "--crate-type",
                "lib",
                "-C",
                "opt-level=3",
                "-C",
                "codegen-units=16",
                "build.rs",
            ]),
            vec_args(&[
                "--crate-name",
                "my_lib",
                "--crate-type",
                "lib",
                "--test",
                "-C",
                "opt-level=3",
                "-C",
                "codegen-units=16",
                "src/lib.rs",
            ]),
            vec_args(&[
                "--crate-name",
                "my_lib",
                "--crate-type",
                "lib",
                "-C",
                "opt-level=0",
                "-C",
                "codegen-units=16",
                "src/lib.rs",
            ]),
            vec_args(&[
                "--crate-name",
                "my_lib",
                "--crate-type",
                "lib",
                "-C",
                "prefer-dynamic",
                "-C",
                "opt-level=3",
                "-C",
                "codegen-units=16",
                "src/lib.rs",
            ]),
            vec_args(&[
                "--crate-name",
                "my_lib",
                "--crate-type",
                "lib",
                "-C",
                "opt-level=3",
                "@args.rsp",
                "src/lib.rs",
            ]),
            vec_args(&[
                "--crate-name",
                "my_lib",
                "--crate-type",
                "lib",
                "-C",
                "opt-level=3",
                "-C",
                "codegen-units=abc",
                "src/lib.rs",
            ]),
            vec_args(&[
                "--crate-name",
                "my_lib",
                "--crate-type",
                "lib",
                "-C",
                "opt-level=3",
                "-C",
                "codegen-units=abc",
                "-C",
                "codegen-units=16",
                "src/lib.rs",
            ]),
        ] {
            assert_eq!(
                rewrite_thinlto_codegen_units_args(&skipped, &cfg, Some(&ws_manifest)),
                None,
                "expected None for {skipped:?}"
            );
        }

        assert_eq!(
            rewrite_thinlto_codegen_units_args(&args_16, &cfg, None),
            None
        );
    }

    #[test]
    fn rewrite_thinlto_codegen_units_auto_and_off() {
        let ws_manifest = PathBuf::from("/workspace/crates/my_crate");
        let auto_cfg = ClientConfig::default();
        assert_eq!(auto_cfg.thinlto_codegen_units, ThinLtoCodegenUnits::Auto);

        let args_cgu_1 = vec_args(&[
            "--crate-name",
            "databend_common_functions",
            "--crate-type",
            "lib",
            "-C",
            "opt-level=3",
            "-C",
            "codegen-units=1",
            "src/lib.rs",
        ]);
        assert_eq!(
            rewrite_thinlto_codegen_units_args(&args_cgu_1, &auto_cfg, Some(&ws_manifest)),
            Some(vec_args(&[
                "--crate-name",
                "databend_common_functions",
                "--crate-type",
                "lib",
                "-C",
                "opt-level=3",
                "src/lib.rs",
                "-C",
                "codegen-units=32",
            ]))
        );

        let args_cgu_4 = vec_args(&[
            "--crate-name",
            "my_rlib",
            "--crate-type",
            "rlib",
            "-C",
            "lto=thin",
            "-C",
            "codegen-units=4",
            "src/lib.rs",
        ]);
        assert_eq!(
            rewrite_thinlto_codegen_units_args(&args_cgu_4, &auto_cfg, Some(&ws_manifest)),
            Some(vec_args(&[
                "--crate-name",
                "my_rlib",
                "--crate-type",
                "rlib",
                "-C",
                "lto=thin",
                "src/lib.rs",
                "-C",
                "codegen-units=32",
            ]))
        );

        let args_cgu_16 = vec_args(&[
            "--crate-name",
            "my_rlib",
            "--crate-type",
            "rlib",
            "-C",
            "opt-level=3",
            "-C",
            "codegen-units=16",
            "src/lib.rs",
        ]);
        assert_eq!(
            rewrite_thinlto_codegen_units_args(&args_cgu_16, &auto_cfg, Some(&ws_manifest)),
            Some(vec_args(&[
                "--crate-name",
                "my_rlib",
                "--crate-type",
                "rlib",
                "-C",
                "opt-level=3",
                "src/lib.rs",
                "-C",
                "codegen-units=32",
            ]))
        );

        for unchanged in [
            vec_args(&[
                "--crate-name",
                "my_rlib",
                "--crate-type",
                "rlib",
                "-C",
                "lto=thin",
                "src/lib.rs",
            ]),
            vec_args(&[
                "--crate-name",
                "my_rlib",
                "--crate-type",
                "rlib",
                "-C",
                "opt-level=3",
                "-C",
                "codegen-units=32",
                "src/lib.rs",
            ]),
            vec_args(&[
                "--crate-name",
                "my_rlib",
                "--crate-type",
                "rlib",
                "-C",
                "opt-level=3",
                "-C",
                "codegen-units=64",
                "src/lib.rs",
            ]),
        ] {
            assert_eq!(
                rewrite_thinlto_codegen_units_args(&unchanged, &auto_cfg, Some(&ws_manifest)),
                None,
                "expected Auto to return None for {unchanged:?}"
            );
        }

        let off_cfg = ClientConfig {
            thinlto_codegen_units: ThinLtoCodegenUnits::Off,
            ..ClientConfig::default()
        };
        for args in [&args_cgu_1, &args_cgu_4] {
            assert_eq!(
                rewrite_thinlto_codegen_units_args(args, &off_cfg, Some(&ws_manifest)),
                None
            );
        }
        let args_absent = vec_args(&[
            "--crate-name",
            "my_rlib",
            "--crate-type",
            "rlib",
            "-C",
            "lto=thin",
            "src/lib.rs",
        ]);
        assert_eq!(
            rewrite_thinlto_codegen_units_args(&args_absent, &off_cfg, Some(&ws_manifest)),
            None
        );
    }

    #[test]
    fn thinlto_scope_remote_link_routing_and_dtlto_leader_matrix() {
        let linux_target = "x86_64-unknown-linux-gnu";
        let ready_caps = ClusterCapabilities {
            supports_client_dtlto: true,
            dtlto_peer_targets: vec![(22, linux_target.to_string())],
            ..ClusterCapabilities::default()
        };

        for is_linux in [true, false] {
            for want_remote_link in [true, false] {
                for stripped_linker_plugin_lto in [false, true] {
                    for leader_mode in [
                        ThinLtoLeaderMode::Remote,
                        ThinLtoLeaderMode::Auto,
                        ThinLtoLeaderMode::Local,
                    ] {
                        let remote_linker_plugin_lto = !stripped_linker_plugin_lto;
                        let routing = compute_remote_link_routing(
                            is_linux,
                            leader_mode,
                            RemoteLinkKind::Bin,
                            remote_linker_plugin_lto,
                            stripped_linker_plugin_lto,
                            want_remote_link,
                        );
                        assert!(routing.effective_linker_plugin_lto);
                        assert_eq!(
                            routing.allow_remote_link_fallback,
                            want_remote_link && (!stripped_linker_plugin_lto || is_linux)
                        );
                        assert_eq!(
                            routing.want_local_dtlto_candidate,
                            is_linux && leader_mode != ThinLtoLeaderMode::Remote
                        );

                        if !routing.allow_remote_link_fallback
                            && !routing.want_local_dtlto_candidate
                        {
                            let expected_reason = if want_remote_link && stripped_linker_plugin_lto {
                                "stripped_linker_plugin_lto_local_only"
                            } else {
                                "remote_link_disabled"
                            };
                            assert_eq!(routing.early_fallback_reason, Some(expected_reason));
                            continue;
                        }
                        assert_eq!(routing.early_fallback_reason, None);

                        if !routing.allow_remote_link_fallback
                            && leader_mode == ThinLtoLeaderMode::Auto
                        {
                            assert_eq!(routing.effective_leader_mode, ThinLtoLeaderMode::Local);
                        } else {
                            assert_eq!(routing.effective_leader_mode, leader_mode);
                        }

                        for has_stub_inputs in [false, true] {
                            let decision = decide_local_dtlto_leader(
                                routing.effective_leader_mode,
                                is_linux,
                                true,
                                false,
                                routing.effective_linker_plugin_lto,
                                false,
                                linux_target,
                                linux_target,
                                "22.1.0",
                                has_stub_inputs,
                                Some(&ready_caps),
                            );
                            if leader_mode == ThinLtoLeaderMode::Remote {
                                assert_eq!(
                                    decision,
                                    LocalDtltoDecision::UseRemoteLeader("mode_remote")
                                );
                                assert!(routing.allow_remote_link_fallback);
                            } else if !is_linux {
                                assert_eq!(
                                    decision,
                                    LocalDtltoDecision::UseRemoteLeader("non_linux_host")
                                );
                                assert!(routing.allow_remote_link_fallback);
                            } else if has_stub_inputs
                                && routing.effective_leader_mode == ThinLtoLeaderMode::Auto
                            {
                                assert_eq!(
                                    decision,
                                    LocalDtltoDecision::UseRemoteLeader("thin_target_stubs_auto")
                                );
                                assert!(routing.allow_remote_link_fallback);
                            } else {
                                assert_eq!(
                                    decision,
                                    LocalDtltoDecision::UseLocalLeader {
                                        hydrate_stubs: has_stub_inputs
                                    },
                                    "failed for is_linux={is_linux}, want_remote_link={want_remote_link}, \
                                     stripped={stripped_linker_plugin_lto}, mode={leader_mode:?}, stubs={has_stub_inputs}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn resolve_thinlto_scope_target_dir_matches_cargo_target_root_not_profile() {
        let tmp = TempDir::new().unwrap();
        let env = HashMap::new();

        // (a) `<td>/CACHEDIR.TAG` + `<td>/release/.cargo-lock` with `--out-dir <td>/release/deps`
        // resolves `<td>` (ignoring `<profile>/.cargo-lock`).
        let td = tmp.path().join("target_a");
        let release_deps = td.join("release/deps");
        fs::create_dir_all(&release_deps).unwrap();
        fs::write(td.join("CACHEDIR.TAG"), b"Signature: 8a477f597d28d172789f06886806bc55\n")
            .unwrap();
        fs::write(td.join("release/.cargo-lock"), b"").unwrap();
        let args_a = vec_args(&[
            "--crate-name",
            "foo",
            "--out-dir",
            &release_deps.to_string_lossy(),
            "src/lib.rs",
        ]);
        assert_eq!(
            resolve_thinlto_scope_target_dir(&args_a, tmp.path(), &env),
            Some(td.clone())
        );

        // (b) Fallback without markers with `--out-dir /tmp/td/release/deps` resolves `/tmp/td`.
        let args_b = vec_args(&[
            "--crate-name",
            "foo",
            "--out-dir",
            "/tmp/td/release/deps",
            "src/lib.rs",
        ]);
        assert_eq!(
            resolve_thinlto_scope_target_dir(&args_b, tmp.path(), &env),
            Some(PathBuf::from("/tmp/td"))
        );

        // (c) Fallback with `--target x86_64-unknown-linux-gnu --out-dir /tmp/td/x86_64-unknown-linux-gnu/release/deps` resolves `/tmp/td`.
        let args_c = vec_args(&[
            "--crate-name",
            "foo",
            "--target",
            "x86_64-unknown-linux-gnu",
            "--out-dir",
            "/tmp/td/x86_64-unknown-linux-gnu/release/deps",
            "src/lib.rs",
        ]);
        assert_eq!(
            resolve_thinlto_scope_target_dir(&args_c, tmp.path(), &env),
            Some(PathBuf::from("/tmp/td"))
        );

        // Custom `.json` target spec also steps up cleanly.
        let args_c_json = vec_args(&[
            "--crate-name",
            "foo",
            "--target=/specs/my-custom.json",
            "--out-dir=/tmp/td/my-custom/release/deps",
            "src/lib.rs",
        ]);
        assert_eq!(
            resolve_thinlto_scope_target_dir(&args_c_json, tmp.path(), &env),
            Some(PathBuf::from("/tmp/td"))
        );

        // (d) Fallback with 2-hyphen dir `/tmp/target/shardc-ws-deadbeef/release/deps` (no `--target`)
        // resolves `/tmp/target/shardc-ws-deadbeef`.
        let args_d = vec_args(&[
            "--crate-name",
            "foo",
            "--out-dir",
            "/tmp/target/shardc-ws-deadbeef/release/deps",
            "src/lib.rs",
        ]);
        assert_eq!(
            resolve_thinlto_scope_target_dir(&args_d, tmp.path(), &env),
            Some(PathBuf::from("/tmp/target/shardc-ws-deadbeef"))
        );

        // (e) Shallow `--out-dir /tmp/my-out` returns `None` (never `/`).
        let args_e = vec_args(&["--crate-name", "foo", "--out-dir", "/tmp/my-out", "src/lib.rs"]);
        assert_eq!(
            resolve_thinlto_scope_target_dir(&args_e, tmp.path(), &env),
            None
        );

        // (f) Standalone `rustc` without `--out-dir` returns `None` even if `CARGO_TARGET_DIR` is set.
        let mut env_with_td = HashMap::new();
        env_with_td.insert(
            "CARGO_TARGET_DIR".to_string(),
            td.to_string_lossy().into_owned(),
        );
        let args_f = vec_args(&["--crate-name", "foo", "src/lib.rs"]);
        assert_eq!(
            resolve_thinlto_scope_target_dir(&args_f, tmp.path(), &env_with_td),
            None
        );

        // (g) Innermost bounded ancestor marker (e.g. `target/ws/.shardc-thinlto-scope`) takes
        // precedence over `CARGO_TARGET_DIR` (`target`).
        let repo_target = tmp.path().join("repo/target");
        let nested_ws = repo_target.join("ws");
        let nested_ws_deps = nested_ws.join("release/deps");
        fs::create_dir_all(&nested_ws_deps).unwrap();
        fs::write(nested_ws.join(THINLTO_SCOPE_MARKER_FILE), "workspace\n").unwrap();
        let mut env_repo_td = HashMap::new();
        env_repo_td.insert(
            "CARGO_TARGET_DIR".to_string(),
            repo_target.to_string_lossy().into_owned(),
        );
        let args_g = vec_args(&[
            "--crate-name",
            "foo",
            "--out-dir",
            &nested_ws_deps.to_string_lossy(),
            "src/lib.rs",
        ]);
        assert_eq!(
            resolve_thinlto_scope_target_dir(&args_g, tmp.path(), &env_repo_td),
            Some(nested_ws)
        );

        // (h) An unrelated `CACHEDIR.TAG` 8+ directories above `--out-dir` is NOT matched.
        let deep_cache_root = tmp.path().join("cache_outer");
        let deep_target = deep_cache_root.join("a/b/c/d/e/f/g/target");
        let deep_out_dir = deep_target.join("release/deps");
        fs::create_dir_all(&deep_out_dir).unwrap();
        fs::write(
            deep_cache_root.join("CACHEDIR.TAG"),
            b"Signature: 8a477f597d28d172789f06886806bc55\n",
        )
        .unwrap();
        let args_h = vec_args(&[
            "--crate-name",
            "foo",
            "--out-dir",
            &deep_out_dir.to_string_lossy(),
            "src/lib.rs",
        ]);
        assert_eq!(
            resolve_thinlto_scope_target_dir(&args_h, tmp.path(), &env),
            Some(deep_target)
        );

        // (i) `.shardc-split-debuginfo` marker on an ancestor directory is detected.
        let sd_td = tmp.path().join("sd_target");
        let sd_deps = sd_td.join("debug/deps");
        fs::create_dir_all(&sd_deps).unwrap();
        fs::write(sd_td.join(SPLIT_DEBUGINFO_MARKER_FILE), "unpacked\n").unwrap();
        let args_i = vec_args(&[
            "--crate-name",
            "foo",
            "--out-dir",
            &sd_deps.to_string_lossy(),
            "src/lib.rs",
        ]);
        assert_eq!(
            resolve_thinlto_scope_target_dir(&args_i, tmp.path(), &env),
            Some(sd_td)
        );

        // (j) Forbidden `/tmp` target root cases must return `None`.
        let args_tmp_sub = vec_args(&[
            "--crate-name",
            "foo",
            "--out-dir",
            "/tmp/sub/deps",
            "src/lib.rs",
        ]);
        assert_eq!(
            resolve_thinlto_scope_target_dir(&args_tmp_sub, tmp.path(), &env),
            None
        );

        let mut env_tmp_td = HashMap::new();
        env_tmp_td.insert("CARGO_TARGET_DIR".to_string(), "/tmp".to_string());
        let args_tmp_td = vec_args(&[
            "--crate-name",
            "foo",
            "--out-dir",
            "/tmp/debug/deps",
            "src/lib.rs",
        ]);
        assert_eq!(
            resolve_thinlto_scope_target_dir(&args_tmp_td, tmp.path(), &env_tmp_td),
            None
        );

        let args_tmp_target = vec_args(&[
            "--crate-name",
            "foo",
            "--target",
            "x86_64-unknown-linux-gnu",
            "--out-dir",
            "/tmp/x86_64-unknown-linux-gnu/debug/deps",
            "src/lib.rs",
        ]);
        assert_eq!(
            resolve_thinlto_scope_target_dir(&args_tmp_target, tmp.path(), &env),
            None
        );

        // (k) Non-Cargo standalone `--out-dir /home/user/proj/out` and
        // `/home/user/proj/build/out` return `None`.
        let args_standalone_out = vec_args(&[
            "--crate-name",
            "foo",
            "--out-dir",
            "/home/user/proj/out",
            "src/lib.rs",
        ]);
        assert_eq!(
            resolve_thinlto_scope_target_dir(&args_standalone_out, tmp.path(), &env),
            None
        );

        let args_standalone_build_out = vec_args(&[
            "--crate-name",
            "foo",
            "--out-dir",
            "/home/user/proj/build/out",
            "src/lib.rs",
        ]);
        assert_eq!(
            resolve_thinlto_scope_target_dir(&args_standalone_build_out, tmp.path(), &env),
            None
        );

        // (l) Cargo 1.101+ new build-dir layout resolves `<workspace>/target`.
        let args_new_build_dir = vec_args(&[
            "--crate-name",
            "build_script_build",
            "--out-dir",
            "/workspace/target/debug/build/foo/0123456789abcdef/out",
            "build.rs",
        ]);
        assert_eq!(
            resolve_thinlto_scope_target_dir(&args_new_build_dir, tmp.path(), &env),
            Some(PathBuf::from("/workspace/target"))
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn direct_wrapper_rejects_mismatched_split_debuginfo_marker() {
        let tmp = TempDir::new().unwrap();
        let proj = tmp.path().join("proj");
        let td = proj.join("target/shardc");
        let out_dir = td.join("debug/deps");
        fs::create_dir_all(&out_dir).unwrap();
        fs::write(proj.join("lib.rs"), "pub fn ok() -> u32 { 7 }\n").unwrap();
        fs::write(td.join(SPLIT_DEBUGINFO_MARKER_FILE), "off\n").unwrap();

        let mut cfg = Config {
            data_dir: Some(tmp.path().join("data")),
            ..Config::default()
        };
        cfg.client.coordinator_url = String::new();
        cfg.client.local_ac_enabled = false;
        assert_eq!(cfg.client.split_debuginfo, SplitDebuginfoMode::Auto);

        let env = HashMap::new();
        let args = vec_args(&[
            "--crate-name",
            "oklib",
            "--crate-type",
            "rlib",
            "--edition",
            "2021",
            "--out-dir",
            &out_dir.to_string_lossy(),
            "lib.rs",
        ]);

        let out_mismatch = run_wrap_with_env(&cfg, Path::new("rustc"), &args, &proj, &env)
            .await
            .unwrap();
        assert_eq!(out_mismatch.exit_code, 1);
        let stderr = String::from_utf8_lossy(&out_mismatch.stderr);
        assert!(stderr.contains("off"), "unexpected stderr: {stderr}");
        assert!(stderr.contains("unpacked"), "unexpected stderr: {stderr}");
        assert!(
            stderr.contains("--target-dir") && stderr.contains("cargo clean"),
            "missing remediation in stderr: {stderr}"
        );

        // Matching marker succeeds.
        fs::write(td.join(SPLIT_DEBUGINFO_MARKER_FILE), "unpacked\n").unwrap();
        let out_match = run_wrap_with_env(&cfg, Path::new("rustc"), &args, &proj, &env)
            .await
            .unwrap();
        assert_eq!(
            out_match.exit_code,
            0,
            "stderr: {}",
            String::from_utf8_lossy(&out_match.stderr)
        );
    }

    #[tokio::test]
    async fn direct_wrapper_rejects_mismatched_thinlto_scope_marker() {
        let tmp = TempDir::new().unwrap();
        let proj = tmp.path().join("proj");
        let td = proj.join("target/shardc-ws");
        let out_dir = td.join("release/deps");
        fs::create_dir_all(&out_dir).unwrap();
        fs::write(proj.join("lib.rs"), "pub fn ok() -> u32 { 7 }\n").unwrap();
        fs::write(td.join(THINLTO_SCOPE_MARKER_FILE), "full\n").unwrap();

        let mut cfg = Config {
            data_dir: Some(tmp.path().join("data")),
            ..Config::default()
        };
        cfg.client.coordinator_url = String::new();
        cfg.client.local_ac_enabled = false;
        cfg.client.thinlto_scope = ThinLtoScope::Workspace;

        let env = HashMap::new();
        let args = vec_args(&[
            "--crate-name",
            "oklib",
            "--crate-type",
            "rlib",
            "--edition",
            "2021",
            "--out-dir",
            &out_dir.to_string_lossy(),
            "lib.rs",
        ]);

        let out_mismatch = run_wrap_with_env(&cfg, Path::new("rustc"), &args, &proj, &env)
            .await
            .unwrap();
        assert_eq!(out_mismatch.exit_code, 1);
        let stderr = String::from_utf8_lossy(&out_mismatch.stderr);
        assert!(stderr.contains("full"), "unexpected stderr: {stderr}");
        assert!(stderr.contains("workspace"), "unexpected stderr: {stderr}");
        assert!(
            stderr.contains("--target-dir") && stderr.contains("cargo clean"),
            "missing remediation in stderr: {stderr}"
        );

        // Matching marker succeeds.
        fs::write(td.join(THINLTO_SCOPE_MARKER_FILE), "workspace\n").unwrap();
        let out_match = run_wrap_with_env(&cfg, Path::new("rustc"), &args, &proj, &env)
            .await
            .unwrap();
        assert_eq!(
            out_match.exit_code,
            0,
            "stderr: {}",
            String::from_utf8_lossy(&out_match.stderr)
        );
    }

    #[tokio::test]
    async fn staged_fallback_with_embed_metadata_no_and_matching_remap_links_downstream() {
        let tmp = TempDir::new().unwrap();
        let data_dir = tmp.path().join("data");
        let remote_ws = tmp.path().join("remote_ws");
        let remote_emit = tmp.path().join("remote_emit");
        let host_ws = tmp.path().join("host_ws");
        let emit_root = tmp.path().join("emit");
        fs::create_dir_all(remote_ws.join("pkg/src")).unwrap();
        fs::create_dir_all(&remote_emit).unwrap();
        fs::create_dir_all(host_ws.join("pkg/src")).unwrap();
        fs::create_dir_all(&emit_root).unwrap();

        let lib_src = "pub fn answer() -> i32 { 42 }\n";
        fs::write(remote_ws.join("pkg/src/lib.rs"), lib_src).unwrap();
        fs::write(host_ws.join("pkg/src/lib.rs"), lib_src).unwrap();

        // 1. Produce the "remote pipelined" `.rmeta` in `remote_ws` with `--remap-path-prefix=<remote_ws>=`,
        //    `--emit=dep-info,metadata,link`, and `-Z embed-metadata=no` (matching the local fallback flags).
        let remote_rmeta = std::process::Command::new("rustc")
            .current_dir(&remote_ws)
            .env("RUSTC_BOOTSTRAP", "1")
            .args([
                "--remap-path-prefix",
                &format!("{}=", remote_ws.display()),
                "--crate-name",
                "up_pipe",
                "--crate-type",
                "lib",
                "--edition",
                "2021",
                "-Z",
                "embed-metadata=no",
                "--emit=dep-info,metadata,link",
                "-C",
                "extra-filename=-abc",
                "--error-format=json",
                "--json=artifacts",
                "--out-dir",
                remote_emit.to_str().unwrap(),
                "pkg/src/lib.rs",
            ])
            .output()
            .expect("rustc must run");
        assert!(
            remote_rmeta.status.success(),
            "remote metadata compile failed: {}",
            String::from_utf8_lossy(&remote_rmeta.stderr)
        );
        let published_rmeta = emit_root.join("libup_pipe-abc.rmeta");
        fs::copy(remote_emit.join("libup_pipe-abc.rmeta"), &published_rmeta).unwrap();
        let rmeta_bytes = fs::read(&published_rmeta).unwrap();
        let rmeta_digest = blake3::hash(&rmeta_bytes).to_hex().to_string();

        // 2. Compute `local_fallback_remap_args` via `host_equivalent_remap_args` for `host_ws`.
        let mapping = PathMapping {
            src_root: host_ws.join("pkg"),
            out_dir_root: None,
            emit_root: emit_root.clone(),
            dep_dirs: Vec::new(),
            native_dirs: Vec::new(),
            canonical_manifest_dir: Some("/__shardc__/ws/pkg".to_string()),
            canonical_ws_root: Some(host_ws.clone()),
            ws_manifest_host_path: None,
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
            emit_renames: Vec::new(),
        };
        let remote_remap = vec![
            "--remap-path-prefix".to_string(),
            "/__shardc__/ws=".to_string(),
        ];
        let local_fallback_remap_args =
            host_equivalent_remap_args(&remote_remap, &mapping, &host_ws);
        assert!(
            local_fallback_remap_args
                .windows(2)
                .any(|w| w[0] == "--remap-path-prefix"
                    && w[1] == format!("{}=", host_ws.display())),
            "expected host_ws remap in {local_fallback_remap_args:?}"
        );

        let emitted_pm = EmittedPipelinedMetadata {
            rel_path: PathBuf::from("libup_pipe-abc.rmeta"),
            digest: rmeta_digest.clone(),
            rewritten_artifact_path: published_rmeta.to_string_lossy().into_owned(),
            local_fallback_remap_args,
        };

        // 3. Run `staged_fallback` local compilation in `host_ws` with `-Z embed-metadata=no`.
        let mut cfg = Config {
            data_dir: Some(data_dir),
            ..Config::default()
        };
        cfg.client.disable = false;
        let dag_store = DagStore::new(cfg.client_dag_dir());
        let mut client_env = base_test_env();
        client_env.insert("RUSTC_BOOTSTRAP".to_string(), "1".to_string());

        let args = vec![
            "--crate-name".to_string(),
            "up_pipe".to_string(),
            "--crate-type".to_string(),
            "lib".to_string(),
            "--edition".to_string(),
            "2021".to_string(),
            "-Z".to_string(),
            "embed-metadata=no".to_string(),
            "--emit=dep-info,metadata,link".to_string(),
            "-C".to_string(),
            "extra-filename=-abc".to_string(),
            "--error-format=json".to_string(),
            "--json=artifacts".to_string(),
            "--out-dir".to_string(),
            emit_root.to_string_lossy().into_owned(),
            "pkg/src/lib.rs".to_string(),
        ];

        let Classification::RemoteEligible(classified) =
            classify_rustc_args(&args, &host_ws, None, None, None, &[])
        else {
            panic!("expected RemoteEligible classification");
        };
        let dag_ctx = dag_context_from_classified(&classified);

        let out = run_local_with_dag(
            &cfg,
            Path::new("rustc"),
            &args,
            &host_ws,
            &client_env,
            false,
            false,
            &dag_store,
            Some(&dag_ctx),
            None,
            Some(&emitted_pm),
            true,
            None,
            None,
            Some("staged_fallback_embed_metadata_no_test"),
            None,
            None,
        )
        .await
        .expect("run_local_with_dag should succeed");
        assert_eq!(
            out.exit_code,
            0,
            "staged local fallback failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        // Remote pipelined `.rmeta` is preserved untouched, local `.rlib` is promoted.
        assert_eq!(fs::read(&published_rmeta).unwrap(), rmeta_bytes);
        let rlib_path = emit_root.join("libup_pipe-abc.rlib");
        assert!(rlib_path.is_file());

        // 4. Downstream crate links against the preserved remote `.rmeta` + local `.rlib`,
        //    proving matching SVH despite `-Z embed-metadata=no` and different workspace paths.
        let down_rs = tmp.path().join("down.rs");
        fs::write(&down_rs, "fn main() { assert_eq!(up_pipe::answer(), 42); }\n").unwrap();
        let down_out = std::process::Command::new("rustc")
            .current_dir(tmp.path())
            .env("RUSTC_BOOTSTRAP", "1")
            .args([
                "--crate-name",
                "down_bin",
                "--crate-type",
                "bin",
                "--edition",
                "2021",
                "--extern",
                &format!("up_pipe={}", published_rmeta.display()),
                "--extern",
                &format!("up_pipe={}", rlib_path.display()),
                "-L",
                &format!("dependency={}", emit_root.display()),
                "--out-dir",
                emit_root.to_str().unwrap(),
                down_rs.to_str().unwrap(),
            ])
            .output()
            .expect("downstream rustc must run");
        assert!(
            down_out.status.success(),
            "downstream link against pipelined .rmeta + local fallback .rlib failed: {}",
            String::from_utf8_lossy(&down_out.stderr)
        );
    }

    #[tokio::test]
    async fn staged_fallback_with_embed_metadata_no_subdir_member_non_ws_layout_links_downstream() {
        let tmp = TempDir::new().unwrap();
        let data_dir = tmp.path().join("data");
        let remote_src = tmp.path().join("remote_src");
        let remote_emit = tmp.path().join("remote_emit");
        let host_ws = tmp.path().join("ws");
        let host_src_root = host_ws.join("crates/sub");
        let emit_root = tmp.path().join("emit");
        fs::create_dir_all(remote_src.join("src")).unwrap();
        fs::create_dir_all(&remote_emit).unwrap();
        fs::create_dir_all(host_src_root.join("src")).unwrap();
        fs::create_dir_all(&emit_root).unwrap();

        let lib_src = "pub fn sub_answer() -> i32 { 77 }\n";
        fs::write(remote_src.join("src/lib.rs"), lib_src).unwrap();
        fs::write(host_src_root.join("src/lib.rs"), lib_src).unwrap();

        // 1. Produce the "remote pipelined" `.rmeta` as in `use_ws_layout == false`:
        //    worker cwd = `/__shardc__/src`, input = `/__shardc__/src/src/lib.rs`,
        //    remap = `/__shardc__/src=crates/sub`.
        let remote_input = remote_src.join("src/lib.rs");
        let remote_rmeta = std::process::Command::new("rustc")
            .current_dir(&remote_src)
            .env("RUSTC_BOOTSTRAP", "1")
            .args([
                "--remap-path-prefix",
                &format!("{}=crates/sub", remote_src.display()),
                "--crate-name",
                "sub_pipe",
                "--crate-type",
                "lib",
                "--edition",
                "2021",
                "-Z",
                "embed-metadata=no",
                "--emit=dep-info,metadata,link",
                "-C",
                "extra-filename=-sub",
                "--error-format=json",
                "--json=artifacts",
                "--out-dir",
                remote_emit.to_str().unwrap(),
                remote_input.to_str().unwrap(),
            ])
            .output()
            .expect("rustc must run");
        assert!(
            remote_rmeta.status.success(),
            "remote metadata compile failed: {}",
            String::from_utf8_lossy(&remote_rmeta.stderr)
        );
        let published_rmeta = emit_root.join("libsub_pipe-sub.rmeta");
        fs::copy(remote_emit.join("libsub_pipe-sub.rmeta"), &published_rmeta).unwrap();
        let rmeta_bytes = fs::read(&published_rmeta).unwrap();
        let rmeta_digest = blake3::hash(&rmeta_bytes).to_hex().to_string();

        // 2. Compute `local_fallback_remap_args` with `use_ws_layout == false` PathMapping
        //    (`canonical_ws_root: None`, `cwd = host_ws`, `src_root = host_ws/crates/sub`).
        let mapping = PathMapping {
            src_root: host_src_root.clone(),
            out_dir_root: None,
            emit_root: emit_root.clone(),
            dep_dirs: Vec::new(),
            native_dirs: Vec::new(),
            canonical_manifest_dir: None,
            canonical_ws_root: None,
            ws_manifest_host_path: None,
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
            emit_renames: Vec::new(),
        };
        let remote_remap = vec![
            "--remap-path-prefix".to_string(),
            "/__shardc__/src=crates/sub".to_string(),
        ];
        let local_fallback_remap_args =
            host_equivalent_remap_args(&remote_remap, &mapping, &host_ws);
        let cwd_pair = format!("{}=crates/sub", host_ws.display());
        let src_pair = format!("{}=crates/sub", host_src_root.display());
        let cwd_pos = local_fallback_remap_args
            .windows(2)
            .position(|w| w[0] == "--remap-path-prefix" && w[1] == cwd_pair)
            .expect("expected cwd=crates/sub remap prefix");
        let src_pos = local_fallback_remap_args
            .windows(2)
            .position(|w| w[0] == "--remap-path-prefix" && w[1] == src_pair)
            .expect("expected src_root=crates/sub remap prefix");
        assert!(cwd_pos < src_pos, "cwd remap must precede src_root remap");

        let emitted_pm = EmittedPipelinedMetadata {
            rel_path: PathBuf::from("libsub_pipe-sub.rmeta"),
            digest: rmeta_digest,
            rewritten_artifact_path: published_rmeta.to_string_lossy().into_owned(),
            local_fallback_remap_args,
        };

        // 3. Run `staged_fallback` local compilation in `host_ws` with relative `crates/sub/src/lib.rs`.
        let mut cfg = Config {
            data_dir: Some(data_dir),
            ..Config::default()
        };
        cfg.client.disable = false;
        let dag_store = DagStore::new(cfg.client_dag_dir());
        let mut client_env = base_test_env();
        client_env.insert("RUSTC_BOOTSTRAP".to_string(), "1".to_string());

        let args = vec![
            "--crate-name".to_string(),
            "sub_pipe".to_string(),
            "--crate-type".to_string(),
            "lib".to_string(),
            "--edition".to_string(),
            "2021".to_string(),
            "-Z".to_string(),
            "embed-metadata=no".to_string(),
            "--emit=dep-info,metadata,link".to_string(),
            "-C".to_string(),
            "extra-filename=-sub".to_string(),
            "--error-format=json".to_string(),
            "--json=artifacts".to_string(),
            "--out-dir".to_string(),
            emit_root.to_string_lossy().into_owned(),
            "crates/sub/src/lib.rs".to_string(),
        ];

        let Classification::RemoteEligible(classified) =
            classify_rustc_args(&args, &host_ws, None, None, None, &[])
        else {
            panic!("expected RemoteEligible classification");
        };
        let dag_ctx = dag_context_from_classified(&classified);

        let out = run_local_with_dag(
            &cfg,
            Path::new("rustc"),
            &args,
            &host_ws,
            &client_env,
            false,
            false,
            &dag_store,
            Some(&dag_ctx),
            None,
            Some(&emitted_pm),
            true,
            None,
            None,
            Some("staged_fallback_subdir_non_ws_test"),
            None,
            None,
        )
        .await
        .expect("run_local_with_dag should succeed");
        assert_eq!(
            out.exit_code,
            0,
            "staged local fallback failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(fs::read(&published_rmeta).unwrap(), rmeta_bytes);
        let rlib_path = emit_root.join("libsub_pipe-sub.rlib");
        assert!(rlib_path.is_file());

        // 4. Downstream crate links cleanly against remote `.rmeta` + local `.rlib`.
        let down_rs = tmp.path().join("down_sub.rs");
        fs::write(&down_rs, "fn main() { assert_eq!(sub_pipe::sub_answer(), 77); }\n").unwrap();
        let down_out = std::process::Command::new("rustc")
            .current_dir(tmp.path())
            .env("RUSTC_BOOTSTRAP", "1")
            .args([
                "--crate-name",
                "down_sub_bin",
                "--crate-type",
                "bin",
                "--edition",
                "2021",
                "--extern",
                &format!("sub_pipe={}", published_rmeta.display()),
                "--extern",
                &format!("sub_pipe={}", rlib_path.display()),
                "-L",
                &format!("dependency={}", emit_root.display()),
                "--out-dir",
                emit_root.to_str().unwrap(),
                down_rs.to_str().unwrap(),
            ])
            .output()
            .expect("downstream rustc must run");
        assert!(
            down_out.status.success(),
            "downstream link against subdir non-ws-layout .rmeta + .rlib failed: {}",
            String::from_utf8_lossy(&down_out.stderr)
        );
    }

    #[tokio::test]
    async fn staged_fallback_with_embed_metadata_no_registry_crate_links_downstream() {
        let tmp = TempDir::new().unwrap();
        let data_dir = tmp.path().join("data");
        let remote_src = tmp.path().join("remote_src");
        let remote_emit = tmp.path().join("remote_emit");
        let host_ws = tmp.path().join("ws");
        let reg_src_root = tmp.path().join("reg/foo-0.1.0");
        let emit_root = tmp.path().join("emit");
        fs::create_dir_all(remote_src.join("src")).unwrap();
        fs::create_dir_all(&remote_emit).unwrap();
        fs::create_dir_all(&host_ws).unwrap();
        fs::create_dir_all(reg_src_root.join("src")).unwrap();
        fs::create_dir_all(&emit_root).unwrap();

        let lib_src = "pub fn reg_answer() -> i32 { 99 }\n";
        fs::write(remote_src.join("src/lib.rs"), lib_src).unwrap();
        fs::write(reg_src_root.join("src/lib.rs"), lib_src).unwrap();

        // 1. Remote worker compiles with `cwd = /__shardc__/src`, `/__shardc__/src=foo-0.1.0`,
        //    and input `/__shardc__/src/src/lib.rs`.
        let remote_input = remote_src.join("src/lib.rs");
        let remote_rmeta = std::process::Command::new("rustc")
            .current_dir(&remote_src)
            .env("RUSTC_BOOTSTRAP", "1")
            .args([
                "--remap-path-prefix",
                &format!("{}=foo-0.1.0", remote_src.display()),
                "--crate-name",
                "foo_reg",
                "--crate-type",
                "lib",
                "--edition",
                "2021",
                "-Z",
                "embed-metadata=no",
                "--emit=dep-info,metadata,link",
                "-C",
                "extra-filename=-reg",
                "--error-format=json",
                "--json=artifacts",
                "--out-dir",
                remote_emit.to_str().unwrap(),
                remote_input.to_str().unwrap(),
            ])
            .output()
            .expect("rustc must run");
        assert!(
            remote_rmeta.status.success(),
            "remote registry compile failed: {}",
            String::from_utf8_lossy(&remote_rmeta.stderr)
        );
        let published_rmeta = emit_root.join("libfoo_reg-reg.rmeta");
        fs::copy(remote_emit.join("libfoo_reg-reg.rmeta"), &published_rmeta).unwrap();
        let rmeta_bytes = fs::read(&published_rmeta).unwrap();
        let rmeta_digest = blake3::hash(&rmeta_bytes).to_hex().to_string();

        // 2. Host `staged_fallback` runs from `host_ws` with absolute registry path input.
        let mapping = PathMapping {
            src_root: reg_src_root.clone(),
            out_dir_root: None,
            emit_root: emit_root.clone(),
            dep_dirs: Vec::new(),
            native_dirs: Vec::new(),
            canonical_manifest_dir: None,
            canonical_ws_root: None,
            ws_manifest_host_path: None,
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
            emit_renames: Vec::new(),
        };
        let remote_remap = vec![
            "--remap-path-prefix".to_string(),
            "/__shardc__/src=foo-0.1.0".to_string(),
        ];
        let local_fallback_remap_args =
            host_equivalent_remap_args(&remote_remap, &mapping, &host_ws);
        let emitted_pm = EmittedPipelinedMetadata {
            rel_path: PathBuf::from("libfoo_reg-reg.rmeta"),
            digest: rmeta_digest,
            rewritten_artifact_path: published_rmeta.to_string_lossy().into_owned(),
            local_fallback_remap_args,
        };

        let mut cfg = Config {
            data_dir: Some(data_dir),
            ..Config::default()
        };
        cfg.client.disable = false;
        let dag_store = DagStore::new(cfg.client_dag_dir());
        let mut client_env = base_test_env();
        client_env.insert("RUSTC_BOOTSTRAP".to_string(), "1".to_string());

        let reg_input = reg_src_root.join("src/lib.rs");
        let args = vec![
            "--crate-name".to_string(),
            "foo_reg".to_string(),
            "--crate-type".to_string(),
            "lib".to_string(),
            "--edition".to_string(),
            "2021".to_string(),
            "-Z".to_string(),
            "embed-metadata=no".to_string(),
            "--emit=dep-info,metadata,link".to_string(),
            "-C".to_string(),
            "extra-filename=-reg".to_string(),
            "--error-format=json".to_string(),
            "--json=artifacts".to_string(),
            "--out-dir".to_string(),
            emit_root.to_string_lossy().into_owned(),
            reg_input.to_string_lossy().into_owned(),
        ];
        let Classification::RemoteEligible(classified) =
            classify_rustc_args(&args, &host_ws, None, None, None, &[])
        else {
            panic!("expected RemoteEligible classification");
        };
        let dag_ctx = dag_context_from_classified(&classified);

        let out = run_local_with_dag(
            &cfg,
            Path::new("rustc"),
            &args,
            &host_ws,
            &client_env,
            false,
            false,
            &dag_store,
            Some(&dag_ctx),
            None,
            Some(&emitted_pm),
            true,
            None,
            None,
            Some("staged_fallback_registry_test"),
            None,
            None,
        )
        .await
        .expect("run_local_with_dag should succeed");
        assert_eq!(
            out.exit_code,
            0,
            "staged local fallback failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(fs::read(&published_rmeta).unwrap(), rmeta_bytes);
        let rlib_path = emit_root.join("libfoo_reg-reg.rlib");
        assert!(rlib_path.is_file());

        // 3. Downstream crate links cleanly against remote `.rmeta` + local `.rlib`.
        let down_rs = tmp.path().join("down_reg.rs");
        fs::write(&down_rs, "fn main() { assert_eq!(foo_reg::reg_answer(), 99); }\n").unwrap();
        let down_out = std::process::Command::new("rustc")
            .current_dir(tmp.path())
            .env("RUSTC_BOOTSTRAP", "1")
            .args([
                "--crate-name",
                "down_reg_bin",
                "--crate-type",
                "bin",
                "--edition",
                "2021",
                "--extern",
                &format!("foo_reg={}", published_rmeta.display()),
                "--extern",
                &format!("foo_reg={}", rlib_path.display()),
                "-L",
                &format!("dependency={}", emit_root.display()),
                "--out-dir",
                emit_root.to_str().unwrap(),
                down_rs.to_str().unwrap(),
            ])
            .output()
            .expect("downstream rustc must run");
        assert!(
            down_out.status.success(),
            "downstream link against registry .rmeta + .rlib failed: {}",
            String::from_utf8_lossy(&down_out.stderr)
        );
    }

    #[test]
    fn derive_primary_binary_delta_candidate_handles_kinds_targets_and_extra_filename() {
        let tmp = TempDir::new().unwrap();
        let non_existent_emit = tmp.path().join("target/debug/deps");
        let expected_emit_dir = canonicalize_best_effort(&non_existent_emit);

        // 1. None / ProcMacro / omit_output_blobs / empty crate_name return None.
        assert!(
            derive_primary_binary_delta_candidate(
                &non_existent_emit,
                "app",
                RemoteLinkKind::None,
                "x86_64-unknown-linux-gnu",
                &[],
                false,
            )
            .is_none()
        );
        assert!(
            derive_primary_binary_delta_candidate(
                &non_existent_emit,
                "macros",
                RemoteLinkKind::ProcMacro,
                "x86_64-unknown-linux-gnu",
                &[],
                false,
            )
            .is_none()
        );
        assert!(
            derive_primary_binary_delta_candidate(
                &non_existent_emit,
                "app",
                RemoteLinkKind::Bin,
                "x86_64-unknown-linux-gnu",
                &[],
                true,
            )
            .is_none()
        );
        assert!(
            derive_primary_binary_delta_candidate(
                &non_existent_emit,
                "",
                RemoteLinkKind::Bin,
                "x86_64-unknown-linux-gnu",
                &[],
                false,
            )
            .is_none()
        );

        // 2. Linux bin / test / cdylib + extra-filename & extra_filename variants stopping at `--`.
        let args = vec_args(&[
            "-C",
            "extra-filename=-abc",
            "--codegen=extra_filename=-def",
            "-Cextra-filename=-ghi",
            "--codegen",
            "extra_filename=-xyz",
            "--",
            "-C",
            "extra-filename=-ignored",
        ]);
        let linux_bin = derive_primary_binary_delta_candidate(
            &non_existent_emit,
            "my_app",
            RemoteLinkKind::Bin,
            "x86_64-unknown-linux-gnu",
            &args,
            false,
        )
        .unwrap();
        assert_eq!(linux_bin.emit_path, expected_emit_dir.join("my_app-xyz"));
        assert_eq!(linux_bin.logical_key.emit_dir, expected_emit_dir);
        assert_eq!(linux_bin.logical_key.crate_name, "my_app");
        assert_eq!(linux_bin.logical_key.crate_type, "bin");
        assert_eq!(linux_bin.logical_key.target_triple, "x86_64-unknown-linux-gnu");
        assert!(!linux_bin.may_mutate_on_materialize);

        let linux_test = derive_primary_binary_delta_candidate(
            &non_existent_emit,
            "my_test",
            RemoteLinkKind::Test,
            "x86_64-unknown-linux-gnu",
            &vec_args(&["-C", "extra-filename=-t1"]),
            false,
        )
        .unwrap();
        assert_eq!(linux_test.emit_path, expected_emit_dir.join("my_test-t1"));
        assert_eq!(linux_test.logical_key.crate_type, "test");

        let linux_cdylib = derive_primary_binary_delta_candidate(
            &non_existent_emit,
            "my_lib",
            RemoteLinkKind::Cdylib,
            "x86_64-unknown-linux-gnu",
            &vec_args(&["-Cextra_filename=-so1"]),
            false,
        )
        .unwrap();
        assert_eq!(
            linux_cdylib.emit_path,
            expected_emit_dir.join("libmy_lib-so1.so")
        );
        assert_eq!(linux_cdylib.logical_key.crate_type, "cdylib");
        assert!(!linux_cdylib.may_mutate_on_materialize);

        // 3. Empty `-C extra-filename=` resets previous value, and `-C --` stops cleanly.
        let reset_cand = derive_primary_binary_delta_candidate(
            &non_existent_emit,
            "my_app",
            RemoteLinkKind::Bin,
            "x86_64-unknown-linux-gnu",
            &vec_args(&[
                "-C",
                "extra-filename=-old",
                "-C",
                "extra-filename=",
                "-C",
                "--",
                "extra-filename=-after",
            ]),
            false,
        )
        .unwrap();
        assert_eq!(reset_cand.emit_path, expected_emit_dir.join("my_app"));

        // 4. macOS dylib vs bin/test `may_mutate_on_materialize`.
        let mac_dylib = derive_primary_binary_delta_candidate(
            &non_existent_emit,
            "mac_lib",
            RemoteLinkKind::Cdylib,
            "aarch64-apple-darwin",
            &vec_args(&["--codegen=extra-filename=-m1"]),
            false,
        )
        .unwrap();
        assert_eq!(
            mac_dylib.emit_path,
            expected_emit_dir.join("libmac_lib-m1.dylib")
        );
        assert!(!mac_dylib.may_mutate_on_materialize);

        let mac_bin = derive_primary_binary_delta_candidate(
            &non_existent_emit,
            "mac_bin",
            RemoteLinkKind::Bin,
            "aarch64-apple-darwin",
            &[],
            false,
        )
        .unwrap();
        assert_eq!(mac_bin.emit_path, expected_emit_dir.join("mac_bin"));
        assert_eq!(mac_bin.may_mutate_on_materialize, cfg!(target_os = "macos"));

        // 5. Windows .exe / .dll and WASM .wasm.
        let win_bin = derive_primary_binary_delta_candidate(
            &non_existent_emit,
            "win_app",
            RemoteLinkKind::Bin,
            "x86_64-pc-windows-msvc",
            &vec_args(&["-C", "extra-filename=-w1"]),
            false,
        )
        .unwrap();
        assert_eq!(win_bin.emit_path, expected_emit_dir.join("win_app-w1.exe"));

        let win_cdylib = derive_primary_binary_delta_candidate(
            &non_existent_emit,
            "win_lib",
            RemoteLinkKind::Cdylib,
            "x86_64-pc-windows-msvc",
            &vec_args(&["-C", "extra-filename=-w2"]),
            false,
        )
        .unwrap();
        assert_eq!(win_cdylib.emit_path, expected_emit_dir.join("win_lib-w2.dll"));

        let wasm_bin = derive_primary_binary_delta_candidate(
            &non_existent_emit,
            "wasm_app",
            RemoteLinkKind::Bin,
            "wasm32-unknown-unknown",
            &vec_args(&["-C", "extra-filename=-z1"]),
            false,
        )
        .unwrap();
        assert_eq!(
            wasm_bin.emit_path,
            expected_emit_dir.join("wasm_app-z1.wasm")
        );

        // 6. Canonicalizes identically before and after `emit_root` directory creation.
        fs::create_dir_all(&non_existent_emit).unwrap();
        let after_create = derive_primary_binary_delta_candidate(
            &non_existent_emit,
            "my_app",
            RemoteLinkKind::Bin,
            "x86_64-unknown-linux-gnu",
            &args,
            false,
        )
        .unwrap();
        assert_eq!(after_create.emit_path, linux_bin.emit_path);
        assert_eq!(after_create.logical_key, linux_bin.logical_key);
    }

    #[test]
    fn wrap_linux_dtlto_split_debuginfo_unpacked_guard_lifted_and_gates_preserved() {
        let linux_target = "x86_64-unknown-linux-gnu";
        let cwd = Path::new("/ws");
        let valid_out = Path::new("/ws/target/release/deps");

        // 1. Linux -C split-debuginfo=unpacked + debuginfo_enabled=true + valid client_out_dir
        //    yields Some(<abs_out_dir>), lifting the M1 DTLTO guard cleanly.
        let remap = compute_linux_unpacked_emit_remap(
            false,
            linux_target,
            true,
            Some("unpacked"),
            valid_out,
            cwd,
        );
        assert_eq!(remap.as_deref(), Some("/ws/target/release/deps"));
        let allow_linux_unpacked = remap.is_some();
        assert_eq!(
            forced_remote_split_debuginfo_mode(
                Some("unpacked"),
                linux_target,
                false,
                true,
                true,
                allow_linux_unpacked,
            ),
            None
        );

        // Relative client_out_dir resolves cleanly against cwd.
        assert_eq!(
            compute_linux_unpacked_emit_remap(
                false,
                linux_target,
                true,
                Some("unpacked"),
                Path::new("target/release/deps"),
                cwd,
            )
            .as_deref(),
            Some("/ws/target/release/deps")
        );

        // 2. Linux packed, metadata-only, debuginfo_enabled=false, and unsafe '=' paths are gated.
        assert_eq!(
            compute_linux_unpacked_emit_remap(
                false,
                linux_target,
                true,
                Some("packed"),
                valid_out,
                cwd,
            ),
            None
        );
        assert_eq!(
            forced_remote_split_debuginfo_mode(
                Some("packed"),
                linux_target,
                false,
                true,
                true,
                false,
            ),
            Some("off")
        );
        assert_eq!(
            compute_linux_unpacked_emit_remap(
                true,
                linux_target,
                true,
                Some("unpacked"),
                valid_out,
                cwd,
            ),
            None
        );
        assert_eq!(
            compute_linux_unpacked_emit_remap(
                false,
                linux_target,
                false,
                Some("unpacked"),
                valid_out,
                cwd,
            ),
            None
        );
        assert_eq!(
            forced_remote_split_debuginfo_mode(
                Some("unpacked"),
                linux_target,
                false,
                true,
                false,
                false,
            ),
            Some("off")
        );
        assert_eq!(
            compute_linux_unpacked_emit_remap(
                false,
                linux_target,
                true,
                Some("unpacked"),
                Path::new("/ws/bad=dir/deps"),
                cwd,
            ),
            None
        );
        assert_eq!(
            forced_remote_split_debuginfo_mode(
                Some("unpacked"),
                linux_target,
                false,
                true,
                true,
                false,
            ),
            Some("off")
        );

        // 3. decide_local_dtlto_leader still routes linux_split_debuginfo_unpacked to remote leader.
        let ready_caps = ClusterCapabilities {
            supports_client_dtlto: true,
            dtlto_peer_targets: vec![(22, linux_target.to_string())],
            ..ClusterCapabilities::default()
        };
        assert_eq!(
            decide_local_dtlto_leader(
                ThinLtoLeaderMode::Auto,
                true,
                true,
                false,
                true,
                true,
                linux_target,
                linux_target,
                "22.1.0",
                false,
                Some(&ready_caps),
            ),
            LocalDtltoDecision::UseRemoteLeader("linux_split_debuginfo_unpacked")
        );
    }

    #[test]
    fn rewrite_split_debuginfo_args_matrix() {
        let cwd = Path::new("/ws");
        let auto_cfg = ClientConfig::default();
        assert_eq!(auto_cfg.split_debuginfo, SplitDebuginfoMode::Auto);

        // 1. Auto + omitted --target + default_target_triple = None + host_is_linux = true +
        //    -C debuginfo=2 + -C embed-bitcode=no + --emit=dep-info,metadata,link -> injects before "--".
        let base_args = vec_args(&[
            "--crate-name",
            "my_lib",
            "--crate-type",
            "rlib",
            "--emit=dep-info,metadata,link",
            "-C",
            "debuginfo=2",
            "-C",
            "embed-bitcode=no",
            "--out-dir",
            "target/debug/deps",
            "--",
            "src/lib.rs",
        ]);
        assert_eq!(
            rewrite_split_debuginfo_args(
                &base_args,
                &auto_cfg,
                cwd,
                true,
                None,
                true,
                false,
            ),
            Some(vec_args(&[
                "--crate-name",
                "my_lib",
                "--crate-type",
                "rlib",
                "--emit=dep-info,metadata,link",
                "-C",
                "debuginfo=2",
                "-C",
                "embed-bitcode=no",
                "--out-dir",
                "target/debug/deps",
                "-C",
                "split-debuginfo=unpacked",
                "--",
                "src/lib.rs",
            ]))
        );

        // Also works without "--" and with -g.
        let no_dd_args = vec_args(&[
            "--crate-name",
            "my_lib",
            "--crate-type",
            "lib",
            "-g",
            "-C",
            "embed-bitcode=no",
            "src/lib.rs",
        ]);
        assert_eq!(
            rewrite_split_debuginfo_args(
                &no_dd_args,
                &auto_cfg,
                cwd,
                true,
                None,
                true,
                false,
            ),
            Some(vec_args(&[
                "--crate-name",
                "my_lib",
                "--crate-type",
                "lib",
                "-g",
                "-C",
                "embed-bitcode=no",
                "src/lib.rs",
                "-C",
                "split-debuginfo=unpacked",
            ]))
        );

        // 2. Same with host_is_linux = false -> None (even with explicit Linux --target).
        assert_eq!(
            rewrite_split_debuginfo_args(
                &base_args,
                &auto_cfg,
                cwd,
                true,
                None,
                false,
                false,
            ),
            None
        );
        let linux_target_args = vec_args(&[
            "--crate-name",
            "my_lib",
            "--crate-type",
            "rlib",
            "--target",
            "x86_64-unknown-linux-gnu",
            "-C",
            "debuginfo=2",
            "-C",
            "embed-bitcode=no",
            "src/lib.rs",
        ]);
        assert_eq!(
            rewrite_split_debuginfo_args(
                &linux_target_args,
                &auto_cfg,
                cwd,
                true,
                None,
                false,
                false,
            ),
            None
        );

        // 3. --emit variants: link=out.rlib,dep-info=out.d injects; metadata-only / obj / asm,link -> None.
        let emit_paths_args = vec_args(&[
            "--crate-name",
            "my_lib",
            "--crate-type",
            "rlib",
            "--emit",
            "link=out.rlib,dep-info=out.d",
            "-Cdebuginfo=2",
            "-Cembed-bitcode=no",
            "src/lib.rs",
        ]);
        assert!(rewrite_split_debuginfo_args(
            &emit_paths_args,
            &auto_cfg,
            cwd,
            true,
            None,
            true,
            false,
        )
        .is_some());

        for non_link_emit in [
            "--emit=dep-info,metadata",
            "--emit=obj",
            "--emit=asm,link",
        ] {
            let args = vec_args(&[
                "--crate-name",
                "my_lib",
                "--crate-type",
                "rlib",
                non_link_emit,
                "-C",
                "debuginfo=2",
                "-C",
                "embed-bitcode=no",
                "src/lib.rs",
            ]);
            assert_eq!(
                rewrite_split_debuginfo_args(
                    &args,
                    &auto_cfg,
                    cwd,
                    true,
                    Some("x86_64-unknown-linux-gnu"),
                    true,
                    false,
                ),
                None,
                "expected None for {non_link_emit}"
            );
        }

        // 4. SplitDebuginfoMode::Off -> None.
        let off_cfg = ClientConfig {
            split_debuginfo: SplitDebuginfoMode::Off,
            ..ClientConfig::default()
        };
        assert_eq!(
            rewrite_split_debuginfo_args(&base_args, &off_cfg, cwd, true, None, true, false),
            None
        );

        // 5. Explicit split-debuginfo flags (-C split-debuginfo=off, -C split_debuginfo=packed,
        //    bare -C split-debuginfo, --codegen=split-debuginfo=unpacked) -> None.
        for explicit_flags in [
            vec!["-C", "split-debuginfo=off"],
            vec!["-C", "split_debuginfo=packed"],
            vec!["-C", "split-debuginfo"],
            vec!["--codegen=split-debuginfo=unpacked"],
        ] {
            let mut args = vec_args(&[
                "--crate-name",
                "my_lib",
                "--crate-type",
                "rlib",
                "-C",
                "debuginfo=2",
                "-C",
                "embed-bitcode=no",
            ]);
            args.extend(explicit_flags.iter().map(|s| s.to_string()));
            args.push("src/lib.rs".to_string());
            assert_eq!(
                rewrite_split_debuginfo_args(&args, &auto_cfg, cwd, true, None, true, false),
                None,
                "expected None for explicit {explicit_flags:?}"
            );
        }

        // 6. Release / debuginfo=0 / debuginfo=none / omitted debuginfo -> None.
        for no_dbg in [
            vec!["-C", "opt-level=3"],
            vec!["-C", "debuginfo=0"],
            vec!["-C", "debuginfo=none"],
            vec!["-g", "-C", "debuginfo=0"],
        ] {
            let mut args = vec_args(&[
                "--crate-name",
                "my_lib",
                "--crate-type",
                "rlib",
                "-C",
                "embed-bitcode=no",
            ]);
            args.extend(no_dbg.iter().map(|s| s.to_string()));
            args.push("src/lib.rs".to_string());
            assert_eq!(
                rewrite_split_debuginfo_args(&args, &auto_cfg, cwd, true, None, true, false),
                None,
                "expected None for {no_dbg:?}"
            );
        }

        // 7. -Z codegen-backend=cranelift -> None.
        let cranelift_args = vec_args(&[
            "--crate-name",
            "my_lib",
            "--crate-type",
            "rlib",
            "-C",
            "debuginfo=2",
            "-C",
            "embed-bitcode=no",
            "-Z",
            "codegen-backend=cranelift",
            "src/lib.rs",
        ]);
        assert_eq!(
            rewrite_split_debuginfo_args(&cranelift_args, &auto_cfg, cwd, true, None, true, false),
            None
        );

        // 8. Non-Linux targets -> None.
        for non_linux in [
            "aarch64-apple-darwin",
            "x86_64-pc-windows-msvc",
            "wasm32-unknown-unknown",
        ] {
            let args = vec_args(&[
                "--crate-name",
                "my_lib",
                "--crate-type",
                "rlib",
                "--target",
                non_linux,
                "-C",
                "debuginfo=2",
                "-C",
                "embed-bitcode=no",
                "src/lib.rs",
            ]);
            assert_eq!(
                rewrite_split_debuginfo_args(&args, &auto_cfg, cwd, true, None, true, false),
                None,
                "expected None for non-Linux target {non_linux}"
            );
        }

        // 9. build_script_*, !is_rustc_driver (clippy/rustdoc/custom), -o, empty/bad --out-dir,
        //    and @rsp -> None.
        let build_script_args = vec_args(&[
            "--crate-name",
            "build_script_build",
            "--crate-type",
            "bin",
            "-C",
            "debuginfo=2",
            "build.rs",
        ]);
        assert_eq!(
            rewrite_split_debuginfo_args(
                &build_script_args,
                &auto_cfg,
                cwd,
                true,
                None,
                true,
                false,
            ),
            None
        );
        assert_eq!(
            rewrite_split_debuginfo_args(&base_args, &auto_cfg, cwd, false, None, true, false),
            None
        );
        for dash_o in [vec!["-o", "/dev/null"], vec!["-o/tmp/out"]] {
            let mut args = vec_args(&[
                "--crate-name",
                "my_lib",
                "--crate-type",
                "rlib",
                "-C",
                "debuginfo=2",
                "-C",
                "embed-bitcode=no",
            ]);
            args.extend(dash_o.iter().map(|s| s.to_string()));
            args.push("src/lib.rs".to_string());
            assert_eq!(
                rewrite_split_debuginfo_args(&args, &auto_cfg, cwd, true, None, true, false),
                None,
                "expected None for {dash_o:?}"
            );
        }
        for empty_out_dir in [vec!["--out-dir="], vec!["--out-dir", ""]] {
            let mut args = vec_args(&[
                "--crate-name",
                "my_lib",
                "--crate-type",
                "rlib",
                "-C",
                "debuginfo=2",
                "-C",
                "embed-bitcode=no",
            ]);
            args.extend(empty_out_dir.iter().map(|s| s.to_string()));
            args.push("src/lib.rs".to_string());
            assert_eq!(
                rewrite_split_debuginfo_args(&args, &auto_cfg, cwd, true, None, true, false),
                None,
                "expected None for {empty_out_dir:?}"
            );
        }
        let bad_out_dir_args = vec_args(&[
            "--crate-name",
            "my_lib",
            "--crate-type",
            "rlib",
            "-C",
            "debuginfo=2",
            "-C",
            "embed-bitcode=no",
            "--out-dir",
            "/tmp/bad=dir",
            "src/lib.rs",
        ]);
        assert_eq!(
            rewrite_split_debuginfo_args(
                &bad_out_dir_args,
                &auto_cfg,
                cwd,
                true,
                None,
                true,
                false,
            ),
            None
        );
        let rsp_args = vec_args(&[
            "--crate-name",
            "my_lib",
            "-C",
            "debuginfo=2",
            "@args.rsp",
            "src/lib.rs",
        ]);
        assert_eq!(
            rewrite_split_debuginfo_args(&rsp_args, &auto_cfg, cwd, true, None, true, false),
            None
        );

        // 10. Auto + thinlto_leader = Local/Auto + linkable bin (or lib,cdylib) +
        //     original_had_linker_plugin_lto = true -> None; Unpacked -> injects;
        //     Auto + .rlib (--crate-type lib) -> injects!
        let local_leader_cfg = ClientConfig {
            split_debuginfo: SplitDebuginfoMode::Auto,
            thinlto_leader: ThinLtoLeaderMode::Local,
            ..ClientConfig::default()
        };
        let unpacked_local_leader_cfg = ClientConfig {
            split_debuginfo: SplitDebuginfoMode::Unpacked,
            thinlto_leader: ThinLtoLeaderMode::Local,
            ..ClientConfig::default()
        };
        for ct in ["bin", "lib,cdylib"] {
            let linkable_args = vec_args(&[
                "--crate-name",
                "my_app",
                "--crate-type",
                ct,
                "-C",
                "debuginfo=2",
                "src/main.rs",
            ]);
            assert_eq!(
                rewrite_split_debuginfo_args(
                    &linkable_args,
                    &local_leader_cfg,
                    cwd,
                    true,
                    None,
                    true,
                    true,
                ),
                None,
                "expected Auto + Local leader + linkable {ct} + lplto to defer"
            );
            assert!(
                rewrite_split_debuginfo_args(
                    &linkable_args,
                    &unpacked_local_leader_cfg,
                    cwd,
                    true,
                    None,
                    true,
                    true,
                )
                .is_some(),
                "expected Unpacked + Local leader + linkable {ct} + lplto to inject"
            );
        }

        let rlib_lplto_args = vec_args(&[
            "--crate-name",
            "my_dep",
            "--crate-type",
            "lib",
            "-C",
            "debuginfo=2",
            "-C",
            "embed-bitcode=no",
            "src/lib.rs",
        ]);
        assert!(
            rewrite_split_debuginfo_args(
                &rlib_lplto_args,
                &local_leader_cfg,
                cwd,
                true,
                None,
                true,
                true,
            )
            .is_some(),
            "expected Auto + Local leader + --crate-type lib + embed-bitcode=no + original lplto to inject"
        );

        // 11. ThinLTO .rlib / linker-plugin-lto skip rules:
        //     - Auto + --crate-type rlib WITHOUT -C embed-bitcode=no (embed_bitcode == true) -> None
        //     - Unpacked + --crate-type rlib WITHOUT -C embed-bitcode=no (no lplto) -> Some(...)
        //     - Auto and Unpacked + --crate-type rlib WITH -C linker-plugin-lto -> None
        //     - Auto + --crate-type bin WITHOUT -C embed-bitcode=no -> Some(...)
        let unpacked_cfg = ClientConfig {
            split_debuginfo: SplitDebuginfoMode::Unpacked,
            ..ClientConfig::default()
        };
        let rlib_embed_bc_args = vec_args(&[
            "--crate-name",
            "my_thinlto_dep",
            "--crate-type",
            "rlib",
            "-C",
            "debuginfo=2",
            "src/lib.rs",
        ]);
        assert_eq!(
            rewrite_split_debuginfo_args(
                &rlib_embed_bc_args,
                &auto_cfg,
                cwd,
                true,
                None,
                true,
                false,
            ),
            None,
            "expected Auto + rlib without -C embed-bitcode=no to skip injection"
        );
        assert!(
            rewrite_split_debuginfo_args(
                &rlib_embed_bc_args,
                &unpacked_cfg,
                cwd,
                true,
                None,
                true,
                false,
            )
            .is_some(),
            "expected Unpacked + rlib without -C embed-bitcode=no (no lplto) to inject"
        );

        let rlib_active_lplto_args = vec_args(&[
            "--crate-name",
            "my_thinlto_dep",
            "--crate-type",
            "rlib",
            "-C",
            "debuginfo=2",
            "-C",
            "linker-plugin-lto",
            "src/lib.rs",
        ]);
        assert_eq!(
            rewrite_split_debuginfo_args(
                &rlib_active_lplto_args,
                &auto_cfg,
                cwd,
                true,
                None,
                true,
                true,
            ),
            None,
            "expected Auto + rlib + -C linker-plugin-lto to return None"
        );
        assert_eq!(
            rewrite_split_debuginfo_args(
                &rlib_active_lplto_args,
                &unpacked_cfg,
                cwd,
                true,
                None,
                true,
                true,
            ),
            None,
            "expected Unpacked + rlib + -C linker-plugin-lto to return None"
        );

        let bin_embed_bc_args = vec_args(&[
            "--crate-name",
            "my_bin",
            "--crate-type",
            "bin",
            "-C",
            "debuginfo=2",
            "src/main.rs",
        ]);
        assert!(
            rewrite_split_debuginfo_args(
                &bin_embed_bc_args,
                &auto_cfg,
                cwd,
                true,
                None,
                true,
                false,
            )
            .is_some(),
            "expected Auto + bin without -C embed-bitcode=no to still inject"
        );

        // 12. Edge cases: last-flag-wins embed-bitcode / linker-plugin-lto, lib,rlib vs --test,
        //     and --crate-type lib -C prefer-dynamic.
        //     a) embed-bitcode toggling & spelling variants
        for (flags, expect_some, label) in [
            (vec!["-C", "embed-bitcode=no", "-C", "embed-bitcode=yes"], false, "no -> yes"),
            (vec!["-C", "embed-bitcode=yes", "-C", "embed-bitcode=no"], true, "yes -> no"),
            (vec!["-C", "embed-bitcode=no", "-C", "embed-bitcode"], false, "no -> bare"),
            (vec!["-C", "embed_bitcode=no"], true, "underscore embed_bitcode=no"),
            (vec!["--codegen=embed-bitcode=no"], true, "--codegen=embed-bitcode=no"),
        ] {
            let mut args = vec_args(&[
                "--crate-name",
                "my_dep",
                "--crate-type",
                "rlib",
                "-C",
                "debuginfo=2",
            ]);
            args.extend(flags.iter().map(|s| s.to_string()));
            args.push("src/lib.rs".to_string());
            let res = rewrite_split_debuginfo_args(&args, &auto_cfg, cwd, true, None, true, false);
            assert_eq!(res.is_some(), expect_some, "embed-bitcode case {label}");
        }

        //     b) linker-plugin-lto=no (standalone and overriding earlier linker-plugin-lto)
        for (flags, cfg, label) in [
            (
                vec!["-C", "embed-bitcode=no", "-C", "linker-plugin-lto=no"],
                &auto_cfg,
                "Auto + standalone lplto=no",
            ),
            (
                vec![
                    "-C",
                    "embed-bitcode=no",
                    "-C",
                    "linker-plugin-lto",
                    "-C",
                    "linker-plugin-lto=no",
                ],
                &auto_cfg,
                "Auto + lplto -> lplto=no",
            ),
            (
                vec!["-C", "linker-plugin-lto=no"],
                &unpacked_cfg,
                "Unpacked + standalone lplto=no",
            ),
            (
                vec!["-C", "linker-plugin-lto", "-C", "linker-plugin-lto=no"],
                &unpacked_cfg,
                "Unpacked + lplto -> lplto=no",
            ),
        ] {
            let mut args = vec_args(&[
                "--crate-name",
                "my_dep",
                "--crate-type",
                "rlib",
                "-C",
                "debuginfo=2",
            ]);
            args.extend(flags.iter().map(|s| s.to_string()));
            args.push("src/lib.rs".to_string());
            assert!(
                rewrite_split_debuginfo_args(&args, cfg, cwd, true, None, true, false).is_some(),
                "expected Some for {label}"
            );
        }

        //     c) --crate-type lib,rlib vs --crate-type rlib --test
        let lib_rlib_args = vec_args(&[
            "--crate-name",
            "my_dep",
            "--crate-type",
            "lib,rlib",
            "-C",
            "debuginfo=2",
            "src/lib.rs",
        ]);
        assert_eq!(
            rewrite_split_debuginfo_args(&lib_rlib_args, &auto_cfg, cwd, true, None, true, false),
            None,
            "expected Auto + --crate-type lib,rlib without embed-bitcode=no to return None"
        );
        let mut lib_rlib_no_bc = lib_rlib_args.clone();
        lib_rlib_no_bc.splice(6..6, ["-C".to_string(), "embed-bitcode=no".to_string()]);
        assert!(
            rewrite_split_debuginfo_args(&lib_rlib_no_bc, &auto_cfg, cwd, true, None, true, false)
                .is_some(),
            "expected Auto + --crate-type lib,rlib + embed-bitcode=no to inject"
        );

        let rlib_test_args = vec_args(&[
            "--crate-name",
            "my_dep",
            "--crate-type",
            "rlib",
            "--test",
            "-C",
            "debuginfo=2",
            "src/lib.rs",
        ]);
        assert!(
            rewrite_split_debuginfo_args(&rlib_test_args, &auto_cfg, cwd, true, None, true, false)
                .is_some(),
            "expected Auto + --crate-type rlib --test without embed-bitcode=no to inject"
        );
        let mut rlib_test_lplto = rlib_test_args;
        rlib_test_lplto.splice(7..7, ["-C".to_string(), "linker-plugin-lto".to_string()]);
        assert!(
            rewrite_split_debuginfo_args(
                &rlib_test_lplto,
                &unpacked_cfg,
                cwd,
                true,
                None,
                true,
                true,
            )
            .is_some(),
            "expected Unpacked + --crate-type rlib --test + lplto to inject"
        );

        //     d) --crate-type lib -C prefer-dynamic (treated as dylib, linkable)
        let lib_prefer_dynamic_args = vec_args(&[
            "--crate-name",
            "my_dylib",
            "--crate-type",
            "lib",
            "-C",
            "prefer-dynamic",
            "-C",
            "debuginfo=2",
            "src/lib.rs",
        ]);
        assert!(
            rewrite_split_debuginfo_args(
                &lib_prefer_dynamic_args,
                &auto_cfg,
                cwd,
                true,
                None,
                true,
                false,
            )
            .is_some(),
            "expected Auto + --crate-type lib -C prefer-dynamic without embed-bitcode=no to inject"
        );
        let mut lib_prefer_dynamic_lplto = lib_prefer_dynamic_args.clone();
        lib_prefer_dynamic_lplto.splice(8..8, ["-C".to_string(), "linker-plugin-lto".to_string()]);
        assert!(
            rewrite_split_debuginfo_args(
                &lib_prefer_dynamic_lplto,
                &unpacked_cfg,
                cwd,
                true,
                None,
                true,
                true,
            )
            .is_some(),
            "expected Unpacked + --crate-type lib -C prefer-dynamic + lplto to inject"
        );
        assert_eq!(
            rewrite_split_debuginfo_args(
                &lib_prefer_dynamic_args,
                &local_leader_cfg,
                cwd,
                true,
                None,
                true,
                true,
            ),
            None,
            "expected Auto + Local leader + --crate-type lib -C prefer-dynamic + original lplto to defer"
        );

        let rlib_prefer_dynamic_args = vec_args(&[
            "--crate-name",
            "my_rlib",
            "--crate-type",
            "rlib",
            "-C",
            "prefer-dynamic",
            "-C",
            "debuginfo=2",
            "src/lib.rs",
        ]);
        assert_eq!(
            rewrite_split_debuginfo_args(
                &rlib_prefer_dynamic_args,
                &auto_cfg,
                cwd,
                true,
                None,
                true,
                false,
            ),
            None,
            "expected Auto + --crate-type rlib -C prefer-dynamic without embed-bitcode=no to return None"
        );

        let lib_prefer_dynamic_off_args = vec_args(&[
            "--crate-name",
            "my_rlib",
            "--crate-type",
            "lib",
            "-C",
            "prefer-dynamic",
            "-C",
            "prefer-dynamic=no",
            "-C",
            "debuginfo=2",
            "src/lib.rs",
        ]);
        assert_eq!(
            rewrite_split_debuginfo_args(
                &lib_prefer_dynamic_off_args,
                &auto_cfg,
                cwd,
                true,
                None,
                true,
                false,
            ),
            None,
            "expected Auto + --crate-type lib -C prefer-dynamic -C prefer-dynamic=no without embed-bitcode=no to return None"
        );
    }

    #[test]
    fn build_script_want_remote_link_enabled_and_excluded_from_binary_delta() {
        let tmp = TempDir::new().unwrap();
        let cwd = tmp.path();
        let profile_root = lexical_normalize(&cwd.join("target").join("release"));
        let out_dir = profile_root.join("build").join("foo-0123456789abcdef");
        let deps_dir = profile_root.join("deps");
        let cc_rlib = deps_dir.join("libcc.rlib");

        // 1. derive_primary_binary_delta_candidate excludes build_script_* across variants.
        assert!(
            derive_primary_binary_delta_candidate(
                &out_dir,
                "build_script_build",
                RemoteLinkKind::Bin,
                "x86_64-unknown-linux-gnu",
                &[],
                false,
            )
            .is_none()
        );
        assert!(
            derive_primary_binary_delta_candidate(
                &out_dir,
                "build_script_custom",
                RemoteLinkKind::Bin,
                "x86_64-unknown-linux-gnu",
                &vec_args(&["-C", "extra-filename=-0123456789abcdef"]),
                false,
            )
            .is_none()
        );

        // 2. is_build_script_crate_name_in_args handles space-separated, `=`, last-wins, `--`,
        //    and non-build-script crates.
        assert!(is_build_script_crate_name_in_args(&vec_args(&[
            "--crate-name",
            "build_script_build",
            "build.rs",
        ])));
        assert!(is_build_script_crate_name_in_args(&vec_args(&[
            "--crate-name=build_script_foo",
            "build.rs",
        ])));
        assert!(is_build_script_crate_name_in_args(&vec_args(&[
            "--crate-name",
            "my_bin",
            "--crate-name=build_script_override",
            "build.rs",
        ])));
        assert!(!is_build_script_crate_name_in_args(&vec_args(&[
            "--crate-name",
            "build_script_build",
            "--crate-name",
            "my_bin",
            "src/main.rs",
        ])));
        assert!(!is_build_script_crate_name_in_args(&vec_args(&[
            "--crate-name",
            "my_bin",
            "--",
            "--crate-name",
            "build_script_build",
        ])));
        assert!(!is_build_script_crate_name_in_args(&vec_args(&[
            "--crate-name",
            "my_bin",
            "src/main.rs",
        ])));

        // 3. want_remote_link_for_classified enables remote linking for extern build_script_*
        //    even when thin_target_enabled == false, while regular Bin stays gated on thin_target.
        let build_script_args = vec_args(&[
            "--crate-name",
            "build_script_build",
            "--crate-type",
            "bin",
            "--emit=dep-info,link",
            "--out-dir",
            &out_dir.to_string_lossy(),
            "-L",
            &format!("dependency={}", deps_dir.display()),
            "--extern",
            &format!("cc={}", cc_rlib.display()),
            "build.rs",
        ]);
        let Classification::RemoteLinkable {
            remote: bs_remote, ..
        } = classify_rustc_args(&build_script_args, cwd, Some(cwd), None, None, &[])
        else {
            panic!("expected RemoteLinkable for extern build_script_build");
        };
        assert_eq!(bs_remote.remote_link_kind, RemoteLinkKind::Bin);
        assert!(want_remote_link_for_classified(&bs_remote, false));
        assert!(want_remote_link_for_classified(&bs_remote, true));

        let regular_bin_args = vec_args(&[
            "--crate-name",
            "my_bin",
            "--crate-type",
            "bin",
            "--emit=dep-info,link",
            "--out-dir",
            &deps_dir.to_string_lossy(),
            "-L",
            &format!("dependency={}", deps_dir.display()),
            "src/main.rs",
        ]);
        let Classification::RemoteLinkable {
            remote: bin_remote, ..
        } = classify_rustc_args(&regular_bin_args, cwd, Some(cwd), None, None, &[])
        else {
            panic!("expected RemoteLinkable for regular bin");
        };
        assert_eq!(bin_remote.remote_link_kind, RemoteLinkKind::Bin);
        assert!(!want_remote_link_for_classified(&bin_remote, false));
        assert!(want_remote_link_for_classified(&bin_remote, true));
    }

    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn build_script_remote_compiled_installs_trampoline_and_runs_cleanly() {
        use crate::client::daemon::run_daemon_with_shutdown;
        use crate::proto::cas_service_server::{CasService, CasServiceServer};
        use crate::proto::execution_service_server::{ExecutionService, ExecutionServiceServer};
        use crate::proto::{
            BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse,
            BlobChunk, FindMissingBlobsResponse, GetActionResultResponse, InlineBlob,
            UploadBlobResponse, WorkerSummary,
        };
        use tokio::net::TcpListener;
        use tonic::transport::server::TcpIncoming;

        #[derive(Clone)]
        struct RemoteBuildScriptMockExec {
            recorded_executes: Arc<std::sync::Mutex<Vec<ExecuteRequest>>>,
            result: ActionResult,
            inline_blobs: Vec<InlineBlob>,
        }

        #[tonic::async_trait]
        impl ExecutionService for RemoteBuildScriptMockExec {
            async fn get_cluster_status(
                &self,
                _request: tonic::Request<GetClusterStatusRequest>,
            ) -> Result<tonic::Response<ClusterStatus>, tonic::Status> {
                Ok(tonic::Response::new(ClusterStatus {
                    workers: vec![WorkerSummary {
                        worker_id: "w-bs-link".to_string(),
                        cpu_cores: 4,
                        max_concurrent_jobs: 4,
                        active_jobs: 0,
                        toolchains: Vec::new(),
                        glibc_version: Some(GlibcVersion {
                            major: 2,
                            minor: 17,
                        }),
                        speed_score: 1.0,
                        auto_install_toolchains: false,
                        last_heartbeat_ms_ago: 0,
                        rtt_ms: 0.0,
                        supports_tree_bundles: false,
                        supports_native_linking: true,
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
                    }],
                    cluster_cores: 4,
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
                }))
            }

            async fn get_action_result(
                &self,
                _request: tonic::Request<GetActionResultRequest>,
            ) -> Result<tonic::Response<GetActionResultResponse>, tonic::Status> {
                Ok(tonic::Response::new(GetActionResultResponse {
                    hit: false,
                    result: None,
                    inline_blobs: Vec::new(),
                    matched_action_key: None,
                }))
            }

            async fn prepare_action(
                &self,
                _request: tonic::Request<crate::proto::PrepareActionRequest>,
            ) -> Result<tonic::Response<crate::proto::PrepareActionResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn verify_and_pin_outputs(
                &self,
                _request: tonic::Request<crate::proto::VerifyAndPinOutputsRequest>,
            ) -> Result<tonic::Response<crate::proto::VerifyAndPinOutputsResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn get_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::GetCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::GetCObjectResultResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn put_c_object_result(
                &self,
                _request: tonic::Request<crate::proto::PutCObjectResultRequest>,
            ) -> Result<tonic::Response<crate::proto::PutCObjectResultResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn execute_c(
                &self,
                _request: tonic::Request<crate::proto::ExecuteCRequest>,
            ) -> Result<tonic::Response<crate::proto::ExecuteCResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("not used"))
            }

            type ExecuteStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::ExecuteEvent, tonic::Status>,
            >;

            async fn execute(
                &self,
                request: tonic::Request<ExecuteRequest>,
            ) -> Result<tonic::Response<Self::ExecuteStream>, tonic::Status> {
                self.recorded_executes
                    .lock()
                    .unwrap()
                    .push(request.into_inner());
                let (tx, rx) = tokio::sync::mpsc::channel(4);
                let result = self.result.clone();
                let inline_blobs = self.inline_blobs.clone();
                tokio::spawn(async move {
                    let _ = tx
                        .send(Ok(crate::proto::ExecuteEvent {
                            event: Some(execute_event::Event::Completed(result)),
                            inline_blobs,
                            slow_spillover: false,
                            remote_duration_ms: 5,
                            is_sharded: false,
                            was_sharded: false,
                            executed_speed_score: 0.0,
                            direct_blob_hints: Vec::new(),
                            matched_action_key: None,
                            dtlto_telemetry: None,
                            binary_delta: None,
                        }))
                        .await;
                });
                Ok(tonic::Response::new(
                    tokio_stream::wrappers::ReceiverStream::new(rx),
                ))
            }

            type ExecuteShardsStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::ExecuteShardsEvent, tonic::Status>,
            >;

            async fn execute_shards(
                &self,
                _request: tonic::Request<crate::proto::ExecuteShardsRequest>,
            ) -> Result<tonic::Response<Self::ExecuteShardsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("not used"))
            }
        }

        #[derive(Clone)]
        struct RemoteBuildScriptMockCas {
            blobs: Arc<HashMap<String, Vec<u8>>>,
        }

        #[tonic::async_trait]
        impl CasService for RemoteBuildScriptMockCas {
            async fn find_missing_blobs(
                &self,
                _request: tonic::Request<FindMissingBlobsRequest>,
            ) -> Result<tonic::Response<FindMissingBlobsResponse>, tonic::Status> {
                Ok(tonic::Response::new(FindMissingBlobsResponse {
                    missing_digests: Vec::new(),
                }))
            }

            async fn upload_blob(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<UploadBlobResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("not used"))
            }

            type UploadBlobLiveStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::UploadBlobLiveAck, tonic::Status>,
            >;

            async fn upload_blob_live(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<Self::UploadBlobLiveStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("not used"))
            }

            type DownloadBlobStream =
                tokio_stream::wrappers::ReceiverStream<Result<BlobChunk, tonic::Status>>;

            async fn download_blob(
                &self,
                request: tonic::Request<DownloadBlobRequest>,
            ) -> Result<tonic::Response<Self::DownloadBlobStream>, tonic::Status> {
                let digest = request.into_inner().digest;
                let Some(bytes) = self.blobs.get(&digest).cloned() else {
                    return Err(tonic::Status::not_found(format!("missing {digest}")));
                };
                let (tx, rx) = tokio::sync::mpsc::channel(8);
                tokio::spawn(async move {
                    let total_size = bytes.len() as u64;
                    let mut offset = 0usize;
                    while offset < bytes.len() {
                        let end = (offset + crate::proto::CHUNK_SIZE_BYTES).min(bytes.len());
                        let slice = &bytes[offset..end];
                        let zstd_data = crate::cas::compress_chunk(slice).unwrap();
                        let _ = tx
                            .send(Ok(BlobChunk {
                                digest: digest.clone(),
                                offset: offset as u64,
                                total_size,
                                zstd_data,
                                raw_len: slice.len() as u32,
                                session_id: String::new(),
                            }))
                            .await;
                        offset = end;
                    }
                });
                Ok(tonic::Response::new(
                    tokio_stream::wrappers::ReceiverStream::new(rx),
                ))
            }

            async fn batch_upload_blobs(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<BatchUploadBlobsResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("not used"))
            }

            type BatchDownloadBlobsStream = tokio_stream::wrappers::ReceiverStream<
                Result<BatchDownloadBlobEvent, tonic::Status>,
            >;

            async fn batch_download_blobs(
                &self,
                _request: tonic::Request<BatchDownloadBlobsRequest>,
            ) -> Result<tonic::Response<Self::BatchDownloadBlobsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn renew_session_lease(
                &self,
                _request: tonic::Request<crate::proto::RenewSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::RenewSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn release_session_lease(
                &self,
                _request: tonic::Request<crate::proto::ReleaseSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::ReleaseSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn get_presigned_download_urls(
                &self,
                _request: tonic::Request<crate::proto::GetPresignedDownloadUrlsRequest>,
            ) -> Result<
                tonic::Response<crate::proto::GetPresignedDownloadUrlsResponse>,
                tonic::Status,
            > {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn request_presigned_upload_urls(
                &self,
                _request: tonic::Request<crate::proto::RequestPresignedUploadUrlsRequest>,
            ) -> Result<
                tonic::Response<crate::proto::RequestPresignedUploadUrlsResponse>,
                tonic::Status,
            > {
                Err(tonic::Status::unimplemented("not used"))
            }

            async fn confirm_presigned_uploads(
                &self,
                _request: tonic::Request<crate::proto::ConfirmPresignedUploadsRequest>,
            ) -> Result<tonic::Response<crate::proto::ConfirmPresignedUploadsResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("not used"))
            }
        }

        let tmp = TempDir::new().unwrap();
        let reg_name = "index.crates.io-0123456789abcdef";
        let pkg_name = "remote-bs-pkg";
        let pkg_dir_name = format!("{pkg_name}-1.0.0");
        let manifest_dir = tmp
            .path()
            .join("registry")
            .join("src")
            .join(reg_name)
            .join(&pkg_dir_name);
        let cache_dir = tmp.path().join("registry").join("cache").join(reg_name);
        fs::create_dir_all(&manifest_dir).unwrap();
        fs::create_dir_all(&cache_dir).unwrap();
        fs::write(manifest_dir.join(".cargo-ok"), b"{}").unwrap();
        fs::write(
            manifest_dir.join("Cargo.toml"),
            format!("[package]\nname = \"{pkg_name}\"\nversion = \"1.0.0\"\n"),
        )
        .unwrap();
        fs::write(
            manifest_dir.join("build.rs"),
            "fn main() { println!(\"cargo:rustc-cfg=from_remote={}\", dep_lib::answer()); }\n",
        )
        .unwrap();
        fs::write(
            cache_dir.join(format!("{pkg_dir_name}.crate")),
            b"dummy-crate-archive",
        )
        .unwrap();

        let deps_dir = tmp.path().join("target/debug/deps");
        let compile_out_dir = tmp
            .path()
            .join("target/debug/build")
            .join(format!("{pkg_name}-0123456789abcdef"));
        let prebuilt_dir = tmp.path().join("prebuilt");
        fs::create_dir_all(&deps_dir).unwrap();
        fs::create_dir_all(&compile_out_dir).unwrap();
        fs::create_dir_all(&prebuilt_dir).unwrap();

        let dep_rs = tmp.path().join("dep_lib.rs");
        fs::write(&dep_rs, "pub fn answer() -> i32 { 42 }\n").unwrap();
        let dep_status = std::process::Command::new("rustc")
            .args([
                "--crate-name",
                "dep_lib",
                "--crate-type",
                "rlib",
                "--edition=2021",
                "-C",
                "extra-filename=-1111222233334444",
                "--out-dir",
            ])
            .arg(&deps_dir)
            .arg(&dep_rs)
            .status()
            .unwrap();
        assert!(dep_status.success());
        let dep_rlib = deps_dir.join("libdep_lib-1111222233334444.rlib");
        let dep_digest = DagStore::hash_file(&dep_rlib).unwrap();

        // Build a real ELF binary for the mock coordinator to return as the remote artifact.
        let bs_status = std::process::Command::new("rustc")
            .args([
                "--crate-name",
                "build_script_build",
                "--crate-type",
                "bin",
                "--edition=2021",
                "-C",
                "extra-filename=-0123456789abcdef",
                "--out-dir",
            ])
            .arg(&prebuilt_dir)
            .arg("-L")
            .arg(format!("dependency={}", deps_dir.display()))
            .arg("--extern")
            .arg(format!("dep_lib={}", dep_rlib.display()))
            .arg(manifest_dir.join("build.rs"))
            .status()
            .unwrap();
        assert!(bs_status.success());
        let real_bin_bytes =
            fs::read(prebuilt_dir.join("build_script_build-0123456789abcdef")).unwrap();
        let bin_digest = blake3::hash(&real_bin_bytes).to_hex().to_string();

        let dep_info_bytes = format!(
            "{CANONICAL_PREFIX}/emit/build_script_build-0123456789abcdef: {CANONICAL_PREFIX}/src/build.rs\n"
        )
        .into_bytes();
        let dep_info_digest = blake3::hash(&dep_info_bytes).to_hex().to_string();

        let real_rustc = String::from_utf8(
            std::process::Command::new("sh")
                .args(["-c", "command -v rustc"])
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
        .trim()
        .to_string();
        assert!(!real_rustc.is_empty());

        let wrapper_bin_dir = tmp.path().join("bin");
        fs::create_dir_all(&wrapper_bin_dir).unwrap();
        let local_log = tmp.path().join("local_rustc.log");
        let fake_rustc = wrapper_bin_dir.join("rustc");
        let wrapper_script = format!(
            r#"#!/bin/sh
case "$*" in
  "-V"|"-vV"|"--print "*)
    exec "{real_rustc}" "$@"
    ;;
esac
if [ -n "${{FAKE_RUSTC_LOG:-}}" ]; then
  printf '%s\n' "$@" > "$FAKE_RUSTC_LOG"
fi
exec "{real_rustc}" "$@"
"#
        );
        fs::write(&fake_rustc, wrapper_script).unwrap();
        fs::set_permissions(&fake_rustc, fs::Permissions::from_mode(0o755)).unwrap();

        let result = ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            outputs: vec![
                OutputFile {
                    rel_path: "build_script_build-0123456789abcdef".to_string(),
                    digest: bin_digest.clone(),
                    size_bytes: real_bin_bytes.len() as u64,
                    is_executable: true,
                },
                OutputFile {
                    rel_path: "build_script_build-0123456789abcdef.d".to_string(),
                    digest: dep_info_digest.clone(),
                    size_bytes: dep_info_bytes.len() as u64,
                    is_executable: false,
                },
            ],
            linked_glibc: detect_glibc_version(),
            orig_compile_ms: 0,
            orig_worker_speed_score: 0.0,
            embeds_canonical_src_path: false,
            embeds_canonical_out_path: false,
        };
        let inline_blobs = vec![crate::cas::encode_inline_blob(
            dep_info_digest.clone(),
            dep_info_bytes.clone(),
        )];
        let mut cas_blobs = HashMap::new();
        cas_blobs.insert(bin_digest.clone(), real_bin_bytes.clone());
        cas_blobs.insert(dep_info_digest, dep_info_bytes);

        let recorded_executes = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mock_exec = RemoteBuildScriptMockExec {
            recorded_executes: Arc::clone(&recorded_executes),
            result,
            inline_blobs,
        };
        let mock_cas = RemoteBuildScriptMockCas {
            blobs: Arc::new(cas_blobs),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let coord_url = format!("http://{}", listener.local_addr().unwrap());
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let server_task = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(ExecutionServiceServer::new(mock_exec))
                .add_service(CasServiceServer::new(mock_cas))
                .serve_with_incoming(incoming)
                .await
                .unwrap();
        });

        let sock_path = tmp.path().join("daemon.sock");
        let mut cfg = Config {
            data_dir: Some(tmp.path().join("data")),
            ..Config::default()
        };
        cfg.client.coordinator_url = coord_url;
        cfg.client.speculative_hedge_delay_ms = 0;
        cfg.client.cache_build_scripts = true;
        cfg.client.thin_target = Some(false);

        DagStore::new(cfg.client_dag_dir())
            .record(&dep_digest, &[])
            .unwrap();

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let daemon_cfg = cfg.clone();
        let daemon_sock = sock_path.clone();
        let daemon_task = tokio::spawn(async move {
            run_daemon_with_shutdown(&daemon_cfg, daemon_sock, Duration::from_secs(30), shutdown_rx)
                .await
        });
        let deadline = Instant::now() + Duration::from_secs(3);
        while tokio::net::UnixStream::connect(&sock_path).await.is_err() {
            assert!(Instant::now() < deadline, "daemon socket never became ready");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let daemon_client = DaemonClient::for_socket(&sock_path);

        let mut env = base_test_env();
        let orig_path = env.get("PATH").cloned().unwrap_or_default();
        env.insert(
            "PATH".to_string(),
            format!("{}:{orig_path}", wrapper_bin_dir.display()),
        );
        env.insert(
            "CARGO_MANIFEST_DIR".to_string(),
            manifest_dir.to_string_lossy().into_owned(),
        );
        env.insert("CARGO_PKG_NAME".to_string(), pkg_name.to_string());
        env.insert("CARGO_PKG_VERSION".to_string(), "1.0.0".to_string());
        env.insert(
            "FAKE_RUSTC_LOG".to_string(),
            local_log.to_string_lossy().into_owned(),
        );

        let args = vec_args(&[
            "--crate-name",
            "build_script_build",
            "--crate-type",
            "bin",
            "--edition=2021",
            "--emit=dep-info,link",
            "-C",
            "extra-filename=-0123456789abcdef",
            "--out-dir",
            &compile_out_dir.to_string_lossy(),
            "-L",
            &format!("dependency={}", deps_dir.display()),
            "--extern",
            &format!("dep_lib={}", dep_rlib.display()),
            "build.rs",
        ]);

        // 1. Remote miss -> Execute materializes real ELF and hoisted hook installs trampoline.
        let out_miss = run_wrap_with_daemon(
            &cfg,
            Path::new("rustc"),
            &args,
            &manifest_dir,
            &env,
            Some(&daemon_client),
        )
        .await
        .unwrap();
        assert_eq!(out_miss.exit_code, 0);
        assert_eq!(recorded_executes.lock().unwrap().len(), 1);
        assert!(
            !local_log.exists(),
            "extern build_script_build should compile remotely, not locally: {}",
            fs::read_to_string(&local_log).unwrap_or_default()
        );

        let stub_path = compile_out_dir.join("build_script_build-0123456789abcdef");
        let real_path = compile_out_dir.join("build_script_build-0123456789abcdef.shardc-real");
        assert!(real_path.is_file(), "expected .shardc-real after remote execute");
        let meta1 = crate::stub::read_build_script_stub_file(&stub_path)
            .unwrap()
            .expect("expected SHARDC_BUILD_SCRIPT_STUB_V1 after remote execute");
        assert_eq!(meta1.real_binary_digest, bin_digest);
        let run1 = std::process::Command::new(&real_path).output().unwrap();
        assert!(run1.status.success());
        assert_eq!(
            String::from_utf8_lossy(&run1.stdout),
            "cargo:rustc-cfg=from_remote=42\n"
        );

        // 2. Remote execution with relative CARGO_MANIFEST_DIR="." also installs trampoline cleanly.
        fs::remove_file(&stub_path).unwrap();
        fs::remove_file(&real_path).unwrap();
        fs::remove_file(compile_out_dir.join("build_script_build-0123456789abcdef.d")).unwrap();
        let mut rel_env = env.clone();
        rel_env.insert("CARGO_MANIFEST_DIR".to_string(), ".".to_string());

        let out_rel = run_wrap_with_daemon(
            &cfg,
            Path::new("rustc"),
            &args,
            &manifest_dir,
            &rel_env,
            Some(&daemon_client),
        )
        .await
        .unwrap();
        assert_eq!(out_rel.exit_code, 0);
        assert_eq!(
            recorded_executes.lock().unwrap().len(),
            2,
            "second WorkerNativeLibc run executes remotely (no_cache=true)"
        );
        assert!(!local_log.exists());
        assert!(real_path.is_file(), "expected .shardc-real after AC hit");
        let meta2 = crate::stub::read_build_script_stub_file(&stub_path)
            .unwrap()
            .expect("expected SHARDC_BUILD_SCRIPT_STUB_V1 after AC hit");
        assert_eq!(meta2.real_binary_digest, bin_digest);
        let run2 = std::process::Command::new(&real_path).output().unwrap();
        assert!(run2.status.success());
        assert_eq!(
            String::from_utf8_lossy(&run2.stdout),
            "cargo:rustc-cfg=from_remote=42\n"
        );

        let _ = shutdown_tx.send(());
        let _ = daemon_task.await;
        server_task.abort();
    }
}
