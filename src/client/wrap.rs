use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{IsTerminal, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::Context;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tonic::Code;

use crate::action_key::{
    compute_action_key, validate_clippy_args, validate_clippy_disable_docs_links,
};
use crate::cas::{CasStore, decode_inline_blob, decompress_chunk, encode_blob_chunks};
use crate::client::classify::{
    Classification, ClassifiedLocalLink, ClassifiedRemote, CrateTimeKind, DagLocalContext,
    RemoteLinkKind, SearchDir, classify_driver_args_for_host, crate_time_key,
    expand_response_files, lexical_normalize,
};
use crate::client::collect::{
    ClippyConfigSource, CollectOptions, append_in_target_native_so_stubs_daemon,
    append_in_target_native_so_stubs_sync, collect_cargo_inputs_with_daemon_options,
    collect_cargo_inputs_with_options, detect_crates_io_hint, detect_is_workspace_crate,
    discover_clippy_config,
};
use crate::client::daemon::{
    CachedBaseSysrootMeta, ClientShardsEvent, ClusterCapabilities, CrateSpanWire, DaemonClient,
    ExecuteRemoteStreamEvent, LocalPermitHandle, PipelinedMetadataDelivery, RemoteDaemonOutcome,
    WireRemapOverride,
};
use crate::client::dag::{
    ArtifactKind, BUILD_RECIPE_VERSION, BuildRecipe, DagStore, DepEntry, NativeLibKind,
    NativeLibSpec, RecipeExtern, SHADOW_TAINT_RECORD_VERSION, ShadowTaintRecord,
    filter_native_libs_for_dag_record, is_standard_os_runtime_lib_for_target,
};
use crate::client::shadow::{
    ShadowResolveContext, apply_shadow_substitutions_to_resolved_deps, resolve_shadow_proc_macros,
};
use crate::client::env::{
    ClippyEnvOptions, EnvDiscoveryOptions, can_use_real_manifest_dir_mount,
    can_use_real_manifest_dir_mount_any_crate, collect_normalized_env_with_clippy_options,
    collect_normalized_env_with_options, detect_direct_manifest_env_macro_key,
    is_auto_forward_allowed_env, is_hard_denied_env, is_secret_env,
};
use crate::client::hydrate::{
    HYDRATION_RUN_ID_ENV, HydrationEventRecord, LocalHydrationResult, LocalInvocationKind,
    append_hydration_event, current_unix_ms, format_hydration_reason, hydrate_for_local_invocation,
    parse_local_invocation_inputs, resolve_hydration_log_target_root,
};
use crate::client::rewrite::{
    EnvDepMismatch, PathMapping, extract_missing_compile_env_keys, find_manifest_path_env_dep,
    find_manifest_path_env_dep_in_lines, rewrite_dep_info_and_verify_env, rewrite_dep_info_paths,
    rewrite_stderr, rewrite_stderr_with_rules, should_fallback_on_compile_error,
    verify_env_dep_lines,
};
use crate::client::sysroot::{
    AugmentedSysrootRequest, BaseSysrootCacheData, ElfStubCache, ExternalLibKind,
    ExternalLibRequest, SysrootFlavor, build_augmented_sysroot,
    build_client_base_sysroot_with_data,
};
use crate::client::trace::TraceSession;
use crate::config::Config;
use crate::proto::cas_service_client::CasServiceClient;
use crate::proto::execution_service_client::ExecutionServiceClient;
use crate::proto::identity_service_client::IdentityServiceClient;
use crate::proto::{
    ActionResult, BlobChunk, BuildSourceProto, CANONICAL_PREFIX, ClusterStatus, CrateKindProto,
    CrateOutcomeProto, CratesIoHint, DownloadBlobRequest, DriverKind, ExecuteRequest,
    FindMissingBlobsRequest, GetActionResultRequest, GetClusterStatusRequest, GlibcVersion,
    HTTP2_CONN_WINDOW_BYTES, HTTP2_STREAM_WINDOW_BYTES, InlineBlob, InputFile, InputKind,
    LinkMode, MAX_GRPC_MESSAGE_BYTES, MAX_INLINE_OUTPUT_TOTAL_BYTES, OutputFile, PROTOCOL_VERSION,
    WhoAmIRequest, execute_event,
};
use crate::stub::{
    StubArtifactKind, StubMetadata, is_stub_eligible_output, read_stub_file, write_stub_atomic,
};
use crate::transport::{CoordinatorChannel, CoordinatorClientTransport};
use crate::worker::codegen_plugin::{
    AssembleIpcBarrier, BarrierDecision, ENV_CGU_IPC_SOCKET, ENV_CGU_MODE, ENV_CGU_SENTINEL,
    ENV_CGU_SHARD, ENV_CGU_SHARD_DIR, IMPORTED_MANIFEST_FILENAME, ShardManifestModule,
    ensure_plugin_built_async, format_imported_manifest, is_nightly_release, is_safe_filename,
    read_plugin_sentinel,
};
use crate::worker::executor::is_plugin_loader_error;
use crate::worker::toolchain::{detect_glibc_version, parse_rustc_vv};

#[derive(Debug)]
pub struct WrapOutput {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

fn error_wrap_output(msg: String, stream_stdio: bool) -> WrapOutput {
    let mut bytes = msg.into_bytes();
    if !bytes.ends_with(b"\n") {
        bytes.push(b'\n');
    }
    if stream_stdio {
        let mut stderr = std::io::stderr().lock();
        let _ = stderr.write_all(&bytes);
        let _ = stderr.flush();
        WrapOutput {
            exit_code: 1,
            stdout: Vec::new(),
            stderr: Vec::new(),
        }
    } else {
        WrapOutput {
            exit_code: 1,
            stdout: Vec::new(),
            stderr: bytes,
        }
    }
}

fn missing_stub_wrap_output(
    missing_stubs: &[(String, PathBuf)],
    dag_store: &DagStore,
    stream_stdio: bool,
) -> WrapOutput {
    let cleanup = crate::client::hydrate::cleanup_stale_stubs(missing_stubs, dag_store);
    error_wrap_output(
        crate::client::hydrate::format_evicted_stubs_error(missing_stubs, &cleanup),
        stream_stdio,
    )
}

enum MaterializeError {
    NotFound(String),
    EnvDepMismatch(EnvDepMismatch),
    ManifestEnvDep(&'static str),
    CanonicalOutPathLeak,
    CanonicalSrcPathLeak,
    Other(anyhow::Error),
}

impl From<anyhow::Error> for MaterializeError {
    fn from(err: anyhow::Error) -> Self {
        Self::Other(err)
    }
}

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

fn start_trace_session(
    config: &Config,
    args: &[String],
    daemon: Option<&DaemonClient>,
) -> Option<TraceSession> {
    let trace_path = config
        .client
        .trace_file
        .as_ref()
        .filter(|p| !p.as_os_str().is_empty())
        .cloned();
    let want_telemetry = config.client.upload_build_telemetry
        && daemon.is_some()
        && !config.client.disable
        && !is_fast_probe(args);
    if trace_path.is_some() || want_telemetry {
        Some(TraceSession::start(trace_path, args))
    } else {
        None
    }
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

fn build_crate_span_wire(
    trace: &TraceSession,
    out: &WrapOutput,
    cwd: &Path,
    client_env: &HashMap<String, String>,
) -> CrateSpanWire {
    let meta = trace.crate_meta();
    let kind = if trace.is_clippy() {
        CrateKindProto::CrateKindClippy
    } else if meta.is_proc_macro {
        CrateKindProto::CrateKindProcMacro
    } else if meta.is_test {
        CrateKindProto::CrateKindTest
    } else if meta.crate_type.as_deref() == Some("bin") {
        CrateKindProto::CrateKindBin
    } else {
        CrateKindProto::CrateKindLib
    } as i32;
    let outcome_enum = if out.exit_code != 0 {
        CrateOutcomeProto::CrateOutcomeCompileError
    } else {
        match trace.outcome() {
            "remote_hit" => CrateOutcomeProto::CrateOutcomeRemoteHit,
            "remote_miss" => CrateOutcomeProto::CrateOutcomeRemoteMiss,
            "sharded" => CrateOutcomeProto::CrateOutcomeSharded,
            _ => CrateOutcomeProto::CrateOutcomeLocalFallback,
        }
    };
    let outcome = outcome_enum as i32;
    let cwd_norm = lexical_normalize(cwd);
    let cwd_str = cwd_norm.to_string_lossy();
    let home_str = client_env.get("HOME").map(String::as_str).unwrap_or("");
    let prefixes = [(cwd_str.as_ref(), "<workspace>"), (home_str, "<home>")];
    let fallback_reason = trace
        .fallback_reason()
        .map(|r| {
            crate::telemetry::scrub_secrets_and_paths(
                r,
                &prefixes,
                crate::telemetry::MAX_REASON_STR_BYTES,
            )
        })
        .unwrap_or_default();
    let stderr_snippet = if out.exit_code != 0 {
        let raw = if !trace.telemetry_stderr().is_empty() {
            trace.telemetry_stderr()
        } else {
            &out.stderr
        };
        let diag = crate::telemetry::extract_diagnostic_stderr(raw);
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
    let target_triple = trace.target_triple().unwrap_or_default();
    let link_mode = trace.link_mode().unwrap_or_default();
    let shadow_proc_macro_count = trace.shadow_proc_macro_count();
    let is_remote_success = matches!(
        outcome_enum,
        CrateOutcomeProto::CrateOutcomeRemoteHit
            | CrateOutcomeProto::CrateOutcomeRemoteMiss
            | CrateOutcomeProto::CrateOutcomeSharded
    );
    let offload_category = if outcome_enum == CrateOutcomeProto::CrateOutcomeCompileError {
        ""
    } else if !is_remote_success {
        "local_fallback"
    } else if link_mode == "client_virtual_sysroot"
        && crate::worker::toolchain::is_darwin_target(target_triple)
    {
        if trace.debuginfo_enabled() {
            "remote_macho_link_dsym"
        } else {
            "remote_macho_link"
        }
    } else if trace.is_clippy() {
        "remote_clippy"
    } else if shadow_proc_macro_count > 0 {
        "shadow_proc_macro"
    } else {
        "pure_rust"
    };

    CrateSpanWire {
        crate_name: meta.crate_name.unwrap_or_else(|| "unknown".to_string()),
        kind,
        outcome,
        start_unix_ms: trace.start_unix_ms(),
        duration_ms: trace.elapsed_ms().max(1),
        orig_compile_ms: trace.orig_compile_ms(),
        orig_worker_speed_score: trace.orig_worker_speed_score(),
        bwob_bytes_avoided: trace.bwob_bytes_avoided(),
        fallback_reason,
        stderr_snippet,
        local_cores,
        target_triple: target_triple.to_string(),
        link_mode: link_mode.to_string(),
        shadow_proc_macro_count,
        offload_category: offload_category.to_string(),
    }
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
    let mut trace = start_trace_session(config, args, None);
    let dag_store = DagStore::new(config.client_dag_dir());
    let is_clippy = rustc_path.file_name().and_then(|n| n.to_str()) == Some("clippy-driver");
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
        None,
        None,
        Some(reason),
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
    let out = if config.client.disable || is_fast_probe(args) {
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

fn should_allow_cgu_sharding(client_cgu_sharding: bool, is_metadata_only: bool) -> bool {
    client_cgu_sharding && !is_metadata_only
}

/// Returns whether Action Cache lookup/writes should be disabled (`ExecuteRequest.no_cache`)
/// for an invocation, enabling caching for `LinkMode::ClientVirtualSysroot` non-`proc-macro`
/// executables when `cache_linked_binaries` is enabled.
fn should_set_no_cache_for_remote_link(
    is_remote_link: bool,
    is_proc_macro_crate: bool,
    selected_link_mode: Option<LinkMode>,
    client_no_cache: bool,
    cache_linked_binaries: bool,
) -> bool {
    if is_remote_link && !is_proc_macro_crate {
        if selected_link_mode == Some(LinkMode::ClientVirtualSysroot) && cache_linked_binaries {
            client_no_cache
        } else {
            true
        }
    } else {
        client_no_cache
    }
}

/// Returns whether remote execution should wait in the extended BwoB remote queue rather than
/// overflowing to local execution (`thin-client` mode or stub hydration above the local threshold).
fn should_prefer_remote_queue(
    bwob_enabled: bool,
    bwob_local_overflow: bool,
    stub_bytes_to_hydrate: u64,
    bwob_max_local_hydrate_bytes: u64,
) -> bool {
    bwob_enabled && (!bwob_local_overflow || stub_bytes_to_hydrate > bwob_max_local_hydrate_bytes)
}

/// Returns whether speculative local hedging is permitted for a remote-eligible invocation.
fn should_allow_speculative_hedge(
    colocated_worker: bool,
    speculative_hedge_delay_ms: u64,
    bwob_enabled: bool,
    bwob_local_overflow: bool,
    stub_bytes_to_hydrate: u64,
    has_direct_externs: bool,
    any_direct_extern_stub: bool,
) -> bool {
    !colocated_worker
        && speculative_hedge_delay_ms > 0
        && stub_bytes_to_hydrate == 0
        && !(bwob_enabled && !bwob_local_overflow)
        && !(bwob_enabled && has_direct_externs)
        && !any_direct_extern_stub
}

/// Returns whether remote execution should omit stub-eligible output blobs (`.rlib`/`.rmeta`),
/// returning `false` when BwoB is disabled, for non-proc-macro remote links, or when `crate_name`
/// matches an entry in `bwob_hydrate_crates`.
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

fn is_split_debuginfo_remote_supported(
    mode: Option<&str>,
    target_triple: &str,
    is_metadata_only: bool,
) -> bool {
    match mode {
        None | Some("off") => true,
        Some("packed" | "unpacked") => is_metadata_only || target_triple.contains("-apple-"),
        Some(_) => false,
    }
}

fn collect_crates_io_hints(
    manifest_dir: Option<&Path>,
    input_manifest: &[InputFile],
    client_env: &HashMap<String, String>,
    max_source_bytes: u64,
    enabled: bool,
) -> Vec<CratesIoHint> {
    if !enabled {
        return Vec::new();
    }
    let Some(mdir) = manifest_dir else {
        return Vec::new();
    };
    let Some(entry) = input_manifest
        .iter()
        .find(|f| f.kind == InputKind::TreeBundle as i32 && f.canonical_path == "src")
    else {
        return Vec::new();
    };
    match detect_crates_io_hint(mdir, &entry.digest, client_env, max_source_bytes) {
        Some(hint) => vec![hint],
        None => Vec::new(),
    }
}

/// Tracks the active sysroot manifest digests across initial setup and reactive retry.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SysrootManifestDigests {
    /// `"sysroot"` on Linux, `"sysroot/sdk"` on Darwin.
    primary: String,
    /// Darwin-only `"sysroot/metadata.json"` digest.
    metadata: Option<String>,
    /// Darwin-only optional `"sysroot/ext"` digest.
    ext: Option<String>,
}

impl SysrootManifestDigests {
    fn from_cached_meta(meta: &CachedBaseSysrootMeta) -> Self {
        Self {
            primary: meta.digest.clone(),
            metadata: meta.metadata_digest.clone(),
            ext: meta.ext_digest.clone(),
        }
    }

    fn from_bundle(bundle: &crate::client::sysroot::BaseSysrootBundle) -> Self {
        Self {
            primary: bundle.digest.clone(),
            metadata: bundle.metadata_digest.clone(),
            ext: bundle.ext_digest.clone(),
        }
    }
}

/// Checks whether a `bin`/`--test`/`proc-macro` linking invocation is eligible for remote linking.
/// - Linux glibc: native `target == host`, `client_glibc.is_some()`, non-musl Linux.
/// - Apple Silicon macOS: native `aarch64-apple-darwin`, NOT `proc-macro`, and either
///   `debuginfo_enabled == false` OR (`split_debuginfo != Some("off")` && `has_darwin_dsymutil_worker`).
fn is_remote_link_target_eligible(
    host_triple: &str,
    target_triple: &str,
    client_glibc: Option<GlibcVersion>,
    is_proc_macro_crate: bool,
    debuginfo_enabled: bool,
    split_debuginfo: Option<&str>,
    has_darwin_dsymutil_worker: bool,
) -> Result<(), &'static str> {
    if crate::worker::toolchain::is_darwin_target(target_triple) {
        if target_triple != "aarch64-apple-darwin" || host_triple != "aarch64-apple-darwin" {
            return Err("ineligible_remote_link_target");
        }
        if is_proc_macro_crate {
            return Err("ineligible_remote_link_target");
        }
        if debuginfo_enabled && (split_debuginfo == Some("off") || !has_darwin_dsymutil_worker) {
            return Err("darwin_debuginfo_local_link");
        }
        return Ok(());
    }
    if target_triple == host_triple
        && client_glibc.is_some()
        && target_triple.contains("linux")
        && !target_triple.contains("musl")
    {
        Ok(())
    } else {
        Err("ineligible_remote_link_target")
    }
}

fn is_native_worker_glibc_compatible(
    client_glibc: Option<GlibcVersion>,
    caps: ClusterCapabilities,
) -> bool {
    let Some(cg) = client_glibc else {
        return false;
    };
    let client_ver = (cg.major, cg.minor);
    caps.has_native_linking_worker
        && caps.min_native_linking_glibc.is_some_and(|w| w <= client_ver)
}

fn should_prepare_base_sysroot(
    is_proc_macro: bool,
    target_triple: &str,
    client_glibc: Option<GlibcVersion>,
    caps: ClusterCapabilities,
    requires_virtual_sysroot: bool,
) -> bool {
    let is_darwin = crate::worker::toolchain::is_darwin_target(target_triple);
    let has_lld = if is_darwin {
        caps.has_darwin_lld_worker
    } else {
        caps.has_sysroot_lld_worker
    };
    if !caps.has_tree_bundle_worker || !has_lld {
        return false;
    }
    if is_darwin {
        return !is_proc_macro;
    }
    client_glibc.is_some()
        && (requires_virtual_sysroot
            || !is_proc_macro
            || !is_native_worker_glibc_compatible(client_glibc, caps))
}

fn select_remote_link_mode(
    is_proc_macro: bool,
    target_triple: &str,
    client_glibc: Option<GlibcVersion>,
    caps: ClusterCapabilities,
    has_base_sysroot: bool,
    requires_virtual_sysroot: bool,
) -> Option<LinkMode> {
    let is_darwin = crate::worker::toolchain::is_darwin_target(target_triple);
    let has_lld = if is_darwin {
        caps.has_darwin_lld_worker
    } else {
        caps.has_sysroot_lld_worker
    };
    let sysroot_compatible = caps.has_tree_bundle_worker && has_lld && has_base_sysroot;
    if is_darwin {
        return (!is_proc_macro && sysroot_compatible).then_some(LinkMode::ClientVirtualSysroot);
    }
    if requires_virtual_sysroot {
        return (client_glibc.is_some() && sysroot_compatible)
            .then_some(LinkMode::ClientVirtualSysroot);
    }
    let native_compatible = is_native_worker_glibc_compatible(client_glibc, caps);
    if is_proc_macro {
        if native_compatible {
            Some(LinkMode::WorkerNativeLibc)
        } else if client_glibc.is_some() && sysroot_compatible {
            Some(LinkMode::ClientVirtualSysroot)
        } else {
            None
        }
    } else if client_glibc.is_some() && sysroot_compatible {
        Some(LinkMode::ClientVirtualSysroot)
    } else if native_compatible {
        Some(LinkMode::WorkerNativeLibc)
    } else {
        None
    }
}

fn should_prepare_base_sysroot_opt(
    is_proc_macro: bool,
    target_triple: &str,
    client_glibc: Option<GlibcVersion>,
    caps: Option<ClusterCapabilities>,
    requires_virtual_sysroot: bool,
) -> bool {
    match caps {
        Some(c) => should_prepare_base_sysroot(
            is_proc_macro,
            target_triple,
            client_glibc,
            c,
            requires_virtual_sysroot,
        ),
        None => {
            if crate::worker::toolchain::is_darwin_target(target_triple) {
                !is_proc_macro
            } else {
                client_glibc.is_some()
            }
        }
    }
}

fn select_remote_link_mode_opt(
    is_proc_macro: bool,
    target_triple: &str,
    client_glibc: Option<GlibcVersion>,
    caps: Option<ClusterCapabilities>,
    has_base_sysroot: bool,
    requires_virtual_sysroot: bool,
) -> Option<LinkMode> {
    match caps {
        Some(c) => select_remote_link_mode(
            is_proc_macro,
            target_triple,
            client_glibc,
            c,
            has_base_sysroot,
            requires_virtual_sysroot,
        ),
        None => {
            let is_darwin = crate::worker::toolchain::is_darwin_target(target_triple);
            if has_base_sysroot && (is_darwin || client_glibc.is_some()) && (!is_darwin || !is_proc_macro) {
                Some(LinkMode::ClientVirtualSysroot)
            } else if !is_darwin && !requires_virtual_sysroot && client_glibc.is_some() {
                Some(LinkMode::WorkerNativeLibc)
            } else {
                None
            }
        }
    }
}

fn build_proactive_external_lib_requests(
    cli_libs: &[NativeLibSpec],
    dag_libs: &[NativeLibSpec],
) -> Vec<ExternalLibRequest> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for spec in cli_libs.iter().chain(dag_libs.iter()) {
        let kind = match spec.kind {
            NativeLibKind::Dylib => ExternalLibKind::Dylib,
            NativeLibKind::Static => ExternalLibKind::Static,
            NativeLibKind::Framework => ExternalLibKind::Framework,
        };
        let req = ExternalLibRequest {
            kind,
            name: spec.name.clone(),
            verbatim: spec.verbatim,
        };
        if seen.insert(req.clone()) {
            out.push(req);
        }
    }
    out
}

fn compute_needs_external_sysroot(
    classified: &ClassifiedRemote,
    proactive_libs: &[ExternalLibRequest],
    target_triple: &str,
) -> (bool, bool) {
    let proc_macro_has_external_dylib = classified.is_proc_macro_crate
        && proactive_libs.iter().any(|l| match l.kind {
            ExternalLibKind::Dylib => {
                l.verbatim || !is_standard_os_runtime_lib_for_target(&l.name, target_triple)
            }
            ExternalLibKind::Framework => true,
            ExternalLibKind::Static | ExternalLibKind::AnyHint => false,
        });
    let needs_external = classified.requires_external_native_linking
        || proactive_libs.iter().any(|l| match l.kind {
            ExternalLibKind::Dylib => {
                l.verbatim || !is_standard_os_runtime_lib_for_target(&l.name, target_triple)
            }
            ExternalLibKind::Static => {
                let filename = if l.verbatim {
                    l.name.clone()
                } else {
                    format!("lib{}.a", l.name)
                };
                !classified
                    .native_search_dirs
                    .iter()
                    .any(|d| d.path.join(&filename).is_file())
            }
            ExternalLibKind::Framework => {
                !crate::worker::toolchain::is_darwin_target(target_triple)
                    || !classified.external_framework_search_dirs.is_empty()
            }
            ExternalLibKind::AnyHint => true,
        });
    (needs_external, proc_macro_has_external_dylib)
}

/// Returns `true` if any local non-stub `.so` dependency in `resolved_deps.files`
/// links a non-OS-runtime `DT_NEEDED` library (e.g. `libsqlite3.so.0` or a local
/// `TempDir` `.so`). Such proc-macro `.so`s cannot be `dlopen`ed on remote workers
/// (and `rustc 1.99+` collapses the OS `dlopen` failure into `E0463: can't find crate`),
/// so downstream crates depending on them must fall back locally cleanly.
fn has_non_portable_local_so_dep(files: &[crate::client::dag::ResolvedDepFile]) -> bool {
    for dep in files {
        if !dep.is_so || dep.is_stub {
            continue;
        }
        let Ok(bytes) = fs::read(&dep.local_path) else {
            continue;
        };
        if !crate::elf::is_elf_bytes(&bytes) {
            continue;
        }
        match crate::elf::check_native_elf_dt_needed(&bytes) {
            Ok(disallowed) if !disallowed.is_empty() => {
                tracing::debug!(
                    path = %dep.local_path.display(),
                    disallowed = ?disallowed,
                    "local proc-macro .so links non-OS-runtime DT_NEEDED; falling back locally"
                );
                return true;
            }
            Ok(_) => {}
            Err(err) => {
                tracing::debug!(
                    path = %dep.local_path.display(),
                    error = %err,
                    "failed checking DT_NEEDED on local .so; falling back locally"
                );
                return true;
            }
        }
    }
    false
}

fn missing_lib_token_to_request(token: &str) -> ExternalLibRequest {
    if let Some(name) = token.strip_prefix("framework:").filter(|s| !s.is_empty()) {
        ExternalLibRequest {
            kind: ExternalLibKind::Framework,
            name: name.to_string(),
            verbatim: false,
        }
    } else if let Some(v) = token.strip_prefix(':') {
        ExternalLibRequest {
            kind: ExternalLibKind::AnyHint,
            name: v.to_string(),
            verbatim: true,
        }
    } else {
        ExternalLibRequest {
            kind: ExternalLibKind::AnyHint,
            name: token.to_string(),
            verbatim: false,
        }
    }
}

fn merge_reactive_lib_requests(
    effective_libs: &mut Vec<ExternalLibRequest>,
    missing_tokens: &[String],
) -> bool {
    let mut added_any = false;
    for token in missing_tokens {
        let req = missing_lib_token_to_request(token);
        if !effective_libs.contains(&req) {
            effective_libs.push(req);
            added_any = true;
        }
    }
    added_any
}

/// Upserts either Linux single-mount `"sysroot"` (when `digests.metadata.is_none()`)
/// or Darwin two-mount `"sysroot/sdk"` + `"sysroot/metadata.json"` + optional `"sysroot/ext"`
/// into `input_manifest`, removing any stale conflicting entries and keeping `input_manifest`
/// sorted by `canonical_path`.
fn upsert_sysroot_manifest_entries(
    input_manifest: &mut Vec<InputFile>,
    digests: &SysrootManifestDigests,
) {
    input_manifest.retain(|e| {
        !matches!(
            e.canonical_path.as_str(),
            "sysroot" | "sysroot/sdk" | "sysroot/metadata.json" | "sysroot/ext"
        )
    });
    if let Some(meta_digest) = &digests.metadata {
        input_manifest.push(InputFile {
            canonical_path: "sysroot/sdk".to_string(),
            kind: InputKind::TreeBundle as i32,
            is_executable: false,
            digest: digests.primary.clone(),
            symlink_target: String::new(),
        });
        input_manifest.push(InputFile {
            canonical_path: "sysroot/metadata.json".to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: meta_digest.clone(),
            symlink_target: String::new(),
        });
        if let Some(ext_digest) = &digests.ext {
            input_manifest.push(InputFile {
                canonical_path: "sysroot/ext".to_string(),
                kind: InputKind::TreeBundle as i32,
                is_executable: false,
                digest: ext_digest.clone(),
                symlink_target: String::new(),
            });
        }
    } else {
        input_manifest.push(InputFile {
            canonical_path: "sysroot".to_string(),
            kind: InputKind::TreeBundle as i32,
            is_executable: false,
            digest: digests.primary.clone(),
            symlink_target: String::new(),
        });
    }
    input_manifest.sort_by(|a, b| a.canonical_path.cmp(&b.canonical_path));
}

fn insert_sysroot_bundle_blobs(
    blobs: &mut HashMap<String, Vec<u8>>,
    bundle: crate::client::sysroot::BaseSysrootBundle,
) {
    blobs.insert(bundle.digest, bundle.bytes);
    if let (Some(md), Some(mb)) = (bundle.metadata_digest, bundle.metadata_bytes) {
        blobs.insert(md, mb);
    }
    if let (Some(ed), Some(eb)) = (bundle.ext_digest, bundle.ext_bytes) {
        blobs.insert(ed, eb);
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
    suppress_emitted_metadata_path: Option<&str>,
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
        suppress_emitted_metadata_path,
        crate_time_key,
        trace.as_ref().map(|_| &mut captured_telemetry_stderr),
        local_reason,
        host_build_recipe,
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
    suppress_emitted_metadata_path: Option<&str>,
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
        && let Some(dc) = daemon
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
                    suppress_emitted_metadata_path,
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
                    suppress_emitted_metadata_path,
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
            suppress_emitted_metadata_path,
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
        suppress_emitted_metadata_path,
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
    let mut trace = start_trace_session(config, args, daemon);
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
            if let Some(t) = trace.take() {
                if config.client.upload_build_telemetry
                    && !config.client.disable
                    && !is_fast_probe(args)
                    && let Some(dc) = daemon
                {
                    let span = build_crate_span_wire(&t, &out, cwd, client_env);
                    let build_id = client_env
                        .get("SHARDC_BUILD_ID")
                        .filter(|s| !s.is_empty())
                        .cloned();
                    let source = if client_env.get("GITHUB_ACTIONS").map(String::as_str)
                        == Some("true")
                    {
                        BuildSourceProto::BuildSourceGithubActions as i32
                    } else {
                        BuildSourceProto::BuildSourceLaptop as i32
                    };
                    let _ = tokio::time::timeout(
                        Duration::from_millis(100),
                        dc.record_crate_span(
                            build_id,
                            config.client.coordinator_url.clone(),
                            lexical_normalize(cwd),
                            source,
                            span,
                        ),
                    )
                    .await;
                }
                t.finish_and_write(out.exit_code);
            }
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
    let is_clippy = rustc_path.file_name().and_then(|n| n.to_str()) == Some("clippy-driver");
    if let Some(t) = trace.as_mut() {
        t.set_is_clippy(is_clippy);
    }

    if config.client.disable || is_fast_probe(args) {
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
            None,
            None,
            Some(local_reason),
            None,
        )
        .await;
        if let (Some(t), Some(started)) = (trace.as_mut(), exec_started) {
            t.add_local_exec_ms(started.elapsed().as_millis() as u64);
        }
        return res;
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

    let bwob_enabled = config.resolved_bwob(false);

    let classify_started = trace.is_some().then(Instant::now);
    let classification = classify_driver_args_for_host(
        args,
        cwd,
        manifest_dir,
        out_dir_env,
        cargo_target_dir_env,
        &config.client.exclude_crates,
        cfg!(all(target_os = "macos", target_arch = "aarch64"))
            .then_some("aarch64-apple-darwin"),
        is_clippy,
    );
    if let (Some(t), Some(started)) = (trace.as_mut(), classify_started) {
        t.set_classify_ms(started.elapsed().as_millis() as u64);
    }

    let (classified, mut shardable_fallback, fallback_dag_ctx, is_remote_link) = match classification {
        Classification::RemoteEligible(c) => {
            let dag_ctx = dag_context_from_classified(&c);
            (c, None, dag_ctx, false)
        }
        Classification::RemoteLinkable {
            remote,
            shardable_fallback,
            dag_ctx,
        } => {
            let want_remote_link = match remote.remote_link_kind {
                RemoteLinkKind::ProcMacro => true,
                RemoteLinkKind::Bin | RemoteLinkKind::Test => bwob_enabled,
                RemoteLinkKind::None => false,
            };
            if !want_remote_link {
                let (fallback_arg, reason) = if remote.crate_time_kind == CrateTimeKind::Test
                    && let Some(key) =
                        detect_direct_manifest_env_macro_key(manifest_dir, &remote.input_rs_abs)
                {
                    tracing::debug!(
                        key,
                        "test crate uses compile-time manifest path env macro with remote linking disabled; falling back to unsharded local rustc"
                    );
                    (None, format!("test_manifest_env_dep:{key}"))
                } else {
                    (shardable_fallback, "remote_link_disabled".to_string())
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
                    None,
                    Some(&reason),
                    None,
                    trace.as_mut(),
                )
                .await;
            }
            (remote, shardable_fallback, dag_ctx, true)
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
                None,
                Some("shardable_local_link"),
                None,
                trace.as_mut(),
            )
            .await;
        }
        Classification::LocalOnly { reason, dag_ctx } => {
            tracing::debug!(reason, "rustc invocation classified as local-only");
            if let Some(t) = trace.as_mut() {
                t.set_outcome("local_only", Some(reason.to_string()));
            }
            return run_shardable_or_local_fallback(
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
                None,
                Some(reason),
                None,
                trace.as_mut(),
            )
            .await;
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
                None,
                Some(&reason),
                None,
                trace.as_mut(),
            )
            .await;
        }
    }

    let (toolchain, daemon_glibc) = if let Some(dc) = daemon {
        match dc.probe_driver(rustc_path, cwd, client_env).await {
            Ok((Some(tc), glibc)) => (
                ProbedToolchain {
                    release: tc.release,
                    commit_hash: tc.commit_hash,
                    commit_date: tc.commit_date,
                    host_triple: tc.host_triple,
                    llvm_version: tc.llvm_version,
                    sysroot_rustc: Some(tc.sysroot_rustc),
                },
                Some(glibc),
            ),
            Ok((None, _)) => {
                if let Some(t) = trace.as_mut() {
                    t.set_fallback("probe_driver_unsupported");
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
                    None,
                    Some("probe_driver_unsupported"),
                    None,
                    trace.as_mut(),
                )
                .await;
            }
            Err(err) => {
                tracing::debug!(error = %err, "daemon ProbeDriver failed; falling back to local probe");
                let Some(tc) =
                    verify_driver_and_probe(rustc_path, cwd, client_env, inherit_os_env).await
                else {
                    if let Some(t) = trace.as_mut() {
                        t.set_fallback("probe_driver_failed");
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
                        None,
                        Some("probe_driver_failed"),
                        None,
                        trace.as_mut(),
                    )
                    .await;
                };
                (tc, None)
            }
        }
    } else {
        let Some(tc) = verify_driver_and_probe(rustc_path, cwd, client_env, inherit_os_env).await
        else {
            if let Some(t) = trace.as_mut() {
                t.set_fallback("probe_driver_failed");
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
                None,
                Some("probe_driver_failed"),
                None,
                trace.as_mut(),
            )
            .await;
        };
        (tc, None)
    };

    if let Some(t) = trace.as_mut() {
        t.set_target_triple_if_missing(&toolchain.host_triple);
    }

    let target_triple = classified
        .target_triple
        .clone()
        .unwrap_or_else(|| toolchain.host_triple.clone());

    let host_build_recipe: Option<BuildRecipe> = if target_triple == toolchain.host_triple
        && !is_test_crate
        && !is_clippy
        && (!toolchain.host_triple.contains("linux")
            || std::env::var_os("SHARDC_ENABLE_SHADOW_RECIPES").is_some())
    {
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
            },
        );
        let normalized_env: Vec<(String, String)> = env_res
            .env_vars
            .into_iter()
            .map(|ev| (ev.key, ev.value))
            .collect();
        let mut direct_externs = Vec::with_capacity(classified.direct_externs.len());
        let mut all_externs_ok = true;
        for ext in &classified.direct_externs {
            let Some(filename) = ext.path.file_name().and_then(|n| n.to_str()) else {
                all_externs_ok = false;
                break;
            };
            let Ok(info) = crate::client::cache::inspect_dep_file_uncached(&ext.path) else {
                all_externs_ok = false;
                break;
            };
            direct_externs.push(RecipeExtern {
                arg_idx: ext.arg_idx,
                attached_eq: ext.attached_eq,
                prefix_with_eq: ext.prefix_with_eq.clone(),
                filename: filename.to_string(),
                digest: info.digest,
                artifact_kind: ArtifactKind::from_path(&ext.path),
            });
        }
        if all_externs_ok {
            Some(BuildRecipe {
                version: BUILD_RECIPE_VERSION,
                crate_name: classified.crate_name.clone().unwrap_or_default(),
                is_proc_macro: classified.is_proc_macro_crate,
                host_triple: toolchain.host_triple.clone(),
                target_triple: target_triple.clone(),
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
                has_untracked_externs: fallback_dag_ctx.has_untracked_externs,
                has_native_search_dirs: !classified.native_search_dirs.is_empty()
                    || !classified.external_native_search_dirs.is_empty()
                    || !classified.external_framework_search_dirs.is_empty(),
            })
        } else {
            None
        }
    } else {
        None
    };

    if !is_split_debuginfo_remote_supported(
        classified.split_debuginfo.as_deref(),
        &target_triple,
        classified.is_metadata_only,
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
    let has_darwin_dsymutil_worker =
        daemon_caps.map_or(daemon.is_none(), |c| c.has_darwin_dsymutil_worker);
    if is_remote_link
        && let Err(reason) = is_remote_link_target_eligible(
            &toolchain.host_triple,
            &target_triple,
            client_glibc,
            classified.is_proc_macro_crate,
            classified.debuginfo_enabled,
            classified.split_debuginfo.as_deref(),
            has_darwin_dsymutil_worker,
        )
    {
        tracing::debug!(
            host_triple = %toolchain.host_triple,
            %target_triple,
            ?client_glibc,
            is_proc_macro = classified.is_proc_macro_crate,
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
            None,
            Some(reason),
            host_build_recipe.as_ref(),
            trace.as_mut(),
        )
        .await;
    }

    let min_macos_version_override: Option<String> =
        if crate::worker::toolchain::is_darwin_target(&target_triple) {
            client_env
                .get("MACOSX_DEPLOYMENT_TARGET")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        } else {
            None
        };

    let prefer_rmeta = !is_remote_link;
    let resolved_deps_opt = if let Some(dc) = daemon {
        dag_store
            .resolve_transitive_closure_with_daemon_mode(
                &classified.direct_externs,
                &classified.dep_search_dirs,
                dc,
                prefer_rmeta,
            )
            .await
    } else {
        dag_store.resolve_transitive_closure_with_mode(
            &classified.direct_externs,
            &classified.dep_search_dirs,
            prefer_rmeta,
        )
    };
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

    if resolved_deps.has_dylib_inputs
        && (!is_remote_link
            || (crate::worker::toolchain::is_darwin_target(&target_triple)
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
                is_remote_link && crate::worker::toolchain::is_darwin_target(&target_triple),
                is_remote_link
                    && crate::worker::toolchain::is_darwin_target(&target_triple)
                    && classified.debuginfo_enabled,
                is_clippy,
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
        .is_some_and(|c| real_manifest_mount_eligible && c.has_manifest_dir_mount_worker);
    let daemon_can_mount_real_manifest_any_crate = daemon_caps
        .is_some_and(|c| real_manifest_mount_any_crate_eligible && c.has_manifest_dir_mount_worker);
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
            None,
            Some(&reason),
            host_build_recipe.as_ref(),
            trace.as_mut(),
        )
        .await;
    }

    let (base_sysroot_meta, selected_link_mode) = if is_remote_link
        && let Some(dc) = daemon
    {
        let sysroot_meta = if should_prepare_base_sysroot_opt(
            classified.is_proc_macro_crate,
            &target_triple,
            client_glibc,
            daemon_caps,
            needs_external_sysroot,
        ) {
            if needs_external_sysroot {
                match dc
                    .build_augmented_sysroot_with_options(
                        &target_triple,
                        classified.external_native_search_dirs.clone(),
                        classified.external_framework_search_dirs.clone(),
                        in_target_native_dirs.clone(),
                        proactive_libs.clone(),
                        !classified.is_proc_macro_crate,
                        config.client.bwob_max_external_static_bytes,
                        min_macos_version_override.clone(),
                    )
                    .await
                {
                    Ok(Ok(meta)) => Some(meta),
                    Ok(Err(reason)) => {
                        tracing::debug!(
                            %reason,
                            "daemon build_augmented_sysroot failed; falling back"
                        );
                        None
                    }
                    Err(err) => {
                        tracing::debug!(
                            error = %err,
                            "daemon build_augmented_sysroot RPC failed; falling back"
                        );
                        None
                    }
                }
            } else {
                dc.get_base_sysroot_with_options(
                    &target_triple,
                    min_macos_version_override.clone(),
                )
                .await
                .ok()
                .flatten()
            }
        } else {
            None
        };
        let selected = select_remote_link_mode_opt(
            classified.is_proc_macro_crate,
            &target_triple,
            client_glibc,
            daemon_caps,
            sysroot_meta.is_some(),
            needs_external_sysroot,
        );
        let Some(mode) = selected else {
            tracing::debug!(
                is_proc_macro = classified.is_proc_macro_crate,
                needs_external_sysroot,
                caps = ?daemon_caps,
                has_base_sysroot = sysroot_meta.is_some(),
                "cluster has no compatible remote link worker for target; falling back"
            );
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
                None,
                Some("no_compatible_link_worker"),
                host_build_recipe.as_ref(),
                trace.as_mut(),
            )
            .await;
        };
        (sysroot_meta, Some(mode))
    } else {
        (None, None)
    };

    let mut base_normalized_args = classified.normalized_args.clone();
    for ext in &classified.direct_externs {
        let Some(canon_path) = resolved_deps.direct_extern_canonical.get(&ext.path) else {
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
                None,
                Some("missing_direct_extern_canonical"),
                host_build_recipe.as_ref(),
                trace.as_mut(),
            )
            .await;
        };
        base_normalized_args[ext.arg_idx] = if ext.attached_eq {
            format!("--extern={}{}", ext.prefix_with_eq, canon_path)
        } else {
            format!("{}{}", ext.prefix_with_eq, canon_path)
        };
    }

    let extra_dep_args: Vec<String> = if !resolved_deps.extra_dep_dirs.is_empty() {
        let mut extra_args = Vec::with_capacity(resolved_deps.extra_dep_dirs.len() * 2);
        for dir in &resolved_deps.extra_dep_dirs {
            extra_args.push("-L".to_string());
            extra_args.push(format!("dependency={CANONICAL_PREFIX}/deps/{}", dir.idx));
        }
        extra_args
    } else {
        Vec::new()
    };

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
    let mut preserve_manifest_env_paths = daemon.is_some()
        && ((daemon_can_mount_real_manifest && proactive_manifest_env_key.is_some())
            || (daemon_can_mount_real_manifest_any_crate && learned_manifest_env));
    let daemon_has_ws_layout_worker =
        daemon_caps.is_some_and(|c| c.has_workspace_layout_worker);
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
            canonical_manifest_dir: initial_canon_mdir.as_deref(),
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

    let crate_time_key: Option<String> = classified.crate_name.as_deref().map(|name| {
        crate_time_key(
            name,
            classified.crate_time_kind,
            &classified.opt_level,
            &target_triple,
            classified.is_metadata_only,
        )
    });

    let allow_cgu_sharding = (!is_remote_link
        || (selected_link_mode == Some(LinkMode::ClientVirtualSysroot)
            && !classified.is_proc_macro_crate
            && (!crate::worker::toolchain::is_darwin_target(&target_triple)
                || !classified.debuginfo_enabled)))
        && should_allow_cgu_sharding(config.client.cgu_sharding, classified.is_metadata_only);
    let force_darwin_packed_split_debuginfo = is_remote_link
        && crate::worker::toolchain::is_darwin_target(&target_triple)
        && classified.debuginfo_enabled;

    let rustup_toolchain_hint = client_env
        .get("RUSTUP_TOOLCHAIN")
        .filter(|s| !s.is_empty())
        .cloned();

    let mut dep_dirs: Vec<(usize, PathBuf)> = classified
        .dep_search_dirs
        .iter()
        .map(|d| (d.idx, d.path.clone()))
        .collect();
    dep_dirs.extend(
        resolved_deps
            .extra_dep_dirs
            .iter()
            .map(|d| (d.idx, d.path.clone())),
    );
    let native_dirs: Vec<(usize, PathBuf)> = classified
        .native_search_dirs
        .iter()
        .map(|d| (d.idx, d.path.clone()))
        .collect();

    let is_proc_macro_crate = classified.is_proc_macro_crate;
    let omit_output_blobs = should_omit_output_blobs(
        bwob_enabled,
        is_remote_link,
        is_proc_macro_crate,
        classified.crate_name.as_deref(),
        &config.client.bwob_hydrate_crates,
    );
    let no_cache = should_set_no_cache_for_remote_link(
        is_remote_link,
        is_proc_macro_crate,
        selected_link_mode,
        config.client.no_cache,
        config.client.cache_linked_binaries,
    );
    let link_mode = match selected_link_mode {
        Some(mode) => mode as i32,
        None if is_remote_link => LinkMode::WorkerNativeLibc as i32,
        None => LinkMode::None as i32,
    };
    if let Some(t) = trace.as_mut() {
        let mode_str = match selected_link_mode {
            Some(LinkMode::WorkerNativeLibc) => Some("worker_native_libc"),
            Some(LinkMode::ClientVirtualSysroot) => Some("client_virtual_sysroot"),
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
        bwob_enabled,
        config.client.bwob_local_overflow,
        stub_bytes_to_hydrate,
        config.client.bwob_max_local_hydrate_bytes,
    );

    if let Some(dc) = daemon {
        enum AttemptOutcome {
            Completed(WrapOutput),
            RetryWithoutTreeBundles,
            Fallback {
                missing_native_libs: Vec<String>,
                missing_env_keys: Vec<String>,
                manifest_env_key: Option<&'static str>,
                disable_shardable_fallback: bool,
                canonical_src_path_leak: bool,
                reason: Option<String>,
                user_notice: Option<String>,
            },
        }

        let mut final_pipelined_emitted: Option<EmittedPipelinedMetadata> = None;
        let mut disable_shardable_fallback = false;
        let mut fallback_reason: Option<String> = None;
        let mut current_env_ws_rel = initial_ws_rel;

        for bundle_attempt in 0..2 {
            let use_bundles_this_attempt =
                daemon_caps.is_none_or(|c| c.has_tree_bundle_worker) && bundle_attempt == 0;
            let collect_started = trace.is_some().then(Instant::now);
            let collected_opt = collect_cargo_inputs_with_daemon_options(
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
            let Some(mut collected) = collected_opt else {
                tracing::debug!("input collection failed or exceeded budget; falling back to local rustc");
                let reason = "input_collection_failed".to_string();
                if let Some(t) = trace.as_mut() {
                    t.set_fallback(reason.clone());
                }
                fallback_reason = Some(reason);
                break;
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
                    && daemon_caps.is_some_and(|c| c.supports_crates_io_fetch),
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
                        canonical_manifest_dir: canon_mdir.as_deref(),
                    },
                    clippy_env_options,
                );
                normalized_env = updated.env_vars;
                uses_canonical_path_env_macro = updated.uses_canonical_path_env_macro;
                current_env_ws_rel = ws_rel.clone();
            }

            let remap_args = portable_canonical_remap_args(
                manifest_dir,
                classified.input_rs_is_relative,
                is_workspace_crate,
                &collected.client_src_root,
                cwd,
                ws_rel.is_some(),
                out_dir_env.is_some(),
            );
            let normalized_args = finalize_remote_normalized_args(
                base_normalized_args.clone(),
                classified.input_rs_arg_idx,
                &collected.rel_rs_canonical,
                ws_rel.as_deref(),
                &remap_args,
                &extra_dep_args,
                force_darwin_packed_split_debuginfo,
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
            };

            let mut mapping = PathMapping {
                src_root: collected.client_src_root,
                out_dir_root: out_dir_env_norm.clone(),
                emit_root: classified.client_out_dir.clone(),
                dep_dirs: dep_dirs.clone(),
                native_dirs: native_dirs.clone(),
                canonical_manifest_dir: canonical_manifest_dir_for_ws_rel(ws_rel.as_deref()),
                canonical_ws_root: ws_rel.as_ref().map(|_| lexical_normalize(cwd)),
                clippy_conf_root: clippy_conf_root.clone(),
                synthetic_clippy_conf_dir: canonical_clippy_conf_dir.map(str::to_string),
            };

            const MAX_REACTIVE_ENV_RETRIES: u8 = 2;
            let mut reactive_retry_count: u8 = 0;
            let mut env_retry_count: u8 = 0;
            let mut manifest_retry_done = false;
            let mut effective_libs = proactive_libs.clone();
            let mut current_sysroot_digests =
                base_sysroot_meta.as_ref().map(SysrootManifestDigests::from_cached_meta);
            let mut pipelined_emitted: Option<EmittedPipelinedMetadata> = None;

            let attempt_outcome = 'reactive: loop {
                let reject_manifest_path_env_dep = !preserve_manifest_env_paths
                    && (is_test_crate || daemon_can_mount_real_manifest);
                let defer_pipelined_metadata =
                    !preserve_manifest_env_paths && uses_canonical_path_env_macro;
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
                        bwob_enabled,
                        config.client.bwob_local_overflow,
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
                    let mut remote_fut = Box::pin(dc.execute_remote_streaming(
                        &config.client.coordinator_url,
                        &req,
                        &collected.blob_paths,
                        &collected.tree_bundle_specs,
                        &collected.stub_input_paths,
                        config.client.colocated_worker,
                        crate_time_key.as_deref(),
                        Some(stream_tx),
                        Some(&mapping.emit_root),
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
                                            && !defer_pipelined_metadata
                                            && let Some(emitted) = handle_pipelined_metadata(
                                                delivery,
                                                &mapping,
                                                &dag_store,
                                                &resolved_deps.direct_dep_entries,
                                                &dag_native_libs,
                                                host_build_recipe.as_ref(),
                                                shadow_taint_record.as_ref(),
                                                stream_stdio,
                                            )
                                        {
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
                                    req.omit_output_blobs,
                                    is_proc_macro_crate,
                                    is_test_crate,
                                    reject_manifest_path_env_dep,
                                    !preserve_manifest_env_paths,
                                    host_build_recipe.as_ref(),
                                    shadow_taint_record.as_ref(),
                                    resolved_deps.has_shadow_tainted_inputs,
                                    &shadow_so_to_macos,
                                    shadow_worker_host.as_deref(),
                                    trace.as_mut(),
                                ) {
                                    FinalizeRemoteOutcome::Completed(out) => {
                                        if let Some(tx) = hedge_cancel_tx.take() {
                                            let _ = tx.send(());
                                        }
                                        if !hedge_done {
                                            let _ = (&mut hedge_fut).await;
                                        }
                                        break AttemptOutcome::Completed(out);
                                    }
                                    FinalizeRemoteOutcome::RetryWithoutTreeBundles
                                        if use_bundles_this_attempt
                                            && selected_link_mode != Some(LinkMode::ClientVirtualSysroot)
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
                                                reason,
                                                user_notice,
                                            } => (
                                                missing_native_libs,
                                                missing_env_keys,
                                                manifest_env_key,
                                                disable_shardable_fallback,
                                                canonical_src_path_leak,
                                                reason,
                                                user_notice,
                                            ),
                                            FinalizeRemoteOutcome::Completed(_) => unreachable!(),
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
                                                            if let Some(notice) =
                                                                outcome_user_notice.take()
                                                            {
                                                                eprintln!("shardc: {notice}");
                                                            }
                                                            break AttemptOutcome::Completed(out);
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
                                                break AttemptOutcome::Completed(out);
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
                    let mut remote_fut = Box::pin(dc.execute_remote_streaming(
                        &config.client.coordinator_url,
                        &req,
                        &collected.blob_paths,
                        &collected.tree_bundle_specs,
                        &collected.stub_input_paths,
                        config.client.colocated_worker,
                        crate_time_key.as_deref(),
                        Some(stream_tx),
                        Some(&mapping.emit_root),
                    ));
                    loop {
                        tokio::select! {
                            biased;
                            msg = stream_rx.recv(), if !stream_closed => {
                                match msg {
                                    Some(ExecuteRemoteStreamEvent::SlowSpillover) => {}
                                    Some(ExecuteRemoteStreamEvent::PipelinedMetadata(delivery)) => {
                                        if pipelined_emitted.is_none()
                                            && !defer_pipelined_metadata
                                            && let Some(emitted) = handle_pipelined_metadata(
                                                delivery,
                                                &mapping,
                                                &dag_store,
                                                &resolved_deps.direct_dep_entries,
                                                &dag_native_libs,
                                                host_build_recipe.as_ref(),
                                                shadow_taint_record.as_ref(),
                                                stream_stdio,
                                            )
                                        {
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
                                    req.omit_output_blobs,
                                    is_proc_macro_crate,
                                    is_test_crate,
                                    reject_manifest_path_env_dep,
                                    !preserve_manifest_env_paths,
                                    host_build_recipe.as_ref(),
                                    shadow_taint_record.as_ref(),
                                    resolved_deps.has_shadow_tainted_inputs,
                                    &shadow_so_to_macos,
                                    shadow_worker_host.as_deref(),
                                    trace.as_mut(),
                                ) {
                                    FinalizeRemoteOutcome::Completed(out) => {
                                        break AttemptOutcome::Completed(out);
                                    }
                                    FinalizeRemoteOutcome::RetryWithoutTreeBundles
                                        if use_bundles_this_attempt
                                            && selected_link_mode != Some(LinkMode::ClientVirtualSysroot)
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
                                        reason,
                                        user_notice,
                                    } => {
                                        break AttemptOutcome::Fallback {
                                            missing_native_libs,
                                            missing_env_keys,
                                            manifest_env_key,
                                            disable_shardable_fallback,
                                            canonical_src_path_leak,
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
                    AttemptOutcome::Completed(out) => {
                        break 'reactive AttemptOutcome::Completed(out);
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
                                    canonical_manifest_dir: None,
                                },
                                clippy_env_options,
                            );
                            normalized_env = updated.env_vars;
                            uses_canonical_path_env_macro = updated.uses_canonical_path_env_macro;
                            req.normalized_env = normalized_env.clone();
                            let remap_args = portable_canonical_remap_args(
                                manifest_dir,
                                classified.input_rs_is_relative,
                                is_workspace_crate,
                                &mapping.src_root,
                                cwd,
                                false,
                                out_dir_env.is_some(),
                            );
                            req.normalized_args = finalize_remote_normalized_args(
                                base_normalized_args.clone(),
                                classified.input_rs_arg_idx,
                                &collected.rel_rs_canonical,
                                None,
                                &remap_args,
                                &extra_dep_args,
                                force_darwin_packed_split_debuginfo,
                            );
                            mapping.canonical_manifest_dir = None;
                            mapping.canonical_ws_root = None;
                            continue 'reactive;
                        }
                        break 'reactive AttemptOutcome::Fallback {
                            missing_native_libs,
                            missing_env_keys,
                            manifest_env_key: Some(key),
                            disable_shardable_fallback: true,
                            canonical_src_path_leak: false,
                            reason,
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
                                    canonical_manifest_dir: None,
                                },
                                clippy_env_options,
                            );
                            normalized_env = updated.env_vars;
                            uses_canonical_path_env_macro = updated.uses_canonical_path_env_macro;
                            req.normalized_env = normalized_env.clone();
                            let remap_args = portable_canonical_remap_args(
                                manifest_dir,
                                classified.input_rs_is_relative,
                                is_workspace_crate,
                                &mapping.src_root,
                                cwd,
                                false,
                                out_dir_env.is_some(),
                            );
                            req.normalized_args = finalize_remote_normalized_args(
                                base_normalized_args.clone(),
                                classified.input_rs_arg_idx,
                                &collected.rel_rs_canonical,
                                None,
                                &remap_args,
                                &extra_dep_args,
                                force_darwin_packed_split_debuginfo,
                            );
                            mapping.canonical_manifest_dir = None;
                            mapping.canonical_ws_root = None;
                            continue 'reactive;
                        }
                        break 'reactive AttemptOutcome::Fallback {
                            missing_native_libs,
                            missing_env_keys,
                            manifest_env_key: None,
                            disable_shardable_fallback: true,
                            canonical_src_path_leak: false,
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
                        reason,
                        user_notice,
                    } => {
                        break 'reactive AttemptOutcome::Fallback {
                            missing_native_libs,
                            missing_env_keys,
                            manifest_env_key: None,
                            disable_shardable_fallback: true,
                            canonical_src_path_leak: false,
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
                                        canonical_manifest_dir: canon_mdir.as_deref(),
                                    },
                                    clippy_env_options,
                                );
                                if updated.env_vars != req.normalized_env {
                                    normalized_env = updated.env_vars;
                                    uses_canonical_path_env_macro =
                                        updated.uses_canonical_path_env_macro;
                                    req.normalized_env = normalized_env.clone();
                                    env_retry_count += 1;
                                    continue 'reactive;
                                }
                            }
                        }
                        if selected_link_mode == Some(LinkMode::ClientVirtualSysroot)
                            && !missing_native_libs.is_empty()
                            && reactive_retry_count == 0
                            && merge_reactive_lib_requests(&mut effective_libs, &missing_native_libs)
                        {
                            match dc
                                .build_augmented_sysroot_with_options(
                                    &target_triple,
                                    classified.external_native_search_dirs.clone(),
                                    classified.external_framework_search_dirs.clone(),
                                    in_target_native_dirs.clone(),
                                    effective_libs.clone(),
                                    !classified.is_proc_macro_crate,
                                    config.client.bwob_max_external_static_bytes,
                                    min_macos_version_override.clone(),
                                )
                                .await
                            {
                                Ok(Ok(new_meta)) => {
                                    let new_digests =
                                        SysrootManifestDigests::from_cached_meta(&new_meta);
                                    if current_sysroot_digests.as_ref() != Some(&new_digests) {
                                        upsert_sysroot_manifest_entries(
                                            &mut req.input_manifest,
                                            &new_digests,
                                        );
                                        current_sysroot_digests = Some(new_digests);
                                        reactive_retry_count = 1;
                                        continue 'reactive;
                                    }
                                    tracing::debug!(
                                        ?missing_native_libs,
                                        "reactive augmented sysroot digest unchanged; falling back locally"
                                    );
                                }
                                Ok(Err(reason)) => {
                                    tracing::debug!(
                                        %reason,
                                        ?missing_native_libs,
                                        "reactive augmented sysroot build rejected; falling back locally"
                                    );
                                }
                                Err(err) => {
                                    tracing::debug!(
                                        error = %err,
                                        ?missing_native_libs,
                                        "reactive augmented sysroot RPC failed; falling back locally"
                                    );
                                }
                            }
                        }
                        break 'reactive AttemptOutcome::Fallback {
                            missing_native_libs,
                            missing_env_keys,
                            manifest_env_key: None,
                            disable_shardable_fallback: false,
                            canonical_src_path_leak: false,
                            reason,
                            user_notice,
                        };
                    }
                }
            };

            match attempt_outcome {
                AttemptOutcome::Completed(out) => return Ok(out),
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
                    disable_shardable_fallback = no_shard || preserve_manifest_env_paths;
                    if (preserve_manifest_env_paths || ws_rel.is_some() || is_clippy)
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
        let suppress_emitted_metadata_path = if stream_stdio {
            final_pipelined_emitted
                .as_ref()
                .map(|p| p.rewritten_artifact_path.as_str())
        } else {
            None
        };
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
            suppress_emitted_metadata_path,
            crate_time_key.as_deref(),
            fallback_reason.as_deref(),
            host_build_recipe.as_ref(),
            trace.as_mut(),
        )
        .await;
    }

    let collect_started = trace.is_some().then(Instant::now);
    let collected_opt = collect_cargo_inputs_with_options(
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
    let Some(mut collected) = collected_opt else {
        tracing::debug!("input collection failed or exceeded budget; falling back to local rustc");
        if let Some(t) = trace.as_mut() {
            t.set_fallback("input_collection_failed");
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
            None,
            Some("input_collection_failed"),
            host_build_recipe.as_ref(),
            trace.as_mut(),
        )
        .await;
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

    let initial_direct_remap_args = portable_canonical_remap_args(
        manifest_dir,
        classified.input_rs_is_relative,
        is_workspace_crate,
        &collected.client_src_root,
        cwd,
        false,
        out_dir_env.is_some(),
    );
    let normalized_args = finalize_remote_normalized_args(
        base_normalized_args.clone(),
        classified.input_rs_arg_idx,
        &collected.rel_rs_canonical,
        None,
        &initial_direct_remap_args,
        &extra_dep_args,
        force_darwin_packed_split_debuginfo,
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
    };

    let mut mapping = PathMapping {
        src_root: collected.client_src_root,
        out_dir_root: out_dir_env_norm.clone(),
        emit_root: classified.client_out_dir,
        dep_dirs,
        native_dirs,
        canonical_manifest_dir: None,
        canonical_ws_root: None,
        clippy_conf_root,
        synthetic_clippy_conf_dir: canonical_clippy_conf_dir.map(str::to_string),
    };

    let direct_manifest_env_ctx = DirectManifestEnvCtx {
        real_manifest_mount_eligible,
        real_manifest_mount_any_crate_eligible,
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
        force_darwin_packed_split_debuginfo,
        clippy_env_options,
    };

    match try_remote_execute(
        config,
        req,
        &mut collected.blob_bytes,
        &collected.stub_input_paths,
        omit_output_blobs,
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

pub async fn run_status(config: &Config) -> anyhow::Result<()> {
    let transport = CoordinatorClientTransport::from_client_config(&config.client)?;
    let connect_timeout = if crate::transport::is_https_url(&config.client.coordinator_url) {
        Duration::from_secs(10)
    } else {
        Duration::from_secs(5)
    };
    let channel = transport
        .connect_channel(
            &config.client.coordinator_url,
            connect_timeout,
            Some((HTTP2_STREAM_WINDOW_BYTES, HTTP2_CONN_WINDOW_BYTES)),
        )
        .await?;
    let mut identity_client = IdentityServiceClient::new(channel.clone())
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
    let mut client = ExecutionServiceClient::new(channel)
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

    let status = client
        .get_cluster_status(GetClusterStatusRequest { host_triple: None })
        .await?
        .into_inner();

    print!(
        "{}",
        format_cluster_status(&config.client.coordinator_url, &status)
    );

    if let Ok(Ok(whoami_resp)) = tokio::time::timeout(
        Duration::from_secs(5),
        identity_client.who_am_i(WhoAmIRequest {}),
    )
    .await
    {
        let whoami = whoami_resp.into_inner();
        let now_unix_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if let Some(line) = crate::client::onboard::format_trial_status_line(
            whoami.trial_active_compile_ms,
            whoami.trial_max_active_compile_ms,
            whoami.trial_expires_at_unix_secs,
            whoami.trial_limit_reached,
            now_unix_secs,
        ) {
            println!("Trial:        {line}");
        }
    }

    Ok(())
}

fn pre_hash_direct_externs(dag_ctx: &DagLocalContext) -> Option<Vec<DepEntry>> {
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
        let digest = match crate::client::cache::inspect_dep_file_uncached(path).map(|i| i.digest)
        {
            Ok(d) => d,
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    path = %path.display(),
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

fn record_emitted_rmeta_pairs(
    dag_store: &DagStore,
    emitted: &[(PathBuf, ArtifactKind, String)],
) {
    let mut rmetas: HashMap<(Option<PathBuf>, std::ffi::OsString), (String, String)> =
        HashMap::new();
    for (path, kind, digest) in emitted {
        if *kind == ArtifactKind::Rmeta
            && let Some(stem) = path.file_stem()
            && let Some(filename) = path.file_name().and_then(|f| f.to_str())
        {
            rmetas.insert(
                (path.parent().map(Path::to_path_buf), stem.to_os_string()),
                (filename.to_string(), digest.clone()),
            );
        }
    }
    if rmetas.is_empty() {
        return;
    }
    for (path, kind, rlib_digest) in emitted {
        if *kind == ArtifactKind::Rlib
            && let Some(stem) = path.file_stem()
            && let Some(rlib_filename) = path.file_name().and_then(|f| f.to_str())
            && let Some((rmeta_filename, rmeta_digest)) =
                rmetas.get(&(path.parent().map(Path::to_path_buf), stem.to_os_string()))
            && let Err(err) = dag_store.record_bidirectional_pair(
                rlib_filename,
                rlib_digest,
                rmeta_filename,
                rmeta_digest,
            )
        {
            tracing::warn!(
                error = %err,
                rlib = %path.display(),
                %rlib_digest,
                %rmeta_filename,
                %rmeta_digest,
                "failed to record bidirectional .rlib <-> .rmeta pair in DAG store"
            );
        }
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
        ArtifactKind::Rmeta | ArtifactKind::Rlib | ArtifactKind::So | ArtifactKind::Dylib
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
        is_proc_macro_crate || matches!(kind, ArtifactKind::So | ArtifactKind::Dylib),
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
        let glibc = local_glibc.or_else(|| detect_glibc_version().map(|g| (g.major, g.minor)));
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

fn exit_code_from_status(status: std::process::ExitStatus) -> i32 {
    status
        .code()
        .unwrap_or_else(|| status.signal().map(|s| 128 + s).unwrap_or(1))
}

struct AbortTaskGuard<T>(Option<tokio::task::JoinHandle<T>>);

impl<T> Drop for AbortTaskGuard<T> {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

pub(crate) fn resolve_local_program(
    rustc_path: &Path,
    cwd: &Path,
    client_env: &HashMap<String, String>,
    inherit_os_env: bool,
) -> PathBuf {
    if !inherit_os_env {
        resolve_driver_path(rustc_path, cwd, client_env, false).unwrap_or_else(|| {
            if has_path_separator(rustc_path) && rustc_path.is_relative() {
                cwd.join(rustc_path)
            } else {
                rustc_path.to_path_buf()
            }
        })
    } else if has_path_separator(rustc_path) && rustc_path.is_relative() {
        cwd.join(rustc_path)
    } else {
        rustc_path.to_path_buf()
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
        if let Some(pid) = self.pid.take()
            && pid > 0
        {
            unsafe {
                libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
            }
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
                tmp.persist(&dest).map_err(|e| e.error)?;
            } else {
                let kind = ArtifactKind::from_path(rel_path);
                let hash_for_dag = matches!(kind, ArtifactKind::Rmeta | ArtifactKind::Rlib);
                let hash_for_recipe = host_build_recipe.is_some()
                    && matches!(
                        kind,
                        ArtifactKind::Rmeta | ArtifactKind::Rlib | ArtifactKind::Dylib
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
    cmd.args(&staged_args).current_dir(cwd).process_group(0);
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
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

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
            if let Some(p) = pid
                && p > 0
            {
                unsafe {
                    libc::kill(-(p as libc::pid_t), libc::SIGKILL);
                }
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
            let signal_killed = status.signal().is_some();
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

#[derive(Debug, Clone)]
struct EmittedPipelinedMetadata {
    rel_path: PathBuf,
    digest: String,
    rewritten_artifact_path: String,
}

fn strip_emitted_metadata_json_line(stderr: &[u8], emitted_artifact_path: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(stderr.len());
    for line in stderr.split_inclusive(|&b| b == b'\n') {
        let trimmed = line.trim_ascii();
        if trimmed.starts_with(b"{")
            && let Ok(val) = serde_json::from_slice::<serde_json::Value>(trimmed)
            && val.get("$message_type").and_then(|v| v.as_str()) == Some("artifact")
            && val.get("emit").and_then(|v| v.as_str()) == Some("metadata")
            && val.get("artifact").and_then(|v| v.as_str()) == Some(emitted_artifact_path)
        {
            continue;
        }
        out.extend_from_slice(line);
    }
    out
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

#[allow(clippy::too_many_arguments)]
fn handle_pipelined_metadata(
    delivery: PipelinedMetadataDelivery,
    mapping: &PathMapping,
    dag_store: &DagStore,
    direct_dep_entries: &[DepEntry],
    dag_native_libs: &[NativeLibSpec],
    host_build_recipe: Option<&BuildRecipe>,
    shadow_taint_record: Option<&ShadowTaintRecord>,
    stream_stdio: bool,
) -> Option<EmittedPipelinedMetadata> {
    let rel_path = validate_output_rel_path(&delivery.rel_path).ok()?;
    let rewritten_line = rewrite_stderr(&delivery.json_artifact_line, mapping);
    let val = serde_json::from_slice::<serde_json::Value>(rewritten_line.trim_ascii()).ok()?;
    if val.get("$message_type").and_then(|v| v.as_str()) != Some("artifact")
        || val.get("emit").and_then(|v| v.as_str()) != Some("metadata")
    {
        return None;
    }
    let rewritten_artifact_path = val.get("artifact")?.as_str()?.to_string();
    if rewritten_artifact_path.is_empty() {
        return None;
    }

    let dest = mapping.emit_root.join(&rel_path);
    let dest_parent = dest.parent()?;
    fs::create_dir_all(dest_parent).ok()?;

    if let Some(taint) = shadow_taint_record
        && let Err(err) = dag_store.record_shadow_taint(&delivery.digest, taint)
    {
        tracing::warn!(
            error = %err,
            output = %rel_path.display(),
            digest = %delivery.digest,
            "failed to record pipelined remote shadow taint"
        );
    }

    if delivery.is_stub {
        let meta = StubMetadata {
            digest: delivery.digest.clone(),
            size_bytes: delivery.size_bytes,
            is_executable: false,
            artifact_kind: StubArtifactKind::from_path(&rel_path),
            linked_glibc: None,
        };
        write_stub_atomic(&dest, &meta).ok()?;
    } else {
        let mut tmp = tempfile::NamedTempFile::new_in(dest_parent).ok()?;
        tmp.write_all(&delivery.data).ok()?;
        tmp.as_file().flush().ok()?;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o644))
            .ok()?;
        tmp.persist(&dest).ok()?;
    }

    if let Err(err) = dag_store.record(&delivery.digest, direct_dep_entries) {
        tracing::warn!(
            error = %err,
            output = %rel_path.display(),
            digest = %delivery.digest,
            "failed to record pipelined remote DAG entry"
        );
    }
    if let Err(err) = dag_store.record_native_libs(&delivery.digest, dag_native_libs) {
        tracing::warn!(
            error = %err,
            output = %rel_path.display(),
            digest = %delivery.digest,
            "failed to record pipelined remote DAG native_libs"
        );
    }
    if let Some(recipe) = host_build_recipe
        && let Err(err) = dag_store.record_build_recipe(&delivery.digest, recipe)
    {
        tracing::warn!(
            error = %err,
            output = %rel_path.display(),
            digest = %delivery.digest,
            "failed to record pipelined remote host BuildRecipe"
        );
    }

    if stream_stdio {
        let mut stderr = std::io::stderr().lock();
        let _ = stderr.write_all(&rewritten_line);
        if !rewritten_line.ends_with(b"\n") {
            let _ = stderr.write_all(b"\n");
        }
        let _ = stderr.flush();
    }

    Some(EmittedPipelinedMetadata {
        rel_path,
        digest: delivery.digest,
        rewritten_artifact_path,
    })
}

fn crate_learned_env_key(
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

async fn record_learned_env_and_warn_secrets(
    dc: &DaemonClient,
    learned_env_key: &str,
    missing_env_keys: &[String],
    already_learned: &[String],
    client_env: &HashMap<String, String>,
) -> Vec<String> {
    let mut learnable = Vec::new();
    for k in missing_env_keys {
        if !client_env.contains_key(k) {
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

enum FinalizeRemoteOutcome {
    Completed(WrapOutput),
    RetryWithoutTreeBundles,
    Fallback {
        missing_native_libs: Vec<String>,
        missing_env_keys: Vec<String>,
        manifest_env_key: Option<&'static str>,
        disable_shardable_fallback: bool,
        canonical_src_path_leak: bool,
        reason: Option<String>,
        user_notice: Option<String>,
    },
}

pub(crate) fn stderr_indicates_crate_svh_mismatch(stderr: &[u8]) -> bool {
    let text = String::from_utf8_lossy(stderr);
    text.contains("error[E0460]")
        || text.contains("found possibly newer version of crate")
        || text.contains("error[E0463]")
        || text.contains("can't find crate for")
        || text.contains("error[E0786]")
        || text.contains("found invalid metadata files for crate")
}

#[allow(clippy::too_many_arguments)]
fn try_finalize_remote(
    remote_res: anyhow::Result<RemoteDaemonOutcome>,
    mapping: &PathMapping,
    manifest_dir: Option<&Path>,
    cwd: &Path,
    client_env: &HashMap<String, String>,
    dag_store: &DagStore,
    direct_dep_entries: &[DepEntry],
    dag_native_libs: &[NativeLibSpec],
    pipelined_emitted: Option<&EmittedPipelinedMetadata>,
    stream_stdio: bool,
    emit_stubs: bool,
    is_proc_macro_crate: bool,
    is_test_crate: bool,
    reject_manifest_path_env_dep: bool,
    reject_canonical_src_path_leak: bool,
    host_build_recipe: Option<&BuildRecipe>,
    shadow_taint_record: Option<&ShadowTaintRecord>,
    has_shadow_tainted_inputs: bool,
    shadow_so_to_macos: &HashMap<String, String>,
    shadow_worker_host: Option<&str>,
    mut trace: Option<&mut TraceSession>,
) -> FinalizeRemoteOutcome {
    let mut fallback_missing_env_keys = Vec::new();
    let mut fallback_disable_shardable = false;
    let fallback_reason: Option<String>;
    match remote_res {
        Ok(RemoteDaemonOutcome::Completed {
            result,
            output_blobs,
            staged_output_files,
            uds_claim_guard,
            from_action_cache,
            was_sharded,
            stats,
        }) => {
            if let Some(t) = trace.as_deref_mut() {
                t.merge_remote_stats(&stats);
                t.set_cgu_sharded(was_sharded);
                t.set_from_action_cache(from_action_cache);
            }
            if result.exit_code == 0 {
                let mat_res = materialize_remote_outputs(
                    &result,
                    &output_blobs,
                    &staged_output_files,
                    mapping,
                    client_env,
                    dag_store,
                    direct_dep_entries,
                    pipelined_emitted,
                    stream_stdio,
                    emit_stubs,
                    is_proc_macro_crate,
                    reject_manifest_path_env_dep,
                    reject_canonical_src_path_leak,
                    dag_native_libs,
                    host_build_recipe,
                    shadow_taint_record,
                );
                drop(uds_claim_guard);
                match mat_res {
                    Ok(out) => {
                        if let Some(t) = trace {
                            let outcome = if from_action_cache {
                                "remote_hit"
                            } else if was_sharded {
                                "sharded"
                            } else {
                                "remote_miss"
                            };
                            t.set_outcome(outcome, None);
                        }
                        return FinalizeRemoteOutcome::Completed(out);
                    }
                    Err(MaterializeError::EnvDepMismatch(mismatch)) => {
                        tracing::warn!(
                            key = %mismatch.key,
                            "remote output failed # env-dep verification; falling back locally"
                        );
                        if mismatch.expected_local != mismatch.observed_remote
                            && client_env.contains_key(&mismatch.key)
                        {
                            fallback_missing_env_keys = vec![mismatch.key.clone()];
                        }
                        let reason = "materialize_env_dep_mismatch".to_string();
                        if let Some(t) = trace {
                            t.set_fallback(reason.clone());
                        }
                        fallback_reason = Some(reason);
                    }
                    Err(MaterializeError::ManifestEnvDep(key)) => {
                        let reason = if is_test_crate {
                            format!("test_manifest_env_dep:{key}")
                        } else {
                            format!("manifest_env_dep:{key}")
                        };
                        tracing::warn!(
                            key,
                            is_test_crate,
                            "remote output depends on compile-time manifest path env var; falling back"
                        );
                        if let Some(t) = trace {
                            t.set_fallback(reason.clone());
                        }
                        return FinalizeRemoteOutcome::Fallback {
                            missing_native_libs: Vec::new(),
                            missing_env_keys: Vec::new(),
                            manifest_env_key: Some(key),
                            disable_shardable_fallback: true,
                            canonical_src_path_leak: false,
                            reason: Some(reason),
                            user_notice: None,
                        };
                    }
                    Err(MaterializeError::CanonicalOutPathLeak) => {
                        let reason = "out_dir_path_baked_in_output".to_string();
                        tracing::warn!(
                            "remote output embeds canonical OUT_DIR path; falling back locally"
                        );
                        if let Some(t) = trace {
                            t.set_fallback(reason.clone());
                        }
                        return FinalizeRemoteOutcome::Fallback {
                            missing_native_libs: Vec::new(),
                            missing_env_keys: Vec::new(),
                            manifest_env_key: None,
                            disable_shardable_fallback: true,
                            canonical_src_path_leak: false,
                            reason: Some(reason),
                            user_notice: None,
                        };
                    }
                    Err(MaterializeError::CanonicalSrcPathLeak) => {
                        let reason = "src_dir_path_baked_in_output".to_string();
                        tracing::warn!(
                            "remote output embeds canonical source path; falling back"
                        );
                        if let Some(t) = trace {
                            t.set_fallback(reason.clone());
                        }
                        return FinalizeRemoteOutcome::Fallback {
                            missing_native_libs: Vec::new(),
                            missing_env_keys: Vec::new(),
                            manifest_env_key: None,
                            disable_shardable_fallback: true,
                            canonical_src_path_leak: true,
                            reason: Some(reason),
                            user_notice: None,
                        };
                    }
                    Err(MaterializeError::NotFound(digest)) => {
                        tracing::warn!(
                            %digest,
                            "remote output missing from daemon payload; falling back locally"
                        );
                        let reason = "materialize_blob_not_found".to_string();
                        if let Some(t) = trace {
                            t.set_fallback(reason.clone());
                        }
                        fallback_reason = Some(reason);
                    }
                    Err(MaterializeError::Other(err)) => {
                        tracing::warn!(
                            error = %err,
                            "failed to materialize remote outputs; falling back locally"
                        );
                        let reason = "materialize_failed".to_string();
                        if let Some(t) = trace {
                            t.set_fallback(reason.clone());
                        }
                        fallback_reason = Some(reason);
                    }
                }
            } else {
                drop(uds_claim_guard);
                let mut stderr = rewrite_stderr(&result.stderr, mapping);
                if should_fallback_on_compile_error(&stderr, manifest_dir, cwd, client_env) {
                    tracing::debug!(
                        exit_code = result.exit_code,
                        "remote compile error matched local fallback heuristic; falling back"
                    );
                    fallback_missing_env_keys =
                        extract_missing_compile_env_keys(&stderr, client_env);
                    let reason = "compile_error_local_fallback".to_string();
                    if let Some(t) = trace {
                        t.set_fallback(reason.clone());
                    }
                    fallback_reason = Some(reason);
                } else if (!shadow_so_to_macos.is_empty() || has_shadow_tainted_inputs)
                    && stderr_indicates_crate_svh_mismatch(&stderr)
                {
                    tracing::debug!(
                        exit_code = result.exit_code,
                        "remote shadow-tainted compile failed with crate SVH mismatch; falling back locally"
                    );
                    fallback_disable_shardable = true;
                    let reason = "shadow_svh_mismatch_local_fallback".to_string();
                    if let Some(t) = trace {
                        t.set_fallback(reason.clone());
                    }
                    fallback_reason = Some(reason);
                } else {
                    if stream_stdio
                        && let Some(pm) = pipelined_emitted
                    {
                        stderr = strip_emitted_metadata_json_line(
                            &stderr,
                            &pm.rewritten_artifact_path,
                        );
                    }
                    if let Some(t) = trace {
                        let outcome = if from_action_cache {
                            "remote_hit"
                        } else if was_sharded {
                            "sharded"
                        } else {
                            "remote_miss"
                        };
                        t.set_outcome(outcome, None);
                        if !stderr.is_empty() {
                            t.set_telemetry_stderr(stderr.clone());
                        }
                    }
                    return FinalizeRemoteOutcome::Completed(WrapOutput {
                        exit_code: result.exit_code,
                        stdout: result.stdout,
                        stderr,
                    });
                }
            }
        }
        Ok(RemoteDaemonOutcome::Fallback {
            reason,
            retry_without_tree_bundles,
            missing_native_libs,
            stats,
            user_notice,
            disable_shardable_fallback,
        }) => {
            tracing::debug!(
                %reason,
                retry_without_tree_bundles,
                ?missing_native_libs,
                "daemon remote execution advised local fallback"
            );
            if let Some(t) = trace {
                t.merge_remote_stats(&stats);
                t.set_fallback(reason.clone());
            }
            if retry_without_tree_bundles {
                return FinalizeRemoteOutcome::RetryWithoutTreeBundles;
            }
            return FinalizeRemoteOutcome::Fallback {
                missing_native_libs,
                missing_env_keys: Vec::new(),
                manifest_env_key: None,
                disable_shardable_fallback,
                canonical_src_path_leak: false,
                reason: Some(reason),
                user_notice,
            };
        }
        Ok(RemoteDaemonOutcome::MissingStubs {
            missing_stubs,
            stats,
        }) => {
            let mut evicted_shadow = false;
            for (digest, _) in &missing_stubs {
                if let Some(macos_digest) = shadow_so_to_macos.get(digest) {
                    evicted_shadow = true;
                    if let Some(worker_host) = shadow_worker_host {
                        let _ = dag_store.remove_shadow_mapping(macos_digest, worker_host);
                    }
                }
            }
            if evicted_shadow {
                if let Some(t) = trace {
                    t.merge_remote_stats(&stats);
                    t.set_fallback("shadow_proc_macro_cas_evicted");
                }
                return FinalizeRemoteOutcome::Fallback {
                    missing_native_libs: Vec::new(),
                    missing_env_keys: Vec::new(),
                    manifest_env_key: None,
                    disable_shardable_fallback: false,
                    canonical_src_path_leak: false,
                    reason: Some("shadow_proc_macro_cas_evicted".to_string()),
                    user_notice: None,
                };
            }
            if let Some(t) = trace {
                t.merge_remote_stats(&stats);
                t.set_outcome("error", Some("missing_stubs".to_string()));
            }
            return FinalizeRemoteOutcome::Completed(missing_stub_wrap_output(
                &missing_stubs,
                dag_store,
                stream_stdio,
            ));
        }
        Err(err) => {
            tracing::warn!(
                error = %err,
                "daemon ExecuteRemote failed; falling back to local rustc"
            );
            let reason = format!("daemon_execute_remote_error: {err}");
            if let Some(t) = trace {
                t.set_fallback(reason.clone());
            }
            fallback_reason = Some(reason);
        }
    }
    FinalizeRemoteOutcome::Fallback {
        missing_native_libs: Vec::new(),
        missing_env_keys: fallback_missing_env_keys,
        manifest_env_key: None,
        disable_shardable_fallback: fallback_disable_shardable,
        canonical_src_path_leak: false,
        reason: fallback_reason,
        user_notice: None,
    }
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
    suppress_emitted_metadata_path: Option<&str>,
    crate_time_key: Option<&str>,
    telemetry_stderr_out: Option<&mut Vec<u8>>,
    local_reason: Option<&str>,
    host_build_recipe: Option<&BuildRecipe>,
) -> anyhow::Result<WrapOutput> {
    const MAX_LOCAL_TELEMETRY_STDERR_BYTES: usize = 16 * 1024;
    if !config.client.disable && !is_fast_probe(args) {
        let kind = if rustc_path.file_name().and_then(|n| n.to_str()) == Some("clippy-driver") {
            LocalInvocationKind::ClippyDriver
        } else {
            LocalInvocationKind::Rustc
        };
        match hydrate_for_local_invocation(config, kind, args, cwd, dag_store, daemon).await {
            Ok(LocalHydrationResult::Hydrated {
                hydrated_count,
                hydrated_bytes,
            }) => {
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
            Ok(LocalHydrationResult::MissingStubs { missing }) => {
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

    let intercept_json = (!config.client.disable
        && dag_ctx.is_some_and(|ctx| ctx.json_artifacts_requested))
        || suppress_emitted_metadata_path.is_some();
    let suppressed_norm = suppress_emitted_metadata_path.map(|p| lexical_normalize(&cwd.join(p)));
    let dep_entries = if intercept_json {
        dag_ctx.and_then(pre_hash_direct_externs)
    } else {
        None
    };

    let permit = if !config.client.disable && !is_fast_probe(args) {
        match daemon {
            Some(dc) => dc.acquire_local_permit().await.ok(),
            None => None,
        }
    } else {
        None
    };

    let program = resolve_local_program(rustc_path, cwd, client_env, inherit_os_env);

    let mut cmd = tokio::process::Command::new(&program);
    cmd.args(args).current_dir(cwd).kill_on_drop(true);
    if !inherit_os_env {
        cmd.env_clear().envs(client_env);
    }
    cmd.env_remove("SHARDC_AUTH_TOKEN");
    if let Some(ref p) = permit {
        cmd.env_remove("MAKEFLAGS")
            .env_remove("CARGO_MAKEFLAGS")
            .env_remove("MFLAGS")
            .env(
                "CARGO_MAKEFLAGS",
                format!("--jobserver-auth=fifo:{}", p.fifo_path().display()),
            );
    }

    let capture_streamed_stderr = stream_stdio
        && telemetry_stderr_out.is_some()
        && (!std::io::stderr().is_terminal() || args_specify_explicit_color(args));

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
                            p.release(status.signal().is_some()).await;
                        }
                        let exit_code = exit_code_from_status(status);
                        if exit_code == 0
                            && let (Some(dc), Some(key)) = (daemon, crate_time_key)
                        {
                            let _ = dc.record_crate_time(key, compile_ms).await;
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
                        p.release(status.signal().is_some()).await;
                    }
                    let exit_code = exit_code_from_status(status);
                    if exit_code == 0 {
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
                    p.release(output.status.signal().is_some()).await;
                }
                let exit_code = exit_code_from_status(output.status);
                if exit_code == 0
                    && let (Some(dc), Some(key)) = (daemon, crate_time_key)
                {
                    let _ = dc.record_crate_time(key, compile_ms).await;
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
        if stream_stdio {
            if let Some(ref suppressed) = suppressed_norm
                && is_matching_metadata_artifact_line(&line_buf, cwd, suppressed)
            {
                continue;
            }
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
                p.release(s.signal().is_some()).await;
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
        record_emitted_rmeta_pairs(dag_store, &emitted);
        if let Some(recipe) = host_build_recipe {
            for (_, kind, digest) in &emitted {
                if matches!(
                    kind,
                    ArtifactKind::Rlib | ArtifactKind::Rmeta | ArtifactKind::Dylib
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

struct ProbedToolchain {
    release: String,
    commit_hash: String,
    commit_date: String,
    host_triple: String,
    llvm_version: String,
    sysroot_rustc: Option<PathBuf>,
}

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
    fs::set_permissions(&dest, fs::Permissions::from_mode(0o644))?;
    Ok(())
}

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

/// Returns validated workspace-relative directory (`""` for workspace root, `"testing"` for
/// `<cwd>/testing`) when `manifest_dir` is present, `input_rs_is_relative == true`, and
/// `client_src_root` is under `cwd` with safe UTF-8 segments (rejecting `=`, `\`, any
/// ASCII control char `c.is_ascii_control()`, `..`, or `"__shardc__"`), AND the resulting
/// `/__shardc__/ws[/<rel>]` path passes `crate::coordinator::validate::validate_canonical_ws_manifest_dir`.
fn workspace_relative_subdir(
    manifest_dir: Option<&Path>,
    input_rs_is_relative: bool,
    client_src_root: &Path,
    cwd: &Path,
) -> Option<String> {
    if manifest_dir.is_none() || !input_rs_is_relative {
        return None;
    }
    let src_norm = lexical_normalize(client_src_root);
    let cwd_norm = lexical_normalize(cwd);
    let rel = src_norm.strip_prefix(&cwd_norm).ok()?;
    let mut components = Vec::new();
    for comp in rel.components() {
        match comp {
            std::path::Component::Normal(seg) => {
                let s = seg.to_str()?;
                if s.contains(['=', '\\'])
                    || s.chars().any(|c| c.is_ascii_control())
                    || s.contains("__shardc__")
                {
                    return None;
                }
                components.push(s);
            }
            std::path::Component::CurDir => {}
            _ => return None,
        }
    }
    let rel_str = components.join("/");
    let ws_dest = if rel_str.is_empty() {
        crate::action_key::CANONICAL_WS_DIR.to_string()
    } else {
        format!("{}/{rel_str}", crate::action_key::CANONICAL_WS_DIR)
    };
    if crate::coordinator::validate::validate_canonical_ws_manifest_dir(&ws_dest).is_err() {
        return None;
    }
    Some(rel_str)
}

fn canonical_manifest_dir_for_ws_rel(ws_rel: Option<&str>) -> Option<String> {
    match ws_rel {
        Some("") => Some(crate::action_key::CANONICAL_WS_DIR.to_string()),
        Some(rel) => Some(format!("{}/{rel}", crate::action_key::CANONICAL_WS_DIR)),
        None => None,
    }
}

/// Computes the deterministic, cross-user-cacheable `--remap-path-prefix` args to prepend
/// BEFORE user `--remap-path-prefix` flags on every remote compile:
/// - `use_ws_layout == true`: `["--remap-path-prefix", "/__shardc__/ws="]`
/// - else if `manifest_dir.is_some() && input_rs_is_relative`:
///   `["--remap-path-prefix", "/__shardc__/src=<rel>"]` (where `<rel>` is from
///   `workspace_relative_subdir`, falling back to `""` if outside `cwd` or unsafe)
/// - else if `manifest_dir.is_some() && is_workspace_crate` (absolute local path dep, e.g. trybuild):
///   `["--remap-path-prefix", "/__shardc__/src="]`
/// - else if `manifest_dir.is_some() && !is_workspace_crate` (crates.io / git registry dep):
///   `["--remap-path-prefix", "/__shardc__/src=<sanitized_dir_name>"]`
///   (using `lexical_normalize(mdir).file_name()`, falling back to `"crate"` if empty or containing
///   `=`, `/`, `\`, control chars, or `"__shardc__"`)
/// - else (`manifest_dir.is_none()`, raw non-Cargo `rustc`):
///   `["--remap-path-prefix", "/__shardc__/src="]`
///
/// Plus, whenever `has_canonical_out_dir == true`:
/// - `["--remap-path-prefix", "/__shardc__/out=out"]`.
fn portable_canonical_remap_args(
    manifest_dir: Option<&Path>,
    input_rs_is_relative: bool,
    is_workspace_crate: bool,
    client_src_root: &Path,
    cwd: &Path,
    use_ws_layout: bool,
    has_canonical_out_dir: bool,
) -> Vec<String> {
    let mut args = Vec::with_capacity(if has_canonical_out_dir { 4 } else { 2 });
    if use_ws_layout {
        args.push("--remap-path-prefix".to_string());
        args.push(format!("{CANONICAL_PREFIX}/ws="));
    } else if manifest_dir.is_some() && input_rs_is_relative {
        let rel = workspace_relative_subdir(
            manifest_dir,
            input_rs_is_relative,
            client_src_root,
            cwd,
        )
        .unwrap_or_default();
        args.push("--remap-path-prefix".to_string());
        args.push(format!("{CANONICAL_PREFIX}/src={rel}"));
    } else if manifest_dir.is_some() && is_workspace_crate {
        args.push("--remap-path-prefix".to_string());
        args.push(format!("{CANONICAL_PREFIX}/src="));
    } else if let Some(mdir) = manifest_dir {
        let mdir_norm = lexical_normalize(mdir);
        let sanitized = mdir_norm
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|s| {
                !s.is_empty()
                    && !s.contains(['=', '/', '\\'])
                    && !s.chars().any(|c| c.is_ascii_control())
                    && !s.contains("__shardc__")
            })
            .unwrap_or("crate");
        args.push("--remap-path-prefix".to_string());
        args.push(format!("{CANONICAL_PREFIX}/src={sanitized}"));
    } else {
        args.push("--remap-path-prefix".to_string());
        args.push(format!("{CANONICAL_PREFIX}/src="));
    }
    if has_canonical_out_dir {
        args.push("--remap-path-prefix".to_string());
        args.push(format!("{CANONICAL_PREFIX}/out=out"));
    }
    args
}

fn is_split_debuginfo_codegen_kv(val: &str) -> bool {
    let key = match val.split_once('=') {
        Some((k, _)) => k,
        None => val,
    };
    key.replace('_', "-") == "split-debuginfo"
}

fn ensure_darwin_packed_split_debuginfo(args: &mut Vec<String>) {
    let mut cleaned = Vec::with_capacity(args.len() + 2);
    let mut i = 0;
    let mut dashdash_pos: Option<usize> = None;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            dashdash_pos = Some(cleaned.len());
            cleaned.extend(args[i..].iter().cloned());
            break;
        }
        if (arg == "-C" || arg == "--codegen")
            && let Some(val) = args.get(i + 1)
            && is_split_debuginfo_codegen_kv(val)
        {
            i += 2;
            continue;
        }
        if let Some(val) = arg
            .strip_prefix("--codegen=")
            .or_else(|| arg.strip_prefix("-C"))
            && !val.is_empty()
            && is_split_debuginfo_codegen_kv(val)
        {
            i += 1;
            continue;
        }
        cleaned.push(args[i].clone());
        i += 1;
    }
    let insert_at = dashdash_pos.unwrap_or(cleaned.len());
    cleaned.splice(
        insert_at..insert_at,
        ["-C".to_string(), "split-debuginfo=packed".to_string()],
    );
    *args = cleaned;
}

/// Builds remote `normalized_args` in the required index order:
/// 1. Rewrite `input_rs_arg_idx` to:
///    - If `ws_layout_rel == Some("")`: `rel_rs_canonical.to_string()`
///    - If `ws_layout_rel == Some(rel)` (non-empty): `format!("{rel}/{rel_rs_canonical}")`
///    - If `ws_layout_rel == None`: `format!("{CANONICAL_PREFIX}/src/{rel_rs_canonical}")`
/// 2. Prepend `remap_args` at index `0` (before user `--remap-path-prefix` flags).
/// 3. Splice `extra_dep_args` before `--` (or at `0`).
/// 4. When `force_darwin_packed_split_debuginfo` is true, strip any `split-debuginfo` codegen
///    flags before `--` and insert `-C split-debuginfo=packed` immediately before `--` (or at end).
fn finalize_remote_normalized_args(
    mut normalized_args: Vec<String>,
    input_rs_arg_idx: usize,
    rel_rs_canonical: &str,
    ws_layout_rel: Option<&str>,
    remap_args: &[String],
    extra_dep_args: &[String],
    force_darwin_packed_split_debuginfo: bool,
) -> Vec<String> {
    normalized_args[input_rs_arg_idx] = match ws_layout_rel {
        Some("") => rel_rs_canonical.to_string(),
        Some(rel) => format!("{rel}/{rel_rs_canonical}"),
        None => format!("{CANONICAL_PREFIX}/src/{rel_rs_canonical}"),
    };
    if !remap_args.is_empty() {
        normalized_args.splice(0..0, remap_args.iter().cloned());
    }
    if !extra_dep_args.is_empty() {
        let insert_at = normalized_args
            .iter()
            .position(|a| a == "--")
            .unwrap_or(0);
        normalized_args.splice(insert_at..insert_at, extra_dep_args.iter().cloned());
    }
    if force_darwin_packed_split_debuginfo {
        ensure_darwin_packed_split_debuginfo(&mut normalized_args);
    }
    normalized_args
}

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
    ) {
        tracing::debug!(
            split_debuginfo = ?local_link.remote_shard.split_debuginfo,
            %target_triple,
            "split-debuginfo mode unsupported for remote client-assembler sharding; falling back locally"
        );
        return Ok(None);
    }

    match hydrate_for_local_invocation(
        config,
        LocalInvocationKind::Rustc,
        args,
        cwd,
        dag_store,
        Some(dc),
    )
    .await
    {
        Ok(LocalHydrationResult::Hydrated {
            hydrated_count,
            hydrated_bytes,
        }) => {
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
        }
        Ok(LocalHydrationResult::MissingStubs { missing }) => {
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
    }

    // 2. Resolve transitive DAG dependencies.
    let Some(resolved_deps) = dag_store
        .resolve_transitive_closure_with_daemon(
            &local_link.remote_shard.direct_externs,
            &local_link.remote_shard.dep_search_dirs,
            dc,
        )
        .await
    else {
        tracing::debug!("transitive DAG closure incomplete for ShardableLocalLink; falling back");
        return Ok(None);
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
    for ext in &local_link.remote_shard.direct_externs {
        let Some(canon_path) = resolved_deps.direct_extern_canonical.get(&ext.path) else {
            return Ok(None);
        };
        base_normalized_args[ext.arg_idx] = if ext.attached_eq {
            format!("--extern={}{}", ext.prefix_with_eq, canon_path)
        } else {
            format!("{}{}", ext.prefix_with_eq, canon_path)
        };
    }
    let extra_dep_args: Vec<String> = if !resolved_deps.extra_dep_dirs.is_empty() {
        let mut extra_args = Vec::with_capacity(resolved_deps.extra_dep_dirs.len() * 2);
        for dir in &resolved_deps.extra_dep_dirs {
            extra_args.push("-L".to_string());
            extra_args.push(format!("dependency={CANONICAL_PREFIX}/deps/{}", dir.idx));
        }
        extra_args
    } else {
        Vec::new()
    };

    let mut dep_dirs: Vec<(usize, PathBuf)> = local_link
        .remote_shard
        .dep_search_dirs
        .iter()
        .map(|d| (d.idx, d.path.clone()))
        .collect();
    dep_dirs.extend(
        resolved_deps
            .extra_dep_dirs
            .iter()
            .map(|d| (d.idx, d.path.clone())),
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
            caps.is_none_or(|c| c.has_tree_bundle_worker) && bundle_attempt == 0;
        let collect_started = trace.is_some().then(Instant::now);
        let collected_opt = collect_cargo_inputs_with_daemon_options(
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
        let Some(collected) = collected_opt else {
            tracing::debug!("input collection failed or exceeded budget; falling back locally");
            return Ok(None);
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
            use_bundles_this_attempt && caps.is_some_and(|c| c.supports_crates_io_fetch),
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
        };

        let mapping = PathMapping {
            src_root: collected.client_src_root,
            out_dir_root: out_dir_env_norm.clone(),
            emit_root: local_link.remote_shard.client_out_dir.clone(),
            dep_dirs: dep_dirs.clone(),
            native_dirs: Vec::new(),
            canonical_manifest_dir: None,
            canonical_ws_root: None,
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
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

    let mut local_args = Vec::with_capacity(args.len() + 4);
    local_args.push("-Z".to_string());
    local_args.push(format!("codegen-backend={}", plugin_path.display()));
    if local_link.inject_lto_off {
        local_args.push("-C".to_string());
        local_args.push("lto=off".to_string());
    }
    local_args.extend(args.iter().cloned());

    let program = resolve_local_program(rustc_path, cwd, client_env, inherit_os_env);
    let mut cmd = tokio::process::Command::new(&program);
    cmd.args(&local_args)
        .current_dir(cwd)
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
                permit.release(status.signal().is_some()).await;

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

fn has_path_separator(path: &Path) -> bool {
    let mut comps = path.components();
    !(comps.next().is_some_and(|c| matches!(c, Component::Normal(_))) && comps.next().is_none())
}

fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
        .unwrap_or(false)
}

fn resolve_driver_path(
    rustc_path: &Path,
    cwd: &Path,
    client_env: &HashMap<String, String>,
    inherit_os_env: bool,
) -> Option<PathBuf> {
    if !has_path_separator(rustc_path) {
        let path_var = if inherit_os_env {
            std::env::var_os("PATH")?
        } else {
            client_env.get("PATH").map(std::ffi::OsString::from)?
        };
        for dir in std::env::split_paths(&path_var) {
            let base = if dir.as_os_str().is_empty() {
                cwd.to_path_buf()
            } else if dir.is_relative() {
                cwd.join(&dir)
            } else {
                dir
            };
            let candidate = base.join(rustc_path);
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
        None
    } else if rustc_path.is_relative() {
        Some(cwd.join(rustc_path))
    } else {
        Some(rustc_path.to_path_buf())
    }
}

async fn verify_driver_and_probe(
    rustc_path: &Path,
    cwd: &Path,
    client_env: &HashMap<String, String>,
    inherit_os_env: bool,
) -> Option<ProbedToolchain> {
    let driver_basename = rustc_path.file_name().and_then(|n| n.to_str())?;
    let is_clippy = driver_basename == "clippy-driver";
    if driver_basename != "rustc" && !is_clippy {
        return None;
    }

    let driver_path = resolve_driver_path(rustc_path, cwd, client_env, inherit_os_env)?;
    let canonical_path = fs::canonicalize(&driver_path).ok()?;
    let canonical_name = canonical_path.file_name().and_then(|n| n.to_str())?;
    let canonical_ok = if is_clippy {
        canonical_name == "clippy-driver"
            || canonical_name.starts_with("clippy-driver-")
            || canonical_name.starts_with("rustup")
    } else {
        canonical_name == "rustc"
            || canonical_name.starts_with("rustc-")
            || canonical_name.starts_with("rustup")
    };
    if !canonical_ok {
        return None;
    }

    // Run `driver_path` (NOT `canonical_path`!) so rustup proxy resolution respects `cwd`.
    let mut v_cmd = tokio::process::Command::new(&driver_path);
    v_cmd.arg("-V").current_dir(cwd).stdin(Stdio::null());
    if !inherit_os_env {
        v_cmd.env_clear().envs(client_env);
    }
    v_cmd.env_remove("SHARDC_AUTH_TOKEN");
    v_cmd.env_remove("CLIPPY_ARGS");
    let v_out = v_cmd.output().await.ok()?;
    if !v_out.status.success() {
        return None;
    }
    let v_str = String::from_utf8_lossy(&v_out.stdout);
    let clippy_short_hash = if is_clippy {
        Some(crate::client::cache::parse_clippy_short_commit_from_v(&v_str)?.to_string())
    } else {
        if !v_str.starts_with("rustc ") {
            return None;
        }
        None
    };

    let mut vv_cmd = tokio::process::Command::new(&driver_path);
    vv_cmd.arg("-vV").current_dir(cwd).stdin(Stdio::null());
    if !inherit_os_env {
        vv_cmd.env_clear().envs(client_env);
    }
    vv_cmd.env_remove("SHARDC_AUTH_TOKEN");
    vv_cmd.env_remove("CLIPPY_ARGS");
    let vv_out = vv_cmd.output().await.ok()?;
    if !vv_out.status.success() {
        return None;
    }
    let vv_str = String::from_utf8_lossy(&vv_out.stdout);
    let (release, commit_hash, commit_date, host_triple, llvm_version) =
        parse_rustc_vv(&vv_str)?;
    if let Some(short_hash) = clippy_short_hash.as_deref()
        && !commit_hash.starts_with(short_hash)
    {
        return None;
    }

    Some(ProbedToolchain {
        release,
        commit_hash,
        commit_date,
        host_triple,
        llvm_version,
        sysroot_rustc: None,
    })
}

enum RemoteExecuteOutcome {
    Completed(WrapOutput),
    MissingStubs(Vec<(String, PathBuf)>),
    Fallback {
        disable_shardable_fallback: bool,
        reason: Option<String>,
    },
}

fn find_missing_stubs_direct(
    missing: &[String],
    blobs: &HashMap<String, Vec<u8>>,
    stub_input_paths: &HashMap<String, PathBuf>,
) -> Vec<(String, PathBuf)> {
    let mut by_digest: std::collections::BTreeMap<String, PathBuf> =
        std::collections::BTreeMap::new();
    for digest in missing {
        if !blobs.contains_key(digest)
            && let Some(path) = stub_input_paths.get(digest)
        {
            by_digest
                .entry(digest.clone())
                .or_insert_with(|| path.clone());
        }
    }
    by_digest.into_iter().collect()
}

#[allow(clippy::too_many_arguments)]
async fn build_augmented_sysroot_direct(
    base_data: &Arc<BaseSysrootCacheData>,
    external_search_dirs: &[PathBuf],
    external_framework_search_dirs: &[PathBuf],
    in_target_native_dirs: &[PathBuf],
    libs: &[ExternalLibRequest],
    allow_external_dylibs: bool,
    max_external_static_bytes: u64,
    min_macos_version: Option<&str>,
    stub_cache: &mut ElfStubCache,
) -> anyhow::Result<
    Result<
        crate::client::sysroot::BaseSysrootBundle,
        crate::client::sysroot::ExternalSysrootError,
    >,
> {
    let bd = Arc::clone(base_data);
    let ext_dirs = external_search_dirs.to_vec();
    let ext_fw_dirs = external_framework_search_dirs.to_vec();
    let in_target = in_target_native_dirs.to_vec();
    let libs_owned = libs.to_vec();
    let min_macos = min_macos_version.map(str::to_string);
    let mut moved_cache = std::mem::take(stub_cache);
    let (res, returned_cache) = tokio::task::spawn_blocking(move || {
        let r = build_augmented_sysroot(
            &bd,
            &AugmentedSysrootRequest {
                external_search_dirs: &ext_dirs,
                external_framework_search_dirs: &ext_fw_dirs,
                in_target_native_dirs: &in_target,
                libs: &libs_owned,
                allow_external_dylibs,
                max_external_static_bytes,
                min_macos_version: min_macos.as_deref(),
            },
            &mut moved_cache,
        );
        (r, moved_cache)
    })
    .await?;
    *stub_cache = returned_cache;
    Ok(res)
}

struct DirectManifestEnvCtx<'a> {
    real_manifest_mount_eligible: bool,
    real_manifest_mount_any_crate_eligible: bool,
    proactive_manifest_env_key: Option<&'static str>,
    out_dir_env: Option<&'a Path>,
    input_rs_abs: &'a Path,
    direct_extern_crates: &'a [&'a str],
    base_normalized_args: &'a [String],
    input_rs_arg_idx: usize,
    rel_rs_canonical: &'a str,
    extra_dep_args: &'a [String],
    input_rs_is_relative: bool,
    is_workspace_crate: bool,
    has_user_src_remap: bool,
    force_darwin_packed_split_debuginfo: bool,
    clippy_env_options: Option<ClippyEnvOptions<'a>>,
}

#[allow(clippy::too_many_arguments)]
fn apply_direct_layout_and_env(
    req: &mut ExecuteRequest,
    mapping: &mut PathMapping,
    config: &Config,
    manifest_env_ctx: &DirectManifestEnvCtx<'_>,
    manifest_dir: Option<&Path>,
    cwd: &Path,
    client_env: &HashMap<String, String>,
    preserve_manifest_env_paths: bool,
    has_workspace_layout_worker: bool,
) {
    let ws_rel = if preserve_manifest_env_paths
        || !has_workspace_layout_worker
        || manifest_env_ctx.has_user_src_remap
        || !manifest_env_ctx.is_workspace_crate
    {
        None
    } else {
        workspace_relative_subdir(
            manifest_dir,
            manifest_env_ctx.input_rs_is_relative,
            &mapping.src_root,
            cwd,
        )
    };
    let canon_mdir = canonical_manifest_dir_for_ws_rel(ws_rel.as_deref());
    req.normalized_env = collect_normalized_env_with_clippy_options(
        client_env,
        manifest_dir,
        manifest_env_ctx.out_dir_env,
        &config.client.forward_env,
        &EnvDiscoveryOptions {
            input_rs: Some(manifest_env_ctx.input_rs_abs),
            direct_extern_crates: manifest_env_ctx.direct_extern_crates,
            learned_keys: &[],
            auto_discovery: config.client.auto_env_discovery,
            preserve_manifest_env_paths,
            canonical_manifest_dir: canon_mdir.as_deref(),
        },
        manifest_env_ctx.clippy_env_options,
    )
    .env_vars;
    let remap_args = portable_canonical_remap_args(
        manifest_dir,
        manifest_env_ctx.input_rs_is_relative,
        manifest_env_ctx.is_workspace_crate,
        &mapping.src_root,
        cwd,
        ws_rel.is_some(),
        manifest_env_ctx.out_dir_env.is_some(),
    );
    req.normalized_args = finalize_remote_normalized_args(
        manifest_env_ctx.base_normalized_args.to_vec(),
        manifest_env_ctx.input_rs_arg_idx,
        manifest_env_ctx.rel_rs_canonical,
        ws_rel.as_deref(),
        &remap_args,
        manifest_env_ctx.extra_dep_args,
        manifest_env_ctx.force_darwin_packed_split_debuginfo,
    );
    mapping.canonical_manifest_dir = canon_mdir;
    mapping.canonical_ws_root = ws_rel.map(|_| lexical_normalize(cwd));
}

#[allow(clippy::too_many_arguments)]
async fn try_remote_execute(
    config: &Config,
    mut req: ExecuteRequest,
    blobs: &mut HashMap<String, Vec<u8>>,
    stub_input_paths: &HashMap<String, PathBuf>,
    emit_stubs: bool,
    is_remote_link: bool,
    is_proc_macro_crate: bool,
    is_test_crate: bool,
    debuginfo_enabled: bool,
    manifest_env_ctx: &DirectManifestEnvCtx<'_>,
    external_search_dirs: &[PathBuf],
    external_framework_search_dirs: &[PathBuf],
    in_target_native_dirs: &[SearchDir],
    proactive_libs: &[ExternalLibRequest],
    needs_external_sysroot: bool,
    min_macos_version: Option<&str>,
    dag_native_libs: &[NativeLibSpec],
    mapping: &mut PathMapping,
    manifest_dir: Option<&Path>,
    cwd: &Path,
    client_env: &HashMap<String, String>,
    dag_store: &DagStore,
    direct_dep_entries: &[DepEntry],
    host_build_recipe: Option<&BuildRecipe>,
    shadow_taint_record: Option<&ShadowTaintRecord>,
    has_shadow_tainted_inputs: bool,
) -> anyhow::Result<RemoteExecuteOutcome> {
    let transport = CoordinatorClientTransport::from_client_config(&config.client)?;
    let connect_timeout = if crate::transport::is_https_url(&config.client.coordinator_url) {
        Duration::from_secs(10)
    } else {
        Duration::from_secs(2)
    };
    let channel = transport
        .connect_channel(
            &config.client.coordinator_url,
            connect_timeout,
            Some((HTTP2_STREAM_WINDOW_BYTES, HTTP2_CONN_WINDOW_BYTES)),
        )
        .await?;

    let mut cas_client = CasServiceClient::new(channel.clone())
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
    let mut exec_client = ExecutionServiceClient::new(channel)
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

    let in_target_native_paths: Vec<PathBuf> = in_target_native_dirs
        .iter()
        .map(|d| d.path.clone())
        .collect();
    let mut base_data: Option<Arc<BaseSysrootCacheData>> = None;
    let mut stub_cache = ElfStubCache::new();
    let mut effective_libs: Vec<ExternalLibRequest> = proactive_libs.to_vec();
    let mut current_sysroot_digests: Option<SysrootManifestDigests> = None;
    let mut selected_mode: Option<LinkMode> = None;

    let caps = if is_remote_link
        || manifest_env_ctx.real_manifest_mount_eligible
        || manifest_env_ctx.real_manifest_mount_any_crate_eligible
        || manifest_env_ctx.proactive_manifest_env_key.is_some()
        || (!manifest_env_ctx.has_user_src_remap
            && manifest_env_ctx.is_workspace_crate
            && manifest_env_ctx.input_rs_is_relative)
    {
        match tokio::time::timeout(
            Duration::from_secs(2),
            exec_client.get_cluster_status(GetClusterStatusRequest { host_triple: None }),
        )
        .await
        {
            Ok(Ok(resp)) => ClusterCapabilities::from_status(&resp.into_inner()),
            Ok(Err(err)) => {
                if is_remote_link {
                    tracing::debug!(
                        error = %err,
                        "GetClusterStatus failed for remote-link capability check; falling back"
                    );
                    return Ok(RemoteExecuteOutcome::Fallback {
                        disable_shardable_fallback: false,
                        reason: Some("direct_cluster_status_failed".to_string()),
                    });
                }
                tracing::debug!(
                    error = %err,
                    "GetClusterStatus failed for direct manifest-mount check; assuming unavailable"
                );
                ClusterCapabilities::default()
            }
            Err(_) => {
                if is_remote_link {
                    tracing::debug!(
                        "GetClusterStatus timed out for remote-link capability check; falling back"
                    );
                    return Ok(RemoteExecuteOutcome::Fallback {
                        disable_shardable_fallback: false,
                        reason: Some("direct_cluster_status_timeout".to_string()),
                    });
                }
                tracing::debug!(
                    "GetClusterStatus timed out for direct manifest-mount check; assuming unavailable"
                );
                ClusterCapabilities::default()
            }
        }
    } else {
        ClusterCapabilities::default()
    };

    if is_remote_link
        && crate::worker::toolchain::is_darwin_target(&req.target_triple)
        && debuginfo_enabled
        && !caps.has_darwin_dsymutil_worker
    {
        return Ok(RemoteExecuteOutcome::Fallback {
            disable_shardable_fallback: false,
            reason: Some("darwin_debuginfo_local_link".to_string()),
        });
    }

    let can_mount_real_manifest =
        manifest_env_ctx.real_manifest_mount_eligible && caps.has_manifest_dir_mount_worker;
    let can_mount_real_manifest_any_crate =
        manifest_env_ctx.real_manifest_mount_any_crate_eligible
            && caps.has_manifest_dir_mount_worker;
    let mut preserve_manifest_env_paths = false;
    let mut manifest_retry_done = false;
    if let Some(key) = manifest_env_ctx.proactive_manifest_env_key {
        if can_mount_real_manifest {
            preserve_manifest_env_paths = true;
        } else if is_test_crate {
            return Ok(RemoteExecuteOutcome::Fallback {
                disable_shardable_fallback: true,
                reason: Some(format!("test_manifest_env_dep:{key}")),
            });
        }
    }
    apply_direct_layout_and_env(
        &mut req,
        mapping,
        config,
        manifest_env_ctx,
        manifest_dir,
        cwd,
        client_env,
        preserve_manifest_env_paths,
        caps.has_workspace_layout_worker,
    );

    if is_remote_link {
        base_data = if should_prepare_base_sysroot(
            is_proc_macro_crate,
            &req.target_triple,
            req.client_glibc,
            caps,
            needs_external_sysroot,
        ) {
            let target = req.target_triple.clone();
            tokio::task::spawn_blocking(move || build_client_base_sysroot_with_data(&target))
                .await
                .ok()
                .and_then(Result::ok)
                .map(Arc::new)
        } else {
            None
        };
        let initial_sysroot_bundle = if let Some(ref bd) = base_data {
            if needs_external_sysroot {
                match build_augmented_sysroot_direct(
                    bd,
                    external_search_dirs,
                    external_framework_search_dirs,
                    &in_target_native_paths,
                    &effective_libs,
                    !is_proc_macro_crate,
                    config.client.bwob_max_external_static_bytes,
                    min_macos_version,
                    &mut stub_cache,
                )
                .await
                {
                    Ok(Ok(bundle)) => Some(bundle),
                    Ok(Err(err)) => {
                        tracing::debug!(
                            error = %err,
                            "direct proactive build_augmented_sysroot failed; falling back"
                        );
                        None
                    }
                    Err(err) => {
                        tracing::debug!(
                            error = %err,
                            "direct proactive build_augmented_sysroot task failed; falling back"
                        );
                        None
                    }
                }
            } else if bd.bundle.metadata.flavor == SysrootFlavor::Darwin
                && min_macos_version.is_some()
            {
                match crate::client::sysroot::darwin::build_darwin_metadata_override(
                    bd,
                    min_macos_version,
                ) {
                    Ok((metadata, md, mb)) => {
                        let mut bundle = bd.bundle.clone();
                        bundle.metadata = metadata;
                        bundle.metadata_digest = Some(md);
                        bundle.metadata_bytes = Some(mb);
                        Some(bundle)
                    }
                    Err(err) => {
                        tracing::debug!(
                            error = %err,
                            ?min_macos_version,
                            "direct Darwin metadata override failed; falling back"
                        );
                        None
                    }
                }
            } else {
                Some(bd.bundle.clone())
            }
        } else {
            None
        };
        let Some(selected) = select_remote_link_mode(
            is_proc_macro_crate,
            &req.target_triple,
            req.client_glibc,
            caps,
            initial_sysroot_bundle.is_some(),
            needs_external_sysroot,
        ) else {
            tracing::debug!(
                is_proc_macro = is_proc_macro_crate,
                needs_external_sysroot,
                ?caps,
                has_base_sysroot = initial_sysroot_bundle.is_some(),
                "cluster has no compatible remote link worker for target; falling back"
            );
            return Ok(RemoteExecuteOutcome::Fallback {
                disable_shardable_fallback: preserve_manifest_env_paths,
                reason: Some("no_compatible_link_worker".to_string()),
            });
        };
        selected_mode = Some(selected);
        req.link_mode = selected as i32;
        req.no_cache = should_set_no_cache_for_remote_link(
            true,
            is_proc_macro_crate,
            Some(selected),
            config.client.no_cache,
            config.client.cache_linked_binaries,
        );
        req.max_worker_glibc = if selected == LinkMode::WorkerNativeLibc {
            req.client_glibc
        } else {
            None
        };
        if selected == LinkMode::ClientVirtualSysroot {
            if !is_proc_macro_crate
                && (!crate::worker::toolchain::is_darwin_target(&req.target_triple)
                    || !debuginfo_enabled)
            {
                req.allow_cgu_sharding =
                    should_allow_cgu_sharding(config.client.cgu_sharding, false);
            }
            if let Some(bundle) = initial_sysroot_bundle {
                let digests = SysrootManifestDigests::from_bundle(&bundle);
                upsert_sysroot_manifest_entries(&mut req.input_manifest, &digests);
                insert_sysroot_bundle_blobs(blobs, bundle);
                current_sysroot_digests = Some(digests);
            }
            if !is_proc_macro_crate
                && !in_target_native_dirs.is_empty()
                && let Err(err) = append_in_target_native_so_stubs_sync(
                    &mut req.input_manifest,
                    blobs,
                    in_target_native_dirs,
                    &mut stub_cache,
                )
            {
                tracing::debug!(
                    error = %err,
                    "direct append_in_target_native_so_stubs_sync failed; falling back locally"
                );
                return Ok(RemoteExecuteOutcome::Fallback {
                    disable_shardable_fallback: preserve_manifest_env_paths,
                    reason: Some("in_target_native_stubs_failed".to_string()),
                });
            }
        }
    }

    let mut reactive_retry_count: u8 = 0;
    'reactive: loop {
        let reject_manifest_path_env_dep =
            !preserve_manifest_env_paths && (is_test_crate || can_mount_real_manifest);
        let action_key = compute_action_key(&req);
        if !req.no_cache {
            let secondary_action_key = crate::action_key::compute_sharded_action_key(&req);
            let bitcode_action_key = crate::action_key::compute_bitcode_sharded_action_key(&req);
            let resp = exec_client
                .get_action_result(GetActionResultRequest {
                    action_key,
                    secondary_action_key,
                    omit_output_blobs: emit_stubs,
                    session_id: String::new(),
                    max_worker_glibc: if req.link_mode == LinkMode::WorkerNativeLibc as i32 {
                        req.max_worker_glibc
                    } else {
                        None
                    },
                    bitcode_action_key,
                    is_linked_binary: crate::action_key::request_is_linked_binary(&req),
                })
                .await?
                .into_inner();
            if resp.hit
                && let Some(result) = resp.result
                && result.exit_code == 0
                && crate::client::daemon::linked_glibc_compatible_for_request(&req, &result)
            {
                match finalize_remote_success(
                    &cas_client,
                    &result,
                    &resp.inline_blobs,
                    mapping,
                    client_env,
                    dag_store,
                    direct_dep_entries,
                    emit_stubs,
                    is_proc_macro_crate,
                    reject_manifest_path_env_dep,
                    !preserve_manifest_env_paths,
                    dag_native_libs,
                    host_build_recipe,
                    shadow_taint_record,
                )
                .await
                {
                    Ok(out) => return Ok(RemoteExecuteOutcome::Completed(out)),
                    Err(MaterializeError::NotFound(digest)) => {
                        tracing::warn!(
                            %digest,
                            "action cache output missing from CAS; falling through to Execute"
                        );
                    }
                    Err(MaterializeError::EnvDepMismatch(mismatch)) => {
                        tracing::warn!(
                            key = %mismatch.key,
                            "cached remote output failed # env-dep verification; falling back locally"
                        );
                        return Ok(RemoteExecuteOutcome::Fallback {
                            disable_shardable_fallback: preserve_manifest_env_paths,
                            reason: Some("materialize_env_dep_mismatch".to_string()),
                        });
                    }
                    Err(MaterializeError::ManifestEnvDep(key)) => {
                        if can_mount_real_manifest
                            && !preserve_manifest_env_paths
                            && !manifest_retry_done
                        {
                            preserve_manifest_env_paths = true;
                            manifest_retry_done = true;
                            apply_direct_layout_and_env(
                                &mut req,
                                mapping,
                                config,
                                manifest_env_ctx,
                                manifest_dir,
                                cwd,
                                client_env,
                                true,
                                caps.has_workspace_layout_worker,
                            );
                            continue 'reactive;
                        }
                        let reason = if is_test_crate {
                            format!("test_manifest_env_dep:{key}")
                        } else {
                            format!("manifest_env_dep:{key}")
                        };
                        tracing::warn!(
                            key,
                            is_test_crate,
                            "cached remote output depends on compile-time manifest path env var; falling back"
                        );
                        return Ok(RemoteExecuteOutcome::Fallback {
                            disable_shardable_fallback: true,
                            reason: Some(reason),
                        });
                    }
                    Err(MaterializeError::CanonicalOutPathLeak) => {
                        tracing::warn!(
                            "cached remote output embeds canonical OUT_DIR path; falling back locally"
                        );
                        return Ok(RemoteExecuteOutcome::Fallback {
                            disable_shardable_fallback: true,
                            reason: Some("out_dir_path_baked_in_output".to_string()),
                        });
                    }
                    Err(MaterializeError::CanonicalSrcPathLeak) => {
                        if can_mount_real_manifest_any_crate
                            && !preserve_manifest_env_paths
                            && !manifest_retry_done
                        {
                            preserve_manifest_env_paths = true;
                            manifest_retry_done = true;
                            apply_direct_layout_and_env(
                                &mut req,
                                mapping,
                                config,
                                manifest_env_ctx,
                                manifest_dir,
                                cwd,
                                client_env,
                                true,
                                caps.has_workspace_layout_worker,
                            );
                            continue 'reactive;
                        }
                        tracing::warn!(
                            "cached remote output embeds canonical source path; falling back locally"
                        );
                        return Ok(RemoteExecuteOutcome::Fallback {
                            disable_shardable_fallback: true,
                            reason: Some("src_dir_path_baked_in_output".to_string()),
                        });
                    }
                    Err(MaterializeError::Other(err)) => return Err(err),
                }
            }
        }

        let mut all_digests: Vec<String> = Vec::with_capacity(blobs.len() + stub_input_paths.len());
        let mut seen_digests: HashSet<&str> =
            HashSet::with_capacity(blobs.len() + stub_input_paths.len());
        for d in blobs.keys() {
            if seen_digests.insert(d.as_str()) {
                all_digests.push(d.clone());
            }
        }
        for d in stub_input_paths.keys() {
            if seen_digests.insert(d.as_str()) {
                all_digests.push(d.clone());
            }
        }
        if !all_digests.is_empty() {
            let missing = cas_client
                .find_missing_blobs(FindMissingBlobsRequest {
                    digests: all_digests,
                    crates_io_hints: req.crates_io_hints.clone(),
                    session_id: String::new(),
                })
                .await?
                .into_inner()
                .missing_digests;
            let missing_stubs = find_missing_stubs_direct(&missing, blobs, stub_input_paths);
            if !missing_stubs.is_empty() {
                return Ok(RemoteExecuteOutcome::MissingStubs(missing_stubs));
            }
            upload_missing_blobs(&mut cas_client, blobs, &missing).await?;
        }

        for attempt in 0..2 {
            let mut stream = exec_client.execute(req.clone()).await?.into_inner();
            let mut retry_missing: Option<Vec<String>> = None;

            while let Some(ev) = stream.message().await? {
                match ev.event {
                    Some(execute_event::Event::AcceptedJobId(_)) => {}
                    Some(execute_event::Event::PipelinedMetadata(_)) => {}
                    Some(execute_event::Event::MissingBlobs(missing)) => {
                        let missing_stubs =
                            find_missing_stubs_direct(&missing.digests, blobs, stub_input_paths);
                        if !missing_stubs.is_empty() {
                            return Ok(RemoteExecuteOutcome::MissingStubs(missing_stubs));
                        }
                        retry_missing = Some(missing.digests);
                        break;
                    }
                    Some(execute_event::Event::Completed(result)) => {
                        if result.exit_code == 0 {
                            if !crate::client::daemon::linked_glibc_compatible_for_request(
                                &req, &result,
                            ) {
                                tracing::warn!(
                                    "remote linked_glibc incompatible with client glibc; falling back locally"
                                );
                                return Ok(RemoteExecuteOutcome::Fallback {
                                    disable_shardable_fallback: preserve_manifest_env_paths,
                                    reason: Some("linked_glibc_incompatible".to_string()),
                                });
                            }
                            match finalize_remote_success(
                                &cas_client,
                                &result,
                                &ev.inline_blobs,
                                mapping,
                                client_env,
                                dag_store,
                                direct_dep_entries,
                                emit_stubs,
                                is_proc_macro_crate,
                                reject_manifest_path_env_dep,
                                !preserve_manifest_env_paths,
                                dag_native_libs,
                                host_build_recipe,
                                shadow_taint_record,
                            )
                            .await
                            {
                                Ok(out) => return Ok(RemoteExecuteOutcome::Completed(out)),
                                Err(MaterializeError::NotFound(digest)) => {
                                    tracing::warn!(
                                        %digest,
                                        "executed output missing from CAS; falling back locally"
                                    );
                                    return Ok(RemoteExecuteOutcome::Fallback {
                                        disable_shardable_fallback: preserve_manifest_env_paths,
                                        reason: Some("materialize_blob_not_found".to_string()),
                                    });
                                }
                                Err(MaterializeError::EnvDepMismatch(mismatch)) => {
                                    tracing::warn!(
                                        key = %mismatch.key,
                                        "remote output failed # env-dep verification; falling back locally"
                                    );
                                    return Ok(RemoteExecuteOutcome::Fallback {
                                        disable_shardable_fallback: preserve_manifest_env_paths,
                                        reason: Some("materialize_env_dep_mismatch".to_string()),
                                    });
                                }
                                Err(MaterializeError::ManifestEnvDep(key)) => {
                                    if can_mount_real_manifest
                                        && !preserve_manifest_env_paths
                                        && !manifest_retry_done
                                    {
                                        preserve_manifest_env_paths = true;
                                        manifest_retry_done = true;
                                        apply_direct_layout_and_env(
                                            &mut req,
                                            mapping,
                                            config,
                                            manifest_env_ctx,
                                            manifest_dir,
                                            cwd,
                                            client_env,
                                            true,
                                            caps.has_workspace_layout_worker,
                                        );
                                        continue 'reactive;
                                    }
                                    let reason = if is_test_crate {
                                        format!("test_manifest_env_dep:{key}")
                                    } else {
                                        format!("manifest_env_dep:{key}")
                                    };
                                    tracing::warn!(
                                        key,
                                        is_test_crate,
                                        "remote output depends on compile-time manifest path env var; falling back"
                                    );
                                    return Ok(RemoteExecuteOutcome::Fallback {
                                        disable_shardable_fallback: true,
                                        reason: Some(reason),
                                    });
                                }
                                Err(MaterializeError::CanonicalOutPathLeak) => {
                                    tracing::warn!(
                                        "remote output embeds canonical OUT_DIR path; falling back locally"
                                    );
                                    return Ok(RemoteExecuteOutcome::Fallback {
                                        disable_shardable_fallback: true,
                                        reason: Some("out_dir_path_baked_in_output".to_string()),
                                    });
                                }
                                Err(MaterializeError::CanonicalSrcPathLeak) => {
                                    if can_mount_real_manifest_any_crate
                                        && !preserve_manifest_env_paths
                                        && !manifest_retry_done
                                    {
                                        preserve_manifest_env_paths = true;
                                        manifest_retry_done = true;
                                        apply_direct_layout_and_env(
                                            &mut req,
                                            mapping,
                                            config,
                                            manifest_env_ctx,
                                            manifest_dir,
                                            cwd,
                                            client_env,
                                            true,
                                            caps.has_workspace_layout_worker,
                                        );
                                        continue 'reactive;
                                    }
                                    tracing::warn!(
                                        "remote output embeds canonical source path; falling back locally"
                                    );
                                    return Ok(RemoteExecuteOutcome::Fallback {
                                        disable_shardable_fallback: true,
                                        reason: Some("src_dir_path_baked_in_output".to_string()),
                                    });
                                }
                                Err(MaterializeError::Other(err)) => return Err(err),
                            }
                        } else {
                            let stderr = rewrite_stderr(&result.stderr, mapping);
                            if should_fallback_on_compile_error(
                                &stderr,
                                manifest_dir,
                                cwd,
                                client_env,
                            ) {
                                tracing::debug!(
                                    exit_code = result.exit_code,
                                    "remote compile error matched local fallback heuristic; falling back"
                                );
                                return Ok(RemoteExecuteOutcome::Fallback {
                                    disable_shardable_fallback: preserve_manifest_env_paths,
                                    reason: Some("compile_error_local_fallback".to_string()),
                                });
                            } else if has_shadow_tainted_inputs
                                && stderr_indicates_crate_svh_mismatch(&stderr)
                            {
                                tracing::debug!(
                                    exit_code = result.exit_code,
                                    "direct remote shadow-tainted compile failed with crate SVH mismatch; falling back locally"
                                );
                                return Ok(RemoteExecuteOutcome::Fallback {
                                    disable_shardable_fallback: true,
                                    reason: Some("shadow_svh_mismatch_local_fallback".to_string()),
                                });
                            }
                            return Ok(RemoteExecuteOutcome::Completed(WrapOutput {
                                exit_code: result.exit_code,
                                stdout: result.stdout,
                                stderr,
                            }));
                        }
                    }
                    Some(execute_event::Event::TryLocalReason(reason)) => {
                        tracing::warn!(%reason, "coordinator advised TryLocal");
                        return Ok(RemoteExecuteOutcome::Fallback {
                            disable_shardable_fallback: preserve_manifest_env_paths,
                            reason: Some(reason),
                        });
                    }
                    Some(execute_event::Event::UnavailableReason(reason)) => {
                        tracing::warn!(%reason, "coordinator unavailable for job");
                        return Ok(RemoteExecuteOutcome::Fallback {
                            disable_shardable_fallback: preserve_manifest_env_paths,
                            reason: Some(reason),
                        });
                    }
                    Some(execute_event::Event::LinkFallback(fb)) => {
                        if selected_mode == Some(LinkMode::ClientVirtualSysroot)
                            && !fb.missing_native_libs.is_empty()
                            && reactive_retry_count == 0
                            && let Some(ref bd) = base_data
                            && merge_reactive_lib_requests(
                                &mut effective_libs,
                                &fb.missing_native_libs,
                            )
                        {
                            match build_augmented_sysroot_direct(
                                bd,
                                external_search_dirs,
                                external_framework_search_dirs,
                                &in_target_native_paths,
                                &effective_libs,
                                !is_proc_macro_crate,
                                config.client.bwob_max_external_static_bytes,
                                min_macos_version,
                                &mut stub_cache,
                            )
                            .await
                            {
                                Ok(Ok(new_bundle)) => {
                                    let new_digests =
                                        SysrootManifestDigests::from_bundle(&new_bundle);
                                    if current_sysroot_digests.as_ref() != Some(&new_digests) {
                                        upsert_sysroot_manifest_entries(
                                            &mut req.input_manifest,
                                            &new_digests,
                                        );
                                        if let Some(old_digests) = current_sysroot_digests.take() {
                                            for old_digest in std::iter::once(old_digests.primary)
                                                .chain(old_digests.metadata)
                                                .chain(old_digests.ext)
                                            {
                                                if !req
                                                    .input_manifest
                                                    .iter()
                                                    .any(|e| e.digest == old_digest)
                                                {
                                                    blobs.remove(&old_digest);
                                                }
                                            }
                                        }
                                        insert_sysroot_bundle_blobs(blobs, new_bundle);
                                        current_sysroot_digests = Some(new_digests);
                                        reactive_retry_count = 1;
                                        continue 'reactive;
                                    }
                                    tracing::debug!(
                                        missing_native_libs = ?fb.missing_native_libs,
                                        "direct reactive augmented sysroot digest unchanged; falling back locally"
                                    );
                                }
                                Ok(Err(err)) => {
                                    tracing::debug!(
                                        error = %err,
                                        missing_native_libs = ?fb.missing_native_libs,
                                        "direct reactive augmented sysroot build rejected; falling back locally"
                                    );
                                }
                                Err(err) => {
                                    tracing::debug!(
                                        error = %err,
                                        missing_native_libs = ?fb.missing_native_libs,
                                        "direct reactive augmented sysroot task failed; falling back locally"
                                    );
                                }
                            }
                        }
                        tracing::warn!(
                            reason = %fb.reason,
                            missing_native_libs = ?fb.missing_native_libs,
                            "remote link fallback"
                        );
                        return Ok(RemoteExecuteOutcome::Fallback {
                            disable_shardable_fallback: preserve_manifest_env_paths,
                            reason: Some(fb.reason),
                        });
                    }
                    None => {}
                }
            }

            if let Some(missing_digests) = retry_missing
                && attempt == 0
            {
                upload_missing_blobs(&mut cas_client, blobs, &missing_digests).await?;
                continue;
            }

            return Ok(RemoteExecuteOutcome::Fallback {
                disable_shardable_fallback: preserve_manifest_env_paths,
                reason: Some("direct_remote_fallback".to_string()),
            });
        }

        return Ok(RemoteExecuteOutcome::Fallback {
            disable_shardable_fallback: preserve_manifest_env_paths,
            reason: Some("direct_remote_fallback".to_string()),
        });
    }
}

async fn upload_missing_blobs(
    cas_client: &mut CasServiceClient<CoordinatorChannel>,
    blobs: &HashMap<String, Vec<u8>>,
    missing_digests: &[String],
) -> anyhow::Result<()> {
    const MAX_BATCH_BLOBS: usize = 64;
    const MAX_BATCH_BYTES: u64 = 32 * 1024 * 1024;

    if missing_digests.is_empty() {
        return Ok(());
    }

    let mut seen = HashSet::with_capacity(missing_digests.len());
    let mut batches: Vec<Vec<Vec<BlobChunk>>> = Vec::new();
    let mut current_batch: Vec<Vec<BlobChunk>> = Vec::new();
    let mut current_bytes: u64 = 0;

    for digest in missing_digests {
        if !seen.insert(digest.as_str()) {
            continue;
        }
        let data = blobs
            .get(digest)
            .with_context(|| format!("missing local blob for digest {digest}"))?;
        let est_bytes = data.len() as u64;
        let chunks = encode_blob_chunks(digest, data)?;
        if !current_batch.is_empty()
            && (current_batch.len() >= MAX_BATCH_BLOBS
                || current_bytes.saturating_add(est_bytes) > MAX_BATCH_BYTES)
        {
            batches.push(std::mem::take(&mut current_batch));
            current_bytes = 0;
        }
        current_bytes = current_bytes.saturating_add(est_bytes);
        current_batch.push(chunks);
    }
    if !current_batch.is_empty() {
        batches.push(current_batch);
    }

    let mut batch_supported = true;
    for batch in batches {
        if batch_supported {
            let all_chunks: Vec<BlobChunk> = batch.iter().flatten().cloned().collect();
            match cas_client
                .batch_upload_blobs(tokio_stream::iter(all_chunks))
                .await
            {
                Ok(_) => continue,
                Err(status) if status.code() == Code::Unimplemented => {
                    batch_supported = false;
                }
                Err(status) => return Err(status.into()),
            }
        }
        for chunks in batch {
            cas_client.upload_blob(tokio_stream::iter(chunks)).await?;
        }
    }
    Ok(())
}

async fn download_verified_blob(
    cas_client: &CasServiceClient<CoordinatorChannel>,
    digest: &str,
    expected_size: u64,
) -> Result<Vec<u8>, MaterializeError> {
    CasStore::validate_digest(digest).map_err(|e| MaterializeError::Other(e.into()))?;

    let mut client = cas_client.clone();
    let mut stream = match client
        .download_blob(DownloadBlobRequest {
            digest: digest.to_string(),
            preferred_zstd_level: 0,
        })
        .await
    {
        Ok(resp) => resp.into_inner(),
        Err(status) if status.code() == Code::NotFound => {
            return Err(MaterializeError::NotFound(digest.to_string()));
        }
        Err(status) => return Err(MaterializeError::Other(status.into())),
    };

    let initial_cap = usize::try_from(expected_size)
        .unwrap_or(usize::MAX)
        .min(16 * 1024 * 1024);
    let mut buf = Vec::with_capacity(initial_cap);
    let mut chunk_idx = 0usize;
    let mut declared_total = 0u64;
    let mut expected_offset = 0u64;

    loop {
        let maybe_chunk = match stream.message().await {
            Ok(c) => c,
            Err(status) if status.code() == Code::NotFound => {
                return Err(MaterializeError::NotFound(digest.to_string()));
            }
            Err(status) => return Err(MaterializeError::Other(status.into())),
        };
        let Some(chunk) = maybe_chunk else {
            break;
        };

        if chunk_idx == 0 {
            if chunk.digest != digest {
                return Err(MaterializeError::Other(anyhow::anyhow!(
                    "DownloadBlob chunk 0 digest mismatch: expected {}, got {}",
                    digest,
                    chunk.digest
                )));
            }
            if chunk.offset != 0 {
                return Err(MaterializeError::Other(anyhow::anyhow!(
                    "DownloadBlob chunk 0 offset must be 0, got {}",
                    chunk.offset
                )));
            }
            declared_total = chunk.total_size;
        } else {
            if !chunk.digest.is_empty() && chunk.digest != digest {
                return Err(MaterializeError::Other(anyhow::anyhow!(
                    "DownloadBlob chunk {chunk_idx} digest mismatch: expected {}, got {}",
                    digest,
                    chunk.digest
                )));
            }
            if chunk.total_size != 0 && chunk.total_size != declared_total {
                return Err(MaterializeError::Other(anyhow::anyhow!(
                    "DownloadBlob chunk {chunk_idx} total_size mismatch: expected {}, got {}",
                    declared_total,
                    chunk.total_size
                )));
            }
            if declared_total == 0 || chunk.raw_len == 0 {
                return Err(MaterializeError::Other(anyhow::anyhow!(
                    "DownloadBlob unexpected empty or trailing chunk {chunk_idx} for {digest}"
                )));
            }
        }

        if chunk.offset != expected_offset {
            return Err(MaterializeError::Other(anyhow::anyhow!(
                "DownloadBlob non-contiguous offset: expected {}, got {}",
                expected_offset,
                chunk.offset
            )));
        }

        let raw_len = usize::try_from(chunk.raw_len).map_err(|_| {
            MaterializeError::Other(anyhow::anyhow!("DownloadBlob chunk raw_len overflow"))
        })?;
        let raw = decompress_chunk(&chunk.zstd_data, raw_len)
            .map_err(|e| MaterializeError::Other(e.into()))?;
        let next_offset = expected_offset
            .checked_add(raw.len() as u64)
            .ok_or_else(|| {
                MaterializeError::Other(anyhow::anyhow!("DownloadBlob size overflow for {digest}"))
            })?;
        if next_offset > declared_total {
            return Err(MaterializeError::Other(anyhow::anyhow!(
                "DownloadBlob exceeded declared total_size for {digest}: {next_offset} > {declared_total}"
            )));
        }
        buf.extend_from_slice(&raw);
        expected_offset = next_offset;
        chunk_idx += 1;
    }

    if chunk_idx == 0 {
        return Err(MaterializeError::Other(anyhow::anyhow!(
            "empty DownloadBlob stream for {digest}"
        )));
    }
    if expected_offset != declared_total || expected_offset != expected_size {
        return Err(MaterializeError::Other(anyhow::anyhow!(
            "DownloadBlob size mismatch for {digest}: got {expected_offset}, declared {declared_total}, expected {expected_size}"
        )));
    }

    let actual_digest = blake3::hash(&buf).to_hex().to_string();
    if actual_digest != digest {
        return Err(MaterializeError::Other(anyhow::anyhow!(
            "DownloadBlob BLAKE3 mismatch: expected {digest}, got {actual_digest}"
        )));
    }

    Ok(buf)
}

fn validate_output_rel_path(rel_path: &str) -> anyhow::Result<PathBuf> {
    if rel_path.is_empty() || rel_path.contains('\0') {
        anyhow::bail!("invalid output rel_path: {rel_path:?}");
    }
    if rel_path.split('/').any(|seg| seg == "." || seg == "..") {
        anyhow::bail!("output rel_path contains '.' or '..': {rel_path:?}");
    }
    let path = Path::new(rel_path);
    let mut has_normal = false;
    for comp in path.components() {
        match comp {
            Component::Normal(_) => has_normal = true,
            _ => anyhow::bail!("non-normal component in output rel_path: {rel_path:?}"),
        }
    }
    if !has_normal {
        anyhow::bail!("empty output rel_path: {rel_path:?}");
    }
    Ok(path.to_path_buf())
}

/// Platform-independent testable inner codesign helper (gated `#[cfg(any(target_os = "macos", test))]`
/// so Linux non-test `clippy --all-targets -- -D warnings` has zero `dead_code` warnings).
#[cfg(any(target_os = "macos", test))]
fn codesign_macho_file_with_runner<F>(
    path: &Path,
    is_executable: bool,
    run_codesign: F,
) -> anyhow::Result<bool>
where
    F: FnOnce(&Path) -> anyhow::Result<()>,
{
    use std::io::Read;

    if !is_executable {
        return Ok(false);
    }
    let mut file = fs::File::open(path)?;
    let mut header = [0u8; 16];
    let mut read = 0usize;
    while read < header.len() {
        match file.read(&mut header[read..]) {
            Ok(0) => return Ok(false),
            Ok(n) => read += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
    const MH_MAGIC_64: [u8; 4] = [0xcf, 0xfa, 0xed, 0xfe];
    const MH_EXECUTE: u32 = 2;
    if header[0..4] != MH_MAGIC_64 {
        return Ok(false);
    }
    let filetype = u32::from_le_bytes([header[12], header[13], header[14], header[15]]);
    if filetype != MH_EXECUTE {
        return Ok(false);
    }
    run_codesign(path)?;
    Ok(true)
}

/// Runs `codesign --force --sign - <path>` on a staged executable file BEFORE atomic
/// `persist`/`rename` when `is_executable` is true and the file starts with a 16+ byte
/// Mach-O 64-bit header having `MH_MAGIC_64` (`[0xcf, 0xfa, 0xed, 0xfe]`) and
/// `filetype == MH_EXECUTE` (`2`), skipping `.dSYM` DWARF bundles (`MH_DSYM = 10`),
/// objects (`MH_OBJECT = 1`), and dylibs (`MH_DYLIB = 6`). Zero-cost no-op on non-macOS hosts.
fn maybe_codesign_staged_macho(path: &Path, is_executable: bool) -> anyhow::Result<()> {
    #[cfg(target_os = "macos")]
    {
        codesign_macho_file_with_runner(path, is_executable, |p| {
            let run = |prog: &str| {
                std::process::Command::new(prog)
                    .args(["--force", "--sign", "-"])
                    .arg(p)
                    .stdin(Stdio::null())
                    .env_remove("SHARDC_AUTH_TOKEN")
                    .output()
            };
            let output = match run("/usr/bin/codesign") {
                Ok(out) => out,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => run("codesign")
                    .with_context(|| format!("failed to invoke codesign on {}", p.display()))?,
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!("failed to invoke /usr/bin/codesign on {}", p.display())
                    });
                }
            };
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                anyhow::bail!(
                    "codesign --force --sign - {} failed ({}): {}",
                    p.display(),
                    output.status,
                    stderr.trim()
                );
            }
            Ok(())
        })?;
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (path, is_executable);
        Ok(())
    }
}

fn copy_staged_to_dest_atomic(
    staged_path: &Path,
    dest: &Path,
    is_executable: bool,
    unlink_staged: bool,
) -> anyhow::Result<()> {
    let dest_parent = dest
        .parent()
        .ok_or_else(|| anyhow::anyhow!("output path {} has no parent", dest.display()))?;
    let mut src = fs::File::open(staged_path)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dest_parent)?;
    std::io::copy(&mut src, &mut tmp)?;
    tmp.as_file().flush()?;
    let mode = if is_executable { 0o755 } else { 0o644 };
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    let tmp_path = tmp.into_temp_path();
    maybe_codesign_staged_macho(&tmp_path, is_executable)?;
    tmp_path.persist(dest).map_err(|e| e.error)?;
    if unlink_staged {
        let _ = fs::remove_file(staged_path);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn materialize_remote_outputs(
    result: &ActionResult,
    output_blobs: &HashMap<String, Vec<u8>>,
    staged_output_files: &HashMap<String, PathBuf>,
    mapping: &PathMapping,
    client_env: &HashMap<String, String>,
    dag_store: &DagStore,
    direct_dep_entries: &[DepEntry],
    pipelined_emitted: Option<&EmittedPipelinedMetadata>,
    stream_stdio: bool,
    emit_stubs: bool,
    is_proc_macro_crate: bool,
    reject_manifest_path_env_dep: bool,
    reject_canonical_src_path_leak: bool,
    dag_native_libs: &[NativeLibSpec],
    host_build_recipe: Option<&BuildRecipe>,
    shadow_taint_record: Option<&ShadowTaintRecord>,
) -> Result<WrapOutput, MaterializeError> {
    enum StagedContent<'a> {
        Stub(StubMetadata),
        Real {
            data: std::borrow::Cow<'a, [u8]>,
            is_executable: bool,
        },
        StagedFile {
            path: &'a Path,
            is_executable: bool,
        },
    }

    struct StagedOutput<'a> {
        rel_path: PathBuf,
        content: StagedContent<'a>,
        digest: &'a str,
        kind: ArtifactKind,
    }

    let mut staged: Vec<StagedOutput<'_>> = Vec::with_capacity(result.outputs.len());
    let mut staged_digest_uses: HashMap<&str, usize> = HashMap::new();

    // Validate digests and rewrite every `.d` `# env-dep:` BEFORE persisting any file or stub.
    for output in &result.outputs {
        let rel_path = validate_output_rel_path(&output.rel_path)?;
        let kind = ArtifactKind::from_path(&rel_path);
        let is_pipelined = pipelined_emitted
            .is_some_and(|pm| rel_path == pm.rel_path && output.digest == pm.digest);
        let content = if emit_stubs && is_stub_eligible_output(&output.rel_path) {
            CasStore::validate_digest(&output.digest)
                .map_err(|e| MaterializeError::Other(e.into()))?;
            let linked_glibc = if kind == ArtifactKind::So {
                result.linked_glibc.map(|g| (g.major, g.minor))
            } else {
                None
            };
            StagedContent::Stub(StubMetadata {
                digest: output.digest.clone(),
                size_bytes: output.size_bytes,
                is_executable: output.is_executable,
                artifact_kind: StubArtifactKind::from_path(&rel_path),
                linked_glibc,
            })
        } else if let Some(raw) = output_blobs.get(&output.digest) {
            if raw.len() as u64 != output.size_bytes {
                return Err(MaterializeError::Other(anyhow::anyhow!(
                    "output blob {} size mismatch: expected {}, got {}",
                    output.digest,
                    output.size_bytes,
                    raw.len()
                )));
            }
            let data = if output.rel_path.ends_with(".d") {
                if reject_manifest_path_env_dep
                    && let Some(key) = find_manifest_path_env_dep(raw)
                {
                    return Err(MaterializeError::ManifestEnvDep(key));
                }
                std::borrow::Cow::Owned(
                    rewrite_dep_info_and_verify_env(raw, mapping, client_env)
                        .map_err(MaterializeError::EnvDepMismatch)?,
                )
            } else {
                std::borrow::Cow::Borrowed(raw.as_slice())
            };
            StagedContent::Real {
                data,
                is_executable: output.is_executable,
            }
        } else if let Some(staged_path) = staged_output_files.get(&output.digest) {
            let meta = fs::symlink_metadata(staged_path)
                .map_err(|e| MaterializeError::Other(e.into()))?;
            if !meta.file_type().is_file() {
                return Err(MaterializeError::Other(anyhow::anyhow!(
                    "staged output {} is not a regular file",
                    staged_path.display()
                )));
            }
            if meta.len() != output.size_bytes {
                return Err(MaterializeError::Other(anyhow::anyhow!(
                    "staged output {} size mismatch: expected {}, got {}",
                    output.digest,
                    output.size_bytes,
                    meta.len()
                )));
            }
            if output.rel_path.ends_with(".d") {
                let raw = fs::read(staged_path).map_err(|e| MaterializeError::Other(e.into()))?;
                if reject_manifest_path_env_dep
                    && let Some(key) = find_manifest_path_env_dep(&raw)
                {
                    return Err(MaterializeError::ManifestEnvDep(key));
                }
                let rewritten = rewrite_dep_info_and_verify_env(&raw, mapping, client_env)
                    .map_err(MaterializeError::EnvDepMismatch)?;
                StagedContent::Real {
                    data: std::borrow::Cow::Owned(rewritten),
                    is_executable: output.is_executable,
                }
            } else {
                if !is_pipelined {
                    *staged_digest_uses.entry(output.digest.as_str()).or_insert(0) += 1;
                }
                StagedContent::StagedFile {
                    path: staged_path.as_path(),
                    is_executable: output.is_executable,
                }
            }
        } else {
            return Err(MaterializeError::NotFound(output.digest.clone()));
        };
        staged.push(StagedOutput {
            rel_path,
            content,
            digest: &output.digest,
            kind,
        });
    }

    if result.embeds_canonical_out_path {
        return Err(MaterializeError::CanonicalOutPathLeak);
    }
    if result.embeds_canonical_src_path && reject_canonical_src_path_leak {
        return Err(MaterializeError::CanonicalSrcPathLeak);
    }

    let _taint_lock = if let (Some(taint), Some(pm)) = (shadow_taint_record, pipelined_emitted) {
        let lock_key = crate::client::hydrate::shadow_taint_lock_key(
            taint,
            &mapping.emit_root.join(&pm.rel_path),
        );
        let lock_path = dag_store
            .shadow_taint_lock_path(&lock_key)
            .map_err(MaterializeError::Other)?;
        Some(
            crate::client::shadow::ShadowFileLock::acquire(&lock_path)
                .map_err(MaterializeError::Other)?,
        )
    } else {
        None
    };

    let skip_tainted_rlib_rmeta_overwrite =
        if let (Some(_taint), Some(pm)) = (shadow_taint_record, pipelined_emitted) {
            let pm_path = mapping.emit_root.join(&pm.rel_path);
            match crate::client::cache::inspect_dep_file_uncached(&pm_path) {
                Ok(cur) => cur.digest != pm.digest && !dag_store.is_shadow_tainted(&cur.digest),
                Err(_) => false,
            }
        } else {
            false
        };

    if let Some(taint) = shadow_taint_record
        && !skip_tainted_rlib_rmeta_overwrite
    {
        for entry in &staged {
            if matches!(entry.kind, ArtifactKind::Rlib | ArtifactKind::Rmeta)
                && let Err(err) = dag_store.record_shadow_taint(entry.digest, taint)
            {
                tracing::warn!(
                    error = %err,
                    output = %entry.rel_path.display(),
                    digest = %entry.digest,
                    "failed to record remote shadow taint"
                );
            }
        }
    }

    for entry in &staged {
        if skip_tainted_rlib_rmeta_overwrite
            && matches!(entry.kind, ArtifactKind::Rlib | ArtifactKind::Rmeta)
        {
            continue;
        }
        if let Some(pm) = pipelined_emitted
            && entry.rel_path == pm.rel_path
            && entry.digest == pm.digest
        {
            continue;
        }
        let dest = mapping.emit_root.join(&entry.rel_path);
        match &entry.content {
            StagedContent::Stub(meta) => {
                write_stub_atomic(&dest, meta).map_err(MaterializeError::Other)?;
            }
            StagedContent::Real {
                data,
                is_executable,
            } => {
                let dest_parent = dest.parent().ok_or_else(|| {
                    anyhow::anyhow!("output path {} has no parent", dest.display())
                })?;
                fs::create_dir_all(dest_parent).map_err(|e| MaterializeError::Other(e.into()))?;

                let mut tmp = tempfile::NamedTempFile::new_in(dest_parent)
                    .map_err(|e| MaterializeError::Other(e.into()))?;
                tmp.write_all(data)
                    .map_err(|e| MaterializeError::Other(e.into()))?;
                tmp.as_file()
                    .flush()
                    .map_err(|e| MaterializeError::Other(e.into()))?;
                let mode = if *is_executable { 0o755 } else { 0o644 };
                tmp.as_file()
                    .set_permissions(fs::Permissions::from_mode(mode))
                    .map_err(|e| MaterializeError::Other(e.into()))?;
                let tmp_path = tmp.into_temp_path();
                maybe_codesign_staged_macho(&tmp_path, *is_executable)
                    .map_err(MaterializeError::Other)?;
                tmp_path
                    .persist(&dest)
                    .map_err(|e| MaterializeError::Other(e.error.into()))?;
            }
            StagedContent::StagedFile {
                path,
                is_executable,
            } => {
                let dest_parent = dest.parent().ok_or_else(|| {
                    anyhow::anyhow!("output path {} has no parent", dest.display())
                })?;
                fs::create_dir_all(dest_parent).map_err(|e| MaterializeError::Other(e.into()))?;
                let rem = staged_digest_uses.get_mut(entry.digest).ok_or_else(|| {
                    anyhow::anyhow!("missing staged digest count for {}", entry.digest)
                })?;
                if *rem > 1 {
                    *rem -= 1;
                    copy_staged_to_dest_atomic(path, &dest, *is_executable, false)
                        .map_err(MaterializeError::Other)?;
                } else {
                    let mode = if *is_executable { 0o755 } else { 0o644 };
                    fs::set_permissions(path, fs::Permissions::from_mode(mode))
                        .map_err(|e| MaterializeError::Other(e.into()))?;
                    maybe_codesign_staged_macho(path, *is_executable)
                        .map_err(MaterializeError::Other)?;
                    match fs::rename(path, &dest) {
                        Ok(()) => {}
                        Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {
                            copy_staged_to_dest_atomic(path, &dest, *is_executable, true)
                                .map_err(MaterializeError::Other)?;
                        }
                        Err(e) => return Err(MaterializeError::Other(e.into())),
                    }
                }
            }
        }
    }

    // Best-effort DAG recording before returning stdout/stderr to Cargo.
    let mut emitted = Vec::new();
    for entry in &staged {
        if skip_tainted_rlib_rmeta_overwrite
            && matches!(entry.kind, ArtifactKind::Rlib | ArtifactKind::Rmeta)
        {
            continue;
        }
        if matches!(entry.kind, ArtifactKind::Rmeta | ArtifactKind::Rlib) {
            emitted.push((
                entry.rel_path.clone(),
                entry.kind,
                entry.digest.to_string(),
            ));
        }
        if let Some(pm) = pipelined_emitted
            && entry.rel_path == pm.rel_path
            && entry.digest == pm.digest
        {
            continue;
        }
        if matches!(entry.kind, ArtifactKind::Rmeta | ArtifactKind::Rlib) {
            if let Err(err) = dag_store.record(entry.digest, direct_dep_entries) {
                tracing::warn!(
                    error = %err,
                    output = %entry.rel_path.display(),
                    digest = %entry.digest,
                    "failed to record remote DAG entry"
                );
            }
            if let Err(err) = dag_store.record_native_libs(entry.digest, dag_native_libs) {
                tracing::warn!(
                    error = %err,
                    output = %entry.rel_path.display(),
                    digest = %entry.digest,
                    "failed to record remote DAG native_libs"
                );
            }
        } else if is_proc_macro_crate
            && matches!(entry.kind, ArtifactKind::So | ArtifactKind::Dylib)
        {
            if let Err(err) = dag_store.record(entry.digest, &[]) {
                tracing::warn!(
                    error = %err,
                    output = %entry.rel_path.display(),
                    digest = %entry.digest,
                    "failed to record remote proc-macro DAG entry"
                );
            }
            if let Err(err) = dag_store.record_native_libs(entry.digest, &[]) {
                tracing::warn!(
                    error = %err,
                    output = %entry.rel_path.display(),
                    digest = %entry.digest,
                    "failed to record remote proc-macro DAG native_libs"
                );
            }
            if entry.kind == ArtifactKind::So
                && let Some(g) = result.linked_glibc
                && let Err(err) = dag_store.record_linked_glibc(entry.digest, (g.major, g.minor))
            {
                tracing::warn!(
                    error = %err,
                    output = %entry.rel_path.display(),
                    digest = %entry.digest,
                    "failed to record remote proc-macro linked_glibc"
                );
            }
        }
    }
    record_emitted_rmeta_pairs(dag_store, &emitted);
    if let Some(recipe) = host_build_recipe {
        for entry in &staged {
            if skip_tainted_rlib_rmeta_overwrite
                && matches!(entry.kind, ArtifactKind::Rlib | ArtifactKind::Rmeta)
            {
                continue;
            }
            if matches!(
                entry.kind,
                ArtifactKind::Rlib | ArtifactKind::Rmeta | ArtifactKind::Dylib
            ) && let Err(err) = dag_store.record_build_recipe(entry.digest, recipe)
            {
                tracing::warn!(
                    error = %err,
                    output = %entry.rel_path.display(),
                    digest = %entry.digest,
                    "failed to record remote host BuildRecipe"
                );
            }
        }
    }
    drop(_taint_lock);

    let mut stderr = rewrite_stderr(&result.stderr, mapping);
    if stream_stdio
        && let Some(pm) = pipelined_emitted
    {
        stderr = strip_emitted_metadata_json_line(&stderr, &pm.rewritten_artifact_path);
    }
    Ok(WrapOutput {
        exit_code: result.exit_code,
        stdout: result.stdout.clone(),
        stderr,
    })
}

#[allow(clippy::too_many_arguments)]
async fn finalize_remote_success(
    cas_client: &CasServiceClient<CoordinatorChannel>,
    result: &ActionResult,
    inline_blobs: &[InlineBlob],
    mapping: &PathMapping,
    client_env: &HashMap<String, String>,
    dag_store: &DagStore,
    direct_dep_entries: &[DepEntry],
    omit_stub_eligible: bool,
    is_proc_macro_crate: bool,
    reject_manifest_path_env_dep: bool,
    reject_canonical_src_path_leak: bool,
    dag_native_libs: &[NativeLibSpec],
    host_build_recipe: Option<&BuildRecipe>,
    shadow_taint_record: Option<&ShadowTaintRecord>,
) -> Result<WrapOutput, MaterializeError> {
    let mut preloaded: HashMap<String, Vec<u8>> = HashMap::with_capacity(inline_blobs.len());
    for blob in inline_blobs {
        let (digest, raw) = decode_inline_blob(blob.clone(), MAX_INLINE_OUTPUT_TOTAL_BYTES)
            .map_err(|e| MaterializeError::Other(e.into()))?;
        preloaded.entry(digest).or_insert(raw);
    }

    let mut output_blobs: HashMap<String, Vec<u8>> = HashMap::new();
    for output in &result.outputs {
        if omit_stub_eligible && is_stub_eligible_output(&output.rel_path) {
            continue;
        }
        if let Some(existing) = output_blobs.get(&output.digest) {
            if existing.len() as u64 != output.size_bytes {
                return Err(MaterializeError::Other(anyhow::anyhow!(
                    "duplicate output digest {} size mismatch: cached {} vs {}",
                    output.digest,
                    existing.len(),
                    output.size_bytes
                )));
            }
            continue;
        }
        let data = if let Some(inlined) = preloaded.remove(&output.digest) {
            if inlined.len() as u64 != output.size_bytes {
                return Err(MaterializeError::Other(anyhow::anyhow!(
                    "inline output digest {} size mismatch: expected {}, got {}",
                    output.digest,
                    output.size_bytes,
                    inlined.len()
                )));
            }
            inlined
        } else {
            download_verified_blob(cas_client, &output.digest, output.size_bytes).await?
        };
        output_blobs.insert(output.digest.clone(), data);
    }

    let empty_staged = HashMap::new();
    materialize_remote_outputs(
        result,
        &output_blobs,
        &empty_staged,
        mapping,
        client_env,
        dag_store,
        direct_dep_entries,
        None,
        false,
        omit_stub_eligible,
        is_proc_macro_crate,
        reject_manifest_path_env_dep,
        reject_canonical_src_path_leak,
        dag_native_libs,
        host_build_recipe,
        shadow_taint_record,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    use crate::client::classify::classify_rustc_args;

    use crate::client::dag::ResolvedDeps;
    use crate::coordinator::{CoordinatorState, serve_coordinator_on_listener};
    use crate::proto::{InputKind, OutputFile};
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
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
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
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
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
                        clippy_supported: false,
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
                    supports_workspace_layout: false,
                    clang: None,
                    supports_darwin_dsymutil: false,
                    supports_darwin_llvm_ar: false,
                    sandbox_mode: String::new(),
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
                    supports_workspace_layout: false,
                    clang: None,
                    supports_darwin_dsymutil: false,
                    supports_darwin_llvm_ar: false,
                    sandbox_mode: String::new(),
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
                supports_workspace_layout: false,
                clang: None,
                supports_darwin_dsymutil: false,
                supports_darwin_llvm_ar: false,
                sandbox_mode: String::new(),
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
        };
        let rtt_text = format_cluster_status("http://10.0.0.1:9876", &rtt_status);
        assert!(rtt_text.contains("w-wan: 0/16 jobs, 16 cores, speed=3.62, rtt=191.0ms, glibc=n/a"));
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
            supports_workspace_layout: false,
            clang: None,
            supports_darwin_dsymutil: false,
            supports_darwin_llvm_ar: false,
            sandbox_mode: sandbox_mode.to_string(),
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

        // 1. is_split_debuginfo_remote_supported policy
        for target in ["x86_64-unknown-linux-gnu", "aarch64-apple-darwin"] {
            assert!(is_split_debuginfo_remote_supported(None, target, false));
            assert!(is_split_debuginfo_remote_supported(Some("off"), target, false));
            assert!(is_split_debuginfo_remote_supported(None, target, true));
            assert!(is_split_debuginfo_remote_supported(Some("off"), target, true));
            assert!(!is_split_debuginfo_remote_supported(Some("bogus"), target, true));
            assert!(!is_split_debuginfo_remote_supported(Some("bogus"), target, false));
        }
        assert!(is_split_debuginfo_remote_supported(
            Some("unpacked"),
            "aarch64-apple-darwin",
            false
        ));
        assert!(is_split_debuginfo_remote_supported(
            Some("packed"),
            "x86_64-apple-darwin",
            false
        ));
        assert!(is_split_debuginfo_remote_supported(
            Some("unpacked"),
            "x86_64-unknown-linux-gnu",
            true
        ));
        assert!(is_split_debuginfo_remote_supported(
            Some("packed"),
            "x86_64-unknown-linux-gnu",
            true
        ));
        assert!(!is_split_debuginfo_remote_supported(
            Some("unpacked"),
            "x86_64-unknown-linux-gnu",
            false
        ));
        assert!(!is_split_debuginfo_remote_supported(
            Some("packed"),
            "x86_64-unknown-linux-gnu",
            false
        ));

        // 2. maybe_record_local_json_artifact records .dylib with empty edges [] for proc-macro crates
        let tmp = TempDir::new().unwrap();
        let cwd = tmp.path();
        let dag_store = DagStore::new(cwd.join("dag"));
        let dylib_path = cwd.join("target/debug/deps/libpm_test.dylib");
        fs::create_dir_all(dylib_path.parent().unwrap()).unwrap();
        fs::write(&dylib_path, b"fake mach-o dylib").unwrap();
        let dylib_digest = DagStore::hash_file(&dylib_path).unwrap();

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

        let json_line = format!(
            r#"{{"$message_type":"artifact","artifact":"{}","emit":"link"}}"#,
            dylib_path.display()
        );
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
            .load(&dylib_digest)
            .unwrap()
            .expect(".dylib DAG entry should be recorded");
        assert!(recorded.is_empty());
        assert_eq!(
            dag_store.load_native_libs(&dylib_digest).unwrap(),
            Some(Vec::new())
        );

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
                        clippy_supported: false,
                    }],
                    glibc_version: None,
                    speed_score: 2.0,
                    auto_install_toolchains: true,
                    last_heartbeat_ms_ago: 100,
                    rtt_ms: 0.0,
                    supports_tree_bundles: false,
                    supports_native_linking: false,
                    supports_manifest_dir_mount: false,
                    supports_workspace_layout: false,
                    clang: None,
                    supports_darwin_dsymutil: false,
                    supports_darwin_llvm_ar: false,
                    sandbox_mode: String::new(),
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
                        clippy_supported: false,
                    }],
                    glibc_version: None,
                    speed_score: 1.5,
                    auto_install_toolchains: false,
                    last_heartbeat_ms_ago: 200,
                    rtt_ms: 0.0,
                    supports_tree_bundles: false,
                    supports_native_linking: false,
                    supports_manifest_dir_mount: false,
                    supports_workspace_layout: false,
                    clang: None,
                    supports_darwin_dsymutil: false,
                    supports_darwin_llvm_ar: false,
                    sandbox_mode: String::new(),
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
                        clippy_supported: false,
                    }],
                    glibc_version: None,
                    speed_score: 2.0,
                    auto_install_toolchains: true,
                    last_heartbeat_ms_ago: 50,
                    rtt_ms: 0.0,
                    supports_tree_bundles: false,
                    supports_native_linking: false,
                    supports_manifest_dir_mount: false,
                    supports_workspace_layout: false,
                    clang: None,
                    supports_darwin_dsymutil: false,
                    supports_darwin_llvm_ar: false,
                    sandbox_mode: String::new(),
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
                        clippy_supported: false,
                    }],
                    glibc_version: None,
                    speed_score: 3.0,
                    auto_install_toolchains: false,
                    last_heartbeat_ms_ago: 50,
                    rtt_ms: 0.0,
                    supports_tree_bundles: false,
                    supports_native_linking: false,
                    supports_manifest_dir_mount: false,
                    supports_workspace_layout: false,
                    clang: None,
                    supports_darwin_dsymutil: false,
                    supports_darwin_llvm_ar: false,
                    sandbox_mode: String::new(),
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
                        clippy_supported: false,
                    }],
                    glibc_version: None,
                    speed_score: 1.0,
                    auto_install_toolchains: false,
                    last_heartbeat_ms_ago: 50,
                    rtt_ms: 0.0,
                    supports_tree_bundles: false,
                    supports_native_linking: false,
                    supports_manifest_dir_mount: false,
                    supports_workspace_layout: false,
                    clang: None,
                    supports_darwin_dsymutil: false,
                    supports_darwin_llvm_ar: false,
                    sandbox_mode: String::new(),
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
                        clippy_supported: false,
                    }],
                    glibc_version: None,
                    speed_score: 1.0,
                    auto_install_toolchains: false,
                    last_heartbeat_ms_ago: 50,
                    rtt_ms: 0.0,
                    supports_tree_bundles: false,
                    supports_native_linking: false,
                    supports_manifest_dir_mount: false,
                    supports_workspace_layout: false,
                    clang: None,
                    supports_darwin_dsymutil: false,
                    supports_darwin_llvm_ar: false,
                    sandbox_mode: String::new(),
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
                        clippy_supported: false,
                    }],
                    glibc_version: None,
                    speed_score: 2.0,
                    auto_install_toolchains: false,
                    last_heartbeat_ms_ago: 50,
                    rtt_ms: 0.0,
                    supports_tree_bundles: false,
                    supports_native_linking: false,
                    supports_manifest_dir_mount: false,
                    supports_workspace_layout: false,
                    clang: None,
                    supports_darwin_dsymutil: false,
                    supports_darwin_llvm_ar: false,
                    sandbox_mode: String::new(),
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
                        clippy_supported: false,
                    }],
                    glibc_version: None,
                    speed_score: 3.0,
                    auto_install_toolchains: false,
                    last_heartbeat_ms_ago: 50,
                    rtt_ms: 0.0,
                    supports_tree_bundles: false,
                    supports_native_linking: false,
                    supports_manifest_dir_mount: false,
                    supports_workspace_layout: false,
                    clang: None,
                    supports_darwin_dsymutil: false,
                    supports_darwin_llvm_ar: false,
                    sandbox_mode: String::new(),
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
                        supports_workspace_layout: false,
                        clang: None,
                        supports_darwin_dsymutil: false,
                        supports_darwin_llvm_ar: false,
                        sandbox_mode: String::new(),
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
            b"/__shardc__/emit/libbwob_dep.rlib: /__shardc__/src/lib.rs\n# env-dep:EXPECTED_FLAG=yes\n"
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
                    rel_path: "libbwob_dep.rlib".to_string(),
                    digest: rlib_digest.clone(),
                    size_bytes: rlib_bytes.len() as u64,
                    is_executable: false,
                },
                OutputFile {
                    rel_path: "libbwob_dep.rmeta".to_string(),
                    digest: rmeta_digest.clone(),
                    size_bytes: rmeta_bytes.len() as u64,
                    is_executable: false,
                },
                OutputFile {
                    rel_path: "bwob_dep.d".to_string(),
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
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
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
            &[],
            None,
            None,
        );
        assert!(matches!(err_res, Err(MaterializeError::EnvDepMismatch(_))));
        assert!(!emit_root.join("libbwob_dep.rlib").exists());
        assert!(!emit_root.join("libbwob_dep.rmeta").exists());
        assert!(!emit_root.join("bwob_dep.d").exists());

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

        let rlib_stub = read_stub_file(&emit_root.join("libbwob_dep.rlib"))
            .unwrap()
            .expect(".rlib must be written as MRSTUB01 stub");
        assert_eq!(rlib_stub.digest, rlib_digest);
        assert_eq!(rlib_stub.size_bytes, rlib_bytes.len() as u64);
        assert_eq!(rlib_stub.artifact_kind, StubArtifactKind::Rlib);

        let rmeta_stub = read_stub_file(&emit_root.join("libbwob_dep.rmeta"))
            .unwrap()
            .expect(".rmeta must be written as MRSTUB01 stub");
        assert_eq!(rmeta_stub.digest, rmeta_digest);
        assert_eq!(rmeta_stub.size_bytes, rmeta_bytes.len() as u64);
        assert_eq!(rmeta_stub.artifact_kind, StubArtifactKind::Rmeta);

        assert_eq!(read_stub_file(&emit_root.join("bwob_dep.d")).unwrap(), None);
        let written_dep = fs::read_to_string(emit_root.join("bwob_dep.d")).unwrap();
        assert!(written_dep.contains(&format!("{}/libbwob_dep.rlib", emit_root.display())));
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
        cfg.client.bwob = Some(true);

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
    fn bwob_overflow_gate_and_thin_client_hedge_policy() {
        const MIB: u64 = 1024 * 1024;
        const DEFAULT_CAP: u64 = 4 * MIB;

        // 1. bwob_local_overflow = true, 2 MiB <= 4 MiB -> prefer_remote_queue = false.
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

        // 2. bwob_local_overflow = true, 5 MiB > 4 MiB -> prefer_remote_queue = true.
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

        // 3. Thin-client mode (bwob_local_overflow = false), 0 stub bytes ->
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

        // 4. Control: BwoB enabled with local overflow and 0-extern leaf allows hedging;
        //    BwoB disabled sets prefer_remote_queue = false and allows hedging when delay > 0.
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
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
        };
        let direct_deps = vec![DepEntry {
            filename: "libsyn.rlib".to_string(),
            digest: blake3::hash(b"syn").to_hex().to_string(),
            artifact_kind: ArtifactKind::Rlib,
        }];

        // 1. emit_stubs = true (BwoB proc-macro): stub `.so` carries linked_glibc == (2, 35),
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

        // 2. emit_stubs = false (non-BwoB proc-macro): real `.so` written with mode 0o755,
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
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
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
            has_darwin_dsymutil_worker: false,
            min_native_linking_glibc: Some((2, 35)),
            has_manifest_dir_mount_worker: false,
            has_workspace_layout_worker: false,
            has_clippy_worker: false,
            has_auto_install_worker: false,
        };
        let newer_worker_caps = ClusterCapabilities {
            min_native_linking_glibc: Some((2, 39)),
            ..older_or_equal_caps
        };
        let no_lld_caps = ClusterCapabilities {
            has_sysroot_lld_worker: false,
            ..older_or_equal_caps
        };
        let no_bundle_caps = ClusterCapabilities {
            has_tree_bundle_worker: false,
            ..older_or_equal_caps
        };
        let no_native_caps = ClusterCapabilities {
            has_native_linking_worker: false,
            min_native_linking_glibc: None,
            ..older_or_equal_caps
        };
        let unknown_native_glibc_caps = ClusterCapabilities {
            has_native_linking_worker: true,
            min_native_linking_glibc: None,
            ..older_or_equal_caps
        };
        let strictly_older_worker_caps = ClusterCapabilities {
            min_native_linking_glibc: Some((2, 31)),
            ..older_or_equal_caps
        };
        let darwin_lld_caps = ClusterCapabilities {
            has_darwin_lld_worker: true,
            ..older_or_equal_caps
        };

        // 1. bin / --test (`is_proc_macro == false`): prefers CLIENT_VIRTUAL_SYSROOT whenever
        //    sysroot_compatible, even if an equal/older-glibc WORKER_NATIVE_LIBC worker exists.
        assert_eq!(
            select_remote_link_mode(false, linux_target, client_glibc, older_or_equal_caps, true, false),
            Some(LinkMode::ClientVirtualSysroot)
        );
        assert_eq!(
            select_remote_link_mode(false, linux_target, client_glibc, newer_worker_caps, true, false),
            Some(LinkMode::ClientVirtualSysroot)
        );
        assert_eq!(
            select_remote_link_mode(false, linux_target, client_glibc, no_native_caps, true, false),
            Some(LinkMode::ClientVirtualSysroot)
        );

        // Falls back from CLIENT_VIRTUAL_SYSROOT to WORKER_NATIVE_LIBC for bin/--test when
        // sysroot is unavailable or lld/bundles are unsupported, iff worker_glibc <= client_glibc
        // AND requires_virtual_sysroot == false.
        assert_eq!(
            select_remote_link_mode(false, linux_target, client_glibc, older_or_equal_caps, false, false),
            Some(LinkMode::WorkerNativeLibc)
        );
        assert_eq!(
            select_remote_link_mode(false, linux_target, client_glibc, no_lld_caps, true, false),
            Some(LinkMode::WorkerNativeLibc)
        );
        assert_eq!(
            select_remote_link_mode(false, linux_target, client_glibc, no_bundle_caps, true, false),
            Some(LinkMode::WorkerNativeLibc)
        );
        // Newer worker + no sysroot/lld -> None (local fallback).
        assert_eq!(
            select_remote_link_mode(false, linux_target, client_glibc, newer_worker_caps, false, false),
            None
        );
        assert_eq!(
            select_remote_link_mode(
                false,
                linux_target,
                client_glibc,
                ClusterCapabilities {
                    has_sysroot_lld_worker: false,
                    ..newer_worker_caps
                },
                true,
                false,
            ),
            None
        );

        // 2. proc-macro (`is_proc_macro == true`): prefers WORKER_NATIVE_LIBC when
        //    min_native_linking_glibc <= client_glibc, even if sysroot_lld + base_sysroot exist
        //    (when requires_virtual_sysroot == false).
        assert_eq!(
            select_remote_link_mode(true, linux_target, client_glibc, older_or_equal_caps, true, false),
            Some(LinkMode::WorkerNativeLibc)
        );
        assert_eq!(
            select_remote_link_mode(true, linux_target, client_glibc, older_or_equal_caps, false, false),
            Some(LinkMode::WorkerNativeLibc)
        );
        assert_eq!(
            select_remote_link_mode(true, linux_target, client_glibc, no_lld_caps, false, false),
            Some(LinkMode::WorkerNativeLibc)
        );

        // proc-macro falls back to CLIENT_VIRTUAL_SYSROOT when only newer-glibc workers exist
        // (or no native-linking workers exist) and sysroot_compatible is true.
        assert_eq!(
            select_remote_link_mode(true, linux_target, client_glibc, newer_worker_caps, true, false),
            Some(LinkMode::ClientVirtualSysroot)
        );
        assert_eq!(
            select_remote_link_mode(true, linux_target, client_glibc, no_native_caps, true, false),
            Some(LinkMode::ClientVirtualSysroot)
        );

        // proc-macro returns None when neither native_compatible nor sysroot_compatible holds.
        assert_eq!(
            select_remote_link_mode(true, linux_target, client_glibc, newer_worker_caps, false, false),
            None
        );
        assert_eq!(
            select_remote_link_mode(true, linux_target, client_glibc, no_native_caps, false, false),
            None
        );
        assert_eq!(
            select_remote_link_mode(
                true,
                linux_target,
                client_glibc,
                ClusterCapabilities {
                    has_sysroot_lld_worker: false,
                    ..newer_worker_caps
                },
                true,
                false,
            ),
            None
        );
        assert_eq!(
            select_remote_link_mode(true, linux_target, client_glibc, ClusterCapabilities::default(), true, false),
            None
        );

        // Native-linking worker with unknown glibc (`min_native_linking_glibc: None`) is treated as
        // incompatible for native linking and falls back to ClientVirtualSysroot / None.
        assert_eq!(
            select_remote_link_mode(true, linux_target, client_glibc, unknown_native_glibc_caps, true, false),
            Some(LinkMode::ClientVirtualSysroot)
        );
        assert_eq!(
            select_remote_link_mode(true, linux_target, client_glibc, unknown_native_glibc_caps, false, false),
            None
        );
        assert_eq!(
            select_remote_link_mode(false, linux_target, client_glibc, unknown_native_glibc_caps, true, false),
            Some(LinkMode::ClientVirtualSysroot)
        );
        assert_eq!(
            select_remote_link_mode(false, linux_target, client_glibc, unknown_native_glibc_caps, false, false),
            None
        );

        // Strictly older worker glibc (2.31 < 2.35): proc-macro picks WorkerNativeLibc, bin picks ClientVirtualSysroot.
        assert_eq!(
            select_remote_link_mode(true, linux_target, client_glibc, strictly_older_worker_caps, true, false),
            Some(LinkMode::WorkerNativeLibc)
        );
        assert_eq!(
            select_remote_link_mode(false, linux_target, client_glibc, strictly_older_worker_caps, true, false),
            Some(LinkMode::ClientVirtualSysroot)
        );

        // 3. When requires_virtual_sysroot == true, NEVER selects WorkerNativeLibc for either
        //    bin/--test or proc-macro!
        assert_eq!(
            select_remote_link_mode(false, linux_target, client_glibc, older_or_equal_caps, true, true),
            Some(LinkMode::ClientVirtualSysroot)
        );
        assert_eq!(
            select_remote_link_mode(false, linux_target, client_glibc, older_or_equal_caps, false, true),
            None
        );
        assert_eq!(
            select_remote_link_mode(false, linux_target, client_glibc, no_lld_caps, true, true),
            None
        );
        assert_eq!(
            select_remote_link_mode(false, linux_target, client_glibc, no_bundle_caps, true, true),
            None
        );
        assert_eq!(
            select_remote_link_mode(true, linux_target, client_glibc, older_or_equal_caps, true, true),
            Some(LinkMode::ClientVirtualSysroot)
        );
        assert_eq!(
            select_remote_link_mode(true, linux_target, client_glibc, older_or_equal_caps, false, true),
            None
        );
        assert_eq!(
            select_remote_link_mode(true, linux_target, client_glibc, strictly_older_worker_caps, true, true),
            Some(LinkMode::ClientVirtualSysroot)
        );
        assert_eq!(
            select_remote_link_mode(true, linux_target, client_glibc, no_lld_caps, true, true),
            None
        );

        // 4. Lazy base sysroot preparation gate: zero synthesis cost for proc-macros when
        //    native linking is already compatible (unless requires_virtual_sysroot == true),
        //    or when sysroot_lld/tree_bundles are missing.
        assert!(should_prepare_base_sysroot(
            false,
            linux_target,
            client_glibc,
            older_or_equal_caps,
            false
        ));
        assert!(should_prepare_base_sysroot(
            false,
            linux_target,
            client_glibc,
            newer_worker_caps,
            false
        ));
        assert!(!should_prepare_base_sysroot(
            false,
            linux_target,
            client_glibc,
            no_lld_caps,
            false
        ));
        assert!(!should_prepare_base_sysroot(
            false,
            linux_target,
            client_glibc,
            no_bundle_caps,
            false
        ));
        assert!(!should_prepare_base_sysroot(
            true,
            linux_target,
            client_glibc,
            older_or_equal_caps,
            false
        ));
        assert!(should_prepare_base_sysroot(
            true,
            linux_target,
            client_glibc,
            older_or_equal_caps,
            true
        ));
        assert!(!should_prepare_base_sysroot(
            true,
            linux_target,
            client_glibc,
            no_lld_caps,
            true
        ));
        assert!(!should_prepare_base_sysroot(
            false,
            linux_target,
            client_glibc,
            no_bundle_caps,
            true
        ));
        assert!(should_prepare_base_sysroot(
            true,
            linux_target,
            client_glibc,
            newer_worker_caps,
            false
        ));
        assert!(should_prepare_base_sysroot(
            true,
            linux_target,
            client_glibc,
            no_native_caps,
            false
        ));
        assert!(!should_prepare_base_sysroot(
            true,
            linux_target,
            client_glibc,
            ClusterCapabilities {
                has_sysroot_lld_worker: false,
                ..newer_worker_caps
            },
            false,
        ));

        // 5. Darwin target with client_glibc = None: uses has_darwin_lld_worker, rejects proc-macro,
        //    and Linux target fails closed when client_glibc = None.
        assert!(!should_prepare_base_sysroot(
            false,
            darwin_target,
            None,
            older_or_equal_caps,
            false
        ));
        assert!(should_prepare_base_sysroot(
            false,
            darwin_target,
            None,
            darwin_lld_caps,
            false
        ));
        assert!(!should_prepare_base_sysroot(
            true,
            darwin_target,
            None,
            darwin_lld_caps,
            true
        ));
        assert_eq!(
            select_remote_link_mode(false, darwin_target, None, darwin_lld_caps, true, false),
            Some(LinkMode::ClientVirtualSysroot)
        );
        assert_eq!(
            select_remote_link_mode(false, darwin_target, None, older_or_equal_caps, true, false),
            None
        );
        assert_eq!(
            select_remote_link_mode(true, darwin_target, None, darwin_lld_caps, true, false),
            None
        );
        assert!(!should_prepare_base_sysroot(
            false,
            linux_target,
            None,
            older_or_equal_caps,
            false
        ));
        assert_eq!(
            select_remote_link_mode(false, linux_target, None, older_or_equal_caps, true, false),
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
            false
        ));
        assert!(should_prepare_base_sysroot_opt(
            false,
            linux_target,
            client_glibc,
            None,
            true
        ));
        assert!(should_prepare_base_sysroot_opt(
            true,
            linux_target,
            client_glibc,
            None,
            false
        ));
        assert!(should_prepare_base_sysroot_opt(
            true,
            linux_target,
            client_glibc,
            None,
            true
        ));

        // Unknown capabilities (None): ClientVirtualSysroot when base sysroot is ready;
        // WorkerNativeLibc when base sysroot is missing and !requires_virtual_sysroot;
        // None when base sysroot is missing and requires_virtual_sysroot.
        assert_eq!(
            select_remote_link_mode_opt(false, linux_target, client_glibc, None, true, false),
            Some(LinkMode::ClientVirtualSysroot)
        );
        assert_eq!(
            select_remote_link_mode_opt(false, linux_target, client_glibc, None, true, true),
            Some(LinkMode::ClientVirtualSysroot)
        );
        assert_eq!(
            select_remote_link_mode_opt(true, linux_target, client_glibc, None, true, false),
            Some(LinkMode::ClientVirtualSysroot)
        );
        assert_eq!(
            select_remote_link_mode_opt(false, linux_target, client_glibc, None, false, false),
            Some(LinkMode::WorkerNativeLibc)
        );
        assert_eq!(
            select_remote_link_mode_opt(true, linux_target, client_glibc, None, false, false),
            Some(LinkMode::WorkerNativeLibc)
        );
        assert_eq!(
            select_remote_link_mode_opt(false, linux_target, client_glibc, None, false, true),
            None
        );
        assert_eq!(
            select_remote_link_mode_opt(true, linux_target, client_glibc, None, false, true),
            None
        );

        // Darwin with unknown capabilities (None): prepares non-proc-macro sysroot, never selects WorkerNativeLibc.
        assert!(should_prepare_base_sysroot_opt(
            false,
            darwin_target,
            None,
            None,
            false
        ));
        assert!(!should_prepare_base_sysroot_opt(
            true,
            darwin_target,
            None,
            None,
            false
        ));
        assert_eq!(
            select_remote_link_mode_opt(false, darwin_target, None, None, true, false),
            Some(LinkMode::ClientVirtualSysroot)
        );
        assert_eq!(
            select_remote_link_mode_opt(false, darwin_target, None, None, false, false),
            None
        );
        assert_eq!(
            select_remote_link_mode_opt(true, darwin_target, None, None, true, false),
            None
        );

        // Known capabilities (Some(default)) still return None / false conservatively.
        let empty_caps = ClusterCapabilities::default();
        assert!(!should_prepare_base_sysroot_opt(
            false,
            linux_target,
            client_glibc,
            Some(empty_caps),
            false
        ));
        assert_eq!(
            select_remote_link_mode_opt(false, linux_target, client_glibc, Some(empty_caps), true, false),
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
            debuginfo_enabled: false,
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
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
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
    fn should_set_no_cache_for_remote_link_matrix() {
        let modes = [
            None,
            Some(LinkMode::None),
            Some(LinkMode::WorkerNativeLibc),
            Some(LinkMode::ClientVirtualSysroot),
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
                                if selected_link_mode == Some(LinkMode::ClientVirtualSysroot)
                                    && cache_linked_binaries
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
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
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
                uds_claim_guard: None,
                from_action_cache: false,
                was_sharded: false,
                stats: Default::default(),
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
                uds_claim_guard: None,
                from_action_cache: false,
                was_sharded: false,
                stats: Default::default(),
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
                uds_claim_guard: None,
                from_action_cache: false,
                was_sharded: false,
                stats: Default::default(),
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
            false,
            true,
            true,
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
                uds_claim_guard: None,
                from_action_cache: false,
                was_sharded: false,
                stats: Default::default(),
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
            false,
            false,
            true,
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
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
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
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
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
                uds_claim_guard: None,
                from_action_cache: false,
                was_sharded: false,
                stats: Default::default(),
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
            false,
            false,
            false,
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
                reason,
                ..
            } => {
                assert_eq!(manifest_env_key, None);
                assert!(disable_shardable_fallback);
                assert!(!canonical_src_path_leak);
                assert_eq!(reason.as_deref(), Some("out_dir_path_baked_in_output"));
            }
            _ => panic!("expected Fallback for CanonicalOutPathLeak"),
        }

        let src_finalize = try_finalize_remote(
            Ok(RemoteDaemonOutcome::Completed {
                result: src_only.clone(),
                output_blobs: blobs.clone(),
                staged_output_files: HashMap::new(),
                uds_claim_guard: None,
                from_action_cache: false,
                was_sharded: false,
                stats: Default::default(),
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
            false,
            false,
            false,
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
                reason,
                ..
            } => {
                assert_eq!(manifest_env_key, None);
                assert!(disable_shardable_fallback);
                assert!(canonical_src_path_leak);
                assert_eq!(reason.as_deref(), Some("src_dir_path_baked_in_output"));
            }
            _ => panic!("expected Fallback for CanonicalSrcPathLeak"),
        }

        // 3. reject_canonical_src_path_leak = false STILL rejects embeds_canonical_out_path = true,
        //    while allowing embeds_canonical_src_path = true to materialize.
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
            &[],
            None,
            None,
        )
        .unwrap_or_else(|_| {
            panic!("embeds_canonical_src_path should materialize when reject_canonical_src_path_leak=false")
        });
        assert_eq!(src_allowed.exit_code, 0);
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
            None,
            Some(&mut captured_err),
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
            None,
            Some(&mut captured_ok),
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
            None,
            Some(&mut captured_json),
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
            None,
            Some(&mut captured_big),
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
            false,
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
            false,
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
            false,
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
            false,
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
    fn should_omit_output_blobs_respects_bwob_hydrate_crates_normalization() {
        let hydrate = vec!["goblin".to_string(), " my-crate ".to_string()];

        // BwoB disabled -> always false.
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

        // Proc-macro remote link still respects BwoB + hydrate opt-in.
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

        // Non-matching or missing crate name omits output blobs when BwoB is enabled.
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
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
        };
        let cfg = Config {
            data_dir: Some(tmp.path().join("data")),
            client: crate::config::ClientConfig {
                trace_file: Some(tmp.path().join("trace.jsonl")),
                ..Default::default()
            },
            ..Default::default()
        };
        let mut trace = start_trace_session(&cfg, &["lib.rs".to_string()], None);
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
            debuginfo_enabled: false,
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
            is_remote_link_target_eligible(darwin, darwin, None, false, false, None, false),
            Ok(())
        );
        // Debuginfo enabled without dsymutil worker falls back locally with darwin_debuginfo_local_link.
        assert_eq!(
            is_remote_link_target_eligible(darwin, darwin, None, false, true, None, false),
            Err("darwin_debuginfo_local_link")
        );
        // Debuginfo enabled WITH dsymutil worker is eligible unless split-debuginfo=off.
        assert_eq!(
            is_remote_link_target_eligible(darwin, darwin, None, false, true, None, true),
            Ok(())
        );
        assert_eq!(
            is_remote_link_target_eligible(
                darwin,
                darwin,
                None,
                false,
                true,
                Some("unpacked"),
                true
            ),
            Ok(())
        );
        assert_eq!(
            is_remote_link_target_eligible(
                darwin,
                darwin,
                None,
                false,
                true,
                Some("off"),
                true
            ),
            Err("darwin_debuginfo_local_link")
        );
        // Proc-macros on Darwin remain ineligible for remote linking.
        assert_eq!(
            is_remote_link_target_eligible(darwin, darwin, None, true, false, None, true),
            Err("ineligible_remote_link_target")
        );
        // Non-arm64 Darwin and cross-host Darwin targets are ineligible.
        assert_eq!(
            is_remote_link_target_eligible(
                "x86_64-apple-darwin",
                "x86_64-apple-darwin",
                None,
                false,
                false,
                None,
                true,
            ),
            Err("ineligible_remote_link_target")
        );
        assert_eq!(
            is_remote_link_target_eligible(linux, darwin, glibc, false, false, None, true),
            Err("ineligible_remote_link_target")
        );

        // Linux glibc behavior unchanged (both bin and proc-macro eligible, debuginfo allowed).
        assert_eq!(
            is_remote_link_target_eligible(linux, linux, glibc, false, true, None, false),
            Ok(())
        );
        assert_eq!(
            is_remote_link_target_eligible(linux, linux, glibc, true, true, None, false),
            Ok(())
        );
        assert_eq!(
            is_remote_link_target_eligible(linux, linux, None, false, false, None, false),
            Err("ineligible_remote_link_target")
        );
        assert_eq!(
            is_remote_link_target_eligible(musl, musl, glibc, false, false, None, false),
            Err("ineligible_remote_link_target")
        );
        assert_eq!(
            is_remote_link_target_eligible(
                linux,
                "aarch64-unknown-linux-gnu",
                glibc,
                false,
                false,
                None,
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
                false,
                true,
                Some("unpacked"),
                true,
            ),
            Ok(())
        );
        assert_eq!(
            is_remote_link_target_eligible(
                darwin,
                darwin,
                None,
                false,
                true,
                Some("packed"),
                true,
            ),
            Ok(())
        );
        assert_eq!(
            is_remote_link_target_eligible(
                darwin,
                darwin,
                None,
                false,
                true,
                Some("unpacked"),
                false,
            ),
            Err("darwin_debuginfo_local_link")
        );
        assert_eq!(
            is_remote_link_target_eligible(
                darwin,
                darwin,
                None,
                false,
                true,
                Some("off"),
                true,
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
            true,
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
            true,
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
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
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
                    uds_claim_guard: None,
                    from_action_cache: false,
                    was_sharded: false,
                    stats: Default::default(),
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
                FinalizeRemoteOutcome::Completed(out) => {
                    assert_eq!(out.exit_code, 1, "{code} untainted should return Completed");
                }
                _ => panic!("expected Completed for {code} when untainted"),
            }
        }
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
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
        };
        let pipelined_emitted = EmittedPipelinedMetadata {
            rel_path: PathBuf::from("liba.rmeta"),
            digest: stale_rmeta_digest.clone(),
            rewritten_artifact_path: emit_root.join("liba.rmeta").display().to_string(),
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
}
