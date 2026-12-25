use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::client::classify::{
    ClassifiedRemote, DirectExtern, RemoteLinkKind, SearchDir, lexical_normalize,
};
use crate::client::collect::detect_crates_io_hint;
use crate::client::daemon::{CachedBaseSysrootMeta, ClusterCapabilities, DaemonClient};
use crate::client::dag::{
    DagStore, NativeLibKind, NativeLibSpec, ResolvedDeps, is_standard_os_runtime_lib_for_target,
};
use crate::client::sysroot::{
    AugmentedSysrootRequest, BaseSysrootCacheData, ElfStubCache, ExternalLibKind,
    ExternalLibRequest, build_augmented_sysroot,
};
use crate::proto::{CANONICAL_PREFIX, CratesIoHint, GlibcVersion, InputFile, InputKind, LinkMode};

pub(crate) fn should_allow_cgu_sharding(client_cgu_sharding: bool, is_metadata_only: bool) -> bool {
    client_cgu_sharding && !is_metadata_only
}

/// Returns whether Action Cache lookup/writes should be disabled (`ExecuteRequest.no_cache`)
/// for an invocation, enabling caching for `LinkMode::ClientVirtualSysroot` and
/// `LinkMode::SelfContained` non-`proc-macro` executables when `cache_linked_binaries` is enabled.
pub(crate) fn should_set_no_cache_for_remote_link(
    is_remote_link: bool,
    is_proc_macro_crate: bool,
    selected_link_mode: Option<LinkMode>,
    client_no_cache: bool,
    cache_linked_binaries: bool,
) -> bool {
    if is_remote_link && !is_proc_macro_crate {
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
    }
}

/// Returns whether remote execution should wait in the extended thin `./target` remote queue rather than
/// overflowing to local execution (`thin-client` mode or stub hydration above the local threshold).
pub(crate) fn should_prefer_remote_queue(
    thin_target_enabled: bool,
    thin_target_local_overflow: bool,
    stub_bytes_to_hydrate: u64,
    thin_target_max_local_hydrate_bytes: u64,
) -> bool {
    thin_target_enabled
        && (!thin_target_local_overflow
            || stub_bytes_to_hydrate > thin_target_max_local_hydrate_bytes)
}

/// Returns `true` if `split_debuginfo` is supported for remote execution on `target_triple`.
///
/// - `None | Some("off")`: supported everywhere.
/// - `Some("packed")`:
///   - Always supported for metadata-only (`cargo check`), Apple (`-apple-`), and
///     Windows MSVC (`-windows-msvc`) targets.
///   - Supported on Linux targets when `allow_linux_normalize_to_off` is `true` (the remote
///     client rewrites `-C split-debuginfo=packed` to `-C split-debuginfo=off`).
/// - `Some("unpacked")`:
///   - Always supported for metadata-only (`cargo check`) and Apple (`-apple-`) targets.
///   - Supported on Linux targets when `allow_linux_normalize_to_off` is `true` (the remote
///     client rewrites `-C split-debuginfo=unpacked` to `-C split-debuginfo=off`).
///   - Rejected for `ShardableLocalLink` (`allow_linux_normalize_to_off == false`), where
///     local `rustc` links remote object shards directly.
pub(crate) fn is_split_debuginfo_remote_supported(
    mode: Option<&str>,
    target_triple: &str,
    is_metadata_only: bool,
    allow_linux_normalize_to_off: bool,
) -> bool {
    match mode {
        None | Some("off") => true,
        Some("packed") => {
            is_metadata_only
                || target_triple.contains("-apple-")
                || crate::toolchain::is_windows_msvc_target(target_triple)
                || (allow_linux_normalize_to_off && target_triple.contains("linux"))
        }
        Some("unpacked") => {
            is_metadata_only
                || target_triple.contains("-apple-")
                || (allow_linux_normalize_to_off && target_triple.contains("linux"))
        }
        Some(_) => false,
    }
}

/// Validates and returns the client's canonical absolute `out_dir` string suitable for
/// `--remap-path-prefix /__shardc__/emit=<abs_out_dir>` under Linux `-C split-debuginfo=unpacked`.
/// Returns `None` if `client_out_dir` is not absolute (after lexical normalization against `cwd`),
/// non-UTF-8, empty, or contains `'='`, NUL/ASCII control chars, or `"__shardc__"`.
pub(crate) fn validated_linux_split_dwarf_emit_remap_target(
    client_out_dir: &Path,
    cwd: &Path,
) -> Option<String> {
    let abs = if client_out_dir.is_absolute() {
        lexical_normalize(client_out_dir)
    } else {
        lexical_normalize(&cwd.join(client_out_dir))
    };
    if !abs.is_absolute() {
        return None;
    }
    let s = abs.to_str()?;
    if s.is_empty()
        || s.contains('=')
        || s.chars().any(|c| c.is_ascii_control())
        || s.contains("__shardc__")
    {
        return None;
    }
    Some(s.to_string())
}

/// Computes the `-C split-debuginfo=<mode>` override to force on remote normalized args, if any.
///
/// - Darwin remote-link builds with debuginfo enabled force `"packed"` (so `dsymutil` bundles).
/// - Non-metadata Linux builds requesting `"packed"` force `"off"`.
/// - Non-metadata Linux builds requesting `"unpacked"` pass through (`None`) when
///   `debuginfo_enabled && allow_linux_unpacked`, otherwise force `"off"`.
pub(crate) fn forced_remote_split_debuginfo_mode(
    split_debuginfo: Option<&str>,
    target_triple: &str,
    is_metadata_only: bool,
    is_remote_link: bool,
    debuginfo_enabled: bool,
    allow_linux_unpacked: bool,
) -> Option<&'static str> {
    if is_remote_link
        && crate::toolchain::is_darwin_target(target_triple)
        && debuginfo_enabled
    {
        return Some("packed");
    }
    if !is_metadata_only && target_triple.contains("linux") {
        match split_debuginfo {
            Some("packed") => return Some("off"),
            Some("unpacked") => {
                if !(debuginfo_enabled && allow_linux_unpacked) {
                    return Some("off");
                }
            }
            _ => {}
        }
    }
    None
}

pub(crate) fn collect_crates_io_hints(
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
pub(crate) struct SysrootManifestDigests {
    /// `"sysroot"` on Linux, `"sysroot/sdk"` on Darwin.
    pub(crate) primary: String,
    /// Darwin-only `"sysroot/metadata.json"` digest.
    pub(crate) metadata: Option<String>,
    /// Darwin-only optional `"sysroot/ext"` digest.
    pub(crate) ext: Option<String>,
}

impl SysrootManifestDigests {
    pub(crate) fn from_cached_meta(meta: &CachedBaseSysrootMeta) -> Self {
        Self {
            primary: meta.digest.clone(),
            metadata: meta.metadata_digest.clone(),
            ext: meta.ext_digest.clone(),
        }
    }

    pub(crate) fn from_bundle(bundle: &crate::client::sysroot::BaseSysrootBundle) -> Self {
        Self {
            primary: bundle.digest.clone(),
            metadata: bundle.metadata_digest.clone(),
            ext: bundle.ext_digest.clone(),
        }
    }
}

/// Checks whether a `bin`/`--test`/`proc-macro`/`cdylib` linking invocation is eligible for remote linking.
/// - Linux glibc: native `target == host`, `client_glibc.is_some()`, non-musl Linux.
/// - Apple Silicon macOS: native `aarch64-apple-darwin`, only `bin`/`--test` (NOT `proc-macro` or `cdylib`),
///   and either `debuginfo_enabled == false` OR (`split_debuginfo != Some("off")` && `has_darwin_dsymutil_worker`).
/// - Windows MSVC: native `x86_64-pc-windows-msvc`, only `bin`/`--test`/`cdylib` (NOT `proc-macro`).
/// - Self-contained wasm (`wasm32-unknown-unknown`): only `bin`/`cdylib` from any host (no glibc needed).
#[allow(clippy::too_many_arguments)]
pub(crate) fn is_remote_link_target_eligible(
    host_triple: &str,
    target_triple: &str,
    client_glibc: Option<GlibcVersion>,
    remote_link_kind: RemoteLinkKind,
    debuginfo_enabled: bool,
    split_debuginfo: Option<&str>,
    has_darwin_dsymutil_worker: bool,
    linker_plugin_lto: bool,
) -> Result<(), &'static str> {
    if remote_link_kind == RemoteLinkKind::None {
        return Err("ineligible_remote_link_target");
    }
    if linker_plugin_lto && remote_link_kind == RemoteLinkKind::ProcMacro {
        return Err("ineligible_remote_link_target");
    }
    if crate::toolchain::is_darwin_target(target_triple) {
        if linker_plugin_lto {
            return Err("ineligible_remote_link_target");
        }
        if target_triple != "aarch64-apple-darwin" || host_triple != "aarch64-apple-darwin" {
            return Err("ineligible_remote_link_target");
        }
        if !matches!(remote_link_kind, RemoteLinkKind::Bin | RemoteLinkKind::Test) {
            return Err("ineligible_remote_link_target");
        }
        if debuginfo_enabled && (split_debuginfo == Some("off") || !has_darwin_dsymutil_worker) {
            return Err("darwin_debuginfo_local_link");
        }
        return Ok(());
    }
    if crate::toolchain::is_windows_msvc_target(target_triple) {
        if linker_plugin_lto {
            return Err("ineligible_remote_link_target");
        }
        if target_triple != "x86_64-pc-windows-msvc" || host_triple != "x86_64-pc-windows-msvc" {
            return Err("ineligible_remote_link_target");
        }
        if !matches!(
            remote_link_kind,
            RemoteLinkKind::Bin | RemoteLinkKind::Test | RemoteLinkKind::Cdylib
        ) {
            return Err("ineligible_remote_link_target");
        }
        return Ok(());
    }
    if crate::toolchain::is_self_contained_wasm_target(target_triple) {
        if linker_plugin_lto {
            return Err("ineligible_remote_link_target");
        }
        return if matches!(remote_link_kind, RemoteLinkKind::Bin | RemoteLinkKind::Cdylib) {
            Ok(())
        } else {
            Err("ineligible_remote_link_target")
        };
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
    caps: &ClusterCapabilities,
) -> bool {
    let Some(cg) = client_glibc else {
        return false;
    };
    let client_ver = (cg.major, cg.minor);
    caps.has_native_linking_worker
        && caps.min_native_linking_glibc.is_some_and(|w| w <= client_ver)
}

pub(crate) fn should_prepare_base_sysroot(
    is_proc_macro: bool,
    target_triple: &str,
    client_glibc: Option<GlibcVersion>,
    caps: &ClusterCapabilities,
    requires_virtual_sysroot: bool,
    requires_bundled_rust_lld: bool,
) -> bool {
    if crate::toolchain::is_self_contained_wasm_target(target_triple) {
        return false;
    }
    let is_darwin = crate::toolchain::is_darwin_target(target_triple);
    let is_msvc = crate::toolchain::is_windows_msvc_target(target_triple);
    if requires_bundled_rust_lld && (is_darwin || is_msvc || is_proc_macro) {
        return false;
    }
    let has_lld = if is_darwin {
        caps.has_darwin_lld_worker
    } else if is_msvc {
        caps.has_msvc_lld_worker
    } else if requires_bundled_rust_lld {
        caps.has_bundled_rust_lld_worker
    } else {
        caps.has_sysroot_lld_worker
    };
    if !caps.has_tree_bundle_worker || !has_lld {
        return false;
    }
    if is_darwin || is_msvc {
        return !is_proc_macro;
    }
    client_glibc.is_some()
        && (requires_virtual_sysroot
            || requires_bundled_rust_lld
            || !is_proc_macro
            || !is_native_worker_glibc_compatible(client_glibc, caps))
}

pub(crate) fn select_remote_link_mode(
    is_proc_macro: bool,
    target_triple: &str,
    client_glibc: Option<GlibcVersion>,
    caps: &ClusterCapabilities,
    has_base_sysroot: bool,
    requires_virtual_sysroot: bool,
    requires_bundled_rust_lld: bool,
) -> Option<LinkMode> {
    if crate::toolchain::is_self_contained_wasm_target(target_triple) {
        return (!is_proc_macro
            && !requires_virtual_sysroot
            && !requires_bundled_rust_lld
            && caps.has_self_contained_linking_worker)
            .then_some(LinkMode::SelfContained);
    }
    let is_darwin = crate::toolchain::is_darwin_target(target_triple);
    let is_msvc = crate::toolchain::is_windows_msvc_target(target_triple);
    if requires_bundled_rust_lld && (is_darwin || is_msvc || is_proc_macro) {
        return None;
    }
    let has_lld = if is_darwin {
        caps.has_darwin_lld_worker
    } else if is_msvc {
        caps.has_msvc_lld_worker
    } else if requires_bundled_rust_lld {
        caps.has_bundled_rust_lld_worker
    } else {
        caps.has_sysroot_lld_worker
    };
    let sysroot_compatible = caps.has_tree_bundle_worker && has_lld && has_base_sysroot;
    if is_darwin || is_msvc {
        return (!is_proc_macro && sysroot_compatible).then_some(LinkMode::ClientVirtualSysroot);
    }
    if requires_virtual_sysroot || requires_bundled_rust_lld {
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

pub(crate) fn should_prepare_base_sysroot_opt(
    is_proc_macro: bool,
    target_triple: &str,
    client_glibc: Option<GlibcVersion>,
    caps: Option<&ClusterCapabilities>,
    requires_virtual_sysroot: bool,
    requires_bundled_rust_lld: bool,
) -> bool {
    if crate::toolchain::is_self_contained_wasm_target(target_triple) {
        return false;
    }
    match caps {
        Some(c) => should_prepare_base_sysroot(
            is_proc_macro,
            target_triple,
            client_glibc,
            c,
            requires_virtual_sysroot,
            requires_bundled_rust_lld,
        ),
        None => {
            let is_darwin_or_msvc = crate::toolchain::is_darwin_target(target_triple)
                || crate::toolchain::is_windows_msvc_target(target_triple);
            if requires_bundled_rust_lld && (is_darwin_or_msvc || is_proc_macro) {
                return false;
            }
            if is_darwin_or_msvc {
                !is_proc_macro
            } else {
                client_glibc.is_some()
            }
        }
    }
}

pub(crate) fn select_remote_link_mode_opt(
    is_proc_macro: bool,
    target_triple: &str,
    client_glibc: Option<GlibcVersion>,
    caps: Option<&ClusterCapabilities>,
    has_base_sysroot: bool,
    requires_virtual_sysroot: bool,
    requires_bundled_rust_lld: bool,
) -> Option<LinkMode> {
    match caps {
        Some(c) => select_remote_link_mode(
            is_proc_macro,
            target_triple,
            client_glibc,
            c,
            has_base_sysroot,
            requires_virtual_sysroot,
            requires_bundled_rust_lld,
        ),
        None => {
            if crate::toolchain::is_self_contained_wasm_target(target_triple) {
                return (!is_proc_macro
                    && !requires_virtual_sysroot
                    && !requires_bundled_rust_lld)
                    .then_some(LinkMode::SelfContained);
            }
            let is_virtual_only = crate::toolchain::is_darwin_target(target_triple)
                || crate::toolchain::is_windows_msvc_target(target_triple);
            if requires_bundled_rust_lld && (is_virtual_only || is_proc_macro) {
                return None;
            }
            if has_base_sysroot
                && (is_virtual_only || client_glibc.is_some())
                && (!is_virtual_only || !is_proc_macro)
            {
                Some(LinkMode::ClientVirtualSysroot)
            } else if !is_virtual_only
                && !requires_virtual_sysroot
                && !requires_bundled_rust_lld
                && client_glibc.is_some()
            {
                Some(LinkMode::WorkerNativeLibc)
            } else {
                None
            }
        }
    }
}

pub(crate) fn build_proactive_external_lib_requests(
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

pub(crate) fn compute_needs_external_sysroot(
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
            ExternalLibKind::Static => !classified.native_search_dirs.iter().any(|d| {
                crate::toolchain::find_static_lib_in_dir(
                    &d.path,
                    &l.name,
                    l.verbatim,
                    target_triple,
                )
                .is_some()
            }),
            ExternalLibKind::Framework => {
                !crate::toolchain::is_darwin_target(target_triple)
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
pub(crate) fn has_non_portable_local_so_dep(files: &[crate::client::dag::ResolvedDepFile]) -> bool {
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

pub(crate) fn missing_lib_token_to_request(token: &str) -> ExternalLibRequest {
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

pub(crate) fn merge_reactive_lib_requests(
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
pub(crate) fn upsert_sysroot_manifest_entries(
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

pub(crate) fn insert_sysroot_bundle_blobs(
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
pub(crate) async fn build_augmented_sysroot_direct(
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

#[allow(clippy::too_many_arguments)]
pub(crate) fn select_request_thinlto_mode(
    transparent_thinlto_enabled: bool,
    transparent_thinlto_eligible_args: bool,
    stripped_linker_plugin_lto: bool,
    scoped_bin_native: bool,
    selected_link_mode: Option<LinkMode>,
    target_triple: &str,
    llvm_version: &str,
    caps: Option<&ClusterCapabilities>,
) -> i32 {
    if selected_link_mode != Some(LinkMode::ClientVirtualSysroot)
        || !crate::dtlto_validate::SUPPORTED_DTLTO_TARGETS.contains(&target_triple)
    {
        return crate::proto::ThinLtoMode::Default as i32;
    }
    let llvm_major = crate::dtlto_validate::parse_llvm_major(llvm_version);
    if stripped_linker_plugin_lto {
        return if llvm_major >= 22
            && caps.is_some_and(|c| c.supports_transparent_dtlto_for(llvm_major, target_triple))
        {
            crate::proto::ThinLtoMode::ScopedRlibDtlto as i32
        } else {
            crate::proto::ThinLtoMode::Default as i32
        };
    }
    if !transparent_thinlto_enabled || !transparent_thinlto_eligible_args {
        return crate::proto::ThinLtoMode::Default as i32;
    }
    if llvm_major >= 22
        && caps.is_some_and(|c| c.supports_transparent_dtlto_for(llvm_major, target_triple))
    {
        if scoped_bin_native {
            crate::proto::ThinLtoMode::ScopedRlibDtlto as i32
        } else {
            crate::proto::ThinLtoMode::TransparentDtlto as i32
        }
    } else {
        crate::proto::ThinLtoMode::Default as i32
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LocalDtltoDecision {
    UseLocalLeader { hydrate_stubs: bool },
    UseRemoteLeader(&'static str),
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn decide_local_dtlto_leader(
    mode: crate::config::ThinLtoLeaderMode,
    is_linux_host: bool,
    is_remote_link: bool,
    is_proc_macro: bool,
    linker_plugin_lto: bool,
    linux_split_debuginfo_unpacked: bool,
    host_triple: &str,
    target_triple: &str,
    llvm_version: &str,
    has_stub_inputs: bool,
    caps: Option<&ClusterCapabilities>,
) -> LocalDtltoDecision {
    use crate::config::ThinLtoLeaderMode;

    if mode == ThinLtoLeaderMode::Remote {
        return LocalDtltoDecision::UseRemoteLeader("mode_remote");
    }
    if !is_linux_host {
        return LocalDtltoDecision::UseRemoteLeader("non_linux_host");
    }
    if !is_remote_link || is_proc_macro {
        return LocalDtltoDecision::UseRemoteLeader("not_eligible_link");
    }
    if !linker_plugin_lto {
        return LocalDtltoDecision::UseRemoteLeader("no_linker_plugin_lto");
    }
    if linux_split_debuginfo_unpacked {
        return LocalDtltoDecision::UseRemoteLeader("linux_split_debuginfo_unpacked");
    }
    if target_triple != host_triple
        || !crate::dtlto_validate::SUPPORTED_DTLTO_TARGETS.contains(&target_triple)
    {
        return LocalDtltoDecision::UseRemoteLeader("unsupported_target");
    }
    let llvm_major = crate::dtlto_validate::parse_llvm_major(llvm_version);
    if llvm_major < 22 {
        return LocalDtltoDecision::UseRemoteLeader("llvm_too_old");
    }
    let Some(c) = caps else {
        return LocalDtltoDecision::UseRemoteLeader("coordinator_no_client_dtlto");
    };
    if !c.supports_client_dtlto {
        return LocalDtltoDecision::UseRemoteLeader("coordinator_no_client_dtlto");
    }
    if !c
        .dtlto_peer_targets
        .iter()
        .any(|(m, t)| *m == llvm_major && t == target_triple)
    {
        return LocalDtltoDecision::UseRemoteLeader("no_matching_dtlto_peers");
    }
    if has_stub_inputs {
        match mode {
            ThinLtoLeaderMode::Auto => {
                LocalDtltoDecision::UseRemoteLeader("thin_target_stubs_auto")
            }
            ThinLtoLeaderMode::Local => LocalDtltoDecision::UseLocalLeader {
                hydrate_stubs: true,
            },
            ThinLtoLeaderMode::Remote => LocalDtltoDecision::UseRemoteLeader("mode_remote"),
        }
    } else {
        LocalDtltoDecision::UseLocalLeader {
            hydrate_stubs: false,
        }
    }
}

/// Parameter bundle for daemon-assisted remote-link sysroot preparation and reactive upgrade
/// (keeps helper arity <= 5 under `clippy::too_many_arguments`).
pub(crate) struct DaemonSysrootRequest<'a> {
    pub(crate) daemon: &'a DaemonClient,
    pub(crate) caps: Option<&'a ClusterCapabilities>,
    pub(crate) client_glibc: Option<GlibcVersion>,
    pub(crate) is_proc_macro_crate: bool,
    pub(crate) target_triple: &'a str,
    pub(crate) external_native_search_dirs: &'a [PathBuf],
    pub(crate) external_framework_search_dirs: &'a [PathBuf],
    pub(crate) in_target_native_dirs: &'a [PathBuf],
    pub(crate) needs_external_sysroot: bool,
    pub(crate) requires_bundled_rust_lld: bool,
    pub(crate) proactive_libs: &'a [ExternalLibRequest],
    pub(crate) max_external_static_bytes: u64,
    pub(crate) min_macos_version_override: Option<&'a str>,
}

pub(crate) struct PreparedDaemonSysroot {
    pub(crate) base_sysroot_meta: Option<CachedBaseSysrootMeta>,
    pub(crate) link_mode: LinkMode,
}

/// Returns `None` when no compatible remote link worker exists (caller falls back locally with
/// `"no_compatible_link_worker"`).
pub(crate) async fn prepare_daemon_remote_link_sysroot(
    req: &DaemonSysrootRequest<'_>,
) -> Option<PreparedDaemonSysroot> {
    let base_sysroot_meta = if should_prepare_base_sysroot_opt(
        req.is_proc_macro_crate,
        req.target_triple,
        req.client_glibc,
        req.caps,
        req.needs_external_sysroot,
        req.requires_bundled_rust_lld,
    ) {
        if req.needs_external_sysroot {
            match req
                .daemon
                .build_augmented_sysroot_with_options(
                    req.target_triple,
                    req.external_native_search_dirs.to_vec(),
                    req.external_framework_search_dirs.to_vec(),
                    req.in_target_native_dirs.to_vec(),
                    req.proactive_libs.to_vec(),
                    !req.is_proc_macro_crate,
                    req.max_external_static_bytes,
                    req.min_macos_version_override.map(str::to_string),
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
            req.daemon
                .get_base_sysroot_with_options(
                    req.target_triple,
                    req.min_macos_version_override.map(str::to_string),
                )
                .await
                .ok()
                .flatten()
        }
    } else {
        None
    };
    let selected = select_remote_link_mode_opt(
        req.is_proc_macro_crate,
        req.target_triple,
        req.client_glibc,
        req.caps,
        base_sysroot_meta.is_some(),
        req.needs_external_sysroot,
        req.requires_bundled_rust_lld,
    );
    let Some(link_mode) = selected else {
        tracing::debug!(
            is_proc_macro = req.is_proc_macro_crate,
            needs_external_sysroot = req.needs_external_sysroot,
            caps = ?req.caps,
            has_base_sysroot = base_sysroot_meta.is_some(),
            "cluster has no compatible remote link worker for target; falling back"
        );
        return None;
    };
    Some(PreparedDaemonSysroot {
        base_sysroot_meta,
        link_mode,
    })
}

/// Returns `true` iff a new augmented sysroot digest was upserted into `input_manifest` and
/// `current_sysroot_digests` (caller continues `'reactive`).
pub(crate) async fn try_reactive_daemon_sysroot_upgrade(
    req: &DaemonSysrootRequest<'_>,
    effective_libs: &mut Vec<ExternalLibRequest>,
    missing_native_libs: &[String],
    input_manifest: &mut Vec<InputFile>,
    current_sysroot_digests: &mut Option<SysrootManifestDigests>,
) -> bool {
    if missing_native_libs.is_empty()
        || !merge_reactive_lib_requests(effective_libs, missing_native_libs)
    {
        return false;
    }
    match req
        .daemon
        .build_augmented_sysroot_with_options(
            req.target_triple,
            req.external_native_search_dirs.to_vec(),
            req.external_framework_search_dirs.to_vec(),
            req.in_target_native_dirs.to_vec(),
            effective_libs.clone(),
            !req.is_proc_macro_crate,
            req.max_external_static_bytes,
            req.min_macos_version_override.map(str::to_string),
        )
        .await
    {
        Ok(Ok(new_meta)) => {
            let new_digests = SysrootManifestDigests::from_cached_meta(&new_meta);
            if current_sysroot_digests.as_ref() != Some(&new_digests) {
                upsert_sysroot_manifest_entries(input_manifest, &new_digests);
                *current_sysroot_digests = Some(new_digests);
                return true;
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
    false
}

pub(crate) async fn resolve_transitive_deps(
    dag_store: &DagStore,
    daemon: Option<&DaemonClient>,
    direct_externs: &[DirectExtern],
    dep_search_dirs: &[SearchDir],
    prefer_rmeta: bool,
) -> Option<ResolvedDeps> {
    if let Some(dc) = daemon {
        let direct_extern_paths: Vec<PathBuf> =
            direct_externs.iter().map(|e| e.path.clone()).collect();
        if let Ok(resolved) = dc
            .resolve_transitive_deps(
                dag_store.root(),
                &direct_extern_paths,
                dep_search_dirs,
                prefer_rmeta,
            )
            .await
        {
            return resolved;
        }
        dag_store
            .resolve_transitive_closure_with_daemon_mode(
                direct_externs,
                dep_search_dirs,
                dc,
                prefer_rmeta,
            )
            .await
    } else {
        dag_store.resolve_transitive_closure_with_mode(
            direct_externs,
            dep_search_dirs,
            prefer_rmeta,
        )
    }
}

/// Returns `false` if any `DirectExtern` path is missing from `direct_extern_canonical`.
pub(crate) fn rewrite_direct_extern_args(
    args: &mut [String],
    direct_externs: &[DirectExtern],
    direct_extern_canonical: &HashMap<PathBuf, String>,
) -> bool {
    for ext in direct_externs {
        let Some(canon_path) = direct_extern_canonical.get(&ext.path) else {
            return false;
        };
        args[ext.arg_idx] = if ext.attached_eq {
            format!("--extern={}{}", ext.prefix_with_eq, canon_path)
        } else {
            format!("{}{}", ext.prefix_with_eq, canon_path)
        };
    }
    true
}

pub(crate) fn build_extra_dep_args(extra_dep_dirs: &[SearchDir]) -> Vec<String> {
    if !extra_dep_dirs.is_empty() {
        let mut extra_args = Vec::with_capacity(extra_dep_dirs.len() * 2);
        for dir in extra_dep_dirs {
            extra_args.push("-L".to_string());
            extra_args.push(format!("dependency={CANONICAL_PREFIX}/deps/{}", dir.idx));
        }
        extra_args
    } else {
        Vec::new()
    }
}

pub(crate) fn collect_mapping_dep_dirs(
    dep_search_dirs: &[SearchDir],
    extra_dep_dirs: &[SearchDir],
) -> Vec<(usize, PathBuf)> {
    let mut dep_dirs: Vec<(usize, PathBuf)> = dep_search_dirs
        .iter()
        .map(|d| (d.idx, d.path.clone()))
        .collect();
    dep_dirs.extend(extra_dep_dirs.iter().map(|d| (d.idx, d.path.clone())));
    dep_dirs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linker_plugin_lto_requires_bundled_rust_lld_and_never_falls_back_to_native() {
        let linux_target = "x86_64-unknown-linux-gnu";
        let client_glibc = Some(GlibcVersion {
            major: 2,
            minor: 35,
        });

        let bundled_caps = ClusterCapabilities {
            has_tree_bundle_worker: true,
            has_bundled_rust_lld_worker: true,
            has_sysroot_lld_worker: true,
            has_native_linking_worker: true,
            min_native_linking_glibc: Some((2, 35)),
            ..ClusterCapabilities::default()
        };
        let sysroot_lld_only_caps = ClusterCapabilities {
            has_tree_bundle_worker: true,
            has_bundled_rust_lld_worker: false,
            has_sysroot_lld_worker: true,
            has_native_linking_worker: true,
            min_native_linking_glibc: Some((2, 35)),
            ..ClusterCapabilities::default()
        };
        let native_only_caps = ClusterCapabilities {
            has_tree_bundle_worker: false,
            has_bundled_rust_lld_worker: false,
            has_sysroot_lld_worker: false,
            has_native_linking_worker: true,
            min_native_linking_glibc: Some((2, 35)),
            ..ClusterCapabilities::default()
        };

        assert!(should_prepare_base_sysroot(
            false,
            linux_target,
            client_glibc,
            &bundled_caps,
            false,
            true,
        ));
        assert!(!should_prepare_base_sysroot(
            false,
            linux_target,
            client_glibc,
            &sysroot_lld_only_caps,
            false,
            true,
        ));
        assert!(!should_prepare_base_sysroot(
            false,
            linux_target,
            client_glibc,
            &native_only_caps,
            false,
            true,
        ));

        assert_eq!(
            select_remote_link_mode(false, linux_target, client_glibc, &bundled_caps, true, false, true),
            Some(LinkMode::ClientVirtualSysroot)
        );
        assert_eq!(
            select_remote_link_mode(false, linux_target, client_glibc, &bundled_caps, false, false, true),
            None
        );
        assert_eq!(
            select_remote_link_mode(
                false,
                linux_target,
                client_glibc,
                &sysroot_lld_only_caps,
                true,
                false,
                true,
            ),
            None
        );
        assert_eq!(
            select_remote_link_mode(
                false,
                linux_target,
                client_glibc,
                &native_only_caps,
                true,
                false,
                true,
            ),
            None
        );

        // Fail-closed in caps == None branches: never returns WorkerNativeLibc or SelfContained,
        // and rejects Darwin / MSVC / Wasm / ProcMacro.
        assert_eq!(
            select_remote_link_mode_opt(false, linux_target, client_glibc, None, false, false, true),
            None
        );
        assert_eq!(
            select_remote_link_mode_opt(false, linux_target, client_glibc, None, true, false, true),
            Some(LinkMode::ClientVirtualSysroot)
        );
        assert!(!should_prepare_base_sysroot_opt(
            true,
            linux_target,
            client_glibc,
            None,
            false,
            true,
        ));
        assert_eq!(
            select_remote_link_mode_opt(true, linux_target, client_glibc, None, true, false, true),
            None
        );
        assert!(!should_prepare_base_sysroot_opt(
            false,
            "aarch64-apple-darwin",
            None,
            None,
            false,
            true,
        ));
        assert_eq!(
            select_remote_link_mode_opt(false, "aarch64-apple-darwin", None, None, true, false, true),
            None
        );
        assert!(!should_prepare_base_sysroot_opt(
            false,
            "x86_64-pc-windows-msvc",
            None,
            None,
            false,
            true,
        ));
        assert_eq!(
            select_remote_link_mode_opt(
                false,
                "x86_64-pc-windows-msvc",
                None,
                None,
                true,
                false,
                true,
            ),
            None
        );
        assert_eq!(
            select_remote_link_mode_opt(false, "wasm32-unknown-unknown", None, None, false, false, true),
            None
        );

        // is_remote_link_target_eligible rejects Darwin, MSVC, Wasm, ProcMacro, musl when linker_plugin_lto = true.
        assert_eq!(
            is_remote_link_target_eligible(
                linux_target,
                linux_target,
                client_glibc,
                RemoteLinkKind::Bin,
                false,
                None,
                false,
                true,
            ),
            Ok(())
        );
        assert_eq!(
            is_remote_link_target_eligible(
                linux_target,
                linux_target,
                client_glibc,
                RemoteLinkKind::ProcMacro,
                false,
                None,
                false,
                true,
            ),
            Err("ineligible_remote_link_target")
        );
        assert_eq!(
            is_remote_link_target_eligible(
                "aarch64-apple-darwin",
                "aarch64-apple-darwin",
                None,
                RemoteLinkKind::Bin,
                false,
                None,
                false,
                true,
            ),
            Err("ineligible_remote_link_target")
        );
        assert_eq!(
            is_remote_link_target_eligible(
                "x86_64-pc-windows-msvc",
                "x86_64-pc-windows-msvc",
                None,
                RemoteLinkKind::Bin,
                false,
                None,
                false,
                true,
            ),
            Err("ineligible_remote_link_target")
        );
        assert_eq!(
            is_remote_link_target_eligible(
                linux_target,
                "wasm32-unknown-unknown",
                None,
                RemoteLinkKind::Bin,
                false,
                None,
                false,
                true,
            ),
            Err("ineligible_remote_link_target")
        );
    }

    #[test]
    fn decide_local_dtlto_leader_matrix() {
        use crate::config::ThinLtoLeaderMode;

        let linux_target = "x86_64-unknown-linux-gnu";
        let ready_caps = ClusterCapabilities {
            supports_client_dtlto: true,
            dtlto_peer_targets: vec![(22, linux_target.to_string())],
            ..ClusterCapabilities::default()
        };

        // 1. Remote mode always chooses remote leader.
        assert_eq!(
            decide_local_dtlto_leader(
                ThinLtoLeaderMode::Remote,
                true,
                true,
                false,
                true,
                false,
                linux_target,
                linux_target,
                "22.1.0",
                false,
                Some(&ready_caps),
            ),
            LocalDtltoDecision::UseRemoteLeader("mode_remote")
        );

        // 2. Non-Linux host chooses remote leader.
        assert_eq!(
            decide_local_dtlto_leader(
                ThinLtoLeaderMode::Local,
                false,
                true,
                false,
                true,
                false,
                "aarch64-apple-darwin",
                "aarch64-apple-darwin",
                "22.1.0",
                false,
                Some(&ready_caps),
            ),
            LocalDtltoDecision::UseRemoteLeader("non_linux_host")
        );

        // 3. Not remote link or proc-macro -> not_eligible_link.
        assert_eq!(
            decide_local_dtlto_leader(
                ThinLtoLeaderMode::Local,
                true,
                false,
                false,
                true,
                false,
                linux_target,
                linux_target,
                "22.1.0",
                false,
                Some(&ready_caps),
            ),
            LocalDtltoDecision::UseRemoteLeader("not_eligible_link")
        );
        assert_eq!(
            decide_local_dtlto_leader(
                ThinLtoLeaderMode::Local,
                true,
                true,
                true,
                true,
                false,
                linux_target,
                linux_target,
                "22.1.0",
                false,
                Some(&ready_caps),
            ),
            LocalDtltoDecision::UseRemoteLeader("not_eligible_link")
        );

        // 4. Missing linker-plugin-lto.
        assert_eq!(
            decide_local_dtlto_leader(
                ThinLtoLeaderMode::Local,
                true,
                true,
                false,
                false,
                false,
                linux_target,
                linux_target,
                "22.1.0",
                false,
                Some(&ready_caps),
            ),
            LocalDtltoDecision::UseRemoteLeader("no_linker_plugin_lto")
        );

        // 4b. Linux split-debuginfo=unpacked selects remote leader.
        assert_eq!(
            decide_local_dtlto_leader(
                ThinLtoLeaderMode::Local,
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

        // 5. Unsupported target (mismatch or non-DTLTO target).
        assert_eq!(
            decide_local_dtlto_leader(
                ThinLtoLeaderMode::Local,
                true,
                true,
                false,
                true,
                false,
                linux_target,
                "aarch64-unknown-linux-gnu",
                "22.1.0",
                false,
                Some(&ready_caps),
            ),
            LocalDtltoDecision::UseRemoteLeader("unsupported_target")
        );
        assert_eq!(
            decide_local_dtlto_leader(
                ThinLtoLeaderMode::Local,
                true,
                true,
                false,
                true,
                false,
                "x86_64-unknown-linux-musl",
                "x86_64-unknown-linux-musl",
                "22.1.0",
                false,
                Some(&ready_caps),
            ),
            LocalDtltoDecision::UseRemoteLeader("unsupported_target")
        );

        // 6. LLVM < 22.
        assert_eq!(
            decide_local_dtlto_leader(
                ThinLtoLeaderMode::Local,
                true,
                true,
                false,
                true,
                false,
                linux_target,
                linux_target,
                "21.1.8",
                false,
                Some(&ready_caps),
            ),
            LocalDtltoDecision::UseRemoteLeader("llvm_too_old")
        );

        // 7a. None caps or !supports_client_dtlto -> coordinator_no_client_dtlto.
        assert_eq!(
            decide_local_dtlto_leader(
                ThinLtoLeaderMode::Local,
                true,
                true,
                false,
                true,
                false,
                linux_target,
                linux_target,
                "22.1.0",
                false,
                None,
            ),
            LocalDtltoDecision::UseRemoteLeader("coordinator_no_client_dtlto")
        );
        let no_client_dtlto_caps = ClusterCapabilities {
            supports_client_dtlto: false,
            dtlto_peer_targets: vec![(22, linux_target.to_string())],
            ..ClusterCapabilities::default()
        };
        assert_eq!(
            decide_local_dtlto_leader(
                ThinLtoLeaderMode::Local,
                true,
                true,
                false,
                true,
                false,
                linux_target,
                linux_target,
                "22.1.0",
                false,
                Some(&no_client_dtlto_caps),
            ),
            LocalDtltoDecision::UseRemoteLeader("coordinator_no_client_dtlto")
        );

        // 7b. No matching DTLTO peer targets (wrong major or wrong arch).
        let wrong_peer_caps = ClusterCapabilities {
            supports_client_dtlto: true,
            dtlto_peer_targets: vec![
                (21, linux_target.to_string()),
                (22, "aarch64-unknown-linux-gnu".to_string()),
            ],
            ..ClusterCapabilities::default()
        };
        assert_eq!(
            decide_local_dtlto_leader(
                ThinLtoLeaderMode::Local,
                true,
                true,
                false,
                true,
                false,
                linux_target,
                linux_target,
                "22.1.0",
                false,
                Some(&wrong_peer_caps),
            ),
            LocalDtltoDecision::UseRemoteLeader("no_matching_dtlto_peers")
        );

        // 8a. Auto + stubs -> remote leader.
        assert_eq!(
            decide_local_dtlto_leader(
                ThinLtoLeaderMode::Auto,
                true,
                true,
                false,
                true,
                false,
                linux_target,
                linux_target,
                "22.1.0",
                true,
                Some(&ready_caps),
            ),
            LocalDtltoDecision::UseRemoteLeader("thin_target_stubs_auto")
        );

        // 8b. Local + stubs -> UseLocalLeader { hydrate_stubs: true }.
        assert_eq!(
            decide_local_dtlto_leader(
                ThinLtoLeaderMode::Local,
                true,
                true,
                false,
                true,
                false,
                linux_target,
                linux_target,
                "22.1.0",
                true,
                Some(&ready_caps),
            ),
            LocalDtltoDecision::UseLocalLeader {
                hydrate_stubs: true
            }
        );

        // 8c. Auto + materialized -> UseLocalLeader { hydrate_stubs: false }.
        assert_eq!(
            decide_local_dtlto_leader(
                ThinLtoLeaderMode::Auto,
                true,
                true,
                false,
                true,
                false,
                linux_target,
                linux_target,
                "22.1.0",
                false,
                Some(&ready_caps),
            ),
            LocalDtltoDecision::UseLocalLeader {
                hydrate_stubs: false
            }
        );

        // 8d. Local + materialized -> UseLocalLeader { hydrate_stubs: false }.
        assert_eq!(
            decide_local_dtlto_leader(
                ThinLtoLeaderMode::Local,
                true,
                true,
                false,
                true,
                false,
                linux_target,
                linux_target,
                "22.1.0",
                false,
                Some(&ready_caps),
            ),
            LocalDtltoDecision::UseLocalLeader {
                hydrate_stubs: false
            }
        );
    }

    #[test]
    fn validated_linux_split_dwarf_emit_remap_target_rejects_unsafe_and_resolves_relative() {
        let cwd = Path::new("/work/repo");
        assert_eq!(
            validated_linux_split_dwarf_emit_remap_target(
                Path::new("target/debug/../debug/deps"),
                cwd,
            ),
            Some("/work/repo/target/debug/deps".to_string())
        );
        assert_eq!(
            validated_linux_split_dwarf_emit_remap_target(
                Path::new("/abs/out/deps"),
                cwd,
            ),
            Some("/abs/out/deps".to_string())
        );
        assert_eq!(
            validated_linux_split_dwarf_emit_remap_target(
                Path::new("rel/deps"),
                Path::new("relative_cwd"),
            ),
            None
        );
        assert_eq!(
            validated_linux_split_dwarf_emit_remap_target(Path::new("/abs/a=b/deps"), cwd),
            None
        );
        assert_eq!(
            validated_linux_split_dwarf_emit_remap_target(Path::new("/abs/bad\ndir/deps"), cwd),
            None
        );
        assert_eq!(
            validated_linux_split_dwarf_emit_remap_target(
                Path::new("/abs/__shardc__/deps"),
                cwd,
            ),
            None
        );
    }
}
