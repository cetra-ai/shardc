use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::path::{Component, Path, PathBuf};

use crate::client::classify::lexical_normalize;
use crate::client::collect::TreeBundleSpec;
use crate::client::daemon::{DaemonClient, RemoteDaemonOutcome};
use crate::client::dag::{
    ArtifactKind, BUILD_RECIPE_VERSION, BuildRecipe, DagStore, RecipeExtern, ResolvedDeps,
    SHADOW_MAPPING_VERSION, ShadowArtifactEntry, ShadowMapping,
};
use crate::client::env::synthesize_linux_shadow_env;
use crate::config::Config;
use crate::proto::{
    CANONICAL_PREFIX, ExecuteRequest, GlibcVersion, InputFile, InputKind, LinkMode,
    PROTOCOL_VERSION, WorkerSummary,
};
use crate::tree_bundle::TreePackExclusions;

pub const SUPPORTED_SHADOW_WORKER_TRIPLES: &[&str] = &[
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowHostSelection {
    pub worker_host_triple: String,
    pub min_native_linking_glibc: (u32, u32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowSubstitutionEntry {
    pub macos_digest: String,
    pub shadow_so_digest: String,
    pub local_path: PathBuf,
}

/// Selects a Linux worker host triple and minimum glibc version capable of shadow-compiling
/// proc-macros and cross-compiling for `target_triple`. When `require_darwin_lld` is true,
/// restricts eligible workers to toolchains that ALSO advertise `supports_darwin_lld_linking`
/// (used when a Darwin `bin`/`--test` crate both uses proc-macros and links remotely). When
/// `require_msvc_lld` is true, restricts eligible workers to toolchains that ALSO advertise
/// `supports_msvc_lld_linking` (used when a Windows MSVC `bin`/`--test`/`cdylib` crate both uses
/// proc-macros and links remotely). When `require_darwin_dsymutil` is true, also restricts eligible
/// workers to those advertising `supports_darwin_dsymutil` (used when Darwin debug linking requires
/// `.dSYM`).
/// When `require_self_contained_linking` is true, restricts eligible workers to those
/// advertising `supports_self_contained_linking` (used for remote `wasm32-unknown-unknown` links).
/// When `require_clippy` is true, restricts eligible toolchains to those advertising `clippy_supported`.
/// When `require_rustdoc` is true, restricts eligible toolchains to those advertising `rustdoc_supported`.
/// Prefers `x86_64-unknown-linux-gnu` over `aarch64-unknown-linux-gnu`.
#[allow(clippy::too_many_arguments)]
pub fn select_shadow_worker_host_for_link(
    workers: &[WorkerSummary],
    rustc_release: &str,
    commit_hash: &str,
    llvm_version: &str,
    target_triple: &str,
    require_darwin_lld: bool,
    require_msvc_lld: bool,
    require_darwin_dsymutil: bool,
    require_self_contained_linking: bool,
    require_clippy: bool,
    require_rustdoc: bool,
) -> Option<ShadowHostSelection> {
    if commit_hash.is_empty() || commit_hash == "unknown" {
        return None;
    }

    let mut min_by_triple: HashMap<&str, (u32, u32)> = HashMap::new();

    for w in workers {
        if w.max_concurrent_jobs == 0
            || !w.supports_tree_bundles
            || !w.supports_native_linking
            || (require_darwin_dsymutil && !w.supports_darwin_dsymutil)
            || (require_self_contained_linking && !w.supports_self_contained_linking)
        {
            continue;
        }
        let Some(ref glibc) = w.glibc_version else {
            continue;
        };
        let worker_glibc = (glibc.major, glibc.minor);

        for tc in &w.toolchains {
            if tc.commit_hash == "unknown"
                || tc.rustc_release != rustc_release
                || tc.commit_hash != commit_hash
                || tc.llvm_version != llvm_version
            {
                continue;
            }
            if require_darwin_lld && !tc.supports_darwin_lld_linking {
                continue;
            }
            if require_msvc_lld && !tc.supports_msvc_lld_linking {
                continue;
            }
            if require_clippy && !tc.clippy_supported {
                continue;
            }
            if require_rustdoc && !tc.rustdoc_supported {
                continue;
            }
            let Some(&supported_triple) = SUPPORTED_SHADOW_WORKER_TRIPLES
                .iter()
                .find(|&&t| t == tc.host_triple)
            else {
                continue;
            };
            if !tc.target_triples.iter().any(|t| t == &tc.host_triple) {
                continue;
            }
            if !tc.target_triples.iter().any(|t| t == target_triple) {
                continue;
            }
            min_by_triple
                .entry(supported_triple)
                .and_modify(|cur| *cur = (*cur).min(worker_glibc))
                .or_insert(worker_glibc);
        }
    }

    for &preferred in SUPPORTED_SHADOW_WORKER_TRIPLES {
        if let Some(&min_native_linking_glibc) = min_by_triple.get(preferred) {
            return Some(ShadowHostSelection {
                worker_host_triple: preferred.to_string(),
                min_native_linking_glibc,
            });
        }
    }

    None
}

/// Selects a Linux worker host triple and minimum glibc version capable of shadow-compiling
/// proc-macros for `rustc_release`/`commit_hash`/`llvm_version` and cross-compiling for
/// `target_triple`. Prefers `x86_64-unknown-linux-gnu` over `aarch64-unknown-linux-gnu`.
pub fn select_shadow_worker_host(
    workers: &[WorkerSummary],
    rustc_release: &str,
    commit_hash: &str,
    llvm_version: &str,
    target_triple: &str,
) -> Option<ShadowHostSelection> {
    select_shadow_worker_host_for_link(
        workers,
        rustc_release,
        commit_hash,
        llvm_version,
        target_triple,
        false,
        false,
        false,
        false,
        false,
        false,
    )
}

fn host_only_cfg_reject_reason(val: &str) -> Option<&'static str> {
    let lower = val.to_ascii_lowercase();
    let mut is_windows = false;
    for tok in lower.split(|c: char| !c.is_ascii_alphanumeric()) {
        if matches!(
            tok,
            "macos" | "darwin" | "apple" | "ios" | "objc" | "cocoa" | "framework"
        ) {
            return Some("darwin_specific_cfg_or_link_arg");
        }
        if matches!(
            tok,
            "windows" | "win32" | "winapi" | "msvc" | "ntdll" | "kernel32"
        ) {
            is_windows = true;
        }
    }
    is_windows.then_some("windows_specific_cfg_or_link_arg")
}

fn is_shadowable_host_dylib_path(path: &str) -> bool {
    path.ends_with(".dylib")
        || (path.len() >= 4 && path.as_bytes()[path.len() - 4..].eq_ignore_ascii_case(b".dll"))
}

fn is_unsupported_shadow_codegen_val(val: &str) -> bool {
    val.starts_with("link-arg=")
        || val.starts_with("link-args=")
        || val.starts_with("link_arg=")
        || val.starts_with("link_args=")
        || val.starts_with("target-cpu=")
        || val.starts_with("target_cpu=")
        || val.starts_with("target-feature=")
        || val.starts_with("target_feature=")
}

/// Checks whether a persisted `BuildRecipe` is eligible for Linux shadow compilation.
pub fn check_recipe_shadow_eligibility(recipe: &BuildRecipe) -> Result<(), &'static str> {
    if recipe.version != BUILD_RECIPE_VERSION {
        return Err("unsupported_recipe_version");
    }
    if recipe.has_untracked_externs {
        return Err("untracked_externs");
    }
    if recipe.has_native_search_dirs {
        return Err("native_search_dirs");
    }
    if !recipe.cli_native_libs.is_empty() {
        return Err("native_libs");
    }

    let args = &recipe.normalized_args;
    for (i, arg) in args.iter().enumerate() {
        if arg == "--cfg" {
            if let Some(val) = args.get(i + 1)
                && let Some(reason) = host_only_cfg_reject_reason(val)
            {
                return Err(reason);
            }
        } else if let Some(val) = arg.strip_prefix("--cfg=") {
            if let Some(reason) = host_only_cfg_reject_reason(val) {
                return Err(reason);
            }
        } else if arg == "-C" || arg == "--codegen" {
            if let Some(val) = args.get(i + 1)
                && is_unsupported_shadow_codegen_val(val)
            {
                return Err("darwin_specific_cfg_or_link_arg");
            }
        } else if let Some(val) = arg.strip_prefix("-C") {
            if is_unsupported_shadow_codegen_val(val) {
                return Err("darwin_specific_cfg_or_link_arg");
            }
        } else if let Some(val) = arg.strip_prefix("--codegen=") {
            if is_unsupported_shadow_codegen_val(val) {
                return Err("darwin_specific_cfg_or_link_arg");
            }
        } else if arg == "-l" || arg.starts_with("-l") {
            return Err("darwin_specific_cfg_or_link_arg");
        }
    }

    if !recipe.input_rs_abs.is_file()
        || recipe.manifest_dir.as_ref().is_some_and(|d| !d.is_dir())
    {
        return Err("missing_local_source");
    }
    if recipe.out_dir_env.as_ref().is_some_and(|d| !d.is_dir()) {
        return Err("missing_local_out_dir");
    }

    Ok(())
}

pub fn dylib_filename_to_so(filename: &str) -> Option<String> {
    let (dir_prefix, base) = match filename.rfind('/') {
        Some(idx) => (&filename[..=idx], &filename[idx + 1..]),
        None => ("", filename),
    };
    if let Some(stem) = base.strip_suffix(".dylib")
        && !stem.is_empty()
    {
        return Some(format!("{dir_prefix}{stem}.so"));
    }
    let bytes = base.as_bytes();
    if bytes.len() > 4 && bytes[bytes.len() - 4..].eq_ignore_ascii_case(b".dll") {
        let stem = &base[..bytes.len() - 4];
        // Windows dll-prefix is ""; Linux dll-prefix is always "lib" (even for crate `libfoo` -> `liblibfoo-<h>.so`).
        return Some(format!("{dir_prefix}lib{stem}.so"));
    }
    None
}

/// Rewrites any `-C split-debuginfo=...`, `-Csplit-debuginfo=...`, `--codegen=split-debuginfo=...`,
/// `--codegen split-debuginfo=...`, or underscore `split_debuginfo` spellings in `args` in-place
/// to `split-debuginfo=off` (preserving all argument indices).
pub fn normalize_shadow_split_debuginfo_in_place(args: &mut [String]) {
    for i in 0..args.len() {
        if (args[i] == "-C" || args[i] == "--codegen") && i + 1 < args.len() {
            let next = &args[i + 1];
            if next.starts_with("split-debuginfo=") || next.starts_with("split_debuginfo=") {
                args[i + 1] = "split-debuginfo=off".to_string();
            }
        } else if args[i].starts_with("-Csplit-debuginfo=")
            || args[i].starts_with("-Csplit_debuginfo=")
        {
            args[i] = "-Csplit-debuginfo=off".to_string();
        } else if args[i].starts_with("--codegen=split-debuginfo=")
            || args[i].starts_with("--codegen=split_debuginfo=")
        {
            args[i] = "--codegen=split-debuginfo=off".to_string();
        }
    }
}

/// Rewrites `resolved_deps` in place: replaces every `.dylib` entry in `resolved_deps.files`
/// with its Linux shadow `.so` (`is_so = true`, `is_stub = true`, `is_executable = true`,
/// `linked_glibc = Some(g)`), rewrites matching `CANONICAL_PREFIX`-prefixed values in
/// `resolved_deps.direct_extern_canonical`, clears `has_dylib_inputs`, sets `has_so_inputs = true`,
/// and returns `Vec<ShadowSubstitutionEntry>` preserving `macos_digest -> shadow_so_digest`.
pub fn apply_shadow_substitutions_to_resolved_deps(
    resolved_deps: &mut ResolvedDeps,
    substitutions: &HashMap<String, (ShadowArtifactEntry, (u32, u32))>,
) -> Result<Vec<ShadowSubstitutionEntry>, &'static str> {
    for f in &resolved_deps.files {
        if is_shadowable_host_dylib_path(&f.canonical_path) {
            if !substitutions.contains_key(&f.digest) {
                return Err("missing_shadow_mapping");
            }
            if dylib_filename_to_so(&f.canonical_path).is_none() {
                return Err("invalid_dylib_canonical_path");
            }
        }
    }

    let mut entries = Vec::new();
    for f in &mut resolved_deps.files {
        if !is_shadowable_host_dylib_path(&f.canonical_path) {
            continue;
        }
        let macos_digest = f.digest.clone();
        let old_canonical = f.canonical_path.clone();
        let (shadow_so, linked_glibc) = substitutions
            .get(&macos_digest)
            .ok_or("missing_shadow_mapping")?;
        let new_canonical =
            dylib_filename_to_so(&old_canonical).ok_or("invalid_dylib_canonical_path")?;

        let old_extern_val = format!("{CANONICAL_PREFIX}/{old_canonical}");
        let new_extern_val = format!("{CANONICAL_PREFIX}/{new_canonical}");
        for val in resolved_deps.direct_extern_canonical.values_mut() {
            if *val == old_extern_val {
                *val = new_extern_val.clone();
            }
        }

        f.canonical_path = new_canonical;
        f.digest = shadow_so.digest.clone();
        f.size_bytes = shadow_so.size_bytes;
        f.is_executable = true;
        f.is_so = true;
        f.is_stub = true;
        f.linked_glibc = Some(*linked_glibc);

        entries.push(ShadowSubstitutionEntry {
            macos_digest,
            shadow_so_digest: shadow_so.digest.clone(),
            local_path: f.local_path.clone(),
        });
    }

    resolved_deps.has_dylib_inputs = false;
    if !entries.is_empty() {
        resolved_deps.has_so_inputs = true;
    }

    Ok(entries)
}

pub struct ShadowFileLock {
    _file: File,
}

impl ShadowFileLock {
    /// Creates parent directories if needed, opens/creates `lock_path`, and acquires
    /// an exclusive advisory `flock` (retrying `EINTR`). Released on `Drop`.
    pub fn acquire(lock_path: &Path) -> anyhow::Result<Self> {
        if let Some(parent) = lock_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(lock_path)?;
        crate::platform::lock_file_exclusive(&file)?;
        Ok(Self { _file: file })
    }
}

pub struct ShadowResolveContext<'a> {
    pub config: &'a Config,
    pub daemon: &'a DaemonClient,
    pub dag_store: &'a DagStore,
    pub coordinator_url: &'a str,
    pub selection: &'a ShadowHostSelection,
    pub rustc_release: &'a str,
    pub rustc_commit_hash: &'a str,
}

#[derive(Debug)]
enum ShadowNodeErr {
    MissingStubs(Vec<(String, PathBuf)>),
    Fatal(String),
}

fn all_normal_components(path: &Path) -> Option<String> {
    let mut parts = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(s) => {
                let s_str = s.to_str()?;
                if s_str.contains('\0') {
                    return None;
                }
                parts.push(s_str);
            }
            _ => return None,
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

fn is_shadow_mapping_usable(
    mapping: &ShadowMapping,
    ctx: &ShadowResolveContext<'_>,
    require_so: bool,
) -> bool {
    mapping.rustc_release == ctx.rustc_release
        && mapping.rustc_commit_hash == ctx.rustc_commit_hash
        && mapping.worker_host_triple == ctx.selection.worker_host_triple
        && if require_so {
            mapping.so.is_some()
                && mapping
                    .linked_glibc
                    .is_some_and(|g| g <= ctx.selection.min_native_linking_glibc)
        } else {
            mapping.rlib.is_some() || mapping.rmeta.is_some()
        }
}

fn push_reverse_index_entry(
    map: &mut HashMap<String, Vec<String>>,
    shadow_digest: &str,
    macos_digest: &str,
) {
    if shadow_digest.is_empty() || macos_digest.is_empty() {
        return;
    }
    let list = map.entry(shadow_digest.to_string()).or_default();
    if !list.iter().any(|d| d == macos_digest) {
        list.push(macos_digest.to_string());
    }
}

fn record_shadow_reverse_index(
    map: &mut HashMap<String, Vec<String>>,
    macos_digest: &str,
    mapping: &ShadowMapping,
) {
    for own in [&mapping.rlib, &mapping.rmeta, &mapping.so]
        .into_iter()
        .flatten()
    {
        push_reverse_index_entry(map, &own.digest, macos_digest);
        push_reverse_index_entry(map, &own.digest, &own.source_macos_digest);
    }
    for entry in &mapping.transitive_rlibs {
        push_reverse_index_entry(map, &entry.digest, macos_digest);
        push_reverse_index_entry(map, &entry.digest, &entry.source_macos_digest);
    }
}

fn remove_shadow_mapping_and_pairs(
    dag_store: &DagStore,
    macos_digest: &str,
    worker_host_triple: &str,
) {
    let _ = dag_store.remove_shadow_mapping(macos_digest, worker_host_triple);
    if let Ok(Some(rlib_pair)) = dag_store.load_rlib_pair(macos_digest) {
        let _ = dag_store.remove_shadow_mapping(&rlib_pair.digest, worker_host_triple);
    }
    if let Ok(Some(rmeta_pair)) = dag_store.load_rmeta_pair(macos_digest) {
        let _ = dag_store.remove_shadow_mapping(&rmeta_pair.digest, worker_host_triple);
    }
}

fn invalidate_evicted_shadow_mappings(
    dag_store: &DagStore,
    worker_host_triple: &str,
    missing: &[(String, PathBuf)],
    resolved: &HashMap<String, ShadowMapping>,
    shadow_digest_to_macos: &HashMap<String, Vec<String>>,
) {
    let evicted_set: HashSet<&str> = missing.iter().map(|(d, _)| d.as_str()).collect();
    for (evicted_digest, _) in missing {
        if let Some(macos_digests) = shadow_digest_to_macos.get(evicted_digest) {
            for macos_digest in macos_digests {
                remove_shadow_mapping_and_pairs(dag_store, macos_digest, worker_host_triple);
            }
        }
    }
    for (owner_macos, mapping) in resolved {
        let references_evicted = [&mapping.rlib, &mapping.rmeta, &mapping.so]
            .into_iter()
            .flatten()
            .any(|own| evicted_set.contains(own.digest.as_str()))
            || mapping
                .transitive_rlibs
                .iter()
                .any(|entry| evicted_set.contains(entry.digest.as_str()));
        if !references_evicted {
            continue;
        }
        remove_shadow_mapping_and_pairs(dag_store, owner_macos, worker_host_triple);
        for own in [&mapping.rlib, &mapping.rmeta, &mapping.so]
            .into_iter()
            .flatten()
        {
            if !own.source_macos_digest.is_empty() {
                remove_shadow_mapping_and_pairs(
                    dag_store,
                    &own.source_macos_digest,
                    worker_host_triple,
                );
            }
        }
        for entry in &mapping.transitive_rlibs {
            if !entry.source_macos_digest.is_empty() {
                remove_shadow_mapping_and_pairs(
                    dag_store,
                    &entry.source_macos_digest,
                    worker_host_triple,
                );
            }
        }
    }
}

async fn resolve_shadow_node_inner(
    ctx: &ShadowResolveContext<'_>,
    digest: &str,
    require_so: bool,
    depth: usize,
    visiting: &mut HashSet<String>,
    resolved: &mut HashMap<String, ShadowMapping>,
    shadow_digest_to_macos: &mut HashMap<String, Vec<String>>,
) -> Result<ShadowMapping, ShadowNodeErr> {
    let worker_host_triple = &ctx.selection.worker_host_triple;

    let Some(recipe) = ctx
        .dag_store
        .load_build_recipe(digest)
        .map_err(|e| ShadowNodeErr::Fatal(format!("load_build_recipe_failed: {e}")))?
    else {
        return Err(ShadowNodeErr::Fatal("missing_build_recipe".to_string()));
    };

    check_recipe_shadow_eligibility(&recipe)
        .map_err(|reason| ShadowNodeErr::Fatal(reason.to_string()))?;

    if require_so && !recipe.is_proc_macro {
        return Err(ShadowNodeErr::Fatal(
            "shadow_recipe_not_proc_macro".to_string(),
        ));
    }

    let mut direct_shadow_entries: Vec<(&RecipeExtern, ShadowArtifactEntry)> =
        Vec::with_capacity(recipe.direct_externs.len());
    let mut own_transitive_rlibs: Vec<ShadowArtifactEntry> = Vec::new();
    let mut seen_transitive: HashSet<(String, String)> = HashSet::new();
    let mut nested_min_glibc: Option<GlibcVersion> = None;

    for ext in &recipe.direct_externs {
        let dep_is_dylib = ext.artifact_kind.is_shadowable_host_dylib();
        let dep_target_digest = if !dep_is_dylib && ext.artifact_kind == ArtifactKind::Rmeta {
            match ctx.dag_store.load_rlib_pair(&ext.digest) {
                Ok(Some(pair))
                    if ctx
                        .dag_store
                        .load_build_recipe(&pair.digest)
                        .ok()
                        .flatten()
                        .is_some() =>
                {
                    pair.digest
                }
                _ => ext.digest.clone(),
            }
        } else {
            ext.digest.clone()
        };

        let dep_mapping = resolve_shadow_node(
            ctx,
            &dep_target_digest,
            dep_is_dylib,
            depth + 1,
            visiting,
            resolved,
            shadow_digest_to_macos,
        )
        .await?;

        if dep_is_dylib {
            let so_entry = dep_mapping
                .so
                .clone()
                .ok_or_else(|| ShadowNodeErr::Fatal("missing_shadow_so".to_string()))?;
            let (major, minor) = dep_mapping
                .linked_glibc
                .ok_or_else(|| ShadowNodeErr::Fatal("missing_shadow_linked_glibc".to_string()))?;
            nested_min_glibc = Some(match nested_min_glibc {
                Some(cur) if (cur.major, cur.minor) >= (major, minor) => cur,
                _ => GlibcVersion { major, minor },
            });
            direct_shadow_entries.push((ext, so_entry));
        } else {
            let direct_entry = if recipe.is_proc_macro {
                dep_mapping
                    .rlib
                    .clone()
                    .ok_or_else(|| ShadowNodeErr::Fatal("missing_shadow_rlib".to_string()))?
            } else {
                dep_mapping
                    .rmeta
                    .clone()
                    .or_else(|| dep_mapping.rlib.clone())
                    .ok_or_else(|| {
                        ShadowNodeErr::Fatal("missing_shadow_rlib_or_rmeta".to_string())
                    })?
            };
            direct_shadow_entries.push((ext, direct_entry));

            if let Some(ref dep_rlib) = dep_mapping.rlib {
                let key = (dep_rlib.filename.clone(), dep_rlib.digest.clone());
                if seen_transitive.insert(key) {
                    own_transitive_rlibs.push(dep_rlib.clone());
                }
            }
            for trans in &dep_mapping.transitive_rlibs {
                if trans.artifact_kind.is_host_dylib() {
                    continue;
                }
                let key = (trans.filename.clone(), trans.digest.clone());
                if seen_transitive.insert(key) {
                    own_transitive_rlibs.push(trans.clone());
                }
            }
        }
    }

    // Arg rewriting: in-place edits FIRST, splices AFTER so indices remain exact.
    let mut args = recipe.normalized_args.clone();
    normalize_shadow_split_debuginfo_in_place(&mut args);
    if recipe.input_rs_arg_idx >= args.len() {
        return Err(ShadowNodeErr::Fatal("invalid_input_rs_arg_idx".to_string()));
    }

    let mut assigned_by_entry: HashMap<(String, String), String> = HashMap::new();
    let mut used_name_in_dir: HashSet<(usize, String)> = HashSet::new();
    let mut used_dir_indices: BTreeSet<usize> = BTreeSet::new();
    let mut dep_input_entries: Vec<(String, ShadowArtifactEntry)> = Vec::new();

    let mut assign_dep = |entry: &ShadowArtifactEntry| -> String {
        let key = (entry.filename.clone(), entry.digest.clone());
        if let Some(existing) = assigned_by_entry.get(&key) {
            return existing.clone();
        }
        let mut dir_idx = 0usize;
        while used_name_in_dir.contains(&(dir_idx, entry.filename.clone())) {
            dir_idx += 1;
        }
        used_name_in_dir.insert((dir_idx, entry.filename.clone()));
        used_dir_indices.insert(dir_idx);
        let canonical_path = format!("deps/{dir_idx}/{}", entry.filename);
        assigned_by_entry.insert(key, canonical_path.clone());
        dep_input_entries.push((canonical_path.clone(), entry.clone()));
        canonical_path
    };

    for (ext, entry) in &direct_shadow_entries {
        if ext.arg_idx >= args.len() {
            return Err(ShadowNodeErr::Fatal("invalid_extern_arg_idx".to_string()));
        }
        let canonical_rel = assign_dep(entry);
        args[ext.arg_idx] = if ext.attached_eq {
            format!(
                "--extern={}{CANONICAL_PREFIX}/{canonical_rel}",
                ext.prefix_with_eq
            )
        } else {
            format!("{}{CANONICAL_PREFIX}/{canonical_rel}", ext.prefix_with_eq)
        };
    }
    for entry in &own_transitive_rlibs {
        let _ = assign_dep(entry);
    }

    let rel_rs_if_manifest = if let Some(ref mdir) = recipe.manifest_dir {
        let mdir_norm = lexical_normalize(mdir);
        let input_norm = lexical_normalize(&recipe.input_rs_abs);
        let rel_rs = input_norm
            .strip_prefix(&mdir_norm)
            .map_err(|_| ShadowNodeErr::Fatal("input_rs_outside_manifest_dir".to_string()))?;
        let rel_rs_canonical = all_normal_components(rel_rs)
            .ok_or_else(|| ShadowNodeErr::Fatal("invalid_input_rs_rel_path".to_string()))?;
        args[recipe.input_rs_arg_idx] = format!("{CANONICAL_PREFIX}/src/{rel_rs_canonical}");
        Some((mdir_norm, rel_rs_canonical))
    } else {
        let filename = recipe
            .input_rs_abs
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|s| !s.is_empty() && !s.contains('\0'))
            .ok_or_else(|| ShadowNodeErr::Fatal("invalid_input_rs_filename".to_string()))?;
        args[recipe.input_rs_arg_idx] = format!("{CANONICAL_PREFIX}/src/{filename}");
        None
    };

    // Splice -L dependency=... for used dir indices not already present, then prepend --remap-path-prefix.
    let mut extra_dep_args = Vec::new();
    for idx in &used_dir_indices {
        let dep_val = format!("dependency={CANONICAL_PREFIX}/deps/{idx}");
        let attached_dep_val = format!("-L{dep_val}");
        let already_present = args
            .windows(2)
            .any(|w| w[0] == "-L" && w[1] == dep_val)
            || args.iter().any(|a| a == &attached_dep_val);
        if !already_present {
            extra_dep_args.push("-L".to_string());
            extra_dep_args.push(dep_val);
        }
    }
    if !extra_dep_args.is_empty() {
        let insert_at = args.iter().position(|a| a == "--").unwrap_or(0);
        args.splice(insert_at..insert_at, extra_dep_args);
    }

    let sanitized_crate_name = Some(recipe.crate_name.as_str())
        .filter(|s| {
            !s.is_empty()
                && !s.contains(['=', '/', '\\'])
                && !s.chars().any(|c| c.is_ascii_control())
                && !s.contains("__shardc__")
        })
        .unwrap_or("crate");
    let mut remap_args = vec![
        "--remap-path-prefix".to_string(),
        format!("{CANONICAL_PREFIX}/src={sanitized_crate_name}"),
    ];
    if recipe.out_dir_env.is_some() {
        remap_args.push("--remap-path-prefix".to_string());
        remap_args.push(format!("{CANONICAL_PREFIX}/out=out"));
    }
    args.splice(0..0, remap_args);

    let normalized_env = synthesize_linux_shadow_env(&recipe.normalized_env, worker_host_triple)
        .ok_or_else(|| ShadowNodeErr::Fatal("unsupported_shadow_worker_triple".to_string()))?;

    let mut input_manifest = Vec::new();
    let mut input_blob_paths: HashMap<String, PathBuf> = HashMap::new();
    let mut tree_bundle_specs: HashMap<String, TreeBundleSpec> = HashMap::new();
    let mut stub_input_paths: HashMap<String, PathBuf> = HashMap::new();
    let mut source_bytes: u64 = 0;

    let out_dir_norm = recipe.out_dir_env.as_ref().map(|p| lexical_normalize(p));

    if let Some((mdir_norm, rel_rs_canonical)) = rel_rs_if_manifest {
        let mut excluded_abs_dirs = Vec::new();
        if let Some(ref odir_norm) = out_dir_norm
            && odir_norm != &mdir_norm
            && odir_norm.starts_with(&mdir_norm)
        {
            excluded_abs_dirs.push(odir_norm.clone());
        }
        excluded_abs_dirs.sort();
        excluded_abs_dirs.dedup();
        let exclusions = TreePackExclusions {
            skip_standard_dirs: true,
            skip_cargo_markers: true,
            excluded_abs_dirs,
            ..Default::default()
        };
        let packed = ctx
            .daemon
            .pack_tree_bundle(
                &mdir_norm,
                &exclusions,
                Some(&rel_rs_canonical),
                ctx.config.client.max_source_bytes,
            )
            .await
            .map_err(|e| ShadowNodeErr::Fatal(format!("pack_src_tree_bundle_rpc_failed: {e}")))?
            .ok_or_else(|| ShadowNodeErr::Fatal("pack_src_tree_bundle_failed".to_string()))?;
        if !packed.saw_tracked_path {
            return Err(ShadowNodeErr::Fatal("missing_tracked_input_rs".to_string()));
        }
        source_bytes = source_bytes.saturating_add(packed.total_file_bytes);
        tree_bundle_specs
            .entry(packed.digest.clone())
            .or_insert(TreeBundleSpec {
                root: mdir_norm,
                exclusions,
                max_bytes: ctx.config.client.max_source_bytes,
                byte_len: packed.byte_len,
            });
        input_manifest.push(InputFile {
            canonical_path: "src".to_string(),
            kind: InputKind::TreeBundle as i32,
            is_executable: false,
            digest: packed.digest,
            symlink_target: String::new(),
        });
    } else {
        let meta = std::fs::metadata(&recipe.input_rs_abs)
            .map_err(|e| ShadowNodeErr::Fatal(format!("input_rs_metadata_failed: {e}")))?;
        if meta.len() > ctx.config.client.max_source_bytes {
            return Err(ShadowNodeErr::Fatal("source_bytes_exceeded".to_string()));
        }
        let is_executable = crate::platform::metadata_is_unix_executable(&meta);
        source_bytes = source_bytes.saturating_add(meta.len());
        let file_digest = DagStore::hash_file(&recipe.input_rs_abs)
            .map_err(|e| ShadowNodeErr::Fatal(format!("input_rs_hash_failed: {e}")))?;
        let filename = recipe
            .input_rs_abs
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| ShadowNodeErr::Fatal("invalid_input_rs_filename".to_string()))?;
        input_blob_paths
            .entry(file_digest.clone())
            .or_insert_with(|| recipe.input_rs_abs.clone());
        input_manifest.push(InputFile {
            canonical_path: format!("src/{filename}"),
            kind: InputKind::Regular as i32,
            is_executable,
            digest: file_digest,
            symlink_target: String::new(),
        });
    }

    if let Some(ref odir_norm) = out_dir_norm {
        let out_meta = std::fs::symlink_metadata(odir_norm)
            .map_err(|e| ShadowNodeErr::Fatal(format!("out_dir_metadata_failed: {e}")))?;
        if out_meta.file_type().is_symlink() {
            return Err(ShadowNodeErr::Fatal("out_dir_is_symlink".to_string()));
        }
        let out_exclusions = TreePackExclusions::default();
        let remaining_budget = ctx.config.client.max_source_bytes.saturating_sub(source_bytes);
        let packed = ctx
            .daemon
            .pack_tree_bundle(
                odir_norm,
                &out_exclusions,
                None,
                remaining_budget,
            )
            .await
            .map_err(|e| ShadowNodeErr::Fatal(format!("pack_out_tree_bundle_rpc_failed: {e}")))?
            .ok_or_else(|| ShadowNodeErr::Fatal("pack_out_tree_bundle_failed".to_string()))?;
        if packed.entry_count > 0 {
            source_bytes = source_bytes.saturating_add(packed.total_file_bytes);
            tree_bundle_specs
                .entry(packed.digest.clone())
                .or_insert(TreeBundleSpec {
                    root: odir_norm.clone(),
                    exclusions: out_exclusions,
                    max_bytes: remaining_budget,
                    byte_len: packed.byte_len,
                });
            input_manifest.push(InputFile {
                canonical_path: "out".to_string(),
                kind: InputKind::TreeBundle as i32,
                is_executable: false,
                digest: packed.digest,
                symlink_target: String::new(),
            });
        }
    }

    for (canonical_path, entry) in dep_input_entries {
        let is_executable = entry.is_executable || entry.artifact_kind == ArtifactKind::So;
        stub_input_paths
            .entry(entry.digest.clone())
            .or_default();
        input_manifest.push(InputFile {
            canonical_path,
            kind: InputKind::Regular as i32,
            is_executable,
            digest: entry.digest,
            symlink_target: String::new(),
        });
    }
    stub_input_paths.retain(|d, _| {
        !input_blob_paths.contains_key(d) && !tree_bundle_specs.contains_key(d)
    });
    input_manifest.sort_by(|a, b| a.canonical_path.cmp(&b.canonical_path));

    let (max_major, max_minor) = ctx.selection.min_native_linking_glibc;
    let req = ExecuteRequest {
        protocol_version: PROTOCOL_VERSION,
        rustc_release: recipe.rustc_release.clone(),
        rustc_commit_hash: recipe.rustc_commit_hash.clone(),
        rustc_commit_date: recipe.rustc_commit_date.clone(),
        host_triple: worker_host_triple.clone(),
        target_triple: worker_host_triple.clone(),
        llvm_version: recipe.llvm_version.clone(),
        normalized_args: args,
        normalized_env,
        input_manifest,
        no_cache: false,
        client_glibc: None,
        local_idle_slots: 0,
        rustup_toolchain_hint: None,
        local_speed_score: 0.0,
        inline_inputs: Vec::new(),
        estimated_duration_ms: 0,
        allow_cgu_sharding: false,
        crates_io_hints: Vec::new(),
        omit_output_blobs: true,
        session_id: String::new(),
        prefer_remote_queue: true,
        link_mode: if recipe.is_proc_macro {
            LinkMode::WorkerNativeLibc as i32
        } else {
            LinkMode::None as i32
        },
        min_worker_glibc: nested_min_glibc,
        max_worker_glibc: if recipe.is_proc_macro {
            Some(GlibcVersion {
                major: max_major,
                minor: max_minor,
            })
        } else {
            None
        },
        source_bytes,
        is_workspace_crate: false,
        parallel_frontend_threads: ctx.config.client.parallel_frontend_threads,
        driver_kind: crate::proto::DriverKind::Rustc as i32,
        rustdoc_merge_mode: crate::proto::RustdocMergeMode::RustdocMergeDefault as i32,
        real_ws_manifest_root: String::new(),
        thinlto_mode: 0,
        delta_base_digest: String::new(),
        disable_fast_rmeta: false,
    };

    let outcome = ctx
        .daemon
        .execute_remote_streaming(
            ctx.coordinator_url,
            &req,
            &input_blob_paths,
            &tree_bundle_specs,
            &stub_input_paths,
            ctx.config.client.colocated_worker,
            None,
            None,
            None,
        )
        .await
        .map_err(|e| ShadowNodeErr::Fatal(format!("shadow_execute_remote_error: {e}")))?;

    match outcome {
        RemoteDaemonOutcome::Completed { result, .. } => {
            if result.exit_code != 0 {
                return Err(ShadowNodeErr::Fatal(format!(
                    "shadow_compile_failed_exit_{}",
                    result.exit_code
                )));
            }
            if result.embeds_canonical_src_path || result.embeds_canonical_out_path {
                return Err(ShadowNodeErr::Fatal(
                    "shadow_canonical_path_leak".to_string(),
                ));
            }
            let mut rlib: Option<ShadowArtifactEntry> = None;
            let mut rmeta: Option<ShadowArtifactEntry> = None;
            let mut so: Option<ShadowArtifactEntry> = None;
            for out in &result.outputs {
                let p = Path::new(&out.rel_path);
                let kind = ArtifactKind::from_path(p);
                let Some(filename) = p.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                let entry = ShadowArtifactEntry {
                    filename: filename.to_string(),
                    digest: out.digest.clone(),
                    size_bytes: out.size_bytes,
                    is_executable: out.is_executable,
                    artifact_kind: kind,
                    source_macos_digest: digest.to_string(),
                };
                match kind {
                    ArtifactKind::Rlib if rlib.is_none() => rlib = Some(entry),
                    ArtifactKind::Rmeta if rmeta.is_none() => rmeta = Some(entry),
                    ArtifactKind::So if so.is_none() => so = Some(entry),
                    _ => {}
                }
            }
            if recipe.is_proc_macro {
                if so.is_none() || result.linked_glibc.is_none() {
                    return Err(ShadowNodeErr::Fatal("missing_shadow_so_output".to_string()));
                }
            } else if rlib.is_none() && rmeta.is_none() {
                return Err(ShadowNodeErr::Fatal(
                    "missing_shadow_rlib_or_rmeta_output".to_string(),
                ));
            }
            let linked_glibc = result.linked_glibc.map(|g| (g.major, g.minor));
            let mapping = ShadowMapping {
                version: SHADOW_MAPPING_VERSION,
                worker_host_triple: worker_host_triple.clone(),
                rustc_release: recipe.rustc_release.clone(),
                rustc_commit_hash: recipe.rustc_commit_hash.clone(),
                rlib,
                rmeta,
                so,
                linked_glibc,
                transitive_rlibs: own_transitive_rlibs,
            };
            let _ = ctx
                .dag_store
                .record_shadow_mapping(digest, worker_host_triple, &mapping);
            if mapping.rlib.is_some()
                && let Ok(Some(rlib_pair)) = ctx.dag_store.load_rlib_pair(digest)
            {
                let _ = ctx.dag_store.record_shadow_mapping(
                    &rlib_pair.digest,
                    worker_host_triple,
                    &mapping,
                );
            }
            if (mapping.rmeta.is_some() || mapping.rlib.is_some())
                && let Ok(Some(rmeta_pair)) = ctx.dag_store.load_rmeta_pair(digest)
            {
                let _ = ctx.dag_store.record_shadow_mapping(
                    &rmeta_pair.digest,
                    worker_host_triple,
                    &mapping,
                );
            }
            record_shadow_reverse_index(shadow_digest_to_macos, digest, &mapping);
            resolved.insert(digest.to_string(), mapping.clone());
            Ok(mapping)
        }
        RemoteDaemonOutcome::MissingStubs { missing_stubs, .. } => {
            Err(ShadowNodeErr::MissingStubs(missing_stubs))
        }
        RemoteDaemonOutcome::Fallback { reason, .. } => Err(ShadowNodeErr::Fatal(reason)),
    }
}

fn resolve_shadow_node<'a>(
    ctx: &'a ShadowResolveContext<'a>,
    digest: &'a str,
    require_so: bool,
    depth: usize,
    visiting: &'a mut HashSet<String>,
    resolved: &'a mut HashMap<String, ShadowMapping>,
    shadow_digest_to_macos: &'a mut HashMap<String, Vec<String>>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<ShadowMapping, ShadowNodeErr>> + Send + 'a>>
{
    Box::pin(async move {
        let worker_host_triple = &ctx.selection.worker_host_triple;
        if let Some(m) = resolved.get(digest)
            && is_shadow_mapping_usable(m, ctx, require_so)
        {
            record_shadow_reverse_index(shadow_digest_to_macos, digest, m);
            return Ok(m.clone());
        }
        if let Ok(Some(m)) = ctx.dag_store.load_shadow_mapping(digest, worker_host_triple)
            && is_shadow_mapping_usable(&m, ctx, require_so)
        {
            record_shadow_reverse_index(shadow_digest_to_macos, digest, &m);
            resolved.insert(digest.to_string(), m.clone());
            return Ok(m);
        }

        if depth > 64 {
            return Err(ShadowNodeErr::Fatal(
                "shadow_recursion_depth_exceeded".to_string(),
            ));
        }
        if !visiting.insert(digest.to_string()) {
            return Err(ShadowNodeErr::Fatal("shadow_dependency_cycle".to_string()));
        }

        let res = resolve_shadow_node_inner(
            ctx,
            digest,
            require_so,
            depth,
            visiting,
            resolved,
            shadow_digest_to_macos,
        )
        .await;
        visiting.remove(digest);
        res
    })
}

/// Lazily shadow-compiles all macOS `.dylib` proc-macro dependencies (and their
/// transitive Linux host dependencies) bottom-up on a Linux worker, returning
/// `macos_digest -> (shadow_so_entry, linked_glibc)`.
pub async fn resolve_shadow_proc_macros(
    ctx: &ShadowResolveContext<'_>,
    resolved_deps: &ResolvedDeps,
) -> Result<HashMap<String, (ShadowArtifactEntry, (u32, u32))>, String> {
    let mut unique_dylib_digests = Vec::new();
    let mut seen_dylibs = HashSet::new();
    for f in &resolved_deps.files {
        if is_shadowable_host_dylib_path(&f.canonical_path)
            && seen_dylibs.insert(f.digest.clone())
        {
            unique_dylib_digests.push(f.digest.clone());
        }
    }
    if unique_dylib_digests.is_empty() {
        return Ok(HashMap::new());
    }

    let worker_host_triple = &ctx.selection.worker_host_triple;
    let mut resolved: HashMap<String, ShadowMapping> = HashMap::new();
    let mut shadow_digest_to_macos: HashMap<String, Vec<String>> = HashMap::new();
    let mut substitutions: HashMap<String, (ShadowArtifactEntry, (u32, u32))> = HashMap::new();

    for dylib_digest in unique_dylib_digests {
        if let Ok(Some(reason)) = ctx
            .daemon
            .check_shadow_negative(ctx.coordinator_url, &dylib_digest, worker_host_triple)
            .await
        {
            return Err(reason);
        }

        let lock_path = ctx
            .dag_store
            .shadow_lock_path(&dylib_digest, worker_host_triple)
            .map_err(|e| format!("shadow_lock_path_failed: {e}"))?;
        let _lock = tokio::task::spawn_blocking(move || ShadowFileLock::acquire(&lock_path))
            .await
            .map_err(|e| format!("shadow_lock_join_failed: {e}"))?
            .map_err(|e| format!("shadow_lock_acquire_failed: {e}"))?;

        if let Ok(Some(reason)) = ctx
            .daemon
            .check_shadow_negative(ctx.coordinator_url, &dylib_digest, worker_host_triple)
            .await
        {
            return Err(reason);
        }

        let mut resolved_mapping: Option<ShadowMapping> = None;
        for attempt in 0..=1 {
            let mut visiting = HashSet::new();
            match resolve_shadow_node(
                ctx,
                &dylib_digest,
                true,
                0,
                &mut visiting,
                &mut resolved,
                &mut shadow_digest_to_macos,
            )
            .await
            {
                Ok(mapping) => {
                    resolved_mapping = Some(mapping);
                    break;
                }
                Err(ShadowNodeErr::MissingStubs(missing)) if attempt == 0 => {
                    invalidate_evicted_shadow_mappings(
                        ctx.dag_store,
                        worker_host_triple,
                        &missing,
                        &resolved,
                        &shadow_digest_to_macos,
                    );
                    resolved.clear();
                    shadow_digest_to_macos.clear();
                }
                Err(ShadowNodeErr::MissingStubs(_)) => {
                    let reason = "shadow_missing_stubs_exhausted".to_string();
                    let _ = ctx
                        .daemon
                        .record_shadow_negative(
                            ctx.coordinator_url,
                            &dylib_digest,
                            worker_host_triple,
                            &reason,
                        )
                        .await;
                    return Err(reason);
                }
                Err(ShadowNodeErr::Fatal(reason)) => {
                    let _ = ctx
                        .daemon
                        .record_shadow_negative(
                            ctx.coordinator_url,
                            &dylib_digest,
                            worker_host_triple,
                            &reason,
                        )
                        .await;
                    return Err(reason);
                }
            }
        }

        let mapping =
            resolved_mapping.ok_or_else(|| "shadow_resolution_no_mapping".to_string())?;
        let so = mapping
            .so
            .clone()
            .ok_or_else(|| "missing_shadow_so".to_string())?;
        let linked_glibc = mapping
            .linked_glibc
            .ok_or_else(|| "missing_shadow_linked_glibc".to_string())?;
        substitutions.insert(dylib_digest, (so, linked_glibc));
    }

    for (k, v) in &mut substitutions {
        if let Some(m) = resolved.get(k)
            && let (Some(so), Some(glibc)) = (m.so.clone(), m.linked_glibc)
        {
            *v = (so, glibc);
        }
    }

    Ok(substitutions)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use std::time::Duration;
    use tempfile::TempDir;

    use crate::client::dag::{ArtifactKind, NativeLibKind, NativeLibSpec, ResolvedDepFile};
    use crate::proto::{GlibcVersion, ToolchainInfo};

    fn make_toolchain(
        host_triple: &str,
        target_triples: &[&str],
        rustc_release: &str,
        commit_hash: &str,
        llvm_version: &str,
    ) -> ToolchainInfo {
        ToolchainInfo {
            rustc_release: rustc_release.to_string(),
            commit_hash: commit_hash.to_string(),
            commit_date: "2026-10-01".to_string(),
            host_triple: host_triple.to_string(),
            llvm_version: llvm_version.to_string(),
            target_triples: target_triples.iter().map(|s| (*s).to_string()).collect(),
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
        }
    }

    fn make_worker(
        id: &str,
        max_jobs: u32,
        supports_tree_bundles: bool,
        supports_native_linking: bool,
        glibc: Option<(u32, u32)>,
        toolchains: Vec<ToolchainInfo>,
    ) -> WorkerSummary {
        WorkerSummary {
            worker_id: id.to_string(),
            cpu_cores: max_jobs,
            max_concurrent_jobs: max_jobs,
            active_jobs: 0,
            toolchains,
            glibc_version: glibc.map(|(major, minor)| GlibcVersion { major, minor }),
            speed_score: 1.0,
            auto_install_toolchains: false,
            last_heartbeat_ms_ago: 0,
            rtt_ms: 1.0,
            supports_tree_bundles,
            supports_native_linking,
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
        }
    }

    fn base_recipe(input_rs: &Path, manifest_dir: Option<&Path>, out_dir: Option<&Path>) -> BuildRecipe {
        BuildRecipe {
            version: BUILD_RECIPE_VERSION,
            crate_name: "demo_macro".to_string(),
            is_proc_macro: true,
            host_triple: "aarch64-apple-darwin".to_string(),
            target_triple: "aarch64-apple-darwin".to_string(),
            rustc_release: "1.99.0".to_string(),
            rustc_commit_hash: "abc123".to_string(),
            rustc_commit_date: "2026-10-01".to_string(),
            llvm_version: "22.1".to_string(),
            normalized_args: vec![
                "--crate-name".to_string(),
                "demo_macro".to_string(),
                "--crate-type".to_string(),
                "proc-macro".to_string(),
                "/__shardc__/src/lib.rs".to_string(),
            ],
            input_rs_abs: input_rs.to_path_buf(),
            input_rs_arg_idx: 4,
            input_rs_is_relative: false,
            manifest_dir: manifest_dir.map(Path::to_path_buf),
            cwd: PathBuf::from("/ws"),
            out_dir_env: out_dir.map(Path::to_path_buf),
            normalized_env: Vec::new(),
            direct_externs: Vec::new(),
            cli_native_libs: Vec::new(),
            has_untracked_externs: false,
            has_native_search_dirs: false,
        }
    }

    #[test]
    fn select_shadow_worker_host_prefers_x86_64_requires_self_and_downstream_target_and_computes_min_glibc() {
        let workers = vec![
            // Ineligible: missing self-target
            make_worker(
                "w-no-self",
                8,
                true,
                true,
                Some((2, 31)),
                vec![make_toolchain(
                    "x86_64-unknown-linux-gnu",
                    &["aarch64-apple-darwin"],
                    "1.99.0",
                    "abc123",
                    "22.1",
                )],
            ),
            // Ineligible: missing downstream target
            make_worker(
                "w-no-downstream",
                8,
                true,
                true,
                Some((2, 31)),
                vec![make_toolchain(
                    "x86_64-unknown-linux-gnu",
                    &["x86_64-unknown-linux-gnu"],
                    "1.99.0",
                    "abc123",
                    "22.1",
                )],
            ),
            // Ineligible: supports_native_linking = false
            make_worker(
                "w-no-native",
                8,
                true,
                false,
                Some((2, 28)),
                vec![make_toolchain(
                    "x86_64-unknown-linux-gnu",
                    &["x86_64-unknown-linux-gnu", "aarch64-apple-darwin"],
                    "1.99.0",
                    "abc123",
                    "22.1",
                )],
            ),
            // Eligible aarch64 linux (older glibc, but x86_64 should be preferred)
            make_worker(
                "w-arm-linux",
                8,
                true,
                true,
                Some((2, 31)),
                vec![make_toolchain(
                    "aarch64-unknown-linux-gnu",
                    &["aarch64-unknown-linux-gnu", "aarch64-apple-darwin"],
                    "1.99.0",
                    "abc123",
                    "22.1",
                )],
            ),
            // Eligible x86_64 linux workers with glibc 2.38 and 2.35 -> min is 2.35
            make_worker(
                "w-x86-new",
                8,
                true,
                true,
                Some((2, 38)),
                vec![make_toolchain(
                    "x86_64-unknown-linux-gnu",
                    &["x86_64-unknown-linux-gnu", "aarch64-apple-darwin"],
                    "1.99.0",
                    "abc123",
                    "22.1",
                )],
            ),
            make_worker(
                "w-x86-old",
                8,
                true,
                true,
                Some((2, 35)),
                vec![make_toolchain(
                    "x86_64-unknown-linux-gnu",
                    &["x86_64-unknown-linux-gnu", "aarch64-apple-darwin"],
                    "1.99.0",
                    "abc123",
                    "22.1",
                )],
            ),
        ];

        assert_eq!(
            select_shadow_worker_host(&workers, "1.99.0", "abc123", "22.1", "aarch64-apple-darwin"),
            Some(ShadowHostSelection {
                worker_host_triple: "x86_64-unknown-linux-gnu".to_string(),
                min_native_linking_glibc: (2, 35),
            })
        );

        // Fallback to aarch64-unknown-linux-gnu when only arm workers match.
        let arm_only = vec![workers[3].clone()];
        assert_eq!(
            select_shadow_worker_host(
                &arm_only,
                "1.99.0",
                "abc123",
                "22.1",
                "aarch64-apple-darwin"
            ),
            Some(ShadowHostSelection {
                worker_host_triple: "aarch64-unknown-linux-gnu".to_string(),
                min_native_linking_glibc: (2, 31),
            })
        );

        // Unknown / empty commit hash always returns None.
        assert_eq!(
            select_shadow_worker_host(&workers, "1.99.0", "unknown", "22.1", "aarch64-apple-darwin"),
            None
        );
        assert_eq!(
            select_shadow_worker_host(&workers, "1.99.0", "", "22.1", "aarch64-apple-darwin"),
            None
        );
    }

    #[test]
    fn select_shadow_worker_host_for_link_filters_on_darwin_lld_capability() {
        let mut tc_arm = make_toolchain(
            "aarch64-unknown-linux-gnu",
            &["aarch64-unknown-linux-gnu", "aarch64-apple-darwin"],
            "1.99.0",
            "abc123",
            "22.1",
        );
        tc_arm.supports_darwin_lld_linking = true;
        let tc_x86 = make_toolchain(
            "x86_64-unknown-linux-gnu",
            &["x86_64-unknown-linux-gnu", "aarch64-apple-darwin"],
            "1.99.0",
            "abc123",
            "22.1",
        );
        let workers = vec![
            make_worker("w-x86-no-darwin-lld", 8, true, true, Some((2, 35)), vec![tc_x86.clone()]),
            make_worker("w-arm-darwin-lld", 8, true, true, Some((2, 31)), vec![tc_arm]),
        ];

        assert_eq!(
            select_shadow_worker_host_for_link(
                &workers,
                "1.99.0",
                "abc123",
                "22.1",
                "aarch64-apple-darwin",
                false,
                false,
                false,
                false,
                false,
                false,
            ),
            Some(ShadowHostSelection {
                worker_host_triple: "x86_64-unknown-linux-gnu".to_string(),
                min_native_linking_glibc: (2, 35),
            })
        );
        assert_eq!(
            select_shadow_worker_host_for_link(
                &workers,
                "1.99.0",
                "abc123",
                "22.1",
                "aarch64-apple-darwin",
                true,
                false,
                false,
                false,
                false,
                false,
            ),
            Some(ShadowHostSelection {
                worker_host_triple: "aarch64-unknown-linux-gnu".to_string(),
                min_native_linking_glibc: (2, 31),
            })
        );

        let no_darwin_lld = vec![workers[0].clone()];
        assert_eq!(
            select_shadow_worker_host_for_link(
                &no_darwin_lld,
                "1.99.0",
                "abc123",
                "22.1",
                "aarch64-apple-darwin",
                true,
                false,
                false,
                false,
                false,
                false,
            ),
            None
        );
    }

    #[test]
    fn select_shadow_worker_host_for_link_filters_on_msvc_lld_capability() {
        let mut tc_arm = make_toolchain(
            "aarch64-unknown-linux-gnu",
            &["aarch64-unknown-linux-gnu", "x86_64-pc-windows-msvc"],
            "1.99.0",
            "abc123",
            "22.1",
        );
        tc_arm.supports_msvc_lld_linking = true;
        let tc_x86 = make_toolchain(
            "x86_64-unknown-linux-gnu",
            &["x86_64-unknown-linux-gnu", "x86_64-pc-windows-msvc"],
            "1.99.0",
            "abc123",
            "22.1",
        );
        let workers = vec![
            make_worker("w-x86-no-msvc-lld", 8, true, true, Some((2, 35)), vec![tc_x86]),
            make_worker("w-arm-msvc-lld", 8, true, true, Some((2, 31)), vec![tc_arm]),
        ];

        assert_eq!(
            select_shadow_worker_host_for_link(
                &workers,
                "1.99.0",
                "abc123",
                "22.1",
                "x86_64-pc-windows-msvc",
                false,
                false,
                false,
                false,
                false,
                false,
            ),
            Some(ShadowHostSelection {
                worker_host_triple: "x86_64-unknown-linux-gnu".to_string(),
                min_native_linking_glibc: (2, 35),
            })
        );
        assert_eq!(
            select_shadow_worker_host_for_link(
                &workers,
                "1.99.0",
                "abc123",
                "22.1",
                "x86_64-pc-windows-msvc",
                false,
                true,
                false,
                false,
                false,
                false,
            ),
            Some(ShadowHostSelection {
                worker_host_triple: "aarch64-unknown-linux-gnu".to_string(),
                min_native_linking_glibc: (2, 31),
            })
        );
        assert_eq!(
            select_shadow_worker_host_for_link(
                &[workers[0].clone()],
                "1.99.0",
                "abc123",
                "22.1",
                "x86_64-pc-windows-msvc",
                false,
                true,
                false,
                false,
                false,
                false,
            ),
            None
        );
    }

    #[test]
    fn select_shadow_worker_host_for_link_filters_on_darwin_dsymutil_capability() {
        let mut tc_x86 = make_toolchain(
            "x86_64-unknown-linux-gnu",
            &["x86_64-unknown-linux-gnu", "aarch64-apple-darwin"],
            "1.99.0",
            "abc123",
            "22.1",
        );
        tc_x86.supports_darwin_lld_linking = true;
        let mut tc_arm = make_toolchain(
            "aarch64-unknown-linux-gnu",
            &["aarch64-unknown-linux-gnu", "aarch64-apple-darwin"],
            "1.99.0",
            "abc123",
            "22.1",
        );
        tc_arm.supports_darwin_lld_linking = true;

        let w_no_dsym = make_worker(
            "w-x86-no-dsym",
            8,
            true,
            true,
            Some((2, 35)),
            vec![tc_x86],
        );
        let mut w_with_dsym = make_worker(
            "w-arm-with-dsym",
            8,
            true,
            true,
            Some((2, 31)),
            vec![tc_arm],
        );
        w_with_dsym.supports_darwin_dsymutil = true;
        let workers = vec![w_no_dsym.clone(), w_with_dsym];

        // When require_darwin_dsymutil = false, prefers x86_64.
        assert_eq!(
            select_shadow_worker_host_for_link(
                &workers,
                "1.99.0",
                "abc123",
                "22.1",
                "aarch64-apple-darwin",
                true,
                false,
                false,
                false,
                false,
                false,
            ),
            Some(ShadowHostSelection {
                worker_host_triple: "x86_64-unknown-linux-gnu".to_string(),
                min_native_linking_glibc: (2, 35),
            })
        );

        // When require_darwin_dsymutil = true, skips w-x86-no-dsym and selects w-arm-with-dsym.
        assert_eq!(
            select_shadow_worker_host_for_link(
                &workers,
                "1.99.0",
                "abc123",
                "22.1",
                "aarch64-apple-darwin",
                true,
                false,
                true,
                false,
                false,
                false,
            ),
            Some(ShadowHostSelection {
                worker_host_triple: "aarch64-unknown-linux-gnu".to_string(),
                min_native_linking_glibc: (2, 31),
            })
        );

        // When no worker has supports_darwin_dsymutil = true, returns None.
        assert_eq!(
            select_shadow_worker_host_for_link(
                &[w_no_dsym],
                "1.99.0",
                "abc123",
                "22.1",
                "aarch64-apple-darwin",
                true,
                false,
                true,
                false,
                false,
                false,
            ),
            None
        );
    }

    #[test]
    fn select_shadow_worker_host_filters_by_require_clippy() {
        let tc_x86_no_clippy = make_toolchain(
            "x86_64-unknown-linux-gnu",
            &["x86_64-unknown-linux-gnu", "aarch64-apple-darwin"],
            "1.99.0",
            "abc123",
            "22.1",
        );
        let mut tc_arm_clippy = make_toolchain(
            "aarch64-unknown-linux-gnu",
            &["aarch64-unknown-linux-gnu", "aarch64-apple-darwin"],
            "1.99.0",
            "abc123",
            "22.1",
        );
        tc_arm_clippy.clippy_supported = true;

        let w_no_clippy = make_worker(
            "w-x86-no-clippy",
            8,
            true,
            true,
            Some((2, 35)),
            vec![tc_x86_no_clippy],
        );
        let w_clippy = make_worker(
            "w-arm-clippy",
            8,
            true,
            true,
            Some((2, 31)),
            vec![tc_arm_clippy],
        );
        let workers = vec![w_no_clippy.clone(), w_clippy];

        // When require_clippy = false, prefers x86_64.
        assert_eq!(
            select_shadow_worker_host_for_link(
                &workers,
                "1.99.0",
                "abc123",
                "22.1",
                "aarch64-apple-darwin",
                false,
                false,
                false,
                false,
                false,
                false,
            ),
            Some(ShadowHostSelection {
                worker_host_triple: "x86_64-unknown-linux-gnu".to_string(),
                min_native_linking_glibc: (2, 35),
            })
        );

        // When require_clippy = true, skips w-x86-no-clippy and selects w-arm-clippy.
        assert_eq!(
            select_shadow_worker_host_for_link(
                &workers,
                "1.99.0",
                "abc123",
                "22.1",
                "aarch64-apple-darwin",
                false,
                false,
                false,
                false,
                true,
                false,
            ),
            Some(ShadowHostSelection {
                worker_host_triple: "aarch64-unknown-linux-gnu".to_string(),
                min_native_linking_glibc: (2, 31),
            })
        );

        // When no toolchain supports clippy, returns None.
        assert_eq!(
            select_shadow_worker_host_for_link(
                &[w_no_clippy],
                "1.99.0",
                "abc123",
                "22.1",
                "aarch64-apple-darwin",
                false,
                false,
                false,
                false,
                true,
                false,
            ),
            None
        );
    }

    #[test]
    fn select_shadow_worker_host_filters_by_require_rustdoc() {
        let tc_x86_no_rustdoc = make_toolchain(
            "x86_64-unknown-linux-gnu",
            &["x86_64-unknown-linux-gnu", "aarch64-apple-darwin"],
            "1.99.0",
            "abc123",
            "22.1",
        );
        let mut tc_arm_rustdoc = make_toolchain(
            "aarch64-unknown-linux-gnu",
            &["aarch64-unknown-linux-gnu", "aarch64-apple-darwin"],
            "1.99.0",
            "abc123",
            "22.1",
        );
        tc_arm_rustdoc.rustdoc_supported = true;

        let w_no_rustdoc = make_worker(
            "w-x86-no-rustdoc",
            8,
            true,
            true,
            Some((2, 35)),
            vec![tc_x86_no_rustdoc],
        );
        let w_rustdoc = make_worker(
            "w-arm-rustdoc",
            8,
            true,
            true,
            Some((2, 31)),
            vec![tc_arm_rustdoc],
        );
        let workers = vec![w_no_rustdoc.clone(), w_rustdoc];

        // When require_rustdoc = false, prefers x86_64.
        assert_eq!(
            select_shadow_worker_host_for_link(
                &workers,
                "1.99.0",
                "abc123",
                "22.1",
                "aarch64-apple-darwin",
                false,
                false,
                false,
                false,
                false,
                false,
            ),
            Some(ShadowHostSelection {
                worker_host_triple: "x86_64-unknown-linux-gnu".to_string(),
                min_native_linking_glibc: (2, 35),
            })
        );

        // When require_rustdoc = true, skips w-x86-no-rustdoc and selects w-arm-rustdoc.
        assert_eq!(
            select_shadow_worker_host_for_link(
                &workers,
                "1.99.0",
                "abc123",
                "22.1",
                "aarch64-apple-darwin",
                false,
                false,
                false,
                false,
                false,
                true,
            ),
            Some(ShadowHostSelection {
                worker_host_triple: "aarch64-unknown-linux-gnu".to_string(),
                min_native_linking_glibc: (2, 31),
            })
        );

        // When no toolchain supports rustdoc, returns None.
        assert_eq!(
            select_shadow_worker_host_for_link(
                &[w_no_rustdoc],
                "1.99.0",
                "abc123",
                "22.1",
                "aarch64-apple-darwin",
                false,
                false,
                false,
                false,
                false,
                true,
            ),
            None
        );
    }

    #[test]
    fn select_shadow_worker_host_for_link_filters_on_self_contained_linking() {
        let tc_x86 = make_toolchain(
            "x86_64-unknown-linux-gnu",
            &["x86_64-unknown-linux-gnu", "wasm32-unknown-unknown"],
            "1.99.0",
            "abc123",
            "22.1",
        );
        let tc_arm = make_toolchain(
            "aarch64-unknown-linux-gnu",
            &["aarch64-unknown-linux-gnu", "wasm32-unknown-unknown"],
            "1.99.0",
            "abc123",
            "22.1",
        );

        let w_x86_no_sc = make_worker(
            "w-x86-no-self-contained",
            8,
            true,
            true,
            Some((2, 35)),
            vec![tc_x86],
        );
        let mut w_arm_sc = make_worker(
            "w-arm-self-contained",
            8,
            true,
            true,
            Some((2, 31)),
            vec![tc_arm],
        );
        w_arm_sc.supports_self_contained_linking = true;
        let workers = vec![w_x86_no_sc.clone(), w_arm_sc];

        assert_eq!(
            select_shadow_worker_host_for_link(
                &workers,
                "1.99.0",
                "abc123",
                "22.1",
                "wasm32-unknown-unknown",
                false,
                false,
                false,
                false,
                false,
                false,
            ),
            Some(ShadowHostSelection {
                worker_host_triple: "x86_64-unknown-linux-gnu".to_string(),
                min_native_linking_glibc: (2, 35),
            })
        );

        assert_eq!(
            select_shadow_worker_host_for_link(
                &workers,
                "1.99.0",
                "abc123",
                "22.1",
                "wasm32-unknown-unknown",
                false,
                false,
                false,
                true,
                false,
                false,
            ),
            Some(ShadowHostSelection {
                worker_host_triple: "aarch64-unknown-linux-gnu".to_string(),
                min_native_linking_glibc: (2, 31),
            })
        );

        assert_eq!(
            select_shadow_worker_host_for_link(
                &[w_x86_no_sc],
                "1.99.0",
                "abc123",
                "22.1",
                "wasm32-unknown-unknown",
                false,
                false,
                false,
                true,
                false,
                false,
            ),
            None
        );
    }

    #[test]
    fn check_recipe_shadow_eligibility_accepts_bios_and_check_cfg_and_rejects_darwin_cfg_link_arg_native_libs() {
        let tmp = TempDir::new().unwrap();
        let mdir = tmp.path().join("crate");
        let odir = tmp.path().join("out");
        fs::create_dir_all(mdir.join("src")).unwrap();
        fs::create_dir_all(&odir).unwrap();
        let lib_rs = mdir.join("src/lib.rs");
        fs::write(&lib_rs, "pub fn ok() {}").unwrap();

        // Accepts feature="bios", "scenarios", "various" and --check-cfg mentioning macos/darwin.
        let mut ok_recipe = base_recipe(&lib_rs, Some(&mdir), Some(&odir));
        ok_recipe.normalized_args.extend([
            "--cfg".to_string(),
            r#"feature="bios""#.to_string(),
            "--cfg=feature=\"scenarios\"".to_string(),
            "--cfg=feature=\"various\"".to_string(),
            "--check-cfg".to_string(),
            r#"cfg(target_os, values("macos", "darwin", "ios"))"#.to_string(),
            "--check-cfg=cfg(apple)".to_string(),
        ]);
        assert_eq!(check_recipe_shadow_eligibility(&ok_recipe), Ok(()));

        // Rejects darwin tokens in --cfg and --cfg=.
        for bad_cfg in [
            vec!["--cfg".to_string(), r#"target_os="macos""#.to_string()],
            vec![r#"--cfg=target_vendor="apple""#.to_string()],
            vec!["--cfg".to_string(), "darwin".to_string()],
            vec!["--cfg=ios".to_string()],
            vec!["--cfg".to_string(), "objc".to_string()],
            vec!["--cfg=cocoa".to_string()],
            vec!["--cfg".to_string(), "framework".to_string()],
        ] {
            let mut r = ok_recipe.clone();
            r.normalized_args.extend(bad_cfg);
            assert_eq!(
                check_recipe_shadow_eligibility(&r),
                Err("darwin_specific_cfg_or_link_arg")
            );
        }

        // Rejects all link-arg / target-cpu / target-feature / -l spellings.
        for bad_link in [
            vec!["-C".to_string(), "link-arg=-Wl,-dead_strip".to_string()],
            vec!["-C".to_string(), "link_args=-framework Cocoa".to_string()],
            vec!["-Clink-arg=-foo".to_string()],
            vec!["-Clink_args=-bar".to_string()],
            vec!["--codegen".to_string(), "link-args=-baz".to_string()],
            vec!["--codegen=link_arg=-qux".to_string()],
            vec!["-C".to_string(), "target-cpu=apple-m1".to_string()],
            vec!["-Ctarget-feature=+neon".to_string()],
            vec!["--codegen".to_string(), "target_cpu=apple-m1".to_string()],
            vec!["--codegen=target_feature=+neon".to_string()],
            vec!["-l".to_string(), "framework=Security".to_string()],
            vec!["-lssl".to_string()],
        ] {
            let mut r = ok_recipe.clone();
            r.normalized_args.extend(bad_link);
            assert_eq!(
                check_recipe_shadow_eligibility(&r),
                Err("darwin_specific_cfg_or_link_arg")
            );
        }

        // Rejects native libs, untracked externs, native search dirs, version mismatch, missing paths.
        let mut r = ok_recipe.clone();
        r.cli_native_libs.push(NativeLibSpec {
            kind: NativeLibKind::Dylib,
            name: "z".to_string(),
            verbatim: false,
            bundle: false,
        });
        assert_eq!(check_recipe_shadow_eligibility(&r), Err("native_libs"));

        let mut r = ok_recipe.clone();
        r.has_untracked_externs = true;
        assert_eq!(check_recipe_shadow_eligibility(&r), Err("untracked_externs"));

        let mut r = ok_recipe.clone();
        r.has_native_search_dirs = true;
        assert_eq!(
            check_recipe_shadow_eligibility(&r),
            Err("native_search_dirs")
        );

        let mut r = ok_recipe.clone();
        r.version = BUILD_RECIPE_VERSION + 1;
        assert_eq!(
            check_recipe_shadow_eligibility(&r),
            Err("unsupported_recipe_version")
        );

        let mut r = ok_recipe.clone();
        r.input_rs_abs = tmp.path().join("missing.rs");
        assert_eq!(
            check_recipe_shadow_eligibility(&r),
            Err("missing_local_source")
        );

        let mut r = ok_recipe;
        r.out_dir_env = Some(tmp.path().join("missing_out"));
        assert_eq!(
            check_recipe_shadow_eligibility(&r),
            Err("missing_local_out_dir")
        );
    }

    #[test]
    fn normalize_shadow_split_debuginfo_in_place_handles_all_spellings_without_shifting_indices() {
        let mut args = vec![
            "--crate-name".to_string(),
            "pm".to_string(),
            "-C".to_string(),
            "split-debuginfo=unpacked".to_string(),
            "-Csplit-debuginfo=packed".to_string(),
            "--codegen".to_string(),
            "split_debuginfo=unpacked".to_string(),
            "--codegen=split-debuginfo=packed".to_string(),
            "-Csplit_debuginfo=unpacked".to_string(),
            "--codegen=split_debuginfo=unpacked".to_string(),
            "/__shardc__/src/lib.rs".to_string(),
        ];
        let orig_len = args.len();

        normalize_shadow_split_debuginfo_in_place(&mut args);

        assert_eq!(args.len(), orig_len);
        assert_eq!(
            args,
            vec![
                "--crate-name",
                "pm",
                "-C",
                "split-debuginfo=off",
                "-Csplit-debuginfo=off",
                "--codegen",
                "split-debuginfo=off",
                "--codegen=split-debuginfo=off",
                "-Csplit-debuginfo=off",
                "--codegen=split-debuginfo=off",
                "/__shardc__/src/lib.rs",
            ]
        );
    }

    #[test]
    fn apply_shadow_substitutions_rewrites_canonical_prefix_externs_sets_glibc_and_preserves_macos_digest() {
        let macos_pm_digest = blake3::hash(b"macos-pm-dylib").to_hex().to_string();
        let shadow_so_digest = blake3::hash(b"linux-pm-so").to_hex().to_string();
        let rlib_digest = blake3::hash(b"normal-rlib").to_hex().to_string();

        let dylib_local = PathBuf::from("/ws/target/debug/deps/libmy_macro-111.dylib");
        let rlib_local = PathBuf::from("/ws/target/debug/deps/libdep-222.rlib");

        let mut direct_extern_canonical = HashMap::new();
        direct_extern_canonical.insert(
            dylib_local.clone(),
            format!("{CANONICAL_PREFIX}/deps/0/libmy_macro-111.dylib"),
        );
        direct_extern_canonical.insert(
            rlib_local.clone(),
            format!("{CANONICAL_PREFIX}/deps/0/libdep-222.rlib"),
        );

        let mut resolved_deps = ResolvedDeps {
            files: vec![
                ResolvedDepFile {
                    local_path: dylib_local.clone(),
                    canonical_path: "deps/0/libmy_macro-111.dylib".to_string(),
                    digest: macos_pm_digest.clone(),
                    size_bytes: 1000,
                    is_executable: true,
                    is_so: false,
                    is_stub: false,
                    linked_glibc: None,
                },
                ResolvedDepFile {
                    local_path: rlib_local.clone(),
                    canonical_path: "deps/0/libdep-222.rlib".to_string(),
                    digest: rlib_digest.clone(),
                    size_bytes: 2000,
                    is_executable: false,
                    is_so: false,
                    is_stub: false,
                    linked_glibc: None,
                },
            ],
            direct_dep_entries: Vec::new(),
            direct_extern_canonical,
            extra_dep_dirs: Vec::new(),
            has_so_inputs: false,
            has_dylib_inputs: true,
            stub_bytes_to_hydrate: 0,
            native_libs: Vec::new(),
            has_shadow_tainted_inputs: false,
        };

        // Missing substitution returns Err and leaves resolved_deps intact.
        let empty_subs = HashMap::new();
        assert_eq!(
            apply_shadow_substitutions_to_resolved_deps(&mut resolved_deps, &empty_subs),
            Err("missing_shadow_mapping")
        );
        assert!(resolved_deps.has_dylib_inputs);

        let mut subs = HashMap::new();
        subs.insert(
            macos_pm_digest.clone(),
            (
                ShadowArtifactEntry {
                    filename: "libmy_macro-111.so".to_string(),
                    digest: shadow_so_digest.clone(),
                    size_bytes: 4096,
                    is_executable: true,
                    artifact_kind: ArtifactKind::So,
                    source_macos_digest: macos_pm_digest.clone(),
                },
                (2, 35),
            ),
        );

        let entries = apply_shadow_substitutions_to_resolved_deps(&mut resolved_deps, &subs)
            .expect("substitution should succeed");

        assert_eq!(
            entries,
            vec![ShadowSubstitutionEntry {
                macos_digest: macos_pm_digest,
                shadow_so_digest: shadow_so_digest.clone(),
                local_path: dylib_local.clone(),
            }]
        );
        assert!(!resolved_deps.has_dylib_inputs);
        assert!(resolved_deps.has_so_inputs);
        assert_eq!(
            resolved_deps
                .direct_extern_canonical
                .get(&dylib_local)
                .map(String::as_str),
            Some(format!("{CANONICAL_PREFIX}/deps/0/libmy_macro-111.so").as_str())
        );
        assert_eq!(
            resolved_deps
                .direct_extern_canonical
                .get(&rlib_local)
                .map(String::as_str),
            Some(format!("{CANONICAL_PREFIX}/deps/0/libdep-222.rlib").as_str())
        );

        let pm = &resolved_deps.files[0];
        assert_eq!(pm.canonical_path, "deps/0/libmy_macro-111.so");
        assert_eq!(pm.digest, shadow_so_digest);
        assert_eq!(pm.size_bytes, 4096);
        assert!(pm.is_executable);
        assert!(pm.is_so);
        assert!(pm.is_stub);
        assert_eq!(pm.linked_glibc, Some((2, 35)));

        let rlib = &resolved_deps.files[1];
        assert_eq!(rlib.digest, rlib_digest);
        assert!(!rlib.is_so);
    }

    #[test]
    fn shadow_file_lock_serializes_concurrent_threads() {
        let tmp = TempDir::new().unwrap();
        let lock_path = tmp.path().join("sub/dir/test.lock");

        let active = Arc::new(AtomicUsize::new(0));
        let max_active = Arc::new(AtomicUsize::new(0));
        let completed = Arc::new(AtomicUsize::new(0));

        let mut handles = Vec::new();
        for _ in 0..4 {
            let p = lock_path.clone();
            let active = Arc::clone(&active);
            let max_active = Arc::clone(&max_active);
            let completed = Arc::clone(&completed);
            handles.push(std::thread::spawn(move || {
                for _ in 0..3 {
                    let _guard = ShadowFileLock::acquire(&p).unwrap();
                    let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
                    max_active.fetch_max(cur, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(10));
                    active.fetch_sub(1, Ordering::SeqCst);
                    completed.fetch_add(1, Ordering::SeqCst);
                }
            }));
        }

        for h in handles {
            h.join().unwrap();
        }

        assert_eq!(completed.load(Ordering::SeqCst), 12);
        assert_eq!(max_active.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn shadow_node_rewrites_nested_proc_macro_args_split_debuginfo_and_glibc_bounds() {
        use std::sync::Mutex;
        use tokio::net::TcpListener;
        use tokio::sync::{mpsc, oneshot};
        use tonic::transport::Server;

        use crate::client::daemon::run_daemon_with_shutdown;
        use crate::proto::cas_service_server::{CasService, CasServiceServer};
        use crate::proto::execution_service_server::{ExecutionService, ExecutionServiceServer};
        use crate::proto::{
            ActionResult, BatchDownloadBlobEvent, BatchDownloadBlobsRequest,
            BatchUploadBlobsResponse, BlobChunk, ClusterStatus, DownloadBlobRequest, ExecuteEvent,
            ExecuteShardsEvent, ExecuteShardsRequest, FindMissingBlobsRequest,
            FindMissingBlobsResponse, GetActionResultRequest, GetActionResultResponse,
            GetClusterStatusRequest, OutputFile, PrepareActionRequest, PrepareActionResponse,
            PutCObjectResultRequest, PutCObjectResultResponse, ReleaseSessionLeaseRequest,
            ReleaseSessionLeaseResponse, RenewSessionLeaseRequest, RenewSessionLeaseResponse,
            UploadBlobLiveAck, UploadBlobResponse, execute_event,
        };

        #[derive(Clone)]
        struct MockCas;

        #[tonic::async_trait]
        impl CasService for MockCas {
            type UploadBlobLiveStream =
                tokio_stream::wrappers::ReceiverStream<Result<UploadBlobLiveAck, tonic::Status>>;
            type DownloadBlobStream =
                tokio_stream::wrappers::ReceiverStream<Result<BlobChunk, tonic::Status>>;
            type BatchDownloadBlobsStream =
                tokio_stream::wrappers::ReceiverStream<Result<BatchDownloadBlobEvent, tonic::Status>>;

            async fn find_missing_blobs(
                &self,
                _req: tonic::Request<FindMissingBlobsRequest>,
            ) -> Result<tonic::Response<FindMissingBlobsResponse>, tonic::Status> {
                Ok(tonic::Response::new(FindMissingBlobsResponse {
                    missing_digests: Vec::new(),
                }))
            }

            async fn upload_blob(
                &self,
                _req: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<UploadBlobResponse>, tonic::Status> {
                Ok(tonic::Response::new(UploadBlobResponse {
                    digest: String::new(),
                    committed_bytes: 0,
                }))
            }

            async fn upload_blob_live(
                &self,
                _req: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<Self::UploadBlobLiveStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn download_blob(
                &self,
                _req: tonic::Request<DownloadBlobRequest>,
            ) -> Result<tonic::Response<Self::DownloadBlobStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn batch_upload_blobs(
                &self,
                _req: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<BatchUploadBlobsResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn batch_download_blobs(
                &self,
                _req: tonic::Request<BatchDownloadBlobsRequest>,
            ) -> Result<tonic::Response<Self::BatchDownloadBlobsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn renew_session_lease(
                &self,
                _req: tonic::Request<RenewSessionLeaseRequest>,
            ) -> Result<tonic::Response<RenewSessionLeaseResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn release_session_lease(
                &self,
                _req: tonic::Request<ReleaseSessionLeaseRequest>,
            ) -> Result<tonic::Response<ReleaseSessionLeaseResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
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

        #[derive(Clone)]
        struct MockExec {
            recorded: Arc<Mutex<Vec<ExecuteRequest>>>,
            inner_so_digest: String,
            outer_so_digest: String,
            dep_rlib_digest: String,
            mid_rlib_digest: String,
        }

        #[tonic::async_trait]
        impl ExecutionService for MockExec {
            type ExecuteStream =
                tokio_stream::wrappers::ReceiverStream<Result<ExecuteEvent, tonic::Status>>;
            type ExecuteShardsStream =
                tokio_stream::wrappers::ReceiverStream<Result<ExecuteShardsEvent, tonic::Status>>;

            async fn execute(
                &self,
                req: tonic::Request<ExecuteRequest>,
            ) -> Result<tonic::Response<Self::ExecuteStream>, tonic::Status> {
                let req = req.into_inner();
                let crate_name = req
                    .normalized_args
                    .windows(2)
                    .find(|w| w[0] == "--crate-name")
                    .map(|w| w[1].clone())
                    .unwrap_or_default();
                self.recorded.lock().unwrap().push(req);

                let (outputs, linked_glibc) = match crate_name.as_str() {
                    "dep_lib" => (
                        vec![OutputFile {
                            rel_path: "libdep_lib-111.rlib".to_string(),
                            digest: self.dep_rlib_digest.clone(),
                            size_bytes: 128,
                            is_executable: false,
                        }],
                        None,
                    ),
                    "mid_lib" => (
                        vec![OutputFile {
                            rel_path: "libmid_lib-222.rlib".to_string(),
                            digest: self.mid_rlib_digest.clone(),
                            size_bytes: 256,
                            is_executable: false,
                        }],
                        None,
                    ),
                    "inner_macro" => (
                        vec![OutputFile {
                            rel_path: "libinner_macro-333.so".to_string(),
                            digest: self.inner_so_digest.clone(),
                            size_bytes: 512,
                            is_executable: true,
                        }],
                        Some(GlibcVersion {
                            major: 2,
                            minor: 36,
                        }),
                    ),
                    "outer_macro" => (
                        vec![OutputFile {
                            rel_path: "libouter_macro-444.so".to_string(),
                            digest: self.outer_so_digest.clone(),
                            size_bytes: 1024,
                            is_executable: true,
                        }],
                        Some(GlibcVersion {
                            major: 2,
                            minor: 35,
                        }),
                    ),
                    other => panic!("unexpected crate_name: {other}"),
                };

                let (tx, rx) = mpsc::channel(4);
                tokio::spawn(async move {
                    let _ = tx
                        .send(Ok(ExecuteEvent {
                            event: Some(execute_event::Event::Completed(ActionResult {
                                exit_code: 0,
                                stdout: Vec::new(),
                                stderr: Vec::new(),
                                outputs,
                                linked_glibc,
                                orig_compile_ms: 5,
                                orig_worker_speed_score: 1.0,
                                embeds_canonical_src_path: false,
                                embeds_canonical_out_path: false,
                            })),
                            inline_blobs: Vec::new(),
                            slow_spillover: false,
                            remote_duration_ms: 1,
                            is_sharded: false,
                            was_sharded: false,
                            executed_speed_score: 1.0,
                            direct_blob_hints: Vec::new(),
                            matched_action_key: None,
                            dtlto_telemetry: None,
                            binary_delta: None,
                            assigned_parallel_frontend_threads: 0,
                            assigned_cpu_slots: 0,
                            fast_rmeta_mismatch: false,
                        }))
                        .await;
                });
                Ok(tonic::Response::new(
                    tokio_stream::wrappers::ReceiverStream::new(rx),
                ))
            }

            async fn execute_shards(
                &self,
                _req: tonic::Request<ExecuteShardsRequest>,
            ) -> Result<tonic::Response<Self::ExecuteShardsStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn get_cluster_status(
                &self,
                _req: tonic::Request<GetClusterStatusRequest>,
            ) -> Result<tonic::Response<ClusterStatus>, tonic::Status> {
                Ok(tonic::Response::new(ClusterStatus::default()))
            }

            async fn get_action_result(
                &self,
                _req: tonic::Request<GetActionResultRequest>,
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
                _request: tonic::Request<PrepareActionRequest>,
            ) -> Result<tonic::Response<PrepareActionResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("PrepareAction not implemented"))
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
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn put_c_object_result(
                &self,
                _request: tonic::Request<PutCObjectResultRequest>,
            ) -> Result<tonic::Response<PutCObjectResultResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn execute_c(
                &self,
                _request: tonic::Request<crate::proto::ExecuteCRequest>,
            ) -> Result<tonic::Response<crate::proto::ExecuteCResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }
        }

        let tmp = TempDir::new().unwrap();
        let data_dir = tmp.path().join("data");
        let ws_dir = tmp.path().join("ws");
        let out_dir = tmp.path().join("out_outer");
        fs::create_dir_all(&out_dir).unwrap();
        fs::write(out_dir.join("gen.rs"), "pub const GEN: u32 = 1;").unwrap();

        let make_crate_src = |name: &str| {
            let mdir = ws_dir.join(name);
            fs::create_dir_all(mdir.join("src")).unwrap();
            let lib_rs = mdir.join("src/lib.rs");
            fs::write(&lib_rs, format!("// {name}\n")).unwrap();
            (mdir, lib_rs)
        };
        let (dep_mdir, dep_rs) = make_crate_src("dep_lib");
        let (mid_mdir, mid_rs) = make_crate_src("mid_lib");
        let (inner_mdir, inner_rs) = make_crate_src("inner_macro");
        let (outer_mdir, outer_rs) = make_crate_src("outer_macro");

        let dep_macos = blake3::hash(b"macos-dep").to_hex().to_string();
        let mid_macos = blake3::hash(b"macos-mid").to_hex().to_string();
        let inner_macos = blake3::hash(b"macos-inner").to_hex().to_string();
        let outer_macos = blake3::hash(b"macos-outer").to_hex().to_string();

        let config = Config {
            data_dir: Some(data_dir),
            ..Default::default()
        };
        let dag_store = DagStore::new(config.client_dag_dir());

        let dep_recipe = BuildRecipe {
            version: BUILD_RECIPE_VERSION,
            crate_name: "dep_lib".to_string(),
            is_proc_macro: false,
            host_triple: "aarch64-apple-darwin".to_string(),
            target_triple: "aarch64-apple-darwin".to_string(),
            rustc_release: "1.99.0".to_string(),
            rustc_commit_hash: "abc123".to_string(),
            rustc_commit_date: "2026-10-01".to_string(),
            llvm_version: "22.1".to_string(),
            normalized_args: vec![
                "--crate-name".to_string(),
                "dep_lib".to_string(),
                "--crate-type".to_string(),
                "lib".to_string(),
                dep_rs.to_string_lossy().into_owned(),
            ],
            input_rs_abs: dep_rs,
            input_rs_arg_idx: 4,
            input_rs_is_relative: true,
            manifest_dir: Some(dep_mdir),
            cwd: ws_dir.clone(),
            out_dir_env: None,
            normalized_env: vec![
                ("CARGO_CFG_TARGET_OS".to_string(), "macos".to_string()),
                ("CARGO_CFG_MACOS".to_string(), String::new()),
            ],
            direct_externs: Vec::new(),
            cli_native_libs: Vec::new(),
            has_untracked_externs: false,
            has_native_search_dirs: false,
        };
        dag_store.record_build_recipe(&dep_macos, &dep_recipe).unwrap();

        let mid_recipe = BuildRecipe {
            crate_name: "mid_lib".to_string(),
            normalized_args: vec![
                "--crate-name".to_string(),
                "mid_lib".to_string(),
                "--crate-type".to_string(),
                "lib".to_string(),
                "--extern".to_string(),
                "dep_lib=/__shardc__/deps/0/libdep_lib-111.rlib".to_string(),
                mid_rs.to_string_lossy().into_owned(),
            ],
            input_rs_abs: mid_rs,
            input_rs_arg_idx: 6,
            manifest_dir: Some(mid_mdir),
            direct_externs: vec![RecipeExtern {
                arg_idx: 5,
                attached_eq: false,
                prefix_with_eq: "dep_lib=".to_string(),
                filename: "libdep_lib-111.rlib".to_string(),
                digest: dep_macos.clone(),
                artifact_kind: ArtifactKind::Rlib,
            }],
            ..dep_recipe.clone()
        };
        dag_store.record_build_recipe(&mid_macos, &mid_recipe).unwrap();

        let inner_recipe = BuildRecipe {
            crate_name: "inner_macro".to_string(),
            is_proc_macro: true,
            normalized_args: vec![
                "--crate-name".to_string(),
                "inner_macro".to_string(),
                "--crate-type".to_string(),
                "proc-macro".to_string(),
                "--extern=dep_lib=/__shardc__/deps/0/libdep_lib-111.rlib".to_string(),
                inner_rs.to_string_lossy().into_owned(),
            ],
            input_rs_abs: inner_rs,
            input_rs_arg_idx: 5,
            manifest_dir: Some(inner_mdir),
            direct_externs: vec![RecipeExtern {
                arg_idx: 4,
                attached_eq: true,
                prefix_with_eq: "dep_lib=".to_string(),
                filename: "libdep_lib-111.rlib".to_string(),
                digest: dep_macos.clone(),
                artifact_kind: ArtifactKind::Rlib,
            }],
            ..dep_recipe.clone()
        };
        dag_store.record_build_recipe(&inner_macos, &inner_recipe).unwrap();

        let outer_recipe = BuildRecipe {
            crate_name: "outer_macro".to_string(),
            is_proc_macro: true,
            normalized_args: vec![
                "--crate-name".to_string(),
                "outer_macro".to_string(),
                "--crate-type".to_string(),
                "proc-macro".to_string(),
                "-C".to_string(),
                "split-debuginfo=unpacked".to_string(),
                "--extern".to_string(),
                "mid_lib=/__shardc__/deps/0/libmid_lib-222.rlib".to_string(),
                "--extern".to_string(),
                "inner_macro=/__shardc__/deps/0/libinner_macro-333.dylib".to_string(),
                "--extern".to_string(),
                "dep_lib=/__shardc__/deps/0/libdep_lib-111.rlib".to_string(),
                outer_rs.to_string_lossy().into_owned(),
            ],
            input_rs_abs: outer_rs,
            input_rs_arg_idx: 12,
            manifest_dir: Some(outer_mdir),
            out_dir_env: Some(out_dir),
            direct_externs: vec![
                RecipeExtern {
                    arg_idx: 7,
                    attached_eq: false,
                    prefix_with_eq: "mid_lib=".to_string(),
                    filename: "libmid_lib-222.rlib".to_string(),
                    digest: mid_macos.clone(),
                    artifact_kind: ArtifactKind::Rlib,
                },
                RecipeExtern {
                    arg_idx: 9,
                    attached_eq: false,
                    prefix_with_eq: "inner_macro=".to_string(),
                    filename: "libinner_macro-333.dylib".to_string(),
                    digest: inner_macos.clone(),
                    artifact_kind: ArtifactKind::Dylib,
                },
                RecipeExtern {
                    arg_idx: 11,
                    attached_eq: false,
                    prefix_with_eq: "dep_lib=".to_string(),
                    filename: "libdep_lib-111.rlib".to_string(),
                    digest: dep_macos.clone(),
                    artifact_kind: ArtifactKind::Rlib,
                },
            ],
            ..dep_recipe
        };
        dag_store.record_build_recipe(&outer_macos, &outer_recipe).unwrap();

        let recorded = Arc::new(Mutex::new(Vec::new()));
        let dep_rlib_digest = blake3::hash(b"linux-dep-rlib").to_hex().to_string();
        let mid_rlib_digest = blake3::hash(b"linux-mid-rlib").to_hex().to_string();
        let inner_so_digest = blake3::hash(b"linux-inner-so").to_hex().to_string();
        let outer_so_digest = blake3::hash(b"linux-outer-so").to_hex().to_string();

        let mock_exec = MockExec {
            recorded: Arc::clone(&recorded),
            inner_so_digest: inner_so_digest.clone(),
            outer_so_digest: outer_so_digest.clone(),
            dep_rlib_digest: dep_rlib_digest.clone(),
            mid_rlib_digest: mid_rlib_digest.clone(),
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let coord_url = format!("http://{}", listener.local_addr().unwrap());
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        let server_task = tokio::spawn(async move {
            Server::builder()
                .add_service(CasServiceServer::new(MockCas))
                .add_service(ExecutionServiceServer::new(mock_exec))
                .serve_with_incoming(incoming)
                .await
                .unwrap();
        });

        let sock_path = tmp.path().join("daemon.sock");
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let daemon_cfg = config.clone();
        let daemon_sock = sock_path.clone();
        let daemon_task = tokio::spawn(async move {
            run_daemon_with_shutdown(
                &daemon_cfg,
                daemon_sock,
                Duration::from_secs(30),
                shutdown_rx,
            )
            .await
            .unwrap();
        });
        for _ in 0..100 {
            if sock_path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let daemon = DaemonClient::for_socket(&sock_path);

        let selection = ShadowHostSelection {
            worker_host_triple: "x86_64-unknown-linux-gnu".to_string(),
            min_native_linking_glibc: (2, 38),
        };
        let ctx = ShadowResolveContext {
            config: &config,
            daemon: &daemon,
            dag_store: &dag_store,
            coordinator_url: &coord_url,
            selection: &selection,
            rustc_release: "1.99.0",
            rustc_commit_hash: "abc123",
        };
        let resolved_deps = ResolvedDeps {
            files: vec![ResolvedDepFile {
                local_path: ws_dir.join("target/debug/deps/libouter_macro-444.dylib"),
                canonical_path: "deps/0/libouter_macro-444.dylib".to_string(),
                digest: outer_macos.clone(),
                size_bytes: 2048,
                is_executable: true,
                is_so: false,
                is_stub: false,
                linked_glibc: None,
            }],
            direct_dep_entries: Vec::new(),
            direct_extern_canonical: HashMap::new(),
            extra_dep_dirs: Vec::new(),
            has_so_inputs: false,
            has_dylib_inputs: true,
            stub_bytes_to_hydrate: 0,
            native_libs: Vec::new(),
            has_shadow_tainted_inputs: false,
        };

        let subs = resolve_shadow_proc_macros(&ctx, &resolved_deps)
            .await
            .expect("shadow proc-macro resolution should succeed");
        let (outer_entry, outer_glibc) = subs.get(&outer_macos).unwrap();
        assert_eq!(outer_entry.digest, outer_so_digest);
        assert_eq!(outer_entry.filename, "libouter_macro-444.so");
        assert_eq!(*outer_glibc, (2, 35));

        {
            let execs = recorded.lock().unwrap();
            // dep_lib compiled once (diamond memoized across mid_lib, inner_macro, outer_macro)
            assert_eq!(execs.len(), 4);
            let outer_req = execs.last().unwrap();
            assert_eq!(outer_req.host_triple, "x86_64-unknown-linux-gnu");
            assert_eq!(outer_req.target_triple, "x86_64-unknown-linux-gnu");
            assert_eq!(outer_req.link_mode, LinkMode::WorkerNativeLibc as i32);
            assert!(outer_req.omit_output_blobs);
            assert!(outer_req.prefer_remote_queue);
            assert!(!outer_req.allow_cgu_sharding);
            assert!(!outer_req.no_cache);
            assert_eq!(
                outer_req.max_worker_glibc,
                Some(GlibcVersion {
                    major: 2,
                    minor: 38,
                })
            );
            assert_eq!(
                outer_req.min_worker_glibc,
                Some(GlibcVersion {
                    major: 2,
                    minor: 36,
                })
            );
            // -C split-debuginfo=unpacked rewritten to off, --extern rewritten to .so, remap args prepended.
            assert!(outer_req.normalized_args.contains(&"split-debuginfo=off".to_string()));
            assert!(!outer_req.normalized_args.contains(&"split-debuginfo=unpacked".to_string()));
            assert!(outer_req.normalized_args.contains(
                &"inner_macro=/__shardc__/deps/0/libinner_macro-333.so".to_string()
            ));
            assert!(outer_req.normalized_args.contains(&"/__shardc__/src/src/lib.rs".to_string()));
            assert_eq!(&outer_req.normalized_args[0..4], &[
                "--remap-path-prefix".to_string(),
                "/__shardc__/src=outer_macro".to_string(),
                "--remap-path-prefix".to_string(),
                "/__shardc__/out=out".to_string(),
            ]);
            // Diamond dep_lib deduplicated in input_manifest (appears exactly once).
            let dep_count = outer_req
                .input_manifest
                .iter()
                .filter(|f| f.digest == dep_rlib_digest)
                .count();
            assert_eq!(dep_count, 1);
            assert!(outer_req.input_manifest.iter().any(|f| f.canonical_path == "out"));
            // CARGO_CFG_TARGET_OS rewritten to linux.
            assert!(
                outer_req
                    .normalized_env
                    .iter()
                    .any(|e| e.key == "CARGO_CFG_TARGET_OS" && e.value == "linux")
            );
        }

        let _ = shutdown_tx.send(());
        let _ = daemon_task.await;
        server_task.abort();
    }

    #[tokio::test]
    async fn shadow_resolve_negative_caches_failure_without_resetting_ttl_on_recheck() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{UnixListener, UnixStream};
        use tokio::sync::oneshot;

        use crate::client::daemon::{DaemonRequest, DaemonResponse, run_daemon_with_shutdown};

        let tmp = TempDir::new().unwrap();
        let data_dir = tmp.path().join("data");
        let src_dir = tmp.path().join("crate");
        fs::create_dir_all(src_dir.join("src")).unwrap();
        let lib_rs = src_dir.join("src/lib.rs");
        fs::write(&lib_rs, "pub fn bad() {}").unwrap();

        let config = Config {
            data_dir: Some(data_dir),
            ..Default::default()
        };
        let dag_store = DagStore::new(config.client_dag_dir());

        let macos_digest = blake3::hash(b"bad-darwin-macro").to_hex().to_string();
        let mut bad_recipe = base_recipe(&lib_rs, Some(&src_dir), None);
        bad_recipe.normalized_args.extend([
            "--cfg".to_string(),
            r#"target_os="macos""#.to_string(),
        ]);
        dag_store
            .record_build_recipe(&macos_digest, &bad_recipe)
            .unwrap();

        let real_sock = tmp.path().join("daemon.sock");
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let daemon_cfg = config.clone();
        let daemon_sock = real_sock.clone();
        let daemon_task = tokio::spawn(async move {
            run_daemon_with_shutdown(
                &daemon_cfg,
                daemon_sock,
                Duration::from_secs(30),
                shutdown_rx,
            )
            .await
            .unwrap();
        });
        for _ in 0..100 {
            if real_sock.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // UDS proxy that counts CheckShadowNegative and RecordShadowNegative requests.
        let proxy_sock = tmp.path().join("proxy.sock");
        let proxy_listener = UnixListener::bind(&proxy_sock).unwrap();
        let check_calls = Arc::new(AtomicUsize::new(0));
        let record_calls = Arc::new(AtomicUsize::new(0));
        let cc = Arc::clone(&check_calls);
        let rc = Arc::clone(&record_calls);
        let rs_clone = real_sock.clone();
        let proxy_task = tokio::spawn(async move {
            loop {
                let Ok((mut client_stream, _)) = proxy_listener.accept().await else {
                    break;
                };
                let cc = Arc::clone(&cc);
                let rc = Arc::clone(&rc);
                let rs = rs_clone.clone();
                tokio::spawn(async move {
                    let mut len_buf = [0u8; 4];
                    if client_stream.read_exact(&mut len_buf).await.is_err() {
                        return;
                    }
                    let len = u32::from_be_bytes(len_buf) as usize;
                    let mut payload = vec![0u8; len];
                    if client_stream.read_exact(&mut payload).await.is_err() {
                        return;
                    }
                    if let Ok(req) = serde_json::from_slice::<DaemonRequest>(&payload) {
                        match req {
                            DaemonRequest::CheckShadowNegative { .. } => {
                                cc.fetch_add(1, Ordering::SeqCst);
                            }
                            DaemonRequest::RecordShadowNegative { .. } => {
                                rc.fetch_add(1, Ordering::SeqCst);
                            }
                            _ => {}
                        }
                    }
                    let mut backend = UnixStream::connect(&rs).await.unwrap();
                    backend.write_all(&len_buf).await.unwrap();
                    backend.write_all(&payload).await.unwrap();
                    backend.flush().await.unwrap();

                    let mut resp_len_buf = [0u8; 4];
                    backend.read_exact(&mut resp_len_buf).await.unwrap();
                    let resp_len = u32::from_be_bytes(resp_len_buf) as usize;
                    let mut resp_payload = vec![0u8; resp_len];
                    backend.read_exact(&mut resp_payload).await.unwrap();
                    let _: DaemonResponse = serde_json::from_slice(&resp_payload).unwrap();

                    client_stream.write_all(&resp_len_buf).await.unwrap();
                    client_stream.write_all(&resp_payload).await.unwrap();
                    client_stream.flush().await.unwrap();
                });
            }
        });

        let daemon = DaemonClient::for_socket(&proxy_sock);
        let selection = ShadowHostSelection {
            worker_host_triple: "x86_64-unknown-linux-gnu".to_string(),
            min_native_linking_glibc: (2, 38),
        };
        let ctx = ShadowResolveContext {
            config: &config,
            daemon: &daemon,
            dag_store: &dag_store,
            coordinator_url: "http://127.0.0.1:1",
            selection: &selection,
            rustc_release: "1.99.0",
            rustc_commit_hash: "abc123",
        };
        let resolved_deps = ResolvedDeps {
            files: vec![ResolvedDepFile {
                local_path: tmp.path().join("libbad.dylib"),
                canonical_path: "deps/0/libbad.dylib".to_string(),
                digest: macos_digest.clone(),
                size_bytes: 100,
                is_executable: true,
                is_so: false,
                is_stub: false,
                linked_glibc: None,
            }],
            direct_dep_entries: Vec::new(),
            direct_extern_canonical: HashMap::new(),
            extra_dep_dirs: Vec::new(),
            has_so_inputs: false,
            has_dylib_inputs: true,
            stub_bytes_to_hydrate: 0,
            native_libs: Vec::new(),
            has_shadow_tainted_inputs: false,
        };

        // Call 1: fails pre-dispatch eligibility and records negative cache entry once
        // (checks negative cache before and after acquiring the shadow lock).
        let err1 = resolve_shadow_proc_macros(&ctx, &resolved_deps)
            .await
            .unwrap_err();
        assert_eq!(err1, "darwin_specific_cfg_or_link_arg");
        assert_eq!(check_calls.load(Ordering::SeqCst), 2);
        assert_eq!(record_calls.load(Ordering::SeqCst), 1);

        // Call 2: hits negative cache immediately before lock without calling RecordShadowNegative (no TTL reset).
        let err2 = resolve_shadow_proc_macros(&ctx, &resolved_deps)
            .await
            .unwrap_err();
        assert_eq!(err2, "darwin_specific_cfg_or_link_arg");
        assert_eq!(check_calls.load(Ordering::SeqCst), 3);
        assert_eq!(
            record_calls.load(Ordering::SeqCst),
            1,
            "recheck must NOT re-record negative entry or reset TTL"
        );

        proxy_task.abort();
        let _ = shutdown_tx.send(());
        let _ = daemon_task.await;
    }

    #[test]
    fn shadow_missing_stubs_invalidates_deep_intermediate_cached_mappings() {
        let tmp = TempDir::new().unwrap();
        let dag_store = DagStore::new(tmp.path().join("dag"));
        let worker_host = "x86_64-unknown-linux-gnu";

        let syn_macos = blake3::hash(b"macos-syn").to_hex().to_string();
        let quote_macos = blake3::hash(b"macos-quote").to_hex().to_string();
        let pm2_macos = blake3::hash(b"macos-proc-macro2").to_hex().to_string();
        let ui_macos = blake3::hash(b"macos-unicode-ident").to_hex().to_string();

        let mk_entry = |filename: &str, seed: &[u8], source_macos: &str| ShadowArtifactEntry {
            filename: filename.to_string(),
            digest: blake3::hash(seed).to_hex().to_string(),
            size_bytes: 128,
            is_executable: false,
            artifact_kind: ArtifactKind::Rlib,
            source_macos_digest: source_macos.to_string(),
        };

        let ui_entry = mk_entry("libunicode_ident.rlib", b"shadow-ui", &ui_macos);
        let pm2_entry = mk_entry("libproc_macro2.rlib", b"shadow-pm2", &pm2_macos);
        let quote_entry = mk_entry("libquote.rlib", b"shadow-quote", &quote_macos);
        let syn_entry = mk_entry("libsyn.rlib", b"shadow-syn", &syn_macos);

        let mk_mapping =
            |rlib: ShadowArtifactEntry, transitive_rlibs: Vec<ShadowArtifactEntry>| ShadowMapping {
                version: SHADOW_MAPPING_VERSION,
                worker_host_triple: worker_host.to_string(),
                rustc_release: "1.99.0".to_string(),
                rustc_commit_hash: "abc123".to_string(),
                rlib: Some(rlib),
                rmeta: None,
                so: None,
                linked_glibc: None,
                transitive_rlibs,
            };

        let ui_mapping = mk_mapping(ui_entry.clone(), vec![]);
        let pm2_mapping = mk_mapping(pm2_entry.clone(), vec![ui_entry.clone()]);
        let quote_mapping = mk_mapping(
            quote_entry.clone(),
            vec![pm2_entry.clone(), ui_entry.clone()],
        );
        let syn_mapping = mk_mapping(
            syn_entry.clone(),
            vec![quote_entry.clone(), pm2_entry.clone(), ui_entry.clone()],
        );

        dag_store
            .record_shadow_mapping(&ui_macos, worker_host, &ui_mapping)
            .unwrap();
        dag_store
            .record_shadow_mapping(&pm2_macos, worker_host, &pm2_mapping)
            .unwrap();
        dag_store
            .record_shadow_mapping(&quote_macos, worker_host, &quote_mapping)
            .unwrap();
        dag_store
            .record_shadow_mapping(&syn_macos, worker_host, &syn_mapping)
            .unwrap();

        // Simulate cached syn hit: resolved only holds syn (with transitive_rlibs), while
        // quote/proc-macro2/unicode-ident were never descended into in this attempt.
        let mut resolved = HashMap::new();
        resolved.insert(syn_macos.clone(), syn_mapping.clone());
        let mut shadow_digest_to_macos = HashMap::new();
        record_shadow_reverse_index(&mut shadow_digest_to_macos, &syn_macos, &syn_mapping);

        let missing = vec![(ui_entry.digest.clone(), PathBuf::from("libunicode_ident.rlib"))];
        invalidate_evicted_shadow_mappings(
            &dag_store,
            worker_host,
            &missing,
            &resolved,
            &shadow_digest_to_macos,
        );

        for (label, digest) in [
            ("syn", &syn_macos),
            ("quote", &quote_macos),
            ("proc-macro2", &pm2_macos),
            ("unicode-ident", &ui_macos),
        ] {
            assert!(
                dag_store
                    .load_shadow_mapping(digest, worker_host)
                    .unwrap()
                    .is_none(),
                "{label} ShadowMapping should have been invalidated on disk"
            );
        }
    }

    #[test]
    fn shadow_mapping_usability_rejects_stale_higher_glibc_so() {
        let tmp = TempDir::new().unwrap();
        let config = Config::default();
        let daemon = DaemonClient::for_socket(tmp.path().join("unused.sock"));
        let dag_store = DagStore::new(tmp.path().join("dag"));

        let selection_2_38 = ShadowHostSelection {
            worker_host_triple: "x86_64-unknown-linux-gnu".to_string(),
            min_native_linking_glibc: (2, 38),
        };
        let selection_2_35 = ShadowHostSelection {
            worker_host_triple: "x86_64-unknown-linux-gnu".to_string(),
            min_native_linking_glibc: (2, 35),
        };
        let ctx_2_38 = ShadowResolveContext {
            config: &config,
            daemon: &daemon,
            dag_store: &dag_store,
            coordinator_url: "http://127.0.0.1:1",
            selection: &selection_2_38,
            rustc_release: "1.99.0",
            rustc_commit_hash: "abc123",
        };
        let ctx_2_35 = ShadowResolveContext {
            config: &config,
            daemon: &daemon,
            dag_store: &dag_store,
            coordinator_url: "http://127.0.0.1:1",
            selection: &selection_2_35,
            rustc_release: "1.99.0",
            rustc_commit_hash: "abc123",
        };

        let make_so_mapping = |linked_glibc: Option<(u32, u32)>| ShadowMapping {
            version: SHADOW_MAPPING_VERSION,
            worker_host_triple: "x86_64-unknown-linux-gnu".to_string(),
            rustc_release: "1.99.0".to_string(),
            rustc_commit_hash: "abc123".to_string(),
            rlib: None,
            rmeta: None,
            so: Some(ShadowArtifactEntry {
                filename: "libpm.so".to_string(),
                digest: blake3::hash(b"so").to_hex().to_string(),
                size_bytes: 256,
                is_executable: true,
                artifact_kind: ArtifactKind::So,
                source_macos_digest: blake3::hash(b"dylib").to_hex().to_string(),
            }),
            linked_glibc,
            transitive_rlibs: Vec::new(),
        };

        let m_2_35 = make_so_mapping(Some((2, 35)));
        let m_2_38 = make_so_mapping(Some((2, 38)));
        let m_none = make_so_mapping(None);

        assert!(is_shadow_mapping_usable(&m_2_35, &ctx_2_38, true));
        assert!(is_shadow_mapping_usable(&m_2_38, &ctx_2_38, true));
        assert!(is_shadow_mapping_usable(&m_2_35, &ctx_2_35, true));
        assert!(!is_shadow_mapping_usable(&m_2_38, &ctx_2_35, true));
        assert!(!is_shadow_mapping_usable(&m_none, &ctx_2_38, true));
    }

    #[test]
    fn dylib_filename_to_so_maps_windows_dll_with_dir_prefix_and_rejects_windows_cfgs() {
        assert_eq!(
            dylib_filename_to_so("pm_macro-abc.dll").as_deref(),
            Some("libpm_macro-abc.so")
        );
        assert_eq!(
            dylib_filename_to_so("deps/0/pm_macro-abc.DLL").as_deref(),
            Some("deps/0/libpm_macro-abc.so")
        );
        assert_eq!(
            dylib_filename_to_so("deps/0/libfoo-123.dll").as_deref(),
            Some("deps/0/liblibfoo-123.so")
        );
        assert_eq!(
            dylib_filename_to_so("deps/0/libpm-abc.dylib").as_deref(),
            Some("deps/0/libpm-abc.so")
        );
        assert_eq!(dylib_filename_to_so(".dll"), None);
        assert_eq!(dylib_filename_to_so("deps/.dylib"), None);

        let tmp = TempDir::new().unwrap();
        let src = tmp.path().join("src/lib.rs");
        fs::create_dir_all(src.parent().unwrap()).unwrap();
        fs::write(&src, "").unwrap();
        let ok_recipe = base_recipe(&src, Some(tmp.path()), None);
        assert_eq!(check_recipe_shadow_eligibility(&ok_recipe), Ok(()));

        for bad_win_cfg in [
            vec!["--cfg".to_string(), "windows".to_string()],
            vec!["--cfg=msvc".to_string()],
            vec!["--cfg".to_string(), "win32".to_string()],
            vec!["--cfg=winapi".to_string()],
            vec!["--cfg".to_string(), "ntdll".to_string()],
            vec!["--cfg=kernel32".to_string()],
            vec!["--cfg".to_string(), "target_os=\"windows\"".to_string()],
        ] {
            let mut r = ok_recipe.clone();
            r.normalized_args.extend(bad_win_cfg);
            assert_eq!(
                check_recipe_shadow_eligibility(&r),
                Err("windows_specific_cfg_or_link_arg")
            );
        }

        // Apply shadow substitutions to a Windows `.dll` dep entry.
        let win_digest = "win_dll_digest".to_string();
        let shadow_so = ShadowArtifactEntry {
            filename: "libpm_macro-abc.so".to_string(),
            digest: "shadow_so_digest".to_string(),
            size_bytes: 512,
            is_executable: true,
            artifact_kind: ArtifactKind::So,
            source_macos_digest: win_digest.clone(),
        };
        let mut substitutions = HashMap::new();
        substitutions.insert(win_digest.clone(), (shadow_so, (2, 35)));

        let dll_local = tmp.path().join("pm_macro-abc.dll");
        let mut resolved_deps = ResolvedDeps {
            files: vec![crate::client::dag::ResolvedDepFile {
                local_path: dll_local.clone(),
                canonical_path: "deps/0/pm_macro-abc.dll".to_string(),
                digest: win_digest,
                size_bytes: 1024,
                is_executable: false,
                is_so: false,
                is_stub: false,
                linked_glibc: None,
            }],
            direct_dep_entries: Vec::new(),
            direct_extern_canonical: HashMap::from([(
                dll_local.clone(),
                format!("{CANONICAL_PREFIX}/deps/0/pm_macro-abc.dll"),
            )]),
            extra_dep_dirs: Vec::new(),
            has_so_inputs: false,
            has_dylib_inputs: true,
            stub_bytes_to_hydrate: 0,
            native_libs: Vec::new(),
            has_shadow_tainted_inputs: false,
        };
        let sub_entries =
            apply_shadow_substitutions_to_resolved_deps(&mut resolved_deps, &substitutions)
                .unwrap();
        assert_eq!(sub_entries.len(), 1);
        assert!(!resolved_deps.has_dylib_inputs);
        assert!(resolved_deps.has_so_inputs);
        assert_eq!(
            resolved_deps.files[0].canonical_path,
            "deps/0/libpm_macro-abc.so"
        );
        assert_eq!(
            resolved_deps.direct_extern_canonical.get(&dll_local).map(String::as_str),
            Some(format!("{CANONICAL_PREFIX}/deps/0/libpm_macro-abc.so").as_str())
        );
    }
}
