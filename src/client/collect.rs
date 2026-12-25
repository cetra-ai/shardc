use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use anyhow::Context;
use sha2::Digest;
use walkdir::{DirEntry, WalkDir};

use crate::client::classify::{ClassifiedRemote, SearchDir, lexical_normalize};
use crate::client::daemon::{DaemonClient, InTargetNativeStubMeta};
use crate::client::dag::{DagStore, ResolvedDeps};
use crate::client::sysroot::{
    ElfStubCache, InTargetNativeEntry, collect_in_target_native_so_entries,
};
use crate::proto::{InputFile, InputKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CollectOptions {
    pub use_tree_bundles: bool,
    pub out_dir_hygiene: bool,
    pub skip_unused_out_dir: bool,
}

impl Default for CollectOptions {
    fn default() -> Self {
        Self {
            use_tree_bundles: false,
            out_dir_hygiene: true,
            skip_unused_out_dir: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputCollectionError {
    SrcBudgetExceeded,
    OutDirBudgetExceeded,
    OutDirSymlink,
    IoError,
    Other,
}

impl InputCollectionError {
    pub fn fallback_reason(self) -> &'static str {
        match self {
            Self::SrcBudgetExceeded => "input_collection_src_budget_exceeded",
            Self::OutDirBudgetExceeded => "input_collection_out_dir_budget_exceeded",
            Self::OutDirSymlink => "input_collection_out_dir_symlink",
            Self::IoError => "input_collection_io_error",
            Self::Other => "input_collection_failed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TreeWalkError {
    BudgetExceeded,
    Io,
    Other,
}

impl TreeWalkError {
    fn into_input_error(self, budget_error: InputCollectionError) -> InputCollectionError {
        match self {
            Self::BudgetExceeded => budget_error,
            Self::Io => InputCollectionError::IoError,
            Self::Other => InputCollectionError::Other,
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct TreeBundleSpec {
    pub root: PathBuf,
    pub exclusions: crate::tree_bundle::TreePackExclusions,
    pub max_bytes: u64,
    pub byte_len: u64,
}

#[derive(Debug)]
pub struct CollectedCargoInputs {
    pub input_manifest: Vec<InputFile>,
    pub blob_bytes: HashMap<String, Vec<u8>>,
    pub blob_paths: HashMap<String, PathBuf>,
    pub stub_input_paths: HashMap<String, PathBuf>,
    pub tree_bundle_specs: HashMap<String, TreeBundleSpec>,
    pub client_src_root: PathBuf,
    pub rel_rs_canonical: String,
    pub has_so_inputs: bool,
    pub source_bytes: u64,
}

struct PendingRegularFile {
    path: PathBuf,
    canonical_path: String,
    is_executable: bool,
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

fn relative_path_from_to(base_rel: &Path, target_rel: &Path) -> String {
    let base_comps: Vec<_> = base_rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s),
            _ => None,
        })
        .collect();
    let target_comps: Vec<_> = target_rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s),
            _ => None,
        })
        .collect();

    let mut common = 0;
    while common < base_comps.len()
        && common < target_comps.len()
        && base_comps[common] == target_comps[common]
    {
        common += 1;
    }

    let mut parts: Vec<String> =
        Vec::with_capacity((base_comps.len() - common) + (target_comps.len() - common));
    for _ in 0..(base_comps.len() - common) {
        parts.push("..".to_string());
    }
    for comp in &target_comps[common..] {
        parts.push(comp.to_string_lossy().into_owned());
    }
    if parts.is_empty() {
        ".".to_string()
    } else {
        parts.join("/")
    }
}

fn expand_workspace_patterns(mdir_norm: &Path, patterns: &[String]) -> Vec<PathBuf> {
    let base_escaped = glob::Pattern::escape(&mdir_norm.to_string_lossy());
    let mut matches = Vec::new();
    for pat in patterns {
        let full_pattern = if base_escaped == "/" {
            format!("/{pat}")
        } else {
            format!("{base_escaped}/{pat}")
        };
        let Ok(paths) = glob::glob(&full_pattern) else {
            continue;
        };
        for path in paths.flatten() {
            matches.push(lexical_normalize(&path));
        }
    }
    matches
}

fn toml_string_array(table: &toml::map::Map<String, toml::Value>, key: &str) -> Vec<String> {
    table
        .get(key)
        .and_then(toml::Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(toml::Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

pub fn workspace_excluded_member_dirs(manifest_dir: &Path) -> Vec<PathBuf> {
    let mdir_norm = lexical_normalize(manifest_dir);
    let Ok(contents) = fs::read_to_string(mdir_norm.join("Cargo.toml")) else {
        return Vec::new();
    };
    let Ok(parsed) = toml::from_str::<toml::Value>(&contents) else {
        return Vec::new();
    };
    let Some(ws) = parsed.get("workspace").and_then(toml::Value::as_table) else {
        return Vec::new();
    };

    let member_pats = toml_string_array(ws, "members");
    if member_pats.is_empty() {
        return Vec::new();
    }
    let exclude_pats = toml_string_array(ws, "exclude");

    let excluded_set: HashSet<PathBuf> = expand_workspace_patterns(&mdir_norm, &exclude_pats)
        .into_iter()
        .collect();

    let mut result: Vec<PathBuf> = expand_workspace_patterns(&mdir_norm, &member_pats)
        .into_iter()
        .filter(|dir| {
            !excluded_set.iter().any(|ex| dir.starts_with(ex))
                && *dir != mdir_norm
                && dir.is_dir()
                && dir.join("Cargo.toml").is_file()
        })
        .collect();

    result.sort();
    result.dedup();
    result
}

/// Discovered ancestor workspace root `Cargo.toml` ready to attach as `ws_manifest/Cargo.toml`.
#[derive(Debug, Clone)]
pub(crate) struct WorkspaceRootManifest {
    pub(crate) host_path: PathBuf,
    pub(crate) digest: String,
    pub(crate) bytes: Vec<u8>,
}

/// Returns `true` when `member_cargo_toml` text appears to use Cargo workspace inheritance
/// (e.g. `foo.workspace = true`, `foo = { workspace = true, ... }`, or `version.workspace = true`).
pub(crate) fn cargo_toml_uses_workspace_inheritance(contents: &str) -> bool {
    let Ok(table) = toml::from_str::<toml::Table>(contents) else {
        // Conservative fallback on malformed/future TOML syntax: look for literal token.
        return contents.contains("workspace");
    };
    fn value_has_workspace_true(val: &toml::Value) -> bool {
        match val {
            toml::Value::Table(t) => {
                if t.get("workspace").and_then(toml::Value::as_bool) == Some(true) {
                    return true;
                }
                t.values().any(value_has_workspace_true)
            }
            toml::Value::Array(arr) => arr.iter().any(value_has_workspace_true),
            _ => false,
        }
    }
    value_has_workspace_true(&toml::Value::Table(table))
}

/// Discovers the ancestor workspace root `Cargo.toml` for a non-root workspace member crate.
pub(crate) fn discover_workspace_root_manifest(
    manifest_dir: &Path,
    cwd: &Path,
    max_bytes: u64,
) -> Option<WorkspaceRootManifest> {
    let cwd_norm = lexical_normalize(cwd);
    let mdir_norm = lexical_normalize(&cwd_norm.join(manifest_dir));

    let member_toml_path = mdir_norm.join("Cargo.toml");
    let member_meta = fs::metadata(&member_toml_path).ok()?;
    if !member_meta.is_file() || member_meta.len() > max_bytes {
        return None;
    }
    let member_bytes = fs::read(&member_toml_path).ok()?;
    if member_bytes.len() as u64 > max_bytes {
        return None;
    }
    let member_toml = String::from_utf8(member_bytes).ok()?;
    if let Ok(member_table) = toml::from_str::<toml::Table>(&member_toml)
        && member_table
            .get("workspace")
            .and_then(toml::Value::as_table)
            .is_some()
    {
        return None;
    }
    if !cargo_toml_uses_workspace_inheritance(&member_toml) {
        return None;
    }

    for ancestor in mdir_norm.ancestors().skip(1) {
        let candidate = ancestor.join("Cargo.toml");
        let Ok(meta) = fs::metadata(&candidate) else {
            continue;
        };
        if !meta.is_file() || meta.len() > max_bytes {
            continue;
        }
        let Ok(bytes) = fs::read(&candidate) else {
            continue;
        };
        if bytes.len() as u64 > max_bytes {
            continue;
        }
        let Ok(text) = std::str::from_utf8(&bytes) else {
            continue;
        };
        let Ok(table) = toml::from_str::<toml::Table>(text) else {
            continue;
        };
        if table
            .get("workspace")
            .and_then(toml::Value::as_table)
            .is_some()
        {
            let digest = blake3::hash(&bytes).to_hex().to_string();
            return Some(WorkspaceRootManifest {
                host_path: candidate,
                digest,
                bytes,
            });
        }
    }

    None
}

pub(crate) fn attach_ws_manifest_entry(
    input_manifest: &mut Vec<InputFile>,
    ws_manifest: &WorkspaceRootManifest,
) {
    remove_ws_manifest_entry(input_manifest);
    input_manifest.push(InputFile {
        canonical_path: crate::action_key::WS_MANIFEST_CANONICAL_PATH.to_string(),
        digest: ws_manifest.digest.clone(),
        kind: InputKind::Regular as i32,
        is_executable: false,
        symlink_target: String::new(),
    });
    input_manifest.sort_by(|a, b| a.canonical_path.cmp(&b.canonical_path));
}

pub(crate) fn remove_ws_manifest_entry(input_manifest: &mut Vec<InputFile>) {
    input_manifest.retain(|f| f.canonical_path != crate::action_key::WS_MANIFEST_CANONICAL_PATH);
}

/// A validated workspace-ancestor file ready to attach as `ws_extra/<ws_rel_path>`.
#[derive(Debug, Clone)]
pub(crate) struct WorkspaceExtraFile {
    /// Relative path from workspace root (e.g. `"README.md"` or `"docs/spec.txt"`).
    pub ws_rel_path: String,
    pub host_path: PathBuf,
    pub digest: String,
    pub bytes: Vec<u8>,
}

/// Discovers regular files outside `manifest_dir` but strictly inside `ws_root`
/// referenced via `..` in `include_str!`/`include_bytes!`/`include!` macros inside
/// `manifest_dir`.
///
/// Security & correctness invariants:
/// - Returns empty if `ws_rel.is_empty()`.
/// - Resolves each literal against `cand.rs_file.parent()` using `lexical_normalize`.
/// - Skips paths that stay inside `manifest_dir` (already collected under `src/`) or
///   escape outside `ws_root` (both lexically AND via `fs::canonicalize` containment
///   check against `fs::canonicalize(ws_root)`, preventing symlink escape).
/// - Skips paths inside `.git/` or `target/` components, symlinks pointing outside
///   `ws_root`, non-regular files, and any path where
///   `!is_valid_ws_extra_canonical_path(&format!("ws_extra/{rel}"))` or
///   `ws_extra_rel_conflicts_with_ws_rel(&rel, ws_rel)`.
/// - Deduplicates by `ws_rel_path` (sorted), rejects any file/dir prefix collision,
///   caps count at `MAX_WS_EXTRA_FILES`, and stops adding files that would exceed
///   `max_total_bytes` (remaining source budget).
pub(crate) fn discover_workspace_extra_files(
    manifest_dir: &Path,
    ws_root: &Path,
    ws_rel: &str,
    input_rs: Option<&Path>,
    max_total_bytes: u64,
) -> Vec<WorkspaceExtraFile> {
    if ws_rel.is_empty() {
        return Vec::new();
    }

    let ws_root_norm = lexical_normalize(ws_root);
    let mdir_norm = lexical_normalize(&ws_root_norm.join(manifest_dir));
    let input_rs_norm = input_rs.map(|p| lexical_normalize(&ws_root_norm.join(p)));
    let Ok(ws_root_canon) = fs::canonicalize(&ws_root_norm) else {
        return Vec::new();
    };

    let candidates =
        crate::client::env::scan_crate_rs_for_parent_includes(&mdir_norm, input_rs_norm.as_deref());
    if candidates.is_empty() {
        return Vec::new();
    }

    let mut deduped: BTreeMap<String, (PathBuf, u64)> = BTreeMap::new();
    for cand in candidates {
        if Path::new(&cand.literal).is_absolute() || cand.literal.starts_with('/') {
            continue;
        }
        let rs_abs = lexical_normalize(&ws_root_norm.join(&cand.rs_file));
        let Some(rs_parent) = rs_abs.parent() else {
            continue;
        };
        let resolved = lexical_normalize(&rs_parent.join(&cand.literal));
        if resolved.starts_with(&mdir_norm) {
            continue;
        }
        let Ok(rel_path) = resolved.strip_prefix(&ws_root_norm) else {
            continue;
        };

        let mut segments: Vec<&str> = Vec::new();
        let mut bad_component = false;
        for comp in rel_path.components() {
            match comp {
                Component::Normal(seg) => {
                    let Some(s) = seg.to_str() else {
                        bad_component = true;
                        break;
                    };
                    if s == ".git" || s == "target" {
                        bad_component = true;
                        break;
                    }
                    segments.push(s);
                }
                _ => {
                    bad_component = true;
                    break;
                }
            }
        }
        if bad_component || segments.is_empty() {
            continue;
        }
        let ws_rel_path = segments.join("/");

        let Ok(resolved_canon) = fs::canonicalize(&resolved) else {
            continue;
        };
        let Ok(canon_rel) = resolved_canon.strip_prefix(&ws_root_canon) else {
            continue;
        };
        if canon_rel
            .components()
            .any(|c| matches!(c, Component::Normal(s) if s == ".git" || s == "target"))
        {
            continue;
        }
        let Ok(meta) = fs::metadata(&resolved_canon) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }

        let canonical_path = format!("{}{ws_rel_path}", crate::action_key::WS_EXTRA_PREFIX);
        if !crate::action_key::is_valid_ws_extra_canonical_path(&canonical_path)
            || crate::action_key::ws_extra_rel_conflicts_with_ws_rel(&ws_rel_path, ws_rel)
        {
            continue;
        }

        deduped
            .entry(ws_rel_path)
            .or_insert((resolved_canon, meta.len()));
    }

    let mut out = Vec::new();
    let mut seen_rels: HashSet<String> = HashSet::new();
    let mut ancestor_dirs: HashSet<String> = HashSet::new();
    let mut total_bytes: u64 = 0;

    for (ws_rel_path, (resolved_canon, meta_len)) in deduped {
        if out.len() >= crate::action_key::MAX_WS_EXTRA_FILES {
            break;
        }
        if ancestor_dirs.contains(&ws_rel_path) {
            continue;
        }
        let mut has_prefix_collision = false;
        for (idx, _) in ws_rel_path.match_indices('/') {
            if seen_rels.contains(&ws_rel_path[..idx]) {
                has_prefix_collision = true;
                break;
            }
        }
        if has_prefix_collision {
            continue;
        }

        let remaining_budget = max_total_bytes.saturating_sub(total_bytes);
        if meta_len > remaining_budget {
            break;
        }
        let Ok(bytes) = fs::read(&resolved_canon) else {
            continue;
        };
        if bytes.len() as u64 > remaining_budget {
            break;
        }

        for (idx, _) in ws_rel_path.match_indices('/') {
            ancestor_dirs.insert(ws_rel_path[..idx].to_string());
        }
        seen_rels.insert(ws_rel_path.clone());
        total_bytes = total_bytes.saturating_add(bytes.len() as u64);
        let digest = blake3::hash(&bytes).to_hex().to_string();
        out.push(WorkspaceExtraFile {
            ws_rel_path,
            host_path: resolved_canon,
            digest,
            bytes,
        });
    }

    out
}

pub(crate) fn attach_ws_extra_entries(
    input_manifest: &mut Vec<InputFile>,
    ws_extras: &[WorkspaceExtraFile],
) {
    remove_ws_extra_entries(input_manifest);
    for f in ws_extras {
        input_manifest.push(InputFile {
            canonical_path: format!("{}{}", crate::action_key::WS_EXTRA_PREFIX, f.ws_rel_path),
            digest: f.digest.clone(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            symlink_target: String::new(),
        });
    }
    input_manifest.sort_by(|a, b| a.canonical_path.cmp(&b.canonical_path));
}

pub(crate) fn remove_ws_extra_entries(input_manifest: &mut Vec<InputFile>) -> bool {
    let before = input_manifest.len();
    input_manifest.retain(|f| {
        f.canonical_path != "ws_extra"
            && !f.canonical_path.starts_with(crate::action_key::WS_EXTRA_PREFIX)
    });
    input_manifest.len() != before
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClippyConfigSource {
    /// No `clippy.toml` or `.clippy.toml` found anywhere in search order (and `CLIPPY_CONF_DIR` unset).
    None,
    /// Explicit non-empty `CLIPPY_CONF_DIR` is set, but contains neither `clippy.toml` nor `.clippy.toml`.
    /// Must still inject `CLIPPY_CONF_DIR=/__shardc__/clippy_conf` (unmounted) so Clippy does not
    /// walk `CARGO_MANIFEST_DIR` and load `/__shardc__/src/clippy.toml`.
    EmptyOverride,
    /// Config file is a regular (non-symlink) file directly inside `CARGO_MANIFEST_DIR`.
    InSrcDir,
    /// Config file is outside `CARGO_MANIFEST_DIR` (ancestor dir, explicit `CLIPPY_CONF_DIR`,
    /// or any symlink — staged as a regular file into `clippy_conf/<filename>`).
    External {
        host_dir: PathBuf,
        canonical_path: String, // "clippy_conf/clippy.toml" or "clippy_conf/.clippy.toml"
        digest: String,
        bytes: Vec<u8>,
        source_path: PathBuf, // canonicalized regular file path
    },
}

fn find_clippy_toml_in_dir(dir: &Path) -> anyhow::Result<Option<(PathBuf, &'static str)>> {
    let clippy_toml = dir.join("clippy.toml");
    let dot_clippy_toml = dir.join(".clippy.toml");
    let has_plain = fs::symlink_metadata(&clippy_toml).is_ok();
    let has_dot = fs::symlink_metadata(&dot_clippy_toml).is_ok();
    if has_plain && has_dot {
        anyhow::bail!(
            "both `clippy.toml` and `.clippy.toml` exist in {}",
            dir.display()
        );
    }
    if has_plain {
        Ok(Some((clippy_toml, "clippy.toml")))
    } else if has_dot {
        Ok(Some((dot_clippy_toml, ".clippy.toml")))
    } else {
        Ok(None)
    }
}

pub fn discover_clippy_config(
    manifest_dir: Option<&Path>,
    cwd: &Path,
    client_env: &HashMap<String, String>,
    max_file_bytes: u64,
) -> anyhow::Result<ClippyConfigSource> {
    let found = if let Some(raw_dir) =
        crate::client::env::get_env_case_insensitive(client_env, "CLIPPY_CONF_DIR")
            .filter(|s| !s.is_empty())
    {
        let dir = lexical_normalize(&cwd.join(raw_dir));
        match find_clippy_toml_in_dir(&dir)? {
            Some(hit) => Some(hit),
            None => return Ok(ClippyConfigSource::EmptyOverride),
        }
    } else if let Some(mdir) = manifest_dir {
        let mdir_norm = lexical_normalize(&cwd.join(mdir));
        let mut hit = None;
        for anc in mdir_norm.ancestors() {
            if let Some(found_in_anc) = find_clippy_toml_in_dir(anc)? {
                hit = Some(found_in_anc);
                break;
            }
        }
        hit
    } else {
        None
    };

    let Some((candidate, basename)) = found else {
        return Ok(ClippyConfigSource::None);
    };

    let lmeta = fs::symlink_metadata(&candidate)
        .with_context(|| format!("failed to stat clippy config {}", candidate.display()))?;
    let canonical_candidate = crate::platform::canonicalize_clean(&candidate).with_context(|| {
        format!(
            "failed to canonicalize clippy config {}",
            candidate.display()
        )
    })?;
    let meta = fs::metadata(&canonical_candidate).with_context(|| {
        format!(
            "failed to stat canonical clippy config {}",
            canonical_candidate.display()
        )
    })?;
    if !meta.is_file() {
        anyhow::bail!(
            "clippy config {} is not a regular file",
            canonical_candidate.display()
        );
    }
    if meta.len() > max_file_bytes {
        anyhow::bail!(
            "clippy config {} exceeds max size ({} > {})",
            canonical_candidate.display(),
            meta.len(),
            max_file_bytes
        );
    }

    let in_src_dir = if let Some(mdir) = manifest_dir {
        let mdir_norm = lexical_normalize(&cwd.join(mdir));
        if !lmeta.file_type().is_symlink()
            && candidate.parent() == Some(mdir_norm.as_path())
            && let Ok(canonical_mdir) = crate::platform::canonicalize_clean(&mdir_norm)
            && canonical_candidate.starts_with(&canonical_mdir)
        {
            let excluded_canonical_dirs: Vec<PathBuf> = workspace_excluded_member_dirs(&mdir_norm)
                .into_iter()
                .filter_map(|p| crate::platform::canonicalize_clean(&p).ok())
                .collect();
            !excluded_canonical_dirs
                .iter()
                .any(|ex| canonical_candidate.starts_with(ex))
        } else {
            false
        }
    } else {
        false
    };

    if in_src_dir {
        return Ok(ClippyConfigSource::InSrcDir);
    }

    let bytes = fs::read(&canonical_candidate).with_context(|| {
        format!(
            "failed to read clippy config {}",
            canonical_candidate.display()
        )
    })?;
    if bytes.len() as u64 > max_file_bytes {
        anyhow::bail!(
            "clippy config {} exceeds max size ({} > {})",
            canonical_candidate.display(),
            bytes.len(),
            max_file_bytes
        );
    }
    let digest = blake3::hash(&bytes).to_hex().to_string();
    let host_dir = candidate
        .parent()
        .unwrap_or_else(|| Path::new("/"))
        .to_path_buf();

    Ok(ClippyConfigSource::External {
        host_dir,
        canonical_path: format!("clippy_conf/{basename}"),
        digest,
        bytes,
        source_path: canonical_candidate,
    })
}

fn collect_symlink_entry(
    entry_path: &Path,
    root_norm: &Path,
    rel_path: &Path,
    canonical_path: String,
    input_manifest: &mut Vec<InputFile>,
) -> bool {
    let Ok(raw_target) = fs::read_link(entry_path) else {
        return false;
    };
    let base_rel = rel_path.parent().unwrap_or_else(|| Path::new(""));
    let resolved_rel: PathBuf = if raw_target.is_absolute() {
        let resolved = lexical_normalize(&raw_target);
        let Ok(stripped) = resolved.strip_prefix(root_norm) else {
            return false;
        };
        if all_normal_components(stripped).is_none() {
            return false;
        }
        stripped.to_path_buf()
    } else {
        let mut stack: Vec<std::ffi::OsString> = base_rel
            .components()
            .filter_map(|c| match c {
                Component::Normal(s) => Some(s.to_os_string()),
                _ => None,
            })
            .collect();
        let mut escaped = false;
        for comp in raw_target.components() {
            match comp {
                Component::CurDir => {}
                Component::ParentDir => {
                    if stack.pop().is_none() {
                        escaped = true;
                        break;
                    }
                }
                Component::Normal(s) => {
                    if s.to_str().is_none_or(|st| st.contains('\0')) {
                        escaped = true;
                        break;
                    }
                    stack.push(s.to_os_string());
                }
                Component::RootDir | Component::Prefix(_) => {
                    escaped = true;
                    break;
                }
            }
        }
        if escaped || stack.is_empty() {
            return false;
        }
        let mut p = PathBuf::new();
        for s in stack {
            p.push(s);
        }
        p
    };

    let target_str = relative_path_from_to(base_rel, &resolved_rel);
    if target_str.is_empty() || target_str == "." || target_str.contains('\0') {
        return false;
    }

    input_manifest.push(InputFile {
        canonical_path,
        kind: InputKind::Symlink as i32,
        is_executable: false,
        digest: String::new(),
        symlink_target: target_str,
    });
    true
}

fn manifest_dir_filter_allows(
    e: &DirEntry,
    classified: &ClassifiedRemote,
    out_dir_env_norm: Option<&PathBuf>,
    excluded_member_dirs: &[PathBuf],
) -> bool {
    if e.depth() > 0 && e.file_type().is_dir() {
        let name = e.file_name();
        if name == ".git"
            || name == "node_modules"
            || name == ".venv"
            || (e.depth() == 1 && name == "target")
        {
            return false;
        }
        let dir_norm = lexical_normalize(e.path());
        if classified
            .derived_target_root
            .as_ref()
            .is_some_and(|p| *p == dir_norm)
            || classified
                .cargo_target_dir
                .as_ref()
                .is_some_and(|p| *p == dir_norm)
            || classified.client_out_dir == dir_norm
            || out_dir_env_norm.is_some_and(|p| *p == dir_norm)
            || excluded_member_dirs.contains(&dir_norm)
        {
            return false;
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn walk_source_tree<F>(
    root_norm: &Path,
    canonical_prefix: &str,
    filter_fn: F,
    entry_exclusions: Option<&crate::tree_bundle::TreePackExclusions>,
    track_rel_rs: Option<&str>,
    source_bytes: &mut u64,
    max_source_bytes: u64,
    input_manifest: &mut Vec<InputFile>,
    blob_bytes: &mut HashMap<String, Vec<u8>>,
    blob_paths: &mut HashMap<String, PathBuf>,
) -> Result<bool, TreeWalkError>
where
    F: FnMut(&DirEntry) -> bool,
{
    let mut saw_target_rs = false;
    let walker = WalkDir::new(root_norm)
        .follow_links(false)
        .into_iter()
        .filter_entry(filter_fn);

    for entry_res in walker {
        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                tracing::warn!(error = %err, root = %root_norm.display(), "failed walking input root; falling back");
                return Err(TreeWalkError::Io);
            }
        };
        let ft = entry.file_type();
        if ft.is_dir() || (!ft.is_file() && !ft.is_symlink()) {
            continue;
        }

        let rel_path = entry
            .path()
            .strip_prefix(root_norm)
            .map_err(|_| TreeWalkError::Other)?;
        let Some(rel_str) = all_normal_components(rel_path) else {
            continue;
        };
        if let Some(ex) = entry_exclusions
            && !crate::tree_bundle::tree_entry_allowed_with_path(
                &rel_str,
                entry.depth(),
                ft.is_file(),
                ft.is_file().then_some(entry.path()),
                ex,
            )
        {
            continue;
        }
        let canonical_path = format!("{canonical_prefix}/{rel_str}");

        if ft.is_file() {
            let meta = entry.metadata().map_err(|_| TreeWalkError::Io)?;
            if source_bytes
                .checked_add(meta.len())
                .ok_or(TreeWalkError::BudgetExceeded)?
                > max_source_bytes
            {
                return Err(TreeWalkError::BudgetExceeded);
            }
            let data = fs::read(entry.path()).map_err(|_| TreeWalkError::Io)?;
            *source_bytes = source_bytes
                .checked_add(data.len() as u64)
                .ok_or(TreeWalkError::BudgetExceeded)?;
            if *source_bytes > max_source_bytes {
                return Err(TreeWalkError::BudgetExceeded);
            }
            let digest = blake3::hash(&data).to_hex().to_string();
            let is_executable = crate::platform::metadata_is_unix_executable(&meta);
            blob_bytes.entry(digest.clone()).or_insert(data);
            blob_paths
                .entry(digest.clone())
                .or_insert_with(|| entry.path().to_path_buf());
            input_manifest.push(InputFile {
                canonical_path,
                kind: InputKind::Regular as i32,
                is_executable,
                digest,
                symlink_target: String::new(),
            });
            if track_rel_rs == Some(rel_str.as_str()) {
                saw_target_rs = true;
            }
        } else if ft.is_symlink()
            && collect_symlink_entry(
                entry.path(),
                root_norm,
                rel_path,
                canonical_path,
                input_manifest,
            )
            && track_rel_rs == Some(rel_str.as_str())
        {
            saw_target_rs = true;
        }
    }

    Ok(saw_target_rs)
}

#[allow(clippy::too_many_arguments)]
fn walk_source_tree_pending<F>(
    root_norm: &Path,
    canonical_prefix: &str,
    filter_fn: F,
    entry_exclusions: Option<&crate::tree_bundle::TreePackExclusions>,
    track_rel_rs: Option<&str>,
    source_bytes: &mut u64,
    max_source_bytes: u64,
    input_manifest: &mut Vec<InputFile>,
    pending_files: &mut Vec<PendingRegularFile>,
) -> Result<bool, TreeWalkError>
where
    F: FnMut(&DirEntry) -> bool,
{
    let mut saw_target_rs = false;
    let walker = WalkDir::new(root_norm)
        .follow_links(false)
        .into_iter()
        .filter_entry(filter_fn);

    for entry_res in walker {
        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                tracing::warn!(error = %err, root = %root_norm.display(), "failed walking input root; falling back");
                return Err(TreeWalkError::Io);
            }
        };
        let ft = entry.file_type();
        if ft.is_dir() || (!ft.is_file() && !ft.is_symlink()) {
            continue;
        }

        let rel_path = entry
            .path()
            .strip_prefix(root_norm)
            .map_err(|_| TreeWalkError::Other)?;
        let Some(rel_str) = all_normal_components(rel_path) else {
            continue;
        };
        if let Some(ex) = entry_exclusions
            && !crate::tree_bundle::tree_entry_allowed_with_path(
                &rel_str,
                entry.depth(),
                ft.is_file(),
                ft.is_file().then_some(entry.path()),
                ex,
            )
        {
            continue;
        }
        let canonical_path = format!("{canonical_prefix}/{rel_str}");

        if ft.is_file() {
            let meta = entry.metadata().map_err(|_| TreeWalkError::Io)?;
            *source_bytes = source_bytes
                .checked_add(meta.len())
                .ok_or(TreeWalkError::BudgetExceeded)?;
            if *source_bytes > max_source_bytes {
                return Err(TreeWalkError::BudgetExceeded);
            }
            let is_executable = crate::platform::metadata_is_unix_executable(&meta);
            pending_files.push(PendingRegularFile {
                path: entry.path().to_path_buf(),
                canonical_path,
                is_executable,
            });
            if track_rel_rs == Some(rel_str.as_str()) {
                saw_target_rs = true;
            }
        } else if ft.is_symlink()
            && collect_symlink_entry(
                entry.path(),
                root_norm,
                rel_path,
                canonical_path,
                input_manifest,
            )
            && track_rel_rs == Some(rel_str.as_str())
        {
            saw_target_rs = true;
        }
    }

    Ok(saw_target_rs)
}

fn build_manifest_tree_exclusions(
    mdir_norm: &Path,
    classified: &ClassifiedRemote,
    out_dir_env_norm: Option<&PathBuf>,
    excluded_member_dirs: Vec<PathBuf>,
) -> crate::tree_bundle::TreePackExclusions {
    let mut candidates = Vec::new();
    if let Some(p) = classified.derived_target_root.as_ref() {
        candidates.push(lexical_normalize(p));
    }
    if let Some(p) = classified.cargo_target_dir.as_ref() {
        candidates.push(lexical_normalize(p));
    }
    candidates.push(lexical_normalize(&classified.client_out_dir));
    if let Some(p) = out_dir_env_norm {
        candidates.push(p.clone());
    }
    candidates.extend(excluded_member_dirs);

    let mut excluded_abs_dirs: Vec<PathBuf> = candidates
        .into_iter()
        .filter(|p| p != mdir_norm && p.starts_with(mdir_norm))
        .collect();
    excluded_abs_dirs.sort();
    excluded_abs_dirs.dedup();

    crate::tree_bundle::TreePackExclusions {
        skip_standard_dirs: true,
        skip_cargo_markers: true,
        excluded_abs_dirs,
        ..Default::default()
    }
}

fn push_link_tok<'a>(tok: &'a str, out: &mut Vec<&'a str>) {
    out.push(tok);
    if let Some(wl) = tok.strip_prefix("-Wl,") {
        for part in wl.split(',') {
            out.push(part);
            if let Some((_, after)) = part.split_once('=') {
                out.push(after);
            }
        }
    } else if let Some((_, after)) = tok.split_once('=') {
        out.push(after);
    }
}

fn process_codegen_val<'a>(val: &'a str, out: &mut Vec<&'a str>) {
    let (raw_key, rhs) = match val.split_once('=') {
        Some((k, v)) => (k, Some(v)),
        None => (val, None),
    };
    let key = raw_key.replace('_', "-");
    if key == "link-args" {
        if let Some(v) = rhs {
            for w in v.split_whitespace() {
                push_link_tok(w, out);
            }
        }
    } else if let Some(v) = rhs {
        push_link_tok(v, out);
    }
}

fn iter_cli_path_tokens(normalized_args: &[String]) -> Vec<&str> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < normalized_args.len() {
        let arg = &normalized_args[i];
        if arg == "--remap-path-prefix" {
            i += 2;
            continue;
        }
        if arg.starts_with("--remap-path-prefix=") {
            i += 1;
            continue;
        }
        if arg == "-C" || arg == "--codegen" {
            if let Some(val) = normalized_args.get(i + 1) {
                process_codegen_val(val, &mut out);
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if let Some(val) = arg.strip_prefix("--codegen=") {
            process_codegen_val(val, &mut out);
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("-C") {
            process_codegen_val(val, &mut out);
            i += 1;
            continue;
        }
        out.push(arg.as_str());
        if let Some((_, after)) = arg.split_once('=') {
            out.push(after);
        }
        i += 1;
    }
    out
}

fn build_out_dir_tree_exclusions(
    odir_norm: &Path,
    classified: &ClassifiedRemote,
    out_dir_hygiene: bool,
) -> crate::tree_bundle::TreePackExclusions {
    if !out_dir_hygiene {
        return crate::tree_bundle::TreePackExclusions::default();
    }

    let odir_canon = crate::platform::canonicalize_clean(odir_norm).ok();

    let mut dedup_archive_rel_dirs = Vec::new();
    for dir in &classified.native_search_dirs {
        let dir_norm = lexical_normalize(&dir.path);
        let rel_opt: Option<PathBuf> = dir_norm
            .strip_prefix(odir_norm)
            .ok()
            .map(Path::to_path_buf)
            .or_else(|| {
                odir_canon.as_ref().and_then(|odir_c| {
                    crate::platform::canonicalize_clean(&dir.path)
                        .ok()
                        .and_then(|c| c.strip_prefix(odir_c).ok().map(Path::to_path_buf))
                })
            });
        if let Some(rel) = rel_opt {
            if rel.as_os_str().is_empty() {
                dedup_archive_rel_dirs.push(String::new());
            } else if let Some(rel_str) = all_normal_components(&rel) {
                dedup_archive_rel_dirs.push(rel_str);
            }
        }
    }

    let mut keep_rel_paths = Vec::new();
    let canon_out_prefix = format!("{}/out/", crate::proto::CANONICAL_PREFIX);
    for tok in iter_cli_path_tokens(&classified.normalized_args) {
        if let Some(rest) = tok.strip_prefix(&canon_out_prefix) {
            let norm_rel = lexical_normalize(Path::new(rest));
            if let Some(s) = all_normal_components(&norm_rel)
                && !s.is_empty()
            {
                keep_rel_paths.push(s);
            }
        } else if Path::new(tok).is_absolute() {
            let tok_norm = lexical_normalize(Path::new(tok));
            let rel_opt: Option<PathBuf> = tok_norm
                .strip_prefix(odir_norm)
                .ok()
                .map(Path::to_path_buf)
                .or_else(|| {
                    odir_canon.as_ref().and_then(|odir_c| {
                        tok_norm
                            .strip_prefix(odir_c)
                            .ok()
                            .map(Path::to_path_buf)
                            .or_else(|| {
                                crate::platform::canonicalize_clean(&tok_norm)
                                    .ok()
                                    .and_then(|c| c.strip_prefix(odir_c).ok().map(Path::to_path_buf))
                            })
                    })
                });
            if let Some(rel) = rel_opt
                && let Some(s) = all_normal_components(&rel)
                && !s.is_empty()
            {
                keep_rel_paths.push(s);
            }
        }
    }

    if let Ok(rel) = classified.input_rs_abs.strip_prefix(odir_norm)
        && let Some(s) = all_normal_components(rel)
        && !s.is_empty()
    {
        keep_rel_paths.push(s);
    }

    dedup_archive_rel_dirs.sort();
    dedup_archive_rel_dirs.dedup();
    keep_rel_paths.sort();
    keep_rel_paths.dedup();

    crate::tree_bundle::TreePackExclusions {
        out_dir_hygiene: true,
        dedup_archive_rel_dirs,
        keep_rel_paths,
        ..Default::default()
    }
}

fn cli_args_reference_out_dir(odir: &Path, classified: &ClassifiedRemote) -> bool {
    let canonical_out_prefix = format!("{}/out", crate::proto::CANONICAL_PREFIX);
    let odir_norm = lexical_normalize(odir);
    let odir_norm_str = odir_norm.to_string_lossy();
    let odir_canon_str = crate::platform::canonicalize_clean(&odir_norm)
        .ok()
        .map(|p| p.to_string_lossy().into_owned());

    iter_cli_path_tokens(&classified.normalized_args)
        .into_iter()
        .any(|tok| {
        tok.contains(&canonical_out_prefix)
            || (!odir_norm_str.is_empty()
                && odir_norm_str != "/"
                && tok.contains(odir_norm_str.as_ref()))
            || odir_canon_str
                .as_deref()
                .is_some_and(|c| !c.is_empty() && c != "/" && tok.contains(c))
    })
}

fn extract_native_dir_cli_referenced_files(
    dir: &SearchDir,
    classified: &ClassifiedRemote,
) -> HashSet<String> {
    let dir_norm = lexical_normalize(&dir.path);
    let dir_canon = crate::platform::canonicalize_clean(&dir.path).ok();
    let canon_native_prefix = format!("{}/native/{}/", crate::proto::CANONICAL_PREFIX, dir.idx);
    let mut out = HashSet::new();

    for tok in iter_cli_path_tokens(&classified.normalized_args) {
        if let Some(rest) = tok.strip_prefix(&canon_native_prefix) {
            if !rest.is_empty()
                && !rest.contains('/')
                && rest != "."
                && rest != ".."
                && !rest.contains('\0')
            {
                out.insert(rest.to_string());
            }
        } else if Path::new(tok).is_absolute() {
            let tok_norm = lexical_normalize(Path::new(tok));
            let rel_opt: Option<PathBuf> = tok_norm
                .strip_prefix(&dir_norm)
                .ok()
                .map(Path::to_path_buf)
                .or_else(|| {
                    dir_canon.as_ref().and_then(|dir_c| {
                        tok_norm
                            .strip_prefix(dir_c)
                            .ok()
                            .map(Path::to_path_buf)
                            .or_else(|| {
                                crate::platform::canonicalize_clean(&tok_norm)
                                    .ok()
                                    .and_then(|c| c.strip_prefix(dir_c).ok().map(Path::to_path_buf))
                            })
                    })
                });
            if let Some(rel) = rel_opt {
                let mut comps = rel.components();
                if let (Some(Component::Normal(name)), None) = (comps.next(), comps.next())
                    && let Some(name_str) = name.to_str()
                    && !name_str.contains('\0')
                {
                    out.insert(name_str.to_string());
                }
            }
        }
    }

    out
}

fn native_dir_entry_allowed(
    path: &Path,
    filename: &str,
    classified: &ClassifiedRemote,
    cli_ref_files: &HashSet<String>,
    out_dir_hygiene: bool,
) -> bool {
    let ext = path.extension().and_then(|e| e.to_str());
    let is_archive_ext = ext.is_some_and(|e| {
        e.eq_ignore_ascii_case("a")
            || e.eq_ignore_ascii_case("lib")
            || (!out_dir_hygiene && (e.eq_ignore_ascii_case("o") || e.eq_ignore_ascii_case("obj")))
    });
    let is_verbatim = classified
        .verbatim_static_files
        .iter()
        .any(|v| v.eq_ignore_ascii_case(filename));
    let is_cli_ref = out_dir_hygiene && cli_ref_files.contains(filename);
    is_archive_ext || is_verbatim || is_cli_ref
}

/// Returns `true` when `dir` is a transitive `-L native=<other_crate_out_dir>` search path
/// propagated by Cargo to a non-linking `lib`/`rlib` crate that does not request any native
/// libraries on its CLI (`-l ...`, verbatim static files, or `-C link-arg=` file refs) and
/// does not own `dir` under its own `OUT_DIR`.
///
/// Skipping these unused archives prevents hashing/uploading transitive static libraries
/// into pure-Rust `.rlib` action keys (and ensures Run 1A speculative `build.rs` builds and
/// Run 1D cached `build.rs` builds produce identical `input_manifest`s for downstream crates).
fn can_skip_transitive_native_search_dir(
    dir: &SearchDir,
    classified: &ClassifiedRemote,
    out_dir_env_norm: Option<&Path>,
    out_dir_hygiene: bool,
) -> bool {
    if !out_dir_hygiene {
        return false;
    }
    if classified.remote_link_kind != crate::client::classify::RemoteLinkKind::None {
        return false;
    }
    if !classified.cli_native_libs.is_empty() || !classified.verbatim_static_files.is_empty() {
        return false;
    }
    if !extract_native_dir_cli_referenced_files(dir, classified).is_empty() {
        return false;
    }
    if let Some(own_out_dir) = out_dir_env_norm {
        let dir_norm = lexical_normalize(&dir.path);
        if dir_norm.starts_with(own_out_dir) {
            return false;
        }
        if let (Ok(dir_c), Ok(out_c)) = (
            crate::platform::canonicalize_clean(&dir.path),
            crate::platform::canonicalize_clean(own_out_dir),
        ) && dir_c.starts_with(&out_c)
        {
            return false;
        }
    }
    true
}

/// Collects and sorts all allowed regular files in `dir` for deterministic emission.
/// Returns `Ok(Vec::new())` if `dir` does not exist on disk.
fn collect_allowed_native_dir_entries(
    dir: &SearchDir,
    classified: &ClassifiedRemote,
    out_dir_hygiene: bool,
) -> Result<Vec<(String, PathBuf, bool)>, InputCollectionError> {
    let entries = match fs::read_dir(&dir.path) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(InputCollectionError::IoError),
    };
    let cli_ref_files = if out_dir_hygiene {
        extract_native_dir_cli_referenced_files(dir, classified)
    } else {
        HashSet::new()
    };
    let mut collected = Vec::new();
    for entry_res in entries {
        let entry = entry_res.map_err(|_| InputCollectionError::IoError)?;
        let path = entry.path();
        let meta = match fs::metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return Err(InputCollectionError::IoError),
        };
        if !meta.is_file() {
            continue;
        }
        let Some(filename) = entry.file_name().to_str().map(ToOwned::to_owned) else {
            continue;
        };
        if filename.contains('\0') {
            continue;
        }
        if !native_dir_entry_allowed(&path, &filename, classified, &cli_ref_files, out_dir_hygiene)
        {
            continue;
        }
        let is_executable = crate::platform::metadata_is_unix_executable(&meta);
        collected.push((filename, path, is_executable));
    }
    collected.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(collected)
}

/// Computes deterministic exact-case alias paths for `windows-msvc` static libs so
/// case-sensitive Linux workers find the requested casing even when Windows disk casing differs.
fn collect_windows_static_lib_aliases<'a, T>(
    dir_idx: usize,
    effective_target: &str,
    cli_native_libs: &[crate::client::dag::NativeLibSpec],
    seen_filenames: &mut HashSet<String>,
    emitted_entries: &'a [(String, T, bool)],
) -> Vec<(String, &'a T, bool)> {
    let mut aliases = Vec::new();
    if !crate::toolchain::is_windows_msvc_target(effective_target) {
        return aliases;
    }
    for spec in cli_native_libs {
        if spec.kind != crate::client::dag::NativeLibKind::Static {
            continue;
        }
        for expected in crate::toolchain::static_lib_candidate_filenames(
            &spec.name,
            spec.verbatim,
            effective_target,
        ) {
            if seen_filenames.contains(&expected) {
                break;
            }
            if let Some((_, payload, is_executable)) = emitted_entries
                .iter()
                .find(|(fname, _, _)| fname.eq_ignore_ascii_case(&expected))
            {
                if seen_filenames.insert(expected.clone()) {
                    aliases.push((
                        format!("native/{dir_idx}/{expected}"),
                        payload,
                        *is_executable,
                    ));
                }
                break;
            }
        }
    }
    aliases
}

pub fn collect_cargo_inputs(
    classified: &ClassifiedRemote,
    resolved_deps: &ResolvedDeps,
    manifest_dir: Option<&Path>,
    out_dir_env: Option<&Path>,
    max_source_bytes: u64,
) -> Option<CollectedCargoInputs> {
    collect_cargo_inputs_with_options(
        classified,
        resolved_deps,
        manifest_dir,
        out_dir_env,
        max_source_bytes,
        CollectOptions::default(),
    )
}

pub fn collect_cargo_inputs_with_mode(
    classified: &ClassifiedRemote,
    resolved_deps: &ResolvedDeps,
    manifest_dir: Option<&Path>,
    out_dir_env: Option<&Path>,
    max_source_bytes: u64,
    use_tree_bundles: bool,
) -> Option<CollectedCargoInputs> {
    collect_cargo_inputs_with_options(
        classified,
        resolved_deps,
        manifest_dir,
        out_dir_env,
        max_source_bytes,
        CollectOptions {
            use_tree_bundles,
            out_dir_hygiene: true,
            skip_unused_out_dir: false,
        },
    )
}

pub fn collect_cargo_inputs_with_options(
    classified: &ClassifiedRemote,
    resolved_deps: &ResolvedDeps,
    manifest_dir: Option<&Path>,
    out_dir_env: Option<&Path>,
    max_source_bytes: u64,
    options: CollectOptions,
) -> Option<CollectedCargoInputs> {
    try_collect_cargo_inputs_with_options(
        classified,
        resolved_deps,
        manifest_dir,
        out_dir_env,
        max_source_bytes,
        options,
    )
    .ok()
}

pub fn try_collect_cargo_inputs_with_options(
    classified: &ClassifiedRemote,
    resolved_deps: &ResolvedDeps,
    manifest_dir: Option<&Path>,
    out_dir_env: Option<&Path>,
    max_source_bytes: u64,
    options: CollectOptions,
) -> Result<CollectedCargoInputs, InputCollectionError> {
    let use_tree_bundles = options.use_tree_bundles;
    let out_dir_env_norm = out_dir_env.map(lexical_normalize);
    let mut input_manifest = Vec::new();
    let mut blob_bytes: HashMap<String, Vec<u8>> = HashMap::new();
    let mut blob_paths: HashMap<String, PathBuf> = HashMap::new();
    let mut stub_input_paths: HashMap<String, PathBuf> = HashMap::new();
    let mut tree_bundle_specs: HashMap<String, TreeBundleSpec> = HashMap::new();
    let mut source_bytes: u64 = 0;
    let bundle_dirs = use_tree_bundles && manifest_dir.is_some();

    let (client_src_root, rel_rs_canonical, src_file_bytes) = if let Some(mdir) = manifest_dir {
        let mdir_norm = lexical_normalize(mdir);
        let rel_rs = classified
            .input_rs_abs
            .strip_prefix(&mdir_norm)
            .map_err(|_| InputCollectionError::Other)?;
        let rel_rs_canonical =
            all_normal_components(rel_rs).ok_or(InputCollectionError::Other)?;
        let excluded_member_dirs = workspace_excluded_member_dirs(&mdir_norm);

        let src_bytes = if bundle_dirs {
            let exclusions = build_manifest_tree_exclusions(
                &mdir_norm,
                classified,
                out_dir_env_norm.as_ref(),
                excluded_member_dirs,
            );
            let packed = crate::tree_bundle::pack_directory(
                &mdir_norm,
                &exclusions,
                Some(&rel_rs_canonical),
                max_source_bytes,
            )
            .map_err(|_| InputCollectionError::IoError)?
            .ok_or(InputCollectionError::SrcBudgetExceeded)?;
            if !packed.saw_tracked_path {
                return Err(InputCollectionError::Other);
            }
            let total_src_bytes = packed.total_file_bytes;
            let byte_len = packed.bytes.len() as u64;
            blob_bytes
                .entry(packed.digest.clone())
                .or_insert(packed.bytes);
            tree_bundle_specs
                .entry(packed.digest.clone())
                .or_insert(TreeBundleSpec {
                    root: mdir_norm.clone(),
                    exclusions,
                    max_bytes: max_source_bytes,
                    byte_len,
                });
            input_manifest.push(InputFile {
                canonical_path: "src".to_string(),
                kind: InputKind::TreeBundle as i32,
                is_executable: false,
                digest: packed.digest,
                symlink_target: String::new(),
            });
            total_src_bytes
        } else {
            let saw_input_rs = walk_source_tree(
                &mdir_norm,
                "src",
                |e| {
                    manifest_dir_filter_allows(
                        e,
                        classified,
                        out_dir_env_norm.as_ref(),
                        &excluded_member_dirs,
                    )
                },
                None,
                Some(&rel_rs_canonical),
                &mut source_bytes,
                max_source_bytes,
                &mut input_manifest,
                &mut blob_bytes,
                &mut blob_paths,
            )
            .map_err(|e| e.into_input_error(InputCollectionError::SrcBudgetExceeded))?;

            if !saw_input_rs {
                return Err(InputCollectionError::Other);
            }
            source_bytes
        };
        (mdir_norm, rel_rs_canonical, src_bytes)
    } else {
        let meta =
            fs::metadata(&classified.input_rs_abs).map_err(|_| InputCollectionError::IoError)?;
        if !meta.is_file() {
            return Err(InputCollectionError::Other);
        }
        if source_bytes
            .checked_add(meta.len())
            .ok_or(InputCollectionError::SrcBudgetExceeded)?
            > max_source_bytes
        {
            return Err(InputCollectionError::SrcBudgetExceeded);
        }
        let data = fs::read(&classified.input_rs_abs).map_err(|_| InputCollectionError::IoError)?;
        source_bytes = source_bytes
            .checked_add(data.len() as u64)
            .ok_or(InputCollectionError::SrcBudgetExceeded)?;
        if source_bytes > max_source_bytes {
            return Err(InputCollectionError::SrcBudgetExceeded);
        }
        let filename = classified
            .input_rs_abs
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(InputCollectionError::Other)?;
        if filename.contains('\0') {
            return Err(InputCollectionError::Other);
        }
        let client_src_root = classified
            .input_rs_abs
            .parent()
            .unwrap_or_else(|| Path::new("/"))
            .to_path_buf();
        let digest = blake3::hash(&data).to_hex().to_string();
        let is_executable = crate::platform::metadata_is_unix_executable(&meta);
        blob_bytes.insert(digest.clone(), data);
        blob_paths
            .entry(digest.clone())
            .or_insert_with(|| classified.input_rs_abs.clone());
        input_manifest.push(InputFile {
            canonical_path: format!("src/{filename}"),
            kind: InputKind::Regular as i32,
            is_executable,
            digest,
            symlink_target: String::new(),
        });
        (client_src_root, filename.to_string(), source_bytes)
    };

    if let Some(odir) = out_dir_env_norm.as_deref() {
        match fs::symlink_metadata(odir) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(InputCollectionError::OutDirSymlink);
            }
            Ok(meta) if meta.is_dir() => {
                let out_exclusions = build_out_dir_tree_exclusions(
                    odir,
                    classified,
                    options.out_dir_hygiene,
                );
                let skip_out_dir = options.out_dir_hygiene
                    && options.skip_unused_out_dir
                    && out_exclusions.keep_rel_paths.is_empty()
                    && !cli_args_reference_out_dir(odir, classified);
                if !skip_out_dir {
                    if bundle_dirs {
                        let out_max_bytes = max_source_bytes.saturating_sub(src_file_bytes);
                        let packed = crate::tree_bundle::pack_directory(
                            odir,
                            &out_exclusions,
                            None,
                            out_max_bytes,
                        )
                        .map_err(|_| InputCollectionError::IoError)?
                        .ok_or(InputCollectionError::OutDirBudgetExceeded)?;
                        if packed.entry_count > 0 {
                            let byte_len = packed.bytes.len() as u64;
                            blob_bytes
                                .entry(packed.digest.clone())
                                .or_insert(packed.bytes);
                            tree_bundle_specs
                                .entry(packed.digest.clone())
                                .or_insert(TreeBundleSpec {
                                    root: odir.to_path_buf(),
                                    exclusions: out_exclusions,
                                    max_bytes: out_max_bytes,
                                    byte_len,
                                });
                            input_manifest.push(InputFile {
                                canonical_path: "out".to_string(),
                                kind: InputKind::TreeBundle as i32,
                                is_executable: false,
                                digest: packed.digest,
                                symlink_target: String::new(),
                            });
                        }
                    } else {
                        walk_source_tree(
                            odir,
                            "out",
                            |e| crate::tree_bundle::tree_dir_allowed(odir, e, &out_exclusions),
                            Some(&out_exclusions),
                            None,
                            &mut source_bytes,
                            max_source_bytes,
                            &mut input_manifest,
                            &mut blob_bytes,
                            &mut blob_paths,
                        )
                        .map_err(|e| e.into_input_error(InputCollectionError::OutDirBudgetExceeded))?;
                    }
                }
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(InputCollectionError::IoError),
        }
    }

    for dep in &resolved_deps.files {
        if dep.is_stub {
            stub_input_paths
                .entry(dep.digest.clone())
                .or_insert_with(|| dep.local_path.clone());
        } else {
            if !blob_bytes.contains_key(&dep.digest) {
                let bytes = fs::read(&dep.local_path).map_err(|_| InputCollectionError::IoError)?;
                if blake3::hash(&bytes).to_hex().as_str() != dep.digest {
                    return Err(InputCollectionError::IoError);
                }
                blob_bytes.insert(dep.digest.clone(), bytes);
            }
            blob_paths
                .entry(dep.digest.clone())
                .or_insert_with(|| dep.local_path.clone());
        }
        input_manifest.push(InputFile {
            canonical_path: dep.canonical_path.clone(),
            kind: InputKind::Regular as i32,
            is_executable: dep.is_executable,
            digest: dep.digest.clone(),
            symlink_target: String::new(),
        });
    }

    let effective_target = classified
        .target_triple
        .as_deref()
        .or_else(|| crate::toolchain::native_host_default_target_triple())
        .unwrap_or("");
    for dir in &classified.native_search_dirs {
        if can_skip_transitive_native_search_dir(
            dir,
            classified,
            out_dir_env_norm.as_deref(),
            options.out_dir_hygiene,
        ) {
            continue;
        }
        let dir_entries =
            collect_allowed_native_dir_entries(dir, classified, options.out_dir_hygiene)?;
        if dir_entries.is_empty() {
            continue;
        }
        let mut seen_filenames = HashSet::with_capacity(dir_entries.len());
        let mut emitted_entries: Vec<(String, String, bool)> =
            Vec::with_capacity(dir_entries.len());
        for (filename, path, is_executable) in dir_entries {
            let bytes = fs::read(&path).map_err(|_| InputCollectionError::IoError)?;
            let digest = blake3::hash(&bytes).to_hex().to_string();
            blob_bytes.entry(digest.clone()).or_insert(bytes);
            blob_paths.entry(digest.clone()).or_insert(path);
            input_manifest.push(InputFile {
                canonical_path: format!("native/{}/{filename}", dir.idx),
                kind: InputKind::Regular as i32,
                is_executable,
                digest: digest.clone(),
                symlink_target: String::new(),
            });
            seen_filenames.insert(filename.clone());
            emitted_entries.push((filename, digest, is_executable));
        }
        for (alias_canonical, matched_digest, matched_exec) in collect_windows_static_lib_aliases(
            dir.idx,
            effective_target,
            &classified.cli_native_libs,
            &mut seen_filenames,
            &emitted_entries,
        ) {
            input_manifest.push(InputFile {
                canonical_path: alias_canonical,
                kind: InputKind::Regular as i32,
                is_executable: matched_exec,
                digest: matched_digest.clone(),
                symlink_target: String::new(),
            });
        }
    }

    stub_input_paths.retain(|digest, _| {
        !blob_bytes.contains_key(digest)
            && !blob_paths.contains_key(digest)
            && !tree_bundle_specs.contains_key(digest)
    });

    input_manifest.sort_by(|a, b| a.canonical_path.cmp(&b.canonical_path));

    Ok(CollectedCargoInputs {
        input_manifest,
        blob_bytes,
        blob_paths,
        stub_input_paths,
        tree_bundle_specs,
        client_src_root,
        rel_rs_canonical,
        has_so_inputs: resolved_deps.has_so_inputs,
        source_bytes: src_file_bytes,
    })
}

/// Collects Cargo inputs without loading file bytes into shim memory, batch-hashing
/// pending regular files via the local daemon's `FileHashCache`.
pub async fn collect_cargo_inputs_with_daemon(
    classified: &ClassifiedRemote,
    resolved_deps: &ResolvedDeps,
    manifest_dir: Option<&Path>,
    out_dir_env: Option<&Path>,
    max_source_bytes: u64,
    daemon: &DaemonClient,
) -> Option<CollectedCargoInputs> {
    collect_cargo_inputs_with_daemon_options(
        classified,
        resolved_deps,
        manifest_dir,
        out_dir_env,
        max_source_bytes,
        daemon,
        CollectOptions::default(),
    )
    .await
}

pub async fn collect_cargo_inputs_with_daemon_mode(
    classified: &ClassifiedRemote,
    resolved_deps: &ResolvedDeps,
    manifest_dir: Option<&Path>,
    out_dir_env: Option<&Path>,
    max_source_bytes: u64,
    daemon: &DaemonClient,
    use_tree_bundles: bool,
) -> Option<CollectedCargoInputs> {
    collect_cargo_inputs_with_daemon_options(
        classified,
        resolved_deps,
        manifest_dir,
        out_dir_env,
        max_source_bytes,
        daemon,
        CollectOptions {
            use_tree_bundles,
            out_dir_hygiene: true,
            skip_unused_out_dir: false,
        },
    )
    .await
}

pub async fn collect_cargo_inputs_with_daemon_options(
    classified: &ClassifiedRemote,
    resolved_deps: &ResolvedDeps,
    manifest_dir: Option<&Path>,
    out_dir_env: Option<&Path>,
    max_source_bytes: u64,
    daemon: &DaemonClient,
    options: CollectOptions,
) -> Option<CollectedCargoInputs> {
    try_collect_cargo_inputs_with_daemon_options(
        classified,
        resolved_deps,
        manifest_dir,
        out_dir_env,
        max_source_bytes,
        daemon,
        options,
    )
    .await
    .ok()
}

pub async fn try_collect_cargo_inputs_with_daemon_options(
    classified: &ClassifiedRemote,
    resolved_deps: &ResolvedDeps,
    manifest_dir: Option<&Path>,
    out_dir_env: Option<&Path>,
    max_source_bytes: u64,
    daemon: &DaemonClient,
    options: CollectOptions,
) -> Result<CollectedCargoInputs, InputCollectionError> {
    let use_tree_bundles = options.use_tree_bundles;
    let out_dir_env_norm = out_dir_env.map(lexical_normalize);
    let mut input_manifest = Vec::new();
    let mut pending_files: Vec<PendingRegularFile> = Vec::new();
    let mut blob_paths: HashMap<String, PathBuf> = HashMap::new();
    let mut stub_input_paths: HashMap<String, PathBuf> = HashMap::new();
    let mut tree_bundle_specs: HashMap<String, TreeBundleSpec> = HashMap::new();
    let mut source_bytes: u64 = 0;
    let bundle_dirs = use_tree_bundles && manifest_dir.is_some();

    let (client_src_root, rel_rs_canonical, src_file_bytes) = if let Some(mdir) = manifest_dir {
        let mdir_norm = lexical_normalize(mdir);
        let rel_rs = classified
            .input_rs_abs
            .strip_prefix(&mdir_norm)
            .map_err(|_| InputCollectionError::Other)?;
        let rel_rs_canonical =
            all_normal_components(rel_rs).ok_or(InputCollectionError::Other)?;
        let excluded_member_dirs = workspace_excluded_member_dirs(&mdir_norm);

        let src_bytes = if bundle_dirs {
            let exclusions = build_manifest_tree_exclusions(
                &mdir_norm,
                classified,
                out_dir_env_norm.as_ref(),
                excluded_member_dirs,
            );
            let packed = daemon
                .pack_tree_bundle(
                    &mdir_norm,
                    &exclusions,
                    Some(&rel_rs_canonical),
                    max_source_bytes,
                )
                .await
                .map_err(|_| InputCollectionError::IoError)?
                .ok_or(InputCollectionError::SrcBudgetExceeded)?;
            if !packed.saw_tracked_path {
                return Err(InputCollectionError::Other);
            }
            let total_src_bytes = packed.total_file_bytes;
            tree_bundle_specs
                .entry(packed.digest.clone())
                .or_insert(TreeBundleSpec {
                    root: mdir_norm.clone(),
                    exclusions,
                    max_bytes: max_source_bytes,
                    byte_len: packed.byte_len,
                });
            input_manifest.push(InputFile {
                canonical_path: "src".to_string(),
                kind: InputKind::TreeBundle as i32,
                is_executable: false,
                digest: packed.digest,
                symlink_target: String::new(),
            });
            total_src_bytes
        } else {
            let saw_input_rs = walk_source_tree_pending(
                &mdir_norm,
                "src",
                |e| {
                    manifest_dir_filter_allows(
                        e,
                        classified,
                        out_dir_env_norm.as_ref(),
                        &excluded_member_dirs,
                    )
                },
                None,
                Some(&rel_rs_canonical),
                &mut source_bytes,
                max_source_bytes,
                &mut input_manifest,
                &mut pending_files,
            )
            .map_err(|e| e.into_input_error(InputCollectionError::SrcBudgetExceeded))?;

            if !saw_input_rs {
                return Err(InputCollectionError::Other);
            }
            source_bytes
        };
        (mdir_norm, rel_rs_canonical, src_bytes)
    } else {
        let meta =
            fs::metadata(&classified.input_rs_abs).map_err(|_| InputCollectionError::IoError)?;
        if !meta.is_file() {
            return Err(InputCollectionError::Other);
        }
        source_bytes = source_bytes
            .checked_add(meta.len())
            .ok_or(InputCollectionError::SrcBudgetExceeded)?;
        if source_bytes > max_source_bytes {
            return Err(InputCollectionError::SrcBudgetExceeded);
        }
        let filename = classified
            .input_rs_abs
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(InputCollectionError::Other)?;
        if filename.contains('\0') {
            return Err(InputCollectionError::Other);
        }
        let client_src_root = classified
            .input_rs_abs
            .parent()
            .unwrap_or_else(|| Path::new("/"))
            .to_path_buf();
        let is_executable = crate::platform::metadata_is_unix_executable(&meta);
        pending_files.push(PendingRegularFile {
            path: classified.input_rs_abs.clone(),
            canonical_path: format!("src/{filename}"),
            is_executable,
        });
        (client_src_root, filename.to_string(), source_bytes)
    };

    if let Some(odir) = out_dir_env_norm.as_deref() {
        match fs::symlink_metadata(odir) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(InputCollectionError::OutDirSymlink);
            }
            Ok(meta) if meta.is_dir() => {
                let out_exclusions = build_out_dir_tree_exclusions(
                    odir,
                    classified,
                    options.out_dir_hygiene,
                );
                let skip_out_dir = options.out_dir_hygiene
                    && options.skip_unused_out_dir
                    && out_exclusions.keep_rel_paths.is_empty()
                    && !cli_args_reference_out_dir(odir, classified);
                if !skip_out_dir {
                    if bundle_dirs {
                        let out_max_bytes = max_source_bytes.saturating_sub(src_file_bytes);
                        let packed = daemon
                            .pack_tree_bundle(odir, &out_exclusions, None, out_max_bytes)
                            .await
                            .map_err(|_| InputCollectionError::IoError)?
                            .ok_or(InputCollectionError::OutDirBudgetExceeded)?;
                        if packed.entry_count > 0 {
                            tree_bundle_specs
                                .entry(packed.digest.clone())
                                .or_insert(TreeBundleSpec {
                                    root: odir.to_path_buf(),
                                    exclusions: out_exclusions,
                                    max_bytes: out_max_bytes,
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
                    } else {
                        walk_source_tree_pending(
                            odir,
                            "out",
                            |e| crate::tree_bundle::tree_dir_allowed(odir, e, &out_exclusions),
                            Some(&out_exclusions),
                            None,
                            &mut source_bytes,
                            max_source_bytes,
                            &mut input_manifest,
                            &mut pending_files,
                        )
                        .map_err(|e| e.into_input_error(InputCollectionError::OutDirBudgetExceeded))?;
                    }
                }
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(InputCollectionError::IoError),
        }
    }

    let effective_target = classified
        .target_triple
        .as_deref()
        .or_else(|| crate::toolchain::native_host_default_target_triple())
        .unwrap_or("");
    for dir in &classified.native_search_dirs {
        if can_skip_transitive_native_search_dir(
            dir,
            classified,
            out_dir_env_norm.as_deref(),
            options.out_dir_hygiene,
        ) {
            continue;
        }
        let dir_entries =
            collect_allowed_native_dir_entries(dir, classified, options.out_dir_hygiene)?;
        if dir_entries.is_empty() {
            continue;
        }
        let mut seen_filenames = HashSet::with_capacity(dir_entries.len());
        for (filename, path, is_executable) in &dir_entries {
            pending_files.push(PendingRegularFile {
                path: path.clone(),
                canonical_path: format!("native/{}/{filename}", dir.idx),
                is_executable: *is_executable,
            });
            seen_filenames.insert(filename.clone());
        }
        for (alias_canonical, matched_path, matched_exec) in collect_windows_static_lib_aliases(
            dir.idx,
            effective_target,
            &classified.cli_native_libs,
            &mut seen_filenames,
            &dir_entries,
        ) {
            pending_files.push(PendingRegularFile {
                path: matched_path.clone(),
                canonical_path: alias_canonical,
                is_executable: matched_exec,
            });
        }
    }

    if !pending_files.is_empty() {
        let pending_paths: Vec<PathBuf> = pending_files.iter().map(|f| f.path.clone()).collect();
        let digests: Vec<Option<String>> = match daemon.hash_files(&pending_paths).await {
            Ok(d) if d.len() == pending_files.len() => d,
            _ => tokio::task::spawn_blocking(move || {
                let mut cache: HashMap<PathBuf, Option<String>> =
                    HashMap::with_capacity(pending_paths.len());
                for p in &pending_paths {
                    if !cache.contains_key(p) {
                        cache.insert(p.clone(), DagStore::hash_file(p).ok());
                    }
                }
                pending_paths
                    .into_iter()
                    .map(|p| cache.get(&p).and_then(|v| v.clone()))
                    .collect::<Vec<_>>()
            })
            .await
            .map_err(|_| InputCollectionError::IoError)?,
        };

        for (pending, maybe_digest) in pending_files.into_iter().zip(digests) {
            let digest = maybe_digest.ok_or(InputCollectionError::IoError)?;
            blob_paths.entry(digest.clone()).or_insert(pending.path);
            input_manifest.push(InputFile {
                canonical_path: pending.canonical_path,
                kind: InputKind::Regular as i32,
                is_executable: pending.is_executable,
                digest,
                symlink_target: String::new(),
            });
        }
    }

    for dep in &resolved_deps.files {
        if dep.is_stub {
            stub_input_paths
                .entry(dep.digest.clone())
                .or_insert_with(|| dep.local_path.clone());
        } else {
            blob_paths
                .entry(dep.digest.clone())
                .or_insert_with(|| dep.local_path.clone());
        }
        input_manifest.push(InputFile {
            canonical_path: dep.canonical_path.clone(),
            kind: InputKind::Regular as i32,
            is_executable: dep.is_executable,
            digest: dep.digest.clone(),
            symlink_target: String::new(),
        });
    }

    stub_input_paths.retain(|digest, _| {
        !blob_paths.contains_key(digest) && !tree_bundle_specs.contains_key(digest)
    });

    input_manifest.sort_by(|a, b| a.canonical_path.cmp(&b.canonical_path));

    Ok(CollectedCargoInputs {
        input_manifest,
        blob_bytes: HashMap::new(),
        blob_paths,
        stub_input_paths,
        tree_bundle_specs,
        client_src_root,
        rel_rs_canonical,
        has_so_inputs: resolved_deps.has_so_inputs,
        source_bytes: src_file_bytes,
    })
}

fn push_in_target_native_entry(
    existing_paths: &mut HashSet<String>,
    new_entries: &mut Vec<InputFile>,
    dir_idx: usize,
    filename: &str,
    kind: InputKind,
    digest: String,
    symlink_target: String,
) -> anyhow::Result<()> {
    let canonical_path = format!("native/{dir_idx}/{filename}");
    if !existing_paths.insert(canonical_path.clone()) {
        anyhow::bail!("duplicate canonical_path in input_manifest: {canonical_path}");
    }
    new_entries.push(InputFile {
        canonical_path,
        kind: kind as i32,
        is_executable: false,
        digest,
        symlink_target,
    });
    Ok(())
}

/// Collects in-target `OUT_DIR` `.so` stubs + soname symlinks via the client daemon
/// (`CollectInTargetNativeStubs`, storing stub bytes in daemon `in_memory_blobs`), appends
/// `InputFile` entries under `native/<dir.idx>/<filename>` into `collected.input_manifest`,
/// and re-sorts `collected.input_manifest` by `canonical_path` (preserving deterministic order).
/// Rejects any `canonical_path` collision with existing manifest entries, and MUST NOT mutate
/// `collected.has_so_inputs` (`has_so_inputs` is strictly for `deps/*.so`).
pub async fn append_in_target_native_so_stubs_daemon(
    collected: &mut CollectedCargoInputs,
    native_search_dirs: &[SearchDir],
    daemon: &DaemonClient,
) -> anyhow::Result<()> {
    let mut existing_paths: HashSet<String> = collected
        .input_manifest
        .iter()
        .map(|entry| entry.canonical_path.clone())
        .collect();
    let mut new_entries = Vec::new();

    for dir in native_search_dirs {
        let metas = match daemon.collect_in_target_native_stubs(&dir.path).await? {
            Ok(m) => m,
            Err(msg) => {
                anyhow::bail!(
                    "collect_in_target_native_stubs failed for {}: {msg}",
                    dir.path.display()
                );
            }
        };
        for meta in metas {
            match meta {
                InTargetNativeStubMeta::Stub { filename, digest } => {
                    push_in_target_native_entry(
                        &mut existing_paths,
                        &mut new_entries,
                        dir.idx,
                        &filename,
                        InputKind::Regular,
                        digest,
                        String::new(),
                    )?;
                }
                InTargetNativeStubMeta::Symlink { filename, target } => {
                    push_in_target_native_entry(
                        &mut existing_paths,
                        &mut new_entries,
                        dir.idx,
                        &filename,
                        InputKind::Symlink,
                        String::new(),
                        target,
                    )?;
                }
            }
        }
    }

    if !new_entries.is_empty() {
        collected.input_manifest.extend(new_entries);
        collected
            .input_manifest
            .sort_by(|a, b| a.canonical_path.cmp(&b.canonical_path));
    }
    Ok(())
}

/// Synchronous (no-daemon) equivalent taking `&mut Vec<InputFile>` and `&mut HashMap<String, Vec<u8>>`
/// directly (so `try_remote_execute` can call it directly after `CollectedCargoInputs` is moved
/// into `req` & `blobs`!): synthesizes in-target `.so` stubs + soname symlinks via
/// `collect_in_target_native_so_entries`, inserts stub bytes into `blob_bytes`, appends
/// `InputFile` entries under `native/<dir.idx>/<filename>` into `input_manifest`, rejects
/// `canonical_path` collisions, and re-sorts `input_manifest` by `canonical_path`.
pub fn append_in_target_native_so_stubs_sync(
    input_manifest: &mut Vec<InputFile>,
    blob_bytes: &mut HashMap<String, Vec<u8>>,
    native_search_dirs: &[SearchDir],
    stub_cache: &mut ElfStubCache,
) -> anyhow::Result<()> {
    let mut existing_paths: HashSet<String> = input_manifest
        .iter()
        .map(|entry| entry.canonical_path.clone())
        .collect();
    let mut new_entries = Vec::new();
    let mut new_blobs: Vec<(String, Vec<u8>)> = Vec::new();

    for dir in native_search_dirs {
        let entries = collect_in_target_native_so_entries(&dir.path, stub_cache)?;
        for entry in entries {
            match entry {
                InTargetNativeEntry::StubBytes {
                    filename,
                    digest,
                    bytes,
                } => {
                    push_in_target_native_entry(
                        &mut existing_paths,
                        &mut new_entries,
                        dir.idx,
                        &filename,
                        InputKind::Regular,
                        digest.clone(),
                        String::new(),
                    )?;
                    new_blobs.push((digest, bytes));
                }
                InTargetNativeEntry::Symlink { filename, target } => {
                    push_in_target_native_entry(
                        &mut existing_paths,
                        &mut new_entries,
                        dir.idx,
                        &filename,
                        InputKind::Symlink,
                        String::new(),
                        target,
                    )?;
                }
            }
        }
    }

    for (digest, bytes) in new_blobs {
        blob_bytes.entry(digest).or_insert(bytes);
    }
    if !new_entries.is_empty() {
        input_manifest.extend(new_entries);
        input_manifest.sort_by(|a, b| a.canonical_path.cmp(&b.canonical_path));
    }
    Ok(())
}

const MAX_GIT_CHECKOUT_HASH_FILES: usize = 32_768;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CratesIoPackageInfo {
    pub crate_name: String,
    pub crate_version: String,
    pub package_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CargoGitCheckoutRoot {
    /// Lexical normalized `<cargo_home>/git/checkouts/<repo>-<16hex>/<rev>` directory.
    pub checkout_root: PathBuf,
    /// Relative path from `checkout_root` to `manifest_dir` using `/` separators
    /// (empty string `""` when `manifest_dir == checkout_root`, e.g. `"sys"` or `"geozero"` for subdirs).
    pub rel_subdir: String,
}

fn extract_validated_cargo_pkg_name_version<'a>(
    client_env: &'a HashMap<String, String>,
) -> Option<(&'a str, &'a str)> {
    let crate_name = client_env
        .get("CARGO_PKG_NAME")
        .map(String::as_str)
        .filter(|s| !s.is_empty())?;
    let crate_version = client_env
        .get("CARGO_PKG_VERSION")
        .map(String::as_str)
        .filter(|s| !s.is_empty())?;

    if crate_name.len() > 128
        || !crate_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }

    if crate_version.len() > 128
        || crate_version.starts_with('.')
        || crate_version.ends_with('.')
        || crate_version.contains("..")
        || !crate_version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
    {
        return None;
    }

    Some((crate_name, crate_version))
}

/// Verifies all 4 strict `crates.io` invariants (exact mirror of `detect_crates_io_hint`)
/// and computes `package_sha256` without requiring or packing a source `TreeBundle`.
pub fn detect_crates_io_package_sha256(
    manifest_dir: &Path,
    client_env: &HashMap<String, String>,
    max_source_bytes: u64,
) -> Option<CratesIoPackageInfo> {
    let (crate_name, crate_version) = extract_validated_cargo_pkg_name_version(client_env)?;

    let mdir_norm = lexical_normalize(manifest_dir);
    let expected_dir_name = format!("{crate_name}-{crate_version}");
    if mdir_norm.file_name().and_then(|n| n.to_str()) != Some(expected_dir_name.as_str()) {
        return None;
    }

    let reg_dir = mdir_norm.parent()?;
    let reg_name = reg_dir.file_name()?.to_str()?;
    let is_crates_io_reg = reg_name
        .strip_prefix("index.crates.io-")
        .is_some_and(|suffix| !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_hexdigit()))
        || reg_name == "github.com-1ecc6299db9ec823";
    if !is_crates_io_reg {
        return None;
    }

    let src_dir = reg_dir.parent()?;
    if src_dir.file_name()?.to_str()? != "src" {
        return None;
    }

    let registry_dir = src_dir.parent()?;
    if registry_dir.file_name()?.to_str()? != "registry" {
        return None;
    }

    if !fs::symlink_metadata(mdir_norm.join(".cargo-ok"))
        .ok()?
        .file_type()
        .is_file()
    {
        return None;
    }

    let crate_path = registry_dir
        .join("cache")
        .join(reg_name)
        .join(format!("{expected_dir_name}.crate"));
    let meta = fs::symlink_metadata(&crate_path).ok()?;
    if !meta.file_type().is_file() || meta.len() > max_source_bytes {
        return None;
    }

    let file = fs::File::open(&crate_path).ok()?;
    let mut reader = file.take(max_source_bytes.saturating_add(1));
    let mut hasher = sha2::Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    let mut total_read = 0u64;
    loop {
        let n = reader.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        total_read = total_read.saturating_add(n as u64);
        if total_read > max_source_bytes {
            return None;
        }
        hasher.update(&buf[..n]);
    }

    let digest = hasher.finalize();
    let mut package_sha256 = String::with_capacity(64);
    for byte in digest {
        let _ = write!(package_sha256, "{byte:02x}");
    }

    Some(CratesIoPackageInfo {
        crate_name: crate_name.to_string(),
        crate_version: crate_version.to_string(),
        package_sha256,
    })
}

/// Detects whether `manifest_dir` lies inside a verified Cargo git checkout
/// (`.../git/checkouts/<repo>-<16hex>/<rev>[/<subdir>]`) with `<rev>/.cargo-ok`
/// present as a regular file and canonical containment inside `<rev>`.
pub fn detect_cargo_git_checkout_root(manifest_dir: &Path) -> Option<CargoGitCheckoutRoot> {
    let mdir_norm = lexical_normalize(manifest_dir);
    if !fs::symlink_metadata(&mdir_norm)
        .ok()?
        .file_type()
        .is_dir()
    {
        return None;
    }

    for cur in mdir_norm.ancestors() {
        let Some(rev_name) = cur.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !(7..=40).contains(&rev_name.len())
            || !rev_name
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        {
            continue;
        }
        let Some(repo_dir) = cur.parent() else {
            continue;
        };
        let Some(repo_name) = repo_dir.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some((prefix, hash16)) = repo_name.rsplit_once('-') else {
            continue;
        };
        if prefix.is_empty()
            || hash16.len() != 16
            || !hash16
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        {
            continue;
        }
        let Some(checkouts_dir) = repo_dir.parent() else {
            continue;
        };
        if checkouts_dir.file_name().and_then(|n| n.to_str()) != Some("checkouts") {
            continue;
        }
        let Some(git_dir) = checkouts_dir.parent() else {
            continue;
        };
        if git_dir.file_name().and_then(|n| n.to_str()) != Some("git") {
            continue;
        }
        if !fs::symlink_metadata(cur).is_ok_and(|m| m.file_type().is_dir()) {
            continue;
        }
        if !fs::symlink_metadata(cur.join(".cargo-ok")).is_ok_and(|m| m.file_type().is_file()) {
            continue;
        }

        let rel = mdir_norm.strip_prefix(cur).ok()?;
        let mut rel_segments = Vec::new();
        for comp in rel.components() {
            let Component::Normal(seg) = comp else {
                return None;
            };
            let s = seg.to_str()?;
            if s.is_empty()
                || s == ".git"
                || s.contains(['=', '\\'])
                || s.chars().any(|c| c.is_ascii_control())
                || s.contains("__shardc__")
            {
                return None;
            }
            rel_segments.push(s);
        }
        let rel_subdir = rel_segments.join("/");

        let root_canon = crate::platform::canonicalize_clean(cur).ok()?;
        if !root_canon.is_dir() {
            return None;
        }
        let mdir_canon = crate::platform::canonicalize_clean(&mdir_norm).ok()?;
        if !mdir_canon.starts_with(&root_canon) {
            return None;
        }

        return Some(CargoGitCheckoutRoot {
            checkout_root: cur.to_path_buf(),
            rel_subdir,
        });
    }

    None
}

/// Computes a deterministic SHA-256 package fingerprint for a verified Cargo git
/// checkout crate's `manifest_dir` (for local build-script cache eligibility).
/// Returns `None` if `manifest_dir` is not a verified Cargo git checkout, if
/// `CARGO_PKG_NAME`/`CARGO_PKG_VERSION` are missing/invalid, or if hashing fails
/// closed (symlink escaping `manifest_dir` or targeting `.git`, special
/// file, WalkDir/IO error, or size/file-count budget exceeded).
pub fn detect_cargo_git_checkout_package_sha256(
    manifest_dir: &Path,
    client_env: &HashMap<String, String>,
    max_source_bytes: u64,
) -> Option<CratesIoPackageInfo> {
    let (crate_name, crate_version) = extract_validated_cargo_pkg_name_version(client_env)?;
    let checkout = detect_cargo_git_checkout_root(manifest_dir)?;
    let mdir_norm = lexical_normalize(manifest_dir);
    let mdir_canon = crate::platform::canonicalize_clean(&mdir_norm).ok()?;

    let mut hasher = sha2::Sha256::new();
    hasher.update(b"shardc-cargo-git-checkout-v1\0");
    hasher.update(crate_name.as_bytes());
    hasher.update(b"\0");
    hasher.update(crate_version.as_bytes());
    hasher.update(b"\0");
    hasher.update(checkout.rel_subdir.as_bytes());
    hasher.update(b"\0");

    let mut entry_count: usize = 0;
    let mut total_bytes: u64 = 0;
    let mut buf = [0u8; 16 * 1024];

    for entry_res in WalkDir::new(&mdir_norm)
        .follow_links(false)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|e| e.depth() == 0 || e.file_name() != ".git")
    {
        let entry = entry_res.ok()?;
        if entry.depth() == 0 {
            continue;
        }
        entry_count = entry_count.checked_add(1)?;
        if entry_count > MAX_GIT_CHECKOUT_HASH_FILES {
            return None;
        }

        let rel_path = entry.path().strip_prefix(&mdir_norm).ok()?;
        let rel_str = all_normal_components(rel_path)?;
        let ft = entry.file_type();
        if ft.is_dir() {
            hasher.update(b"D\0");
            hasher.update(rel_str.as_bytes());
            hasher.update(b"\0");
        } else if ft.is_file() {
            let meta = fs::symlink_metadata(entry.path()).ok()?;
            if !meta.file_type().is_file() {
                return None;
            }
            let file_len = meta.len();
            let remaining = max_source_bytes.checked_sub(total_bytes)?;
            if file_len > remaining {
                return None;
            }
            let exec_bit: u8 = u8::from(crate::platform::metadata_is_unix_executable(&meta));
            hasher.update(b"F\0");
            hasher.update(rel_str.as_bytes());
            hasher.update(b"\0");
            hasher.update([exec_bit]);
            hasher.update(file_len.to_le_bytes());

            let file = fs::File::open(entry.path()).ok()?;
            let mut reader = file.take(file_len.saturating_add(1));
            let mut bytes_read: u64 = 0;
            loop {
                let n = reader.read(&mut buf).ok()?;
                if n == 0 {
                    break;
                }
                bytes_read = bytes_read.checked_add(n as u64)?;
                hasher.update(&buf[..n]);
            }
            if bytes_read != file_len {
                return None;
            }
            total_bytes = total_bytes.checked_add(bytes_read)?;
        } else if ft.is_symlink() {
            let target = fs::read_link(entry.path()).ok()?;
            if target.is_absolute() || target.has_root() {
                return None;
            }
            let canon_target = crate::platform::canonicalize_clean(entry.path()).ok()?;
            let canon_rel = canon_target.strip_prefix(&mdir_canon).ok()?;
            if canon_rel
                .components()
                .any(|c| matches!(c, Component::Normal(s) if s == ".git"))
            {
                return None;
            }
            hasher.update(b"L\0");
            hasher.update(rel_str.as_bytes());
            hasher.update(b"\0");
            hasher.update(target.as_os_str().as_encoded_bytes());
            hasher.update(b"\0");
        } else {
            return None;
        }
    }

    let digest = hasher.finalize();
    let mut package_sha256 = String::with_capacity(64);
    for byte in digest {
        let _ = write!(package_sha256, "{byte:02x}");
    }

    Some(CratesIoPackageInfo {
        crate_name: crate_name.to_string(),
        crate_version: crate_version.to_string(),
        package_sha256,
    })
}

/// Returns a verified package fingerprint for local build-script caching: tries
/// `detect_crates_io_package_sha256` first, then `detect_cargo_git_checkout_package_sha256`.
pub fn detect_build_script_cacheable_package_sha256(
    manifest_dir: &Path,
    client_env: &HashMap<String, String>,
    max_source_bytes: u64,
) -> Option<CratesIoPackageInfo> {
    detect_crates_io_package_sha256(manifest_dir, client_env, max_source_bytes)
        .or_else(|| detect_cargo_git_checkout_package_sha256(manifest_dir, client_env, max_source_bytes))
}

/// Emits a `CratesIoHint` ONLY when ALL strict `crates.io`-only invariants hold:
/// 1. `manifest_dir` contains `.cargo-ok` as a regular file (Cargo's unpacked-registry
///    marker; real Cargo never writes `.cargo-checksum.json` inside `registry/src/`).
/// 2. `manifest_dir`'s parent directory chain matches Cargo's `crates.io` unpacked registry
///    layout: `.../registry/src/index.crates.io-<hex>` OR
///    `.../registry/src/github.com-1ecc6299db9ec823` (strictly excluding `cargo vendor`
///    and all private/alternate Cargo registries).
/// 3. `CARGO_PKG_NAME` and `CARGO_PKG_VERSION` are present and non-empty in `client_env`,
///    and `manifest_dir`'s basename equals `<CARGO_PKG_NAME>-<CARGO_PKG_VERSION>`.
/// 4. Cargo's sibling cached tarball `<registry_dir>/cache/<reg_name>/<name>-<version>.crate`
///    exists as a regular file with length `<= max_source_bytes`; `package_sha256` is
///    stream-hashed from that `.crate` file using `sha2::Sha256`.
pub fn detect_crates_io_hint(
    manifest_dir: &Path,
    bundle_digest: &str,
    client_env: &HashMap<String, String>,
    max_source_bytes: u64,
) -> Option<crate::proto::CratesIoHint> {
    if crate::cas::CasStore::validate_digest(bundle_digest).is_err() {
        return None;
    }
    let info = detect_crates_io_package_sha256(manifest_dir, client_env, max_source_bytes)?;
    Some(crate::proto::CratesIoHint {
        bundle_digest: bundle_digest.to_string(),
        crate_name: info.crate_name,
        crate_version: info.crate_version,
        package_sha256: info.package_sha256,
    })
}

fn path_has_registry_or_git_cache_layout(path: &Path, has_cargo_ok: bool) -> bool {
    let normals: Vec<&std::ffi::OsStr> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s),
            _ => None,
        })
        .collect();
    if has_cargo_ok
        && normals
            .windows(4)
            .any(|w| w[0] == "registry" && w[1] == "src" && !w[2].is_empty() && !w[3].is_empty())
    {
        return true;
    }
    normals
        .windows(3)
        .any(|w| w[0] == ".cargo" && w[1] == "git" && w[2] == "checkouts")
}

/// Returns `true` when `manifest_dir` belongs to a local workspace/path crate rather than a
/// Cargo registry or git checkout cache (or standalone `rustc` invocation without `CARGO_MANIFEST_DIR`).
pub fn detect_is_workspace_crate(
    manifest_dir: Option<&Path>,
    client_env: &HashMap<String, String>,
) -> bool {
    let Some(mdir) = manifest_dir else {
        return false;
    };
    let mdir_norm = lexical_normalize(mdir);
    let mdir_canon = crate::platform::canonicalize_clean(mdir).ok();

    let cargo_home = crate::client::env::get_env_case_insensitive(client_env, "CARGO_HOME")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            crate::client::env::get_env_case_insensitive(client_env, "HOME")
                .filter(|h| !h.is_empty())
                .or_else(|| {
                    crate::client::env::get_env_case_insensitive(client_env, "USERPROFILE")
                        .filter(|h| !h.is_empty())
                })
                .map(|h| PathBuf::from(h).join(".cargo"))
        });

    if let Some(ch) = cargo_home {
        for sub in [
            ch.join("registry").join("src"),
            ch.join("git").join("checkouts"),
        ] {
            if mdir_norm.starts_with(lexical_normalize(&sub)) {
                return false;
            }
            if let (Some(mc), Ok(sc)) = (
                mdir_canon.as_ref(),
                crate::platform::canonicalize_clean(&sub),
            ) && mc.starts_with(sc)
            {
                return false;
            }
        }
    }

    let has_cargo_ok =
        fs::symlink_metadata(mdir.join(".cargo-ok")).is_ok_and(|m| m.file_type().is_file());
    if path_has_registry_or_git_cache_layout(&mdir_norm, has_cargo_ok) {
        return false;
    }
    if let Some(mc) = mdir_canon.as_ref()
        && path_has_registry_or_git_cache_layout(mc, has_cargo_ok)
    {
        return false;
    }

    true
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::client::classify::{Classification, SearchDir, classify_rustc_args};
    use crate::client::dag::{DagStore, ResolvedDepFile};
    use tempfile::TempDir;

    fn empty_resolved_deps() -> ResolvedDeps {
        ResolvedDeps {
            files: Vec::new(),
            direct_dep_entries: Vec::new(),
            direct_extern_canonical: HashMap::new(),
            extra_dep_dirs: Vec::new(),
            has_so_inputs: false,
            has_dylib_inputs: false,
            stub_bytes_to_hydrate: 0,
            native_libs: Vec::new(),
            has_shadow_tainted_inputs: false,
        }
    }

    #[test]
    fn collect_workspace_root_skips_member_dirs_and_nested_out_dir() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws[1]");
        let sub = ws.join("crates/sub");
        let sub_excluded = ws.join("crates/ignored");
        let nested_out_dir = ws.join("gen_out");
        let target_dir = ws.join("target");

        fs::create_dir_all(ws.join("src/target")).unwrap();
        fs::create_dir_all(sub.join("src")).unwrap();
        fs::create_dir_all(sub_excluded.join("src")).unwrap();
        fs::create_dir_all(&nested_out_dir).unwrap();
        fs::create_dir_all(target_dir.join("debug/deps")).unwrap();

        fs::write(
            ws.join("Cargo.toml"),
            r#"
[package]
name = "root"
version = "0.1.0"
edition = "2024"

[workspace]
members = ["crates/*", "src"]
exclude = ["crates/ignored"]
"#,
        )
        .unwrap();
        fs::write(ws.join("src/lib.rs"), "pub mod target;\n").unwrap();
        fs::write(ws.join("src/target/mod.rs"), "pub fn ok() {}\n").unwrap();

        fs::write(
            sub.join("Cargo.toml"),
            "[package]\nname = \"sub\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        fs::write(sub.join("src/lib.rs"), "pub fn sub() {}\n").unwrap();

        fs::write(
            sub_excluded.join("Cargo.toml"),
            "[package]\nname = \"ignored\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        fs::write(sub_excluded.join("src/lib.rs"), "pub fn ignored() {}\n").unwrap();
        fs::write(nested_out_dir.join("generated.rs"), "pub const X: i32 = 1;\n").unwrap();
        fs::write(target_dir.join("debug/stale.rlib"), "stale").unwrap();

        let excluded_members = workspace_excluded_member_dirs(&ws);
        assert_eq!(excluded_members, vec![sub.clone()]);

        let args = vec![
            "--crate-name".to_string(),
            "root".to_string(),
            "--crate-type".to_string(),
            "rlib".to_string(),
            "--out-dir".to_string(),
            target_dir.join("debug/deps").to_string_lossy().into_owned(),
            "src/lib.rs".to_string(),
        ];
        let Classification::RemoteEligible(classified) = classify_rustc_args(
            &args,
            &ws,
            Some(&ws),
            Some(&nested_out_dir),
            Some(&target_dir),
            &[],
        ) else {
            panic!("expected RemoteEligible");
        };

        let collected = collect_cargo_inputs(
            &classified,
            &empty_resolved_deps(),
            Some(&ws),
            Some(&nested_out_dir),
            1024 * 1024,
        )
        .expect("collection should succeed");

        let paths: Vec<&str> = collected
            .input_manifest
            .iter()
            .map(|f| f.canonical_path.as_str())
            .collect();

        assert!(paths.contains(&"src/src/lib.rs"));
        assert!(paths.contains(&"src/src/target/mod.rs"));
        assert!(paths.contains(&"out/generated.rs"));
        assert!(!paths.iter().any(|p| p.starts_with("src/crates/sub")));
        assert!(!paths.iter().any(|p| p.starts_with("src/gen_out")));
        assert!(!paths.iter().any(|p| p.starts_with("src/target/")));
        assert_eq!(collected.rel_rs_canonical, "src/lib.rs");

        // Parent `exclude = ["crates"]` must also exclude nested member `crates/sub`.
        fs::write(
            ws.join("Cargo.toml"),
            r#"
[package]
name = "root"
version = "0.1.0"
edition = "2024"

[workspace]
members = ["crates/*", "src"]
exclude = ["crates"]
"#,
        )
        .unwrap();
        assert!(workspace_excluded_member_dirs(&ws).is_empty());

        // Symlinked OUT_DIR must return None (triggering local fallback).
        let real_out = tmp.path().join("real_out");
        let symlink_out = tmp.path().join("symlink_out");
        fs::create_dir_all(&real_out).unwrap();
        fs::write(real_out.join("generated.rs"), "pub const Y: i32 = 2;\n").unwrap();
        std::os::unix::fs::symlink(&real_out, &symlink_out).unwrap();
        assert!(
            collect_cargo_inputs(
                &classified,
                &empty_resolved_deps(),
                Some(&ws),
                Some(&symlink_out),
                1024 * 1024,
            )
            .is_none()
        );
    }

    #[test]
    fn collect_native_dir_is_non_recursive_and_includes_verbatim() {
        let tmp = TempDir::new().unwrap();
        let pkg = tmp.path().join("pkg");
        let native_dir = tmp.path().join("target/debug/build/native_out");
        let missing_dir = tmp.path().join("target/debug/build/nonexistent");
        fs::create_dir_all(pkg.join("src")).unwrap();
        fs::create_dir_all(native_dir.join("subdir")).unwrap();

        fs::write(pkg.join("src/lib.rs"), "pub fn f() {}\n").unwrap();
        fs::write(native_dir.join("libfoo.a"), b"archive-a").unwrap();
        fs::write(native_dir.join("custom.obj"), b"verbatim-obj").unwrap();
        fs::write(native_dir.join("unrelated.txt"), b"ignore").unwrap();
        fs::write(native_dir.join("subdir/bar.o"), b"nested-o").unwrap();

        let args = vec![
            "--crate-type".to_string(),
            "rlib".to_string(),
            "--out-dir".to_string(),
            tmp.path()
                .join("target/debug/deps")
                .to_string_lossy()
                .into_owned(),
            "-L".to_string(),
            format!("native={}", native_dir.display()),
            "-L".to_string(),
            format!("native={}", missing_dir.display()),
            "-l".to_string(),
            "static:+verbatim=custom.obj".to_string(),
            "src/lib.rs".to_string(),
        ];
        let Classification::RemoteEligible(classified) = classify_rustc_args(
            &args,
            &pkg,
            Some(&pkg),
            None,
            Some(&tmp.path().join("target")),
            &[],
        ) else {
            panic!("expected RemoteEligible");
        };

        let collected = collect_cargo_inputs(
            &classified,
            &empty_resolved_deps(),
            Some(&pkg),
            None,
            1024 * 1024,
        )
        .expect("collection should succeed");

        let native_paths: Vec<&str> = collected
            .input_manifest
            .iter()
            .map(|f| f.canonical_path.as_str())
            .filter(|p| p.starts_with("native/"))
            .collect();

        assert_eq!(
            native_paths,
            vec!["native/0/custom.obj", "native/0/libfoo.a"]
        );
    }

    #[test]
    fn collect_source_budget_excludes_deps_and_prechecks_oversized_file() {
        let tmp = TempDir::new().unwrap();
        let pkg = tmp.path().join("pkg");
        let deps_dir = tmp.path().join("target/debug/deps");
        fs::create_dir_all(pkg.join("src")).unwrap();
        fs::create_dir_all(&deps_dir).unwrap();

        fs::write(pkg.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
        let big_dep = deps_dir.join("libbig-123.rlib");
        fs::write(&big_dep, vec![b'x'; 2048]).unwrap();
        let big_dep_digest = DagStore::hash_file(&big_dep).unwrap();

        let args = vec![
            "--crate-type".to_string(),
            "rlib".to_string(),
            "--out-dir".to_string(),
            deps_dir.to_string_lossy().into_owned(),
            "--extern".to_string(),
            format!("big={}", big_dep.display()),
            "src/lib.rs".to_string(),
        ];
        let Classification::RemoteEligible(classified) = classify_rustc_args(
            &args,
            &pkg,
            Some(&pkg),
            None,
            Some(&tmp.path().join("target")),
            &[],
        ) else {
            panic!("expected RemoteEligible");
        };

        let resolved_deps = ResolvedDeps {
            files: vec![ResolvedDepFile {
                local_path: big_dep.clone(),
                canonical_path: "deps/0/libbig-123.rlib".to_string(),
                digest: big_dep_digest,
                size_bytes: 2048,
                is_executable: false,
                is_so: false,
                is_stub: false,
                linked_glibc: None,
            }],
            direct_dep_entries: Vec::new(),
            direct_extern_canonical: HashMap::new(),
            extra_dep_dirs: vec![SearchDir {
                path: deps_dir,
                idx: 0,
            }],
            has_so_inputs: false,
            has_dylib_inputs: false,
            stub_bytes_to_hydrate: 0,
            native_libs: Vec::new(),
            has_shadow_tainted_inputs: false,
        };

        // Small source budget (128 bytes) succeeds despite 2048-byte dep .rlib.
        let ok = collect_cargo_inputs(&classified, &resolved_deps, Some(&pkg), None, 128);
        assert!(ok.is_some());

        // Oversized source file trips max_source_bytes.
        fs::write(pkg.join("src/huge.bin"), vec![b'a'; 256]).unwrap();
        let too_big = collect_cargo_inputs(&classified, &resolved_deps, Some(&pkg), None, 128);
        assert!(too_big.is_none());

        // Restore small source file, then verify TOCTOU dep mismatch returns None.
        fs::remove_file(pkg.join("src/huge.bin")).unwrap();
        fs::write(&big_dep, vec![b'y'; 2048]).unwrap();
        let toctou = collect_cargo_inputs(&classified, &resolved_deps, Some(&pkg), None, 128);
        assert!(toctou.is_none());
    }

    #[test]
    fn collect_tree_bundle_mode_packs_src_and_out_and_respects_budget() {
        let tmp = TempDir::new().unwrap();
        let pkg = tmp.path().join("pkg");
        let out_dir = tmp.path().join("out_gen");
        let empty_out_dir = tmp.path().join("out_empty");
        let symlink_out = tmp.path().join("out_symlink");
        let target_dir = tmp.path().join("target");
        fs::create_dir_all(pkg.join("src")).unwrap();
        fs::create_dir_all(&out_dir).unwrap();
        fs::create_dir_all(&empty_out_dir).unwrap();
        fs::create_dir_all(target_dir.join("debug/deps")).unwrap();
        std::os::unix::fs::symlink(&out_dir, &symlink_out).unwrap();

        fs::write(
            pkg.join("Cargo.toml"),
            "[package]\nname = \"tb_pkg\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        fs::write(pkg.join("src/lib.rs"), "pub fn hi() -> i32 { 7 }\n").unwrap();
        fs::write(pkg.join(".cargo-checksum.json"), "{}").unwrap();
        fs::write(pkg.join(".cargo-ok"), "").unwrap();
        fs::write(out_dir.join("gen.rs"), "pub const GEN: i32 = 42;\n").unwrap();

        let args = vec![
            "--crate-name".to_string(),
            "tb_pkg".to_string(),
            "--crate-type".to_string(),
            "rlib".to_string(),
            "--out-dir".to_string(),
            target_dir.join("debug/deps").to_string_lossy().into_owned(),
            "src/lib.rs".to_string(),
        ];
        let Classification::RemoteEligible(classified) = classify_rustc_args(
            &args,
            &pkg,
            Some(&pkg),
            Some(&out_dir),
            Some(&target_dir),
            &[],
        ) else {
            panic!("expected RemoteEligible");
        };

        // 1. `"src"` + non-empty `"out"` emit InputKind::TreeBundle and exclude cargo markers.
        let collected = collect_cargo_inputs_with_mode(
            &classified,
            &empty_resolved_deps(),
            Some(&pkg),
            Some(&out_dir),
            64 * 1024,
            true,
        )
        .expect("tree bundle collection should succeed");

        let src_entry = collected
            .input_manifest
            .iter()
            .find(|e| e.canonical_path == "src")
            .expect("expected src TreeBundle");
        assert_eq!(src_entry.kind, InputKind::TreeBundle as i32);
        let src_bytes = collected
            .blob_bytes
            .get(&src_entry.digest)
            .expect("src bundle bytes present");
        let src_decoded = crate::tree_bundle::decode_tree_bundle(src_bytes, 64 * 1024).unwrap();
        let src_paths: Vec<&str> = src_decoded.iter().map(|e| e.rel_path.as_str()).collect();
        assert!(src_paths.contains(&"src/lib.rs"));
        assert!(!src_paths.contains(&".cargo-checksum.json"));
        assert!(!src_paths.contains(&".cargo-ok"));
        assert!(collected.tree_bundle_specs.contains_key(&src_entry.digest));
        // External OUT_DIR / target_dir outside pkg must not pollute excluded_abs_dirs.
        assert!(
            collected.tree_bundle_specs[&src_entry.digest]
                .exclusions
                .excluded_abs_dirs
                .is_empty()
        );

        let out_entry = collected
            .input_manifest
            .iter()
            .find(|e| e.canonical_path == "out")
            .expect("expected out TreeBundle");
        assert_eq!(out_entry.kind, InputKind::TreeBundle as i32);
        assert!(collected.blob_bytes.contains_key(&out_entry.digest));
        assert!(collected.tree_bundle_specs.contains_key(&out_entry.digest));

        // 2. Empty `out` directory is omitted cleanly.
        let collected_empty_out = collect_cargo_inputs_with_mode(
            &classified,
            &empty_resolved_deps(),
            Some(&pkg),
            Some(&empty_out_dir),
            64 * 1024,
            true,
        )
        .expect("empty out_dir should succeed");
        assert!(
            collected_empty_out
                .input_manifest
                .iter()
                .all(|e| e.canonical_path != "out")
        );

        // 3. Symlinked OUT_DIR is rejected.
        assert!(
            collect_cargo_inputs_with_mode(
                &classified,
                &empty_resolved_deps(),
                Some(&pkg),
                Some(&symlink_out),
                64 * 1024,
                true,
            )
            .is_none()
        );

        // 4. src + out > max_source_bytes returns None (even when src alone fits).
        let src_file_bytes = fs::metadata(pkg.join("Cargo.toml")).unwrap().len()
            + fs::metadata(pkg.join("src/lib.rs")).unwrap().len();
        let out_file_bytes = fs::metadata(out_dir.join("gen.rs")).unwrap().len();
        assert!(
            collect_cargo_inputs_with_mode(
                &classified,
                &empty_resolved_deps(),
                Some(&pkg),
                Some(&out_dir),
                src_file_bytes + out_file_bytes - 1,
                true,
            )
            .is_none()
        );
        assert!(
            collect_cargo_inputs_with_mode(
                &classified,
                &empty_resolved_deps(),
                Some(&pkg),
                Some(&out_dir),
                src_file_bytes + out_file_bytes,
                true,
            )
            .is_some()
        );

        // 5. Standalone single-file mode (manifest_dir == None) keeps InputKind::Regular.
        let single_args = vec![
            "--crate-name".to_string(),
            "single".to_string(),
            "--crate-type".to_string(),
            "rlib".to_string(),
            "--out-dir".to_string(),
            target_dir.join("debug/deps").to_string_lossy().into_owned(),
            "src/lib.rs".to_string(),
        ];
        let Classification::RemoteEligible(single_classified) =
            classify_rustc_args(&single_args, &pkg, None, Some(&out_dir), Some(&target_dir), &[])
        else {
            panic!("expected RemoteEligible");
        };
        let single_collected = collect_cargo_inputs_with_mode(
            &single_classified,
            &empty_resolved_deps(),
            None,
            Some(&out_dir),
            64 * 1024,
            true,
        )
        .expect("single-file collection should succeed");
        assert!(
            single_collected
                .input_manifest
                .iter()
                .all(|e| e.kind == InputKind::Regular as i32)
        );
        assert!(single_collected.tree_bundle_specs.is_empty());
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        let digest = sha2::Sha256::digest(bytes);
        let mut out = String::with_capacity(64);
        for b in digest {
            let _ = write!(out, "{b:02x}");
        }
        out
    }

    #[test]
    fn detect_crates_io_hint_accepts_sparse_and_legacy_registry_layouts() {
        let tmp = TempDir::new().unwrap();
        let cargo_home = tmp.path().join("cargo-home");

        // 1. Sparse registry layout with hyphenated name and semver build metadata, `.cargo-ok` only.
        let sparse_reg = "index.crates.io-6f17d22bba15001f";
        let sparse_dir_name = "my-crate-1.2.3+build.1";
        let sparse_mdir = cargo_home
            .join("registry/src")
            .join(sparse_reg)
            .join(sparse_dir_name);
        let sparse_cache = cargo_home
            .join("registry/cache")
            .join(sparse_reg)
            .join(format!("{sparse_dir_name}.crate"));
        fs::create_dir_all(sparse_mdir.join("src")).unwrap();
        fs::create_dir_all(sparse_cache.parent().unwrap()).unwrap();
        fs::write(sparse_mdir.join(".cargo-ok"), "").unwrap();
        let sparse_crate_bytes = b"fake-sparse-tar-gz-bytes";
        fs::write(&sparse_cache, sparse_crate_bytes).unwrap();

        let bundle_digest = blake3::hash(b"sparse-tree-bundle").to_hex().to_string();
        let mut env = HashMap::new();
        env.insert("CARGO_PKG_NAME".to_string(), "my-crate".to_string());
        env.insert("CARGO_PKG_VERSION".to_string(), "1.2.3+build.1".to_string());

        let hint = detect_crates_io_hint(&sparse_mdir, &bundle_digest, &env, 64 * 1024)
            .expect("sparse crates.io layout should emit hint");
        assert_eq!(hint.bundle_digest, bundle_digest);
        assert_eq!(hint.crate_name, "my-crate");
        assert_eq!(hint.crate_version, "1.2.3+build.1");
        assert_eq!(hint.package_sha256, sha256_hex(sparse_crate_bytes));

        // 2. Legacy github.com-1ecc6299db9ec823 registry layout.
        let legacy_reg = "github.com-1ecc6299db9ec823";
        let legacy_dir_name = "my-crate-1.0.0";
        let legacy_mdir = cargo_home
            .join("registry/src")
            .join(legacy_reg)
            .join(legacy_dir_name);
        let legacy_cache = cargo_home
            .join("registry/cache")
            .join(legacy_reg)
            .join(format!("{legacy_dir_name}.crate"));
        fs::create_dir_all(legacy_mdir.join("src")).unwrap();
        fs::create_dir_all(legacy_cache.parent().unwrap()).unwrap();
        fs::write(legacy_mdir.join(".cargo-ok"), "").unwrap();
        let legacy_crate_bytes = b"fake-legacy-tar-gz-bytes";
        fs::write(&legacy_cache, legacy_crate_bytes).unwrap();

        env.insert("CARGO_PKG_VERSION".to_string(), "1.0.0".to_string());
        let legacy_hint = detect_crates_io_hint(&legacy_mdir, &bundle_digest, &env, 64 * 1024)
            .expect("legacy crates.io layout should emit hint");
        assert_eq!(legacy_hint.crate_name, "my-crate");
        assert_eq!(legacy_hint.crate_version, "1.0.0");
        assert_eq!(legacy_hint.package_sha256, sha256_hex(legacy_crate_bytes));
    }

    #[test]
    fn detect_crates_io_hint_rejects_vendor_private_registry_and_invalid_markers() {
        let tmp = TempDir::new().unwrap();
        let cargo_home = tmp.path().join("cargo-home");
        let bundle_digest = blake3::hash(b"some-bundle").to_hex().to_string();

        let mut env = HashMap::new();
        env.insert("CARGO_PKG_NAME".to_string(), "my-crate".to_string());
        env.insert("CARGO_PKG_VERSION".to_string(), "1.0.0".to_string());

        // 1. Cargo vendor layouts (unversioned and versioned), even with .cargo-checksum.json and .cargo-ok.
        for vendor_dir in [
            tmp.path().join("vendor/my-crate"),
            tmp.path().join("vendor/my-crate-1.0.0"),
        ] {
            fs::create_dir_all(&vendor_dir).unwrap();
            fs::write(vendor_dir.join(".cargo-ok"), "").unwrap();
            fs::write(vendor_dir.join(".cargo-checksum.json"), "{}").unwrap();
            assert!(detect_crates_io_hint(&vendor_dir, &bundle_digest, &env, 64 * 1024).is_none());
        }

        // 2. Private registry, spoofed index.crates.io- prefix with non-hex suffix, and empty suffix.
        for bad_reg in [
            "my-private-registry.internal-abcdef",
            "index.crates.io-mirror.internal-abcdef",
            "index.crates.io-",
        ] {
            let mdir = cargo_home
                .join("registry/src")
                .join(bad_reg)
                .join("my-crate-1.0.0");
            let cache = cargo_home
                .join("registry/cache")
                .join(bad_reg)
                .join("my-crate-1.0.0.crate");
            fs::create_dir_all(&mdir).unwrap();
            fs::create_dir_all(cache.parent().unwrap()).unwrap();
            fs::write(mdir.join(".cargo-ok"), "").unwrap();
            fs::write(&cache, b"private-bytes").unwrap();
            assert!(
                detect_crates_io_hint(&mdir, &bundle_digest, &env, 64 * 1024).is_none(),
                "registry {bad_reg} must be rejected"
            );
        }

        // Valid baseline directory setup for marker/cache/env negative checks.
        let valid_reg = "index.crates.io-6f17d22bba15001f";
        let valid_mdir = cargo_home
            .join("registry/src")
            .join(valid_reg)
            .join("my-crate-1.0.0");
        let valid_cache = cargo_home
            .join("registry/cache")
            .join(valid_reg)
            .join("my-crate-1.0.0.crate");
        fs::create_dir_all(&valid_mdir).unwrap();
        fs::create_dir_all(valid_cache.parent().unwrap()).unwrap();

        // 3. Missing .cargo-ok.
        fs::write(&valid_cache, b"crate-bytes").unwrap();
        assert!(detect_crates_io_hint(&valid_mdir, &bundle_digest, &env, 64 * 1024).is_none());

        // Add .cargo-ok -> now valid.
        fs::write(valid_mdir.join(".cargo-ok"), "").unwrap();
        assert!(detect_crates_io_hint(&valid_mdir, &bundle_digest, &env, 64 * 1024).is_some());

        // 4. Missing sibling .crate.
        fs::remove_file(&valid_cache).unwrap();
        assert!(detect_crates_io_hint(&valid_mdir, &bundle_digest, &env, 64 * 1024).is_none());

        // 5. Symlinked .crate.
        let real_target = tmp.path().join("real.crate");
        fs::write(&real_target, b"crate-bytes").unwrap();
        std::os::unix::fs::symlink(&real_target, &valid_cache).unwrap();
        assert!(detect_crates_io_hint(&valid_mdir, &bundle_digest, &env, 64 * 1024).is_none());
        fs::remove_file(&valid_cache).unwrap();

        // 6. .crate larger than max_source_bytes.
        fs::write(&valid_cache, vec![b'z'; 1025]).unwrap();
        assert!(detect_crates_io_hint(&valid_mdir, &bundle_digest, &env, 1024).is_none());
        assert!(detect_crates_io_hint(&valid_mdir, &bundle_digest, &env, 1025).is_some());

        // 7. Directory basename mismatch (underscored dir vs hyphenated CARGO_PKG_NAME).
        let mismatch_mdir = cargo_home
            .join("registry/src")
            .join(valid_reg)
            .join("my_crate-1.0.0");
        let mismatch_cache = cargo_home
            .join("registry/cache")
            .join(valid_reg)
            .join("my_crate-1.0.0.crate");
        fs::create_dir_all(&mismatch_mdir).unwrap();
        fs::write(mismatch_mdir.join(".cargo-ok"), "").unwrap();
        fs::write(&mismatch_cache, b"crate-bytes").unwrap();
        assert!(detect_crates_io_hint(&mismatch_mdir, &bundle_digest, &env, 64 * 1024).is_none());

        // 8. Missing CARGO_PKG_NAME or CARGO_PKG_VERSION.
        let mut no_name = env.clone();
        no_name.remove("CARGO_PKG_NAME");
        assert!(detect_crates_io_hint(&valid_mdir, &bundle_digest, &no_name, 64 * 1024).is_none());

        let mut no_ver = env.clone();
        no_ver.remove("CARGO_PKG_VERSION");
        assert!(detect_crates_io_hint(&valid_mdir, &bundle_digest, &no_ver, 64 * 1024).is_none());

        // 9. Invalid bundle_digest.
        assert!(detect_crates_io_hint(&valid_mdir, "not-a-digest", &env, 64 * 1024).is_none());
    }

    #[test]
    fn detect_cargo_git_checkout_root_accepts_root_and_subdir_and_rejects_invalid() {
        let tmp = TempDir::new().unwrap();
        let cargo_home = tmp.path().join("cargo-home");

        // 1. Subdir crate inside verified git checkout: .../git/checkouts/rquickjs-908a74ff20076c6a/908a74f/sys
        let rev_dir = cargo_home.join("git/checkouts/rquickjs-908a74ff20076c6a/908a74f");
        let sys_dir = rev_dir.join("sys");
        fs::create_dir_all(&sys_dir).unwrap();
        fs::write(rev_dir.join(".cargo-ok"), "").unwrap();

        let sys_root = detect_cargo_git_checkout_root(&sys_dir)
            .expect("verified git checkout subdir should be accepted");
        assert_eq!(sys_root.checkout_root, lexical_normalize(&rev_dir));
        assert_eq!(sys_root.rel_subdir, "sys");

        // 2. Single-crate root: .../git/checkouts/foo-0123456789abcdef/abcdef0
        let foo_rev = cargo_home.join("git/checkouts/foo-0123456789abcdef/abcdef0");
        fs::create_dir_all(&foo_rev).unwrap();
        fs::write(foo_rev.join(".cargo-ok"), "").unwrap();

        let foo_root = detect_cargo_git_checkout_root(&foo_rev)
            .expect("verified git checkout root should be accepted");
        assert_eq!(foo_root.checkout_root, lexical_normalize(&foo_rev));
        assert_eq!(foo_root.rel_subdir, "");

        // 3. Subdir crate named `target` inside `<rev>/target`.
        let target_subdir = rev_dir.join("target");
        fs::create_dir_all(&target_subdir).unwrap();
        let target_root = detect_cargo_git_checkout_root(&target_subdir)
            .expect("subdir crate named target should be accepted");
        assert_eq!(target_root.checkout_root, lexical_normalize(&rev_dir));
        assert_eq!(target_root.rel_subdir, "target");

        // 4. Rejects a regular file inside <rev> (<rev>/README.md).
        let readme = rev_dir.join("README.md");
        fs::write(&readme, "hello").unwrap();
        assert!(detect_cargo_git_checkout_root(&readme).is_none());

        // 5. Rejects missing .cargo-ok.
        let no_ok_rev = cargo_home.join("git/checkouts/bar-0123456789abcdef/1234567");
        fs::create_dir_all(no_ok_rev.join("sub")).unwrap();
        assert!(detect_cargo_git_checkout_root(&no_ok_rev).is_none());
        assert!(detect_cargo_git_checkout_root(&no_ok_rev.join("sub")).is_none());

        // 6. Rejects non-hex rev, too-short/too-long/uppercase rev, non-16-hex repo suffix, non-git/checkouts path.
        for bad_path in [
            cargo_home.join("git/checkouts/bar-0123456789abcdef/nothex1"),
            cargo_home.join("git/checkouts/bar-0123456789abcdef/123456"),
            cargo_home.join("git/checkouts/bar-0123456789abcdef/12345678901234567890123456789012345678901"),
            cargo_home.join("git/checkouts/bar-0123456789abcdef/ABCDEF0"),
            cargo_home.join("git/checkouts/bar-0123456789abcde/abcdef0"),
            cargo_home.join("git/checkouts/-0123456789abcdef/abcdef0"),
            cargo_home.join("git/other/bar-0123456789abcdef/abcdef0"),
            cargo_home.join("other/checkouts/bar-0123456789abcdef/abcdef0"),
        ] {
            fs::create_dir_all(&bad_path).unwrap();
            fs::write(bad_path.join(".cargo-ok"), "").unwrap();
            assert!(
                detect_cargo_git_checkout_root(&bad_path).is_none(),
                "invalid path {} must be rejected",
                bad_path.display()
            );
        }

        // 7. Rejects symlinked <rev> directory and symlink escaping checkout root.
        #[cfg(unix)]
        {
            let real_outside = tmp.path().join("outside_rev");
            fs::create_dir_all(real_outside.join("sub")).unwrap();
            fs::write(real_outside.join(".cargo-ok"), "").unwrap();
            let sym_rev = cargo_home.join("git/checkouts/sym-0123456789abcdef/abcdef0");
            fs::create_dir_all(sym_rev.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(&real_outside, &sym_rev).unwrap();
            assert!(detect_cargo_git_checkout_root(&sym_rev).is_none());
            assert!(detect_cargo_git_checkout_root(&sym_rev.join("sub")).is_none());

            let outside_mid = tmp.path().join("outside_mid");
            fs::create_dir_all(outside_mid.join("crate_dir")).unwrap();
            let mid_link = rev_dir.join("mid_link");
            std::os::unix::fs::symlink(&outside_mid, &mid_link).unwrap();
            assert!(detect_cargo_git_checkout_root(&mid_link.join("crate_dir")).is_none());
        }
    }

    #[test]
    fn detect_cargo_git_checkout_package_sha256_hashes_deterministically_skips_git_and_fails_closed()
    {
        let tmp = TempDir::new().unwrap();
        let rev_dir = tmp
            .path()
            .join("cargo-home/git/checkouts/rquickjs-908a74ff20076c6a/908a74f");
        let sys_dir = rev_dir.join("sys");
        let sibling_dir = rev_dir.join("core");
        fs::create_dir_all(sys_dir.join("src/target")).unwrap();
        fs::create_dir_all(sys_dir.join(".git")).unwrap();
        fs::create_dir_all(&sibling_dir).unwrap();
        fs::write(rev_dir.join(".cargo-ok"), "").unwrap();
        fs::write(sys_dir.join("build.rs"), "fn main() {}\n").unwrap();
        fs::write(sys_dir.join("src/target/arch.c"), "int x = 1;\n").unwrap();
        fs::write(sys_dir.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(sibling_dir.join("lib.rs"), "pub fn sibling() {}\n").unwrap();

        let mut env = HashMap::new();
        env.insert("CARGO_PKG_NAME".to_string(), "rquickjs-sys".to_string());
        env.insert("CARGO_PKG_VERSION".to_string(), "0.9.0".to_string());

        // 1. Produces stable 64-hex SHA-256 and keeps detect_crates_io_hint None.
        let info1 = detect_cargo_git_checkout_package_sha256(&sys_dir, &env, 64 * 1024)
            .expect("verified git checkout subdir should hash");
        assert_eq!(info1.crate_name, "rquickjs-sys");
        assert_eq!(info1.crate_version, "0.9.0");
        assert_eq!(info1.package_sha256.len(), 64);
        assert!(info1
            .package_sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f')));

        let info_via_cacheable =
            detect_build_script_cacheable_package_sha256(&sys_dir, &env, 64 * 1024)
                .expect("cacheable helper should accept verified git checkout");
        assert_eq!(info_via_cacheable, info1);

        let bundle_digest = blake3::hash(b"git-checkout-bundle").to_hex().to_string();
        assert!(detect_crates_io_hint(&sys_dir, &bundle_digest, &env, 64 * 1024).is_none());

        // 2. Ignores changes in sys/.git/HEAD and sibling dirs outside sys/.
        fs::write(sys_dir.join(".git/HEAD"), "ref: refs/heads/other\n").unwrap();
        fs::write(sibling_dir.join("lib.rs"), "pub fn sibling_changed() {}\n").unwrap();
        let info2 = detect_cargo_git_checkout_package_sha256(&sys_dir, &env, 64 * 1024).unwrap();
        assert_eq!(info2.package_sha256, info1.package_sha256);

        // 3. Changes hash when a file under sys/src/target/ changes (target is NOT skipped).
        fs::write(sys_dir.join("src/target/arch.c"), "int x = 2;\n").unwrap();
        let info3 = detect_cargo_git_checkout_package_sha256(&sys_dir, &env, 64 * 1024).unwrap();
        assert_ne!(info3.package_sha256, info1.package_sha256);

        // 4. Fails closed when max_source_bytes is exceeded.
        assert!(detect_cargo_git_checkout_package_sha256(&sys_dir, &env, 10).is_none());

        // 5. Fails closed on symlink escaping sys/ or targeting sys/.git/...
        #[cfg(unix)]
        {
            let escape_link = sys_dir.join("escape_link");
            std::os::unix::fs::symlink("../core/lib.rs", &escape_link).unwrap();
            assert!(detect_cargo_git_checkout_package_sha256(&sys_dir, &env, 64 * 1024).is_none());
            fs::remove_file(&escape_link).unwrap();

            let git_link = sys_dir.join("git_link");
            std::os::unix::fs::symlink(".git/HEAD", &git_link).unwrap();
            assert!(detect_cargo_git_checkout_package_sha256(&sys_dir, &env, 64 * 1024).is_none());
            fs::remove_file(&git_link).unwrap();
        }
    }

    #[tokio::test]
    async fn collect_separates_stub_inputs_from_uploadable_blobs() {
        use crate::client::daemon::run_daemon_with_shutdown;
        use crate::config::{ClientConfig, Config};
        use crate::stub::{StubArtifactKind, StubMetadata, write_stub_atomic};
        use std::time::Duration;
        use tokio::sync::oneshot;

        let tmp = TempDir::new().unwrap();
        let pkg = tmp.path().join("pkg");
        let deps_dir = tmp.path().join("target/debug/deps");
        fs::create_dir_all(pkg.join("src")).unwrap();
        fs::create_dir_all(&deps_dir).unwrap();
        fs::write(pkg.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();

        let real_path = deps_dir.join("libreal-111.rlib");
        let real_bytes = b"real-rlib-content".to_vec();
        fs::write(&real_path, &real_bytes).unwrap();
        let real_digest = blake3::hash(&real_bytes).to_hex().to_string();

        let stub_path = deps_dir.join("libstub-222.rlib");
        let stub_real_digest = blake3::hash(b"remote-stub-real-rlib-bytes")
            .to_hex()
            .to_string();
        write_stub_atomic(
            &stub_path,
            &StubMetadata {
                digest: stub_real_digest.clone(),
                size_bytes: 98_765,
                is_executable: false,
                artifact_kind: StubArtifactKind::Rlib,
                linked_glibc: None,
            },
        )
        .unwrap();

        let args = vec![
            "--crate-type".to_string(),
            "rlib".to_string(),
            "--out-dir".to_string(),
            deps_dir.to_string_lossy().into_owned(),
            "--extern".to_string(),
            format!("real={}", real_path.display()),
            "--extern".to_string(),
            format!("stub={}", stub_path.display()),
            "src/lib.rs".to_string(),
        ];
        let Classification::RemoteEligible(classified) = classify_rustc_args(
            &args,
            &pkg,
            Some(&pkg),
            None,
            Some(&tmp.path().join("target")),
            &[],
        ) else {
            panic!("expected RemoteEligible");
        };

        let resolved_deps = ResolvedDeps {
            files: vec![
                ResolvedDepFile {
                    local_path: real_path.clone(),
                    canonical_path: "deps/0/libreal-111.rlib".to_string(),
                    digest: real_digest.clone(),
                    size_bytes: real_bytes.len() as u64,
                    is_executable: false,
                    is_so: false,
                    is_stub: false,
                    linked_glibc: None,
                },
                ResolvedDepFile {
                    local_path: stub_path.clone(),
                    canonical_path: "deps/0/libstub-222.rlib".to_string(),
                    digest: stub_real_digest.clone(),
                    size_bytes: 98_765,
                    is_executable: false,
                    is_so: false,
                    is_stub: true,
                    linked_glibc: None,
                },
            ],
            direct_dep_entries: Vec::new(),
            direct_extern_canonical: HashMap::new(),
            extra_dep_dirs: vec![SearchDir {
                path: deps_dir,
                idx: 0,
            }],
            has_so_inputs: false,
            has_dylib_inputs: false,
            stub_bytes_to_hydrate: 0,
            native_libs: Vec::new(),
            has_shadow_tainted_inputs: false,
        };

        let direct = collect_cargo_inputs_with_mode(
            &classified,
            &resolved_deps,
            Some(&pkg),
            None,
            1024 * 1024,
            false,
        )
        .expect("direct collection should succeed");

        assert!(
            direct
                .input_manifest
                .iter()
                .any(|f| f.digest == stub_real_digest && f.canonical_path == "deps/0/libstub-222.rlib")
        );
        assert!(
            direct
                .input_manifest
                .iter()
                .any(|f| f.digest == real_digest && f.canonical_path == "deps/0/libreal-111.rlib")
        );
        assert_eq!(direct.stub_input_paths.get(&stub_real_digest), Some(&stub_path));
        assert!(!direct.stub_input_paths.contains_key(&real_digest));
        assert!(!direct.blob_bytes.contains_key(&stub_real_digest));
        assert!(!direct.blob_paths.contains_key(&stub_real_digest));
        assert_eq!(direct.blob_bytes.get(&real_digest), Some(&real_bytes));
        assert_eq!(direct.blob_paths.get(&real_digest), Some(&real_path));

        // Now test daemon-assisted collection too.
        let daemon_dir = tempfile::tempdir().unwrap();
        let sock_path = daemon_dir.path().join("daemon.sock");
        let cfg = Config {
            data_dir: Some(daemon_dir.path().to_path_buf()),
            client: ClientConfig {
                max_local_jobs: Some(1),
                ..Default::default()
            },
            ..Default::default()
        };
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let daemon_sock = sock_path.clone();
        let daemon_task = tokio::spawn(async move {
            run_daemon_with_shutdown(&cfg, daemon_sock, Duration::from_secs(30), shutdown_rx).await
        });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            if tokio::net::UnixStream::connect(&sock_path).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let client = DaemonClient::for_socket(&sock_path);

        let daemon_collected = collect_cargo_inputs_with_daemon_mode(
            &classified,
            &resolved_deps,
            Some(&pkg),
            None,
            1024 * 1024,
            &client,
            false,
        )
        .await
        .expect("daemon collection should succeed");

        assert!(
            daemon_collected
                .input_manifest
                .iter()
                .any(|f| f.digest == stub_real_digest && f.canonical_path == "deps/0/libstub-222.rlib")
        );
        assert!(
            daemon_collected
                .input_manifest
                .iter()
                .any(|f| f.digest == real_digest && f.canonical_path == "deps/0/libreal-111.rlib")
        );
        assert_eq!(
            daemon_collected.stub_input_paths.get(&stub_real_digest),
            Some(&stub_path)
        );
        assert!(!daemon_collected.stub_input_paths.contains_key(&real_digest));
        assert!(!daemon_collected.blob_bytes.contains_key(&stub_real_digest));
        assert!(!daemon_collected.blob_paths.contains_key(&stub_real_digest));
        assert_eq!(daemon_collected.blob_paths.get(&real_digest), Some(&real_path));

        let _ = shutdown_tx.send(());
        daemon_task.await.unwrap().unwrap();
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[test]
    fn append_in_target_native_so_stubs_sync_adds_stubs_symlinks_and_rejects_collisions() {
        use std::os::unix::fs::symlink;
        use std::process::Command;

        let tmp = TempDir::new().unwrap();
        let native_dir = tmp.path().join("out");
        fs::create_dir_all(&native_dir).unwrap();

        let src_c = tmp.path().join("intarget.c");
        fs::write(&src_c, "int intarget_fn(void) { return 42; }\n").unwrap();
        let so_1 = native_dir.join("libintarget.so.1");
        let cc_status = Command::new("cc")
            .args([
                "-shared",
                "-fPIC",
                "-Wl,-soname,libintarget.so.1",
                "-o",
            ])
            .arg(&so_1)
            .arg(&src_c)
            .status()
            .expect("invoke cc");
        assert!(cc_status.success(), "cc failed");
        symlink("libintarget.so.1", native_dir.join("libintarget.so")).unwrap();

        let mut input_manifest = vec![
            InputFile {
                canonical_path: "src/lib.rs".to_string(),
                kind: InputKind::Regular as i32,
                is_executable: false,
                digest: blake3::hash(b"src").to_hex().to_string(),
                symlink_target: String::new(),
            },
            InputFile {
                canonical_path: "native/0/libintarget.a".to_string(),
                kind: InputKind::Regular as i32,
                is_executable: false,
                digest: blake3::hash(b"archive").to_hex().to_string(),
                symlink_target: String::new(),
            },
        ];
        let mut blob_bytes = HashMap::new();
        let mut stub_cache = ElfStubCache::new();
        let dirs = [SearchDir {
            path: native_dir.clone(),
            idx: 0,
        }];

        append_in_target_native_so_stubs_sync(
            &mut input_manifest,
            &mut blob_bytes,
            &dirs,
            &mut stub_cache,
        )
        .expect("append_in_target_native_so_stubs_sync should succeed");

        let paths: Vec<&str> = input_manifest
            .iter()
            .map(|e| e.canonical_path.as_str())
            .collect();
        assert_eq!(
            paths,
            vec![
                "native/0/libintarget.a",
                "native/0/libintarget.so",
                "native/0/libintarget.so.1",
                "src/lib.rs",
            ]
        );

        let sym_entry = input_manifest
            .iter()
            .find(|e| e.canonical_path == "native/0/libintarget.so")
            .unwrap();
        assert_eq!(sym_entry.kind, InputKind::Symlink as i32);
        assert!(!sym_entry.is_executable);
        assert_eq!(sym_entry.symlink_target, "libintarget.so.1");
        assert!(sym_entry.digest.is_empty());

        let stub_entry = input_manifest
            .iter()
            .find(|e| e.canonical_path == "native/0/libintarget.so.1")
            .unwrap();
        assert_eq!(stub_entry.kind, InputKind::Regular as i32);
        assert!(!stub_entry.is_executable);
        let stub_bytes = blob_bytes
            .get(&stub_entry.digest)
            .expect("stub bytes must be inserted into blob_bytes");
        assert!(stub_bytes.starts_with(b"\x7fELF"));
        assert_eq!(blake3::hash(stub_bytes).to_hex().as_str(), stub_entry.digest);

        // Re-running with the same native dir collides on canonical_path and leaves manifest intact.
        let before_len = input_manifest.len();
        let err = append_in_target_native_so_stubs_sync(
            &mut input_manifest,
            &mut blob_bytes,
            &dirs,
            &mut stub_cache,
        )
        .unwrap_err();
        assert!(err.to_string().contains("duplicate canonical_path"));
        assert_eq!(input_manifest.len(), before_len);
    }

    #[tokio::test]
    async fn collect_out_dir_hygiene_filters_intermediates_and_dedups_native_archives_both_modes() {
        use crate::client::daemon::run_daemon_with_shutdown;
        use crate::config::{ClientConfig, Config};
        use std::time::Duration;
        use tokio::sync::oneshot;

        let tmp = TempDir::new().unwrap();
        let pkg = tmp.path().join("pkg");
        let target_dir = tmp.path().join("target");
        let deps_dir = target_dir.join("debug/deps");
        let out_dir = target_dir.join("debug/build/pkg-123/out");
        fs::create_dir_all(pkg.join("src")).unwrap();
        fs::create_dir_all(&deps_dir).unwrap();
        fs::create_dir_all(out_dir.join("CMakeFiles")).unwrap();
        fs::create_dir_all(out_dir.join("build/deep")).unwrap();
        fs::create_dir_all(out_dir.join("bin")).unwrap();

        fs::write(
            pkg.join("Cargo.toml"),
            "[package]\nname = \"hygiene_pkg\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        fs::write(pkg.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
        fs::write(out_dir.join("gen.rs"), "pub const X: i32 = 1;\n").unwrap();
        // Exceeds tight max_source_bytes (4096) so collection fails unless filtered.
        fs::write(out_dir.join("huge.o"), vec![b'H'; 8192]).unwrap();
        fs::write(out_dir.join("dep.d"), b"gen.rs: src/lib.rs\n").unwrap();
        fs::write(out_dir.join("CMakeFiles/tmp.o"), b"cmake-obj").unwrap();
        // Large enough that duplicating libfoo.a + libsub.a in OUT_DIR would exceed budget (4096).
        fs::write(out_dir.join("libfoo.a"), vec![b'A'; 3072]).unwrap();
        fs::write(out_dir.join("build/libsub.a"), vec![b'B'; 3072]).unwrap();
        fs::write(out_dir.join("build/deep/libdeep.a"), b"deep-archive").unwrap();
        let mut fake_elf = vec![0x7f, b'E', b'L', b'F'];
        fake_elf.resize(8192, 0);
        fs::write(out_dir.join("bin/protoc"), fake_elf).unwrap();
        fs::write(out_dir.join("extra.o"), b"extra-obj").unwrap();
        fs::write(out_dir.join("remapped.o"), b"remapped-obj").unwrap();

        let tight_budget = 4096;
        let args = vec![
            "--crate-name".to_string(),
            "hygiene_pkg".to_string(),
            "--crate-type".to_string(),
            "rlib".to_string(),
            "--out-dir".to_string(),
            deps_dir.to_string_lossy().into_owned(),
            "-L".to_string(),
            format!("native={}", out_dir.display()),
            "-L".to_string(),
            format!("native={}", out_dir.join("build").display()),
            "--cfg".to_string(),
            format!("extra_obj={}", out_dir.join("extra.o").display()),
            format!("--remap-path-prefix={}=/r", out_dir.join("remapped.o").display()),
            "src/lib.rs".to_string(),
        ];
        let Classification::RemoteEligible(classified) = classify_rustc_args(
            &args,
            &pkg,
            Some(&pkg),
            Some(&out_dir),
            Some(&target_dir),
            &[],
        ) else {
            panic!("expected RemoteEligible");
        };

        let assert_native_entries = |collected: &CollectedCargoInputs| {
            let native_paths: Vec<&str> = collected
                .input_manifest
                .iter()
                .map(|f| f.canonical_path.as_str())
                .filter(|p| p.starts_with("native/"))
                .collect();
            assert_eq!(
                native_paths,
                vec![
                    "native/0/extra.o",
                    "native/0/libfoo.a",
                    "native/1/libsub.a",
                ]
            );
        };

        // 1. Direct non-bundle mode (`use_tree_bundles = false`, `out_dir_hygiene = true`).
        let direct_legacy = collect_cargo_inputs_with_options(
            &classified,
            &empty_resolved_deps(),
            Some(&pkg),
            Some(&out_dir),
            tight_budget,
            CollectOptions {
                use_tree_bundles: false,
                out_dir_hygiene: true,
                skip_unused_out_dir: false,
            },
        )
        .expect("direct non-bundle collection should fit under tight budget");

        let legacy_out_paths: Vec<&str> = direct_legacy
            .input_manifest
            .iter()
            .map(|f| f.canonical_path.as_str())
            .filter(|p| p.starts_with("out/"))
            .collect();
        assert_eq!(
            legacy_out_paths,
            vec!["out/extra.o", "out/gen.rs"]
        );
        assert_native_entries(&direct_legacy);

        // 2. Direct tree-bundle mode (`use_tree_bundles = true`, `out_dir_hygiene = true`).
        let direct_bundled = collect_cargo_inputs_with_options(
            &classified,
            &empty_resolved_deps(),
            Some(&pkg),
            Some(&out_dir),
            tight_budget,
            CollectOptions {
                use_tree_bundles: true,
                out_dir_hygiene: true,
                skip_unused_out_dir: false,
            },
        )
        .expect("direct tree-bundle collection should fit under tight budget");

        let out_bundle_entry = direct_bundled
            .input_manifest
            .iter()
            .find(|f| f.canonical_path == "out")
            .expect("expected out TreeBundle entry");
        assert_eq!(out_bundle_entry.kind, InputKind::TreeBundle as i32);
        let out_bytes = direct_bundled
            .blob_bytes
            .get(&out_bundle_entry.digest)
            .expect("out bundle bytes present");
        let out_decoded = crate::tree_bundle::decode_tree_bundle(out_bytes, tight_budget).unwrap();
        let bundled_out_paths: Vec<&str> = out_decoded.iter().map(|e| e.rel_path.as_str()).collect();
        assert_eq!(
            bundled_out_paths,
            vec!["extra.o", "gen.rs"]
        );
        assert_native_entries(&direct_bundled);

        // 3. Daemon-assisted parity for both modes.
        let daemon_dir = tempfile::tempdir().unwrap();
        let sock_path = daemon_dir.path().join("daemon.sock");
        let cfg = Config {
            data_dir: Some(daemon_dir.path().to_path_buf()),
            client: ClientConfig {
                max_local_jobs: Some(1),
                ..Default::default()
            },
            ..Default::default()
        };
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let daemon_sock = sock_path.clone();
        let daemon_task = tokio::spawn(async move {
            run_daemon_with_shutdown(&cfg, daemon_sock, Duration::from_secs(30), shutdown_rx).await
        });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            if tokio::net::UnixStream::connect(&sock_path).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let client = DaemonClient::for_socket(&sock_path);

        let daemon_legacy = collect_cargo_inputs_with_daemon_options(
            &classified,
            &empty_resolved_deps(),
            Some(&pkg),
            Some(&out_dir),
            tight_budget,
            &client,
            CollectOptions {
                use_tree_bundles: false,
                out_dir_hygiene: true,
                skip_unused_out_dir: false,
            },
        )
        .await
        .expect("daemon non-bundle collection should fit under tight budget");
        assert_eq!(daemon_legacy.input_manifest, direct_legacy.input_manifest);

        let daemon_bundled = collect_cargo_inputs_with_daemon_options(
            &classified,
            &empty_resolved_deps(),
            Some(&pkg),
            Some(&out_dir),
            tight_budget,
            &client,
            CollectOptions {
                use_tree_bundles: true,
                out_dir_hygiene: true,
                skip_unused_out_dir: false,
            },
        )
        .await
        .expect("daemon tree-bundle collection should fit under tight budget");
        assert_eq!(daemon_bundled.input_manifest, direct_bundled.input_manifest);

        let _ = shutdown_tx.send(());
        daemon_task.await.unwrap().unwrap();
    }

    #[test]
    fn collect_out_dir_hygiene_disabled_restores_legacy_behavior() {
        let tmp = TempDir::new().unwrap();
        let pkg = tmp.path().join("pkg");
        let target_dir = tmp.path().join("target");
        let deps_dir = target_dir.join("debug/deps");
        let out_dir = target_dir.join("debug/build/pkg-123/out");
        fs::create_dir_all(pkg.join("src")).unwrap();
        fs::create_dir_all(&deps_dir).unwrap();
        fs::create_dir_all(out_dir.join("CMakeFiles")).unwrap();

        fs::write(
            pkg.join("Cargo.toml"),
            "[package]\nname = \"legacy_pkg\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        fs::write(pkg.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
        fs::write(out_dir.join("gen.rs"), "pub const X: i32 = 1;\n").unwrap();
        fs::write(out_dir.join("huge.o"), vec![b'H'; 8192]).unwrap();
        fs::write(out_dir.join("CMakeFiles/tmp.o"), b"cmake-obj").unwrap();
        fs::write(out_dir.join("libfoo.a"), b"archive").unwrap();

        let args = vec![
            "--crate-name".to_string(),
            "legacy_pkg".to_string(),
            "--crate-type".to_string(),
            "rlib".to_string(),
            "--out-dir".to_string(),
            deps_dir.to_string_lossy().into_owned(),
            "-L".to_string(),
            format!("native={}", out_dir.display()),
            "src/lib.rs".to_string(),
        ];
        let Classification::RemoteEligible(classified) = classify_rustc_args(
            &args,
            &pkg,
            Some(&pkg),
            Some(&out_dir),
            Some(&target_dir),
            &[],
        ) else {
            panic!("expected RemoteEligible");
        };

        // Under tight budget, unfiltered huge.o causes budget exhaustion in both modes.
        for use_tree_bundles in [false, true] {
            assert!(
                collect_cargo_inputs_with_options(
                    &classified,
                    &empty_resolved_deps(),
                    Some(&pkg),
                    Some(&out_dir),
                    4096,
                    CollectOptions {
                        use_tree_bundles,
                        out_dir_hygiene: false,
                        skip_unused_out_dir: false,
                    },
                )
                .is_none()
            );
        }

        // Under large budget, OUT_DIR keeps *.o / CMakeFiles/ / libfoo.a and native/0/ sweeps *.o.
        let non_bundle = collect_cargo_inputs_with_options(
            &classified,
            &empty_resolved_deps(),
            Some(&pkg),
            Some(&out_dir),
            1024 * 1024,
            CollectOptions {
                use_tree_bundles: false,
                out_dir_hygiene: false,
                skip_unused_out_dir: false,
            },
        )
        .expect("large budget non-bundle should succeed");
        let out_paths: Vec<&str> = non_bundle
            .input_manifest
            .iter()
            .map(|f| f.canonical_path.as_str())
            .filter(|p| p.starts_with("out/"))
            .collect();
        assert_eq!(
            out_paths,
            vec![
                "out/CMakeFiles/tmp.o",
                "out/gen.rs",
                "out/huge.o",
                "out/libfoo.a",
            ]
        );
        let native_paths: Vec<&str> = non_bundle
            .input_manifest
            .iter()
            .map(|f| f.canonical_path.as_str())
            .filter(|p| p.starts_with("native/"))
            .collect();
        assert_eq!(
            native_paths,
            vec!["native/0/huge.o", "native/0/libfoo.a"]
        );

        let bundled = collect_cargo_inputs_with_options(
            &classified,
            &empty_resolved_deps(),
            Some(&pkg),
            Some(&out_dir),
            1024 * 1024,
            CollectOptions {
                use_tree_bundles: true,
                out_dir_hygiene: false,
                skip_unused_out_dir: false,
            },
        )
        .expect("large budget bundle should succeed");
        let out_entry = bundled
            .input_manifest
            .iter()
            .find(|f| f.canonical_path == "out")
            .unwrap();
        let out_decoded = crate::tree_bundle::decode_tree_bundle(
            &bundled.blob_bytes[&out_entry.digest],
            1024 * 1024,
        )
        .unwrap();
        let bundled_out_paths: Vec<&str> = out_decoded.iter().map(|e| e.rel_path.as_str()).collect();
        assert_eq!(
            bundled_out_paths,
            vec!["CMakeFiles/tmp.o", "gen.rs", "huge.o", "libfoo.a"]
        );
        let bundled_native_paths: Vec<&str> = bundled
            .input_manifest
            .iter()
            .map(|f| f.canonical_path.as_str())
            .filter(|p| p.starts_with("native/"))
            .collect();
        assert_eq!(
            bundled_native_paths,
            vec!["native/0/huge.o", "native/0/libfoo.a"]
        );
    }

    #[test]
    fn collect_out_dir_hygiene_handles_symlinked_native_dir_alias() {
        let tmp = TempDir::new().unwrap();
        let pkg = tmp.path().join("pkg");
        let target_dir = tmp.path().join("target");
        let deps_dir = target_dir.join("debug/deps");
        let out_dir = target_dir.join("debug/build/pkg-123/out");
        let sym_out = target_dir.join("sym_out");
        fs::create_dir_all(pkg.join("src")).unwrap();
        fs::create_dir_all(&deps_dir).unwrap();
        fs::create_dir_all(out_dir.join("build")).unwrap();
        std::os::unix::fs::symlink(&out_dir, &sym_out).unwrap();

        fs::write(
            pkg.join("Cargo.toml"),
            "[package]\nname = \"sym_pkg\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        fs::write(pkg.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
        fs::write(out_dir.join("gen.rs"), "pub const X: i32 = 1;\n").unwrap();
        fs::write(out_dir.join("build/libsub.a"), b"sub-archive").unwrap();

        let args = vec![
            "--crate-name".to_string(),
            "sym_pkg".to_string(),
            "--crate-type".to_string(),
            "rlib".to_string(),
            "--out-dir".to_string(),
            deps_dir.to_string_lossy().into_owned(),
            "-L".to_string(),
            format!("native={}", sym_out.join("build").display()),
            "src/lib.rs".to_string(),
        ];
        let Classification::RemoteEligible(classified) = classify_rustc_args(
            &args,
            &pkg,
            Some(&pkg),
            Some(&out_dir),
            Some(&target_dir),
            &[],
        ) else {
            panic!("expected RemoteEligible");
        };
        assert_eq!(classified.native_search_dirs.len(), 1);

        let non_bundle = collect_cargo_inputs_with_options(
            &classified,
            &empty_resolved_deps(),
            Some(&pkg),
            Some(&out_dir),
            1024 * 1024,
            CollectOptions {
                use_tree_bundles: false,
                out_dir_hygiene: true,
                skip_unused_out_dir: false,
            },
        )
        .expect("non-bundle collection should succeed");
        let out_paths: Vec<&str> = non_bundle
            .input_manifest
            .iter()
            .map(|f| f.canonical_path.as_str())
            .filter(|p| p.starts_with("out/"))
            .collect();
        assert_eq!(out_paths, vec!["out/gen.rs"]);
        assert!(
            non_bundle
                .input_manifest
                .iter()
                .any(|f| f.canonical_path == "native/0/libsub.a")
        );

        let bundled = collect_cargo_inputs_with_options(
            &classified,
            &empty_resolved_deps(),
            Some(&pkg),
            Some(&out_dir),
            1024 * 1024,
            CollectOptions {
                use_tree_bundles: true,
                out_dir_hygiene: true,
                skip_unused_out_dir: false,
            },
        )
        .expect("bundle collection should succeed");
        let out_entry = bundled
            .input_manifest
            .iter()
            .find(|f| f.canonical_path == "out")
            .unwrap();
        assert_eq!(
            bundled.tree_bundle_specs[&out_entry.digest]
                .exclusions
                .dedup_archive_rel_dirs,
            vec!["build".to_string()]
        );
        let out_decoded = crate::tree_bundle::decode_tree_bundle(
            &bundled.blob_bytes[&out_entry.digest],
            1024 * 1024,
        )
        .unwrap();
        let bundled_out_paths: Vec<&str> = out_decoded.iter().map(|e| e.rel_path.as_str()).collect();
        assert_eq!(bundled_out_paths, vec!["gen.rs"]);
    }

    #[test]
    fn collect_native_dir_keeps_verbatim_dot_o_under_hygiene() {
        let tmp = TempDir::new().unwrap();
        let pkg = tmp.path().join("pkg");
        let target_dir = tmp.path().join("target");
        let native_dir = target_dir.join("debug/build/native_out");
        fs::create_dir_all(pkg.join("src")).unwrap();
        fs::create_dir_all(&native_dir).unwrap();

        fs::write(pkg.join("src/lib.rs"), "pub fn f() {}\n").unwrap();
        fs::write(native_dir.join("custom.o"), b"verbatim-dot-o").unwrap();
        fs::write(native_dir.join("stray.o"), b"stray-dot-o").unwrap();

        let args = vec![
            "--crate-type".to_string(),
            "rlib".to_string(),
            "--out-dir".to_string(),
            target_dir.join("debug/deps").to_string_lossy().into_owned(),
            "-L".to_string(),
            format!("native={}", native_dir.display()),
            "-l".to_string(),
            "static:+verbatim=custom.o".to_string(),
            "src/lib.rs".to_string(),
        ];
        let Classification::RemoteEligible(classified) = classify_rustc_args(
            &args,
            &pkg,
            Some(&pkg),
            None,
            Some(&target_dir),
            &[],
        ) else {
            panic!("expected RemoteEligible");
        };

        let collected = collect_cargo_inputs_with_options(
            &classified,
            &empty_resolved_deps(),
            Some(&pkg),
            None,
            1024 * 1024,
            CollectOptions {
                use_tree_bundles: false,
                out_dir_hygiene: true,
                skip_unused_out_dir: false,
            },
        )
        .expect("collection should succeed");

        let native_paths: Vec<&str> = collected
            .input_manifest
            .iter()
            .map(|f| f.canonical_path.as_str())
            .filter(|p| p.starts_with("native/"))
            .collect();
        assert_eq!(native_paths, vec!["native/0/custom.o"]);
    }

    #[test]
    fn source_bytes_consistent_across_bundle_nonbundle_and_excludes_out_dir() {
        let tmp = TempDir::new().unwrap();
        let pkg = tmp.path().join("pkg");
        let out_dir = tmp.path().join("out_dir");
        let target_dir = tmp.path().join("target");
        fs::create_dir_all(pkg.join("src")).unwrap();
        fs::create_dir_all(&out_dir).unwrap();
        fs::create_dir_all(&target_dir).unwrap();

        let lib_src = "pub fn hello() -> u32 { 42 }\n";
        let mod_src = "pub const X: usize = 123456;\n";
        fs::write(pkg.join("src/lib.rs"), lib_src).unwrap();
        fs::write(pkg.join("src/extra.rs"), mod_src).unwrap();
        // Large OUT_DIR file must NOT be counted in source_bytes.
        fs::write(out_dir.join("generated.rs"), vec![b'a'; 8192]).unwrap();

        let expected_src_bytes = (lib_src.len() + mod_src.len()) as u64;
        let args = vec![
            "--crate-type".to_string(),
            "rlib".to_string(),
            "--out-dir".to_string(),
            target_dir.to_string_lossy().into_owned(),
            "src/lib.rs".to_string(),
        ];
        let Classification::RemoteEligible(classified) = classify_rustc_args(
            &args,
            &pkg,
            Some(&pkg),
            Some(&out_dir),
            Some(&target_dir),
            &[],
        ) else {
            panic!("expected RemoteEligible");
        };

        let nonbundled = collect_cargo_inputs_with_options(
            &classified,
            &empty_resolved_deps(),
            Some(&pkg),
            Some(&out_dir),
            1024 * 1024,
            CollectOptions {
                use_tree_bundles: false,
                out_dir_hygiene: true,
                skip_unused_out_dir: false,
            },
        )
        .expect("non-bundle collection should succeed");
        assert_eq!(nonbundled.source_bytes, expected_src_bytes);

        let bundled = collect_cargo_inputs_with_options(
            &classified,
            &empty_resolved_deps(),
            Some(&pkg),
            Some(&out_dir),
            1024 * 1024,
            CollectOptions {
                use_tree_bundles: true,
                out_dir_hygiene: true,
                skip_unused_out_dir: false,
            },
        )
        .expect("bundle collection should succeed");
        assert_eq!(bundled.source_bytes, expected_src_bytes);

        // Standalone single-file invocation (manifest_dir == None) sets source_bytes to that file's byte length.
        let standalone_dir = tmp.path().join("standalone");
        fs::create_dir_all(&standalone_dir).unwrap();
        let standalone_src = "fn main() { println!(\"standalone\"); }\n";
        fs::write(standalone_dir.join("main.rs"), standalone_src).unwrap();
        let standalone_args = vec![
            "--crate-type".to_string(),
            "rlib".to_string(),
            "--out-dir".to_string(),
            target_dir.to_string_lossy().into_owned(),
            "main.rs".to_string(),
        ];
        let Classification::RemoteEligible(standalone_classified) = classify_rustc_args(
            &standalone_args,
            &standalone_dir,
            None,
            None,
            Some(&target_dir),
            &[],
        ) else {
            panic!("expected RemoteEligible for standalone");
        };
        for use_tree_bundles in [false, true] {
            let standalone = collect_cargo_inputs_with_options(
                &standalone_classified,
                &empty_resolved_deps(),
                None,
                None,
                1024 * 1024,
                CollectOptions {
                    use_tree_bundles,
                    out_dir_hygiene: true,
                    skip_unused_out_dir: false,
                },
            )
            .expect("standalone collection should succeed");
            assert_eq!(standalone.source_bytes, standalone_src.len() as u64);
        }
    }

    #[test]
    fn detect_is_workspace_crate_classifies_workspace_registry_git_and_standalone() {
        let tmp = TempDir::new().unwrap();
        let ws_pkg = tmp.path().join("my-workspace/crates/foo");
        let real_cargo = tmp.path().join("real-cargo");
        let reg_crate = real_cargo.join("registry/src/private-reg-123/serde-1.0.0");
        let git_crate = real_cargo.join("git/checkouts/tokio-abc/deadbeef");
        let link_cargo = tmp.path().join("cargo-link");
        let dot_cargo_git = tmp.path().join("home/.cargo/git/checkouts/repo-1/rev");

        fs::create_dir_all(&ws_pkg).unwrap();
        fs::create_dir_all(&reg_crate).unwrap();
        fs::create_dir_all(&git_crate).unwrap();
        fs::create_dir_all(&dot_cargo_git).unwrap();
        fs::write(reg_crate.join(".cargo-ok"), "").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real_cargo, &link_cargo).unwrap();

        let empty_env = HashMap::new();
        assert!(!detect_is_workspace_crate(None, &empty_env));
        assert!(detect_is_workspace_crate(Some(&ws_pkg), &empty_env));
        assert!(!detect_is_workspace_crate(Some(&reg_crate), &empty_env));
        assert!(!detect_is_workspace_crate(Some(&dot_cargo_git), &empty_env));

        // HOME-only fallback branch (CARGO_HOME unset): HOME/.cargo/registry/src/... (even without
        // .cargo-ok) and HOME/.cargo/git/checkouts/... must both return false.
        let home_only = tmp.path().join("home-only");
        let home_reg = home_only.join(".cargo/registry/src/index-abc/serde-1.0.0");
        let home_git = home_only.join(".cargo/git/checkouts/tokio-abc/deadbeef");
        fs::create_dir_all(&home_reg).unwrap();
        fs::create_dir_all(&home_git).unwrap();
        assert!(detect_is_workspace_crate(Some(&home_reg), &empty_env));
        let mut env_home_only = HashMap::new();
        env_home_only.insert(
            "HOME".to_string(),
            home_only.to_string_lossy().into_owned(),
        );
        assert!(detect_is_workspace_crate(Some(&ws_pkg), &env_home_only));
        assert!(!detect_is_workspace_crate(Some(&home_reg), &env_home_only));
        assert!(!detect_is_workspace_crate(Some(&home_git), &env_home_only));

        let mut env_cargo_home = HashMap::new();
        env_cargo_home.insert(
            "CARGO_HOME".to_string(),
            real_cargo.to_string_lossy().into_owned(),
        );
        assert!(detect_is_workspace_crate(Some(&ws_pkg), &env_cargo_home));
        assert!(!detect_is_workspace_crate(Some(&reg_crate), &env_cargo_home));
        assert!(!detect_is_workspace_crate(Some(&git_crate), &env_cargo_home));

        #[cfg(unix)]
        {
            let mut env_symlink_home = HashMap::new();
            env_symlink_home.insert(
                "CARGO_HOME".to_string(),
                link_cargo.to_string_lossy().into_owned(),
            );
            assert!(!detect_is_workspace_crate(
                Some(&reg_crate),
                &env_symlink_home
            ));
            assert!(!detect_is_workspace_crate(
                Some(&git_crate),
                &env_symlink_home
            ));
        }
    }

    #[test]
    fn discover_clippy_config_handles_in_crate_ancestor_env_and_escaping_symlink() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let sub = ws.join("crates/sub");
        let empty_dir = tmp.path().join("empty_conf");
        let override_dir = tmp.path().join("override_conf");
        fs::create_dir_all(&sub).unwrap();
        fs::create_dir_all(&empty_dir).unwrap();
        fs::create_dir_all(&override_dir).unwrap();

        let empty_env = HashMap::new();

        // 1. None when no clippy.toml exists anywhere in ancestor chain.
        assert_eq!(
            discover_clippy_config(Some(&sub), &ws, &empty_env, 1024 * 1024).unwrap(),
            ClippyConfigSource::None
        );

        // 2. Empty CLIPPY_CONF_DIR -> EmptyOverride (does not walk ancestors even when root has clippy.toml).
        let ws_clippy = ws.join("clippy.toml");
        fs::write(&ws_clippy, b"too-many-arguments-threshold = 1\n").unwrap();
        let mut env_empty_override = HashMap::new();
        env_empty_override.insert(
            "CLIPPY_CONF_DIR".to_string(),
            empty_dir.to_string_lossy().into_owned(),
        );
        assert_eq!(
            discover_clippy_config(Some(&sub), &ws, &env_empty_override, 1024 * 1024).unwrap(),
            ClippyConfigSource::EmptyOverride
        );

        // 3. Workspace-root ancestor -> External("clippy_conf/clippy.toml"), also with relative manifest_dir.
        match discover_clippy_config(Some(Path::new("crates/sub")), &ws, &empty_env, 1024 * 1024)
            .unwrap()
        {
            ClippyConfigSource::External {
                host_dir,
                canonical_path,
                bytes,
                digest,
                source_path,
            } => {
                assert_eq!(host_dir, ws);
                assert_eq!(canonical_path, "clippy_conf/clippy.toml");
                assert_eq!(bytes, b"too-many-arguments-threshold = 1\n");
                assert_eq!(digest, blake3::hash(&bytes).to_hex().to_string());
                assert_eq!(source_path, fs::canonicalize(&ws_clippy).unwrap());
            }
            other => panic!("expected External for ancestor clippy.toml, got {other:?}"),
        }

        // 4. Explicit CLIPPY_CONF_DIR overrides ancestor without walking up.
        let override_dot = override_dir.join(".clippy.toml");
        fs::write(&override_dot, b"cognitive-complexity-threshold = 5\n").unwrap();
        let mut env_override = HashMap::new();
        env_override.insert(
            "CLIPPY_CONF_DIR".to_string(),
            override_dir.to_string_lossy().into_owned(),
        );
        match discover_clippy_config(Some(&sub), &ws, &env_override, 1024 * 1024).unwrap() {
            ClippyConfigSource::External {
                host_dir,
                canonical_path,
                bytes,
                ..
            } => {
                assert_eq!(host_dir, override_dir);
                assert_eq!(canonical_path, "clippy_conf/.clippy.toml");
                assert_eq!(bytes, b"cognitive-complexity-threshold = 5\n");
            }
            other => panic!("expected External for CLIPPY_CONF_DIR override, got {other:?}"),
        }

        // 5. Symlink inside crate -> External (even when pointing inside/outside crate).
        #[cfg(unix)]
        {
            let shared = tmp.path().join("shared_clippy.toml");
            fs::write(&shared, b"disallowed-names = [\"foo\"]\n").unwrap();
            let sub_link = sub.join("clippy.toml");
            std::os::unix::fs::symlink(&shared, &sub_link).unwrap();
            match discover_clippy_config(Some(&sub), &ws, &empty_env, 1024 * 1024).unwrap() {
                ClippyConfigSource::External {
                    host_dir,
                    canonical_path,
                    bytes,
                    source_path,
                    ..
                } => {
                    assert_eq!(host_dir, sub);
                    assert_eq!(canonical_path, "clippy_conf/clippy.toml");
                    assert_eq!(bytes, b"disallowed-names = [\"foo\"]\n");
                    assert_eq!(source_path, fs::canonicalize(&shared).unwrap());
                }
                other => panic!("expected External for symlinked clippy.toml, got {other:?}"),
            }
            fs::remove_file(&sub_link).unwrap();
        }

        // 6. Regular file directly inside CARGO_MANIFEST_DIR -> InSrcDir.
        fs::write(sub.join("clippy.toml"), b"msrv = \"1.80.0\"\n").unwrap();
        assert_eq!(
            discover_clippy_config(Some(&sub), &ws, &empty_env, 1024 * 1024).unwrap(),
            ClippyConfigSource::InSrcDir
        );
    }

    #[test]
    fn cargo_toml_uses_workspace_inheritance_detects_inheritance_forms() {
        assert!(cargo_toml_uses_workspace_inheritance(
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\n[dependencies]\ndep.workspace = true\n"
        ));
        assert!(cargo_toml_uses_workspace_inheritance(
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\n[dependencies]\ndep = { workspace = true, features = [\"a\"] }\n"
        ));
        assert!(cargo_toml_uses_workspace_inheritance(
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\n[target.'cfg(unix)'.dependencies]\nx = { workspace = true }\n"
        ));
        assert!(cargo_toml_uses_workspace_inheritance(
            "[package]\nname = \"a\"\nversion.workspace = true\n"
        ));
        assert!(!cargo_toml_uses_workspace_inheritance(
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nserde = \"1.0\"\n"
        ));
    }

    #[test]
    fn discover_workspace_root_manifest_resolves_ancestors_and_respects_guards() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let nested_cwd = ws.join("crates/nested");
        let member = nested_cwd.join("member");
        let plain_member = nested_cwd.join("plain");
        fs::create_dir_all(&member).unwrap();
        fs::create_dir_all(&plain_member).unwrap();

        let ws_toml = "[workspace]\nmembers = [\"crates/nested/member\", \"crates/nested/plain\"]\n[workspace.package]\nversion = \"0.1.0\"\n";
        let ws_toml_path = ws.join("Cargo.toml");
        fs::write(&ws_toml_path, ws_toml).unwrap();
        fs::write(
            member.join("Cargo.toml"),
            "[package]\nname = \"member\"\nversion.workspace = true\n",
        )
        .unwrap();
        fs::write(
            plain_member.join("Cargo.toml"),
            "[package]\nname = \"plain\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();

        // 1. Discovers ancestor [workspace] when cwd == ws_root.
        let found = discover_workspace_root_manifest(&member, &ws, 1024 * 1024)
            .expect("expected workspace root Cargo.toml");
        assert_eq!(found.host_path, ws_toml_path);
        assert_eq!(found.bytes, ws_toml.as_bytes());
        assert_eq!(
            found.digest,
            blake3::hash(ws_toml.as_bytes()).to_hex().to_string()
        );

        // 2. Discovers ancestor [workspace] when cwd is a nested subdir.
        let found_nested = discover_workspace_root_manifest(&member, &nested_cwd, 1024 * 1024)
            .expect("expected workspace root Cargo.toml from nested cwd");
        assert_eq!(found_nested.host_path, ws_toml_path);

        // 3. Relative manifest_dir resolves against cwd and returns an absolute host_path.
        let found_rel = discover_workspace_root_manifest(
            Path::new("crates/nested/member"),
            &ws,
            1024 * 1024,
        )
        .expect("expected workspace root Cargo.toml for relative manifest_dir");
        assert!(found_rel.host_path.is_absolute());
        assert_eq!(found_rel.host_path, ws_toml_path);

        // 4. Returns None when manifest_dir itself is the workspace root.
        assert!(discover_workspace_root_manifest(&ws, &ws, 1024 * 1024).is_none());

        // 5. Returns None when member Cargo.toml has no workspace inheritance.
        assert!(discover_workspace_root_manifest(&plain_member, &ws, 1024 * 1024).is_none());

        // 6. Returns None when root Cargo.toml exceeds max_bytes.
        let member_len = fs::metadata(member.join("Cargo.toml")).unwrap().len();
        assert!(member_len < ws_toml.len() as u64);
        assert!(discover_workspace_root_manifest(&member, &ws, member_len).is_none());
    }

    #[test]
    fn discover_workspace_extra_files_resolves_and_enforces_containment_and_caps() {
        let tmp = TempDir::new().unwrap();
        let outside = tmp.path().join("outside_secret.txt");
        fs::write(&outside, b"top-secret").unwrap();

        let ws = tmp.path().join("ws");
        let member = ws.join("src/cmd");
        let bin_dir = member.join("src/bin");
        let docs_dir = ws.join("docs");
        let git_dir = ws.join(".git");
        let target_dir = ws.join("target");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&docs_dir).unwrap();
        fs::create_dir_all(&git_dir).unwrap();
        fs::create_dir_all(&target_dir).unwrap();
        fs::write(ws.join("Cargo.toml"), "[workspace]\nmembers = [\"src/cmd\"]\n").unwrap();
        fs::write(ws.join("README.md"), b"hello-readme").unwrap();
        fs::write(docs_dir.join("spec.txt"), b"spec-body").unwrap();
        fs::write(git_dir.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
        fs::write(target_dir.join("foo"), b"target-bytes").unwrap();
        fs::write(member.join("inside.txt"), b"inside-member").unwrap();

        // Symlinks for escape and .git/target leak tests.
        std::os::unix::fs::symlink(&outside, docs_dir.join("escape.txt")).unwrap();
        std::os::unix::fs::symlink(git_dir.join("HEAD"), docs_dir.join("git_link.txt")).unwrap();
        std::os::unix::fs::symlink(target_dir.join("foo"), docs_dir.join("target_link.txt"))
            .unwrap();

        let greptime_rs = bin_dir.join("greptime.rs");
        let abs_readme_literal = format!("{}/a/../README.md", ws.display());
        let escape_outside_literal = "../../../../../outside_secret.txt";
        fs::write(
            &greptime_rs,
            format!(
                r#"
#![doc = include_str!("../../../../README.md")]
const SPEC: &[u8] = include_bytes!("../../../../docs/spec.txt");
const ABS: &str = include_str!("{abs_readme_literal}");
const INSIDE: &str = include_str!("../../inside.txt");
const ESCAPE_LEX: &str = include_str!("{escape_outside_literal}");
const ESCAPE_SYM: &str = include_str!("../../../../docs/escape.txt");
const GIT_LINK: &str = include_str!("../../../../docs/git_link.txt");
const TARGET_LINK: &str = include_str!("../../../../docs/target_link.txt");
const GIT_DIR: &str = include_str!("../../../../.git/HEAD");
const TARGET_DIR: &str = include_str!("../../../../target/foo");
const ROOT_TOML: &str = include_str!("../../../../Cargo.toml");
const COLLIDE_MEMBER: &str = include_str!("../../../../src/cmd/inside.txt");
"#,
            ),
        )
        .unwrap();

        // 1. Discovers README.md and docs/spec.txt with absolute and relative manifest_dir.
        let found_abs = discover_workspace_extra_files(
            &member,
            &ws,
            "src/cmd",
            Some(&greptime_rs),
            1024 * 1024,
        );
        let rels_abs: Vec<&str> = found_abs.iter().map(|f| f.ws_rel_path.as_str()).collect();
        assert_eq!(rels_abs, vec!["README.md", "docs/spec.txt"]);

        let found_rel = discover_workspace_extra_files(
            Path::new("src/cmd"),
            &ws,
            "src/cmd",
            Some(Path::new("src/cmd/src/bin/greptime.rs")),
            1024 * 1024,
        );
        let rels_rel: Vec<&str> = found_rel.iter().map(|f| f.ws_rel_path.as_str()).collect();
        assert_eq!(rels_rel, vec!["README.md", "docs/spec.txt"]);

        // Empty ws_rel returns empty.
        assert!(
            discover_workspace_extra_files(&ws, &ws, "", Some(&greptime_rs), 1024 * 1024)
                .is_empty()
        );

        // File colliding with ws_rel (e.g. ws_rel = "docs" excludes "docs/spec.txt").
        assert_eq!(
            discover_workspace_extra_files(&member, &ws, "docs", Some(&greptime_rs), 1024 * 1024)
                .iter()
                .map(|f| f.ws_rel_path.as_str())
                .collect::<Vec<_>>(),
            vec!["README.md"]
        );

        // 2. Budget enforcement: "README.md" (12 bytes) + "docs/spec.txt" (9 bytes) -> budget 15 keeps only README.md.
        let found_budget =
            discover_workspace_extra_files(&member, &ws, "src/cmd", Some(&greptime_rs), 15);
        assert_eq!(
            found_budget
                .iter()
                .map(|f| f.ws_rel_path.as_str())
                .collect::<Vec<_>>(),
            vec!["README.md"]
        );

        // 3. MAX_WS_EXTRA_FILES cap.
        let cap_ws = tmp.path().join("cap_ws");
        let cap_member = cap_ws.join("crates/m");
        let cap_src = cap_member.join("src");
        let cap_shared = cap_ws.join("shared");
        fs::create_dir_all(&cap_src).unwrap();
        fs::create_dir_all(&cap_shared).unwrap();
        let mut cap_code = String::new();
        for idx in 0..(crate::action_key::MAX_WS_EXTRA_FILES + 5) {
            let name = format!("f{idx:03}.txt");
            fs::write(cap_shared.join(&name), b"x").unwrap();
            cap_code.push_str(&format!(
                "const C{idx}: &str = include_str!(\"../../../shared/{name}\");\n"
            ));
        }
        let cap_lib = cap_src.join("lib.rs");
        fs::write(&cap_lib, cap_code).unwrap();
        let found_capped = discover_workspace_extra_files(
            &cap_member,
            &cap_ws,
            "crates/m",
            Some(&cap_lib),
            1024 * 1024,
        );
        assert_eq!(found_capped.len(), crate::action_key::MAX_WS_EXTRA_FILES);
    }

    #[test]
    fn try_collect_cargo_inputs_distinguishes_src_budget_out_dir_budget_and_out_dir_symlink() {
        let tmp = TempDir::new().unwrap();
        let pkg = tmp.path().join("pkg");
        let out_dir = tmp.path().join("out_gen");
        let symlink_out = tmp.path().join("out_symlink");
        let target_dir = tmp.path().join("target");
        fs::create_dir_all(pkg.join("src")).unwrap();
        fs::create_dir_all(&out_dir).unwrap();
        fs::create_dir_all(target_dir.join("debug/deps")).unwrap();
        std::os::unix::fs::symlink(&out_dir, &symlink_out).unwrap();

        fs::write(
            pkg.join("Cargo.toml"),
            "[package]\nname = \"err_pkg\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        fs::write(pkg.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();

        let args = vec![
            "--crate-name".to_string(),
            "err_pkg".to_string(),
            "--crate-type".to_string(),
            "rlib".to_string(),
            "--out-dir".to_string(),
            target_dir.join("debug/deps").to_string_lossy().into_owned(),
            "src/lib.rs".to_string(),
        ];
        let Classification::RemoteEligible(classified) = classify_rustc_args(
            &args,
            &pkg,
            Some(&pkg),
            Some(&out_dir),
            Some(&target_dir),
            &[],
        ) else {
            panic!("expected RemoteEligible");
        };

        // 1. SrcBudgetExceeded in both legacy and bundled modes.
        for use_tree_bundles in [false, true] {
            let err = try_collect_cargo_inputs_with_options(
                &classified,
                &empty_resolved_deps(),
                Some(&pkg),
                Some(&out_dir),
                10,
                CollectOptions {
                    use_tree_bundles,
                    out_dir_hygiene: true,
                    skip_unused_out_dir: false,
                },
            )
            .unwrap_err();
            assert_eq!(err, InputCollectionError::SrcBudgetExceeded);
            assert_eq!(
                err.fallback_reason(),
                "input_collection_src_budget_exceeded"
            );
        }

        // Standalone src exceeding budget also reports SrcBudgetExceeded.
        let standalone_err = try_collect_cargo_inputs_with_options(
            &classified,
            &empty_resolved_deps(),
            None,
            None,
            5,
            CollectOptions {
                use_tree_bundles: false,
                out_dir_hygiene: true,
                skip_unused_out_dir: false,
            },
        )
        .unwrap_err();
        assert_eq!(standalone_err, InputCollectionError::SrcBudgetExceeded);

        // 2. OutDirBudgetExceeded when src fits in budget (4096 bytes) but OUT_DIR does not.
        fs::write(out_dir.join("big.dat"), vec![b'z'; 8192]).unwrap();
        for use_tree_bundles in [false, true] {
            let err = try_collect_cargo_inputs_with_options(
                &classified,
                &empty_resolved_deps(),
                Some(&pkg),
                Some(&out_dir),
                4096,
                CollectOptions {
                    use_tree_bundles,
                    out_dir_hygiene: true,
                    skip_unused_out_dir: false,
                },
            )
            .unwrap_err();
            assert_eq!(err, InputCollectionError::OutDirBudgetExceeded);
            assert_eq!(
                err.fallback_reason(),
                "input_collection_out_dir_budget_exceeded"
            );
        }

        // 3. OutDirSymlink takes precedence when OUT_DIR is a symlink.
        for use_tree_bundles in [false, true] {
            let err = try_collect_cargo_inputs_with_options(
                &classified,
                &empty_resolved_deps(),
                Some(&pkg),
                Some(&symlink_out),
                4096,
                CollectOptions {
                    use_tree_bundles,
                    out_dir_hygiene: true,
                    skip_unused_out_dir: false,
                },
            )
            .unwrap_err();
            assert_eq!(err, InputCollectionError::OutDirSymlink);
            assert_eq!(err.fallback_reason(), "input_collection_out_dir_symlink");
        }

        // 4. IoError & Other fallback_reason spellings.
        let missing_standalone = ClassifiedRemote {
            input_rs_abs: tmp.path().join("does_not_exist.rs"),
            ..classified.clone()
        };
        let io_err = try_collect_cargo_inputs_with_options(
            &missing_standalone,
            &empty_resolved_deps(),
            None,
            None,
            4096,
            CollectOptions::default(),
        )
        .unwrap_err();
        assert_eq!(io_err, InputCollectionError::IoError);
        assert_eq!(io_err.fallback_reason(), "input_collection_io_error");

        let outside_manifest = try_collect_cargo_inputs_with_options(
            &missing_standalone,
            &empty_resolved_deps(),
            Some(&pkg),
            None,
            4096,
            CollectOptions::default(),
        )
        .unwrap_err();
        assert_eq!(outside_manifest, InputCollectionError::Other);
        assert_eq!(outside_manifest.fallback_reason(), "input_collection_failed");
    }

    #[tokio::test]
    async fn collect_windows_msvc_native_dir_includes_uppercase_lib_and_aliases_requested_case() {
        use crate::client::classify::{CrateTimeKind, RemoteLinkKind};
        use crate::client::dag::{NativeLibKind, NativeLibSpec};

        let tmp = TempDir::new().unwrap();
        let pkg = tmp.path().join("pkg");
        let src = pkg.join("src");
        let native_dir = tmp.path().join("native");
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(&native_dir).unwrap();
        fs::write(src.join("lib.rs"), "pub fn f() {}\n").unwrap();
        fs::write(native_dir.join("FOO.LIB"), b"uppercase coff archive").unwrap();
        fs::write(native_dir.join("exact.lib"), b"exact coff archive").unwrap();
        fs::write(native_dir.join("extra.OBJ"), b"coff object").unwrap();
        fs::write(native_dir.join("skip.txt"), b"not a native lib").unwrap();

        let foo_digest = blake3::hash(b"uppercase coff archive").to_hex().to_string();
        let exact_digest = blake3::hash(b"exact coff archive").to_hex().to_string();

        let classified = ClassifiedRemote {
            input_rs_abs: src.join("lib.rs"),
            input_rs_arg_idx: 0,
            input_rs_is_relative: true,
            client_out_dir: tmp.path().join("target/debug/deps"),
            derived_target_root: None,
            cargo_target_dir: None,
            target_triple: Some("x86_64-pc-windows-msvc".to_string()),
            crate_name: Some("win_collect".to_string()),
            opt_level: "0".to_string(),
            split_debuginfo: None,
            is_metadata_only: false,
            is_proc_macro_crate: false,
            crate_time_kind: CrateTimeKind::Lib,
            remote_link_kind: RemoteLinkKind::None,
            json_artifacts_requested: false,
            direct_externs: Vec::new(),
            dep_search_dirs: Vec::new(),
            native_search_dirs: vec![SearchDir {
                path: native_dir.clone(),
                idx: 0,
            }],
            verbatim_static_files: Vec::new(),
            cli_native_libs: vec![
                NativeLibSpec {
                    kind: NativeLibKind::Static,
                    name: "foo".to_string(),
                    verbatim: false,
                    bundle: true,
                },
                NativeLibSpec {
                    kind: NativeLibKind::Static,
                    name: "exact".to_string(),
                    verbatim: false,
                    bundle: true,
                },
            ],
            external_native_search_dirs: Vec::new(),
            external_framework_search_dirs: Vec::new(),
            requires_external_native_linking: false,
            has_user_src_remap: false,
            has_any_user_remap_prefix: false,
            debuginfo_enabled: false,
            linker_plugin_lto: false,
            transparent_thinlto_eligible_args: false,
            extra_filename: None,
            normalized_args: vec!["src/lib.rs".to_string()],
        };

        let unused_daemon = DaemonClient::for_socket(tmp.path().join("unused.sock"));

        // 1. Check both sync and daemon-batched collection with out_dir_hygiene=true:
        //    - `FOO.LIB` is emitted AND aliased as `native/0/foo.lib` with the same digest.
        //    - `exact.lib` is emitted once without duplicate `native/0/exact.lib`.
        //    - `libfoo.a` is NOT aliased since `foo.lib` matched.
        //    - `extra.OBJ` is excluded when out_dir_hygiene=true.
        for use_daemon in [false, true] {
            let collected = if use_daemon {
                try_collect_cargo_inputs_with_daemon_options(
                    &classified,
                    &empty_resolved_deps(),
                    Some(&pkg),
                    None,
                    1024 * 1024,
                    &unused_daemon,
                    CollectOptions {
                        use_tree_bundles: false,
                        out_dir_hygiene: true,
                        skip_unused_out_dir: false,
                    },
                )
                .await
                .unwrap()
            } else {
                try_collect_cargo_inputs_with_options(
                    &classified,
                    &empty_resolved_deps(),
                    Some(&pkg),
                    None,
                    1024 * 1024,
                    CollectOptions {
                        use_tree_bundles: false,
                        out_dir_hygiene: true,
                        skip_unused_out_dir: false,
                    },
                )
                .unwrap()
            };

            let native_entries: Vec<(&str, &str)> = collected
                .input_manifest
                .iter()
                .filter(|f| f.canonical_path.starts_with("native/"))
                .map(|f| (f.canonical_path.as_str(), f.digest.as_str()))
                .collect();
            assert_eq!(
                native_entries,
                vec![
                    ("native/0/FOO.LIB", foo_digest.as_str()),
                    ("native/0/exact.lib", exact_digest.as_str()),
                    ("native/0/foo.lib", foo_digest.as_str()),
                ],
                "unexpected native entries for use_daemon={use_daemon}"
            );
        }

        // 2. When out_dir_hygiene=false, `.OBJ` (case-insensitive) is also included.
        let no_hygiene = try_collect_cargo_inputs_with_options(
            &classified,
            &empty_resolved_deps(),
            Some(&pkg),
            None,
            1024 * 1024,
            CollectOptions {
                use_tree_bundles: false,
                out_dir_hygiene: false,
                skip_unused_out_dir: false,
            },
        )
        .unwrap();
        assert!(
            no_hygiene
                .input_manifest
                .iter()
                .any(|f| f.canonical_path == "native/0/extra.OBJ")
        );
        assert!(
            !no_hygiene
                .input_manifest
                .iter()
                .any(|f| f.canonical_path == "native/0/skip.txt")
        );
    }

    #[tokio::test]
    async fn collect_skips_out_dir_tree_bundle_when_skip_unused_out_dir_and_keeps_native_lib_and_symlink_check()
    {
        let tmp = TempDir::new().unwrap();
        let pkg = tmp.path().join("pkg");
        let target_dir = tmp.path().join("target");
        let deps_dir = target_dir.join("debug/deps");
        let out_dir = target_dir.join("debug/build/jemalloc-abc/out");
        let native_lib_dir = out_dir.join("build/lib");
        let sym_out = target_dir.join("symlink_out");
        fs::create_dir_all(pkg.join("src")).unwrap();
        fs::create_dir_all(&deps_dir).unwrap();
        fs::create_dir_all(&native_lib_dir).unwrap();
        std::os::unix::fs::symlink(&out_dir, &sym_out).unwrap();

        fs::write(pkg.join("src/lib.rs"), "pub fn init() {}\n").unwrap();
        fs::write(out_dir.join("Makefile"), "OUT = /abs/old/path\n").unwrap();
        fs::write(out_dir.join("extra.txt"), b"extra").unwrap();
        fs::write(native_lib_dir.join("libjemalloc.a"), b"jemalloc-archive").unwrap();

        let base_args = vec![
            "--crate-name".to_string(),
            "tikv_jemalloc_sys".to_string(),
            "--crate-type".to_string(),
            "rlib".to_string(),
            "--out-dir".to_string(),
            deps_dir.to_string_lossy().into_owned(),
            "-L".to_string(),
            format!("native={}", native_lib_dir.display()),
            "src/lib.rs".to_string(),
        ];
        let Classification::RemoteEligible(classified) = classify_rustc_args(
            &base_args,
            &pkg,
            Some(&pkg),
            Some(&out_dir),
            Some(&target_dir),
            &[],
        ) else {
            panic!("expected RemoteEligible");
        };

        let unused_daemon = DaemonClient::for_socket(tmp.path().join("unused.sock"));

        // 1. With skip_unused_out_dir: true and out_dir_hygiene: true (both bundled and non-bundled,
        //    sync and daemon): "out" / "out/*" is omitted, while native/0/libjemalloc.a IS collected.
        for use_tree_bundles in [false, true] {
            let sync_res = try_collect_cargo_inputs_with_options(
                &classified,
                &empty_resolved_deps(),
                Some(&pkg),
                Some(&out_dir),
                1024 * 1024,
                CollectOptions {
                    use_tree_bundles,
                    out_dir_hygiene: true,
                    skip_unused_out_dir: true,
                },
            )
            .unwrap();
            assert!(
                !sync_res
                    .input_manifest
                    .iter()
                    .any(|f| f.canonical_path == "out" || f.canonical_path.starts_with("out/"))
            );
            assert!(
                sync_res
                    .input_manifest
                    .iter()
                    .any(|f| f.canonical_path == "native/0/libjemalloc.a")
            );
        }

        // Daemon non-bundled path skips "out" as well (bundled daemon path uses the same gate).
        let daemon_nonbundled = try_collect_cargo_inputs_with_daemon_options(
            &classified,
            &empty_resolved_deps(),
            Some(&pkg),
            Some(&out_dir),
            1024 * 1024,
            &unused_daemon,
            CollectOptions {
                use_tree_bundles: false,
                out_dir_hygiene: true,
                skip_unused_out_dir: true,
            },
        )
        .await
        .unwrap();
        assert!(
            !daemon_nonbundled
                .input_manifest
                .iter()
                .any(|f| f.canonical_path == "out" || f.canonical_path.starts_with("out/"))
        );
        assert!(
            daemon_nonbundled
                .input_manifest
                .iter()
                .any(|f| f.canonical_path == "native/0/libjemalloc.a")
        );

        // 2. When CLI args reference OUT_DIR via -C link-arg=-T/__shardc__/out/link.x or
        //    <OUT_DIR>/extra.txt, "out" IS still packed.
        let mut classified_link_arg = classified.clone();
        classified_link_arg.normalized_args.splice(
            0..0,
            [
                "-C".to_string(),
                "link-arg=-T/__shardc__/out/link.x".to_string(),
            ],
        );

        let mut args_with_cfg = base_args.clone();
        args_with_cfg.splice(
            0..0,
            [
                "--cfg".to_string(),
                format!("extra_file={}", out_dir.join("extra.txt").display()),
            ],
        );
        let Classification::RemoteEligible(classified_cfg) = classify_rustc_args(
            &args_with_cfg,
            &pkg,
            Some(&pkg),
            Some(&out_dir),
            Some(&target_dir),
            &[],
        ) else {
            panic!("expected RemoteEligible");
        };

        for classified_ref in [classified_link_arg, classified_cfg] {
            let res_ref = try_collect_cargo_inputs_with_options(
                &classified_ref,
                &empty_resolved_deps(),
                Some(&pkg),
                Some(&out_dir),
                1024 * 1024,
                CollectOptions {
                    use_tree_bundles: true,
                    out_dir_hygiene: true,
                    skip_unused_out_dir: true,
                },
            )
            .unwrap();
            assert!(
                res_ref
                    .input_manifest
                    .iter()
                    .any(|f| f.canonical_path == "out"),
                "expected out TreeBundle when CLI references OUT_DIR"
            );
        }

        // 3. When OUT_DIR is a symlink, still returns Err(InputCollectionError::OutDirSymlink).
        let err = try_collect_cargo_inputs_with_options(
            &classified,
            &empty_resolved_deps(),
            Some(&pkg),
            Some(&sym_out),
            1024 * 1024,
            CollectOptions {
                use_tree_bundles: true,
                out_dir_hygiene: true,
                skip_unused_out_dir: true,
            },
        )
        .unwrap_err();
        assert_eq!(err, InputCollectionError::OutDirSymlink);
    }
}
