use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use walkdir::{DirEntry, WalkDir};

use crate::client::classify::{ClassifiedRemote, lexical_normalize};
use crate::client::daemon::DaemonClient;
use crate::client::dag::{DagStore, ResolvedDeps};
use crate::proto::{InputFile, InputKind};

#[derive(Debug)]
pub struct CollectedCargoInputs {
    pub input_manifest: Vec<InputFile>,
    pub blob_bytes: HashMap<String, Vec<u8>>,
    pub blob_paths: HashMap<String, PathBuf>,
    pub client_src_root: PathBuf,
    pub rel_rs_canonical: String,
    pub has_so_inputs: bool,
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

    let mut out = PathBuf::new();
    for _ in 0..(base_comps.len() - common) {
        out.push("..");
    }
    for comp in &target_comps[common..] {
        out.push(comp);
    }
    if out.as_os_str().is_empty() {
        ".".to_string()
    } else {
        out.to_string_lossy().into_owned()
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
    track_rel_rs: Option<&str>,
    source_bytes: &mut u64,
    max_source_bytes: u64,
    input_manifest: &mut Vec<InputFile>,
    blob_bytes: &mut HashMap<String, Vec<u8>>,
    blob_paths: &mut HashMap<String, PathBuf>,
) -> Option<bool>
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
                return None;
            }
        };
        let ft = entry.file_type();
        if ft.is_dir() || (!ft.is_file() && !ft.is_symlink()) {
            continue;
        }

        let rel_path = entry.path().strip_prefix(root_norm).ok()?;
        let Some(rel_str) = all_normal_components(rel_path) else {
            continue;
        };
        let canonical_path = format!("{canonical_prefix}/{rel_str}");

        if ft.is_file() {
            let meta = entry.metadata().ok()?;
            if source_bytes.checked_add(meta.len())? > max_source_bytes {
                return None;
            }
            let data = fs::read(entry.path()).ok()?;
            *source_bytes = source_bytes.checked_add(data.len() as u64)?;
            if *source_bytes > max_source_bytes {
                return None;
            }
            let digest = blake3::hash(&data).to_hex().to_string();
            let is_executable = (meta.permissions().mode() & 0o111) != 0;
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

    Some(saw_target_rs)
}

#[allow(clippy::too_many_arguments)]
fn walk_source_tree_pending<F>(
    root_norm: &Path,
    canonical_prefix: &str,
    filter_fn: F,
    track_rel_rs: Option<&str>,
    source_bytes: &mut u64,
    max_source_bytes: u64,
    input_manifest: &mut Vec<InputFile>,
    pending_files: &mut Vec<PendingRegularFile>,
) -> Option<bool>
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
                return None;
            }
        };
        let ft = entry.file_type();
        if ft.is_dir() || (!ft.is_file() && !ft.is_symlink()) {
            continue;
        }

        let rel_path = entry.path().strip_prefix(root_norm).ok()?;
        let Some(rel_str) = all_normal_components(rel_path) else {
            continue;
        };
        let canonical_path = format!("{canonical_prefix}/{rel_str}");

        if ft.is_file() {
            let meta = entry.metadata().ok()?;
            *source_bytes = source_bytes.checked_add(meta.len())?;
            if *source_bytes > max_source_bytes {
                return None;
            }
            let is_executable = (meta.permissions().mode() & 0o111) != 0;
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

    Some(saw_target_rs)
}

pub fn collect_cargo_inputs(
    classified: &ClassifiedRemote,
    resolved_deps: &ResolvedDeps,
    manifest_dir: Option<&Path>,
    out_dir_env: Option<&Path>,
    max_source_bytes: u64,
) -> Option<CollectedCargoInputs> {
    let out_dir_env_norm = out_dir_env.map(lexical_normalize);
    let mut input_manifest = Vec::new();
    let mut blob_bytes: HashMap<String, Vec<u8>> = HashMap::new();
    let mut blob_paths: HashMap<String, PathBuf> = HashMap::new();
    let mut source_bytes: u64 = 0;

    let (client_src_root, rel_rs_canonical) = if let Some(mdir) = manifest_dir {
        let mdir_norm = lexical_normalize(mdir);
        let rel_rs = classified.input_rs_abs.strip_prefix(&mdir_norm).ok()?;
        let rel_rs_canonical = all_normal_components(rel_rs)?;
        let excluded_member_dirs = workspace_excluded_member_dirs(&mdir_norm);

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
            Some(&rel_rs_canonical),
            &mut source_bytes,
            max_source_bytes,
            &mut input_manifest,
            &mut blob_bytes,
            &mut blob_paths,
        )?;

        if !saw_input_rs {
            return None;
        }
        (mdir_norm, rel_rs_canonical)
    } else {
        let meta = fs::metadata(&classified.input_rs_abs).ok()?;
        if !meta.is_file() {
            return None;
        }
        if source_bytes.checked_add(meta.len())? > max_source_bytes {
            return None;
        }
        let data = fs::read(&classified.input_rs_abs).ok()?;
        source_bytes = source_bytes.checked_add(data.len() as u64)?;
        if source_bytes > max_source_bytes {
            return None;
        }
        let filename = classified.input_rs_abs.file_name()?.to_str()?;
        if filename.contains('\0') {
            return None;
        }
        let client_src_root = classified
            .input_rs_abs
            .parent()
            .unwrap_or_else(|| Path::new("/"))
            .to_path_buf();
        let digest = blake3::hash(&data).to_hex().to_string();
        let is_executable = (meta.permissions().mode() & 0o111) != 0;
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
        (client_src_root, filename.to_string())
    };

    if let Some(odir) = out_dir_env_norm.as_deref() {
        match fs::symlink_metadata(odir) {
            Ok(meta) if meta.file_type().is_symlink() => return None,
            Ok(meta) if meta.is_dir() => {
                walk_source_tree(
                    odir,
                    "out",
                    |_| true,
                    None,
                    &mut source_bytes,
                    max_source_bytes,
                    &mut input_manifest,
                    &mut blob_bytes,
                    &mut blob_paths,
                )?;
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return None,
        }
    }

    for dep in &resolved_deps.files {
        if !blob_bytes.contains_key(&dep.digest) {
            let bytes = fs::read(&dep.local_path).ok()?;
            if blake3::hash(&bytes).to_hex().as_str() != dep.digest {
                return None;
            }
            blob_bytes.insert(dep.digest.clone(), bytes);
        }
        blob_paths
            .entry(dep.digest.clone())
            .or_insert_with(|| dep.local_path.clone());
        input_manifest.push(InputFile {
            canonical_path: dep.canonical_path.clone(),
            kind: InputKind::Regular as i32,
            is_executable: dep.is_executable,
            digest: dep.digest.clone(),
            symlink_target: String::new(),
        });
    }

    for dir in &classified.native_search_dirs {
        let entries = match fs::read_dir(&dir.path) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return None,
        };
        for entry_res in entries {
            let entry = entry_res.ok()?;
            let path = entry.path();
            let meta = match fs::metadata(&path) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => return None,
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
            let ext = path.extension().and_then(|e| e.to_str());
            let is_archive_ext = matches!(ext, Some("a" | "o" | "lib"));
            let is_verbatim = classified
                .verbatim_static_files
                .iter()
                .any(|v| v == &filename);
            if !is_archive_ext && !is_verbatim {
                continue;
            }

            let bytes = fs::read(&path).ok()?;
            let digest = blake3::hash(&bytes).to_hex().to_string();
            let is_executable = (meta.permissions().mode() & 0o111) != 0;
            blob_bytes.entry(digest.clone()).or_insert(bytes);
            blob_paths.entry(digest.clone()).or_insert(path);
            input_manifest.push(InputFile {
                canonical_path: format!("native/{}/{filename}", dir.idx),
                kind: InputKind::Regular as i32,
                is_executable,
                digest,
                symlink_target: String::new(),
            });
        }
    }

    input_manifest.sort_by(|a, b| a.canonical_path.cmp(&b.canonical_path));

    Some(CollectedCargoInputs {
        input_manifest,
        blob_bytes,
        blob_paths,
        client_src_root,
        rel_rs_canonical,
        has_so_inputs: resolved_deps.has_so_inputs,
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
    let out_dir_env_norm = out_dir_env.map(lexical_normalize);
    let mut input_manifest = Vec::new();
    let mut pending_files: Vec<PendingRegularFile> = Vec::new();
    let mut blob_paths: HashMap<String, PathBuf> = HashMap::new();
    let mut source_bytes: u64 = 0;

    let (client_src_root, rel_rs_canonical) = if let Some(mdir) = manifest_dir {
        let mdir_norm = lexical_normalize(mdir);
        let rel_rs = classified.input_rs_abs.strip_prefix(&mdir_norm).ok()?;
        let rel_rs_canonical = all_normal_components(rel_rs)?;
        let excluded_member_dirs = workspace_excluded_member_dirs(&mdir_norm);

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
            Some(&rel_rs_canonical),
            &mut source_bytes,
            max_source_bytes,
            &mut input_manifest,
            &mut pending_files,
        )?;

        if !saw_input_rs {
            return None;
        }
        (mdir_norm, rel_rs_canonical)
    } else {
        let meta = fs::metadata(&classified.input_rs_abs).ok()?;
        if !meta.is_file() {
            return None;
        }
        source_bytes = source_bytes.checked_add(meta.len())?;
        if source_bytes > max_source_bytes {
            return None;
        }
        let filename = classified.input_rs_abs.file_name()?.to_str()?;
        if filename.contains('\0') {
            return None;
        }
        let client_src_root = classified
            .input_rs_abs
            .parent()
            .unwrap_or_else(|| Path::new("/"))
            .to_path_buf();
        let is_executable = (meta.permissions().mode() & 0o111) != 0;
        pending_files.push(PendingRegularFile {
            path: classified.input_rs_abs.clone(),
            canonical_path: format!("src/{filename}"),
            is_executable,
        });
        (client_src_root, filename.to_string())
    };

    if let Some(odir) = out_dir_env_norm.as_deref() {
        match fs::symlink_metadata(odir) {
            Ok(meta) if meta.file_type().is_symlink() => return None,
            Ok(meta) if meta.is_dir() => {
                walk_source_tree_pending(
                    odir,
                    "out",
                    |_| true,
                    None,
                    &mut source_bytes,
                    max_source_bytes,
                    &mut input_manifest,
                    &mut pending_files,
                )?;
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return None,
        }
    }

    for dir in &classified.native_search_dirs {
        let entries = match fs::read_dir(&dir.path) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return None,
        };
        for entry_res in entries {
            let entry = entry_res.ok()?;
            let path = entry.path();
            let meta = match fs::metadata(&path) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => return None,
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
            let ext = path.extension().and_then(|e| e.to_str());
            let is_archive_ext = matches!(ext, Some("a" | "o" | "lib"));
            let is_verbatim = classified
                .verbatim_static_files
                .iter()
                .any(|v| v == &filename);
            if !is_archive_ext && !is_verbatim {
                continue;
            }

            let is_executable = (meta.permissions().mode() & 0o111) != 0;
            pending_files.push(PendingRegularFile {
                path,
                canonical_path: format!("native/{}/{filename}", dir.idx),
                is_executable,
            });
        }
    }

    if !pending_files.is_empty() {
        let pending_paths: Vec<PathBuf> = pending_files.iter().map(|f| f.path.clone()).collect();
        let digests: Vec<Option<String>> = match daemon.hash_files(&pending_paths).await {
            Ok(d) if d.len() == pending_files.len() => d,
            _ => tokio::task::spawn_blocking(move || {
                pending_paths
                    .into_iter()
                    .map(|p| DagStore::hash_file(&p).ok())
                    .collect::<Vec<_>>()
            })
            .await
            .ok()?,
        };

        for (pending, maybe_digest) in pending_files.into_iter().zip(digests) {
            let digest = maybe_digest?;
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
        blob_paths
            .entry(dep.digest.clone())
            .or_insert_with(|| dep.local_path.clone());
        input_manifest.push(InputFile {
            canonical_path: dep.canonical_path.clone(),
            kind: InputKind::Regular as i32,
            is_executable: dep.is_executable,
            digest: dep.digest.clone(),
            symlink_target: String::new(),
        });
    }

    input_manifest.sort_by(|a, b| a.canonical_path.cmp(&b.canonical_path));

    Some(CollectedCargoInputs {
        input_manifest,
        blob_bytes: HashMap::new(),
        blob_paths,
        client_src_root,
        rel_rs_canonical,
        has_so_inputs: resolved_deps.has_so_inputs,
    })
}

#[cfg(test)]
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
                is_executable: false,
                is_so: false,
            }],
            direct_dep_entries: Vec::new(),
            direct_extern_canonical: HashMap::new(),
            extra_dep_dirs: vec![SearchDir {
                path: deps_dir,
                idx: 0,
            }],
            has_so_inputs: false,
            has_dylib_inputs: false,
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
}
