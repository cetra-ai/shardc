use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io::Read;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use crate::cas::CasStore;
use crate::client::classify::{DirectExtern, SearchDir};
use crate::client::daemon::DaemonClient;
use crate::proto::CANONICAL_PREFIX;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactKind {
    Rmeta,
    Rlib,
    So,
    Dylib,
    Other,
}

impl ArtifactKind {
    pub fn from_path(path: &Path) -> Self {
        match path.extension().and_then(|e| e.to_str()) {
            Some("rmeta") => Self::Rmeta,
            Some("rlib") => Self::Rlib,
            Some("so") => Self::So,
            Some("dylib") => Self::Dylib,
            _ => Self::Other,
        }
    }

    pub fn is_host_dylib(self) -> bool {
        matches!(self, Self::So | Self::Dylib)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepEntry {
    pub filename: String,
    pub digest: String,
    pub artifact_kind: ArtifactKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RmetaPair {
    pub filename: String,
    pub digest: String,
}

fn is_valid_dep_filename(filename: &str) -> bool {
    !filename.is_empty()
        && filename != "."
        && filename != ".."
        && !filename.contains('/')
        && !filename.contains('\0')
}

fn is_valid_rmeta_filename(filename: &str) -> bool {
    is_valid_dep_filename(filename) && filename.ends_with(".rmeta")
}

fn resolve_or_insert_dir_idx(
    dir_list: &mut Vec<SearchDir>,
    extra_dep_dirs: &mut Vec<SearchDir>,
    parent: &Path,
) -> usize {
    if let Some(existing) = dir_list.iter().find(|d| d.path == parent) {
        existing.idx
    } else {
        let next_idx = dir_list.iter().map(|d| d.idx + 1).max().unwrap_or(0);
        let new_dir = SearchDir {
            path: parent.to_path_buf(),
            idx: next_idx,
        };
        dir_list.push(new_dir.clone());
        extra_dep_dirs.push(new_dir);
        next_idx
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedDepFile {
    pub local_path: PathBuf,
    pub canonical_path: String,
    pub digest: String,
    pub is_executable: bool,
    pub is_so: bool,
}

#[derive(Debug, Clone)]
pub struct ResolvedDeps {
    pub files: Vec<ResolvedDepFile>,
    pub direct_dep_entries: Vec<DepEntry>,
    pub direct_extern_canonical: HashMap<PathBuf, String>,
    pub extra_dep_dirs: Vec<SearchDir>,
    pub has_so_inputs: bool,
    pub has_dylib_inputs: bool,
}

impl ResolvedDeps {
    pub fn has_host_dylib_inputs(&self) -> bool {
        self.has_so_inputs || self.has_dylib_inputs
    }
}

#[derive(Debug, Clone)]
pub struct DagStore {
    root: PathBuf,
}

impl DagStore {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    fn entry_path(&self, output_digest: &str) -> anyhow::Result<PathBuf> {
        CasStore::validate_digest(output_digest)?;
        let ab = &output_digest[0..2];
        let cd = &output_digest[2..4];
        Ok(self
            .root
            .join(ab)
            .join(cd)
            .join(format!("{output_digest}.json")))
    }

    pub fn record(&self, output_digest: &str, deps: &[DepEntry]) -> anyhow::Result<()> {
        let final_path = self.entry_path(output_digest)?;
        let parent = final_path
            .parent()
            .ok_or_else(|| anyhow::anyhow!("dag entry path missing parent"))?;
        fs::create_dir_all(parent)?;

        let json_bytes = serde_json::to_vec(deps)?;
        let mut tmp = NamedTempFile::new_in(parent)?;
        tmp.write_all(&json_bytes)?;
        tmp.as_file_mut().flush()?;
        tmp.persist(&final_path).map_err(|e| e.error)?;
        Ok(())
    }

    pub fn load(&self, output_digest: &str) -> anyhow::Result<Option<Vec<DepEntry>>> {
        let path = self.entry_path(output_digest)?;
        match fs::read(&path) {
            Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn rmeta_pair_path(&self, rlib_digest: &str) -> anyhow::Result<PathBuf> {
        CasStore::validate_digest(rlib_digest)?;
        let ab = &rlib_digest[0..2];
        let cd = &rlib_digest[2..4];
        Ok(self
            .root
            .join(ab)
            .join(cd)
            .join(format!("{rlib_digest}.rmeta.json")))
    }

    pub fn record_rmeta_pair(
        &self,
        rlib_digest: &str,
        rmeta_filename: &str,
        rmeta_digest: &str,
    ) -> anyhow::Result<()> {
        let final_path = self.rmeta_pair_path(rlib_digest)?;
        CasStore::validate_digest(rmeta_digest)?;
        anyhow::ensure!(
            is_valid_rmeta_filename(rmeta_filename),
            "invalid rmeta pair filename: {rmeta_filename:?}"
        );
        let parent = final_path
            .parent()
            .ok_or_else(|| anyhow::anyhow!("rmeta pair path missing parent"))?;
        fs::create_dir_all(parent)?;

        let pair = RmetaPair {
            filename: rmeta_filename.to_string(),
            digest: rmeta_digest.to_string(),
        };
        let json_bytes = serde_json::to_vec(&pair)?;
        let mut tmp = NamedTempFile::new_in(parent)?;
        tmp.write_all(&json_bytes)?;
        tmp.as_file_mut().flush()?;
        tmp.persist(&final_path).map_err(|e| e.error)?;
        Ok(())
    }

    pub fn load_rmeta_pair(&self, rlib_digest: &str) -> anyhow::Result<Option<RmetaPair>> {
        let path = self.rmeta_pair_path(rlib_digest)?;
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let pair: RmetaPair = serde_json::from_slice(&bytes)?;
        if CasStore::validate_digest(&pair.digest).is_err()
            || !is_valid_rmeta_filename(&pair.filename)
        {
            return Ok(None);
        }
        Ok(Some(pair))
    }

    fn valid_rmeta_pair_for_rlib(&self, rlib_digest: &str) -> Option<RmetaPair> {
        let pair = self.load_rmeta_pair(rlib_digest).ok().flatten()?;
        self.load(&pair.digest).ok().flatten()?;
        Some(pair)
    }

    pub fn hash_file(path: &Path) -> anyhow::Result<String> {
        let mut file = fs::File::open(path)?;
        let mut hasher = blake3::Hasher::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        Ok(hasher.finalize().to_hex().to_string())
    }

    fn hash_file_memo(memo: &mut HashMap<PathBuf, String>, path: &Path) -> Option<String> {
        if let Some(digest) = memo.get(path) {
            return Some(digest.clone());
        }
        let digest = Self::hash_file(path).ok()?;
        memo.insert(path.to_path_buf(), digest.clone());
        Some(digest)
    }

    pub fn resolve_transitive_closure(
        &self,
        direct_externs: &[DirectExtern],
        dep_search_dirs: &[SearchDir],
    ) -> Option<ResolvedDeps> {
        self.resolve_transitive_closure_with_mode(direct_externs, dep_search_dirs, false)
    }

    pub fn resolve_transitive_closure_with_mode(
        &self,
        direct_externs: &[DirectExtern],
        dep_search_dirs: &[SearchDir],
        prefer_rmeta: bool,
    ) -> Option<ResolvedDeps> {
        let mut hash_memo: HashMap<PathBuf, String> = HashMap::new();
        let mut seen_canonical: HashSet<String> = HashSet::new();
        let mut visited_digests: HashSet<String> = HashSet::new();
        let mut queue: VecDeque<String> = VecDeque::new();

        let mut dir_list: Vec<SearchDir> = dep_search_dirs.to_vec();
        let mut extra_dep_dirs: Vec<SearchDir> = Vec::new();
        let mut files: Vec<ResolvedDepFile> = Vec::new();
        let mut direct_dep_entries: Vec<DepEntry> = Vec::new();
        let mut seen_direct_entries: HashSet<(String, String)> = HashSet::new();
        let mut direct_extern_canonical: HashMap<PathBuf, String> = HashMap::new();
        let mut has_so_inputs = false;
        let mut has_dylib_inputs = false;

        for ext in direct_externs {
            let filename = ext.path.file_name()?.to_str()?.to_string();
            if filename.is_empty() || filename.contains('\0') {
                return None;
            }
            let parent = ext.path.parent()?.to_path_buf();
            let dir_idx = resolve_or_insert_dir_idx(&mut dir_list, &mut extra_dep_dirs, &parent);

            let digest = Self::hash_file_memo(&mut hash_memo, &ext.path)?;
            let kind = ArtifactKind::from_path(&ext.path);

            let substituted = if prefer_rmeta
                && kind == ArtifactKind::Rlib
                && let Some(pair) = self.valid_rmeta_pair_for_rlib(&digest)
            {
                let rmeta_path = parent.join(&pair.filename);
                if Self::hash_file_memo(&mut hash_memo, &rmeta_path)
                    .is_some_and(|d| d == pair.digest)
                {
                    Some((pair.filename, rmeta_path, pair.digest))
                } else {
                    None
                }
            } else {
                None
            };

            let (used_filename, used_path, used_digest, used_kind, is_executable, is_so) =
                if let Some((rmeta_filename, rmeta_path, rmeta_digest)) = substituted {
                    (
                        rmeta_filename,
                        rmeta_path,
                        rmeta_digest,
                        ArtifactKind::Rmeta,
                        false,
                        false,
                    )
                } else {
                    let is_so = matches!(kind, ArtifactKind::So);
                    let is_executable = kind.is_host_dylib()
                        || ((fs::metadata(&ext.path).ok()?.permissions().mode() & 0o111) != 0);
                    if is_so {
                        has_so_inputs = true;
                    }
                    if matches!(kind, ArtifactKind::Dylib) {
                        has_dylib_inputs = true;
                    }
                    (filename, ext.path.clone(), digest, kind, is_executable, is_so)
                };

            if seen_direct_entries.insert((used_filename.clone(), used_digest.clone())) {
                direct_dep_entries.push(DepEntry {
                    filename: used_filename.clone(),
                    digest: used_digest.clone(),
                    artifact_kind: used_kind,
                });
            }

            direct_extern_canonical.insert(
                ext.path.clone(),
                format!("{CANONICAL_PREFIX}/deps/{dir_idx}/{used_filename}"),
            );

            let canonical_path = format!("deps/{dir_idx}/{used_filename}");
            if seen_canonical.insert(canonical_path.clone()) {
                files.push(ResolvedDepFile {
                    local_path: used_path,
                    canonical_path,
                    digest: used_digest.clone(),
                    is_executable,
                    is_so,
                });
            }

            if visited_digests.insert(used_digest.clone()) {
                queue.push_back(used_digest);
            }
        }

        while let Some(digest) = queue.pop_front() {
            let entries = self.load(&digest).ok()??;
            for entry in entries {
                if !is_valid_dep_filename(&entry.filename) {
                    return None;
                }

                let mut substituted: Option<(usize, PathBuf, RmetaPair)> = None;
                if prefer_rmeta
                    && entry.artifact_kind == ArtifactKind::Rlib
                    && let Some(pair) = self.valid_rmeta_pair_for_rlib(&entry.digest)
                {
                    for dir in &dir_list {
                        let candidate = dir.path.join(&pair.filename);
                        if let Some(candidate_digest) = Self::hash_file_memo(&mut hash_memo, &candidate)
                            && candidate_digest == pair.digest
                        {
                            substituted = Some((dir.idx, candidate, pair));
                            break;
                        }
                    }
                }

                if let Some((dir_idx, matched_path, pair)) = substituted {
                    let canonical_path = format!("deps/{dir_idx}/{}", pair.filename);
                    if seen_canonical.insert(canonical_path.clone()) {
                        files.push(ResolvedDepFile {
                            local_path: matched_path,
                            canonical_path,
                            digest: pair.digest.clone(),
                            is_executable: false,
                            is_so: false,
                        });
                    }
                    if visited_digests.insert(pair.digest.clone()) {
                        queue.push_back(pair.digest);
                    }
                    continue;
                }

                let mut matched: Option<(usize, PathBuf)> = None;
                for dir in &dir_list {
                    let candidate = dir.path.join(&entry.filename);
                    if let Some(candidate_digest) = Self::hash_file_memo(&mut hash_memo, &candidate)
                        && candidate_digest == entry.digest
                    {
                        matched = Some((dir.idx, candidate));
                        break;
                    }
                }
                let (dir_idx, matched_path) = matched?;

                let is_so = matches!(entry.artifact_kind, ArtifactKind::So);
                let is_executable = entry.artifact_kind.is_host_dylib()
                    || ((fs::metadata(&matched_path).ok()?.permissions().mode() & 0o111) != 0);
                if is_so {
                    has_so_inputs = true;
                }
                if matches!(entry.artifact_kind, ArtifactKind::Dylib) {
                    has_dylib_inputs = true;
                }

                let canonical_path = format!("deps/{dir_idx}/{}", entry.filename);
                if seen_canonical.insert(canonical_path.clone()) {
                    files.push(ResolvedDepFile {
                        local_path: matched_path,
                        canonical_path,
                        digest: entry.digest.clone(),
                        is_executable,
                        is_so,
                    });
                }

                if visited_digests.insert(entry.digest.clone()) {
                    queue.push_back(entry.digest);
                }
            }
        }

        Some(ResolvedDeps {
            files,
            direct_dep_entries,
            direct_extern_canonical,
            extra_dep_dirs,
            has_so_inputs,
            has_dylib_inputs,
        })
    }

    async fn batch_hash_paths(
        memo: &mut HashMap<PathBuf, String>,
        paths: &[PathBuf],
        daemon: &DaemonClient,
    ) {
        let mut pending = Vec::new();
        let mut seen = HashSet::new();
        for p in paths {
            if !memo.contains_key(p) && seen.insert(p.clone()) {
                pending.push(p.clone());
            }
        }
        if pending.is_empty() {
            return;
        }

        match daemon.hash_files(&pending).await {
            Ok(digests) if digests.len() == pending.len() => {
                for (path, maybe_digest) in pending.into_iter().zip(digests) {
                    if let Some(digest) = maybe_digest {
                        memo.insert(path, digest);
                    }
                }
            }
            _ => {
                let hashed = tokio::task::spawn_blocking(move || {
                    pending
                        .into_iter()
                        .filter_map(|path| {
                            let digest = Self::hash_file(&path).ok()?;
                            Some((path, digest))
                        })
                        .collect::<Vec<_>>()
                })
                .await
                .unwrap_or_default();
                for (path, digest) in hashed {
                    memo.insert(path, digest);
                }
            }
        }
    }

    /// Resolves the transitive dependency closure using level-by-level BFS batch
    /// hashing via `daemon.hash_files`, never scanning `target/deps`.
    pub async fn resolve_transitive_closure_with_daemon(
        &self,
        direct_externs: &[DirectExtern],
        dep_search_dirs: &[SearchDir],
        daemon: &DaemonClient,
    ) -> Option<ResolvedDeps> {
        self.resolve_transitive_closure_with_daemon_mode(
            direct_externs,
            dep_search_dirs,
            daemon,
            false,
        )
        .await
    }

    pub async fn resolve_transitive_closure_with_daemon_mode(
        &self,
        direct_externs: &[DirectExtern],
        dep_search_dirs: &[SearchDir],
        daemon: &DaemonClient,
        prefer_rmeta: bool,
    ) -> Option<ResolvedDeps> {
        let mut hash_memo: HashMap<PathBuf, String> = HashMap::new();
        let mut seen_canonical: HashSet<String> = HashSet::new();
        let mut visited_digests: HashSet<String> = HashSet::new();
        let mut frontier: Vec<String> = Vec::new();

        let mut dir_list: Vec<SearchDir> = dep_search_dirs.to_vec();
        let mut extra_dep_dirs: Vec<SearchDir> = Vec::new();
        let mut files: Vec<ResolvedDepFile> = Vec::new();
        let mut direct_dep_entries: Vec<DepEntry> = Vec::new();
        let mut seen_direct_entries: HashSet<(String, String)> = HashSet::new();
        let mut direct_extern_canonical: HashMap<PathBuf, String> = HashMap::new();
        let mut has_so_inputs = false;
        let mut has_dylib_inputs = false;

        let direct_paths: Vec<PathBuf> = direct_externs.iter().map(|e| e.path.clone()).collect();
        Self::batch_hash_paths(&mut hash_memo, &direct_paths, daemon).await;

        let mut direct_rmeta_candidates: Vec<Option<(RmetaPair, PathBuf)>> =
            vec![None; direct_externs.len()];
        if prefer_rmeta {
            let mut rmeta_batch: Vec<PathBuf> = Vec::new();
            let mut seen_rmeta: HashSet<PathBuf> = HashSet::new();
            for (idx, ext) in direct_externs.iter().enumerate() {
                if ArtifactKind::from_path(&ext.path) != ArtifactKind::Rlib {
                    continue;
                }
                let Some(parent) = ext.path.parent() else {
                    continue;
                };
                let Some(rlib_digest) = hash_memo.get(&ext.path) else {
                    continue;
                };
                let Some(pair) = self.valid_rmeta_pair_for_rlib(rlib_digest) else {
                    continue;
                };
                let rmeta_path = parent.join(&pair.filename);
                if !hash_memo.contains_key(&rmeta_path)
                    && rmeta_path.is_file()
                    && seen_rmeta.insert(rmeta_path.clone())
                {
                    rmeta_batch.push(rmeta_path.clone());
                }
                direct_rmeta_candidates[idx] = Some((pair, rmeta_path));
            }
            Self::batch_hash_paths(&mut hash_memo, &rmeta_batch, daemon).await;
        }

        for (idx, ext) in direct_externs.iter().enumerate() {
            let filename = ext.path.file_name()?.to_str()?.to_string();
            if filename.is_empty() || filename.contains('\0') {
                return None;
            }
            let parent = ext.path.parent()?.to_path_buf();
            let dir_idx = resolve_or_insert_dir_idx(&mut dir_list, &mut extra_dep_dirs, &parent);

            let digest = hash_memo.get(&ext.path)?.clone();
            let kind = ArtifactKind::from_path(&ext.path);

            let (used_filename, used_path, used_digest, used_kind, is_executable, is_so) =
                if let Some((pair, rmeta_path)) = direct_rmeta_candidates[idx].take()
                    && hash_memo
                        .get(&rmeta_path)
                        .is_some_and(|d| d == &pair.digest)
                {
                    (
                        pair.filename,
                        rmeta_path,
                        pair.digest,
                        ArtifactKind::Rmeta,
                        false,
                        false,
                    )
                } else {
                    let is_so = matches!(kind, ArtifactKind::So);
                    let is_executable = kind.is_host_dylib()
                        || ((fs::metadata(&ext.path).ok()?.permissions().mode() & 0o111) != 0);
                    if is_so {
                        has_so_inputs = true;
                    }
                    if matches!(kind, ArtifactKind::Dylib) {
                        has_dylib_inputs = true;
                    }
                    (filename, ext.path.clone(), digest, kind, is_executable, is_so)
                };

            if seen_direct_entries.insert((used_filename.clone(), used_digest.clone())) {
                direct_dep_entries.push(DepEntry {
                    filename: used_filename.clone(),
                    digest: used_digest.clone(),
                    artifact_kind: used_kind,
                });
            }

            direct_extern_canonical.insert(
                ext.path.clone(),
                format!("{CANONICAL_PREFIX}/deps/{dir_idx}/{used_filename}"),
            );

            let canonical_path = format!("deps/{dir_idx}/{used_filename}");
            if seen_canonical.insert(canonical_path.clone()) {
                files.push(ResolvedDepFile {
                    local_path: used_path,
                    canonical_path,
                    digest: used_digest.clone(),
                    is_executable,
                    is_so,
                });
            }

            if visited_digests.insert(used_digest.clone()) {
                frontier.push(used_digest);
            }
        }

        while !frontier.is_empty() {
            struct LevelEntry {
                entry: DepEntry,
                rmeta_pair: Option<RmetaPair>,
            }
            let mut level_entries: Vec<LevelEntry> = Vec::new();
            let mut first_batch: Vec<PathBuf> = Vec::new();
            let mut seen_first: HashSet<PathBuf> = HashSet::new();

            for digest in frontier {
                let entries = self.load(&digest).ok()??;
                for entry in entries {
                    if !is_valid_dep_filename(&entry.filename) {
                        return None;
                    }
                    let rmeta_pair = if prefer_rmeta && entry.artifact_kind == ArtifactKind::Rlib {
                        self.valid_rmeta_pair_for_rlib(&entry.digest)
                    } else {
                        None
                    };
                    let target_filename = match rmeta_pair.as_ref() {
                        Some(pair) => &pair.filename,
                        None => &entry.filename,
                    };
                    for dir in &dir_list {
                        let candidate = dir.path.join(target_filename);
                        if !hash_memo.contains_key(&candidate)
                            && candidate.is_file()
                            && seen_first.insert(candidate.clone())
                        {
                            first_batch.push(candidate);
                        }
                    }
                    level_entries.push(LevelEntry { entry, rmeta_pair });
                }
            }

            Self::batch_hash_paths(&mut hash_memo, &first_batch, daemon).await;

            let mut fallback_batch: Vec<PathBuf> = Vec::new();
            let mut seen_fallback: HashSet<PathBuf> = HashSet::new();
            let mut resolved_rmetas: Vec<Option<(usize, PathBuf, RmetaPair)>> =
                Vec::with_capacity(level_entries.len());

            for item in &level_entries {
                let mut rmeta_match = None;
                if let Some(ref pair) = item.rmeta_pair {
                    for dir in &dir_list {
                        let candidate = dir.path.join(&pair.filename);
                        if hash_memo
                            .get(&candidate)
                            .is_some_and(|d| d == &pair.digest)
                        {
                            rmeta_match = Some((dir.idx, candidate, pair.clone()));
                            break;
                        }
                    }
                    if rmeta_match.is_none() {
                        for dir in &dir_list {
                            let candidate = dir.path.join(&item.entry.filename);
                            if !hash_memo.contains_key(&candidate)
                                && candidate.is_file()
                                && seen_fallback.insert(candidate.clone())
                            {
                                fallback_batch.push(candidate);
                            }
                        }
                    }
                }
                resolved_rmetas.push(rmeta_match);
            }

            Self::batch_hash_paths(&mut hash_memo, &fallback_batch, daemon).await;

            let mut next_frontier = Vec::new();
            for (item, rmeta_match) in level_entries.into_iter().zip(resolved_rmetas) {
                if let Some((dir_idx, matched_path, pair)) = rmeta_match {
                    let canonical_path = format!("deps/{dir_idx}/{}", pair.filename);
                    if seen_canonical.insert(canonical_path.clone()) {
                        files.push(ResolvedDepFile {
                            local_path: matched_path,
                            canonical_path,
                            digest: pair.digest.clone(),
                            is_executable: false,
                            is_so: false,
                        });
                    }
                    if visited_digests.insert(pair.digest.clone()) {
                        next_frontier.push(pair.digest);
                    }
                    continue;
                }

                let entry = item.entry;
                let mut matched: Option<(usize, PathBuf)> = None;
                for dir in &dir_list {
                    let candidate = dir.path.join(&entry.filename);
                    if hash_memo
                        .get(&candidate)
                        .is_some_and(|candidate_digest| *candidate_digest == entry.digest)
                    {
                        matched = Some((dir.idx, candidate));
                        break;
                    }
                }
                let (dir_idx, matched_path) = matched?;

                let is_so = matches!(entry.artifact_kind, ArtifactKind::So);
                let is_executable = entry.artifact_kind.is_host_dylib()
                    || ((fs::metadata(&matched_path).ok()?.permissions().mode() & 0o111) != 0);
                if is_so {
                    has_so_inputs = true;
                }
                if matches!(entry.artifact_kind, ArtifactKind::Dylib) {
                    has_dylib_inputs = true;
                }

                let canonical_path = format!("deps/{dir_idx}/{}", entry.filename);
                if seen_canonical.insert(canonical_path.clone()) {
                    files.push(ResolvedDepFile {
                        local_path: matched_path,
                        canonical_path,
                        digest: entry.digest.clone(),
                        is_executable,
                        is_so,
                    });
                }

                if visited_digests.insert(entry.digest.clone()) {
                    next_frontier.push(entry.digest);
                }
            }

            frontier = next_frontier;
        }

        Some(ResolvedDeps {
            files,
            direct_dep_entries,
            direct_extern_canonical,
            extra_dep_dirs,
            has_so_inputs,
            has_dylib_inputs,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn write_and_hash(path: &Path, data: &[u8]) -> String {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, data).unwrap();
        DagStore::hash_file(path).unwrap()
    }

    #[test]
    fn dag_record_load_and_transitive_resolution() {
        let tmp = TempDir::new().unwrap();
        let dag = DagStore::new(tmp.path().join("dag"));
        let deps0 = tmp.path().join("deps0");
        let deps1 = tmp.path().join("deps1");

        let a_path = deps0.join("liba-111.rlib");
        let b_path = deps1.join("libb-222.rlib");
        let pm_path = deps0.join("libpm-333.so");
        let c_path = deps1.join("libc-444.rlib");

        let a_digest = write_and_hash(&a_path, b"crate a");
        let b_digest = write_and_hash(&b_path, b"crate b");
        let pm_digest = write_and_hash(&pm_path, b"proc macro so");
        let c_digest = write_and_hash(&c_path, b"crate c");

        dag.record(&a_digest, &[]).unwrap();
        dag.record(
            &b_digest,
            &[DepEntry {
                filename: "liba-111.rlib".to_string(),
                digest: a_digest.clone(),
                artifact_kind: ArtifactKind::Rlib,
            }],
        )
        .unwrap();
        dag.record(&pm_digest, &[]).unwrap();
        dag.record(
            &c_digest,
            &[
                DepEntry {
                    filename: "libb-222.rlib".to_string(),
                    digest: b_digest.clone(),
                    artifact_kind: ArtifactKind::Rlib,
                },
                DepEntry {
                    filename: "libpm-333.so".to_string(),
                    digest: pm_digest.clone(),
                    artifact_kind: ArtifactKind::So,
                },
            ],
        )
        .unwrap();

        assert_eq!(dag.load(&a_digest).unwrap().unwrap().len(), 0);
        assert_eq!(dag.load(&c_digest).unwrap().unwrap().len(), 2);

        let direct_externs = vec![DirectExtern {
            arg_idx: 1,
            attached_eq: false,
            prefix_with_eq: "c=".to_string(),
            crate_name: "c".to_string(),
            path: c_path.clone(),
        }];
        let search_dirs = vec![
            SearchDir {
                path: deps0.clone(),
                idx: 0,
            },
            SearchDir {
                path: deps1.clone(),
                idx: 1,
            },
        ];

        let resolved = dag
            .resolve_transitive_closure(&direct_externs, &search_dirs)
            .expect("transitive closure should resolve");

        assert!(resolved.has_so_inputs);
        assert!(resolved.extra_dep_dirs.is_empty());
        assert_eq!(
            resolved.direct_extern_canonical.get(&c_path).map(String::as_str),
            Some("/__many_rusts__/deps/1/libc-444.rlib")
        );
        assert_eq!(resolved.direct_dep_entries.len(), 1);
        assert_eq!(resolved.direct_dep_entries[0].digest, c_digest);

        let mut canonicals: Vec<String> = resolved
            .files
            .iter()
            .map(|f| f.canonical_path.clone())
            .collect();
        canonicals.sort();
        assert_eq!(
            canonicals,
            vec![
                "deps/0/liba-111.rlib",
                "deps/0/libpm-333.so",
                "deps/1/libb-222.rlib",
                "deps/1/libc-444.rlib",
            ]
        );

        let pm_entry = resolved
            .files
            .iter()
            .find(|f| f.canonical_path == "deps/0/libpm-333.so")
            .unwrap();
        assert!(pm_entry.is_so);
        assert!(pm_entry.is_executable);
    }

    #[test]
    fn dag_missing_entry_or_digest_mismatch_returns_none() {
        let tmp = TempDir::new().unwrap();
        let dag = DagStore::new(tmp.path().join("dag"));
        let deps = tmp.path().join("deps");

        let a_path = deps.join("liba.rlib");
        let b_path = deps.join("libb.rlib");
        let a_digest = write_and_hash(&a_path, b"a v1");
        let b_digest = write_and_hash(&b_path, b"b v1");

        // Missing DAG record for b_digest
        let direct_externs = vec![DirectExtern {
            arg_idx: 0,
            attached_eq: false,
            prefix_with_eq: "b=".to_string(),
            crate_name: "b".to_string(),
            path: b_path.clone(),
        }];
        let search_dirs = vec![SearchDir {
            path: deps.clone(),
            idx: 0,
        }];
        assert!(
            dag.resolve_transitive_closure(&direct_externs, &search_dirs)
                .is_none()
        );

        // Record B -> [A], A -> [], then modify A on disk so digest mismatches.
        dag.record(&a_digest, &[]).unwrap();
        dag.record(
            &b_digest,
            &[DepEntry {
                filename: "liba.rlib".to_string(),
                digest: a_digest,
                artifact_kind: ArtifactKind::Rlib,
            }],
        )
        .unwrap();
        assert!(
            dag.resolve_transitive_closure(&direct_externs, &search_dirs)
                .is_some()
        );

        fs::write(&a_path, b"a v2 modified").unwrap();
        assert!(
            dag.resolve_transitive_closure(&direct_externs, &search_dirs)
                .is_none()
        );
    }

    #[test]
    fn dag_proc_macro_empty_edges_prevents_dragging_build_deps() {
        let tmp = TempDir::new().unwrap();
        let dag = DagStore::new(tmp.path().join("dag"));
        let deps = tmp.path().join("deps");

        // Build-only dep (not recorded in DAG, shouldn't even be touched)
        let syn_path = deps.join("libsyn.rlib");
        let _syn_digest = write_and_hash(&syn_path, b"syn");

        let pm_path = deps.join("libmy_macro.so");
        let pm_digest = write_and_hash(&pm_path, b"macro so");
        dag.record(&pm_digest, &[]).unwrap();

        let direct_externs = vec![DirectExtern {
            arg_idx: 0,
            attached_eq: false,
            prefix_with_eq: "my_macro=".to_string(),
            crate_name: "my_macro".to_string(),
            path: pm_path,
        }];
        let resolved = dag
            .resolve_transitive_closure(
                &direct_externs,
                &[SearchDir {
                    path: deps,
                    idx: 0,
                }],
            )
            .expect("proc-macro with [] should resolve cleanly");

        assert!(resolved.has_so_inputs);
        assert_eq!(resolved.files.len(), 1);
        assert_eq!(resolved.files[0].canonical_path, "deps/0/libmy_macro.so");
    }

    #[tokio::test]
    async fn dag_records_and_resolves_dylib_executable_without_has_so_inputs() {
        assert_eq!(
            ArtifactKind::from_path(Path::new("libpm.dylib")),
            ArtifactKind::Dylib
        );
        assert!(ArtifactKind::Dylib.is_host_dylib());
        assert!(ArtifactKind::So.is_host_dylib());
        assert!(!ArtifactKind::Rlib.is_host_dylib());
        assert!(!ArtifactKind::Rmeta.is_host_dylib());
        assert!(!ArtifactKind::Other.is_host_dylib());

        let tmp = TempDir::new().unwrap();
        let dag = DagStore::new(tmp.path().join("dag"));
        let deps = tmp.path().join("deps");

        // Ensure 0644 permissions on the .dylib so `is_executable` is proven to come from `is_host_dylib()`.
        let dylib_path = deps.join("libpm-123.dylib");
        let rlib_path = deps.join("libconsumer-456.rlib");
        let dylib_digest = write_and_hash(&dylib_path, b"macos dylib");
        fs::set_permissions(&dylib_path, fs::Permissions::from_mode(0o644)).unwrap();
        let rlib_digest = write_and_hash(&rlib_path, b"consumer rlib");

        dag.record(&dylib_digest, &[]).unwrap();
        dag.record(
            &rlib_digest,
            &[DepEntry {
                filename: "libpm-123.dylib".to_string(),
                digest: dylib_digest.clone(),
                artifact_kind: ArtifactKind::Dylib,
            }],
        )
        .unwrap();

        let direct_externs = vec![DirectExtern {
            arg_idx: 0,
            attached_eq: false,
            prefix_with_eq: "consumer=".to_string(),
            crate_name: "consumer".to_string(),
            path: rlib_path.clone(),
        }];
        let search_dirs = vec![SearchDir {
            path: deps.clone(),
            idx: 0,
        }];

        // Sync resolution path (transitive .dylib via .rlib)
        let sync_resolved = dag
            .resolve_transitive_closure(&direct_externs, &search_dirs)
            .expect("sync transitive closure with .dylib should resolve");
        assert!(!sync_resolved.has_so_inputs);
        let sync_dylib = sync_resolved
            .files
            .iter()
            .find(|f| f.canonical_path == "deps/0/libpm-123.dylib")
            .unwrap();
        assert!(sync_dylib.is_executable);
        assert!(!sync_dylib.is_so);

        // Daemon-batched resolution path (transitive .dylib via .rlib)
        let daemon = DaemonClient::for_socket(tmp.path().join("unused-daemon.sock"));
        let daemon_resolved = dag
            .resolve_transitive_closure_with_daemon(&direct_externs, &search_dirs, &daemon)
            .await
            .expect("daemon-batched transitive closure with .dylib should resolve");
        assert!(!daemon_resolved.has_so_inputs);
        assert!(daemon_resolved.has_dylib_inputs);
        assert!(daemon_resolved.has_host_dylib_inputs());
        let daemon_dylib = daemon_resolved
            .files
            .iter()
            .find(|f| f.canonical_path == "deps/0/libpm-123.dylib")
            .unwrap();
        assert!(daemon_dylib.is_executable);
        assert!(!daemon_dylib.is_so);

        // Direct .dylib extern (both sync and daemon-batched)
        let direct_dylib_externs = vec![DirectExtern {
            arg_idx: 0,
            attached_eq: false,
            prefix_with_eq: "pm=".to_string(),
            crate_name: "pm".to_string(),
            path: dylib_path,
        }];
        let direct_sync = dag
            .resolve_transitive_closure(&direct_dylib_externs, &search_dirs)
            .expect("sync direct .dylib should resolve");
        assert!(!direct_sync.has_so_inputs);
        assert!(direct_sync.has_dylib_inputs);
        assert!(direct_sync.has_host_dylib_inputs());
        assert!(direct_sync.files[0].is_executable);
        assert!(!direct_sync.files[0].is_so);

        let direct_daemon = dag
            .resolve_transitive_closure_with_daemon(&direct_dylib_externs, &search_dirs, &daemon)
            .await
            .expect("daemon direct .dylib should resolve");
        assert!(!direct_daemon.has_so_inputs);
        assert!(direct_daemon.has_dylib_inputs);
        assert!(direct_daemon.has_host_dylib_inputs());
        assert!(direct_daemon.files[0].is_executable);
        assert!(!direct_daemon.files[0].is_so);
    }

    #[tokio::test]
    async fn dag_prefer_rmeta_substitutes_direct_and_transitive_rlibs_and_guards_stale_rmeta() {
        let tmp = TempDir::new().unwrap();
        let dag = DagStore::new(tmp.path().join("dag"));
        let deps0 = tmp.path().join("deps0");
        let deps1 = tmp.path().join("deps1");

        // Transitive leaf: A (.rmeta + .rlib) and proc-macro .so (must never be substituted)
        let a_rmeta_path = deps0.join("liba-111.rmeta");
        let a_rlib_path = deps0.join("liba-111.rlib");
        let pm_path = deps0.join("libpm-333.so");

        let a_rmeta_digest = write_and_hash(&a_rmeta_path, b"crate a rmeta");
        let a_rlib_digest = write_and_hash(&a_rlib_path, b"crate a rlib larger payload");
        let pm_digest = write_and_hash(&pm_path, b"proc macro so");

        dag.record(&a_rmeta_digest, &[]).unwrap();
        dag.record(&a_rlib_digest, &[]).unwrap();
        dag.record_rmeta_pair(&a_rlib_digest, "liba-111.rmeta", &a_rmeta_digest)
            .unwrap();
        dag.record(&pm_digest, &[]).unwrap();

        // Direct extern: B (.rmeta + .rlib), depending on A (.rlib) and pm (.so)
        let b_rmeta_path = deps1.join("libb-222.rmeta");
        let b_rlib_path = deps1.join("libb-222.rlib");
        let b_rmeta_digest = write_and_hash(&b_rmeta_path, b"crate b rmeta");
        let b_rlib_digest = write_and_hash(&b_rlib_path, b"crate b rlib larger payload");

        let b_deps = vec![
            DepEntry {
                filename: "liba-111.rlib".to_string(),
                digest: a_rlib_digest.clone(),
                artifact_kind: ArtifactKind::Rlib,
            },
            DepEntry {
                filename: "libpm-333.so".to_string(),
                digest: pm_digest.clone(),
                artifact_kind: ArtifactKind::So,
            },
        ];
        dag.record(&b_rmeta_digest, &b_deps).unwrap();
        dag.record(&b_rlib_digest, &b_deps).unwrap();
        dag.record_rmeta_pair(&b_rlib_digest, "libb-222.rmeta", &b_rmeta_digest)
            .unwrap();

        assert_eq!(
            dag.load_rmeta_pair(&b_rlib_digest).unwrap(),
            Some(RmetaPair {
                filename: "libb-222.rmeta".to_string(),
                digest: b_rmeta_digest.clone(),
            })
        );
        // Validation rejects invalid pair filenames on record.
        assert!(
            dag.record_rmeta_pair(&b_rlib_digest, "libb-222.rlib", &b_rmeta_digest)
                .is_err()
        );
        assert!(
            dag.record_rmeta_pair(&b_rlib_digest, "../libb.rmeta", &b_rmeta_digest)
                .is_err()
        );

        let direct_externs = vec![DirectExtern {
            arg_idx: 0,
            attached_eq: false,
            prefix_with_eq: "b=".to_string(),
            crate_name: "b".to_string(),
            path: b_rlib_path.clone(),
        }];
        let search_dirs = vec![
            SearchDir {
                path: deps0.clone(),
                idx: 0,
            },
            SearchDir {
                path: deps1.clone(),
                idx: 1,
            },
        ];

        // 1. prefer_rmeta = false keeps .rlib
        let conservative = dag
            .resolve_transitive_closure_with_mode(&direct_externs, &search_dirs, false)
            .expect("conservative closure should resolve");
        assert_eq!(
            conservative
                .direct_extern_canonical
                .get(&b_rlib_path)
                .map(String::as_str),
            Some("/__many_rusts__/deps/1/libb-222.rlib")
        );
        assert_eq!(
            conservative.direct_dep_entries,
            vec![DepEntry {
                filename: "libb-222.rlib".to_string(),
                digest: b_rlib_digest.clone(),
                artifact_kind: ArtifactKind::Rlib,
            }]
        );

        // 2. prefer_rmeta = true substitutes direct and transitive .rlib -> .rmeta (sync & daemon)
        let daemon = DaemonClient::for_socket(tmp.path().join("unused-daemon.sock"));
        for resolved in [
            dag.resolve_transitive_closure_with_mode(&direct_externs, &search_dirs, true)
                .expect("sync prefer_rmeta should resolve"),
            dag.resolve_transitive_closure_with_daemon_mode(
                &direct_externs,
                &search_dirs,
                &daemon,
                true,
            )
            .await
            .expect("daemon prefer_rmeta should resolve"),
        ] {
            assert!(resolved.has_so_inputs);
            assert_eq!(
                resolved
                    .direct_extern_canonical
                    .get(&b_rlib_path)
                    .map(String::as_str),
                Some("/__many_rusts__/deps/1/libb-222.rmeta")
            );
            assert_eq!(
                resolved.direct_dep_entries,
                vec![DepEntry {
                    filename: "libb-222.rmeta".to_string(),
                    digest: b_rmeta_digest.clone(),
                    artifact_kind: ArtifactKind::Rmeta,
                }]
            );
            let mut canonicals: Vec<String> = resolved
                .files
                .iter()
                .map(|f| f.canonical_path.clone())
                .collect();
            canonicals.sort();
            assert_eq!(
                canonicals,
                vec![
                    "deps/0/liba-111.rmeta",
                    "deps/0/libpm-333.so",
                    "deps/1/libb-222.rmeta",
                ]
            );
            let pm = resolved
                .files
                .iter()
                .find(|f| f.canonical_path == "deps/0/libpm-333.so")
                .unwrap();
            assert!(pm.is_so && pm.is_executable);
        }

        // 3. Stale/tampered sibling .rmeta falls back safely to .rlib (transitive A)
        fs::write(&a_rmeta_path, b"tampered stale rmeta").unwrap();
        for resolved in [
            dag.resolve_transitive_closure_with_mode(&direct_externs, &search_dirs, true)
                .expect("sync fallback for tampered transitive .rmeta"),
            dag.resolve_transitive_closure_with_daemon_mode(
                &direct_externs,
                &search_dirs,
                &daemon,
                true,
            )
            .await
            .expect("daemon fallback for tampered transitive .rmeta"),
        ] {
            let mut canonicals: Vec<String> = resolved
                .files
                .iter()
                .map(|f| f.canonical_path.clone())
                .collect();
            canonicals.sort();
            assert_eq!(
                canonicals,
                vec![
                    "deps/0/liba-111.rlib",
                    "deps/0/libpm-333.so",
                    "deps/1/libb-222.rmeta",
                ]
            );
        }

        // 4. Deleted sibling .rmeta falls back safely to .rlib (direct B)
        fs::remove_file(&b_rmeta_path).unwrap();
        for resolved in [
            dag.resolve_transitive_closure_with_mode(&direct_externs, &search_dirs, true)
                .expect("sync fallback for missing direct .rmeta"),
            dag.resolve_transitive_closure_with_daemon_mode(
                &direct_externs,
                &search_dirs,
                &daemon,
                true,
            )
            .await
            .expect("daemon fallback for missing direct .rmeta"),
        ] {
            assert_eq!(
                resolved
                    .direct_extern_canonical
                    .get(&b_rlib_path)
                    .map(String::as_str),
                Some("/__many_rusts__/deps/1/libb-222.rlib")
            );
            assert_eq!(
                resolved.direct_dep_entries,
                vec![DepEntry {
                    filename: "libb-222.rlib".to_string(),
                    digest: b_rlib_digest.clone(),
                    artifact_kind: ArtifactKind::Rlib,
                }]
            );
            let mut canonicals: Vec<String> = resolved
                .files
                .iter()
                .map(|f| f.canonical_path.clone())
                .collect();
            canonicals.sort();
            assert_eq!(
                canonicals,
                vec![
                    "deps/0/liba-111.rlib",
                    "deps/0/libpm-333.so",
                    "deps/1/libb-222.rlib",
                ]
            );
        }

        // 5. Rebuilt .rlib (new digest, no pair recorded) does not match old .rmeta even if restored
        let _new_a_digest = write_and_hash(&a_rmeta_path, b"crate a rmeta");
        let b_rlib_v2_digest = write_and_hash(&b_rlib_path, b"crate b rlib v2");
        dag.record(&b_rlib_v2_digest, &b_deps).unwrap();
        let resolved_v2 = dag
            .resolve_transitive_closure_with_mode(&direct_externs, &search_dirs, true)
            .expect("rebuilt .rlib without pair should resolve via .rlib");
        assert_eq!(
            resolved_v2
                .direct_extern_canonical
                .get(&b_rlib_path)
                .map(String::as_str),
            Some("/__many_rusts__/deps/1/libb-222.rlib")
        );
    }
}
