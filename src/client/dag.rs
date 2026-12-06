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
            let dir_idx = if let Some(existing) = dir_list.iter().find(|d| d.path == parent) {
                existing.idx
            } else {
                let next_idx = dir_list.iter().map(|d| d.idx + 1).max().unwrap_or(0);
                let new_dir = SearchDir {
                    path: parent,
                    idx: next_idx,
                };
                dir_list.push(new_dir.clone());
                extra_dep_dirs.push(new_dir);
                next_idx
            };

            let digest = Self::hash_file_memo(&mut hash_memo, &ext.path)?;
            let kind = ArtifactKind::from_path(&ext.path);
            let is_so = matches!(kind, ArtifactKind::So);
            let is_executable = kind.is_host_dylib()
                || ((fs::metadata(&ext.path).ok()?.permissions().mode() & 0o111) != 0);
            if is_so {
                has_so_inputs = true;
            }
            if matches!(kind, ArtifactKind::Dylib) {
                has_dylib_inputs = true;
            }

            if seen_direct_entries.insert((filename.clone(), digest.clone())) {
                direct_dep_entries.push(DepEntry {
                    filename: filename.clone(),
                    digest: digest.clone(),
                    artifact_kind: kind,
                });
            }

            direct_extern_canonical.insert(
                ext.path.clone(),
                format!("{CANONICAL_PREFIX}/deps/{dir_idx}/{filename}"),
            );

            let canonical_path = format!("deps/{dir_idx}/{filename}");
            if seen_canonical.insert(canonical_path.clone()) {
                files.push(ResolvedDepFile {
                    local_path: ext.path.clone(),
                    canonical_path,
                    digest: digest.clone(),
                    is_executable,
                    is_so,
                });
            }

            if visited_digests.insert(digest.clone()) {
                queue.push_back(digest);
            }
        }

        while let Some(digest) = queue.pop_front() {
            let entries = self.load(&digest).ok()??;
            for entry in entries {
                if entry.filename.is_empty()
                    || entry.filename == "."
                    || entry.filename == ".."
                    || entry.filename.contains('/')
                    || entry.filename.contains('\0')
                {
                    return None;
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

        for ext in direct_externs {
            let filename = ext.path.file_name()?.to_str()?.to_string();
            if filename.is_empty() || filename.contains('\0') {
                return None;
            }
            let parent = ext.path.parent()?.to_path_buf();
            let dir_idx = if let Some(existing) = dir_list.iter().find(|d| d.path == parent) {
                existing.idx
            } else {
                let next_idx = dir_list.iter().map(|d| d.idx + 1).max().unwrap_or(0);
                let new_dir = SearchDir {
                    path: parent,
                    idx: next_idx,
                };
                dir_list.push(new_dir.clone());
                extra_dep_dirs.push(new_dir);
                next_idx
            };

            let digest = hash_memo.get(&ext.path)?.clone();
            let kind = ArtifactKind::from_path(&ext.path);
            let is_so = matches!(kind, ArtifactKind::So);
            let is_executable = kind.is_host_dylib()
                || ((fs::metadata(&ext.path).ok()?.permissions().mode() & 0o111) != 0);
            if is_so {
                has_so_inputs = true;
            }
            if matches!(kind, ArtifactKind::Dylib) {
                has_dylib_inputs = true;
            }

            if seen_direct_entries.insert((filename.clone(), digest.clone())) {
                direct_dep_entries.push(DepEntry {
                    filename: filename.clone(),
                    digest: digest.clone(),
                    artifact_kind: kind,
                });
            }

            direct_extern_canonical.insert(
                ext.path.clone(),
                format!("{CANONICAL_PREFIX}/deps/{dir_idx}/{filename}"),
            );

            let canonical_path = format!("deps/{dir_idx}/{filename}");
            if seen_canonical.insert(canonical_path.clone()) {
                files.push(ResolvedDepFile {
                    local_path: ext.path.clone(),
                    canonical_path,
                    digest: digest.clone(),
                    is_executable,
                    is_so,
                });
            }

            if visited_digests.insert(digest.clone()) {
                frontier.push(digest);
            }
        }

        while !frontier.is_empty() {
            let mut level_entries: Vec<DepEntry> = Vec::new();
            let mut candidate_batch: Vec<PathBuf> = Vec::new();
            let mut seen_candidates: HashSet<PathBuf> = HashSet::new();

            for digest in frontier {
                let entries = self.load(&digest).ok()??;
                for entry in entries {
                    if entry.filename.is_empty()
                        || entry.filename == "."
                        || entry.filename == ".."
                        || entry.filename.contains('/')
                        || entry.filename.contains('\0')
                    {
                        return None;
                    }
                    for dir in &dir_list {
                        let candidate = dir.path.join(&entry.filename);
                        if !hash_memo.contains_key(&candidate)
                            && candidate.is_file()
                            && seen_candidates.insert(candidate.clone())
                        {
                            candidate_batch.push(candidate);
                        }
                    }
                    level_entries.push(entry);
                }
            }

            Self::batch_hash_paths(&mut hash_memo, &candidate_batch, daemon).await;

            let mut next_frontier = Vec::new();
            for entry in level_entries {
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
}
