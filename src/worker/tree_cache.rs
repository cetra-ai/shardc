use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use anyhow::Context;
use uuid::Uuid;
use walkdir::WalkDir;

use crate::cas::CasStore;
use crate::tree_bundle::{MAX_TREE_BUNDLE_EXTRACT_BYTES, unpack_to_readonly_dir};
use crate::worker::sandbox::make_dirs_writable;

#[derive(Debug)]
pub struct TreePinGuard {
    cache: Arc<WorkerTreeCache>,
    digest: String,
}

impl Drop for TreePinGuard {
    fn drop(&mut self) {
        if let Ok(mut inner) = self.cache.inner.lock()
            && let Some(entry) = inner.entries.get_mut(&self.digest)
        {
            entry.pin_count = entry.pin_count.saturating_sub(1);
        }
    }
}

#[derive(Debug)]
struct TreeEntry {
    size_bytes: u64,
    pin_count: usize,
    grace_until: Instant,
    last_used_seq: u64,
}

#[derive(Debug, Default)]
struct TreeCacheIndex {
    entries: HashMap<String, TreeEntry>,
    total_bytes: u64,
    next_seq: u64,
}

impl TreeCacheIndex {
    fn alloc_seq(&mut self) -> u64 {
        self.next_seq += 1;
        self.next_seq
    }
}

struct TempDirGuard {
    path: Option<PathBuf>,
}

impl TempDirGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            make_dirs_writable(&path);
            let _ = fs::remove_dir_all(&path);
        }
    }
}

#[derive(Debug)]
pub struct WorkerTreeCache {
    inner: Mutex<TreeCacheIndex>,
    trees_dir: PathBuf,
    tmp_dir: PathBuf,
    max_bytes: u64,
}

impl WorkerTreeCache {
    /// Opens the worker extracted tree cache under `<cas_dir>/trees` and recovers `<cas_dir>/trees_tmp`.
    pub fn open(cas_dir: &Path, max_bytes: u64) -> anyhow::Result<Arc<Self>> {
        let trees_dir = cas_dir.join("trees");
        let tmp_dir = cas_dir.join("trees_tmp");
        fs::create_dir_all(&trees_dir)
            .with_context(|| format!("failed to create trees_dir {}", trees_dir.display()))?;
        fs::create_dir_all(&tmp_dir)
            .with_context(|| format!("failed to create trees_tmp dir {}", tmp_dir.display()))?;

        for entry in fs::read_dir(&tmp_dir)
            .with_context(|| format!("failed to read trees_tmp dir {}", tmp_dir.display()))?
        {
            let entry = entry?;
            let path = entry.path();
            if entry.file_type()?.is_dir() {
                make_dirs_writable(&path);
                fs::remove_dir_all(&path).with_context(|| {
                    format!("failed to clean stale trees_tmp dir {}", path.display())
                })?;
            } else {
                fs::remove_file(&path).with_context(|| {
                    format!("failed to clean stale trees_tmp file {}", path.display())
                })?;
            }
        }

        let mut found: Vec<(SystemTime, String, u64)> = Vec::new();
        for entry_res in WalkDir::new(&trees_dir)
            .min_depth(3)
            .max_depth(3)
            .follow_links(false)
        {
            let entry = entry_res.map_err(std::io::Error::other)?;
            if !entry.file_type().is_dir() {
                continue;
            }
            let Some(digest) = Self::parse_tree_dir_path(&trees_dir, entry.path()) else {
                continue;
            };
            let mut size_bytes = 0u64;
            for sub_res in WalkDir::new(entry.path()).follow_links(false) {
                let sub = sub_res.map_err(std::io::Error::other)?;
                if sub.file_type().is_file() {
                    let meta = sub.metadata().map_err(std::io::Error::other)?;
                    size_bytes = size_bytes.saturating_add(meta.len());
                }
            }
            let mtime = entry
                .metadata()
                .map_err(std::io::Error::other)?
                .modified()
                .unwrap_or(SystemTime::UNIX_EPOCH);
            found.push((mtime, digest, size_bytes));
        }

        found.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        let now = Instant::now();
        let mut index = TreeCacheIndex::default();
        for (_mtime, digest, size_bytes) in found {
            let seq = index.alloc_seq();
            index.total_bytes = index.total_bytes.saturating_add(size_bytes);
            index.entries.insert(
                digest,
                TreeEntry {
                    size_bytes,
                    pin_count: 0,
                    grace_until: now,
                    last_used_seq: seq,
                },
            );
        }

        Ok(Arc::new(Self {
            inner: Mutex::new(index),
            trees_dir,
            tmp_dir,
            max_bytes,
        }))
    }

    pub fn tree_path(&self, digest: &str) -> anyhow::Result<PathBuf> {
        CasStore::validate_digest(digest)?;
        let ab = &digest[0..2];
        let cd = &digest[2..4];
        Ok(self.trees_dir.join(ab).join(cd).join(digest))
    }

    /// Returns true if `digest` is present on disk in the worker tree cache, refreshing its
    /// LRU position and extending `grace_until` by `grace` without holding a pin.
    pub fn contains_and_touch(&self, digest: &str, grace: Duration) -> bool {
        let Ok(final_dir) = self.tree_path(digest) else {
            return false;
        };
        let mut inner = self.inner.lock().expect("tree cache mutex poisoned");
        if !inner.entries.contains_key(digest) {
            return false;
        }
        if !final_dir.is_dir() {
            if let Some(removed) = inner.entries.remove(digest) {
                inner.total_bytes = inner.total_bytes.saturating_sub(removed.size_bytes);
            }
            return false;
        }

        let now = Instant::now();
        let seq = inner.alloc_seq();
        if let Some(entry) = inner.entries.get_mut(digest) {
            entry.grace_until = entry.grace_until.max(now + grace);
            entry.last_used_seq = seq;
        }
        true
    }

    pub fn pin(self: &Arc<Self>, digest: &str, grace: Duration) -> anyhow::Result<TreePinGuard> {
        let final_dir = self.tree_path(digest)?;
        let mut inner = self.inner.lock().expect("tree cache mutex poisoned");
        if !inner.entries.contains_key(digest) {
            anyhow::bail!("tree not found in worker cache: {digest}");
        }
        if !final_dir.is_dir() {
            if let Some(removed) = inner.entries.remove(digest) {
                inner.total_bytes = inner.total_bytes.saturating_sub(removed.size_bytes);
            }
            anyhow::bail!("tree directory missing on disk: {digest}");
        }

        let now = Instant::now();
        let seq = inner.alloc_seq();
        if let Some(entry) = inner.entries.get_mut(digest) {
            entry.pin_count += 1;
            entry.grace_until = entry.grace_until.max(now + grace);
            entry.last_used_seq = seq;
        }

        Ok(TreePinGuard {
            cache: Arc::clone(self),
            digest: digest.to_string(),
        })
    }

    pub fn put_bundle(
        self: &Arc<Self>,
        expected_digest: &str,
        bundle_bytes: &[u8],
        grace: Duration,
        blob_cas: &CasStore,
    ) -> anyhow::Result<TreePinGuard> {
        CasStore::validate_digest(expected_digest)?;
        let actual_digest = blake3::hash(bundle_bytes).to_hex().to_string();
        if actual_digest != expected_digest {
            anyhow::bail!(
                "tree bundle digest mismatch: expected {expected_digest}, got {actual_digest}"
            );
        }

        if let Ok(guard) = self.pin(expected_digest, grace) {
            return Ok(guard);
        }

        let tmp_dir = self.tmp_dir.join(Uuid::new_v4().to_string());
        let mut tmp_guard = TempDirGuard::new(tmp_dir.clone());
        let size_bytes =
            unpack_to_readonly_dir(bundle_bytes, &tmp_dir, MAX_TREE_BUNDLE_EXTRACT_BYTES)?;

        let final_dir = self.tree_path(expected_digest)?;
        // Never hold blob_cas and self.inner mutexes simultaneously.
        let blob_cas_bytes = blob_cas.stats().total_bytes;

        let (evicted_trash_dirs, remaining_tree_bytes) = {
            let mut inner = self.inner.lock().expect("tree cache mutex poisoned");
            if inner.entries.contains_key(expected_digest) {
                if final_dir.is_dir() {
                    let now = Instant::now();
                    let seq = inner.alloc_seq();
                    if let Some(entry) = inner.entries.get_mut(expected_digest) {
                        entry.pin_count += 1;
                        entry.grace_until = entry.grace_until.max(now + grace);
                        entry.last_used_seq = seq;
                    }
                    return Ok(TreePinGuard {
                        cache: Arc::clone(self),
                        digest: expected_digest.to_string(),
                    });
                } else if let Some(removed) = inner.entries.remove(expected_digest) {
                    inner.total_bytes = inner.total_bytes.saturating_sub(removed.size_bytes);
                }
            }

            if let Some(parent) = final_dir.parent() {
                fs::create_dir_all(parent).with_context(|| {
                    format!("failed to create tree cache parent dir {}", parent.display())
                })?;
            }

            let mut pre_trash_dirs = Vec::new();
            if final_dir.exists() || fs::symlink_metadata(&final_dir).is_ok() {
                if fs::symlink_metadata(&final_dir).is_ok_and(|m| m.file_type().is_dir()) {
                    let _ = fs::set_permissions(&final_dir, fs::Permissions::from_mode(0o700));
                }
                let trash_dir = self.tmp_dir.join(format!("evict-{}", Uuid::new_v4()));
                fs::rename(&final_dir, &trash_dir).with_context(|| {
                    format!(
                        "failed to move orphaned tree dir {} -> {}",
                        final_dir.display(),
                        trash_dir.display()
                    )
                })?;
                pre_trash_dirs.push(trash_dir);
            }

            // Linux rename(2) across parent directories requires owner write (0o200) on the moved
            // directory to update its `..` entry; restore 0o700 on `tmp_dir` ONLY before rename.
            if let Err(err) = fs::set_permissions(&tmp_dir, fs::Permissions::from_mode(0o700))
                .with_context(|| {
                    format!("failed to set 0o700 on tmp tree dir {}", tmp_dir.display())
                })
                .and_then(|()| {
                    fs::rename(&tmp_dir, &final_dir).with_context(|| {
                        format!(
                            "failed to commit tree dir {} -> {}",
                            tmp_dir.display(),
                            final_dir.display()
                        )
                    })
                })
            {
                drop(inner);
                Self::cleanup_trash_dirs(pre_trash_dirs);
                return Err(err);
            }
            tmp_guard.disarm();
            fs::set_permissions(&final_dir, fs::Permissions::from_mode(0o555)).with_context(
                || format!("failed to restore 0o555 on {}", final_dir.display()),
            )?;

            let now = Instant::now();
            let seq = inner.alloc_seq();
            inner.entries.insert(
                expected_digest.to_string(),
                TreeEntry {
                    size_bytes,
                    pin_count: 1,
                    grace_until: now + grace,
                    last_used_seq: seq,
                },
            );
            inner.total_bytes = inner.total_bytes.saturating_add(size_bytes);

            let (_evicted, mut trash_dirs, remaining) =
                self.evict_locked(&mut inner, blob_cas_bytes, Some(expected_digest));
            pre_trash_dirs.append(&mut trash_dirs);
            (pre_trash_dirs, remaining)
        };

        Self::cleanup_trash_dirs(evicted_trash_dirs);
        let _ = blob_cas.evict_to_bytes(self.max_bytes.saturating_sub(remaining_tree_bytes));

        Ok(TreePinGuard {
            cache: Arc::clone(self),
            digest: expected_digest.to_string(),
        })
    }

    pub fn stats(&self) -> (u64, u64) {
        let inner = self.inner.lock().expect("tree cache mutex poisoned");
        (inner.entries.len() as u64, inner.total_bytes)
    }

    pub fn evict_if_needed(&self, blob_cas: &CasStore) -> u64 {
        let blob_cas_bytes = blob_cas.stats().total_bytes;
        let (tree_evicted, trash_dirs, remaining_tree_bytes) = {
            let mut inner = self.inner.lock().expect("tree cache mutex poisoned");
            self.evict_locked(&mut inner, blob_cas_bytes, None)
        };
        Self::cleanup_trash_dirs(trash_dirs);
        let blob_evicted =
            blob_cas.evict_to_bytes(self.max_bytes.saturating_sub(remaining_tree_bytes));
        tree_evicted + blob_evicted
    }

    fn cleanup_trash_dirs(trash_dirs: Vec<PathBuf>) {
        for trash_dir in trash_dirs {
            if fs::symlink_metadata(&trash_dir).is_ok_and(|m| !m.file_type().is_dir()) {
                let _ = fs::remove_file(&trash_dir);
            } else {
                make_dirs_writable(&trash_dir);
                let _ = fs::remove_dir_all(&trash_dir);
            }
        }
    }

    fn evict_locked(
        &self,
        inner: &mut TreeCacheIndex,
        blob_cas_bytes: u64,
        skip_digest: Option<&str>,
    ) -> (u64, Vec<PathBuf>, u64) {
        if inner.total_bytes.saturating_add(blob_cas_bytes) <= self.max_bytes {
            return (0, Vec::new(), inner.total_bytes);
        }

        let now = Instant::now();
        let mut candidates: Vec<(u64, String, u64)> = inner
            .entries
            .iter()
            .filter(|(digest, entry)| {
                skip_digest != Some(digest.as_str())
                    && entry.pin_count == 0
                    && entry.grace_until <= now
            })
            .map(|(digest, entry)| (entry.last_used_seq, digest.clone(), entry.size_bytes))
            .collect();

        candidates.sort_by_key(|(seq, _, _)| *seq);

        let mut evicted = 0u64;
        let mut trash_dirs = Vec::new();
        for (_seq, victim_digest, victim_size) in candidates {
            if inner.total_bytes.saturating_add(blob_cas_bytes) <= self.max_bytes {
                break;
            }
            if inner.entries.remove(&victim_digest).is_some() {
                inner.total_bytes = inner.total_bytes.saturating_sub(victim_size);
                if let Ok(victim_final_dir) = self.tree_path(&victim_digest) {
                    let _ = fs::set_permissions(
                        &victim_final_dir,
                        fs::Permissions::from_mode(0o700),
                    );
                    let trash_dir = self.tmp_dir.join(format!("evict-{}", Uuid::new_v4()));
                    if fs::rename(&victim_final_dir, &trash_dir).is_ok() {
                        trash_dirs.push(trash_dir);
                        evicted += 1;
                    }
                }
            }
        }

        (evicted, trash_dirs, inner.total_bytes)
    }

    fn parse_tree_dir_path(trees_dir: &Path, path: &Path) -> Option<String> {
        let rel = path.strip_prefix(trees_dir).ok()?;
        let mut components = rel.components();
        let ab = components.next()?.as_os_str().to_str()?;
        let cd = components.next()?.as_os_str().to_str()?;
        let digest = components.next()?.as_os_str().to_str()?;
        if components.next().is_some() {
            return None;
        }
        CasStore::validate_digest(digest).ok()?;
        if ab != &digest[0..2] || cd != &digest[2..4] {
            return None;
        }
        Some(digest.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cas::CasKeyMode;
    use crate::tree_bundle::{TreeEntry as BundleEntry, TreeEntryKind, encode_tree_bundle};
    use std::sync::Barrier;
    use tempfile::TempDir;

    fn make_bundle(files: &[(&str, bool, &[u8])]) -> (String, Vec<u8>) {
        let mut entries: Vec<BundleEntry> = files
            .iter()
            .map(|(path, is_exec, data)| BundleEntry {
                rel_path: (*path).to_string(),
                kind: TreeEntryKind::Regular {
                    is_executable: *is_exec,
                    data: data.to_vec(),
                },
            })
            .collect();
        let bytes = encode_tree_bundle(&mut entries).unwrap();
        let digest = blake3::hash(&bytes).to_hex().to_string();
        (digest, bytes)
    }

    #[test]
    fn worker_tree_cache_put_pin_reuse_readonly_eviction_and_concurrent_reinsert() {
        let dir = TempDir::new().unwrap();
        let cas_dir = dir.path().join("cas");
        // Combined budget: 150 bytes across blobs + trees.
        let blob_cas = CasStore::open(cas_dir.clone(), CasKeyMode::DigestAndExec, 150).unwrap();
        let tree_cache = WorkerTreeCache::open(&cas_dir, 150).unwrap();

        let (d1, b1) = make_bundle(&[("src/lib.rs", false, &[b'a'; 60])]);
        let (d2, b2) = make_bundle(&[("src/main.rs", true, &[b'b'; 60])]);
        let (d3, b3) = make_bundle(&[("src/other.rs", false, &[b'c'; 60])]);

        // 1. Extract bundle 1, verify read-only 0o555/0o444 permissions and reuse hit.
        let pin1 = tree_cache
            .put_bundle(&d1, &b1, Duration::ZERO, &blob_cas)
            .unwrap();
        assert_eq!(tree_cache.stats(), (1, 60));
        let p1 = tree_cache.tree_path(&d1).unwrap();
        assert_eq!(fs::metadata(&p1).unwrap().permissions().mode() & 0o777, 0o555);
        assert_eq!(
            fs::metadata(p1.join("src")).unwrap().permissions().mode() & 0o777,
            0o555
        );
        assert_eq!(
            fs::metadata(p1.join("src/lib.rs"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o444
        );

        let pin1_reuse = tree_cache
            .put_bundle(&d1, &b1, Duration::ZERO, &blob_cas)
            .unwrap();
        assert_eq!(tree_cache.stats(), (1, 60));
        drop(pin1_reuse);
        drop(pin1);

        // 2. Add bundle 2 (total 120 <= 150) and pin it, then add bundle 3 (total 180 > 150):
        // read-only (0o555) tree d1 is evicted via rename-to-trash, while pinned d2 stays.
        let pin2 = tree_cache
            .put_bundle(&d2, &b2, Duration::ZERO, &blob_cas)
            .unwrap();
        assert_eq!(
            fs::metadata(tree_cache.tree_path(&d2).unwrap().join("src/main.rs"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o555
        );
        let pin3 = tree_cache
            .put_bundle(&d3, &b3, Duration::ZERO, &blob_cas)
            .unwrap();
        assert!(!tree_cache.tree_path(&d1).unwrap().exists());
        assert!(tree_cache.tree_path(&d2).unwrap().exists());
        assert!(tree_cache.tree_path(&d3).unwrap().exists());
        assert_eq!(tree_cache.stats(), (2, 120));
        drop(pin2);
        drop(pin3);

        // 3. Combined budget: add a 70-byte regular blob into CasStore, then call evict_if_needed.
        // Total = 120 (trees) + 70 (blob) = 190 > 150 -> oldest tree d2 (60) evicted -> 60 + 70 = 130 <= 150.
        blob_cas
            .put_bytes(None, false, &[9u8; 70], Duration::ZERO)
            .unwrap();
        assert_eq!(tree_cache.evict_if_needed(&blob_cas), 1);
        assert!(!tree_cache.tree_path(&d2).unwrap().exists());
        assert!(tree_cache.tree_path(&d3).unwrap().exists());
        assert_eq!(tree_cache.stats(), (1, 60));

        // Add another 100-byte tree while d3 is pinned and blob is unpinned:
        // tree_cache keeps new tree (100) + pinned d3 (60) = 160, so remaining budget for blob_cas is 0,
        // triggering CasStore::evict_to_bytes(0) to evict the 70-byte blob!
        let pin3_keep = tree_cache.pin(&d3, Duration::from_secs(60)).unwrap();
        let (d4, b4) = make_bundle(&[("src/four.rs", false, &[b'd'; 100])]);
        let pin4 = tree_cache
            .put_bundle(&d4, &b4, Duration::from_secs(60), &blob_cas)
            .unwrap();
        assert_eq!(blob_cas.stats().total_bytes, 0);
        drop(pin3_keep);
        drop(pin4);

        // 4. Concurrent re-insertion & eviction stress test for the same digest.
        let barrier = Arc::new(Barrier::new(4));
        let mut handles = Vec::new();
        for i in 0..4 {
            let tc = Arc::clone(&tree_cache);
            let bc = Arc::clone(&blob_cas);
            let d = d1.clone();
            let b = b1.clone();
            let bar = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                bar.wait();
                for _ in 0..5 {
                    let g = tc.put_bundle(&d, &b, Duration::ZERO, &bc).unwrap();
                    assert!(tc.tree_path(&d).unwrap().join("src/lib.rs").is_file());
                    if i % 2 == 0 {
                        tc.evict_if_needed(&bc);
                    }
                    drop(g);
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }

        // 5. Startup scan recovers index and cleans stale trees_tmp.
        let stale_tmp = cas_dir.join("trees_tmp").join("stale-dir");
        fs::create_dir_all(stale_tmp.join("sub")).unwrap();
        fs::set_permissions(stale_tmp.join("sub"), fs::Permissions::from_mode(0o555)).unwrap();
        fs::set_permissions(&stale_tmp, fs::Permissions::from_mode(0o555)).unwrap();
        let expected_stats = tree_cache.stats();
        drop(tree_cache);

        let reopened = WorkerTreeCache::open(&cas_dir, 150).unwrap();
        assert_eq!(reopened.stats(), expected_stats);
        assert!(!stale_tmp.exists());

        // 6. Orphaned read-only final_dir on disk (not indexed) is moved out of the way before commit.
        let (d_orphan, b_orphan) = make_bundle(&[("src/orphan.rs", false, &[b'z'; 40])]);
        let orphan_dir = reopened.tree_path(&d_orphan).unwrap();
        fs::create_dir_all(orphan_dir.join("src")).unwrap();
        fs::write(orphan_dir.join("src/stale.rs"), b"stale").unwrap();
        fs::set_permissions(
            orphan_dir.join("src/stale.rs"),
            fs::Permissions::from_mode(0o444),
        )
        .unwrap();
        fs::set_permissions(orphan_dir.join("src"), fs::Permissions::from_mode(0o555)).unwrap();
        fs::set_permissions(&orphan_dir, fs::Permissions::from_mode(0o555)).unwrap();

        let pin_orphan = reopened
            .put_bundle(&d_orphan, &b_orphan, Duration::ZERO, &blob_cas)
            .unwrap();
        assert!(orphan_dir.join("src/orphan.rs").is_file());
        assert!(!orphan_dir.join("src/stale.rs").exists());
        assert_eq!(
            fs::read_dir(cas_dir.join("trees_tmp")).unwrap().count(),
            0
        );
        drop(pin_orphan);
        make_dirs_writable(&cas_dir);
    }

    #[test]
    fn contains_and_touch_refreshes_grace_and_detects_missing_dir() {
        let dir = TempDir::new().unwrap();
        let cas_dir = dir.path().join("cas");
        let blob_cas = CasStore::open(cas_dir.clone(), CasKeyMode::DigestAndExec, 1024).unwrap();
        let tree_cache = WorkerTreeCache::open(&cas_dir, 1024).unwrap();

        let (d1, b1) = make_bundle(&[("src/lib.rs", false, &[b'a'; 64])]);
        assert!(!tree_cache.contains_and_touch(&d1, Duration::from_secs(30)));
        assert!(!tree_cache.contains_and_touch("not-a-valid-digest", Duration::from_secs(30)));

        let pin = tree_cache
            .put_bundle(&d1, &b1, Duration::ZERO, &blob_cas)
            .unwrap();
        drop(pin);

        let (seq_before, grace_before) = {
            let inner = tree_cache.inner.lock().unwrap();
            let entry = inner.entries.get(&d1).unwrap();
            assert_eq!(entry.pin_count, 0);
            (entry.last_used_seq, entry.grace_until)
        };

        assert!(tree_cache.contains_and_touch(&d1, Duration::from_secs(60)));
        {
            let inner = tree_cache.inner.lock().unwrap();
            let entry = inner.entries.get(&d1).unwrap();
            assert_eq!(entry.pin_count, 0);
            assert!(entry.last_used_seq > seq_before);
            assert!(entry.grace_until > grace_before);
        }

        // Removing the directory on disk causes contains_and_touch to return false and clean index.
        let p1 = tree_cache.tree_path(&d1).unwrap();
        make_dirs_writable(&p1);
        fs::remove_dir_all(&p1).unwrap();
        assert!(!tree_cache.contains_and_touch(&d1, Duration::from_secs(60)));
        assert_eq!(tree_cache.stats(), (0, 0));
    }
}
