use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use uuid::Uuid;
use walkdir::WalkDir;

use crate::proto::{BlobChunk, CHUNK_SIZE_BYTES, InlineBlob};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CasKeyMode {
    DigestOnly,
    DigestAndExec,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CasBlobKey {
    pub digest: String,
    pub is_executable: bool,
}

impl CasBlobKey {
    pub fn new(digest: impl Into<String>, is_executable: bool) -> Self {
        Self {
            digest: digest.into(),
            is_executable,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CasError {
    #[error("invalid blake3 digest: {0}")]
    InvalidDigest(String),
    #[error("digest mismatch: expected {expected}, got {actual}")]
    DigestMismatch { expected: String, actual: String },
    #[error("blob not found: {0}")]
    NotFound(String),
    #[error("zstd codec error: {0}")]
    Codec(String),
    #[error("chunk size {actual} exceeds limit {max}")]
    ChunkTooLarge { actual: u64, max: usize },
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CasStats {
    pub blob_count: u64,
    pub total_bytes: u64,
}

#[derive(Debug)]
struct CasEntry {
    size_bytes: u64,
    pin_count: usize,
    grace_until: Instant,
    last_used_seq: u64,
}

#[derive(Debug, Default)]
struct CasIndex {
    entries: HashMap<CasBlobKey, CasEntry>,
    total_bytes: u64,
    next_seq: u64,
}

impl CasIndex {
    fn alloc_seq(&mut self) -> u64 {
        self.next_seq += 1;
        self.next_seq
    }
}

pub struct PinGuard {
    store: Arc<CasStore>,
    key: CasBlobKey,
}

impl std::fmt::Debug for PinGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PinGuard").field("key", &self.key).finish()
    }
}

impl Drop for PinGuard {
    fn drop(&mut self) {
        if let Ok(mut inner) = self.store.inner.lock()
            && let Some(entry) = inner.entries.get_mut(&self.key)
        {
            entry.pin_count = entry.pin_count.saturating_sub(1);
        }
    }
}

impl PinGuard {
    pub fn key(&self) -> &CasBlobKey {
        &self.key
    }

    pub fn path(&self) -> Result<PathBuf, CasError> {
        self.store.blob_path(&self.key)
    }
}

struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = fs::remove_file(path);
        }
    }
}

pub type CasEvictionHook = Arc<dyn Fn(&[String]) + Send + Sync>;
pub type CasProtectedPredicate = Arc<dyn Fn(&str) -> bool + Send + Sync>;

pub struct CasStore {
    inner: Mutex<CasIndex>,
    root: PathBuf,
    mode: CasKeyMode,
    max_bytes: u64,
    eviction_hook: Mutex<Option<CasEvictionHook>>,
    protected_policy: Mutex<Option<(CasProtectedPredicate, u64)>>,
}

impl fmt::Debug for CasStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let has_eviction_hook = self
            .eviction_hook
            .lock()
            .map(|g| g.is_some())
            .unwrap_or(false);
        let has_protected_policy = self
            .protected_policy
            .lock()
            .map(|g| g.is_some())
            .unwrap_or(false);
        f.debug_struct("CasStore")
            .field("root", &self.root)
            .field("mode", &self.mode)
            .field("max_bytes", &self.max_bytes)
            .field("has_eviction_hook", &has_eviction_hook)
            .field("has_protected_policy", &has_protected_policy)
            .finish()
    }
}

pub struct CasWriter {
    store: Arc<CasStore>,
    key: CasBlobKey,
    tmp_path: PathBuf,
    file: Option<fs::File>,
    hasher: blake3::Hasher,
    written_bytes: u64,
    committed: bool,
}

impl std::fmt::Debug for CasWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CasWriter")
            .field("key", &self.key)
            .field("tmp_path", &self.tmp_path)
            .field("written_bytes", &self.written_bytes)
            .field("committed", &self.committed)
            .finish()
    }
}

impl CasWriter {
    pub fn tmp_path(&self) -> &Path {
        &self.tmp_path
    }

    pub fn write_chunk(&mut self, raw: &[u8]) -> Result<(), CasError> {
        if raw.is_empty() {
            return Ok(());
        }
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| std::io::Error::other("cas writer already closed"))?;
        file.write_all(raw)?;
        self.hasher.update(raw);
        self.written_bytes += raw.len() as u64;
        Ok(())
    }

    pub fn commit(self, grace: Duration) -> Result<u64, CasError> {
        self.commit_inner(grace, false)
            .map(|(written_bytes, _)| written_bytes)
    }

    /// Commits the written blob into CAS and increments its `pin_count` atomically under
    /// `store.inner` before returning the `PinGuard`, preventing concurrent eviction before
    /// the caller records visibility metadata.
    pub fn commit_and_pin(self, grace: Duration) -> Result<(u64, PinGuard), CasError> {
        let (written_bytes, guard) = self.commit_inner(grace, true)?;
        Ok((
            written_bytes,
            guard.expect("commit_inner(pin=true) must return PinGuard"),
        ))
    }

    fn commit_inner(mut self, grace: Duration, pin: bool) -> Result<(u64, Option<PinGuard>), CasError> {
        if let Some(mut file) = self.file.take() {
            file.flush()?;
        }

        let actual_digest = self.hasher.finalize().to_hex().to_string();
        if actual_digest != self.key.digest {
            return Err(CasError::DigestMismatch {
                expected: self.key.digest.clone(),
                actual: actual_digest,
            });
        }

        let mode_bits = self.store.file_mode_bits(self.key.is_executable);
        crate::platform::set_unix_mode(&self.tmp_path, mode_bits)?;

        let final_path = self.store.blob_path(&self.key)?;
        if let Some(parent) = final_path.parent() {
            fs::create_dir_all(parent)?;
        }

        let policy = self.store.snapshot_protected_policy();
        let mut evicted_digests = Vec::new();
        let commit_res = {
            let mut inner = self.store.inner.lock().expect("cas mutex poisoned");
            self.store
                .commit_temp_file_locked(
                    &mut inner,
                    &self.tmp_path,
                    &final_path,
                    &self.key,
                    self.written_bytes,
                    grace,
                    pin,
                    policy.as_ref(),
                    &mut evicted_digests,
                )
                .map(|()| {
                    pin.then(|| PinGuard {
                        store: Arc::clone(&self.store),
                        key: self.key.clone(),
                    })
                })
        };
        self.store.notify_evicted(&evicted_digests);
        let guard = commit_res?;
        self.committed = true;
        Ok((self.written_bytes, guard))
    }
}

impl Drop for CasWriter {
    fn drop(&mut self) {
        self.file.take();
        if !self.committed {
            let _ = fs::remove_file(&self.tmp_path);
        }
    }
}

impl CasStore {
    pub fn open(root: PathBuf, mode: CasKeyMode, max_bytes: u64) -> Result<Arc<Self>, CasError> {
        let blobs_dir = root.join("blobs");
        let tmp_dir = root.join("tmp");
        fs::create_dir_all(&blobs_dir)?;
        fs::create_dir_all(&tmp_dir)?;

        for entry in fs::read_dir(&tmp_dir)? {
            let entry = entry?;
            let path = entry.path();
            if entry.file_type()?.is_dir() {
                fs::remove_dir_all(&path)?;
            } else {
                fs::remove_file(&path)?;
            }
        }

        let mut found: Vec<(SystemTime, CasBlobKey, u64)> = Vec::new();
        for entry in WalkDir::new(&blobs_dir) {
            let entry = entry.map_err(std::io::Error::other)?;
            if !entry.file_type().is_file() {
                continue;
            }
            let Some(key) = Self::parse_blob_path(&blobs_dir, mode, entry.path()) else {
                continue;
            };
            let meta = entry.metadata().map_err(std::io::Error::other)?;
            let size_bytes = meta.len();
            let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
            found.push((mtime, key, size_bytes));
        }

        found.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.digest.cmp(&b.1.digest))
                .then_with(|| a.1.is_executable.cmp(&b.1.is_executable))
        });

        let now = Instant::now();
        let mut index = CasIndex::default();
        for (_mtime, key, size_bytes) in found {
            let seq = index.alloc_seq();
            index.total_bytes = index.total_bytes.saturating_add(size_bytes);
            index.entries.insert(
                key,
                CasEntry {
                    size_bytes,
                    pin_count: 0,
                    grace_until: now,
                    last_used_seq: seq,
                },
            );
        }

        Ok(Arc::new(Self {
            inner: Mutex::new(index),
            root,
            mode,
            max_bytes,
            eviction_hook: Mutex::new(None),
            protected_policy: Mutex::new(None),
        }))
    }

    pub fn set_eviction_hook(&self, hook: CasEvictionHook) {
        *self
            .eviction_hook
            .lock()
            .expect("cas eviction hook mutex poisoned") = Some(hook);
    }

    pub fn set_protected_policy(&self, predicate: CasProtectedPredicate, reserved_bytes: u64) {
        *self
            .protected_policy
            .lock()
            .expect("cas protected policy mutex poisoned") = Some((predicate, reserved_bytes));
    }

    pub fn all_digests(&self) -> HashSet<String> {
        let inner = self.inner.lock().expect("cas mutex poisoned");
        inner.entries.keys().map(|k| k.digest.clone()).collect()
    }

    fn snapshot_protected_policy(&self) -> Option<(CasProtectedPredicate, u64)> {
        self.protected_policy
            .lock()
            .expect("cas protected policy mutex poisoned")
            .clone()
    }

    fn notify_evicted(&self, digests: &[String]) {
        if digests.is_empty() {
            return;
        }
        let hook = self
            .eviction_hook
            .lock()
            .expect("cas eviction hook mutex poisoned")
            .clone();
        if let Some(hook) = hook {
            hook(digests);
        }
    }

    pub fn validate_digest(digest: &str) -> Result<(), CasError> {
        if digest.len() == 64
            && digest
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            Ok(())
        } else {
            Err(CasError::InvalidDigest(digest.to_string()))
        }
    }

    pub fn temp_dir(&self) -> PathBuf {
        self.root.join("tmp")
    }

    pub fn blob_path(&self, key: &CasBlobKey) -> Result<PathBuf, CasError> {
        let norm = self.normalize_key(key);
        Self::blob_path_in(&self.root, self.mode, &norm)
    }

    pub fn contains_and_touch(&self, key: &CasBlobKey) -> bool {
        let (exists, stale) = {
            let mut inner = self.inner.lock().expect("cas mutex poisoned");
            self.contains_and_touch_locked(&mut inner, key)
        };
        if let Some(digest) = stale {
            self.notify_evicted(&[digest]);
        }
        exists
    }

    pub fn touch_if_present(&self, key: &CasBlobKey) -> bool {
        let norm = self.normalize_key(key);
        let mut inner = self.inner.lock().expect("cas mutex poisoned");
        if !inner.entries.contains_key(&norm) {
            return false;
        }
        let seq = inner.alloc_seq();
        if let Some(entry) = inner.entries.get_mut(&norm) {
            entry.last_used_seq = seq;
        }
        true
    }

    pub fn find_missing(&self, keys: &[CasBlobKey]) -> Vec<CasBlobKey> {
        let mut missing = Vec::new();
        let mut stale = Vec::new();
        {
            let mut inner = self.inner.lock().expect("cas mutex poisoned");
            let now = Instant::now();
            let grace_deadline = now + Duration::from_secs(60);
            for key in keys {
                let (exists, stale_digest) = self.contains_and_touch_locked(&mut inner, key);
                if exists {
                    let norm = self.normalize_key(key);
                    if let Some(entry) = inner.entries.get_mut(&norm) {
                        entry.grace_until = entry.grace_until.max(grace_deadline);
                    }
                } else {
                    if let Some(d) = stale_digest {
                        stale.push(d);
                    }
                    missing.push(key.clone());
                }
            }
        }
        self.notify_evicted(&stale);
        missing
    }

    pub fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    pub fn pin(self: &Arc<Self>, key: &CasBlobKey, grace: Duration) -> Result<PinGuard, CasError> {
        self.pin_with_size(key, grace).map(|(guard, _)| guard)
    }

    /// Pins `key` in CAS (identical to `pin`) and also returns its recorded uncompressed byte size.
    pub fn pin_with_size(
        self: &Arc<Self>,
        key: &CasBlobKey,
        grace: Duration,
    ) -> Result<(PinGuard, u64), CasError> {
        let norm = self.normalize_key(key);
        let path = Self::blob_path_in(&self.root, self.mode, &norm)?;

        let mut stale_digest = None;
        let result = {
            let mut inner = self.inner.lock().expect("cas mutex poisoned");
            if !inner.entries.contains_key(&norm) {
                Err(CasError::NotFound(norm.digest))
            } else if !path.is_file() {
                if let Some(removed) = inner.entries.remove(&norm) {
                    inner.total_bytes = inner.total_bytes.saturating_sub(removed.size_bytes);
                    stale_digest = Some(norm.digest.clone());
                }
                Err(CasError::NotFound(norm.digest))
            } else {
                let now = Instant::now();
                let seq = inner.alloc_seq();
                let size_bytes = {
                    let entry = inner.entries.get_mut(&norm).expect("checked above");
                    entry.pin_count += 1;
                    entry.grace_until = entry.grace_until.max(now + grace);
                    entry.last_used_seq = seq;
                    entry.size_bytes
                };

                Ok((
                    PinGuard {
                        store: Arc::clone(self),
                        key: norm,
                    },
                    size_bytes,
                ))
            }
        };
        if let Some(digest) = stale_digest {
            self.notify_evicted(&[digest]);
        }
        result
    }

    /// Returns `true` if the non-executable blob `digest` currently exists and has `pin_count > 0`.
    pub fn is_pinned(&self, digest: &str) -> bool {
        let key = self.normalize_key(&CasBlobKey::new(digest, false));
        let inner = self.inner.lock().expect("cas mutex poisoned");
        inner.entries.get(&key).is_some_and(|e| e.pin_count > 0)
    }

    /// Physically unlinks the non-executable blob `digest` iff it exists, has `pin_count == 0`,
    /// AND `can_delete()` returns `true` — evaluated atomically under `self.inner.lock()`
    /// (lock order `cas.inner -> vis.cache.read()` matches `protected_policy`, deadlock-free!).
    /// Intentionally bypasses `grace_until` once zero namespaces reference `digest`.
    /// Does NOT invoke `eviction_hook` (caller already removed the last visibility reference).
    pub fn delete_if_unpinned_if(&self, digest: &str, can_delete: impl FnOnce() -> bool) -> bool {
        let key = self.normalize_key(&CasBlobKey::new(digest, false));
        let mut inner = self.inner.lock().expect("cas mutex poisoned");
        let Some(entry) = inner.entries.get(&key) else {
            return false;
        };
        if entry.pin_count > 0 || !can_delete() {
            return false;
        }
        let size_bytes = entry.size_bytes;
        self.remove_entry_for_eviction(&mut inner, &key, size_bytes)
    }

    pub fn put_bytes(
        self: &Arc<Self>,
        expected_digest: Option<&str>,
        is_executable: bool,
        data: &[u8],
        grace: Duration,
    ) -> Result<String, CasError> {
        self.put_bytes_inner(expected_digest, is_executable, data, grace, false)
            .map(|(digest, _)| digest)
    }

    /// Like `put_bytes`, but also increments `pin_count` atomically under the same `self.inner` lock
    /// and returns a `PinGuard` so the blob cannot be evicted by concurrent soft-LRU before
    /// `CasVisibilityStore::record_blob` finishes!
    pub fn put_bytes_and_pin(
        self: &Arc<Self>,
        expected_digest: Option<&str>,
        is_executable: bool,
        bytes: &[u8],
        grace: Duration,
    ) -> Result<(String, PinGuard), CasError> {
        let (digest, guard) =
            self.put_bytes_inner(expected_digest, is_executable, bytes, grace, true)?;
        Ok((
            digest,
            guard.expect("put_bytes_inner(pin=true) must return PinGuard"),
        ))
    }

    fn put_bytes_inner(
        self: &Arc<Self>,
        expected_digest: Option<&str>,
        is_executable: bool,
        data: &[u8],
        grace: Duration,
        pin: bool,
    ) -> Result<(String, Option<PinGuard>), CasError> {
        if let Some(expected) = expected_digest {
            Self::validate_digest(expected)?;
        }

        let actual_digest = blake3::hash(data).to_hex().to_string();
        if let Some(expected) = expected_digest
            && actual_digest != expected
        {
            return Err(CasError::DigestMismatch {
                expected: expected.to_string(),
                actual: actual_digest,
            });
        }

        let key = self.normalize_key(&CasBlobKey {
            digest: actual_digest.clone(),
            is_executable,
        });
        let final_path = Self::blob_path_in(&self.root, self.mode, &key)?;

        let (tmp_path, mut file) = self.create_tmp_file()?;
        let mut tmp_guard = TempFileGuard::new(tmp_path.clone());
        {
            file.write_all(data)?;
            file.flush()?;
        }

        let mode_bits = self.file_mode_bits(key.is_executable);
        crate::platform::set_unix_mode(&tmp_path, mode_bits)?;

        if let Some(parent) = final_path.parent() {
            fs::create_dir_all(parent)?;
        }

        let policy = self.snapshot_protected_policy();
        let mut evicted_digests = Vec::new();
        let commit_res = {
            let mut inner = self.inner.lock().expect("cas mutex poisoned");
            self.commit_temp_file_locked(
                &mut inner,
                &tmp_path,
                &final_path,
                &key,
                data.len() as u64,
                grace,
                pin,
                policy.as_ref(),
                &mut evicted_digests,
            )
            .map(|()| {
                pin.then(|| PinGuard {
                    store: Arc::clone(self),
                    key: key.clone(),
                })
            })
        };
        self.notify_evicted(&evicted_digests);
        let guard = commit_res?;
        tmp_guard.disarm();

        Ok((actual_digest, guard))
    }

    /// Stores an already-verified file into CAS without re-hashing, hardlinking when `src_path`
    /// has a single link (`nlink == 1`) or copying when `nlink > 1` (so `.r` and `.x` keys in
    /// `DigestAndExec` mode never share an inode).
    pub fn put_verified_file(
        &self,
        expected_digest: &str,
        is_executable: bool,
        src_path: &Path,
        grace: Duration,
    ) -> Result<u64, CasError> {
        let (_, _, size_bytes) =
            self.put_verified_file_inner(expected_digest, is_executable, src_path, grace, None)?;
        Ok(size_bytes)
    }

    /// Atomically ingests a verified file at `src_path` into CAS and pins it under a single
    /// mutex acquisition (`pin = true` in `commit_temp_file_locked`), eliminating any eviction
    /// race when `grace == Duration::ZERO` (mirroring `put_bytes_and_pin`).
    pub fn put_verified_file_and_pin(
        self: &Arc<Self>,
        expected_digest: &str,
        is_executable: bool,
        src_path: &Path,
        grace: Duration,
    ) -> Result<(PinGuard, PathBuf, u64), CasError> {
        let (guard, path, size_bytes) = self.put_verified_file_inner(
            expected_digest,
            is_executable,
            src_path,
            grace,
            Some(self),
        )?;
        Ok((
            guard.expect("put_verified_file_inner(pin_store=Some) must return PinGuard"),
            path,
            size_bytes,
        ))
    }

    fn put_verified_file_inner(
        &self,
        expected_digest: &str,
        is_executable: bool,
        src_path: &Path,
        grace: Duration,
        pin_store: Option<&Arc<Self>>,
    ) -> Result<(Option<PinGuard>, PathBuf, u64), CasError> {
        Self::validate_digest(expected_digest)?;
        let key = self.normalize_key(&CasBlobKey::new(
            expected_digest.to_string(),
            is_executable,
        ));
        let final_path = Self::blob_path_in(&self.root, self.mode, &key)?;

        {
            let mut inner = self.inner.lock().expect("cas mutex poisoned");
            if inner.entries.contains_key(&key) && final_path.is_file() {
                let now = Instant::now();
                let seq = inner.alloc_seq();
                if let Some(entry) = inner.entries.get_mut(&key) {
                    entry.grace_until = entry.grace_until.max(now + grace);
                    entry.last_used_seq = seq;
                    if pin_store.is_some() {
                        entry.pin_count += 1;
                    }
                    let size_bytes = entry.size_bytes;
                    let guard = pin_store.map(|store| PinGuard {
                        store: Arc::clone(store),
                        key: key.clone(),
                    });
                    return Ok((guard, final_path, size_bytes));
                }
            }
        }

        let meta = fs::symlink_metadata(src_path)?;
        if !meta.is_file() {
            return Err(CasError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("source path {} is not a regular file", src_path.display()),
            )));
        }
        let size_bytes = meta.len();

        let tmp_path = self
            .root
            .join("tmp")
            .join(format!("put-{}.tmp", Uuid::new_v4()));
        let mut tmp_guard = TempFileGuard::new(tmp_path.clone());

        if crate::platform::file_identity_from_path(src_path)
            .map(|id| id.nlink == 1)
            .unwrap_or(false)
        {
            if fs::hard_link(src_path, &tmp_path).is_err() {
                let _ = fs::remove_file(&tmp_path);
                self.copy_into_tmp_healing(src_path, &tmp_path)?;
            }
        } else {
            self.copy_into_tmp_healing(src_path, &tmp_path)?;
        }

        let mode_bits = self.file_mode_bits(key.is_executable);
        crate::platform::set_unix_mode(&tmp_path, mode_bits)?;

        if let Some(parent) = final_path.parent() {
            fs::create_dir_all(parent)?;
        }

        let pin = pin_store.is_some();
        let policy = self.snapshot_protected_policy();
        let mut evicted_digests = Vec::new();
        let commit_res = {
            let mut inner = self.inner.lock().expect("cas mutex poisoned");
            self.commit_temp_file_locked(
                &mut inner,
                &tmp_path,
                &final_path,
                &key,
                size_bytes,
                grace,
                pin,
                policy.as_ref(),
                &mut evicted_digests,
            )
            .map(|()| {
                pin_store.map(|store| PinGuard {
                    store: Arc::clone(store),
                    key: key.clone(),
                })
            })
        };
        self.notify_evicted(&evicted_digests);
        let guard = commit_res?;
        tmp_guard.disarm();

        Ok((guard, final_path, size_bytes))
    }

    fn create_tmp_file(&self) -> Result<(PathBuf, fs::File), CasError> {
        let tmp_dir = self.root.join("tmp");
        let tmp_path = tmp_dir.join(Uuid::new_v4().to_string());
        let file = match fs::File::create(&tmp_path) {
            Ok(f) => f,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir_all(&tmp_dir)?;
                fs::File::create(&tmp_path)?
            }
            Err(err) => return Err(CasError::Io(err)),
        };
        Ok((tmp_path, file))
    }

    fn copy_into_tmp_healing(&self, src_path: &Path, tmp_path: &Path) -> Result<(), CasError> {
        match fs::copy(src_path, tmp_path) {
            Ok(_) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound && src_path.is_file() => {
                if let Some(parent) = tmp_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::copy(src_path, tmp_path)?;
                Ok(())
            }
            Err(err) => Err(CasError::Io(err)),
        }
    }

    pub fn begin_write(
        self: &Arc<Self>,
        expected_digest: String,
        is_executable: bool,
    ) -> Result<CasWriter, CasError> {
        Self::validate_digest(&expected_digest)?;
        let key = self.normalize_key(&CasBlobKey {
            digest: expected_digest,
            is_executable,
        });
        let (tmp_path, file) = self.create_tmp_file()?;
        Ok(CasWriter {
            store: Arc::clone(self),
            key,
            tmp_path,
            file: Some(file),
            hasher: blake3::Hasher::new(),
            written_bytes: 0,
            committed: false,
        })
    }

    pub fn read_bytes(&self, key: &CasBlobKey) -> Result<Vec<u8>, CasError> {
        let norm = self.normalize_key(key);
        let path = Self::blob_path_in(&self.root, self.mode, &norm)?;

        match fs::read(&path) {
            Ok(bytes) => {
                let mut inner = self.inner.lock().expect("cas mutex poisoned");
                let seq = inner.alloc_seq();
                if let Some(entry) = inner.entries.get_mut(&norm) {
                    entry.last_used_seq = seq;
                }
                Ok(bytes)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let stale_digest = {
                    let mut inner = self.inner.lock().expect("cas mutex poisoned");
                    if !path.is_file()
                        && let Some(removed) = inner.entries.remove(&norm)
                    {
                        inner.total_bytes = inner.total_bytes.saturating_sub(removed.size_bytes);
                        Some(norm.digest.clone())
                    } else {
                        None
                    }
                };
                if let Some(digest) = stale_digest {
                    self.notify_evicted(&[digest]);
                }
                Err(CasError::NotFound(norm.digest))
            }
            Err(e) => Err(CasError::Io(e)),
        }
    }

    pub fn stats(&self) -> CasStats {
        let inner = self.inner.lock().expect("cas mutex poisoned");
        CasStats {
            blob_count: inner.entries.len() as u64,
            total_bytes: inner.total_bytes,
        }
    }

    pub fn evict_if_needed(&self) -> u64 {
        let policy = self.snapshot_protected_policy();
        let evicted = {
            let mut inner = self.inner.lock().expect("cas mutex poisoned");
            self.evict_if_needed_locked(&mut inner, None, policy.as_ref())
        };
        self.notify_evicted(&evicted);
        evicted.len() as u64
    }

    /// Evicts unpinned, past-grace blobs in LRU order until `total_bytes <= target_bytes`
    /// (or no evictable blobs remain). Returns number of evicted blobs.
    pub fn evict_to_bytes(&self, target_bytes: u64) -> u64 {
        self.evict_to_bytes_at(target_bytes, Instant::now())
    }

    /// Evicts unpinned entries whose `grace_until <= now` in LRU order until `total_bytes <= target_bytes`.
    pub fn evict_to_bytes_at(&self, target_bytes: u64, now: Instant) -> u64 {
        let policy = self.snapshot_protected_policy();
        let evicted = {
            let mut inner = self.inner.lock().expect("cas mutex poisoned");
            self.evict_to_bytes_locked(&mut inner, target_bytes, None, now, policy.as_ref())
        };
        self.notify_evicted(&evicted);
        evicted.len() as u64
    }

    fn normalize_key(&self, key: &CasBlobKey) -> CasBlobKey {
        CasBlobKey {
            digest: key.digest.clone(),
            is_executable: match self.mode {
                CasKeyMode::DigestOnly => false,
                CasKeyMode::DigestAndExec => key.is_executable,
            },
        }
    }

    fn file_mode_bits(&self, is_executable: bool) -> u32 {
        match self.mode {
            CasKeyMode::DigestOnly => 0o644,
            CasKeyMode::DigestAndExec => {
                if is_executable {
                    0o555
                } else {
                    0o444
                }
            }
        }
    }

    fn blob_path_in(
        root: &Path,
        mode: CasKeyMode,
        key: &CasBlobKey,
    ) -> Result<PathBuf, CasError> {
        Self::validate_digest(&key.digest)?;
        let ab = &key.digest[0..2];
        let cd = &key.digest[2..4];
        let filename = match mode {
            CasKeyMode::DigestOnly => key.digest.clone(),
            CasKeyMode::DigestAndExec => {
                if key.is_executable {
                    format!("{}.x", key.digest)
                } else {
                    format!("{}.r", key.digest)
                }
            }
        };
        Ok(root.join("blobs").join(ab).join(cd).join(filename))
    }

    fn parse_blob_path(blobs_dir: &Path, mode: CasKeyMode, path: &Path) -> Option<CasBlobKey> {
        let rel = path.strip_prefix(blobs_dir).ok()?;
        let mut components = rel.components();
        let ab = components.next()?.as_os_str().to_str()?;
        let cd = components.next()?.as_os_str().to_str()?;
        let filename = components.next()?.as_os_str().to_str()?;
        if components.next().is_some() {
            return None;
        }

        let (digest, is_executable) = match mode {
            CasKeyMode::DigestOnly => (filename, false),
            CasKeyMode::DigestAndExec => {
                if let Some(d) = filename.strip_suffix(".r") {
                    (d, false)
                } else {
                    (filename.strip_suffix(".x")?, true)
                }
            }
        };

        Self::validate_digest(digest).ok()?;
        if ab != &digest[0..2] || cd != &digest[2..4] {
            return None;
        }

        Some(CasBlobKey {
            digest: digest.to_string(),
            is_executable,
        })
    }

    fn contains_and_touch_locked(
        &self,
        inner: &mut CasIndex,
        key: &CasBlobKey,
    ) -> (bool, Option<String>) {
        let norm = self.normalize_key(key);
        let Ok(path) = Self::blob_path_in(&self.root, self.mode, &norm) else {
            return (false, None);
        };
        if !inner.entries.contains_key(&norm) {
            return (false, None);
        }
        if path.is_file() {
            let seq = inner.alloc_seq();
            if let Some(entry) = inner.entries.get_mut(&norm) {
                entry.last_used_seq = seq;
            }
            (true, None)
        } else {
            let stale = inner.entries.remove(&norm).map(|removed| {
                inner.total_bytes = inner.total_bytes.saturating_sub(removed.size_bytes);
                norm.digest
            });
            (false, stale)
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_temp_file_locked(
        &self,
        inner: &mut CasIndex,
        tmp_path: &Path,
        final_path: &Path,
        key: &CasBlobKey,
        size_bytes: u64,
        grace: Duration,
        pin: bool,
        protected_policy: Option<&(CasProtectedPredicate, u64)>,
        evicted_digests: &mut Vec<String>,
    ) -> Result<(), CasError> {
        let now = Instant::now();
        let mut removed_stale = false;
        if inner.entries.contains_key(key) {
            if final_path.is_file() {
                let _ = fs::remove_file(tmp_path);
                let seq = inner.alloc_seq();
                if let Some(entry) = inner.entries.get_mut(key) {
                    entry.grace_until = entry.grace_until.max(now + grace);
                    entry.last_used_seq = seq;
                    if pin {
                        entry.pin_count += 1;
                    }
                }
                return Ok(());
            } else if let Some(removed) = inner.entries.remove(key) {
                inner.total_bytes = inner.total_bytes.saturating_sub(removed.size_bytes);
                removed_stale = true;
            }
        }

        let rename_res = match fs::rename(tmp_path, final_path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound && tmp_path.is_file() => {
                if let Some(parent) = final_path.parent() {
                    fs::create_dir_all(parent).map_err(CasError::Io)?;
                }
                fs::rename(tmp_path, final_path).map_err(CasError::Io)
            }
            Err(err) => Err(CasError::Io(err)),
        };
        if let Err(err) = rename_res {
            if removed_stale {
                evicted_digests.push(key.digest.clone());
            }
            return Err(err);
        }
        let seq = inner.alloc_seq();
        inner.entries.insert(
            key.clone(),
            CasEntry {
                size_bytes,
                pin_count: usize::from(pin),
                grace_until: now + grace,
                last_used_seq: seq,
            },
        );
        inner.total_bytes = inner.total_bytes.saturating_add(size_bytes);
        evicted_digests.extend(self.evict_if_needed_locked(
            inner,
            Some(key),
            protected_policy,
        ));
        Ok(())
    }

    fn evict_if_needed_locked(
        &self,
        inner: &mut CasIndex,
        skip_key: Option<&CasBlobKey>,
        protected_policy: Option<&(CasProtectedPredicate, u64)>,
    ) -> Vec<String> {
        self.evict_to_bytes_locked(
            inner,
            self.max_bytes,
            skip_key,
            Instant::now(),
            protected_policy,
        )
    }

    fn remove_entry_for_eviction(
        &self,
        inner: &mut CasIndex,
        key: &CasBlobKey,
        size_bytes: u64,
    ) -> bool {
        if inner.entries.remove(key).is_some() {
            inner.total_bytes = inner.total_bytes.saturating_sub(size_bytes);
            if let Ok(path) = Self::blob_path_in(&self.root, self.mode, key) {
                let _ = fs::remove_file(path);
            }
            true
        } else {
            false
        }
    }

    fn evict_to_bytes_locked(
        &self,
        inner: &mut CasIndex,
        target_bytes: u64,
        skip_key: Option<&CasBlobKey>,
        now: Instant,
        protected_policy: Option<&(CasProtectedPredicate, u64)>,
    ) -> Vec<String> {
        if inner.total_bytes <= target_bytes {
            return Vec::new();
        }

        let mut protected_total_bytes = 0u64;
        let mut unprotected: Vec<(u64, CasBlobKey, u64)> = Vec::new();
        let mut protected: Vec<(u64, CasBlobKey, u64)> = Vec::new();

        for (k, entry) in &inner.entries {
            let is_prot = protected_policy.is_some_and(|(pred, _)| pred(&k.digest));
            if is_prot {
                protected_total_bytes = protected_total_bytes.saturating_add(entry.size_bytes);
            }
            if skip_key != Some(k) && entry.pin_count == 0 && entry.grace_until <= now {
                let item = (entry.last_used_seq, k.clone(), entry.size_bytes);
                if is_prot {
                    protected.push(item);
                } else {
                    unprotected.push(item);
                }
            }
        }

        unprotected.sort_by_key(|(seq, _, _)| *seq);
        protected.sort_by_key(|(seq, _, _)| *seq);

        let mut evicted_digests = Vec::new();
        for (_seq, key, size_bytes) in unprotected {
            if inner.total_bytes <= target_bytes {
                break;
            }
            if self.remove_entry_for_eviction(inner, &key, size_bytes) {
                evicted_digests.push(key.digest);
            }
        }

        if inner.total_bytes > target_bytes
            && let Some((_, reserved_bytes)) = protected_policy
        {
            for (_seq, key, size_bytes) in protected {
                if inner.total_bytes <= target_bytes || protected_total_bytes <= *reserved_bytes {
                    break;
                }
                if self.remove_entry_for_eviction(inner, &key, size_bytes) {
                    protected_total_bytes = protected_total_bytes.saturating_sub(size_bytes);
                    evicted_digests.push(key.digest);
                }
            }
        }

        evicted_digests
    }
}

pub const ADAPTIVE_ZSTD_FAST_THRESHOLD_BYTES: u64 = 8 * 1024 * 1024;
pub const ZSTD_MT_THRESHOLD_BYTES: u64 = 100 * 1024 * 1024;
pub const ZSTD_MT_MAX_THREADS: u32 = 16;
pub const ZSTD_MT_GIANT_THRESHOLD_BYTES: u64 = 256 * 1024 * 1024;
pub const ZSTD_MT_GIANT_MAX_THREADS: u32 = 32;
pub const LARGE_IO_BUF_BYTES: usize = 256 * 1024;
pub const ZSTD_LEVEL_DEFAULT: i32 = 3;
pub const ZSTD_LEVEL_FAST: i32 = 1;
pub const MAX_PREFERRED_ZSTD_LEVEL: i32 = 9;
pub const STREAM_ENCODE_MAX_PARALLEL: usize = 4;

/// Returns the number of Zstd multithread worker threads for compressing a blob of
/// `raw_size_bytes`, or `None` for single-threaded compression (blobs `< 100 MiB` or
/// single-core hosts). Uses up to 16 threads for `[100 MiB, 256 MiB)` and up to 32
/// threads for `>= 256 MiB`.
pub fn zstd_mt_threads_for_size(raw_size_bytes: u64) -> Option<u32> {
    if raw_size_bytes < ZSTD_MT_THRESHOLD_BYTES {
        return None;
    }
    let avail = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let max_threads = if raw_size_bytes >= ZSTD_MT_GIANT_THRESHOLD_BYTES {
        ZSTD_MT_GIANT_MAX_THREADS
    } else {
        ZSTD_MT_MAX_THREADS
    };
    let threads = avail.min(max_threads as usize) as u32;
    (threads >= 2).then_some(threads)
}

/// Configures multi-threaded Zstd compression on `encoder` when `raw_size_bytes >= 100 MiB`.
/// Unix-only because `zstd/zstdmt` is enabled under `[target.'cfg(unix)'.dependencies]`
/// (all callers live in Unix-only `s3_cas` and `worker` modules).
#[cfg(unix)]
pub fn configure_zstd_encoder_for_size<W: std::io::Write>(
    encoder: &mut zstd::stream::write::Encoder<'_, W>,
    raw_size_bytes: u64,
) -> std::io::Result<()> {
    if let Some(threads) = zstd_mt_threads_for_size(raw_size_bytes) {
        encoder.multithread(threads)?;
    }
    Ok(())
}

pub fn adaptive_zstd_level(total_size: u64) -> i32 {
    if total_size <= ADAPTIVE_ZSTD_FAST_THRESHOLD_BYTES {
        ZSTD_LEVEL_DEFAULT
    } else {
        ZSTD_LEVEL_FAST
    }
}

/// Resolve the effective zstd compression level for a download stream.
/// `preferred_zstd_level == 0` preserves legacy `adaptive_zstd_level(total_size)`.
/// Non-zero values are clamped to `1..=MAX_PREFERRED_ZSTD_LEVEL`.
pub fn resolve_download_zstd_level(total_size: u64, preferred_zstd_level: u32) -> i32 {
    if preferred_zstd_level == 0 {
        adaptive_zstd_level(total_size)
    } else {
        i32::try_from(preferred_zstd_level)
            .unwrap_or(MAX_PREFERRED_ZSTD_LEVEL)
            .clamp(1, MAX_PREFERRED_ZSTD_LEVEL)
    }
}

pub fn compress_chunk_level(raw: &[u8], level: i32) -> Result<Vec<u8>, CasError> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    zstd::bulk::compress(raw, level).map_err(|e| CasError::Codec(e.to_string()))
}

pub fn compress_chunk(raw: &[u8]) -> Result<Vec<u8>, CasError> {
    compress_chunk_level(raw, ZSTD_LEVEL_DEFAULT)
}

pub fn decompress_chunk(zstd_data: &[u8], raw_len: usize) -> Result<Vec<u8>, CasError> {
    if raw_len > CHUNK_SIZE_BYTES {
        return Err(CasError::Codec(format!(
            "chunk raw_len {raw_len} exceeds CHUNK_SIZE_BYTES ({CHUNK_SIZE_BYTES})"
        )));
    }
    if raw_len == 0 {
        if !zstd_data.is_empty() {
            return Err(CasError::Codec(
                "non-empty zstd_data for 0-byte chunk".to_string(),
            ));
        }
        return Ok(Vec::new());
    }

    let out = zstd::bulk::decompress(zstd_data, raw_len)
        .map_err(|e| CasError::Codec(e.to_string()))?;
    if out.len() != raw_len {
        return Err(CasError::Codec(format!(
            "decompressed length mismatch: expected {raw_len}, got {}",
            out.len()
        )));
    }
    Ok(out)
}

pub fn encode_blob_chunks(digest: &str, data: &[u8]) -> Result<Vec<BlobChunk>, CasError> {
    if data.is_empty() {
        return Ok(vec![BlobChunk {
            digest: digest.to_string(),
            total_size: 0,
            offset: 0,
            zstd_data: Vec::new(),
            raw_len: 0,
            session_id: String::new(),
        }]);
    }

    let total_size = data.len() as u64;
    let level = adaptive_zstd_level(total_size);
    let mut chunks = Vec::with_capacity(data.len().div_ceil(CHUNK_SIZE_BYTES));
    let mut offset = 0u64;
    for (idx, slice) in data.chunks(CHUNK_SIZE_BYTES).enumerate() {
        let compressed = compress_chunk_level(slice, level)?;
        chunks.push(BlobChunk {
            digest: if idx == 0 {
                digest.to_string()
            } else {
                String::new()
            },
            total_size: if idx == 0 { total_size } else { 0 },
            offset,
            zstd_data: compressed,
            raw_len: slice.len() as u32,
            session_id: String::new(),
        });
        offset += slice.len() as u64;
    }
    Ok(chunks)
}

pub const INLINE_ZSTD_THRESHOLD_BYTES: usize = 1024;

pub fn encode_inline_blob(digest: String, raw: Vec<u8>) -> InlineBlob {
    if raw.len() >= INLINE_ZSTD_THRESHOLD_BYTES
        && let Ok(compressed) = zstd::bulk::compress(&raw, ZSTD_LEVEL_DEFAULT)
        && compressed.len() < raw.len()
    {
        return InlineBlob {
            digest,
            data: compressed,
            is_zstd: true,
            raw_len: raw.len() as u64,
        };
    }
    InlineBlob {
        digest,
        data: raw,
        is_zstd: false,
        raw_len: 0,
    }
}

/// Streams a file in 64 KiB chunks (retrying `std::io::ErrorKind::Interrupted`) into a BLAKE3
/// hasher, returning `(hex_digest, size_bytes)`.
pub fn hash_file_streaming(path: &Path) -> Result<(String, u64), CasError> {
    let mut file = fs::File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total_bytes = 0u64;
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
                total_bytes = total_bytes.saturating_add(n as u64);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(CasError::Io(e)),
        }
    }
    Ok((hasher.finalize().to_hex().to_string(), total_bytes))
}

/// Spawns a bounded-parallel streaming file-chunk encoder (`<= STREAM_ENCODE_MAX_PARALLEL`
/// concurrent `pread` + adaptive-zstd blocking tasks) sending ordered `BlobChunk`s to `tx`.
///
/// If `keep_alive` is provided (e.g. a coordinator `CasStore` `PinGuard`), it is explicitly
/// dropped BEFORE sending any terminal `Err` and BEFORE dropping `tx` on every exit path so
/// callers observing `Err` or stream EOF never race pin release.
pub fn spawn_stream_encode_file_chunks(
    digest: String,
    path: PathBuf,
    expected_size: u64,
    session_id: String,
    keep_alive: Option<PinGuard>,
    tx: tokio::sync::mpsc::Sender<Result<BlobChunk, CasError>>,
) -> tokio::task::JoinHandle<()> {
    spawn_stream_encode_file_chunks_with_level(
        digest,
        path,
        expected_size,
        session_id,
        keep_alive,
        None,
        tx,
    )
}

/// Spawns a bounded-parallel streaming file-chunk encoder (`<= STREAM_ENCODE_MAX_PARALLEL`
/// concurrent `pread` + zstd blocking tasks) sending ordered `BlobChunk`s to `tx`.
///
/// When `zstd_level` is `None`, falls back to `adaptive_zstd_level(expected_size)`.
/// If `keep_alive` is provided (e.g. a coordinator `CasStore` `PinGuard`), it is explicitly
/// dropped BEFORE sending any terminal `Err` and BEFORE dropping `tx` on every exit path so
/// callers observing `Err` or stream EOF never race pin release.
pub fn spawn_stream_encode_file_chunks_with_level(
    digest: String,
    path: PathBuf,
    expected_size: u64,
    session_id: String,
    keep_alive: Option<PinGuard>,
    zstd_level: Option<i32>,
    tx: tokio::sync::mpsc::Sender<Result<BlobChunk, CasError>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let open_path = path.clone();
        let open_res = tokio::task::spawn_blocking(move || -> Result<(fs::File, u64), CasError> {
            let file = fs::File::open(&open_path)?;
            let meta = file.metadata()?;
            Ok((file, meta.len()))
        })
        .await;

        let file = match open_res {
            Ok(Ok((file, actual_size))) => {
                if actual_size != expected_size {
                    let err = CasError::Codec(format!(
                        "file size mismatch for {}: expected {expected_size}, got {actual_size}",
                        path.display()
                    ));
                    drop(file);
                    drop(keep_alive);
                    let _ = tx.send(Err(err)).await;
                    drop(tx);
                    return;
                }
                file
            }
            Ok(Err(err)) => {
                drop(keep_alive);
                let _ = tx.send(Err(err)).await;
                drop(tx);
                return;
            }
            Err(e) => {
                let err = CasError::Codec(format!("file open task failed: {e}"));
                drop(keep_alive);
                let _ = tx.send(Err(err)).await;
                drop(tx);
                return;
            }
        };

        if expected_size == 0 {
            let _ = tx
                .send(Ok(BlobChunk {
                    digest,
                    total_size: 0,
                    offset: 0,
                    zstd_data: Vec::new(),
                    raw_len: 0,
                    session_id,
                }))
                .await;
            drop(file);
            drop(keep_alive);
            drop(tx);
            return;
        }

        let file = Arc::new(file);
        let level = zstd_level.unwrap_or_else(|| adaptive_zstd_level(expected_size));
        let parallelism = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2)
            .clamp(1, STREAM_ENCODE_MAX_PARALLEL);

        let mut in_flight: VecDeque<tokio::task::JoinHandle<Result<BlobChunk, CasError>>> =
            VecDeque::with_capacity(parallelism);
        let mut next_offset: u64 = 0;
        let mut next_chunk_idx: usize = 0;
        let mut first_digest = Some(digest);
        let mut first_session_id = Some(session_id);

        loop {
            while in_flight.len() < parallelism && next_offset < expected_size {
                let offset = next_offset;
                let chunk_idx = next_chunk_idx;
                let chunk_len = (expected_size - offset).min(CHUNK_SIZE_BYTES as u64) as usize;
                next_offset += chunk_len as u64;
                next_chunk_idx += 1;

                let file_c = Arc::clone(&file);
                let chunk_digest = if chunk_idx == 0 {
                    first_digest.take().unwrap_or_default()
                } else {
                    String::new()
                };
                let chunk_total_size = if chunk_idx == 0 { expected_size } else { 0 };
                let chunk_session_id = if chunk_idx == 0 {
                    first_session_id.take().unwrap_or_default()
                } else {
                    String::new()
                };

                let handle = tokio::task::spawn_blocking(move || -> Result<BlobChunk, CasError> {
                    let mut raw = vec![0u8; chunk_len];
                    crate::platform::file_read_exact_at(&file_c, &mut raw, offset)?;
                    let zstd_data = compress_chunk_level(&raw, level)?;
                    drop(raw);
                    Ok(BlobChunk {
                        digest: chunk_digest,
                        total_size: chunk_total_size,
                        offset,
                        zstd_data,
                        raw_len: chunk_len as u32,
                        session_id: chunk_session_id,
                    })
                });
                in_flight.push_back(handle);
            }

            let Some(handle) = in_flight.pop_front() else {
                break;
            };

            match handle.await {
                Ok(Ok(chunk)) => {
                    if tx.send(Ok(chunk)).await.is_err() {
                        for h in &in_flight {
                            h.abort();
                        }
                        break;
                    }
                }
                Ok(Err(err)) => {
                    for h in &in_flight {
                        h.abort();
                    }
                    drop(in_flight);
                    drop(file);
                    drop(keep_alive);
                    let _ = tx.send(Err(err)).await;
                    drop(tx);
                    return;
                }
                Err(join_err) => {
                    for h in &in_flight {
                        h.abort();
                    }
                    drop(in_flight);
                    drop(file);
                    drop(keep_alive);
                    let _ = tx
                        .send(Err(CasError::Codec(format!(
                            "chunk encode task failed: {join_err}"
                        ))))
                        .await;
                    drop(tx);
                    return;
                }
            }
        }

        drop(in_flight);
        drop(file);
        drop(keep_alive);
        drop(tx);
    })
}

pub fn inline_blob_from_hot_chunks(
    digest: &str,
    expected_size: u64,
    chunks: &[BlobChunk],
) -> Option<InlineBlob> {
    if chunks.len() != 1 {
        return None;
    }
    let c = &chunks[0];
    if c.digest != digest
        || c.offset != 0
        || c.total_size != expected_size
        || c.raw_len as u64 != expected_size
    {
        return None;
    }
    if expected_size == 0 {
        if !c.zstd_data.is_empty() {
            return None;
        }
        return Some(InlineBlob {
            digest: digest.to_string(),
            data: Vec::new(),
            is_zstd: false,
            raw_len: 0,
        });
    }
    if c.zstd_data.is_empty() || c.zstd_data.len() as u64 > expected_size {
        return None;
    }
    Some(InlineBlob {
        digest: digest.to_string(),
        data: c.zstd_data.clone(),
        is_zstd: true,
        raw_len: expected_size,
    })
}

pub fn hot_chunks_from_inline_blob(blob: &InlineBlob) -> Option<Arc<Vec<BlobChunk>>> {
    if !blob.is_zstd
        || blob.raw_len == 0
        || blob.raw_len > CHUNK_SIZE_BYTES as u64
        || blob.data.is_empty()
    {
        return None;
    }
    Some(Arc::new(vec![BlobChunk {
        digest: blob.digest.clone(),
        total_size: blob.raw_len,
        offset: 0,
        zstd_data: blob.data.clone(),
        raw_len: blob.raw_len as u32,
        session_id: String::new(),
    }]))
}

pub fn decode_inline_blob(
    blob: InlineBlob,
    max_raw_bytes: usize,
) -> Result<(String, Vec<u8>), CasError> {
    CasStore::validate_digest(&blob.digest)?;
    let raw = if blob.is_zstd {
        if blob.raw_len > max_raw_bytes as u64 {
            return Err(CasError::ChunkTooLarge {
                actual: blob.raw_len,
                max: max_raw_bytes,
            });
        }
        let raw_len = usize::try_from(blob.raw_len).map_err(|_| CasError::ChunkTooLarge {
            actual: blob.raw_len,
            max: max_raw_bytes,
        })?;
        let max_wire = if raw_len == 0 {
            0
        } else {
            raw_len.saturating_add(raw_len >> 8).saturating_add(128)
        };
        if blob.data.len() > max_wire {
            return Err(CasError::ChunkTooLarge {
                actual: blob.data.len() as u64,
                max: max_wire,
            });
        }
        decompress_chunk(&blob.data, raw_len)?
    } else {
        if blob.data.len() > max_raw_bytes {
            return Err(CasError::ChunkTooLarge {
                actual: blob.data.len() as u64,
                max: max_raw_bytes,
            });
        }
        blob.data
    };
    let actual = blake3::hash(&raw).to_hex().to_string();
    if actual != blob.digest {
        return Err(CasError::DigestMismatch {
            expected: blob.digest,
            actual,
        });
    }
    Ok((blob.digest, raw))
}

/// Decodes and verifies a batch of `InlineBlob`s under strict cardinality,
/// per-blob, cumulative decoded byte, and uniqueness bounds. Checks digest
/// validity and rejects duplicates *before* decompressing to prevent CPU
/// amplification, and verifies every blob before returning so callers can
/// perform atomic CAS writes without partial persistence on failure.
pub fn decode_inline_blobs_bounded(
    blobs: Vec<InlineBlob>,
    max_count: usize,
    max_file_bytes: usize,
    max_total_bytes: usize,
) -> anyhow::Result<Vec<(String, Vec<u8>)>> {
    anyhow::ensure!(
        blobs.len() <= max_count,
        "inline blob count {} exceeds limit ({max_count})",
        blobs.len()
    );
    let mut seen: std::collections::HashSet<String> =
        std::collections::HashSet::with_capacity(blobs.len());
    let mut out = Vec::with_capacity(blobs.len());
    let mut total_decoded: usize = 0;

    for blob in blobs {
        CasStore::validate_digest(&blob.digest)?;
        anyhow::ensure!(
            seen.insert(blob.digest.clone()),
            "duplicate inline blob digest {}",
            blob.digest
        );
        let remaining = max_total_bytes.saturating_sub(total_decoded);
        let per_blob_cap = max_file_bytes.min(remaining);
        let (digest, raw) = decode_inline_blob(blob, per_blob_cap)?;
        total_decoded += raw.len();
        out.push((digest, raw));
    }
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HotCacheStats {
    pub hits: u64,
    pub misses: u64,
    pub entries: usize,
    pub total_bytes: u64,
}

#[derive(Debug)]
struct HotEntry {
    chunks: Arc<Vec<BlobChunk>>,
    bytes: u64,
    last_used: u64,
    zstd_level: i32,
}

#[derive(Debug, Default)]
struct HotCacheInner {
    entries: HashMap<String, HotEntry>,
    lru: BTreeSet<(u64, String)>,
    total_bytes: u64,
    next_seq: u64,
    hits: u64,
    misses: u64,
}

impl HotCacheInner {
    fn alloc_seq(&mut self) -> u64 {
        self.next_seq += 1;
        self.next_seq
    }
}

#[derive(Debug)]
pub struct HotChunkCache {
    max_bytes: u64,
    inner: Mutex<HotCacheInner>,
}

impl HotChunkCache {
    pub fn new(max_bytes: u64) -> Arc<Self> {
        Arc::new(Self {
            max_bytes,
            inner: Mutex::new(HotCacheInner::default()),
        })
    }

    pub fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    pub fn get(&self, digest: &str) -> Option<Arc<Vec<BlobChunk>>> {
        self.get_with_min_level(digest, 0)
    }

    pub fn get_with_min_level(
        &self,
        digest: &str,
        min_zstd_level: i32,
    ) -> Option<Arc<Vec<BlobChunk>>> {
        let mut inner = self.inner.lock().expect("hot cache mutex poisoned");
        let Some(old_seq) = inner
            .entries
            .get(digest)
            .filter(|e| e.zstd_level >= min_zstd_level)
            .map(|e| e.last_used)
        else {
            inner.misses += 1;
            return None;
        };
        let new_seq = inner.alloc_seq();
        inner.lru.remove(&(old_seq, digest.to_string()));
        inner.lru.insert((new_seq, digest.to_string()));
        let chunks = {
            let entry = inner.entries.get_mut(digest).expect("checked above");
            entry.last_used = new_seq;
            Arc::clone(&entry.chunks)
        };
        inner.hits += 1;
        Some(chunks)
    }

    pub fn insert(&self, digest: String, chunks: Arc<Vec<BlobChunk>>) {
        self.insert_with_level(digest, chunks, ZSTD_LEVEL_DEFAULT);
    }

    pub fn insert_with_level(&self, digest: String, chunks: Arc<Vec<BlobChunk>>, zstd_level: i32) {
        let entry_bytes = chunks
            .iter()
            .map(|c| c.zstd_data.len() as u64)
            .sum::<u64>()
            .max(64);
        if self.max_bytes == 0 || entry_bytes > self.max_bytes / 4 {
            return;
        }

        let mut inner = self.inner.lock().expect("hot cache mutex poisoned");
        if let Some(old_level) = inner.entries.get(&digest).map(|e| e.zstd_level)
            && old_level > zstd_level
        {
            return;
        }
        if let Some(old_entry) = inner.entries.remove(&digest) {
            inner.lru.remove(&(old_entry.last_used, digest.clone()));
            inner.total_bytes = inner.total_bytes.saturating_sub(old_entry.bytes);
        }

        let seq = inner.alloc_seq();
        inner.lru.insert((seq, digest.clone()));
        inner.entries.insert(
            digest,
            HotEntry {
                chunks,
                bytes: entry_bytes,
                last_used: seq,
                zstd_level,
            },
        );
        inner.total_bytes = inner.total_bytes.saturating_add(entry_bytes);

        while inner.total_bytes > self.max_bytes {
            let Some(oldest) = inner.lru.pop_first() else {
                break;
            };
            if let Some(removed) = inner.entries.remove(&oldest.1) {
                inner.total_bytes = inner.total_bytes.saturating_sub(removed.bytes);
            }
        }
    }

    pub fn remove(&self, digest: &str) -> bool {
        let mut inner = self.inner.lock().expect("hot cache mutex poisoned");
        let Some(removed) = inner.entries.remove(digest) else {
            return false;
        };
        inner.lru.remove(&(removed.last_used, digest.to_string()));
        inner.total_bytes = inner.total_bytes.saturating_sub(removed.bytes);
        true
    }

    pub fn stats(&self) -> HotCacheStats {
        let inner = self.inner.lock().expect("hot cache mutex poisoned");
        HotCacheStats {
            hits: inner.hits,
            misses: inner.misses,
            entries: inner.entries.len(),
            total_bytes: inner.total_bytes,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
    use tempfile::TempDir;

    use crate::proto::EMPTY_BLAKE3_HEX;

    fn dir_is_empty(path: &Path) -> bool {
        fs::read_dir(path)
            .map(|mut it| it.next().is_none())
            .unwrap_or(false)
    }

    #[test]
    fn cas_put_get_and_digest_verification() {
        let dir = TempDir::new().unwrap();
        let store = CasStore::open(dir.path().to_path_buf(), CasKeyMode::DigestOnly, 1024 * 1024)
            .unwrap();

        let data = b"hello shardc cas";
        let expected = blake3::hash(data).to_hex().to_string();
        let digest = store
            .put_bytes(Some(&expected), false, data, Duration::from_secs(10))
            .unwrap();
        assert_eq!(digest, expected);

        let key = CasBlobKey::new(digest.clone(), false);
        assert!(store.contains_and_touch(&key));
        assert_eq!(store.read_bytes(&key).unwrap(), data);
        assert_eq!(
            store.stats(),
            CasStats {
                blob_count: 1,
                total_bytes: data.len() as u64,
            }
        );

        let bad_data = b"corrupted payload";
        let wrong_expected = "0".repeat(64);
        let err = store
            .put_bytes(Some(&wrong_expected), false, bad_data, Duration::ZERO)
            .unwrap_err();
        assert!(matches!(err, CasError::DigestMismatch { .. }));

        let bad_digest = blake3::hash(bad_data).to_hex().to_string();
        let bad_key = CasBlobKey::new(bad_digest, false);
        assert!(!store.contains_and_touch(&bad_key));
        assert!(!store.blob_path(&bad_key).unwrap().exists());
        assert!(dir_is_empty(&dir.path().join("tmp")));
    }

    #[test]
    fn cas_duplicate_put_preserves_pins_and_total_bytes() {
        let dir = TempDir::new().unwrap();
        let store = CasStore::open(dir.path().to_path_buf(), CasKeyMode::DigestOnly, 1024 * 1024)
            .unwrap();

        let data = b"duplicate blob payload";
        let digest = store
            .put_bytes(None, false, data, Duration::ZERO)
            .unwrap();
        let key = CasBlobKey::new(digest.clone(), false);
        let _pin = store.pin(&key, Duration::from_secs(60)).unwrap();

        let digest2 = store
            .put_bytes(Some(&digest), false, data, Duration::ZERO)
            .unwrap();
        assert_eq!(digest2, digest);
        assert_eq!(
            store.stats(),
            CasStats {
                blob_count: 1,
                total_bytes: data.len() as u64,
            }
        );

        {
            let inner = store.inner.lock().unwrap();
            assert_eq!(inner.entries.get(&key).unwrap().pin_count, 1);
        }
    }

    #[test]
    fn cas_empty_blob_roundtrip() {
        let dir = TempDir::new().unwrap();
        let store = CasStore::open(dir.path().to_path_buf(), CasKeyMode::DigestOnly, 1024).unwrap();

        let digest = store
            .put_bytes(Some(EMPTY_BLAKE3_HEX), false, b"", Duration::from_secs(10))
            .unwrap();
        assert_eq!(digest, EMPTY_BLAKE3_HEX);
        assert_eq!(
            store.read_bytes(&CasBlobKey::new(digest.clone(), false)).unwrap(),
            b""
        );

        let chunks = encode_blob_chunks(&digest, b"").unwrap();
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].digest, EMPTY_BLAKE3_HEX);
        assert_eq!(chunks[0].total_size, 0);
        assert_eq!(chunks[0].offset, 0);
        assert_eq!(chunks[0].raw_len, 0);
        assert!(chunks[0].zstd_data.is_empty());

        let decoded = decompress_chunk(&chunks[0].zstd_data, chunks[0].raw_len as usize).unwrap();
        assert!(decoded.is_empty());
    }

    #[test]
    fn cas_streaming_writer_atomic_and_drop_cleanup() {
        let dir = TempDir::new().unwrap();
        let store = CasStore::open(dir.path().to_path_buf(), CasKeyMode::DigestOnly, 1024 * 1024)
            .unwrap();

        let part1 = vec![b'a'; 4096];
        let part2 = vec![b'b'; 8192];
        let mut full = Vec::with_capacity(part1.len() + part2.len());
        full.extend_from_slice(&part1);
        full.extend_from_slice(&part2);
        let digest = blake3::hash(&full).to_hex().to_string();

        // Dropped uncommitted writer cleans up temp file.
        {
            let mut uncommitted = store.begin_write(digest.clone(), false).unwrap();
            uncommitted.write_chunk(&part1).unwrap();
            assert!(!dir_is_empty(&dir.path().join("tmp")));
        }
        assert!(dir_is_empty(&dir.path().join("tmp")));
        assert!(!store.contains_and_touch(&CasBlobKey::new(digest.clone(), false)));

        // Committed writer atomically publishes the blob.
        let mut writer = store.begin_write(digest.clone(), false).unwrap();
        writer.write_chunk(&part1).unwrap();
        writer.write_chunk(&part2).unwrap();
        let written = writer.commit(Duration::from_secs(10)).unwrap();
        assert_eq!(written, full.len() as u64);
        assert!(dir_is_empty(&dir.path().join("tmp")));
        assert_eq!(
            store.read_bytes(&CasBlobKey::new(digest, false)).unwrap(),
            full
        );
    }

    #[test]
    fn cas_digest_and_exec_separate_inodes() {
        let dir = TempDir::new().unwrap();
        let store = CasStore::open(
            dir.path().to_path_buf(),
            CasKeyMode::DigestAndExec,
            1024 * 1024,
        )
        .unwrap();

        let data = b"#!/bin/sh\necho hi\n";
        let d1 = store
            .put_bytes(None, false, data, Duration::from_secs(10))
            .unwrap();
        let d2 = store
            .put_bytes(None, true, data, Duration::from_secs(10))
            .unwrap();
        assert_eq!(d1, d2);

        let key_r = CasBlobKey::new(d1.clone(), false);
        let key_x = CasBlobKey::new(d1, true);
        let path_r = store.blob_path(&key_r).unwrap();
        let path_x = store.blob_path(&key_x).unwrap();
        assert_ne!(path_r, path_x);

        #[cfg(unix)]
        {
            let meta_r = fs::metadata(&path_r).unwrap();
            let meta_x = fs::metadata(&path_x).unwrap();
            assert_ne!(meta_r.ino(), meta_x.ino());
            assert_eq!(meta_r.mode() & 0o777, 0o444);
            assert_eq!(meta_x.mode() & 0o777, 0o555);
        }
        assert_eq!(
            store.stats(),
            CasStats {
                blob_count: 2,
                total_bytes: (data.len() * 2) as u64,
            }
        );
    }

    #[test]
    fn cas_lru_eviction_respects_pins_and_grace() {
        let dir = TempDir::new().unwrap();
        let store = CasStore::open(dir.path().to_path_buf(), CasKeyMode::DigestOnly, 100).unwrap();

        let a = vec![1u8; 40];
        let b = vec![2u8; 40];
        let c = vec![3u8; 40];
        let d = vec![4u8; 40];

        let da = store.put_bytes(None, false, &a, Duration::ZERO).unwrap();
        let db = store.put_bytes(None, false, &b, Duration::ZERO).unwrap();
        let ka = CasBlobKey::new(da, false);
        let kb = CasBlobKey::new(db, false);

        // Pin B; A remains unpinned and oldest.
        let pin_b = store.pin(&kb, Duration::ZERO).unwrap();

        // Put C with a 60s grace period; total reaches 120 > 100, so A is evicted.
        let dc = store
            .put_bytes(None, false, &c, Duration::from_secs(60))
            .unwrap();
        let kc = CasBlobKey::new(dc, false);
        assert!(!store.contains_and_touch(&ka));
        assert!(store.contains_and_touch(&kb));
        assert!(store.contains_and_touch(&kc));
        assert_eq!(store.stats().total_bytes, 80);

        // Put D (40 bytes) with short grace: total reaches 120 > 100.
        // B is pinned, C has 60s grace, D is the just-committed blob (skipped).
        let dd = store
            .put_bytes(None, false, &d, Duration::from_millis(25))
            .unwrap();
        let kd = CasBlobKey::new(dd, false);
        assert!(store.contains_and_touch(&kb));
        assert!(store.contains_and_touch(&kc));
        assert!(store.contains_and_touch(&kd));
        assert_eq!(store.stats().total_bytes, 120);

        // Even after dropping pin_b, B is evicted first (oldest seq), bringing total to 80 <= 100.
        // First test grace protection while pinned: evict_if_needed() cannot evict B yet.
        assert_eq!(store.evict_if_needed(), 0);

        drop(pin_b);
        assert_eq!(store.evict_if_needed(), 1);
        assert!(!store.contains_and_touch(&kb));
        assert!(store.contains_and_touch(&kc));
        assert!(store.contains_and_touch(&kd));
        assert_eq!(store.stats().total_bytes, 80);

        // Verify grace expiration allows eviction of D when another blob exceeds max_bytes.
        std::thread::sleep(Duration::from_millis(35));
        let e = vec![5u8; 40];
        let de = store.put_bytes(None, false, &e, Duration::ZERO).unwrap();
        let ke = CasBlobKey::new(de, false);
        assert!(!store.contains_and_touch(&kd));
        assert!(store.contains_and_touch(&kc));
        assert!(store.contains_and_touch(&ke));
        assert_eq!(store.stats().total_bytes, 80);
    }

    #[test]
    fn cas_startup_scan_rebuilds_index() {
        let dir = TempDir::new().unwrap();
        let store = CasStore::open(
            dir.path().to_path_buf(),
            CasKeyMode::DigestAndExec,
            1024 * 1024,
        )
        .unwrap();

        let data_r = b"regular file content";
        let data_x = b"exec file content";
        let dr = store
            .put_bytes(None, false, data_r, Duration::from_secs(10))
            .unwrap();
        let dx = store
            .put_bytes(None, true, data_x, Duration::from_secs(10))
            .unwrap();
        let expected_stats = store.stats();
        drop(store);

        // Leave a stale file in tmp/ to ensure startup cleans it.
        fs::write(dir.path().join("tmp").join("stale-temp"), b"junk").unwrap();

        let reopened = CasStore::open(
            dir.path().to_path_buf(),
            CasKeyMode::DigestAndExec,
            1024 * 1024,
        )
        .unwrap();
        assert!(dir_is_empty(&dir.path().join("tmp")));
        assert_eq!(reopened.stats(), expected_stats);

        let kr = CasBlobKey::new(dr, false);
        let kx = CasBlobKey::new(dx, true);
        assert_eq!(reopened.read_bytes(&kr).unwrap(), data_r);
        assert_eq!(reopened.read_bytes(&kx).unwrap(), data_x);
        assert!(reopened.find_missing(&[kr, kx]).is_empty());
    }

    #[test]
    fn cas_read_missing_returns_not_found() {
        let dir = TempDir::new().unwrap();
        let store = CasStore::open(dir.path().to_path_buf(), CasKeyMode::DigestOnly, 1024).unwrap();

        let missing_key = CasBlobKey::new("a".repeat(64), false);
        let err = store.read_bytes(&missing_key).unwrap_err();
        assert!(matches!(err, CasError::NotFound(_)));
    }

    #[test]
    fn cas_decompress_rejects_oversized_and_malformed() {
        let err_oversized = decompress_chunk(b"123", CHUNK_SIZE_BYTES + 1).unwrap_err();
        assert!(matches!(err_oversized, CasError::Codec(_)));

        let err_nonempty_zero = decompress_chunk(b"123", 0).unwrap_err();
        assert!(matches!(err_nonempty_zero, CasError::Codec(_)));

        let err_corrupt = decompress_chunk(b"not-valid-zstd-frame", 16).unwrap_err();
        assert!(matches!(err_corrupt, CasError::Codec(_)));
    }

    #[test]
    fn cas_zstd_chunk_roundtrip_multi_mib() {
        let total_len = 2 * 1024 * 1024 + 512 * 1024;
        let payload: Vec<u8> = (0..total_len).map(|i| ((i * 31 + 7) % 251) as u8).collect();
        let digest = blake3::hash(&payload).to_hex().to_string();

        let chunks = encode_blob_chunks(&digest, &payload).unwrap();
        assert_eq!(chunks.len(), 3);
        assert_eq!(chunks[0].digest, digest);
        assert_eq!(chunks[0].total_size, total_len as u64);
        assert_eq!(chunks[0].offset, 0);
        assert_eq!(chunks[0].raw_len as usize, CHUNK_SIZE_BYTES);
        assert!(chunks[1].digest.is_empty());
        assert_eq!(chunks[1].total_size, 0);
        assert_eq!(chunks[1].offset as usize, CHUNK_SIZE_BYTES);
        assert_eq!(chunks[1].raw_len as usize, CHUNK_SIZE_BYTES);
        assert_eq!(chunks[2].offset as usize, 2 * CHUNK_SIZE_BYTES);
        assert_eq!(chunks[2].raw_len as usize, 512 * 1024);

        let mut reconstructed = Vec::with_capacity(total_len);
        for chunk in &chunks {
            let raw = decompress_chunk(&chunk.zstd_data, chunk.raw_len as usize).unwrap();
            reconstructed.extend_from_slice(&raw);
        }
        assert_eq!(reconstructed, payload);
    }

    #[test]
    fn hot_chunk_cache_lru_eviction_and_size_cap() {
        let make_chunks = |digest: &str, len: usize| -> Arc<Vec<BlobChunk>> {
            Arc::new(vec![BlobChunk {
                digest: digest.to_string(),
                total_size: len as u64,
                offset: 0,
                zstd_data: vec![0xAAu8; len],
                raw_len: len as u32,
                session_id: String::new(),
            }])
        };

        // Disabled cache (max_bytes == 0) rejects all inserts.
        let disabled = HotChunkCache::new(0);
        disabled.insert("d0".to_string(), make_chunks("d0", 64));
        assert!(disabled.get("d0").is_none());
        assert_eq!(
            disabled.stats(),
            HotCacheStats {
                hits: 0,
                misses: 1,
                entries: 0,
                total_bytes: 0,
            }
        );

        // max_bytes = 400 -> max single entry = 100.
        let cache = HotChunkCache::new(400);
        assert_eq!(cache.max_bytes(), 400);

        // Entry > max_bytes / 4 is rejected.
        cache.insert("too_big".to_string(), make_chunks("too_big", 101));
        assert!(cache.get("too_big").is_none());
        assert_eq!(cache.stats().entries, 0);

        // Insert 4 entries of 100 bytes each (total 400).
        for i in 0..4 {
            let d = format!("k{i}");
            cache.insert(d.clone(), make_chunks(&d, 100));
        }
        assert_eq!(cache.stats().entries, 4);
        assert_eq!(cache.stats().total_bytes, 400);

        // Touch k0 so k1 becomes the LRU.
        assert!(cache.get("k0").is_some());

        // Insert k4 (100 bytes) -> evicts k1 (oldest).
        cache.insert("k4".to_string(), make_chunks("k4", 100));
        assert!(cache.get("k1").is_none());
        assert!(cache.get("k0").is_some());
        assert!(cache.get("k4").is_some());
        assert_eq!(cache.stats().entries, 4);
        assert_eq!(cache.stats().total_bytes, 400);

        // Duplicate digest overwrite updates size without byte leak or orphan LRU key.
        cache.insert("k0".to_string(), make_chunks("k0", 80));
        assert_eq!(cache.stats().entries, 4);
        assert_eq!(cache.stats().total_bytes, 380);
        assert_eq!(cache.get("k0").unwrap()[0].zstd_data.len(), 80);

        // remove deletes entry and subtracts bytes.
        assert!(cache.remove("k0"));
        assert!(!cache.remove("k0"));
        assert!(cache.get("k0").is_none());
        assert_eq!(cache.stats().entries, 3);
        assert_eq!(cache.stats().total_bytes, 300);
    }

    #[test]
    fn resolve_download_zstd_level_defaults_and_clamps() {
        assert_eq!(
            resolve_download_zstd_level(1024, 0),
            adaptive_zstd_level(1024)
        );
        assert_eq!(
            resolve_download_zstd_level(ADAPTIVE_ZSTD_FAST_THRESHOLD_BYTES + 1, 0),
            adaptive_zstd_level(ADAPTIVE_ZSTD_FAST_THRESHOLD_BYTES + 1)
        );
        assert_eq!(resolve_download_zstd_level(1024, 5), 5);
        assert_eq!(
            resolve_download_zstd_level(1024, 99),
            MAX_PREFERRED_ZSTD_LEVEL
        );
        assert_eq!(
            resolve_download_zstd_level(1024, u32::MAX),
            MAX_PREFERRED_ZSTD_LEVEL
        );
    }

    #[test]
    fn hot_chunk_cache_min_level_hit_miss_and_no_downgrade() {
        let make_chunks = |digest: &str, payload: u8| {
            Arc::new(vec![BlobChunk {
                digest: digest.to_string(),
                total_size: 80,
                offset: 0,
                zstd_data: vec![payload; 80],
                raw_len: 80,
                session_id: String::new(),
            }])
        };

        let cache = HotChunkCache::new(1024);
        cache.insert_with_level("d1".to_string(), make_chunks("d1", 1), 1);

        assert!(cache.get_with_min_level("d1", 1).is_some());
        assert!(cache.get_with_min_level("d1", 5).is_none());
        let stats_after_miss = cache.stats();
        assert_eq!(stats_after_miss.hits, 1);
        assert_eq!(stats_after_miss.misses, 1);

        // Upgrade level 1 -> level 5.
        cache.insert_with_level("d1".to_string(), make_chunks("d1", 5), 5);
        let got5 = cache.get_with_min_level("d1", 5).expect("level 5 hit");
        assert_eq!(got5[0].zstd_data[0], 5);
        assert!(cache.get_with_min_level("d1", 1).is_some());

        // Subsequent insert at lower level 1 must NOT downgrade the level-5 entry.
        cache.insert_with_level("d1".to_string(), make_chunks("d1", 9), 1);
        let still5 = cache.get_with_min_level("d1", 5).expect("still level 5");
        assert_eq!(still5[0].zstd_data[0], 5);
    }

    #[test]
    fn inline_blob_below_threshold_stays_raw() {
        let raw = vec![b'a'; INLINE_ZSTD_THRESHOLD_BYTES - 1];
        let digest = blake3::hash(&raw).to_hex().to_string();
        let blob = encode_inline_blob(digest.clone(), raw.clone());
        assert!(!blob.is_zstd);
        assert_eq!(blob.raw_len, 0);
        assert_eq!(blob.data, raw);

        let (decoded_digest, decoded_raw) = decode_inline_blob(blob, 4096).unwrap();
        assert_eq!(decoded_digest, digest);
        assert_eq!(decoded_raw, raw);
    }

    #[test]
    fn inline_blob_compressible_above_threshold_uses_zstd() {
        let raw = vec![b'z'; 4096];
        let digest = blake3::hash(&raw).to_hex().to_string();
        let blob = encode_inline_blob(digest.clone(), raw.clone());
        assert!(blob.is_zstd);
        assert_eq!(blob.raw_len, raw.len() as u64);
        assert!(blob.data.len() < raw.len());

        let (decoded_digest, decoded_raw) = decode_inline_blob(blob, 4096).unwrap();
        assert_eq!(decoded_digest, digest);
        assert_eq!(decoded_raw, raw);
    }

    #[test]
    fn inline_blob_incompressible_data_falls_back_to_raw() {
        let mut raw = vec![0u8; 2048];
        blake3::Hasher::new()
            .update(b"incompressible-inline-blob-seed")
            .finalize_xof()
            .fill(&mut raw);
        let digest = blake3::hash(&raw).to_hex().to_string();
        let blob = encode_inline_blob(digest.clone(), raw.clone());
        assert!(!blob.is_zstd);
        assert_eq!(blob.raw_len, 0);
        assert_eq!(blob.data, raw);

        let (decoded_digest, decoded_raw) = decode_inline_blob(blob, 4096).unwrap();
        assert_eq!(decoded_digest, digest);
        assert_eq!(decoded_raw, raw);
    }

    #[test]
    fn inline_blob_rejects_zip_bomb_and_oversized_raw() {
        let raw = vec![b'b'; 2048];
        let digest = blake3::hash(&raw).to_hex().to_string();
        let mut zstd_blob = encode_inline_blob(digest.clone(), raw.clone());
        assert!(zstd_blob.is_zstd);
        zstd_blob.raw_len = 10_000_000;
        let err = decode_inline_blob(zstd_blob, 4096).unwrap_err();
        assert!(matches!(
            err,
            CasError::ChunkTooLarge {
                actual: 10_000_000,
                max: 4096
            }
        ));

        let raw_blob = InlineBlob {
            digest,
            data: raw,
            is_zstd: false,
            raw_len: 0,
        };
        let err_raw = decode_inline_blob(raw_blob, 1024).unwrap_err();
        assert!(matches!(
            err_raw,
            CasError::ChunkTooLarge {
                actual: 2048,
                max: 1024
            }
        ));
    }

    #[test]
    fn inline_blob_rejects_blake3_mismatch() {
        let raw = vec![b'c'; 2048];
        let wrong_digest = "0".repeat(64);
        let zstd_blob = encode_inline_blob(wrong_digest.clone(), raw.clone());
        assert!(zstd_blob.is_zstd);
        let err_zstd = decode_inline_blob(zstd_blob, 4096).unwrap_err();
        assert!(matches!(err_zstd, CasError::DigestMismatch { .. }));

        let raw_blob = InlineBlob {
            digest: wrong_digest,
            data: b"small".to_vec(),
            is_zstd: false,
            raw_len: 0,
        };
        let err_raw = decode_inline_blob(raw_blob, 4096).unwrap_err();
        assert!(matches!(err_raw, CasError::DigestMismatch { .. }));
    }

    #[test]
    fn inline_blob_hot_chunk_roundtrip_and_zero_byte() {
        // 1. Compressible >= threshold roundtrips InlineBlob <-> HotChunkCache BlobChunk.
        let raw = vec![b'x'; 4096];
        let digest = blake3::hash(&raw).to_hex().to_string();
        let inline = encode_inline_blob(digest.clone(), raw.clone());
        assert!(inline.is_zstd);

        let hot_chunks = hot_chunks_from_inline_blob(&inline).expect("zstd inline should convert");
        assert_eq!(hot_chunks.len(), 1);
        let inline_roundtrip = inline_blob_from_hot_chunks(&digest, raw.len() as u64, &hot_chunks)
            .expect("single hot chunk should convert back to InlineBlob");
        assert_eq!(inline_roundtrip.data, inline.data);
        assert!(inline_roundtrip.is_zstd);
        assert_eq!(inline_roundtrip.raw_len, raw.len() as u64);

        let (dec_digest, dec_raw) = decode_inline_blob(inline_roundtrip, 4096).unwrap();
        assert_eq!(dec_digest, digest);
        assert_eq!(dec_raw, raw);

        // Also works from encode_blob_chunks output.
        let encoded_chunks = encode_blob_chunks(&digest, &raw).unwrap();
        let from_encoded = inline_blob_from_hot_chunks(&digest, raw.len() as u64, &encoded_chunks)
            .expect("encode_blob_chunks single chunk should convert");
        assert_eq!(from_encoded.data, inline.data);

        // 2. Zero-byte chunk converts to uncompressed empty InlineBlob.
        let empty_chunks = encode_blob_chunks(EMPTY_BLAKE3_HEX, &[]).unwrap();
        let empty_inline = inline_blob_from_hot_chunks(EMPTY_BLAKE3_HEX, 0, &empty_chunks)
            .expect("0-byte chunk should convert");
        assert!(!empty_inline.is_zstd);
        assert_eq!(empty_inline.raw_len, 0);
        assert!(empty_inline.data.is_empty());
        let (empty_dec_digest, empty_dec_raw) = decode_inline_blob(empty_inline, 4096).unwrap();
        assert_eq!(empty_dec_digest, EMPTY_BLAKE3_HEX);
        assert!(empty_dec_raw.is_empty());

        // 3. Rejects invalid/uncompressed/multi-chunk/mismatched inputs.
        let small_raw = b"tiny".to_vec();
        let small_digest = blake3::hash(&small_raw).to_hex().to_string();
        let small_inline = encode_inline_blob(small_digest, small_raw);
        assert!(!small_inline.is_zstd);
        assert!(hot_chunks_from_inline_blob(&small_inline).is_none());

        let mut oversized = inline.clone();
        oversized.raw_len = (CHUNK_SIZE_BYTES + 1) as u64;
        assert!(hot_chunks_from_inline_blob(&oversized).is_none());

        let mut empty_data = inline.clone();
        empty_data.data.clear();
        assert!(hot_chunks_from_inline_blob(&empty_data).is_none());

        assert!(inline_blob_from_hot_chunks("wrong-digest", raw.len() as u64, &hot_chunks).is_none());
        assert!(inline_blob_from_hot_chunks(&digest, raw.len() as u64 + 1, &hot_chunks).is_none());
        assert!(inline_blob_from_hot_chunks(&digest, raw.len() as u64, &[]).is_none());

        let mut bad_zero = empty_chunks;
        bad_zero[0].zstd_data = vec![1, 2, 3];
        assert!(inline_blob_from_hot_chunks(EMPTY_BLAKE3_HEX, 0, &bad_zero).is_none());

        let mut two_chunks = hot_chunks.as_ref().clone();
        two_chunks.push(two_chunks[0].clone());
        assert!(inline_blob_from_hot_chunks(&digest, raw.len() as u64, &two_chunks).is_none());
    }

    #[test]
    fn cas_evict_to_bytes_respects_pins_and_grace() {
        let dir = TempDir::new().unwrap();
        let store = CasStore::open(dir.path().to_path_buf(), CasKeyMode::DigestOnly, 1024).unwrap();

        let da = store
            .put_bytes(None, false, &[1u8; 40], Duration::ZERO)
            .unwrap();
        let db = store
            .put_bytes(None, false, &[2u8; 40], Duration::ZERO)
            .unwrap();
        let dc = store
            .put_bytes(None, false, &[3u8; 40], Duration::from_secs(60))
            .unwrap();
        let dd = store
            .put_bytes(None, false, &[4u8; 40], Duration::ZERO)
            .unwrap();

        let ka = CasBlobKey::new(da, false);
        let kb = CasBlobKey::new(db, false);
        let kc = CasBlobKey::new(dc, false);
        let kd = CasBlobKey::new(dd, false);

        // Pin B and touch D after A so LRU order of evictables is A, then D.
        let pin_b = store.pin(&kb, Duration::ZERO).unwrap();
        assert_eq!(store.stats().total_bytes, 160);

        // Target 80 bytes: A (40) and D (40) are evicted, bringing total to 80;
        // B (pinned) and C (under 60s grace) are preserved.
        assert_eq!(store.evict_to_bytes(80), 2);
        assert!(!store.contains_and_touch(&ka));
        assert!(store.contains_and_touch(&kb));
        assert!(store.contains_and_touch(&kc));
        assert!(!store.contains_and_touch(&kd));
        assert_eq!(store.stats().total_bytes, 80);

        // Trying to evict further down to 0 evicts nothing while B is pinned and C has grace.
        assert_eq!(store.evict_to_bytes(0), 0);
        assert_eq!(store.stats().total_bytes, 80);

        // Once B is unpinned, evicting to 0 evicts B and still preserves C (grace).
        drop(pin_b);
        assert_eq!(store.evict_to_bytes(0), 1);
        assert!(!store.contains_and_touch(&kb));
        assert!(store.contains_and_touch(&kc));
        assert_eq!(store.stats().total_bytes, 40);
    }

    #[test]
    fn cas_pin_with_size_returns_exact_size_and_blocks_eviction() {
        let dir = TempDir::new().unwrap();
        let max_bytes = 4096;
        let store =
            CasStore::open(dir.path().to_path_buf(), CasKeyMode::DigestOnly, max_bytes).unwrap();
        assert_eq!(store.max_bytes(), max_bytes);

        let payload = vec![0x5Au8; 123];
        let digest = store
            .put_bytes(None, false, &payload, Duration::ZERO)
            .unwrap();
        let key = CasBlobKey::new(digest, false);

        let (guard, size_bytes) = store
            .pin_with_size(&key, Duration::from_secs(60))
            .unwrap();
        assert_eq!(size_bytes, payload.len() as u64);

        // Even well past the grace period, the active PinGuard blocks eviction.
        let future = Instant::now() + Duration::from_secs(120);
        assert_eq!(store.evict_to_bytes_at(0, future), 0);
        assert!(store.contains_and_touch(&key));
        assert_eq!(store.stats().total_bytes, payload.len() as u64);

        // Once PinGuard is dropped, evict_to_bytes_at(0, future) reclaims it immediately.
        drop(guard);
        assert_eq!(store.evict_to_bytes_at(0, future), 1);
        assert!(!store.contains_and_touch(&key));
        assert_eq!(store.stats().total_bytes, 0);
    }

    #[tokio::test]
    async fn adaptive_zstd_level_and_stream_encode_file_chunks_roundtrip() {
        assert_eq!(adaptive_zstd_level(8 * 1024 * 1024), ZSTD_LEVEL_DEFAULT);
        assert_eq!(adaptive_zstd_level(8 * 1024 * 1024 + 1), ZSTD_LEVEL_FAST);
        assert_eq!(ZSTD_LEVEL_DEFAULT, 3);
        assert_eq!(ZSTD_LEVEL_FAST, 1);

        let dir = TempDir::new().unwrap();
        let store =
            CasStore::open(dir.path().to_path_buf(), CasKeyMode::DigestOnly, 32 * 1024 * 1024)
                .unwrap();

        // 1. Roundtrip 0 B, 100 KiB, and 9 MiB files via CAS + PinGuard on normal EOF.
        let payload_9m: Vec<u8> = (0usize..(9 * 1024 * 1024))
            .map(|i| ((i.wrapping_mul(31) ^ (i >> 7)) & 0xff) as u8)
            .collect();
        let payloads: Vec<(&str, Vec<u8>)> = vec![
            ("sess-0", Vec::new()),
            ("sess-100k", vec![0xA5u8; 100 * 1024]),
            ("sess-9m", payload_9m),
        ];

        for (sess, bytes) in &payloads {
            let file_path = dir.path().join(format!("{sess}.bin"));
            fs::write(&file_path, bytes).unwrap();
            let (stream_digest, stream_size) = hash_file_streaming(&file_path).unwrap();
            assert_eq!(stream_size, bytes.len() as u64);

            let cas_digest = store
                .put_bytes(None, false, bytes, Duration::ZERO)
                .unwrap();
            assert_eq!(cas_digest, stream_digest);

            let key = CasBlobKey::new(cas_digest.clone(), false);
            let blob_path = store.blob_path(&key).unwrap();
            let (pin, pinned_size) = store.pin_with_size(&key, Duration::ZERO).unwrap();
            assert_eq!(pinned_size, bytes.len() as u64);

            let (tx, mut rx) = tokio::sync::mpsc::channel(4);
            let handle = spawn_stream_encode_file_chunks(
                cas_digest.clone(),
                blob_path,
                pinned_size,
                (*sess).to_string(),
                Some(pin),
                tx,
            );

            let mut reassembled = Vec::with_capacity(bytes.len());
            let mut expected_offset = 0u64;
            let mut chunk_idx = 0usize;
            while let Some(res) = rx.recv().await {
                let chunk = res.expect("chunk encode should succeed");
                if chunk_idx == 0 {
                    assert_eq!(chunk.digest, cas_digest);
                    assert_eq!(chunk.total_size, bytes.len() as u64);
                    assert_eq!(chunk.session_id, *sess);
                } else {
                    assert!(chunk.digest.is_empty());
                    assert_eq!(chunk.total_size, 0);
                    assert!(chunk.session_id.is_empty());
                }
                assert_eq!(chunk.offset, expected_offset);
                let raw = decompress_chunk(&chunk.zstd_data, chunk.raw_len as usize).unwrap();
                assert_eq!(raw.len(), chunk.raw_len as usize);
                expected_offset += raw.len() as u64;
                reassembled.extend_from_slice(&raw);
                chunk_idx += 1;
            }
            assert!(chunk_idx >= 1);
            assert_eq!(expected_offset, bytes.len() as u64);
            assert_eq!(reassembled, *bytes);
            assert_eq!(blake3::hash(&reassembled).to_hex().to_string(), stream_digest);

            // PinGuard MUST already be released when channel closes (before handle.await).
            {
                let inner = store.inner.lock().unwrap();
                assert_eq!(inner.entries.get(&key).unwrap().pin_count, 0);
            }
            if !bytes.is_empty() {
                assert!(store.evict_to_bytes(0) >= 1);
                assert!(!store.contains_and_touch(&key));
            }
            handle.await.unwrap();
        }

        // 2. Missing file returns CasError::Io and releases PinGuard BEFORE sending Err.
        let dummy_digest = store
            .put_bytes(None, false, b"pin-guard-io-err", Duration::ZERO)
            .unwrap();
        let dummy_key = CasBlobKey::new(dummy_digest.clone(), false);
        let (pin_io, _) = store.pin_with_size(&dummy_key, Duration::ZERO).unwrap();
        let (tx_io, mut rx_io) = tokio::sync::mpsc::channel(2);
        let h_io = spawn_stream_encode_file_chunks(
            dummy_digest,
            dir.path().join("does-not-exist.bin"),
            16,
            String::new(),
            Some(pin_io),
            tx_io,
        );
        let err_io = rx_io
            .recv()
            .await
            .expect("should yield Err")
            .expect_err("missing file should fail");
        assert!(matches!(err_io, CasError::Io(_)));
        assert_eq!(store.evict_to_bytes(0), 1);
        assert!(rx_io.recv().await.is_none());
        h_io.await.unwrap();

        // 3. Wrong expected_size returns CasError::Codec and releases PinGuard BEFORE sending Err.
        let wrong_digest = store
            .put_bytes(None, false, b"pin-guard-size-err", Duration::ZERO)
            .unwrap();
        let wrong_key = CasBlobKey::new(wrong_digest.clone(), false);
        let wrong_path = store.blob_path(&wrong_key).unwrap();
        let (pin_sz, _) = store.pin_with_size(&wrong_key, Duration::ZERO).unwrap();
        let (tx_sz, mut rx_sz) = tokio::sync::mpsc::channel(2);
        let h_sz = spawn_stream_encode_file_chunks(
            wrong_digest,
            wrong_path,
            999,
            String::new(),
            Some(pin_sz),
            tx_sz,
        );
        let err_sz = rx_sz
            .recv()
            .await
            .expect("should yield Err")
            .expect_err("size mismatch should fail");
        assert!(matches!(err_sz, CasError::Codec(_)));
        assert_eq!(store.evict_to_bytes(0), 1);
        assert!(rx_sz.recv().await.is_none());
        h_sz.await.unwrap();

        // 4. Early receiver drop aborts remaining work cleanly and releases PinGuard.
        let large_bytes = vec![0x42u8; 9 * 1024 * 1024];
        let large_digest = store
            .put_bytes(None, false, &large_bytes, Duration::ZERO)
            .unwrap();
        let large_key = CasBlobKey::new(large_digest.clone(), false);
        let large_path = store.blob_path(&large_key).unwrap();
        let (pin_drop, large_size) = store.pin_with_size(&large_key, Duration::ZERO).unwrap();
        let (tx_drop, mut rx_drop) = tokio::sync::mpsc::channel(1);
        let h_drop = spawn_stream_encode_file_chunks(
            large_digest,
            large_path,
            large_size,
            String::new(),
            Some(pin_drop),
            tx_drop,
        );
        let first_chunk = rx_drop.recv().await.expect("first chunk").unwrap();
        assert_eq!(first_chunk.offset, 0);
        drop(rx_drop);
        h_drop.await.unwrap();
        assert_eq!(store.evict_to_bytes(0), 1);
    }

    #[cfg(unix)]
    #[test]
    fn cas_put_verified_file_hardlinks_sets_mode_and_dedups() {
        let dir = TempDir::new().unwrap();
        let store = CasStore::open(
            dir.path().join("cas"),
            CasKeyMode::DigestAndExec,
            1024 * 1024,
        )
        .unwrap();

        let src_dir = TempDir::new().unwrap();
        let non_exec_src = src_dir.path().join("libfoo.rlib");
        let non_exec_bytes = b"rlib payload bytes";
        fs::write(&non_exec_src, non_exec_bytes).unwrap();
        let non_exec_digest = blake3::hash(non_exec_bytes).to_hex().to_string();

        // Single-link non-exec source hardlinks O(1) and gets 0o444 permissions.
        let sz1 = store
            .put_verified_file(&non_exec_digest, false, &non_exec_src, Duration::from_secs(60))
            .unwrap();
        assert_eq!(sz1, non_exec_bytes.len() as u64);
        let non_exec_key = CasBlobKey::new(non_exec_digest.clone(), false);
        let non_exec_cas_path = store.blob_path(&non_exec_key).unwrap();
        let cas_meta = fs::symlink_metadata(&non_exec_cas_path).unwrap();
        let src_meta = fs::symlink_metadata(&non_exec_src).unwrap();
        assert_eq!(cas_meta.ino(), src_meta.ino());
        assert_eq!(cas_meta.mode() & 0o777, 0o444);

        let (_pin1, pinned_sz1) = store.pin_with_size(&non_exec_key, Duration::ZERO).unwrap();
        assert_eq!(pinned_sz1, non_exec_bytes.len() as u64);
        assert_eq!(store.read_bytes(&non_exec_key).unwrap(), non_exec_bytes);

        // Storing the same multi-link file under the executable key MUST copy (separate inode)
        // so `.r` stays 0o444 while `.x` gets 0o555.
        let sz_exec_from_same = store
            .put_verified_file(&non_exec_digest, true, &non_exec_src, Duration::from_secs(60))
            .unwrap();
        assert_eq!(sz_exec_from_same, non_exec_bytes.len() as u64);
        let exec_same_key = CasBlobKey::new(non_exec_digest.clone(), true);
        let exec_same_path = store.blob_path(&exec_same_key).unwrap();
        let exec_same_meta = fs::symlink_metadata(&exec_same_path).unwrap();
        assert_ne!(exec_same_meta.ino(), cas_meta.ino());
        assert_eq!(exec_same_meta.mode() & 0o777, 0o555);
        assert_eq!(
            fs::symlink_metadata(&non_exec_cas_path).unwrap().mode() & 0o777,
            0o444
        );

        // Dedup fast-path succeeds even after the original source file is removed.
        fs::remove_file(&non_exec_src).unwrap();
        let sz_dedup = store
            .put_verified_file(&non_exec_digest, false, &non_exec_src, Duration::from_secs(120))
            .unwrap();
        assert_eq!(sz_dedup, non_exec_bytes.len() as u64);

        // Separate fresh executable source gets 0o555 and pin_with_size parity.
        let exec_src = src_dir.path().join("my_bin");
        let exec_bytes = b"#!/bin/sh\necho hi\n";
        fs::write(&exec_src, exec_bytes).unwrap();
        let exec_digest = blake3::hash(exec_bytes).to_hex().to_string();
        let sz_exec = store
            .put_verified_file(&exec_digest, true, &exec_src, Duration::from_secs(60))
            .unwrap();
        assert_eq!(sz_exec, exec_bytes.len() as u64);
        let exec_key = CasBlobKey::new(exec_digest, true);
        let (_pin2, pinned_sz2) = store.pin_with_size(&exec_key, Duration::ZERO).unwrap();
        assert_eq!(pinned_sz2, exec_bytes.len() as u64);
        assert_eq!(
            fs::symlink_metadata(store.blob_path(&exec_key).unwrap())
                .unwrap()
                .mode()
                & 0o777,
            0o555
        );

        // Symlinks are rejected.
        let link_src = src_dir.path().join("sym");
        std::os::unix::fs::symlink(&exec_src, &link_src).unwrap();
        let missing_digest = "c".repeat(64);
        assert!(
            store
                .put_verified_file(&missing_digest, false, &link_src, Duration::ZERO)
                .is_err()
        );
    }

    #[test]
    fn put_verified_file_and_pin_protects_under_zero_grace() {
        let dir = TempDir::new().unwrap();
        let store = CasStore::open(
            dir.path().join("cas"),
            CasKeyMode::DigestAndExec,
            64,
        )
        .unwrap();

        let src_dir = TempDir::new().unwrap();
        let payload_a = vec![0x41u8; 40];
        let digest_a = blake3::hash(&payload_a).to_hex().to_string();
        let src_a1 = src_dir.path().join("a1.bin");
        let src_a2 = src_dir.path().join("a2.bin");
        fs::write(&src_a1, &payload_a).unwrap();
        fs::write(&src_a2, &payload_a).unwrap();

        // Initial insert pins atomically under Duration::ZERO.
        let (pin1, path1, sz1) = store
            .put_verified_file_and_pin(&digest_a, true, &src_a1, Duration::ZERO)
            .unwrap();
        assert_eq!(sz1, 40);
        assert!(path1.is_file());

        // Second call hits the existing-entry fast path and also returns an active PinGuard.
        let (pin2, path2, sz2) = store
            .put_verified_file_and_pin(&digest_a, true, &src_a2, Duration::ZERO)
            .unwrap();
        assert_eq!(sz2, 40);
        assert_eq!(path2, path1);

        // Exceeding max_bytes (40 + 40 = 80 > 64) triggers eviction; pinned blob_a must survive.
        let payload_b = vec![0x42u8; 40];
        let digest_b = store
            .put_bytes(None, false, &payload_b, Duration::ZERO)
            .unwrap();
        let key_a = CasBlobKey::new(digest_a, true);
        let key_b = CasBlobKey::new(digest_b, false);
        assert!(store.contains_and_touch(&key_a));
        assert!(path1.is_file());

        // Dropping pin1 leaves pin2 active; evict_to_bytes(0) evicts blob_b but keeps blob_a.
        drop(pin1);
        store.evict_to_bytes(0);
        assert!(store.contains_and_touch(&key_a));
        assert!(!store.contains_and_touch(&key_b));
        assert!(path1.is_file());

        // Dropping pin2 allows eviction to reclaim blob_a.
        drop(pin2);
        assert_eq!(store.evict_to_bytes(0), 1);
        assert_eq!(store.stats().blob_count, 0);
        assert!(!path1.is_file());
    }

    #[test]
    fn cas_eviction_hook_protected_public_budget_and_stale_cleanup() {
        let dir = TempDir::new().unwrap();
        // 150-byte max_bytes; 80-byte reserved budget for protected ("public") blobs.
        let store = CasStore::open(dir.path().to_path_buf(), CasKeyMode::DigestOnly, 150).unwrap();

        let pub1_data = vec![0x11u8; 40];
        let pub2_data = vec![0x22u8; 40];
        let pub3_data = vec![0x33u8; 40];
        let priv1_data = vec![0xAAu8; 50];
        let priv2_data = vec![0xBBu8; 50];
        let priv3_data = vec![0xCCu8; 50];

        let pub1 = blake3::hash(&pub1_data).to_hex().to_string();
        let pub2 = blake3::hash(&pub2_data).to_hex().to_string();
        let pub3 = blake3::hash(&pub3_data).to_hex().to_string();
        let protected_set: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(
            [pub1.clone(), pub2.clone(), pub3.clone()]
                .into_iter()
                .collect(),
        ));

        let hook_calls: Arc<Mutex<Vec<Vec<String>>>> = Arc::new(Mutex::new(Vec::new()));
        let hook_store = Arc::clone(&store);
        let hook_calls_c = Arc::clone(&hook_calls);
        store.set_eviction_hook(Arc::new(move |digests| {
            // Proves the hook runs outside `store.inner` lock (no deadlock on re-entrant `all_digests`).
            let _live = hook_store.all_digests();
            hook_calls_c.lock().unwrap().push(digests.to_vec());
        }));
        let pred_set = Arc::clone(&protected_set);
        store.set_protected_policy(
            Arc::new(move |digest| pred_set.lock().unwrap().contains(digest)),
            80,
        );

        let dbg = format!("{store:?}");
        assert!(dbg.contains("has_eviction_hook: true"));
        assert!(dbg.contains("has_protected_policy: true"));

        // Insert two protected blobs (total 80 <= 80 reserved) BEFORE private blobs so they are older.
        store
            .put_bytes(Some(&pub1), false, &pub1_data, Duration::ZERO)
            .unwrap();
        store
            .put_bytes(Some(&pub2), false, &pub2_data, Duration::ZERO)
            .unwrap();

        // Insert two private blobs (total 80 + 100 = 180 > 150).
        // Put priv1 (50 bytes -> 130 <= 150), then priv2 (50 bytes -> 180 > 150).
        // Eviction must evict priv1 (private), leaving pub1 and pub2 intact!
        let priv1 = store
            .put_bytes(None, false, &priv1_data, Duration::ZERO)
            .unwrap();
        let priv2 = store
            .put_bytes(None, false, &priv2_data, Duration::ZERO)
            .unwrap();
        assert_eq!(hook_calls.lock().unwrap().as_slice(), &[vec![priv1.clone()]]);
        assert!(!store.contains_and_touch(&CasBlobKey::new(priv1.clone(), false)));
        assert!(store.contains_and_touch(&CasBlobKey::new(pub1.clone(), false)));
        assert!(store.contains_and_touch(&CasBlobKey::new(pub2.clone(), false)));
        assert!(store.contains_and_touch(&CasBlobKey::new(priv2.clone(), false)));
        assert_eq!(store.stats().total_bytes, 130);

        // Explicit evict_to_bytes_at down to 0: evicts priv2 (50 bytes -> 80), stops before
        // evicting pub1/pub2 because protected_total_bytes (80) <= reserved_bytes (80).
        hook_calls.lock().unwrap().clear();
        let evicted_count = store.evict_to_bytes_at(0, Instant::now() + Duration::from_secs(10));
        assert_eq!(evicted_count, 1);
        assert_eq!(hook_calls.lock().unwrap().as_slice(), &[vec![priv2.clone()]]);
        assert!(store.contains_and_touch(&CasBlobKey::new(pub1.clone(), false)));
        assert!(store.contains_and_touch(&CasBlobKey::new(pub2.clone(), false)));
        assert_eq!(store.stats().total_bytes, 80);

        // Insert pub3 (40 bytes -> protected total 120 > 80 reserved), then evict_to_bytes_at(0):
        // should evict oldest protected blob (pub1, 40 bytes) down to 80 and stop!
        store
            .put_bytes(Some(&pub3), false, &pub3_data, Duration::ZERO)
            .unwrap();
        assert_eq!(store.stats().total_bytes, 120);
        hook_calls.lock().unwrap().clear();
        let prot_evicted = store.evict_to_bytes_at(0, Instant::now() + Duration::from_secs(10));
        assert_eq!(prot_evicted, 1);
        assert_eq!(hook_calls.lock().unwrap().as_slice(), &[vec![pub1.clone()]]);
        assert!(!store.contains_and_touch(&CasBlobKey::new(pub1.clone(), false)));
        assert!(store.contains_and_touch(&CasBlobKey::new(pub2.clone(), false)));
        assert!(store.contains_and_touch(&CasBlobKey::new(pub3.clone(), false)));
        assert_eq!(store.stats().total_bytes, 80);

        // Unlink pub2 on disk and verify pin_with_size notifies eviction hook.
        hook_calls.lock().unwrap().clear();
        let pub2_key = CasBlobKey::new(pub2.clone(), false);
        fs::remove_file(store.blob_path(&pub2_key).unwrap()).unwrap();
        assert!(matches!(
            store.pin_with_size(&pub2_key, Duration::ZERO),
            Err(CasError::NotFound(_))
        ));
        assert_eq!(hook_calls.lock().unwrap().as_slice(), &[vec![pub2.clone()]]);

        // Unlink pub3 on disk and verify find_missing notifies eviction hook.
        hook_calls.lock().unwrap().clear();
        let pub3_key = CasBlobKey::new(pub3.clone(), false);
        fs::remove_file(store.blob_path(&pub3_key).unwrap()).unwrap();
        let missing = store.find_missing(std::slice::from_ref(&pub3_key));
        assert_eq!(missing, vec![pub3_key]);
        assert_eq!(hook_calls.lock().unwrap().as_slice(), &[vec![pub3.clone()]]);

        // Re-put priv3, unlink its file on disk, and re-put via put_bytes:
        // commit_temp_file_locked must NOT fire the eviction hook for the re-committed live digest!
        let priv3 = store
            .put_bytes(None, false, &priv3_data, Duration::ZERO)
            .unwrap();
        let priv3_key = CasBlobKey::new(priv3.clone(), false);
        fs::remove_file(store.blob_path(&priv3_key).unwrap()).unwrap();
        hook_calls.lock().unwrap().clear();
        let recommitted = store
            .put_bytes(Some(&priv3), false, &priv3_data, Duration::ZERO)
            .unwrap();
        assert_eq!(recommitted, priv3);
        assert!(
            hook_calls.lock().unwrap().is_empty(),
            "re-putting an unlinked file must not fire eviction hook for live digest"
        );
        assert!(store.all_digests().contains(&priv3));

        // Unlink priv3 and verify read_bytes also notifies eviction hook.
        fs::remove_file(store.blob_path(&priv3_key).unwrap()).unwrap();
        assert!(matches!(
            store.read_bytes(&priv3_key),
            Err(CasError::NotFound(_))
        ));
        assert_eq!(hook_calls.lock().unwrap().as_slice(), &[vec![priv3]]);
        assert!(store.all_digests().is_empty());
    }

    #[test]
    fn is_pinned_delete_if_unpinned_if_and_commit_and_pin() {
        let dir = TempDir::new().unwrap();
        let store =
            CasStore::open(dir.path().to_path_buf(), CasKeyMode::DigestOnly, 1024 * 1024).unwrap();

        let hook_calls: Arc<Mutex<Vec<Vec<String>>>> = Arc::new(Mutex::new(Vec::new()));
        let hook_calls_c = Arc::clone(&hook_calls);
        store.set_eviction_hook(Arc::new(move |digests| {
            hook_calls_c.lock().unwrap().push(digests.to_vec());
        }));

        // 1. put_bytes_and_pin pins atomically; re-putting same blob increments pin_count.
        let bytes1 = b"pinned-via-put-bytes".to_vec();
        let long_grace = Duration::from_secs(300);
        let (digest1, guard1a) = store
            .put_bytes_and_pin(None, false, &bytes1, long_grace)
            .unwrap();
        assert!(store.is_pinned(&digest1));
        assert!(!store.delete_if_unpinned_if(&digest1, || true));

        let (digest1_again, guard1b) = store
            .put_bytes_and_pin(Some(&digest1), false, &bytes1, long_grace)
            .unwrap();
        assert_eq!(digest1_again, digest1);
        drop(guard1a);
        assert!(store.is_pinned(&digest1));
        assert!(!store.delete_if_unpinned_if(&digest1, || true));

        // 2. Predicate false prevents deletion even when unpinned.
        drop(guard1b);
        assert!(!store.is_pinned(&digest1));
        assert!(!store.delete_if_unpinned_if(&digest1, || false));
        assert!(store.contains_and_touch(&CasBlobKey::new(digest1.clone(), false)));

        // 3. Unpinned + predicate true bypasses long grace_until and unlinks without firing eviction_hook.
        assert!(store.delete_if_unpinned_if(&digest1, || true));
        assert!(!store.contains_and_touch(&CasBlobKey::new(digest1.clone(), false)));
        assert!(!store.blob_path(&CasBlobKey::new(digest1.clone(), false)).unwrap().exists());
        assert!(!store.delete_if_unpinned_if(&digest1, || true));
        assert!(hook_calls.lock().unwrap().is_empty());

        // 4. CasWriter::commit_and_pin atomically pins until PinGuard drops.
        let bytes2 = b"streamed-via-cas-writer-and-pinned";
        let digest2 = blake3::hash(bytes2).to_hex().to_string();
        let mut writer = store.begin_write(digest2.clone(), false).unwrap();
        writer.write_chunk(bytes2).unwrap();
        let (written, guard2) = writer.commit_and_pin(long_grace).unwrap();
        assert_eq!(written, bytes2.len() as u64);
        assert!(store.is_pinned(&digest2));
        assert!(!store.delete_if_unpinned_if(&digest2, || true));

        drop(guard2);
        assert!(!store.is_pinned(&digest2));
        assert!(store.delete_if_unpinned_if(&digest2, || true));
        assert_eq!(store.stats().blob_count, 0);
        assert_eq!(store.stats().total_bytes, 0);
        assert!(hook_calls.lock().unwrap().is_empty());

        // Non-existent digest is neither pinned nor deletable.
        assert!(!store.is_pinned(&"0".repeat(64)));
        assert!(!store.delete_if_unpinned_if(&"0".repeat(64), || true));
    }

    #[test]
    fn decode_inline_blob_rejects_zstd_wire_bloat_and_bounded_batch_enforces_caps() {
        // 1. Zstd skippable-frame wire bloat (valid 16-byte raw_len, huge compressed data) rejected.
        let small = b"hello-wire-bloat".to_vec();
        let digest = blake3::hash(&small).to_hex().to_string();
        let mut bloated_wire = Vec::new();
        // Zstd skippable frame magic 0x184D2A50 + 4 KiB payload + real zstd frame
        bloated_wire.extend_from_slice(&0x184D2A50u32.to_le_bytes());
        bloated_wire.extend_from_slice(&4096u32.to_le_bytes());
        bloated_wire.resize(bloated_wire.len() + 4096, 0u8);
        let compressed = zstd::bulk::compress(&small, 1).unwrap();
        bloated_wire.extend_from_slice(&compressed);

        let bloated_blob = InlineBlob {
            digest: digest.clone(),
            data: bloated_wire,
            is_zstd: true,
            raw_len: small.len() as u64,
        };
        assert!(matches!(
            decode_inline_blob(bloated_blob, 1024),
            Err(CasError::ChunkTooLarge { .. })
        ));

        // 2. decode_inline_blobs_bounded enforces count, per-blob, total, and duplicate rejection.
        let b1 = encode_inline_blob(digest.clone(), small.clone());
        let dup_err =
            decode_inline_blobs_bounded(vec![b1.clone(), b1.clone()], 4, 64, 256).unwrap_err();
        assert!(dup_err.to_string().contains("duplicate"), "{dup_err:#}");

        let count_err = decode_inline_blobs_bounded(vec![b1.clone(), b1], 1, 64, 256).unwrap_err();
        assert!(count_err.to_string().contains("count"), "{count_err:#}");

        let p2 = vec![0xAAu8; 40];
        let d2 = blake3::hash(&p2).to_hex().to_string();
        let p3 = vec![0xBBu8; 40];
        let d3 = blake3::hash(&p3).to_hex().to_string();
        let b2 = encode_inline_blob(d2, p2);
        let b3 = encode_inline_blob(d3, p3);
        // 40 + 40 = 80 > 64 total cap
        assert!(decode_inline_blobs_bounded(vec![b2.clone(), b3], 4, 64, 64).is_err());
        // Single blob 40 > 32 per-blob cap
        assert!(decode_inline_blobs_bounded(vec![b2], 4, 32, 256).is_err());
    }

    #[test]
    fn cas_pin_guard_exposes_key_and_path() {
        let dir = TempDir::new().unwrap();
        let store = CasStore::open(dir.path().to_path_buf(), CasKeyMode::DigestAndExec, 1024 * 1024)
            .unwrap();
        let payload = b"pin-guard-key-and-path";
        let (digest, pin) = store
            .put_bytes_and_pin(None, true, payload, Duration::ZERO)
            .unwrap();
        let expected_key = CasBlobKey::new(digest, true);
        assert_eq!(pin.key(), &expected_key);
        assert_eq!(
            pin.path().unwrap(),
            store.blob_path(&expected_key).unwrap()
        );
        assert!(pin.path().unwrap().exists());
    }

    #[test]
    fn zstd_mt_threads_threshold_and_roundtrip() {
        assert_eq!(zstd_mt_threads_for_size(0), None);
        assert_eq!(zstd_mt_threads_for_size(ZSTD_MT_THRESHOLD_BYTES - 1), None);

        let cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        let expected = (cpus >= 2).then_some(cpus.min(ZSTD_MT_MAX_THREADS as usize) as u32);
        assert_eq!(
            zstd_mt_threads_for_size(ZSTD_MT_THRESHOLD_BYTES),
            expected
        );
        assert_eq!(
            zstd_mt_threads_for_size(ZSTD_MT_THRESHOLD_BYTES * 2),
            expected
        );
        if cpus >= 2 {
            let threads = zstd_mt_threads_for_size(ZSTD_MT_THRESHOLD_BYTES).unwrap();
            assert!((2..=ZSTD_MT_MAX_THREADS).contains(&threads));
        }

        #[cfg(unix)]
        {
            let raw: Vec<u8> = (0..(256 * 1024))
                .map(|i| ((i * 31 + 7) % 251) as u8)
                .collect();
            let expected_digest = blake3::hash(&raw).to_hex().to_string();

            let mut compressed = Vec::new();
            let mut encoder = zstd::stream::write::Encoder::new(&mut compressed, ZSTD_LEVEL_FAST)
                .unwrap();
            encoder.multithread(2).unwrap();
            encoder.write_all(&raw).unwrap();
            encoder.finish().unwrap();

            let decoded = zstd::stream::decode_all(compressed.as_slice()).unwrap();
            assert_eq!(decoded, raw);
            assert_eq!(
                blake3::hash(&decoded).to_hex().to_string(),
                expected_digest
            );

            // Also verify configure_zstd_encoder_for_size roundtrips cleanly for < 100 MiB.
            let mut st_compressed = Vec::new();
            let mut st_encoder =
                zstd::stream::write::Encoder::new(&mut st_compressed, ZSTD_LEVEL_FAST).unwrap();
            configure_zstd_encoder_for_size(&mut st_encoder, raw.len() as u64).unwrap();
            st_encoder.write_all(&raw).unwrap();
            st_encoder.finish().unwrap();
            let st_decoded = zstd::stream::decode_all(st_compressed.as_slice()).unwrap();
            assert_eq!(st_decoded, raw);

            // And verify configure_zstd_encoder_for_size roundtrips cleanly at >= 100 MiB threshold.
            let mut mt_cfg_compressed = Vec::new();
            let mut mt_cfg_encoder =
                zstd::stream::write::Encoder::new(&mut mt_cfg_compressed, ZSTD_LEVEL_FAST).unwrap();
            configure_zstd_encoder_for_size(&mut mt_cfg_encoder, ZSTD_MT_THRESHOLD_BYTES).unwrap();
            mt_cfg_encoder.write_all(&raw).unwrap();
            mt_cfg_encoder.finish().unwrap();
            let mt_cfg_decoded = zstd::stream::decode_all(mt_cfg_compressed.as_slice()).unwrap();
            assert_eq!(mt_cfg_decoded, raw);
            assert_eq!(
                blake3::hash(&mt_cfg_decoded).to_hex().to_string(),
                expected_digest
            );
        }
    }

    #[test]
    fn zstd_mt_threads_giant_threshold() {
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        let expected_standard = (cpus >= 2).then_some(cpus.min(ZSTD_MT_MAX_THREADS as usize) as u32);
        let expected_giant =
            (cpus >= 2).then_some(cpus.min(ZSTD_MT_GIANT_MAX_THREADS as usize) as u32);

        let mid_size = 150 * 1024 * 1024;
        let giant_size = 300 * 1024 * 1024;
        assert_eq!(zstd_mt_threads_for_size(mid_size), expected_standard);
        assert_eq!(
            zstd_mt_threads_for_size(ZSTD_MT_GIANT_THRESHOLD_BYTES - 1),
            expected_standard
        );
        assert_eq!(
            zstd_mt_threads_for_size(ZSTD_MT_GIANT_THRESHOLD_BYTES),
            expected_giant
        );
        assert_eq!(zstd_mt_threads_for_size(giant_size), expected_giant);

        if let Some(t_mid) = zstd_mt_threads_for_size(mid_size) {
            assert!(t_mid <= 16);
        }
        if let Some(t_giant) = zstd_mt_threads_for_size(giant_size) {
            assert!(t_giant <= 32);
        }
    }

    #[test]
    fn cas_store_self_heals_after_external_dir_deletion() {
        let dir = TempDir::new().unwrap();
        let cas_root = dir.path().join("cas");
        let cas = CasStore::open(cas_root.clone(), CasKeyMode::DigestOnly, 1024 * 1024).unwrap();

        let payload_a = b"self-heal put_bytes payload";
        let digest_a = blake3::hash(payload_a).to_hex().to_string();
        let payload_b = b"self-heal begin_write payload";
        let digest_b = blake3::hash(payload_b).to_hex().to_string();
        let payload_c = b"self-heal put_verified_file payload";
        let digest_c = blake3::hash(payload_c).to_hex().to_string();

        // Wipe entire CAS directory while CasStore is still open (simulating rm -rf ~/.cache/shardc).
        fs::remove_dir_all(&cas_root).unwrap();
        assert!(!cas_root.exists());

        // 1. put_bytes_and_pin heals tmp/ and blobs/<ab>/<cd>/.
        let (d_a, guard_a) = cas
            .put_bytes_and_pin(Some(&digest_a), false, payload_a, Duration::ZERO)
            .unwrap();
        drop(guard_a);
        assert_eq!(d_a, digest_a);
        assert_eq!(cas.read_bytes(&CasBlobKey::new(&digest_a, false)).unwrap(), payload_a);

        // 2. Delete tmp/ and blobs/ again, then test begin_write + commit_and_pin.
        fs::remove_dir_all(&cas_root).unwrap();
        let mut writer = cas.begin_write(digest_b.clone(), false).unwrap();
        writer.write_chunk(payload_b).unwrap();
        // Also delete blobs/ between begin_write and commit_and_pin to test rename healing.
        let _ = fs::remove_dir_all(cas_root.join("blobs"));
        let (written, guard_b) = writer.commit_and_pin(Duration::from_secs(60)).unwrap();
        assert_eq!(written, payload_b.len() as u64);
        assert_eq!(fs::read(guard_b.path().unwrap()).unwrap(), payload_b);
        drop(guard_b);

        // 3. Delete CAS root again, then test put_verified_file.
        fs::remove_dir_all(&cas_root).unwrap();
        let src = dir.path().join("verified_src.bin");
        fs::write(&src, payload_c).unwrap();
        let sz = cas
            .put_verified_file(&digest_c, false, &src, Duration::ZERO)
            .unwrap();
        assert_eq!(sz, payload_c.len() as u64);
        assert_eq!(cas.read_bytes(&CasBlobKey::new(&digest_c, false)).unwrap(), payload_c);
    }
}
