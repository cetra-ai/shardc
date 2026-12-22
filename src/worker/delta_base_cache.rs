use std::collections::HashMap;
use std::fs::{self, Permissions};
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use anyhow::Context;
use uuid::Uuid;

use crate::cas::CasStore;
use crate::config::MIN_WORKER_DELTA_BASE_CACHE_BYTES;
use crate::coordinator::auth::{LEGACY_NAMESPACE, is_valid_warm_tenant_namespace};
use crate::platform::is_hardlink_fallback_error;

pub const DELTA_BASES_DIR_NAME: &str = "delta_bases";
const DELTA_BASES_TMP_DIR_NAME: &str = "tmp";
const DELTA_BASES_NAMESPACES_DIR_NAME: &str = "namespaces";
const MAX_PENDING_SUBTREE_CVS: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DeltaBaseKey {
    pub tenant_namespace: String,
    pub digest: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeltaBaseCacheStats {
    pub entry_count: usize,
    pub total_bytes: u64,
    pub pinned_entries: usize,
    pub max_bytes: u64,
    pub enabled: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum DeltaBaseCacheError {
    #[error("invalid tenant namespace: {0:?}")]
    InvalidTenantNamespace(String),
    #[error("invalid digest: {0}")]
    InvalidDigest(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

pub struct DeltaBasePin {
    cache: Arc<DeltaBaseCache>,
    key: DeltaBaseKey,
    path: PathBuf,
    size_bytes: u64,
    subtree_cvs: Option<Arc<[[u8; 32]]>>,
}

impl std::fmt::Debug for DeltaBasePin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeltaBasePin")
            .field("key", &self.key)
            .field("path", &self.path)
            .field("size_bytes", &self.size_bytes)
            .field(
                "subtree_cvs_len",
                &self.subtree_cvs.as_ref().map(|cvs| cvs.len()),
            )
            .finish()
    }
}

impl DeltaBasePin {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn size_bytes(&self) -> u64 {
        self.size_bytes
    }

    pub fn digest(&self) -> &str {
        &self.key.digest
    }

    pub fn tenant_namespace(&self) -> &str {
        &self.key.tenant_namespace
    }

    pub fn subtree_cvs(&self) -> Option<&[[u8; 32]]> {
        self.subtree_cvs.as_deref()
    }
}

impl Drop for DeltaBasePin {
    fn drop(&mut self) {
        let to_unlink = {
            let mut inner = self.cache.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = inner.entries.get_mut(&self.key) {
                entry.pin_count = entry.pin_count.saturating_sub(1);
                if entry.pin_count == 0 && inner.total_bytes > self.cache.max_bytes {
                    self.cache.evict_unpinned_locked(&mut inner)
                } else {
                    Vec::new()
                }
            } else {
                Vec::new()
            }
        };
        self.cache.enqueue_async_unlink(to_unlink);
    }
}

/// Maps empty `tenant_id` (legacy / single-tenant mode) to the reserved `LEGACY_NAMESPACE`
/// (`"legacy"`), and validates any non-empty value via `is_valid_warm_tenant_namespace`.
/// Never maps empty to `"default"` or `"__legacy__"`.
pub fn normalize_delta_tenant_namespace(tenant_id: &str) -> Result<&str, DeltaBaseCacheError> {
    if tenant_id.is_empty() {
        return Ok(LEGACY_NAMESPACE);
    }
    if is_valid_warm_tenant_namespace(tenant_id) {
        Ok(tenant_id)
    } else {
        Err(DeltaBaseCacheError::InvalidTenantNamespace(
            tenant_id.to_string(),
        ))
    }
}

fn validate_digest(digest: &str) -> Result<(), DeltaBaseCacheError> {
    CasStore::validate_digest(digest)
        .map_err(|_| DeltaBaseCacheError::InvalidDigest(digest.to_string()))
}

fn is_regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_file())
        .unwrap_or(false)
}

fn set_mode_0700(path: &Path) -> io::Result<()> {
    fs::set_permissions(path, Permissions::from_mode(0o700))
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

#[derive(Debug)]
struct CacheEntry {
    size_bytes: u64,
    pin_count: usize,
    last_used_seq: u64,
    subtree_cvs: Option<Arc<[[u8; 32]]>>,
}

#[derive(Debug, Default)]
struct CacheIndex {
    entries: HashMap<DeltaBaseKey, CacheEntry>,
    pending_subtree_cvs: HashMap<DeltaBaseKey, (u64, Arc<[[u8; 32]]>)>,
    total_bytes: u64,
    next_seq: u64,
}

impl CacheIndex {
    fn alloc_seq(&mut self) -> u64 {
        self.next_seq += 1;
        self.next_seq
    }
}

#[derive(Debug)]
struct UnlinkWorker {
    tx: std::sync::mpsc::Sender<Vec<PathBuf>>,
    handle: std::thread::JoinHandle<()>,
}

#[derive(Debug)]
pub struct DeltaBaseCache {
    root: PathBuf,
    tmp_dir: PathBuf,
    namespaces_dir: PathBuf,
    max_bytes: u64,
    enabled: bool,
    inner: Mutex<CacheIndex>,
    unlink_worker: Mutex<Option<UnlinkWorker>>,
}

impl Drop for DeltaBaseCache {
    fn drop(&mut self) {
        if let Some(worker) = self
            .unlink_worker
            .get_mut()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            drop(worker.tx);
            let _ = worker.handle.join();
        }
    }
}

impl DeltaBaseCache {
    /// Opens (or creates) `<cas_root>/delta_bases/{tmp,namespaces}` with mode `0o700`.
    /// When `max_bytes < MIN_WORKER_DELTA_BASE_CACHE_BYTES` (including `0`), opens in
    /// disabled mode (`is_enabled() == false`, cleans stale entries if present, accepts no inserts).
    pub fn open(cas_root: &Path, max_bytes: u64) -> anyhow::Result<Arc<Self>> {
        let root = cas_root.join(DELTA_BASES_DIR_NAME);
        let tmp_dir = root.join(DELTA_BASES_TMP_DIR_NAME);
        let namespaces_dir = root.join(DELTA_BASES_NAMESPACES_DIR_NAME);
        let enabled = max_bytes >= MIN_WORKER_DELTA_BASE_CACHE_BYTES;

        if !enabled {
            if let Ok(meta) = fs::symlink_metadata(&root) {
                if meta.file_type().is_dir() {
                    let _ = fs::remove_dir_all(&root);
                } else {
                    let _ = fs::remove_file(&root);
                }
            }
            return Ok(Arc::new(Self {
                root,
                tmp_dir,
                namespaces_dir,
                max_bytes: 0,
                enabled: false,
                inner: Mutex::new(CacheIndex::default()),
                unlink_worker: Mutex::new(None),
            }));
        }

        fs::create_dir_all(&tmp_dir)
            .with_context(|| format!("failed to create {}", tmp_dir.display()))?;
        fs::create_dir_all(&namespaces_dir)
            .with_context(|| format!("failed to create {}", namespaces_dir.display()))?;
        set_mode_0700(&root)
            .with_context(|| format!("failed to set mode 0o700 on {}", root.display()))?;
        set_mode_0700(&tmp_dir)
            .with_context(|| format!("failed to set mode 0o700 on {}", tmp_dir.display()))?;
        set_mode_0700(&namespaces_dir)
            .with_context(|| format!("failed to set mode 0o700 on {}", namespaces_dir.display()))?;

        for entry in fs::read_dir(&tmp_dir)
            .with_context(|| format!("failed to read {}", tmp_dir.display()))?
        {
            let entry = entry?;
            let path = entry.path();
            if entry.file_type()?.is_dir() {
                fs::remove_dir_all(&path)?;
            } else {
                fs::remove_file(&path)?;
            }
        }

        let mut recovered: Vec<(SystemTime, DeltaBaseKey, u64)> = Vec::new();
        for ns_entry in fs::read_dir(&namespaces_dir)
            .with_context(|| format!("failed to read {}", namespaces_dir.display()))?
        {
            let ns_entry = ns_entry?;
            let ns_ft = ns_entry.file_type()?;
            let ns_path = ns_entry.path();
            if ns_ft.is_symlink() || !ns_ft.is_dir() {
                let _ = fs::remove_file(&ns_path);
                continue;
            }
            let Some(tenant_ns) = ns_entry.file_name().to_str().map(str::to_string) else {
                let _ = fs::remove_dir_all(&ns_path);
                continue;
            };
            if !is_valid_warm_tenant_namespace(&tenant_ns) {
                let _ = fs::remove_dir_all(&ns_path);
                continue;
            }

            for file_entry in fs::read_dir(&ns_path)
                .with_context(|| format!("failed to read {}", ns_path.display()))?
            {
                let file_entry = file_entry?;
                let file_ft = file_entry.file_type()?;
                let file_path = file_entry.path();
                if file_ft.is_symlink() {
                    let _ = fs::remove_file(&file_path);
                    continue;
                }
                if file_ft.is_dir() {
                    let _ = fs::remove_dir_all(&file_path);
                    continue;
                }
                if !file_ft.is_file() {
                    let _ = fs::remove_file(&file_path);
                    continue;
                }
                let Some(digest) = file_entry.file_name().to_str().map(str::to_string) else {
                    let _ = fs::remove_file(&file_path);
                    continue;
                };
                if CasStore::validate_digest(&digest).is_err() {
                    let _ = fs::remove_file(&file_path);
                    continue;
                }
                let meta = fs::symlink_metadata(&file_path)?;
                let size_bytes = meta.len();
                if size_bytes == 0 || size_bytes > max_bytes {
                    let _ = fs::remove_file(&file_path);
                    continue;
                }
                let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
                recovered.push((
                    mtime,
                    DeltaBaseKey {
                        tenant_namespace: tenant_ns.clone(),
                        digest,
                    },
                    size_bytes,
                ));
            }
        }

        recovered.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.tenant_namespace.cmp(&b.1.tenant_namespace))
                .then_with(|| a.1.digest.cmp(&b.1.digest))
        });

        let mut index = CacheIndex::default();
        for (_mtime, key, size_bytes) in recovered {
            let seq = index.alloc_seq();
            index.total_bytes = index.total_bytes.saturating_add(size_bytes);
            index.entries.insert(
                key,
                CacheEntry {
                    size_bytes,
                    pin_count: 0,
                    last_used_seq: seq,
                    subtree_cvs: None,
                },
            );
        }

        let cache = Arc::new(Self {
            root,
            tmp_dir,
            namespaces_dir,
            max_bytes,
            enabled: true,
            inner: Mutex::new(index),
            unlink_worker: Mutex::new(None),
        });

        let to_unlink = {
            let mut inner = cache.inner.lock().unwrap_or_else(|e| e.into_inner());
            if inner.total_bytes > cache.max_bytes {
                cache.evict_unpinned_locked(&mut inner)
            } else {
                Vec::new()
            }
        };
        for p in to_unlink {
            let _ = fs::remove_file(p);
        }

        Ok(cache)
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn stats(&self) -> DeltaBaseCacheStats {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let pinned_entries = inner.entries.values().filter(|e| e.pin_count > 0).count();
        DeltaBaseCacheStats {
            entry_count: inner.entries.len(),
            total_bytes: inner.total_bytes,
            pinned_entries,
            max_bytes: self.max_bytes,
            enabled: self.enabled,
        }
    }

    /// Stores precomputed `16 MiB` BLAKE3 subtree chaining values for `(tenant_id, digest)`
    /// in memory so subsequent `pin` / `ingest_and_pin` calls can skip reading unchanged
    /// stripes during binary delta encoding. No-op when disabled or when inputs are invalid
    /// or `cvs.len() < 2`.
    pub fn record_subtree_cvs(&self, tenant_id: &str, digest: &str, cvs: Arc<[[u8; 32]]>) {
        if !self.enabled || cvs.len() < 2 {
            return;
        }
        let Ok(tenant_ns) = normalize_delta_tenant_namespace(tenant_id) else {
            return;
        };
        if validate_digest(digest).is_err() {
            return;
        }
        let key = DeltaBaseKey {
            tenant_namespace: tenant_ns.to_string(),
            digest: digest.to_string(),
        };
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = inner.entries.get_mut(&key) {
            if entry.subtree_cvs.is_none() {
                entry.subtree_cvs = Some(cvs);
            }
            return;
        }
        let seq = inner.alloc_seq();
        inner.pending_subtree_cvs.insert(key, (seq, cvs));
        if inner.pending_subtree_cvs.len() > MAX_PENDING_SUBTREE_CVS
            && let Some(oldest_key) = inner
                .pending_subtree_cvs
                .iter()
                .min_by_key(|(_, (s, _))| *s)
                .map(|(k, _)| k.clone())
        {
            inner.pending_subtree_cvs.remove(&oldest_key);
        }
    }

    /// Pins an existing `(tenant_namespace, digest)` entry if present on disk.
    /// Returns `Ok(None)` immediately when disabled; when enabled, validates `tenant_id` and
    /// `digest` and returns `Ok(None)` if not present or `Err` on invalid namespace/digest.
    pub fn pin(
        self: &Arc<Self>,
        tenant_id: &str,
        digest: &str,
    ) -> Result<Option<DeltaBasePin>, DeltaBaseCacheError> {
        if !self.enabled {
            return Ok(None);
        }
        let tenant_ns = normalize_delta_tenant_namespace(tenant_id)?;
        validate_digest(digest)?;
        let key = DeltaBaseKey {
            tenant_namespace: tenant_ns.to_string(),
            digest: digest.to_string(),
        };
        let path = self.entry_path(&key);

        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(entry) = inner.entries.get(&key) else {
            return Ok(None);
        };
        if !is_regular_file(&path) {
            let stale_size = entry.size_bytes;
            if entry.pin_count == 0 {
                inner.entries.remove(&key);
                inner.total_bytes = inner.total_bytes.saturating_sub(stale_size);
            }
            return Ok(None);
        }

        let pending = inner.pending_subtree_cvs.remove(&key).map(|(_, cvs)| cvs);
        let seq = inner.alloc_seq();
        let entry = inner.entries.get_mut(&key).expect("entry present");
        entry.pin_count += 1;
        entry.last_used_seq = seq;
        if entry.subtree_cvs.is_none() {
            entry.subtree_cvs = pending;
        }
        let size_bytes = entry.size_bytes;
        let subtree_cvs = entry.subtree_cvs.clone();

        Ok(Some(DeltaBasePin {
            cache: Arc::clone(self),
            key,
            path,
            size_bytes,
            subtree_cvs,
        }))
    }

    /// Ingests `src_path` into `<cas_root>/delta_bases/namespaces/<tenant_ns>/<digest>` and
    /// returns a `DeltaBasePin`.
    /// Returns `Ok(None)` immediately when disabled; when enabled, validates `tenant_id` and
    /// `digest`, and returns `Ok(None)` if `size_bytes == 0` or `size_bytes > max_bytes`.
    /// Rejects symlinks (`symlink_metadata`), hardlinks only when `src_nlink == 1`; otherwise
    /// (or on `crate::platform::is_hardlink_fallback_error`) copies to a private inode, verifies
    /// `copied_bytes == size_bytes`, and sets `0o444` ONLY on the copied private inode.
    /// Evicts ONLY unpinned LRU entries over `max_bytes` (allowing pinned entries to
    /// temporarily exceed `max_bytes` so a previously pinned base is never self-evicted).
    pub fn ingest_and_pin(
        self: &Arc<Self>,
        tenant_id: &str,
        digest: &str,
        src_path: &Path,
        size_bytes: u64,
    ) -> Result<Option<DeltaBasePin>, DeltaBaseCacheError> {
        if !self.enabled {
            return Ok(None);
        }
        let tenant_ns = normalize_delta_tenant_namespace(tenant_id)?;
        validate_digest(digest)?;
        if size_bytes == 0 || size_bytes > self.max_bytes {
            return Ok(None);
        }

        let key = DeltaBaseKey {
            tenant_namespace: tenant_ns.to_string(),
            digest: digest.to_string(),
        };
        let final_path = self.entry_path(&key);

        {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = inner.entries.get(&key) {
                if is_regular_file(&final_path) {
                    let pending = inner.pending_subtree_cvs.remove(&key).map(|(_, cvs)| cvs);
                    let seq = inner.alloc_seq();
                    let entry = inner.entries.get_mut(&key).expect("entry present");
                    entry.pin_count += 1;
                    entry.last_used_seq = seq;
                    if entry.subtree_cvs.is_none() {
                        entry.subtree_cvs = pending;
                    }
                    let existing_size = entry.size_bytes;
                    let subtree_cvs = entry.subtree_cvs.clone();
                    return Ok(Some(DeltaBasePin {
                        cache: Arc::clone(self),
                        key,
                        path: final_path,
                        size_bytes: existing_size,
                        subtree_cvs,
                    }));
                } else if entry.pin_count == 0 {
                    let stale_size = entry.size_bytes;
                    inner.entries.remove(&key);
                    inner.total_bytes = inner.total_bytes.saturating_sub(stale_size);
                }
            }
        }

        if !self.tmp_dir.is_dir() {
            self.ensure_tmp_dir()?;
        }

        let meta = fs::symlink_metadata(src_path)?;
        if !meta.file_type().is_file() {
            return Err(DeltaBaseCacheError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("source path {} is not a regular file", src_path.display()),
            )));
        }
        if meta.len() != size_bytes {
            return Err(DeltaBaseCacheError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "source path {} size mismatch: expected {}, got {}",
                    src_path.display(),
                    size_bytes,
                    meta.len()
                ),
            )));
        }

        let tmp_path = self.tmp_dir.join(format!("{}.tmp", Uuid::new_v4()));
        let mut guard = TempFileGuard::new(tmp_path.clone());

        let mut need_copy = meta.nlink() != 1;
        if !need_copy {
            match self.hard_link_with_heal(src_path, &tmp_path) {
                Ok(()) => {}
                Err(err) if is_hardlink_fallback_error(&err) => {
                    let _ = fs::remove_file(&tmp_path);
                    need_copy = true;
                }
                Err(err) => return Err(DeltaBaseCacheError::Io(err)),
            }
        }
        if need_copy {
            let copied_bytes = self.copy_with_heal(src_path, &tmp_path)?;
            if copied_bytes != size_bytes {
                let kind = if copied_bytes < size_bytes {
                    io::ErrorKind::UnexpectedEof
                } else {
                    io::ErrorKind::InvalidData
                };
                return Err(DeltaBaseCacheError::Io(io::Error::new(
                    kind,
                    format!(
                        "copied byte count mismatch for {}: expected {}, got {}",
                        src_path.display(),
                        size_bytes,
                        copied_bytes
                    ),
                )));
            }
            fs::set_permissions(&tmp_path, Permissions::from_mode(0o444))?;
        }

        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if is_regular_file(&final_path) && inner.entries.contains_key(&key) {
            let pending = inner.pending_subtree_cvs.remove(&key).map(|(_, cvs)| cvs);
            let seq = inner.alloc_seq();
            let existing = inner.entries.get_mut(&key).expect("entry present");
            existing.pin_count += 1;
            existing.last_used_seq = seq;
            if existing.subtree_cvs.is_none() {
                existing.subtree_cvs = pending;
            }
            let existing_size = existing.size_bytes;
            let subtree_cvs = existing.subtree_cvs.clone();
            drop(guard);
            return Ok(Some(DeltaBasePin {
                cache: Arc::clone(self),
                key,
                path: final_path,
                size_bytes: existing_size,
                subtree_cvs,
            }));
        }

        let tenant_dir = self.namespaces_dir.join(tenant_ns);
        if !tenant_dir.is_dir() {
            self.ensure_tenant_dir(&tenant_dir)?;
        }
        match fs::rename(&tmp_path, &final_path) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound && is_regular_file(&tmp_path) => {
                self.ensure_tenant_dir(&tenant_dir)?;
                fs::rename(&tmp_path, &final_path)?;
            }
            Err(err) => return Err(DeltaBaseCacheError::Io(err)),
        }
        guard.disarm();

        let pending = inner.pending_subtree_cvs.remove(&key).map(|(_, cvs)| cvs);
        let seq = inner.alloc_seq();
        let new_entry = CacheEntry {
            size_bytes,
            pin_count: 1,
            last_used_seq: seq,
            subtree_cvs: pending,
        };
        if let Some(old) = inner.entries.insert(key.clone(), new_entry) {
            inner.total_bytes = inner.total_bytes.saturating_sub(old.size_bytes);
            if let Some(inserted) = inner.entries.get_mut(&key) {
                inserted.pin_count = inserted.pin_count.saturating_add(old.pin_count);
                if inserted.subtree_cvs.is_none() {
                    inserted.subtree_cvs = old.subtree_cvs;
                }
            }
        }
        let final_subtree_cvs = inner
            .entries
            .get(&key)
            .and_then(|e| e.subtree_cvs.clone());
        inner.total_bytes = inner.total_bytes.saturating_add(size_bytes);

        let to_unlink = self.evict_unpinned_locked(&mut inner);
        drop(inner);
        self.enqueue_async_unlink(to_unlink);

        Ok(Some(DeltaBasePin {
            cache: Arc::clone(self),
            key,
            path: final_path,
            size_bytes,
            subtree_cvs: final_subtree_cvs,
        }))
    }

    fn entry_path(&self, key: &DeltaBaseKey) -> PathBuf {
        self.namespaces_dir
            .join(&key.tenant_namespace)
            .join(&key.digest)
    }

    fn ensure_tmp_dir(&self) -> io::Result<()> {
        fs::create_dir_all(&self.tmp_dir)?;
        set_mode_0700(&self.root)?;
        set_mode_0700(&self.tmp_dir)?;
        Ok(())
    }

    fn ensure_tenant_dir(&self, tenant_dir: &Path) -> io::Result<()> {
        fs::create_dir_all(tenant_dir)?;
        set_mode_0700(&self.root)?;
        set_mode_0700(&self.namespaces_dir)?;
        set_mode_0700(tenant_dir)?;
        Ok(())
    }

    fn hard_link_with_heal(&self, src_path: &Path, tmp_path: &Path) -> io::Result<()> {
        match fs::hard_link(src_path, tmp_path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound && is_regular_file(src_path) => {
                self.ensure_tmp_dir()?;
                fs::hard_link(src_path, tmp_path)
            }
            Err(err) => Err(err),
        }
    }

    fn copy_with_heal(&self, src_path: &Path, tmp_path: &Path) -> io::Result<u64> {
        match fs::copy(src_path, tmp_path) {
            Ok(n) => Ok(n),
            Err(err) if err.kind() == io::ErrorKind::NotFound && is_regular_file(src_path) => {
                self.ensure_tmp_dir()?;
                fs::copy(src_path, tmp_path)
            }
            Err(err) => Err(err),
        }
    }

    fn evict_unpinned_locked(&self, inner: &mut CacheIndex) -> Vec<PathBuf> {
        let mut to_unlink = Vec::new();
        if inner.total_bytes <= self.max_bytes {
            return to_unlink;
        }
        let mut candidates: Vec<(u64, DeltaBaseKey)> = inner
            .entries
            .iter()
            .filter(|(_, entry)| entry.pin_count == 0)
            .map(|(key, entry)| (entry.last_used_seq, key.clone()))
            .collect();
        candidates.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.tenant_namespace.cmp(&b.1.tenant_namespace))
                .then_with(|| a.1.digest.cmp(&b.1.digest))
        });

        for (_seq, key) in candidates {
            if inner.total_bytes <= self.max_bytes {
                break;
            }
            let Some(removed) = inner.entries.remove(&key) else {
                continue;
            };
            inner.total_bytes = inner.total_bytes.saturating_sub(removed.size_bytes);
            let path = self.entry_path(&key);
            let trash = self.tmp_dir.join(format!("evict-{}.tmp", Uuid::new_v4()));
            match fs::rename(&path, &trash) {
                Ok(()) => to_unlink.push(trash),
                Err(err) if err.kind() == io::ErrorKind::NotFound && is_regular_file(&path) => {
                    if self.ensure_tmp_dir().is_ok() && fs::rename(&path, &trash).is_ok() {
                        to_unlink.push(trash);
                    } else {
                        let _ = fs::remove_file(&path);
                    }
                }
                Err(_) => {
                    let _ = fs::remove_file(&path);
                }
            }
            let tenant_dir = self.namespaces_dir.join(&key.tenant_namespace);
            let _ = fs::remove_dir(&tenant_dir);
        }
        to_unlink
    }

    fn enqueue_async_unlink(&self, mut paths: Vec<PathBuf>) {
        if paths.is_empty() {
            return;
        }
        let mut guard = self.unlink_worker.lock().unwrap_or_else(|e| e.into_inner());
        let mut dead_worker: Option<UnlinkWorker> = None;
        if let Some(ref worker) = *guard {
            match worker.tx.send(paths) {
                Ok(()) => return,
                Err(std::sync::mpsc::SendError(unsent)) => {
                    dead_worker = guard.take();
                    paths = unsent;
                }
            }
        }
        let (tx, rx) = std::sync::mpsc::channel::<Vec<PathBuf>>();
        match std::thread::Builder::new()
            .name("delta-base-unlink".to_string())
            .spawn(move || {
                while let Ok(batch) = rx.recv() {
                    for p in batch {
                        let _ = fs::remove_file(p);
                    }
                }
            }) {
            Ok(handle) => match tx.send(paths) {
                Ok(()) => {
                    *guard = Some(UnlinkWorker { tx, handle });
                    drop(guard);
                }
                Err(std::sync::mpsc::SendError(unsent)) => {
                    drop(guard);
                    drop(tx);
                    let _ = handle.join();
                    for p in unsent {
                        let _ = fs::remove_file(p);
                    }
                }
            },
            Err(_) => {
                drop(guard);
                for p in paths {
                    let _ = fs::remove_file(p);
                }
            }
        }
        if let Some(dead) = dead_worker {
            drop(dead.tx);
            let _ = dead.handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    const MIB: u64 = 1024 * 1024;

    fn test_digest(byte: u8) -> String {
        let mut h = blake3::Hasher::new();
        h.update(&[byte]);
        h.finalize().to_hex().to_string()
    }

    fn write_sized_file(path: &Path, size_bytes: usize, fill: u8, mode: u32) {
        let data = vec![fill; size_bytes];
        fs::write(path, &data).unwrap();
        fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn tenant_namespace_isolation_and_legacy_mapping() {
        let tmp = TempDir::new().unwrap();
        let cache = DeltaBaseCache::open(tmp.path(), 64 * MIB).unwrap();
        assert!(cache.is_enabled());

        let d1 = test_digest(1);
        let d2 = test_digest(2);
        let src1 = tmp.path().join("src1.bin");
        let src2 = tmp.path().join("src2.bin");
        write_sized_file(&src1, 4096, 0x11, 0o755);
        write_sized_file(&src2, 4096, 0x22, 0o755);

        let pin_a = cache
            .ingest_and_pin("ten_a", &d1, &src1, 4096)
            .unwrap()
            .unwrap();
        let pin_b = cache
            .ingest_and_pin("ten_b", &d1, &src1, 4096)
            .unwrap()
            .unwrap();
        let pin_tmp = cache
            .ingest_and_pin("tmp", &d1, &src1, 4096)
            .unwrap()
            .unwrap();
        let pin_legacy = cache
            .ingest_and_pin("", &d1, &src1, 4096)
            .unwrap()
            .unwrap();
        let pin_default = cache
            .ingest_and_pin("default", &d1, &src1, 4096)
            .unwrap()
            .unwrap();
        let pin_dunder_legacy = cache
            .ingest_and_pin("__legacy__", &d1, &src1, 4096)
            .unwrap()
            .unwrap();

        assert_eq!(pin_a.tenant_namespace(), "ten_a");
        assert_eq!(pin_b.tenant_namespace(), "ten_b");
        assert_eq!(pin_tmp.tenant_namespace(), "tmp");
        assert_eq!(pin_legacy.tenant_namespace(), LEGACY_NAMESPACE);
        assert_eq!(pin_default.tenant_namespace(), "default");
        assert_eq!(pin_dunder_legacy.tenant_namespace(), "__legacy__");

        assert_ne!(pin_a.path(), pin_b.path());
        assert_ne!(pin_a.path(), pin_tmp.path());
        assert_ne!(pin_legacy.path(), pin_default.path());
        assert_ne!(pin_legacy.path(), pin_dunder_legacy.path());
        assert_ne!(pin_legacy.path(), pin_a.path());
        assert!(
            pin_tmp
                .path()
                .starts_with(cache.root().join("namespaces").join("tmp"))
        );

        let _pin_b_only = cache
            .ingest_and_pin("ten_b", &d2, &src2, 4096)
            .unwrap()
            .unwrap();
        assert!(cache.pin("ten_a", &d2).unwrap().is_none());
        assert!(cache.pin("ten_b", &d2).unwrap().is_some());

        drop((
            pin_a,
            pin_b,
            pin_tmp,
            pin_legacy,
            pin_default,
            pin_dunder_legacy,
            _pin_b_only,
        ));
        drop(cache);

        let reopened = DeltaBaseCache::open(tmp.path(), 64 * MIB).unwrap();
        let pin_tmp_after = reopened.pin("tmp", &d1).unwrap();
        assert!(pin_tmp_after.is_some());
    }

    #[test]
    fn rejects_invalid_namespaces_digests_and_symlinks() {
        let tmp = TempDir::new().unwrap();
        let cache = DeltaBaseCache::open(tmp.path(), 64 * MIB).unwrap();
        let valid_digest = test_digest(9);
        let real_src = tmp.path().join("real_src.bin");
        write_sized_file(&real_src, 1024, 0xaa, 0o644);

        for bad_ns in ["../escape", "a/b", "ten space", "legacy!", "."] {
            assert!(matches!(
                cache.pin(bad_ns, &valid_digest),
                Err(DeltaBaseCacheError::InvalidTenantNamespace(_))
            ));
            assert!(matches!(
                cache.ingest_and_pin(bad_ns, &valid_digest, &real_src, 1024),
                Err(DeltaBaseCacheError::InvalidTenantNamespace(_))
            ));
        }

        let upper_digest = valid_digest.to_ascii_uppercase();
        for bad_digest in [upper_digest.as_str(), "abcd", ""] {
            assert!(matches!(
                cache.pin("ten_a", bad_digest),
                Err(DeltaBaseCacheError::InvalidDigest(_))
            ));
            assert!(matches!(
                cache.ingest_and_pin("ten_a", bad_digest, &real_src, 1024),
                Err(DeltaBaseCacheError::InvalidDigest(_))
            ));
        }

        let link_src = tmp.path().join("link_src.bin");
        symlink(&real_src, &link_src).unwrap();
        let err = cache
            .ingest_and_pin("ten_a", &valid_digest, &link_src, 1024)
            .unwrap_err();
        assert!(matches!(err, DeltaBaseCacheError::Io(_)));
    }

    #[test]
    fn pin_first_prevents_self_eviction_and_drop_triggers_eviction() {
        let tmp = TempDir::new().unwrap();
        let cap = 20 * MIB;
        let cache = DeltaBaseCache::open(tmp.path(), cap).unwrap();

        let d_a = test_digest(10);
        let d_b = test_digest(11);
        let size_12m = (12 * MIB) as usize;
        let src_a = tmp.path().join("base_a.bin");
        let src_b = tmp.path().join("base_b.bin");
        write_sized_file(&src_a, size_12m, 0x31, 0o755);
        write_sized_file(&src_b, size_12m, 0x32, 0o755);

        let pin_a_init = cache
            .ingest_and_pin("ten_a", &d_a, &src_a, size_12m as u64)
            .unwrap()
            .unwrap();
        let path_a = pin_a_init.path().to_path_buf();
        drop(pin_a_init);

        // Pin A first, then ingest B (12 MiB + 12 MiB = 24 MiB > 20 MiB cap).
        let pin_a = cache.pin("ten_a", &d_a).unwrap().unwrap();
        let pin_b = cache
            .ingest_and_pin("ten_a", &d_b, &src_b, size_12m as u64)
            .unwrap()
            .unwrap();
        let path_b = pin_b.path().to_path_buf();

        assert!(path_a.is_file());
        assert!(path_b.is_file());
        assert_eq!(cache.stats().total_bytes, 24 * MIB);
        assert_eq!(cache.stats().pinned_entries, 2);

        // Drop A's pin while B is still pinned -> A is evicted, B stays.
        drop(pin_a);
        assert!(!path_a.exists());
        assert!(path_b.is_file());
        assert_eq!(cache.stats().total_bytes, 12 * MIB);
        assert_eq!(cache.stats().pinned_entries, 1);

        // Drop B's pin -> B remains retained under cap.
        drop(pin_b);
        assert!(path_b.is_file());
        assert_eq!(cache.stats().total_bytes, 12 * MIB);
        assert_eq!(cache.stats().pinned_entries, 0);
    }

    #[test]
    fn hardlink_preserves_src_mode_and_multi_link_copies_to_0444() {
        let tmp = TempDir::new().unwrap();
        let cache = DeltaBaseCache::open(tmp.path(), 64 * MIB).unwrap();

        let d1 = test_digest(21);
        let d2 = test_digest(22);

        let src1 = tmp.path().join("single_link.bin");
        write_sized_file(&src1, 8192, 0x41, 0o755);
        let src1_meta = fs::symlink_metadata(&src1).unwrap();
        assert_eq!(src1_meta.nlink(), 1);

        let pin1 = cache
            .ingest_and_pin("ten_a", &d1, &src1, 8192)
            .unwrap()
            .unwrap();
        let cached1_meta = fs::symlink_metadata(pin1.path()).unwrap();
        let src1_meta_after = fs::symlink_metadata(&src1).unwrap();
        assert_eq!(cached1_meta.ino(), src1_meta.ino());
        assert_eq!(src1_meta_after.permissions().mode() & 0o777, 0o755);

        let src2 = tmp.path().join("multi_link.bin");
        write_sized_file(&src2, 8192, 0x42, 0o755);
        let src2_extra_link = tmp.path().join("multi_link_extra.bin");
        fs::hard_link(&src2, &src2_extra_link).unwrap();
        let src2_meta = fs::symlink_metadata(&src2).unwrap();
        assert_eq!(src2_meta.nlink(), 2);

        let pin2 = cache
            .ingest_and_pin("ten_a", &d2, &src2, 8192)
            .unwrap()
            .unwrap();
        let cached2_meta = fs::symlink_metadata(pin2.path()).unwrap();
        let src2_meta_after = fs::symlink_metadata(&src2).unwrap();
        assert_ne!(cached2_meta.ino(), src2_meta.ino());
        assert_eq!(cached2_meta.permissions().mode() & 0o777, 0o444);
        assert_eq!(src2_meta_after.permissions().mode() & 0o777, 0o755);
    }

    #[test]
    fn lru_eviction_order_and_pin_protection() {
        let tmp = TempDir::new().unwrap();
        let cap = 20 * MIB;
        let cache = DeltaBaseCache::open(tmp.path(), cap).unwrap();
        let size_7m = (7 * MIB) as usize;

        let d1 = test_digest(31);
        let d2 = test_digest(32);
        let d3 = test_digest(33);
        let src1 = tmp.path().join("s1.bin");
        let src2 = tmp.path().join("s2.bin");
        let src3 = tmp.path().join("s3.bin");
        write_sized_file(&src1, size_7m, 0x51, 0o644);
        write_sized_file(&src2, size_7m, 0x52, 0o644);
        write_sized_file(&src3, size_7m, 0x53, 0o644);

        let p1 = cache
            .ingest_and_pin("ten_a", &d1, &src1, size_7m as u64)
            .unwrap()
            .unwrap();
        drop(p1);
        let p2 = cache
            .ingest_and_pin("ten_a", &d2, &src2, size_7m as u64)
            .unwrap()
            .unwrap();
        drop(p2);

        // Touch d1 via pin, so d2 becomes the oldest unpinned entry.
        let p1_touch = cache.pin("ten_a", &d1).unwrap().unwrap();
        drop(p1_touch);

        // Inserting d3 (total 21 MiB > 20 MiB) should evict d2, keeping d1 and d3.
        let p3 = cache
            .ingest_and_pin("ten_a", &d3, &src3, size_7m as u64)
            .unwrap()
            .unwrap();
        drop(p3);

        assert!(cache.pin("ten_a", &d1).unwrap().is_some());
        assert!(cache.pin("ten_a", &d2).unwrap().is_none());
        assert!(cache.pin("ten_a", &d3).unwrap().is_some());
        assert_eq!(cache.stats().total_bytes, 14 * MIB);

        // Now hold a pin on d1 (older), then touch-and-drop d3 (so d3 is unpinned with a newer
        // last_used_seq than d1), and insert d2 again; pin protection must keep d1 and evict d3.
        let p1_hold = cache.pin("ten_a", &d1).unwrap().unwrap();
        let p3_touch = cache.pin("ten_a", &d3).unwrap().unwrap();
        drop(p3_touch);
        let p2_re = cache
            .ingest_and_pin("ten_a", &d2, &src2, size_7m as u64)
            .unwrap()
            .unwrap();
        drop(p2_re);
        drop(p1_hold);

        assert!(cache.pin("ten_a", &d1).unwrap().is_some());
        assert!(cache.pin("ten_a", &d2).unwrap().is_some());
        assert!(cache.pin("ten_a", &d3).unwrap().is_none());
        assert_eq!(cache.stats().total_bytes, 14 * MIB);
    }

    #[test]
    fn reopen_recovers_entries_and_cleans_stale_tmp() {
        let tmp = TempDir::new().unwrap();
        let cap = 24 * MIB;
        let size_10m = (10 * MIB) as usize;
        let d_a = test_digest(41);
        let d_tmp = test_digest(42);
        let src_a = tmp.path().join("ra.bin");
        let src_tmp = tmp.path().join("rtmp.bin");
        write_sized_file(&src_a, size_10m, 0x61, 0o644);
        write_sized_file(&src_tmp, size_10m, 0x62, 0o644);

        let cache = DeltaBaseCache::open(tmp.path(), cap).unwrap();
        drop(
            cache
                .ingest_and_pin("ten_a", &d_a, &src_a, size_10m as u64)
                .unwrap()
                .unwrap(),
        );
        drop(
            cache
                .ingest_and_pin("tmp", &d_tmp, &src_tmp, size_10m as u64)
                .unwrap()
                .unwrap(),
        );

        let root = cache.root().to_path_buf();
        let leftover_tmp_file = root.join("tmp").join("orphan.tmp");
        let leftover_tmp_dir = root.join("tmp").join("orphan_dir");
        fs::write(&leftover_tmp_file, b"stale").unwrap();
        fs::create_dir_all(&leftover_tmp_dir).unwrap();
        fs::write(leftover_tmp_dir.join("nested"), b"stale").unwrap();

        let stray_symlink = root.join("namespaces").join("ten_a").join(&test_digest(99));
        symlink(&src_a, &stray_symlink).unwrap();
        let zero_byte_file = root.join("namespaces").join("ten_a").join(&test_digest(98));
        fs::write(&zero_byte_file, b"").unwrap();
        drop(cache);

        let reopened = DeltaBaseCache::open(tmp.path(), cap).unwrap();
        assert!(!leftover_tmp_file.exists());
        assert!(!leftover_tmp_dir.exists());
        assert!(fs::symlink_metadata(&stray_symlink).is_err());
        assert!(!zero_byte_file.exists());
        assert_eq!(reopened.stats().entry_count, 2);
        assert_eq!(reopened.stats().total_bytes, 20 * MIB);
        assert!(reopened.pin("ten_a", &d_a).unwrap().is_some());
        assert!(reopened.pin("tmp", &d_tmp).unwrap().is_some());
        drop(reopened);

        // Reopen with smaller cap (16 MiB) triggers eviction of oldest entry.
        let smaller = DeltaBaseCache::open(tmp.path(), 16 * MIB).unwrap();
        assert_eq!(smaller.stats().entry_count, 1);
        assert_eq!(smaller.stats().total_bytes, 10 * MIB);
    }

    #[test]
    fn disabled_cache_under_min_cap_and_oversized_entry() {
        let tmp = TempDir::new().unwrap();
        let d1 = test_digest(51);
        let d_big = test_digest(52);
        let src_small = tmp.path().join("small.bin");
        let src_big = tmp.path().join("big.bin");
        write_sized_file(&src_small, (4 * MIB) as usize, 0x71, 0o644);
        write_sized_file(&src_big, (20 * MIB) as usize, 0x72, 0o644);

        let disabled_zero = DeltaBaseCache::open(tmp.path(), 0).unwrap();
        assert!(!disabled_zero.is_enabled());
        assert_eq!(disabled_zero.max_bytes(), 0);
        assert!(
            disabled_zero
                .ingest_and_pin("ten_a", &d1, &src_small, 4 * MIB)
                .unwrap()
                .is_none()
        );
        assert!(disabled_zero.pin("ten_a", &d1).unwrap().is_none());

        let disabled_under = DeltaBaseCache::open(tmp.path(), 8 * MIB).unwrap();
        assert!(!disabled_under.is_enabled());
        assert!(
            disabled_under
                .ingest_and_pin("ten_a", &d1, &src_small, 4 * MIB)
                .unwrap()
                .is_none()
        );

        let enabled = DeltaBaseCache::open(tmp.path(), 16 * MIB).unwrap();
        assert!(enabled.is_enabled());
        let p_small = enabled
            .ingest_and_pin("ten_a", &d1, &src_small, 4 * MIB)
            .unwrap()
            .unwrap();
        drop(p_small);
        assert!(
            enabled
                .ingest_and_pin("ten_a", &d_big, &src_big, 20 * MIB)
                .unwrap()
                .is_none()
        );
        assert_eq!(enabled.stats().entry_count, 1);
        assert_eq!(enabled.stats().total_bytes, 4 * MIB);
        drop(enabled);

        // Disabled open cleans stale directory without following a symlink at root.
        let disabled_cleanup = DeltaBaseCache::open(tmp.path(), 0).unwrap();
        assert!(!disabled_cleanup.is_enabled());
        assert!(!tmp.path().join(DELTA_BASES_DIR_NAME).exists());

        let target_dir = tmp.path().join("external_target");
        fs::create_dir_all(&target_dir).unwrap();
        let sentinel = target_dir.join("keep.txt");
        fs::write(&sentinel, b"keep").unwrap();
        symlink(&target_dir, tmp.path().join(DELTA_BASES_DIR_NAME)).unwrap();
        let disabled_symlink = DeltaBaseCache::open(tmp.path(), 0).unwrap();
        assert!(!disabled_symlink.is_enabled());
        assert!(
            fs::symlink_metadata(tmp.path().join(DELTA_BASES_DIR_NAME)).is_err(),
            "symlink at delta_bases root should be unlinked"
        );
        assert!(
            sentinel.exists(),
            "symlink target contents must not be deleted"
        );
    }

    #[test]
    fn subtree_cvs_record_before_and_after_ingest_tenant_isolated_and_bounded() {
        let tmp = TempDir::new().unwrap();
        let cache = DeltaBaseCache::open(tmp.path(), 20 * MIB).unwrap();

        let d1 = test_digest(101);
        let d2 = test_digest(102);
        let d3 = test_digest(103);
        let size_12m = (12 * MIB) as usize;
        let src1 = tmp.path().join("bin1.bin");
        let src2 = tmp.path().join("bin2.bin");
        let src3 = tmp.path().join("bin3.bin");
        write_sized_file(&src1, size_12m, 0x11, 0o755);
        write_sized_file(&src2, size_12m, 0x22, 0o755);
        write_sized_file(&src3, size_12m, 0x33, 0o755);

        let cvs_a: Arc<[[u8; 32]]> = Arc::from(vec![[0xAA; 32], [0xBB; 32]]);
        let cvs_b: Arc<[[u8; 32]]> = Arc::from(vec![[0xCC; 32], [0xDD; 32], [0xEE; 32]]);

        // Single-CV slices are a no-op.
        let single_cv: Arc<[[u8; 32]]> = Arc::from(vec![[0x99; 32]]);
        cache.record_subtree_cvs("ten_a", &d3, single_cv);
        assert!(cache.inner.lock().unwrap().pending_subtree_cvs.is_empty());

        // 1. Record subtree_cvs BEFORE ingest_and_pin -> returned pin and subsequent pin() see it.
        cache.record_subtree_cvs("ten_a", &d1, Arc::clone(&cvs_a));
        let pin_a1 = cache
            .ingest_and_pin("ten_a", &d1, &src1, size_12m as u64)
            .unwrap()
            .unwrap();
        assert_eq!(pin_a1.subtree_cvs(), Some(cvs_a.as_ref()));
        drop(pin_a1);
        let pin_a1_again = cache.pin("ten_a", &d1).unwrap().unwrap();
        assert_eq!(pin_a1_again.subtree_cvs(), Some(cvs_a.as_ref()));
        drop(pin_a1_again);

        // 2. Another tenant ("ten_b") with the same digest does NOT see "ten_a"'s subtree_cvs.
        let pin_b1 = cache
            .ingest_and_pin("ten_b", &d1, &src1, size_12m as u64)
            .unwrap()
            .unwrap();
        assert!(pin_b1.subtree_cvs().is_none());
        drop(pin_b1);

        // 3. Record subtree_cvs AFTER ingest_and_pin -> subsequent pin() returns the recorded CVs.
        let pin_a2 = cache
            .ingest_and_pin("ten_a", &d2, &src2, size_12m as u64)
            .unwrap()
            .unwrap();
        assert!(pin_a2.subtree_cvs().is_none());
        drop(pin_a2);
        cache.record_subtree_cvs("ten_a", &d2, Arc::clone(&cvs_b));
        let pin_a2_after = cache.pin("ten_a", &d2).unwrap().unwrap();
        assert_eq!(pin_a2_after.subtree_cvs(), Some(cvs_b.as_ref()));
        drop(pin_a2_after);

        // 4. Insert MAX_PENDING_SUBTREE_CVS + 5 pending digests -> bounded and oldest evicted.
        let total_pending = MAX_PENDING_SUBTREE_CVS + 5;
        let pending_digests: Vec<String> = (0..total_pending)
            .map(|i| {
                let mut h = blake3::Hasher::new();
                h.update(&i.to_le_bytes());
                h.finalize().to_hex().to_string()
            })
            .collect();
        for (i, dig) in pending_digests.iter().enumerate() {
            let cv: Arc<[[u8; 32]]> = Arc::from(vec![[i as u8; 32], [(i as u8).wrapping_add(1); 32]]);
            cache.record_subtree_cvs("ten_a", dig, cv);
        }
        {
            let inner = cache.inner.lock().unwrap();
            assert!(inner.pending_subtree_cvs.len() <= MAX_PENDING_SUBTREE_CVS);
            assert_eq!(inner.pending_subtree_cvs.len(), MAX_PENDING_SUBTREE_CVS);
            for old_dig in &pending_digests[..5] {
                let k = DeltaBaseKey {
                    tenant_namespace: "ten_a".to_string(),
                    digest: old_dig.clone(),
                };
                assert!(
                    !inner.pending_subtree_cvs.contains_key(&k),
                    "oldest pending subtree CV {old_dig} should have been evicted"
                );
            }
            for recent_dig in &pending_digests[5..] {
                let k = DeltaBaseKey {
                    tenant_namespace: "ten_a".to_string(),
                    digest: recent_dig.clone(),
                };
                assert!(
                    inner.pending_subtree_cvs.contains_key(&k),
                    "recent pending subtree CV {recent_dig} should remain"
                );
            }
        }

        // 5. When CacheEntry is LRU-evicted, re-ingesting without recording starts with None.
        // Ingesting d3 (12 MiB) evicts d2 (12 MiB) under the 20 MiB cap; re-ingesting d2 without recording must clear subtree_cvs.
        let pin_a3 = cache
            .ingest_and_pin("ten_a", &d3, &src3, size_12m as u64)
            .unwrap()
            .unwrap();
        drop(pin_a3);
        // d2 was 12 MiB and d3 is 12 MiB -> d2 was already evicted by d3 under 20 MiB cap!
        assert!(cache.pin("ten_a", &d2).unwrap().is_none());
        let pin_a2_reingested = cache
            .ingest_and_pin("ten_a", &d2, &src2, size_12m as u64)
            .unwrap()
            .unwrap();
        assert!(pin_a2_reingested.subtree_cvs().is_none());
    }

    #[test]
    fn async_eviction_immediately_removes_namespace_entry_and_cleans_tmp() {
        let tmp = TempDir::new().unwrap();
        let cap = 16 * MIB;
        let cache = DeltaBaseCache::open(tmp.path(), cap).unwrap();
        let size_10m = (10 * MIB) as usize;

        let d1 = test_digest(111);
        let d2 = test_digest(112);
        let src1 = tmp.path().join("evict_src1.bin");
        let src2 = tmp.path().join("evict_src2.bin");
        write_sized_file(&src1, size_10m, 0x81, 0o644);
        write_sized_file(&src2, size_10m, 0x82, 0o644);

        let p1 = cache
            .ingest_and_pin("ten_a", &d1, &src1, size_10m as u64)
            .unwrap()
            .unwrap();
        let path_d1 = p1.path().to_path_buf();
        drop(p1);

        // 1. Ingesting d2 evicts d1: namespace entry must be gone immediately upon return.
        let p2 = cache
            .ingest_and_pin("ten_a", &d2, &src2, size_10m as u64)
            .unwrap()
            .unwrap();
        assert!(!path_d1.exists());
        assert!(cache.pin("ten_a", &d1).unwrap().is_none());

        // 2. Background delta-base-unlink thread drains tmp_dir.
        let tmp_dir = cache.root().join(DELTA_BASES_TMP_DIR_NAME);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            let empty = fs::read_dir(&tmp_dir).unwrap().next().is_none();
            if empty {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "tmp_dir was not drained by background unlink worker in time"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }

        // 3. Re-ingest d1 (evicting d2 after dropping d2's pin) cleanly with zero race.
        drop(p2);
        let p1_re = cache
            .ingest_and_pin("ten_a", &d1, &src1, size_10m as u64)
            .unwrap()
            .unwrap();
        assert!(p1_re.path().is_file());
        assert!(cache.pin("ten_a", &d2).unwrap().is_none());

        // 4. Drop d1's pin and drop cache; tmp_dir must be empty immediately after drop(cache)
        // before reopening, and reopen must succeed cleanly with d1 recovered.
        drop(p1_re);
        drop(cache);
        assert!(
            fs::read_dir(&tmp_dir).unwrap().next().is_none(),
            "DeltaBaseCache::drop should drain pending tmp unlinks before returning"
        );

        let reopened = DeltaBaseCache::open(tmp.path(), cap).unwrap();
        assert!(reopened.pin("ten_a", &d1).unwrap().is_some());
        assert!(fs::read_dir(&tmp_dir).unwrap().next().is_none());
    }
}
