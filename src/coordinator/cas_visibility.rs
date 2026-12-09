use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Context;
use rusqlite::{Connection, params};

const PUBLIC_NAMESPACE: &str = "public";

const UPSERT_VISIBILITY_SQL: &str = "INSERT INTO cas_visibility (
        namespace, digest, size_bytes, last_accessed_ns
    ) VALUES (?1, ?2, ?3, ?4)
    ON CONFLICT(namespace, digest) DO UPDATE SET
        size_bytes = excluded.size_bytes,
        last_accessed_ns = excluded.last_accessed_ns";

#[derive(Default)]
struct VisibilityCache {
    by_digest: HashMap<String, HashSet<String>>,
    ns_stats: HashMap<String, (u64, u64)>,
    ns_blob_sizes: HashMap<(String, String), u64>,
}

impl VisibilityCache {
    fn record(&mut self, namespace: &str, digest: &str, size_bytes: u64) {
        let key = (namespace.to_string(), digest.to_string());
        if let Some(prev_size) = self.ns_blob_sizes.get_mut(&key) {
            if *prev_size != size_bytes {
                if let Some(stats) = self.ns_stats.get_mut(namespace) {
                    stats.1 = stats
                        .1
                        .saturating_sub(*prev_size)
                        .saturating_add(size_bytes);
                }
                *prev_size = size_bytes;
            }
            return;
        }

        self.ns_blob_sizes.insert(key, size_bytes);
        self.by_digest
            .entry(digest.to_string())
            .or_default()
            .insert(namespace.to_string());
        let stats = self.ns_stats.entry(namespace.to_string()).or_insert((0, 0));
        stats.0 = stats.0.saturating_add(1);
        stats.1 = stats.1.saturating_add(size_bytes);
    }

    fn remove_digest(&mut self, digest: &str) -> usize {
        let Some(namespaces) = self.by_digest.remove(digest) else {
            return 0;
        };
        let removed = namespaces.len();
        for ns in namespaces {
            if let Some(size_bytes) = self.ns_blob_sizes.remove(&(ns.clone(), digest.to_string()))
                && let Some(stats) = self.ns_stats.get_mut(&ns)
            {
                stats.0 = stats.0.saturating_sub(1);
                stats.1 = stats.1.saturating_sub(size_bytes);
                if stats.0 == 0 {
                    self.ns_stats.remove(&ns);
                }
            }
        }
        removed
    }
}

/// Durable SQLite + in-memory `(namespace, digest)` visibility index for CAS blobs.
///
/// Lock ordering: write methods always acquire `db` BEFORE `cache`; read methods
/// only acquire `cache.read()`.
pub struct CasVisibilityStore {
    db: Mutex<Connection>,
    cache: RwLock<VisibilityCache>,
}

impl fmt::Debug for CasVisibilityStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (tracked_digests, tracked_namespaces) = self
            .cache
            .read()
            .map(|c| (c.by_digest.len(), c.ns_stats.len()))
            .unwrap_or((0, 0));
        f.debug_struct("CasVisibilityStore")
            .field("tracked_digests", &tracked_digests)
            .field("tracked_namespaces", &tracked_namespaces)
            .finish()
    }
}

fn system_now_ns() -> i64 {
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    i64::try_from(ns).unwrap_or(i64::MAX)
}

fn size_to_sql_i64(size_bytes: u64) -> anyhow::Result<i64> {
    i64::try_from(size_bytes)
        .map_err(|_| anyhow::anyhow!("cas_visibility size_bytes ({size_bytes}) exceeds i64::MAX"))
}

impl CasVisibilityStore {
    /// Opens (or initializes) the SQLite visibility store at `path` with `0o600` permissions
    /// on Unix and preloads all visibility rows into memory.
    pub fn open(path: &Path) -> anyhow::Result<Arc<Self>> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).with_context(|| {
                format!(
                    "failed to create cas visibility db directory {}",
                    parent.display()
                )
            })?;
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let _ = fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(false)
                .mode(0o600)
                .open(path)
                .with_context(|| {
                    format!(
                        "failed to create cas visibility db file {} with mode 0600",
                        path.display()
                    )
                })?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).with_context(|| {
                format!("failed to enforce 0600 permissions on {}", path.display())
            })?;
        }

        let conn = Connection::open(path)
            .with_context(|| format!("failed to open cas visibility db {}", path.display()))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;

             CREATE TABLE IF NOT EXISTS cas_visibility (
                 namespace TEXT NOT NULL,
                 digest TEXT NOT NULL,
                 size_bytes INTEGER NOT NULL,
                 last_accessed_ns INTEGER NOT NULL,
                 PRIMARY KEY (namespace, digest)
             );
             CREATE INDEX IF NOT EXISTS idx_cas_visibility_digest ON cas_visibility(digest);
             CREATE INDEX IF NOT EXISTS idx_cas_visibility_ns_lru ON cas_visibility(namespace, last_accessed_ns);",
        )
        .with_context(|| {
            format!(
                "failed to initialize cas_visibility schema in {}",
                path.display()
            )
        })?;

        let mut cache = VisibilityCache::default();
        {
            let mut stmt =
                conn.prepare("SELECT namespace, digest, size_bytes FROM cas_visibility")?;
            let rows = stmt.query_map([], |row| {
                let namespace: String = row.get(0)?;
                let digest: String = row.get(1)?;
                let size_raw: i64 = row.get(2)?;
                Ok((namespace, digest, size_raw))
            })?;
            for row in rows {
                let (namespace, digest, size_raw) = row?;
                let size_bytes = u64::try_from(size_raw).with_context(|| {
                    format!("negative size_bytes {size_raw} in cas_visibility")
                })?;
                if !namespace.is_empty() {
                    cache.record(&namespace, &digest, size_bytes);
                }
            }
        }

        Ok(Arc::new(Self {
            db: Mutex::new(conn),
            cache: RwLock::new(cache),
        }))
    }

    /// Prunes all rows whose `digest` is not in `live_digests`; returns number of pruned
    /// `(namespace, digest)` rows.
    pub fn reconcile_with_cas(&self, live_digests: &HashSet<String>) -> anyhow::Result<usize> {
        let mut conn = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("cas_visibility db mutex poisoned"))?;

        let stale_digests = {
            let mut stmt = conn.prepare("SELECT DISTINCT digest FROM cas_visibility")?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
            let mut stale = Vec::new();
            for row in rows {
                let digest = row?;
                if !live_digests.contains(&digest) {
                    stale.push(digest);
                }
            }
            stale
        };

        if stale_digests.is_empty() {
            return Ok(0);
        }

        let tx = conn.transaction()?;
        let mut pruned = 0usize;
        {
            let mut del_stmt = tx.prepare("DELETE FROM cas_visibility WHERE digest = ?1")?;
            for digest in &stale_digests {
                pruned += del_stmt.execute(params![digest])?;
            }
        }
        tx.commit()?;

        let mut cache = self
            .cache
            .write()
            .map_err(|_| anyhow::anyhow!("cas_visibility cache lock poisoned"))?;
        for digest in &stale_digests {
            cache.remove_digest(digest);
        }

        Ok(pruned)
    }

    /// Returns `false` if `namespace.is_empty()`. Otherwise returns `true` iff
    /// `(namespace, digest)` OR `("public", digest)` is tracked.
    pub fn is_visible(&self, namespace: &str, digest: &str) -> bool {
        if namespace.is_empty() {
            return false;
        }
        let Ok(cache) = self.cache.read() else {
            return false;
        };
        cache
            .by_digest
            .get(digest)
            .is_some_and(|namespaces| {
                namespaces.contains(namespace) || namespaces.contains(PUBLIC_NAMESPACE)
            })
    }

    /// Returns `true` iff `("public", digest)` is tracked.
    pub fn is_public(&self, digest: &str) -> bool {
        let Ok(cache) = self.cache.read() else {
            return false;
        };
        cache
            .by_digest
            .get(digest)
            .is_some_and(|namespaces| namespaces.contains(PUBLIC_NAMESPACE))
    }

    /// Records `(namespace, digest, size_bytes)`. Duplicate `(namespace, digest)` updates
    /// `last_accessed_ns` without double-counting `ns_stats` (if size differs, adjusts `ns_stats`
    /// delta). Rejects empty `namespace` or `size_bytes > i64::MAX as u64`.
    pub fn record_blob(&self, namespace: &str, digest: &str, size_bytes: u64) -> anyhow::Result<()> {
        anyhow::ensure!(!namespace.is_empty(), "cas_visibility namespace must not be empty");
        let size_i64 = size_to_sql_i64(size_bytes)?;
        let now_ns = system_now_ns();

        let conn = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("cas_visibility db mutex poisoned"))?;
        conn.execute(
            UPSERT_VISIBILITY_SQL,
            params![namespace, digest, size_i64, now_ns],
        )?;

        let mut cache = self
            .cache
            .write()
            .map_err(|_| anyhow::anyhow!("cas_visibility cache lock poisoned"))?;
        cache.record(namespace, digest, size_bytes);
        Ok(())
    }

    /// Records a batch of `(digest, size_bytes)` in a single SQLite transaction.
    pub fn record_blobs_batch(&self, namespace: &str, blobs: &[(String, u64)]) -> anyhow::Result<()> {
        anyhow::ensure!(!namespace.is_empty(), "cas_visibility namespace must not be empty");
        let mut validated = Vec::with_capacity(blobs.len());
        for (digest, size_bytes) in blobs {
            validated.push((digest.as_str(), *size_bytes, size_to_sql_i64(*size_bytes)?));
        }
        if validated.is_empty() {
            return Ok(());
        }

        let now_ns = system_now_ns();
        let mut conn = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("cas_visibility db mutex poisoned"))?;
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare(UPSERT_VISIBILITY_SQL)?;
            for (digest, _, size_i64) in &validated {
                stmt.execute(params![namespace, digest, size_i64, now_ns])?;
            }
        }
        tx.commit()?;

        let mut cache = self
            .cache
            .write()
            .map_err(|_| anyhow::anyhow!("cas_visibility cache lock poisoned"))?;
        for (digest, size_bytes, _) in validated {
            cache.record(namespace, digest, size_bytes);
        }
        Ok(())
    }

    /// Deletes all visibility rows for any digest in `digests` in a single transaction,
    /// updating `ns_stats`; returns number of deleted rows.
    pub fn remove_evicted_digests(&self, digests: &[String]) -> anyhow::Result<usize> {
        if digests.is_empty() {
            return Ok(0);
        }

        let mut conn = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("cas_visibility db mutex poisoned"))?;

        let present_digests: Vec<String> = {
            let cache = self
                .cache
                .read()
                .map_err(|_| anyhow::anyhow!("cas_visibility cache lock poisoned"))?;
            let mut seen = HashSet::new();
            let mut out = Vec::new();
            for digest in digests {
                if cache.by_digest.contains_key(digest) && seen.insert(digest.as_str()) {
                    out.push(digest.clone());
                }
            }
            out
        };

        if present_digests.is_empty() {
            return Ok(0);
        }

        let tx = conn.transaction()?;
        let mut deleted = 0usize;
        {
            let mut del_stmt = tx.prepare("DELETE FROM cas_visibility WHERE digest = ?1")?;
            for digest in &present_digests {
                deleted += del_stmt.execute(params![digest])?;
            }
        }
        tx.commit()?;

        let mut cache = self
            .cache
            .write()
            .map_err(|_| anyhow::anyhow!("cas_visibility cache lock poisoned"))?;
        for digest in &present_digests {
            cache.remove_digest(digest);
        }

        Ok(deleted)
    }

    /// Returns `(blob_count, total_bytes)` strictly for `namespace` (not including `"public"`
    /// unless `namespace == "public"`).
    pub fn namespace_stats(&self, namespace: &str) -> (u64, u64) {
        if namespace.is_empty() {
            return (0, 0);
        }
        let Ok(cache) = self.cache.read() else {
            return (0, 0);
        };
        cache.ns_stats.get(namespace).copied().unwrap_or((0, 0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn visibility_record_public_reconcile_evict_stats_and_reload() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("coordinator").join("cas-visibility.db");

        let store = CasVisibilityStore::open(&db_path).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Validation rejections.
        assert!(store.record_blob("", "d1", 10).is_err());
        assert!(store.record_blob("acme", "d1", (i64::MAX as u64) + 1).is_err());
        assert!(store.record_blobs_batch("", &[("d1".to_string(), 10)]).is_err());
        assert!(
            store
                .record_blobs_batch(
                    "acme",
                    &[
                        ("d_ok".to_string(), 10),
                        ("d_too_big".to_string(), (i64::MAX as u64) + 1),
                    ],
                )
                .is_err()
        );
        // Failed batch must not partially commit d_ok.
        assert!(!store.is_visible("acme", "d_ok"));

        // Empty batch is a valid no-op for non-empty namespace.
        store.record_blobs_batch("acme", &[]).unwrap();

        // Tenant-private isolation & public readability.
        store.record_blob("acme", "d_acme_1", 100).unwrap();
        store.record_blob("acme", "d_shared", 250).unwrap();
        store.record_blob("globex", "d_shared", 250).unwrap();
        store.record_blob(PUBLIC_NAMESPACE, "d_pub", 500).unwrap();

        assert!(store.is_visible("acme", "d_acme_1"));
        assert!(!store.is_visible("globex", "d_acme_1"));
        assert!(store.is_visible("acme", "d_shared"));
        assert!(store.is_visible("globex", "d_shared"));
        assert!(!store.is_public("d_acme_1"));
        assert!(!store.is_public("d_shared"));
        assert!(store.is_public("d_pub"));
        assert!(store.is_visible("acme", "d_pub"));
        assert!(store.is_visible("globex", "d_pub"));
        assert!(store.is_visible(PUBLIC_NAMESPACE, "d_pub"));
        assert!(!store.is_visible("", "d_pub"));
        assert!(!store.is_visible("", "d_acme_1"));

        assert_eq!(store.namespace_stats("acme"), (2, 350));
        assert_eq!(store.namespace_stats("globex"), (1, 250));
        assert_eq!(store.namespace_stats(PUBLIC_NAMESPACE), (1, 500));
        assert_eq!(store.namespace_stats(""), (0, 0));

        // Idempotent duplicate record_blob & record_blobs_batch keep stats exact.
        store.record_blob("acme", "d_acme_1", 100).unwrap();
        assert_eq!(store.namespace_stats("acme"), (2, 350));

        store
            .record_blobs_batch(
                "acme",
                &[
                    ("d_acme_1".to_string(), 100),
                    ("d_acme_2".to_string(), 150),
                ],
            )
            .unwrap();
        assert_eq!(store.namespace_stats("acme"), (3, 500));

        // Duplicate insert with updated size adjusts total_bytes without changing blob_count.
        store.record_blob("acme", "d_acme_2", 200).unwrap();
        assert_eq!(store.namespace_stats("acme"), (3, 550));

        // Reconcile prunes digests absent from CAS (d_shared has 2 namespace rows).
        let live: HashSet<String> = ["d_acme_1", "d_acme_2", "d_pub"]
            .into_iter()
            .map(str::to_string)
            .collect();
        let pruned = store.reconcile_with_cas(&live).unwrap();
        assert_eq!(pruned, 2);
        assert!(!store.is_visible("acme", "d_shared"));
        assert!(!store.is_visible("globex", "d_shared"));
        assert_eq!(store.namespace_stats("acme"), (2, 300));
        assert_eq!(store.namespace_stats("globex"), (0, 0));
        assert_eq!(store.namespace_stats(PUBLIC_NAMESPACE), (1, 500));

        // Reload from SQLite and verify durability.
        drop(store);
        let reloaded = CasVisibilityStore::open(&db_path).unwrap();
        assert!(reloaded.is_visible("acme", "d_acme_1"));
        assert!(reloaded.is_visible("acme", "d_acme_2"));
        assert!(!reloaded.is_visible("acme", "d_shared"));
        assert!(reloaded.is_public("d_pub"));
        assert!(reloaded.is_visible("globex", "d_pub"));
        assert_eq!(reloaded.namespace_stats("acme"), (2, 300));
        assert_eq!(reloaded.namespace_stats("globex"), (0, 0));
        assert_eq!(reloaded.namespace_stats(PUBLIC_NAMESPACE), (1, 500));

        let debug_str = format!("{reloaded:?}");
        assert!(debug_str.contains("tracked_digests: 3"));
        assert!(debug_str.contains("tracked_namespaces: 2"));

        // Eviction pruning removes matching digests and updates stats.
        let evicted = reloaded
            .remove_evicted_digests(&[
                "d_acme_1".to_string(),
                "d_missing".to_string(),
                "d_acme_1".to_string(),
            ])
            .unwrap();
        assert_eq!(evicted, 1);
        assert!(!reloaded.is_visible("acme", "d_acme_1"));
        assert!(reloaded.is_visible("acme", "d_acme_2"));
        assert_eq!(reloaded.namespace_stats("acme"), (1, 200));
        assert_eq!(reloaded.remove_evicted_digests(&[]).unwrap(), 0);
        assert_eq!(
            reloaded
                .remove_evicted_digests(&["d_never_existed".to_string()])
                .unwrap(),
            0
        );
    }
}
