use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Context;
use rusqlite::{Connection, OptionalExtension, params};

const PUBLIC_NAMESPACE: &str = "public";

const UPSERT_VISIBILITY_SQL: &str = "INSERT INTO cas_visibility (
        namespace, digest, size_bytes, last_accessed_ns, is_linked_binary
    ) VALUES (?1, ?2, ?3, ?4, ?5)
    ON CONFLICT(namespace, digest) DO UPDATE SET
        size_bytes = excluded.size_bytes,
        last_accessed_ns = excluded.last_accessed_ns,
        is_linked_binary = MIN(cas_visibility.is_linked_binary, excluded.is_linked_binary)";

const UPSERT_DTLTO_VISIBILITY_SQL: &str = "INSERT INTO dtlto_cas_visibility (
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
    dtlto_by_digest: HashMap<String, HashSet<String>>,
    dtlto_ns_stats: HashMap<String, (u64, u64)>,
    dtlto_ns_blob_sizes: HashMap<(String, String), u64>,
}

fn record_in_class(
    by_digest: &mut HashMap<String, HashSet<String>>,
    ns_stats: &mut HashMap<String, (u64, u64)>,
    ns_blob_sizes: &mut HashMap<(String, String), u64>,
    namespace: &str,
    digest: &str,
    size_bytes: u64,
) {
    let key = (namespace.to_string(), digest.to_string());
    if let Some(prev_size) = ns_blob_sizes.get_mut(&key) {
        if *prev_size != size_bytes {
            if let Some(stats) = ns_stats.get_mut(namespace) {
                stats.1 = stats
                    .1
                    .saturating_sub(*prev_size)
                    .saturating_add(size_bytes);
            }
            *prev_size = size_bytes;
        }
        return;
    }

    ns_blob_sizes.insert(key, size_bytes);
    by_digest
        .entry(digest.to_string())
        .or_default()
        .insert(namespace.to_string());
    let stats = ns_stats.entry(namespace.to_string()).or_insert((0, 0));
    stats.0 = stats.0.saturating_add(1);
    stats.1 = stats.1.saturating_add(size_bytes);
}

fn remove_digest_in_class(
    by_digest: &mut HashMap<String, HashSet<String>>,
    ns_stats: &mut HashMap<String, (u64, u64)>,
    ns_blob_sizes: &mut HashMap<(String, String), u64>,
    digest: &str,
) -> usize {
    let Some(namespaces) = by_digest.remove(digest) else {
        return 0;
    };
    let removed = namespaces.len();
    for ns in namespaces {
        if let Some(size_bytes) = ns_blob_sizes.remove(&(ns.clone(), digest.to_string()))
            && let Some(stats) = ns_stats.get_mut(&ns)
        {
            stats.0 = stats.0.saturating_sub(1);
            stats.1 = stats.1.saturating_sub(size_bytes);
            if stats.0 == 0 {
                ns_stats.remove(&ns);
            }
        }
    }
    removed
}

fn remove_namespace_digest_in_class(
    by_digest: &mut HashMap<String, HashSet<String>>,
    ns_stats: &mut HashMap<String, (u64, u64)>,
    ns_blob_sizes: &mut HashMap<(String, String), u64>,
    namespace: &str,
    digest: &str,
) -> Option<u64> {
    let removed_size = ns_blob_sizes.remove(&(namespace.to_string(), digest.to_string()));
    if let Some(size_bytes) = removed_size
        && let Some(stats) = ns_stats.get_mut(namespace)
    {
        stats.0 = stats.0.saturating_sub(1);
        stats.1 = stats.1.saturating_sub(size_bytes);
        if stats.0 == 0 {
            ns_stats.remove(namespace);
        }
    }
    if let Some(namespaces) = by_digest.get_mut(digest) {
        namespaces.remove(namespace);
        if namespaces.is_empty() {
            by_digest.remove(digest);
        }
    }
    removed_size
}

impl VisibilityCache {
    fn is_referenced(&self, digest: &str) -> bool {
        self.by_digest
            .get(digest)
            .is_some_and(|namespaces| !namespaces.is_empty())
            || self
                .dtlto_by_digest
                .get(digest)
                .is_some_and(|namespaces| !namespaces.is_empty())
    }

    fn record(&mut self, namespace: &str, digest: &str, size_bytes: u64) {
        record_in_class(
            &mut self.by_digest,
            &mut self.ns_stats,
            &mut self.ns_blob_sizes,
            namespace,
            digest,
            size_bytes,
        );
    }

    fn record_dtlto(&mut self, namespace: &str, digest: &str, size_bytes: u64) {
        record_in_class(
            &mut self.dtlto_by_digest,
            &mut self.dtlto_ns_stats,
            &mut self.dtlto_ns_blob_sizes,
            namespace,
            digest,
            size_bytes,
        );
    }

    fn remove_digest(&mut self, digest: &str) -> usize {
        remove_digest_in_class(
            &mut self.by_digest,
            &mut self.ns_stats,
            &mut self.ns_blob_sizes,
            digest,
        )
    }

    fn remove_dtlto_digest(&mut self, digest: &str) -> usize {
        remove_digest_in_class(
            &mut self.dtlto_by_digest,
            &mut self.dtlto_ns_stats,
            &mut self.dtlto_ns_blob_sizes,
            digest,
        )
    }

    fn remove_namespace_digest_maps_only(&mut self, namespace: &str, digest: &str) -> Option<u64> {
        remove_namespace_digest_in_class(
            &mut self.by_digest,
            &mut self.ns_stats,
            &mut self.ns_blob_sizes,
            namespace,
            digest,
        )
    }

    fn remove_dtlto_namespace_digest_maps_only(
        &mut self,
        namespace: &str,
        digest: &str,
    ) -> Option<u64> {
        remove_namespace_digest_in_class(
            &mut self.dtlto_by_digest,
            &mut self.dtlto_ns_stats,
            &mut self.dtlto_ns_blob_sizes,
            namespace,
            digest,
        )
    }

    fn remove_namespace_digest(&mut self, namespace: &str, digest: &str) -> (Option<u64>, bool) {
        let removed_size = self.remove_namespace_digest_maps_only(namespace, digest);
        let is_now_unreferenced = !self.is_referenced(digest);
        (removed_size, is_now_unreferenced)
    }

    fn remove_dtlto_namespace_digest(
        &mut self,
        namespace: &str,
        digest: &str,
    ) -> (Option<u64>, bool) {
        let removed_size = self.remove_dtlto_namespace_digest_maps_only(namespace, digest);
        let is_now_unreferenced = !self.is_referenced(digest);
        (removed_size, is_now_unreferenced)
    }
}

struct VisibilityDb {
    conn: Connection,
    last_ts_ns: i64,
}

fn next_ts_ns_val(last_ts_ns: &mut i64) -> i64 {
    let now = system_now_ns();
    let ts = now.max(last_ts_ns.saturating_add(1));
    *last_ts_ns = ts;
    ts
}

fn next_ts_ns(db: &mut VisibilityDb) -> i64 {
    next_ts_ns_val(&mut db.last_ts_ns)
}

/// Durable SQLite + in-memory `(namespace, digest)` visibility index for CAS blobs.
///
/// Lock ordering: write methods always acquire `db` BEFORE `cache`; read methods
/// only acquire `cache.read()`.
pub struct CasVisibilityStore {
    db: Mutex<VisibilityDb>,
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
             PRAGMA wal_autocheckpoint = 0;

             CREATE TABLE IF NOT EXISTS cas_visibility (
                 namespace TEXT NOT NULL,
                 digest TEXT NOT NULL,
                 size_bytes INTEGER NOT NULL,
                 last_accessed_ns INTEGER NOT NULL,
                 is_linked_binary INTEGER NOT NULL DEFAULT 0,
                 PRIMARY KEY (namespace, digest)
             );
             CREATE INDEX IF NOT EXISTS idx_cas_visibility_digest ON cas_visibility(digest);
             CREATE INDEX IF NOT EXISTS idx_cas_visibility_ns_lru ON cas_visibility(namespace, last_accessed_ns);

             CREATE TABLE IF NOT EXISTS dtlto_cas_visibility (
                 namespace TEXT NOT NULL,
                 digest TEXT NOT NULL,
                 size_bytes INTEGER NOT NULL,
                 last_accessed_ns INTEGER NOT NULL,
                 PRIMARY KEY (namespace, digest)
             );
             CREATE INDEX IF NOT EXISTS idx_dtlto_cas_vis_digest ON dtlto_cas_visibility(digest);
             CREATE INDEX IF NOT EXISTS idx_dtlto_cas_vis_ns_lru ON dtlto_cas_visibility(namespace, last_accessed_ns);",
        )
        .with_context(|| {
            format!(
                "failed to initialize cas_visibility schema in {}",
                path.display()
            )
        })?;

        let has_is_linked_binary = {
            let mut stmt = conn.prepare("PRAGMA table_info(cas_visibility)")?;
            let cols: Vec<String> = stmt
                .query_map([], |row| row.get::<_, String>(1))?
                .collect::<Result<Vec<_>, _>>()?;
            cols.iter().any(|c| c == "is_linked_binary")
        };
        if !has_is_linked_binary {
            conn.execute_batch(
                "ALTER TABLE cas_visibility ADD COLUMN is_linked_binary INTEGER NOT NULL DEFAULT 0;",
            )
            .with_context(|| {
                format!(
                    "failed to migrate cas_visibility schema in {}",
                    path.display()
                )
            })?;
        }
        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_cas_visibility_ns_evict
                 ON cas_visibility(namespace, is_linked_binary DESC, last_accessed_ns ASC);",
        )
        .with_context(|| {
            format!(
                "failed to create cas_visibility eviction index in {}",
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
        {
            let mut stmt =
                conn.prepare("SELECT namespace, digest, size_bytes FROM dtlto_cas_visibility")?;
            let rows = stmt.query_map([], |row| {
                let namespace: String = row.get(0)?;
                let digest: String = row.get(1)?;
                let size_raw: i64 = row.get(2)?;
                Ok((namespace, digest, size_raw))
            })?;
            for row in rows {
                let (namespace, digest, size_raw) = row?;
                let size_bytes = u64::try_from(size_raw).with_context(|| {
                    format!("negative size_bytes {size_raw} in dtlto_cas_visibility")
                })?;
                if !namespace.is_empty() && namespace != PUBLIC_NAMESPACE {
                    cache.record_dtlto(&namespace, &digest, size_bytes);
                }
            }
        }

        let last_ts_ns: i64 = conn.query_row(
            "SELECT MAX(ts) FROM (
                 SELECT COALESCE(MAX(last_accessed_ns), 0) AS ts FROM cas_visibility
                 UNION ALL
                 SELECT COALESCE(MAX(last_accessed_ns), 0) AS ts FROM dtlto_cas_visibility
             )",
            [],
            |row| row.get(0),
        )?;

        Ok(Arc::new(Self {
            db: Mutex::new(VisibilityDb { conn, last_ts_ns }),
            cache: RwLock::new(cache),
        }))
    }

    /// Prunes all rows whose `digest` is not in `live_digests` from both `cas_visibility`
    /// and `dtlto_cas_visibility`; returns number of pruned `(namespace, digest)` rows.
    pub fn reconcile_with_cas(&self, live_digests: &HashSet<String>) -> anyhow::Result<usize> {
        let mut db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("cas_visibility db mutex poisoned"))?;

        let stale_cas_digests = {
            let mut stmt = db.conn.prepare("SELECT DISTINCT digest FROM cas_visibility")?;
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
        let stale_dtlto_digests = {
            let mut stmt = db
                .conn
                .prepare("SELECT DISTINCT digest FROM dtlto_cas_visibility")?;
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

        if stale_cas_digests.is_empty() && stale_dtlto_digests.is_empty() {
            return Ok(0);
        }

        let tx = db.conn.transaction()?;
        let mut pruned = 0usize;
        if !stale_cas_digests.is_empty() {
            let mut del_stmt = tx.prepare("DELETE FROM cas_visibility WHERE digest = ?1")?;
            for digest in &stale_cas_digests {
                pruned += del_stmt.execute(params![digest])?;
            }
        }
        if !stale_dtlto_digests.is_empty() {
            let mut del_stmt = tx.prepare("DELETE FROM dtlto_cas_visibility WHERE digest = ?1")?;
            for digest in &stale_dtlto_digests {
                pruned += del_stmt.execute(params![digest])?;
            }
        }
        tx.commit()?;

        let mut cache = self
            .cache
            .write()
            .map_err(|_| anyhow::anyhow!("cas_visibility cache lock poisoned"))?;
        for digest in &stale_cas_digests {
            cache.remove_digest(digest);
        }
        for digest in &stale_dtlto_digests {
            cache.remove_dtlto_digest(digest);
        }

        Ok(pruned)
    }

    pub fn checkpoint_passive(&self) -> anyhow::Result<()> {
        let db = self.db.lock().unwrap_or_else(|p| p.into_inner());
        db.conn
            .execute_batch("PRAGMA wal_checkpoint(PASSIVE);")
            .context("cas visibility wal_checkpoint(PASSIVE) failed")?;
        Ok(())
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

    /// Returns `true` iff at least one namespace currently references `digest` in either
    /// `cas_visibility` or `dtlto_cas_visibility`
    /// (acquires `cache.read()` only — safe inside `CasStore::delete_if_unpinned_if`!).
    pub fn is_referenced(&self, digest: &str) -> bool {
        let Ok(cache) = self.cache.read() else {
            return true;
        };
        cache.is_referenced(digest)
    }

    /// Records `(namespace, digest, size_bytes)` with `is_linked_binary = false`.
    /// Duplicate `(namespace, digest)` updates `last_accessed_ns` without double-counting
    /// `ns_stats` (if size differs, adjusts `ns_stats` delta). Rejects empty `namespace` or
    /// `size_bytes > i64::MAX as u64`.
    pub fn record_blob(&self, namespace: &str, digest: &str, size_bytes: u64) -> anyhow::Result<()> {
        self.record_blob_with_kind(namespace, digest, size_bytes, false)
    }

    /// Records `(namespace, digest, size_bytes)` tagging whether the blob came from a linked
    /// binary output. On conflict, `is_linked_binary` preserves `0` via `MIN` so shared
    /// non-binary dependency blobs are never reclassified as binary-only.
    pub fn record_blob_with_kind(
        &self,
        namespace: &str,
        digest: &str,
        size_bytes: u64,
        is_linked_binary: bool,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(!namespace.is_empty(), "cas_visibility namespace must not be empty");
        let size_i64 = size_to_sql_i64(size_bytes)?;
        let kind_i64 = i64::from(is_linked_binary);

        let mut db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("cas_visibility db mutex poisoned"))?;
        let ts_ns = next_ts_ns(&mut db);
        db.conn.execute(
            UPSERT_VISIBILITY_SQL,
            params![namespace, digest, size_i64, ts_ns, kind_i64],
        )?;

        let mut cache = self
            .cache
            .write()
            .map_err(|_| anyhow::anyhow!("cas_visibility cache lock poisoned"))?;
        cache.record(namespace, digest, size_bytes);
        Ok(())
    }

    /// Records a batch of `(digest, size_bytes)` with `is_linked_binary = false` in a single
    /// SQLite transaction.
    pub fn record_blobs_batch(&self, namespace: &str, blobs: &[(String, u64)]) -> anyhow::Result<()> {
        self.record_blobs_batch_with_kind(namespace, blobs, false)
    }

    /// Records a batch of `(digest, size_bytes)` in a single SQLite transaction, tagging each
    /// row with `is_linked_binary` (preserving `0` on conflict via `MIN`).
    pub fn record_blobs_batch_with_kind(
        &self,
        namespace: &str,
        blobs: &[(String, u64)],
        is_linked_binary: bool,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(!namespace.is_empty(), "cas_visibility namespace must not be empty");
        let mut validated = Vec::with_capacity(blobs.len());
        for (digest, size_bytes) in blobs {
            validated.push((digest.as_str(), *size_bytes, size_to_sql_i64(*size_bytes)?));
        }
        if validated.is_empty() {
            return Ok(());
        }
        let kind_i64 = i64::from(is_linked_binary);

        let mut db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("cas_visibility db mutex poisoned"))?;
        let VisibilityDb { conn, last_ts_ns } = &mut *db;
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare(UPSERT_VISIBILITY_SQL)?;
            for (digest, _, size_i64) in &validated {
                let ts_ns = next_ts_ns_val(last_ts_ns);
                stmt.execute(params![namespace, digest, size_i64, ts_ns, kind_i64])?;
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

    /// Returns up to `limit` `(digest, size_bytes)` eviction candidates for `namespace` starting
    /// at `offset`, prioritizing linked-binary blobs (`is_linked_binary DESC`) oldest-first
    /// (`last_accessed_ns ASC, rowid ASC`) via `idx_cas_visibility_ns_evict`.
    pub fn lru_digests_for_namespace(
        &self,
        namespace: &str,
        limit: usize,
        offset: usize,
    ) -> anyhow::Result<Vec<(String, u64)>> {
        if namespace.is_empty() || limit == 0 {
            return Ok(Vec::new());
        }
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let offset_i64 = i64::try_from(offset).unwrap_or(i64::MAX);

        let db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("cas_visibility db mutex poisoned"))?;
        let mut stmt = db.conn.prepare(
            "SELECT digest, size_bytes
             FROM cas_visibility
             WHERE namespace = ?1
             ORDER BY is_linked_binary DESC, last_accessed_ns ASC, rowid ASC
             LIMIT ?2 OFFSET ?3",
        )?;
        let rows = stmt.query_map(params![namespace, limit_i64, offset_i64], |row| {
            let digest: String = row.get(0)?;
            let size_raw: i64 = row.get(1)?;
            Ok((digest, size_raw))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (digest, size_raw) = row?;
            let size_bytes = u64::try_from(size_raw)
                .with_context(|| format!("negative size_bytes {size_raw} in cas_visibility"))?;
            out.push((digest, size_bytes));
        }
        Ok(out)
    }

    /// Atomically removes `(namespace, digest)` iff it exists and `is_linked_binary != 0`.
    /// Returns `Ok(None)` without modifying DB or cache if missing or `is_linked_binary == 0`;
    /// otherwise returns `Ok(Some((removed_size_bytes, is_now_unreferenced)))`.
    pub fn remove_namespace_digest_if_linked_binary(
        &self,
        namespace: &str,
        digest: &str,
    ) -> anyhow::Result<Option<(u64, bool)>> {
        if namespace.is_empty() {
            return Ok(None);
        }

        let mut db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("cas_visibility db mutex poisoned"))?;
        let tx = db.conn.transaction()?;
        let row: Option<(i64, i64)> = tx
            .query_row(
                "SELECT size_bytes, is_linked_binary FROM cas_visibility WHERE namespace = ?1 AND digest = ?2",
                params![namespace, digest],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((size_raw, is_linked_binary)) = row else {
            return Ok(None);
        };
        if is_linked_binary == 0 {
            return Ok(None);
        }
        let size_bytes = u64::try_from(size_raw)
            .with_context(|| format!("negative size_bytes {size_raw} in cas_visibility"))?;
        let deleted = tx.execute(
            "DELETE FROM cas_visibility WHERE namespace = ?1 AND digest = ?2 AND is_linked_binary != 0",
            params![namespace, digest],
        )?;
        if deleted == 0 {
            return Ok(None);
        }
        tx.commit()?;

        let mut cache = self
            .cache
            .write()
            .map_err(|_| anyhow::anyhow!("cas_visibility cache lock poisoned"))?;
        let (_, is_now_unreferenced) = cache.remove_namespace_digest(namespace, digest);
        Ok(Some((size_bytes, is_now_unreferenced)))
    }

    /// Removes `(namespace, digest)` from SQLite and in-memory cache.
    /// Returns `Ok(Some((removed_size_bytes, is_now_unreferenced)))` if the row existed, else `Ok(None)`.
    pub fn remove_namespace_digest(
        &self,
        namespace: &str,
        digest: &str,
    ) -> anyhow::Result<Option<(u64, bool)>> {
        if namespace.is_empty() {
            return Ok(None);
        }

        let mut db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("cas_visibility db mutex poisoned"))?;
        let tx = db.conn.transaction()?;
        let size_raw: Option<i64> = tx
            .query_row(
                "SELECT size_bytes FROM cas_visibility WHERE namespace = ?1 AND digest = ?2",
                params![namespace, digest],
                |row| row.get(0),
            )
            .optional()?;
        let Some(size_raw) = size_raw else {
            return Ok(None);
        };
        let size_bytes = u64::try_from(size_raw)
            .with_context(|| format!("negative size_bytes {size_raw} in cas_visibility"))?;
        tx.execute(
            "DELETE FROM cas_visibility WHERE namespace = ?1 AND digest = ?2",
            params![namespace, digest],
        )?;
        tx.commit()?;

        let mut cache = self
            .cache
            .write()
            .map_err(|_| anyhow::anyhow!("cas_visibility cache lock poisoned"))?;
        let (_, is_now_unreferenced) = cache.remove_namespace_digest(namespace, digest);
        Ok(Some((size_bytes, is_now_unreferenced)))
    }

    /// Deletes all visibility rows for any digest in `digests` across both `cas_visibility`
    /// and `dtlto_cas_visibility` in a single transaction, updating stats; returns number of deleted rows.
    pub fn remove_evicted_digests(&self, digests: &[String]) -> anyhow::Result<usize> {
        if digests.is_empty() {
            return Ok(0);
        }

        let mut db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("cas_visibility db mutex poisoned"))?;

        let (present_cas, present_dtlto): (Vec<String>, Vec<String>) = {
            let cache = self
                .cache
                .read()
                .map_err(|_| anyhow::anyhow!("cas_visibility cache lock poisoned"))?;
            let mut seen_cas = HashSet::new();
            let mut out_cas = Vec::new();
            let mut seen_dtlto = HashSet::new();
            let mut out_dtlto = Vec::new();
            for digest in digests {
                if cache.by_digest.contains_key(digest) && seen_cas.insert(digest.as_str()) {
                    out_cas.push(digest.clone());
                }
                if cache.dtlto_by_digest.contains_key(digest) && seen_dtlto.insert(digest.as_str())
                {
                    out_dtlto.push(digest.clone());
                }
            }
            (out_cas, out_dtlto)
        };

        if present_cas.is_empty() && present_dtlto.is_empty() {
            return Ok(0);
        }

        let tx = db.conn.transaction()?;
        let mut deleted = 0usize;
        if !present_cas.is_empty() {
            let mut del_stmt = tx.prepare("DELETE FROM cas_visibility WHERE digest = ?1")?;
            for digest in &present_cas {
                deleted += del_stmt.execute(params![digest])?;
            }
        }
        if !present_dtlto.is_empty() {
            let mut del_stmt = tx.prepare("DELETE FROM dtlto_cas_visibility WHERE digest = ?1")?;
            for digest in &present_dtlto {
                deleted += del_stmt.execute(params![digest])?;
            }
        }
        tx.commit()?;

        let mut cache = self
            .cache
            .write()
            .map_err(|_| anyhow::anyhow!("cas_visibility cache lock poisoned"))?;
        for digest in &present_cas {
            cache.remove_digest(digest);
        }
        for digest in &present_dtlto {
            cache.remove_dtlto_digest(digest);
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

    /// Returns a snapshot of `(blob_count, total_bytes)` for all tracked namespaces (for Prometheus `/metrics`).
    pub fn all_namespace_stats(&self) -> HashMap<String, (u64, u64)> {
        let Ok(cache) = self.cache.read() else {
            return HashMap::new();
        };
        cache.ns_stats.clone()
    }

    /// Records a Cloud ThinLTO `.o` blob in the dedicated `dtlto_cas_visibility` quota class.
    /// Rejects empty or `"public"` namespaces and `size_bytes > i64::MAX as u64`.
    pub fn record_dtlto_blob(
        &self,
        namespace: &str,
        digest: &str,
        size_bytes: u64,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            !namespace.is_empty() && namespace != PUBLIC_NAMESPACE,
            "dtlto_cas_visibility rejects empty or public namespace {namespace:?}"
        );
        let size_i64 = size_to_sql_i64(size_bytes)?;

        let mut db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("cas_visibility db mutex poisoned"))?;
        let ts_ns = next_ts_ns(&mut db);
        db.conn.execute(
            UPSERT_DTLTO_VISIBILITY_SQL,
            params![namespace, digest, size_i64, ts_ns],
        )?;

        let mut cache = self
            .cache
            .write()
            .map_err(|_| anyhow::anyhow!("cas_visibility cache lock poisoned"))?;
        cache.record_dtlto(namespace, digest, size_bytes);
        Ok(())
    }

    /// O(1) in-memory check whether `(namespace, digest)` is tracked in `dtlto_cas_visibility`.
    pub fn has_dtlto_blob(&self, namespace: &str, digest: &str) -> bool {
        if namespace.is_empty() || namespace == PUBLIC_NAMESPACE {
            return false;
        }
        let Ok(cache) = self.cache.read() else {
            return false;
        };
        cache
            .dtlto_by_digest
            .get(digest)
            .is_some_and(|namespaces| namespaces.contains(namespace))
    }

    /// Updates `last_accessed_ns` in `dtlto_cas_visibility` for a batch of cache-hit `.o` digests.
    pub fn touch_dtlto_blobs(&self, namespace: &str, digests: &[String]) -> anyhow::Result<()> {
        if namespace.is_empty() || namespace == PUBLIC_NAMESPACE || digests.is_empty() {
            return Ok(());
        }
        let mut db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("cas_visibility db mutex poisoned"))?;
        let VisibilityDb { conn, last_ts_ns } = &mut *db;
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare(
                "UPDATE dtlto_cas_visibility
                 SET last_accessed_ns = ?1
                 WHERE namespace = ?2 AND digest = ?3",
            )?;
            let mut seen = HashSet::new();
            for digest in digests {
                if !seen.insert(digest.as_str()) {
                    continue;
                }
                let ts_ns = next_ts_ns_val(last_ts_ns);
                stmt.execute(params![ts_ns, namespace, digest])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Removes `(namespace, digest)` from `dtlto_cas_visibility` and in-memory DTLTO maps.
    /// Returns `Ok(Some((removed_size_bytes, is_now_unreferenced_across_both_classes)))` if the
    /// row existed, else `Ok(None)`.
    pub fn remove_dtlto_namespace_digest(
        &self,
        namespace: &str,
        digest: &str,
    ) -> anyhow::Result<Option<(u64, bool)>> {
        if namespace.is_empty() || namespace == PUBLIC_NAMESPACE {
            return Ok(None);
        }

        let mut db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("cas_visibility db mutex poisoned"))?;
        let tx = db.conn.transaction()?;
        let size_raw: Option<i64> = tx
            .query_row(
                "SELECT size_bytes FROM dtlto_cas_visibility WHERE namespace = ?1 AND digest = ?2",
                params![namespace, digest],
                |row| row.get(0),
            )
            .optional()?;
        let Some(size_raw) = size_raw else {
            return Ok(None);
        };
        let size_bytes = u64::try_from(size_raw)
            .with_context(|| format!("negative size_bytes {size_raw} in dtlto_cas_visibility"))?;
        tx.execute(
            "DELETE FROM dtlto_cas_visibility WHERE namespace = ?1 AND digest = ?2",
            params![namespace, digest],
        )?;
        tx.commit()?;

        let mut cache = self
            .cache
            .write()
            .map_err(|_| anyhow::anyhow!("cas_visibility cache lock poisoned"))?;
        let (_, is_now_unreferenced) = cache.remove_dtlto_namespace_digest(namespace, digest);
        Ok(Some((size_bytes, is_now_unreferenced)))
    }

    /// Returns a snapshot of `(blob_count, total_bytes)` for all tracked namespaces in the
    /// dedicated `dtlto_cas_visibility` quota class (for Prometheus `shardc_tenant_dtlto_cas_bytes`).
    pub fn all_dtlto_namespace_stats(&self) -> HashMap<String, (u64, u64)> {
        let Ok(cache) = self.cache.read() else {
            return HashMap::new();
        };
        cache.dtlto_ns_stats.clone()
    }

    /// Removes all unpinned visibility entries for a private tenant `namespace` across both
    /// `cas_visibility` and `dtlto_cas_visibility`, preserving any digest for which
    /// `is_pinned(&digest)` returns `true` (evaluated once per unique digest).
    ///
    /// Lock ordering invariant: never holds `cache` read lock across `is_pinned` or `db.lock()`;
    /// always acquires `db` before `cache.write()`.
    pub fn purge_namespace(
        &self,
        namespace: &str,
        is_pinned: impl Fn(&str) -> bool,
    ) -> anyhow::Result<CasVisibilityPurgeResult> {
        anyhow::ensure!(
            !namespace.is_empty()
                && namespace != PUBLIC_NAMESPACE
                && namespace != crate::action_cache::LEGACY_NAMESPACE,
            "cannot purge protected cas_visibility namespace {namespace:?}"
        );

        let digests: BTreeSet<String> = {
            let cache = self
                .cache
                .read()
                .map_err(|_| anyhow::anyhow!("cas_visibility cache lock poisoned"))?;
            let mut unique = BTreeSet::new();
            for (ns, d) in cache.ns_blob_sizes.keys() {
                if ns == namespace {
                    unique.insert(d.clone());
                }
            }
            for (ns, d) in cache.dtlto_ns_blob_sizes.keys() {
                if ns == namespace {
                    unique.insert(d.clone());
                }
            }
            unique
        };

        let mut to_delete = Vec::new();
        let mut skipped_pinned_blobs = 0u64;
        for digest in digests {
            if is_pinned(&digest) {
                skipped_pinned_blobs += 1;
            } else {
                to_delete.push(digest);
            }
        }

        if to_delete.is_empty() {
            return Ok(CasVisibilityPurgeResult {
                skipped_pinned_blobs,
                ..CasVisibilityPurgeResult::default()
            });
        }

        let mut db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("cas_visibility db mutex poisoned"))?;
        {
            let tx = db.conn.transaction()?;
            {
                let mut stmt = tx.prepare(
                    "DELETE FROM cas_visibility WHERE namespace = ?1 AND digest = ?2",
                )?;
                let mut dtlto_stmt = tx.prepare(
                    "DELETE FROM dtlto_cas_visibility WHERE namespace = ?1 AND digest = ?2",
                )?;
                for digest in &to_delete {
                    stmt.execute(params![namespace, digest])?;
                    dtlto_stmt.execute(params![namespace, digest])?;
                }
            }
            tx.commit()?;
        }

        let mut cache = self
            .cache
            .write()
            .map_err(|_| anyhow::anyhow!("cas_visibility cache lock poisoned"))?;
        let mut removed_blobs = 0u64;
        let mut removed_bytes = 0u64;
        let mut unreferenced_digests = Vec::new();
        for digest in to_delete {
            let removed_cas = cache.remove_namespace_digest_maps_only(namespace, &digest);
            let removed_dtlto = cache.remove_dtlto_namespace_digest_maps_only(namespace, &digest);
            if let Some(size_bytes) = removed_cas {
                removed_blobs += 1;
                removed_bytes = removed_bytes.saturating_add(size_bytes);
            }
            if let Some(size_bytes) = removed_dtlto {
                removed_blobs += 1;
                removed_bytes = removed_bytes.saturating_add(size_bytes);
            }
            if (removed_cas.is_some() || removed_dtlto.is_some()) && !cache.is_referenced(&digest) {
                unreferenced_digests.push(digest);
            }
        }

        Ok(CasVisibilityPurgeResult {
            removed_blobs,
            removed_bytes,
            skipped_pinned_blobs,
            unreferenced_digests,
        })
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CasVisibilityPurgeResult {
    pub removed_blobs: u64,
    pub removed_bytes: u64,
    pub skipped_pinned_blobs: u64,
    pub unreferenced_digests: Vec<String>,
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

    #[test]
    fn lru_pagination_monotonic_timestamps_and_remove_namespace_digest() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("cas-visibility.db");
        let store = CasVisibilityStore::open(&db_path).unwrap();

        // Rapid sequential inserts + batch inserts must produce strictly increasing last_accessed_ns.
        store.record_blob("tenant-a", "d1", 10).unwrap();
        store.record_blob("tenant-a", "d2", 20).unwrap();
        store
            .record_blobs_batch(
                "tenant-a",
                &[("d3".to_string(), 30), ("d4".to_string(), 40)],
            )
            .unwrap();
        store.record_blob("tenant-b", "d3", 30).unwrap();
        store.record_blob(PUBLIC_NAMESPACE, "d_pub", 50).unwrap();

        // Verify strictly monotonic timestamps in SQLite.
        let ts_list: Vec<(String, i64)> = {
            let db = store.db.lock().unwrap();
            let mut stmt = db
                .conn
                .prepare(
                    "SELECT digest, last_accessed_ns FROM cas_visibility
                     WHERE namespace = 'tenant-a'
                     ORDER BY last_accessed_ns ASC, rowid ASC",
                )
                .unwrap();
            stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
        };
        assert_eq!(
            ts_list.iter().map(|(d, _)| d.as_str()).collect::<Vec<_>>(),
            vec!["d1", "d2", "d3", "d4"]
        );
        for pair in ts_list.windows(2) {
            assert!(
                pair[1].1 > pair[0].1,
                "timestamps must be strictly increasing: {} <= {}",
                pair[1].1,
                pair[0].1
            );
        }
        let max_ts_before_reopen = store.db.lock().unwrap().last_ts_ns;

        // Reopen and insert d5; timestamp must remain strictly greater than before reopen.
        drop(store);
        let store = CasVisibilityStore::open(&db_path).unwrap();
        assert!(store.db.lock().unwrap().last_ts_ns >= max_ts_before_reopen);
        store.record_blob("tenant-a", "d5", 50).unwrap();
        let d5_ts: i64 = store
            .db
            .lock()
            .unwrap()
            .conn
            .query_row(
                "SELECT last_accessed_ns FROM cas_visibility WHERE namespace = 'tenant-a' AND digest = 'd5'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(d5_ts > max_ts_before_reopen);

        // Pagination via lru_digests_for_namespace.
        assert_eq!(
            store.lru_digests_for_namespace("tenant-a", 2, 0).unwrap(),
            vec![("d1".to_string(), 10), ("d2".to_string(), 20)]
        );
        assert_eq!(
            store.lru_digests_for_namespace("tenant-a", 2, 2).unwrap(),
            vec![("d3".to_string(), 30), ("d4".to_string(), 40)]
        );
        assert_eq!(
            store.lru_digests_for_namespace("tenant-a", 2, 4).unwrap(),
            vec![("d5".to_string(), 50)]
        );
        assert!(store
            .lru_digests_for_namespace("tenant-a", 2, 5)
            .unwrap()
            .is_empty());
        assert!(store
            .lru_digests_for_namespace("tenant-a", 0, 0)
            .unwrap()
            .is_empty());
        assert!(store
            .lru_digests_for_namespace("", 10, 0)
            .unwrap()
            .is_empty());

        // Touching d1 moves it to the end of LRU order.
        store.record_blob("tenant-a", "d1", 10).unwrap();
        assert_eq!(
            store.lru_digests_for_namespace("tenant-a", 2, 0).unwrap(),
            vec![("d2".to_string(), 20), ("d3".to_string(), 30)]
        );

        // is_referenced and all_namespace_stats.
        assert!(store.is_referenced("d1"));
        assert!(store.is_referenced("d3"));
        assert!(store.is_referenced("d_pub"));
        assert!(!store.is_referenced("missing"));
        let all_stats = store.all_namespace_stats();
        assert_eq!(all_stats.get("tenant-a"), Some(&(5, 150)));
        assert_eq!(all_stats.get("tenant-b"), Some(&(1, 30)));
        assert_eq!(all_stats.get(PUBLIC_NAMESPACE), Some(&(1, 50)));

        // remove_namespace_digest tracks reference counts accurately across shared digests.
        assert_eq!(store.remove_namespace_digest("", "d1").unwrap(), None);
        assert_eq!(
            store.remove_namespace_digest("tenant-a", "missing").unwrap(),
            None
        );
        assert_eq!(
            store.remove_namespace_digest("tenant-a", "d3").unwrap(),
            Some((30, false))
        );
        assert!(store.is_referenced("d3"));
        assert!(!store.is_visible("tenant-a", "d3"));
        assert!(store.is_visible("tenant-b", "d3"));
        assert_eq!(store.namespace_stats("tenant-a"), (4, 120));

        assert_eq!(
            store.remove_namespace_digest("tenant-b", "d3").unwrap(),
            Some((30, true))
        );
        assert!(!store.is_referenced("d3"));
        assert_eq!(store.namespace_stats("tenant-b"), (0, 0));
        assert!(!store.all_namespace_stats().contains_key("tenant-b"));

        // Verify SQLite persistence after reopen.
        drop(store);
        let reloaded = CasVisibilityStore::open(&db_path).unwrap();
        assert!(!reloaded.is_referenced("d3"));
        assert_eq!(reloaded.namespace_stats("tenant-a"), (4, 120));
        assert_eq!(reloaded.namespace_stats("tenant-b"), (0, 0));
    }

    #[test]
    fn purge_namespace_removes_unpinned_preserves_pinned_and_shared_and_persists() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("cas-vis-purge.db");
        let store = CasVisibilityStore::open(&db_path).unwrap();

        for protected in ["", PUBLIC_NAMESPACE, crate::action_cache::LEGACY_NAMESPACE] {
            assert!(
                store.purge_namespace(protected, |_| false).is_err(),
                "expected protected namespace {protected:?} to be rejected"
            );
        }

        store.record_blob("acme", "d_priv_1", 100).unwrap();
        store.record_blob("acme", "d_priv_2", 200).unwrap();
        store.record_blob("acme", "d_pinned", 300).unwrap();
        store.record_blob("acme", "d_shared", 400).unwrap();
        store.record_blob("globex", "d_shared", 400).unwrap();
        store.record_blob(PUBLIC_NAMESPACE, "d_pub", 500).unwrap();

        let res = store
            .purge_namespace("acme", |d| d == "d_pinned")
            .unwrap();
        assert_eq!(res.removed_blobs, 3);
        assert_eq!(res.removed_bytes, 700);
        assert_eq!(res.skipped_pinned_blobs, 1);

        let mut unref = res.unreferenced_digests.clone();
        unref.sort();
        assert_eq!(
            unref,
            vec!["d_priv_1".to_string(), "d_priv_2".to_string()]
        );

        assert!(!store.is_visible("acme", "d_priv_1"));
        assert!(!store.is_visible("acme", "d_priv_2"));
        assert!(!store.is_visible("acme", "d_shared"));
        assert!(store.is_visible("acme", "d_pinned"));
        assert!(store.is_visible("globex", "d_shared"));
        assert!(store.is_referenced("d_shared"));
        assert!(store.is_referenced("d_pinned"));
        assert!(!store.is_referenced("d_priv_1"));
        assert!(!store.is_referenced("d_priv_2"));
        assert!(store.is_visible(PUBLIC_NAMESPACE, "d_pub"));
        assert_eq!(store.namespace_stats("acme"), (1, 300));

        // When only pinned blobs remain, early return preserves skipped_pinned_blobs.
        let res_only_pinned = store
            .purge_namespace("acme", |d| d == "d_pinned")
            .unwrap();
        assert_eq!(
            res_only_pinned,
            CasVisibilityPurgeResult {
                removed_blobs: 0,
                removed_bytes: 0,
                skipped_pinned_blobs: 1,
                unreferenced_digests: Vec::new(),
            }
        );

        // Persistence across reopen.
        drop(store);
        let reloaded = CasVisibilityStore::open(&db_path).unwrap();
        assert_eq!(reloaded.namespace_stats("acme"), (1, 300));
        assert!(reloaded.is_visible("acme", "d_pinned"));
        assert!(reloaded.is_visible("globex", "d_shared"));
        assert!(!reloaded.is_referenced("d_priv_1"));
        assert!(!reloaded.is_referenced("d_priv_2"));
    }

    #[test]
    fn lru_evicts_linked_binaries_before_rlibs_and_preserves_shared_kind() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("cas-vis-linked-bin.db");

        // 1. Legacy schema migration: create DB without is_linked_binary column and populate rows.
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE cas_visibility (
                     namespace TEXT NOT NULL,
                     digest TEXT NOT NULL,
                     size_bytes INTEGER NOT NULL,
                     last_accessed_ns INTEGER NOT NULL,
                     PRIMARY KEY (namespace, digest)
                 );
                 CREATE INDEX idx_cas_visibility_digest ON cas_visibility(digest);
                 CREATE INDEX idx_cas_visibility_ns_lru ON cas_visibility(namespace, last_accessed_ns);
                 INSERT INTO cas_visibility (namespace, digest, size_bytes, last_accessed_ns)
                 VALUES ('ten_1', 'rlib_legacy', 111, 10);",
            )
            .unwrap();
        }

        let store = CasVisibilityStore::open(&db_path).unwrap();
        assert!(store.is_visible("ten_1", "rlib_legacy"));
        assert_eq!(store.namespace_stats("ten_1"), (1, 111));
        assert_eq!(
            store
                .remove_namespace_digest_if_linked_binary("ten_1", "rlib_legacy")
                .unwrap(),
            None,
            "legacy rows must default to is_linked_binary = 0"
        );
        assert!(store.is_visible("ten_1", "rlib_legacy"));

        // 2. Record older non-binary blobs, then newer linked-binary blobs.
        store.record_blob("ten_1", "rlib_old", 200).unwrap();
        store
            .record_blobs_batch_with_kind(
                "ten_1",
                &[
                    ("bin_1".to_string(), 1000),
                    ("bin_2".to_string(), 2000),
                ],
                true,
            )
            .unwrap();
        store
            .record_blob_with_kind("ten_1", "bin_3", 3000, true)
            .unwrap();

        // LRU order must yield all linked binaries oldest-first BEFORE any rlib.
        assert_eq!(
            store.lru_digests_for_namespace("ten_1", 10, 0).unwrap(),
            vec![
                ("bin_1".to_string(), 1000),
                ("bin_2".to_string(), 2000),
                ("bin_3".to_string(), 3000),
                ("rlib_legacy".to_string(), 111),
                ("rlib_old".to_string(), 200),
            ]
        );

        // 3. MIN semantics on conflict: true -> false becomes 0; false -> true stays 0.
        store
            .record_blob_with_kind("ten_1", "shared_bin_then_rlib", 400, true)
            .unwrap();
        store
            .record_blob_with_kind("ten_1", "shared_bin_then_rlib", 400, false)
            .unwrap();

        store
            .record_blob_with_kind("ten_1", "shared_rlib_then_bin", 500, false)
            .unwrap();
        store
            .record_blob_with_kind("ten_1", "shared_rlib_then_bin", 500, true)
            .unwrap();

        assert_eq!(
            store
                .remove_namespace_digest_if_linked_binary("ten_1", "shared_bin_then_rlib")
                .unwrap(),
            None
        );
        assert_eq!(
            store
                .remove_namespace_digest_if_linked_binary("ten_1", "shared_rlib_then_bin")
                .unwrap(),
            None
        );
        assert!(store.is_visible("ten_1", "shared_bin_then_rlib"));
        assert!(store.is_visible("ten_1", "shared_rlib_then_bin"));

        // 4. Conditional removal deletes binary-only rows and tracks unreferenced status.
        assert_eq!(
            store
                .remove_namespace_digest_if_linked_binary("", "bin_1")
                .unwrap(),
            None
        );
        assert_eq!(
            store
                .remove_namespace_digest_if_linked_binary("ten_1", "missing")
                .unwrap(),
            None
        );
        store
            .record_blob_with_kind("ten_2", "bin_1", 1000, true)
            .unwrap();
        assert_eq!(
            store
                .remove_namespace_digest_if_linked_binary("ten_1", "bin_1")
                .unwrap(),
            Some((1000, false))
        );
        assert!(!store.is_visible("ten_1", "bin_1"));
        assert!(store.is_referenced("bin_1"));
        assert_eq!(
            store
                .remove_namespace_digest_if_linked_binary("ten_2", "bin_1")
                .unwrap(),
            Some((1000, true))
        );
        assert!(!store.is_referenced("bin_1"));

        // 5. Reopen idempotently and confirm persisted ordering & stats.
        drop(store);
        let reopened = CasVisibilityStore::open(&db_path).unwrap();
        assert_eq!(
            reopened.lru_digests_for_namespace("ten_1", 10, 0).unwrap(),
            vec![
                ("bin_2".to_string(), 2000),
                ("bin_3".to_string(), 3000),
                ("rlib_legacy".to_string(), 111),
                ("rlib_old".to_string(), 200),
                ("shared_bin_then_rlib".to_string(), 400),
                ("shared_rlib_then_bin".to_string(), 500),
            ]
        );
        assert_eq!(
            reopened.namespace_stats("ten_1"),
            (6, 2000 + 3000 + 111 + 200 + 400 + 500)
        );
    }

    #[test]
    fn dtlto_cas_visibility_restart_reload_quota_isolation_and_cross_class_purge() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("cas-vis-dtlto.db");
        let store = CasVisibilityStore::open(&db_path).unwrap();

        // Rejects empty / "public" namespaces and oversized u64.
        assert!(store.record_dtlto_blob("", "d_obj", 100).is_err());
        assert!(
            store
                .record_dtlto_blob(PUBLIC_NAMESPACE, "d_obj", 100)
                .is_err()
        );
        assert!(
            store
                .record_dtlto_blob("acme", "d_obj", (i64::MAX as u64) + 1)
                .is_err()
        );
        assert!(!store.has_dtlto_blob("", "d_obj"));
        assert!(!store.has_dtlto_blob(PUBLIC_NAMESPACE, "d_obj"));

        // Quota isolation: DTLTO blobs do NOT count against cas_visibility is_visible / namespace_stats.
        store.record_blob("acme", "d_rlib", 1_000).unwrap();
        store.record_dtlto_blob("acme", "d_obj_only", 5_000).unwrap();
        store.record_dtlto_blob("acme", "d_shared_both", 750).unwrap();
        store.record_blob("acme", "d_shared_both", 750).unwrap();
        store.record_dtlto_blob("globex", "d_shared_tenant", 250).unwrap();
        store.record_dtlto_blob("acme", "d_shared_tenant", 250).unwrap();

        assert!(!store.is_visible("acme", "d_obj_only"));
        assert!(!store.is_public("d_obj_only"));
        assert_eq!(store.namespace_stats("acme"), (2, 1_750));
        assert!(store.has_dtlto_blob("acme", "d_obj_only"));
        assert!(!store.has_dtlto_blob("globex", "d_obj_only"));
        assert!(store.is_referenced("d_obj_only"));
        assert_eq!(
            store.all_dtlto_namespace_stats().get("acme"),
            Some(&(3, 6_000))
        );
        assert_eq!(
            store.all_dtlto_namespace_stats().get("globex"),
            Some(&(1, 250))
        );

        // Cross-class is_now_unreferenced: removing d_shared_both from cas_visibility still sees
        // dtlto_cas_visibility reference -> is_now_unreferenced == false!
        assert_eq!(
            store
                .remove_namespace_digest("acme", "d_shared_both")
                .unwrap(),
            Some((750, false))
        );
        assert!(store.is_referenced("d_shared_both"));

        // Removing from dtlto_cas_visibility drops the last reference -> is_now_unreferenced == true.
        assert_eq!(
            store
                .remove_dtlto_namespace_digest("acme", "d_shared_both")
                .unwrap(),
            Some((750, true))
        );
        assert!(!store.is_referenced("d_shared_both"));

        // Cross-class touch + future timestamp reseed durability on reopen.
        let future_ts = system_now_ns().saturating_add(3_000_000_000_000);
        {
            let db = store.db.lock().unwrap();
            db.conn
                .execute(
                    "UPDATE dtlto_cas_visibility SET last_accessed_ns = ?1 WHERE namespace = 'acme' AND digest = 'd_obj_only'",
                    params![future_ts],
                )
                .unwrap();
        }
        drop(store);

        let reopened = CasVisibilityStore::open(&db_path).unwrap();
        assert!(reopened.db.lock().unwrap().last_ts_ns >= future_ts);
        reopened
            .touch_dtlto_blobs("acme", &["d_obj_only".to_string(), "d_obj_only".to_string()])
            .unwrap();
        let touched_ts: i64 = reopened
            .db
            .lock()
            .unwrap()
            .conn
            .query_row(
                "SELECT last_accessed_ns FROM dtlto_cas_visibility WHERE namespace = 'acme' AND digest = 'd_obj_only'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(touched_ts > future_ts);

        assert!(!reopened.is_visible("acme", "d_obj_only"));
        assert_eq!(reopened.namespace_stats("acme"), (1, 1_000));
        assert!(reopened.has_dtlto_blob("acme", "d_obj_only"));
        assert!(reopened.is_referenced("d_obj_only"));
        assert_eq!(
            reopened.all_dtlto_namespace_stats().get("acme"),
            Some(&(2, 5_250))
        );

        // Deduplicated purge_namespace across BOTH cas_visibility and dtlto_cas_visibility:
        // Put d_both into BOTH classes for acme, and d_pinned_both into BOTH classes (pinned).
        reopened.record_blob("acme", "d_both", 400).unwrap();
        reopened.record_dtlto_blob("acme", "d_both", 400).unwrap();
        reopened.record_blob("acme", "d_pinned_both", 300).unwrap();
        reopened
            .record_dtlto_blob("acme", "d_pinned_both", 300)
            .unwrap();

        let pin_calls_for_pinned_both = std::sync::atomic::AtomicUsize::new(0);
        let purge = reopened
            .purge_namespace("acme", |digest| {
                if digest == "d_pinned_both" {
                    pin_calls_for_pinned_both.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    true
                } else {
                    false
                }
            })
            .unwrap();
        assert_eq!(
            pin_calls_for_pinned_both.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "is_pinned must be evaluated once per unique digest across both classes"
        );
        assert_eq!(purge.skipped_pinned_blobs, 1);
        assert_eq!(purge.removed_blobs, 5);
        assert_eq!(purge.removed_bytes, 1_000 + 5_000 + 250 + 400 + 400);

        // d_both must appear at most once in unreferenced_digests; d_shared_tenant stays referenced by globex.
        let mut unref = purge.unreferenced_digests.clone();
        unref.sort();
        assert_eq!(
            unref,
            vec![
                "d_both".to_string(),
                "d_obj_only".to_string(),
                "d_rlib".to_string()
            ]
        );
        assert!(reopened.is_referenced("d_shared_tenant"));
        assert!(reopened.has_dtlto_blob("globex", "d_shared_tenant"));
        assert!(reopened.is_referenced("d_pinned_both"));
        assert!(!reopened.is_referenced("d_both"));

        // remove_evicted_digests & reconcile_with_cas also clean dtlto_cas_visibility.
        assert_eq!(
            reopened
                .remove_evicted_digests(&["d_shared_tenant".to_string()])
                .unwrap(),
            1
        );
        assert!(!reopened.has_dtlto_blob("globex", "d_shared_tenant"));
        assert!(!reopened.is_referenced("d_shared_tenant"));

        let pruned = reopened.reconcile_with_cas(&HashSet::new()).unwrap();
        assert_eq!(pruned, 2); // d_pinned_both in both cas_visibility and dtlto_cas_visibility
        assert!(!reopened.is_referenced("d_pinned_both"));
    }

    #[test]
    fn wal_autocheckpoint_disabled_and_checkpoint_passive_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("cas-visibility.db");
        let store = CasVisibilityStore::open(&db_path).unwrap();
        {
            let db = store.db.lock().unwrap();
            let autocheckpoint: i64 = db
                .conn
                .query_row("PRAGMA wal_autocheckpoint;", [], |row| row.get(0))
                .unwrap();
            assert_eq!(autocheckpoint, 0);
        }
        store.record_blob("acme", "d_wal", 64).unwrap();
        store.checkpoint_passive().unwrap();
    }
}
