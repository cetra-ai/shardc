use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Context;
use prost::Message;
use rusqlite::{Connection, OptionalExtension, params};

use crate::proto::{
    ActionResult, BuildScriptManifestRow, BuildScriptResult, CObjectResult, RlibSplitManifestProto,
};

pub use crate::coordinator::auth::{LEGACY_NAMESPACE, PUBLIC_NAMESPACE};

#[derive(Clone, Copy)]
struct CacheTableSpec {
    table: &'static str,
    key_col: &'static str,
    protect_public_on_evict: bool,
}

pub const MAX_BUILD_SCRIPT_MANIFEST_VARIANTS: usize = 16;
pub const MAX_BUILD_SCRIPT_MANIFEST_ROW_COMPRESSED_BYTES: usize = 4 * 1024 * 1024;

const ACTION_CACHE_TABLE: CacheTableSpec = CacheTableSpec {
    table: "action_cache",
    key_col: "action_key",
    protect_public_on_evict: true,
};

const C_ACTION_CACHE_TABLE: CacheTableSpec = CacheTableSpec {
    table: "c_action_cache",
    key_col: "cache_key",
    protect_public_on_evict: true,
};

const BUILD_SCRIPT_MANIFEST_TABLE: CacheTableSpec = CacheTableSpec {
    table: "build_script_manifests",
    key_col: "manifest_key",
    protect_public_on_evict: true,
};

const BUILD_SCRIPT_ACTION_CACHE_TABLE: CacheTableSpec = CacheTableSpec {
    table: "build_script_action_cache",
    key_col: "concrete_key",
    protect_public_on_evict: true,
};

#[derive(Debug)]
struct ActionCacheInner {
    conn: Connection,
    last_ts_ns: i64,
}

impl ActionCacheInner {
    fn next_ts_ns(&mut self) -> i64 {
        let now = system_now_ns();
        let ts = now.max(self.last_ts_ns.saturating_add(1));
        self.last_ts_ns = ts;
        ts
    }
}

fn system_now_ns() -> i64 {
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    i64::try_from(ns).unwrap_or(i64::MAX)
}

fn migrate_table_v1_if_needed(conn: &mut Connection, spec: CacheTableSpec) -> anyhow::Result<()> {
    let needs_migration = {
        let pragma_sql = format!("PRAGMA table_info({})", spec.table);
        let mut stmt = conn.prepare(&pragma_sql)?;
        let cols: Vec<String> = stmt
            .query_map([], |row| row.get::<_, String>(1))?
            .collect::<Result<Vec<_>, _>>()?;
        !cols.is_empty() && !cols.iter().any(|c| c == "namespace")
    };
    if !needs_migration {
        return Ok(());
    }

    let tx = conn.transaction()?;
    let rename_sql = format!(
        "ALTER TABLE {} RENAME TO {}_v1_migrating",
        spec.table, spec.table
    );
    let create_sql = format!(
        "CREATE TABLE {} (
             namespace TEXT NOT NULL DEFAULT 'legacy',
             {} TEXT NOT NULL,
             result_proto BLOB NOT NULL,
             metadata_bytes INTEGER NOT NULL,
             last_accessed_ns INTEGER NOT NULL,
             PRIMARY KEY (namespace, {})
         )",
        spec.table, spec.key_col, spec.key_col
    );
    let insert_sql = format!(
        "INSERT INTO {} (namespace, {}, result_proto, metadata_bytes, last_accessed_ns)
         SELECT 'legacy', {}, result_proto, metadata_bytes, last_accessed_ns
         FROM {}_v1_migrating",
        spec.table, spec.key_col, spec.key_col, spec.table
    );
    let drop_sql = format!("DROP TABLE {}_v1_migrating", spec.table);

    tx.execute(&rename_sql, [])?;
    tx.execute(&create_sql, [])?;
    tx.execute(&insert_sql, [])?;
    tx.execute(&drop_sql, [])?;
    tx.commit()?;
    Ok(())
}

fn get_or_create_epoch_locked(conn: &Connection, namespace: &str) -> anyhow::Result<String> {
    if let Some(epoch) = conn
        .query_row(
            "SELECT cache_epoch FROM namespace_cache_epoch WHERE namespace = ?1",
            params![namespace],
            |row| row.get::<_, String>(0),
        )
        .optional()?
    {
        return Ok(epoch);
    }
    let fresh = uuid::Uuid::new_v4().simple().to_string();
    conn.execute(
        "INSERT OR IGNORE INTO namespace_cache_epoch (namespace, cache_epoch) VALUES (?1, ?2)",
        params![namespace, fresh],
    )?;
    let epoch = conn.query_row(
        "SELECT cache_epoch FROM namespace_cache_epoch WHERE namespace = ?1",
        params![namespace],
        |row| row.get::<_, String>(0),
    )?;
    Ok(epoch)
}

#[derive(Debug, Default)]
pub struct LinkedBinaryPutOutcome {
    /// ActionResult entries evicted because `(namespace, binary_group)` exceeded `max_per_group`.
    pub evicted_results: Vec<ActionResult>,
    /// Output digests still referenced by the remaining kept rows in `(namespace, binary_group)`
    /// (including the newly inserted row), so callers never reclaim a blob still needed by a kept binary.
    pub retained_group_digests: HashSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DtltoCachedObject {
    pub obj_digest: String,
    pub obj_raw_size: u64,
    pub dwo_digest: Option<String>,
    pub dwo_raw_size: u64,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DtltoPutOutcome {
    /// Deduplicated digests evicted/overwritten from `dtlto_object_cache` that are NO LONGER
    /// referenced by ANY remaining row in `dtlto_object_cache` (`obj_digest` or `dwo_digest`)
    /// or `rlib_split_slices` for this `namespace`.
    pub unreferenced_evicted_digests: Vec<String>,
    pub evicted_entries: u64,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RlibSplitPutOutcome {
    /// Deduplicated slice digests evicted/overwritten from `rlib_split_cache` that are
    /// NO LONGER referenced by ANY remaining row in `rlib_split_slices` OR `dtlto_object_cache`
    /// for this `namespace`.
    pub unreferenced_evicted_digests: Vec<String>,
    pub evicted_entries: u64,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ActionCachePurgeOutcome {
    pub rust_entries_deleted: u64,
    pub c_entries_deleted: u64,
    pub dtlto_entries_deleted: u64,
    pub rlib_split_entries_deleted: u64,
}

#[derive(Debug)]
pub struct ActionCache {
    inner: Mutex<ActionCacheInner>,
    max_entries: u64,
    max_bytes: u64,
    max_private_entries_per_namespace: AtomicU64,
}

impl ActionCache {
    pub fn open(path: &Path, max_entries: u64, max_bytes: u64) -> anyhow::Result<Self> {
        if let Some(p) = path.parent()
            && !p.as_os_str().is_empty()
        {
            fs::create_dir_all(p)?;
        }

        let mut conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             PRAGMA busy_timeout=5000;
             PRAGMA wal_autocheckpoint=0;",
        )?;

        migrate_table_v1_if_needed(&mut conn, ACTION_CACHE_TABLE)?;
        migrate_table_v1_if_needed(&mut conn, C_ACTION_CACHE_TABLE)?;

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS action_cache (
                 namespace TEXT NOT NULL DEFAULT 'legacy',
                 action_key TEXT NOT NULL,
                 result_proto BLOB NOT NULL,
                 metadata_bytes INTEGER NOT NULL,
                 last_accessed_ns INTEGER NOT NULL,
                 binary_group TEXT NOT NULL DEFAULT '',
                 PRIMARY KEY (namespace, action_key)
             );
             CREATE INDEX IF NOT EXISTS idx_action_cache_lru
                 ON action_cache(last_accessed_ns);
             CREATE INDEX IF NOT EXISTS idx_action_cache_ns_lru
                 ON action_cache(namespace, last_accessed_ns);

             CREATE TABLE IF NOT EXISTS c_action_cache (
                 namespace TEXT NOT NULL DEFAULT 'legacy',
                 cache_key TEXT NOT NULL,
                 result_proto BLOB NOT NULL,
                 metadata_bytes INTEGER NOT NULL,
                 last_accessed_ns INTEGER NOT NULL,
                 PRIMARY KEY (namespace, cache_key)
             );
             CREATE INDEX IF NOT EXISTS idx_c_action_cache_lru
                 ON c_action_cache(last_accessed_ns);
             CREATE INDEX IF NOT EXISTS idx_c_action_cache_ns_lru
                 ON c_action_cache(namespace, last_accessed_ns);

             CREATE TABLE IF NOT EXISTS build_script_manifests (
                 namespace TEXT NOT NULL DEFAULT 'legacy',
                 manifest_key TEXT NOT NULL,
                 result_proto BLOB NOT NULL,
                 metadata_bytes INTEGER NOT NULL,
                 last_accessed_ns INTEGER NOT NULL,
                 PRIMARY KEY (namespace, manifest_key)
             );
             CREATE INDEX IF NOT EXISTS idx_bs_manifest_lru
                 ON build_script_manifests(last_accessed_ns);
             CREATE INDEX IF NOT EXISTS idx_bs_manifest_ns_lru
                 ON build_script_manifests(namespace, last_accessed_ns);

             CREATE TABLE IF NOT EXISTS build_script_action_cache (
                 namespace TEXT NOT NULL DEFAULT 'legacy',
                 concrete_key TEXT NOT NULL,
                 result_proto BLOB NOT NULL,
                 metadata_bytes INTEGER NOT NULL,
                 last_accessed_ns INTEGER NOT NULL,
                 PRIMARY KEY (namespace, concrete_key)
             );
             CREATE INDEX IF NOT EXISTS idx_bs_action_lru
                 ON build_script_action_cache(last_accessed_ns);
             CREATE INDEX IF NOT EXISTS idx_bs_action_ns_lru
                 ON build_script_action_cache(namespace, last_accessed_ns);

             CREATE TABLE IF NOT EXISTS namespace_cache_epoch (
                 namespace TEXT PRIMARY KEY,
                 cache_epoch TEXT NOT NULL
             );

             CREATE TABLE IF NOT EXISTS dtlto_object_cache (
                 namespace TEXT NOT NULL,
                 cache_key TEXT NOT NULL,
                 obj_digest TEXT NOT NULL,
                 obj_raw_size INTEGER NOT NULL,
                 dwo_digest TEXT NOT NULL DEFAULT '',
                 dwo_raw_size INTEGER NOT NULL DEFAULT 0,
                 last_accessed_ns INTEGER NOT NULL,
                 PRIMARY KEY (namespace, cache_key)
             );
             CREATE INDEX IF NOT EXISTS idx_dtlto_obj_ns_lru
                 ON dtlto_object_cache(namespace, last_accessed_ns ASC);
             CREATE INDEX IF NOT EXISTS idx_dtlto_obj_ns_digest
                 ON dtlto_object_cache(namespace, obj_digest);

             CREATE TABLE IF NOT EXISTS rlib_split_cache (
                 namespace TEXT NOT NULL,
                 cache_key TEXT NOT NULL,
                 manifest_proto BLOB NOT NULL,
                 total_slice_bytes INTEGER NOT NULL,
                 last_accessed_ns INTEGER NOT NULL,
                 PRIMARY KEY (namespace, cache_key)
             );
             CREATE INDEX IF NOT EXISTS idx_rlib_split_ns_lru
                 ON rlib_split_cache(namespace, last_accessed_ns ASC);

             CREATE TABLE IF NOT EXISTS rlib_split_slices (
                 namespace TEXT NOT NULL,
                 cache_key TEXT NOT NULL,
                 slice_digest TEXT NOT NULL,
                 PRIMARY KEY (namespace, cache_key, slice_digest)
             );
             CREATE INDEX IF NOT EXISTS idx_rlib_split_slices_ns_digest
                 ON rlib_split_slices(namespace, slice_digest);",
        )?;

        for ns in [LEGACY_NAMESPACE, PUBLIC_NAMESPACE] {
            let epoch = uuid::Uuid::new_v4().simple().to_string();
            conn.execute(
                "INSERT OR IGNORE INTO namespace_cache_epoch (namespace, cache_epoch) VALUES (?1, ?2)",
                params![ns, epoch],
            )?;
        }

        let has_binary_group = {
            let mut stmt = conn.prepare("PRAGMA table_info(action_cache)")?;
            let cols: Vec<String> = stmt
                .query_map([], |row| row.get::<_, String>(1))?
                .collect::<Result<Vec<_>, _>>()?;
            cols.iter().any(|c| c == "binary_group")
        };
        if !has_binary_group {
            conn.execute(
                "ALTER TABLE action_cache ADD COLUMN binary_group TEXT NOT NULL DEFAULT ''",
                [],
            )?;
        }
        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_action_cache_ns_bin_lru
                 ON action_cache(namespace, binary_group, last_accessed_ns)
                 WHERE binary_group != '';",
        )?;

        let (has_dwo_digest, has_dwo_raw_size) = {
            let mut stmt = conn.prepare("PRAGMA table_info(dtlto_object_cache)")?;
            let cols: Vec<String> = stmt
                .query_map([], |row| row.get::<_, String>(1))?
                .collect::<Result<Vec<_>, _>>()?;
            (
                cols.iter().any(|c| c == "dwo_digest"),
                cols.iter().any(|c| c == "dwo_raw_size"),
            )
        };
        if !has_dwo_digest {
            conn.execute(
                "ALTER TABLE dtlto_object_cache ADD COLUMN dwo_digest TEXT NOT NULL DEFAULT ''",
                [],
            )?;
        }
        if !has_dwo_raw_size {
            conn.execute(
                "ALTER TABLE dtlto_object_cache ADD COLUMN dwo_raw_size INTEGER NOT NULL DEFAULT 0",
                [],
            )?;
        }
        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_dtlto_obj_ns_dwo_digest
                 ON dtlto_object_cache(namespace, dwo_digest)
                 WHERE dwo_digest != '';",
        )?;

        let last_ts_ns: i64 = conn.query_row(
            "SELECT MAX(ts) FROM (
                 SELECT COALESCE(MAX(last_accessed_ns), 0) AS ts FROM action_cache
                 UNION ALL
                 SELECT COALESCE(MAX(last_accessed_ns), 0) AS ts FROM c_action_cache
                 UNION ALL
                 SELECT COALESCE(MAX(last_accessed_ns), 0) AS ts FROM build_script_manifests
                 UNION ALL
                 SELECT COALESCE(MAX(last_accessed_ns), 0) AS ts FROM build_script_action_cache
                 UNION ALL
                 SELECT COALESCE(MAX(last_accessed_ns), 0) AS ts FROM dtlto_object_cache
                 UNION ALL
                 SELECT COALESCE(MAX(last_accessed_ns), 0) AS ts FROM rlib_split_cache
             )",
            [],
            |row| row.get(0),
        )?;

        Ok(Self {
            inner: Mutex::new(ActionCacheInner { conn, last_ts_ns }),
            max_entries,
            max_bytes,
            max_private_entries_per_namespace: AtomicU64::new(0),
        })
    }

    pub fn checkpoint_passive(&self) -> anyhow::Result<()> {
        let inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        inner
            .conn
            .execute_batch("PRAGMA wal_checkpoint(PASSIVE);")
            .context("action cache wal_checkpoint(PASSIVE) failed")?;
        Ok(())
    }

    /// Sets an optional per-namespace entry limit for private tenant namespaces
    /// (neither `"public"` nor `"legacy"`). `Some(0)` is normalized to `None`.
    pub fn set_max_private_entries_per_namespace(&self, limit: Option<u64>) {
        self.max_private_entries_per_namespace
            .store(limit.unwrap_or(0), Ordering::Release);
    }

    fn get_raw(
        &self,
        spec: CacheTableSpec,
        namespace: &str,
        key: &str,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        let mut inner = self.inner.lock().expect("action cache mutex poisoned");
        let select_sql = format!(
            "SELECT result_proto FROM {} WHERE namespace = ?1 AND {} = ?2",
            spec.table, spec.key_col
        );
        let raw: Option<Vec<u8>> = inner
            .conn
            .query_row(&select_sql, params![namespace, key], |row| row.get(0))
            .optional()?;

        let Some(bytes) = raw else {
            return Ok(None);
        };

        let ts = inner.next_ts_ns();
        let update_sql = format!(
            "UPDATE {} SET last_accessed_ns = ?1 WHERE namespace = ?2 AND {} = ?3",
            spec.table, spec.key_col
        );
        inner
            .conn
            .execute(&update_sql, params![ts, namespace, key])?;

        Ok(Some(bytes))
    }

    fn put_raw(
        &self,
        spec: CacheTableSpec,
        namespace: &str,
        key: &str,
        result_proto: &[u8],
    ) -> anyhow::Result<()> {
        let mut inner = self.inner.lock().expect("action cache mutex poisoned");
        self.put_raw_locked(&mut inner, spec, namespace, key, result_proto)
    }

    fn evict_after_put_in_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        spec: &CacheTableSpec,
        namespace: &str,
    ) -> anyhow::Result<()> {
        let per_ns_limit = self
            .max_private_entries_per_namespace
            .load(Ordering::Acquire);
        if per_ns_limit > 0 && namespace != PUBLIC_NAMESPACE && namespace != LEGACY_NAMESPACE {
            let ns_count_sql = format!(
                "SELECT COUNT(*) FROM {} WHERE namespace = ?1",
                spec.table
            );
            let ns_count: i64 =
                tx.query_row(&ns_count_sql, params![namespace], |row| row.get(0))?;
            let mut ns_count_u64 = u64::try_from(ns_count).unwrap_or(0);
            if ns_count_u64 > per_ns_limit {
                let ns_victim_sql = format!(
                    "SELECT {} FROM {} WHERE namespace = ?1 ORDER BY last_accessed_ns ASC LIMIT 1",
                    spec.key_col, spec.table
                );
                let ns_delete_sql = format!(
                    "DELETE FROM {} WHERE namespace = ?1 AND {} = ?2",
                    spec.table, spec.key_col
                );
                while ns_count_u64 > per_ns_limit {
                    let victim_key: Option<String> = tx
                        .query_row(&ns_victim_sql, params![namespace], |row| row.get(0))
                        .optional()?;
                    let Some(victim_key) = victim_key else {
                        break;
                    };
                    let deleted = tx.execute(&ns_delete_sql, params![namespace, victim_key])?;
                    if deleted == 0 {
                        break;
                    }
                    ns_count_u64 = ns_count_u64.saturating_sub(1);
                }
            }
        }

        let count_sql = format!(
            "SELECT COUNT(*), COALESCE(SUM(metadata_bytes), 0) FROM {}",
            spec.table
        );
        let (count, total_bytes): (i64, i64) =
            tx.query_row(&count_sql, [], |row| Ok((row.get(0)?, row.get(1)?)))?;
        let mut count_u64 = u64::try_from(count).unwrap_or(0);
        let mut bytes_u64 = u64::try_from(total_bytes).unwrap_or(0);

        let non_public_victim_sql = format!(
            "SELECT namespace, {}, metadata_bytes FROM {}
             WHERE namespace != 'public'
             ORDER BY last_accessed_ns ASC
             LIMIT 1",
            spec.key_col, spec.table
        );
        let public_victim_sql = format!(
            "SELECT namespace, {}, metadata_bytes FROM {}
             WHERE namespace = 'public'
             ORDER BY last_accessed_ns ASC
             LIMIT 1",
            spec.key_col, spec.table
        );
        let any_victim_sql = format!(
            "SELECT namespace, {}, metadata_bytes FROM {}
             ORDER BY last_accessed_ns ASC
             LIMIT 1",
            spec.key_col, spec.table
        );
        let delete_sql = format!(
            "DELETE FROM {} WHERE namespace = ?1 AND {} = ?2",
            spec.table, spec.key_col
        );
        let mut non_public_exhausted = false;

        loop {
            if count_u64 <= 1 || (count_u64 <= self.max_entries && bytes_u64 <= self.max_bytes) {
                break;
            }

            let victim: Option<(String, String, i64)> = if spec.protect_public_on_evict {
                let non_public = if non_public_exhausted {
                    None
                } else {
                    tx.query_row(&non_public_victim_sql, [], |row| {
                        Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                    })
                    .optional()?
                };
                if non_public.is_some() {
                    non_public
                } else {
                    non_public_exhausted = true;
                    tx.query_row(&public_victim_sql, [], |row| {
                        Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                    })
                    .optional()?
                }
            } else {
                tx.query_row(&any_victim_sql, [], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                })
                .optional()?
            };
            let Some((victim_ns, victim_key, victim_bytes)) = victim else {
                break;
            };

            let deleted = tx.execute(&delete_sql, params![victim_ns, victim_key])?;
            if deleted == 0 {
                break;
            }

            count_u64 = count_u64.saturating_sub(1);
            let victim_bytes_u64 = u64::try_from(victim_bytes).unwrap_or(0);
            bytes_u64 = bytes_u64.saturating_sub(victim_bytes_u64);
        }

        Ok(())
    }

    fn put_raw_locked(
        &self,
        inner: &mut ActionCacheInner,
        spec: CacheTableSpec,
        namespace: &str,
        key: &str,
        result_proto: &[u8],
    ) -> anyhow::Result<()> {
        let metadata_bytes = i64::try_from(result_proto.len()).unwrap_or(i64::MAX);

        let ts = inner.next_ts_ns();
        let tx = inner.conn.transaction()?;

        let insert_sql = format!(
            "INSERT OR REPLACE INTO {} (namespace, {}, result_proto, metadata_bytes, last_accessed_ns)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            spec.table, spec.key_col
        );
        tx.execute(
            &insert_sql,
            params![namespace, key, result_proto, metadata_bytes, ts],
        )?;

        self.evict_after_put_in_tx(&tx, &spec, namespace)?;

        tx.commit()?;
        Ok(())
    }

    fn delete_raw(&self, spec: CacheTableSpec, namespace: &str, key: &str) -> anyhow::Result<()> {
        let inner = self.inner.lock().expect("action cache mutex poisoned");
        let sql = format!(
            "DELETE FROM {} WHERE namespace = ?1 AND {} = ?2",
            spec.table, spec.key_col
        );
        inner.conn.execute(&sql, params![namespace, key])?;
        Ok(())
    }

    fn entry_count_raw(
        &self,
        spec: CacheTableSpec,
        namespace: Option<&str>,
    ) -> anyhow::Result<u64> {
        let inner = self.inner.lock().expect("action cache mutex poisoned");
        let count: i64 = match namespace {
            Some(ns) => {
                let sql = format!(
                    "SELECT COUNT(*) FROM {} WHERE namespace = ?1",
                    spec.table
                );
                inner.conn.query_row(&sql, params![ns], |row| row.get(0))?
            }
            None => {
                let sql = format!("SELECT COUNT(*) FROM {}", spec.table);
                inner.conn.query_row(&sql, [], |row| row.get(0))?
            }
        };
        Ok(u64::try_from(count).unwrap_or(0))
    }

    pub fn get_in(
        &self,
        namespace: &str,
        action_key: &str,
    ) -> anyhow::Result<Option<ActionResult>> {
        let Some(bytes) = self.get_raw(ACTION_CACHE_TABLE, namespace, action_key)? else {
            return Ok(None);
        };
        Ok(Some(ActionResult::decode(bytes.as_slice())?))
    }

    pub fn put_in(
        &self,
        namespace: &str,
        action_key: &str,
        result: &ActionResult,
    ) -> anyhow::Result<()> {
        let result_proto = result.encode_to_vec();
        self.put_raw(ACTION_CACHE_TABLE, namespace, action_key, &result_proto)
    }

    pub fn put_in_linked_binary(
        &self,
        namespace: &str,
        action_key: &str,
        result: &ActionResult,
        binary_group: &str,
        max_per_group: u64,
    ) -> anyhow::Result<LinkedBinaryPutOutcome> {
        let result_proto = result.encode_to_vec();
        let metadata_bytes = i64::try_from(result_proto.len()).unwrap_or(i64::MAX);

        let mut inner = self.inner.lock().expect("action cache mutex poisoned");
        let ts = inner.next_ts_ns();
        let tx = inner.conn.transaction()?;

        tx.execute(
            "INSERT OR REPLACE INTO action_cache (namespace, action_key, result_proto, metadata_bytes, last_accessed_ns, binary_group)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                namespace,
                action_key,
                result_proto,
                metadata_bytes,
                ts,
                binary_group
            ],
        )?;

        let mut outcome = LinkedBinaryPutOutcome::default();
        if max_per_group > 0 && !binary_group.is_empty() && namespace != PUBLIC_NAMESPACE {
            let count: i64 = tx.query_row(
                "SELECT COUNT(*) FROM action_cache WHERE namespace = ?1 AND binary_group = ?2",
                params![namespace, binary_group],
                |row| row.get(0),
            )?;
            let mut count_u64 = u64::try_from(count).unwrap_or(0);

            while count_u64 > max_per_group {
                let victim: Option<(i64, Vec<u8>)> = tx
                    .query_row(
                        "SELECT rowid, result_proto FROM action_cache
                         WHERE namespace = ?1 AND binary_group = ?2
                         ORDER BY last_accessed_ns ASC, rowid ASC
                         LIMIT 1",
                        params![namespace, binary_group],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .optional()?;
                let Some((victim_rowid, victim_proto)) = victim else {
                    break;
                };
                let deleted = tx.execute(
                    "DELETE FROM action_cache WHERE rowid = ?1",
                    params![victim_rowid],
                )?;
                if deleted == 0 {
                    break;
                }
                count_u64 = count_u64.saturating_sub(1);
                if let Ok(decoded) = ActionResult::decode(victim_proto.as_slice()) {
                    outcome.evicted_results.push(decoded);
                }
            }

            if !outcome.evicted_results.is_empty() {
                for out in &result.outputs {
                    outcome.retained_group_digests.insert(out.digest.clone());
                }
                let mut stmt = tx.prepare(
                    "SELECT result_proto FROM action_cache WHERE namespace = ?1 AND binary_group = ?2",
                )?;
                let mut rows = stmt.query(params![namespace, binary_group])?;
                while let Some(row) = rows.next()? {
                    let bytes: Vec<u8> = row.get(0)?;
                    if let Ok(decoded) = ActionResult::decode(bytes.as_slice()) {
                        for out in decoded.outputs {
                            outcome.retained_group_digests.insert(out.digest);
                        }
                    }
                }
            }
        }

        self.evict_after_put_in_tx(&tx, &ACTION_CACHE_TABLE, namespace)?;
        tx.commit()?;
        Ok(outcome)
    }

    /// Atomically writes `(namespace, action_key) -> result` unless an existing row in
    /// `(namespace, action_key)` decodes with `existing.linked_glibc = Some(old_g)` such that:
    ///   - `result.linked_glibc` is `None` (never clobber a valid glibc-tagged entry with `None`), OR
    ///   - `result.linked_glibc = Some(new_g)` AND `(old_g.major, old_g.minor) < (new_g.major, new_g.minor)`,
    ///
    /// AND `existing_is_valid(&existing)` returns `true`.
    /// Uses optimistic compare-and-swap on the raw `result_proto` bytes (up to 4 retries) so
    /// `existing_is_valid` is never invoked while holding `self.inner` (zero lock nesting, zero TOCTOU).
    /// Returns `Ok(true)` if `result` was written, `Ok(false)` if an existing entry was preserved.
    pub fn put_in_preserving_lower_glibc<F>(
        &self,
        namespace: &str,
        action_key: &str,
        result: &ActionResult,
        mut existing_is_valid: F,
    ) -> anyhow::Result<bool>
    where
        F: FnMut(&ActionResult) -> bool,
    {
        let result_proto = result.encode_to_vec();
        const MAX_ATTEMPTS: usize = 4;
        for _ in 0..MAX_ATTEMPTS {
            let mut inner = self.inner.lock().expect("action cache mutex poisoned");
            let existing_bytes: Option<Vec<u8>> = inner
                .conn
                .query_row(
                    "SELECT result_proto FROM action_cache WHERE namespace = ?1 AND action_key = ?2",
                    params![namespace, action_key],
                    |row| row.get(0),
                )
                .optional()?;

            let Some(existing_bytes) = existing_bytes else {
                self.put_raw_locked(
                    &mut inner,
                    ACTION_CACHE_TABLE,
                    namespace,
                    action_key,
                    &result_proto,
                )?;
                return Ok(true);
            };

            let existing_beats = ActionResult::decode(existing_bytes.as_slice())
                .ok()
                .and_then(|e| e.linked_glibc.map(|old_g| (e, old_g)))
                .filter(|(_, old_g)| match &result.linked_glibc {
                    None => true,
                    Some(new_g) => (old_g.major, old_g.minor) < (new_g.major, new_g.minor),
                });

            let Some((existing_result, _)) = existing_beats else {
                self.put_raw_locked(
                    &mut inner,
                    ACTION_CACHE_TABLE,
                    namespace,
                    action_key,
                    &result_proto,
                )?;
                return Ok(true);
            };

            // Release self.inner before invoking caller validation to prevent lock nesting.
            drop(inner);
            if existing_is_valid(&existing_result) {
                return Ok(false);
            }

            let mut inner = self.inner.lock().expect("action cache mutex poisoned");
            let current_bytes: Option<Vec<u8>> = inner
                .conn
                .query_row(
                    "SELECT result_proto FROM action_cache WHERE namespace = ?1 AND action_key = ?2",
                    params![namespace, action_key],
                    |row| row.get(0),
                )
                .optional()?;
            if current_bytes.as_deref() == Some(existing_bytes.as_slice())
                || current_bytes.is_none()
            {
                self.put_raw_locked(
                    &mut inner,
                    ACTION_CACHE_TABLE,
                    namespace,
                    action_key,
                    &result_proto,
                )?;
                return Ok(true);
            }
            // Concurrent writer modified the row while we dropped the lock; retry.
        }
        Ok(false)
    }

    pub fn delete_in(&self, namespace: &str, action_key: &str) -> anyhow::Result<()> {
        self.delete_raw(ACTION_CACHE_TABLE, namespace, action_key)
    }

    pub fn entry_count_in(&self, namespace: &str) -> anyhow::Result<u64> {
        self.entry_count_raw(ACTION_CACHE_TABLE, Some(namespace))
    }

    pub fn get(&self, action_key: &str) -> anyhow::Result<Option<ActionResult>> {
        self.get_in(LEGACY_NAMESPACE, action_key)
    }

    pub fn put(&self, action_key: &str, result: &ActionResult) -> anyhow::Result<()> {
        self.put_in(LEGACY_NAMESPACE, action_key, result)
    }

    pub fn delete(&self, action_key: &str) -> anyhow::Result<()> {
        self.delete_in(LEGACY_NAMESPACE, action_key)
    }

    pub fn entry_count(&self) -> anyhow::Result<u64> {
        self.entry_count_raw(ACTION_CACHE_TABLE, None)
    }

    pub fn get_c_object_in(
        &self,
        namespace: &str,
        cache_key: &str,
    ) -> anyhow::Result<Option<CObjectResult>> {
        let Some(bytes) = self.get_raw(C_ACTION_CACHE_TABLE, namespace, cache_key)? else {
            return Ok(None);
        };
        Ok(Some(CObjectResult::decode(bytes.as_slice())?))
    }

    pub fn put_c_object_in(
        &self,
        namespace: &str,
        cache_key: &str,
        result: &CObjectResult,
    ) -> anyhow::Result<()> {
        let result_proto = result.encode_to_vec();
        self.put_raw(C_ACTION_CACHE_TABLE, namespace, cache_key, &result_proto)
    }

    pub fn delete_c_object_in(&self, namespace: &str, cache_key: &str) -> anyhow::Result<()> {
        self.delete_raw(C_ACTION_CACHE_TABLE, namespace, cache_key)
    }

    pub fn get_c_object(&self, cache_key: &str) -> anyhow::Result<Option<CObjectResult>> {
        self.get_c_object_in(LEGACY_NAMESPACE, cache_key)
    }

    pub fn put_c_object(&self, cache_key: &str, result: &CObjectResult) -> anyhow::Result<()> {
        self.put_c_object_in(LEGACY_NAMESPACE, cache_key, result)
    }

    pub fn delete_c_object(&self, cache_key: &str) -> anyhow::Result<()> {
        self.delete_c_object_in(LEGACY_NAMESPACE, cache_key)
    }

    pub fn c_entry_count(&self) -> anyhow::Result<u64> {
        self.entry_count_raw(C_ACTION_CACHE_TABLE, None)
    }

    /// Returns the stored zstd-compressed variant blobs (highest-priority/newest first)
    /// for `(namespace, manifest_key)`, bumping `last_accessed_ns`.
    pub fn get_build_script_manifest_in(
        &self,
        namespace: &str,
        manifest_key: &str,
    ) -> anyhow::Result<Vec<Vec<u8>>> {
        let Some(bytes) =
            self.get_raw(BUILD_SCRIPT_MANIFEST_TABLE, namespace, manifest_key)?
        else {
            return Ok(Vec::new());
        };
        Ok(BuildScriptManifestRow::decode(bytes.as_slice())?.variants_zstd)
    }

    /// Atomically merges a single validated `variant_zstd` into `(namespace, manifest_key)`
    /// inside a single SQLite `IMMEDIATE` transaction:
    /// - Deduplicates by exact `variant_zstd` byte equality (moving matching variant to index 0,
    ///   most-recent first),
    /// - Evicts oldest variants (from the tail) until `len <= MAX_BUILD_SCRIPT_MANIFEST_VARIANTS`
    ///   and total compressed variant bytes `<= MAX_BUILD_SCRIPT_MANIFEST_ROW_COMPRESSED_BYTES`
    ///   (always retaining at least the newly inserted variant at index 0),
    /// - Runs `evict_after_put_in_tx` for `BUILD_SCRIPT_MANIFEST_TABLE`.
    pub fn merge_build_script_manifest_variant_in(
        &self,
        namespace: &str,
        manifest_key: &str,
        variant_zstd: Vec<u8>,
    ) -> anyhow::Result<()> {
        let mut inner = self.inner.lock().expect("action cache mutex poisoned");
        let ts = inner.next_ts_ns();
        let tx = inner
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

        let existing_bytes: Option<Vec<u8>> = tx
            .query_row(
                "SELECT result_proto FROM build_script_manifests WHERE namespace = ?1 AND manifest_key = ?2",
                params![namespace, manifest_key],
                |row| row.get(0),
            )
            .optional()?;
        let mut variants = existing_bytes
            .and_then(|bytes| BuildScriptManifestRow::decode(bytes.as_slice()).ok())
            .map(|row| row.variants_zstd)
            .unwrap_or_default();

        variants.retain(|existing| existing != &variant_zstd);
        variants.insert(0, variant_zstd);

        let mut total_bytes: usize = variants.iter().map(Vec::len).sum();
        while variants.len() > MAX_BUILD_SCRIPT_MANIFEST_VARIANTS
            || (variants.len() > 1 && total_bytes > MAX_BUILD_SCRIPT_MANIFEST_ROW_COMPRESSED_BYTES)
        {
            if let Some(removed) = variants.pop() {
                total_bytes = total_bytes.saturating_sub(removed.len());
            } else {
                break;
            }
        }

        let encoded_row = BuildScriptManifestRow {
            variants_zstd: variants,
        }
        .encode_to_vec();
        let metadata_bytes = i64::try_from(encoded_row.len()).unwrap_or(i64::MAX);

        tx.execute(
            "INSERT OR REPLACE INTO build_script_manifests (namespace, manifest_key, result_proto, metadata_bytes, last_accessed_ns)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![namespace, manifest_key, encoded_row, metadata_bytes, ts],
        )?;

        self.evict_after_put_in_tx(&tx, &BUILD_SCRIPT_MANIFEST_TABLE, namespace)?;
        tx.commit()?;
        Ok(())
    }

    pub fn delete_build_script_manifest_in(
        &self,
        namespace: &str,
        manifest_key: &str,
    ) -> anyhow::Result<()> {
        self.delete_raw(BUILD_SCRIPT_MANIFEST_TABLE, namespace, manifest_key)
    }

    pub fn get_build_script_result_in(
        &self,
        namespace: &str,
        concrete_key: &str,
    ) -> anyhow::Result<Option<BuildScriptResult>> {
        let Some(bytes) =
            self.get_raw(BUILD_SCRIPT_ACTION_CACHE_TABLE, namespace, concrete_key)?
        else {
            return Ok(None);
        };
        Ok(Some(BuildScriptResult::decode(bytes.as_slice())?))
    }

    pub fn put_build_script_result_in(
        &self,
        namespace: &str,
        concrete_key: &str,
        result: &BuildScriptResult,
    ) -> anyhow::Result<()> {
        let result_proto = result.encode_to_vec();
        self.put_raw(
            BUILD_SCRIPT_ACTION_CACHE_TABLE,
            namespace,
            concrete_key,
            &result_proto,
        )
    }

    pub fn delete_build_script_result_in(
        &self,
        namespace: &str,
        concrete_key: &str,
    ) -> anyhow::Result<()> {
        self.delete_raw(BUILD_SCRIPT_ACTION_CACHE_TABLE, namespace, concrete_key)
    }

    pub fn build_script_manifest_count(&self) -> anyhow::Result<u64> {
        self.entry_count_raw(BUILD_SCRIPT_MANIFEST_TABLE, None)
    }

    pub fn build_script_result_count(&self) -> anyhow::Result<u64> {
        self.entry_count_raw(BUILD_SCRIPT_ACTION_CACHE_TABLE, None)
    }

    /// Returns the persisted random cache epoch for `namespace`, lazily inserting a fresh
    /// random UUID token if no row exists yet.
    pub fn namespace_epoch(&self, namespace: &str) -> anyhow::Result<String> {
        anyhow::ensure!(!namespace.is_empty(), "namespace must not be empty");
        let inner = self.inner.lock().expect("action cache mutex poisoned");
        get_or_create_epoch_locked(&inner.conn, namespace)
    }

    /// Returns the effective cache epoch for a caller in `namespace`:
    /// - In single-tenant mode (`!multi_tenant`) or when `namespace == PUBLIC_NAMESPACE`
    ///   or `namespace == LEGACY_NAMESPACE`: returns `namespace_epoch(namespace)`.
    /// - In multi-tenant mode for a private tenant namespace: returns
    ///   `format!("{tenant_epoch}:{public_epoch}")` computed under a single mutex lock
    ///   so both private and `"public"` namespace invalidations are detected in O(1).
    pub fn effective_epoch_for_namespace(
        &self,
        namespace: &str,
        multi_tenant: bool,
    ) -> anyhow::Result<String> {
        anyhow::ensure!(!namespace.is_empty(), "namespace must not be empty");
        let inner = self.inner.lock().expect("action cache mutex poisoned");
        let ns_epoch = get_or_create_epoch_locked(&inner.conn, namespace)?;
        if !multi_tenant || namespace == PUBLIC_NAMESPACE || namespace == LEGACY_NAMESPACE {
            return Ok(ns_epoch);
        }
        let public_epoch = get_or_create_epoch_locked(&inner.conn, PUBLIC_NAMESPACE)?;
        Ok(format!("{ns_epoch}:{public_epoch}"))
    }

    /// Batch lookup & LRU touch in one SQLite transaction using a prepared per-key statement
    /// (safe for up to `MAX_DTLTO_JOBS_PER_LINK = 8_192`, never hitting `SQLITE_MAX_VARIABLE_NUMBER`).
    pub fn get_dtlto_objects_batch(
        &self,
        namespace: &str,
        cache_keys: &[String],
    ) -> anyhow::Result<HashMap<String, DtltoCachedObject>> {
        if namespace.is_empty() || namespace == PUBLIC_NAMESPACE || cache_keys.is_empty() {
            return Ok(HashMap::new());
        }
        let mut inner = self.inner.lock().expect("action cache mutex poisoned");
        let ts = inner.next_ts_ns();
        let tx = inner.conn.transaction()?;
        let mut out = HashMap::new();
        {
            let mut select_stmt = tx.prepare(
                "SELECT obj_digest, obj_raw_size, dwo_digest, dwo_raw_size
                 FROM dtlto_object_cache
                 WHERE namespace = ?1 AND cache_key = ?2",
            )?;
            let mut touch_stmt = tx.prepare(
                "UPDATE dtlto_object_cache
                 SET last_accessed_ns = ?1
                 WHERE namespace = ?2 AND cache_key = ?3",
            )?;
            for key in cache_keys {
                if out.contains_key(key) {
                    continue;
                }
                let row: Option<(String, i64, String, i64)> = select_stmt
                    .query_row(params![namespace, key], |r| {
                        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                    })
                    .optional()?;
                if let Some((obj_digest, size_raw, dwo_digest_str, dwo_size_raw)) = row {
                    let obj_raw_size = u64::try_from(size_raw).map_err(|_| {
                        anyhow::anyhow!("negative obj_raw_size {size_raw} in dtlto_object_cache")
                    })?;
                    let dwo_raw_size = u64::try_from(dwo_size_raw).map_err(|_| {
                        anyhow::anyhow!("negative dwo_raw_size {dwo_size_raw} in dtlto_object_cache")
                    })?;
                    anyhow::ensure!(
                        dwo_digest_str.is_empty() == (dwo_raw_size == 0),
                        "inconsistent dwo_digest/dwo_raw_size in dtlto_object_cache for key {key:?}"
                    );
                    let dwo_digest = if dwo_digest_str.is_empty() {
                        None
                    } else {
                        Some(dwo_digest_str)
                    };
                    touch_stmt.execute(params![ts, namespace, key])?;
                    out.insert(
                        key.clone(),
                        DtltoCachedObject {
                            obj_digest,
                            obj_raw_size,
                            dwo_digest,
                            dwo_raw_size,
                        },
                    );
                }
            }
        }
        tx.commit()?;
        Ok(out)
    }

    /// Self-healing deletion of stale rows (prepared per-key statement in one SQLite transaction).
    pub fn delete_dtlto_objects_batch(
        &self,
        namespace: &str,
        cache_keys: &[String],
    ) -> anyhow::Result<u64> {
        if namespace.is_empty() || namespace == PUBLIC_NAMESPACE || cache_keys.is_empty() {
            return Ok(0);
        }
        let mut inner = self.inner.lock().expect("action cache mutex poisoned");
        let tx = inner.conn.transaction()?;
        let mut deleted = 0u64;
        {
            let mut del_stmt = tx.prepare(
                "DELETE FROM dtlto_object_cache WHERE namespace = ?1 AND cache_key = ?2",
            )?;
            for key in cache_keys {
                deleted += del_stmt.execute(params![namespace, key])? as u64;
            }
        }
        tx.commit()?;
        Ok(deleted)
    }

    /// O(1) indexed reference check across `dtlto_object_cache` (`obj_digest` and `dwo_digest`)
    /// and `rlib_split_slices` (used under `pin_evict_gate.write()` in
    /// `reclaim_evicted_dtlto_blobs` to close the read->write TOCTOU window).
    pub fn is_dtlto_digest_referenced(
        &self,
        namespace: &str,
        obj_digest: &str,
    ) -> anyhow::Result<bool> {
        if namespace.is_empty() || namespace == PUBLIC_NAMESPACE || obj_digest.is_empty() {
            return Ok(false);
        }
        let inner = self.inner.lock().expect("action cache mutex poisoned");
        let exists: i64 = inner.conn.query_row(
            "SELECT EXISTS(
                 SELECT 1 FROM dtlto_object_cache WHERE namespace = ?1 AND obj_digest = ?2
                 UNION ALL
                 SELECT 1 FROM dtlto_object_cache WHERE namespace = ?1 AND dwo_digest = ?2 AND dwo_digest != ''
                 UNION ALL
                 SELECT 1 FROM rlib_split_slices WHERE namespace = ?1 AND slice_digest = ?2
             )",
            params![namespace, obj_digest],
            |row| row.get(0),
        )?;
        Ok(exists != 0)
    }

    /// Returns the subset of `dwo_digests` that appear as a non-empty `dwo_digest` in
    /// `dtlto_object_cache` for `namespace` (using `idx_dtlto_obj_ns_dwo_digest`).
    /// Never matches `.o`-only `obj_digest` rows, and returns empty for empty or `PUBLIC_NAMESPACE`.
    pub fn filter_dtlto_dwo_digests_in_namespace(
        &self,
        namespace: &str,
        dwo_digests: &[String],
    ) -> anyhow::Result<HashSet<String>> {
        if dwo_digests.is_empty() || namespace.is_empty() || namespace == PUBLIC_NAMESPACE {
            return Ok(HashSet::new());
        }
        let inner = self.inner.lock().expect("action cache mutex poisoned");
        let mut stmt = inner.conn.prepare(
            "SELECT 1 FROM dtlto_object_cache
             WHERE namespace = ?1 AND dwo_digest = ?2 AND dwo_digest != ''
             LIMIT 1",
        )?;
        let mut out = HashSet::new();
        for digest in dwo_digests {
            if digest.is_empty() || out.contains(digest) {
                continue;
            }
            if stmt
                .query_row(params![namespace, digest], |_| Ok(()))
                .optional()?
                .is_some()
            {
                out.insert(digest.clone());
            }
        }
        Ok(out)
    }

    /// Inserts/updates `(namespace, cache_key) -> (obj_digest, obj_raw_size, dwo_digest, dwo_raw_size)`
    /// and enforces dedicated `max_entries_per_tenant` and `max_bytes_per_tenant` LRU limits for `namespace`.
    #[allow(clippy::too_many_arguments)]
    pub fn put_dtlto_object(
        &self,
        namespace: &str,
        cache_key: &str,
        obj_digest: &str,
        obj_raw_size: u64,
        dwo: Option<(&str, u64)>,
        max_entries_per_tenant: u64,
        max_bytes_per_tenant: u64,
    ) -> anyhow::Result<DtltoPutOutcome> {
        anyhow::ensure!(
            !namespace.is_empty() && namespace != PUBLIC_NAMESPACE,
            "dtlto_object_cache rejects empty or public namespace {namespace:?}"
        );
        let (dwo_digest_str, dwo_raw_size) = dwo.unwrap_or(("", 0));
        if dwo.is_some() {
            anyhow::ensure!(
                !dwo_digest_str.is_empty() && dwo_raw_size > 0,
                "dtlto_object_cache requires non-empty dwo_digest and positive dwo_raw_size when dwo is Some"
            );
        }
        let obj_raw_size_i64 = i64::try_from(obj_raw_size).map_err(|_| {
            anyhow::anyhow!("dtlto_object_cache obj_raw_size ({obj_raw_size}) exceeds i64::MAX")
        })?;
        let dwo_raw_size_i64 = i64::try_from(dwo_raw_size).map_err(|_| {
            anyhow::anyhow!("dtlto_object_cache dwo_raw_size ({dwo_raw_size}) exceeds i64::MAX")
        })?;
        let entry_total_bytes = obj_raw_size.checked_add(dwo_raw_size).ok_or_else(|| {
            anyhow::anyhow!("dtlto_object_cache combined obj+dwo size overflows u64")
        })?;
        anyhow::ensure!(
            i64::try_from(entry_total_bytes).is_ok(),
            "dtlto_object_cache combined obj+dwo size ({entry_total_bytes}) exceeds i64::MAX"
        );
        if max_entries_per_tenant == 0
            || max_bytes_per_tenant == 0
            || entry_total_bytes > max_bytes_per_tenant
        {
            return Ok(DtltoPutOutcome::default());
        }

        let mut inner = self.inner.lock().expect("action cache mutex poisoned");
        let ts = inner.next_ts_ns();
        let tx = inner.conn.transaction()?;

        let mut candidate_digests: Vec<String> = Vec::new();
        let old_digests: Option<(String, String)> = tx
            .query_row(
                "SELECT obj_digest, dwo_digest FROM dtlto_object_cache WHERE namespace = ?1 AND cache_key = ?2",
                params![namespace, cache_key],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        if let Some((old_obj, old_dwo)) = old_digests {
            if !old_obj.is_empty() && old_obj != obj_digest && old_obj != dwo_digest_str {
                candidate_digests.push(old_obj);
            }
            if !old_dwo.is_empty() && old_dwo != obj_digest && old_dwo != dwo_digest_str {
                candidate_digests.push(old_dwo);
            }
        }

        tx.execute(
            "INSERT OR REPLACE INTO dtlto_object_cache
             (namespace, cache_key, obj_digest, obj_raw_size, dwo_digest, dwo_raw_size, last_accessed_ns)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                namespace,
                cache_key,
                obj_digest,
                obj_raw_size_i64,
                dwo_digest_str,
                dwo_raw_size_i64,
                ts
            ],
        )?;

        let (count_raw, total_bytes_raw): (i64, i64) = tx.query_row(
            "SELECT COUNT(*), COALESCE(SUM(obj_raw_size + dwo_raw_size), 0)
             FROM dtlto_object_cache
             WHERE namespace = ?1",
            params![namespace],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let mut count_u64 = u64::try_from(count_raw).unwrap_or(0);
        let mut bytes_u64 = u64::try_from(total_bytes_raw).unwrap_or(0);
        let mut evicted_entries = 0u64;

        while count_u64 > max_entries_per_tenant || bytes_u64 > max_bytes_per_tenant {
            let victim: Option<(String, String, i64, String, i64)> = tx
                .query_row(
                    "SELECT cache_key, obj_digest, obj_raw_size, dwo_digest, dwo_raw_size
                     FROM dtlto_object_cache
                     WHERE namespace = ?1 AND cache_key != ?2
                     ORDER BY last_accessed_ns ASC, rowid ASC
                     LIMIT 1",
                    params![namespace, cache_key],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
                )
                .optional()?;
            let Some((
                victim_key,
                victim_obj_digest,
                victim_obj_size_raw,
                victim_dwo_digest,
                victim_dwo_size_raw,
            )) = victim
            else {
                break;
            };
            let deleted = tx.execute(
                "DELETE FROM dtlto_object_cache WHERE namespace = ?1 AND cache_key = ?2",
                params![namespace, victim_key],
            )?;
            if deleted == 0 {
                break;
            }
            count_u64 = count_u64.saturating_sub(1);
            let victim_obj_size = u64::try_from(victim_obj_size_raw).unwrap_or(0);
            let victim_dwo_size = u64::try_from(victim_dwo_size_raw).unwrap_or(0);
            bytes_u64 = bytes_u64.saturating_sub(victim_obj_size.saturating_add(victim_dwo_size));
            evicted_entries += 1;
            if !victim_obj_digest.is_empty() {
                candidate_digests.push(victim_obj_digest);
            }
            if !victim_dwo_digest.is_empty() {
                candidate_digests.push(victim_dwo_digest);
            }
        }

        let unreferenced_evicted_digests =
            filter_unreferenced_dtlto_digests(&tx, namespace, candidate_digests)?;

        tx.commit()?;
        Ok(DtltoPutOutcome {
            unreferenced_evicted_digests,
            evicted_entries,
        })
    }

    pub fn get_rlib_split_manifest(
        &self,
        namespace: &str,
        cache_key: &str,
    ) -> anyhow::Result<Option<RlibSplitManifestProto>> {
        if namespace.is_empty() || namespace == PUBLIC_NAMESPACE || cache_key.is_empty() {
            return Ok(None);
        }
        let mut inner = self.inner.lock().expect("action cache mutex poisoned");
        let ts = inner.next_ts_ns();
        let tx = inner.conn.transaction()?;
        let raw: Option<Vec<u8>> = tx
            .query_row(
                "SELECT manifest_proto
                 FROM rlib_split_cache
                 WHERE namespace = ?1 AND cache_key = ?2",
                params![namespace, cache_key],
                |row| row.get(0),
            )
            .optional()?;
        let Some(raw) = raw else {
            tx.commit()?;
            return Ok(None);
        };
        let manifest = RlibSplitManifestProto::decode(raw.as_slice())?;
        tx.execute(
            "UPDATE rlib_split_cache
             SET last_accessed_ns = ?1
             WHERE namespace = ?2 AND cache_key = ?3",
            params![ts, namespace, cache_key],
        )?;
        tx.commit()?;
        Ok(Some(manifest))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn put_rlib_split_manifest(
        &self,
        namespace: &str,
        cache_key: &str,
        manifest: &RlibSplitManifestProto,
        unique_slice_digests: &[String],
        total_slice_bytes: u64,
        max_entries_per_tenant: u64,
        max_bytes_per_tenant: u64,
    ) -> anyhow::Result<RlibSplitPutOutcome> {
        anyhow::ensure!(
            !namespace.is_empty() && namespace != PUBLIC_NAMESPACE,
            "rlib_split_cache rejects empty or public namespace {namespace:?}"
        );
        anyhow::ensure!(
            !cache_key.is_empty(),
            "rlib_split_cache rejects empty cache_key"
        );
        let total_slice_bytes_i64 = i64::try_from(total_slice_bytes).map_err(|_| {
            anyhow::anyhow!(
                "rlib_split_cache total_slice_bytes ({total_slice_bytes}) exceeds i64::MAX"
            )
        })?;
        if max_entries_per_tenant == 0
            || max_bytes_per_tenant == 0
            || total_slice_bytes > max_bytes_per_tenant
        {
            return Ok(RlibSplitPutOutcome::default());
        }

        let manifest_bytes = manifest.encode_to_vec();
        let mut inner = self.inner.lock().expect("action cache mutex poisoned");
        let ts = inner.next_ts_ns();
        let tx = inner.conn.transaction()?;

        let mut candidate_digests: Vec<String> = {
            let mut stmt = tx.prepare(
                "SELECT slice_digest
                 FROM rlib_split_slices
                 WHERE namespace = ?1 AND cache_key = ?2",
            )?;
            let rows = stmt.query_map(params![namespace, cache_key], |row| row.get::<_, String>(0))?;
            rows.collect::<Result<Vec<_>, _>>()?
        };

        tx.execute(
            "DELETE FROM rlib_split_slices WHERE namespace = ?1 AND cache_key = ?2",
            params![namespace, cache_key],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO rlib_split_cache
             (namespace, cache_key, manifest_proto, total_slice_bytes, last_accessed_ns)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                namespace,
                cache_key,
                manifest_bytes,
                total_slice_bytes_i64,
                ts
            ],
        )?;
        {
            let mut ins_stmt = tx.prepare(
                "INSERT OR IGNORE INTO rlib_split_slices (namespace, cache_key, slice_digest)
                 VALUES (?1, ?2, ?3)",
            )?;
            for digest in unique_slice_digests {
                ins_stmt.execute(params![namespace, cache_key, digest])?;
            }
        }

        let (count_raw, total_bytes_raw): (i64, i64) = tx.query_row(
            "SELECT COUNT(*), COALESCE(SUM(total_slice_bytes), 0)
             FROM rlib_split_cache
             WHERE namespace = ?1",
            params![namespace],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let mut count_u64 = u64::try_from(count_raw).unwrap_or(0);
        let mut bytes_u64 = u64::try_from(total_bytes_raw).unwrap_or(0);
        let mut evicted_entries = 0u64;

        while count_u64 > max_entries_per_tenant || bytes_u64 > max_bytes_per_tenant {
            let victim: Option<(String, i64)> = tx
                .query_row(
                    "SELECT cache_key, total_slice_bytes
                     FROM rlib_split_cache
                     WHERE namespace = ?1 AND cache_key != ?2
                     ORDER BY last_accessed_ns ASC, rowid ASC
                     LIMIT 1",
                    params![namespace, cache_key],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            let Some((victim_key, victim_size_raw)) = victim else {
                break;
            };
            {
                let mut stmt = tx.prepare(
                    "SELECT slice_digest
                     FROM rlib_split_slices
                     WHERE namespace = ?1 AND cache_key = ?2",
                )?;
                let rows =
                    stmt.query_map(params![namespace, victim_key], |row| row.get::<_, String>(0))?;
                for digest in rows {
                    candidate_digests.push(digest?);
                }
            }
            tx.execute(
                "DELETE FROM rlib_split_slices WHERE namespace = ?1 AND cache_key = ?2",
                params![namespace, victim_key],
            )?;
            let deleted = tx.execute(
                "DELETE FROM rlib_split_cache WHERE namespace = ?1 AND cache_key = ?2",
                params![namespace, victim_key],
            )?;
            if deleted == 0 {
                break;
            }
            count_u64 = count_u64.saturating_sub(1);
            let victim_size = u64::try_from(victim_size_raw).unwrap_or(0);
            bytes_u64 = bytes_u64.saturating_sub(victim_size);
            evicted_entries += 1;
        }

        let unreferenced_evicted_digests =
            filter_unreferenced_dtlto_digests(&tx, namespace, candidate_digests)?;

        tx.commit()?;
        Ok(RlibSplitPutOutcome {
            unreferenced_evicted_digests,
            evicted_entries,
        })
    }

    /// Deletes `(namespace, cache_key)` from `rlib_split_cache` and `rlib_split_slices`
    /// atomically and returns deduplicated slice digests from the deleted row that are no
    /// longer referenced by ANY remaining `rlib_split_slices` or `dtlto_object_cache` row
    /// in `namespace` (for sibling slice reclamation on stale-row self-heal).
    pub fn delete_rlib_split_manifest(
        &self,
        namespace: &str,
        cache_key: &str,
    ) -> anyhow::Result<Vec<String>> {
        if namespace.is_empty() || namespace == PUBLIC_NAMESPACE || cache_key.is_empty() {
            return Ok(Vec::new());
        }
        let mut inner = self.inner.lock().expect("action cache mutex poisoned");
        let tx = inner.conn.transaction()?;
        let candidate_digests: Vec<String> = {
            let mut stmt = tx.prepare(
                "SELECT slice_digest
                 FROM rlib_split_slices
                 WHERE namespace = ?1 AND cache_key = ?2",
            )?;
            let rows = stmt.query_map(params![namespace, cache_key], |row| row.get::<_, String>(0))?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        tx.execute(
            "DELETE FROM rlib_split_slices WHERE namespace = ?1 AND cache_key = ?2",
            params![namespace, cache_key],
        )?;
        tx.execute(
            "DELETE FROM rlib_split_cache WHERE namespace = ?1 AND cache_key = ?2",
            params![namespace, cache_key],
        )?;
        let unreferenced =
            filter_unreferenced_dtlto_digests(&tx, namespace, candidate_digests)?;
        tx.commit()?;
        Ok(unreferenced)
    }

    /// Deletes all Rust (`action_cache`), C/C++ (`c_action_cache`), build-script
    /// (`build_script_manifests`, `build_script_action_cache`), and ThinLTO object
    /// (`dtlto_object_cache`) entries for a private tenant namespace in a single SQLite
    /// transaction, rotating its `cache_epoch` atomically. Rejects empty, `"public"`, and `"legacy"`.
    pub fn purge_namespace_detailed(&self, namespace: &str) -> anyhow::Result<ActionCachePurgeOutcome> {
        anyhow::ensure!(
            !namespace.is_empty()
                && namespace != PUBLIC_NAMESPACE
                && namespace != LEGACY_NAMESPACE,
            "cannot purge protected action cache namespace {namespace:?}"
        );
        let mut inner = self.inner.lock().expect("action cache mutex poisoned");
        let tx = inner.conn.transaction()?;
        let rust_deleted = tx.execute(
            "DELETE FROM action_cache WHERE namespace = ?1",
            params![namespace],
        )?;
        let c_deleted = tx.execute(
            "DELETE FROM c_action_cache WHERE namespace = ?1",
            params![namespace],
        )?;
        tx.execute(
            "DELETE FROM build_script_manifests WHERE namespace = ?1",
            params![namespace],
        )?;
        tx.execute(
            "DELETE FROM build_script_action_cache WHERE namespace = ?1",
            params![namespace],
        )?;
        let dtlto_deleted = tx.execute(
            "DELETE FROM dtlto_object_cache WHERE namespace = ?1",
            params![namespace],
        )?;
        tx.execute(
            "DELETE FROM rlib_split_slices WHERE namespace = ?1",
            params![namespace],
        )?;
        let rlib_split_deleted = tx.execute(
            "DELETE FROM rlib_split_cache WHERE namespace = ?1",
            params![namespace],
        )?;
        let prev_epoch: Option<String> = tx
            .query_row(
                "SELECT cache_epoch FROM namespace_cache_epoch WHERE namespace = ?1",
                params![namespace],
                |row| row.get(0),
            )
            .optional()?;
        let mut new_epoch = uuid::Uuid::new_v4().simple().to_string();
        while prev_epoch.as_deref() == Some(new_epoch.as_str()) {
            new_epoch = uuid::Uuid::new_v4().simple().to_string();
        }
        tx.execute(
            "INSERT INTO namespace_cache_epoch (namespace, cache_epoch) VALUES (?1, ?2)
             ON CONFLICT(namespace) DO UPDATE SET cache_epoch = excluded.cache_epoch",
            params![namespace, new_epoch],
        )?;
        tx.commit()?;
        Ok(ActionCachePurgeOutcome {
            rust_entries_deleted: rust_deleted as u64,
            c_entries_deleted: c_deleted as u64,
            dtlto_entries_deleted: dtlto_deleted as u64,
            rlib_split_entries_deleted: rlib_split_deleted as u64,
        })
    }

    /// Deletes all Rust (`action_cache`), C/C++ (`c_action_cache`), build-script, and DTLTO
    /// object entries for a private tenant namespace in a single SQLite transaction, returning
    /// `(rust_entries_deleted, c_entries_deleted)`.
    pub fn purge_namespace(&self, namespace: &str) -> anyhow::Result<(u64, u64)> {
        let out = self.purge_namespace_detailed(namespace)?;
        Ok((out.rust_entries_deleted, out.c_entries_deleted))
    }
}

fn filter_unreferenced_dtlto_digests(
    tx: &rusqlite::Transaction<'_>,
    namespace: &str,
    candidate_digests: Vec<String>,
) -> anyhow::Result<Vec<String>> {
    let mut seen = HashSet::new();
    let mut unreferenced = Vec::new();
    if candidate_digests.is_empty() {
        return Ok(unreferenced);
    }
    let mut exists_stmt = tx.prepare(
        "SELECT EXISTS(
             SELECT 1 FROM dtlto_object_cache WHERE namespace = ?1 AND obj_digest = ?2
             UNION ALL
             SELECT 1 FROM dtlto_object_cache WHERE namespace = ?1 AND dwo_digest = ?2 AND dwo_digest != ''
             UNION ALL
             SELECT 1 FROM rlib_split_slices WHERE namespace = ?1 AND slice_digest = ?2
         )",
    )?;
    for digest in candidate_digests {
        if !seen.insert(digest.clone()) {
            continue;
        }
        let still_referenced: i64 =
            exists_stmt.query_row(params![namespace, digest], |row| row.get(0))?;
        if still_referenced == 0 {
            unreferenced.push(digest);
        }
    }
    Ok(unreferenced)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::OutputFile;
    use tempfile::TempDir;

    fn sample_result(tag: &str, padding_len: usize) -> ActionResult {
        ActionResult {
            exit_code: 0,
            stdout: vec![b'x'; padding_len],
            stderr: tag.as_bytes().to_vec(),
            outputs: vec![OutputFile {
                rel_path: format!("lib{tag}.rlib"),
                digest: "a".repeat(64),
                size_bytes: 123,
                is_executable: false,
            }],
            linked_glibc: None,
            orig_compile_ms: 0,
            orig_worker_speed_score: 0.0,
            embeds_canonical_src_path: false,
            embeds_canonical_out_path: false,
        }
    }

    #[test]
    fn action_cache_roundtrip_and_lru_eviction() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("nested").join("action-cache.db");

        // Max 2 entries, generous byte limit.
        let ac = ActionCache::open(&db_path, 2, 1024 * 1024).unwrap();
        assert_eq!(ac.entry_count().unwrap(), 0);
        assert!(ac.get("missing").unwrap().is_none());

        let r1 = sample_result("one", 10);
        let r2 = sample_result("two", 10);
        let r3 = sample_result("three", 10);

        ac.put("k1", &r1).unwrap();
        ac.put("k2", &r2).unwrap();
        assert_eq!(ac.entry_count().unwrap(), 2);

        // Touch k1 so k2 becomes the oldest entry.
        assert_eq!(ac.get("k1").unwrap(), Some(r1.clone()));

        // Inserting k3 evicts k2.
        ac.put("k3", &r3).unwrap();
        assert_eq!(ac.entry_count().unwrap(), 2);
        assert_eq!(ac.get("k1").unwrap(), Some(r1.clone()));
        assert!(ac.get("k2").unwrap().is_none());
        assert_eq!(ac.get("k3").unwrap(), Some(r3.clone()));

        // Delete k1.
        ac.delete("k1").unwrap();
        assert_eq!(ac.entry_count().unwrap(), 1);
        assert!(ac.get("k1").unwrap().is_none());

        // Reopen DB: k3 persists and monotonic last_accessed_ns stays strictly increasing.
        let prev_ts = ac.inner.lock().unwrap().last_ts_ns;
        drop(ac);

        let reopened = ActionCache::open(&db_path, 10, 200).unwrap();
        assert!(reopened.inner.lock().unwrap().last_ts_ns >= prev_ts);
        assert_eq!(reopened.entry_count().unwrap(), 1);
        assert_eq!(reopened.get("k3").unwrap(), Some(r3));

        // Exceeding max_bytes evicts oldest entry even when entry count <= max_entries.
        let big_a = sample_result("big_a", 120);
        let big_b = sample_result("big_b", 120);
        reopened.put("big_a", &big_a).unwrap();
        reopened.put("big_b", &big_b).unwrap();
        assert_eq!(reopened.entry_count().unwrap(), 1);
        assert!(reopened.get("k3").unwrap().is_none());
        assert!(reopened.get("big_a").unwrap().is_none());
        assert_eq!(reopened.get("big_b").unwrap(), Some(big_b));
    }

    fn sample_c_object(tag: &str, padding_len: usize) -> CObjectResult {
        CObjectResult {
            exit_code: 0,
            stdout: vec![b's'; padding_len],
            stderr: tag.as_bytes().to_vec(),
            object_file: Some(OutputFile {
                rel_path: format!("{tag}.o"),
                digest: "b".repeat(64),
                size_bytes: 456,
                is_executable: false,
            }),
        }
    }

    #[test]
    fn c_action_cache_isolated_from_rust_action_cache_and_evicts_lru() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("action-cache.db");

        let ac = ActionCache::open(&db_path, 2, 1024 * 1024).unwrap();
        assert_eq!(ac.entry_count().unwrap(), 0);
        assert_eq!(ac.c_entry_count().unwrap(), 0);

        let rust_res = sample_result("rust", 10);
        ac.put("shared-key", &rust_res).unwrap();
        assert_eq!(ac.entry_count().unwrap(), 1);
        assert_eq!(ac.c_entry_count().unwrap(), 0);
        assert!(ac.get_c_object("shared-key").unwrap().is_none());

        let c1 = sample_c_object("c1", 10);
        let c2 = sample_c_object("c2", 10);
        let c3 = sample_c_object("c3", 10);

        ac.put_c_object("shared-key", &c1).unwrap();
        ac.put_c_object("ck2", &c2).unwrap();
        assert_eq!(ac.entry_count().unwrap(), 1);
        assert_eq!(ac.c_entry_count().unwrap(), 2);

        // Touch shared-key in c_action_cache so ck2 becomes LRU, then insert ck3 to evict ck2.
        assert_eq!(ac.get_c_object("shared-key").unwrap(), Some(c1.clone()));
        ac.put_c_object("ck3", &c3).unwrap();
        assert_eq!(ac.c_entry_count().unwrap(), 2);
        assert_eq!(ac.get_c_object("shared-key").unwrap(), Some(c1));
        assert!(ac.get_c_object("ck2").unwrap().is_none());
        assert_eq!(ac.get_c_object("ck3").unwrap(), Some(c3.clone()));

        // Rust action_cache remains completely untouched.
        assert_eq!(ac.entry_count().unwrap(), 1);
        assert_eq!(ac.get("shared-key").unwrap(), Some(rust_res.clone()));

        // Delete from c_action_cache does not delete from Rust action_cache.
        ac.delete_c_object("shared-key").unwrap();
        assert!(ac.get_c_object("shared-key").unwrap().is_none());
        assert_eq!(ac.get("shared-key").unwrap(), Some(rust_res.clone()));
        assert_eq!(ac.c_entry_count().unwrap(), 1);

        // Reopen DB: last_ts_ns reflects MAX across both tables, and c_action_cache persists.
        let prev_ts = ac.inner.lock().unwrap().last_ts_ns;
        drop(ac);

        let reopened = ActionCache::open(&db_path, 10, 200).unwrap();
        assert!(reopened.inner.lock().unwrap().last_ts_ns >= prev_ts);
        assert_eq!(reopened.entry_count().unwrap(), 1);
        assert_eq!(reopened.c_entry_count().unwrap(), 1);
        assert_eq!(reopened.get("shared-key").unwrap(), Some(rust_res));
        assert_eq!(reopened.get_c_object("ck3").unwrap(), Some(c3));

        // Byte-cap LRU eviction on c_action_cache works independently.
        let big_ca = sample_c_object("big_ca", 120);
        let big_cb = sample_c_object("big_cb", 120);
        reopened.put_c_object("big_ca", &big_ca).unwrap();
        reopened.put_c_object("big_cb", &big_cb).unwrap();
        assert_eq!(reopened.c_entry_count().unwrap(), 1);
        assert!(reopened.get_c_object("ck3").unwrap().is_none());
        assert!(reopened.get_c_object("big_ca").unwrap().is_none());
        assert_eq!(reopened.get_c_object("big_cb").unwrap(), Some(big_cb));
        assert_eq!(reopened.entry_count().unwrap(), 1);
    }

    #[test]
    fn namespace_isolation_and_v1_schema_migration() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("v1-action-cache.db");

        let legacy_rust = sample_result("legacy-rust", 16);
        let legacy_c = sample_c_object("legacy-c", 16);

        // 1. Seed a genuine v1 SQLite database (no `namespace` column, old single-column PK and indexes).
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE action_cache (
                     action_key TEXT PRIMARY KEY,
                     result_proto BLOB NOT NULL,
                     metadata_bytes INTEGER NOT NULL,
                     last_accessed_ns INTEGER NOT NULL
                 );
                 CREATE INDEX idx_action_cache_lru ON action_cache(last_accessed_ns);
                 CREATE TABLE c_action_cache (
                     cache_key TEXT PRIMARY KEY,
                     result_proto BLOB NOT NULL,
                     metadata_bytes INTEGER NOT NULL,
                     last_accessed_ns INTEGER NOT NULL
                 );
                 CREATE INDEX idx_c_action_cache_lru ON c_action_cache(last_accessed_ns);",
            )
            .unwrap();
            let rust_bytes = legacy_rust.encode_to_vec();
            let c_bytes = legacy_c.encode_to_vec();
            conn.execute(
                "INSERT INTO action_cache (action_key, result_proto, metadata_bytes, last_accessed_ns)
                 VALUES (?1, ?2, ?3, ?4)",
                params!["v1-rust-key", rust_bytes.as_slice(), rust_bytes.len() as i64, 100i64],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO c_action_cache (cache_key, result_proto, metadata_bytes, last_accessed_ns)
                 VALUES (?1, ?2, ?3, ?4)",
                params!["v1-c-key", c_bytes.as_slice(), c_bytes.len() as i64, 200i64],
            )
            .unwrap();
        }

        // 2. Reopen via ActionCache::open -> migrates zero-loss into LEGACY_NAMESPACE and rebuilds indexes.
        let ac = ActionCache::open(&db_path, 4, 1024 * 1024).unwrap();
        assert_eq!(ac.get("v1-rust-key").unwrap(), Some(legacy_rust.clone()));
        assert_eq!(
            ac.get_in(LEGACY_NAMESPACE, "v1-rust-key").unwrap(),
            Some(legacy_rust.clone())
        );
        assert_eq!(ac.get_c_object("v1-c-key").unwrap(), Some(legacy_c.clone()));
        assert_eq!(
            ac.get_c_object_in(LEGACY_NAMESPACE, "v1-c-key").unwrap(),
            Some(legacy_c.clone())
        );
        assert_eq!(ac.entry_count_in(LEGACY_NAMESPACE).unwrap(), 1);
        assert_eq!(ac.entry_count_in("tenant-a").unwrap(), 0);

        {
            let inner = ac.inner.lock().unwrap();
            let mut stmt = inner
                .conn
                .prepare("SELECT name FROM sqlite_master WHERE type = 'index'")
                .unwrap();
            let indexes: Vec<String> = stmt
                .query_map([], |row| row.get(0))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            for expected_idx in [
                "idx_action_cache_lru",
                "idx_action_cache_ns_lru",
                "idx_c_action_cache_lru",
                "idx_c_action_cache_ns_lru",
            ] {
                assert!(
                    indexes.iter().any(|name| name == expected_idx),
                    "missing index {expected_idx} in {indexes:?}"
                );
            }
        }

        // 3. Tenant A and Tenant B with identical keys are strictly isolated in both tables.
        let rust_a = sample_result("tenant-a", 12);
        let rust_b = sample_result("tenant-b", 12);
        ac.put_in("tenant-a", "same-key", &rust_a).unwrap();
        ac.put_in("tenant-b", "same-key", &rust_b).unwrap();
        assert_eq!(ac.get_in("tenant-a", "same-key").unwrap(), Some(rust_a.clone()));
        assert_eq!(ac.get_in("tenant-b", "same-key").unwrap(), Some(rust_b.clone()));
        assert!(ac.get_in(LEGACY_NAMESPACE, "same-key").unwrap().is_none());
        assert_eq!(ac.entry_count_in("tenant-a").unwrap(), 1);
        assert_eq!(ac.entry_count_in("tenant-b").unwrap(), 1);
        assert_eq!(ac.entry_count().unwrap(), 3);

        ac.delete_in("tenant-a", "same-key").unwrap();
        assert!(ac.get_in("tenant-a", "same-key").unwrap().is_none());
        assert_eq!(ac.get_in("tenant-b", "same-key").unwrap(), Some(rust_b));
        assert_eq!(ac.entry_count_in("tenant-a").unwrap(), 0);
        assert_eq!(ac.entry_count_in("tenant-b").unwrap(), 1);

        let c_a = sample_c_object("c-a", 12);
        let c_b = sample_c_object("c-b", 12);
        ac.put_c_object_in("tenant-a", "same-c", &c_a).unwrap();
        ac.put_c_object_in("tenant-b", "same-c", &c_b).unwrap();
        assert_eq!(
            ac.get_c_object_in("tenant-a", "same-c").unwrap(),
            Some(c_a)
        );
        assert_eq!(
            ac.get_c_object_in("tenant-b", "same-c").unwrap(),
            Some(c_b.clone())
        );
        assert!(ac.get_c_object("same-c").unwrap().is_none());
        ac.delete_c_object_in("tenant-a", "same-c").unwrap();
        assert!(ac.get_c_object_in("tenant-a", "same-c").unwrap().is_none());
        assert_eq!(ac.get_c_object_in("tenant-b", "same-c").unwrap(), Some(c_b));

        // 4. 'public' action_cache entries survive private tenant eviction churn.
        drop(ac);
        let bounded_path = dir.path().join("bounded-public.db");
        let bounded = ActionCache::open(&bounded_path, 2, 1024 * 1024).unwrap();
        let pub_res = sample_result("pub", 8);
        let priv_1 = sample_result("priv1", 8);
        let priv_2 = sample_result("priv2", 8);
        let priv_3 = sample_result("priv3", 8);

        bounded.put_in(PUBLIC_NAMESPACE, "pub-key", &pub_res).unwrap();
        bounded.put_in("tenant-a", "p1", &priv_1).unwrap();
        // Now at 2 entries; inserting p2 must evict private p1, NOT older 'public' pub-key.
        bounded.put_in("tenant-a", "p2", &priv_2).unwrap();
        // Inserting p3 must evict private p2, still keeping 'public' pub-key intact.
        bounded.put_in("tenant-b", "p3", &priv_3).unwrap();

        assert_eq!(
            bounded.get_in(PUBLIC_NAMESPACE, "pub-key").unwrap(),
            Some(pub_res.clone())
        );
        assert_eq!(bounded.entry_count_in(PUBLIC_NAMESPACE).unwrap(), 1);
        assert!(bounded.get_in("tenant-a", "p1").unwrap().is_none());
        assert!(bounded.get_in("tenant-a", "p2").unwrap().is_none());
        assert_eq!(bounded.get_in("tenant-b", "p3").unwrap(), Some(priv_3));
        assert_eq!(bounded.entry_count().unwrap(), 2);

        // When only 'public' entries remain, fallback evicts the oldest 'public' entry.
        let pub_res_2 = sample_result("pub2", 8);
        let pub_res_3 = sample_result("pub3", 8);
        bounded.put_in(PUBLIC_NAMESPACE, "pub-key-2", &pub_res_2).unwrap();
        assert!(bounded.get_in("tenant-b", "p3").unwrap().is_none());
        bounded.put_in(PUBLIC_NAMESPACE, "pub-key-3", &pub_res_3).unwrap();
        assert!(bounded.get_in(PUBLIC_NAMESPACE, "pub-key").unwrap().is_none());
        assert_eq!(bounded.get_in(PUBLIC_NAMESPACE, "pub-key-2").unwrap(), Some(pub_res_2));
        assert_eq!(bounded.get_in(PUBLIC_NAMESPACE, "pub-key-3").unwrap(), Some(pub_res_3));
        assert_eq!(bounded.entry_count().unwrap(), 2);
    }

    #[test]
    fn per_namespace_private_entry_cap_evicts_only_offending_tenant() {
        let dir = TempDir::new().unwrap();

        let pub_r = sample_result("pub", 8);
        let b_r = sample_result("b", 8);
        let a1 = sample_result("a1", 8);
        let a2 = sample_result("a2", 8);
        let a3 = sample_result("a3", 8);

        // Global cap = 4 entries; per-private-namespace cap = 2 entries.
        let db2 = dir.path().join("per-ns-pre-global.db");
        let ac2 = ActionCache::open(&db2, 4, 1024 * 1024).unwrap();
        ac2.set_max_private_entries_per_namespace(Some(2));

        ac2.put_in(PUBLIC_NAMESPACE, "pub-1", &pub_r).unwrap();
        ac2.put_in("tenant-b", "b-1", &b_r).unwrap();
        ac2.put_in("tenant-a", "a-1", &a1).unwrap();
        ac2.put_in("tenant-a", "a-2", &a2).unwrap();
        assert_eq!(ac2.entry_count().unwrap(), 4);

        // Tenant-a inserts a-3: per-namespace eviction runs BEFORE global check,
        // evicting a-1 so global count stays 4 and tenant-b ("b-1") & "public" ("pub-1") survive!
        ac2.put_in("tenant-a", "a-3", &a3).unwrap();
        assert_eq!(ac2.entry_count().unwrap(), 4);
        assert_eq!(ac2.entry_count_in("tenant-a").unwrap(), 2);
        assert!(ac2.get_in("tenant-a", "a-1").unwrap().is_none());
        assert_eq!(ac2.get_in("tenant-a", "a-2").unwrap(), Some(a2.clone()));
        assert_eq!(ac2.get_in("tenant-a", "a-3").unwrap(), Some(a3));
        assert_eq!(ac2.get_in("tenant-b", "b-1").unwrap(), Some(b_r));
        assert_eq!(ac2.get_in(PUBLIC_NAMESPACE, "pub-1").unwrap(), Some(pub_r));

        // Legacy and public namespaces are exempt from per-namespace private cap.
        let db3 = dir.path().join("exempt-and-c-cache.db");
        let ac3 = ActionCache::open(&db3, 100, 1024 * 1024).unwrap();
        ac3.set_max_private_entries_per_namespace(Some(2));

        for i in 0..4 {
            let r = sample_result(&format!("pub-{i}"), 4);
            ac3.put_in(PUBLIC_NAMESPACE, &format!("pub-{i}"), &r).unwrap();
            ac3.put_in(LEGACY_NAMESPACE, &format!("leg-{i}"), &r).unwrap();
        }
        assert_eq!(ac3.entry_count_in(PUBLIC_NAMESPACE).unwrap(), 4);
        assert_eq!(ac3.entry_count_in(LEGACY_NAMESPACE).unwrap(), 4);

        // c_action_cache obeys the same per-namespace cap without touching other tenants.
        let cb = sample_c_object("cb", 4);
        let ca1 = sample_c_object("ca1", 4);
        let ca2 = sample_c_object("ca2", 4);
        let ca3 = sample_c_object("ca3", 4);
        ac3.put_c_object_in("tenant-b", "ck-b", &cb).unwrap();
        ac3.put_c_object_in("tenant-a", "ck-1", &ca1).unwrap();
        ac3.put_c_object_in("tenant-a", "ck-2", &ca2).unwrap();
        ac3.put_c_object_in("tenant-a", "ck-3", &ca3).unwrap();
        assert!(ac3.get_c_object_in("tenant-a", "ck-1").unwrap().is_none());
        assert_eq!(ac3.get_c_object_in("tenant-a", "ck-2").unwrap(), Some(ca2));
        assert_eq!(ac3.get_c_object_in("tenant-a", "ck-3").unwrap(), Some(ca3));
        assert_eq!(ac3.get_c_object_in("tenant-b", "ck-b").unwrap(), Some(cb));

        // Some(0) disables the per-namespace cap.
        ac3.set_max_private_entries_per_namespace(Some(0));
        for i in 0..4 {
            let r = sample_result(&format!("unlimited-{i}"), 4);
            ac3.put_in("tenant-a", &format!("u-{i}"), &r).unwrap();
        }
        assert_eq!(ac3.entry_count_in("tenant-a").unwrap(), 4);
    }

    #[test]
    fn put_in_preserving_lower_glibc_keeps_valid_older_and_replaces_newer_or_stale() {
        use crate::proto::GlibcVersion;

        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("pm-glibc.db");
        let ac = ActionCache::open(&db_path, 64, 1024 * 1024).unwrap();

        let make_res = |tag: &str, glibc: Option<(u32, u32)>| {
            let mut r = sample_result(tag, 4);
            r.linked_glibc = glibc.map(|(major, minor)| GlibcVersion { major, minor });
            r
        };

        let r_none = make_res("none", None);
        let r_243 = make_res("243", Some((2, 43)));
        let r_239 = make_res("239", Some((2, 39)));
        let r_235 = make_res("235", Some((2, 35)));
        let r_235_fresh = make_res("235-fresh", Some((2, 35)));

        // 1. Insert missing entry (None), then replace None with 2.43.
        assert!(
            ac.put_in_preserving_lower_glibc(PUBLIC_NAMESPACE, "k1", &r_none, |_| true)
                .unwrap()
        );
        assert!(
            ac.put_in_preserving_lower_glibc(PUBLIC_NAMESPACE, "k1", &r_243, |_| true)
                .unwrap()
        );
        assert_eq!(
            ac.get_in(PUBLIC_NAMESPACE, "k1").unwrap(),
            Some(r_243.clone())
        );

        // 2. Lower glibc (2.39 < 2.43) replaces 2.43 even if 2.43 is valid.
        assert!(
            ac.put_in_preserving_lower_glibc(PUBLIC_NAMESPACE, "k1", &r_239, |_| true)
                .unwrap()
        );
        assert_eq!(
            ac.get_in(PUBLIC_NAMESPACE, "k1").unwrap(),
            Some(r_239.clone())
        );

        // 3. Newer glibc (2.43 > 2.39) and None both preserve valid 2.39; also verify no deadlock
        //    when existing_is_valid reads from `ac`.
        assert!(
            !ac.put_in_preserving_lower_glibc(PUBLIC_NAMESPACE, "k1", &r_243, |_| {
                ac.entry_count().unwrap() >= 1
            })
            .unwrap()
        );
        assert!(
            !ac.put_in_preserving_lower_glibc(PUBLIC_NAMESPACE, "k1", &r_none, |_| true)
                .unwrap()
        );
        assert_eq!(
            ac.get_in(PUBLIC_NAMESPACE, "k1").unwrap(),
            Some(r_239.clone())
        );

        // 4. Lower glibc (2.35 < 2.39) replaces valid 2.39.
        assert!(
            ac.put_in_preserving_lower_glibc(PUBLIC_NAMESPACE, "k1", &r_235, |_| true)
                .unwrap()
        );
        assert_eq!(
            ac.get_in(PUBLIC_NAMESPACE, "k1").unwrap(),
            Some(r_235.clone())
        );

        // 5. Equal glibc (2.35 == 2.35) refreshes.
        assert!(
            ac.put_in_preserving_lower_glibc(PUBLIC_NAMESPACE, "k1", &r_235_fresh, |_| true)
                .unwrap()
        );
        assert_eq!(
            ac.get_in(PUBLIC_NAMESPACE, "k1").unwrap(),
            Some(r_235_fresh.clone())
        );

        // 6. Stale lower glibc (existing_is_valid returns false) is replaced by newer glibc (2.43).
        assert!(
            ac.put_in_preserving_lower_glibc(PUBLIC_NAMESPACE, "k1", &r_243, |_| false)
                .unwrap()
        );
        assert_eq!(
            ac.get_in(PUBLIC_NAMESPACE, "k1").unwrap(),
            Some(r_243.clone())
        );

        // 7. Concurrent CAS race: if another writer replaces the row while `existing_is_valid` runs
        //    (and the new row also beats the candidate), retries exhaust cleanly and preserve the winner.
        ac.put_in(PUBLIC_NAMESPACE, "k2", &r_239).unwrap();
        let mut attempts = 0usize;
        let wrote = ac
            .put_in_preserving_lower_glibc(PUBLIC_NAMESPACE, "k2", &r_243, |_| {
                attempts += 1;
                // Simulate concurrent writer updating the row with an even newer/different lower tag.
                let raced = make_res(&format!("raced-{attempts}"), Some((2, 35)));
                ac.put_in(PUBLIC_NAMESPACE, "k2", &raced).unwrap();
                false
            })
            .unwrap();
        assert!(!wrote);
        assert_eq!(attempts, 4);
        assert_eq!(
            ac.get_in(PUBLIC_NAMESPACE, "k2")
                .unwrap()
                .unwrap()
                .linked_glibc,
            Some(GlibcVersion {
                major: 2,
                minor: 35
            })
        );
    }

    #[test]
    fn c_action_cache_eviction_protects_public_entries() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("c-public-evict.db");
        let ac = ActionCache::open(&db_path, 2, 1024 * 1024).unwrap();

        let pub_c = sample_c_object("pub-c", 8);
        let priv_1 = sample_c_object("priv-1", 8);
        let priv_2 = sample_c_object("priv-2", 8);
        let priv_3 = sample_c_object("priv-3", 8);

        ac.put_c_object_in(PUBLIC_NAMESPACE, "pub-k", &pub_c)
            .unwrap();
        ac.put_c_object_in("tenant-a", "c1", &priv_1).unwrap();
        // Now at 2 entries; inserting c2 must evict private c1, NOT older 'public' pub-k.
        ac.put_c_object_in("tenant-a", "c2", &priv_2).unwrap();
        // Inserting c3 must evict private c2, still preserving 'public' pub-k.
        ac.put_c_object_in("tenant-b", "c3", &priv_3).unwrap();

        assert_eq!(
            ac.get_c_object_in(PUBLIC_NAMESPACE, "pub-k").unwrap(),
            Some(pub_c)
        );
        assert!(ac.get_c_object_in("tenant-a", "c1").unwrap().is_none());
        assert!(ac.get_c_object_in("tenant-a", "c2").unwrap().is_none());
        assert_eq!(ac.get_c_object_in("tenant-b", "c3").unwrap(), Some(priv_3));
        assert_eq!(ac.c_entry_count().unwrap(), 2);

        // When only 'public' entries remain, fallback evicts the oldest 'public' entry.
        let pub_c2 = sample_c_object("pub-c2", 8);
        let pub_c3 = sample_c_object("pub-c3", 8);
        ac.put_c_object_in(PUBLIC_NAMESPACE, "pub-k2", &pub_c2)
            .unwrap();
        assert!(ac.get_c_object_in("tenant-b", "c3").unwrap().is_none());
        ac.put_c_object_in(PUBLIC_NAMESPACE, "pub-k3", &pub_c3)
            .unwrap();
        assert!(
            ac.get_c_object_in(PUBLIC_NAMESPACE, "pub-k")
                .unwrap()
                .is_none()
        );
        assert_eq!(
            ac.get_c_object_in(PUBLIC_NAMESPACE, "pub-k2").unwrap(),
            Some(pub_c2)
        );
        assert_eq!(
            ac.get_c_object_in(PUBLIC_NAMESPACE, "pub-k3").unwrap(),
            Some(pub_c3)
        );
        assert_eq!(ac.c_entry_count().unwrap(), 2);
    }

    #[test]
    fn purge_namespace_deletes_rust_and_c_entries_and_rejects_protected() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("purge-ns.db");
        let ac = ActionCache::open(&db_path, 64, 1024 * 1024).unwrap();

        for protected in ["", PUBLIC_NAMESPACE, LEGACY_NAMESPACE] {
            assert!(
                ac.purge_namespace(protected).is_err(),
                "expected protected namespace {protected:?} to be rejected"
            );
        }

        let r_acme_1 = sample_result("acme-1", 4);
        let r_acme_2 = sample_result("acme-2", 4);
        let r_other = sample_result("other", 4);
        let r_pub = sample_result("pub", 4);
        let r_leg = sample_result("leg", 4);

        ac.put_in("acme", "k1", &r_acme_1).unwrap();
        ac.put_in("acme", "k2", &r_acme_2).unwrap();
        ac.put_in("globex", "k3", &r_other).unwrap();
        ac.put_in(PUBLIC_NAMESPACE, "k_pub", &r_pub).unwrap();
        ac.put_in(LEGACY_NAMESPACE, "k_leg", &r_leg).unwrap();

        let c_acme = sample_c_object("c-acme", 4);
        let c_other = sample_c_object("c-other", 4);
        let c_pub = sample_c_object("c-pub", 4);
        ac.put_c_object_in("acme", "ck1", &c_acme).unwrap();
        ac.put_c_object_in("globex", "ck2", &c_other).unwrap();
        ac.put_c_object_in(PUBLIC_NAMESPACE, "ck_pub", &c_pub).unwrap();

        assert_eq!(ac.purge_namespace("acme").unwrap(), (2, 1));
        assert!(ac.get_in("acme", "k1").unwrap().is_none());
        assert!(ac.get_in("acme", "k2").unwrap().is_none());
        assert!(ac.get_c_object_in("acme", "ck1").unwrap().is_none());

        assert_eq!(ac.get_in("globex", "k3").unwrap(), Some(r_other));
        assert_eq!(ac.get_in(PUBLIC_NAMESPACE, "k_pub").unwrap(), Some(r_pub));
        assert_eq!(ac.get_in(LEGACY_NAMESPACE, "k_leg").unwrap(), Some(r_leg));
        assert_eq!(ac.get_c_object_in("globex", "ck2").unwrap(), Some(c_other));
        assert_eq!(
            ac.get_c_object_in(PUBLIC_NAMESPACE, "ck_pub").unwrap(),
            Some(c_pub)
        );

        // Idempotent second purge returns (0, 0).
        assert_eq!(ac.purge_namespace("acme").unwrap(), (0, 0));
    }

    #[test]
    fn linked_binary_retention_evicts_oldest_beyond_limit_and_tracks_retained_digests() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("linked-binary-retention.db");
        let ac = ActionCache::open(&db_path, 100, 1024 * 1024).unwrap();

        let make_bin = |tag: &str, digests: &[&str]| ActionResult {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: tag.as_bytes().to_vec(),
            outputs: digests
                .iter()
                .enumerate()
                .map(|(i, d)| OutputFile {
                    rel_path: format!("bin-{tag}-{i}"),
                    digest: (*d).to_string(),
                    size_bytes: 1024,
                    is_executable: i == 0,
                })
                .collect(),
            linked_glibc: None,
            orig_compile_ms: 0,
            orig_worker_speed_score: 0.0,
            embeds_canonical_src_path: false,
            embeds_canonical_out_path: false,
        };

        let ns = "ten_1";
        let group = "app@x86_64-unknown-linux-gnu";
        let other_group = "other@x86_64-unknown-linux-gnu";

        let shared_digest = "s".repeat(64);
        let d1_only = "1".repeat(64);
        let d2 = "2".repeat(64);
        let d3 = "3".repeat(64);
        let d4_only = "4".repeat(64);

        let b1 = make_bin("b1", &[&d1_only, &shared_digest]);
        let b2 = make_bin("b2", &[&d2]);
        let b3 = make_bin("b3", &[&d3]);
        let b4 = make_bin("b4", &[&d4_only, &shared_digest]);

        // Unrelated group and non-binary entries must remain untouched.
        let other_bin = make_bin("other", &[&"o".repeat(64)]);
        let non_bin = sample_result("rlib", 8);
        ac.put_in(ns, "non-bin-key", &non_bin).unwrap();
        let other_out = ac
            .put_in_linked_binary(ns, "other-1", &other_bin, other_group, 3)
            .unwrap();
        assert!(other_out.evicted_results.is_empty());

        assert!(
            ac.put_in_linked_binary(ns, "k1", &b1, group, 3)
                .unwrap()
                .evicted_results
                .is_empty()
        );
        assert!(
            ac.put_in_linked_binary(ns, "k2", &b2, group, 3)
                .unwrap()
                .evicted_results
                .is_empty()
        );
        assert!(
            ac.put_in_linked_binary(ns, "k3", &b3, group, 3)
                .unwrap()
                .evicted_results
                .is_empty()
        );

        // 4th insert evicts b1 (oldest) and reports shared_digest as retained by b4 (alongside b2/b3/b4 digests).
        let outcome = ac.put_in_linked_binary(ns, "k4", &b4, group, 3).unwrap();
        assert_eq!(outcome.evicted_results, vec![b1.clone()]);
        assert!(outcome.retained_group_digests.contains(&shared_digest));
        assert!(outcome.retained_group_digests.contains(&d2));
        assert!(outcome.retained_group_digests.contains(&d3));
        assert!(outcome.retained_group_digests.contains(&d4_only));
        assert!(!outcome.retained_group_digests.contains(&d1_only));

        assert!(ac.get_in(ns, "k1").unwrap().is_none());
        assert_eq!(ac.get_in(ns, "k2").unwrap(), Some(b2.clone()));
        assert_eq!(ac.get_in(ns, "k3").unwrap(), Some(b3.clone()));
        assert_eq!(ac.get_in(ns, "k4").unwrap(), Some(b4.clone()));
        assert_eq!(ac.get_in(ns, "other-1").unwrap(), Some(other_bin));
        assert_eq!(ac.get_in(ns, "non-bin-key").unwrap(), Some(non_bin));

        // max_per_group = 0 performs no per-group eviction.
        let b5 = make_bin("b5", &[&"5".repeat(64)]);
        let b6 = make_bin("b6", &[&"6".repeat(64)]);
        let out5 = ac.put_in_linked_binary(ns, "k5", &b5, group, 0).unwrap();
        let out6 = ac.put_in_linked_binary(ns, "k6", &b6, group, 0).unwrap();
        assert!(out5.evicted_results.is_empty());
        assert!(out6.evicted_results.is_empty());
        assert_eq!(ac.get_in(ns, "k2").unwrap(), Some(b2));
        assert_eq!(ac.get_in(ns, "k5").unwrap(), Some(b5));
        assert_eq!(ac.get_in(ns, "k6").unwrap(), Some(b6));

        // Corrupt row in the same group is still deleted by rowid without spinning.
        {
            let inner = ac.inner.lock().unwrap();
            inner
                .conn
                .execute(
                    "INSERT INTO action_cache (namespace, action_key, result_proto, metadata_bytes, last_accessed_ns, binary_group)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![ns, "corrupt-oldest", vec![0xffu8, 0x00, 0x80], 3i64, 1i64, group],
                )
                .unwrap();
        }
        let b7 = make_bin("b7", &[&"7".repeat(64)]);
        let out7 = ac.put_in_linked_binary(ns, "k7", &b7, group, 5).unwrap();
        // 6 rows before k7 -> k7 makes 7 -> evicts corrupt-oldest (un-decodable, skipped) + k3 (oldest valid)
        assert!(ac.get_in(ns, "corrupt-oldest").unwrap().is_none());
        assert!(ac.get_in(ns, "k3").unwrap().is_none());
        assert_eq!(out7.evicted_results, vec![b3]);
        drop(ac);

        // Legacy action_cache table without `binary_group` migrates cleanly.
        let legacy_path = dir.path().join("legacy-no-bin-group.db");
        let legacy_entry = sample_result("pre-migration", 10);
        {
            let conn = Connection::open(&legacy_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE action_cache (
                     namespace TEXT NOT NULL DEFAULT 'legacy',
                     action_key TEXT NOT NULL,
                     result_proto BLOB NOT NULL,
                     metadata_bytes INTEGER NOT NULL,
                     last_accessed_ns INTEGER NOT NULL,
                     PRIMARY KEY (namespace, action_key)
                 );
                 CREATE TABLE c_action_cache (
                     namespace TEXT NOT NULL DEFAULT 'legacy',
                     cache_key TEXT NOT NULL,
                     result_proto BLOB NOT NULL,
                     metadata_bytes INTEGER NOT NULL,
                     last_accessed_ns INTEGER NOT NULL,
                     PRIMARY KEY (namespace, cache_key)
                 );",
            )
            .unwrap();
            let proto = legacy_entry.encode_to_vec();
            conn.execute(
                "INSERT INTO action_cache (namespace, action_key, result_proto, metadata_bytes, last_accessed_ns)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![ns, "pre-k", proto.as_slice(), proto.len() as i64, 10i64],
            )
            .unwrap();
        }

        let migrated = ActionCache::open(&legacy_path, 100, 1024 * 1024).unwrap();
        assert_eq!(migrated.get_in(ns, "pre-k").unwrap(), Some(legacy_entry));
        {
            let inner = migrated.inner.lock().unwrap();
            let bg: String = inner
                .conn
                .query_row(
                    "SELECT binary_group FROM action_cache WHERE namespace = ?1 AND action_key = ?2",
                    params![ns, "pre-k"],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(bg, "");

            let idx_exists: i64 = inner
                .conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'idx_action_cache_ns_bin_lru'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(idx_exists, 1);
        }
        let m1 = make_bin("m1", &[&"m".repeat(64)]);
        let m2 = make_bin("m2", &[&"n".repeat(64)]);
        migrated
            .put_in_linked_binary(ns, "m1", &m1, group, 1)
            .unwrap();
        let mout = migrated
            .put_in_linked_binary(ns, "m2", &m2, group, 1)
            .unwrap();
        assert_eq!(mout.evicted_results, vec![m1]);
        assert!(migrated.get_in(ns, "m1").unwrap().is_none());
        assert_eq!(migrated.get_in(ns, "m2").unwrap(), Some(m2));
    }

    #[test]
    fn namespace_epoch_persists_across_reopen_and_rotates_on_db_recreate() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("action-cache.db");

        let ac = ActionCache::open(&db_path, 100, 1024 * 1024).unwrap();
        assert!(ac.namespace_epoch("").is_err());
        assert!(ac.effective_epoch_for_namespace("", true).is_err());

        let legacy_1 = ac.namespace_epoch(LEGACY_NAMESPACE).unwrap();
        let public_1 = ac.namespace_epoch(PUBLIC_NAMESPACE).unwrap();
        let tenant_a_1 = ac.namespace_epoch("tenant_a").unwrap();
        assert!(!legacy_1.is_empty());
        assert!(!public_1.is_empty());
        assert!(!tenant_a_1.is_empty());
        assert_ne!(legacy_1, public_1);
        assert_ne!(legacy_1, tenant_a_1);
        assert_ne!(public_1, tenant_a_1);

        // Calling again returns the same persisted tokens.
        assert_eq!(ac.namespace_epoch("tenant_a").unwrap(), tenant_a_1);
        drop(ac);

        // Reopen same DB -> epochs identical.
        let reopened = ActionCache::open(&db_path, 100, 1024 * 1024).unwrap();
        assert_eq!(
            reopened.namespace_epoch(LEGACY_NAMESPACE).unwrap(),
            legacy_1
        );
        assert_eq!(
            reopened.namespace_epoch(PUBLIC_NAMESPACE).unwrap(),
            public_1
        );
        assert_eq!(reopened.namespace_epoch("tenant_a").unwrap(), tenant_a_1);
        drop(reopened);

        // Delete DB files and recreate -> fresh distinct epochs.
        for suffix in ["", "-wal", "-shm"] {
            let p = dir.path().join(format!("action-cache.db{suffix}"));
            if p.exists() {
                fs::remove_file(p).unwrap();
            }
        }
        let recreated = ActionCache::open(&db_path, 100, 1024 * 1024).unwrap();
        let legacy_2 = recreated.namespace_epoch(LEGACY_NAMESPACE).unwrap();
        let public_2 = recreated.namespace_epoch(PUBLIC_NAMESPACE).unwrap();
        let tenant_a_2 = recreated.namespace_epoch("tenant_a").unwrap();
        assert_ne!(legacy_2, legacy_1);
        assert_ne!(public_2, public_1);
        assert_ne!(tenant_a_2, tenant_a_1);
    }

    #[test]
    fn purge_namespace_rotates_only_target_tenant_epoch() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("action-cache.db");
        let ac = ActionCache::open(&db_path, 100, 1024 * 1024).unwrap();

        let legacy_single = ac
            .effective_epoch_for_namespace(LEGACY_NAMESPACE, false)
            .unwrap();
        let legacy_multi = ac
            .effective_epoch_for_namespace(LEGACY_NAMESPACE, true)
            .unwrap();
        let public_multi = ac
            .effective_epoch_for_namespace(PUBLIC_NAMESPACE, true)
            .unwrap();
        let tenant_a_raw_1 = ac.namespace_epoch("tenant_a").unwrap();
        let tenant_a_eff_1 = ac.effective_epoch_for_namespace("tenant_a", true).unwrap();
        let tenant_a_single_1 = ac.effective_epoch_for_namespace("tenant_a", false).unwrap();
        let tenant_b_eff_1 = ac.effective_epoch_for_namespace("tenant_b", true).unwrap();

        assert!(!legacy_single.contains(':'));
        assert_eq!(legacy_single, legacy_multi);
        assert!(!public_multi.contains(':'));
        assert_eq!(tenant_a_single_1, tenant_a_raw_1);
        assert_eq!(tenant_a_eff_1, format!("{tenant_a_raw_1}:{public_multi}"));

        ac.put_in("tenant_a", "ka", &sample_result("a", 8)).unwrap();
        ac.put_in("tenant_b", "kb", &sample_result("b", 8)).unwrap();

        let (rust_del, _) = ac.purge_namespace("tenant_a").unwrap();
        assert_eq!(rust_del, 1);
        assert!(ac.get_in("tenant_a", "ka").unwrap().is_none());
        assert!(ac.get_in("tenant_b", "kb").unwrap().is_some());

        let tenant_a_raw_2 = ac.namespace_epoch("tenant_a").unwrap();
        let tenant_a_eff_2 = ac.effective_epoch_for_namespace("tenant_a", true).unwrap();
        assert_ne!(tenant_a_raw_2, tenant_a_raw_1);
        assert_ne!(tenant_a_eff_2, tenant_a_eff_1);
        assert_eq!(tenant_a_eff_2, format!("{tenant_a_raw_2}:{public_multi}"));

        // tenant_b, public, and legacy epochs remain unchanged.
        assert_eq!(
            ac.effective_epoch_for_namespace("tenant_b", true).unwrap(),
            tenant_b_eff_1
        );
        assert_eq!(
            ac.effective_epoch_for_namespace(PUBLIC_NAMESPACE, true)
                .unwrap(),
            public_multi
        );
        assert_eq!(
            ac.effective_epoch_for_namespace(LEGACY_NAMESPACE, false)
                .unwrap(),
            legacy_single
        );

        // Purging a tenant that has no epoch row yet creates a fresh epoch atomically.
        ac.purge_namespace("tenant_c").unwrap();
        let tenant_c_eff = ac.effective_epoch_for_namespace("tenant_c", true).unwrap();
        assert!(tenant_c_eff.ends_with(&format!(":{public_multi}")));

        // Reopen preserves the rotated epoch.
        drop(ac);
        let reopened = ActionCache::open(&db_path, 100, 1024 * 1024).unwrap();
        assert_eq!(
            reopened
                .effective_epoch_for_namespace("tenant_a", true)
                .unwrap(),
            tenant_a_eff_2
        );
    }

    fn sample_build_script_result(tag: &str, padding_len: usize) -> BuildScriptResult {
        use crate::proto::BuildScriptTier;

        BuildScriptResult {
            exit_code: 0,
            canonical_stdout: vec![b'o'; padding_len],
            canonical_stderr: tag.as_bytes().to_vec(),
            out_dir_tree_digest: "c".repeat(64),
            out_dir_tree_size_bytes: 512,
            out_dir_uncompressed_bytes: 1024,
            empty_dirs: vec!["empty".to_string()],
            rewrite_rel_paths: vec!["out.rs".to_string()],
            tier: BuildScriptTier::Tier1Portable as i32,
        }
    }

    #[test]
    fn build_script_manifest_atomic_merge_dedup_lru_count_and_byte_cap() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("bs-manifest.db");
        let ac = ActionCache::open(&db_path, 64, 64 * 1024 * 1024).unwrap();

        assert!(
            ac.get_build_script_manifest_in("tenant-a", "mk1")
                .unwrap()
                .is_empty()
        );
        assert_eq!(ac.build_script_manifest_count().unwrap(), 0);

        // Merge 20 distinct variants: capped at 16, newest-first.
        for i in 0..20u8 {
            ac.merge_build_script_manifest_variant_in("tenant-a", "mk1", vec![i; 8])
                .unwrap();
        }
        assert_eq!(ac.build_script_manifest_count().unwrap(), 1);
        let got = ac.get_build_script_manifest_in("tenant-a", "mk1").unwrap();
        let expected_newest_first: Vec<Vec<u8>> = (4..20u8).rev().map(|i| vec![i; 8]).collect();
        assert_eq!(got, expected_newest_first);

        // Re-merging an existing variant deduplicates and promotes it to index 0 without dropping others.
        ac.merge_build_script_manifest_variant_in("tenant-a", "mk1", vec![4u8; 8])
            .unwrap();
        let after_dedup = ac.get_build_script_manifest_in("tenant-a", "mk1").unwrap();
        assert_eq!(after_dedup.len(), MAX_BUILD_SCRIPT_MANIFEST_VARIANTS);
        assert_eq!(after_dedup[0], vec![4u8; 8]);
        assert_eq!(after_dedup[1], vec![19u8; 8]);
        assert_eq!(after_dedup.iter().filter(|v| *v == &vec![4u8; 8]).count(), 1);

        // Byte-cap eviction: merge 3 large variants (~1.5 MiB each => 4.5 MiB > 4 MiB).
        // Oldest tail variant is evicted so total compressed variant bytes <= 4 MiB.
        let chunk = 1536 * 1024;
        let big_1 = vec![1u8; chunk];
        let big_2 = vec![2u8; chunk];
        let big_3 = vec![3u8; chunk];
        ac.merge_build_script_manifest_variant_in("tenant-a", "mk-big", big_1.clone())
            .unwrap();
        ac.merge_build_script_manifest_variant_in("tenant-a", "mk-big", big_2.clone())
            .unwrap();
        ac.merge_build_script_manifest_variant_in("tenant-a", "mk-big", big_3.clone())
            .unwrap();
        let big_got = ac
            .get_build_script_manifest_in("tenant-a", "mk-big")
            .unwrap();
        assert_eq!(big_got, vec![big_3, big_2]);
        let total_bytes: usize = big_got.iter().map(Vec::len).sum();
        assert!(total_bytes <= MAX_BUILD_SCRIPT_MANIFEST_ROW_COMPRESSED_BYTES);

        // Even if a single variant exceeds 4 MiB on its own, index 0 is always retained.
        let oversized = vec![9u8; MAX_BUILD_SCRIPT_MANIFEST_ROW_COMPRESSED_BYTES + 1024];
        ac.merge_build_script_manifest_variant_in("tenant-a", "mk-big", oversized.clone())
            .unwrap();
        let after_oversized = ac
            .get_build_script_manifest_in("tenant-a", "mk-big")
            .unwrap();
        assert_eq!(after_oversized, vec![oversized]);

        // Corrupt existing row recovers cleanly on merge and delete removes row.
        {
            let inner = ac.inner.lock().unwrap();
            inner
                .conn
                .execute(
                    "UPDATE build_script_manifests SET result_proto = ?1 WHERE namespace = ?2 AND manifest_key = ?3",
                    params![vec![0xffu8, 0x00, 0x80], "tenant-a", "mk1"],
                )
                .unwrap();
        }
        ac.merge_build_script_manifest_variant_in("tenant-a", "mk1", vec![77u8; 4])
            .unwrap();
        assert_eq!(
            ac.get_build_script_manifest_in("tenant-a", "mk1").unwrap(),
            vec![vec![77u8; 4]]
        );
        ac.delete_build_script_manifest_in("tenant-a", "mk1")
            .unwrap();
        assert!(
            ac.get_build_script_manifest_in("tenant-a", "mk1")
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn build_script_result_roundtrip_and_public_protection_on_evict() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("bs-result.db");
        let ac = ActionCache::open(&db_path, 2, 1024 * 1024).unwrap();

        assert_eq!(ac.build_script_result_count().unwrap(), 0);
        assert!(
            ac.get_build_script_result_in(PUBLIC_NAMESPACE, "missing")
                .unwrap()
                .is_none()
        );

        let pub_res = sample_build_script_result("pub", 8);
        let priv_1 = sample_build_script_result("priv-1", 8);
        let priv_2 = sample_build_script_result("priv-2", 8);
        let priv_3 = sample_build_script_result("priv-3", 8);

        ac.put_build_script_result_in(PUBLIC_NAMESPACE, "pub-k", &pub_res)
            .unwrap();
        ac.put_build_script_result_in("tenant-a", "k1", &priv_1)
            .unwrap();
        // Global max_entries = 2: inserting k2 must evict private k1, NOT older public pub-k.
        ac.put_build_script_result_in("tenant-a", "k2", &priv_2)
            .unwrap();
        // Inserting k3 must evict private k2, keeping public pub-k intact.
        ac.put_build_script_result_in("tenant-b", "k3", &priv_3)
            .unwrap();

        assert_eq!(ac.build_script_result_count().unwrap(), 2);
        assert_eq!(
            ac.get_build_script_result_in(PUBLIC_NAMESPACE, "pub-k")
                .unwrap(),
            Some(pub_res.clone())
        );
        assert!(
            ac.get_build_script_result_in("tenant-a", "k1")
                .unwrap()
                .is_none()
        );
        assert!(
            ac.get_build_script_result_in("tenant-a", "k2")
                .unwrap()
                .is_none()
        );
        assert_eq!(
            ac.get_build_script_result_in("tenant-b", "k3").unwrap(),
            Some(priv_3)
        );

        ac.delete_build_script_result_in("tenant-b", "k3").unwrap();
        assert!(
            ac.get_build_script_result_in("tenant-b", "k3")
                .unwrap()
                .is_none()
        );
        assert_eq!(ac.build_script_result_count().unwrap(), 1);
        assert_eq!(
            ac.get_build_script_result_in(PUBLIC_NAMESPACE, "pub-k")
                .unwrap(),
            Some(pub_res)
        );
    }

    #[test]
    fn build_script_tables_included_in_purge_namespace_and_startup_monotonic_ts() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("bs-purge-ts.db");
        let ac = ActionCache::open(&db_path, 64, 1024 * 1024).unwrap();

        let acme_res = sample_build_script_result("acme", 8);
        let globex_res = sample_build_script_result("globex", 8);
        let pub_res = sample_build_script_result("pub", 8);

        ac.merge_build_script_manifest_variant_in("acme", "mk-acme", vec![1, 2, 3])
            .unwrap();
        ac.merge_build_script_manifest_variant_in("globex", "mk-globex", vec![4, 5, 6])
            .unwrap();
        ac.merge_build_script_manifest_variant_in(PUBLIC_NAMESPACE, "mk-pub", vec![7, 8, 9])
            .unwrap();

        ac.put_build_script_result_in("acme", "ck-acme", &acme_res)
            .unwrap();
        ac.put_build_script_result_in("globex", "ck-globex", &globex_res)
            .unwrap();
        ac.put_build_script_result_in(PUBLIC_NAMESPACE, "ck-pub", &pub_res)
            .unwrap();

        let epoch_before = ac.namespace_epoch("acme").unwrap();
        assert_eq!(ac.purge_namespace("acme").unwrap(), (0, 0));
        let epoch_after = ac.namespace_epoch("acme").unwrap();
        assert_ne!(epoch_before, epoch_after);

        // acme's build-script manifest and result are deleted; other namespaces remain intact.
        assert!(
            ac.get_build_script_manifest_in("acme", "mk-acme")
                .unwrap()
                .is_empty()
        );
        assert!(
            ac.get_build_script_result_in("acme", "ck-acme")
                .unwrap()
                .is_none()
        );
        assert_eq!(
            ac.get_build_script_manifest_in("globex", "mk-globex")
                .unwrap(),
            vec![vec![4, 5, 6]]
        );
        assert_eq!(
            ac.get_build_script_result_in("globex", "ck-globex")
                .unwrap(),
            Some(globex_res)
        );
        assert_eq!(
            ac.get_build_script_manifest_in(PUBLIC_NAMESPACE, "mk-pub")
                .unwrap(),
            vec![vec![7, 8, 9]]
        );
        assert_eq!(
            ac.get_build_script_result_in(PUBLIC_NAMESPACE, "ck-pub")
                .unwrap(),
            Some(pub_res)
        );

        // Advance last_accessed_ns on build_script_manifests and build_script_action_cache far
        // into the future (above wall-clock time) and verify reopening ActionCache seeds
        // last_ts_ns monotonically from both build-script tables.
        let future_manifest_ts = system_now_ns().saturating_add(1_000_000_000_000);
        let future_result_ts = future_manifest_ts.saturating_add(500);
        {
            let inner = ac.inner.lock().unwrap();
            inner
                .conn
                .execute(
                    "UPDATE build_script_manifests SET last_accessed_ns = ?1 WHERE namespace = ?2 AND manifest_key = ?3",
                    params![future_manifest_ts, "globex", "mk-globex"],
                )
                .unwrap();
            inner
                .conn
                .execute(
                    "UPDATE build_script_action_cache SET last_accessed_ns = ?1 WHERE namespace = ?2 AND concrete_key = ?3",
                    params![future_result_ts, "globex", "ck-globex"],
                )
                .unwrap();
        }
        drop(ac);

        let reopened = ActionCache::open(&db_path, 64, 1024 * 1024).unwrap();
        assert_eq!(reopened.inner.lock().unwrap().last_ts_ns, future_result_ts);
        let next_ts = reopened.inner.lock().unwrap().next_ts_ns();
        assert!(next_ts > future_result_ts);

        // Also test when build_script_manifests holds the highest timestamp.
        let even_higher_manifest_ts = future_result_ts.saturating_add(10_000);
        {
            let inner = reopened.inner.lock().unwrap();
            inner
                .conn
                .execute(
                    "UPDATE build_script_manifests SET last_accessed_ns = ?1 WHERE namespace = ?2 AND manifest_key = ?3",
                    params![even_higher_manifest_ts, "globex", "mk-globex"],
                )
                .unwrap();
        }
        drop(reopened);

        let reopened2 = ActionCache::open(&db_path, 64, 1024 * 1024).unwrap();
        assert_eq!(
            reopened2.inner.lock().unwrap().last_ts_ns,
            even_higher_manifest_ts
        );
    }

    #[test]
    fn dtlto_object_cache_lru_caps_overwrite_shared_digest_and_purge() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("action-cache-dtlto.db");
        let ac = ActionCache::open(&db_path, 100, 1024 * 1024).unwrap();

        // Rejects empty / "public" namespace and oversized u64 > i64::MAX.
        assert!(
            ac.put_dtlto_object("", "k", "d", 10, None, 20_000, 4 * 1024 * 1024 * 1024)
                .is_err()
        );
        assert!(
            ac.put_dtlto_object(
                PUBLIC_NAMESPACE,
                "k",
                "d",
                10,
                None,
                20_000,
                4 * 1024 * 1024 * 1024
            )
            .is_err()
        );
        assert!(
            ac.put_dtlto_object(
                "acme",
                "k",
                "d",
                (i64::MAX as u64) + 1,
                None,
                20_000,
                u64::MAX
            )
            .is_err()
        );

        // Disabled caps or single oversized object skip insert without wiping existing rows.
        ac.put_dtlto_object("acme", "k_keep", "d_keep", 100, None, 10, 250)
            .unwrap();
        let disabled = ac
            .put_dtlto_object("acme", "k_skip1", "d_skip1", 10, None, 0, 250)
            .unwrap();
        assert!(disabled.unreferenced_evicted_digests.is_empty());
        assert_eq!(disabled.evicted_entries, 0);
        let oversized = ac
            .put_dtlto_object("acme", "k_skip2", "d_skip2", 251, None, 10, 250)
            .unwrap();
        assert!(oversized.unreferenced_evicted_digests.is_empty());
        assert_eq!(oversized.evicted_entries, 0);
        assert!(ac.is_dtlto_digest_referenced("acme", "d_keep").unwrap());

        // Entry cap (max_entries = 2): inserting k1, k2 (shared digest d_shared), touching k_keep,
        // then inserting k3 evicts oldest k1 WITHOUT reporting d_shared as unreferenced because k2 still holds it.
        ac.put_dtlto_object(
            "acme",
            "k1",
            "d_shared",
            50,
            None,
            20_000,
            4 * 1024 * 1024 * 1024,
        )
        .unwrap();
        ac.put_dtlto_object(
            "acme",
            "k2",
            "d_shared",
            50,
            None,
            20_000,
            4 * 1024 * 1024 * 1024,
        )
        .unwrap();
        let touched = ac
            .get_dtlto_objects_batch(
                "acme",
                &["k_keep".to_string(), "missing".to_string()],
            )
            .unwrap();
        assert_eq!(
            touched.get("k_keep"),
            Some(&DtltoCachedObject {
                obj_digest: "d_keep".to_string(),
                obj_raw_size: 100,
                dwo_digest: None,
                dwo_raw_size: 0,
            })
        );
        assert!(!touched.contains_key("missing"));

        let evict_entry = ac
            .put_dtlto_object("acme", "k3", "d3", 50, None, 3, 4 * 1024 * 1024 * 1024)
            .unwrap();
        assert_eq!(evict_entry.evicted_entries, 1);
        assert!(
            evict_entry.unreferenced_evicted_digests.is_empty(),
            "d_shared is still referenced by k2"
        );
        assert!(ac.is_dtlto_digest_referenced("acme", "d_shared").unwrap());

        // Byte cap (max_bytes = 150): currently k2(50) + k_keep(100) + k3(50) = 200.
        // Putting k4(60) with max_entries=10, max_bytes=150 must evict k2 (oldest) AND k_keep (next oldest)
        // leaving k3(50) + k4(60) = 110 <= 150, reporting both d_shared and d_keep as unreferenced.
        let evict_bytes = ac
            .put_dtlto_object("acme", "k4", "d4", 60, None, 10, 150)
            .unwrap();
        assert_eq!(evict_bytes.evicted_entries, 2);
        let mut unref = evict_bytes.unreferenced_evicted_digests.clone();
        unref.sort();
        assert_eq!(unref, vec!["d_keep".to_string(), "d_shared".to_string()]);
        assert!(!ac.is_dtlto_digest_referenced("acme", "d_shared").unwrap());
        assert!(!ac.is_dtlto_digest_referenced("acme", "d_keep").unwrap());
        assert!(ac.is_dtlto_digest_referenced("acme", "d3").unwrap());
        assert!(ac.is_dtlto_digest_referenced("acme", "d4").unwrap());

        // Overwrite k3 with a different digest d3_v2: returns old d3 as unreferenced.
        let overwrite = ac
            .put_dtlto_object("acme", "k3", "d3_v2", 40, None, 10, 150)
            .unwrap();
        assert_eq!(overwrite.evicted_entries, 0);
        assert_eq!(
            overwrite.unreferenced_evicted_digests,
            vec!["d3".to_string()]
        );
        assert!(!ac.is_dtlto_digest_referenced("acme", "d3").unwrap());
        assert!(ac.is_dtlto_digest_referenced("acme", "d3_v2").unwrap());

        // delete_dtlto_objects_batch deletes stale rows cleanly.
        assert_eq!(
            ac.delete_dtlto_objects_batch("acme", &["k3".to_string(), "nope".to_string()])
                .unwrap(),
            1
        );
        assert!(!ac.is_dtlto_digest_referenced("acme", "d3_v2").unwrap());

        // Reopen reseeds last_ts_ns from dtlto_object_cache as well.
        let future_dtlto_ts = system_now_ns().saturating_add(2_000_000_000_000);
        {
            let inner = ac.inner.lock().unwrap();
            inner
                .conn
                .execute(
                    "UPDATE dtlto_object_cache SET last_accessed_ns = ?1 WHERE namespace = 'acme' AND cache_key = 'k4'",
                    params![future_dtlto_ts],
                )
                .unwrap();
        }
        drop(ac);
        let reopened = ActionCache::open(&db_path, 100, 1024 * 1024).unwrap();
        assert_eq!(reopened.inner.lock().unwrap().last_ts_ns, future_dtlto_ts);

        // Tenant isolation & purge_namespace_detailed.
        reopened
            .put_dtlto_object(
                "globex",
                "k_g",
                "d_g",
                25,
                None,
                20_000,
                4 * 1024 * 1024 * 1024,
            )
            .unwrap();
        let purge = reopened.purge_namespace_detailed("acme").unwrap();
        assert_eq!(
            purge,
            ActionCachePurgeOutcome {
                rust_entries_deleted: 0,
                c_entries_deleted: 0,
                dtlto_entries_deleted: 1,
                rlib_split_entries_deleted: 0,
            }
        );
        assert!(!reopened.is_dtlto_digest_referenced("acme", "d4").unwrap());
        assert!(reopened.is_dtlto_digest_referenced("globex", "d_g").unwrap());
    }

    #[test]
    fn dtlto_object_cache_migrates_legacy_schema_and_accounts_paired_dwo_bytes() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("legacy-dtlto.db");

        // 1. Seed a legacy 5-column dtlto_object_cache table (pre-M2a schema).
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE dtlto_object_cache (
                     namespace TEXT NOT NULL,
                     cache_key TEXT NOT NULL,
                     obj_digest TEXT NOT NULL,
                     obj_raw_size INTEGER NOT NULL,
                     last_accessed_ns INTEGER NOT NULL,
                     PRIMARY KEY (namespace, cache_key)
                 );
                 CREATE INDEX idx_dtlto_obj_ns_lru
                     ON dtlto_object_cache(namespace, last_accessed_ns ASC);
                 CREATE INDEX idx_dtlto_obj_ns_digest
                     ON dtlto_object_cache(namespace, obj_digest);",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO dtlto_object_cache
                 (namespace, cache_key, obj_digest, obj_raw_size, last_accessed_ns)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params!["legacy-ns", "k-legacy", "d_legacy_obj", 100i64, 500i64],
            )
            .unwrap();
        }

        // 2. Reopen via ActionCache::open -> migrates idempotently, adding dwo_digest, dwo_raw_size,
        //    and partial index idx_dtlto_obj_ns_dwo_digest.
        let ac = ActionCache::open(&db_path, 100, 1024 * 1024).unwrap();
        {
            let inner = ac.inner.lock().unwrap();
            let mut stmt = inner
                .conn
                .prepare("PRAGMA table_info(dtlto_object_cache)")
                .unwrap();
            let cols: Vec<String> = stmt
                .query_map([], |row| row.get::<_, String>(1))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            assert!(cols.iter().any(|c| c == "dwo_digest"));
            assert!(cols.iter().any(|c| c == "dwo_raw_size"));

            let mut idx_stmt = inner
                .conn
                .prepare("SELECT name FROM sqlite_master WHERE type = 'index'")
                .unwrap();
            let indexes: Vec<String> = idx_stmt
                .query_map([], |row| row.get(0))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            assert!(indexes.iter().any(|n| n == "idx_dtlto_obj_ns_dwo_digest"));
        }

        let legacy_hit = ac
            .get_dtlto_objects_batch("legacy-ns", &["k-legacy".to_string()])
            .unwrap();
        assert_eq!(
            legacy_hit.get("k-legacy"),
            Some(&DtltoCachedObject {
                obj_digest: "d_legacy_obj".to_string(),
                obj_raw_size: 100,
                dwo_digest: None,
                dwo_raw_size: 0,
            })
        );

        // 3. Combined obj_raw_size + dwo_raw_size enforces max_bytes_per_tenant = 200.
        let oversized_pair = ac
            .put_dtlto_object("acme", "k_over", "obj_over", 150, Some(("dwo_over", 60)), 10, 200)
            .unwrap();
        assert_eq!(oversized_pair.evicted_entries, 0);
        assert!(oversized_pair.unreferenced_evicted_digests.is_empty());
        assert!(
            ac.get_dtlto_objects_batch("acme", &["k_over".to_string()])
                .unwrap()
                .is_empty()
        );

        // Rejects malformed Some(("", _)) or Some((_, 0)).
        assert!(
            ac.put_dtlto_object("acme", "k_bad", "obj1", 10, Some(("", 10)), 10, 200)
                .is_err()
        );
        assert!(
            ac.put_dtlto_object("acme", "k_bad", "obj1", 10, Some(("dwo1", 0)), 10, 200)
                .is_err()
        );

        // 4. Paired inserts & is_dtlto_digest_referenced for dwo_digest + LRU eviction preserving shared .dwo.
        ac.put_dtlto_object("acme", "k1", "obj1", 50, Some(("dwo_shared", 30)), 10, 200)
            .unwrap(); // sum = 80
        ac.put_dtlto_object("acme", "k2", "obj2", 50, Some(("dwo_unique", 40)), 10, 200)
            .unwrap(); // sum = 80 + 90 = 170

        assert!(ac.is_dtlto_digest_referenced("acme", "obj1").unwrap());
        assert!(ac.is_dtlto_digest_referenced("acme", "dwo_shared").unwrap());
        assert!(ac.is_dtlto_digest_referenced("acme", "dwo_unique").unwrap());
        assert!(!ac.is_dtlto_digest_referenced("acme", "").unwrap());
        assert!(!ac.is_dtlto_digest_referenced("globex", "dwo_shared").unwrap());

        let paired = ac
            .get_dtlto_objects_batch("acme", &["k1".to_string()])
            .unwrap();
        assert_eq!(
            paired.get("k1"),
            Some(&DtltoCachedObject {
                obj_digest: "obj1".to_string(),
                obj_raw_size: 50,
                dwo_digest: Some("dwo_shared".to_string()),
                dwo_raw_size: 30,
            })
        );
        // k1 was just touched; touch k2 so k1 is oldest again before inserting k3.
        let _ = ac
            .get_dtlto_objects_batch("acme", &["k2".to_string()])
            .unwrap();

        // Insert k3 (50 + 30 = 80 -> total 250 > 200): evicts k1 (oldest).
        // obj1 becomes unreferenced, while dwo_shared remains referenced by k3!
        let evict_1 = ac
            .put_dtlto_object("acme", "k3", "obj3", 50, Some(("dwo_shared", 30)), 10, 200)
            .unwrap();
        assert_eq!(evict_1.evicted_entries, 1);
        assert_eq!(
            evict_1.unreferenced_evicted_digests,
            vec!["obj1".to_string()]
        );
        assert!(!ac.is_dtlto_digest_referenced("acme", "obj1").unwrap());
        assert!(ac.is_dtlto_digest_referenced("acme", "dwo_shared").unwrap());

        // Insert k4 (120 + 0 = 120 -> total 90 + 80 + 120 = 290 > 200): evicts k2 (oldest),
        // leaving k3 (80) + k4 (120) = 200 <= 200. Both obj2 and dwo_unique become unreferenced!
        let evict_2 = ac
            .put_dtlto_object("acme", "k4", "obj4", 120, None, 10, 200)
            .unwrap();
        assert_eq!(evict_2.evicted_entries, 1);
        let mut unref_2 = evict_2.unreferenced_evicted_digests;
        unref_2.sort();
        assert_eq!(
            unref_2,
            vec!["dwo_unique".to_string(), "obj2".to_string()]
        );
        assert!(!ac.is_dtlto_digest_referenced("acme", "obj2").unwrap());
        assert!(!ac.is_dtlto_digest_referenced("acme", "dwo_unique").unwrap());
        assert!(ac.is_dtlto_digest_referenced("acme", "dwo_shared").unwrap());

        // Overwriting k3 with a different .dwo returns the old unreferenced dwo_shared.
        let overwrite = ac
            .put_dtlto_object("acme", "k3", "obj3", 50, Some(("dwo_v2", 30)), 10, 200)
            .unwrap();
        assert_eq!(
            overwrite.unreferenced_evicted_digests,
            vec!["dwo_shared".to_string()]
        );
        assert!(!ac.is_dtlto_digest_referenced("acme", "dwo_shared").unwrap());
        assert!(ac.is_dtlto_digest_referenced("acme", "dwo_v2").unwrap());
    }

    #[test]
    fn dtlto_filter_dwo_digests_in_namespace_excludes_obj_only_and_isolates_tenants() {
        let dir = TempDir::new().unwrap();
        let ac = ActionCache::open(&dir.path().join("ac.db"), 100, 1024 * 1024).unwrap();
        ac.put_dtlto_object("acme", "k1", "obj_only_1", 50, None, 10, 1024)
            .unwrap();
        ac.put_dtlto_object(
            "acme",
            "k2",
            "obj_2",
            60,
            Some(("dwo_acme", 40)),
            10,
            1024,
        )
        .unwrap();
        ac.put_dtlto_object(
            "globex",
            "k3",
            "obj_3",
            60,
            Some(("dwo_globex", 40)),
            10,
            1024,
        )
        .unwrap();

        assert!(
            ac.filter_dtlto_dwo_digests_in_namespace("acme", &[])
                .unwrap()
                .is_empty()
        );
        assert!(
            ac.filter_dtlto_dwo_digests_in_namespace("", &["dwo_acme".to_string()])
                .unwrap()
                .is_empty()
        );
        assert!(
            ac.filter_dtlto_dwo_digests_in_namespace(PUBLIC_NAMESPACE, &["dwo_acme".to_string()])
                .unwrap()
                .is_empty()
        );

        let hits = ac
            .filter_dtlto_dwo_digests_in_namespace(
                "acme",
                &[
                    "obj_only_1".to_string(),
                    "obj_2".to_string(),
                    "dwo_acme".to_string(),
                    "dwo_globex".to_string(),
                    "".to_string(),
                    "dwo_acme".to_string(),
                ],
            )
            .unwrap();
        assert_eq!(hits, HashSet::from(["dwo_acme".to_string()]));
    }

    #[test]
    fn filter_dtlto_dwo_digests_in_namespace_matches_only_tenant_dwo_not_obj_or_other_tenant() {
        let dir = TempDir::new().unwrap();
        let ac = ActionCache::open(&dir.path().join("ac.db"), 100, 1024 * 1024).unwrap();
        let obj_a = "obj_a_digest".to_string();
        let dwo_a = "dwo_a_digest".to_string();
        let obj_b = "obj_b_digest".to_string();
        let dwo_b = "dwo_b_digest".to_string();

        ac.put_dtlto_object(
            "tenant-a",
            "key-a",
            &obj_a,
            64,
            Some((&dwo_a, 128)),
            10,
            1024,
        )
        .unwrap();
        ac.put_dtlto_object(
            "tenant-b",
            "key-b",
            &obj_b,
            64,
            Some((&dwo_b, 128)),
            10,
            1024,
        )
        .unwrap();

        let hits = ac
            .filter_dtlto_dwo_digests_in_namespace(
                "tenant-a",
                &[obj_a.clone(), dwo_a.clone(), dwo_b.clone()],
            )
            .unwrap();
        assert_eq!(hits, HashSet::from([dwo_a.clone()]));
        assert!(!hits.contains(&obj_a));
        assert!(!hits.contains(&dwo_b));

        assert!(
            ac.filter_dtlto_dwo_digests_in_namespace("", &[dwo_a.clone()])
                .unwrap()
                .is_empty()
        );
        assert!(
            ac.filter_dtlto_dwo_digests_in_namespace(PUBLIC_NAMESPACE, &[dwo_a])
                .unwrap()
                .is_empty()
        );
    }

    fn sample_split_manifest(member_idx: u32, slice_digests: &[&str]) -> RlibSplitManifestProto {
        use crate::proto::{RlibSplitMemberSpec, RlibSplitSliceSpec};
        RlibSplitManifestProto {
            members: vec![RlibSplitMemberSpec {
                member_idx,
                orig_bitcode_size: 128 * 1024 * 1024,
                slices: slice_digests
                    .iter()
                    .enumerate()
                    .map(|(p, digest)| RlibSplitSliceSpec {
                        file_name: format!("m{member_idx}_p{p}.bc"),
                        digest: (*digest).to_string(),
                        raw_size: 100,
                    })
                    .collect(),
            }],
        }
    }

    #[test]
    fn rlib_split_cache_roundtrip_lru_eviction_and_cross_table_refs() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("action-cache-rlib-split.db");
        let ac = ActionCache::open(&db_path, 100, 1024 * 1024).unwrap();

        let m1 = sample_split_manifest(0, &["s_shared", "s1_only"]);
        let m2 = sample_split_manifest(1, &["s_shared", "s2_only"]);
        let m3 = sample_split_manifest(2, &["s3_only", "s_dtlto_shared"]);

        // Rejects empty / "public" namespace and empty cache_key; get returns None.
        assert!(
            ac.put_rlib_split_manifest(
                "",
                "k1",
                &m1,
                &["s1".to_string()],
                100,
                10,
                1000,
            )
            .is_err()
        );
        assert!(
            ac.put_rlib_split_manifest(
                PUBLIC_NAMESPACE,
                "k1",
                &m1,
                &["s1".to_string()],
                100,
                10,
                1000,
            )
            .is_err()
        );
        assert!(
            ac.put_rlib_split_manifest(
                "acme",
                "",
                &m1,
                &["s1".to_string()],
                100,
                10,
                1000,
            )
            .is_err()
        );
        assert_eq!(ac.get_rlib_split_manifest("", "k1").unwrap(), None);
        assert_eq!(
            ac.get_rlib_split_manifest(PUBLIC_NAMESPACE, "k1").unwrap(),
            None
        );
        assert_eq!(ac.get_rlib_split_manifest("acme", "").unwrap(), None);

        // Oversized entry (total_slice_bytes > max_bytes_per_tenant) and zero limits are no-ops.
        let oversized = ac
            .put_rlib_split_manifest(
                "acme",
                "k_over",
                &m1,
                &["s_over".to_string()],
                1001,
                10,
                1000,
            )
            .unwrap();
        assert_eq!(oversized, RlibSplitPutOutcome::default());
        assert_eq!(ac.get_rlib_split_manifest("acme", "k_over").unwrap(), None);
        assert!(!ac.is_dtlto_digest_referenced("acme", "s_over").unwrap());

        let disabled = ac
            .put_rlib_split_manifest(
                "acme",
                "k_disabled",
                &m1,
                &["s_dis".to_string()],
                100,
                0,
                1000,
            )
            .unwrap();
        assert_eq!(disabled, RlibSplitPutOutcome::default());

        // Round-trip put + get across reopen and verify last_ts_ns reseed preserves LRU order.
        ac.put_rlib_split_manifest(
            "acme",
            "k1",
            &m1,
            &["s_shared".to_string(), "s1_only".to_string()],
            200,
            10,
            10_000,
        )
        .unwrap();
        ac.put_rlib_split_manifest(
            "acme",
            "k2",
            &m2,
            &["s_shared".to_string(), "s2_only".to_string()],
            200,
            10,
            10_000,
        )
        .unwrap();
        assert!(ac.is_dtlto_digest_referenced("acme", "s1_only").unwrap());
        assert!(!ac.is_dtlto_digest_referenced("globex", "s1_only").unwrap());

        let future_split_ts = system_now_ns().saturating_add(3_000_000_000_000);
        {
            let inner = ac.inner.lock().unwrap();
            inner
                .conn
                .execute(
                    "UPDATE rlib_split_cache SET last_accessed_ns = ?1 WHERE namespace = 'acme' AND cache_key = 'k2'",
                    params![future_split_ts],
                )
                .unwrap();
        }
        drop(ac);

        let reopened = ActionCache::open(&db_path, 100, 1024 * 1024).unwrap();
        assert_eq!(reopened.inner.lock().unwrap().last_ts_ns, future_split_ts);
        assert_eq!(
            reopened.get_rlib_split_manifest("acme", "k1").unwrap(),
            Some(m1.clone())
        );
        // k1 was touched AFTER reopen (ts > future_split_ts), so k2 is now strictly older than k1!
        // Also put a DTLTO object referencing `s_dtlto_shared` and verify cross-table protection.
        reopened
            .put_dtlto_object(
                "acme",
                "dtlto_k1",
                "s_dtlto_shared",
                50,
                None,
                100,
                10_000,
            )
            .unwrap();
        // Put k3 with max_entries = 2 -> must evict k2 (oldest), returning ONLY `s2_only` (NOT `s_shared`, still used by k1).
        let evict1 = reopened
            .put_rlib_split_manifest(
                "acme",
                "k3",
                &m3,
                &["s3_only".to_string(), "s_dtlto_shared".to_string()],
                200,
                2,
                10_000,
            )
            .unwrap();
        assert_eq!(evict1.evicted_entries, 1);
        assert_eq!(
            evict1.unreferenced_evicted_digests,
            vec!["s2_only".to_string()]
        );
        assert_eq!(reopened.get_rlib_split_manifest("acme", "k2").unwrap(), None);
        assert!(reopened.is_dtlto_digest_referenced("acme", "s_shared").unwrap());
        assert!(!reopened.is_dtlto_digest_referenced("acme", "s2_only").unwrap());

        // Evicting dtlto_k1 from dtlto_object_cache must NOT mark `s_dtlto_shared` unreferenced
        // while `k3` in `rlib_split_slices` still references it.
        let dtlto_evict = reopened
            .put_dtlto_object("acme", "dtlto_k2", "dtlto_only", 50, None, 1, 10_000)
            .unwrap();
        assert_eq!(dtlto_evict.evicted_entries, 1);
        assert!(
            dtlto_evict.unreferenced_evicted_digests.is_empty(),
            "s_dtlto_shared is still referenced in rlib_split_slices"
        );
        assert!(
            reopened
                .is_dtlto_digest_referenced("acme", "s_dtlto_shared")
                .unwrap()
        );

        // Byte-cap eviction: currently k1 (200) and k3 (200) in acme (k3 was touched on insert, k1 touched on get? No, k3 was inserted after k1 get).
        // Put k1's `s_dtlto_shared` ref via dtlto_object_cache to verify split eviction also respects dtlto_object_cache.
        reopened
            .put_dtlto_object("acme", "dtlto_k3", "s1_only", 50, None, 10, 10_000)
            .unwrap();
        // Touch k3 so k1 is oldest, then put k4(200) with max_bytes = 400 -> evicts k1.
        // k1 has ["s_shared", "s1_only"]: neither is in other split rows, but `s1_only` IS in dtlto_object_cache!
        assert_eq!(
            reopened.get_rlib_split_manifest("acme", "k3").unwrap(),
            Some(m3.clone())
        );
        let m4 = sample_split_manifest(3, &["s4_only"]);
        let evict_bytes = reopened
            .put_rlib_split_manifest("acme", "k4", &m4, &["s4_only".to_string()], 200, 10, 400)
            .unwrap();
        assert_eq!(evict_bytes.evicted_entries, 1);
        assert_eq!(
            evict_bytes.unreferenced_evicted_digests,
            vec!["s_shared".to_string()]
        );
        assert!(!reopened.is_dtlto_digest_referenced("acme", "s_shared").unwrap());
        assert!(reopened.is_dtlto_digest_referenced("acme", "s1_only").unwrap());

        // delete_rlib_split_manifest deletes k3 and returns unreferenced sibling digests
        // (both s3_only and s_dtlto_shared since dtlto_k1 was evicted earlier).
        let mut del_unpinned = reopened.delete_rlib_split_manifest("acme", "k3").unwrap();
        del_unpinned.sort();
        assert_eq!(
            del_unpinned,
            vec!["s3_only".to_string(), "s_dtlto_shared".to_string()]
        );
        assert_eq!(reopened.get_rlib_split_manifest("acme", "k3").unwrap(), None);
        assert!(!reopened.is_dtlto_digest_referenced("acme", "s3_only").unwrap());
        assert!(
            !reopened
                .is_dtlto_digest_referenced("acme", "s_dtlto_shared")
                .unwrap()
        );

        // Tenant isolation & purge_namespace_detailed deletes rlib_split_cache + rlib_split_slices.
        reopened
            .put_rlib_split_manifest(
                "globex",
                "kg",
                &m4,
                &["sg_only".to_string()],
                100,
                10,
                10_000,
            )
            .unwrap();
        let purge = reopened.purge_namespace_detailed("acme").unwrap();
        assert_eq!(
            purge,
            ActionCachePurgeOutcome {
                rust_entries_deleted: 0,
                c_entries_deleted: 0,
                dtlto_entries_deleted: 2,
                rlib_split_entries_deleted: 1,
            }
        );
        assert!(!reopened.is_dtlto_digest_referenced("acme", "s4_only").unwrap());
        assert_eq!(reopened.get_rlib_split_manifest("acme", "k4").unwrap(), None);
        assert!(reopened.is_dtlto_digest_referenced("globex", "sg_only").unwrap());
        assert_eq!(
            reopened.get_rlib_split_manifest("globex", "kg").unwrap(),
            Some(m4)
        );
    }

    #[test]
    fn wal_autocheckpoint_disabled_and_checkpoint_passive_succeeds() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("action-cache.db");
        let ac = ActionCache::open(&db_path, 16, 1024 * 1024).unwrap();
        {
            let inner = ac.inner.lock().unwrap();
            let autocheckpoint: i64 = inner
                .conn
                .query_row("PRAGMA wal_autocheckpoint;", [], |row| row.get(0))
                .unwrap();
            assert_eq!(autocheckpoint, 0);
        }
        ac.put("k_wal", &sample_result("wal", 16)).unwrap();
        ac.checkpoint_passive().unwrap();
    }
}
