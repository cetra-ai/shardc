use std::fs;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use prost::Message;
use rusqlite::{Connection, OptionalExtension, params};

use crate::proto::{ActionResult, CObjectResult};

pub const LEGACY_NAMESPACE: &str = "legacy";
pub const PUBLIC_NAMESPACE: &str = "public";

#[derive(Clone, Copy)]
struct CacheTableSpec {
    table: &'static str,
    key_col: &'static str,
    protect_public_on_evict: bool,
}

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
             PRAGMA busy_timeout=5000;",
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
                 ON c_action_cache(namespace, last_accessed_ns);",
        )?;

        let last_ts_ns: i64 = conn.query_row(
            "SELECT MAX(ts) FROM (
                 SELECT COALESCE(MAX(last_accessed_ns), 0) AS ts FROM action_cache
                 UNION ALL
                 SELECT COALESCE(MAX(last_accessed_ns), 0) AS ts FROM c_action_cache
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

    /// Deletes all Rust (`action_cache`) and C/C++ (`c_action_cache`) entries for a private
    /// tenant namespace in a single SQLite transaction. Rejects empty, `"public"`, and `"legacy"`.
    pub fn purge_namespace(&self, namespace: &str) -> anyhow::Result<(u64, u64)> {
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
        tx.commit()?;
        Ok((rust_deleted as u64, c_deleted as u64))
    }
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
}
