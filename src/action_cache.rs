use std::fs;
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use prost::Message;
use rusqlite::{Connection, OptionalExtension, params};

use crate::proto::{ActionResult, CObjectResult};

#[derive(Clone, Copy)]
struct CacheTableSpec {
    table: &'static str,
    key_col: &'static str,
}

const ACTION_CACHE_TABLE: CacheTableSpec = CacheTableSpec {
    table: "action_cache",
    key_col: "action_key",
};

const C_ACTION_CACHE_TABLE: CacheTableSpec = CacheTableSpec {
    table: "c_action_cache",
    key_col: "cache_key",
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

#[derive(Debug)]
pub struct ActionCache {
    inner: Mutex<ActionCacheInner>,
    max_entries: u64,
    max_bytes: u64,
}

impl ActionCache {
    pub fn open(path: &Path, max_entries: u64, max_bytes: u64) -> anyhow::Result<Self> {
        if let Some(p) = path.parent()
            && !p.as_os_str().is_empty()
        {
            fs::create_dir_all(p)?;
        }

        let conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             PRAGMA busy_timeout=5000;
             CREATE TABLE IF NOT EXISTS action_cache (
                 action_key TEXT PRIMARY KEY,
                 result_proto BLOB NOT NULL,
                 metadata_bytes INTEGER NOT NULL,
                 last_accessed_ns INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_action_cache_lru ON action_cache(last_accessed_ns);
             CREATE TABLE IF NOT EXISTS c_action_cache (
                 cache_key TEXT PRIMARY KEY,
                 result_proto BLOB NOT NULL,
                 metadata_bytes INTEGER NOT NULL,
                 last_accessed_ns INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_c_action_cache_lru ON c_action_cache(last_accessed_ns);",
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
        })
    }

    fn get_raw(&self, spec: CacheTableSpec, key: &str) -> anyhow::Result<Option<Vec<u8>>> {
        let mut inner = self.inner.lock().expect("action cache mutex poisoned");
        let select_sql = format!(
            "SELECT result_proto FROM {} WHERE {} = ?1",
            spec.table, spec.key_col
        );
        let raw: Option<Vec<u8>> = inner
            .conn
            .query_row(&select_sql, params![key], |row| row.get(0))
            .optional()?;

        let Some(bytes) = raw else {
            return Ok(None);
        };

        let ts = inner.next_ts_ns();
        let update_sql = format!(
            "UPDATE {} SET last_accessed_ns = ?1 WHERE {} = ?2",
            spec.table, spec.key_col
        );
        inner.conn.execute(&update_sql, params![ts, key])?;

        Ok(Some(bytes))
    }

    fn put_raw(&self, spec: CacheTableSpec, key: &str, result_proto: &[u8]) -> anyhow::Result<()> {
        let metadata_bytes = i64::try_from(result_proto.len()).unwrap_or(i64::MAX);

        let mut inner = self.inner.lock().expect("action cache mutex poisoned");
        let ts = inner.next_ts_ns();
        let tx = inner.conn.transaction()?;

        let insert_sql = format!(
            "INSERT OR REPLACE INTO {} ({}, result_proto, metadata_bytes, last_accessed_ns)
             VALUES (?1, ?2, ?3, ?4)",
            spec.table, spec.key_col
        );
        tx.execute(&insert_sql, params![key, result_proto, metadata_bytes, ts])?;

        let count_sql = format!(
            "SELECT COUNT(*), COALESCE(SUM(metadata_bytes), 0) FROM {}",
            spec.table
        );
        let (count, total_bytes): (i64, i64) =
            tx.query_row(&count_sql, [], |row| Ok((row.get(0)?, row.get(1)?)))?;
        let mut count_u64 = u64::try_from(count).unwrap_or(0);
        let mut bytes_u64 = u64::try_from(total_bytes).unwrap_or(0);

        let victim_sql = format!(
            "SELECT {}, metadata_bytes FROM {}
             ORDER BY last_accessed_ns ASC, {} ASC
             LIMIT 1",
            spec.key_col, spec.table, spec.key_col
        );
        let delete_sql = format!("DELETE FROM {} WHERE {} = ?1", spec.table, spec.key_col);

        loop {
            if count_u64 <= 1 || (count_u64 <= self.max_entries && bytes_u64 <= self.max_bytes) {
                break;
            }

            let victim: Option<(String, i64)> = tx
                .query_row(&victim_sql, [], |row| Ok((row.get(0)?, row.get(1)?)))
                .optional()?;
            let Some((victim_key, victim_bytes)) = victim else {
                break;
            };

            let deleted = tx.execute(&delete_sql, params![victim_key])?;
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

    fn delete_raw(&self, spec: CacheTableSpec, key: &str) -> anyhow::Result<()> {
        let inner = self.inner.lock().expect("action cache mutex poisoned");
        let sql = format!("DELETE FROM {} WHERE {} = ?1", spec.table, spec.key_col);
        inner.conn.execute(&sql, params![key])?;
        Ok(())
    }

    fn entry_count_raw(&self, spec: CacheTableSpec) -> anyhow::Result<u64> {
        let inner = self.inner.lock().expect("action cache mutex poisoned");
        let sql = format!("SELECT COUNT(*) FROM {}", spec.table);
        let count: i64 = inner.conn.query_row(&sql, [], |row| row.get(0))?;
        Ok(u64::try_from(count).unwrap_or(0))
    }

    pub fn get(&self, action_key: &str) -> anyhow::Result<Option<ActionResult>> {
        let Some(bytes) = self.get_raw(ACTION_CACHE_TABLE, action_key)? else {
            return Ok(None);
        };
        Ok(Some(ActionResult::decode(bytes.as_slice())?))
    }

    pub fn put(&self, action_key: &str, result: &ActionResult) -> anyhow::Result<()> {
        let result_proto = result.encode_to_vec();
        self.put_raw(ACTION_CACHE_TABLE, action_key, &result_proto)
    }

    pub fn delete(&self, action_key: &str) -> anyhow::Result<()> {
        self.delete_raw(ACTION_CACHE_TABLE, action_key)
    }

    pub fn entry_count(&self) -> anyhow::Result<u64> {
        self.entry_count_raw(ACTION_CACHE_TABLE)
    }

    pub fn get_c_object(&self, cache_key: &str) -> anyhow::Result<Option<CObjectResult>> {
        let Some(bytes) = self.get_raw(C_ACTION_CACHE_TABLE, cache_key)? else {
            return Ok(None);
        };
        Ok(Some(CObjectResult::decode(bytes.as_slice())?))
    }

    pub fn put_c_object(&self, cache_key: &str, result: &CObjectResult) -> anyhow::Result<()> {
        let result_proto = result.encode_to_vec();
        self.put_raw(C_ACTION_CACHE_TABLE, cache_key, &result_proto)
    }

    pub fn delete_c_object(&self, cache_key: &str) -> anyhow::Result<()> {
        self.delete_raw(C_ACTION_CACHE_TABLE, cache_key)
    }

    pub fn c_entry_count(&self) -> anyhow::Result<u64> {
        self.entry_count_raw(C_ACTION_CACHE_TABLE)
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
}
