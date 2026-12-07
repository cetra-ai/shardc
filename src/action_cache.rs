use std::fs;
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use prost::Message;
use rusqlite::{Connection, OptionalExtension, params};

use crate::proto::ActionResult;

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
             CREATE INDEX IF NOT EXISTS idx_action_cache_lru ON action_cache(last_accessed_ns);",
        )?;

        let last_ts_ns: i64 = conn.query_row(
            "SELECT COALESCE(MAX(last_accessed_ns), 0) FROM action_cache",
            [],
            |row| row.get(0),
        )?;

        Ok(Self {
            inner: Mutex::new(ActionCacheInner { conn, last_ts_ns }),
            max_entries,
            max_bytes,
        })
    }

    pub fn get(&self, action_key: &str) -> anyhow::Result<Option<ActionResult>> {
        let mut inner = self.inner.lock().expect("action cache mutex poisoned");
        let raw: Option<Vec<u8>> = inner
            .conn
            .query_row(
                "SELECT result_proto FROM action_cache WHERE action_key = ?1",
                params![action_key],
                |row| row.get(0),
            )
            .optional()?;

        let Some(bytes) = raw else {
            return Ok(None);
        };

        let ts = inner.next_ts_ns();
        inner.conn.execute(
            "UPDATE action_cache SET last_accessed_ns = ?1 WHERE action_key = ?2",
            params![ts, action_key],
        )?;

        let result = ActionResult::decode(bytes.as_slice())?;
        Ok(Some(result))
    }

    pub fn put(&self, action_key: &str, result: &ActionResult) -> anyhow::Result<()> {
        let result_proto = result.encode_to_vec();
        let metadata_bytes = i64::try_from(result_proto.len()).unwrap_or(i64::MAX);

        let mut inner = self.inner.lock().expect("action cache mutex poisoned");
        let ts = inner.next_ts_ns();
        let tx = inner.conn.transaction()?;

        tx.execute(
            "INSERT OR REPLACE INTO action_cache (action_key, result_proto, metadata_bytes, last_accessed_ns)
             VALUES (?1, ?2, ?3, ?4)",
            params![action_key, &result_proto, metadata_bytes, ts],
        )?;

        let (count, total_bytes): (i64, i64) = tx.query_row(
            "SELECT COUNT(*), COALESCE(SUM(metadata_bytes), 0) FROM action_cache",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let mut count_u64 = u64::try_from(count).unwrap_or(0);
        let mut bytes_u64 = u64::try_from(total_bytes).unwrap_or(0);

        loop {
            if count_u64 <= 1 || (count_u64 <= self.max_entries && bytes_u64 <= self.max_bytes) {
                break;
            }

            let victim: Option<(String, i64)> = tx
                .query_row(
                    "SELECT action_key, metadata_bytes FROM action_cache
                     ORDER BY last_accessed_ns ASC, action_key ASC
                     LIMIT 1",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            let Some((victim_key, victim_bytes)) = victim else {
                break;
            };

            let deleted = tx.execute(
                "DELETE FROM action_cache WHERE action_key = ?1",
                params![victim_key],
            )?;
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

    pub fn delete(&self, action_key: &str) -> anyhow::Result<()> {
        let inner = self.inner.lock().expect("action cache mutex poisoned");
        inner.conn.execute(
            "DELETE FROM action_cache WHERE action_key = ?1",
            params![action_key],
        )?;
        Ok(())
    }

    pub fn entry_count(&self) -> anyhow::Result<u64> {
        let inner = self.inner.lock().expect("action cache mutex poisoned");
        let count: i64 =
            inner
                .conn
                .query_row("SELECT COUNT(*) FROM action_cache", [], |row| row.get(0))?;
        Ok(u64::try_from(count).unwrap_or(0))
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
}
