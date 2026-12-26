use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use prost::Message;
use rusqlite::{Connection, OptionalExtension, Transaction, params};

use crate::proto::ActionResult;

pub const DEFAULT_LOCAL_AC_MAX_ENTRIES: u64 = 50_000;
pub const DEFAULT_LOCAL_AC_MAX_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum raw byte size of a single small non-stub output blob (e.g. `.d`) stored locally.
pub const MAX_LOCAL_AC_INLINE_BLOB_BYTES: usize = crate::proto::MAX_INLINE_OUTPUT_FILE_BYTES;
/// Maximum cumulative raw bytes of small non-stub output blobs stored per entry.
pub const MAX_LOCAL_AC_ENTRY_INLINE_TOTAL_BYTES: usize =
    crate::proto::MAX_INLINE_OUTPUT_TOTAL_BYTES;

/// Dedicated scope for offline / M1b local-only build-script cache entries.
/// NEVER deleted by `purge_unepoched_entries`.
pub const LOCAL_ONLY_BUILD_SCRIPT_COORDINATOR: &str = "__local_only__";
pub const LOCAL_ONLY_BUILD_SCRIPT_TENANT: &str = "__local_only__";

pub const MAX_LOCAL_BS_MANIFEST_VARIANTS: usize = 16;
pub const MAX_LOCAL_BS_MANIFEST_ROW_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_LOCAL_BS_VARIANT_BYTES: usize = 512 * 1024;
pub const MAX_LOCAL_BS_RESULT_BYTES: usize = 2 * 1024 * 1024;

const SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS local_ac_meta (
    coordinator_url TEXT NOT NULL,
    tenant_scope TEXT NOT NULL,
    cache_epoch TEXT NOT NULL,
    max_cached_binary_bytes INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (coordinator_url, tenant_scope)
);

CREATE TABLE IF NOT EXISTS local_ac_entries (
    coordinator_url TEXT NOT NULL,
    tenant_scope TEXT NOT NULL,
    action_key TEXT NOT NULL,
    result_proto BLOB NOT NULL,
    inline_blobs_bin BLOB NOT NULL,
    entry_bytes INTEGER NOT NULL,
    last_accessed_ns INTEGER NOT NULL,
    PRIMARY KEY (coordinator_url, tenant_scope, action_key)
);

CREATE INDEX IF NOT EXISTS idx_local_ac_entries_lru
    ON local_ac_entries(last_accessed_ns);

CREATE TABLE IF NOT EXISTS local_ac_workspace_keys (
    coordinator_url TEXT NOT NULL,
    tenant_scope TEXT NOT NULL,
    workspace_key TEXT NOT NULL,
    action_key TEXT NOT NULL,
    last_accessed_ns INTEGER NOT NULL,
    PRIMARY KEY (coordinator_url, tenant_scope, workspace_key, action_key),
    FOREIGN KEY (coordinator_url, tenant_scope, action_key)
        REFERENCES local_ac_entries(coordinator_url, tenant_scope, action_key)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_local_ac_ws_lru
    ON local_ac_workspace_keys(coordinator_url, tenant_scope, workspace_key, last_accessed_ns DESC);

CREATE TABLE IF NOT EXISTS local_ac_output_digests (
    coordinator_url TEXT NOT NULL,
    tenant_scope TEXT NOT NULL,
    digest TEXT NOT NULL,
    action_key TEXT NOT NULL,
    is_remote_referenced INTEGER NOT NULL,
    PRIMARY KEY (coordinator_url, tenant_scope, digest, action_key),
    FOREIGN KEY (coordinator_url, tenant_scope, action_key)
        REFERENCES local_ac_entries(coordinator_url, tenant_scope, action_key)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_local_ac_digest_lookup
    ON local_ac_output_digests(coordinator_url, tenant_scope, digest);

CREATE INDEX IF NOT EXISTS idx_local_ac_output_digests_action
    ON local_ac_output_digests(coordinator_url, tenant_scope, action_key);

CREATE TABLE IF NOT EXISTS local_bs_manifests (
    coordinator_url TEXT NOT NULL,
    tenant_scope TEXT NOT NULL,
    manifest_key TEXT NOT NULL,
    variants_bin BLOB NOT NULL,
    entry_bytes INTEGER NOT NULL,
    last_accessed_ns INTEGER NOT NULL,
    PRIMARY KEY (coordinator_url, tenant_scope, manifest_key)
);

CREATE INDEX IF NOT EXISTS idx_local_bs_manifests_lru
    ON local_bs_manifests(last_accessed_ns);

CREATE TABLE IF NOT EXISTS local_bs_results (
    coordinator_url TEXT NOT NULL,
    tenant_scope TEXT NOT NULL,
    concrete_key TEXT NOT NULL,
    result_bin BLOB NOT NULL,
    entry_bytes INTEGER NOT NULL,
    last_accessed_ns INTEGER NOT NULL,
    PRIMARY KEY (coordinator_url, tenant_scope, concrete_key)
);

CREATE INDEX IF NOT EXISTS idx_local_bs_results_lru
    ON local_bs_results(last_accessed_ns);

CREATE TABLE IF NOT EXISTS local_bs_hints (
    hint_key TEXT PRIMARY KEY,
    hint_json BLOB NOT NULL,
    entry_bytes INTEGER NOT NULL,
    last_accessed_ns INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_local_bs_hints_lru
    ON local_bs_hints(last_accessed_ns);
";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeMeta {
    pub cache_epoch: String,
    pub max_cached_binary_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct LocalAcEntry {
    pub matched_action_key: String,
    pub result: ActionResult,
    /// Raw bytes for small non-stub outputs (e.g. `.d`) stored locally.
    pub cached_blobs: HashMap<String, Vec<u8>>,
}

#[derive(Debug)]
struct LocalAcInner {
    conn: Connection,
    last_ts_ns: i64,
}

impl LocalAcInner {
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

fn encode_inline_blobs(blobs: &BTreeMap<&str, &[u8]>) -> anyhow::Result<Vec<u8>> {
    let count = u32::try_from(blobs.len())
        .map_err(|_| anyhow::anyhow!("inline blob count exceeds u32"))?;
    let total_len = 4usize.saturating_add(
        blobs
            .iter()
            .map(|(k, v)| 4usize.saturating_add(k.len()).saturating_add(4).saturating_add(v.len()))
            .sum::<usize>(),
    );
    let mut buf = Vec::with_capacity(total_len);
    buf.extend_from_slice(&count.to_le_bytes());
    for (digest, data) in blobs {
        let digest_len = u32::try_from(digest.len())
            .map_err(|_| anyhow::anyhow!("inline digest length exceeds u32"))?;
        let data_len = u32::try_from(data.len())
            .map_err(|_| anyhow::anyhow!("inline data length exceeds u32"))?;
        buf.extend_from_slice(&digest_len.to_le_bytes());
        buf.extend_from_slice(digest.as_bytes());
        buf.extend_from_slice(&data_len.to_le_bytes());
        buf.extend_from_slice(data);
    }
    Ok(buf)
}

fn read_u32_le(bytes: &[u8], pos: &mut usize) -> anyhow::Result<u32> {
    let end = pos
        .checked_add(4)
        .filter(|&e| e <= bytes.len())
        .ok_or_else(|| anyhow::anyhow!("truncated u32 in inline_blobs_bin"))?;
    let val = u32::from_le_bytes(
        bytes[*pos..end]
            .try_into()
            .expect("4-byte slice for u32"),
    );
    *pos = end;
    Ok(val)
}

fn read_slice<'a>(bytes: &'a [u8], pos: &mut usize, len: usize) -> anyhow::Result<&'a [u8]> {
    let end = pos
        .checked_add(len)
        .filter(|&e| e <= bytes.len())
        .ok_or_else(|| anyhow::anyhow!("truncated payload in inline_blobs_bin"))?;
    let slice = &bytes[*pos..end];
    *pos = end;
    Ok(slice)
}

fn decode_inline_blobs(bytes: &[u8]) -> anyhow::Result<HashMap<String, Vec<u8>>> {
    let mut pos = 0usize;
    let count = read_u32_le(bytes, &mut pos)? as usize;
    let remaining = bytes.len().saturating_sub(pos);
    // Each entry occupies at least 8 bytes for digest_len + data_len.
    if count > remaining / 8 {
        anyhow::bail!("implausible entry count in inline_blobs_bin: {count}");
    }

    let mut out = HashMap::with_capacity(count);
    for _ in 0..count {
        let digest_len = read_u32_le(bytes, &mut pos)? as usize;
        let digest_bytes = read_slice(bytes, &mut pos, digest_len)?;
        let digest = std::str::from_utf8(digest_bytes)
            .map_err(|_| anyhow::anyhow!("invalid UTF-8 digest in inline_blobs_bin"))?;
        let data_len = read_u32_le(bytes, &mut pos)? as usize;
        let data = read_slice(bytes, &mut pos, data_len)?;

        let actual = blake3::hash(data).to_hex();
        if actual.as_str() != digest {
            anyhow::bail!(
                "inline_blobs_bin BLAKE3 mismatch: expected {digest}, computed {actual}"
            );
        }

        if out.insert(digest.to_string(), data.to_vec()).is_some() {
            anyhow::bail!("duplicate digest in inline_blobs_bin: {digest}");
        }
    }

    if pos != bytes.len() {
        anyhow::bail!(
            "trailing bytes in inline_blobs_bin: {} unconsumed",
            bytes.len() - pos
        );
    }

    Ok(out)
}

fn encode_variants_bin(variants: &[Vec<u8>]) -> anyhow::Result<Vec<u8>> {
    let count = u32::try_from(variants.len())
        .map_err(|_| anyhow::anyhow!("build-script variant count exceeds u32"))?;
    let total_len = 4usize.saturating_add(
        variants
            .iter()
            .map(|v| 4usize.saturating_add(v.len()))
            .sum::<usize>(),
    );
    let mut buf = Vec::with_capacity(total_len);
    buf.extend_from_slice(&count.to_le_bytes());
    for v in variants {
        let len = u32::try_from(v.len())
            .map_err(|_| anyhow::anyhow!("build-script variant length exceeds u32"))?;
        buf.extend_from_slice(&len.to_le_bytes());
        buf.extend_from_slice(v);
    }
    Ok(buf)
}

fn decode_variants_bin(bytes: &[u8]) -> anyhow::Result<Vec<Vec<u8>>> {
    if bytes.len() > MAX_LOCAL_BS_MANIFEST_ROW_BYTES {
        anyhow::bail!("variants_bin exceeds MAX_LOCAL_BS_MANIFEST_ROW_BYTES");
    }
    let mut pos = 0usize;
    let count = read_u32_le(bytes, &mut pos)? as usize;
    let remaining = bytes.len().saturating_sub(pos);
    if count > MAX_LOCAL_BS_MANIFEST_VARIANTS || count > remaining / 4 {
        anyhow::bail!("implausible variant count in variants_bin: {count}");
    }

    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let len = read_u32_le(bytes, &mut pos)? as usize;
        if len == 0 || len > MAX_LOCAL_BS_VARIANT_BYTES {
            anyhow::bail!("invalid variant length in variants_bin: {len}");
        }
        let slice = read_slice(bytes, &mut pos, len)?;
        out.push(slice.to_vec());
    }
    if pos != bytes.len() {
        anyhow::bail!(
            "trailing bytes in variants_bin: {} unconsumed",
            bytes.len() - pos
        );
    }
    Ok(out)
}

/// Persistent SQLite WAL store for client-side verified `ActionResult` metadata and
/// small non-stub, non-executable output blobs (such as `.d` dep-info files).
#[derive(Debug)]
pub struct LocalActionCache {
    inner: Mutex<LocalAcInner>,
    read_conn: Mutex<Connection>,
    known_action_keys: std::sync::RwLock<HashMap<(String, String), HashSet<String>>>,
    scope_meta_cache: std::sync::RwLock<HashMap<(String, String), Option<ScopeMeta>>>,
    max_entries: u64,
    max_bytes: u64,
}

impl LocalActionCache {
    /// Opens (creating parent directories synchronously if needed) the SQLite WAL database.
    pub fn open(path: &Path, max_entries: u64, max_bytes: u64) -> anyhow::Result<Self> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }

        let conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=OFF;
             PRAGMA busy_timeout=5000;
             PRAGMA foreign_keys=ON;",
        )?;
        conn.execute_batch(SCHEMA_SQL)?;

        let mut known_action_keys: HashMap<(String, String), HashSet<String>> = HashMap::new();
        {
            let mut stmt = conn.prepare(
                "SELECT coordinator_url, tenant_scope, action_key FROM local_ac_entries",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?;
            for row in rows {
                let (coord, scope, action_key) = row?;
                known_action_keys
                    .entry((coord, scope))
                    .or_default()
                    .insert(action_key);
            }
        }

        let last_ts_ns: i64 = conn.query_row(
            "SELECT MAX(ts) FROM (
                 SELECT COALESCE(MAX(last_accessed_ns), 0) AS ts FROM local_ac_entries
                 UNION ALL
                 SELECT COALESCE(MAX(last_accessed_ns), 0) AS ts FROM local_ac_workspace_keys
                 UNION ALL
                 SELECT COALESCE(MAX(last_accessed_ns), 0) AS ts FROM local_bs_manifests
                 UNION ALL
                 SELECT COALESCE(MAX(last_accessed_ns), 0) AS ts FROM local_bs_results
                 UNION ALL
                 SELECT COALESCE(MAX(last_accessed_ns), 0) AS ts FROM local_bs_hints
             )",
            [],
            |row| row.get(0),
        )?;

        let read_conn = Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        read_conn.execute_batch(
            "PRAGMA busy_timeout=5000;
             PRAGMA query_only=ON;",
        )?;

        Ok(Self {
            inner: Mutex::new(LocalAcInner { conn, last_ts_ns }),
            read_conn: Mutex::new(read_conn),
            known_action_keys: std::sync::RwLock::new(known_action_keys),
            scope_meta_cache: std::sync::RwLock::new(HashMap::new()),
            max_entries,
            max_bytes,
        })
    }

    fn remove_known_scope(&self, coordinator_url: &str, tenant_scope: &str) {
        self.known_action_keys
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&(coordinator_url.to_string(), tenant_scope.to_string()));
    }

    fn remove_known_key(&self, coordinator_url: &str, tenant_scope: &str, action_key: &str) {
        let mut known = self
            .known_action_keys
            .write()
            .unwrap_or_else(|p| p.into_inner());
        let scope_key = (coordinator_url.to_string(), tenant_scope.to_string());
        if let Some(keys) = known.get_mut(&scope_key) {
            keys.remove(action_key);
            if keys.is_empty() {
                known.remove(&scope_key);
            }
        }
    }

    /// Fast in-memory check returning `true` if any of `(primary_key, secondary_key, bitcode_key)`
    /// may exist in `local_ac_entries` for `(coordinator_url, tenant_scope)`.
    /// Sound negative filter: a `false` return guarantees `get()` would return `Ok(None)`.
    pub fn might_contain_any(
        &self,
        coordinator_url: &str,
        tenant_scope: &str,
        primary_key: &str,
        secondary_key: Option<&str>,
        bitcode_key: Option<&str>,
    ) -> bool {
        let guard = self
            .known_action_keys
            .read()
            .unwrap_or_else(|p| p.into_inner());
        if guard.is_empty() {
            return false;
        }
        let Some((_, keys)) = guard
            .iter()
            .find(|((c, t), _)| c == coordinator_url && t == tenant_scope)
        else {
            return false;
        };
        keys.contains(primary_key)
            || secondary_key.is_some_and(|k| keys.contains(k))
            || bitcode_key.is_some_and(|k| keys.contains(k))
    }

    fn update_scope_meta_cache_locked(
        &self,
        coordinator_url: &str,
        tenant_scope: &str,
        meta: Option<ScopeMeta>,
    ) {
        self.scope_meta_cache
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert((coordinator_url.to_string(), tenant_scope.to_string()), meta);
    }

    /// Non-blocking cache-only lookup of `ScopeMeta` for `(coordinator_url, tenant_scope)`.
    /// Returns `None` on cache miss, `Some(val)` on cache hit.
    pub fn get_scope_meta_cached(
        &self,
        coordinator_url: &str,
        tenant_scope: &str,
    ) -> Option<Option<ScopeMeta>> {
        let cache = self
            .scope_meta_cache
            .read()
            .unwrap_or_else(|e| e.into_inner());
        cache
            .get(&(coordinator_url.to_string(), tenant_scope.to_string()))
            .cloned()
    }

    /// Returns persisted `(cache_epoch, max_cached_binary_bytes)` for `(coordinator_url, tenant_scope)`.
    pub fn get_scope_meta(
        &self,
        coordinator_url: &str,
        tenant_scope: &str,
    ) -> anyhow::Result<Option<ScopeMeta>> {
        let key = (coordinator_url.to_string(), tenant_scope.to_string());
        {
            let cache = self
                .scope_meta_cache
                .read()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(cached) = cache.get(&key) {
                return Ok(cached.clone());
            }
        }
        let row: Option<(String, i64)> = {
            let read_conn = self
                .read_conn
                .lock()
                .expect("local action cache read mutex poisoned");
            read_conn
                .query_row(
                    "SELECT cache_epoch, max_cached_binary_bytes
                     FROM local_ac_meta
                     WHERE coordinator_url = ?1 AND tenant_scope = ?2",
                    params![coordinator_url, tenant_scope],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?
        };
        let meta = row.map(|(cache_epoch, max_bin)| ScopeMeta {
            cache_epoch,
            max_cached_binary_bytes: u64::try_from(max_bin).unwrap_or(0),
        });
        let mut cache = self
            .scope_meta_cache
            .write()
            .unwrap_or_else(|p| p.into_inner());
        let winning = cache
            .entry((coordinator_url.to_string(), tenant_scope.to_string()))
            .or_insert(meta)
            .clone();
        Ok(winning)
    }

    /// Persists `(cache_epoch, max_cached_binary_bytes)` for `(coordinator_url, tenant_scope)`.
    /// Rejects empty `cache_epoch`.
    pub fn set_scope_meta(
        &self,
        coordinator_url: &str,
        tenant_scope: &str,
        cache_epoch: &str,
        max_cached_binary_bytes: u64,
    ) -> anyhow::Result<()> {
        if cache_epoch.is_empty() {
            anyhow::bail!("cache_epoch must not be empty");
        }
        let inner = self
            .inner
            .lock()
            .expect("local action cache mutex poisoned");
        let max_bin_i64 = i64::try_from(max_cached_binary_bytes).unwrap_or(i64::MAX);
        inner.conn.execute(
            "INSERT INTO local_ac_meta (
                 coordinator_url, tenant_scope, cache_epoch, max_cached_binary_bytes
             ) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(coordinator_url, tenant_scope) DO UPDATE SET
                 cache_epoch = excluded.cache_epoch,
                 max_cached_binary_bytes = excluded.max_cached_binary_bytes",
            params![coordinator_url, tenant_scope, cache_epoch, max_bin_i64],
        )?;
        self.update_scope_meta_cache_locked(
            coordinator_url,
            tenant_scope,
            Some(ScopeMeta {
                cache_epoch: cache_epoch.to_string(),
                max_cached_binary_bytes: max_bin_i64 as u64,
            }),
        );
        Ok(())
    }

    /// Deletes all entries (and cascaded workspace/digest rows) for the given `(coordinator_url, tenant_scope)`
    /// when `local_ac_meta` has no row or an empty `cache_epoch` for that scope.
    pub fn purge_unepoched_entries(
        &self,
        coordinator_url: &str,
        tenant_scope: &str,
    ) -> anyhow::Result<u64> {
        let mut inner = self
            .inner
            .lock()
            .expect("local action cache mutex poisoned");
        let tx = inner.conn.transaction()?;
        let epoch: Option<String> = tx
            .query_row(
                "SELECT cache_epoch FROM local_ac_meta
                 WHERE coordinator_url = ?1 AND tenant_scope = ?2",
                params![coordinator_url, tenant_scope],
                |r| r.get(0),
            )
            .optional()?;
        if matches!(epoch.as_deref(), Some(e) if !e.is_empty()) {
            return Ok(0);
        }
        let deleted_entries = tx.execute(
            "DELETE FROM local_ac_entries
             WHERE coordinator_url = ?1 AND tenant_scope = ?2",
            params![coordinator_url, tenant_scope],
        )?;
        let (deleted_bs_manifests, deleted_bs_results) = if coordinator_url
            == LOCAL_ONLY_BUILD_SCRIPT_COORDINATOR
            && tenant_scope == LOCAL_ONLY_BUILD_SCRIPT_TENANT
        {
            (0usize, 0usize)
        } else {
            let dm = tx.execute(
                "DELETE FROM local_bs_manifests
                 WHERE coordinator_url = ?1 AND tenant_scope = ?2",
                params![coordinator_url, tenant_scope],
            )?;
            let dr = tx.execute(
                "DELETE FROM local_bs_results
                 WHERE coordinator_url = ?1 AND tenant_scope = ?2",
                params![coordinator_url, tenant_scope],
            )?;
            (dm, dr)
        };
        tx.commit()?;
        if deleted_entries > 0 {
            self.remove_known_scope(coordinator_url, tenant_scope);
        }
        let total = u64::try_from(deleted_entries)
            .unwrap_or(0)
            .saturating_add(u64::try_from(deleted_bs_manifests).unwrap_or(0))
            .saturating_add(u64::try_from(deleted_bs_results).unwrap_or(0));
        Ok(total)
    }

    /// Purges all entries for `(coordinator_url, tenant_scope)` and updates `local_ac_meta` to the
    /// new `(cache_epoch, max_cached_binary_bytes)` in a single transaction (used on `epoch_mismatch`).
    /// Rejects empty `new_cache_epoch`.
    pub fn purge_scope_and_set_meta(
        &self,
        coordinator_url: &str,
        tenant_scope: &str,
        new_cache_epoch: &str,
        max_cached_binary_bytes: u64,
    ) -> anyhow::Result<u64> {
        if new_cache_epoch.is_empty() {
            anyhow::bail!("new_cache_epoch must not be empty");
        }
        let mut inner = self
            .inner
            .lock()
            .expect("local action cache mutex poisoned");
        let tx = inner.conn.transaction()?;
        let deleted_entries = tx.execute(
            "DELETE FROM local_ac_entries
             WHERE coordinator_url = ?1 AND tenant_scope = ?2",
            params![coordinator_url, tenant_scope],
        )?;
        let deleted_bs_manifests = tx.execute(
            "DELETE FROM local_bs_manifests
             WHERE coordinator_url = ?1 AND tenant_scope = ?2",
            params![coordinator_url, tenant_scope],
        )?;
        let deleted_bs_results = tx.execute(
            "DELETE FROM local_bs_results
             WHERE coordinator_url = ?1 AND tenant_scope = ?2",
            params![coordinator_url, tenant_scope],
        )?;
        let max_bin_i64 = i64::try_from(max_cached_binary_bytes).unwrap_or(i64::MAX);
        tx.execute(
            "INSERT INTO local_ac_meta (
                 coordinator_url, tenant_scope, cache_epoch, max_cached_binary_bytes
             ) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(coordinator_url, tenant_scope) DO UPDATE SET
                 cache_epoch = excluded.cache_epoch,
                 max_cached_binary_bytes = excluded.max_cached_binary_bytes",
            params![coordinator_url, tenant_scope, new_cache_epoch, max_bin_i64],
        )?;
        tx.commit()?;
        self.remove_known_scope(coordinator_url, tenant_scope);
        self.update_scope_meta_cache_locked(
            coordinator_url,
            tenant_scope,
            Some(ScopeMeta {
                cache_epoch: new_cache_epoch.to_string(),
                max_cached_binary_bytes: max_bin_i64 as u64,
            }),
        );
        let total = u64::try_from(deleted_entries)
            .unwrap_or(0)
            .saturating_add(u64::try_from(deleted_bs_manifests).unwrap_or(0))
            .saturating_add(u64::try_from(deleted_bs_results).unwrap_or(0));
        Ok(total)
    }

    /// Reconciles `remote_cache_epoch` for `(coordinator_url, tenant_scope)` inside
    /// a single SQLite transaction WITHOUT clobbering `max_cached_binary_bytes` when
    /// the epoch matches:
    /// - If `remote_cache_epoch.is_empty()`: returns `Ok(false)` (no-op).
    /// - If `local_ac_meta.cache_epoch == remote_cache_epoch`: returns `Ok(false)`
    ///   (no-op; `max_cached_binary_bytes` untouched!).
    /// - Otherwise (missing, empty, or different): deletes matching `(coordinator_url,
    ///   tenant_scope)` rows from `local_ac_entries`, `local_bs_manifests`, and
    ///   `local_bs_results`, upserts `local_ac_meta` with `(remote_cache_epoch,
    ///   max_cached_binary_bytes = 0)`, and returns `Ok(true)`.
    pub fn reconcile_build_script_epoch(
        &self,
        coordinator_url: &str,
        tenant_scope: &str,
        remote_cache_epoch: &str,
    ) -> anyhow::Result<bool> {
        if remote_cache_epoch.is_empty() {
            return Ok(false);
        }
        let mut inner = self
            .inner
            .lock()
            .expect("local action cache mutex poisoned");
        let tx = inner.conn.transaction()?;
        let current_epoch: Option<String> = tx
            .query_row(
                "SELECT cache_epoch FROM local_ac_meta
                 WHERE coordinator_url = ?1 AND tenant_scope = ?2",
                params![coordinator_url, tenant_scope],
                |r| r.get(0),
            )
            .optional()?;
        if current_epoch.as_deref() == Some(remote_cache_epoch) {
            return Ok(false);
        }

        tx.execute(
            "DELETE FROM local_ac_entries
             WHERE coordinator_url = ?1 AND tenant_scope = ?2",
            params![coordinator_url, tenant_scope],
        )?;
        tx.execute(
            "DELETE FROM local_bs_manifests
             WHERE coordinator_url = ?1 AND tenant_scope = ?2",
            params![coordinator_url, tenant_scope],
        )?;
        tx.execute(
            "DELETE FROM local_bs_results
             WHERE coordinator_url = ?1 AND tenant_scope = ?2",
            params![coordinator_url, tenant_scope],
        )?;
        tx.execute(
            "INSERT INTO local_ac_meta (
                 coordinator_url, tenant_scope, cache_epoch, max_cached_binary_bytes
             ) VALUES (?1, ?2, ?3, 0)
             ON CONFLICT(coordinator_url, tenant_scope) DO UPDATE SET
                 cache_epoch = excluded.cache_epoch,
                 max_cached_binary_bytes = excluded.max_cached_binary_bytes",
            params![coordinator_url, tenant_scope, remote_cache_epoch],
        )?;
        tx.commit()?;
        self.remove_known_scope(coordinator_url, tenant_scope);
        self.update_scope_meta_cache_locked(
            coordinator_url,
            tenant_scope,
            Some(ScopeMeta {
                cache_epoch: remote_cache_epoch.to_string(),
                max_cached_binary_bytes: 0,
            }),
        );
        Ok(true)
    }

    /// Looks up the first matching entry in priority order `(primary_key, secondary_key, bitcode_key)`.
    /// Does NOT mutate LRU on lookup (caller calls `touch_hit` after all 6 gates pass!).
    pub fn get(
        &self,
        coordinator_url: &str,
        tenant_scope: &str,
        primary_key: &str,
        secondary_key: Option<&str>,
        bitcode_key: Option<&str>,
    ) -> anyhow::Result<Option<LocalAcEntry>> {
        if !self.might_contain_any(
            coordinator_url,
            tenant_scope,
            primary_key,
            secondary_key,
            bitcode_key,
        ) {
            return Ok(None);
        }

        let mut candidates = Vec::with_capacity(3);
        candidates.push(primary_key);
        if let Some(sec) = secondary_key
            && !candidates.contains(&sec)
        {
            candidates.push(sec);
        }
        if let Some(bc) = bitcode_key
            && !candidates.contains(&bc)
        {
            candidates.push(bc);
        }

        for key in candidates {
            let row: Option<(Vec<u8>, Vec<u8>)> = {
                let read_conn = self
                    .read_conn
                    .lock()
                    .expect("local action cache read mutex poisoned");
                read_conn
                    .query_row(
                        "SELECT result_proto, inline_blobs_bin
                         FROM local_ac_entries
                         WHERE coordinator_url = ?1 AND tenant_scope = ?2 AND action_key = ?3",
                        params![coordinator_url, tenant_scope, key],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?
            };
            let Some((result_proto, inline_blobs_bin)) = row else {
                continue;
            };

            let decoded = ActionResult::decode(result_proto.as_slice())
                .ok()
                .filter(|r| r.exit_code == 0)
                .and_then(|r| {
                    decode_inline_blobs(&inline_blobs_bin)
                        .ok()
                        .map(|blobs| (r, blobs))
                });

            match decoded {
                Some((result, cached_blobs)) => {
                    return Ok(Some(LocalAcEntry {
                        matched_action_key: key.to_string(),
                        result,
                        cached_blobs,
                    }));
                }
                None => {
                    // Self-heal corrupt or non-zero-exit rows instead of poisoning builds.
                    let inner = self
                        .inner
                        .lock()
                        .expect("local action cache mutex poisoned");
                    if inner
                        .conn
                        .execute(
                            "DELETE FROM local_ac_entries
                             WHERE coordinator_url = ?1 AND tenant_scope = ?2 AND action_key = ?3",
                            params![coordinator_url, tenant_scope, key],
                        )
                        .is_ok()
                    {
                        self.remove_known_key(coordinator_url, tenant_scope, key);
                    }
                }
            }
        }

        Ok(None)
    }

    /// Refreshes `last_accessed_ns` on `local_ac_entries` and (ONLY if `updated_rows > 0`, so
    /// concurrent LRU eviction never trips `FOREIGN KEY constraint failed`) upserts
    /// `(workspace_key, action_key)` membership in `local_ac_workspace_keys` after a confirmed
    /// 0-RTT/1-RTT local AC hit.
    pub fn touch_hit(
        &self,
        coordinator_url: &str,
        tenant_scope: &str,
        workspace_key: &str,
        action_key: &str,
    ) -> anyhow::Result<()> {
        let mut inner = self
            .inner
            .lock()
            .expect("local action cache mutex poisoned");
        let ts = inner.next_ts_ns();
        let tx = inner.conn.transaction()?;
        let updated_rows = tx.execute(
            "UPDATE local_ac_entries
             SET last_accessed_ns = ?1
             WHERE coordinator_url = ?2 AND tenant_scope = ?3 AND action_key = ?4",
            params![ts, coordinator_url, tenant_scope, action_key],
        )?;
        if updated_rows > 0 {
            tx.execute(
                "INSERT INTO local_ac_workspace_keys (
                     coordinator_url, tenant_scope, workspace_key, action_key, last_accessed_ns
                 ) VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(coordinator_url, tenant_scope, workspace_key, action_key) DO UPDATE SET
                     last_accessed_ns = excluded.last_accessed_ns",
                params![coordinator_url, tenant_scope, workspace_key, action_key, ts],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Batched version of `touch_hit`: refreshes `last_accessed_ns` on `local_ac_entries` and
    /// conditionally upserts `local_ac_workspace_keys` for every unique
    /// `(coordinator_url, tenant_scope, workspace_key, action_key)` tuple in a single SQLite transaction.
    pub fn touch_hit_batch(
        &self,
        touches: &[(String, String, String, String)],
    ) -> anyhow::Result<()> {
        if touches.is_empty() {
            return Ok(());
        }
        let mut seen: HashSet<(&str, &str, &str, &str)> = HashSet::with_capacity(touches.len());
        let mut unique: Vec<(&str, &str, &str, &str)> = Vec::with_capacity(touches.len());
        for (coord, scope, ws, ak) in touches {
            let tuple = (coord.as_str(), scope.as_str(), ws.as_str(), ak.as_str());
            if seen.insert(tuple) {
                unique.push(tuple);
            }
        }

        let mut inner = self
            .inner
            .lock()
            .expect("local action cache mutex poisoned");
        let base_ts = inner.next_ts_ns();
        let extra = i64::try_from(unique.len().saturating_sub(1)).unwrap_or(0);
        inner.last_ts_ns = base_ts.saturating_add(extra);

        let tx = inner.conn.transaction()?;
        {
            let mut update_stmt = tx.prepare(
                "UPDATE local_ac_entries
                 SET last_accessed_ns = ?1
                 WHERE coordinator_url = ?2 AND tenant_scope = ?3 AND action_key = ?4",
            )?;
            let mut ws_stmt = tx.prepare(
                "INSERT INTO local_ac_workspace_keys (
                     coordinator_url, tenant_scope, workspace_key, action_key, last_accessed_ns
                 ) VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(coordinator_url, tenant_scope, workspace_key, action_key) DO UPDATE SET
                     last_accessed_ns = excluded.last_accessed_ns",
            )?;
            for (idx, (coord, scope, ws, ak)) in unique.into_iter().enumerate() {
                let ts = base_ts.saturating_add(i64::try_from(idx).unwrap_or(0));
                let updated_rows = update_stmt.execute(params![ts, coord, scope, ak])?;
                if updated_rows > 0 {
                    ws_stmt.execute(params![coord, scope, ws, ak, ts])?;
                }
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Atomically inserts/updates an entry ONLY IF `local_ac_meta.cache_epoch` currently equals
    /// `expected_epoch` AND `max_entries > 0 && max_bytes > 0` (returns `Ok(false)` without writing
    /// if epoch is absent/empty/changed or caps are 0!).
    /// Stores `result` proto, eligible small non-stub non-executable `cached_blobs` (strictly excluding
    /// stub-eligible outputs AND `out.is_executable` outputs, and enforcing
    /// `MAX_LOCAL_AC_INLINE_BLOB_BYTES` / `MAX_LOCAL_AC_ENTRY_INLINE_TOTAL_BYTES`),
    /// upserts `local_ac_workspace_keys` membership (NEVER using `INSERT OR REPLACE` on
    /// `local_ac_entries`, which would trigger `ON DELETE CASCADE` and wipe sibling workspaces!),
    /// replaces `local_ac_output_digests` rows for `(coordinator_url, tenant_scope, action_key)`
    /// (deduplicated by `digest` with `is_remote_referenced = MAX(...)`, where an output is remote-
    /// referenced iff `is_stub_eligible_output(&out.rel_path) || out.is_executable || !cached_blobs.contains_key(&out.digest)`),
    /// then enforces global `(max_entries, max_bytes)` LRU eviction.
    #[allow(clippy::too_many_arguments)]
    pub fn put_if_epoch_matches(
        &self,
        coordinator_url: &str,
        tenant_scope: &str,
        workspace_key: &str,
        expected_epoch: &str,
        action_key: &str,
        result: &ActionResult,
        cached_blobs: &HashMap<String, Vec<u8>>,
    ) -> anyhow::Result<bool> {
        if self.max_entries == 0
            || self.max_bytes == 0
            || expected_epoch.is_empty()
            || result.exit_code != 0
        {
            return Ok(false);
        }

        let excluded_digests: HashSet<&str> = result
            .outputs
            .iter()
            .filter(|out| crate::stub::is_stub_eligible_output(&out.rel_path) || out.is_executable)
            .map(|out| out.digest.as_str())
            .collect();
        let allowed_digests: HashSet<&str> = result
            .outputs
            .iter()
            .filter(|out| {
                !crate::stub::is_stub_eligible_output(&out.rel_path) && !out.is_executable
            })
            .map(|out| out.digest.as_str())
            .filter(|digest| !excluded_digests.contains(digest))
            .collect();

        // Sort deterministically so cumulative-size cutoff is reproducible.
        let mut sorted_candidates: Vec<(&str, &[u8])> = cached_blobs
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_slice()))
            .collect();
        sorted_candidates.sort_unstable_by(|a, b| a.0.cmp(b.0));

        let mut filtered_blobs: BTreeMap<&str, &[u8]> = BTreeMap::new();
        let mut total_inline_bytes: usize = 0;
        for (digest, data) in sorted_candidates {
            if !allowed_digests.contains(digest) {
                continue;
            }
            if data.len() > MAX_LOCAL_AC_INLINE_BLOB_BYTES {
                continue;
            }
            let Some(next_total) = total_inline_bytes.checked_add(data.len()) else {
                continue;
            };
            if next_total > MAX_LOCAL_AC_ENTRY_INLINE_TOTAL_BYTES {
                continue;
            }
            total_inline_bytes = next_total;
            filtered_blobs.insert(digest, data);
        }

        let result_proto = result.encode_to_vec();
        let inline_blobs_bin = encode_inline_blobs(&filtered_blobs)?;
        let entry_bytes =
            i64::try_from(result_proto.len().saturating_add(inline_blobs_bin.len()))
                .unwrap_or(i64::MAX);

        let mut inner = self
            .inner
            .lock()
            .expect("local action cache mutex poisoned");
        let ts = inner.next_ts_ns();
        let tx = inner.conn.transaction()?;

        let current_epoch: Option<String> = tx
            .query_row(
                "SELECT cache_epoch FROM local_ac_meta
                 WHERE coordinator_url = ?1 AND tenant_scope = ?2",
                params![coordinator_url, tenant_scope],
                |r| r.get(0),
            )
            .optional()?;
        if current_epoch.as_deref() != Some(expected_epoch) {
            return Ok(false);
        }

        // Never use INSERT OR REPLACE on local_ac_entries: under FOREIGN KEY ... ON DELETE CASCADE,
        // REPLACE executes DELETE+INSERT and silently wipes sibling workspace rows.
        tx.execute(
            "INSERT INTO local_ac_entries (
                 coordinator_url, tenant_scope, action_key,
                 result_proto, inline_blobs_bin, entry_bytes, last_accessed_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(coordinator_url, tenant_scope, action_key) DO UPDATE SET
                 result_proto = excluded.result_proto,
                 inline_blobs_bin = excluded.inline_blobs_bin,
                 entry_bytes = excluded.entry_bytes,
                 last_accessed_ns = excluded.last_accessed_ns",
            params![
                coordinator_url,
                tenant_scope,
                action_key,
                result_proto,
                inline_blobs_bin,
                entry_bytes,
                ts,
            ],
        )?;

        tx.execute(
            "INSERT INTO local_ac_workspace_keys (
                 coordinator_url, tenant_scope, workspace_key, action_key, last_accessed_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(coordinator_url, tenant_scope, workspace_key, action_key) DO UPDATE SET
                 last_accessed_ns = excluded.last_accessed_ns",
            params![coordinator_url, tenant_scope, workspace_key, action_key, ts],
        )?;

        tx.execute(
            "DELETE FROM local_ac_output_digests
             WHERE coordinator_url = ?1 AND tenant_scope = ?2 AND action_key = ?3",
            params![coordinator_url, tenant_scope, action_key],
        )?;

        if !result.outputs.is_empty() {
            let mut stmt = tx.prepare(
                "INSERT INTO local_ac_output_digests (
                     coordinator_url, tenant_scope, digest, action_key, is_remote_referenced
                 ) VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(coordinator_url, tenant_scope, digest, action_key) DO UPDATE SET
                     is_remote_referenced = MAX(
                         local_ac_output_digests.is_remote_referenced,
                         excluded.is_remote_referenced
                     )",
            )?;
            for out in &result.outputs {
                let is_remote_referenced = i64::from(
                    crate::stub::is_stub_eligible_output(&out.rel_path)
                        || out.is_executable
                        || !filtered_blobs.contains_key(out.digest.as_str()),
                );
                stmt.execute(params![
                    coordinator_url,
                    tenant_scope,
                    out.digest,
                    action_key,
                    is_remote_referenced,
                ])?;
            }
        }

        let evicted = self.evict_lru_in_tx(&tx)?;
        tx.commit()?;
        {
            let mut known = self
                .known_action_keys
                .write()
                .unwrap_or_else(|p| p.into_inner());
            known
                .entry((coordinator_url.to_string(), tenant_scope.to_string()))
                .or_default()
                .insert(action_key.to_string());
            for (c, t, k) in evicted {
                if let std::collections::hash_map::Entry::Occupied(mut entry) = known.entry((c, t))
                {
                    entry.get_mut().remove(&k);
                    if entry.get().is_empty() {
                        entry.remove();
                    }
                }
            }
        }
        Ok(true)
    }

    fn evict_lru_in_tx(
        &self,
        tx: &Transaction<'_>,
    ) -> anyhow::Result<Vec<(String, String, String)>> {
        self.evict_table_lru_in_tx(tx, "local_ac_entries", "action_key")
    }

    fn evict_table_lru_in_tx(
        &self,
        tx: &Transaction<'_>,
        table_name: &'static str,
        key_col: &'static str,
    ) -> anyhow::Result<Vec<(String, String, String)>> {
        let count_sql =
            format!("SELECT COUNT(*), COALESCE(SUM(entry_bytes), 0) FROM {table_name}");
        let victim_sql = format!(
            "SELECT coordinator_url, tenant_scope, {key_col}, entry_bytes
             FROM {table_name}
             ORDER BY last_accessed_ns ASC
             LIMIT 1"
        );
        let delete_sql = format!(
            "DELETE FROM {table_name}
             WHERE coordinator_url = ?1 AND tenant_scope = ?2 AND {key_col} = ?3"
        );

        let (count, total_bytes): (i64, i64) =
            tx.query_row(&count_sql, [], |r| Ok((r.get(0)?, r.get(1)?)))?;
        let mut count_u64 = u64::try_from(count).unwrap_or(0);
        let mut bytes_u64 = u64::try_from(total_bytes).unwrap_or(0);
        let mut evicted = Vec::new();

        loop {
            if count_u64 <= 1 || (count_u64 <= self.max_entries && bytes_u64 <= self.max_bytes) {
                break;
            }

            let victim: Option<(String, String, String, i64)> = tx
                .query_row(&victim_sql, [], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                })
                .optional()?;
            let Some((coord_url, scope, key, victim_bytes)) = victim else {
                break;
            };

            let deleted = tx.execute(&delete_sql, params![coord_url, scope, key])?;
            if deleted == 0 {
                break;
            }

            count_u64 = count_u64.saturating_sub(1);
            bytes_u64 = bytes_u64.saturating_sub(u64::try_from(victim_bytes).unwrap_or(0));
            evicted.push((coord_url, scope, key));
        }

        Ok(evicted)
    }

    /// Returns up to `limit` unique `is_remote_referenced = 1` output digests belonging to
    /// `(coordinator_url, tenant_scope, workspace_key)` ordered deterministically via
    /// `GROUP BY d.digest ORDER BY MAX(w.last_accessed_ns) DESC LIMIT ?4`.
    pub fn recent_remote_digests_for_workspace(
        &self,
        coordinator_url: &str,
        tenant_scope: &str,
        workspace_key: &str,
        limit: usize,
    ) -> anyhow::Result<Vec<String>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let read_conn = self
            .read_conn
            .lock()
            .expect("local action cache read mutex poisoned");
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut stmt = read_conn.prepare(
            "SELECT d.digest
             FROM local_ac_output_digests d
             JOIN local_ac_workspace_keys w
               ON w.coordinator_url = d.coordinator_url
              AND w.tenant_scope = d.tenant_scope
              AND w.action_key = d.action_key
             WHERE d.coordinator_url = ?1
               AND d.tenant_scope = ?2
               AND w.workspace_key = ?3
               AND d.is_remote_referenced = 1
             GROUP BY d.digest
             ORDER BY MAX(w.last_accessed_ns) DESC
             LIMIT ?4",
        )?;
        let rows = stmt.query_map(
            params![coordinator_url, tenant_scope, workspace_key, limit_i64],
            |r| r.get::<_, String>(0),
        )?;
        let mut digests = Vec::new();
        for row in rows {
            digests.push(row?);
        }
        Ok(digests)
    }

    /// Deletes every entry in `(coordinator_url, tenant_scope)` referencing any digest in `digests`
    /// (cascading to `local_ac_workspace_keys` and `local_ac_output_digests`).
    pub fn delete_entries_referencing_digests(
        &self,
        coordinator_url: &str,
        tenant_scope: &str,
        digests: &[String],
    ) -> anyhow::Result<u64> {
        if digests.is_empty() {
            return Ok(0);
        }
        let mut inner = self
            .inner
            .lock()
            .expect("local action cache mutex poisoned");
        let tx = inner.conn.transaction()?;
        let mut total_deleted = 0u64;
        let mut seen = HashSet::with_capacity(digests.len());
        let mut deleted_keys: Vec<String> = Vec::new();
        {
            let mut select_stmt = tx.prepare(
                "SELECT action_key
                 FROM local_ac_output_digests
                 WHERE coordinator_url = ?1
                   AND tenant_scope = ?2
                   AND digest = ?3",
            )?;
            let mut stmt = tx.prepare(
                "DELETE FROM local_ac_entries
                 WHERE coordinator_url = ?1
                   AND tenant_scope = ?2
                   AND action_key IN (
                       SELECT action_key
                       FROM local_ac_output_digests
                       WHERE coordinator_url = ?1
                         AND tenant_scope = ?2
                         AND digest = ?3
                   )",
            )?;
            for digest in digests {
                if !seen.insert(digest.as_str()) {
                    continue;
                }
                let rows = select_stmt.query_map(
                    params![coordinator_url, tenant_scope, digest],
                    |r| r.get::<_, String>(0),
                )?;
                for row in rows {
                    deleted_keys.push(row?);
                }
                let deleted = stmt.execute(params![coordinator_url, tenant_scope, digest])?;
                total_deleted = total_deleted.saturating_add(u64::try_from(deleted).unwrap_or(0));
            }
        }
        tx.commit()?;
        if !deleted_keys.is_empty() {
            let mut known = self
                .known_action_keys
                .write()
                .unwrap_or_else(|p| p.into_inner());
            let scope_key = (coordinator_url.to_string(), tenant_scope.to_string());
            if let Some(keys) = known.get_mut(&scope_key) {
                for k in &deleted_keys {
                    keys.remove(k);
                }
                if keys.is_empty() {
                    known.remove(&scope_key);
                }
            }
        }
        Ok(total_deleted)
    }

    /// Returns stored variant blobs (newest first) for `(coordinator_url, tenant_scope, manifest_key)`,
    /// updating `last_accessed_ns` on hit (self-healing by returning `Ok(vec![])` on corrupt `variants_bin`).
    pub fn get_build_script_manifest(
        &self,
        coordinator_url: &str,
        tenant_scope: &str,
        manifest_key: &str,
    ) -> anyhow::Result<Vec<Vec<u8>>> {
        let row: Option<Vec<u8>> = {
            let read_conn = self
                .read_conn
                .lock()
                .expect("local action cache read mutex poisoned");
            read_conn
                .query_row(
                    "SELECT variants_bin
                     FROM local_bs_manifests
                     WHERE coordinator_url = ?1 AND tenant_scope = ?2 AND manifest_key = ?3",
                    params![coordinator_url, tenant_scope, manifest_key],
                    |r| r.get(0),
                )
                .optional()?
        };
        let Some(variants_bin) = row else {
            return Ok(Vec::new());
        };
        match decode_variants_bin(&variants_bin) {
            Ok(variants) => {
                if !variants.is_empty() {
                    let mut inner = self
                        .inner
                        .lock()
                        .expect("local action cache mutex poisoned");
                    let ts = inner.next_ts_ns();
                    inner.conn.execute(
                        "UPDATE local_bs_manifests
                         SET last_accessed_ns = ?1
                         WHERE coordinator_url = ?2 AND tenant_scope = ?3 AND manifest_key = ?4",
                        params![ts, coordinator_url, tenant_scope, manifest_key],
                    )?;
                }
                Ok(variants)
            }
            Err(_) => {
                let inner = self
                    .inner
                    .lock()
                    .expect("local action cache mutex poisoned");
                let _ = inner.conn.execute(
                    "DELETE FROM local_bs_manifests
                     WHERE coordinator_url = ?1 AND tenant_scope = ?2 AND manifest_key = ?3",
                    params![coordinator_url, tenant_scope, manifest_key],
                );
                Ok(Vec::new())
            }
        }
    }

    fn validate_bs_variant_blob(variant_blob: &[u8]) -> anyhow::Result<()> {
        if variant_blob.is_empty() {
            anyhow::bail!("build-script manifest variant_blob must not be empty");
        }
        if variant_blob.len() > MAX_LOCAL_BS_VARIANT_BYTES {
            anyhow::bail!(
                "build-script manifest variant_blob ({} bytes) exceeds MAX_LOCAL_BS_VARIANT_BYTES ({})",
                variant_blob.len(),
                MAX_LOCAL_BS_VARIANT_BYTES
            );
        }
        Ok(())
    }

    fn merge_build_script_manifest_variant_in_tx(
        &self,
        tx: &Transaction<'_>,
        ts: i64,
        coordinator_url: &str,
        tenant_scope: &str,
        manifest_key: &str,
        variant_blob: Vec<u8>,
    ) -> anyhow::Result<()> {
        let existing_raw: Option<Vec<u8>> = tx
            .query_row(
                "SELECT variants_bin
                 FROM local_bs_manifests
                 WHERE coordinator_url = ?1 AND tenant_scope = ?2 AND manifest_key = ?3",
                params![coordinator_url, tenant_scope, manifest_key],
                |r| r.get(0),
            )
            .optional()?;
        let existing = existing_raw
            .as_deref()
            .and_then(|b| decode_variants_bin(b).ok())
            .unwrap_or_default();

        let mut merged =
            Vec::with_capacity(existing.len().min(MAX_LOCAL_BS_MANIFEST_VARIANTS - 1) + 1);
        let mut encoded_bytes = 4usize.saturating_add(4).saturating_add(variant_blob.len());
        merged.push(variant_blob);
        for old in existing {
            if old == merged[0] {
                continue;
            }
            if merged.len() >= MAX_LOCAL_BS_MANIFEST_VARIANTS {
                break;
            }
            let next_bytes = encoded_bytes.saturating_add(4).saturating_add(old.len());
            if next_bytes > MAX_LOCAL_BS_MANIFEST_ROW_BYTES {
                break;
            }
            encoded_bytes = next_bytes;
            merged.push(old);
        }

        let variants_bin = encode_variants_bin(&merged)?;
        let entry_bytes = i64::try_from(variants_bin.len()).unwrap_or(i64::MAX);
        tx.execute(
            "INSERT INTO local_bs_manifests (
                 coordinator_url, tenant_scope, manifest_key,
                 variants_bin, entry_bytes, last_accessed_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(coordinator_url, tenant_scope, manifest_key) DO UPDATE SET
                 variants_bin = excluded.variants_bin,
                 entry_bytes = excluded.entry_bytes,
                 last_accessed_ns = excluded.last_accessed_ns",
            params![
                coordinator_url,
                tenant_scope,
                manifest_key,
                variants_bin,
                entry_bytes,
                ts,
            ],
        )?;
        let _ = self.evict_table_lru_in_tx(tx, "local_bs_manifests", "manifest_key")?;
        Ok(())
    }

    /// Atomically merges one `variant_blob` (rejecting empty or `> MAX_LOCAL_BS_VARIANT_BYTES`;
    /// no-op returning `Ok(())` when `max_entries == 0 || max_bytes == 0`; dedup exact bytes,
    /// newest at index 0, capped at `MAX_LOCAL_BS_MANIFEST_VARIANTS` and `MAX_LOCAL_BS_MANIFEST_ROW_BYTES`)
    /// inside a single transaction and runs LRU eviction.
    pub fn merge_build_script_manifest_variant(
        &self,
        coordinator_url: &str,
        tenant_scope: &str,
        manifest_key: &str,
        variant_blob: Vec<u8>,
    ) -> anyhow::Result<()> {
        Self::validate_bs_variant_blob(&variant_blob)?;
        if self.max_entries == 0 || self.max_bytes == 0 {
            return Ok(());
        }

        let mut inner = self
            .inner
            .lock()
            .expect("local action cache mutex poisoned");
        let ts = inner.next_ts_ns();
        let tx = inner.conn.transaction()?;
        self.merge_build_script_manifest_variant_in_tx(
            &tx,
            ts,
            coordinator_url,
            tenant_scope,
            manifest_key,
            variant_blob,
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Atomically merges `variant_blob` iff `local_ac_meta.cache_epoch == expected_epoch`
    /// (preventing stale writes racing a concurrent `PurgeTenantCache` epoch rotation).
    /// Validates `variant_blob.len() in 1..=MAX_LOCAL_BS_VARIANT_BYTES` first (returning `Err`
    /// on invalid size), then returns `Ok(false)` if `max_entries == 0 || max_bytes == 0
    /// || expected_epoch.is_empty()` or if `local_ac_meta.cache_epoch != Some(expected_epoch)`.
    pub fn merge_build_script_manifest_variant_if_epoch_matches(
        &self,
        coordinator_url: &str,
        tenant_scope: &str,
        expected_epoch: &str,
        manifest_key: &str,
        variant_blob: Vec<u8>,
    ) -> anyhow::Result<bool> {
        Self::validate_bs_variant_blob(&variant_blob)?;
        if self.max_entries == 0 || self.max_bytes == 0 || expected_epoch.is_empty() {
            return Ok(false);
        }

        let mut inner = self
            .inner
            .lock()
            .expect("local action cache mutex poisoned");
        let ts = inner.next_ts_ns();
        let tx = inner.conn.transaction()?;
        let current_epoch: Option<String> = tx
            .query_row(
                "SELECT cache_epoch FROM local_ac_meta
                 WHERE coordinator_url = ?1 AND tenant_scope = ?2",
                params![coordinator_url, tenant_scope],
                |r| r.get(0),
            )
            .optional()?;
        if current_epoch.as_deref() != Some(expected_epoch) {
            return Ok(false);
        }

        self.merge_build_script_manifest_variant_in_tx(
            &tx,
            ts,
            coordinator_url,
            tenant_scope,
            manifest_key,
            variant_blob,
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Returns stored `result_bin` for `(coordinator_url, tenant_scope, concrete_key)`,
    /// updating `last_accessed_ns` on hit.
    pub fn get_build_script_result(
        &self,
        coordinator_url: &str,
        tenant_scope: &str,
        concrete_key: &str,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        let row: Option<Vec<u8>> = {
            let read_conn = self
                .read_conn
                .lock()
                .expect("local action cache read mutex poisoned");
            read_conn
                .query_row(
                    "SELECT result_bin
                     FROM local_bs_results
                     WHERE coordinator_url = ?1 AND tenant_scope = ?2 AND concrete_key = ?3",
                    params![coordinator_url, tenant_scope, concrete_key],
                    |r| r.get(0),
                )
                .optional()?
        };
        let Some(result_bin) = row else {
            return Ok(None);
        };
        let mut inner = self
            .inner
            .lock()
            .expect("local action cache mutex poisoned");
        let ts = inner.next_ts_ns();
        inner.conn.execute(
            "UPDATE local_bs_results
             SET last_accessed_ns = ?1
             WHERE coordinator_url = ?2 AND tenant_scope = ?3 AND concrete_key = ?4",
            params![ts, coordinator_url, tenant_scope, concrete_key],
        )?;
        Ok(Some(result_bin))
    }

    fn validate_bs_result_bytes(result_bytes: &[u8]) -> anyhow::Result<()> {
        if result_bytes.len() > MAX_LOCAL_BS_RESULT_BYTES {
            anyhow::bail!(
                "build-script result_bytes ({} bytes) exceeds MAX_LOCAL_BS_RESULT_BYTES ({})",
                result_bytes.len(),
                MAX_LOCAL_BS_RESULT_BYTES
            );
        }
        Ok(())
    }

    fn put_build_script_result_in_tx(
        &self,
        tx: &Transaction<'_>,
        ts: i64,
        coordinator_url: &str,
        tenant_scope: &str,
        concrete_key: &str,
        result_bytes: &[u8],
    ) -> anyhow::Result<()> {
        let entry_bytes = i64::try_from(result_bytes.len()).unwrap_or(i64::MAX);
        tx.execute(
            "INSERT INTO local_bs_results (
                 coordinator_url, tenant_scope, concrete_key,
                 result_bin, entry_bytes, last_accessed_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(coordinator_url, tenant_scope, concrete_key) DO UPDATE SET
                 result_bin = excluded.result_bin,
                 entry_bytes = excluded.entry_bytes,
                 last_accessed_ns = excluded.last_accessed_ns",
            params![
                coordinator_url,
                tenant_scope,
                concrete_key,
                result_bytes,
                entry_bytes,
                ts,
            ],
        )?;
        let _ = self.evict_table_lru_in_tx(tx, "local_bs_results", "concrete_key")?;
        Ok(())
    }

    /// Stores `result_bytes` (no-op when `max_entries == 0 || max_bytes == 0`; rejects
    /// `> MAX_LOCAL_BS_RESULT_BYTES`) and runs LRU eviction.
    pub fn put_build_script_result(
        &self,
        coordinator_url: &str,
        tenant_scope: &str,
        concrete_key: &str,
        result_bytes: &[u8],
    ) -> anyhow::Result<()> {
        Self::validate_bs_result_bytes(result_bytes)?;
        if self.max_entries == 0 || self.max_bytes == 0 {
            return Ok(());
        }

        let mut inner = self
            .inner
            .lock()
            .expect("local action cache mutex poisoned");
        let ts = inner.next_ts_ns();
        let tx = inner.conn.transaction()?;
        self.put_build_script_result_in_tx(
            &tx,
            ts,
            coordinator_url,
            tenant_scope,
            concrete_key,
            result_bytes,
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Stores `result_bytes` iff `local_ac_meta.cache_epoch == expected_epoch`.
    /// Validates `result_bytes.len() <= MAX_LOCAL_BS_RESULT_BYTES` first (returning `Err`
    /// on oversize), then returns `Ok(false)` if `max_entries == 0 || max_bytes == 0
    /// || expected_epoch.is_empty()` or if `local_ac_meta.cache_epoch != Some(expected_epoch)`.
    pub fn put_build_script_result_if_epoch_matches(
        &self,
        coordinator_url: &str,
        tenant_scope: &str,
        expected_epoch: &str,
        concrete_key: &str,
        result_bytes: &[u8],
    ) -> anyhow::Result<bool> {
        Self::validate_bs_result_bytes(result_bytes)?;
        if self.max_entries == 0 || self.max_bytes == 0 || expected_epoch.is_empty() {
            return Ok(false);
        }

        let mut inner = self
            .inner
            .lock()
            .expect("local action cache mutex poisoned");
        let ts = inner.next_ts_ns();
        let tx = inner.conn.transaction()?;
        let current_epoch: Option<String> = tx
            .query_row(
                "SELECT cache_epoch FROM local_ac_meta
                 WHERE coordinator_url = ?1 AND tenant_scope = ?2",
                params![coordinator_url, tenant_scope],
                |r| r.get(0),
            )
            .optional()?;
        if current_epoch.as_deref() != Some(expected_epoch) {
            return Ok(false);
        }

        self.put_build_script_result_in_tx(
            &tx,
            ts,
            coordinator_url,
            tenant_scope,
            concrete_key,
            result_bytes,
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Deletes a stale `local_bs_results` row (used when CAS blob is evicted/missing).
    pub fn delete_build_script_result(
        &self,
        coordinator_url: &str,
        tenant_scope: &str,
        concrete_key: &str,
    ) -> anyhow::Result<()> {
        let inner = self
            .inner
            .lock()
            .expect("local action cache mutex poisoned");
        inner.conn.execute(
            "DELETE FROM local_bs_results
             WHERE coordinator_url = ?1 AND tenant_scope = ?2 AND concrete_key = ?3",
            params![coordinator_url, tenant_scope, concrete_key],
        )?;
        Ok(())
    }

    fn evict_bs_hints_in_tx(tx: &Transaction<'_>) -> anyhow::Result<()> {
        let count: i64 =
            tx.query_row("SELECT COUNT(*) FROM local_bs_hints", [], |r| r.get(0))?;
        let mut count_u64 = u64::try_from(count).unwrap_or(0);
        while count_u64 > crate::client::build_script_hints::MAX_LOCAL_BS_HINTS_ROWS {
            let victim: Option<String> = tx
                .query_row(
                    "SELECT hint_key FROM local_bs_hints
                     ORDER BY last_accessed_ns ASC
                     LIMIT 1",
                    [],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(hint_key) = victim else {
                break;
            };
            let deleted = tx.execute(
                "DELETE FROM local_bs_hints WHERE hint_key = ?1",
                params![hint_key],
            )?;
            if deleted == 0 {
                break;
            }
            count_u64 = count_u64.saturating_sub(1);
        }
        Ok(())
    }

    /// Returns a stored `BuildScriptHintRecord` for `hint_key`, updating `last_accessed_ns`
    /// on hit and self-healing (deleting the row) if `hint_json` is corrupt.
    pub fn get_build_script_hint(
        &self,
        hint_key: &str,
    ) -> anyhow::Result<Option<crate::client::build_script_hints::BuildScriptHintRecord>> {
        if self.max_entries == 0 || self.max_bytes == 0 {
            return Ok(None);
        }
        let mut inner = self
            .inner
            .lock()
            .expect("local action cache mutex poisoned");
        let row: Option<Vec<u8>> = inner
            .conn
            .query_row(
                "SELECT hint_json FROM local_bs_hints WHERE hint_key = ?1",
                params![hint_key],
                |r| r.get(0),
            )
            .optional()?;
        let Some(hint_json) = row else {
            return Ok(None);
        };
        match serde_json::from_slice::<crate::client::build_script_hints::BuildScriptHintRecord>(
            &hint_json,
        ) {
            Ok(record) => {
                let ts = inner.next_ts_ns();
                inner.conn.execute(
                    "UPDATE local_bs_hints SET last_accessed_ns = ?1 WHERE hint_key = ?2",
                    params![ts, hint_key],
                )?;
                Ok(Some(record))
            }
            Err(_) => {
                let _ = inner.conn.execute(
                    "DELETE FROM local_bs_hints WHERE hint_key = ?1",
                    params![hint_key],
                );
                Ok(None)
            }
        }
    }

    /// Upserts `hint` under `hint_key`, preserving `poisoned = true` if an existing valid
    /// record is already poisoned, and enforces the `MAX_LOCAL_BS_HINTS_ROWS` cap.
    pub fn put_build_script_hint(
        &self,
        hint_key: &str,
        hint: &crate::client::build_script_hints::BuildScriptHintRecord,
    ) -> anyhow::Result<()> {
        if self.max_entries == 0 || self.max_bytes == 0 {
            return Ok(());
        }
        let initial_json = serde_json::to_vec(hint)?;
        if initial_json.len() > crate::client::build_script_hints::MAX_LOCAL_BS_HINT_BYTES {
            anyhow::bail!(
                "build-script hint_json ({} bytes) exceeds MAX_LOCAL_BS_HINT_BYTES ({})",
                initial_json.len(),
                crate::client::build_script_hints::MAX_LOCAL_BS_HINT_BYTES
            );
        }

        let mut inner = self
            .inner
            .lock()
            .expect("local action cache mutex poisoned");
        let ts = inner.next_ts_ns();
        let tx = inner.conn.transaction()?;

        let existing_raw: Option<Vec<u8>> = tx
            .query_row(
                "SELECT hint_json FROM local_bs_hints WHERE hint_key = ?1",
                params![hint_key],
                |r| r.get(0),
            )
            .optional()?;
        let existing_poisoned = existing_raw
            .as_deref()
            .and_then(|bytes| {
                serde_json::from_slice::<crate::client::build_script_hints::BuildScriptHintRecord>(
                    bytes,
                )
                .ok()
            })
            .is_some_and(|rec| rec.poisoned);

        let hint_json = if existing_poisoned && !hint.poisoned {
            let mut updated = hint.clone();
            updated.poisoned = true;
            let bytes = serde_json::to_vec(&updated)?;
            if bytes.len() > crate::client::build_script_hints::MAX_LOCAL_BS_HINT_BYTES {
                anyhow::bail!(
                    "build-script hint_json ({} bytes) exceeds MAX_LOCAL_BS_HINT_BYTES ({})",
                    bytes.len(),
                    crate::client::build_script_hints::MAX_LOCAL_BS_HINT_BYTES
                );
            }
            bytes
        } else {
            initial_json
        };
        let entry_bytes = i64::try_from(hint_json.len()).unwrap_or(i64::MAX);

        tx.execute(
            "INSERT INTO local_bs_hints (hint_key, hint_json, entry_bytes, last_accessed_ns)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(hint_key) DO UPDATE SET
                 hint_json = excluded.hint_json,
                 entry_bytes = excluded.entry_bytes,
                 last_accessed_ns = excluded.last_accessed_ns",
            params![hint_key, hint_json, entry_bytes, ts],
        )?;
        Self::evict_bs_hints_in_tx(&tx)?;
        tx.commit()?;
        Ok(())
    }

    /// Marks `hint_key` as poisoned (updating an existing valid row or inserting a minimal
    /// poisoned tombstone if missing or corrupt).
    pub fn poison_build_script_hint(&self, hint_key: &str) -> anyhow::Result<()> {
        if self.max_entries == 0 || self.max_bytes == 0 {
            return Ok(());
        }
        let mut inner = self
            .inner
            .lock()
            .expect("local action cache mutex poisoned");
        let ts = inner.next_ts_ns();
        let tx = inner.conn.transaction()?;

        let existing_raw: Option<Vec<u8>> = tx
            .query_row(
                "SELECT hint_json FROM local_bs_hints WHERE hint_key = ?1",
                params![hint_key],
                |r| r.get(0),
            )
            .optional()?;
        let record = match existing_raw.as_deref().and_then(|bytes| {
            serde_json::from_slice::<crate::client::build_script_hints::BuildScriptHintRecord>(
                bytes,
            )
            .ok()
        }) {
            Some(mut rec) => {
                rec.poisoned = true;
                rec
            }
            None => crate::client::build_script_hints::BuildScriptHintRecord {
                canonical_directives: Vec::new(),
                observed_duration_ms: 0,
                has_rs_files_in_out_dir: true,
                poisoned: true,
            },
        };

        let hint_json = serde_json::to_vec(&record)?;
        let entry_bytes = i64::try_from(hint_json.len()).unwrap_or(i64::MAX);
        tx.execute(
            "INSERT INTO local_bs_hints (hint_key, hint_json, entry_bytes, last_accessed_ns)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(hint_key) DO UPDATE SET
                 hint_json = excluded.hint_json,
                 entry_bytes = excluded.entry_bytes,
                 last_accessed_ns = excluded.last_accessed_ns",
            params![hint_key, hint_json, entry_bytes, ts],
        )?;
        Self::evict_bs_hints_in_tx(&tx)?;
        tx.commit()?;
        Ok(())
    }
}

/// Pure helper: returns the deduplicated list of output digests in `result` that MUST be present in
/// `session_pinned_digests` for Gate 6:
/// every output where `crate::stub::is_stub_eligible_output(&out.rel_path) || out.is_executable || !cached_blobs.contains_key(&out.digest)`.
/// (Identical for both `thin_target = true` and `thin_target = false`, because `cached_blobs` NEVER
/// contains stub-eligible or executable outputs.)
pub fn required_remote_digests_for_entry(
    result: &ActionResult,
    cached_blobs: &HashMap<String, Vec<u8>>,
) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out_digests = Vec::new();
    for out in &result.outputs {
        if (crate::stub::is_stub_eligible_output(&out.rel_path)
            || out.is_executable
            || !cached_blobs.contains_key(&out.digest))
            && seen.insert(out.digest.as_str())
        {
            out_digests.push(out.digest.clone());
        }
    }
    out_digests
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::OutputFile;

    fn hex_digest(data: &[u8]) -> String {
        blake3::hash(data).to_hex().to_string()
    }

    fn make_output(rel_path: &str, data: &[u8], is_executable: bool) -> (OutputFile, String) {
        let digest = hex_digest(data);
        let out = OutputFile {
            rel_path: rel_path.to_string(),
            digest: digest.clone(),
            size_bytes: data.len() as u64,
            is_executable,
        };
        (out, digest)
    }

    fn make_action_result(exit_code: i32, outputs: Vec<OutputFile>) -> ActionResult {
        ActionResult {
            exit_code,
            stdout: b"ok".to_vec(),
            stderr: Vec::new(),
            outputs,
            linked_glibc: None,
            orig_compile_ms: 42,
            orig_worker_speed_score: 1.0,
            embeds_canonical_src_path: false,
            embeds_canonical_out_path: false,
        }
    }

    #[test]
    fn open_creates_missing_parent_dirs_and_epoch_guard_blocks_mismatched_writes() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("nested").join("dir").join("local_ac.db");
        assert!(!db_path.parent().unwrap().exists());

        let cache = LocalActionCache::open(&db_path, 100, 1024 * 1024).unwrap();
        assert!(db_path.exists());

        let coord = "http://coord.example:50051";
        let scope = "legacy";
        let ws = "git:/repo";

        assert_eq!(cache.get_scope_meta(coord, scope).unwrap(), None);

        let (dep_out, dep_digest) = make_output("libfoo.d", b"libfoo.rlib: src/lib.rs\n", false);
        let mut blobs = HashMap::new();
        blobs.insert(dep_digest, b"libfoo.rlib: src/lib.rs\n".to_vec());
        let ok_res = make_action_result(0, vec![dep_out]);

        // Meta missing -> put_if_epoch_matches returns Ok(false).
        assert!(
            !cache
                .put_if_epoch_matches(coord, scope, ws, "epoch-1", "k1", &ok_res, &blobs)
                .unwrap()
        );
        assert!(cache.get(coord, scope, "k1", None, None).unwrap().is_none());

        // Empty epoch rejected by set_scope_meta & purge_scope_and_set_meta.
        assert!(cache.set_scope_meta(coord, scope, "", 1024).is_err());
        assert!(
            cache
                .purge_scope_and_set_meta(coord, scope, "", 1024)
                .is_err()
        );

        // Set epoch-1.
        cache.set_scope_meta(coord, scope, "epoch-1", 4096).unwrap();
        assert_eq!(
            cache.get_scope_meta(coord, scope).unwrap(),
            Some(ScopeMeta {
                cache_epoch: "epoch-1".to_string(),
                max_cached_binary_bytes: 4096,
            })
        );

        // Empty expected_epoch, mismatched epoch, and non-zero exit_code all return Ok(false).
        assert!(
            !cache
                .put_if_epoch_matches(coord, scope, ws, "", "k1", &ok_res, &blobs)
                .unwrap()
        );
        assert!(
            !cache
                .put_if_epoch_matches(coord, scope, ws, "epoch-wrong", "k1", &ok_res, &blobs)
                .unwrap()
        );
        let fail_res = make_action_result(1, vec![]);
        assert!(
            !cache
                .put_if_epoch_matches(coord, scope, ws, "epoch-1", "k1", &fail_res, &blobs)
                .unwrap()
        );

        // Matching epoch succeeds.
        assert!(
            cache
                .put_if_epoch_matches(coord, scope, ws, "epoch-1", "k1", &ok_res, &blobs)
                .unwrap()
        );
        assert!(cache.get(coord, scope, "k1", None, None).unwrap().is_some());

        // Zero max_entries or max_bytes refuses writes cleanly.
        let zero_entries = LocalActionCache::open(&db_path, 0, 1024 * 1024).unwrap();
        assert!(
            !zero_entries
                .put_if_epoch_matches(coord, scope, ws, "epoch-1", "k2", &ok_res, &blobs)
                .unwrap()
        );
        let zero_bytes = LocalActionCache::open(&db_path, 100, 0).unwrap();
        assert!(
            !zero_bytes
                .put_if_epoch_matches(coord, scope, ws, "epoch-1", "k2", &ok_res, &blobs)
                .unwrap()
        );
        assert!(cache.get(coord, scope, "k2", None, None).unwrap().is_none());

        // Other scope remains untouched across purge_unepoched_entries & purge_scope_and_set_meta.
        let other_scope = "tenant-b";
        cache
            .set_scope_meta(coord, other_scope, "epoch-b", 8192)
            .unwrap();
        assert!(
            cache
                .put_if_epoch_matches(coord, other_scope, ws, "epoch-b", "kb", &ok_res, &blobs)
                .unwrap()
        );

        // Valid epoch on `scope` -> purge_unepoched_entries removes 0 rows.
        assert_eq!(cache.purge_unepoched_entries(coord, scope).unwrap(), 0);
        assert!(cache.get(coord, scope, "k1", None, None).unwrap().is_some());

        // Simulate empty epoch in local_ac_meta for `scope` -> purge_unepoched_entries removes only `scope`.
        {
            let inner = cache.inner.lock().unwrap();
            inner
                .conn
                .execute(
                    "UPDATE local_ac_meta SET cache_epoch = ''
                     WHERE coordinator_url = ?1 AND tenant_scope = ?2",
                    params![coord, scope],
                )
                .unwrap();
        }
        assert_eq!(cache.purge_unepoched_entries(coord, scope).unwrap(), 1);
        assert!(cache.get(coord, scope, "k1", None, None).unwrap().is_none());
        assert!(
            cache
                .get(coord, other_scope, "kb", None, None)
                .unwrap()
                .is_some()
        );

        // Also test missing meta row (no row at all in local_ac_meta).
        cache.set_scope_meta(coord, scope, "epoch-1", 4096).unwrap();
        assert!(
            cache
                .put_if_epoch_matches(coord, scope, ws, "epoch-1", "k1", &ok_res, &blobs)
                .unwrap()
        );
        {
            let inner = cache.inner.lock().unwrap();
            inner
                .conn
                .execute(
                    "DELETE FROM local_ac_meta
                     WHERE coordinator_url = ?1 AND tenant_scope = ?2",
                    params![coord, scope],
                )
                .unwrap();
        }
        assert_eq!(cache.purge_unepoched_entries(coord, scope).unwrap(), 1);
        assert!(cache.get(coord, scope, "k1", None, None).unwrap().is_none());
        assert!(
            cache
                .get(coord, other_scope, "kb", None, None)
                .unwrap()
                .is_some()
        );

        // Restore `scope` and verify purge_scope_and_set_meta atomically wipes only `scope`.
        cache.set_scope_meta(coord, scope, "epoch-1", 4096).unwrap();
        assert!(
            cache
                .put_if_epoch_matches(coord, scope, ws, "epoch-1", "k1", &ok_res, &blobs)
                .unwrap()
        );
        let wiped = cache
            .purge_scope_and_set_meta(coord, scope, "epoch-2", 16384)
            .unwrap();
        assert_eq!(wiped, 1);
        assert_eq!(
            cache.get_scope_meta(coord, scope).unwrap(),
            Some(ScopeMeta {
                cache_epoch: "epoch-2".to_string(),
                max_cached_binary_bytes: 16384,
            })
        );
        assert!(cache.get(coord, scope, "k1", None, None).unwrap().is_none());
        assert!(
            cache
                .get(coord, other_scope, "kb", None, None)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn lookup_priority_tenant_isolation_and_blob_exclusions() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("local_ac.db");
        let cache = LocalActionCache::open(&db_path, 100, 10 * 1024 * 1024).unwrap();

        let coord_a = "http://coord-a:50051";
        let coord_b = "http://coord-b:50051";
        let tenant_1 = "aaaa";
        let tenant_2 = "bbbb";
        let ws = "git:/repo";

        cache.set_scope_meta(coord_a, tenant_1, "e1", 0).unwrap();
        cache.set_scope_meta(coord_a, tenant_2, "e2", 0).unwrap();
        cache.set_scope_meta(coord_b, tenant_1, "e3", 0).unwrap();

        let r_pri = make_action_result(0, vec![]);
        let r_sec = make_action_result(0, vec![]);
        let r_bc = make_action_result(0, vec![]);
        let empty = HashMap::new();

        // Priority order: primary > secondary > bitcode.
        assert!(
            cache
                .put_if_epoch_matches(coord_a, tenant_1, ws, "e1", "k-bc", &r_bc, &empty)
                .unwrap()
        );
        let hit = cache
            .get(coord_a, tenant_1, "k-pri", Some("k-sec"), Some("k-bc"))
            .unwrap()
            .unwrap();
        assert_eq!(hit.matched_action_key, "k-bc");

        assert!(
            cache
                .put_if_epoch_matches(coord_a, tenant_1, ws, "e1", "k-sec", &r_sec, &empty)
                .unwrap()
        );
        let hit = cache
            .get(coord_a, tenant_1, "k-pri", Some("k-sec"), Some("k-bc"))
            .unwrap()
            .unwrap();
        assert_eq!(hit.matched_action_key, "k-sec");

        assert!(
            cache
                .put_if_epoch_matches(coord_a, tenant_1, ws, "e1", "k-pri", &r_pri, &empty)
                .unwrap()
        );
        let hit = cache
            .get(coord_a, tenant_1, "k-pri", Some("k-sec"), Some("k-bc"))
            .unwrap()
            .unwrap();
        assert_eq!(hit.matched_action_key, "k-pri");

        // Tenant & coordinator isolation.
        assert!(
            cache
                .get(coord_a, tenant_2, "k-pri", Some("k-sec"), Some("k-bc"))
                .unwrap()
                .is_none()
        );
        assert!(
            cache
                .get(coord_b, tenant_1, "k-pri", Some("k-sec"), Some("k-bc"))
                .unwrap()
                .is_none()
        );

        // Corrupt inline_blobs_bin auto-deletes corrupt row and falls through to secondary.
        {
            let inner = cache.inner.lock().unwrap();
            inner
                .conn
                .execute(
                    "UPDATE local_ac_entries SET inline_blobs_bin = X'01000000deadbeef'
                     WHERE coordinator_url = ?1 AND tenant_scope = ?2 AND action_key = 'k-pri'",
                    params![coord_a, tenant_1],
                )
                .unwrap();
        }
        let hit = cache
            .get(coord_a, tenant_1, "k-pri", Some("k-sec"), Some("k-bc"))
            .unwrap()
            .unwrap();
        assert_eq!(hit.matched_action_key, "k-sec");
        assert!(
            cache
                .get(coord_a, tenant_1, "k-pri", None, None)
                .unwrap()
                .is_none()
        );

        // Also verify BLAKE3 tampering inside inline_blobs_bin fails decode & auto-deletes row.
        let dep_data = b"foo.rlib: src/lib.rs\n";
        let (dep_out, dep_digest) = make_output("foo.d", dep_data, false);
        let mut blobs = HashMap::new();
        blobs.insert(dep_digest.clone(), dep_data.to_vec());
        let res_dep = make_action_result(0, vec![dep_out]);
        assert!(
            cache
                .put_if_epoch_matches(coord_a, tenant_1, ws, "e1", "k-tamper", &res_dep, &blobs)
                .unwrap()
        );
        {
            let inner = cache.inner.lock().unwrap();
            let mut bin: Vec<u8> = inner
                .conn
                .query_row(
                    "SELECT inline_blobs_bin FROM local_ac_entries
                     WHERE coordinator_url = ?1 AND tenant_scope = ?2 AND action_key = 'k-tamper'",
                    params![coord_a, tenant_1],
                    |r| r.get(0),
                )
                .unwrap();
            let last = bin.len() - 1;
            bin[last] ^= 0xFF;
            inner
                .conn
                .execute(
                    "UPDATE local_ac_entries SET inline_blobs_bin = ?3
                     WHERE coordinator_url = ?1 AND tenant_scope = ?2 AND action_key = 'k-tamper'",
                    params![coord_a, tenant_1, bin],
                )
                .unwrap();
        }
        assert!(
            cache
                .get(coord_a, tenant_1, "k-tamper", None, None)
                .unwrap()
                .is_none()
        );

        // Blob exclusions: .rlib, .rmeta, .so, .dylib, *.rcgu.o, AND small is_executable == true
        // must NEVER be persisted in cached_blobs, and MUST be marked is_remote_referenced = 1.
        let rlib_bytes = b"small rlib";
        let rmeta_bytes = b"small rmeta";
        let so_bytes = b"small so";
        let dylib_bytes = b"small dylib";
        let rcgu_bytes = b"small rcgu";
        let exec_bytes = b"\x7fELFsmall-bin";
        let d_bytes = b"crate.rlib: src/lib.rs\n";

        let (rlib_out, rlib_digest) = make_output("libcrate.rlib", rlib_bytes, false);
        let (rmeta_out, rmeta_digest) = make_output("libcrate.rmeta", rmeta_bytes, false);
        let (so_out, so_digest) = make_output("libcrate.so", so_bytes, false);
        let (dylib_out, dylib_digest) = make_output("libcrate.dylib", dylib_bytes, false);
        let (rcgu_out, rcgu_digest) = make_output("crate.1234.rcgu.o", rcgu_bytes, false);
        let (exec_out, exec_digest) = make_output("my_bin", exec_bytes, true);
        let (d_out, d_digest) = make_output("crate.d", d_bytes, false);

        let mut mixed_blobs = HashMap::new();
        mixed_blobs.insert(rlib_digest.clone(), rlib_bytes.to_vec());
        mixed_blobs.insert(rmeta_digest.clone(), rmeta_bytes.to_vec());
        mixed_blobs.insert(so_digest.clone(), so_bytes.to_vec());
        mixed_blobs.insert(dylib_digest.clone(), dylib_bytes.to_vec());
        mixed_blobs.insert(rcgu_digest.clone(), rcgu_bytes.to_vec());
        mixed_blobs.insert(exec_digest.clone(), exec_bytes.to_vec());
        mixed_blobs.insert(d_digest.clone(), d_bytes.to_vec());

        let mixed_res = make_action_result(
            0,
            vec![
                rlib_out,
                rmeta_out,
                so_out,
                dylib_out,
                rcgu_out,
                exec_out,
                d_out,
            ],
        );
        assert!(
            cache
                .put_if_epoch_matches(
                    coord_a,
                    tenant_1,
                    ws,
                    "e1",
                    "k-mixed",
                    &mixed_res,
                    &mixed_blobs
                )
                .unwrap()
        );

        let loaded = cache
            .get(coord_a, tenant_1, "k-mixed", None, None)
            .unwrap()
            .unwrap();
        assert_eq!(loaded.cached_blobs.len(), 1);
        assert_eq!(
            loaded.cached_blobs.get(&d_digest).map(Vec::as_slice),
            Some(d_bytes.as_slice())
        );
        assert!(!loaded.cached_blobs.contains_key(&rlib_digest));
        assert!(!loaded.cached_blobs.contains_key(&rmeta_digest));
        assert!(!loaded.cached_blobs.contains_key(&so_digest));
        assert!(!loaded.cached_blobs.contains_key(&dylib_digest));
        assert!(!loaded.cached_blobs.contains_key(&rcgu_digest));
        assert!(!loaded.cached_blobs.contains_key(&exec_digest));

        let req_remote = required_remote_digests_for_entry(&loaded.result, &loaded.cached_blobs);
        assert_eq!(
            req_remote,
            vec![
                rlib_digest,
                rmeta_digest,
                so_digest,
                dylib_digest,
                rcgu_digest,
                exec_digest,
            ]
        );

        // Cumulative MAX_LOCAL_AC_ENTRY_INLINE_TOTAL_BYTES cap (5 x 256 KiB -> 4 kept, 1 remote).
        let mut cap_outputs = Vec::new();
        let mut cap_blobs = HashMap::new();
        for i in 0u8..5 {
            let data = vec![i + 1; MAX_LOCAL_AC_INLINE_BLOB_BYTES];
            let (out, dig) = make_output(&format!("part_{i}.d"), &data, false);
            cap_outputs.push(out);
            cap_blobs.insert(dig, data);
        }
        let cap_res = make_action_result(0, cap_outputs);
        assert!(
            cache
                .put_if_epoch_matches(coord_a, tenant_1, ws, "e1", "k-cap", &cap_res, &cap_blobs)
                .unwrap()
        );
        let cap_loaded = cache
            .get(coord_a, tenant_1, "k-cap", None, None)
            .unwrap()
            .unwrap();
        assert_eq!(cap_loaded.cached_blobs.len(), 4);
        assert_eq!(
            required_remote_digests_for_entry(&cap_loaded.result, &cap_loaded.cached_blobs).len(),
            1
        );
    }

    #[test]
    fn many_to_many_workspace_membership_and_recent_remote_digests_limit() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("local_ac.db");
        let cache = LocalActionCache::open(&db_path, 100, 10 * 1024 * 1024).unwrap();

        let coord = "http://coord:50051";
        let scope = "legacy";
        let ws_a = "git:/worktrees/repo-a";
        let ws_b = "git:/worktrees/repo-b";
        cache.set_scope_meta(coord, scope, "ep1", 0).unwrap();

        let rlib_a = b"shared rlib bytes";
        let exec_a = b"shared tiny exec";
        let d_a = b"shared.d";
        let big_d = vec![b'x'; MAX_LOCAL_AC_INLINE_BLOB_BYTES + 1];

        let (out_rlib, dig_rlib) = make_output("libshared.rlib", rlib_a, false);
        let (out_exec, dig_exec) = make_output("shared_tool", exec_a, true);
        let (out_d, dig_d) = make_output("shared.d", d_a, false);
        let (out_big_d, dig_big_d) = make_output("big.d", &big_d, false);

        // Two outputs sharing the same 0-byte digest (one .d, one executable) must not fail UNIQUE
        // and must mark is_remote_referenced = 1 and exclude from cached_blobs.
        let empty_bytes = b"";
        let (out_zero_1, dig_zero) = make_output("zero1.d", empty_bytes, false);
        let (out_zero_2, _) = make_output("zero2_exec", empty_bytes, true);

        let mut blobs = HashMap::new();
        blobs.insert(dig_rlib.clone(), rlib_a.to_vec());
        blobs.insert(dig_exec.clone(), exec_a.to_vec());
        blobs.insert(dig_d.clone(), d_a.to_vec());
        blobs.insert(dig_big_d.clone(), big_d);
        blobs.insert(dig_zero.clone(), empty_bytes.to_vec());

        let shared_res = make_action_result(
            0,
            vec![
                out_rlib, out_exec, out_d, out_big_d, out_zero_1, out_zero_2,
            ],
        );

        // Repo A writes shared action key.
        assert!(
            cache
                .put_if_epoch_matches(coord, scope, ws_a, "ep1", "k-shared", &shared_res, &blobs)
                .unwrap()
        );
        // Repo B updates the same action key via put_if_epoch_matches -> must NOT wipe Repo A's row!
        assert!(
            cache
                .put_if_epoch_matches(coord, scope, ws_b, "ep1", "k-shared", &shared_res, &blobs)
                .unwrap()
        );

        let loaded = cache
            .get(coord, scope, "k-shared", None, None)
            .unwrap()
            .unwrap();
        assert_eq!(loaded.cached_blobs.len(), 1);
        assert!(loaded.cached_blobs.contains_key(&dig_d));
        assert!(!loaded.cached_blobs.contains_key(&dig_zero));
        assert!(!loaded.cached_blobs.contains_key(&dig_big_d));

        // Both Repo A and Repo B see all 4 remote-referenced digests (and NOT dig_d).
        let remote_a = cache
            .recent_remote_digests_for_workspace(coord, scope, ws_a, 10)
            .unwrap();
        let remote_b = cache
            .recent_remote_digests_for_workspace(coord, scope, ws_b, 10)
            .unwrap();
        let expected_set: HashSet<String> = [
            dig_rlib.clone(),
            dig_exec.clone(),
            dig_big_d.clone(),
            dig_zero.clone(),
        ]
        .into_iter()
        .collect();
        assert_eq!(
            remote_a.iter().cloned().collect::<HashSet<_>>(),
            expected_set
        );
        assert_eq!(
            remote_b.iter().cloned().collect::<HashSet<_>>(),
            expected_set
        );
        assert!(!remote_a.contains(&dig_d));

        // Add a newer entry ONLY in Repo A, then touch_hit k-shared in Repo A to verify ordering + limit.
        let (newer_out, dig_newer) = make_output("libnewer.rlib", b"newer-rlib", false);
        let newer_res = make_action_result(0, vec![newer_out]);
        assert!(
            cache
                .put_if_epoch_matches(
                    coord,
                    scope,
                    ws_a,
                    "ep1",
                    "k-newer",
                    &newer_res,
                    &HashMap::new()
                )
                .unwrap()
        );
        let top1 = cache
            .recent_remote_digests_for_workspace(coord, scope, ws_a, 1)
            .unwrap();
        assert_eq!(top1, vec![dig_newer.clone()]);

        // Touch k-shared on Repo A -> k-shared digests move ahead of k-newer.
        cache.touch_hit(coord, scope, ws_a, "k-shared").unwrap();
        let ordered = cache
            .recent_remote_digests_for_workspace(coord, scope, ws_a, 5)
            .unwrap();
        assert_eq!(ordered.len(), 5);
        assert_eq!(ordered.last().unwrap(), &dig_newer);

        // touch_hit on a missing/evicted action_key must succeed without FK failure.
        cache.touch_hit(coord, scope, ws_a, "k-evicted").unwrap();
    }

    #[test]
    fn lru_eviction_and_delete_entries_referencing_digests() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("local_ac.db");

        // 1. max_entries = 2 eviction + cascade check.
        let cache = LocalActionCache::open(&db_path, 2, 10 * 1024 * 1024).unwrap();
        let coord = "http://coord:50051";
        let scope = "legacy";
        let ws = "git:/repo";
        cache.set_scope_meta(coord, scope, "ep1", 0).unwrap();

        let (o1, d1) = make_output("lib1.rlib", b"rlib1", false);
        let (o2, d2) = make_output("lib2.rlib", b"rlib2", false);
        let (o3, d3) = make_output("lib3.rlib", b"rlib3", false);
        let empty = HashMap::new();

        assert!(
            cache
                .put_if_epoch_matches(
                    coord,
                    scope,
                    ws,
                    "ep1",
                    "k1",
                    &make_action_result(0, vec![o1.clone()]),
                    &empty
                )
                .unwrap()
        );
        assert!(
            cache
                .put_if_epoch_matches(
                    coord,
                    scope,
                    ws,
                    "ep1",
                    "k2",
                    &make_action_result(0, vec![o2.clone()]),
                    &empty
                )
                .unwrap()
        );
        // Touch k1 so k2 becomes LRU.
        cache.touch_hit(coord, scope, ws, "k1").unwrap();
        // Insert k3 -> evicts k2.
        assert!(
            cache
                .put_if_epoch_matches(
                    coord,
                    scope,
                    ws,
                    "ep1",
                    "k3",
                    &make_action_result(0, vec![o3.clone()]),
                    &empty
                )
                .unwrap()
        );

        assert!(cache.get(coord, scope, "k1", None, None).unwrap().is_some());
        assert!(cache.get(coord, scope, "k2", None, None).unwrap().is_none());
        assert!(cache.get(coord, scope, "k3", None, None).unwrap().is_some());

        let rem = cache
            .recent_remote_digests_for_workspace(coord, scope, ws, 10)
            .unwrap();
        assert_eq!(
            rem.iter().cloned().collect::<HashSet<_>>(),
            [d1.clone(), d3.clone()].into_iter().collect()
        );
        assert!(!rem.contains(&d2));

        // 2. max_bytes eviction.
        let byte_db = dir.path().join("local_ac_bytes.db");
        let small_blob_a = vec![b'a'; 128];
        let small_blob_b = vec![b'b'; 128];
        let (bd_a, dig_a) = make_output("a.d", &small_blob_a, false);
        let (bd_b, dig_b) = make_output("b.d", &small_blob_b, false);
        let mut blobs_a = HashMap::new();
        blobs_a.insert(dig_a, small_blob_a);
        let mut blobs_b = HashMap::new();
        blobs_b.insert(dig_b, small_blob_b);
        let res_a = make_action_result(0, vec![bd_a]);
        let res_b = make_action_result(0, vec![bd_b]);
        let single_entry_bytes =
            (res_a.encode_to_vec().len() + 4 + 4 + 64 + 4 + 128) as u64;

        let byte_cache =
            LocalActionCache::open(&byte_db, 100, single_entry_bytes + 16).unwrap();
        byte_cache.set_scope_meta(coord, scope, "ep1", 0).unwrap();
        assert!(
            byte_cache
                .put_if_epoch_matches(coord, scope, ws, "ep1", "ka", &res_a, &blobs_a)
                .unwrap()
        );
        assert!(
            byte_cache
                .put_if_epoch_matches(coord, scope, ws, "ep1", "kb", &res_b, &blobs_b)
                .unwrap()
        );
        assert!(
            byte_cache
                .get(coord, scope, "ka", None, None)
                .unwrap()
                .is_none()
        );
        assert!(
            byte_cache
                .get(coord, scope, "kb", None, None)
                .unwrap()
                .is_some()
        );

        // 3. delete_entries_referencing_digests removes only entries referencing matching digests.
        let del_db = dir.path().join("local_ac_del.db");
        let del_cache = LocalActionCache::open(&del_db, 100, 10 * 1024 * 1024).unwrap();
        del_cache.set_scope_meta(coord, scope, "ep1", 0).unwrap();

        let (x1, dx1) = make_output("libx1.rlib", b"x1", false);
        let (x2, dx2) = make_output("libx2.rlib", b"x2", false);
        let (x3, dx3) = make_output("libx3.rlib", b"x3", false);
        let (x4, dx4) = make_output("libx4.rlib", b"x4", false);

        assert!(
            del_cache
                .put_if_epoch_matches(
                    coord,
                    scope,
                    ws,
                    "ep1",
                    "e1",
                    &make_action_result(0, vec![x1, x2.clone()]),
                    &empty
                )
                .unwrap()
        );
        assert!(
            del_cache
                .put_if_epoch_matches(
                    coord,
                    scope,
                    ws,
                    "ep1",
                    "e2",
                    &make_action_result(0, vec![x2, x3]),
                    &empty
                )
                .unwrap()
        );
        assert!(
            del_cache
                .put_if_epoch_matches(
                    coord,
                    scope,
                    ws,
                    "ep1",
                    "e3",
                    &make_action_result(0, vec![x4]),
                    &empty
                )
                .unwrap()
        );

        let deleted = del_cache
            .delete_entries_referencing_digests(coord, scope, &[dx2, "missing".to_string()])
            .unwrap();
        assert_eq!(deleted, 2);
        assert!(
            del_cache
                .get(coord, scope, "e1", None, None)
                .unwrap()
                .is_none()
        );
        assert!(
            del_cache
                .get(coord, scope, "e2", None, None)
                .unwrap()
                .is_none()
        );
        assert!(
            del_cache
                .get(coord, scope, "e3", None, None)
                .unwrap()
                .is_some()
        );

        let remaining_digests = del_cache
            .recent_remote_digests_for_workspace(coord, scope, ws, 10)
            .unwrap();
        assert_eq!(remaining_digests, vec![dx4]);
        assert!(!remaining_digests.contains(&dx1));
        assert!(!remaining_digests.contains(&dx3));
    }

    #[test]
    fn build_script_tables_merge_lru_purge_and_local_only_immunity() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("local_ac_bs.db");
        let cache = LocalActionCache::open(&db_path, 10, 10 * 1024 * 1024).unwrap();

        let coord = "http://coord:50051";
        let scope = "tenant-a";

        // 1. Validation & zero-cap no-op.
        assert!(
            cache
                .merge_build_script_manifest_variant(coord, scope, "m1", vec![])
                .is_err()
        );
        assert!(
            cache
                .merge_build_script_manifest_variant(
                    coord,
                    scope,
                    "m1",
                    vec![b'a'; MAX_LOCAL_BS_VARIANT_BYTES + 1]
                )
                .is_err()
        );
        assert!(
            cache
                .put_build_script_result(
                    coord,
                    scope,
                    "c1",
                    &vec![b'b'; MAX_LOCAL_BS_RESULT_BYTES + 1]
                )
                .is_err()
        );

        let zero_db = dir.path().join("zero_cap.db");
        let zero_cache = LocalActionCache::open(&zero_db, 0, 1024).unwrap();
        zero_cache
            .merge_build_script_manifest_variant(coord, scope, "m1", b"v1".to_vec())
            .unwrap();
        zero_cache
            .put_build_script_result(coord, scope, "c1", b"res1")
            .unwrap();
        assert!(
            zero_cache
                .get_build_script_manifest(coord, scope, "m1")
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            zero_cache
                .get_build_script_result(coord, scope, "c1")
                .unwrap(),
            None
        );

        // 2. Manifest merge, dedup (newest moves to index 0), and 16-variant cap.
        for i in 0..20u8 {
            cache
                .merge_build_script_manifest_variant(coord, scope, "m1", vec![i; 4])
                .unwrap();
        }
        let variants = cache.get_build_script_manifest(coord, scope, "m1").unwrap();
        assert_eq!(variants.len(), MAX_LOCAL_BS_MANIFEST_VARIANTS);
        assert_eq!(variants[0], vec![19; 4]);
        assert_eq!(variants[15], vec![4; 4]);

        // Re-merging an existing variant moves it to index 0 without duplicating.
        cache
            .merge_build_script_manifest_variant(coord, scope, "m1", vec![10; 4])
            .unwrap();
        let deduped = cache.get_build_script_manifest(coord, scope, "m1").unwrap();
        assert_eq!(deduped.len(), MAX_LOCAL_BS_MANIFEST_VARIANTS);
        assert_eq!(deduped[0], vec![10; 4]);
        assert_eq!(deduped.iter().filter(|v| **v == vec![10; 4]).count(), 1);

        // Row-byte cap (MAX_LOCAL_BS_MANIFEST_ROW_BYTES = 4 MiB with 512 KiB variants -> <= 7 fit).
        let big_v = |tag: u8| vec![tag; MAX_LOCAL_BS_VARIANT_BYTES];
        for i in 0..10u8 {
            cache
                .merge_build_script_manifest_variant(coord, scope, "m-rowcap", big_v(i))
                .unwrap();
        }
        let rowcapped = cache
            .get_build_script_manifest(coord, scope, "m-rowcap")
            .unwrap();
        assert!(rowcapped.len() < MAX_LOCAL_BS_MANIFEST_VARIANTS);
        assert_eq!(rowcapped[0], big_v(9));
        let encoded_len = encode_variants_bin(&rowcapped).unwrap().len();
        assert!(encoded_len <= MAX_LOCAL_BS_MANIFEST_ROW_BYTES);

        // 3. Corrupt variants_bin self-healing.
        {
            let inner = cache.inner.lock().unwrap();
            inner
                .conn
                .execute(
                    "UPDATE local_bs_manifests SET variants_bin = ?1
                     WHERE coordinator_url = ?2 AND tenant_scope = ?3 AND manifest_key = ?4",
                    params![b"corrupt".as_slice(), coord, scope, "m1"],
                )
                .unwrap();
        }
        assert!(
            cache
                .get_build_script_manifest(coord, scope, "m1")
                .unwrap()
                .is_empty()
        );

        // 4. Result put / get / delete + LRU touch & eviction.
        let lru_db = dir.path().join("bs_lru.db");
        let lru_cache = LocalActionCache::open(&lru_db, 2, 1024 * 1024).unwrap();
        lru_cache
            .put_build_script_result(coord, scope, "c1", b"r1")
            .unwrap();
        lru_cache
            .put_build_script_result(coord, scope, "c2", b"r2")
            .unwrap();
        // Touch c1 so c2 becomes LRU.
        assert_eq!(
            lru_cache
                .get_build_script_result(coord, scope, "c1")
                .unwrap()
                .as_deref(),
            Some(b"r1".as_slice())
        );
        lru_cache
            .put_build_script_result(coord, scope, "c3", b"r3")
            .unwrap();
        assert_eq!(
            lru_cache
                .get_build_script_result(coord, scope, "c1")
                .unwrap()
                .as_deref(),
            Some(b"r1".as_slice())
        );
        assert_eq!(
            lru_cache
                .get_build_script_result(coord, scope, "c2")
                .unwrap(),
            None
        );
        assert_eq!(
            lru_cache
                .get_build_script_result(coord, scope, "c3")
                .unwrap()
                .as_deref(),
            Some(b"r3".as_slice())
        );
        lru_cache
            .delete_build_script_result(coord, scope, "c1")
            .unwrap();
        assert_eq!(
            lru_cache
                .get_build_script_result(coord, scope, "c1")
                .unwrap(),
            None
        );

        // 5. purge_scope_and_set_meta clears connected scope build-script rows,
        //    and purge_unepoched_entries wipes unepoched remote scope BUT spares LOCAL_ONLY scope.
        let purge_db = dir.path().join("bs_purge.db");
        let purge_cache = LocalActionCache::open(&purge_db, 100, 10 * 1024 * 1024).unwrap();
        purge_cache
            .set_scope_meta(coord, scope, "epoch-1", 0)
            .unwrap();
        purge_cache
            .merge_build_script_manifest_variant(coord, scope, "m-conn", b"v-conn".to_vec())
            .unwrap();
        purge_cache
            .put_build_script_result(coord, scope, "c-conn", b"r-conn")
            .unwrap();

        purge_cache
            .merge_build_script_manifest_variant(coord, "unepoched", "m-un", b"v-un".to_vec())
            .unwrap();
        purge_cache
            .put_build_script_result(coord, "unepoched", "c-un", b"r-un")
            .unwrap();

        purge_cache
            .merge_build_script_manifest_variant(
                LOCAL_ONLY_BUILD_SCRIPT_COORDINATOR,
                LOCAL_ONLY_BUILD_SCRIPT_TENANT,
                "m-local",
                b"v-local".to_vec(),
            )
            .unwrap();
        purge_cache
            .put_build_script_result(
                LOCAL_ONLY_BUILD_SCRIPT_COORDINATOR,
                LOCAL_ONLY_BUILD_SCRIPT_TENANT,
                "c-local",
                b"r-local",
            )
            .unwrap();

        let purged_epoch = purge_cache
            .purge_scope_and_set_meta(coord, scope, "epoch-2", 0)
            .unwrap();
        assert_eq!(purged_epoch, 2);
        assert!(
            purge_cache
                .get_build_script_manifest(coord, scope, "m-conn")
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            purge_cache
                .get_build_script_result(coord, scope, "c-conn")
                .unwrap(),
            None
        );

        let purged_unepoched = purge_cache
            .purge_unepoched_entries(coord, "unepoched")
            .unwrap();
        assert_eq!(purged_unepoched, 2);
        assert!(
            purge_cache
                .get_build_script_manifest(coord, "unepoched", "m-un")
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            purge_cache
                .get_build_script_result(coord, "unepoched", "c-un")
                .unwrap(),
            None
        );

        let purged_local_only = purge_cache
            .purge_unepoched_entries(
                LOCAL_ONLY_BUILD_SCRIPT_COORDINATOR,
                LOCAL_ONLY_BUILD_SCRIPT_TENANT,
            )
            .unwrap();
        assert_eq!(purged_local_only, 0);
        assert_eq!(
            purge_cache
                .get_build_script_manifest(
                    LOCAL_ONLY_BUILD_SCRIPT_COORDINATOR,
                    LOCAL_ONLY_BUILD_SCRIPT_TENANT,
                    "m-local"
                )
                .unwrap(),
            vec![b"v-local".to_vec()]
        );
        assert_eq!(
            purge_cache
                .get_build_script_result(
                    LOCAL_ONLY_BUILD_SCRIPT_COORDINATOR,
                    LOCAL_ONLY_BUILD_SCRIPT_TENANT,
                    "c-local"
                )
                .unwrap()
                .as_deref(),
            Some(b"r-local".as_slice())
        );

        // 6. Monotonic last_ts_ns across reopen includes local_bs_manifests & local_bs_results.
        let future_ts = system_now_ns().saturating_add(10_000_000_000);
        {
            let inner = purge_cache.inner.lock().unwrap();
            inner
                .conn
                .execute(
                    "UPDATE local_bs_results SET last_accessed_ns = ?1
                     WHERE coordinator_url = ?2 AND tenant_scope = ?3 AND concrete_key = ?4",
                    params![
                        future_ts,
                        LOCAL_ONLY_BUILD_SCRIPT_COORDINATOR,
                        LOCAL_ONLY_BUILD_SCRIPT_TENANT,
                        "c-local"
                    ],
                )
                .unwrap();
        }
        drop(purge_cache);

        let reopened = LocalActionCache::open(&purge_db, 100, 10 * 1024 * 1024).unwrap();
        let reopened_ts = reopened.inner.lock().unwrap().last_ts_ns;
        assert!(reopened_ts >= future_ts);
        let next_ts = reopened.inner.lock().unwrap().next_ts_ns();
        assert!(next_ts > future_ts);
    }

    #[test]
    fn reconcile_build_script_epoch_preserves_binary_cap_on_match_and_purges_on_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("bs_epoch_reconcile.db");
        let cache = LocalActionCache::open(&db_path, 100, 10 * 1024 * 1024).unwrap();

        let coord = "http://coord.example:50051";
        let scope = "tenant-a";
        let ws = "git:/repo";

        cache.set_scope_meta(coord, scope, "e1", 123_456).unwrap();

        let (dep_out, dep_digest) = make_output("libfoo.d", b"libfoo.rlib: src/lib.rs\n", false);
        let mut blobs = HashMap::new();
        blobs.insert(dep_digest, b"libfoo.rlib: src/lib.rs\n".to_vec());
        let ok_res = make_action_result(0, vec![dep_out]);
        assert!(
            cache
                .put_if_epoch_matches(coord, scope, ws, "e1", "ak-1", &ok_res, &blobs)
                .unwrap()
        );
        assert!(
            cache
                .merge_build_script_manifest_variant_if_epoch_matches(
                    coord,
                    scope,
                    "e1",
                    "mk-1",
                    b"v-e1".to_vec(),
                )
                .unwrap()
        );
        assert!(
            cache
                .put_build_script_result_if_epoch_matches(coord, scope, "e1", "ck-1", b"r-e1")
                .unwrap()
        );

        // Seed LOCAL_ONLY row to ensure connected epoch mismatch spares it.
        cache
            .merge_build_script_manifest_variant(
                LOCAL_ONLY_BUILD_SCRIPT_COORDINATOR,
                LOCAL_ONLY_BUILD_SCRIPT_TENANT,
                "mk-local",
                b"v-local".to_vec(),
            )
            .unwrap();
        cache
            .put_build_script_result(
                LOCAL_ONLY_BUILD_SCRIPT_COORDINATOR,
                LOCAL_ONLY_BUILD_SCRIPT_TENANT,
                "ck-local",
                b"r-local",
            )
            .unwrap();

        // Empty remote epoch is a no-op.
        assert!(!cache.reconcile_build_script_epoch(coord, scope, "").unwrap());

        // Matching epoch is a no-op and preserves max_cached_binary_bytes and all rows.
        assert!(!cache.reconcile_build_script_epoch(coord, scope, "e1").unwrap());
        assert_eq!(
            cache.get_scope_meta(coord, scope).unwrap(),
            Some(ScopeMeta {
                cache_epoch: "e1".to_string(),
                max_cached_binary_bytes: 123_456,
            })
        );
        assert!(cache.get(coord, scope, "ak-1", None, None).unwrap().is_some());
        assert_eq!(
            cache.get_build_script_manifest(coord, scope, "mk-1").unwrap(),
            vec![b"v-e1".to_vec()]
        );
        assert_eq!(
            cache
                .get_build_script_result(coord, scope, "ck-1")
                .unwrap()
                .as_deref(),
            Some(b"r-e1".as_slice())
        );

        // Mismatching epoch purges connected tables, resets max_cached_binary_bytes to 0,
        // updates cache_epoch to e2, and leaves LOCAL_ONLY untouched.
        assert!(cache.reconcile_build_script_epoch(coord, scope, "e2").unwrap());
        assert_eq!(
            cache.get_scope_meta(coord, scope).unwrap(),
            Some(ScopeMeta {
                cache_epoch: "e2".to_string(),
                max_cached_binary_bytes: 0,
            })
        );
        assert!(cache.get(coord, scope, "ak-1", None, None).unwrap().is_none());
        assert!(
            cache
                .get_build_script_manifest(coord, scope, "mk-1")
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            cache.get_build_script_result(coord, scope, "ck-1").unwrap(),
            None
        );
        assert_eq!(
            cache
                .get_build_script_manifest(
                    LOCAL_ONLY_BUILD_SCRIPT_COORDINATOR,
                    LOCAL_ONLY_BUILD_SCRIPT_TENANT,
                    "mk-local",
                )
                .unwrap(),
            vec![b"v-local".to_vec()]
        );
        assert_eq!(
            cache
                .get_build_script_result(
                    LOCAL_ONLY_BUILD_SCRIPT_COORDINATOR,
                    LOCAL_ONLY_BUILD_SCRIPT_TENANT,
                    "ck-local",
                )
                .unwrap()
                .as_deref(),
            Some(b"r-local".as_slice())
        );

        // Epoch-guarded writes reject empty or stale epoch ("", "e1") and accept "e2".
        assert!(
            !cache
                .merge_build_script_manifest_variant_if_epoch_matches(
                    coord,
                    scope,
                    "",
                    "mk-2",
                    b"v-e2".to_vec(),
                )
                .unwrap()
        );
        assert!(
            !cache
                .merge_build_script_manifest_variant_if_epoch_matches(
                    coord,
                    scope,
                    "e1",
                    "mk-2",
                    b"v-e2".to_vec(),
                )
                .unwrap()
        );
        assert!(
            !cache
                .put_build_script_result_if_epoch_matches(coord, scope, "", "ck-2", b"r-e2")
                .unwrap()
        );
        assert!(
            !cache
                .put_build_script_result_if_epoch_matches(coord, scope, "e1", "ck-2", b"r-e2")
                .unwrap()
        );

        assert!(
            cache
                .merge_build_script_manifest_variant_if_epoch_matches(
                    coord,
                    scope,
                    "e2",
                    "mk-2",
                    b"v-e2".to_vec(),
                )
                .unwrap()
        );
        assert!(
            cache
                .put_build_script_result_if_epoch_matches(coord, scope, "e2", "ck-2", b"r-e2")
                .unwrap()
        );
        assert_eq!(
            cache.get_build_script_manifest(coord, scope, "mk-2").unwrap(),
            vec![b"v-e2".to_vec()]
        );
        assert_eq!(
            cache
                .get_build_script_result(coord, scope, "ck-2")
                .unwrap()
                .as_deref(),
            Some(b"r-e2".as_slice())
        );

        // Invalid/oversize inputs return Err BEFORE epoch/cap checks.
        assert!(
            cache
                .merge_build_script_manifest_variant_if_epoch_matches(
                    coord,
                    scope,
                    "wrong-epoch",
                    "mk-bad",
                    vec![],
                )
                .is_err()
        );
        assert!(
            cache
                .merge_build_script_manifest_variant_if_epoch_matches(
                    coord,
                    scope,
                    "wrong-epoch",
                    "mk-bad",
                    vec![b'x'; MAX_LOCAL_BS_VARIANT_BYTES + 1],
                )
                .is_err()
        );
        assert!(
            cache
                .put_build_script_result_if_epoch_matches(
                    coord,
                    scope,
                    "wrong-epoch",
                    "ck-bad",
                    &vec![b'y'; MAX_LOCAL_BS_RESULT_BYTES + 1],
                )
                .is_err()
        );
    }

    #[test]
    fn local_ac_output_digests_action_index_exists() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("local_ac.db");
        let cache = LocalActionCache::open(&db_path, 100, 10 * 1024 * 1024).unwrap();
        let inner = cache.inner.lock().unwrap();
        let count: i64 = inner
            .conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master
                 WHERE type = 'index' AND name = 'idx_local_ac_output_digests_action'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 1);
    }

    #[test]
    fn synchronous_off_enabled_on_open() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("local_ac.db");
        let cache = LocalActionCache::open(&db_path, 100, 10 * 1024 * 1024).unwrap();
        let inner = cache.inner.lock().unwrap();
        let sync_mode: i64 = inner
            .conn
            .query_row("PRAGMA synchronous;", [], |row| row.get(0))
            .unwrap();
        assert_eq!(sync_mode, 0);
    }

    #[test]
    fn local_bs_hints_roundtrip_poison_preservation_and_survives_epoch_reconcile() {
        use crate::client::build_script_hints::{BuildScriptHintRecord, MAX_LOCAL_BS_HINT_BYTES};

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("local_ac.db");
        let cache = LocalActionCache::open(&db_path, 100, 10 * 1024 * 1024).unwrap();

        let coord = "http://coord.example:50051";
        let scope = "tenant-a";
        cache.set_scope_meta(coord, scope, "e1", 1024).unwrap();

        let hint = BuildScriptHintRecord {
            canonical_directives: vec![
                "cargo:rustc-cfg=prefixed".to_string(),
                "cargo:rustc-link-search=native=/__shardc__/out/lib".to_string(),
            ],
            observed_duration_ms: 12_345,
            has_rs_files_in_out_dir: false,
            poisoned: false,
        };
        cache.put_build_script_hint("hk-1", &hint).unwrap();
        assert_eq!(cache.get_build_script_hint("hk-1").unwrap(), Some(hint.clone()));

        // Epoch reconcile, purge_unepoched_entries, and purge_scope_and_set_meta must spare local_bs_hints.
        assert!(cache.reconcile_build_script_epoch(coord, scope, "e2").unwrap());
        assert_eq!(cache.get_build_script_hint("hk-1").unwrap(), Some(hint.clone()));
        cache
            .purge_scope_and_set_meta(coord, scope, "e3", 2048)
            .unwrap();
        assert_eq!(cache.get_build_script_hint("hk-1").unwrap(), Some(hint.clone()));

        // Poisoning an existing hint flips poisoned=true while preserving directives.
        cache.poison_build_script_hint("hk-1").unwrap();
        let poisoned = cache.get_build_script_hint("hk-1").unwrap().unwrap();
        assert!(poisoned.poisoned);
        assert_eq!(poisoned.canonical_directives, hint.canonical_directives);

        // Subsequent put with poisoned=false must preserve poisoned=true and update entry_bytes.
        let updated_unpoisoned = BuildScriptHintRecord {
            canonical_directives: vec!["cargo:rustc-cfg=updated".to_string()],
            observed_duration_ms: 20_000,
            has_rs_files_in_out_dir: false,
            poisoned: false,
        };
        cache
            .put_build_script_hint("hk-1", &updated_unpoisoned)
            .unwrap();
        let after_put = cache.get_build_script_hint("hk-1").unwrap().unwrap();
        assert!(after_put.poisoned);
        assert_eq!(
            after_put.canonical_directives,
            vec!["cargo:rustc-cfg=updated".to_string()]
        );
        {
            let inner = cache.inner.lock().unwrap();
            let (raw_len, entry_bytes): (i64, i64) = inner
                .conn
                .query_row(
                    "SELECT length(hint_json), entry_bytes FROM local_bs_hints WHERE hint_key = 'hk-1'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(raw_len, entry_bytes);
        }

        // Poisoning a missing key writes a minimal poisoned tombstone.
        cache.poison_build_script_hint("hk-missing").unwrap();
        let tombstone = cache.get_build_script_hint("hk-missing").unwrap().unwrap();
        assert_eq!(
            tombstone,
            BuildScriptHintRecord {
                canonical_directives: Vec::new(),
                observed_duration_ms: 0,
                has_rs_files_in_out_dir: true,
                poisoned: true,
            }
        );

        // Corrupt existing row heals on get and can be cleanly overwritten on put.
        {
            let inner = cache.inner.lock().unwrap();
            inner
                .conn
                .execute(
                    "INSERT INTO local_bs_hints (hint_key, hint_json, entry_bytes, last_accessed_ns)
                     VALUES ('hk-corrupt', X'FF00FE', 3, 1)",
                    [],
                )
                .unwrap();
            inner
                .conn
                .execute(
                    "INSERT INTO local_bs_hints (hint_key, hint_json, entry_bytes, last_accessed_ns)
                     VALUES ('hk-corrupt-put', X'FF00FE', 3, 1)",
                    [],
                )
                .unwrap();
        }
        assert_eq!(cache.get_build_script_hint("hk-corrupt").unwrap(), None);
        cache
            .put_build_script_hint("hk-corrupt-put", &hint)
            .unwrap();
        assert_eq!(cache.get_build_script_hint("hk-corrupt-put").unwrap(), Some(hint));

        // Oversized hint is rejected.
        let oversized = BuildScriptHintRecord {
            canonical_directives: vec!["x".repeat(MAX_LOCAL_BS_HINT_BYTES)],
            observed_duration_ms: 1_000,
            has_rs_files_in_out_dir: false,
            poisoned: false,
        };
        assert!(cache.put_build_script_hint("hk-big", &oversized).is_err());

        // Zero-capacity cache returns Ok(None)/Ok(()) without persisting.
        let zero_cache = LocalActionCache::open(&dir.path().join("zero.db"), 0, 0).unwrap();
        zero_cache.put_build_script_hint("hk-zero", &oversized).ok();
        zero_cache.poison_build_script_hint("hk-zero").unwrap();
        assert_eq!(zero_cache.get_build_script_hint("hk-zero").unwrap(), None);
    }

    #[test]
    fn local_ac_scope_meta_cache_tracks_all_mutators() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("local_ac.db");
        let cache = LocalActionCache::open(&db_path, 100, 10 * 1024 * 1024).unwrap();

        let coord = "http://coord.example:50051";
        let scope = "tenant-meta";

        // 1. Initial cache miss -> get_scope_meta populates negative cache entry.
        assert_eq!(cache.get_scope_meta_cached(coord, scope), None);
        assert_eq!(cache.get_scope_meta(coord, scope).unwrap(), None);
        assert_eq!(cache.get_scope_meta_cached(coord, scope), Some(None));

        // 2. set_scope_meta updates cache immediately.
        cache.set_scope_meta(coord, scope, "ep-1", 4096).unwrap();
        let expected_1 = Some(ScopeMeta {
            cache_epoch: "ep-1".to_string(),
            max_cached_binary_bytes: 4096,
        });
        assert_eq!(cache.get_scope_meta_cached(coord, scope), Some(expected_1.clone()));
        assert_eq!(cache.get_scope_meta(coord, scope).unwrap(), expected_1);

        // 3. purge_scope_and_set_meta updates cache immediately.
        cache
            .purge_scope_and_set_meta(coord, scope, "ep-2", 8192)
            .unwrap();
        let expected_2 = Some(ScopeMeta {
            cache_epoch: "ep-2".to_string(),
            max_cached_binary_bytes: 8192,
        });
        assert_eq!(cache.get_scope_meta_cached(coord, scope), Some(expected_2.clone()));
        assert_eq!(cache.get_scope_meta(coord, scope).unwrap(), expected_2);

        // 4. reconcile_build_script_epoch no-op (empty or matching epoch) preserves max_cached_binary_bytes.
        assert!(!cache.reconcile_build_script_epoch(coord, scope, "").unwrap());
        assert!(!cache.reconcile_build_script_epoch(coord, scope, "ep-2").unwrap());
        assert_eq!(cache.get_scope_meta_cached(coord, scope), Some(expected_2.clone()));
        assert_eq!(cache.get_scope_meta(coord, scope).unwrap(), expected_2);

        // 5. reconcile_build_script_epoch epoch change updates cache with max_cached_binary_bytes == 0.
        assert!(cache.reconcile_build_script_epoch(coord, scope, "ep-3").unwrap());
        let expected_3 = Some(ScopeMeta {
            cache_epoch: "ep-3".to_string(),
            max_cached_binary_bytes: 0,
        });
        assert_eq!(cache.get_scope_meta_cached(coord, scope), Some(expected_3.clone()));
        assert_eq!(cache.get_scope_meta(coord, scope).unwrap(), expected_3);
    }

    #[test]
    fn might_contain_any_tracks_put_evict_delete_and_purge() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("local_ac_filter.db");
        let coord = "http://coord.example:50051";
        let scope_a = "tenant-a";
        let scope_b = "tenant-b";
        let ws = "git:/repo";

        let (o1, d1) = make_output("lib1.rlib", b"rlib1", false);
        let (o2, d2) = make_output("lib2.rlib", b"rlib2", false);
        let (o3, _) = make_output("lib3.rlib", b"rlib3", false);
        let empty = HashMap::new();

        {
            let cache = LocalActionCache::open(&db_path, 2, 10 * 1024 * 1024).unwrap();
            assert!(!cache.might_contain_any(coord, scope_a, "k1", Some("k2"), Some("k3")));
            cache.set_scope_meta(coord, scope_a, "ep1", 0).unwrap();
            cache.set_scope_meta(coord, scope_b, "ep1", 0).unwrap();

            assert!(
                cache
                    .put_if_epoch_matches(
                        coord,
                        scope_a,
                        ws,
                        "ep1",
                        "k1",
                        &make_action_result(0, vec![o1.clone()]),
                        &empty
                    )
                    .unwrap()
            );
            assert!(cache.might_contain_any(coord, scope_a, "k1", None, None));
            assert!(cache.might_contain_any(coord, scope_a, "miss", Some("k1"), None));
            assert!(cache.might_contain_any(coord, scope_a, "miss", None, Some("k1")));
            assert!(!cache.might_contain_any(coord, scope_b, "k1", None, None));

            assert!(
                cache
                    .put_if_epoch_matches(
                        coord,
                        scope_a,
                        ws,
                        "ep1",
                        "k2",
                        &make_action_result(0, vec![o2.clone()]),
                        &empty
                    )
                    .unwrap()
            );
            // Keep k1 hot so k2 is evicted when k3 is inserted.
            cache.touch_hit(coord, scope_a, ws, "k1").unwrap();
            assert!(
                cache
                    .put_if_epoch_matches(
                        coord,
                        scope_a,
                        ws,
                        "ep1",
                        "k3",
                        &make_action_result(0, vec![o3.clone()]),
                        &empty
                    )
                    .unwrap()
            );
            assert!(!cache.might_contain_any(coord, scope_a, "k2", None, None));
            assert!(cache.might_contain_any(coord, scope_a, "k1", None, None));
            assert!(cache.might_contain_any(coord, scope_a, "k3", None, None));

            // delete_entries_referencing_digests removes k1 from known_action_keys.
            let deleted = cache
                .delete_entries_referencing_digests(coord, scope_a, &[d1])
                .unwrap();
            assert_eq!(deleted, 1);
            assert!(!cache.might_contain_any(coord, scope_a, "k1", None, None));
            assert!(cache.might_contain_any(coord, scope_a, "k3", None, None));

            // Seed scope_b too so we verify scope-isolated purge.
            assert!(
                cache
                    .put_if_epoch_matches(
                        coord,
                        scope_b,
                        ws,
                        "ep1",
                        "kb",
                        &make_action_result(0, vec![o2]),
                        &empty
                    )
                    .unwrap()
            );
            assert!(cache.might_contain_any(coord, scope_b, "kb", None, None));

            // purge_scope_and_set_meta clears scope_a and leaves scope_b.
            cache
                .purge_scope_and_set_meta(coord, scope_a, "ep2", 0)
                .unwrap();
            assert!(!cache.might_contain_any(coord, scope_a, "k3", None, None));
            assert!(cache.might_contain_any(coord, scope_b, "kb", None, None));

            // reconcile_build_script_epoch on epoch mismatch clears scope_b.
            assert!(
                cache
                    .reconcile_build_script_epoch(coord, scope_b, "ep2")
                    .unwrap()
            );
            assert!(!cache.might_contain_any(coord, scope_b, "kb", None, None));

            // Repopulate scope_a before reopening DB.
            assert!(
                cache
                    .put_if_epoch_matches(
                        coord,
                        scope_a,
                        ws,
                        "ep2",
                        "k-reopen",
                        &make_action_result(0, vec![o1]),
                        &empty
                    )
                    .unwrap()
            );
        }

        // Reopen DB and verify known_action_keys is populated from disk.
        let reopened = LocalActionCache::open(&db_path, 10, 10 * 1024 * 1024).unwrap();
        assert!(reopened.might_contain_any(coord, scope_a, "k-reopen", None, None));
        assert!(!reopened.might_contain_any(coord, scope_a, "k3", None, None));
        let _ = d2;
    }

    #[test]
    fn get_does_not_block_behind_writer_lock() {
        use std::sync::{Arc, mpsc};
        use std::time::Duration;

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("local_ac_concurrent.db");
        let cache = Arc::new(LocalActionCache::open(&db_path, 100, 10 * 1024 * 1024).unwrap());

        let coord = "http://coord.example:50051";
        let scope = "tenant-concurrent";
        let ws = "git:/repo";
        cache.set_scope_meta(coord, scope, "ep1", 0).unwrap();

        let (dep_out, dep_digest) = make_output("libfoo.d", b"libfoo.rlib: src/lib.rs\n", false);
        let mut blobs = HashMap::new();
        blobs.insert(dep_digest, b"libfoo.rlib: src/lib.rs\n".to_vec());
        let ok_res = make_action_result(0, vec![dep_out]);
        assert!(
            cache
                .put_if_epoch_matches(coord, scope, ws, "ep1", "k-hit", &ok_res, &blobs)
                .unwrap()
        );

        let inner_guard = cache.inner.lock().unwrap();
        let cache_clone = Arc::clone(&cache);
        let (tx, rx) = mpsc::channel();
        let handle = std::thread::spawn(move || {
            let hit = cache_clone
                .get(coord, scope, "k-hit", None, None)
                .unwrap()
                .map(|e| e.matched_action_key);
            let miss = cache_clone
                .get(coord, scope, "k-miss", None, None)
                .unwrap()
                .is_none();
            tx.send((hit, miss)).unwrap();
        });

        let (hit, miss) = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("get() blocked behind writer inner lock");
        assert_eq!(hit.as_deref(), Some("k-hit"));
        assert!(miss);

        drop(inner_guard);
        handle.join().unwrap();
    }

    #[test]
    fn touch_hit_batch_updates_multiple_and_ignores_missing() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("local_ac_batch.db");
        let cache = LocalActionCache::open(&db_path, 100, 10 * 1024 * 1024).unwrap();

        let coord = "http://coord.example:50051";
        let scope = "tenant-batch";
        let ws_origin = "git:/origin";
        let ws_hit = "git:/hit";
        cache.set_scope_meta(coord, scope, "ep1", 0).unwrap();

        let (o1, d1) = make_output("lib1.rlib", b"rlib1", false);
        let (o2, d2) = make_output("lib2.rlib", b"rlib2", false);
        let (o3, _) = make_output("lib3.rlib", b"rlib3", false);
        let empty = HashMap::new();

        for (ak, out) in [("k1", o1), ("k2", o2), ("k3", o3)] {
            assert!(
                cache
                    .put_if_epoch_matches(
                        coord,
                        scope,
                        ws_origin,
                        "ep1",
                        ak,
                        &make_action_result(0, vec![out]),
                        &empty
                    )
                    .unwrap()
            );
        }

        let read_ts = |ak: &str| -> i64 {
            let inner = cache.inner.lock().unwrap();
            inner
                .conn
                .query_row(
                    "SELECT last_accessed_ns FROM local_ac_entries
                     WHERE coordinator_url = ?1 AND tenant_scope = ?2 AND action_key = ?3",
                    params![coord, scope, ak],
                    |r| r.get(0),
                )
                .unwrap()
        };
        let ts_k1_before = read_ts("k1");
        let ts_k2_before = read_ts("k2");
        let ts_k3_before = read_ts("k3");

        cache.touch_hit_batch(&[]).unwrap();
        cache
            .touch_hit_batch(&[
                (
                    coord.to_string(),
                    scope.to_string(),
                    ws_hit.to_string(),
                    "k1".to_string(),
                ),
                (
                    coord.to_string(),
                    scope.to_string(),
                    ws_hit.to_string(),
                    "k1".to_string(),
                ),
                (
                    coord.to_string(),
                    scope.to_string(),
                    ws_hit.to_string(),
                    "k-missing".to_string(),
                ),
                (
                    coord.to_string(),
                    scope.to_string(),
                    ws_hit.to_string(),
                    "k2".to_string(),
                ),
            ])
            .unwrap();

        let ts_k1_after = read_ts("k1");
        let ts_k2_after = read_ts("k2");
        let ts_k3_after = read_ts("k3");
        assert!(ts_k1_after > ts_k1_before);
        assert!(ts_k2_after > ts_k2_before);
        assert!(ts_k2_after > ts_k1_after);
        assert_eq!(ts_k3_after, ts_k3_before);

        let hit_digests = cache
            .recent_remote_digests_for_workspace(coord, scope, ws_hit, 10)
            .unwrap();
        assert_eq!(hit_digests, vec![d2, d1]);
    }

    #[test]
    fn build_script_get_miss_does_not_block_behind_writer_lock() {
        use std::sync::{Arc, mpsc};
        use std::time::Duration;

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("local_ac_bs_concurrent.db");
        let cache = Arc::new(LocalActionCache::open(&db_path, 100, 10 * 1024 * 1024).unwrap());

        let coord = "http://coord.example:50051";
        let scope = "tenant-bs-concurrent";
        cache.set_scope_meta(coord, scope, "ep1", 0).unwrap();

        let inner_guard = cache.inner.lock().unwrap();
        let cache_clone = Arc::clone(&cache);
        let (tx, rx) = mpsc::channel();
        let handle = std::thread::spawn(move || {
            let manifest_miss = cache_clone
                .get_build_script_manifest(coord, scope, "missing-mk")
                .unwrap();
            let result_miss = cache_clone
                .get_build_script_result(coord, scope, "missing-ck")
                .unwrap();
            tx.send((manifest_miss, result_miss)).unwrap();
        });

        let (manifest_miss, result_miss) = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("build-script get() miss blocked behind writer inner lock");
        assert!(manifest_miss.is_empty());
        assert!(result_miss.is_none());

        drop(inner_guard);
        handle.join().unwrap();
    }
}
