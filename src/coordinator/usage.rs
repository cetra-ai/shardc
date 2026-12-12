use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Context;
use rusqlite::{Connection, params};

const DEFAULT_QUERY_LIMIT_BUCKETS: u32 = 168;
const MAX_QUERY_LIMIT_BUCKETS: u32 = 2160;

const USAGE_SCHEMA_SQL: &str = "
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA busy_timeout = 5000;

CREATE TABLE IF NOT EXISTS tenant_usage_hourly (
    tenant_id TEXT NOT NULL,
    bucket_start_unix_secs INTEGER NOT NULL,
    jobs_executed INTEGER NOT NULL DEFAULT 0,
    jobs_failed INTEGER NOT NULL DEFAULT 0,
    remote_cpu_ms INTEGER NOT NULL DEFAULT 0,
    remote_wall_ms INTEGER NOT NULL DEFAULT 0,
    private_ac_hits INTEGER NOT NULL DEFAULT 0,
    public_ac_hits INTEGER NOT NULL DEFAULT 0,
    ac_misses INTEGER NOT NULL DEFAULT 0,
    c_ac_hits INTEGER NOT NULL DEFAULT 0,
    c_ac_misses INTEGER NOT NULL DEFAULT 0,
    cas_upload_bytes INTEGER NOT NULL DEFAULT 0,
    cas_download_bytes INTEGER NOT NULL DEFAULT 0,
    peak_private_cas_bytes INTEGER NOT NULL DEFAULT 0,
    active_compile_ms INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, bucket_start_unix_secs)
);
CREATE INDEX IF NOT EXISTS idx_tenant_usage_bucket
    ON tenant_usage_hourly(bucket_start_unix_secs);
";

const UPSERT_USAGE_BUCKET_SQL: &str = "
INSERT INTO tenant_usage_hourly (
    tenant_id,
    bucket_start_unix_secs,
    jobs_executed,
    jobs_failed,
    remote_cpu_ms,
    remote_wall_ms,
    private_ac_hits,
    public_ac_hits,
    ac_misses,
    c_ac_hits,
    c_ac_misses,
    cas_upload_bytes,
    cas_download_bytes,
    peak_private_cas_bytes,
    active_compile_ms
) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
ON CONFLICT(tenant_id, bucket_start_unix_secs) DO UPDATE SET
    jobs_executed = CASE WHEN tenant_usage_hourly.jobs_executed > 9223372036854775807 - excluded.jobs_executed THEN 9223372036854775807 ELSE tenant_usage_hourly.jobs_executed + excluded.jobs_executed END,
    jobs_failed = CASE WHEN tenant_usage_hourly.jobs_failed > 9223372036854775807 - excluded.jobs_failed THEN 9223372036854775807 ELSE tenant_usage_hourly.jobs_failed + excluded.jobs_failed END,
    remote_cpu_ms = CASE WHEN tenant_usage_hourly.remote_cpu_ms > 9223372036854775807 - excluded.remote_cpu_ms THEN 9223372036854775807 ELSE tenant_usage_hourly.remote_cpu_ms + excluded.remote_cpu_ms END,
    remote_wall_ms = CASE WHEN tenant_usage_hourly.remote_wall_ms > 9223372036854775807 - excluded.remote_wall_ms THEN 9223372036854775807 ELSE tenant_usage_hourly.remote_wall_ms + excluded.remote_wall_ms END,
    private_ac_hits = CASE WHEN tenant_usage_hourly.private_ac_hits > 9223372036854775807 - excluded.private_ac_hits THEN 9223372036854775807 ELSE tenant_usage_hourly.private_ac_hits + excluded.private_ac_hits END,
    public_ac_hits = CASE WHEN tenant_usage_hourly.public_ac_hits > 9223372036854775807 - excluded.public_ac_hits THEN 9223372036854775807 ELSE tenant_usage_hourly.public_ac_hits + excluded.public_ac_hits END,
    ac_misses = CASE WHEN tenant_usage_hourly.ac_misses > 9223372036854775807 - excluded.ac_misses THEN 9223372036854775807 ELSE tenant_usage_hourly.ac_misses + excluded.ac_misses END,
    c_ac_hits = CASE WHEN tenant_usage_hourly.c_ac_hits > 9223372036854775807 - excluded.c_ac_hits THEN 9223372036854775807 ELSE tenant_usage_hourly.c_ac_hits + excluded.c_ac_hits END,
    c_ac_misses = CASE WHEN tenant_usage_hourly.c_ac_misses > 9223372036854775807 - excluded.c_ac_misses THEN 9223372036854775807 ELSE tenant_usage_hourly.c_ac_misses + excluded.c_ac_misses END,
    cas_upload_bytes = CASE WHEN tenant_usage_hourly.cas_upload_bytes > 9223372036854775807 - excluded.cas_upload_bytes THEN 9223372036854775807 ELSE tenant_usage_hourly.cas_upload_bytes + excluded.cas_upload_bytes END,
    cas_download_bytes = CASE WHEN tenant_usage_hourly.cas_download_bytes > 9223372036854775807 - excluded.cas_download_bytes THEN 9223372036854775807 ELSE tenant_usage_hourly.cas_download_bytes + excluded.cas_download_bytes END,
    peak_private_cas_bytes = MAX(tenant_usage_hourly.peak_private_cas_bytes, excluded.peak_private_cas_bytes),
    active_compile_ms = CASE WHEN tenant_usage_hourly.active_compile_ms > 9223372036854775807 - excluded.active_compile_ms THEN 9223372036854775807 ELSE tenant_usage_hourly.active_compile_ms + excluded.active_compile_ms END
";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UsageCounters {
    pub jobs_executed: u64,
    pub jobs_failed: u64,
    pub remote_cpu_ms: u64,
    pub remote_wall_ms: u64,
    pub private_ac_hits: u64,
    pub public_ac_hits: u64,
    pub ac_misses: u64,
    pub c_ac_hits: u64,
    pub c_ac_misses: u64,
    pub cas_upload_bytes: u64,
    pub cas_download_bytes: u64,
    pub peak_private_cas_bytes: u64,
    pub active_compile_ms: u64,
}

impl UsageCounters {
    fn merge_from(&mut self, other: &Self) {
        self.jobs_executed = self.jobs_executed.saturating_add(other.jobs_executed);
        self.jobs_failed = self.jobs_failed.saturating_add(other.jobs_failed);
        self.remote_cpu_ms = self.remote_cpu_ms.saturating_add(other.remote_cpu_ms);
        self.remote_wall_ms = self.remote_wall_ms.saturating_add(other.remote_wall_ms);
        self.private_ac_hits = self.private_ac_hits.saturating_add(other.private_ac_hits);
        self.public_ac_hits = self.public_ac_hits.saturating_add(other.public_ac_hits);
        self.ac_misses = self.ac_misses.saturating_add(other.ac_misses);
        self.c_ac_hits = self.c_ac_hits.saturating_add(other.c_ac_hits);
        self.c_ac_misses = self.c_ac_misses.saturating_add(other.c_ac_misses);
        self.cas_upload_bytes = self.cas_upload_bytes.saturating_add(other.cas_upload_bytes);
        self.cas_download_bytes = self
            .cas_download_bytes
            .saturating_add(other.cas_download_bytes);
        self.peak_private_cas_bytes = self
            .peak_private_cas_bytes
            .max(other.peak_private_cas_bytes);
        self.active_compile_ms = self
            .active_compile_ms
            .saturating_add(other.active_compile_ms);
    }
}

/// Durable SQLite hourly usage rollup store with non-blocking in-memory accumulation.
///
/// Lock ordering: `flush()` and `query_usage()` acquire `db` BEFORE `pending`;
/// recorders acquire `pending` and `session_totals` independently and never acquire `db`.
pub struct UsageStore {
    db: Mutex<Connection>,
    pending: Mutex<HashMap<(String, u64), UsageCounters>>,
    session_totals: Mutex<HashMap<String, UsageCounters>>,
}

impl fmt::Debug for UsageStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let pending_buckets = self.pending.lock().map(|p| p.len()).unwrap_or(0);
        let tracked_tenants = self.session_totals.lock().map(|s| s.len()).unwrap_or(0);
        f.debug_struct("UsageStore")
            .field("pending_buckets", &pending_buckets)
            .field("tracked_tenants", &tracked_tenants)
            .finish()
    }
}

impl Drop for UsageStore {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}

fn hour_bucket_start(unix_secs: u64) -> u64 {
    (unix_secs / 3600) * 3600
}

fn current_hour_bucket_unix_secs() -> u64 {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    hour_bucket_start(now_secs)
}

fn clamp_u64_to_i64(val: u64) -> i64 {
    val.min(i64::MAX as u64) as i64
}

fn nonneg_i64_to_u64(val: i64, field: &str) -> anyhow::Result<u64> {
    u64::try_from(val).with_context(|| format!("negative {field} ({val}) in tenant_usage_hourly"))
}

fn migrate_usage_schema(conn: &Connection) -> anyhow::Result<()> {
    let mut stmt = conn.prepare("PRAGMA table_info(tenant_usage_hourly)")?;
    let cols: Vec<String> = stmt
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<Result<Vec<_>, _>>()?;
    if !cols.iter().any(|c| c == "c_ac_misses") {
        conn.execute(
            "ALTER TABLE tenant_usage_hourly ADD COLUMN c_ac_misses INTEGER NOT NULL DEFAULT 0;",
            [],
        )?;
    }
    if !cols.iter().any(|c| c == "active_compile_ms") {
        conn.execute(
            "ALTER TABLE tenant_usage_hourly ADD COLUMN active_compile_ms INTEGER NOT NULL DEFAULT 0;",
            [],
        )?;
    }
    Ok(())
}

fn flush_drained_to_db(
    conn: &mut Connection,
    drained: &HashMap<(String, u64), UsageCounters>,
) -> anyhow::Result<()> {
    let tx = conn.transaction()?;
    {
        let mut stmt = tx.prepare(UPSERT_USAGE_BUCKET_SQL)?;
        for ((tenant_id, bucket_start), c) in drained {
            stmt.execute(params![
                tenant_id,
                clamp_u64_to_i64(*bucket_start),
                clamp_u64_to_i64(c.jobs_executed),
                clamp_u64_to_i64(c.jobs_failed),
                clamp_u64_to_i64(c.remote_cpu_ms),
                clamp_u64_to_i64(c.remote_wall_ms),
                clamp_u64_to_i64(c.private_ac_hits),
                clamp_u64_to_i64(c.public_ac_hits),
                clamp_u64_to_i64(c.ac_misses),
                clamp_u64_to_i64(c.c_ac_hits),
                clamp_u64_to_i64(c.c_ac_misses),
                clamp_u64_to_i64(c.cas_upload_bytes),
                clamp_u64_to_i64(c.cas_download_bytes),
                clamp_u64_to_i64(c.peak_private_cas_bytes),
                clamp_u64_to_i64(c.active_compile_ms),
            ])?;
        }
    }
    tx.commit()?;
    Ok(())
}

impl UsageStore {
    /// Opens (or initializes) the file-backed SQLite usage store at `path` with `0o600`
    /// permissions on Unix. The in-memory session cache starts empty on open.
    pub fn open(path: &Path) -> anyhow::Result<Arc<Self>> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).with_context(|| {
                format!("failed to create usage db directory {}", parent.display())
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
                        "failed to create usage db file {} with mode 0600",
                        path.display()
                    )
                })?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).with_context(|| {
                format!("failed to enforce 0600 permissions on {}", path.display())
            })?;
        }

        let conn = Connection::open(path)
            .with_context(|| format!("failed to open usage db {}", path.display()))?;
        conn.execute_batch(USAGE_SCHEMA_SQL).with_context(|| {
            format!("failed to initialize usage schema in {}", path.display())
        })?;
        migrate_usage_schema(&conn)
            .with_context(|| format!("failed to migrate usage schema in {}", path.display()))?;

        Ok(Arc::new(Self {
            db: Mutex::new(conn),
            pending: Mutex::new(HashMap::new()),
            session_totals: Mutex::new(HashMap::new()),
        }))
    }

    /// Creates an in-memory SQLite-backed usage store with the exact same schema as `open`.
    pub fn in_memory() -> Arc<Self> {
        let conn = Connection::open_in_memory().expect("failed to open in-memory usage sqlite db");
        conn.execute_batch(USAGE_SCHEMA_SQL)
            .expect("failed to initialize in-memory usage schema");
        Arc::new(Self {
            db: Mutex::new(conn),
            pending: Mutex::new(HashMap::new()),
            session_totals: Mutex::new(HashMap::new()),
        })
    }

    fn apply_update(&self, tenant_id: &str, bucket_start: u64, update: impl Fn(&mut UsageCounters)) {
        if tenant_id.is_empty() {
            return;
        }
        if let Ok(mut pending) = self.pending.lock() {
            let entry = pending
                .entry((tenant_id.to_string(), bucket_start))
                .or_default();
            update(entry);
        }
        if let Ok(mut session) = self.session_totals.lock() {
            let entry = session.entry(tenant_id.to_string()).or_default();
            update(entry);
        }
    }

    pub fn record_job(
        &self,
        tenant_id: &str,
        failed: bool,
        remote_cpu_ms: u64,
        remote_wall_ms: u64,
    ) {
        self.apply_update(tenant_id, current_hour_bucket_unix_secs(), |c| {
            c.jobs_executed = c.jobs_executed.saturating_add(1);
            if failed {
                c.jobs_failed = c.jobs_failed.saturating_add(1);
            }
            c.remote_cpu_ms = c.remote_cpu_ms.saturating_add(remote_cpu_ms);
            c.remote_wall_ms = c.remote_wall_ms.saturating_add(remote_wall_ms);
        });
    }

    pub fn record_ac_hit(&self, tenant_id: &str, is_public: bool) {
        self.apply_update(tenant_id, current_hour_bucket_unix_secs(), |c| {
            if is_public {
                c.public_ac_hits = c.public_ac_hits.saturating_add(1);
            } else {
                c.private_ac_hits = c.private_ac_hits.saturating_add(1);
            }
        });
    }

    pub fn record_ac_miss(&self, tenant_id: &str) {
        self.apply_update(tenant_id, current_hour_bucket_unix_secs(), |c| {
            c.ac_misses = c.ac_misses.saturating_add(1);
        });
    }

    pub fn record_c_ac_hit(&self, tenant_id: &str) {
        self.apply_update(tenant_id, current_hour_bucket_unix_secs(), |c| {
            c.c_ac_hits = c.c_ac_hits.saturating_add(1);
        });
    }

    pub fn record_c_ac_miss(&self, tenant_id: &str) {
        self.apply_update(tenant_id, current_hour_bucket_unix_secs(), |c| {
            c.c_ac_misses = c.c_ac_misses.saturating_add(1);
        });
    }

    pub fn record_cas_upload(&self, tenant_id: &str, bytes: u64) {
        self.apply_update(tenant_id, current_hour_bucket_unix_secs(), |c| {
            c.cas_upload_bytes = c.cas_upload_bytes.saturating_add(bytes);
        });
    }

    pub fn record_cas_download(&self, tenant_id: &str, bytes: u64) {
        self.apply_update(tenant_id, current_hour_bucket_unix_secs(), |c| {
            c.cas_download_bytes = c.cas_download_bytes.saturating_add(bytes);
        });
    }

    pub fn record_peak_private_cas_bytes(&self, tenant_id: &str, current_bytes: u64) {
        self.apply_update(tenant_id, current_hour_bucket_unix_secs(), |c| {
            c.peak_private_cas_bytes = c.peak_private_cas_bytes.max(current_bytes);
        });
    }

    pub fn record_active_compile_ms(&self, tenant_id: &str, delta_ms: u64) {
        if tenant_id.is_empty() || delta_ms == 0 {
            return;
        }
        self.apply_update(tenant_id, current_hour_bucket_unix_secs(), |c| {
            c.active_compile_ms = c.active_compile_ms.saturating_add(delta_ms);
        });
    }

    /// Flushes all pending hourly rollup deltas to SQLite in a single transaction.
    ///
    /// Acquires `db` before briefly locking `pending` to drain it, then drops `pending`
    /// before performing SQLite I/O. On transaction error, merges the drained map back
    /// into `pending` before returning `Err`.
    pub fn flush(&self) -> anyhow::Result<usize> {
        let mut conn = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("usage db mutex poisoned"))?;

        let drained = {
            let mut pending = self
                .pending
                .lock()
                .map_err(|_| anyhow::anyhow!("usage pending mutex poisoned"))?;
            if pending.is_empty() {
                return Ok(0);
            }
            std::mem::take(&mut *pending)
        };
        let count = drained.len();

        if let Err(err) = flush_drained_to_db(&mut conn, &drained) {
            if let Ok(mut pending) = self.pending.lock() {
                for (key, counters) in drained {
                    pending.entry(key).or_default().merge_from(&counters);
                }
            }
            return Err(err);
        }

        Ok(count)
    }

    /// Flushes pending rollups and queries up to `limit_buckets` (default 168, capped at 2160)
    /// most recent hourly buckets for `tenant_id` in `[from_unix_secs, to_unix_secs]`, returning
    /// `(totals, buckets)` with `buckets` sorted in chronological ascending order.
    pub fn query_usage(
        &self,
        tenant_id: &str,
        from_unix_secs: Option<u64>,
        to_unix_secs: Option<u64>,
        limit_buckets: u32,
    ) -> anyhow::Result<(UsageCounters, Vec<(u64, UsageCounters)>)> {
        let from_i64 = from_unix_secs
            .map(|v| {
                i64::try_from(v)
                    .map_err(|_| anyhow::anyhow!("from_unix_secs ({v}) exceeds i64::MAX"))
            })
            .transpose()?;
        let to_i64 = to_unix_secs
            .map(|v| {
                i64::try_from(v)
                    .map_err(|_| anyhow::anyhow!("to_unix_secs ({v}) exceeds i64::MAX"))
            })
            .transpose()?;

        self.flush()?;

        let effective_limit: i64 = if limit_buckets == 0 {
            i64::from(DEFAULT_QUERY_LIMIT_BUCKETS)
        } else {
            i64::from(limit_buckets.min(MAX_QUERY_LIMIT_BUCKETS))
        };

        let conn = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("usage db mutex poisoned"))?;
        let mut stmt = conn.prepare(
            "SELECT
                bucket_start_unix_secs,
                jobs_executed,
                jobs_failed,
                remote_cpu_ms,
                remote_wall_ms,
                private_ac_hits,
                public_ac_hits,
                ac_misses,
                c_ac_hits,
                c_ac_misses,
                cas_upload_bytes,
                cas_download_bytes,
                peak_private_cas_bytes,
                active_compile_ms
             FROM tenant_usage_hourly
             WHERE tenant_id = ?1
               AND (?2 IS NULL OR bucket_start_unix_secs >= ?2)
               AND (?3 IS NULL OR bucket_start_unix_secs <= ?3)
             ORDER BY bucket_start_unix_secs DESC
             LIMIT ?4",
        )?;

        let rows = stmt.query_map(params![tenant_id, from_i64, to_i64, effective_limit], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, i64>(5)?,
                row.get::<_, i64>(6)?,
                row.get::<_, i64>(7)?,
                row.get::<_, i64>(8)?,
                row.get::<_, i64>(9)?,
                row.get::<_, i64>(10)?,
                row.get::<_, i64>(11)?,
                row.get::<_, i64>(12)?,
                row.get::<_, i64>(13)?,
            ))
        })?;

        let mut buckets = Vec::new();
        for row in rows {
            let (
                bucket_start,
                jobs_executed,
                jobs_failed,
                remote_cpu_ms,
                remote_wall_ms,
                private_ac_hits,
                public_ac_hits,
                ac_misses,
                c_ac_hits,
                c_ac_misses,
                cas_upload_bytes,
                cas_download_bytes,
                peak_private_cas_bytes,
                active_compile_ms,
            ) = row?;
            let counters = UsageCounters {
                jobs_executed: nonneg_i64_to_u64(jobs_executed, "jobs_executed")?,
                jobs_failed: nonneg_i64_to_u64(jobs_failed, "jobs_failed")?,
                remote_cpu_ms: nonneg_i64_to_u64(remote_cpu_ms, "remote_cpu_ms")?,
                remote_wall_ms: nonneg_i64_to_u64(remote_wall_ms, "remote_wall_ms")?,
                private_ac_hits: nonneg_i64_to_u64(private_ac_hits, "private_ac_hits")?,
                public_ac_hits: nonneg_i64_to_u64(public_ac_hits, "public_ac_hits")?,
                ac_misses: nonneg_i64_to_u64(ac_misses, "ac_misses")?,
                c_ac_hits: nonneg_i64_to_u64(c_ac_hits, "c_ac_hits")?,
                c_ac_misses: nonneg_i64_to_u64(c_ac_misses, "c_ac_misses")?,
                cas_upload_bytes: nonneg_i64_to_u64(cas_upload_bytes, "cas_upload_bytes")?,
                cas_download_bytes: nonneg_i64_to_u64(cas_download_bytes, "cas_download_bytes")?,
                peak_private_cas_bytes: nonneg_i64_to_u64(
                    peak_private_cas_bytes,
                    "peak_private_cas_bytes",
                )?,
                active_compile_ms: nonneg_i64_to_u64(active_compile_ms, "active_compile_ms")?,
            };
            buckets.push((
                nonneg_i64_to_u64(bucket_start, "bucket_start_unix_secs")?,
                counters,
            ));
        }

        buckets.reverse();

        let mut totals = UsageCounters::default();
        for (_, bucket) in &buckets {
            totals.merge_from(bucket);
        }

        Ok((totals, buckets))
    }

    /// Returns `(private_ac_hits + public_ac_hits, ac_misses)` accumulated in-memory
    /// since this `UsageStore` was opened.
    pub fn live_tenant_ac_counts(&self, tenant_id: &str) -> (u64, u64) {
        if tenant_id.is_empty() {
            return (0, 0);
        }
        let Ok(session) = self.session_totals.lock() else {
            return (0, 0);
        };
        session
            .get(tenant_id)
            .map(|c| {
                (
                    c.private_ac_hits.saturating_add(c.public_ac_hits),
                    c.ac_misses,
                )
            })
            .unwrap_or((0, 0))
    }

    /// Returns a snapshot of all per-tenant session totals accumulated since open.
    pub fn snapshot_all_totals(&self) -> HashMap<String, UsageCounters> {
        self.session_totals
            .lock()
            .map(|s| s.clone())
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usage_store_rollup_flush_query_peak_and_reload() {
        // In-memory store supports flush & query identically.
        let mem = UsageStore::in_memory();
        mem.record_job("acme", false, 1500, 400);
        mem.record_ac_hit("acme", false);
        mem.record_ac_hit("acme", true);
        mem.record_ac_miss("acme");
        mem.record_c_ac_hit("acme");
        mem.record_cas_upload("acme", 1024);
        mem.record_cas_download("acme", 2048);
        mem.record_peak_private_cas_bytes("acme", 5000);
        mem.record_peak_private_cas_bytes("acme", 3000);
        assert_eq!(mem.live_tenant_ac_counts("acme"), (2, 1));
        assert_eq!(mem.live_tenant_ac_counts("missing"), (0, 0));

        let (mem_totals, mem_buckets) = mem.query_usage("acme", None, None, 0).unwrap();
        assert_eq!(mem_buckets.len(), 1);
        assert_eq!(mem_totals.jobs_executed, 1);
        assert_eq!(mem_totals.jobs_failed, 0);
        assert_eq!(mem_totals.remote_cpu_ms, 1500);
        assert_eq!(mem_totals.remote_wall_ms, 400);
        assert_eq!(mem_totals.private_ac_hits, 1);
        assert_eq!(mem_totals.public_ac_hits, 1);
        assert_eq!(mem_totals.ac_misses, 1);
        assert_eq!(mem_totals.c_ac_hits, 1);
        assert_eq!(mem_totals.cas_upload_bytes, 1024);
        assert_eq!(mem_totals.cas_download_bytes, 2048);
        assert_eq!(mem_totals.peak_private_cas_bytes, 5000);
        assert_eq!(
            mem.snapshot_all_totals().get("acme"),
            Some(&mem_totals)
        );

        // File-backed store checks permissions, multi-bucket queries, overflow protection, and reload.
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("coordinator").join("usage.db");
        let store = UsageStore::open(&db_path).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Reject > i64::MAX filters.
        let too_big = (i64::MAX as u64) + 1;
        assert!(store.query_usage("acme", Some(too_big), None, 0).is_err());
        assert!(store.query_usage("acme", None, Some(too_big), 0).is_err());

        // Aggregate multiple updates into distinct hourly buckets.
        let h1 = 1_700_000_400u64; // 1700000400 / 3600 * 3600 = 1700000400? Let's use exact multiples.
        let b1 = hour_bucket_start(h1);
        let b2 = b1 + 3600;
        let b3 = b1 + 7200;
        let b4 = b1 + 10_800;

        store.apply_update("acme", b1, |c| {
            c.jobs_executed += 1;
            c.remote_cpu_ms += 100;
            c.peak_private_cas_bytes = c.peak_private_cas_bytes.max(1000);
        });
        store.apply_update("acme", b1, |c| {
            c.jobs_executed += 2;
            c.jobs_failed += 1;
            c.remote_cpu_ms += 250;
            c.remote_wall_ms += 80;
            c.peak_private_cas_bytes = c.peak_private_cas_bytes.max(700);
        });
        assert_eq!(store.flush().unwrap(), 1);
        assert_eq!(store.flush().unwrap(), 0);

        store.apply_update("acme", b2, |c| {
            c.jobs_executed += 1;
            c.private_ac_hits += 3;
            c.peak_private_cas_bytes = c.peak_private_cas_bytes.max(4000);
        });
        store.apply_update("acme", b3, |c| {
            c.public_ac_hits += 2;
            c.ac_misses += 5;
            c.c_ac_hits += 4;
            c.cas_upload_bytes += 512;
            c.cas_download_bytes += 256;
            c.peak_private_cas_bytes = c.peak_private_cas_bytes.max(2500);
        });
        store.apply_update("acme", b4, |c| {
            c.jobs_executed += 1;
            c.remote_cpu_ms += 500;
            c.peak_private_cas_bytes = c.peak_private_cas_bytes.max(1500);
        });
        // Another tenant stays isolated.
        store.apply_update("globex", b2, |c| {
            c.jobs_executed += 9;
        });

        // Query all 4 buckets: chronological ASC order & totals.
        let (totals_all, buckets_all) = store.query_usage("acme", None, None, 0).unwrap();
        assert_eq!(
            buckets_all.iter().map(|(ts, _)| *ts).collect::<Vec<_>>(),
            vec![b1, b2, b3, b4]
        );
        assert_eq!(totals_all.jobs_executed, 5);
        assert_eq!(totals_all.jobs_failed, 1);
        assert_eq!(totals_all.remote_cpu_ms, 850);
        assert_eq!(totals_all.remote_wall_ms, 80);
        assert_eq!(totals_all.private_ac_hits, 3);
        assert_eq!(totals_all.public_ac_hits, 2);
        assert_eq!(totals_all.ac_misses, 5);
        assert_eq!(totals_all.c_ac_hits, 4);
        assert_eq!(totals_all.cas_upload_bytes, 512);
        assert_eq!(totals_all.cas_download_bytes, 256);
        assert_eq!(totals_all.peak_private_cas_bytes, 4000);

        // Inclusive [from, to] range query.
        let (totals_mid, buckets_mid) = store
            .query_usage("acme", Some(b2), Some(b3), 0)
            .unwrap();
        assert_eq!(
            buckets_mid.iter().map(|(ts, _)| *ts).collect::<Vec<_>>(),
            vec![b2, b3]
        );
        assert_eq!(totals_mid.jobs_executed, 1);
        assert_eq!(totals_mid.private_ac_hits, 3);
        assert_eq!(totals_mid.public_ac_hits, 2);
        assert_eq!(totals_mid.peak_private_cas_bytes, 4000);

        // limit_buckets returns the MOST RECENT N buckets in chronological ASC order.
        let (totals_recent, buckets_recent) = store.query_usage("acme", None, None, 2).unwrap();
        assert_eq!(
            buckets_recent.iter().map(|(ts, _)| *ts).collect::<Vec<_>>(),
            vec![b3, b4]
        );
        assert_eq!(totals_recent.jobs_executed, 1);
        assert_eq!(totals_recent.remote_cpu_ms, 500);
        assert_eq!(totals_recent.peak_private_cas_bytes, 2500);

        // Saturating SQL overflow protection on repeated flushes.
        let b_ov = b1 + 14_400;
        store.apply_update("overflow_tenant", b_ov, |c| {
            c.remote_cpu_ms = (i64::MAX as u64) - 10;
            c.cas_upload_bytes = u64::MAX;
        });
        assert_eq!(store.flush().unwrap(), 1);
        store.apply_update("overflow_tenant", b_ov, |c| {
            c.remote_cpu_ms = 500;
            c.cas_upload_bytes = 500;
        });
        let (ov_totals, ov_buckets) = store
            .query_usage("overflow_tenant", None, None, 0)
            .unwrap();
        assert_eq!(ov_buckets.len(), 1);
        assert_eq!(ov_totals.remote_cpu_ms, i64::MAX as u64);
        assert_eq!(ov_totals.cas_upload_bytes, i64::MAX as u64);

        // Unflushed pending update is flushed on Drop and persists across reopen.
        store.apply_update("acme", b4, |c| {
            c.remote_cpu_ms += 150;
            c.peak_private_cas_bytes = 9000;
        });
        drop(store);

        let reloaded = UsageStore::open(&db_path).unwrap();
        // Session cache starts empty on reopen.
        assert_eq!(reloaded.live_tenant_ac_counts("acme"), (0, 0));
        assert!(reloaded.snapshot_all_totals().is_empty());

        let (reloaded_totals, reloaded_buckets) =
            reloaded.query_usage("acme", None, None, 0).unwrap();
        assert_eq!(reloaded_buckets.len(), 4);
        assert_eq!(reloaded_totals.remote_cpu_ms, 1000);
        assert_eq!(reloaded_totals.peak_private_cas_bytes, 9000);
        assert_eq!(reloaded_buckets[3].1.peak_private_cas_bytes, 9000);

        // Empty limit defaults to 168, and large limit caps at 2160.
        let cap_store = UsageStore::in_memory();
        for i in 0..2200u64 {
            cap_store.apply_update("cap_tenant", i * 3600, |c| {
                c.jobs_executed = 1;
            });
        }
        let (cap_def_totals, cap_def_buckets) =
            cap_store.query_usage("cap_tenant", None, None, 0).unwrap();
        assert_eq!(cap_def_buckets.len(), 168);
        assert_eq!(cap_def_totals.jobs_executed, 168);
        assert_eq!(cap_def_buckets.first().unwrap().0, (2200 - 168) * 3600);
        assert_eq!(cap_def_buckets.last().unwrap().0, 2199 * 3600);

        let (cap_max_totals, cap_max_buckets) =
            cap_store.query_usage("cap_tenant", None, None, 5000).unwrap();
        assert_eq!(cap_max_buckets.len(), 2160);
        assert_eq!(cap_max_totals.jobs_executed, 2160);
        assert_eq!(cap_max_buckets.first().unwrap().0, (2200 - 2160) * 3600);
        assert_eq!(cap_max_buckets.last().unwrap().0, 2199 * 3600);

        // Rollback-on-error preserves pending buckets when SQLite write fails.
        reloaded.apply_update("rollback_tenant", b1, |c| {
            c.jobs_executed = 7;
        });
        {
            let conn = reloaded.db.lock().unwrap();
            conn.execute("DROP TABLE tenant_usage_hourly", []).unwrap();
        }
        assert!(reloaded.flush().is_err());
        let pending_after_err = reloaded.pending.lock().unwrap();
        assert_eq!(
            pending_after_err
                .get(&("rollback_tenant".to_string(), b1))
                .map(|c| c.jobs_executed),
            Some(7)
        );
    }

    #[test]
    fn c_ac_misses_persists_and_migrates_legacy_usage_db() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("legacy_usage.db");

        // Create a pre-M10a `tenant_usage_hourly` table without `c_ac_misses`.
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "
                CREATE TABLE tenant_usage_hourly (
                    tenant_id TEXT NOT NULL,
                    bucket_start_unix_secs INTEGER NOT NULL,
                    jobs_executed INTEGER NOT NULL DEFAULT 0,
                    jobs_failed INTEGER NOT NULL DEFAULT 0,
                    remote_cpu_ms INTEGER NOT NULL DEFAULT 0,
                    remote_wall_ms INTEGER NOT NULL DEFAULT 0,
                    private_ac_hits INTEGER NOT NULL DEFAULT 0,
                    public_ac_hits INTEGER NOT NULL DEFAULT 0,
                    ac_misses INTEGER NOT NULL DEFAULT 0,
                    c_ac_hits INTEGER NOT NULL DEFAULT 0,
                    cas_upload_bytes INTEGER NOT NULL DEFAULT 0,
                    cas_download_bytes INTEGER NOT NULL DEFAULT 0,
                    peak_private_cas_bytes INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (tenant_id, bucket_start_unix_secs)
                );
                INSERT INTO tenant_usage_hourly (
                    tenant_id, bucket_start_unix_secs, c_ac_hits
                ) VALUES ('acme', 1700002800, 5);
                ",
            )
            .unwrap();
        }

        // Reopen via UsageStore::open -> runs ALTER TABLE migration.
        let store = UsageStore::open(&db_path).unwrap();
        store.record_c_ac_hit("acme");
        store.record_c_ac_hit("acme");
        store.record_c_ac_miss("acme");
        store.record_c_ac_miss("acme");
        store.record_c_ac_miss("acme");
        assert!(store.flush().unwrap() >= 1);

        let (totals, buckets) = store.query_usage("acme", None, None, 0).unwrap();
        assert_eq!(totals.c_ac_hits, 7);
        assert_eq!(totals.c_ac_misses, 3);
        assert_eq!(buckets[0].0, 1700002800);
        assert_eq!(buckets[0].1.c_ac_hits, 5);
        assert_eq!(buckets[0].1.c_ac_misses, 0);

        drop(store);

        // Reopen again and verify totals persist and migration is idempotent.
        let reopened = UsageStore::open(&db_path).unwrap();
        let (reloaded_totals, _) = reopened.query_usage("acme", None, None, 0).unwrap();
        assert_eq!(reloaded_totals.c_ac_hits, 7);
        assert_eq!(reloaded_totals.c_ac_misses, 3);
    }

    #[test]
    fn usage_schema_migration_adds_active_compile_ms_column() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("pre_trial_usage.db");

        // Create a pre-trial `tenant_usage_hourly` table without `active_compile_ms`.
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "
                CREATE TABLE tenant_usage_hourly (
                    tenant_id TEXT NOT NULL,
                    bucket_start_unix_secs INTEGER NOT NULL,
                    jobs_executed INTEGER NOT NULL DEFAULT 0,
                    jobs_failed INTEGER NOT NULL DEFAULT 0,
                    remote_cpu_ms INTEGER NOT NULL DEFAULT 0,
                    remote_wall_ms INTEGER NOT NULL DEFAULT 0,
                    private_ac_hits INTEGER NOT NULL DEFAULT 0,
                    public_ac_hits INTEGER NOT NULL DEFAULT 0,
                    ac_misses INTEGER NOT NULL DEFAULT 0,
                    c_ac_hits INTEGER NOT NULL DEFAULT 0,
                    c_ac_misses INTEGER NOT NULL DEFAULT 0,
                    cas_upload_bytes INTEGER NOT NULL DEFAULT 0,
                    cas_download_bytes INTEGER NOT NULL DEFAULT 0,
                    peak_private_cas_bytes INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (tenant_id, bucket_start_unix_secs)
                );
                INSERT INTO tenant_usage_hourly (
                    tenant_id, bucket_start_unix_secs, remote_cpu_ms, remote_wall_ms
                ) VALUES ('acme', 1700002800, 900, 450);
                ",
            )
            .unwrap();
        }

        let store = UsageStore::open(&db_path).unwrap();
        store.apply_update("acme", 1_700_002_800, |c| {
            c.active_compile_ms += 321;
        });
        store.apply_update("acme", 1_700_006_400, |c| {
            c.active_compile_ms += 679;
        });
        assert_eq!(store.flush().unwrap(), 2);

        let (totals, buckets) = store.query_usage("acme", None, None, 0).unwrap();
        assert_eq!(buckets.len(), 2);
        assert_eq!(buckets[0].1.remote_cpu_ms, 900);
        assert_eq!(buckets[0].1.active_compile_ms, 321);
        assert_eq!(buckets[1].1.active_compile_ms, 679);
        assert_eq!(totals.active_compile_ms, 1000);

        drop(store);

        // Reopen again to verify idempotency and persistence.
        let reopened = UsageStore::open(&db_path).unwrap();
        let (reloaded_totals, _) = reopened.query_usage("acme", None, None, 0).unwrap();
        assert_eq!(reloaded_totals.active_compile_ms, 1000);
        assert_eq!(reloaded_totals.remote_cpu_ms, 900);
    }
}
