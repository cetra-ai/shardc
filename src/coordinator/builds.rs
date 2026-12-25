use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use anyhow::Context;
use rusqlite::{Connection, OptionalExtension, params};

use crate::proto::{
    BuildAggregatesProto, BuildScriptEventProto, BuildScriptOutcomeProto, BuildScriptSummaryProto,
    BuildScriptTier, BuildSourceProto, BuildStatusProto, BuildSummaryProto, CrateKindProto,
    CrateOutcomeProto, CrateSpanProto, DtltoJobTelemetry, ReportBuildRequest,
};
use crate::telemetry::{
    BUILD_RETENTION_SECS, MAX_BUILD_SCRIPT_EVENTS, MAX_BUILD_SPANS, MAX_BUILDS_PER_TENANT,
    MAX_COMMAND_STR_BYTES, MAX_CRATE_VERSION_BYTES, MAX_METADATA_STR_BYTES, MAX_REASON_STR_BYTES,
    MAX_STDERR_SNIPPET_BYTES, scrub_secrets_and_paths,
};

const DEFAULT_REPORT_RATE_LIMIT_BURST: f64 = 30.0;
const DEFAULT_REPORT_RATE_LIMIT_REFILL_PER_SEC: f64 = 0.5;
const DEFAULT_LIST_LIMIT: u32 = 50;
const MAX_LIST_LIMIT: u32 = 200;
const MAX_BUILD_WALL_MS: u64 = 86_400_000;
const MAX_BUILD_ESTIMATED_LOCAL_MS: u64 = 86_400_000 * 1024;
const MAX_THIN_TARGET_BYTES_SKIPPED: u64 = 100 * 1024 * 1024 * 1024;
const MAX_COUNT_MAP_KEYS: usize = 32;
const MAX_DEPS_PER_SPAN: usize = 256;
pub const MAX_LIST_CURSOR_BYTES: usize = 512;

const BUILDS_SCHEMA_SQL: &str = "
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA busy_timeout = 5000;

CREATE TABLE IF NOT EXISTS builds (
    tenant_id TEXT NOT NULL,
    build_id TEXT NOT NULL,
    repo TEXT NOT NULL,
    branch TEXT NOT NULL,
    commit_sha TEXT NOT NULL,
    command TEXT NOT NULL,
    source INTEGER NOT NULL,
    status INTEGER NOT NULL,
    started_at_unix_ms INTEGER NOT NULL,
    wall_ms INTEGER NOT NULL,
    estimated_local_ms INTEGER NOT NULL,
    cache_hits INTEGER NOT NULL,
    total_crates INTEGER NOT NULL,
    thin_target_bytes_skipped INTEGER NOT NULL,
    peak_cores INTEGER NOT NULL,
    crate_names_index TEXT NOT NULL,
    spans_json TEXT NOT NULL,
    offload_category_counts_json TEXT NOT NULL DEFAULT '{}',
    fallback_reason_counts_json TEXT NOT NULL DEFAULT '{}',
    client_version TEXT NOT NULL DEFAULT '',
    build_script_summary_json TEXT NOT NULL DEFAULT '',
    build_script_events_json TEXT NOT NULL DEFAULT '[]',
    dtlto_summary_json TEXT NOT NULL DEFAULT '',
    created_at_unix_secs INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, build_id)
);
CREATE INDEX IF NOT EXISTS idx_builds_tenant_started
    ON builds(tenant_id, started_at_unix_ms DESC);
CREATE INDEX IF NOT EXISTS idx_builds_created_at
    ON builds(created_at_unix_secs);
CREATE INDEX IF NOT EXISTS idx_builds_started
    ON builds(started_at_unix_ms DESC);
CREATE INDEX IF NOT EXISTS idx_builds_status_started
    ON builds(status, started_at_unix_ms DESC);
CREATE INDEX IF NOT EXISTS idx_builds_tenant_started_keyset
    ON builds(tenant_id, started_at_unix_ms DESC, build_id DESC);
CREATE INDEX IF NOT EXISTS idx_builds_started_keyset
    ON builds(started_at_unix_ms DESC, build_id DESC, tenant_id DESC);
CREATE INDEX IF NOT EXISTS idx_builds_status_started_keyset
    ON builds(status, started_at_unix_ms DESC, build_id DESC, tenant_id DESC);
";

const LIST_ALL_TENANTS_SQL: &str = "
SELECT
    build_id,
    tenant_id,
    repo,
    branch,
    commit_sha,
    command,
    source,
    status,
    started_at_unix_ms,
    wall_ms,
    estimated_local_ms,
    cache_hits,
    total_crates,
    thin_target_bytes_skipped,
    peak_cores,
    offload_category_counts_json,
    fallback_reason_counts_json,
    client_version,
    build_script_summary_json,
    dtlto_summary_json
 FROM builds
 WHERE (?1 IS NULL OR started_at_unix_ms >= ?1)
   AND (?2 IS NULL OR source = ?2)
   AND (?3 IS NULL OR (
       tenant_id LIKE ?3 ESCAPE '\\'
       OR repo LIKE ?3 ESCAPE '\\'
       OR branch LIKE ?3 ESCAPE '\\'
       OR commit_sha LIKE ?3 ESCAPE '\\'
       OR command LIKE ?3 ESCAPE '\\'
       OR crate_names_index LIKE ?3 ESCAPE '\\'
   ))
   AND (
       ?4 IS NULL
       OR started_at_unix_ms < ?4
       OR (started_at_unix_ms = ?4 AND build_id < ?5)
       OR (started_at_unix_ms = ?4 AND build_id = ?5 AND tenant_id < ?6)
   )
 ORDER BY started_at_unix_ms DESC, build_id DESC, tenant_id DESC
 LIMIT ?7";

const LIST_ALL_TENANTS_BY_STATUS_SQL: &str = "
SELECT
    build_id,
    tenant_id,
    repo,
    branch,
    commit_sha,
    command,
    source,
    status,
    started_at_unix_ms,
    wall_ms,
    estimated_local_ms,
    cache_hits,
    total_crates,
    thin_target_bytes_skipped,
    peak_cores,
    offload_category_counts_json,
    fallback_reason_counts_json,
    client_version,
    build_script_summary_json,
    dtlto_summary_json
 FROM builds
 WHERE status = ?1
   AND (?2 IS NULL OR started_at_unix_ms >= ?2)
   AND (?3 IS NULL OR source = ?3)
   AND (?4 IS NULL OR (
       tenant_id LIKE ?4 ESCAPE '\\'
       OR repo LIKE ?4 ESCAPE '\\'
       OR branch LIKE ?4 ESCAPE '\\'
       OR commit_sha LIKE ?4 ESCAPE '\\'
       OR command LIKE ?4 ESCAPE '\\'
       OR crate_names_index LIKE ?4 ESCAPE '\\'
   ))
   AND (
       ?5 IS NULL
       OR started_at_unix_ms < ?5
       OR (started_at_unix_ms = ?5 AND build_id < ?6)
       OR (started_at_unix_ms = ?5 AND build_id = ?6 AND tenant_id < ?7)
   )
 ORDER BY started_at_unix_ms DESC, build_id DESC, tenant_id DESC
 LIMIT ?8";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListBuildsCursor {
    pub started_at_unix_ms: i64,
    pub build_id: String,
    pub tenant_id: String,
}

#[derive(Debug, Clone)]
pub struct ListBuildsPage {
    pub builds: Vec<BuildSummaryProto>,
    pub aggregates: BuildAggregatesProto,
    pub next_cursor: Option<String>,
    pub has_more: bool,
}

#[derive(Debug, Clone)]
pub struct BuildDetail {
    pub summary: BuildSummaryProto,
    pub spans: Vec<CrateSpanProto>,
    pub build_script_events: Vec<BuildScriptEventProto>,
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    let bytes = s.as_bytes();
    if bytes.len() % 2 != 0 {
        return Err("invalid hex length".to_string());
    }
    let nibble = |b: u8| -> Result<u8, String> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => Err("invalid hex character".to_string()),
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.chunks_exact(2) {
        let hi = nibble(chunk[0])?;
        let lo = nibble(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

pub fn encode_list_builds_cursor(cursor: &ListBuildsCursor) -> String {
    format!(
        "v1:{}:{}:{}",
        cursor.started_at_unix_ms,
        encode_hex_lower(cursor.build_id.as_bytes()),
        encode_hex_lower(cursor.tenant_id.as_bytes()),
    )
}

pub fn decode_list_builds_cursor(raw: &str) -> Result<ListBuildsCursor, String> {
    if raw.is_empty() || raw.len() > MAX_LIST_CURSOR_BYTES {
        return Err(format!("cursor must be 1..={MAX_LIST_CURSOR_BYTES} bytes"));
    }
    let mut parts = raw.split(':');
    let version = parts.next().unwrap_or("");
    let ts_str = parts.next().ok_or_else(|| "malformed cursor".to_string())?;
    let build_hex = parts.next().ok_or_else(|| "malformed cursor".to_string())?;
    let tenant_hex = parts.next().ok_or_else(|| "malformed cursor".to_string())?;
    if parts.next().is_some() || version != "v1" {
        return Err("unsupported or malformed cursor".to_string());
    }
    let started_at_unix_ms: i64 = ts_str
        .parse()
        .map_err(|_| "invalid cursor timestamp".to_string())?;
    if started_at_unix_ms < 0 {
        return Err("negative cursor timestamp".to_string());
    }
    let build_bytes = decode_hex(build_hex)?;
    let build_id =
        String::from_utf8(build_bytes).map_err(|_| "non-utf8 build_id in cursor".to_string())?;
    if build_id.is_empty() {
        return Err("empty build_id in cursor".to_string());
    }
    let tenant_bytes = decode_hex(tenant_hex)?;
    let tenant_id = String::from_utf8(tenant_bytes)
        .map_err(|_| "non-utf8 tenant_id in cursor".to_string())?;
    if tenant_id.is_empty() {
        return Err("empty tenant_id in cursor".to_string());
    }
    Ok(ListBuildsCursor {
        started_at_unix_ms,
        build_id,
        tenant_id,
    })
}

fn paginate_builds(
    mut builds: Vec<BuildSummaryProto>,
    effective_limit: u32,
    aggregates: BuildAggregatesProto,
) -> ListBuildsPage {
    let limit_usize = effective_limit as usize;
    let has_more = builds.len() > limit_usize;
    if has_more {
        builds.truncate(limit_usize);
    }
    let next_cursor = if has_more {
        builds.last().map(|b| {
            encode_list_builds_cursor(&ListBuildsCursor {
                started_at_unix_ms: b.started_at_unix_ms as i64,
                build_id: b.build_id.clone(),
                tenant_id: b.tenant_id.clone(),
            })
        })
    } else {
        None
    };
    ListBuildsPage {
        builds,
        aggregates,
        next_cursor,
        has_more,
    }
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StoredDtltoTelemetry {
    #[serde(default)]
    pub jobs: u64,
    #[serde(default)]
    pub hits: u64,
    #[serde(default)]
    pub misses: u64,
    #[serde(default)]
    pub wall_ms: u64,
    #[serde(default)]
    pub local_fallback_jobs: u64,
    #[serde(default)]
    pub fallback_reason: String,
    #[serde(default)]
    pub stage_ms: u64,
    #[serde(default)]
    pub thin_link_ms: u64,
    #[serde(default)]
    pub parse_dist_ms: u64,
    #[serde(default)]
    pub s3_upload_ms: u64,
    #[serde(default)]
    pub materialize_ms: u64,
    #[serde(default)]
    pub final_link_ms: u64,
    #[serde(default)]
    pub prelink_hit: bool,
    #[serde(default)]
    pub prelink_miss_reason: String,
    #[serde(default)]
    pub used_mold: bool,
    #[serde(default)]
    pub coord_head_ms: u64,
    #[serde(default)]
    pub fleet_compute_ms: u64,
    #[serde(default)]
    pub slowest_task_ms: u64,
    #[serde(default)]
    pub slowest_bc_name: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct StoredCrateSpan {
    crate_name: String,
    kind: i32,
    outcome: i32,
    start_ms: u64,
    duration_ms: u64,
    estimated_local_ms: u64,
    fallback_reason: String,
    stderr_snippet: String,
    fix_hint: String,
    #[serde(default)]
    target_triple: String,
    #[serde(default)]
    link_mode: String,
    #[serde(default)]
    shadow_proc_macro_count: u32,
    #[serde(default)]
    offload_category: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    dep_indices: Vec<u32>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    upload_ms: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    queue_ms: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    compile_ms: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    download_ms: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    download_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dtlto_telemetry: Option<StoredDtltoTelemetry>,
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
struct StoredBuildScriptSummary {
    #[serde(default)]
    local_hits: u32,
    #[serde(default)]
    remote_hits: u32,
    #[serde(default)]
    inline_fast_path_hits: u32,
    #[serde(default)]
    misses: u32,
    #[serde(default)]
    published: u32,
    #[serde(default)]
    bypasses: u32,
    #[serde(default)]
    disqualifications: u32,
    #[serde(default)]
    tier1_hits: u32,
    #[serde(default)]
    tier2_hits: u32,
    #[serde(default)]
    disqualification_reasons: HashMap<String, u32>,
    #[serde(default)]
    bypass_reasons: HashMap<String, u32>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct StoredBuildScriptEvent {
    crate_name: String,
    #[serde(default)]
    crate_version: String,
    #[serde(default)]
    tier: i32,
    #[serde(default)]
    outcome: i32,
    #[serde(default)]
    reason_code: String,
    #[serde(default)]
    duration_ms: u64,
}

struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
}

/// Durable SQLite build telemetry store (`builds.db`) with per-tenant `ReportBuild` rate limiting.
pub struct BuildStore {
    db: Mutex<Connection>,
    rate_limiters: Mutex<HashMap<String, TokenBucket>>,
    rate_limit_burst: f64,
    rate_limit_refill_per_sec: f64,
}

impl fmt::Debug for BuildStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let tracked_tenants = self.rate_limiters.lock().map(|m| m.len()).unwrap_or(0);
        f.debug_struct("BuildStore")
            .field("tracked_tenants", &tracked_tenants)
            .field("rate_limit_burst", &self.rate_limit_burst)
            .field("rate_limit_refill_per_sec", &self.rate_limit_refill_per_sec)
            .finish()
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn clamp_u64_to_i64(val: u64) -> i64 {
    val.min(i64::MAX as u64) as i64
}

fn nonneg_i64_to_u64(val: i64, field: &str) -> anyhow::Result<u64> {
    u64::try_from(val).with_context(|| format!("negative {field} ({val}) in builds"))
}

fn nonneg_i64_to_u32(val: i64, field: &str) -> anyhow::Result<u32> {
    let as_u64 = nonneg_i64_to_u64(val, field)?;
    Ok(u32::try_from(as_u64).unwrap_or(u32::MAX))
}

fn normalize_build_source(raw: i32) -> i32 {
    if BuildSourceProto::try_from(raw).is_ok() {
        raw
    } else {
        BuildSourceProto::BuildSourceUnspecified as i32
    }
}

fn normalize_build_status(raw: i32) -> i32 {
    if BuildStatusProto::try_from(raw).is_ok() {
        raw
    } else {
        BuildStatusProto::BuildStatusUnspecified as i32
    }
}

fn normalize_crate_kind(raw: i32) -> i32 {
    if CrateKindProto::try_from(raw).is_ok() {
        raw
    } else {
        CrateKindProto::CrateKindUnspecified as i32
    }
}

fn normalize_crate_outcome(raw: i32) -> i32 {
    if CrateOutcomeProto::try_from(raw).is_ok() {
        raw
    } else {
        CrateOutcomeProto::CrateOutcomeUnspecified as i32
    }
}

fn normalize_build_script_tier(raw: i32) -> i32 {
    if BuildScriptTier::try_from(raw).is_ok() {
        raw
    } else {
        BuildScriptTier::Unspecified as i32
    }
}

fn normalize_build_script_outcome(raw: i32) -> i32 {
    if BuildScriptOutcomeProto::try_from(raw).is_ok() {
        raw
    } else {
        BuildScriptOutcomeProto::BuildScriptOutcomeUnspecified as i32
    }
}

fn escape_like_pattern(query: &str) -> String {
    let mut escaped = String::with_capacity(query.len() + 4);
    escaped.push('%');
    for ch in query.chars() {
        match ch {
            '\\' | '%' | '_' => {
                escaped.push('\\');
                escaped.push(ch);
            }
            other => escaped.push(other),
        }
    }
    escaped.push('%');
    escaped
}

fn migrate_builds_schema(conn: &Connection) -> anyhow::Result<()> {
    let mut stmt = conn.prepare("PRAGMA table_info(builds)")?;
    let existing_cols: std::collections::HashSet<String> = stmt
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<Result<_, _>>()?;
    if existing_cols.contains("bwob_bytes_skipped")
        && !existing_cols.contains("thin_target_bytes_skipped")
    {
        conn.execute(
            "ALTER TABLE builds RENAME COLUMN bwob_bytes_skipped TO thin_target_bytes_skipped",
            [],
        )?;
    }
    for (col, ddl) in [
        (
            "offload_category_counts_json",
            "ALTER TABLE builds ADD COLUMN offload_category_counts_json TEXT NOT NULL DEFAULT '{}'",
        ),
        (
            "fallback_reason_counts_json",
            "ALTER TABLE builds ADD COLUMN fallback_reason_counts_json TEXT NOT NULL DEFAULT '{}'",
        ),
        (
            "client_version",
            "ALTER TABLE builds ADD COLUMN client_version TEXT NOT NULL DEFAULT ''",
        ),
        (
            "build_script_summary_json",
            "ALTER TABLE builds ADD COLUMN build_script_summary_json TEXT NOT NULL DEFAULT ''",
        ),
        (
            "build_script_events_json",
            "ALTER TABLE builds ADD COLUMN build_script_events_json TEXT NOT NULL DEFAULT '[]'",
        ),
        (
            "dtlto_summary_json",
            "ALTER TABLE builds ADD COLUMN dtlto_summary_json TEXT NOT NULL DEFAULT ''",
        ),
    ] {
        if !existing_cols.contains(col) {
            conn.execute(ddl, [])?;
        }
    }
    Ok(())
}

fn sanitize_count_map(raw: &HashMap<String, u32>, cap: usize) -> HashMap<String, u32> {
    let mut merged: HashMap<String, u32> = HashMap::new();
    for (raw_key, &count) in raw {
        if count == 0 {
            continue;
        }
        let scrubbed = scrub_secrets_and_paths(raw_key, &[], MAX_REASON_STR_BYTES);
        if scrubbed.is_empty() {
            continue;
        }
        let entry = merged.entry(scrubbed).or_insert(0);
        *entry = entry.saturating_add(count);
    }
    let mut entries: Vec<(String, u32)> = merged.into_iter().collect();
    entries.sort_by(|(ka, ca), (kb, cb)| cb.cmp(ca).then_with(|| ka.cmp(kb)));
    entries.truncate(cap);
    entries.into_iter().collect()
}

fn sanitize_build_script_summary(raw: &BuildScriptSummaryProto) -> Option<StoredBuildScriptSummary> {
    let local_hits = raw.local_hits;
    let remote_hits = raw.remote_hits;
    let inline_fast_path_hits = raw.inline_fast_path_hits.min(remote_hits);
    let misses = raw.misses;
    let published = raw.published.min(misses);
    let bypasses = raw.bypasses;
    let disqualifications = raw.disqualifications;

    if local_hits == 0
        && remote_hits == 0
        && misses == 0
        && bypasses == 0
        && disqualifications == 0
    {
        return None;
    }

    let total_hits = local_hits.saturating_add(remote_hits);
    let tier1_hits = raw.tier1_hits.min(total_hits);
    let tier2_hits = raw.tier2_hits.min(total_hits.saturating_sub(tier1_hits));

    Some(StoredBuildScriptSummary {
        local_hits,
        remote_hits,
        inline_fast_path_hits,
        misses,
        published,
        bypasses,
        disqualifications,
        tier1_hits,
        tier2_hits,
        disqualification_reasons: sanitize_count_map(
            &raw.disqualification_reasons,
            MAX_COUNT_MAP_KEYS,
        ),
        bypass_reasons: sanitize_count_map(&raw.bypass_reasons, MAX_COUNT_MAP_KEYS),
    })
}

fn synthesize_build_script_summary(
    events: &[BuildScriptEventProto],
) -> Option<StoredBuildScriptSummary> {
    let mut local_hits = 0u32;
    let mut remote_hits = 0u32;
    let mut misses = 0u32;
    let mut published = 0u32;
    let mut bypasses = 0u32;
    let mut disqualifications = 0u32;
    let mut tier1_hits = 0u32;
    let mut tier2_hits = 0u32;
    let mut raw_disqualification_reasons: HashMap<String, u32> = HashMap::new();
    let mut raw_bypass_reasons: HashMap<String, u32> = HashMap::new();

    for ev in events {
        let outcome = normalize_build_script_outcome(ev.outcome);
        let tier = normalize_build_script_tier(ev.tier);
        let is_hit = match BuildScriptOutcomeProto::try_from(outcome) {
            Ok(BuildScriptOutcomeProto::BuildScriptOutcomeLocalHit) => {
                local_hits = local_hits.saturating_add(1);
                true
            }
            Ok(BuildScriptOutcomeProto::BuildScriptOutcomeRemoteHit) => {
                remote_hits = remote_hits.saturating_add(1);
                true
            }
            Ok(BuildScriptOutcomeProto::BuildScriptOutcomeMiss) => {
                misses = misses.saturating_add(1);
                false
            }
            Ok(BuildScriptOutcomeProto::BuildScriptOutcomePublished) => {
                misses = misses.saturating_add(1);
                published = published.saturating_add(1);
                false
            }
            Ok(BuildScriptOutcomeProto::BuildScriptOutcomeBypass) => {
                bypasses = bypasses.saturating_add(1);
                let reason = scrub_secrets_and_paths(&ev.reason_code, &[], MAX_REASON_STR_BYTES);
                if !reason.is_empty() {
                    let entry = raw_bypass_reasons.entry(reason).or_insert(0);
                    *entry = entry.saturating_add(1);
                }
                false
            }
            Ok(BuildScriptOutcomeProto::BuildScriptOutcomeDisqualified) => {
                disqualifications = disqualifications.saturating_add(1);
                let reason = scrub_secrets_and_paths(&ev.reason_code, &[], MAX_REASON_STR_BYTES);
                if !reason.is_empty() {
                    let entry = raw_disqualification_reasons.entry(reason).or_insert(0);
                    *entry = entry.saturating_add(1);
                }
                false
            }
            Ok(BuildScriptOutcomeProto::BuildScriptOutcomeUnspecified) | Err(_) => false,
        };
        if is_hit {
            if tier == BuildScriptTier::Tier1Portable as i32 {
                tier1_hits = tier1_hits.saturating_add(1);
            } else if tier == BuildScriptTier::Tier2Observed as i32 {
                tier2_hits = tier2_hits.saturating_add(1);
            }
        }
    }

    if local_hits == 0
        && remote_hits == 0
        && misses == 0
        && bypasses == 0
        && disqualifications == 0
    {
        return None;
    }

    Some(StoredBuildScriptSummary {
        local_hits,
        remote_hits,
        inline_fast_path_hits: 0,
        misses,
        published,
        bypasses,
        disqualifications,
        tier1_hits,
        tier2_hits,
        disqualification_reasons: sanitize_count_map(
            &raw_disqualification_reasons,
            MAX_COUNT_MAP_KEYS,
        ),
        bypass_reasons: sanitize_count_map(&raw_bypass_reasons, MAX_COUNT_MAP_KEYS),
    })
}

fn stored_summary_to_proto(s: StoredBuildScriptSummary) -> BuildScriptSummaryProto {
    BuildScriptSummaryProto {
        local_hits: s.local_hits,
        remote_hits: s.remote_hits,
        inline_fast_path_hits: s.inline_fast_path_hits,
        misses: s.misses,
        published: s.published,
        bypasses: s.bypasses,
        disqualifications: s.disqualifications,
        tier1_hits: s.tier1_hits,
        tier2_hits: s.tier2_hits,
        disqualification_reasons: s.disqualification_reasons,
        bypass_reasons: s.bypass_reasons,
    }
}

fn scrub_dtlto_ascii_128(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let scrubbed = scrub_secrets_and_paths(raw, &[], MAX_REASON_STR_BYTES);
    scrubbed
        .chars()
        .filter(|&c| c.is_ascii_graphic() || c == ' ')
        .take(128)
        .collect()
}

fn sanitize_dtlto_telemetry(raw: &DtltoJobTelemetry) -> Option<StoredDtltoTelemetry> {
    let wall_ms = raw.wall_ms.min(MAX_BUILD_WALL_MS);
    let stage_ms = raw.stage_ms.min(MAX_BUILD_WALL_MS);
    let thin_link_ms = raw.thin_link_ms.min(MAX_BUILD_WALL_MS);
    let parse_dist_ms = raw.parse_dist_ms.min(MAX_BUILD_WALL_MS);
    let s3_upload_ms = raw.s3_upload_ms.min(MAX_BUILD_WALL_MS);
    let materialize_ms = raw.materialize_ms.min(MAX_BUILD_WALL_MS);
    let final_link_ms = raw.final_link_ms.min(MAX_BUILD_WALL_MS);
    let coord_head_ms = raw.coord_head_ms.min(MAX_BUILD_WALL_MS);
    let fleet_compute_ms = raw.fleet_compute_ms.min(MAX_BUILD_WALL_MS);
    let slowest_task_ms = raw.slowest_task_ms.min(MAX_BUILD_WALL_MS);
    let fallback_reason = if raw.fallback_reason.is_empty() {
        String::new()
    } else {
        scrub_secrets_and_paths(&raw.fallback_reason, &[], MAX_REASON_STR_BYTES)
    };
    let prelink_miss_reason = scrub_dtlto_ascii_128(&raw.prelink_miss_reason);
    let slowest_bc_name = scrub_dtlto_ascii_128(&raw.slowest_bc_name);
    if raw.jobs == 0
        && raw.hits == 0
        && raw.misses == 0
        && wall_ms == 0
        && raw.local_fallback_jobs == 0
        && fallback_reason.is_empty()
        && stage_ms == 0
        && thin_link_ms == 0
        && parse_dist_ms == 0
        && s3_upload_ms == 0
        && materialize_ms == 0
        && final_link_ms == 0
        && !raw.prelink_hit
        && prelink_miss_reason.is_empty()
        && !raw.used_mold
        && coord_head_ms == 0
        && fleet_compute_ms == 0
        && slowest_task_ms == 0
        && slowest_bc_name.is_empty()
    {
        return None;
    }
    Some(StoredDtltoTelemetry {
        jobs: raw.jobs,
        hits: raw.hits,
        misses: raw.misses,
        wall_ms,
        local_fallback_jobs: raw.local_fallback_jobs,
        fallback_reason,
        stage_ms,
        thin_link_ms,
        parse_dist_ms,
        s3_upload_ms,
        materialize_ms,
        final_link_ms,
        prelink_hit: raw.prelink_hit,
        prelink_miss_reason,
        used_mold: raw.used_mold,
        coord_head_ms,
        fleet_compute_ms,
        slowest_task_ms,
        slowest_bc_name,
    })
}

fn synthesize_dtlto_summary(spans: &[CrateSpanProto]) -> Option<StoredDtltoTelemetry> {
    let mut jobs = 0u64;
    let mut hits = 0u64;
    let mut misses = 0u64;
    let mut wall_ms = 0u64;
    let mut local_fallback_jobs = 0u64;
    let mut fallback_reason = String::new();
    let mut stage_ms = 0u64;
    let mut thin_link_ms = 0u64;
    let mut parse_dist_ms = 0u64;
    let mut s3_upload_ms = 0u64;
    let mut materialize_ms = 0u64;
    let mut final_link_ms = 0u64;
    let mut prelink_hit = false;
    let mut prelink_miss_reason = String::new();
    let mut used_mold = false;
    let mut coord_head_ms = 0u64;
    let mut fleet_compute_ms = 0u64;
    let mut slowest_task_ms = 0u64;
    let mut slowest_bc_name = String::new();

    for span in spans {
        let Some(ref raw) = span.dtlto_telemetry else {
            continue;
        };
        let Some(sanitized) = sanitize_dtlto_telemetry(raw) else {
            continue;
        };
        jobs = jobs.saturating_add(sanitized.jobs);
        hits = hits.saturating_add(sanitized.hits);
        misses = misses.saturating_add(sanitized.misses);
        wall_ms = wall_ms.saturating_add(sanitized.wall_ms).min(MAX_BUILD_WALL_MS);
        local_fallback_jobs = local_fallback_jobs.saturating_add(sanitized.local_fallback_jobs);
        if fallback_reason.is_empty() && !sanitized.fallback_reason.is_empty() {
            fallback_reason = sanitized.fallback_reason;
        }
        stage_ms = stage_ms.saturating_add(sanitized.stage_ms).min(MAX_BUILD_WALL_MS);
        thin_link_ms = thin_link_ms
            .saturating_add(sanitized.thin_link_ms)
            .min(MAX_BUILD_WALL_MS);
        parse_dist_ms = parse_dist_ms
            .saturating_add(sanitized.parse_dist_ms)
            .min(MAX_BUILD_WALL_MS);
        s3_upload_ms = s3_upload_ms
            .saturating_add(sanitized.s3_upload_ms)
            .min(MAX_BUILD_WALL_MS);
        materialize_ms = materialize_ms
            .saturating_add(sanitized.materialize_ms)
            .min(MAX_BUILD_WALL_MS);
        final_link_ms = final_link_ms
            .saturating_add(sanitized.final_link_ms)
            .min(MAX_BUILD_WALL_MS);
        prelink_hit |= sanitized.prelink_hit;
        if !sanitized.prelink_miss_reason.is_empty() {
            prelink_miss_reason = sanitized.prelink_miss_reason;
        }
        used_mold |= sanitized.used_mold;
        coord_head_ms = coord_head_ms
            .saturating_add(sanitized.coord_head_ms)
            .min(MAX_BUILD_WALL_MS);
        fleet_compute_ms = fleet_compute_ms
            .saturating_add(sanitized.fleet_compute_ms)
            .min(MAX_BUILD_WALL_MS);
        if sanitized.slowest_task_ms > slowest_task_ms
            || (sanitized.slowest_task_ms == slowest_task_ms
                && slowest_bc_name.is_empty()
                && !sanitized.slowest_bc_name.is_empty())
        {
            slowest_task_ms = sanitized.slowest_task_ms;
            slowest_bc_name = sanitized.slowest_bc_name;
        }
    }

    if jobs == 0
        && hits == 0
        && misses == 0
        && wall_ms == 0
        && local_fallback_jobs == 0
        && fallback_reason.is_empty()
        && stage_ms == 0
        && thin_link_ms == 0
        && parse_dist_ms == 0
        && s3_upload_ms == 0
        && materialize_ms == 0
        && final_link_ms == 0
        && !prelink_hit
        && prelink_miss_reason.is_empty()
        && !used_mold
        && coord_head_ms == 0
        && fleet_compute_ms == 0
        && slowest_task_ms == 0
        && slowest_bc_name.is_empty()
    {
        return None;
    }

    Some(StoredDtltoTelemetry {
        jobs,
        hits,
        misses,
        wall_ms,
        local_fallback_jobs,
        fallback_reason,
        stage_ms,
        thin_link_ms,
        parse_dist_ms,
        s3_upload_ms,
        materialize_ms,
        final_link_ms,
        prelink_hit,
        prelink_miss_reason,
        used_mold,
        coord_head_ms,
        fleet_compute_ms,
        slowest_task_ms,
        slowest_bc_name,
    })
}

fn stored_dtlto_to_proto(d: StoredDtltoTelemetry) -> DtltoJobTelemetry {
    DtltoJobTelemetry {
        jobs: d.jobs,
        hits: d.hits,
        misses: d.misses,
        wall_ms: d.wall_ms,
        local_fallback_jobs: d.local_fallback_jobs,
        fallback_reason: d.fallback_reason,
        stage_ms: d.stage_ms,
        thin_link_ms: d.thin_link_ms,
        parse_dist_ms: d.parse_dist_ms,
        s3_upload_ms: d.s3_upload_ms,
        materialize_ms: d.materialize_ms,
        final_link_ms: d.final_link_ms,
        prelink_hit: d.prelink_hit,
        prelink_miss_reason: d.prelink_miss_reason,
        used_mold: d.used_mold,
        coord_head_ms: d.coord_head_ms,
        fleet_compute_ms: d.fleet_compute_ms,
        slowest_task_ms: d.slowest_task_ms,
        slowest_bc_name: d.slowest_bc_name,
        stage_breakdown: String::new(),
    }
}

fn summary_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<BuildSummaryProto> {
    let build_id: String = row.get(0)?;
    let tenant_id: String = row.get(1)?;
    let repo: String = row.get(2)?;
    let branch: String = row.get(3)?;
    let commit_sha: String = row.get(4)?;
    let command: String = row.get(5)?;
    let source: i32 = row.get(6)?;
    let status: i32 = row.get(7)?;
    let started_at_unix_ms: i64 = row.get(8)?;
    let wall_ms: i64 = row.get(9)?;
    let estimated_local_ms: i64 = row.get(10)?;
    let cache_hits: i64 = row.get(11)?;
    let total_crates: i64 = row.get(12)?;
    let thin_target_bytes_skipped: i64 = row.get(13)?;
    let peak_cores: i64 = row.get(14)?;
    let offload_category_counts_json: String = row.get(15)?;
    let fallback_reason_counts_json: String = row.get(16)?;
    let client_version: String = row.get(17)?;
    let build_script_summary_json: String = row.get(18)?;
    let dtlto_summary_json: String = row.get(19)?;
    let offload_category_counts: HashMap<String, u32> =
        serde_json::from_str(&offload_category_counts_json).unwrap_or_default();
    let fallback_reason_counts: HashMap<String, u32> =
        serde_json::from_str(&fallback_reason_counts_json).unwrap_or_default();
    let build_script_summary = if build_script_summary_json.trim().is_empty() {
        None
    } else {
        serde_json::from_str::<StoredBuildScriptSummary>(&build_script_summary_json)
            .ok()
            .map(stored_summary_to_proto)
    };
    let dtlto_summary = if dtlto_summary_json.trim().is_empty() {
        None
    } else {
        serde_json::from_str::<StoredDtltoTelemetry>(&dtlto_summary_json)
            .ok()
            .map(stored_dtlto_to_proto)
    };

    Ok(BuildSummaryProto {
        build_id,
        tenant_id,
        repo,
        branch,
        commit_sha,
        command,
        source: normalize_build_source(source),
        status: normalize_build_status(status),
        started_at_unix_ms: u64::try_from(started_at_unix_ms.max(0)).unwrap_or(0),
        wall_ms: u64::try_from(wall_ms.max(0)).unwrap_or(0),
        estimated_local_ms: u64::try_from(estimated_local_ms.max(0)).unwrap_or(0),
        cache_hits: u32::try_from(cache_hits.max(0)).unwrap_or(u32::MAX),
        total_crates: u32::try_from(total_crates.max(0)).unwrap_or(u32::MAX),
        thin_target_bytes_skipped: u64::try_from(thin_target_bytes_skipped.max(0)).unwrap_or(0),
        peak_cores: u32::try_from(peak_cores.max(0)).unwrap_or(u32::MAX),
        offload_category_counts,
        fallback_reason_counts,
        client_version,
        build_script_summary,
        dtlto_summary,
    })
}

impl BuildStore {
    /// Opens (or initializes) the file-backed SQLite build telemetry store at `path`
    /// with `0o600` permissions on Unix and WAL mode enabled.
    pub fn open(path: &Path) -> anyhow::Result<Arc<Self>> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).with_context(|| {
                format!("failed to create builds db directory {}", parent.display())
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
                        "failed to create builds db file {} with mode 0600",
                        path.display()
                    )
                })?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).with_context(|| {
                format!("failed to enforce 0600 permissions on {}", path.display())
            })?;
        }

        let conn = Connection::open(path)
            .with_context(|| format!("failed to open builds db {}", path.display()))?;
        conn.execute_batch(BUILDS_SCHEMA_SQL).with_context(|| {
            format!("failed to initialize builds schema in {}", path.display())
        })?;
        migrate_builds_schema(&conn).with_context(|| {
            format!("failed to migrate builds schema in {}", path.display())
        })?;

        Ok(Arc::new(Self {
            db: Mutex::new(conn),
            rate_limiters: Mutex::new(HashMap::new()),
            rate_limit_burst: DEFAULT_REPORT_RATE_LIMIT_BURST,
            rate_limit_refill_per_sec: DEFAULT_REPORT_RATE_LIMIT_REFILL_PER_SEC,
        }))
    }

    /// Creates an in-memory SQLite-backed build store with the default per-tenant rate limit.
    pub fn in_memory() -> Arc<Self> {
        Self::in_memory_with_rate_limit(
            DEFAULT_REPORT_RATE_LIMIT_BURST,
            DEFAULT_REPORT_RATE_LIMIT_REFILL_PER_SEC,
        )
    }

    /// Creates an in-memory SQLite-backed build store with custom token-bucket rate limit
    /// parameters for unit and E2E tests.
    pub fn in_memory_with_rate_limit(burst: f64, refill_per_sec: f64) -> Arc<Self> {
        let conn = Connection::open_in_memory().expect("failed to open in-memory builds sqlite db");
        conn.execute_batch(BUILDS_SCHEMA_SQL)
            .expect("failed to initialize in-memory builds schema");
        migrate_builds_schema(&conn).expect("failed to migrate in-memory builds schema");
        let safe_burst = if burst.is_finite() {
            burst.max(0.0)
        } else {
            0.0
        };
        let safe_refill = if refill_per_sec.is_finite() {
            refill_per_sec.max(0.0)
        } else {
            0.0
        };
        Arc::new(Self {
            db: Mutex::new(conn),
            rate_limiters: Mutex::new(HashMap::new()),
            rate_limit_burst: safe_burst,
            rate_limit_refill_per_sec: safe_refill,
        })
    }

    /// Consumes one `ReportBuild` token from `tenant_id`'s token bucket.
    /// Returns `false` if the tenant's rate cap is exhausted.
    pub fn try_consume_report_permit(&self, tenant_id: &str) -> bool {
        if self.rate_limit_burst < 1.0 {
            return false;
        }
        let Ok(mut limiters) = self.rate_limiters.lock() else {
            return false;
        };
        let now = Instant::now();
        let bucket = limiters
            .entry(tenant_id.to_string())
            .or_insert_with(|| TokenBucket {
                tokens: self.rate_limit_burst,
                last_refill: now,
            });
        let elapsed = now.saturating_duration_since(bucket.last_refill).as_secs_f64();
        bucket.tokens =
            (bucket.tokens + elapsed * self.rate_limit_refill_per_sec).min(self.rate_limit_burst);
        bucket.last_refill = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Sanitizes, validates, persists, and enforces rolling per-tenant high-watermark
    /// retention for a single reported build, returning the server-generated `build_id`.
    pub fn record_build(&self, tenant_id: &str, req: ReportBuildRequest) -> anyhow::Result<String> {
        anyhow::ensure!(!tenant_id.is_empty(), "tenant_id must not be empty");

        let build_id = format!("bld_{}", uuid::Uuid::new_v4().simple());
        let repo = scrub_secrets_and_paths(&req.repo, &[], MAX_METADATA_STR_BYTES);
        let branch = scrub_secrets_and_paths(&req.branch, &[], MAX_METADATA_STR_BYTES);
        let commit_sha = scrub_secrets_and_paths(&req.commit_sha, &[], MAX_METADATA_STR_BYTES);
        let command = scrub_secrets_and_paths(&req.command, &[], MAX_COMMAND_STR_BYTES);
        let source = normalize_build_source(req.source);
        let status = normalize_build_status(req.status);
        let mut client_version =
            crate::version::normalize_version_string(&req.client_version).unwrap_or_default();
        client_version.truncate(32);

        let started_at_unix_ms = clamp_u64_to_i64(req.started_at_unix_ms);
        let wall_ms = clamp_u64_to_i64(req.wall_ms.clamp(1, MAX_BUILD_WALL_MS));
        let estimated_local_ms = clamp_u64_to_i64(
            req.estimated_local_ms
                .clamp(1, MAX_BUILD_ESTIMATED_LOCAL_MS),
        );
        let thin_target_bytes_skipped =
            clamp_u64_to_i64(req.thin_target_bytes_skipped.min(MAX_THIN_TARGET_BYTES_SKIPPED));
        let cache_hits = i64::from(req.cache_hits.min(req.total_crates));
        let total_crates = i64::from(req.total_crates);
        let peak_cores = i64::from(req.peak_cores.min(65_536));
        let created_at_unix_secs = clamp_u64_to_i64(now_unix_secs());

        let bounded_in = &req.spans[..req.spans.len().min(4096)];
        let mut crate_names = BTreeSet::new();
        for span in bounded_in {
            let crate_name = scrub_secrets_and_paths(&span.crate_name, &[], MAX_METADATA_STR_BYTES);
            let normalized_name = crate_name.trim().to_ascii_lowercase();
            if !normalized_name.is_empty() {
                crate_names.insert(normalized_name);
            }
        }
        let offload_category_counts = if req.offload_category_counts.is_empty() {
            let mut tallied: HashMap<String, u32> = HashMap::new();
            for span in bounded_in {
                let cat = scrub_secrets_and_paths(&span.offload_category, &[], MAX_REASON_STR_BYTES);
                if !cat.is_empty() {
                    let entry = tallied.entry(cat).or_insert(0);
                    *entry = entry.saturating_add(1);
                }
            }
            sanitize_count_map(&tallied, MAX_COUNT_MAP_KEYS)
        } else {
            sanitize_count_map(&req.offload_category_counts, MAX_COUNT_MAP_KEYS)
        };
        let fallback_reason_counts = if req.fallback_reason_counts.is_empty() {
            let mut tallied: HashMap<String, u32> = HashMap::new();
            for span in bounded_in {
                if normalize_crate_outcome(span.outcome)
                    == CrateOutcomeProto::CrateOutcomeLocalFallback as i32
                {
                    let reason =
                        scrub_secrets_and_paths(&span.fallback_reason, &[], MAX_REASON_STR_BYTES);
                    if !reason.is_empty() {
                        let entry = tallied.entry(reason).or_insert(0);
                        *entry = entry.saturating_add(1);
                    }
                }
            }
            sanitize_count_map(&tallied, MAX_COUNT_MAP_KEYS)
        } else {
            sanitize_count_map(&req.fallback_reason_counts, MAX_COUNT_MAP_KEYS)
        };
        let offload_category_counts_json = serde_json::to_string(&offload_category_counts)
            .context("failed to serialize offload_category_counts")?;
        let fallback_reason_counts_json = serde_json::to_string(&fallback_reason_counts)
            .context("failed to serialize fallback_reason_counts")?;

        let selected_indices = crate::telemetry::select_priority_span_indices(
            bounded_in,
            MAX_BUILD_SPANS,
            |s| {
                normalize_crate_outcome(s.outcome)
                    == CrateOutcomeProto::CrateOutcomeCompileError as i32
            },
            |s| {
                matches!(
                    normalize_crate_kind(s.kind),
                    k if k == CrateKindProto::CrateKindBin as i32
                        || k == CrateKindProto::CrateKindTest as i32
                        || k == CrateKindProto::CrateKindRustdocTest as i32
                )
            },
            |s| s.duration_ms.min(MAX_BUILD_WALL_MS),
            |s| s.start_ms.min(MAX_BUILD_WALL_MS),
        );
        let old_to_new: HashMap<usize, u32> = selected_indices
            .iter()
            .enumerate()
            .filter_map(|(new_idx, &old_idx)| u32::try_from(new_idx).ok().map(|n| (old_idx, n)))
            .collect();
        let mut stored_spans = Vec::with_capacity(selected_indices.len());
        for (new_idx, idx) in selected_indices.into_iter().enumerate() {
            let span = &bounded_in[idx];
            let new_idx_u32 = u32::try_from(new_idx).ok();
            let mut dep_indices = Vec::new();
            if !span.dep_indices.is_empty() {
                let mut seen_deps = HashSet::new();
                for &dep in &span.dep_indices {
                    if let Some(&mapped) = old_to_new.get(&(dep as usize))
                        && Some(mapped) != new_idx_u32
                        && seen_deps.insert(mapped)
                    {
                        dep_indices.push(mapped);
                        if dep_indices.len() >= MAX_DEPS_PER_SPAN {
                            break;
                        }
                    }
                }
            }
            let crate_name = scrub_secrets_and_paths(&span.crate_name, &[], MAX_METADATA_STR_BYTES);
            stored_spans.push(StoredCrateSpan {
                crate_name,
                kind: normalize_crate_kind(span.kind),
                outcome: normalize_crate_outcome(span.outcome),
                start_ms: span.start_ms.min(MAX_BUILD_WALL_MS),
                duration_ms: span.duration_ms.min(MAX_BUILD_WALL_MS),
                estimated_local_ms: span.estimated_local_ms.min(MAX_BUILD_WALL_MS),
                fallback_reason: scrub_secrets_and_paths(
                    &span.fallback_reason,
                    &[],
                    MAX_REASON_STR_BYTES,
                ),
                stderr_snippet: scrub_secrets_and_paths(
                    &span.stderr_snippet,
                    &[],
                    MAX_STDERR_SNIPPET_BYTES,
                ),
                fix_hint: scrub_secrets_and_paths(&span.fix_hint, &[], MAX_REASON_STR_BYTES),
                target_triple: scrub_secrets_and_paths(
                    &span.target_triple,
                    &[],
                    MAX_METADATA_STR_BYTES,
                ),
                link_mode: scrub_secrets_and_paths(&span.link_mode, &[], MAX_REASON_STR_BYTES),
                shadow_proc_macro_count: span.shadow_proc_macro_count,
                offload_category: scrub_secrets_and_paths(
                    &span.offload_category,
                    &[],
                    MAX_REASON_STR_BYTES,
                ),
                dep_indices,
                upload_ms: span.upload_ms.min(MAX_BUILD_WALL_MS),
                queue_ms: span.queue_ms.min(MAX_BUILD_WALL_MS),
                compile_ms: span.compile_ms.min(MAX_BUILD_WALL_MS),
                download_ms: span.download_ms.min(MAX_BUILD_WALL_MS),
                download_bytes: span.download_bytes.min(MAX_THIN_TARGET_BYTES_SKIPPED),
                dtlto_telemetry: span
                    .dtlto_telemetry
                    .as_ref()
                    .and_then(sanitize_dtlto_telemetry),
            });
        }
        let bounded_bs_in = &req.build_script_events[..req.build_script_events.len().min(4096)];
        for ev in bounded_bs_in {
            let crate_name = scrub_secrets_and_paths(&ev.crate_name, &[], MAX_METADATA_STR_BYTES);
            let normalized_name = crate_name.trim().to_ascii_lowercase();
            if !normalized_name.is_empty() {
                crate_names.insert(normalized_name);
            }
        }
        let stored_bs_summary = req
            .build_script_summary
            .as_ref()
            .and_then(sanitize_build_script_summary)
            .or_else(|| synthesize_build_script_summary(bounded_bs_in));
        let selected_bs_indices = crate::telemetry::select_priority_build_script_event_indices(
            bounded_bs_in,
            MAX_BUILD_SCRIPT_EVENTS,
            |e| normalize_build_script_outcome(e.outcome),
            |e| e.duration_ms.min(MAX_BUILD_WALL_MS),
            |e| e.crate_name.as_str(),
        );
        let stored_bs_events: Vec<StoredBuildScriptEvent> = selected_bs_indices
            .into_iter()
            .map(|idx| {
                let ev = &bounded_bs_in[idx];
                StoredBuildScriptEvent {
                    crate_name: scrub_secrets_and_paths(
                        &ev.crate_name,
                        &[],
                        MAX_METADATA_STR_BYTES,
                    ),
                    crate_version: scrub_secrets_and_paths(
                        &ev.crate_version,
                        &[],
                        MAX_CRATE_VERSION_BYTES,
                    ),
                    tier: normalize_build_script_tier(ev.tier),
                    outcome: normalize_build_script_outcome(ev.outcome),
                    reason_code: scrub_secrets_and_paths(
                        &ev.reason_code,
                        &[],
                        MAX_REASON_STR_BYTES,
                    ),
                    duration_ms: ev.duration_ms.min(MAX_BUILD_WALL_MS),
                }
            })
            .collect();
        let build_script_summary_json = match stored_bs_summary {
            Some(ref summary) => serde_json::to_string(summary)
                .context("failed to serialize build_script_summary")?,
            None => String::new(),
        };
        let build_script_events_json = serde_json::to_string(&stored_bs_events)
            .context("failed to serialize build_script_events")?;
        let stored_dtlto_summary = req
            .dtlto_summary
            .as_ref()
            .and_then(sanitize_dtlto_telemetry)
            .or_else(|| synthesize_dtlto_summary(bounded_in));
        let dtlto_summary_json = match stored_dtlto_summary {
            Some(ref summary) => serde_json::to_string(summary)
                .context("failed to serialize dtlto_summary")?,
            None => String::new(),
        };

        let crate_names_index = crate_names.into_iter().collect::<Vec<_>>().join(" ");
        let spans_json =
            serde_json::to_string(&stored_spans).context("failed to serialize build spans")?;

        let mut conn = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("builds db mutex poisoned"))?;
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO builds (
                tenant_id,
                build_id,
                repo,
                branch,
                commit_sha,
                command,
                source,
                status,
                started_at_unix_ms,
                wall_ms,
                estimated_local_ms,
                cache_hits,
                total_crates,
                thin_target_bytes_skipped,
                peak_cores,
                crate_names_index,
                spans_json,
                created_at_unix_secs,
                offload_category_counts_json,
                fallback_reason_counts_json,
                client_version,
                build_script_summary_json,
                build_script_events_json,
                dtlto_summary_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24)",
            params![
                tenant_id,
                build_id,
                repo,
                branch,
                commit_sha,
                command,
                source,
                status,
                started_at_unix_ms,
                wall_ms,
                estimated_local_ms,
                cache_hits,
                total_crates,
                thin_target_bytes_skipped,
                peak_cores,
                crate_names_index,
                spans_json,
                created_at_unix_secs,
                offload_category_counts_json,
                fallback_reason_counts_json,
                client_version,
                build_script_summary_json,
                build_script_events_json,
                dtlto_summary_json,
            ],
        )?;

        tx.execute(
            "DELETE FROM builds
             WHERE tenant_id = ?1
               AND build_id IN (
                 SELECT build_id FROM builds
                 WHERE tenant_id = ?1
                 ORDER BY started_at_unix_ms DESC, rowid DESC
                 LIMIT -1 OFFSET ?2
               )",
            params![tenant_id, MAX_BUILDS_PER_TENANT as i64],
        )?;
        tx.commit()?;

        Ok(build_id)
    }

    /// Queries paginated/filtered build summaries and rolling `(tenant_id, from_unix_ms)`
    /// aggregates for `tenant_id`.
    pub fn list_builds(
        &self,
        tenant_id: &str,
        limit: u32,
        from_unix_ms: Option<u64>,
        status: Option<i32>,
        source: Option<i32>,
        query: Option<&str>,
        cursor: Option<&ListBuildsCursor>,
    ) -> anyhow::Result<ListBuildsPage> {
        let from_i64 = from_unix_ms
            .map(|v| {
                i64::try_from(v)
                    .map_err(|_| anyhow::anyhow!("from_unix_ms ({v}) exceeds i64::MAX"))
            })
            .transpose()?;

        let status_filter = status.filter(|&s| s != 0);
        let source_filter = source.filter(|&s| s != 0);
        let query_pattern = query
            .map(str::trim)
            .filter(|q| !q.is_empty())
            .map(escape_like_pattern);

        let effective_limit = if limit == 0 {
            DEFAULT_LIST_LIMIT
        } else {
            limit.min(MAX_LIST_LIMIT)
        };
        let fetch_limit = i64::from(effective_limit) + 1;

        let cursor_ts = cursor.map(|c| c.started_at_unix_ms);
        let cursor_bid = cursor.map(|c| c.build_id.as_str());

        let conn = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("builds db mutex poisoned"))?;

        let (total_builds_i64, total_wall_i64, total_est_i64, total_thin_target_i64, peak_burst_i64) =
            conn.query_row(
                "SELECT
                    COUNT(*),
                    COALESCE(SUM(wall_ms), 0),
                    COALESCE(SUM(estimated_local_ms), 0),
                    COALESCE(SUM(thin_target_bytes_skipped), 0),
                    COALESCE(MAX(peak_cores), 0)
                 FROM builds
                 WHERE tenant_id = ?1
                   AND (?2 IS NULL OR started_at_unix_ms >= ?2)",
                params![tenant_id, from_i64],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, i64>(4)?,
                    ))
                },
            )?;

        let aggregates = BuildAggregatesProto {
            total_builds: nonneg_i64_to_u64(total_builds_i64, "total_builds")?,
            total_wall_ms: nonneg_i64_to_u64(total_wall_i64, "total_wall_ms")?,
            total_estimated_local_ms: nonneg_i64_to_u64(
                total_est_i64,
                "total_estimated_local_ms",
            )?,
            total_thin_target_bytes_skipped: nonneg_i64_to_u64(
                total_thin_target_i64,
                "total_thin_target_bytes_skipped",
            )?,
            peak_burst_cores: nonneg_i64_to_u32(peak_burst_i64, "peak_burst_cores")?,
        };

        let mut stmt = conn.prepare(
            "SELECT
                build_id,
                tenant_id,
                repo,
                branch,
                commit_sha,
                command,
                source,
                status,
                started_at_unix_ms,
                wall_ms,
                estimated_local_ms,
                cache_hits,
                total_crates,
                thin_target_bytes_skipped,
                peak_cores,
                offload_category_counts_json,
                fallback_reason_counts_json,
                client_version,
                build_script_summary_json,
                dtlto_summary_json
             FROM builds
             WHERE tenant_id = ?1
               AND (?2 IS NULL OR started_at_unix_ms >= ?2)
               AND (?3 IS NULL OR status = ?3)
               AND (?4 IS NULL OR source = ?4)
               AND (?5 IS NULL OR (
                   repo LIKE ?5 ESCAPE '\\'
                   OR branch LIKE ?5 ESCAPE '\\'
                   OR commit_sha LIKE ?5 ESCAPE '\\'
                   OR command LIKE ?5 ESCAPE '\\'
                   OR crate_names_index LIKE ?5 ESCAPE '\\'
               ))
               AND (
                   ?6 IS NULL
                   OR started_at_unix_ms < ?6
                   OR (started_at_unix_ms = ?6 AND build_id < ?7)
               )
             ORDER BY started_at_unix_ms DESC, build_id DESC
             LIMIT ?8",
        )?;

        let rows = stmt.query_map(
            params![
                tenant_id,
                from_i64,
                status_filter,
                source_filter,
                query_pattern,
                cursor_ts,
                cursor_bid,
                fetch_limit
            ],
            summary_from_row,
        )?;

        let mut builds = Vec::new();
        for row in rows {
            builds.push(row?);
        }

        Ok(paginate_builds(builds, effective_limit, aggregates))
    }

    /// Queries paginated/filtered build summaries and rolling `from_unix_ms` aggregates
    /// across all tenants (admin cross-tenant view).
    pub fn list_builds_all_tenants(
        &self,
        limit: u32,
        from_unix_ms: Option<u64>,
        status: Option<i32>,
        source: Option<i32>,
        query: Option<&str>,
        cursor: Option<&ListBuildsCursor>,
    ) -> anyhow::Result<ListBuildsPage> {
        let from_i64 = from_unix_ms
            .map(|v| {
                i64::try_from(v)
                    .map_err(|_| anyhow::anyhow!("from_unix_ms ({v}) exceeds i64::MAX"))
            })
            .transpose()?;

        let status_filter = status.filter(|&s| s != 0);
        let source_filter = source.filter(|&s| s != 0);
        let query_pattern = query
            .map(str::trim)
            .filter(|q| !q.is_empty())
            .map(escape_like_pattern);

        let effective_limit = if limit == 0 {
            DEFAULT_LIST_LIMIT
        } else {
            limit.min(MAX_LIST_LIMIT)
        };
        let fetch_limit = i64::from(effective_limit) + 1;

        let cursor_ts = cursor.map(|c| c.started_at_unix_ms);
        let cursor_bid = cursor.map(|c| c.build_id.as_str());
        let cursor_tid = cursor.map(|c| c.tenant_id.as_str());

        let conn = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("builds db mutex poisoned"))?;

        let (total_builds_i64, total_wall_i64, total_est_i64, total_thin_target_i64, peak_burst_i64) =
            conn.query_row(
                "SELECT
                    COUNT(*),
                    COALESCE(SUM(wall_ms), 0),
                    COALESCE(SUM(estimated_local_ms), 0),
                    COALESCE(SUM(thin_target_bytes_skipped), 0),
                    COALESCE(MAX(peak_cores), 0)
                 FROM builds
                 WHERE (?1 IS NULL OR started_at_unix_ms >= ?1)",
                params![from_i64],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, i64>(4)?,
                    ))
                },
            )?;

        let aggregates = BuildAggregatesProto {
            total_builds: nonneg_i64_to_u64(total_builds_i64, "total_builds")?,
            total_wall_ms: nonneg_i64_to_u64(total_wall_i64, "total_wall_ms")?,
            total_estimated_local_ms: nonneg_i64_to_u64(
                total_est_i64,
                "total_estimated_local_ms",
            )?,
            total_thin_target_bytes_skipped: nonneg_i64_to_u64(
                total_thin_target_i64,
                "total_thin_target_bytes_skipped",
            )?,
            peak_burst_cores: nonneg_i64_to_u32(peak_burst_i64, "peak_burst_cores")?,
        };

        let builds = if let Some(status_code) = status_filter {
            let mut stmt = conn.prepare(LIST_ALL_TENANTS_BY_STATUS_SQL)?;
            let rows = stmt.query_map(
                params![
                    status_code,
                    from_i64,
                    source_filter,
                    query_pattern,
                    cursor_ts,
                    cursor_bid,
                    cursor_tid,
                    fetch_limit
                ],
                summary_from_row,
            )?;
            rows.collect::<Result<Vec<_>, _>>()?
        } else {
            let mut stmt = conn.prepare(LIST_ALL_TENANTS_SQL)?;
            let rows = stmt.query_map(
                params![
                    from_i64,
                    source_filter,
                    query_pattern,
                    cursor_ts,
                    cursor_bid,
                    cursor_tid,
                    fetch_limit
                ],
                summary_from_row,
            )?;
            rows.collect::<Result<Vec<_>, _>>()?
        };

        Ok(paginate_builds(builds, effective_limit, aggregates))
    }

    /// Returns the full build summary, waterfall spans, and build-script events strictly scoped to `(tenant_id, build_id)`.
    pub fn get_build(
        &self,
        tenant_id: &str,
        build_id: &str,
    ) -> anyhow::Result<Option<BuildDetail>> {
        let conn = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("builds db mutex poisoned"))?;

        let row = conn
            .query_row(
                "SELECT
                    build_id,
                    tenant_id,
                    repo,
                    branch,
                    commit_sha,
                    command,
                    source,
                    status,
                    started_at_unix_ms,
                    wall_ms,
                    estimated_local_ms,
                    cache_hits,
                    total_crates,
                    thin_target_bytes_skipped,
                    peak_cores,
                    offload_category_counts_json,
                    fallback_reason_counts_json,
                    client_version,
                    build_script_summary_json,
                    dtlto_summary_json,
                    spans_json,
                    build_script_events_json
                 FROM builds
                 WHERE tenant_id = ?1 AND build_id = ?2",
                params![tenant_id, build_id],
                |row| {
                    Ok((
                        summary_from_row(row)?,
                        row.get::<_, String>(20)?,
                        row.get::<_, String>(21)?,
                    ))
                },
            )
            .optional()?;

        let Some((summary, spans_json, build_script_events_json)) = row else {
            return Ok(None);
        };

        let stored_spans: Vec<StoredCrateSpan> =
            serde_json::from_str(&spans_json).context("failed to deserialize build spans_json")?;
        let spans = stored_spans
            .into_iter()
            .map(|s| CrateSpanProto {
                crate_name: s.crate_name,
                kind: normalize_crate_kind(s.kind),
                outcome: normalize_crate_outcome(s.outcome),
                start_ms: s.start_ms,
                duration_ms: s.duration_ms,
                estimated_local_ms: s.estimated_local_ms,
                fallback_reason: s.fallback_reason,
                stderr_snippet: s.stderr_snippet,
                fix_hint: s.fix_hint,
                target_triple: s.target_triple,
                link_mode: s.link_mode,
                shadow_proc_macro_count: s.shadow_proc_macro_count,
                offload_category: s.offload_category,
                dep_indices: s.dep_indices,
                upload_ms: s.upload_ms,
                queue_ms: s.queue_ms,
                compile_ms: s.compile_ms,
                download_ms: s.download_ms,
                download_bytes: s.download_bytes,
                dtlto_telemetry: s.dtlto_telemetry.map(stored_dtlto_to_proto),
            })
            .collect();

        let stored_bs_events: Vec<StoredBuildScriptEvent> =
            if build_script_events_json.trim().is_empty() {
                Vec::new()
            } else {
                serde_json::from_str(&build_script_events_json)
                    .context("failed to deserialize build_script_events_json")?
            };
        let build_script_events = stored_bs_events
            .into_iter()
            .map(|ev| BuildScriptEventProto {
                crate_name: ev.crate_name,
                crate_version: ev.crate_version,
                tier: normalize_build_script_tier(ev.tier),
                outcome: normalize_build_script_outcome(ev.outcome),
                reason_code: ev.reason_code,
                duration_ms: ev.duration_ms,
            })
            .collect();

        Ok(Some(BuildDetail {
            summary,
            spans,
            build_script_events,
        }))
    }

    /// Deletes build records older than `BUILD_RETENTION_SECS` relative to `now_unix_secs`.
    pub fn prune_expired(&self, now_unix_secs: u64) -> anyhow::Result<usize> {
        let cutoff = clamp_u64_to_i64(now_unix_secs.saturating_sub(BUILD_RETENTION_SECS));
        let conn = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("builds db mutex poisoned"))?;
        let deleted = conn.execute(
            "DELETE FROM builds WHERE created_at_unix_secs < ?1",
            params![cutoff],
        )?;
        Ok(deleted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_req(repo: &str, started_at_unix_ms: u64) -> ReportBuildRequest {
        ReportBuildRequest {
            repo: repo.to_string(),
            branch: "main".to_string(),
            commit_sha: "deadbeef".to_string(),
            command: "cargo build --release".to_string(),
            source: BuildSourceProto::BuildSourceLaptop as i32,
            status: BuildStatusProto::BuildStatusPassed as i32,
            started_at_unix_ms,
            wall_ms: 1200,
            estimated_local_ms: 4800,
            cache_hits: 3,
            total_crates: 5,
            thin_target_bytes_skipped: 2048,
            peak_cores: 8,
            spans: vec![CrateSpanProto {
                crate_name: "alpha_crate".to_string(),
                kind: CrateKindProto::CrateKindLib as i32,
                outcome: CrateOutcomeProto::CrateOutcomeRemoteHit as i32,
                start_ms: 10,
                duration_ms: 200,
                estimated_local_ms: 900,
                fallback_reason: String::new(),
                stderr_snippet: String::new(),
                fix_hint: String::new(),
                target_triple: String::new(),
                link_mode: String::new(),
                shadow_proc_macro_count: 0,
                offload_category: String::new(),
                dep_indices: Vec::new(),
                upload_ms: 0,
                queue_ms: 0,
                compile_ms: 0,
                download_ms: 0,
                download_bytes: 0,
                dtlto_telemetry: None,
            }],
            offload_category_counts: std::collections::HashMap::new(),
            fallback_reason_counts: std::collections::HashMap::new(),
            client_version: String::new(),
            build_script_summary: None,
            build_script_events: Vec::new(),
            dtlto_summary: None,
        }
    }

    #[test]
    fn build_store_record_list_search_get_tenant_isolation_retention_and_rate_limit() {
        // Empty store returns zero aggregates safely.
        let mem = BuildStore::in_memory();
        let empty_page = mem.list_builds("nobody", 0, None, None, None, None, None).unwrap();
        let (empty_list, empty_agg) = (empty_page.builds, empty_page.aggregates);
        assert!(empty_list.is_empty());
        assert_eq!(empty_agg.total_builds, 0);
        assert_eq!(empty_agg.total_wall_ms, 0);
        assert_eq!(empty_agg.total_estimated_local_ms, 0);
        assert_eq!(empty_agg.total_thin_target_bytes_skipped, 0);
        assert_eq!(empty_agg.peak_burst_cores, 0);

        // File-backed store checks 0o600 permissions, WAL, reload, sanitization, and search.
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("coordinator").join("builds.db");
        let store = BuildStore::open(&db_path).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Defense-in-depth scrubbing, unknown enum normalization, and numeric clamping.
        let mut clamp_req = sample_req("org/clamped", 1_700_000_000_500);
        clamp_req.cache_hits = 999; // clamped to total_crates (5)
        clamp_req.peak_cores = 100_000; // clamped to 65_536
        let clamp_id = mem.record_build("clamp_tenant", clamp_req).unwrap();
        let clamp_sum = mem.get_build("clamp_tenant", &clamp_id).unwrap().unwrap().summary;
        assert_eq!(clamp_sum.cache_hits, 5);
        assert_eq!(clamp_sum.peak_cores, 65_536);

        let mut req1 = sample_req("org/repo_one", 1_700_000_001_000);
        req1.branch = "feat/sc_live_secret123".to_string();
        req1.source = 999; // unknown -> normalized to 0
        req1.status = -7; // unknown -> normalized to 0
        req1.wall_ms = 0; // clamped to 1
        req1.cache_hits = 99; // clamped to total_crates (5)
        req1.thin_target_bytes_skipped = u64::MAX; // clamped to 100 GiB
        req1.spans[0].kind = 42; // unknown -> normalized to 0
        req1.spans[0].outcome = 77; // unknown -> normalized to 0
        req1.spans[0].stderr_snippet = "Authorization: Bearer tok_999".to_string();

        let id1 = store.record_build("acme", req1).unwrap();
        assert!(id1.starts_with("bld_"));

        let mut req2 = sample_req("org/repo_two", 1_700_000_002_000);
        req2.source = BuildSourceProto::BuildSourceGithubActions as i32;
        req2.status = BuildStatusProto::BuildStatusFailed as i32;
        req2.peak_cores = 16;
        req2.spans = vec![
            CrateSpanProto {
                crate_name: "Special_Crate%Name".to_string(),
                kind: CrateKindProto::CrateKindBin as i32,
                outcome: CrateOutcomeProto::CrateOutcomeCompileError as i32,
                start_ms: 0,
                duration_ms: 500,
                estimated_local_ms: 500,
                fallback_reason: String::new(),
                stderr_snippet: "error: ghp_abc123".to_string(),
                fix_hint: String::new(),
                target_triple: String::new(),
                link_mode: String::new(),
                shadow_proc_macro_count: 0,
                offload_category: String::new(),
                dep_indices: Vec::new(),
                upload_ms: 0,
                queue_ms: 0,
                compile_ms: 0,
                download_ms: 0,
                download_bytes: 0,
                dtlto_telemetry: None,
            },
            CrateSpanProto {
                crate_name: "Special_Crate%Name".to_string(),
                kind: CrateKindProto::CrateKindTest as i32,
                outcome: CrateOutcomeProto::CrateOutcomeLocalFallback as i32,
                start_ms: 500,
                duration_ms: 100,
                estimated_local_ms: 100,
                fallback_reason: "local".to_string(),
                stderr_snippet: String::new(),
                fix_hint: String::new(),
                target_triple: String::new(),
                link_mode: String::new(),
                shadow_proc_macro_count: 0,
                offload_category: String::new(),
                dep_indices: Vec::new(),
                upload_ms: 0,
                queue_ms: 0,
                compile_ms: 0,
                download_ms: 0,
                download_bytes: 0,
                dtlto_telemetry: None,
            },
        ];
        let id2 = store.record_build("acme", req2).unwrap();

        // Tenant isolation: globex cannot list or get acme's builds.
        let id_globex = store
            .record_build("globex", sample_req("globex/app", 1_700_000_003_000))
            .unwrap();
        assert!(store.get_build("globex", &id1).unwrap().is_none());
        assert!(store.get_build("acme", &id_globex).unwrap().is_none());

        // GetBuild returns scrubbed & normalized fields.
        let detail1 = store.get_build("acme", &id1).unwrap().unwrap();
        let (sum1, spans1) = (detail1.summary, detail1.spans);
        assert_eq!(sum1.tenant_id, "acme");
        assert_eq!(sum1.branch, "feat/[REDACTED]");
        assert_eq!(sum1.source, 0);
        assert_eq!(sum1.status, 0);
        assert_eq!(sum1.wall_ms, 1);
        assert_eq!(sum1.cache_hits, 5);
        assert_eq!(sum1.thin_target_bytes_skipped, MAX_THIN_TARGET_BYTES_SKIPPED);
        assert_eq!(spans1.len(), 1);
        assert_eq!(spans1[0].kind, 0);
        assert_eq!(spans1[0].outcome, 0);
        assert_eq!(spans1[0].stderr_snippet, "Authorization: Bearer [REDACTED]");

        let spans2 = store.get_build("acme", &id2).unwrap().unwrap().spans;
        assert_eq!(spans2[0].stderr_snippet, "error: [REDACTED]");

        // ListBuilds ordering (newest first), aggregates, filters, and ESCAPE '\' LIKE search.
        let acme_page = store.list_builds("acme", 0, None, None, None, None, None).unwrap();
        let (all_acme, agg_acme) = (acme_page.builds, acme_page.aggregates);
        assert_eq!(all_acme.len(), 2);
        assert_eq!(all_acme[0].build_id, id2);
        assert_eq!(all_acme[1].build_id, id1);
        assert_eq!(agg_acme.total_builds, 2);
        assert_eq!(agg_acme.peak_burst_cores, 16);

        // from_unix_ms filters both list and aggregates; > i64::MAX rejected.
        assert!(
            store
                .list_builds("acme", 0, Some((i64::MAX as u64) + 1), None, None, None, None)
                .is_err()
        );
        let recent_page = store
            .list_builds("acme", 0, Some(1_700_000_002_000), None, None, None, None)
            .unwrap();
        let (recent_acme, recent_agg) = (recent_page.builds, recent_page.aggregates);
        assert_eq!(recent_acme.len(), 1);
        assert_eq!(recent_acme[0].build_id, id2);
        assert_eq!(recent_agg.total_builds, 1);

        // Status & source filtering.
        let failed_gh = store
            .list_builds(
                "acme",
                0,
                None,
                Some(BuildStatusProto::BuildStatusFailed as i32),
                Some(BuildSourceProto::BuildSourceGithubActions as i32),
                None,
                None,
            )
            .unwrap()
            .builds;
        assert_eq!(failed_gh.len(), 1);
        assert_eq!(failed_gh[0].build_id, id2);

        // Substring query with SQL LIKE wildcards (`%` and `_`) escaped properly.
        let wildcard_hits = store
            .list_builds("acme", 0, None, None, None, Some("crate%name"), None)
            .unwrap()
            .builds;
        assert_eq!(wildcard_hits.len(), 1);
        assert_eq!(wildcard_hits[0].build_id, id2);
        // Literal `%` must NOT match `alpha_crate`!
        let no_wildcard_leak = store
            .list_builds("acme", 0, None, None, None, Some("alpha%crate"), None)
            .unwrap()
            .builds;
        assert!(no_wildcard_leak.is_empty());

        // Reopen file-backed DB verifies persistence.
        drop(store);
        let reopened = BuildStore::open(&db_path).unwrap();
        let reloaded_acme = reopened
            .list_builds("acme", 0, None, None, None, None, None)
            .unwrap()
            .builds;
        assert_eq!(reloaded_acme.len(), 2);

        // High-watermark pruning at MAX_BUILDS_PER_TENANT (500) keeps newest 500 only.
        for i in 0..505u64 {
            reopened
                .record_build("cap_tenant", sample_req(&format!("r/{i}"), 1_000 + i))
                .unwrap();
        }
        let cap_res = reopened
            .list_builds("cap_tenant", 200, None, None, None, None, None)
            .unwrap();
        let (cap_page, cap_agg) = (cap_res.builds, cap_res.aggregates);
        assert_eq!(cap_agg.total_builds, MAX_BUILDS_PER_TENANT as u64);
        assert_eq!(cap_page.len(), 200);
        assert_eq!(cap_page[0].started_at_unix_ms, 1_000 + 504);

        // Time-based expiration pruning (30 days).
        assert_eq!(reopened.prune_expired(now_unix_secs()).unwrap(), 0);
        let expired_count = reopened
            .prune_expired(now_unix_secs() + BUILD_RETENTION_SECS + 10)
            .unwrap();
        assert_eq!(expired_count, 503); // 2 acme + 1 globex + 500 cap_tenant
        let after_res = reopened
            .list_builds("acme", 0, None, None, None, None, None)
            .unwrap();
        let (after_prune, after_agg) = (after_res.builds, after_res.aggregates);
        assert!(after_prune.is_empty());
        assert_eq!(after_agg.total_builds, 0);

        // Per-tenant token-bucket rate limiter.
        let rl_store = BuildStore::in_memory_with_rate_limit(2.0, 0.0);
        assert!(rl_store.try_consume_report_permit("tenant_a"));
        assert!(rl_store.try_consume_report_permit("tenant_a"));
        assert!(!rl_store.try_consume_report_permit("tenant_a"));
        // Independent per tenant.
        assert!(rl_store.try_consume_report_permit("tenant_b"));
    }

    #[test]
    fn record_build_retains_final_bin_and_slowest_spans_beyond_512() {
        let store = BuildStore::in_memory();
        let mut req = sample_req("org/huge-workspace", 1_700_000_010_000);
        req.status = BuildStatusProto::BuildStatusFailed as i32;
        req.total_crates = 600;
        req.spans.clear();

        // 590 fast library crates first (starting at t=10..600).
        for idx in 0..590u64 {
            req.spans.push(CrateSpanProto {
                crate_name: format!("fast_lib_{idx}"),
                kind: CrateKindProto::CrateKindLib as i32,
                outcome: CrateOutcomeProto::CrateOutcomeRemoteHit as i32,
                start_ms: 10 + idx,
                duration_ms: 15,
                estimated_local_ms: 50,
                fallback_reason: String::new(),
                stderr_snippet: String::new(),
                fix_hint: String::new(),
                target_triple: String::new(),
                link_mode: String::new(),
                shadow_proc_macro_count: 0,
                offload_category: String::new(),
                dep_indices: Vec::new(),
                upload_ms: 0,
                queue_ms: 0,
                compile_ms: 0,
                download_ms: 0,
                download_bytes: 0,
                dtlto_telemetry: None,
            });
        }
        // 5 slow library crates beyond index 512.
        for idx in 0..5u64 {
            req.spans.push(CrateSpanProto {
                crate_name: format!("slow_lib_{idx}"),
                kind: CrateKindProto::CrateKindLib as i32,
                outcome: CrateOutcomeProto::CrateOutcomeRemoteMiss as i32,
                start_ms: 700 + idx,
                duration_ms: 5_000 + idx,
                estimated_local_ms: 8_000,
                fallback_reason: String::new(),
                stderr_snippet: String::new(),
                fix_hint: String::new(),
                target_triple: String::new(),
                link_mode: String::new(),
                shadow_proc_macro_count: 0,
                offload_category: String::new(),
                dep_indices: Vec::new(),
                upload_ms: 0,
                queue_ms: 0,
                compile_ms: 0,
                download_ms: 0,
                download_bytes: 0,
                dtlto_telemetry: None,
            });
        }
        // 2 late compile errors, plus final bin and test targets with tiny durations.
        req.spans.push(CrateSpanProto {
            crate_name: "late_err_lib".to_string(),
            kind: CrateKindProto::CrateKindLib as i32,
            outcome: CrateOutcomeProto::CrateOutcomeCompileError as i32,
            start_ms: 800,
            duration_ms: 1,
            estimated_local_ms: 1,
            fallback_reason: String::new(),
            stderr_snippet: "error[E0308]".to_string(),
            fix_hint: String::new(),
            target_triple: String::new(),
            link_mode: String::new(),
            shadow_proc_macro_count: 0,
            offload_category: String::new(),
            dep_indices: Vec::new(),
            upload_ms: 0,
            queue_ms: 0,
            compile_ms: 0,
            download_ms: 0,
            download_bytes: 0,
            dtlto_telemetry: None,
        });
        req.spans.push(CrateSpanProto {
            crate_name: "late_err_bin".to_string(),
            kind: CrateKindProto::CrateKindBin as i32,
            outcome: CrateOutcomeProto::CrateOutcomeCompileError as i32,
            start_ms: 810,
            duration_ms: 1,
            estimated_local_ms: 1,
            fallback_reason: String::new(),
            stderr_snippet: "error[E0425]".to_string(),
            fix_hint: String::new(),
            target_triple: String::new(),
            link_mode: String::new(),
            shadow_proc_macro_count: 0,
            offload_category: String::new(),
            dep_indices: Vec::new(),
            upload_ms: 0,
            queue_ms: 0,
            compile_ms: 0,
            download_ms: 0,
            download_bytes: 0,
            dtlto_telemetry: None,
        });
        req.spans.push(CrateSpanProto {
            crate_name: "final_app_bin".to_string(),
            kind: CrateKindProto::CrateKindBin as i32,
            outcome: CrateOutcomeProto::CrateOutcomeSharded as i32,
            start_ms: 900,
            duration_ms: 3,
            estimated_local_ms: 10,
            fallback_reason: String::new(),
            stderr_snippet: String::new(),
            fix_hint: String::new(),
            target_triple: String::new(),
            link_mode: String::new(),
            shadow_proc_macro_count: 0,
            offload_category: String::new(),
            dep_indices: Vec::new(),
            upload_ms: 0,
            queue_ms: 0,
            compile_ms: 0,
            download_ms: 0,
            download_bytes: 0,
            dtlto_telemetry: None,
        });
        req.spans.push(CrateSpanProto {
            crate_name: "final_int_test".to_string(),
            kind: CrateKindProto::CrateKindTest as i32,
            outcome: CrateOutcomeProto::CrateOutcomeRemoteMiss as i32,
            start_ms: 950,
            duration_ms: 4,
            estimated_local_ms: 12,
            fallback_reason: String::new(),
            stderr_snippet: String::new(),
            fix_hint: String::new(),
            target_triple: String::new(),
            link_mode: String::new(),
            shadow_proc_macro_count: 0,
            offload_category: String::new(),
            dep_indices: Vec::new(),
            upload_ms: 0,
            queue_ms: 0,
            compile_ms: 0,
            download_ms: 0,
            download_bytes: 0,
            dtlto_telemetry: None,
        });

        let build_id = store.record_build("acme", req).unwrap();
        let spans = store.get_build("acme", &build_id).unwrap().unwrap().spans;
        assert_eq!(spans.len(), MAX_BUILD_SPANS);

        let names: Vec<&str> = spans.iter().map(|s| s.crate_name.as_str()).collect();
        assert!(names.contains(&"late_err_lib"));
        assert!(names.contains(&"late_err_bin"));
        assert!(names.contains(&"final_app_bin"));
        assert!(names.contains(&"final_int_test"));
        for idx in 0..5u64 {
            assert!(names.contains(&format!("slow_lib_{idx}").as_str()));
        }
        // Retained spans must remain ordered by start_ms ascending.
        assert!(spans.windows(2).all(|w| w[0].start_ms <= w[1].start_ms));
        // Earliest fast_lib_0 was dropped in favor of errors/bins/slowest/newer fast_libs...
        assert!(!names.contains(&"fast_lib_0"));

        // ...yet fast_lib_0 remains searchable via crate_names_index (up to 4,096 incoming spans).
        let found = store
            .list_builds("acme", 0, None, None, None, Some("fast_lib_0"), None)
            .unwrap()
            .builds;
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].build_id, build_id);
    }

    #[test]
    fn builds_store_persists_m13d_span_fields_and_category_counts_and_migrates_legacy_db() {
        let store = BuildStore::in_memory();

        // 1. Synthesis across >512 spans + M13d span fields + CRATE_KIND_C_OBJECT.
        let mut synth_req = sample_req("org/darwin-app", 1_700_000_020_000);
        synth_req.spans.clear();
        for idx in 0..550u64 {
            synth_req.spans.push(CrateSpanProto {
                crate_name: format!("dep_{idx}"),
                kind: if idx == 0 {
                    CrateKindProto::CrateKindCObject as i32
                } else {
                    CrateKindProto::CrateKindLib as i32
                },
                outcome: CrateOutcomeProto::CrateOutcomeRemoteHit as i32,
                start_ms: idx,
                duration_ms: 10,
                estimated_local_ms: 40,
                fallback_reason: "should_be_ignored_non_fallback".to_string(),
                stderr_snippet: String::new(),
                fix_hint: String::new(),
                target_triple: "aarch64-apple-darwin".to_string(),
                link_mode: "none".to_string(),
                shadow_proc_macro_count: 0,
                offload_category: if idx == 0 {
                    "c_object_remote".to_string()
                } else {
                    "rust_rlib_remote".to_string()
                },
                dep_indices: Vec::new(),
                upload_ms: 0,
                queue_ms: 0,
                compile_ms: 0,
                download_ms: 0,
                download_bytes: 0,
                dtlto_telemetry: None,
            });
        }
        synth_req.spans.push(CrateSpanProto {
            crate_name: "app_bin".to_string(),
            kind: CrateKindProto::CrateKindBin as i32,
            outcome: CrateOutcomeProto::CrateOutcomeLocalFallback as i32,
            start_ms: 600,
            duration_ms: 50,
            estimated_local_ms: 100,
            fallback_reason: "darwin_debuginfo_local_link".to_string(),
            stderr_snippet: String::new(),
            fix_hint: String::new(),
            target_triple: "aarch64-apple-darwin sc_live_secret999".to_string(),
            link_mode: "client_virtual_sysroot ghp_tok123".to_string(),
            shadow_proc_macro_count: 3,
            offload_category: "darwin_dsym_fallback".to_string(),
            dep_indices: Vec::new(),
            upload_ms: 0,
            queue_ms: 0,
            compile_ms: 0,
            download_ms: 0,
            download_bytes: 0,
            dtlto_telemetry: None,
        });

        let synth_id = store.record_build("acme", synth_req).unwrap();
        let synth_detail = store.get_build("acme", &synth_id).unwrap().unwrap();
        let (synth_summary, synth_spans) = (synth_detail.summary, synth_detail.spans);
        assert_eq!(synth_spans.len(), MAX_BUILD_SPANS);
        assert_eq!(
            synth_summary.offload_category_counts.get("rust_rlib_remote"),
            Some(&549),
            "synthesized counts must reflect all bounded_in spans beyond 512-span cap"
        );
        assert_eq!(
            synth_summary.offload_category_counts.get("c_object_remote"),
            Some(&1)
        );
        assert_eq!(
            synth_summary.offload_category_counts.get("darwin_dsym_fallback"),
            Some(&1)
        );
        assert_eq!(synth_summary.fallback_reason_counts.len(), 1);
        assert_eq!(
            synth_summary
                .fallback_reason_counts
                .get("darwin_debuginfo_local_link"),
            Some(&1)
        );

        let app_span = synth_spans
            .iter()
            .find(|s| s.crate_name == "app_bin")
            .unwrap();
        assert_eq!(app_span.target_triple, "aarch64-apple-darwin [REDACTED]");
        assert_eq!(app_span.link_mode, "client_virtual_sysroot [REDACTED]");
        assert_eq!(app_span.shadow_proc_macro_count, 3);
        assert_eq!(app_span.offload_category, "darwin_dsym_fallback");

        // CRATE_KIND_C_OBJECT persists without falling back to CrateKindUnspecified.
        let mut c_req = sample_req("org/c-obj", 1_700_000_021_000);
        c_req.spans = vec![CrateSpanProto {
            crate_name: "ring_aes".to_string(),
            kind: CrateKindProto::CrateKindCObject as i32,
            outcome: CrateOutcomeProto::CrateOutcomeRemoteMiss as i32,
            start_ms: 0,
            duration_ms: 42,
            estimated_local_ms: 120,
            fallback_reason: String::new(),
            stderr_snippet: String::new(),
            fix_hint: String::new(),
            target_triple: "aarch64-apple-darwin".to_string(),
            link_mode: "none".to_string(),
            shadow_proc_macro_count: 0,
            offload_category: "c_object_remote".to_string(),
            dep_indices: Vec::new(),
            upload_ms: 0,
            queue_ms: 0,
            compile_ms: 0,
            download_ms: 0,
            download_bytes: 0,
            dtlto_telemetry: None,
        }];
        let c_id = store.record_build("acme", c_req).unwrap();
        let c_spans = store.get_build("acme", &c_id).unwrap().unwrap().spans;
        assert_eq!(c_spans[0].kind, CrateKindProto::CrateKindCObject as i32);

        // 2. Explicit count maps: scrubbing, colliding key sum, zero/empty drop, deterministic >32 cap.
        let mut cap_req = sample_req("org/capped", 1_700_000_022_000);
        cap_req.offload_category_counts.insert("".to_string(), 10);
        cap_req
            .offload_category_counts
            .insert("zero_cat".to_string(), 0);
        cap_req
            .offload_category_counts
            .insert("cat sc_live_alpha".to_string(), 7);
        cap_req
            .offload_category_counts
            .insert("cat sc_live_beta".to_string(), 5);
        for i in 0..40u32 {
            // Tie at count=2: lexicographically smallest keys ("k_00".."k_30") survive after "cat [REDACTED]" (12).
            cap_req
                .offload_category_counts
                .insert(format!("k_{i:02}"), 2);
        }
        cap_req
            .fallback_reason_counts
            .insert("Authorization: Bearer secret_xyz".to_string(), 3);
        let cap_id = store.record_build("acme", cap_req).unwrap();
        let cap_summary = store.get_build("acme", &cap_id).unwrap().unwrap().summary;
        assert_eq!(cap_summary.offload_category_counts.len(), 32);
        assert_eq!(
            cap_summary.offload_category_counts.get("cat [REDACTED]"),
            Some(&12)
        );
        assert!(!cap_summary.offload_category_counts.contains_key(""));
        assert!(!cap_summary.offload_category_counts.contains_key("zero_cat"));
        assert!(cap_summary.offload_category_counts.contains_key("k_00"));
        assert!(cap_summary.offload_category_counts.contains_key("k_30"));
        assert!(!cap_summary.offload_category_counts.contains_key("k_31"));
        assert_eq!(
            cap_summary
                .fallback_reason_counts
                .get("Authorization: Bearer [REDACTED]"),
            Some(&3)
        );

        let listed = store
            .list_builds("acme", 10, None, None, None, None, None)
            .unwrap()
            .builds;
        let listed_cap = listed.iter().find(|b| b.build_id == cap_id).unwrap();
        assert_eq!(
            listed_cap.offload_category_counts,
            cap_summary.offload_category_counts
        );
        assert_eq!(
            listed_cap.fallback_reason_counts,
            cap_summary.fallback_reason_counts
        );

        // 3. Idempotent migration of a pre-M13d SQLite DB lacking the two count columns.
        let dir = tempfile::tempdir().unwrap();
        let legacy_path = dir.path().join("legacy_builds.db");
        {
            let conn = Connection::open(&legacy_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE builds (
                    tenant_id TEXT NOT NULL,
                    build_id TEXT NOT NULL,
                    repo TEXT NOT NULL,
                    branch TEXT NOT NULL,
                    commit_sha TEXT NOT NULL,
                    command TEXT NOT NULL,
                    source INTEGER NOT NULL,
                    status INTEGER NOT NULL,
                    started_at_unix_ms INTEGER NOT NULL,
                    wall_ms INTEGER NOT NULL,
                    estimated_local_ms INTEGER NOT NULL,
                    cache_hits INTEGER NOT NULL,
                    total_crates INTEGER NOT NULL,
                    bwob_bytes_skipped INTEGER NOT NULL,
                    peak_cores INTEGER NOT NULL,
                    crate_names_index TEXT NOT NULL,
                    spans_json TEXT NOT NULL,
                    created_at_unix_secs INTEGER NOT NULL,
                    PRIMARY KEY (tenant_id, build_id)
                );",
            )
            .unwrap();
            let legacy_spans_json = serde_json::json!([{
                "crate_name": "old_crate",
                "kind": CrateKindProto::CrateKindLib as i32,
                "outcome": CrateOutcomeProto::CrateOutcomeRemoteHit as i32,
                "start_ms": 1,
                "duration_ms": 20,
                "estimated_local_ms": 50,
                "fallback_reason": "",
                "stderr_snippet": "",
                "fix_hint": ""
            }])
            .to_string();
            conn.execute(
                "INSERT INTO builds VALUES (
                    'legacy_tenant', 'bld_old', 'org/old', 'main', 'abc', 'cargo build',
                    1, 1, 1700000000000, 100, 300, 1, 1, 0, 4, 'old_crate', ?1, 1700000000
                )",
                params![legacy_spans_json],
            )
            .unwrap();
        }

        let migrated = BuildStore::open(&legacy_path).unwrap();
        let legacy_detail = migrated
            .get_build("legacy_tenant", "bld_old")
            .unwrap()
            .unwrap();
        let (legacy_sum, legacy_spans) = (legacy_detail.summary, legacy_detail.spans);
        assert!(legacy_sum.offload_category_counts.is_empty());
        assert!(legacy_sum.fallback_reason_counts.is_empty());
        assert_eq!(legacy_sum.thin_target_bytes_skipped, 0);
        assert_eq!(legacy_spans.len(), 1);
        assert_eq!(legacy_spans[0].crate_name, "old_crate");
        assert_eq!(legacy_spans[0].target_triple, "");
        assert_eq!(legacy_spans[0].link_mode, "");
        assert_eq!(legacy_spans[0].shadow_proc_macro_count, 0);
        assert_eq!(legacy_spans[0].offload_category, "");

        // Re-opening again runs migrate_builds_schema idempotently without error.
        drop(migrated);
        let reopened = BuildStore::open(&legacy_path).unwrap();
        let new_id = reopened
            .record_build("legacy_tenant", sample_req("org/new", 1_700_000_030_000))
            .unwrap();
        assert!(reopened.get_build("legacy_tenant", &new_id).unwrap().is_some());
    }

    #[test]
    fn list_builds_all_tenants_merges_and_orders_across_tenants() {
        let store = BuildStore::in_memory();

        let empty_page = store
            .list_builds_all_tenants(0, None, None, None, None, None)
            .unwrap();
        let (empty_list, empty_agg) = (empty_page.builds, empty_page.aggregates);
        assert!(empty_list.is_empty());
        assert_eq!(empty_agg.total_builds, 0);
        assert_eq!(empty_agg.total_wall_ms, 0);
        assert_eq!(empty_agg.total_estimated_local_ms, 0);
        assert_eq!(empty_agg.total_thin_target_bytes_skipped, 0);
        assert_eq!(empty_agg.peak_burst_cores, 0);

        let mut acme_early = sample_req("acme/early", 1_700_000_001_000);
        acme_early.wall_ms = 100;
        acme_early.estimated_local_ms = 500;
        acme_early.thin_target_bytes_skipped = 1024;
        acme_early.peak_cores = 4;

        let mut beta_mid = sample_req("beta/mid", 1_700_000_002_000);
        beta_mid.wall_ms = 250;
        beta_mid.estimated_local_ms = 1_250;
        beta_mid.thin_target_bytes_skipped = 4096;
        beta_mid.peak_cores = 32;

        let mut acme_late = sample_req("acme/late", 1_700_000_003_000);
        acme_late.wall_ms = 400;
        acme_late.estimated_local_ms = 2_000;
        acme_late.thin_target_bytes_skipped = 2048;
        acme_late.peak_cores = 16;

        let id_acme_early = store.record_build("acme", acme_early).unwrap();
        let id_beta_mid = store.record_build("beta", beta_mid).unwrap();
        let id_acme_late = store.record_build("acme", acme_late).unwrap();

        let all_page = store
            .list_builds_all_tenants(0, None, None, None, None, None)
            .unwrap();
        let (builds, agg) = (all_page.builds, all_page.aggregates);
        assert_eq!(builds.len(), 3);
        assert_eq!(builds[0].build_id, id_acme_late);
        assert_eq!(builds[0].tenant_id, "acme");
        assert_eq!(builds[1].build_id, id_beta_mid);
        assert_eq!(builds[1].tenant_id, "beta");
        assert_eq!(builds[2].build_id, id_acme_early);
        assert_eq!(builds[2].tenant_id, "acme");

        assert_eq!(agg.total_builds, 3);
        assert_eq!(agg.total_wall_ms, 750);
        assert_eq!(agg.total_estimated_local_ms, 3_750);
        assert_eq!(agg.total_thin_target_bytes_skipped, 7_168);
        assert_eq!(agg.peak_burst_cores, 32);
    }

    #[test]
    fn list_builds_all_tenants_filters_status_source_query_from_and_limit() {
        let store = BuildStore::in_memory();

        assert!(
            store
                .list_builds_all_tenants(0, Some((i64::MAX as u64) + 1), None, None, None, None)
                .is_err()
        );

        let mut req_acme = sample_req("acme/core_lib", 1_700_000_010_000);
        req_acme.status = BuildStatusProto::BuildStatusPassed as i32;
        req_acme.source = BuildSourceProto::BuildSourceLaptop as i32;
        req_acme.wall_ms = 300;
        req_acme.estimated_local_ms = 1_000;
        req_acme.thin_target_bytes_skipped = 512;
        req_acme.peak_cores = 8;
        req_acme.spans[0].crate_name = "alpha_crate".to_string();
        let id_acme = store.record_build("acme", req_acme).unwrap();

        let mut req_beta = sample_req("beta/web%svc", 1_700_000_020_000);
        req_beta.status = BuildStatusProto::BuildStatusFailed as i32;
        req_beta.source = BuildSourceProto::BuildSourceGithubActions as i32;
        req_beta.wall_ms = 700;
        req_beta.estimated_local_ms = 3_500;
        req_beta.thin_target_bytes_skipped = 4096;
        req_beta.peak_cores = 24;
        req_beta.spans[0].crate_name = "Special_Crate%Name".to_string();
        let id_beta = store.record_build("beta_org", req_beta).unwrap();

        // Status filtering (Passed vs Failed; 0 is treated as unfiltered).
        let passed = store
            .list_builds_all_tenants(
                0,
                None,
                Some(BuildStatusProto::BuildStatusPassed as i32),
                None,
                None,
                None,
            )
            .unwrap()
            .builds;
        assert_eq!(passed.len(), 1);
        assert_eq!(passed[0].build_id, id_acme);

        let failed = store
            .list_builds_all_tenants(
                0,
                None,
                Some(BuildStatusProto::BuildStatusFailed as i32),
                None,
                None,
                None,
            )
            .unwrap()
            .builds;
        assert_eq!(failed.len(), 1);
        assert_eq!(failed[0].build_id, id_beta);

        let unfiltered_zero = store
            .list_builds_all_tenants(0, None, Some(0), Some(0), Some("   "), None)
            .unwrap()
            .builds;
        assert_eq!(unfiltered_zero.len(), 2);

        // Source filtering.
        let gh_only = store
            .list_builds_all_tenants(
                0,
                None,
                None,
                Some(BuildSourceProto::BuildSourceGithubActions as i32),
                None,
                None,
            )
            .unwrap()
            .builds;
        assert_eq!(gh_only.len(), 1);
        assert_eq!(gh_only[0].build_id, id_beta);

        // Query matches tenant_id, repo, and crate_names_index with % / _ escaping.
        let by_tenant = store
            .list_builds_all_tenants(0, None, None, None, Some("beta_org"), None)
            .unwrap()
            .builds;
        assert_eq!(by_tenant.len(), 1);
        assert_eq!(by_tenant[0].build_id, id_beta);

        let no_underscore_wildcard = store
            .list_builds_all_tenants(0, None, None, None, Some("betaXorg"), None)
            .unwrap()
            .builds;
        assert!(no_underscore_wildcard.is_empty());

        let by_repo = store
            .list_builds_all_tenants(0, None, None, None, Some("core_lib"), None)
            .unwrap()
            .builds;
        assert_eq!(by_repo.len(), 1);
        assert_eq!(by_repo[0].build_id, id_acme);

        let by_crate_escaped = store
            .list_builds_all_tenants(0, None, None, None, Some("crate%name"), None)
            .unwrap()
            .builds;
        assert_eq!(by_crate_escaped.len(), 1);
        assert_eq!(by_crate_escaped[0].build_id, id_beta);

        let no_percent_leak = store
            .list_builds_all_tenants(0, None, None, None, Some("alpha%crate"), None)
            .unwrap()
            .builds;
        assert!(no_percent_leak.is_empty());

        // from_unix_ms filters both list and aggregates.
        let recent_res = store
            .list_builds_all_tenants(0, Some(1_700_000_020_000), None, None, None, None)
            .unwrap();
        let (recent_list, recent_agg) = (recent_res.builds, recent_res.aggregates);
        assert_eq!(recent_list.len(), 1);
        assert_eq!(recent_list[0].build_id, id_beta);
        assert_eq!(recent_agg.total_builds, 1);
        assert_eq!(recent_agg.total_wall_ms, 700);
        assert_eq!(recent_agg.total_estimated_local_ms, 3_500);
        assert_eq!(recent_agg.total_thin_target_bytes_skipped, 4096);
        assert_eq!(recent_agg.peak_burst_cores, 24);

        // Limit clamping: 0 -> 50 (DEFAULT_LIST_LIMIT), >200 -> 200 (MAX_LIST_LIMIT).
        for idx in 0..220u64 {
            let tenant = if idx % 2 == 0 { "t_even" } else { "t_odd" };
            store
                .record_build(tenant, sample_req(&format!("bulk/{idx}"), 1_800_000_000_000 + idx))
                .unwrap();
        }
        let default_res = store
            .list_builds_all_tenants(0, None, None, None, None, None)
            .unwrap();
        let (default_page, all_agg) = (default_res.builds, default_res.aggregates);
        assert_eq!(default_page.len(), DEFAULT_LIST_LIMIT as usize);
        assert_eq!(all_agg.total_builds, 222);

        let max_page = store
            .list_builds_all_tenants(999, None, None, None, None, None)
            .unwrap()
            .builds;
        assert_eq!(max_page.len(), MAX_LIST_LIMIT as usize);
        assert_eq!(max_page[0].started_at_unix_ms, 1_800_000_000_219);
    }

    #[test]
    fn list_builds_all_tenants_uses_dedicated_indexes() {
        let store = BuildStore::in_memory();
        store
            .record_build("acme", sample_req("acme/one", 1_700_000_001_000))
            .unwrap();

        let conn = store.db.lock().unwrap();

        let explain = |sql: &str, p: &[&dyn rusqlite::ToSql]| -> Vec<String> {
            let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
            stmt.query_map(p, |row| row.get::<_, String>(3))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
        };

        let status_plan = explain(
            LIST_ALL_TENANTS_BY_STATUS_SQL,
            &[
                &(BuildStatusProto::BuildStatusPassed as i32),
                &Option::<i64>::None,
                &Option::<i32>::None,
                &Option::<String>::None,
                &Option::<i64>::None,
                &Option::<&str>::None,
                &Option::<&str>::None,
                &51i64,
            ],
        );
        assert!(
            status_plan
                .iter()
                .any(|detail| detail.contains("idx_builds_status_started_keyset")),
            "expected idx_builds_status_started_keyset in query plan, got: {status_plan:?}"
        );
        assert!(
            !status_plan
                .iter()
                .any(|detail| detail.contains("USE TEMP B-TREE")),
            "unexpected TEMP B-TREE in status query plan: {status_plan:?}"
        );

        let unfiltered_plan = explain(
            LIST_ALL_TENANTS_SQL,
            &[
                &Option::<i64>::None,
                &Option::<i32>::None,
                &Option::<String>::None,
                &Option::<i64>::None,
                &Option::<&str>::None,
                &Option::<&str>::None,
                &51i64,
            ],
        );
        assert!(
            unfiltered_plan
                .iter()
                .any(|detail| detail.contains("idx_builds_started_keyset")),
            "expected idx_builds_started_keyset in query plan, got: {unfiltered_plan:?}"
        );
        assert!(
            !unfiltered_plan
                .iter()
                .any(|detail| detail.contains("USE TEMP B-TREE")),
            "unexpected TEMP B-TREE in unfiltered query plan: {unfiltered_plan:?}"
        );
    }

    #[test]
    fn report_and_get_build_roundtrips_rustdoc_test_and_clippy_categories() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("builds_rustdoc_clippy.db");
        let store = BuildStore::open(&db_path).unwrap();

        let mut req = sample_req("org/doctest-clippy", 1_700_000_050_000);
        req.command = "cargo test --doc --release".to_string();
        req.total_crates = 520;
        req.spans.clear();

        // 515 fast CrateKindLib spans with duration 10ms.
        for idx in 0..515u64 {
            req.spans.push(CrateSpanProto {
                crate_name: format!("dep_lib_{idx}"),
                kind: CrateKindProto::CrateKindLib as i32,
                outcome: CrateOutcomeProto::CrateOutcomeRemoteHit as i32,
                start_ms: idx,
                duration_ms: 10,
                estimated_local_ms: 30,
                fallback_reason: String::new(),
                stderr_snippet: String::new(),
                fix_hint: String::new(),
                target_triple: "x86_64-unknown-linux-gnu".to_string(),
                link_mode: "none".to_string(),
                shadow_proc_macro_count: 0,
                offload_category: "pure_rust".to_string(),
                dep_indices: Vec::new(),
                upload_ms: 0,
                queue_ms: 0,
                compile_ms: 0,
                download_ms: 0,
                download_bytes: 0,
                dtlto_telemetry: None,
            });
        }
        // CrateKindClippy span.
        req.spans.push(CrateSpanProto {
            crate_name: "app_clippy".to_string(),
            kind: CrateKindProto::CrateKindClippy as i32,
            outcome: CrateOutcomeProto::CrateOutcomeRemoteMiss as i32,
            start_ms: 600,
            duration_ms: 25,
            estimated_local_ms: 80,
            fallback_reason: String::new(),
            stderr_snippet: String::new(),
            fix_hint: String::new(),
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            link_mode: "none".to_string(),
            shadow_proc_macro_count: 0,
            offload_category: "remote_clippy".to_string(),
            dep_indices: Vec::new(),
            upload_ms: 0,
            queue_ms: 0,
            compile_ms: 0,
            download_ms: 0,
            download_bytes: 0,
            dtlto_telemetry: None,
        });
        // CrateKindRustdocTest span with tiny duration (1ms) after >512 CrateKindLib spans;
        // must still be retained ahead of CrateKindLib spans.
        req.spans.push(CrateSpanProto {
            crate_name: "app_doctests".to_string(),
            kind: CrateKindProto::CrateKindRustdocTest as i32,
            outcome: CrateOutcomeProto::CrateOutcomeRemoteHit as i32,
            start_ms: 700,
            duration_ms: 1,
            estimated_local_ms: 5,
            fallback_reason: String::new(),
            stderr_snippet: String::new(),
            fix_hint: String::new(),
            target_triple: "aarch64-apple-darwin".to_string(),
            link_mode: "client_virtual_sysroot".to_string(),
            shadow_proc_macro_count: 1,
            offload_category: "remote_rustdoc_test".to_string(),
            dep_indices: Vec::new(),
            upload_ms: 0,
            queue_ms: 0,
            compile_ms: 0,
            download_ms: 0,
            download_bytes: 0,
            dtlto_telemetry: None,
        });

        let build_id = store.record_build("acme", req).unwrap();
        drop(store);

        let reopened = BuildStore::open(&db_path).unwrap();
        let detail_doc = reopened.get_build("acme", &build_id).unwrap().unwrap();
        let (summary, spans) = (detail_doc.summary, detail_doc.spans);
        assert_eq!(summary.command, "cargo test --doc --release");
        assert_eq!(summary.offload_category_counts.get("pure_rust"), Some(&515));
        assert_eq!(
            summary.offload_category_counts.get("remote_clippy"),
            Some(&1)
        );
        assert_eq!(
            summary.offload_category_counts.get("remote_rustdoc_test"),
            Some(&1)
        );
        assert_eq!(spans.len(), MAX_BUILD_SPANS);

        let doctest_span = spans
            .iter()
            .find(|s| s.crate_name == "app_doctests")
            .expect("CrateKindRustdocTest span must be retained ahead of CrateKindLib spans");
        assert_eq!(
            doctest_span.kind,
            CrateKindProto::CrateKindRustdocTest as i32
        );
        assert_eq!(doctest_span.offload_category, "remote_rustdoc_test");

        let clippy_span = spans
            .iter()
            .find(|s| s.crate_name == "app_clippy")
            .expect("CrateKindClippy span should be retained by duration");
        assert_eq!(clippy_span.kind, CrateKindProto::CrateKindClippy as i32);
        assert_eq!(clippy_span.offload_category, "remote_clippy");
    }

    #[test]
    fn record_and_get_build_remaps_and_sanitizes_dep_indices() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("builds_dag.db");
        let store = BuildStore::open(&db_path).unwrap();

        let mut req = sample_req("org/dag-app", 1_700_000_060_000);
        req.total_crates = 517;
        req.spans.clear();

        // 515 fast CrateKindLib spans at start_ms = 0..515; the earliest 5 (indices 0..5)
        // will be dropped when select_priority_span_indices caps at MAX_BUILD_SPANS (512).
        for idx in 0..515u64 {
            req.spans.push(CrateSpanProto {
                crate_name: format!("fast_{idx}"),
                kind: CrateKindProto::CrateKindLib as i32,
                outcome: CrateOutcomeProto::CrateOutcomeRemoteHit as i32,
                start_ms: idx,
                duration_ms: 10,
                estimated_local_ms: 20,
                fallback_reason: String::new(),
                stderr_snippet: String::new(),
                fix_hint: String::new(),
                target_triple: String::new(),
                link_mode: String::new(),
                shadow_proc_macro_count: 0,
                offload_category: String::new(),
                dep_indices: Vec::new(),
                upload_ms: 0,
                queue_ms: 0,
                compile_ms: 0,
                download_ms: 0,
                download_bytes: 0,
                dtlto_telemetry: None,
            });
        }
        // Index 515: slow lib starting at t=100, which will be retained and sorted
        // before fast_101..fast_514.
        req.spans.push(CrateSpanProto {
            crate_name: "slow_lib".to_string(),
            kind: CrateKindProto::CrateKindLib as i32,
            outcome: CrateOutcomeProto::CrateOutcomeRemoteMiss as i32,
            start_ms: 100,
            duration_ms: 5_000,
            estimated_local_ms: 10_000,
            fallback_reason: String::new(),
            stderr_snippet: String::new(),
            fix_hint: String::new(),
            target_triple: String::new(),
            link_mode: String::new(),
            shadow_proc_macro_count: 0,
            offload_category: String::new(),
            dep_indices: vec![5, 0, 515, 9999, 5],
            upload_ms: 0,
            queue_ms: 0,
            compile_ms: 0,
            download_ms: 0,
            download_bytes: 0,
            dtlto_telemetry: None,
        });
        // Index 516: final bin starting at t=200, depending on dropped (0), kept+reordered (515),
        // duplicate (515), self-edge (516), and out-of-bounds (9999).
        req.spans.push(CrateSpanProto {
            crate_name: "final_bin".to_string(),
            kind: CrateKindProto::CrateKindBin as i32,
            outcome: CrateOutcomeProto::CrateOutcomeRemoteMiss as i32,
            start_ms: 200,
            duration_ms: 50,
            estimated_local_ms: 100,
            fallback_reason: String::new(),
            stderr_snippet: String::new(),
            fix_hint: String::new(),
            target_triple: String::new(),
            link_mode: String::new(),
            shadow_proc_macro_count: 0,
            offload_category: String::new(),
            dep_indices: vec![0, 515, 515, 516, 9999],
            upload_ms: 0,
            queue_ms: 0,
            compile_ms: 0,
            download_ms: 0,
            download_bytes: 0,
            dtlto_telemetry: None,
        });

        let build_id = store.record_build("acme", req).unwrap();
        drop(store);

        let reopened = BuildStore::open(&db_path).unwrap();
        let spans = reopened.get_build("acme", &build_id).unwrap().unwrap().spans;
        assert_eq!(spans.len(), MAX_BUILD_SPANS);

        let fast_5_pos = spans
            .iter()
            .position(|s| s.crate_name == "fast_5")
            .expect("fast_5 retained");
        let slow_pos = spans
            .iter()
            .position(|s| s.crate_name == "slow_lib")
            .expect("slow_lib retained");
        let bin_span = spans
            .iter()
            .find(|s| s.crate_name == "final_bin")
            .expect("final_bin retained");

        assert_ne!(slow_pos, 515);
        assert_eq!(spans[slow_pos].dep_indices, vec![fast_5_pos as u32]);
        assert_eq!(bin_span.dep_indices, vec![slow_pos as u32]);
    }

    #[test]
    fn client_version_persists_and_migrates() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("legacy_builds.db");

        // 1. Seed a legacy builds table without the `client_version` column.
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE builds (
                    tenant_id TEXT NOT NULL,
                    build_id TEXT NOT NULL,
                    repo TEXT NOT NULL,
                    branch TEXT NOT NULL,
                    commit_sha TEXT NOT NULL,
                    command TEXT NOT NULL,
                    source INTEGER NOT NULL,
                    status INTEGER NOT NULL,
                    started_at_unix_ms INTEGER NOT NULL,
                    wall_ms INTEGER NOT NULL,
                    estimated_local_ms INTEGER NOT NULL,
                    cache_hits INTEGER NOT NULL,
                    total_crates INTEGER NOT NULL,
                    bwob_bytes_skipped INTEGER NOT NULL,
                    peak_cores INTEGER NOT NULL,
                    crate_names_index TEXT NOT NULL,
                    spans_json TEXT NOT NULL,
                    offload_category_counts_json TEXT NOT NULL DEFAULT '{}',
                    fallback_reason_counts_json TEXT NOT NULL DEFAULT '{}',
                    created_at_unix_secs INTEGER NOT NULL,
                    PRIMARY KEY (tenant_id, build_id)
                );
                INSERT INTO builds (
                    tenant_id, build_id, repo, branch, commit_sha, command,
                    source, status, started_at_unix_ms, wall_ms, estimated_local_ms,
                    cache_hits, total_crates, bwob_bytes_skipped, peak_cores,
                    crate_names_index, spans_json, created_at_unix_secs
                ) VALUES (
                    'acme', 'bld_legacy', 'org/repo', 'main', 'abc', 'cargo build',
                    1, 1, 1700000000000, 100, 200,
                    1, 1, 0, 4,
                    'alpha', '[]', 1700000000
                );",
            )
            .unwrap();
        }

        // 2. BuildStore::open migrates the legacy table and defaults existing rows to "".
        let store = BuildStore::open(&db_path).unwrap();
        let legacy_summary = store.get_build("acme", "bld_legacy").unwrap().unwrap().summary;
        assert_eq!(legacy_summary.client_version, "");

        // 3. Round-trip normalized, capped, and invalid client_version values.
        let mut req_norm = sample_req("org/norm", 1_700_000_001_000);
        req_norm.client_version = "  v0.3.6-rc1  ".to_string();
        let id_norm = store.record_build("acme", req_norm).unwrap();

        let mut req_invalid = sample_req("org/bad", 1_700_000_002_000);
        req_invalid.client_version = "not a version".to_string();
        let id_invalid = store.record_build("acme", req_invalid).unwrap();

        let mut req_long = sample_req("org/long", 1_700_000_003_000);
        req_long.client_version = format!("0.3.6-{}", "x".repeat(40));
        let id_long = store.record_build("acme", req_long).unwrap();

        let got_norm = store.get_build("acme", &id_norm).unwrap().unwrap().summary;
        assert_eq!(got_norm.client_version, "0.3.6-rc1");

        let got_invalid = store.get_build("acme", &id_invalid).unwrap().unwrap().summary;
        assert_eq!(got_invalid.client_version, "");

        let got_long = store.get_build("acme", &id_long).unwrap().unwrap().summary;
        assert_eq!(got_long.client_version.len(), 32);
        assert!(got_long.client_version.starts_with("0.3.6-"));

        let listed = store
            .list_builds("acme", 10, None, None, None, None, None)
            .unwrap()
            .builds;
        assert_eq!(
            listed
                .iter()
                .find(|b| b.build_id == id_norm)
                .unwrap()
                .client_version,
            "0.3.6-rc1"
        );
        let all_listed = store
            .list_builds_all_tenants(10, None, None, None, None, None)
            .unwrap()
            .builds;
        assert_eq!(
            all_listed
                .iter()
                .find(|b| b.build_id == id_norm)
                .unwrap()
                .client_version,
            "0.3.6-rc1"
        );
    }

    #[test]
    fn list_builds_cursor_encode_decode_rejects_malformed() {
        let cursor = ListBuildsCursor {
            started_at_unix_ms: 1_700_000_123_456,
            build_id: "bld_abc:123".to_string(),
            tenant_id: "tenant:one".to_string(),
        };
        let encoded = encode_list_builds_cursor(&cursor);
        assert_eq!(decode_list_builds_cursor(&encoded).unwrap(), cursor);

        // Empty and oversized
        assert!(decode_list_builds_cursor("").is_err());
        let oversized = format!("v1:1:{}:{}", "61".repeat(260), "62");
        assert!(oversized.len() > MAX_LIST_CURSOR_BYTES);
        assert!(decode_list_builds_cursor(&oversized).is_err());

        // Wrong version or wrong part count
        assert!(decode_list_builds_cursor("v2:100:61:62").is_err());
        assert!(decode_list_builds_cursor("v1:100:61").is_err());
        assert!(decode_list_builds_cursor("v1:100:61:62:63").is_err());

        // Negative or non-numeric timestamp
        assert!(decode_list_builds_cursor("v1:-1:61:62").is_err());
        assert!(decode_list_builds_cursor("v1:abc:61:62").is_err());

        // Odd-length or non-hex, non-utf8, or empty decoded IDs
        assert!(decode_list_builds_cursor("v1:100:6:62").is_err());
        assert!(decode_list_builds_cursor("v1:100:zz:62").is_err());
        assert!(decode_list_builds_cursor("v1:100:ff:62").is_err());
        assert!(decode_list_builds_cursor("v1:100::62").is_err());
        assert!(decode_list_builds_cursor("v1:100:61:").is_err());
    }

    #[test]
    fn list_builds_keyset_pagination_walks_all_pages_including_timestamp_ties() {
        let store = BuildStore::in_memory();

        // Insert 7 builds: 5 sharing identical timestamp (tie-break on build_id DESC), plus 2 distinct.
        let mut expected_ids = Vec::new();
        for i in 0..5u64 {
            let id = store
                .record_build("acme", sample_req(&format!("tie/{i}"), 1_700_000_050_000))
                .unwrap();
            expected_ids.push((1_700_000_050_000u64, id));
        }
        let id_new = store
            .record_build("acme", sample_req("new/1", 1_700_000_060_000))
            .unwrap();
        expected_ids.push((1_700_000_060_000u64, id_new));
        let id_old = store
            .record_build("acme", sample_req("old/1", 1_700_000_040_000))
            .unwrap();
        expected_ids.push((1_700_000_040_000u64, id_old));

        // Sort expected by (started_at_unix_ms DESC, build_id DESC).
        expected_ids.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

        let mut collected_ids = Vec::new();
        let mut cursor: Option<ListBuildsCursor> = None;
        let mut page_count = 0usize;
        loop {
            let page = store
                .list_builds("acme", 2, None, None, None, None, cursor.as_ref())
                .unwrap();
            assert_eq!(page.aggregates.total_builds, 7);
            page_count += 1;
            collected_ids.extend(
                page.builds
                    .iter()
                    .map(|b| (b.started_at_unix_ms, b.build_id.clone())),
            );
            if page.has_more {
                let raw = page.next_cursor.expect("next_cursor when has_more=true");
                cursor = Some(decode_list_builds_cursor(&raw).unwrap());
            } else {
                assert!(page.next_cursor.is_none());
                break;
            }
        }
        assert_eq!(page_count, 4); // 2 + 2 + 2 + 1
        assert_eq!(collected_ids, expected_ids);
    }

    #[test]
    fn list_builds_all_tenants_keyset_pagination_with_ties_and_status_filter() {
        let store = BuildStore::in_memory();

        // Create builds across tenants with identical timestamps AND identical build_id across tenants
        // (PRIMARY KEY is (tenant_id, build_id)) to exercise the 3-column keyset tie-breaker!
        {
            let conn = store.db.lock().unwrap();
            for (tenant, build_id, status, ts) in [
                ("alpha", "bld_same", BuildStatusProto::BuildStatusFailed as i32, 1_700_000_100_000i64),
                ("zeta", "bld_same", BuildStatusProto::BuildStatusFailed as i32, 1_700_000_100_000i64),
                ("beta", "bld_other", BuildStatusProto::BuildStatusFailed as i32, 1_700_000_100_000i64),
                ("gamma", "bld_newer", BuildStatusProto::BuildStatusFailed as i32, 1_700_000_200_000i64),
                ("delta", "bld_passed", BuildStatusProto::BuildStatusPassed as i32, 1_700_000_300_000i64),
            ] {
                conn.execute(
                    "INSERT INTO builds (
                        tenant_id, build_id, repo, branch, commit_sha, command,
                        source, status, started_at_unix_ms, wall_ms, estimated_local_ms,
                        cache_hits, total_crates, thin_target_bytes_skipped, peak_cores,
                        crate_names_index, spans_json, created_at_unix_secs
                    ) VALUES (?1, ?2, 'org/r', 'main', 'abc', 'cargo build',
                        1, ?3, ?4, 100, 200, 1, 1, 0, 4, '', '[]', 1700000000)",
                    params![tenant, build_id, status, ts],
                )
                .unwrap();
            }
        }

        // Expected Failed order:
        // 1. (200_000, bld_newer, gamma)
        // 2. (100_000, bld_same, zeta)
        // 3. (100_000, bld_same, alpha)
        // 4. (100_000, bld_other, beta)
        let mut seen = Vec::new();
        let mut cursor: Option<ListBuildsCursor> = None;
        loop {
            let page = store
                .list_builds_all_tenants(
                    2,
                    None,
                    Some(BuildStatusProto::BuildStatusFailed as i32),
                    None,
                    None,
                    cursor.as_ref(),
                )
                .unwrap();
            assert_eq!(page.aggregates.total_builds, 5);
            seen.extend(
                page.builds
                    .iter()
                    .map(|b| (b.tenant_id.clone(), b.build_id.clone())),
            );
            if page.has_more {
                cursor = Some(decode_list_builds_cursor(&page.next_cursor.unwrap()).unwrap());
            } else {
                assert!(page.next_cursor.is_none());
                break;
            }
        }
        assert_eq!(
            seen,
            vec![
                ("gamma".to_string(), "bld_newer".to_string()),
                ("zeta".to_string(), "bld_same".to_string()),
                ("alpha".to_string(), "bld_same".to_string()),
                ("beta".to_string(), "bld_other".to_string()),
            ]
        );
    }

    #[test]
    fn builds_store_migrates_legacy_bwob_bytes_skipped_column() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("legacy_bwob_col.db");
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE builds (
                    tenant_id TEXT NOT NULL,
                    build_id TEXT NOT NULL,
                    repo TEXT NOT NULL,
                    branch TEXT NOT NULL,
                    commit_sha TEXT NOT NULL,
                    command TEXT NOT NULL,
                    source INTEGER NOT NULL,
                    status INTEGER NOT NULL,
                    started_at_unix_ms INTEGER NOT NULL,
                    wall_ms INTEGER NOT NULL,
                    estimated_local_ms INTEGER NOT NULL,
                    cache_hits INTEGER NOT NULL,
                    total_crates INTEGER NOT NULL,
                    bwob_bytes_skipped INTEGER NOT NULL,
                    peak_cores INTEGER NOT NULL,
                    crate_names_index TEXT NOT NULL,
                    spans_json TEXT NOT NULL,
                    offload_category_counts_json TEXT NOT NULL DEFAULT '{}',
                    fallback_reason_counts_json TEXT NOT NULL DEFAULT '{}',
                    client_version TEXT NOT NULL DEFAULT '',
                    created_at_unix_secs INTEGER NOT NULL,
                    PRIMARY KEY (tenant_id, build_id)
                );
                INSERT INTO builds (
                    tenant_id, build_id, repo, branch, commit_sha, command,
                    source, status, started_at_unix_ms, wall_ms, estimated_local_ms,
                    cache_hits, total_crates, bwob_bytes_skipped, peak_cores,
                    crate_names_index, spans_json, created_at_unix_secs
                ) VALUES (
                    'acme', 'bld_legacy_bwob', 'org/app', 'main', 'abc123', 'cargo check',
                    1, 1, 1700000000000, 250, 1200,
                    3, 5, 987654, 16,
                    'alpha', '[]', 1700000000
                );",
            )
            .unwrap();
        }

        let store = BuildStore::open(&db_path).unwrap();
        let summary = store
            .get_build("acme", "bld_legacy_bwob")
            .unwrap()
            .expect("migrated row must still be readable")
            .summary;
        assert_eq!(summary.thin_target_bytes_skipped, 987_654);

        let page = store
            .list_builds("acme", 10, None, None, None, None, None)
            .unwrap();
        assert_eq!(page.aggregates.total_thin_target_bytes_skipped, 987_654);

        // Verify column rename via PRAGMA table_info and re-open idempotency.
        {
            let conn = store.db.lock().unwrap();
            let mut stmt = conn.prepare("PRAGMA table_info(builds)").unwrap();
            let cols: std::collections::HashSet<String> = stmt
                .query_map([], |row| row.get::<_, String>(1))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            assert!(cols.contains("thin_target_bytes_skipped"));
            assert!(!cols.contains("bwob_bytes_skipped"));
        }
        drop(store);

        let reopened = BuildStore::open(&db_path).unwrap();
        let new_id = reopened
            .record_build("acme", sample_req("org/new", 1_700_000_010_000))
            .unwrap();
        let new_sum = reopened.get_build("acme", &new_id).unwrap().unwrap().summary;
        assert_eq!(new_sum.thin_target_bytes_skipped, 2048);
    }

    #[test]
    fn phase_timings_round_trip_and_clamp() {
        let store = BuildStore::in_memory();
        let mut req = sample_req("org/phases", 1_700_000_070_000);
        req.spans = vec![
            CrateSpanProto {
                crate_name: "normal_miss".to_string(),
                kind: CrateKindProto::CrateKindBin as i32,
                outcome: CrateOutcomeProto::CrateOutcomeRemoteMiss as i32,
                start_ms: 0,
                duration_ms: 13_780,
                estimated_local_ms: 45_000,
                fallback_reason: String::new(),
                stderr_snippet: String::new(),
                fix_hint: String::new(),
                target_triple: "x86_64-unknown-linux-gnu".to_string(),
                link_mode: String::new(),
                shadow_proc_macro_count: 0,
                offload_category: "pure_rust".to_string(),
                dep_indices: Vec::new(),
                upload_ms: 420,
                queue_ms: 310,
                compile_ms: 10_900,
                download_ms: 2_150,
                download_bytes: 68_157_440,
                dtlto_telemetry: None,
            },
            CrateSpanProto {
                crate_name: "clamped_and_zero".to_string(),
                kind: CrateKindProto::CrateKindLib as i32,
                outcome: CrateOutcomeProto::CrateOutcomeRemoteHit as i32,
                start_ms: 100,
                duration_ms: 500,
                estimated_local_ms: 2_000,
                fallback_reason: String::new(),
                stderr_snippet: String::new(),
                fix_hint: String::new(),
                target_triple: String::new(),
                link_mode: String::new(),
                shadow_proc_macro_count: 0,
                offload_category: String::new(),
                dep_indices: Vec::new(),
                upload_ms: 0,
                queue_ms: u64::MAX,
                compile_ms: 0,
                download_ms: MAX_BUILD_WALL_MS + 999,
                download_bytes: u64::MAX,
                dtlto_telemetry: None,
            },
        ];

        let build_id = store.record_build("acme", req).unwrap();
        let spans = store.get_build("acme", &build_id).unwrap().unwrap().spans;
        assert_eq!(spans.len(), 2);

        assert_eq!(spans[0].upload_ms, 420);
        assert_eq!(spans[0].queue_ms, 310);
        assert_eq!(spans[0].compile_ms, 10_900);
        assert_eq!(spans[0].download_ms, 2_150);
        assert_eq!(spans[0].download_bytes, 68_157_440);

        assert_eq!(spans[1].upload_ms, 0);
        assert_eq!(spans[1].queue_ms, MAX_BUILD_WALL_MS);
        assert_eq!(spans[1].compile_ms, 0);
        assert_eq!(spans[1].download_ms, MAX_BUILD_WALL_MS);
        assert_eq!(spans[1].download_bytes, MAX_THIN_TARGET_BYTES_SKIPPED);

        // Zero fields must be omitted from serialized spans_json.
        let spans_json: String = {
            let conn = store.db.lock().unwrap();
            conn.query_row(
                "SELECT spans_json FROM builds WHERE tenant_id = 'acme' AND build_id = ?1",
                params![build_id],
                |row| row.get(0),
            )
            .unwrap()
        };
        let raw: Vec<serde_json::Value> = serde_json::from_str(&spans_json).unwrap();
        let zero_obj = raw[1].as_object().unwrap();
        assert!(!zero_obj.contains_key("upload_ms"));
        assert!(!zero_obj.contains_key("compile_ms"));
        assert!(zero_obj.contains_key("queue_ms"));
        assert!(zero_obj.contains_key("download_ms"));
        assert!(zero_obj.contains_key("download_bytes"));
    }

    #[test]
    fn legacy_spans_json_without_phase_fields_deserializes_to_zero() {
        let legacy_json = r#"[{
            "crate_name": "legacy_crate",
            "kind": 1,
            "outcome": 1,
            "start_ms": 0,
            "duration_ms": 150,
            "estimated_local_ms": 900,
            "fallback_reason": "",
            "stderr_snippet": "",
            "fix_hint": ""
        }]"#;
        let parsed: Vec<StoredCrateSpan> = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].upload_ms, 0);
        assert_eq!(parsed[0].queue_ms, 0);
        assert_eq!(parsed[0].compile_ms, 0);
        assert_eq!(parsed[0].download_ms, 0);
        assert_eq!(parsed[0].download_bytes, 0);

        let store = BuildStore::in_memory();
        {
            let conn = store.db.lock().unwrap();
            conn.execute(
                "INSERT INTO builds (
                    tenant_id, build_id, repo, branch, commit_sha, command,
                    source, status, started_at_unix_ms, wall_ms, estimated_local_ms,
                    cache_hits, total_crates, thin_target_bytes_skipped, peak_cores,
                    crate_names_index, spans_json, created_at_unix_secs
                ) VALUES (
                    'acme', 'bld_legacy_phases', 'org/app', 'main', 'abc123', 'cargo build',
                    1, 1, 1700000000000, 150, 900,
                    1, 1, 0, 4,
                    'legacy_crate', ?1, 1700000000
                )",
                params![legacy_json],
            )
            .unwrap();
        }
        let spans = store
            .get_build("acme", "bld_legacy_phases")
            .unwrap()
            .unwrap()
            .spans;
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].upload_ms, 0);
        assert_eq!(spans[0].queue_ms, 0);
        assert_eq!(spans[0].compile_ms, 0);
        assert_eq!(spans[0].download_ms, 0);
        assert_eq!(spans[0].download_bytes, 0);
    }

    #[test]
    fn build_script_telemetry_roundtrips_clamps_scrubs_and_caps() {
        let store = BuildStore::in_memory();
        let mut req = sample_req("org/bs-telemetry", 1_700_000_080_000);

        let mut disq_reasons = HashMap::new();
        disq_reasons.insert("side_effect_outside_out_dir".to_string(), 2);
        disq_reasons.insert("Bearer secret_tok_123".to_string(), 3);
        disq_reasons.insert("zero_count".to_string(), 0);
        disq_reasons.insert(String::new(), 5);
        for i in 0..40u32 {
            disq_reasons.insert(format!("r_{i:02}"), 1);
        }

        let mut bypass_reasons = HashMap::new();
        bypass_reasons.insert("non_empty_out_dir".to_string(), 1);
        bypass_reasons.insert("ghp_secret456".to_string(), 4);

        req.build_script_summary = Some(BuildScriptSummaryProto {
            local_hits: 3,
            remote_hits: 2,
            inline_fast_path_hits: 99, // clamped to remote_hits (2)
            misses: 4,
            published: 10, // clamped to misses (4)
            bypasses: 5,
            disqualifications: 2,
            tier1_hits: 4,  // <= total_hits (5)
            tier2_hits: 99, // clamped to total_hits - tier1_hits (1)
            disqualification_reasons: disq_reasons,
            bypass_reasons,
        });

        // 550 local hits + 3 high-priority events (Disqualified, Bypass, Published)
        for i in 0..550u64 {
            req.build_script_events.push(BuildScriptEventProto {
                crate_name: format!("hit_crate_{i:03}"),
                crate_version: "1.0.0".to_string(),
                tier: BuildScriptTier::Tier1Portable as i32,
                outcome: BuildScriptOutcomeProto::BuildScriptOutcomeLocalHit as i32,
                reason_code: String::new(),
                duration_ms: 10 + i,
            });
        }
        req.build_script_events.push(BuildScriptEventProto {
            crate_name: "dirty_sc_live_secret123".to_string(),
            crate_version: format!("0.1.0-{}", "v".repeat(100)),
            tier: 99, // unknown -> Unspecified (0)
            outcome: BuildScriptOutcomeProto::BuildScriptOutcomeDisqualified as i32,
            reason_code: "token Bearer super_secret_jwt".to_string(),
            duration_ms: u64::MAX, // clamped to MAX_BUILD_WALL_MS
        });
        req.build_script_events.push(BuildScriptEventProto {
            crate_name: "bypass_only_crate".to_string(),
            crate_version: "2.3.4".to_string(),
            tier: BuildScriptTier::Unspecified as i32,
            outcome: BuildScriptOutcomeProto::BuildScriptOutcomeBypass as i32,
            reason_code: "non_empty_out_dir".to_string(),
            duration_ms: 25,
        });
        req.build_script_events.push(BuildScriptEventProto {
            crate_name: "pub_crate".to_string(),
            crate_version: "0.9.0".to_string(),
            tier: BuildScriptTier::Tier2Observed as i32,
            outcome: BuildScriptOutcomeProto::BuildScriptOutcomePublished as i32,
            reason_code: String::new(),
            duration_ms: 400,
        });

        let build_id = store.record_build("acme", req).unwrap();

        // ListBuilds returns the sanitized & clamped summary.
        let listed = store
            .list_builds("acme", 10, None, None, None, None, None)
            .unwrap()
            .builds;
        assert_eq!(listed.len(), 1);
        let list_bs = listed[0]
            .build_script_summary
            .as_ref()
            .expect("build_script_summary must be present in ListBuilds");
        assert_eq!(list_bs.local_hits, 3);
        assert_eq!(list_bs.remote_hits, 2);
        assert_eq!(list_bs.inline_fast_path_hits, 2);
        assert_eq!(list_bs.misses, 4);
        assert_eq!(list_bs.published, 4);
        assert_eq!(list_bs.bypasses, 5);
        assert_eq!(list_bs.disqualifications, 2);
        assert_eq!(list_bs.tier1_hits, 4);
        assert_eq!(list_bs.tier2_hits, 1);
        assert_eq!(list_bs.disqualification_reasons.len(), 32);
        assert_eq!(
            list_bs
                .disqualification_reasons
                .get("Bearer [REDACTED]"),
            Some(&3)
        );
        assert!(!list_bs.disqualification_reasons.contains_key("zero_count"));
        assert!(!list_bs.disqualification_reasons.contains_key(""));
        assert_eq!(list_bs.bypass_reasons.get("[REDACTED]"), Some(&4));

        // GetBuild returns matching summary and priority-ordered, scrubbed, capped events.
        let detail = store.get_build("acme", &build_id).unwrap().unwrap();
        assert_eq!(detail.summary.build_script_summary.as_ref(), Some(list_bs));
        assert_eq!(detail.build_script_events.len(), MAX_BUILD_SCRIPT_EVENTS);

        // Priority order: Disqualified/Bypass (bucket 0), Published (bucket 1), LocalHit (bucket 2).
        assert_eq!(
            detail.build_script_events[0].crate_name,
            "dirty_[REDACTED]"
        );
        assert_eq!(
            detail.build_script_events[0].crate_version.len(),
            MAX_CRATE_VERSION_BYTES
        );
        assert_eq!(
            detail.build_script_events[0].tier,
            BuildScriptTier::Unspecified as i32
        );
        assert_eq!(
            detail.build_script_events[0].outcome,
            BuildScriptOutcomeProto::BuildScriptOutcomeDisqualified as i32
        );
        assert_eq!(
            detail.build_script_events[0].reason_code,
            "token Bearer [REDACTED]"
        );
        assert_eq!(detail.build_script_events[0].duration_ms, MAX_BUILD_WALL_MS);

        assert_eq!(detail.build_script_events[1].crate_name, "bypass_only_crate");
        assert_eq!(
            detail.build_script_events[1].outcome,
            BuildScriptOutcomeProto::BuildScriptOutcomeBypass as i32
        );

        assert_eq!(detail.build_script_events[2].crate_name, "pub_crate");
        assert_eq!(
            detail.build_script_events[2].outcome,
            BuildScriptOutcomeProto::BuildScriptOutcomePublished as i32
        );

        // Search via crate_names_index finds a build-script-only crate name.
        let search_hits = store
            .list_builds("acme", 10, None, None, None, Some("bypass_only_crate"), None)
            .unwrap()
            .builds;
        assert_eq!(search_hits.len(), 1);
        assert_eq!(search_hits[0].build_id, build_id);
    }

    #[test]
    fn build_script_telemetry_synthesizes_summary_when_omitted_and_omits_when_empty() {
        let store = BuildStore::in_memory();

        // 1. Omitted summary with events -> synthesized summary.
        let mut req_events_only = sample_req("org/synth-bs", 1_700_000_090_000);
        req_events_only.build_script_summary = None;
        req_events_only.build_script_events = vec![
            BuildScriptEventProto {
                crate_name: "a".to_string(),
                crate_version: "1.0.0".to_string(),
                tier: BuildScriptTier::Tier1Portable as i32,
                outcome: BuildScriptOutcomeProto::BuildScriptOutcomeLocalHit as i32,
                reason_code: String::new(),
                duration_ms: 5,
            },
            BuildScriptEventProto {
                crate_name: "b".to_string(),
                crate_version: "1.0.0".to_string(),
                tier: BuildScriptTier::Tier2Observed as i32,
                outcome: BuildScriptOutcomeProto::BuildScriptOutcomeRemoteHit as i32,
                reason_code: String::new(),
                duration_ms: 15,
            },
            BuildScriptEventProto {
                crate_name: "c".to_string(),
                crate_version: "1.0.0".to_string(),
                tier: BuildScriptTier::Tier1Portable as i32,
                outcome: BuildScriptOutcomeProto::BuildScriptOutcomePublished as i32,
                reason_code: String::new(),
                duration_ms: 50,
            },
            BuildScriptEventProto {
                crate_name: "d".to_string(),
                crate_version: "1.0.0".to_string(),
                tier: BuildScriptTier::Unspecified as i32,
                outcome: BuildScriptOutcomeProto::BuildScriptOutcomeMiss as i32,
                reason_code: String::new(),
                duration_ms: 40,
            },
            BuildScriptEventProto {
                crate_name: "e".to_string(),
                crate_version: "1.0.0".to_string(),
                tier: BuildScriptTier::Unspecified as i32,
                outcome: BuildScriptOutcomeProto::BuildScriptOutcomeBypass as i32,
                reason_code: "non_empty_out_dir".to_string(),
                duration_ms: 12,
            },
            BuildScriptEventProto {
                crate_name: "f".to_string(),
                crate_version: "1.0.0".to_string(),
                tier: BuildScriptTier::Unspecified as i32,
                outcome: BuildScriptOutcomeProto::BuildScriptOutcomeDisqualified as i32,
                reason_code: "ghp_secret123".to_string(),
                duration_ms: 20,
            },
        ];

        let synth_id = store.record_build("acme", req_events_only).unwrap();
        let synth_detail = store.get_build("acme", &synth_id).unwrap().unwrap();
        let synth = synth_detail
            .summary
            .build_script_summary
            .expect("summary should be synthesized from events");
        assert_eq!(synth.local_hits, 1);
        assert_eq!(synth.remote_hits, 1);
        assert_eq!(synth.inline_fast_path_hits, 0);
        assert_eq!(synth.misses, 2); // 1 Miss + 1 Published
        assert_eq!(synth.published, 1);
        assert_eq!(synth.bypasses, 1);
        assert_eq!(synth.disqualifications, 1);
        assert_eq!(synth.tier1_hits, 1);
        assert_eq!(synth.tier2_hits, 1);
        assert_eq!(synth.bypass_reasons.get("non_empty_out_dir"), Some(&1));
        assert_eq!(synth.disqualification_reasons.get("[REDACTED]"), Some(&1));

        // 2. Explicit all-zero summary and no events -> omitted (None).
        let mut req_zero = sample_req("org/zero-bs", 1_700_000_091_000);
        req_zero.build_script_summary = Some(BuildScriptSummaryProto::default());
        req_zero.build_script_events.clear();
        let zero_id = store.record_build("acme", req_zero).unwrap();
        let zero_detail = store.get_build("acme", &zero_id).unwrap().unwrap();
        assert!(zero_detail.summary.build_script_summary.is_none());
        assert!(zero_detail.build_script_events.is_empty());
    }

    #[test]
    fn build_script_telemetry_migrates_legacy_db() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("legacy_no_bs_cols.db");
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE builds (
                    tenant_id TEXT NOT NULL,
                    build_id TEXT NOT NULL,
                    repo TEXT NOT NULL,
                    branch TEXT NOT NULL,
                    commit_sha TEXT NOT NULL,
                    command TEXT NOT NULL,
                    source INTEGER NOT NULL,
                    status INTEGER NOT NULL,
                    started_at_unix_ms INTEGER NOT NULL,
                    wall_ms INTEGER NOT NULL,
                    estimated_local_ms INTEGER NOT NULL,
                    cache_hits INTEGER NOT NULL,
                    total_crates INTEGER NOT NULL,
                    thin_target_bytes_skipped INTEGER NOT NULL,
                    peak_cores INTEGER NOT NULL,
                    crate_names_index TEXT NOT NULL,
                    spans_json TEXT NOT NULL,
                    offload_category_counts_json TEXT NOT NULL DEFAULT '{}',
                    fallback_reason_counts_json TEXT NOT NULL DEFAULT '{}',
                    client_version TEXT NOT NULL DEFAULT '',
                    created_at_unix_secs INTEGER NOT NULL,
                    PRIMARY KEY (tenant_id, build_id)
                );
                INSERT INTO builds (
                    tenant_id, build_id, repo, branch, commit_sha, command,
                    source, status, started_at_unix_ms, wall_ms, estimated_local_ms,
                    cache_hits, total_crates, thin_target_bytes_skipped, peak_cores,
                    crate_names_index, spans_json, created_at_unix_secs
                ) VALUES (
                    'acme', 'bld_pre_bs', 'org/app', 'main', 'abc123', 'cargo build',
                    1, 1, 1700000000000, 100, 300,
                    1, 1, 0, 4,
                    'alpha', '[]', 1700000000
                );",
            )
            .unwrap();
        }

        let store = BuildStore::open(&db_path).unwrap();
        let legacy_detail = store.get_build("acme", "bld_pre_bs").unwrap().unwrap();
        assert!(legacy_detail.summary.build_script_summary.is_none());
        assert!(legacy_detail.build_script_events.is_empty());

        let mut req = sample_req("org/new-bs", 1_700_000_095_000);
        req.build_script_summary = Some(BuildScriptSummaryProto {
            local_hits: 2,
            tier1_hits: 2,
            ..Default::default()
        });
        req.build_script_events = vec![BuildScriptEventProto {
            crate_name: "openssl-sys".to_string(),
            crate_version: "0.9.102".to_string(),
            tier: BuildScriptTier::Tier1Portable as i32,
            outcome: BuildScriptOutcomeProto::BuildScriptOutcomeLocalHit as i32,
            reason_code: String::new(),
            duration_ms: 8,
        }];
        let new_id = store.record_build("acme", req).unwrap();
        let new_detail = store.get_build("acme", &new_id).unwrap().unwrap();
        assert_eq!(
            new_detail
                .summary
                .build_script_summary
                .as_ref()
                .map(|s| s.local_hits),
            Some(2)
        );
        assert_eq!(new_detail.build_script_events.len(), 1);
        assert_eq!(new_detail.build_script_events[0].crate_name, "openssl-sys");
    }

    #[test]
    fn record_and_query_build_persists_and_scrubs_dtlto_telemetry() {
        // 1. Legacy schema migration adds `dtlto_summary_json` and preserves existing builds.
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("legacy_dtlto.db");
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE builds (
                    tenant_id TEXT NOT NULL,
                    build_id TEXT NOT NULL,
                    repo TEXT NOT NULL,
                    branch TEXT NOT NULL,
                    commit_sha TEXT NOT NULL,
                    command TEXT NOT NULL,
                    source INTEGER NOT NULL,
                    status INTEGER NOT NULL,
                    started_at_unix_ms INTEGER NOT NULL,
                    wall_ms INTEGER NOT NULL,
                    estimated_local_ms INTEGER NOT NULL,
                    cache_hits INTEGER NOT NULL,
                    total_crates INTEGER NOT NULL,
                    thin_target_bytes_skipped INTEGER NOT NULL,
                    peak_cores INTEGER NOT NULL,
                    crate_names_index TEXT NOT NULL,
                    spans_json TEXT NOT NULL,
                    offload_category_counts_json TEXT NOT NULL DEFAULT '{}',
                    fallback_reason_counts_json TEXT NOT NULL DEFAULT '{}',
                    client_version TEXT NOT NULL DEFAULT '',
                    build_script_summary_json TEXT NOT NULL DEFAULT '',
                    build_script_events_json TEXT NOT NULL DEFAULT '[]',
                    created_at_unix_secs INTEGER NOT NULL,
                    PRIMARY KEY (tenant_id, build_id)
                );
                INSERT INTO builds (
                    tenant_id, build_id, repo, branch, commit_sha, command,
                    source, status, started_at_unix_ms, wall_ms, estimated_local_ms,
                    cache_hits, total_crates, thin_target_bytes_skipped, peak_cores,
                    crate_names_index, spans_json, created_at_unix_secs
                ) VALUES (
                    'acme', 'bld_legacy', 'org/app', 'main', 'abc123', 'cargo build',
                    1, 1, 1700000000000, 100, 300,
                    1, 1, 0, 4,
                    'alpha', '[]', 1700000000
                );",
            )
            .unwrap();
        }

        let store = BuildStore::open(&db_path).unwrap();
        let legacy = store.get_build("acme", "bld_legacy").unwrap().unwrap();
        assert!(legacy.summary.dtlto_summary.is_none());

        // 2. Explicit dtlto_summary + per-span dtlto_telemetry round-trip across all 4 SELECTs
        //    with secret/path scrubbing and wall_ms clamping.
        let mut req_explicit = sample_req("org/dtlto-explicit", 1_700_000_010_000);
        req_explicit.spans[0].dtlto_telemetry = Some(DtltoJobTelemetry {
            jobs: 10,
            hits: 7,
            misses: 3,
            wall_ms: MAX_BUILD_WALL_MS + 999,
            local_fallback_jobs: 1,
            fallback_reason: "Bearer ghp_secret123 https://alice:s3cr3t@coord.example/x".to_string(),
            ..Default::default()
        });
        req_explicit.dtlto_summary = Some(DtltoJobTelemetry {
            jobs: 10,
            hits: 7,
            misses: 3,
            wall_ms: MAX_BUILD_WALL_MS + 500,
            local_fallback_jobs: 1,
            fallback_reason: "Bearer tok_xyz999 failed".to_string(),
            ..Default::default()
        });
        let explicit_id = store.record_build("acme", req_explicit).unwrap();

        let detail = store.get_build("acme", &explicit_id).unwrap().unwrap();
        let summary = detail.summary.dtlto_summary.as_ref().unwrap();
        assert_eq!(summary.jobs, 10);
        assert_eq!(summary.hits, 7);
        assert_eq!(summary.misses, 3);
        assert_eq!(summary.wall_ms, MAX_BUILD_WALL_MS);
        assert_eq!(summary.local_fallback_jobs, 1);
        assert!(!summary.fallback_reason.contains("tok_xyz999"));
        assert!(summary.fallback_reason.contains("[REDACTED]"));

        let span_tel = detail.spans[0].dtlto_telemetry.as_ref().unwrap();
        assert_eq!(span_tel.jobs, 10);
        assert_eq!(span_tel.wall_ms, MAX_BUILD_WALL_MS);
        assert!(!span_tel.fallback_reason.contains("ghp_secret123"));
        assert!(!span_tel.fallback_reason.contains("s3cr3t"));
        assert!(span_tel.fallback_reason.contains("[REDACTED]"));

        // Verify list_builds, list_builds_all_tenants (no status), and list_builds_all_tenants (with status).
        let tenant_page = store
            .list_builds("acme", 10, None, None, None, Some("dtlto-explicit"), None)
            .unwrap();
        assert_eq!(tenant_page.builds.len(), 1);
        assert_eq!(
            tenant_page.builds[0].dtlto_summary.as_ref().unwrap().hits,
            7
        );

        let all_page = store
            .list_builds_all_tenants(10, None, None, None, Some("dtlto-explicit"), None)
            .unwrap();
        assert_eq!(all_page.builds.len(), 1);
        assert_eq!(all_page.builds[0].dtlto_summary.as_ref().unwrap().hits, 7);

        let status_page = store
            .list_builds_all_tenants(
                10,
                None,
                Some(BuildStatusProto::BuildStatusPassed as i32),
                None,
                Some("dtlto-explicit"),
                None,
            )
            .unwrap();
        assert_eq!(status_page.builds.len(), 1);
        assert_eq!(
            status_page.builds[0].dtlto_summary.as_ref().unwrap().hits,
            7
        );

        // 3. Synthesize dtlto_summary from bounded_in spans when req.dtlto_summary is None.
        let mut req_synth = sample_req("org/dtlto-synth", 1_700_000_020_000);
        req_synth.dtlto_summary = None;
        let mut span2 = req_synth.spans[0].clone();
        span2.crate_name = "beta_bin".to_string();
        req_synth.spans[0].dtlto_telemetry = Some(DtltoJobTelemetry {
            jobs: 4,
            hits: 3,
            misses: 1,
            wall_ms: 150,
            local_fallback_jobs: 0,
            fallback_reason: String::new(),
            stage_ms: 10,
            thin_link_ms: 20,
            parse_dist_ms: 3,
            s3_upload_ms: 4,
            materialize_ms: 5,
            final_link_ms: 6,
            prelink_hit: false,
            prelink_miss_reason: "miss".to_string(),
            used_mold: false,
            coord_head_ms: 7,
            fleet_compute_ms: 80,
            slowest_task_ms: 45,
            slowest_bc_name: "alpha.rcgu.o".to_string(),
            stage_breakdown: String::new(),
        });
        span2.dtlto_telemetry = Some(DtltoJobTelemetry {
            jobs: 6,
            hits: 2,
            misses: 4,
            wall_ms: 250,
            local_fallback_jobs: 2,
            fallback_reason: "peer timeout ghp_abc987".to_string(),
            stage_ms: 12,
            thin_link_ms: 15,
            parse_dist_ms: 2,
            s3_upload_ms: 6,
            materialize_ms: 8,
            final_link_ms: 9,
            prelink_hit: true,
            prelink_miss_reason: "hit".to_string(),
            used_mold: true,
            coord_head_ms: 3,
            fleet_compute_ms: 120,
            slowest_task_ms: 90,
            slowest_bc_name: "beta\x1b[31m.rcgu.o".to_string(),
            stage_breakdown: String::new(),
        });
        req_synth.spans.push(span2);
        let synth_id = store.record_build("acme", req_synth).unwrap();
        let synth_detail = store.get_build("acme", &synth_id).unwrap().unwrap();
        let synth_summary = synth_detail.summary.dtlto_summary.unwrap();
        assert_eq!(synth_summary.jobs, 10);
        assert_eq!(synth_summary.hits, 5);
        assert_eq!(synth_summary.misses, 5);
        assert_eq!(synth_summary.wall_ms, 400);
        assert_eq!(synth_summary.local_fallback_jobs, 2);
        assert!(!synth_summary.fallback_reason.contains("ghp_abc987"));
        assert!(synth_summary.fallback_reason.contains("[REDACTED]"));
        assert_eq!(synth_summary.stage_ms, 22);
        assert_eq!(synth_summary.thin_link_ms, 35);
        assert_eq!(synth_summary.parse_dist_ms, 5);
        assert_eq!(synth_summary.s3_upload_ms, 10);
        assert_eq!(synth_summary.materialize_ms, 13);
        assert_eq!(synth_summary.final_link_ms, 15);
        assert!(synth_summary.prelink_hit);
        assert_eq!(synth_summary.prelink_miss_reason, "hit");
        assert!(synth_summary.used_mold);
        assert_eq!(synth_summary.coord_head_ms, 10);
        assert_eq!(synth_summary.fleet_compute_ms, 200);
        assert_eq!(synth_summary.slowest_task_ms, 90);
        assert_eq!(synth_summary.slowest_bc_name, "beta.rcgu.o");

        // Legacy StoredDtltoTelemetry JSON without fields 7..=19 deserializes cleanly.
        let legacy_json = r#"{"jobs":3,"hits":2,"misses":1,"wall_ms":42,"local_fallback_jobs":0,"fallback_reason":""}"#;
        let parsed_legacy: StoredDtltoTelemetry = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(parsed_legacy.jobs, 3);
        assert_eq!(parsed_legacy.hits, 2);
        assert_eq!(parsed_legacy.misses, 1);
        assert_eq!(parsed_legacy.wall_ms, 42);
        assert!(!parsed_legacy.prelink_hit);
        assert!(!parsed_legacy.used_mold);
        assert!(parsed_legacy.prelink_miss_reason.is_empty());
        assert!(parsed_legacy.slowest_bc_name.is_empty());

        // 4. All-zero + empty telemetry drops to None.
        let mut req_zero = sample_req("org/dtlto-zero", 1_700_000_030_000);
        req_zero.dtlto_summary = Some(DtltoJobTelemetry::default());
        req_zero.spans[0].dtlto_telemetry = Some(DtltoJobTelemetry::default());
        let zero_id = store.record_build("acme", req_zero).unwrap();
        let zero_detail = store.get_build("acme", &zero_id).unwrap().unwrap();
        assert!(zero_detail.summary.dtlto_summary.is_none());
        assert!(zero_detail.spans[0].dtlto_telemetry.is_none());
    }
}
