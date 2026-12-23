use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::Context;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params, params_from_iter};

use crate::coordinator::auth::now_unix_secs;
use crate::coordinator::cas_visibility::CasVisibilityStore;
use crate::coordinator::crates_io::validate_crates_io_hint;
use crate::proto::{
    DriverKind, ExecuteRequest, GetPrewarmStatsResponse, InputKind, PrewarmReportOutcomeProto,
    PrewarmSpecProto,
};

const PREWARM_SPEC_DOMAIN: &str = "shardc-prewarm-spec-v1";
const MAX_PREWARM_FEATURES: usize = 32;
const MAX_PREWARM_FEATURE_LEN: usize = 64;
const MAX_PREWARM_CRATE_NAME_LEN: usize = 64;
const MAX_PREWARM_CRATE_VERSION_LEN: usize = 64;
const MAX_PREWARM_RUSTC_RELEASE_LEN: usize = 32;
const MAX_PREWARM_ERROR_BYTES: usize = 512;
const RETRY_BASE_BACKOFF_SECS: u64 = 300;

const PREWARM_QUEUE_SCHEMA_SQL: &str = "
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA busy_timeout = 5000;

CREATE TABLE IF NOT EXISTS prewarm_queue (
    spec_hash TEXT PRIMARY KEY,
    crate_name TEXT NOT NULL,
    crate_version TEXT NOT NULL,
    rustc_release TEXT NOT NULL,
    target_triple TEXT NOT NULL,
    profile_preset TEXT NOT NULL,
    features_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    demand_count INTEGER NOT NULL DEFAULT 1,
    max_compile_ms INTEGER NOT NULL DEFAULT 0,
    attempts INTEGER NOT NULL DEFAULT 0,
    leased_by TEXT,
    lease_expires_at INTEGER,
    next_retry_at INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_prewarm_queue_sched
    ON prewarm_queue(status, next_retry_at, demand_count DESC, max_compile_ms DESC);
";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrewarmSpec {
    pub crate_name: String,
    pub crate_version: String,
    pub rustc_release: String,
    pub target_triple: String,
    pub profile_preset: String, // "dev" | "release-unwind" | "release-abort"
    pub features: Vec<String>,  // sorted, deduplicated, len <= 32
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PrewarmQueueCounts {
    pub pending: u64,
    pub leased: u64,
    pub completed: u64,
    pub failed: u64,
    pub total_demand_events: u64,
}

fn write_u64(h: &mut blake3::Hasher, v: u64) {
    h.update(&v.to_le_bytes());
}

fn write_str(h: &mut blake3::Hasher, s: &str) {
    write_u64(h, s.len() as u64);
    h.update(s.as_bytes());
}

/// Computes the canonical BLAKE3 hex key for a [`PrewarmSpec`].
pub fn compute_spec_hash(spec: &PrewarmSpec) -> String {
    let mut h = blake3::Hasher::new();
    write_str(&mut h, PREWARM_SPEC_DOMAIN);
    write_str(&mut h, &spec.crate_name);
    write_str(&mut h, &spec.crate_version);
    write_str(&mut h, &spec.rustc_release);
    write_str(&mut h, &spec.target_triple);
    write_str(&mut h, &spec.profile_preset);
    write_u64(&mut h, spec.features.len() as u64);
    for feat in &spec.features {
        write_str(&mut h, feat);
    }
    h.finalize().to_hex().to_string()
}

fn is_stable_rustc_release(s: &str) -> bool {
    if s.is_empty() || s.len() > MAX_PREWARM_RUSTC_RELEASE_LEN {
        return false;
    }
    let mut parts = s.split('.');
    let (Some(major), Some(minor), Some(patch), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    [major, minor, patch].into_iter().all(|seg| {
        !seg.is_empty()
            && seg.bytes().all(|b| b.is_ascii_digit())
            && seg.parse::<u32>().is_ok()
    })
}

fn is_valid_feature_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_PREWARM_FEATURE_LEN
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn is_valid_crate_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_PREWARM_CRATE_NAME_LEN
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn is_valid_crate_version(s: &str) -> bool {
    if s.is_empty() || s.len() > MAX_PREWARM_CRATE_VERSION_LEN {
        return false;
    }
    let bytes = s.as_bytes();
    let mut idx = 0;

    let major_start = idx;
    while idx < bytes.len() && bytes[idx].is_ascii_digit() {
        idx += 1;
    }
    if idx == major_start || bytes.get(idx) != Some(&b'.') {
        return false;
    }
    idx += 1;

    let minor_start = idx;
    while idx < bytes.len() && bytes[idx].is_ascii_digit() {
        idx += 1;
    }
    if idx == minor_start || bytes.get(idx) != Some(&b'.') {
        return false;
    }
    idx += 1;

    let patch_start = idx;
    while idx < bytes.len() && bytes[idx].is_ascii_digit() {
        idx += 1;
    }
    if idx == patch_start {
        return false;
    }

    let rest = &s[idx..];
    if rest.is_empty() {
        return true;
    }
    let Some(suffix) = rest.strip_prefix('.').or_else(|| rest.strip_prefix('-')) else {
        return false;
    };
    !suffix.is_empty()
        && suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

fn take_long_flag_val<'a>(
    args: &'a [String],
    i: usize,
    flag: &str,
) -> Option<(Option<&'a str>, usize)> {
    let arg = &args[i];
    if arg == flag {
        match args.get(i + 1) {
            Some(v) if v != "--" => Some((Some(v.as_str()), 2)),
            _ => Some((None, 1)),
        }
    } else {
        arg.strip_prefix(flag)
            .and_then(|r| r.strip_prefix('='))
            .map(|rest| (Some(rest), 1))
    }
}

fn is_off_value(v: &str) -> bool {
    matches!(v, "off" | "false" | "no" | "n")
}

/// Extracts a sanitized, verified [`PrewarmSpec`] from a tenant `ExecuteRequest`
/// if and only if the request represents a cacheable `crates.io` library or
/// `proc-macro` build on a supported stable toolchain and target triple.
pub fn extract_prewarm_spec_from_request(
    req: &ExecuteRequest,
    cas_visibility: Option<&CasVisibilityStore>,
) -> Option<PrewarmSpec> {
    if req.driver_kind != DriverKind::Rustc as i32 {
        return None;
    }
    if !is_stable_rustc_release(&req.rustc_release) {
        return None;
    }
    if !matches!(
        req.target_triple.as_str(),
        "x86_64-unknown-linux-gnu" | "aarch64-unknown-linux-gnu" | "aarch64-apple-darwin"
    ) {
        return None;
    }
    if req.crates_io_hints.is_empty() {
        return None;
    }

    let mut crate_name_arg: Option<&str> = None;
    let mut crate_types: Vec<&str> = Vec::new();
    let mut features: Vec<String> = Vec::new();
    let mut root_rs: Option<&str> = None;

    let mut opt_level: Option<String> = None;
    let mut panic_mode: Option<String> = None;
    let mut codegen_units: Option<String> = None;
    let mut lto_mode: Option<String> = None;
    let mut embed_bitcode: Option<String> = None;

    let mut apply_codegen = |val: &str| {
        let (raw_key, opt_val) = match val.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (val, None),
        };
        let key = raw_key.replace('_', "-");
        match key.as_str() {
            "opt-level" => {
                if let Some(v) = opt_val {
                    opt_level = Some(v.to_string());
                }
            }
            "panic" => {
                if let Some(v) = opt_val {
                    panic_mode = Some(v.to_string());
                }
            }
            "codegen-units" => {
                if let Some(v) = opt_val {
                    codegen_units = Some(v.to_string());
                }
            }
            "lto" => {
                lto_mode = Some(
                    opt_val
                        .map(|v| v.to_ascii_lowercase())
                        .unwrap_or_else(|| "yes".to_string()),
                );
            }
            "embed-bitcode" => {
                embed_bitcode = Some(
                    opt_val
                        .map(|v| v.to_ascii_lowercase())
                        .unwrap_or_else(|| "yes".to_string()),
                );
            }
            _ => {}
        }
    };

    let args = &req.normalized_args;
    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            break;
        }
        if arg == "--test" || arg == "-Z" || arg.starts_with("-Z") {
            return None;
        }
        if arg == "-O" {
            apply_codegen("opt-level=2");
            i += 1;
            continue;
        }
        if arg == "-C" || arg == "--codegen" {
            let val = args.get(i + 1).filter(|v| v.as_str() != "--")?;
            apply_codegen(val);
            i += 2;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--codegen=") {
            apply_codegen(val);
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("-C")
            && !val.is_empty()
        {
            apply_codegen(val);
            i += 1;
            continue;
        }
        if let Some((val, step)) = take_long_flag_val(args, i, "--crate-name") {
            let name = val?;
            crate_name_arg = Some(name);
            i += step;
            continue;
        }
        if let Some((val, step)) = take_long_flag_val(args, i, "--crate-type") {
            let val = val?;
            for item in val.split(',').filter(|s| !s.is_empty()) {
                crate_types.push(item);
            }
            i += step;
            continue;
        }
        if let Some((val, step)) = take_long_flag_val(args, i, "--cfg") {
            let val = val?;
            if let Some(feat) = val
                .strip_prefix("feature=\"")
                .and_then(|r| r.strip_suffix('"'))
            {
                if !is_valid_feature_name(feat) {
                    return None;
                }
                features.push(feat.to_string());
            }
            i += step;
            continue;
        }

        // Skip short flags that may take a separate token so their values are
        // never confused with positional `.rs` paths.
        if matches!(arg.as_str(), "-L" | "-l" | "-W" | "-A" | "-D" | "-F") {
            i += if args.get(i + 1).is_some_and(|v| v != "--") {
                2
            } else {
                1
            };
            continue;
        }
        if ["-L", "-l", "-W", "-A", "-D", "-F"]
            .iter()
            .any(|p| arg.starts_with(p) && arg.len() > p.len())
        {
            i += 1;
            continue;
        }

        let mut matched_other_long = false;
        for flag in [
            "--out-dir",
            "--emit",
            "--extern",
            "--remap-path-prefix",
            "--warn",
            "--remap-path-scope",
            "--allow",
            "--deny",
            "--forbid",
            "--force-warn",
            "--edition",
            "--check-cfg",
            "--error-format",
            "--json",
            "--color",
            "--diagnostic-width",
            "--cap-lints",
        ] {
            if let Some((_, step)) = take_long_flag_val(args, i, flag) {
                i += step;
                matched_other_long = true;
                break;
            }
        }
        if matched_other_long {
            continue;
        }

        if arg.starts_with('-') {
            i += 1;
            continue;
        }

        if arg.ends_with(".rs") {
            let rel = arg.strip_prefix("/__shardc__/").unwrap_or(arg);
            if !rel.starts_with("src/") || root_rs.is_some() {
                return None;
            }
            root_rs = Some(rel);
        }
        i += 1;
    }

    if crate_name_arg.is_some_and(|n| n.starts_with("build_script_")) {
        return None;
    }
    if crate_types.is_empty()
        || !crate_types
            .iter()
            .all(|ct| matches!(*ct, "lib" | "rlib" | "proc-macro"))
    {
        return None;
    }
    if crate::worker::toolchain::is_darwin_target(&req.target_triple)
        && crate_types.contains(&"proc-macro")
    {
        return None;
    }
    root_rs?;

    features.sort();
    features.dedup();
    if features.len() > MAX_PREWARM_FEATURES {
        return None;
    }

    let profile_preset = if matches!(opt_level.as_deref(), None | Some("0"))
        && matches!(panic_mode.as_deref(), None | Some("unwind"))
        && lto_mode.as_deref().is_none_or(is_off_value)
        && matches!(codegen_units.as_deref(), None | Some("16") | Some("256"))
    {
        "dev"
    } else if opt_level.as_deref() == Some("3")
        && matches!(panic_mode.as_deref(), None | Some("unwind"))
        && lto_mode.as_deref().is_none_or(is_off_value)
        && matches!(codegen_units.as_deref(), None | Some("16"))
    {
        "release-unwind"
    } else if opt_level.as_deref() == Some("3")
        && panic_mode.as_deref() == Some("abort")
        && codegen_units.as_deref() == Some("1")
        && matches!(
            lto_mode.as_deref(),
            None | Some("fat" | "yes" | "true" | "y")
        )
        && !embed_bitcode.as_deref().is_some_and(is_off_value)
    {
        "release-abort"
    } else {
        return None;
    };

    let src_entry = req.input_manifest.iter().find(|f| {
        f.kind == InputKind::TreeBundle as i32 && f.canonical_path == "src"
    })?;

    let hint = req
        .crates_io_hints
        .iter()
        .find(|h| h.bundle_digest == src_entry.digest)?;
    validate_crates_io_hint(hint).ok()?;
    if let Some(vis) = cas_visibility
        && !vis.is_public(&src_entry.digest)
    {
        return None;
    }
    if !is_valid_crate_name(&hint.crate_name) || !is_valid_crate_version(&hint.crate_version) {
        return None;
    }

    Some(PrewarmSpec {
        crate_name: hint.crate_name.clone(),
        crate_version: hint.crate_version.clone(),
        rustc_release: req.rustc_release.clone(),
        target_triple: req.target_triple.clone(),
        profile_preset: profile_preset.to_string(),
        features,
    })
}

#[derive(Debug)]
pub struct PrewarmQueueStore {
    db: Mutex<Connection>,
    max_entries: usize,
    max_attempts: u32,
}

impl PrewarmQueueStore {
    pub fn open(path: &Path, max_entries: usize, max_attempts: u32) -> anyhow::Result<Arc<Self>> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).with_context(|| {
                format!("failed to create prewarm queue dir {}", parent.display())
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
                        "failed to create prewarm queue db {} with mode 0600",
                        path.display()
                    )
                })?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).with_context(|| {
                format!("failed to enforce 0600 permissions on {}", path.display())
            })?;
        }

        let conn = Connection::open(path)
            .with_context(|| format!("failed to open prewarm queue db {}", path.display()))?;
        conn.execute_batch(PREWARM_QUEUE_SCHEMA_SQL).with_context(|| {
            format!("failed to initialize prewarm queue schema in {}", path.display())
        })?;

        Ok(Arc::new(Self {
            db: Mutex::new(conn),
            max_entries: max_entries.max(1),
            max_attempts: max_attempts.max(1),
        }))
    }

    pub fn in_memory(max_entries: usize, max_attempts: u32) -> Arc<Self> {
        let conn =
            Connection::open_in_memory().expect("failed to open in-memory prewarm queue sqlite db");
        conn.execute_batch(PREWARM_QUEUE_SCHEMA_SQL)
            .expect("failed to initialize in-memory prewarm queue schema");
        Arc::new(Self {
            db: Mutex::new(conn),
            max_entries: max_entries.max(1),
            max_attempts: max_attempts.max(1),
        })
    }

    pub fn record_miss(&self, spec: &PrewarmSpec, compile_ms: u64) -> anyhow::Result<()> {
        let spec_hash = compute_spec_hash(spec);
        let features_json = serde_json::to_string(&spec.features)?;
        let now = now_unix_secs().min(i64::MAX as u64) as i64;
        let compile_ms_i64 = compile_ms.min(i64::MAX as u64) as i64;

        let mut conn = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("prewarm_queue db mutex poisoned"))?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO prewarm_queue (
                spec_hash, crate_name, crate_version, rustc_release, target_triple,
                profile_preset, features_json, status, demand_count, max_compile_ms,
                attempts, leased_by, lease_expires_at, next_retry_at, last_error,
                created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'pending', 1, ?8, 0, NULL, NULL, 0, '', ?9, ?9)
             ON CONFLICT(spec_hash) DO UPDATE SET
                demand_count = demand_count + 1,
                max_compile_ms = MAX(max_compile_ms, excluded.max_compile_ms),
                updated_at = excluded.updated_at",
            params![
                spec_hash,
                spec.crate_name,
                spec.crate_version,
                spec.rustc_release,
                spec.target_triple,
                spec.profile_preset,
                features_json,
                compile_ms_i64,
                now,
            ],
        )?;

        let total: i64 = tx.query_row("SELECT COUNT(*) FROM prewarm_queue", [], |r| r.get(0))?;
        let total_usize = usize::try_from(total.max(0)).unwrap_or(usize::MAX);
        if total_usize > self.max_entries {
            let mut remaining = total_usize - self.max_entries;
            let deleted_terminal = tx.execute(
                "DELETE FROM prewarm_queue
                 WHERE spec_hash IN (
                     SELECT spec_hash FROM prewarm_queue
                     WHERE status IN ('completed', 'failed')
                     ORDER BY updated_at ASC, created_at ASC, spec_hash ASC
                     LIMIT ?1
                 )",
                params![remaining.min(i64::MAX as usize) as i64],
            )?;
            remaining = remaining.saturating_sub(deleted_terminal);
            if remaining > 0 {
                tx.execute(
                    "DELETE FROM prewarm_queue
                     WHERE spec_hash IN (
                         SELECT spec_hash FROM prewarm_queue
                         WHERE status = 'pending'
                         ORDER BY demand_count ASC, max_compile_ms ASC, created_at ASC, spec_hash ASC
                         LIMIT ?1
                     )",
                    params![remaining.min(i64::MAX as usize) as i64],
                )?;
            }
        }

        tx.commit()?;
        Ok(())
    }

    pub fn lease_specs(
        &self,
        limit: u32,
        lease_secs: u64,
        worker_id: &str,
        rustc_releases: &[String],
        target_triples: &[String],
    ) -> anyhow::Result<Vec<PrewarmSpecProto>> {
        let limit = if limit == 0 { 8 } else { limit }.clamp(1, 32) as usize;
        let lease_secs = if lease_secs == 0 { 600 } else { lease_secs }.clamp(60, 3600);
        let now_u64 = now_unix_secs();
        let now = now_u64.min(i64::MAX as u64) as i64;
        let lease_expires_at = now_u64.saturating_add(lease_secs).min(i64::MAX as u64) as i64;

        let mut conn = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("prewarm_queue db mutex poisoned"))?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        tx.execute(
            "UPDATE prewarm_queue
             SET status = 'pending', leased_by = NULL, lease_expires_at = NULL, updated_at = ?1
             WHERE status = 'leased' AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?1",
            params![now],
        )?;

        let mut sql = String::from(
            "SELECT spec_hash, crate_name, crate_version, rustc_release, target_triple, \
             profile_preset, features_json, demand_count, max_compile_ms, attempts \
             FROM prewarm_queue \
             WHERE status = 'pending' AND next_retry_at <= ?",
        );
        let mut bind_params: Vec<rusqlite::types::Value> = vec![rusqlite::types::Value::Integer(now)];

        if !rustc_releases.is_empty() {
            sql.push_str(" AND rustc_release IN (");
            for (idx, rel) in rustc_releases.iter().enumerate() {
                if idx > 0 {
                    sql.push(',');
                }
                sql.push('?');
                bind_params.push(rusqlite::types::Value::Text(rel.clone()));
            }
            sql.push(')');
        }

        if !target_triples.is_empty() {
            sql.push_str(" AND target_triple IN (");
            for (idx, triple) in target_triples.iter().enumerate() {
                if idx > 0 {
                    sql.push(',');
                }
                sql.push('?');
                bind_params.push(rusqlite::types::Value::Text(triple.clone()));
            }
            sql.push(')');
        }

        sql.push_str(" ORDER BY demand_count DESC, max_compile_ms DESC, created_at ASC LIMIT ?");
        bind_params.push(rusqlite::types::Value::Integer(limit as i64));

        let selected = {
            let mut stmt = tx.prepare(&sql)?;
            let rows = stmt.query_map(params_from_iter(bind_params), |row| {
                let spec_hash: String = row.get(0)?;
                let crate_name: String = row.get(1)?;
                let crate_version: String = row.get(2)?;
                let rustc_release: String = row.get(3)?;
                let target_triple: String = row.get(4)?;
                let profile_preset: String = row.get(5)?;
                let features_json: String = row.get(6)?;
                let demand_count: i64 = row.get(7)?;
                let max_compile_ms: i64 = row.get(8)?;
                let attempts: i64 = row.get(9)?;
                Ok((
                    spec_hash,
                    crate_name,
                    crate_version,
                    rustc_release,
                    target_triple,
                    profile_preset,
                    features_json,
                    demand_count,
                    max_compile_ms,
                    attempts,
                ))
            })?;
            let mut out = Vec::new();
            for row in rows {
                let (
                    spec_hash,
                    crate_name,
                    crate_version,
                    rustc_release,
                    target_triple,
                    profile_preset,
                    features_json,
                    demand_count,
                    max_compile_ms,
                    attempts,
                ) = row?;
                let features: Vec<String> = serde_json::from_str(&features_json)
                    .with_context(|| format!("invalid features_json for spec {spec_hash}"))?;
                out.push(PrewarmSpecProto {
                    spec_hash,
                    crate_name,
                    crate_version,
                    rustc_release,
                    target_triple,
                    profile_preset,
                    features,
                    demand_count: u64::try_from(demand_count.max(0)).unwrap_or(0),
                    max_compile_ms: u64::try_from(max_compile_ms.max(0)).unwrap_or(0),
                    attempts: u32::try_from(attempts.max(0)).unwrap_or(u32::MAX),
                });
            }
            out
        };

        if !selected.is_empty() {
            let mut upd = tx.prepare(
                "UPDATE prewarm_queue
                 SET status = 'leased', leased_by = ?1, lease_expires_at = ?2, updated_at = ?3
                 WHERE spec_hash = ?4",
            )?;
            for spec in &selected {
                upd.execute(params![worker_id, lease_expires_at, now, spec.spec_hash])?;
            }
        }

        tx.commit()?;
        Ok(selected)
    }

    pub fn report_result(
        &self,
        spec_hash: &str,
        worker_id: &str,
        outcome: PrewarmReportOutcomeProto,
        error_msg: &str,
        compile_ms: u64,
    ) -> anyhow::Result<bool> {
        let scrubbed_err =
            crate::telemetry::scrub_secrets_and_paths(error_msg, &[], MAX_PREWARM_ERROR_BYTES);
        let now_u64 = now_unix_secs();
        let now = now_u64.min(i64::MAX as u64) as i64;
        let compile_ms_i64 = compile_ms.min(i64::MAX as u64) as i64;

        let mut conn = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("prewarm_queue db mutex poisoned"))?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let existing_attempts: Option<i64> = tx
            .query_row(
                "SELECT attempts FROM prewarm_queue
                 WHERE spec_hash = ?1 AND status = 'leased' AND leased_by = ?2",
                params![spec_hash, worker_id],
                |row| row.get(0),
            )
            .optional()?;

        let Some(attempts_i64) = existing_attempts else {
            return Ok(false);
        };

        match outcome {
            PrewarmReportOutcomeProto::PrewarmOutcomeCompleted => {
                tx.execute(
                    "UPDATE prewarm_queue
                     SET status = 'completed',
                         leased_by = NULL,
                         lease_expires_at = NULL,
                         last_error = '',
                         max_compile_ms = MAX(max_compile_ms, ?1),
                         updated_at = ?2
                     WHERE spec_hash = ?3",
                    params![compile_ms_i64, now, spec_hash],
                )?;
            }
            PrewarmReportOutcomeProto::PrewarmOutcomeRetryableError => {
                let new_attempts = u32::try_from(attempts_i64.max(0))
                    .unwrap_or(u32::MAX)
                    .saturating_add(1);
                if new_attempts >= self.max_attempts {
                    tx.execute(
                        "UPDATE prewarm_queue
                         SET status = 'failed',
                             attempts = ?1,
                             leased_by = NULL,
                             lease_expires_at = NULL,
                             last_error = ?2,
                             updated_at = ?3
                         WHERE spec_hash = ?4",
                        params![i64::from(new_attempts), scrubbed_err, now, spec_hash],
                    )?;
                } else {
                    let backoff = RETRY_BASE_BACKOFF_SECS
                        .saturating_mul(1u64 << new_attempts.saturating_sub(1).min(10));
                    let next_retry_at =
                        now_u64.saturating_add(backoff).min(i64::MAX as u64) as i64;
                    tx.execute(
                        "UPDATE prewarm_queue
                         SET status = 'pending',
                             attempts = ?1,
                             leased_by = NULL,
                             lease_expires_at = NULL,
                             next_retry_at = ?2,
                             last_error = ?3,
                             updated_at = ?4
                         WHERE spec_hash = ?5",
                        params![
                            i64::from(new_attempts),
                            next_retry_at,
                            scrubbed_err,
                            now,
                            spec_hash
                        ],
                    )?;
                }
            }
            PrewarmReportOutcomeProto::PrewarmOutcomePermanentError => {
                let new_attempts = u32::try_from(attempts_i64.max(0))
                    .unwrap_or(u32::MAX)
                    .saturating_add(1);
                tx.execute(
                    "UPDATE prewarm_queue
                     SET status = 'failed',
                         attempts = ?1,
                         leased_by = NULL,
                         lease_expires_at = NULL,
                         last_error = ?2,
                         updated_at = ?3
                     WHERE spec_hash = ?4",
                    params![i64::from(new_attempts), scrubbed_err, now, spec_hash],
                )?;
            }
            PrewarmReportOutcomeProto::PrewarmOutcomeUnspecified => {
                return Ok(false);
            }
        }

        tx.commit()?;
        Ok(true)
    }

    pub fn stats(&self) -> anyhow::Result<GetPrewarmStatsResponse> {
        let counts = self.query_counts()?;
        Ok(GetPrewarmStatsResponse {
            pending_count: counts.pending,
            leased_count: counts.leased,
            completed_count: counts.completed,
            failed_count: counts.failed,
            total_demand_events: counts.total_demand_events,
        })
    }

    pub fn snapshot_counts(&self) -> PrewarmQueueCounts {
        self.query_counts().unwrap_or_default()
    }

    fn query_counts(&self) -> anyhow::Result<PrewarmQueueCounts> {
        let conn = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("prewarm_queue db mutex poisoned"))?;
        conn.query_row(
            "SELECT
                COALESCE(SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'leased' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(demand_count), 0)
             FROM prewarm_queue",
            [],
            |row| {
                let pending: i64 = row.get(0)?;
                let leased: i64 = row.get(1)?;
                let completed: i64 = row.get(2)?;
                let failed: i64 = row.get(3)?;
                let total_demand: i64 = row.get(4)?;
                Ok(PrewarmQueueCounts {
                    pending: u64::try_from(pending.max(0)).unwrap_or(0),
                    leased: u64::try_from(leased.max(0)).unwrap_or(0),
                    completed: u64::try_from(completed.max(0)).unwrap_or(0),
                    failed: u64::try_from(failed.max(0)).unwrap_or(0),
                    total_demand_events: u64::try_from(total_demand.max(0)).unwrap_or(0),
                })
            },
        )
        .map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{CratesIoHint, InputFile};

    fn sample_digest(tag: &str) -> String {
        blake3::hash(tag.as_bytes()).to_hex().to_string()
    }

    fn sample_sha256(tag: &str) -> String {
        use sha2::{Digest, Sha256};
        let d = Sha256::digest(tag.as_bytes());
        d.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn base_crates_io_req(bundle_digest: &str) -> ExecuteRequest {
        ExecuteRequest {
            protocol_version: crate::proto::PROTOCOL_VERSION,
            rustc_release: "1.99.1".to_string(),
            rustc_commit_hash: "abc123".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "21.1.0".to_string(),
            normalized_args: vec![
                "--crate-name".to_string(),
                "serde_json".to_string(),
                "--edition".to_string(),
                "2021".to_string(),
                "/__shardc__/src/lib.rs".to_string(),
                "--crate-type".to_string(),
                "lib".to_string(),
                "--emit=metadata,link".to_string(),
                "--out-dir".to_string(),
                "/__shardc__/emit".to_string(),
            ],
            input_manifest: vec![InputFile {
                canonical_path: "src".to_string(),
                kind: InputKind::TreeBundle as i32,
                is_executable: false,
                digest: bundle_digest.to_string(),
                symlink_target: String::new(),
            }],
            crates_io_hints: vec![CratesIoHint {
                bundle_digest: bundle_digest.to_string(),
                crate_name: "serde_json".to_string(),
                crate_version: "1.0.140".to_string(),
                package_sha256: sample_sha256("serde_json-1.0.140"),
            }],
            ..Default::default()
        }
    }

    #[test]
    fn extract_spec_matches_verified_public_crates_io_and_rejects_forged_private_or_bin_or_build_rs()
    {
        let dir = tempfile::tempdir().unwrap();
        let vis = CasVisibilityStore::open(&dir.path().join("vis.db")).unwrap();

        let pub_digest = sample_digest("pub-src");
        let priv_digest = sample_digest("priv-src");
        vis.record_blob("public", &pub_digest, 128).unwrap();
        vis.record_blob("acme", &priv_digest, 128).unwrap();

        // Valid verified public crates.io lib.
        let ok_req = base_crates_io_req(&pub_digest);
        let spec = extract_prewarm_spec_from_request(&ok_req, Some(&vis)).unwrap();
        assert_eq!(spec.crate_name, "serde_json");
        assert_eq!(spec.crate_version, "1.0.140");
        assert_eq!(spec.profile_preset, "dev");

        // Rejects private/forged bundle digest not in PUBLIC_NAMESPACE.
        let forged_req = base_crates_io_req(&priv_digest);
        assert!(extract_prewarm_spec_from_request(&forged_req, Some(&vis)).is_none());

        // Rejects mismatched hint bundle_digest.
        let mut wrong_hint = ok_req.clone();
        wrong_hint.crates_io_hints[0].bundle_digest = sample_digest("other");
        assert!(extract_prewarm_spec_from_request(&wrong_hint, Some(&vis)).is_none());

        // Rejects invalid hint sha256.
        let mut bad_sha = ok_req.clone();
        bad_sha.crates_io_hints[0].package_sha256 = "not-sha256".to_string();
        assert!(extract_prewarm_spec_from_request(&bad_sha, Some(&vis)).is_none());

        // Rejects binary crate-type.
        let mut bin_req = ok_req.clone();
        bin_req.normalized_args = vec![
            "--crate-name".to_string(),
            "my_bin".to_string(),
            "/__shardc__/src/main.rs".to_string(),
            "--crate-type".to_string(),
            "bin".to_string(),
        ];
        assert!(extract_prewarm_spec_from_request(&bin_req, Some(&vis)).is_none());

        // Rejects --test.
        let mut test_req = ok_req.clone();
        test_req.normalized_args.push("--test".to_string());
        assert!(extract_prewarm_spec_from_request(&test_req, Some(&vis)).is_none());

        // Rejects build_script_*, and build.rs outside src/.
        let mut build_rs_req = ok_req.clone();
        build_rs_req.normalized_args = vec![
            "--crate-name".to_string(),
            "build_script_build".to_string(),
            "/__shardc__/build.rs".to_string(),
            "--crate-type".to_string(),
            "lib".to_string(),
        ];
        assert!(extract_prewarm_spec_from_request(&build_rs_req, Some(&vis)).is_none());

        let mut custom_build_rs_req = ok_req.clone();
        custom_build_rs_req.normalized_args = vec![
            "--crate-name".to_string(),
            "build_script_custom".to_string(),
            "/__shardc__/src/lib.rs".to_string(),
            "--crate-type".to_string(),
            "lib".to_string(),
        ];
        assert!(extract_prewarm_spec_from_request(&custom_build_rs_req, Some(&vis)).is_none());

        let mut non_src_rs = ok_req.clone();
        non_src_rs.normalized_args[4] = "/__shardc__/build.rs".to_string();
        assert!(extract_prewarm_spec_from_request(&non_src_rs, Some(&vis)).is_none());

        // Rejects nightly / non-stable rustc_release and unsupported targets and -Z flags.
        let mut nightly_req = ok_req.clone();
        nightly_req.rustc_release = "1.99.0-nightly".to_string();
        assert!(extract_prewarm_spec_from_request(&nightly_req, Some(&vis)).is_none());

        // Rejects non-Rustc driver kinds (Clippy / RustdocTest).
        let mut clippy_req = ok_req.clone();
        clippy_req.driver_kind = DriverKind::Clippy as i32;
        assert!(extract_prewarm_spec_from_request(&clippy_req, Some(&vis)).is_none());

        let mut rustdoc_req = ok_req.clone();
        rustdoc_req.driver_kind = DriverKind::RustdocTest as i32;
        assert!(extract_prewarm_spec_from_request(&rustdoc_req, Some(&vis)).is_none());

        let mut win_req = ok_req.clone();
        win_req.target_triple = "x86_64-pc-windows-msvc".to_string();
        assert!(extract_prewarm_spec_from_request(&win_req, Some(&vis)).is_none());

        let mut z_req = ok_req;
        z_req.normalized_args.push("-Zthreads=8".to_string());
        assert!(extract_prewarm_spec_from_request(&z_req, Some(&vis)).is_none());
    }

    #[test]
    fn extract_spec_classifies_dev_release_unwind_release_abort_and_features() {
        let digest = sample_digest("classify");
        let mut req = base_crates_io_req(&digest);
        req.target_triple = "aarch64-unknown-linux-gnu".to_string();
        req.normalized_args.extend([
            "--crate-type=proc-macro".to_string(),
            "--cfg".to_string(),
            "feature=\"std\"".to_string(),
            "--cfg=feature=\"derive\"".to_string(),
            "--cfg".to_string(),
            "feature=\"std\"".to_string(),
            "--check-cfg".to_string(),
            "cfg(feature, values(\"ignored\"))".to_string(),
            "-Ccodegen-units=256".to_string(),
        ]);
        let dev_spec = extract_prewarm_spec_from_request(&req, None).unwrap();
        assert_eq!(dev_spec.profile_preset, "dev");
        assert_eq!(dev_spec.features, vec!["derive", "std"]);

        // release-unwind: opt-level=3, unwind, lto=off, codegen-units=16
        let mut rel_unwind = base_crates_io_req(&digest);
        rel_unwind.normalized_args.extend([
            "-C".to_string(),
            "opt_level=3".to_string(),
            "--codegen=codegen-units=16".to_string(),
            "-C".to_string(),
            "lto=off".to_string(),
        ]);
        assert_eq!(
            extract_prewarm_spec_from_request(&rel_unwind, None)
                .unwrap()
                .profile_preset,
            "release-unwind"
        );

        // release-abort: opt-level=3, panic=abort, codegen-units=1, lto=fat/none, embed-bitcode not off
        let mut rel_abort = base_crates_io_req(&digest);
        rel_abort.normalized_args.extend([
            "-Copt-level=3".to_string(),
            "-Cpanic=abort".to_string(),
            "-C".to_string(),
            "codegen_units=1".to_string(),
            "-C".to_string(),
            "lto=fat".to_string(),
        ]);
        assert_eq!(
            extract_prewarm_spec_from_request(&rel_abort, None)
                .unwrap()
                .profile_preset,
            "release-abort"
        );

        // release-abort with embed-bitcode=no is rejected
        rel_abort.normalized_args.push("-Cembed-bitcode=no".to_string());
        assert!(extract_prewarm_spec_from_request(&rel_abort, None).is_none());

        // -O (opt-level=2) is not in the 3 presets
        let mut opt_o = base_crates_io_req(&digest);
        opt_o.normalized_args.push("-O".to_string());
        assert!(extract_prewarm_spec_from_request(&opt_o, None).is_none());
    }

    #[test]
    fn queue_dedups_demand_leases_by_priority_reclaims_expired_backs_off_and_never_resets_permanent_failure()
    {
        let store = PrewarmQueueStore::in_memory(100, 2);

        let spec_low = PrewarmSpec {
            crate_name: "itoa".to_string(),
            crate_version: "1.0.14".to_string(),
            rustc_release: "1.99.1".to_string(),
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            profile_preset: "dev".to_string(),
            features: vec![],
        };
        let spec_high = PrewarmSpec {
            crate_name: "syn".to_string(),
            crate_version: "2.0.90".to_string(),
            rustc_release: "1.99.1".to_string(),
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            profile_preset: "release-abort".to_string(),
            features: vec!["full".to_string()],
        };
        let spec_other_target = PrewarmSpec {
            crate_name: "libc".to_string(),
            crate_version: "0.2.170".to_string(),
            rustc_release: "1.99.1".to_string(),
            target_triple: "aarch64-unknown-linux-gnu".to_string(),
            profile_preset: "dev".to_string(),
            features: vec![],
        };

        store.record_miss(&spec_low, 800).unwrap();
        store.record_miss(&spec_high, 1_500).unwrap();
        store.record_miss(&spec_high, 2_500).unwrap();
        store.record_miss(&spec_other_target, 9_000).unwrap();

        let stats = store.stats().unwrap();
        assert_eq!(stats.pending_count, 3);
        assert_eq!(stats.total_demand_events, 4);

        // Target filter + priority order (spec_high has demand_count=2, max_compile_ms=2500).
        let leased = store
            .lease_specs(
                10,
                60,
                "pw-1",
                &[],
                &["x86_64-unknown-linux-gnu".to_string()],
            )
            .unwrap();
        assert_eq!(leased.len(), 2);
        assert_eq!(leased[0].crate_name, "syn");
        assert_eq!(leased[0].demand_count, 2);
        assert_eq!(leased[0].max_compile_ms, 2_500);
        assert_eq!(leased[1].crate_name, "itoa");

        // Wrong worker cannot report result.
        assert!(
            !store
                .report_result(
                    &leased[0].spec_hash,
                    "pw-other",
                    PrewarmReportOutcomeProto::PrewarmOutcomeCompleted,
                    "",
                    1_200,
                )
                .unwrap()
        );

        // Complete spec_high; subsequent miss bumps demand_count but NEVER resets 'completed'.
        assert!(
            store
                .report_result(
                    &leased[0].spec_hash,
                    "pw-1",
                    PrewarmReportOutcomeProto::PrewarmOutcomeCompleted,
                    "",
                    3_000,
                )
                .unwrap()
        );
        store.record_miss(&spec_high, 4_000).unwrap();

        // Expire lease on spec_low manually and verify reclamation.
        {
            let conn = store.db.lock().unwrap();
            conn.execute(
                "UPDATE prewarm_queue SET lease_expires_at = 1 WHERE spec_hash = ?1",
                params![leased[1].spec_hash],
            )
            .unwrap();
        }
        let reclaimed = store
            .lease_specs(
                10,
                60,
                "pw-2",
                &[],
                &["x86_64-unknown-linux-gnu".to_string()],
            )
            .unwrap();
        assert_eq!(reclaimed.len(), 1);
        assert_eq!(reclaimed[0].spec_hash, leased[1].spec_hash);

        // First retryable error -> back to pending with backoff in future (not immediately leasable).
        assert!(
            store
                .report_result(
                    &reclaimed[0].spec_hash,
                    "pw-2",
                    PrewarmReportOutcomeProto::PrewarmOutcomeRetryableError,
                    "transient sc_pw_secret123 failure",
                    500,
                )
                .unwrap()
        );
        assert!(
            store
                .lease_specs(10, 60, "pw-2", &[], &["x86_64-unknown-linux-gnu".to_string()])
                .unwrap()
                .is_empty()
        );
        {
            let conn = store.db.lock().unwrap();
            let (status, attempts, last_err, next_retry): (String, i64, String, i64) = conn
                .query_row(
                    "SELECT status, attempts, last_error, next_retry_at FROM prewarm_queue WHERE spec_hash = ?1",
                    params![reclaimed[0].spec_hash],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .unwrap();
            assert_eq!(status, "pending");
            assert_eq!(attempts, 1);
            assert!(!last_err.contains("sc_pw_secret123"));
            assert!(next_retry > 0);
            // Make retryable now; second retryable error reaches max_attempts (2) -> 'failed'.
            conn.execute(
                "UPDATE prewarm_queue SET next_retry_at = 0 WHERE spec_hash = ?1",
                params![reclaimed[0].spec_hash],
            )
            .unwrap();
        }
        let retry_lease = store
            .lease_specs(10, 60, "pw-2", &[], &["x86_64-unknown-linux-gnu".to_string()])
            .unwrap();
        assert_eq!(retry_lease.len(), 1);
        assert_eq!(retry_lease[0].attempts, 1);
        assert!(
            store
                .report_result(
                    &retry_lease[0].spec_hash,
                    "pw-2",
                    PrewarmReportOutcomeProto::PrewarmOutcomeRetryableError,
                    "second failure",
                    500,
                )
                .unwrap()
        );

        // Additional miss on failed row must NEVER reset 'failed' back to 'pending'.
        store.record_miss(&spec_low, 999).unwrap();

        // Permanent error on spec_other_target.
        let aarch = store
            .lease_specs(
                10,
                60,
                "pw-arm",
                &[],
                &["aarch64-unknown-linux-gnu".to_string()],
            )
            .unwrap();
        assert_eq!(aarch.len(), 1);
        assert!(
            store
                .report_result(
                    &aarch[0].spec_hash,
                    "pw-arm",
                    PrewarmReportOutcomeProto::PrewarmOutcomePermanentError,
                    "permanent compile error",
                    400,
                )
                .unwrap()
        );
        store.record_miss(&spec_other_target, 9_500).unwrap();

        let final_stats = store.stats().unwrap();
        assert_eq!(final_stats.pending_count, 0);
        assert_eq!(final_stats.leased_count, 0);
        assert_eq!(final_stats.completed_count, 1);
        assert_eq!(final_stats.failed_count, 2);
        assert_eq!(final_stats.total_demand_events, 7);
    }

    #[test]
    fn extract_prewarm_spec_accepts_aarch64_apple_darwin_rlib_and_rejects_darwin_proc_macro() {
        let digest = sample_digest("darwin-prewarm");

        // 1. aarch64-apple-darwin rlib/lib is accepted.
        let mut darwin_lib = base_crates_io_req(&digest);
        darwin_lib.host_triple = "aarch64-apple-darwin".to_string();
        darwin_lib.target_triple = "aarch64-apple-darwin".to_string();
        darwin_lib.normalized_args = vec![
            "--crate-name".to_string(),
            "serde_json".to_string(),
            "--edition".to_string(),
            "2021".to_string(),
            "/__shardc__/src/lib.rs".to_string(),
            "--crate-type".to_string(),
            "rlib".to_string(),
            "--emit=metadata,link".to_string(),
            "--out-dir".to_string(),
            "/__shardc__/emit".to_string(),
        ];
        let spec = extract_prewarm_spec_from_request(&darwin_lib, None)
            .expect("aarch64-apple-darwin rlib should be accepted");
        assert_eq!(spec.target_triple, "aarch64-apple-darwin");
        assert_eq!(spec.crate_name, "serde_json");
        assert_eq!(spec.profile_preset, "dev");

        // 2. aarch64-apple-darwin proc-macro is rejected (host-mode Mac prewarming deferred).
        let mut darwin_pm = darwin_lib.clone();
        darwin_pm.normalized_args = vec![
            "--crate-name".to_string(),
            "serde_derive".to_string(),
            "--edition".to_string(),
            "2021".to_string(),
            "/__shardc__/src/lib.rs".to_string(),
            "--crate-type=proc-macro".to_string(),
            "--emit=metadata,link".to_string(),
            "--out-dir".to_string(),
            "/__shardc__/emit".to_string(),
        ];
        assert!(
            extract_prewarm_spec_from_request(&darwin_pm, None).is_none(),
            "aarch64-apple-darwin proc-macro must be rejected"
        );

        // 3. Mixed crate-type containing proc-macro on Darwin is also rejected.
        let mut darwin_mixed = darwin_lib;
        darwin_mixed.normalized_args = vec![
            "--crate-name".to_string(),
            "mixed".to_string(),
            "/__shardc__/src/lib.rs".to_string(),
            "--crate-type".to_string(),
            "rlib,proc-macro".to_string(),
        ];
        assert!(extract_prewarm_spec_from_request(&darwin_mixed, None).is_none());

        // 4. x86_64-apple-darwin remains rejected.
        let mut intel_darwin = base_crates_io_req(&digest);
        intel_darwin.target_triple = "x86_64-apple-darwin".to_string();
        assert!(extract_prewarm_spec_from_request(&intel_darwin, None).is_none());
    }
}
