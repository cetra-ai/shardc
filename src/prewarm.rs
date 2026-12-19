use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use anyhow::Context;
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};

use crate::config::ClientConfig;
use crate::coordinator::admin_cli::connect_coordinator_channel;
use crate::coordinator::auth::now_unix_secs;
use crate::proto::identity_service_client::IdentityServiceClient;
use crate::proto::prewarm_service_client::PrewarmServiceClient;
use crate::proto::{
    GetPrewarmStatsRequest, LeasePrewarmSpecsRequest, MAX_GRPC_MESSAGE_BYTES,
    PrewarmReportOutcomeProto, PrewarmSpecProto, ReportPrewarmResultRequest, TokenRole,
    WhoAmIRequest,
};

pub const SEED_MANIFEST_VERSION: u32 = 1;

const MAX_CRATE_NAME_LEN: usize = 64;
const MAX_CRATE_VERSION_LEN: usize = 64;
const MAX_FEATURE_LEN: usize = 64;
const MAX_FEATURES_PER_DEP: usize = 32;
const MAX_REVERSE_DEPS_PER_CRATE: usize = 10_000;
const SEED_BATCH_TIMEOUT: Duration = Duration::from_secs(1800);
const SEED_SINGLE_TIMEOUT: Duration = Duration::from_secs(600);
const MAX_DAEMON_FILTERS: usize = 32;
const MAX_WORKER_ID_LEN: usize = 128;
const MAX_REPORT_ERROR_BYTES: usize = 512;

const TRANSIENT_STDERR_MARKERS: &[&str] = &[
    "could not resolve host",
    "failed to download",
    "spurious network error",
    "connection refused",
    "connection reset",
    "timed out",
    "http 5",
    "status 429",
    "status 50",
    "coordinator",
    "transport error",
    "unavailable",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SeedManifest {
    pub version: u32,
    pub generated_at_unix_secs: u64,
    pub crates: Vec<SeedCrateEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SeedCrateEntry {
    pub name: String,
    pub version: String,
    pub downloads: u64,
    pub reverse_deps: u64,
    pub direct_deps: u32,
    pub is_proc_macro: bool,
    pub has_build_script: bool,
    #[serde(default)]
    pub features: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrewarmProfile {
    Dev,
    ReleaseUnwind,
    ReleaseAbort,
}

impl PrewarmProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dev => "dev",
            Self::ReleaseUnwind => "release-unwind",
            Self::ReleaseAbort => "release-abort",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyntheticDep {
    pub name: String,
    pub version: String,
    pub default_features: bool,
    pub features: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PrewarmStatsJson {
    pub pending_count: u64,
    pub leased_count: u64,
    pub completed_count: u64,
    pub failed_count: u64,
    pub total_demand_events: u64,
}

pub struct PrewarmBuildOutcome {
    pub exit_ok: bool,
    pub timed_out: bool,
    pub stderr: String,
    pub elapsed_ms: u64,
}

/// Validates that the authenticated caller has `TokenRole::Prewarmer` (or
/// `TokenRole::Legacy` when `multi_tenant` is false).
pub fn validate_prewarmer_whoami(role: i32, multi_tenant: bool) -> anyhow::Result<()> {
    match TokenRole::try_from(role) {
        Ok(TokenRole::Prewarmer) => Ok(()),
        Ok(TokenRole::Legacy) if !multi_tenant => Ok(()),
        Ok(TokenRole::Legacy) => anyhow::bail!(
            "prewarm requires a 'prewarmer' token role in multi-tenant mode, but authenticated as 'legacy'"
        ),
        Ok(other) => {
            let role_name = match other {
                TokenRole::Tenant => "tenant",
                TokenRole::Worker => "worker",
                TokenRole::Admin => "admin",
                TokenRole::Unspecified => "unspecified",
                TokenRole::Prewarmer | TokenRole::Legacy => unreachable!(),
            };
            anyhow::bail!(
                "prewarm requires a 'prewarmer' token role, but authenticated as '{role_name}'"
            )
        }
        Err(_) => anyhow::bail!(
            "prewarm requires a 'prewarmer' token role, but authenticated with unknown role {role}"
        ),
    }
}

fn validate_crate_name(s: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        !s.is_empty()
            && s.len() <= MAX_CRATE_NAME_LEN
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'),
        "invalid crate name {s:?}"
    );
    Ok(())
}

fn validate_crate_version(s: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        !s.is_empty() && s.len() <= MAX_CRATE_VERSION_LEN && !s.contains(".."),
        "invalid crate version {s:?}"
    );
    let bytes = s.as_bytes();
    let mut idx = 0usize;

    for seg_idx in 0..3 {
        let start = idx;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() {
            idx += 1;
        }
        anyhow::ensure!(idx > start, "invalid crate version {s:?}");
        if seg_idx < 2 {
            anyhow::ensure!(
                bytes.get(idx) == Some(&b'.'),
                "invalid crate version {s:?}"
            );
            idx += 1;
        }
    }

    let rest = &s[idx..];
    if rest.is_empty() {
        return Ok(());
    }
    let Some(suffix) = rest.strip_prefix('.').or_else(|| rest.strip_prefix('-')) else {
        anyhow::bail!("invalid crate version {s:?}");
    };
    anyhow::ensure!(
        !suffix.is_empty()
            && suffix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-'),
        "invalid crate version {s:?}"
    );
    Ok(())
}

fn validate_feature_name(s: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        !s.is_empty()
            && s.len() <= MAX_FEATURE_LEN
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')),
        "invalid feature name {s:?}"
    );
    Ok(())
}

pub(crate) fn validate_target_triple(s: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        matches!(
            s,
            "x86_64-unknown-linux-gnu" | "aarch64-unknown-linux-gnu" | "aarch64-apple-darwin"
        ),
        "unsupported target triple {s:?}; expected x86_64-unknown-linux-gnu, aarch64-unknown-linux-gnu, or aarch64-apple-darwin"
    );
    Ok(())
}

pub(crate) fn should_use_lib_only_for_prewarm(
    profile: PrewarmProfile,
    target_triple: Option<&str>,
) -> bool {
    profile == PrewarmProfile::ReleaseAbort
        && target_triple.is_some_and(crate::toolchain::is_darwin_target)
}

/// Validates a stable `X.Y.Z` rustc release string (`<= 32` bytes).
pub fn validate_rustc_release(s: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        !s.is_empty() && s.len() <= 32,
        "invalid rustc release {s:?}"
    );
    let mut parts = s.split('.');
    let (Some(major), Some(minor), Some(patch), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        anyhow::bail!("invalid rustc release {s:?}; expected X.Y.Z");
    };
    for seg in [major, minor, patch] {
        anyhow::ensure!(
            !seg.is_empty()
                && seg.bytes().all(|b| b.is_ascii_digit())
                && seg.parse::<u32>().is_ok(),
            "invalid rustc release {s:?}; expected X.Y.Z"
        );
    }
    Ok(())
}

/// Validates a synthetic dependency entry before emitting it into `Cargo.toml`.
pub fn validate_synthetic_dep(dep: &SyntheticDep) -> anyhow::Result<()> {
    validate_crate_name(&dep.name)?;
    validate_crate_version(&dep.version)?;
    anyhow::ensure!(
        dep.features.len() <= MAX_FEATURES_PER_DEP,
        "crate {} has {} features, exceeding limit {MAX_FEATURES_PER_DEP}",
        dep.name,
        dep.features.len()
    );
    for feat in &dep.features {
        validate_feature_name(feat)?;
    }
    Ok(())
}

fn parse_single_profile(token: &str) -> anyhow::Result<PrewarmProfile> {
    match token {
        "dev" => Ok(PrewarmProfile::Dev),
        "release-unwind" => Ok(PrewarmProfile::ReleaseUnwind),
        "release-abort" => Ok(PrewarmProfile::ReleaseAbort),
        other => anyhow::bail!(
            "unknown prewarm profile {other:?}; expected dev, release-unwind, or release-abort"
        ),
    }
}

/// Parses a comma-separated list of prewarm profile names, preserving order
/// and deduplicating repeated values.
pub(crate) fn parse_profiles(profiles_csv: &str) -> anyhow::Result<Vec<PrewarmProfile>> {
    anyhow::ensure!(
        !profiles_csv.trim().is_empty(),
        "--profiles must not be empty"
    );
    let mut out = Vec::new();
    for raw in profiles_csv.split(',') {
        let token = raw.trim();
        anyhow::ensure!(
            !token.is_empty(),
            "--profiles contains an empty profile entry"
        );
        let profile = parse_single_profile(token)?;
        if !out.contains(&profile) {
            out.push(profile);
        }
    }
    Ok(out)
}

/// Renders an isolated synthetic workspace `Cargo.toml` pinning each crate's
/// exact version and configuring `[profile.release]` for the requested profile.
pub fn render_synthetic_cargo_toml(
    entries: &[SyntheticDep],
    profile: PrewarmProfile,
) -> anyhow::Result<String> {
    use std::fmt::Write;

    let mut out = String::new();
    out.push_str("[workspace]\n\n");
    out.push_str("[package]\n");
    out.push_str("name = \"shardc-prewarm-harness\"\n");
    out.push_str("version = \"0.0.0\"\n");
    out.push_str("edition = \"2021\"\n\n");
    out.push_str("[dependencies]\n");

    for (idx, dep) in entries.iter().enumerate() {
        validate_synthetic_dep(dep)?;
        let pkg_toml = serde_json::to_string(&dep.name)?;
        let ver_toml = serde_json::to_string(&format!("={}", dep.version))?;
        let feats_toml = serde_json::to_string(&dep.features)?;
        let _ = writeln!(
            out,
            "dep_{idx} = {{ package = {pkg_toml}, version = {ver_toml}, default-features = {}, features = {feats_toml} }}",
            dep.default_features
        );
    }

    match profile {
        PrewarmProfile::Dev | PrewarmProfile::ReleaseUnwind => {}
        PrewarmProfile::ReleaseAbort => {
            out.push_str(
                "\n[profile.release]\nopt-level = 3\npanic = \"abort\"\ncodegen-units = 1\nlto = \"fat\"\n",
            );
        }
    }

    Ok(out)
}

/// Partitions `entries` into batches of at most `batch_size.clamp(1, 100)`
/// such that no crate name appears more than once in the same batch.
pub fn partition_batches(entries: &[SyntheticDep], batch_size: usize) -> Vec<Vec<SyntheticDep>> {
    let cap = batch_size.clamp(1, 100);
    let mut batches: Vec<(Vec<SyntheticDep>, HashSet<String>)> = Vec::new();
    for entry in entries {
        if let Some((batch, seen)) = batches
            .iter_mut()
            .find(|(b, seen)| b.len() < cap && !seen.contains(&entry.name))
        {
            seen.insert(entry.name.clone());
            batch.push(entry.clone());
        } else {
            let mut seen = HashSet::with_capacity(cap.min(16));
            seen.insert(entry.name.clone());
            batches.push((vec![entry.clone()], seen));
        }
    }
    batches.into_iter().map(|(b, _)| b).collect()
}

/// Byte-level streaming RFC-4180 CSV record reader supporting multiline quoted
/// fields and `""` quote escapes.
struct CsvRecordReader<R: BufRead> {
    reader: R,
    first_record: bool,
}

impl<R: BufRead> CsvRecordReader<R> {
    fn new(reader: R) -> Self {
        Self {
            reader,
            first_record: true,
        }
    }

    fn next_byte(&mut self) -> anyhow::Result<Option<u8>> {
        let buf = self.reader.fill_buf()?;
        if buf.is_empty() {
            return Ok(None);
        }
        let b = buf[0];
        self.reader.consume(1);
        Ok(Some(b))
    }

    fn peek_byte(&mut self) -> anyhow::Result<Option<u8>> {
        let buf = self.reader.fill_buf()?;
        Ok(buf.first().copied())
    }

    fn consume_optional_lf(&mut self) -> anyhow::Result<()> {
        if self.peek_byte()? == Some(b'\n') {
            self.reader.consume(1);
        }
        Ok(())
    }

    fn next_record(&mut self) -> anyhow::Result<Option<Vec<String>>> {
        #[derive(Clone, Copy)]
        enum State {
            FieldStart,
            Unquoted,
            Quoted,
            AfterQuote,
        }

        let first = loop {
            match self.next_byte()? {
                None => return Ok(None),
                Some(b'\r' | b'\n') => continue,
                Some(b) => break b,
            }
        };

        let mut fields = Vec::new();
        let mut cur: Vec<u8> = Vec::new();
        let mut state = match first {
            b'"' => State::Quoted,
            b',' => {
                fields.push(String::new());
                State::FieldStart
            }
            b => {
                cur.push(b);
                State::Unquoted
            }
        };

        loop {
            match state {
                State::FieldStart => match self.next_byte()? {
                    None => {
                        fields.push(String::new());
                        break;
                    }
                    Some(b'"') => state = State::Quoted,
                    Some(b',') => fields.push(String::new()),
                    Some(b'\r') => {
                        self.consume_optional_lf()?;
                        fields.push(String::new());
                        break;
                    }
                    Some(b'\n') => {
                        fields.push(String::new());
                        break;
                    }
                    Some(b) => {
                        cur.push(b);
                        state = State::Unquoted;
                    }
                },
                State::Unquoted => {
                    let buf = self.reader.fill_buf()?;
                    if buf.is_empty() {
                        fields.push(String::from_utf8(std::mem::take(&mut cur))?);
                        break;
                    }
                    if let Some(pos) = buf
                        .iter()
                        .position(|&b| matches!(b, b',' | b'\r' | b'\n'))
                    {
                        cur.extend_from_slice(&buf[..pos]);
                        let delim = buf[pos];
                        self.reader.consume(pos + 1);
                        if delim == b',' {
                            fields.push(String::from_utf8(std::mem::take(&mut cur))?);
                            state = State::FieldStart;
                        } else {
                            if delim == b'\r' {
                                self.consume_optional_lf()?;
                            }
                            fields.push(String::from_utf8(std::mem::take(&mut cur))?);
                            break;
                        }
                    } else {
                        cur.extend_from_slice(buf);
                        let len = buf.len();
                        self.reader.consume(len);
                    }
                }
                State::Quoted => {
                    let buf = self.reader.fill_buf()?;
                    if buf.is_empty() {
                        anyhow::bail!("unterminated quoted CSV field");
                    }
                    if let Some(pos) = buf.iter().position(|&b| b == b'"') {
                        cur.extend_from_slice(&buf[..pos]);
                        self.reader.consume(pos + 1);
                        state = State::AfterQuote;
                    } else {
                        cur.extend_from_slice(buf);
                        let len = buf.len();
                        self.reader.consume(len);
                    }
                }
                State::AfterQuote => match self.next_byte()? {
                    None => {
                        fields.push(String::from_utf8(std::mem::take(&mut cur))?);
                        break;
                    }
                    Some(b'"') => {
                        cur.push(b'"');
                        state = State::Quoted;
                    }
                    Some(b',') => {
                        fields.push(String::from_utf8(std::mem::take(&mut cur))?);
                        state = State::FieldStart;
                    }
                    Some(b'\r') => {
                        self.consume_optional_lf()?;
                        fields.push(String::from_utf8(std::mem::take(&mut cur))?);
                        break;
                    }
                    Some(b'\n') => {
                        fields.push(String::from_utf8(std::mem::take(&mut cur))?);
                        break;
                    }
                    Some(other) => {
                        anyhow::bail!(
                            "unexpected byte 0x{other:02x} after closing quote in CSV field"
                        );
                    }
                },
            }
        }

        if self.first_record {
            self.first_record = false;
            if let Some(first_cell) = fields.first_mut()
                && let Some(stripped) = first_cell.strip_prefix('\u{feff}')
            {
                *first_cell = stripped.to_string();
            }
        }

        Ok(Some(fields))
    }
}

struct CsvHeaderIndex {
    cols: HashMap<String, usize>,
}

impl CsvHeaderIndex {
    fn from_header(header: Vec<String>) -> Self {
        let mut cols = HashMap::with_capacity(header.len());
        for (idx, name) in header.into_iter().enumerate() {
            cols.insert(name, idx);
        }
        Self { cols }
    }

    fn req(&self, name: &str, csv_name: &str) -> anyhow::Result<usize> {
        self.cols
            .get(name)
            .copied()
            .with_context(|| format!("{csv_name} is missing required column {name:?}"))
    }

    fn opt(&self, name: &str) -> Option<usize> {
        self.cols.get(name).copied()
    }
}

fn parse_pg_bool(s: &str) -> Option<bool> {
    match s.trim().to_ascii_lowercase().as_str() {
        "t" | "true" | "1" => Some(true),
        "f" | "false" | "0" => Some(false),
        _ => None,
    }
}

fn parse_stable_semver(num: &str) -> Option<(u64, u64, u64)> {
    if num.contains('-') || num.contains('+') {
        return None;
    }
    let mut parts = num.split('.');
    let (Some(maj), Some(min), Some(pat), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    let parse_seg = |s: &str| -> Option<u64> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse::<u64>().ok()
    };
    Some((parse_seg(maj)?, parse_seg(min)?, parse_seg(pat)?))
}

fn parse_u64_or_zero(s: &str) -> anyhow::Result<u64> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(0);
    }
    trimmed
        .parse::<u64>()
        .with_context(|| format!("invalid u64 value {trimmed:?}"))
}

fn csv_cell<'a>(row: &'a [String], idx: usize, csv_name: &str) -> anyhow::Result<&'a str> {
    row.get(idx)
        .map(String::as_str)
        .with_context(|| format!("{csv_name} row has only {} columns, expected > {idx}", row.len()))
}

struct CrateMeta {
    name: String,
    crates_csv_downloads: u64,
}

struct CandidateVersion {
    version_id: u64,
    num: String,
    semver: (u64, u64, u64),
    has_build_script: bool,
}

struct SelectedVersion {
    crate_id: u64,
    name: String,
    version: String,
    direct_deps: u32,
    has_build_script: bool,
    is_proc_macro: bool,
}

fn read_crates_csv<R: Read>(
    reader: R,
    crates_by_id: &mut HashMap<u64, CrateMeta>,
) -> anyhow::Result<()> {
    let mut csv = CsvRecordReader::new(BufReader::new(reader));
    let Some(header) = csv.next_record()? else {
        anyhow::bail!("crates.csv is empty");
    };
    let hdr = CsvHeaderIndex::from_header(header);
    let id_idx = hdr.req("id", "crates.csv")?;
    let name_idx = hdr.req("name", "crates.csv")?;
    let dl_idx = hdr.opt("downloads");

    while let Some(row) = csv.next_record()? {
        let id = csv_cell(&row, id_idx, "crates.csv")?.trim().parse::<u64>()?;
        let name = csv_cell(&row, name_idx, "crates.csv")?.trim().to_string();
        let crates_csv_downloads = match dl_idx {
            Some(idx) => parse_u64_or_zero(csv_cell(&row, idx, "crates.csv")?)?,
            None => 0,
        };
        crates_by_id.insert(
            id,
            CrateMeta {
                name,
                crates_csv_downloads,
            },
        );
    }
    Ok(())
}

fn read_crate_downloads_csv<R: Read>(
    reader: R,
    crate_downloads: &mut HashMap<u64, u64>,
) -> anyhow::Result<()> {
    let mut csv = CsvRecordReader::new(BufReader::new(reader));
    let Some(header) = csv.next_record()? else {
        anyhow::bail!("crate_downloads.csv is empty");
    };
    let hdr = CsvHeaderIndex::from_header(header);
    let id_idx = hdr.req("crate_id", "crate_downloads.csv")?;
    let dl_idx = hdr.req("downloads", "crate_downloads.csv")?;

    while let Some(row) = csv.next_record()? {
        let crate_id = csv_cell(&row, id_idx, "crate_downloads.csv")?
            .trim()
            .parse::<u64>()?;
        let downloads = parse_u64_or_zero(csv_cell(&row, dl_idx, "crate_downloads.csv")?)?;
        crate_downloads.insert(crate_id, downloads);
    }
    Ok(())
}

fn read_versions_csv<R: Read>(
    reader: R,
    keep_versions: usize,
    all_version_to_crate: &mut HashMap<u64, u64>,
    version_downloads_sum: &mut HashMap<u64, u64>,
    candidates_by_crate: &mut HashMap<u64, Vec<CandidateVersion>>,
) -> anyhow::Result<()> {
    let mut csv = CsvRecordReader::new(BufReader::new(reader));
    let Some(header) = csv.next_record()? else {
        anyhow::bail!("versions.csv is empty");
    };
    let hdr = CsvHeaderIndex::from_header(header);
    let id_idx = hdr.req("id", "versions.csv")?;
    let crate_id_idx = hdr.req("crate_id", "versions.csv")?;
    let num_idx = hdr.req("num", "versions.csv")?;
    let yanked_idx = hdr.req("yanked", "versions.csv")?;
    let dl_idx = hdr.opt("downloads");
    let links_idx = hdr.opt("links");
    let has_lib_idx = hdr.opt("has_lib");

    while let Some(row) = csv.next_record()? {
        let yanked = parse_pg_bool(csv_cell(&row, yanked_idx, "versions.csv")?);
        if yanked == Some(true) {
            continue;
        }
        let version_id = csv_cell(&row, id_idx, "versions.csv")?
            .trim()
            .parse::<u64>()?;
        let crate_id = csv_cell(&row, crate_id_idx, "versions.csv")?
            .trim()
            .parse::<u64>()?;
        all_version_to_crate.insert(version_id, crate_id);

        if let Some(idx) = dl_idx {
            let dl = parse_u64_or_zero(csv_cell(&row, idx, "versions.csv")?)?;
            if dl > 0 {
                let entry = version_downloads_sum.entry(crate_id).or_insert(0);
                *entry = entry.saturating_add(dl);
            }
        }

        if let Some(idx) = has_lib_idx
            && parse_pg_bool(csv_cell(&row, idx, "versions.csv")?) == Some(false)
        {
            continue;
        }

        let num = csv_cell(&row, num_idx, "versions.csv")?.trim();
        let Some(semver) = parse_stable_semver(num) else {
            continue;
        };
        if validate_crate_version(num).is_err() {
            continue;
        }
        let has_build_script = match links_idx {
            Some(idx) => !csv_cell(&row, idx, "versions.csv")?.trim().is_empty(),
            None => false,
        };

        let cand = CandidateVersion {
            version_id,
            num: num.to_string(),
            semver,
            has_build_script,
        };
        let list = candidates_by_crate.entry(crate_id).or_default();
        if list.len() < keep_versions {
            list.push(cand);
            list.sort_by(|a, b| {
                b.semver
                    .cmp(&a.semver)
                    .then_with(|| b.version_id.cmp(&a.version_id))
            });
        } else if let Some(min_entry) = list.last()
            && (cand.semver, cand.version_id) > (min_entry.semver, min_entry.version_id)
        {
            *list.last_mut().expect("non-empty candidate list") = cand;
            list.sort_by(|a, b| {
                b.semver
                    .cmp(&a.semver)
                    .then_with(|| b.version_id.cmp(&a.version_id))
            });
        }
    }
    Ok(())
}

/// Streams a `crates.io` `db-dump.tar.gz` in 2 passes and writes a ranked
/// heavy leaf-crate `SeedManifest` JSON file to `out`.
pub fn generate_seed_from_dump(
    dump: &Path,
    out: &Path,
    limit: usize,
    max_deps: u32,
    versions_per_crate: usize,
) -> anyhow::Result<SeedManifest> {
    let keep_versions = versions_per_crate.clamp(1, 3);

    let mut crates_by_id: HashMap<u64, CrateMeta> = HashMap::new();
    let mut crate_downloads_map: HashMap<u64, u64> = HashMap::new();
    let mut all_version_to_crate: HashMap<u64, u64> = HashMap::new();
    let mut version_downloads_sum: HashMap<u64, u64> = HashMap::new();
    let mut candidates_by_crate: HashMap<u64, Vec<CandidateVersion>> = HashMap::new();

    let mut found_crates_csv = false;
    let mut found_versions_csv = false;

    // Pass 1: crates.csv, crate_downloads.csv, versions.csv
    {
        let file = File::open(dump)
            .with_context(|| format!("failed to open db dump {}", dump.display()))?;
        let gz = GzDecoder::new(BufReader::new(file));
        let mut archive = tar::Archive::new(gz);
        for entry_res in archive.entries()? {
            let entry = entry_res?;
            if !entry.header().entry_type().is_file() {
                continue;
            }
            let path = entry.path()?.into_owned();
            if path.ends_with("data/crates.csv") {
                read_crates_csv(entry, &mut crates_by_id)?;
                found_crates_csv = true;
            } else if path.ends_with("data/crate_downloads.csv") {
                read_crate_downloads_csv(entry, &mut crate_downloads_map)?;
            } else if path.ends_with("data/versions.csv") {
                read_versions_csv(
                    entry,
                    keep_versions,
                    &mut all_version_to_crate,
                    &mut version_downloads_sum,
                    &mut candidates_by_crate,
                )?;
                found_versions_csv = true;
            }
        }
    }

    anyhow::ensure!(
        found_crates_csv,
        "db dump {} is missing */data/crates.csv",
        dump.display()
    );
    anyhow::ensure!(
        found_versions_csv,
        "db dump {} is missing */data/versions.csv",
        dump.display()
    );

    let mut selected_versions: HashMap<u64, SelectedVersion> = HashMap::new();
    let mut selected_crate_ids: HashSet<u64> = HashSet::new();
    for (crate_id, candidates) in candidates_by_crate {
        let Some(meta) = crates_by_id.get(&crate_id) else {
            continue;
        };
        if validate_crate_name(&meta.name).is_err() {
            continue;
        }
        selected_crate_ids.insert(crate_id);
        for cand in candidates {
            selected_versions.insert(
                cand.version_id,
                SelectedVersion {
                    crate_id,
                    name: meta.name.clone(),
                    version: cand.num,
                    direct_deps: 0,
                    has_build_script: cand.has_build_script,
                    is_proc_macro: false,
                },
            );
        }
    }

    // Pass 2: dependencies.csv
    let mut reverse_dep_sets: HashMap<u64, HashSet<u64>> = HashMap::new();
    let mut found_dependencies_csv = false;
    {
        let file = File::open(dump)
            .with_context(|| format!("failed to reopen db dump {}", dump.display()))?;
        let gz = GzDecoder::new(BufReader::new(file));
        let mut archive = tar::Archive::new(gz);
        for entry_res in archive.entries()? {
            let entry = entry_res?;
            if !entry.header().entry_type().is_file() {
                continue;
            }
            let path = entry.path()?.into_owned();
            if !path.ends_with("data/dependencies.csv") {
                continue;
            }
            found_dependencies_csv = true;
            let mut csv = CsvRecordReader::new(BufReader::new(entry));
            let Some(header) = csv.next_record()? else {
                anyhow::bail!("dependencies.csv is empty");
            };
            let hdr = CsvHeaderIndex::from_header(header);
            let ver_id_idx = hdr.req("version_id", "dependencies.csv")?;
            let crate_id_idx = hdr.req("crate_id", "dependencies.csv")?;
            let kind_idx = hdr.req("kind", "dependencies.csv")?;

            while let Some(row) = csv.next_record()? {
                let kind = csv_cell(&row, kind_idx, "dependencies.csv")?.trim();
                if !matches!(kind, "0" | "1") {
                    continue;
                }
                let version_id = csv_cell(&row, ver_id_idx, "dependencies.csv")?
                    .trim()
                    .parse::<u64>()?;
                let dep_crate_id = csv_cell(&row, crate_id_idx, "dependencies.csv")?
                    .trim()
                    .parse::<u64>()?;

                if let Some(sel) = selected_versions.get_mut(&version_id) {
                    sel.direct_deps = sel.direct_deps.saturating_add(1);
                    let target_name = crates_by_id.get(&dep_crate_id).map(|m| m.name.as_str());
                    if kind == "1"
                        || matches!(
                            target_name,
                            Some(
                                "cc" | "cmake"
                                    | "pkg-config"
                                    | "bindgen"
                                    | "prost-build"
                                    | "cxx-build"
                            )
                        )
                    {
                        sel.has_build_script = true;
                    }
                    if matches!(target_name, Some("proc-macro2" | "syn" | "quote")) {
                        sel.is_proc_macro = true;
                    }
                }

                if selected_crate_ids.contains(&dep_crate_id)
                    && let Some(&depending_crate_id) = all_version_to_crate.get(&version_id)
                {
                    let set = reverse_dep_sets.entry(dep_crate_id).or_default();
                    if set.len() < MAX_REVERSE_DEPS_PER_CRATE {
                        set.insert(depending_crate_id);
                    }
                }
            }
            break;
        }
    }

    anyhow::ensure!(
        found_dependencies_csv,
        "db dump {} is missing */data/dependencies.csv",
        dump.display()
    );

    let mut ranked: Vec<(u128, SeedCrateEntry)> = Vec::new();
    for sel in selected_versions.into_values() {
        if sel.direct_deps > max_deps {
            continue;
        }
        let downloads = crate_downloads_map
            .get(&sel.crate_id)
            .copied()
            .or_else(|| {
                crates_by_id
                    .get(&sel.crate_id)
                    .map(|m| m.crates_csv_downloads)
                    .filter(|&dl| dl > 0)
            })
            .unwrap_or_else(|| {
                version_downloads_sum
                    .get(&sel.crate_id)
                    .copied()
                    .unwrap_or(0)
            });
        if downloads == 0 {
            continue;
        }
        let reverse_deps = reverse_dep_sets
            .get(&sel.crate_id)
            .map_or(0, |s| s.len() as u64);
        let weight: u64 = if sel.has_build_script {
            4
        } else if sel.is_proc_macro {
            3
        } else {
            1
        };
        let score = u128::from(downloads.max(1))
            * u128::from(1 + reverse_deps.min(MAX_REVERSE_DEPS_PER_CRATE as u64))
            * u128::from(weight);
        ranked.push((
            score,
            SeedCrateEntry {
                name: sel.name,
                version: sel.version,
                downloads,
                reverse_deps,
                direct_deps: sel.direct_deps,
                is_proc_macro: sel.is_proc_macro,
                has_build_script: sel.has_build_script,
                features: Vec::new(),
            },
        ));
    }

    ranked.sort_by(|a, b| {
        let a_key = (a.0, Reverse(&a.1.name), Reverse(&a.1.version));
        let b_key = (b.0, Reverse(&b.1.name), Reverse(&b.1.version));
        b_key.cmp(&a_key)
    });
    ranked.truncate(limit);

    let manifest = SeedManifest {
        version: SEED_MANIFEST_VERSION,
        generated_at_unix_secs: now_unix_secs(),
        crates: ranked.into_iter().map(|(_, entry)| entry).collect(),
    };

    if let Some(parent) = out.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create directory {}", parent.display()))?;
    }
    let json_text = serde_json::to_string_pretty(&manifest)?;
    std::fs::write(out, json_text)
        .with_context(|| format!("failed to write seed manifest {}", out.display()))?;

    Ok(manifest)
}

#[derive(Serialize)]
struct TempConfigToml {
    client: TempClientSection,
}

#[derive(Serialize)]
struct TempClientSection {
    coordinator_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    tls_ca_cert: Option<PathBuf>,
    allow_insecure_http_token: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    auth_token_file: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    daemon_socket: Option<PathBuf>,
    cache_build_scripts: bool,
    upload_build_telemetry: bool,
}

fn write_private_file(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .with_context(|| format!("failed to create {}", path.display()))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn absolutize_non_empty(path: Option<&Path>, cwd: &Path) -> Option<PathBuf> {
    let p = path.filter(|p| !p.as_os_str().is_empty())?;
    if p.is_absolute() {
        Some(p.to_path_buf())
    } else {
        Some(cwd.join(p))
    }
}

pub(crate) fn prepare_temp_client_toml(
    client_cfg: &ClientConfig,
    temp_dir: &Path,
    cwd: &Path,
) -> anyhow::Result<PathBuf> {
    let tls_ca_cert = absolutize_non_empty(client_cfg.tls_ca_cert.as_deref(), cwd);
    let auth_token_file = if let Some(secret) = &client_cfg.auth_token_env {
        let token_path = temp_dir.join("auth.token");
        write_private_file(&token_path, secret.as_str().as_bytes())?;
        Some(token_path)
    } else {
        absolutize_non_empty(client_cfg.auth_token_file.as_deref(), cwd)
    };

    let daemon_socket = absolutize_non_empty(client_cfg.daemon_socket.as_deref(), cwd);

    let toml_cfg = TempConfigToml {
        client: TempClientSection {
            coordinator_url: client_cfg.coordinator_url.clone(),
            tls_ca_cert,
            allow_insecure_http_token: client_cfg.allow_insecure_http_token,
            auth_token_file,
            daemon_socket,
            cache_build_scripts: client_cfg.cache_build_scripts,
            upload_build_telemetry: false,
        },
    };
    let toml_text = toml::to_string(&toml_cfg)?;
    let cfg_path = temp_dir.join("shardc-client.toml");
    write_private_file(&cfg_path, toml_text.as_bytes())?;
    Ok(cfg_path)
}

pub(crate) async fn run_shardc_cargo_build(
    client_cfg: &ClientConfig,
    entries: &[SyntheticDep],
    profile: PrewarmProfile,
    rustup_toolchain: Option<&str>,
    target_triple: Option<&str>,
    timeout: Duration,
) -> anyhow::Result<PrewarmBuildOutcome> {
    if let Some(triple) = target_triple {
        validate_target_triple(triple)?;
    }
    if let Some(tc) = rustup_toolchain {
        anyhow::ensure!(!tc.trim().is_empty(), "rustup toolchain must not be empty");
    }

    let cargo_toml = render_synthetic_cargo_toml(entries, profile)?;
    let cwd = std::env::current_dir()?;
    let temp_dir = tempfile::tempdir()?;

    std::fs::write(temp_dir.path().join("Cargo.toml"), cargo_toml)?;
    let src_dir = temp_dir.path().join("src");
    std::fs::create_dir_all(&src_dir)?;
    std::fs::write(src_dir.join("lib.rs"), "")?;
    if profile == PrewarmProfile::ReleaseAbort {
        // Cargo's LTO planner skips `-C embed-bitcode=no` only when a binary
        // target is present in the root package, matching tenant `lto = "fat"`.
        std::fs::write(src_dir.join("main.rs"), "fn main() {}\n")?;
    }

    let temp_toml = prepare_temp_client_toml(client_cfg, temp_dir.path(), &cwd)?;
    let exe = std::env::current_exe().context("failed to locate current shardc executable")?;

    let mut cmd = tokio::process::Command::new(&exe);
    cmd.current_dir(temp_dir.path())
        .arg("--config")
        .arg(&temp_toml)
        .arg("cargo")
        .arg("build");
    if matches!(
        profile,
        PrewarmProfile::ReleaseUnwind | PrewarmProfile::ReleaseAbort
    ) {
        cmd.arg("--release");
    }
    if let Some(triple) = target_triple {
        cmd.arg("--target").arg(triple);
    }
    if should_use_lib_only_for_prewarm(profile, target_triple) {
        cmd.arg("--lib");
    }

    for (k, _) in std::env::vars_os() {
        if let Some(key) = k.to_str()
            && ((key.starts_with("SHARDC_") && key != "SHARDC_DATA_DIR")
                || key.starts_with("CARGO_PROFILE_")
                || (key.starts_with("CARGO_TARGET_") && key.ends_with("_RUSTFLAGS")))
        {
            cmd.env_remove(&k);
        }
    }
    for key in [
        "CARGO_BUILD_TARGET",
        "CARGO_BUILD_RUSTFLAGS",
        "CARGO_BUILD_INCREMENTAL",
        "CARGO_BUILD_TARGET_DIR",
        "CARGO_BUILD_RUSTC",
        "CARGO_BUILD_RUSTC_WRAPPER",
        "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
        "RUSTFLAGS",
        "RUSTC",
        "RUSTC_BOOTSTRAP",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "RUSTDOC",
    ] {
        cmd.env_remove(key);
    }
    cmd.env("CARGO_TARGET_DIR", temp_dir.path().join("target"))
        .env("CARGO_INCREMENTAL", "0")
        .env("CARGO_ENCODED_RUSTFLAGS", "")
        .env("SHARDC_TELEMETRY", "0");
    if let Some(tc) = rustup_toolchain {
        cmd.env("RUSTUP_TOOLCHAIN", tc);
    }

    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    unsafe {
        cmd.pre_exec(|| {
            if libc::setpgid(0, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let start = Instant::now();
    let child = cmd.spawn().context("failed to spawn shardc cargo build")?;
    #[cfg(unix)]
    let pid = child.id();

    match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Ok(Ok(output)) => Ok(PrewarmBuildOutcome {
            exit_ok: output.status.success(),
            timed_out: false,
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            elapsed_ms: start.elapsed().as_millis() as u64,
        }),
        Ok(Err(err)) => Err(err).context("failed waiting for shardc cargo build"),
        Err(_elapsed) => {
            #[cfg(unix)]
            if let Some(pgid) = pid
                .and_then(|p| libc::pid_t::try_from(p).ok())
                .filter(|&p| p > 0)
            {
                unsafe {
                    libc::kill(-pgid, libc::SIGKILL);
                }
            }
            Ok(PrewarmBuildOutcome {
                exit_ok: false,
                timed_out: true,
                stderr: "timed out".to_string(),
                elapsed_ms: start.elapsed().as_millis() as u64,
            })
        }
    }
}

/// Batch-compiles a `SeedManifest` into `PUBLIC_NAMESPACE` across the
/// requested profiles using isolated synthetic workspaces.
pub async fn run_seed(
    client_cfg: &ClientConfig,
    manifest_path: &Path,
    profiles_csv: &str,
    toolchain: Option<&str>,
    target: Option<&str>,
    batch_size: usize,
    dry_run: bool,
) -> anyhow::Result<()> {
    let profiles = parse_profiles(profiles_csv)?;
    let toolchain = match toolchain {
        Some(tc) => {
            let trimmed = tc.trim();
            anyhow::ensure!(!trimmed.is_empty(), "--toolchain must not be empty");
            Some(trimmed)
        }
        None => None,
    };
    let target = target.map(str::trim).filter(|s| !s.is_empty());
    if let Some(triple) = target {
        validate_target_triple(triple)?;
    }

    let raw = std::fs::read_to_string(manifest_path)
        .with_context(|| format!("failed to read seed manifest {}", manifest_path.display()))?;
    let manifest: SeedManifest = serde_json::from_str(&raw)
        .with_context(|| format!("failed to parse seed manifest {}", manifest_path.display()))?;
    anyhow::ensure!(
        manifest.version == SEED_MANIFEST_VERSION,
        "unsupported seed manifest version {}, expected {SEED_MANIFEST_VERSION}",
        manifest.version
    );

    let mut deps = Vec::with_capacity(manifest.crates.len());
    for entry in manifest.crates {
        let dep = SyntheticDep {
            name: entry.name,
            version: entry.version,
            default_features: true,
            features: entry.features,
        };
        validate_synthetic_dep(&dep)?;
        deps.push(dep);
    }
    let batches = partition_batches(&deps, batch_size);

    if dry_run {
        let profile_names: Vec<&str> = profiles.iter().map(|p| p.as_str()).collect();
        println!(
            "Dry run: {} crates across {} batch(es) and {} profile(s) ({})",
            deps.len(),
            batches.len(),
            profiles.len(),
            profile_names.join(", ")
        );
        if let Some(first_batch) = batches.first() {
            let sample_toml = render_synthetic_cargo_toml(first_batch, profiles[0])?;
            println!("Sample Cargo.toml (batch 1, profile {}):\n{sample_toml}", profiles[0].as_str());
        }
        return Ok(());
    }

    let channel = connect_coordinator_channel(client_cfg).await?;
    let mut id_client = IdentityServiceClient::new(channel)
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
    let whoami = id_client.who_am_i(WhoAmIRequest {}).await?.into_inner();
    validate_prewarmer_whoami(whoami.role, whoami.multi_tenant)?;

    let effective_target = if target.is_some() {
        let (_, local_host_triple) =
            detect_local_rustc_release_and_host_with_toolchain(toolchain).await?;
        effective_prewarm_target(target, &local_host_triple)
    } else {
        None
    };

    let start = Instant::now();
    let mut seeded_batches: usize = 0;
    let mut individual_fallbacks: usize = 0;
    let mut succeeded_crates: usize = 0;
    let mut failed_crates: usize = 0;

    for &profile in &profiles {
        for (batch_idx, batch) in batches.iter().enumerate() {
            let outcome = run_shardc_cargo_build(
                client_cfg,
                batch,
                profile,
                toolchain,
                effective_target,
                SEED_BATCH_TIMEOUT,
            )
            .await?;

            if outcome.exit_ok {
                seeded_batches += 1;
                succeeded_crates += batch.len();
            } else if batch.len() > 1 {
                tracing::warn!(
                    profile = profile.as_str(),
                    batch_idx,
                    batch_len = batch.len(),
                    timed_out = outcome.timed_out,
                    "prewarm seed batch failed; falling back to per-crate builds"
                );
                for dep in batch {
                    individual_fallbacks += 1;
                    let single = run_shardc_cargo_build(
                        client_cfg,
                        std::slice::from_ref(dep),
                        profile,
                        toolchain,
                        effective_target,
                        SEED_SINGLE_TIMEOUT,
                    )
                    .await?;
                    if single.exit_ok {
                        succeeded_crates += 1;
                    } else {
                        failed_crates += 1;
                        tracing::warn!(
                            crate_name = dep.name,
                            crate_version = dep.version,
                            profile = profile.as_str(),
                            timed_out = single.timed_out,
                            "prewarm seed crate failed"
                        );
                    }
                }
            } else {
                failed_crates += 1;
                tracing::warn!(
                    crate_name = batch[0].name,
                    crate_version = batch[0].version,
                    profile = profile.as_str(),
                    timed_out = outcome.timed_out,
                    "prewarm seed crate failed"
                );
            }
        }
    }

    let elapsed_secs = start.elapsed().as_secs_f64();
    tracing::info!(
        seeded_batches,
        individual_fallbacks,
        succeeded_crates,
        failed_crates,
        elapsed_secs,
        "prewarm seed completed"
    );
    println!(
        "Seed summary: seeded_batches={seeded_batches} individual_fallbacks={individual_fallbacks} succeeded_crates={succeeded_crates} failed_crates={failed_crates} elapsed_secs={elapsed_secs:.2}"
    );
    Ok(())
}

/// Queries `PrewarmService::GetPrewarmStats` and prints JSON or a 5-line summary.
pub async fn run_prewarm_stats(client_cfg: &ClientConfig, json: bool) -> anyhow::Result<()> {
    let channel = connect_coordinator_channel(client_cfg).await?;
    let mut client = PrewarmServiceClient::new(channel)
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
    let resp = client
        .get_prewarm_stats(GetPrewarmStatsRequest {})
        .await?
        .into_inner();

    if json {
        let stats = PrewarmStatsJson {
            pending_count: resp.pending_count,
            leased_count: resp.leased_count,
            completed_count: resp.completed_count,
            failed_count: resp.failed_count,
            total_demand_events: resp.total_demand_events,
        };
        println!("{}", serde_json::to_string_pretty(&stats)?);
    } else {
        println!("Pending: {}", resp.pending_count);
        println!("Leased: {}", resp.leased_count);
        println!("Completed: {}", resp.completed_count);
        println!("Failed: {}", resp.failed_count);
        println!("Total demand events: {}", resp.total_demand_events);
    }
    Ok(())
}

/// Classifies a prewarm build result into `Completed`, `RetryableError`, or
/// `PermanentError` for reporting to `PrewarmService::ReportPrewarmResult`.
pub fn classify_prewarm_build_outcome(
    exit_ok: bool,
    timed_out: bool,
    stderr: &str,
) -> PrewarmReportOutcomeProto {
    if exit_ok {
        return PrewarmReportOutcomeProto::PrewarmOutcomeCompleted;
    }
    if timed_out {
        return PrewarmReportOutcomeProto::PrewarmOutcomeRetryableError;
    }
    let lower = stderr.to_ascii_lowercase();
    if TRANSIENT_STDERR_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
    {
        PrewarmReportOutcomeProto::PrewarmOutcomeRetryableError
    } else {
        PrewarmReportOutcomeProto::PrewarmOutcomePermanentError
    }
}

fn resolve_prewarmer_worker_id(worker_id: Option<String>) -> anyhow::Result<String> {
    if let Some(raw) = worker_id {
        let trimmed = raw.trim();
        anyhow::ensure!(
            !trimmed.is_empty() && trimmed.len() <= MAX_WORKER_ID_LEN,
            "--worker-id must be between 1 and {MAX_WORKER_ID_LEN} bytes"
        );
        return Ok(trimmed.to_string());
    }

    let hostname = std::env::var("HOSTNAME")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::fs::read_to_string("/etc/hostname")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        });

    let Some(host) = hostname else {
        return Ok("prewarmer-local".to_string());
    };
    let mut candidate = format!("prewarmer-{host}");
    while candidate.len() > MAX_WORKER_ID_LEN {
        candidate.pop();
    }
    if candidate.is_empty() {
        Ok("prewarmer-local".to_string())
    } else {
        Ok(candidate)
    }
}

fn effective_prewarm_target<'a>(
    target: Option<&'a str>,
    local_host_triple: &str,
) -> Option<&'a str> {
    target.filter(|t| *t != local_host_triple)
}

async fn detect_local_rustc_release_and_host_with_toolchain(
    rustup_toolchain: Option<&str>,
) -> anyhow::Result<(String, String)> {
    let mut cmd = tokio::process::Command::new("rustc");
    cmd.arg("-vV")
        .env_remove("SHARDC_AUTH_TOKEN")
        .stdin(Stdio::null());
    if let Some(tc) = rustup_toolchain {
        cmd.env("RUSTUP_TOOLCHAIN", tc);
    }
    let out = cmd
        .output()
        .await
        .context("failed to execute `rustc -vV`")?;
    anyhow::ensure!(
        out.status.success(),
        "`rustc -vV` exited with status {:?}: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let (release, _, _, host_triple, _) = crate::toolchain::parse_rustc_vv(&stdout)
        .context("failed to parse `rustc -vV` output")?;
    Ok((release, host_triple))
}

async fn detect_local_rustc_release_and_host() -> anyhow::Result<(String, String)> {
    detect_local_rustc_release_and_host_with_toolchain(None).await
}

fn validate_leased_spec(spec: &PrewarmSpecProto) -> anyhow::Result<(SyntheticDep, PrewarmProfile)> {
    validate_rustc_release(&spec.rustc_release)?;
    validate_target_triple(&spec.target_triple)?;
    let profile = parse_single_profile(&spec.profile_preset)?;
    let dep = SyntheticDep {
        name: spec.crate_name.clone(),
        version: spec.crate_version.clone(),
        default_features: false,
        features: spec.features.clone(),
    };
    validate_synthetic_dep(&dep)?;
    Ok((dep, profile))
}

fn is_fatal_prewarm_rpc_status(status: &tonic::Status) -> bool {
    matches!(
        status.code(),
        tonic::Code::Unauthenticated | tonic::Code::PermissionDenied | tonic::Code::InvalidArgument
    )
}

async fn sleep_or_ctrl_c(secs: u64) -> bool {
    tokio::select! {
        _ = tokio::time::sleep(Duration::from_secs(secs)) => false,
        _ = tokio::signal::ctrl_c() => true,
    }
}

/// Demand-driven pre-warmer daemon: polls `PrewarmService::LeasePrewarmSpecs`,
/// compiles official `crates.io` crates into `PUBLIC_NAMESPACE`, and reports
/// classified outcomes via `PrewarmService::ReportPrewarmResult`.
#[allow(clippy::too_many_arguments)]
pub async fn run_prewarm_daemon(
    client_cfg: &ClientConfig,
    worker_id: Option<String>,
    poll_interval_secs: u64,
    batch_size: u32,
    lease_secs: u64,
    mut rustc_releases: Vec<String>,
    mut target_triples: Vec<String>,
    once: bool,
) -> anyhow::Result<()> {
    let lease_secs = if lease_secs == 0 { 600 } else { lease_secs }.clamp(60, 3600);
    let batch_size = if batch_size == 0 { 4 } else { batch_size }.clamp(1, 32);
    let poll_interval_secs = poll_interval_secs.max(1);

    anyhow::ensure!(
        rustc_releases.len() <= MAX_DAEMON_FILTERS,
        "at most {MAX_DAEMON_FILTERS} --rustc-release filters may be specified"
    );
    anyhow::ensure!(
        target_triples.len() <= MAX_DAEMON_FILTERS,
        "at most {MAX_DAEMON_FILTERS} --target-triple filters may be specified"
    );
    for rel in &rustc_releases {
        validate_rustc_release(rel)?;
    }
    for triple in &target_triples {
        validate_target_triple(triple)?;
    }

    let worker_id = resolve_prewarmer_worker_id(worker_id)?;
    let (local_rustc_release, local_host_triple) = detect_local_rustc_release_and_host().await?;
    if rustc_releases.is_empty() {
        rustc_releases.push(local_rustc_release.clone());
    }
    if target_triples.is_empty() {
        target_triples.push(local_host_triple.clone());
    }

    let channel = connect_coordinator_channel(client_cfg).await?;
    let mut id_client = IdentityServiceClient::new(channel.clone())
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
    let whoami = id_client.who_am_i(WhoAmIRequest {}).await?.into_inner();
    validate_prewarmer_whoami(whoami.role, whoami.multi_tenant)?;

    let mut client = PrewarmServiceClient::new(channel)
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);

    let build_timeout = Duration::from_secs(lease_secs.saturating_sub(30).max(30));

    loop {
        let specs = match client
            .lease_prewarm_specs(LeasePrewarmSpecsRequest {
                limit: batch_size,
                lease_secs,
                worker_id: worker_id.clone(),
                rustc_releases: rustc_releases.clone(),
                target_triples: target_triples.clone(),
            })
            .await
        {
            Ok(resp) => resp.into_inner().specs,
            Err(status) => {
                if is_fatal_prewarm_rpc_status(&status) || once {
                    return Err(anyhow::Error::new(status).context("LeasePrewarmSpecs failed"));
                }
                tracing::warn!(
                    error = %status,
                    poll_interval_secs,
                    "LeasePrewarmSpecs failed; sleeping before retry"
                );
                if sleep_or_ctrl_c(poll_interval_secs).await {
                    break;
                }
                continue;
            }
        };

        if specs.is_empty() {
            if once {
                break;
            }
            if sleep_or_ctrl_c(poll_interval_secs).await {
                break;
            }
            continue;
        }

        for spec in specs {
            let (outcome, error_message, compile_ms) = match validate_leased_spec(&spec) {
                Err(err) => (
                    PrewarmReportOutcomeProto::PrewarmOutcomePermanentError,
                    crate::telemetry::scrub_secrets_and_paths(
                        &err.to_string(),
                        &[],
                        MAX_REPORT_ERROR_BYTES,
                    ),
                    0u64,
                ),
                Ok((dep, profile)) => {
                    let rustup_toolchain = (spec.rustc_release != local_rustc_release)
                        .then_some(spec.rustc_release.as_str());
                    let target_triple = effective_prewarm_target(
                        Some(spec.target_triple.as_str()),
                        &local_host_triple,
                    );
                    match run_shardc_cargo_build(
                        client_cfg,
                        &[dep],
                        profile,
                        rustup_toolchain,
                        target_triple,
                        build_timeout,
                    )
                    .await
                    {
                        Ok(build_outcome) => {
                            let classified = classify_prewarm_build_outcome(
                                build_outcome.exit_ok,
                                build_outcome.timed_out,
                                &build_outcome.stderr,
                            );
                            let err_msg = if build_outcome.exit_ok {
                                String::new()
                            } else {
                                crate::telemetry::scrub_secrets_and_paths(
                                    &build_outcome.stderr,
                                    &[],
                                    MAX_REPORT_ERROR_BYTES,
                                )
                            };
                            (classified, err_msg, build_outcome.elapsed_ms)
                        }
                        Err(err) => (
                            PrewarmReportOutcomeProto::PrewarmOutcomeRetryableError,
                            crate::telemetry::scrub_secrets_and_paths(
                                &err.to_string(),
                                &[],
                                MAX_REPORT_ERROR_BYTES,
                            ),
                            0u64,
                        ),
                    }
                }
            };

            if let Err(status) = client
                .report_prewarm_result(ReportPrewarmResultRequest {
                    spec_hash: spec.spec_hash.clone(),
                    worker_id: worker_id.clone(),
                    outcome: outcome as i32,
                    error_message,
                    compile_ms,
                })
                .await
            {
                if is_fatal_prewarm_rpc_status(&status) || once {
                    return Err(anyhow::Error::new(status).context("ReportPrewarmResult failed"));
                }
                tracing::warn!(
                    spec_hash = spec.spec_hash,
                    error = %status,
                    "ReportPrewarmResult failed; relying on lease expiry"
                );
            }
        }

        if once {
            break;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::AuthTokenSecret;
    use flate2::Compression;
    use flate2::write::GzEncoder;

    fn append_tar_file(builder: &mut tar::Builder<GzEncoder<Vec<u8>>>, path: &str, body: &str) {
        let bytes = body.as_bytes();
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o644);
        header.set_entry_type(tar::EntryType::Regular);
        header.set_cksum();
        builder.append_data(&mut header, path, bytes).unwrap();
    }

    #[test]
    fn generate_seed_from_synthetic_tar_gz_handles_multiline_csv_tar_order_downloads_and_excludes_yanked_and_bin_only()
     {
        let tmp = tempfile::tempdir().unwrap();
        let dump_path = tmp.path().join("db-dump.tar.gz");
        let out_path = tmp.path().join("nested").join("seed.json");

        let crates_csv = concat!(
            "id,name,description,downloads\n",
            "1,alpha,\"line1\nline2 with \"\"quotes\"\", and comma\",10\n",
            "2,beta,\"crlf\r\nmultiline\",20\n",
            "3,gamma,\"proc macro user\",50\n",
            "4,binonly,\"cli tool\",9999\n",
            "5,cc,c-compiler-helper,5\n",
            "6,syn,proc-macro-helper,5\n",
            "7,heavydep,\"too many deps\",5000\n",
        );
        // crate_downloads.csv overrides crates.csv / versions.csv downloads
        let crate_downloads_csv = concat!(
            "crate_id,downloads\n",
            "1,1000\n",
            "2,2000\n",
            "3,1500\n",
            "4,50000\n",
            "7,99999\n",
        );
        // versions.csv:
        // - alpha 1.2.0 (build script via links) and 1.1.0 (excluded by versions_per_crate=1), plus yanked 9.9.9
        // - beta 0.2.0 (normal)
        // - gamma 0.5.0 (uses syn), plus 0.6.0-rc.1 (prerelease excluded from seed, counts for reverse_deps)
        // - binonly 1.0.0 has_lib=f (excluded from seed, counts for reverse_deps of alpha!)
        // - heavydep 1.0.0 (2 direct deps, excluded when max_deps=1)
        let versions_csv = concat!(
            "id,crate_id,num,yanked,downloads,links,has_lib\n",
            "101,1,1.1.0,f,50,,t\n",
            "102,1,1.2.0,f,100,openssl,t\n",
            "103,1,9.9.9,t,9999,,t\n",
            "201,2,0.2.0,f,200,,\n",
            "301,3,0.5.0,f,300,,t\n",
            "302,3,0.6.0-rc.1,f,10,,t\n",
            "401,4,1.0.0,f,1000,,f\n",
            "701,7,1.0.0,f,500,,t\n",
        );
        // dependencies.csv:
        // - binonly 401 depends on alpha (1) [kind=0] -> reverse_deps of alpha += 1 (binonly)
        // - beta 201 depends on alpha (1) [kind=0] -> reverse_deps of alpha += 1 (beta), beta direct_deps=1
        // - alpha yanked 103 depends on beta (2) [kind=0] -> IGNORED because 103 is yanked
        // - alpha 102 has dev dep on gamma (3) [kind=2] -> IGNORED for direct_deps & reverse_deps
        // - gamma 301 depends on syn (6) [kind=0] -> gamma is_proc_macro=true, direct_deps=1
        // - gamma prerelease 302 depends on beta (2) [kind=0] -> reverse_deps of beta += 1 (gamma)
        // - heavydep 701 depends on alpha (1) [kind=0] and cc (5) [kind=1] -> direct_deps=2 (> max_deps=1), reverse_deps of alpha += 1 (heavydep)
        let dependencies_csv = concat!(
            "version_id,crate_id,kind\n",
            "401,1,0\n",
            "201,1,0\n",
            "103,2,0\n",
            "102,3,2\n",
            "301,6,0\n",
            "302,2,0\n",
            "701,1,0\n",
            "701,5,1\n",
        );

        let gz = GzEncoder::new(Vec::new(), Compression::default());
        let mut builder = tar::Builder::new(gz);
        // Deliberately write in strict alphabetical tar order:
        // crate_downloads.csv < crates.csv < dependencies.csv < versions.csv
        append_tar_file(&mut builder, "2026-12-10/data/crate_downloads.csv", crate_downloads_csv);
        append_tar_file(&mut builder, "2026-12-10/data/crates.csv", crates_csv);
        append_tar_file(&mut builder, "2026-12-10/data/dependencies.csv", dependencies_csv);
        append_tar_file(&mut builder, "2026-12-10/data/versions.csv", versions_csv);
        let gz_bytes = builder.into_inner().unwrap().finish().unwrap();
        std::fs::write(&dump_path, gz_bytes).unwrap();

        let manifest = generate_seed_from_dump(&dump_path, &out_path, 10, 1, 1).unwrap();
        assert_eq!(manifest.version, SEED_MANIFEST_VERSION);
        assert!(out_path.exists());

        let loaded: SeedManifest =
            serde_json::from_str(&std::fs::read_to_string(&out_path).unwrap()).unwrap();
        assert_eq!(loaded, manifest);

        // Excluded: binonly (has_lib=f), heavydep (direct_deps=2 > 1), cc & syn (downloads=0)
        // Remaining: alpha, gamma, beta
        // Scores:
        // - alpha: downloads=1000, reverse_deps=3 (binonly, beta, heavydep), has_build_script=true (weight=4) => 1000 * 4 * 4 = 16000
        // - gamma: downloads=1500, reverse_deps=0, is_proc_macro=true (weight=3) => 1500 * 1 * 3 = 4500
        // - beta: downloads=2000, reverse_deps=1 (gamma prerelease, NOT yanked alpha 103), weight=1 => 2000 * 2 * 1 = 4000
        assert_eq!(manifest.crates.len(), 3);
        assert_eq!(manifest.crates[0].name, "alpha");
        assert_eq!(manifest.crates[0].version, "1.2.0");
        assert_eq!(manifest.crates[0].downloads, 1000);
        assert_eq!(manifest.crates[0].reverse_deps, 3);
        assert_eq!(manifest.crates[0].direct_deps, 0);
        assert!(manifest.crates[0].has_build_script);

        assert_eq!(manifest.crates[1].name, "gamma");
        assert_eq!(manifest.crates[1].version, "0.5.0");
        assert!(manifest.crates[1].is_proc_macro);
        assert_eq!(manifest.crates[1].direct_deps, 1);

        assert_eq!(manifest.crates[2].name, "beta");
        assert_eq!(manifest.crates[2].version, "0.2.0");
        assert_eq!(manifest.crates[2].reverse_deps, 1);
        assert_eq!(manifest.crates[2].direct_deps, 1);
    }

    #[test]
    fn parse_profiles_and_render_synthetic_cargo_toml_validates_and_rejects_injection() {
        let parsed = parse_profiles("dev, release-unwind, release-abort, dev").unwrap();
        assert_eq!(
            parsed,
            vec![
                PrewarmProfile::Dev,
                PrewarmProfile::ReleaseUnwind,
                PrewarmProfile::ReleaseAbort,
            ]
        );
        assert!(parse_profiles("").is_err());
        assert!(parse_profiles("   ").is_err());
        assert!(parse_profiles("dev,").is_err());
        assert!(parse_profiles("release").is_err());

        let deps = vec![
            SyntheticDep {
                name: "serde".to_string(),
                version: "1.0.219".to_string(),
                default_features: true,
                features: vec!["derive".to_string()],
            },
            SyntheticDep {
                name: "tokio".to_string(),
                version: "1.44.1-alpha.1".to_string(),
                default_features: false,
                features: vec!["rt-multi-thread".to_string()],
            },
        ];

        let dev_toml = render_synthetic_cargo_toml(&deps, PrewarmProfile::Dev).unwrap();
        assert!(dev_toml.contains("version = \"=1.0.219\""));
        assert!(dev_toml.contains("version = \"=1.44.1-alpha.1\""));
        assert!(!dev_toml.contains("[profile.release]"));
        let _: toml::Value = toml::from_str(&dev_toml).unwrap();

        let unwind_toml =
            render_synthetic_cargo_toml(&deps, PrewarmProfile::ReleaseUnwind).unwrap();
        assert!(unwind_toml.contains("version = \"=1.0.219\""));
        assert!(!unwind_toml.contains("[profile.release]"));
        assert!(!unwind_toml.contains("codegen-units = 16"));
        let _: toml::Value = toml::from_str(&unwind_toml).unwrap();

        let abort_toml =
            render_synthetic_cargo_toml(&deps, PrewarmProfile::ReleaseAbort).unwrap();
        assert!(abort_toml.contains("version = \"=1.0.219\""));
        assert!(abort_toml.contains("panic = \"abort\""));
        assert!(abort_toml.contains("codegen-units = 1"));
        assert!(abort_toml.contains("lto = \"fat\""));

        // Reject injection in name, version, features
        let bad_name = SyntheticDep {
            name: "foo\", path = \"/etc".to_string(),
            version: "1.0.0".to_string(),
            default_features: true,
            features: vec![],
        };
        assert!(render_synthetic_cargo_toml(&[bad_name], PrewarmProfile::Dev).is_err());

        for bad_ver in ["1.0.0\"", "1.0.0\n[evil]", "1.0.0..1", "1.0", "1.0.0+meta"] {
            let bad = SyntheticDep {
                name: "foo".to_string(),
                version: bad_ver.to_string(),
                default_features: true,
                features: vec![],
            };
            assert!(
                render_synthetic_cargo_toml(&[bad], PrewarmProfile::Dev).is_err(),
                "expected version {bad_ver:?} to be rejected"
            );
        }

        let bad_feat = SyntheticDep {
            name: "foo".to_string(),
            version: "1.0.0".to_string(),
            default_features: true,
            features: vec!["ok".to_string(), "bad\"feat".to_string()],
        };
        assert!(render_synthetic_cargo_toml(&[bad_feat], PrewarmProfile::Dev).is_err());

        let too_many_feats = SyntheticDep {
            name: "foo".to_string(),
            version: "1.0.0".to_string(),
            default_features: true,
            features: (0..33).map(|i| format!("f{i}")).collect(),
        };
        assert!(render_synthetic_cargo_toml(&[too_many_feats], PrewarmProfile::Dev).is_err());
    }

    #[test]
    fn partition_batches_separates_same_crate_name_across_batches() {
        let entries = vec![
            SyntheticDep {
                name: "serde".to_string(),
                version: "1.0.219".to_string(),
                default_features: true,
                features: vec![],
            },
            SyntheticDep {
                name: "serde".to_string(),
                version: "1.0.218".to_string(),
                default_features: true,
                features: vec![],
            },
            SyntheticDep {
                name: "tokio".to_string(),
                version: "1.44.0".to_string(),
                default_features: true,
                features: vec![],
            },
            SyntheticDep {
                name: "anyhow".to_string(),
                version: "1.0.97".to_string(),
                default_features: true,
                features: vec![],
            },
        ];

        let batches = partition_batches(&entries, 2);
        assert_eq!(batches.len(), 2);
        assert_eq!(batches[0].len(), 2);
        assert_eq!(batches[0][0].name, "serde");
        assert_eq!(batches[0][1].name, "tokio");
        assert_eq!(batches[1].len(), 2);
        assert_eq!(batches[1][0].name, "serde");
        assert_eq!(batches[1][1].name, "anyhow");

        for batch in &batches {
            let unique: HashSet<&str> = batch.iter().map(|d| d.name.as_str()).collect();
            assert_eq!(unique.len(), batch.len());
        }

        // batch_size=0 clamps to 1
        let singles = partition_batches(&entries, 0);
        assert_eq!(singles.len(), 4);
    }

    #[test]
    fn render_temp_client_toml_absolutizes_paths_prefers_auth_token_env_and_disables_telemetry() {
        let tmp = tempfile::tempdir().unwrap();
        let cwd = PathBuf::from("/workspace/project");

        // 1) auth_token_env takes precedence over auth_token_file, relative ca path absolutized
        let mut cfg = ClientConfig {
            coordinator_url: "https://coord.example:9443".to_string(),
            tls_ca_cert: Some(PathBuf::from("certs/ca.pem")),
            auth_token_file: Some(PathBuf::from("secrets/ignored.tok")),
            auth_token_env: Some(AuthTokenSecret::new("env-secret-token".to_string()).unwrap()),
            upload_build_telemetry: true,
            ..Default::default()
        };

        let dir1 = tmp.path().join("case1");
        std::fs::create_dir_all(&dir1).unwrap();
        let toml1 = prepare_temp_client_toml(&cfg, &dir1, &cwd).unwrap();
        let raw1 = std::fs::read_to_string(&toml1).unwrap();
        let parsed1: crate::config::Config = toml::from_str(&raw1).unwrap();
        assert_eq!(parsed1.client.coordinator_url, "https://coord.example:9443");
        assert_eq!(
            parsed1.client.tls_ca_cert,
            Some(PathBuf::from("/workspace/project/certs/ca.pem"))
        );
        let expected_tok = dir1.join("auth.token");
        assert_eq!(parsed1.client.auth_token_file, Some(expected_tok.clone()));
        assert_eq!(
            std::fs::read_to_string(&expected_tok).unwrap(),
            "env-secret-token"
        );
        assert!(!parsed1.client.upload_build_telemetry);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode_toml = std::fs::metadata(&toml1).unwrap().permissions().mode() & 0o777;
            let mode_tok = std::fs::metadata(&expected_tok).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode_toml, 0o600);
            assert_eq!(mode_tok, 0o600);
        }

        // 2) Fallback to absolutized auth_token_file when auth_token_env is None
        cfg.auth_token_env = None;
        cfg.auth_token_file = Some(PathBuf::from("secrets/prewarmer.tok"));
        let dir2 = tmp.path().join("case2");
        std::fs::create_dir_all(&dir2).unwrap();
        let toml2 = prepare_temp_client_toml(&cfg, &dir2, &cwd).unwrap();
        let parsed2: crate::config::Config =
            toml::from_str(&std::fs::read_to_string(&toml2).unwrap()).unwrap();
        assert_eq!(
            parsed2.client.auth_token_file,
            Some(PathBuf::from("/workspace/project/secrets/prewarmer.tok"))
        );
        assert!(!dir2.join("auth.token").exists());
        assert!(!parsed2.client.upload_build_telemetry);
    }

    #[test]
    fn prepare_temp_client_toml_propagates_cache_build_scripts_and_absolutizes_daemon_socket() {
        let tmp = tempfile::tempdir().unwrap();
        let cwd = tmp.path().join("project");

        // 1) cache_build_scripts = true and relative daemon_socket absolutized against cwd
        let cfg_enabled = ClientConfig {
            coordinator_url: "https://coord.example:9443".to_string(),
            daemon_socket: Some(PathBuf::from("run/shardc.sock")),
            cache_build_scripts: true,
            ..Default::default()
        };
        let dir1 = tmp.path().join("enabled");
        std::fs::create_dir_all(&dir1).unwrap();
        let toml1 = prepare_temp_client_toml(&cfg_enabled, &dir1, &cwd).unwrap();
        let loaded1 = crate::config::Config::load_with_env(Some(&toml1), &|_| None).unwrap();
        assert!(loaded1.client.cache_build_scripts);
        assert_eq!(
            loaded1.client.daemon_socket,
            Some(cwd.join("run/shardc.sock"))
        );

        // 2) cache_build_scripts = false and already-absolute daemon_socket preserved
        let abs_sock = tmp.path().join("custom.sock");
        let cfg_disabled = ClientConfig {
            coordinator_url: "https://coord.example:9443".to_string(),
            daemon_socket: Some(abs_sock.clone()),
            cache_build_scripts: false,
            ..Default::default()
        };
        let dir2 = tmp.path().join("disabled");
        std::fs::create_dir_all(&dir2).unwrap();
        let toml2 = prepare_temp_client_toml(&cfg_disabled, &dir2, &cwd).unwrap();
        let loaded2 = crate::config::Config::load_with_env(Some(&toml2), &|_| None).unwrap();
        assert!(!loaded2.client.cache_build_scripts);
        assert_eq!(loaded2.client.daemon_socket, Some(abs_sock));

        // 3) Empty daemon_socket omitted and loads as None
        let cfg_empty_sock = ClientConfig {
            coordinator_url: "https://coord.example:9443".to_string(),
            daemon_socket: Some(PathBuf::new()),
            cache_build_scripts: false,
            ..Default::default()
        };
        let dir3 = tmp.path().join("empty_sock");
        std::fs::create_dir_all(&dir3).unwrap();
        let toml3 = prepare_temp_client_toml(&cfg_empty_sock, &dir3, &cwd).unwrap();
        let loaded3 = crate::config::Config::load_with_env(Some(&toml3), &|_| None).unwrap();
        assert!(!loaded3.client.cache_build_scripts);
        assert_eq!(loaded3.client.daemon_socket, None);
    }

    #[test]
    fn validate_prewarmer_whoami_allows_prewarmer_and_rejects_tenant_worker_admin() {
        assert!(validate_prewarmer_whoami(TokenRole::Prewarmer as i32, true).is_ok());
        assert!(validate_prewarmer_whoami(TokenRole::Prewarmer as i32, false).is_ok());
        assert!(validate_prewarmer_whoami(TokenRole::Legacy as i32, false).is_ok());

        let err_legacy_mt =
            validate_prewarmer_whoami(TokenRole::Legacy as i32, true).unwrap_err();
        assert!(err_legacy_mt.to_string().contains("legacy"));

        for (role, label) in [
            (TokenRole::Tenant as i32, "tenant"),
            (TokenRole::Worker as i32, "worker"),
            (TokenRole::Admin as i32, "admin"),
            (TokenRole::Unspecified as i32, "unspecified"),
        ] {
            let err = validate_prewarmer_whoami(role, true).unwrap_err();
            assert!(
                err.to_string().contains(label),
                "expected error for role {label} to mention role, got: {err}"
            );
        }
        assert!(validate_prewarmer_whoami(999, true).is_err());
    }

    #[test]
    fn classify_prewarm_build_outcome_distinguishes_transient_and_permanent_errors() {
        assert_eq!(
            classify_prewarm_build_outcome(true, false, "warning: unused"),
            PrewarmReportOutcomeProto::PrewarmOutcomeCompleted
        );
        assert_eq!(
            classify_prewarm_build_outcome(false, true, "compile error"),
            PrewarmReportOutcomeProto::PrewarmOutcomeRetryableError
        );

        for transient_stderr in [
            "error: Could not resolve host: static.crates.io",
            "Caused by: failed to download from https://static.crates.io/...",
            "warning: spurious network error (3 tries remaining)",
            "transport error: Connection refused (os error 111)",
            "Connection reset by peer",
            "operation timed out waiting for response",
            "upstream returned HTTP 503 Service Unavailable",
            "HTTP Status 429 Too Many Requests",
            "unexpected status 502 from registry",
            "coordinator channel closed unexpectedly",
            "service unavailable: try again later",
        ] {
            assert_eq!(
                classify_prewarm_build_outcome(false, false, transient_stderr),
                PrewarmReportOutcomeProto::PrewarmOutcomeRetryableError,
                "expected transient outcome for stderr: {transient_stderr:?}"
            );
        }

        for permanent_stderr in [
            "error[E0308]: mismatched types",
            "error: failed to select a version for the requirement `foo = \"=9.9.9\"`",
            "error: feature `nonexistent` does not exist in package `serde`",
        ] {
            assert_eq!(
                classify_prewarm_build_outcome(false, false, permanent_stderr),
                PrewarmReportOutcomeProto::PrewarmOutcomePermanentError,
                "expected permanent outcome for stderr: {permanent_stderr:?}"
            );
        }
    }

    #[test]
    fn validate_rustc_release_accepts_stable_xyz_and_rejects_invalid() {
        assert!(validate_rustc_release("1.99.1").is_ok());
        assert!(validate_rustc_release("1.100.0").is_ok());
        for bad in [
            "",
            "1.99",
            "1.99.1.0",
            "1.99.1-nightly",
            "1.99.1-beta.1",
            "1.99.x",
            "1..1",
            "123456789012345678901234567890123",
        ] {
            assert!(
                validate_rustc_release(bad).is_err(),
                "expected {bad:?} to be rejected"
            );
        }
    }

    #[test]
    fn validate_target_triple_accepts_aarch64_apple_darwin_and_rejects_unknown() {
        assert!(validate_target_triple("x86_64-unknown-linux-gnu").is_ok());
        assert!(validate_target_triple("aarch64-unknown-linux-gnu").is_ok());
        assert!(validate_target_triple("aarch64-apple-darwin").is_ok());

        for bad in [
            "",
            "x86_64-apple-darwin",
            "wasm32-unknown-unknown",
            "aarch64-apple-ios",
            "--target=evil",
        ] {
            assert!(
                validate_target_triple(bad).is_err(),
                "expected target triple {bad:?} to be rejected"
            );
        }
    }

    #[tokio::test]
    async fn should_pass_lib_flag_for_darwin_release_abort_cross_prewarm() {
        assert!(should_use_lib_only_for_prewarm(
            PrewarmProfile::ReleaseAbort,
            Some("aarch64-apple-darwin"),
        ));
        assert!(should_use_lib_only_for_prewarm(
            PrewarmProfile::ReleaseAbort,
            Some("x86_64-apple-darwin"),
        ));
        assert!(!should_use_lib_only_for_prewarm(
            PrewarmProfile::ReleaseUnwind,
            Some("aarch64-apple-darwin"),
        ));
        assert!(!should_use_lib_only_for_prewarm(
            PrewarmProfile::Dev,
            Some("aarch64-apple-darwin"),
        ));
        assert!(!should_use_lib_only_for_prewarm(
            PrewarmProfile::ReleaseAbort,
            Some("x86_64-unknown-linux-gnu"),
        ));
        assert!(!should_use_lib_only_for_prewarm(
            PrewarmProfile::ReleaseAbort,
            None,
        ));

        // Verify run_seed validates target before dry_run early return and trims empty target.
        let tmp = tempfile::tempdir().unwrap();
        let manifest_path = tmp.path().join("seed.json");
        let manifest = SeedManifest {
            version: SEED_MANIFEST_VERSION,
            generated_at_unix_secs: 0,
            crates: vec![SeedCrateEntry {
                name: "serde".to_string(),
                version: "1.0.219".to_string(),
                downloads: 100,
                reverse_deps: 10,
                direct_deps: 0,
                is_proc_macro: false,
                has_build_script: false,
                features: vec![],
            }],
        };
        std::fs::write(&manifest_path, serde_json::to_string(&manifest).unwrap()).unwrap();

        let cfg = ClientConfig::default();
        assert!(
            run_seed(
                &cfg,
                &manifest_path,
                "release-abort",
                None,
                Some("aarch64-apple-darwin"),
                5,
                true,
            )
            .await
            .is_ok()
        );
        assert!(
            run_seed(
                &cfg,
                &manifest_path,
                "release-abort",
                None,
                Some("   "),
                5,
                true,
            )
            .await
            .is_ok()
        );
        assert!(
            run_seed(
                &cfg,
                &manifest_path,
                "release-abort",
                None,
                Some("x86_64-apple-darwin"),
                5,
                true,
            )
            .await
            .is_err()
        );
    }

    #[test]
    fn effective_prewarm_target_omits_native_host_triple_and_keeps_cross_target() {
        assert_eq!(
            effective_prewarm_target(
                Some("x86_64-unknown-linux-gnu"),
                "x86_64-unknown-linux-gnu",
            ),
            None
        );
        assert_eq!(
            effective_prewarm_target(Some("aarch64-apple-darwin"), "aarch64-apple-darwin"),
            None
        );
        assert_eq!(
            effective_prewarm_target(Some("aarch64-apple-darwin"), "x86_64-unknown-linux-gnu"),
            Some("aarch64-apple-darwin")
        );
        assert_eq!(
            effective_prewarm_target(None, "x86_64-unknown-linux-gnu"),
            None
        );
    }
}
