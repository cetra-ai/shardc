use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::OsStr;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Context;
use tempfile::NamedTempFile;
use walkdir::WalkDir;

use crate::client::cache::{DepFileInfo, inspect_dep_file_uncached};
use crate::client::cargo_cmd::{is_rustdoc_wrapper_path, resolve_cargo_thin_target_dir};
use crate::client::classify::{expand_response_files, lexical_normalize};
use crate::client::dag::{ArtifactKind, DagStore, DepEntry, RlibPair, RmetaPair, ShadowTaintRecord};
use crate::client::daemon::{
    CasBlobRequest, DaemonClient, HydrateOutcome, HydrateTarget, UdsClaimGuard,
};
use crate::client::shadow::ShadowFileLock;
use crate::config::Config;
use crate::stub::{
    MAX_EXEC_STUB_BYTES, MAX_PE_EXEC_STUB_BYTES, StubArtifactKind, StubMetadata,
    read_exec_stub_file, read_stub_file,
};

/// Distinguishes the local compiler/driver invocation being prepared for hydration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalInvocationKind {
    Rustc,
    ClippyDriver,
    Rustdoc,
}

/// Parsed direct `--extern` inputs, `-L` search directories, and linking mode for a local invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedLocalInputs {
    pub direct_externs: Vec<PathBuf>,
    pub search_dirs: Vec<PathBuf>,
    pub is_linking: bool,
    pub has_untracked_externs: bool,
}

/// Ordered list of `MRSTUB01` stubs that must be hydrated before running a local invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HydrationPlan {
    pub targets: Vec<HydrateTarget>,
    pub used_search_dir_fallback: bool,
}

pub const HYDRATION_LOG_FILENAME: &str = ".shardc-hydration.jsonl";
pub const HYDRATION_RUN_ID_ENV: &str = "SHARDC_HYDRATION_RUN_ID";
pub const HYDRATION_SUMMARY_MIN_BYTES: u64 = 10 * 1024 * 1024; // 10 MiB

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct HydrationEventRecord {
    pub ts_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    pub crate_name: String,
    pub crate_kind: String,
    pub reason: String,
    pub hydrated_count: u64,
    pub hydrated_bytes: u64,
}

#[derive(Debug, Clone, serde::Serialize, PartialEq, Eq)]
pub struct HydrationReasonSummaryRow {
    pub crate_name: String,
    pub crate_kind: String,
    pub reason: String,
    pub hydrated_count: u64,
    pub hydrated_bytes: u64,
    pub events: u64,
}

#[derive(Debug, Clone, serde::Serialize, PartialEq, Eq)]
pub struct HydrationWhyReport {
    pub target_root: PathBuf,
    pub total_hydrated_count: u64,
    pub total_hydrated_bytes: u64,
    pub entries: Vec<HydrationReasonSummaryRow>,
}

/// Maps internal fallback/local-only reason codes to concise human-readable explanations.
pub fn format_hydration_reason(raw_reason: &str) -> String {
    let trimmed = raw_reason.trim();
    match trimmed {
        "build script" => "build script (runs locally)".to_string(),
        "test_manifest_env_dep:CARGO_MANIFEST_DIR" => {
            "test uses env!(\"CARGO_MANIFEST_DIR\")".to_string()
        }
        "test_manifest_env_dep:CARGO_MANIFEST_PATH" => {
            "test uses env!(\"CARGO_MANIFEST_PATH\")".to_string()
        }
        "manifest_env_dep:CARGO_MANIFEST_DIR" => {
            "crate uses env!(\"CARGO_MANIFEST_DIR\")".to_string()
        }
        "manifest_env_dep:CARGO_MANIFEST_PATH" => {
            "crate uses env!(\"CARGO_MANIFEST_PATH\")".to_string()
        }
        "remote_link_disabled" => "remote linking disabled (thin ./target off)".to_string(),
        "shardable_local_link" => {
            "local linking required (custom linker or unsupported crate type)".to_string()
        }
        "local_link_cgu_sharded" => "local linking after CGU sharding".to_string(),
        "rustdoc" => "rustdoc (runs locally)".to_string(),
        "excluded crate" => "excluded via client.exclude_crates".to_string(),
        "unsupported codegen flag" => "unsupported -C codegen flag (e.g. incremental)".to_string(),
        "proc_macro_external_dylib" => "proc-macro links external shared library".to_string(),
        "no_compatible_link_worker" => "no compatible remote link worker online".to_string(),
        "dag_closure_incomplete" => "incomplete dependency DAG metadata".to_string(),
        "ineligible_remote_link_target" => "target not eligible for remote linking".to_string(),
        "darwin_debuginfo_local_link" => {
            "macOS debuginfo link (runs locally; use --release or debuginfo=0 for remote linking)"
                .to_string()
        }
        "materialize_env_dep_mismatch" => "compile-time env var mismatch".to_string(),
        "compile_error_local_fallback" => "compile error local retry".to_string(),
        "out_dir_path_baked_in_output" => "compiled output embeds OUT_DIR path".to_string(),
        "src_dir_path_baked_in_output" => "compiled output embeds CARGO_MANIFEST_DIR path".to_string(),
        "unmerged_should_panic_doctest" => {
            "unmerged should_panic doctest (runs locally)".to_string()
        }
        "unmerged_special_test_args" => {
            "unmerged doctest with special --test-args".to_string()
        }
        "doctest_manifest_env_dep" => {
            "doctest uses env!(\"CARGO_MANIFEST_DIR\")".to_string()
        }
        "darwin_rustdoc_debuginfo_local" => {
            "macOS rustdoc --test with debuginfo (runs locally)".to_string()
        }
        "shadow_proc_macro_cas_evicted" => "shadow proc-macro evicted from cache".to_string(),
        "shadow_svh_mismatch_local_fallback" => {
            "shadow proc-macro SVH mismatch (runs locally)".to_string()
        }
        "no_rustdoc_worker" => "no rustdoc-capable worker online".to_string(),
        "" => "local fallback".to_string(),
        other => other.to_string(),
    }
}

/// Resolves the target directory root where `.shardc-hydration.jsonl` should be written.
pub fn resolve_hydration_log_target_root(
    cargo_target_dir: Option<&Path>,
    hint_path: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(dir) = cargo_target_dir.filter(|d| !d.as_os_str().is_empty()) {
        let norm_dir = lexical_normalize(dir);
        let hint_matches = match hint_path {
            None => true,
            Some(h) if h.as_os_str().is_empty() => true,
            Some(h) => lexical_normalize(h).starts_with(&norm_dir),
        };
        if hint_matches {
            return Some(norm_dir);
        }
    }

    let hint = hint_path.filter(|h| !h.as_os_str().is_empty())?;
    let norm = lexical_normalize(hint);

    for anc in norm.ancestors() {
        if anc.parent().is_none() || anc.as_os_str().is_empty() {
            break;
        }
        if anc.join("CACHEDIR.TAG").is_file()
            || anc.join(".cargo-lock").exists()
            || anc.join(".rustc_info.json").is_file()
        {
            return Some(anc.to_path_buf());
        }
    }

    for anc in norm.ancestors() {
        if anc.parent().is_none() || anc.as_os_str().is_empty() {
            break;
        }
        if anc.file_name() == Some(OsStr::new("target"))
            || (anc.file_name() == Some(OsStr::new("shardc"))
                && anc.parent().and_then(|p| p.file_name()) == Some(OsStr::new("target")))
        {
            return Some(anc.to_path_buf());
        }
    }

    None
}

/// Best-effort single-write JSONL append to `<target_root>/.shardc-hydration.jsonl`.
/// No-ops when `record.hydrated_bytes == 0`.
pub fn append_hydration_event(target_root: &Path, record: &HydrationEventRecord) {
    if record.hydrated_bytes == 0 {
        return;
    }
    let mut line = match serde_json::to_string(record) {
        Ok(s) => s,
        Err(err) => {
            tracing::warn!(error = %err, "failed to serialize hydration event record");
            return;
        }
    };
    line.push('\n');

    let log_path = target_root.join(HYDRATION_LOG_FILENAME);
    let mut file = match std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
    {
        Ok(f) => f,
        Err(err) => {
            tracing::warn!(
                path = %log_path.display(),
                error = %err,
                "failed to open hydration log file"
            );
            return;
        }
    };
    if let Err(err) = file.write_all(line.as_bytes()) {
        tracing::warn!(
            path = %log_path.display(),
            error = %err,
            "failed to write hydration event record"
        );
    }
}

/// Reads `<target_root>/.shardc-hydration.jsonl`, optionally filters by `run_id`,
/// and groups entries by `(crate_name, crate_kind, reason)` sorted by bytes descending.
pub fn load_hydration_why_report(
    target_root: &Path,
    run_id_filter: Option<&str>,
) -> HydrationWhyReport {
    let log_path = target_root.join(HYDRATION_LOG_FILENAME);
    let Ok(contents) = std::fs::read_to_string(&log_path) else {
        return HydrationWhyReport {
            target_root: target_root.to_path_buf(),
            total_hydrated_count: 0,
            total_hydrated_bytes: 0,
            entries: Vec::new(),
        };
    };

    let mut grouped: BTreeMap<(String, String, String), (u64, u64, u64)> = BTreeMap::new();
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(rec) = serde_json::from_str::<HydrationEventRecord>(trimmed) else {
            continue;
        };
        if let Some(want) = run_id_filter
            && rec.run_id.as_deref() != Some(want)
        {
            continue;
        }
        let key = (rec.crate_name, rec.crate_kind, rec.reason);
        let entry = grouped.entry(key).or_insert((0, 0, 0));
        entry.0 = entry.0.saturating_add(rec.hydrated_count);
        entry.1 = entry.1.saturating_add(rec.hydrated_bytes);
        entry.2 = entry.2.saturating_add(1);
    }

    let mut total_hydrated_count = 0u64;
    let mut total_hydrated_bytes = 0u64;
    let mut entries = Vec::with_capacity(grouped.len());
    for ((crate_name, crate_kind, reason), (hydrated_count, hydrated_bytes, events)) in grouped {
        total_hydrated_count = total_hydrated_count.saturating_add(hydrated_count);
        total_hydrated_bytes = total_hydrated_bytes.saturating_add(hydrated_bytes);
        entries.push(HydrationReasonSummaryRow {
            crate_name,
            crate_kind,
            reason,
            hydrated_count,
            hydrated_bytes,
            events,
        });
    }

    entries.sort_by(|a, b| {
        b.hydrated_bytes
            .cmp(&a.hydrated_bytes)
            .then_with(|| a.crate_name.cmp(&b.crate_name))
            .then_with(|| a.crate_kind.cmp(&b.crate_kind))
            .then_with(|| a.reason.cmp(&b.reason))
    });

    HydrationWhyReport {
        target_root: target_root.to_path_buf(),
        total_hydrated_count,
        total_hydrated_bytes,
        entries,
    }
}

/// Formats a `HydrationWhyReport` as human-readable text.
pub fn format_hydration_why_report(report: &HydrationWhyReport) -> String {
    use std::fmt::Write;

    if report.entries.is_empty() {
        return format!(
            "No stub hydrations recorded in {}.\n",
            report.target_root.display()
        );
    }

    let mut out = format!(
        "Hydrated {} across {} file(s) in {}:\n",
        crate::client::wrap::format_human_bytes(report.total_hydrated_bytes),
        report.total_hydrated_count,
        report.target_root.display()
    );
    for (idx, row) in report.entries.iter().enumerate() {
        let _ = writeln!(
            out,
            "  {:>2}. {} ({})  {} ({} file(s))  {}",
            idx + 1,
            row.crate_name,
            row.crate_kind,
            crate::client::wrap::format_human_bytes(row.hydrated_bytes),
            row.hydrated_count,
            row.reason
        );
    }
    out
}

/// Formats a 1-line summary for `shardc cargo` stderr when non-`build.rs` hydration reaches
/// `HYDRATION_SUMMARY_MIN_BYTES` (or `force_summary` is true).
pub fn format_cargo_hydration_summary_line(
    report: &HydrationWhyReport,
    force_summary: bool,
) -> Option<String> {
    if report.total_hydrated_bytes == 0 {
        return None;
    }
    let non_build_bytes = report
        .entries
        .iter()
        .filter(|e| e.crate_kind != "build.rs")
        .fold(0u64, |acc, e| acc.saturating_add(e.hydrated_bytes));
    if !force_summary && non_build_bytes < HYDRATION_SUMMARY_MIN_BYTES {
        return None;
    }

    let non_build: Vec<&HydrationReasonSummaryRow> = report
        .entries
        .iter()
        .filter(|e| e.crate_kind != "build.rs")
        .collect();
    let displayed: Vec<&HydrationReasonSummaryRow> = if non_build.is_empty() {
        report.entries.iter().collect()
    } else {
        non_build
    };

    let mut parts: Vec<String> = displayed
        .iter()
        .take(2)
        .map(|row| format!("{}: {}", row.crate_name, row.reason))
        .collect();
    if displayed.len() > 2 {
        parts.push(format!("+{} more", displayed.len() - 2));
    }
    let details = parts.join(", ");

    Some(format!(
        "shardc: hydrated {} ({} files) for {} local crate(s) ({details}). Run `shardc hydrate --why` for details.",
        crate::client::wrap::format_human_bytes(report.total_hydrated_bytes),
        report.total_hydrated_count,
        report.entries.len()
    ))
}

pub(crate) fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn extract_rustdoc_crate_name(args: &[String], cwd: &Path) -> String {
    let expanded = expand_response_files(args, cwd).unwrap_or_else(|_| args.to_vec());
    let mut crate_name: Option<String> = None;
    let mut i = 0;
    while i < expanded.len() {
        let arg = &expanded[i];
        if arg == "--" {
            break;
        }
        if let Some((val, two)) = take_eq_or_next(&expanded, i, "--crate-name") {
            if !val.is_empty() {
                crate_name = Some(val.to_string());
            }
            i += if two { 2 } else { 1 };
            continue;
        }
        if arg == "--crate-name" {
            break;
        }
        if is_two_arg_local_flag(arg)
            || matches!(
                arg.as_str(),
                "--extern" | "-L" | "--crate-type" | "--emit" | "-C" | "--codegen"
            )
        {
            i += if i + 1 < expanded.len() { 2 } else { 1 };
        } else {
            i += 1;
        }
    }
    crate_name.unwrap_or_else(|| "<rustdoc>".to_string())
}

/// Outcome of pre-local hydration for a local compiler/driver invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalHydrationResult {
    Hydrated {
        hydrated_count: usize,
        hydrated_bytes: u64,
    },
    MissingStubs {
        missing: Vec<(String, PathBuf)>,
    },
}

fn resolve_overlay_dir_in_map<'a>(
    overlay_dir_map: &'a HashMap<PathBuf, PathBuf>,
    dir: &Path,
) -> Option<&'a PathBuf> {
    let norm = lexical_normalize(dir);
    if let Some(found) = overlay_dir_map.get(&norm) {
        return Some(found);
    }
    if let Ok(canon) = std::fs::canonicalize(&norm)
        && let Some(found) = overlay_dir_map.get(&canon)
    {
        return Some(found);
    }
    None
}

/// Isolated per-invocation overlay directory and rewritten compiler/driver arguments
/// for local invocations consuming thin-target stubs or shadow-tainted rebuilds.
/// Keeps shared `target/shardc/*/deps` stubs and `DagStore` entries untouched.
#[derive(Debug)]
pub struct LocalInvocationOverlay {
    /// Complete rewritten argv (expanded `@rsp`, or compacted into `@outer_args.rsp` inside
    /// `_scratch_dir` when exceeding 64 KiB) pointing `--extern` and `-L` / `--library-path` at overlay dirs.
    pub rewritten_args: Vec<String>,
    /// Map from normalized (and canonical, when distinct) original dep directory
    /// (e.g. `target/shardc/debug/deps`) to its isolated overlay directory inside `_scratch_dir`.
    pub overlay_dir_map: HashMap<PathBuf, PathBuf>,
    /// `true` iff any dependency in this overlay was locally rebuilt due to M13a shadow-taint.
    /// `false` for pure CAS-hardlinked / untainted overlays (safe for `BuildRecipe` and `ShardableLocalLink`).
    pub has_shadow_tainted_rebuilds: bool,
    /// Reverse `(overlay_dir_bytes, preferred_orig_dir_bytes)` pairs (including canonicalized
    /// `overlay_dir` spellings when distinct), sorted longest-prefix-first for `.d` rewriting.
    dep_info_rewrite_pairs: Vec<(Vec<u8>, Vec<u8>)>,
    /// Holds daemon CAS `PinGuard` leases alive for the lifetime of the local child process.
    _uds_claim_guard: Option<UdsClaimGuard>,
    /// Keeps the overlay `TempDir` alive for the lifetime of the local child process.
    _scratch_dir: tempfile::TempDir,
}

impl LocalInvocationOverlay {
    /// Resolves `dir` via `lexical_normalize` first, falling back to `fs::canonicalize`
    /// so macOS symlinked paths (`/var` <-> `/private/var`) always hit the overlay map.
    pub fn resolve_overlay_dir(&self, dir: &Path) -> Option<&PathBuf> {
        resolve_overlay_dir_in_map(&self.overlay_dir_map, dir)
    }

    pub(crate) fn compact_args_for_overlay(
        &self,
        kind: LocalInvocationKind,
        args: Vec<String>,
        rsp_filename: &str,
    ) -> anyhow::Result<Vec<String>> {
        compact_args_if_oversized(kind, args, self._scratch_dir.path(), rsp_filename)
    }

    pub(crate) fn dep_info_rewrite_pairs(&self) -> &[(Vec<u8>, Vec<u8>)] {
        &self.dep_info_rewrite_pairs
    }

    /// Rewrites any `.d` dep-info files emitted by a local invocation (`kind`, `args`, `cwd`),
    /// replacing ephemeral overlay dir paths with original `./target/...` paths atomically
    /// while preserving permissions and mtime.
    pub(crate) fn rewrite_emitted_dep_info_files(
        &self,
        kind: LocalInvocationKind,
        args: &[String],
        cwd: &Path,
    ) -> anyhow::Result<()> {
        if self.dep_info_rewrite_pairs.is_empty() {
            return Ok(());
        }
        let expanded = expand_response_files(args, cwd).map_err(|reason| {
            anyhow::anyhow!("failed to expand response files for dep-info rewrite: {reason}")
        })?;
        let start_idx = invocation_parse_start_idx(kind, &expanded);

        let mut explicit_d_paths: Vec<PathBuf> = Vec::new();
        let mut bare_dep_info = false;
        let mut output_path: Option<PathBuf> = None;
        let mut out_dir: Option<PathBuf> = None;
        let mut crate_name: Option<String> = None;
        let mut extra_filename = String::new();

        let mut i = start_idx;
        while i < expanded.len() {
            let arg = &expanded[i];
            if arg == "--" {
                break;
            }
            if let Some((val, two)) = take_eq_or_next(&expanded, i, "--emit") {
                for item in val.split(',') {
                    if item == "dep-info" {
                        bare_dep_info = true;
                    } else if let Some(path) = item.strip_prefix("dep-info=")
                        && !path.is_empty()
                    {
                        explicit_d_paths.push(lexical_normalize(&cwd.join(path)));
                    }
                }
                i += if two { 2 } else { 1 };
                continue;
            }
            if arg == "--emit" {
                break;
            }
            if arg == "-o" {
                if let Some(val) = expanded.get(i + 1) {
                    output_path = Some(lexical_normalize(&cwd.join(val)));
                    i += 2;
                    continue;
                }
                break;
            }
            if let Some(val) = arg.strip_prefix("-o")
                && !val.is_empty()
            {
                output_path = Some(lexical_normalize(&cwd.join(val)));
                i += 1;
                continue;
            }
            if let Some((val, two)) = take_eq_or_next(&expanded, i, "--out-dir") {
                out_dir = Some(lexical_normalize(&cwd.join(val)));
                i += if two { 2 } else { 1 };
                continue;
            }
            if arg == "--out-dir" {
                break;
            }
            if let Some((val, two)) = take_eq_or_next(&expanded, i, "--crate-name") {
                crate_name = Some(val.to_string());
                i += if two { 2 } else { 1 };
                continue;
            }
            if arg == "--crate-name" {
                break;
            }
            if arg == "-C" {
                if let Some(val) = expanded.get(i + 1) {
                    if let Some(sfx) = parse_extra_filename_codegen_val(val) {
                        extra_filename = sfx.to_string();
                    }
                    i += 2;
                    continue;
                }
                break;
            }
            if let Some(val) = arg.strip_prefix("-C")
                && !val.is_empty()
            {
                if let Some(sfx) = parse_extra_filename_codegen_val(val) {
                    extra_filename = sfx.to_string();
                }
                i += 1;
                continue;
            }
            if let Some((val, two)) = take_eq_or_next(&expanded, i, "--codegen") {
                if let Some(sfx) = parse_extra_filename_codegen_val(val) {
                    extra_filename = sfx.to_string();
                }
                i += if two { 2 } else { 1 };
                continue;
            }
            if arg == "--codegen" {
                break;
            }
            if is_two_arg_local_flag(arg)
                || matches!(arg.as_str(), "--extern" | "-L" | "--crate-type")
            {
                i += if i + 1 < expanded.len() { 2 } else { 1 };
                continue;
            }
            i += 1;
        }

        let mut candidates: Vec<PathBuf> = Vec::new();
        let mut seen_candidates: HashSet<PathBuf> = HashSet::new();
        let mut push_candidate = |p: PathBuf| {
            let norm = lexical_normalize(&p);
            if seen_candidates.insert(norm.clone()) {
                candidates.push(norm);
            }
        };

        for p in explicit_d_paths {
            push_candidate(p);
        }

        if bare_dep_info {
            if let Some(out_p) = output_path {
                push_candidate(out_p.with_extension("d"));
            } else if let Some(od) = out_dir.as_deref().or_else(|| crate_name.as_ref().map(|_| cwd))
            {
                if let Some(ref cname) = crate_name {
                    push_candidate(od.join(format!("{cname}{extra_filename}.d")));
                    push_candidate(od.join(format!("lib{cname}{extra_filename}.d")));
                } else if let Ok(entries) = std::fs::read_dir(od) {
                    for entry in entries.flatten() {
                        if entry.file_type().is_ok_and(|ft| ft.is_file())
                            && entry.path().extension().is_some_and(|e| e == "d")
                        {
                            push_candidate(entry.path());
                        }
                    }
                }
            }
        }

        if candidates.is_empty() {
            return Ok(());
        }

        let rules: Vec<(&[u8], &[u8])> = self
            .dep_info_rewrite_pairs
            .iter()
            .map(|(from, to)| (from.as_slice(), to.as_slice()))
            .collect();

        for d_path in candidates {
            let Ok(meta) = std::fs::symlink_metadata(&d_path) else {
                continue;
            };
            if !meta.file_type().is_file() {
                continue;
            }
            let raw = std::fs::read(&d_path)?;
            let rewritten = crate::client::rewrite::rewrite_dep_info_paths(&raw, &rules);
            if rewritten != raw {
                let parent = d_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                let mut tmp = NamedTempFile::new_in(parent)?;
                tmp.write_all(&rewritten)?;
                tmp.flush()?;
                if let Ok(mtime) = meta.modified() {
                    tmp.as_file()
                        .set_times(std::fs::FileTimes::new().set_modified(mtime))?;
                }
                tmp.as_file().set_permissions(meta.permissions())?;
                tmp.into_temp_path().persist(&d_path).map_err(|e| e.error)?;
            }
        }

        Ok(())
    }
}

fn parse_extra_filename_codegen_val(val: &str) -> Option<&str> {
    val.strip_prefix("extra-filename=")
        .or_else(|| val.strip_prefix("extra_filename="))
}

/// Outcome of pre-local isolated hydration for automatic local fallbacks.
#[derive(Debug)]
pub enum LocalInvocationHydration {
    Hydrated {
        hydrated_count: usize,
        hydrated_bytes: u64,
        overlay: Option<LocalInvocationOverlay>,
    },
    MissingStubs {
        missing: Vec<(String, PathBuf)>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ShadowTaintRebuildOutcome {
    Completed {
        hydrated_count: usize,
        hydrated_bytes: u64,
        rebuilt_count: usize,
    },
    MissingStubs {
        missing: Vec<(String, PathBuf)>,
    },
}

enum OverlayRebuildOutcome {
    NoTaintedDeps,
    MissingStubs {
        missing: Vec<(String, PathBuf)>,
    },
    Rebuilt {
        hydrated_count: usize,
        hydrated_bytes: u64,
        overlay: LocalInvocationOverlay,
        excluded_tainted_paths: HashSet<PathBuf>,
    },
}

fn local_invocation_kind_for_rustc_path(rustc_path: &Path) -> LocalInvocationKind {
    if crate::toolchain::driver_basename_matches(rustc_path, "clippy-driver") {
        LocalInvocationKind::ClippyDriver
    } else {
        LocalInvocationKind::Rustc
    }
}

fn strip_json_and_error_format_flags(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            out.extend(args[i..].iter().cloned());
            break;
        }
        if arg == "--json" || arg == "--error-format" {
            if i + 1 < args.len() && args[i + 1] != "--" {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if arg.starts_with("--json=") || arg.starts_with("--error-format=") {
            i += 1;
            continue;
        }
        if is_two_arg_local_flag(arg)
            || matches!(
                arg.as_str(),
                "--extern" | "-L" | "--crate-type" | "--emit" | "-C" | "--codegen"
            )
        {
            out.push(arg.clone());
            if i + 1 < args.len() {
                out.push(args[i + 1].clone());
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        out.push(arg.clone());
        i += 1;
    }
    out
}

fn is_stub_shadow_tainted(dag_store: &DagStore, stub_digest: &str, path: &Path) -> bool {
    if dag_store.is_shadow_tainted(stub_digest) {
        return true;
    }
    match ArtifactKind::from_path(path) {
        ArtifactKind::Rlib => dag_store
            .load_rmeta_pair(stub_digest)
            .ok()
            .flatten()
            .is_some_and(|pair| dag_store.is_shadow_tainted(&pair.digest)),
        ArtifactKind::Rmeta => dag_store
            .load_rlib_pair(stub_digest)
            .ok()
            .flatten()
            .is_some_and(|pair| dag_store.is_shadow_tainted(&pair.digest)),
        _ => false,
    }
}

fn tainted_digest_for_info(
    dag_store: &DagStore,
    info: &DepFileInfo,
    path: &Path,
) -> Option<String> {
    let kind = ArtifactKind::from_path(path);
    if !matches!(kind, ArtifactKind::Rlib | ArtifactKind::Rmeta) {
        return None;
    }
    if dag_store.is_shadow_tainted(&info.digest) {
        return Some(info.digest.clone());
    }
    match kind {
        ArtifactKind::Rlib => dag_store
            .load_rmeta_pair(&info.digest)
            .ok()
            .flatten()
            .filter(|pair| dag_store.is_shadow_tainted(&pair.digest))
            .map(|pair| pair.digest),
        ArtifactKind::Rmeta => dag_store
            .load_rlib_pair(&info.digest)
            .ok()
            .flatten()
            .filter(|pair| dag_store.is_shadow_tainted(&pair.digest))
            .map(|pair| pair.digest),
        _ => None,
    }
}

fn update_extra_filename(val: &str, extra_filename: &mut Option<String>) {
    if let Some((raw_key, rhs)) = val.split_once('=')
        && raw_key.replace('_', "-") == "extra-filename"
    {
        *extra_filename = Some(rhs.to_string());
    }
}

fn canonical_crate_stem(record: &ShadowTaintRecord, path: &Path) -> String {
    let mut extra_filename: Option<String> = None;
    let mut i = 0;
    while i < record.raw_args.len() {
        let arg = &record.raw_args[i];
        if arg == "--" {
            break;
        }
        if arg == "-C" || arg == "--codegen" {
            let Some(val) = record.raw_args.get(i + 1) else {
                break;
            };
            update_extra_filename(val, &mut extra_filename);
            i += 2;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--codegen=") {
            update_extra_filename(val, &mut extra_filename);
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("-C") {
            if !val.is_empty() {
                update_extra_filename(val, &mut extra_filename);
            }
            i += 1;
            continue;
        }
        if is_two_arg_local_flag(arg)
            || matches!(arg.as_str(), "--extern" | "-L" | "--crate-type" | "--emit")
        {
            i += if i + 1 < record.raw_args.len() { 2 } else { 1 };
        } else {
            i += 1;
        }
    }
    if record.crate_name != "unknown" && !record.crate_name.is_empty() {
        format!(
            "lib{}{}",
            record.crate_name.replace('-', "_"),
            extra_filename.unwrap_or_default()
        )
    } else {
        path.file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown")
            .to_string()
    }
}

pub(crate) fn shadow_taint_lock_key(record: &ShadowTaintRecord, path_fallback: &Path) -> String {
    let key = format!(
        "{}/{}",
        lexical_normalize(&record.emit_root).display(),
        canonical_crate_stem(record, path_fallback)
    );
    blake3::hash(key.as_bytes()).to_hex().to_string()
}

fn exit_code_from_status(status: std::process::ExitStatus) -> i32 {
    crate::platform::exit_code_from_status(&status)
}

fn is_two_arg_local_flag(arg: &str) -> bool {
    matches!(
        arg,
        "--crate-name"
            | "--edition"
            | "--out-dir"
            | "-o"
            | "--target"
            | "--cfg"
            | "--check-cfg"
            | "--error-format"
            | "--json"
            | "--color"
            | "--diagnostic-width"
            | "--remap-path-prefix"
            | "--remap-path-scope"
            | "--sysroot"
            | "--cap-lints"
            | "-A"
            | "-W"
            | "-D"
            | "-F"
            | "--allow"
            | "--warn"
            | "--deny"
            | "--forbid"
            | "--force-warn"
            | "--print"
            | "--explain"
            | "-l"
            | "-Z"
            | "--crate-version"
            | "--test-run-directory"
            | "--test-args"
            | "--test-builder"
            | "--resource-suffix"
            | "--markdown-css"
            | "--html-in-header"
            | "--html-before-content"
            | "--html-after-content"
            | "--markdown-before-content"
            | "--markdown-after-content"
            | "--theme"
            | "--extend-css"
            | "--default-theme"
            | "--index-page"
            | "--static-root-path"
            | "--extern-html-root-url"
            | "--library-path"
    )
}

fn take_eq_or_next<'a>(args: &'a [String], i: usize, flag: &str) -> Option<(&'a str, bool)> {
    let arg = &args[i];
    if arg == flag {
        args.get(i + 1).map(|val| (val.as_str(), true))
    } else {
        arg.strip_prefix(flag)
            .and_then(|r| r.strip_prefix('='))
            .map(|val| (val, false))
    }
}

fn parse_search_dir_value(val: &str) -> Option<&str> {
    if let Some(d) = val.strip_prefix("framework=") {
        let _ = d;
        return None;
    }
    let dir = val
        .strip_prefix("dependency=")
        .or_else(|| val.strip_prefix("all="))
        .or_else(|| val.strip_prefix("crate="))
        .or_else(|| val.strip_prefix("native="))
        .unwrap_or(val);
    (!dir.is_empty()).then_some(dir)
}

fn push_unique_dir(dirs: &mut Vec<PathBuf>, dir: PathBuf) {
    if !dirs.contains(&dir) {
        dirs.push(dir);
    }
}

fn update_prefer_dynamic(val: &str, prefer_dynamic: &mut bool) {
    let (key, opt_rhs) = val
        .split_once('=')
        .map(|(k, v)| (k, Some(v)))
        .unwrap_or((val, None));
    if key.replace('_', "-") == "prefer-dynamic" {
        *prefer_dynamic = opt_rhs.is_none_or(|v| {
            !matches!(
                v.to_ascii_lowercase().as_str(),
                "no" | "false" | "off" | "n"
            )
        });
    }
}

fn invocation_parse_start_idx(kind: LocalInvocationKind, args: &[String]) -> usize {
    if kind == LocalInvocationKind::ClippyDriver
        && let Some(first) = args.first()
        && !first.starts_with('-')
        && !first.starts_with('@')
        && !first.ends_with(".rs")
    {
        1
    } else {
        0
    }
}

fn collect_search_dirs_only(
    kind: LocalInvocationKind,
    args: &[String],
    start_idx: usize,
    cwd: &Path,
) -> Vec<PathBuf> {
    let mut search_dirs = Vec::new();
    let mut i = start_idx;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            break;
        }
        if arg == "-L" || arg.starts_with("-L") {
            let (val, two) = if arg == "-L" {
                let Some(next) = args.get(i + 1) else {
                    break;
                };
                (next.as_str(), true)
            } else {
                (&arg["-L".len()..], false)
            };
            if let Some(dir) = parse_search_dir_value(val) {
                push_unique_dir(&mut search_dirs, lexical_normalize(&cwd.join(dir)));
            }
            i += if two { 2 } else { 1 };
            continue;
        }
        if kind == LocalInvocationKind::Rustdoc {
            if let Some((val, two)) = take_eq_or_next(args, i, "--library-path") {
                if let Some(dir) = parse_search_dir_value(val) {
                    push_unique_dir(&mut search_dirs, lexical_normalize(&cwd.join(dir)));
                }
                i += if two { 2 } else { 1 };
                continue;
            }
            if arg == "--library-path" {
                break;
            }
        }
        if is_two_arg_local_flag(arg)
            || matches!(arg.as_str(), "--extern" | "--crate-type" | "--emit" | "-C" | "--codegen")
        {
            i += if i + 1 < args.len() { 2 } else { 1 };
        } else {
            i += 1;
        }
    }
    search_dirs
}

/// Parses local `rustc`, `clippy-driver` (handling shifted leading `rustc` arg), or `rustdoc`
/// args (expanding `@<response_file>` first) into direct `--extern` paths, `-L` search dirs,
/// `is_linking` classification, and `has_untracked_externs`.
pub fn parse_local_invocation_inputs(
    kind: LocalInvocationKind,
    args: &[String],
    cwd: &Path,
) -> ParsedLocalInputs {
    let Ok(expanded) = expand_response_files(args, cwd) else {
        let raw_start = invocation_parse_start_idx(kind, args);
        return ParsedLocalInputs {
            direct_externs: Vec::new(),
            search_dirs: collect_search_dirs_only(kind, args, raw_start, cwd),
            is_linking: true,
            has_untracked_externs: true,
        };
    };

    let start_idx = invocation_parse_start_idx(kind, &expanded);
    let mut direct_externs = Vec::new();
    let mut search_dirs = Vec::new();
    let mut crate_types: Vec<String> = Vec::new();
    let mut emit_kinds: Vec<String> = Vec::new();
    let mut has_test_flag = false;
    let mut prefer_dynamic = false;
    let mut has_untracked_externs = false;

    let mut i = start_idx;
    while i < expanded.len() {
        let arg = &expanded[i];
        if arg == "--" {
            break;
        }

        if let Some((val, two)) = take_eq_or_next(&expanded, i, "--extern") {
            if let Some((_, path_part)) = val.split_once('=') {
                if !path_part.is_empty() {
                    direct_externs.push(lexical_normalize(&cwd.join(path_part)));
                } else {
                    has_untracked_externs = true;
                }
            } else {
                let crate_name = val.rsplit(':').next().unwrap_or(val);
                if !matches!(
                    crate_name,
                    "std" | "core" | "alloc" | "proc_macro" | "test"
                ) {
                    has_untracked_externs = true;
                }
            }
            i += if two { 2 } else { 1 };
            continue;
        }
        if arg == "--extern" {
            break;
        }

        if arg == "-L" || arg.starts_with("-L") {
            let (val, two) = if arg == "-L" {
                let Some(next) = expanded.get(i + 1) else {
                    break;
                };
                (next.as_str(), true)
            } else {
                (&arg["-L".len()..], false)
            };
            if let Some(dir) = parse_search_dir_value(val) {
                push_unique_dir(&mut search_dirs, lexical_normalize(&cwd.join(dir)));
            }
            i += if two { 2 } else { 1 };
            continue;
        }

        if kind == LocalInvocationKind::Rustdoc {
            if let Some((val, two)) = take_eq_or_next(&expanded, i, "--library-path") {
                if let Some(dir) = parse_search_dir_value(val) {
                    push_unique_dir(&mut search_dirs, lexical_normalize(&cwd.join(dir)));
                }
                i += if two { 2 } else { 1 };
                continue;
            }
            if arg == "--library-path" {
                break;
            }
        }

        if let Some((val, two)) = take_eq_or_next(&expanded, i, "--crate-type") {
            for ct in val.split(',') {
                if !ct.is_empty() {
                    crate_types.push(ct.to_string());
                }
            }
            i += if two { 2 } else { 1 };
            continue;
        }
        if arg == "--crate-type" {
            break;
        }

        if let Some((val, two)) = take_eq_or_next(&expanded, i, "--emit") {
            for item in val.split(',') {
                let emit_kind = item.split_once('=').map_or(item, |(k, _)| k);
                if !emit_kind.is_empty() {
                    emit_kinds.push(emit_kind.to_string());
                }
            }
            i += if two { 2 } else { 1 };
            continue;
        }
        if arg == "--emit" {
            break;
        }

        if arg == "--test" {
            has_test_flag = true;
            i += 1;
            continue;
        }

        if arg == "-C" || arg == "--codegen" {
            let Some(val) = expanded.get(i + 1) else {
                break;
            };
            update_prefer_dynamic(val, &mut prefer_dynamic);
            i += 2;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--codegen=") {
            update_prefer_dynamic(val, &mut prefer_dynamic);
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("-C") {
            if !val.is_empty() {
                update_prefer_dynamic(val, &mut prefer_dynamic);
            }
            i += 1;
            continue;
        }

        if is_two_arg_local_flag(arg) {
            i += if i + 1 < expanded.len() { 2 } else { 1 };
        } else {
            i += 1;
        }
    }

    let is_linking = match kind {
        LocalInvocationKind::Rustdoc => has_test_flag,
        LocalInvocationKind::Rustc | LocalInvocationKind::ClippyDriver => {
            if !emit_kinds.is_empty() && !emit_kinds.iter().any(|e| e == "link") {
                false
            } else {
                has_test_flag
                    || crate_types.is_empty()
                    || crate_types.iter().any(|ct| {
                        matches!(
                            ct.as_str(),
                            "bin" | "dylib" | "cdylib" | "proc-macro" | "staticlib"
                        )
                    })
                    || (prefer_dynamic && crate_types.iter().any(|ct| ct == "lib"))
            }
        }
    };

    ParsedLocalInputs {
        direct_externs,
        search_dirs,
        is_linking,
        has_untracked_externs,
    }
}

fn is_valid_dep_filename(filename: &str) -> bool {
    !filename.is_empty()
        && filename != "."
        && filename != ".."
        && !filename.contains('/')
        && !filename.contains('\0')
}

fn stub_metadata_from_info(path: &Path, info: &DepFileInfo) -> StubMetadata {
    StubMetadata {
        digest: info.digest.clone(),
        size_bytes: info.size_bytes,
        is_executable: info.is_executable,
        artifact_kind: StubArtifactKind::from_path(path),
        linked_glibc: info.linked_glibc,
    }
}

async fn batch_inspect_dep_paths(
    memo: &mut HashMap<PathBuf, Option<DepFileInfo>>,
    paths: &[PathBuf],
    daemon: Option<&DaemonClient>,
) {
    let mut pending = Vec::new();
    let mut seen = HashSet::new();
    for p in paths {
        if !memo.contains_key(p) && seen.insert(p.clone()) {
            pending.push(p.clone());
        }
    }
    if pending.is_empty() {
        return;
    }

    if let Some(dc) = daemon
        && let Ok(entries) = dc.inspect_dep_files(&pending).await
        && entries.len() == pending.len()
    {
        for (path, maybe_info) in pending.into_iter().zip(entries) {
            memo.insert(path, maybe_info);
        }
        return;
    }

    let inspected = tokio::task::spawn_blocking(move || {
        pending
            .into_iter()
            .map(|path| {
                let info = inspect_dep_file_uncached(&path).ok();
                (path, info)
            })
            .collect::<Vec<_>>()
    })
    .await
    .unwrap_or_default();

    for (path, maybe_info) in inspected {
        memo.insert(path, maybe_info);
    }
}

fn find_matching_dep_in_dirs<'a>(
    memo: &'a HashMap<PathBuf, Option<DepFileInfo>>,
    search_dirs: &[PathBuf],
    filename: &str,
    expected_digest: &str,
) -> Option<(PathBuf, &'a DepFileInfo)> {
    for dir in search_dirs {
        let candidate = dir.join(filename);
        if let Some(Some(info)) = memo.get(&candidate)
            && info.digest == expected_digest
        {
            return Some((candidate, info));
        }
    }
    None
}

async fn scan_dirs_for_stubs_non_recursive(dirs: &[PathBuf]) -> Vec<HydrateTarget> {
    let dirs_owned = dirs.to_vec();
    tokio::task::spawn_blocking(move || {
        let mut found = Vec::new();
        for dir in dirs_owned {
            let Ok(read_dir) = std::fs::read_dir(&dir) else {
                continue;
            };
            let mut paths: Vec<PathBuf> = read_dir
                .filter_map(Result::ok)
                .map(|entry| entry.path())
                .collect();
            paths.sort();
            for path in paths {
                if path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(crate::stub::is_rcgu_object_output)
                {
                    continue;
                }
                if let Ok(Some(stub)) = read_stub_file(&path) {
                    found.push(HydrateTarget {
                        path: lexical_normalize(&path),
                        stub,
                    });
                }
            }
        }
        found
    })
    .await
    .unwrap_or_default()
}

/// Plans the exact set of `MRSTUB01` stubs to hydrate before executing a local invocation:
/// 0. Build `effective_search_dirs` by combining unique `direct_extern.parent()` dirs with
///    `parsed.search_dirs` (preserving order, matching `src/client/dag.rs:435`).
/// 1. Direct `--extern` paths verbatim (always hydrated if stub; NEVER substituted).
/// 2. For `is_linking == true`, also include companion `.rmeta` in same dir for any direct
///    `--extern` `.rlib` (via `dag_store.load_rmeta_pair`, supporting `-Z embed-metadata=no`).
/// 3. Walk transitive DAG closure (BFS) from every direct `--extern` (real OR stub), honoring
///    `is_linking` vs non-linking upgrade/preference rules and paired digest fallback.
/// 4. Complete-closure fallback guard: ONLY when `closure_complete == false`, scan
///    `effective_search_dirs` non-recursively for valid `MRSTUB01` stub files and include them.
/// 5. Deduplicate `HydrationPlan.targets` by normalized `path` (preserving first-seen order).
pub async fn plan_local_hydration(
    parsed: &ParsedLocalInputs,
    dag_store: &DagStore,
    daemon: Option<&DaemonClient>,
) -> HydrationPlan {
    let mut effective_search_dirs = Vec::new();
    for dir in &parsed.search_dirs {
        push_unique_dir(&mut effective_search_dirs, dir.clone());
    }
    for ext in &parsed.direct_externs {
        if let Some(parent) = ext.parent()
            && !parent.as_os_str().is_empty()
        {
            push_unique_dir(&mut effective_search_dirs, parent.to_path_buf());
        }
    }

    let mut targets: Vec<HydrateTarget> = Vec::new();
    let mut closure_complete = !parsed.has_untracked_externs;
    let mut info_memo: HashMap<PathBuf, Option<DepFileInfo>> = HashMap::new();
    let mut visited_digests: HashSet<String> = HashSet::new();
    let mut frontier: Vec<String> = Vec::new();

    batch_inspect_dep_paths(&mut info_memo, &parsed.direct_externs, daemon).await;

    let mut direct_companion_candidates: Vec<Option<(RmetaPair, PathBuf)>> =
        vec![None; parsed.direct_externs.len()];
    if parsed.is_linking {
        let mut companion_batch = Vec::new();
        let mut seen = HashSet::new();
        for (idx, ext_path) in parsed.direct_externs.iter().enumerate() {
            if ArtifactKind::from_path(ext_path) != ArtifactKind::Rlib {
                continue;
            }
            let Some(parent) = ext_path.parent() else {
                continue;
            };
            let Some(Some(orig_info)) = info_memo.get(ext_path) else {
                continue;
            };
            if let Some(pair) = dag_store.load_rmeta_pair(&orig_info.digest).ok().flatten() {
                let companion_path = parent.join(&pair.filename);
                if !info_memo.contains_key(&companion_path) && seen.insert(companion_path.clone()) {
                    companion_batch.push(companion_path.clone());
                }
                direct_companion_candidates[idx] = Some((pair, companion_path));
            }
        }
        batch_inspect_dep_paths(&mut info_memo, &companion_batch, daemon).await;
    }

    for (idx, ext_path) in parsed.direct_externs.iter().enumerate() {
        let Some(Some(orig_info)) = info_memo.get(ext_path).cloned() else {
            closure_complete = false;
            continue;
        };

        if orig_info.is_stub {
            targets.push(HydrateTarget {
                path: lexical_normalize(ext_path),
                stub: stub_metadata_from_info(ext_path, &orig_info),
            });
        }

        if let Some((pair, companion_path)) = direct_companion_candidates[idx].take()
            && let Some(Some(companion_info)) = info_memo.get(&companion_path)
            && companion_info.digest == pair.digest
            && companion_info.is_stub
        {
            targets.push(HydrateTarget {
                path: lexical_normalize(&companion_path),
                stub: stub_metadata_from_info(&companion_path, companion_info),
            });
        }

        if visited_digests.insert(orig_info.digest.clone()) {
            frontier.push(orig_info.digest);
        }
    }

    while !frontier.is_empty() {
        struct LevelEntry {
            entry: crate::client::dag::DepEntry,
            preferred_rmeta: Option<RmetaPair>,
            rlib_pair: Option<crate::client::dag::RlibPair>,
        }

        let mut level_entries = Vec::new();
        let mut first_batch = Vec::new();
        let mut seen_first = HashSet::new();

        for digest in frontier {
            let Ok(Some(entries)) = dag_store.load(&digest) else {
                closure_complete = false;
                continue;
            };
            for entry in entries {
                if !is_valid_dep_filename(&entry.filename) {
                    closure_complete = false;
                    continue;
                }
                let (preferred_rmeta, rlib_pair, primary_filename) = if !parsed.is_linking {
                    let rmeta_pair = if entry.artifact_kind == ArtifactKind::Rlib {
                        dag_store.load_rmeta_pair(&entry.digest).ok().flatten()
                    } else {
                        None
                    };
                    let target_filename = rmeta_pair
                        .as_ref()
                        .map_or_else(|| entry.filename.clone(), |p| p.filename.clone());
                    (rmeta_pair, None, target_filename)
                } else {
                    match entry.artifact_kind {
                        ArtifactKind::Rmeta => {
                            let Some(pair) = dag_store.load_rlib_pair(&entry.digest).ok().flatten()
                            else {
                                closure_complete = false;
                                continue;
                            };
                            let target_filename = pair.filename.clone();
                            (None, Some(pair), target_filename)
                        }
                        ArtifactKind::Rlib => {
                            let rmeta_pair =
                                dag_store.load_rmeta_pair(&entry.digest).ok().flatten();
                            (rmeta_pair, None, entry.filename.clone())
                        }
                        ArtifactKind::So
                        | ArtifactKind::Dylib
                        | ArtifactKind::Dll
                        | ArtifactKind::Other => {
                            (None, None, entry.filename.clone())
                        }
                    }
                };

                for dir in &effective_search_dirs {
                    let candidate = dir.join(&primary_filename);
                    if !info_memo.contains_key(&candidate)
                        && candidate.is_file()
                        && seen_first.insert(candidate.clone())
                    {
                        first_batch.push(candidate);
                    }
                }
                level_entries.push(LevelEntry {
                    entry,
                    preferred_rmeta,
                    rlib_pair,
                });
            }
        }

        batch_inspect_dep_paths(&mut info_memo, &first_batch, daemon).await;

        let mut second_batch = Vec::new();
        let mut seen_second = HashSet::new();
        for item in &level_entries {
            if !parsed.is_linking {
                if let Some(ref pair) = item.preferred_rmeta
                    && find_matching_dep_in_dirs(
                        &info_memo,
                        &effective_search_dirs,
                        &pair.filename,
                        &pair.digest,
                    )
                    .is_none()
                {
                    for dir in &effective_search_dirs {
                        let candidate = dir.join(&item.entry.filename);
                        if !info_memo.contains_key(&candidate)
                            && candidate.is_file()
                            && seen_second.insert(candidate.clone())
                        {
                            second_batch.push(candidate);
                        }
                    }
                }
            } else if let Some(ref rlib_pair) = item.rlib_pair {
                if let Some((rlib_path, _)) = find_matching_dep_in_dirs(
                    &info_memo,
                    &effective_search_dirs,
                    &rlib_pair.filename,
                    &rlib_pair.digest,
                ) && let Some(dir_path) = rlib_path.parent()
                {
                    let companion = dir_path.join(&item.entry.filename);
                    if !info_memo.contains_key(&companion)
                        && companion.is_file()
                        && seen_second.insert(companion.clone())
                    {
                        second_batch.push(companion);
                    }
                }
            } else if let Some(ref rmeta_pair) = item.preferred_rmeta
                && let Some((rlib_path, _)) = find_matching_dep_in_dirs(
                    &info_memo,
                    &effective_search_dirs,
                    &item.entry.filename,
                    &item.entry.digest,
                )
                && let Some(dir_path) = rlib_path.parent()
            {
                let companion = dir_path.join(&rmeta_pair.filename);
                if !info_memo.contains_key(&companion)
                    && companion.is_file()
                    && seen_second.insert(companion.clone())
                {
                    second_batch.push(companion);
                }
            }
        }

        batch_inspect_dep_paths(&mut info_memo, &second_batch, daemon).await;

        let mut next_frontier = Vec::new();
        for item in level_entries {
            if !parsed.is_linking {
                if let Some(ref pair) = item.preferred_rmeta
                    && let Some((rmeta_path, rmeta_info)) = find_matching_dep_in_dirs(
                        &info_memo,
                        &effective_search_dirs,
                        &pair.filename,
                        &pair.digest,
                    )
                {
                    if rmeta_info.is_stub {
                        targets.push(HydrateTarget {
                            path: lexical_normalize(&rmeta_path),
                            stub: stub_metadata_from_info(&rmeta_path, rmeta_info),
                        });
                    }
                    let next_digest = if dag_store.load(&pair.digest).ok().flatten().is_some() {
                        pair.digest.clone()
                    } else {
                        item.entry.digest.clone()
                    };
                    if visited_digests.insert(next_digest.clone()) {
                        next_frontier.push(next_digest);
                    }
                    continue;
                }

                let Some((matched_path, info)) = find_matching_dep_in_dirs(
                    &info_memo,
                    &effective_search_dirs,
                    &item.entry.filename,
                    &item.entry.digest,
                ) else {
                    closure_complete = false;
                    continue;
                };
                if info.is_stub {
                    targets.push(HydrateTarget {
                        path: lexical_normalize(&matched_path),
                        stub: stub_metadata_from_info(&matched_path, info),
                    });
                }
                if visited_digests.insert(item.entry.digest.clone()) {
                    next_frontier.push(item.entry.digest);
                }
            } else if let Some(rlib_pair) = item.rlib_pair {
                let Some((rlib_path, rlib_info)) = find_matching_dep_in_dirs(
                    &info_memo,
                    &effective_search_dirs,
                    &rlib_pair.filename,
                    &rlib_pair.digest,
                ) else {
                    closure_complete = false;
                    continue;
                };
                if rlib_info.is_stub {
                    targets.push(HydrateTarget {
                        path: lexical_normalize(&rlib_path),
                        stub: stub_metadata_from_info(&rlib_path, rlib_info),
                    });
                }
                if let Some(dir_path) = rlib_path.parent() {
                    let companion_path = dir_path.join(&item.entry.filename);
                    if let Some(Some(companion_info)) = info_memo.get(&companion_path)
                        && companion_info.digest == item.entry.digest
                        && companion_info.is_stub
                    {
                        targets.push(HydrateTarget {
                            path: lexical_normalize(&companion_path),
                            stub: stub_metadata_from_info(&companion_path, companion_info),
                        });
                    }
                }
                let next_digest = if dag_store.load(&rlib_pair.digest).ok().flatten().is_some() {
                    rlib_pair.digest
                } else {
                    item.entry.digest
                };
                if visited_digests.insert(next_digest.clone()) {
                    next_frontier.push(next_digest);
                }
            } else {
                let Some((matched_path, info)) = find_matching_dep_in_dirs(
                    &info_memo,
                    &effective_search_dirs,
                    &item.entry.filename,
                    &item.entry.digest,
                ) else {
                    closure_complete = false;
                    continue;
                };
                if info.is_stub {
                    targets.push(HydrateTarget {
                        path: lexical_normalize(&matched_path),
                        stub: stub_metadata_from_info(&matched_path, info),
                    });
                }
                if let Some(rmeta_pair) = item.preferred_rmeta
                    && let Some(dir_path) = matched_path.parent()
                {
                    let companion_path = dir_path.join(&rmeta_pair.filename);
                    if let Some(Some(companion_info)) = info_memo.get(&companion_path)
                        && companion_info.digest == rmeta_pair.digest
                        && companion_info.is_stub
                    {
                        targets.push(HydrateTarget {
                            path: lexical_normalize(&companion_path),
                            stub: stub_metadata_from_info(&companion_path, companion_info),
                        });
                    }
                }
                if visited_digests.insert(item.entry.digest.clone()) {
                    next_frontier.push(item.entry.digest);
                }
            }
        }

        frontier = next_frontier;
    }

    let used_search_dir_fallback = !closure_complete;
    if used_search_dir_fallback {
        let scanned = scan_dirs_for_stubs_non_recursive(&effective_search_dirs).await;
        targets.extend(scanned);
    }

    let mut seen_paths = HashSet::new();
    targets.retain(|t| seen_paths.insert(lexical_normalize(&t.path)));

    HydrationPlan {
        targets,
        used_search_dir_fallback,
    }
}

fn map_missing_digests_to_paths(
    missing_digests: &[String],
    targets: &[HydrateTarget],
) -> Vec<(String, PathBuf)> {
    let mut missing = Vec::new();
    for digest in missing_digests {
        let mut matched_any = false;
        for target in targets {
            if &target.stub.digest == digest {
                missing.push((digest.clone(), target.path.clone()));
                matched_any = true;
            }
        }
        if !matched_any {
            missing.push((digest.clone(), PathBuf::new()));
        }
    }
    missing
}

/// Returns `true` when an error returned by `DaemonClient` indicates the local daemon UDS
/// socket itself could not be reached or dropped mid-request (so a direct gRPC fallback may
/// still succeed). Returns `false` when the daemon responded with `DaemonResponse::Error`
/// (e.g. Coordinator unreachable or circuit breaker open) — in which case bypassing the daemon
/// to open a fresh direct gRPC connection would only multiply connect timeouts.
fn is_daemon_uds_unavailable_error(err: &anyhow::Error) -> bool {
    let msg = format!("{err:#}");
    if msg.contains("failed to connect to daemon socket")
        || msg.contains("unexpected EOF reading UDS frame")
        || msg.contains("truncated UDS frame length")
    {
        return true;
    }
    !msg.starts_with("daemon error:") && err.chain().any(|c| c.is::<std::io::Error>())
}

async fn hydrate_targets_with_daemon_or_direct(
    config: &Config,
    targets: &[HydrateTarget],
    daemon: Option<&DaemonClient>,
) -> anyhow::Result<LocalHydrationResult> {
    if targets.is_empty() {
        return Ok(LocalHydrationResult::Hydrated {
            hydrated_count: 0,
            hydrated_bytes: 0,
        });
    }

    let outcome = if let Some(dc) = daemon {
        match dc.hydrate_stubs(&config.client.coordinator_url, targets).await {
            Ok(outcome) => outcome,
            Err(err) if is_daemon_uds_unavailable_error(&err) => {
                tracing::debug!(
                    error = %err,
                    "daemon UDS unavailable for HydrateStubs; falling back to direct CAS hydration"
                );
                let transport =
                    crate::transport::CoordinatorClientTransport::from_client_config(
                        &config.client,
                    )?;
                DaemonClient::hydrate_stubs_direct_with_transport(
                    &config.client.coordinator_url,
                    targets,
                    &transport,
                )
                .await?
            }
            Err(err) => return Err(err),
        }
    } else {
        let transport =
            crate::transport::CoordinatorClientTransport::from_client_config(&config.client)?;
        DaemonClient::hydrate_stubs_direct_with_transport(
            &config.client.coordinator_url,
            targets,
            &transport,
        )
        .await?
    };

    match outcome {
        HydrateOutcome::Ok {
            hydrated_count,
            hydrated_bytes,
        } => Ok(LocalHydrationResult::Hydrated {
            hydrated_count,
            hydrated_bytes,
        }),
        HydrateOutcome::MissingBlobs { missing_digests } => Ok(LocalHydrationResult::MissingStubs {
            missing: map_missing_digests_to_paths(&missing_digests, targets),
        }),
    }
}

struct TaintedArtifact {
    path: PathBuf,
    info: DepFileInfo,
    tainted_digest: String,
}

struct TaintedCrateNode {
    emit_root: PathBuf,
    canonical_digest: String,
    canonical_is_rlib: bool,
    record: ShadowTaintRecord,
    tainted_paths: Vec<PathBuf>,
    alias_paths: Vec<(PathBuf, ArtifactKind)>,
    tainted_dep_keys: Vec<String>,
    walked_raw_args: bool,
}

fn atomic_copy_preserving_mtime(src: &Path, dest: &Path) -> anyhow::Result<()> {
    let orig_mtime = std::fs::metadata(dest).ok().and_then(|m| m.modified().ok());
    let dest_parent = dest
        .parent()
        .ok_or_else(|| anyhow::anyhow!("alias path {} has no parent", dest.display()))?;
    std::fs::create_dir_all(dest_parent)?;
    let mut src_file = std::fs::File::open(src)?;
    let mut tmp = NamedTempFile::new_in(dest_parent)?;
    std::io::copy(&mut src_file, &mut tmp)?;
    drop(src_file);
    tmp.as_file_mut().flush()?;
    #[cfg(unix)]
    tmp.as_file()
        .set_permissions(std::fs::Permissions::from_mode(0o644))?;
    if let Some(mt) = orig_mtime {
        tmp.as_file()
            .set_times(std::fs::FileTimes::new().set_modified(mt))?;
    }
    tmp.into_temp_path().persist(dest).map_err(|e| {
        anyhow::Error::new(e.error).context(format!(
            "failed to persist copied artifact to {}",
            dest.display()
        ))
    })?;
    Ok(())
}

fn enqueue_dag_digest_or_pair(
    dag_store: &DagStore,
    digest: &str,
    rmeta_pair: Option<&RmetaPair>,
    rlib_pair: Option<&RlibPair>,
    visited_digests: &mut HashSet<String>,
    frontier: &mut Vec<String>,
) -> bool {
    if dag_store.load(digest).ok().flatten().is_some() {
        if visited_digests.insert(digest.to_string()) {
            frontier.push(digest.to_string());
        }
        return true;
    }
    if let Some(pair) = rmeta_pair
        && dag_store.load(&pair.digest).ok().flatten().is_some()
    {
        if visited_digests.insert(pair.digest.clone()) {
            frontier.push(pair.digest.clone());
        }
        return true;
    }
    if let Some(pair) = rlib_pair
        && dag_store.load(&pair.digest).ok().flatten().is_some()
    {
        if visited_digests.insert(pair.digest.clone()) {
            frontier.push(pair.digest.clone());
        }
        return true;
    }
    false
}

struct DiscoveredTainted {
    exact: Vec<TaintedArtifact>,
    scanned: Vec<TaintedArtifact>,
}

async fn discover_tainted_deps_for_parsed(
    parsed: &ParsedLocalInputs,
    dag_store: &DagStore,
    daemon: Option<&DaemonClient>,
    info_memo: &mut HashMap<PathBuf, Option<DepFileInfo>>,
) -> DiscoveredTainted {
    let mut effective_search_dirs = Vec::new();
    for dir in &parsed.search_dirs {
        push_unique_dir(&mut effective_search_dirs, dir.clone());
    }
    for ext in &parsed.direct_externs {
        if let Some(parent) = ext.parent()
            && !parent.as_os_str().is_empty()
        {
            push_unique_dir(&mut effective_search_dirs, parent.to_path_buf());
        }
    }

    let mut closure_complete = !parsed.has_untracked_externs;
    let mut exact: Vec<TaintedArtifact> = Vec::new();
    let mut scanned: Vec<TaintedArtifact> = Vec::new();
    let mut seen_tainted_paths: HashSet<PathBuf> = HashSet::new();
    let mut visited_digests: HashSet<String> = HashSet::new();
    let mut frontier: Vec<String> = Vec::new();

    let mut record_if_tainted = |path: &Path, info: &DepFileInfo, is_scanned: bool| {
        if let Some(tainted_digest) = tainted_digest_for_info(dag_store, info, path) {
            let norm = lexical_normalize(path);
            if seen_tainted_paths.insert(norm.clone()) {
                let target = if is_scanned { &mut scanned } else { &mut exact };
                target.push(TaintedArtifact {
                    path: norm,
                    info: info.clone(),
                    tainted_digest,
                });
            }
        }
    };

    batch_inspect_dep_paths(info_memo, &parsed.direct_externs, daemon).await;

    let mut direct_companion_candidates: Vec<Option<(String, PathBuf)>> =
        vec![None; parsed.direct_externs.len()];
    let mut companion_batch = Vec::new();
    let mut seen_comp = HashSet::new();
    for (idx, ext_path) in parsed.direct_externs.iter().enumerate() {
        let kind = ArtifactKind::from_path(ext_path);
        if !matches!(kind, ArtifactKind::Rlib | ArtifactKind::Rmeta) {
            continue;
        }
        let Some(parent) = ext_path.parent() else {
            continue;
        };
        let Some(Some(orig_info)) = info_memo.get(ext_path) else {
            continue;
        };
        let pair_opt: Option<(String, String)> = match kind {
            ArtifactKind::Rlib => dag_store
                .load_rmeta_pair(&orig_info.digest)
                .ok()
                .flatten()
                .map(|p| (p.filename, p.digest)),
            ArtifactKind::Rmeta => dag_store
                .load_rlib_pair(&orig_info.digest)
                .ok()
                .flatten()
                .map(|p| (p.filename, p.digest)),
            _ => None,
        };
        if let Some((pair_filename, pair_digest)) = pair_opt {
            let companion_path = parent.join(&pair_filename);
            if !info_memo.contains_key(&companion_path) && seen_comp.insert(companion_path.clone())
            {
                companion_batch.push(companion_path.clone());
            }
            direct_companion_candidates[idx] = Some((pair_digest, companion_path));
        }
    }
    batch_inspect_dep_paths(info_memo, &companion_batch, daemon).await;

    for (idx, ext_path) in parsed.direct_externs.iter().enumerate() {
        let Some(Some(orig_info)) = info_memo.get(ext_path).cloned() else {
            closure_complete = false;
            continue;
        };
        record_if_tainted(ext_path, &orig_info, false);

        if let Some((pair_digest, companion_path)) = direct_companion_candidates[idx].take()
            && let Some(Some(companion_info)) = info_memo.get(&companion_path)
        {
            record_if_tainted(&companion_path, companion_info, false);
            if companion_info.digest != pair_digest {
                closure_complete = false;
            }
        }

        if !ArtifactKind::from_path(ext_path).is_host_dylib() {
            let rmeta_pair = dag_store.load_rmeta_pair(&orig_info.digest).ok().flatten();
            let rlib_pair = dag_store.load_rlib_pair(&orig_info.digest).ok().flatten();
            if !enqueue_dag_digest_or_pair(
                dag_store,
                &orig_info.digest,
                rmeta_pair.as_ref(),
                rlib_pair.as_ref(),
                &mut visited_digests,
                &mut frontier,
            ) {
                closure_complete = false;
            }
        }
    }

    let mut scanned_fallback_done = false;
    loop {
        while !frontier.is_empty() {
            struct LevelEntry {
                entry: DepEntry,
                rmeta_pair: Option<RmetaPair>,
                rlib_pair: Option<RlibPair>,
            }
            let mut level_entries = Vec::new();
            let mut first_batch = Vec::new();
            let mut seen_first = HashSet::new();

            for digest in frontier {
                let Ok(Some(entries)) = dag_store.load(&digest) else {
                    closure_complete = false;
                    continue;
                };
                for entry in entries {
                    if !is_valid_dep_filename(&entry.filename) {
                        closure_complete = false;
                        continue;
                    }
                    if entry.artifact_kind.is_host_dylib() {
                        continue;
                    }
                    let rmeta_pair = if entry.artifact_kind == ArtifactKind::Rlib {
                        dag_store.load_rmeta_pair(&entry.digest).ok().flatten()
                    } else {
                        None
                    };
                    let rlib_pair = if entry.artifact_kind == ArtifactKind::Rmeta {
                        dag_store.load_rlib_pair(&entry.digest).ok().flatten()
                    } else {
                        None
                    };

                    for dir in &effective_search_dirs {
                        for candidate_name in std::iter::once(entry.filename.as_str())
                            .chain(rmeta_pair.as_ref().map(|p| p.filename.as_str()))
                            .chain(rlib_pair.as_ref().map(|p| p.filename.as_str()))
                        {
                            let candidate = dir.join(candidate_name);
                            if !info_memo.contains_key(&candidate)
                                && candidate.is_file()
                                && seen_first.insert(candidate.clone())
                            {
                                first_batch.push(candidate);
                            }
                        }
                    }
                    level_entries.push(LevelEntry {
                        entry,
                        rmeta_pair,
                        rlib_pair,
                    });
                }
            }

            batch_inspect_dep_paths(info_memo, &first_batch, daemon).await;

            let mut next_frontier = Vec::new();
            for item in level_entries {
                let mut matched_any = false;
                if let Some((matched_path, info)) = find_matching_dep_in_dirs(
                    info_memo,
                    &effective_search_dirs,
                    &item.entry.filename,
                    &item.entry.digest,
                ) {
                    matched_any = true;
                    record_if_tainted(&matched_path, info, scanned_fallback_done);
                }
                for (pair_filename, pair_digest) in item
                    .rmeta_pair
                    .as_ref()
                    .map(|p| (p.filename.as_str(), p.digest.as_str()))
                    .into_iter()
                    .chain(
                        item.rlib_pair
                            .as_ref()
                            .map(|p| (p.filename.as_str(), p.digest.as_str())),
                    )
                {
                    if let Some((pair_path, pair_info)) = find_matching_dep_in_dirs(
                        info_memo,
                        &effective_search_dirs,
                        pair_filename,
                        pair_digest,
                    ) {
                        matched_any = true;
                        record_if_tainted(&pair_path, pair_info, scanned_fallback_done);
                    } else {
                        for dir in &effective_search_dirs {
                            let candidate = dir.join(pair_filename);
                            if let Some(Some(info)) = info_memo.get(&candidate) {
                                record_if_tainted(&candidate, info, scanned_fallback_done);
                                closure_complete = false;
                            }
                        }
                    }
                }

                if !matched_any {
                    closure_complete = false;
                    continue;
                }

                if !enqueue_dag_digest_or_pair(
                    dag_store,
                    &item.entry.digest,
                    item.rmeta_pair.as_ref(),
                    item.rlib_pair.as_ref(),
                    &mut visited_digests,
                    &mut next_frontier,
                ) {
                    closure_complete = false;
                }
            }
            frontier = next_frontier;
        }

        if !closure_complete && !scanned_fallback_done {
            scanned_fallback_done = true;
            let dirs_owned = effective_search_dirs.clone();
            let candidate_paths = tokio::task::spawn_blocking(move || {
                let mut found = Vec::new();
                for dir in dirs_owned {
                    let Ok(read_dir) = std::fs::read_dir(&dir) else {
                        continue;
                    };
                    let mut paths: Vec<PathBuf> = read_dir
                        .filter_map(Result::ok)
                        .map(|entry| entry.path())
                        .collect();
                    paths.sort();
                    for p in paths {
                        if p.is_file()
                            && matches!(
                                ArtifactKind::from_path(&p),
                                ArtifactKind::Rlib | ArtifactKind::Rmeta
                            )
                        {
                            found.push(p);
                        }
                    }
                }
                found
            })
            .await
            .unwrap_or_default();

            batch_inspect_dep_paths(info_memo, &candidate_paths, daemon).await;
            for p in candidate_paths {
                if let Some(Some(info)) = info_memo.get(&p).cloned()
                    && tainted_digest_for_info(dag_store, &info, &p).is_some()
                {
                    record_if_tainted(&p, &info, scanned_fallback_done);
                    let rmeta_pair = dag_store.load_rmeta_pair(&info.digest).ok().flatten();
                    let rlib_pair = dag_store.load_rlib_pair(&info.digest).ok().flatten();
                    enqueue_dag_digest_or_pair(
                        dag_store,
                        &info.digest,
                        rmeta_pair.as_ref(),
                        rlib_pair.as_ref(),
                        &mut visited_digests,
                        &mut frontier,
                    );
                }
            }
            if !frontier.is_empty() {
                continue;
            }
        }
        break;
    }

    DiscoveredTainted { exact, scanned }
}

async fn upsert_tainted_artifact(
    nodes: &mut BTreeMap<String, TaintedCrateNode>,
    tainted_path_set: &mut HashSet<PathBuf>,
    artifact: TaintedArtifact,
    dag_store: &DagStore,
    daemon: Option<&DaemonClient>,
    info_memo: &mut HashMap<PathBuf, Option<DepFileInfo>>,
) -> anyhow::Result<String> {
    let TaintedArtifact {
        path,
        info,
        tainted_digest,
    } = artifact;
    let Some(record) = dag_store.load_shadow_taint(&tainted_digest)? else {
        anyhow::bail!(
            "shadow-tainted artifact {} ({}) is missing its rebuild recipe; run cargo clean",
            path.display(),
            tainted_digest
        );
    };
    let emit_root = lexical_normalize(&record.emit_root);
    let crate_stem = canonical_crate_stem(&record, &path);
    let node_key = format!("{}/{}", emit_root.display(), crate_stem);
    let artifact_kind = ArtifactKind::from_path(&path);

    let node = nodes.entry(node_key.clone()).or_insert_with(|| TaintedCrateNode {
        emit_root: emit_root.clone(),
        canonical_digest: tainted_digest.clone(),
        canonical_is_rlib: artifact_kind == ArtifactKind::Rlib,
        record: record.clone(),
        tainted_paths: Vec::new(),
        alias_paths: Vec::new(),
        tainted_dep_keys: Vec::new(),
        walked_raw_args: false,
    });
    if artifact_kind == ArtifactKind::Rlib && !node.canonical_is_rlib {
        node.record = record;
        node.canonical_digest = tainted_digest;
        node.canonical_is_rlib = true;
        node.walked_raw_args = false;
    }

    let norm_path = lexical_normalize(&path);
    tainted_path_set.insert(norm_path.clone());
    if norm_path.parent() == Some(emit_root.as_path()) {
        if !node.tainted_paths.contains(&norm_path) {
            node.tainted_paths.push(norm_path);
        }
    } else if !node.alias_paths.iter().any(|(p, _)| p == &norm_path) {
        node.alias_paths.push((norm_path, artifact_kind));
    }

    let rlib_sibling = lexical_normalize(&emit_root.join(format!("{crate_stem}.rlib")));
    let rmeta_sibling = lexical_normalize(&emit_root.join(format!("{crate_stem}.rmeta")));
    let mut sibling_candidates = Vec::new();
    if rlib_sibling.is_file() {
        sibling_candidates.push(rlib_sibling.clone());
    }
    if rmeta_sibling.is_file() {
        sibling_candidates.push(rmeta_sibling);
    }
    if let Ok(Some(pair)) = dag_store.load_rlib_pair(&info.digest) {
        sibling_candidates.push(lexical_normalize(&emit_root.join(&pair.filename)));
    }
    if let Ok(Some(pair)) = dag_store.load_rmeta_pair(&info.digest) {
        sibling_candidates.push(lexical_normalize(&emit_root.join(&pair.filename)));
    }
    for sib in sibling_candidates {
        tainted_path_set.insert(sib.clone());
        if !node.tainted_paths.contains(&sib) {
            node.tainted_paths.push(sib);
        }
    }

    if !node.canonical_is_rlib && rlib_sibling.is_file() {
        batch_inspect_dep_paths(info_memo, std::slice::from_ref(&rlib_sibling), daemon).await;
        if let Some(Some(rlib_info)) = info_memo.get(&rlib_sibling).cloned()
            && let Some(rlib_td) = tainted_digest_for_info(dag_store, &rlib_info, &rlib_sibling)
            && let Some(rlib_record) = dag_store.load_shadow_taint(&rlib_td)?
        {
            node.record = rlib_record;
            node.canonical_digest = rlib_td;
            node.canonical_is_rlib = true;
            node.walked_raw_args = false;
        }
    }

    Ok(node_key)
}

fn topological_sort_tainted_nodes(
    nodes: &BTreeMap<String, TaintedCrateNode>,
) -> anyhow::Result<Vec<String>> {
    let mut in_degree: HashMap<String, usize> = HashMap::with_capacity(nodes.len());
    let mut dependents: HashMap<String, Vec<String>> = HashMap::with_capacity(nodes.len());
    let mut ready: BTreeSet<String> = BTreeSet::new();

    for (key, node) in nodes {
        in_degree.insert(key.clone(), node.tainted_dep_keys.len());
        if node.tainted_dep_keys.is_empty() {
            ready.insert(key.clone());
        }
        for dep in &node.tainted_dep_keys {
            dependents.entry(dep.clone()).or_default().push(key.clone());
        }
    }

    let mut order = Vec::with_capacity(nodes.len());
    while let Some(key) = ready.pop_first() {
        order.push(key.clone());
        if let Some(users) = dependents.get(&key) {
            for user in users {
                if let Some(deg) = in_degree.get_mut(user) {
                    *deg -= 1;
                    if *deg == 0 {
                        ready.insert(user.clone());
                    }
                }
            }
        }
    }

    if order.len() != nodes.len() {
        let remaining: Vec<String> = in_degree
            .into_iter()
            .filter_map(|(k, d)| (d > 0).then_some(k))
            .collect();
        anyhow::bail!(
            "cycle detected in shadow-tainted crate dependency graph: {}",
            remaining.join(", ")
        );
    }

    Ok(order)
}

async fn discover_tainted_closure_nodes(
    parsed: &ParsedLocalInputs,
    dag_store: &DagStore,
    daemon: Option<&DaemonClient>,
) -> anyhow::Result<(BTreeMap<String, TaintedCrateNode>, HashSet<PathBuf>)> {
    let mut info_memo: HashMap<PathBuf, Option<DepFileInfo>> = HashMap::new();
    let initial_tainted =
        discover_tainted_deps_for_parsed(parsed, dag_store, daemon, &mut info_memo).await;
    if initial_tainted.exact.is_empty() && initial_tainted.scanned.is_empty() {
        return Ok((BTreeMap::new(), HashSet::new()));
    }

    let mut nodes: BTreeMap<String, TaintedCrateNode> = BTreeMap::new();
    let mut tainted_path_set: HashSet<PathBuf> = HashSet::new();
    for artifact in initial_tainted
        .exact
        .into_iter()
        .chain(initial_tainted.scanned)
    {
        upsert_tainted_artifact(
            &mut nodes,
            &mut tainted_path_set,
            artifact,
            dag_store,
            daemon,
            &mut info_memo,
        )
        .await?;
    }

    while let Some(pending_key) = nodes
        .iter()
        .find(|(_, n)| !n.walked_raw_args)
        .map(|(k, _)| k.clone())
    {
        let (raw_args, cwd, rustc_path) = {
            let node = nodes.get_mut(&pending_key).expect("pending key exists");
            node.walked_raw_args = true;
            (
                node.record.raw_args.clone(),
                node.record.cwd.clone(),
                node.record.rustc_path.clone(),
            )
        };
        let node_kind = local_invocation_kind_for_rustc_path(&rustc_path);
        let dep_parsed = parse_local_invocation_inputs(node_kind, &raw_args, &cwd);
        let upstream_tainted =
            discover_tainted_deps_for_parsed(&dep_parsed, dag_store, daemon, &mut info_memo).await;
        for artifact in upstream_tainted.exact {
            let dep_key = upsert_tainted_artifact(
                &mut nodes,
                &mut tainted_path_set,
                artifact,
                dag_store,
                daemon,
                &mut info_memo,
            )
            .await?;
            if dep_key != pending_key
                && let Some(node) = nodes.get_mut(&pending_key)
                && !node.tainted_dep_keys.contains(&dep_key)
            {
                node.tainted_dep_keys.push(dep_key);
            }
        }
        for artifact in upstream_tainted.scanned {
            upsert_tainted_artifact(
                &mut nodes,
                &mut tainted_path_set,
                artifact,
                dag_store,
                daemon,
                &mut info_memo,
            )
            .await?;
        }
    }

    Ok((nodes, tainted_path_set))
}

async fn hydrate_step_c_non_tainted_deps(
    config: &Config,
    nodes: &BTreeMap<String, TaintedCrateNode>,
    tainted_path_set: &HashSet<PathBuf>,
    dag_store: &DagStore,
    daemon: Option<&DaemonClient>,
) -> anyhow::Result<LocalHydrationResult> {
    let mut non_tainted_targets: Vec<HydrateTarget> = Vec::new();
    let mut seen_target_paths: HashSet<PathBuf> = HashSet::new();
    for node in nodes.values() {
        let node_kind = local_invocation_kind_for_rustc_path(&node.record.rustc_path);
        let dep_parsed =
            parse_local_invocation_inputs(node_kind, &node.record.raw_args, &node.record.cwd);
        let plan = plan_local_hydration(&dep_parsed, dag_store, daemon).await;
        for target in plan.targets {
            let norm = lexical_normalize(&target.path);
            if !tainted_path_set.contains(&norm)
                && !is_stub_shadow_tainted(dag_store, &target.stub.digest, &target.path)
                && seen_target_paths.insert(norm)
            {
                non_tainted_targets.push(target);
            }
        }
    }
    hydrate_targets_with_daemon_or_direct(config, &non_tainted_targets, daemon).await
}

async fn rebuild_shadow_tainted_closure_for_parsed(
    config: &Config,
    parsed: &ParsedLocalInputs,
    dag_store: &DagStore,
    daemon: Option<&DaemonClient>,
) -> anyhow::Result<ShadowTaintRebuildOutcome> {
    let (nodes, tainted_path_set) =
        discover_tainted_closure_nodes(parsed, dag_store, daemon).await?;
    if nodes.is_empty() {
        return Ok(ShadowTaintRebuildOutcome::Completed {
            hydrated_count: 0,
            hydrated_bytes: 0,
            rebuilt_count: 0,
        });
    }

    let topo_order = topological_sort_tainted_nodes(&nodes)?;

    // Step C: Hydrate ONLY non-tainted stubs required by tainted crates' raw_args.
    let (step_c_hydrated_count, step_c_hydrated_bytes) =
        match hydrate_step_c_non_tainted_deps(config, &nodes, &tainted_path_set, dag_store, daemon)
            .await?
        {
            LocalHydrationResult::Hydrated {
                hydrated_count,
                hydrated_bytes,
            } => (hydrated_count, hydrated_bytes),
            LocalHydrationResult::MissingStubs { missing } => {
                return Ok(ShadowTaintRebuildOutcome::MissingStubs { missing });
            }
        };

    // Step D: Locked bottom-up local rustc rebuild with 0o644 + mtime preservation.
    let permit = match daemon {
        Some(dc) => dc.acquire_local_permit().await.ok(),
        None => None,
    };
    let mut any_signal_killed = false;
    let rebuild_res: anyhow::Result<usize> = async {
        let mut rebuilt_count = 0usize;
        for key in &topo_order {
            let node = &nodes[key];
            let path_fallback = node
                .tainted_paths
                .first()
                .map(PathBuf::as_path)
                .or_else(|| node.alias_paths.first().map(|(p, _)| p.as_path()))
                .unwrap_or_else(|| Path::new(""));
            let lock_key = shadow_taint_lock_key(&node.record, path_fallback);
            let lock_path = dag_store.shadow_taint_lock_path(&lock_key)?;
            let _lock = tokio::task::spawn_blocking(move || ShadowFileLock::acquire(&lock_path))
                .await
                .map_err(|e| anyhow::anyhow!("shadow taint lock task panicked: {e}"))??;

            let mut any_existing_in_emit_root = false;
            let mut any_tainted_in_emit_root = false;
            let mut old_digests: HashMap<PathBuf, String> = HashMap::new();
            for p in &node.tainted_paths {
                if let Ok(info) = inspect_dep_file_uncached(p) {
                    any_existing_in_emit_root = true;
                    if tainted_digest_for_info(dag_store, &info, p).is_some() {
                        any_tainted_in_emit_root = true;
                    }
                    old_digests.insert(p.clone(), info.digest);
                }
            }
            if any_existing_in_emit_root && !any_tainted_in_emit_root {
                for (alias_path, alias_kind) in &node.alias_paths {
                    if let Ok(alias_info) = inspect_dep_file_uncached(alias_path)
                        && tainted_digest_for_info(dag_store, &alias_info, alias_path).is_some()
                        && let Some(clean_src) = node.tainted_paths.iter().find(|p| {
                            ArtifactKind::from_path(p) == *alias_kind && p.is_file()
                        })
                    {
                        atomic_copy_preserving_mtime(clean_src, alias_path)?;
                    }
                }
                drop(_lock);
                continue;
            }

            std::fs::create_dir_all(&node.emit_root)?;
            let staging_dir = tempfile::TempDir::new_in(&node.emit_root)?;
            let rewritten = crate::client::wrap::rewrite_args_for_staging_out_dir(
                &node.record.raw_args,
                &node.record.cwd,
                staging_dir.path(),
            )
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "cannot rewrite --out-dir for shadow-tainted crate {}",
                    node.record.crate_name
                )
            })?;
            let staged_args = strip_json_and_error_format_flags(&rewritten);

            let env_map: HashMap<String, String> =
                node.record.client_env.iter().cloned().collect();
            let program = crate::client::wrap::resolve_local_program(
                &node.record.rustc_path,
                &node.record.cwd,
                &env_map,
                false,
            );
            let mut cmd = tokio::process::Command::new(&program);
            let _driver_args_guard = crate::client::wrap_common::apply_local_driver_args(
                &mut cmd,
                &program,
                &staged_args,
            )?;
            cmd.current_dir(&node.record.cwd)
                .env_clear()
                .envs(&env_map)
                .env_remove("SHARDC_AUTH_TOKEN")
                .env_remove("RUSTC_WRAPPER")
                .env_remove("RUSTC_WORKSPACE_WRAPPER")
                .env_remove("MAKEFLAGS")
                .env_remove("CARGO_MAKEFLAGS")
                .env_remove("MFLAGS")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true);
            if let Some(ref p) = permit
                && !p.fifo_path().as_os_str().is_empty()
            {
                cmd.env(
                    "CARGO_MAKEFLAGS",
                    format!("--jobserver-auth=fifo:{}", p.fifo_path().display()),
                );
            }

            let output = cmd.output().await.with_context(|| {
                format!(
                    "failed to spawn local rustc {} for shadow-tainted crate {}",
                    program.display(),
                    node.record.crate_name
                )
            })?;
            if crate::platform::exit_status_signal_killed(&output.status) {
                any_signal_killed = true;
            }
            if !output.status.success() {
                let stderr_str = String::from_utf8_lossy(&output.stderr);
                let snippet: String = stderr_str.trim().chars().take(1024).collect();
                anyhow::bail!(
                    "local rebuild of shadow-tainted crate {} failed (status {}): {}",
                    node.record.crate_name,
                    output.status,
                    snippet
                );
            }

            let mut staged_files: Vec<(String, PathBuf)> = Vec::new();
            for entry in std::fs::read_dir(staging_dir.path())? {
                let entry = entry?;
                if !entry.file_type()?.is_file() {
                    continue;
                }
                let staged_path = entry.path();
                if !matches!(
                    ArtifactKind::from_path(&staged_path),
                    ArtifactKind::Rlib | ArtifactKind::Rmeta
                ) {
                    continue;
                }
                if let Some(fname) = entry.file_name().to_str() {
                    staged_files.push((fname.to_string(), staged_path));
                }
            }
            staged_files.sort_by(|a, b| a.0.cmp(&b.0));
            anyhow::ensure!(
                !staged_files.is_empty(),
                "local rebuild of shadow-tainted crate {} produced zero .rlib/.rmeta outputs",
                node.record.crate_name
            );

            let mut emitted: Vec<(String, PathBuf, String, ArtifactKind)> =
                Vec::with_capacity(staged_files.len());
            for (fname, staged_path) in staged_files {
                let dest = lexical_normalize(&node.emit_root.join(&fname));
                let artifact_kind = ArtifactKind::from_path(&dest);
                let orig_mtime = std::fs::metadata(&dest).ok().and_then(|m| m.modified().ok());
                let new_digest = DagStore::hash_file(&staged_path)?;
                #[cfg(unix)]
                std::fs::set_permissions(&staged_path, std::fs::Permissions::from_mode(0o644))?;
                if let Some(mt) = orig_mtime {
                    std::fs::OpenOptions::new()
                        .write(true)
                        .open(&staged_path)?
                        .set_times(std::fs::FileTimes::new().set_modified(mt))?;
                }
                std::fs::rename(&staged_path, &dest)?;
                for (alias_path, alias_kind) in &node.alias_paths {
                    if *alias_kind == artifact_kind {
                        atomic_copy_preserving_mtime(&dest, alias_path)?;
                    }
                }
                emitted.push((fname, dest, new_digest, artifact_kind));
            }

            let node_kind = local_invocation_kind_for_rustc_path(&node.record.rustc_path);
            let dep_parsed = parse_local_invocation_inputs(
                node_kind,
                &node.record.raw_args,
                &node.record.cwd,
            );
            let mut updated_dep_entries: Vec<DepEntry> = Vec::new();
            let mut seen_entries: HashSet<(String, String)> = HashSet::new();
            let mut filename_to_digest: HashMap<String, String> = HashMap::new();
            for ext_path in &dep_parsed.direct_externs {
                let Some(filename) = ext_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(ToOwned::to_owned)
                else {
                    continue;
                };
                let Ok(ext_info) = inspect_dep_file_uncached(ext_path) else {
                    continue;
                };
                let ext_kind = ArtifactKind::from_path(ext_path);
                if seen_entries.insert((filename.clone(), ext_info.digest.clone())) {
                    filename_to_digest.insert(filename.clone(), ext_info.digest.clone());
                    updated_dep_entries.push(DepEntry {
                        filename,
                        digest: ext_info.digest,
                        artifact_kind: ext_kind,
                    });
                }
            }

            for (_fname, dest, new_digest, _artifact_kind) in &emitted {
                let old_digest = old_digests
                    .get(dest)
                    .map(String::as_str)
                    .unwrap_or(&node.canonical_digest);
                dag_store.record(new_digest, &updated_dep_entries)?;
                if let Ok(Some(libs)) = dag_store.load_native_libs(old_digest) {
                    let _ = dag_store.record_native_libs(new_digest, &libs);
                }
                if let Ok(Some(mut recipe)) = dag_store.load_build_recipe(old_digest) {
                    for ext in &mut recipe.direct_externs {
                        if let Some(d) = filename_to_digest.get(&ext.filename) {
                            ext.digest = d.clone();
                        }
                    }
                    let _ = dag_store.record_build_recipe(new_digest, &recipe);
                }
            }
            if let (
                Some((rlib_fname, _, rlib_digest, _)),
                Some((rmeta_fname, _, rmeta_digest, _)),
            ) = (
                emitted.iter().find(|(_, _, _, k)| *k == ArtifactKind::Rlib),
                emitted.iter().find(|(_, _, _, k)| *k == ArtifactKind::Rmeta),
            ) {
                let _ = dag_store.record_bidirectional_pair(
                    rlib_fname,
                    rlib_digest,
                    rmeta_fname,
                    rmeta_digest,
                );
            }

            rebuilt_count += 1;
            drop(_lock);
            drop(staging_dir);
        }
        Ok(rebuilt_count)
    }
    .await;

    if let Some(p) = permit {
        p.release(any_signal_killed).await;
    }

    let rebuilt_count = rebuild_res?;
    Ok(ShadowTaintRebuildOutcome::Completed {
        hydrated_count: step_c_hydrated_count,
        hydrated_bytes: step_c_hydrated_bytes,
        rebuilt_count,
    })
}

/// Unconditional pre-local hydration entry point for `rustc`, `clippy-driver`, Milestone 5b,
/// and `rustdoc`. Plans required stubs; if `plan.targets` is non-empty, downloads & hydrates
/// atomically via `daemon.hydrate_stubs` (falling back to `hydrate_stubs_direct` if daemon is
/// absent or UDS fails). Returns `LocalHydrationResult::MissingStubs` if Coordinator reports
/// any stub digest `NOT_FOUND` (callers MUST exit non-zero and NEVER spawn `rustc`/`rustdoc`).
pub async fn hydrate_for_local_invocation(
    config: &Config,
    kind: LocalInvocationKind,
    args: &[String],
    cwd: &Path,
    dag_store: &DagStore,
    daemon: Option<&DaemonClient>,
) -> anyhow::Result<LocalHydrationResult> {
    let parsed = parse_local_invocation_inputs(kind, args, cwd);
    let (pre_count, pre_bytes) = match rebuild_shadow_tainted_closure_for_parsed(
        config,
        &parsed,
        dag_store,
        daemon,
    )
    .await?
    {
        ShadowTaintRebuildOutcome::MissingStubs { missing } => {
            return Ok(LocalHydrationResult::MissingStubs { missing });
        }
        ShadowTaintRebuildOutcome::Completed {
            hydrated_count,
            hydrated_bytes,
            ..
        } => (hydrated_count, hydrated_bytes),
    };
    let plan = plan_local_hydration(&parsed, dag_store, daemon).await;
    match hydrate_targets_with_daemon_or_direct(config, &plan.targets, daemon).await? {
        LocalHydrationResult::Hydrated {
            hydrated_count,
            hydrated_bytes,
        } => Ok(LocalHydrationResult::Hydrated {
            hydrated_count: pre_count + hydrated_count,
            hydrated_bytes: pre_bytes + hydrated_bytes,
        }),
        LocalHydrationResult::MissingStubs { missing } => {
            Ok(LocalHydrationResult::MissingStubs { missing })
        }
    }
}

fn compact_args_if_oversized(
    kind: LocalInvocationKind,
    rewritten_args: Vec<String>,
    scratch_dir: &Path,
    rsp_filename: &str,
) -> anyhow::Result<Vec<String>> {
    #[cfg(windows)]
    const MAX_INLINE_ARG_BYTES: usize = 16 * 1024;
    #[cfg(not(windows))]
    const MAX_INLINE_ARG_BYTES: usize = 64 * 1024;
    let start_idx = invocation_parse_start_idx(kind, &rewritten_args);
    let tail = &rewritten_args[start_idx..];
    let total_bytes: usize = tail.iter().map(|s| s.len() + 3).sum();
    if total_bytes <= MAX_INLINE_ARG_BYTES {
        return Ok(rewritten_args);
    }

    if kind != LocalInvocationKind::ClippyDriver
        && !tail
            .iter()
            .any(|s| s.is_empty() || s.starts_with('@') || s.contains('\n') || s.contains('\r'))
    {
        let rsp_path = scratch_dir.join(rsp_filename);
        let raw_bytes: usize = tail.iter().map(|s| s.len() + 1).sum();
        let mut contents = String::with_capacity(raw_bytes);
        for arg in tail {
            contents.push_str(arg);
            contents.push('\n');
        }
        std::fs::write(&rsp_path, contents)?;
        let mut compacted = Vec::with_capacity(start_idx + 1);
        compacted.extend(rewritten_args[..start_idx].iter().cloned());
        compacted.push(format!("@{}", rsp_path.display()));
        return Ok(compacted);
    }

    // Chunked compaction: preserves `clippy-driver` raw-argv control flags (which
    // `clippy-driver` inspects before `rustc_driver` expands `@rsp`), plus any
    // nested `@rsp`, empty, or multiline arguments inline in exact order.
    let is_clippy = kind == LocalInvocationKind::ClippyDriver;
    let mut compacted = Vec::with_capacity(start_idx + 8);
    compacted.extend(rewritten_args[..start_idx].iter().cloned());
    let mut chunk: Vec<&str> = Vec::new();
    let mut chunk_idx: usize = 0;

    let flush_chunk = |chunk: &mut Vec<&str>,
                       compacted: &mut Vec<String>,
                       chunk_idx: &mut usize|
     -> anyhow::Result<()> {
        if chunk.is_empty() {
            return Ok(());
        }
        let chunk_est: usize = chunk.iter().map(|s| s.len() + 3).sum();
        if chunk_est <= 256 {
            for item in chunk.drain(..) {
                compacted.push(item.to_string());
            }
            return Ok(());
        }
        let fname = if *chunk_idx == 0 {
            rsp_filename.to_string()
        } else {
            format!("{}.{rsp_filename}", *chunk_idx)
        };
        *chunk_idx += 1;
        let rsp_path = scratch_dir.join(fname);
        let raw_bytes: usize = chunk.iter().map(|s| s.len() + 1).sum();
        let mut contents = String::with_capacity(raw_bytes);
        for item in chunk.drain(..) {
            contents.push_str(item);
            contents.push('\n');
        }
        std::fs::write(&rsp_path, contents)?;
        compacted.push(format!("@{}", rsp_path.display()));
        Ok(())
    };

    let mut i = start_idx;
    while i < rewritten_args.len() {
        let arg = rewritten_args[i].as_str();
        if is_clippy {
            let arity = crate::client::wrap_common::clippy_driver_inline_flag_arity(arg);
            if arity > 0 {
                flush_chunk(&mut chunk, &mut compacted, &mut chunk_idx)?;
                let take = arity.min(rewritten_args.len() - i);
                compacted.extend(rewritten_args[i..i + take].iter().cloned());
                i += take;
                continue;
            }
        }
        if arg.is_empty() || arg.starts_with('@') || arg.contains('\n') || arg.contains('\r') {
            flush_chunk(&mut chunk, &mut compacted, &mut chunk_idx)?;
            compacted.push(rewritten_args[i].clone());
            i += 1;
            continue;
        }
        chunk.push(arg);
        i += 1;
    }
    flush_chunk(&mut chunk, &mut compacted, &mut chunk_idx)?;
    Ok(compacted)
}

fn rewrite_extern_value(
    val: &str,
    cwd: &Path,
    overlay_dir_map: &HashMap<PathBuf, PathBuf>,
) -> Option<String> {
    let (prefix, path_part) = val.split_once('=')?;
    if path_part.is_empty() {
        return None;
    }
    let norm = lexical_normalize(&cwd.join(path_part));
    let parent = norm.parent()?;
    let fname = norm.file_name()?;
    let overlay_dir = resolve_overlay_dir_in_map(overlay_dir_map, parent)?;
    let rewritten_path = overlay_dir.join(fname);
    Some(format!("{prefix}={}", rewritten_path.display()))
}

fn rewrite_search_dir_value(
    val: &str,
    cwd: &Path,
    overlay_dir_map: &HashMap<PathBuf, PathBuf>,
) -> Option<String> {
    if val.starts_with("framework=") {
        return None;
    }
    let (kind_prefix, dir_part) = if let Some(d) = val.strip_prefix("dependency=") {
        ("dependency=", d)
    } else if let Some(d) = val.strip_prefix("all=") {
        ("all=", d)
    } else if let Some(d) = val.strip_prefix("crate=") {
        ("crate=", d)
    } else if let Some(d) = val.strip_prefix("native=") {
        ("native=", d)
    } else {
        ("", val)
    };
    if dir_part.is_empty() {
        return None;
    }
    let norm = lexical_normalize(&cwd.join(dir_part));
    let overlay_dir = resolve_overlay_dir_in_map(overlay_dir_map, &norm)?;
    Some(format!("{kind_prefix}{}", overlay_dir.display()))
}

fn rewrite_invocation_args_for_overlay(
    kind: LocalInvocationKind,
    args: &[String],
    cwd: &Path,
    overlay_dir_map: &HashMap<PathBuf, PathBuf>,
    scratch_dir: &Path,
    rsp_filename: &str,
) -> anyhow::Result<Vec<String>> {
    let expanded = expand_response_files(args, cwd)
        .map_err(|reason| anyhow::anyhow!("failed to expand response files for overlay: {reason}"))?;
    let start_idx = invocation_parse_start_idx(kind, &expanded);
    let mut rewritten = Vec::with_capacity(expanded.len());
    rewritten.extend(expanded[..start_idx].iter().cloned());

    let mut i = start_idx;
    while i < expanded.len() {
        let arg = &expanded[i];
        if arg == "--" {
            rewritten.extend(expanded[i..].iter().cloned());
            break;
        }

        // 1. `--extern <val>` / `--extern=<val>`
        if arg == "--extern" {
            rewritten.push(arg.clone());
            if let Some(val) = expanded.get(i + 1) {
                rewritten.push(
                    rewrite_extern_value(val, cwd, overlay_dir_map).unwrap_or_else(|| val.clone()),
                );
                i += 2;
                continue;
            }
            break;
        }
        if let Some(val) = arg.strip_prefix("--extern=") {
            if let Some(new_val) = rewrite_extern_value(val, cwd, overlay_dir_map) {
                rewritten.push(format!("--extern={new_val}"));
            } else {
                rewritten.push(arg.clone());
            }
            i += 1;
            continue;
        }

        // 2. `-L <val>` / `-L<val>` and (when Rustdoc) `--library-path <val>` / `--library-path=<val>`
        if arg == "-L" {
            rewritten.push(arg.clone());
            if let Some(val) = expanded.get(i + 1) {
                rewritten.push(
                    rewrite_search_dir_value(val, cwd, overlay_dir_map)
                        .unwrap_or_else(|| val.clone()),
                );
                i += 2;
                continue;
            }
            break;
        }
        if let Some(val) = arg.strip_prefix("-L") {
            if let Some(new_val) = rewrite_search_dir_value(val, cwd, overlay_dir_map) {
                rewritten.push(format!("-L{new_val}"));
            } else {
                rewritten.push(arg.clone());
            }
            i += 1;
            continue;
        }
        if kind == LocalInvocationKind::Rustdoc {
            if arg == "--library-path" {
                rewritten.push(arg.clone());
                if let Some(val) = expanded.get(i + 1) {
                    rewritten.push(
                        rewrite_search_dir_value(val, cwd, overlay_dir_map)
                            .unwrap_or_else(|| val.clone()),
                    );
                    i += 2;
                    continue;
                }
                break;
            }
            if let Some(val) = arg.strip_prefix("--library-path=") {
                if let Some(new_val) = rewrite_search_dir_value(val, cwd, overlay_dir_map) {
                    rewritten.push(format!("--library-path={new_val}"));
                } else {
                    rewritten.push(arg.clone());
                }
                i += 1;
                continue;
            }
        }

        // 3. Fallback known two-arg flags (only after checks 1 & 2)
        if is_two_arg_local_flag(arg)
            || matches!(
                arg.as_str(),
                "--crate-type" | "--emit" | "-C" | "--codegen"
            )
        {
            rewritten.push(arg.clone());
            if let Some(val) = expanded.get(i + 1) {
                rewritten.push(val.clone());
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }

        rewritten.push(arg.clone());
        i += 1;
    }

    compact_args_if_oversized(kind, rewritten, scratch_dir, rsp_filename)
}

#[allow(clippy::too_many_arguments)]
async fn rebuild_shadow_tainted_closure_isolated(
    config: &Config,
    kind: LocalInvocationKind,
    args: &[String],
    cwd: &Path,
    parsed: &ParsedLocalInputs,
    dag_store: &DagStore,
    daemon: Option<&DaemonClient>,
) -> anyhow::Result<OverlayRebuildOutcome> {
    let (nodes, tainted_path_set) =
        discover_tainted_closure_nodes(parsed, dag_store, daemon).await?;
    if nodes.is_empty() {
        return Ok(OverlayRebuildOutcome::NoTaintedDeps);
    }

    let topo_order = topological_sort_tainted_nodes(&nodes)?;

    let (step_c_hydrated_count, step_c_hydrated_bytes) =
        match hydrate_step_c_non_tainted_deps(config, &nodes, &tainted_path_set, dag_store, daemon)
            .await?
        {
            LocalHydrationResult::Hydrated {
                hydrated_count,
                hydrated_bytes,
            } => (hydrated_count, hydrated_bytes),
            LocalHydrationResult::MissingStubs { missing } => {
                return Ok(OverlayRebuildOutcome::MissingStubs { missing });
            }
        };

    let mut excluded_tainted_paths: HashSet<PathBuf> = HashSet::new();
    let mut record_excluded = |p: &Path| {
        let norm = lexical_normalize(p);
        if let (Some(parent), Some(fname)) = (norm.parent(), norm.file_name())
            && let Ok(canon_parent) = std::fs::canonicalize(parent)
            && canon_parent != parent
        {
            excluded_tainted_paths.insert(canon_parent.join(fname));
        }
        excluded_tainted_paths.insert(norm);
    };

    let mut dir_spellings: BTreeMap<PathBuf, Vec<PathBuf>> = BTreeMap::new();
    let mut add_replaced_dir = |raw_dir: &Path| {
        if raw_dir.as_os_str().is_empty() {
            return;
        }
        let norm = lexical_normalize(raw_dir);
        let canon = std::fs::canonicalize(&norm).unwrap_or_else(|_| norm.clone());
        let spellings = dir_spellings.entry(canon).or_default();
        if !spellings.contains(&norm) {
            spellings.push(norm);
        }
    };

    for node in nodes.values() {
        add_replaced_dir(&node.emit_root);
        for p in &node.tainted_paths {
            record_excluded(p);
            if let Some(parent) = p.parent() {
                add_replaced_dir(parent);
            }
        }
        for (ap, _) in &node.alias_paths {
            record_excluded(ap);
            if let Some(parent) = ap.parent() {
                add_replaced_dir(parent);
            }
        }
    }

    let overlays_base_dir = if let Some(dc) = daemon {
        dc.get_info(Duration::from_secs(2))
            .await
            .ok()
            .map(|i| i.overlays_dir)
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| config.client_overlays_direct_dir())
    } else {
        config.client_overlays_direct_dir()
    };
    std::fs::create_dir_all(&overlays_base_dir)?;
    let scratch_dir = tempfile::Builder::new()
        .prefix(&format!(".shardc-overlay-{}-", std::process::id()))
        .tempdir_in(&overlays_base_dir)?;
    let mut overlay_dir_map: HashMap<PathBuf, PathBuf> = HashMap::new();
    let mut dep_info_rewrite_pairs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();

    for (idx, (canon_dir, original_spellings)) in dir_spellings.into_iter().enumerate() {
        let overlay_dir = scratch_dir.path().join(format!("overlay_{idx}"));
        std::fs::create_dir_all(&overlay_dir)?;
        let preferred_orig = original_spellings
            .first()
            .cloned()
            .unwrap_or_else(|| canon_dir.clone());
        record_dep_info_pair(&mut dep_info_rewrite_pairs, &overlay_dir, &preferred_orig);
        for spelling in original_spellings {
            overlay_dir_map.insert(spelling, overlay_dir.clone());
        }
        overlay_dir_map.insert(canon_dir.clone(), overlay_dir.clone());

        symlink_non_stub_entries(&canon_dir, &overlay_dir, &excluded_tainted_paths)?;
    }
    sort_and_dedup_dep_info_pairs(&mut dep_info_rewrite_pairs);

    let permit = match daemon {
        Some(dc) => dc.acquire_local_permit().await.ok(),
        None => None,
    };
    let mut any_signal_killed = false;
    let rebuild_res: anyhow::Result<()> = async {
        for (k, key) in topo_order.iter().enumerate() {
            let node = &nodes[key];
            let node_kind = local_invocation_kind_for_rustc_path(&node.record.rustc_path);
            let stage_dir = scratch_dir.path().join(format!("stage_{k}"));
            std::fs::create_dir_all(&stage_dir)?;

            let expanded = expand_response_files(&node.record.raw_args, &node.record.cwd)
                .map_err(|reason| {
                    anyhow::anyhow!(
                        "cannot expand response files for shadow-tainted crate {}: {reason}",
                        node.record.crate_name
                    )
                })?;
            let (shifted_head, tail) = if node_kind == LocalInvocationKind::ClippyDriver
                && invocation_parse_start_idx(node_kind, &expanded) == 1
            {
                (Some(expanded[0].clone()), &expanded[1..])
            } else {
                (None, expanded.as_slice())
            };

            let rewritten = crate::client::wrap::rewrite_args_for_staging_out_dir(
                tail,
                &node.record.cwd,
                &stage_dir,
            )
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "cannot rewrite --out-dir for shadow-tainted crate {}",
                    node.record.crate_name
                )
            })?;
            let mut staged_args = strip_json_and_error_format_flags(&rewritten);
            if let Some(head) = shifted_head {
                staged_args.insert(0, head);
            }
            let final_args = rewrite_invocation_args_for_overlay(
                node_kind,
                &staged_args,
                &node.record.cwd,
                &overlay_dir_map,
                scratch_dir.path(),
                &format!("node_{k}_args.rsp"),
            )?;

            let env_map: HashMap<String, String> =
                node.record.client_env.iter().cloned().collect();
            let program = crate::client::wrap::resolve_local_program(
                &node.record.rustc_path,
                &node.record.cwd,
                &env_map,
                false,
            );
            let mut cmd = tokio::process::Command::new(&program);
            let _driver_args_guard = crate::client::wrap_common::apply_local_driver_args(
                &mut cmd,
                &program,
                &final_args,
            )?;
            cmd.current_dir(&node.record.cwd)
                .env_clear()
                .envs(&env_map)
                .env_remove("SHARDC_AUTH_TOKEN")
                .env_remove("RUSTC_WRAPPER")
                .env_remove("RUSTC_WORKSPACE_WRAPPER")
                .env_remove("MAKEFLAGS")
                .env_remove("CARGO_MAKEFLAGS")
                .env_remove("MFLAGS")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true);
            if let Some(ref p) = permit
                && !p.fifo_path().as_os_str().is_empty()
            {
                cmd.env(
                    "CARGO_MAKEFLAGS",
                    format!("--jobserver-auth=fifo:{}", p.fifo_path().display()),
                );
            }

            let output = cmd.output().await.with_context(|| {
                format!(
                    "failed to spawn local rustc {} for shadow-tainted crate {}",
                    program.display(),
                    node.record.crate_name
                )
            })?;
            if crate::platform::exit_status_signal_killed(&output.status) {
                any_signal_killed = true;
            }
            if !output.status.success() {
                let stderr_str = String::from_utf8_lossy(&output.stderr);
                let snippet: String = stderr_str.trim().chars().take(1024).collect();
                anyhow::bail!(
                    "local isolated rebuild of shadow-tainted crate {} failed (status {}): {}",
                    node.record.crate_name,
                    output.status,
                    snippet
                );
            }

            let mut staged_files: Vec<(String, PathBuf)> = Vec::new();
            for entry in std::fs::read_dir(&stage_dir)? {
                let entry = entry?;
                if !entry.file_type()?.is_file() {
                    continue;
                }
                let staged_path = entry.path();
                if !matches!(
                    ArtifactKind::from_path(&staged_path),
                    ArtifactKind::Rlib | ArtifactKind::Rmeta
                ) {
                    continue;
                }
                if let Some(fname) = entry.file_name().to_str() {
                    staged_files.push((fname.to_string(), staged_path));
                }
            }
            staged_files.sort_by(|a, b| a.0.cmp(&b.0));
            anyhow::ensure!(
                !staged_files.is_empty(),
                "local isolated rebuild of shadow-tainted crate {} produced zero .rlib/.rmeta outputs",
                node.record.crate_name
            );

            let target_overlay_dir = resolve_overlay_dir_in_map(&overlay_dir_map, &node.emit_root)
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "missing overlay dir for emit_root {}",
                        node.emit_root.display()
                    )
                })?;

            for (fname, staged_path) in staged_files {
                let artifact_kind = ArtifactKind::from_path(&staged_path);
                let dest = target_overlay_dir.join(&fname);
                #[cfg(unix)]
                std::fs::set_permissions(&staged_path, std::fs::Permissions::from_mode(0o644))?;
                std::fs::rename(&staged_path, &dest)?;

                for (alias_path, alias_kind) in &node.alias_paths {
                    if *alias_kind == artifact_kind {
                        let alias_parent = alias_path.parent().ok_or_else(|| {
                            anyhow::anyhow!("alias path {} has no parent", alias_path.display())
                        })?;
                        let alias_fname = alias_path.file_name().ok_or_else(|| {
                            anyhow::anyhow!(
                                "alias path {} has no filename",
                                alias_path.display()
                            )
                        })?;
                        let alias_overlay_dir =
                            resolve_overlay_dir_in_map(&overlay_dir_map, alias_parent)
                                .ok_or_else(|| {
                                    anyhow::anyhow!(
                                        "missing overlay dir for alias parent {}",
                                        alias_parent.display()
                                    )
                                })?;
                        let alias_dest = alias_overlay_dir.join(alias_fname);
                        if alias_dest == dest {
                            continue;
                        }
                        let mut src_file = std::fs::File::open(&dest)?;
                        let mut tmp = NamedTempFile::new_in(alias_overlay_dir)?;
                        std::io::copy(&mut src_file, &mut tmp)?;
                        drop(src_file);
                        tmp.as_file_mut().flush()?;
                        #[cfg(unix)]
                        tmp.as_file()
                            .set_permissions(std::fs::Permissions::from_mode(0o644))?;
                        tmp.into_temp_path().persist(&alias_dest).map_err(|e| e.error)?;
                    }
                }
            }
        }
        Ok(())
    }
    .await;

    if let Some(p) = permit {
        p.release(any_signal_killed).await;
    }
    rebuild_res?;

    let rewritten_args = rewrite_invocation_args_for_overlay(
        kind,
        args,
        cwd,
        &overlay_dir_map,
        scratch_dir.path(),
        "outer_args.rsp",
    )?;
    let overlay = LocalInvocationOverlay {
        rewritten_args,
        overlay_dir_map,
        has_shadow_tainted_rebuilds: true,
        dep_info_rewrite_pairs,
        _uds_claim_guard: None,
        _scratch_dir: scratch_dir,
    };

    Ok(OverlayRebuildOutcome::Rebuilt {
        hydrated_count: step_c_hydrated_count,
        hydrated_bytes: step_c_hydrated_bytes,
        overlay,
        excluded_tainted_paths,
    })
}

fn target_parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn sort_and_dedup_dep_info_pairs(pairs: &mut Vec<(Vec<u8>, Vec<u8>)>) {
    pairs.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.cmp(b)));
    pairs.dedup();
}

fn record_dep_info_pair(
    pairs: &mut Vec<(Vec<u8>, Vec<u8>)>,
    overlay_dir: &Path,
    preferred_orig: &Path,
) {
    let orig_bytes = preferred_orig.as_os_str().as_encoded_bytes().to_vec();
    pairs.push((
        overlay_dir.as_os_str().as_encoded_bytes().to_vec(),
        orig_bytes.clone(),
    ));
    if let Ok(canon_overlay) = std::fs::canonicalize(overlay_dir)
        && canon_overlay != overlay_dir
    {
        pairs.push((
            canon_overlay.as_os_str().as_encoded_bytes().to_vec(),
            orig_bytes,
        ));
    }
}

fn symlink_non_stub_entries(
    canon_dir: &Path,
    overlay_dir: &Path,
    excluded_paths: &HashSet<PathBuf>,
) -> anyhow::Result<()> {
    if !canon_dir.is_dir() {
        return Ok(());
    }
    for entry_res in std::fs::read_dir(canon_dir)? {
        let entry = match entry_res {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        let fname = entry.file_name();
        if fname
            .to_str()
            .is_some_and(|s| s.starts_with(".shardc-") || s.starts_with(".tmp"))
        {
            continue;
        }
        let entry_path = canon_dir.join(&fname);
        let entry_norm = lexical_normalize(&entry_path);
        if excluded_paths.contains(&entry_norm)
            || excluded_paths.contains(&entry_path)
            || std::fs::canonicalize(&entry_path)
                .ok()
                .is_some_and(|c| excluded_paths.contains(&c))
        {
            continue;
        }
        let link_path = overlay_dir.join(&fname);
        #[cfg(unix)]
        if let Err(e) = std::os::unix::fs::symlink(&entry_path, &link_path) {
            if e.kind() == std::io::ErrorKind::NotFound {
                continue;
            }
            return Err(e.into());
        }
        #[cfg(not(unix))]
        {
            let meta = match std::fs::metadata(&entry_path) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            if meta.is_dir() {
                continue;
            }
            if meta.is_file() {
                if let Err(e) = std::fs::hard_link(&entry_path, &link_path) {
                    if e.kind() == std::io::ErrorKind::NotFound {
                        continue;
                    }
                    if crate::platform::is_hardlink_fallback_error(&e) {
                        if let Err(copy_err) = std::fs::copy(&entry_path, &link_path) {
                            if copy_err.kind() == std::io::ErrorKind::NotFound {
                                continue;
                            }
                            return Err(copy_err.into());
                        }
                    } else {
                        return Err(e.into());
                    }
                }
            }
        }
    }
    Ok(())
}

fn prepare_overlay_dirs_for_targets(
    scratch_dir: &Path,
    targets: &[HydrateTarget],
    overlay_dir_map: &mut HashMap<PathBuf, PathBuf>,
    dep_info_rewrite_pairs: &mut Vec<(Vec<u8>, Vec<u8>)>,
) -> anyhow::Result<()> {
    let mut stub_target_paths: HashSet<PathBuf> = HashSet::with_capacity(targets.len() * 2);
    let mut unique_parents: Vec<PathBuf> = Vec::new();
    for t in targets {
        stub_target_paths.insert(lexical_normalize(&t.path));
        if let Ok(canon_path) = std::fs::canonicalize(&t.path) {
            stub_target_paths.insert(canon_path);
        }
        let parent = target_parent_dir(&t.path);
        if !unique_parents.iter().any(|p| p == parent) {
            unique_parents.push(parent.to_path_buf());
        }
    }

    for (idx, orig_dir) in unique_parents.into_iter().enumerate() {
        if resolve_overlay_dir_in_map(overlay_dir_map, &orig_dir).is_some() {
            continue;
        }
        let ov_dir = scratch_dir.join(format!("overlay_cas_{idx}"));
        std::fs::create_dir_all(&ov_dir)?;
        let norm_orig = lexical_normalize(&orig_dir);
        let canon_orig = std::fs::canonicalize(&norm_orig).unwrap_or_else(|_| norm_orig.clone());
        record_dep_info_pair(dep_info_rewrite_pairs, &ov_dir, &norm_orig);
        overlay_dir_map.insert(norm_orig.clone(), ov_dir.clone());
        if canon_orig != norm_orig {
            overlay_dir_map.insert(canon_orig.clone(), ov_dir.clone());
        }
        symlink_non_stub_entries(&canon_orig, &ov_dir, &stub_target_paths)?;
    }
    Ok(())
}

fn unpack_or_create_overlay_state(
    existing: Option<LocalInvocationOverlay>,
    parent_dir: &Path,
) -> anyhow::Result<(
    tempfile::TempDir,
    HashMap<PathBuf, PathBuf>,
    Vec<(Vec<u8>, Vec<u8>)>,
    bool,
)> {
    if let Some(ov) = existing {
        Ok((
            ov._scratch_dir,
            ov.overlay_dir_map,
            ov.dep_info_rewrite_pairs,
            ov.has_shadow_tainted_rebuilds,
        ))
    } else {
        std::fs::create_dir_all(parent_dir)?;
        let scratch = tempfile::Builder::new()
            .prefix(&format!(".shardc-overlay-{}-", std::process::id()))
            .tempdir_in(parent_dir)?;
        Ok((scratch, HashMap::new(), Vec::new(), false))
    }
}

fn place_cas_blob_into_overlay(
    cas_path: &Path,
    ov_file: &Path,
    is_executable: bool,
) -> anyhow::Result<()> {
    #[cfg(target_os = "macos")]
    let force_private_copy = is_executable;
    #[cfg(not(target_os = "macos"))]
    let force_private_copy = false;

    if force_private_copy {
        crate::client::materialize::reflink_or_copy_to_dest_atomic(cas_path, ov_file, true, None)?;
        return Ok(());
    }

    match std::fs::hard_link(cas_path, ov_file) {
        Ok(()) => Ok(()),
        Err(err) if crate::platform::is_hardlink_fallback_error(&err) => {
            crate::client::materialize::reflink_or_copy_to_dest_atomic(
                cas_path,
                ov_file,
                is_executable,
                None,
            )?;
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}

/// Pre-local hydration entry point for automatic local fallbacks (`rustc`, `clippy-driver`,
/// `rustdoc`). Rebuilds any M13a shadow-tainted closure and/or materializes non-tainted stubs
/// into an isolated per-invocation overlay `TempDir` with rewritten `--extern`/`-L`/`--library-path`
/// args, leaving `target/shardc/*/deps` stubs and `DagStore` entries untouched (unless
/// `config.client.local_overlay_hydration == false`).
pub async fn hydrate_for_local_invocation_isolated(
    config: &Config,
    kind: LocalInvocationKind,
    args: &[String],
    cwd: &Path,
    dag_store: &DagStore,
    daemon: Option<&DaemonClient>,
) -> anyhow::Result<LocalInvocationHydration> {
    let parsed = parse_local_invocation_inputs(kind, args, cwd);
    let (pre_count, pre_bytes, overlay_opt, excluded_tainted_paths) =
        match rebuild_shadow_tainted_closure_isolated(
            config, kind, args, cwd, &parsed, dag_store, daemon,
        )
        .await?
        {
            OverlayRebuildOutcome::NoTaintedDeps => (0usize, 0u64, None, HashSet::new()),
            OverlayRebuildOutcome::MissingStubs { missing } => {
                return Ok(LocalInvocationHydration::MissingStubs { missing });
            }
            OverlayRebuildOutcome::Rebuilt {
                hydrated_count,
                hydrated_bytes,
                overlay,
                excluded_tainted_paths,
            } => (
                hydrated_count,
                hydrated_bytes,
                Some(overlay),
                excluded_tainted_paths,
            ),
        };

    let mut plan = plan_local_hydration(&parsed, dag_store, daemon).await;
    if overlay_opt.is_some() {
        plan.targets.retain(|t| {
            let norm = lexical_normalize(&t.path);
            !excluded_tainted_paths.contains(&norm)
                && !is_stub_shadow_tainted(dag_store, &t.stub.digest, &t.path)
        });
    }

    if plan.targets.is_empty() {
        return Ok(LocalInvocationHydration::Hydrated {
            hydrated_count: pre_count,
            hydrated_bytes: pre_bytes,
            overlay: overlay_opt,
        });
    }

    if !config.client.local_overlay_hydration {
        return match hydrate_targets_with_daemon_or_direct(config, &plan.targets, daemon).await? {
            LocalHydrationResult::Hydrated {
                hydrated_count,
                hydrated_bytes,
            } => Ok(LocalInvocationHydration::Hydrated {
                hydrated_count: pre_count + hydrated_count,
                hydrated_bytes: pre_bytes + hydrated_bytes,
                overlay: overlay_opt,
            }),
            LocalHydrationResult::MissingStubs { missing } => {
                Ok(LocalInvocationHydration::MissingStubs { missing })
            }
        };
    }

    // Path A: Daemon with client CAS enabled (hardlink CAS blobs into overlay + hold UdsClaimGuard).
    let fallback_daemon: Option<&DaemonClient> = if let Some(dc) = daemon {
        let requests: Vec<CasBlobRequest> = plan
            .targets
            .iter()
            .map(|t| CasBlobRequest {
                digest: t.stub.digest.clone(),
                size_bytes: t.stub.size_bytes,
                is_executable: t.stub.is_executable,
            })
            .collect();
        match dc
            .ensure_cas_blobs(&config.client.coordinator_url, requests)
            .await
        {
            Ok(outcome) if !outcome.missing_digests.is_empty() => {
                return Ok(LocalInvocationHydration::MissingStubs {
                    missing: map_missing_digests_to_paths(&outcome.missing_digests, &plan.targets),
                });
            }
            Ok(outcome) if outcome.cas_enabled => {
                let (
                    scratch_dir,
                    mut overlay_dir_map,
                    mut dep_info_rewrite_pairs,
                    has_shadow_tainted_rebuilds,
                ) = unpack_or_create_overlay_state(overlay_opt, &outcome.overlays_dir)?;
                prepare_overlay_dirs_for_targets(
                    scratch_dir.path(),
                    &plan.targets,
                    &mut overlay_dir_map,
                    &mut dep_info_rewrite_pairs,
                )?;
                let pinned_map: HashMap<(String, bool), PathBuf> = outcome
                    .pinned
                    .into_iter()
                    .map(|p| ((p.digest, p.is_executable), p.path))
                    .collect();

                let mut total_stub_bytes: u64 = 0;
                for target in &plan.targets {
                    total_stub_bytes = total_stub_bytes.saturating_add(target.stub.size_bytes);
                    let parent = target_parent_dir(&target.path);
                    let fname = target.path.file_name().ok_or_else(|| {
                        anyhow::anyhow!("stub target {} has no filename", target.path.display())
                    })?;
                    let ov_dir =
                        resolve_overlay_dir_in_map(&overlay_dir_map, parent).ok_or_else(|| {
                            anyhow::anyhow!("missing overlay dir for {}", parent.display())
                        })?;
                    let ov_file = ov_dir.join(fname);
                    let _ = std::fs::remove_file(&ov_file);
                    let cas_path = pinned_map
                        .get(&(target.stub.digest.clone(), target.stub.is_executable))
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "missing pinned CAS blob for {} (exec={})",
                                target.stub.digest,
                                target.stub.is_executable
                            )
                        })?;
                    place_cas_blob_into_overlay(cas_path, &ov_file, target.stub.is_executable)?;
                }

                sort_and_dedup_dep_info_pairs(&mut dep_info_rewrite_pairs);
                let rewritten_args = rewrite_invocation_args_for_overlay(
                    kind,
                    args,
                    cwd,
                    &overlay_dir_map,
                    scratch_dir.path(),
                    "outer_args.rsp",
                )?;
                return Ok(LocalInvocationHydration::Hydrated {
                    hydrated_count: pre_count + plan.targets.len(),
                    hydrated_bytes: pre_bytes + total_stub_bytes,
                    overlay: Some(LocalInvocationOverlay {
                        rewritten_args,
                        overlay_dir_map,
                        has_shadow_tainted_rebuilds,
                        dep_info_rewrite_pairs,
                        _uds_claim_guard: outcome.uds_claim_guard,
                        _scratch_dir: scratch_dir,
                    }),
                });
            }
            Ok(_) => Some(dc),
            Err(err) if is_daemon_uds_unavailable_error(&err) => {
                tracing::debug!(
                    error = %err,
                    "daemon UDS unavailable for ensure_cas_blobs; falling back to overlays-direct"
                );
                None
            }
            Err(err) => return Err(err),
        }
    } else {
        None
    };

    // Path B: Fallback when daemon is absent, CAS is disabled, or ensure_cas_blobs errored.
    let overlays_direct = config.client_overlays_direct_dir();
    let (
        scratch_dir,
        mut overlay_dir_map,
        mut dep_info_rewrite_pairs,
        has_shadow_tainted_rebuilds,
    ) = unpack_or_create_overlay_state(overlay_opt, &overlays_direct)?;
    prepare_overlay_dirs_for_targets(
        scratch_dir.path(),
        &plan.targets,
        &mut overlay_dir_map,
        &mut dep_info_rewrite_pairs,
    )?;

    let mut seen_ov_files: HashSet<PathBuf> = HashSet::with_capacity(plan.targets.len());
    let mut overlay_targets: Vec<HydrateTarget> = Vec::with_capacity(plan.targets.len());
    let mut ov_to_orig_paths: HashMap<PathBuf, Vec<PathBuf>> =
        HashMap::with_capacity(plan.targets.len());
    for target in &plan.targets {
        let parent = target_parent_dir(&target.path);
        let fname = target.path.file_name().ok_or_else(|| {
            anyhow::anyhow!("stub target {} has no filename", target.path.display())
        })?;
        let ov_dir = resolve_overlay_dir_in_map(&overlay_dir_map, parent)
            .ok_or_else(|| anyhow::anyhow!("missing overlay dir for {}", parent.display()))?;
        let ov_file = ov_dir.join(fname);
        ov_to_orig_paths
            .entry(ov_file.clone())
            .or_default()
            .push(target.path.clone());
        if seen_ov_files.insert(ov_file.clone()) {
            let _ = std::fs::remove_file(&ov_file);
            std::fs::copy(&target.path, &ov_file).with_context(|| {
                format!(
                    "failed to copy stub {} to overlay {}",
                    target.path.display(),
                    ov_file.display()
                )
            })?;
            overlay_targets.push(HydrateTarget {
                path: ov_file,
                stub: target.stub.clone(),
            });
        }
    }

    match hydrate_targets_with_daemon_or_direct(config, &overlay_targets, fallback_daemon).await? {
        LocalHydrationResult::Hydrated {
            hydrated_count,
            hydrated_bytes,
        } => {
            sort_and_dedup_dep_info_pairs(&mut dep_info_rewrite_pairs);
            let rewritten_args = rewrite_invocation_args_for_overlay(
                kind,
                args,
                cwd,
                &overlay_dir_map,
                scratch_dir.path(),
                "outer_args.rsp",
            )?;
            Ok(LocalInvocationHydration::Hydrated {
                hydrated_count: pre_count + hydrated_count,
                hydrated_bytes: pre_bytes + hydrated_bytes,
                overlay: Some(LocalInvocationOverlay {
                    rewritten_args,
                    overlay_dir_map,
                    has_shadow_tainted_rebuilds,
                    dep_info_rewrite_pairs,
                    _uds_claim_guard: None,
                    _scratch_dir: scratch_dir,
                }),
            })
        }
        LocalHydrationResult::MissingStubs { missing } => {
            let mut remapped = Vec::with_capacity(missing.len());
            for (digest, ov_path) in missing {
                if let Some(orig_paths) = ov_to_orig_paths.get(&ov_path) {
                    for orig in orig_paths {
                        remapped.push((digest.clone(), orig.clone()));
                    }
                } else {
                    remapped.push((digest, ov_path));
                }
            }
            Ok(LocalInvocationHydration::MissingStubs { missing: remapped })
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StaleStubCleanupReport {
    pub deleted_paths: Vec<PathBuf>,
}

/// Deletes all missing `MRSTUB01` stub files discovered in a batch/manifest PLUS their
/// paired sibling `.rlib`/`.rmeta` stubs (located via `DagStore` bidirectional pairing
/// and stem matching in the same directory) in a single pass.
///
/// Exact safety invariants:
/// 1. Skip entries where `path.as_os_str().is_empty()`.
/// 2. For each primary `(digest, path)`, inspect via `read_stub_file(&path)`.
///    - If `path` is NOT a valid `MRSTUB01` stub OR `stub.digest != *digest` (e.g., already
///      hydrated or rebuilt concurrently with a new digest): do NOT delete `path` AND do NOT
///      delete any stem-matched sibling of `path`!
/// 3. When the primary stub DOES match `*digest`:
///    - Schedule `path` for deletion.
///    - Check `DagStore` pair records (`dag_store.load_rmeta_pair(digest)` and
///      `dag_store.load_rlib_pair(digest)`) in `path.parent()`:
///      - If a `DagStore` pair record exists, check `sibling = parent.join(&pair.filename)`:
///        delete `sibling` ONLY when `read_stub_file(&sibling)` returns `Ok(Some(s))` AND
///        `s.digest == pair.digest` (NEVER fall through to stem matching when a `DagStore`
///        pair record existed with a mismatched/rebuilt digest!).
///      - ONLY when NO `DagStore` pair record existed for that direction (e.g., `.rlib` ->
///        `.rmeta` or `.rmeta` -> `.rlib`), check stem-matched sibling in `path.parent()`
///        (`path.with_extension("rmeta")` if `.rlib`, `path.with_extension("rlib")` if `.rmeta`)
///        and delete ONLY if `read_stub_file(&sibling)` returns `Ok(Some(_))`.
/// 4. Deduplicate and sort `to_delete`, remove each via `fs::remove_file` (ignoring
///    `io::ErrorKind::NotFound` for parallel `rustc` races; recording only paths actually
///    removed or confirmed absent after matching), and return `deleted_paths` (deduped & sorted).
pub fn cleanup_stale_stubs(
    missing: &[(String, PathBuf)],
    dag_store: &DagStore,
) -> StaleStubCleanupReport {
    let mut to_delete: Vec<PathBuf> = Vec::new();

    for (digest, path) in missing {
        if path.as_os_str().is_empty() {
            continue;
        }
        if let Ok(Some(stub)) = read_stub_file(path) {
            if stub.digest != *digest {
                continue;
            }
        } else if let Ok(Some(exec_stub)) = read_exec_stub_file(path) {
            if exec_stub.digest != *digest {
                continue;
            }
            to_delete.push(path.clone());
            continue;
        } else {
            continue;
        }

        to_delete.push(path.clone());

        let Some(parent) = path.parent() else {
            continue;
        };
        let ext = path.extension().and_then(|e| e.to_str());

        if let Some(pair) = dag_store.load_rmeta_pair(digest).ok().flatten() {
            let sibling = parent.join(&pair.filename);
            if let Ok(Some(s)) = read_stub_file(&sibling)
                && s.digest == pair.digest
            {
                to_delete.push(sibling);
            }
        } else if ext == Some("rlib") {
            let sibling = path.with_extension("rmeta");
            if let Ok(Some(_)) = read_stub_file(&sibling) {
                to_delete.push(sibling);
            }
        }

        if let Some(pair) = dag_store.load_rlib_pair(digest).ok().flatten() {
            let sibling = parent.join(&pair.filename);
            if let Ok(Some(s)) = read_stub_file(&sibling)
                && s.digest == pair.digest
            {
                to_delete.push(sibling);
            }
        } else if ext == Some("rmeta") {
            let sibling = path.with_extension("rlib");
            if let Ok(Some(_)) = read_stub_file(&sibling) {
                to_delete.push(sibling);
            }
        }
    }

    let mut rcgu_prefixes: BTreeSet<(PathBuf, String)> = BTreeSet::new();
    for entry in &to_delete {
        if matches!(
            entry.extension().and_then(|e| e.to_str()),
            Some("rlib" | "rmeta" | "dylib")
        ) && let Some(stem) = entry.file_stem().and_then(|s| s.to_str())
            && let Some(stem_no_lib) = stem.strip_prefix("lib")
            && !stem_no_lib.is_empty()
            && let Some(parent_dir) = entry.parent()
        {
            rcgu_prefixes.insert((parent_dir.to_path_buf(), format!("{stem_no_lib}.")));
        }
    }

    for (parent_dir, prefix) in rcgu_prefixes {
        let read_target = if parent_dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent_dir.as_path()
        };
        let Ok(entries) = std::fs::read_dir(read_target) else {
            continue;
        };
        for dir_entry in entries.filter_map(Result::ok) {
            let file_name = dir_entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            if name.starts_with(&prefix) && crate::stub::is_rcgu_object_output(name) {
                let entry_path = if parent_dir.as_os_str().is_empty() {
                    PathBuf::from(name)
                } else {
                    dir_entry.path()
                };
                if let Ok(Some(_)) = read_stub_file(&entry_path) {
                    to_delete.push(entry_path);
                }
            }
        }
    }

    to_delete.sort();
    to_delete.dedup();

    let mut deleted_paths = Vec::with_capacity(to_delete.len());
    for path in to_delete {
        match std::fs::remove_file(&path) {
            Ok(()) => deleted_paths.push(path),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => deleted_paths.push(path),
            Err(e) => {
                tracing::warn!(
                    path = %path.display(),
                    error = %e,
                    "failed to remove stale CAS stub"
                );
            }
        }
    }

    StaleStubCleanupReport { deleted_paths }
}

/// Formats a clear, actionable stderr diagnostic preserving the exact substring
/// `"missing CAS stub"` (required by existing tests), listing each missing `(path, digest)`,
/// listing `cleanup.deleted_paths` when non-empty (e.g. `"removed N stale stub(s): ..."`),
/// and advising the user to re-run the build (so Cargo recompiles only the missing crate(s))
/// or increase Coordinator `cas_max_bytes`.
pub fn format_evicted_stubs_error(
    missing: &[(String, PathBuf)],
    cleanup: &StaleStubCleanupReport,
) -> String {
    let mut msg = String::from(
        "shardc: missing CAS stub artifact(s) — cannot proceed because one or more thin ./target stubs are missing from Coordinator CAS:\n",
    );
    for (digest, path) in missing {
        if path.as_os_str().is_empty() {
            msg.push_str(&format!("  - <unknown path> (digest {digest})\n"));
        } else {
            msg.push_str(&format!("  - {} (digest {digest})\n", path.display()));
        }
    }
    if !cleanup.deleted_paths.is_empty() {
        msg.push_str(&format!(
            "removed {} stale stub(s):\n",
            cleanup.deleted_paths.len()
        ));
        for p in &cleanup.deleted_paths {
            msg.push_str(&format!("  - {}\n", p.display()));
        }
    }
    msg.push_str(
        "hint: re-run the build so Cargo recompiles only the missing crate(s), or increase Coordinator `cas_max_bytes`",
    );
    msg
}

/// Formats a clear, actionable stderr diagnostic naming missing CAS stub file(s) and digest(s).
pub fn format_missing_stubs_error(missing: &[(String, PathBuf)]) -> String {
    format_evicted_stubs_error(missing, &StaleStubCleanupReport::default())
}

async fn connect_running_daemon(config: &Config) -> Option<DaemonClient> {
    let sock = config.resolved_daemon_socket().ok()?;
    if crate::client::ipc::IpcStream::connect(&sock).await.is_ok() {
        Some(DaemonClient::for_socket(sock))
    } else {
        None
    }
}

fn is_executable_file(path: &Path) -> bool {
    crate::platform::is_executable_file(path)
}

fn resolve_real_rustdoc_with_env(
    config: &Config,
    cwd: &Path,
    real_rustdoc_env: Option<&OsStr>,
    path_env: Option<&OsStr>,
    self_exe: &Path,
) -> PathBuf {
    let wrapper_symlink = config
        .client_bin_dir()
        .join(crate::platform::exe_name("shardc-rustdoc"));

    if let Some(raw_val) = real_rustdoc_env.filter(|s| !s.is_empty()) {
        let raw_str = raw_val.to_string_lossy();
        let candidate = if raw_str.contains('/') || raw_str.contains('\\') {
            lexical_normalize(&cwd.join(Path::new(raw_val)))
        } else {
            PathBuf::from(raw_val)
        };
        if !is_rustdoc_wrapper_path(&candidate, &wrapper_symlink, self_exe)
            && !crate::client::cargo_cmd::is_competing_wrapper_path(&candidate)
        {
            return candidate;
        }
    }

    if let Some(path_val) = path_env.filter(|s| !s.is_empty()) {
        for dir in std::env::split_paths(path_val) {
            let base = if dir.as_os_str().is_empty() {
                cwd.to_path_buf()
            } else if dir.is_relative() {
                cwd.join(&dir)
            } else {
                dir
            };
            let candidate = lexical_normalize(&base.join(crate::platform::exe_name("rustdoc")));
            if is_executable_file(&candidate)
                && !is_rustdoc_wrapper_path(&candidate, &wrapper_symlink, self_exe)
                && !crate::client::cargo_cmd::is_competing_wrapper_path(&candidate)
            {
                return candidate;
            }
        }
    }

    PathBuf::from(crate::platform::exe_name("rustdoc"))
}

pub(crate) fn resolve_real_rustdoc(config: &Config, cwd: &Path) -> PathBuf {
    let real_rustdoc_env = std::env::var_os("SHARDC_REAL_RUSTDOC");
    let path_env = std::env::var_os("PATH");
    let self_exe = std::env::current_exe().unwrap_or_default();
    resolve_real_rustdoc_with_env(
        config,
        cwd,
        real_rustdoc_env.as_deref(),
        path_env.as_deref(),
        &self_exe,
    )
}

fn is_rustdoc_fast_probe(args: &[String]) -> bool {
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if matches!(
            arg,
            "--version" | "-V" | "-vV" | "-Vv" | "--help" | "-h"
        ) {
            return true;
        }
        if is_two_arg_local_flag(arg)
            || matches!(
                arg,
                "--extern" | "-L" | "--crate-type" | "--emit" | "-C" | "--codegen"
            )
        {
            i += 2;
            continue;
        }
        i += 1;
    }
    false
}

pub(crate) async fn run_local_rustdoc_with_hydration(
    config: &Config,
    args: &[String],
    cwd: &Path,
    hydration_reason: &str,
) -> anyhow::Result<i32> {
    let mut overlay_guard: Option<LocalInvocationOverlay> = None;
    if !config.client.disable && !is_rustdoc_fast_probe(args) {
        let daemon = connect_running_daemon(config).await;
        let dag_store = DagStore::new(config.client_dag_dir());
        match hydrate_for_local_invocation_isolated(
            config,
            LocalInvocationKind::Rustdoc,
            args,
            cwd,
            &dag_store,
            daemon.as_ref(),
        )
        .await
        {
            Ok(LocalInvocationHydration::Hydrated {
                hydrated_count,
                hydrated_bytes,
                overlay,
            }) => {
                overlay_guard = overlay;
                if hydrated_bytes > 0 {
                    let cargo_target_dir = std::env::var_os("CARGO_TARGET_DIR")
                        .filter(|s| !s.is_empty())
                        .map(|p| lexical_normalize(&cwd.join(Path::new(&p))));
                    let hint_path =
                        parse_local_invocation_inputs(LocalInvocationKind::Rustdoc, args, cwd)
                            .search_dirs
                            .into_iter()
                            .next();
                    if let Some(target_root) = resolve_hydration_log_target_root(
                        cargo_target_dir.as_deref(),
                        hint_path.as_deref(),
                    ) {
                        let run_id = std::env::var(HYDRATION_RUN_ID_ENV)
                            .ok()
                            .filter(|s| !s.is_empty());
                        append_hydration_event(
                            &target_root,
                            &HydrationEventRecord {
                                ts_unix_ms: current_unix_ms(),
                                run_id,
                                crate_name: extract_rustdoc_crate_name(args, cwd),
                                crate_kind: "rustdoc".to_string(),
                                reason: format_hydration_reason(hydration_reason),
                                hydrated_count: hydrated_count as u64,
                                hydrated_bytes,
                            },
                        );
                    }
                }
            }
            Ok(LocalInvocationHydration::MissingStubs { missing }) => {
                let cleanup = cleanup_stale_stubs(&missing, &dag_store);
                eprintln!("{}", format_evicted_stubs_error(&missing, &cleanup));
                return Ok(1);
            }
            Err(err) => {
                eprintln!("shardc: pre-rustdoc hydration failed: {err:#}");
                return Ok(1);
            }
        }
    }

    let real_rustdoc = resolve_real_rustdoc(config, cwd);
    let effective_args: &[String] = overlay_guard
        .as_ref()
        .map(|o| o.rewritten_args.as_slice())
        .unwrap_or(args);
    let mut rustdoc_cmd = tokio::process::Command::new(&real_rustdoc);
    let _driver_args_guard = crate::client::wrap_common::apply_local_driver_args(
        &mut rustdoc_cmd,
        &real_rustdoc,
        effective_args,
    )?;
    let status = rustdoc_cmd
        .current_dir(cwd)
        .env_remove("SHARDC_AUTH_TOKEN")
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .await
        .with_context(|| format!("failed to execute rustdoc at {}", real_rustdoc.display()))?;
    if status.success()
        && let Some(ref ov) = overlay_guard
        && let Err(err) =
            ov.rewrite_emitted_dep_info_files(LocalInvocationKind::Rustdoc, args, cwd)
    {
        tracing::warn!(error = %err, "failed to rewrite local rustdoc .d overlay paths");
    }
    drop(overlay_guard);
    Ok(exit_code_from_status(status))
}

/// Executes the `shardc-rustdoc` wrapper: routes eligible `rustdoc --test` invocations through
/// remote execution + local doctest binary execution, and routes everything else (or fallbacks)
/// through `run_local_rustdoc_with_hydration`.
pub async fn run_rustdoc_wrapper(
    config: &Config,
    args: &[String],
    cwd: &Path,
) -> anyhow::Result<i32> {
    if !config.client.disable
        && !is_rustdoc_fast_probe(args)
        && config.client.remote_rustdoc_tests
        && crate::client::rustdoc_wrap::args_has_test_flag(args, cwd)
    {
        return crate::client::rustdoc_wrap::run_rustdoc_test_wrapper(config, args, cwd).await;
    }

    run_local_rustdoc_with_hydration(config, args, cwd, "rustdoc").await
}

async fn resolve_hydrate_target_root(path: Option<&Path>, cwd: &Path) -> (PathBuf, bool) {
    if let Some(p) = path {
        return (lexical_normalize(&cwd.join(p)), true);
    }

    if let Some(env_dir) = std::env::var_os("CARGO_TARGET_DIR").filter(|s| !s.is_empty()) {
        return (lexical_normalize(&cwd.join(Path::new(&env_dir))), false);
    }

    if let Some(thin_target_dir) = resolve_cargo_thin_target_dir(cwd, None, None).await {
        return (thin_target_dir, false);
    }

    (lexical_normalize(&cwd.join("target/shardc")), false)
}

fn resolve_walk_root(mut root: PathBuf) -> PathBuf {
    if std::fs::symlink_metadata(&root).is_ok_and(|m| m.file_type().is_symlink())
        && root.is_dir()
    {
        root = std::fs::canonicalize(&root).unwrap_or(root);
    }
    root
}

async fn collect_rlib_rmeta_recursively(root: PathBuf) -> Vec<PathBuf> {
    tokio::task::spawn_blocking(move || {
        let root = resolve_walk_root(root);
        let mut paths = Vec::new();
        for entry in WalkDir::new(&root)
            .follow_links(false)
            .into_iter()
            .filter_map(Result::ok)
        {
            if !entry.file_type().is_file() {
                continue;
            }
            if matches!(
                ArtifactKind::from_path(entry.path()),
                ArtifactKind::Rlib | ArtifactKind::Rmeta
            ) {
                paths.push(lexical_normalize(entry.path()));
            }
        }
        paths.sort();
        paths.dedup();
        paths
    })
    .await
    .unwrap_or_default()
}

pub(crate) async fn discover_stubs_recursively(root: PathBuf) -> Vec<HydrateTarget> {
    tokio::task::spawn_blocking(move || {
        let root = resolve_walk_root(root);
        let mut targets = Vec::new();
        for entry in WalkDir::new(&root)
            .follow_links(false)
            .into_iter()
            .filter_map(Result::ok)
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            let file_len = meta.len();
            let is_unix_exec_stub_candidate = file_len > 0
                && file_len <= MAX_EXEC_STUB_BYTES as u64
                && crate::platform::metadata_is_unix_executable(&meta);
            let is_pe_exec_stub_candidate = file_len
                >= (64 + crate::stub::PE_EXEC_STUB_FOOTER_LEN) as u64
                && file_len <= MAX_PE_EXEC_STUB_BYTES as u64
                && entry
                    .path()
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"));
            if file_len == crate::stub::STUB_FILE_LEN as u64 {
                if let Ok(Some(stub)) = read_stub_file(entry.path()) {
                    targets.push(HydrateTarget {
                        path: lexical_normalize(entry.path()),
                        stub,
                    });
                }
            } else if (is_unix_exec_stub_candidate || is_pe_exec_stub_candidate)
                && let Ok(Some(exec_meta)) = read_exec_stub_file(entry.path())
            {
                targets.push(HydrateTarget {
                    path: lexical_normalize(entry.path()),
                    stub: StubMetadata {
                        digest: exec_meta.digest,
                        size_bytes: exec_meta.size_bytes,
                        is_executable: true,
                        artifact_kind: StubArtifactKind::Other,
                        linked_glibc: None,
                    },
                });
            }
        }
        targets.sort_by(|a, b| a.path.cmp(&b.path));
        targets
    })
    .await
    .unwrap_or_default()
}

/// Removes all discovered thin stubs (`MRSTUB01` and exec stubs) and their paired siblings
/// under `target_root`. Used only when the Coordinator is offline and the user passed an
/// explicit `--target-dir` / `CARGO_TARGET_DIR` that cannot be switched to `./target`.
pub(crate) async fn remove_all_stubs_in_target_dir(
    target_root: &Path,
    dag_dir: &Path,
) -> usize {
    if !target_root.exists() {
        return 0;
    }
    let targets = discover_stubs_recursively(target_root.to_path_buf()).await;
    if targets.is_empty() {
        return 0;
    }
    let pairs: Vec<(String, PathBuf)> = targets
        .into_iter()
        .map(|t| (t.stub.digest, t.path))
        .collect();
    let dag_dir = dag_dir.to_path_buf();
    tokio::task::spawn_blocking(move || {
        cleanup_stale_stubs(&pairs, &DagStore::new(dag_dir))
            .deleted_paths
            .len()
    })
    .await
    .unwrap_or(0)
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct StaleStubSweepReport {
    pub scanned_stubs: usize,
    pub missing_digests: usize,
    pub deleted_paths: Vec<PathBuf>,
    /// `true` when the sweep completed cleanly (empty target dir, no stubs found, or Coordinator
    /// `FindMissingCasBlobs` succeeded); `false` when skipped due to Coordinator/RPC error.
    pub rpc_succeeded: bool,
}

/// Scans `target_root` for thin stubs (both `MRSTUB01` and exec stubs), queries the Coordinator
/// in one batched `FindMissingCasBlobs` call via `daemon`, and deletes any evicted stubs and
/// their paired `.rlib`/`.rmeta`/`.rcgu.o` siblings via `cleanup_stale_stubs`.
///
/// Fails open on any RPC error: returns `StaleStubSweepReport { scanned_stubs: targets.len(),
/// missing_digests: 0, deleted_paths: Vec::new(), rpc_succeeded: false }` without deleting files.
pub(crate) async fn sweep_stale_target_stubs(
    daemon: &DaemonClient,
    config: &Config,
    target_root: &Path,
) -> StaleStubSweepReport {
    if config.client.coordinator_url.trim().is_empty() {
        return StaleStubSweepReport {
            rpc_succeeded: false,
            ..Default::default()
        };
    }
    if !target_root.exists() {
        return StaleStubSweepReport {
            rpc_succeeded: true,
            ..Default::default()
        };
    }
    let targets = discover_stubs_recursively(target_root.to_path_buf()).await;
    if targets.is_empty() {
        return StaleStubSweepReport {
            rpc_succeeded: true,
            ..Default::default()
        };
    }

    let mut seen_digests = HashSet::with_capacity(targets.len());
    let mut digests = Vec::with_capacity(targets.len());
    for target in &targets {
        if seen_digests.insert(target.stub.digest.as_str()) {
            digests.push(target.stub.digest.clone());
        }
    }

    let missing_digests = match daemon
        .find_missing_cas_blobs(&config.client.coordinator_url, digests)
        .await
    {
        Ok(missing) => missing,
        Err(err) => {
            tracing::debug!(
                error = %err,
                "pre-flight stale stub sweep skipped (coordinator unavailable)"
            );
            return StaleStubSweepReport {
                scanned_stubs: targets.len(),
                missing_digests: 0,
                deleted_paths: Vec::new(),
                rpc_succeeded: false,
            };
        }
    };

    if missing_digests.is_empty() {
        return StaleStubSweepReport {
            scanned_stubs: targets.len(),
            missing_digests: 0,
            deleted_paths: Vec::new(),
            rpc_succeeded: true,
        };
    }

    let missing_digest_count = missing_digests.len();
    let missing_pairs: Vec<(String, PathBuf)> = {
        let missing_set: HashSet<&str> = missing_digests.iter().map(String::as_str).collect();
        targets
            .iter()
            .filter(|t| missing_set.contains(t.stub.digest.as_str()))
            .map(|t| (t.stub.digest.clone(), t.path.clone()))
            .collect()
    };

    let dag_dir = config.client_dag_dir();
    let cleanup = tokio::task::spawn_blocking(move || {
        cleanup_stale_stubs(&missing_pairs, &DagStore::new(dag_dir))
    })
    .await
    .unwrap_or_default();

    StaleStubSweepReport {
        scanned_stubs: targets.len(),
        missing_digests: missing_digest_count,
        deleted_paths: cleanup.deleted_paths,
        rpc_succeeded: true,
    }
}

/// Implements `shardc hydrate [--why [--json]] [path]`:
/// - When `why` is `true`: read-only inspection of `<target_root>/.shardc-hydration.jsonl`
///   (never downloads stubs), printing either JSON (`--json`) or human-readable breakdown.
/// - When `why` is `false`: recursively discovers all `MRSTUB01` stubs under `path`
///   (or defaults to `CARGO_TARGET_DIR` / `resolve_cargo_thin_target_dir(cwd, None, None)` /
///   `cwd.join("target/shardc")`), batch-hydrates them via the shared non-spawning
///   `connect_running_daemon(config)` helper, otherwise calling `hydrate_stubs_direct` directly.
///
/// Returns `Ok(1)` if an explicit `path` does not exist or if any stub is missing from Coordinator CAS;
/// returns `Ok(0)` if no explicit `path` was passed and the default dir does not exist or has 0 stubs.
pub async fn run_hydrate(
    config: &Config,
    path: Option<&Path>,
    why: bool,
    json: bool,
    cwd: &Path,
) -> anyhow::Result<i32> {
    let (target_root, explicit) = resolve_hydrate_target_root(path, cwd).await;
    if why {
        if !target_root.exists() && explicit {
            eprintln!(
                "shardc hydrate: path does not exist: {}",
                target_root.display()
            );
            return Ok(1);
        }
        let report = load_hydration_why_report(&target_root, None);
        if json {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            print!("{}", format_hydration_why_report(&report));
        }
        return Ok(0);
    }

    if !target_root.exists() {
        if explicit {
            eprintln!(
                "shardc hydrate: path does not exist: {}",
                target_root.display()
            );
            return Ok(1);
        }
        println!(
            "shardc hydrate: 0 stubs found under {} (nothing to hydrate)",
            target_root.display()
        );
        return Ok(0);
    }

    run_hydrate_inner(config, target_root, false).await
}

/// Hydrates all `MRSTUB01` stubs under `target_dir` without writing status lines to stdout
/// (eviction errors still go to stderr). Returns `Ok(0)` if `target_dir` does not exist or
/// hydration succeeds, `Ok(1)` if any stub was evicted from CAS.
pub async fn run_hydrate_quiet(config: &Config, target_dir: &Path) -> anyhow::Result<i32> {
    if !target_dir.exists() {
        return Ok(0);
    }
    run_hydrate_inner(config, target_dir.to_path_buf(), true).await
}

async fn run_hydrate_inner(
    config: &Config,
    target_root: PathBuf,
    quiet: bool,
) -> anyhow::Result<i32> {
    let dag_store = DagStore::new(config.client_dag_dir());
    let daemon = connect_running_daemon(config).await;

    let artifact_paths = collect_rlib_rmeta_recursively(target_root.clone()).await;
    let mut info_memo = HashMap::new();
    batch_inspect_dep_paths(&mut info_memo, &artifact_paths, daemon.as_ref()).await;

    let mut tainted_paths = Vec::new();
    let mut unique_parent_dirs = Vec::new();
    for path in &artifact_paths {
        if let Some(Some(info)) = info_memo.get(path)
            && tainted_digest_for_info(&dag_store, info, path).is_some()
        {
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                push_unique_dir(&mut unique_parent_dirs, lexical_normalize(parent));
            }
            tainted_paths.push(path.clone());
        }
    }

    let (pre_count, pre_bytes, rebuilt_count) = if !tainted_paths.is_empty() {
        let synthetic_parsed = ParsedLocalInputs {
            direct_externs: tainted_paths,
            search_dirs: unique_parent_dirs,
            is_linking: true,
            has_untracked_externs: false,
        };
        match rebuild_shadow_tainted_closure_for_parsed(
            config,
            &synthetic_parsed,
            &dag_store,
            daemon.as_ref(),
        )
        .await?
        {
            ShadowTaintRebuildOutcome::MissingStubs { missing } => {
                let cleanup = cleanup_stale_stubs(&missing, &dag_store);
                eprintln!("{}", format_evicted_stubs_error(&missing, &cleanup));
                return Ok(1);
            }
            ShadowTaintRebuildOutcome::Completed {
                hydrated_count,
                hydrated_bytes,
                rebuilt_count,
            } => (hydrated_count, hydrated_bytes, rebuilt_count),
        }
    } else {
        (0usize, 0u64, 0usize)
    };

    let targets = discover_stubs_recursively(target_root.clone()).await;
    if targets.is_empty() && pre_count == 0 && rebuilt_count == 0 {
        if !quiet {
            println!(
                "shardc hydrate: 0 stubs found under {}",
                target_root.display()
            );
        }
        return Ok(0);
    }

    match hydrate_targets_with_daemon_or_direct(config, &targets, daemon.as_ref()).await? {
        LocalHydrationResult::Hydrated {
            hydrated_count,
            hydrated_bytes,
        } => {
            if !quiet {
                let total_count = pre_count + hydrated_count;
                let total_bytes = pre_bytes + hydrated_bytes;
                if rebuilt_count > 0 {
                    println!(
                        "shardc hydrate: hydrated {total_count} stub(s) ({total_bytes} bytes), rebuilt {rebuilt_count} shadow-tainted crate(s) under {}",
                        target_root.display()
                    );
                } else {
                    println!(
                        "shardc hydrate: hydrated {total_count} stub(s) ({total_bytes} bytes) under {}",
                        target_root.display()
                    );
                }
            }
            Ok(0)
        }
        LocalHydrationResult::MissingStubs { missing } => {
            let cleanup = cleanup_stale_stubs(&missing, &dag_store);
            eprintln!("{}", format_evicted_stubs_error(&missing, &cleanup));
            Ok(1)
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::client::dag::DepEntry;
    use crate::stub::write_stub_atomic;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::sync::Arc;
    use std::time::{Duration, SystemTime};

    fn vec_args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    fn write_real_file(path: &Path, bytes: &[u8]) -> String {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, bytes).unwrap();
        blake3::hash(bytes).to_hex().to_string()
    }

    fn write_stub_with_mtime(
        path: &Path,
        bytes: &[u8],
        is_executable: bool,
        mtime: Option<SystemTime>,
    ) -> StubMetadata {
        let digest = blake3::hash(bytes).to_hex().to_string();
        let meta = StubMetadata {
            digest,
            size_bytes: bytes.len() as u64,
            is_executable,
            artifact_kind: StubArtifactKind::from_path(path),
            linked_glibc: None,
        };
        write_stub_atomic(path, &meta).unwrap();
        if let Some(ts) = mtime {
            let f = fs::OpenOptions::new().write(true).open(path).unwrap();
            f.set_times(fs::FileTimes::new().set_modified(ts)).unwrap();
        }
        meta
    }

    #[test]
    fn parse_local_invocation_inputs_handles_rustc_clippy_rustdoc_and_rsp() {
        let dir = tempfile::tempdir().unwrap();
        let cwd = dir.path();

        // 1. rustc bin link vs metadata-only (--emit=dep-info,metadata)
        let bin_parsed = parse_local_invocation_inputs(
            LocalInvocationKind::Rustc,
            &vec_args(&[
                "--crate-name",
                "app",
                "--crate-type",
                "bin",
                "--extern",
                "foo=target/deps/libfoo.rlib",
                "-L",
                "dependency=target/deps",
                "-L",
                "framework=/System/Library/Frameworks",
                "--extern",
                "proc_macro",
                "--",
                "src/main.rs",
            ]),
            cwd,
        );
        assert!(bin_parsed.is_linking);
        assert!(!bin_parsed.has_untracked_externs);
        assert_eq!(
            bin_parsed.direct_externs,
            vec![cwd.join("target/deps/libfoo.rlib")]
        );
        assert_eq!(bin_parsed.search_dirs, vec![cwd.join("target/deps")]);

        let check_parsed = parse_local_invocation_inputs(
            LocalInvocationKind::Rustc,
            &vec_args(&[
                "--crate-type=bin",
                "--emit=dep-info,metadata",
                "--extern=foo=target/deps/libfoo.rlib",
                "src/main.rs",
            ]),
            cwd,
        );
        assert!(!check_parsed.is_linking);
        assert_eq!(
            check_parsed.direct_externs,
            vec![cwd.join("target/deps/libfoo.rlib")]
        );

        // 2. -C prefer-dynamic on lib => is_linking = true; plain lib => is_linking = false
        let plain_lib = parse_local_invocation_inputs(
            LocalInvocationKind::Rustc,
            &vec_args(&["--crate-type", "lib", "src/lib.rs"]),
            cwd,
        );
        assert!(!plain_lib.is_linking);

        let dyn_lib = parse_local_invocation_inputs(
            LocalInvocationKind::Rustc,
            &vec_args(&[
                "--crate-type",
                "lib",
                "-C",
                "prefer-dynamic",
                "src/lib.rs",
            ]),
            cwd,
        );
        assert!(dyn_lib.is_linking);

        // 3. @response_file expansion
        let rsp_path = cwd.join("args.rsp");
        fs::write(
            &rsp_path,
            "--crate-type\nrlib\n--extern\nbar=target/deps/libbar.rlib\n-Ldependency=target/deps\n",
        )
        .unwrap();
        let rsp_parsed = parse_local_invocation_inputs(
            LocalInvocationKind::Rustc,
            &vec_args(&["@args.rsp", "src/lib.rs"]),
            cwd,
        );
        assert!(!rsp_parsed.is_linking);
        assert!(!rsp_parsed.has_untracked_externs);
        assert_eq!(
            rsp_parsed.direct_externs,
            vec![cwd.join("target/deps/libbar.rlib")]
        );
        assert_eq!(rsp_parsed.search_dirs, vec![cwd.join("target/deps")]);

        // 4. clippy-driver shifted rustc prefix skipped cleanly; linking obeys rustc rules
        let clippy_metadata = parse_local_invocation_inputs(
            LocalInvocationKind::ClippyDriver,
            &vec_args(&[
                "/usr/local/bin/rustc",
                "--crate-name",
                "foo",
                "--crate-type",
                "bin",
                "--emit=dep-info,metadata",
                "--extern",
                "a=target/deps/liba.rlib",
                "-L",
                "target/deps",
                "src/main.rs",
            ]),
            cwd,
        );
        assert!(!clippy_metadata.is_linking);
        assert!(!clippy_metadata.has_untracked_externs);
        assert_eq!(
            clippy_metadata.direct_externs,
            vec![cwd.join("target/deps/liba.rlib")]
        );
        assert_eq!(clippy_metadata.search_dirs, vec![cwd.join("target/deps")]);

        let clippy_bin_no_emit = parse_local_invocation_inputs(
            LocalInvocationKind::ClippyDriver,
            &vec_args(&[
                "/usr/local/bin/rustc",
                "--crate-name",
                "build_script_build",
                "--crate-type",
                "bin",
                "--extern",
                "a=target/deps/liba.rlib",
                "-L",
                "target/deps",
                "build.rs",
            ]),
            cwd,
        );
        assert!(clippy_bin_no_emit.is_linking);
        assert_eq!(
            clippy_bin_no_emit.direct_externs,
            vec![cwd.join("target/deps/liba.rlib")]
        );

        let clippy_bin_emit_link = parse_local_invocation_inputs(
            LocalInvocationKind::ClippyDriver,
            &vec_args(&[
                "/usr/local/bin/rustc",
                "--crate-name",
                "foo",
                "--crate-type",
                "bin",
                "--emit=dep-info,link",
                "--extern",
                "a=target/deps/liba.rlib",
                "src/main.rs",
            ]),
            cwd,
        );
        assert!(clippy_bin_emit_link.is_linking);

        let clippy_lib_no_emit = parse_local_invocation_inputs(
            LocalInvocationKind::ClippyDriver,
            &vec_args(&[
                "/usr/local/bin/rustc",
                "--crate-name",
                "mylib",
                "--crate-type",
                "lib",
                "--extern",
                "a=target/deps/liba.rlib",
                "src/lib.rs",
            ]),
            cwd,
        );
        assert!(!clippy_lib_no_emit.is_linking);

        // 5. rustdoc --test => is_linking = true vs rustdoc => is_linking = false
        let rustdoc_test = parse_local_invocation_inputs(
            LocalInvocationKind::Rustdoc,
            &vec_args(&["--test", "--extern", "a=target/deps/liba.rlib", "src/lib.rs"]),
            cwd,
        );
        assert!(rustdoc_test.is_linking);
        assert_eq!(
            rustdoc_test.direct_externs,
            vec![cwd.join("target/deps/liba.rlib")]
        );

        let rustdoc_doc = parse_local_invocation_inputs(
            LocalInvocationKind::Rustdoc,
            &vec_args(&["--extern", "a=target/deps/liba.rlib", "src/lib.rs"]),
            cwd,
        );
        assert!(!rustdoc_doc.is_linking);
        assert_eq!(
            rustdoc_doc.direct_externs,
            vec![cwd.join("target/deps/liba.rlib")]
        );
    }

    #[tokio::test]
    async fn plan_local_hydration_direct_verbatim_transitive_kind_and_fallback_guard() {
        let dir = tempfile::tempdir().unwrap();
        let deps = dir.path().join("deps");
        fs::create_dir_all(&deps).unwrap();
        let dag = DagStore::new(dir.path().join("dag"));

        // Transitive leaf A (.rlib + .rmeta stubs)
        let a_rlib_path = deps.join("liba-111.rlib");
        let a_rmeta_path = deps.join("liba-111.rmeta");
        let a_rlib_stub = write_stub_with_mtime(&a_rlib_path, b"a-rlib-bytes", false, None);
        let a_rmeta_stub = write_stub_with_mtime(&a_rmeta_path, b"a-rmeta-bytes", false, None);
        dag.record(&a_rlib_stub.digest, &[]).unwrap();
        dag.record(&a_rmeta_stub.digest, &[]).unwrap();
        dag.record_bidirectional_pair(
            "liba-111.rlib",
            &a_rlib_stub.digest,
            "liba-111.rmeta",
            &a_rmeta_stub.digest,
        )
        .unwrap();

        // Direct extern B (.rlib + companion .rmeta stubs), depending on A via pipelined .rmeta edge
        let b_rlib_path = deps.join("libb-222.rlib");
        let b_rmeta_path = deps.join("libb-222.rmeta");
        let b_rlib_stub = write_stub_with_mtime(&b_rlib_path, b"b-rlib-bytes", false, None);
        let b_rmeta_stub = write_stub_with_mtime(&b_rmeta_path, b"b-rmeta-bytes", false, None);
        dag.record(
            &b_rlib_stub.digest,
            &[DepEntry {
                filename: "liba-111.rmeta".to_string(),
                digest: a_rmeta_stub.digest.clone(),
                artifact_kind: ArtifactKind::Rmeta,
            }],
        )
        .unwrap();
        dag.record(
            &b_rmeta_stub.digest,
            &[DepEntry {
                filename: "liba-111.rlib".to_string(),
                digest: a_rlib_stub.digest.clone(),
                artifact_kind: ArtifactKind::Rlib,
            }],
        )
        .unwrap();
        dag.record_bidirectional_pair(
            "libb-222.rlib",
            &b_rlib_stub.digest,
            "libb-222.rmeta",
            &b_rmeta_stub.digest,
        )
        .unwrap();

        // Unrelated stub in deps/ (must NOT be touched when closure is complete!)
        let unrelated_path = deps.join("libunrelated-999.rlib");
        let _unrelated_stub =
            write_stub_with_mtime(&unrelated_path, b"unrelated-rlib-bytes", false, None);

        // Rule 1 & 2: Non-linking run with direct --extern libb-222.rlib and transitive liba-111.rlib edge:
        // Direct --extern B is hydrated verbatim as libb-222.rlib (NOT substituted with .rmeta),
        // and transitive dependency via b_rlib -> wait: let's test transitive .rlib -> .rmeta preference
        // using a second direct extern C whose DAG records liba-111.rlib!
        let c_rlib_path = deps.join("libc-333.rlib");
        let c_rlib_stub = write_stub_with_mtime(&c_rlib_path, b"c-rlib-bytes", false, None);
        dag.record(
            &c_rlib_stub.digest,
            &[DepEntry {
                filename: "liba-111.rlib".to_string(),
                digest: a_rlib_stub.digest.clone(),
                artifact_kind: ArtifactKind::Rlib,
            }],
        )
        .unwrap();

        let non_linking_parsed = ParsedLocalInputs {
            direct_externs: vec![c_rlib_path.clone()],
            search_dirs: vec![deps.clone()],
            is_linking: false,
            has_untracked_externs: false,
        };
        let non_linking_plan = plan_local_hydration(&non_linking_parsed, &dag, None).await;
        assert!(!non_linking_plan.used_search_dir_fallback);
        let non_linking_paths: Vec<PathBuf> = non_linking_plan
            .targets
            .iter()
            .map(|t| t.path.clone())
            .collect();
        // Direct libc-333.rlib verbatim + transitive liba-111.rmeta preferred over liba-111.rlib,
        // and unrelated stub untouched.
        assert_eq!(non_linking_paths, vec![c_rlib_path.clone(), a_rmeta_path.clone()]);

        // Rule 1 & 3: Linking run with direct --extern libb-222.rlib (which has companion .rmeta
        // and transitive pipelined .rmeta edge to A):
        // Direct B includes libb-222.rlib + companion libb-222.rmeta,
        // transitive .rmeta edge upgrades to liba-111.rlib + companion liba-111.rmeta,
        // and used_search_dir_fallback == false (unrelated stub untouched!).
        let linking_parsed = ParsedLocalInputs {
            direct_externs: vec![b_rlib_path.clone()],
            search_dirs: vec![deps.clone()],
            is_linking: true,
            has_untracked_externs: false,
        };
        let linking_plan = plan_local_hydration(&linking_parsed, &dag, None).await;
        assert!(!linking_plan.used_search_dir_fallback);
        let linking_paths: Vec<PathBuf> = linking_plan
            .targets
            .iter()
            .map(|t| t.path.clone())
            .collect();
        assert_eq!(
            linking_paths,
            vec![
                b_rlib_path.clone(),
                b_rmeta_path.clone(),
                a_rlib_path.clone(),
                a_rmeta_path.clone(),
            ]
        );

        // Rule 4a: Missing DagStore entry on a direct REAL file triggers -L scan fallback
        let real_unknown_path = deps.join("libreal_nodag-444.rlib");
        write_real_file(&real_unknown_path, b"real bytes with no dag entry");
        let missing_dag_parsed = ParsedLocalInputs {
            direct_externs: vec![real_unknown_path],
            search_dirs: vec![deps.clone()],
            is_linking: true,
            has_untracked_externs: false,
        };
        let missing_dag_plan = plan_local_hydration(&missing_dag_parsed, &dag, None).await;
        assert!(missing_dag_plan.used_search_dir_fallback);
        assert!(
            missing_dag_plan
                .targets
                .iter()
                .any(|t| t.path == unrelated_path)
        );

        // Rule 4b: has_untracked_externs == true triggers -L scan fallback
        let untracked_parsed = ParsedLocalInputs {
            direct_externs: vec![c_rlib_path],
            search_dirs: vec![deps],
            is_linking: false,
            has_untracked_externs: true,
        };
        let untracked_plan = plan_local_hydration(&untracked_parsed, &dag, None).await;
        assert!(untracked_plan.used_search_dir_fallback);
        assert!(
            untracked_plan
                .targets
                .iter()
                .any(|t| t.path == unrelated_path)
        );
    }

    #[test]
    fn resolve_real_rustdoc_skips_wrapper_symlink_and_honors_env() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let config = Config {
            data_dir: Some(data_dir),
            ..Default::default()
        };

        let bin_dir = config.client_bin_dir();
        fs::create_dir_all(&bin_dir).unwrap();
        let self_exe = dir.path().join("shardc");
        fs::write(&self_exe, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&self_exe, fs::Permissions::from_mode(0o755)).unwrap();

        let wrapper_symlink = bin_dir.join("shardc-rustdoc");
        symlink(&self_exe, &wrapper_symlink).unwrap();

        let real_dir = dir.path().join("real-toolchain/bin");
        fs::create_dir_all(&real_dir).unwrap();
        let real_rustdoc = real_dir.join("rustdoc");
        fs::write(&real_rustdoc, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&real_rustdoc, fs::Permissions::from_mode(0o755)).unwrap();

        let explicit_rustdoc = dir.path().join("custom/rustdoc-alt");
        fs::create_dir_all(explicit_rustdoc.parent().unwrap()).unwrap();
        fs::write(&explicit_rustdoc, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&explicit_rustdoc, fs::Permissions::from_mode(0o755)).unwrap();

        // Also place a wrapper-named symlink named "rustdoc" in a higher-precedence PATH dir
        // that points to self_exe -> must be skipped!
        let fake_path_dir = dir.path().join("fake-bin");
        fs::create_dir_all(&fake_path_dir).unwrap();
        let wrapper_as_rustdoc = fake_path_dir.join("rustdoc");
        symlink(&self_exe, &wrapper_as_rustdoc).unwrap();

        let path_env = std::env::join_paths([&bin_dir, &fake_path_dir, &real_dir]).unwrap();

        // 1. Non-wrapper SHARDC_REAL_RUSTDOC is honored directly.
        let resolved_explicit = resolve_real_rustdoc_with_env(
            &config,
            dir.path(),
            Some(explicit_rustdoc.as_os_str()),
            Some(&path_env),
            &self_exe,
        );
        assert_eq!(resolved_explicit, explicit_rustdoc);

        // 2. Wrapper SHARDC_REAL_RUSTDOC is ignored and PATH scan skips wrapper to find real rustdoc.
        let resolved_skip_wrapper_env = resolve_real_rustdoc_with_env(
            &config,
            dir.path(),
            Some(wrapper_symlink.as_os_str()),
            Some(&path_env),
            &self_exe,
        );
        assert_eq!(resolved_skip_wrapper_env, real_rustdoc);

        // 3. No SHARDC_REAL_RUSTDOC -> PATH scan skips wrapper symlink / self_exe and finds real rustdoc.
        let resolved_from_path =
            resolve_real_rustdoc_with_env(&config, dir.path(), None, Some(&path_env), &self_exe);
        assert_eq!(resolved_from_path, real_rustdoc);
    }

    #[test]
    fn resolve_real_rustdoc_skips_kache_rustdoc_shim() {
        let dir = tempfile::tempdir().unwrap();
        let config = Config {
            data_dir: Some(dir.path().join("data")),
            ..Default::default()
        };
        let self_exe = dir.path().join("shardc");
        fs::write(&self_exe, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&self_exe, fs::Permissions::from_mode(0o755)).unwrap();

        let kache_shims = dir.path().join("home/.local/lib/kache/shims");
        let kache_host_shims = dir.path().join("home/.local/lib/kache/shims-host");
        let kache_bin_dir = dir.path().join("kache_bin");
        let sym_dir = dir.path().join("sym");
        let real_dir = dir.path().join("real-toolchain/bin");
        for d in [&kache_shims, &kache_host_shims, &kache_bin_dir, &sym_dir, &real_dir] {
            fs::create_dir_all(d).unwrap();
        }

        let kache_bin = kache_bin_dir.join("kache");
        fs::write(&kache_bin, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&kache_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let kache_rustdoc = kache_shims.join("rustdoc");
        for shim in [&kache_rustdoc, &kache_host_shims.join("rustdoc")] {
            fs::write(shim, b"#!/bin/sh\nexit 0\n").unwrap();
            fs::set_permissions(shim, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let sym_rustdoc = sym_dir.join("rustdoc");
        symlink(&kache_bin, &sym_rustdoc).unwrap();

        let real_rustdoc = real_dir.join("rustdoc");
        fs::write(&real_rustdoc, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&real_rustdoc, fs::Permissions::from_mode(0o755)).unwrap();

        let path_env =
            std::env::join_paths([&kache_shims, &kache_host_shims, &sym_dir, &real_dir]).unwrap();

        // 1. SHARDC_REAL_RUSTDOC pointing to kache shim is skipped; PATH skips kache shims too.
        assert_eq!(
            resolve_real_rustdoc_with_env(
                &config,
                dir.path(),
                Some(kache_rustdoc.as_os_str()),
                Some(&path_env),
                &self_exe,
            ),
            real_rustdoc
        );

        // 2. SHARDC_REAL_RUSTDOC symlinked to kache binary is skipped.
        assert_eq!(
            resolve_real_rustdoc_with_env(
                &config,
                dir.path(),
                Some(sym_rustdoc.as_os_str()),
                Some(&path_env),
                &self_exe,
            ),
            real_rustdoc
        );

        // 3. No SHARDC_REAL_RUSTDOC -> PATH skips kache shims and resolves real rustdoc.
        assert_eq!(
            resolve_real_rustdoc_with_env(&config, dir.path(), None, Some(&path_env), &self_exe),
            real_rustdoc
        );
    }

    #[tokio::test]
    async fn run_hydrate_recursively_hydrates_target_dir_and_preserves_mtime() {
        use crate::cas::encode_blob_chunks;
        use crate::proto::cas_service_server::{CasService, CasServiceServer};
        use crate::proto::{
            BatchDownloadBlobEvent, BatchDownloadBlobsRequest, BatchUploadBlobsResponse,
            BlobChunk, DownloadBlobRequest, FindMissingBlobsRequest, FindMissingBlobsResponse,
            UploadBlobResponse, batch_download_blob_event,
        };
        use tokio::net::TcpListener;
        use tokio::sync::mpsc;
        use tonic::transport::server::TcpIncoming;

        #[derive(Clone)]
        struct MockHydrateCas {
            blobs: Arc<HashMap<String, Vec<u8>>>,
        }

        #[tonic::async_trait]
        impl CasService for MockHydrateCas {
            async fn find_missing_blobs(
                &self,
                _request: tonic::Request<FindMissingBlobsRequest>,
            ) -> Result<tonic::Response<FindMissingBlobsResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn upload_blob(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<UploadBlobResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            type UploadBlobLiveStream = tokio_stream::wrappers::ReceiverStream<
                Result<crate::proto::UploadBlobLiveAck, tonic::Status>,
            >;

            async fn upload_blob_live(
                &self,
                _request: tonic::Request<tonic::Streaming<crate::proto::BlobChunk>>,
            ) -> Result<tonic::Response<Self::UploadBlobLiveStream>, tonic::Status> {
                Err(tonic::Status::unimplemented(
                    "UploadBlobLive not implemented",
                ))
            }

            type DownloadBlobStream =
                tokio_stream::wrappers::ReceiverStream<Result<BlobChunk, tonic::Status>>;

            async fn download_blob(
                &self,
                _request: tonic::Request<DownloadBlobRequest>,
            ) -> Result<tonic::Response<Self::DownloadBlobStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn batch_upload_blobs(
                &self,
                _request: tonic::Request<tonic::Streaming<BlobChunk>>,
            ) -> Result<tonic::Response<BatchUploadBlobsResponse>, tonic::Status> {
                Err(tonic::Status::unimplemented("unused"))
            }

            type BatchDownloadBlobsStream = tokio_stream::wrappers::ReceiverStream<
                Result<BatchDownloadBlobEvent, tonic::Status>,
            >;

            async fn batch_download_blobs(
                &self,
                request: tonic::Request<BatchDownloadBlobsRequest>,
            ) -> Result<tonic::Response<Self::BatchDownloadBlobsStream>, tonic::Status> {
                let digests = request.into_inner().digests;
                let blobs = Arc::clone(&self.blobs);
                let (tx, rx) = mpsc::channel(16);
                tokio::spawn(async move {
                    for digest in digests {
                        if let Some(bytes) = blobs.get(&digest) {
                            let chunks = encode_blob_chunks(&digest, bytes).unwrap();
                            for c in chunks {
                                let _ = tx
                                    .send(Ok(BatchDownloadBlobEvent {
                                        event: Some(batch_download_blob_event::Event::Chunk(c)),
                                    }))
                                    .await;
                            }
                        } else {
                            let _ = tx
                                .send(Ok(BatchDownloadBlobEvent {
                                    event: Some(
                                        batch_download_blob_event::Event::NotFoundDigest(digest),
                                    ),
                                }))
                                .await;
                        }
                    }
                });
                Ok(tonic::Response::new(
                    tokio_stream::wrappers::ReceiverStream::new(rx),
                ))
            }

            async fn renew_session_lease(
                &self,
                _request: tonic::Request<crate::proto::RenewSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::RenewSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn release_session_lease(
                &self,
                _request: tonic::Request<crate::proto::ReleaseSessionLeaseRequest>,
            ) -> Result<tonic::Response<crate::proto::ReleaseSessionLeaseResponse>, tonic::Status>
            {
                Err(tonic::Status::unimplemented("unused"))
            }

            async fn get_presigned_download_urls(
                &self,
                _request: tonic::Request<crate::proto::GetPresignedDownloadUrlsRequest>,
            ) -> Result<
                tonic::Response<crate::proto::GetPresignedDownloadUrlsResponse>,
                tonic::Status,
            > {
                Err(tonic::Status::unimplemented(
                    "presigned S3 CAS RPC not implemented",
                ))
            }

            async fn request_presigned_upload_urls(
                &self,
                _request: tonic::Request<crate::proto::RequestPresignedUploadUrlsRequest>,
            ) -> Result<
                tonic::Response<crate::proto::RequestPresignedUploadUrlsResponse>,
                tonic::Status,
            > {
                Err(tonic::Status::unimplemented(
                    "presigned S3 CAS RPC not implemented",
                ))
            }

            async fn confirm_presigned_uploads(
                &self,
                _request: tonic::Request<crate::proto::ConfirmPresignedUploadsRequest>,
            ) -> Result<
                tonic::Response<crate::proto::ConfirmPresignedUploadsResponse>,
                tonic::Status,
            > {
                Err(tonic::Status::unimplemented(
                    "presigned S3 CAS RPC not implemented",
                ))
            }
        }

        let top_bytes = b"top-level-hardlink-like-rlib-bytes".to_vec();
        let top_digest = blake3::hash(&top_bytes).to_hex().to_string();
        let nested_bytes = b"nested-deps-rmeta-bytes".to_vec();
        let nested_digest = blake3::hash(&nested_bytes).to_hex().to_string();

        let mut blob_map = HashMap::new();
        blob_map.insert(top_digest, top_bytes.clone());
        blob_map.insert(nested_digest, nested_bytes.clone());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let coord_url = format!("http://{}", listener.local_addr().unwrap());
        let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
        let mock_cas = MockHydrateCas {
            blobs: Arc::new(blob_map),
        };
        let server_task = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(CasServiceServer::new(mock_cas))
                .serve_with_incoming(incoming)
                .await
                .unwrap();
        });

        let dir = tempfile::tempdir().unwrap();
        let target_dir = dir.path().join("target/shardc/debug");
        let deps_dir = target_dir.join("deps");
        fs::create_dir_all(&deps_dir).unwrap();

        let real_file = deps_dir.join("libreal.d");
        write_real_file(&real_file, b"real dep info");

        let t_top = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_100);
        let t_nested = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_200);

        let top_stub = target_dir.join("libtop.rlib");
        let nested_stub = deps_dir.join("libnested.rmeta");
        write_stub_with_mtime(&top_stub, &top_bytes, false, Some(t_top));
        write_stub_with_mtime(&nested_stub, &nested_bytes, false, Some(t_nested));

        let exact_top_mtime = fs::metadata(&top_stub).unwrap().modified().unwrap();
        let exact_nested_mtime = fs::metadata(&nested_stub).unwrap().modified().unwrap();

        let mut config = Config {
            data_dir: Some(dir.path().join("data")),
            ..Default::default()
        };
        config.client.coordinator_url = coord_url;
        config.client.daemon_socket = Some(dir.path().join("no-daemon.sock"));

        // 1. Hydrates both stubs and preserves exact original mtime.
        let code = run_hydrate(&config, Some(&target_dir), false, false, dir.path())
            .await
            .unwrap();
        assert_eq!(code, 0);
        assert_eq!(fs::read(&top_stub).unwrap(), top_bytes);
        assert_eq!(fs::read(&nested_stub).unwrap(), nested_bytes);
        assert_eq!(fs::read(&real_file).unwrap(), b"real dep info");
        assert_eq!(fs::metadata(&top_stub).unwrap().modified().unwrap(), exact_top_mtime);
        assert_eq!(
            fs::metadata(&nested_stub).unwrap().modified().unwrap(),
            exact_nested_mtime
        );

        // 2. Missing CAS blob returns non-zero (1) and cleans up the stale stub.
        let missing_stub = deps_dir.join("libmissing.rlib");
        write_stub_with_mtime(&missing_stub, b"not-in-cas-bytes", false, None);
        let missing_code = run_hydrate(&config, Some(&target_dir), false, false, dir.path())
            .await
            .unwrap();
        assert_ne!(missing_code, 0);
        assert!(!missing_stub.exists());

        // 3. Symlinked root directory resolves and hydrates stubs, while nested symlinks are ignored.
        let sym_target_dir = dir.path().join("sym-target");
        fs::create_dir_all(&sym_target_dir).unwrap();
        let sym_stub = sym_target_dir.join("libtop_via_sym.rlib");
        write_stub_with_mtime(&sym_stub, &top_bytes, false, Some(t_top));
        let nested_outside_dir = dir.path().join("outside-dir");
        fs::create_dir_all(&nested_outside_dir).unwrap();
        let outside_stub = nested_outside_dir.join("liboutside.rlib");
        write_stub_with_mtime(&outside_stub, &nested_bytes, false, None);
        symlink(&nested_outside_dir, sym_target_dir.join("nested-link")).unwrap();
        let root_symlink = dir.path().join("target-link");
        symlink(&sym_target_dir, &root_symlink).unwrap();

        let sym_code = run_hydrate(&config, Some(&root_symlink), false, false, dir.path())
            .await
            .unwrap();
        assert_eq!(sym_code, 0);
        assert_eq!(fs::read(&sym_stub).unwrap(), top_bytes);
        assert!(read_stub_file(&outside_stub).unwrap().is_some());

        server_task.abort();
    }

    #[tokio::test]
    async fn run_hydrate_quiet_returns_zero_for_missing_dir_and_empty_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let mut config = Config {
            data_dir: Some(tmp.path().join("data")),
            ..Default::default()
        };
        config.client.daemon_socket = Some(tmp.path().join("missing.sock"));

        let missing = tmp.path().join("does-not-exist");
        assert_eq!(run_hydrate_quiet(&config, &missing).await.unwrap(), 0);

        let empty = tmp.path().join("empty-target");
        fs::create_dir_all(&empty).unwrap();
        assert_eq!(run_hydrate_quiet(&config, &empty).await.unwrap(), 0);
    }

    #[test]
    fn is_rustdoc_fast_probe_skips_two_arg_flag_values() {
        assert!(is_rustdoc_fast_probe(&vec_args(&["--version"])));
        assert!(is_rustdoc_fast_probe(&vec_args(&["--help"])));
        assert!(!is_rustdoc_fast_probe(&vec_args(&[
            "--test",
            "--test-args",
            "--help",
            "src/lib.rs",
        ])));
        assert!(!is_rustdoc_fast_probe(&vec_args(&[
            "--crate-name",
            "foo",
            "--test",
            "--test-args",
            "-V",
        ])));
        assert!(!is_rustdoc_fast_probe(&vec_args(&[
            "--test",
            "--",
            "--help",
        ])));
    }

    #[test]
    fn cleanup_stale_stubs_deletes_missing_batch_and_paired_siblings_safely() {
        let dir = tempfile::tempdir().unwrap();
        let deps = dir.path().join("deps");
        fs::create_dir_all(&deps).unwrap();
        let dag = DagStore::new(dir.path().join("dag"));

        // 1. Evicted .rlib stub + paired .rmeta stub via DagStore pair record.
        let p1_rlib = deps.join("libone-111.rlib");
        let p1_rmeta = deps.join("libone-111.rmeta");
        let p1_rlib_stub = write_stub_with_mtime(&p1_rlib, b"one-rlib-v1", false, None);
        let p1_rmeta_stub = write_stub_with_mtime(&p1_rmeta, b"one-rmeta-v1", false, None);
        dag.record_bidirectional_pair(
            "libone-111.rlib",
            &p1_rlib_stub.digest,
            "libone-111.rmeta",
            &p1_rmeta_stub.digest,
        )
        .unwrap();

        // 2. Evicted .rlib stub + paired .rmeta stub via stem matching (no DagStore pair record).
        let p2_rlib = deps.join("libtwo-222.rlib");
        let p2_rmeta = deps.join("libtwo-222.rmeta");
        let p2_rlib_stub = write_stub_with_mtime(&p2_rlib, b"two-rlib-v1", false, None);
        let _p2_rmeta_stub = write_stub_with_mtime(&p2_rmeta, b"two-rmeta-v1", false, None);

        // 3. Already-hydrated real .rlib (plus a real .rmeta sibling) — must NEVER be deleted.
        let p3_rlib = deps.join("libthree-333.rlib");
        let p3_rmeta = deps.join("libthree-333.rmeta");
        let p3_old_digest = blake3::hash(b"three-old-stub").to_hex().to_string();
        write_real_file(&p3_rlib, b"real hydrated libthree payload bytes");
        write_real_file(&p3_rmeta, b"real hydrated libthree rmeta bytes");

        // 4. Stub whose digest was replaced by a newer build (plus a newer sibling .rmeta) —
        // must NEVER be deleted or trigger stem-matching on its sibling!
        let p4_rlib = deps.join("libfour-444.rlib");
        let p4_rmeta = deps.join("libfour-444.rmeta");
        let p4_old_digest = blake3::hash(b"four-old-stub").to_hex().to_string();
        let p4_new_rlib_stub = write_stub_with_mtime(&p4_rlib, b"four-rlib-v2-rebuilt", false, None);
        let p4_new_rmeta_stub =
            write_stub_with_mtime(&p4_rmeta, b"four-rmeta-v2-rebuilt", false, None);

        // 5. Evicted .rlib stub with a DagStore pair record whose sibling .rmeta was rebuilt with
        // a NEW digest — must delete the evicted .rlib, and must NEVER fall through to stem
        // matching to delete the rebuilt .rmeta!
        let p5_rlib = deps.join("libfive-555.rlib");
        let p5_rmeta = deps.join("libfive-555.rmeta");
        let p5_rlib_stub = write_stub_with_mtime(&p5_rlib, b"five-rlib-v1", false, None);
        let p5_old_rmeta_digest = blake3::hash(b"five-rmeta-v1").to_hex().to_string();
        dag.record_rmeta_pair(&p5_rlib_stub.digest, "libfive-555.rmeta", &p5_old_rmeta_digest)
            .unwrap();
        let p5_new_rmeta_stub =
            write_stub_with_mtime(&p5_rmeta, b"five-rmeta-v2-rebuilt", false, None);

        // 6. Evicted .rmeta stub + paired .rlib stub via stem matching (no DagStore pair record).
        let p6_rmeta = deps.join("libsix-666.rmeta");
        let p6_rlib = deps.join("libsix-666.rlib");
        let p6_rmeta_stub = write_stub_with_mtime(&p6_rmeta, b"six-rmeta-v1", false, None);
        let _p6_rlib_stub = write_stub_with_mtime(&p6_rlib, b"six-rlib-v1", false, None);

        let missing = vec![
            (p1_rlib_stub.digest.clone(), p1_rlib.clone()),
            (p2_rlib_stub.digest.clone(), p2_rlib.clone()),
            (p3_old_digest, p3_rlib.clone()),
            (p4_old_digest, p4_rlib.clone()),
            (p5_rlib_stub.digest.clone(), p5_rlib.clone()),
            (p6_rmeta_stub.digest.clone(), p6_rmeta.clone()),
            ("deadbeef".repeat(8), PathBuf::new()),
        ];

        let report = cleanup_stale_stubs(&missing, &dag);

        let mut expected_deleted = vec![
            p1_rlib.clone(),
            p1_rmeta.clone(),
            p2_rlib.clone(),
            p2_rmeta.clone(),
            p5_rlib.clone(),
            p6_rmeta.clone(),
            p6_rlib.clone(),
        ];
        expected_deleted.sort();
        assert_eq!(report.deleted_paths, expected_deleted);

        // All stale stubs + paired siblings removed in one pass.
        assert!(!p1_rlib.exists());
        assert!(!p1_rmeta.exists());
        assert!(!p2_rlib.exists());
        assert!(!p2_rmeta.exists());
        assert!(!p5_rlib.exists());
        assert!(!p6_rmeta.exists());
        assert!(!p6_rlib.exists());

        // Real hydrated files and rebuilt stubs remain untouched.
        assert!(p3_rlib.exists());
        assert!(p3_rmeta.exists());
        assert_eq!(
            read_stub_file(&p4_rlib).unwrap().unwrap().digest,
            p4_new_rlib_stub.digest
        );
        assert_eq!(
            read_stub_file(&p4_rmeta).unwrap().unwrap().digest,
            p4_new_rmeta_stub.digest
        );
        assert_eq!(
            read_stub_file(&p5_rmeta).unwrap().unwrap().digest,
            p5_new_rmeta_stub.digest
        );

        // Diagnostic preserves "missing CAS stub", lists deleted stubs, and mentions cas_max_bytes.
        let diag = format_evicted_stubs_error(&missing, &report);
        assert!(diag.contains("missing CAS stub"));
        assert!(diag.contains("removed 7 stale stub(s):"));
        assert!(diag.contains("cas_max_bytes"));
        assert!(diag.contains(&p1_rlib_stub.digest));

        // format_missing_stubs_error delegates cleanly without a "removed ..." section.
        let compat_diag = format_missing_stubs_error(&missing);
        assert!(compat_diag.contains("missing CAS stub"));
        assert!(!compat_diag.contains("removed "));
    }

    #[tokio::test]
    async fn scan_dirs_for_stubs_non_recursive_skips_rcgu_o_stubs() {
        let dir = tempfile::tempdir().unwrap();
        let deps = dir.path().join("deps");
        fs::create_dir_all(&deps).unwrap();

        let rlib = deps.join("libfoo-abc.rlib");
        let rmeta = deps.join("libfoo-abc.rmeta");
        let rcgu = deps.join("foo-abc.cgu0.rcgu.o");
        write_stub_with_mtime(&rlib, b"foo-rlib-bytes", false, None);
        write_stub_with_mtime(&rmeta, b"foo-rmeta-bytes", false, None);
        write_stub_with_mtime(&rcgu, b"foo-rcgu-o-bytes", false, None);

        let scanned = scan_dirs_for_stubs_non_recursive(std::slice::from_ref(&deps)).await;
        let paths: Vec<PathBuf> = scanned.into_iter().map(|t| t.path).collect();
        assert_eq!(paths, vec![rlib, rmeta]);
    }

    #[test]
    fn cleanup_stale_stubs_removes_sibling_rcgu_o_stubs_but_preserves_other_crates() {
        let dir = tempfile::tempdir().unwrap();
        let deps = dir.path().join("deps");
        fs::create_dir_all(&deps).unwrap();
        let dag = DagStore::new(dir.path().join("dag"));

        let foo_rlib = deps.join("libfoo-abc.rlib");
        let foo_rmeta = deps.join("libfoo-abc.rmeta");
        let foo_cgu0 = deps.join("foo-abc.cgu0.rcgu.o");
        let foo_cgu1 = deps.join("foo-abc.cgu1.rcgu.o");
        let foo_cgu2_real = deps.join("foo-abc.cgu2.rcgu.o");
        let bar_cgu0 = deps.join("bar-def.cgu0.rcgu.o");

        let foo_rlib_stub = write_stub_with_mtime(&foo_rlib, b"foo-rlib-v1", false, None);
        let _foo_rmeta_stub = write_stub_with_mtime(&foo_rmeta, b"foo-rmeta-v1", false, None);
        let _foo_cgu0_stub = write_stub_with_mtime(&foo_cgu0, b"foo-cgu0-v1", false, None);
        let _foo_cgu1_stub = write_stub_with_mtime(&foo_cgu1, b"foo-cgu1-v1", false, None);
        write_real_file(&foo_cgu2_real, b"real-non-stub-cgu2-object-bytes");
        let _bar_cgu0_stub = write_stub_with_mtime(&bar_cgu0, b"bar-cgu0-v1", false, None);

        let report = cleanup_stale_stubs(&[(foo_rlib_stub.digest, foo_rlib.clone())], &dag);
        let mut expected_deleted = vec![
            foo_cgu0.clone(),
            foo_cgu1.clone(),
            foo_rlib.clone(),
            foo_rmeta.clone(),
        ];
        expected_deleted.sort();
        assert_eq!(report.deleted_paths, expected_deleted);

        assert!(!foo_rlib.exists());
        assert!(!foo_rmeta.exists());
        assert!(!foo_cgu0.exists());
        assert!(!foo_cgu1.exists());
        assert!(foo_cgu2_real.exists());
        assert!(read_stub_file(&bar_cgu0).unwrap().is_some());
    }

    #[test]
    fn format_hydration_reason_mappings() {
        assert_eq!(
            format_hydration_reason("build script"),
            "build script (runs locally)"
        );
        assert_eq!(
            format_hydration_reason("test_manifest_env_dep:CARGO_MANIFEST_DIR"),
            "test uses env!(\"CARGO_MANIFEST_DIR\")"
        );
        assert_eq!(
            format_hydration_reason("test_manifest_env_dep:CARGO_MANIFEST_PATH"),
            "test uses env!(\"CARGO_MANIFEST_PATH\")"
        );
        assert_eq!(
            format_hydration_reason("manifest_env_dep:CARGO_MANIFEST_DIR"),
            "crate uses env!(\"CARGO_MANIFEST_DIR\")"
        );
        assert_eq!(
            format_hydration_reason("manifest_env_dep:CARGO_MANIFEST_PATH"),
            "crate uses env!(\"CARGO_MANIFEST_PATH\")"
        );
        assert_eq!(
            format_hydration_reason("remote_link_disabled"),
            "remote linking disabled (thin ./target off)"
        );
        assert_eq!(
            format_hydration_reason("shardable_local_link"),
            "local linking required (custom linker or unsupported crate type)"
        );
        assert_eq!(
            format_hydration_reason("local_link_cgu_sharded"),
            "local linking after CGU sharding"
        );
        assert_eq!(format_hydration_reason("rustdoc"), "rustdoc (runs locally)");
        assert_eq!(
            format_hydration_reason("excluded crate"),
            "excluded via client.exclude_crates"
        );
        assert_eq!(
            format_hydration_reason("unsupported codegen flag"),
            "unsupported -C codegen flag (e.g. incremental)"
        );
        assert_eq!(
            format_hydration_reason("proc_macro_external_dylib"),
            "proc-macro links external shared library"
        );
        assert_eq!(
            format_hydration_reason("no_compatible_link_worker"),
            "no compatible remote link worker online"
        );
        assert_eq!(
            format_hydration_reason("dag_closure_incomplete"),
            "incomplete dependency DAG metadata"
        );
        assert_eq!(
            format_hydration_reason("ineligible_remote_link_target"),
            "target not eligible for remote linking"
        );
        assert_eq!(
            format_hydration_reason("darwin_debuginfo_local_link"),
            "macOS debuginfo link (runs locally; use --release or debuginfo=0 for remote linking)"
        );
        assert_eq!(
            format_hydration_reason("materialize_env_dep_mismatch"),
            "compile-time env var mismatch"
        );
        assert_eq!(
            format_hydration_reason("compile_error_local_fallback"),
            "compile error local retry"
        );
        assert_eq!(
            format_hydration_reason("darwin_rustdoc_debuginfo_local"),
            "macOS rustdoc --test with debuginfo (runs locally)"
        );
        assert_eq!(
            format_hydration_reason("shadow_proc_macro_cas_evicted"),
            "shadow proc-macro evicted from cache"
        );
        assert_eq!(
            format_hydration_reason("shadow_svh_mismatch_local_fallback"),
            "shadow proc-macro SVH mismatch (runs locally)"
        );
        assert_eq!(format_hydration_reason(""), "local fallback");
        assert_eq!(format_hydration_reason("  custom_reason  "), "custom_reason");
    }

    #[test]
    fn format_hydration_reason_covers_baked_path_reasons() {
        assert_eq!(
            format_hydration_reason("out_dir_path_baked_in_output"),
            "compiled output embeds OUT_DIR path"
        );
        assert_eq!(
            format_hydration_reason("src_dir_path_baked_in_output"),
            "compiled output embeds CARGO_MANIFEST_DIR path"
        );
    }

    #[test]
    fn append_and_load_hydration_why_report_groups_and_sorts_by_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target/shardc");
        fs::create_dir_all(&target).unwrap();

        // 0-byte record is a no-op and must not create the file.
        append_hydration_event(
            &target,
            &HydrationEventRecord {
                ts_unix_ms: 1,
                run_id: Some("run-1".to_string()),
                crate_name: "noop".to_string(),
                crate_kind: "bin".to_string(),
                reason: "noop".to_string(),
                hydrated_count: 0,
                hydrated_bytes: 0,
            },
        );
        assert!(!target.join(HYDRATION_LOG_FILENAME).exists());

        append_hydration_event(
            &target,
            &HydrationEventRecord {
                ts_unix_ms: 10,
                run_id: Some("run-1".to_string()),
                crate_name: "alpha".to_string(),
                crate_kind: "test".to_string(),
                reason: format_hydration_reason("test_manifest_env_dep:CARGO_MANIFEST_DIR"),
                hydrated_count: 2,
                hydrated_bytes: 1_000,
            },
        );
        append_hydration_event(
            &target,
            &HydrationEventRecord {
                ts_unix_ms: 20,
                run_id: Some("run-1".to_string()),
                crate_name: "alpha".to_string(),
                crate_kind: "test".to_string(),
                reason: format_hydration_reason("test_manifest_env_dep:CARGO_MANIFEST_DIR"),
                hydrated_count: 3,
                hydrated_bytes: 2_500,
            },
        );
        append_hydration_event(
            &target,
            &HydrationEventRecord {
                ts_unix_ms: 30,
                run_id: Some("run-1".to_string()),
                crate_name: "beta".to_string(),
                crate_kind: "bin".to_string(),
                reason: format_hydration_reason("shardable_local_link"),
                hydrated_count: 4,
                hydrated_bytes: 10_000,
            },
        );
        append_hydration_event(
            &target,
            &HydrationEventRecord {
                ts_unix_ms: 40,
                run_id: Some("run-2".to_string()),
                crate_name: "gamma".to_string(),
                crate_kind: "bin".to_string(),
                reason: "other".to_string(),
                hydrated_count: 1,
                hydrated_bytes: 50_000,
            },
        );
        append_hydration_event(
            &target,
            &HydrationEventRecord {
                ts_unix_ms: 50,
                run_id: None,
                crate_name: "legacy".to_string(),
                crate_kind: "bin".to_string(),
                reason: "legacy".to_string(),
                hydrated_count: 1,
                hydrated_bytes: 99_000,
            },
        );

        // Append a malformed line to ensure it's ignored gracefully.
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(target.join(HYDRATION_LOG_FILENAME))
            .unwrap();
        writeln!(f, "{{not valid json").unwrap();
        writeln!(f).unwrap();

        let all = load_hydration_why_report(&target, None);
        assert_eq!(all.entries.len(), 4);
        assert_eq!(all.total_hydrated_count, 11);
        assert_eq!(all.total_hydrated_bytes, 162_500);
        assert_eq!(all.entries[0].crate_name, "legacy");
        assert_eq!(all.entries[1].crate_name, "gamma");
        assert_eq!(all.entries[2].crate_name, "beta");
        assert_eq!(all.entries[3].crate_name, "alpha");
        assert_eq!(all.entries[3].events, 2);
        assert_eq!(all.entries[3].hydrated_count, 5);
        assert_eq!(all.entries[3].hydrated_bytes, 3_500);

        let run1 = load_hydration_why_report(&target, Some("run-1"));
        assert_eq!(run1.entries.len(), 2);
        assert_eq!(run1.total_hydrated_count, 9);
        assert_eq!(run1.total_hydrated_bytes, 13_500);
        assert_eq!(run1.entries[0].crate_name, "beta");
        assert_eq!(run1.entries[1].crate_name, "alpha");

        let rendered = format_hydration_why_report(&run1);
        assert!(rendered.contains("Hydrated "));
        assert!(rendered.contains("across 9 file(s)"));
        assert!(rendered.contains("1. beta (bin)"));
        assert!(rendered.contains("2. alpha (test)"));
    }

    #[test]
    fn format_cargo_hydration_summary_line_threshold_and_build_script_exclusion() {
        let target = PathBuf::from("/tmp/target/shardc");
        let empty = HydrationWhyReport {
            target_root: target.clone(),
            total_hydrated_count: 0,
            total_hydrated_bytes: 0,
            entries: Vec::new(),
        };
        assert_eq!(format_cargo_hydration_summary_line(&empty, true), None);

        // Large build.rs hydration alone does not trigger non-forced summary.
        let build_only = HydrationWhyReport {
            target_root: target.clone(),
            total_hydrated_count: 3,
            total_hydrated_bytes: 20 * 1024 * 1024,
            entries: vec![HydrationReasonSummaryRow {
                crate_name: "build_script_build".to_string(),
                crate_kind: "build.rs".to_string(),
                reason: "build script (runs locally)".to_string(),
                hydrated_count: 3,
                hydrated_bytes: 20 * 1024 * 1024,
                events: 1,
            }],
        };
        assert_eq!(format_cargo_hydration_summary_line(&build_only, false), None);
        let forced_build = format_cargo_hydration_summary_line(&build_only, true).unwrap();
        assert!(forced_build.contains("build_script_build: build script (runs locally)"));

        // Non-build.rs under 10 MiB does not trigger unless forced; >= 10 MiB triggers and
        // excludes build.rs from the top-2 detail list.
        let mixed_under = HydrationWhyReport {
            target_root: target.clone(),
            total_hydrated_count: 5,
            total_hydrated_bytes: 15 * 1024 * 1024,
            entries: vec![
                HydrationReasonSummaryRow {
                    crate_name: "build_script_build".to_string(),
                    crate_kind: "build.rs".to_string(),
                    reason: "build script (runs locally)".to_string(),
                    hydrated_count: 2,
                    hydrated_bytes: 12 * 1024 * 1024,
                    events: 1,
                },
                HydrationReasonSummaryRow {
                    crate_name: "small_test".to_string(),
                    crate_kind: "test".to_string(),
                    reason: "test uses env!(\"CARGO_MANIFEST_DIR\")".to_string(),
                    hydrated_count: 3,
                    hydrated_bytes: 3 * 1024 * 1024,
                    events: 1,
                },
            ],
        };
        assert_eq!(format_cargo_hydration_summary_line(&mixed_under, false), None);

        let over = HydrationWhyReport {
            target_root: target,
            total_hydrated_count: 10,
            total_hydrated_bytes: 26 * 1024 * 1024,
            entries: vec![
                HydrationReasonSummaryRow {
                    crate_name: "build_script_build".to_string(),
                    crate_kind: "build.rs".to_string(),
                    reason: "build script (runs locally)".to_string(),
                    hydrated_count: 2,
                    hydrated_bytes: 11 * 1024 * 1024,
                    events: 1,
                },
                HydrationReasonSummaryRow {
                    crate_name: "crate_a".to_string(),
                    crate_kind: "test".to_string(),
                    reason: "test uses env!(\"CARGO_MANIFEST_DIR\")".to_string(),
                    hydrated_count: 3,
                    hydrated_bytes: 6 * 1024 * 1024,
                    events: 1,
                },
                HydrationReasonSummaryRow {
                    crate_name: "crate_b".to_string(),
                    crate_kind: "bin".to_string(),
                    reason: "local linking required (custom linker or unsupported crate type)"
                        .to_string(),
                    hydrated_count: 3,
                    hydrated_bytes: 5 * 1024 * 1024,
                    events: 1,
                },
                HydrationReasonSummaryRow {
                    crate_name: "crate_c".to_string(),
                    crate_kind: "cdylib".to_string(),
                    reason: "excluded via client.exclude_crates".to_string(),
                    hydrated_count: 2,
                    hydrated_bytes: 4 * 1024 * 1024,
                    events: 1,
                },
            ],
        };
        let line = format_cargo_hydration_summary_line(&over, false).unwrap();
        assert!(line.contains("shardc: hydrated 26.00 MiB (10 files) for 4 local crate(s)"));
        assert!(line.contains("crate_a: test uses env!(\"CARGO_MANIFEST_DIR\"), crate_b: "));
        assert!(line.contains("+1 more"));
        assert!(!line.contains("build_script_build"));
        assert!(line.contains("Run `shardc hydrate --why` for details."));
    }

    #[test]
    fn resolve_hydration_log_target_root_handles_override_markers_and_structural_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let cargo_target = dir.path().join("target/shardc");
        let custom_target = dir.path().join("custom-out");
        let custom_deps = custom_target.join("debug/deps");
        fs::create_dir_all(&cargo_target).unwrap();
        fs::create_dir_all(&custom_deps).unwrap();
        fs::write(custom_target.join("CACHEDIR.TAG"), b"Signature").unwrap();

        // Hint inside CARGO_TARGET_DIR -> returns CARGO_TARGET_DIR.
        assert_eq!(
            resolve_hydration_log_target_root(
                Some(&cargo_target),
                Some(&cargo_target.join("debug/deps")),
            ),
            Some(cargo_target.clone())
        );

        // Hint outside CARGO_TARGET_DIR (explicit --target-dir) -> falls through to marker check.
        assert_eq!(
            resolve_hydration_log_target_root(Some(&cargo_target), Some(&custom_deps)),
            Some(custom_target.clone())
        );

        // Structural fallback when markers don't exist yet.
        let uninit_thin = dir.path().join("other/target/shardc/debug/deps");
        assert_eq!(
            resolve_hydration_log_target_root(None, Some(&uninit_thin)),
            Some(dir.path().join("other/target/shardc"))
        );

        // A repo root literally named `shardc` (without parent `target`) is NOT misidentified.
        let repo_named_shardc = dir.path().join("shardc/custom-out/debug/deps");
        assert_eq!(
            resolve_hydration_log_target_root(None, Some(&repo_named_shardc)),
            None
        );
        let repo_named_shardc_target = dir.path().join("shardc/target/debug/deps");
        assert_eq!(
            resolve_hydration_log_target_root(None, Some(&repo_named_shardc_target)),
            Some(dir.path().join("shardc/target"))
        );
    }

    #[test]
    fn strip_json_and_error_format_flags_removes_cargo_json_flags_before_dashdash() {
        let input = vec_args(&[
            "--crate-name",
            "dep_a",
            "--json=artifacts",
            "--json",
            "diagnostic-short",
            "--error-format=json",
            "--error-format",
            "json",
            "--extern",
            "foo=--json",
            "-C",
            "extra-filename=-123",
            "--",
            "--json",
            "--error-format=json",
        ]);
        let stripped = strip_json_and_error_format_flags(&input);
        assert_eq!(
            stripped,
            vec_args(&[
                "--crate-name",
                "dep_a",
                "--extern",
                "foo=--json",
                "-C",
                "extra-filename=-123",
                "--",
                "--json",
                "--error-format=json",
            ])
        );
    }

    #[tokio::test]
    async fn rebuild_shadow_tainted_closure_fast_paths_when_no_tainted_deps() {
        let tmp = tempfile::tempdir().unwrap();
        let deps = tmp.path().join("deps");
        let clean_rlib = deps.join("libclean-111.rlib");
        let clean_digest = write_real_file(&clean_rlib, b"clean-rlib-bytes");
        let clean_mtime = UNIX_EPOCH + Duration::from_secs(1_700_000_123);
        fs::OpenOptions::new()
            .write(true)
            .open(&clean_rlib)
            .unwrap()
            .set_times(fs::FileTimes::new().set_modified(clean_mtime))
            .unwrap();

        let dag_store = DagStore::new(tmp.path().join("dag"));
        dag_store.record(&clean_digest, &[]).unwrap();

        let config = Config {
            data_dir: Some(tmp.path().join("data")),
            client: crate::config::ClientConfig {
                daemon_socket: Some(tmp.path().join("no-daemon.sock")),
                ..Default::default()
            },
            ..Default::default()
        };
        let args = vec_args(&[
            "--crate-name",
            "app",
            "--extern",
            &format!("clean={}", clean_rlib.display()),
            "-L",
            &format!("dependency={}", deps.display()),
            "src/main.rs",
        ]);
        let parsed = parse_local_invocation_inputs(LocalInvocationKind::Rustc, &args, tmp.path());
        let outcome =
            rebuild_shadow_tainted_closure_for_parsed(&config, &parsed, &dag_store, None)
                .await
                .unwrap();
        assert_eq!(
            outcome,
            ShadowTaintRebuildOutcome::Completed {
                hydrated_count: 0,
                hydrated_bytes: 0,
                rebuilt_count: 0,
            }
        );
        assert_eq!(fs::read(&clean_rlib).unwrap(), b"clean-rlib-bytes");
        assert_eq!(
            fs::metadata(&clean_rlib).unwrap().modified().unwrap(),
            clean_mtime
        );
    }

    #[tokio::test]
    async fn rebuild_shadow_tainted_closure_rebuilds_transitive_chain_bottom_up_and_preserves_mtime()
    {
        use crate::client::dag::SHADOW_TAINT_RECORD_VERSION;
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        let deps_dir = tmp.path().join("target/debug/deps");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&deps_dir).unwrap();

        let pm_name = format!(
            "{}pm{}",
            std::env::consts::DLL_PREFIX,
            std::env::consts::DLL_SUFFIX
        );
        let pm_path = deps_dir.join(&pm_name);

        let pm_v1_rs = src_dir.join("pm_v1.rs");
        fs::write(
            &pm_v1_rs,
            r#"extern crate proc_macro;
use proc_macro::TokenStream;
#[proc_macro]
pub fn magic_val(_input: TokenStream) -> TokenStream {
    "41u32".parse().unwrap()
}
"#,
        )
        .unwrap();
        let pm_v2_rs = src_dir.join("pm_v2.rs");
        fs::write(
            &pm_v2_rs,
            r#"extern crate proc_macro;
use proc_macro::TokenStream;
#[proc_macro]
pub fn magic_val(_input: TokenStream) -> TokenStream {
    "42u32".parse().unwrap()
}
#[proc_macro]
pub fn extra_marker_for_svh_diff(_input: TokenStream) -> TokenStream {
    TokenStream::new()
}
"#,
        )
        .unwrap();

        let run_rustc = |args: &[String]| -> std::process::Output {
            std::process::Command::new("rustc")
                .args(args)
                .current_dir(tmp.path())
                .output()
                .expect("spawn rustc")
        };

        // Compile pm v1
        let out = run_rustc(&vec_args(&[
            "--edition=2021",
            "--crate-name",
            "pm",
            "--crate-type",
            "proc-macro",
            "-o",
            pm_path.to_str().unwrap(),
            pm_v1_rs.to_str().unwrap(),
        ]));
        assert!(
            out.status.success(),
            "pm_v1 failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let dep_a_rs = src_dir.join("dep_a.rs");
        fs::write(
            &dep_a_rs,
            r#"pub use pm::magic_val;
pub fn val_a() -> u32 {
    pm::magic_val!()
}
"#,
        )
        .unwrap();
        let dep_a_args = vec_args(&[
            "--edition=2021",
            "--crate-name",
            "dep_a",
            "--crate-type",
            "lib",
            "--emit=dep-info,metadata,link",
            "-C",
            "extra-filename=-111",
            "--json=artifacts",
            "--error-format=json",
            "--out-dir",
            deps_dir.to_str().unwrap(),
            "-L",
            &format!("dependency={}", deps_dir.display()),
            "--extern",
            &format!("pm={}", pm_path.display()),
            dep_a_rs.to_str().unwrap(),
        ]);
        let out = run_rustc(&dep_a_args);
        assert!(
            out.status.success(),
            "dep_a failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let dep_a_rlib = deps_dir.join("libdep_a-111.rlib");
        let dep_a_rmeta = deps_dir.join("libdep_a-111.rmeta");
        assert!(dep_a_rlib.is_file() && dep_a_rmeta.is_file());

        let dep_b_rs = src_dir.join("dep_b.rs");
        fs::write(
            &dep_b_rs,
            r#"pub fn val_b() -> u32 {
    dep_a::val_a() + dep_a::magic_val!()
}
"#,
        )
        .unwrap();
        let dep_b_args = vec_args(&[
            "--edition=2021",
            "--crate-name",
            "dep_b",
            "--crate-type",
            "lib",
            "--emit=dep-info,metadata,link",
            "-C",
            "extra-filename=-222",
            "--json=artifacts",
            "--error-format=json",
            "--out-dir",
            deps_dir.to_str().unwrap(),
            "-L",
            &format!("dependency={}", deps_dir.display()),
            "--extern",
            &format!("dep_a={}", dep_a_rlib.display()),
            dep_b_rs.to_str().unwrap(),
        ]);
        let out = run_rustc(&dep_b_args);
        assert!(
            out.status.success(),
            "dep_b failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let dep_b_rlib = deps_dir.join("libdep_b-222.rlib");
        let dep_b_rmeta = deps_dir.join("libdep_b-222.rmeta");
        assert!(dep_b_rlib.is_file() && dep_b_rmeta.is_file());

        // Set deterministic distinct mtimes on dep_a and dep_b outputs.
        let mtime_a_rlib = UNIX_EPOCH + Duration::from_secs(1_700_000_100);
        let mtime_a_rmeta = UNIX_EPOCH + Duration::from_secs(1_700_000_110);
        let mtime_b_rlib = UNIX_EPOCH + Duration::from_secs(1_700_000_200);
        let mtime_b_rmeta = UNIX_EPOCH + Duration::from_secs(1_700_000_210);
        for (p, mt) in [
            (&dep_a_rlib, mtime_a_rlib),
            (&dep_a_rmeta, mtime_a_rmeta),
            (&dep_b_rlib, mtime_b_rlib),
            (&dep_b_rmeta, mtime_b_rmeta),
        ] {
            fs::OpenOptions::new()
                .write(true)
                .open(p)
                .unwrap()
                .set_times(fs::FileTimes::new().set_modified(mt))
                .unwrap();
        }

        // Record DAG entries + ShadowTaintRecord for dep_a and dep_b in isolated DagStore.
        let config = Config {
            data_dir: Some(tmp.path().join("data")),
            client: crate::config::ClientConfig {
                daemon_socket: Some(tmp.path().join("no-daemon.sock")),
                ..Default::default()
            },
            ..Default::default()
        };
        let dag_store = DagStore::new(config.client_dag_dir());
        let env_vec = vec![(
            "PATH".to_string(),
            std::env::var("PATH").unwrap_or_default(),
        )];

        let dep_a_rlib_digest = DagStore::hash_file(&dep_a_rlib).unwrap();
        let dep_a_rmeta_digest = DagStore::hash_file(&dep_a_rmeta).unwrap();
        dag_store.record(&dep_a_rlib_digest, &[]).unwrap();
        dag_store.record(&dep_a_rmeta_digest, &[]).unwrap();
        dag_store
            .record_bidirectional_pair(
                "libdep_a-111.rlib",
                &dep_a_rlib_digest,
                "libdep_a-111.rmeta",
                &dep_a_rmeta_digest,
            )
            .unwrap();
        let taint_a = ShadowTaintRecord {
            version: SHADOW_TAINT_RECORD_VERSION,
            crate_name: "dep_a".to_string(),
            rustc_path: PathBuf::from("rustc"),
            raw_args: dep_a_args,
            cwd: tmp.path().to_path_buf(),
            emit_root: deps_dir.clone(),
            client_env: env_vec.clone(),
        };
        dag_store
            .record_shadow_taint(&dep_a_rlib_digest, &taint_a)
            .unwrap();
        dag_store
            .record_shadow_taint(&dep_a_rmeta_digest, &taint_a)
            .unwrap();

        let dep_b_rlib_digest = DagStore::hash_file(&dep_b_rlib).unwrap();
        let dep_b_rmeta_digest = DagStore::hash_file(&dep_b_rmeta).unwrap();
        let dep_b_edges = vec![DepEntry {
            filename: "libdep_a-111.rlib".to_string(),
            digest: dep_a_rlib_digest.clone(),
            artifact_kind: ArtifactKind::Rlib,
        }];
        dag_store.record(&dep_b_rlib_digest, &dep_b_edges).unwrap();
        dag_store
            .record(&dep_b_rmeta_digest, &dep_b_edges)
            .unwrap();
        dag_store
            .record_bidirectional_pair(
                "libdep_b-222.rlib",
                &dep_b_rlib_digest,
                "libdep_b-222.rmeta",
                &dep_b_rmeta_digest,
            )
            .unwrap();
        let taint_b = ShadowTaintRecord {
            version: SHADOW_TAINT_RECORD_VERSION,
            crate_name: "dep_b".to_string(),
            rustc_path: PathBuf::from("rustc"),
            raw_args: dep_b_args,
            cwd: tmp.path().to_path_buf(),
            emit_root: deps_dir.clone(),
            client_env: env_vec,
        };
        dag_store
            .record_shadow_taint(&dep_b_rlib_digest, &taint_b)
            .unwrap();
        dag_store
            .record_shadow_taint(&dep_b_rmeta_digest, &taint_b)
            .unwrap();

        // Replace pm on disk with pm_v2 (different SVH).
        let out = run_rustc(&vec_args(&[
            "--edition=2021",
            "--crate-name",
            "pm",
            "--crate-type",
            "proc-macro",
            "-o",
            pm_path.to_str().unwrap(),
            pm_v2_rs.to_str().unwrap(),
        ]));
        assert!(
            out.status.success(),
            "pm_v2 failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let app_rs = src_dir.join("app.rs");
        fs::write(
            &app_rs,
            r#"fn main() {
    println!("{}", dep_b::val_b());
}
"#,
        )
        .unwrap();
        let app_bin = tmp.path().join("app");
        let app_args = vec_args(&[
            "--edition=2021",
            "--crate-name",
            "app",
            "--crate-type",
            "bin",
            "-o",
            app_bin.to_str().unwrap(),
            "-L",
            &format!("dependency={}", deps_dir.display()),
            "--extern",
            &format!("dep_b={}", dep_b_rlib.display()),
            app_rs.to_str().unwrap(),
        ]);

        // Pre-check: direct local rustc fails with SVH mismatch before hydration.
        let pre_out = run_rustc(&app_args);
        assert!(!pre_out.status.success(), "expected SVH mismatch before rebuild");
        let pre_stderr = String::from_utf8_lossy(&pre_out.stderr);
        assert!(
            pre_stderr.contains("E0460") || pre_stderr.contains("E0463"),
            "unexpected pre-rebuild stderr: {pre_stderr}"
        );

        // Run hydrate_for_local_invocation: must rebuild dep_a then dep_b bottom-up.
        let hyd = hydrate_for_local_invocation(
            &config,
            LocalInvocationKind::Rustc,
            &app_args,
            tmp.path(),
            &dag_store,
            None,
        )
        .await
        .unwrap();
        assert_eq!(
            hyd,
            LocalHydrationResult::Hydrated {
                hydrated_count: 0,
                hydrated_bytes: 0,
            }
        );

        // Check preserved mtimes, 0o644 perms, and cleared taint.
        for (p, expected_mt) in [
            (&dep_a_rlib, mtime_a_rlib),
            (&dep_a_rmeta, mtime_a_rmeta),
            (&dep_b_rlib, mtime_b_rlib),
            (&dep_b_rmeta, mtime_b_rmeta),
        ] {
            let meta = fs::metadata(p).unwrap();
            assert_eq!(meta.modified().unwrap(), expected_mt, "mtime for {}", p.display());
            assert_eq!(meta.permissions().mode() & 0o777, 0o644);
            let new_digest = DagStore::hash_file(p).unwrap();
            assert!(!dag_store.is_shadow_tainted(&new_digest));
            assert!(dag_store.load(&new_digest).unwrap().is_some());
        }

        // Now local rustc on app succeeds and runs with pm_v2's output (42 + 42 = 84)!
        let post_out = run_rustc(&app_args);
        assert!(
            post_out.status.success(),
            "post-rebuild rustc failed: {}",
            String::from_utf8_lossy(&post_out.stderr)
        );
        let run_out = std::process::Command::new(&app_bin).output().unwrap();
        assert!(run_out.status.success());
        assert_eq!(String::from_utf8_lossy(&run_out.stdout).trim(), "84");
    }

    #[tokio::test]
    async fn rebuild_shadow_tainted_closure_handles_incomplete_closure_with_dependent_in_same_deps_dir()
    {
        use crate::client::dag::SHADOW_TAINT_RECORD_VERSION;

        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        let deps_dir = tmp.path().join("target/debug/deps");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&deps_dir).unwrap();

        let pm_name = format!(
            "{}pm{}",
            std::env::consts::DLL_PREFIX,
            std::env::consts::DLL_SUFFIX
        );
        let pm_path = deps_dir.join(&pm_name);
        let pm_v1_rs = src_dir.join("pm_v1.rs");
        fs::write(
            &pm_v1_rs,
            r#"extern crate proc_macro;
use proc_macro::TokenStream;
#[proc_macro]
pub fn magic_val(_input: TokenStream) -> TokenStream {
    "41u32".parse().unwrap()
}
"#,
        )
        .unwrap();
        let pm_v2_rs = src_dir.join("pm_v2.rs");
        fs::write(
            &pm_v2_rs,
            r#"extern crate proc_macro;
use proc_macro::TokenStream;
#[proc_macro]
pub fn magic_val(_input: TokenStream) -> TokenStream {
    "42u32".parse().unwrap()
}
#[proc_macro]
pub fn extra_marker_for_svh_diff(_input: TokenStream) -> TokenStream {
    TokenStream::new()
}
"#,
        )
        .unwrap();

        let run_rustc = |args: &[String]| -> std::process::Output {
            std::process::Command::new("rustc")
                .args(args)
                .current_dir(tmp.path())
                .output()
                .expect("spawn rustc")
        };

        let out = run_rustc(&vec_args(&[
            "--edition=2021",
            "--crate-name",
            "pm",
            "--crate-type",
            "proc-macro",
            "-o",
            pm_path.to_str().unwrap(),
            pm_v1_rs.to_str().unwrap(),
        ]));
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

        // Non-tainted crate with NO entry in dag_store (forces !closure_complete when walking dep_a).
        let unrecorded_rs = src_dir.join("unrecorded_clean.rs");
        fs::write(&unrecorded_rs, "pub fn offset() -> u32 { 10 }\n").unwrap();
        let out = run_rustc(&vec_args(&[
            "--edition=2021",
            "--crate-name",
            "unrecorded_clean",
            "--crate-type",
            "lib",
            "--emit=dep-info,metadata,link",
            "-C",
            "extra-filename=-000",
            "--out-dir",
            deps_dir.to_str().unwrap(),
            unrecorded_rs.to_str().unwrap(),
        ]));
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let unrecorded_rlib = deps_dir.join("libunrecorded_clean-000.rlib");

        let dep_a_rs = src_dir.join("dep_a.rs");
        fs::write(
            &dep_a_rs,
            r#"pub use pm::magic_val;
pub fn val_a() -> u32 {
    pm::magic_val!() + unrecorded_clean::offset()
}
"#,
        )
        .unwrap();
        let dep_a_args = vec_args(&[
            "--edition=2021",
            "--crate-name",
            "dep_a",
            "--crate-type",
            "lib",
            "--emit=dep-info,metadata,link",
            "-C",
            "extra-filename=-111",
            "--out-dir",
            deps_dir.to_str().unwrap(),
            "-L",
            &format!("dependency={}", deps_dir.display()),
            "--extern",
            &format!("pm={}", pm_path.display()),
            "--extern",
            &format!("unrecorded_clean={}", unrecorded_rlib.display()),
            dep_a_rs.to_str().unwrap(),
        ]);
        let out = run_rustc(&dep_a_args);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let dep_a_rlib = deps_dir.join("libdep_a-111.rlib");
        let dep_a_rmeta = deps_dir.join("libdep_a-111.rmeta");

        let dep_b_rs = src_dir.join("dep_b.rs");
        fs::write(
            &dep_b_rs,
            r#"pub fn val_b() -> u32 {
    dep_a::val_a() + dep_a::magic_val!()
}
"#,
        )
        .unwrap();
        let dep_b_args = vec_args(&[
            "--edition=2021",
            "--crate-name",
            "dep_b",
            "--crate-type",
            "lib",
            "--emit=dep-info,metadata,link",
            "-C",
            "extra-filename=-222",
            "--out-dir",
            deps_dir.to_str().unwrap(),
            "-L",
            &format!("dependency={}", deps_dir.display()),
            "--extern",
            &format!("dep_a={}", dep_a_rlib.display()),
            dep_b_rs.to_str().unwrap(),
        ]);
        let out = run_rustc(&dep_b_args);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let dep_b_rlib = deps_dir.join("libdep_b-222.rlib");
        let dep_b_rmeta = deps_dir.join("libdep_b-222.rmeta");

        let config = Config {
            data_dir: Some(tmp.path().join("data")),
            client: crate::config::ClientConfig {
                daemon_socket: Some(tmp.path().join("no-daemon.sock")),
                ..Default::default()
            },
            ..Default::default()
        };
        let dag_store = DagStore::new(config.client_dag_dir());
        let env_vec = vec![(
            "PATH".to_string(),
            std::env::var("PATH").unwrap_or_default(),
        )];

        // Record dep_a with unrecorded_clean's digest (which has NO DAG entry in dag_store),
        // so walking dep_a triggers !closure_complete and scans deps_dir (finding dep_b!).
        let unrecorded_digest = DagStore::hash_file(&unrecorded_rlib).unwrap();
        let dep_a_rlib_digest = DagStore::hash_file(&dep_a_rlib).unwrap();
        let dep_a_rmeta_digest = DagStore::hash_file(&dep_a_rmeta).unwrap();
        let dep_a_edges = vec![DepEntry {
            filename: "libunrecorded_clean-000.rlib".to_string(),
            digest: unrecorded_digest,
            artifact_kind: ArtifactKind::Rlib,
        }];
        dag_store.record(&dep_a_rlib_digest, &dep_a_edges).unwrap();
        dag_store.record(&dep_a_rmeta_digest, &dep_a_edges).unwrap();
        dag_store
            .record_bidirectional_pair(
                "libdep_a-111.rlib",
                &dep_a_rlib_digest,
                "libdep_a-111.rmeta",
                &dep_a_rmeta_digest,
            )
            .unwrap();
        let taint_a = ShadowTaintRecord {
            version: SHADOW_TAINT_RECORD_VERSION,
            crate_name: "dep_a".to_string(),
            rustc_path: PathBuf::from("rustc"),
            raw_args: dep_a_args,
            cwd: tmp.path().to_path_buf(),
            emit_root: deps_dir.clone(),
            client_env: env_vec.clone(),
        };
        dag_store
            .record_shadow_taint(&dep_a_rlib_digest, &taint_a)
            .unwrap();
        dag_store
            .record_shadow_taint(&dep_a_rmeta_digest, &taint_a)
            .unwrap();

        let dep_b_rlib_digest = DagStore::hash_file(&dep_b_rlib).unwrap();
        let dep_b_rmeta_digest = DagStore::hash_file(&dep_b_rmeta).unwrap();
        let dep_b_edges = vec![DepEntry {
            filename: "libdep_a-111.rlib".to_string(),
            digest: dep_a_rlib_digest.clone(),
            artifact_kind: ArtifactKind::Rlib,
        }];
        dag_store.record(&dep_b_rlib_digest, &dep_b_edges).unwrap();
        dag_store.record(&dep_b_rmeta_digest, &dep_b_edges).unwrap();
        dag_store
            .record_bidirectional_pair(
                "libdep_b-222.rlib",
                &dep_b_rlib_digest,
                "libdep_b-222.rmeta",
                &dep_b_rmeta_digest,
            )
            .unwrap();
        let taint_b = ShadowTaintRecord {
            version: SHADOW_TAINT_RECORD_VERSION,
            crate_name: "dep_b".to_string(),
            rustc_path: PathBuf::from("rustc"),
            raw_args: dep_b_args,
            cwd: tmp.path().to_path_buf(),
            emit_root: deps_dir.clone(),
            client_env: env_vec,
        };
        dag_store
            .record_shadow_taint(&dep_b_rlib_digest, &taint_b)
            .unwrap();
        dag_store
            .record_shadow_taint(&dep_b_rmeta_digest, &taint_b)
            .unwrap();

        // Replace pm with pm_v2 (new SVH).
        let out = run_rustc(&vec_args(&[
            "--edition=2021",
            "--crate-name",
            "pm",
            "--crate-type",
            "proc-macro",
            "-o",
            pm_path.to_str().unwrap(),
            pm_v2_rs.to_str().unwrap(),
        ]));
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

        let app_rs = src_dir.join("app.rs");
        fs::write(
            &app_rs,
            "fn main() { println!(\"{}\", dep_b::val_b()); }\n",
        )
        .unwrap();
        let app_bin = tmp.path().join("app");
        let app_args = vec_args(&[
            "--edition=2021",
            "--crate-name",
            "app",
            "--crate-type",
            "bin",
            "-o",
            app_bin.to_str().unwrap(),
            "-L",
            &format!("dependency={}", deps_dir.display()),
            "--extern",
            &format!("dep_b={}", dep_b_rlib.display()),
            app_rs.to_str().unwrap(),
        ]);

        // Must NOT fail with cycle error; must rebuild dep_a then dep_b cleanly.
        let hyd = hydrate_for_local_invocation(
            &config,
            LocalInvocationKind::Rustc,
            &app_args,
            tmp.path(),
            &dag_store,
            None,
        )
        .await
        .expect("incomplete closure with dependent in same deps dir must not fail with cycle");
        assert_eq!(
            hyd,
            LocalHydrationResult::Hydrated {
                hydrated_count: 0,
                hydrated_bytes: 0,
            }
        );

        for p in [&dep_a_rlib, &dep_a_rmeta, &dep_b_rlib, &dep_b_rmeta] {
            let d = DagStore::hash_file(p).unwrap();
            assert!(!dag_store.is_shadow_tainted(&d));
            assert!(dag_store.load(&d).unwrap().is_some());
        }

        let post_out = run_rustc(&app_args);
        assert!(
            post_out.status.success(),
            "post-rebuild rustc failed: {}",
            String::from_utf8_lossy(&post_out.stderr)
        );
        let run_out = std::process::Command::new(&app_bin).output().unwrap();
        assert!(run_out.status.success());
        assert_eq!(String::from_utf8_lossy(&run_out.stdout).trim(), "94");
    }

    #[tokio::test]
    async fn rebuild_shadow_tainted_closure_prefers_rlib_recipe_over_metadata_only_rmeta() {
        use crate::client::dag::SHADOW_TAINT_RECORD_VERSION;

        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        let deps_dir = tmp.path().join("target/debug/deps");
        let rlib_stage_dir = tmp.path().join("rlib_stage");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&deps_dir).unwrap();
        fs::create_dir_all(&rlib_stage_dir).unwrap();

        let pm_name = format!(
            "{}pm{}",
            std::env::consts::DLL_PREFIX,
            std::env::consts::DLL_SUFFIX
        );
        let pm_path = deps_dir.join(&pm_name);
        let pm_v1_rs = src_dir.join("pm_v1.rs");
        fs::write(
            &pm_v1_rs,
            r#"extern crate proc_macro;
use proc_macro::TokenStream;
#[proc_macro]
pub fn magic_val(_input: TokenStream) -> TokenStream {
    "41u32".parse().unwrap()
}
"#,
        )
        .unwrap();
        let pm_v2_rs = src_dir.join("pm_v2.rs");
        fs::write(
            &pm_v2_rs,
            r#"extern crate proc_macro;
use proc_macro::TokenStream;
#[proc_macro]
pub fn magic_val(_input: TokenStream) -> TokenStream {
    "42u32".parse().unwrap()
}
#[proc_macro]
pub fn extra_marker_for_svh_diff(_input: TokenStream) -> TokenStream {
    TokenStream::new()
}
"#,
        )
        .unwrap();

        let run_rustc = |args: &[String]| -> std::process::Output {
            std::process::Command::new("rustc")
                .args(args)
                .current_dir(tmp.path())
                .output()
                .expect("spawn rustc")
        };

        let out = run_rustc(&vec_args(&[
            "--edition=2021",
            "--crate-name",
            "pm",
            "--crate-type",
            "proc-macro",
            "-o",
            pm_path.to_str().unwrap(),
            pm_v1_rs.to_str().unwrap(),
        ]));
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

        let dep_a_rs = src_dir.join("dep_a.rs");
        fs::write(
            &dep_a_rs,
            "pub fn val_a() -> u32 { pm::magic_val!() }\n",
        )
        .unwrap();

        // Metadata-only invocation producing libdep_a-111.rmeta in deps_dir.
        let rmeta_only_args = vec_args(&[
            "--edition=2021",
            "--crate-name",
            "dep_a",
            "--crate-type",
            "lib",
            "--emit=metadata",
            "-C",
            "extra-filename=-111",
            "--out-dir",
            deps_dir.to_str().unwrap(),
            "-L",
            &format!("dependency={}", deps_dir.display()),
            "--extern",
            &format!("pm={}", pm_path.display()),
            dep_a_rs.to_str().unwrap(),
        ]);
        let out = run_rustc(&rmeta_only_args);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let dep_a_rmeta = deps_dir.join("libdep_a-111.rmeta");

        // Full link invocation producing libdep_a-111.rlib (staged first so .rmeta retains its own digest).
        let stage_rlib_args = vec_args(&[
            "--edition=2021",
            "--crate-name",
            "dep_a",
            "--crate-type",
            "lib",
            "--emit=dep-info,metadata,link",
            "-C",
            "extra-filename=-111",
            "--out-dir",
            rlib_stage_dir.to_str().unwrap(),
            "-L",
            &format!("dependency={}", deps_dir.display()),
            "--extern",
            &format!("pm={}", pm_path.display()),
            dep_a_rs.to_str().unwrap(),
        ]);
        let out = run_rustc(&stage_rlib_args);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let dep_a_rlib = deps_dir.join("libdep_a-111.rlib");
        fs::copy(rlib_stage_dir.join("libdep_a-111.rlib"), &dep_a_rlib).unwrap();

        let full_rlib_args = vec_args(&[
            "--edition=2021",
            "--crate-name",
            "dep_a",
            "--crate-type",
            "lib",
            "--emit=dep-info,metadata,link",
            "-C",
            "extra-filename=-111",
            "--out-dir",
            deps_dir.to_str().unwrap(),
            "-L",
            &format!("dependency={}", deps_dir.display()),
            "--extern",
            &format!("pm={}", pm_path.display()),
            dep_a_rs.to_str().unwrap(),
        ]);

        let config = Config {
            data_dir: Some(tmp.path().join("data")),
            client: crate::config::ClientConfig {
                daemon_socket: Some(tmp.path().join("no-daemon.sock")),
                ..Default::default()
            },
            ..Default::default()
        };
        let dag_store = DagStore::new(config.client_dag_dir());
        let env_vec = vec![(
            "PATH".to_string(),
            std::env::var("PATH").unwrap_or_default(),
        )];

        let rmeta_digest = DagStore::hash_file(&dep_a_rmeta).unwrap();
        let rlib_digest = DagStore::hash_file(&dep_a_rlib).unwrap();
        dag_store.record(&rmeta_digest, &[]).unwrap();
        dag_store.record(&rlib_digest, &[]).unwrap();
        dag_store
            .record_bidirectional_pair(
                "libdep_a-111.rlib",
                &rlib_digest,
                "libdep_a-111.rmeta",
                &rmeta_digest,
            )
            .unwrap();
        let taint_rmeta = ShadowTaintRecord {
            version: SHADOW_TAINT_RECORD_VERSION,
            crate_name: "dep_a".to_string(),
            rustc_path: PathBuf::from("rustc"),
            raw_args: rmeta_only_args,
            cwd: tmp.path().to_path_buf(),
            emit_root: deps_dir.clone(),
            client_env: env_vec.clone(),
        };
        let taint_rlib = ShadowTaintRecord {
            version: SHADOW_TAINT_RECORD_VERSION,
            crate_name: "dep_a".to_string(),
            rustc_path: PathBuf::from("rustc"),
            raw_args: full_rlib_args,
            cwd: tmp.path().to_path_buf(),
            emit_root: deps_dir.clone(),
            client_env: env_vec,
        };
        dag_store
            .record_shadow_taint(&rmeta_digest, &taint_rmeta)
            .unwrap();
        dag_store
            .record_shadow_taint(&rlib_digest, &taint_rlib)
            .unwrap();

        // Replace pm with pm_v2 (new SVH).
        let out = run_rustc(&vec_args(&[
            "--edition=2021",
            "--crate-name",
            "pm",
            "--crate-type",
            "proc-macro",
            "-o",
            pm_path.to_str().unwrap(),
            pm_v2_rs.to_str().unwrap(),
        ]));
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

        // Visit .rmeta FIRST via direct_externs!
        let app_rs = src_dir.join("app.rs");
        fs::write(&app_rs, "fn main() { println!(\"{}\", dep_a::val_a()); }\n").unwrap();
        let app_bin = tmp.path().join("app");
        let app_rmeta_first_args = vec_args(&[
            "--edition=2021",
            "--crate-name",
            "app",
            "--crate-type",
            "bin",
            "-o",
            app_bin.to_str().unwrap(),
            "-L",
            &format!("dependency={}", deps_dir.display()),
            "--extern",
            &format!("dep_a={}", dep_a_rmeta.display()),
            app_rs.to_str().unwrap(),
        ]);

        hydrate_for_local_invocation(
            &config,
            LocalInvocationKind::Rustc,
            &app_rmeta_first_args,
            tmp.path(),
            &dag_store,
            None,
        )
        .await
        .unwrap();

        // Both .rlib and .rmeta must have been rebuilt by the full .rlib recipe (not metadata-only!).
        let new_rlib_digest = DagStore::hash_file(&dep_a_rlib).unwrap();
        let new_rmeta_digest = DagStore::hash_file(&dep_a_rmeta).unwrap();
        assert_ne!(new_rlib_digest, rlib_digest, ".rlib must be rebuilt");
        assert_ne!(new_rmeta_digest, rmeta_digest, ".rmeta must be rebuilt");
        assert!(!dag_store.is_shadow_tainted(&new_rlib_digest));
        assert!(!dag_store.is_shadow_tainted(&new_rmeta_digest));

        let app_link_args = vec_args(&[
            "--edition=2021",
            "--crate-name",
            "app",
            "--crate-type",
            "bin",
            "-o",
            app_bin.to_str().unwrap(),
            "-L",
            &format!("dependency={}", deps_dir.display()),
            "--extern",
            &format!("dep_a={}", dep_a_rlib.display()),
            app_rs.to_str().unwrap(),
        ]);
        let post_out = run_rustc(&app_link_args);
        assert!(
            post_out.status.success(),
            "post-rebuild rustc failed: {}",
            String::from_utf8_lossy(&post_out.stderr)
        );
        let run_out = std::process::Command::new(&app_bin).output().unwrap();
        assert!(run_out.status.success());
        assert_eq!(String::from_utf8_lossy(&run_out.stdout).trim(), "42");
    }

    #[tokio::test]
    async fn rebuild_shadow_tainted_closure_fails_closed_when_taint_recipe_missing() {
        use crate::client::dag::SHADOW_TAINT_RECORD_VERSION;

        let tmp = tempfile::tempdir().unwrap();
        let deps = tmp.path().join("deps");
        let rlib_path = deps.join("libmissing_recipe-111.rlib");
        let digest = write_real_file(&rlib_path, b"tainted-rlib-bytes");
        let info = inspect_dep_file_uncached(&rlib_path).unwrap();
        let dag_store = DagStore::new(tmp.path().join("dag"));

        // 1. Missing .taint.json fails closed with a clear message mentioning cargo clean.
        let mut nodes = BTreeMap::new();
        let mut tainted_path_set = HashSet::new();
        let mut info_memo = HashMap::new();
        let err = upsert_tainted_artifact(
            &mut nodes,
            &mut tainted_path_set,
            TaintedArtifact {
                path: rlib_path.clone(),
                info: info.clone(),
                tainted_digest: digest.clone(),
            },
            &dag_store,
            None,
            &mut info_memo,
        )
        .await
        .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("missing its rebuild recipe") && msg.contains("cargo clean"),
            "unexpected missing-recipe error: {msg}"
        );

        // 2. Unreadable .taint.json also fails closed (non-root unix).
        #[cfg(unix)]
        if unsafe { libc::geteuid() } != 0 {
            use std::os::unix::fs::PermissionsExt;

            let taint = ShadowTaintRecord {
                version: SHADOW_TAINT_RECORD_VERSION,
                crate_name: "missing_recipe".to_string(),
                rustc_path: PathBuf::from("rustc"),
                raw_args: vec![],
                cwd: tmp.path().to_path_buf(),
                emit_root: deps.clone(),
                client_env: vec![],
            };
            dag_store.record_shadow_taint(&digest, &taint).unwrap();
            let ab = &digest[0..2];
            let cd = &digest[2..4];
            let taint_file = tmp
                .path()
                .join("dag")
                .join(ab)
                .join(cd)
                .join(format!("{digest}.taint.json"));
            fs::set_permissions(&taint_file, fs::Permissions::from_mode(0o000)).unwrap();

            let err = upsert_tainted_artifact(
                &mut nodes,
                &mut tainted_path_set,
                TaintedArtifact {
                    path: rlib_path,
                    info,
                    tainted_digest: digest,
                },
                &dag_store,
                None,
                &mut info_memo,
            )
            .await
            .unwrap_err();
            fs::set_permissions(&taint_file, fs::Permissions::from_mode(0o600)).unwrap();
            assert!(
                err.chain().any(|c| c
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|ioe| ioe.kind() == std::io::ErrorKind::PermissionDenied)),
                "expected permission denied error, got: {err:#}"
            );
        }
    }

    #[test]
    fn parse_local_invocation_inputs_parses_rustdoc_library_path() {
        let dir = tempfile::tempdir().unwrap();
        let cwd = dir.path();

        let rustdoc_parsed = parse_local_invocation_inputs(
            LocalInvocationKind::Rustdoc,
            &vec_args(&[
                "--crate-name",
                "my_crate",
                "--library-path",
                "target/shardc/debug/deps",
                "--library-path=dependency=target/shardc/debug",
                "--library-path=crate=target/crates",
                "--library-path",
                "framework=/System/Library/Frameworks",
                "--extern",
                "foo=target/shardc/debug/deps/libfoo.rlib",
                "src/lib.rs",
            ]),
            cwd,
        );
        assert!(!rustdoc_parsed.is_linking);
        assert_eq!(
            rustdoc_parsed.search_dirs,
            vec![
                cwd.join("target/shardc/debug/deps"),
                cwd.join("target/shardc/debug"),
                cwd.join("target/crates"),
            ]
        );
        assert_eq!(
            rustdoc_parsed.direct_externs,
            vec![cwd.join("target/shardc/debug/deps/libfoo.rlib")]
        );

        // Trailing bare `--library-path` terminates cleanly.
        let trailing = parse_local_invocation_inputs(
            LocalInvocationKind::Rustdoc,
            &vec_args(&["--library-path", "a/deps", "--library-path"]),
            cwd,
        );
        assert_eq!(trailing.search_dirs, vec![cwd.join("a/deps")]);

        // Unreadable @rsp fallback (`collect_search_dirs_only`) also collects `--library-path` for Rustdoc.
        let fallback_parsed = parse_local_invocation_inputs(
            LocalInvocationKind::Rustdoc,
            &vec_args(&[
                "@missing.rsp",
                "--library-path",
                "fallback/deps",
                "--library-path=native=fallback/native",
                "--library-path=framework=/Library/Frameworks",
            ]),
            cwd,
        );
        assert!(fallback_parsed.has_untracked_externs);
        assert_eq!(
            fallback_parsed.search_dirs,
            vec![cwd.join("fallback/deps"), cwd.join("fallback/native")]
        );

        // Rustc ignores `--library-path` as a search dir (while skipping its value safely).
        let rustc_parsed = parse_local_invocation_inputs(
            LocalInvocationKind::Rustc,
            &vec_args(&[
                "--library-path",
                "ignored/deps",
                "-L",
                "real/deps",
                "src/lib.rs",
            ]),
            cwd,
        );
        assert_eq!(rustc_parsed.search_dirs, vec![cwd.join("real/deps")]);
    }

    #[test]
    fn rewrite_invocation_args_for_overlay_rewrites_extern_replaces_search_dirs_and_compacts_rsp() {
        let dir = tempfile::tempdir().unwrap();
        let cwd = dir.path();
        let real_deps = cwd.join("real_target/deps");
        let link_deps = cwd.join("link_deps");
        let top_dir = cwd.join("real_target");
        let untouched_dir = cwd.join("other/libs");
        fs::create_dir_all(&real_deps).unwrap();
        fs::create_dir_all(&untouched_dir).unwrap();
        symlink(&real_deps, &link_deps).unwrap();

        let scratch = tempfile::tempdir().unwrap();
        let overlay_deps = scratch.path().join("overlay_0");
        let overlay_top = scratch.path().join("overlay_1");
        fs::create_dir_all(&overlay_deps).unwrap();
        fs::create_dir_all(&overlay_top).unwrap();

        let mut overlay_map = HashMap::new();
        overlay_map.insert(fs::canonicalize(&real_deps).unwrap(), overlay_deps.clone());
        overlay_map.insert(top_dir.clone(), overlay_top.clone());

        let rsp_file = cwd.join("inner.rsp");
        fs::write(
            &rsp_file,
            format!(
                "--extern\ndep_a=link_deps/libdep_a.rlib\n--extern=priv:dep_b=real_target/libdep_b.rlib\n-L\nlink_deps\n-Ldependency=real_target/deps\n-Lnative=real_target/deps\n-L\nframework=/System/Library/Frameworks\n--library-path\nreal_target/deps\n--library-path=crate=real_target\n-L\n{}\n--remap-path-prefix\n-Lreal_target/deps=/src\n--\n-L\nreal_target/deps\n--extern\ndep_a=real_target/deps/libdep_a.rlib\n",
                untouched_dir.display()
            ),
        )
        .unwrap();

        let rustdoc_rewritten = rewrite_invocation_args_for_overlay(
            LocalInvocationKind::Rustdoc,
            &vec_args(&["--crate-name", "doc_crate", "@inner.rsp"]),
            cwd,
            &overlay_map,
            scratch.path(),
            "rustdoc.rsp",
        )
        .unwrap();

        assert_eq!(
            rustdoc_rewritten,
            vec_args(&[
                "--crate-name",
                "doc_crate",
                "--extern",
                &format!("dep_a={}", overlay_deps.join("libdep_a.rlib").display()),
                &format!(
                    "--extern=priv:dep_b={}",
                    overlay_top.join("libdep_b.rlib").display()
                ),
                "-L",
                &overlay_deps.display().to_string(),
                &format!("-Ldependency={}", overlay_deps.display()),
                &format!("-Lnative={}", overlay_deps.display()),
                "-L",
                "framework=/System/Library/Frameworks",
                "--library-path",
                &overlay_deps.display().to_string(),
                &format!("--library-path=crate={}", overlay_top.display()),
                "-L",
                &untouched_dir.display().to_string(),
                "--remap-path-prefix",
                "-Lreal_target/deps=/src",
                "--",
                "-L",
                "real_target/deps",
                "--extern",
                "dep_a=real_target/deps/libdep_a.rlib",
            ])
        );

        // Oversized ClippyDriver invocation preserves shifted `args[0]` and clippy-inspected
        // flags (`--crate-name big_crate`) inline before `@outer_args.rsp`.
        let mut oversized_args = vec![
            "/usr/bin/rustc".to_string(),
            "--crate-name".to_string(),
            "big_crate".to_string(),
            "-L".to_string(),
            "link_deps".to_string(),
        ];
        for idx in 0..1200 {
            oversized_args.push("--cfg".to_string());
            oversized_args.push(format!("feature_{idx:04}=\"{}\"", "x".repeat(64)));
        }
        let compacted = rewrite_invocation_args_for_overlay(
            LocalInvocationKind::ClippyDriver,
            &oversized_args,
            cwd,
            &overlay_map,
            scratch.path(),
            "outer_args.rsp",
        )
        .unwrap();
        assert_eq!(compacted.len(), 4);
        assert_eq!(compacted[0], "/usr/bin/rustc");
        assert_eq!(compacted[1], "--crate-name");
        assert_eq!(compacted[2], "big_crate");
        assert!(compacted[3].starts_with('@'));
        let expanded_compacted = expand_response_files(&compacted, cwd).unwrap();
        assert_eq!(expanded_compacted[0], "/usr/bin/rustc");
        assert_eq!(expanded_compacted[3], "-L");
        assert_eq!(expanded_compacted[4], overlay_deps.display().to_string());
        assert_eq!(expanded_compacted.len(), oversized_args.len());
    }

    #[tokio::test]
    async fn hydrate_for_local_invocation_isolated_untainted_fast_path_returns_no_overlay() {
        use crate::coordinator::{CoordinatorState, serve_coordinator_on_listener};
        use tokio::net::TcpListener;

        let dir = tempfile::tempdir().unwrap();
        let mut coord_cfg = Config {
            data_dir: Some(dir.path().join("coord_data")),
            ..Config::default()
        };
        coord_cfg.coordinator.multi_tenant = false;
        coord_cfg.coordinator.crates_io_fetch = false;
        let state = CoordinatorState::open(&coord_cfg).unwrap();
        let pure_bytes = b"real-untainted-rlib-bytes".to_vec();
        let pure_digest = state
            .cas
            .put_bytes(None, false, &pure_bytes, Duration::from_secs(60))
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let coord_url = format!("http://{}", listener.local_addr().unwrap());
        let server_task = tokio::spawn(async move {
            let _ = serve_coordinator_on_listener(listener, state).await;
        });

        let deps_dir = dir.path().join("target/shardc/debug/deps");
        fs::create_dir_all(&deps_dir).unwrap();
        let pure_rlib = deps_dir.join("libpure_dep-000.rlib");
        let t_pure = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_050);
        write_stub_with_mtime(&pure_rlib, &pure_bytes, false, Some(t_pure));

        let mut config = Config {
            data_dir: Some(dir.path().join("client_data")),
            ..Config::default()
        };
        config.client.coordinator_url = coord_url;
        config.client.daemon_socket = Some(dir.path().join("no-daemon.sock"));

        let dag_store = DagStore::new(config.client_dag_dir());
        dag_store.record(&pure_digest, &[]).unwrap();

        let args = vec_args(&[
            "--crate-name",
            "app",
            "--crate-type",
            "bin",
            "-L",
            &format!("dependency={}", deps_dir.display()),
            "--extern",
            &format!("pure_dep={}", pure_rlib.display()),
            "src/main.rs",
        ]);

        // 1. Default `local_overlay_hydration = true`: returns Some(overlay) with
        //    `has_shadow_tainted_rebuilds == false`, keeps `./target` stub untouched, and
        //    populates real bytes inside the overlay under `overlays-direct`.
        let res_overlay = hydrate_for_local_invocation_isolated(
            &config,
            LocalInvocationKind::Rustc,
            &args,
            dir.path(),
            &dag_store,
            None,
        )
        .await
        .unwrap();

        let overlay = match res_overlay {
            LocalInvocationHydration::Hydrated {
                hydrated_count,
                hydrated_bytes,
                overlay,
            } => {
                assert_eq!(hydrated_count, 1);
                assert_eq!(hydrated_bytes, pure_bytes.len() as u64);
                overlay.expect("default local_overlay_hydration must return an overlay")
            }
            other => panic!("expected Hydrated, got {other:?}"),
        };
        assert!(!overlay.has_shadow_tainted_rebuilds);
        assert!(
            read_stub_file(&pure_rlib).unwrap().is_some(),
            "./target stub must remain untouched in overlay mode"
        );
        assert_eq!(
            fs::metadata(&pure_rlib).unwrap().modified().unwrap(),
            t_pure
        );
        let ov_deps = overlay
            .resolve_overlay_dir(&deps_dir)
            .expect("deps_dir must be mapped in overlay");
        assert!(
            ov_deps.starts_with(config.client_overlays_direct_dir()),
            "no-daemon fallback overlay must live under overlays-direct: {}",
            ov_deps.display()
        );
        let ov_pure_rlib = ov_deps.join("libpure_dep-000.rlib");
        assert!(read_stub_file(&ov_pure_rlib).unwrap().is_none());
        assert_eq!(fs::read(&ov_pure_rlib).unwrap(), pure_bytes);
        assert!(
            overlay
                .rewritten_args
                .iter()
                .any(|a| a == &format!("pure_dep={}", ov_pure_rlib.display()))
        );
        drop(overlay);

        // 2. Opt-out `local_overlay_hydration = false`: returns None and hydrates `./target`
        //    in-place while preserving `t_pure`.
        config.client.local_overlay_hydration = false;
        let res = hydrate_for_local_invocation_isolated(
            &config,
            LocalInvocationKind::Rustc,
            &args,
            dir.path(),
            &dag_store,
            None,
        )
        .await
        .unwrap();

        match res {
            LocalInvocationHydration::Hydrated {
                hydrated_count,
                hydrated_bytes,
                overlay,
            } => {
                assert_eq!(hydrated_count, 1);
                assert_eq!(hydrated_bytes, pure_bytes.len() as u64);
                assert!(
                    overlay.is_none(),
                    "untainted opt-out path must return no overlay"
                );
            }
            other => panic!("expected Hydrated, got {other:?}"),
        }

        assert!(read_stub_file(&pure_rlib).unwrap().is_none());
        assert_eq!(fs::read(&pure_rlib).unwrap(), pure_bytes);
        assert_eq!(
            fs::metadata(&pure_rlib).unwrap().modified().unwrap(),
            t_pure
        );
        server_task.abort();
    }

    #[test]
    fn overlay_rewrite_emitted_dep_info_files_strips_overlay_prefix_including_spaces_and_preserves_mtime()
     {
        let dir = tempfile::tempdir().unwrap();
        let space_root = dir.path().join("space root");
        let orig_deps = space_root.join("target/shardc/debug/deps");
        let orig_top = space_root.join("target/shardc/debug");
        fs::create_dir_all(&orig_deps).unwrap();
        fs::create_dir_all(&orig_top).unwrap();

        let scratch = tempfile::Builder::new()
            .prefix(".shardc-overlay-test-")
            .tempdir_in(&space_root)
            .unwrap();
        let ov_deps = scratch.path().join("overlay_cas_0");
        let ov_top = scratch.path().join("overlay_cas_1");
        fs::create_dir_all(&ov_deps).unwrap();
        fs::create_dir_all(&ov_top).unwrap();

        let mut overlay_dir_map = HashMap::new();
        overlay_dir_map.insert(orig_deps.clone(), ov_deps.clone());
        overlay_dir_map.insert(orig_top.clone(), ov_top.clone());

        let mut dep_info_rewrite_pairs = Vec::new();
        record_dep_info_pair(&mut dep_info_rewrite_pairs, &ov_deps, &orig_deps);
        record_dep_info_pair(&mut dep_info_rewrite_pairs, &ov_top, &orig_top);
        sort_and_dedup_dep_info_pairs(&mut dep_info_rewrite_pairs);

        let overlay = LocalInvocationOverlay {
            rewritten_args: Vec::new(),
            overlay_dir_map,
            has_shadow_tainted_rebuilds: false,
            dep_info_rewrite_pairs,
            _uds_claim_guard: None,
            _scratch_dir: scratch,
        };
        assert!(!overlay.dep_info_rewrite_pairs().is_empty());

        let escape_spaces = |p: &Path| p.display().to_string().replace(' ', "\\ ");
        let t_mtime = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_123);

        // Case 1: `--emit=dep-info,link` + `--out-dir` + `--crate-name` + `-C extra-filename=-abc123` -> `lib<crate><extra>.d`
        let lib_d = orig_deps.join("libmy_lib-abc123.d");
        let lib_d_content = format!(
            "{orig}/libmy_lib-abc123.rlib: {ov}/libdep-1.rlib {ov_top}/libtop.rlib\n# env-dep:DEP={ov_raw}/libdep-1.rlib\n",
            orig = escape_spaces(&orig_deps),
            ov = escape_spaces(&ov_deps),
            ov_top = escape_spaces(&ov_top),
            ov_raw = ov_deps.display(),
        );
        fs::write(&lib_d, &lib_d_content).unwrap();
        fs::set_permissions(&lib_d, fs::Permissions::from_mode(0o640)).unwrap();
        fs::File::open(&lib_d)
            .unwrap()
            .set_times(fs::FileTimes::new().set_modified(t_mtime))
            .unwrap();

        let lib_args = vec_args(&[
            "--sysroot",
            "--crate-name",
            "--crate-name",
            "my_lib",
            "--emit=dep-info,link",
            "--out-dir",
            orig_deps.to_str().unwrap(),
            "-C",
            "extra-filename=-abc123",
            "src/lib.rs",
        ]);
        overlay
            .rewrite_emitted_dep_info_files(LocalInvocationKind::Rustc, &lib_args, &space_root)
            .unwrap();

        let rewritten_lib_d = fs::read_to_string(&lib_d).unwrap();
        assert!(
            !rewritten_lib_d.contains("overlay_cas_"),
            "overlay prefix leaked into lib .d:\n{rewritten_lib_d}"
        );
        assert!(rewritten_lib_d.contains(&format!("{}/libdep-1.rlib", escape_spaces(&orig_deps))));
        assert!(rewritten_lib_d.contains(&format!("{}/libtop.rlib", escape_spaces(&orig_top))));
        assert!(rewritten_lib_d.contains(&format!("# env-dep:DEP={}/libdep-1.rlib", orig_deps.display())));
        let lib_meta = fs::metadata(&lib_d).unwrap();
        assert_eq!(lib_meta.modified().unwrap(), t_mtime);
        assert_eq!(lib_meta.permissions().mode() & 0o777, 0o640);

        // Case 2: attached `-o<path>` + explicit `--emit=dep-info=<path>` + bare `--emit dep-info` with default `out_dir = cwd`
        let attached_out = orig_top.join("my_bin");
        let attached_d = attached_out.with_extension("d");
        fs::write(
            &attached_d,
            format!("{}: {}/libdep-2.rlib\n", escape_spaces(&attached_out), escape_spaces(&ov_deps)),
        )
        .unwrap();
        let explicit_d = orig_top.join("custom.d");
        fs::write(
            &explicit_d,
            format!("out: {}/libdep-3.rlib\n", escape_spaces(&ov_deps)),
        )
        .unwrap();
        let cwd_default_d = space_root.join("cwd_crate.d");
        fs::write(
            &cwd_default_d,
            format!("cwd_crate: {}/libdep-4.rlib\n", escape_spaces(&ov_deps)),
        )
        .unwrap();

        let attached_args = vec_args(&[
            "--crate-name",
            "my_bin",
            "--emit",
            "dep-info,link",
            "--emit=dep-info=target/shardc/debug/custom.d",
            &format!("-o{}", attached_out.display()),
            "src/main.rs",
        ]);
        overlay
            .rewrite_emitted_dep_info_files(LocalInvocationKind::Rustc, &attached_args, &space_root)
            .unwrap();
        assert!(!fs::read_to_string(&attached_d).unwrap().contains("overlay_cas_"));
        assert!(!fs::read_to_string(&explicit_d).unwrap().contains("overlay_cas_"));

        let cwd_default_args = vec_args(&[
            "--crate-name=cwd_crate",
            "--emit=dep-info",
            "src/lib.rs",
        ]);
        overlay
            .rewrite_emitted_dep_info_files(
                LocalInvocationKind::Rustc,
                &cwd_default_args,
                &space_root,
            )
            .unwrap();
        let rewritten_cwd_d = fs::read_to_string(&cwd_default_d).unwrap();
        assert!(!rewritten_cwd_d.contains("overlay_cas_"));
        assert!(rewritten_cwd_d.contains(&format!("{}/libdep-4.rlib", escape_spaces(&orig_deps))));
    }

    #[tokio::test]
    async fn hydrate_for_local_invocation_isolated_daemon_cas_hardlinks_and_holds_claim_guard() {
        use crate::client::daemon::run_daemon_with_shutdown;
        use crate::coordinator::{CoordinatorState, serve_coordinator_on_listener};
        use std::os::unix::fs::MetadataExt;
        use tokio::net::TcpListener;

        let dir = tempfile::tempdir().unwrap();
        let mut coord_cfg = Config {
            data_dir: Some(dir.path().join("coord_data")),
            ..Config::default()
        };
        coord_cfg.coordinator.multi_tenant = false;
        coord_cfg.coordinator.crates_io_fetch = false;
        let state = CoordinatorState::open(&coord_cfg).unwrap();
        let pure_bytes = b"real-cas-hardlinked-rlib-bytes".to_vec();
        let pure_digest = state
            .cas
            .put_bytes(None, false, &pure_bytes, Duration::from_secs(60))
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let coord_url = format!("http://{}", listener.local_addr().unwrap());
        let server_task = tokio::spawn(async move {
            let _ = serve_coordinator_on_listener(listener, state).await;
        });

        let sock_path = dir.path().join("daemon.sock");
        let mut config = Config {
            data_dir: Some(dir.path().join("client_data")),
            ..Config::default()
        };
        config.client.coordinator_url = coord_url;
        config.client.daemon_socket = Some(sock_path.clone());

        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let daemon_cfg = config.clone();
        let daemon_sock = sock_path.clone();
        let daemon_task = tokio::spawn(async move {
            let _ = run_daemon_with_shutdown(
                &daemon_cfg,
                daemon_sock,
                Duration::from_secs(30),
                shutdown_rx,
            )
            .await;
        });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            if tokio::net::UnixStream::connect(&sock_path).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let daemon = DaemonClient::for_socket(&sock_path);
        let info = daemon.get_info(Duration::from_secs(2)).await.unwrap();

        let deps_dir = dir.path().join("target/shardc/debug/deps");
        fs::create_dir_all(&deps_dir).unwrap();
        let pure_rlib = deps_dir.join("libpure_dep-000.rlib");
        let real_non_stub = deps_dir.join("libreal_non_stub-111.rlib");
        fs::write(&real_non_stub, b"non-stub-rlib").unwrap();
        let t_pure = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_050);
        write_stub_with_mtime(&pure_rlib, &pure_bytes, false, Some(t_pure));

        let dag_store = DagStore::new(config.client_dag_dir());
        dag_store.record(&pure_digest, &[]).unwrap();

        let args = vec_args(&[
            "--crate-name",
            "app",
            "--crate-type",
            "bin",
            "-L",
            &format!("dependency={}", deps_dir.display()),
            "--extern",
            &format!("pure_dep={}", pure_rlib.display()),
            "src/main.rs",
        ]);

        let res = hydrate_for_local_invocation_isolated(
            &config,
            LocalInvocationKind::Rustc,
            &args,
            dir.path(),
            &dag_store,
            Some(&daemon),
        )
        .await
        .unwrap();

        let overlay = match res {
            LocalInvocationHydration::Hydrated {
                hydrated_count,
                hydrated_bytes,
                overlay,
            } => {
                assert_eq!(hydrated_count, 1);
                assert_eq!(hydrated_bytes, pure_bytes.len() as u64);
                overlay.expect("daemon CAS path must return an overlay")
            }
            other => panic!("expected Hydrated, got {other:?}"),
        };

        assert!(!overlay.has_shadow_tainted_rebuilds);
        assert!(overlay._uds_claim_guard.is_some());
        assert!(
            read_stub_file(&pure_rlib).unwrap().is_some(),
            "./target stub must stay untouched"
        );
        let ov_deps = overlay.resolve_overlay_dir(&deps_dir).unwrap();
        assert!(
            ov_deps.starts_with(&info.overlays_dir),
            "overlay dir {} must live inside daemon overlays_dir {}",
            ov_deps.display(),
            info.overlays_dir.display()
        );
        let ov_pure_rlib = ov_deps.join("libpure_dep-000.rlib");
        assert_eq!(fs::read(&ov_pure_rlib).unwrap(), pure_bytes);
        // Hardlinked to daemon CAS blob => nlink >= 2 (0 extra disk blocks).
        assert!(
            fs::metadata(&ov_pure_rlib).unwrap().nlink() >= 2,
            "expected CAS hardlink nlink >= 2"
        );
        // Non-stub entry in deps_dir is symlinked back to orig_dir.
        let ov_non_stub = ov_deps.join("libreal_non_stub-111.rlib");
        assert!(ov_non_stub.symlink_metadata().unwrap().file_type().is_symlink());

        drop(overlay);
        let _ = shutdown_tx.send(());
        let _ = daemon_task.await;
        server_task.abort();
    }

    async fn spawn_test_daemon_for_sweep(
        dir: &Path,
        coord_url: String,
    ) -> (
        Config,
        DaemonClient,
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<()>,
    ) {
        use crate::client::daemon::run_daemon_with_shutdown;

        let sock_path = dir.join("daemon.sock");
        let mut config = Config {
            data_dir: Some(dir.join("client_data")),
            ..Config::default()
        };
        config.client.coordinator_url = coord_url;
        config.client.daemon_socket = Some(sock_path.clone());

        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let daemon_cfg = config.clone();
        let daemon_sock = sock_path.clone();
        let daemon_task = tokio::spawn(async move {
            let _ = run_daemon_with_shutdown(
                &daemon_cfg,
                daemon_sock,
                Duration::from_secs(30),
                shutdown_rx,
            )
            .await;
        });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            if tokio::net::UnixStream::connect(&sock_path).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let daemon = DaemonClient::for_socket(&sock_path);
        (config, daemon, shutdown_tx, daemon_task)
    }

    #[tokio::test]
    async fn sweep_stale_target_stubs_removes_missing_stubs_and_paired_siblings_keeps_present() {
        use crate::coordinator::{CoordinatorState, serve_coordinator_on_listener};
        use tokio::net::TcpListener;

        let dir = tempfile::tempdir().unwrap();
        let mut coord_cfg = Config {
            data_dir: Some(dir.path().join("coord_data")),
            ..Config::default()
        };
        coord_cfg.coordinator.multi_tenant = false;
        coord_cfg.coordinator.crates_io_fetch = false;
        let state = CoordinatorState::open(&coord_cfg).unwrap();

        let present_rlib_bytes = b"present-rlib-bytes".to_vec();
        let present_rmeta_bytes = b"present-rmeta-bytes".to_vec();
        let paired_rmeta_bytes = b"paired-rmeta-still-in-cas-bytes".to_vec();
        state
            .cas
            .put_bytes(None, false, &present_rlib_bytes, Duration::from_secs(60))
            .unwrap();
        state
            .cas
            .put_bytes(None, false, &present_rmeta_bytes, Duration::from_secs(60))
            .unwrap();
        state
            .cas
            .put_bytes(None, false, &paired_rmeta_bytes, Duration::from_secs(60))
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let coord_url = format!("http://{}", listener.local_addr().unwrap());
        let server_task = tokio::spawn(async move {
            let _ = serve_coordinator_on_listener(listener, state).await;
        });

        let (config, daemon, shutdown_tx, daemon_task) =
            spawn_test_daemon_for_sweep(dir.path(), coord_url).await;

        let target_root = dir.path().join("target/shardc");
        let deps_dir = target_root.join("debug/deps");
        fs::create_dir_all(&deps_dir).unwrap();

        let present_rlib = deps_dir.join("libpresent-111.rlib");
        let present_rmeta = deps_dir.join("libpresent-111.rmeta");
        write_stub_with_mtime(&present_rlib, &present_rlib_bytes, false, None);
        write_stub_with_mtime(&present_rmeta, &present_rmeta_bytes, false, None);

        let missing_rlib = deps_dir.join("libmissing-222.rlib");
        let missing_rmeta = deps_dir.join("libmissing-222.rmeta");
        let missing_rlib_stub =
            write_stub_with_mtime(&missing_rlib, b"evicted-rlib-bytes", false, None);
        let missing_rmeta_stub =
            write_stub_with_mtime(&missing_rmeta, &paired_rmeta_bytes, false, None);

        let dag_store = DagStore::new(config.client_dag_dir());
        dag_store
            .record_bidirectional_pair(
                "libmissing-222.rlib",
                &missing_rlib_stub.digest,
                "libmissing-222.rmeta",
                &missing_rmeta_stub.digest,
            )
            .unwrap();

        let missing_rcgu = deps_dir.join("only_cgu-333.cgu0.rcgu.o");
        write_stub_with_mtime(&missing_rcgu, b"evicted-rcgu-o-bytes", false, None);

        let report = sweep_stale_target_stubs(&daemon, &config, &target_root).await;

        let mut expected_deleted = vec![
            lexical_normalize(&missing_rlib),
            lexical_normalize(&missing_rmeta),
            lexical_normalize(&missing_rcgu),
        ];
        expected_deleted.sort();

        assert!(report.rpc_succeeded);
        assert_eq!(report.scanned_stubs, 5);
        assert_eq!(report.missing_digests, 2);
        assert_eq!(report.deleted_paths, expected_deleted);

        assert!(!missing_rlib.exists());
        assert!(!missing_rmeta.exists());
        assert!(!missing_rcgu.exists());
        assert!(present_rlib.exists());
        assert!(present_rmeta.exists());

        let _ = shutdown_tx.send(());
        let _ = daemon_task.await;
        server_task.abort();
    }

    #[tokio::test]
    async fn sweep_stale_target_stubs_fails_open_when_coordinator_unreachable() {
        let dir = tempfile::tempdir().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let unreachable_url = format!("http://{}", listener.local_addr().unwrap());
        drop(listener);

        let (config, daemon, shutdown_tx, daemon_task) =
            spawn_test_daemon_for_sweep(dir.path(), unreachable_url).await;

        let target_root = dir.path().join("target/shardc");
        let deps_dir = target_root.join("debug/deps");
        fs::create_dir_all(&deps_dir).unwrap();
        let stub_path = deps_dir.join("libstale-111.rlib");
        write_stub_with_mtime(&stub_path, b"unreachable-coordinator-stub", false, None);

        let report = sweep_stale_target_stubs(&daemon, &config, &target_root).await;

        assert!(!report.rpc_succeeded);
        assert_eq!(report.scanned_stubs, 1);
        assert_eq!(report.missing_digests, 0);
        assert!(report.deleted_paths.is_empty());
        assert!(stub_path.exists());

        let _ = shutdown_tx.send(());
        let _ = daemon_task.await;
    }

    #[tokio::test]
    async fn sweep_stale_target_stubs_handles_missing_target_dir_and_empty_dir() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = Config {
            data_dir: Some(dir.path().join("client_data")),
            ..Config::default()
        };
        config.client.coordinator_url = "http://127.0.0.1:1".to_string();
        let daemon = DaemonClient::for_socket(&dir.path().join("unused.sock"));

        let missing_dir = dir.path().join("missing-target");
        let missing_report = sweep_stale_target_stubs(&daemon, &config, &missing_dir).await;
        assert_eq!(
            missing_report,
            StaleStubSweepReport {
                scanned_stubs: 0,
                missing_digests: 0,
                deleted_paths: Vec::new(),
                rpc_succeeded: true,
            }
        );

        let empty_dir = dir.path().join("empty-target");
        fs::create_dir_all(&empty_dir).unwrap();
        let empty_report = sweep_stale_target_stubs(&daemon, &config, &empty_dir).await;
        assert_eq!(
            empty_report,
            StaleStubSweepReport {
                scanned_stubs: 0,
                missing_digests: 0,
                deleted_paths: Vec::new(),
                rpc_succeeded: true,
            }
        );
    }

    #[test]
    fn is_daemon_uds_unavailable_error_distinguishes_uds_vs_coordinator_errors() {
        assert!(is_daemon_uds_unavailable_error(&anyhow::anyhow!(
            "failed to connect to daemon socket /tmp/shardc.sock: No such file or directory"
        )));
        assert!(is_daemon_uds_unavailable_error(&anyhow::anyhow!(
            "unexpected EOF reading UDS frame"
        )));
        assert!(is_daemon_uds_unavailable_error(&anyhow::anyhow!(
            "truncated UDS frame length"
        )));
        let io_err: anyhow::Error =
            std::io::Error::new(std::io::ErrorKind::BrokenPipe, "broken pipe").into();
        assert!(is_daemon_uds_unavailable_error(&io_err));

        assert!(!is_daemon_uds_unavailable_error(&anyhow::anyhow!(
            "daemon error: HydrateStubs failed: coordinator offline (circuit breaker open): http://127.0.0.1:50051"
        )));
        assert!(!is_daemon_uds_unavailable_error(&anyhow::anyhow!(
            "daemon error: EnsureCasBlobs failed: failed to connect to coordinator at http://127.0.0.1:50051"
        )));
        // Even if wrapped with an io::Error source, `daemon error:` responses must never bypass daemon.
        let daemon_wrapped_io = anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "connection refused",
        ))
        .context("daemon error: HydrateStubs failed: coordinator unreachable");
        assert!(!is_daemon_uds_unavailable_error(&daemon_wrapped_io));
    }

    #[tokio::test]
    async fn hydrate_targets_does_not_bypass_daemon_when_circuit_breaker_open() {
        use tokio::net::TcpListener;

        let dir = tempfile::tempdir().unwrap();

        // Bind a TCP listener that accepts and holds connections without sending an HTTP/2
        // preface. Direct gRPC would block for the 5 s connect timeout against this listener,
        // proving `hydrate_targets_with_daemon_or_direct` stays under 250 ms only if it fails
        // fast from the daemon's open circuit breaker without dialing directly.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stalling_url = format!("http://{}", listener.local_addr().unwrap());
        let stall_task = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });

        let (config, daemon, shutdown_tx, daemon_task) =
            spawn_test_daemon_for_sweep(dir.path(), stalling_url.clone()).await;

        let probe = daemon
            .get_cluster_status_with_offline(&stalling_url, None, Duration::from_millis(100))
            .await
            .unwrap();
        assert!(probe.offline, "timed-out probe must mark coordinator offline");

        let stub_path = dir.path().join("target/shardc/debug/deps/libdemo-000.rlib");
        let stub = write_stub_with_mtime(&stub_path, b"demo-rlib-bytes", false, None);
        let targets = vec![HydrateTarget {
            path: stub_path.clone(),
            stub,
        }];

        let started = std::time::Instant::now();
        let err = hydrate_targets_with_daemon_or_direct(&config, &targets, Some(&daemon))
            .await
            .expect_err("open circuit breaker must fail fast");
        let elapsed = started.elapsed();

        assert!(
            elapsed < Duration::from_millis(250),
            "expected fail-fast < 250ms without direct gRPC dial, took {elapsed:?}"
        );
        let msg = format!("{err:#}");
        assert!(
            msg.contains(crate::client::daemon::COORDINATOR_OFFLINE_ERR_MARKER),
            "expected daemon circuit-breaker error, got: {msg}"
        );

        let _ = shutdown_tx.send(());
        let _ = daemon_task.await;
        stall_task.abort();
    }

    #[tokio::test]
    async fn remove_all_stubs_in_target_dir_deletes_stubs_and_preserves_real_files() {
        let dir = tempfile::tempdir().unwrap();
        let target_root = dir.path().join("custom_target");
        let deps_dir = target_root.join("release/deps");
        fs::create_dir_all(&deps_dir).unwrap();
        let dag_dir = dir.path().join("dag");

        let stub_rlib = deps_dir.join("libdep-111.rlib");
        let stub_rmeta = deps_dir.join("libdep-111.rmeta");
        let real_rlib = deps_dir.join("libreal-222.rlib");

        write_stub_with_mtime(&stub_rlib, b"stub-rlib-bytes", false, None);
        write_stub_with_mtime(&stub_rmeta, b"stub-rmeta-bytes", false, None);
        write_real_file(&real_rlib, b"real-compiled-rlib-bytes");

        let removed = remove_all_stubs_in_target_dir(&target_root, &dag_dir).await;
        assert_eq!(removed, 2);
        assert!(!stub_rlib.exists(), "stub .rlib must be removed");
        assert!(!stub_rmeta.exists(), "stub .rmeta must be removed");
        assert!(real_rlib.exists(), "real non-stub file must be preserved");
    }
}

#[cfg(test)]
mod pe_stub_discovery_tests {
    use super::*;
    use crate::stub::{ExecStubMetadata, write_pe_exec_stub_atomic};
    use tempfile::TempDir;

    #[tokio::test]
    async fn discover_stubs_recursively_finds_pe_exec_stub_exe_and_ignores_regular_exe() {
        let dir = TempDir::new().unwrap();
        let mut dummy_trampoline = vec![0x90u8; 2048];
        dummy_trampoline[0..2].copy_from_slice(b"MZ");

        let real_bytes = b"MZ-real-windows-test-binary";
        let digest = blake3::hash(real_bytes).to_hex().to_string();
        let meta = ExecStubMetadata {
            digest: digest.clone(),
            size_bytes: real_bytes.len() as u64,
            coordinator_url: "https://coord.example.com:9876".to_string(),
        };

        let pe_stub_path = dir.path().join("deps/my_test-1234.exe");
        write_pe_exec_stub_atomic(
            &pe_stub_path,
            &dummy_trampoline,
            &meta,
            Some("x86_64-pc-windows-msvc"),
        )
        .unwrap();

        let upper_pe_stub_path = dir.path().join("MY_BIN.EXE");
        write_pe_exec_stub_atomic(&upper_pe_stub_path, &dummy_trampoline, &meta, None).unwrap();

        let regular_exe_path = dir.path().join("deps/regular.exe");
        let mut regular_pe = vec![0u8; 2048];
        regular_pe[0..2].copy_from_slice(b"MZ");
        std::fs::write(&regular_exe_path, &regular_pe).unwrap();

        // A file with PE stub bytes but non-.exe extension should not be discovered as a PE stub.
        let non_exe_path = dir.path().join("deps/not_an_exe.bin");
        write_pe_exec_stub_atomic(&non_exe_path, &dummy_trampoline, &meta, None).unwrap();

        let targets = discover_stubs_recursively(dir.path().to_path_buf()).await;
        let expected_stub = StubMetadata {
            digest,
            size_bytes: real_bytes.len() as u64,
            is_executable: true,
            artifact_kind: StubArtifactKind::Other,
            linked_glibc: None,
        };
        assert_eq!(
            targets,
            vec![
                HydrateTarget {
                    path: lexical_normalize(&upper_pe_stub_path),
                    stub: expected_stub.clone(),
                },
                HydrateTarget {
                    path: lexical_normalize(&pe_stub_path),
                    stub: expected_stub,
                },
            ]
        );
    }

    #[test]
    fn compact_args_if_oversized_keeps_clippy_control_flags_and_special_args_inline() {
        let dir = TempDir::new().unwrap();
        let big_flag1 = format!("-Ldependency={}", "a".repeat(70 * 1024));
        let big_flag2 = format!("-Ldependency={}", "b".repeat(1024));

        // 1. ClippyDriver keeps rustc argv[0], --cap-lints allow, @nested.rsp, and "" inline,
        //    spilling separated bulky chunks into `clippy.rsp` and `1.clippy.rsp`.
        let clippy_args = vec![
            "rustc".to_string(),
            "--cap-lints".to_string(),
            "allow".to_string(),
            big_flag1.clone(),
            "@nested.rsp".to_string(),
            "".to_string(),
            big_flag2.clone(),
            "src/lib.rs".to_string(),
        ];
        let compacted = compact_args_if_oversized(
            LocalInvocationKind::ClippyDriver,
            clippy_args,
            dir.path(),
            "clippy.rsp",
        )
        .unwrap();
        assert_eq!(compacted.len(), 7);
        assert_eq!(compacted[0], "rustc");
        assert_eq!(compacted[1], "--cap-lints");
        assert_eq!(compacted[2], "allow");
        assert!(compacted[3].starts_with('@'));
        assert!(compacted[3].ends_with("clippy.rsp"));
        assert_eq!(compacted[4], "@nested.rsp");
        assert_eq!(compacted[5], "");
        assert!(compacted[6].starts_with('@'));
        assert!(compacted[6].ends_with("1.clippy.rsp"));
        assert_eq!(
            std::fs::read_to_string(&compacted[3][1..]).unwrap(),
            format!("{big_flag1}\n")
        );
        assert_eq!(
            std::fs::read_to_string(&compacted[6][1..]).unwrap(),
            format!("{big_flag2}\nsrc/lib.rs\n")
        );

        // 2. Non-ClippyDriver (Rustc) also uses chunked compaction when @nested.rsp or multiline
        //    args are present, keeping them inline in exact order.
        let rustc_args = vec![
            "--crate-name".to_string(),
            "demo".to_string(),
            big_flag1.clone(),
            "@nested.rsp".to_string(),
            "line1\nline2".to_string(),
            big_flag2.clone(),
        ];
        let rustc_compacted = compact_args_if_oversized(
            LocalInvocationKind::Rustc,
            rustc_args,
            dir.path(),
            "rustc.rsp",
        )
        .unwrap();
        assert_eq!(rustc_compacted.len(), 4);
        assert!(rustc_compacted[0].starts_with('@'));
        assert!(rustc_compacted[0].ends_with("rustc.rsp"));
        assert_eq!(rustc_compacted[1], "@nested.rsp");
        assert_eq!(rustc_compacted[2], "line1\nline2");
        assert!(rustc_compacted[3].starts_with('@'));
        assert!(rustc_compacted[3].ends_with("1.rustc.rsp"));
        assert_eq!(
            std::fs::read_to_string(&rustc_compacted[0][1..]).unwrap(),
            format!("--crate-name\ndemo\n{big_flag1}\n")
        );
        assert_eq!(
            std::fs::read_to_string(&rustc_compacted[3][1..]).unwrap(),
            format!("{big_flag2}\n")
        );
    }
}
