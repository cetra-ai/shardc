use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

/// Per-invocation Distributed ThinLTO (DTLTO) telemetry counters and fallback reason.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DtltoTelemetry {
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
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fallback_reason: String,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub stage_ms: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub thin_link_ms: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub parse_dist_ms: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub s3_upload_ms: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub materialize_ms: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub final_link_ms: u64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub prelink_hit: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub prelink_miss_reason: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub used_mold: bool,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub coord_head_ms: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub fleet_compute_ms: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub slowest_task_ms: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub slowest_bc_name: String,
}

impl DtltoTelemetry {
    /// Returns `true` when all counters, phase timings, flags, and strings are empty/zero.
    pub fn is_empty(&self) -> bool {
        self.jobs == 0
            && self.hits == 0
            && self.misses == 0
            && self.wall_ms == 0
            && self.local_fallback_jobs == 0
            && self.fallback_reason.is_empty()
            && self.stage_ms == 0
            && self.thin_link_ms == 0
            && self.parse_dist_ms == 0
            && self.s3_upload_ms == 0
            && self.materialize_ms == 0
            && self.final_link_ms == 0
            && !self.prelink_hit
            && self.prelink_miss_reason.is_empty()
            && !self.used_mold
            && self.coord_head_ms == 0
            && self.fleet_compute_ms == 0
            && self.slowest_task_ms == 0
            && self.slowest_bc_name.is_empty()
    }
}

/// Per-invocation remote pipeline timings and byte counters returned by the client daemon.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct RemoteTraceStats {
    pub ac_lookup_ms: u64,
    pub find_missing_ms: u64,
    pub upload_ms: u64,
    pub queue_wait_ms: u64,
    pub remote_exec_ms: u64,
    pub download_ms: u64,
    pub bytes_uploaded: u64,
    pub bytes_downloaded: u64,
    pub thin_target_bytes_avoided: u64,
    pub output_files: u32,
    pub from_action_cache: bool,
    pub was_sharded: bool,
    pub orig_compile_ms: u64,
    pub orig_worker_speed_score: f64,
    pub local_ac_hit: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dtlto_telemetry: Option<DtltoTelemetry>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub delta_applied: bool,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub delta_bytes: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub delta_encode_ms: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub delta_apply_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delta_fallback_reason: Option<String>,
    pub assigned_parallel_frontend_threads: u32,
    pub assigned_cpu_slots: u32,
}

impl RemoteTraceStats {
    /// Accumulates counters from a subsequent attempt (e.g. reactive sysroot or tree-bundle retry).
    pub fn merge_from(&mut self, other: &Self) {
        self.ac_lookup_ms = self.ac_lookup_ms.saturating_add(other.ac_lookup_ms);
        self.find_missing_ms = self.find_missing_ms.saturating_add(other.find_missing_ms);
        self.upload_ms = self.upload_ms.saturating_add(other.upload_ms);
        self.queue_wait_ms = self.queue_wait_ms.saturating_add(other.queue_wait_ms);
        self.remote_exec_ms = self.remote_exec_ms.saturating_add(other.remote_exec_ms);
        self.download_ms = self.download_ms.saturating_add(other.download_ms);
        self.bytes_uploaded = self.bytes_uploaded.saturating_add(other.bytes_uploaded);
        self.bytes_downloaded = self.bytes_downloaded.saturating_add(other.bytes_downloaded);
        self.thin_target_bytes_avoided = self
            .thin_target_bytes_avoided
            .saturating_add(other.thin_target_bytes_avoided);
        self.output_files = other.output_files;
        self.from_action_cache = other.from_action_cache;
        self.local_ac_hit = other.local_ac_hit;
        self.was_sharded = self.was_sharded || other.was_sharded;
        if other.orig_compile_ms > 0 {
            self.orig_compile_ms = other.orig_compile_ms;
        }
        if other.orig_worker_speed_score > 0.0 {
            self.orig_worker_speed_score = other.orig_worker_speed_score;
        }
        if let Some(ref dtlto) = other.dtlto_telemetry {
            self.dtlto_telemetry = Some(dtlto.clone());
        }
        if other.delta_applied {
            self.delta_applied = true;
            self.delta_bytes = other.delta_bytes;
            self.delta_encode_ms = other.delta_encode_ms;
            self.delta_apply_ms = other.delta_apply_ms;
            self.delta_fallback_reason = None;
        } else if other.delta_fallback_reason.is_some() && !self.delta_applied {
            self.delta_fallback_reason = other.delta_fallback_reason.clone();
        }
        if other.assigned_parallel_frontend_threads > 0 {
            self.assigned_parallel_frontend_threads = other.assigned_parallel_frontend_threads;
        }
        if other.assigned_cpu_slots > 0 {
            self.assigned_cpu_slots = other.assigned_cpu_slots;
        }
    }
}

/// Crate metadata extracted from `rustc` arguments without performing filesystem I/O.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TraceCrateMeta {
    pub crate_name: Option<String>,
    pub crate_type: Option<String>,
    pub opt_level: String,
    pub target_triple: Option<String>,
    pub is_build_script: bool,
    pub is_proc_macro: bool,
    pub is_test: bool,
}

/// One JSONL diagnostic record emitted per `rustc` wrapper invocation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TraceRecord {
    pub crate_name: Option<String>,
    pub crate_type: Option<String>,
    pub opt_level: String,
    pub target_triple: Option<String>,
    pub is_build_script: bool,
    pub is_proc_macro: bool,
    pub pid: u32,
    pub start_unix_ms: u64,
    pub total_ms: u64,
    pub exit_code: i32,
    pub classify_ms: u64,
    pub collect_ms: u64,
    #[serde(default)]
    pub ac_lookup_ms: u64,
    pub find_missing_ms: u64,
    pub upload_ms: u64,
    pub queue_wait_ms: u64,
    pub remote_exec_ms: u64,
    pub download_ms: u64,
    pub local_exec_ms: u64,
    pub bytes_uploaded: u64,
    pub bytes_downloaded: u64,
    #[serde(default)]
    pub thin_target_bytes_avoided: u64,
    pub input_files: u32,
    pub output_files: u32,
    /// One of: "remote_hit", "remote_miss", "sharded", "local_fallback", "local_only", "disabled", "error".
    pub outcome: String,
    pub fallback_reason: Option<String>,
    pub cgu_sharded: bool,
    pub from_action_cache: bool,
    pub link_mode: Option<String>,
    #[serde(default)]
    pub local_ac_hit: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dtlto_telemetry: Option<DtltoTelemetry>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub delta_applied: bool,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub delta_bytes: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub delta_encode_ms: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub delta_apply_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delta_fallback_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assigned_parallel_frontend_threads: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assigned_cpu_slots: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pipelined_metadata_emitted: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pipelined_metadata_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pipelined_metadata_deferred_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fast_rmeta_speculative: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fast_rmeta_mismatch: Option<bool>,
}

fn take_flag_value<'a>(args: &'a [String], i: usize, flag: &str) -> Option<(&'a str, usize)> {
    let arg = args[i].as_str();
    if arg == flag {
        let next = args.get(i + 1)?.as_str();
        if next == "--" {
            return None;
        }
        Some((next, 2))
    } else if let Some(val) = arg
        .strip_prefix(flag)
        .and_then(|rest| rest.strip_prefix('='))
    {
        Some((val, 1))
    } else {
        None
    }
}

fn update_opt_level_from_codegen(val: &str, opt_level: &mut String) {
    if let Some((key, rhs)) = val.split_once('=')
        && key.replace('_', "-") == "opt-level"
        && !rhs.is_empty()
    {
        *opt_level = rhs.to_string();
    }
}

fn update_extra_filename_from_codegen(val: &str, extra_filename: &mut String) {
    if let Some((key, rhs)) = val.split_once('=')
        && key.replace('_', "-") == "extra-filename"
    {
        *extra_filename = rhs.to_string();
    }
}

const MAX_ARTIFACT_DEP_KEYS: usize = 256;

/// Normalizes an `--extern` artifact path to its Cargo stem (`{crate_name}{extra_filename}`).
/// Strips directory prefix, extension (`.rlib`, `.rmeta`, `.so`, `.dylib`, `.dll`),
/// and one leading `lib` for non-`.dll` extensions.
pub fn normalize_extern_artifact_stem(path: &str) -> Option<String> {
    let basename = path.rsplit(['/', '\\']).next()?;
    let stem = if let Some(s) = basename
        .strip_suffix(".rlib")
        .or_else(|| basename.strip_suffix(".rmeta"))
        .or_else(|| basename.strip_suffix(".so"))
        .or_else(|| basename.strip_suffix(".dylib"))
    {
        s.strip_prefix("lib").unwrap_or(s)
    } else {
        basename.strip_suffix(".dll")?
    };
    if stem.is_empty() {
        None
    } else {
        Some(stem.to_string())
    }
}

/// Extracts `(output_artifact_key, extern_artifact_keys)` from `rustc` args without I/O.
/// - `output_artifact_key`: `Some(format!("{crate_name}{extra_filename}"))` when `--crate-name` is present.
/// - `extern_artifact_keys`: deduplicated normalized stems from every `--extern [<opts>:]<name>=<path>` flag (capped at 256).
pub fn extract_artifact_dep_keys(args: &[String]) -> (Option<String>, Vec<String>) {
    let mut crate_name: Option<String> = None;
    let mut extra_filename = String::new();
    let mut extern_keys: Vec<String> = Vec::new();
    let mut seen_externs: HashSet<String> = HashSet::new();

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }

        if let Some((val, step)) = take_flag_value(args, i, "--crate-name") {
            if !val.is_empty() {
                crate_name = Some(val.to_string());
            }
            i += step;
            continue;
        }

        if let Some((val, step)) = take_flag_value(args, i, "--extern") {
            if extern_keys.len() < MAX_ARTIFACT_DEP_KEYS
                && let Some((_, path)) = val.split_once('=')
                && let Some(stem) = normalize_extern_artifact_stem(path)
                && seen_externs.insert(stem.clone())
            {
                extern_keys.push(stem);
            }
            i += step;
            continue;
        }

        if arg == "-C" || arg == "--codegen" {
            if let Some(val) = args.get(i + 1).map(String::as_str) {
                if val == "--" {
                    break;
                }
                update_extra_filename_from_codegen(val, &mut extra_filename);
                i += 2;
                continue;
            }
        } else if let Some(val) = arg.strip_prefix("--codegen=") {
            update_extra_filename_from_codegen(val, &mut extra_filename);
            i += 1;
            continue;
        } else if let Some(val) = arg.strip_prefix("-C")
            && !val.is_empty()
        {
            update_extra_filename_from_codegen(val, &mut extra_filename);
            i += 1;
            continue;
        }

        i += 1;
    }

    let output_artifact_key = crate_name.map(|name| format!("{name}{extra_filename}"));
    (output_artifact_key, extern_keys)
}

/// Extracts crate identity, crate type, optimization level, and target triple from `rustc` args.
pub fn extract_trace_crate_meta(args: &[String]) -> TraceCrateMeta {
    let mut crate_name: Option<String> = None;
    let mut crate_types: Vec<&str> = Vec::new();
    let mut opt_level = "0".to_string();
    let mut target_triple: Option<String> = None;
    let mut is_build_script = false;
    let mut is_proc_macro = false;
    let mut has_test = false;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }

        if let Some((val, step)) = take_flag_value(args, i, "--crate-name") {
            if !val.is_empty() {
                crate_name = Some(val.to_string());
                is_build_script = val.starts_with("build_script_");
            }
            i += step;
            continue;
        }

        if let Some((val, step)) = take_flag_value(args, i, "--crate-type") {
            for ty in val.split(',').filter(|t| !t.is_empty()) {
                if ty == "proc-macro" {
                    is_proc_macro = true;
                }
                crate_types.push(ty);
            }
            i += step;
            continue;
        }

        if arg == "--test" {
            has_test = true;
            i += 1;
            continue;
        }

        if let Some((val, step)) = take_flag_value(args, i, "--target") {
            if !val.is_empty() {
                target_triple = Some(val.to_string());
            }
            i += step;
            continue;
        }

        if arg == "-O" {
            opt_level = "2".to_string();
            i += 1;
            continue;
        }

        if arg == "-C" || arg == "--codegen" {
            if let Some(val) = args.get(i + 1).map(String::as_str) {
                if val == "--" {
                    break;
                }
                update_opt_level_from_codegen(val, &mut opt_level);
                i += 2;
                continue;
            }
        } else if let Some(val) = arg.strip_prefix("--codegen=") {
            update_opt_level_from_codegen(val, &mut opt_level);
            i += 1;
            continue;
        } else if let Some(val) = arg.strip_prefix("-C")
            && !val.is_empty()
        {
            update_opt_level_from_codegen(val, &mut opt_level);
            i += 1;
            continue;
        }

        i += 1;
    }

    let crate_type = if has_test && crate_types.is_empty() {
        Some("test".to_string())
    } else if !crate_types.is_empty() {
        Some(crate_types.join(","))
    } else {
        None
    };

    TraceCrateMeta {
        crate_name,
        crate_type,
        opt_level,
        target_triple,
        is_build_script,
        is_proc_macro,
        is_test: has_test,
    }
}

/// Appends one `TraceRecord` as a single JSON line using `O_APPEND` for concurrent safety.
pub fn write_trace_record(path: &Path, record: &TraceRecord) -> std::io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut buf = serde_json::to_vec(record).map_err(std::io::Error::other)?;
    buf.push(b'\n');
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    file.write_all(&buf)
}

/// Tracks per-invocation phase timings, byte counters, and outcome before writing a `TraceRecord`.
pub struct TraceSession {
    path: Option<PathBuf>,
    started: Instant,
    record: TraceRecord,
    is_test: bool,
    orig_compile_ms: u64,
    orig_worker_speed_score: f64,
    telemetry_stderr: Vec<u8>,
    shadow_proc_macro_count: u32,
    debuginfo_enabled: bool,
    is_clippy: bool,
    is_rustdoc_test: bool,
    output_artifact_key: Option<String>,
    extern_artifact_keys: Vec<String>,
}

impl TraceSession {
    /// Starts a new trace session from `rustc` arguments without performing filesystem I/O.
    pub fn start(path: Option<PathBuf>, args: &[String]) -> Self {
        let meta = extract_trace_crate_meta(args);
        let (output_artifact_key, extern_artifact_keys) = extract_artifact_dep_keys(args);
        let start_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        Self {
            path,
            started: Instant::now(),
            is_test: meta.is_test,
            orig_compile_ms: 0,
            orig_worker_speed_score: 0.0,
            telemetry_stderr: Vec::new(),
            shadow_proc_macro_count: 0,
            debuginfo_enabled: false,
            is_clippy: false,
            is_rustdoc_test: false,
            output_artifact_key,
            extern_artifact_keys,
            record: TraceRecord {
                crate_name: meta.crate_name,
                crate_type: meta.crate_type,
                opt_level: meta.opt_level,
                target_triple: meta.target_triple,
                is_build_script: meta.is_build_script,
                is_proc_macro: meta.is_proc_macro,
                pid: std::process::id(),
                start_unix_ms,
                total_ms: 0,
                exit_code: 0,
                classify_ms: 0,
                collect_ms: 0,
                ac_lookup_ms: 0,
                find_missing_ms: 0,
                upload_ms: 0,
                queue_wait_ms: 0,
                remote_exec_ms: 0,
                download_ms: 0,
                local_exec_ms: 0,
                bytes_uploaded: 0,
                bytes_downloaded: 0,
                thin_target_bytes_avoided: 0,
                input_files: 0,
                output_files: 0,
                outcome: String::new(),
                fallback_reason: None,
                cgu_sharded: false,
                from_action_cache: false,
                link_mode: None,
                local_ac_hit: false,
                dtlto_telemetry: None,
                delta_applied: false,
                delta_bytes: 0,
                delta_encode_ms: 0,
                delta_apply_ms: 0,
                delta_fallback_reason: None,
                assigned_parallel_frontend_threads: None,
                assigned_cpu_slots: None,
                pipelined_metadata_emitted: None,
                pipelined_metadata_ms: None,
                pipelined_metadata_deferred_reason: None,
                fast_rmeta_speculative: None,
                fast_rmeta_mismatch: None,
            },
        }
    }

    pub fn crate_meta(&self) -> TraceCrateMeta {
        TraceCrateMeta {
            crate_name: self.record.crate_name.clone(),
            crate_type: self.record.crate_type.clone(),
            opt_level: self.record.opt_level.clone(),
            target_triple: self.record.target_triple.clone(),
            is_build_script: self.record.is_build_script,
            is_proc_macro: self.record.is_proc_macro,
            is_test: self.is_test,
        }
    }

    pub fn start_unix_ms(&self) -> u64 {
        self.record.start_unix_ms
    }

    pub fn elapsed_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    pub fn outcome(&self) -> &str {
        &self.record.outcome
    }

    pub fn fallback_reason(&self) -> Option<&str> {
        self.record.fallback_reason.as_deref()
    }

    pub fn thin_target_bytes_avoided(&self) -> u64 {
        self.record.thin_target_bytes_avoided
    }

    pub fn orig_compile_ms(&self) -> u64 {
        self.orig_compile_ms
    }

    pub fn orig_worker_speed_score(&self) -> f64 {
        self.orig_worker_speed_score
    }

    pub fn telemetry_stderr(&self) -> &[u8] {
        &self.telemetry_stderr
    }

    pub fn set_telemetry_stderr(&mut self, stderr: Vec<u8>) {
        self.telemetry_stderr = stderr;
    }

    pub fn set_target_triple_if_missing(&mut self, triple: &str) {
        if self.record.target_triple.is_none() && !triple.is_empty() {
            self.record.target_triple = Some(triple.to_string());
        }
    }

    pub fn set_classify_ms(&mut self, ms: u64) {
        self.record.classify_ms = ms;
    }

    pub fn add_collect_ms(&mut self, ms: u64) {
        self.record.collect_ms = self.record.collect_ms.saturating_add(ms);
    }

    pub fn set_input_files(&mut self, count: u32) {
        self.record.input_files = count;
    }

    pub fn set_link_mode(&mut self, mode: Option<&str>) {
        self.record.link_mode = mode.map(ToString::to_string);
    }

    pub fn target_triple(&self) -> Option<&str> {
        self.record.target_triple.as_deref()
    }

    pub fn link_mode(&self) -> Option<&str> {
        self.record.link_mode.as_deref()
    }

    pub fn shadow_proc_macro_count(&self) -> u32 {
        self.shadow_proc_macro_count
    }

    pub fn set_shadow_proc_macro_count(&mut self, count: u32) {
        self.shadow_proc_macro_count = count;
    }

    pub fn debuginfo_enabled(&self) -> bool {
        self.debuginfo_enabled
    }

    pub fn set_debuginfo_enabled(&mut self, enabled: bool) {
        self.debuginfo_enabled = enabled;
    }

    pub fn is_clippy(&self) -> bool {
        self.is_clippy
    }

    pub fn set_is_clippy(&mut self, is_clippy: bool) {
        self.is_clippy = is_clippy;
    }

    pub fn is_rustdoc_test(&self) -> bool {
        self.is_rustdoc_test
    }

    pub fn set_is_rustdoc_test(&mut self, is_rustdoc_test: bool) {
        self.is_rustdoc_test = is_rustdoc_test;
    }

    pub fn output_artifact_key(&self) -> Option<&str> {
        self.output_artifact_key.as_deref()
    }

    pub fn extern_artifact_keys(&self) -> &[String] {
        &self.extern_artifact_keys
    }

    pub fn upload_ms(&self) -> u64 {
        self.record.upload_ms
    }

    pub fn queue_wait_ms(&self) -> u64 {
        self.record.queue_wait_ms
    }

    pub fn remote_exec_ms(&self) -> u64 {
        self.record.remote_exec_ms
    }

    pub fn download_ms(&self) -> u64 {
        self.record.download_ms
    }

    pub fn bytes_downloaded(&self) -> u64 {
        self.record.bytes_downloaded
    }

    pub fn dtlto_telemetry(&self) -> Option<&DtltoTelemetry> {
        self.record.dtlto_telemetry.as_ref()
    }

    pub fn add_local_exec_ms(&mut self, ms: u64) {
        self.record.local_exec_ms = self.record.local_exec_ms.saturating_add(ms);
    }

    pub fn merge_remote_stats(&mut self, stats: &RemoteTraceStats) {
        self.record.ac_lookup_ms = self
            .record
            .ac_lookup_ms
            .saturating_add(stats.ac_lookup_ms);
        self.record.find_missing_ms = self
            .record
            .find_missing_ms
            .saturating_add(stats.find_missing_ms);
        self.record.upload_ms = self.record.upload_ms.saturating_add(stats.upload_ms);
        self.record.queue_wait_ms = self
            .record
            .queue_wait_ms
            .saturating_add(stats.queue_wait_ms);
        self.record.remote_exec_ms = self
            .record
            .remote_exec_ms
            .saturating_add(stats.remote_exec_ms);
        self.record.download_ms = self.record.download_ms.saturating_add(stats.download_ms);
        self.record.bytes_uploaded = self
            .record
            .bytes_uploaded
            .saturating_add(stats.bytes_uploaded);
        self.record.bytes_downloaded = self
            .record
            .bytes_downloaded
            .saturating_add(stats.bytes_downloaded);
        self.record.thin_target_bytes_avoided = self
            .record
            .thin_target_bytes_avoided
            .saturating_add(stats.thin_target_bytes_avoided);
        self.record.output_files = stats.output_files;
        self.record.cgu_sharded |= stats.was_sharded;
        self.record.from_action_cache = stats.from_action_cache;
        self.record.local_ac_hit = stats.local_ac_hit;
        if stats.orig_compile_ms > 0 {
            self.orig_compile_ms = stats.orig_compile_ms;
        }
        if stats.orig_worker_speed_score > 0.0 {
            self.orig_worker_speed_score = stats.orig_worker_speed_score;
        }
        if let Some(ref dtlto) = stats.dtlto_telemetry {
            self.record.dtlto_telemetry = Some(dtlto.clone());
        }
        if stats.delta_applied {
            self.record.delta_applied = true;
            self.record.delta_bytes = stats.delta_bytes;
            self.record.delta_encode_ms = stats.delta_encode_ms;
            self.record.delta_apply_ms = stats.delta_apply_ms;
            self.record.delta_fallback_reason = None;
        } else if stats.delta_fallback_reason.is_some() && !self.record.delta_applied {
            self.record.delta_fallback_reason = stats.delta_fallback_reason.clone();
        }
        if stats.assigned_parallel_frontend_threads > 0 {
            self.record.assigned_parallel_frontend_threads =
                Some(stats.assigned_parallel_frontend_threads);
        }
        if stats.assigned_cpu_slots > 0 {
            self.record.assigned_cpu_slots = Some(stats.assigned_cpu_slots);
        }
    }

    pub fn set_pipelined_metadata_deferred_reason(&mut self, reason: Option<&str>) {
        self.record.pipelined_metadata_deferred_reason = reason.map(ToString::to_string);
    }

    pub fn record_pipelined_metadata_emitted(&mut self) {
        self.record.pipelined_metadata_emitted = Some(true);
        self.record.pipelined_metadata_ms = Some(self.elapsed_ms());
        self.record.pipelined_metadata_deferred_reason = None;
    }

    pub fn record_fast_rmeta_speculative(&mut self) {
        self.record.fast_rmeta_speculative = Some(true);
    }

    pub fn record_fast_rmeta_mismatch(&mut self) {
        self.record.fast_rmeta_mismatch = Some(true);
    }

    pub fn set_outcome(&mut self, outcome: &str, fallback_reason: Option<String>) {
        self.record.outcome = outcome.to_string();
        self.record.fallback_reason = fallback_reason;
        if !matches!(outcome, "remote_hit" | "remote_miss" | "sharded") {
            self.orig_compile_ms = 0;
            self.orig_worker_speed_score = 0.0;
            self.record.local_ac_hit = false;
        }
    }

    pub fn set_fallback(&mut self, reason: impl Into<String>) {
        self.record.outcome = "local_fallback".to_string();
        self.record.fallback_reason = Some(reason.into());
        self.orig_compile_ms = 0;
        self.orig_worker_speed_score = 0.0;
        self.record.local_ac_hit = false;
    }

    pub fn set_cgu_sharded(&mut self, sharded: bool) {
        self.record.cgu_sharded = sharded;
    }

    pub fn set_from_action_cache(&mut self, hit: bool) {
        self.record.from_action_cache = hit;
    }

    pub fn into_record(mut self, exit_code: i32) -> TraceRecord {
        if self.record.outcome.is_empty() {
            self.record.outcome = "local_fallback".to_string();
        }
        self.record.total_ms = self.started.elapsed().as_millis() as u64;
        self.record.exit_code = exit_code;
        self.record
    }

    pub fn finish_and_write(self, exit_code: i32) {
        let Some(path) = self.path.clone() else {
            return;
        };
        let record = self.into_record(exit_code);
        if let Err(err) = write_trace_record(&path, &record) {
            tracing::warn!(
                path = %path.display(),
                error = %err,
                "failed to write trace record"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vec_args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn extract_trace_crate_meta_handles_lib_bin_test_build_script_proc_macro_and_opt_levels() {
        let lib_meta = extract_trace_crate_meta(&vec_args(&[
            "--crate-name",
            "my_lib",
            "--crate-type",
            "rlib,dylib",
            "--target",
            "x86_64-unknown-linux-gnu",
            "-C",
            "opt-level=3",
            "src/lib.rs",
        ]));
        assert_eq!(
            lib_meta,
            TraceCrateMeta {
                crate_name: Some("my_lib".to_string()),
                crate_type: Some("rlib,dylib".to_string()),
                opt_level: "3".to_string(),
                target_triple: Some("x86_64-unknown-linux-gnu".to_string()),
                is_build_script: false,
                is_proc_macro: false,
                is_test: false,
            }
        );

        let pm_meta = extract_trace_crate_meta(&vec_args(&[
            "--crate-name=my_macro",
            "--crate-type=proc-macro",
            "--target=aarch64-unknown-linux-gnu",
            "-O",
            "-Copt_level=s",
        ]));
        assert_eq!(
            pm_meta,
            TraceCrateMeta {
                crate_name: Some("my_macro".to_string()),
                crate_type: Some("proc-macro".to_string()),
                opt_level: "s".to_string(),
                target_triple: Some("aarch64-unknown-linux-gnu".to_string()),
                is_build_script: false,
                is_proc_macro: true,
                is_test: false,
            }
        );

        let test_meta = extract_trace_crate_meta(&vec_args(&[
            "--crate-name",
            "unit_tests",
            "--test",
            "-O",
            "--",
            "--crate-name",
            "ignored_after_ddash",
            "--target",
            "ignored-target",
            "-C",
            "opt-level=0",
        ]));
        assert_eq!(
            test_meta,
            TraceCrateMeta {
                crate_name: Some("unit_tests".to_string()),
                crate_type: Some("test".to_string()),
                opt_level: "2".to_string(),
                target_triple: None,
                is_build_script: false,
                is_proc_macro: false,
                is_test: true,
            }
        );

        let build_script_meta = extract_trace_crate_meta(&vec_args(&[
            "--crate-name",
            "build_script_build",
            "--crate-type",
            "bin",
            "--codegen=opt-level=2",
        ]));
        assert_eq!(
            build_script_meta,
            TraceCrateMeta {
                crate_name: Some("build_script_build".to_string()),
                crate_type: Some("bin".to_string()),
                opt_level: "2".to_string(),
                target_triple: None,
                is_build_script: true,
                is_proc_macro: false,
                is_test: false,
            }
        );

        let default_opt_meta = extract_trace_crate_meta(&vec_args(&[
            "--crate-name",
            "plain",
            "--codegen",
            "opt_level=z",
        ]));
        assert_eq!(default_opt_meta.opt_level, "z");
        assert_eq!(default_opt_meta.crate_type, None);

        let bare_meta = extract_trace_crate_meta(&vec_args(&["src/main.rs"]));
        assert_eq!(bare_meta.opt_level, "0");
        assert_eq!(bare_meta.crate_name, None);
        assert_eq!(bare_meta.crate_type, None);
    }

    #[test]
    fn write_trace_record_concurrent_append_produces_valid_jsonl() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested/traces/run.jsonl");

        let mut handles = Vec::new();
        for tid in 0..16u32 {
            let path = path.clone();
            handles.push(std::thread::spawn(move || {
                for seq in 0..20u64 {
                    let rec = TraceRecord {
                        crate_name: Some(format!("crate_{tid}_{seq}")),
                        crate_type: Some("rlib".to_string()),
                        opt_level: "2".to_string(),
                        target_triple: Some("x86_64-unknown-linux-gnu".to_string()),
                        is_build_script: false,
                        is_proc_macro: false,
                        pid: 1000 + tid,
                        start_unix_ms: 1_700_000_000_000 + seq,
                        total_ms: 42 + seq,
                        exit_code: 0,
                        classify_ms: 1,
                        collect_ms: 2,
                        ac_lookup_ms: 1,
                        find_missing_ms: 3,
                        upload_ms: 4,
                        queue_wait_ms: 5,
                        remote_exec_ms: 20,
                        download_ms: 7,
                        local_exec_ms: 0,
                        bytes_uploaded: 1024,
                        bytes_downloaded: 2048,
                        thin_target_bytes_avoided: 4096,
                        input_files: 10,
                        output_files: 2,
                        outcome: "remote_miss".to_string(),
                        fallback_reason: None,
                        cgu_sharded: false,
                        from_action_cache: false,
                        link_mode: None,
                        local_ac_hit: false,
                        dtlto_telemetry: None,
                        delta_applied: false,
                        delta_bytes: 0,
                        delta_encode_ms: 0,
                        delta_apply_ms: 0,
                        delta_fallback_reason: None,
                        assigned_parallel_frontend_threads: None,
                        assigned_cpu_slots: None,
                        pipelined_metadata_emitted: None,
                        pipelined_metadata_ms: None,
                        pipelined_metadata_deferred_reason: None,
                        fast_rmeta_speculative: None,
                        fast_rmeta_mismatch: None,
                    };
                    write_trace_record(&path, &rec).unwrap();
                }
            }));
        }

        for h in handles {
            h.join().unwrap();
        }

        let content = fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 320);

        let mut seen = std::collections::HashSet::new();
        for line in lines {
            let parsed: TraceRecord = serde_json::from_str(line).unwrap();
            seen.insert(parsed.crate_name.unwrap());
        }
        assert_eq!(seen.len(), 320);
    }

    #[test]
    fn remote_trace_stats_merge_and_serde_default() {
        let empty: RemoteTraceStats = serde_json::from_str("{}").unwrap();
        assert_eq!(empty, RemoteTraceStats::default());

        let mut acc = RemoteTraceStats {
            ac_lookup_ms: 5,
            find_missing_ms: 10,
            upload_ms: 20,
            queue_wait_ms: 30,
            remote_exec_ms: 40,
            download_ms: 50,
            bytes_uploaded: 100,
            bytes_downloaded: 200,
            thin_target_bytes_avoided: 300,
            output_files: 2,
            from_action_cache: true,
            was_sharded: false,
            orig_compile_ms: 1200,
            orig_worker_speed_score: 2.5,
            local_ac_hit: true,
            dtlto_telemetry: None,
            delta_applied: false,
            delta_bytes: 0,
            delta_encode_ms: 0,
            delta_apply_ms: 0,
            delta_fallback_reason: None,
            assigned_parallel_frontend_threads: 0,
            assigned_cpu_slots: 0,
        };
        let next = RemoteTraceStats {
            ac_lookup_ms: 2,
            find_missing_ms: 1,
            upload_ms: 2,
            queue_wait_ms: 3,
            remote_exec_ms: 4,
            download_ms: 5,
            bytes_uploaded: 10,
            bytes_downloaded: 20,
            thin_target_bytes_avoided: 30,
            output_files: 5,
            from_action_cache: false,
            was_sharded: true,
            orig_compile_ms: 900,
            orig_worker_speed_score: 1.75,
            local_ac_hit: false,
            dtlto_telemetry: None,
            delta_applied: false,
            delta_bytes: 0,
            delta_encode_ms: 0,
            delta_apply_ms: 0,
            delta_fallback_reason: None,
            assigned_parallel_frontend_threads: 0,
            assigned_cpu_slots: 0,
        };
        acc.merge_from(&next);
        assert_eq!(
            acc,
            RemoteTraceStats {
                ac_lookup_ms: 7,
                find_missing_ms: 11,
                upload_ms: 22,
                queue_wait_ms: 33,
                remote_exec_ms: 44,
                download_ms: 55,
                bytes_uploaded: 110,
                bytes_downloaded: 220,
                thin_target_bytes_avoided: 330,
                output_files: 5,
                from_action_cache: false,
                was_sharded: true,
                orig_compile_ms: 900,
                orig_worker_speed_score: 1.75,
                local_ac_hit: false,
                dtlto_telemetry: None,
                delta_applied: false,
                delta_bytes: 0,
                delta_encode_ms: 0,
                delta_apply_ms: 0,
                delta_fallback_reason: None,
                assigned_parallel_frontend_threads: 0,
                assigned_cpu_slots: 0,
            }
        );

        let local_hit_stats = RemoteTraceStats {
            from_action_cache: true,
            local_ac_hit: true,
            ..Default::default()
        };
        acc.merge_from(&local_hit_stats);
        assert!(acc.local_ac_hit);

        let legacy_trace_json = r#"{"crate_name":"legacy","crate_type":"lib","opt_level":"2","target_triple":"x86_64-unknown-linux-gnu","is_build_script":false,"is_proc_macro":false,"pid":1,"start_unix_ms":1700000000000,"total_ms":42,"exit_code":0,"classify_ms":1,"collect_ms":2,"ac_lookup_ms":1,"find_missing_ms":3,"upload_ms":4,"queue_wait_ms":5,"remote_exec_ms":20,"download_ms":7,"local_exec_ms":0,"bytes_uploaded":1024,"bytes_downloaded":2048,"thin_target_bytes_avoided":0,"input_files":10,"output_files":2,"outcome":"remote_hit","fallback_reason":null,"cgu_sharded":false,"from_action_cache":true,"link_mode":null}"#;
        let legacy_rec: TraceRecord = serde_json::from_str(legacy_trace_json).unwrap();
        assert!(!legacy_rec.local_ac_hit);

        let mut session = TraceSession::start(None, &vec_args(&["--crate-name", "demo"]));
        session.merge_remote_stats(&local_hit_stats);
        session.set_outcome("remote_hit", None);
        assert!(session.record.local_ac_hit);
        session.set_outcome("local_only", None);
        assert!(!session.record.local_ac_hit);

        session.merge_remote_stats(&local_hit_stats);
        session.set_fallback("env_dep_mismatch");
        assert!(!session.record.local_ac_hit);
    }

    #[test]
    fn trace_record_deserializes_legacy_json_without_ac_lookup_ms() {
        let legacy_json = r#"{"crate_name":"legacy","crate_type":"lib","opt_level":"2","target_triple":"x86_64-unknown-linux-gnu","is_build_script":false,"is_proc_macro":false,"pid":1,"start_unix_ms":1700000000000,"total_ms":42,"exit_code":0,"classify_ms":1,"collect_ms":2,"find_missing_ms":3,"upload_ms":4,"queue_wait_ms":5,"remote_exec_ms":20,"download_ms":7,"local_exec_ms":0,"bytes_uploaded":1024,"bytes_downloaded":2048,"input_files":10,"output_files":2,"outcome":"remote_miss","fallback_reason":null,"cgu_sharded":false,"from_action_cache":false,"link_mode":null}"#;
        let rec: TraceRecord = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(rec.ac_lookup_ms, 0);
        assert_eq!(rec.thin_target_bytes_avoided, 0);
        assert_eq!(rec.find_missing_ms, 3);
    }

    #[test]
    fn trace_session_merges_ac_lookup_ms() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("trace.jsonl");
        let mut session = TraceSession::start(Some(path), &vec_args(&["--crate-name", "demo"]));
        session.merge_remote_stats(&RemoteTraceStats {
            ac_lookup_ms: 42,
            find_missing_ms: 15,
            orig_compile_ms: 850,
            orig_worker_speed_score: 2.0,
            ..Default::default()
        });
        assert_eq!(session.orig_compile_ms(), 850);
        assert_eq!(session.orig_worker_speed_score(), 2.0);
        session.set_outcome("remote_miss", None);
        let record = session.into_record(0);
        let json = serde_json::to_string(&record).unwrap();
        assert!(json.contains("\"ac_lookup_ms\":42"), "json={json}");
        assert!(json.contains("\"find_missing_ms\":15"), "json={json}");

        // None path skips disk write, and set_fallback clears stale remote calibration fields.
        let mut telemetry_only =
            TraceSession::start(None, &vec_args(&["--crate-name", "unit", "--test"]));
        telemetry_only.merge_remote_stats(&RemoteTraceStats {
            orig_compile_ms: 1200,
            orig_worker_speed_score: 3.0,
            thin_target_bytes_avoided: 512,
            ..Default::default()
        });
        assert!(telemetry_only.crate_meta().is_test);
        assert_eq!(telemetry_only.thin_target_bytes_avoided(), 512);
        assert_eq!(telemetry_only.orig_compile_ms(), 1200);
        telemetry_only.set_fallback("materialize_failed");
        assert_eq!(telemetry_only.orig_compile_ms(), 0);
        assert_eq!(telemetry_only.orig_worker_speed_score(), 0.0);
        telemetry_only.set_telemetry_stderr(b"error[E0425]".to_vec());
        assert_eq!(telemetry_only.telemetry_stderr(), b"error[E0425]");
        let _ = telemetry_only.elapsed_ms();
        telemetry_only.finish_and_write(1);
    }

    #[test]
    fn trace_session_tracks_telemetry_metadata_getters_and_setters() {
        let mut session = TraceSession::start(
            None,
            &vec_args(&["--crate-name", "app", "--target", "aarch64-apple-darwin"]),
        );
        assert_eq!(session.target_triple(), Some("aarch64-apple-darwin"));
        assert_eq!(session.link_mode(), None);
        assert_eq!(session.shadow_proc_macro_count(), 0);
        assert!(!session.debuginfo_enabled());

        session.set_link_mode(Some("client_virtual_sysroot"));
        session.set_shadow_proc_macro_count(3);
        session.set_debuginfo_enabled(true);
        assert_eq!(session.link_mode(), Some("client_virtual_sysroot"));
        assert_eq!(session.shadow_proc_macro_count(), 3);
        assert!(session.debuginfo_enabled());
    }

    #[test]
    fn extract_artifact_dep_keys_handles_rlib_rmeta_so_dll_and_libc() {
        assert_eq!(
            normalize_extern_artifact_stem("/target/debug/deps/liblibc-1234.rlib"),
            Some("libc-1234".to_string())
        );
        assert_eq!(
            normalize_extern_artifact_stem("deps/libsyn-a.rmeta"),
            Some("syn-a".to_string())
        );
        assert_eq!(
            normalize_extern_artifact_stem("deps/libsyn-b.rlib"),
            Some("syn-b".to_string())
        );
        assert_eq!(
            normalize_extern_artifact_stem("/usr/lib/libfoo-1.so"),
            Some("foo-1".to_string())
        );
        assert_eq!(
            normalize_extern_artifact_stem("/target/libpm-9.dylib"),
            Some("pm-9".to_string())
        );
        assert_eq!(
            normalize_extern_artifact_stem(r"C:\target\debug\deps\proc-1.dll"),
            Some("proc-1".to_string())
        );
        assert_eq!(
            normalize_extern_artifact_stem(r"C:\target\debug\deps\libkeep-1.dll"),
            Some("libkeep-1".to_string())
        );
        assert_eq!(normalize_extern_artifact_stem("deps/lib.rmeta"), None);
        assert_eq!(normalize_extern_artifact_stem("deps/foo.o"), None);

        let args = vec_args(&[
            "--crate-name",
            "app",
            "-C",
            "extra-filename=-abc",
            "--extern",
            "core",
            "--extern",
            "libc=/target/debug/deps/liblibc-1234.rlib",
            "--extern",
            "syn=/target/debug/deps/libsyn-a.rmeta",
            "--extern=syn_v2=/target/debug/deps/libsyn-b.rlib",
            "--extern",
            "noprelude:foo=/target/debug/deps/libfoo-1.rlib",
            "--extern",
            r"proc=C:\target\debug\deps\proc-1.dll",
            "--extern",
            "libc_dup=/target/debug/deps/liblibc-1234.rmeta",
            "--",
            "--extern",
            "ignored=/target/debug/deps/libignored-99.rlib",
        ]);
        let (out_key, extern_keys) = extract_artifact_dep_keys(&args);
        assert_eq!(out_key.as_deref(), Some("app-abc"));
        assert_eq!(
            extern_keys,
            vec![
                "libc-1234".to_string(),
                "syn-a".to_string(),
                "syn-b".to_string(),
                "foo-1".to_string(),
                "proc-1".to_string(),
            ]
        );

        let compact_args = vec_args(&[
            "--crate-name=app_compact",
            "-Cextra_filename=-xyz",
            "--extern",
            "bar=/tmp/libbar-7.dylib",
        ]);
        let session = TraceSession::start(None, &compact_args);
        assert_eq!(session.output_artifact_key(), Some("app_compact-xyz"));
        assert_eq!(session.extern_artifact_keys(), &["bar-7".to_string()]);
    }

    #[test]
    fn trace_and_summary_format_dtlto_telemetry() {
        use crate::client::cargo_cmd::format_dtlto_summary_line;

        // 1. TraceSession + RemoteTraceStats retry replacement + JSONL round-trip.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dtlto_trace.jsonl");
        let mut session = TraceSession::start(Some(path.clone()), &vec_args(&["--crate-name", "app"]));
        session.merge_remote_stats(&RemoteTraceStats {
            dtlto_telemetry: Some(DtltoTelemetry {
                jobs: 4,
                hits: 1,
                misses: 3,
                wall_ms: 200,
                local_fallback_jobs: 1,
                fallback_reason: "first attempt".to_string(),
                ..Default::default()
            }),
            ..Default::default()
        });
        // Subsequent retry with Some(t) replaces earlier telemetry.
        session.merge_remote_stats(&RemoteTraceStats {
            dtlto_telemetry: Some(DtltoTelemetry {
                jobs: 8,
                hits: 6,
                misses: 2,
                wall_ms: 450,
                local_fallback_jobs: 0,
                fallback_reason: String::new(),
                ..Default::default()
            }),
            ..Default::default()
        });
        // Subsequent empty stats (None) preserves existing telemetry.
        session.merge_remote_stats(&RemoteTraceStats::default());
        let tel = session.dtlto_telemetry().expect("dtlto_telemetry present").clone();
        assert_eq!(tel.jobs, 8);
        assert_eq!(tel.hits, 6);
        assert_eq!(tel.misses, 2);
        assert_eq!(tel.wall_ms, 450);

        session.set_outcome("remote_miss", None);
        session.finish_and_write(0);
        let raw = fs::read_to_string(&path).unwrap();
        let rec: TraceRecord = serde_json::from_str(raw.trim()).unwrap();
        assert_eq!(rec.dtlto_telemetry, Some(tel));

        // 2. format_dtlto_summary_line across all cases.
        let full_hit = format_dtlto_summary_line(&DtltoTelemetry {
            jobs: 12,
            hits: 12,
            misses: 0,
            wall_ms: 85,
            local_fallback_jobs: 0,
            fallback_reason: String::new(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(
            full_hit,
            "shardc: ThinLTO distributed 12 modules (12 cache hits [100%], 0 remote, 85ms)"
        );

        let partial_hit = format_dtlto_summary_line(&DtltoTelemetry {
            jobs: 10,
            hits: 6,
            misses: 4,
            wall_ms: 320,
            local_fallback_jobs: 0,
            fallback_reason: String::new(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(
            partial_hit,
            "shardc: ThinLTO distributed 10 modules (6 cache hits [60%], 4 remote, 320ms)"
        );

        // Local fallback subtracts from misses so hits + remote + local_fallback_jobs == jobs.
        let local_fb = format_dtlto_summary_line(&DtltoTelemetry {
            jobs: 10,
            hits: 5,
            misses: 5,
            wall_ms: 500,
            local_fallback_jobs: 2,
            fallback_reason: "peer timeout".to_string(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(
            local_fb,
            "shardc: ThinLTO distributed 10 modules (5 cache hits [50%], 3 remote, 2 local fallback, 500ms) [fallback: peer timeout]"
        );

        // Zero wall_ms omits wall suffix.
        let zero_wall = format_dtlto_summary_line(&DtltoTelemetry {
            jobs: 4,
            hits: 4,
            misses: 0,
            wall_ms: 0,
            local_fallback_jobs: 0,
            fallback_reason: String::new(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(
            zero_wall,
            "shardc: ThinLTO distributed 4 modules (4 cache hits [100%], 0 remote)"
        );

        // Zero jobs with non-empty fallback_reason.
        let zero_job_fb = format_dtlto_summary_line(&DtltoTelemetry {
            jobs: 0,
            hits: 0,
            misses: 0,
            wall_ms: 0,
            local_fallback_jobs: 0,
            fallback_reason: "no clang backend".to_string(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(zero_job_fb, "shardc: ThinLTO fallback (no clang backend)");

        // Zero jobs and empty reason -> None.
        assert_eq!(format_dtlto_summary_line(&DtltoTelemetry::default()), None);
    }

    #[test]
    fn delta_telemetry_merges_and_serializes() {
        // 1. Default delta fields are omitted from serialized JSONL.
        let session_default = TraceSession::start(None, &vec_args(&["--crate-name", "plain"]));
        let rec_default = session_default.into_record(0);
        let json_default = serde_json::to_string(&rec_default).unwrap();
        assert!(!json_default.contains("delta_applied"), "{json_default}");
        assert!(!json_default.contains("delta_bytes"), "{json_default}");
        assert!(!json_default.contains("delta_encode_ms"), "{json_default}");
        assert!(!json_default.contains("delta_apply_ms"), "{json_default}");
        assert!(!json_default.contains("delta_fallback_reason"), "{json_default}");

        // 2. RemoteTraceStats::merge_from: fallback on attempt 1, then retry success clears fallback reason.
        let mut stats = RemoteTraceStats {
            delta_fallback_reason: Some("transient_http_500".to_string()),
            ..Default::default()
        };
        stats.merge_from(&RemoteTraceStats {
            delta_applied: true,
            delta_bytes: 123_456,
            delta_encode_ms: 45,
            delta_apply_ms: 12,
            ..Default::default()
        });
        assert!(stats.delta_applied);
        assert_eq!(stats.delta_bytes, 123_456);
        assert_eq!(stats.delta_encode_ms, 45);
        assert_eq!(stats.delta_apply_ms, 12);
        assert_eq!(stats.delta_fallback_reason, None);

        // Subsequent merge with default or fallback stats must not clobber delta_applied = true.
        stats.merge_from(&RemoteTraceStats {
            delta_fallback_reason: Some("should_not_clobber".to_string()),
            ..Default::default()
        });
        assert!(stats.delta_applied);
        assert_eq!(stats.delta_bytes, 123_456);
        assert_eq!(stats.delta_fallback_reason, None);

        // 3. TraceSession::merge_remote_stats retry-safe merge + JSONL serialization.
        let mut session = TraceSession::start(None, &vec_args(&["--crate-name", "app"]));
        session.merge_remote_stats(&RemoteTraceStats {
            delta_fallback_reason: Some("base_file_mutated".to_string()),
            ..Default::default()
        });
        assert_eq!(
            session.record.delta_fallback_reason.as_deref(),
            Some("base_file_mutated")
        );
        session.merge_remote_stats(&RemoteTraceStats {
            delta_applied: true,
            delta_bytes: 65_536,
            delta_encode_ms: 30,
            delta_apply_ms: 9,
            ..Default::default()
        });
        // Second merge with default fields must not clobber prior delta_applied = true.
        session.merge_remote_stats(&RemoteTraceStats::default());
        session.set_outcome("remote_miss", None);
        let rec = session.into_record(0);
        assert!(rec.delta_applied);
        assert_eq!(rec.delta_bytes, 65_536);
        assert_eq!(rec.delta_encode_ms, 30);
        assert_eq!(rec.delta_apply_ms, 9);
        assert_eq!(rec.delta_fallback_reason, None);

        let json = serde_json::to_string(&rec).unwrap();
        assert!(json.contains("\"delta_applied\":true"), "{json}");
        assert!(json.contains("\"delta_bytes\":65536"), "{json}");
        assert!(json.contains("\"delta_encode_ms\":30"), "{json}");
        assert!(json.contains("\"delta_apply_ms\":9"), "{json}");
        assert!(!json.contains("delta_fallback_reason"), "{json}");
    }

    #[test]
    fn zthreads_cpu_slots_and_pipelined_metadata_telemetry() {
        // 1. Default values are None and omitted from serialized JSON.
        let default_session = TraceSession::start(None, &vec_args(&["--crate-name", "plain"]));
        let default_rec = default_session.into_record(0);
        let default_json = serde_json::to_string(&default_rec).unwrap();
        assert!(!default_json.contains("assigned_parallel_frontend_threads"), "{default_json}");
        assert!(!default_json.contains("assigned_cpu_slots"), "{default_json}");
        assert!(!default_json.contains("pipelined_metadata_emitted"), "{default_json}");
        assert!(!default_json.contains("pipelined_metadata_ms"), "{default_json}");
        assert!(!default_json.contains("pipelined_metadata_deferred_reason"), "{default_json}");

        // 2. Legacy JSON without the 5 fields deserializes cleanly to None.
        let legacy_json = r#"{"crate_name":"legacy","crate_type":"lib","opt_level":"2","target_triple":"x86_64-unknown-linux-gnu","is_build_script":false,"is_proc_macro":false,"pid":1,"start_unix_ms":1700000000000,"total_ms":42,"exit_code":0,"classify_ms":1,"collect_ms":2,"ac_lookup_ms":1,"find_missing_ms":3,"upload_ms":4,"queue_wait_ms":5,"remote_exec_ms":20,"download_ms":7,"local_exec_ms":0,"bytes_uploaded":1024,"bytes_downloaded":2048,"thin_target_bytes_avoided":0,"input_files":10,"output_files":2,"outcome":"remote_hit","fallback_reason":null,"cgu_sharded":false,"from_action_cache":true,"link_mode":null}"#;
        let legacy_rec: TraceRecord = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(legacy_rec.assigned_parallel_frontend_threads, None);
        assert_eq!(legacy_rec.assigned_cpu_slots, None);
        assert_eq!(legacy_rec.pipelined_metadata_emitted, None);
        assert_eq!(legacy_rec.pipelined_metadata_ms, None);
        assert_eq!(legacy_rec.pipelined_metadata_deferred_reason, None);

        // 3. RemoteTraceStats::merge_from overwrites > 0 and ignores 0.
        let mut stats = RemoteTraceStats {
            assigned_parallel_frontend_threads: 4,
            assigned_cpu_slots: 8,
            ..Default::default()
        };
        stats.merge_from(&RemoteTraceStats {
            assigned_parallel_frontend_threads: 0,
            assigned_cpu_slots: 0,
            ..Default::default()
        });
        assert_eq!(stats.assigned_parallel_frontend_threads, 4);
        assert_eq!(stats.assigned_cpu_slots, 8);
        stats.merge_from(&RemoteTraceStats {
            assigned_parallel_frontend_threads: 8,
            assigned_cpu_slots: 16,
            ..Default::default()
        });
        assert_eq!(stats.assigned_parallel_frontend_threads, 8);
        assert_eq!(stats.assigned_cpu_slots, 16);

        // 4. TraceSession merges remote stats, sets/clears deferred reason, records emitted, and serializes.
        let mut session = TraceSession::start(None, &vec_args(&["--crate-name", "heavy"]));
        session.set_pipelined_metadata_deferred_reason(Some("forced_split_debuginfo"));
        assert_eq!(
            session.record.pipelined_metadata_deferred_reason.as_deref(),
            Some("forced_split_debuginfo")
        );
        // Un-deferring on retry clears stale reason.
        session.set_pipelined_metadata_deferred_reason(None);
        assert_eq!(session.record.pipelined_metadata_deferred_reason, None);

        // Even if a deferred reason was set, record_pipelined_metadata_emitted clears it.
        session.set_pipelined_metadata_deferred_reason(Some("stale_reason"));
        session.record_pipelined_metadata_emitted();
        session.merge_remote_stats(&stats);
        session.set_outcome("remote_miss", None);
        let rec = session.into_record(0);
        assert_eq!(rec.assigned_parallel_frontend_threads, Some(8));
        assert_eq!(rec.assigned_cpu_slots, Some(16));
        assert_eq!(rec.pipelined_metadata_emitted, Some(true));
        assert!(rec.pipelined_metadata_ms.is_some());
        assert_eq!(rec.pipelined_metadata_deferred_reason, None);

        let json = serde_json::to_string(&rec).unwrap();
        assert!(json.contains("\"assigned_parallel_frontend_threads\":8"), "{json}");
        assert!(json.contains("\"assigned_cpu_slots\":16"), "{json}");
        assert!(json.contains("\"pipelined_metadata_emitted\":true"), "{json}");
        assert!(json.contains("\"pipelined_metadata_ms\":"), "{json}");
        assert!(!json.contains("pipelined_metadata_deferred_reason"), "{json}");

        let roundtrip: TraceRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(roundtrip.assigned_parallel_frontend_threads, Some(8));
        assert_eq!(roundtrip.assigned_cpu_slots, Some(16));
        assert_eq!(roundtrip.pipelined_metadata_emitted, Some(true));
        assert_eq!(roundtrip.pipelined_metadata_ms, rec.pipelined_metadata_ms);
        assert_eq!(roundtrip.pipelined_metadata_deferred_reason, None);

        // 5. Deferred reason serializes when populated.
        let mut deferred_session =
            TraceSession::start(None, &vec_args(&["--crate-name", "deferred"]));
        deferred_session.set_pipelined_metadata_deferred_reason(Some("has_any_user_remap_prefix"));
        deferred_session.set_outcome("remote_miss", None);
        let deferred_rec = deferred_session.into_record(0);
        let deferred_json = serde_json::to_string(&deferred_rec).unwrap();
        assert!(
            deferred_json.contains("\"pipelined_metadata_deferred_reason\":\"has_any_user_remap_prefix\""),
            "{deferred_json}"
        );
        assert!(!deferred_json.contains("pipelined_metadata_emitted"), "{deferred_json}");
        assert!(!deferred_json.contains("pipelined_metadata_ms"), "{deferred_json}");
    }

    #[test]
    fn trace_record_serializes_fast_rmeta_speculative_and_mismatch_when_set() {
        // 1. Default values are None and omitted from serialized JSON.
        let default_session = TraceSession::start(None, &vec_args(&["--crate-name", "plain"]));
        let default_rec = default_session.into_record(0);
        let default_json = serde_json::to_string(&default_rec).unwrap();
        assert!(!default_json.contains("fast_rmeta_speculative"), "{default_json}");
        assert!(!default_json.contains("fast_rmeta_mismatch"), "{default_json}");

        // 2. Legacy JSON without fast_rmeta_* fields deserializes to None.
        let legacy_json = r#"{"crate_name":"legacy","crate_type":"lib","opt_level":"0","target_triple":"x86_64-unknown-linux-gnu","is_build_script":false,"is_proc_macro":false,"pid":1,"start_unix_ms":1700000000000,"total_ms":42,"exit_code":0,"classify_ms":1,"collect_ms":2,"ac_lookup_ms":1,"find_missing_ms":3,"upload_ms":4,"queue_wait_ms":5,"remote_exec_ms":20,"download_ms":7,"local_exec_ms":0,"bytes_uploaded":1024,"bytes_downloaded":2048,"thin_target_bytes_avoided":0,"input_files":10,"output_files":2,"outcome":"remote_miss","fallback_reason":null,"cgu_sharded":false,"from_action_cache":false,"link_mode":null}"#;
        let legacy_rec: TraceRecord = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(legacy_rec.fast_rmeta_speculative, None);
        assert_eq!(legacy_rec.fast_rmeta_mismatch, None);

        // 3. Recording speculative fast-rmeta and mismatch sets Some(true) and serializes/roundtrips.
        let mut session = TraceSession::start(None, &vec_args(&["--crate-name", "heavy"]));
        session.record_fast_rmeta_speculative();
        session.record_fast_rmeta_mismatch();
        session.set_outcome("remote_miss", None);
        let rec = session.into_record(1);
        assert_eq!(rec.fast_rmeta_speculative, Some(true));
        assert_eq!(rec.fast_rmeta_mismatch, Some(true));

        let json = serde_json::to_string(&rec).unwrap();
        assert!(json.contains("\"fast_rmeta_speculative\":true"), "{json}");
        assert!(json.contains("\"fast_rmeta_mismatch\":true"), "{json}");

        let roundtrip: TraceRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(roundtrip.fast_rmeta_speculative, Some(true));
        assert_eq!(roundtrip.fast_rmeta_mismatch, Some(true));
    }
}
