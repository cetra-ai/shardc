# Plan: Per-Crate Diagnostic Trace Profiler & Benchmark Analyzer (`MANY_RUSTS_TRACE_FILE`)

## Summary

Adds an opt-in, zero-overhead-when-unset per-crate JSONL trace profiler (`MANY_RUSTS_TRACE_FILE` / `client.trace_file`) and a standalone diagnostic analyzer (`scripts/bench_diagnose.py`) that correlates per-crate phase timings (`classify`, `collect`, `find_missing`, `upload`, `queue_wait`, `remote_exec`, `download`, `local_exec`), byte & BwoB-savings counters, local-fallback reasons, Cargo `--timings` critical-path data, and 1-second Linux system telemetry (CPU, process RSS, network MB/s). Slotted immediately after Milestone 7b so both the upcoming M7c/M7e milestones and the GCP `C4D` benchmarks can be profiled with exact millisecond-level diagnostics.

## Prerequisites

- Base commit: `main` at `f157b07` (includes Milestones 7a and 7b).
- Remote build/test host: `precision-5770-vm` (never run `cargo` locally on `ragnarok`).
- No new Rust crate dependencies or Python third-party packages are required (stdlib Python 3 only).

## Read First

- [src/config.rs](../src/config.rs) — `ClientConfig` (lines 17–65), `Config::load_with_env` (lines 156–348)
- [src/client/mod.rs](../src/client/mod.rs) — module exports (lines 1–12)
- [src/client/cargo_cmd.rs](../src/client/cargo_cmd.rs) — `run_cargo` relative path normalization (`MANY_RUSTS_CONFIG`, lines 442–455)
- [src/client/daemon.rs](../src/client/daemon.rs) — `ClientShardsEvent` (`:248–269`), `RemoteDaemonOutcomeWire` (`:271–288`), `DaemonResponse` (`:290–363`), `RemoteDaemonOutcome` (`:386–401`), `RemotePipelineOutcome` (`:2932–2949`), `execute_remote_pipeline` (`:3200–3890`), `run_execute_shards_uds` (`:3905–4290`), `upload_missing_blobs_from_paths` (`:4350–4628`), `download_action_outputs` (`:4630–4700`)
- [src/client/wrap.rs](../src/client/wrap.rs) — `run_wrap` (`:208–286`), `run_wrap_inner` (`:819–2202`), `try_finalize_remote` (`:3168–3281`), `run_local_with_dag` (`:3284–3551`), `try_client_assembler_sharding` (`:3635–4592`)

## What It Is, and What It Is Not

**What works when done:**
- Setting `MANY_RUSTS_TRACE_FILE=/path/to/trace.jsonl` (or `client.trace_file` in `config.toml`; relative paths are resolved once against `many-rusts cargo`'s `cwd`) emits one valid JSON line per `rustc` wrapper invocation via a single atomic `O_APPEND` write, safe under parallel Cargo jobs, and never fails a build on trace I/O error.
- When `trace_file` is unset (`None`), `wrap.rs` performs zero arg scanning, zero `SystemTime` calls, and zero trace allocations.
- Every `TraceRecord` captures crate identity, start timestamp, wall duration, per-phase milliseconds (`classify_ms`, `collect_ms`, `find_missing_ms`, `upload_ms`, `queue_wait_ms`, `remote_exec_ms`, `download_ms`, `local_exec_ms`), bytes (`bytes_uploaded`, `bytes_downloaded`, `bwob_bytes_avoided`), counts (`input_files`, `output_files`), `outcome`, `fallback_reason`, `cgu_sharded`, `from_action_cache`, `link_mode`, and `exit_code`.
- `scripts/bench_diagnose.py` samples 1-second Linux `/proc` CPU/RSS/network telemetry (`sample-sys`) and generates a correlated Markdown diagnostic report (`analyze`) with phase time-budget breakdown, top 15 slowest crates, fallback audit, Amdahl critical-path lower bound (from `--timings` HTML or trace span), and system telemetry peaks.

**What is out of scope:**
- Streaming CAS transfers / constant-memory UDS IPC → **M7c-1**.
- Coordinator-side persistent metrics server / OpenTelemetry export.
- Protobuf changes (no coordinator/worker wire protocol changes are needed!).

## Decisions This Plan Relies On

- User explicitly approved adding the 3-phase `MANY_RUSTS_TRACE_FILE` JSONL profiler + `scripts/bench_diagnose.py` right after Milestone 7b (before M7c–M7e).
- All daemon UDS additions use `#[serde(default)]` so wire compatibility is preserved.
- Zero external dependencies (`serde` / `serde_json` already in `Cargo.toml`; Python 3 stdlib only for `scripts/bench_diagnose.py`).

## Versions

No new dependencies are added.

## Phase Dependency Graph

```text
  Phase T.1 (src/config.rs, src/client/mod.rs, src/client/trace.rs, src/client/cargo_cmd.rs)
         │
         ├──────────────────────────────────────────────┐
         ▼                                              ▼
  Phase T.2 (src/client/daemon.rs,             Phase T.3 (scripts/bench_diagnose.py)
   src/client/wrap.rs,
   tests/m7_trace_profiler_e2e.rs)
```

- **Sequential first:** Phase T.1 establishes `ClientConfig.trace_file`, `RemoteTraceStats`, `TraceRecord`, `TraceSession`, and `cargo_cmd.rs` relative-path normalization.
- **Parallelizable after T.1:** Phase T.2 (Rust daemon/wrap instrumentation + E2E tests) and Phase T.3 (`scripts/bench_diagnose.py`) have completely disjoint **Edit** lists and can run in parallel once Phase T.1 commits `TraceRecord`'s exact JSON schema!

---

## Phase T.1 — Config, `TraceRecord` / `TraceSession` Schema & `cargo` Path Normalization

### Goal
Add `ClientConfig.trace_file` (`MANY_RUSTS_TRACE_FILE`), implement the `src/client/trace.rs` schema + zero-I/O arg metadata extractor + atomic `O_APPEND` JSONL writer, and normalize relative `trace_file` paths in `many-rusts cargo`.

### Edit
- `src/config.rs`
- `src/client/mod.rs`
- `src/client/trace.rs`
- `src/client/cargo_cmd.rs`

### Contracts

In `src/config.rs`:
- Add `pub trace_file: Option<PathBuf>,` to `ClientConfig` (default `None` in `ClientConfig::default()`).
- In `Config::load_with_env` (after `MANY_RUSTS_DETERMINISTIC_BUILD_SCRIPTS`):
  ```rust
  if let Some(tf) = env("MANY_RUSTS_TRACE_FILE").filter(|s| !s.is_empty()) {
      config.client.trace_file = Some(PathBuf::from(tf));
  }
  if config
      .client
      .trace_file
      .as_ref()
      .is_some_and(|p| p.as_os_str().is_empty())
  {
      config.client.trace_file = None;
  }
  ```
  (Normalizing empty TOML `trace_file = ""` to `None` guarantees `wrap.rs` never opens an empty path.)

In `src/client/mod.rs`:
- Add `pub mod trace;` (alphabetically between `sysroot` and `wrap`).

In `src/client/trace.rs`:
```rust
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Per-invocation remote pipeline timings and byte counters returned by the client daemon.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct RemoteTraceStats {
    pub find_missing_ms: u64,
    pub upload_ms: u64,
    pub queue_wait_ms: u64,
    pub remote_exec_ms: u64,
    pub download_ms: u64,
    pub bytes_uploaded: u64,
    pub bytes_downloaded: u64,
    pub bwob_bytes_avoided: u64,
    pub output_files: u32,
    pub from_action_cache: bool,
    pub was_sharded: bool,
}

impl RemoteTraceStats {
    /// Accumulates counters from a subsequent attempt (e.g. reactive sysroot or tree-bundle retry).
    pub fn merge_from(&mut self, other: &Self) {
        self.find_missing_ms = self.find_missing_ms.saturating_add(other.find_missing_ms);
        self.upload_ms = self.upload_ms.saturating_add(other.upload_ms);
        self.queue_wait_ms = self.queue_wait_ms.saturating_add(other.queue_wait_ms);
        self.remote_exec_ms = self.remote_exec_ms.saturating_add(other.remote_exec_ms);
        self.download_ms = self.download_ms.saturating_add(other.download_ms);
        self.bytes_uploaded = self.bytes_uploaded.saturating_add(other.bytes_uploaded);
        self.bytes_downloaded = self.bytes_downloaded.saturating_add(other.bytes_downloaded);
        self.bwob_bytes_avoided = self.bwob_bytes_avoided.saturating_add(other.bwob_bytes_avoided);
        self.output_files = other.output_files;
        self.from_action_cache = other.from_action_cache;
        self.was_sharded = self.was_sharded || other.was_sharded;
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TraceCrateMeta {
    pub crate_name: Option<String>,
    pub crate_type: Option<String>,
    pub opt_level: String,
    pub target_triple: Option<String>,
    pub is_build_script: bool,
    pub is_proc_macro: bool,
}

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
    pub find_missing_ms: u64,
    pub upload_ms: u64,
    pub queue_wait_ms: u64,
    pub remote_exec_ms: u64,
    pub download_ms: u64,
    pub local_exec_ms: u64,
    pub bytes_uploaded: u64,
    pub bytes_downloaded: u64,
    pub bwob_bytes_avoided: u64,
    pub input_files: u32,
    pub output_files: u32,
    /// One of: "remote_hit", "remote_miss", "sharded", "local_fallback", "local_only", "disabled", "error".
    pub outcome: String,
    pub fallback_reason: Option<String>,
    pub cgu_sharded: bool,
    pub from_action_cache: bool,
    pub link_mode: Option<String>,
}
```

Functions & `TraceSession` in `src/client/trace.rs`:
- `pub fn extract_trace_crate_meta(args: &[String]) -> TraceCrateMeta`:
  - Single-pass scan over `args` (stopping at `"--"`):
    - `--crate-name <v>` / `--crate-name=<v>` → sets `crate_name = Some(v)` and `is_build_script = v.starts_with("build_script_")`.
    - `--crate-type <v>` / `--crate-type=<v>` → splits on `,`, filters `!t.is_empty()`, appends to `crate_types: Vec<&str>`, sets `is_proc_macro |= t == "proc-macro"`.
    - `--test` → notes `has_test = true`.
    - `--target <v>` / `--target=<v>` → sets `target_triple = Some(v)`.
    - `-O` → sets `opt_level = "2"` (matching `src/client/classify.rs:2236`).
    - `-C <v>` / `--codegen <v>` / `-C<v>` / `--codegen=<v>`: splits `v` on `'='`; if normalized key (`replace('_', "-")`) is `"opt-level"` and rhs is non-empty, updates `opt_level`.
  - After loop: `crate_type` is `Some("test".into())` if `has_test && crate_types.is_empty()`, else if `!crate_types.is_empty()` `Some(crate_types.join(","))`, else `None`. Default `opt_level` is `"0"`.
- `pub fn write_trace_record(path: &Path, record: &TraceRecord) -> std::io::Result<()>`:
  - If `path.parent()` is `Some(p)` and `!p.as_os_str().is_empty()`, calls `fs::create_dir_all(p)?`.
  - Serializes `record` with `serde_json::to_vec(record)` (mapping `serde_json::Error` to `io::Error::other`), pushes `b'\n'`, opens `OpenOptions::new().create(true).append(true).open(path)?`, and writes the entire line in a single `file.write_all(&buf)?`.
- `pub struct TraceSession`:
  - Holds `path: PathBuf`, `started: Instant`, `record: TraceRecord` (initialized with `extract_trace_crate_meta(args)`, `pid = std::process::id()`, `start_unix_ms` from `SystemTime::now()`, `outcome = String::new()` — empty until explicitly classified so unset fallbacks can never silently masquerade as `"local_only"`! — and zeros).
  - Clean builder/setter/getter methods (all `pub` on `pub mod trace` so Phase T.1 has zero `dead_code`):
    - `pub fn start(path: PathBuf, args: &[String]) -> Self`
    - `pub fn outcome(&self) -> &str`
    - `pub fn fallback_reason(&self) -> Option<&str>`
    - `pub fn set_target_triple_if_missing(&mut self, triple: &str)`
    - `pub fn set_classify_ms(&mut self, ms: u64)`
    - `pub fn add_collect_ms(&mut self, ms: u64)`
    - `pub fn set_input_files(&mut self, count: u32)`
    - `pub fn set_link_mode(&mut self, mode: Option<&str>)`
    - `pub fn add_local_exec_ms(&mut self, ms: u64)`
    - `pub fn merge_remote_stats(&mut self, stats: &RemoteTraceStats)`: saturating-adds `find_missing_ms`, `upload_ms`, `queue_wait_ms`, `remote_exec_ms`, `download_ms`, `bytes_uploaded`, `bytes_downloaded`, `bwob_bytes_avoided`; sets `output_files = stats.output_files`; sets `cgu_sharded |= stats.was_sharded`; sets `from_action_cache = stats.from_action_cache`.
    - `pub fn set_outcome(&mut self, outcome: &str, fallback_reason: Option<String>)`
    - `pub fn set_fallback(&mut self, reason: impl Into<String>)`: sets `outcome = "local_fallback".to_string()` and `fallback_reason = Some(reason.into())`.
    - `pub fn set_cgu_sharded(&mut self, sharded: bool)`
    - `pub fn set_from_action_cache(&mut self, hit: bool)`
    - `pub fn into_record(mut self, exit_code: i32) -> TraceRecord` (if `self.record.outcome.is_empty()`, defaults to `"local_fallback"`; fills `total_ms = self.started.elapsed().as_millis() as u64`, `exit_code`)
    - `pub fn finish_and_write(self, exit_code: i32)` (calls `write_trace_record`, logs `tracing::warn!` on `Err`, never panics or fails build).

In `src/client/cargo_cmd.rs`:
- Add helper:
  ```rust
  fn resolve_trace_file_for_cargo(trace_file: Option<&Path>, cwd: &Path) -> Option<PathBuf> {
      let p = trace_file?;
      if p.as_os_str().is_empty() {
          return None;
      }
      if p.is_relative() {
          Some(lexical_normalize(&cwd.join(p)))
      } else {
          Some(p.to_path_buf())
      }
  }
  ```
- In `run_cargo` (right after `MANY_RUSTS_CONFIG` normalization inside the non-disabled branch):
  ```rust
  if let Some(resolved_trace) =
      resolve_trace_file_for_cargo(config.client.trace_file.as_deref(), cwd)
  {
      cmd.env("MANY_RUSTS_TRACE_FILE", resolved_trace);
  }
  ```

### Steps
1. Add `pub trace_file: Option<PathBuf>` and `MANY_RUSTS_TRACE_FILE` parsing to `src/config.rs`.
2. Add `pub mod trace;` to `src/client/mod.rs`.
3. Create `src/client/trace.rs` implementing `RemoteTraceStats`, `TraceCrateMeta`, `TraceRecord`, `extract_trace_crate_meta`, `write_trace_record`, and `TraceSession`.
4. Add `resolve_trace_file_for_cargo` and env propagation in `src/client/cargo_cmd.rs`.
5. Add unit tests in `src/config.rs`, `src/client/trace.rs`, and `src/client/cargo_cmd.rs`.

### Tests
- In `src/config.rs`:
  - `config_trace_file_default_toml_and_env`: default is `None`, TOML `[client] trace_file = "out/trace.jsonl"` parses, TOML `[client] trace_file = ""` normalizes to `None`, `MANY_RUSTS_TRACE_FILE=/tmp/t.jsonl` overrides TOML, empty string `MANY_RUSTS_TRACE_FILE=""` is ignored (does not clear TOML value, matching `MANY_RUSTS_DAEMON_SOCKET` `.filter(|s| !s.is_empty())`).
- In `src/client/trace.rs`:
  - `extract_trace_crate_meta_handles_lib_bin_test_build_script_proc_macro_and_opt_levels`: tests all flag variants (`--crate-name`, `--crate-type=proc-macro`, comma-separated `--crate-type rlib,dylib`, `--test`, `--target`, `-O`, `-C opt-level=3`, `-Copt_level=s`, `--codegen=opt-level=2`, `build_script_build`, stopping at `--`).
  - `write_trace_record_concurrent_append_produces_valid_jsonl`: spawns 16 threads each appending 20 `TraceRecord`s to the same file; verifies all 320 lines parse cleanly back to `TraceRecord` with zero corruption or interleaving.
  - `remote_trace_stats_merge_and_serde_default`: verifies `serde_json::from_str::<RemoteTraceStats>("{}")` yields all-zero defaults and `merge_from` sums durations/bytes while keeping latest `output_files`/`from_action_cache`.
- In `src/client/cargo_cmd.rs`:
  - `resolve_trace_file_for_cargo_normalizes_relative_and_preserves_absolute`: tests `None`, empty path, relative path (`"traces/run.jsonl"` → `<cwd>/traces/run.jsonl`), `..` normalization, and absolute path.

### Done When
- `cargo test --lib config::tests` passes.
- `cargo test --lib client::trace::tests` passes.
- `cargo test --lib client::cargo_cmd::tests` passes.
- `cargo clippy --all-targets -- -D warnings` passes.

### Commit
`feat(trace): add MANY_RUSTS_TRACE_FILE config, TraceRecord JSONL writer, and cargo path normalization`

---

## Phase T.2 — Daemon & Wrapper Instrumentation + End-to-End Tests

### Goal
Populate `RemoteTraceStats` across `execute_remote_pipeline` and `run_execute_shards_uds` in `src/client/daemon.rs`, emit one `TraceRecord` on every exit path of `src/client/wrap.rs` (zero overhead when `trace_file` is `None`), and add end-to-end verification tests in `tests/m7_trace_profiler_e2e.rs`.

### Edit
- `src/client/daemon.rs`
- `src/client/wrap.rs`
- `tests/m7_trace_profiler_e2e.rs`

### Contracts

In `src/client/daemon.rs`:
- Import `crate::client::trace::RemoteTraceStats`.
- Extend wire and outcome enums with backward-compatible `#[serde(default)]` fields:
  - `RemoteDaemonOutcomeWire::Completed`: add `#[serde(default)] was_sharded: bool,` and `#[serde(default)] stats: RemoteTraceStats,`.
  - `RemoteDaemonOutcomeWire::Fallback`: add `#[serde(default)] stats: RemoteTraceStats,`.
  - `RemoteDaemonOutcomeWire::MissingStubs`: add `#[serde(default)] stats: RemoteTraceStats,`.
  - `RemoteDaemonOutcome::Completed`: add `was_sharded: bool,` and `stats: RemoteTraceStats,`.
  - `RemoteDaemonOutcome::Fallback`: add `stats: RemoteTraceStats,`.
  - `RemoteDaemonOutcome::MissingStubs`: add `stats: RemoteTraceStats,`.
  - `RemotePipelineOutcome::Completed`: add `stats: RemoteTraceStats,`.
  - `RemotePipelineOutcome::Fallback`: add `stats: RemoteTraceStats,`.
  - `RemotePipelineOutcome::MissingStubs`: add `stats: RemoteTraceStats,`.
  - `DaemonResponse::ExecuteShardsDone` → `DaemonResponse::ExecuteShardsDone { #[serde(default)] stats: RemoteTraceStats }` (internal UDS struct variant; no existing test serializes the legacy unit string).
  - `ClientShardsEvent::Done` → `ClientShardsEvent::Done { stats: RemoteTraceStats }`.
- Return exact byte counters from CAS transfer helpers:
  - `upload_missing_blobs_from_paths(...) -> Result<u64, UploadError>`: carry each `owned` blob's exact resolved payload byte length (`bytes.len() as u64`) out of the `spawn_blocking` prep task (`:4514`) alongside `chunks`; allocate `uploaded_bytes = Arc::new(AtomicU64::new(0))`, and call `uploaded_bytes.fetch_add(byte_len, Ordering::Release)` **strictly before** `guard.complete(Ok(()))` in BOTH the `batch_upload_blobs` `Ok(_)` branch (`:4575`) and the per-blob `upload_blob` `Ok(_)` branch (`:4602`), then return `Ok(uploaded_bytes.load(Ordering::Acquire))` after the `wait_upload_rx` loops complete (zero race condition; returns `0` when all digests were satisfied by concurrent `waiters`).
  - `download_action_outputs(...) -> Result<(HashMap<String, Vec<u8>>, u64), OutputDownloadError>`: accumulate `bwob_bytes_avoided: u64` over unique skipped digests (using a `HashSet<&str>` so duplicate digests are not double-counted) when `omit_stub_eligible && is_stub_eligible_output(&output.rel_path)`, returning `Ok((output_blobs, bwob_bytes_avoided))`.
- Inside `execute_remote_pipeline`:
  - Maintain `let mut stats = RemoteTraceStats::default();`.
  - Sum inline input bytes (`req.inline_inputs.iter().map(|b| b.data.len() as u64).sum()`) into `stats.bytes_uploaded` when `req` is dispatched (once per attempt that sends inline inputs).
  - Time `cas_client.find_missing_blobs(...)` → add to `stats.find_missing_ms`.
  - Time `upload_missing_blobs_from_paths(...)` → add to `stats.upload_ms` and add returned bytes to `stats.bytes_uploaded` (both primary upload and `MissingBlobs` retry upload).
  - On `GetActionResult` hit: time `download_action_outputs` → add to `stats.download_ms`, set `stats.bytes_downloaded = output_blobs.values().map(|v| v.len() as u64).sum()`, `stats.bwob_bytes_avoided`, `stats.output_files = result.outputs.len() as u32`, `stats.from_action_cache = true`.
  - Inside `for attempt in 0..2` (`daemon.rs:3537`) right before `exec_client.execute(...)`: initialize fresh per-attempt `let exec_submit_started = Instant::now();`, `let mut saw_accepted = false;`, `let mut exec_accepted_at: Option<Instant> = None;` (so `MissingBlobs` retries never fold retry upload time into `queue_wait_ms`).
    - On `Event::AcceptedJobId(_)`: if `!saw_accepted`, set `saw_accepted = true`, `stats.queue_wait_ms += exec_submit_started.elapsed().as_millis() as u64`, `exec_accepted_at = Some(Instant::now())`.
    - On `Event::PipelinedMetadata(pm)` when downloading via `download_verified_blob`: time the call → add to `stats.download_ms` (bytes are counted once via `output_blobs` at `Completed` because `pipelined_blobs` is passed as `preloaded`).
    - On `Event::Completed(result)`:
      - `let is_ac_hit = !req.no_cache && !saw_accepted && !ev.was_sharded && ev.remote_duration_ms == 0 && result.exit_code == 0;`
      - `stats.was_sharded = ev.was_sharded;`
      - `stats.remote_exec_ms = if ev.remote_duration_ms > 0 { ev.remote_duration_ms } else if !is_ac_hit { exec_accepted_at.map_or(0, |t| t.elapsed().as_millis() as u64) } else { 0 };`
      - On `exit_code == 0`: time `download_action_outputs` → add to `stats.download_ms`; inside `Ok((output_blobs, bwob_bytes_avoided))`, set `stats.from_action_cache = is_ac_hit`, `stats.bytes_downloaded = output_blobs.values().map(|v| v.len() as u64).sum()`, `stats.bwob_bytes_avoided`, `stats.output_files = result.outputs.len() as u32` (so a failed download does not leave `stats.from_action_cache == true` on `Fallback`).
      - On `exit_code != 0` (`daemon.rs:3792`): `stats.was_sharded` and `stats.remote_exec_ms` are likewise populated before returning `RemotePipelineOutcome::Completed`.
      - Propagate `from_action_cache: is_ac_hit` into `RemotePipelineOutcome::Completed` (skipping `crate_times.record_normalized` when `is_ac_hit` is true).
  - Attach `stats` to every `RemotePipelineOutcome::{Completed, Fallback, MissingStubs}` return.
- Inside `run_execute_shards_uds`:
  - Maintain `let mut stats = RemoteTraceStats { was_sharded: true, ..Default::default() };`.
  - Add `exec_req.inline_inputs.iter().map(|b| b.data.len() as u64).sum::<u64>()` to `stats.bytes_uploaded` when `exec_req` is dispatched.
  - Reset per-attempt `exec_submit_started = Instant::now()` and `accepted_at: Option<Instant> = None` inside the attempt loop:
    - On `ShardsAccepted`: set `stats.queue_wait_ms += exec_submit_started.elapsed().as_millis() as u64` and `accepted_at = Some(Instant::now())`.
    - On `ShardObjects`: time `download_action_outputs`, add to `stats.download_ms`, add `blobs.values().map(|v| v.len() as u64).sum::<u64>()` to `stats.bytes_downloaded`, add `blobs.len() as u32` to `stats.output_files`.
    - On `MissingBlobs` retry upload: time `upload_missing_blobs_from_paths`, add to `stats.upload_ms` and `stats.bytes_uploaded`.
    - Before sending `DaemonResponse::ExecuteShardsDone { stats }`: compute `if let Some(t) = accepted_at { stats.remote_exec_ms = (t.elapsed().as_millis() as u64).saturating_sub(stats.download_ms); }`.

In `src/client/wrap.rs`:
- Zero-overhead invariant: construct `let mut trace: Option<TraceSession> = config.client.trace_file.as_ref().filter(|p| !p.as_os_str().is_empty()).map(|p| TraceSession::start(p.clone(), args));` ONLY when `trace_file` is non-empty.
- Avoid double-emission between `run_wrap` and `run_wrap_inner`:
  - In `run_wrap`: emit a trace record ONLY on the two early branches that bypass `run_wrap_inner` (matching `run_local_with_dag(...).await` so `Err(err)` also records `outcome = "error"`, `fallback_reason = Some(err.to_string())`, and calls `finish_and_write(1)` before returning `Err(err)`):
    1. `config.client.disable || is_fast_probe(args)` → `outcome = if config.client.disable { "disabled" } else { "local_only" }`, `fallback_reason = Some(if config.client.disable { "disabled" } else { "fast_probe" }.into())`, time `run_local_with_dag` into `local_exec_ms`.
    2. `has_non_utf8_critical_env` → `outcome = "local_only"`, `fallback_reason = Some("non_utf8_critical_env".into())`, time `run_local_with_dag` into `local_exec_ms`.
  - In `run_wrap_inner`: wrap the body in a single-exit helper `#[allow(clippy::too_many_arguments)] async fn run_wrap_traced(..., trace: &mut Option<TraceSession>)`:
    - On `Ok(out)`: call `trace.finish_and_write(out.exit_code)` and return `Ok(out)`.
    - On `Err(err)`: call `trace.set_outcome("error", Some(err.to_string()))`, `trace.finish_and_write(1)`, and return `Err(err)`.
  - Inside `run_wrap_traced`:
    - Handle `run_wrap_inner`'s own `config.client.disable || is_fast_probe(args)` branch (`wrap.rs:831–847`, reachable from `run_wrap_captured`/`run_wrap_with_env`/`run_wrap_with_daemon`) identically to `run_wrap`'s early branch (`"disabled"` or `"local_only"` + `"fast_probe"`, timing `local_exec_ms`).
    - Measure `classify_ms` around `classify_rustc_args`.
    - On `Classification::LocalOnly { reason, .. }`: `set_outcome("local_only", Some(reason.to_string()))`.
    - On `Classification::RemoteLinkable` when `!want_remote_link`: `set_outcome("local_only", Some("remote_link_disabled".to_string()))` (overridden to `"sharded"` if `try_client_assembler_sharding` succeeds).
    - On `Classification::ShardableLocalLink`: `set_outcome("local_only", Some("shardable_local_link".to_string()))` (overridden to `"sharded"` if `try_client_assembler_sharding` succeeds).
    - On EVERY pre-collection remote disqualifier (`wrap.rs:969–1376`: `probe_driver_unsupported`, `probe_driver_failed`, `unsupported_split_debuginfo`, `ineligible_remote_link_target`, `dag_closure_incomplete`, `non_portable_local_so_dep`, `proc_macro_external_dylib`, `missing_client_glibc`, `no_matching_host_worker`, `no_compatible_link_worker`, `missing_direct_extern_canonical`): call `trace.set_fallback("<reason>")` before `run_shardable_or_local_fallback`.
    - Once `toolchain.host_triple` is known: `trace.set_target_triple_if_missing(&toolchain.host_triple)`.
    - `link_mode`: `"worker_native_libc"` / `"client_virtual_sysroot"` / `None`.
    - `collect_ms` + `input_files = collected.input_manifest.len() as u32` around `collect_cargo_inputs_with_daemon_options` / `collect_cargo_inputs_with_options`; on `None`, call `trace.set_fallback("input_collection_failed")`; on `append_in_target_native_so_stubs_daemon` error (`wrap.rs:1524`), call `trace.set_fallback("in_target_native_stubs_failed")`.
    - In `try_finalize_remote`: update `trace` with `stats` (`merge_remote_stats`), `from_action_cache`, `cgu_sharded = was_sharded`, and exact `outcome` (`"remote_hit"`, `"sharded"`, `"remote_miss"`, `"error"` + `"missing_stubs"` on `MissingStubs`, or `trace.set_fallback(...)` on `Fallback` / `MaterializeError` / compile-error fallback / RPC `Err`).
    - On speculative hedge win (inside the `Ok(out)` arm of `promote_speculative_result` at `wrap.rs:1834–1842`): `trace.set_fallback("speculative_hedge_won")`, `trace.add_local_exec_ms(spec_duration_ms)`.
    - On hedge promoted after remote fallback (`wrap.rs:1784`): `let r = trace.fallback_reason().unwrap_or("remote_fallback").to_string(); trace.set_fallback(r); trace.add_local_exec_ms(spec_duration_ms)`.
    - On `promote_speculative_result` failure (`wrap.rs:1844`): if `trace.outcome() != "local_fallback"`, call `trace.set_fallback("speculative_promote_failed")`.
    - Direct non-daemon path (`wrap.rs:2054–2201`, `try_remote_execute`):
      - `Ok(RemoteExecuteOutcome::Completed(out))` → `trace.set_outcome("remote_miss", None)`.
      - `Ok(RemoteExecuteOutcome::MissingStubs(_))` → `trace.set_outcome("error", Some("missing_stubs".into()))`.
      - `Ok(RemoteExecuteOutcome::Fallback)` → `trace.set_fallback("direct_remote_fallback")`.
      - `Err(err)` → `trace.set_fallback(format!("direct_remote_error: {err}"))`.
    - In `run_shardable_or_local_fallback` and `try_client_assembler_sharding`:
      - Pass `trace: Option<&mut TraceSession>` into `try_client_assembler_sharding` (and at `wrap.rs:729` call `trace.set_target_triple_if_missing(&toolchain.host_triple)`, and around `wrap.rs:3801` record `add_collect_ms` + `set_input_files`).
      - In `try_client_assembler_sharding` (`wrap.rs:4354–4381`): after sending `BarrierDecision::Ready` when all `(shard_total - 1)` `ShardObjects` arrive, do **NOT** set `stream_done = true` immediately — keep polling `shards_stream` in the `tokio::select!` loop until `Ok(ClientShardsEvent::Done { stats })` arrives, merging `stats` into `trace` and then setting `stream_done = true` (if the stream terminates or errors *after* `BarrierDecision::Ready` was already sent, simply set `stream_done = true` without aborting local shard 0!).
      - Inside `try_client_assembler_sharding`:
        - Set `trace.set_outcome("error", Some("missing_stubs".into()))` / `Some("hydration_failed".into())` on ALL missing-stub/hydration error returns (`wrap.rs:3682`, `:3685`, `:4004`, `:4467`).
        - Set `trace.set_cgu_sharded(true); trace.set_outcome("sharded", None)` on BOTH `CompileError` returns (`wrap.rs:3997` and `:4406`) and BOTH normal sharded completion returns (`wrap.rs:4566` and `:4584`).
      - In `run_shardable_or_local_fallback` when falling back to `run_local_with_dag`: time `run_local_with_dag` into `local_exec_ms`; if `trace.outcome() != "local_only"`, ensure `outcome` is `"local_fallback"` (preserving any already-recorded `fallback_reason`, defaulting to `"local_fallback"` if `None`).

### Steps
1. Update `src/client/daemon.rs` with `RemoteTraceStats` across `RemoteDaemonOutcomeWire`, `RemoteDaemonOutcome`, `RemotePipelineOutcome`, `DaemonResponse::ExecuteShardsDone`, `ClientShardsEvent::Done`, `upload_missing_blobs_from_paths`, `download_action_outputs`, `execute_remote_pipeline`, `run_execute_shards_uds`, and all exact post-M7b (`f157b07`) unit-test sites:
   - `:6613`: destructure `let (downloaded, bwob_avoided) = download_action_outputs(...)` (and assert `bwob_avoided == 0`).
   - `:7185, :7216, :7256, :9333`: `RemotePipelineOutcome::MissingStubs { missing_stubs, .. }`.
   - `:9817`: `RemoteDaemonOutcome::MissingStubs { missing_stubs, .. }`.
   - `:12874`: add `stats: RemoteTraceStats::default()` to `RemoteDaemonOutcomeWire::Fallback`.
   - `:12885, :12904`: add `..` to `RemoteDaemonOutcomeWire::Fallback` match patterns.
   - `:13063`: add `..` to `RemoteDaemonOutcome::Fallback` match pattern.
2. Update `src/client/wrap.rs` with zero-overhead `Option<TraceSession>`, single-exit wrapper for `run_wrap_inner`, early-branch tracing in `run_wrap`, direct non-daemon tracing, `try_client_assembler_sharding` `Done { stats }` polling + error-vs-sharded outcome tagging, and full phase/outcome/fallback instrumentation.
3. Add unit tests in `src/client/daemon.rs` verifying `RemoteDaemonOutcomeWire` legacy JSON deserialization still succeeds with default `RemoteTraceStats` and verifying `RemoteTraceStats` populated by `execute_remote_pipeline` (AC hit vs miss with BwoB stub skipping).
4. Create `tests/m7_trace_profiler_e2e.rs` (sanitizing `SANITIZED_ENV_VARS` including `CARGO_TARGET_DIR`, `RUSTC_WRAPPER`, `MANY_RUSTS_TRACE_FILE`, `MANY_RUSTS_BWOB`, `MANY_RUSTS_MAX_SOURCE_BYTES`, and shutting down the daemon in `Drop`) with 2 focused E2E tests:
   - `m7_trace_workspace_cold_bwob_and_warm_ac_emits_valid_jsonl`:
     - Workspace with a `build.rs` crate + library + binary built via `many-rusts cargo build` with `MANY_RUSTS_TRACE_FILE=traces/build.jsonl` (relative path, testing `cargo_cmd.rs` normalization!) and BwoB enabled (`MANY_RUSTS_BWOB=1`), followed by plain `cargo clean` (without `MANY_RUSTS_TRACE_FILE` set, deleting `<ws>/target` including `target/bwob`) + warm rebuild with `MANY_RUSTS_TRACE_FILE=traces/build.jsonl`.
     - Verifies `<ws>/traces/build.jsonl` exists, every line parses as `TraceRecord`, no corrupted lines under parallel Cargo jobs:
       - `build_script_build` has `outcome == "local_only"`, `is_build_script == true`, `fallback_reason == Some("build script")`.
       - Cold remote lib has `outcome == "remote_miss"`, `from_action_cache == false`, `input_files > 0`, `bytes_uploaded > 0`, `bwob_bytes_avoided > 0`.
       - Warm rebuild lib has `outcome == "remote_hit"`, `from_action_cache == true`, `bwob_bytes_avoided > 0`.
   - `m7_trace_forced_fallback_and_unset_zero_file`:
     - With `MANY_RUSTS_TRACE_FILE` set and `MANY_RUSTS_MAX_SOURCE_BYTES=1`, verifies `outcome == "local_fallback"`, `fallback_reason == Some("input_collection_failed")`, `exit_code == 0`.
     - With `MANY_RUSTS_TRACE_FILE` unset, verifies no trace file is created.

### Tests
- Unit tests in `src/client/daemon.rs` (`remote_daemon_outcome_wire_legacy_json_defaults_stats`, `execute_remote_pipeline_populates_trace_stats_on_miss_hit_and_bwob`).
- E2E tests in `tests/m7_trace_profiler_e2e.rs` (`m7_trace_workspace_cold_bwob_and_warm_ac_emits_valid_jsonl`, `m7_trace_forced_fallback_and_unset_zero_file`).

### Done When
- `cargo test --lib client::daemon::tests` passes.
- `cargo test --lib client::wrap::tests` passes.
- `cargo test --test m7_trace_profiler_e2e` passes.
- `cargo test` (full test suite) passes.
- `cargo clippy --all-targets -- -D warnings` passes.

### Commit
`feat(trace): instrument daemon and wrapper for MANY_RUSTS_TRACE_FILE JSONL diagnostics`

---

## Phase T.3 — Diagnostic Benchmark & Telemetry Analyzer (`scripts/bench_diagnose.py`)

### Goal
Create a standalone Python 3 stdlib-only diagnostic CLI `scripts/bench_diagnose.py` that samples 1-second Linux `/proc` system telemetry (`sample-sys`) and produces a correlated Markdown diagnostic report (`analyze`) from `MANY_RUSTS_TRACE_FILE`, optional Cargo `--timings` HTML, and optional system telemetry.

### Edit
- `scripts/bench_diagnose.py`

### Contracts

CLI interface (`chmod +x scripts/bench_diagnose.py`, `#!/usr/bin/env python3`):
1. `scripts/bench_diagnose.py sample-sys --out <sys.jsonl> [--interval 1.0] [--duration <secs>] [--procs many-rusts]`
   - Takes an initial baseline `/proc/stat` and `/proc/net/dev` snapshot (summing all non-loopback interfaces, excluding `lo`) before the first `--interval` sleep so even short runs (`--interval 0.1 --duration 0.25`) emit real delta rates (`cpu_busy_pct`, `net_rx_mb_s`, `net_tx_mb_s`) on every recorded sample.
   - Reads `/proc/meminfo` using `(MemTotal - MemAvailable) / 1024.0` MiB (falling back to `(MemTotal - MemFree - Buffers - Cached) / 1024.0`).
   - Scans `/proc/[0-9]+/{cmdline,status}` (`VmRSS` in kB → MiB) and classifies process roles by `argv = [t for t in cmdline.split('\0') if t]` (where `--procs` sets the binary basename, default `"many-rusts"`):
     - If `os.path.basename(argv[0]) == proc_name`: skip leading `Cli` flags (`--config <val>`, `--config=<val>`, `--no-cache`, `--bwob`, `--no-bwob`) to find the **first positional subcommand token** `subcmd`:
       - `subcmd == "coordinator"` → add RSS to `coordinator_rss_mib`.
       - `subcmd == "worker"` → add RSS to `worker_rss_mib`.
       - `subcmd == "daemon"` → add RSS to `daemon_rss_mib`.
       - (Any other first positional token, such as `/path/to/rustc` in `RUSTC_WRAPPER` mode, is NOT counted as coordinator/worker/daemon even if `--crate-name worker` appears later in argv!)
     - Else if `os.path.basename(argv[0]) == "rustc"` → add RSS to `rustc_rss_mib`.
   - Writes 1 JSON object per line with `ts_unix_ms`, flushes each line, exits cleanly on `SIGINT`/`SIGTERM` or after `--duration`.
2. `scripts/bench_diagnose.py analyze --trace <trace.jsonl> [--timings-html <cargo-timing.html>] [--sys-log <sys.jsonl>] [--title <name>] [--out <report.md>]`
   - Parses `TraceRecord` JSONL (matching Phase T.1's exact field names).
   - If `--timings-html` is provided, locates `const UNIT_DATA = ` in the HTML and parses the JSON array using `json.JSONDecoder().raw_decode(html, start_idx)` (never a brittle regex!). Computes the exact pipelined DAG critical path across units keyed by `u["i"]`:
     - Edge `u -> v` for `v in u.get("unlocked_units", [])`: weight = `float(u["duration"])`.
     - Edge `u -> v` for `v in u.get("unlocked_rmeta_units", [])`: weight = `float(u["rmeta_time"])` if `u.get("rmeta_time") is not None`; else if `isinstance(u.get("sections"), dict) and "frontend" in u["sections"]`, defensively extract `fe = u["sections"]["frontend"]` as `float(fe[1])` when `isinstance(fe, (list, tuple)) and len(fe) >= 2` or `float(fe["end"])` when `isinstance(fe, dict) and "end" in fe`; else `float(u["duration"])`.
     - Topological DP: `earliest_start[v] = max(earliest_start[v], earliest_start[u] + weight)`, and critical path = `max(earliest_start[u] + float(u["duration"]) for u in units)`.
   - Outputs Markdown (to `--out` or stdout) containing:
     1. **Summary Table:** total invocations, outcome breakdown (`remote_hit`, `remote_miss`, `sharded`, `local_fallback`, `local_only`, `disabled`, `error`), wall span (`max(start+total) - min(start)`), sum of crate durations, effective parallelism, total `bytes_uploaded`, `bytes_downloaded`, `bwob_bytes_avoided`.
     2. **Phase Time Budget:** aggregate seconds & percentage of total crate time across `classify_ms`, `collect_ms`, `find_missing_ms`, `upload_ms`, `queue_wait_ms`, `remote_exec_ms`, `download_ms`, `local_exec_ms`, and `other_ms` (`total_ms - sum(phases)` clamped `>= 0`).
     3. **Top 15 Slowest Crates:** `crate_name`, `crate_type`, `outcome`, `total_ms`, dominant phase name, `remote_exec_ms`, `upload_ms`, `download_ms`, `queue_wait_ms`, `local_exec_ms`, `bytes_uploaded`, `bytes_downloaded`, `bwob_bytes_avoided`.
     4. **Fallback & Local-Only Audit:** grouped by `(outcome, fallback_reason)`, sorted by total `total_ms` descending, showing count, sum `total_ms`, and up to 5 example crate names.
     5. **Critical Path & Concurrency:** Amdahl lower bound (Cargo DAG critical path if `--timings-html` given, else max single-crate `total_ms`), wall-vs-critical-path ratio, and peak/average concurrent `rustc` invocations from trace intervals.
     6. **System Telemetry (when `--sys-log` given):** avg/peak CPU %, peak `coordinator`/`worker`/`daemon`/`rustc` RSS MiB, avg/peak RX & TX MB/s.
3. `scripts/bench_diagnose.py self-test`
   - Built-in unittest suite verifying JSONL parsing, phase budget math, top-15 sorting, fallback grouping, Cargo `UNIT_DATA` HTML critical-path extraction, `sample-sys` 1-sample run, and full Markdown report generation on synthetic data.

### Steps
1. Write `scripts/bench_diagnose.py` (Python 3 stdlib only: `argparse`, `json`, `os`, `re`, `signal`, `sys`, `time`, `unittest`, `collections`, `pathlib`, `tempfile`).
2. Mark `scripts/bench_diagnose.py` executable (`chmod +x`).
3. Run `python3 scripts/bench_diagnose.py self-test` and verify exit code `0`.

### Tests
- `python3 scripts/bench_diagnose.py self-test` passes all test cases:
  - trace parsing & summary math (outcomes, bytes, BwoB savings, wall span, concurrency),
  - phase budget breakdown & dominant-phase classification,
  - fallback audit grouping,
  - Cargo `--timings` HTML `UNIT_DATA` critical-path DAG calculation,
  - `sample-sys` live `/proc` sampling on Linux (`--interval 0.1 --duration 0.25`).

### Done When
- `python3 scripts/bench_diagnose.py self-test` passes cleanly with exit code 0.
- `python3 -m py_compile scripts/bench_diagnose.py` passes cleanly.

### Commit
`feat(trace): add scripts/bench_diagnose.py telemetry sampler and diagnostic report analyzer`
