# Plan M10b — Build Telemetry Ingestion & Client Aggregation (`BuildTelemetryService` + `builds.db`)

## Summary

Milestone M10b connects real client Rust builds (`shardc cargo` and bare `RUSTC_WRAPPER=shardc` `cargo build`) to durable per-tenant build telemetry on the Coordinator:
1. Adds `BuildTelemetryService` (`ReportBuild`, `ListBuilds`, `GetBuild`) to `proto/shardc.proto`, backed by a bounded per-tenant SQLite store (`src/coordinator/builds.rs`, `builds.db`, `0600` WAL) with a tight `512 KiB` max decoding message size, per-tenant token-bucket rate limiter, server-generated `build_id`, strict `(tenant_id, build_id)` scoping even for `Admin` callers, rolling retention (500 builds / 30 days per tenant), and server-side `q=` search across metadata + indexed crate names.
2. Adds client-side + server-side zero-dependency secret scrubbing, ANSI stripping, host-path stripping, and allowlisted Cargo command sanitization (`src/telemetry.rs`), plus honest calibrated `estimated_local_ms = max(max_i t_i, sum(t_i) / local_cores)` using M10a's `ActionResult.orig_compile_ms` and `orig_worker_speed_score`.
3. Wires cross-process build aggregation into the local client daemon (`src/client/daemon.rs`), `shardc cargo` (`src/client/cargo_cmd.rs`, explicit `SHARDC_BUILD_ID` session + immediate flush on exit), and `wrap.rs` (`src/client/wrap.rs`, unified single-source-of-truth `RecordCrateSpan` + bounded non-double-printed `stderr` teeing on local/remote compile errors + idle-window auto-flush for bare `RUSTC_WRAPPER=shardc` builds), controlled by `client.upload_build_telemetry` (default `true`, opt-out via `SHARDC_TELEMETRY=0`).
4. Proves end-to-end in `tests/m10b_build_telemetry_e2e.rs` that real cold/warm/fallback/compile-error builds persist, redact secrets, enforce tenant isolation/suspension/rate caps, and never break or stall builds when unavailable.

## Prerequisites

- Base: `main` post-M10a (uses `ActionResult.orig_compile_ms`, `ActionResult.orig_worker_speed_score`, and `require_not_suspended` from M10a).
- Remote build/test hosts (`precision-5770-vm`, `big-server-vm`) — **never** run `cargo` or `rustc` locally on `ragnarok`.

## Read first

- `docs/DESIGN_M10_CONTROL_PLANE.md` §2.1(2–3), §3 (D19, D20, D24), §4 (#3), §5 (M10b)
- `proto/shardc.proto` (`ActionResult` lines 57–65, `UsageService` end of file)
- `src/config.rs` (`ClientConfig` lines 30–108, `SHARDC_CLIENT_AUTO_ENV_DISCOVERY` lines 521–524, `coordinator_usage_db_path` lines 818–822)
- `src/coordinator/usage.rs` (`UsageStore::open` `0o600` + WAL pattern lines 183–223)
- `src/coordinator/state.rs` (`CoordinatorState` fields lines 755–774, constructors lines 800–951)
- `src/coordinator/service.rs` (`UsageServiceImpl` lines 6258–6374, 5s reaper & service mounting lines 6434–6545)
- `src/client/daemon.rs` (`DaemonRequest` 342–460, `DaemonResponse` 538–631, `DaemonState` 1625–1672 + 5 literal sites 2831/9741/9847/10027/10882, `get_or_connect_control_channel` 1868–1895, `idle_tick`/`run_daemon_with_shutdown` 2739–3006, `Shutdown` handler 3990–4003, `RemotePipelineOutcome::Completed` 4534–4544, `DaemonClient::connect_or_spawn` 8082–8171)
- `src/client/cargo_cmd.rs` (`run_cargo` lines 483–723)
- `src/client/wrap.rs` (`run_wrap` 275–340, `run_wrap_inner` 945–983, `try_finalize_remote` 3690–3806, `run_local_with_dag` 3862–4130)
- `src/client/trace.rs` (`RemoteTraceStats` 9–42, `TraceCrateMeta` 46–53, `extract_trace_crate_meta` 119–215)
- `src/client/env.rs` (`is_hard_denied_env` 17–26, `is_host_noise_env` 101–158)
- `website/src/lib/api.ts` (`BuildSource`, `BuildStatus`, `CrateKind`, `CrateOutcome`, `CrateSpan`, `BuildRecord` lines 10–66)

## What it is, and what it is not

**What works when done:**
- `shardc cargo build/test/...` automatically aggregates crate spans across all child `rustc` wrapper invocations via the local daemon, scrubs paths & secrets, computes conservative calibrated `estimated_local_ms`, and reports a bounded build record to `BuildTelemetryService::ReportBuild` on completion without ever failing or delaying the build.
- Bare `RUSTC_WRAPPER=shardc cargo build` (without `shardc cargo`) also aggregates crate spans by working directory in the local daemon and flushes automatically after a 5-second compile-idle window or on daemon shutdown.
- `BuildTelemetryService::ListBuilds` returns paginated/filtered build summaries (supporting `status`, `source`, and `q=` search across repo/branch/commit/command/crate names) plus rolling period aggregates (`total_builds`, `total_wall_ms`, `total_estimated_local_ms`, `total_bwob_bytes_skipped`, `peak_burst_cores`).
- `BuildTelemetryService::GetBuild` returns the full build record including crate waterfall spans and bounded sanitized `stderr_snippet`, strictly scoped by `(tenant_id, build_id)` even for `Admin` callers.
- `client.upload_build_telemetry = false` or `SHARDC_TELEMETRY=0` disables all telemetry reporting; legacy unauthenticated LAN daemons skip reporting automatically unless explicitly talking to an authenticated cluster.

**Out of scope:**
- `shardc-portal` HTTP/OAuth/Stripe Control Plane (M10c–M10d).
- Live website frontend wiring (M10e).
- Real-time streaming WebSocket build logs.

## Decisions this plan relies on

| ID | Summary |
|---|---|
| **D19** | Route client build telemetry through Coordinator gRPC (`BuildTelemetryService` + `builds.db`) with daemon-side aggregation for both `shardc cargo` and bare `RUSTC_WRAPPER=shardc`. |
| **D20** | Compute conservative calibrated `estimated_local_ms = max(max_i t_i, sum(t_i) / local_cores)` from `ActionResult.orig_compile_ms` & `orig_worker_speed_score`. |
| **D24** | Client + server secret scrubbing, ANSI/path stripping, allowlisted Cargo command summary, `512 KiB` max gRPC decode size, per-tenant token-bucket rate cap, and bounded retention (`500` builds / `30` days per tenant). |

## Versions

No new crate dependencies are added in M10b (zero-dependency linear secret scrubber; reuses existing `rusqlite`, `serde`, `serde_json`, `uuid`, `tonic`, `prost`).

## Phase dependency graph

```
Phase 10b.1 (proto/shardc.proto, src/telemetry.rs, src/lib.rs, src/config.rs, src/coordinator/builds.rs, src/coordinator/mod.rs)
      │
      ├──────────────────────────────────────────┐
      ▼                                          ▼
Phase 10b.2 (Coordinator: state.rs, service.rs)  Phase 10b.3 (Client: trace.rs, env.rs, daemon.rs, cargo_cmd.rs, wrap.rs)
      │                                          │
      └──────────────────┬───────────────────────┘
                         ▼
Phase 10b.4 (tests/m10b_build_telemetry_e2e.rs)
```

Phases **10b.2** and **10b.3** have completely disjoint **Edit** lists and can run **in parallel** once Phase **10b.1** is merged!

---

## Phase 10b.1 — Telemetry Proto, Sanitizer/Estimator (`src/telemetry.rs`), Config & `BuildStore` (`builds.db`)

**Goal:** Define `BuildTelemetryService` in `proto/shardc.proto`, add shared zero-dependency sanitization/redaction + `estimated_local_ms` math in `src/telemetry.rs`, add `upload_build_telemetry` & `coordinator_builds_db_path` in `src/config.rs`, and implement `BuildStore` (`builds.db`) + per-tenant rate limiting in `src/coordinator/builds.rs`.

**Edit:**
- `proto/shardc.proto`
- `src/telemetry.rs` (new)
- `src/lib.rs` (export `pub mod telemetry;`)
- `src/config.rs`
- `src/coordinator/builds.rs` (new)
- `src/coordinator/mod.rs` (export `pub mod builds;`)

**Contracts:**

1. **`proto/shardc.proto` (appended after `UsageService`):**
   ```protobuf
   // --- Build Telemetry Service (M10b) ---

   enum BuildSourceProto {
     BUILD_SOURCE_UNSPECIFIED = 0;
     BUILD_SOURCE_LAPTOP = 1;
     BUILD_SOURCE_GITHUB_ACTIONS = 2;
   }

   enum BuildStatusProto {
     BUILD_STATUS_UNSPECIFIED = 0;
     BUILD_STATUS_PASSED = 1;
     BUILD_STATUS_FAILED = 2;
   }

   enum CrateKindProto {
     CRATE_KIND_UNSPECIFIED = 0;
     CRATE_KIND_LIB = 1;
     CRATE_KIND_BIN = 2;
     CRATE_KIND_TEST = 3;
     CRATE_KIND_PROC_MACRO = 4;
   }

   enum CrateOutcomeProto {
     CRATE_OUTCOME_UNSPECIFIED = 0;
     CRATE_OUTCOME_REMOTE_HIT = 1;
     CRATE_OUTCOME_REMOTE_MISS = 2;
     CRATE_OUTCOME_SHARDED = 3;
     CRATE_OUTCOME_LOCAL_FALLBACK = 4;
     CRATE_OUTCOME_COMPILE_ERROR = 5;
   }

   message CrateSpanProto {
     string crate_name = 1;
     CrateKindProto kind = 2;
     CrateOutcomeProto outcome = 3;
     uint64 start_ms = 4;
     uint64 duration_ms = 5;
     uint64 estimated_local_ms = 6;
     string fallback_reason = 7;
     string stderr_snippet = 8;
     string fix_hint = 9;
   }

   message ReportBuildRequest {
     string repo = 1;
     string branch = 2;
     string commit_sha = 3;
     string command = 4;
     BuildSourceProto source = 5;
     BuildStatusProto status = 6;
     uint64 started_at_unix_ms = 7;
     uint64 wall_ms = 8;
     uint64 estimated_local_ms = 9;
     uint32 cache_hits = 10;
     uint32 total_crates = 11;
     uint64 bwob_bytes_skipped = 12;
     uint32 peak_cores = 13;
     repeated CrateSpanProto spans = 14;
   }

   message ReportBuildResponse {
     string build_id = 1;
   }

   message BuildSummaryProto {
     string build_id = 1;
     string tenant_id = 2;
     string repo = 3;
     string branch = 4;
     string commit_sha = 5;
     string command = 6;
     BuildSourceProto source = 7;
     BuildStatusProto status = 8;
     uint64 started_at_unix_ms = 9;
     uint64 wall_ms = 10;
     uint64 estimated_local_ms = 11;
     uint32 cache_hits = 12;
     uint32 total_crates = 13;
     uint64 bwob_bytes_skipped = 14;
     uint32 peak_cores = 15;
   }

   message BuildAggregatesProto {
     uint64 total_builds = 1;
     uint64 total_wall_ms = 2;
     uint64 total_estimated_local_ms = 3;
     uint64 total_bwob_bytes_skipped = 4;
     uint32 peak_burst_cores = 5;
   }

   message ListBuildsRequest {
     // Admin must supply non-empty tenant_id; Tenant omits or must match own tenant_id.
     optional string tenant_id = 1;
     // Max builds to return (0 = default 50, capped at 200).
     uint32 limit = 2;
     // Optional inclusive UTC epoch ms filter for both builds list and rolling aggregates.
     optional uint64 from_unix_ms = 3;
     optional BuildStatusProto status = 4;
     optional BuildSourceProto source = 5;
     optional string query = 6;
   }

   message ListBuildsResponse {
     repeated BuildSummaryProto builds = 1;
     BuildAggregatesProto aggregates = 2;
   }

   message GetBuildRequest {
     // Admin must supply non-empty tenant_id; Tenant omits or must match own tenant_id.
     optional string tenant_id = 1;
     string build_id = 2;
   }

   message GetBuildResponse {
     BuildSummaryProto summary = 1;
     repeated CrateSpanProto spans = 2;
   }

   service BuildTelemetryService {
     rpc ReportBuild(ReportBuildRequest) returns (ReportBuildResponse);
     rpc ListBuilds(ListBuildsRequest) returns (ListBuildsResponse);
     rpc GetBuild(GetBuildRequest) returns (GetBuildResponse);
   }
   ```

2. **`src/telemetry.rs` (shared client + server sanitization & estimator constants/functions):**
   - Constants:
     - `pub const MAX_TELEMETRY_GRPC_DECODE_BYTES: usize = 512 * 1024;`
     - `pub const MAX_BUILD_SPANS: usize = 512;`
     - `pub const MAX_STDERR_SNIPPET_BYTES: usize = 4 * 1024;`
     - `pub const MAX_METADATA_STR_BYTES: usize = 256;`
     - `pub const MAX_COMMAND_STR_BYTES: usize = 256;`
     - `pub const MAX_REASON_STR_BYTES: usize = 256;`
     - `pub const MAX_BUILDS_PER_TENANT: usize = 500;`
     - `pub const BUILD_RETENTION_SECS: u64 = 30 * 24 * 3600;`
   - Public functions (all pure, zero-dependency, UTF-8 safe):
     - `pub fn strip_ansi_escape_codes(input: &str) -> String`: strips CSI (`\x1b[...m`/final byte `0x40..=0x7e`) and OSC sequences safely.
     - `pub fn extract_diagnostic_stderr(raw: &[u8]) -> String`:
       - Processes `raw` line-by-line (lossy UTF-8).
       - For each line starting with `{`: attempts `serde_json::from_str::<serde_json::Value>(line)`:
         - If `val.get("$message_type").and_then(|v| v.as_str()) == Some("artifact")`: skip it (never pollute `stderr_snippet` with Cargo JSON artifact metadata!).
         - Else if `let Some(rendered) = val.get("rendered").and_then(|v| v.as_str())`: append `rendered` (ensuring a trailing `\n` if `rendered` does not already end with `\n`; note JSON decoding unescapes `\n` and `\u001b`, enabling `strip_ansi_escape_codes` downstream!).
         - Else if `let Some(msg) = val.get("message").and_then(|v| v.as_str())`: append `msg` + `\n`.
       - Non-JSON lines are appended verbatim with `\n`.
     - `pub fn scrub_secrets_and_paths(input: &str, strip_prefixes: &[(&str, &str)], max_bytes: usize) -> String`:
       1. Strip ANSI escape codes and control chars (keeping `\n` and `\t`).
       2. Sort `(prefix, placeholder)` pairs with `prefix.len() > 1` (skipping empty or trivial single-char prefixes like `"/"`!) **longest-prefix-first** (so `/home/alice/repo` → `<workspace>` runs BEFORE `/home/alice` → `<home>`!), replacing all occurrences.
       3. Linear zero-dependency redaction replacing with `[REDACTED]`:
          - Token prefixes (`sc_live_`, `sc_wrk_`, `sc_pw_`, `sc_adm_`, `ghp_`, `gho_`, `ghs_`, `github_pat_`, `sk_live_`, `sk_test_`, `rk_live_`, `whsec_`, `AKIA`) + following `[A-Za-z0-9_-]+` token characters
          - Case-insensitive `Bearer <non-whitespace>` → `Bearer [REDACTED]`
          - Basic-auth URLs `http(s)://<user>:<pass>@` → `http(s)://[REDACTED]@` (ONLY when the substring between `://` and `@` contains `:` and contains NO whitespace, `/`, `?`, or `#` — preventing over-redaction of unrelated URLs + emails on the same line!)
       4. Truncate cleanly at a UTF-8 char boundary to `<= max_bytes`.
     - `pub fn sanitize_cargo_command(cargo_args: &[String]) -> String`:
       - Preserve optional leading `+<toolchain>` (e.g., `+nightly`) if matching `^[+][A-Za-z0-9._-]+$`.
       - Allowlist subcommand (`build`, `test`, `check`, `clippy`, `run`, `bench`, `doc`, `rustc`) + safe flags in BOTH separate-arg AND `--flag=value` forms (`--release`, `--workspace`, `--all-targets`, `--all-features`, `--no-default-features`, `--lib`, `--bins`, `--tests`, `--examples`, `--locked`, `--offline`, `--frozen`, `--no-run`, `-p`/`--package`, `--bin`, `--example`, `--test`, `--target`, `--profile`, `--features`).
       - Drops everything after `--` and drops sensitive/path flags (`--config`, `--manifest-path`, `--target-dir`) in BOTH `--flag value` and `--flag=value` forms.
       - Prefix `"cargo "` **BEFORE** calling `scrub_secrets_and_paths(..., &[], MAX_COMMAND_STR_BYTES)` so final byte length never exceeds `MAX_COMMAND_STR_BYTES`!
     - `pub fn compute_crate_estimated_local_ms(orig_compile_ms: u64, orig_worker_speed_score: f64, local_speed_score: f64, fallback_duration_ms: u64) -> u64`:
       - If `orig_compile_ms == 0`: return `fallback_duration_ms.max(1)` (never apply a worker speed ratio to already-local/uncalibrated durations!).
       - Otherwise compute `r = if orig_worker_speed_score.is_finite() && orig_worker_speed_score > 0.0 && local_speed_score.is_finite() && local_speed_score > 0.0 { (orig_worker_speed_score / local_speed_score).clamp(0.25, 4.0) } else { 1.0 }`.
       - Return `((orig_compile_ms as f64) * r).round().clamp(1.0, 86_400_000.0) as u64`.
     - `pub fn compute_build_estimated_local_ms(crate_estimates: &[u64], local_cores: u32, wall_ms: u64) -> u64`:
       - `let sum: u64 = crate_estimates.iter().copied().fold(0u64, u64::saturating_add);`
       - `let max_one: u64 = crate_estimates.iter().copied().max().unwrap_or(0);`
       - `let cores = u64::from(local_cores.max(1));`
       - `let est = max_one.max(sum / cores);`
       - If `est == 0` return `wall_ms.max(1)` else `est`.

3. **`src/config.rs`:**
   - Add `pub upload_build_telemetry: bool` to `ClientConfig` (default `true`).
   - In `Config::load_with_env`: parse `SHARDC_TELEMETRY` via `parse_env_bool`.
   - Add `pub fn coordinator_builds_db_path(&self) -> PathBuf` returning `self.resolved_data_dir().join("coordinator").join("builds.db")`.

4. **`src/coordinator/builds.rs` (`BuildStore` + per-tenant token bucket):**
   - Schema (`builds.db`, `0o600`, WAL mode, `busy_timeout = 5000`, mirroring `UsageStore::open`):
     ```sql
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
         bwob_bytes_skipped INTEGER NOT NULL,
         peak_cores INTEGER NOT NULL,
         crate_names_index TEXT NOT NULL,
         spans_json TEXT NOT NULL,
         created_at_unix_secs INTEGER NOT NULL,
         PRIMARY KEY (tenant_id, build_id)
     );
     CREATE INDEX IF NOT EXISTS idx_builds_tenant_started
         ON builds(tenant_id, started_at_unix_ms DESC);
     CREATE INDEX IF NOT EXISTS idx_builds_created_at
         ON builds(created_at_unix_secs);
     ```
   - **`impl fmt::Debug for BuildStore`** (required because `CoordinatorState` derives `Debug`! Mirrors `UsageStore` at `usage.rs:114`).
   - Private `#[derive(serde::Serialize, serde::Deserialize)] struct StoredCrateSpan` DTO for `spans_json` (since generated `CrateSpanProto` does not derive `serde`).
   - Per-tenant `ReportBuild` rate limiter inside `BuildStore`:
     - `Mutex<HashMap<String, TokenBucket>>` (default capacity `30` burst, refill `1` token per `2s` = `30 builds/min` per tenant) + `pub fn try_consume_report_permit(&self, tenant_id: &str) -> bool`.
   - Methods on `BuildStore` (matching `UsageStore`'s `Arc<Self>` signatures!):
     - `pub fn open(path: &Path) -> anyhow::Result<Arc<Self>>`
     - `pub fn in_memory() -> Arc<Self>` (infallible, matching `UsageStore::in_memory()`)
     - `pub fn in_memory_with_rate_limit(burst: f64, refill_per_sec: f64) -> Arc<Self>` (for unit/E2E rate-limit tests)
     - `pub fn record_build(&self, tenant_id: &str, req: ReportBuildRequest) -> anyhow::Result<String>`:
       - Generates `build_id = format!("bld_{}", uuid::Uuid::new_v4().simple())` (server-generated!).
       - Sanitizes & bounds ALL strings with `scrub_secrets_and_paths(..., &[], ...)` (defense-in-depth on server!), normalizes unknown `source`/`status`/`kind`/`outcome` enum ints to `0` (`*_UNSPECIFIED`), clamps numeric fields (`wall_ms = req.wall_ms.clamp(1, 86_400_000)`, `estimated_local_ms = req.estimated_local_ms.clamp(1, 86_400_000 * 1024)`, `bwob_bytes_skipped = req.bwob_bytes_skipped.min(100 * 1024 * 1024 * 1024)`, `started_at_unix_ms` via `clamp_u64_to_i64` so SQLite `SUM()` can never wrap negative or overflow!), clamps `spans` to `MAX_BUILD_SPANS`, computes `crate_names_index` (deduplicated lowercase space-separated crate names for fast `LIKE` search!), serializes bounded `StoredCrateSpan` list to `spans_json`.
       - Inside a single SQLite transaction: inserts row AND runs high-watermark pruning using a standard SQLite subquery (NO `DELETE ... ORDER BY ... LIMIT`!):
         ```sql
         DELETE FROM builds
         WHERE tenant_id = ?1
           AND build_id IN (
             SELECT build_id FROM builds
             WHERE tenant_id = ?1
             ORDER BY started_at_unix_ms DESC, rowid DESC
             LIMIT -1 OFFSET ?2
           )
         ```
     - `pub fn list_builds(&self, tenant_id: &str, limit: u32, from_unix_ms: Option<u64>, status: Option<i32>, source: Option<i32>, query: Option<&str>) -> anyhow::Result<(Vec<BuildSummaryProto>, BuildAggregatesProto)>`:
       - Computes `aggregates` over `(tenant_id, from_unix_ms)` using `COUNT(*)`, `COALESCE(SUM(wall_ms), 0)`, `COALESCE(SUM(estimated_local_ms), 0)`, `COALESCE(SUM(bwob_bytes_skipped), 0)`, `COALESCE(MAX(peak_cores), 0)` (safe on 0-build tenants!).
       - Queries up to `if limit == 0 { 50 } else { limit.min(200) }` ordered by `started_at_unix_ms DESC, rowid DESC`, applying optional `status`, `source`, and case-insensitive substring `query` matching `repo`, `branch`, `commit_sha`, `command`, OR `crate_names_index` (escaping SQL `LIKE` `%`/`_`/`\` wildcards with `ESCAPE '\'`!).
     - `pub fn get_build(&self, tenant_id: &str, build_id: &str) -> anyhow::Result<Option<(BuildSummaryProto, Vec<CrateSpanProto>)>>`:
       - Strictly scopes `WHERE tenant_id = ?1 AND build_id = ?2` (immune to cross-tenant IDOR!).
     - `pub fn prune_expired(&self, now_unix_secs: u64) -> anyhow::Result<usize>`:
       - Deletes rows with `created_at_unix_secs < now_unix_secs.saturating_sub(BUILD_RETENTION_SECS)`.

**Steps:**
1. Append `BuildTelemetryService` & messages to `proto/shardc.proto`.
2. Create `src/telemetry.rs` and export in `src/lib.rs`.
3. Update `src/config.rs` (`upload_build_telemetry`, `SHARDC_TELEMETRY`, `coordinator_builds_db_path`).
4. Create `src/coordinator/builds.rs` and export in `src/coordinator/mod.rs`.
5. Add comprehensive unit tests in `src/telemetry.rs`, `src/config.rs`, and `src/coordinator/builds.rs`.

**Tests:**
- `telemetry::tests::scrub_secrets_paths_ansi_and_sanitize_cargo_command`
- `telemetry::tests::estimated_local_ms_calibration_clamping_and_formula`
- `config::tests::upload_build_telemetry_default_and_env_override`
- `coordinator::builds::tests::build_store_record_list_search_get_tenant_isolation_retention_and_rate_limit`

**Done when:**
- `cargo test --lib telemetry::tests` passes.
- `cargo test --lib config::tests` passes.
- `cargo test --lib coordinator::builds::tests` passes.
- `cargo clippy --all-targets -- -D warnings` passes.

**Commit:** `m10b: add BuildTelemetryService proto, sanitizer/estimator, config, and BuildStore`

---

## Phase 10b.2 — Coordinator `BuildTelemetryService` & Reaper Integration

**Goal:** Mount `BuildTelemetryServiceServer` on `CoordinatorState` / `serve_coordinator_on_listener` with `512 KiB` decode limit, role & suspension enforcement, rate limiting, and periodic retention pruning.

**Edit:**
- `src/coordinator/state.rs`
- `src/coordinator/service.rs`

**Contracts:**

1. **`src/coordinator/state.rs`:**
   - Add `pub builds: Arc<crate::coordinator::builds::BuildStore>` to `CoordinatorState`.
   - Add `with_auth_visibility_usage_and_builds(...)` (called by `CoordinatorState::open` using `BuildStore::open(&config.coordinator_builds_db_path())?`); existing `with_auth_visibility_and_usage` delegates to it with `BuildStore::in_memory()` so all 45+ existing callers compile unchanged!

2. **`src/coordinator/service.rs`:**
   - Implement `BuildTelemetryServiceImpl { state: Arc<CoordinatorState> }`:
     - **`report_build`:**
       - `extract_principal(&request)?` → `require_roles(&principal, &[AuthRole::Legacy, AuthRole::Tenant], "BuildTelemetryService/ReportBuild")?` → `require_not_suspended(&principal)?`.
       - `let tenant_id = principal_namespace(&principal).to_string();`
       - Check `self.state.builds.try_consume_report_permit(&tenant_id)` → if `false`, return `Err(Status::resource_exhausted("build telemetry rate limit exceeded"))`.
       - Run `builds.record_build(&tenant_id, req)` inside `tokio::task::spawn_blocking` → return `ReportBuildResponse { build_id }`.
     - **`list_builds`:**
       - `extract_principal(&request)?` → `require_roles(&principal, &[AuthRole::Legacy, AuthRole::Tenant, AuthRole::Admin], "BuildTelemetryService/ListBuilds")?` *(NO suspension check so canceled tenants / Admin can still read history!)*.
       - Validate `from_unix_ms <= i64::MAX as u64` when `Some` (else `InvalidArgument`, matching `UsageServiceImpl::get_usage`).
       - Validate optional `status` / `source` filters: treat `Some(0)` (`*_UNSPECIFIED`) as `None`; validate non-zero values via `BuildStatusProto::try_from` / `BuildSourceProto::try_from` (reject unknown enum values with `InvalidArgument`!).
       - Resolve `target_tenant` using the exact same rules as `UsageServiceImpl::get_usage`:
         - `AuthPrincipal::Legacy` → `LEGACY_NAMESPACE`
         - `AuthPrincipal::Tenant { tenant_id, .. }` → trim `req.tenant_id`, treat `Some("")` / whitespace-only as omitted; if non-empty and `!= tenant_id`, return `PermissionDenied`; else `tenant_id`.
         - `AuthPrincipal::Admin { .. }` → require non-empty trimmed `req.tenant_id`, else `InvalidArgument`.
       - Run `builds.list_builds(...)` inside `tokio::task::spawn_blocking`.
     - **`get_build`:**
       - Same role & `target_tenant` resolution as `list_builds`, require non-empty trimmed `req.build_id` (`InvalidArgument`).
       - Run `builds.get_build(&target_tenant, build_id)` inside `tokio::task::spawn_blocking`; return `NotFound` if `None` (strictly `(tenant_id, build_id)`-scoped!).
   - Mount in `serve_coordinator_on_listener` (`service.rs:6518+`, cloning `state` and `transport.auth_interceptor` for `UsageServiceServer`):
     ```rust
     .add_service(InterceptedService::new(
         BuildTelemetryServiceServer::new(BuildTelemetryServiceImpl { state })
             .max_decoding_message_size(crate::telemetry::MAX_TELEMETRY_GRPC_DECODE_BYTES)
             .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES),
         transport.auth_interceptor,
     ))
     ```
   - In the 5-second maintenance reaper (`serve_coordinator_on_listener`): every 60s (using a `last_builds_prune: Instant`), call `maintenance_state.builds.prune_expired(now_unix_secs())` inside the `spawn_blocking` block!

**Steps:**
1. Wire `BuildStore` into `CoordinatorState` in `src/coordinator/state.rs`.
2. Implement `BuildTelemetryServiceImpl`, mount with `512 KiB` decode limit, and hook retention pruning into the reaper in `src/coordinator/service.rs`.
3. Add unit test `coordinator::service::tests::build_telemetry_service_role_suspension_isolation_and_rate_limit`.

**Tests:**
- `coordinator::service::tests::build_telemetry_service_role_suspension_isolation_and_rate_limit`

**Done when:**
- `cargo test --lib coordinator::service::tests` passes.
- `cargo test --lib coordinator::state::tests` passes.
- `cargo clippy --all-targets -- -D warnings` passes.

**Commit:** `m10b: mount BuildTelemetryService with 512 KiB decode cap, rate limiting, and reaper pruning`

---

## Phase 10b.3 — Client Daemon Aggregation, `shardc cargo` Sessions & `wrap.rs` Span / `stderr` Capture

**Goal:** Capture per-crate spans (including `orig_compile_ms`, `orig_worker_speed_score`, and bounded non-double-printed `stderr` on compile errors) in `wrap.rs`, aggregate explicit (`shardc cargo` `SHARDC_BUILD_ID`) and implicit (bare `RUSTC_WRAPPER=shardc` 5s idle-window) builds in `daemon.rs`, and flush fire-and-forget `ReportBuild` over the daemon's control channel.

**Edit:**
- `src/client/trace.rs`
- `src/client/env.rs`
- `src/client/daemon.rs`
- `src/client/cargo_cmd.rs`
- `src/client/wrap.rs`

**Contracts:**

1. **`src/client/trace.rs` & `src/client/env.rs`:**
   - In `src/client/trace.rs`:
     - Remove `Eq` from `RemoteTraceStats`'s derive list (`#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]` — `f64` does not implement `Eq`!), add `pub orig_compile_ms: u64` and `pub orig_worker_speed_score: f64` (`#[serde(default)]`) to `RemoteTraceStats` (propagated in `merge_from` when `other.orig_compile_ms > 0` / `other.orig_worker_speed_score > 0.0`), and update exhaustive `RemoteTraceStats` test literals at `trace.rs:570–615`.
     - Add `pub is_test: bool` to `TraceCrateMeta` (`extract_trace_crate_meta` sets `is_test = has_test`, updating test literals at `trace.rs:415, 434, 459, 478`) so `CrateKindProto` maps accurately (`is_proc_macro` → `ProcMacro`, `is_test` → `Test`, `crate_type == "bin"` → `Bin`, else `Lib`).
     - **Make `TraceSession` work even when `trace_file` is `None`:** change `TraceSession.path` from `PathBuf` to `Option<PathBuf>` (skipping JSONL file append when `path.is_none()`!, updating the unit test call at `trace.rs:630` to `Some(path)`), reset `orig_compile_ms = 0` and `orig_worker_speed_score = 0.0` inside `set_fallback` (so a failed remote attempt that falls back locally does not leave stale remote timing in `estimated_local_ms`), and store telemetry fields on `TraceSession`: `is_test: bool`, `orig_compile_ms: u64`, `orig_worker_speed_score: f64`, `telemetry_stderr: Vec<u8>` (populated via `merge_remote_stats` and `set_telemetry_stderr`), plus read accessors (`crate_meta()`, `start_unix_ms()`, `elapsed_ms()`, `outcome()`, `fallback_reason()`, `bwob_bytes_avoided()`, `orig_compile_ms()`, `orig_worker_speed_score()`, `telemetry_stderr()`).
   - In `src/client/env.rs`:
     - Add `"SHARDC_BUILD_ID"` to `is_hard_denied_env` so it can never be forwarded remotely even via `forward_env` or `cargo:rustc-env`.

2. **`src/client/daemon.rs`:**
   - Add 3 lightweight UDS `DaemonRequest` variants (and `DaemonResponse::Ack`):
     - `StartBuild { build_id: String, coordinator_url: String, workspace_dir: PathBuf, repo: String, branch: String, commit_sha: String, command: String, source: i32, started_at_unix_ms: u64, local_cores: u32 }`
     - `RecordCrateSpan { build_id: Option<String>, coordinator_url: String, workspace_dir: PathBuf, source: i32, span: CrateSpanWire }` *(Note: `source` is computed in `wrap.rs` from `client_env.get("GITHUB_ACTIONS")` so an already-running daemon accurately detects `GITHUB_ACTIONS=true`! `workspace_dir` is `lexical_normalize(cwd)`!)* where `CrateSpanWire` carries `crate_name`, `kind: i32`, `outcome: i32`, `start_unix_ms: u64`, `duration_ms: u64`, `orig_compile_ms: u64`, `orig_worker_speed_score: f64`, `bwob_bytes_avoided: u64`, `fallback_reason: String`, `stderr_snippet: String`, `local_cores: u32`.
     - `FinishBuild { build_id: String, exit_code: i32, wall_ms: u64 }`
   - Populate `stats.orig_compile_ms` and `stats.orig_worker_speed_score` wherever `RemotePipelineOutcome::Completed` is constructed (AC hit at line 4856 from `result`; `Execute` `Event::Completed` at lines 5607/5653 from `result`, falling back to `ev.remote_duration_ms` / `ev.executed_speed_score` when `0` / `<= 0.0`!).
   - Add `build_telemetry: tokio::sync::Mutex<BuildTelemetryAggregator>` and `build_telemetry_unsupported: std::sync::Mutex<HashMap<String, u64>>` to `DaemonState` (update all 5 literal sites: `2831, 9741, 9847, 10027, 10882`; clear `build_telemetry_unsupported` inside `evict_control_channel` and call `evict_control_channel` on transport errors from `report_build`).
   - **Daemon aggregation & flush rules:**
     - **Relative `start_ms` & `peak_cores` calculation:**
       - For explicit builds: `start_ms = wire.start_unix_ms.saturating_sub(build.started_at_unix_ms)` clamped to `wall_ms`.
       - For implicit builds: `started_at_unix_ms = min(wire.start_unix_ms)`, `wall_ms = max(wire.start_unix_ms + wire.duration_ms).saturating_sub(started_at_unix_ms).max(1)`, `start_ms = wire.start_unix_ms.saturating_sub(started_at_unix_ms)`.
       - `peak_cores`: sweep-line over remote/sharded spans (`RemoteHit | RemoteMiss | Sharded`, treating `duration_ms == 0` as `1`), sorting events by `(timestamp, delta)` so `-1` ends come before `+1` starts at equal timestamps, taking the maximum running sum.
     - **Explicit build (`StartBuild` → `RecordCrateSpan(Some(build_id))` → `FinishBuild`):** stores active build metadata keyed by `build_id`; on `FinishBuild`, finalizes `ReportBuildRequest` (computing `estimated_local_ms` via `compute_build_estimated_local_ms`, `peak_cores`, `cache_hits`, `total_crates`, `bwob_bytes_skipped`, and `status`, capping `spans` to `MAX_BUILD_SPANS` and enforcing a `64 KiB` cumulative per-build `stderr_snippet` byte budget so `ReportBuildRequest` always fits well below Tonic's `512 KiB` decode limit!), skips upload if `!state.transport.has_auth_token()` OR `total_crates == 0` OR Coordinator previously returned `Code::Unimplemented`, and **awaits** the `2s`-bounded `BuildTelemetryServiceClient::new(ch).report_build(req)` over `get_or_connect_control_channel` **BEFORE** sending `DaemonResponse::Ack` (matching `cargo_cmd.rs`'s `2.5s` timeout so CI containers & E2E tests never race against background uploads, while still swallowing all telemetry errors so builds never fail!).
     - **Implicit bare `RUSTC_WRAPPER=shardc` build (`RecordCrateSpan(None)`):** groups spans by `workspace_dir`; tracks `last_span_at: Instant`; in `idle_tick` (every `<= 1s`), ONLY when `state.active_conns.load(Ordering::SeqCst) == 0` (zero in-flight wraps!), drains any implicit build idle for `>= 5s` and spawns an async task (tracked via an `AtomicUsize` + `Notify` mirroring `bg_c_puts_in_flight` / `drain_background_c_puts`) to finalize (best-effort `git` repo/branch/commit lookup in `spawn_blocking`, `command = "cargo (RUSTC_WRAPPER)"`, `source` from spans, `status = Failed` if any span is `CompileError` else `Passed`, applying the same `MAX_BUILD_SPANS` + `64 KiB` stderr cap) and upload via `report_build` (without blocking the `select!` accept loop!).
     - **Shutdown flush:** Flush all pending implicit/explicit builds AND drain any in-flight background telemetry upload tasks (bounded `2s`) in BOTH `DaemonRequest::Shutdown` (before `ShutdownAck`) AND post-loop shutdown in `run_daemon_with_shutdown`!
   - In `DaemonClient::connect_or_spawn`: add `cmd.env_remove("SHARDC_BUILD_ID")`. Add `start_build`, `record_crate_span`, `finish_build` helper methods on `DaemonClient` (best-effort, swallowing IPC errors cleanly).

3. **`src/client/cargo_cmd.rs`:**
   - Retain `let daemon = DaemonClient::connect_or_spawn(config).await.ok();` from line 622.
   - Always `cmd.env_remove("SHARDC_BUILD_ID")` before conditionally setting it (so a nested/parent env var cannot leak).
   - When `config.client.upload_build_telemetry && !is_non_project_cargo_invocation(cargo_args)`:
     - Collect best-effort `repo` (workspace dir basename), `branch` / `commit_sha` (`tokio::process::Command::new("git").args(["rev-parse", ...]).current_dir(cwd).stdin(Stdio::null()).kill_on_drop(true)` with `500ms` timeout, defaulting to `""` outside git repos), `command = sanitize_cargo_command(cargo_args)`, `source` (`GithubActions` if `std::env::var("GITHUB_ACTIONS").ok().as_deref() == Some("true")` else `Laptop`).
     - Generate `build_id = uuid::Uuid::new_v4().to_string()`, send `daemon.start_build(...)` (`200ms` timeout), pass `cmd.env("SHARDC_BUILD_ID", &build_id)`.
     - After `cmd.status().await?`, send `daemon.finish_build(&build_id, exit_code, wall_ms)` (`2.5s` timeout; never propagates errors or alters `cargo`'s exit code!).

4. **`src/client/wrap.rs`:**
   - Start `TraceSession` in `run_wrap_inner` whenever `config.client.trace_file.is_some() || (config.client.upload_build_telemetry && daemon.is_some() && !config.client.disable && !is_fast_probe(args))` (passing `trace_file: Option<PathBuf>`).
   - Define `fn args_specify_explicit_color(args: &[String]) -> bool`: returns `true` ONLY for `--color=always`, `--color=never`, `--color always`, `--color never` (stopping at `--`) — NEVER `--color=auto`!
   - Add bounded `stderr` teeing on `run_local_with_dag` (importing `std::io::IsTerminal` and passing `telemetry_stderr_out: Option<&mut Vec<u8>>` from `run_local_fallback_traced` at `wrap.rs:733`, and `None` at the other 3 call sites `236, 1008, 6886`) when `telemetry_stderr_out.is_some() && (!std::io::stderr().is_terminal() || args_specify_explicit_color(args))`:
     - Read raw chunks via `stderr_pipe.read(&mut buf)` and write+flush immediately to `std::io::stderr()` (preserving live output!), while retaining at most `16 KiB` in `telemetry_stderr_out` (discarded on `exit_code == 0`, NEVER placed in `WrapOutput.stderr` so `run_wrap` NEVER double-prints!; `run_local_fallback_traced` stores non-empty bytes via `trace.set_telemetry_stderr(...)`).
     - In `intercept_json && stream_stdio == true`: skip `"$message_type":"artifact"` lines when buffering up to `16 KiB` into `telemetry_stderr_out` (discarded on `exit_code == 0`).
     - In `try_finalize_remote`: ONLY in the non-fallback `else` branch (`wrap.rs:3780–3804`), capture rewritten `stderr` into `trace.set_telemetry_stderr(...)` when `exit_code != 0`.
   - At the unified exit of `run_wrap_inner` (when `config.client.upload_build_telemetry && !config.client.disable && !is_fast_probe(args)` and `let Some(dc) = daemon` and `let Some(t) = trace`):
     - Map final outcome (`"remote_hit"` → `RemoteHit`, `"remote_miss"` → `RemoteMiss`, `"sharded"` → `Sharded`, `"local_fallback" | "local_only"` → `LocalFallback`; override to `CompileError` whenever `out.exit_code != 0`).
     - If `out.exit_code != 0`, take diagnostic bytes from `t.telemetry_stderr()` (falling back to `&out.stderr` if empty — covering `stream_stdio == false`, remote errors, speculative hedge, and client-assembled shards!), run `extract_diagnostic_stderr(&raw)` then `scrub_secrets_and_paths(&diag, &[(cwd_str, "<workspace>"), (home_str, "<home>")], MAX_STDERR_SNIPPET_BYTES)`.
     - Read `SHARDC_BUILD_ID`, `HOME`, and `GITHUB_ACTIONS` from `client_env`, pass `workspace_dir = lexical_normalize(cwd)`, and send best-effort `dc.record_crate_span(...)` (`100ms` timeout, never failing the build!).

**Steps:**
1. Update `src/client/trace.rs` and `src/client/env.rs`.
2. Add daemon build telemetry IPC, aggregator, idle flush, and shutdown flush in `src/client/daemon.rs`.
3. Wire `StartBuild` / `SHARDC_BUILD_ID` / `FinishBuild` in `src/client/cargo_cmd.rs`.
4. Wire bounded non-double-printed `stderr` teeing and unified `RecordCrateSpan` in `src/client/wrap.rs`.
5. Add unit tests for daemon aggregator sweep-line `peak_cores`, `SHARDC_BUILD_ID` hard-deny, and `wrap.rs` non-double-print stderr teeing.

**Tests:**
- `client::env::tests::hard_denies_shardc_build_id`
- `client::daemon::tests::telemetry_aggregator_computes_peak_cores_and_estimated_local_ms`
- `client::wrap::tests::local_stderr_tee_captures_bounded_error_without_double_printing`

**Done when:**
- `cargo test --lib client::env::tests client::trace::tests client::daemon::tests client::wrap::tests client::cargo_cmd::tests` passes.
- `cargo clippy --all-targets -- -D warnings` passes.

**Commit:** `m10b: add client daemon build aggregation, shardc cargo sessions, and bounded stderr capture`

---

## Phase 10b.4 — End-to-End Build Telemetry Tests (`tests/m10b_build_telemetry_e2e.rs`)

**Goal:** Prove end-to-end with real `shardc cargo build` and bare `RUSTC_WRAPPER=shardc cargo build` against an HTTPS multi-tenant Coordinator + worker that builds, waterfalls, calibrated `estimated_local_ms`, secret-scrubbed `stderr` snippets, opt-out, tenant isolation, and suspension all work cleanly.

**Edit:**
- `tests/m10b_build_telemetry_e2e.rs` (new)

**Steps:**
1. Create `tests/m10b_build_telemetry_e2e.rs` gated with `#![cfg(all(target_os = "linux", target_env = "gnu"))]` (`require_sandboxed_workers: Some(false)`), sanitizing `SHARDC_TELEMETRY`, `SHARDC_BUILD_ID`, and `GITHUB_ACTIONS` alongside standard `SHARDC_*`/`CARGO_*` env vars in child commands!
2. Implement **4 concrete E2E tests:**
   - **`m10b_e2e_shardc_cargo_reports_cold_warm_and_compile_error_with_secret_redaction`:**
     - Run cold `shardc cargo build` (into `target_cold`) + warm `shardc cargo build` (into a clean `target_warm` via `CARGO_TARGET_DIR` so Cargo invokes `rustc` and hits Action Cache!) on a 2-crate workspace against HTTPS multi-tenant Coordinator + real worker → call `ListBuilds` & `GetBuild`: assert 2 passed builds persisted, warm build has `cache_hits > 0`, `estimated_local_ms > 0`, `aggregates.total_builds == 2`, and `query = Some("<crate_name>")` matches!
     - Introduce a compile error whose source comment/diagnostic includes a fake token `sc_live_deadbeef1234567890` and run `shardc cargo build` → assert build fails with non-zero exit (and stderr is NOT double-printed!), `ListBuilds(status = Failed)` returns the failed build, `GetBuild` has a `CompileError` span whose `stderr_snippet` contains the human-readable compiler error (NOT raw JSON `artifact` blobs!) AND `[REDACTED]` (NEVER `sc_live_deadbeef1234567890`!).
   - **`m10b_e2e_bare_rustc_wrapper_flushes_on_daemon_shutdown_and_respects_opt_out`:**
     - Run plain `cargo build` with `RUSTC_WRAPPER=shardc` (no `shardc cargo`) and `GITHUB_ACTIONS=true` into a fresh `CARGO_TARGET_DIR`, then gracefully shut down the daemon → verify `ListBuilds` persisted 1 build with `source == GithubActions`!
     - Run `SHARDC_TELEMETRY=0 shardc cargo build` into a fresh `CARGO_TARGET_DIR` (so `rustc` executes!) → verify build count does NOT increase!
   - **`m10b_e2e_tenant_isolation_admin_scoping_suspension_and_persistence`:**
     - Verify Tenant B calling `ListBuilds` / `GetBuild(acme_build_id)` cannot see Tenant A's build (`NotFound` / `PermissionDenied`), Admin calling `GetBuild(tenant_id = "beta", build_id = acme_build_id)` returns `NotFound` (IDOR-proof!), suspended Tenant A gets `PermissionDenied` on `ReportBuild` while Admin can still read Tenant A's builds, and `builds.db` persists across Coordinator restart with `0o600` permissions!
   - **`m10b_e2e_report_build_rate_limit_and_unavailable_coordinator_never_breaks_build`:**
     - Verify exceeding `BuildStore` per-tenant rate cap returns `Code::ResourceExhausted` cleanly, and verify an authenticated client (`has_auth_token() == true`) with `SHARDC_TELEMETRY=1` running `shardc cargo build` against a Coordinator where `ReportBuild` fails/is rate-limited/times out NEVER alters `shardc cargo build`'s exit code `0`!

**Tests:**
- All 4 tests in `tests/m10b_build_telemetry_e2e.rs`.

**Done when:**
- `cargo test --test m10b_build_telemetry_e2e` passes (4/4) on `precision-5770-vm`.
- `cargo test --lib` + M9–M10a E2E regression + `cargo clippy --all-targets -- -D warnings` pass.

**Commit:** `m10b: add E2E tests for build telemetry reporting, redaction, opt-out, and isolation`
