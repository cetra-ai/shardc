# Milestone 11b Plan: Pre-Warmer CLI (`generate-seed`, `seed`, `stats`, `daemon`) & M11 E2E Suite

## Summary

Milestone 11b builds the client/CLI pre-warmer tooling and end-to-end verification on top of Milestone 11a (`docs/PLAN_M11a.md`): (1) Option 3 leaf-crate catalog generator (`shardc prewarm generate-seed`) using a 2-pass streaming RFC-4180 CSV parser over crates.io's `db-dump.tar.gz`, batch seeder (`shardc prewarm seed`), and queue inspector (`shardc prewarm stats`); and (2) Option 2 demand-driven pre-warmer daemon (`shardc prewarm daemon`) plus the full M11 end-to-end test suite (`tests/m11_prewarm_and_cross_glibc_e2e.rs`).

## Prerequisites

- Milestone 11a (`docs/PLAN_M11a.md`) committed and passing all checks.
- All Rust compilation and tests execute on `big-server-vm`, NEVER locally on `ragnarok`.

## Read First

- `src/coordinator/prewarm.rs` (landed in M11a: `PrewarmSpec`, `PrewarmQueueStore`, validation rules)
- `src/coordinator/admin_cli.rs` (`L87-101`: `pub async fn connect_coordinator_channel`; `L112-129`: private `build_remote_client_config` as a reference pattern only — do not try to import it)
- `src/worker/toolchain.rs` (`L55-90`: `pub fn parse_rustc_vv`)
- `src/transport.rs` (`L295-335`: `auth_token_env` vs `auth_token_file` precedence)
- `src/client/cargo_cmd.rs` (`L540-640`: child `cargo` env handling)
- `src/cli.rs` (`L48-100`, `L338-410`), `src/main.rs` (`L50-80`, `L325-395`)
- `tests/m10b_build_telemetry_e2e.rs` (`L1`, `L46-89`: `#![cfg(...)]` gate & `SANITIZED_ENV_VARS`)

## What It Is, and What It Is Not

**What works when M11b is done:**
- `shardc prewarm generate-seed` streams a `crates.io` `db-dump.tar.gz` in 2 passes (handling multiline quoted CSV fields, tar alphabetical entry order, `crate_downloads.csv`, and binary-only crate exclusion) into a ranked heavy leaf-crate `seed.json`.
- `shardc prewarm seed` compiles `seed.json` into `PUBLIC_NAMESPACE` across `dev`, `release-unwind`, and `release-abort` using isolated synthetic workspaces (`--dry-run` supported, non-colliding per-crate batching, binary harness for `ReleaseAbort` so Cargo embeds bitcode matching real tenant `lto = "fat"` builds, strict env/path/process-group isolation, `TokenRole::Prewarmer` verification).
- `shardc prewarm stats` queries `PrewarmService::GetPrewarmStats` and outputs human-readable or `--json` stats.
- `shardc prewarm daemon` polls `PrewarmService::LeasePrewarmSpecs`, compiles official `crates.io` crates into `public` with exact toolchain/target/features/profile, classifies failures deterministically, and reports results.
- `tests/m11_prewarm_and_cross_glibc_e2e.rs` verifies all M11a + M11b capabilities end-to-end (including CLI subcommands & `WhoAmI` D1 role enforcement).

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| D1 | **Zero untrusted tenant promotion:** `seed` and `daemon` verify `WhoAmI` reports `TokenRole::Prewarmer` (or `Legacy` when `!multi_tenant`), never `Tenant`, `Worker`, or `Admin`, and dynamically scrub all overriding `SHARDC_*` / `CARGO_PROFILE_*` / `CARGO_TARGET_*_RUSTFLAGS` / `RUSTC` / `RUSTFLAGS` env vars before spawning child `shardc cargo build`. |
| D5 | **Zero new Cargo dependencies:** Uses existing `tar`, `flate2`, `serde`, `serde_json`, `toml`, `tonic`, `clap`, `tempfile`, `tokio`, `libc`, plus `HOSTNAME` env / `/etc/hostname`. |

## Versions

No new Cargo dependencies are added in M11b.

## Dependency Graph

```text
Phase 11.3 (generate-seed, seed, stats)
    │
    ▼
Phase 11.4 (prewarm daemon + M11 E2E suite)
```

---

## Phase 11.3: Leaf-Crate Catalog Generator, Batch Seeder & Queue Stats (`shardc prewarm generate-seed` / `seed` / `stats`)

**Goal:** Implement Option 3 — parse a `crates.io` `db-dump.tar.gz` into a ranked heavy leaf-crate `seed.json` manifest, batch-compile it into `public` across `dev`, `release-unwind`, and `release-abort` profiles using isolated synthetic workspaces, and expose `shardc prewarm stats`.

**Edit:**
- `src/prewarm.rs` (new)
- `src/lib.rs`
- `src/cli.rs`
- `src/main.rs`

**Contracts:**

```rust
// src/cli.rs
#[derive(Debug, Clone, clap::Subcommand)]
pub enum PrewarmCommand {
    GenerateSeed {
        #[arg(long)]
        dump: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value_t = 1000)]
        limit: usize,
        #[arg(long, default_value_t = 5)]
        max_deps: u32,
        #[arg(long, default_value_t = 1)]
        versions_per_crate: usize,
    },
    Seed {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long, default_value = "dev,release-unwind,release-abort")]
        profiles: String,
        #[arg(long)]
        toolchain: Option<String>,
        #[arg(long, default_value_t = 25)]
        batch_size: usize,
        #[arg(long)]
        coordinator: Option<String>,
        #[arg(long)]
        tls_ca_cert: Option<PathBuf>,
        #[arg(long)]
        auth_token_file: Option<PathBuf>,
        #[arg(long)]
        dry_run: bool,
    },
    Stats {
        #[arg(long)]
        coordinator: Option<String>,
        #[arg(long)]
        tls_ca_cert: Option<PathBuf>,
        #[arg(long)]
        auth_token_file: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}
// Added to `Command`: `Prewarm { #[command(subcommand)] action: PrewarmCommand }`
// Added to `KNOWN_SUBCOMMANDS`: `"prewarm"`.
```

```rust
// src/prewarm.rs
pub const SEED_MANIFEST_VERSION: u32 = 1;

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

pub fn validate_prewarmer_whoami(role: i32, multi_tenant: bool) -> anyhow::Result<()>;
pub fn validate_synthetic_dep(dep: &SyntheticDep) -> anyhow::Result<()>;
pub fn render_synthetic_cargo_toml(entries: &[SyntheticDep], profile: PrewarmProfile) -> anyhow::Result<String>;
pub fn partition_batches(entries: &[SyntheticDep], batch_size: usize) -> Vec<Vec<SyntheticDep>>;
pub fn generate_seed_from_dump(
    dump: &Path,
    out: &Path,
    limit: usize,
    max_deps: u32,
    versions_per_crate: usize,
) -> anyhow::Result<SeedManifest>;
pub async fn run_seed(
    client_cfg: &ClientConfig,
    manifest_path: &Path,
    profiles_csv: &str,
    toolchain: Option<&str>,
    batch_size: usize,
    dry_run: bool,
) -> anyhow::Result<()>;
pub async fn run_prewarm_stats(client_cfg: &ClientConfig, json: bool) -> anyhow::Result<()>;
```

**Steps:**
1. Create `src/prewarm.rs` and export `pub mod prewarm;` in `src/lib.rs`.
2. **Validation helpers (in `src/prewarm.rs`, self-contained without editing `src/coordinator/prewarm.rs`):**
   - `validate_prewarmer_whoami(role, multi_tenant)`: accepts `TokenRole::Prewarmer as i32`, or `TokenRole::Legacy as i32` ONLY when `!multi_tenant`; returns an actionable error mentioning the actual role for `Tenant`, `Worker`, `Admin`, or `Legacy` in multi-tenant mode.
   - `validate_crate_name(s)`: non-empty, `len <= 64`, all bytes ASCII `[A-Za-z0-9_-]`.
   - `validate_crate_version(s)`: non-empty, `len <= 64`, starts with `X.Y.Z` (3 numeric ASCII segments) with optional `([.-][0-9A-Za-z.-]+)?` suffix (matching M11a's `extract_prewarm_spec_from_request` allowlist; rejects quotes, backslashes, whitespace, `..`).
   - `validate_feature_name(s)`: non-empty, `len <= 64`, all bytes ASCII `[A-Za-z0-9_.-]`.
   - `validate_target_triple(s)`: strictly `"x86_64-unknown-linux-gnu"` or `"aarch64-unknown-linux-gnu"` (prevents `--target=--evil` flag injection; called live inside `run_shardc_cargo_build` whenever `target_triple.is_some()`).
   - `validate_synthetic_dep(dep)`: validates `dep.name`, `dep.version`, `dep.features.len() <= 32`, and every feature in `dep.features`.
3. **Streaming RFC-4180 CSV record reader & 2-pass `crates.io` `db-dump.tar.gz` parser (`generate_seed_from_dump`):**
   - Byte-level streaming RFC-4180 record reader (`CsvRecordReader<R: BufRead>`) handling multiline quoted fields (`\n`/`\r\n` inside quotes) and `""` escapes.
   - Filter tar entries with `entry.header().entry_type().is_file()`. Required CSVs: `crates.csv`, `versions.csv`, `dependencies.csv` (return clear error if any is missing); `crate_downloads.csv` is optional.
   - PostgreSQL boolean helper `parse_pg_bool(s: &str) -> Option<bool>`: `"t" | "true" | "1"` -> `Some(true)`, `"f" | "false" | "0"` -> `Some(false)`, empty/other -> `None`.
   - **Pass 1** (`*/data/crates.csv`, `*/data/crate_downloads.csv`, `*/data/versions.csv`):
     - `crates.csv`: required headers `id`, `name`; optional header `downloads` (fallback).
     - `crate_downloads.csv` (optional): required headers `crate_id`, `downloads` (authoritative crate-level downloads).
     - `versions.csv`: required headers `id`, `crate_id`, `num`, `yanked`; optional headers `downloads`, `links`, `has_lib`.
       - Excludes `parse_pg_bool(yanked) == Some(true)` and `parse_pg_bool(has_lib) == Some(false)` (missing/empty `has_lib` treated as library-capable).
       - Maps **all non-yanked versions** into `all_version_to_crate: HashMap<u64, u64>` (so `reverse_deps` counts every non-yanked dependent crate, including binary crates and older versions!).
       - Keeps only stable `X.Y.Z` versions (3 numeric `u64` segments, no `'-'`/`'+'`), retaining top `versions_per_crate.clamp(1, 3)` highest numeric `(major, minor, patch)` versions per `crate_id`; initializes `has_build_script = !links.is_empty()` and accumulates per-version `downloads` as final fallback.
   - **Pass 2** (`*/data/dependencies.csv`): required headers `version_id`, `crate_id`, `kind`.
     - Ignores `kind == "2"` (dev), keeps `"0"` (normal) and `"1"` (build).
     - On selected versions: increments `direct_deps`; sets `has_build_script = true` if `kind == "1"` or target crate name is in `["cc", "cmake", "pkg-config", "bindgen", "prost-build", "cxx-build"]`; sets `is_proc_macro = true` if target crate name is in `["proc-macro2", "syn", "quote"]`.
     - For `reverse_deps`: maps `version_id` via `all_version_to_crate` to depending `crate_id`, tracking unique depending `crate_id` per depended-on `crate_id` (capped at `10_000` per crate).
   - Filters `direct_deps <= max_deps` and `downloads > 0`; weight precedence: `if has_build_script { 4 } else if is_proc_macro { 3 } else { 1 }`; score = `u128::from(downloads.max(1)) * u128::from(1 + reverse_deps.min(10_000)) * u128::from(weight)`; sorts descending by `(score, Reverse(name), Reverse(version))`, takes `limit`, creates parent dirs for `out` if needed, writes pretty JSON (`SeedManifest`).
4. **Synthetic `Cargo.toml` & isolated child runner (`render_synthetic_cargo_toml` + `run_shardc_cargo_build`):**
   - `render_synthetic_cargo_toml(entries, profile)`:
     - Validates every entry via `validate_synthetic_dep` (rejecting quotes/newlines/injection).
     - Emits `[workspace]`, `[package]` (`name = "shardc-prewarm-harness"`, `version = "0.0.0"`, `edition = "2021"`), `[dependencies]` with renamed keys `dep_{idx} = { package = ..., version = "=<dep.version>", default-features = ..., features = [...] }` (MUST prepend `"="` via `format!("={}", dep.version)` so Cargo pins the exact version instead of a caret `^` requirement; serialize strings via `serde_json::to_string` / TOML escaping), and exact `[profile.release]` blocks:
       - `Dev`: no release overrides.
       - `ReleaseUnwind`: `[profile.release]\nopt-level = 3\npanic = "unwind"\ncodegen-units = 16\nlto = false\n`.
       - `ReleaseAbort`: `[profile.release]\nopt-level = 3\npanic = "abort"\ncodegen-units = 1\nlto = "fat"\n`.
   - `run_shardc_cargo_build(client_cfg, entries, profile, rustup_toolchain, target_triple, timeout) -> anyhow::Result<PrewarmBuildOutcome>`:
     - Creates isolated `<temp_dir>` containing `Cargo.toml` and empty `src/lib.rs`.
     - **CRITICAL (`ReleaseAbort` LTO planner fix):** For `PrewarmProfile::ReleaseAbort`, ALSO writes `src/main.rs` (`fn main() {}`) alongside `src/lib.rs` so Cargo's LTO planner sees a binary target (`can_lto() == true` -> `ObjectAndBitcode`) and does **NOT** pass `-C embed-bitcode=no` to dependencies — ensuring 100% ActionKey parity with real tenant `lto = "fat"` binary builds and M11a's `extract_prewarm_spec_from_request`!
     - **Path absolutization:** Resolves non-empty `client_cfg.tls_ca_cert` and `client_cfg.auth_token_file` (`!p.as_os_str().is_empty()`) to absolute paths against `std::env::current_dir()?` BEFORE writing `<temp_dir>/shardc-client.toml`.
     - **Auth precedence & atomic `0o600` creation:** Checks `client_cfg.auth_token_env` **FIRST** — if `Some(secret)`, writes `<temp_dir>/auth.token` using `OpenOptions::new().create_new(true).write(true).mode(0o600)` (under `#[cfg(unix)]`); falls back to absolutized `client_cfg.auth_token_file` ONLY when `auth_token_env` is `None`.
     - Writes `<temp_dir>/shardc-client.toml` atomically (`0o600` on Unix) via `toml::to_string` serializing a `[client]` table with `coordinator_url`, optional `tls_ca_cert`, `allow_insecure_http_token`, optional `auth_token_file`, and `upload_build_telemetry = false` (defense-in-depth alongside `SHARDC_TELEMETRY=0`).
     - Exact `cargo build` args: `["--config", <temp-toml>, "cargo", "build"]`, plus `"--release"` for `ReleaseUnwind | ReleaseAbort`, plus `["--target", triple]` when `let Some(triple) = target_triple` (validating `validate_target_triple(triple)?` first!).
     - Dynamic environment scrubbing on `tokio::process::Command::new(std::env::current_exe()?)` with **`.current_dir(temp_dir.path())`**:
       - Iterates `std::env::vars_os()`: removes every `SHARDC_*` key EXCEPT `SHARDC_DATA_DIR`, every `CARGO_PROFILE_*` key, and every `CARGO_TARGET_*_RUSTFLAGS` key.
       - Explicitly `.env_remove(...)` `CARGO_BUILD_TARGET`, `CARGO_BUILD_RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, `CARGO_BUILD_INCREMENTAL`, `CARGO_BUILD_TARGET_DIR`, `CARGO_BUILD_RUSTC`, `CARGO_BUILD_RUSTC_WRAPPER`, `CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER`, `RUSTFLAGS`, `RUSTC`, `RUSTC_BOOTSTRAP`, `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER`, `RUSTDOC`.
       - Preserves `CARGO_HOME`, `CARGO_NET_*`, `CARGO_HTTP_*`, `PATH`, `HOME`, `RUSTUP_HOME`.
       - Sets `CARGO_TARGET_DIR=<temp_dir>/target`, `CARGO_INCREMENTAL=0`, `SHARDC_TELEMETRY=0`, and `RUSTUP_TOOLCHAIN=<ver>` when `rustup_toolchain.is_some()`.
     - **Piped stdio & process-group timeout kill:** Sets `.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true)`. On `#[cfg(unix)]`, sets `unsafe { cmd.pre_exec(|| { if libc::setpgid(0, 0) == -1 { return Err(std::io::Error::last_os_error()); } Ok(()) }); }`. Spawns child, captures `let pid = child.id();`, awaits `tokio::time::timeout(timeout, child.wait_with_output())`: on `Err(_elapsed)` guards `if let Some(pid) = pid.and_then(|p| libc::pid_t::try_from(p).ok()).filter(|&p| p > 0) { unsafe { libc::kill(-pid, libc::SIGKILL); } }` (under `#[cfg(unix)]`) so grandchild `cargo`/`rustc` processes never orphan, returning `PrewarmBuildOutcome { exit_ok: false, timed_out: true, stderr: "timed out".into(), elapsed_ms }`.
5. **`run_seed` & `run_prewarm_stats`:**
   - `partition_batches(entries, batch_size)`: groups entries into batches of `batch_size.clamp(1, 100)` ensuring each crate `name` appears at most once per batch.
   - `run_seed`:
     - Parses `--profiles` (comma-separated, rejecting empty/whitespace-only list, validating each against `dev`, `release-unwind`, `release-abort`, deduplicating repeated names while preserving order). Rejects empty/whitespace-only `--toolchain ""` so `RUSTUP_TOOLCHAIN=""` is never set.
     - Loads & validates `SeedManifest` (`version == SEED_MANIFEST_VERSION`); converts each `SeedCrateEntry` to `SyntheticDep { name, version, default_features: true, features }` and validates all entries upfront.
     - On `--dry-run`: prints planned batch count, crate count, profiles, and (if `!batches.is_empty()`) sample rendered `Cargo.toml` for batch 1 without connecting or compiling, returning `Ok(())`.
     - Otherwise connects via `crate::coordinator::admin_cli::connect_coordinator_channel`, calls `IdentityServiceClient::who_am_i`, validates via `validate_prewarmer_whoami(resp.role, resp.multi_tenant)?`.
     - For each batch × profile: runs `run_shardc_cargo_build` (`timeout = 1800s`); if `!outcome.exit_ok` and `batch.len() > 1`, falls back to compiling each crate in that batch individually (`timeout = 600s`; skip fallback when `batch.len() == 1`). Partial crate compilation failures are counted in `failed_crates` and logged, returning `Ok(())` with structured summary (`seeded_batches`, `individual_fallbacks`, `succeeded_crates`, `failed_crates`, `elapsed_secs`).
   - `run_prewarm_stats`: calls `PrewarmServiceClient::get_prewarm_stats`, prints `--json` (`PrewarmStatsJson`) or 5-line human summary.
6. **Wire `Prewarm` into `src/cli.rs` (`Command`, `KNOWN_SUBCOMMANDS`) and `src/main.rs` (`is_wrapper` for `Stats | GenerateSeed`, clearing `auth_token_env = None` when `--auth-token-file` is passed).**

**Tests:**
- `prewarm::tests::generate_seed_from_synthetic_tar_gz_handles_multiline_csv_tar_order_downloads_and_excludes_yanked_and_bin_only`
- `prewarm::tests::parse_profiles_and_render_synthetic_cargo_toml_validates_and_rejects_injection` (asserts exact `version = "=<ver>"` pinning for every dependency)
- `prewarm::tests::partition_batches_separates_same_crate_name_across_batches`
- `prewarm::tests::render_temp_client_toml_absolutizes_paths_prefers_auth_token_env_and_disables_telemetry`
- `prewarm::tests::validate_prewarmer_whoami_allows_prewarmer_and_rejects_tenant_worker_admin`
- `cli::tests::cli_parses_prewarm_generate_seed_seed_and_stats`

**Done when:**
- On `big-server-vm`: `cargo test --lib` + `cargo clippy --all-targets -- -D warnings`.

**Commit:** `feat(m11b): add shardc prewarm generate-seed, seed, and stats commands`

---

## Phase 11.4: Demand-Driven Pre-Warmer Daemon (`shardc prewarm daemon`) & M11 E2E Suite

**Goal:** Implement Option 2 (`shardc prewarm daemon` polling `PrewarmService::LeasePrewarmSpecs`, compiling official `crates.io` crates into `public`, and reporting outcomes) and add full end-to-end integration tests covering all M11a + M11b features.

**Edit:**
- `src/prewarm.rs`
- `src/cli.rs`
- `src/main.rs`
- `tests/m11_prewarm_and_cross_glibc_e2e.rs` (new)

**Contracts:**

```rust
// Added variant to `PrewarmCommand` in `src/cli.rs`:
Daemon {
    #[arg(long)]
    coordinator: Option<String>,
    #[arg(long)]
    tls_ca_cert: Option<PathBuf>,
    #[arg(long)]
    auth_token_file: Option<PathBuf>,
    #[arg(long)]
    worker_id: Option<String>,               // default: "prewarmer-<hostname>" (fallback "prewarmer-local", <= 128 bytes)
    #[arg(long, default_value_t = 15)]
    poll_interval_secs: u64,                 // clamped >= 1
    #[arg(long, default_value_t = 4)]
    batch_size: u32,                         // clamped 1..=32
    #[arg(long, default_value_t = 600)]
    lease_secs: u64,                         // clamped 60..=3600
    #[arg(long = "rustc-release")]
    rustc_releases: Vec<String>,             // max 32; defaults to local `rustc -vV` release
    #[arg(long = "target-triple")]
    target_triples: Vec<String>,             // max 32; defaults to local `rustc -vV` host triple
    #[arg(long)]
    once: bool,
}

// src/prewarm.rs
pub fn classify_prewarm_build_outcome(
    exit_ok: bool,
    timed_out: bool,
    stderr: &str,
) -> PrewarmReportOutcomeProto;

#[allow(clippy::too_many_arguments)]
pub async fn run_prewarm_daemon(
    client_cfg: &ClientConfig,
    worker_id: Option<String>,
    poll_interval_secs: u64,
    batch_size: u32,
    lease_secs: u64,
    rustc_releases: Vec<String>,
    target_triples: Vec<String>,
    once: bool,
) -> anyhow::Result<()>;
```

**Steps:**
1. **`src/prewarm.rs` (`validate_rustc_release`, `classify_prewarm_build_outcome` & `run_prewarm_daemon`):**
   - `validate_rustc_release(s)`: exactly 3 `.`-separated non-empty ASCII decimal segments (`X.Y.Z`, each parsable as `u32`, `len <= 32`).
   - `classify_prewarm_build_outcome(exit_ok, timed_out, stderr)`:
     - If `exit_ok` -> `PrewarmOutcomeCompleted`.
     - Else if `timed_out` -> `PrewarmOutcomeRetryableError`.
     - Else lowercase `stderr`; if it contains any transient marker in `["could not resolve host", "failed to download", "spurious network error", "connection refused", "connection reset", "timed out", "http 5", "status 429", "status 50", "coordinator", "transport error", "unavailable"]` -> `PrewarmOutcomeRetryableError`; otherwise -> `PrewarmOutcomePermanentError`.
   - `run_prewarm_daemon`:
     - Normalizes `let lease_secs = if lease_secs == 0 { 600 } else { lease_secs }.clamp(60, 3600);`, `let batch_size = if batch_size == 0 { 4 } else { batch_size }.clamp(1, 32);`, and `let poll_interval_secs = poll_interval_secs.max(1);` upfront before entering the loop.
     - Validates `rustc_releases.len() <= 32`, `target_triples.len() <= 32`, and non-empty trimmed `worker_id` (if explicit `--worker-id` is empty or `> 128` bytes, return error; default resolves from `HOSTNAME` env / `/etc/hostname` trimmed & UTF-8-truncated to `<= 128` bytes with fallback `"prewarmer-local"`).
     - Detects `(local_rustc_release, local_host_triple)` by running `rustc -vV` (with `.env_remove("SHARDC_AUTH_TOKEN")`) and parsing via `crate::worker::toolchain::parse_rustc_vv`. Uses them as defaults when CLI filter lists are empty.
     - Connects via `connect_coordinator_channel`, calls `who_am_i`, validates via `validate_prewarmer_whoami(resp.role, resp.multi_tenant)?`.
     - Loop (single iteration if `once`):
       - Calls `lease_prewarm_specs`: on `Err(status)`, if `matches!(status.code(), Code::Unauthenticated | Code::PermissionDenied | Code::InvalidArgument)` OR `once`, return `Err`; otherwise log warning and sleep `poll_interval_secs` (interruptible via `ctrl_c`) and continue.
       - If `specs.is_empty()`: break cleanly if `once`, else sleep `poll_interval_secs` with `ctrl_c`.
       - For each leased `PrewarmSpecProto`:
         - Defensively validates `crate_name`, `crate_version`, `rustc_release`, `target_triple`, `profile_preset`, and `features` (if invalid, reports `PrewarmOutcomePermanentError` immediately).
         - Runs `run_shardc_cargo_build` with `SyntheticDep { name, version, default_features: false, features: spec.features }`, `rustup_toolchain = (spec.rustc_release != local_rustc_release).then_some(spec.rustc_release.as_str())`, `target_triple = (spec.target_triple != local_host_triple).then_some(spec.target_triple.as_str())`, and `timeout = Duration::from_secs(lease_secs.saturating_sub(30).max(30))`.
         - If `run_shardc_cargo_build` returns `Ok(outcome)`, classifies via `classify_prewarm_build_outcome` and scrubs `outcome.stderr`; if it returns `Err(err)` (local spawn/tempdir I/O error), reports `PrewarmOutcomeRetryableError` with scrubbed `err.to_string()` instead of aborting the loop and leaving the spec leased. Calls `report_prewarm_result` (scrubbing stderr via `crate::telemetry::scrub_secrets_and_paths(..., &[], 512)`). If `report_prewarm_result` returns a transient RPC error in non-`once` mode, log warning and continue (relying on lease expiry); fail on fatal auth error.
2. **Wire `PrewarmCommand::Daemon` into `src/cli.rs` and `src/main.rs` (clearing `auth_token_env = None` when `--auth-token-file` is passed).**
3. **Add unit tests `cli::tests::cli_parses_prewarm_daemon` and `prewarm::tests::classify_prewarm_build_outcome_distinguishes_transient_and_permanent_errors`.**
4. **Create `tests/m11_prewarm_and_cross_glibc_e2e.rs`** (starting with `#![cfg(all(target_os = "linux", target_env = "gnu"))]`):
   - **Test 1 (`m11_e2e_cross_glibc_proc_macro_public_hit_and_monotonic_guard`):**
     - Prewarmer stores a `WorkerNativeLibc` proc-macro with `linked_glibc = 2.35` in `public` (with real CAS outputs).
     - Tenant A (`max_worker_glibc = 2.43`) hits `public` cache; Tenant B (`max_worker_glibc = 2.31`) gets fail-closed cache miss (`2.35 > 2.31`).
     - Monotonic overwrite guard: test concurrent `2.43` + `2.35` execution (or direct `action_cache.put_in_preserving_lower_glibc` + concurrent `Execute` streams where `2.43` misses before `2.35` commits and completes after `2.35` commits) verifying `2.43` preserves `2.35`, while `2.31` misses AC normally (`2.35 > 2.31`) and replaces `2.35`.
   - **Test 2 (`m11_e2e_public_c_action_cache_prewarmer_and_tenant_hit`):**
     - Prewarmer uploads C object blob + calls `PutCObjectResult` -> stored in `PUBLIC_NAMESPACE`; fresh Tenant calls `GetCObjectResult` -> hits `public` cache.
   - **Test 3 (`m11_e2e_builds_512_span_priority_retention`):**
     - Reports 620-crate build via `BuildTelemetryService::ReportBuild` where span #618 is `CrateOutcomeCompileError` and span #619 is slow `CrateKindBin` (`350_000ms`); fetches via `GetBuild` verifying `spans.len() == 512`, both retained, sorted by `start_ms` asc, and `ListBuilds` finds crate #610.
   - **Test 4 (`m11_e2e_demand_queue_enqueue_lease_report_and_rbac`):**
     - Registers verified `public` `"src"` `TreeBundle` (`cas_visibility.record_blob(PUBLIC_NAMESPACE, ...)`), plus a private tenant `"src"` blob.
     - Tenant A misses on heavy verified `crates.io` lib (`cpu_ms >= prewarm_min_compile_ms`) -> poll `GetPrewarmStats` (up to 2s) -> `total_demand_events = 1, pending_count = 1`; **Tenant B** misses on the same crate (bypassing Tenant A's private AC without `no_cache = true`!) -> `total_demand_events = 2, pending_count = 1`.
     - Forged private `CratesIoHint`, workspace crate, and `build_script_build` are NOT enqueued.
     - Tenant calling `LeasePrewarmSpecs` / `GetPrewarmStats` receives `PERMISSION_DENIED`; Prewarmer leases (verifying `spec.demand_count == 2`), reports `Completed`, observes `completed_count = 1, pending_count = 0`.
   - **Test 5 (`m11_e2e_cli_prewarm_commands_and_whoami_role_gate`):**
     - Spawns `SHARDC_BIN` for:
       1. `shardc prewarm generate-seed` against a synthetic `.tar.gz` -> verifies valid `seed.json`.
       2. `shardc prewarm seed --dry-run` -> exits `0` without connecting.
       3. `shardc prewarm seed` / `shardc prewarm daemon --once` with a **Tenant** token -> fails fast with non-zero exit & role error (D1 gate).
       4. `shardc prewarm stats --json` and `shardc prewarm daemon --once` (empty queue) with a **Prewarmer** token -> exits `0` and parses valid `PrewarmStatsJson`.

**Done when:**
- On `big-server-vm`:
  - `cargo test --lib`
  - `cargo test --test m11_prewarm_and_cross_glibc_e2e --test m10b_build_telemetry_e2e --test m9a1_multitenant_auth_e2e`
  - `cargo clippy --all-targets -- -D warnings`
- Locally: `bash scripts/test_packaging.sh` (5/5).

**Commit:** `feat(m11b): add shardc prewarm daemon and M11 E2E test suite`
