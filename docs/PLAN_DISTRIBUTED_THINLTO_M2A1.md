# Plan: Distributed & Cloud-Cached ThinLTO — Milestone 2a-1

## Summary

Milestone 2a-1 builds the DTLTO wire protocol, cross-platform strict flag/manifest validator, configuration knobs, and sandboxed `linux-ns` `clang-<major>` Peer Worker execution backend on top of Milestone 1: new `WorkerSession` DTLTO brokering messages plus a standalone `DtltoService` transient upload RPC (avoiding churn across 68 `CasService` mock impls), `src/dtlto_validate.rs` (Windows-safe, defining `SUPPORTED_DTLTO_TARGETS` locally), dedicated 4 GiB DTLTO cgroup memory limits with `min_memory_bytes` OOM floor, single-bind-mount hardlink-staged `/__shardc__/dtlto` `bwrap` execution, and Peer Worker `ThinLtoBackendTask` dispatch, cancellation, and drain rejection.

## Prerequisites
- Milestone 1 complete on `dtlto-m1` (commit `3ad07f5`, or `main` after M1 merges).
- Local Cargo commands MUST use `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent`.

## Read First
- `docs/DESIGN_DISTRIBUTED_THINLTO.md` (§3.1, §3.2.E, §4 D2/D5, §6 Milestone 2a-1)
- `proto/shardc.proto` (lines 115–125, 254–260, 779–882)
- `src/lib.rs` (lines 1–45)
- `src/config.rs` (lines 48–68, 262–396, 1581–1590, 1653–1700)
- `src/coordinator/service.rs` (lines 9540–9800)
- `src/worker/cgroup.rs` (lines 21–185, 1100–1120, 1450–1500)
- `src/worker/bwrap.rs` (lines 445–1005, 1510–1670)
- `src/worker/clang.rs` (lines 20–115, 500–520)
- `src/worker/sandbox.rs` (lines 20–30)
- `src/worker/runner.rs` (lines 215–275, 2625–2650, 3210–3290, 3840–4880, 5605–5990, 6220–6240, 7955–8035)

## What It Is, and What It Is Not
- **What works when done:**
  - `proto/shardc.proto` defines all DTLTO `WorkerSession` messages (`WorkerToCoordinator` tags 17–22, `CoordinatorToWorker` tags 12–16) and standalone `service DtltoService` (`UploadTransientBlobs`).
  - `src/dtlto_validate.rs` enforces strict finite backend flag allowlisting, stage filename validation, digest validation, and batch/task bounds on all platforms (including Windows CI).
  - `src/config.rs` exposes DTLTO Coordinator & Worker config fields (`dtlto_transient_cas_max_bytes`, `dtlto_max_parked_leaders_per_worker`, `dtlto_job_memory_bytes`, `coordinator_dtlto_transient_cas_dir`).
  - Peer Workers download deduplicated `.bc`/`.thinlto.bc` inputs via singleflight `BatchDownloadBlobs`, hardlink them into one per-task staging dir inside `sandbox_mgr.work_dir` mounted with a single `--ro-bind <stage_dir> /__shardc__/dtlto`, execute version-matched `clang-<major>` under `bwrap` + seccomp + dedicated 4 GiB cgroup limits (honoring `min_memory_bytes` floor), validate ELF `ET_REL` output, return inline or CAS-uploaded `.o` results, report cgroup OOM kills cleanly, and reject tasks while draining.
- **What is out of scope:**
  - Coordinator ephemeral transient store, Link Leader zero-slot parking, priority resume, queued fair-share scheduler, `DtltoService` server implementation, and `WorkerSession` Coordinator DTLTO handlers (Milestone 2a-2).
  - Link Leader `.rlib` unpacking, `SlotControlMsg::ParkDtlto`/`ResumeDtlto`, and `rust-lld --thinlto-distributor` IPC wiring (Milestone 2b).
  - Cloud ThinLTO Object Cache (Milestone 3), transparent `-C lto=thin` translation (Milestone 4), KVM microVM DTLTO parity (Milestone 5).

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| D2 | Versioned `clang-<major>` (`major >= 22`) peer backend matched strictly by `(llvm_major, target_triple)`, validated against an empirically verified finite flag allowlist (including `-fpic` and LLVM 23 `-floop-interchange`). |
| D5 | Single per-task hardlink-dir `--ro-bind <stage_dir> /__shardc__/dtlto` mount on Peer Workers (in `sandbox_mgr.work_dir` to avoid `EXDEV`) + dedicated 4 GiB default cgroup budget with `min_memory_bytes` OOM retry escalation. |

## Versions
- No new external crate dependencies in `Cargo.toml`.

## Phase Dependency Graph

```
Phase 1: Proto (DtltoService + WorkerSession DTLTO msgs), src/dtlto_validate.rs, src/config.rs,
         exhaustive match arms across service.rs, runner.rs, and 13 E2E test files
   │
   ▼
Phase 2: Peer Worker Sandboxed clang-<major> Backend, Cgroup Limits & Runner Dispatch
         - src/worker/cgroup.rs
         - src/worker/bwrap.rs
         - src/worker/runner.rs
   │
   ▼
Phase 3: Milestone 2a-1 Peer Backend E2E Tests
         - tests/m2a1_dtlto_peer_backend_e2e.rs
```

*(Note: Once Phase 1 is committed, Milestone 2a-2 can also be reviewed/implemented cleanly on top of M2a-1.)*

---

## Phase 1: Proto (`DtltoService` + `WorkerSession` DTLTO Messages), Shared `dtlto_validate`, & Config

**Goal:** Define all DTLTO protobuf messages and `DtltoService`, implement the cross-platform strict DTLTO flag/manifest validator in `src/dtlto_validate.rs`, add Coordinator/Worker DTLTO config fields, and add compile-clean stub arms across all exhaustive `CoordinatorToWorker` / `WorkerToCoordinator` matches.

**Edit:**
- `proto/shardc.proto`
- `src/dtlto_validate.rs` (new file)
- `src/lib.rs`
- `src/config.rs`
- `src/coordinator/service.rs` (ONLY placeholder match arms in `WorkerSession` for the 6 new `worker_to_coordinator::Msg` variants)
- `src/worker/runner.rs` (ONLY placeholder match arms for the 5 new `coordinator_to_worker::Msg` variants if exhaustive)
- The 13 E2E test files with exhaustive `coordinator_to_worker::Msg` matches (adding match arms ignoring the 5 new variants):
  - `tests/m12_cranelift_backend_e2e.rs`
  - `tests/m2b_daemon_cargo_e2e.rs`
  - `tests/m3_cluster_e2e.rs`
  - `tests/m4a2_sched_opt_e2e.rs`
  - `tests/m4a_perf_pipelining_e2e.rs`
  - `tests/m4b_cross_compile_e2e.rs`
  - `tests/m5a2_remote_rlib_sharding_e2e.rs`
  - `tests/m5b_client_assembler_e2e.rs`
  - `tests/m6a1_tree_bundles_e2e.rs`
  - `tests/m7b_speed_ranking_and_timings_e2e.rs`
  - `tests/m7e1_bitcode_sharding_e2e.rs`
  - `tests/m7e2_thin_target_bin_bitcode_sharding_e2e.rs`
  - `tests/m8b_binary_action_cache_e2e.rs`

**Contracts:**

In `proto/shardc.proto`:
```protobuf
message ThinLtoImportInput {
  string name = 1;    // canonical filename inside /__shardc__/dtlto/ (e.g. "<blake3>.bc")
  string digest = 2;  // 64-hex BLAKE3 digest
}

message ThinLtoJobSpec {
  uint32 job_index = 1;
  string primary_bc_name = 2;
  string primary_bc_digest = 3;
  string index_bc_name = 4;
  string index_bc_digest = 5;
  repeated ThinLtoImportInput imports = 6;
}

message ThinLtoBatchSubmit {
  string batch_id = 1;
  string parent_job_id = 2;
  uint32 llvm_major = 3;
  string target_triple = 4;
  // Validated backend flags only (NO compiler binary, NO -c, NO input/index/output paths).
  repeated string common_backend_args = 5;
  repeated ThinLtoJobSpec jobs = 6;
}

message ThinLtoRequestBlobs {
  string batch_id = 1;
  string parent_job_id = 2;
  // Deduplicated digests the Link Leader must upload to DtltoService/UploadTransientBlobs.
  // Empty when all miss inputs are already present & pinned (or all jobs hit cache in M3).
  repeated string missing_digests = 3;
  // Non-empty iff Coordinator rejected the batch (fail-closed -> leader whole-link fallback).
  string rejected_reason = 4;
}

message ThinLtoBatchInputsReady {
  string batch_id = 1;
  string parent_job_id = 2;
}

message ThinLtoBatchCancel {
  string batch_id = 1;
  string parent_job_id = 2;
  string reason = 3;
}

message ThinLtoBackendTask {
  string task_id = 1;
  string batch_id = 2;
  string parent_job_id = 3;
  uint32 job_index = 4;
  uint32 llvm_major = 5;
  string target_triple = 6;
  repeated string common_backend_args = 7;
  string primary_bc_name = 8;
  string primary_bc_digest = 9;
  string index_bc_name = 10;
  string index_bc_digest = 11;
  repeated ThinLtoImportInput imports = 12;
  string tenant_id = 13;
  uint64 min_memory_bytes = 14;
}

message ThinLtoBackendDone {
  string task_id = 1;
  string batch_id = 2;
  string parent_job_id = 3;
  uint32 job_index = 4;
  bool ok = 5;
  string obj_digest = 6;
  uint64 obj_raw_size = 7;
  bytes obj_zstd_inline = 8;
  string error = 9;
  uint64 duration_ms = 10;
  bool oom_killed = 11;
  uint64 oom_limit_bytes = 12;
}

message ThinLtoJobResult {
  string batch_id = 1;
  string parent_job_id = 2;
  uint32 job_index = 3;
  bool compile_locally = 4;
  string obj_digest = 5;
  uint64 obj_raw_size = 6;
  bytes obj_zstd_inline = 7;
  string error = 8;
  bool from_cache = 9;
}

message DtltoLeaderParkRequest {
  string job_id = 1;
}

message DtltoLeaderParkAck {
  string job_id = 1;
  bool parked = 2;
  string reason = 3;
}

message DtltoLeaderResumeRequest {
  string job_id = 1;
  uint32 desired_extra_slots = 2;
}

message DtltoLeaderResumeGrant {
  string job_id = 1;
  // Total slots now held by this job (1 base + 0..=desired_extra_slots). 0 iff rejected/cancelled.
  uint32 granted_slots = 2;
}

message DtltoTransientChunk {
  string batch_id = 1;
  string digest = 2;
  uint64 total_size = 3;
  uint64 offset = 4;
  bytes zstd_data = 5;
  uint64 raw_len = 6;
}

message DtltoTransientUploadResponse {
  uint32 blobs_uploaded = 1;
  uint64 bytes_uploaded = 2;
}

service DtltoService {
  rpc UploadTransientBlobs(stream DtltoTransientChunk) returns (DtltoTransientUploadResponse);
}
```
Add to `WorkerToCoordinator.msg` (using `thin_lto_*` snake_case so `prost` generates `Msg::ThinLto*` matching the message names):
- `ThinLtoBatchSubmit thin_lto_batch_submit = 17;`
- `ThinLtoBatchInputsReady thin_lto_batch_inputs_ready = 18;`
- `ThinLtoBatchCancel thin_lto_batch_cancel = 19;`
- `ThinLtoBackendDone thin_lto_backend_done = 20;`
- `DtltoLeaderParkRequest dtlto_leader_park = 21;`
- `DtltoLeaderResumeRequest dtlto_leader_resume = 22;`

Add to `CoordinatorToWorker.msg` (using `thin_lto_*` snake_case so `prost` generates `Msg::ThinLto*` matching the message names):
- `ThinLtoRequestBlobs thin_lto_request_blobs = 12;`
- `ThinLtoBackendTask thin_lto_backend_task = 13;`
- `ThinLtoJobResult thin_lto_job_result = 14;`
- `DtltoLeaderParkAck dtlto_leader_park_ack = 15;`
- `DtltoLeaderResumeGrant dtlto_leader_resume_grant = 16;`

In `src/dtlto_validate.rs`:
```rust
pub const DTLTO_CANONICAL_DIR: &str = "/__shardc__/dtlto";
pub const SUPPORTED_DTLTO_TARGETS: &[&str] =
    &["x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"];
pub const MAX_DTLTO_JOBS_PER_LINK: usize = 8_192;
pub const MAX_DTLTO_IMPORTS_PER_JOB: usize = 2_048;
pub const MAX_DTLTO_UNIQUE_INPUTS_PER_BATCH: usize = 16_384;
pub const MAX_DTLTO_BACKEND_ARGS: usize = 64;
pub const MAX_DTLTO_INPUT_NAME_BYTES: usize = 256;
pub const MAX_DTLTO_ID_BYTES: usize = 128;
pub const MAX_DTLTO_SINGLE_INPUT_BYTES: u64 = 512 * 1024 * 1024;
pub const DTLTO_TASK_TIMEOUT_SECS: u64 = 300;
pub const DTLTO_MAX_PEER_ATTEMPTS: u32 = 3; // attempt 1 (4 GiB) -> OOM retry 2 (8 GiB) -> OOM retry 3 (16 GiB)

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedDtltoBatch {
    pub common_backend_args: Vec<String>,
    pub unique_digests: Vec<String>,
}

pub fn is_valid_blake3_hex(digest: &str) -> bool
pub fn validate_dtlto_id(label: &str, id: &str) -> Result<(), String>
pub fn validate_dtlto_stage_filename(name: &str) -> Result<(), String>
pub fn validate_dtlto_common_backend_args(args: &[String], expected_target: &str) -> Result<Vec<String>, String>
pub fn validate_dtlto_batch_submit(submit: &crate::proto::ThinLtoBatchSubmit) -> Result<ValidatedDtltoBatch, String>
pub fn validate_dtlto_backend_task(task: &crate::proto::ThinLtoBackendTask) -> Result<Vec<String>, String>
```
Exact validation rules in `src/dtlto_validate.rs`:
1. Do NOT import from `#[cfg(unix)] crate::worker::*`; define `SUPPORTED_DTLTO_TARGETS` directly in `src/dtlto_validate.rs` so `pub mod dtlto_validate;` compiles cleanly on Windows (`x86_64-pc-windows-msvc`).
2. `validate_dtlto_id(label, id)`: non-empty, `<= MAX_DTLTO_ID_BYTES`, ASCII `[A-Za-z0-9._:-]` only.
3. `is_valid_blake3_hex(digest)`: `digest.len() == 64 && digest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))`.
4. `validate_dtlto_stage_filename(name)`: non-empty, `<= MAX_DTLTO_INPUT_NAME_BYTES`, not `"."` or `".."`, every byte in ASCII `[A-Za-z0-9._-]` (rejects `/`, `\`, NUL, ASCII control, whitespace).
5. `validate_dtlto_common_backend_args(args, expected_target)`:
   - Reject if `!SUPPORTED_DTLTO_TARGETS.contains(&expected_target)` (defense in depth even when `args` is empty!).
   - Reject if `args.len() > MAX_DTLTO_BACKEND_ARGS`.
   - Reject any token containing ASCII control chars, whitespace, or starting with `'@'` (`@rsp`).
   - Allowed single tokens (exact match):
     - `"-O0" | "-O1" | "-O2" | "-O3" | "-Os" | "-Oz"`
     - `"-fpic" | "-fPIC" | "-fpie" | "-fPIE"`
     - `"-ffunction-sections" | "-fdata-sections" | "-faddrsig" | "-floop-interchange" | "-fmerge-all-constants" | "-fdirect-access-external-data" | "-Wno-unused-command-line-argument"`
     - Finite non-sidecar debug flags ONLY: `"-g" | "-g0" | "-g1" | "-g2" | "-gline-tables-only" | "-gdwarf-4" | "-gdwarf-5"` (rejects `-gsplit-dwarf*`, `-grecord-command-line`, etc.)
   - Allowed prefix tokens (strict charset validation):
     - `"--target=<triple>"` where `<triple> == expected_target`
     - `"-mcpu=<val>"` and `"-march=<val>"` where `<val>` is non-empty, `<= 64` bytes, ASCII `[A-Za-z0-9._-]` (no leading `'-'` and no `".."`)
     - `"-mattr=<val>"` where `<val>` is non-empty, `<= 512` bytes, comma-separated non-empty items starting with `'+'` or `'-'` followed by `[A-Za-z0-9._-]+`
     - `"-mcmodel=<val>"` where `<val>` is `"tiny" | "small" | "kernel" | "medium" | "large"`
   - Allowed two-token pair:
     - `("-mllvm", "-no-pgo-warn-mismatch")` ONLY (any other `-mllvm` argument or dangling `-mllvm` at EOF rejected!)
   - Any other token (`-c`, `-x`, `-o`, `-fthinlto-index=*`, `-Xclang`, `-fplugin*`, `-B*`, `-fprofile-*`, etc.) is unconditionally rejected!
6. Per-job filename collision check (shared by `validate_dtlto_batch_submit` and `validate_dtlto_backend_task`):
   - Validate `primary_bc_name`, `index_bc_name`, `primary_bc_digest`, `index_bc_digest`.
   - Always reject `primary_bc_name == index_bc_name`.
   - Build a `HashMap<&str, &str>` (`filename -> digest`) seeded with `(primary_bc_name, primary_bc_digest)` and `(index_bc_name, index_bc_digest)`.
   - Reject if `imports.len() > MAX_DTLTO_IMPORTS_PER_JOB`.
   - For each import: validate `name` and `digest`; if `name` is already in map with a **different** digest, reject; if `name` is already in map with the **same** digest (idempotent duplicate), allow.
7. `validate_dtlto_batch_submit(submit)`:
   - Validate `batch_id`, `parent_job_id`, `llvm_major` in `22..=1000`, `target_triple` in `SUPPORTED_DTLTO_TARGETS`, `jobs` non-empty and `<= MAX_DTLTO_JOBS_PER_LINK`.
   - Validate `common_backend_args = validate_dtlto_common_backend_args(&submit.common_backend_args, &submit.target_triple)?`.
   - For `(idx, job)` in `submit.jobs.iter().enumerate()`: require `job.job_index == idx as u32`, run per-job check, collect unique digests into a `BTreeSet<String>`; reject if `unique_digests.len() > MAX_DTLTO_UNIQUE_INPUTS_PER_BATCH`.
   - Return `Ok(ValidatedDtltoBatch { common_backend_args, unique_digests: set.into_iter().collect() })`.
8. `validate_dtlto_backend_task(task)`:
   - Validate `task_id`, `batch_id`, `parent_job_id`, `llvm_major` in `22..=1000`, `target_triple` in `SUPPORTED_DTLTO_TARGETS`, `common_backend_args`, and per-job filename/digest check; return `Ok(common_backend_args)`.

In `src/config.rs`:
- `pub const DEFAULT_DTLTO_JOB_MEMORY_BYTES: u64 = 4 * 1024 * 1024 * 1024;` (4 GiB)
- `pub const DEFAULT_COORDINATOR_DTLTO_TRANSIENT_CAS_MAX_BYTES: u64 = 8 * 1024 * 1024 * 1024;` (8 GiB)
- `pub const DEFAULT_COORDINATOR_DTLTO_MAX_PARKED_LEADERS_PER_WORKER: usize = 4;`
- Add to `CoordinatorConfig` (with `Default` + env parsing):
  - `pub dtlto_transient_cas_max_bytes: u64` (`SHARDC_COORDINATOR_DTLTO_TRANSIENT_CAS_MAX_BYTES`)
  - `pub dtlto_max_parked_leaders_per_worker: usize` (`SHARDC_COORDINATOR_DTLTO_MAX_PARKED_LEADERS_PER_WORKER`)
- Add to `WorkerConfig` (with `Default` + env parsing + `Config::load` validation mirroring `bitcode_job_memory_bytes` at `src/config.rs:1581–1587`: `0` or `>= MIN_JOB_MEMORY_BYTES`):
  - `pub dtlto_job_memory_bytes: u64` (`SHARDC_WORKER_DTLTO_JOB_MEMORY_BYTES`)
- Add `Config::coordinator_dtlto_transient_cas_dir(&self) -> PathBuf` returning `self.resolved_data_dir().join("coordinator").join("dtlto-transient")`.

**Steps:**
1. Update `proto/shardc.proto` with all DTLTO messages, `WorkerToCoordinator` tags 17–22, `CoordinatorToWorker` tags 12–16, and `service DtltoService`.
2. Create `src/dtlto_validate.rs` and export `pub mod dtlto_validate;` in `src/lib.rs`.
3. Add Coordinator & Worker DTLTO config fields, defaults, env var parsers, `Config::load` validation, and `coordinator_dtlto_transient_cas_dir()` in `src/config.rs`.
4. Add compile-clean placeholder match arms for the new `WorkerSession` enum variants in `src/coordinator/service.rs`, `src/worker/runner.rs` (if non-wildcard), and all 13 exhaustive E2E test files listed above.
5. Add unit tests in `src/dtlto_validate.rs` and `src/config.rs`.

**Tests:**
- `dtlto_validate::tests::allowlist_accepts_llvm_22_and_23_common_args_and_rejects_unsafe`: verifies exact LLVM 22/23 `rust-lld` flags pass (`--target=...`, `-O0..3`, `-Os`, `-Oz`, `-fpic`, `-ffunction-sections`, `-fdata-sections`, `-faddrsig`, `-floop-interchange`, `-Wno-unused-command-line-argument`, `("-mllvm", "-no-pgo-warn-mismatch")`, `-gline-tables-only`, `-mcpu=znver4`, `-mattr=+sse4.2,-avx512f`, `-mcmodel=small`); rejects `-gsplit-dwarf`, `-grecord-command-line`, `@rsp`, `-Xclang`, `-fplugin=x.so`, `-B/usr/bin`, `-mllvm -debug`, `-o out.o`, `-fthinlto-index=x`, `-c`, target mismatch, and `> MAX_DTLTO_BACKEND_ARGS`.
- `dtlto_validate::tests::validate_stage_filename_and_batch_submit_bounds`: verifies path traversal (`../a`, `a/b`, `.`, `..`, NUL, `> 256` bytes), `primary_bc_name == index_bc_name`, duplicate import filename with conflicting digest vs idempotent same digest, non-contiguous `job_index`, invalid `llvm_major < 22`, unsupported target, empty jobs, invalid hex digest, and `ValidatedDtltoBatch.unique_digests` deduplication.
- `config::tests::dtlto_config_defaults_validation_and_env_overrides`: verifies defaults (`4 GiB`, `8 GiB`, `4`), env var overrides, `coordinator_dtlto_transient_cas_dir()`, and `Config::load` rejecting `0 < dtlto_job_memory_bytes < MIN_JOB_MEMORY_BYTES`.

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --all-targets` passes.
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib -- dtlto_validate::tests config::tests::dtlto_config` passes.

**Commit:** `feat(proto): add DTLTO brokering protocol, DtltoService, validator, and config`

---

## Phase 2: Peer Worker Sandboxed `clang-<major>` Backend, Cgroup Limits & Runner Dispatch

**Goal:** Implement dedicated DTLTO cgroup memory limits with `min_memory_bytes` OOM floor, `bwrap` single-bind-mount hardlink-staged sandboxed `clang-<major>` execution (`linux-ns`), and Worker `runner.rs` handling of `ThinLtoBackendTask` (singleflight CAS fetch into `sandbox_mgr.work_dir`, OOM reporting, cancellation, and both drain rejection paths). *(Link Leader worker-side parking/resume `SlotControlMsg` wiring belongs to Milestone 2b where `executor.rs` calls it.)*

**Edit:**
- `src/worker/cgroup.rs`
- `src/worker/bwrap.rs`
- `src/worker/runner.rs`

**Contracts:**

In `src/worker/cgroup.rs`:
- Add `pub dtlto_job_memory_bytes: u64` to `CgroupResourcePolicy` (populated from `worker_cfg.dtlto_job_memory_bytes` in `from_worker_config`; included in `has_per_job_memory_limits`; `Default` uses `crate::config::DEFAULT_DTLTO_JOB_MEMORY_BYTES`; in direct cgroup probe `test_mem` at `cgroup.rs:871–886`, also check `policy.compute_dtlto_limits(jobs_memory_max_bytes, 0).memory_max_bytes` alongside `r` and `b`).
- Add `pub fn compute_dtlto_limits(&self, jobs_memory_max_bytes: Option<u64>, min_memory_bytes: u64) -> CgroupJobLimits`:
  - If `self.dtlto_job_memory_bytes == 0`, return `memory_max_bytes = 0` (matching `compute_bitcode_limits` so disabled memory controller never fails `ENOENT`).
  - Otherwise compute `base = self.dtlto_job_memory_bytes.max(min_memory_bytes)`; if `self.max_job_memory_bytes > 0`, clamp to `<= self.max_job_memory_bytes`; align down against `jobs_memory_max_bytes`; `pids_max = self.bitcode_job_pids`.
- Add `pub fn wrap_bwrap_dtlto_command(&self, bwrap_bin: &Path, bwrap_args: &[std::ffi::OsString], min_memory_bytes: u64) -> anyhow::Result<(tokio::process::Command, Option<JobCgroupGuard>)>`. In `Self::Disabled`, include `#[cfg(not(target_os = "linux"))] let _ = min_memory_bytes;` (mirroring `wrap_bwrap_command_with_memory_floor` at `cgroup.rs:1400–1401`) so macOS CI compiles cleanly under `RUSTFLAGS="-D warnings"`.

In `src/worker/bwrap.rs`:
```rust
#[derive(Debug)]
pub struct BwrapDtltoOutput {
    pub obj_bytes: Vec<u8>,
    pub duration_ms: u64,
}

#[derive(Debug)]
pub enum BwrapDtltoError {
    OomKilled { limit_bytes: u64, stderr: String },
    Cancelled,
    Failed(anyhow::Error),
}

#[allow(clippy::too_many_arguments)]
pub async fn run_bwrap_dtlto_compile_with_cgroup(
    bwrap_bin: &Path,
    max_job_fsize_bytes: u64,
    clang_bin: &Path,
    stage_dir: &Path,
    primary_bc_name: &str,
    index_bc_name: &str,
    target_triple: &str,
    validated_common_args: &[String],
    min_memory_bytes: u64,
    timeout: Duration,
    cgroup_cpu: &CgroupCpuController,
    seccomp_mode: crate::worker::seccomp::SeccompMode,
    cancel_rx: tokio::sync::oneshot::Receiver<()>,
) -> Result<BwrapDtltoOutput, BwrapDtltoError>
```
*(Include matching `#[cfg(not(target_os = "linux"))]` stub returning `Err(BwrapDtltoError::Failed(anyhow::anyhow!("linux-ns bwrap DTLTO compile requires Linux")))`.)*

Exact `bwrap` sandbox construction in `run_bwrap_dtlto_compile_with_cgroup`:
1. Re-validate `primary_bc_name`, `index_bc_name` (and reject `primary_bc_name == index_bc_name`), and `validated_common_args` (which also verifies `target_triple` in `SUPPORTED_DTLTO_TARGETS`) via `crate::dtlto_validate::*`.
2. Check pre-spawn `cancel_rx.try_recv()` (mirroring `bwrap.rs:962–966`: `Ok(())` returns `Err(BwrapDtltoError::Cancelled)` immediately; `Err(TryRecvError::Closed)` maps to `None` so dropped `cancel_tx` never spuriously cancels; `Err(TryRecvError::Empty)` keeps `Some(cancel_rx)`).
3. Canonicalize `stage_dir` (checking `is_dir()`) and resolve `clang_bin` → `resolved_clang` + `canon_clang` (mirroring `bwrap.rs:840–870`) inside `spawn_blocking`.
4. Create fresh temp `out_dir` (mode `0700`) wrapped in existing `WritableTempDirGuard` (`bwrap.rs:405`).
5. Build `Vec<OsString>` `bwrap` args: `--unshare-all --cap-drop ALL --hostname shardc --die-with-parent --new-session --clearenv`, `append_base_system_ro_mounts`, `push_tmpfs_tmp_mount`, `--proc /proc --dev /dev`, `mount_clang_dir_and_libs` (for both `resolved_clang.parent()` and `canon_clang.parent()`), `--dir /__shardc__`, **single** `--ro-bind <canon_stage_dir> /__shardc__/dtlto`, `--bind <out_dir> /__shardc__/emit --chdir /__shardc__/emit --setenv TMPDIR /tmp --setenv PATH /usr/bin:/bin`, `prepare_seccomp_arg`, followed by `OsString::from("--")`.
6. Build structured `clang` argv after `--`: `[resolved_clang, validated_common_args..., (if validated_common_args has no "--target=" { format!("--target={target_triple}") }), "-c", "-x", "ir", format!("/__shardc__/dtlto/{primary_bc_name}"), format!("-fthinlto-index=/__shardc__/dtlto/{index_bc_name}"), "-o", "/__shardc__/emit/output.o"]`.
7. Wrap via `cgroup_cpu.wrap_bwrap_dtlto_command(bwrap_bin, &args, min_memory_bytes)`, configure `cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped())`, attach `apply_rlimit_fsize` + `attach_seccomp_pre_exec`, run with bounded stderr capture, existing `recv_cancel` helper, and `timeout` kill-and-reap.
8. On non-zero exit: check `cg_guard.as_ref().and_then(|g| g.oom_kill_limit_bytes(status))` -> if `Some(limit_bytes)`, format non-empty fallback message mirroring `bwrap.rs:766–776` (`if limit_bytes > 0 { format!("DTLTO clang exceeded worker memory limit ({} MiB)", limit_bytes.div_ceil(1024 * 1024)) } else { "DTLTO clang killed by cgroup OOM".to_string() }`, appending trimmed `stderr` if non-empty) and return `Err(BwrapDtltoError::OomKilled { limit_bytes, stderr })`; else return `Err(BwrapDtltoError::Failed(...))`.
9. On exit 0: open via `safe_fs::open_confined_regular_file(&out_dir, Path::new("output.o"))`, read bounded by `MAX_BITCODE_OBJECT_BYTES`, validate via `crate::worker::clang::is_valid_object_for_target(&obj_bytes, target_triple)`, and return `Ok(BwrapDtltoOutput { obj_bytes, duration_ms })`.

In `src/worker/runner.rs`:
- Preserve `discovered_dtlto_clangs: Arc<Vec<DiscoveredDtltoClang>>` before the reconnect loop (passing `.iter().map(|d| d.info.clone()).collect()` into `WorkerRegister`).
- Add thin helper `pull_digests_into_cas_singleflight` that builds synthetic `InputFile { kind: InputKind::Regular as i32, is_executable: false, digest, .. }` entries and delegates directly to existing `pull_missing_inputs_with_pool_opts(cas_pool, &sandbox_mgr.cas, &sandbox_mgr.tree_cache, &manifest, &[], false)` (`runner.rs:8059`, reusing singleflight / 64-digest batching / `BatchDownloadBlobs` + `DownloadBlob` fallback with zero code duplication!).
- Handle `coordinator_to_worker::Msg::ThinLtoBackendTask(task)` in main session loop (spawning `run_dtlto_backend_task` with 1 semaphore permit, `ActiveJobGuard`, `CancelKeyGuard` keyed by `task.task_id`, timeout `job_timeout.min(Duration::from_secs(DTLTO_TASK_TIMEOUT_SECS))`) AND reject `ThinLtoBackendTask` with `ThinLtoBackendDone { ok: false, error: "worker draining", .. }` in **BOTH** drain rejection sites (main loop `runner.rs:4586` and background-upload drain loop `runner.rs:4866`):
  1. Validate task via `crate::dtlto_validate::validate_dtlto_backend_task(&task)`, call `validate_assigned_tenant_id(&sandbox_mode, &task.tenant_id)` in the main session loop using the `&str` `sandbox_mode` (mirroring `BitcodeCguTask` at `runner.rs:4597`), and require `WorkerSandboxMode::LinuxNs { .. }` on `resolved_sandbox_mode`.
  2. Resolve matching `clang_bin` from `discovered_dtlto_clangs` where `d.info.llvm_major == task.llvm_major && d.info.supported_targets.iter().any(|t| t == &task.target_triple)`.
  3. Pull all unique digests (`primary_bc_digest`, `index_bc_digest`, `imports[*].digest`) into `sandbox_mgr.cas` via `pull_digests_into_cas_singleflight` (holding `Vec<PinGuard>` for task lifetime, `tokio::select!`-ing against `recv_cancel(&mut cancel_rx)`!).
  4. Inside `tokio::task::spawn_blocking` selected against `recv_cancel(&mut cancel_rx)`, create temp `stage_dir` on the same filesystem via `tempfile::Builder::new().prefix("dtlto-stage-").tempdir_in(&sandbox_mgr.work_dir)` and hardlink each unique `(name, digest)` from worker CAS path into `stage_dir/<name>` (skipping already-linked identical `(name, digest)`, falling back to `std::fs::copy` only on `EXDEV`).
  5. Run `run_bwrap_dtlto_compile_with_cgroup(...)` with a child `(exec_cancel_tx, exec_cancel_rx)` and `tokio::select! { biased; _ = recv_cancel(&mut cancel_rx) => { let _ = exec_cancel_tx.send(()); let _ = compile_fut.await; return; }, res = &mut compile_fut => res }` (mirroring `run_assigned_c_job` at `runner.rs:6248–6256` so `cancel_rx` works across all phases and `bwrap` is always killed and reaped cleanly!).
  6. On success: inline via `compress_bitcode_inline(&obj_bytes)` if within `BITCODE_INLINE_MAX_RAW_BYTES` / `BITCODE_INLINE_MAX_COMPRESSED_BYTES`, else upload via `GrpcOutputUploader::upload_blob` (selecting against `recv_cancel(&mut cancel_rx)`). Guard the final send with `if matches!(cancel_rx.try_recv(), Ok(())) { return; }` (mirroring `runner.rs:5970–5972`), then send `ThinLtoBackendDone { ok: true, obj_digest, obj_raw_size, obj_zstd_inline, duration_ms, .. }`.
  7. **Cancellation & error semantics:**
     - On `BwrapDtltoError::Cancelled` or `cancel_rx` firing at ANY phase (semaphore acquire, CAS pull, staging, compile, or upload): return silently **without** sending `ThinLtoBackendDone` (matching `run_bitcode_cgu_task` and `run_assigned_c_job`).
     - On `BwrapDtltoError::OomKilled { limit_bytes, stderr }`: send `ThinLtoBackendDone { ok: false, oom_killed: true, oom_limit_bytes: limit_bytes, error: stderr, duration_ms, .. }`.
     - On `BwrapDtltoError::Failed(err)` (or CAS pull / staging / upload / validation / missing-clang failure): send `ThinLtoBackendDone { ok: false, error: format!("{err:#}"), duration_ms, .. }`.

**Steps:**
1. Update `src/worker/cgroup.rs` with `dtlto_job_memory_bytes`, `compute_dtlto_limits` (returning `0` when `dtlto_job_memory_bytes == 0`), direct-probe `test_mem`, and `wrap_bwrap_dtlto_command` (with macOS `let _ = min_memory_bytes;`).
2. Implement `run_bwrap_dtlto_compile_with_cgroup` (+ non-Linux stub) in `src/worker/bwrap.rs`.
3. Update `src/worker/runner.rs`: preserve `Arc<Vec<DiscoveredDtltoClang>>`, add `pull_digests_into_cas_singleflight` + `run_dtlto_backend_task`, wire `ThinLtoBackendTask` dispatch + `CancelJob` cancellation + both drain rejection sites.
4. Add unit tests in `cgroup.rs`, `bwrap.rs`, and `runner.rs`.

**Tests:**
- `worker::cgroup::tests::compute_dtlto_limits_honors_zero_disabled_default_floor_and_max_cap`: verifies `dtlto_job_memory_bytes == 0` -> `0`, 4 GiB default, `min_memory_bytes = 8 GiB` escalation, and clamp at `max_job_memory_bytes` / `jobs_memory_max_bytes`.
- `worker::bwrap::tests::run_bwrap_dtlto_compile_compiles_real_thinlto_bitcode_in_single_ro_bind_mount`: on Linux hosts with `bwrap`, any discovered `clang-<major>` (`discover_dtlto_clang_backends()`), and a matching-LLVM-major `lld` (either bundled `lld_bin` from a matching `discover_toolchains()` toolchain or `ld.lld-<major>` / `ld.lld` verified to match `llvm_major`): compiles 2 tiny C files with `clang-<major> -flto=thin -c -O2` into `<bc_dir>/{a.bc,b.bc}`, runs ThinLink inside `bwrap` with a **writable** `--bind <bc_dir> /__shardc__/dtlto` (`lld -flavor gnu -r --thinlto-index-only /__shardc__/dtlto/a.bc /__shardc__/dtlto/b.bc`, so `.thinlto.bc` files are written inside `/__shardc__/dtlto` AND embed canonical `/__shardc__/dtlto/{a,b}.bc` `MODULE_PATH`s!), hardlinks the produced `.bc` + `.thinlto.bc` files into a separate `stage_dir`, runs `run_bwrap_dtlto_compile_with_cgroup`, and verifies valid `ET_REL` ELF64 for the host target triple (gracefully skips only if `bwrap`, `clang-22+`, or matching `lld` is absent on host).
- `worker::runner::tests::run_dtlto_backend_task_validates_rejects_mismatch_and_handles_cancel_and_drain`: verifies invalid backend flag / missing `clang-<major>` fails closed with `ok = false`, `validate_assigned_tenant_id(SANDBOX_MODE_KVM_MICROVM, "")` rejects empty tenant, `cancel_rx` firing on `run_dtlto_backend_task` (with synthetic `discovered_dtlto_clangs`) returns silently without emitting `ThinLtoBackendDone`, and drain rejects a racing `ThinLtoBackendTask` with `"worker draining"` while an in-flight task keeps the session open.

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --all-targets` passes.
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib -- worker::cgroup::tests::compute_dtlto worker::bwrap::tests::run_bwrap_dtlto worker::runner::tests::run_dtlto` passes.

**Commit:** `feat(worker): add sandboxed clang-<major> DTLTO peer backend and cgroup limits`

---

## Phase 3: Milestone 2a-1 Peer Backend Integration Tests

**Goal:** Verify the real Peer Worker `runner.rs` `WorkerSession` loop handling `ThinLtoBackendTask` end-to-end against a mock gRPC Coordinator + CAS server (including `BatchDownloadBlobs`, single-mount `bwrap` + `clang-<major>` when present on host, validation fail-closed, `CancelJob`, and `Drain` rejection).

**Edit:**
- `tests/m2a1_dtlto_peer_backend_e2e.rs` (new file)

**Steps:**
1. Gate with `#![cfg(all(target_os = "linux", target_env = "gnu"))]`.
2. Spin up a lightweight tonic mock `WorkerService` + `CasService` (returning `Status::unimplemented` for `GetPresignedDownloadUrls`/`RequestPresignedUploadUrls` so `WorkerCasPool` uses `BatchDownloadBlobs`/`UploadBlob` directly, and implementing `BatchDownloadBlobs` + `UploadBlob`), connect a real `shardc` worker, and exercise the scenarios below.

**Tests:**
- `m2a1_peer_worker_executes_real_thinlto_backend_task_via_batch_download_and_bwrap`: discovers any `clang-22+` via `discover_dtlto_clang_backends()` + matching-LLVM-major `lld` (bundled `lld_bin` from `discover_toolchains()` or `ld.lld-<major>`/`ld.lld`), generates real 2-module ThinLTO `.bc` + `.thinlto.bc` via `clang-<major> -flto=thin -c -O2` + writable `bwrap --bind <bc_dir> /__shardc__/dtlto` ThinLink (embedding canonical `/__shardc__/dtlto/{a,b}.bc` `MODULE_PATH`s), serves them from mock `CasService`, dispatches `ThinLtoBackendTask` over `WorkerSession`, and verifies `ThinLtoBackendDone { ok: true, .. }` with valid `ET_REL` ELF64 `.o` (gracefully skips only if host lacks `bwrap`, `clang-22+`, or matching `lld`).
- `m2a1_peer_worker_rejects_invalid_flags_missing_clang_non_linux_ns_cancel_and_draining`:
  - **Always runs on all `linux-gnu` hosts:** connects a real worker (`sandbox_mode = "none"`) to mock Coordinator, verifies `ThinLtoBackendTask` with disallowed flags (`-Xclang`), unsupported `llvm_major` (`99`), and `sandbox_mode = "none"` each return `ThinLtoBackendDone { ok: false, .. }`; holds the worker open with a barrier-blocked `AssignJob` (mirroring `src/worker/runner.rs:14635–14740`), sends `Drain`, waits for `WorkerDraining`, sends a racing `ThinLtoBackendTask`, asserts `ThinLtoBackendDone { ok: false, error: "worker draining", .. }`, then releases the barrier.
  - **When `probe_bwrap_sandbox(None).is_ok() && !discover_dtlto_clang_backends().is_empty()`:** additionally connects a `linux-ns` worker, dispatches a valid `ThinLtoBackendTask` blocked on a mock `CasService` `BatchDownloadBlobs` barrier, sends `CancelJob` keyed by `task.task_id`, verifies cancellation returns cleanly without sending `ThinLtoBackendDone`, and releases the barrier.

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo test --test m2a1_dtlto_peer_backend_e2e` passes.
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib` passes.

**Commit:** `test(e2e): add Milestone 2a-1 DTLTO peer worker backend integration tests`
