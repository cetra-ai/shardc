# Plan: SurrealDB Bitcode Shard0 Memory/Timeout & Fuel Core `wasm32-unknown-unknown` Self-Contained Remote Linking

## Summary

This plan resolves the two real-world bottlenecks uncovered during the 480-core outreach benchmarks on `ovh-us`: (1) SurrealDB's monolithic `surrealdb_core` crate OOM-killed in bitcode `shard0` under the default `3584 MiB` single-slot cgroup cap, immediately abandoned bitcode sharding instead of retrying `shard0` with elevated memory, and then timed out on the unsharded retry at the `600s` worker timeout; and (2) Fuel Core's nested `fuel_core_wasm_executor` (`--target=wasm32-unknown-unknown --crate-type bin`, `3.3 MiB`) fell back locally (`ineligible_remote_link_target`, `63.6s` out of an `85.9s` warm build) because remote linking only accepted Linux glibc and Apple Silicon Darwin targets. We address both cleanly across four phases: Phase 1 fixes bitcode `shard0` high-memory worker preference, Attempt-0 memory floor, single elevated-memory sharded OOM retry, and raises `worker.job_timeout_secs` to `1200s` (with `SHARDC_WORKER_JOB_TIMEOUT_SECS`); Phase 2 adds `LinkMode::SelfContained = 3` and the `supports_self_contained_linking` worker capability across proto, coordinator, worker, KVM guest, and client exhaustive matches; Phase 3 enables client-side `wasm32-unknown-unknown` `bin`/`cdylib` remote linking, Action Cache caching, macOS shadow proc-macro resolution, and M4 `.wasm` thin-binary stub exclusion; Phase 4 adds end-to-end integration tests for both features.

## Prerequisites

- Base commit: `main` at `82a3f9a` (M1–M4 complete and green).
- Local Rust toolchain with `wasm32-unknown-unknown` target installed for Phase 4 E2E testing (`rustup target add wasm32-unknown-unknown` if not already present; the Phase 4 test should check/skip gracefully only if `wasm32-unknown-unknown` target is absent, and our test environment + worker AMI both have it installed).
- All local `cargo test` commands MUST be prefixed with `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent` so `~/.cargo/config.toml` does not redirect test builds through `shardc`.

## Read First

- `proto/shardc.proto` (lines 55–59 `LinkMode`, lines 245–266 `WorkerSummary`, lines 550–571 `WorkerRegister`)
- `src/config.rs` (lines 43–68 defaults/bounds, lines 475–540 `WorkerConfig::default`, lines 1130–1165 env parsing, lines 1550–1566 validation)
- `src/coordinator/state.rs` (lines 3130–3355 unsharded memory policy reference, lines 3959–4145 `try_assign_bitcode_shard0*`, lines 4825–4955 `GroupKey` & `WorkerSummary`, lines 7467–7650 `toolchain_matches_spec` & `worker_matches_spec`, lines 7850–8005 auto-install eligibility)
- `src/coordinator/service.rs` (lines 5893–5965 `run_bitcode_sharded_attempt`, lines 6352–6384 `shard0` OOM handling, lines 7386–7483 `execute` sharded dispatch)
- `src/coordinator/validate.rs` (lines 240–255 `link_mode` validation, lines 1032–1065 `-C link-arg`/`link-args` validation)
- `src/action_key.rs` (lines 472–497 `request_is_linked_binary` & `should_skip_action_cache`, lines 570–590 `compute_action_key`)
- `src/worker/toolchain.rs` (lines 1–25 `is_darwin_target`)
- `src/worker/runner.rs` (lines 3730–3760 `WorkerRegister`, lines 6607–6632 KVM capability guard, lines 7767–7825 `find_matching_toolchain_inner`)
- `src/worker/executor.rs` (lines 4530–4540 `enforce_os_dt_needed`, lines 4900–4915 `linked_glibc`)
- `src/worker/lld_driver.rs` (lines 1482–1515 `swap_bitcode_objects_over_uds`)
- `src/worker/guest_verify.rs` (lines 1100–1110 `linked_glibc`, lines 1278–1284 `check_elf`)
- `src/guest_proto.rs` & `src/guest/init.rs` & `src/guest/worker.rs` (`GuestCapabilities`, `LinkMode::try_from`)
- `src/client/daemon.rs` (lines 880–903 `DaemonResponse::TreeBundleWorker`, lines 1375–1471 `ClusterCapabilities`, lines 1583–1680 `fastest_matching_worker_speed`, lines 6615–6637, lines 8432–8455 `linked_glibc_compatible_for_request`, lines 14965–15000)
- `src/client/remote_link.rs` (lines 22–41, 164–335)
- `src/client/classify.rs` (lines 649–755 `classify_remote_link_codegen_val`, lines 1525–1625 call sites)
- `src/client/wrap.rs` (lines 529–556 `should_stub_linked_binary`, lines 2010–2040 shadow proc-macros, lines 2530–2570 `link_mode` & trace)
- `src/stub.rs` (lines 100–123 `is_exec_stub_eligible_output`)

## What It Is, and What It Is Not

**What works when done:**
- Bitcode `shard0` jobs automatically prefer higher-memory workers, start with an `8 GiB` Attempt-0 memory floor (`HIGH_MEMORY_JOB_FLOOR_BYTES`, clamped by the worker's `max_job_memory_bytes`), and on OOM retry **bitcode `shard0` once** with the worker's full `max_job_memory_bytes` (or on a higher-memory worker) before falling back to unsharded execution.
- Worker default `job_timeout_secs` is `1200s` (20 min), configurable via `SHARDC_WORKER_JOB_TIMEOUT_SECS` (`1..=7200`), and the bitcode IPC socket timeout in `lld_driver.rs` matches (`1200s`).
- `wasm32-unknown-unknown` `--crate-type bin` and `--crate-type cdylib` (and `rlib,cdylib` / `lib,cdylib`) invocations remote-link via `LinkMode::SelfContained = 3` from both Linux and macOS hosts (including macOS shadow proc-macro resolution), cache `.wasm` outputs in the Action Cache (respecting `cache_linked_binaries` and coordinator binary cache limits), skip all Linux/Darwin sysroot uploads and ELF/Mach-O/glibc checks, never emit `SHARDC_EXEC_STUB_V1` shebang stubs for `.wasm` outputs, and fall back cleanly when workers do not advertise `supports_self_contained_linking = true` or when `-C link-arg`/`-C link-args`/`-C linker` are passed.

**What is out of scope (deferred to future plans):**
- Wasm-specific `-C link-arg` allowlisting (e.g. `--export`, `-z stack-size=...`, `--initial-memory=...`). Crates passing `-C link-arg`/`-C link-args` for `wasm32-unknown-unknown` cleanly fall back locally.
- Other self-contained targets (`wasm32-wasip1`, `wasm32-wasip2`, `x86_64-unknown-linux-musl` static linking). `LinkMode::SelfContained` establishes the clean wire mode for them, while this plan strictly gates eligibility to `wasm32-unknown-unknown`.
- Qdrant `build.rs` (`protobuf-src` / `tikv-jemalloc-sys`) `OUT_DIR` caching.
- Rebuilding a KVM microVM guest rootfs image (`guest/init.rs` & `guest/worker.rs` are updated/verified in-repo so future KVM guest images advertise `supports_self_contained_linking = true`, while older KVM guests default `false` safely via missing protobuf tag `12` in `prost::Message`).

## Decisions This Plan Relies On

| ID | Summary | Source / User Answer |
|---|---|---|
| D1 | Use **Option B: new proto `LinkMode::SelfContained = 3`** gated by a new worker capability `supports_self_contained_linking` (proto `WorkerSummary=22`, `WorkerRegister=24`, `GuestCapabilities`), rather than overloading `LinkMode::None`. | User explicitly selected Option B (`B`). |
| D2 | After merging, deploy **coordinator + client (`ovh-us`) + rebuild AWS `linux-ns` worker AMI** so both `LinkMode::SelfContained` and `worker.job_timeout_secs = 1200` are live for re-benchmarking SurrealDB and Fuel Core. | User explicitly selected full coordinator + client + AWS worker AMI rebuild. |
| D3 | Bitcode `shard0` unconditionally applies high-memory worker preference and `HIGH_MEMORY_JOB_FLOOR_BYTES` (`8 GiB`) on Attempt 0 (clamped to `max_job_memory_bytes`), and retries `shard0` **at most once** with elevated memory before falling back unsharded. | Confirmed from codebase: `request_indicates_high_memory_compile` is always `false` for bitcode-sharded crates (they have `cgu > 1`, `lto=no`), yet `shard0` runs full frontend + LLVM IR emission for the entire crate. |
| D4 | `.wasm` outputs MUST NEVER become `SHARDC_EXEC_STUB_V1` shebang stubs (even under `thin_binaries = "all"`), because `.wasm` artifacts are loaded as bytes (`cargo install`, `include_bytes!`, `wasmtime`), never `execve()`d by the OS kernel. | Verified live on `fuel-core-wasm-executor.wasm` (`0o775`, `3.3 MiB`, embedded by `upgradable-executor/build.rs`). |
| D5 | `LinkMode::SelfContained` is strictly restricted to `DriverKind::Rustc`, `is_self_contained_wasm_target(&req.target_triple)` (`"wasm32-unknown-unknown"`), non-`proc-macro`, and `RemoteLinkKind::Bin \| RemoteLinkKind::Cdylib` (rejecting `RemoteLinkKind::Test`, `DriverKind::RustdocTest`, `DriverKind::Clippy`, `-C link-arg`/`-C link-args`, and external native libs). | Prevents accidental `rustdoc --test --target wasm32-unknown-unknown` remote dispatch and keeps security validation fail-closed. |

## Versions

No new external dependencies are added by this plan.

## Dependency Graph

```
Phase 1 (SurrealDB: bitcode shard0 memory/retry + job_timeout_secs)
   │
   ▼
Phase 2 (Option B: LinkMode::SelfContained proto, capability, coordinator, worker, guest, exhaustive matches)
   │
   ▼
Phase 3 (Client: wasm32-unknown-unknown remote link eligibility, caching, shadow proc-macro, .wasm stub exclusion)
   │
   ▼
Phase 4 (E2E tests: wasm32_self_contained_remote_link_e2e + bitcode shard0 OOM retry E2E)
```

*Phases 1–4 run sequentially because Phases 1 and 2 both edit `src/coordinator/state.rs` and `src/coordinator/service.rs`, Phase 3 consumes `LinkMode::SelfContained` and `has_self_contained_linking_worker` from Phase 2, and Phase 4 tests Phases 1–3 end-to-end.*

---

## Phase 1: Bitcode `shard0` High-Memory Floor, Sharded OOM Retry, and `worker.job_timeout_secs` Bump

### Goal
Give bitcode `shard0` jobs high-memory worker preference, an `8 GiB` Attempt-0 floor, and a single elevated-memory sharded OOM retry before falling back unsharded, while raising the default worker job timeout and bitcode IPC socket timeout from `600s` to `1200s`.

### Edit
- `src/config.rs`
- `src/coordinator/state.rs`
- `src/coordinator/service.rs`
- `src/worker/lld_driver.rs`

### Contracts

In `src/config.rs` (next to `DEFAULT_WORKER_DRAIN_TIMEOUT_SECS`):
```rust
pub const DEFAULT_WORKER_JOB_TIMEOUT_SECS: u64 = 1200;
pub const MIN_WORKER_JOB_TIMEOUT_SECS: u64 = 1;
pub const MAX_WORKER_JOB_TIMEOUT_SECS: u64 = 7200;
```

In `src/coordinator/state.rs`:
```rust
pub fn try_assign_bitcode_shard0_with_access(
    &self,
    req: &ExecuteRequest,
    access: &DispatchAccess,
) -> Option<AssignedJob> {
    self.try_assign_bitcode_shard0_with_memory_policy(req, access, None, 0)
}

pub fn try_assign_bitcode_shard0_with_memory_policy(
    &self,
    req: &ExecuteRequest,
    access: &DispatchAccess,
    exclude_worker_id: Option<&str>,
    min_job_memory_bytes: u64,
) -> Option<AssignedJob>
```

In `src/coordinator/service.rs`:
```rust
#[allow(clippy::too_many_arguments)]
async fn run_bitcode_sharded_attempt(
    state: &Arc<CoordinatorState>,
    caller_namespace: &str,
    max_pin_bytes: Option<u64>,
    access: &DispatchAccess,
    is_tenant: bool,
    tx: &mpsc::Sender<Result<ExecuteEvent, Status>>,
    req: &ExecuteRequest,
    bitcode_key: Option<&str>,
    analysis: &BitcodeShardingAnalysis,
    shard0: AssignedJob,
    min_memory_bytes: u64,
) -> ShardedAttemptOutcome
```

### Steps

1. **`src/config.rs`:**
   - Add `DEFAULT_WORKER_JOB_TIMEOUT_SECS = 1200`, `MIN_WORKER_JOB_TIMEOUT_SECS = 1`, `MAX_WORKER_JOB_TIMEOUT_SECS = 7200`.
   - Set `WorkerConfig::default().job_timeout_secs` to `DEFAULT_WORKER_JOB_TIMEOUT_SECS`.
   - In `Config::load_with_env`, parse `SHARDC_WORKER_JOB_TIMEOUT_SECS` with `parse_env_int` right before `SHARDC_WORKER_DRAIN_TIMEOUT_SECS`.
   - In `Config::load_with_env` validation (right before the `drain_timeout_secs` check), enforce `(MIN_WORKER_JOB_TIMEOUT_SECS..=MAX_WORKER_JOB_TIMEOUT_SECS).contains(&config.worker.job_timeout_secs)` with message `"worker.job_timeout_secs must be in {MIN_WORKER_JOB_TIMEOUT_SECS}..={MAX_WORKER_JOB_TIMEOUT_SECS}, got {}"`.
   - Update the existing unit test assertion `assert_eq!(cfg.worker.job_timeout_secs, 600)` (line ~2262) to `DEFAULT_WORKER_JOB_TIMEOUT_SECS`.

2. **`src/worker/lld_driver.rs`:**
   - In `swap_bitcode_objects_over_uds` (lines ~1492–1493), replace `Duration::from_secs(600)` for both read and write timeouts with `Duration::from_secs(crate::config::DEFAULT_WORKER_JOB_TIMEOUT_SECS)`.

3. **`src/coordinator/state.rs`:**
   - Split `try_assign_bitcode_shard0_with_access` into a thin wrapper delegating to `try_assign_bitcode_shard0_with_memory_policy(req, access, None, 0)`.
   - In `try_assign_bitcode_shard0_with_memory_policy`:
     - In the candidate filter for `w` (and **only** for `w`, NOT for the CGU peer `other` inside `inner.workers.values().any(|other| ...)` so a smaller worker can still compile individual CGUs while a larger worker runs `shard0`), add:
       - `exclude_worker_id.is_none_or(|ex| w.worker_id != ex)`
       - `(min_job_memory_bytes == 0 || w.max_job_memory_bytes >= min_job_memory_bytes)`
     - In candidate ranking (`min_by`), compare `b.max_job_memory_bytes.cmp(&a.max_job_memory_bytes)` first, then `.then_with(|| cmp_single_job_worker(...))`. *(When all workers report equal `max_job_memory_bytes`, including `0`, this evaluates to `Ordering::Equal` and preserves all existing tie-breaking.)*

4. **`src/coordinator/service.rs`:**
   - Add `min_memory_bytes: u64` to `run_bitcode_sharded_attempt` and pass `min_memory_bytes` in `AssignJob` (replacing hardcoded `min_memory_bytes: 0`).
   - In `run_bitcode_sharded_attempt`'s OOM completion handler (`is_rust_oom_completion`), compute `failed_limit` with `.max(min_memory_bytes)` (matching the unsharded OOM retry at line ~8486) so a truncated/missing `(X MiB)` message never regresses below the floor just attempted.
   - At the `execute` call site (lines ~7386–7422):
     - Compute Attempt-0 floor:
       ```rust
       let shard0_min_memory_bytes = if shard0.max_job_memory_bytes > 0 {
           crate::config::HIGH_MEMORY_JOB_FLOOR_BYTES.min(shard0.max_job_memory_bytes)
       } else {
           crate::config::HIGH_MEMORY_JOB_FLOOR_BYTES
       };
       ```
     - Run `run_bitcode_sharded_attempt(..., shard0, shard0_min_memory_bytes)`.
     - If it returns `ShardedAttemptOutcome::FallbackUnsharded` with `prev_oom_min_memory_bytes > 0`, attempt **at most one** elevated-memory bitcode `shard0` retry via `state.try_assign_bitcode_shard0_with_memory_policy(&req, &access, prev_failed_worker_id.as_deref(), prev_oom_min_memory_bytes)`:
       - If `Some(retry_shard0)` is returned, compute `retry_min_memory_bytes = retry_shard0.max_job_memory_bytes.max(prev_oom_min_memory_bytes)` (when `retry_shard0.max_job_memory_bytes > 0`, this equals `retry_shard0.max_job_memory_bytes` because the filter already guaranteed `>= prev_oom_min_memory_bytes`), log a warning, and invoke `run_bitcode_sharded_attempt(..., retry_shard0, retry_min_memory_bytes)`.
       - If that retry also returns `FallbackUnsharded`, merge outcomes defensively so Attempt-0 OOM state is never lost on a non-OOM transport/ICE failure:
         - `failed_worker_id: failed_worker_id.or(prev_failed_worker_id)`
         - `disable_parallel_frontend: disable_parallel_frontend || prev_disable_pf`
         - `oom_min_memory_bytes: oom_min_memory_bytes.max(prev_oom_min_memory_bytes)`
         - `saved_oom_result: saved_oom_result.or(prev_saved_oom_result)`
       - If `try_assign_bitcode_shard0_with_memory_policy` returns `None`, keep the Attempt-0 `FallbackUnsharded` fields unchanged and fall through to the unsharded loop (which can queue on a busy large worker or return `saved_oom_result` if no worker satisfies `oom_min_memory_bytes`).
     - Finally, match the resulting `outcome`: `ShardedAttemptOutcome::Done | ShardedAttemptOutcome::ClientDisconnected => return`, and `ShardedAttemptOutcome::FallbackUnsharded { .. }` populates `last_failure_reason`, `exclude_worker_id`, `disable_parallel_frontend_from_sharded`, `oom_min_memory_bytes_from_sharded`, `saved_oom_result_from_sharded`, and `attempted_sharded = true` (identical for both Attempt 0 and the single sharded OOM retry).

### Tests
- `config::tests::config_m11a_defaults_toml_env_and_validation`: verify `worker.job_timeout_secs` default `1200`, `SHARDC_WORKER_JOB_TIMEOUT_SECS=1800` env override, and rejection of `"0"` and `"7201"` with `"worker.job_timeout_secs must be in 1..=7200"`.
- `coordinator::state::tests::try_assign_bitcode_shard0_with_memory_policy_prefers_high_memory_and_keeps_small_peer`: register a fast `4 GiB` worker (`speed=30`) and a slower `16 GiB` worker (`speed=10`); verify Attempt 0 selects `16 GiB`, verify `min_job_memory_bytes = 8 GiB + 1` still succeeds on `16 GiB` using the `4 GiB` worker as CGU peer, and verify `exclude_worker_id = Some("w-16g")` with `min_job_memory_bytes = 8 GiB + 1` returns `None`.
- `coordinator::service::tests::bitcode_shard0_prefers_high_memory_worker_and_retries_sharded_on_oom`: 4 GiB fast worker + 16 GiB slower worker + CGU peer -> Attempt 0 picks 16 GiB worker with `min_memory_bytes == 8 GiB` -> OOM at `8192 MiB` -> Attempt 1 stays bitcode-sharded on 16 GiB worker with `min_memory_bytes == 16 GiB` and succeeds.
- `coordinator::service::tests::bitcode_shard0_oom_on_small_worker_retries_sharded_on_larger_worker_and_preserves_oom_on_fallback`: start with only a `4 GiB` worker + CGU peer so Attempt 0 lands on `4 GiB` with `min_memory_bytes == 4 GiB`; once Attempt 0 is assigned, register a `16 GiB` worker and send the `4096 MiB` OOM completion on `4 GiB` -> verify Attempt 1 retries sharded on `16 GiB` with `16 GiB` floor -> if Attempt 1 fails with non-OOM worker disconnect, verify unsharded fallback still preserves `oom_min_memory_bytes > 4096 MiB` and `saved_oom_result`.

### Done When
```bash
SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib -- \
  bitcode_shard0 config_m11a config_defaults_and_role_partitioning try_assign_bitcode_shard0
```
passes with 0 failures and 0 warnings in touched files.

### Commit
`feat(coordinator): raise bitcode shard0 memory floor, retry sharded on OOM, and bump worker job timeout to 1200s`

---

## Phase 2: `LinkMode::SelfContained` Proto, Worker Capability, Coordinator, Worker, Guest & Exhaustive Match Plumbing

### Goal
Add `LINK_MODE_SELF_CONTAINED = 3` and `supports_self_contained_linking` across the gRPC protocol, KVM guest protocol, coordinator validation/scheduling, worker/guest execution, and client capability plumbing so the full stack compiles and handles `LinkMode::SelfContained` safely across mixed fleets.

### Edit
- `proto/shardc.proto`
- `src/worker/toolchain.rs`
- `src/guest_proto.rs`
- `src/guest/init.rs`
- `src/coordinator/validate.rs`
- `src/coordinator/state.rs`
- `src/coordinator/service.rs`
- `src/worker/runner.rs`
- `src/worker/executor.rs`
- `src/worker/guest_verify.rs`
- `src/worker/vm_driver.rs`
- `src/worker/vm_exec.rs`
- `src/worker/vm_pool.rs`
- `src/client/daemon.rs`
- `src/client/wrap.rs`
- `src/client/rustdoc_wrap.rs`
- `src/client/cargo_cmd.rs`
- `src/client/shadow.rs`
- `src/client/doctor/mod.rs`
- `src/client/doctor/workspace.rs`
- `tests/cpu_budget_and_cgroup_e2e.rs`
- `tests/m11_prewarm_and_cross_glibc_e2e.rs`
- `tests/m13b1_sysroot_abstraction_e2e.rs`
- `tests/m13d_macos_polish_and_dsym_e2e.rs`
- `tests/m14a_remote_clippy_e2e.rs`
- `tests/m14b2_rustdoc_backend_e2e.rs`
- `tests/m14c_macos_rustdoc_doctor_telemetry_e2e.rs`
- `tests/m9b1_worker_sandbox_and_validation_e2e.rs`
- `tests/path_leak_and_ws_layout_e2e.rs`
- `tests/phase_b1_tenant_protocol_and_affinity_e2e.rs`

### Contracts

In `proto/shardc.proto`:
```protobuf
enum LinkMode {
  LINK_MODE_NONE = 0;
  LINK_MODE_WORKER_NATIVE_LIBC = 1;
  LINK_MODE_CLIENT_VIRTUAL_SYSROOT = 2;
  LINK_MODE_SELF_CONTAINED = 3;
}
```
In `message WorkerSummary` (after `bool supports_real_ws_manifest = 21;`):
```protobuf
  bool supports_self_contained_linking = 22;
```
In `message WorkerRegister` (after `bool supports_real_ws_manifest = 23;`):
```protobuf
  bool supports_self_contained_linking = 24;
```

In `src/worker/toolchain.rs` (immediately after `pub fn is_darwin_target`):
```rust
pub fn is_self_contained_wasm_target(target_triple: &str) -> bool {
    target_triple == "wasm32-unknown-unknown"
}
```

In `src/guest_proto.rs` (`GuestCapabilities`, `prost::Message`, after `#[prost(bool, tag = "11")] pub supports_real_ws_manifest: bool`):
```rust
    #[prost(bool, tag = "12")]
    pub supports_self_contained_linking: bool,
```

In `src/coordinator/state.rs` (replacing the 12-element `type GroupKey = (...)` tuple alias at line 4825, since Rust `core` only implements `Ord` for tuples up to arity 12):
```rust
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct GroupKey {
    canonical_toolchains: Vec<CanonicalToolchainKey>,
    glibc_key: Option<(u32, u32)>,
    supports_tree_bundles: bool,
    supports_native_linking: bool,
    supports_manifest_dir_mount: bool,
    supports_out_dir_mount: bool,
    supports_workspace_layout: bool,
    supports_ws_manifest: bool,
    supports_real_ws_manifest: bool,
    supports_self_contained_linking: bool,
    supports_darwin_dsymutil: bool,
    supports_darwin_llvm_ar: bool,
    clang_key: Option<CanonicalClangKey>,
}
```

In `src/client/daemon.rs`:
- `DaemonResponse::TreeBundleWorker`: add `#[serde(default)] has_self_contained_linking_worker: bool,`
- `ClusterCapabilities`: add `pub has_self_contained_linking_worker: bool,`

### Steps

1. **Proto & helper (`proto/shardc.proto`, `src/worker/toolchain.rs`):**
   - Add `LINK_MODE_SELF_CONTAINED = 3` to `enum LinkMode`, `bool supports_self_contained_linking = 22;` to `WorkerSummary`, and `bool supports_self_contained_linking = 24;` to `WorkerRegister`.
   - Add `pub fn is_self_contained_wasm_target(target_triple: &str) -> bool` in `src/worker/toolchain.rs`.

2. **Guest protocol & KVM guest (`src/guest_proto.rs`, `src/guest/init.rs`):**
   - Add `#[prost(bool, tag = "12")] pub supports_self_contained_linking: bool` to `GuestCapabilities` in `src/guest_proto.rs` (missing tag 12 from older KVM guest images automatically decodes as `false` in `prost`) and update existing `GuestCapabilities` struct literals (`src/guest_proto.rs`, `src/guest/init.rs`, `src/worker/vm_driver.rs`, `src/worker/vm_exec.rs`, `src/worker/vm_pool.rs`).
   - In `src/guest/init.rs` live capability handshake response, set `supports_self_contained_linking: true` (and `false` in legacy-guest test fixtures).
   - *(Verify-only: `src/guest/worker.rs:1041,1209` already accepts `LinkMode::try_from(req.link_mode)` and only sets up `sysroot_lld` for `LinkMode::ClientVirtualSysroot`, so no edits are needed there.)*

3. **Coordinator validation (`src/coordinator/validate.rs`):**
   - In `validate_execute_request_args_and_env_with_inline_limits` (line ~226, `link_mode` checks around line ~241):
     - Reject `driver_kind == DriverKind::RustdocTest && link_mode == LinkMode::SelfContained` with `"DRIVER_KIND_RUSTDOC_TEST does not support LINK_MODE_SELF_CONTAINED"`.
     - When `link_mode == LinkMode::SelfContained`:
       - Require `crate::worker::toolchain::is_self_contained_wasm_target(&req.target_triple)` else return `Err(format!("LINK_MODE_SELF_CONTAINED is only supported for wasm32-unknown-unknown, got {:?}", req.target_triple))`.
       - Require `!crate::action_key::request_is_proc_macro(req)` else return `Err("LINK_MODE_SELF_CONTAINED is not allowed for proc-macro crates".to_string())`.
   - In `-C link-arg | link-args` validation (line ~1036):
     - Reject `matches!(link_mode, LinkMode::None | LinkMode::SelfContained)` with message `format!("-C {key} is not allowed when link_mode is {}", if link_mode == LinkMode::None { "LINK_MODE_NONE" } else { "LINK_MODE_SELF_CONTAINED" })`.
   - Note: `src/action_key.rs` already computes `request_is_linked_binary` as `mode != LinkMode::None && !request_is_proc_macro(req)` (so `SelfContained` is automatically recognized as a linked binary for `max_cached_binary_bytes` & binary LRU), `should_skip_action_cache` returns `false` for `SelfContained` (so `.wasm` is cached unless `req.no_cache`), and `compute_action_key` hashes `req.link_mode` whenever `!= None`.

4. **Coordinator state & service (`src/coordinator/state.rs`, `src/coordinator/service.rs`):**
   - Add `supports_self_contained_linking: bool` to `WorkerSessionEntry`, copy from `reg.supports_self_contained_linking` in `register_worker_for_principal` (`L2061`), expose in `WorkerSummary` in both `cluster_status` (`L4633`) and `cluster_status_for_access` (`L4927`), and replace the 12-element `type GroupKey = (...)` tuple alias at `L4825` with the local `struct GroupKey` from **Contracts** (updating construction at `L4863` and destructuring at `L4898-4917`).
   - Also update the explicit `WorkerSessionEntry` literal in `src/coordinator/state.rs` unit tests (`L10219`) and all explicit `WorkerRegister` / `WorkerSummary` struct literals in `src/coordinator/state.rs` and `src/coordinator/service.rs` unit tests (`supports_self_contained_linking: false`).
   - In `worker_matches_spec` (`src/coordinator/state.rs:7610`):
     ```rust
     Ok(crate::proto::LinkMode::SelfContained) => {
         if !worker.supports_self_contained_linking
             || !crate::worker::toolchain::is_self_contained_wasm_target(target_triple)
         {
             return false;
         }
         crate::proto::LinkMode::SelfContained
     }
     ```
   - In `worker_eligible_for_auto_install` (`L7859`) and `worker_eligible_for_auto_install_spec` (`L7950`):
     ```rust
     Ok(crate::proto::LinkMode::SelfContained) => {
         if !w.supports_self_contained_linking
             || !crate::worker::toolchain::is_self_contained_wasm_target(&req.target_triple)
         {
             return false;
         }
     }
     ```
     (using `&spec.target_triple` in `_spec`).
   - Note: `toolchain_matches_spec` requires `tc.target_triples.iter().any(|t| t == target_triple)` (which checks `wasm32-unknown-unknown` is installed) and imposes no `host_triple == target_triple` or Darwin/sysroot-lld requirement for `LinkMode::SelfContained`.

5. **Worker runner, executor, and host KVM verifier (`src/worker/runner.rs`, `src/worker/executor.rs`, `src/worker/guest_verify.rs`, `src/worker/vm_exec.rs`):**
   - In `src/worker/runner.rs`:
     - In `WorkerRegister` (`L3730`), set:
       ```rust
       supports_self_contained_linking: kvm_ctx
           .as_ref()
           .map_or(true, |k| k.guest_caps.supports_self_contained_linking),
       ```
     - In job dispatch (right after the `supports_real_ws_manifest` KVM guard around `L6631`), add:
       ```rust
       if req.link_mode == crate::proto::LinkMode::SelfContained as i32
           && kvm_ctx
               .as_ref()
               .is_some_and(|k| !k.guest_caps.supports_self_contained_linking)
       {
           remove_cancel(&active_cancels, &job_id);
           send_job_error(
               &out_tx,
               job_id,
               "kvm guest does not support LINK_MODE_SELF_CONTAINED".to_string(),
           )
           .await;
           return;
       }
       ```
     - In `find_matching_toolchain_inner` (`L7781`):
       ```rust
       Ok(LinkMode::SelfContained) => {
           if !crate::worker::toolchain::is_self_contained_wasm_target(&req.target_triple) {
               return None;
           }
           (false, request_requires_host_abi(req), false)
       }
       ```
       *(No `require_native_host`, no `require_lld` wrapper — `rustc` invokes its own bundled `<sysroot>/lib/rustlib/<host>/bin/rust-lld -flavor wasm`.)*
   - In `src/worker/executor.rs`:
     - In `linked_glibc` match (`L4905`): add `LinkMode::SelfContained => None,` (alongside `LinkMode::None => None`).
     - Verify `enforce_os_dt_needed` (`L4533`), `sysroot_lld_env`, and ELF checks (`L4664`, `L4753`) remain `false` for `LinkMode::SelfContained`.
   - In `src/worker/guest_verify.rs`:
     - In `linked_glibc` match (`L1102`): add `LinkMode::SelfContained => None,`.
     - Verify `check_elf` (`L1278-1282`) only matches `LinkMode::WorkerNativeLibc | LinkMode::ClientVirtualSysroot` (so `LinkMode::SelfContained` skips ELF `DT_NEEDED` inspection cleanly).
   - In `src/worker/vm_exec.rs`:
     - Verify `build_host_rustc_verify_spec_from_cas` (`L156`) returns `enforce_os_dt_needed: false, client_sysroot_glibc: None` for `LinkMode::SelfContained` (already true since `link_mode != ClientVirtualSysroot` and `link_mode != WorkerNativeLibc`).

6. **Client exhaustive matches & capability plumbing (`src/client/daemon.rs`, `src/client/wrap.rs`, `src/client/rustdoc_wrap.rs`, `src/client/cargo_cmd.rs`, `src/client/shadow.rs`, `src/client/doctor/mod.rs`, `src/client/doctor/workspace.rs`, and the 10 E2E test files in Edit):**
   - In `src/client/daemon.rs`:
     - Wire `has_self_contained_linking_worker: status.workers.iter().any(|w| w.supports_self_contained_linking)` into `ClusterCapabilities::from_status`, `DaemonResponse::TreeBundleWorker`, server handler (`L6629`), and client decode (`L14973`, `L14993`).
     - In `fastest_matching_worker_speed` (`L1639`):
       ```rust
       crate::proto::LinkMode::SelfContained => {
           if !w.supports_self_contained_linking
               || !crate::worker::toolchain::is_self_contained_wasm_target(&req.target_triple)
           {
               return false;
           }
       }
       ```
     - In `linked_glibc_compatible_for_request` (`L8436`):
       ```rust
       Ok(crate::proto::LinkMode::SelfContained) => result.linked_glibc.is_none(),
       ```
   - In `src/client/wrap.rs` (`L2554`) and `src/client/rustdoc_wrap.rs` (`L1874`):
     - Add `LinkMode::SelfContained => Some("self_contained")` (in `wrap.rs`: `Some(LinkMode::SelfContained) => Some("self_contained")`).
   - Add `supports_self_contained_linking: false` / `has_self_contained_linking_worker: false` to all explicit struct literals in the remaining client files and the 10 `tests/*.rs` files listed in **Edit**.
   - In `tests/m14b2_rustdoc_backend_e2e.rs` (lines `605–624`), update the exhaustive `match link_mode` to handle `LinkMode::None | LinkMode::SelfContained => (None, None)`.

### Tests
- `coordinator::validate::tests::self_contained_link_mode_validation`: accepts `Rustc` + `wasm32-unknown-unknown` + non-proc-macro; rejects non-wasm target (`x86_64-unknown-linux-gnu`), `RustdocTest`, `Clippy`, proc-macro, and `-C link-arg=-s` / `-C link-args=--export=foo`.
- `coordinator::state::tests::register_and_schedule_respect_supports_self_contained_linking`: verifies worker registration, `GroupKey` separation in `ClusterStatus`, `worker_matches_spec` filtering (worker with `false` skipped, worker with `true` + `wasm32-unknown-unknown` matched), and `worker_eligible_for_auto_install` filtering.
- `client::daemon::tests::cluster_capabilities_and_glibc_compat_for_self_contained`: verifies `ClusterCapabilities::from_status` sets `has_self_contained_linking_worker`, `fastest_matching_worker_speed` requires `supports_self_contained_linking`, and `linked_glibc_compatible_for_request` requires `result.linked_glibc.is_none()` for `LinkMode::SelfContained`.
- `worker::runner::tests::find_matching_toolchain_supports_self_contained_wasm`: verifies `LinkMode::SelfContained` matches a Linux worker toolchain having `wasm32-unknown-unknown` without requiring `host_triple == target_triple` or `lld_bin` wrapper, and rejects non-wasm targets.

### Done When
```bash
SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib -- \
  self_contained linked_glibc_compatible cluster_capabilities_and_best_speed \
  register_and_schedule_respect_supports_real_ws_manifest
SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --tests --no-run
```
Both commands succeed with 0 errors.

### Commit
`feat(proto,coordinator,worker): add LinkMode::SelfContained and supports_self_contained_linking capability`

---

## Phase 3: Client `wasm32-unknown-unknown` Remote Linking, Caching, Shadow Proc-Macros, and `.wasm` Stub Exclusion

### Goal
Enable client-side remote linking and Action Cache caching for `wasm32-unknown-unknown` `bin`/`cdylib` targets using `LinkMode::SelfContained`, preserve macOS shadow proc-macro resolution, disqualify unsupported wasm `-C linker`/`-C link-arg`/`-C link-args` flags cleanly, and prevent M4 `thin_binaries` from ever writing `SHARDC_EXEC_STUB_V1` stubs over `.wasm` files.

### Edit
- `src/stub.rs`
- `src/client/dag.rs`
- `src/client/classify.rs`
- `src/client/remote_link.rs`
- `src/client/shadow.rs`
- `src/client/daemon.rs`
- `src/client/rustdoc_wrap.rs`
- `src/client/wrap.rs`

### Contracts

In `src/stub.rs` (`is_exec_stub_eligible_output`):
```rust
    if matches!(
        path.extension().and_then(|e| e.to_str()),
        Some(
            "rlib"
                | "rmeta"
                | "so"
                | "dylib"
                | "dll"
                | "d"
                | "pdb"
                | "a"
                | "o"
                | "dwo"
                | "bc"
                | "wasm"
        )
    ) {
        return false;
    }
```

In `src/client/remote_link.rs`:
- `should_set_no_cache_for_remote_link`:
```rust
pub(crate) fn should_set_no_cache_for_remote_link(
    is_remote_link: bool,
    is_proc_macro_crate: bool,
    selected_link_mode: Option<LinkMode>,
    client_no_cache: bool,
    cache_linked_binaries: bool,
) -> bool {
    if is_remote_link && !is_proc_macro_crate {
        if matches!(
            selected_link_mode,
            Some(LinkMode::ClientVirtualSysroot | LinkMode::SelfContained)
        ) && cache_linked_binaries
        {
            client_no_cache
        } else {
            true
        }
    } else {
        client_no_cache
    }
}
```
- `is_remote_link_target_eligible` (add self-contained wasm branch before Linux glibc check):
```rust
    if crate::worker::toolchain::is_self_contained_wasm_target(target_triple) {
        return if matches!(remote_link_kind, RemoteLinkKind::Bin | RemoteLinkKind::Cdylib) {
            Ok(())
        } else {
            Err("ineligible_remote_link_target")
        };
    }
```
- `should_prepare_base_sysroot` & `should_prepare_base_sysroot_opt`: return `false` immediately when `crate::worker::toolchain::is_self_contained_wasm_target(target_triple)`.
- `select_remote_link_mode`:
```rust
    if crate::worker::toolchain::is_self_contained_wasm_target(target_triple) {
        return (!is_proc_macro
            && !requires_virtual_sysroot
            && caps.has_self_contained_linking_worker)
            .then_some(LinkMode::SelfContained);
    }
```
- `select_remote_link_mode_opt` (`None` branch):
```rust
    if crate::worker::toolchain::is_self_contained_wasm_target(target_triple) {
        return (!is_proc_macro && !requires_virtual_sysroot)
            .then_some(LinkMode::SelfContained);
    }
```

In `src/client/wrap.rs` (`should_stub_linked_binary`):
```rust
fn should_stub_linked_binary(
    thin_target_enabled: bool,
    mode: crate::config::ThinBinariesMode,
    link_kind: RemoteLinkKind,
    target_triple: &str,
    no_cache: bool,
    crate_name: Option<&str>,
    thin_target_hydrate_crates: &[String],
) -> bool
```
Returns `false` immediately if `crate::worker::toolchain::is_self_contained_wasm_target(target_triple)`.

In `src/client/shadow.rs` (`select_shadow_worker_host_for_link`):
```rust
#[allow(clippy::too_many_arguments)]
pub fn select_shadow_worker_host_for_link(
    workers: &[WorkerSummary],
    rustc_release: &str,
    commit_hash: &str,
    llvm_version: &str,
    target_triple: &str,
    require_darwin_lld: bool,
    require_darwin_dsymutil: bool,
    require_self_contained_linking: bool,
    require_clippy: bool,
    require_rustdoc: bool,
) -> Option<ShadowHostSelection>
```
And in `src/client/daemon.rs`:
- `DaemonRequest::ResolveShadowHost`: add `#[serde(default)] require_self_contained_linking: bool,`
- `DaemonClient::resolve_shadow_host_for_link`: add `require_self_contained_linking: bool` parameter (matching `select_shadow_worker_host_for_link`).

### Steps

1. **`src/stub.rs` & `src/client/dag.rs`:**
   - In `src/stub.rs`: add `"wasm"` to the excluded extensions list in `is_exec_stub_eligible_output` (and update its doc comment), and add a dedicated unit test `stub::tests::is_exec_stub_eligible_output_excludes_wasm`.
   - In `src/client/dag.rs` (`is_standard_os_runtime_lib_for_target`, lines `151–157`): return `false` when `crate::worker::toolchain::is_self_contained_wasm_target(target_triple)` so `-l c` / `-l m` on `wasm32-unknown-unknown` do not bypass external native-lib detection.

2. **`src/client/classify.rs` & `src/client/rustdoc_wrap.rs`:**
   - In `src/client/classify.rs`:
     - Immediately after `let is_darwin = crate::worker::toolchain::is_darwin_target(effective_target);` (line `1234`), compute:
       ```rust
       let is_self_contained_wasm =
           crate::worker::toolchain::is_self_contained_wasm_target(effective_target);
       ```
       *(Do NOT use `target_triple`, which is `Option<String>` and only populated mid-Pass-2.)*
     - Add `is_self_contained_wasm: bool` to `classify_remote_link_codegen_val` (`L649`) and `pub(crate) fn apply_remote_link_codegen_action` (`L736`), passing `is_self_contained_wasm` at all 3 call sites in `src/client/classify.rs` (`L1525`, `L1569`, `L1609`) and `false` at the 4th call site in `src/client/rustdoc_wrap.rs:745`.
     - Inside `classify_remote_link_codegen_val`, when `is_self_contained_wasm` is `true`, return `RemoteLinkCodegenAction::Disqualify` for `"linker"`, `"link-arg"`, `"link-args"`, and `"link-self-contained"` (so wasm crates with custom link args, explicit `-C linker=...`, or `-C link-self-contained=no` fall back cleanly locally instead of failing remotely or hitting coordinator `InvalidArgument`).

3. **`src/client/remote_link.rs`:**
   - Update `should_set_no_cache_for_remote_link`, `is_remote_link_target_eligible`, `should_prepare_base_sysroot`, `should_prepare_base_sysroot_opt`, `select_remote_link_mode`, and `select_remote_link_mode_opt` per the **Contracts** above.

4. **`src/client/shadow.rs`, `src/client/daemon.rs`, `src/client/rustdoc_wrap.rs`, and `src/client/wrap.rs`:**
   - In `src/client/shadow.rs`: add `require_self_contained_linking: bool` to `select_shadow_worker_host_for_link` (`L50`), filter out workers with `require_self_contained_linking && !w.supports_self_contained_linking` in the worker loop (`L68–74`), and update `select_shadow_worker_host` (`L138`) + unit test call sites (`L1456..L1767`) to pass `false` (plus add a new unit test verifying `require_self_contained_linking = true` filters out workers lacking `supports_self_contained_linking`).
   - In `src/client/daemon.rs`: add `#[serde(default)] require_self_contained_linking: bool` to `DaemonRequest::ResolveShadowHost` (`L541`), forward it in the server handler (`L6526`, `L6541`) to `select_shadow_worker_host_for_link`, and add `require_self_contained_linking: bool` to `DaemonClient::resolve_shadow_host_for_link` (`L14809`), updating `resolve_shadow_host` (`L14794`) and test call sites (`L33617`, `L33638`) to pass `false`. Also exclude `LinkMode::SelfContained` alongside `LinkMode::ClientVirtualSysroot` in `retry_without_tree_bundles` (`L9694`, `L9758`) so an optimistic cold-daemon request hitting an older coordinator does not waste a tree-bundle repack retry.
   - In `src/client/rustdoc_wrap.rs:1729`: pass `false` for `require_self_contained_linking`.
   - In `src/client/wrap.rs`:
     - Exclude `LinkMode::SelfContained` alongside `LinkMode::ClientVirtualSysroot` in `retry_without_tree_bundles` (`L3030`, `L3394`).
     - Update `should_stub_linked_binary` signature and call site (`L2532`, plus its unit tests) to accept `target_triple: &str` and return `false` for `is_self_contained_wasm_target(target_triple)`.
     - Update the shadow proc-macro eligibility predicate (`L2015–2039`):
       ```rust
       } else if resolved_deps.has_dylib_inputs
           && (!is_remote_link
               || ((crate::worker::toolchain::is_darwin_target(&target_triple)
                   || crate::worker::toolchain::is_self_contained_wasm_target(&target_triple))
                   && !classified.is_proc_macro_crate))
       ```
       and pass `is_remote_link && crate::worker::toolchain::is_self_contained_wasm_target(&target_triple)` as `require_self_contained_linking` to `dc.resolve_shadow_host_for_link(...)` so macOS clients only select shadow hosts on workers that actually advertise `supports_self_contained_linking = true`.
     - Update existing matrix test `should_set_no_cache_for_remote_link_matrix` (`L12666`) to include `Some(LinkMode::SelfContained)` (caches when `cache_linked_binaries && !client_no_cache`, skips when `!cache_linked_binaries` or `client_no_cache`).

### Tests
- `stub::tests::is_exec_stub_eligible_output_excludes_wasm`: verify `"app.wasm"` and `"deps/fuel_core_wasm_executor-abc.wasm"` with `is_executable = true` return `false`.
- `client::dag::tests::is_standard_os_runtime_lib_for_target_returns_false_for_wasm32`: verify `"c"` and `"m"` return `false` for `"wasm32-unknown-unknown"`.
- `client::classify::tests::wasm32_remote_link_disqualifies_link_arg_and_linker_but_allows_lto_and_strip`: verify `wasm32-unknown-unknown --crate-type bin` with `-C lto=true -C opt-level=3 -C codegen-units=1 -C panic=abort -C strip=symbols` classifies as `RemoteLinkable(Bin)`, while adding `-C link-arg=-s`, `-C link-args=--export=foo`, `-C linker=cc`, or `-C link-self-contained=no` (even when placed BEFORE `--target wasm32-unknown-unknown`) disqualifies remote linking.
- `client::shadow::tests::select_shadow_worker_host_for_link_filters_on_self_contained_linking`: verify `require_self_contained_linking = true` skips an `x86_64` worker with `supports_self_contained_linking = false` and picks an `aarch64` worker with `supports_self_contained_linking = true` (and returns `None` if no worker supports it).
- `client::wrap::tests::is_remote_link_target_eligible_gates_darwin_debuginfo_and_proc_macro`: add cases verifying `wasm32-unknown-unknown` from both `x86_64-unknown-linux-gnu` and `aarch64-apple-darwin` (even with `client_glibc = None`) returns `Ok(())` for `Bin` and `Cdylib`, and `Err("ineligible_remote_link_target")` for `Test` and `ProcMacro`.
- `client::wrap::tests::select_remote_link_mode_artifact_aware_precedence` & `select_remote_link_mode_opt_optimistic_on_unknown_and_respects_external_sysroot`: add `wasm32-unknown-unknown` cases verifying `should_prepare_base_sysroot* == false`, `select_remote_link_mode` returns `Some(LinkMode::SelfContained)` iff `!is_proc_macro && !requires_virtual_sysroot && has_self_contained_linking_worker`, and `None` when `has_self_contained_linking_worker == false` or `requires_virtual_sysroot == true`.
- `client::wrap::tests::should_set_no_cache_for_remote_link_matrix`: cover `Some(LinkMode::SelfContained)`.
- `client::wrap::tests::should_stub_linked_binary_matrix_excludes_cdylib_proc_macro_and_no_cache`: verify `ThinBinariesMode::All` + `RemoteLinkKind::Bin` + `"wasm32-unknown-unknown"` returns `false` while `"x86_64-unknown-linux-gnu"` returns `true`.

### Done When
```bash
SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib -- \
  is_exec_stub_eligible_output_excludes_wasm \
  is_standard_os_runtime_lib_for_target_returns_false_for_wasm32 \
  wasm32_remote_link \
  select_shadow_worker_host \
  daemon_resolve_shadow_host_for_link \
  is_remote_link_target_eligible \
  select_remote_link_mode \
  should_set_no_cache_for_remote_link \
  should_stub_linked_binary
```
passes with 0 failures.

### Commit
`feat(client): enable wasm32-unknown-unknown remote linking via LinkMode::SelfContained and exclude .wasm from thin stubs`

---

## Phase 4: End-to-End Integration Tests (`wasm32-unknown-unknown` Remote Linking & Bitcode `shard0` High-Memory OOM Retry)

### Goal
Verify both features end-to-end with real coordinator, worker, daemon, and `rustc` invocations.

### Edit
- `tests/wasm32_self_contained_remote_link_e2e.rs` (new)
- `tests/cpu_budget_and_cgroup_e2e.rs`

### Steps

1. **`tests/wasm32_self_contained_remote_link_e2e.rs` (new):**
   - Gate the file with `#![cfg(all(target_os = "linux", target_env = "gnu"))]` (matching `tests/cdylib_remote_link_e2e.rs:1` and `tests/m4_thin_binaries_e2e.rs:1`).
   - Model the real-cluster E2E harness on `tests/cdylib_remote_link_e2e.rs` + `tests/m4_thin_binaries_e2e.rs`, with three explicit requirements:
     - **Do NOT use `new_with_stable_fallback()`** (which forces `RUSTUP_TOOLCHAIN=stable`, where `wasm32-unknown-unknown` may not be installed). Instead, probe installed toolchains for `<sysroot>/lib/rustlib/wasm32-unknown-unknown/lib` and pass the resolved toolchain name to `ClientTestEnv::new(Some(tc_name))` so client and worker deterministically match even after `SANITIZED_ENV_VARS` strips `RUSTUP_TOOLCHAIN`. If no installed toolchain has `wasm32-unknown-unknown` stdlib, return early unless `SHARDC_REQUIRE_WASM32_E2E=1` is set (in which case panic).
     - Include `"SHARDC_THIN_BINARIES"` and `"SHARDC_CGU_SHARDING"` in `SANITIZED_ENV_VARS` (matching `tests/m4_thin_binaries_e2e.rs`).
     - Wait for worker readiness by polling `ClusterStatus` for `w.supports_self_contained_linking && w.toolchains.iter().any(|tc| tc.target_triples.iter().any(|t| t == "wasm32-unknown-unknown"))`.
   - **Test 1 (`wasm32_bin_and_cdylib_remote_link_caches_and_never_emits_exec_stub`):**
     - Build a tiny workspace with distinct target names (`wasm_bin` as `[[bin]]` and `wasm_cdylib` as `[lib] crate-type = ["cdylib"]`, e.g. in separate workspace members so Cargo emits unambiguous `wasm_bin.wasm` and `wasm_cdylib.wasm` and distinct `TraceRecord.crate_name` entries) targeting `wasm32-unknown-unknown` with `client.thin_target = true`, `client.thin_binaries = "all"`, `client.cache_linked_binaries = true`, and `client.cgu_sharding = false`, capturing `SHARDC_TRACE_FILE`.
     - Run 1 (cold): assert exit 0, trace shows `outcome == "remote_miss"` and `link_mode == Some("self_contained")` for both `wasm_bin` and `wasm_cdylib`, and both `wasm_bin.wasm` and `wasm_cdylib.wasm` under `target/shardc/wasm32-unknown-unknown/debug/` begin with the 4-byte WebAssembly magic `\0asm` (`b"\x00asm"`) — **NOT** `SHARDC_EXEC_STUB_V1`!
     - Run 2 (wipe `target/`, keep daemon + local AC): assert exit 0, trace shows `outcome == "remote_hit"` (`local_ac_hit == true`) and `link_mode == Some("self_contained")`, and `.wasm` outputs are byte-identical `\0asm` binaries.
     - Run 3 (wipe `target/`, set `SHARDC_CLIENT_LOCAL_AC_ENABLED=0` so coordinator Action Cache is exercised): assert exit 0, trace shows `outcome == "remote_hit"` (`local_ac_hit == false`) and `link_mode == Some("self_contained")`, and `.wasm` outputs are byte-identical `\0asm` binaries.
   - **Test 2 (`wasm32_link_arg_falls_back_locally`):**
     - Build `wasm_bin` targeting `wasm32-unknown-unknown` with `client.thin_target = true`, `client.cgu_sharding = false` (so nightly `try_client_assembler_sharding` cannot hijack `ShardableLocalLink`), and `RUSTFLAGS="-C link-arg=-s"`: assert exit 0, trace shows `outcome == "local_only"` and `link_mode == None`, and `wasm_bin.wasm` under `target/shardc/wasm32-unknown-unknown/debug/` begins with `\0asm`.
   - **Test 3 (`wasm32_falls_back_when_worker_lacks_self_contained_capability`):**
     - Spawn a mock coordinator advertising a single worker with `supports_self_contained_linking: false` (and `wasm32-unknown-unknown` target), run `wasm_bin` with `client.thin_target = true` and `client.cgu_sharding = false` (so client-assembler sharding cannot overwrite `fallback_reason`), and verify exit 0 and `fallback_reason == Some("no_compatible_link_worker")` with valid `\0asm` output.

2. **`tests/cpu_budget_and_cgroup_e2e.rs`:**
   - Add an E2E test (`bitcode_shard0_attempt0_floor_and_sharded_oom_retry_e2e`) using the existing mock-worker coordinator harness in `tests/cpu_budget_and_cgroup_e2e.rs`, explicitly overriding the harness defaults that disable bitcode sharding:
     - `cfg.coordinator.enable_bitcode_sharding = true` and `cfg.coordinator.cgu_shard_min_duration_ms = 0`
     - `tc.bitcode_sharding_supported = true` and `tc.llvm_targets = vec!["x86_64".to_string()]`
     - `req.allow_cgu_sharding = true` and include `"-C", "opt-level=2"` in `req.normalized_args` (since `analyze_bitcode_sharding` requires `opt-level` in `1 | 2 | 3 | s | z`)
     - Register a `4 GiB` worker (high speed) and a `16 GiB` worker (lower speed) + peer CGU worker.
     - Submit the bitcode-shardable crate -> verify `AssignJob` #1 lands on the `16 GiB` worker with `bitcode_shard_spec.is_some()` and `min_memory_bytes == HIGH_MEMORY_JOB_FLOOR_BYTES (8 GiB)`.
     - Reply with exit 137 + `shardc: compilation exceeded worker memory limit (8192 MiB)` -> verify `AssignJob` #2 stays `bitcode_shard_spec.is_some()` on the `16 GiB` worker with `min_memory_bytes == 16 GiB`, completes sharded, and succeeds end-to-end.

### Tests
- `wasm32_self_contained_remote_link_e2e::wasm32_bin_and_cdylib_remote_link_caches_and_never_emits_exec_stub`
- `wasm32_self_contained_remote_link_e2e::wasm32_link_arg_falls_back_locally`
- `wasm32_self_contained_remote_link_e2e::wasm32_falls_back_when_worker_lacks_self_contained_capability`
- `cpu_budget_and_cgroup_e2e::bitcode_shard0_attempt0_floor_and_sharded_oom_retry_e2e`

### Done When
```bash
SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent SHARDC_REQUIRE_WASM32_E2E=1 \
  cargo test --test wasm32_self_contained_remote_link_e2e
SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent \
  cargo test --test cpu_budget_and_cgroup_e2e bitcode_shard0_attempt0_floor_and_sharded_oom_retry_e2e
SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent \
  cargo test --test m4_thin_binaries_e2e --test cdylib_remote_link_e2e
```
All tests pass with 0 failures.

### Commit
`test(e2e): add wasm32 self-contained remote link and bitcode shard0 OOM retry E2E tests`
