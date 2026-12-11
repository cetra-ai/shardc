# Milestone 12 Plan: Pass-Through Official Cranelift Codegen Backend (`-Z codegen-backend=cranelift`)

## Summary

Enable safe, opt-in pass-through support for official Rust nightly `-Z codegen-backend=cranelift` (and explicit `-Z codegen-backend=llvm`) across the client classifier, coordinator validator, worker toolchain discovery and auto-install, scheduler matching, and E2E test suite. Distributed crate-level compilation, shared cloud caching (isolated automatically from LLVM via hashed `normalized_args`), zero-disk BwoB `./target`, remote `lld` / native linking, and `bwrap` Linux namespace sandboxing all work out of the box without any extra sandbox mounts. Intra-crate CGU plugin sharding is disabled whenever any explicit `-Z codegen-backend=...` flag is present (preventing last-wins override of the CGU plugin), and LLVM bitcode sharding is disabled whenever the effective backend is `cranelift`. Arbitrary `.so` backend paths, unknown backends (e.g. `gcc`), bare `-Z codegen-backend`, and uppercase spellings remain strictly rejected at both client and coordinator boundaries.

## Prerequisites

- Repo `main` at `c212ed3` (Milestone 11 complete, clean working tree).
- All Rust compilation and test execution runs on `big-server-vm` (never locally on `ragnarok`), using `flock /tmp/mr-big-build.lock`, `CARGO_TARGET_DIR=/home/sebastien/mr-m8a/target`, `PATH="/home/sebastien/.rustup/toolchains/1.99.1-x86_64-unknown-linux-gnu/bin:$HOME/.cargo/bin:$PATH"`, and unsetting `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER`, `RUSTUP_TOOLCHAIN`, and `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER`.
- `big-server-vm` already has `nightly-2026-11-03-x86_64-unknown-linux-gnu` with `rustc-codegen-cranelift-x86_64-unknown-linux-gnu` installed for real E2E verification.

## Read First

- `proto/shardc.proto` (`ToolchainInfo` L11–23, `InstallToolchain` L438–446)
- `src/action_key.rs` (`compute_action_key` L138–205, `analyze_cgu_sharding` L220–388, `analyze_bitcode_sharding` L411–669)
- `src/client/classify.rs` (Pass 2 `-Z` block L839–871, `shardable_disqualify_reason` L1617–1632, test L2459–2503)
- `src/client/daemon.rs` (`ClusterHostSnapshot::best_eligible_worker_speed` L1058–1136)
- `src/client/wrap.rs` (`shardc status` toolchain badges L2879–2912)
- `src/coordinator/validate.rs` (`validate_z_flag` L409–423, `-Z` dispatch L610–616, tests L860–996)
- `src/coordinator/state.rs` (`QueuedWaiter` L640–659, `RegistryInner::auto_install_history` L698, `insert_queue_waiter_locked` L1157–1209, `auto_install_history` retention L1359–1361 / L1625–1627 / L1703–1705, `try_assign_job_for_waiter_with_access` L1792–1872, `try_assign_bitcode_shard0_with_access` L2428–2464, `CanonicalToolchainKey` L2941–2992, `toolchain_matches_spec` / `worker_supports_parallel_frontend` / `worker_matches_spec` / `matches_requirements` / `waiter_matches_worker` L4103–4370)
- `src/coordinator/service.rs` (`run_execute_shards_task` L2998–3035, `InstallToolchain` dispatch L5485–5504)
- `src/worker/toolchain.rs` (`probe_lld_for_toolchain` L24–50, `probe_rustc_binary_in_dir` L170–218, `merge_into_existing` L222–249, `install_toolchain_blocking` L483–571, `try_install_rustc_dev_component` L573–584)
- `src/worker/runner.rs` (`InFlightInstallGuard` L1229–1240, `aggregate_toolchain_infos` L1493–1547, `in_flight_installs` L1898–1899, `InstallToolchain` handler L2411–2568, `find_matching_toolchain_inner` L4358–4425, error message L3722–3740)

## What It Is, and What It Is Not

**What works when M12 is done:**
- Users invoking Cargo / `rustc` on nightly with `-Z codegen-backend=cranelift` (or `-Zcodegen-backend=cranelift`, `-Z codegen_backend=cranelift`, or explicit `-Z codegen-backend=llvm` / `-Z codegen_backend=llvm`) compile remotely on Cranelift-capable workers, hit/populate the shared action cache (completely isolated from LLVM cache entries), keep `./target` thin under BwoB, and run safely inside `bwrap` (`linux-ns`).
- Multiple `-Z codegen-backend=...` flags follow exact `rustc` **last-wins** semantics (e.g. `-Z codegen-backend=cranelift -Z codegen-backend=llvm` resolves to `llvm` and does not require a Cranelift worker).
- Workers automatically detect installed `librustc_codegen_cranelift*.so`/`.dylib` under `<sysroot>/lib/rustlib/<host_triple>/codegen-backends/`, advertise `cranelift_supported` in `ToolchainInfo`, and when `auto_install_toolchains = true`, install the Cranelift rustup component on demand upon receiving `InstallToolchain { require_cranelift: true }`.
- When no online worker has Cranelift (and auto-install hasn't finished yet), the coordinator returns `UnavailableReason` (never scheduling Cranelift onto an LLVM-only worker), and the client falls back cleanly to local `rustc`.
- `shardc status` shows a `cranelift` badge on toolchains where `cranelift_supported == true`.

**What is out of scope:**
- `rustc_codegen_gcc` (`-Z codegen-backend=gcc`) and arbitrary `.so` backend plugins (`-Z codegen-backend=/path/to/foo.so`) — strictly rejected.
- Auto-injecting Cranelift (`SHARDC_BACKEND=cranelift`) — `shardc` only passes through what the user explicitly requests.
- Prewarming public crates with Cranelift — `extract_prewarm_spec_from_request` continues rejecting non-stable and `-Z` requests.
- Intra-crate sharding of Cranelift compilations (Cranelift does not emit LLVM bitcode and conflicts with the CGU plugin `-Z codegen-backend=<plugin.so>`).

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| D12-1 | **Strict pass-through allowlist (Option 1):** Allow only exact lowercase `"cranelift"` and `"llvm"` as values for `-Z codegen-backend=<val>` / `-Z codegen_backend=<val>` (both two-arg and attached forms). Reject arbitrary `.so` paths, bare `-Z codegen-backend`, empty values, uppercase spellings, and unknown backends (`gcc`, etc.) at both client classifier and coordinator validator. |
| D12-2 | **Last-wins semantics:** Match empirical `rustc` behavior when multiple `-Z codegen-backend=...` flags appear before `--`. Effective backend determines whether a Cranelift-capable worker is required and whether bitcode sharding is disabled (`Cranelift` disables bitcode sharding; explicit `Llvm` remains eligible for bitcode sharding). Any explicit `-Z codegen-backend=...` flag disables CGU plugin sharding (`analyze_cgu_sharding`, `shardable_disqualify_reason`, `run_execute_shards_task`) because plugin sharding prepends `-Z codegen-backend=<plugin.so>` before user args. |
| D12-3 | **Proto capability fields:** Add `bool cranelift_supported = 12;` to `ToolchainInfo` and `bool require_cranelift = 8;` to `InstallToolchain` (matching existing boolean capability fields in `proto/shardc.proto`, backward-compatible default `false`). Derive required backend from `ExecuteRequest.normalized_args` via a single shared helper in `src/action_key.rs` rather than duplicating it on `ExecuteRequest`. |
| D12-4 | **Worker discovery & auto-install:** Probe `<sysroot>/lib/rustlib/<host_triple>/codegen-backends/` for a file starting with `librustc_codegen_cranelift` and ending with `.so` or `.dylib`. On `InstallToolchain { require_cranelift: true }`, try `rustup component add rustc-codegen-cranelift --toolchain <spec>` and fall back to `rustc-codegen-cranelift-preview` before re-probing. |
| D12-5 | **No extra `bwrap` mounts:** `bwrap.rs` already read-only binds the full `rustc_sysroot`, which contains `lib/rustlib/<host_triple>/codegen-backends/librustc_codegen_cranelift*.so` and resolves its `$ORIGIN/../lib` dependencies inside the sysroot. |

## Versions

No new crate or external dependencies are added.

## Phase Dependency Graph

```text
Phase 12.1 (Proto + action_key parser/sharding guards + struct literal updates)
     │
     ├──────────────────────────────┐
     ▼                              ▼
Phase 12.2 (Client + Coordinator)   Phase 12.3 (Worker discovery, auto-install & matching)
     │                              │
     └──────────────┬───────────────┘
                    ▼
           Phase 12.4 (M12 E2E Tests)
```

- **Parallelizable:** Phase 12.2 and Phase 12.3 have completely disjoint **Edit** lists and run in parallel after Phase 12.1 merges.
- **No shared generated files** outside `proto/shardc.proto` (owned exclusively by Phase 12.1; `prost` regenerates inside `target/` via `build.rs`).

---

## Phase 12.1: Proto Contract, Shared Codegen-Backend Parser & Sharding Guards

**Goal:** Add `cranelift_supported` / `require_cranelift` proto fields, implement the shared `-Z codegen-backend=...` parser in `src/action_key.rs` with CGU/bitcode sharding guards, and update all existing `ToolchainInfo` and `InstallToolchain` struct literals so the workspace builds cleanly.

**Edit:**
- `proto/shardc.proto`
- `src/action_key.rs`
- `src/client/cargo_cmd.rs` (test struct literals only)
- `src/client/daemon.rs` (test struct literals only)
- `src/client/wrap.rs` (test struct literals only)
- `src/coordinator/service.rs` (L5488 `InstallToolchain` literal + test `ToolchainInfo` literals only)
- `src/coordinator/state.rs` (`CanonicalToolchainKey` L2941–2992 + test `ToolchainInfo` literals only)
- `src/worker/runner.rs` (test `ToolchainInfo` literals only)
- `src/worker/toolchain.rs` (L199 `probe_rustc_binary_in_dir` literal + test `ToolchainInfo`/`InstallToolchain` literals only)
- `tests/m3_cluster_e2e.rs`
- `tests/m4a_perf_pipelining_e2e.rs`
- `tests/m4a2_sched_opt_e2e.rs`
- `tests/m4b_cross_compile_e2e.rs`
- `tests/m7b_speed_ranking_and_timings_e2e.rs`
- `tests/m7c2_live_upload_relay_e2e.rs`
- `tests/m7c3_direct_lan_fetch_e2e.rs`
- `tests/m7e1_bitcode_sharding_e2e.rs`
- `tests/m7e2_bwob_bin_bitcode_sharding_e2e.rs`
- `tests/m8b_binary_action_cache_e2e.rs`
- `tests/m8d_cold_sharding_and_parallel_frontend_e2e.rs`
- `tests/m9a1_multitenant_auth_e2e.rs`
- `tests/m9a2_multitenant_storage_isolation_e2e.rs`
- `tests/m9b1_worker_sandbox_and_validation_e2e.rs`
- `tests/m9d_fair_share_quotas_and_metering_e2e.rs`
- `tests/m10a_tenant_policies_and_compile_ms_e2e.rs`
- `tests/m11_prewarm_and_cross_glibc_e2e.rs`

### Contracts

In `proto/shardc.proto`:
```protobuf
message ToolchainInfo {
  string rustc_release = 1;
  string commit_hash = 2;
  string commit_date = 3;
  string host_triple = 4;
  string llvm_version = 5;
  repeated string target_triples = 6;
  bool cgu_sharding_supported = 7;
  bool supports_sysroot_lld_linking = 8;
  bool bitcode_sharding_supported = 9;
  repeated string llvm_targets = 10;
  bool parallel_frontend_supported = 11;
  bool cranelift_supported = 12;
}
```
```protobuf
message InstallToolchain {
  string rustc_release = 1;
  string commit_hash = 2;
  string commit_date = 3;
  string host_triple = 4;
  string target_triple = 5;
  optional string rustup_toolchain_hint = 6;
  bool requires_host_abi = 7;
  bool require_cranelift = 8;
}
```

In `src/action_key.rs`:
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodegenBackend {
    Default,
    Llvm,
    Cranelift,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedCodegenBackend {
    pub effective: CodegenBackend,
    pub has_explicit_flag: bool,
}

/// Scans `args` up to `"--"` and extracts the effective `-Z codegen-backend=<val>`
/// (accepting `-Z <val>`, `-Z<val>`, and underscore spelling `codegen_backend`)
/// using `rustc`'s last-wins rule.
///
/// Only exact lowercase `"cranelift"` and `"llvm"` are recognized as valid backend
/// values; any `-Z codegen-backend...` occurrence still sets `has_explicit_flag = true`.
pub fn parse_effective_codegen_backend(args: &[String]) -> ParsedCodegenBackend {
    let mut effective = CodegenBackend::Default;
    let mut has_explicit_flag = false;
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            break;
        }
        let (z_val, step) = if arg == "-Z" {
            match args.get(i + 1) {
                Some(next) if next != "--" => (next.as_str(), 2),
                _ => {
                    i += 1;
                    continue;
                }
            }
        } else if let Some(rest) = arg.strip_prefix("-Z")
            && !rest.is_empty()
        {
            (rest, 1)
        } else {
            i += 1;
            continue;
        };

        let (raw_key, opt_val) = match z_val.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (z_val, None),
        };
        if raw_key.replace('_', "-") == "codegen-backend" {
            has_explicit_flag = true;
            match opt_val {
                Some("cranelift") => effective = CodegenBackend::Cranelift,
                Some("llvm") => effective = CodegenBackend::Llvm,
                _ => {}
            }
        }
        i += step;
    }
    ParsedCodegenBackend {
        effective,
        has_explicit_flag,
    }
}

pub fn request_requires_cranelift(req: &ExecuteRequest) -> bool {
    parse_effective_codegen_backend(&req.normalized_args).effective == CodegenBackend::Cranelift
}
```

### Steps

1. Add `bool cranelift_supported = 12;` to `ToolchainInfo` and `bool require_cranelift = 8;` to `InstallToolchain` in `proto/shardc.proto`.
2. Add `CodegenBackend`, `ParsedCodegenBackend`, `parse_effective_codegen_backend`, and `request_requires_cranelift` to `src/action_key.rs`.
3. In `src/action_key.rs`:
   - Near the top of `analyze_cgu_sharding` (right after the initial early-return check), call `parse_effective_codegen_backend(&req.normalized_args)`. If `has_explicit_flag` is `true`, return `ineligible()`.
   - Near the top of `analyze_bitcode_sharding` (right after the initial early-return check), if `request_requires_cranelift(req)` is `true`, return `ineligible()`. (Explicit `-Z codegen-backend=llvm` remains eligible for bitcode sharding.)
4. Update `CanonicalToolchainKey` in `src/coordinator/state.rs` (L2941–2992) to include `cranelift_supported: bool` in the struct, `from_proto`, and `to_proto`.
5. Add `cranelift_supported: false` to all non-`..Default::default()` `ToolchainInfo { ... }` literals in `src/` and `tests/` listed in **Edit**, and `require_cranelift: false` to all non-`..Default::default()` `InstallToolchain { ... }` literals in `src/coordinator/service.rs` (L5488) and `src/worker/toolchain.rs` (L1021, L1032). (Phase 12.2 will wire `require_cranelift: request_requires_cranelift(&req)` at `service.rs:5488`; Phase 12.3 will wire `probe_cranelift_for_toolchain` at `toolchain.rs:199`.)
6. Add unit tests in `src/action_key.rs`.

### Tests

In `src/action_key.rs`:
- `parse_effective_codegen_backend_handles_all_spellings_and_last_wins`: covers absent flag (`Default`, `false`), two-arg `-Z codegen-backend=cranelift`, attached `-Zcodegen-backend=cranelift`, underscore `-Z codegen_backend=cranelift`, explicit `-Z codegen-backend=llvm`, last-wins (`cranelift` then `llvm` -> `Llvm`; `llvm` then `cranelift` -> `Cranelift`), stops at `"--"`, ignores unrelated `-Z embed-metadata=no`, and does not classify uppercase `CRANELIFT` as `Cranelift`.
- `analyze_cgu_sharding_rejects_explicit_codegen_backend`: verifies a nightly request that is otherwise CGU-shardable becomes ineligible when either `-Z codegen-backend=cranelift` or `-Z codegen-backend=llvm` is present.
- `analyze_bitcode_sharding_rejects_cranelift_and_allows_explicit_llvm`: verifies a release request that is otherwise bitcode-shardable becomes ineligible when `-Z codegen-backend=cranelift` is present, remains eligible when `-Z codegen-backend=llvm` is present, and remains eligible when `-Z codegen-backend=cranelift -Z codegen-backend=llvm` (last-wins `llvm`) is present.
- `compute_action_key_separates_cranelift_from_llvm`: verifies two identical `ExecuteRequest`s differing only by `-Z codegen-backend=cranelift` produce distinct `action_key`s.

### Done When

On `big-server-vm` (via `flock /tmp/mr-big-build.lock`, `CARGO_TARGET_DIR=/home/sebastien/mr-m8a/target`, clean env without `RUSTC_WRAPPER`/`RUSTUP_TOOLCHAIN`):
- `cargo test --lib action_key` passes.
- `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

**Commit:** `proto, action_key: add cranelift capability fields and codegen-backend parser`

---

## Phase 12.2: Client Classification, Status Badge & Coordinator Validation/Scheduling

**Goal:** Allow `-Z codegen-backend=cranelift|llvm` through client classification and coordinator validation, guard all client/coordinator sharding and scheduling paths, propagate `require_cranelift` through `QueuedWaiter` and `InstallToolchain`, and display a `cranelift` badge in `shardc status`.

**Depends on:** Phase 12.1. Can run in parallel with Phase 12.3.

**Edit:**
- `src/client/classify.rs`
- `src/client/daemon.rs`
- `src/client/wrap.rs`
- `src/coordinator/validate.rs`
- `src/coordinator/state.rs`
- `src/coordinator/service.rs`

### Steps

1. **`src/client/classify.rs`:**
   - Track `let mut has_explicit_codegen_backend = false;` alongside `explicit_lto` / `linker_plugin_lto` before Pass 2.
   - In Pass 2 `-Z` block (L839–871), extend `allowed` to:
     ```rust
     let allowed = (key_norm == "embed-metadata"
         && opt_val.is_none_or(|v| {
             matches!(
                 v.to_ascii_lowercase().as_str(),
                 "yes" | "no" | "true" | "false" | "y" | "n" | "on" | "off"
             )
         }))
         || (key_norm == "codegen-backend" && matches!(opt_val, Some("cranelift" | "llvm")));
     if allowed && key_norm == "codegen-backend" {
         has_explicit_codegen_backend = true;
     }
     ```
     Note: do **not** lowercase `opt_val` for `codegen-backend` because `rustc` itself rejects uppercase `CRANELIFT`.
   - In `shardable_disqualify_reason` (L1617–1632), add a branch before `else { None }`:
     ```rust
     } else if has_explicit_codegen_backend {
         Some("cgu sharding unsupported with explicit -Z codegen-backend")
     ```
     so `ShardableLocalLink` never prepends `-Z codegen-backend=<plugin.so>` ahead of user `-Z codegen-backend=...`.
   - Update existing test `classify_allows_cargo_z_embed_metadata_and_rejects_other_z_flags` (L2491): replace the rejected `-Z codegen-backend=cranelift` case with rejected `-Z codegen-backend=gcc` and `-Z codegen-backend=/tmp/evil.so` and add dedicated positive/negative Cranelift classification tests.

2. **`src/client/daemon.rs`:**
   - In `ClusterHostSnapshot::best_eligible_worker_speed` (L1058–1136):
     - Compute `let require_cranelift = crate::action_key::request_requires_cranelift(req);`.
     - Inside `w.toolchains.iter().any(|tc| { ... })` (L1114–1126), add `&& (!require_cranelift || tc.cranelift_supported)`.

3. **`src/client/wrap.rs`:**
   - In `shardc status` toolchain badge formatting (L2891–2898), append:
     ```rust
     if tc.cranelift_supported {
         badges.push_str(", cranelift");
     }
     ```

4. **`src/coordinator/validate.rs`:**
   - In `validate_z_flag` (L409–423), extend `allowed` to:
     ```rust
     let allowed = (key_norm == "embed-metadata" && opt_val.is_none_or(is_bool_flag_value))
         || (key_norm == "codegen-backend" && matches!(opt_val, Some("cranelift" | "llvm")));
     ```
     Verify existing tests L860 (`-gZ codegen-backend=evil.so`) and L894 (`-Z codegen-backend=evil.so`) still fail as expected.

5. **`src/coordinator/state.rs`:**
   - Add `require_cranelift: bool` to `QueuedWaiter` (L640–659).
   - Change `RegistryInner::auto_install_history` (L698) from `HashMap<(String, String, String), Instant>` to `HashMap<(String, String, String, bool), Instant>` = `(worker_id, commit_hash, target_triple, require_cranelift)`. Update the three `.retain(...)` tuple destructures at L1361, L1627, L1705 from `|(wid, _, _), _|` to `|(wid, _, _, _), _|`, and update the key construction at L1857–1861 to `(w.worker_id.clone(), req.rustc_commit_hash.clone(), req.target_triple.clone(), crate::action_key::request_requires_cranelift(req))`.
   - In `insert_queue_waiter_locked` (L1157–1209), compute `let require_cranelift = crate::action_key::request_requires_cranelift(req);` and store it in `QueuedWaiter`.
   - Add `require_cranelift: bool` parameter to `toolchain_matches_spec` (L4104–4130) and check `&& (!require_cranelift || tc.cranelift_supported)`.
   - In `worker_supports_parallel_frontend` (L4132–4169), compute `let require_cranelift = crate::action_key::request_requires_cranelift(req);` and pass it into `toolchain_matches_spec`.
   - Add `require_cranelift: bool` parameter to `worker_matches_spec` (L4172–4239) and pass it into `toolchain_matches_spec`.
   - Update all callers of `worker_matches_spec`:
     - `try_assign_bitcode_shard0_with_access` (L2433): pass `crate::action_key::request_requires_cranelift(req)`.
     - `matches_requirements` (L4312–4337): compute `let require_cranelift = crate::action_key::request_requires_cranelift(req);` and pass it.
     - `waiter_matches_worker` (L4347–4369): pass `waiter.require_cranelift`.

6. **`src/coordinator/service.rs`:**
   - In `run_execute_shards_task` (L2998–3035), right after the `rustc_commit_hash` check (L3027), add:
     ```rust
     if crate::action_key::parse_effective_codegen_backend(&base_req.normalized_args)
         .has_explicit_flag
     {
         let _ = send_execute_shards_event(
             &tx,
             execute_shards_event::Event::UnavailableReason(
                 "cgu sharding unsupported with explicit -Z codegen-backend".to_string(),
             ),
         )
         .await;
         return;
     }
     ```
   - At L5488 (`InstallToolchain { ... }`), set `require_cranelift: crate::action_key::request_requires_cranelift(&req)`.

### Tests

- In `src/client/classify.rs`:
  - `classify_allows_official_cranelift_and_llvm_z_codegen_backend_and_rejects_others`: accepts `-Z codegen-backend=cranelift`, `-Zcodegen-backend=cranelift`, `-Z codegen_backend=cranelift`, `-Z codegen-backend=llvm`, combined with `-Z embed-metadata=no`; rejects `-Z codegen-backend=gcc`, `-Z codegen-backend=/tmp/evil.so`, `-Z codegen-backend=CRANELIFT`, `-Z codegen-backend`, `-Z codegen-backend=`.
  - `classify_disables_shardable_local_link_with_explicit_codegen_backend`: verifies both linkable classification paths when `-Z codegen-backend=cranelift` or `-Z codegen-backend=llvm` is present:
    1. A remote-link-eligible `--crate-type bin` transitions from `Classification::RemoteLinkable { shardable_fallback: Some(_), .. }` (without the flag) to `Classification::RemoteLinkable { shardable_fallback: None, .. }` (with either `cranelift` or `llvm`).
    2. A `--crate-type cdylib` (or `--crate-type bin -C linker=cc`) transitions from `Classification::ShardableLocalLink(_)` (without the flag) to `Classification::LocalOnly { reason, .. }` with reason `"cgu sharding unsupported with explicit -Z codegen-backend"`.
- In `src/client/daemon.rs`:
  - `cluster_host_snapshot_best_eligible_worker_speed_respects_cranelift`: faster worker has `cranelift_supported: false`, slower worker has `cranelift_supported: true`; Cranelift request returns slower worker's speed, LLVM / last-wins-LLVM request returns faster worker's speed, and when no worker supports Cranelift returns `None`.
- In `src/client/wrap.rs`:
  - `status_formatting_includes_cranelift_badge`: verifies `cranelift` badge appears iff `cranelift_supported == true`.
- In `src/coordinator/validate.rs`:
  - `validate_allows_cranelift_and_llvm_and_rejects_paths_and_unknown_backends`: accepts two-arg, attached, and underscore forms for `"cranelift"` and `"llvm"`; rejects `"evil.so"`, `"/usr/lib/foo.so"`, `"gcc"`, `"CRANELIFT"`, `""`, and bare `"-Z", "codegen-backend"`.
- In `src/coordinator/state.rs`:
  - `scheduler_routes_cranelift_only_to_cranelift_capable_worker_and_triggers_separate_auto_install`: verifies Cranelift job skips non-Cranelift worker, returns `NoEligibleWorker` with `auto_install_targets` containing an `auto_install_toolchains=true` worker even if an LLVM auto-install is already in cooldown for `(worker_id, commit_hash, target_triple, false)`, queues waiters with `require_cranelift = true` that only wake when a `cranelift_supported = true` worker arrives/updates, and routes to the Cranelift worker once registered.
  - `canonical_toolchain_key_preserves_cranelift_supported`: verifies anonymized `cluster_status` does not merge `cranelift_supported: true` and `false` toolchains.

### Done When

On `big-server-vm`:
- `cargo test --lib client::classify` passes.
- `cargo test --lib client::daemon::tests::cluster_host_snapshot_best_eligible_worker_speed` passes.
- `cargo test --lib client::wrap::tests::status_formatting` passes.
- `cargo test --lib coordinator::validate` passes.
- `cargo test --lib coordinator::state` passes.
- `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

**Commit:** `client, coordinator: allowlist cranelift codegen backend and schedule by capability`

---

## Phase 12.3: Worker Cranelift Discovery, Auto-Install & Toolchain Matching

**Goal:** Probe `librustc_codegen_cranelift` during worker toolchain discovery, aggregate and propagate `cranelift_supported`, install the Cranelift component on demand for `InstallToolchain { require_cranelift: true }`, and enforce `cranelift_supported` in worker-side toolchain matching.

**Depends on:** Phase 12.1. Can run in parallel with Phase 12.2.

**Edit:**
- `src/worker/toolchain.rs`
- `src/worker/runner.rs`

### Contracts & Delicate Bodies

In `src/worker/toolchain.rs`:
```rust
/// Returns `true` if `<sysroot>/lib/rustlib/<host_triple>/codegen-backends/` contains
/// a Cranelift codegen backend shared library (`librustc_codegen_cranelift*.so` or `.dylib`).
pub fn probe_cranelift_for_toolchain(sysroot: &Path, host_triple: &str) -> bool {
    let dir = sysroot
        .join("lib")
        .join("rustlib")
        .join(host_triple)
        .join("codegen-backends");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            return false;
        };
        name_str.starts_with("librustc_codegen_cranelift")
            && (name_str.ends_with(".so") || name_str.ends_with(".dylib"))
            && entry.path().is_file()
    })
}

/// Best-effort installation of the Cranelift codegen backend component for a rustup nightly toolchain.
/// Tries `rustc-codegen-cranelift` first, then falls back to `rustc-codegen-cranelift-preview`.
pub fn try_install_cranelift_component(tc_name: &str) -> bool {
    if !validate_toolchain_spec(tc_name) {
        return false;
    }
    for component in ["rustc-codegen-cranelift", "rustc-codegen-cranelift-preview"] {
        let ok = Command::new("rustup")
            .args(["component", "add", component, "--toolchain", tc_name])
            .output()
            .map(|out| out.status.success())
            .unwrap_or(false);
        if ok {
            return true;
        }
    }
    false
}
```

### Steps

1. **`src/worker/toolchain.rs`:**
   - Add `probe_cranelift_for_toolchain` and `try_install_cranelift_component`.
   - In `probe_rustc_binary_in_dir` (L184–211), compute `let cranelift_supported = probe_cranelift_for_toolchain(&sysroot_path, &host_triple);` and set `cranelift_supported` on `ToolchainInfo`.
   - In `merge_into_existing` (L222–249), add `existing.info.cranelift_supported |= tc.info.cranelift_supported;`.
   - In `install_toolchain_blocking` (L483–571), after `populate_installed_targets(&mut tc, &spec);` and verifying `tc.info.target_triples.contains(&req.target_triple)`:
     - If `req.require_cranelift && !tc.info.cranelift_supported`:
       1. Call `try_install_cranelift_component(&spec)`.
       2. Derive `sysroot_path` from `tc.rustc_bin.parent().and_then(Path::parent)` (since `probe_rustc_binary_in_dir` sets `direct_bin = sysroot_path.join("bin").join("rustc")`).
       3. Re-probe `tc.info.cranelift_supported = sysroot_path.is_some_and(|s| probe_cranelift_for_toolchain(s, &tc.info.host_triple));`.
     - Require `!req.require_cranelift || tc.info.cranelift_supported` before returning `Ok(Some(tc))`; otherwise `continue` to the next candidate.

2. **`src/worker/runner.rs`:**
   - In `aggregate_toolchain_infos` (L1506–1512), add `aggregated[idx].cranelift_supported |= tc.info.cranelift_supported;`.
   - Update `InFlightInstallGuard` (L1229–1240) and `in_flight_installs` (L1898–1899) key type from `(String, String)` to `(String, String, bool)` = `(commit_hash, target_triple, require_cranelift)`.
   - In the `InstallToolchain` message handler (L2421–2461):
     - In `already_installed` (L2423–2432), add `&& (!req.require_cranelift || tc.info.cranelift_supported)`.
     - Construct `key = (req.commit_hash.clone(), req.target_triple.clone(), req.require_cranelift)`.
   - In `handle_assigned_job` (around L3659–3668, alongside the existing `shard_spec` / `bitcode_shard_spec` defense-in-depth checks), add:
     - If `shard_spec.is_some() && crate::action_key::parse_effective_codegen_backend(&req.normalized_args).has_explicit_flag`, call `remove_cancel` + `send_job_error` (`"cgu sharding unsupported with explicit -Z codegen-backend"`) and return.
     - If `bitcode_shard_spec.is_some() && crate::action_key::request_requires_cranelift(&req)`, call `remove_cancel` + `send_job_error` (`"bitcode sharding unsupported with cranelift codegen backend"`) and return.
   - In `find_matching_toolchain_inner` (L4358–4425):
     - Compute `let require_cranelift = crate::action_key::request_requires_cranelift(req);`.
     - Inside `matches`, add `&& (!require_cranelift || tc.info.cranelift_supported)`.
   - In the `no matching toolchain` error format at L3728, include `cranelift_required={}` (`crate::action_key::request_requires_cranelift(&req)`).

### Tests

- In `src/worker/toolchain.rs`:
  - `probe_cranelift_for_toolchain_detects_so_and_dylib_and_ignores_unrelated`: creates temp sysroot dirs with `librustc_codegen_cranelift-1.101.0-nightly.so` (`true`), `librustc_codegen_cranelift-1.101.0-nightly.dylib` (`true`), unrelated `.so` (`false`), missing dir (`false`), and subdirectory named `librustc_codegen_cranelift.so` (`false` because not a regular file).
  - `merge_into_existing_ors_cranelift_supported`: verifies merging a toolchain with `cranelift_supported: true` into an existing one with `false` sets `cranelift_supported = true`.
  - `try_install_cranelift_component_rejects_invalid_toolchain_spec`: verifies specs with whitespace / `..` / shell metacharacters return `false` without invoking `rustup`.
- In `src/worker/runner.rs`:
  - `aggregate_toolchain_infos_ors_cranelift_supported`: verifies two entries sharing `(rustc_release, commit_hash, host_triple, llvm_version)` OR their `cranelift_supported` flags.
  - `find_matching_toolchain_enforces_cranelift_supported`: verifies a Cranelift request matches only a toolchain with `cranelift_supported: true`, rejects one with `cranelift_supported: false`, and an LLVM / last-wins-LLVM request matches a toolchain with `cranelift_supported: false`.

### Done When

On `big-server-vm`:
- `cargo test --lib worker::toolchain` passes.
- `cargo test --lib worker::runner::tests` passes.
- `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

**Commit:** `worker: probe, auto-install, and match cranelift codegen backend`

---

## Phase 12.4: End-to-End Integration Tests (`tests/m12_cranelift_backend_e2e.rs`)

**Goal:** Verify real nightly Cranelift remote compilation, `bwrap` sandbox execution, action cache hit + LLVM cache isolation, capability-based routing + `InstallToolchain { require_cranelift: true }`, and security / `ExecuteShards` rejection end to end.

**Depends on:** Phases 12.2 and 12.3 merged.

**Edit:**
- `tests/m12_cranelift_backend_e2e.rs` (new file)

### Steps

1. Create `tests/m12_cranelift_backend_e2e.rs` using **legacy LAN mode (`coordinator.multi_tenant = false`, plain HTTP on `127.0.0.1:0`)** so `InstallToolchain` auto-install triggers cleanly (remember `AuthPrincipal::Tenant` has `allow_auto_install: false` in multi-tenant mode). Follow `tests/m3_cluster_e2e.rs` / `tests/m4b_cross_compile_e2e.rs` for the coordinator and fake-worker gRPC harness, and `tests/m9b1_worker_sandbox_and_validation_e2e.rs` only for `probe_bwrap_sandbox(None)` + `SANDBOX_MODE_LINUX_NS` worker config.
2. Add a small test helper `find_installed_cranelift_nightly()` that discovers toolchains via `shardc::worker::toolchain::discover_toolchains` and returns the first `DiscoveredToolchain` with `tc.info.cranelift_supported == true` (returning `None` if the host has no Cranelift nightly installed). When `None`, Test 1 prints a clear `SKIP: no nightly toolchain with rustc-codegen-cranelift installed` notice and returns early; verify via `-- --nocapture` on `big-server-vm` that `nightly-2026-11-03` is found and Test 1 runs in full.
3. Implement the 3 integration tests below.

### Tests

1. `m12_cranelift_real_remote_compile_cache_hit_and_llvm_isolation`:
   - Locates an installed Cranelift nightly toolchain via `find_installed_cranelift_nightly()`.
   - Starts a legacy-mode coordinator + real worker (`run_worker_with_shutdown(&worker_cfg, shutdown_rx)`) with `worker_cfg.worker.sandbox_mode` set to `SANDBOX_MODE_LINUX_NS.to_string()` when `probe_bwrap_sandbox(None).is_ok()` (falling back to `SANDBOX_MODE_NONE.to_string()` only if `bwrap` is unavailable on the host). Polls `get_cluster_status` until the worker registers with a `ToolchainInfo` matching `tc.info.commit_hash` and `cranelift_supported == true`.
   - Compiles a small Rust `rlib` crate remotely with `-Z codegen-backend=cranelift` (`--emit=dep-info,metadata,link`). Collects all `ExecuteEvent`s from the stream:
     - Asserts `saw_accepted_job_id == true` (cache miss executed on worker), `Completed(result)` has `result.exit_code == 0`, non-empty `.rlib` output, `!ev.is_sharded && !ev.was_sharded`, and `ClusterStatus.action_cache_misses` incremented by 1.
   - Submits the exact same Cranelift request a second time:
     - Asserts `saw_accepted_job_id == false`, `ev.remote_duration_ms == 0`, `result.exit_code == 0`, identical output digests, and `ClusterStatus.action_cache_hits` incremented by 1.
   - Submits the same crate on the same nightly toolchain **without** `-Z codegen-backend=cranelift` (default LLVM):
     - Asserts `saw_accepted_job_id == true` (cache miss, proving Cranelift and LLVM never collide in the action cache), `result.exit_code == 0`, and `ClusterStatus.action_cache_misses` incremented again.
2. `m12_cranelift_capability_routing_and_auto_install_trigger`:
   - Starts a coordinator with a fake worker stream `w-llvm` (`cranelift_supported: false`, `auto_install_toolchains: true`, `speed_score: 10.0`).
   - Sends a `-Z codegen-backend=cranelift` request; asserts coordinator emits `UnavailableReason` (does NOT assign job to `w-llvm`) AND sends `InstallToolchain { require_cranelift: true, .. }` to `w-llvm`.
   - Connects a second fake worker stream `w-clif` (`cranelift_supported: true`, `speed_score: 2.0`).
   - Sends a `-Z codegen-backend=cranelift` request; asserts job is assigned to `w-clif` (never `w-llvm`).
   - Sends a `-Z codegen-backend=cranelift -Z codegen-backend=llvm` (last-wins LLVM) request; asserts job is assigned to the faster `w-llvm`.
3. `m12_cranelift_rejects_evil_backends_and_execute_shards`:
   - Against a live coordinator gRPC service:
     - Sends `ExecuteRequest`s with `-Z codegen-backend=/tmp/evil.so`, `-Z codegen-backend=CRANELIFT`, `-Z codegen-backend=gcc`, and bare `-Z codegen-backend`; asserts every one fails with `tonic::Code::InvalidArgument`.
     - Sends `ExecuteShardsRequest` with `base_request` carrying `-Z codegen-backend=cranelift` and another carrying `-Z codegen-backend=llvm`; asserts both return `execute_shards_event::Event::UnavailableReason` mentioning `codegen-backend`.

### Done When

On `big-server-vm`:
- `cargo test --test m12_cranelift_backend_e2e -- --nocapture` passes (all 3 tests run and pass, including real `bwrap` + `nightly-2026-11-03` Cranelift compile).
- `cargo test --lib` passes.
- `cargo test --test m9b1_worker_sandbox_and_validation_e2e --test m11_prewarm_and_cross_glibc_e2e` passes.
- `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

**Commit:** `tests: add M12 cranelift backend end-to-end tests`
