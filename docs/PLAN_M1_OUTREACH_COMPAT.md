# Plan: Milestone 1 — SurrealDB & Fuel Core Compatibility Polish

This plan implements Milestone 1 of `docs/DESIGN_THIN_TARGET_AND_COMPAT.md`: (1) supporting ancestor workspace manifest staging (`ws_manifest/Cargo.toml`) + `CARGO=/__shardc__/bin/shardc-cargo-locate` together with `real_manifest_dir_mount` (gated by a new `supports_real_ws_manifest` worker capability and a keyed `ExecuteRequest.real_ws_manifest_root` field, plus `cwd == /__shardc__/src` fallback in `shardc-cargo-locate`), unblocking `surrealdb-core`; and (2) adding a soft higher-memory worker preference and an `8 GiB` Attempt-0 memory floor (clamped only when `max_job_memory_bytes > 0`) for LTO / `linker-plugin-lto` / optimizing `codegen-units=1` compilations, unblocking `fuel_core` on Attempt 0 without OOM retries or noisy alerts.

## Prerequisites

- Base branch: `main` at `5af0543` or later (independent of Milestone 2).
- Toolchain: stable `rustc` / `cargo` (e.g. `1.99.1`) on Linux x86_64 with `bwrap` available for `linux-ns` E2E tests.
- Work in a git worktree under `.claude/worktrees/<name>` on a dedicated branch; never edit the primary checkout directly.

## Read first

- `docs/DESIGN_THIN_TARGET_AND_COMPAT.md` §2.2A–B, §3 (M1 rows), §5 (Milestone 1).
- `proto/shardc.proto` lines 244–266 (`WorkerSummary`), 352–386 (`ExecuteRequest`), 539–566 (`WorkerRegister`).
- `src/guest_proto.rs` lines 198–219 (`GuestCapabilities`), 300–337 (`RunRustcJobRequest`).
- `src/action_key.rs` lines 185–210, 340–385, 515–595, 725–835 (`can_stage_ws_manifest_for_rel`, `requested_manifest_dir_mount`, `compute_action_key`, `scan_codegen_flags_until_dashdash`, `is_off_value`).
- `src/coordinator/validate.rs` lines 35–85, 190–245, 300–348 (`validate_real_manifest_dir_mount_path`, `mount_paths_overlap`, `validate_ws_manifest_manifest`).
- `src/coordinator/state.rs` lines 633–670, 899–925, 1889–2185, 3070–3425, 3930–3975, 4580–4605, 4770–4895, 7305–7410, 7490–7985.
- `src/coordinator/service.rs` lines 7420–7645, 7905–7930, 8460–8495.
- `src/worker/cargo_locate.rs` lines 65–240, `src/worker/bwrap.rs` lines 19–55, 1170–1395, `src/worker/executor.rs` lines 196–215, 2510–2560, 2820–2865, `src/worker/runner.rs` lines 3730–3755, 6580–6610, 7445–7485, `src/worker/vm_exec.rs` lines 260–290, 450–475, `src/guest/init.rs` lines 635–650, `src/guest/worker.rs` lines 1045–1065, 1330–1360.
- `src/client/daemon.rs` lines 830–865, 1320–1415, 1515–1605, 6060–6080, 13600–13640.
- `src/client/wrap.rs` lines 2590–2680, 3330–3570, 3850–3945, `src/client/remote_exec.rs` lines 1605–1700, 1825–1855, `src/client/rustdoc_wrap.rs` lines 1980–2190, 2460–2595.

## What it is, and what it is not

- **What works when done:**
  - Workspace crates using BOTH `env!("CARGO_MANIFEST_DIR")` (`real_manifest_dir_mount`) AND `proc-macro-crate` / `[workspace.dependencies]` (e.g. `surrealdb-core`) mount `{real_ws_root}/Cargo.toml` read-only + `CARGO=/__shardc__/bin/shardc-cargo-locate` inside `linux-ns` and `kvm-microvm` workers, with strict ancestor + file-level overlap validation and `cwd == /__shardc__/src` fallback in `shardc-cargo-locate`.
  - LTO, `linker-plugin-lto`, and optimizing `codegen-units=1` crates (e.g. `fuel_core`) softly prefer higher-memory workers and receive an `8 GiB` Attempt-0 memory floor (clamped to `assigned_max_job_memory_bytes` when `> 0`) without hard-excluding smaller workers, bypassing `local_idle_slots`, or suppressing `auto_install_targets`.
- **What is out of scope:**
  - `OUT_DIR` hygiene / `128 MiB` source cap (Milestone 2, developed in parallel).
  - Client local CAS, overlay hydration, and thin-binary stubs (Milestones 3a, 3b, 4).

## Decisions this plan relies on

| ID | Summary |
|---|---|
| D1 | Add `WorkerRegister.supports_real_ws_manifest = 23`, `WorkerSummary.supports_real_ws_manifest = 21`, `ExecuteRequest.real_ws_manifest_root = 31`, `GuestCapabilities.supports_real_ws_manifest = 11`, and `RunRustcJobRequest.real_ws_manifest_root = 19`. |
| D2 | Hash `req.real_ws_manifest_root` in `compute_action_key` **only when non-empty** (with domain tag `"real-ws-manifest-root"`) so all existing action keys stay bit-identical when empty. |
| D3 | File-level overlap validation checks `{real_ws_root}/Cargo.toml` (not directory `{real_ws_root}`) against `real_out_dir_mount` and `mounted_ro`, because `real_manifest_dir_mount` and `real_out_dir_mount` (`{ws_root}/target/...`) are descendants of `{real_ws_root}`. |
| D4 | When `ws_manifest/Cargo.toml` is mounted at `{real_ws_root}/Cargo.toml`, `PathMapping::ws_manifest_host_path` MUST be `None` (no `/__shardc__/ws/Cargo.toml` dep-info remapping needed). |
| D5 | In `shardc-cargo-locate`, replace `cwd` with `CARGO_MANIFEST_DIR` as the base directory whenever `lexical_normalize(cwd) == "/__shardc__/src"` and `CARGO_MANIFEST_DIR` is a non-canonical absolute path — handling both absent and relative `--manifest-path` without calling `canonicalize`. |
| D6 | Soft high-memory preference (`prefer_high_memory: bool`) is a separate parameter from hard `min_job_memory_bytes` so Attempt 0 never hard-filters workers, never bypasses `local_idle_slots`, and never suppresses `auto_install_targets`. `HIGH_MEMORY_JOB_FLOOR_BYTES = 8 GiB` is clamped to `assigned_max_job_memory_bytes` only when `assigned_max_job_memory_bytes > 0`. On OOM fallback, `failed_limit` takes `.max(assigned_min_memory_bytes)` so escalation never regresses below `8 GiB`. |

## Versions

No new crate dependencies are added.

## Phase dependency graph

```
Phase 1 (Proto + Coord + Worker real_ws_manifest & cargo_locate) ──┬──▶ Phase 2 (Client real_ws_manifest wiring + E2E)
                                                                    └──▶ Phase 3 (Attempt-0 LTO/CGU=1 soft preference + 8 GiB floor + E2E)
```

- **Wave 1:** Phase 1 lands proto + coordinator validation/scheduling + worker/KVM staging + mechanical struct literal updates.
- **Wave 2 (parallel):** Phase 2 (`src/client/{daemon,wrap,remote_exec,rustdoc_wrap}.rs`, `tests/remote_manifest_dir_mount_e2e.rs`) and Phase 3 (`src/action_key.rs`, `src/config.rs`, `src/coordinator/{state,service}.rs`, `tests/cpu_budget_and_cgroup_e2e.rs`) have 100% disjoint **Edit** lists and run concurrently!

---

## Phase 1: Proto, coordinator validation/capability, worker/KVM real-ws-manifest staging & `cargo_locate` cwd fallback

**Goal:** Add `supports_real_ws_manifest` and `real_ws_manifest_root` across protobuf, action key, coordinator validation/scheduling, `linux-ns`/`kvm-microvm` workers, and `shardc-cargo-locate`.

**Edit:**
- `proto/shardc.proto`
- `src/guest_proto.rs`
- `src/action_key.rs`
- `src/coordinator/validate.rs`
- `src/coordinator/state.rs`
- `src/coordinator/service.rs` *(mechanical `WorkerRegister` / `ExecuteRequest` test literals only)*
- `src/worker/cargo_locate.rs`
- `src/worker/bwrap.rs`
- `src/worker/executor.rs`
- `src/worker/runner.rs`
- `src/worker/vm_exec.rs`
- `src/worker/vm_driver.rs` *(mechanical `GuestCapabilities` test literal)*
- `src/worker/vm_pool.rs` *(mechanical `GuestCapabilities` test literal)*
- `src/worker/guest_client.rs` *(mechanical `RunRustcJobRequest` test literals)*
- `src/guest/init.rs`
- `src/guest/worker.rs`
- `src/client/daemon.rs` *(mechanical `WorkerSummary` / `ExecuteRequest` test literals only)*
- `src/client/wrap.rs` *(mechanical `WorkerSummary` / `ExecuteRequest` literals only)*
- `src/client/rustdoc_wrap.rs` *(mechanical `ExecuteRequest` literal only)*
- `src/client/cargo_cmd.rs` *(mechanical `WorkerSummary` test literals)*
- `src/client/doctor/mod.rs` *(mechanical `WorkerSummary` test literals)*
- `src/client/doctor/workspace.rs` *(mechanical `WorkerSummary` test literal)*
- `src/client/shadow.rs` *(mechanical `WorkerSummary` / `ExecuteRequest` literals)*
- Exhaustive test literal updates in `tests/`:
  - `tests/cgroup_memory_and_pids_e2e.rs`
  - `tests/cpu_budget_and_cgroup_e2e.rs`
  - `tests/m3_cluster_e2e.rs`
  - `tests/m4a_perf_pipelining_e2e.rs`
  - `tests/m4a2_sched_opt_e2e.rs`
  - `tests/m4b_cross_compile_e2e.rs`
  - `tests/m5a2_remote_rlib_sharding_e2e.rs`
  - `tests/m6a1_tree_bundles_e2e.rs`
  - `tests/m7b_speed_ranking_and_timings_e2e.rs`
  - `tests/m7c1_streaming_cas_e2e.rs`
  - `tests/m7c2_live_upload_relay_e2e.rs`
  - `tests/m7c3_direct_lan_fetch_e2e.rs`
  - `tests/m7e1_bitcode_sharding_e2e.rs`
  - `tests/m8d_cold_sharding_and_parallel_frontend_e2e.rs`
  - `tests/m9a2_multitenant_storage_isolation_e2e.rs`
  - `tests/m9b1_worker_sandbox_and_validation_e2e.rs`
  - `tests/m9b2_bitcode_sandbox_e2e.rs`
  - `tests/m9d_fair_share_quotas_and_metering_e2e.rs`
  - `tests/m10a_tenant_policies_and_compile_ms_e2e.rs`
  - `tests/m11_prewarm_and_cross_glibc_e2e.rs`
  - `tests/m11a_graceful_drain_and_burst_e2e.rs`
  - `tests/m13a_dual_host_proc_macro_e2e.rs`
  - `tests/m13b1_sysroot_abstraction_e2e.rs`
  - `tests/m13b2_darwin_macho_linking_e2e.rs`
  - `tests/m13d_macos_polish_and_dsym_e2e.rs`
  - `tests/m14a_remote_clippy_e2e.rs`
  - `tests/m14b2_rustdoc_backend_e2e.rs`
  - `tests/m14c_macos_rustdoc_doctor_telemetry_e2e.rs`
  - `tests/path_leak_and_ws_layout_e2e.rs`
  - `tests/phase_b1_tenant_protocol_and_affinity_e2e.rs`
  - `tests/phase_b3a_guest_agent_e2e.rs`
  - `tests/phase_b3b_guest_streaming_and_bitcode_e2e.rs`
  - `tests/phase_b4a_vmm_launcher_and_driver_e2e.rs`
  - `tests/phase_b4b_vm_pool_and_kvm_e2e.rs`
  - `tests/trial_budget_e2e.rs`

**Contracts:**

In `proto/shardc.proto`:
```protobuf
message WorkerSummary {
  ...
  bool supports_ws_manifest = 20;
  bool supports_real_ws_manifest = 21;
}

message ExecuteRequest {
  ...
  RustdocMergeMode rustdoc_merge_mode = 30;
  // Optional real host workspace root directory when combining real_manifest_dir_mount
  // with ws_manifest/Cargo.toml. Must be a strict validated ancestor of CARGO_MANIFEST_DIR.
  string real_ws_manifest_root = 31;
}

message WorkerRegister {
  ...
  uint64 max_job_memory_bytes = 22;
  bool supports_real_ws_manifest = 23;
}
```

In `src/guest_proto.rs`:
```rust
pub struct GuestCapabilities {
    ...
    #[prost(bool, tag = "11")]
    pub supports_real_ws_manifest: bool,
}

pub struct RunRustcJobRequest {
    ...
    #[prost(string, tag = "19")]
    pub real_ws_manifest_root: String,
}
```

In `src/action_key.rs`:
```rust
pub fn requested_real_ws_manifest_root(req: &ExecuteRequest) -> Option<&str> {
    (!req.real_ws_manifest_root.is_empty()).then_some(req.real_ws_manifest_root.as_str())
}

pub fn request_requires_real_ws_manifest(req: &ExecuteRequest) -> bool {
    requested_real_ws_manifest_root(req).is_some()
        || (requested_manifest_dir_mount(req).is_some() && request_has_ws_manifest(req))
}
```
And in `compute_action_key(req)` (right before `h.finalize()`):
```rust
if !req.real_ws_manifest_root.is_empty() {
    write_str(&mut h, "real-ws-manifest-root");
    write_str(&mut h, &req.real_ws_manifest_root);
}
```

In `src/coordinator/validate.rs`:
```rust
pub fn validate_real_ws_manifest_root(
    real_ws_manifest_root: &str,
    real_manifest_dir: &str,
    real_out_dir: Option<&str>,
) -> Result<(), String>;
```
Exact validation rules:
1. `validate_real_manifest_dir_mount_path(real_ws_manifest_root)?` and `validate_real_manifest_dir_mount_path(real_manifest_dir)?`.
2. Strict ancestor check: `let Some(rel) = real_manifest_dir.strip_prefix(real_ws_manifest_root).and_then(|s| s.strip_prefix('/')) else { return Err(...); };`.
3. `if !crate::action_key::can_stage_ws_manifest_for_rel(rel) { return Err(...); }`.
4. If `let Some(real_out) = real_out_dir`: check `!mount_paths_overlap(&Path::new(real_ws_manifest_root).join("Cargo.toml"), Path::new(real_out))`.

In `src/worker/bwrap.rs`: add `pub real_ws_manifest_root: Option<&'a str>` to `BwrapMountSpec<'a>`.
In `src/worker/executor.rs`: add `pub real_ws_manifest_root: Option<String>` to `ExecutionContext`.
In `src/worker/vm_exec.rs`: add `pub real_ws_manifest_root: String` to `KvmRustcJobParams`.

**Steps:**

1. Update `proto/shardc.proto` and `src/guest_proto.rs` per contracts above.
2. In `src/action_key.rs`: add `requested_real_ws_manifest_root`, `request_requires_real_ws_manifest`, and the conditional hash block in `compute_action_key`.
3. In `src/coordinator/validate.rs`:
   - Implement `validate_real_ws_manifest_root` per exact rules above.
   - Update `validate_ws_manifest_manifest(&req.input_manifest, &req.normalized_env, &req.real_ws_manifest_root)`:
     - If `!real_ws_manifest_root.is_empty()` and `ws_manifest/Cargo.toml` is absent -> error.
     - If `ws_manifest/Cargo.toml` is present and `real_ws_manifest_root.is_empty()` -> existing canonical `canonical_ws_rel_dir_from_env` + `can_stage_ws_manifest_for_rel` check.
     - If `ws_manifest/Cargo.toml` is present and `!real_ws_manifest_root.is_empty()` -> require `canonical_ws_rel_dir_from_env` is `None`, `requested_manifest_dir_mount_from_env` is `Some(real_mdir)`, and `validate_real_ws_manifest_root(real_ws_manifest_root, real_mdir, requested_out_dir_mount_from_env(normalized_env))?`.
4. In `src/coordinator/state.rs`:
   - Add `supports_real_ws_manifest: bool` to `WorkerSessionEntry`, clamped on registration as `reg.supports_real_ws_manifest && supports_manifest_dir_mount`.
   - Add `requires_real_ws_manifest: bool` to `RustWaiterSpec` (populated in `insert_queue_waiter_locked`).
   - Populate `supports_real_ws_manifest` in `cluster_status_filtered` (`L4581`) and grouped `GroupKey` + `WorkerSummary` in `cluster_status_for_principal` (`L4772–4892`).
   - **CRITICAL scoping of `requires_ws_manifest`:** At all four sites in `src/coordinator/state.rs` (`L1903`, `L3938`, `L7682`, `L7766`), compute:
     ```rust
     let requires_real_ws_manifest = crate::action_key::request_requires_real_ws_manifest(req);
     let requires_ws_manifest =
         crate::action_key::request_has_ws_manifest(req) && !requires_real_ws_manifest;
     ```
     so canonical `ws_manifest` staging (`supports_ws_manifest`, clamped to `supports_workspace_layout`) is NOT required when the request uses `real_ws_manifest_root` (`supports_real_ws_manifest`, clamped to `supports_manifest_dir_mount`).
   - Check `requires_real_ws_manifest && !worker.supports_real_ws_manifest` in all 5 matching/auto-install sites (`worker_matches_spec`, `matches_requirements`, `waiter_matches_worker`, `worker_eligible_for_auto_install`, `worker_eligible_for_auto_install_spec`) and `try_assign_bitcode_sharded_job_with_access` (`L3935–3966`).
5. In `src/worker/cargo_locate.rs`:
   - Add `fn resolve_locate_project_with_env(args: &[String], cwd: &Path, manifest_dir_env: Option<&Path>) -> Result<String, String>` and mark the thin wrapper `#[cfg(test)] fn resolve_locate_project(args: &[String], cwd: &Path) -> Result<String, String>` (delegating with `None`) so existing unit tests stay clean without triggering `dead_code` in non-test builds. Have `run_cargo_locate_from_args` pass `std::env::var_os("CARGO_MANIFEST_DIR").map(PathBuf::from).as_deref()`.
   - Compute `base_dir` cleanly on `&Path` without calling `canonicalize`:
     - Normalize `cwd` once: `let norm_cwd = crate::client::classify::lexical_normalize(cwd);`.
     - If `norm_cwd == Path::new(crate::action_key::CANONICAL_SRC_DIR)` and `let Some(mdir) = manifest_dir_env` where `mdir.is_absolute()`:
       - Compute `let norm_mdir = crate::client::classify::lexical_normalize(mdir);`.
       - Accept `norm_mdir` as `base_dir` iff `!norm_mdir.starts_with(Path::new(crate::proto::CANONICAL_PREFIX))` (rejecting `/__shardc__/src`, `/__shardc__/ws`, `/__shardc__/ws/...`, and any other canonical `/__shardc__/...` path).
     - Otherwise use `norm_cwd` as `base_dir`.
     - Use `base_dir` for BOTH relative `--manifest-path` (`base_dir.join(p)`) and absent `--manifest-path` (`base_dir`).
6. In `src/worker/bwrap.rs` and `src/worker/executor.rs`:
   - In `bwrap.rs`:
     - Compute `real_ws_manifest_staged = spec.real_ws_manifest_root.is_some() && spec.real_manifest_dir_mount.is_some() && spec.job_dir.join("ws_manifest").join("Cargo.toml").is_file();` and `mount_cargo_locate = (ws_manifest_staged || real_ws_manifest_staged) && spec.cargo_locate_host_exe.is_some();`.
     - Reject `spec.real_ws_manifest_root.is_some() && (spec.canonical_ws_rel_dir.is_some() || spec.real_manifest_dir_mount.is_none())`.
     - After mounting `real_manifest_dir_mount` and `real_out_dir_mount` (and pushing both to `mounted_ro`), if `let Some(real_ws_root) = spec.real_ws_manifest_root`:
       - Call `validate_real_ws_manifest_root(real_ws_root, real_mdir, spec.real_out_dir_mount)`.
       - Build `ws_toml_dest = Path::new(real_ws_root).join("Cargo.toml")`.
       - Verify `path_overlaps_any(&ws_toml_dest, &mounted_ro)` is `None` (bail on overlap).
       - If `spec.job_dir.join("ws_manifest").join("Cargo.toml").is_file()`, push `--ro-bind <ws_manifest_host> <ws_toml_dest>` and `mounted_ro.push(ws_toml_dest)`.
   - In `executor.rs`:
     - Extract `real_ws_manifest_root = ctx.real_ws_manifest_root.as_deref().filter(|s| !s.is_empty())`.
     - Reject `!is_linux_ns && real_ws_manifest_root.is_some()`, and reject `real_ws_manifest_root.is_some() && (canonical_ws_rel_dir.is_some() || real_manifest_dir_mount.is_none())`, returning `ExecutionError`.
     - Pass `real_ws_manifest_root` into `BwrapMountSpec` (`L2825`).
7. In `src/worker/runner.rs`, `src/worker/vm_exec.rs`, `src/guest/init.rs`, and `src/guest/worker.rs`:
   - Set `supports_real_ws_manifest: true` in `src/guest/init.rs:641` (and `false` in mock `GuestCapabilities` test literals; in `src/guest_proto.rs` prost roundtrip tests at `L1320` and `L1627`, set `supports_real_ws_manifest: true` and `real_ws_manifest_root: "/workspace".to_string()` so tags `11` and `19` are actively exercised on the wire).
   - Advertise `supports_real_ws_manifest: kvm_ctx.as_ref().map_or(is_sandboxed, |k| k.guest_caps.supports_real_ws_manifest)` in `src/worker/runner.rs:3730`.
   - Guard dispatch in `src/worker/runner.rs:6584–6603` if `requested_real_ws_manifest_root(&req).is_some()` and `!is_sandboxed` (or KVM guest `!supports_real_ws_manifest`).
   - Plumb `req.real_ws_manifest_root` into `KvmRustcJobParams` -> `RunRustcJobRequest` -> guest `ExecutionContext` (validating no NUL byte in `src/guest/worker.rs:1051`) and directly into host `ExecutionContext`.
8. Mechanically add `supports_real_ws_manifest: false` / `real_ws_manifest_root: String::new()` / `real_ws_manifest_root: None` to all remaining exhaustive struct literals in the listed `src/` and `tests/` files.

**Tests:**
- Unit (`src/action_key.rs`): `compute_action_key_keys_real_ws_manifest_root_only_when_non_empty`.
- Unit (`src/coordinator/validate.rs`): `validate_ws_manifest_manifest_accepts_strict_ancestor_real_ws_root_and_rejects_overlap_or_reserved`.
- Unit (`src/coordinator/state.rs`): extend `register_and_schedule_respect_supports_ws_manifest_clamping_grouping_and_waiters` (or add sibling test) verifying `supports_real_ws_manifest` clamping to `supports_manifest_dir_mount`, grouping separation, scheduling filter, and waiter matching.
- Unit (`src/worker/cargo_locate.rs`): `locate_project_falls_back_to_cargo_manifest_dir_when_cwd_is_canonical_src` (covers both absent `--manifest-path` and relative `--manifest-path Cargo.toml`).
- Unit (`src/worker/bwrap.rs`): `build_bwrap_command_mounts_real_ws_manifest_and_cargo_locate_without_overlapping_real_out_dir` (verifies `{real_ws_root}/Cargo.toml` + `CARGO=/__shardc__/bin/shardc-cargo-locate` mount cleanly alongside `real_manifest_dir_mount` and `real_out_dir_mount = {real_ws_root}/target/out`, and rejects overlapping `mounted_ro`).

**Done when:**
- `XDG_CONFIG_HOME=/nonexistent cargo test --lib -- --test-threads=8 action_key::tests coordinator::validate::tests coordinator::state::tests worker::cargo_locate::tests worker::bwrap::tests` passes.
- `cargo check --all-targets` passes.

**Commit:** `feat(ws-manifest): add supports_real_ws_manifest capability, validation, and worker staging`

---

## Phase 2: Client `real_manifest_dir_mount` + `ws_manifest` wiring & E2E (SurrealDB)

**Goal:** Preserve/attach `ws_manifest/Cargo.toml` and `real_ws_manifest_root` across daemon `wrap`, direct `remote_exec`, and `rustdoc_wrap` whenever `preserve_manifest_env_paths` is active and a `supports_real_ws_manifest` worker is online, and verify end-to-end with a `surrealdb-core`-style crate.

**Edit:**
- `src/client/daemon.rs`
- `src/client/wrap.rs`
- `src/client/remote_exec.rs`
- `src/client/rustdoc_wrap.rs`
- `tests/remote_manifest_dir_mount_e2e.rs`

**Contracts:**

In `src/client/daemon.rs`:
- Add `#[serde(default)] has_real_ws_manifest_worker: bool` to `DaemonResponse::TreeBundleWorker`.
- Add `pub has_real_ws_manifest_worker: bool` to `ClusterCapabilities`, computed in `ClusterCapabilities::from_status` as:
  ```rust
  let has_real_ws_manifest_worker = status
      .workers
      .iter()
      .any(|w| w.supports_real_ws_manifest && w.supports_manifest_dir_mount);
  ```
- In `ClusterHostSnapshot::best_eligible_worker_speed` (`src/client/daemon.rs:1515`), compute:
  ```rust
  let requires_real_ws_manifest = crate::action_key::request_requires_real_ws_manifest(req);
  let requires_ws_manifest =
      crate::action_key::request_has_ws_manifest(req) && !requires_real_ws_manifest;
  ```
  and require `w.supports_real_ws_manifest` when `requires_real_ws_manifest` (so a worker with `supports_real_ws_manifest = true, supports_manifest_dir_mount = true, supports_ws_manifest = false` is eligible for `real_ws_manifest_root` requests).

Helper (keep Phase 2 Edit list strictly disjoint from Phase 3 — place pure helper `pub(crate) fn eligible_real_ws_manifest_root(...)` in `src/client/remote_exec.rs` and call from `wrap.rs`, `remote_exec.rs`, and `rustdoc_wrap.rs`!):
```rust
/// Returns `Some(real_ws_root_string)` iff `wm.host_path.parent()` is a valid strict
/// ancestor of `real_manifest_dir` (passing `validate_real_ws_manifest_root` against
/// optional `real_out_dir`). Returns `None` conservatively if `real_out_dir` is `Some(p)`
/// whose normalized path is non-UTF-8.
pub(crate) fn eligible_real_ws_manifest_root(
    wm: &WorkspaceRootManifest,
    manifest_dir: &Path,
    cwd: &Path,
    real_out_dir: Option<&Path>,
) -> Option<String>;
```

**Steps:**

1. In `src/client/daemon.rs`:
   - Wire `has_real_ws_manifest_worker` through `ClusterCapabilities`, `DaemonResponse::TreeBundleWorker` (lines ~852, 6073, 13613, 13632, and test literals at `L18814, 18844, 21880, 21994, 22135, 22162`), and `ClusterHostSnapshot::best_eligible_worker_speed` (lines ~1539, 1569) using the scoped `requires_ws_manifest` / `requires_real_ws_manifest` contract above.
   - Add unit test `cluster_capabilities_and_best_speed_respect_supports_real_ws_manifest` verifying `has_real_ws_manifest_worker` requires `supports_real_ws_manifest && supports_manifest_dir_mount` and `best_eligible_worker_speed` matches a worker with `supports_real_ws_manifest = true, supports_manifest_dir_mount = true, supports_ws_manifest = false` for requests with `real_ws_manifest_root`.

2. In `src/client/remote_exec.rs`:
   - Implement `eligible_real_ws_manifest_root` reusing `crate::client::classify::lexical_normalize` and `crate::coordinator::validate::validate_real_ws_manifest_root` (if `real_out_dir` is `Some(p)`, normalize `p` and return `None` if `to_str()` is `None` rather than silently dropping it).
   - Add `has_real_ws_manifest_worker: bool` to `apply_direct_layout_and_env` (updating all 7 call sites in `remote_exec.rs` to pass `caps.has_real_ws_manifest_worker`):
     - Compute `want_canonical_ws = !preserve_manifest_env_paths && has_ws_manifest_worker && ws_rel.as_deref().is_some_and(crate::action_key::can_stage_ws_manifest_for_rel)`.
     - Compute `real_ws_root = if preserve_manifest_env_paths && has_real_ws_manifest_worker && manifest_env_ctx.is_workspace_crate && !manifest_env_ctx.has_user_src_remap { manifest_dir.and_then(|mdir| manifest_env_ctx.ws_manifest.and_then(|wm| eligible_real_ws_manifest_root(wm, mdir, cwd, preserve_out_dir_env_path.then_some(manifest_env_ctx.out_dir_env).flatten()))) } else { None }`.
     - Compute `had_ws_manifest = crate::action_key::request_has_ws_manifest(req)`.
     - Gate attachment safely on `if let Some(wm) = manifest_env_ctx.ws_manifest && (want_canonical_ws || real_ws_root.is_some()) && (had_ws_manifest || req.source_bytes.saturating_add(wm.bytes.len() as u64) <= config.client.max_source_bytes)`:
       - Call `attach_ws_manifest_entry(&mut req.input_manifest, wm)`.
       - If `!had_ws_manifest`, add `wm.bytes.len() as u64` to `req.source_bytes`.
       - Set `req.real_ws_manifest_root = real_ws_root.unwrap_or_default()`.
       - Set `mapping.ws_manifest_host_path = if want_canonical_ws { Some(wm.host_path.clone()) } else { None }`.
     - Otherwise: if `had_ws_manifest`, call `remove_ws_manifest_entry(&mut req.input_manifest)` and subtract `wm.bytes.len() as u64` from `req.source_bytes`; clear `req.real_ws_manifest_root.clear()`; set `mapping.ws_manifest_host_path = None`.
   - Ensure `blobs.insert(wm.digest.clone(), wm.bytes.clone())` is present whenever `request_has_ws_manifest(&req)` before `FindMissingBlobs` (covering reactive retries too!).

3. In `src/client/wrap.rs`:
   - Also update the exhaustive `ClusterCapabilities` test literal at `src/client/wrap.rs:11282` (`has_real_ws_manifest_worker: false`).
   - Initial attach (`L2591–2618`): support BOTH canonical `ws_rel` (when `has_ws_manifest_worker`) AND `preserve_manifest_env_paths` (when `has_real_ws_manifest_worker && is_workspace_crate && !classified.has_user_src_remap`, calling `discover_workspace_root_manifest` + `eligible_real_ws_manifest_root` with `preserve_out_dir_env_path.then_some(out_dir_env).flatten()`, checking `collected.source_bytes.saturating_add(wm.bytes.len() as u64) <= config.client.max_source_bytes`, setting `real_ws_manifest_root`, recording `ws_manifest_bytes_len = Some(wm.bytes.len() as u64)`, and keeping `ws_manifest_host_path = None`).
   - Reactive `ManifestEnvDep` (`L3331–3397`) and `CanonicalSrcPathLeak` (`L3501–3567`): when transitioning to `preserve_manifest_env_paths = true`, check `daemon_caps.is_some_and(|c| c.has_real_ws_manifest_worker) && is_workspace_crate && !classified.has_user_src_remap`:
     - Let `had_ws_manifest = crate::action_key::request_has_ws_manifest(&req)`.
     - If `manifest_dir` + `cached_ws_manifest` (lazily populated via `discover_workspace_root_manifest`) produces `Some(real_ws_root)` via `eligible_real_ws_manifest_root` AND (`had_ws_manifest` || `req.source_bytes.saturating_add(wm.bytes.len() as u64) <= config.client.max_source_bytes`):
       - Attach/keep `ws_manifest/Cargo.toml` (`attach_ws_manifest_entry`), insert `blob_paths.insert(wm.digest.clone(), wm.host_path.clone())`, and if `!had_ws_manifest` add `wm.bytes.len() as u64` to `req.source_bytes`, set `ws_manifest_bytes_len = Some(wm.bytes.len() as u64)`, and update `trace.set_input_files(req.input_manifest.len() as u32)`.
       - Set `req.real_ws_manifest_root = real_ws_root`, `mapping.ws_manifest_host_path = None`.
     - Otherwise: if `had_ws_manifest`, call `remove_ws_manifest_entry(&mut req.input_manifest)`, subtract `ws_manifest_bytes_len.take().unwrap_or(0)` from `req.source_bytes`, update `trace.set_input_files(...)`, clear `req.real_ws_manifest_root`, and set `mapping.ws_manifest_host_path = None`.
   - Reactive `CanonicalOutPathLeak` (`L3422–3475`): if `preserve_manifest_env_paths && !req.real_ws_manifest_root.is_empty()` and `out_dir_env` fails `eligible_real_ws_manifest_root` (e.g. `{real_ws_root}/Cargo.toml` overlaps `out_dir_env`), call `remove_ws_manifest_entry(&mut req.input_manifest)`, subtract `ws_manifest_bytes_len.take().unwrap_or(0)` from `req.source_bytes`, update `trace.set_input_files(...)`, and clear `req.real_ws_manifest_root`.

4. In `src/client/rustdoc_wrap.rs`:
   - Read `daemon_has_real_ws_manifest_worker = caps.is_some_and(|c| c.has_real_ws_manifest_worker)` (`L1982`).
   - Replace the one-shot `let ws_manifest = ...` binding (`L2081`) with `let mut cached_ws_manifest: Option<Option<WorkspaceRootManifest>> = None;` and `let mut ws_manifest_bytes_len: Option<u64> = None;` (mirroring `wrap.rs`), so reactive `CanonicalSrcPathLeak` can lazily discover/attach `ws_manifest` even when Attempt 1 did not, and `CanonicalOutPathLeak` can cleanly subtract `ws_manifest_bytes_len`.
   - Mirror the exact initial attach (`L2081–2111`), `OUT_DIR` overlap guard (`L2461–2510`, decrementing `req.source_bytes` and updating `trace.set_input_files(...)` on strip), and reactive `CanonicalSrcPathLeak` preservation (`L2516–2589`, guarded by `daemon_has_real_ws_manifest_worker && is_workspace_crate && !remote.has_user_src_remap`, respecting `had_ws_manifest`, `max_source_bytes`, `ws_manifest_bytes_len`, and `trace.set_input_files(...)`) from `wrap.rs`.

5. In `tests/remote_manifest_dir_mount_e2e.rs`:
   - Add E2E test `linux_ns_real_manifest_dir_mount_preserves_ws_manifest_and_cargo_locate_for_proc_macro`:
     - Workspace with `[workspace.dependencies] renamed_dep = { package = "actual_dep", path = "crates/actual_dep" }` and member `crates/core` whose `crates/core/Cargo.toml` uses workspace inheritance (`renamed_dep.workspace = true`, required for `discover_workspace_root_manifest` to detect workspace inheritance) AND whose code BOTH uses `env!("CARGO_MANIFEST_DIR")` (forcing `real_manifest_dir_mount`, just like `surrealdb-core`!) AND invokes a proc-macro calling `$CARGO locate-project --workspace --message-format=plain --manifest-path=...` (plus a second macro invocation calling `$CARGO locate-project --workspace --message-format=plain` with NO `--manifest-path` to verify the `cwd == /__shardc__/src` fallback!) to resolve `renamed_dep`.
     - Run `shardc cargo test --lib -p core` against a `linux-ns` worker; assert exit 0, runtime assertion passes (both `CARGO_MANIFEST_DIR` matches host path and `renamed_dep::answer() == 42`), and `core` compiles remotely with 0 local fallbacks!

**Tests:**
- Unit (`src/client/daemon.rs`): `cluster_capabilities_and_best_speed_respect_supports_real_ws_manifest`.
- E2E (`tests/remote_manifest_dir_mount_e2e.rs`): `linux_ns_real_manifest_dir_mount_preserves_ws_manifest_and_cargo_locate_for_proc_macro`.

**Done when:**
- `XDG_CONFIG_HOME=/nonexistent cargo test --lib client::daemon::tests::cluster_capabilities -- --test-threads=8` passes.
- `cargo test --test remote_manifest_dir_mount_e2e -- --test-threads=4` passes.
- `cargo check --all-targets` passes.

**Commit:** `feat(ws-manifest): preserve workspace manifest and CARGO shim under real_manifest_dir_mount`

---

## Phase 3: Attempt-0 high-memory soft preference & 8 GiB floor (Fuel Core)

**Goal:** Classify LTO / `linker-plugin-lto` / optimizing `codegen-units=1` crates so Attempt 0 softly prefers larger-memory workers and receives an `8 GiB` memory floor without hard-excluding smaller workers.

**Edit:**
- `src/action_key.rs`
- `src/config.rs`
- `src/coordinator/state.rs`
- `src/coordinator/service.rs`
- `tests/cpu_budget_and_cgroup_e2e.rs`

**Contracts:**

In `src/config.rs`:
```rust
/// Attempt-0 per-job memory floor (8 GiB) for LTO / linker-plugin-lto /
/// optimizing single-CGU compilations (clamped by assigned worker's max_job_memory_bytes).
pub const HIGH_MEMORY_JOB_FLOOR_BYTES: u64 = 8 * 1024 * 1024 * 1024;
```

In `src/action_key.rs`:
```rust
/// Returns `true` when normalized rustc args enable LTO, `linker-plugin-lto`, or
/// an optimizing level (`-O` / `opt-level=2|3|s|z`) combined with `codegen-units=1`
/// (using last-flag-wins semantics via `scan_codegen_flags_until_dashdash`).
pub fn args_indicate_high_memory_compile(args: &[String]) -> bool;

pub fn request_indicates_high_memory_compile(req: &ExecuteRequest) -> bool {
    args_indicate_high_memory_compile(&req.normalized_args)
}
```

In `src/coordinator/state.rs`:
```rust
    #[allow(clippy::too_many_arguments)]
    pub fn try_assign_job_for_waiter_with_memory_policy(
        &self,
        req: &ExecuteRequest,
        exclude_worker_id: Option<&str>,
        min_job_memory_bytes: u64,
        prefer_high_memory: bool,
        waiter_guard: Option<&QueueWaiterGuard>,
        allow_parallel_frontend: bool,
        access: &DispatchAccess,
    ) -> AssignDecision;

    pub fn try_register_queue_waiter_with_memory_policy(
        self: &Arc<Self>,
        req: &ExecuteRequest,
        exclude_worker_id: Option<&str>,
        min_job_memory_bytes: u64,
        prefer_high_memory: bool,
        access: DispatchAccess,
    ) -> Option<QueueWaiterGuard>;
```
Keep `try_assign_job_for_waiter_with_memory_floor` and `try_register_queue_waiter_with_memory_floor` delegating with `prefer_high_memory = false` so all existing callers/tests compile unchanged.

**Steps:**

1. In `src/config.rs`: add `pub const HIGH_MEMORY_JOB_FLOOR_BYTES: u64 = 8 * 1024 * 1024 * 1024;`.

2. In `src/action_key.rs`:
   - Implement `args_indicate_high_memory_compile` reusing `scan_codegen_flags_until_dashdash` and `is_off_value` with exact last-flag-wins tracking (using `high_opt_level: bool`, NOT borrowing `v: &str` across the HRTB closure!):
     - `let mut high_opt_level = false;`
     - `ScannedArg::Flag("-O")` -> `high_opt_level = true`.
     - `ScannedArg::Codegen("opt-level", Some(v))` -> `high_opt_level = matches!(v, "2" | "3" | "s" | "z")`.
     - `ScannedArg::Codegen("lto", v)` -> `lto_enabled = v.is_none_or(|s| !is_off_value(s))`.
     - `ScannedArg::Codegen("linker-plugin-lto", v)` -> `linker_plugin_lto = v.is_none_or(|s| !is_off_value(s))`.
     - `ScannedArg::Codegen("codegen-units", v)` -> `codegen_units = v.and_then(|s| s.parse::<u32>().ok())`.
     - Return `lto_enabled || linker_plugin_lto || (codegen_units == Some(1) && high_opt_level)`.

3. In `src/coordinator/state.rs`:
   - Add `prefer_high_memory: bool` to `RustWaiterSpec`, thread into `insert_queue_waiter_locked` (updating `register_queue_waiter_with_access` at `L1983` to pass `false` as well as `try_register_queue_waiter_with_memory_policy`), and expose `try_register_queue_waiter_with_memory_policy` and `try_assign_job_for_waiter_with_memory_policy`.
   - Keep hard filtering (`L3112`), auto-install gating (`L3137`), and `waiter_matches_worker` (`L7948`) gated strictly on `min_job_memory_bytes` (NEVER `prefer_high_memory`).
   - Update candidate ranking in BOTH `try_assign_job_for_waiter_with_memory_policy` (`L3286`) AND `reserve_waiter_slot` (`L7378`): sort by `b.max_job_memory_bytes.cmp(&a.max_job_memory_bytes)` ahead of `cmp_single_job_worker` whenever `min_job_memory_bytes > 0 || prefer_high_memory`.

4. In `src/coordinator/service.rs`:
   - Compute `let high_memory_compile = crate::action_key::request_indicates_high_memory_compile(&req);` before `'attempt: loop` (`L7473`).
   - Pass `high_memory_compile` to `try_assign_job_for_waiter_with_memory_policy` (`L7525`) and `try_register_queue_waiter_with_memory_policy` (`L7635`).
   - Keep `if req.local_idle_slots > 0 && oom_min_memory_bytes == 0` (`L7583`) unchanged.
   - Compute `assigned_min_memory_bytes` (`L7914`):
     ```rust
     let assigned_min_memory_bytes = if oom_min_memory_bytes > 0 {
         assigned_max_job_memory_bytes
     } else if high_memory_compile {
         if assigned_max_job_memory_bytes > 0 {
             crate::config::HIGH_MEMORY_JOB_FLOOR_BYTES.min(assigned_max_job_memory_bytes)
         } else {
             crate::config::HIGH_MEMORY_JOB_FLOOR_BYTES
         }
     } else {
         0
     };
     ```
     and pass `min_memory_bytes: assigned_min_memory_bytes` into `AssignJob`.
   - In the OOM retry handler (`L8467–8474`), compute:
     ```rust
     let failed_limit = crate::coordinator::admin_events::parse_rust_oom_limit_bytes(&result.stderr)
         .unwrap_or(
             crate::config::DEFAULT_JOB_MEMORY_BASE_BYTES
                 + crate::config::DEFAULT_JOB_MEMORY_PER_SLOT_BYTES,
         )
         .max(assigned_min_memory_bytes);
     ```
     so escalating from an `8 GiB` Attempt-0 OOM never regresses below `8 GiB`.

5. In `tests/cpu_budget_and_cgroup_e2e.rs`:
   - Add E2E test `high_memory_lto_compile_soft_prefers_large_worker_and_sets_8gib_attempt0_floor`:
     - Part 1: Register `small-fast` (`speed_score = 10.0`, `max_job_memory_bytes = 6 GiB`) and `big-slower` (`speed_score = 5.0`, `max_job_memory_bytes = 16 GiB`). Send a `-C opt-level=3 -C linker-plugin-lto -C codegen-units=1` request -> assert `big-slower` wins Attempt 0 with `AssignJob.min_memory_bytes == 8 GiB` (no OOM needed!).
     - Part 2: Start a fresh coordinator (or wait until `cluster_status` confirms `big-slower` is gone after dropping its stream) with only `small-fast` (`6 GiB`) online, and send the same request -> assert `small-fast` STILL accepts Attempt 0 (soft preference, never `NoEligibleWorker`!) with `AssignJob.min_memory_bytes == 6 GiB` (clamped to worker cap!).

**Tests:**
- Unit (`src/action_key.rs`): `args_indicate_high_memory_compile_handles_lto_opt_cgu1_and_last_flag_wins` (tests `-C lto`, `-C lto=thin`, `-C lto -C lto=off` [false!], `-C linker-plugin-lto`, `-C linker-plugin-lto=no` [false!], `-O -C codegen-units=1` [true!], `-C opt-level=3 -C codegen-units=1` [true!], `-C opt-level=0 -C codegen-units=1` [false!], `-C opt-level=3 -C codegen-units=16` [false!], `-C codegen-units=1` after `--` [false!]).
- Unit (`src/coordinator/state.rs`): `try_assign_job_with_prefer_high_memory_soft_prefers_large_without_excluding_small`.
- E2E (`tests/cpu_budget_and_cgroup_e2e.rs`): `high_memory_lto_compile_soft_prefers_large_worker_and_sets_8gib_attempt0_floor`.

**Done when:**
- `XDG_CONFIG_HOME=/nonexistent cargo test --lib -- --test-threads=8 action_key::tests coordinator::state::tests` passes.
- `cargo test --test cpu_budget_and_cgroup_e2e -- --test-threads=4` passes.
- `cargo check --all-targets` passes.

**Commit:** `feat(sched): softly prefer high-memory workers with 8 GiB Attempt-0 floor for LTO and opt+cgu1`
