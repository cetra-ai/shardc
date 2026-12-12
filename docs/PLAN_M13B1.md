# Plan M13b-1 — Behavior-Preserving Remote-Link & Sysroot Abstraction Refactor

## Summary

Milestone M13b-1 performs a strictly behavior-preserving refactor of `shardc`'s remote-linking, sysroot metadata, manifest validation, worker `lld` capability discovery, native-library DAG tracking, and linker-flag validation subsystems so they cleanly model both Linux (`gnu` / `glibc` / single-mount `"sysroot"`) and Darwin (`aarch64-apple-darwin` / `ld64.lld` / two-mount `"sysroot/sdk"` + `"sysroot/metadata.json"` + optional `"sysroot/ext"`) flavors. Per **D13-8** (hard refactor boundary), this milestone changes **zero** runtime behavior for existing Linux remote-linking, BwoB, or multi-tenant workloads and does **not** yet implement macOS `.tbd` extraction, `tapi stubify`, Darwin `lld-driver` execution, or client-side `codesign` — it compiles, verifies, and locks down the clean multi-flavor contracts that **M13b-2** will build on.

## Prerequisites

- Baseline commit: `main` (`8d8b799` — M13a merged).
- Approved Design Doc: `docs/DESIGN_M13_MACOS_SILICON.md` (specifically §3.2, §4 **D13-3** & **D13-8**, §5, §6 **M13b-1**).
- All Rust compilation, tests, and `clippy` checks run remotely on `sebastien@big-server-vm` (`CARGO_TARGET_DIR=/home/sebastien/mr-m8a/target`, `flock /tmp/mr-big-build.lock`, `touch` synced files after `rsync`); never run `cargo`/`rustc` locally on `ragnarok`.

## Read First

- `docs/DESIGN_M13_MACOS_SILICON.md` (§3.2, §4 D13-3 & D13-8, §5, §6 M13b-1)
- `proto/shardc.proto` (`ToolchainInfo` L11–24, `LinkMode` L52–56, `ActionResult` L58–68)
- `src/worker/toolchain.rs` (`DiscoveredToolchain`, `probe_lld_for_toolchain` L9–50, `probe_rustc_binary_in_dir` L206–241, `merge_into_existing` L246–274)
- `src/worker/runner.rs` (`aggregate_toolchain_infos` L1527–1580, `!allow_sysroot_lld` L1861–1899 & L2605–2608, `find_matching_toolchain_inner` L4685–4754)
- `src/worker/sandbox.rs` (`SandboxManager::materialize` L185–360)
- `src/worker/executor.rs` (`SysrootLldConfig` L149–181, `ClientVirtualSysroot` setup L1857–1928, `linked_glibc` L4006–4010)
- `src/worker/lld_driver.rs` (`translate_cc_args_to_lld_with_options` L414–751, `run_lld_driver_inner` L982–1112)
- `src/coordinator/state.rs` (`auto_install_targets` L1939–1971, `CanonicalToolchainKey` L3224–3277, `toolchain_matches_spec` L4412–4440)
- `src/coordinator/service.rs` (`validate_input_manifest` L2346–2428, callers L2920 & L2973)
- `src/coordinator/validate.rs` (`validate_execute_request_args_and_env` L180–193, `is_allowed_link_arg_token` L378–436, `validate_codegen_value` L445–517, `validate_l_search_path` L536–552, `validate_link_lib` L573–621)
- `src/client/sysroot.rs` (`SysrootMetadata` L9–27, `ExternalLibKind` L92–111, `validate_sysroot_metadata` & `load_sysroot_metadata` L243–306, `STANDARD_RUNTIME_LIBS` L418)
- `src/client/dag.rs` (`NativeLibKind`, `NativeLibSpec`, `is_standard_os_runtime_lib`, `filter_native_libs_for_dag_record` L108–165)
- `src/client/classify.rs` (`parse_link_lib_value` L235–329, `extract_dag_context` L408–422, `classify_remote_link_codegen_val` L536–614, `-L` & `-l` loops L1229–1385)
- `src/client/daemon.rs` (`DaemonResponse::TreeBundleWorker` L676–692, `ClusterCapabilities` L1001–1025, `best_eligible_worker_speed` L1172–1187, `linked_glibc_compatible_for_request` L5771–5787)
- `src/client/wrap.rs` (`is_native_linux_glibc_link_eligible` L686–695, `should_prepare_base_sysroot*` / `select_remote_link_mode*` L706–792, `build_proactive_external_lib_requests` / `compute_needs_external_sysroot` L795–845, `missing_lib_token_to_request` L884–913, `upsert_sysroot_manifest_entry` L915–931, `client_glibc.expect` sites L2104 & L7400)

## What It Is, and What It Is Not

**What works when M13b-1 is done:**
- Workers accurately distinguish Darwin-capable `lld` (`rust-lld` or `ld64.lld`) from GNU-only `ld.lld` and advertise `ToolchainInfo.supports_darwin_lld_linking` through `WorkerRegister`, Coordinator `CanonicalToolchainKey` / `GetClusterStatus`, `toolchain_matches_spec`, and client `ClusterCapabilities.has_darwin_lld_worker`.
- `SysrootMetadata` is flavor-tagged (`SysrootFlavor::Linux` vs `SysrootFlavor::Darwin`) with backward-compatible JSON deserialization (`flavor` defaults to `linux`), worker flavor-vs-target verification (`SysrootLldConfig.target_triple`), and `Option<GlibcVersion>` decoupling (`client_glibc = None` / `linked_glibc = None` allowed strictly for Darwin `ClientVirtualSysroot` while remaining fail-closed for Linux `ClientVirtualSysroot`).
- Both Coordinator `validate_input_manifest` and Worker `SandboxManager::materialize` accept either the Linux single-mount `"sysroot"` `TreeBundle` OR the mutually exclusive Darwin two-mount `"sysroot/sdk"` `TreeBundle` + `"sysroot/metadata.json"` `Regular` + optional `"sysroot/ext"` `TreeBundle`, rejecting cross-layout mixes and prefix collisions.
- `NativeLibKind::Framework`, `ExternalLibKind::Framework`, and target-aware `is_standard_os_runtime_lib_for_target` (`c/m/dl/pthread/rt/util/gcc_s` for Linux; `System/iconv/resolv/objc` for Darwin) propagate `-l framework=` through `DagStore` and client classifiers without breaking existing Linux remote-link disqualification of `framework=`.
- `src/coordinator/validate.rs` validates `-L framework=`, `-l framework=`, and stateful Darwin `-C link-arg`/`-C link-args` flags (`-framework`, `-weak_framework`, `-l<name>`, `-dead_strip`, `-ObjC`, `-undefined dynamic_lookup`, `-rpath @rpath|@loader_path|@executable_path/...`) strictly for Darwin `ClientVirtualSysroot` while forbidding `-syslibroot`, `-F`, `-exported_symbols_list`, `-reexported_symbols_list`, `-order_file`, `-sectcreate`, `-filelist`, `-dylib`, `-install_name`, raw `@` tokens, and host paths.
- All existing Linux remote-link, BwoB, external-libs, and multi-tenant tests pass with zero regression.

**What is out of scope (deferred to M13b-2 and M13d):**
- macOS `.tbd` base SDK extraction, symlink normalization/pruning, `tapi stubify` external `.dylib` stubbing, and client-side Darwin sysroot builder → **M13b-2**.
- Darwin `shardc-lld-driver` execution (`rust-lld -flavor darwin` in empty `cwd`), `ld64.lld` missing-library/framework stderr parser, Mach-O output validation, `debuginfo=0` Darwin remote-link enabling, and staged client-side `codesign` → **M13b-2**.
- `llvm-dsymutil` / `-C split-debuginfo=packed` `.dSYM` remote linking and Mach-O bitcode CGU sharding → **M13d**.

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| **D13-3** | Remote Mach-O linking uses `rust-lld -flavor darwin` (`ld64.lld`) for `bin`/`--test` with a two-mount private `.tbd` sysroot (`sysroot/sdk` + `sysroot/metadata.json` + optional `sysroot/ext`). |
| **D13-8** | Hard refactor boundary: complete and verify the behavior-preserving Linux/Darwin abstraction refactor (`M13b-1`) before building Darwin `.tbd` extraction, `lld-driver` execution, and `codesign` (`M13b-2`). |
| **User Q5** | M13b-1 runs in parallel with M13c (disjoint proto fields: M13b-1 adds `ToolchainInfo` field `13`; M13c touches `WorkerRegister` field `17`, `WorkerSummary` field `15`, `CoordinatorToWorker` tag `10`, `WorkerToCoordinator` tag `14`, and `ExecutionService::ExecuteC`). |

## Versions

- **Zero new Cargo dependencies.** Reuses existing `prost`, `serde`, `serde_json`, `anyhow`, `tempfile`.

## Phase Dependency Graph & Parallelism

```text
  Phase 13b1.1 (Proto supports_darwin_lld_linking & Worker/Coord/Daemon capability)
       │
       ├──► Phase 13b1.2 (Flavor-tagged SysrootMetadata, 2-mount manifest/sandbox, Option<GlibcVersion>)
       │
       └──► Phase 13b1.4 (Target-aware stateful Darwin linker-flag validator)
                 │
                 ▼  (after 13b1.2 & 13b1.4 merge)
            Phase 13b1.3 (NativeLibKind::Framework & target-aware OS runtime libs)
                 │
                 ▼
            Phase 13b1.5 (M13b-1 contract & regression E2E tests)
```

- **Wave 1:** `13b1.1` (touches `proto/shardc.proto` + `ToolchainInfo` literals across repo).
- **Wave 2 (parallel):** **`13b1.2` ∥ `13b1.4`** (100% disjoint **Edit** lists).
- **Wave 3:** **`13b1.3`** (after `13b1.2` and `13b1.4` merge; touches `dag.rs`, `sysroot.rs`, `classify.rs`, `wrap.rs`).
- **Wave 4:** **`13b1.5`** (new `tests/m13b1_sysroot_abstraction_e2e.rs`).

| Phase | Files Touched |
|---|---|
| `13b1.1` | `proto/shardc.proto`, `src/worker/toolchain.rs`, `src/worker/runner.rs`, `src/coordinator/state.rs`, `src/client/daemon.rs`, plus mechanical `supports_darwin_lld_linking: false` / `has_darwin_lld_worker: false` / `darwin_lld_bin: None` updates to exhaustive literals in `src/client/{cargo_cmd,shadow,wrap}.rs`, `src/coordinator/service.rs`, and 19 `tests/*.rs` files listed in Phase 13b1.1 |
| `13b1.2` | `src/client/sysroot.rs`, `src/coordinator/service.rs`, `src/worker/sandbox.rs`, `src/worker/executor.rs`, `src/worker/runner.rs`, `src/worker/lld_driver.rs`, `src/client/daemon.rs`, `src/client/wrap.rs` |
| `13b1.4` | `src/coordinator/validate.rs`, `src/client/classify.rs` |
| `13b1.3` | `src/client/dag.rs`, `src/client/sysroot.rs`, `src/client/classify.rs`, `src/client/wrap.rs` |
| `13b1.5` | `tests/m13b1_sysroot_abstraction_e2e.rs` *(new)* |

---

## Phase 13b1.1 — Proto `supports_darwin_lld_linking` & Worker Darwin `lld` Discovery

**Goal:** Add `ToolchainInfo.supports_darwin_lld_linking` (proto field `13`), distinguish Darwin-capable `lld` (`rust-lld` / `ld64.lld`) from GNU-only `ld.lld` during worker toolchain discovery and job matching, and plumb the capability through Coordinator `CanonicalToolchainKey` / `toolchain_matches_spec` / `auto_install_targets` and client `ClusterCapabilities`.

**Edit:**
- `proto/shardc.proto`
- `src/worker/toolchain.rs`
- `src/worker/runner.rs`
- `src/coordinator/state.rs`
- `src/client/daemon.rs`
- Mechanical `ToolchainInfo` / `ClusterCapabilities` / `DiscoveredToolchain` exhaustive struct literal updates:
  - `src/client/cargo_cmd.rs`, `src/client/shadow.rs`, `src/client/wrap.rs`, `src/coordinator/service.rs`
  - `tests/cpu_budget_and_cgroup_e2e.rs`, `tests/m10a_tenant_policies_and_compile_ms_e2e.rs`, `tests/m11_prewarm_and_cross_glibc_e2e.rs`, `tests/m12_cranelift_backend_e2e.rs`, `tests/m3_cluster_e2e.rs`, `tests/m4a2_sched_opt_e2e.rs`, `tests/m4a_perf_pipelining_e2e.rs`, `tests/m4b_cross_compile_e2e.rs`, `tests/m7b_speed_ranking_and_timings_e2e.rs`, `tests/m7c2_live_upload_relay_e2e.rs`, `tests/m7c3_direct_lan_fetch_e2e.rs`, `tests/m7e1_bitcode_sharding_e2e.rs`, `tests/m7e2_bwob_bin_bitcode_sharding_e2e.rs`, `tests/m8b_binary_action_cache_e2e.rs`, `tests/m8d_cold_sharding_and_parallel_frontend_e2e.rs`, `tests/m9a1_multitenant_auth_e2e.rs`, `tests/m9a2_multitenant_storage_isolation_e2e.rs`, `tests/m9b1_worker_sandbox_and_validation_e2e.rs`, `tests/m9d_fair_share_quotas_and_metering_e2e.rs`

**Contracts:**

1. In `proto/shardc.proto` (`ToolchainInfo`, right after `bool cranelift_supported = 12;`):
```protobuf
  bool supports_darwin_lld_linking = 13;
```

2. In `src/worker/toolchain.rs`:
```rust
/// Returns `true` iff `target_triple` targets Apple macOS Darwin (`*-apple-darwin`).
pub fn is_darwin_target(target_triple: &str) -> bool {
    target_triple.ends_with("-apple-darwin")
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProbedLldBins {
    /// GNU/ELF-capable lld (`rust-lld`, `gcc-ld/ld.lld`, or `/usr/bin/ld.lld`).
    pub gnu_lld_bin: Option<PathBuf>,
    /// Darwin/Mach-O-capable lld (`rust-lld` or `/usr/bin/ld64.lld` / `/bin/ld64.lld`).
    pub darwin_lld_bin: Option<PathBuf>,
}

pub fn probe_lld_bins_for_toolchain(sysroot: &Path, host_triple: &str) -> ProbedLldBins;
// Internal helper (called by `probe_lld_bins_for_toolchain` with default system paths and by hermetic unit tests with `&[]` so host `/usr/bin/ld64.lld` does not affect unit tests):
fn probe_lld_bins_with_system_candidates(
    sysroot: &Path,
    host_triple: &str,
    gnu_system_candidates: &[&Path],
    darwin_system_candidates: &[&Path],
) -> ProbedLldBins;
```
- Update `DiscoveredToolchain`:
```rust
#[derive(Debug, Clone)]
pub struct DiscoveredToolchain {
    pub info: ToolchainInfo,
    pub rustc_bin: PathBuf,
    pub cgu_plugin_path: Option<PathBuf>,
    pub lld_bin: Option<PathBuf>,
    pub darwin_lld_bin: Option<PathBuf>,
    pub llvm_lib_path: Option<PathBuf>,
    pub rustup_toolchain_name: Option<String>,
}
```
- Keep `pub fn probe_lld_for_toolchain(sysroot: &Path, host_triple: &str) -> Option<PathBuf>` delegating to `probe_lld_bins_for_toolchain(sysroot, host_triple).gnu_lld_bin` so existing callers/tests stay green.
- Exact probe rules for `probe_lld_bins_for_toolchain`:
  - `rust_lld = sysroot/lib/rustlib/<host_triple>/bin/rust-lld`: if `is_file()`, BOTH `gnu_lld_bin = Some(rust_lld.clone())` and `darwin_lld_bin = Some(rust_lld)`!
  - Otherwise:
    - `gnu_lld_bin`: first existing file among `sysroot/lib/rustlib/<host_triple>/bin/gcc-ld/ld.lld`, `/usr/bin/ld.lld`, `/bin/ld.lld`.
    - `darwin_lld_bin`: first existing file among `/usr/bin/ld64.lld`, `/bin/ld64.lld` (NEVER `gcc-ld/ld.lld` or `/usr/bin/ld.lld`!).
- In `probe_rustc_binary_in_dir`:
  - `let probed_lld = probe_lld_bins_for_toolchain(&sysroot_path, &host_triple);`
  - `supports_sysroot_lld_linking = probed_lld.gnu_lld_bin.is_some();`
  - `supports_darwin_lld_linking = probed_lld.darwin_lld_bin.is_some();`
- In `merge_into_existing`:
  - OR-merge `existing.info.supports_darwin_lld_linking |= tc.info.supports_darwin_lld_linking;`
  - If `existing.darwin_lld_bin.is_none()` and `tc.darwin_lld_bin.is_some()`, copy `tc.darwin_lld_bin`.

3. In `src/worker/runner.rs`:
- `aggregate_toolchain_infos`: OR-merge `supports_darwin_lld_linking` gated by `allow_sysroot_lld` in both merge and push branches.
- Startup `!allow_sysroot_lld` (L1896) and `InstallToolchain` `!allow_sysroot_lld` (L2606): also clear `tc.info.supports_darwin_lld_linking = false; tc.darwin_lld_bin = None;`.
- `find_matching_toolchain_inner` (L4685–4754): when `parsed_link_mode == LinkMode::ClientVirtualSysroot`:
  - If `crate::worker::toolchain::is_darwin_target(&req.target_triple)`: require `tc.info.supports_darwin_lld_linking` and `tc.darwin_lld_bin.as_ref().is_some_and(|p| p.is_file())`, returning `lld_bin: tc.darwin_lld_bin.clone()` in `MatchedToolchain`.
  - Else (Linux): require `tc.info.supports_sysroot_lld_linking` and `tc.lld_bin.as_ref().is_some_and(|p| p.is_file())`, returning `lld_bin: tc.lld_bin.clone()`.

4. In `src/coordinator/state.rs`:
- `CanonicalToolchainKey` (`state.rs:3224–3277`): add `supports_darwin_lld_linking: bool` to the struct, `from_proto`, and `to_proto` so anonymized tenant/prewarmer `GetClusterStatus` preserves it.
- `toolchain_matches_spec` (`state.rs:4412–4440`): replace `(parsed_link_mode != ClientVirtualSysroot || tc.supports_sysroot_lld_linking)` with:
```rust
(parsed_link_mode != crate::proto::LinkMode::ClientVirtualSysroot
    || if crate::worker::toolchain::is_darwin_target(target_triple) {
        tc.supports_darwin_lld_linking
    } else {
        tc.supports_sysroot_lld_linking
    })
```
- `auto_install_targets` (`state.rs:1964–1968`): for `ClientVirtualSysroot`, check `tc.supports_darwin_lld_linking` when `is_darwin_target(&req.target_triple)` else `tc.supports_sysroot_lld_linking`.

5. In `src/client/daemon.rs`:
- Add `#[serde(default)] has_darwin_lld_worker: bool` to `DaemonResponse::TreeBundleWorker` (L676–692) and `pub has_darwin_lld_worker: bool` to `ClusterCapabilities` (L1001–1009).
- In `ClusterCapabilities::from_status` (L1015–1020): compute `has_darwin_lld_worker = status.workers.iter().any(|w| w.supports_tree_bundles && w.toolchains.iter().any(|tc| tc.supports_darwin_lld_linking))`.
- Plumb `has_darwin_lld_worker` in `DaemonRequest::HasTreeBundleWorker` handler (L4631–4653) and `DaemonClient::cluster_capabilities` (L9973–10018).
- In `ClusterHostSnapshot::best_eligible_worker_speed` (L1185–1186): mirror `toolchain_matches_spec` by requiring `tc.supports_darwin_lld_linking` when `parsed_link_mode == LinkMode::ClientVirtualSysroot && is_darwin_target(&req.target_triple)`, else `tc.supports_sysroot_lld_linking`.

**Steps:**
1. Add `bool supports_darwin_lld_linking = 13;` to `ToolchainInfo` in `proto/shardc.proto`.
2. Implement `is_darwin_target`, `ProbedLldBins`, `probe_lld_bins_for_toolchain`, `DiscoveredToolchain.darwin_lld_bin`, and `merge_into_existing` updates in `src/worker/toolchain.rs`.
3. Wire `supports_darwin_lld_linking` & `darwin_lld_bin` through `src/worker/runner.rs`, `src/coordinator/state.rs`, and `src/client/daemon.rs`.
4. Update all exhaustive `ToolchainInfo { ... }`, `ClusterCapabilities { ... }` (`src/client/daemon.rs`, `src/client/wrap.rs`), and `DiscoveredToolchain { ... }` (`src/worker/toolchain.rs`, `src/worker/runner.rs`) literals in the files listed in **Edit** to set `supports_darwin_lld_linking: false` / `has_darwin_lld_worker: false` / `darwin_lld_bin: None` (or `true` in new Darwin tests).
5. Add unit tests in `src/worker/toolchain.rs`, `src/coordinator/state.rs`, and `src/client/daemon.rs`.

**Tests:**
- In `src/worker/toolchain.rs`:
  - `probe_lld_bins_distinguishes_rust_lld_from_gcc_ld_lld_and_merges_darwin_capability`
- In `src/coordinator/state.rs`:
  - `toolchain_matches_spec_requires_darwin_lld_for_darwin_and_preserves_in_canonical_key`
- In `src/client/daemon.rs`:
  - `cluster_capabilities_propagates_has_darwin_lld_worker_independently_of_gnu_lld`

**Done when:**
- On `big-server-vm`: `cargo test --lib worker::toolchain && cargo test --lib coordinator::state && cargo test --lib client::daemon && cargo clippy --all-targets -- -D warnings` pass with 0 warnings.

**Commit:**
`refactor(proto,worker,coord): add supports_darwin_lld_linking capability and separate Darwin lld discovery`

---

## Phase 13b1.2 — Flavor-Tagged `SysrootMetadata`, Two-Mount Manifest/Sandbox Layout & `Option<GlibcVersion>` Decoupling

**Goal:** Generalize `SysrootMetadata` with backward-compatible `SysrootFlavor` (`Linux` vs `Darwin`), extend Coordinator manifest validation and Worker sandbox materialization to accept either Linux `"sysroot"` or mutually exclusive Darwin `"sysroot/sdk"` + `"sysroot/metadata.json"` + optional `"sysroot/ext"`, enforce worker flavor-vs-target verification, and remove all Linux-only `client_glibc.expect(...)` / `linked_glibc` assumptions from `ClientVirtualSysroot` plumbing.

**Edit:**
- `src/client/sysroot.rs`
- `src/coordinator/service.rs`
- `src/worker/sandbox.rs`
- `src/worker/executor.rs`
- `src/worker/runner.rs`
- `src/worker/lld_driver.rs`
- `src/client/daemon.rs`
- `src/client/wrap.rs`

**Contracts:**

1. In `src/client/sysroot.rs`:
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SysrootFlavor {
    #[default]
    Linux,
    Darwin,
}

pub const MAX_SYSROOT_FRAMEWORK_DIRS: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SysrootMetadata {
    pub version: u32,
    #[serde(default)]
    pub flavor: SysrootFlavor,
    pub target_triple: String,
    /// Linux-only: client glibc `(major, minor)`. `None` for Darwin.
    #[serde(default)]
    pub client_glibc: Option<(u32, u32)>,
    /// Linux-only: PT_INTERP dynamic linker path. `None` for Darwin.
    #[serde(default)]
    pub pt_interp: Option<String>,
    /// Linux-only: whether `Scrt1.o` PIE CRT objects are present.
    #[serde(default)]
    pub has_pie_crt: bool,
    /// Linux-only: whether `crt1.o` non-PIE CRT objects are present.
    #[serde(default)]
    pub has_non_pie_crt: bool,
    /// Darwin-only: macOS SDK version (e.g. `"14.5"`). `None` for Linux.
    #[serde(default)]
    pub sdk_version: Option<String>,
    /// Darwin-only: minimum macOS deployment version (e.g. `"13.0"`). `None` for Linux.
    #[serde(default)]
    pub min_macos_version: Option<String>,
    /// Darwin-only: Mach-O architecture (e.g. `"arm64"`). `None` for Linux.
    #[serde(default)]
    pub arch: Option<String>,
    /// Ordered external library subdirs inside the sysroot (`ext/0`, `ext/1`, ...).
    #[serde(default)]
    pub ext_dirs: Vec<String>,
    /// Darwin-only: ordered external framework subdirs (`ext/frameworks/0`, ...).
    #[serde(default)]
    pub framework_dirs: Vec<String>,
}
```
Helper methods on `SysrootMetadata` (all called in production code in this phase!):
```rust
impl SysrootMetadata {
    pub fn linux_client_glibc(&self) -> Option<(u32, u32)> {
        (self.flavor == SysrootFlavor::Linux).then_some(self.client_glibc).flatten()
    }

    pub fn expected_flavor_for_target(target_triple: &str) -> SysrootFlavor {
        if crate::worker::toolchain::is_darwin_target(target_triple) {
            SysrootFlavor::Darwin
        } else {
            SysrootFlavor::Linux
        }
    }
}

/// Validates `meta.flavor` and `meta.target_triple` match `req_target_triple`
/// (prevents cross-flavor spoofing on the worker).
pub fn validate_sysroot_flavor_matches_target(
    meta: &SysrootMetadata,
    req_target_triple: &str,
) -> anyhow::Result<()>;
```
Exact validation rules in `validate_sysroot_metadata(meta: &SysrootMetadata)`:
- `meta.version == SYSROOT_METADATA_VERSION` (1).
- `validate_toolchain_spec(&meta.target_triple)` and `!meta.target_triple.to_ascii_lowercase().ends_with(".json")`.
- `validate_ext_dirs(&meta.ext_dirs)`.
- Match `meta.flavor`:
  - `SysrootFlavor::Linux`:
    - Must NOT target Darwin (`!is_darwin_target(&meta.target_triple)`).
    - `client_glibc` must be `Some((major, _))` with `major >= 2`.
    - `pt_interp` must be `Some(ref p)` passing `validate_pt_interp(p)`.
    - `has_pie_crt` must be `true`.
    - Darwin-only fields must be empty/`None` (`sdk_version.is_none() && min_macos_version.is_none() && arch.is_none() && framework_dirs.is_empty()`).
  - `SysrootFlavor::Darwin`:
    - Must target Apple Silicon Darwin (`meta.target_triple == "aarch64-apple-darwin"` per Design Doc §1 Non-Goals, preventing mismatched `x86_64-apple-darwin` + `arch: "arm64"`).
    - Linux-only fields must be absent/false (`client_glibc.is_none() && pt_interp.is_none() && !has_pie_crt && !has_non_pie_crt`).
    - `sdk_version`: `Some(v)` matching strict dotted numeric version (`^[0-9]+(\.[0-9]+){0,2}$`, max 16 bytes, no leading zeros on multi-digit segments such as `"014.5"` or `"14.05"`, major parsed cleanly as `u32 >= 13` per macOS 13+ SDK floor).
    - `min_macos_version`: `Some(v)` matching strict dotted numeric version (same no-leading-zeros rule, max 16 bytes, major parsed cleanly as `u32 >= 11`).
    - `arch`: `Some("arm64")` (strictly Apple Silicon per M13 non-goals).
    - `framework_dirs`: `<= MAX_SYSROOT_FRAMEWORK_DIRS`, strictly increasing `ext/frameworks/<idx>` (no leading zeros).
- **Backward compatibility guarantee:** An existing v1 Linux `metadata.json` written before M13b-1 (without `"flavor"`, with `"client_glibc": [2, 36]`, `"pt_interp": "/lib64/..."`) deserializes cleanly into `SysrootFlavor::Linux` with `client_glibc: Some((2, 36))` and `pt_interp: Some(...)`!

2. In `src/coordinator/service.rs`:
- Update `validate_input_manifest(manifest: &[InputFile], link_mode: i32, target_triple: &str) -> Result<(), Status>` (updating both call sites at `service.rs:2920` and `service.rs:2973`):
  - Allowed `InputKind::TreeBundle` canonical paths: `"src" | "out" | "sysroot" | "sysroot/sdk" | "sysroot/ext"`.
  - Reject TreeBundle-vs-TreeBundle prefix collisions: if `seen_tree_roots` contains `"sysroot"`, it MUST NOT also contain `"sysroot/sdk"` or `"sysroot/ext"` (and vice versa).
  - Track `has_sysroot_metadata_file`: `true` if any `InputKind::Regular` entry has `canonical_path == "sysroot/metadata.json"`; reject duplicate `InputKind::Regular` entries at `"sysroot/metadata.json"` with `Status::invalid_argument`.
  - Reject `InputKind::Symlink` at `"sysroot/metadata.json"`.
  - Pass 2 (`Regular`/`Symlink` vs `TreeBundle` collision check): make the check **bidirectional** so a `Regular`/`Symlink` entry at `"sysroot"` cannot collide as a parent of `"sysroot/sdk"` or `"sysroot/ext"`:
    ```rust
    entry.canonical_path == *root
        || entry.canonical_path.strip_prefix(root).is_some_and(|r| r.starts_with('/'))
        || root.strip_prefix(entry.canonical_path.as_str()).is_some_and(|r| r.starts_with('/'))
    ```
  - Pass 3 (`link_mode == LinkMode::ClientVirtualSysroot as i32`):
    - If `crate::worker::toolchain::is_darwin_target(target_triple)`:
      - Reject `"sysroot"` single-mount TreeBundle.
      - Require `seen_tree_roots.contains("sysroot/sdk")` AND `has_sysroot_metadata_file`.
      - `"sysroot/ext"` TreeBundle is optional.
    - Else (Linux):
      - Reject `"sysroot/sdk"`, `"sysroot/ext"`, and `"sysroot/metadata.json"`.
      - Require `seen_tree_roots.contains("sysroot")`.
  - For `link_mode != LinkMode::ClientVirtualSysroot as i32`: reject `"sysroot/sdk"`, `"sysroot/ext"`, and `"sysroot/metadata.json"` (while preserving existing behavior for `"sysroot"`).

3. In `src/worker/sandbox.rs`:
- In `SandboxManager::materialize` (L185–360):
  - Pre-scan allowlist for `InputKind::TreeBundle`: `"src" | "out" | "sysroot" | "sysroot/sdk" | "sysroot/ext"`.
  - Reject TreeBundle-vs-TreeBundle prefix collisions (`"sysroot"` with `"sysroot/sdk"` or `"sysroot/ext"`).
  - Make the `Regular`/`Symlink` vs `TreeBundle` pre-scan collision check **bidirectional** (exact same condition as `service.rs` above) so `Regular`/`Symlink` `"sysroot"` is rejected ahead of materialization when `"sysroot/sdk"` or `"sysroot/ext"` is present.
  - In materialization match arm for `InputKind::TreeBundle` (`sandbox.rs:336–347`): update the second allowlist check at **`sandbox.rs:337`** to `"src" | "out" | "sysroot" | "sysroot/sdk" | "sysroot/ext"` AND call `fs::create_dir_all(&dest)` for `"sysroot"`, `"sysroot/sdk"`, and `"sysroot/ext"`.
  - Materialize `Regular` `"sysroot/metadata.json"` normally via existing `Regular` path (which creates parent `<job_dir>/sysroot` and hardlinks/copies `metadata.json` read-only inside `<job_dir>/sysroot/metadata.json`).

4. In `src/worker/executor.rs` & `src/worker/runner.rs`:
- Add `pub target_triple: String` to `SysrootLldConfig` (`src/worker/executor.rs:149–153`), populated from `req.target_triple.clone()` in `src/worker/runner.rs:4444` (and update all 10 `SysrootLldConfig` unit test literals in `src/worker/executor.rs` — `L5888, L6002, L6081, L6116, L6300, L6364, L6479, L6758, L7214, L8274` — to match their test `SysrootMetadata.target_triple`, plus test field-access updates for `Option` `client_glibc`/`pt_interp` at `executor.rs:5746–5747, 5828` and `sysroot.rs:2075–2076, 2140, 2183`).
- In `executor.rs:1874–1890`:
  - After `load_sysroot_metadata(&sysroot_dir)`, call `crate::client::sysroot::validate_sysroot_flavor_matches_target(&sysroot_meta, &lld_cfg.target_triple)` (note local binding at `executor.rs:1859` is `lld_cfg`): on error, return `ExecutionOutcome::LinkFallback { reason: format!("sysroot flavor/target mismatch: {e}"), missing_native_libs: Vec::new() }`.
  - Compute `sysroot_client_glibc = sysroot_meta.linux_client_glibc().map(|(major, minor)| GlibcVersion { major, minor })` (`Option<GlibcVersion>` — `Some` for Linux, `None` for Darwin!).
  - `ActionResult.linked_glibc` at `executor.rs:4008` already takes `Option<GlibcVersion>` directly!

5. In `src/worker/lld_driver.rs`:
- Add both new variants to `LldDriverError` (`src/worker/lld_driver.rs:50–60`):
```rust
#[error("unsupported client virtual sysroot flavor: {0}")]
UnsupportedFlavor(String),
#[error("invalid client virtual sysroot metadata: {0}")]
InvalidMetadata(String),
```
- In `translate_cc_args_to_lld_with_options`:
  - Match `meta.flavor`:
    - `SysrootFlavor::Linux`: read `let pt_interp = meta.pt_interp.as_deref().ok_or_else(|| LldDriverError::InvalidMetadata("missing pt_interp".into()))?;` and run the exact existing GNU `ld.lld` translation unchanged!
    - `SysrootFlavor::Darwin`: return `Err(LldDriverError::UnsupportedFlavor("darwin".to_string()))` (clean stub boundary for M13b-2).

6. In `src/client/daemon.rs` & `src/client/wrap.rs`:
- In `src/client/daemon.rs:5771–5787`, widen visibility from `pub(crate)` to `pub` so Phase 13b1.5 integration tests can test it directly, and update the `ClientVirtualSysroot` arm:
```rust
pub fn linked_glibc_compatible_for_request(
    req: &ExecuteRequest,
    result: &ActionResult,
) -> bool {
    // ...
    Ok(crate::proto::LinkMode::ClientVirtualSysroot) => {
        if crate::worker::toolchain::is_darwin_target(&req.target_triple) {
            req.client_glibc.is_none() && result.linked_glibc.is_none()
        } else {
            matches!(
                (result.linked_glibc, req.client_glibc),
                (Some(built), Some(c)) if (built.major, built.minor) <= (c.major, c.minor)
            )
        }
    }
    // ...
}
```
- In `src/client/wrap.rs` (L697–792), update the exact signatures and logic of all 5 helpers to take `client_glibc: Option<GlibcVersion>` and `target_triple: &str` (updating all call sites at `wrap.rs:2104`, `wrap.rs:7400`, and unit tests at `wrap.rs:11138–11455`):
```rust
fn is_native_worker_glibc_compatible(
    client_glibc: Option<GlibcVersion>,
    caps: ClusterCapabilities,
) -> bool {
    let Some(cg) = client_glibc else {
        return false;
    };
    let client_ver = (cg.major, cg.minor);
    caps.has_native_linking_worker
        && caps.min_native_linking_glibc.is_some_and(|w| w <= client_ver)
}

fn should_prepare_base_sysroot(
    is_proc_macro: bool,
    target_triple: &str,
    client_glibc: Option<GlibcVersion>,
    caps: ClusterCapabilities,
    requires_virtual_sysroot: bool,
) -> bool {
    let is_darwin = crate::worker::toolchain::is_darwin_target(target_triple);
    let has_lld = if is_darwin {
        caps.has_darwin_lld_worker
    } else {
        caps.has_sysroot_lld_worker
    };
    if !caps.has_tree_bundle_worker || !has_lld {
        return false;
    }
    if is_darwin {
        return !is_proc_macro;
    }
    client_glibc.is_some()
        && (requires_virtual_sysroot
            || !is_proc_macro
            || !is_native_worker_glibc_compatible(client_glibc, caps))
}

fn select_remote_link_mode(
    is_proc_macro: bool,
    target_triple: &str,
    client_glibc: Option<GlibcVersion>,
    caps: ClusterCapabilities,
    has_base_sysroot: bool,
    requires_virtual_sysroot: bool,
) -> Option<LinkMode> {
    let is_darwin = crate::worker::toolchain::is_darwin_target(target_triple);
    let has_lld = if is_darwin {
        caps.has_darwin_lld_worker
    } else {
        caps.has_sysroot_lld_worker
    };
    let sysroot_compatible = caps.has_tree_bundle_worker && has_lld && has_base_sysroot;
    if is_darwin {
        return (!is_proc_macro && sysroot_compatible).then_some(LinkMode::ClientVirtualSysroot);
    }
    if requires_virtual_sysroot {
        return (client_glibc.is_some() && sysroot_compatible)
            .then_some(LinkMode::ClientVirtualSysroot);
    }
    let native_compatible = is_native_worker_glibc_compatible(client_glibc, caps);
    if is_proc_macro {
        if native_compatible {
            Some(LinkMode::WorkerNativeLibc)
        } else if client_glibc.is_some() && sysroot_compatible {
            Some(LinkMode::ClientVirtualSysroot)
        } else {
            None
        }
    } else if client_glibc.is_some() && sysroot_compatible {
        Some(LinkMode::ClientVirtualSysroot)
    } else if native_compatible {
        Some(LinkMode::WorkerNativeLibc)
    } else {
        None
    }
}

fn should_prepare_base_sysroot_opt(
    is_proc_macro: bool,
    target_triple: &str,
    client_glibc: Option<GlibcVersion>,
    caps: Option<ClusterCapabilities>,
    requires_virtual_sysroot: bool,
) -> bool {
    match caps {
        Some(c) => should_prepare_base_sysroot(
            is_proc_macro,
            target_triple,
            client_glibc,
            c,
            requires_virtual_sysroot,
        ),
        None => {
            if crate::worker::toolchain::is_darwin_target(target_triple) {
                !is_proc_macro
            } else {
                client_glibc.is_some()
            }
        }
    }
}

fn select_remote_link_mode_opt(
    is_proc_macro: bool,
    target_triple: &str,
    client_glibc: Option<GlibcVersion>,
    caps: Option<ClusterCapabilities>,
    has_base_sysroot: bool,
    requires_virtual_sysroot: bool,
) -> Option<LinkMode> {
    match caps {
        Some(c) => select_remote_link_mode(
            is_proc_macro,
            target_triple,
            client_glibc,
            c,
            has_base_sysroot,
            requires_virtual_sysroot,
        ),
        None => {
            let is_darwin = crate::worker::toolchain::is_darwin_target(target_triple);
            if has_base_sysroot && (is_darwin || client_glibc.is_some()) && (!is_darwin || !is_proc_macro) {
                Some(LinkMode::ClientVirtualSysroot)
            } else if !is_darwin && !requires_virtual_sysroot && client_glibc.is_some() {
                Some(LinkMode::WorkerNativeLibc)
            } else {
                None
            }
        }
    }
}
```
  - Eliminate the `client_glibc.expect(...)` panics at `wrap.rs:2104` and `wrap.rs:7400` by passing `client_glibc` directly as `Option<GlibcVersion>` along with `&target_triple`.
  - Keep `is_native_linux_glibc_link_eligible` gating remote linking strictly to Linux targets in M13b-1 (zero behavior change until M13b-2 enables Darwin remote linking!).

**Steps:**
1. Update `SysrootMetadata`, `SysrootFlavor`, `validate_sysroot_metadata`, and `validate_sysroot_flavor_matches_target` in `src/client/sysroot.rs`, updating Linux builders and unit tests.
2. Update `validate_input_manifest` in `src/coordinator/service.rs` (both call sites) and `SandboxManager::materialize` in `src/worker/sandbox.rs`.
3. Add `target_triple` to `SysrootLldConfig` in `src/worker/executor.rs` & `src/worker/runner.rs`, enforce `validate_sysroot_flavor_matches_target`, and make `sysroot_client_glibc` optional.
4. Update `src/worker/lld_driver.rs` to dispatch on `meta.flavor` (`Linux` unchanged, `Darwin` returns `LldDriverError::UnsupportedFlavor`).
5. Update `linked_glibc_compatible_for_request` in `src/client/daemon.rs` and decouple `client_glibc` from `.expect(...)` in `src/client/wrap.rs`.
6. Update existing struct literals in `executor.rs` / `lld_driver.rs` / `sysroot.rs` unit tests and add new flavor/layout unit tests.

**Tests:**
- In `src/client/sysroot.rs`:
  - `sysroot_metadata_v1_linux_json_without_flavor_deserializes_as_linux`
  - `sysroot_metadata_darwin_validates_sdk_floor_arch_and_rejects_linux_fields`
  - `validate_sysroot_flavor_matches_target_rejects_cross_flavor_spoofing`
- In `src/coordinator/service.rs`:
  - `validate_input_manifest_accepts_darwin_two_mount_and_rejects_mixed_layouts`
- In `src/worker/sandbox.rs`:
  - `sandbox_materializes_darwin_two_mount_sysroot_and_rejects_prefix_collision`
- In `src/worker/lld_driver.rs`:
  - `translate_cc_args_returns_unsupported_flavor_for_darwin_in_m13b1`
- In `src/client/daemon.rs`:
  - `linked_glibc_compatible_allows_none_for_darwin_sysroot_and_fails_closed_for_linux`

**Done when:**
- On `big-server-vm`: `cargo test --lib client::sysroot && cargo test --lib coordinator::service && cargo test --lib worker::sandbox && cargo test --lib worker::executor && cargo test --lib worker::lld_driver && cargo test --lib client::daemon && cargo test --lib client::wrap && cargo clippy --all-targets -- -D warnings` pass with 0 warnings.

**Commit:**
`refactor(sysroot,sandbox,worker): generalize SysrootMetadata flavor, two-mount manifest layout, and optional glibc`

---

## Phase 13b1.4 — Target-Aware Stateful Link-Arg & Framework Validator

*(Runs in parallel with Phase 13b1.2 after Phase 13b1.1! Zero Edit-list overlap with 13b1.2.)*

**Goal:** Make `src/coordinator/validate.rs` target-aware and stateful for `-C link-arg`/`-C link-args`, allowing `-L framework=/__shardc__/...`, `-l framework=<name>`, and validated Darwin linker flags strictly for Darwin `ClientVirtualSysroot` while preserving every Linux allowlist/denylist rule unchanged.

**Edit:**
- `src/coordinator/validate.rs`
- `src/client/classify.rs`

**Contracts:**

1. In `src/coordinator/validate.rs`:
- Keep `pub fn is_allowed_link_arg_token(tok: &str) -> bool` intact (Linux stateless check).
- Add stateful validator used by BOTH `src/coordinator/validate.rs` and `src/client/classify.rs`:
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PendingDarwinLinkArg {
    #[default]
    None,
    FrameworkName,
    RpathValue,
    UndefinedMode,
}

#[derive(Debug, Clone, Default)]
pub struct DarwinLinkArgValidator {
    pending: PendingDarwinLinkArg,
}

impl DarwinLinkArgValidator {
    pub fn is_idle(&self) -> bool {
        self.pending == PendingDarwinLinkArg::None
    }
    pub fn push_token(&mut self, tok: &str) -> Result<(), String>;
    pub fn finish(&self) -> Result<(), String>;
}
```
Exact Darwin linker flag allowlist (`DarwinLinkArgValidator::push_token`) — strictly enforcing Design Doc §3.2 #4:
- **Outer token pre-check (`push_token`):** Reject empty tokens, any `tok.chars().any(|c| c.is_whitespace() || c.is_control())` (matching `is_allowed_link_arg_token`), or `\` (do **not** reject `..` or `/` or `@` before `-Wl,` splitting or `PendingDarwinLinkArg::RpathValue` dispatch).
- **If `self.pending == PendingDarwinLinkArg::None` and `tok` starts with `"-Wl,"`:**
  - Reject empty remainder after `"-Wl,"`.
  - Split remainder on `','`, reject empty subtokens, and feed each subtoken through `self.push_single_darwin_subtoken(sub)?`.
  - Require `self.pending == PendingDarwinLinkArg::None` at the end of the `-Wl,...` token (a `-Wl,...` flag may not leave a dangling pair open across tokens).
- **Otherwise:** call `self.push_single_darwin_subtoken(tok)?`.
- **Exact `push_single_darwin_subtoken(sub)` rules:**
  - If `self.pending == PendingDarwinLinkArg::FrameworkName`: require `is_valid_darwin_ident(sub)` (`1..=128` bytes, starts with `[A-Za-z0-9_+]`, all bytes `[A-Za-z0-9_.+-]`, no `..`, `/`, `\`, `@`, `:`, `=`); reset `pending = None`.
  - If `self.pending == PendingDarwinLinkArg::RpathValue`: require `is_valid_darwin_rpath_value(sub)`:
    - `1..=512` bytes, no whitespace/control/`\`.
    - Either exact `"@rpath" | "@loader_path" | "@executable_path"`, OR prefixed with `"@rpath/" | "@loader_path/" | "@executable_path/"` followed by `/`-separated non-empty segments where every segment strictly matches `[A-Za-z0-9_.+-]+` (explicitly allowing `..` segments such as `@loader_path/../lib`, while rejecting empty segments like `@rpath/` or `@rpath//lib` and any second `@`).
    - Reset `pending = None`.
  - If `self.pending == PendingDarwinLinkArg::UndefinedMode`: require `sub == "dynamic_lookup"`; reset `pending = None`.
  - If `self.pending == PendingDarwinLinkArg::None`:
    - Unconditionally reject leading `'@'` (response file injection!), `'/'`, `".."`, `'\\'`, or explicitly forbidden flags (`-syslibroot`, `-F`, `-exported_symbols_list`, `-reexported_symbols_list`, `-order_file`, `-sectcreate`, `-filelist`, `-dylib`, `-install_name`, or any `-F*` prefix).
    - `"-framework"` | `"-weak_framework"` → `self.pending = PendingDarwinLinkArg::FrameworkName`
    - `"-rpath"` → `self.pending = PendingDarwinLinkArg::RpathValue`
    - `"-undefined"` → `self.pending = PendingDarwinLinkArg::UndefinedMode`
    - `"-dead_strip"` | `"-ObjC"` | `"-all_load"` | `"-no_deduplicate"` | `"-pie"` | `"-s"` | `"-S"` → allowed
    - `sub` starting with `"-l"` (len > 2): validate `&sub[2..]` via `is_valid_darwin_ident` (strictly `[A-Za-z0-9_.+-]+`, `1..=128` bytes, starts with `[A-Za-z0-9_+]`, no `:`, `=`, `..`, `/`, `\`, `@` — do NOT reuse `validate_link_lib_name_part`, which allows `:` verbatim syntax!)
    - Anything else → `Err(...)`.
- `finish()` returns `Err("dangling Darwin link-arg flag")` if `self.pending != PendingDarwinLinkArg::None`.

2. Update `validate_normalized_args(&req.normalized_args, link_mode, &req.target_triple)` in `src/coordinator/validate.rs`:
- Pass `is_darwin = crate::worker::toolchain::is_darwin_target(target_triple)` to `validate_codegen_value`, `validate_l_search_path`, and `validate_link_lib`:
  - `validate_l_search_path(val, link_mode, is_darwin)`: allow `"framework"` kind prefix ONLY when `is_darwin && link_mode == LinkMode::ClientVirtualSysroot` (still strictly requiring `is_under_canonical_root(path)`!). Linux & non-sysroot modes keep rejecting `-L framework=`.
  - `validate_link_lib(val, link_mode, is_darwin)`: allow `kind == "framework"` when `link_mode == LinkMode::None || (is_darwin && link_mode == LinkMode::ClientVirtualSysroot)`. Linux `ClientVirtualSysroot` keeps rejecting `-l framework=`.
  - `validate_codegen_value(val, link_mode, is_darwin, &mut darwin_link_arg_state)`:
    - When `is_darwin && link_mode == LinkMode::ClientVirtualSysroot`: feed `-C link-arg=<rhs>` or whitespace-split `-C link-args=<rhs>` tokens into `darwin_link_arg_state.push_token(tok)?`, and call `darwin_link_arg_state.finish()?` at the end of `validate_normalized_args`!
    - When `!is_darwin` or `link_mode != ClientVirtualSysroot`: run exact existing `validate_link_arg_token` unchanged!

3. In `src/client/classify.rs`:
- **Host-aware entry point (handles native macOS builds where Cargo omits `--target`):**
  ```rust
  pub fn classify_rustc_args_for_host(
      args: &[String],
      cwd: &Path,
      manifest_dir: Option<&Path>,
      out_dir_env: Option<&Path>,
      cargo_target_dir_env: Option<&Path>,
      exclude_crates: &[String],
      default_target_triple: Option<&str>,
  ) -> Classification;
  ```
  Have existing `pub fn classify_rustc_args(...)` delegate directly to `classify_rustc_args_for_host(..., None)` (so all existing tests remain unchanged regardless of host OS, and `classify_rustc_args_for_host` has a live non-test caller immediately in Phase `13b1.4`; Phase `13b1.3` wires `wrap.rs:1332` to pass `cfg!(all(target_os = "macos", target_arch = "aarch64")).then_some("aarch64-apple-darwin")`).
- **Order-independent Pass-1 `--target` extraction (zero `arg_idx` shifting):**
  - Extract `pre_target_triple` in a small Pass-1 helper (or inside `extract_dag_context`, stopping at `"--"` and skipping `is_two_arg_value_flag(arg)` so `--cfg --target` or positional `-- --target` cannot spoof it, with last `--target` winning to match Pass 2 L1045).
  - Compute `let effective_target = pre_target_triple.as_deref().or(default_target_triple).unwrap_or("");` and `let is_darwin = crate::worker::toolchain::is_darwin_target(effective_target);` BEFORE Pass 2 starts:
    - For Linux (`!is_darwin`): Pass 2 runs exact existing `apply_remote_link_codegen_action` unchanged!
    - For Darwin (`is_darwin`): Pass 2 still runs the existing `"linker"`, `"linker-flavor"`, and `"target-feature=+crt-static"` checks, and maintains a `mut darwin_link_arg_validator = DarwinLinkArgValidator::default()` for `"link-arg"` / `"link-args"`:
      - For `link-arg=<v>`: if `v.is_empty()` disqualify; else if `darwin_link_arg_validator.is_idle()` and `is_strippable_fuse_ld_token(v)`, strip; else feed `v` into `darwin_link_arg_validator.push_token(v)` (disqualifying on `Err`).
      - For `link-args=<rhs>`: iterate whitespace-split tokens (`total` count); if `total == 0` return `Disqualify` (matching `validate.rs:493, 509`); strip `is_strippable_fuse_ld_token(tok)` ONLY when `darwin_link_arg_validator.is_idle()`, else feed into `darwin_link_arg_validator.push_token(tok)` (disqualifying on `Err`).
      - After Pass 2 finishes, if `darwin_link_arg_validator.finish().is_err()`, set `remote_link_disqualified = true`!
  - Zero `arg_idx` shifting, 100% order-independent of `--target` position, works for native macOS builds omitting `--target`, and matches `coordinator::validate`! *(Note: if adding an 8th parameter to `apply_remote_link_codegen_action` at `classify.rs:616`, annotate with `#[allow(clippy::too_many_arguments)]` for `clippy -D warnings`.)*

**Steps:**
1. Implement `PendingDarwinLinkArg`, `DarwinLinkArgValidator`, and target-aware `validate_normalized_args` / `validate_codegen_value` / `validate_l_search_path` / `validate_link_lib` in `src/coordinator/validate.rs`.
2. Reuse `DarwinLinkArgValidator` in `src/client/classify.rs` for Darwin link-arg classification (keeping Linux classification untouched).
3. Add comprehensive unit tests covering paired two-token flags across consecutive `-C link-arg=` args, `-C link-args="..."`, `-Wl,...`, `@rpath` / `@loader_path` / `@executable_path`, dangling flags, and every forbidden Darwin flag from §3.2 #4.

**Tests:**
- In `src/coordinator/validate.rs`:
  - `validate_darwin_client_virtual_sysroot_allows_frameworks_rpath_and_stateful_link_args`
  - `validate_darwin_client_virtual_sysroot_rejects_forbidden_flags_raw_at_and_dangling_pairs`
  - `validate_linux_client_virtual_sysroot_still_rejects_darwin_flags_and_frameworks`
- In `src/client/classify.rs`:
  - `classify_darwin_stateful_link_args_matches_coordinator_validator` (including `classify_rustc_args_for_host` with `default_target_triple = Some("aarch64-apple-darwin")` and no `--target` flag)

**Done when:**
- On `big-server-vm`: `cargo test --lib coordinator::validate && cargo test --lib client::classify && cargo clippy --all-targets -- -D warnings` pass with 0 warnings.

**Commit:**
`refactor(validate,classify): add target-aware stateful Darwin linker flag and framework validation`

---

## Phase 13b1.3 — `NativeLibKind::Framework` & Target-Aware OS Runtime Libraries

*(Runs after Phases `13b1.2` and `13b1.4` merge.)*

**Goal:** Add `NativeLibKind::Framework`, `ExternalLibKind::Framework`, and target-aware `is_standard_os_runtime_lib_for_target`, propagating `-l framework=` through `DagStore` and parsing `-L framework=` in `classify.rs` while keeping Linux remote-link behavior unchanged.

**Edit:**
- `src/client/dag.rs`
- `src/client/sysroot.rs`
- `src/client/classify.rs`
- `src/client/wrap.rs`

**Contracts:**

1. In `src/client/dag.rs`:
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeLibKind {
    Dylib,
    Static,
    Framework,
}

pub const LINUX_STANDARD_RUNTIME_LIBS: &[&str] = &[
    "c", "m", "pthread", "dl", "rt", "util", "gcc_s",
];
pub const DARWIN_STANDARD_RUNTIME_LIBS: &[&str] = &[
    "System", "iconv", "resolv", "objc",
];

/// Returns `true` iff `name` is a standard OS runtime library provided by the
/// base virtual sysroot for `target_triple`.
pub fn is_standard_os_runtime_lib_for_target(name: &str, target_triple: &str) -> bool {
    if crate::worker::toolchain::is_darwin_target(target_triple) {
        DARWIN_STANDARD_RUNTIME_LIBS.contains(&name)
    } else {
        is_standard_os_runtime_lib(name)
    }
}
```
- Keep `pub fn is_standard_os_runtime_lib(name: &str) -> bool` checking `LINUX_STANDARD_RUNTIME_LIBS.contains(&name)`.
- `filter_native_libs_for_dag_record`: `NativeLibKind::Framework` is preserved in `<digest>.libs.json` (just like `Dylib` and `-bundle` `Static`) for non-proc-macro outputs so upstream crates like `core-foundation-sys` / `security-framework-sys` propagate their frameworks transitively to downstream `bin`/`--test` crates.

2. In `src/client/sysroot.rs`:
- Add `Framework` variant to `ExternalLibKind` (`#[serde(rename_all = "snake_case")]` -> `"framework"`).
- Replace duplicate `const STANDARD_RUNTIME_LIBS` in `mod linux` (`sysroot.rs:418`) by iterating `crate::client::dag::LINUX_STANDARD_RUNTIME_LIBS` at `sysroot.rs:757` and calling `crate::client::dag::is_standard_os_runtime_lib` at `sysroot.rs:1137` and `sysroot.rs:1295` (single source of truth).
- In Linux `build_augmented_sysroot_impl`:
  - At the **top** of the `while let Some(lib) = queue.pop_front()` loop (BEFORE the `!lib.verbatim` standard-runtime skip check at `sysroot.rs:1284`), reject `ExternalLibKind::Framework` with the struct variant:
    ```rust
    if lib.kind == ExternalLibKind::Framework {
        return Err(ExternalSysrootError::InvalidLibrary {
            path: lib.name.clone(),
            reason: "framework libraries require darwin sysroot".to_string(),
        });
    }
    ```
  - Handle `ExternalLibKind::Framework => return false,` in `is_satisfied_in_target` (`sysroot.rs:1171`, where match arms have unit type `()`) and handle `ExternalLibKind::Framework` in the exhaustive `match lib.kind` at `sysroot.rs:1325`.

3. In `src/client/classify.rs`:
- Add `pub external_framework_search_dirs: Vec<PathBuf>` to `ClassifiedRemote`. Every `-L framework=<dir>` is lexically normalized, deduplicated, and pushed into `external_framework_search_dirs` (stripped from `normalized_args`).
- In `parse_link_lib_value` (`classify.rs:235–329`): parse `kind == "framework"` into `NativeLibKind::Framework` (`verbatim: false`, `bundle: false`, `safe: !lookup_name.is_empty()` and safe chars) so `extract_dag_context` records `-l framework=<name>` in `DagLocalContext.cli_native_libs` (persisting it in `<digest>.libs.json`!).
- Because Pass 1 (updated in Phase `13b1.4`) computes `effective_target` and `is_darwin` before Pass 2 (honoring `default_target_triple` when `--target` is omitted):
  - Evaluate `is_standard_os_runtime_lib_for_target(&spec.name, effective_target)` for `NativeLibKind::Dylib`.
  - Track `has_framework_lib: bool` when `NativeLibKind::Framework` is seen.
  - On non-Darwin targets (`!is_darwin`): any `NativeLibKind::Framework` or `-L framework=` sets `remote_link_disqualified = true` (100% preserving existing Linux behavior!).
  - On Darwin targets (`is_darwin`): `NativeLibKind::Framework` and `-L framework=` do NOT disqualify `bin`/`--test` remote linking; `proc_macro_disqualified` disqualifies `has_external_dylib_lib || has_framework_lib`; and `requires_external_native_linking` includes `|| !external_framework_search_dirs.is_empty()` (standard SDK frameworks resolve from `sysroot/sdk` in M13b-2).

4. In `src/client/wrap.rs`:
- At `wrap.rs:1332`, switch `classify_rustc_args(...)` to `classify_rustc_args_for_host(..., cfg!(all(target_os = "macos", target_arch = "aarch64")).then_some("aarch64-apple-darwin"))` (100% behavior-preserving `None` on Linux, and enables native Apple Silicon macOS host builds that omit `--target`).
- In `build_proactive_external_lib_requests` (`wrap.rs:801–804`): map `NativeLibKind::Framework => ExternalLibKind::Framework`.
- Update `compute_needs_external_sysroot(classified, proactive_libs, target_triple: &str)` (`wrap.rs:820–845`) to use `is_standard_os_runtime_lib_for_target(&l.name, target_triple)` and handle `ExternalLibKind::Framework => !crate::worker::toolchain::is_darwin_target(target_triple) || !classified.external_framework_search_dirs.is_empty()` (so Apple system frameworks resolve from `sysroot/sdk` on Darwin while any stray `Framework` DAG dep on Linux fails closed via augmented sysroot rejection; and treat `ExternalLibKind::Framework` as external for `proc_macro_has_external_dylib`).
- Update `missing_lib_token_to_request(token: &str)` (`wrap.rs:884–902`): recognize `token.strip_prefix("framework:").filter(|s| !s.is_empty())` → `ExternalLibRequest { kind: ExternalLibKind::Framework, name: name.to_string(), verbatim: false }`.

**Steps:**
1. Add `NativeLibKind::Framework`, `LINUX_STANDARD_RUNTIME_LIBS`, `DARWIN_STANDARD_RUNTIME_LIBS`, and `is_standard_os_runtime_lib_for_target` in `src/client/dag.rs`.
2. Add `ExternalLibKind::Framework`, deduplicate `STANDARD_RUNTIME_LIBS`, and handle `Framework` in `build_augmented_sysroot_impl` / `is_satisfied_in_target` in `src/client/sysroot.rs`.
3. Update `-l framework=` / `-L framework=` parsing and target-aware runtime lib checks in `src/client/classify.rs` (updating the existing `-l framework=Security` test at `classify.rs:3411` to assert `cli_native_libs` records `Framework` while Linux still disqualifies remote link; drop any now-unused `is_standard_os_runtime_lib` imports in `classify.rs` and `wrap.rs` for `clippy -D warnings`).
4. Wire `Framework` and `target_triple` into `build_proactive_external_lib_requests`, `compute_needs_external_sysroot`, and `missing_lib_token_to_request` in `src/client/wrap.rs`.

**Tests:**
- In `src/client/dag.rs`:
  - `is_standard_os_runtime_lib_for_target_distinguishes_linux_and_darwin`
  - `dag_native_libs_propagates_framework_specs_transitively`
- In `src/client/classify.rs`:
  - `classify_parses_framework_lib_and_handles_target_flag_after_dash_l`
- In `src/client/wrap.rs`:
  - `compute_needs_external_sysroot_uses_darwin_os_runtime_libs_and_framework_token`

**Done when:**
- On `big-server-vm`: `cargo test --lib client::dag && cargo test --lib client::sysroot && cargo test --lib client::classify && cargo test --lib client::wrap && cargo clippy --all-targets -- -D warnings` pass with 0 warnings.

**Commit:**
`refactor(dag,classify,sysroot,wrap): add NativeLibKind::Framework and target-aware OS runtime lib tables`

---

## Phase 13b1.5 — M13b-1 Contract & Regression Verification E2E Suite

**Goal:** Add an integration test suite verifying every M13b-1 contract end-to-end against an in-process Coordinator, Worker, and Daemon while confirming existing Linux `ClientVirtualSysroot` BwoB behavior is untouched.

**Edit:**
- `tests/m13b1_sysroot_abstraction_e2e.rs` *(new)*

**Tests (exact named tests in `tests/m13b1_sysroot_abstraction_e2e.rs`):**
1. `m13b1_e2e_worker_darwin_lld_capability_routing_and_anonymized_cluster_status`:
   - Registers two workers on an in-process `--multi-tenant` Coordinator: one advertising `supports_sysroot_lld_linking = true, supports_darwin_lld_linking = false` (GNU-only `ld.lld`), and one advertising `supports_sysroot_lld_linking = true, supports_darwin_lld_linking = true` (`rust-lld`).
   - Verifies tenant `GetClusterStatus` preserves `supports_darwin_lld_linking` across `CanonicalToolchainKey` anonymization, `ClusterCapabilities::from_status` sets `has_darwin_lld_worker = true`, and a Darwin `ClientVirtualSysroot` request routes exclusively to the Darwin-capable worker (while a Linux `ClientVirtualSysroot` request can match either).
2. `m13b1_e2e_darwin_two_mount_manifest_validation_sandbox_and_flavor_mismatch`:
   - Verifies Coordinator accepts a valid Darwin `ClientVirtualSysroot` request with `"sysroot/sdk"` `TreeBundle` + `"sysroot/metadata.json"` `Regular` + optional `"sysroot/ext"` `TreeBundle`, stateful Darwin link args (`-C link-arg=-framework -C link-arg=Security -C link-arg=-rpath -C link-arg=@loader_path/../lib`), and `-l framework=CoreFoundation`, while rejecting:
     - mixed `"sysroot"` + `"sysroot/sdk"` layouts,
     - Linux `ClientVirtualSysroot` with `"sysroot/sdk"`,
     - Darwin `ClientVirtualSysroot` with forbidden `-C link-arg=-syslibroot` / `-C link-arg=@evil.rsp` / `-C link-arg=-exported_symbols_list`.
   - Verifies Worker `SandboxManager::materialize` materializes `"sysroot/sdk"`, `"sysroot/metadata.json"`, and `"sysroot/ext"` into `<job_dir>/sysroot/{sdk,metadata.json,ext}` and `validate_sysroot_flavor_matches_target` rejects a Linux `metadata.json` paired with `aarch64-apple-darwin` (and vice versa).
3. `m13b1_e2e_framework_dag_propagation_and_linux_bwob_regression_check`:
   - Verifies a `DagStore` dependency chain (`app` → `mid` → `sys_crate` with `-l framework=CoreFoundation` and `-l dylib=System`) propagates `NativeLibKind::Framework` transitively while classifying `System` as a Darwin standard OS runtime lib (and `c`/`m`/`pthread` as Linux standard OS runtime libs), and verifies `linked_glibc_compatible_for_request` accepts `(None, None)` for Darwin while failing closed on `(None, Some(_))` for Linux.

**Done when:**
- On `big-server-vm`:
  - `cargo test --test m13b1_sysroot_abstraction_e2e`
  - `cargo test --test m6d1_sysroot_lld_e2e`
  - `cargo test --test m6d2_external_libs_e2e`
  - `cargo test --lib -- --skip codegen_plugin_builds_embedded_source_on_local_nightly_if_present`
  - `cargo clippy --all-targets -- -D warnings`

**Commit:**
`test(m13b1): add E2E contract and regression tests for multi-flavor sysroot and Darwin validation`
