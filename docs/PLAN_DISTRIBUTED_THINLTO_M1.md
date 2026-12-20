# Plan: Distributed & Cloud-Cached ThinLTO — Milestone 1

## Summary

Milestone 1 enables remote Linux `ClientVirtualSysroot` linking for explicit `-C linker-plugin-lto` binaries (`bin`/`--test`/`cdylib`) strictly using toolchain-bundled `rust-lld` (with thin `./target`, final-binary Action Caching, and safe stripping of host-specific ThinLTO driver link-args such as `-B<rustc-sysroot>/.../gcc-ld`, `-Wl,--thinlto-jobs=*`, `-Wl,--thinlto-cache-dir=*`, `-Wl,--thinlto-cache-policy=*`, and `-C linker=clang-<N>`), adds worker probing/caching/propagation of `supports_bundled_rust_lld`, `supports_dtlto_leader`, and versioned `clang-22`/`clang-23` DTLTO backend capabilities across Worker → Coordinator → Client, and pre-bakes `clang-22` + `clang-23` into the `shardc-cloud` worker AMI.

## Prerequisites
- Clean `many-rusts` `main` (commit `a03f4c9` or later, containing the LLVM 23 `bitcode.rs` fix).
- Clean `shardc-cloud` `main` (for Phase 5 AMI script updates; Phase 5 lives in `/home/sebastien/travaux/shardc-cloud`).
- Local Cargo invocations MUST use `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent`.

## Read First
- `docs/DESIGN_DISTRIBUTED_THINLTO.md` (§3.2.A, §3.2.E, §4 D1/D2, §5, §6 Milestone 1)
- `proto/shardc.proto` (lines 11–28, 239–276, 559–589)
- `src/guest_proto.rs` (lines 198–227), `src/worker/guest_client.rs` (lines 623–666), `src/guest/init.rs` (lines 617–665)
- `src/action_key.rs` (lines 995–1025)
- `src/toolchain.rs` (lines 489–560, 632–755, 957–1065)
- `src/worker/clang.rs` (lines 20–45, 297–422), `src/worker/discovery_cache.rs` (lines 15–245, 374–395, 862–885)
- `src/worker/runner.rs` (lines 2054–2135, 2638–2654, 3077–3086, 3495–3560, 4374–4381, 7596–7705)
- `src/worker/executor.rs` (lines 2574–2658)
- `src/coordinator/validate.rs` (lines 226–303, 1315–1323), `src/coordinator/state.rs` (lines 635–674, 904–930, 1935–1975, 2106–2244, 2652–2668, 4688–4714, 4781–5045, 7585–8185)
- `src/client/classify.rs` (lines 48–78, 636–815, 1292–1345, 1652–1795, 2226–2232, 2423–2465)
- `src/client/wrap.rs` (lines 707–742, 1515–1566, 2118–2128, 2539–2552, 4247–4268)
- `src/client/remote_link.rs` (lines 185–397, 645–743), `src/client/remote_exec.rs` (lines 2190–2270)
- `src/client/daemon.rs` (lines 1065–1103, 1739–1855, 2054–2079, 7452–7472, 18124–18167)
- `src/client/rustdoc_wrap.rs` (lines 749–765, 955–995, 1850–1860)
- `/home/sebastien/travaux/shardc-cloud/deploy/aws/build-worker-ami.sh` (lines 300–340, 515–550) and `worker-files/smoke-test-ami.sh` (lines 70–160)

## What It Is, and What It Is Not
- **What works when done:**
  - Linux `ClientVirtualSysroot` builds using explicit `-C linker-plugin-lto` (including Databend-style `-B<sysroot>/.../gcc-ld`, `-Wl,--thinlto-jobs=*`, `-Wl,--thinlto-cache-dir=*`, `-Wl,--thinlto-cache-policy=*`, `-C linker=clang-<N>`) compile and link remotely on workers with toolchain-bundled `rust-lld`, using thin `./target` and caching final binaries in Action Cache.
  - Workers with only host `/usr/bin/ld.lld` (or `WorkerNativeLibc` / `SelfContained` / Darwin / MSVC / proc-macro) fail closed and never receive `-C linker-plugin-lto` links.
  - Workers discover and persist `supports_bundled_rust_lld`, `supports_dtlto_leader` (`--thinlto-distributor` + `linux-ns`), and `dtlto_clang_backends` (`clang-22`, `clang-23`) in discovery cache v6, and Coordinator propagates them accurately through anonymized multi-tenant `ClusterStatus` to Client `ClusterCapabilities`.
  - `shardc-cloud`'s `build-worker-ami.sh` installs `clang-22` and `clang-23` from `apt.llvm.org` alongside `clang-19` and smoke-tests them.
- **What is out of scope:**
  - `rust-lld --thinlto-distributor` DTLTO fan-out, Coordinator queued ThinLTO scheduler, ephemeral transient store, and peer `clang-<major>` execution (Milestones 2a & 2b).
  - Cloud ThinLTO Object Cache (Milestone 3).
  - Transparent `-C lto=thin` → `-C linker-plugin-lto` translation and `.llvmbc` extraction (Milestone 4).
  - KVM microVM DTLTO parity (Milestone 5).

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| D1 | Separate `supports_bundled_rust_lld` (gates explicit `-C linker-plugin-lto` across all sandbox modes) from `supports_dtlto_leader` (requires bundled `rust-lld` + `--thinlto-distributor` + `linux-ns` sandbox in M1–M4), both distinct from `supports_sysroot_lld_linking` (which permits host `/usr/bin/ld.lld`). |
| D2 | Probe official versioned `clang-<major>` (`major >= 22`, e.g., `clang-22`, `clang-23`) into structured `DtltoClangBackend { llvm_major, supported_targets }` while keeping existing remote-C `DEFAULT_CLANG_NAMES` unchanged so remote-C AC keys never shift. |
| §3.2.A | Safely strip only verified `<rustc-sysroot>/lib/rustlib/<triple>/bin/gcc-ld` for `-B`, plus `-Wl,--thinlto-{jobs,cache-dir,cache-policy}` and `-C linker=clang-<N>`, preserving original args for local fallback. |
| Q3 (User) | Pre-bake `clang-22` and `clang-23` from `apt.llvm.org` in `shardc-cloud/deploy/aws/build-worker-ami.sh` (`llvm-toolchain-noble-22` and `llvm-toolchain-noble-23`, verified HTTP 200 with `clang-22` `22.1.8` and `clang-23` `23.1.8`). |

## Versions
- No new Rust crate dependencies in `Cargo.toml`.
- Worker AMI APT packages (Phase 5, `shardc-cloud`): `clang-22` (`1:22.1.8~*` from `https://apt.llvm.org/noble/ llvm-toolchain-noble-22 main`) and `clang-23` (`1:23.1.8~*` from `https://apt.llvm.org/noble/ llvm-toolchain-noble-23 main`). Implementer re-checks `apt.llvm.org` suite reachability during Phase 5 `--dry-run` verification.

## Phase Dependency Graph

```
Phase 1 (many-rusts: proto + guest_proto + action_key + mechanical struct defaults)
   │
   ├─────────────────────────┬─────────────────────────┐
   ▼                         ▼                         ▼
Phase 2 (Worker)          Phase 3 (Coordinator)     Phase 4 (Client)
   │                         │                         │
   └─────────────────────────┴─────────────────────────┘
                             ▼
                       Phase 6 (E2E Tests)

Phase 5 (shardc-cloud AMI: build-worker-ami.sh + smoke-test-ami.sh)  [independent; runs in parallel with Phase 1–4]
```

**Parallelism guarantee:** Phases 2, 3, 4, and 5 have **completely disjoint Edit lists** and run concurrently in separate worktrees (Phases 2, 3, 4 branch from Phase 1's commit; Phase 5 runs in `shardc-cloud`).

---

## Phase 1: Proto Schema, GuestProto, `action_key` Helpers & Mechanical Struct Defaults

**Goal:** Add the Milestone 1 protobuf / guest-proto fields and `action_key` LTO helpers, and mechanically initialize the new fields across all exhaustive struct literals so the workspace compiles cleanly before parallel Phases 2–4 begin.

**Edit:**
- `proto/shardc.proto`
- `src/guest_proto.rs`
- `src/action_key.rs`
- All files containing exhaustive `ToolchainInfo {`, `WorkerRegister {`, `WorkerSummary {`, or `GuestCapabilities {` struct literals (purely adding `supports_bundled_rust_lld: false, supports_dtlto_leader: false` or `dtlto_clang_backends: Vec::new()`):
  - `src/client/cargo_cmd.rs`, `src/client/daemon.rs`, `src/client/doctor/mod.rs`, `src/client/doctor/workspace.rs`, `src/client/shadow.rs`, `src/client/wrap.rs`
  - `src/coordinator/service.rs`, `src/coordinator/state.rs`
  - `src/toolchain.rs`, `src/worker/discovery_cache.rs`, `src/worker/erofs_store.rs`, `src/worker/runner.rs`, `src/worker/vm_driver.rs`, `src/worker/vm_exec.rs`, `src/worker/vm_pool.rs`, `src/guest/init.rs`
  - `tests/cpu_budget_and_cgroup_e2e.rs`, `tests/m10a_tenant_policies_and_compile_ms_e2e.rs`, `tests/m11_prewarm_and_cross_glibc_e2e.rs`, `tests/m12_cranelift_backend_e2e.rs`, `tests/m13b1_sysroot_abstraction_e2e.rs`, `tests/m13d_macos_polish_and_dsym_e2e.rs`, `tests/m14a_remote_clippy_e2e.rs`, `tests/m14b2_rustdoc_backend_e2e.rs`, `tests/m14c_macos_rustdoc_doctor_telemetry_e2e.rs`, `tests/m15a_admin_telemetry_e2e.rs`, `tests/m3_cluster_e2e.rs`, `tests/m4a2_sched_opt_e2e.rs`, `tests/m4a_perf_pipelining_e2e.rs`, `tests/m4b_cross_compile_e2e.rs`, `tests/m7b_speed_ranking_and_timings_e2e.rs`, `tests/m7c2_live_upload_relay_e2e.rs`, `tests/m7c3_direct_lan_fetch_e2e.rs`, `tests/m7e1_bitcode_sharding_e2e.rs`, `tests/m7e2_thin_target_bin_bitcode_sharding_e2e.rs`, `tests/m8b_binary_action_cache_e2e.rs`, `tests/m8d_cold_sharding_and_parallel_frontend_e2e.rs`, `tests/m9a1_multitenant_auth_e2e.rs`, `tests/m9a2_multitenant_storage_isolation_e2e.rs`, `tests/m9b1_worker_sandbox_and_validation_e2e.rs`, `tests/m9d_fair_share_quotas_and_metering_e2e.rs`, `tests/path_leak_and_ws_layout_e2e.rs`, `tests/phase_b1_tenant_protocol_and_affinity_e2e.rs`, `tests/phase_b2_erofs_store_e2e.rs`, `tests/singleflight_coalescing_e2e.rs`, `tests/trial_budget_e2e.rs`, `tests/wasm32_self_contained_remote_link_e2e.rs`

**Contracts:**

In `proto/shardc.proto`:
```protobuf
message ToolchainInfo {
  // ... existing tags 1..=16 ...
  bool supports_bundled_rust_lld = 17;
  bool supports_dtlto_leader = 18;
}

message DtltoClangBackend {
  uint32 llvm_major = 1;
  repeated string supported_targets = 2;
}

message WorkerSummary {
  // ... existing tags 1..=23 ...
  repeated DtltoClangBackend dtlto_clang_backends = 24;
}

message WorkerRegister {
  // ... existing tags 1..=25 ...
  repeated DtltoClangBackend dtlto_clang_backends = 26;
}
```

In `src/guest_proto.rs` (`GuestCapabilities`):
```rust
#[prost(message, repeated, tag = "15")]
pub dtlto_clang_backends: Vec<crate::proto::DtltoClangBackend>,
```

In `src/action_key.rs` (right next to `args_have_lto_enabled`):
```rust
/// Returns `true` when normalized rustc args enable `-C linker-plugin-lto`
/// (bare, `yes`, `true`, `y`, `on`, or any non-off value), using last-flag-wins
/// semantics and stopping at `--`.
pub fn args_have_linker_plugin_lto(args: &[String]) -> bool {
    let mut enabled = false;
    scan_codegen_flags_until_dashdash(args, |flag| {
        if let ScannedArg::Codegen("linker-plugin-lto", v) = flag {
            enabled = v.is_none_or(|val| !is_off_value(val));
        }
    });
    enabled
}

/// Returns `true` when the execute request is a `ClientVirtualSysroot` link
/// with `-C linker-plugin-lto` enabled, requiring toolchain-bundled `rust-lld`.
pub fn request_requires_bundled_rust_lld(req: &ExecuteRequest) -> bool {
    req.link_mode == crate::proto::LinkMode::ClientVirtualSysroot as i32
        && args_have_linker_plugin_lto(&req.normalized_args)
}
```

**Steps:**
1. Add the fields above to `proto/shardc.proto` and `src/guest_proto.rs`.
2. Add `args_have_linker_plugin_lto` and `request_requires_bundled_rust_lld` to `src/action_key.rs`.
3. Update every exhaustive struct literal for `ToolchainInfo`, `WorkerRegister`, `WorkerSummary`, and `GuestCapabilities` across `src/` and `tests/` to initialize the new fields to `false` / `Vec::new()` (no behavioral changes in those files in Phase 1).
4. Add unit tests in `src/action_key.rs` and `src/guest_proto.rs`.

**Tests:**
- `action_key::tests::args_have_linker_plugin_lto_handles_bare_bool_last_flag_wins_and_dashdash`: verifies bare `-C linker-plugin-lto`, `-Clinker-plugin-lto=yes`, `--codegen=linker-plugin-lto=on`, override to `=off`/`=no`/`=false`/`=n`, re-enable after `=off`, `-C lto=thin` alone (`false`), and flag after `--` (`false`).
- `action_key::tests::request_requires_bundled_rust_lld_only_for_client_virtual_sysroot`: verifies `true` only when `link_mode == ClientVirtualSysroot` AND `args_have_linker_plugin_lto` is `true` (`false` for `None`, `WorkerNativeLibc`, `SelfContained`, or `-C lto=thin` without `linker-plugin-lto`).
- `guest_proto::tests::guest_capabilities_roundtrip_includes_dtlto_clang_backends`: verifies `GuestCapabilities` prost encode/decode preserves `dtlto_clang_backends`.

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --all-targets` passes.
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib action_key::tests::args_have_linker_plugin_lto action_key::tests::request_requires_bundled_rust_lld guest_proto::tests::guest_capabilities_roundtrip` passes.

**Commit:** `feat(proto): add DTLTO capability fields and linker-plugin-lto action_key helpers`

---

## Phase 2: Worker Probing, Discovery Cache v6, Registration & Bundled-`rust-lld` Guard

**Goal:** Probe `supports_bundled_rust_lld`, `supports_dtlto_leader`, and versioned `clang-22+` DTLTO backends on workers, persist them in discovery cache v6, advertise them cleanly per sandbox mode, and fail closed in `runner`/`executor` if a `-C linker-plugin-lto` link lacks bundled `rust-lld`.

**Edit:**
- `src/toolchain.rs`
- `src/worker/clang.rs`
- `src/worker/discovery_cache.rs`
- `src/worker/runner.rs`
- `src/worker/executor.rs`
- `src/worker/guest_client.rs`
- `src/guest/init.rs`
- `src/main.rs`

**Contracts:**

In `src/toolchain.rs`:
```rust
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProbedLldBins {
    pub gnu_lld_bin: Option<PathBuf>,
    pub darwin_lld_bin: Option<PathBuf>,
    pub msvc_lld_bin: Option<PathBuf>,
    /// True iff `gnu_lld_bin` is bundled inside `<sysroot>/lib/rustlib/<host>/bin/` (never `/usr/bin/ld.lld`).
    pub supports_bundled_rust_lld: bool,
    /// True iff `supports_bundled_rust_lld` and the bundled GNU lld reports `--thinlto-distributor` in `--help`.
    pub supports_dtlto_distributor: bool,
}

pub fn is_lld_bin_inside_sysroot(lld_bin: &Path, rustc_sysroot: &Path) -> bool
pub fn verify_gnu_lld_supports_dtlto_within_5s(bin: &Path) -> bool
```

In `src/worker/clang.rs`:
```rust
pub const MIN_DTLTO_CLANG_MAJOR: u32 = 22;
pub(crate) const DEFAULT_DTLTO_CLANG_NAMES: &[&str] =
    &["clang-25", "clang-24", "clang-23", "clang-22", "clang"];
pub const SUPPORTED_DTLTO_TARGETS: &[&str] = &[
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredDtltoClang {
    pub clang_bin: PathBuf,
    pub info: crate::proto::DtltoClangBackend,
}

pub fn discover_dtlto_clang_backends() -> Vec<DiscoveredDtltoClang>
```
*(CRITICAL: Do NOT modify `DEFAULT_CLANG_NAMES` — remote C compilation must keep preferring `clang-19` on existing AMIs so remote-C AC keys do not shift.)*

In `src/worker/discovery_cache.rs`:
- `pub const DISCOVERY_CACHE_SCHEMA_VERSION: u32 = 6;`
- Add `pub dtlto_clang_backends: Vec<DiscoveredDtltoClang>` to `WorkerDiscoveryResult`.
- Add `pub dtlto_clang_backends: &'a (dyn Fn() -> Vec<DiscoveredDtltoClang> + Sync)` to `DiscoveryProbes`.
- Add `supports_bundled_rust_lld: bool` and `supports_dtlto_leader: bool` to `CachedToolchainInfo` (and both `From` impls).
- Add `CachedDtltoClangEntry { clang_bin: PathBuf, llvm_major: u32, supported_targets: Vec<String> }`, `dtlto_clang_candidates: Vec<PathFingerprint>`, and `dtlto_clang_backends: Vec<CachedDtltoClangEntry>` to `DiscoveryCacheFile` and `dtlto_clang_candidates` to `EnvSnapshot`.

In `src/worker/guest_client.rs` (constants for `GuestCapabilities` validation):
```rust
const MAX_GUEST_DTLTO_CLANG_BACKENDS: usize = 32;
const MAX_GUEST_DTLTO_CLANG_TARGETS: usize = 128;
```

**Steps:**
1. **`src/toolchain.rs`:**
   - Implement `is_lld_bin_inside_sysroot(lld_bin, rustc_sysroot)`: canonicalize both paths via `std::fs::canonicalize` (returning `false` on any error) and return `canon_lld.starts_with(&canon_sysroot) && canon_lld.is_file()`.
   - Implement `verify_gnu_lld_supports_dtlto_within_5s(bin)` mirroring `verify_lld_link_supports_vfsoverlay_within_5s`: invoke `bin` with `["-flavor", "gnu", "--help"]` if basename is `rust-lld` else `["--help"]`, with 5s deadline, `ExecutableFileBusy` retry, and `spawn_bounded_pipe_reader`; return `true` iff exit status is success and stdout or stderr contains `"--thinlto-distributor"`.
   - In `probe_non_msvc_lld_bins_with_system_candidates` and `probe_lld_bins_with_system_candidates`: track whether `gnu_lld_bin` came from sysroot (`rust-lld` or `gcc-ld/ld.lld`) vs `gnu_system_candidates`. Set `supports_bundled_rust_lld = gnu_from_sysroot && gnu_lld_bin.as_deref().is_some_and(|p| is_lld_bin_inside_sysroot(p, sysroot))` (preventing symlink escapes outside sysroot); set `supports_dtlto_distributor = supports_bundled_rust_lld && gnu_lld_bin.as_deref().is_some_and(verify_gnu_lld_supports_dtlto_within_5s)`. Keep `probe_non_msvc_lld_bins_for_toolchain` subprocess-free (does not spawn `verify_gnu_lld_supports_dtlto_within_5s`).
   - In `probe_rustc_binary_in_dir`: set `ToolchainInfo.supports_bundled_rust_lld = probed_lld.supports_bundled_rust_lld` and `supports_dtlto_leader = probed_lld.supports_dtlto_distributor`.
   - In `merge_into_existing`: OR `supports_bundled_rust_lld` and `supports_dtlto_leader`.
2. **`src/worker/clang.rs`:**
   - Implement `discover_dtlto_clang_backends_in_dirs(dirs: &[&Path], names: &[&str]) -> Vec<DiscoveredDtltoClang>` and `discover_dtlto_clang_backends()` calling it with `DEFAULT_CLANG_DIRS` and `DEFAULT_DTLTO_CLANG_NAMES`.
   - For each candidate executable file: canonicalize and skip already-seen canonical paths; run `Command::new(&candidate).arg("--version")` inline and parse via `parse_clang_version` (matching lines 302–314, rejecting Apple clang and any `major < MIN_DTLTO_CLANG_MAJOR`); skip if `llvm_major` was already discovered; probe each target in `SUPPORTED_DTLTO_TARGETS` using `probe_clang_target_lang(&candidate, probe_tmp.path(), target, "c")` (keeping targets that succeed); if `supported_targets` is non-empty, record `DiscoveredDtltoClang { clang_bin, info: DtltoClangBackend { llvm_major, supported_targets } }`. Sort final vec by `info.llvm_major` ascending.
3. **`src/worker/discovery_cache.rs` & `src/main.rs`:**
   - Bump `pub const DISCOVERY_CACHE_SCHEMA_VERSION: u32 = 6;`, wire `dtlto_clang_backends` into `DiscoveryProbes` and `run_probes_in_parallel`, fingerprint `DEFAULT_DTLTO_CLANG_NAMES` × `DEFAULT_CLANG_DIRS` in `capture_env_snapshot`, validate fingerprints + `is_executable_file` on cached `clang_bin` in `try_load_valid_cache`, and serialize/deserialize `supports_bundled_rust_lld` + `supports_dtlto_leader` + `dtlto_clang_backends`.
   - In `src/main.rs` (`--warm-discovery-cache`): include `dtlto_clang_backends` count/majors in the summary line.
4. **`src/worker/guest_client.rs` & `src/guest/init.rs`:**
   - In `guest/init.rs` `probe_capabilities()`: populate `dtlto_clang_backends` from `crate::worker::clang::discover_dtlto_clang_backends()`.
   - In `worker/guest_client.rs` `probe_capabilities()`: validate `caps.dtlto_clang_backends.len() <= MAX_GUEST_DTLTO_CLANG_BACKENDS`, each `llvm_major` in `MIN_DTLTO_CLANG_MAJOR..=1000`, `supported_targets.len() <= MAX_GUEST_DTLTO_CLANG_TARGETS`, non-empty targets where every target `<= 256` bytes and passes `crate::toolchain::validate_toolchain_spec`.
5. **`src/worker/runner.rs`:**
   - Before the reconnect loop (right where `discovery` is destructured at lines 3063 / 3186–3188), extract `let discovered_dtlto_clangs: Vec<crate::proto::DtltoClangBackend> = discovery.dtlto_clang_backends.into_iter().map(|d| d.info).collect();` so the reconnect loop can `.clone()` it without moving `discovery`.
   - Compute `let allow_dtlto_leader = allow_sysroot_lld && matches!(resolved_sandbox_mode, WorkerSandboxMode::LinuxNs { .. });`.
   - Update `aggregate_toolchain_infos` and `snapshot_toolchain_infos` (and ALL callers, including `spawn_plugin_warmup_task` at lines 2147–2237!) to take `allow_dtlto_leader: bool`, clamping `supports_bundled_rust_lld` by `allow_sysroot_lld` and `supports_dtlto_leader` by `allow_dtlto_leader && tc.info.supports_bundled_rust_lld`.
   - At startup (lines 3077–3086) and after auto-install (lines 4374–4381): inside `if !allow_sysroot_lld`, clear `supports_bundled_rust_lld = false` and `supports_dtlto_leader = false`; AND add a **separate** `if !allow_dtlto_leader` block (NOT nested inside `if !allow_sysroot_lld`!) clearing `supports_dtlto_leader = false` (so `sandbox_mode == "none"` clears `supports_dtlto_leader` while keeping `supports_bundled_rust_lld`).
   - In `apply_guest_capabilities_to_toolchain` (lines 2638–2654): compute `has_bundled_gnu_lld` using `crate::worker::toolchain::is_lld_bin_inside_sysroot(p, s)` (not lexical `starts_with`), set `tc.info.supports_bundled_rust_lld = has_bundled_gnu_lld && tc.info.supports_bundled_rust_lld`, and set `tc.info.supports_dtlto_leader = false` (KVM DTLTO lands in M5).
   - Populate `WorkerRegister.dtlto_clang_backends`: from `kvm_ctx.guest_caps.dtlto_clang_backends.clone()` in KVM mode, else `discovered_dtlto_clangs.clone()`.
   - In `find_matching_toolchain_inner` (lines 7596–7705): compute `let require_bundled_rust_lld = crate::action_key::request_requires_bundled_rust_lld(req);`. Under `ClientVirtualSysroot`:
     - In BOTH `require_darwin_lld` and `require_msvc_lld` branches, explicitly require `!require_bundled_rust_lld` (so Darwin/MSVC `-C linker-plugin-lto` requests never match).
     - In the non-Darwin/non-MSVC branch: when `require_bundled_rust_lld`, require `tc.info.supports_bundled_rust_lld` AND `(is_microvm || tc.lld_bin.as_ref().is_some_and(|p| tc.sysroot().is_some_and(|s| crate::worker::toolchain::is_lld_bin_inside_sysroot(p, s))))`.
6. **`src/worker/executor.rs`:**
   - In `LocalProcessExecutor` right after resolving `lld_cfg` for `LinkMode::ClientVirtualSysroot` (lines 2574–2658): if `crate::action_key::args_have_linker_plugin_lto(&ctx.normalized_args)`, verify `flavor == SysrootFlavor::Linux` and `crate::worker::toolchain::is_lld_bin_inside_sysroot(&lld_cfg.lld_bin, rustc_sysroot)`. On failure, return `ExecutionOutcome::LinkFallback { reason: "linker-plugin-lto requires toolchain-bundled Linux rust-lld".to_string(), missing_native_libs: Vec::new() }`.

**Tests:**
- `toolchain::tests::is_lld_bin_inside_sysroot_accepts_bundled_and_rejects_system_and_symlink_escape`: verifies regular file inside sysroot (`true`), `/usr/bin/ld.lld` (`false`), symlink inside sysroot pointing outside (`false`).
- `toolchain::tests::probe_lld_bins_distinguishes_bundled_rust_lld_from_system_lld`: verifies fake sysroot `rust-lld` echoing `--thinlto-distributor` sets both `supports_bundled_rust_lld = true` and `supports_dtlto_distributor = true`; fake sysroot `rust-lld` without `--thinlto-distributor` sets `supports_bundled_rust_lld = true, supports_dtlto_distributor = false`; system-only `/tmp/.../ld.lld` sets `supports_bundled_rust_lld = false, supports_dtlto_distributor = false`.
- `worker::clang::tests::discover_dtlto_clang_backends_filters_major_and_dedups`: verifies fake `clang-19` is ignored (`< 22`), fake Apple clang is ignored, fake `clang-22` & `clang-23` are discovered and sorted by `llvm_major`, and `DEFAULT_CLANG_NAMES` still prefers `clang-19`.
- `worker::discovery_cache::tests::discovery_cache_v6_roundtrip_and_dtlto_invalidation`: verifies `supports_bundled_rust_lld`, `supports_dtlto_leader`, and `dtlto_clang_backends` persist across cache save/load and invalidate when the fake cached `clang_bin` is removed/un-chmod'd or `dtlto_clang_candidates` in the JSON is mutated.
- `worker::runner::tests::aggregate_toolchain_infos_gates_dtlto_leader_by_sandbox_mode`: verifies `linux-ns` preserves `supports_dtlto_leader`, while `none` and `kvm-microvm` clamp `supports_dtlto_leader = false` while preserving `supports_bundled_rust_lld`.
- `worker::runner::tests::find_matching_toolchain_rejects_system_lld_for_linker_plugin_lto`: verifies `ClientVirtualSysroot` + `-C linker-plugin-lto` rejects a toolchain whose `lld_bin` is outside `rustc_sysroot`.
- `worker::executor::tests::linker_plugin_lto_fails_closed_when_lld_outside_sysroot`: verifies `LocalProcessExecutor` returns `ExecutionOutcome::LinkFallback` when `lld_bin` is outside `rustc_sysroot`.
- `worker::guest_client::tests::probe_capabilities_validates_dtlto_clang_backends_bounds`: verifies invalid `llvm_major < 22`, empty `supported_targets`, invalid target spec, and `> 32` entries fail validation.

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --all-targets` passes.
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib toolchain::tests worker::clang::tests worker::discovery_cache::tests worker::runner::tests::aggregate_toolchain_infos worker::runner::tests::find_matching_toolchain worker::executor::tests::linker_plugin_lto worker::guest_client::tests` passes.

**Commit:** `feat(worker): probe bundled rust-lld, DTLTO leader, and clang-22+ backend capabilities`

---

## Phase 3: Coordinator Validation, Sandbox Clamping, Anonymized `ClusterStatus` & Routing

**Goal:** Enforce Coordinator validation and `supports_bundled_rust_lld` routing/auto-install gating for `-C linker-plugin-lto` links, clamp worker DTLTO capabilities by sandbox mode, and preserve `supports_bundled_rust_lld`, `supports_dtlto_leader`, and `dtlto_clang_backends` through anonymized multi-tenant `ClusterStatus`.

**Edit:**
- `src/coordinator/validate.rs`
- `src/coordinator/state.rs`

**Contracts:**

In `src/coordinator/state.rs`:
```rust
fn clamp_toolchains_for_sandbox(toolchains: &mut [ToolchainInfo], sandbox_mode: &str) {
    let allow_dtlto_leader = sandbox_mode == "linux-ns";
    for tc in toolchains {
        tc.supports_bundled_rust_lld =
            tc.supports_bundled_rust_lld && tc.supports_sysroot_lld_linking;
        tc.supports_dtlto_leader =
            tc.supports_dtlto_leader && tc.supports_bundled_rust_lld && allow_dtlto_leader;
    }
}

fn sanitize_dtlto_clang_backends(
    raw: &[crate::proto::DtltoClangBackend],
) -> Vec<crate::proto::DtltoClangBackend>
```
- `sanitize_dtlto_clang_backends` enforces `llvm_major >= 22 && llvm_major <= 1000`, validates each target via `crate::toolchain::validate_toolchain_spec` (`<= 256` bytes), sorts & dedups targets, drops backends with empty valid targets, deduplicates by `llvm_major` (merging sorted targets), sorts by `llvm_major` ascending, and caps at 32 backends / 128 targets per backend.

**Steps:**
1. **`src/coordinator/validate.rs`:**
   - In `validate_execute_request_args_and_env_with_inline_limits`: when `link_mode != LinkMode::None && crate::action_key::args_have_linker_plugin_lto(&req.normalized_args)`, return `Err(...)` if any of:
     - `driver_kind == DriverKind::RustdocTest`
     - `link_mode != LinkMode::ClientVirtualSysroot`
     - `crate::toolchain::is_darwin_target(&req.target_triple)` || `crate::toolchain::is_windows_msvc_target(&req.target_triple)` || `crate::toolchain::is_self_contained_wasm_target(&req.target_triple)` || `!req.target_triple.contains("linux")` || `req.target_triple.contains("musl")`
     - `crate::action_key::request_is_proc_macro(req)`
   - Leave `LinkMode::None` behavior unchanged (boolean `-C linker-plugin-lto` allowed; path-valued `-C linker-plugin-lto=/path` still rejected).
2. **`src/coordinator/state.rs`:**
   - Add `dtlto_clang_backends: Vec<crate::proto::DtltoClangBackend>` to `WorkerSessionEntry`.
   - Call `clamp_toolchains_for_sandbox(&mut toolchains, &sandbox_mode)` in BOTH `register_worker_for_principal` and `update_toolchains`!
   - Populate `WorkerSessionEntry.dtlto_clang_backends = sanitize_dtlto_clang_backends(&reg.dtlto_clang_backends)` in `register_worker_for_principal`.
   - Populate `WorkerSummary.dtlto_clang_backends` in `cluster_status_filtered`.
   - In `cluster_status_for_principal`:
     - Add `supports_bundled_rust_lld: bool` and `supports_dtlto_leader: bool` to `CanonicalToolchainKey` (`from_proto` and `to_proto`).
     - Add `dtlto_clang_backends: Vec<(u32, Vec<String>)>` to `GroupKey`, build canonical sorted tuples from `w.dtlto_clang_backends`, and reconstruct `WorkerSummary.dtlto_clang_backends`.
   - Thread `require_bundled_rust_lld: bool` through:
     - `toolchain_matches_spec`: under `ClientVirtualSysroot`, when `require_bundled_rust_lld` is `true`, reject Darwin and Windows MSVC targets and require `tc.supports_bundled_rust_lld` (instead of `tc.supports_sysroot_lld_linking`).
     - `worker_matches_spec`, `worker_supports_parallel_frontend`, `matches_requirements`, `try_dispatch_bitcode_shard0`.
     - `RustWaiterSpec` (`enqueue_rust_waiter_locked` and `waiter_matches_worker`).
     - `worker_eligible_for_auto_install` and `worker_eligible_for_auto_install_spec`: under `ClientVirtualSysroot`, place `if require_bundled_rust_lld && (is_darwin || is_windows_msvc) { return false; }` **before** `if !w.toolchains.is_empty()` (so even a 0-toolchain worker is rejected for Darwin/MSVC `-C linker-plugin-lto`), and inside `if !w.toolchains.is_empty()` require `tc.supports_bundled_rust_lld` when `require_bundled_rust_lld` is `true`.

**Tests:**
- `coordinator::validate::tests::linker_plugin_lto_link_validation_matrix`: verifies Linux glibc `ClientVirtualSysroot` `bin`/`--test`/`cdylib` accepted; `WorkerNativeLibc`, `SelfContained`, `RustdocTest`, `proc-macro`, Darwin, Windows MSVC, musl, and wasm32 rejected; `LinkMode::None` `.rlib` still accepted; `-C linker-plugin-lto=/tmp/p.so` still rejected.
- `coordinator::state::tests::clamp_toolchains_for_sandbox_clamps_dtlto_leader_and_bundled_lld`: verifies `register_worker_for_principal` and `update_toolchains` clamp `supports_dtlto_leader = false` when `sandbox_mode != "linux-ns"` and clamp `supports_bundled_rust_lld = false` when `supports_sysroot_lld_linking = false`.
- `coordinator::state::tests::cluster_status_for_principal_preserves_and_groups_dtlto_capabilities`: verifies anonymized multi-tenant `ClusterStatus` preserves `supports_bundled_rust_lld`, `supports_dtlto_leader`, and `dtlto_clang_backends`, and separates pools/groups that differ in `dtlto_clang_backends` or `supports_dtlto_leader`.
- `coordinator::state::tests::linker_plugin_lto_routing_and_waiter_and_auto_install_require_bundled_rust_lld`: verifies a `-C linker-plugin-lto` `ClientVirtualSysroot` request routes ONLY to a worker with `supports_bundled_rust_lld = true` (skipping a worker with `supports_sysroot_lld_linking = true, supports_bundled_rust_lld = false`), including waiter wakeup and auto-install eligibility.

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --all-targets` passes.
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib coordinator::validate::tests coordinator::state::tests::clamp_toolchains coordinator::state::tests::cluster_status_for_principal coordinator::state::tests::linker_plugin_lto` passes.

**Commit:** `feat(coordinator): validate and route linker-plugin-lto links and propagate DTLTO capabilities`

---

## Phase 4: Client Classification, Lazy `-B` Sysroot Probe, Link-Arg Normalization & Remote Link Selection

**Goal:** Enable Linux glibc `ClientVirtualSysroot` remote linking for explicit `-C linker-plugin-lto` targets (`bin`/`--test`/`cdylib`), safely strip verified `<rustc-sysroot>/.../gcc-ld` `-B` flags and `-Wl,--thinlto-{jobs,cache-dir,cache-policy}` / `-C linker=clang-<N>` flags during normalization, lazily pre-probe `rustc` sysroot when `-B` is present, and propagate DTLTO capability booleans into `ClusterCapabilities`.

**Edit:**
- `src/client/classify.rs`
- `src/client/wrap.rs`
- `src/client/remote_link.rs`
- `src/client/remote_exec.rs`
- `src/client/daemon.rs`
- `src/client/rustdoc_wrap.rs`
- `src/client/collect.rs`

**Contracts:**

In `src/client/classify.rs`:
```rust
pub struct ClassifiedRemote {
    // ... existing fields ...
    pub linker_plugin_lto: bool,
}

#[allow(clippy::too_many_arguments)]
pub fn classify_driver_args_for_host_with_sysroot(
    args: &[String],
    cwd: &Path,
    manifest_dir: Option<&Path>,
    out_dir_env: Option<&Path>,
    cargo_target_dir_env: Option<&Path>,
    exclude_crates: &[String],
    default_target_triple: Option<&str>,
    is_clippy: bool,
    rustc_sysroot: Option<&Path>,
) -> Classification

pub fn args_contain_link_arg_b(args: &[String], cwd: &Path) -> bool

pub(crate) struct LinuxLinkArgNormalizer {
    rustc_sysroot: Option<PathBuf>,
    pending: LinuxPendingLinkArg, // None | ExpectBPath | ExpectThinLtoVal
}
impl LinuxLinkArgNormalizer {
    pub(crate) fn new(rustc_sysroot: Option<&Path>) -> Self
    pub(crate) fn is_idle(&self) -> bool
    pub(crate) fn finish(&self) -> Result<(), ()>
}

pub(crate) enum TargetLinkArgValidator<'a> {
    Linux(&'a mut LinuxLinkArgNormalizer),
    Darwin(&'a mut DarwinLinkArgValidator),
    WindowsMsvc(&'a mut MsvcLinkArgValidator),
}
```

Delicate normalization rules for `LinuxLinkArgNormalizer` & `args_contain_link_arg_b` (MUST follow exactly):
1. **`args_contain_link_arg_b(args: &[String], cwd: &Path) -> bool`:**
   - Expand response files via `expand_response_files(args, cwd)` (returning `false` on error).
   - Scan tokens until `"--"`; for `-C` / `--codegen` (both 1-token `-C<val>`, `--codegen=<val>` and 2-token `-C <val>`, `--codegen <val>`), split `val` on `'='`, normalize key `_` → `-`:
     - If key is `"link-arg"` and value starts with `"-B"`, return `true`.
     - If key is `"link-args"` and any ASCII-whitespace-separated token starts with `"-B"`, return `true`.
   - Return `false` otherwise.
2. **`is_strippable_remote_linker_driver(driver)`**: returns `true` for `"cc" | "gcc" | "clang"` OR `driver.strip_prefix("clang-").is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))`.
3. **Verified sysroot `gcc-ld` `-B` check `is_verified_sysroot_gcc_ld(path_str: &str, sysroot: &Path) -> bool`:**
   - Reject empty strings or NUL bytes.
   - Normalize `sysroot` and `Path::new(path_str)` (try `fs::canonicalize` on both if both exist; otherwise fall back to `lexical_normalize` on both — never mix one canonicalized with one lexical!).
   - Require `norm_path.strip_prefix(&norm_sysroot)` to yield **exactly 5 normal components**: `["lib", "rustlib", triple, "bin", "gcc-ld"]`, where `triple` passes `crate::toolchain::validate_toolchain_spec`.
   - Any other `-B` path (or `-B` when `rustc_sysroot` is `None`, or dangling `-B` at EOF) MUST disqualify (`RemoteLinkCodegenAction::Disqualify` / `finish().is_err()`).
4. **Eager-stripping two-token `-B` & `-Wl,--thinlto-*` state machine (no deferred strip indices needed — when `remote_link_disqualified = true`, all strips/replacements are ignored!):**
   - Check `is_strippable_fuse_ld_token` ONLY when `normalizer.is_idle()` (so `-C link-arg=-B -C link-arg=-fuse-ld=lld` disqualifies instead of silently stripping `-fuse-ld=lld` mid-pair!).
   - **When `pending == ExpectBPath`:**
     - The next link-arg token (whether from a subsequent `-C link-arg=<path>` OR the next token inside `-C link-args="..."`) MUST satisfy `rustc_sysroot.as_deref().is_some_and(|s| is_verified_sysroot_gcc_ld(tok, s))`. If yes, clear `pending = None` and strip this token; if no, return `Disqualify`!
   - **When `pending == ExpectThinLtoVal`:**
     - The next link-arg token MUST start with `"-Wl,"`; split the remainder after `"-Wl,"` on `','`: the very first subtoken MUST be non-empty and contain no ASCII whitespace/control/NUL bytes — consume & strip it, clear `pending = None`, and process any remaining comma subtokens in that same `-Wl,...` token normally! If the next token does not start with `"-Wl,"` or has an empty/invalid first subtoken, return `Disqualify`!
   - **When `pending == None`:**
     - `tok == "-B"`: if `rustc_sysroot.is_none()`, return `Disqualify`; else set `pending = ExpectBPath` and strip this token. (Works seamlessly for BOTH `-C link-arg=-B` followed by `-C link-arg=<path>` AND `-C link-args="... -B <path> ..."`, and if `-B` is trailing with no subsequent `<path>`, `finish()` returns `Err(())` -> `remote_link_disqualified = true`!)
     - `tok.strip_prefix("-B")` (non-empty `<path>`): if `rustc_sysroot.as_deref().is_some_and(|s| is_verified_sysroot_gcc_ld(path, s))`, strip this token; else return `Disqualify`.
     - `tok.strip_prefix("-Wl,")`: parse comma-separated subtokens left-to-right while tracking:
       - `expect_z_val: bool` (previous subtoken was `"-z"`; next subtoken is a `-z` value — NEVER strip as thinlto!)
       - `expect_u_val: bool` (previous subtoken was `"-u"` or `"--undefined"`; next subtoken is a symbol — NEVER strip!)
       - `expect_thinlto_val: bool` (previous subtoken was bare `"--thinlto-jobs"`, `"--thinlto-cache-dir"`, or `"--thinlto-cache-policy"`; current subtoken MUST be valid non-empty value with no ASCII whitespace/control/NUL bytes and is consumed & stripped!).
       - Valid thinlto value helper: `!v.is_empty() && !v.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b == 0)`.
       - Strippable single subtokens (only when `!expect_z_val && !expect_u_val && !expect_thinlto_val`): `--thinlto-jobs=<val>`, `--thinlto-cache-dir=<val>`, `--thinlto-cache-policy=<val>` where `<val>` passes the valid thinlto value helper (reject empty `--thinlto-jobs=`).
       - Bare `--thinlto-jobs` / `--thinlto-cache-dir` / `--thinlto-cache-policy` (when `!expect_z_val && !expect_u_val && !expect_thinlto_val`): strip it and set `expect_thinlto_val = true`.
       - At end of the comma subtokens: if `expect_thinlto_val` is still `true`, set `pending = ExpectThinLtoVal` on `normalizer` (carried to the next token; `finish()` rejects if still pending at EOF!).
       - If any subtokens were kept, reconstruct `rewritten = format!("-Wl,{}", kept_subs.join(","))` and verify `check_link_arg_token(&rewritten)` (failing closed with `Disqualify` if not allowed, e.g., `-Wl,--thinlto-jobs=16,-T,evil.ld`!).
       - If all subtokens were stripped -> strip token; if any subtoken was stripped -> emit rewritten token (marking `modified = true`); if none stripped -> keep token unchanged.
     - Any other token: verify `check_link_arg_token(tok)` (keep if true, else `Disqualify`).
5. **`classify_remote_link_codegen_val` for `"link-args"` (`src/client/classify.rs:732-779`):**
   - Change `kept` from `Vec<&str>` to `Vec<String>` and track `modified: bool` (set `true` whenever a token is stripped OR rewritten!).
   - Change line 741 `is_target_validated` to `matches!(link_arg_validator, TargetLinkArgValidator::Darwin(_) | TargetLinkArgValidator::WindowsMsvc(_))` so empty `-C link-args=""` preserves Linux behavior.
   - Return `Keep` ONLY when `!modified`; return `StripWhole` when `kept.is_empty()`; otherwise return `ReplaceValue(format!("link-args={}", kept.join(" ")))`.

In `src/client/daemon.rs`:
```rust
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClusterCapabilities {
    // ... existing fields ...
    pub has_bundled_rust_lld_worker: bool,
    pub has_dtlto_leader_worker: bool,
    pub has_dtlto_clang_backend_worker: bool,
}
```
Exact predicates in `ClusterCapabilities::from_status` (`src/client/daemon.rs:1762`):
- `has_bundled_rust_lld_worker`: `w.supports_tree_bundles && w.toolchains.iter().any(|tc| tc.supports_bundled_rust_lld)`
- `has_dtlto_leader_worker`: `w.supports_tree_bundles && w.toolchains.iter().any(|tc| tc.supports_dtlto_leader)`
- `has_dtlto_clang_backend_worker`: `w.dtlto_clang_backends.iter().any(|b| b.llvm_major >= 22 && !b.supported_targets.is_empty())`

And in `DaemonResponse::TreeBundleWorker`:
```rust
#[serde(default)]
has_bundled_rust_lld_worker: bool,
#[serde(default)]
has_dtlto_leader_worker: bool,
#[serde(default)]
has_dtlto_clang_backend_worker: bool,
```

In `src/client/remote_link.rs`:
- Add `linker_plugin_lto: bool` to `is_remote_link_target_eligible` (annotate with `#[allow(clippy::too_many_arguments)]` since it now has 8 args).
- Add `requires_bundled_rust_lld: bool` to `should_prepare_base_sysroot`, `should_prepare_base_sysroot_opt`, `select_remote_link_mode`, `select_remote_link_mode_opt`, and `DaemonSysrootRequest`.

**Steps:**
1. **`src/client/classify.rs`:**
   - Implement `LinuxLinkArgNormalizer`, `is_verified_sysroot_gcc_ld`, `args_contain_link_arg_b`, `is_strippable_remote_linker_driver` (`clang-<N>`), and `classify_driver_args_for_host_with_sysroot`.
   - Keep `classify_driver_args_for_host`, `classify_rustc_args_for_host`, and `classify_rustc_args` delegating with `None`.
   - Update `classify_remote_link_codegen_val` for both `"link-arg"` and `"link-args"` per rules 4–5 above, and check `linux_link_arg_normalizer.finish().is_err()` at line 2226 alongside Darwin/MSVC (`if !is_darwin && !is_windows_msvc && linux_link_arg_normalizer.finish().is_err() { remote_link_disqualified = true; }`).
   - Update `-C linker-plugin-lto` eligibility at line 2426: allow Linux glibc `bin`/`--test`/`cdylib` (`!is_darwin && !is_windows_msvc && !is_self_contained_wasm && !effective_target.contains("musl") && remote_link_kind != RemoteLinkKind::ProcMacro`), keeping `shardable_fallback: None`.
   - Populate `ClassifiedRemote.linker_plugin_lto` across all `ClassifiedRemote` construction sites (including test literals in `src/client/collect.rs:4490, 4539`, `src/client/rustdoc_wrap.rs:991`, and `src/client/wrap.rs:13217-16086`).
   - Update existing test at `src/client/classify.rs:3729` (now asserts `RemoteLinkable { shardable_fallback: None, .. }`, plus explicit assertions that `proc-macro`, Darwin, MSVC, Wasm, musl with `-C linker-plugin-lto` stay `LocalOnly`).
2. **`src/client/rustdoc_wrap.rs`:**
   - Update `is_remote_link_target_eligible` call at line 334 (pass `false` for `linker_plugin_lto`).
   - Instantiate `let mut linux_link_arg_normalizer = LinuxLinkArgNormalizer::new(None);`, replace `TargetLinkArgValidator::Default` at line 760 with `TargetLinkArgValidator::Linux(&mut linux_link_arg_normalizer)`, check `if !is_darwin && linux_link_arg_normalizer.finish().is_err() { local_only!("unsupported codegen flag"); }` at line 959, set `linker_plugin_lto: false` on `ClassifiedRemote` (line 991), and set `requires_bundled_rust_lld: false` on `DaemonSysrootRequest` (line 1854).
3. **`src/client/wrap.rs`:**
   - Extract shared `async fn resolve_rustc_sysroot_from_probed_or_local(probed: &ProbedToolchain, rustc_path: &Path, cwd: &Path, client_env: &HashMap<String, String>, inherit_os_env: bool) -> Option<PathBuf>` reusing the async logic at lines 707–742.
   - At lines 1515–1566: when `!is_clippy && args_contain_link_arg_b(&classify_args, cwd)`, lazily populate `pre_probed_driver` (if `None`), call `resolve_rustc_sysroot_from_probed_or_local(...).await`, and pass `rustc_sysroot.as_deref()` into `classify_driver_args_for_host_with_sysroot`.
   - Pass `classified.linker_plugin_lto` to `is_remote_link_target_eligible` (line 2119) and to `DaemonSysrootRequest.requires_bundled_rust_lld` (lines 2539, 4247), and update existing unit test callers in `src/client/wrap.rs` (`12539–13144`, `16148–16550`).
4. **`src/client/daemon.rs`:**
   - Populate `has_bundled_rust_lld_worker`, `has_dtlto_leader_worker`, and `has_dtlto_clang_backend_worker` in `ClusterCapabilities::from_status` (`line 1762`) and `DaemonResponse::TreeBundleWorker` (server + client deserialize).
   - In `ClusterHostSnapshot::max_matching_worker_speed` (`lines 2054–2079`): compute `let require_bundled_rust_lld = crate::action_key::request_requires_bundled_rust_lld(req);`; explicitly require `!require_bundled_rust_lld` in both Darwin and MSVC branches, and require `tc.supports_bundled_rust_lld` in the Linux `ClientVirtualSysroot` branch when `require_bundled_rust_lld` is `true`.
5. **`src/client/remote_link.rs` & `src/client/remote_exec.rs`:**
   - Thread `linker_plugin_lto` / `requires_bundled_rust_lld`: when `true`, reject Darwin/MSVC/Wasm/ProcMacro, NEVER return `WorkerNativeLibc` or `SelfContained` (including in the `caps == None` branches of `should_prepare_base_sysroot_opt` lines 349–357 and `select_remote_link_mode_opt` lines 378–395!), and require `caps.has_tree_bundle_worker && caps.has_bundled_rust_lld_worker && client_glibc.is_some()` (plus `has_base_sysroot` for `select_remote_link_mode`) to return `Some(LinkMode::ClientVirtualSysroot)`.
   - In `src/client/remote_exec.rs`: compute `let requires_bundled_rust_lld = crate::action_key::args_have_linker_plugin_lto(&req.normalized_args);` and pass to `should_prepare_base_sysroot` and `select_remote_link_mode`.

**Tests:**
- `client::classify::tests::linker_plugin_lto_linux_bin_test_cdylib_remote_linkable_and_others_local_only`: verifies Linux glibc `bin`, `--test`, `cdylib` -> `RemoteLinkable { shardable_fallback: None, linker_plugin_lto: true }`; `proc-macro`, Darwin, MSVC, Wasm, musl -> `LocalOnly`.
- `client::classify::tests::strips_verified_sysroot_gcc_ld_b_and_rejects_unverified_b`: verifies 1-token `-B<sysroot>/lib/rustlib/x86_64-unknown-linux-gnu/bin/gcc-ld`, 2-token `-B <path>`, inside `-C link-args`, rejects arbitrary `-B/usr/bin`, rejects `-B` when `rustc_sysroot == None`, rejects symlink escape / wrong suffix, and rejects dangling `-B` at EOF.
- `client::classify::tests::strips_thinlto_wl_flags_all_forms_and_rejects_malformed`: verifies `-Wl,--thinlto-jobs=16`, `-Wl,--thinlto-cache-dir=/tmp/c`, `-Wl,--thinlto-cache-policy=cache_size_bytes=8g`, two-token comma-joined `-Wl,--thinlto-jobs,16`, separate two-token `-Wl,--thinlto-jobs` + `-Wl,16`, mixed `-Wl,--as-needed,--thinlto-jobs=16,-z,relro` -> `ReplaceValue`, mixed `-C link-args="-fuse-ld=lld -B<sysroot>/.../gcc-ld -Wl,--thinlto-jobs=16 -Wl,-z,relro"`, `-C linker=clang-22`; rejects `-Wl,--thinlto-jobs=`, `-Wl,-z,--thinlto-jobs=16`, `-Wl,--thinlto-jobs=16,-T,evil.ld`, and dangling `-Wl,--thinlto-cache-dir` at EOF.
- `client::remote_link::tests::linker_plugin_lto_requires_bundled_rust_lld_and_never_falls_back_to_native`: verifies `select_remote_link_mode` returns `Some(ClientVirtualSysroot)` when `has_bundled_rust_lld_worker = true`, and `None` (never `WorkerNativeLibc`) when only `has_sysroot_lld_worker = true` or `has_native_linking_worker = true`.
- `client::daemon::tests::cluster_capabilities_and_tree_bundle_worker_roundtrip_dtlto_fields`: verifies `has_bundled_rust_lld_worker`, `has_dtlto_leader_worker`, `has_dtlto_clang_backend_worker` compute and serialize/deserialize cleanly, and `max_matching_worker_speed` filters by `supports_bundled_rust_lld`.

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --all-targets` passes.
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib client::classify::tests client::remote_link::tests client::daemon::tests::cluster_capabilities client::wrap::tests` passes.

**Commit:** `feat(client): enable remote linker-plugin-lto linking with safe ThinLTO flag normalization`

---

## Phase 5: Worker AMI `clang-22` & `clang-23` Pre-Bake (`shardc-cloud` Repo)

**Goal:** Update the `shardc-cloud` Ubuntu 24.04 worker AMI builder and smoke test to install `clang-22` and `clang-23` from `apt.llvm.org` alongside `clang-19` and verify them in the baked discovery cache.

**Edit (in `/home/sebastien/travaux/shardc-cloud`):**
- `/home/sebastien/travaux/shardc-cloud/deploy/aws/build-worker-ami.sh`
- `/home/sebastien/travaux/shardc-cloud/deploy/aws/worker-files/smoke-test-ami.sh`

**Steps:**
1. In `deploy/aws/build-worker-ami.sh`:
   - Right after the initial `apt-get install -y --no-install-recommends ... ca-certificates curl ...` (keeping `clang-19 llvm-19` untouched!):
     - Create `/etc/apt/keyrings` (`install -d -m 0755 /etc/apt/keyrings`).
     - Download `https://apt.llvm.org/llvm-snapshot.gpg.key` to `/etc/apt/keyrings/llvm-snapshot.asc` (`curl -fsSL ... -o ... && chmod 0644 ...`).
     - Write `/etc/apt/sources.list.d/llvm-dtlto.list` with exact lines:
       ```
       deb [signed-by=/etc/apt/keyrings/llvm-snapshot.asc] https://apt.llvm.org/noble/ llvm-toolchain-noble-22 main
       deb [signed-by=/etc/apt/keyrings/llvm-snapshot.asc] https://apt.llvm.org/noble/ llvm-toolchain-noble-23 main
       ```
     - Run `apt-get update && apt-get install -y --no-install-recommends clang-22 clang-23`.
     - *(Must run BEFORE `--warm-discovery-cache` so the baked discovery cache captures `dtlto_clang_backends` for majors 22 and 23.)*
   - Update `--dry-run` summary lines (lines 304, 327, 332) to mention `clang-22`, `clang-23`.
2. In `deploy/aws/worker-files/smoke-test-ami.sh`:
   - **QUOTING WARNING:** Lines 51–143 are inside a single-quoted `su -s /bin/bash worker -c '...'` block — **ZERO single quotes** are permitted anywhere inside lines 51–143!
   - Right after the `clang-19` version check (lines 78–87), add this exact single-quote-free loop:
     ```bash
     for DTLTO_VER in 22 23; do
       echo "[smoke-test] clang-${DTLTO_VER} version check..."
       DTLTO_OUT="$(clang-${DTLTO_VER} --version)"
       DTLTO_LINE="$(printf "%s\n" "${DTLTO_OUT}" | sed -n "1p")"
       echo "${DTLTO_LINE}"
       DTLTO_MAJ="$(printf "%s\n" "${DTLTO_LINE}" | grep -Eo "version [0-9]+" | awk "{print \$2}" | sed -n "1p")"
       if [[ "${DTLTO_MAJ}" != "${DTLTO_VER}" ]]; then
         echo "FAIL: expected clang-${DTLTO_VER} major == ${DTLTO_VER}, got: ${DTLTO_LINE}" >&2
         exit 1
       fi
     done
     ```
   - Replace line 142's `python3 -c "..."` assertion with this exact single-quote-free line (verifying `dtlto_clang_backends` contains majors `22` and `23` with `"x86_64-unknown-linux-gnu"` when `schema_version >= 6`):
     ```bash
     python3 -c "import json; d = json.load(open(\"${CACHE_FILE}\")); assert isinstance(d[\"schema_version\"], int) and d[\"schema_version\"] >= 1 and len(d[\"toolchains\"]) >= 7 and d[\"clang\"] is not None and bool(d[\"clang\"][\"info\"][\"clang_version\"]) and bool(d.get(\"llvm_ar_bin\")), f\"unexpected cache: {d.keys()}\"; backends = {b[\"llvm_major\"]: b.get(\"supported_targets\", []) for b in d.get(\"dtlto_clang_backends\", [])}; assert d[\"schema_version\"] < 6 or (\"x86_64-unknown-linux-gnu\" in backends.get(22, []) and \"x86_64-unknown-linux-gnu\" in backends.get(23, [])), f\"missing dtlto_clang_backends 22/23: {backends}\""
     ```

**Tests:**
- `bash -n /home/sebastien/travaux/shardc-cloud/deploy/aws/build-worker-ami.sh /home/sebastien/travaux/shardc-cloud/deploy/aws/worker-files/smoke-test-ami.sh`
- `/home/sebastien/travaux/shardc-cloud/deploy/aws/build-worker-ami.sh --region us-east-1 --subnet-id subnet-00000000 --shardc-version v1.2.0 --dry-run` succeeds and mentions `clang-22` and `clang-23`.
- Verify line 142's `python3 -c` assertion against synthetic v5 and v6 JSON files (pass for v5, pass for v6 with majors 22 & 23, fail for v6 missing major 23).

**Done when:**
- Both shell syntax checks, `--dry-run`, and synthetic JSON Python assertion tests pass cleanly (no AWS resources launched).

**Commit (in `shardc-cloud`):** `feat(ami): pre-bake clang-22 and clang-23 for Distributed ThinLTO backends`

---

## Phase 6: Milestone 1 E2E Integration Tests

**Goal:** Verify end-to-end Linux `ClientVirtualSysroot` `-C linker-plugin-lto` remote compilation/linking, thin `./target`, final-binary Action Cache hits, fail-closed non-bundled-`lld` rejection, and anonymized multi-tenant `ClusterStatus` DTLTO capability propagation against a real in-process Coordinator + Worker cluster.

**Edit:**
- `tests/m1_linker_plugin_lto_and_dtlto_caps_e2e.rs` (new file)

**Steps:**
1. Gate the file with `#![cfg(all(target_os = "linux", target_env = "gnu"))]` and follow existing E2E harness patterns (e.g., `tests/m8b_binary_action_cache_e2e.rs` / `tests/m13b1_sysroot_abstraction_e2e.rs`) to spin up a real Coordinator + Worker(s) + Client on the host Linux toolchain.
2. Implement the 3 integration test cases below.

**Tests:**
- `m1_linker_plugin_lto_remote_link_with_databend_style_flags_thin_target_and_ac_hit`: compiles a 2-crate (`rlib` + `bin`) Rust workspace with `-C linker-plugin-lto`, `-C linker=clang`, `-C link-arg=-B<rustc-sysroot>/lib/rustlib/<host>/bin/gcc-ld`, `-C link-arg=-fuse-ld=lld`, `-C link-arg=-Wl,--thinlto-jobs=8`, `-C link-arg=-Wl,--thinlto-cache-dir=<tempdir>/dtlto-cache` (TempDir-scoped, never `/tmp`), `-C link-arg=-Wl,--thinlto-cache-policy=cache_size_bytes=8g` using `shardc` with thin `./target`; verifies Run 1 compiles & links remotely (`outcome == "remote_miss"`, `link_mode == Some("client_virtual_sysroot")`), output binary executes and prints expected output, `./target` deps are thin stubs, and Run 2 after `rm -rf target` gets an Action Cache hit (`outcome == "remote_hit"`) and executes identically.
- `m1_linker_plugin_lto_rejects_worker_without_bundled_rust_lld`: registers a worker with `supports_sysroot_lld_linking = true, supports_bundled_rust_lld = false, supports_native_linking = true`; verifies `ClusterCapabilities::from_status(&status).has_bundled_rust_lld_worker == false`, Coordinator does NOT route a `ClientVirtualSysroot` `-C linker-plugin-lto` request to that worker, and running the real `shardc` client (passing `-C link-arg=-B<rustc-sysroot>/lib/rustlib/<host>/bin/gcc-ld -C link-arg=-fuse-ld=lld`, without `-C linker=clang`, so local fallback succeeds cleanly via bundled `rust-lld`) falls back locally (`fallback_reason == Some("no_compatible_link_worker")`) without dispatching `ClientVirtualSysroot` or `WorkerNativeLibc` to the worker.
- `m1_multitenant_cluster_status_propagates_and_clamps_dtlto_capabilities`: registers a `linux-ns` worker (`supports_bundled_rust_lld = true, supports_dtlto_leader = true, dtlto_clang_backends = [22, 23]`) and a `none`-sandbox worker attempting to advertise `supports_dtlto_leader = true`; verifies multi-tenant anonymized `GetClusterStatus` returns `supports_dtlto_leader = true` only for the `linux-ns` group, clamps the `none` group to `supports_dtlto_leader = false`, and preserves `dtlto_clang_backends` cleanly.

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo test --test m1_linker_plugin_lto_and_dtlto_caps_e2e` passes.
- Full unit test suite `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib` passes.

**Commit:** `test(e2e): add Milestone 1 linker-plugin-lto remote linking and DTLTO capability tests`
