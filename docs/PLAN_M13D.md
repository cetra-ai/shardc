# Plan M13d: Debug `.dSYM` Remote Linking, Diagnostics, Pre-Warmer & Mach-O Bitcode Sharding

**Summary:** Completes Milestone M13d of [`docs/DESIGN_M13_MACOS_SILICON.md`](DESIGN_M13_MACOS_SILICON.md) on top of M13a (`8d8b799`), M13b-1 (`2d09c06`), M13b-2 (`99044b3`), and M13c (`0ccd562`). Adds Linux `llvm-dsymutil` (`-C split-debuginfo=packed`) remote linking returning portable `.dSYM` bundles for Apple Silicon debug builds (lifting M13b-2's `debuginfo=0`-only gate whenever a `dsymutil`-capable worker is online while preserving Option B fallback otherwise), fixes `codesign` to sign only `MH_EXECUTE` (never `MH_DSYM`), enables Mach-O bitcode CGU sharding (`__LLVM,__bitcode` + `llvm-ar --format=darwin rcsD` + Darwin `lld-driver` LTO stripping/bitcode swapping), adds macOS readiness diagnostics to `shardc doctor`, adds macOS offload/fallback telemetry categories (`CRATE_KIND_C_OBJECT`, `shadow_proc_macro_count`, `offload_category_counts`, `fallback_reason_counts`) to `BuildTelemetryService`, and enables Linux `AuthRole::Prewarmer` for `--target aarch64-apple-darwin` cross-build `PUBLIC_NAMESPACE` warming.

## Prerequisites
- Base commit: `main` at `0ccd562` (M13a + M13b-1 + M13b-2 + M13c merged).
- Worktree: `.claude/worktrees/m13d` on branch `m13d-macos-polish-and-dsym`.
- Build/test host: `sebastien@big-server-vm` (`rustc 1.99.1-x86_64-unknown-linux-gnu` with `aarch64-apple-darwin` target + `rust-lld` + `/usr/bin/clang` 21.1.8 + `/usr/bin/dsymutil-21` + `/usr/bin/llvm-ar-21` + `bwrap` 0.11.1). Never run `cargo`/`rustc` locally on `ragnarok`.

## Read First
- `docs/DESIGN_M13_MACOS_SILICON.md` — §3.5, §4, §5 (Decision 1 Option B, Decision 6), §6 (M13d).
- `proto/shardc.proto` — `WorkerSummary` (L188–204), `WorkerRegister` (L436–456), `BuildTelemetryService` messages (L883–998).
- `src/action_key.rs` — `analyze_bitcode_sharding` (L585–846).
- `src/config.rs` — `WorkerConfig` (L274–340) and env overrides (L720–860).
- `src/worker/bitcode.rs` — `run_ar_bounded` (L511–561), `repack_rlib_with_objects` (L607–695), `compile_bc_to_obj` (L1001–1211), `compile_bc_to_obj_in_sandbox` (L1415–1457).
- `src/worker/bwrap.rs` — `mount_clang_dir_and_libs` (L409–437), `run_bwrap_bitcode_compile_with_cgroup` (L440–715, L1237, L1284, L1310), `build_bwrap_rustc_command` (L1025–1160).
- `src/worker/lld_driver.rs` — `is_single_token_lto_flag`/`is_two_token_lto_flag` (L389–400), `is_darwin_paired_flag` (L468–485), `handle_darwin_raw_token` (L488–680), `translate_darwin_cc_args_to_lld` (L683–898), `collect_bitcode_object_arg_indices` (L1344–1378).
- `src/worker/executor.rs` — `SysrootLldConfig`/`BitcodeShardExecutionConfig` (L150–183), `reconcile_and_repack_bitcode_rlibs` (L1671–1790), `SysrootLldEnv` (L1950), `should_scan_leak` & Mach-O validation (L3892–4130).
- `src/coordinator/state.rs` — `WorkerSessionEntry` (L527), `RustWaiterSpec` (L764), `insert_queue_waiter_locked` (L1353), `register_worker_for_principal` (L1555), `try_assign_job_for_waiter_with_access` `auto_install` loop (L2007–2070), `try_assign_bitcode_shard0_with_access` (L2748–2787), `cluster_status_filtered` (L3288), `cluster_status_for_principal` `GroupKey` (L3446–3536), `worker_matches_spec` (L4653–4730), `matches_requirements` (L4803), `waiter_matches_worker` (L4864).
- `src/coordinator/builds.rs` — `BUILDS_SCHEMA_SQL`, `StoredCrateSpan`, `summary_from_row`, `record_build`, `list_builds`, `get_build`.
- `src/coordinator/prewarm.rs` — `extract_prewarm_spec_from_request` (L199–435).
- `src/client/wrap.rs` — `build_crate_span_wire` (L296–371), `is_remote_link_target_eligible` (L722–750), `resolve_shadow_proc_macros` callsite (L2090–2224), `allow_cgu_sharding` (L2509–2513, L7711–7716), `finalize_remote_normalized_args` (L6009–6017), `DirectManifestEnvCtx` / `try_remote_execute` (L7385–7725), `codesign_macho_file_with_runner` (L8413–8446).
- `src/client/daemon.rs` — `ClusterCapabilities` (L1069–1122), `CrateSpanWire` (L543–556), `build_report_request_from_spans` (L1936–2010), `ResolveShadowHost` (L4723–4750, L10401–10435).
- `src/client/shadow.rs` — `select_shadow_worker_host_for_link` (L45–125).
- `src/client/cc_wrap.rs` — `run_cc_wrapper` (L1425–1537).
- `src/client/onboard.rs` — `run_doctor` (L1840–2004).
- `src/prewarm.rs` — `validate_target_triple` (L202–211), `run_shardc_cargo_build` (L1070–1160), `run_seed` (L1230–1315).

## What It Is, and What It Is Not
- **What works when done:**
  1. Apple Silicon macOS debug builds (`cargo build` / `cargo test` with `debuginfo > 0` and default/packed/unpacked split-debuginfo) link remotely on Linux workers via `rust-lld -flavor darwin` + `dsymutil` (`-C split-debuginfo=packed`), returning both the ARM64 Mach-O executable and its self-contained `<bin>.dSYM/` bundle for `lldb` and symbolicated backtraces. Client `codesign` signs only `MH_EXECUTE` (never `MH_DSYM`). If no `dsymutil`-capable worker is online (or the user explicitly sets `-C split-debuginfo=off`), M13b-2's Option B local fallback (`darwin_debuginfo_local_link`) triggers cleanly.
  2. Mach-O bitcode CGU sharding works for `aarch64-apple-darwin` `.rlib` crates (embedding bitcode directly into Mach-O `__LLVM,__bitcode` + `__LLVM,__cmdline` via LLVM C API since LLVM's `embed-bitcode` pass is ELF-only, and repacking via `llvm-ar --format=darwin rcsD`) and `debuginfo=0` Darwin `bin`/`--test` builds (via `shardc-lld-driver` with `strip_lto_flags` and Darwin flag-skipping in `collect_bitcode_object_arg_indices`).
  3. `shardc doctor` on macOS (or when host triple is `aarch64-apple-darwin`) reports `macos_sdk`, `macos_tools` (`tapi`, `codesign`, `xcrun --find clang`), and `macos_cluster_readiness` (online workers with `aarch64-apple-darwin` stdlib + matching commit, `supports_darwin_lld_linking`, `supports_darwin_dsymutil`, and `clang` `ExecuteC`).
  4. `BuildTelemetryService` records per-span `target_triple`, `link_mode`, `shadow_proc_macro_count`, `offload_category`, `CRATE_KIND_C_OBJECT` (from `cc_wrap.rs`), and build-level `offload_category_counts` + `fallback_reason_counts` (aggregated across ALL spans before `retain_bounded_spans` 512-span capping) and persists them in `builds.db` with idempotent schema migration.
  5. Linux `AuthRole::Prewarmer` accepts `--target aarch64-apple-darwin` in `shardc prewarm seed --target <triple>`, `validate_target_triple`, and `extract_prewarm_spec_from_request` (rejecting host-mode Darwin `proc-macro` crates per Decision 6), passing `--lib` for `ReleaseAbort` on Darwin targets so dependencies warm with identical LTO bitcode flags without attempting local Mach-O linking on Linux.
- **Out of scope:**
  - Hosted macOS worker pools, Intel macOS / iOS targets.
  - Host-mode macOS `PUBLIC_NAMESPACE` pre-warming (deferred per Decision 6).
  - Portal/website UI rendering changes in `shardc-cloud` (M13d delivers the Coordinator gRPC telemetry contract and persisted data for `/dashboard`).
  - Bitcode sharding combined with Darwin debuginfo (`debuginfo > 0` with default/packed/unpacked `split-debuginfo`), excluded in `analyze_bitcode_sharding` so `dsymutil` runs cleanly on single-worker remote link.

## Decisions This Plan Relies On
| ID | Summary |
|---|---|
| **D13-1** | 100% Linux worker fleet cross-compiling for `aarch64-apple-darwin`. |
| **D13-3** | Remote Mach-O linking via `rust-lld -flavor darwin` for `bin`/`--test` only. |
| **D13-4** | Staged client-side `codesign --force --sign -` before atomic persist — extended here to verify `filetype == MH_EXECUTE (2)` so `.dSYM` `MH_DSYM (10)` files are never codesigned. |
| **D13-7** | Multi-tenant cache isolation preserved (`AuthRole::Prewarmer` only writes `PUBLIC_NAMESPACE`; tenant builds & linked Mach-O binaries stay strictly tenant-private). |
| **Resolved #1** | Option B → M13d lifts the `debuginfo=0`-only gate using Linux `llvm-dsymutil` + `-C split-debuginfo=packed`, retaining local fallback (`darwin_debuginfo_local_link`) if no `dsymutil`-capable worker is online. |
| **Resolved #6** | Linux `AuthRole::Prewarmer` warms `--target aarch64-apple-darwin` cross-builds; host-mode Mac pre-warming remains deferred. |

## Versions
No new Cargo crates or npm packages.
- Container tooling update in `deploy/Dockerfile.worker`: installs Debian apt package `llvm-${LLVM_VERSION}` (same `apt.llvm.org/bookworm` repo and `ARG LLVM_VERSION=19` already added in M13c, providing `/usr/bin/dsymutil-${LLVM_VERSION}` and `/usr/bin/llvm-ar-${LLVM_VERSION}`).

## Phase Dependency Graph & Parallelization

```
  [13d.1: Proto + action_key + config + Dockerfile + literal updates]
        │
        ├──────────────────┬──────────────────┬──────────────────┐
        ▼                  ▼                  ▼                  ▼
  [13d.2: Worker]   [13d.3: Coord]     [13d.4: Client     [13d.5: Doctor
   dsymutil, .dSYM,  scheduling,        dSYM, bitcode,     macOS checks +
   Mach-O bitcode,   builds.db,         codesign fix,      Prewarmer
   llvm-ar, lld]     prewarm queue]     telemetry]         --target]
        │                  │                  │                  │
        └──────────────────┴──────────────────┴──────────────────┘
                                   │
                                   ▼
                     [13d.6: Real M13d E2E Suite]
```

**Disjoint Edit Lists in Wave 2 (4-way parallel):**
- `13d.2`: `src/worker/{toolchain.rs, bwrap.rs, bitcode.rs, lld_driver.rs, executor.rs, runner.rs}`
- `13d.3`: `src/coordinator/{state.rs, builds.rs, prewarm.rs}`
- `13d.4`: `src/client/{daemon.rs, trace.rs, shadow.rs, wrap.rs, cc_wrap.rs}`
- `13d.5`: `src/client/onboard.rs`, `src/cli.rs`, `src/main.rs`, `src/prewarm.rs`

Zero overlapping files across `13d.2`, `13d.3`, `13d.4`, and `13d.5`.

---

## Phase `13d.1`: Proto Capabilities, Build Telemetry Schema, Config, Action-Key Predicates, & Worker Dockerfile

- **Goal:** Add additive proto capability/telemetry fields, `args_enable_debuginfo` / `args_request_packed_split_debuginfo` / `request_requires_darwin_dsymutil` and Darwin bitcode eligibility in `action_key.rs`, `WorkerConfig` tool paths, `llvm-${LLVM_VERSION}` in `Dockerfile.worker`, and update all existing struct literals so `--lib --tests` compiles green.
- **Edit:**
  - `proto/shardc.proto`
  - `src/action_key.rs`
  - `src/config.rs`
  - `deploy/Dockerfile.worker`
  - `scripts/test_packaging.sh`
  - Mechanical proto struct-literal updates ONLY (new bool fields `false`, new `String`/`u32`/`HashMap` fields `String::new()`/`0`/`HashMap::new()`, no behavioral changes):
    - `src/client/cargo_cmd.rs`
    - `src/client/daemon.rs`
    - `src/client/shadow.rs`
    - `src/client/wrap.rs`
    - `src/coordinator/builds.rs`
    - `src/coordinator/service.rs`
    - `src/coordinator/state.rs`
    - `src/worker/runner.rs`
    - `tests/cgroup_memory_and_pids_e2e.rs`
    - `tests/cpu_budget_and_cgroup_e2e.rs`
    - `tests/file_macro_parity_e2e.rs`
    - `tests/hydration_why_e2e.rs`
    - `tests/m10a_tenant_policies_and_compile_ms_e2e.rs`
    - `tests/m10b_build_telemetry_e2e.rs`
    - `tests/m11_prewarm_and_cross_glibc_e2e.rs`
    - `tests/m12_cranelift_backend_e2e.rs`
    - `tests/m13b1_sysroot_abstraction_e2e.rs`
    - `tests/m2b_daemon_cargo_e2e.rs`
    - `tests/m3_cluster_e2e.rs`
    - `tests/m4a2_sched_opt_e2e.rs`
    - `tests/m4a_perf_pipelining_e2e.rs`
    - `tests/m4b_cross_compile_e2e.rs`
    - `tests/m5a2_remote_rlib_sharding_e2e.rs`
    - `tests/m5b_client_assembler_e2e.rs`
    - `tests/m6a1_tree_bundles_e2e.rs`
    - `tests/m7b_speed_ranking_and_timings_e2e.rs`
    - `tests/m7c2_live_upload_relay_e2e.rs`
    - `tests/m7c3_direct_lan_fetch_e2e.rs`
    - `tests/m7e1_bitcode_sharding_e2e.rs`
    - `tests/m7e2_bwob_bin_bitcode_sharding_e2e.rs`
    - `tests/m8a_wan_latency_and_prewarm_e2e.rs`
    - `tests/m8b_binary_action_cache_e2e.rs`
    - `tests/m8d_cold_sharding_and_parallel_frontend_e2e.rs`
    - `tests/m8e_tls_and_auth_e2e.rs`
    - `tests/m8f_upload_priority_and_bin_exe_e2e.rs`
    - `tests/m8g_auto_env_discovery_e2e.rs`
    - `tests/m9a1_multitenant_auth_e2e.rs`
    - `tests/m9a2_multitenant_storage_isolation_e2e.rs`
    - `tests/m9b1_worker_sandbox_and_validation_e2e.rs`
    - `tests/m9b2_bitcode_sandbox_e2e.rs`
    - `tests/m9d_fair_share_quotas_and_metering_e2e.rs`
    - `tests/path_leak_and_ws_layout_e2e.rs`
    - `tests/remote_manifest_dir_mount_e2e.rs`
    - `tests/test_manifest_env_e2e.rs`

### Contracts (`proto/shardc.proto`)
```protobuf
// In message WorkerSummary (after optional ClangToolchainInfo clang = 15;):
  bool supports_darwin_dsymutil = 16;
  bool supports_darwin_llvm_ar = 17;

// In message WorkerRegister (after optional ClangToolchainInfo clang = 17;):
  bool supports_darwin_dsymutil = 18;
  bool supports_darwin_llvm_ar = 19;

// In enum CrateKindProto (after CRATE_KIND_PROC_MACRO = 4;):
  CRATE_KIND_C_OBJECT = 5;

// In message CrateSpanProto (after string fix_hint = 9;):
  string target_triple = 10;
  string link_mode = 11;
  uint32 shadow_proc_macro_count = 12;
  string offload_category = 13;

// In message ReportBuildRequest (after repeated CrateSpanProto spans = 14;):
  map<string, uint32> offload_category_counts = 15;
  map<string, uint32> fallback_reason_counts = 16;

// In message BuildSummaryProto (after uint32 peak_cores = 15;):
  map<string, uint32> offload_category_counts = 16;
  map<string, uint32> fallback_reason_counts = 17;
```

### Contracts (`src/action_key.rs`)
```rust
/// Returns `true` when `args` (stopping at `"--"`) enable debuginfo (last flag wins):
/// `-g` enables debuginfo; `-C`/`--codegen` `debuginfo` or `debug-info` (with `_` normalized
/// to `-`, matching `src/client/classify.rs:546`) sets `false` for `"0"` / `"none"`
/// (case-insensitive) and `true` for any other value or bare flag.
pub fn args_enable_debuginfo(args: &[String]) -> bool;

/// Returns `true` when `args` (stopping at `"--"`) set `-C`/`--codegen` `split-debuginfo=packed`
/// (or `split_debuginfo=packed`, last flag wins, case-insensitive).
pub fn args_request_packed_split_debuginfo(args: &[String]) -> bool;

/// Returns `true` when `req` is a Darwin `ClientVirtualSysroot` link invocation requesting
/// packed split-debuginfo WITH debuginfo enabled (`args_request_packed_split_debuginfo` &&
/// `args_enable_debuginfo`), requiring a Linux worker with `dsymutil` installed
/// (`supports_darwin_dsymutil == true`).
pub fn request_requires_darwin_dsymutil(req: &ExecuteRequest) -> bool;
```

### Contracts (`src/config.rs`)
Add to `WorkerConfig` (default `None`, normalized to `None` if `as_os_str().is_empty()`, mirroring `clang_path` at `src/config.rs:727-732, 846-853`):
- `pub dsymutil_path: Option<PathBuf>` — env `SHARDC_WORKER_DSYMUTIL_PATH`
- `pub llvm_ar_path: Option<PathBuf>` — env `SHARDC_WORKER_LLVM_AR_PATH`

### Steps
1. Add the additive fields listed above to `proto/shardc.proto`.
2. In `src/action_key.rs`:
   - Implement `args_enable_debuginfo`, `args_request_packed_split_debuginfo`, and `request_requires_darwin_dsymutil` (all scanning `args` stopping at `"--"`, parsing `-C <val>`, `--codegen <val>`, `--codegen=<val>`, `-C<val>` with `_` normalized to `-` in key, last flag wins).
   - In `analyze_bitcode_sharding(req)`:
     - Replace `!req.target_triple.contains("-linux-")` (`L596`) with `!(req.target_triple.contains("-linux-") || req.target_triple == "aarch64-apple-darwin")`.
     - Update `split_debuginfo_ok` (`L809`) to also reject Darwin `ClientVirtualSysroot` whenever debuginfo is enabled and `split_debuginfo != Some("off")` (since Darwin defaults `split-debuginfo` to `unpacked` when omitted):
       ```rust
       let is_darwin = crate::worker::toolchain::is_darwin_target(&req.target_triple);
       let split_debuginfo_ok = if is_darwin {
           !matches!(split_debuginfo.as_deref(), Some("unpacked" | "packed"))
               && !(is_client_virtual_sysroot
                   && args_enable_debuginfo(&req.normalized_args)
                   && split_debuginfo.as_deref() != Some("off"))
       } else {
           split_debuginfo.as_deref() != Some("unpacked")
       };
       ```
     - Update the existing unit test at `src/action_key.rs:1616` to replace `"aarch64-apple-darwin"` with `"x86_64-apple-darwin"` in the non-Linux rejection loop.
3. In `src/config.rs`: add `dsymutil_path: Option<PathBuf>` and `llvm_ar_path: Option<PathBuf>` to `WorkerConfig`, `Default`, `apply_env_overrides` (`SHARDC_WORKER_DSYMUTIL_PATH`, `SHARDC_WORKER_LLVM_AR_PATH`), and empty-path normalization (`is_empty()` → `None`, mirroring `clang_path`).
4. In `deploy/Dockerfile.worker`:
   - Change `apt-get install -y --no-install-recommends clang-${LLVM_VERSION}` to install both `clang-${LLVM_VERSION}` and `llvm-${LLVM_VERSION}`.
   - Add symlinks:
     - `ln -sf /usr/bin/dsymutil-${LLVM_VERSION} /usr/bin/dsymutil`
     - `ln -sf /usr/bin/llvm-ar-${LLVM_VERSION} /usr/bin/llvm-ar`
   - Append `&& dsymutil --version && llvm-ar --version` to the runtime smoke-check `RUN` line.
5. In `scripts/test_packaging.sh` Check 5: assert `Dockerfile.worker` runtime stage installs `llvm-${LLVM_VERSION}`, symlinks `/usr/bin/dsymutil` and `/usr/bin/llvm-ar`, and smoke-checks `dsymutil --version` and `llvm-ar --version`.
6. Mechanically populate the new proto fields with zero/default values in all 44 existing struct construction files listed in **Edit** so `--all-targets` compiles cleanly.

### Tests
- `action_key::tests::request_requires_darwin_dsymutil_checks_link_mode_target_debuginfo_and_last_flag` (Darwin `ClientVirtualSysroot` + `-C debuginfo=2 -C split-debuginfo=packed` → `true`; `-g -Csplit_debuginfo=packed` → `true`; `-C debuginfo=0 -C split-debuginfo=packed` → `false`; `-C debuginfo=2 -C split-debuginfo=packed -C split-debuginfo=off` → `false`; Linux target → `false`; `LinkMode::None` → `false`; flags after `--` ignored).
- `action_key::tests::analyze_bitcode_sharding_allows_darwin_arm64_and_rejects_darwin_debug_split_debuginfo` (`aarch64-apple-darwin` `rlib` & `ClientVirtualSysroot` `bin` with `-O` eligible; `aarch64-apple-darwin` `ClientVirtualSysroot` with `-O -C debuginfo=2` (implicit default `unpacked`) ineligible; `-O -C debuginfo=2 -C split-debuginfo=packed` ineligible; `x86_64-apple-darwin` ineligible).
- `config::tests::config_loads_worker_dsymutil_and_llvm_ar_paths_from_toml_and_env`.

### Done When
- On `big-server-vm` under `flock /tmp/mr-big-build.lock`:
  - `cargo test --lib -- action_key::tests config::tests` passes.
  - `cargo check --all-targets` succeeds with 0 errors.
  - `bash scripts/test_packaging.sh` passes all 5 checks.
- **Commit:** `feat(m13d): add darwin dsymutil/llvm-ar capabilities, telemetry proto fields, and worker llvm tooling`

---

## Phase `13d.2`: Worker `dsymutil` Sandbox, `.dSYM` Validation, Mach-O Bitcode Embedding, `llvm-ar`, & Darwin `lld-driver` Bitcode Swap

- **Goal:** Enable Linux workers to discover/sandbox `dsymutil` and `llvm-ar`, validate `.dSYM` outputs without false `path_leak` rejections, embed Mach-O `__LLVM,__bitcode` directly via LLVM C API, repack Darwin `.rlib`s with `llvm-ar --format=darwin rcsD`, and support Darwin LTO-stripping and bitcode-object swapping in `shardc-lld-driver`.
- **Edit:**
  - `src/worker/toolchain.rs`
  - `src/worker/bwrap.rs`
  - `src/worker/bitcode.rs`
  - `src/worker/lld_driver.rs`
  - `src/worker/executor.rs`
  - `src/worker/runner.rs`

### Contracts

#### Tool Discovery (`src/worker/toolchain.rs`)
```rust
/// Discovers a working `dsymutil` executable for Darwin `-C split-debuginfo=packed`.
/// Explicit-path fail-closed semantics (mirroring `discover_clang`):
/// - When `configured` is `Some(path)`, ONLY `path` is probed (no fallback to `PATH`/`/usr/bin`);
///   returns `None` if `path` does not exist or `<path> --version` fails.
/// - When `configured` is `None`, probes in order: `"dsymutil"`, `"llvm-dsymutil"`,
///   `"dsymutil-23"`, `"dsymutil-22"`, `"dsymutil-21"`, `"dsymutil-20"`, `"dsymutil-19"`
///   via `PATH`, `/usr/bin`, and `/usr/local/bin`.
/// Verifies `<bin> --version` exits 0 within 5s. Returns canonicalized `PathBuf`.
pub fn discover_darwin_dsymutil(configured: Option<&Path>) -> Option<PathBuf>;

/// Discovers a working `llvm-ar` executable supporting `--format=darwin` for Mach-O `.rlib` repacking.
/// Same explicit-path fail-closed semantics as `discover_darwin_dsymutil`:
/// - When `configured` is `Some(path)`, ONLY `path` is probed (no fallback).
/// - When `configured` is `None`, probes in order: `"llvm-ar"`, `"llvm-ar-23"`, `"llvm-ar-22"`,
///   `"llvm-ar-21"`, `"llvm-ar-20"`, `"llvm-ar-19"` via `PATH`, `/usr/bin`, and `/usr/local/bin`.
/// Verifies `<bin> --version` exits 0 within 5s. Returns canonicalized `PathBuf`.
pub fn discover_darwin_llvm_ar(configured: Option<&Path>) -> Option<PathBuf>;
```

#### Mach-O Bitcode Object Validation & Archive Helpers (`src/worker/bitcode.rs`)
```rust
/// Validates a compiled bitcode object buffer for `target_triple`:
/// - `Some(t)` where `is_darwin_target(t)`: delegates to
///   `crate::worker::clang::is_valid_object_for_target(bytes, t)` (ARM64 Mach-O `MH_OBJECT`).
/// - `Some(_)` (non-Darwin): delegates to `crate::elf::is_elf_bytes(bytes)`.
/// - `None` (peer `CompileBitcodeCgu` worker without full triple):
///   `crate::elf::is_elf_bytes(bytes) || crate::worker::clang::is_valid_object_for_target(bytes, "aarch64-apple-darwin")`.
pub fn is_valid_bitcode_object_bytes(bytes: &[u8], target_triple: Option<&str>) -> bool;

/// Lists archive member names using `ar_bin` (or `"ar"` when `None`).
pub fn list_rlib_members_with_ar(rlib_path: &Path, ar_bin: Option<&Path>) -> anyhow::Result<Vec<String>>;

/// Extracts a single archive member using `ar_bin` (or `"ar"` when `None`).
pub fn extract_rlib_member_with_ar(
    rlib_path: &Path,
    member_name: &str,
    ar_bin: Option<&Path>,
) -> anyhow::Result<Vec<u8>>;

/// Archive repacking accepting an optional custom `ar` binary and Darwin format flag:
/// - When `use_darwin_format` is `true`, fails closed if `ar_bin` is `None`, uses `ar_bin` for
///   `list_rlib_members_with_ar`, `extract_rlib_member_with_ar`, and repacks via
///   `<ar_bin> --format=darwin rcsD <tmp_rlib> <objs...>`.
/// - When `use_darwin_format` is `false`, uses `ar_bin.unwrap_or(Path::new("ar"))` with `rcsD`.
pub fn repack_rlib_with_objects_for_target(
    rlib_path: &Path,
    replacements: &HashMap<String, PathBuf>,
    ar_bin: Option<&Path>,
    use_darwin_format: bool,
) -> anyhow::Result<()>;
```
Keep `list_rlib_members`, `extract_rlib_member`, and `repack_rlib_with_objects` as thin wrappers passing `None` / `false`.

**Unified `target_triple: Option<&str>` signature across bitcode sandbox helpers:**
- `compile_bc_to_obj_in_sandbox` (`src/worker/bitcode.rs:1415`): add `target_triple: Option<&str>`.
- `run_bwrap_bitcode_compile_with_cgroup` (`src/worker/bwrap.rs:440, 1237, 1284`): add `target_triple: Option<&str>` (clone to `target_triple_owned: Option<String>` before moving into `spawn_blocking` at `L695`, validating via `is_valid_bitcode_object_bytes(&obj_bytes, target_triple_owned.as_deref())`; keep `"not a valid ELF/Mach-O object"` in the error message so existing `bwrap.rs:1819` test assertion `"not a valid ELF"` stays green).
- Keep `pub async fn run_bwrap_bitcode_compile(...)` (`src/worker/bwrap.rs:1310`) signature **UNCHANGED** as a thin wrapper passing `None` to `run_bwrap_bitcode_compile_with_cgroup` (so `tests/m9b2_bitcode_sandbox_e2e.rs` stays untouched!). Update the single direct `_with_cgroup` test call at `src/worker/bwrap.rs:2402`.

**LLVM C API Mach-O Bitcode Embedding (`src/worker/bitcode.rs`):**
Because LLVM's `embed-bitcode<thinlto>` pass aborts on non-ELF targets (`LLVM ERROR: EmbedBitcode pass currently only supports ELF object format`), resolve these additional symbols in `LlvmRuntime` (all verified exported by `libLLVM.so.23.1-rust-1.99.1-stable` and LLVM 18+):
- `LLVMWriteBitcodeToMemoryBuffer: unsafe extern "C" fn(*mut c_void) -> *mut c_void`
- `LLVMInt8TypeInContext: unsafe extern "C" fn(*mut c_void) -> *mut c_void`
- `LLVMPointerTypeInContext: unsafe extern "C" fn(*mut c_void, u32) -> *mut c_void`
- `LLVMArrayType: unsafe extern "C" fn(*mut c_void, u32) -> *mut c_void`
- `LLVMConstStringInContext: unsafe extern "C" fn(*mut c_void, *const libc::c_char, u32, i32) -> *mut c_void`
- `LLVMConstArray: unsafe extern "C" fn(*mut c_void, *mut *mut c_void, u32) -> *mut c_void`
- `LLVMAddGlobal: unsafe extern "C" fn(*mut c_void, *mut c_void, *const libc::c_char) -> *mut c_void`
- `LLVMGetNamedGlobal: unsafe extern "C" fn(*mut c_void, *const libc::c_char) -> *mut c_void`
- `LLVMGetInitializer: unsafe extern "C" fn(*mut c_void) -> *mut c_void`
- `LLVMSetInitializer: unsafe extern "C" fn(*mut c_void, *mut c_void)`
- `LLVMSetGlobalConstant: unsafe extern "C" fn(*mut c_void, i32)`
- `LLVMSetLinkage: unsafe extern "C" fn(*mut c_void, u32)`
- `LLVMSetSection: unsafe extern "C" fn(*mut c_void, *const libc::c_char)`
- `LLVMSetAlignment: unsafe extern "C" fn(*mut c_void, u32)`
- `LLVMDeleteGlobal: unsafe extern "C" fn(*mut c_void)`
- `LLVMTypeOf: unsafe extern "C" fn(*mut c_void) -> *mut c_void`
- `LLVMGetArrayLength: unsafe extern "C" fn(*mut c_void) -> u32`
- `LLVMGetAggregateElement: unsafe extern "C" fn(*mut c_void, u32) -> *mut c_void`

Exact LLVM C API linkage constants (verified from `llvm-c/Core.h`):
- `const LLVM_APPENDING_LINKAGE: u32 = 7;`
- `const LLVM_PRIVATE_LINKAGE: u32 = 9;`

When `spec.embed_bitcode == true` and `is_darwin_module_triple(&triple_str)` (`triple_str.contains("-darwin") || triple_str.contains("-apple-")`):
1. Run `opt_pass` via `run_llvm_passes_once` (do NOT run `embed-bitcode<thinlto>`).
2. Call `LLVMWriteBitcodeToMemoryBuffer(module.ptr)`, wrap in `DisposeGuard { dispose: rt.LLVMDisposeMemoryBuffer }`, read `(bc_ptr, bc_len)` via `LLVMGetBufferStart`/`LLVMGetBufferSize`, ensuring `bc_len > 0 && bc_len <= u32::MAX as usize`.
3. Create global `@llvm.embedded.module`: type `LLVMArrayType(i8_ty, bc_len as u32)`, initializer `bc_const = LLVMConstStringInContext(ctx.ptr, bc_ptr, bc_len as u32, 1)`, `LLVMSetInitializer(g, bc_const)`, `LLVMSetGlobalConstant(g, 1)`, `LLVMSetLinkage(g, LLVM_PRIVATE_LINKAGE)`, `LLVMSetSection(g, c"__LLVM,__bitcode".as_ptr())`, `LLVMSetAlignment(g, 1)`.
4. Create global `@llvm.cmdline`: type `LLVMArrayType(i8_ty, 1)`, 1-byte `"\0"` (`LLVMConstStringInContext(ctx.ptr, c"".as_ptr(), 1, 1)`), `LLVMSetInitializer(g, cmdline_const)`, `LLVMSetGlobalConstant(g, 1)`, `LLVMSetLinkage(g, LLVM_PRIVATE_LINKAGE)`, `LLVMSetSection(g, c"__LLVM,__cmdline".as_ptr())`, `LLVMSetAlignment(g, 1)`.
5. Append both globals to `@llvm.compiler.used`: if `LLVMGetNamedGlobal(module.ptr, c"llvm.compiler.used".as_ptr())` is non-null, read `init_ptr = LLVMGetInitializer(existing)` — if `!init_ptr.is_null()`, read array elements (`LLVMTypeOf(init_ptr)` → `LLVMGetArrayLength` → `LLVMGetAggregateElement`, skipping any null element) into `Vec<*mut c_void>`, then `LLVMDeleteGlobal` the old global; push `bc_global` and `cmdline_global`, create `ptr_ty = LLVMPointerTypeInContext(ctx.ptr, 0)`, `arr_ty = LLVMArrayType(ptr_ty, elems.len() as u32)`, `arr_init = LLVMConstArray(ptr_ty, elems.as_mut_ptr(), elems.len() as u32)`, add `@llvm.compiler.used`, set initializer, `LLVMSetLinkage(u, LLVM_APPENDING_LINKAGE)`, `LLVMSetSection(u, c"llvm.metadata".as_ptr())`.
6. Emit Mach-O `.o` via `LLVMTargetMachineEmitToMemoryBuffer`. Do NOT call `rename_llvm_lto_to_llvmbc` on Darwin modules.

### Steps
1. **`src/worker/toolchain.rs`**: Implement `discover_darwin_dsymutil` and `discover_darwin_llvm_ar` with explicit-path fail-closed semantics (mirroring `discover_clang` at `src/worker/clang.rs:235–242`: empty `Some(Path::new(""))` returns `None`, single-component explicit name resolves on `PATH` without falling back to other names, bounded 5s `--version` check uses `Stdio::null()` for stdout/stderr), and canonicalization.
2. **`src/worker/bwrap.rs`**:
   - Add `pub dsymutil_bin_host: Option<&'a Path>` to `BwrapMountSpec<'a>` (updating the 2 internal test literals at `L2168, L2439`).
   - When `Some(dsym_bin)`:
     - Canonicalize `dsym_bin` (`canon_dsym`).
     - Reuse `mount_clang_dir_and_libs(&mut args, &mut mounted_ro, parent)` on `dsym_bin.parent()` and `canon_dsym.parent()` (protects against forbidden mount roots and mounts sibling `lib`/`lib64` for custom LLVM prefixes!).
     - Emit `--dir /__shardc__/bin` once (deduplicating with `lld_driver_host_exe` via a `mounted_shardc_bin: bool` flag).
     - Expose `dsymutil` via **`--symlink <canon_dsym> /__shardc__/bin/dsymutil`** (NOT `--ro-bind`, so `/proc/self/exe` and `$ORIGIN/../lib` RUNPATH continue resolving inside `canon_dsym`'s real directory!).
     - Ensure `PATH` inside `bwrap` starts with `/__shardc__/bin:` whenever `dsymutil_bin_host.is_some()`.
   - Add `target_triple: Option<&str>` to `run_bwrap_bitcode_compile_with_cgroup` (both `linux` and `not(linux)` cfg modules + wrapper; keep `run_bwrap_bitcode_compile` unchanged passing `None`), validating `output.o` via `is_valid_bitcode_object_bytes(&obj_bytes, target_triple_owned.as_deref())`.
3. **`src/worker/bitcode.rs`**:
   - Implement `is_valid_bitcode_object_bytes`, Mach-O bitcode embedding in `compile_bc_to_obj`, `list_rlib_members_with_ar`, `extract_rlib_member_with_ar`, `repack_rlib_with_objects_for_target`, update `run_ar_bounded` to accept `ar_bin: &Path`, and add `target_triple: Option<&str>` to `compile_bc_to_obj_in_sandbox`.
4. **`src/worker/lld_driver.rs`**:
   - Thread `strip_lto_flags: bool` into `translate_darwin_cc_args_to_lld` and `handle_darwin_raw_token`.
   - Define `is_darwin_single_token_lto_flag(tok)` (`is_single_token_lto_flag(tok)`) and `is_darwin_two_token_lto_flag(tok)` (`is_two_token_lto_flag(tok) || matches!(tok, "-lto_library" | "-object_path_lto" | "-cache_path_lto" | "-mllvm")`).
   - When `strip_lto_flags == true`:
     - In `translate_darwin_cc_args_to_lld` top-level loop: strip single-token LTO flags (`i += 1`) and two-token LTO flags (`i += 2`, checking `i + 1 < expanded.len()`).
     - In the `-Xlinker` branch (before `is_darwin_paired_flag`): if `is_darwin_single_token_lto_flag(next)`, skip `i += 2`; if `is_darwin_two_token_lto_flag(next)`, consume `-Xlinker <flag> -Xlinker <val>` (`i += 4`, matching Linux `L1112–1127`, or `i += 2` if no paired `-Xlinker` follows).
     - In `handle_darwin_raw_token` (BEFORE `L585` `-object_path_lto`/`-cache_path_lto` and `L616` `-lto_library`): if `strip_lto_flags`, return `Ok(1)` for `is_darwin_single_token_lto_flag(tok)` and `Ok(2)` (when `next.is_some()`, else `Ok(1)`) for `is_darwin_two_token_lto_flag(tok)` (covers both `-Wl,...` and raw args).
   - Update `collect_bitcode_object_arg_indices`: skip 4-token `-platform_version <plat> <min> <sdk>` (`i += 4`), and add Darwin 2-token flags (`-arch`, `-syslibroot`, `-F`, `-framework`, `-weak_framework`, `-undefined`, `-exported_symbols_list`, `-object_path_lto`, `-cache_path_lto`, `-force_load`) to `is_value_taking_lld_flag` (`"-rpath"` is already present at `L1327`; do not duplicate it).
5. **`src/worker/executor.rs`**:
   - Add `pub dsymutil_bin: Option<PathBuf>` to `SysrootLldConfig` and `SysrootLldEnv` (`L1950`), and `pub target_triple: String` + `pub llvm_ar_bin: Option<PathBuf>` to `BitcodeShardExecutionConfig` (updating internal test literals: 11 `SysrootLldConfig` + 3 `BitcodeShardExecutionConfig`).
   - When `sysroot_lld` has `dsymutil_bin: Some(dsym_bin)`:
     - In `LinuxNs` mode: pass `dsymutil_bin_host: Some(dsym_bin)` into `BwrapMountSpec`.
     - In `WorkerSandboxMode::None`: create `<sandbox.tmp_dir>/bin/dsymutil` symlink to `dsym_bin` and prepend `<sandbox.tmp_dir>/bin` to the `rustc` child's `PATH`.
   - At `L3904` (`should_scan_leak`): add `&& !rel_path.contains(".dSYM/")`.
   - When `is_darwin_sysroot && crate::action_key::args_request_packed_split_debuginfo(&ctx.normalized_args) && crate::action_key::args_enable_debuginfo(&ctx.normalized_args)`: track `saw_dsym_dwarf: bool` (`rel_path.contains(".dSYM/Contents/Resources/DWARF/")`); after collecting outputs, if `!saw_dsym_dwarf`, return `ExecutionOutcome::LinkFallback { reason: "Darwin packed split-debuginfo link produced no .dSYM DWARF bundle".to_string(), missing_native_libs: Vec::new() }`.
   - Thread `Some(bc_cfg.target_triple.as_str())` and `bc_cfg.llvm_ar_bin.as_deref()` through `build_bitcode_lld_swap_replacements` (`L991`, `L1055`, caller `L3033`, plus 4 test calls at `L7829, L7854, L7881, L7954`), `spawn_local_compile` (`L1263`, `L1296`, internal callers `L1532, L1561, L1586, L1625, L1646`, plus test call at `L7545`), `spawn_remote_obj_save` (`L1424`, caller `L1599`, replacing `crate::elf::is_elf_bytes(&obj_bytes)` with `is_valid_bitcode_object_bytes(&obj_bytes, Some(&target_triple))`), and `reconcile_and_repack_bitcode_rlibs` (`L1671`, caller `L3615`, taking `target_triple: &str` and `llvm_ar_bin: Option<&Path>`, threading `Some(target_triple)` into `compile_bc_to_obj_in_sandbox` at `L1756`, and updating `list_rlib_members_with_ar` at `L1730`, `extract_rlib_member_with_ar` at `L1751`, and `repack_rlib_with_objects_for_target` at `L1779`; fail closed if `use_darwin_format && llvm_ar_bin.is_none()`, and pass `ar_bin = None` when `!use_darwin_format` so Linux keeps using system `"ar"`).
6. **`src/worker/runner.rs`**:
   - At startup, run `discover_darwin_dsymutil(config.worker.dsymutil_path.as_deref())` and `discover_darwin_llvm_ar(config.worker.llvm_ar_path.as_deref())` inside `tokio::task::spawn_blocking` (matching `discover_clang` at `L1913–1917`).
   - Advertise `supports_darwin_dsymutil: allow_sysroot_lld && dsymutil_bin.is_some()` (where `allow_sysroot_lld = driver_bin.is_some()`, `L1884`) and `supports_darwin_llvm_ar: llvm_ar_bin.is_some()` on `WorkerRegister`.
   - In `run_assigned_job` (`L4118`, updating 3 test calls at `L8430, L8612, L8687`): compute `let requires_darwin_dsymutil = crate::action_key::request_requires_darwin_dsymutil(&req);` early (BEFORE `req.input_manifest` is moved at `L4383` and `req.normalized_args` at `L4848`). If `requires_darwin_dsymutil && dsymutil_bin.is_none()`, call `remove_cancel(&active_cancels, &job_id)` and send `JobLinkFallback` before pulling inputs or materializing the sandbox. When `requires_darwin_dsymutil`, pass `dsymutil_bin: dsymutil_bin.clone()` into `SysrootLldConfig`.
   - Populate `target_triple: req.target_triple.clone()` and `llvm_ar_bin: llvm_ar_bin.clone()` in `BitcodeShardExecutionConfig`, and pass `None` for `target_triple` in the peer `CompileBitcodeCgu` handler (`L3669`).

### Tests
- `worker::toolchain::tests::discover_darwin_dsymutil_and_llvm_ar_find_installed_and_fail_closed_on_missing_configured_path`
- `worker::bitcode::tests::compile_bc_to_obj_darwin_embed_bitcode_emits_macho_llvm_bitcode_section` (real `libLLVM.so` compiling ARM64 Darwin `.bc` with `embed_bitcode = true`, verifying `MH_MAGIC_64`, `MH_OBJECT`, and `__LLVM,__bitcode` + `__LLVM,__cmdline` sections).
- `worker::bitcode::tests::repack_rlib_with_objects_for_target_darwin_produces_bsd_archive_with_llvm_ar` (verifying `llvm-ar --format=darwin rcsD`, `list_rlib_members_with_ar`, `extract_rlib_member_with_ar`, and fail-closed on `ar_bin = None`).
- `worker::lld_driver::tests::translate_darwin_strips_lto_flags_including_xlinker_and_plugin_opt_and_collect_bitcode_skips_darwin_flags`.
- `worker::bwrap::tests::build_bwrap_rustc_command_symlinks_dsymutil_and_prepends_bin_path`.

### Done When
- `cargo test --lib -- worker::toolchain::tests worker::bitcode::tests worker::lld_driver::tests worker::bwrap::tests worker::executor::tests` passes on `big-server-vm`.
- **Commit:** `feat(m13d): add worker dsymutil sandbox, Mach-O bitcode embedding, llvm-ar repacking, and darwin lld bitcode swap`

---

## Phase `13d.3`: Coordinator Scheduling (`dsymutil` + `llvm-ar`), Telemetry Storage, & Prewarm Demand Queue

- **Goal:** Route Darwin debug links to `supports_darwin_dsymutil` workers and Darwin `.rlib` bitcode Shard 0 jobs to `supports_darwin_llvm_ar` workers, persist M13d telemetry fields/breakdowns in `builds.db` with idempotent migration, and admit non-`proc-macro` `aarch64-apple-darwin` crates into the coordinator prewarm demand queue.
- **Edit:**
  - `src/coordinator/state.rs`
  - `src/coordinator/builds.rs`
  - `src/coordinator/prewarm.rs`

### Contracts & Schema (`src/coordinator/builds.rs`)
- In `StoredCrateSpan`: add `#[serde(default)]` fields:
  ```rust
  #[serde(default)]
  target_triple: String,
  #[serde(default)]
  link_mode: String,
  #[serde(default)]
  shadow_proc_macro_count: u32,
  #[serde(default)]
  offload_category: String,
  ```
- In `builds` table (`BUILDS_SCHEMA_SQL`): add `offload_category_counts_json TEXT NOT NULL DEFAULT '{}'`, `fallback_reason_counts_json TEXT NOT NULL DEFAULT '{}'` AND run idempotent `migrate_builds_schema(conn)` in `BuildStore::open` and `in_memory_with_rate_limit` inspecting `PRAGMA table_info(builds)` and running `ALTER TABLE builds ADD COLUMN <col> TEXT NOT NULL DEFAULT '{}'` only when absent.
- SQL query column positions:
  - `summary_from_row` (`L166–200`): reads `offload_category_counts_json` at index `15` and `fallback_reason_counts_json` at index `16` (deserializing fail-open via `serde_json::from_str(...).unwrap_or_default()`).
  - `list_builds` (`L541`): append `, offload_category_counts_json, fallback_reason_counts_json` to the `SELECT` list.
  - `get_build` (`L591–612`): select `, offload_category_counts_json, fallback_reason_counts_json, spans_json` so `summary_from_row` reads `0..=16` and `spans_json` is read from `row.get::<_, String>(17)?`.
- Sanitization, deterministic capping, and synthesis in `record_build`:
  - Scrub `target_triple` (`MAX_METADATA_STR_BYTES`), `link_mode` (`MAX_REASON_STR_BYTES`), and `offload_category` (`MAX_REASON_STR_BYTES`) via `scrub_secrets_and_paths(..., &[], ...)` on every stored span.
  - Helper `sanitize_count_map(raw: &HashMap<String, u32>, cap: usize) -> HashMap<String, u32>`: scrub each key with `MAX_REASON_STR_BYTES`, drop empty keys and zero counts, sum colliding sanitized keys with `saturating_add`, sort entries deterministically by `(count DESC, key ASC)`, truncate to `cap = 32`.
  - If `req.offload_category_counts.is_empty()`, synthesize it by tallying non-empty sanitized `offload_category` values across `bounded_in` spans before passing to `sanitize_count_map`.
  - If `req.fallback_reason_counts.is_empty()`, synthesize it by tallying non-empty sanitized `fallback_reason` values across `bounded_in` spans whose `normalize_crate_outcome(span.outcome) == CrateOutcomeProto::CrateOutcomeLocalFallback as i32` before passing to `sanitize_count_map` (matching client-side aggregation).
  - Add `offload_category_counts_json, fallback_reason_counts_json` (`?19, ?20`) to `INSERT INTO builds` (`L394–434`), and map all 4 new `StoredCrateSpan` fields back into `CrateSpanProto` in `get_build` (`L623–633`).

### Steps
1. **`src/coordinator/state.rs`**:
   - Add private fields `supports_darwin_dsymutil: bool` and `supports_darwin_llvm_ar: bool` to `WorkerSessionEntry` (`L527`), populate from `WorkerRegister` in `register_worker_for_principal` (`L1555`), and default to `false` in test helper `make_worker` (`L7023`).
   - Propagate both fields in `cluster_status_filtered` (`L3288`) AND add both `bool`s to `GroupKey` in `cluster_status_for_principal` (`L3446–3536`).
   - Add `require_darwin_dsymutil: bool` and `require_darwin_llvm_ar: bool` to `worker_matches_spec` (`L4653`): reject worker if `(require_darwin_dsymutil && !worker.supports_darwin_dsymutil) || (require_darwin_llvm_ar && !worker.supports_darwin_llvm_ar)`.
   - Update every call site of `worker_matches_spec` and waiter matching in `src/coordinator/state.rs`:
     - `matches_requirements` (`L4803`): compute `require_darwin_dsymutil = crate::action_key::request_requires_darwin_dsymutil(req)` and pass `require_darwin_llvm_ar = false`.
     - `try_assign_job_for_waiter_with_access` `auto_install` candidate loop (`L2007–2070`): reject `!w.supports_darwin_dsymutil` when `request_requires_darwin_dsymutil(req)`.
     - `try_assign_bitcode_shard0_with_access` (`L2753`): pass `require_darwin_dsymutil = request_requires_darwin_dsymutil(req)` and `require_darwin_llvm_ar = crate::worker::toolchain::is_darwin_target(&req.target_triple) && req.link_mode == crate::proto::LinkMode::None as i32`.
     - `RustWaiterSpec` (`L764`), `insert_queue_waiter_locked` (`L1353`), and `waiter_matches_worker` (`L4864`): add `require_darwin_dsymutil: bool`, populate from `request_requires_darwin_dsymutil(req)`, and pass `require_darwin_llvm_ar = false` in `waiter_matches_worker`.
2. **`src/coordinator/builds.rs`**: Implement `migrate_builds_schema`, update `BUILDS_SCHEMA_SQL`, `StoredCrateSpan`, `summary_from_row`, `record_build`, `list_builds`, and `get_build` per contract above.
3. **`src/coordinator/prewarm.rs`**:
   - In `extract_prewarm_spec_from_request` (`L206–211`), allow `"aarch64-apple-darwin"` alongside `"x86_64-unknown-linux-gnu" | "aarch64-unknown-linux-gnu"`.
   - At `L395–401`: reject `crate_types.iter().any(|ct| *ct == "proc-macro")` when `crate::worker::toolchain::is_darwin_target(&req.target_triple)` (Linux `AuthRole::Prewarmer` cannot warm host-mode Darwin proc-macros per Decision 6).

### Tests
- `coordinator::state::tests::worker_matching_enforces_darwin_dsymutil_and_llvm_ar_and_preserves_in_anonymized_status`
- `coordinator::builds::tests::builds_store_persists_m13d_span_fields_and_category_counts_and_migrates_legacy_db` (including deterministic >32-key truncation and `ALTER TABLE` migration of a pre-M13d SQLite DB).
- `coordinator::prewarm::tests::extract_prewarm_spec_accepts_aarch64_apple_darwin_rlib_and_rejects_darwin_proc_macro`

### Done When
- `cargo test --lib -- coordinator::state::tests coordinator::builds::tests coordinator::prewarm::tests` passes on `big-server-vm`.
- **Commit:** `feat(m13d): schedule darwin dsymutil/llvm-ar capabilities, persist telemetry breakdowns, and allow darwin prewarm demand`

---

## Phase `13d.4`: Client Debug `.dSYM` Remote Linking, Mach-O Bitcode Enablement, `codesign` Fix, & Mac Telemetry

- **Goal:** Enable macOS debug remote linking with `-C split-debuginfo=packed` when a `dsymutil`-capable worker is online (both daemon and direct mode, including reactive retries), enable Darwin bitcode CGU sharding, fix `codesign` to check `MH_EXECUTE`, and emit full Mac offload/fallback telemetry from both `wrap.rs` and `cc_wrap.rs`.
- **Edit:**
  - `src/client/daemon.rs`
  - `src/client/trace.rs`
  - `src/client/shadow.rs`
  - `src/client/wrap.rs`
  - `src/client/cc_wrap.rs`

### Contracts

#### `ClusterCapabilities` & `ResolveShadowHost` (`src/client/daemon.rs`, `src/client/shadow.rs`)
- Add `pub has_darwin_dsymutil_worker: bool` to `ClusterCapabilities` (`from_status`: `w.supports_tree_bundles && w.supports_darwin_dsymutil && w.toolchains.iter().any(|tc| tc.supports_darwin_lld_linking)`), and `#[serde(default)] has_darwin_dsymutil_worker: bool` to `DaemonResponse::TreeBundleWorker`. Update existing `ClusterCapabilities` test literals (`daemon.rs`: 7 sites `L15021–20003`; `wrap.rs`: 11 sites `L11454–11741`).
- Add `require_darwin_dsymutil: bool` to `select_shadow_worker_host_for_link` (`src/client/shadow.rs`: filter `(!require_darwin_dsymutil || w.supports_darwin_dsymutil)`), `DaemonRequest::ResolveShadowHost` (`#[serde(default)] require_darwin_dsymutil: bool`), and `DaemonClient::resolve_shadow_host_for_link` (add `#[allow(clippy::too_many_arguments)]` since it now takes 8 args including `&self`). Keep `select_shadow_worker_host` and `resolve_shadow_host` passing `false, false`. Update existing test calls (`shadow.rs:1424, 1438, 1454`; `daemon.rs:26293, 26311`).

#### Darwin Debug Split-Debuginfo Eligibility & Normalization (`src/client/wrap.rs`)
```rust
fn is_remote_link_target_eligible(
    host_triple: &str,
    target_triple: &str,
    client_glibc: Option<GlibcVersion>,
    is_proc_macro_crate: bool,
    debuginfo_enabled: bool,
    split_debuginfo: Option<&str>,
    has_darwin_dsymutil_worker: bool,
) -> Result<(), &'static str>
```
Exact rules:
- Fetch `daemon_caps` once before `is_remote_link_target_eligible` (`L1924`) and reuse at `L2232`.
- Pass `has_darwin_dsymutil_worker = daemon_caps.map_or(daemon.is_none(), |c| c.has_darwin_dsymutil_worker)` at `L1925`:
  - In daemon mode, uses the cached cluster capability immediately.
  - In direct mode (`daemon.is_none()`), defers to `try_remote_execute` (`L7532`), which receives `debuginfo_enabled: bool` and checks right after `GetClusterStatus`:
    `if is_remote_link && is_darwin_target(&req.target_triple) && debuginfo_enabled && !caps.has_darwin_dsymutil_worker` → return `Ok(RemoteExecuteOutcome::Fallback { disable_shardable_fallback: false, reason: Some("darwin_debuginfo_local_link".to_string()) })`.
- Inside `is_remote_link_target_eligible` for Darwin:
  - Must have `target_triple == "aarch64-apple-darwin" && host_triple == "aarch64-apple-darwin"` and `!is_proc_macro_crate`, else `Err("ineligible_remote_link_target")`.
  - If `debuginfo_enabled && (split_debuginfo == Some("off") || !has_darwin_dsymutil_worker)`, return `Err("darwin_debuginfo_local_link")`.
  - Otherwise `Ok(())`.
- **Safe normalization without shifting `ext.arg_idx` or `input_rs_arg_idx`:**
  - Add `force_darwin_packed_split_debuginfo: bool` (`is_remote_link && is_darwin_target(&target_triple) && classified.debuginfo_enabled`) to `finalize_remote_normalized_args` (`L6009`) and `DirectManifestEnvCtx` (`L7389`).
  - Inside `finalize_remote_normalized_args`, AFTER `normalized_args[input_rs_arg_idx] = ...` (covering all 5 call sites: `L2707`, `L3328`, `L3396`, `L3669`, `L7449`!), call `ensure_darwin_packed_split_debuginfo(&mut normalized_args)`, which strips any `-C split-debuginfo=<v>` / `-C split_debuginfo=<v>` / `--codegen split-debuginfo=<v>` / `--codegen=split-debuginfo=<v>` / `-Csplit-debuginfo=<v>` (and `_` variants) before `"--"` and inserts `"-C"`, `"split-debuginfo=packed"` immediately before `"--"` (or at the end if no `"--"`).

#### `codesign` `MH_EXECUTE` Guard (`src/client/wrap.rs`)
In `codesign_macho_file_with_runner`:
- Read the first **16 bytes** of `path`.
- Verify `header[0..4] == [0xcf, 0xfa, 0xed, 0xfe]` (`MH_MAGIC_64`) **AND** `u32::from_le_bytes(header[12..16]) == 2` (`MH_EXECUTE`).
- Return `Ok(false)` for `MH_DSYM` (`10`), `MH_OBJECT` (`1`), `MH_DYLIB` (`6`), or files `< 16` bytes.
- Update the doc comment on `maybe_codesign_staged_macho` (`L8444–8446`) and existing test (`L14543`) to construct a 16+ byte `MH_EXECUTE` header and verify `MH_DSYM` is skipped.

#### Offload Category & Telemetry Contract (`src/client/{trace.rs, daemon.rs, wrap.rs, cc_wrap.rs}`)
Canonical `offload_category` values:
- `""` — `CrateOutcomeCompileError` (both Rust and C).
- `"local_fallback"` — `CrateOutcomeLocalFallback` (both Rust and C).
- `"remote_c_obj"` — `CRATE_KIND_C_OBJECT` with `CrateOutcomeRemoteHit` or `CrateOutcomeRemoteMiss`.
- `"remote_macho_link_dsym"` — remote hit/miss/sharded on Darwin `ClientVirtualSysroot` with `debuginfo_enabled == true`.
- `"remote_macho_link"` — remote hit/miss/sharded on Darwin `ClientVirtualSysroot` with `debuginfo_enabled == false`.
- `"shadow_proc_macro"` — remote hit/miss/sharded (non-Darwin-Mach-O-link) with `shadow_proc_macro_count > 0`.
- `"pure_rust"` — all other remote hit/miss/sharded Rust compiles.

In `TraceSession` (`src/client/trace.rs`):
- Add `shadow_proc_macro_count: u32` and `debuginfo_enabled: bool`, with `set_shadow_proc_macro_count(&mut self, count: u32)`, `shadow_proc_macro_count(&self) -> u32`, `set_debuginfo_enabled(&mut self, enabled: bool)`, `debuginfo_enabled(&self) -> bool`, `target_triple(&self) -> Option<&str>`, and `link_mode(&self) -> Option<&str>`.

In `CrateSpanWire` (`src/client/daemon.rs:543`, updating literal at `L25259`):
- Add `#[serde(default)]` `target_triple: String`, `link_mode: String`, `shadow_proc_macro_count: u32`, `offload_category: String`.
- In `build_report_request_from_spans` (`L1936`): aggregate `offload_category_counts` (for all spans with non-empty `offload_category`) and `fallback_reason_counts` (for all spans with `outcome == CrateOutcomeLocalFallback as i32` and non-empty `fallback_reason`, scrubbed to `MAX_REASON_STR_BYTES`) across **ALL** `spans` BEFORE calling `retain_bounded_spans(&spans)`. Populate all 4 new fields on each retained `CrateSpanProto`.

In `src/client/cc_wrap.rs`:
- Record `start_unix_ms` and `start_instant` at entry to `run_cc_wrapper` (after passthrough classification).
- Helper `maybe_record_c_telemetry_span`: fires `dc.record_crate_span` (100ms timeout, best-effort, never failing build) ONLY when `config.client.upload_build_telemetry && !config.client.disable` AND `SHARDC_BUILD_ID` is non-empty in `env`. Sets `kind = CrateKindProto::CrateKindCObject as i32`, `source` to `BuildSourceGithubActions` when `env.get("GITHUB_ACTIONS") == Some("true")` else `BuildSourceLaptop` (mirroring `wrap.rs:1379–1385`), `link_mode = String::new()`, `shadow_proc_macro_count = 0`, and `stderr_snippet` on `code != 0` using scrubbed `crate::telemetry::extract_diagnostic_stderr(&out.stderr)` (mirroring `wrap.rs:342–347`) or `String::new()` on `code == 0`. Invoke BEFORE `if code == 0 { ... put_c_object_with_mode ... }` so `out.stderr` is not moved before reading.
- `crate_name`: `env.get("CARGO_PKG_NAME").filter(|s| !s.is_empty())` else `inv.input_path.file_stem()` else `"c_object"`.
- `target_triple`: `remote_target` if remote path ran, else `inv.explicit_target.as_deref().unwrap_or(&identity.target_triple)`.
- Per-branch exact outcome / `offload_category` / `fallback_reason`:
  1. Local C cache hit (`L1431`): `CrateOutcomeRemoteHit`, `"remote_c_obj"`, `""`.
  2. Remote `ExecuteC` completed (`L1484`, reading `cache_hit: bool` from `ExecuteCRemoteOutcome::Completed { hit, cache_hit }`): if `cache_hit` → `CrateOutcomeRemoteHit` else `CrateOutcomeRemoteMiss`, `"remote_c_obj"`, `""`.
  3. Local compile after remote skip/decline/error (`L1510`): capture `let mut c_fallback_reason: Option<String> = None;` across the remote branch:
     - `!allow_remote_c` → `"remote_c_disabled"`
     - `build_remote_c_request == None` → `"remote_c_ineligible"`
     - `!has_clang_worker` → `"no_clang_worker"`
     - `ExecuteCRemoteOutcome::Fallback(reason)` → `format!("remote_c_fallback:{reason}")`
     - `Err(_)` → `"remote_c_rpc_error"`
     - `move_staged_object_to_dest` error → `"remote_c_stage_error"`
     If `code == 0` → `CrateOutcomeLocalFallback`, `"local_fallback"`, scrubbed `c_fallback_reason`; if `code != 0` → `CrateOutcomeCompileError`, `""`, `""`.

### Steps
1. **`src/client/trace.rs`**: Add `shadow_proc_macro_count`, `debuginfo_enabled`, and getters/setters (`target_triple`, `link_mode`, `shadow_proc_macro_count`, `debuginfo_enabled`).
2. **`src/client/shadow.rs`**: Add `require_darwin_dsymutil: bool` to `select_shadow_worker_host_for_link` and update tests.
3. **`src/client/daemon.rs`**: Add `has_darwin_dsymutil_worker` to `ClusterCapabilities` / `DaemonResponse::TreeBundleWorker`; add `require_darwin_dsymutil` to `ResolveShadowHost` / `resolve_shadow_host_for_link`; add 4 fields to `CrateSpanWire` and aggregate `offload_category_counts` + `fallback_reason_counts` before `retain_bounded_spans`.
4. **`src/client/wrap.rs`**:
   - Set `t.set_debuginfo_enabled(classified.debuginfo_enabled)` when `classified` is ready.
   - Fetch `daemon_caps` once before `is_remote_link_target_eligible`, update eligibility & direct-mode `try_remote_execute` guard, pass `force_darwin_packed_split_debuginfo` into `finalize_remote_normalized_args` and `DirectManifestEnvCtx`.
   - Pass `require_darwin_dsymutil = is_remote_link && is_darwin_target(&target_triple) && classified.debuginfo_enabled` to `resolve_shadow_host_for_link`.
   - Capture `let mut shadow_fallback_reason: Option<String> = None;` before `L2094`: on `Ok(entries)` record `t.set_shadow_proc_macro_count(entries.len() as u32)`; on `Err(reason)` at `L2138`/`L2146` set `shadow_fallback_reason = Some(format!("shadow_proc_macro:{reason}"))`, and pass `shadow_fallback_reason.as_deref().unwrap_or("no_matching_host_worker")` at `L2200–2219` so the specific shadow failure reason is NOT clobbered!
   - Update `allow_cgu_sharding` at `L2509–2513` to `&& (!crate::worker::toolchain::is_darwin_target(&target_triple) || !classified.debuginfo_enabled)` and at `L7711–7716` to `&& (!crate::worker::toolchain::is_darwin_target(&req.target_triple) || !debuginfo_enabled)` (preserving Linux `ClientVirtualSysroot` bitcode sharding when `debuginfo_enabled == true` while enabling Darwin `debuginfo=0` bitcode sharding).
   - Update existing unit-test call sites in `src/client/wrap.rs`: 4 `finalize_remote_normalized_args` calls (`L13679, L13720, L13758, L13786`) and 10 `is_remote_link_target_eligible` calls (`L14356–14403`).
   - Fix `codesign_macho_file_with_runner` 16-byte `MH_EXECUTE` check and populate new `CrateSpanWire` fields in `build_crate_span_wire`.
5. **`src/client/cc_wrap.rs`**: Wire `maybe_record_c_telemetry_span` across local C cache hit, remote `ExecuteC` hit/miss, and local compile fallback/error branches.

### Tests
- `client::shadow::tests::select_shadow_worker_host_for_link_filters_on_darwin_dsymutil_capability`
- `client::wrap::tests::wrap_darwin_debug_link_eligibility_and_packed_split_debuginfo_rewrite` (including verifying `finalize_remote_normalized_args` keeps `input_rs_arg_idx` intact and inserts `-C split-debuginfo=packed` before `--`).
- `client::wrap::tests::codesign_macho_file_with_runner_signs_only_mh_execute_and_skips_mh_dsym`
- `client::daemon::tests::build_report_request_aggregates_offload_and_fallback_counts_before_span_capping`
- `client::cc_wrap::tests::cc_wrap_records_c_object_telemetry_span_when_build_id_present`

### Done When
- `cargo test --lib -- client::shadow::tests client::daemon::tests client::wrap::tests client::cc_wrap::tests client::trace::tests` passes on `big-server-vm`.
- **Commit:** `feat(m13d): enable darwin dSYM debug linking, bitcode sharding, MH_EXECUTE codesign guard, and mac telemetry`

---

## Phase `13d.5`: `shardc doctor` macOS Readiness Checks & Linux `Prewarmer` `--target aarch64-apple-darwin`

- **Goal:** Add macOS local-tool & cluster readiness checks to `shardc doctor` and enable Linux `AuthRole::Prewarmer` to seed and warm `--target aarch64-apple-darwin` crates into `PUBLIC_NAMESPACE`.
- **Edit:**
  - `src/client/onboard.rs`
  - `src/cli.rs`
  - `src/main.rs`
  - `src/prewarm.rs`

### Contracts

#### `shardc doctor` macOS Checks (`src/client/onboard.rs`)
Export all 3 pure evaluators as **`pub fn`** (accessible from both unit tests and `tests/m13d_macos_polish_and_dsym_e2e.rs`, with zero `dead_code` warnings on Linux under `clippy --all-targets -- -D warnings`):
```rust
pub fn evaluate_macos_cluster_readiness(
    status: &ClusterStatus,
    local_commit_hash: Option<&str>,
) -> DoctorCheck;

pub fn evaluate_macos_sdk_status(
    sdk_path_result: Result<String, String>,
    sdk_version_result: Result<String, String>,
) -> DoctorCheck;

pub fn evaluate_macos_tools_status(
    tapi_ok: bool,
    codesign_ok: bool,
    clang_path: Option<&str>,
) -> DoctorCheck;
```
Exact semantics:
1. **`macos_sdk`**: Runner executes `xcrun --sdk macosx --show-sdk-path` and `xcrun --sdk macosx --show-sdk-version` (5s timeout), verifying returned SDK path is non-empty AND `Path::new(&path).is_dir()` before passing `Ok(path)` to `evaluate_macos_sdk_status`. Evaluator returns `Fail` if `sdk_path_result` is `Err(_)` or `Ok(p)` with `p.trim().is_empty()`; `Warn` if SDK path is valid but `sdk_version_result` is `Err(_)` or unparseable (unable to verify macOS 13+ SDK floor) or major version < 13; `Pass` if SDK path present and major version >= 13.
2. **`macos_tools`**: Verifies `xcrun tapi --version` (or `tapi --version`), `/usr/bin/codesign` (or `codesign` on PATH), and `xcrun --find clang`. `Pass` if all 3 present; `Warn` listing missing tools.
3. **`macos_cluster_readiness`**: Inspects hoisted `fetched_cluster_status` (NO second RPC!). Define shared `tc_matches_darwin(tc: &ToolchainInfo, local_commit_hash: Option<&str>) -> bool`: `tc.target_triples.iter().any(|t| t == "aarch64-apple-darwin") && local_commit_hash.filter(|h| !h.is_empty() && *h != "unknown").is_none_or(|h| tc.commit_hash == h)`. Count **per-worker** (`w.toolchains.iter().any(...)`, never double-counting multi-toolchain workers):
   - `darwin_stdlib`: `w.toolchains.iter().any(|tc| tc_matches_darwin(tc, local_commit_hash))`
   - `darwin_lld`: `w.supports_tree_bundles && w.toolchains.iter().any(|tc| tc_matches_darwin(tc, local_commit_hash) && tc.supports_darwin_lld_linking)`
   - `darwin_dsymutil`: `w.supports_tree_bundles && w.supports_darwin_dsymutil && w.toolchains.iter().any(|tc| tc_matches_darwin(tc, local_commit_hash) && tc.supports_darwin_lld_linking)`
   - `darwin_clang`: `w.clang.as_ref().is_some_and(|c| c.supported_targets.iter().any(|t| t == "aarch64-apple-darwin"))`
   Returns `Pass` when all 4 counts > 0; `Warn` with breakdown `stdlib=X, lld=Y, dsymutil=Z, clang=W` when partial or zero; `Skip` if `fetched_cluster_status` is `None`.
- Gate `macos_sdk` and `macos_tools` using runtime `if cfg!(target_os = "macos")` (NOT `#[cfg(target_os = "macos")]` so the probe helpers stay live on Linux with zero `dead_code` clippy warnings), and run `macos_cluster_readiness` when `cfg!(target_os = "macos") || local_tc.as_ref().is_some_and(|t| t.info.host_triple == "aarch64-apple-darwin")`.

#### Prewarmer `--target` CLI & Cross-Target `ReleaseAbort` (`src/cli.rs`, `src/main.rs`, `src/prewarm.rs`)
- In `PrewarmCommand::Seed` (`src/cli.rs:243–260`): add `#[arg(long)] target: Option<String>` (and update exhaustive destructuring at `src/cli.rs:1904`).
- In `src/main.rs:477`: thread `target.as_deref()` into `crate::prewarm::run_seed`.
- In `src/prewarm.rs`:
  - Update `validate_target_triple` (`L202–211`) to accept `"x86_64-unknown-linux-gnu" | "aarch64-unknown-linux-gnu" | "aarch64-apple-darwin"`.
  - Add `target: Option<&str>` to `run_seed`: trim empty to `None`, validate via `validate_target_triple` BEFORE the `dry_run` early return (`L1241`), and forward to BOTH `run_shardc_cargo_build` calls (`L1272` batch loop and `L1295` per-crate fallback loop).
  - Add pure helper `pub(crate) fn should_use_lib_only_for_prewarm(profile: PrewarmProfile, target_triple: Option<&str>) -> bool`: returns `profile == PrewarmProfile::ReleaseAbort && target_triple.is_some_and(crate::worker::toolchain::is_darwin_target)`.
  - In `run_shardc_cargo_build` (`L1108–1116`): when `should_use_lib_only_for_prewarm(profile, target_triple)` is `true`, append `cmd.arg("--lib")`.
  - *Empirically verified on `cargo +1.99.1` (`big-server-vm` Probe 8):* Under `[profile.release] lto = "fat"`, `cargo build --release --target aarch64-apple-darwin --lib` emits the exact same dependency `rustc` flags (`-C opt-level=3 -C panic=abort -C linker-plugin-lto -C codegen-units=1`, NO `-C embed-bitcode=no` and NO `-C linker=...` pollution) as a `--bin` build while skipping final Mach-O linking on Linux!

### Steps
1. **`src/client/onboard.rs`**: Hoist `let mut fetched_cluster_status: Option<ClusterStatus> = None;` before check 5 (`cluster_workers`), store `Some(status)` on success, implement the 3 `pub fn` evaluators + macOS probe runners, and append the macOS checks in `run_doctor`.
2. **`src/cli.rs`**: Add `#[arg(long)] target: Option<String>` to `PrewarmCommand::Seed` and update `src/cli.rs:1904`.
3. **`src/main.rs`**: Pass `target.as_deref()` into `crate::prewarm::run_seed`.
4. **`src/prewarm.rs`**: Update `validate_target_triple`, thread `target: Option<&str>` through `run_seed` (both build loops + upfront validation), and wire `should_use_lib_only_for_prewarm` into `run_shardc_cargo_build`.

### Tests
- `client::onboard::tests::doctor_macos_sdk_tools_and_cluster_readiness_checks` (full pass, SDK < 13 warn, missing `tapi`/`codesign` warn, mismatched commit excluded from `lld`/`dsymutil`, multi-toolchain worker counted once, partial readiness `dsymutil=0` warn).
- `prewarm::tests::validate_target_triple_accepts_aarch64_apple_darwin_and_rejects_unknown`
- `prewarm::tests::should_pass_lib_flag_for_darwin_release_abort_cross_prewarm`
- `cli::tests::cli_prewarm_seed_parses_target_flag`

### Done When
- `cargo test --lib -- client::onboard::tests prewarm::tests cli::tests` passes on `big-server-vm`.
- **Commit:** `feat(m13d): add shardc doctor macOS readiness checks and prewarm --target aarch64-apple-darwin`

---

## Phase `13d.6`: Real `dsymutil` + `llvm-ar` + Mach-O Bitcode Sharding + `doctor` + Telemetry + `Prewarmer` E2E Suite

- **Goal:** Prove every M13d deliverable end-to-end against real `rustc +1.99.1`, `rust-lld -flavor darwin`, `dsymutil-21`, `llvm-ar-21`, `libLLVM.so`, `bwrap`, SQLite `builds.db`, and live Coordinator + Worker on `big-server-vm`.
- **Edit:**
  - `tests/m13d_macos_polish_and_dsym_e2e.rs` (new file)

### Tests (5 E2E tests in `tests/m13d_macos_polish_and_dsym_e2e.rs`)
1. **`m13d_real_darwin_dsym_debug_remote_link_and_fallback_e2e`:**
   - Synthesizes a minimal Darwin ARM64 `.tbd` v4 Virtual Sysroot (reusing the `libSystem.B.tbd` stub pattern from `tests/m13b2_darwin_macho_linking_e2e.rs`).
   - Boots Coordinator + real Worker (`bwrap` when available, real `dsymutil-21`, `aarch64-apple-darwin` target).
   - Verifies Worker advertises `supports_darwin_dsymutil == true` and `supports_darwin_llvm_ar == true` in `GetClusterStatus`.
   - Submits a real `ExecuteRequest` (`ClientVirtualSysroot`, `aarch64-apple-darwin`, `-C debuginfo=2 -C split-debuginfo=packed`) compiling a Rust binary.
   - Asserts: exit 0, valid ARM64 Mach-O executable (`MH_EXECUTE`, `filetype == 2`), `.dSYM/Contents/Info.plist` and `.dSYM/Contents/Resources/DWARF/<bin>` (`MH_DSYM`, `filetype == 10`) emitted, and `!result.embeds_canonical_src_path && !result.embeds_canonical_out_path`.
   - Boots a second cluster with `worker.dsymutil_path = Some(PathBuf::from("/nonexistent/dsymutil"))` (`supports_darwin_dsymutil == false`) and verifies the scheduler does NOT dispatch the `split-debuginfo=packed` debug request to it.
2. **`m13d_real_darwin_macho_bitcode_cgu_sharding_and_llvm_ar_e2e`:**
   - Boots Coordinator (`coordinator.enable_bitcode_sharding = true`, `coordinator.cgu_shard_min_duration_ms = 0`) + 2 Workers (`worker.enable_cgu_sharding = true`, real `llvm-ar-21` + `libLLVM.so` + `aarch64-apple-darwin`).
   - Submits a multi-CGU `aarch64-apple-darwin` `--crate-type rlib -C opt-level=2 -C codegen-units=4` `ExecuteRequest` (`allow_cgu_sharding = true`, `LinkMode::None`).
   - Inspects the emitted `.rlib`: asserts standard `!<arch>\n` magic and BSD/Darwin symbol table (`__.SYMDEF`) on the raw `.rlib` header bytes, then uses `list_rlib_members_with_ar` and `extract_rlib_member_with_ar` (with the discovered `llvm-ar` binary) to assert zero `.rcgu.o` members start with `LLVM_BITCODE_MAGIC` and each `.rcgu.o` is a valid ARM64 Mach-O `MH_OBJECT` containing a `__LLVM,__bitcode` section.
3. **`m13d_doctor_macos_readiness_against_live_cluster_e2e`:**
   - Boots Coordinator + Worker with full Darwin capabilities (stdlib + `rust-lld` + `dsymutil-21` + `clang`).
   - Fetches live `GetClusterStatus`, calls `shardc::client::onboard::evaluate_macos_cluster_readiness(&status, Some(&commit_hash))`, asserts `CheckStatus::Pass` with all 4 capabilities > 0, and verifies `CheckStatus::Warn` against a worker configured with `dsymutil_path = Some("/nonexistent/dsymutil")`.
4. **`m13d_mac_offload_telemetry_report_and_get_build_e2e`:**
   - Boots Coordinator with file-backed `builds.db`.
   - Reports a build via `BuildTelemetryService::ReportBuild` containing spans of `CRATE_KIND_LIB` (`pure_rust` and `shadow_proc_macro` with `shadow_proc_macro_count = 2`), `CRATE_KIND_BIN` (`remote_macho_link_dsym`), `CRATE_KIND_C_OBJECT` (`remote_c_obj`), and `CRATE_OUTCOME_LOCAL_FALLBACK` (`local_fallback`, `fallback_reason = "darwin_debuginfo_local_link"`), plus `offload_category_counts` and `fallback_reason_counts`.
   - Verifies `ListBuilds` and `GetBuild` round-trip every new field accurately.
5. **`m13d_prewarmer_darwin_target_demand_queue_e2e`:**
   - Boots Coordinator with `prewarm_queue_enabled = true` and `prewarm_min_compile_ms = 0`.
   - Submits an `ExecuteRequest` with `target_triple = "aarch64-apple-darwin"` and a `crates_io_hints` entry (or verifies `extract_prewarm_spec_from_request` + `PrewarmService::LeasePrewarmSpecs`), confirming the `aarch64-apple-darwin` `.rlib` spec is queued and leasable by `AuthRole::Prewarmer`, while a Darwin `proc-macro` request is rejected.

### Done When
- On `big-server-vm` under `flock /tmp/mr-big-build.lock`:
  - `cargo test --test m13d_macos_polish_and_dsym_e2e -- --nocapture` — 5/5 passed.
  - `cargo test --test m13b2_darwin_macho_linking_e2e --test m13c_remote_clang_e2e --test m13a_dual_host_proc_macro_e2e --test m7e1_bitcode_sharding_e2e --test m10b_build_telemetry_e2e` — all passed.
  - `cargo test --lib -- --skip codegen_plugin_builds_embedded_source_on_local_nightly_if_present` — all passed.
  - `cargo clippy --all-targets -- -D warnings` — 0 warnings.
  - `bash scripts/test_packaging.sh` — 5/5 passed.
- **Commit:** `test(m13d): add real dsymutil, Mach-O bitcode sharding, doctor, telemetry, and prewarmer E2E tests`
