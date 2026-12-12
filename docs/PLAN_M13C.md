# Plan M13c — Remote C / C++ / Objective-C Cross-Compilation (`clang`)

## Summary

Milestone M13c extends `shardc-cc` / `shardc-cxx` from local-only C/C++ caching to full remote execution on Linux `bwrap`-sandboxed workers running upstream LLVM 19+ `clang` (`clang --target=aarch64-apple-darwin` for Apple Silicon Macs and native Linux targets for Linux clients). The Mac client resolves Apple `/usr/bin/cc` shims via `xcrun --find`, runs fast local `clang -E` preprocessing (handling Apple SDK headers, Homebrew headers, and APFS case-insensitivity locally without uploading SDK headers), normalizes `# <line>` paths, and dispatches the preprocessed translation unit (`.i`/`.ii`/`.mi`/`.mii`) via a new unary `ExecutionService::ExecuteC` RPC. The Coordinator computes a separate tenant-private cache key (`shardc-cc-remote-v1` hashing the executing worker's `clang` identity — never colliding with local `shardc-cc-key-v1`), schedules execution onto an online clang-capable Linux worker inside `bwrap` + cgroup v2, validates the resulting Mach-O/ELF `.o` object and runs `path_leak` scanning, and transparently falls back to local Apple `clang` on any dialect or remote error.

## Prerequisites

- Baseline commit: `main` (`99044b3` — M13a, M13b-1, and M13b-2 merged, providing Mach-O 64-bit `path_leak` scanning including `__TEXT,__literals`, `crate::worker::toolchain::is_darwin_target`, and Darwin virtual-sysroot Mach-O linking).
- Approved Design Doc: `docs/DESIGN_M13_MACOS_SILICON.md` (specifically §3.3, §3.4, §4 **D13-5** & **D13-7**, §5 #2, §6 **M13c**).
- Proto fields are strictly additive and disjoint from M13b-1/M13b-2: M13c uses `WorkerRegister = 17`, `WorkerSummary = 15`, `CoordinatorToWorker = 10`, `WorkerToCoordinator = 14`, and `ExecutionService::ExecuteC`.
- All Rust compilation, tests, and `clippy` checks run remotely on `sebastien@big-server-vm` (which has `/usr/bin/clang` 21.1.8 and `/usr/bin/clang++` 21.1.8 installed for real `aarch64-apple-darwin` and Linux E2E tests!).

## Read First

- `docs/DESIGN_M13_MACOS_SILICON.md` (§3.3, §3.4, §4 D13-5 & D13-7, §5 #2, §6 M13c)
- `proto/shardc.proto` (`WorkerSummary` L180–195, `CObjectResult` & `ExecutionService` L360–397, `WorkerRegister` L401–420, `WorkerToCoordinator` L577–593, `CoordinatorToWorker` L642–654)
- `src/action_key.rs` (BLAKE3 length-prefixed encoding helpers L1–250)
- `src/action_cache.rs` (`c_action_cache` schema L142–154, `get_c_object_in`/`put_c_object_in` L536–575)
- `src/coordinator/state.rs` (`JobEvent` L416–430, `WorkerSessionEntry` L502–528, `InFlightJob` & `QueuedWaiter` L726–760, `cluster_status_for_principal` `GroupKey` L3212–3495)
- `src/coordinator/service.rs` (`try_lookup_c_object_in` L708–794, `GetCObjectResult`/`PutCObjectResult` L2729–2960, `run_execute_task` L5213–6243, `worker_session` L6245–6410)
- `src/worker/bwrap.rs` (`run_bwrap_bitcode_compile_with_cgroup` L345–619, `append_base_system_ro_mounts`)
- `src/worker/runner.rs` (startup registration L1781–2286, inbound loop L2347–2759, `run_bitcode_cgu_task` L3450–3650, `ensure_blob_in_cas_singleflight` L4918)
- `src/path_leak.rs` (`PathLeakNeedles`, `scan_file_for_canonical_path_leaks` L38–121)
- `src/client/cc_wrap.rs` (entire file — flags L17–113, `classify_cc_args` L208–435, `probe_compiler_identity` L437–583, `build_preprocess_args` L717–763, `compute_cc_cache_key` L905–949, `run_cc_wrapper` L1038–1172)
- `src/client/daemon.rs` (`DaemonRequest::GetCObject`/`PutCObject` L488–503, `DaemonResponse::CObjectHit` L723–734, `ClusterCapabilities` L1021–1095, `handle_get_c_object`/`handle_put_c_object` L5162–5558, `DaemonClient` C methods L10488–10597)
- `src/config.rs` (`ClientConfig` L48–132, `WorkerConfig` L272–341)
- `deploy/Dockerfile.worker` (L1–62), `scripts/test_packaging.sh` (Check 5 L485–568), `docs/DEPLOY_CLOUD.md` (L34–44)

## What It Is, and What It Is Not

**What works when M13c is done:**
- Linux worker image (`deploy/Dockerfile.worker`) installs upstream LLVM 19+ `clang` on `debian:bookworm-slim` (preserving glibc 2.36 for `WorkerNativeLibc`), probes `clang` at startup (verifying `major >= 19` and target/language support), and advertises `ClangToolchainInfo` in `WorkerRegister` and `WorkerSummary` (preserved across tenant `GetClusterStatus` anonymization).
- New unary `ExecutionService::ExecuteC` RPC + worker stream messages `AssignCJob` / `CJobCompleted`:
  - Strict server-side & worker-side `validate_execute_c_request` allowlist (forbidding `-fplugin*`, `--config`, `-Xclang`, `-mllvm`, `-load`, `@rsp`, path/include/output/depfile flags, and unsupported languages/targets).
  - Dedicated Coordinator-computed cache key **`shardc-cc-remote-v1`** (hashing executing worker `clang` identity, target triple, deployment target, language, normalized compile flags, and `preprocessed_digest` — strictly separate from local `shardc-cc-key-v1`), stored and looked up **strictly in tenant-private `c_action_cache(caller_ns, key)`** (never `PUBLIC_NAMESPACE`).
  - Worker executes `clang -x <cpp-output-lang> --target=<target> [-mmacosx-version-min=<ver>] -c` inside `bwrap` (`--unshare-all --cap-drop ALL --clearenv`) + cgroup v2 (`wrap_bwrap_command(1, ...)`), verifies output Mach-O 64-bit arm64 `MH_OBJECT` / ELF `ET_REL` magic, and runs `path_leak` scanning (`/__shardc__`).
- Client `shardc-cc` / `shardc-cxx`:
  - Resolves macOS `/usr/bin/cc` / `/usr/bin/c++` shims via `xcrun --find clang` / `clang++` before keying `cc_probe_cache.json`.
  - Accepts `-isysroot`, `.m`/`.mm` (`-x objective-c`/`-x objective-c++`), single `-arch arm64`, `--target <val>`, and `-mmacosx-version-min` / `-mtargetos=macos*` / `MACOSX_DEPLOYMENT_TARGET`; passes universal multi-`-arch` builds, `.s`/`.S`, PCH, Clang modules, `@rsp`, and `__DATE__`/`__TIME__`/`__TIMESTAMP__` through locally.
  - On local `shardc-cc-key-v1` miss, dispatches eligible TUs to `ExecuteC` via the daemon; on any remote compile error, dialect divergence, or fallback reason, silently falls back to local Apple/host compiler (logged at `tracing::debug!`).
- Works for both Apple Silicon macOS (`aarch64-apple-darwin`) and Linux (`x86_64-unknown-linux-gnu` / `aarch64-unknown-linux-gnu`) clients!

**What is out of scope:**
- `.s`/`.S` assembly files, `cmake`/`autotools` bypassing `CC`/`CXX`, `swiftc`, Metal shaders, PCH (`-include-pch`), Clang modules (`-fmodules*`), universal multi-`-arch` builds (all fail open locally).
- `llvm-ar` (added only in M13d for Mach-O bitcode `.rlib` repacking; `cc-rs` already archives `.o` files locally with `ar`).
- Build telemetry `/dashboard` C-compile span breakdown (M13d).

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| **D13-5** | Local `clang -E` preprocess → remote Linux `clang --target=<target> -c`, keyed by dedicated server-computed `shardc-cc-remote-v1` (hashing worker `clang` identity; strictly separate from local `shardc-cc-key-v1`). |
| **D13-7** | Strict M9a-2 multi-tenant isolation: remote `ExecuteC` cache entries & CAS blobs remain strictly tenant-private (`caller_ns`); never written to or read from `PUBLIC_NAMESPACE`. |
| **User Q2** | Silent automatic fallback to local compiler (logged in verbose/debug output) when remote Linux Clang rejects an Apple-specific extension or fails for any reason. |
| **User Q5** | M13c runs in parallel with M13b-1 (strictly disjoint proto tags and files). |

## Versions

- **Zero new Cargo dependencies.**
- **Worker container tool (`deploy/Dockerfile.worker`):** `ARG LLVM_VERSION=19` installed from official `https://apt.llvm.org/bookworm/` (`llvm-toolchain-bookworm-${LLVM_VERSION}`, package `clang-${LLVM_VERSION}`) on the existing `debian:bookworm-slim` base image (preserving glibc 2.36).

## Phase Dependency Graph & Parallelism

```text
  Phase 13c.1 (Proto ExecuteC/ClangToolchainInfo, remote cache key, strict flag validator, Dockerfile.worker)
       │
       ├──► Phase 13c.2 (Worker clang probe, bwrap+cgroup executor, Mach-O/ELF & path_leak validation, runner handler)
       │
       ├──► Phase 13c.3 (Coordinator ExecuteC RPC, worker scheduling/cancellation, tenant-private shardc-cc-remote-v1 cache)
       │
       └──► Phase 13c.4 (Client xcrun shim fix, cc_wrap macOS/Obj-C/flag translation, Daemon ExecuteC + silent local fallback)
                 │
                 ▼
            Phase 13c.5 (Real clang E2E tests: Mach-O arm64 C/C++/Obj-C, Linux C, dialect fallback, multi-tenant isolation)
```

- **Wave 1:** `13c.1` (proto + shared validator/key + `ClientConfig.remote_c_compiles` & `WorkerConfig.clang_path` + Dockerfile/packaging).
- **Wave 2 (3-way parallel):** **`13c.2`** (Worker) ∥ **`13c.3`** (Coordinator) ∥ **`13c.4`** (Client `cc_wrap` + `daemon`) — **100% disjoint Edit lists!**
- **Wave 3:** `13c.5` (`tests/m13c_remote_clang_e2e.rs`).

| Phase | Files Touched |
|---|---|
| `13c.1` | `proto/shardc.proto`, `src/action_key.rs`, `src/coordinator/validate.rs`, `src/config.rs`, `deploy/Dockerfile.worker`, `scripts/test_packaging.sh`, `docs/DEPLOY_CLOUD.md`, plus mechanical proto stub/literal updates (`clang: None`, `execute_c` unimplemented stub) in existing files listed in Phase 13c.1 |
| `13c.2` | `src/worker/clang.rs` *(new)*, `src/worker/mod.rs`, `src/worker/bwrap.rs`, `src/worker/runner.rs` |
| `13c.3` | `src/coordinator/state.rs`, `src/coordinator/service.rs` |
| `13c.4` | `src/client/cc_wrap.rs`, `src/client/daemon.rs`, `src/client/cargo_cmd.rs`, `tests/m8c1_cc_action_cache_e2e.rs` |
| `13c.5` | `tests/m13c_remote_clang_e2e.rs` *(new)* |

---

## Phase 13c.1 — Proto `ExecuteC` & `ClangToolchainInfo`, Remote Cache Key, Flag Validator, Config & Worker Dockerfile

**Goal:** Define the additive `ExecuteC` / `ClangToolchainInfo` / `AssignCJob` / `CJobCompleted` proto contracts, implement `compute_remote_c_action_key` (`shardc-cc-remote-v1`) and strict `validate_execute_c_request`, add `ClientConfig.remote_c_compiles` & `WorkerConfig.clang_path`, and install LLVM 19+ `clang` in `deploy/Dockerfile.worker`.

**Edit:**
- `proto/shardc.proto`
- `src/action_key.rs`
- `src/coordinator/validate.rs`
- `src/config.rs`
- `deploy/Dockerfile.worker`
- `scripts/test_packaging.sh`
- `docs/DEPLOY_CLOUD.md`
- Mechanical additive proto stub/literal updates (`clang: None` on exhaustive `WorkerRegister`/`WorkerSummary` literals; `async fn execute_c(...) -> Err(Status::unimplemented(...))` on `ExecutionService` impls; `Some(coordinator_to_worker::Msg::AssignCJob(_))` / `Some(worker_to_coordinator::Msg::CJobCompleted(_))` placeholder arms until `13c.2`/`13c.3`):
  - `src/client/{cargo_cmd,daemon,shadow,wrap}.rs`, `src/coordinator/{service,state}.rs`, `src/worker/runner.rs`
  - `tests/cgroup_memory_and_pids_e2e.rs`, `tests/cpu_budget_and_cgroup_e2e.rs`, `tests/file_macro_parity_e2e.rs`, `tests/hydration_why_e2e.rs`, `tests/m10a_tenant_policies_and_compile_ms_e2e.rs`, `tests/m10b_build_telemetry_e2e.rs`, `tests/m11_prewarm_and_cross_glibc_e2e.rs`, `tests/m12_cranelift_backend_e2e.rs`, `tests/m13b1_sysroot_abstraction_e2e.rs`, `tests/m2b_daemon_cargo_e2e.rs`, `tests/m3_cluster_e2e.rs`, `tests/m4a2_sched_opt_e2e.rs`, `tests/m4a_perf_pipelining_e2e.rs`, `tests/m4b_cross_compile_e2e.rs`, `tests/m5a2_remote_rlib_sharding_e2e.rs`, `tests/m5b_client_assembler_e2e.rs`, `tests/m6a1_tree_bundles_e2e.rs`, `tests/m6b1_bwob_e2e.rs`, `tests/m6b2_bwob_durability_e2e.rs`, `tests/m6c_remote_linking_e2e.rs`, `tests/m6d1_sysroot_lld_e2e.rs`, `tests/m6d2_external_libs_e2e.rs`, `tests/m7a_out_dir_hygiene_e2e.rs`, `tests/m7b_speed_ranking_and_timings_e2e.rs`, `tests/m7c1_streaming_cas_e2e.rs`, `tests/m7c2_live_upload_relay_e2e.rs`, `tests/m7c3_direct_lan_fetch_e2e.rs`, `tests/m7e1_bitcode_sharding_e2e.rs`, `tests/m7e2_bwob_bin_bitcode_sharding_e2e.rs`, `tests/m8a_wan_latency_and_prewarm_e2e.rs`, `tests/m8b_binary_action_cache_e2e.rs`, `tests/m8c1_cc_action_cache_e2e.rs`, `tests/m8d_cold_sharding_and_parallel_frontend_e2e.rs`, `tests/m8e_tls_and_auth_e2e.rs`, `tests/m8f_upload_priority_and_bin_exe_e2e.rs`, `tests/m8g_auto_env_discovery_e2e.rs`, `tests/m9a1_multitenant_auth_e2e.rs`, `tests/m9a2_multitenant_storage_isolation_e2e.rs`, `tests/m9b1_worker_sandbox_and_validation_e2e.rs`, `tests/m9b2_bitcode_sandbox_e2e.rs`, `tests/m9d_fair_share_quotas_and_metering_e2e.rs`, `tests/path_leak_and_ws_layout_e2e.rs`, `tests/remote_manifest_dir_mount_e2e.rs`, `tests/test_manifest_env_e2e.rs`

**Contracts:**

1. In `proto/shardc.proto`:
```protobuf
message ClangToolchainInfo {
  string clang_version = 1;            // e.g. "19.1.7"
  string version_banner = 2;           // normalized first line of `clang --version`
  repeated string supported_targets = 3; // e.g. ["x86_64-unknown-linux-gnu", "aarch64-apple-darwin"]
  repeated string supported_languages = 4; // ["c", "c++", "objective-c", "objective-c++"]
}

// In WorkerSummary (after field 14):
  optional ClangToolchainInfo clang = 15;

// In WorkerRegister (after field 16):
  optional ClangToolchainInfo clang = 17;

message ExecuteCRequest {
  uint32 protocol_version = 1;
  string target_triple = 2;
  string deployment_target = 3;        // e.g. "14.0" for macOS; empty for Linux
  string language = 4;                 // "c" | "c++" | "objective-c" | "objective-c++"
  repeated string compile_flags = 5;   // allowlisted post-preprocess codegen/dialect flags
  string preprocessed_digest = 6;      // BLAKE3 hex of normalized preprocessed source
  uint64 preprocessed_size_bytes = 7;
  optional InlineBlob inline_preprocessed = 8; // present when <= MAX_INLINE_INPUT_FILE_BYTES
  string output_rel_path = 9;          // safe basename, e.g. "sqlite3.o"
  bool no_cache = 10;
  string session_id = 11;
  uint32 local_idle_slots = 12;
  bool prefer_remote_queue = 13;
}

message ExecuteCResponse {
  bool cache_hit = 1;
  optional CObjectResult result = 2;
  optional InlineBlob inline_object = 3;
  string fallback_reason = 4;          // non-empty if coordinator/worker declined -> local fallback
  string worker_clang_version = 5;
  uint64 duration_ms = 6;
}

// In service ExecutionService (after PutCObjectResult):
  rpc ExecuteC(ExecuteCRequest) returns (ExecuteCResponse);

message AssignCJob {
  string job_id = 1;
  ExecuteCRequest request = 2;
}

message CJobCompleted {
  string job_id = 1;
  CObjectResult result = 2;
  uint64 duration_ms = 3;
  optional InlineBlob inline_object = 4;
  bool embeds_canonical_path = 5;
}

// In CoordinatorToWorker.msg (after tag 9):
  AssignCJob assign_c_job = 10;

// In WorkerToCoordinator.msg (after tag 13):
  CJobCompleted c_job_completed = 14;
```

2. In `src/action_key.rs`:
```rust
pub const REMOTE_C_CACHE_KEY_DOMAIN: &str = "shardc-cc-remote-v1";

/// Computes the Coordinator-side tenant-private remote C action cache key.
/// Strictly separate from client-side local `shardc-cc-key-v1`: hashes executing
/// worker `clang` identity (version + banner) instead of local compiler identity
/// or raw `SDKROOT` path.
pub fn compute_remote_c_action_key(
    req: &crate::proto::ExecuteCRequest,
    worker_clang: &crate::proto::ClangToolchainInfo,
) -> String;
```
Exact length-prefixed BLAKE3 field order:
1. `REMOTE_C_CACHE_KEY_DOMAIN` (`"shardc-cc-remote-v1"`)
2. `req.protocol_version` (`u32`)
3. `worker_clang.clang_version` (`&str`)
4. `worker_clang.version_banner` (`&str`)
5. `req.target_triple` (`&str`)
6. `req.deployment_target` (`&str`)
7. `req.language` (`&str`)
8. `req.compile_flags.len() as u64` + each flag in exact order
9. `req.preprocessed_digest` (`&str`)

3. In `src/coordinator/validate.rs`:
```rust
pub const SUPPORTED_REMOTE_C_LANGUAGES: &[&str] = &[
    "c",
    "c++",
    "objective-c",
    "objective-c++",
];

pub const SUPPORTED_REMOTE_C_TARGETS: &[&str] = &[
    "aarch64-apple-darwin",
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
];

pub const MAX_REMOTE_C_PREPROCESSED_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB
pub const MAX_REMOTE_C_OBJECT_BYTES: u64 = 128 * 1024 * 1024; // 128 MiB execution bound (distinct from cache cap)
pub const MAX_REMOTE_C_COMPILE_FLAGS: usize = 256;

// Reuse existing `crate::worker::toolchain::is_darwin_target(target_triple)` (already used in validate.rs:891).

/// Maps canonical language name to Clang's exact `-x <mode>` preprocessed input mode
/// (verified on LLVM 21: C is `"cpp-output"`, NOT `"c-cpp-output"`!).
pub fn clang_cpp_output_language(language: &str) -> Option<(&'static str, &'static str)> {
    match language {
        "c" => Some(("cpp-output", "input.i")),
        "c++" => Some(("c++-cpp-output", "input.ii")),
        "objective-c" => Some(("objective-c-cpp-output", "input.mi")),
        "objective-c++" => Some(("objective-c++-cpp-output", "input.mii")),
        _ => None,
    }
}

/// Validates every post-preprocess compile flag against a strict allowlist (shared by
/// Client pre-check, Coordinator, and Worker defense-in-depth).
pub fn validate_c_compile_flags(flags: &[String]) -> Result<(), String>;

/// Validates an untrusted `ExecuteCRequest` before Coordinator queueing/dispatch
/// or Worker `clang` execution.
pub fn validate_execute_c_request(req: &crate::proto::ExecuteCRequest) -> Result<(), String>;
```
Exact `validate_c_compile_flags` security allowlist:
- Max `MAX_REMOTE_C_COMPILE_FLAGS` (256) tokens; each token max 256 bytes, non-empty, no NUL/control/whitespace, must start with `'-'`.
- **Unconditionally forbidden:** any token starting with `'@'` or containing `".."`, `'\\'`, or `'/'` (preprocessed `# <line>` paths are already normalized to `/__mr_*` placeholders and the worker injects `-ffile-prefix-map=<input_dir>=.` automatically, so no path-bearing flag is ever needed in `compile_flags`).
- **Explicitly forbidden flags:** `-fplugin*`, `--config*`, `-Xclang`, `-Xpreprocessor`, `-mllvm`, `-load`, `-B*`, `--sysroot*`, `-isysroot*`, `-I*`, `-isystem*`, `-iquote*`, `-idirafter*`, `-F*`, `-iframework*`, `-include*`, `-imacros*`, `-o*`, `-c`, `-E`, `-S`, `-M*`, `-x*`, `-target`, `--target*`, `-arch`, `-mmacosx-version-min*`, `-mmacos-version-min*`, `-mtargetos*`, `-fmodules*`, `-fmodule-*`, `-save-temps*`, `-ftime-trace*`, `-fprofile-*`, `-fcoverage-*`, `--coverage`, `-emit-llvm`, `-specs=*`, `-march=native`, `-mcpu=native`, `-mtune=native`, `-Wl,*`, `-Wa,*`, `-Wp,*`.
- **Explicitly allowed tokens** (strict positive allowlist — unknown flags fail closed to local fallback!):
  - Optimization: `-O`, `-O0`, `-O1`, `-O2`, `-O3`, `-Os`, `-Oz`, `-Og`, `-Ofast`
  - Debug: `-g`, `-g0`, `-g1`, `-g2`, `-g3`, `-ggdb`, `-gdwarf`, `-gdwarf-2`, `-gdwarf-3`, `-gdwarf-4`, `-gdwarf-5`, `-gline-tables-only`, `-gno-column-info`
  - Language standards: `-std=<ident>` (strictly `[a-z0-9+:]+`, e.g., `c89`, `c99`, `c11`, `c17`, `c23`, `iso9899:1999`, `iso9899:2011`, `gnu99`, `gnu11`, `gnu17`, `c++11`, `c++14`, `c++17`, `c++20`, `c++23`, `gnu++17`, `gnu++20`), `-ansi`, `-pedantic`, `-pedantic-errors`
  - Warnings: `-w`, `-W[A-Za-z0-9_+=.-]+` (excluding `-Wp,*`, `-Wl,*`, `-Wa,*`, and any `,` / `..` / `/` / `\` / `@`), `-Werror`, `-Wno-*`
  - Codegen / ABI / PIC / Obj-C safe `-f` flags: `-fPIC`, `-fpic`, `-fPIE`, `-fpie`, `-fno-PIC`, `-fno-pic`, `-fno-PIE`, `-fno-pie`, `-ffunction-sections`, `-fdata-sections`, `-fno-omit-frame-pointer`, `-fomit-frame-pointer`, `-fvisibility=(default|hidden|internal|protected)`, `-fvisibility-inlines-hidden`, `-fno-exceptions`, `-fexceptions`, `-fno-rtti`, `-frtti`, `-fstrict-aliasing`, `-fno-strict-aliasing`, `-fstrict-overflow`, `-fno-strict-overflow`, `-fno-delete-null-pointer-checks`, `-fwrapv`, `-fno-common`, `-fcommon`, `-funsigned-char`, `-fsigned-char`, `-fstack-protector`, `-fstack-protector-strong`, `-fstack-protector-all`, `-fno-stack-protector`, `-fblocks`, `-fobjc-arc`, `-fno-objc-arc`, `-fobjc-arc-exceptions`, `-fobjc-exceptions`, `-fobjc-abi-version=[0-9]+`, `-fobjc-weak`, `-fno-math-errno`, `-ffast-math`, `-funroll-loops`, `-fno-unroll-loops`, `-fno-asynchronous-unwind-tables`, `-fasynchronous-unwind-tables`, `-fno-unwind-tables`, `-funwind-tables`, `-fcolor-diagnostics`, `-fno-color-diagnostics`, `-fdiagnostics-color(=always|=never|=auto)?`, `-fdiagnostics-show-option`, `-fshort-enums`, `-fmerge-all-constants`, `-fno-builtin`, `-fno-builtin-[A-Za-z0-9_]+`, `-ftrivial-auto-var-init=(zero|pattern|uninitialized)`, `-fno-semantic-interposition`, `-fno-plt`, `-faligned-new`, `-falign-functions=[0-9]+`
  - Target-specific safe `-m` flags: `-m64`, `-mthumb`, `-mno-red-zone`, `-mstackrealign`, `-msse*`, `-mavx*`, `-mfma`, `-mpclmul`, `-maes`, `-msha`, `-mcrc32`, `-mcrypto`, `-moutline-atomics`, `-mno-outline-atomics`, `-march=<ident>` (not `native`), `-mcpu=<ident>` (not `native`), `-mtune=<ident>` (not `native`), `-mfpu=<ident>`, `-mfloat-abi=(soft|softfp|hard)`, `-mabi=<ident>` (all `<ident>` strictly `[A-Za-z0-9_.+-]+` with no `..`/`/`/`@`).
  - Miscellaneous safe flags: `-pthread`, `-pipe`, `-stdlib=(libc++|libstdc++)`, `-Qunused-arguments`, `-fno-ident`.
- Exact `validate_execute_c_request` checks:
  - `req.protocol_version == PROTOCOL_VERSION`
  - `SUPPORTED_REMOTE_C_TARGETS.contains(&req.target_triple.as_str())`
  - `clang_cpp_output_language(&req.language).is_some()`
  - `deployment_target`: if `crate::worker::toolchain::is_darwin_target(&req.target_triple)`: either empty or strict dotted version `^[0-9]+(\.[0-9]+){0,2}$` (no leading zeros on multi-digit segments, major `>= 11`, max 16 bytes); if Linux: must be empty.
  - `CasStore::validate_digest(&req.preprocessed_digest)`
  - `1 <= req.preprocessed_size_bytes <= MAX_REMOTE_C_PREPROCESSED_BYTES`
  - `crate::worker::codegen_plugin::is_safe_filename(&req.output_rel_path)`
  - `validate_c_compile_flags(&req.compile_flags)`

4. In `src/config.rs`:
- `ClientConfig`: add `pub remote_c_compiles: bool` (default `true`, env `SHARDC_CLIENT_REMOTE_C_COMPILES`).
- `WorkerConfig`: add `pub clang_path: Option<PathBuf>` (default `None`, env `SHARDC_WORKER_CLANG_PATH`).

5. In `deploy/Dockerfile.worker`, `scripts/test_packaging.sh`, `docs/DEPLOY_CLOUD.md`:
- In `deploy/Dockerfile.worker` (runtime stage, on `debian:bookworm-slim` — preserving glibc 2.36!):
  - Add `ARG LLVM_VERSION=19` right after `ARG RUST_EXTRA_TARGETS="aarch64-apple-darwin"`.
  - After installing `ca-certificates` and `curl` (as `root`, BEFORE `USER 1000:1000`), run:
    - `install -d -m 0755 /etc/apt/keyrings`
    - `curl -fsSL https://apt.llvm.org/llvm-snapshot.gpg.key -o /etc/apt/keyrings/llvm-snapshot.asc && chmod 0644 /etc/apt/keyrings/llvm-snapshot.asc`
    - Write `deb [signed-by=/etc/apt/keyrings/llvm-snapshot.asc] https://apt.llvm.org/bookworm/ llvm-toolchain-bookworm-${LLVM_VERSION} main` to `/etc/apt/sources.list.d/llvm.list`
    - `apt-get update && apt-get install -y --no-install-recommends clang-${LLVM_VERSION} && rm -rf /var/lib/apt/lists/*`
    - `ln -sf /usr/bin/clang-${LLVM_VERSION} /usr/bin/clang && ln -sf /usr/bin/clang++-${LLVM_VERSION} /usr/bin/clang++`
  - In the `USER 1000:1000` verification `RUN`, add `&& clang --version`.
- Extend `scripts/test_packaging.sh` Check 5 to assert `ARG LLVM_VERSION`, `apt.llvm.org/bookworm`, `clang-${LLVM_VERSION}`, and `clang --version` in `deploy/Dockerfile.worker`.
- Document `LLVM_VERSION` and remote `clang` support in `docs/DEPLOY_CLOUD.md`.

**Steps:**
1. Update `proto/shardc.proto` and update exhaustive proto literals/stubs across the repo so the workspace compiles cleanly.
2. Implement `compute_remote_c_action_key` in `src/action_key.rs`.
3. Implement `clang_cpp_output_language`, `validate_c_compile_flags`, and `validate_execute_c_request` in `src/coordinator/validate.rs`.
4. Add `ClientConfig.remote_c_compiles` and `WorkerConfig.clang_path` (with TOML + env loading + config unit tests) in `src/config.rs`.
5. Update `deploy/Dockerfile.worker`, `scripts/test_packaging.sh`, and `docs/DEPLOY_CLOUD.md`.

**Tests:**
- In `src/action_key.rs`:
  - `remote_c_action_key_uses_worker_clang_identity_and_diverges_from_local_key`
- In `src/coordinator/validate.rs`:
  - `validate_execute_c_request_accepts_darwin_and_linux_allowlisted_flags`
  - `validate_execute_c_request_rejects_plugins_config_paths_rsp_and_bad_targets`
- In `src/config.rs`:
  - `config_loads_remote_c_compiles_and_worker_clang_path_from_env`

**Done when:**
- On `big-server-vm`: `cargo test --lib action_key && cargo test --lib coordinator::validate && cargo test --lib config && cargo clippy --all-targets -- -D warnings` pass with 0 warnings.
- Locally: `bash scripts/test_packaging.sh` passes all 5 checks.

**Commit:**
`feat(proto,validate,worker-image): add ExecuteC proto, shardc-cc-remote-v1 key, clang validator, and LLVM 19 worker image`

---

## Phase 13c.2 — Worker `clang` Discovery, Sandboxed `bwrap`+`cgroup` Execution & Object/Path-Leak Validation

*(Runs in parallel with Phases `13c.3` and `13c.4` after `13c.1` merges!)*

**Goal:** Probe host `clang` (LLVM 19+) and verified target/language support at worker startup, advertise `ClangToolchainInfo` in `WorkerRegister`, and execute `AssignCJob` inside `bwrap` + cgroup v2 with Mach-O/ELF object magic verification and `path_leak` scanning.

**Edit:**
- `src/worker/clang.rs` *(new)*
- `src/worker/mod.rs`
- `src/worker/bwrap.rs`
- `src/worker/runner.rs`

**Contracts:**

1. In `src/worker/clang.rs` (exported via `pub mod clang;` in `src/worker/mod.rs`):
```rust
pub const MIN_REMOTE_CLANG_MAJOR: u32 = 19;

#[derive(Debug, Clone)]
pub struct DiscoveredClang {
    pub clang_bin: PathBuf,
    pub info: crate::proto::ClangToolchainInfo,
}

/// Probes `explicit_path` (if `Some`) or candidate binaries (`clang-21`, `clang-20`,
/// `clang-19`, `clang` on `/usr/bin` & `/usr/local/bin`), verifies upstream LLVM major >= 19
/// (rejecting Apple clang banners), and verifies the full `supported_targets x supported_languages`
/// Cartesian product: first probes `(target, "c")` for each candidate in `SUPPORTED_REMOTE_C_TARGETS`
/// by compiling `"int shardc_probe(void) { return 0; }\n"` with `-c` to a temp file and checking
/// `is_valid_object_for_target`, then includes each `lang` in `SUPPORTED_REMOTE_C_LANGUAGES` into
/// `supported_languages` only if it succeeds for **all** discovered `supported_targets`
/// (returning `None` if either list is empty).
pub fn discover_clang(explicit_path: Option<&Path>) -> Option<DiscoveredClang>;

/// Parses major version and normalized first-line banner from `clang --version` output.
/// Rejects `"Apple clang"` / `"Apple LLVM"` banners and `major < MIN_REMOTE_CLANG_MAJOR` (returns `None`).
pub fn parse_clang_version(stdout: &str) -> Option<(u32, String, String)>; // (major, version_str, banner)

/// Validates that `bytes` is a valid relocatable object file for `target_triple`:
/// - `aarch64-apple-darwin`: 64-bit LE Mach-O (`[0xcf, 0xfa, 0xed, 0xfe]`), `cputype == 0x0100_000c` (`CPU_TYPE_ARM64`), `filetype == 1` (`MH_OBJECT`).
/// - `x86_64-unknown-linux-gnu`: ELF64 LE (`bytes.len() >= 64`, `\x7fELF`, `EI_CLASS == 2`, `EI_DATA == 1`), `e_type == 1` (`ET_REL`), `e_machine == 62` (`EM_X86_64`).
/// - `aarch64-unknown-linux-gnu`: ELF64 LE (`bytes.len() >= 64`, `\x7fELF`, `EI_CLASS == 2`, `EI_DATA == 1`), `e_type == 1` (`ET_REL`), `e_machine == 183` (`EM_AARCH64`).
pub fn is_valid_object_for_target(bytes: &[u8], target_triple: &str) -> bool;

/// Builds the exact `clang` argv for compiling `input_path` to `output_path`.
pub fn build_remote_clang_args(
    req: &crate::proto::ExecuteCRequest,
    input_path: &Path,
    output_path: &Path,
) -> anyhow::Result<Vec<String>>;
```
Exact `build_remote_clang_args` order:
1. `"-x"`, `cpp_output_lang` (from `validate::clang_cpp_output_language(&req.language)` — e.g. `"cpp-output"` for C, `"c++-cpp-output"` for C++, `"objective-c-cpp-output"` for Obj-C, `"objective-c++-cpp-output"` for Obj-C++!)
2. `format!("--target={}", req.target_triple)`
3. If `crate::worker::toolchain::is_darwin_target(&req.target_triple) && !req.deployment_target.is_empty()`: `format!("-mmacosx-version-min={}", req.deployment_target)`
4. If `let Some(input_dir) = input_path.parent().filter(|p| !p.as_os_str().is_empty())`: `format!("-ffile-prefix-map={}=.", input_dir.display())` (resolves to `/__shardc__/in` inside `bwrap` and `<temp_dir>/in` in `run_direct_clang_compile`)
5. `"-fdebug-compilation-dir=."` (prevents Clang from embedding `DW_AT_comp_dir = "/__shardc__/emit"` or `<temp_dir>/out` in `-g` builds)
6. `req.compile_flags` (already validated by `validate_execute_c_request`)
7. `"-c"`, `input_path`, `"-o"`, `output_path`

2. In `src/worker/bwrap.rs`:
Add `run_bwrap_clang_compile_with_cgroup` (with both `#[cfg(target_os = "linux")]` implementation and `#[cfg(not(target_os = "linux"))]` `mod imp` stub matching `run_bwrap_bitcode_compile_with_cgroup` at `bwrap.rs:812–845`!):
```rust
pub struct ClangCompileOutcome {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub object_bytes: Option<Vec<u8>>,
    pub embeds_canonical_path: bool,
    pub duration_ms: u64,
}

#[allow(clippy::too_many_arguments)]
pub async fn run_bwrap_clang_compile_with_cgroup(
    bwrap_bin: &Path,
    clang_bin: &Path,
    req: &crate::proto::ExecuteCRequest,
    preprocessed_bytes: &[u8],
    timeout: Duration,
    max_job_fsize_bytes: u64,
    max_object_bytes: u64,
    cgroup_cpu: &crate::worker::cgroup::CgroupCpuController,
    cancel_rx: tokio::sync::oneshot::Receiver<()>,
) -> anyhow::Result<ClangCompileOutcome>;
```
- Creates ephemeral temp dir with `in/` (writes `in/<input_filename>`, RO bound to `/__shardc__/in`) and `out/` (RW bound to `/__shardc__/emit`).
- Exact `bwrap` mount order (matching `run_bwrap_bitcode_compile_with_cgroup` at `bwrap.rs:436–456`):
  1. `--unshare-all --cap-drop ALL --hostname shardc --die-with-parent --new-session --clearenv`
  2. `append_base_system_ro_mounts`
  3. `--size <tmpfs_cap> --tmpfs /tmp --proc /proc --dev /dev` (MUST precede custom `maybe_mount_ro_dir` mounts so `/tmp` tmpfs does not shadow `/tmp`-resident custom/test clang binaries!)
  4. Mount `clang_bin.parent()` and `std::fs::canonicalize(clang_bin).ok().and_then(|p| p.parent().map(Path::to_path_buf))` via `maybe_mount_ro_dir`. Only if `parent.file_name() == Some("bin")` and its grandparent `prefix` is NOT one of `/`, `/tmp`, `/var`, `/home`, `/opt`, `/usr`, `/etc`, `/run`, also mount existing `prefix/lib` and `prefix/lib64` via `maybe_mount_ro_dir` (never RO-bind `/tmp`, `/home`, or `/opt` into the sandbox!).
  5. `--dir /__shardc__ --ro-bind <in_dir> /__shardc__/in --bind <out_dir> /__shardc__/emit --chdir /__shardc__/emit --setenv TMPDIR /tmp --setenv PATH /usr/bin:/bin -- <clang_bin> <args...>`
- Extend `ProcessGroupKillGuard` (`bwrap.rs:318–321`) with `stdout_abort: Option<AbortHandle>` (default `None` in existing bitcode helper) so both stdout and stderr reader tasks abort cleanly on timeout/cancel/drop.
- Wraps with `cgroup_cpu.wrap_bwrap_command(1, bwrap_bin, &bwrap_args)` (3.5 GiB RAM / 80 PIDs for heavy TUs like `sqlite3.c`), `apply_rlimit_fsize`, `ProcessGroupKillGuard`, bounded stdout/stderr (`MAX_C_OBJECT_STDIO_BYTES = 64 KiB`), and `tokio::select!` on timeout / local `async fn recv_cancel(rx: &mut tokio::sync::oneshot::Receiver<()>)` (which pends forever if the sender is dropped without sending). If `clang` is terminated by a signal (`status.code().is_none()`), check `cg_guard.oom_kill_limit_bytes(status)` and return `Err(...)` (matching `bwrap.rs:579` so the worker reports `JobExecutionError` and Coordinator retries).
- On `exit_code == 0`: opens `out/output.o` via `safe_fs::open_confined_regular_file` + `read_opened_file_bounded(..., usize::try_from(max_object_bytes).unwrap_or(usize::MAX))` (passing `validate::MAX_REMOTE_C_OBJECT_BYTES`), verifies `is_valid_object_for_target(&bytes, &req.target_triple)` (returning an error if invalid!), and runs `scan_bytes_for_canonical_path_leaks` with `PathLeakNeedles { src_needles: vec![b"/__shardc__".to_vec()], out_needles: Vec::new() }`.
- Also add non-ns helper in `src/worker/clang.rs` (for `WorkerSandboxMode::None` in tests/legacy LAN):
  ```rust
  pub async fn run_direct_clang_compile(
      clang_bin: &Path,
      req: &crate::proto::ExecuteCRequest,
      preprocessed_bytes: &[u8],
      timeout: Duration,
      max_object_bytes: u64,
      cancel_rx: tokio::sync::oneshot::Receiver<()>,
  ) -> anyhow::Result<crate::worker::bwrap::ClangCompileOutcome>;
  ```
  using `.env_clear()`, setting `TMPDIR` to the ephemeral temp dir, draining stdout/stderr capped at `MAX_C_OBJECT_STDIO_BYTES`, local `recv_cancel`, returning `Err(...)` on signal kill (`status.code().is_none()`), `open_confined_regular_file` + `read_opened_file_bounded`, `is_valid_object_for_target`, and `PathLeakNeedles` including both `/__shardc__` and the temp dir path!

3. In `src/worker/runner.rs`:
- At worker startup (`run_worker_with_shutdown_with_driver_exe`): call `discover_clang(config.worker.clang_path.as_deref())`, store `Arc<Option<DiscoveredClang>>`, and include `clang: discovered_clang.as_ref().map(|c| c.info.clone())` in `WorkerRegister`.
- Handle `CoordinatorToWorker::Msg::AssignCJob(assign)` in the inbound stream match:
  - If `assign.request` is `None`: immediately send `JobExecutionError { job_id: assign.job_id, reason: "AssignCJob missing request".into() }` and continue.
  - Spawn a task guarded by `semaphore.acquire_owned()` and `active_jobs` counter + `active_cancels` entry (so `CancelJob` cancels running C jobs identically to Rust jobs!).
  - Validate `validate_execute_c_request(&req)` (defense-in-depth).
  - Resolve preprocessed bytes:
    - If `req.inline_preprocessed` is `Some(inline)`: call `decode_inline_blob(inline, MAX_INLINE_INPUT_FILE_BYTES)` (owned `InlineBlob`) and verify decoded `(digest, bytes)` matches `req.preprocessed_digest` & `req.preprocessed_size_bytes`.
    - Else: call `OutputUploader::download_blob_bytes(&uploader, &req.preprocessed_digest, req.preprocessed_size_bytes)` using `GrpcOutputUploader` (which reuses `CasStore::validate_digest`, `ensure_blob_in_cas_singleflight(&cas_pool, &cas, &CasBlobKey::new(digest, false))`, and size verification!).
  - Dispatch to `run_bwrap_clang_compile_with_cgroup` (in `LinuxNs`, passing `validate::MAX_REMOTE_C_OBJECT_BYTES` and `cgroup_cpu`) or `run_direct_clang_compile` (in `None`, passing `validate::MAX_REMOTE_C_OBJECT_BYTES`).
  - On `exit_code == 0` with `Some(obj_bytes)`:
    - Hash `obj_bytes` (`digest = blake3::hash(&obj_bytes).to_hex().to_string()`).
    - If `obj_bytes.len() <= MAX_INLINE_OUTPUT_FILE_BYTES`: attach `inline_object = Some(encode_inline_blob(digest.clone(), obj_bytes))` (owned args, infallible).
    - Else: call `OutputUploader::upload_blob(&uploader, &digest, obj_bytes).await?` (reusing `GrpcOutputUploader`'s `encode_blob_chunks` + `cas_pool.next_client().upload_blob(...)`) BEFORE sending `CJobCompleted`.
    - Send `WorkerToCoordinator::Msg::CJobCompleted(...)`.
  - On non-zero `exit_code`: send `CJobCompleted` with `exit_code`, `stdout`, `stderr`, `object_file: None` (so Coordinator returns it cleanly and client falls back locally).
  - On infrastructure/internal error: send `JobExecutionError { job_id, reason }`.

**Steps:**
1. Create `src/worker/clang.rs` and export `pub mod clang;` in `src/worker/mod.rs`.
2. Add `run_bwrap_clang_compile_with_cgroup` in `src/worker/bwrap.rs`.
3. Wire `discover_clang` into `WorkerRegister` and `AssignCJob` handling into `src/worker/runner.rs`.
4. Add unit tests for version parsing, Mach-O/ELF object header checks, clang arg building, and real `clang` compilation (on `big-server-vm`).

**Tests:**
- In `src/worker/clang.rs`:
  - `parse_clang_version_handles_ubuntu_debian_and_apple_banners_and_enforces_min_19`
  - `is_valid_object_for_target_verifies_macho64_arm64_and_elf_et_rel_and_rejects_fat_or_wrong_arch`
  - `build_remote_clang_args_uses_cpp_output_for_c_and_deployment_target_for_darwin`
  - `direct_clang_compile_produces_valid_arm64_macho_and_detects_canonical_path_leak`

**Done when:**
- On `big-server-vm`: `cargo test --lib worker::clang && cargo test --lib worker::bwrap && cargo test --lib worker::runner && cargo clippy --all-targets -- -D warnings` pass with 0 warnings.

**Commit:**
`feat(worker): add clang 19+ discovery, sandboxed bwrap+cgroup C/Obj-C execution, and Mach-O/ELF validation`

---

## Phase 13c.3 — Coordinator `ExecuteC` RPC, Scheduling, Cancellation & Tenant-Private `shardc-cc-remote-v1` Cache

*(Runs in parallel with Phases `13c.2` and `13c.4` after `13c.1` merges!)*

**Goal:** Implement Coordinator storage/anonymization of worker `ClangToolchainInfo`, fair-share scheduling and client-disconnect cancellation for C jobs, and `ExecutionService::execute_c` backed by strictly tenant-private `c_action_cache(caller_ns, shardc-cc-remote-v1)`.

**Edit:**
- `src/coordinator/state.rs`
- `src/coordinator/service.rs`

**Contracts:**

1. In `src/coordinator/state.rs`:
- Add `clang: Option<crate::proto::ClangToolchainInfo>` to `WorkerSessionEntry` (`state.rs:502–528`), populated on `register_worker` and emitted on `WorkerSummary` in both full (`state.rs:3172–3188`) and anonymized `cluster_status_for_principal` (`state.rs:3297–3382`, adding a canonicalized clang capability key `(clang_version, version_banner, supported_targets, supported_languages)` to `GroupKey` so macOS tenants see online clang capabilities!).
- Add `CCompleted { result: crate::proto::CObjectResult, inline_object: Option<crate::proto::InlineBlob>, duration_ms: u64, embeds_canonical_path: bool }` variant to `JobEvent` (`state.rs:416–430`) — and handle it cleanly in the exhaustive `match ev` in `run_execute_task` (`service.rs:6165–6215`, returning `JobEvent::Failed`-style unexpected error).
- Add helper `worker_supports_c_job(w: &WorkerSessionEntry, target_triple: &str, language: &str) -> bool`: checks `w.max_concurrent_jobs > 0` and `w.clang` has `supported_targets.contains(target_triple)` AND `supported_languages.contains(language)`.
- Add `distinct_online_clang_infos(&self, access: &DispatchAccess, target_triple: &str, language: &str) -> Vec<ClangToolchainInfo>` (returns deduplicated `ClangToolchainInfo`s of all matching online workers in the caller's pool, ordered by speed score descending, so `execute_c` can check `c_action_cache(caller_ns, key)` before dispatching!).
- Add exact C-job assignment, queueing, and synchronous cancellation contracts:
```rust
pub struct AssignedCJob {
    pub job_id: String,
    pub worker_id: String,
    pub session_id: u64,
    pub owner_token_id: Option<String>,
    pub worker_clang: crate::proto::ClangToolchainInfo,
    pub worker_tx: tokio::sync::mpsc::Sender<Result<crate::proto::CoordinatorToWorker, tonic::Status>>,
    pub event_rx: tokio::sync::mpsc::UnboundedReceiver<JobEvent>,
}

pub enum AssignCJobOutcome {
    Assigned(AssignedCJob),
    AllWorkersBusy,
    NoMatchingWorker,
    TenantAtCapacity,
}

impl CoordinatorState {
    pub fn try_assign_c_job(
        &self,
        access: &DispatchAccess,
        target_triple: &str,
        language: &str,
        exclude_worker_id: Option<&str>,
        waiter_guard: Option<&QueueWaiterGuard>,
    ) -> AssignCJobOutcome;

    pub fn enqueue_c_waiter(
        self: &Arc<Self>,
        access: DispatchAccess,
        target_triple: &str,
        language: &str,
        exclude_worker_id: Option<&str>,
    ) -> Result<QueueWaiterGuard, String>;

    /// Synchronous job cancellation (non-async; `cancel_job` delegates to this)
    /// so RAII `Drop` guards in unary `ExecuteC` cancel in-flight worker jobs
    /// deterministically on client HTTP/2 disconnect without spawning.
    pub fn cancel_job_sync(&self, job_id: &str, reason: &str);
}
```
- `try_assign_c_job` mirrors `try_assign_job_internal` (`state.rs:2010–2027, 2163–2185`): skip `waiter_guard.key` during fair-share simulation, and whenever returning `AllWorkersBusy` or `TenantAtCapacity` while `waiter_guard` is `Some(g)`, reset `w.woken = false` and call `wake_eligible_waiters_locked` so a woken waiter that loses a race never deadlocks or starves other waiters!
- Generalize `QueuedWaiter` with `kind: WaiterKind` (`WaiterKind::Rust(...) | WaiterKind::C { target_triple: String, language: String }`) so `wake_eligible_waiters_locked` wakes both Rust and C waiters fairly under the exact same `wait_queue`, `tenant_queued_waiters`, and `tenant_active_jobs` caps.
- **Reuse existing `state.finish_job(session_id: u64, job_id: &str, event: JobEvent)` (`state.rs:3084`)** — do NOT duplicate it into a session-less `finish_c_job`! `finish_job` already enforces `session_id` ownership, releases the worker slot, decrements `tenant_active_jobs`, wakes waiters, and delivers `JobEvent::CCompleted`.

2. In `src/coordinator/service.rs`:
- Wire `WorkerToCoordinator::Msg::CJobCompleted(done)` in `worker_session` (`service.rs:6245–6410`): call `state.touch_worker_liveness(&worker_id, session_id);`, then if `let Some(result) = done.result`, call `state.finish_job(session_id, &done.job_id, JobEvent::CCompleted { result, inline_object: done.inline_object, duration_ms: done.duration_ms, embeds_canonical_path: done.embeds_canonical_path })`, else call `state.finish_job(session_id, &done.job_id, JobEvent::Failed("worker sent CJobCompleted without result".to_string()))` (matching `JobCompleted` at `service.rs:6326–6339` so malformed replies trigger attempt-0 retry!).
- Implement `ExecutionService::execute_c(&self, request: Request<ExecuteCRequest>) -> Result<Response<ExecuteCResponse>, Status>`:
  1. **Auth & Policy (strictly D13-7 — NO `AuthRole::Prewarmer`!):** `extract_principal(&request)?`, `require_roles(&principal, &[AuthRole::Legacy, AuthRole::Tenant], "ExecutionService/ExecuteC")?`, `require_not_suspended(&principal)?`, `register_principal_cas_quota(&self.state, &principal)`. (Excluding `AuthRole::Prewarmer` guarantees preprocessed Apple SDK headers and remote C objects can NEVER enter `PUBLIC_NAMESPACE` in `cas-visibility.db` or `c_action_cache`.)
  2. **Validation:** `validate_execute_c_request(&req)` → `Status::invalid_argument` on error.
  3. **Input ingestion & CAS pin:**
     - If `req.inline_preprocessed` is `Some(inline)`: call `decode_inline_blob(inline, MAX_INLINE_INPUT_FILE_BYTES)` (owned), verify decoded `(digest, bytes)` matches `req.preprocessed_digest` & `req.preprocessed_size_bytes`, write via `put_bytes_and_pin`, `record_visibility_blob_status(&self.state, ns, &req.preprocessed_digest, req.preprocessed_size_bytes)?`, `post_record_visibility_quota_check`.
     - Else: verify `is_digest_visible_to(&self.state, ns, &req.preprocessed_digest)` and `state.cas.pin_with_size(&CasBlobKey::new(req.preprocessed_digest.clone(), false), CAS_PIN_GRACE)` matches `req.preprocessed_size_bytes`; if missing/invisible, return `Ok(ExecuteCResponse { fallback_reason: "missing_preprocessed_blob".into(), ..Default::default() })`.
     - Pin in session lease (`pin_digests_for_session_in`).
  4. **Tenant-private `shardc-cc-remote-v1` cache lookup (ONLY in `ns`, NEVER `PUBLIC_NAMESPACE`!):**
     - Collect `distinct_clangs = state.distinct_online_clang_infos(&access, &req.target_triple, &req.language)`.
     - If `distinct_clangs.is_empty()`: return `Ok(ExecuteCResponse { fallback_reason: "no_matching_clang_worker".into(), ..Default::default() })`.
     - Let `max_pin_bytes = principal_max_pin_bytes(&principal);` (`service.rs:185`).
     - If `!req.no_cache && self.state.config.max_cached_c_object_bytes > 0`:
       - For each `clang_info` in `&distinct_clangs`: compute `key = compute_remote_c_action_key(&req, clang_info)` and call `try_lookup_c_object_in(&self.state, ns, ns, &req.session_id, max_pin_bytes, &key).await?` (6 exact arguments — `hit_ns = ns, caller_ns = ns`, never `"public"`!).
       - On hit: record `state.usage.record_c_ac_hit(ns)` and return `Ok(ExecuteCResponse { cache_hit: true, result: Some(res), inline_object, worker_clang_version: clang_info.clang_version.clone(), ..Default::default() })`!
       - On miss: record `state.usage.record_c_ac_miss(ns)`.
  5. **Dispatch loop (`attempt in 0..=1`, with `CancelCJobOnDrop` RAII guard calling `state.cancel_job_sync(&job_id, "client disconnected")` on drop!):**
     - Wait up to `queue_wait_ms` via `try_assign_c_job(..., waiter_guard.as_ref())` + `enqueue_c_waiter` (honoring `local_idle_slots > 0 && !req.prefer_remote_queue` → `fallback_reason: "try_local"`, wait queue full → `fallback_reason: "worker_queue_full"`, and on wake checking `waiter_guard.as_ref().is_some_and(QueueWaiterGuard::is_canceled) || self.state.is_tenant_suspended(ns)` → `Err(Status::permission_denied("tenant account suspended"))` matching `run_execute_task` at `service.rs:5551–5559`).
     - Compute `remote_key = compute_remote_c_action_key(&req, &assigned.worker_clang)` using the **assigned** worker's `ClangToolchainInfo`.
     - Authorize worker CAS download of `req.preprocessed_digest` via `state.authorize_worker_digests(...)` (`WorkerDigestLease`).
     - Send `CoordinatorToWorker::Msg::AssignCJob(AssignCJob { job_id, request: Some(req.clone()) })`.
     - Await `assigned.event_rx.recv()`:
       - `JobEvent::CCompleted { result, inline_object, duration_ms, embeds_canonical_path }`:
         - Disarm `CancelCJobOnDrop`.
         - Record usage (`state.usage.record_job(ns, result.exit_code != 0 || embeds_canonical_path, duration_ms, duration_ms)`).
         - If `embeds_canonical_path`: do NOT cache; return `Ok(ExecuteCResponse { fallback_reason: "embeds_canonical_path".into(), worker_clang_version, duration_ms, ..Default::default() })`.
         - If `result.exit_code != 0`: do NOT cache; return `Ok(ExecuteCResponse { result: Some(result), worker_clang_version, duration_ms, ..Default::default() })`.
         - If `result.exit_code == 0`:
           - Validate `result.object_file` (`crate::worker::codegen_plugin::is_safe_filename`, `CasStore::validate_digest`, `!is_executable`, `size_bytes <= validate::MAX_REMOTE_C_OBJECT_BYTES`). If invalid → do NOT cache or grant visibility; return `Ok(ExecuteCResponse { fallback_reason: "unverified_worker_output".into(), worker_clang_version, duration_ms, ..Default::default() })`.
           - If `inline_object` is `Some(ref inline)`: decode `decode_inline_blob(inline.clone(), MAX_INLINE_OUTPUT_FILE_BYTES)` (cloning so `inline_object` can be returned in `ExecuteCResponse`!), verify digest & size match `obj`, store in CAS via `put_bytes_and_pin`, record worker upload provenance + caller `ns` visibility + `post_record_visibility_quota_check`. On mismatch/error → return `Ok(ExecuteCResponse { fallback_reason: "unverified_worker_output".into(), .. })`.
           - Else: verify worker output provenance (`verify_worker_output_provenance`) + `state.cas.pin_with_size(&CasBlobKey::new(obj.digest.clone(), false), CAS_PIN_GRACE)` matching `obj.size_bytes`; on failure → do NOT cache or grant visibility; return `Ok(ExecuteCResponse { fallback_reason: "unverified_worker_output".into(), worker_clang_version, duration_ms, ..Default::default() })`. Otherwise record caller `ns` visibility + `post_record_visibility_quota_check`.
           - Pin in caller's session lease (`pin_digests_for_session_in`).
           - If `!req.no_cache && self.state.config.max_cached_c_object_bytes > 0 && obj.size_bytes <= self.state.config.max_cached_c_object_bytes && result.stdout.len() <= MAX_C_OBJECT_STDIO_BYTES && result.stderr.len() <= MAX_C_OBJECT_STDIO_BYTES`: write strictly to **`state.action_cache.put_c_object_in(ns, &remote_key, &result)`**.
           - Return `Ok(ExecuteCResponse { cache_hit: false, result: Some(result), inline_object, worker_clang_version, duration_ms, ..Default::default() })`.
       - `JobEvent::Failed(_)` / channel close: retry once on `attempt == 0` excluding the failed worker; else return `Ok(ExecuteCResponse { fallback_reason: "worker_execution_failed".into(), ..Default::default() })`.

**Steps:**
1. Extend `WorkerSessionEntry`, `JobEvent`, `QueuedWaiter`, `cluster_status_for_principal`, and scheduling/completion methods in `src/coordinator/state.rs`.
2. Wire `CJobCompleted` and implement `ExecutionService::execute_c` (with `CancelCJobOnDrop` RAII guard, provenance verification, `cas-visibility.db` enforcement, and strictly tenant-private `shardc-cc-remote-v1` caching) in `src/coordinator/service.rs`.
3. Add unit tests for worker matching, anonymized `ClusterStatus` clang grouping, tenant-private cache isolation, and client-disconnect cancellation.

**Tests:**
- In `src/coordinator/state.rs`:
  - `worker_clang_capability_matches_target_and_language_and_survives_tenant_anonymization`
- In `src/coordinator/service.rs`:
  - `execute_c_uses_tenant_private_remote_key_and_rejects_unverified_blob_provenance`
  - `execute_c_client_drop_cancels_in_flight_worker_job`

**Done when:**
- On `big-server-vm`: `cargo test --lib coordinator::state && cargo test --lib coordinator::service && cargo clippy --all-targets -- -D warnings` pass with 0 warnings.

**Commit:**
`feat(coordinator): implement ExecuteC RPC, clang worker scheduling, and tenant-private shardc-cc-remote-v1 cache`

---

## Phase 13c.4 — Client `xcrun` Shim Resolution, macOS/Obj-C `cc_wrap`, Daemon `ExecuteC` & Silent Local Fallback

*(Runs in parallel with Phases `13c.2` and `13c.3` after `13c.1` merges!)*

**Goal:** Fix macOS `/usr/bin/cc` shim identity via `xcrun --find`, teach `cc_wrap.rs` to classify `-isysroot`, `.m`/`.mm`, `-arch arm64`, `--target`, and macOS deployment targets, add `DaemonClient::execute_c_remote` + clang capability query in `daemon.rs`, and wire transparent local fallback on any remote C error.

**Edit:**
- `src/client/cc_wrap.rs`
- `src/client/daemon.rs`
- `src/client/cargo_cmd.rs`
- `tests/m8c1_cc_action_cache_e2e.rs`

**Contracts:**

1. In `src/client/daemon.rs`:
- Define a `serde`-serializable UDS wire struct (prost `proto::ExecuteCRequest` does NOT implement `serde::Serialize`/`Deserialize`!) and pass `preprocessed_path: PathBuf` over UDS (matching `PutCObject { object_path }` so 16–64 MiB preprocessed TUs never blow up `MAX_UDS_FRAME_BYTES` JSON framing!):
```rust
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SerializedExecuteCRequest {
    pub protocol_version: u32,
    pub target_triple: String,
    pub deployment_target: String,
    pub language: String,
    pub compile_flags: Vec<String>,
    pub preprocessed_digest: String,
    pub preprocessed_size_bytes: u64,
    pub output_rel_path: String,
    pub no_cache: bool,
    pub local_idle_slots: u32,
    pub prefer_remote_queue: bool,
}

#[derive(Debug)]
pub enum ExecuteCRemoteOutcome {
    Completed {
        hit: CObjectHitOutcome,
        cache_hit: bool,
    },
    Fallback(String),
}

// In DaemonRequest:
HasClangWorker {
    coordinator_url: String,
    target_triple: String,
    language: String,
},
ExecuteCRemote {
    coordinator_url: String,
    request: SerializedExecuteCRequest,
    preprocessed_path: PathBuf,
    staging_dir: PathBuf,
},

// In DaemonResponse:
ClangWorkerAvailable {
    available: bool,
},
ExecuteCRemoteResult {
    cache_hit: bool,
    exit_code: i32,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    staged_path: Option<PathBuf>,
    digest: Option<String>,
    size_bytes: u64,
    fallback_reason: Option<String>,
},
```
- Add `execute_c_unsupported: std::sync::Mutex<HashMap<String, u64>>` to `DaemonState` (update **all 5** `DaemonState { ... }` initializers in `src/client/daemon.rs` at L3758, L11194, L11305, L11490, L12467, and clear in `evict_channel` at L2682).
- Add `DaemonClient` methods:
```rust
pub async fn has_clang_worker(
    &self,
    coordinator_url: &str,
    target_triple: &str,
    language: &str,
) -> anyhow::Result<bool>;

pub async fn execute_c_remote(
    &self,
    coordinator_url: &str,
    request: &crate::proto::ExecuteCRequest,
    preprocessed_bytes: &[u8],
    staging_dir: &Path,
) -> anyhow::Result<ExecuteCRemoteOutcome>;
```
- Daemon client + handler details:
  - `DaemonClient::execute_c_remote`: resolves `staging_dir` against `std::env::current_dir()` if relative (ensuring an absolute `preprocessed_path` over UDS!), creates `staging_dir` if needed, writes `preprocessed_bytes` to a `tempfile::NamedTempFile::new_in(&abs_staging_dir)` (automatically unlinked on drop when `execute_c_remote` returns), converts `request` to `SerializedExecuteCRequest`, sends `DaemonRequest::ExecuteCRemote { coordinator_url, request, preprocessed_path, staging_dir: abs_staging_dir }`, and maps `ExecuteCRemoteResult` to `ExecuteCRemoteOutcome::Completed { hit: CObjectHitOutcome { ..., uds_claim_guard }, cache_hit }` or `ExecuteCRemoteOutcome::Fallback(reason)`.
  - `HasClangWorker`: checks `state.resolve_cluster_host_snapshot(&coordinator_url)` (`snap.workers` matching `w.clang` with `target_triple` and `language`) — reuses existing 15s cached cluster snapshot!
  - `ExecuteCRemote`:
    - Uses negative-cache `execute_c_unsupported` on `Code::Unimplemented` (just like `c_object_cache_unsupported`, cleared on `evict_channel`).
    - If `req.preprocessed_size_bytes <= MAX_INLINE_INPUT_FILE_BYTES as u64`: reads `preprocessed_path` and attaches `inline_preprocessed = Some(encode_inline_blob(req.preprocessed_digest.clone(), bytes))`.
    - Else: calls `CasService::FindMissingBlobs` and streams `preprocessed_path` via existing `spawn_stream_encode_file_chunks` (`src/cas.rs:1203`, called at `daemon.rs:5471`) → `cas_pool.next_client().upload_blob(...)` (with `UploadPriority::Foreground`) before calling `ExecutionService::ExecuteC`.
    - On `fallback_reason == "missing_preprocessed_blob"`, retries upload + `ExecuteC` once.
    - On `exit_code == 0` with `Some(obj)` and empty `fallback_reason`: stages `.o` atomically (inline decode via `decode_inline_blob(inline, MAX_INLINE_OUTPUT_FILE_BYTES)` or `download_verified_blob_to_file` via `cas_pool`) into `staging_dir/.mr-stage-...` with `StagedFilesGuard` + `wait_for_uds_eof` (exact same safety model as `handle_get_c_object`!).
    - On non-zero `exit_code` or non-empty `fallback_reason`: returns `ExecuteCRemoteResult { fallback_reason: Some(...), .. }` cleanly without staging.

2. In `src/client/cc_wrap.rs`:
- **macOS `xcrun` shim resolution (`resolve_macos_xcrun_compiler`):**
  - Keep `pub async fn probe_compiler_identity(config: &Config, real_compiler: &Path, language_mode: &str, cwd: &Path)` signature unchanged! Derive the `xcrun --find` tool name (`"clang++"` when `real_compiler.file_name()` is `"c++"`/`"clang++"` or `language_mode` is `"c++"`/`"objective-c++"`, else `"clang"`) inside `resolve_macos_xcrun_compiler(real_compiler: &Path, language_mode: &str) -> PathBuf`.
  - When `cfg!(target_os = "macos")` and `should_resolve_via_xcrun(real_compiler)` is true (`/usr/bin/cc`, `/usr/bin/c++`, `/usr/bin/clang`, or `/usr/bin/clang++`), run `xcrun --find <tool>` and pass the resolved real binary path **only into `compiler_probe_cache_key`** (falling back to `real_compiler` if `xcrun` fails, and keeping `real_compiler` for `-E` and local compile because Apple's `/usr/bin/cc` shim automatically injects default `SDKROOT` when unset whereas invoking Xcode's inner `clang` directly without `SDKROOT` fails to locate SDK headers!). Factor `should_resolve_via_xcrun(path: &Path) -> bool` as a platform-independent helper so it is unit-tested on Linux!
- **Add `"--target"` to BOTH `SEPARATE_VALUE_FLAGS` (`cc_wrap.rs:36–65`) and `NON_STRIPPED_VALUE_FLAGS` (`cc_wrap.rs:87–89`)** so 2-token `--target <val>` does not drop `<val>` in `normalize_compile_flags_and_placeholders` and corrupt `shardc-cc-key-v1`!
- **Extend `CcInvocation`:**
```rust
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CcInvocation {
    pub input_path: PathBuf,
    pub output_path: PathBuf,
    pub language_mode: String,          // "c" | "c++" | "objective-c" | "objective-c++"
    pub depfile_path: Option<PathBuf>,
    pub has_mt_or_mq: bool,
    pub debuginfo_enabled: bool,
    pub explicit_target: Option<String>, // from -target / --target
    pub explicit_arch: Option<String>,   // single -arch <val>; multiple -arch -> PassThrough!
    pub deployment_target: Option<String>, // normalized macOS min version, e.g. "14.0"
}
```
- **Extend `classify_cc_args`:**
  - Accept `-isysroot <path>` / `-isysroot<path>` (remove from `is_rejected_flag`; add `"-isysroot"` to `STRIPPED_VALUE_FLAGS` so it stays in `build_preprocess_args` for local `-E` and is stripped from post-preprocess flags!). Update existing unit test assertions at `cc_wrap.rs:1263–1270` and `1298–1299` that previously asserted `-x objective-c` and `-isysroot` returned `PassThrough`.
  - Accept `.m` (`"objective-c"`) and `.mm` (`"objective-c++"`) extensions alongside `.c`/`.cc`/`.cpp`/`.cxx`/`.C` (updating the extension→language inference branch at `cc_wrap.rs:419–425`); accept `-x objective-c` and `-x objective-c++`.
  - **Ordering requirement:** Handle `-arch <val>`, `-target <val>`, and `--target <val>` **BEFORE** `if SEPARATE_VALUE_FLAGS.contains(&arg)` (`cc_wrap.rs:367`), otherwise `SEPARATE_VALUE_FLAGS` consumes them without recording `explicit_arch`/`explicit_target`!
    - If `-arch` is seen more than once (e.g., `-arch arm64 -arch x86_64`), return `PassThrough("universal multi-arch build")`; if seen once, store in `inv.explicit_arch`.
    - Handle `--target=<val>`, `-target <val>`, and `--target <val>`, storing in `inv.explicit_target`.
  - Extract macOS deployment target from `-mmacosx-version-min=<ver>`, `-mmacos-version-min=<ver>`, `-mtargetos=macos<ver>` (ONLY when `<ver>` strictly matches a pure dotted numeric version with no `-simulator` or other suffix — never match `-mtargetos=ios*`, `-mtargetos=tvos*`, `-mtargetos=watchos*`, or `-mtargetos=macos*-simulator`!), or `env.get("MACOSX_DEPLOYMENT_TARGET").map(|s| s.trim()).filter(|s| !s.is_empty())` (CLI flag takes precedence over env; track whether deployment target came from a Darwin-only CLI flag vs env).
  - Keep rejecting `.s`/`.S`, `-include-pch`, `-fmodules*`, `@rsp`, `-E`, `-S`, `-M`, `-MM`, `-MD/-MMD` without `-MF`, and `__DATE__`/`__TIME__`/`__TIMESTAMP__`.
- **Target triple & remote compile flags builder (`build_remote_c_request`):**
  - Return `None` immediately if any non-macOS Apple deployment env var (`IPHONEOS_DEPLOYMENT_TARGET`, `TVOS_DEPLOYMENT_TARGET`, `WATCHOS_DEPLOYMENT_TARGET`) is non-empty in `env`.
  - Resolve canonical `(target_triple, inferred_deployment_target)`:
    - Helper `normalize_darwin_triple(raw: &str) -> Option<(&'static str, Option<String>)>`: matches `(arm64|aarch64)-apple-(darwin|macos|macosx)<rest>` → `"aarch64-apple-darwin"`. If suffix is `macos<ver>` / `macosx<ver>` (non-empty), extract `<ver>` directly; if suffix is `darwin<major>[.<minor>]` with `major >= 20`, convert Darwin kernel version to macOS version `format!("{}.0", major - 9)` (never pass raw Darwin kernel `23` to `-mmacosx-version-min=`!).
    - If `explicit_target` is `Some(t)`:
      - If `normalize_darwin_triple(t)` matches AND `inv.explicit_arch.as_deref().is_none_or(|a| a == "arm64" || a == "aarch64")`: `"aarch64-apple-darwin"` (reject conflicting `-target aarch64-apple-darwin -arch x86_64`!).
      - Else if `matches!(t, "x86_64-unknown-linux-gnu" | "aarch64-unknown-linux-gnu")` AND `inv.explicit_arch.is_none()`: use `t` (with `deployment_target = String::new()`, returning `None` if an explicit Darwin CLI deployment flag was passed).
      - Else return `None`.
    - Else if `normalize_darwin_triple(&identity.target_triple)` matches and `inv.explicit_arch.as_deref().is_none_or(|a| a == "arm64" || a == "aarch64")`: `"aarch64-apple-darwin"` (+ inferred deployment target if `inv.deployment_target` is `None`).
    - Else if `identity.target_triple` is `x86_64-*-linux-gnu` or `aarch64-*-linux-gnu` and `inv.explicit_arch.is_none()`: map to `"x86_64-unknown-linux-gnu"` / `"aarch64-unknown-linux-gnu"` (with `deployment_target = String::new()`, returning `None` if an explicit Darwin CLI deployment flag was passed).
    - Otherwise return `None` (stay local!).
  - Build `remote_compile_flags`: start from `normalize_compile_flags_and_placeholders`, and **explicitly strip**:
    - `"-c"` (CRITICAL: `normalize_compile_flags_and_placeholders` retains `"-c"`, which `validate_c_compile_flags` forbids!)
    - `"-arch"` (+ value), `"-target"` (+ value), `"--target"` (+ value), `"--target=*"`
    - `"-mmacosx-version-min=*"`, `"-mmacos-version-min=*"`, and `"-mtargetos=macos<ver>"` ONLY when `<ver>` is a pure dotted numeric version (leave any other `-mtargetos=...` such as `-mtargetos=ios17.0` or `-mtargetos=macos14.0-simulator` unstripped so `validate_c_compile_flags` rejects it and falls back locally!)
    - `"-x"` (+ value), `"-x*"`
    - `"-fdebug-prefix-map=*"`, `"-ffile-prefix-map=*"`
    - Preprocessor-only flags (`"-nostdinc"`, `"-nostdinc++"`, `"-nobuiltininc"`)
  - Pre-validate via `crate::coordinator::validate::validate_execute_c_request(&req)` — if rejected, return `None` (no wasted RPC, falls back locally cleanly!).
- **Wire remote execution into `run_cc_wrapper`:**
  - Exact `no_cache` & enablement rule:
    - `let allow_local_c_cache = config.client.cache_c_compiles && !config.client.no_cache;`
    - `let allow_remote_c = config.client.remote_c_compiles;`
    - Pass through locally at `cc_wrap.rs:1054` iff `config.client.disable || (!allow_local_c_cache && !allow_remote_c) || config.client.coordinator_url.trim().is_empty()`.
  - Flow after `normalized_pp`:
    1. If `allow_local_c_cache`: check local-key `dc.get_c_object(&coordinator_url, &local_cache_key, staging_dir)` → on hit, move & return `Ok(0)`.
    2. On local miss (or when `!allow_local_c_cache`), if `allow_remote_c`, `let Some(req) = build_remote_c_request(..., config.client.no_cache)`, and `dc.has_clang_worker(&coordinator_url, &req.target_triple, &req.language).await.unwrap_or(false)`:
       - Call `dc.execute_c_remote(&coordinator_url, &req, &normalized_pp, staging_dir)`.
       - On `Ok(ExecuteCRemoteOutcome::Completed { hit, .. })`: atomically move staged `.o` to `abs_obj_path`, forward `stdout`/`stderr`, return `Ok(0)` — do **NOT** write to local `shardc-cc-key-v1` cache (strict key separation per **D13-5**!).
       - On `Ok(ExecuteCRemoteOutcome::Fallback(reason))` or `Err(err)`: log at `tracing::debug!(reason, "remote clang compile fell back to local compiler")` (silent to user per User Decision #2!) and fall straight through to local `run_local_compile_captured` + (if `allow_local_c_cache`) local `put_c_object_with_mode`!

3. In `src/client/cargo_cmd.rs` & `tests/m8c1_cc_action_cache_e2e.rs`:
- Update `cc_cache_eligible` (`cargo_cmd.rs:1209–1213`) to:
  ```rust
  let cc_wrapper_eligible = ((config.client.cache_c_compiles && !effective_no_cache)
      || config.client.remote_c_compiles)
      && !config.client.disable
      && !config.client.coordinator_url.trim().is_empty()
      && !is_non_project_cargo_invocation(cargo_args);
  ```
  so `shardc cargo build --no-cache` and `cache_c_compiles = false` still inject `shardc-cc`/`shardc-cxx` when `remote_c_compiles = true`!
- In `tests/m8c1_cc_action_cache_e2e.rs`: add `"SHARDC_CLIENT_REMOTE_C_COMPILES"` to `SANITIZED_ENV_VARS`, and pass `.env("SHARDC_CLIENT_REMOTE_C_COMPILES", "0")` in Test 4c (`L1473`, which asserts `M8C1_ASSERT_NO_INJECTED_CC=1` when C wrapping is disabled).

**Steps:**
1. Add `SerializedExecuteCRequest`, `ExecuteCRemoteOutcome`, `HasClangWorker` / `ExecuteCRemote` UDS variants, `DaemonState.execute_c_unsupported` (updating all 5 `DaemonState` initializers & `evict_channel`), handlers (inline/CAS upload, `MissingPreprocessed` retry, `UdsClaimGuard` atomic staging), and `DaemonClient` methods in `src/client/daemon.rs`.
2. Add `should_resolve_via_xcrun` / `resolve_macos_xcrun_compiler` (probe cache key only!), add `"--target"` to `SEPARATE_VALUE_FLAGS` & `NON_STRIPPED_VALUE_FLAGS`, extend `classify_cc_args` (parsing `-arch`/`-target`/`--target` before `SEPARATE_VALUE_FLAGS` and updating existing `-x objective-c`/`-isysroot` test assertions), implement `build_remote_c_request` (stripping `"-c"`, checking `explicit_arch` compatibility, and normalizing Darwin/macOS triples), and wire remote `ExecuteC` + silent local fallback in `src/client/cc_wrap.rs`.
3. Update `cc_wrapper_eligible` in `src/client/cargo_cmd.rs` and Test 4c / `SANITIZED_ENV_VARS` in `tests/m8c1_cc_action_cache_e2e.rs`.
4. Add comprehensive unit tests in `src/client/cc_wrap.rs` and `src/client/daemon.rs` (explicitly asserting `validate_execute_c_request(&req).is_ok()` in `build_remote_c_request_*`).

**Tests:**
- In `src/client/cc_wrap.rs`:
  - `should_resolve_via_xcrun_detects_apple_usr_bin_shims_only`
  - `classify_cc_args_accepts_isysroot_objc_single_arch_and_rejects_universal_pch_modules`
  - `build_remote_c_request_translates_darwin_arch_and_deployment_target_and_strips_isysroot`
- In `src/client/daemon.rs`:
  - `daemon_has_clang_worker_and_execute_c_remote_stages_and_handles_fallback`

**Done when:**
- On `big-server-vm`: `cargo test --lib client::cc_wrap && cargo test --lib client::daemon && cargo clippy --all-targets -- -D warnings` pass with 0 warnings.

**Commit:**
`feat(client): add macOS xcrun/Obj-C cc_wrap support, ExecuteC daemon client, and silent local fallback`

---

## Phase 13c.5 — Real-`clang` End-to-End Tests (Mach-O arm64, Linux, Dialect Fallback & Multi-Tenant Isolation)

**Goal:** Add a full integration test suite executing real `clang` (LLVM 21 on `big-server-vm`) inside an in-process Coordinator, Linux worker, and client daemon across Apple Silicon Mach-O C/C++/Objective-C compilation, Linux C compilation, remote cache hit/separation, dialect fallback, and multi-tenant isolation.

**Edit:**
- `tests/m13c_remote_clang_e2e.rs` *(new)*

**Tests (exact named tests in `tests/m13c_remote_clang_e2e.rs`, gated `#![cfg(all(target_os = "linux", target_env = "gnu"))]`):**
1. `m13c_e2e_remote_clang_compiles_arm64_macho_c_cpp_objc_and_hits_remote_cache`:
   - Starts in-process `CoordinatorState::open` + `serve_coordinator_on_listener`, a real Linux worker (`run_worker_with_shutdown` discovering real host `clang` on `big-server-vm`), and an in-process daemon (`run_daemon_with_shutdown`).
   - Verifies worker advertises `ClangToolchainInfo` (`clang_version >= 19`, `aarch64-apple-darwin` & host Linux target, all 4 languages) and `daemon.has_clang_worker(..., "aarch64-apple-darwin", "objective-c")` returns `true`.
   - Dispatches real preprocessed C, C++, and Objective-C TUs targeting `aarch64-apple-darwin` (`deployment_target = "14.0"`):
     - Verifies each produces a valid 64-bit LE arm64 Mach-O `MH_OBJECT` (`[0xcf, 0xfa, 0xed, 0xfe]`, `CPU_TYPE_ARM64`, `MH_OBJECT`) with zero `/__shardc__` canonical path leaks.
     - Verifies a second identical `ExecuteC` call hits `cache_hit = true` in `c_action_cache` without executing a second worker job.
   - Dispatches a native Linux C TU (`host_triple`) and verifies valid ELF `ET_REL` output.
2. `m13c_e2e_remote_clang_dialect_error_and_path_leak_fall_back_cleanly`:
   - Dispatches a preprocessed TU with a deliberate `#error "apple_only_extension"` directly via `ExecuteC` (non-zero exit) and verifies `ExecuteC` returns non-zero without polluting `c_action_cache`.
   - Dispatches a preprocessed TU with an exported function referencing `"/__shardc__/in/leak.i"` (`const char *shardc_leak(void) { return "/__shardc__/in/leak.i"; }`, so `-O2` cannot dead-strip it) and verifies the worker's Mach-O `path_leak` scanner catches it, Coordinator returns `fallback_reason == "embeds_canonical_path"`, and `c_action_cache` is NOT populated.
   - Exercises `run_cc_wrapper`'s silent local fallback end-to-end by compiling that `"/__shardc__/in/leak.i"` `.c` file through `run_cc_wrapper`: local `-E` succeeds, remote `ExecuteC` returns `embeds_canonical_path`, and `run_cc_wrapper` silently falls back to local `cc` to produce a valid `.o` and exit `0`.
3. `m13c_e2e_remote_clang_multi_tenant_cas_and_ac_isolation`:
   - Spins up an ephemeral TLS `--multi-tenant` Coordinator with `tenant-a`, `tenant-b`, and `worker` tokens (matching `tests/m11_prewarm_and_cross_glibc_e2e.rs`, starting the worker with `sandbox_mode = "linux-ns"` when `bwrap` is available or setting `require_sandboxed_workers = Some(false)` otherwise).
   - Step 1: Runs `ExecuteC` for `tenant-a` (caching preprocessed input digest `P` and Mach-O `.o` digest `O` under `tenant-a`'s private `c_action_cache` + `cas-visibility.db`).
   - Step 2 (**BEFORE** `tenant-b` submits `inline_preprocessed` or runs `ExecuteC` — critical because deterministic PoP grants visibility after execution!): asserts `tenant-b`'s `FindMissingBlobs([P, O])` reports both `P` and `O` missing, `tenant-b`'s `DownloadBlob(P)` and `DownloadBlob(O)` fail with `Code::NotFound`, and `tenant-b`'s `ExecuteC` referencing `P` with `inline_preprocessed: None` returns `fallback_reason == "missing_preprocessed_blob"`.
   - Step 3: Runs `tenant-b`'s `ExecuteC` with `inline_preprocessed: Some(...)` for the identical TU and asserts `cache_hit == false` (must execute its own job; zero cross-tenant AC hit).

**Done when:**
- On `big-server-vm`:
  - `cargo test --test m13c_remote_clang_e2e`
  - `cargo test --test m8c1_cc_action_cache_e2e`
  - `cargo test --lib -- --skip codegen_plugin_builds_embedded_source_on_local_nightly_if_present`
  - `cargo clippy --all-targets -- -D warnings`
- Locally:
  - `bash scripts/test_packaging.sh`

**Commit:**
`test(m13c): add E2E tests for remote clang Mach-O C/C++/Obj-C compilation, path leaks, fallback, and tenant isolation`
