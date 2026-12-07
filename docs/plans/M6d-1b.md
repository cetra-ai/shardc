# Milestone 6d-1b — End-to-End `CLIENT_VIRTUAL_SYSROOT` `ld.lld` Linking

## Summary

Milestone 6d-1b integrates the compiled Milestone 6d-1a foundations (`src/elf_stub.rs`, `src/client/linker_script.rs`, `src/client/sysroot.rs`) end-to-end across protocol, Coordinator, Worker, and Client so that any Linux `x86_64`/`aarch64` worker with `rust-lld` (or `ld.lld`) can remotely link runnable `--crate-type bin`, `--test`, and `--crate-type proc-macro` artifacts targeting an older-glibc client without requiring `worker_glibc <= client_glibc` or matching worker host libraries.

The plan runs in **6 small, focused phases across 4 waves** (with 3-way parallelism in Wave 2):
1. **Phase `6d-1b.1`:** Additive proto3 `ToolchainInfo.supports_sysroot_lld_linking = 8`, `Config::worker_bin_dir()`, and mechanical updates to all 36 `ToolchainInfo` struct literals.
2. **Wave 2 (3 parallel phases with disjoint Edit lists):**
   - **Phase `6d-1b.2`:** Coordinator `ClientVirtualSysroot` scheduling (`worker_matches_spec`, `wait_queue`, `auto_install_targets`) and `"sysroot"` `TreeBundle` manifest validation.
   - **Phase `6d-1b.3`:** Worker `rust-lld`/`ld.lld` probing & OR-aggregation, `"sysroot"` sandbox extraction, internal `many-rusts-lld-driver` (`argv[0]` dispatch before Tokio runtime), and `executor.rs` / `runner.rs` `ClientVirtualSysroot` execution + `linked_glibc` recording.
   - **Phase `6d-1b.4`:** Client daemon `ClusterCapabilities::{has_sysroot_lld_worker, min_native_linking_glibc}`, lazy per-target `BaseSysrootBundle` cache (`GetBaseSysroot`), `InputSource::InMemory`, and `linked_glibc` compatibility checks.
3. **Wave 3 (Phase `6d-1b.5`):** Client `wrap.rs` artifact-aware mode precedence (`bin`/`--test` prefers `CLIENT_VIRTUAL_SYSROOT`; `proc-macro` prefers `WORKER_NATIVE_LIBC` iff `min_native_linking_glibc <= client_glibc`, else `CLIENT_VIRTUAL_SYSROOT`), `"sysroot"` attachment on daemon & direct paths, and M6c E2E proxy updates so M6c tests keep testing `WORKER_NATIVE_LIBC` explicitly.
4. **Wave 4 (Phase `6d-1b.6`):** Milestone 6d-1 E2E test suite (`tests/m6d1_sysroot_lld_e2e.rs`).

## Prerequisites

- `main` at `063cb3e` (Milestone 6d-1a merged; `src/elf_stub.rs`, `src/client/linker_script.rs`, `src/client/sysroot.rs` compiled and verified; 362+ tests + clippy green).
- All Rust builds, `cargo clippy`, and `cargo test` commands run remotely on `precision-5770-vm` (never locally on `ragnarok`).

## Read first

- `docs/DESIGN_BWOB.md` §3.2.E, §4, §6 (`Milestone 6d-1`).
- `src/client/sysroot.rs` (`SysrootMetadata`, `BaseSysrootBundle`, `load_sysroot_metadata`, `build_client_base_sysroot`).
- `src/coordinator/state.rs` (`worker_matches_spec`, `try_assign_job_for_waiter` `auto_install_targets`), `src/coordinator/service.rs` (`validate_input_manifest`, `should_skip_action_cache`).
- `src/worker/toolchain.rs` (`DiscoveredToolchain`, `probe_rustc_binary`, `merge_into_existing`), `src/worker/runner.rs` (`aggregate_toolchain_infos`, `find_matching_toolchain`), `src/worker/sandbox.rs`, `src/worker/executor.rs`.
- `src/client/daemon.rs` (`ClusterCapabilities`, `ClusterHostSnapshot`, `DaemonState`, `InputSource`, `collect_unique_input_sources`, `upload_missing_blobs_from_paths`, `linked_glibc_compatible_for_request`).
- `src/client/wrap.rs` (`run_wrap_inner`, `try_remote_execute`) and `tests/m6c_remote_linking_e2e.rs`.

## What it is, and what it is not

**What it is:**
- End-to-end `LinkMode::ClientVirtualSysroot` linking for native Linux glibc `bin`, `--test`, and `proc-macro` crates using the Milestone 6d-1a Client Base Sysroot `TreeBundle` and an internal `many-rusts-lld-driver` invoking `rust-lld` / `ld.lld --sysroot=<sandbox>/sysroot` with zero host `/usr/lib` paths.
- Artifact-aware mode precedence over Milestone 6c (`bin`/`--test` prefers `CLIENT_VIRTUAL_SYSROOT`; `proc-macro` prefers `WORKER_NATIVE_LIBC` when `worker_glibc <= client_glibc` workers exist, else `CLIENT_VIRTUAL_SYSROOT`).
- ABI-safe Action Cache sharing for `CLIENT_VIRTUAL_SYSROOT` `proc-macro` crates (keyed by `link_mode = 2` + `sysroot` `TreeBundle` digest, with `ActionResult.linked_glibc = Some(client_glibc)`).

**What it is not (deferred to Milestone 6d-2):**
- External non-runtime system libraries (`-lssl`, `-lpq`, `-lsqlite3`, etc.), path-independent `DagStore` `-l` propagation, `sysroot/ext/<idx>/`, `bwob_max_external_static_bytes = 64 MiB`, and reactive `missing_native_libs` retry.

## Decisions this plan relies on

| ID | Summary |
|---|---|
| `DESIGN_BWOB` §3.2.E / M6d-1 | Per-toolchain `ToolchainInfo.supports_sysroot_lld_linking = 8` (OR-aggregated across duplicate sysroots and honored during worker sysroot selection); `sysroot/` sandbox path isolated from `deps/*.so` `dlopen` checks. |
| `DESIGN_BWOB` §3.2.E / M6d-1 | Internal `cc`-to-`ld.lld` thin driver (`many-rusts-lld-driver`, `argv[0]` dispatch) supporting `@<rsp>`, ignoring `-fuse-ld=*`/`-B*`/`-m64`/`-m32`/`-nodefaultlibs`, PIE/non-PIE/`-shared` CRT flavors, `--sysroot=<sandbox>/sysroot`, and zero host `/usr/lib`. |
| `DESIGN_BWOB` §3.2.E / M6d-1 | Artifact-aware mode precedence: `bin`/`--test` prefers `CLIENT_VIRTUAL_SYSROOT` over `WORKER_NATIVE_LIBC`; `proc-macro` prefers `WORKER_NATIVE_LIBC` whenever `worker_glibc <= client_glibc` workers exist, else `CLIENT_VIRTUAL_SYSROOT`. |
| `DESIGN_BWOB` §3.2.E / M6d-1 | `CLIENT_VIRTUAL_SYSROOT` `bin`/`--test` remains uncached (`no_cache = true`, `omit_output_blobs = false`); `proc-macro` is cacheable (keyed by `link_mode = 2` + `sysroot` digest in `input_manifest`, recording `ActionResult.linked_glibc = Some(client_glibc)`). |

## Versions

Zero new crate dependencies (`Cargo.toml` and `Cargo.lock` unchanged).

## Phase Dependency Graph

```text
Wave 1:   6d-1b.1 (proto + config + 36 ToolchainInfo literals)
             │
             ├──────────────────────────────┬──────────────────────────────┐
             ▼                              ▼                              ▼
Wave 2:   6d-1b.2 (Coordinator)     ||   6d-1b.3 (Worker + CLI/Driver)  || 6d-1b.4 (Client Daemon)  [PARALLEL]
             │                              │                              │
             └──────────────────────────────┴──────────────┬───────────────┘
                                                           ▼
Wave 3:                                  6d-1b.5 (Client wrap.rs + M6c E2E proxy updates)
                                                           │
                                                           ▼
Wave 4:                                  6d-1b.6 (tests/m6d1_sysroot_lld_e2e.rs)
```

**Disjoint Edit lists in Wave 2:**
- **6d-1b.2:** `src/coordinator/state.rs`, `src/coordinator/service.rs`
- **6d-1b.3:** `src/worker/lld_driver.rs` (new), `src/worker/mod.rs`, `src/cli.rs`, `src/main.rs`, `src/worker/toolchain.rs`, `src/worker/sandbox.rs`, `src/worker/executor.rs`, `src/worker/runner.rs`, `tests/m6a1_tree_bundles_e2e.rs`
- **6d-1b.4:** `src/client/daemon.rs`

---

## Phase 6d-1b.1 — Proto3 `supports_sysroot_lld_linking`, `worker_bin_dir()` & Mechanical `ToolchainInfo` Literals

**Goal:** Add additive proto3 field `ToolchainInfo.supports_sysroot_lld_linking = 8`, add `Config::worker_bin_dir()`, and update all 36 `ToolchainInfo { ... }` struct literals so the workspace compiles cleanly.

**Edit:**
- `proto/many_rusts.proto`
- `src/config.rs`
- `src/client/cargo_cmd.rs`
- `src/client/daemon.rs`
- `src/client/wrap.rs`
- `src/coordinator/service.rs`
- `src/coordinator/state.rs`
- `src/worker/runner.rs`
- `src/worker/toolchain.rs`
- `tests/m3_cluster_e2e.rs`
- `tests/m4a2_sched_opt_e2e.rs`
- `tests/m4a_perf_pipelining_e2e.rs`
- `tests/m4b_cross_compile_e2e.rs`

**Contracts:**
1. `proto/many_rusts.proto` (`ToolchainInfo`):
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
   }
   ```
2. `src/config.rs`:
   ```rust
   pub fn worker_bin_dir(&self) -> PathBuf {
       self.resolved_data_dir().join("worker").join("bin")
   }
   ```
3. All 36 `ToolchainInfo { ... }` literals across the Edit list add `supports_sysroot_lld_linking: false` (actual probing is added in Phase `6d-1b.3`).

**Steps:**
1. Add `bool supports_sysroot_lld_linking = 8;` to `ToolchainInfo` in `proto/many_rusts.proto`.
2. Add `Config::worker_bin_dir(&self) -> PathBuf` in `src/config.rs` (right next to `client_bin_dir()`).
3. Update all 36 `ToolchainInfo { ... }` struct literals across the Edit list.

**Tests:**
- Existing unit tests (`cargo test --lib config::tests`) + full compilation via `cargo clippy --all-targets -- -D warnings`.

**Done when:**
- On `precision-5770-vm`:
  - `cargo test --lib config::tests` passes.
  - `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

**Commit:** `feat(m6d-1b): add ToolchainInfo.supports_sysroot_lld_linking proto field and worker_bin_dir`

---

## Phase 6d-1b.2 — Coordinator `ClientVirtualSysroot` Scheduling & `"sysroot"` Manifest Validation

**Goal:** Enable Coordinator validation of `"sysroot"` `TreeBundle` inputs and scheduler / `wait_queue` / `auto_install_targets` matching for `LinkMode::ClientVirtualSysroot`.

**Edit:**
- `src/coordinator/state.rs`
- `src/coordinator/service.rs`

**Contracts:**
1. `src/coordinator/service.rs` (`validate_input_manifest`):
   - Update `validate_input_manifest(manifest: &[InputFile], link_mode: i32) -> Result<(), Status>` (updating its two synchronous call sites in `execute()` and `execute_shards()`, plus unit tests):
     - Allow `entry.canonical_path` in `matches!(entry.canonical_path.as_str(), "src" | "out" | "sysroot")` for `InputKind::TreeBundle` (keep existing `seen_tree_roots` overlap rejection intact).
     - When `link_mode == LinkMode::ClientVirtualSysroot as i32`, require that `manifest` contains an `InputKind::TreeBundle` entry with `canonical_path == "sysroot"` — else synchronously reject with `Err(Status::invalid_argument("CLIENT_VIRTUAL_SYSROOT requires a sysroot TreeBundle input"))`! (Prevents malformed requests from reaching workers or poisoning the `proc-macro` Action Cache without a sysroot digest!)
2. `src/coordinator/state.rs` (`worker_matches_spec`):
   - In `match crate::proto::LinkMode::try_from(link_mode)`:
     ```rust
     Ok(crate::proto::LinkMode::ClientVirtualSysroot) => {
         if !worker.supports_tree_bundles {
             return false;
         }
         crate::proto::LinkMode::ClientVirtualSysroot
     }
     Err(_) => return false,
     ```
   - Notice: for `ClientVirtualSysroot`, do **NOT** require `worker.supports_native_linking`, do **NOT** require `target_triple == host_triple`, and do **NOT** enforce `glibc_at_most(worker.glibc_version, max_worker_glibc)`! (If `deps/` has host `.so`/`.dylib`, existing `needs_glibc` + `requires_host_abi` checks still apply automatically because they are scoped strictly to `deps/`.)
   - In the `worker.toolchains.iter().any(|tc| ...)` predicate, add:
     ```rust
     && (parsed_link_mode != crate::proto::LinkMode::ClientVirtualSysroot
         || tc.supports_sysroot_lld_linking)
     ```
   - `matches_requirements` and `waiter_matches_worker` both delegate to `worker_matches_spec`, so `wait_queue` and immediate assignment automatically stay 100% consistent!
3. `src/coordinator/state.rs` (`try_assign_job_for_waiter` `auto_install_targets` loop):
   - In `match crate::proto::LinkMode::try_from(req.link_mode)`:
     ```rust
     Ok(crate::proto::LinkMode::ClientVirtualSysroot) => {
         if !w.supports_tree_bundles {
             continue;
         }
         if !w.toolchains.is_empty()
             && !w.toolchains.iter().any(|tc| tc.supports_sysroot_lld_linking)
         {
             continue;
         }
     }
     Err(_) => continue,
     ```
4. `src/coordinator/service.rs` (`should_skip_action_cache` & `try_lookup_single_key`):
   - `should_skip_action_cache` ALREADY allows `ClientVirtualSysroot` `proc-macro` crates (`mode != None && !request_is_proc_macro` returns `true` for `bin`/`test`, and `mode == WorkerNativeLibc && max_worker_glibc.is_none()` only gates `WorkerNativeLibc`).

**Steps:**
1. Update `validate_input_manifest(manifest, link_mode)` and its call sites in `execute()` / `execute_shards()` (and tests) in `src/coordinator/service.rs` to allow `"sysroot"` for `InputKind::TreeBundle` and require a `"sysroot"` `TreeBundle` entry when `link_mode == LinkMode::ClientVirtualSysroot as i32`.
2. Update `worker_matches_spec` and `auto_install_targets` in `src/coordinator/state.rs` for `LinkMode::ClientVirtualSysroot`.
3. Update existing test in `src/coordinator/service.rs` (around line 7446, which previously expected `ClientVirtualSysroot` to return `NoEligibleWorker` on a worker with `supports_sysroot_lld_linking: false` — keep that negative assertion AND add positive coverage when `supports_sysroot_lld_linking: true` and `worker_glibc > client_glibc`!).

**Tests:**
- `coordinator::service::tests::client_virtual_sysroot_scheduling_manifest_and_proc_macro_cache`:
  - Accepts `InputKind::TreeBundle` with `canonical_path == "sysroot"` (and rejects overlapping `"sysroot/lib/libc.so"` regular file and `ClientVirtualSysroot` without a `"sysroot"` bundle).
  - Matches a worker with `supports_tree_bundles: true`, `supports_sysroot_lld_linking: true`, and `glibc = 2.99` for a client with `glibc = 2.31` (and does NOT match a worker with `supports_sysroot_lld_linking: false` or `supports_tree_bundles: false`).
  - Triggers `auto_install_targets` for an eligible `supports_tree_bundles + supports_sysroot_lld_linking` worker (and skips workers without `supports_sysroot_lld_linking`).
  - Verifies `ClientVirtualSysroot` `proc-macro` is cacheable and keyed by sysroot digest (different sysroot digest misses AC), while `ClientVirtualSysroot` `bin` skips AC.

**Done when:**
- On `precision-5770-vm`:
  - `cargo test --lib coordinator::` passes.
  - `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

**Commit:** `feat(m6d-1b): enable Coordinator ClientVirtualSysroot scheduling and sysroot manifest validation`

---

## Phase 6d-1b.3 — Worker `lld` Probe, `"sysroot"` Sandbox, `many-rusts-lld-driver` & Executor Integration

**Goal:** Probe `rust-lld`/`ld.lld` per worker toolchain, allow `"sysroot"` `TreeBundle` extraction in worker sandboxes, implement the internal `many-rusts-lld-driver` (`argv[0]` dispatch), and wire `LinkMode::ClientVirtualSysroot` execution + `linked_glibc` reporting in `executor.rs` and `runner.rs`.

**Edit:**
- `src/worker/lld_driver.rs` (new)
- `src/worker/mod.rs`
- `src/cli.rs`
- `src/main.rs`
- `src/worker/toolchain.rs`
- `src/worker/sandbox.rs`
- `src/worker/executor.rs`
- `src/worker/runner.rs`
- `tests/m6a1_tree_bundles_e2e.rs`

**Contracts:**

1. `src/worker/mod.rs`: add `pub mod lld_driver;` and export `pub use runner::{run_worker, run_worker_with_shutdown, run_worker_with_shutdown_with_driver_exe};`.

2. `src/cli.rs` & `src/main.rs`:
   - Add `LldDriver { args: Vec<String> }` variant to `Invocation` in `src/cli.rs` (update the 10 exhaustive `match` arms in `src/cli.rs` tests at lines `163, 178, 205, 243, 258, 268, 280, 311, 353, 370`).
   - In `parse_invocation(raw_args, wrapper_mode_env)`: check `argv[0]` basename `Some("many-rusts-lld-driver")` right alongside `Some("many-rusts-rustdoc")` **BEFORE** `wrapper_mode_env` and `Cli::try_parse_from`, returning `Ok(Invocation::LldDriver { args: raw_args[1..].to_vec() })`.
   - In `src/main.rs` (`run()`): match `Invocation::LldDriver { args }` synchronously **BEFORE** `init_tracing` and `tokio::runtime::Builder`, returning `Ok(many_rusts::worker::lld_driver::run_lld_driver_from_env(&args))` so `main()` exits cleanly with flushed stdio and zero Tokio runtime overhead!

3. `src/worker/lld_driver.rs` public API & exact translation rules:
   ```rust
   pub const ENV_LLD_BIN: &str = "MANY_RUSTS_LLD_BIN";
   pub const ENV_SYSROOT_DIR: &str = "MANY_RUSTS_SYSROOT_DIR";
   pub const ENV_RUSTC_SYSROOT: &str = "MANY_RUSTS_RUSTC_SYSROOT";
   pub const ENV_LLD_FALLBACK_FILE: &str = "MANY_RUSTS_LLD_FALLBACK_FILE";
   pub const LLD_DRIVER_BIN_NAME: &str = "many-rusts-lld-driver";

   #[derive(Debug, thiserror::Error)]
   pub enum LldDriverError {
       #[error("invalid driver environment: {0}")]
       InvalidEnv(String),
       #[error("failed expanding response file {path}: {reason}")]
       ResponseFile { path: String, reason: String },
       #[error("unsupported linker flag for client virtual sysroot: {0}")]
       UnsupportedFlag(String),
       #[error("client virtual sysroot does not include non-PIE CRT objects")]
       MissingNonPieCrt,
   }

   /// Atomically creates or updates `<canonical_bin_dir>/many-rusts-lld-driver` pointing to
   /// absolutized `self_exe` (unique temp symlink + rename, mirroring `ensure_rustdoc_wrapper_symlink`).
   /// After `std::fs::create_dir_all(bin_dir)`, canonicalizes `bin_dir` via `std::fs::canonicalize`
   /// so the returned path is always absolute (working even when worker `--data-dir` is relative and
   /// `LocalProcessExecutor` runs `rustc` with `.current_dir(&sandbox.src_dir)`!), and absolutizes
   /// `self_exe` (`if self_exe.is_relative() { current_dir()?.join(self_exe) }`) before symlinking.
   pub fn ensure_lld_driver_symlink(bin_dir: &Path, self_exe: &Path) -> anyhow::Result<PathBuf>;

   /// Expands `@<response_file>` arguments (GNU/LLVM quoting: whitespace split, `'...'`, `"..."`
   /// with `\"`/`\\`, backslash escapes outside quotes, max nesting depth 8, max expanded total
   /// bytes 16 MiB) and translates `rustc` cc-flavor arguments into raw `ld.lld` arguments
   /// strictly rooted in `sysroot_dir` and `rustc_sysroot` (ZERO host `/usr/lib` paths!).
   ///
   /// Returns `(prefix_args, lld_args)`:
   /// - `prefix_args` is `vec!["-flavor", "gnu"]` when `lld_bin` basename is `"rust-lld"`, else `vec![]`.
   ///   `prefix_args` MUST ALWAYS be passed directly on `Command::args` (NEVER inside `@<rsp>`,
   ///   because LLVM `lld::lldMain` parses `-flavor` BEFORE expanding response files!).
   /// - `lld_args` contains all remaining `ld.lld` flags (`--sysroot=...`, CRT prelude, translated
   ///   args, `-L <sysroot>/lib`, CRT epilogue), eligible for GNU-quoted `@<rsp>` batching.
   pub fn translate_cc_args_to_lld(
       args: &[String],
       lld_bin: &Path,
       sysroot_dir: &Path,
       rustc_sysroot: &Path,
       meta: &crate::client::sysroot::SysrootMetadata,
   ) -> Result<(Vec<String>, Vec<String>), LldDriverError>;

   /// Formats `args` as a GNU libiberty response file (wrapping each arg in `"..."` with `\` -> `\\`
   /// and `"` -> `\"` escapes, separated by `\n`) compatible with `ld.lld @<rsp>`.
   pub fn format_gnu_response_file(args: &[String]) -> String;

   /// Entry point invoked synchronously from `main.rs` when `argv[0]` is `many-rusts-lld-driver`.
   /// - Reads `ENV_LLD_BIN`, `ENV_SYSROOT_DIR`, `ENV_RUSTC_SYSROOT`, optional `ENV_LLD_FALLBACK_FILE`.
   /// - Loads & validates `SysrootMetadata` via `crate::client::sysroot::load_sysroot_metadata`.
   /// - Calls `translate_cc_args_to_lld`. On **any** error (missing/invalid env vars,
   ///   `load_sysroot_metadata` failure, `translate_cc_args_to_lld` error, or `lld_bin` spawn
   ///   failure): writes the error message to `ENV_LLD_FALLBACK_FILE` (if set), writes diagnostic to
   ///   stderr, and returns exit code `2` (or `1` on spawn failure).
   /// - Otherwise spawns `lld_bin` with `prefix_args` ALWAYS passed directly on `Command::args`.
   ///   If `lld_args` total bytes > 64 KiB, writes `format_gnu_response_file(&lld_args)` to a
   ///   `tempfile::NamedTempFile` in `TMPDIR` (or `std::env::temp_dir()`) and passes
   ///   `format!("@{}", rsp.path().display())` (kept alive until child exits); otherwise passes
   ///   `lld_args` directly. Inherits stdin/stdout/stderr and returns `status.code().unwrap_or(1)`.
   pub fn run_lld_driver_from_env(args: &[String]) -> i32;
   ```
   - **Exact `translate_cc_args_to_lld` flag & search-path handling (verified against live `rustc 1.99.1` output and `DESIGN_BWOB.md` §3.2.E):**
     1. Derive allowed `-L` roots:
        - Require `sysroot_dir.is_absolute()` and `rustc_sysroot.is_absolute()` (else `Err(LldDriverError::InvalidEnv(...))`).
        - `sandbox_root = lexical_normalize(sysroot_dir.parent())` — require it exists and `sandbox_root != Path::new("/")` (else `Err(LldDriverError::InvalidEnv(...))` so `/` can never be whitelisted!).
        - `rustlib_root = lexical_normalize(&rustc_sysroot.join("lib").join("rustlib"))`.
        - Helper `validate_lib_search_dir(dir: &str) -> Result<(), LldDriverError>`: require `Path::new(dir).is_absolute()`, lexically normalize it, and accept **iff** `norm.starts_with(&sandbox_root) || norm.starts_with(&rustlib_root)` — rejecting relative dirs, `/usr/lib`, `/lib`, or any other host directory with `LldDriverError::UnsupportedFlag`! (Note: `rustc`'s `-L <TMPDIR>/rustc.../raw-dylibs` is inside `<sandbox>/tmp` = under `sandbox_root`, so it is cleanly allowed!)
     2. First recursively expand all `@<path>` args (depth `<= 8`, expanded bytes `<= 16 MiB`; reject missing/unreadable response files or cycle/depth overflow with `LldDriverError::ResponseFile`).
     3. Track link flavor `enum LinkFlavor { Pie, NonPie, Shared }` (default `NonPie`; `-shared` sets `Shared`; `-pie` sets `Pie` unless `Shared`; `-no-pie` / `-nopie` / `--no-pie` sets `NonPie` unless `Shared` and is stripped).
     4. Helper `push_raw_ld_arg(arg: &str, next: Option<&str>, ...)`: validates raw linker flags (used for `-Wl,...` tokens and `-Xlinker <arg>`):
        - Allowed mode toggles (handled identically to top-level): `"-shared"` sets `flavor = Shared` (not pushed into `translated_args`, emitted once at front); `"-pie"` sets `flavor = Pie` unless `Shared` (not pushed, emitted once at front); `"-no-pie"` / `"-nopie"` / `"--no-pie"` sets `flavor = NonPie` unless `Shared` (stripped).
        - Allowed `rustc` library mode toggles: `"-Bstatic"`, `"-Bdynamic"`, `"-call_shared"`, `"--as-needed"`, `"--no-as-needed"`, `"--version-script=..."`, `"--no-undefined-version"`, etc.
        - **REJECTED (`LldDriverError::UnsupportedFlag`):** `"-static"`, `"--static"`, `"-dn"`, `"-non_shared"`, `"-static-pie"`, `"-r"`, `"-relocatable"`, `"--relocatable"`, `"-T"`, `"-T..."`, `"-script"`, `"-script=..."`, `"--script"`, `"--script=..."`, `"-default-script"`, `"-default-script=..."`, `"--default-script"`, `"--default-script=..."`, `"-dT"`, `"-dT..."`, `"-dynamic-linker"`, `"-dynamic-linker=..."`, `"--dynamic-linker"`, `"--dynamic-linker=..."`, `"-I"`, `"-I..."` (GNU ld short alias for `--dynamic-linker`), `"-sysroot"`, `"-sysroot=..."`, `"--sysroot"`, `"--sysroot=..."`.
        - `-L` / `-library-path` / `--library-path`: validate the directory argument (attached `-L<dir>` / `-library-path=<dir>` / `--library-path=<dir>` or separate next token inside the same `-Wl,`) via `validate_lib_search_dir` before pushing; a trailing `"-L"` / `"-library-path"` / `"--library-path"` with NO following token inside `-Wl,` (e.g. `-Wl,-L -Wl,/usr/lib`) MUST return `Err(LldDriverError::UnsupportedFlag)`!
     5. Iterate expanded args with index `i`:
        - **Strip GCC-only driver flags:** `"-m64"`, `"-m32"`, `"-nodefaultlibs"`, `"-static-libgcc"`, `"-shared-libgcc"`, any arg starting with `"-fuse-ld="`, any arg starting with `"-B"` (if exact `"-B"`, also consume `args[i+1]`!).
        - **Translate GCC driver flags:**
          - `"-rdynamic"` -> push `"--export-dynamic"`.
          - `"-pthread"` -> push `"-lpthread"`.
          - `"-shared"` -> set `flavor = Shared` (do NOT push into `translated_args`; emitted once at front).
          - `"-pie"` -> if `flavor != Shared { flavor = Pie; }` (do NOT push into `translated_args`; emitted once at front).
          - `"-no-pie"` | `"-nopie"` | `"--no-pie"` -> if `flavor != Shared { flavor = NonPie; }` (strip; do NOT push).
          - `"-L"` | `"-library-path"` | `"--library-path"` -> require `args[i+1]`, call `validate_lib_search_dir(&args[i+1])?`, push `"-L"`, `args[i+1]`.
          - `arg` starting with `"-L"` (len > 2), `"-library-path="`, or `"--library-path="` -> call `validate_lib_search_dir(dir)?`, push `arg`.
          - `"-Xlinker"` -> require `args[i+1]` (if `args[i+1]` is `"-L"` / `"-library-path"` / `"--library-path"`, require next pair `-Xlinker <dir>` and validate `dir`, else reject), route through `push_raw_ld_arg`.
          - `arg` starting with `"-Wl,"` -> split `&arg[4..]` on `','` into `parts`, iterate `parts` with index `j` (handling two-token `"-L", dir`, `"-library-path", dir`, and `"--library-path", dir` inside `-Wl,`, rejecting trailing bare flag!), routing each through `push_raw_ld_arg`!
        - **Disallowed standalone driver args (`Err(LldDriverError::UnsupportedFlag)`):**
          - `"-static"`, `"--static"`, `"-static-pie"`, `"-nostdlib"`, `"-nostartfiles"`, `"-r"`, `"-relocatable"`, `"--relocatable"`, `"-T"`, `"-T..."`, `"-script"`, `"-script=..."`, `"--script"`, `"--script=..."`, `"-default-script"`, `"-default-script=..."`, `"--default-script"`, `"--default-script=..."`, `"-dT"`, `"-dT..."`, `"-dynamic-linker"`, `"-dynamic-linker=..."`, `"--dynamic-linker"`, `"--dynamic-linker=..."`, `"-I"`, `"-I..."`, `"-sysroot"`, `"-sysroot=..."`, `"--sysroot"`, `"--sysroot=..."`.
        - **Pass through verbatim:** everything else (`-o`, `-l`, `.o`, `.rlib`, `.a`, `.so`, `--eh-frame-hdr`, `-z`, etc.).
     6. Assemble `(prefix_args, lld_args)`:
        - `prefix_args`: if `lld_bin.file_name().and_then(|n| n.to_str()) == Some("rust-lld")`, `vec!["-flavor".into(), "gnu".into()]`, else `vec![]`.
        - `lld_args`:
          - `format!("--sysroot={}", sysroot_dir.display())`
          - Match `flavor`:
            - `LinkFlavor::Shared`:
              - Push `"-shared"`
              - Prelude: `<sysroot>/crt/crti.o`, `<sysroot>/crt/crtbeginS.o`
              - Epilogue: `<sysroot>/crt/crtendS.o`, `<sysroot>/crt/crtn.o`
            - `LinkFlavor::Pie`:
              - Push `"-pie"`, `format!("--dynamic-linker={}", meta.pt_interp)`
              - Prelude: `<sysroot>/crt/Scrt1.o`, `<sysroot>/crt/crti.o`, `<sysroot>/crt/crtbeginS.o`
              - Epilogue: `<sysroot>/crt/crtendS.o`, `<sysroot>/crt/crtn.o`
            - `LinkFlavor::NonPie`:
              - If `!meta.has_non_pie_crt`: return `Err(LldDriverError::MissingNonPieCrt)`.
              - Push `format!("--dynamic-linker={}", meta.pt_interp)`
              - Prelude: `<sysroot>/crt/crt1.o`, `<sysroot>/crt/crti.o`, `<sysroot>/crt/crtbegin.o`
              - Epilogue: `<sysroot>/crt/crtend.o`, `<sysroot>/crt/crtn.o`
          - Emit `[prelude..., translated_args..., "-L", "<sysroot>/lib", epilogue...]`.

4. `src/worker/toolchain.rs`:
   - Add `pub lld_bin: Option<PathBuf>` to `DiscoveredToolchain` (update all 17 `DiscoveredToolchain` literals: 7 in `src/worker/toolchain.rs` + 10 in `src/worker/runner.rs`).
   - Add `pub fn probe_lld_for_toolchain(sysroot: &Path, host_triple: &str) -> Option<PathBuf>`:
     1. `<sysroot>/lib/rustlib/<host_triple>/bin/rust-lld` (if `is_file()`)
     2. `<sysroot>/lib/rustlib/<host_triple>/bin/gcc-ld/ld.lld` (if `is_file()`)
     3. `/usr/bin/ld.lld` or `/bin/ld.lld` (if `is_file()`)
   - In `probe_rustc_binary`: call `probe_lld_for_toolchain(&sysroot_path, &host_triple)`, set `info.supports_sysroot_lld_linking = lld_bin.is_some()`, store `lld_bin` on `DiscoveredToolchain`.
   - In `merge_into_existing`: OR `existing.info.supports_sysroot_lld_linking |= tc.info.supports_sysroot_lld_linking`, and `if existing.lld_bin.is_none() { existing.lld_bin = tc.lld_bin; }`.

5. `src/worker/sandbox.rs`:
   - Update ALL THREE places allowing `"src" | "out"` to also allow `"sysroot"`:
     1. `materialize` pre-scan (`!matches!(entry.canonical_path.as_str(), "src" | "out" | "sysroot")`),
     2. `materialize` `InputKind::TreeBundle` arm (`!matches!(entry.canonical_path.as_str(), "src" | "out" | "sysroot")`), and ensure `std::fs::create_dir_all(&dest)` when `entry.canonical_path == "sysroot"`,
     3. `validate_canonical_rel_path` (`Some("src" | "out" | "deps" | "native" | "sysroot") => Ok(path)`).

6. `src/worker/executor.rs`:
   - Add struct & `ExecutionContext` field:
     ```rust
     #[derive(Debug, Clone)]
     pub struct SysrootLldConfig {
         pub lld_bin: PathBuf,
         pub driver_bin: PathBuf,
     }
     ```
     Add `pub sysroot_lld: Option<SysrootLldConfig>` to `ExecutionContext` (update all 18 test literals in `src/worker/executor.rs`, 1 literal in `src/worker/runner.rs`, and 1 literal in `tests/m6a1_tree_bundles_e2e.rs`).
   - In `LocalProcessExecutor::execute`:
     - Before building `final_args`, if `ctx.link_mode == LinkMode::ClientVirtualSysroot`:
       - Require `let Some(ref lld_cfg) = ctx.sysroot_lld` (else return `ExecutionOutcome::LinkFallback`).
       - Derive `rustc_sysroot = ctx.rustc_bin.parent().and_then(Path::parent)` (else return `ExecutionOutcome::LinkFallback`).
       - Load & validate `let sysroot_dir = ctx.sandbox.job_dir.join("sysroot"); let sysroot_meta = crate::client::sysroot::load_sysroot_metadata(&sysroot_dir)` (on `Err(e)` return `ExecutionOutcome::LinkFallback { reason: format!("invalid client virtual sysroot: {e}"), missing_native_libs: Vec::new() }`).
       - Store `sysroot_client_glibc = Some(GlibcVersion { major: sysroot_meta.client_glibc.0, minor: sysroot_meta.client_glibc.1 })`.
       - Insert `"-C"`, `format!("linker={}", lld_cfg.driver_bin.display())` into `final_args` immediately **BEFORE** the first `"--"` token (or at the end if `"--"` is absent) so positional args after `"--"` are never corrupted!
       - Set env vars on `cmd` **AFTER** the `for env in &ctx.normalized_env` loop (so untrusted client env vars can never override them!): `ENV_LLD_BIN` -> `&lld_cfg.lld_bin`, `ENV_SYSROOT_DIR` -> `&sysroot_dir`, `ENV_RUSTC_SYSROOT` -> `rustc_sysroot`, `ENV_LLD_FALLBACK_FILE` -> `fallback_sentinel_path` (`ctx.sandbox.job_dir.join("lld_fallback.txt")`).
     - On non-zero `rustc` exit when `ctx.link_mode == LinkMode::ClientVirtualSysroot`:
       - If `fallback_sentinel_path` exists: read & trim content (defaulting empty content to `"virtual sysroot lld driver fallback"`) and return `ExecutionOutcome::LinkFallback { reason, missing_native_libs: Vec::new() }`.
       - Else if `stderr` contains a line with `"linking with "` and `"failed"` (e.g. `ld.lld` failed on an unresolved external library before Milestone 6d-2): return `ExecutionOutcome::LinkFallback { reason: "virtual sysroot lld linking failed".to_string(), missing_native_libs: Vec::new() }`.
       - Else return `ExecutionOutcome::Completed { exit_code, .. }` (genuine Rust compile error still fast-fails cleanly!).
     - On zero exit, before uploading outputs:
       - Run `crate::elf::check_native_elf_dt_needed(&data)` for BOTH `LinkMode::WorkerNativeLibc` AND `LinkMode::ClientVirtualSysroot` (in Milestone 6d-1b only base runtime libs are in `sysroot/lib/`, so any non-allowlisted `DT_NEEDED` is a bug/fallback; Milestone 6d-2 will relax this for `bin`/`--test` external libs while keeping it strict for `proc-macro`!).
       - Set `ActionResult.linked_glibc`:
         - `LinkMode::WorkerNativeLibc` => `ctx.worker_glibc`
         - `LinkMode::ClientVirtualSysroot` => `sysroot_client_glibc`
         - `LinkMode::None` => `None`

7. `src/worker/runner.rs`:
   - Define `pub async fn run_worker_with_shutdown_with_driver_exe(config: &Config, shutdown: oneshot::Receiver<()>, driver_target_exe: Option<PathBuf>) -> anyhow::Result<()>` (exported from `src/worker/mod.rs`):
     - `run_worker(config)` (called only from `src/main.rs`) passes `std::env::current_exe().ok()`!
     - `run_worker_with_shutdown(config, shutdown)` passes `None` so existing in-process E2E tests NEVER symlink the `libtest` runner binary!
     - Inside `run_worker_with_shutdown_with_driver_exe`: when `driver_target_exe` is `Some(exe)`, call `ensure_lld_driver_symlink(&config.worker_bin_dir(), &exe)` (best-effort log warning on failure -> `driver_bin = None`).
   - Update `aggregate_toolchain_infos(toolchains: &[DiscoveredToolchain], allow_sysroot_lld: bool) -> Vec<ToolchainInfo>` (and `snapshot_toolchain_infos` + all callers: startup `WorkerRegister`, reconnect `UpdateToolchains`, `spawn_plugin_warmup_task`, `InstallToolchain`):
     - OR `existing.supports_sysroot_lld_linking |= allow_sysroot_lld && tc.info.supports_sysroot_lld_linking;`, and force `supports_sysroot_lld_linking = false` when `!allow_sysroot_lld` so a worker with `driver_bin.is_none()` NEVER advertises `supports_sysroot_lld_linking = true` on initial register, reconnect, warmup, OR auto-install!
     - Also strip `tc.info.supports_sysroot_lld_linking = false; tc.lld_bin = None;` on startup and on newly auto-installed toolchains when `driver_bin.is_none()`.
   - Define concrete struct:
     ```rust
     #[derive(Debug, Clone, PartialEq, Eq)]
     struct MatchedToolchain {
         rustc_bin: PathBuf,
         host_triple: String,
         cgu_plugin_path: Option<PathBuf>,
         lld_bin: Option<PathBuf>,
     }
     ```
     Update `find_matching_toolchain(...) -> Option<MatchedToolchain>` (updating its 4 test callers in `src/worker/runner.rs` at lines `3866, 3953, 4339, 5171`):
     - For `LinkMode::ClientVirtualSysroot`:
       - `require_native_host = false`, `requires_host_abi = request_requires_host_abi(req)`, `require_lld = true`.
       - In `matches`: add `&& (!require_lld || (tc.info.supports_sysroot_lld_linking && tc.lld_bin.as_ref().is_some_and(|p| p.is_file())))`.
   - Update `run_assigned_job` (and its test caller at `runner.rs:5336`) to accept `driver_bin: Option<PathBuf>` and pass `sysroot_lld: if link_mode == LinkMode::ClientVirtualSysroot { matched.lld_bin.zip(driver_bin.clone()).map(|(lld_bin, driver_bin)| SysrootLldConfig { lld_bin, driver_bin }) } else { None }` in `ExecutionContext`.
   - Update existing test `runner.rs:5236-5243` to verify `ClientVirtualSysroot` returns `None` when `lld_bin: None` and returns `Some(...)` (even when `host_triple != target_triple` or newer glibc!) when `supports_sysroot_lld_linking: true` and `lld_bin: Some(real_file)`.

**Steps:**
1. Implement `src/worker/lld_driver.rs` and export it in `src/worker/mod.rs`.
2. Add `Invocation::LldDriver` in `src/cli.rs` and synchronous pre-Tokio dispatch in `src/main.rs`.
3. Update `src/worker/toolchain.rs` (`lld_bin` probing & `merge_into_existing`), `src/worker/sandbox.rs` (`"sysroot"` support), `src/worker/executor.rs` (`SysrootLldConfig`, `-C linker=`, fallback sentinel, `linked_glibc`), `src/worker/runner.rs` (OR-aggregation, symlink setup, `find_matching_toolchain`), and `tests/m6a1_tree_bundles_e2e.rs` (`ExecutionContext` literal).

**Tests:**
- `cli::tests::cli_dispatches_many_rusts_lld_driver_before_wrapper_mode`
- `worker::lld_driver::tests::translate_cc_args_pie_non_pie_shared_rsp_and_rejections` (verifies PIE, non-PIE, missing non-PIE CRT error, `-shared` with `--version-script`, `@rsp` expansion & depth limit, `format_gnu_response_file` quoting, `-Wl,` splitting including `-Wl,-pie`/`-Wl,-L,...`, `-B*`/`-fuse-ld=*`/`-m64`/`-nodefaultlibs` stripping, `prefix_args == ["-flavor", "gnu"]` only for `rust-lld`, `-L` sandbox+rustlib allowlist rejecting `/usr/lib`, and fail-closed rejection of `-static`/`-T`/`--sysroot`/`--dynamic-linker`/`-I`).
- `worker::toolchain::tests` & `worker::runner::tests` (OR-aggregation of `supports_sysroot_lld_linking` across duplicate sysroots + `find_matching_toolchain` for `ClientVirtualSysroot`).
- `worker::sandbox::tests` (`"sysroot"` `TreeBundle` extraction succeeds and path traversal / overlap rejected).
- `worker::executor::tests::execute_client_virtual_sysroot_links_runnable_bin_and_records_client_glibc` (`#[cfg(all(target_os = "linux", target_env = "gnu"))]`): builds a real `BaseSysrootBundle`, unpacks into sandbox `sysroot/`, executes real `rustc --crate-type bin` through `LocalProcessExecutor` with `LinkMode::ClientVirtualSysroot` and `many-rusts-lld-driver` (pointing at current test binary? Note: during `cargo test`, `current_exe()` is the test runner binary, NOT the `many-rusts` binary — so for the unit test, invoke `translate_cc_args_to_lld` directly OR verify `executor.rs` with a small shell wrapper script invoking `rust-lld` / verifying sentinel fallback & `linked_glibc`, while full `many-rusts` binary `argv[0]` dispatch is verified end-to-end in Phase `6d-1b.6`!).

**Done when:**
- On `precision-5770-vm`:
  - `cargo test --lib cli::tests && cargo test --lib worker::` passes.
  - `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

**Commit:** `feat(m6d-1b): implement worker lld probe, sysroot sandbox, lld driver, and virtual sysroot execution`

---

## Phase 6d-1b.4 — Client Daemon `BaseSysroot` Cache, `InputSource::InMemory` & Capabilities

**Goal:** Extend `ClusterCapabilities`/`ClusterHostSnapshot` with `has_sysroot_lld_worker` and `min_native_linking_glibc`, add cached lazy `GetBaseSysroot` UDS RPC + `InputSource::InMemory` in `src/client/daemon.rs`, and verify `linked_glibc` for `ClientVirtualSysroot`.

**Edit:**
- `src/client/daemon.rs`

**Contracts:**
1. `ClusterCapabilities` & `ClusterHostSnapshot`:
   ```rust
   #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
   pub struct ClusterCapabilities {
       pub has_tree_bundle_worker: bool,
       pub supports_crates_io_fetch: bool,
       pub has_native_linking_worker: bool,
       pub has_sysroot_lld_worker: bool,
       pub min_native_linking_glibc: Option<(u32, u32)>,
   }

   impl ClusterCapabilities {
       pub fn from_status(status: &ClusterStatus) -> Self { ... }
   }
   ```
   - `ClusterCapabilities::from_status(status: &ClusterStatus)` (also reused by `ClusterHostSnapshot::from_status` and `wrap.rs`'s direct non-daemon path!):
     - `has_tree_bundle_worker`: `status.workers.iter().any(|w| w.supports_tree_bundles)`.
     - `supports_crates_io_fetch`: `status.supports_crates_io_fetch`.
     - `has_native_linking_worker`: `status.workers.iter().any(|w| w.supports_native_linking)`.
     - `has_sysroot_lld_worker`: `status.workers.iter().any(|w| w.supports_tree_bundles && w.toolchains.iter().any(|tc| tc.supports_sysroot_lld_linking))`.
     - `min_native_linking_glibc`: minimum `(g.major, g.minor)` across `status.workers.iter().filter(|w| w.supports_native_linking).filter_map(|w| w.glibc_version.map(|g| (g.major, g.minor)))`. *(Note: computed cluster-wide across Linux native-linking workers, matching M6c's `has_native_linking_worker`.)*
   - Extend `DaemonResponse::TreeBundleWorker` with `#[serde(default)] has_sysroot_lld_worker: bool` and `#[serde(default)] min_native_linking_glibc: Option<(u32, u32)>`, and return them from `DaemonClient::cluster_capabilities` (update all 5 `DaemonState` struct literals at lines `1509, 5964, 6043, 6196, 6811` and 2 test `ClusterCapabilities` literals at lines `8439, 8454`).

2. `GetBaseSysroot` UDS RPC & lazy cache in `DaemonState`:
   ```rust
   #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
   pub struct CachedBaseSysrootMeta {
       pub digest: String,
       pub byte_len: u64,
       pub metadata: crate::client::sysroot::SysrootMetadata,
   }
   ```
   - Add `DaemonRequest::GetBaseSysroot { target_triple: String }` and `DaemonResponse::BaseSysroot { result: Option<CachedBaseSysrootMeta> }`.
   - Add `pub async fn get_base_sysroot(&self, target_triple: &str) -> anyhow::Result<Option<CachedBaseSysrootMeta>>` on `DaemonClient` (matching `anyhow::Result` on all other `DaemonClient` methods!).
   - In `DaemonState`: add `base_sysroots: tokio::sync::Mutex<HashMap<String, Option<CachedBaseSysrootMeta>>>` + `base_sysroot_bytes: std::sync::RwLock<HashMap<String, Arc<Vec<u8>>>>` (zero-copy move of `bundle.bytes` into `Arc<Vec<u8>>`, keyed by BLAKE3 `digest` for lock-free synchronous lookup inside `collect_unique_input_sources` and `upload_missing_blobs_from_paths`!).
   - On `DaemonRequest::GetBaseSysroot { target_triple }`:
     - Hold `base_sysroots` async mutex (singleflight so parallel `cargo` rustc invocations never build the same base sysroot concurrently!): on cache miss, run `crate::client::sysroot::build_client_base_sysroot(&target_triple)` inside `tokio::task::spawn_blocking`, insert `(bundle.digest.clone(), Arc::new(bundle.bytes))` into `base_sysroot_bytes`, cache `Some(CachedBaseSysrootMeta { digest: bundle.digest, byte_len: bundle.byte_len, metadata: bundle.metadata })` (or `None` on failure, logging debug reason), and return it.

3. `InputSource::InMemory(Arc<Vec<u8>>)`:
   - Add `InMemory(Arc<Vec<u8>>)` to `InputSource`.
   - In `collect_unique_input_sources`: when `entry.kind == InputKind::TreeBundle as i32`, check `tree_bundle_specs.get(&entry.digest)` first, then fall back to `state.get_base_sysroot_bytes(&entry.digest)` -> `InputSource::InMemory(bytes)`.
   - In `classify_inline_inputs_blocking`: `InputSource::InMemory(bytes)` has known length `bytes.len() as u64` and is eligible for inline blob encoding just like `Bundle` (if `<= MAX_INLINE_INPUT_FILE_BYTES`) or `Missing` upload otherwise.
   - In `resolve_input_bytes_blocking`: `InputSource::InMemory(bytes) => Ok(bytes.as_ref().clone())`.
   - In `upload_missing_blobs_from_paths`: check `tree_bundle_specs.get(digest)`, then `state.get_base_sysroot_bytes(digest)` -> `InputSource::InMemory(bytes)`, then `input_blob_paths.get(digest)` — and update **both** `match source` arms (`sources_for_stat` -> `None`, `bundle_sizes` -> `bytes.len() as u64` at lines `3788, 3795`)!
   - Guard `retry_without_tree_bundles` at the two `Code::InvalidArgument` sites (`src/client/daemon.rs:2955, 2974`) with `&& req.link_mode != crate::proto::LinkMode::ClientVirtualSysroot as i32` so a `ClientVirtualSysroot` request rejected by a pre-6d-1 Coordinator falls back cleanly instead of retrying without tree bundles!

4. `linked_glibc_compatible_for_request`:
   - Match `crate::proto::LinkMode::try_from(req.link_mode)`:
     - `Ok(LinkMode::None) => true`
     - `Ok(LinkMode::WorkerNativeLibc) => matches!((result.linked_glibc, req.max_worker_glibc), (Some(built), Some(max_g)) if (built.major, built.minor) <= (max_g.major, max_g.minor))`
     - `Ok(LinkMode::ClientVirtualSysroot) => matches!((result.linked_glibc, req.client_glibc), (Some(built), Some(c)) if (built.major, built.minor) <= (c.major, c.minor))` (fail-closed when either is `None`!)
     - `Err(_) => false`
   - Generalize the mismatch log string (`src/client/daemon.rs:3125`) from `"client max_worker_glibc"` to `"client glibc"`.

**Steps:**
1. Update `ClusterCapabilities`, `ClusterHostSnapshot`, `DaemonResponse::TreeBundleWorker`, and `DaemonClient::cluster_capabilities` in `src/client/daemon.rs`.
2. Add `CachedBaseSysrootMeta`, `DaemonRequest::GetBaseSysroot`, `DaemonResponse::BaseSysroot`, `DaemonState` caching + singleflight, and `InputSource::InMemory` handling across all input-resolution and upload paths.
3. Update `linked_glibc_compatible_for_request` for `ClientVirtualSysroot`.

**Tests:**
- `client::daemon::tests::cluster_capabilities_tracks_sysroot_lld_and_min_native_glibc`
- `client::daemon::tests::linked_glibc_compatible_checks_client_virtual_sysroot`
- `client::daemon::tests::in_memory_sysroot_input_source_resolves_and_caches`

**Done when:**
- On `precision-5770-vm`:
  - `cargo test --lib client::daemon::tests` passes.
  - `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

**Commit:** `feat(m6d-1b): add daemon base sysroot cache, InputSource::InMemory, and sysroot capability snapshot`

---

## Phase 6d-1b.5 — Client `wrap.rs` Artifact-Aware Mode Precedence & M6c E2E Proxy Updates

**Goal:** Wire artifact-aware remote link mode selection (`CLIENT_VIRTUAL_SYSROOT` vs `WORKER_NATIVE_LIBC`) and `"sysroot"` `TreeBundle` attachment in `src/client/wrap.rs` (both daemon and direct paths), and update `tests/m6c_remote_linking_e2e.rs` proxies so M6c tests keep verifying `WORKER_NATIVE_LIBC` and legacy cluster gates explicitly.

**Edit:**
- `src/client/wrap.rs`
- `tests/m6c_remote_linking_e2e.rs`

**Contracts:**
1. Pure selection helper in `src/client/wrap.rs`:
   ```rust
   fn select_remote_link_mode(
       is_proc_macro: bool,
       client_glibc: GlibcVersion,
       caps: ClusterCapabilities,
       has_base_sysroot: bool,
   ) -> Option<LinkMode> {
       let client_ver = (client_glibc.major, client_glibc.minor);
       let native_compatible = caps.has_native_linking_worker
           && caps.min_native_linking_glibc.is_some_and(|w| w <= client_ver);
       let sysroot_compatible =
           caps.has_tree_bundle_worker && caps.has_sysroot_lld_worker && has_base_sysroot;
       if is_proc_macro {
           if native_compatible {
               Some(LinkMode::WorkerNativeLibc)
           } else if sysroot_compatible {
               Some(LinkMode::ClientVirtualSysroot)
           } else {
               None
           }
       } else if sysroot_compatible {
           Some(LinkMode::ClientVirtualSysroot)
       } else if native_compatible {
           Some(LinkMode::WorkerNativeLibc)
       } else {
           None
       }
   }
   ```
   - **Important:** Do NOT call `build_client_base_sysroot` / `dc.get_base_sysroot` unless `caps.has_tree_bundle_worker && caps.has_sysroot_lld_worker` is `true` AND (`!is_proc_macro` || `!native_compatible`)! That guarantees **zero** sysroot synthesis cost when building `proc-macro`s on an older/equal-glibc native cluster or on clusters without `supports_sysroot_lld_linking`!
2. Daemon path (`run_wrap_inner`):
   - Query `caps = dc.cluster_capabilities(&config.client.coordinator_url).await.unwrap_or_default()`.
   - When `is_remote_link`:
     - Only fetch `base_sysroot_meta = dc.get_base_sysroot(&target_triple).await.ok().flatten()` when `caps.has_tree_bundle_worker && caps.has_sysroot_lld_worker` and (`!is_proc_macro_crate` || `!native_compatible`).
     - Select `selected_link_mode = select_remote_link_mode(is_proc_macro_crate, client_glibc.unwrap(), caps, base_sysroot_meta.is_some())`.
     - If `None`: fall back immediately via `run_shardable_or_local_fallback(...)`!
     - Set `link_mode = selected_link_mode as i32`.
     - Set `max_worker_glibc = if selected_link_mode == LinkMode::WorkerNativeLibc { client_glibc } else { None }`.
     - When `selected_link_mode == LinkMode::ClientVirtualSysroot`: append exact `InputFile` literal (no `size_bytes` field, field name is `is_executable`!) to `collected.input_manifest`:
       ```rust
       InputFile {
           canonical_path: "sysroot".to_string(),
           kind: InputKind::TreeBundle as i32,
           is_executable: false,
           digest: sysroot_meta.digest.clone(),
           symlink_target: String::new(),
       }
       ```
     - Guard `RetryWithoutTreeBundles` in `src/client/wrap.rs` (`lines 1368, 1545`) with `selected_link_mode != Some(LinkMode::ClientVirtualSysroot)` (falling back locally instead of looping to `bundle_attempt == 1`).
3. Direct (no-daemon) path (`run_wrap_inner` fallback at `src/client/wrap.rs:1651-1704` + `try_remote_execute` at `4212-4293`):
   - Change `try_remote_execute` signature to take `mut req: ExecuteRequest`, `blobs: &mut HashMap<String, Vec<u8>>`, `is_remote_link: bool`, `is_proc_macro_crate: bool` (removing the stale pre-computed `action_key: &str` parameter!).
   - Inside `try_remote_execute`, when `is_remote_link`:
     - Query `get_cluster_status` -> compute `caps = ClusterCapabilities::from_status(&status)` (using the `pub` method from Phase `6d-1b.4`).
     - Only synthesize `base_sysroot = tokio::task::spawn_blocking(move || build_client_base_sysroot(&target)).await.ok().and_then(Result::ok)` when `caps.has_tree_bundle_worker && caps.has_sysroot_lld_worker` and (`!is_proc_macro_crate` || `!native_compatible`).
     - Call `select_remote_link_mode(is_proc_macro_crate, req.client_glibc.unwrap(), caps, base_sysroot.is_some())`; if `None`, return `Fallback`.
     - Set `req.link_mode = selected as i32` and `req.max_worker_glibc = if selected == LinkMode::WorkerNativeLibc { req.client_glibc } else { None }`.
     - If `selected == LinkMode::ClientVirtualSysroot`: append the `"sysroot"` `InputFile` (`kind: InputKind::TreeBundle as i32`, `is_executable: false`, `digest: bundle.digest.clone()`, `symlink_target: String::new()`) to `req.input_manifest` AND insert `(bundle.digest, bundle.bytes)` into `blobs`!
   - **AFTER** mutating `req.link_mode`, `req.max_worker_glibc`, and `req.input_manifest`, compute `let action_key = compute_action_key(&req);` so `GetActionResult` uses the exact finalized key!
   - Also generalize the mismatch log at `src/client/wrap.rs:4377` from `"client max_worker_glibc"` to `"client glibc"`.
4. `tests/m6c_remote_linking_e2e.rs` updates:
   - Add `strip_sysroot_lld_linking: Arc<AtomicBool>` and `set_strip_sysroot_lld_linking(&self, v: bool)` to `CountingGrpcProxy`, clearing `tc.supports_sysroot_lld_linking = false` on every `WorkerSummary.toolchains` entry in `GetClusterStatus` when enabled.
   - In `set_strip_supports_native_linking(true)` (Test 5: legacy pre-6c cluster), ALSO strip `supports_sysroot_lld_linking = false` (a pre-6c cluster has neither!).
   - In Tests 2, 3, 4, and 6 (which specifically assert `WORKER_NATIVE_LIBC` behavior), call `proxy.set_strip_sysroot_lld_linking(true)` for defense-in-depth (even though in-process `run_worker_with_shutdown` defaults `driver_target_exe = None`).
   - **Test 3 Case B (`tests/m6c_remote_linking_e2e.rs:1696-1702`, older laptop + newer worker):** because `select_remote_link_mode` now checks `min_native_linking_glibc <= client_glibc` upfront, the client short-circuits locally without sending a doomed `WorkerNativeLibc` `ExecuteRequest` for `app_bin`! Update Test 3 Case B's assertion to verify `execs.iter().all(|r| r.link_mode == LinkMode::None as i32)` (0 doomed `WORKER_NATIVE_LIBC` RPCs sent for `app_bin`/`my_macro`), while keeping all assertions that `lib_user` compiled remotely and was hydrated, `assigned` received 0 `WORKER_NATIVE_LIBC` jobs, and `app_bin` linked locally and executes cleanly!

**Steps:**
1. Implement `select_remote_link_mode` and wire daemon + direct paths in `src/client/wrap.rs`.
2. Update `tests/m6c_remote_linking_e2e.rs` proxy stripping for Tests 2, 3, 4, 5, 6.
3. Add unit tests for `select_remote_link_mode` covering all combinations of (`proc-macro` vs `bin`/`test`), (`worker_glibc <= client_glibc` vs `>`), (`has_sysroot_lld_worker` true/false), and (`has_base_sysroot` true/false).

**Tests:**
- `client::wrap::tests::select_remote_link_mode_artifact_aware_precedence`
- Full `cargo test --test m6c_remote_linking_e2e` (all 6 existing M6c E2E tests pass!).

**Done when:**
- On `precision-5770-vm`:
  - `cargo test --lib client::wrap::tests && cargo test --test m6c_remote_linking_e2e` passes.
  - `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

**Commit:** `feat(m6d-1b): wire artifact-aware virtual sysroot mode precedence in wrap.rs`

---

## Phase 6d-1b.6 — Milestone 6d-1 End-to-End Test Suite (`tests/m6d1_sysroot_lld_e2e.rs`)

**Goal:** Prove end-to-end `CLIENT_VIRTUAL_SYSROOT` remote linking across `bin`, `--test`, and `proc-macro` crates, heterogeneous newer-glibc workers, artifact-aware mode precedence, ABI-safe `proc-macro` AC sharing, and clean local fallback.

**Edit:**
- `tests/m6d1_sysroot_lld_e2e.rs` (new)

**Contracts & Tests (all gated `#[cfg(all(target_os = "linux", target_env = "gnu"))]` with clean no-op/skip on other OSes):**

**Critical Harness Invariants (MUST follow in `tests/m6d1_sysroot_lld_e2e.rs`):**
- **Worker `many-rusts-lld-driver` target binary:** Spawn workers via `many_rusts::worker::run_worker_with_shutdown_with_driver_exe(&worker_cfg, shutdown_rx, Some(PathBuf::from(env!("CARGO_BIN_EXE_many-rusts"))))` (NOT `run_worker_with_shutdown` which passes `None` to avoid symlinking the `libtest` binary!). That way `<worker_bin_dir>/many-rusts-lld-driver` points to the real compiled `many-rusts` binary!
- **Pass `--release` on ALL `many-rusts cargo build --release` and `many-rusts cargo test --release --no-run` invocations** (with `CARGO_INCREMENTAL` removed from child env, matching `tests/m6c_remote_linking_e2e.rs`), so Cargo does not inject `-C incremental=...` which classifies workspace crates as `LocalOnly`!
- **Worker glibc spoofing proxy:** When spoofing worker `glibc_version = Some(GlibcVersion { major: 2, minor: 99 })`, overwrite **ONLY** `Register.glibc_version` (Coordinator automatically surfaces it in `GetClusterStatus`); do **NOT** overwrite `JobCompleted.result.linked_glibc` (so `ClientVirtualSysroot` legitimately reports the client's real glibc from `sysroot/metadata.json`!).
- **Walk `<profile_dir>` recursively** for built artifacts (Cargo 1.100+ `build-dir` layout).

1. **`e2e_m6d1_newer_glibc_worker_links_runnable_bin_test_and_proc_macro_via_virtual_sysroot`:**
   - Starts Coordinator + real Worker (`driver_target_exe = Some(MANY_RUSTS_BIN)`) whose `Register.glibc_version` is spoofed to `GlibcVersion { major: 2, minor: 99 }` via proxy (strictly newer than the real client glibc so `WORKER_NATIVE_LIBC` CANNOT match!).
   - Builds a multi-crate workspace (`my_macro` `proc-macro`, `core_lib` `rlib`, `app_bin` `bin` + `#[test]` calling `my_macro!` and `core_lib`) under default-on BwoB (`many-rusts cargo build --release` + `many-rusts cargo test --release --no-run`).
   - Verifies via proxy spy:
     - `my_macro`, `app_bin`, and `--test` ALL executed remotely with `LinkMode::ClientVirtualSysroot` and attached `"sysroot"` `InputKind::TreeBundle`!
     - Zero intermediate `.rlib` downloads occurred (`BatchDownloadBlobs` / `DownloadBlob` fetched zero `.rlib` digests)!
     - `app_bin` and the test binary are real runnable ELF64 executables (`0o755`), NOT stubs — **executes both** and asserts exit `0` + expected stdout!

2. **`e2e_m6d1_artifact_aware_precedence_proc_macro_native_bin_virtual_sysroot`:**
   - Starts Coordinator + real Worker (`driver_target_exe = Some(MANY_RUSTS_BIN)`) with its genuine glibc (`worker_glibc == client_glibc`, advertising BOTH `supports_native_linking = true` AND `supports_sysroot_lld_linking = true`).
   - Builds workspace with `my_macro` (`proc-macro`) and `app_bin` (`bin`) under default-on BwoB (`--release`).
   - Verifies:
     - `my_macro` selected `LinkMode::WorkerNativeLibc` (keeping older/equal LTS workers utilized without sysroot upload overhead!).
     - `app_bin` selected `LinkMode::ClientVirtualSysroot` (and attached `"sysroot"` `TreeBundle`) and runs cleanly!

3. **`e2e_m6d1_virtual_sysroot_proc_macro_action_cache_sharing_and_linked_glibc`:**
   - Uses newer-glibc (`2.99`, `Register`-only spoof) worker so `my_macro` builds via `LinkMode::ClientVirtualSysroot` (`--release`).
   - Verifies `ActionResult.linked_glibc` equals the real client glibc `(major, minor)` (NOT `2.99`!).
   - Runs a second fresh target dir build (`--release`) against the same Coordinator: verifies `my_macro` hits the Action Cache (0 new worker executions for `my_macro`!) and the resulting consumer crate compiles and runs cleanly!

4. **`e2e_m6d1_disqualified_flags_and_pre_6d1_worker_fall_back_cleanly`:**
   - Case A (legacy worker): proxy strips `supports_sysroot_lld_linking = false` while spoofing worker `Register.glibc_version = 2.99` -> client does NOT send `ClientVirtualSysroot`, hydrates `.rlib` stubs locally, links locally (`--release`), and produces a runnable binary!
   - Case B (disqualified flag): passes `RUSTFLAGS="-C linker=cc"` on a newer-glibc (`2.99`) `supports_sysroot_lld_linking = true` worker -> `app_bin` falls back cleanly to local hydration + linking (`--release`) and produces a runnable binary!

**Steps:**
1. Write `tests/m6d1_sysroot_lld_e2e.rs` following the harness invariants above.
2. Run `cargo test --test m6d1_sysroot_lld_e2e` and full `cargo test && cargo clippy --all-targets -- -D warnings` on `precision-5770-vm`.

**Done when:**
- On `precision-5770-vm`:
  - `cargo test --test m6d1_sysroot_lld_e2e` passes (all 4 E2E tests!).
  - Full `cargo test` and `cargo clippy --all-targets -- -D warnings` pass with 0 failures and 0 warnings.

**Commit:** `test(m6d-1b): add Milestone 6d-1 end-to-end virtual sysroot lld linking tests`
