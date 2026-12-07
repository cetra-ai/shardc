# Milestone 6c-a — Remote Native Linking Foundations: Proto3, ELF `DT_NEEDED`, ActionKey, Coordinator, Worker & `DagStore` glibc

## Summary

Milestone 6c is split cleanly into two cohesive sub-milestones across the client/server refactor boundary:
- **Milestone 6c-a (this plan):** Wire protocol extensions, zero-dependency ELF `DT_NEEDED` parser & OS runtime allowlist (`src/elf.rs`), scoped `deps/` host-ABI & ABI-safe `ActionKey` / sharding exclusions (`src/action_key.rs`), Coordinator dual-glibc scheduler + ABI-safe Action Cache + non-retryable `LinkFallback` (`src/coordinator/{state,service}.rs`), Worker `supports_native_linking` probe + host sysroot matching + post-link `DT_NEEDED` verification + non-decaying `LinkFallback` (`src/worker/{toolchain,executor,runner}.rs`), and `DagStore` `linked_glibc` sidecar persistence (`src/client/dag.rs`).
- **Milestone 6c-b (follow-up plan drafted from compiled 6c-a code):** Client classification (`src/client/classify.rs`), daemon capability caching & `LinkFallback` forwarding (`src/client/daemon.rs`), linker-error fallback (`src/client/rewrite.rs`), global remote `proc-macro` + BwoB remote binary linking precedence & wiring (`src/client/wrap.rs`), and full Milestone 6c E2E tests (`tests/m6c_remote_linking_e2e.rs`).

## Prerequisites

- `main` at `762f9fb` (Milestone 6b-2 merged).
- All Rust builds, `cargo clippy`, and `cargo test` commands run remotely on `precision-5770-vm` (never locally on `ragnarok`).

## Read first

- `docs/DESIGN_BWOB.md` §3.2.D, §3.3, §4, §5.3, §6 (`Milestone 6c`).
- `proto/many_rusts.proto` (`ActionResult`, `WorkerSummary`, `GetActionResultRequest`, `ExecuteRequest`, `ExecuteEvent`, `WorkerRegister`, `InstallToolchain`, `WorkerToCoordinator`).
- `src/action_key.rs` (`request_requires_host_abi`, `request_needs_glibc`, `compute_action_key`, `analyze_cgu_sharding`, `compute_sharded_action_key`).
- `src/coordinator/state.rs` (`JobEvent`, `WorkerSessionEntry`, `QueuedWaiter`, `glibc_at_least`, `worker_matches_spec`, `matches_requirements`, `waiter_matches_worker`, `try_assign_job_for_waiter`, `cluster_status`).
- `src/coordinator/service.rs` (`try_lookup_single_key`, `lookup_action_cache_entry`, `get_action_result`, `run_execute_task`, `handle_w0_terminal_event`, `worker_session`).
- `src/worker/toolchain.rs` (`detect_glibc_version`, `install_toolchain_blocking`).
- `src/worker/executor.rs` (`ExecutionOutcome`, `ExecutionContext`, `LocalProcessExecutor::execute`).
- `src/worker/runner.rs` (`run_worker`, `find_matching_toolchain`, `run_assigned_job`, `update_speed_score_error`).
- `src/client/dag.rs` (`ResolvedDeps`, `DagStore`, `resolve_transitive_closure_with_mode`, `resolve_transitive_closure_with_daemon_mode`).

## What it is, and what it is not

**What it is:**
- Complete, compiled, and unit-tested wire, ELF, `ActionKey`, Coordinator, Worker, and `DagStore` foundations for Milestone 6c (plus forward-compatible `LinkMode::ClientVirtualSysroot` and `missing_native_libs` proto fields for Milestones 6d-1/6d-2).
- Strictly backward compatible with existing clients and workers (`link_mode == LINK_MODE_NONE` leaves `ActionKey` and existing scheduler behavior 100% unchanged).

**What it is not (deferred to Milestone 6c-b / 6d):**
- Client-side `proc-macro`/`bin`/`--test` remote classification, `ClusterCapabilities.has_native_linking_worker`, `wrap.rs` remote linking dispatch & precedence over Milestone 5b, linker-error compile fallback, and multi-process E2E tests (Milestone 6c-b).
- Client virtual sysroot `ld.lld` linking and external system libraries (Milestones 6d-1, 6d-2).

## Decisions this plan relies on

| ID | Summary |
|---|---|
| `DESIGN_BWOB` §3.2.D | Dual independent glibc constraints on Linux: `deps/*.so` `dlopen` requires `worker_glibc >= min_worker_glibc` & `toolchain.host_triple == req.host_triple`; `WORKER_NATIVE_LIBC` linking requires `worker.supports_native_linking`, `req.target_triple == req.host_triple`, `worker_glibc <= max_worker_glibc` (fail closed if `None`), and `toolchain.host_triple == req.target_triple` across worker assignment, `wait_queue`, `auto_install_targets`, and worker toolchain selection. |
| `DESIGN_BWOB` §3.2.D | Scoped `deps/` host-ABI detection (`f.canonical_path.starts_with("deps/")`), so `native/` and future `sysroot/` `.so` files never trigger `dlopen` checks. |
| `DESIGN_BWOB` §3.2.D | `ActionKey` is 100% unchanged when `link_mode == NONE`; when `link_mode == WORKER_NATIVE_LIBC`, hashes `link_mode` + `max_worker_glibc`. Coordinator enforces never caching linked non-`proc-macro` outputs (`link_mode != NONE && !proc_macro`), while preserving `cargo check` (`link_mode == NONE`) caching. |
| `DESIGN_BWOB` §3.2.D | Worker post-link ELF `DT_NEEDED` verification enforces the strict standard OS runtime allowlist (`libc.so.6`, `libm.so.6`, `libmvec.so.1`, `libdl.so.2`, `libpthread.so.0`, `librt.so.1`, `libutil.so.1`, `libgcc_s.so.1`, `ld-linux-*.so.*`) BEFORE uploading blobs; rejection returns a non-retryable terminal `LinkFallback` outcome without Coordinator failover retry and without decaying worker `speed_score`. |

## Versions

Zero new crate dependencies (`Cargo.toml` and `Cargo.lock` unchanged; zero-dependency `src/elf.rs` parses ELF64/ELF32 `PT_DYNAMIC`/`DT_NEEDED`).

## Phase Dependency Graph

```text
Wave 1:   6c-a.1 (proto + src/elf.rs + src/lib.rs + mechanical struct/oneof compile-green wiring)
            │
            ├───────────────────────┬───────────────────────┬───────────────────────┐
            ▼                       ▼                       ▼                       ▼
Wave 2:   6c-a.2 (action_key.rs) || 6c-a.3 (coordinator/) || 6c-a.4 (worker/) || 6c-a.5 (client/dag.rs)  [4x PARALLEL]
```

**Disjoint Edit lists in Wave 2 (all 4 phases run in parallel!):**
- **6c-a.2:** `src/action_key.rs`
- **6c-a.3:** `src/coordinator/state.rs`, `src/coordinator/service.rs`
- **6c-a.4:** `src/worker/toolchain.rs`, `src/worker/executor.rs`, `src/worker/runner.rs`, `tests/m6a1_tree_bundles_e2e.rs`
- **6c-a.5:** `src/client/dag.rs`

*(Wait: Phase `6c-a.3` calls `request_is_proc_macro(req)` — put `pub fn request_is_proc_macro(req: &ExecuteRequest) -> bool` and `pub fn request_link_mode(req: &ExecuteRequest) -> LinkMode` in `src/action_key.rs` right inside Wave 1 (`6c-a.1`) so `6c-a.2`, `6c-a.3`, `6c-a.4`, and `6c-a.5` are 100% independent in Wave 2!)*

---

## Phase 6c-a.1 — Proto3 Extensions, `src/elf.rs` `DT_NEEDED` Parser & Mechanical Compile-Green Wiring

**Goal:** Add additive Milestone 6c/6d proto3 definitions, implement the zero-dependency ELF `DT_NEEDED` parser + OS runtime allowlist in `src/elf.rs`, add `request_link_mode` / `request_is_proc_macro` helpers in `src/action_key.rs`, and update all struct literals / exhaustive oneof matches so the entire workspace compiles cleanly.

**Edit:**
- `proto/many_rusts.proto`
- `src/elf.rs` (new)
- `src/lib.rs`
- `src/action_key.rs` (add `request_link_mode` & `request_is_proc_macro` + mechanical `sample_request()` literals; full `6c-a.2` keying/sharding changes happen in Wave 2)
- `src/action_cache.rs` (mechanical `ActionResult` literals)
- `src/client/cargo_cmd.rs` (mechanical `WorkerSummary` literals)
- `src/client/daemon.rs` (mechanical `ExecuteRequest`/`GetActionResultRequest`/`ActionResult`/`WorkerSummary` literals + `execute_event::Event::LinkFallback` placeholder arm)
- `src/client/wrap.rs` (mechanical `ExecuteRequest`/`GetActionResultRequest`/`ActionResult` literals + `execute_event::Event::LinkFallback` placeholder arm)
- `src/coordinator/state.rs` (mechanical `ExecuteRequest`/`WorkerRegister`/`WorkerSummary` literals)
- `src/coordinator/service.rs` (mechanical `ExecuteRequest`/`GetActionResultRequest`/`ActionResult`/`WorkerRegister` literals + `worker_to_coordinator::Msg::JobLinkFallback` placeholder arm)
- `src/worker/executor.rs` (mechanical `ActionResult` literals)
- `src/worker/runner.rs` (mechanical `ExecuteRequest`/`WorkerRegister`/`ActionResult` literals)
- `tests/m2b_daemon_cargo_e2e.rs`
- `tests/m3_cluster_e2e.rs`
- `tests/m4a2_sched_opt_e2e.rs`
- `tests/m4a_perf_pipelining_e2e.rs`
- `tests/m4b_cross_compile_e2e.rs`
- `tests/m5a2_remote_rlib_sharding_e2e.rs`
- `tests/m5b_client_assembler_e2e.rs`
- `tests/m6a1_tree_bundles_e2e.rs`

**Contracts:**

1. `proto/many_rusts.proto` additive changes:
```protobuf
enum LinkMode {
  LINK_MODE_NONE = 0;
  LINK_MODE_WORKER_NATIVE_LIBC = 1;
  LINK_MODE_CLIENT_VIRTUAL_SYSROOT = 2;
}
```
- `ActionResult`: add `optional GlibcVersion linked_glibc = 5;`
- `WorkerSummary`: add `bool supports_native_linking = 12;`
- `GetActionResultRequest`: add `optional GlibcVersion max_worker_glibc = 5;`
- `ExecuteRequest`: add:
  ```protobuf
  LinkMode link_mode = 23;
  optional GlibcVersion min_worker_glibc = 24;
  optional GlibcVersion max_worker_glibc = 25;
  ```
- `LinkFallbackEvent` & `ExecuteEvent`:
  ```protobuf
  message LinkFallbackEvent {
    string reason = 1;
    repeated string missing_native_libs = 2;
  }
  ```
  Inside `ExecuteEvent.event` `oneof` (tag `12` — tags `7..=11` are outer fields!):
  ```protobuf
  LinkFallbackEvent link_fallback = 12;
  ```
- `WorkerRegister`: add `bool supports_native_linking = 10;`
- `JobLinkFallback` & `WorkerToCoordinator`:
  ```protobuf
  message JobLinkFallback {
    string job_id = 1;
    string reason = 2;
    repeated string missing_native_libs = 3;
  }
  ```
  Inside `WorkerToCoordinator.msg` `oneof` (tag `9`):
  ```protobuf
  JobLinkFallback job_link_fallback = 9;
  ```

2. `src/elf.rs` (exported via `pub mod elf;` in `src/lib.rs`):
```rust
#[derive(Debug, thiserror::Error)]
pub enum ElfError {
    #[error("invalid ELF magic or truncated header")]
    InvalidHeader,
    #[error("unsupported ELF class {0} or endianness {1}")]
    UnsupportedFormat(u8, u8),
    #[error("truncated or out-of-bounds ELF structure: {0}")]
    OutOfBounds(&'static str),
    #[error("malformed ELF dynamic string table")]
    MalformedStrtab,
}

/// Returns `true` when `data` begins with the 4-byte ELF magic `\x7fELF`.
pub fn is_elf_bytes(data: &[u8]) -> bool;

/// Parses all `DT_NEEDED` library names from an ELF32 or ELF64 (little- or big-endian)
/// binary or shared object without external crates.
/// - Reads `e_phoff`, `e_phentsize`, `e_phnum`: if `e_phnum == 0`, return `Ok(Vec::new())`
///   BEFORE validating `e_phentsize >= min_phdr_size` (so relocatable `.o`/`.dwo` ELFs never fail);
///   otherwise reject overflow/out-of-bounds and account for differing ELF64 vs ELF32 `Phdr`
///   layouts (`p_flags` at offset 4 in ELF64 vs. offset 24 in ELF32!).
/// - Collects `PT_LOAD` segments (`p_vaddr`, `p_filesz`, `p_offset`) and finds `PT_DYNAMIC`
///   (`p_offset`, `p_filesz`). If no `PT_DYNAMIC` segment exists (e.g. static executable),
///   returns `Ok(Vec::new())`.
/// - Walks `Elf{32,64}_Dyn` entries until `DT_NULL (0)`, collecting `DT_NEEDED (1)` string
///   offsets, `DT_STRTAB (5)` vaddr, and optional `DT_STRSZ (10)`.
/// - If `DT_NEEDED` is non-empty and `DT_STRTAB` is absent, return `Err(ElfError::MalformedStrtab)`.
/// - Maps `DT_STRTAB` vaddr to a file offset via `PT_LOAD` (`p_vaddr <= vaddr < p_vaddr + p_filesz`),
///   checking `strtab_off < data.len()` (against malformed `PT_LOAD` claiming `p_offset + p_filesz > data.len()`),
///   with fallback to treating `DT_STRTAB` as direct file offset ONLY if no `PT_LOAD` contains it
///   and it is `< data.len()`.
/// - Reads each NUL-terminated UTF-8 `DT_NEEDED` string bounded by `min(data.len(), strtab_off + strsz)`
///   (returning `Err(ElfError::MalformedStrtab)` if no NUL terminator exists within bounds or invalid UTF-8).
pub fn parse_dt_needed(data: &[u8]) -> Result<Vec<String>, ElfError>;

/// Strict Milestone 6c standard OS runtime `DT_NEEDED` allowlist:
/// exact match on `"libc.so.6" | "libm.so.6" | "libmvec.so.1" | "libdl.so.2" | "libpthread.so.0" | "librt.so.1" | "libutil.so.1" | "libgcc_s.so.1"`,
/// OR dynamic loader `"ld-linux-"` prefix containing `".so."` with no `'/'`.
pub fn is_allowed_native_dt_needed(name: &str) -> bool;

/// Parses `DT_NEEDED` from `data` and returns any entries NOT in `is_allowed_native_dt_needed`.
/// An empty `Ok(vec![])` means the ELF passed the strict native runtime allowlist.
pub fn check_native_elf_dt_needed(data: &[u8]) -> Result<Vec<String>, ElfError>;
```

3. Early helpers in `src/action_key.rs` (needed by Wave 2 `6c-a.2`, `6c-a.3`, `6c-a.4`):
```rust
pub fn request_link_mode(req: &ExecuteRequest) -> crate::proto::LinkMode {
    crate::proto::LinkMode::try_from(req.link_mode).unwrap_or(crate::proto::LinkMode::None)
}

/// Returns `true` ONLY when `req.normalized_args` (before `"--"`) has NO `--test` flag AND
/// specifies at least one `--crate-type` / `--crate-type=<csv>` item AND ALL specified crate
/// types are `"proc-macro"` (skipping `"--"` as a `--crate-type` value, matching
/// `analyze_cgu_sharding`). This ensures `--crate-type proc-macro --test` and
/// `--crate-type=bin,proc-macro` are NEVER misclassified as cacheable proc-macros!
pub fn request_is_proc_macro(req: &ExecuteRequest) -> bool
```

**Steps:**
1. Update `proto/many_rusts.proto`.
2. Create `src/elf.rs` and export `pub mod elf;` in `src/lib.rs`, with comprehensive unit tests (synthetic ELF64 LE, ELF64 BE, ELF32 LE, allowed vs disallowed `libssl.so.3`, static ELF with no `PT_DYNAMIC`, truncated/malformed ELF, and real `std::env::current_exe()` on Linux!).
3. Add `request_link_mode` and `request_is_proc_macro` to `src/action_key.rs`.
4. Update struct literals and oneof match arms across the Edit list so `cargo clippy --all-targets -- -D warnings` is completely green.

**Tests:**
- `elf::tests::parse_dt_needed_elf64_le_be_elf32_and_allowlist` — builds minimal synthetic ELF64 LE, ELF64 BE, and ELF32 LE binaries with `PT_LOAD` + `PT_DYNAMIC` + `DT_STRTAB` + `DT_NEEDED` (`libc.so.6`, `libmvec.so.1`, `ld-linux-x86-64.so.2`, and `libssl.so.3`), verifies `parse_dt_needed` extracts exact names and `check_native_elf_dt_needed` returns only `["libssl.so.3"]`, verifies static ELF (no `PT_DYNAMIC`) AND relocatable ELF (`e_phnum == 0, e_phentsize == 0`) return `Ok(vec![])`, and verifies truncated/OOB ELF returns `Err(...)`.
- `elf::tests::parse_dt_needed_on_real_linux_binary` (`#[cfg(all(target_os = "linux", target_env = "gnu"))]`) — parses `std::fs::read(std::env::current_exe().unwrap())` and verifies `parse_dt_needed` succeeds and contains `"libc.so.6"`.

**Done when:**
- On `precision-5770-vm`:
  - `cargo test --lib elf::tests` passes.
  - `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

**Commit:** `feat(m6c-a): add remote linking proto extensions, ELF DT_NEEDED parser, and mechanical wiring`

---

## Phase 6c-a.2 — Scoped `deps/` Host-ABI Detection, ABI-Safe `ActionKey` & Sharding Exclusions (`src/action_key.rs`)

**Goal:** Scope `request_requires_host_abi`/`request_needs_glibc` strictly to `deps/`, hash `link_mode` + `max_worker_glibc` into `ActionKey` only when `link_mode != NONE`, and exclude `link_mode != NONE` and `--test` from Milestone 5a-2 CGU sharding.

**Edit:**
- `src/action_key.rs`

**Contracts:**
1. Scope `request_requires_host_abi` and `request_needs_glibc` (`src/action_key.rs:33–45`):
   - Require `f.canonical_path.starts_with("deps/")` alongside `f.kind == InputKind::Regular as i32` and `.so`/`.dylib` suffix check!
   - This ensures `native/` `.so`s (and future Milestone 6d `sysroot/` `.so`s) NEVER falsely trigger `deps/` `dlopen` host-ABI or `min_worker_glibc` matching!
2. `compute_action_key` (`src/action_key.rs:47–94`):
   - Keep `link_mode == LinkMode::None as i32` **100% byte-for-byte unchanged** (hash NOTHING extra!).
   - When `req.link_mode != LinkMode::None as i32`:
     - Write `req.link_mode` via `write_i32(&mut h, req.link_mode)` (existing helper at `src/action_key.rs:7`).
     - When `req.link_mode == LinkMode::WorkerNativeLibc as i32`: hash `req.max_worker_glibc` (presence byte `0`/`1`, and if `Some(g)` write `g.major` and `g.minor`).
   - Do **NOT** hash `min_worker_glibc` (a runtime scheduler constraint for `deps/*.so`, not an output-changing ABI parameter when `deps/` `.so` digests are already in `input_manifest`!).
3. `analyze_cgu_sharding` (`src/action_key.rs:109–269`):
   - Immediately return `CguShardingAnalysis { eligible: false, .. }` (inline or via a tiny local helper) when `req.link_mode != LinkMode::None as i32`.
   - Track `is_test = true` when `arg == "--test"` (before `"--"`) and return ineligible when `is_test == true`.

**Tests:**
- `action_key::tests::host_abi_and_glibc_scoped_strictly_to_deps_prefix` — verifies `deps/0/libfoo.so` triggers both `request_requires_host_abi` and `request_needs_glibc`, while `native/0/libfoo.so` and `sysroot/lib/libc.so.6` return `false` for both!
- `action_key::tests::action_key_unchanged_for_link_mode_none_and_keys_worker_native_libc_max_glibc` — verifies:
  - `link_mode = NONE` produces the exact same key regardless of `min_worker_glibc` or `max_worker_glibc` (100% backward compatible!),
  - `link_mode = WORKER_NATIVE_LIBC` with `max_worker_glibc = 2.35` differs from `2.39` AND differs from `link_mode = NONE`,
  - `request_is_proc_macro` detects both `--crate-type proc-macro` and `--crate-type=proc-macro`.
- `action_key::tests::cgu_sharding_rejects_link_mode_nonzero_and_test_flag` — verifies nightly `-O` request with `link_mode = WORKER_NATIVE_LIBC` or `--test` returns `eligible == false` and `compute_sharded_action_key == None`.

**Done when:**
- On `precision-5770-vm`:
  - `cargo test --lib action_key::tests` passes.
  - `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

**Commit:** `feat(m6c-a): scope deps host-ABI, key WORKER_NATIVE_LIBC max_worker_glibc, and exclude linked/test from sharding`

---

## Phase 6c-a.3 — Coordinator Dual-glibc Scheduler, ABI-Safe AC & Non-Retryable `LinkFallback`

**Goal:** Implement `supports_native_linking` worker capability tracking, dual-glibc + `host_triple == target_triple` matching across assignment / `wait_queue` / `auto_install_targets`, ABI-safe Action Cache verification & linked-binary `no_cache` enforcement, and non-retryable `JobLinkFallback` -> `ExecuteEvent::LinkFallback` forwarding.

**Edit:**
- `src/coordinator/state.rs`
- `src/coordinator/service.rs`

**Contracts:**

1. `src/coordinator/state.rs`:
- Add `supports_native_linking: bool` to private `WorkerSessionEntry`, copy from `reg.supports_native_linking` in `register_worker`, and expose in `WorkerSummary.supports_native_linking` in `cluster_status`.
- Add `JobEvent::LinkFallback { reason: String, missing_native_libs: Vec<String> }`.
- Add helper:
  ```rust
  fn glibc_at_most(
      worker: Option<&GlibcVersion>,
      max_glibc: Option<&GlibcVersion>,
  ) -> bool {
      match (worker, max_glibc) {
          (Some(w), Some(m)) => (w.major, w.minor) <= (m.major, m.minor),
          _ => false, // fail closed!
      }
  }
  ```
- Update `QueuedWaiter` (`src/coordinator/state.rs:134`): **replace** `client_glibc: Option<GlibcVersion>` with `min_worker_glibc: Option<GlibcVersion>` (initialized from `req.min_worker_glibc.or(req.client_glibc)` for backward compat with pre-6c clients — avoiding a `dead_code` warning on unused `client_glibc`!), and add `link_mode: i32` and `max_worker_glibc: Option<GlibcVersion>`.
- Update `worker_matches_spec` (`src/coordinator/state.rs:1278`), `matches_requirements`, and `waiter_matches_worker`:
  - `needs_glibc`: check `glibc_at_least(worker.glibc_version.as_ref(), effective_min_glibc)` (where `effective_min_glibc` is `req.min_worker_glibc.as_ref().or(req.client_glibc.as_ref())` / `waiter.min_worker_glibc.as_ref()`).
  - Match `crate::proto::LinkMode::try_from(link_mode)` so unknown future `i32` values ALWAYS fail closed:
    - `Ok(LinkMode::None) => {}`
    - `Ok(LinkMode::WorkerNativeLibc) => {`
      - Require `worker.supports_native_linking == true`.
      - Require `target_triple == host_triple` (native Linux glibc only — defense-in-depth!).
      - Require `glibc_at_most(worker.glibc_version.as_ref(), max_worker_glibc)` (fails closed if `max_worker_glibc` or `worker.glibc_version` is `None`).
      - Inside the toolchain loop (`worker.toolchains.iter().any(|tc| ...)`): require `tc.host_triple == target_triple` in addition to `(!requires_host_abi || tc.host_triple == host_triple)` and `tc.target_triples.contains(target_triple)`!
    - `}`
    - `Ok(LinkMode::ClientVirtualSysroot) | Err(_) => return false` (fail closed until Milestone 6d-1 adds `supports_sysroot_lld_linking`!).
- Update `auto_install_targets` loop in `try_assign_job_for_waiter` (`src/coordinator/state.rs:656–681`):
  - Use `effective_min_glibc` for `needs_glibc`.
  - Match `crate::proto::LinkMode::try_from(req.link_mode)`:
    - `Ok(LinkMode::None) => {}`
    - `Ok(LinkMode::WorkerNativeLibc) => {`
      - Skip if `!w.supports_native_linking` OR `req.target_triple != req.host_triple` OR `!glibc_at_most(w.glibc_version.as_ref(), req.max_worker_glibc.as_ref())`.
      - Skip if `!w.toolchains.is_empty() && !w.toolchains.iter().any(|tc| tc.host_triple == req.target_triple)`.
    - `}`
    - `Ok(LinkMode::ClientVirtualSysroot) | Err(_) => continue` (fail closed!).

2. `src/coordinator/service.rs`:
- Helper `fn should_skip_action_cache(req: &ExecuteRequest) -> bool`:
  - Returns `true` when `req.no_cache` OR `crate::proto::LinkMode::try_from(req.link_mode).is_err()` OR (`req.link_mode != LinkMode::None as i32 && !crate::action_key::request_is_proc_macro(req)`) OR (`req.link_mode == LinkMode::WorkerNativeLibc as i32 && req.max_worker_glibc.is_none()`).
  - Use in `run_execute_task` at BOTH AC lookup (`!should_skip_action_cache(&req)`) and AC insertion (`!should_skip_action_cache(&req)`), so linked `bin`/`--test` outputs (and malformed `WORKER_NATIVE_LIBC` requests lacking `max_worker_glibc`) are NEVER cached while metadata-only `cargo check` (`link_mode == NONE`) and valid `proc-macro`s remain cacheable!
- Update `try_lookup_single_key` and `lookup_action_cache_entry` (`src/coordinator/service.rs:235–289`) to take `max_worker_glibc: Option<&GlibcVersion>`:
  - When `let Some(max_g) = max_worker_glibc`: verify `result.linked_glibc.as_ref()` is `Some(built)` with `(built.major, built.minor) <= (max_g.major, max_g.minor)` — if missing or newer, return `None` (cache miss) WITHOUT calling `state.action_cache.delete(key)` (so valid entries for newer-glibc clients are preserved!).
  - Pass `req.max_worker_glibc.as_ref()` in `get_action_result` (`line 984`) and in `run_execute_task` when `req.link_mode == LinkMode::WorkerNativeLibc as i32` (`line 2031`).
- In `InstallToolchain` dispatch (`src/coordinator/service.rs:2242`):
  - Set `requires_host_abi: crate::action_key::request_requires_host_abi(&req) || req.link_mode == LinkMode::WorkerNativeLibc as i32`.
- In `WorkerServiceImpl::worker_session` (`src/coordinator/service.rs:2680–2749`):
  - Handle `Some(worker_to_coordinator::Msg::JobLinkFallback(fb))`: call `state.touch_worker_liveness(...)` and `state.finish_job(session_id, &fb.job_id, JobEvent::LinkFallback { reason: fb.reason, missing_native_libs: fb.missing_native_libs })`.
- In `run_execute_task` unsharded event loop (`src/coordinator/service.rs:2316–2616`):
  - Handle `Some(JobEvent::LinkFallback { reason, missing_native_libs })`: send `execute_event::Event::LinkFallback(LinkFallbackEvent { reason, missing_native_libs })` via `send_execute_event` and `return;` immediately (**NEVER** `continue 'attempt` to retry on another worker!).

**Steps:**
1. Update `src/coordinator/state.rs` with `supports_native_linking`, `JobEvent::LinkFallback`, `glibc_at_most`, dual-glibc + native-host matching in `worker_matches_spec`/`wait_queue`/`auto_install_targets`.
2. Update `src/coordinator/service.rs` with `should_skip_action_cache`, `linked_glibc` AC verification, `InstallToolchain.requires_host_abi`, and non-retryable `JobLinkFallback` -> `ExecuteEvent::LinkFallback`.
3. Add unit tests in `src/coordinator/service.rs`.

**Tests:**
- `coordinator::service::tests::dual_glibc_matching_assign_wait_queue_and_auto_install` — registers two workers: W1 (`glibc 2.35`, `supports_native_linking = true`) and W2 (`glibc 2.39`, `supports_native_linking = true`) plus W3 (`glibc 2.35`, `supports_native_linking = false`):
  - `WORKER_NATIVE_LIBC` with `max_worker_glibc = 2.35` matches ONLY W1 (rejects W2 because `2.39 > 2.35`, rejects W3 because `!supports_native_linking`) across immediate assign, `wait_queue`, and `auto_install_targets`!
  - `WORKER_NATIVE_LIBC` with `min_worker_glibc = 2.35` (from `deps/0/libpm.so`) and `max_worker_glibc = 2.39` matches both W1 and W2, while `min_worker_glibc = 2.39` + `max_worker_glibc = 2.39` matches ONLY W2!
- `coordinator::service::tests::action_cache_verifies_linked_glibc_and_skips_linked_binaries` — verifies:
  - Linked `bin` (`link_mode = WORKER_NATIVE_LIBC`, `--crate-type bin`, even if `no_cache = false`) is NEVER stored in Action Cache, while metadata-only `bin` (`link_mode = NONE`) IS cached!
  - Cached `proc-macro` with `linked_glibc = 2.39` is rejected as a miss by `GetActionResult` with `max_worker_glibc = 2.35` and hits with `max_worker_glibc = 2.39`!
- `coordinator::service::tests::job_link_fallback_is_terminal_without_failover_retry` — with 2 eligible workers online, W1 sends `JobLinkFallback { reason: "disallowed DT_NEEDED: libssl.so.3", missing_native_libs: [] }`: asserts client immediately receives `ExecuteEvent::LinkFallback` and W2 receives **0** `AssignJob`s!

**Done when:**
- On `precision-5770-vm`:
  - `cargo test --lib coordinator::service::tests` passes.
  - `cargo test --lib coordinator::state::tests` passes.
  - `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

**Commit:** `feat(m6c-a): add Coordinator dual-glibc scheduler, ABI-safe AC, and non-retryable LinkFallback`

---

## Phase 6c-a.4 — Worker Native Linker Probe, Host Sysroot Selection, Post-Link `DT_NEEDED` Check & `LinkFallback`

**Goal:** Probe `cc` availability under `/usr/bin:/bin` on worker startup, advertise `supports_native_linking`, enforce `tc.host_triple == req.target_triple` on `WORKER_NATIVE_LIBC`, verify emitted ELF `DT_NEEDED` against the OS runtime allowlist before uploading blobs, record `ActionResult.linked_glibc`, and report `JobLinkFallback` without decaying `speed_score`.

**Edit:**
- `src/worker/toolchain.rs`
- `src/worker/executor.rs`
- `src/worker/runner.rs`
- `tests/m6a1_tree_bundles_e2e.rs` (mechanical `ExecutionContext` initializer at lines `591–601` + `ExecutionOutcome::LinkFallback` arm at lines `608–640`)

**Contracts:**

1. `src/worker/toolchain.rs`:
```rust
/// Probes whether a usable system C linker (`cc`) exists under the worker's sanitized
/// execution PATH (`/usr/bin:/bin`) on a glibc Linux host. Returns `false` on non-Linux
/// or musl hosts.
pub fn probe_native_linker_available() -> bool
```
- `#[cfg(target_os = "linux")]`: return `false` if `detect_glibc_version().is_none()`; otherwise spawn `std::process::Command::new("cc").arg("--version").env_clear().env("PATH", "/usr/bin:/bin").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status()` and return `Ok(s) && s.success()`.
- `#[cfg(not(target_os = "linux"))]`: return `false`.

2. `src/worker/executor.rs`:
- Add to `ExecutionOutcome` (`line 60`):
  ```rust
  LinkFallback {
      reason: String,
      missing_native_libs: Vec<String>,
  },
  ```
- Add to `ExecutionContext` (`line 81`):
  ```rust
  pub link_mode: crate::proto::LinkMode,
  pub worker_glibc: Option<crate::proto::GlibcVersion>,
  ```
  *(Update existing unit-test `ExecutionContext` initializers in `src/worker/executor.rs` AND `tests/m6a1_tree_bundles_e2e.rs:591–601` with `link_mode: LinkMode::None, worker_glibc: None`.)*
- Gate `.rmeta` pipelining (`src/worker/executor.rs:526`):
  - Change condition to `ctx.link_mode == crate::proto::LinkMode::None && ctx.shard_execution.is_none() && should_pipeline_rmeta(&ctx.normalized_args)` so `WORKER_NATIVE_LIBC` jobs NEVER upload `.rmeta` or emit `PipelinedMetadata` before post-link `DT_NEEDED` verification runs!
- In `LocalProcessExecutor::execute` (`src/worker/executor.rs:909–1031`, right after reading each emitted file's `data` and **BEFORE** uploading any output blob to CAS!):
  - When `ctx.link_mode == LinkMode::WorkerNativeLibc`:
    - Require `ctx.worker_glibc.is_some()` — if `None`, return `ExecutionOutcome::LinkFallback { reason: "worker glibc version unknown for native linking".into(), missing_native_libs: Vec::new() }`.
    - Perform a pre-upload verification pass over all collected emit files: for every emitted file where `crate::elf::is_elf_bytes(&data)`:
      - Call `crate::elf::check_native_elf_dt_needed(&data)`:
        - `Ok(disallowed)` if `!disallowed.is_empty()`: return `ExecutionOutcome::LinkFallback { reason: format!("disallowed DT_NEEDED in {}: {}", rel_path, disallowed.join(", ")), missing_native_libs: Vec::new() }` immediately (0 output blobs uploaded!).
        - `Err(err)`: return `ExecutionOutcome::LinkFallback { reason: format!("failed to parse ELF DT_NEEDED in {rel_path}: {err}"), missing_native_libs: Vec::new() }` immediately.
    - When building `ActionResult` (at `line 1026`), set `linked_glibc: if ctx.link_mode == LinkMode::WorkerNativeLibc { ctx.worker_glibc } else { None }`.

3. `src/worker/runner.rs`:
- On worker startup (`line 743`): compute `let supports_native_linking = probe_native_linker_available();` and set `supports_native_linking` on `WorkerRegister` (`line 906`).
- Pass `glibc_version` into `run_assigned_job` -> `ExecutionContext { ..., link_mode: crate::action_key::request_link_mode(&req), worker_glibc: glibc_version }`.
- In `find_matching_toolchain` (`src/worker/runner.rs:2421–2460`):
  - Match `crate::proto::LinkMode::try_from(req.link_mode)`:
    - `Ok(LinkMode::None) => {}` (existing behavior)
    - `Ok(LinkMode::WorkerNativeLibc) =>`: require `req.target_triple == req.host_triple` AND require `tc.info.host_triple == req.target_triple` unconditionally (do NOT fall back to `matches(tc, false)` cross-host sysroot!).
    - `Ok(LinkMode::ClientVirtualSysroot) | Err(_) => return None` (fail closed until Milestone 6d-1!).
- In `run_assigned_job` outcome handling (`src/worker/runner.rs:2288–2393` — all **three** `ExecutionOutcome` matches!):
  1. Line `2288` (lease release): `ExecutionOutcome::LinkFallback { .. } => lease.release_normal()`.
  2. Line `2306` (`if let Some(shard_index) = shard_role_index` SHARD branch): `ExecutionOutcome::LinkFallback { reason, .. } => send_job_error(&out_tx, job_id, format!("unexpected LinkFallback for SHARD job: {reason}")).await`.
  3. Line `2356` (normal job completion): `ExecutionOutcome::LinkFallback { reason, missing_native_libs }`: do **NOT** call `update_speed_score_error` (preserving worker `speed_score`!), and send `worker_to_coordinator::Msg::JobLinkFallback(JobLinkFallback { job_id, reason, missing_native_libs })`.

**Steps:**
1. Add `probe_native_linker_available` in `src/worker/toolchain.rs` + unit test.
2. Add `ExecutionOutcome::LinkFallback`, `ExecutionContext::{link_mode, worker_glibc}`, pipelining gate, pre-upload ELF `DT_NEEDED` allowlist verification, and `ActionResult.linked_glibc` in `src/worker/executor.rs` (+ mechanical update in `tests/m6a1_tree_bundles_e2e.rs:591–640`) + unit tests.
3. Wire `supports_native_linking`, `find_matching_toolchain` native-host & unknown-mode check, and non-decaying `JobLinkFallback` across all 3 outcome matches in `src/worker/runner.rs` + unit tests.

**Tests:**
- `worker::toolchain::tests::probe_native_linker_available_matches_host_cc` (`#[cfg(target_os = "linux")]`) — verifies `probe_native_linker_available()` runs cleanly and matches `detect_glibc_version().is_some() && (Path::new("/usr/bin/cc").exists() || Path::new("/bin/cc").exists())`.
- `worker::executor::tests::executor_worker_native_libc_verifies_dt_needed_and_records_linked_glibc` — compiles a real tiny Rust binary (`--crate-type bin`) via `LocalProcessExecutor` with `link_mode = WorkerNativeLibc` and `worker_glibc = Some((2, 35))`: asserts `ExecutionOutcome::Completed`, `result.linked_glibc == Some((2, 35))`, and output `OutputFile.is_executable == true`; also tests a mock script emitting a synthetic ELF (`> MAX_INLINE_OUTPUT_FILE_BYTES`, or checking `MockUploader` recorded 0 uploads) with `DT_NEEDED: libssl.so.3` and asserts `ExecutionOutcome::LinkFallback` with **0** blobs uploaded!
- `worker::runner::tests::worker_find_matching_toolchain_enforces_native_host_for_worker_native_libc` — verifies `WORKER_NATIVE_LIBC` rejects a cross-host sysroot (and rejects `ClientVirtualSysroot` / unknown `i32`) even when `deps/` has no `.so`, and selects only `tc.host_triple == req.target_triple`.
- `worker::runner::tests::worker_run_assigned_job_link_fallback_preserves_speed_score` — uses a mock `Executor` returning `ExecutionOutcome::LinkFallback` to verify `run_assigned_job` sends `worker_to_coordinator::Msg::JobLinkFallback` and leaves `speed_score` completely unchanged!

**Done when:**
- On `precision-5770-vm`:
  - `cargo test --lib worker::toolchain::tests` passes.
  - `cargo test --lib worker::executor::tests` passes.
  - `cargo test --lib worker::runner::tests` passes.
  - `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

**Commit:** `feat(m6c-a): add worker native linker probe, post-link DT_NEEDED allowlist, and JobLinkFallback`

---

## Phase 6c-a.5 — `DagStore` `linked_glibc` Sidecar Persistence & `ResolvedDeps::min_worker_glibc`

**Goal:** Persist `linked_glibc` (`<digest>.glibc.json`) in `DagStore` so materialized and hydrated `.so` files retain their `G_built` version across builds, load it automatically during transitive DAG resolution, and expose `ResolvedDeps::min_worker_glibc`.

**Edit:**
- `src/client/dag.rs`

**Contracts:**
1. Sidecar struct & methods on `DagStore` (`src/client/dag.rs`):
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct LinkedGlibcRecord {
    major: u32,
    minor: u32,
}

impl DagStore {
    /// Atomically persists `<digest>.glibc.json` recording the glibc version `(major, minor)`
    /// against which a `.so` artifact (`digest`) was linked (`G_built`).
    /// Automatically covered by `prune_expired_dag_files` (which sweeps all `*.json` files).
    pub fn record_linked_glibc(&self, digest: &str, glibc: (u32, u32)) -> anyhow::Result<()>;

    /// Loads the persisted `(major, minor)` glibc version for `digest`, or `Ok(None)` if absent.
    pub fn load_linked_glibc(&self, digest: &str) -> anyhow::Result<Option<(u32, u32)>>;
}
```
- Use the exact same shard-path + `CasStore::validate_digest` + `Self::write_json_atomic` persistence pattern as `rmeta_pair_path`/`rlib_pair_path` (`self.root.join(&digest[0..2]).join(&digest[2..4]).join(format!("{digest}.glibc.json"))`).

2. Populate `linked_glibc` for real/hydrated `.so` files in BOTH `resolve_transitive_closure_with_mode` and `resolve_transitive_closure_with_daemon_mode`:
- Pass `dag_store: &DagStore` (or `self`) into `ResolvedDepAccum::push` (`src/client/dag.rs:154–182`): whenever `is_so` (`ArtifactKind::So`) and `info.linked_glibc.is_none()`, compute `let linked_glibc = info.linked_glibc.or_else(|| dag_store.load_linked_glibc(&info.digest).ok().flatten());` so EVERY direct and transitive real/hydrated `.so` push site picks up `G_built` automatically without risking a missed site! (If `DepFileInfo.linked_glibc` is already `Some(...)` from a `MRSTUB01` stub, preserve it directly without disk lookup.)

3. Helper on `ResolvedDeps` (strict fail-closed semantics!):
```rust
/// Computes `min_worker_glibc = max(G_built)` across all `deps/` `.so` inputs in `self.files`.
/// Returns `None` when `!self.has_so_inputs`.
/// For each `f` where `f.is_so`, resolves `let ver = f.linked_glibc.or_else(|| fallback_client_glibc.map(|g| (g.major, g.minor)))?;`
/// — failing closed (`return None`) if ANY `.so` has neither a recorded `linked_glibc` nor a
/// `fallback_client_glibc` (never silently ignoring an unknown `.so`!).
pub fn min_worker_glibc(
    &self,
    fallback_client_glibc: Option<crate::proto::GlibcVersion>,
) -> Option<crate::proto::GlibcVersion>
```

**Tests:**
- `client::dag::tests::dag_store_linked_glibc_roundtrip_and_resolved_min_worker_glibc` — verifies:
  - `record_linked_glibc` / `load_linked_glibc` roundtrip (and `Ok(None)` when absent),
  - real (non-stub) `.so` file in `resolve_transitive_closure_with_mode` picks up `linked_glibc` from `DagStore`,
  - `ResolvedDeps::min_worker_glibc` returns `None` with no `.so`, returns `max((2, 35), (2, 38)) = (2, 38)` across two `.so`s (one stub with `2.35`, one real `.so` with `2.38` from `DagStore`), returns `None` (fail closed!) when one `.so` has `Some((2, 35))`, a second `.so` has `None`, and `fallback_client_glibc` is `None`, and falls back to `fallback_client_glibc` when `Some(...)`!

**Done when:**
- On `precision-5770-vm`:
  - `cargo test --lib client::dag::tests` passes.
  - `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

**Commit:** `feat(m6c-a): persist linked_glibc sidecar in DagStore and compute ResolvedDeps::min_worker_glibc`
