# Milestone 6c-b — Client Remote `proc-macro` (Global), BwoB Remote Binary Linking & E2E Tests

## Summary

Milestone 6c-b builds directly on Milestone 6c-a's compiled and verified foundations (`src/elf.rs`, `LinkMode`/`ActionResult.linked_glibc`/`JobLinkFallback`, scoped `deps/` host-ABI & ABI-safe `ActionKey`, Coordinator dual-glibc scheduler + ABI-safe AC + non-retryable `LinkFallback`, Worker `supports_native_linking` + pre-upload `DT_NEEDED` allowlist, and `DagStore` `<digest>.glibc.json` sidecar) to complete Milestone 6c end-to-end across 5 phases in 3 waves:
1. **Wave 1 (3 parallel phases):**
   - **`6c-b.1`** (`src/client/classify.rs` + minimal placeholder match in `src/client/wrap.rs`): Classify self-contained compiled `proc-macro`, `bin`, and `--test` invocations as `Classification::RemoteLinkable { remote, shardable_fallback, dag_ctx }`, enforcing all Milestone 6c link guards (no custom `-C linker=`, no non-default `-C linker-flavor=`, no `-C linker-plugin-lto`, no `-static` / `+crt-static`, no unsafe/local-path `-C link-arg=`/`-C link-args=`, no external `-L native=` or `-L framework=`, only in-target static libs + standard OS runtime `-l` libs), while preserving `ShardableLocalLink` for `cdylib`/`dylib` or binaries disqualified from remote linking.
   - **`6c-b.2`** (`src/client/daemon.rs`): Cache `has_native_linking_worker` in `ClusterCapabilities` / `ClusterHostSnapshot` / `DaemonResponse::TreeBundleWorker`, send `max_worker_glibc` on `GetActionResultRequest` with client-side defense-in-depth `result.linked_glibc <= max_worker_glibc` verification, and handle `ExecuteEvent::LinkFallback` cleanly as `RemotePipelineOutcome::Fallback`.
   - **`6c-b.3`** (`src/client/rewrite.rs`, `src/elf.rs`): Match linker errors (`linking with ... failed`) in `should_fallback_on_compile_error` so remote link failures fall back cleanly to local hydration + linking, plus fold in the 3 minor `src/elf.rs` hardening items from M6c-a review.
2. **Wave 2 (`6c-b.4` — `src/client/wrap.rs`):** Wire global remote `proc-macro` compilation (both BwoB and non-BwoB) and BwoB remote binary linking (`--crate-type bin`, `--test`) with native Linux glibc guards, mixed-version `has_native_linking_worker` capability gate (daemon + direct paths), `prefer_rmeta = false`, `min_worker_glibc` / `max_worker_glibc` / `link_mode = WORKER_NATIVE_LIBC`, `CrateTimeKind::{Lib,Bin,Test}`, `omit_output_blobs = false` + `no_cache = true` for linked binaries, `StubMetadata.linked_glibc` + `DagStore` empty edges `[]` + `.glibc.json` recording for remote and local `.so`s, precedence over Milestone 5b under BwoB, and clean hydrate-and-local fallback on `LinkFallback` or linker failure.
3. **Wave 3 (`6c-b.5` — `tests/m6c_remote_linking_e2e.rs`):** 6 comprehensive non-vacuous E2E tests verifying global remote `proc-macro`, BwoB end-to-end binary/`--test` linking with 0 `.rlib` downloads, heterogeneous `2.39` laptop + `2.35` LTS worker dual-glibc behavior, non-retryable post-link `DT_NEEDED` `LinkFallback` -> local hydrate fallback, legacy pre-6c cluster compatibility, and BwoB precedence over Milestone 5b.

## Prerequisites

- `main` at `1b48939` (Milestone 6c-a merged, 345 tests + clippy green).
- All Rust builds, `cargo clippy`, and `cargo test` commands run remotely on `precision-5770-vm` (never locally on `ragnarok`).

## Read first

- `docs/DESIGN_BWOB.md` §3.2.D, §3.3, §4, §5.3, §6 (`Milestone 6c`).
- `src/client/classify.rs` (`ClassifiedRemote`, `ClassifiedLocalLink`, `Classification`, `CrateTimeKind`, `classify_rustc_args`).
- `src/client/daemon.rs` (`ClusterCapabilities`, `ClusterHostSnapshot`, `DaemonResponse::TreeBundleWorker`, `execute_remote_pipeline`, `DaemonClient::cluster_capabilities`).
- `src/client/rewrite.rs` (`should_fallback_on_compile_error`).
- `src/client/wrap.rs` (`run_wrap_inner`, `maybe_record_local_json_artifact`, `try_remote_execute`, `materialize_remote_outputs`, `try_client_assembler_sharding`).
- `src/client/dag.rs` (`DagStore::record_linked_glibc`, `ResolvedDeps::min_worker_glibc`).

## What it is, and what it is not

**What it is:**
- Global remote Linux `proc-macro` `.so` compilation (BwoB stubbed + non-BwoB materialized, ABI-safe Action Cache).
- BwoB self-contained remote `--crate-type bin` / `--test` linking (materialized `0o755` executable, uncached, taking precedence over Milestone 5b under BwoB).
- Full dual-glibc heterogeneous cluster support (`2.39` laptop + `2.35` LTS workers) and mixed-version pre-6c Coordinator/worker compatibility.

**What it is not (deferred to Milestones 6d-1 / 6d-2):**
- Newer-glibc workers linking for older-glibc clients via client ELF64 Interface Stub virtual sysroot + `ld.lld` (Milestone 6d-1).
- External dynamic/static system library resolution (`-lssl`, `-lpq`, `-lsqlite3`, etc.) (Milestone 6d-2).

## Decisions this plan relies on

| ID | Summary |
|---|---|
| `DESIGN_BWOB` §3.2.D, §5.3 | Remote `proc-macro` compilation enabled **globally** (both BwoB and non-BwoB) on native Linux glibc non-static targets when `has_native_linking_worker == true`. |
| `DESIGN_BWOB` §3.2.D | Remote `--crate-type bin` / `--test` linking enabled under **BwoB** on native Linux glibc non-static targets when `has_native_linking_worker == true`, taking precedence over Milestone 5b client-assembler sharding, with `omit_output_blobs = false` and `no_cache = true`. |
| `DESIGN_BWOB` §3.2.D | Mixed-version capability gate: emit `link_mode = WORKER_NATIVE_LIBC` ONLY when `ClusterStatus` confirms at least one online worker with `supports_native_linking == true` (both daemon and direct paths). |
| `DESIGN_BWOB` §3.2.D | Any no-matching-worker, `LinkFallback`, linker compile error (`linking with ... failed`), or `# env-dep:` mismatch falls back cleanly to Milestone 5b (if shardable) or local `rustc` (hydrating stubs automatically). |

## Versions

Zero new crate dependencies (`Cargo.toml` and `Cargo.lock` unchanged).

## Phase Dependency Graph

```text
Wave 1:   6c-b.1 (classify.rs + minimal wrap.rs arm)  ||  6c-b.2 (daemon.rs)  ||  6c-b.3 (rewrite.rs + elf.rs polish)  [3x PARALLEL]
            │                                                │                       │
            └────────────────────────────────────────────────┴───────────────────────┘
                                                             ▼
Wave 2:   6c-b.4 (src/client/wrap.rs: global remote proc-macro & BwoB remote binary linking)
            │
            ▼
Wave 3:   6c-b.5 (tests/m6c_remote_linking_e2e.rs: full Milestone 6c E2E suite)
```

**Disjoint Edit lists in Wave 1 (all 3 phases run in parallel):**
- **6c-b.1:** `src/client/classify.rs`, `src/client/wrap.rs` (minimal mechanical `Classification::RemoteLinkable` placeholder match arm at line `487` and test update at line `4768`)
- **6c-b.2:** `src/client/daemon.rs`
- **6c-b.3:** `src/client/rewrite.rs`, `src/elf.rs`

---

## Phase 6c-b.1 — Client Classifier Remote `proc-macro`, `bin` & `--test` Eligibility (`src/client/classify.rs`)

**Goal:** Classify self-contained compiled `proc-macro`, `bin`, and `--test` invocations as `Classification::RemoteLinkable { remote, shardable_fallback, dag_ctx }` while enforcing all Milestone 6c link-flag/native-lib guards and preserving `ShardableLocalLink` for `cdylib`/`dylib` or remote-link-disqualified binaries.

**Edit:**
- `src/client/classify.rs`
- `src/client/wrap.rs` (minimal mechanical `Classification::RemoteLinkable` fallback arm at line `487` + test assertion update at line `4768`)

**Contracts:**

1. Types in `src/client/classify.rs`:
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteLinkKind {
    None,
    ProcMacro,
    Bin,
    Test,
}
```
- Add to `ClassifiedRemote` (`src/client/classify.rs:34`):
  - `pub crate_time_kind: CrateTimeKind` (`CrateTimeKind::Lib` for `rlib`/`rmeta`/`proc-macro`, `CrateTimeKind::Bin` for `bin`, `CrateTimeKind::Test` for `--test`)
  - `pub remote_link_kind: RemoteLinkKind` (`RemoteLinkKind::None` for `RemoteEligible` / `ShardableLocalLink.remote_shard`, and `ProcMacro`/`Bin`/`Test` for `RemoteLinkable.remote`)
- Add variant to `Classification` (`src/client/classify.rs:68`):
  ```rust
  RemoteLinkable {
      remote: ClassifiedRemote,
      shardable_fallback: Option<ClassifiedLocalLink>,
      dag_ctx: DagLocalContext,
  },
  ```

2. Link-flag & native-library guards tracked during `classify_rustc_args` (`src/client/classify.rs`):
- Track `remote_link_disqualified: bool = false` (never rejecting `rlib`/`rmeta` or `ShardableLocalLink`, ONLY disqualifying `RemoteLinkable`!) and `remote_link_static_libs: Vec<(String, bool /* is_verbatim */)>` (all `-l static[...]` libs — BOTH `+bundle` AND `-bundle` — needed at final link time!):
  - **Codegen `-C` / `--codegen` flags** (normalizing `_` to `-` on the key via `raw_key.replace('_', "-")`, matching `check_codegen_value` / `update_cgu_codegen_flags` / `is_linker_only_codegen_val`):
    - `linker` (custom host linker `-C linker=...`) -> `remote_link_disqualified = true`.
    - `linker-flavor` (any explicit `-C linker-flavor=...`) -> `remote_link_disqualified = true`.
    - `linker-plugin-lto` (already tracked in `linker_plugin_lto` -> when `true`, disqualifies remote linking).
    - `target-feature`: if any comma-separated item equals `"+crt-static"` -> `remote_link_disqualified = true`.
    - `link-arg` / `link-args`: if there is NO `=` value (bare `-C link-arg` / `-C link-args`), set `remote_link_disqualified = true`. Otherwise split value on ASCII whitespace (for `link-args`) or inspect single token (for `link-arg`). For each token, if it starts with `"-Wl,"`, split `tok.strip_prefix("-Wl,")` on `','` and check EVERY comma-separated sub-token (closing `-Wl,--as-needed,-static` / `-Wl,-z,relro,-lssl` bypasses!) against the same unsafe predicate: any token/sub-token that is empty, contains `'/'` or `'@'` or `".so."`, ends with `".o" | ".a" | ".so" | ".ld" | ".lds"`, equals `"-static" | "-Bstatic" | "-static-pie" | "-static-libgcc"`, or starts with `"-T" | "--script" | "--version-script" | "--dynamic-list" | "-fuse-ld" | "-L" | "-l"` -> set `remote_link_disqualified = true`!
  - **`-L` search paths:**
    - `LibSearchKind::Framework(_)` -> `remote_link_disqualified = true`.
    - `LibSearchKind::Native(d)` where `!is_in_allowed_target_roots(&dir_abs)` (external `-L native=<dir>`) -> `remote_link_disqualified = true`.
  - **`-l` library flags:**
    - Helper `fn is_allowed_native_link_lib(name: &str) -> bool`:
      `matches!(name, "c" | "m" | "dl" | "pthread" | "rt" | "util" | "gcc_s")`
    - For `-l static[...]=<name>[:<rename>]`:
      - If `lookup_name.contains('/') || lookup_name.contains("..")`: set `remote_link_disqualified = true` (and if `bundle`, keep existing `local_only!`).
      - Push `(lookup_name.to_string(), is_verbatim)` to `remote_link_static_libs` (covering BOTH `+bundle` and `-bundle`!).
    - For `-l dylib[...]=<name>[:<rename>]` or bare `-l <name>[:<rename>]` (no `=`, extracting `lookup_name = rename.unwrap_or(name)` in BOTH forms!):
      - If `!is_allowed_native_link_lib(lookup_name)`: set `remote_link_disqualified = true`.
    - For any other `-l <kind>=...` (e.g. `framework`, `raw-dylib`): set `remote_link_disqualified = true`.

3. Pass 3 classification order in `classify_rustc_args` (`src/client/classify.rs:1173–1400`):
- **Branch 1 (unchanged):** Metadata-only (`!is_test_crate && emit_kinds` all `metadata|dep-info`) -> `Classification::RemoteEligible` (`crate_time_kind: Lib`, `remote_link_kind: None`). *(Preserves `cargo check` on `bin` and `proc-macro` as cacheable `link_mode = NONE`!)*
- **Branch 2 (unchanged):** Compiled `lib`/`rlib` (`!is_test_crate && is_compiled_emit && crate_types` all `lib|rlib`) -> `Classification::RemoteEligible` (`crate_time_kind: Lib`, `remote_link_kind: None`).
- **Branch 3 (NEW — Remote Linkable `proc-macro` / `bin` / `--test` + optional `ShardableLocalLink` fallback):**
  - Determine `remote_link_kind`:
    - `is_compiled_emit && !is_test_crate && crate_types.len() == 1 && crate_types[0] == "proc-macro"` -> `RemoteLinkKind::ProcMacro` (`crate_time_kind = CrateTimeKind::Lib`)
    - `is_compiled_emit && is_test_crate && crate_types.iter().all(|ct| ct == "bin")` -> `RemoteLinkKind::Test` (`crate_time_kind = CrateTimeKind::Test`)
    - `is_compiled_emit && !is_test_crate && (crate_types.is_empty() || (crate_types.len() == 1 && crate_types[0] == "bin"))` -> `RemoteLinkKind::Bin` (`crate_time_kind = CrateTimeKind::Bin`)
    - Otherwise `RemoteLinkKind::None`.
  - Check whether `remote_link_candidate` is eligible:
    - `remote_link_kind != RemoteLinkKind::None`
    - `!remote_link_disqualified && !linker_plugin_lto`
    - Every `(name, is_verbatim)` in `&remote_link_static_libs` exists as `lib{name}.a` (or verbatim `name`) inside `native_search_dirs` (collecting `verbatim_static_files`)!
  - Compute `shardable_fallback: Option<ClassifiedLocalLink>` using the exact existing Milestone 5b logic (`is_compiled_emit && is_local_link_crate_type && !matches!(explicit_codegen_units, Some(0 | 1)) && !linker_plugin_lto && !explicit_lto_non_off`).
  - **Return precedence:**
    - Note on ownership: because Pass 3 (`classify.rs:1316–1396`) currently moves `normalized_args`, `direct_externs`, `dep_search_dirs`, `input_rs_abs`, and `dag_ctx` into `ClassifiedLocalLink`, build `shardable_fallback` from cloned inputs (or build `remote` before consuming/stripping `normalized_args` for `shardable_fallback`) so BOTH `remote` (with `--out-dir /__many_rusts__/emit` prepended when `!saw_out_dir` AND shifting `remote.input_rs_arg_idx += 2` and each `remote.direct_externs[k].arg_idx += 2` matching Branches 1 & 2, keeping original `--emit` WITHOUT Milestone 5b's `--emit=dep-info,link` injection and keeping all in-target `-L native=` and `-l` flags intact) AND `shardable_fallback` (with Milestone 5b's linker-flag stripping and `--emit=dep-info,link` injection) are exact!
    - If `remote_link_candidate` is eligible:
      - Return `Classification::RemoteLinkable { remote, shardable_fallback, dag_ctx }`.
    - Else if `let Some(local_link) = shardable_fallback`:
      - Return `Classification::ShardableLocalLink(local_link)`.
    - Else:
      - `local_only!("unsupported emit or crate-type")` (or existing specific Milestone 5b reason!).

4. Minimal mechanical wiring in `src/client/wrap.rs` (full wiring happens in Phase `6c-b.4`):
- At `src/client/wrap.rs:487`: add arm `Classification::RemoteLinkable { shardable_fallback: Some(local_link), .. }` delegating to the existing `ShardableLocalLink` branch (or returning `run_local_with_dag` when `shardable_fallback` is `None`) so existing behavior is 100% preserved until `6c-b.4`!
- Update `src/client/wrap.rs:4768` (`--crate-type=bin main.rs`) to match `Classification::RemoteLinkable { shardable_fallback: Some(_), .. }`, and update the exhaustive `match classify_rustc_args(...)` arms in `src/client/classify.rs` unit tests for `Classification::RemoteLinkable { .. }`.

**Tests:**
- Update existing `src/client/classify.rs` unit tests (`2128–2142` and `2216–2225`) where plain `bin`, `--test`, `proc-macro`, `bin -C codegen-units=1`, and `bin -C lto=thin` now classify as `Classification::RemoteLinkable` (verifying `shardable_fallback.is_some()` vs `None`!).
- Add `client::classify::tests::classify_remote_linkable_proc_macro_bin_test_and_disqualifiers`:
  - `proc-macro` -> `RemoteLinkable { remote_link_kind: ProcMacro, shardable_fallback: None }`,
  - `bin` with `-C lto=thin` -> `RemoteLinkable { remote_link_kind: Bin, shardable_fallback: None }`,
  - `bin` with `-l static:-bundle=foo` (present in in-target `native_search_dirs`) + `-l m` -> `RemoteLinkable`,
  - `bin` with `-l ssl`, `-L native=/usr/lib`, `-C linker=clang`, `-C linker-flavor=ld.lld`, `-C target-feature=+crt-static`, `-C link-arg=-static`, or `-C link-arg=-Tscript.ld` -> NOT `RemoteLinkable` (falls back to `ShardableLocalLink` for shardable `bin`, or `LocalOnly` for `proc-macro`!).

**Done when:**
- On `precision-5770-vm`:
  - `cargo test --lib client::classify::tests` passes.
  - `cargo test --lib client::wrap::tests` passes.
  - `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

**Commit:** `feat(m6c-b): classify remote-linkable proc-macro, bin, and test targets with link guards`

---

## Phase 6c-b.2 — Daemon Native-Linking Capability Cache, AC `linked_glibc` Guard & `LinkFallback` (`src/client/daemon.rs`)

**Goal:** Propagate `has_native_linking_worker` through `ClusterHostSnapshot`/`ClusterCapabilities`/`DaemonResponse::TreeBundleWorker`, pass `max_worker_glibc` on `GetActionResultRequest` with client-side `result.linked_glibc` verification, and translate `ExecuteEvent::LinkFallback` into `RemotePipelineOutcome::Fallback`.

**Edit:**
- `src/client/daemon.rs`

**Contracts:**
1. Capabilities (`src/client/daemon.rs`):
   - Add `pub has_native_linking_worker: bool` to `ClusterCapabilities` (`line 548`) and `ClusterHostSnapshot` (`line 554`).
   - In `ClusterHostSnapshot::from_status` (`line 569`): set `has_native_linking_worker: status.workers.iter().any(|w| w.supports_native_linking)`.
   - Add `#[serde(default)] has_native_linking_worker: bool` to `DaemonResponse::TreeBundleWorker` (`line 277`), populate in `cached_cluster_capabilities` (`line 1274`), `handle_connection` (`line 2265`), and `DaemonClient::cluster_capabilities` (`line 5274`).
   - Update existing `ClusterCapabilities { .. }` test literals at lines `8394, 8408`.
2. `execute_remote_pipeline` (`src/client/daemon.rs`):
   - Add helper `fn linked_glibc_compatible_for_request(req: &ExecuteRequest, result: &ActionResult) -> bool`:
     - When `req.link_mode != crate::proto::LinkMode::WorkerNativeLibc as i32`: return `true`.
     - Otherwise return `matches!((result.linked_glibc, req.max_worker_glibc), (Some(built), Some(max_g)) if (built.major, built.minor) <= (max_g.major, max_g.minor))`.
   - On `GetActionResultRequest` (`line 2720`, `max_worker_glibc` at `line 2725`): set `max_worker_glibc: if req.link_mode == crate::proto::LinkMode::WorkerNativeLibc as i32 { req.max_worker_glibc } else { None }`.
   - On `GetActionResult` hit (`line 2731`): check `linked_glibc_compatible_for_request(&req, &result)` — if `false` (e.g. legacy pre-6c Coordinator ignoring `max_worker_glibc`), treat as a cache miss (fall through to `Execute`, NEVER returning an incompatible binary!).
   - On `ExecuteEvent::Completed(result)` (`line 3086`, covering the 1-RTT inline fast path too!): when `result.exit_code == 0 && !linked_glibc_compatible_for_request(&req, &result)`, return `RemotePipelineOutcome::Fallback { reason: "remote linked_glibc incompatible with client max_worker_glibc".into(), retry_without_tree_bundles: false }` (releasing `local_claim` cleanly)!
   - Note: `Some(execute_event::Event::LinkFallback(fb))` at `line 3177` is already wired in `1b48939` — verify it drops `local_claim` (without parking a handoff claim) and returns `RemotePipelineOutcome::Fallback { reason: format!("remote link fallback: {}", fb.reason), retry_without_tree_bundles: false }` cleanly, and exercise it in the unit test below!
   - Also on `UnavailableReason` (`line 3170`), set `retry_without_tree_bundles = false` when `req.link_mode != LinkMode::None as i32` (avoiding a wasted per-file retry when no native-linking worker matched glibc!).

**Tests:**
- `client::daemon::tests::cluster_capabilities_propagates_has_native_linking_worker_and_link_fallback_falls_back` — verifies:
  - `DaemonClient::cluster_capabilities` reports `has_native_linking_worker == true` when a worker advertises `supports_native_linking: true` and `false` otherwise,
  - `execute_remote_pipeline` treats a `GetActionResult` hit with `linked_glibc = 2.39 > max_worker_glibc = 2.35` as a miss and proceeds to `Execute`,
  - `ExecuteEvent::LinkFallback` returns `RemotePipelineOutcome::Fallback` cleanly!

**Done when:**
- On `precision-5770-vm`:
  - `cargo test --lib client::daemon::tests` passes.
  - `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

**Commit:** `feat(m6c-b): expose has_native_linking_worker capability and handle LinkFallback in daemon`

---

## Phase 6c-b.3 — Linker-Error Compile Fallback & `src/elf.rs` Review Polish (`src/client/rewrite.rs`, `src/elf.rs`)

**Goal:** Add `"linking with ... failed"` linker-error fallback matching in `should_fallback_on_compile_error` (`src/client/rewrite.rs`), and apply the 3 minor `src/elf.rs` hardening items from M6c-a code review.

**Edit:**
- `src/client/rewrite.rs`
- `src/elf.rs`

**Contracts:**
1. `src/client/rewrite.rs`:
   - In `should_fallback_on_compile_error` (`src/client/rewrite.rs:589–650`): inside the `for text in &texts` loop, add per-line matching (avoiding cross-line false positives in unrelated diagnostics!):
     ```rust
     if text.lines().any(|line| line.contains("linking with ") && line.contains("failed")) {
         return true;
     }
     ```
     so any remote worker linker error (`error: linking with \`cc\` failed: exit status: 1`) triggers clean local hydration + linking fallback!
2. `src/elf.rs` (3 minor polish items from M6c-a review):
   - Tighten `is_allowed_native_dt_needed` dynamic loader check to:
     `name.strip_prefix("ld-linux-").and_then(|r| r.split_once(".so.")).is_some_and(|(arch, ver)| !arch.is_empty() && !ver.is_empty()) && !name.contains('/')`.
   - Use `offset.checked_add(N)` in `Endian::read_{u16,u32,i32,u64,i64}` returning `ElfError::OutOfBounds(...)`.
   - Add `build_synthetic_elf32(Endian::Big, &libs)` to `elf::tests::parse_dt_needed_elf64_le_be_elf32_and_allowlist` plus degenerate `"ld-linux-.so."` rejection assertion.

**Tests:**
- `client::rewrite::tests::compile_error_fallback_matches_linking_with_failed` — verifies `error: linking with \`cc\` failed: exit status: 1` (both plain stderr and JSON rendered stderr) returns `true`, while normal Rust type error returns `false`.
- `elf::tests::parse_dt_needed_elf64_le_be_elf32_and_allowlist` (updated with ELF32 BE + `"ld-linux-.so."` rejection).

**Done when:**
- On `precision-5770-vm`:
  - `cargo test --lib client::rewrite::tests` passes.
  - `cargo test --lib elf::tests` passes.
  - `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

**Commit:** `feat(m6c-b): trigger local fallback on remote linker errors and harden ELF parser`

---

## Phase 6c-b.4 — Global Remote `proc-macro` & BwoB Remote Binary Linking Integration (`src/client/wrap.rs`)

**Goal:** Wire complete Milestone 6c remote `proc-macro` compilation (global) and self-contained remote binary/`--test` linking (BwoB, with precedence over Milestone 5b) into `src/client/wrap.rs`, including dual-glibc `min_worker_glibc`/`max_worker_glibc`, mixed-version `has_native_linking_worker` gate on both daemon and direct paths, `linked_glibc` stub & `DagStore` recording, and transparent hydrate-and-local fallback.

**Edit:**
- `src/client/wrap.rs`
- `tests/m2a_cargo_e2e.rs` (line `480–485`: update `e2e_cargo_proc_macro_local_and_consumer_remote` to expect `2` Action Cache entries (`my_macro` + `consumer`) under `#[cfg(all(target_os = "linux", target_env = "gnu"))]` and `1` otherwise, because global remote `proc-macro` now compiles `my_macro` remotely on Linux glibc!)
- `tests/m6b1_bwob_e2e.rs` (lines `804–809`: add `exclude_crates = ["app_bin"]` in `e2e_bwob_default_isolation_stubs_and_zero_intermediate_downloads`'s `many-rusts.toml` so `app_bin` stays `LocalOnly` and continues testing Milestone 6b-1 selective on-demand hydration of `crate_a`/`crate_b` while keeping `crate_unused_lib` stubbed!)
- `tests/m6b2_bwob_durability_e2e.rs` (lines `1018–1023`: add `exclude_crates = ["app_bin"]` in `e2e_m6b2_session_lease_protects_stubs_under_cas_pressure_and_releases_on_shutdown`'s `many-rusts.toml` so `app_bin` continues explicitly testing hydration from session-leased CAS blobs!)

**Contracts:**

1. Native Linux glibc eligibility & defense-in-depth `linked_glibc` helper in `src/client/wrap.rs`:
```rust
fn is_native_linux_glibc_link_eligible(
    host_triple: &str,
    target_triple: &str,
    client_glibc: Option<crate::proto::GlibcVersion>,
) -> bool {
    target_triple == host_triple
        && client_glibc.is_some()
        && target_triple.contains("linux")
        && !target_triple.contains("musl")
}
```
2. `Classification::RemoteLinkable { remote, shardable_fallback, dag_ctx }` dispatch & unified fallback routing in `run_wrap_inner` (`src/client/wrap.rs:487`):
   - Compute `let bwob_enabled = config.resolved_bwob(false);`.
   - Extract a clean helper `run_shardable_or_local_fallback(...)` (taking `shardable_fallback: Option<ClassifiedLocalLink>`, `fallback_dag_ctx`, `daemon`, `config`, `rustc_path`, `args`, `cwd`, `client_env`, `inherit_os_env`, `stream_stdio`, `dag_store`, `manifest_dir`, `out_dir_env`, `out_dir_env_norm`):
     - If `let Some(local_link) = shardable_fallback` AND `let Some(dc) = daemon`: probes toolchain, checks `config.client.cgu_sharding && is_nightly_release(&toolchain.release) && toolchain.sysroot_rustc.is_some()`, tries `try_client_assembler_sharding(...)` (which hydrates stubs BEFORE reserving shard workers!), and falls through to `run_local_with_dag(...)` if `Ok(None)` or `Err`.
     - Otherwise runs `run_local_with_dag(...)` directly (which unconditionally hydrates stubs and compiles/links locally!).
   - Determine `want_remote_link = match remote.remote_link_kind { RemoteLinkKind::ProcMacro => true, RemoteLinkKind::Bin | RemoteLinkKind::Test => bwob_enabled, RemoteLinkKind::None => false };`.
   - If `!want_remote_link`: immediately call `run_shardable_or_local_fallback(...)`!
   - If `want_remote_link`: run the remote execution pipeline (returning `Option<WrapOutput>` from a helper or routing EVERY fallback exit — ineligible target/glibc, `!has_native_linking_worker`, incomplete DAG, `LinkFallback`, compile/linker error, `# env-dep:` mismatch, missing `min_worker_glibc` — to `run_shardable_or_local_fallback(...)` instead of calling `run_local_with_dag` directly and bypassing Milestone 5b!):
     - Probe toolchain + `client_glibc` (daemon `probe_driver` or direct `verify_driver_and_probe` + `detect_glibc_version()`).
     - Check `is_native_linux_glibc_link_eligible(&toolchain.host_triple, &target_triple, client_glibc)`: if `false`, return fallback!
     - **Mixed-version capability gate:**
       - Daemon path: query `dc.cluster_capabilities(&config.client.coordinator_url).await`: require `caps.has_native_linking_worker == true` (else fallback!).
       - Direct no-daemon path: inside `try_remote_execute` (`src/client/wrap.rs:4003`), right after creating `exec_client` and **BEFORE** `get_action_result` / `find_missing_blobs`, when `req.link_mode == LinkMode::WorkerNativeLibc as i32`, call `tokio::time::timeout(Duration::from_secs(2), exec_client.get_cluster_status(GetClusterStatusRequest { host_triple: None })).await` and require `status.workers.iter().any(|w| w.supports_native_linking)` (else return `Ok(RemoteExecuteOutcome::Fallback)`!).
     - **Full `.rlib` + companion `.rmeta` closure (`prefer_rmeta = false`):**
       - Pass `prefer_rmeta = !is_remote_link` to BOTH `resolve_transitive_closure_with_daemon_mode` (`line 785`) and `resolve_transitive_closure_with_mode` (`line 792`)!
     - **Dual-glibc fields & `ExecuteRequest` settings (BOTH daemon and direct paths, AND regular `RemoteEligible` + `try_client_assembler_sharding`!):**
       - Compute `let min_worker_glibc = if resolved_deps.has_so_inputs { let Some(g) = resolved_deps.min_worker_glibc(client_glibc) else { /* fail closed -> fallback */ }; Some(g) } else { None };` — apply this for `RemoteLinkable`, `RemoteEligible`, AND `try_client_assembler_sharding` (`wrap.rs:2982, 3191`, failing closed to `Ok(None)` if `has_so_inputs` and `None`)!
       - `link_mode: if is_remote_link { LinkMode::WorkerNativeLibc as i32 } else { LinkMode::None as i32 }`
       - `max_worker_glibc: if is_remote_link { client_glibc } else { None }`
       - `allow_cgu_sharding: !is_remote_link && ...` (always `false` when `is_remote_link`)
       - **Speculative hedging suppression (`wrap.rs:1048`):** explicitly add `!is_remote_link &&` to `allow_speculative_hedge` so speculative local compilation NEVER runs on `proc-macro`/`bin`/`--test` remote links (preventing `promote_speculative_result` from omitting `DagStore` `[]` edges or `.glibc.json` for `.so`s!).
       - `crate_time_kind`: use `classified.crate_time_kind` instead of hardcoded `CrateTimeKind::Lib`!
       - `omit_output_blobs`: `if is_remote_link && !classified.is_proc_macro_crate { false } else { bwob_enabled }` (real `0o755` executable for `bin`/`--test`; stubbed `.so` for BwoB `proc-macro` / real `.so` for non-BwoB `proc-macro`).
       - `no_cache`: `if is_remote_link && !classified.is_proc_macro_crate { true } else { config.client.no_cache }` (linked binaries uncached; `proc-macro` cacheable!).
     - **Direct path `GetActionResult`, `Completed` & `LinkFallback` (`try_remote_execute`):**
       - Set `max_worker_glibc: if req.link_mode == LinkMode::WorkerNativeLibc as i32 { req.max_worker_glibc } else { None }` on `GetActionResultRequest`, and verify `result.linked_glibc <= req.max_worker_glibc` on BOTH `GetActionResult` hit (treating mismatch as miss!) AND `ExecuteEvent::Completed` (`exit_code == 0`, returning `Ok(RemoteExecuteOutcome::Fallback)` on mismatch — covering the 1-RTT path!).
       - Pass `emit_stubs = req.omit_output_blobs` and `is_proc_macro_crate = classified.is_proc_macro_crate` through `try_finalize_remote` (`wrap.rs:1150, 1332, 2462`), `try_remote_execute` (`wrap.rs:1486, 3979`), `finalize_remote_success` (`wrap.rs:4023, 4103, 4545, 5225`), and `materialize_remote_outputs` (`wrap.rs:4389, 6403, 6422`), updating all unit-test call sites (`5225, 5671, 6403, 6422`)!
       - Note: `Some(execute_event::Event::LinkFallback(fb))` at `wrap.rs:4157` is already wired in `1b48939` — verify it returns `Ok(RemoteExecuteOutcome::Fallback)` cleanly!

3. `materialize_remote_outputs` & lazy local `.so` `linked_glibc` recording (`src/client/wrap.rs`):
   - In `materialize_remote_outputs` (`src/client/wrap.rs:4389`):
     - Accept `is_proc_macro_crate: bool` (in addition to `emit_stubs: bool` = `req.omit_output_blobs`):
       - In Pass 1 (`StagedContent::Stub`): for `ArtifactKind::So` outputs, populate `linked_glibc: result.linked_glibc.map(|g| (g.major, g.minor))` (instead of hardcoded `None`!).
       - In Pass 3 (DAG recording, `line 4504`): when `is_proc_macro_crate && matches!(entry.kind, ArtifactKind::So | ArtifactKind::Dylib)`:
         - Record empty edge list: `dag_store.record(entry.digest, &[])` (preserving Stage 1's `proc-macro` empty-edges invariant!).
         - If `entry.kind == ArtifactKind::So` && `let Some(g) = result.linked_glibc`: call `dag_store.record_linked_glibc(entry.digest, (g.major, g.minor))` (so non-BwoB materialized `.so`s and hydrated `.so`s retain `G_built`!).
   - In `maybe_record_local_json_artifact` (`src/client/wrap.rs:1775`):
     - Accept `local_glibc: Option<(u32, u32)>`: when `kind == ArtifactKind::So`, resolve `let glibc = local_glibc.or_else(|| crate::worker::toolchain::detect_glibc_version().map(|g| (g.major, g.minor)));` **lazily ONLY when `kind == ArtifactKind::So`** (NEVER spawning `getconf` for local `build.rs`, `.rlib`, or `.rmeta` compiles!), and call `dag_store.record_linked_glibc(&digest, g)` when `Some(g)`! Pass `daemon_glibc.map(|g| (g.major, g.minor))` at `try_client_assembler_sharding:3811`, `None` in `run_local_with_dag` (falling back to lazy detection only on `.so`!), and `None` in unit test at `wrap.rs:5671`.

**Tests:**
- `client::wrap::tests::materialize_remote_outputs_records_proc_macro_linked_glibc_and_empty_dag` — verifies `materialize_remote_outputs` with `is_proc_macro_crate = true`, `result.linked_glibc = Some((2, 35))`, and both `emit_stubs = true` (stub `.so` carries `linked_glibc == Some((2, 35))`, `DagStore` has `[]` and `.glibc.json == (2, 35)`) and `emit_stubs = false` (real `.so` written with `0o755`, `DagStore` has `[]` and `.glibc.json == (2, 35)`).
- `client::wrap::tests::materialize_remote_outputs_writes_real_executable_bin_with_emit_stubs_false` — verifies linked `bin` (`emit_stubs = false`, `is_executable = true`) is written as real `0o755` binary.

**Done when:**
- On `precision-5770-vm`:
  - `cargo test --lib client::wrap::tests` passes.
  - Full `cargo test` passes across all unit and existing E2E suites.
  - `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

**Commit:** `feat(m6c-b): wire global remote proc-macro and BwoB remote binary linking in wrap`

---

## Phase 6c-b.5 — End-to-End Remote Linking Tests (`tests/m6c_remote_linking_e2e.rs`)

**Goal:** Add comprehensive non-vacuous E2E integration tests verifying every Milestone 6c guarantee from `docs/DESIGN_BWOB.md` §6 against real `Coordinator`, `Worker`, `Daemon`, and `many-rusts cargo`.

**Edit:**
- `tests/m6c_remote_linking_e2e.rs` (new)

**Tests (`tests/m6c_remote_linking_e2e.rs`, gated at top of file with `#![cfg(all(target_os = "linux", target_env = "gnu"))]`)**:
1. `e2e_m6c_remote_proc_macro_global_bwob_non_bwob_and_abi_safe_cache`:
   - Workspace with a real `proc-macro` crate (`my_macro` exporting `#[proc_macro] pub fn answer(_: TokenStream) -> TokenStream { "42".parse().unwrap() }`) + `lib_user` calling `my_macro::answer!()` + `app_bin`.
   - **BwoB client (`env1` via `CountingGrpcProxy`):** runs `many-rusts cargo build --release -p lib_user` (unambiguously targeting `lib_user`!): asserts `my_macro`'s `.so` in `target/bwob/release/` is a **108-byte `MRSTUB01` stub** with `linked_glibc == Some(host_glibc)` AND `0` downloads/inlines of `my_macro`'s `.so` bytes over the wire, AND `lib_user` compiles remotely using `my_macro`'s stubbed `.so`!
   - **Non-BwoB client (`env2` with `--no-bwob`):** runs `many-rusts --no-bwob cargo build --release -p my_macro` against the same Coordinator -> asserts **Action Cache hit** (`action_cache_hits` increases, `0` new misses) AND real materialized `0o755` `.so` on disk with `DagStore` `.glibc.json` recorded!
2. `e2e_m6c_bwob_remote_bin_and_test_linking_zero_rlib_downloads_and_uncached`:
   - Multi-crate workspace (`lib_a -> lib_b -> app_bin` with a `#[test] fn it_works()` unit test).
   - Runs `many-rusts cargo build --release` AND `many-rusts cargo test --release --no-run` through `CountingGrpcProxy` (recording `ExecuteRequest`s and `downloaded_digests`):
     - Asserts `app_bin` and the `--test` binary were linked remotely (`link_mode == WORKER_NATIVE_LIBC`, `no_cache == true`, `omit_output_blobs == false`), materialized as real `0o755` executables, AND executing `target/bwob/release/app_bin` prints expected output!
     - Asserts `lib_a` and `lib_b` `.rlib`/`.rmeta` files STILL remain **108-byte `MRSTUB01` stubs** on disk and had **ZERO** client CAS downloads (proving end-to-end BwoB: only sources up, only final executable down!).
     - Asserts Coordinator Action Cache did NOT store the linked `bin`: run `many-rusts cargo clean --release -p app_bin` (clearing both `app_bin` and `deps/app_bin*`!) and re-run `many-rusts cargo build --release -p app_bin` -> asserts `0` new linked-`bin` AC hits, while `many-rusts cargo check --release -p app_bin` (`link_mode == NONE`) DOES populate & hit Action Cache!
3. `e2e_m6c_heterogeneous_dual_glibc_newer_laptop_older_worker_and_reverse_fallback`:
   - Derives `host = detect_glibc_version().unwrap()`, `older_glibc = (host.major, host.minor - 1)`, and `newer_glibc = (host.major, host.minor + 1)` dynamically so the test works on ANY Linux glibc host without hardcoding `2.35`/`2.39` or rewriting client requests!
   - Uses a `GlibcOverrideWorkerProxy` rewriting ONLY `WorkerRegister.glibc_version` and `JobCompleted.result.linked_glibc`:
     - **Case A (Newer laptop `host` + older LTS worker `older_glibc`):** builds `my_macro -> lib_user -> app_bin`: `my_macro` builds on the `older_glibc` worker -> records `linked_glibc = older_glibc` on stub -> downstream `lib_user` and `app_bin` send `min_worker_glibc = older_glibc` + `max_worker_glibc = host` and BOTH execute remotely on the `older_glibc` worker (`older_glibc >= older_glibc` and `older_glibc <= host`)!
     - **Case B (Older laptop `host` + newer worker `newer_glibc` only):** client sends natural `max_worker_glibc = host`, worker advertises `newer_glibc` (`newer_glibc > host`) -> Coordinator does NOT assign `WORKER_NATIVE_LIBC` to the `newer_glibc` worker -> client cleanly hydrates stubs and links `app_bin` locally (exits 0, binary runs)!
4. `e2e_m6c_worker_dt_needed_link_fallback_non_retryable_and_hydrates_locally`:
   - Starts 2 workers (`worker1` and `worker2`), each connected via a proxy intercepting `JobCompleted` for `app_bin` (converting it to `JobLinkFallback { reason: "disallowed DT_NEEDED: libssl.so.3", missing_native_libs: [] }`) and counting `AssignJob`s for `app_bin` across BOTH workers:
     - Builds `lib_a` into a `MRSTUB01` stub, then builds `app_bin`:
     - Asserts total `AssignJob`s for `app_bin` across BOTH workers equals **`1`** (proving non-retryable terminal fallback — Coordinator never retried on the second worker!), AND client transparently hydrates `lib_a.rlib` and links `app_bin` locally (exits 0, binary runs)!
5. `e2e_m6c_legacy_pre_6c_cluster_capability_gate_falls_back_cleanly`:
   - Proxy strips `supports_native_linking = false` from `ClusterStatus.workers` (simulating a legacy pre-6c Coordinator/worker).
   - Builds `my_macro -> lib_user -> app_bin` in BwoB mode: asserts client NEVER sends `link_mode == WORKER_NATIVE_LIBC` on any `ExecuteRequest`, `lib_user` still compiles remotely as a stub (and hydrates locally when `app_bin` links), and `my_macro` + `app_bin` fall back cleanly locally (exit 0, binary runs)!
6. `e2e_m6c_bwob_remote_bin_takes_precedence_over_m5b_and_falls_back_when_disqualified`:
   - Workspace with `lib_a -> app_clean` (self-contained) and `app_ext` (disqualified by a `build.rs` emitting `println!("cargo:rustc-link-search=native=/usr/lib");` — external `-L native=/usr/lib`!).
   - With `cgu_sharding = true` in BwoB mode:
     - `app_clean` links remotely via `WORKER_NATIVE_LIBC` without calling `ExecuteShards` and without hydrating `lib_a.rlib` (`lib_a.rlib` stays a `MRSTUB01` stub!).
     - `app_ext` (disqualified by external `-L native=/usr/lib`) skips `WORKER_NATIVE_LIBC`, hydrates `lib_a.rlib`, and builds cleanly locally!

**Done when:**
- On `precision-5770-vm`:
  - `cargo test --test m6c_remote_linking_e2e` passes (all 6 tests).
  - Full `cargo test` passes across the entire workspace.
  - `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

**Commit:** `test(m6c-b): add end-to-end tests for remote proc-macro, BwoB binary linking, dual-glibc, and DT_NEEDED fallback`
