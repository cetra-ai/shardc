# Plan: `file!()` Parity Review Fixes, `--test` `CARGO_MANIFEST_DIR` Handling, and Hydration Diagnostics (`--why` + TTY Summary)

Three cohesive phases:
1. Close all findings from the `404b10f` code review (real `rustc`/E2E `file!()` parity test + control-char/`__shardc__` hardening + edge-case unit tests + doc/field cleanup).
2. Fix `--test` binaries that bake compile-time `env!("CARGO_MANIFEST_DIR")` or `env!("CARGO_MANIFEST_PATH")` (e.g. `rust-analyzer`'s `load-cargo` test and `insta` snapshot macros) via static source pre-check (fast path, covering both `bwob` and `--no-bwob`) + reactive `.d` / shard `# env-dep:` detection (covering daemon, direct, and CGU-sharded paths).
3. Record BwoB hydration reasons in `<target_dir>/.shardc-hydration.jsonl`, expose `shardc hydrate --why [--json] [path]`, and print a 1-line TTY summary at the end of `shardc cargo` when non-build-script hydration reaches `>= 10 MiB` (or `SHARDC_SUMMARY=1`).

## Prerequisites

- Base branch: `main` @ `8a6ccfb` in worktree `.claude/worktrees/test-env-and-hydration` (branch `feat/test-env-and-hydration`).
- Rust builds and tests run exclusively on `big-server-vm` (`flock /tmp/mr-big-build.lock`, `CARGO_TARGET_DIR=/home/sebastien/mr-m8a/target`, unset wrapper envs, prepend `/home/sebastien/.rustup/toolchains/1.99.1-x86_64-unknown-linux-gnu/bin:$HOME/.cargo/bin` to `PATH`).

## Read First

- `src/client/classify.rs` (lines 40–90, 1550–1920, 2815–2845, 3765–3875) — `ClassifiedRemote`, `ClassifiedLocalLink`, `input_rs_is_relative`.
- `src/client/wrap.rs` (lines 118–130, 360–460, 855–1080, 1215–1335, 1955–2635, 2670–2790, 2815–2835, 3845–4100, 4470–4630, 4790–4860, 5160–5210, 5765–5775, 5830–6280, 6510–6645, 6785–6855, 10200–10600).
- `src/client/env.rs` (lines 15–35, 580–605, 700–790) — `is_hard_denied_env`, `scan_rs_bytes_for_env_macros`, `scan_crate_rs_for_env`.
- `src/client/rewrite.rs` (lines 265–375) — `verify_and_rewrite_env_dep_rest`, `verify_env_dep_lines`, `rewrite_dep_info_and_verify_env`.
- `src/client/hydrate.rs` (lines 1–65, 895–930, 1170–1340, 1900–1960) — `LocalHydrationResult`, `hydrate_for_local_invocation`, `run_rustdoc_wrapper`, `resolve_hydrate_target_root`, `run_hydrate`.
- `src/client/cargo_cmd.rs` (lines 1–20, 265–285, 789–870, 1030–1105) — imports, `exec_real_cargo_passthrough`, `run_cargo`, `CARGO_TARGET_DIR`, build completion.
- `src/cli.rs` (lines 120–130, 868–895) and `src/main.rs` (lines 380–398) — `Command::Hydrate`.
- `tests/m2a_cargo_e2e.rs` (lines 1–120) — reference Cargo E2E harness.

## What It Is, and What It Is Not

- **In scope:**
  - Closing the 1 Major + 4 Minors from the `404b10f` review (`file!()` E2E parity test across workspace member + root crate + user `--remap-path-prefix` override + `!is_linux_ns` + direct non-daemon path, control-char/`__shardc__` hardening, unit test additions, doc/field cleanup).
  - Static source pre-check + reactive `.d` / shard `# env-dep:` detection for `CARGO_MANIFEST_DIR` / `CARGO_MANIFEST_PATH` strictly on `--test` targets (`CrateTimeKind::Test` / `is_test_crate`), bypassing both remote execution AND CGU sharding (`shardable_fallback = None`) so the test compiles locally with its real local `CARGO_MANIFEST_DIR`.
  - Append-only `<target_dir>/.shardc-hydration.jsonl` event log written whenever pre-local hydration downloads `> 0` bytes, `shardc hydrate --why [--json] [path]`, and 1-line TTY summary in `shardc cargo` when non-build-script hydration `>= 10 MiB` (or `SHARDC_SUMMARY=1`).
- **Out of scope:**
  - Changing `CARGO_MANIFEST_DIR` behavior for `.rlib`, `bin`, or `proc-macro` crates (compile-time `include_str!(concat!(env!("CARGO_MANIFEST_DIR"), ...))` works remotely as-is).
  - Modifying `shardc-cloud` website files.
  - Modifying Coordinator/Worker protobuf schemas (all 3 phases are 100% client-side).

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| D1 | Scope `CARGO_MANIFEST_DIR` / `CARGO_MANIFEST_PATH` compile-time detection strictly to `--test` targets (`CrateTimeKind::Test` / `is_test_crate`) so `.rlib`/`bin` crates using `include_str!(concat!(env!("CARGO_MANIFEST_DIR"), ...))` remain remote-cached. |
| D2 | Both static pre-check (direct `env!`/`option_env!` in crate `.rs` files, checked even when `bwob_enabled == false`) and reactive `.d` / shard `# env-dep:` check (macro-hidden expansions like `insta`, across daemon, direct, and CGU-sharded paths) fall back to full unsharded local compilation (`shardable_fallback = None`). |
| D3 | Hydration diagnostics use Option B: append-only `<target_dir>/.shardc-hydration.jsonl` (only written when `hydrated_bytes > 0`), `shardc hydrate --why [--json] [path]` for full grouped breakdown, and a 1-line TTY-only stderr summary at the end of `shardc cargo` when non-`build.rs` hydration `>= 10 MiB` (or `SHARDC_SUMMARY=1`). |
| D4 | Keep `shardc hydrate [path]` backward-compatible when `--why` is not passed; `--why` is read-only and never downloads stubs; `--json` requires `--why` (`#[arg(long, requires = "why")]`). |

## Versions

No new crates or external dependencies.

## Phase Dependency Graph

```
Phase 1 (404b10f review fixes + file!() E2E)
   │
   ▼
Phase 2 (--test CARGO_MANIFEST_DIR static + reactive fallback)
   │
   ▼
Phase 3 (Hydration reason log + `shardc hydrate --why` + TTY summary)
```

Sequential because all 3 phases edit `src/client/wrap.rs` and Phase 3 tests the exact `"test uses env!(\"CARGO_MANIFEST_DIR\")"` hydration reason emitted by Phase 2.

---

## Phase 1: Close `404b10f` Code Review Findings (`file!()` Parity Hardening & E2E Test)

- **Goal:** Harden `workspace_relative_src_remap_args`, remove duplicated `ClassifiedLocalLink.input_rs_is_relative`, fix doc comment, expand unit test coverage, and add a real `rustc` / cluster E2E regression test verifying `file!()` parity.
- **Edit:**
  - `src/client/classify.rs`
  - `src/client/wrap.rs`
  - `tests/file_macro_parity_e2e.rs` (new)

### Steps

1. **`src/client/classify.rs`:**
   - Remove the redundant `pub input_rs_is_relative: bool` field from `ClassifiedLocalLink` (`src/client/classify.rs:76` and struct literal at `:1826`), keeping `remote_shard.input_rs_is_relative` as the single source of truth (reusing the `input_rs_is_relative` already computed at line `1555` rather than recomputing `!Path::new(&shard_input_raw).is_absolute()`).
   - Update all callers/tests referencing `ClassifiedLocalLink.input_rs_is_relative`:
     - `src/client/wrap.rs:4797` (`local_link.remote_shard.input_rs_is_relative`)
     - `src/client/classify.rs:2823, 2834` (`ll.remote_shard.input_rs_is_relative`)
     - `src/client/classify.rs:3829, 3868` (delete the redundant `assert!(fb.input_rs_is_relative)` / `assert!(!fb.input_rs_is_relative)` lines, since lines `3830` and `3869` already assert `fb.remote_shard.input_rs_is_relative`)
   - Expand `classify_sets_input_rs_is_relative_for_remote_variants` (`src/client/classify.rs:3768-3874`) to also cover:
     - metadata-only `RemoteEligible` (`--emit=dep-info,metadata`),
     - `ShardableLocalLink` (`--crate-type cdylib`),
     - `.rs` input passed after `--`.

2. **`src/client/wrap.rs`:**
   - Update `workspace_relative_src_remap_args` doc comment (`src/client/wrap.rs:4477-4486`): remove `insta` (mention `file!()`, `expect-test`, and panic backtraces, since `insta` relies on compile-time `env!("CARGO_MANIFEST_DIR")`), and document that `\0`, `\n`, `\r`, `=`, and literal `__shardc__` segments are rejected.
   - Tighten segment validation in `workspace_relative_src_remap_args` (`src/client/wrap.rs:4502-4507`):
     - Reject any segment where `s.contains(['=', '\0', '\n', '\r']) || s.contains("__shardc__")`.
   - Expand `workspace_relative_src_remap_args_cases` (`src/client/wrap.rs:10486-10592`) to also cover:
     - control chars (`\n`, `\r`, `\0`) and literal `__shardc__` segment → `None`,
     - sibling-prefix non-match (`/ws-other/foo` vs `/ws`) → `None`,
     - unnormalized paths (`/ws/./a/../b` vs `/ws/`) → `Some(["--remap-path-prefix", "/__shardc__/src=b"])`,
     - non-UTF-8 path segment on Unix (`#[cfg(unix)]` via `std::os::unix::ffi::OsStrExt::from_bytes`) → `None`,
     - `finalize_remote_normalized_args` with non-empty `extra_dep_args`, `--` separator, pre-existing user `--remap-path-prefix`, and `remap_args = None`.

3. **`tests/file_macro_parity_e2e.rs` (new):**
   - Stand up a real local Coordinator + `LocalProcessExecutor` (`!is_linux_ns`) Worker (same lightweight harness pattern as `tests/m1_e2e.rs` / `tests/m2a_cargo_e2e.rs`, using real local `rustc` and `cargo`, and setting `colocated_worker = true` / `SHARDC_COLOCATED_WORKER=1` so `.rlib` crates never race with speculative local hedging).
   - **Test 1 (`remote_workspace_file_macro_matches_local_for_member_and_root_and_user_remap`):**
     - Create a Cargo workspace with:
       - root crate (`src/lib.rs` with `#[test] fn root_file_matches() { assert_eq!(file!(), "src/lib.rs"); }` + `src/main.rs` printing `file!()`),
       - workspace member crate `crates/sub-member` (`crates/sub-member/src/lib.rs` with `#[test] fn member_file_matches() { assert_eq!(file!(), "crates/sub-member/src/lib.rs"); }`),
       - run `shardc --config <cfg> cargo test` with `SHARDC_TRACE_FILE` (daemon path).
     - Assert both `root_file_matches` and `member_file_matches` PASS (`file!()` equals `"src/lib.rs"` with no leading slash and `"crates/sub-member/src/lib.rs"`), and trace confirms remote execution (`outcome == "remote_miss"` / `"remote_hit"`, NOT local fallback) for the test records (`crate_type.as_deref() == Some("test")`).
     - Run `shardc --config <cfg> cargo build --bin <root_bin>` with `RUSTFLAGS="--remap-path-prefix <ws>=/custom-ws"` (building the binary, not `cargo test`), run the built binary, and assert stdout is `"/custom-ws/src/main.rs"` (proving user `--remap-path-prefix` still wins over the injected workspace remap) and trace confirms remote execution.
   - **Test 2 (`remote_direct_no_daemon_path_also_remaps_workspace_and_not_external`):**
     - Call `run_wrap_with_env` directly without daemon (exercising `src/client/wrap.rs:2679`) with `config.client.trace_file = Some(...)`:
       1. Workspace member relative `.rs` (`crates/sub-member/src/main.rs`) with `CARGO_MANIFEST_DIR` set and **`config.client.bwob = Some(true)`** (required so `RemoteLinkKind::Bin` links remotely instead of falling back on `remote_link_disabled`) → assert trace confirms remote execution (`outcome == "remote_miss"`) AND running the compiled binary prints `"crates/sub-member/src/main.rs"`.
       2. External absolute-path crate (`/tmp/.../ext/src/lib.rs`, `input_rs_is_relative == false`) compiled as `--crate-type rlib` (`RemoteEligible`) with **`config.client.bwob = Some(false)`** (so the real `.rlib` is materialized on disk rather than a 108-byte stub) → assert trace confirms remote execution (`outcome == "remote_miss"`) AND linking a tiny local harness calling its `pub fn where_am_i() -> &'static str { file!() }` prints a path starting with `"/__shardc__/src/"` (NOT containing the host `/tmp/.../ext` prefix).

### Done When (Phase 1)

On `big-server-vm` against the synced worktree:
- `cargo test --lib client::classify::tests` passes.
- `cargo test --lib client::wrap::tests` passes.
- `cargo test --test file_macro_parity_e2e` passes.
- `cargo test --test m1_e2e` passes.
- `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

### Commit (Phase 1)

`fix(client): harden workspace path remap and add file!() parity E2E test`

---

## Phase 2: `--test` `CARGO_MANIFEST_DIR` / `CARGO_MANIFEST_PATH` Static Pre-Check & Reactive `.d` / Shard Fallback

- **Goal:** Detect compile-time `env!("CARGO_MANIFEST_DIR")` / `env!("CARGO_MANIFEST_PATH")` (and `option_env!`) on `--test` targets both statically (fast path before remote upload, including `--no-bwob` and `ShardableLocalLink`) and reactively from `.d` / shard `# env-dep:` lines (covering daemon, direct, and CGU-sharded paths), falling back cleanly to unsharded local compilation (`shardable_fallback = None`) while preserving exact fallback reasons even when `trace` is `None`.
- **Edit:**
  - `src/client/env.rs`
  - `src/client/rewrite.rs`
  - `src/client/wrap.rs`
  - `tests/test_manifest_env_e2e.rs` (new)

### Contracts

In `src/client/env.rs`:
```rust
/// Scans a crate's `.rs` source files (reusing `scan_crate_rs_for_env`) to detect whether
/// the crate directly invokes `env!(...)` or `option_env!(...)` for `CARGO_MANIFEST_DIR`
/// or `CARGO_MANIFEST_PATH`. Returns the first matched key (deterministic order:
/// `CARGO_MANIFEST_DIR` before `CARGO_MANIFEST_PATH`), or `None`.
/// (Verified: `scan_rs_bytes_for_env_macros` at lines 586–599 inserts all parsed string literal
/// keys unconditionally without allowlist filtering, so no scanner change is required.)
pub fn detect_direct_manifest_env_macro_key(
    manifest_dir: Option<&Path>,
    input_rs: &Path,
) -> Option<&'static str>
```

In `src/client/rewrite.rs`:
```rust
/// Checks whether a `.d` dep-info payload contains a `# env-dep:` line for
/// `CARGO_MANIFEST_DIR` or `CARGO_MANIFEST_PATH` (including macro-expanded occurrences
/// such as `insta`). Returns `"CARGO_MANIFEST_DIR"` or `"CARGO_MANIFEST_PATH"`, or `None`.
pub fn find_manifest_path_env_dep(dep_info: &[u8]) -> Option<&'static str>

/// Same check over already-parsed `# env-dep:...` lines returned by CGU shard events
/// (`ClientShardsEvent::ShardObjects.event.env_dep_lines`).
pub fn find_manifest_path_env_dep_in_lines(lines: &[String]) -> Option<&'static str>
```

In `src/client/wrap.rs`:
```rust
enum MaterializeError {
    NotFound(String),
    EnvDepMismatch(EnvDepMismatch),
    TestManifestEnvDep(&'static str),
    Other(anyhow::Error),
}

enum FinalizeRemoteOutcome {
    Completed(WrapOutput),
    RetryWithoutTreeBundles,
    Fallback {
        missing_native_libs: Vec<String>,
        missing_env_keys: Vec<String>,
        disable_shardable_fallback: bool,
        reason: Option<String>,
    },
}

// Daemon reactive-loop outcome:
enum AttemptOutcome {
    Completed(WrapOutput),
    RetryWithoutTreeBundles,
    Fallback {
        missing_native_libs: Vec<String>,
        missing_env_keys: Vec<String>,
        disable_shardable_fallback: bool,
        reason: Option<String>,
    },
}

// Direct (non-daemon) remote outcome (preserves existing MissingStubs variant!):
enum RemoteExecuteOutcome {
    Completed(WrapOutput),
    MissingStubs(Vec<(String, PathBuf)>),
    Fallback {
        disable_shardable_fallback: bool,
        reason: Option<String>,
    },
}
```
Update `materialize_remote_outputs` (`src/client/wrap.rs:6515`) and `finalize_remote_success` (`src/client/wrap.rs:6786`) to take `reject_manifest_path_env_dep: bool`.

### Steps

1. **`src/client/env.rs`:**
   - Implement `pub fn detect_direct_manifest_env_macro_key(manifest_dir: Option<&Path>, input_rs: &Path) -> Option<&'static str>`:
     - Call `scan_crate_rs_for_env(manifest_dir, Some(input_rs), false, false, true)`.
     - Return `Some("CARGO_MANIFEST_DIR")` if present in `outcome.discovered_keys`, else `Some("CARGO_MANIFEST_PATH")` if present, else `None`.
   - Add unit tests covering direct `env!("CARGO_MANIFEST_DIR")`, `option_env!("CARGO_MANIFEST_PATH")`, submodule in `src/`, integration test in `tests/`, and clean crate returning `None`.

2. **`src/client/rewrite.rs`:**
   - Implement a shared helper `match_manifest_path_env_dep_body(body: &[u8]) -> Option<&'static str>` that strips `b"# env-dep:"`, takes the key slice before `b'='` (or whole slice), and matches `b"CARGO_MANIFEST_DIR"` / `b"CARGO_MANIFEST_PATH"`.
   - Implement `find_manifest_path_env_dep(dep_info: &[u8])` and `find_manifest_path_env_dep_in_lines(lines: &[String])` using it.
   - Add unit tests covering both functions (`CARGO_MANIFEST_DIR=...`, `CARGO_MANIFEST_PATH=...`, bare key without `=`, unrelated keys, normal dep lines).

3. **`src/client/wrap.rs`:**
   - **Static pre-check (Option 2) — covers ALL `--test` classification branches including `--no-bwob` (`!want_remote_link`) and `ShardableLocalLink`:**
     - Inside `Classification::RemoteLinkable { remote, shardable_fallback, dag_ctx }` (`wrap.rs:1239-1274`):
       - **BEFORE** checking `if !want_remote_link`, check if `remote.crate_time_kind == CrateTimeKind::Test`:
         - If `let Some(key) = crate::client::env::detect_direct_manifest_env_macro_key(manifest_dir, &remote.input_rs_abs)`:
           - `let reason = format!("test_manifest_env_dep:{key}");`
           - Set `trace.set_outcome("local_only", Some(reason.clone()))`.
           - Return `run_shardable_or_local_fallback(None, dag_ctx, ...)` (passing `None` for `shardable_fallback`, NEVER CGU-sharded!).
     - Inside `Classification::ShardableLocalLink(local_link)` (`wrap.rs:1275-1299`):
       - If `local_link.is_test_crate`:
         - If `let Some(key) = crate::client::env::detect_direct_manifest_env_macro_key(manifest_dir, &local_link.remote_shard.input_rs_abs)`:
           - `let reason = format!("test_manifest_env_dep:{key}");`
           - Set `trace.set_outcome("local_only", Some(reason.clone()))`.
           - Return `run_shardable_or_local_fallback(None, fallback_dag_ctx, ...)` (`None` for `shardable_fallback`).
   - **Reactive `.d` check (Option 1) — daemon AND direct paths:**
     - Add `reject_manifest_path_env_dep: bool` parameter to `materialize_remote_outputs` (`wrap.rs:6515`) and `finalize_remote_success` (`wrap.rs:6786`), and update all 7 existing unit test call sites (`7496`, `8850`, `8872`, `9165`, `9205`, `9278`, `10015`) with `false` (and add a unit test with `true`!).
     - Inside `materialize_remote_outputs` (lines `6581-6585` inline `output_blobs` AND lines `6610-6613` `staged_output_files`): when `reject_manifest_path_env_dep` is `true`, check `if let Some(key) = find_manifest_path_env_dep(raw) { return Err(MaterializeError::TestManifestEnvDep(key)); }` BEFORE rewriting or persisting any output!
     - In `try_finalize_remote` (`wrap.rs:3851`, called at `2193` and `2438`, unit tests at `10209, 10257`, exhaustive matches at `10246, 10290`):
       - Pass `reject_manifest_path_env_dep: bool` into `try_finalize_remote` (true when `classified.crate_time_kind == CrateTimeKind::Test`).
       - Handle `Err(MaterializeError::TestManifestEnvDep(key))`:
         - `let reason = format!("test_manifest_env_dep:{key}");`
         - If `let Some(t) = trace { t.set_fallback(reason.clone()); }`
         - Return immediately: `FinalizeRemoteOutcome::Fallback { missing_native_libs: Vec::new(), missing_env_keys: Vec::new(), disable_shardable_fallback: true, reason: Some(reason) }`.
       - Populate `reason: Option<String>` on every other `FinalizeRemoteOutcome::Fallback` return in `try_finalize_remote` (`materialize_env_dep_mismatch`, `materialize_blob_not_found`, `materialize_failed`, `compile_error_local_fallback`, daemon `reason.clone()` before `t.set_fallback(reason)`, `daemon_execute_remote_error`) so fallback reasons are never lost when `trace` is `None`.
     - In the daemon reactive loop (`wrap.rs:1955-2635`):
       - Track `let mut disable_shardable_fallback = false;` and `let mut fallback_reason: Option<String> = None;` across the loop.
       - Thread `disable_shardable_fallback` and `reason` through all 7 `AttemptOutcome::Fallback` sites (`2311, 2323, 2336, 2381, 2469, 2478, 2584`) — using `Some("speculative_promote_failed".to_string())` at `2311`/`2381` and `Some("retry_without_tree_bundles_exhausted".to_string())` when `FinalizeRemoteOutcome::RetryWithoutTreeBundles` falls back without retrying (`2236`/`2463`) — plus the non-loop break paths (`input_collection_failed`, `in_target_native_stubs_failed`).
       - When `AttemptOutcome::Fallback { disable_shardable_fallback: true, reason, .. }` arrives, store `disable_shardable_fallback = true; fallback_reason = reason;` and break out of the reactive loop immediately (do NOT retry remotely!).
       - At `wrap.rs:2614`, pass `if disable_shardable_fallback { None } else { shardable_fallback }` to `run_shardable_or_local_fallback`.
     - In direct `try_remote_execute` (`wrap.rs:5832`, calling `finalize_remote_success` at `6043` and `6133`):
       - Pass `reject_manifest_path_env_dep: bool` (`classified.crate_time_kind == CrateTimeKind::Test`) to `try_remote_execute` and both `finalize_remote_success` calls.
       - On `Err(MaterializeError::TestManifestEnvDep(key))` at both `6043` and `6133`, return `Ok(RemoteExecuteOutcome::Fallback { disable_shardable_fallback: true, reason: Some(format!("test_manifest_env_dep:{key}")) })`.
       - On other fallback paths in `try_remote_execute`, return `RemoteExecuteOutcome::Fallback { disable_shardable_fallback: false, reason: Some(...) }`.
       - At caller (`wrap.rs:2765-2785`): preserve `reason.unwrap_or_else(|| "direct_remote_fallback".to_string())` on `trace` and pass `if disable_shardable_fallback { None } else { shardable_fallback }` to `run_shardable_or_local_fallback`!
   - **Reactive CGU-shard check (Option 1 — Gap B in `try_client_assembler_sharding`):**
     - Add `shard_fallback_reason: &mut Option<String>` parameter to `try_client_assembler_sharding` (`wrap.rs:4557`).
     - At `wrap.rs:5171` (inside `ClientShardsEvent::ShardObjects { event, blobs }`), when `local_link.is_test_crate`:
       - Check `if let Some(key) = find_manifest_path_env_dep_in_lines(&event.env_dep_lines)` BEFORE accepting the shard:
         - Call `abort_local_shard0(..., format!("test_manifest_env_dep:{key}")).await`.
         - Set `*shard_fallback_reason = Some(format!("test_manifest_env_dep:{key}"));` and return `Ok(None)` so `run_shardable_or_local_fallback` falls back to unsharded local `rustc` with that exact reason (updating `trace` as well)!

4. **`tests/test_manifest_env_e2e.rs` (new):**
   - Stand up a real local Coordinator + Worker cluster (daemon-enabled, with `colocated_worker = true` / `SHARDC_COLOCATED_WORKER=1` so `.rlib` crates never race with speculative local hedging).
   - Keep each test crate in its own separate workspace member (`crates/direct-env-test`, `crates/snap-macro`, `crates/macro-env-test`, `crates/inc-lib`) because `scan_crate_rs_for_env` scans `manifest_dir/src`.
   - **Test 1 (`test_crate_with_direct_manifest_dir_falls_back_locally_and_passes`):**
     - `crates/direct-env-test` `#[test]` reads `Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml")` and asserts it exists and equals the real local manifest path.
     - Run `shardc --config <cfg> cargo test -p direct-env-test` with `SHARDC_TRACE_FILE`.
     - Assert test PASSES and the trace record with `crate_type.as_deref() == Some("test")` shows `fallback_reason == Some("test_manifest_env_dep:CARGO_MANIFEST_DIR")` with `outcome == "local_only"` and `remote_exec_ms == 0`.
   - **Test 2 (`test_crate_with_macro_hidden_manifest_dir_falls_back_reactively_and_passes`):**
     - `crates/snap-macro` exports `macro_rules! snap_manifest_dir { () => { env!("CARGO_MANIFEST_DIR") }; }`; `crates/macro-env-test` calls `snap_macro::snap_manifest_dir!()` without mentioning `CARGO_MANIFEST_DIR` in its own source.
     - Run `shardc --config <cfg> cargo test -p macro-env-test` with `SHARDC_TRACE_FILE`.
     - Assert `snap-macro` `.rlib` compiled remotely, the `macro-env-test` trace record with `crate_type.as_deref() == Some("test")` fell back reactively with `fallback_reason == Some("test_manifest_env_dep:CARGO_MANIFEST_DIR")`, and the test PASSES with the real local manifest dir.
   - **Test 3 (`lib_crate_with_include_str_manifest_dir_still_compiles_remotely`):**
     - `crates/inc-lib` uses `include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/data.txt"))`.
     - Assert `shardc --config <cfg> cargo build --lib -p inc-lib` compiles `inc-lib` REMOTELY (`outcome == "remote_miss"` / `"remote_hit"`), proving D1.

### Done When (Phase 2)

On `big-server-vm` against the synced worktree:
- `cargo test --lib client::env::tests` passes.
- `cargo test --lib client::rewrite::tests` passes.
- `cargo test --lib client::wrap::tests` passes.
- `cargo test --test test_manifest_env_e2e` passes.
- `cargo test --test file_macro_parity_e2e` passes.
- `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

### Commit (Phase 2)

`fix(client): fall back --test crates using env!(CARGO_MANIFEST_DIR/PATH) locally`

---

## Phase 3: Hydration Reason Log, `shardc hydrate --why`, and 1-Line TTY Summary

- **Goal:** Record every BwoB stub hydration (`hydrated_bytes > 0`) with crate name, kind, human-readable reason, file count, and byte count into `<target_dir>/.shardc-hydration.jsonl`, add `shardc hydrate --why [--json] [path]`, and print a concise 1-line TTY summary at the end of `shardc cargo` when non-build-script hydration `>= 10 MiB` (or `SHARDC_SUMMARY=1`).
- **Edit:**
  - `src/cli.rs`
  - `src/main.rs`
  - `src/client/env.rs`
  - `src/client/hydrate.rs`
  - `src/client/wrap.rs`
  - `src/client/cargo_cmd.rs`
  - `tests/hydration_why_e2e.rs` (new)

### Contracts

In `src/cli.rs`:
```rust
    Hydrate {
        path: Option<PathBuf>,
        /// Show why stubs were hydrated in the target directory (read-only; does not download stubs).
        #[arg(long)]
        why: bool,
        /// Emit machine-readable JSON (requires `--why`).
        #[arg(long, requires = "why")]
        json: bool,
    },
```

In `src/client/env.rs`:
- Add `"SHARDC_HYDRATION_RUN_ID"` to `is_hard_denied_env` (`src/client/env.rs:17-27`, right beside `"SHARDC_BUILD_ID"`) so even an explicit `client.forward_env` cannot forward the per-build UUID.

In `src/client/hydrate.rs`:
```rust
pub const HYDRATION_LOG_FILENAME: &str = ".shardc-hydration.jsonl";
pub const HYDRATION_RUN_ID_ENV: &str = "SHARDC_HYDRATION_RUN_ID";
pub const HYDRATION_SUMMARY_MIN_BYTES: u64 = 10 * 1024 * 1024; // 10 MiB

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct HydrationEventRecord {
    pub ts_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    pub crate_name: String,
    pub crate_kind: String,
    pub reason: String,
    pub hydrated_count: u64,
    pub hydrated_bytes: u64,
}

#[derive(Debug, Clone, serde::Serialize, PartialEq, Eq)]
pub struct HydrationReasonSummaryRow {
    pub crate_name: String,
    pub crate_kind: String,
    pub reason: String,
    pub hydrated_count: u64,
    pub hydrated_bytes: u64,
    pub events: u64,
}

#[derive(Debug, Clone, serde::Serialize, PartialEq, Eq)]
pub struct HydrationWhyReport {
    pub target_root: PathBuf,
    pub total_hydrated_count: u64,
    pub total_hydrated_bytes: u64,
    pub entries: Vec<HydrationReasonSummaryRow>,
}

pub fn format_hydration_reason(raw_reason: &str) -> String

pub fn resolve_hydration_log_target_root(
    cargo_target_dir: Option<&Path>,
    hint_path: Option<&Path>,
) -> Option<PathBuf>

pub fn append_hydration_event(target_root: &Path, record: &HydrationEventRecord)

pub fn load_hydration_why_report(
    target_root: &Path,
    run_id_filter: Option<&str>,
) -> HydrationWhyReport

pub fn format_hydration_why_report(report: &HydrationWhyReport) -> String

pub fn format_cargo_hydration_summary_line(
    report: &HydrationWhyReport,
    force_summary: bool,
) -> Option<String>

pub async fn run_hydrate(
    config: &Config,
    path: Option<&Path>,
    why: bool,
    json: bool,
    cwd: &Path,
) -> anyhow::Result<i32>
```

**Exact formatting & storage contracts (reusing existing `pub fn crate::client::wrap::format_human_bytes` as-is — do NOT change its `pub` visibility!):**
- `resolve_hydration_log_target_root(cargo_target_dir: Option<&Path>, hint_path: Option<&Path>) -> Option<PathBuf>`:
  1. If `let Some(dir) = cargo_target_dir` and `!dir.as_os_str().is_empty()`:
     - Let `norm_dir = lexical_normalize(dir)`.
     - If `hint_path` is `None`, or `hint_path` is empty, or `lexical_normalize(hint).starts_with(&norm_dir)`: return `Some(norm_dir)`.
     - *(Otherwise `hint_path` points to a different target dir — e.g. explicit `--target-dir` overriding inherited `CARGO_TARGET_DIR` — so fall through to step 2.)*
  2. Else (or on fallthrough) if `let Some(hint) = hint_path` and `!hint.as_os_str().is_empty()`:
     - Normalize `norm = lexical_normalize(hint)`.
     - Walk `norm.ancestors()` (stopping before filesystem root `/`):
       - **Pass 1 (marker check, highest precision — handles `--target-dir /tmp/custom-out`):** return the first ancestor `anc` where `anc.join("CACHEDIR.TAG").is_file() || anc.join(".cargo-lock").exists() || anc.join(".rustc_info.json").is_file()`.
       - **Pass 2 (structural fallback when markers haven't been created yet):** return the first ancestor `anc` whose `file_name()` is `"bwob"` or `"target"`.
  3. Else return `None`.
- `append_hydration_event(target_root: &Path, record: &HydrationEventRecord)`:
  - If `record.hydrated_bytes == 0`, return immediately (no-op; never creates file on clean builds).
  - Serialize to a single JSON line (`serde_json::to_string(record)` + `'\n'`).
  - Open `target_root.join(HYDRATION_LOG_FILENAME)` with `OpenOptions::new().create(true).append(true)` and write in a single `write_all`.
  - Strictly best-effort: if `target_root` does not exist or opening/writing fails, log via `tracing::warn!` and return without error (never fails a build, matching `write_trace_record` in `src/client/trace.rs:454`).
- `load_hydration_why_report(target_root: &Path, run_id_filter: Option<&str>) -> HydrationWhyReport`:
  - Read `target_root.join(HYDRATION_LOG_FILENAME)`; if missing or unreadable, return empty `HydrationWhyReport { target_root: target_root.to_path_buf(), total_hydrated_count: 0, total_hydrated_bytes: 0, entries: Vec::new() }`.
  - Parse line-by-line, ignoring blank lines and malformed JSON lines.
  - If `run_id_filter` is `Some(want)`, keep ONLY records where `rec.run_id.as_deref() == Some(want)` (excluding `run_id: None`).
  - Group by `(crate_name, crate_kind, reason)`, summing `hydrated_count`, `hydrated_bytes`, and `events` (`+1` per matching record) with `saturating_add`.
  - Compute `total_hydrated_count` and `total_hydrated_bytes` as `saturating_add` sums across grouped rows.
  - Sort `entries` deterministically by `hydrated_bytes` descending, then `(crate_name, crate_kind, reason)` ascending.
- `format_hydration_why_report(report)`:
  - When `report.entries.is_empty()`:
    `format!("No stub hydrations recorded in {}.\n", report.target_root.display())`
  - Otherwise:
    - Header: `format!("Hydrated {} across {} file(s) in {}:\n", format_human_bytes(report.total_hydrated_bytes), report.total_hydrated_count, report.target_root.display())`
    - One line per entry (1-indexed):
      `format!("  {:>2}. {} ({})  {} ({} file(s))  {}\n", idx + 1, row.crate_name, row.crate_kind, format_human_bytes(row.hydrated_bytes), row.hydrated_count, row.reason)`
- `format_cargo_hydration_summary_line(report, force_summary)`:
  - Compute `non_build_bytes = report.entries.iter().filter(|e| e.crate_kind != "build.rs").map(|e| e.hydrated_bytes).sum::<u64>()`.
  - If `report.total_hydrated_bytes == 0` → `None`.
  - If `!force_summary && non_build_bytes < HYDRATION_SUMMARY_MIN_BYTES` → `None`.
  - Select displayed entries: non-`build.rs` entries when non-empty, else all entries (already sorted descending by `hydrated_bytes`).
  - Format top 2 items as `"{crate_name}: {reason}"` joined by `", "` (plus `", +N more"` if `displayed.len() > 2`).
  - Return `Some(format!("shardc: hydrated {} ({} files) for {} local crate(s) ({details}). Run `shardc hydrate --why` for details.", format_human_bytes(report.total_hydrated_bytes), report.total_hydrated_count, report.entries.len()))`.

### Steps

1. **`src/client/env.rs`:**
   - Add `"SHARDC_HYDRATION_RUN_ID"` to `is_hard_denied_env` (`src/client/env.rs:17-27`).

2. **`src/client/hydrate.rs`:**
   - Implement `format_hydration_reason(raw_reason: &str) -> String`:
     - `"build script"` → `"build script (runs locally)"`
     - `"test_manifest_env_dep:CARGO_MANIFEST_DIR"` → `"test uses env!(\"CARGO_MANIFEST_DIR\")"`
     - `"test_manifest_env_dep:CARGO_MANIFEST_PATH"` → `"test uses env!(\"CARGO_MANIFEST_PATH\")"`
     - `"remote_link_disabled"` → `"remote linking disabled (BwoB off)"`
     - `"shardable_local_link"` → `"local linking required (custom linker or unsupported crate type)"`
     - `"local_link_cgu_sharded"` → `"local linking after CGU sharding"`
     - `"rustdoc"` → `"rustdoc (runs locally)"`
     - `"excluded crate"` → `"excluded via client.exclude_crates"`
     - `"unsupported codegen flag"` → `"unsupported -C codegen flag (e.g. incremental)"`
     - `"proc_macro_external_dylib"` → `"proc-macro links external shared library"`
     - `"no_compatible_link_worker"` → `"no compatible remote link worker online"`
     - `"dag_closure_incomplete"` → `"incomplete dependency DAG metadata"`
     - `"ineligible_remote_link_target"` → `"target not eligible for remote linking"`
     - `"materialize_env_dep_mismatch"` → `"compile-time env var mismatch"`
     - `"compile_error_local_fallback"` → `"compile error local retry"`
     - Any other non-empty trimmed string → pass through verbatim; empty → `"local fallback"`.
   - Implement `resolve_hydration_log_target_root`, `append_hydration_event` (single `write_all` with `OpenOptions::new().create(true).append(true)`), `load_hydration_why_report`, `format_hydration_why_report`, `format_cargo_hydration_summary_line`.
   - Update `run_rustdoc_wrapper` (`src/client/hydrate.rs:1180-1208`):
     - On `Ok(LocalHydrationResult::Hydrated { hydrated_count, hydrated_bytes })` with `hydrated_bytes > 0`:
       - Extract `--crate-name` (supporting both `--crate-name foo` and `--crate-name=foo`, expanding `@rsp` via `expand_response_files`, fallback `"<rustdoc>"`).
       - Resolve `cargo_target_dir` from `std::env::var_os("CARGO_TARGET_DIR").filter(|s| !s.is_empty()).map(|p| lexical_normalize(&cwd.join(Path::new(&p))))`.
       - Resolve `hint_path` as owned `Option<PathBuf>` via `parse_local_invocation_inputs(LocalInvocationKind::Rustdoc, args, cwd).search_dirs.into_iter().next()` (which already strips `dependency=`/`crate=`/`native=` prefixes and normalizes against `cwd`), and pass `hint_path.as_deref()`.
       - Call `append_hydration_event` with `crate_kind: "rustdoc"`, `reason: format_hydration_reason("rustdoc")`, `hydrated_count: hydrated_count as u64`, `hydrated_bytes`, `run_id: std::env::var(HYDRATION_RUN_ID_ENV).ok().filter(|s| !s.is_empty())`.
   - Update `run_hydrate(config, path, why, json, cwd)` (`hydrate.rs:1283`) and its 3 existing unit test calls (`hydrate.rs:1905, 1921, 1940`):
     - When `why == true`: resolve `(target_root, explicit) = resolve_hydrate_target_root(path, cwd).await`; if `!target_root.exists() && explicit` print error to stderr and return `Ok(1)`; otherwise load `report = load_hydration_why_report(&target_root, None)`; if `json` use `println!("{}", serde_json::to_string_pretty(&report)?)`, else use `print!("{}", format_hydration_why_report(&report))` (no extra newline since formatted output ends with `\n`), returning `Ok(0)`.
     - When `why == false`: preserve exact existing behavior.

3. **`src/client/wrap.rs`:**
   - Keep `pub fn format_human_bytes` (`wrap.rs:2817`) `pub` as-is (imported directly by `hydrate.rs`).
   - Add helper `infer_crate_name_and_kind(kind: LocalInvocationKind, args: &[String], cwd: &Path, dag_ctx: Option<&DagLocalContext>) -> (String, String)`:
     - Expand `@rsp` via `crate::client::classify::expand_response_files(args, cwd)` (falling back to `args.to_vec()` on error).
     - Start scanning at index `1` if `kind == LocalInvocationKind::ClippyDriver` and `expanded.first()` is an executable/rustc path (matching `src/client/hydrate.rs:159` `invocation_parse_start_idx`), else `0`.
     - Walk tokens stopping at `"--"`:
       - Recognize `--crate-name <v>` / `--crate-name=<v>`, `--test`, and `--crate-type <v>` / `--crate-type=<v>` (splitting comma-separated crate types).
       - Skip values of two-arg flags (`-C`, `--codegen`, `--cfg`, `--check-cfg`, `-L`, `-l`, `--extern`, `--out-dir`, `--emit`, `--target`, `--remap-path-prefix`, `--remap-path-scope`, `--cap-lints`, `-W`, `-A`, `-D`, `-F`, `--allow`, `--warn`, `--deny`, `--forbid`, `--edition`, `--error-format`, `--json`, `--color`, `--diagnostic-width`, `-o`, `-Z`) so e.g. `--cfg --test` is never misread as `--test`.
     - Fallback `crate_name` when `--crate-name` is absent: `"<unknown>"`.
     - `crate_kind`: `"build.rs"` if `crate_name == "build_script_build" || crate_name.starts_with("build_script_")`; else `"test"` if `--test` present; else `"proc-macro"` if `dag_ctx.is_some_and(|c| c.is_proc_macro_crate)` or crate-types contains `"proc-macro"`; else first explicit crate-type (`"bin"`, `"lib"`/`"rlib"` → `"lib"`, `"cdylib"`, `"dylib"`, `"staticlib"`); else `"clippy"` if `kind == LocalInvocationKind::ClippyDriver`; else `"bin"`.
   - Add `local_reason: Option<&str>` parameter to:
     - `run_local_with_dag` (`wrap.rs:4043` + all 8 call sites: `373` passing `Some(reason)` from `run_local_early_traced`, `872`, `1180` passing `Some("fast_probe")` / `Some("disabled")`, and 5 unit tests at `7229, 10350, 10390, 10432, 10464` passing `None`),
     - `run_local_fallback_traced` (`wrap.rs:855` + all 4 call sites at `950, 972, 1049, 1069`),
     - `run_shardable_or_local_fallback` (`wrap.rs:907` + all **21** call sites after Phase 2's 2 static pre-check additions — passing the exact reason string from `Classification::LocalOnly`, `remote_link_disabled`, `shardable_local_link`, `test_manifest_env_dep:{key}`, daemon `fallback_reason`, direct `reason`, etc., and updating `local_reason` if `try_client_assembler_sharding` aborts with `shard_fallback_reason`).
   - Inside `run_local_with_dag` (`wrap.rs:4066`) AND `try_client_assembler_sharding` (`wrap.rs:4603`, using `"local_link_cgu_sharded"`):
     - On `Ok(LocalHydrationResult::Hydrated { hydrated_count, hydrated_bytes })` with `hydrated_bytes > 0`:
       - Compute `cargo_target_dir` from `client_env.get("CARGO_TARGET_DIR").filter(|s| !s.is_empty()).map(PathBuf::from).or_else(|| inherit_os_env.then(|| std::env::var_os("CARGO_TARGET_DIR").filter(|s| !s.is_empty()).map(PathBuf::from)).flatten()).map(|p| lexical_normalize(&cwd.join(p)))`.
       - Compute `run_id` from `client_env.get(HYDRATION_RUN_ID_ENV).filter(|s| !s.is_empty()).cloned().or_else(|| inherit_os_env.then(|| std::env::var(HYDRATION_RUN_ID_ENV).ok().filter(|s| !s.is_empty())).flatten())`.
       - Compute `hint_path`:
         - In `try_client_assembler_sharding`: `Some(local_link.dag_ctx.out_dir.as_path())` (always available even if `dag_ctx_opt` is `None`).
         - In `run_local_with_dag`: `dag_ctx.map(|c| c.out_dir.clone()).or_else(|| crate::client::hydrate::parse_local_invocation_inputs(kind, args, cwd).search_dirs.into_iter().next())`.
       - Resolve target root via `resolve_hydration_log_target_root(cargo_target_dir.as_deref(), hint_path.as_deref())`.
       - If `Some(root)`, call `append_hydration_event(&root, &HydrationEventRecord { ts_unix_ms, run_id, crate_name, crate_kind, reason: format_hydration_reason(local_reason.unwrap_or("")), hydrated_count: hydrated_count as u64, hydrated_bytes })`.

4. **`src/client/cargo_cmd.rs`:**
   - Add `use std::io::IsTerminal;`.
   - Scrub `HYDRATION_RUN_ID_ENV` alongside `SHARDC_BUILD_ID` via `.env_remove(HYDRATION_RUN_ID_ENV)` at `exec_real_cargo_passthrough` (`cargo_cmd.rs:274`), `run_cargo` disabled branch (`805`), and `run_cargo` active branch (`820`).
   - Add `extract_cargo_target_dir(args: &[String]) -> Option<PathBuf>` (supporting `--target-dir <p>` and `--target-dir=<p>`, stopping at `--`, matching `extract_cargo_manifest_path`).
   - In `run_cargo`, track `effective_bwob_target_dir: Option<PathBuf>` and `hydration_run_id: Option<String>`:
     - When `bwob_enabled && !is_non_project_cargo_invocation(cargo_args)`:
       - Generate `let run_id = uuid::Uuid::new_v4().to_string(); cmd.env(HYDRATION_RUN_ID_ENV, &run_id); hydration_run_id = Some(run_id);`
       - Compute `effective_bwob_target_dir` in exact Cargo priority order:
         1. `extract_cargo_target_dir(cargo_args).map(|p| lexical_normalize(&cwd.join(p)))`
         2. else `std::env::var_os("CARGO_TARGET_DIR").filter(|s| !s.is_empty()).map(|p| lexical_normalize(&cwd.join(Path::new(&p))))`
         3. else `bwob_target_dir` returned by `resolve_cargo_bwob_target_dir(...)`.
     - After `cmd.status().await` and `dc.finish_build`:
       - Compute `force_summary = std::env::var("SHARDC_SUMMARY").ok().and_then(|v| crate::config::parse_env_bool("SHARDC_SUMMARY", v.trim()).ok()).unwrap_or(false);`.
       - If `bwob_enabled && (std::io::stderr().is_terminal() || force_summary)`:
         - If `let (Some(ref target_root), Some(ref run_id)) = (effective_bwob_target_dir, hydration_run_id)`:
           - `let report = load_hydration_why_report(target_root, Some(run_id));`
           - If `let Some(line) = format_cargo_hydration_summary_line(&report, force_summary)`:
             - `eprintln!("{line}");`

5. **`src/cli.rs` and `src/main.rs`:**
   - Update `Command::Hydrate { path, why, json }` in `src/cli.rs` and `src/main.rs`.
   - Update existing `Command::Hydrate` tests at `src/cli.rs:870-893` and add tests for `shardc hydrate --why`, `shardc hydrate --why --json`, `shardc hydrate /tmp/t --why`, and `shardc hydrate --json` (rejected because `requires = "why"`).

6. **Unit tests & `tests/hydration_why_e2e.rs` (new):**
   - Unit tests in `src/client/hydrate.rs`:
     - `append_and_load_hydration_why_report_groups_and_sorts_by_bytes`
     - `format_cargo_hydration_summary_line_threshold_and_build_script_exclusion`
     - `format_hydration_reason_mappings`
   - E2E test in `tests/hydration_why_e2e.rs`:
     - Stand up a real local Coordinator + Worker cluster with `colocated_worker = true` / `SHARDC_COLOCATED_WORKER=1` so `.rlib` crates compile remotely deterministically.
     - Workspace with 2 library crates (`lib-used`, `lib-unused`) + `--test` crate `env-test` depending on `lib-used` and using `env!("CARGO_MANIFEST_DIR")`.
     - Build `lib-unused` first with `shardc --config <cfg> --bwob cargo build --lib -p lib-unused` so an `MRSTUB01` stub for `lib-unused` exists in `target/bwob`.
     - Run `shardc --config <cfg> --bwob cargo test -p env-test` with `SHARDC_SUMMARY=1` (forcing summary even on non-TTY test pipe).
     - Assert:
       1. `stderr` contains `shardc: hydrated ` and `test uses env!("CARGO_MANIFEST_DIR")` and `shardc hydrate --why`.
       2. `<target_dir>/.shardc-hydration.jsonl` exists and records the hydration event.
       3. Shut down the coordinator (or keep `lib-unused` stub on disk), then run `shardc hydrate --why --json <target_dir>` → exits `0`, outputs valid JSON containing `env_test` / `test` / `test uses env!("CARGO_MANIFEST_DIR")` with `hydrated_count >= 1` and `hydrated_bytes > 0`, AND `lib-unused`'s `.rlib` is STILL a 108-byte `MRSTUB01` stub (proving D4: `--why` is strictly read-only!).
       4. Run `shardc hydrate --why <target_dir>` → prints human-readable report containing `Hydrated ` and `test uses env!("CARGO_MANIFEST_DIR")`.

### Done When (Phase 3)

On `big-server-vm` against the synced worktree:
- `cargo test --lib` passes (all unit tests).
- `cargo test --test hydration_why_e2e` passes.
- `cargo test --test test_manifest_env_e2e` passes.
- `cargo test --test file_macro_parity_e2e` passes.
- `cargo test --test m6b1_bwob_e2e` passes.
- `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

### Commit (Phase 3)

`feat(client): record BwoB hydration reasons, add hydrate --why, and TTY summary`
