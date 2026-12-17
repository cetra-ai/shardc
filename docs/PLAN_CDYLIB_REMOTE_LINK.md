# Plan: Remote Linking & Action Cache for `cdylib` and Mixed `rlib,cdylib` Crates (Linux)

## Summary

Adds Linux remote linking and Action Cache (including M18b 0-RTT local AC) support for `--crate-type cdylib` and mixed `--crate-type rlib,cdylib` / `lib,cdylib` invocations (such as PyO3 crates `libcst_native` and `pep440_rs` in Ruff). Previously these crates fell through to `Classification::ShardableLocalLink`, forcing `HydrateStubs` to download gigabytes of transitive `.rlib` dependencies locally and bypassing the Action Cache on every clean build. Because Linux `lld_driver` already implements `LinkFlavor::Shared` and the Coordinator / `action_key.rs` / `local_ac.rs` already handle non-proc-macro linked binaries automatically, this requires zero proto or coordinator changes: only adding `RemoteLinkKind::Cdylib` in client classification, gating Darwin out in `is_remote_link_target_eligible`, adding `-C rpath` / `-C prefer-dynamic` hygiene, and verifying end-to-end with a dedicated E2E test suite.

---

## Prerequisites

- Base branch: `main` (`3183ff3` or newer, with M18a + M18b merged).
- Linux `ClientVirtualSysroot` + `lld_driver` (`LinkFlavor::Shared` already implemented at `src/worker/lld_driver.rs:67-71, 362-366, 1137-1141, 1299-1306`).

---

## Read First

- `src/client/classify.rs` (`RemoteLinkKind` L36–42, `classify_remote_link_codegen_val` L634–718, `-C` / `--codegen` scan L1490–1610, Pass 3 L2131–2258, `build_shardable_local_link` L2309–2313, existing `cdylib` unit tests L2566–2579, L3265–3296, L3311–3385, L4449–4469, L4528–4546)
- `src/client/remote_link.rs` (`is_remote_link_target_eligible` L122–156, `should_prepare_base_sysroot` L170–193, `select_remote_link_mode` L195–233)
- `src/client/wrap.rs` (`want_remote_link` L1201–1215, `is_remote_link_target_eligible` call L1716–1735, `is_remote_link_target_eligible` tests L14033–14190)
- `src/client/rustdoc_wrap.rs` (`is_remote_link_target_eligible` call L326–337, `RemoteLinkKind` already imported at L14)
- `src/action_key.rs` (`request_is_linked_binary` L446–451, `should_skip_action_cache` L454–467, `analyze_bitcode_sharding` L1212–1218)

---

## What It Is, and What It Is Not

**What works when done:**
- On Linux glibc hosts with `thin_target = true`, `--crate-type cdylib`, `--crate-type rlib,cdylib`, `--crate-type cdylib,rlib`, and `--crate-type lib,cdylib` (`!is_test_crate`) classify as `Classification::RemoteLinkable` with `RemoteLinkKind::Cdylib` and `CrateTimeKind::Lib`.
- Remote linking runs via `ClientVirtualSysroot` (preferring `ClientVirtualSysroot` over `WorkerNativeLibc`, identical to `Bin`/`Test`), emitting `.so` (and `.rlib`/`.rmeta`/`.d` for `rlib,cdylib`) with **zero local hydration of transitive `.rlib` stubs**.
- Cached in Coordinator Action Cache (subject to `max_cached_binary_bytes` via `request_is_linked_binary`) and served via M18b 1-RTT direct CAS download on warm clean rebuilds (skipping `PrepareAction` / `Execute`), while downstream Rust crates link against the `.rlib` seamlessly.
- `-C rpath` (enabled) and `-C prefer-dynamic` (enabled) cleanly disqualify remote linking (and `--crate-type lib -C prefer-dynamic` is no longer misclassified as `RemoteEligible`).
- External native linking (`-l foo` with host `.so` via `ClientVirtualSysroot` ELF stubs, or fallback to `ShardableLocalLink` when uneligible) works identically to `Bin`.

**Out of scope:**
- macOS Apple Silicon (`aarch64-apple-darwin`) `cdylib` remote linking (requires Mach-O `MH_DYLIB` support in `lld_driver`, `validate.rs`, `executor.rs`, `guest_verify.rs`, and `wrap_common.rs` codesign; cleanly rejected by `is_remote_link_target_eligible` for now).
- Rust `dylib` / `rlib,dylib` (links dynamically against `libstd-*.so` and collides with host proc-macro `.so` DAG assumptions).
- Intra-crate bitcode sharding for `cdylib` / `rlib,cdylib` (`action_key.rs:1212-1218` stays `bin`/`test` only, avoiding `reconcile_and_repack_bitcode_rlibs` complexity).
- Per-output stubbing of `.rlib` while downloading `.so` (`omit_output_blobs` stays `false` for `Cdylib`, matching `Bin`/`Test`, with zero protocol changes).

---

## Versions

None — zero new dependencies.

---

## Dependency Graph

```
Phase 1 (src/client/classify.rs, src/client/remote_link.rs, src/client/wrap.rs, src/client/rustdoc_wrap.rs)
   │
   ▼
Phase 2 (tests/cdylib_remote_link_e2e.rs)
```

---

## Phase 1: `RemoteLinkKind::Cdylib`, Linux Target Gating & `-C rpath` / `-C prefer-dynamic` Hygiene

- **Goal:** Add `RemoteLinkKind::Cdylib` for `cdylib` and mixed `rlib,cdylib` / `lib,cdylib` crates, gate Darwin out in `is_remote_link_target_eligible`, enforce last-wins `-C rpath` / `-C prefer-dynamic` guards, and update/add unit tests across `classify.rs` and `wrap.rs`.
- **Edit:**
  - `src/client/classify.rs`
  - `src/client/remote_link.rs`
  - `src/client/wrap.rs`
  - `src/client/rustdoc_wrap.rs`

### Contracts

1. **`src/client/classify.rs`:**
   - Extend `RemoteLinkKind` (`L36-42`):
     ```rust
     #[derive(Debug, Clone, Copy, PartialEq, Eq)]
     pub enum RemoteLinkKind {
         None,
         ProcMacro,
         Bin,
         Test,
         Cdylib,
     }
     ```
   - Add a small last-wins boolean codegen tracker helper (matching rustc bool codegen option syntax: bare key or `yes|true|y|on` -> `true`; `no|false|n|off` -> `false`; anything else -> `true` fail-closed):
     ```rust
     fn update_bool_codegen_flag(val: &str, target_key: &str, out: &mut bool) {
         let (raw_key, opt_val) = match val.split_once('=') {
             Some((k, v)) => (k, Some(v)),
             None => (val, None),
         };
         if raw_key.replace('_', "-") != target_key {
             return;
         }
         *out = match opt_val {
             None => true,
             Some(v) => !matches!(v.to_ascii_lowercase().as_str(), "no" | "false" | "n" | "off"),
         };
     }
     ```
   - Track `let mut rpath_enabled = false;` and `let mut prefer_dynamic_enabled = false;` across all 3 `-C` / `--codegen` branches (`L1490`, `L1535`, `L1573`):
     ```rust
     update_bool_codegen_flag(val, "rpath", &mut rpath_enabled);
     update_bool_codegen_flag(val, "prefer-dynamic", &mut prefer_dynamic_enabled);
     ```
   - In Pass 3 `RemoteEligible` `lib`/`rlib` guard (`L2131-2135`):
     ```rust
     if !is_test_crate
         && is_compiled_emit
         && !crate_types.is_empty()
         && crate_types.iter().all(|ct| ct == "lib" || ct == "rlib")
         && !(prefer_dynamic_enabled && crate_types.iter().any(|ct| ct == "lib"))
     ```
   - In Pass 3 `remote_link_kind` computation (`L2196-2208`):
     ```rust
     let (remote_link_kind, remote_crate_time_kind) =
         if is_compiled_emit && !is_test_crate && crate_types.len() == 1 && crate_types[0] == "proc-macro" {
             (RemoteLinkKind::ProcMacro, CrateTimeKind::Lib)
         } else if is_compiled_emit && is_test_crate && crate_types.iter().all(|ct| ct == "bin") {
             (RemoteLinkKind::Test, CrateTimeKind::Test)
         } else if is_compiled_emit
             && !is_test_crate
             && (crate_types.is_empty() || (crate_types.len() == 1 && crate_types[0] == "bin"))
         {
             (RemoteLinkKind::Bin, CrateTimeKind::Bin)
         } else if is_compiled_emit
             && !is_test_crate
             && crate_types.iter().any(|ct| ct == "cdylib")
             && crate_types
                 .iter()
                 .all(|ct| matches!(ct.as_str(), "cdylib" | "rlib" | "lib"))
         {
             (RemoteLinkKind::Cdylib, CrateTimeKind::Lib)
         } else {
             (RemoteLinkKind::None, CrateTimeKind::Lib)
         };
     ```
   - In `remote_link_eligible` (`L2212-2215`):
     ```rust
     let remote_link_eligible = remote_link_kind != RemoteLinkKind::None
         && !remote_link_disqualified
         && !proc_macro_disqualified
         && !linker_plugin_lto
         && !rpath_enabled
         && !prefer_dynamic_enabled;
     ```

2. **`src/client/remote_link.rs` (`is_remote_link_target_eligible`, `L122-156`):**
   - Update doc comment at `L122-125` to mention `cdylib` (`bin`/`--test`/`proc-macro`/`cdylib` on Linux glibc; `bin`/`--test` on Apple Silicon macOS).
   - Replace `is_proc_macro_crate: bool` parameter with `remote_link_kind: crate::client::classify::RemoteLinkKind`:
     ```rust
     pub(crate) fn is_remote_link_target_eligible(
         host_triple: &str,
         target_triple: &str,
         client_glibc: Option<GlibcVersion>,
         remote_link_kind: crate::client::classify::RemoteLinkKind,
         debuginfo_enabled: bool,
         split_debuginfo: Option<&str>,
         has_darwin_dsymutil_worker: bool,
     ) -> Result<(), &'static str>
     ```
   - Reject `RemoteLinkKind::None` upfront (`if remote_link_kind == RemoteLinkKind::None { return Err("ineligible_remote_link_target"); }`) so both OS branches are symmetric.
   - On Darwin (`is_darwin_target(target_triple)`): reject unless `matches!(remote_link_kind, RemoteLinkKind::Bin | RemoteLinkKind::Test)` (returns `Err("ineligible_remote_link_target")` for `ProcMacro` and `Cdylib`).
   - On Linux: allow `Bin | Test | ProcMacro | Cdylib` when `target_triple == host_triple && client_glibc.is_some() && target_triple.contains("linux") && !target_triple.contains("musl")`.

3. **`src/client/wrap.rs` & `src/client/rustdoc_wrap.rs`:**
   - `wrap.rs:1206-1210`:
     ```rust
     let want_remote_link = match remote.remote_link_kind {
         RemoteLinkKind::ProcMacro => true,
         RemoteLinkKind::Bin | RemoteLinkKind::Test | RemoteLinkKind::Cdylib => thin_target_enabled,
         RemoteLinkKind::None => false,
     };
     ```
   - `wrap.rs:1717`: pass `classified.remote_link_kind` instead of `classified.is_proc_macro_crate`, and update the `tracing::debug!` field at `L1731` from `is_proc_macro = classified.is_proc_macro_crate` to `remote_link_kind = ?classified.remote_link_kind`.
   - `rustdoc_wrap.rs:327`: pass `RemoteLinkKind::Test` (already imported at `L14`) instead of `false`.

### Steps

1. Update `src/client/classify.rs` per Contract 1 (keeping `build_shardable_local_link` at `L2309-2313` unchanged: `Test` if `is_test_crate`, else `Bin`).
2. Update `src/client/remote_link.rs` per Contract 2.
3. Update `src/client/wrap.rs` and `src/client/rustdoc_wrap.rs` per Contract 3.
4. Update all 5 existing `classify.rs` unit test sites whose expectations assumed `cdylib` was `ShardableLocalLink`:
   - `L2566-2579`: assert `rlib,cdylib` classifies as `Classification::RemoteLinkable { remote, shardable_fallback: Some(_), .. }` with `remote.remote_link_kind == RemoteLinkKind::Cdylib` and `remote.crate_time_kind == CrateTimeKind::Lib`.
   - `L3265-3296`: switch the pure `ShardableLocalLink -> LocalOnly` check to `--crate-type dylib`, AND add `--crate-type cdylib` to the `RemoteLinkable { shardable_fallback: None }` check at `L3235`.
   - `L3311-3385`: keep `build_shardable_local_link` returning `CrateTimeKind::Bin` for `!is_test_crate` (`L2309-2313`), split the test tuple into `(raw_args, expected_remote_kind, expected_ll_kind, expected_test, expected_remote_link)` so `clib` (`cdylib`) asserts `remote.remote_link_kind == RemoteLinkKind::Cdylib`, `remote.crate_time_kind == CrateTimeKind::Lib`, and `ll.crate_time_kind == CrateTimeKind::Bin` (while `dynlib` stays `None` / `ShardableLocalLink` with `CrateTimeKind::Bin`).
   - `L4449-4469`: switch the `ShardableLocalLink` relative-input check to `--crate-type dylib` AND add a `--crate-type cdylib` check asserting `Classification::RemoteLinkable { remote, .. }` with `remote.input_rs_is_relative == true`.
   - `L4528-4546`: switch the `ShardableLocalLink` absolute-input check to `--crate-type dylib` AND add a `--crate-type cdylib` check asserting `Classification::RemoteLinkable { remote, .. }` with `!remote.input_rs_is_relative`.
5. Update ALL `is_remote_link_target_eligible` test calls in `src/client/wrap.rs`:
   - `is_remote_link_target_eligible_gates_darwin_debuginfo_and_proc_macro` (`L14033-14135`): update for `RemoteLinkKind`, assert `Cdylib` returns `Ok(())` on Linux glibc and `Err("ineligible_remote_link_target")` on Darwin, and assert `RemoteLinkKind::None` returns `Err("ineligible_remote_link_target")` on both Linux and Darwin.
   - `wrap_darwin_debug_link_eligibility_and_packed_split_debuginfo_rewrite` (`L14136-14186`): update all 4 calls (`L14139, L14151, L14163, L14175`) from `false` to `RemoteLinkKind::Bin`.
6. Add new unit test `client::classify::tests::classify_cdylib_and_mixed_rlib_cdylib_remote_linkable_and_rpath_prefer_dynamic_guards` covering:
   - `cdylib`, `rlib,cdylib`, `cdylib,rlib`, `lib,cdylib` -> `RemoteLinkable { remote_link_kind: RemoteLinkKind::Cdylib, crate_time_kind: CrateTimeKind::Lib, shardable_fallback: Some(_) }`
   - `cdylib,bin`, `cdylib,dylib`, `cdylib,staticlib`, `--test --crate-type cdylib` -> NOT `RemoteLinkable`
   - `-C rpath` / `-C rpath=yes` disqualifies remote linking (falls back to `ShardableLocalLink`); `-C rpath=yes -C rpath=no` (last-wins) remains `RemoteLinkable`
   - `-C prefer-dynamic` disqualifies remote linking on `cdylib` AND prevents `--crate-type lib` from classifying as `RemoteEligible`; `-C prefer-dynamic=yes -C prefer-dynamic=no` (last-wins) remains eligible.

### Tests

- `client::classify::tests` (all existing + `classify_cdylib_and_mixed_rlib_cdylib_remote_linkable_and_rpath_prefer_dynamic_guards`)
- `client::wrap::tests::is_remote_link_target_eligible`
- `client::wrap::tests::wrap_darwin_debug_link_eligibility`

### Done When

```bash
XDG_CONFIG_HOME=/tmp/nonexistent-xdg-dir /home/sebastien/.cargo/bin/cargo test --lib client::classify::tests
XDG_CONFIG_HOME=/tmp/nonexistent-xdg-dir /home/sebastien/.cargo/bin/cargo test --lib client::wrap::tests::is_remote_link_target_eligible
XDG_CONFIG_HOME=/tmp/nonexistent-xdg-dir /home/sebastien/.cargo/bin/cargo test --lib client::wrap::tests::wrap_darwin_debug_link_eligibility
XDG_CONFIG_HOME=/tmp/nonexistent-xdg-dir /home/sebastien/.cargo/bin/cargo test --lib -- --test-threads=8
```

### Commit

`feat(remote-link): support Linux remote linking and Action Cache for cdylib and rlib,cdylib crates`

---

## Phase 2: End-to-End Test Suite (`tests/cdylib_remote_link_e2e.rs`)

- **Goal:** Verify pure `cdylib` and mixed `rlib,cdylib` remote linking end-to-end on real Linux coordinator + worker + counting proxy, proving zero transitive `.rlib` stub hydration, valid ELF shared library + `.rlib` outputs, downstream Rust crate consumption of `.rlib`, remote Action Cache + M18b 1-RTT local AC hits, and safe fallback on `-C rpath`.
- **Edit:**
  - `tests/cdylib_remote_link_e2e.rs` (new)

### Tests

*(Gate the file with `#![cfg(all(target_os = "linux", target_env = "gnu"))]` and model the test harness (`TestCoordinator`, `RealWorkerHandle`, `ClientGrpcProxy`, `ClientTestEnv` stripping `~/.shardc/shims` from `PATH` and setting `SHARDC_COLOCATED_WORKER=1` so remote compilations are never raced locally) after `tests/m18b2_local_ac_e2e.rs`. Use `libc::dlopen` + `libc::dlsym` + `libc::dlclose` — `libc` is already in `Cargo.toml`, zero new crates — and annotate exported C symbols with `#[no_mangle]` in edition 2021 crates.)*

1. `e2e_cdylib_and_mixed_rlib_cdylib_remote_link_zero_rlib_hydration_and_cache`:
   - Real coordinator + real worker (`wait_for_worker_sysroot_lld_ready`) + counting gRPC proxy.
   - Workspace (edition = `"2021"`, with `cargo generate-lockfile` run before Build 1 for stable `workspace_key`) with 3 crates mirroring Ruff's `libcst_native`/`pep440_rs` topology:
     - `dep_lib` (`lib`): pure Rust helper library.
     - `mixed_cdylib` (`crate-type = ["cdylib", "rlib"]`): depends on `dep_lib`, exports both `#[no_mangle] pub extern "C" fn add_from_cdylib(a: i32, b: i32) -> i32` and a Rust `pub fn add_from_rlib(a: i32, b: i32) -> i32`.
     - `consumer_bin` (`bin`): depends on `mixed_cdylib` (via its `.rlib`) and prints `add_from_rlib(19, 23)` -> `"42"`.
   - **Build 1 (cold, `thin_target = true`, `SHARDC_TRACE_FILE`):**
     - `shardc cargo build --release` succeeds.
     - Assert `dep_lib` `.rlib` and `.rmeta` in `target/shardc/release/deps/` are **STILL 108-byte `MRSTUB01` stubs** (ZERO transitive hydration!).
     - Assert `target/shardc/release/libmixed_cdylib.so` exists, is a real ELF64 `ET_DYN` shared library (NOT a stub!), and exports `add_from_cdylib` verified by calling it via `libc::dlopen` + `libc::dlsym` (`add_from_cdylib(19, 23) == 42`) + `libc::dlclose`, AND running `consumer_bin` prints `"42"`.
     - Assert `mixed_cdylib` trace record has `outcome == "remote_miss"` (NOT `local_only` / `shardable_local_link`!) and `link_mode == Some("client_virtual_sysroot")`.
   - **Build 2 (warm clean rebuild, `rm -rf target`, clear proxy counters, same daemon — M18b local AC):**
     - Assert **0 `PrepareAction`**, **0 `GetActionResult`**, **0 `Execute`** RPCs!
     - Assert `dep_lib` trace has `local_ac_hit == true`, `bytes_downloaded == 0`, and stays a 108-byte stub.
     - Assert `mixed_cdylib` trace has `local_ac_hit == true`, `ac_lookup_ms == 0`, `libmixed_cdylib.so` is real ELF64 `ET_DYN` (and `dlopen`/`dlsym` returns `42`), and `consumer_bin` prints `"42"`.
   - **Build 3 (warm clean rebuild, `rm -rf target`, clear proxy counters, `SHARDC_CLIENT_LOCAL_AC_ENABLED=0` — Coordinator remote AC under default M18a 1-RTT `Execute`):**
     - Snapshot `coord.status().await` before and after Build 3.
     - Assert `mixed_cdylib` trace has `outcome == "remote_hit"`, `from_action_cache == true`, `local_ac_hit == false`.
     - Assert `proxy.prepare_action_calls() + proxy.get_action_result_calls() + proxy.execute_calls() > 0`, `st_after.action_cache_hits >= st_before.action_cache_hits + 3`, and `st_after.action_cache_misses == st_before.action_cache_misses` (proving real Coordinator remote AC hits with zero worker compilations).
2. `e2e_pure_cdylib_and_rpath_fallback`:
   - Pure `crate-type = ["cdylib"]` crate (edition = `"2021"`, `#[no_mangle] pub extern "C" fn mul_from_cdylib(a: i32, b: i32) -> i32`):
     - Normal `shardc cargo build --release` (with `SHARDC_TRACE_FILE`) remotely links via `client_virtual_sysroot` (`outcome == "remote_miss"`, `link_mode == Some("client_virtual_sysroot")`) and produces a real ELF64 `ET_DYN` `.so` whose `mul_from_cdylib(6, 7) == 42` via `libc::dlopen` + `libc::dlsym` + `libc::dlclose`.
     - Clean `rm -rf target` and rebuild with `RUSTFLAGS="-C rpath"` (with `SHARDC_TRACE_FILE`): assert build succeeds, trace record has `outcome == "local_only"`, `fallback_reason == Some("shardable_local_link")`, `link_mode == None`, and the locally-linked `.so` still loads via `libc::dlopen`/`libc::dlsym` and returns `42`.

### Done When

```bash
PATH="/home/sebastien/.cargo/bin:$PATH" XDG_CONFIG_HOME=/tmp/nonexistent-xdg-dir /home/sebastien/.cargo/bin/cargo test --test cdylib_remote_link_e2e
PATH="/home/sebastien/.cargo/bin:$PATH" XDG_CONFIG_HOME=/tmp/nonexistent-xdg-dir /home/sebastien/.cargo/bin/cargo test --test m18b2_local_ac_e2e
/home/sebastien/.cargo/bin/cargo +stable clippy --lib --test cdylib_remote_link_e2e --message-format=short
```

### Commit

`test(remote-link): add E2E tests for Linux cdylib and mixed rlib,cdylib remote linking and caching`
