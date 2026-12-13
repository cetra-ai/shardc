# Plan M14b-3 — Client `shardc-rustdoc` Remote Execution, Local Runner & Linux E2E

## Summary

Implement the client-side remote `rustdoc --test` compilation, linking, Action Cache (`ClientVirtualSysroot`), and local doctest binary execution pipeline on Linux with zero `.rlib` BwoB hydration of `./target`. Building on the compiler-verified shared client helpers from M14b-1 (`wrap_common.rs`, `remote_link.rs`, `remote_exec.rs`) and the Coordinator/Worker `DriverKind::RustdocTest` backend from M14b-2 (`doctest.rs`, `validate.rs`, `executor.rs`, `runner.rs`, `daemon.rs`), this plan adds client configuration toggles (`remote_rustdoc_tests` default `true`, `remote_rustdoc_merge_bootstrap` default `false`), installs the `shardc-rustdoc` wrapper whenever either BwoB or `remote_rustdoc_tests` is enabled, extends `ProbeCache` and `wrap_common` to probe `rustdoc -V`/`-vV` without invoking `rustdoc --print sysroot` (with an explicit driver basename guard in `wrap.rs` and `rustdoc_wrap.rs`), extends `env.rs` and `rewrite.rs` with doc-comment `env!()` discovery and dual-stream compile-error fallback, implements `src/client/rustdoc_wrap.rs` (arg classification, daemon submission with `output_staging_dir`, strict manifest/output bijection + streaming BLAKE3 validation, private `0o700` temp-dir local runner with unified merged+standalone output and exit-code composition), and verifies the full stack end-to-end with real Linux `shardc cargo test --doc` E2E tests.

## Prerequisites

- Baseline commit: `main` at `36d895d` (M14a + M14b-1 + M14b-2 + M15a + Phase B1 merged and passing).
- Worktree: `.claude/worktrees/m14` on branch `m14-clippy-and-rustdoc`.
- All builds/tests run on `sebastien@big-server-vm` (never local `ragnarok`) via `rsync -rlpDc --delete --exclude "/.git" --exclude "/target*" --exclude "/.claude" --exclude "/m11*" --exclude "/release-main"` under local + remote `flock`.

## Read First

- `docs/DESIGN_M14_CLIPPY_AND_RUSTDOC.md` (§3.1, §3.3, §4 D14-4/D14-5/D14-6/D14-8, §5 Resolved Decisions #1/#2/#4, §6 M14b-3)
- `src/doctest.rs` (`DoctestManifest`, `DoctestExecutableEntry`, `validate_doctest_manifest`, constants)
- `src/action_key.rs` (`rustdoc_supports_remap_path_prefix`, `validate_rustdoc_test_args`)
- `src/coordinator/validate.rs` (`validate_rustdoc_normalized_args`, `validate_codegen_value`, `validate_extern_value`, `validate_normalized_env`)
- `src/client/wrap_common.rs`, `src/client/remote_link.rs`, `src/client/remote_exec.rs`
- `src/client/cache.rs` (`CachedToolchainProbe`, `ProbeCacheKey`, `ProbeCache::probe_driver`, `execute_driver_probe`)
- `src/client/hydrate.rs` (`format_hydration_reason`, `resolve_real_rustdoc`, `is_rustdoc_fast_probe`, `run_rustdoc_wrapper`)
- `src/client/cargo_cmd.rs` (`run_cargo` lines 1082–1182)
- `src/client/env.rs` (`is_hard_denied_env`, `try_skip_rust_non_code`, `scan_rs_bytes_for_env_macros`, `detect_direct_manifest_env_macro_key`, `EnvDiscoveryOptions`, `collect_normalized_env_with_clippy_options`)
- `src/client/rewrite.rs` (`rewrite_stderr`, `extract_missing_compile_env_keys`, `should_fallback_on_compile_error`)
- `src/client/classify.rs` (`DirectExtern`, `SearchDir`, `ClassifiedRemote`, `check_codegen_value`, `apply_remote_link_codegen_action`, `intern_search_dir`, `push_remap_for_root`, `take_eq_or_next`, `maybe_update_opt_level`, `maybe_update_split_debuginfo`, `maybe_update_debuginfo`, `strip_indices_and_remap`)
- `src/client/daemon.rs` (`DaemonClient::execute_remote_streaming`, `RemoteDaemonOutcome`, `ClusterCapabilities`, `get_learned_env`, `record_learned_env`, `has_matching_host_worker`, `invalidate_cluster_status`)
- `src/client/wrap.rs` (`run_wrap_traced` lines 1131–1167, `crate_learned_env_key` line 4226, `record_learned_env_and_warn_secrets` line 4254)
- `tests/m6b1_bwob_e2e.rs` (Step C lines 1300–1343)

## What It Is, and What It Is Not

**In scope (what works when done):**
- `shardc cargo test --doc` on Linux compiles and links doctest executables remotely via `DriverKind::RustdocTest` with **zero `.rlib` hydration** of `./target` (both with BwoB enabled and with BwoB disabled).
- `shardc cargo doc` (non-`--test`) and `rustdoc --version`/`--help` probes remain on the fast, non-spawning local path.
- Edition 2024 merged doctests, Edition ≤ 2021 standalone doctests, opt-in `remote_rustdoc_merge_bootstrap = true` (or nightly) `--merge-doctests=yes`, `should_panic`, `compile_fail`, `no_run` (verified never executed), `ignore`, `--test-args` filtering, `--test-run-directory`, `///`/`//!`/`/**`/`/*!` doc-comment `env!()` discovery, out-of-tree `include_str!("../../README.md")` dual-stream fallback, reactive native-lib sysroot retry, canonical src/out path-leak handling, and Action Cache hits (`ClientVirtualSysroot`) with fresh local re-execution of stateful doctests all work end-to-end (`WorkerNativeLibc` Action Cache bypass is enforced by `should_set_no_cache_for_remote_link` and already E2E-tested in `m14b2_rustdoc_backend_e2e.rs`).
- Strict client-side manifest + `ActionResult.outputs` bijection and streaming BLAKE3 validation before executing any binary from a private `0o700` temp directory.

**Out of scope (deferred to M14c):**
- Apple Silicon macOS (`aarch64-apple-darwin`) remote `rustdoc --test` Mach-O linking (explicitly falls back locally in M14b-3 with `"darwin_rustdoc_deferred_m14c"`).
- `shardc doctor` `clippy` readiness reporting and `CrateKindRustdocTest` / `remote_rustdoc_test` telemetry spans/schema additions (M14c).
- Remote `cargo doc` HTML generation (permanent non-goal, D14-8).

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| **D14-1** | `DriverKind::RustdocTest` + `RustdocMergeMode` on `ExecuteRequest`; `allow_cgu_sharding = false`, `parallel_frontend_threads = 0`, `link_mode != LinkMode::None`. |
| **D14-4** | Primary capture via stable `--test-runtool` (zero `RUSTC_BOOTSTRAP=1`); optional `RustdocMergeMode::RustdocMergeForceMerged` on nightly or stable Rust ≥ 1.95 when `client.remote_rustdoc_merge_bootstrap = true`. |
| **D14-5** | Unmerged `should_panic` falls back locally; mixed merged+standalone crates run all binaries and compose output/exit codes (replaying worker stdout only if all standalone binaries exit `0`); unmerged special `--test-args` (`--format=json`/`--format=terse`/`--list`/`--quiet`/`--test-threads`/`--nocapture`/`--show-output`) fall back locally (both pre-flight and post-run if `ForceMerged` retried unmerged). |
| **D14-6** | `ClientVirtualSysroot` doctest binaries cached in AC (`client.cache_linked_binaries`); `WorkerNativeLibc` bypasses AC; cached binaries are always executed freshly locally. |
| **D14-8** | `cargo doc` (non-`--test`) stays local without spawning the daemon. |
| **Resolved #1** | `client.remote_rustdoc_merge_bootstrap` defaults to `false` (strict stable default). |
| **Resolved #2** | `client.remote_rustdoc_tests` defaults to `true`; `shardc cargo` installs `shardc-rustdoc` whenever `bwob_enabled || config.client.remote_rustdoc_tests`. |

## Versions

No new external crates or dependencies are introduced. All existing workspace dependencies (`tempfile`, `serde_json`, `tokio`, `blake3`, `anyhow`, `tracing`) are reused at their pinned `Cargo.lock` versions.

## Phase Dependency Graph

```
   ┌────────────┐  ┌────────────┐  ┌────────────┐
   │  14b3.1    │  │  14b3.2    │  │  14b3.3    │   (Wave 1: 3-way parallel,
   │ Config +   │  │ Rustdoc    │  │ Doc-comment│    disjoint Edit lists)
   │ cargo_cmd +│  │ ProbeCache │  │ env + 2-str│
   │ action_key │  │ & wrap_com │  │ + wrap grd │
   └─────┬──────┘  └─────┬──────┘  └─────┬──────┘
         └───────────────┼───────────────┘
                         ▼
                 ┌──────────────┐
                 │    14b3.4    │   (Client rustdoc_wrap + classify visibility
                 │ rustdoc_wrap │    + hydrate routing)
                 └──────┬───────┘
                        ▼
                 ┌──────────────┐
                 │    14b3.5    │   (Real Linux E2E suite + m6b1 Step C update)
                 │  Linux E2E   │
                 └──────────────┘
```

| Phase | Edit List | Depends On |
|---|---|---|
| `14b3.1` | `src/config.rs`, `src/client/cargo_cmd.rs`, `src/action_key.rs` | — |
| `14b3.2` | `src/client/cache.rs`, `src/client/wrap_common.rs` | — |
| `14b3.3` | `src/client/env.rs`, `src/client/rewrite.rs`, `src/client/remote_exec.rs`, `src/client/wrap.rs` | — |
| `14b3.4` | `src/client/mod.rs`, `src/client/classify.rs`, `src/client/hydrate.rs`, `src/client/rustdoc_wrap.rs` (new) | `14b3.1`, `14b3.2`, `14b3.3` |
| `14b3.5` | `tests/m14b3_remote_rustdoc_e2e.rs` (new), `tests/m6b1_bwob_e2e.rs` | `14b3.4` |

---

## Phase `14b3.1` — Config Toggles, Non-BwoB `shardc-rustdoc` Installation & Merge Version Gate

**Goal:** Add `client.remote_rustdoc_tests` (default `true`) and `client.remote_rustdoc_merge_bootstrap` (default `false`) with env overrides, install `shardc-rustdoc` in `shardc cargo` whenever BwoB or `remote_rustdoc_tests` is enabled, and add `rustdoc_supports_merge_doctests` (`>= 1.95`) in `action_key.rs`.

**Edit:**
- `src/config.rs`
- `src/client/cargo_cmd.rs`
- `src/action_key.rs`

**Steps:**
1. In `src/config.rs`:
   - Add two fields to `ClientConfig` immediately after `pub remote_clippy: bool` (line 106):
     ```rust
     pub remote_rustdoc_tests: bool,
     pub remote_rustdoc_merge_bootstrap: bool,
     ```
   - In `impl Default for ClientConfig` (line 151), set:
     ```rust
     remote_rustdoc_tests: true,
     remote_rustdoc_merge_bootstrap: false,
     ```
   - In `Config::load_with_env` immediately after `SHARDC_REMOTE_CLIPPY` (lines 691–693):
     ```rust
     if let Some(val) = env("SHARDC_REMOTE_RUSTDOC_TESTS") {
         config.client.remote_rustdoc_tests =
             parse_env_bool("SHARDC_REMOTE_RUSTDOC_TESTS", &val)?;
     }
     if let Some(val) = env("SHARDC_REMOTE_RUSTDOC_MERGE_BOOTSTRAP") {
         config.client.remote_rustdoc_merge_bootstrap =
             parse_env_bool("SHARDC_REMOTE_RUSTDOC_MERGE_BOOTSTRAP", &val)?;
     }
     ```
2. In `src/client/cargo_cmd.rs`:
   - Add a pure helper right above `run_cargo` (mirroring `should_inject_zero_ar_date`):
     ```rust
     fn should_install_rustdoc_wrapper(
         bwob_enabled: bool,
         remote_rustdoc_tests: bool,
         disable: bool,
         cargo_args: &[String],
     ) -> bool {
         (bwob_enabled || remote_rustdoc_tests)
             && !disable
             && !is_non_project_cargo_invocation(cargo_args)
     }
     ```
   - Locate `if bwob_enabled && !is_non_project_cargo_invocation(cargo_args) { ... }` (lines 1082–1182). Keep `target-dir` / `CARGO_TARGET_DIR` BwoB injection inside that block, and move the `ensure_rustdoc_wrapper_symlink` + `SHARDC_REAL_RUSTDOC` + `RUSTDOC` / `build.rustdoc` block (lines 1127–1181) immediately after its closing `}`, gated by:
     ```rust
     if should_install_rustdoc_wrapper(
         bwob_enabled,
         config.client.remote_rustdoc_tests,
         config.client.disable,
         cargo_args,
     ) {
         // exact existing ensure_rustdoc_wrapper_symlink + SHARDC_REAL_RUSTDOC + RUSTDOC / build.rustdoc block
     }
     ```
   - Keep `final_cargo_args` assembly (line 1184) immediately below so `injected_configs` includes `build.rustdoc` whenever added.
3. In `src/action_key.rs`:
   - Factor `parse_rustc_major_minor` out of `rustdoc_supports_remap_path_prefix` and add `rustdoc_supports_merge_doctests`:
     ```rust
     fn parse_rustc_major_minor(rustc_release: &str) -> Option<(u32, u32)> {
         let core = rustc_release.split('-').next()?;
         let mut parts = core.split('.');
         let (maj_s, min_s) = (parts.next()?, parts.next()?);
         if maj_s.is_empty()
             || !maj_s.bytes().all(|b| b.is_ascii_digit())
             || min_s.is_empty()
             || !min_s.bytes().all(|b| b.is_ascii_digit())
         {
             return None;
         }
         Some((maj_s.parse::<u32>().ok()?, min_s.parse::<u32>().ok()?))
     }

     pub fn rustdoc_supports_remap_path_prefix(rustc_release: &str) -> bool {
         parse_rustc_major_minor(rustc_release).is_some_and(|v| v >= (1, 98))
     }

     /// Returns `true` when `rustc_release` supports `rustdoc --merge-doctests=yes`
     /// (introduced in Rust 1.95: `(major, minor) >= (1, 95)`).
     pub fn rustdoc_supports_merge_doctests(rustc_release: &str) -> bool {
         parse_rustc_major_minor(rustc_release).is_some_and(|v| v >= (1, 95))
     }
     ```

**Tests:**
- `config::tests::config_loads_remote_rustdoc_toggles_defaults_toml_and_env`: defaults (`true`, `false`), TOML overrides, `SHARDC_REMOTE_RUSTDOC_TESTS` (`0`/`1`/invalid), `SHARDC_REMOTE_RUSTDOC_MERGE_BOOTSTRAP` (`0`/`1`/invalid).
- `action_key::tests::rustdoc_supports_merge_doctests_version_bounds`: `1.88.0` -> `false`, `1.94.9` -> `false`, `1.95.0` -> `true`, `1.95.0-nightly` -> `true`, `1.99.1` -> `true`, `2.0.0` -> `true`, `+1.95.0` / `""` / `"1"` -> `false`.
- `client::cargo_cmd::tests::should_install_rustdoc_wrapper_gating`: `(false, true, false, &["test", "--doc"])` -> `true`; `(true, false, false, &["doc"])` -> `true`; `(false, false, false, &["test", "--doc"])` -> `false`; `(false, true, true, &["test", "--doc"])` -> `false`; `(false, true, false, &["--version"])` -> `false`.

**Done when:**
- On `big-server-vm`:
  - `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.
  - `cargo test --lib config::tests::config_loads_remote_rustdoc action_key::tests::rustdoc_supports_merge_doctests client::cargo_cmd::tests` passes.

**Commit:** `feat(client): add remote_rustdoc_tests config, non-BwoB wrapper gating, and merge version gate`

---

## Phase `14b3.2` — `rustdoc` Driver Probing in `ProbeCache` and `wrap_common`

**Goal:** Support probing `rustdoc` in `ProbeCache` and `wrap_common::verify_driver_and_probe` using `rustdoc -V` and `rustdoc -vV` without ever running `rustdoc --print sysroot`, isolating `rustdoc` entries in `ProbeCacheKey` and handling both symlinked and hardlinked `rustup` shims.

**Edit:**
- `src/client/cache.rs`
- `src/client/wrap_common.rs`

**Steps:**
1. In `src/client/cache.rs`:
   - Add `#[serde(default)] pub is_rustdoc: bool` to `CachedToolchainProbe` (right after `pub is_clippy: bool` at line 27).
   - Replace `is_clippy: bool` in `ProbeCacheKey` with:
     ```rust
     #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
     enum ProbeDriverKind {
         Rustc,
         Clippy,
         Rustdoc,
     }
     ```
     and field `driver_kind: ProbeDriverKind`.
   - In `ProbeCache::probe_driver`:
     - Match `requested_name`: `"rustc"` => `Rustc`, `"clippy-driver"` => `Clippy`, `"rustdoc"` => `Rustdoc`, `_` => `return None`.
     - Update `allowed_canonical` for `ProbeDriverKind::Rustdoc`:
       ```rust
       ProbeDriverKind::Rustdoc => {
           canonical_name == "rustdoc"
               || canonical_name == "rustup"
               || canonical_name.starts_with("rustdoc-")
               || canonical_name.starts_with("rustup")
       }
       ```
     - Detect whether `driver_path` is a `rustup` shim (handling BOTH symlinked AND Linux hardlinked shims):
       ```rust
       let is_rustup_shim = canonical_name == "rustup"
           || canonical_name.starts_with("rustup")
           || driver_path
               .parent()
               .map(|p| p.join("rustup"))
               .and_then(|p| FileStatStamp::from_regular_file(&p))
               .is_some_and(|st| st.dev == driver_stat.dev && st.ino == driver_stat.ino);
       ```
     - Pass `driver_kind`, `&canonical_path`, and `is_rustup_shim` into `execute_driver_probe`.
   - In `execute_driver_probe`:
     - Add `.env_remove("RUSTDOCFLAGS")` to `-V`, `-vV`, and `--print sysroot` `Command`s (alongside `SHARDC_AUTH_TOKEN` and `CLIPPY_ARGS`).
     - On `-V` stdout (`v_str`):
       - `Rustc`: require `v_str.starts_with("rustc ")`.
       - `Clippy`: `Some(parse_clippy_short_commit_from_v(&v_str)?.to_string())`.
       - `Rustdoc`: require `v_str.starts_with("rustdoc ")`.
     - Run `-vV` and parse `(release, commit_hash, commit_date, host_triple, llvm_version) = parse_rustc_vv(&vv_str)?`.
     - Resolve `(sysroot_rustc, sysroot_rustc_stat)`:
       - For `Rustc | Clippy`: unchanged (`driver_path --print sysroot` -> `<sysroot>/bin/{rustc|clippy-driver}`).
       - For `Rustdoc`: **NEVER** invoke `driver_path --print sysroot`!
         - If `is_rustup_shim`, look for sibling `rustc` at `driver_path.parent().map(|p| p.join("rustc"))` where `is_executable_file(&sibling)`: run `<sibling> --print sysroot` with `.env_clear().envs(client_env).env_remove("SHARDC_AUTH_TOKEN").env_remove("CLIPPY_ARGS").env_remove("RUSTDOCFLAGS").current_dir(cwd).stdin(Stdio::null()).kill_on_drop(true)`. If it succeeds with non-empty trimmed `sysroot` and `PathBuf::from(sysroot).join("bin").join("rustdoc")` has `FileStatStamp::from_regular_file(&cand) == Some(stat)`, use `(cand, stat)`.
         - Otherwise (non-rustup `rustdoc` or sibling `rustc` unavailable): use `(canonical_path.to_path_buf(), FileStatStamp::from_regular_file(canonical_path)?)`.
     - Populate `CachedToolchainProbe { ..., is_clippy: driver_kind == ProbeDriverKind::Clippy, is_rustdoc: driver_kind == ProbeDriverKind::Rustdoc }`.
2. In `src/client/wrap_common.rs`:
   - In `verify_driver_and_probe`:
     - Accept `driver_basename` in `"rustc" | "clippy-driver" | "rustdoc"` (do NOT modify `ProbedToolchain` fields so Wave 1 has zero Edit overlap with `wrap.rs`).
     - Allow `canonical_name == "rustdoc" || canonical_name.starts_with("rustdoc-") || canonical_name.starts_with("rustup")` for `rustdoc`.
     - Add `.env_remove("RUSTDOCFLAGS")` to both `v_cmd` and `vv_cmd`.
     - Check `v_str.starts_with("rustdoc ")` for `rustdoc`, then parse `parse_rustc_vv(&vv_str)?` (never invokes `--print sysroot`).
   - Add a `#[cfg(test)] mod tests` module at the bottom of `src/client/wrap_common.rs`.

**Tests:**
- `client::cache::tests::probe_driver_accepts_rustdoc_without_print_sysroot_and_isolates_cache_key`: fake executable `rustdoc` that fails if `--print` is ever passed; verify `ProbeCache::probe_driver` returns `Some(probe)` with `is_rustdoc == true`, `is_clippy == false`, `sysroot_rustc == canonical(rustdoc)`, and caches distinctly from sibling `rustc`.
- `client::cache::tests::probe_driver_resolves_hardlinked_rustup_rustdoc_via_sibling_rustc`: fake `rustup` hardlinked to sibling `rustdoc` + sibling `rustc` returning a temp sysroot containing `bin/rustdoc`; verify `probe.sysroot_rustc == <sysroot>/bin/rustdoc`.
- `client::cache::tests::probe_driver_rejects_mismatched_rustdoc_banner`: fake `rustdoc` printing `"rustc 1.99.1"` on `-V` returns `None`.
- `client::wrap_common::tests::verify_driver_and_probe_accepts_rustdoc_and_rejects_bad_banner`: direct local probe via `verify_driver_and_probe` succeeds on valid fake `rustdoc` and rejects bad banner.

**Done when:**
- On `big-server-vm`:
  - `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.
  - `cargo test --lib client::cache::tests client::wrap_common::tests` passes.

**Commit:** `feat(client): support rustdoc driver probing without --print sysroot`

---

## Phase `14b3.3` — Doc-Comment `env!()` Scanning, `RUSTDOC*` Hard-Deny, Dual-Stream Fallback & `wrap.rs` Driver Guard

**Goal:** Extend `env.rs` with line-isolated doc-comment `env!()` scanning, case-insensitive `RUSTDOC`/`RUSTDOCFLAGS`/`RUSTDOC_*` hard-deny, and `strip_rustc_bootstrap`; add dual-stream compile-error fallback and missing-env extraction in `rewrite.rs`; guard `wrap.rs` so `shardc rustdoc ...` via `RUSTC_WRAPPER` is never misrouted as `DriverKind::Rustc`, and widen `wrap.rs`'s learned-env helpers to `pub(crate)` for `14b3.4`.

**Edit:**
- `src/client/env.rs`
- `src/client/rewrite.rs`
- `src/client/remote_exec.rs`
- `src/client/wrap.rs`

**Steps:**
1. In `src/client/env.rs`:
   - Update `is_hard_denied_env(key: &str) -> bool` (lines 17–28) so it returns `true` for the existing keys OR:
     ```rust
     key.eq_ignore_ascii_case("RUSTDOC")
         || key.eq_ignore_ascii_case("RUSTDOCFLAGS")
         || key
             .as_bytes()
             .get(..8)
             .is_some_and(|p| p.eq_ignore_ascii_case(b"RUSTDOC_"))
     ```
   - Add two `bool` fields (default `false`) to `EnvDiscoveryOptions<'a>`:
     ```rust
     pub struct EnvDiscoveryOptions<'a> {
         pub input_rs: Option<&'a Path>,
         pub direct_extern_crates: &'a [&'a str],
         pub learned_keys: &'a [String],
         pub auto_discovery: bool,
         pub preserve_manifest_env_paths: bool,
         pub canonical_manifest_dir: Option<&'a str>,
         pub scan_doc_comments: bool,
         pub strip_rustc_bootstrap: bool,
     }
     ```
   - Add `..Default::default()` to every `EnvDiscoveryOptions` literal lacking it:
     - `src/client/env.rs` (2 test literals at lines 1863, 1900)
     - `src/client/remote_exec.rs` (1 literal at line 1518)
     - `src/client/wrap.rs` (7 literals at lines 1194, 1936, 2155, 2816, 2888, 2982, 5250)
   - Update `scan_rs_bytes_for_env_macros` to accept `scan_doc_comments: bool` (and update existing unit-test caller at `src/client/env.rs:1807` to pass `false`):
     - Before calling `try_skip_rust_non_code(bytes, i)`, when `scan_doc_comments` is `true`:
       - Line doc comments: if `bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/')` and either `(bytes.get(i + 2) == Some(&b'/') && bytes.get(i + 3) != Some(&b'/'))` (outer `///`, NOT `////`) or `bytes.get(i + 2) == Some(&b'!')` (inner `//!`):
         - `let line_end = bytes[i + 3..].iter().position(|&b| b == b'\n').map_or(bytes.len(), |off| i + 3 + off);`
         - Call `scan_rs_bytes_for_env_macros(&bytes[i + 3..line_end], false, out_keys, found_bin_exe_prefix, found_tmpdir);`
         - `i = line_end; continue;`
       - Block doc comments: if `bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*')` and either `(bytes.get(i + 2) == Some(&b'*') && !matches!(bytes.get(i + 3), Some(b'*' | b'/')))` (outer `/**`, NOT `/***` or `/**/`) or `bytes.get(i + 2) == Some(&b'!')` (inner `/*!`):
         - Find `end_i = try_skip_rust_non_code(bytes, i).unwrap_or(bytes.len())`.
         - If `end_i >= i + 5 && &bytes[end_i - 2..end_i] == b"*/"`, split `&bytes[i + 3..end_i - 2]` on `b'\n'` and call `scan_rs_bytes_for_env_macros(line, false, out_keys, found_bin_exe_prefix, found_tmpdir)` per line (matching `///`/`//!` isolation so an unclosed `"` in doc prose never swallows subsequent lines!).
         - `i = end_i; continue;`
   - Plumb `scan_doc_comments: bool` through `RsEnvScanState` and `scan_crate_rs_for_env`.
   - Keep `detect_direct_manifest_env_macro_key(manifest_dir, input_rs)` calling:
     ```rust
     pub fn detect_direct_manifest_env_macro_key_with_doc_comments(
         manifest_dir: Option<&Path>,
         input_rs: &Path,
         scan_doc_comments: bool,
     ) -> Option<&'static str>
     ```
     with `false`.
   - In `collect_normalized_env_with_clippy_options`:
     - Pass `options.scan_doc_comments` into `scan_crate_rs_for_env`.
     - In the `for (key, val) in client_env` loop, skip `key` when `options.strip_rustc_bootstrap && key.eq_ignore_ascii_case("RUSTC_BOOTSTRAP")`.
2. In `src/client/rewrite.rs`:
   - Factor the body of `should_fallback_on_compile_error` into `fn should_fallback_on_diagnostic_texts(texts: &[String], manifest_dir: Option<&Path>, client_cwd: &Path, client_env: &HashMap<String, String>) -> bool`.
   - Keep `should_fallback_on_compile_error` delegating to it, and add:
     ```rust
     pub fn extract_missing_compile_env_keys_streams(
         rewritten_stdout: &[u8],
         rewritten_stderr: &[u8],
         client_env: &HashMap<String, String>,
     ) -> Vec<String>

     pub fn should_fallback_on_compile_error_streams(
         rewritten_stdout: &[u8],
         rewritten_stderr: &[u8],
         manifest_dir: Option<&Path>,
         client_cwd: &Path,
         client_env: &HashMap<String, String>,
     ) -> bool
     ```
     Each concatenates `extract_diagnostic_texts(rewritten_stdout)` and `extract_diagnostic_texts(rewritten_stderr)` and delegates to `extract_missing_compile_env_keys_from_texts` / `should_fallback_on_diagnostic_texts`.
3. In `src/client/wrap.rs`:
   - In `run_shardable_or_local_fallback` (`src/client/wrap.rs:568`), add the driver basename check to the `if` condition so `ShardableLocalLink` and non-BwoB `RemoteLinkable` early-return paths can NEVER probe `rustdoc` or enter CGU sharding:
     ```rust
     if let Some(local_link) = shardable_fallback
         && let Some(dc) = daemon
         && matches!(
             rustc_path.file_name().and_then(|n| n.to_str()),
             Some("rustc" | "clippy-driver")
         )
     ```
   - Right before `probe_driver_with_daemon_or_local` in `run_wrap_traced` (at line 1131, after classification so `fallback_dag_ctx` is available), also add the explicit driver basename guard (preventing `shardc rustdoc ...` via `RUSTC_WRAPPER` from ever probing as `rustc`):
     ```rust
     if !matches!(
         rustc_path.file_name().and_then(|n| n.to_str()),
         Some("rustc" | "clippy-driver")
     ) {
         let reason = "probe_driver_unsupported";
         if let Some(t) = trace.as_mut() {
             t.set_fallback(reason);
         }
         return run_shardable_or_local_fallback(
             None,
             fallback_dag_ctx,
             daemon,
             config,
             rustc_path,
             args,
             cwd,
             client_env,
             inherit_os_env,
             stream_stdio,
             &dag_store,
             manifest_dir,
             out_dir_env,
             None,
             None,
             Some(reason),
             None,
             trace.as_mut(),
         )
         .await;
     }
     ```
   - Widen `crate_learned_env_key` (`src/client/wrap.rs:4226`) and `record_learned_env_and_warn_secrets` (`src/client/wrap.rs:4254`) from `fn` to `pub(crate) fn` (both already have live callers in `wrap.rs`, so zero `dead_code` warnings).

**Tests:**
- `client::env::tests::doc_comment_env_scanning_and_rustdoc_hard_deny`:
  - `/// env!("DOC_KEY")`, `//! option_env!("INNER_DOC_KEY")`, `/** env!("BLOCK_DOC_KEY") */`, `/*! env!("INNER_BLOCK_KEY") */`, `/// env!("CARGO_BIN_EXE_mybin")`, `/// env!("CARGO_TARGET_TMPDIR")` (with `auto_discovery: false`), and `/// env!("CARGO_MANIFEST_DIR")` are discovered when `scan_doc_comments == true` and ignored when `false`.
  - `// env!("IGNORED")`, `//// env!("IGNORED_4SLASH")`, `/* env!("IGNORED_BLOCK") */`, `/*** env!("IGNORED_3STAR") */`, and `/**/` are NOT discovered even when `scan_doc_comments == true`.
  - Unclosed `"` in BOTH `///` (`/// See "quote\n/// env!("AFTER_LINE_QUOTE")`) AND multi-line `/** ... */` (`/** See "quote\n * env!("AFTER_BLOCK_QUOTE")\n */`) does NOT swallow subsequent lines.
  - `is_hard_denied_env` returns `true` for `"RUSTDOC"`, `"rustdoc"`, `"RUSTDOCFLAGS"`, `"rustdocflags"`, `"RUSTDOC_DOCTEST_BIN_PATH"`, `"rustdoc_custom"` and `false` for `"RUSTC_WRAPPER"` / `"CARGO_PKG_NAME"`.
  - `strip_rustc_bootstrap: true` strips `"RUSTC_BOOTSTRAP"` even when present in `client_env` and `forward_env`.
- `client::rewrite::tests::compile_error_streams_inspects_stdout_and_stderr`:
  - Out-of-tree `couldn't read ../../README.md: No such file or directory` in `stdout` (empty `stderr`) triggers `should_fallback_on_compile_error_streams == true`.
  - Missing env var ``environment variable `MY_DOC_VAR` not defined`` in `stdout` is returned by `extract_missing_compile_env_keys_streams` and triggers `should_fallback_on_compile_error_streams == true`.
  - Ordinary Rust type error in `stdout` returns `false`.
- `client::wrap::tests::run_wrap_rejects_non_rustc_clippy_driver_basename`: use a fake `rustdoc` script that writes a `probe_marker` sentinel file whenever `-V` or `-vV` is passed (and exits `0` otherwise):
  - For `--crate-type lib` (`RemoteEligible`, exercising `wrap.rs:1131`): invoke `run_wrap_with_env` with a `trace_file` and assert exit `0`, `!probe_marker.exists()`, and trace `fallback_reason == Some("probe_driver_unsupported")`.
  - For `--crate-type bin -L framework=/opt/fw` (`ShardableLocalLink`, exercising `wrap.rs:568`): spin up an in-process daemon via `run_daemon_with_shutdown` (matching `wrap.rs:8147-8156`), invoke `run_wrap_with_daemon(..., Some(&daemon_client))` with a `trace_file`, and assert exit `0`, `!probe_marker.exists()`, and trace `fallback_reason == Some("shardable_local_link")`.

**Done when:**
- On `big-server-vm`:
  - `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.
  - `cargo test --lib client::env::tests client::rewrite::tests client::wrap::tests::run_wrap_rejects_non_rustc_clippy_driver_basename` passes.

**Commit:** `feat(client): add doc-comment env scanning, dual-stream fallback, and wrap driver guard`

---

## Phase `14b3.4` — Client `rustdoc_wrap.rs`, Classifier & Local Doctest Runner

**Goal:** Implement the complete `shardc-rustdoc --test` remote offload and local execution pipeline in `src/client/rustdoc_wrap.rs`, expose required `pub(crate)` helpers from `classify.rs` and `hydrate.rs`, and wire `hydrate::run_rustdoc_wrapper` to route eligible `--test` invocations through it.

**Edit:**
- `src/client/mod.rs`
- `src/client/classify.rs`
- `src/client/hydrate.rs`
- `src/client/rustdoc_wrap.rs` (new)

**Steps:**
1. In `src/client/mod.rs`:
   - Add `pub(crate) mod rustdoc_wrap;` between `rewrite` and `shadow`.
2. In `src/client/classify.rs`:
   - Widen visibility from private `fn` to `pub(crate) fn` on these 9 existing helpers (zero behavioral change):
     `take_eq_or_next`, `check_codegen_value`, `apply_remote_link_codegen_action`, `maybe_update_opt_level`, `maybe_update_split_debuginfo`, `maybe_update_debuginfo`, `strip_indices_and_remap`, `intern_search_dir`, `push_remap_for_root`.
3. In `src/client/hydrate.rs`:
   - Add human-readable `format_hydration_reason` entries (lines 83–122) for:
     - `"unmerged_should_panic_doctest"` => `"unmerged should_panic doctest (runs locally)"`
     - `"unmerged_special_test_args"` => `"unmerged doctest with special --test-args"`
     - `"doctest_manifest_env_dep"` => `"doctest uses env!(\"CARGO_MANIFEST_DIR\")"`
     - `"darwin_rustdoc_deferred_m14c"` => `"macOS rustdoc --test (runs locally)"`
     - `"no_rustdoc_worker"` => `"no rustdoc-capable worker online"`
   - Widen `resolve_real_rustdoc` (line 2542) to `pub(crate)` (keep `is_rustdoc_fast_probe` private since it is only called within `hydrate.rs`).
   - Extract the local hydration + real `rustdoc` spawn body of `run_rustdoc_wrapper` into:
     ```rust
     pub(crate) async fn run_local_rustdoc_with_hydration(
         config: &Config,
         args: &[String],
         cwd: &Path,
         hydration_reason: &str,
     ) -> anyhow::Result<i32>
     ```
     preserving exact non-spawning `connect_running_daemon(config)`, `MissingStubs` cleanup + exit `1`, hydration error + exit `1`, `.shardc-hydration.jsonl` logging with `format_hydration_reason(hydration_reason)`, and `resolve_real_rustdoc(config, cwd)` spawn with inherited stdio and `.env_remove("SHARDC_AUTH_TOKEN")`.
   - In `run_rustdoc_wrapper`:
     - If `!config.client.disable && !is_rustdoc_fast_probe(args) && config.client.remote_rustdoc_tests && crate::client::rustdoc_wrap::args_has_test_flag(args, cwd)`:
       - Return `crate::client::rustdoc_wrap::run_rustdoc_test_wrapper(config, args, cwd).await`.
     - Otherwise return `run_local_rustdoc_with_hydration(config, args, cwd, "rustdoc").await`.
4. Create `src/client/rustdoc_wrap.rs`:
   - **`args_has_test_flag(args: &[String], cwd: &Path) -> bool`**:
     - Only calls `expand_response_files(args, cwd)` when `args.iter().any(|a| a.starts_with('@'))` (zero I/O in common case; returns `false` on `@rsp` error).
     - Scans tokens stopping at `"--"`, skipping 2-arg rustdoc value flags (`--crate-name`, `--crate-type`, `--edition`, `--crate-version`, `--out-dir`, `--output`, `-o`, `--target`, `--emit`, `-C`, `--codegen`, `--cfg`, `--check-cfg`, `--error-format`, `--json`, `--color`, `--diagnostic-width`, `--remap-path-prefix`, `--remap-path-scope`, `--cap-lints`, `-W`, `-A`, `-D`, `-F`, `--allow`, `--warn`, `--deny`, `--forbid`, `--force-warn`, `--sysroot`, `--extern`, `--print`, `--explain`, `-L`, `--library-path`, `-l`, `-Z`, `--test-args`, `--test-run-directory`, `--merge-doctests`, `--test-runtool`, `--test-runtool-arg`, `--test-builder`, `--test-builder-wrapper`, `--persist-doctests`), and returns `true` iff standalone `"--test"` is seen.
   - **Data structures & helper contracts:**
     ```rust
     #[derive(Debug, Clone)]
     pub(crate) struct ClassifiedRustdocTest {
         pub(crate) remote: ClassifiedRemote,
         pub(crate) test_run_directory: Option<PathBuf>,
         pub(crate) merge_mode: crate::proto::RustdocMergeMode,
         pub(crate) has_unmerged_unsupported_test_args: bool,
     }

     #[derive(Debug)]
     pub(crate) enum RustdocClassification {
         Remote(Box<ClassifiedRustdocTest>),
         LocalOnly(&'static str),
     }

     #[allow(clippy::too_many_arguments)]
     pub(crate) fn classify_rustdoc_test_args(
         args: &[String],
         cwd: &Path,
         manifest_dir: Option<&Path>,
         out_dir_env: Option<&Path>,
         cargo_target_dir_env: Option<&Path>,
         exclude_crates: &[String],
         host_triple: &str,
         rustc_release: &str,
         client_glibc: Option<crate::proto::GlibcVersion>,
         merge_bootstrap: bool,
     ) -> RustdocClassification
     ```
   - **`has_unmerged_unsupported_test_args(test_args_values: &[String]) -> bool`**:
     - For each `val` in `test_args_values`, collect `let toks: Vec<&str> = val.split(' ').filter(|s| !s.is_empty()).collect();` (matching `action_key.rs:229`).
     - Scan `toks` by index `i`: return `true` if `tok` is `"--list" | "--quiet" | "--nocapture" | "--show-output" | "--test-threads" | "--format=json" | "--format=terse"`, starts with `"--test-threads="`, or `tok == "--format"` with `matches!(toks.get(i + 1).copied(), Some("json" | "terse"))`.
   - **`select_rustdoc_merge_mode(edition: u32, rustc_release: &str, merge_bootstrap: bool) -> (RustdocMergeMode, bool)`**:
     - `edition >= 2024` => `(RustdocMergeMode::RustdocMergeDefault, true)`
     - `(rustc_release.contains("-nightly") || rustc_release.contains("-dev") || merge_bootstrap) && crate::action_key::rustdoc_supports_merge_doctests(rustc_release)` => `(RustdocMergeMode::RustdocMergeForceMerged, true)`
     - else => `(RustdocMergeMode::RustdocMergeDefault, false)`
   - **`classify_rustdoc_test_args` rules (100% aligned with `src/coordinator/validate.rs::validate_rustdoc_normalized_args`):**
     - Expand `@rsp` via `expand_response_files(args, cwd)`. Reject any expanded arg containing `\0`, `\n`, or `\r`.
     - Pass 1: extract `--target` (validating non-empty, `!val.to_ascii_lowercase().ends_with(".json")`, and `crate::worker::toolchain::validate_toolchain_spec(val)`), plus first `-L`/`--library-path` `dependency=<dir>` to derive `derived_target_root` (parent of `deps/`, falling back to `cargo_target_dir_norm`, excluding `"/"`) and `first_dep_dir` (for `client_out_dir`, falling back to `derived_target_root` or `cwd`).
     - Compute `effective_target = pre_target_triple.as_deref().unwrap_or(host_triple)`.
     - Reject `crate::worker::toolchain::is_darwin_target(effective_target)` -> `LocalOnly("darwin_rustdoc_deferred_m14c")`.
     - Check `if let Err(reason) = is_remote_link_target_eligible(host_triple, effective_target, client_glibc, false, false, None, false) { return RustdocClassification::LocalOnly(reason); }`.
     - Pass 2 loop:
       - `--`: sets `after_double_dash = true`, kept.
       - Positional (`after_double_dash || !arg.starts_with('-')`): reject `arg.is_empty() || arg == "-" || arg.starts_with('@') || !arg.ends_with(".rs")` or a second positional; normalize `abs = lexical_normalize(&cwd.join(arg))`; if `manifest_dir_norm` is `Some(mdir)` and `!abs.starts_with(mdir)` return `LocalOnly("input_outside_manifest_dir")`. Record `input_rs_abs`, `input_rs_arg_idx`, `input_rs_is_relative`.
       - `--test`: sets `saw_test = true`, kept.
       - `--target`: already validated, stripped from `normalized_args`.
       - `--test-run-directory`: reject empty value, normalize via `lexical_normalize(&cwd.join(val))`, store in `test_run_directory`, stripped from `normalized_args`.
       - `--display-doctest-warnings | --document-private-items | --document-hidden-items`: kept.
       - `--edition`: parse `val.parse::<u32>()` (reject empty or non-`u32` values with `LocalOnly("unsupported_rustdoc_edition")`; default `2015` when `--edition` is omitted), kept.
       - `--crate-name`: reject empty or in `exclude_crates`, kept.
       - `--crate-type`: reject empty or any empty comma item, kept.
       - `--crate-version | --cfg | --check-cfg | --error-format | --json | --color`: reject empty value, kept.
       - `--diagnostic-width`: require non-empty ASCII digits and `parse::<u32>().is_ok_and(|n| n > 0)`, kept.
       - `--cap-lints`: require `matches!(val, "allow" | "warn" | "deny" | "forbid")`, kept.
       - Lint flags (`-W`, `-A`, `-D`, `-F`, `--warn`, `--allow`, `--deny`, `--forbid`, `--force-warn` in both attached and 2-arg forms): reject empty / `"help"` / `"=help"`, kept.
       - `--test-args`: validate via `crate::action_key::validate_rustdoc_test_args(val)` (else `LocalOnly("unsupported_rustdoc_test_args")`), push to `test_args_values`, kept.
       - `--remap-path-prefix`: require `crate::action_key::rustdoc_supports_remap_path_prefix(rustc_release)` (else `LocalOnly("unsupported_rustdoc_remap_path_prefix")`), split `rsplit_once('=')`, rewrite via `push_remap_for_root` (setting `has_user_src_remap = true` when `manifest_dir_norm` matched).
       - `-C` / `--codegen` (2-arg, `--codegen=`, `-C<val>`): reject if `val.is_empty() || val.starts_with('=') || !check_codegen_value(val)` OR if normalized key (`raw_key.replace('_', "-")`) fails `validate_codegen_value` checks (`norm_key.is_empty() || norm_key.starts_with('-')` — blocking `-C -foo` / `-C _foo`, non-`[a-zA-Z0-9_-]` key char, `extra-filename` containing `/`/`\`/`..`, case-insensitive `target-cpu=native`, `linker-plugin-lto`, or empty/whitespace-only `link-args`). Update `opt_level`, `split_debuginfo`, `debuginfo_enabled`; call `apply_remote_link_codegen_action(..., None)`. Reject if `remote_link_disqualified` or `!is_split_debuginfo_remote_supported(split_debuginfo.as_deref(), effective_target, false)`.
       - `-L` (2-arg or `-L<val>`) AND `--library-path` (2-arg or `--library-path=<val>`): parse `dependency=`, `crate=`, `native=`, `framework=`, `all=` (default `all=`) identically to `classify.rs`, normalizing to `["-L", "<kind>=/__shardc__/..."]`, stripping external `-L native=<dir>` into `external_native_search_dirs` (`requires_external_native_linking = true`), rejecting `framework=` on Linux and external `crate=`/`all=`.
       - `--extern`: parse `lhs=path` (rejecting empty `lhs`/`path`, empty `lhs.rsplit(':').next()`, or `lhs` containing `/`/`\`/`..`, recording `DirectExtern`) or bare `--extern` (rejecting `val.starts_with('-') || val.contains('/') || val.contains('\\') || val.contains("..")` and rejecting any crate name outside `std | core | alloc | proc_macro | test`).
       - Anything else (`-l`, `-Z`, `--remap-path-scope`, `--persist-doctests`, `--no-run`, `--merge-doctests`, `--test-runtool`, `--test-runtool-arg`, `--test-builder`, `--test-builder-wrapper`, `--html-*`, `--markdown-*`, `--extend-css`, `--index-page`, `--out-dir`, `--output`, unknown flags): `LocalOnly("unsupported_rustdoc_flag")`.
     - Post-loop: require `saw_test` and `input_rs_abs.is_some()`; apply `remote_link_value_replacements` and `strip_indices_and_remap`; compute `(merge_mode, expected_merged)` and `has_unmerged_unsupported`; if `!expected_merged && has_unmerged_unsupported` return `LocalOnly("unmerged_special_test_args")`; build `ClassifiedRemote` (`is_metadata_only: false`, `is_proc_macro_crate: false`, `crate_time_kind: CrateTimeKind::Test`, `remote_link_kind: RemoteLinkKind::Test`).
   - **Manifest & output bijection + streaming BLAKE3 materialization:**
     ```rust
     pub(crate) const MAX_DOCTEST_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;

     pub(crate) struct MaterializedDoctestExe {
         pub(crate) rel_path: String,
         pub(crate) local_path: PathBuf,
         pub(crate) is_merged: bool,
     }

     pub(crate) fn validate_and_materialize_doctests(
         result: &ActionResult,
         output_blobs: &HashMap<String, Vec<u8>>,
         staged_output_files: &HashMap<String, PathBuf>,
         bin_dir: &Path,
     ) -> anyhow::Result<Vec<MaterializedDoctestExe>>
     ```
     - Build `outputs_by_rel: HashMap<&str, &OutputFile>` rejecting any duplicate `rel_path`.
     - Look up `DOCTEST_MANIFEST_FILENAME` in `outputs_by_rel`; reject if missing or `size_bytes > MAX_DOCTEST_MANIFEST_BYTES` or digest is absent from both `output_blobs` and `staged_output_files`. Read bytes from `output_blobs` (checking `len == size_bytes`) or `staged_output_files` (verifying `fs::symlink_metadata(p)?.file_type().is_file()` and `meta.len() == size_bytes` before `fs::read`). Verify `blake3::hash(&manifest_bytes).to_hex().as_str() == manifest_out.digest`.
     - Deserialize `DoctestManifest` and call `crate::doctest::validate_doctest_manifest(&manifest)`.
     - Verify strict 1-to-1 bijection: `outputs_by_rel.len() == manifest.executables.len() + 1`, and for every `entry` in `manifest.executables`, `outputs_by_rel.get(entry.rel_path.as_str())` exists with `output.digest == entry.digest`, `output.size_bytes <= crate::doctest::MAX_CAPTURED_DOCTEST_BIN_BYTES`, and cumulative executable bytes `<= crate::doctest::MAX_CAPTURED_DOCTEST_TOTAL_BYTES`.
     - Materialize each executable in order to `bin_dir.join(format!("doctest_{idx}"))` via a dedicated helper (do NOT call `copy_staged_to_dest_atomic`; return `Err` if digest is absent from both `output_blobs` and `staged_output_files`):
       - From `output_blobs`: verify `raw.len() as u64 == output.size_bytes` and `blake3::hash(raw).to_hex().as_str() == entry.digest`; write to `NamedTempFile::new_in(bin_dir)`, flush, set mode `0o700`, `persist(&dest)`.
       - From `staged_output_files`: verify `fs::symlink_metadata(staged_path)?.file_type().is_file()` and `meta.len() == output.size_bytes`; stream `staged_path` via `Read::take(output.size_bytes + 1)` in 64 KiB chunks into `NamedTempFile::new_in(bin_dir)` while updating `blake3::Hasher`, verify `copied == output.size_bytes && hasher.finalize().to_hex().as_str() == entry.digest`, flush, set mode `0o700`, `persist(&dest)` — NEVER unlink `staged_path` (safe if two standalone doctests share an identical digest; `TempDir` owns `stage/` and cleans it up on drop).
   - **Local runner & unified output composition (D14-5):**
     ```rust
     pub(crate) async fn execute_materialized_doctests(
         exes: &[MaterializedDoctestExe],
         run_cwd: &Path,
         worker_stdout: &[u8],
         worker_stderr: &[u8],
     ) -> anyhow::Result<i32>
     ```
     delegating to a testable internal `execute_materialized_doctests_with_writers(..., stdout_out: &mut impl Write, stderr_out: &mut impl Write)`:
     - Run every `exe` where `exe.is_merged` with `.current_dir(run_cwd).env("RUSTDOC_DOCTEST_BIN_PATH", &exe.local_path).env_remove("SHARDC_AUTH_TOKEN").stdin(Stdio::inherit()).stdout(Stdio::inherit()).stderr(Stdio::inherit()).status().await`; record `first_nonzero_exit` via `wrap_common::exit_code_from_status`.
     - Run every `exe` where `!exe.is_merged` with `.current_dir(run_cwd).env_remove("SHARDC_AUTH_TOKEN").env_remove("RUSTDOC_DOCTEST_BIN_PATH").stdin(Stdio::inherit()).stdout(Stdio::piped()).stderr(Stdio::piped()).output().await`; track `standalone_passed`, `standalone_failed`, failing outputs `(rel_path, code, stdout, stderr)`, and `first_nonzero_exit`.
     - Output composition:
       - If `standalone_failed == 0`: write `worker_stdout` to `stdout_out` and `worker_stderr` to `stderr_out`.
       - If `standalone_failed > 0`: write `worker_stderr` (if non-empty) to `stderr_out`; for each failed standalone binary write a failure header + its captured `stdout`/`stderr`, then write `test result: FAILED. {standalone_passed} passed; {standalone_failed} failed\n` to `stdout_out`.
     - Return `Ok(first_nonzero_exit.unwrap_or(0))`.
   - **End-to-end orchestrator `run_rustdoc_test_wrapper(config: &Config, args: &[String], cwd: &Path) -> anyhow::Result<i32>`:**
     1. Pre-check critical env vars via `std::env::var_os` (mirroring `src/client/wrap.rs:301-307`): fall back locally if any of `CARGO_MANIFEST_DIR`, `OUT_DIR`, `CARGO_TARGET_DIR`, or `RUSTC_BOOTSTRAP` is non-UTF-8 (`"non_utf8_critical_env"`), or if `RUSTC_BOOTSTRAP` is non-empty (`"rustdoc_bootstrap_env"`). Snapshot `client_env: HashMap<String, String>` (excluding `SHARDC_AUTH_TOKEN`). Resolve `manifest_dir`, `out_dir_env`, `cargo_target_dir_env` from `client_env`.
     2. Pre-check empty `config.client.coordinator_url.trim()` -> fallback `"no_coordinator_url"`.
     3. Connect/spawn daemon via `DaemonClient::connect_or_spawn(config).await`; on `Err` -> fallback `"daemon_unavailable"`.
     4. Resolve `real_rustdoc = resolve_real_rustdoc(config, cwd)`. **Guard basename:** if `real_rustdoc.file_name().and_then(|n| n.to_str()) != Some("rustdoc")` -> fallback `"probe_driver_unsupported"`.
     5. Probe via `probe_driver_with_daemon_or_local(Some(&dc), &real_rustdoc, cwd, &client_env, true)`. Resolve `client_glibc = daemon_glibc.flatten().or_else(crate::worker::toolchain::detect_glibc_version)`.
     6. Classify via `classify_rustdoc_test_args(args, cwd, manifest_dir, out_dir_env, cargo_target_dir_env, &config.client.exclude_crates, &toolchain.host_triple, &toolchain.release, client_glibc, config.client.remote_rustdoc_merge_bootstrap)`.
     7. Fetch `caps = dc.cluster_capabilities(&config.client.coordinator_url).await.ok().flatten()`. If `caps.is_some_and(|c| !c.has_rustdoc_worker)` -> fallback `"no_rustdoc_worker"`.
     8. Resolve transitive deps via `resolve_transitive_deps(&dag_store, Some(&dc), &remote.direct_externs, &remote.dep_search_dirs, false)` (`prefer_rmeta = false`). Check `has_non_portable_local_so_dep(&resolved_deps.files)` -> fallback `"non_portable_local_so"`.
     9. Compute `min_worker_glibc`: if `resolved_deps.has_so_inputs` { `let Some(g) = resolved_deps.min_worker_glibc(client_glibc) else { fallback "missing_client_glibc" }; Some(g)` } else { `None` }. If `resolved_deps.has_host_dylib_inputs()` and `matches!(dc.has_matching_host_worker(&config.client.coordinator_url, &toolchain.host_triple).await, Ok(Some(false)))` -> fallback `"no_matching_host_worker"`.
     10. Build proactive external libs (`build_proactive_external_lib_requests(&remote.cli_native_libs, &resolved_deps.native_libs)`), compute `(needs_external_sysroot, _) = compute_needs_external_sysroot(&remote, &proactive_libs, effective_target)`, and call `prepare_daemon_remote_link_sysroot(&sysroot_req)` (with `is_proc_macro_crate: false`). If `None` -> fallback `"no_compatible_link_worker"`.
     11. Compute `max_worker_glibc = if link_mode == LinkMode::WorkerNativeLibc { client_glibc } else { None }`, `no_cache = should_set_no_cache_for_remote_link(true, false, Some(link_mode), config.client.no_cache, config.client.cache_linked_binaries)`, `bwob_enabled = config.resolved_bwob(false)`, `prefer_remote_queue = should_prefer_remote_queue(bwob_enabled, config.client.bwob_local_overflow, resolved_deps.stub_bytes_to_hydrate, config.client.bwob_max_local_hydrate_bytes)`, `is_workspace_crate = detect_is_workspace_crate(manifest_dir, &client_env)`.
     12. Rewrite direct externs (`rewrite_direct_extern_args`) on a cloned `base_normalized_args` (kept immutable after rewriting so retries never double-splice or corrupt `remote.input_rs_arg_idx`!), build `extra_dep_args` (`build_extra_dep_args`), `dep_dirs` (`collect_mapping_dep_dirs`), `native_dirs`. Add helper:
         ```rust
         fn build_rustdoc_normalized_args(
             base_normalized_args: &[String],
             input_rs_arg_idx: usize,
             rel_rs_canonical: &str,
             ws_rel: Option<&str>,
             extra_dep_args: &[String],
         ) -> Vec<String>
         ```
         which clones `base_normalized_args`, sets `out[input_rs_arg_idx]` to `rel_rs_canonical.to_string()` (when `ws_rel` is `None` or `Some("")`) or `format!("{rel}/{rel_rs_canonical}")` (when `ws_rel` is `Some(rel)`), and splices `extra_dep_args` before `"--"` (or at `0`) — NEVER injecting `--remap-path-prefix`.
     13. Learned env & manifest dir mount setup:
         - `learned_env_key = crate_learned_env_key(manifest_dir, &remote.input_rs_abs, remote.crate_name.as_deref(), CrateTimeKind::Test)`.
         - `learned_keys = dc.get_learned_env(&learned_env_key).await.unwrap_or_default()`.
         - `proactive_manifest_env_key = detect_direct_manifest_env_macro_key_with_doc_comments(manifest_dir, &remote.input_rs_abs, true)`.
         - `daemon_can_mount_real_manifest = caps.is_some_and(|c| can_use_real_manifest_dir_mount(manifest_dir, &client_env) && c.has_manifest_dir_mount_worker)`.
         - `daemon_can_mount_real_manifest_any_crate = caps.is_some_and(|c| can_use_real_manifest_dir_mount_any_crate(manifest_dir, &client_env) && c.has_manifest_dir_mount_worker)`.
         - If `proactive_manifest_env_key.is_some() && !daemon_can_mount_real_manifest` -> fallback `"doctest_manifest_env_dep"`.
         - `learned_manifest_env = learned_keys.iter().any(|k| k == "CARGO_MANIFEST_DIR" || k == "CARGO_MANIFEST_PATH")`.
         - `let mut preserve_manifest_env_paths = (daemon_can_mount_real_manifest && proactive_manifest_env_key.is_some()) || (daemon_can_mount_real_manifest_any_crate && learned_manifest_env);`
         - `daemon_has_ws_layout_worker = caps.is_some_and(|c| c.has_workspace_layout_worker)`.
     14. Create private `0o700` `TempDir` (`stage/` and `bin/` subdirs).
     15. `'bundle: for bundle_attempt in 0..2`:
         - `use_bundles_this_attempt = caps.is_none_or(|c| c.has_tree_bundle_worker) && bundle_attempt == 0`.
         - Collect inputs via `collect_cargo_inputs_with_daemon_options(&remote, &resolved_deps, manifest_dir, out_dir_env, config.client.max_source_bytes, &dc, CollectOptions { use_tree_bundles: use_bundles_this_attempt, out_dir_hygiene: config.client.out_dir_hygiene })`.
         - If `link_mode == LinkMode::ClientVirtualSysroot`:
           - If `let Some(ref sysroot_meta) = base_sysroot_meta`, call `upsert_sysroot_manifest_entries(&mut collected.input_manifest, &SysrootManifestDigests::from_cached_meta(sysroot_meta))`.
           - If `!remote.native_search_dirs.is_empty()`, call `append_in_target_native_so_stubs_daemon(&mut collected, &remote.native_search_dirs, &dc).await` (falling back `"in_target_native_stubs_failed"` on error).
         - Compute `crates_io_hints = collect_crates_io_hints(manifest_dir, &collected.input_manifest, &client_env, config.client.max_source_bytes, use_bundles_this_attempt && caps.is_some_and(|c| c.supports_crates_io_fetch))` **before** moving `collected.input_manifest` into `ExecuteRequest`.
         - Compute `ws_rel`: if `!preserve_manifest_env_paths && daemon_has_ws_layout_worker && !remote.has_user_src_remap && is_workspace_crate` { `workspace_relative_subdir(manifest_dir, remote.input_rs_is_relative, &collected.client_src_root, cwd)` } else { `None` }.
         - Build env via `collect_normalized_env_with_options(&client_env, manifest_dir, out_dir_env, &config.client.forward_env, &EnvDiscoveryOptions { input_rs: Some(&remote.input_rs_abs), direct_extern_crates: &direct_extern_crates, learned_keys: &learned_keys, auto_discovery: config.client.auto_env_discovery, preserve_manifest_env_paths, canonical_manifest_dir: canonical_manifest_dir_for_ws_rel(ws_rel.as_deref()).as_deref(), scan_doc_comments: true, strip_rustc_bootstrap: true })`, logging `tracing::warn!` for each `env_result.blocked_secret_keys` (matching `wrap.rs:1946-1951`).
         - Build `normalized_args = build_rustdoc_normalized_args(&base_normalized_args, remote.input_rs_arg_idx, &collected.rel_rs_canonical, ws_rel.as_deref(), &extra_dep_args)`.
         - Build `PathMapping` with `src_root: collected.client_src_root`, `out_dir_root: out_dir_env_norm.clone()`, `emit_root: remote.client_out_dir.clone()`, `dep_dirs: dep_dirs.clone()`, `native_dirs: native_dirs.clone()`, `canonical_manifest_dir: canonical_manifest_dir_for_ws_rel(ws_rel.as_deref())`, `canonical_ws_root: ws_rel.as_ref().map(|_| lexical_normalize(cwd))`, `clippy_conf_root: None`, `synthetic_clippy_conf_dir: None`.
         - Build `ExecuteRequest` with ALL fields explicit: `protocol_version: PROTOCOL_VERSION`, `rustc_release`/`rustc_commit_hash`/`rustc_commit_date`/`llvm_version` from `toolchain`, `host_triple: toolchain.host_triple.clone()`, `target_triple: effective_target.to_string()`, `normalized_args`, `normalized_env: env_result.env_vars`, `input_manifest: collected.input_manifest`, `no_cache`, `client_glibc`, `local_idle_slots: 0`, `rustup_toolchain_hint: client_env.get("RUSTUP_TOOLCHAIN").filter(|s| !s.is_empty()).cloned()`, `local_speed_score: 0.0`, `inline_inputs: Vec::new()`, `estimated_duration_ms: 0`, `allow_cgu_sharding: false`, `crates_io_hints`, `omit_output_blobs: false`, `session_id: String::new()`, `prefer_remote_queue`, `link_mode: link_mode as i32`, `min_worker_glibc`, `max_worker_glibc`, `source_bytes: collected.source_bytes`, `is_workspace_crate`, `parallel_frontend_threads: 0`, `driver_kind: DriverKind::RustdocTest as i32`, `rustdoc_merge_mode: classified.merge_mode as i32`.
         - `'reactive: loop`: submit via `dc.execute_remote_streaming(&config.client.coordinator_url, &req, &collected.blob_paths, &collected.tree_bundle_specs, &collected.stub_input_paths, config.client.colocated_worker, None, None, Some(&stage_dir)).await`:
           - `Ok(RemoteDaemonOutcome::MissingStubs { missing_stubs, .. })`: call `wrap_common::missing_stub_wrap_output(&missing_stubs, &dag_store, true)` and return `Ok(1)` (never fall back locally!).
           - `Ok(RemoteDaemonOutcome::Fallback { reason, retry_without_tree_bundles, missing_native_libs, user_notice, .. })`:
             - If `retry_without_tree_bundles && use_bundles_this_attempt && link_mode != LinkMode::ClientVirtualSysroot` -> `let _ = dc.invalidate_cluster_status(&config.client.coordinator_url).await; continue 'bundle;`.
             - If `link_mode == LinkMode::ClientVirtualSysroot && !missing_native_libs.is_empty() && reactive_retry_count < 2` -> `if try_reactive_daemon_sysroot_upgrade(...).await { reactive_retry_count += 1; continue 'reactive; }`.
             - If `let Some(notice) = user_notice` -> `eprintln!("shardc: {notice}");`.
             - If `reason.contains("no eligible")` -> `let _ = dc.invalidate_cluster_status(&config.client.coordinator_url).await;`.
             - Break to local fallback with `reason`.
           - `Ok(RemoteDaemonOutcome::Completed { result, output_blobs, staged_output_files, uds_claim_guard, .. })`:
             - Rewrite BOTH streams: `let rewritten_stdout = rewrite_stderr(&result.stdout, &mapping);` and `let rewritten_stderr = rewrite_stderr(&result.stderr, &mapping);`.
             - If `result.exit_code != 0`:
               - Drop `uds_claim_guard` immediately (never hold it across async retries!).
               - Extract `missing_keys = extract_missing_compile_env_keys_streams(&rewritten_stdout, &rewritten_stderr, &client_env)`. If `config.client.auto_env_discovery && !missing_keys.is_empty() && env_retry_count < 2`, call `let newly_learned = record_learned_env_and_warn_secrets(&dc, &learned_env_key, &missing_keys, &learned_keys, &client_env).await;` — if `!newly_learned.is_empty()`, extend `learned_keys`, recompute `normalized_env`, and if `updated.env_vars != req.normalized_env`, set `req.normalized_env = updated.env_vars; env_retry_count += 1; continue 'reactive;`.
               - If `should_fallback_on_compile_error_streams(&rewritten_stdout, &rewritten_stderr, manifest_dir, cwd, &client_env)` -> break to local fallback `"compile_error_local_fallback"`.
               - Otherwise real compile failure: write `rewritten_stdout` to stdout and `rewritten_stderr` to stderr and return `Ok(result.exit_code)`.
             - If `result.embeds_canonical_out_path` -> drop `uds_claim_guard`, break to local fallback `"out_dir_path_baked_in_output"`.
             - If `result.embeds_canonical_src_path && !preserve_manifest_env_paths`:
               - Drop `uds_claim_guard`; `let _ = dc.record_learned_env(&learned_env_key, &["CARGO_MANIFEST_DIR".to_string()]).await;`.
               - If `daemon_can_mount_real_manifest_any_crate && !manifest_retry_done`: set `manifest_retry_done = true`, `preserve_manifest_env_paths = true`, `ws_rel = None`, recompute `normalized_env` (`preserve_manifest_env_paths: true, canonical_manifest_dir: None`), rebuild `req.normalized_args = build_rustdoc_normalized_args(&base_normalized_args, remote.input_rs_arg_idx, &collected.rel_rs_canonical, None, &extra_dep_args)`, update `mapping` (`canonical_manifest_dir: None, canonical_ws_root: None`), update `req.normalized_env`, and `continue 'reactive;`.
               - Else break to local fallback `"src_dir_path_baked_in_output"`.
             - Materialize: `let exes = match validate_and_materialize_doctests(&result, &output_blobs, &staged_output_files, &bin_dir) { Ok(v) => v, Err(err) => { tracing::warn!(error = %err, "failed to validate/materialize doctest outputs; falling back locally"); drop(uds_claim_guard); break to local fallback "doctest_materialize_failed"; } };`
             - Explicitly `drop(uds_claim_guard);` BEFORE running any local doctest binary!
             - Post-run `ForceMerged` check: if `classified.has_unmerged_unsupported_test_args && exes.iter().any(|e| !e.is_merged)` -> return `run_local_rustdoc_with_hydration(config, args, cwd, "unmerged_special_test_args").await`.
             - Run `execute_materialized_doctests(&exes, classified.test_run_directory.as_deref().unwrap_or(cwd), &rewritten_stdout, &rewritten_stderr).await` and return its exit code!
           - `Err(err)`: log debug and break to local fallback `"daemon_execute_error"`.

**Tests (unit tests in `src/client/rustdoc_wrap.rs`):**
- `args_has_test_flag_ignores_flag_values_and_post_double_dash`: `--test` detected; `--crate-name --test`, `--test-args --test`, `-- --test` return `false`; `@rsp` containing `--test` returns `true`.
- `classify_rustdoc_test_args_accepts_cargo_invocation_and_strips_target_and_run_dir`: realistic Cargo `rustdoc --test` args (including `--library-path` and `-L`) produce `Remote` with stripped `--target` / `--test-run-directory`, rewritten `-L` & `--extern`, `derived_target_root`, and `RustdocMergeDefault` on Edition 2024.
- `classify_rustdoc_test_args_rejects_forbidden_flags_and_darwin`: rejects `-l`, `-Z`, `--remap-path-scope`, `--persist-doctests`, `--no-run`, `--merge-doctests`, `--test-runtool`, `--test-builder`, `--html-in-header`, `-C linker-plugin-lto`, `-C target-cpu=NATIVE`, `-C extra-filename=../x`, `--remap-path-prefix` on Rust 1.95 (accepts on 1.99.1 and sets `has_user_src_remap`), and `--target aarch64-apple-darwin` (`darwin_rustdoc_deferred_m14c`).
- `classify_rustdoc_test_args_merge_mode_and_special_test_args`: Edition 2021 + `--test-args "--format  json"` (double space!) returns `LocalOnly("unmerged_special_test_args")` when `merge_bootstrap == false`, returns `Remote(RustdocMergeForceMerged)` on Rust 1.99.1 when `merge_bootstrap == true`, and returns `Remote(RustdocMergeDefault)` on Edition 2024.
- `validate_and_materialize_doctests_enforces_bijection_digest_and_perms`: accepts 0-exe and 2-exe valid manifests (including duplicate-digest standalone exes from `staged_output_files` and `output_blobs` with `0o700` perms), rejects symlinked staged file, extra unlisted output file, missing executable output, mismatched digest/size, invalid `rel_path`, and oversized/corrupted manifest.
- `execute_materialized_doctests_composes_merged_standalone_and_failure_output`: uses `execute_materialized_doctests_with_writers` with tiny shell scripts in a `TempDir` verifying (a) merged exe receives `RUSTDOC_DOCTEST_BIN_PATH` and `run_cwd` with `SHARDC_AUTH_TOKEN` stripped, (b) standalone pass replays `worker_stdout` and returns `0`, (c) standalone failure suppresses optimistic `worker_stdout`, prints failing output + `test result: FAILED.`, and returns non-zero exit code.

**Done when:**
- On `big-server-vm`:
  - `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.
  - `cargo test --lib client::rustdoc_wrap::tests client::classify::tests client::hydrate::tests` passes.

**Commit:** `feat(client): implement shardc-rustdoc remote offload and local doctest runner`

---

## Phase `14b3.5` — Real Linux E2E Suite & `m6b1_bwob_e2e` Step C Update

**Goal:** Verify full `shardc cargo test --doc` remote compilation, Action Caching, local execution, and zero `.rlib` BwoB hydration end-to-end on Linux, and pin `SHARDC_REMOTE_RUSTDOC_TESTS=0` on `tests/m6b1_bwob_e2e.rs` Step C (which specifically tests local BwoB `.rlib` hydration fallback).

**Edit:**
- `tests/m14b3_remote_rustdoc_e2e.rs` (new)
- `tests/m6b1_bwob_e2e.rs`

**Steps:**
1. In `tests/m6b1_bwob_e2e.rs`:
   - Add `"SHARDC_REMOTE_RUSTDOC_TESTS"` and `"SHARDC_REMOTE_RUSTDOC_MERGE_BOOTSTRAP"` to `SANITIZED_ENV_VARS` (lines 42–80).
   - On Step C (lines 1324–1328), add `.env("SHARDC_REMOTE_RUSTDOC_TESTS", "0")` to the `doctest_out` command and update the comment explaining that Step C exercises local-rustdoc BwoB `.rlib` hydration fallback.
2. Create `tests/m14b3_remote_rustdoc_e2e.rs` (`#![cfg(all(unix, target_os = "linux", target_env = "gnu"))]`), mirroring the self-contained TLS + multi-tenant Coordinator + real `bwrap` (fallback `none` if unprivileged userns unavailable) Worker harness in `tests/m14a_remote_clippy_e2e.rs` and the toolchain-pinning helper in `tests/m6b1_bwob_e2e.rs:131–163`:
   - `SANITIZED_ENV_VARS`: include `m14a_remote_clippy_e2e.rs`'s full list PLUS `"SHARDC_REMOTE_RUSTDOC_TESTS"`, `"SHARDC_REMOTE_RUSTDOC_MERGE_BOOTSTRAP"`, `"RUSTDOCFLAGS"`, `"CARGO_ENCODED_RUSTDOCFLAGS"`, `"CARGO_BUILD_RUSTDOCFLAGS"`, and `"RUSTC_BOOTSTRAP"`.
   - **Toolchain pinning & worker readiness:** Probe `rustup which --toolchain stable rustc` (mirroring `tests/m6b1_bwob_e2e.rs:131–163`); if available, pin `RUSTUP_TOOLCHAIN=stable` on every `shardc cargo` command and resolve the matching `DiscoveredToolchain` `tc` from that exact `rustc`'s `commit_hash` (otherwise resolve from the default `rustc` in `PATH`). In `wait_for_workers`, wait until the worker advertises `w.supports_tree_bundles && w.toolchains.iter().any(|wt| wt.commit_hash == tc.info.commit_hash && wt.rustdoc_supported && wt.supports_sysroot_lld_linking)` (so `select_remote_link_mode` deterministically selects `ClientVirtualSysroot` and enables Action Cache!).
   - **Test 1 (`m14b3_e2e_edition2024_bwob_zero_hydration_and_cache_reexec`):**
     - Workspace with member dependency crate `dep_math` + main Edition 2024 member crate `app_lib` (exercising workspace layout!) containing:
       - Normal doctest calling `dep_math`, asserting `std::env::current_dir().unwrap().ends_with("app_lib")` (verifying `--test-run-directory`!), and appending a line to a local host file read from runtime env var `DOCTEST_STATE_FILE` (proving live local execution!).
       - Bare ```` ```should_panic ```` doctest (`panic!("exact needle")`, matching `tests/m14b2_rustdoc_backend_e2e.rs:878–881` since `rustdoc` markdown fences accept bare `should_panic`, not `should_panic(expected = ...)`).
       - `compile_fail` doctest.
       - `no_run` doctest that panics and writes a sentinel file if ever executed (asserted NEVER created!).
       - `ignore` doctest with `compile_error!`.
       - `///` doc-comment `env!("DOC_COMPILE_TAG")` doctest (verifying doc-comment `env!()` discovery!).
     - Enable BwoB (`bwob = true`, `cache_linked_binaries = true`, `remote_rustdoc_tests = true`).
     - Run `shardc cargo build --lib` first and walk `<ws>/target/bwob/debug` with `WalkDir` (matching `m6b1_bwob_e2e.rs::find_crate_artifacts` for both Cargo < 1.100 and ≥ 1.100 layouts) to assert `dep_math` and `app_lib` `.rlib`s are valid `MRSTUB01` stubs.
     - Run `shardc cargo test --doc` (cold remote miss) with `DOCTEST_STATE_FILE` and `DOC_COMPILE_TAG=v1`:
       - Assert exit `0`, `compile fail ... ok` and `should panic ... ok` in stdout, `DOCTEST_STATE_FILE` has 1 line, `no_run` sentinel does NOT exist, Coordinator `total_jobs_executed` increased, AND **every `.rlib` under `<ws>/target/bwob/debug` is STILL an unhydrated `MRSTUB01` stub** (zero `.rlib` hydration!).
     - Run `shardc cargo test --doc` a **second time** (same `DOC_COMPILE_TAG=v1`, same `DOCTEST_STATE_FILE`):
       - Assert exit `0`, Coordinator `cache_hits` incremented by ≥ 1 and `total_jobs_executed` did NOT increase (Action Cache hit!), AND `DOCTEST_STATE_FILE` now has **2 lines** (proving cached doctest binary was re-executed freshly locally!), AND `.rlib`s are STILL `MRSTUB01` stubs!
     - Run `shardc cargo test --doc -- exact_filter_target` verifying `--test-args` filtering executes only the matching doctest remotely + locally.
   - **Test 2 (`m14b3_e2e_edition2021_standalone_merge_bootstrap_and_fallbacks`):**
     - Edition 2021 crate (nested inside a parent dir containing `README.md` at `<parent>/README.md`, i.e., `../../README.md` relative to `<crate>/src/lib.rs`) with:
       - Normal runnable doctest + `compile_fail` + `no_run` (sentinel asserted never created).
       - Run under default `remote_rustdoc_merge_bootstrap = false` with BwoB **disabled** (`bwob = false`, proving non-BwoB `shardc-rustdoc` wrapper activation!): assert remote execution succeeded (`total_jobs_executed` increased), exit `0`, `no_run` sentinel not created.
       - Add a failing standalone doctest (`assert_eq!(1, 2)`), run `shardc cargo test --doc`, assert non-zero exit code AND (when `!tc.info.rustc_release.contains("-nightly")`) `test result: FAILED.` shown (NOT masked by worker's optimistic `ok`!).
       - Replace failing test with bare ```` ```should_panic ```` (`panic!("boom21")`), run `shardc cargo build --lib` first so the `.rlib` is up-to-date, then snapshot `jobs_before = coord.total_jobs_executed()`:
         - When `!tc.info.rustc_release.contains("-nightly")`:
           - With `remote_rustdoc_merge_bootstrap = false`: run `shardc cargo test --doc` and assert exit `0` AND `coord.total_jobs_executed() == jobs_before` (proving automatic unmerged-`should_panic` `LinkFallback` -> local fallback!).
           - With `SHARDC_REMOTE_RUSTDOC_MERGE_BOOTSTRAP=1` (when `rustdoc_supports_merge_doctests(&tc.info.rustc_release)`, without editing `src/lib.rs`): run `shardc cargo test --doc` and assert exit `0` AND `coord.total_jobs_executed() == jobs_before + 1` (proving remote `--merge-doctests=yes` succeeded!).
       - **Replace** the `should_panic` doctest with a normal doctest + a doctest calling `assert!(!include_str!("../../README.md").is_empty());` (so `rustc` builds the `.rlib` remotely cleanly while `rustdoc --test`'s child `rustc` emits `couldn't read ../../README.md` to `stdout` without hitting `unmerged_should_panic_doctest`!), run `shardc cargo build --lib` first, snapshot `jobs_before = coord.total_jobs_executed()`, then run `shardc cargo test --doc` and assert exit `0` AND `coord.total_jobs_executed() == jobs_before + 1` (proving worker returned `Completed { exit_code != 0 }` and client recovered locally via `should_fallback_on_compile_error_streams`!).

**Tests:**
- `m14b3_remote_rustdoc_e2e::m14b3_e2e_edition2024_bwob_zero_hydration_and_cache_reexec`
- `m14b3_remote_rustdoc_e2e::m14b3_e2e_edition2021_standalone_merge_bootstrap_and_fallbacks`
- Existing `m6b1_bwob_e2e` (verifying Step C passes with `SHARDC_REMOTE_RUSTDOC_TESTS=0`)
- Full unit test suite + `m14a_remote_clippy_e2e` + `m14b2_rustdoc_backend_e2e`

**Done when:**
- On `big-server-vm`:
  - `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.
  - `cargo test --lib` passes (all unit tests green).
  - `cargo test --test m14b3_remote_rustdoc_e2e` passes (2/2).
  - `cargo test --test m6b1_bwob_e2e` passes.
  - `cargo test --test m14b2_rustdoc_backend_e2e` passes.
  - `cargo test --test m14a_remote_clippy_e2e` passes.

**Commit:** `test(m14b3): add real Linux remote rustdoc --test E2E suite and pin m6b1 local hydration test`
