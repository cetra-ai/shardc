# Plan: Milestone 3b — Generalized Ephemeral `LocalInvocationOverlay` Hydration

This plan implements Milestone 3b of `docs/DESIGN_THIN_TARGET_AND_COMPAT.md`: generalizing `LocalInvocationOverlay` (`src/client/hydrate.rs`) from shadow-taint-only rebuilds to ALL local `rustc`, `clippy-driver`, `rustdoc`, `build.rs`, and `ShardableLocalLink` invocations that consume thin-target stubs. Instead of hydrating `.rlib`/`.rmeta`/`.so` stubs in place inside `./target/shardc/*/deps/`, each local invocation creates an ephemeral overlay directory under the daemon's active `overlays_dir` (`<resolved_data_dir>/client/overlays-<16hex>`, same filesystem as `cas-<16hex>`, or `<resolved_data_dir>/client/overlays-direct` under `--no-daemon` / `local_cas_max_bytes = 0`), hardlinks pinned CAS blobs (`0` extra disk blocks, falling back to CoW reflink/copy on `EXDEV`/`EMLINK`/`EPERM` or macOS executables), symlinks real non-stub entries, rewrites `--extern`/`-L`/`--library-path` + `@rsp` args, rewrites emitted `.d` dep-info files back to original `./target` paths across every local exit site, holds `UdsClaimGuard` for the child's lifetime, and decouples `BuildRecipe` suppression and `ShardableLocalLink` from `overlay.is_some()` via `overlay.has_shadow_tainted_rebuilds`.

## Prerequisites

- Base branch: `main` at `b8fe5ca` or later (Milestone 3a merged — compiled `DaemonClient::ensure_cas_blobs`, `CasBlobRequest`, `PinnedCasBlob`, `EnsureCasBlobsOutcome`, `UdsClaimGuard`, `DaemonInfo.overlays_dir`, and `reflink_or_copy_to_dest_atomic`).
- Toolchain: stable `rustc` / `cargo` on Linux x86_64.
- Work in a git worktree under `.claude/worktrees/<name>` on a dedicated branch; never edit the primary checkout directly.

## Read first

- `docs/DESIGN_THIN_TARGET_AND_COMPAT.md` §2.2E, §3 (M3b row), §5 (Milestone 3b).
- `src/config.rs` lines 92–195, 710–735, 1650–1705 (`ClientConfig`, `SHARDC_THIN_TARGET_*`, `client_overlays_dir_for_key`).
- `src/client/daemon.rs` lines 500–525 (`CasBlobRequest`, `PinnedCasBlob`, `EnsureCasBlobsOutcome`), 5190–5245 (`run_daemon_with_shutdown` startup sweeps & `overlays_dir`), 14445–14495 (`DaemonClient::ensure_cas_blobs`).
- `src/client/hydrate.rs` lines 445–490 (`LocalInvocationOverlay`, `LocalInvocationHydration`), 850–900 (`invocation_parse_start_idx`), 2505–2840 (`compact_args_if_oversized`, `rewrite_invocation_args_for_overlay`, `rebuild_shadow_tainted_closure_isolated`), 3018–3077 (`hydrate_for_local_invocation_isolated`), 3362–3450 (`run_local_rustdoc_with_hydration`), 6345–6429 (`hydrate_for_local_invocation_isolated_untainted_fast_path_returns_no_overlay`).
- `src/client/rewrite.rs` lines 285–320 (`rewrite_dep_info_paths`).
- `src/client/wrap.rs` lines 5200–5245 (`pre_hash_direct_externs_with_overlay`), 6155–6315, 6410–6445, 6570–6745, 6835–6878 (`run_local_with_dag`), 7005–7080, 7525–7560, 8105–8165 (`try_client_assembler_sharding`).
- `tests/m6b1_thin_target_e2e.rs` lines 980–1060, 1295–1420; `tests/m6b2_thin_target_durability_e2e.rs` lines 1170–1195, 1525–1550; `tests/m6c_remote_linking_e2e.rs` lines 1775–2150; `tests/m6d1_sysroot_lld_e2e.rs` lines 1675–1755; `tests/m6d2_external_libs_e2e.rs` lines 2045–2065.

## What it is, and what it is not

- **What works when done:**
  - Local `rustc`, `clippy-driver`, `rustdoc` (`cargo doc`, `cargo test --doc`), `build.rs`, and `ShardableLocalLink` runs consume stubbed dependencies via an ephemeral `LocalInvocationOverlay` hardlinked from M3a's daemon-pinned `CasStore`, keeping `./target/shardc/*/deps/*.rlib` and `*.rmeta` as 108-byte `MRSTUB01` stubs permanently across all worktrees.
  - Emitted `.d` dep-info files have overlay directory paths rewritten back to the original `./target/...` paths at every local exit site (including `build.rs`, `clippy-driver`, non-JSON `rustc`, staged fallbacks, `ShardableLocalLink`, and `rustdoc`), so subsequent `cargo build` / `cargo check` runs are 100% freshness no-ops.
  - `BuildRecipe` recording (`wrap.rs:6229`) and `ShardableLocalLink` (`wrap.rs:7030`) work cleanly with untainted overlays (`overlay.has_shadow_tainted_rebuilds == false`) while still suppressing/falling back on true shadow-tainted rebuilds (`has_shadow_tainted_rebuilds == true`).
  - Non-daemon / `local_cas_max_bytes = 0` / daemon-error fallback still keeps `./target` stubs untouched by populating the overlay under `<resolved_data_dir>/client/overlays-direct`.
  - Stale overlay dirs from `SIGKILL`ed wrappers are swept on daemon startup (non-following `file_type().is_dir()`).
  - Explicit `shardc hydrate` and `client.local_overlay_hydration = false` / `SHARDC_LOCAL_OVERLAY_HYDRATION=0` continue to hydrate `./target` in place.
- **What is out of scope:**
  - Lazy on-demand thin-binary stubs (`SHARDC_EXEC_STUB_V1` / `shardc-exec-stub`) (Milestone 4).

## Decisions this plan relies on

| ID | Summary |
|---|---|
| D1 | Add `client.local_overlay_hydration: bool` (default `true`, env `SHARDC_LOCAL_OVERLAY_HYDRATION`). When `false`, untainted local invocations fall back to legacy in-place `hydrate_targets_with_daemon_or_direct`. |
| D2 | Always create `LocalInvocationOverlay` scratch dirs under the daemon's active `overlays_dir` (obtained from `EnsureCasBlobsOutcome.overlays_dir` or non-empty `DaemonInfo.overlays_dir` — same filesystem as `cas-<16hex>`, never `/tmp`!), or `<resolved_data_dir>/client/overlays-direct` when daemon/CAS is unavailable. Prefix tempdirs `.shardc-overlay-<pid>-` so daemon startup sweeps can remove dead-PID (`kill(pid, 0) == ESRCH`) or >6h-stale overlay dirs safely without following symlinks. |
| D3 | Populate non-tainted stubs in the overlay via `fs::hard_link(&cas_path, &dest)` (0 extra disk blocks; fallback to `reflink_or_copy_to_dest_atomic` on `EXDEV`/`EMLINK`/`EPERM`/`EACCES`/`EOPNOTSUPP`, or on macOS whenever `is_executable` is `true` so `maybe_codesign_staged_macho` signs a private copy). Real non-stub entries in each mapped dep dir are symlinked back to the original directory (skipping `.shardc-*` / `.tmp*` temp files). Hold `EnsureCasBlobsOutcome.uds_claim_guard` inside `LocalInvocationOverlay` for the lifetime of the child process. |
| D4 | Decouple `BuildRecipe` suppression (`wrap.rs:6229`) and `ShardableLocalLink` abort (`wrap.rs:7030`) from `overlay.is_some()` via `overlay.has_shadow_tainted_rebuilds: bool`. |
| D5 | Rewrite emitted `.d` dep-info files on `exit_code == 0` in ALL local execution exit sites (`run_local_with_dag` staged fallback AND all 4 non-staged exit sites at `wrap.rs:6601, 6673, 6720, 6845`, `try_client_assembler_sharding` at `wrap.rs:8118`, and `run_local_rustdoc_with_hydration` at `hydrate.rs:3445`) replacing `(overlay_dir -> preferred_orig_dir)` longest-prefix-first via `crate::client::rewrite::rewrite_dep_info_paths` (without any raw pre-check that breaks on spaces). |
| D6 | In `--no-daemon` / `cas_enabled == false` / `ensure_cas_blobs` error fallback mode (when `local_overlay_hydration == true`), create the overlay under `overlays-direct`, copy the 108-byte `MRSTUB01` stubs into `overlay_dir/<name>` (deduped by `ov_file`), and pass those overlay-mapped `HydrateTarget`s to existing `hydrate_targets_with_daemon_or_direct` (with `daemon = None` on RPC error), remapping any `MissingStubs` back to original `./target` paths. |

## Versions

No new crate dependencies are added.

## Phase dependency graph

```
Phase 1 (Config + daemon stale-overlay sweep + generalized LocalInvocationOverlay & .d rewriter)
   │
   ▼
Phase 2 (Wire wrap.rs BuildRecipe / ShardableLocalLink / all .d rewrites + rustdoc .d rewrite + E2E tests)
```

---

## Phase 1: Config, daemon stale-overlay sweep & generalized `LocalInvocationOverlay`

**Goal:** Generalize `LocalInvocationOverlay` in `src/client/hydrate.rs` to serve untainted stubs via hardlinks from M3a's daemon-pinned client CAS (or `overlays-direct` fallback) under `overlays_dir`, add `has_shadow_tainted_rebuilds`, `_uds_claim_guard`, and O(1) `.d` dep-info path rewriting, and sweep dead-PID stale overlay dirs at daemon startup.

**Edit:**
- `src/config.rs`
- `src/client/daemon.rs`
- `src/client/hydrate.rs`

**Contracts:**

In `src/config.rs`:
- Add `pub local_overlay_hydration: bool` to `ClientConfig` (default `true`; env `SHARDC_LOCAL_OVERLAY_HYDRATION` parsed via `parse_env_bool`).
- Add helper on `impl Config`:
  ```rust
  pub fn client_overlays_direct_dir(&self) -> PathBuf {
      self.resolved_data_dir()
          .join("client")
          .join("overlays-direct")
  }
  ```

In `src/client/hydrate.rs`:
```rust
#[derive(Debug)]
pub struct LocalInvocationOverlay {
    /// Complete rewritten argv (expanded `@rsp`, or compacted into `@outer_args.rsp` inside
    /// `_scratch_dir` when exceeding 64 KiB) pointing `--extern` and `-L` / `--library-path` at overlay dirs.
    pub rewritten_args: Vec<String>,
    /// Map from normalized (and canonical, when distinct) original dep directory
    /// (e.g. `target/shardc/debug/deps`) to its isolated overlay directory inside `_scratch_dir`.
    pub overlay_dir_map: HashMap<PathBuf, PathBuf>,
    /// `true` iff any dependency in this overlay was locally rebuilt due to M13a shadow-taint.
    /// `false` for pure CAS-hardlinked / untainted overlays (safe for `BuildRecipe` and `ShardableLocalLink`).
    pub has_shadow_tainted_rebuilds: bool,
    /// Reverse `(overlay_dir_bytes, preferred_orig_dir_bytes)` pairs (including canonicalized
    /// `overlay_dir` spellings when distinct), sorted longest-prefix-first for `.d` rewriting.
    dep_info_rewrite_pairs: Vec<(Vec<u8>, Vec<u8>)>,
    /// Holds daemon CAS `PinGuard` leases alive for the lifetime of the local child process.
    _uds_claim_guard: Option<crate::client::daemon::UdsClaimGuard>,
    /// Keeps the overlay `TempDir` alive for the lifetime of the local child process.
    _scratch_dir: tempfile::TempDir,
}

impl LocalInvocationOverlay {
    pub fn resolve_overlay_dir(&self, dir: &Path) -> Option<&PathBuf>;
    pub(crate) fn compact_args_for_overlay(
        &self,
        kind: LocalInvocationKind,
        args: Vec<String>,
        rsp_filename: &str,
    ) -> anyhow::Result<Vec<String>>;
    pub(crate) fn dep_info_rewrite_pairs(&self) -> &[(Vec<u8>, Vec<u8>)];
    /// Rewrites any `.d` dep-info files emitted by a local invocation (`kind`, `args`, `cwd`),
    /// replacing ephemeral overlay dir paths with original `./target/...` paths atomically
    /// while preserving permissions and mtime.
    pub(crate) fn rewrite_emitted_dep_info_files(
        &self,
        kind: LocalInvocationKind,
        args: &[String],
        cwd: &Path,
    ) -> anyhow::Result<()>;
}
```

**Delicate logic:**
1. **Stale overlay sweep (`src/client/daemon.rs`, `run_daemon_with_shutdown`):**
   - Add `fn sweep_stale_overlay_dirs(overlays_dir: &Path) -> usize`: iterates immediate child entries of `overlays_dir`, skipping anything where `!entry.file_type().is_ok_and(|ft| ft.is_dir())` (non-following so symlinks are never traversed!), matching names starting with `".shardc-overlay-"` or `".shardc-shadow-overlay-"`:
     - Parse `<pid>` after `".shardc-overlay-"` (up to next `'-'`). If valid positive `pid` (`libc::pid_t`) and `unsafe { libc::kill(pid, 0) } == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)`, remove recursively (`fs::remove_dir_all`).
     - Otherwise, if directory mtime is older than `Duration::from_secs(6 * 3600)` (6 hours), remove recursively.
   - Bind `let overlays_direct_dir_bg = config.client_overlays_direct_dir();` before `spawn_blocking(move || ...)` in `run_daemon_with_shutdown` and sweep BOTH `overlays_dir` and `overlays_direct_dir_bg` right after `create_dir_all(&overlays_dir)`.
2. **Overlay construction in `rebuild_shadow_tainted_closure_isolated` & `hydrate_for_local_invocation_isolated` (`src/client/hydrate.rs:2750–3076`):**
   - **Step 1 (`rebuild_shadow_tainted_closure_isolated`):**
     - Resolve `overlays_base_dir`: if `let Some(dc) = daemon`, try `dc.get_info(Duration::from_secs(2)).await.ok().map(|i| i.overlays_dir).filter(|p| !p.as_os_str().is_empty())`; else fall back to `config.client_overlays_direct_dir()`. Call `fs::create_dir_all(&overlays_base_dir)?` and create `_scratch_dir` via `tempfile::Builder::new().prefix(&format!(".shardc-overlay-{}-", std::process::id())).tempdir_in(&overlays_base_dir)?`.
     - Build `dep_info_rewrite_pairs` from its `dir_spellings` (preferring the first `original_spellings` entry, falling back to `canon_dir`, plus `fs::canonicalize(&overlay_dir)` when distinct from `overlay_dir`, deduped and sorted longest-prefix-first).
     - Set `has_shadow_tainted_rebuilds: true` and `_uds_claim_guard: None`.
   - **Step 2:** Run `plan_local_hydration(&parsed, dag_store, daemon).await`, filtering out shadow-tainted paths if `overlay_opt.is_some()`.
   - **Step 3:** If `plan.targets.is_empty()`: return `Hydrated { hydrated_count: pre_count, hydrated_bytes: pre_bytes, overlay: overlay_opt }` immediately (zero overlay overhead when no stubs need hydrating; shadow-tainted overlays already have their `dep_info_rewrite_pairs`!).
   - **Step 4:** If `!config.client.local_overlay_hydration`: keep existing in-place `hydrate_targets_with_daemon_or_direct(config, &plan.targets, daemon)` path (preserving opt-out!).
   - **Step 5 (Generalized overlay path when `config.client.local_overlay_hydration == true` and `!plan.targets.is_empty()`):**
     - **Path A (Daemon with client CAS enabled):**
       - If `let Some(dc) = daemon`: build `Vec<CasBlobRequest>` from `plan.targets` (`digest`, `size_bytes`, `is_executable`) and call `dc.ensure_cas_blobs(&config.client.coordinator_url, requests).await`.
       - On `Err(err)` (e.g., daemon restarted/crashed or pre-M3a daemon without `EnsureCasBlobs`): log `tracing::debug!(error = %err, "ensure_cas_blobs failed; falling back to overlays-direct")` and fall through to Path B with `fallback_daemon = None`!
       - On `Ok(outcome)` where `!outcome.missing_digests.is_empty()`: map each missing digest back to the corresponding original `./target` stub paths in `plan.targets` and return `Ok(LocalInvocationHydration::MissingStubs { missing })`!
       - On `Ok(outcome)` where `outcome.cas_enabled`:
         - Use `outcome.overlays_dir` (ensuring `fs::create_dir_all(&outcome.overlays_dir)?`) as the overlay parent directory.
         - If `let Some(existing) = overlay_opt`: reuse `existing._scratch_dir`, `existing.overlay_dir_map`, `existing.dep_info_rewrite_pairs`, keep `has_shadow_tainted_rebuilds = true`, and attach `_uds_claim_guard = outcome.uds_claim_guard`.
         - Else create a fresh `TempDir` in `&outcome.overlays_dir` with prefix `format!(".shardc-overlay-{}-", std::process::id())`, `has_shadow_tainted_rebuilds = false`, empty `overlay_dir_map` & `dep_info_rewrite_pairs`, and `_uds_claim_guard = outcome.uds_claim_guard`.
         - Build `stub_target_paths: HashSet<PathBuf>` inserting BOTH `lexical_normalize(&t.path)` and `fs::canonicalize(&t.path).ok()` for every `t` in `&plan.targets`.
         - Collect every unique parent directory of `plan.targets`. For each `orig_dir` not yet in `overlay_dir_map`:
           - Create `ov_dir = scratch.path().join(format!("overlay_cas_{idx}"))`.
           - Let `norm_orig = lexical_normalize(&orig_dir)` and `canon_orig = fs::canonicalize(&orig_dir).unwrap_or_else(|_| norm_orig.clone())`.
           - Insert `norm_orig -> ov_dir` (and `canon_orig -> ov_dir` when distinct) into `overlay_dir_map`, and push `(ov_dir_bytes, norm_orig_bytes)` (plus `(canon_ov_dir_bytes, norm_orig_bytes)` when distinct) into `dep_info_rewrite_pairs`.
           - Mirror `rebuild_shadow_tainted_closure_isolated` (`L2778–2807`): iterate `fs::read_dir(&canon_orig)`, skip temp files starting with `".shardc-"` or `".tmp"`, skip entries whose normalized or canonical path is in `stub_target_paths`, and `std::os::unix::fs::symlink(entry.path(), ov_dir.join(file_name))` (ignoring `ErrorKind::NotFound`).
         - For every `target` in `&plan.targets`:
           - Resolve `ov_dir` via `resolve_overlay_dir_in_map(&overlay_dir_map, target.path.parent()...)`.
           - Dest `ov_file = ov_dir.join(file_name)`. Unconditionally `let _ = fs::remove_file(&ov_file);` (removes any symlink from a reused shadow-taint overlay or duplicate alias on macOS `/var` vs `/private/var` so `hard_link` never hits `EEXIST`).
           - Look up `(target.stub.digest, target.stub.is_executable)` in `outcome.pinned` -> `cas_path`.
           - Place into `ov_file`:
             - On macOS when `target.stub.is_executable` is `true`: call `crate::client::materialize::reflink_or_copy_to_dest_atomic(&cas_path, &ov_file, true, None)?` (private signed copy; never hardlink+codesign a CAS blob!).
             - Otherwise: call `fs::hard_link(&cas_path, &ov_file)`. On `Err(e)` where `matches!(e.raw_os_error(), Some(libc::EXDEV | libc::EMLINK | libc::EPERM | libc::EACCES | libc::EOPNOTSUPP))`, fall back to `crate::client::materialize::reflink_or_copy_to_dest_atomic(&cas_path, &ov_file, target.stub.is_executable, None)?`.
         - Deduplicate and sort `dep_info_rewrite_pairs` longest-prefix-first (`b.0.len().cmp(&a.0.len())`).
         - Call `rewrite_invocation_args_for_overlay(kind, args, cwd, &overlay_dir_map, scratch.path(), "outer_args.rsp")?` (all 6 args!) and return `Hydrated { hydrated_count: pre_count + plan.targets.len(), hydrated_bytes: pre_bytes + total_stub_bytes, overlay: Some(overlay) }`!
     - **Path B (Fallback when `daemon.is_none()` OR `!outcome.cas_enabled` OR `ensure_cas_blobs` errored):**
       - Use `overlays_direct = config.client_overlays_direct_dir()` (`fs::create_dir_all(&overlays_direct)?`) as parent for `_scratch_dir` (or reuse `overlay_opt`).
       - Set up `overlay_dir_map`, `dep_info_rewrite_pairs`, and symlink all non-stub entries in each `orig_dir` identically to Path A.
       - For each `target` in `&plan.targets`, deduplicating by `ov_file`: unconditionally `let _ = fs::remove_file(&ov_file);`, copy the 108-byte `MRSTUB01` stub from `&target.path` to `&ov_file` via `fs::copy`, and build `overlay_targets: Vec<HydrateTarget>` pointing at `ov_file` (recording `ov_file -> target.path`).
       - Call existing `hydrate_targets_with_daemon_or_direct(config, &overlay_targets, fallback_daemon).await?`:
         - On `MissingStubs { missing }`: remap each missing `ov_file` path back to its original `./target` path in `target.path` so `cleanup_stale_stubs` cleans the real stale stub in `./target`!
         - On `Hydrated { hydrated_count, hydrated_bytes }`: deduplicate & sort `dep_info_rewrite_pairs` longest-prefix-first, call `rewrite_invocation_args_for_overlay(kind, args, cwd, &overlay_dir_map, scratch.path(), "outer_args.rsp")?`, and return `Hydrated { hydrated_count: pre_count + hydrated_count, hydrated_bytes: pre_bytes + hydrated_bytes, overlay: Some(overlay) }`!
3. **O(1) `.d` dep-info discovery and space-safe atomic rewrite (`LocalInvocationOverlay::rewrite_emitted_dep_info_files`):**
   - If `self.dep_info_rewrite_pairs.is_empty()`, return `Ok(())`.
   - Expand `@rsp` on `args` via `crate::client::classify::expand_response_files(args, cwd)`.
   - Scan expanded args starting at `invocation_parse_start_idx(kind, &expanded)` and stopping at `"--"`:
     - Parse both one-arg (`--flag=val`) and two-arg (`--flag val`) forms of:
       - Repeated `--emit`: record any `dep-info=<path>` explicit path (`explicit_d_paths.push(cwd.join(path))`) and flag `bare_dep_info = true` when any comma-separated item equals `"dep-info"`.
       - `-o <path>`: `output_path = Some(cwd.join(path))`.
       - `--out-dir <dir>` / `--out-dir=<dir>`: `out_dir = Some(cwd.join(dir))`.
       - `--crate-name <name>` / `--crate-name=<name>`: `crate_name = Some(name)`.
       - `-C extra-filename=<sfx>` / `-Cextra-filename=<sfx>` / `--codegen extra-filename=<sfx>` / `--codegen=extra-filename=<sfx>` (also accepting `extra_filename`): `extra_filename = sfx`.
   - Build deduplicated candidate `.d` paths:
     1. Every path in `explicit_d_paths`.
     2. If `bare_dep_info`:
        - If `let Some(out_p) = output_path`: push `out_p.with_extension("d")`.
        - Else if `let Some(od) = out_dir`:
          - If `let Some(cname) = crate_name`: push BOTH `od.join(format!("{cname}{extra_filename}.d"))` and `od.join(format!("lib{cname}{extra_filename}.d"))` in **O(1)** (no `read_dir` scan on `deps/`!).
          - Else (no `--crate-name`): non-recursive `read_dir(&od)` collecting regular `*.d` files.
   - Build `rules: Vec<(&[u8], &[u8])>` from `&self.dep_info_rewrite_pairs`.
   - For each existing regular `.d` file in candidates:
     - Read `raw = fs::read(&d_path)?`; compute `rewritten = crate::client::rewrite::rewrite_dep_info_paths(&raw, &rules);` directly (NO raw-substring pre-check, so paths containing spaces escaped as `\ ` in Makefile syntax are always rewritten!).
     - If `rewritten != raw`: capture `meta = fs::metadata(&d_path)?`, write `rewritten` atomically via `NamedTempFile::new_in(parent)` + `set_permissions(meta.permissions())` + `set_times(FileTimes::new().set_modified(meta.modified()?))` + `persist(&d_path)`.

**Steps:**
1. In `src/config.rs`: add `ClientConfig.local_overlay_hydration` (default `true`, env `SHARDC_LOCAL_OVERLAY_HYDRATION`), `Config::client_overlays_direct_dir`, and unit test `client_local_overlay_hydration_default_and_env_override`.
2. In `src/client/daemon.rs`: add `sweep_stale_overlay_dirs` and invoke it during daemon startup (`run_daemon_with_shutdown`), plus unit test `sweep_stale_overlay_dirs_removes_dead_pid_and_old_dirs_while_keeping_live_pid`.
3. In `src/client/hydrate.rs`:
   - Extend `LocalInvocationOverlay` with `has_shadow_tainted_rebuilds`, `dep_info_rewrite_pairs`, `_uds_claim_guard`, `dep_info_rewrite_pairs()`, and `rewrite_emitted_dep_info_files(kind, args, cwd)`.
   - Update `rebuild_shadow_tainted_closure_isolated` to populate `dep_info_rewrite_pairs`, set `has_shadow_tainted_rebuilds: true`, `_uds_claim_guard: None`, and create its scratch `TempDir` under `overlays_base_dir`.
   - Implement generalized overlay hydration (Path A CAS hardlinks + Path B `overlays-direct` fallback + combined shadow-tainted + non-tainted merge + `local_overlay_hydration == false` opt-out) in `hydrate_for_local_invocation_isolated`.
   - Update `hydrate_for_local_invocation_isolated_untainted_fast_path_returns_no_overlay` (`L6345`) to verify BOTH default `local_overlay_hydration = true` (returns `Some(overlay)` with `has_shadow_tainted_rebuilds == false`, `./target` stub untouched, overlay file has real bytes) AND opt-out `local_overlay_hydration = false` (returns `None` and hydrates in-place preserving `t_pure`).
   - Add unit test `overlay_rewrite_emitted_dep_info_files_strips_overlay_prefix_including_spaces_and_preserves_mtime` (testing both standard and space-containing overlay paths, `-C extra-filename=...`, `lib<crate><extra>.d`, and `mtime` preservation).

**Tests:**
- `config::tests::client_local_overlay_hydration_default_and_env_override`
- `client::daemon::tests::sweep_stale_overlay_dirs_removes_dead_pid_and_old_dirs_while_keeping_live_pid`
- `client::hydrate::tests::hydrate_for_local_invocation_isolated_untainted_fast_path_returns_no_overlay`
- `client::hydrate::tests::overlay_rewrite_emitted_dep_info_files_strips_overlay_prefix_including_spaces_and_preserves_mtime`

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib -- --test-threads=8 config::tests client::hydrate::tests client::daemon::tests::sweep_stale_overlay_dirs` passes.
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo check --all-targets` passes.

**Commit:** `feat(overlay): generalize LocalInvocationOverlay with CAS hardlinks and dep-info rewriting`

---

## Phase 2: Decouple `wrap.rs` (`BuildRecipe` & `ShardableLocalLink`), wire all `.d` rewrites & E2E tests

**Goal:** Wire generalized overlays cleanly through `run_local_with_dag` (all 4 non-staged exit sites + staged fallback), `try_client_assembler_sharding`, and `run_local_rustdoc_with_hydration`, update thin-target E2E assertions for stub preservation across all 5 affected suites, and add comprehensive M3b overlay E2E tests.

**Edit:**
- `src/client/wrap.rs`
- `src/client/hydrate.rs`
- `tests/m6b1_thin_target_e2e.rs`
- `tests/m6b2_thin_target_durability_e2e.rs`
- `tests/m6c_remote_linking_e2e.rs`
- `tests/m6d1_sysroot_lld_e2e.rs`
- `tests/m6d2_external_libs_e2e.rs`
- `tests/m3b_overlay_hydration_e2e.rs` *(new E2E test file)*

**Steps:**

1. In `src/client/wrap.rs`:
   - **Gate #1 (`L6229`, `run_local_with_dag`):** change `if overlay_guard.is_some()` to `if overlay_guard.as_ref().is_some_and(|o| o.has_shadow_tainted_rebuilds)` so `BuildRecipe` recording stays enabled for untainted overlays.
   - **Staged fallback `.d` rewrite (`L6278–6289`, `run_local_with_dag`):** when `let Some(ref ov) = overlay_guard`, extend `owned_pairs` with `ov.dep_info_rewrite_pairs().iter().cloned()` and sort `owned_pairs.sort_by(|a, b| b.0.len().cmp(&a.0.len()))` longest-prefix-first before constructing `rules`.
   - **ALL 4 non-staged `.d` rewrite exit sites in `run_local_with_dag` (`L6601`, `L6673`, `L6720`, and `L6845`):**
     - Define a small local helper/closure (e.g. `rewrite_overlay_dep_info`) that on `exit_code == 0`, if `let Some(ref ov) = overlay_guard`, calls `if let Err(err) = ov.rewrite_emitted_dep_info_files(kind, args, cwd) { tracing::warn!(error = %err, "failed to rewrite local .d overlay paths"); }`, and invoke it on `exit_code == 0` at **every single one of the 4 non-staged exit paths**:
       1. `L6601` (`stream_stdio && !capture_streamed_stderr`)
       2. `L6673` (`stream_stdio && capture_streamed_stderr`)
       3. `L6720` (`!stream_stdio`)
       4. `L6845` (`intercept_json == true`)
       BEFORE dropping `overlay_guard`!
   - **Gate #2 (`L7015–7075`, `L7529–7540`, `L8118–8146`, `try_client_assembler_sharding`):**
     - Bind `let mut overlay_guard: Option<LocalInvocationOverlay> = None;` before `hydrate_for_local_invocation_isolated`.
     - Abort only when `overlay.as_ref().is_some_and(|o| o.has_shadow_tainted_rebuilds)`. Otherwise store `overlay_guard = overlay;`.
     - When `overlay_guard.is_none()` and `hydrated_count > 0`, keep the existing `resolve_transitive_deps` re-check (`L7050`); when `overlay_guard.is_some()` (untainted overlay), `./target` stubs were not mutated so `resolved_deps` is already exact and `has_shadow_tainted_inputs == false`.
     - At `L7529–7540`: build `local_args` from `overlay_guard.as_ref().map(|o| o.rewritten_args.as_slice()).unwrap_or(args)` (if `overlay_guard` compacted into `@outer_args.rsp`, keep `-Z codegen-backend=...` + optional `-C lto=off` BEFORE `@outer_args.rsp`; otherwise call `ov.compact_args_for_overlay(LocalInvocationKind::Rustc, local_args, "local_shard0_args.rsp")?`).
     - At `L8118–8146`: on `exit_code == 0`, call `if let Some(ref ov) = overlay_guard { let _ = ov.rewrite_emitted_dep_info_files(LocalInvocationKind::Rustc, args, cwd); }` BEFORE `drop(overlay_guard)`.

2. In `src/client/hydrate.rs`:
   - In `run_local_rustdoc_with_hydration` (`L3444–3447`): on `status.success()`, call `if let Some(ref ov) = overlay_guard { let _ = ov.rewrite_emitted_dep_info_files(LocalInvocationKind::Rustdoc, args, cwd); }` BEFORE `drop(overlay_guard)`.

3. Update exact affected thin-target E2E assertions for M3b stub preservation:
   - `tests/m6b1_thin_target_e2e.rs`:
     - Change to `assert_is_stub(p)`: `L997` (`crate_a_rlibs`/`crate_b_rlibs`), `L1308` (`ext_a_rmetas`/`ext_b_rmetas`), `L1354` (`ext_a_rlibs`/`ext_b_rlibs`/`lib_c_rlibs`), and `L1407` (`clippy_ext_a_rmetas`/`clippy_ext_b_rmetas`).
     - Keep `assert_is_real_artifact(p)` unchanged at `L1056` (`--no-thin-target`), `L1167` (Client 2 `--no-thin-target`), `L1533` (explicit `shardc hydrate`), and `L1983` (`SHARDC_HYDRATE_CRATES=lib-a`).
     - In Step D (`L1379–1416`): pass `.env("SHARDC_REMOTE_CLIPPY", "0")` so local `clippy-driver` overlay hydration is exercised deterministically, and assert `clippy_downloads.is_empty()` at `L1410–1416` (since Step B already cached `ext_rmeta_digests` in the same daemon's M3a client CAS!).
   - `tests/m6b2_thin_target_durability_e2e.rs`:
     - `L1181` (`e2e_m6b2_session_lease_protects_stubs_under_cas_pressure_and_releases_on_shutdown`): change `assert_is_real_artifact(p)` to `assert_is_stub(p)` (proving `app_bin` built via overlay from the session-pinned coordinator CAS while `lib_a_rlibs` stayed a stub!).
     - `L1525–1536` (`e2e_m6b2_stub_byte_overflow_gate_and_prefer_remote_queue_extended_wait`): keep `assert_is_real_artifact(p)` on `lib_below_rlibs` (`L1540`, compiled locally!) and update `L1525–1536` to assert `lib_a` remained a stub (`assert_is_stub`) while `lib_below` compiled locally via overlay!
   - `tests/m6c_remote_linking_e2e.rs`:
     - Change to `assert_is_stub(p)`: `L1781` (`lib_user_rlibs`), `L1900` (`lib_a_rlibs`), `L1977` (`lib_user_rlibs`), and `L2142` (`lib_a_rlibs`). (Keep `L1955` `macro_sos` as `assert_is_real_artifact(p)`.)
   - `tests/m6d1_sysroot_lld_e2e.rs`:
     - Change to `assert_is_stub(p)`: `L1682` (`core_rlibs`, Case A) and `L1747` (`core_rlibs`, Case B).
   - `tests/m6d2_external_libs_e2e.rs`:
     - Change to `assert_is_stub(p)`: `L2056` (`dep_rlibs`). (Keep `L2201` `macro_sos` as `assert_is_real_artifact(p)`.)

4. Create `tests/m3b_overlay_hydration_e2e.rs` with 3 deterministic E2E tests:
   - `m3b_e2e_local_rustc_build_rs_doc_and_doctest_keep_target_stubs_and_clean_dep_info`:
     - Workspace with `lib_a` (remote stub), `build_dep` (remote stub, used by `app/build.rs`), and `app` (forced local via `exclude_crates = ["app"]` in `shardc.toml`, with a doc test in `app/src/lib.rs`).
     - Runs `shardc cargo build`, `shardc cargo doc --no-deps`, and `SHARDC_REMOTE_RUSTDOC_TESTS=0 shardc cargo test --doc`.
     - Asserts ALL commands succeed and `app` binary runs cleanly!
     - Asserts EVERY `.rlib` and `.rmeta` of `lib_a` and `build_dep` in `./target/shardc/*/deps/` REMAINS a 108-byte `MRSTUB01` stub!
     - Asserts EVERY `.d` file under `./target/shardc/` contains ZERO occurrences of `"overlays-"`!
     - Asserts a second `shardc cargo build` performs **0 recompilations** (`!stderr.contains("Compiling ")`)!
   - `m3b_e2e_local_cas_disabled_uses_overlays_direct_and_keeps_target_stubs_untouched`:
     - Runs with `local_cas_max_bytes = 0` (`SHARDC_CLIENT_LOCAL_CAS_MAX_BYTES=0`) and `exclude_crates = ["app"]` -> asserts `app` builds and runs cleanly while `lib_a`'s `.rlib` in `./target/shardc/*/deps/` remains a 108-byte `MRSTUB01` stub and `overlays-direct/` has 0 leftover dirs after exit!
   - `m3b_e2e_opt_out_env_restores_in_place_hydration`:
     - Runs with `SHARDC_LOCAL_OVERLAY_HYDRATION=0` and `exclude_crates = ["app"]` -> asserts legacy in-place hydration replaces `lib_a`'s stub in `./target` with real non-stub bytes!

**Tests:**
- `tests/m3b_overlay_hydration_e2e.rs` (all 3 tests)
- `tests/m6b1_thin_target_e2e.rs`
- `tests/m6b2_thin_target_durability_e2e.rs`
- `tests/m6c_remote_linking_e2e.rs`
- `tests/m6d1_sysroot_lld_e2e.rs`
- `tests/m6d2_external_libs_e2e.rs`
- `tests/m13_shadow_taint_rebuild_e2e.rs`

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --test m3b_overlay_hydration_e2e --test m6b1_thin_target_e2e --test m6b2_thin_target_durability_e2e --test m6c_remote_linking_e2e --test m6d1_sysroot_lld_e2e --test m6d2_external_libs_e2e --test m13_shadow_taint_rebuild_e2e -- --test-threads=4` passes.
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo check --all-targets` passes.

**Commit:** `feat(overlay): wire generalized overlays through wrap/rustdoc with dep-info rewriting and E2E`
