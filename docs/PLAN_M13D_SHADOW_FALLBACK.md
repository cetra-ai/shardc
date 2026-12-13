# Plan M13d-SF: Shadow-Tainted Local Rebuild on macOS Local Fallback (Option 1)

**Summary:** Fixes the cross-host proc-macro SVH mismatch (`error[E0463]` / `error[E0460]` / `error[E0786]`) discovered during live `macbook-m4` testing whenever a local macOS invocation (`rustc` fallback, `proc-macro`, `cdylib`, `build.rs`, `clippy-driver`, `rustdoc`, or `shardc hydrate`) depends on `.rlib`/`.rmeta` crates compiled remotely on Linux using shadow proc-macro `.so`s (`SVH_LINUX != SVH_MAC`). Implements Decision #7 in [`docs/DESIGN_M13_MACOS_SILICON.md`](DESIGN_M13_MACOS_SILICON.md) §3.1: marks shadow-tainted `.rlib`/`.rmeta` artifacts with a private (`0o600`) `<digest>.taint.json` sidecar in `DagStore`, propagates taint transitively across DAG resolution, lazily rebuilds only tainted ancestors locally in locked bottom-up topological order during pre-local hydration (preserving original `mtime` and `0o644` mode so Cargo fingerprints remain stable while `FileHashCache` invalidates on new `ino`/`ctime`), and falls back locally on remote `E0460`/`E0463`/`E0786` if a sibling local crate rebuilt an upstream tainted `.rlib` mid-build.

## Prerequisites
- Base commit: `3f96824` on branch `m13d-macos-polish-and-dsym` in `.claude/worktrees/m13d`.
- Build/test host: `sebastien@big-server-vm` under `flock /tmp/mr-big-build.lock`. Never run `cargo`/`rustc` locally on `ragnarok`.

## Read First
- `docs/DESIGN_M13_MACOS_SILICON.md` — §3.1 (item 7), §4 (`D13-2`), §5 (item 7).
- `src/client/dag.rs` — `ResolvedDeps` (L186–195), `ResolvedDepAccum::push` (L310–396), `DagStore` sidecar helpers (`build_recipe_path`, `record_build_recipe`, `load_build_recipe`, `write_json_atomic`, `record_bidirectional_pair`, `hash_file`, L642–812).
- `src/client/shadow.rs` — `ShadowFileLock` (L308–340), `apply_shadow_substitutions_to_resolved_deps` (L249–306).
- `src/client/wrap.rs` — `resolve_local_program` (L4239–4258), `rewrite_args_for_staging_out_dir` (L4260–4312), `handle_pipelined_metadata` (L4817–4903), `try_finalize_remote` (L4976–5273), `run_local_with_dag` (L5469–5595), `try_remote_execute` (L7579–8215), `materialize_remote_outputs` (L8653–8963), `finalize_remote_success` (L8965–9038), `allow_speculative_hedge` (L2833–2848).
- `src/client/hydrate.rs` — `is_two_arg_local_flag` (L415), `parse_local_invocation_inputs` (L562–719), `batch_inspect_dep_paths` (L739), `scan_dirs_for_stubs_non_recursive` (L799), `plan_local_hydration` (L838–1184), `hydrate_targets_with_daemon_or_direct` (L1206–1261), `hydrate_for_local_invocation` (L1268–1279), `discover_stubs_recursively` (L1628–1662), `run_hydrate` (L1674–1742).
- `src/client/cache.rs` — `inspect_dep_file_uncached` (L211), `prune_expired_dag_files` (L699).
- `src/stub.rs` — `hydrate_stub_from_file` (`0o644` + `mtime` preservation pattern, L210–280).

## What It Is, and What It Is Not
- **What works when done:**
  1. Remote `.rlib`/`.rmeta` crates compiled with a shadow proc-macro `.so` (directly or transitively through any tainted dep) write `<digest>.taint.json` (`0o600` on Unix) in `DagStore` during pipelined `.rmeta` delivery, daemon output materialization, and direct non-daemon output materialization, and propagate `has_shadow_tainted_inputs` across `ResolvedDeps`.
  2. On the remote happy path (~95% of crates), **zero** extra local work occurs (fast-path check sees no local invocation or no tainted deps).
  3. Whenever ANY local macOS invocation runs (`run_local_with_dag`, `clippy-driver`, `run_rustdoc_wrapper`, or `shardc hydrate`), `hydrate_for_local_invocation` / `run_hydrate` detects any shadow-tainted `.rlib`/`.rmeta` ancestors in the transitive closure (including search-dir scan when `closure_complete == false`), hydrates only non-tainted stubs, acquires per-crate advisory `ShadowFileLock`s in bottom-up topological order, rebuilds each tainted crate locally into a staging `--out-dir` using its saved `ShadowTaintRecord`, atomically replaces `.rlib` + `.rmeta` in `emit_root` with `0o644` permissions and original `mtime`, and records clean untainted DAG entries (`record`, `record_bidirectional_pair`, `record_native_libs`, updated `record_build_recipe` — no `.taint.json`).
  4. Speculative local hedging is disabled when `is_shadow_tainted` (never racing local `rustc` against tainted deps), and `try_finalize_remote` + `try_remote_execute` fall back locally (with `disable_shardable_fallback: true`) on `E0460`/`E0463`/`E0786` when shadow-tainted inputs are present (protecting mid-build reverse SVH mismatches if a sibling local crate rebuilt an upstream tainted `.rlib`).
- **Out of scope:**
  - Changing `BuildRecipe` (`BUILD_RECIPE_VERSION = 1`) or `DepEntry` schema (keeping zero overhead on non-tainted crates).
  - Binary-patching `.rmeta` SVH bytes.
  - Changes to Linux native (non-shadow) builds — zero behavioral change when no `.taint.json` exists.

## Decisions This Plan Relies On
| ID | Summary |
|---|---|
| **D13-2** | Dual-host proc-macro shadowing + shadow-taint tracking & lazy local bottom-up rebuild on local macOS fallback. |
| **Resolved #7** | Option 1: `<digest>.taint.json` sidecar in `DagStore`, transitive propagation, locked bottom-up local rebuild with `mtime` preservation. |

## Versions
No new Cargo crates or external dependencies.

## Phase Dependency Graph
```
  [13sf.1: DagStore ShadowTaintRecord sidecar + transitive taint in ResolvedDeps]
         │
         ▼
  [13sf.2: wrap.rs recording/SVH fallback + hydrate.rs locked bottom-up local rebuild]
         │
         ▼
  [13sf.3: Real rustc SVH-mismatch E2E tests (transitive A->B->app, concurrency, run_hydrate)]
```

---

## Phase `13sf.1`: `DagStore` Shadow-Taint Sidecar & Transitive Taint Propagation

- **Goal:** Add private (`0o600`) `<digest>.taint.json` persistence, lock-path helpers, and transitive `has_shadow_tainted_inputs` tracking to `src/client/dag.rs`, updating all `ResolvedDeps` struct literals across the crate.
- **Edit:**
  - `src/client/dag.rs`
  - `src/client/collect.rs`
  - `src/client/shadow.rs`
  - `src/client/wrap.rs`
  - `tests/m13a_dual_host_proc_macro_e2e.rs`

### Contracts (`src/client/dag.rs`)
```rust
pub const SHADOW_TAINT_RECORD_VERSION: u32 = 1;

/// Durable local-rebuild recipe written ONLY for remote `.rlib`/`.rmeta` artifacts
/// compiled with a shadow proc-macro `.so` (or transitively depending on one).
/// Stored at `<dag_root>/<ab>/<cd>/<digest>.taint.json` with `0o600` permissions on Unix
/// (auto-pruned by `prune_expired_dag_files`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ShadowTaintRecord {
    pub version: u32,
    pub crate_name: String,
    pub rustc_path: PathBuf,
    /// Pre-expanded local `rustc` arguments (`@response_file` already expanded).
    pub raw_args: Vec<String>,
    pub cwd: PathBuf,
    pub emit_root: PathBuf,
    /// Filtered local environment (`SHARDC_AUTH_TOKEN`, `RUSTC_WRAPPER`,
    /// `RUSTC_WORKSPACE_WRAPPER`, `MAKEFLAGS`, `CARGO_MAKEFLAGS`, `MFLAGS` stripped).
    pub client_env: Vec<(String, String)>,
}
```
Methods on `DagStore`:
```rust
pub fn record_shadow_taint(
    &self,
    artifact_digest: &str,
    record: &ShadowTaintRecord,
) -> anyhow::Result<()>;

pub fn load_shadow_taint(
    &self,
    artifact_digest: &str,
) -> anyhow::Result<Option<ShadowTaintRecord>>;

/// Fast check returning `true` iff `<digest>.taint.json` exists and parses with
/// `version == SHADOW_TAINT_RECORD_VERSION` (returns `false` on invalid digest / missing / corrupt).
pub fn is_shadow_tainted(&self, artifact_digest: &str) -> bool;

/// Returns `<dag_root>/<ab>/<cd>/<digest>.rebuild.lock` (validating `artifact_digest`),
/// used with `ShadowFileLock::acquire` to serialize concurrent local rebuilds.
pub fn shadow_taint_lock_path(&self, artifact_digest: &str) -> anyhow::Result<PathBuf>;
```
On `ResolvedDeps` (`src/client/dag.rs:186`):
- Add `pub has_shadow_tainted_inputs: bool` (initialized `false` in `ResolvedDepAccum`, propagated into `ResolvedDeps`).

### Steps
1. Add `SHADOW_TAINT_RECORD_VERSION` and `ShadowTaintRecord` to `src/client/dag.rs`.
2. Add private `write_json_atomic_private<T: Serialize>(final_path: &Path, value: &T)` in `src/client/dag.rs` (identical to `write_json_atomic`, plus inside a `#[cfg(unix)]` block importing `std::os::unix::fs::PermissionsExt` locally and setting `0o600` permissions on the temp file before `persist`, so `client_env` is never world-readable and there are no unused-import warnings).
3. Implement `shadow_taint_path` (`<ab>/<cd>/<digest>.taint.json`), `shadow_taint_lock_path` (`<ab>/<cd>/<digest>.rebuild.lock`), `record_shadow_taint` (validating `artifact_digest`, asserting `record.version == SHADOW_TAINT_RECORD_VERSION`, writing via `write_json_atomic_private`), `load_shadow_taint` (returning `Ok(None)` on missing/corrupt/version-mismatch), and `is_shadow_tainted` (checking `path.is_file()` before reading so the common untainted path does only a single `stat` with zero file read/JSON parse).
4. Add `has_shadow_tainted_inputs: bool` to `ResolvedDepAccum` (`src/client/dag.rs:310`) and `ResolvedDeps` (`src/client/dag.rs:186`):
   - In `ResolvedDepAccum::push` (`src/client/dag.rs:331`), when `!kind.is_host_dylib()` (i.e. `Rlib | Rmeta | Other`) and `!self.has_shadow_tainted_inputs`:
     - Check `dag_store.is_shadow_tainted(&info.digest)`.
     - Also check paired `.rmeta` / `.rlib` digest if `kind == ArtifactKind::Rlib` (`load_rmeta_pair`) or `kind == ArtifactKind::Rmeta` (`load_rlib_pair`), mirroring the paired fallback in `load_native_libs` (`L369–385`).
     - If either is tainted, set `self.has_shadow_tainted_inputs = true`.
   - Populate `has_shadow_tainted_inputs: accum.has_shadow_tainted_inputs` at `src/client/dag.rs:1094` and `src/client/dag.rs:1549`.
5. Add `has_shadow_tainted_inputs: false` to all remaining `ResolvedDeps { ... }` test/helper literals:
   - `src/client/collect.rs`: L1739, L1977, L2429
   - `src/client/shadow.rs`: L1730, L2346, L2558
   - `src/client/wrap.rs`: L9276
   - `tests/m13a_dual_host_proc_macro_e2e.rs`: L630

### Tests
- `client::dag::tests::shadow_taint_record_roundtrip_0600_perms_and_lock_path` (verifies `record_shadow_taint`, `is_shadow_tainted`, `load_shadow_taint`, `0o600` mode on Unix, mismatched version returns `None`/`false`, `shadow_taint_lock_path`).
- `client::dag::tests::resolve_transitive_closure_propagates_has_shadow_tainted_inputs` (verifies direct `.rlib`, transitive `.rlib` -> `.rlib`, and paired `.rmeta`-only taint all set `resolved.has_shadow_tainted_inputs == true`, while untainted deps stay `false`).

### Done When
- On `big-server-vm` under `flock /tmp/mr-big-build.lock`:
  - `cargo test --lib -- client::dag::tests` passes.
  - `cargo check --all-targets` passes with 0 errors.
- **Commit:** `feat(m13d): add DagStore ShadowTaintRecord sidecar and transitive taint propagation`

---

## Phase `13sf.2`: Record Shadow Taint in `wrap.rs` & Lazy Bottom-Up Local Rebuild in `hydrate.rs`

- **Goal:** Record `<digest>.taint.json` on all shadow-tainted remote `.rlib`/`.rmeta` outputs, guard speculative hedging & remote `E0460`/`E0463`/`E0786` fallback in `wrap.rs`, and implement locked bottom-up local rebuild of tainted `.rlib`/`.rmeta` closures in `hydrate.rs` (covering `rustc`, `clippy-driver`, `rustdoc`, and `shardc hydrate`).
- **Edit:**
  - `src/client/wrap.rs`
  - `src/client/hydrate.rs`

### Contracts & Exact Rules

#### `src/client/wrap.rs`
1. Make `pub(crate) fn resolve_local_program(...)` (`L4239`) and `pub(crate) fn rewrite_args_for_staging_out_dir(...)` (`L4260`) `pub(crate)` so `src/client/hydrate.rs` reuses them directly without duplication.
2. Compute `let is_shadow_tainted = !shadow_so_to_macos.is_empty() || resolved_deps.has_shadow_tainted_inputs;` right after shadow proc-macro resolution (`~L2215`).
3. Build `shadow_taint_record: Option<ShadowTaintRecord>` when `is_shadow_tainted && !is_remote_link`:
   - Expand `args` via `crate::client::classify::expand_response_files(args, cwd)` (falling back to `args.to_vec()` if expansion fails) so transient `@rsp` files never disappear before a later rebuild.
   - Build `filtered_env: Vec<(String, String)>`:
     - If `inherit_os_env`, start from `std::env::vars()` merged with `client_env`, else `client_env` directly.
     - Exclude keys `SHARDC_AUTH_TOKEN`, `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER`, `MAKEFLAGS`, `CARGO_MAKEFLAGS`, `MFLAGS` (matching `run_local_with_dag` at `L5559–5561`).
     - Sort by key for determinism.
   - Normalize `emit_root` via `crate::client::classify::lexical_normalize(&classified.client_out_dir)` (already imported as `lexical_normalize` at `src/client/wrap.rs:21`).
   - Populate `ShadowTaintRecord { version: SHADOW_TAINT_RECORD_VERSION, crate_name: classified.crate_name.clone().unwrap_or_else(|| "unknown".to_string()), rustc_path: rustc_path.to_path_buf(), raw_args, cwd: cwd.to_path_buf(), emit_root, client_env: filtered_env }`.
4. **Record `.taint.json` in ALL remote output paths (daemon pipelining, daemon finalization, AND direct non-daemon mode):**
   - **`handle_pipelined_metadata` (`L4817`, called at `L2900` & `L3240`):** add `#[allow(clippy::too_many_arguments)]` and accept `shadow_taint_record: Option<&ShadowTaintRecord>`. Right after `dag_store.record_build_recipe` and **BEFORE** writing `rewritten_line` to stderr (`L4891`), if `let Some(taint) = shadow_taint_record`, call `let _ = dag_store.record_shadow_taint(&delivery.digest, taint);`.
   - **`try_finalize_remote` (`L4976`, already has `#[allow(clippy::too_many_arguments)]`):** accept `shadow_taint_record: Option<&ShadowTaintRecord>` and `has_shadow_tainted_inputs: bool`; forward `shadow_taint_record` to `materialize_remote_outputs` (`L5015`) and use `has_shadow_tainted_inputs` in Step 6 below.
   - **`materialize_remote_outputs` (`L8653`):** accept `shadow_taint_record: Option<&ShadowTaintRecord>`. For every emitted `ArtifactKind::Rlib | ArtifactKind::Rmeta` in `staged` (alongside `dag_store.record_build_recipe` at `L8935–8950`), if `let Some(taint) = shadow_taint_record`, call `let _ = dag_store.record_shadow_taint(entry.digest, taint);` (note: `entry.digest` is already `&str`).
   - **`finalize_remote_success` (`L8966`, called at `L7903`, `L8074` in `try_remote_execute` and test `L9692`):** accept `shadow_taint_record: Option<&ShadowTaintRecord>` and forward it to `materialize_remote_outputs` (`L9021`).
   - **`try_remote_execute` (`L7579`, called at `L3797` passing `shadow_taint_record.as_ref()` and `resolved_deps.has_shadow_tainted_inputs`):** accept `shadow_taint_record: Option<&ShadowTaintRecord>` and `has_shadow_tainted_inputs: bool`; forward `shadow_taint_record` to both `finalize_remote_success` calls (`L7903`, `L8074`).
   - Update ALL call sites in `src/client/wrap.rs`:
     - `materialize_remote_outputs`: `L5015` (pass `shadow_taint_record`), `L9021` (pass `shadow_taint_record`), and all 14 unit-test call sites (`L11131, L11156, L11456, L11499, L11579, L12535, L12898, L13081, L13136, L13232, L13258, L13280, L13393, L13415` — pass `None`).
     - `finalize_remote_success`: `L7903, L8074` (pass `shadow_taint_record`) and unit test `L9692` (pass `None`).
     - `try_finalize_remote`: 2 production sites (`L2943, L3261` — pass `shadow_taint_record.as_ref()`, `resolved_deps.has_shadow_tainted_inputs`) and 7 unit-test sites (`L12734, L12797, L12922, L12973, L13301, L13346, L14197` — pass `None, false`).
5. **Disable speculative local hedge when tainted (`L2833–2848`):** add `&& !is_shadow_tainted` to `allow_speculative_hedge` so local `rustc` never races against tainted deps.
6. **Mid-build reverse SVH fallback (`try_finalize_remote` `L5146` AND `try_remote_execute` `L8188`):**
   - Pass explicit `has_shadow_tainted_inputs: bool` into `try_finalize_remote` and `try_remote_execute` (since `shadow_taint_record` is `None` for `is_remote_link == true` `bin`/`--test`).
   - Define pure helper:
     ```rust
     pub(crate) fn stderr_indicates_crate_svh_mismatch(stderr: &[u8]) -> bool {
         let text = String::from_utf8_lossy(stderr);
         text.contains("error[E0460]")
             || text.contains("found possibly newer version of crate")
             || text.contains("error[E0463]")
             || text.contains("can't find crate for")
             || text.contains("error[E0786]")
             || text.contains("found invalid metadata files for crate")
     }
     ```
   - In `try_finalize_remote` (`L5146`): track `let mut fallback_disable_shardable = false;` alongside `fallback_missing_env_keys` / `fallback_reason`:
     - First check `if should_fallback_on_compile_error(&stderr, manifest_dir, cwd, client_env)` (existing branch, `fallback_missing_env_keys = extract_missing_compile_env_keys(...)`, reason `"compile_error_local_fallback"`).
     - `else if (!shadow_so_to_macos.is_empty() || has_shadow_tainted_inputs) && stderr_indicates_crate_svh_mismatch(&stderr)`: set `fallback_disable_shardable = true`, do NOT call `extract_missing_compile_env_keys`, set reason `"shadow_svh_mismatch_local_fallback"`, trace fallback, and return `FinalizeRemoteOutcome::Fallback { disable_shardable_fallback: fallback_disable_shardable, ... }` at `L5265`.
   - In `try_remote_execute` (`L8188`): after `if should_fallback_on_compile_error(...)`, add `else if has_shadow_tainted_inputs && stderr_indicates_crate_svh_mismatch(&stderr)` returning `Ok(RemoteExecuteOutcome::Fallback { disable_shardable_fallback: true, reason: Some("shadow_svh_mismatch_local_fallback".to_string()) })`.

#### `src/client/hydrate.rs`
1. **Return type & helpers:**
   ```rust
   enum ShadowTaintRebuildOutcome {
       Completed {
           hydrated_count: usize,
           hydrated_bytes: u64,
           rebuilt_count: usize,
       },
       MissingStubs {
           missing: Vec<(String, PathBuf)>,
       },
   }
   ```
   Pure flag stripper `fn strip_json_and_error_format_flags(args: &[String]) -> Vec<String>`:
   - Iterates `args` until `"--"` (copying `"--"` and all remaining elements verbatim).
   - **First**, checks and skips `--json`, `--json=<...>`, `--error-format`, `--error-format=<...>` (when `--json` or `--error-format` is bare, also consumes the following value arg if present and not `"--"`). Note: this check MUST precede the two-arg passthrough branch because `is_two_arg_local_flag` includes `"--json"` and `"--error-format"` (`L425–426`).
   - **Next**, for any other two-arg flag matching `is_two_arg_local_flag(arg) || matches!(arg.as_str(), "--extern" | "-L" | "--crate-type" | "--emit" | "-C" | "--codegen")` (mirroring `L383–387` and `L548–550`), copies BOTH the flag and its value arg verbatim so a flag value cannot be mistaken for `--json`/`--error-format`.
   - Otherwise copies `arg` verbatim.
2. **Exact algorithm for `rebuild_shadow_tainted_closure_for_parsed(config, parsed, dag_store, daemon) -> anyhow::Result<ShadowTaintRebuildOutcome>`:**
   - **Step A (Fast scan of transitive dep graph, with `!closure_complete` search-dir fallback):**
     - Build `effective_search_dirs` (same as `plan_local_hydration`).
     - Track `let mut closure_complete = !parsed.has_untracked_externs;`.
     - Helper `fn tainted_digest_for_info(dag_store: &DagStore, info: &DepFileInfo, path: &Path) -> Option<String>`:
       - Only considers `.rlib` or `.rmeta` extensions.
       - If `dag_store.is_shadow_tainted(&info.digest)` -> `Some(info.digest.clone())`.
       - Else if `.rlib`, check `dag_store.load_rmeta_pair(&info.digest)` -> if `dag_store.is_shadow_tainted(&pair.digest)` -> `Some(pair.digest)`.
       - Else if `.rmeta`, check `dag_store.load_rlib_pair(&info.digest)` -> if `dag_store.is_shadow_tainted(&pair.digest)` -> `Some(pair.digest)`.
       - Otherwise `None`.
     - Walk BFS from `parsed.direct_externs` across `effective_search_dirs` using `batch_inspect_dep_paths` and `dag_store.load(&digest)` (mirroring `plan_local_hydration`: whenever a dep path fails to inspect, a DAG entry is missing for a non-host-dylib dep, or a dep filename cannot be resolved in `effective_search_dirs`, set `closure_complete = false`).
     - **Only when `!closure_complete`** (zero overhead on the complete-closure fast path!): non-recursively scan `effective_search_dirs` for regular files ending in `.rlib` or `.rmeta`, batch-inspect them via `batch_inspect_dep_paths`, and seed any file where `tainted_digest_for_info(...)` is `Some(_)` into the tainted set (and continue BFS from its DAG / `record.raw_args` `--extern`s).
     - If **no** tainted artifacts exist → **fast-path return `Ok(ShadowTaintRebuildOutcome::Completed { hydrated_count: 0, hydrated_bytes: 0, rebuilt_count: 0 })` immediately!** (Zero overhead on Linux and untainted builds.)
   - **Step B (Group `.rlib`/`.rmeta` siblings + Cargo top-level hardlinks, walk `record.raw_args` deps, & topological sort bottom-up):**
     - Define helper `fn canonical_crate_stem(record: &ShadowTaintRecord, path: &Path) -> String`:
       - Scan `record.raw_args` (stopping at `"--"`, skipping other two-arg flags mirroring `L665–680`) for all 4 codegen forms (`-C <val>`, `-C<val>`, `--codegen <val>`, `--codegen=<val>`) with `extra-filename=<val>` (`_` normalized to `-`, last flag wins).
       - If `record.crate_name != "unknown"`, return `format!("lib{}{}", record.crate_name.replace('-', "_"), extra_filename.unwrap_or_default())`.
       - Otherwise fall back to `path.file_stem().and_then(|s| s.to_str()).unwrap_or("unknown").to_string()`.
       - This guarantees Cargo's emitted `target/debug/deps/libfoo-abc123.rlib` and its top-level hardlink/copy `target/debug/libfoo.rlib` collapse into a single node!
     - Each grouped crate node holds: `node_key: String`, `emit_root: PathBuf`, `canonical_digest: String` (the `tainted_digest` from which `record` was loaded), `canonical_is_rlib: bool`, `record: ShadowTaintRecord`, `tainted_paths: Vec<PathBuf>` (normalized `.rlib`/`.rmeta` paths inside `emit_root`), `alias_paths: Vec<(PathBuf, ArtifactKind)>` (normalized tainted paths outside `emit_root`, e.g. Cargo's top-level `target/debug/libfoo.rlib`), and `tainted_dep_keys: Vec<String>`.
     - For every discovered tainted artifact `(path, info, tainted_digest)`:
       - Load `record = dag_store.load_shadow_taint(&tainted_digest)?`; if `None`, bail with `"shadow-tainted artifact {} ({}) is missing its rebuild recipe; run cargo clean"`.
       - Compute normalized `emit_root = lexical_normalize(&record.emit_root)`, `crate_stem = canonical_crate_stem(&record, &path)`, and `node_key = format!("{}/{}", emit_root.display(), crate_stem)`.
       - Let `artifact_kind = ArtifactKind::from_path(&path)` (`Rlib` or `Rmeta`). When merging into an existing node for `node_key`: if `artifact_kind == ArtifactKind::Rlib && !node.canonical_is_rlib`, replace `node.record = record`, `node.canonical_digest = tainted_digest`, and `node.canonical_is_rlib = true` (so `.rlib`'s full `--emit=dep-info,metadata,link` recipe always wins over a later metadata-only `cargo check` `.rmeta` recipe!).
       - **Include BOTH `.rlib` and `.rmeta` sibling paths** in `node.tainted_paths` and `tainted_path_set: HashSet<PathBuf>`:
         - Let `norm_path = lexical_normalize(&path)`. Add `norm_path` to `tainted_path_set`; if `norm_path.parent() == Some(emit_root.as_path())`, add it to `node.tainted_paths`, else add `(norm_path, artifact_kind)` to `node.alias_paths` (deduplicated).
         - Check `emit_root.join(format!("{crate_stem}.rlib"))` and `emit_root.join(format!("{crate_stem}.rmeta"))`: if either exists on disk (or is referenced by `load_rmeta_pair` / `load_rlib_pair`), add its normalized path to `node.tainted_paths` and `tainted_path_set`. Furthermore, if `!node.canonical_is_rlib` and `emit_root.join(format!("{crate_stem}.rlib"))` exists on disk, inspect it and if tainted with a valid `ShadowTaintRecord`, upgrade `node.record`, `node.canonical_digest`, and `node.canonical_is_rlib = true`.
       - Parse `node.record.raw_args` via `parse_local_invocation_inputs(LocalInvocationKind::Rustc, &node.record.raw_args, &node.record.cwd)` and walk its `direct_externs` + `search_dirs` into the same BFS so any tainted upstream crate referenced by `raw_args` is discovered and recorded as a deduplicated dependency edge `node_key -> dep_node_key` (excluding self-edges `dep_node_key == node_key`).
     - Topologically sort the tainted crate nodes (Kahn's algorithm / DFS post-order with deterministic tie-breaking by `node_key` and explicit cycle error) so **dependencies come strictly before dependents**.
   - **Step C (Hydrate ONLY non-tainted stubs required by tainted crates' `raw_args`):**
     - For each tainted crate in topological order, run `parse_local_invocation_inputs(LocalInvocationKind::Rustc, &node.record.raw_args, &node.record.cwd)` and `plan_local_hydration(&dep_parsed, dag_store, daemon).await`, collecting targets filtered to `!tainted_path_set.contains(&lexical_normalize(&t.path))`.
     - Deduplicate by normalized `t.path` and call `hydrate_targets_with_daemon_or_direct(config, &non_tainted_targets, daemon).await?`.
     - If `MissingStubs { missing }` -> return `Ok(ShadowTaintRebuildOutcome::MissingStubs { missing })` immediately (fail closed!).
     - Otherwise record `step_c_hydrated_count` and `step_c_hydrated_bytes`.
   - **Step D (Locked bottom-up local `rustc` rebuild with `0o644` + `mtime` preservation and clean `LocalPermitHandle` release):**
     - Acquire one best-effort local permit (`let permit = match daemon { Some(dc) => dc.acquire_local_permit().await.ok(), None => None };`).
     - Run the entire rebuild loop inside an async block (or inner helper returning `(anyhow::Result<usize>, bool)` where the `bool` tracks `any_signal_killed`) so that `if let Some(p) = permit { p.release(any_signal_killed).await; }` is **ALWAYS awaited before returning** on both `Ok` and `Err` paths (never dropping `LocalPermitHandle` without `.release()`, which would trigger abnormal `EpochJobserver` rotation in the daemon!).
     - Track `rebuilt_count = 0usize`.
     - For each tainted node in bottom-up order:
       1. Compute `lock_key = blake3::hash(node.node_key.as_bytes()).to_hex().to_string()`.
       2. Acquire `ShadowFileLock::acquire(&dag_store.shadow_taint_lock_path(&lock_key)?)` via `tokio::task::spawn_blocking` (so async executor is not blocked).
       3. **Double-check under lock:** re-inspect every path in `node.tainted_paths` on disk using `inspect_dep_file_uncached`, tracking `any_existing_in_emit_root` and `any_tainted_in_emit_root`. If `any_existing_in_emit_root && !any_tainted_in_emit_root` (a concurrent Cargo job already rebuilt this crate in `emit_root`):
          - Before skipping, check any `(alias_path, alias_kind)` in `&node.alias_paths`: if `alias_path` exists and is still tainted on disk, locate the matching clean file in `node.tainted_paths` (same `ArtifactKind`) and atomically copy it to `alias_path` via `NamedTempFile::new_in(alias_parent)` + `0o644` + `alias_orig_mtime` + `persist(alias_path)`.
          - Drop lock and `continue`.
       4. Capture `old_digests: HashMap<PathBuf, String>` from those pre-overwrite `inspect_dep_file_uncached` results (falling back to `node.canonical_digest`) BEFORE touching disk.
       5. Ensure `fs::create_dir_all(&node.emit_root)?;` and create `staging_dir = tempfile::TempDir::new_in(&node.emit_root)`.
       6. Rewrite `node.record.raw_args` via `crate::client::wrap::rewrite_args_for_staging_out_dir(&node.record.raw_args, &node.record.cwd, staging_dir.path())` — if `None`, bail with `"cannot rewrite --out-dir for shadow-tainted crate {}"`. Then strip `--json`/`--error-format` via `strip_json_and_error_format_flags(&rewritten)`.
       7. Build `env_map: HashMap<String, String>` from `node.record.client_env`, resolve `program = crate::client::wrap::resolve_local_program(&node.record.rustc_path, &node.record.cwd, &env_map, false)`, spawn `tokio::process::Command::new(&program)` with `.args(&staged_args).current_dir(&node.record.cwd).env_clear().envs(&env_map).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true)`. If `let Some(ref p) = permit`, also set `.env("CARGO_MAKEFLAGS", format!("--jobserver-auth=fifo:{}", p.fifo_path().display()))` (matching `src/client/wrap.rs:5558–5566`).
       8. Await `output`; on Unix, if `output.status.signal().is_some()`, set `any_signal_killed = true`. Verify `output.status.success()`, else bail with `crate_name` + trimmed stderr snippet!
       9. Collect all emitted regular files in `staging_dir.path()` ending in `.rlib` or `.rmeta` (ignoring `.d` depfiles so Cargo's existing `.d` stays untouched!). Bail with a clear error if zero `.rlib`/`.rmeta` files were emitted.
       10. For each staged file `(fname, staged_path)`:
           - Compute `dest = lexical_normalize(&node.emit_root.join(&fname))` and `artifact_kind = ArtifactKind::from_path(&dest)`.
           - Record `orig_mtime = fs::metadata(&dest).ok().and_then(|m| m.modified().ok())`.
           - Compute `new_digest = DagStore::hash_file(&staged_path)?`.
           - Set `0o644` permissions on `staged_path` (`#[cfg(unix)] fs::set_permissions(&staged_path, fs::Permissions::from_mode(0o644))?`).
           - If `let Some(mt) = orig_mtime`, apply `fs::OpenOptions::new().write(true).open(&staged_path)?.set_times(fs::FileTimes::new().set_modified(mt))?`.
           - Atomically replace via `fs::rename(&staged_path, &dest)?` (`staging_dir` is inside `node.emit_root`, so same-filesystem POSIX atomic rename changes `ino`/`ctime` — invalidating `FileHashCache` — while preserving `mtime` and `0o644`!).
           - For each `(alias_path, alias_kind)` in `&node.alias_paths` where `*alias_kind == artifact_kind`: atomically copy `dest` to a `NamedTempFile::new_in(alias_parent)` (preserving `0o644` + `alias_path`'s original `mtime`) and `persist(alias_path)?` so Cargo's top-level hardlinks/copies never stay tainted!
           - Record `(fname, dest, new_digest, artifact_kind)` in `emitted`.
       11. **Record clean untainted DAG entries for the new local artifacts:**
           - Collect `updated_dep_entries: Vec<DepEntry>` from `node.record.raw_args` direct `--extern` paths using `inspect_dep_file_uncached` on the now-clean deps on disk, deduplicated by `(filename, digest)` (mirroring `src/client/dag.rs:864`).
           - Build a `filename -> new_dep_digest` lookup from `updated_dep_entries`.
           - For each `(fname, dest, new_digest, artifact_kind)` in `&emitted`:
             - `let old_digest = old_digests.get(dest).map(String::as_str).unwrap_or(&node.canonical_digest);`
             - `dag_store.record(new_digest, &updated_dep_entries)?;`
             - If `let Ok(Some(libs)) = dag_store.load_native_libs(old_digest)` -> `let _ = dag_store.record_native_libs(new_digest, &libs);`.
             - If `let Ok(Some(mut recipe)) = dag_store.load_build_recipe(old_digest)`: update any `ext.digest` in `recipe.direct_externs` whose `ext.filename` matches `updated_dep_entries`, then `let _ = dag_store.record_build_recipe(new_digest, &recipe);`.
             - **DO NOT** write `.taint.json` for `new_digest`!
           - If `emitted` contains both an `.rlib` `(rlib_fname, _, rlib_digest, _)` and an `.rmeta` `(rmeta_fname, _, rmeta_digest, _)`, call:
             ```rust
             let _ = dag_store.record_bidirectional_pair(
                 rlib_fname,
                 rlib_digest,
                 rmeta_fname,
                 rmeta_digest,
             );
             ```
       12. Increment `rebuilt_count += 1`; drop `ShadowFileLock` and `staging_dir`.
     - Return `Ok(ShadowTaintRebuildOutcome::Completed { hydrated_count: step_c_hydrated_count, hydrated_bytes: step_c_hydrated_bytes, rebuilt_count })`.
3. **`hydrate_for_local_invocation` (`L1268`):**
   ```rust
   let parsed = parse_local_invocation_inputs(kind, args, cwd);
   let (pre_count, pre_bytes) = match rebuild_shadow_tainted_closure_for_parsed(
       config,
       &parsed,
       dag_store,
       daemon,
   )
   .await?
   {
       ShadowTaintRebuildOutcome::MissingStubs { missing } => {
           return Ok(LocalHydrationResult::MissingStubs { missing });
       }
       ShadowTaintRebuildOutcome::Completed {
           hydrated_count,
           hydrated_bytes,
           ..
       } => (hydrated_count, hydrated_bytes),
   };
   let plan = plan_local_hydration(&parsed, dag_store, daemon).await;
   match hydrate_targets_with_daemon_or_direct(config, &plan.targets, daemon).await? {
       LocalHydrationResult::Hydrated {
           hydrated_count,
           hydrated_bytes,
       } => Ok(LocalHydrationResult::Hydrated {
           hydrated_count: pre_count + hydrated_count,
           hydrated_bytes: pre_bytes + hydrated_bytes,
       }),
       LocalHydrationResult::MissingStubs { missing } => {
           Ok(LocalHydrationResult::MissingStubs { missing })
       }
   }
   ```
4. **`run_hydrate` (`L1674`) exact flow (after the `if why` and `if !target_root.exists()` checks):**
   1. Construct `let dag_store = DagStore::new(config.client_dag_dir());` and `let daemon = connect_running_daemon(config).await;`.
   2. Recursively walk `target_root` (`spawn_blocking` + `WalkDir::new(&root).follow_links(false)`, resolving symlink `root` exactly like `discover_stubs_recursively`) to collect all regular `.rlib`/`.rmeta` file paths.
   3. Batch-inspect those paths via `let mut info_memo = HashMap::new(); batch_inspect_dep_paths(&mut info_memo, &artifact_paths, daemon.as_ref()).await;` and collect all paths whose `info_memo.get(&path)` yields `tainted_digest_for_info(&dag_store, info, &path).is_some()`.
   4. Track `(pre_count, pre_bytes, rebuilt_count) = (0usize, 0u64, 0usize)`. If `!tainted_paths.is_empty()`:
      - Build synthetic `ParsedLocalInputs { direct_externs: tainted_paths, search_dirs: unique_parent_dirs, is_linking: true, has_untracked_externs: false }`.
      - Call `rebuild_shadow_tainted_closure_for_parsed(config, &synthetic_parsed, &dag_store, daemon.as_ref()).await?`:
        - On `MissingStubs { missing }`: call `cleanup_stale_stubs(&missing, &dag_store)`, print `format_evicted_stubs_error(&missing, &cleanup)` to stderr, return `Ok(1)`.
        - On `Completed { hydrated_count, hydrated_bytes, rebuilt_count: r }`: assign `(pre_count, pre_bytes, rebuilt_count) = (hydrated_count, hydrated_bytes, r)`.
   5. Run `let targets = discover_stubs_recursively(target_root.clone()).await;` to find any remaining non-tainted `MRSTUB01` stubs.
   6. If `targets.is_empty()` and `pre_count == 0` and `rebuilt_count == 0`: print `"shardc hydrate: 0 stubs found under {}"` and return `Ok(0)`.
   7. Hydrate `targets` via `hydrate_targets_with_daemon_or_direct(config, &targets, daemon.as_ref()).await?`:
      - On `MissingStubs { missing }`: cleanup + print error + return `Ok(1)`.
      - On `Hydrated { hydrated_count, hydrated_bytes }`: let `total_count = pre_count + hydrated_count`, `total_bytes = pre_bytes + hydrated_bytes`; print summary (including rebuilt crate count when `rebuilt_count > 0`, e.g. `"shardc hydrate: hydrated {total_count} stub(s) ({total_bytes} bytes), rebuilt {rebuilt_count} shadow-tainted crate(s) under {}"`, or the existing message when `rebuilt_count == 0`) and return `Ok(0)`.

### Tests
- `client::wrap::tests::stderr_indicates_crate_svh_mismatch_matches_e0460_e0463_and_e0786`
- `client::wrap::tests::try_finalize_remote_falls_back_on_svh_mismatch_only_when_shadow_tainted` (calls `try_finalize_remote` with `E0460`/`E0463` stderr: asserts `FinalizeRemoteOutcome::Fallback { disable_shardable_fallback: true, reason: Some("shadow_svh_mismatch_local_fallback"), .. }` when `has_shadow_tainted_inputs == true`, and `FinalizeRemoteOutcome::Completed` when `false` and `shadow_so_to_macos` is empty!)
- `client::hydrate::tests::strip_json_and_error_format_flags_removes_cargo_json_flags_before_dashdash` (tests `--json=artifacts`, `--json artifacts`, `--error-format=json`, `--error-format json`, preserves `--extern foo=--json` / `-C` pairs and post-`--` args).
- `client::hydrate::tests::rebuild_shadow_tainted_closure_fast_paths_when_no_tainted_deps`
- `client::hydrate::tests::rebuild_shadow_tainted_closure_rebuilds_transitive_chain_bottom_up_and_preserves_mtime` (real `rustc` unit test: `pm_v1` -> `dep_a` (tainted) -> `dep_b` (tainted) -> swap `pm_v1` to `pm_v2` -> `hydrate_for_local_invocation` for `app` rebuilds `dep_a` then `dep_b`, preserves mtimes and `0o644` perms, clears taint, and local `rustc` on `app` succeeds and runs!).

### Done When
- On `big-server-vm` under `flock /tmp/mr-big-build.lock`:
  - `cargo test --lib -- client::wrap::tests client::hydrate::tests client::dag::tests` passes.
  - `cargo clippy --all-targets -- -D warnings` — 0 warnings.
- **Commit:** `feat(m13d): track shadow-tainted outputs and lazily rebuild tainted closure on local fallback`

---

## Phase `13sf.3`: End-to-End Verification Suite (`tests/m13_shadow_taint_rebuild_e2e.rs`)

- **Goal:** Verify Option 1 end-to-end with real `rustc` compiles, live Coordinator CAS BwoB stubs, transitive shadow-tainted chains (`pm -> dep_a -> dep_b -> app`), concurrent rebuild lock deduplication, and `shardc hydrate` taint healing.
- **Edit:**
  - `tests/m13_shadow_taint_rebuild_e2e.rs` (new file)

### Tests (3 E2E tests)
All tests configure `config.data_dir = Some(tmp.path().join("data"))` AND `config.client.daemon_socket = Some(tmp.path().join("no-daemon.sock"))` (matching `src/client/hydrate.rs:2307–2312`) so `DagStore` (`config.client_dag_dir()`) is isolated per test and `connect_running_daemon` never attaches to any live host daemon. Use `std::env::consts::DLL_PREFIX` / `std::env::consts::DLL_SUFFIX` for proc-macro dylib filenames so all tests pass on both Linux (`big-server-vm`) and macOS.
1. **`m13_shadow_taint_transitive_rebuild_heals_e0463_and_preserves_bwob_and_mtime`:**
   - Compiles `pm` v1 (`SVH_1`), compiles `pure_dep` (non-tainted, with `--emit=link` so only `.rlib` is emitted and `hydrated_count == 1` is deterministic), compiles `dep_a` (uses & re-exports `pub use pm::my_macro;` + uses `pure_dep`, marked `shadow_tainted` with `<digest>.taint.json`), and compiles `dep_b` (uses `dep_a` & invokes/re-exports the macro, marked `shadow_tainted` transitively).
   - Replaces `libpm` on disk with `pm` v2 (`SVH_2 != SVH_1`), simulating macOS `libpm.dylib` vs Linux shadow `libpm.so`.
   - **BEFORE** replacing `.rlib`s with stubs, verifies raw local `rustc` on `app` (depending on `dep_b`) fails with a real SVH mismatch (`error[E0460]` / `error[E0463]`).
   - Then uploads `pure_dep` to live Coordinator CAS and replaces `pure_dep`, `dep_a`, and `dep_b` on disk with real BwoB `MRSTUB01` stubs — **intentionally NOT uploading `dep_a` or `dep_b` to Coordinator CAS** so any accidental CAS hydration of tainted stubs fails immediately with `MissingStubs`!
   - Calls `hydrate_for_local_invocation` for `app` against the live Coordinator: asserts `Hydrated { hydrated_count: 1, hydrated_bytes > 0 }` (confirming Step C hydration telemetry is preserved and `pure_dep` was hydrated from CAS), `dep_a` and `dep_b` were rebuilt bottom-up locally against `pm` v2 (without touching CAS), original `mtime`s and `0o644` perms are preserved, new digests are NOT tainted in `DagStore`, and local `rustc` compiles & executes `app` with `pm` v2's output!
2. **`m13_shadow_taint_concurrent_rebuild_serialized_by_flock`:**
   - Spawns 2 concurrent `hydrate_for_local_invocation` tasks racing on the same tainted `dep_a` (using a tiny wrapper script around `rustc` that increments an atomic counter file on each invocation).
   - Asserts BOTH tasks succeed AND the wrapper counter equals **1** (second waiter observed the rebuilt untainted artifact under `ShadowFileLock` and skipped duplicate work!).
3. **`m13_shadow_taint_run_hydrate_cli_heals_tainted_target_dir`:**
   - Populates a `target/debug/deps` directory with a non-tainted BwoB stub (backed by live Coordinator CAS) + a real (non-stub) shadow-tainted `.rlib`/`.rmeta` pair + a Cargo-style top-level hardlink `target/debug/lib<name>.rlib`, invokes `shardc::client::hydrate::run_hydrate` (with `config.data_dir` and `config.client.daemon_socket` isolated), and verifies exit code `0`, the non-tainted stub is hydrated, BOTH the `deps/` pair AND the top-level alias `target/debug/lib<name>.rlib` are rebuilt cleanly, and plain `rustc` succeeds against `target/debug/deps`!

### Done When
- On `big-server-vm` under `flock /tmp/mr-big-build.lock`:
  - `cargo test --test m13_shadow_taint_rebuild_e2e -- --nocapture` — 3/3 passed.
  - `cargo test --test m13d_macos_polish_and_dsym_e2e --test m13a_dual_host_proc_macro_e2e --test m13b2_darwin_macho_linking_e2e --test m13c_remote_clang_e2e` — all passed.
  - `cargo test --lib -- --skip codegen_plugin_builds_embedded_source_on_local_nightly_if_present` — all passed.
  - `cargo clippy --all-targets -- -D warnings` — 0 warnings.
- **Commit:** `test(m13d): add E2E tests for shadow-tainted lazy local rebuild and concurrency`
