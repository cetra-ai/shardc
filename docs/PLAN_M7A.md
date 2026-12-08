# Plan: Milestone 7a — `OUT_DIR` & Native-Dir Hygiene + Safe Archive Determinism

## Summary

Milestone 7a eliminates redundant C/C++ intermediate and duplicate-archive uploads from Cargo `OUT_DIR` and `-L native=` directories across both tree-bundle and legacy non-bundle input-collection paths, exposes a bounded `MANY_RUSTS_MAX_SOURCE_BYTES` client override, and injects `ZERO_AR_DATE=1` in `many-rusts cargo` for safe BSD/macOS archive determinism. Together, these changes keep large C-sys crates (`libsqlite3-sys`, `zstd-sys`, `ring`, `onig_sys`) remote-eligible within `max_source_bytes`, avoid double-uploading static archives, and prevent local-fallback Warm AC invalidation cascades.

## Prerequisites

- Base commit: `main` at `4d8947d` (includes `docs/DESIGN_COLD_BUILDS.md`).
- Remote build/test host: `precision-5770-vm` (per workspace convention, never run `cargo` locally on `ragnarok`).
- No new external crate dependencies are required.

## Read First

- [docs/DESIGN_COLD_BUILDS.md](../docs/DESIGN_COLD_BUILDS.md) — §3.1, §4 (D1, D2), §6 (Milestone 7a)
- [src/config.rs](../src/config.rs) — `ClientConfig` (lines 17–61), `Config::load_with_env` (lines 152–326)
- [src/tree_bundle.rs](../src/tree_bundle.rs) — `MAX_TREE_BUNDLE_EXTRACT_BYTES` (line 16), `TreePackExclusions` (lines 23–31), `dir_filter_allows` & `walk_tree_items` (lines 521–626), `fingerprint_directory` & `pack_directory` (lines 670–840)
- [src/client/daemon.rs](../src/client/daemon.rs) — `TreeBundleCache::exclusions_hash` (lines 849–862)
- [src/client/collect.rs](../src/client/collect.rs) — `walk_source_tree` & `walk_source_tree_pending` (lines 283–436), `collect_cargo_inputs*` (lines 470–1052)
- [src/client/wrap.rs](../src/client/wrap.rs) — `collect_cargo_inputs*` call sites (lines 1487, 2050, 3793)
- [src/client/cargo_cmd.rs](../src/client/cargo_cmd.rs) — `run_cargo` (lines 347–450)

## What It Is, and What It Is Not

**What works when done:**
- `ClientConfig` supports `out_dir_hygiene` (default `true`, env `MANY_RUSTS_OUT_DIR_HYGIENE`), `deterministic_build_scripts` (default `true`, env `MANY_RUSTS_DETERMINISTIC_BUILD_SCRIPTS`), and env `MANY_RUSTS_MAX_SOURCE_BYTES` validated `<= MAX_TREE_BUNDLE_EXTRACT_BYTES` (`256 MiB`).
- Both tree-bundle (`pack_directory` / `fingerprint_directory` / `TreeBundleCache`) and legacy non-bundle (`walk_source_tree` / `walk_source_tree_pending`) `OUT_DIR` collection uniformly skip `CMakeFiles/` directories (unless an ancestor of an explicit CLI keep-path), skip `*.o`, `*.obj`, `*.d`, `*.dep`, `*.pdb` files and symlinks (unless in `keep_rel_paths`), and deduplicate direct-child `*.a`/`*.lib` files and symlinks inside any `native_search_dirs` directory equal to or beneath `OUT_DIR` (unless in `keep_rel_paths`), without counting excluded files toward `max_source_bytes`.
- `native_search_dirs` collection narrows `.o` sweeping to verbatim (`-l static:+verbatim=...`) and CLI-referenced files when `out_dir_hygiene` is enabled (retaining legacy `a | o | lib` sweeping when `out_dir_hygiene = false`).
- `many-rusts cargo` sets `ZERO_AR_DATE=1` when `deterministic_build_scripts` is `true`, `disable` is `false`, and `ZERO_AR_DATE` is unset in the caller's environment.
- Existing compile-error fallback (`src/client/rewrite.rs`) transparently falls back locally if a crate `include_bytes!`-references a filtered `OUT_DIR` intermediate.

**What is out of scope:**
- Speed-weighted remote worker ranking and unit-normalized crate timings → **M7b**.
- Streaming CAS transfers, file-backed UDS, cut-through relay, direct worker fetch → **M7c-1 / M7c-2 / M7c-3**.
- Cross-arch LLVM bitcode CGU sharding → **M7e-0 / M7e-1 / M7e-2**.
- Global `SOURCE_DATE_EPOCH`, `ARFLAGS`, or `CFLAGS`/`CXXFLAGS` injection (explicitly rejected by D2).

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| **D1** | Uniformly exclude C intermediates (`CMakeFiles/`, `*.o`, `*.obj`, `*.d`, `*.dep`, `*.pdb`) from `OUT_DIR` across bundle and non-bundle paths, narrow `native/` `.o` collection to verbatim/CLI-referenced files, and deduplicate `*.a`/`*.lib` directly inside any native search dir at/beneath `OUT_DIR`. |
| **D2** | Inject only `ZERO_AR_DATE=1` (opt-out via `deterministic_build_scripts = true`) in `many-rusts cargo`; never inject `SOURCE_DATE_EPOCH`, `ARFLAGS`, or `CFLAGS`/`CXXFLAGS`. |

User answers recorded in `docs/DESIGN_COLD_BUILDS.md` §5: M7a approved without modification.

## Versions

No new dependencies are added in Milestone 7a.

## Phase Dependency Graph

```text
  Phase 7a.1 (src/config.rs)
         │
         ├──────────────────────────┐
         │                          ▼
  Phase 7a.2 (src/tree_bundle.rs,   Phase 7a.3 (src/client/collect.rs,
   src/client/daemon.rs, +          src/client/wrap.rs,
   struct literal updates) ───────► src/client/cargo_cmd.rs)
                                            │
                                            ▼
                                    Phase 7a.4 (tests/m7a_out_dir_hygiene_e2e.rs)
```

- **Parallelizable:** Phase 7a.1 and Phase 7a.2 have completely disjoint **Edit** lists and may run in parallel from the same base commit.
- **Sequential after merge of 7a.1 + 7a.2:** Phase 7a.3 depends on both 7a.1 (`ClientConfig` fields) and 7a.2 (`TreePackExclusions` fields + `tree_dir_allowed` / `tree_entry_allowed`).
- **Sequential after 7a.3:** Phase 7a.4 exercises the complete end-to-end flow.

---

## Phase 7a.1 — Client Config Toggles & Bounded `max_source_bytes` Env Override

### Goal
Add `out_dir_hygiene` and `deterministic_build_scripts` client config options, wire `MANY_RUSTS_OUT_DIR_HYGIENE`, `MANY_RUSTS_DETERMINISTIC_BUILD_SCRIPTS`, and `MANY_RUSTS_MAX_SOURCE_BYTES` env overrides, and validate `client.max_source_bytes <= MAX_TREE_BUNDLE_EXTRACT_BYTES`.

### Edit
- `src/config.rs`

### Contracts

In `src/config.rs`, extend `ClientConfig` (keep `#[serde(default)]`):
```rust
#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
#[serde(default)]
pub struct ClientConfig {
    pub coordinator_url: String,
    pub no_cache: bool,
    pub disable: bool,
    pub colocated_worker: bool,
    pub max_source_bytes: u64,
    pub max_cargo_jobs: u32,
    pub max_local_jobs: Option<u32>,
    pub speculative_hedge_delay_ms: u64,
    pub daemon_idle_timeout_secs: u64,
    pub daemon_socket: Option<PathBuf>,
    pub exclude_crates: Vec<String>,
    pub forward_env: Vec<String>,
    pub cgu_sharding: bool,
    pub bwob: Option<bool>,
    pub bwob_local_overflow: bool,
    pub bwob_max_local_hydrate_bytes: u64,
    pub bwob_max_external_static_bytes: u64,
    pub out_dir_hygiene: bool,
    pub deterministic_build_scripts: bool,
}
```

Defaults in `impl Default for ClientConfig`:
- `out_dir_hygiene: true`
- `deterministic_build_scripts: true`

Environment overrides in `Config::load_with_env`:
- `MANY_RUSTS_MAX_SOURCE_BYTES` → `parse_env_int("MANY_RUSTS_MAX_SOURCE_BYTES", &val)?` → `config.client.max_source_bytes`
- `MANY_RUSTS_OUT_DIR_HYGIENE` → `parse_env_bool("MANY_RUSTS_OUT_DIR_HYGIENE", &val)?` → `config.client.out_dir_hygiene`
- `MANY_RUSTS_DETERMINISTIC_BUILD_SCRIPTS` → `parse_env_bool("MANY_RUSTS_DETERMINISTIC_BUILD_SCRIPTS", &val)?` → `config.client.deterministic_build_scripts`

Validation in `Config::load_with_env` (alongside the existing `anyhow::ensure!` checks at lines 310–324):
```rust
anyhow::ensure!(
    config.client.max_source_bytes <= crate::tree_bundle::MAX_TREE_BUNDLE_EXTRACT_BYTES,
    "client.max_source_bytes ({}) exceeds tree-bundle worker extraction limit ({})",
    config.client.max_source_bytes,
    crate::tree_bundle::MAX_TREE_BUNDLE_EXTRACT_BYTES
);
```

### Steps
1. Add `pub out_dir_hygiene: bool` and `pub deterministic_build_scripts: bool` to `ClientConfig` and set both to `true` in `ClientConfig::default()`.
2. In `Config::load_with_env`, parse `MANY_RUSTS_MAX_SOURCE_BYTES` (via `parse_env_int`), `MANY_RUSTS_OUT_DIR_HYGIENE` (via `parse_env_bool`), and `MANY_RUSTS_DETERMINISTIC_BUILD_SCRIPTS` (via `parse_env_bool`).
3. In `Config::load_with_env`'s trailing validation block, enforce `config.client.max_source_bytes <= crate::tree_bundle::MAX_TREE_BUNDLE_EXTRACT_BYTES`. (Note: `0` remains allowed as a valid `u64` if explicitly configured; values strictly greater than `256 * 1024 * 1024` return an error from both TOML and env.)
4. Add unit tests in `src/config.rs` covering defaults, TOML overrides, env overrides, invalid values, and boundary validation.

### Tests
- `config_m7a_out_dir_hygiene_and_deterministic_build_scripts_defaults_toml_and_env`:
  - `Config::default()` has `out_dir_hygiene == true` and `deterministic_build_scripts == true`.
  - TOML `[client]` setting both to `false` parses cleanly.
  - Env vars `MANY_RUSTS_OUT_DIR_HYGIENE=1` and `MANY_RUSTS_DETERMINISTIC_BUILD_SCRIPTS=true` override TOML `false`.
  - Empty string `""` parses as `Ok(false)` (matching `parse_env_bool`).
  - Invalid bool values (`"maybe"`, `"2"`) return `Err`.
- `config_max_source_bytes_env_override_and_extract_limit_validation`:
  - `MANY_RUSTS_MAX_SOURCE_BYTES` overrides both default (`64 MiB`) and TOML value.
  - Exact boundary `268435456` (`MAX_TREE_BUNDLE_EXTRACT_BYTES = 256 MiB`) succeeds via both TOML and env.
  - `268435457` (`MAX_TREE_BUNDLE_EXTRACT_BYTES + 1`) fails via both TOML and env.
  - Invalid integers (`"abc"`, `"-1"`, `""`) fail via env.

### Done When
- `cargo test --lib config::tests` passes.
- `cargo clippy --all-targets -- -D warnings` passes.

### Commit
`feat(m7a): add out_dir_hygiene, deterministic_build_scripts, and bounded max_source_bytes config`

---

## Phase 7a.2 — `TreePackExclusions` Hygiene Filtering & Cache-Key Hashing

### Goal
Extend `TreePackExclusions` with `OUT_DIR` hygiene, direct-child archive deduplication, and explicit keep-path fields; expose shared directory/entry predicates from `src/tree_bundle.rs`; update `TreeBundleCache::exclusions_hash` and all existing struct literals.

### Edit
- `src/tree_bundle.rs`
- `src/client/daemon.rs`
- `src/client/collect.rs`
- `src/coordinator/crates_io.rs`
- `src/coordinator/service.rs`
- `tests/m6a1_tree_bundles_e2e.rs`
- `tests/m6a2_crates_io_fetch_e2e.rs`

### Contracts

In `src/tree_bundle.rs`:
```rust
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct TreePackExclusions {
    /// Skip `.git`, `node_modules`, `.venv` at any depth, plus depth-1 `target`.
    pub skip_standard_dirs: bool,
    /// Skip depth-1 `.cargo-checksum.json` and `.cargo-ok` regular files.
    pub skip_cargo_markers: bool,
    /// Sorted, deduplicated lexically normalized absolute directory paths to prune.
    pub excluded_abs_dirs: Vec<PathBuf>,
    /// Skip C/C++ build intermediates (`CMakeFiles/` dirs, `*.o`, `*.obj`, `*.d`, `*.dep`, `*.pdb`)
    /// unless explicitly listed in `keep_rel_paths`.
    pub out_dir_hygiene: bool,
    /// Sorted, deduplicated `/`-separated relative directory paths within the root (`""` for root)
    /// whose *direct-child* `*.a` and `*.lib` entries are skipped unless in `keep_rel_paths`.
    pub dedup_archive_rel_dirs: Vec<String>,
    /// Sorted, deduplicated `/`-separated relative file paths within the root that must never
    /// be excluded by `out_dir_hygiene` or `dedup_archive_rel_dirs`.
    pub keep_rel_paths: Vec<String>,
}
```

Shared `pub(crate)` predicates in `src/tree_bundle.rs` (used by `walk_tree_items` here and by `walk_source_tree` / `walk_source_tree_pending` in Phase 7a.3):
```rust
pub(crate) fn tree_dir_allowed(
    root_norm: &Path,
    e: &DirEntry,
    exclusions: &TreePackExclusions,
) -> bool {
    if e.depth() > 0 && e.file_type().is_dir() {
        let name = e.file_name();
        if exclusions.skip_standard_dirs
            && (name == ".git"
                || name == "node_modules"
                || name == ".venv"
                || (e.depth() == 1 && name == "target"))
        {
            return false;
        }
        if !exclusions.excluded_abs_dirs.is_empty() {
            let dir_norm = lexical_normalize(e.path());
            if exclusions.excluded_abs_dirs.contains(&dir_norm) {
                return false;
            }
        }
        if exclusions.out_dir_hygiene
            && name == "CMakeFiles"
            && let Ok(rel_path) = e.path().strip_prefix(root_norm)
            && let Some(rel_dir) = all_normal_components(rel_path)
        {
            let prefix = format!("{rel_dir}/");
            let has_keep_descendant = exclusions
                .keep_rel_paths
                .iter()
                .any(|k| k == &rel_dir || k.starts_with(&prefix));
            if !has_keep_descendant {
                return false;
            }
        }
    }
    true
}

pub(crate) fn tree_entry_allowed(
    rel_str: &str,
    depth: usize,
    is_file: bool,
    exclusions: &TreePackExclusions,
) -> bool {
    if exclusions.skip_cargo_markers && depth == 1 && is_file {
        let file_name = rel_str.rsplit('/').next().unwrap_or(rel_str);
        if matches!(file_name, ".cargo-checksum.json" | ".cargo-ok") {
            return false;
        }
    }
    if !exclusions.out_dir_hygiene && exclusions.dedup_archive_rel_dirs.is_empty() {
        return true;
    }
    if exclusions.keep_rel_paths.iter().any(|k| k == rel_str) {
        return true;
    }
    let ext = Path::new(rel_str).extension().and_then(|e| e.to_str());
    if exclusions.out_dir_hygiene && matches!(ext, Some("o" | "obj" | "d" | "dep" | "pdb")) {
        return false;
    }
    if !exclusions.dedup_archive_rel_dirs.is_empty() && matches!(ext, Some("a" | "lib")) {
        let parent_dir = rel_str.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
        if exclusions
            .dedup_archive_rel_dirs
            .iter()
            .any(|d| d == parent_dir)
        {
            return false;
        }
    }
    true
}
```

In `src/client/daemon.rs`, `TreeBundleCache::exclusions_hash`:
```rust
    fn exclusions_hash(exclusions: &TreePackExclusions) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(&[
            u8::from(exclusions.skip_standard_dirs),
            u8::from(exclusions.skip_cargo_markers),
            u8::from(exclusions.out_dir_hygiene),
        ]);
        h.update(&(exclusions.excluded_abs_dirs.len() as u64).to_le_bytes());
        for dir in &exclusions.excluded_abs_dirs {
            let raw = dir.as_os_str().as_encoded_bytes();
            h.update(&(raw.len() as u64).to_le_bytes());
            h.update(raw);
        }
        let mut dedup_dirs: Vec<&str> = exclusions
            .dedup_archive_rel_dirs
            .iter()
            .map(String::as_str)
            .collect();
        dedup_dirs.sort_unstable();
        dedup_dirs.dedup();
        h.update(&(dedup_dirs.len() as u64).to_le_bytes());
        for dir in dedup_dirs {
            h.update(&(dir.len() as u64).to_le_bytes());
            h.update(dir.as_bytes());
        }
        let mut keep_paths: Vec<&str> = exclusions
            .keep_rel_paths
            .iter()
            .map(String::as_str)
            .collect();
        keep_paths.sort_unstable();
        keep_paths.dedup();
        h.update(&(keep_paths.len() as u64).to_le_bytes());
        for path in keep_paths {
            h.update(&(path.len() as u64).to_le_bytes());
            h.update(path.as_bytes());
        }
        *h.finalize().as_bytes()
    }
```

### Steps
1. Update `TreePackExclusions` in `src/tree_bundle.rs` with `#[derive(Default)]`, `#[serde(default)]`, and the 3 new fields.
2. Replace `dir_filter_allows` with `pub(crate) fn tree_dir_allowed` and add `pub(crate) fn tree_entry_allowed` in `src/tree_bundle.rs`.
3. Update `walk_tree_items` in `src/tree_bundle.rs`:
   - Pass `|e| tree_dir_allowed(&root_norm, e, exclusions)` to `.filter_entry(...)`.
   - Remove the inline `skip_cargo_markers` check (now handled by `tree_entry_allowed`) and call `if !tree_entry_allowed(&rel_str, entry.depth(), ft.is_file(), exclusions) { continue; }` immediately after computing `rel_str` (before `entry.metadata()`, symlink target resolution, `track_rel_path`, and `on_item`, so filtered entries never count toward `max_file_bytes`, `entry_count`, or `fingerprint_directory`).
4. Update `TreeBundleCache::exclusions_hash` in `src/client/daemon.rs` to hash `out_dir_hygiene`, `dedup_archive_rel_dirs`, and `keep_rel_paths` as specified above.
5. Update all existing `TreePackExclusions { ... }` struct literals to add `..Default::default()` in:
   - `src/tree_bundle.rs` (3 test sites)
   - `src/client/daemon.rs` (3 test sites)
   - `src/client/collect.rs` (3 sites: `build_manifest_tree_exclusions` and the 2 `out_exclusions` sites)
   - `src/coordinator/crates_io.rs` (1 test site)
   - `src/coordinator/service.rs` (1 test site)
   - `tests/m6a1_tree_bundles_e2e.rs` (1 test site)
   - `tests/m6a2_crates_io_fetch_e2e.rs` (1 test site)
6. Add unit tests in `src/tree_bundle.rs` and `src/client/daemon.rs`.

### Tests
- In `src/tree_bundle.rs`:
  - `pack_and_fingerprint_out_dir_hygiene_filters_intermediates_and_honors_keep_paths`:
    - Root contains `gen.rs`, `foo.o`, `bar.obj`, `baz.d`, `qux.dep`, `dbg.pdb`, `link_to_obj.o` (symlink to `gen.rs`), `CMakeFiles/a.o`, `CMakeFiles/meta.txt`, `sub/CMakeFiles/keep.o`, `sub/CMakeFiles/drop.o`, `sub/CMakeFiles/drop.txt`, `keep_root.o`.
    - With `out_dir_hygiene = true` and `keep_rel_paths = ["keep_root.o", "sub/CMakeFiles/keep.o"]`:
      - Included: `gen.rs`, `keep_root.o`, `sub/CMakeFiles/keep.o`, `sub/CMakeFiles/drop.txt` (non-intermediate sibling inside kept `CMakeFiles/` ancestor).
      - Excluded: `foo.o`, `bar.obj`, `baz.d`, `qux.dep`, `dbg.pdb`, `link_to_obj.o`, `CMakeFiles/a.o`, `CMakeFiles/meta.txt`, `sub/CMakeFiles/drop.o`.
    - Oversized excluded file (`huge.o` > `max_file_bytes`) does NOT fail `pack_directory` or `fingerprint_directory` budget checks.
    - With `out_dir_hygiene = false`, all intermediates and `CMakeFiles/` are included.
  - `pack_directory_dedup_archive_rel_dirs_is_direct_child_only_and_honors_keep_paths`:
    - Root contains `libroot.a`, `root.lib`, `symlink_root.a` (symlink to `gen.rs`), `keep.a`, `build/libsub.a`, `build/nested/libdeep.a`, `other/libother.a`, `gen.rs`.
    - With `dedup_archive_rel_dirs = ["", "build"]` and `keep_rel_paths = ["keep.a"]`:
      - Excluded: `libroot.a`, `root.lib`, `symlink_root.a`, `build/libsub.a`.
      - Included: `gen.rs`, `keep.a`, `build/nested/libdeep.a` (not direct child of `build`), `other/libother.a`.
- In `src/client/daemon.rs`:
  - `tree_bundle_cache_exclusions_hash_distinguishes_hygiene_fields`:
    - Backdate test file mtimes `10s` in the past so `is_racy` is `false` and `meta_cache` is populated/hit.
    - Changing `out_dir_hygiene`, `dedup_archive_rel_dirs`, or `keep_rel_paths` yields distinct hashes and distinct `TreeBundleCache` meta entries (no stale hit when toggling hygiene on the same directory).
    - Reordering elements in `dedup_archive_rel_dirs` or `keep_rel_paths` produces the same hash.

### Done When
- `cargo test --lib tree_bundle::tests` passes.
- `cargo test --lib client::daemon::tests` passes.
- `cargo clippy --all-targets -- -D warnings` passes.

### Commit
`feat(m7a): add OUT_DIR hygiene and direct-child archive dedup to TreePackExclusions`

---

## Phase 7a.3 — Wire Uniform `OUT_DIR` & Native-Dir Hygiene + `ZERO_AR_DATE=1`

### Goal
Wire `out_dir_hygiene` uniformly into both bundle and legacy non-bundle `OUT_DIR` collection, narrow `native_search_dirs` `.o` sweeping to verbatim/CLI-referenced files, plumb `config.client.out_dir_hygiene` from `wrap.rs`, and inject `ZERO_AR_DATE=1` in `run_cargo` when `deterministic_build_scripts` is enabled and unset.

### Edit
- `src/client/collect.rs`
- `src/client/wrap.rs`
- `src/client/cargo_cmd.rs`

### Contracts

In `src/client/collect.rs`:
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CollectOptions {
    pub use_tree_bundles: bool,
    pub out_dir_hygiene: bool,
}

impl Default for CollectOptions {
    fn default() -> Self {
        Self {
            use_tree_bundles: false,
            out_dir_hygiene: true,
        }
    }
}
```

Public entrypoints in `src/client/collect.rs`:
- `pub fn collect_cargo_inputs_with_options(classified: &ClassifiedRemote, resolved_deps: &ResolvedDeps, manifest_dir: Option<&Path>, out_dir_env: Option<&Path>, max_source_bytes: u64, options: CollectOptions) -> Option<CollectedCargoInputs>`
- `pub async fn collect_cargo_inputs_with_daemon_options(classified: &ClassifiedRemote, resolved_deps: &ResolvedDeps, manifest_dir: Option<&Path>, out_dir_env: Option<&Path>, max_source_bytes: u64, daemon: &DaemonClient, options: CollectOptions) -> Option<CollectedCargoInputs>`
- Existing `collect_cargo_inputs`, `collect_cargo_inputs_with_mode`, `collect_cargo_inputs_with_daemon`, and `collect_cargo_inputs_with_daemon_mode` remain as forwarding wrappers with `out_dir_hygiene: true`.

Helper functions in `src/client/collect.rs`:
1. `fn iter_cli_path_tokens(normalized_args: &[String]) -> Vec<&str>`:
   - Iterates `normalized_args` with index `i`:
     - If `arg == "--remap-path-prefix"`: `i += 2; continue;`
     - If `arg.starts_with("--remap-path-prefix=")`: `i += 1; continue;`
     - Handle `-C` / `--codegen` followed by value `val` (two-arg form, incrementing `i += 2; continue;`) or `-C<val>` / `--codegen=<val>` (one-arg form, incrementing `i += 1; continue;`):
       - Split `val` on first `'='` into `(raw_key, rhs)`:
       - Normalize key via `raw_key.replace('_', "-")`:
         - Define a helper `push_link_tok(tok, out)`: push `tok`; if `let Some(wl) = tok.strip_prefix("-Wl,")`, split `wl` on `','` and for each part push the part and (if it contains `'='`) the substring after its first `'='`; else if `tok` contains `'='`, push the substring after the first `'='`.
         - If key == `"link-args"`, for each whitespace-separated token `w` of `rhs`, call `push_link_tok(w, &mut out)`.
         - Else if `rhs` is `Some(v)`, call `push_link_tok(v, &mut out)`.
     - For all other args: push `arg`, and if `arg` contains `'='`, also push the substring after the first `'='`; increment `i += 1`.
2. `fn build_out_dir_tree_exclusions(odir_norm: &Path, classified: &ClassifiedRemote, out_dir_hygiene: bool) -> crate::tree_bundle::TreePackExclusions`:
   - If `!out_dir_hygiene`, return `TreePackExclusions::default()`.
   - Compute `odir_canon = fs::canonicalize(odir_norm).ok()`.
   - `dedup_archive_rel_dirs`: for each `dir` in `&classified.native_search_dirs`:
     - Compute `dir_norm = lexical_normalize(&dir.path)`.
     - Compute `rel_opt: Option<PathBuf>` as `dir_norm.strip_prefix(odir_norm).ok().map(Path::to_path_buf)`, falling back when `None` and `let Some(ref odir_c) = odir_canon` to `fs::canonicalize(&dir.path).ok().and_then(|c| c.strip_prefix(odir_c).ok().map(Path::to_path_buf))`.
     - If `Some(rel)`:
       - If `rel.as_os_str().is_empty()` → push `String::new()`.
       - Else if `let Some(rel_str) = all_normal_components(&rel)` → push `rel_str`.
   - `keep_rel_paths`:
     - Canonical prefix string: `let canon_out_prefix = format!("{}/out/", crate::proto::CANONICAL_PREFIX);`
     - For each token `tok` from `iter_cli_path_tokens(&classified.normalized_args)`:
       - If `let Some(rest) = tok.strip_prefix(&canon_out_prefix)`:
         - Normalize relative path via `lexical_normalize(Path::new(rest))`; if `all_normal_components` returns `Some(s)` and `!s.is_empty()`, push `s`.
       - Else if `Path::new(tok).is_absolute()`:
         - Let `tok_norm = lexical_normalize(Path::new(tok))`.
         - Compute `rel_opt: Option<PathBuf>` as `tok_norm.strip_prefix(odir_norm).ok().map(Path::to_path_buf)`, falling back when `None` and `let Some(ref odir_c) = odir_canon` to `tok_norm.strip_prefix(odir_c).ok().map(Path::to_path_buf).or_else(|| fs::canonicalize(&tok_norm).ok().and_then(|c| c.strip_prefix(odir_c).ok().map(Path::to_path_buf)))`.
         - If matched with non-empty `all_normal_components`, push it.
     - Also check `classified.input_rs_abs`: if `classified.input_rs_abs.strip_prefix(odir_norm)` succeeds with non-empty `all_normal_components`, push it.
   - Sort and deduplicate `dedup_archive_rel_dirs` and `keep_rel_paths`.
   - Return `TreePackExclusions { out_dir_hygiene: true, dedup_archive_rel_dirs, keep_rel_paths, ..Default::default() }`.
3. `fn extract_native_dir_cli_referenced_files(dir: &crate::client::classify::SearchDir, classified: &ClassifiedRemote) -> HashSet<String>`:
   - Compute `dir_norm = lexical_normalize(&dir.path)`, `dir_canon = fs::canonicalize(&dir.path).ok()`, and `canon_native_prefix = format!("{}/native/{}/", crate::proto::CANONICAL_PREFIX, dir.idx)`.
   - For each token `tok` from `iter_cli_path_tokens(&classified.normalized_args)`:
     - If `let Some(rest) = tok.strip_prefix(&canon_native_prefix)` and `!rest.is_empty()` and `!rest.contains('/')`: insert `rest.to_string()`.
     - Else if `Path::new(tok).is_absolute()`:
       - Let `tok_norm = lexical_normalize(Path::new(tok))`.
       - Check `tok_norm.strip_prefix(&dir_norm)` (or `dir_canon` fallback, including canonicalizing `tok_norm` if needed); if the stripped relative path has exactly 1 normal UTF-8 component (a direct child filename), insert it.
   - Return the `HashSet<String>`.

In `src/client/cargo_cmd.rs`:
```rust
fn should_inject_zero_ar_date(
    deterministic_build_scripts: bool,
    existing_zero_ar_date: Option<&std::ffi::OsStr>,
) -> bool {
    deterministic_build_scripts && existing_zero_ar_date.is_none()
}
```

### Steps
1. In `src/client/collect.rs`:
   - Add `CollectOptions`, `collect_cargo_inputs_with_options`, `collect_cargo_inputs_with_daemon_options`, and keep the 4 existing public functions forwarding with `out_dir_hygiene: true`.
   - Add `iter_cli_path_tokens`, `build_out_dir_tree_exclusions`, and `extract_native_dir_cli_referenced_files`.
   - Extend `walk_source_tree` and `walk_source_tree_pending` with an `entry_exclusions: Option<&crate::tree_bundle::TreePackExclusions>` parameter:
     - Pass `None` for the `"src"` walk.
     - For the `"out"` walk, build `out_exclusions = build_out_dir_tree_exclusions(odir, classified, options.out_dir_hygiene)` ONCE before the `if bundle_dirs { ... } else { ... }` branch:
       - In the `bundle_dirs` branch, pass `&out_exclusions` to `pack_directory` / `daemon.pack_tree_bundle` and store `out_exclusions` in `TreeBundleSpec`.
       - In the non-bundle `else` branch, pass `|e| crate::tree_bundle::tree_dir_allowed(odir, e, &out_exclusions)` as `filter_fn` and `Some(&out_exclusions)` as `entry_exclusions`.
       - Inside `walk_source_tree` and `walk_source_tree_pending`, immediately after `let Some(rel_str) = all_normal_components(rel_path) else { continue; };`, check `if let Some(ex) = entry_exclusions && !crate::tree_bundle::tree_entry_allowed(&rel_str, entry.depth(), ft.is_file(), ex) { continue; }` (before `entry.metadata()` and `source_bytes` accounting!).
   - In both `collect_cargo_inputs_with_options` and `collect_cargo_inputs_with_daemon_options`, in the `for dir in &classified.native_search_dirs` loop:
     - Compute `let cli_ref_files = if options.out_dir_hygiene { extract_native_dir_cli_referenced_files(dir, classified) } else { HashSet::new() };` before iterating entries.
     - Replace:
       ```rust
       let is_archive_ext = if options.out_dir_hygiene {
           matches!(ext, Some("a" | "lib"))
       } else {
           matches!(ext, Some("a" | "o" | "lib"))
       };
       let is_verbatim = classified
           .verbatim_static_files
           .iter()
           .any(|v| v == &filename);
       let is_cli_ref = options.out_dir_hygiene && cli_ref_files.contains(&filename);
       if !is_archive_ext && !is_verbatim && !is_cli_ref {
           continue;
       }
       ```
2. In `src/client/wrap.rs`:
   - In the top-level `use crate::client::collect::{...};` (line 23–26), replace `collect_cargo_inputs, collect_cargo_inputs_with_daemon_mode` with `CollectOptions, collect_cargo_inputs_with_daemon_options, collect_cargo_inputs_with_options` (so there are zero unused top-level imports under non-test `--lib`/`--bin` builds), and import `collect_cargo_inputs` inside `#[cfg(test)] mod tests` (or qualify the two existing test call sites at lines 5908 and 5947 as `crate::client::collect::collect_cargo_inputs`).
   - Update all 3 production call sites:
     - Line ~1487 (`wrap_rustc` daemon path): call `collect_cargo_inputs_with_daemon_options(..., CollectOptions { use_tree_bundles: use_bundles_this_attempt, out_dir_hygiene: config.client.out_dir_hygiene })`.
     - Line ~2050 (`wrap_rustc` direct non-daemon path): call `collect_cargo_inputs_with_options(..., CollectOptions { use_tree_bundles: false, out_dir_hygiene: config.client.out_dir_hygiene })`.
     - Line ~3793 (`ShardableLocalLink` path): call `collect_cargo_inputs_with_daemon_options(..., CollectOptions { use_tree_bundles: use_bundles_this_attempt, out_dir_hygiene: config.client.out_dir_hygiene })`.
3. In `src/client/cargo_cmd.rs`:
   - Add `should_inject_zero_ar_date`.
   - In `run_cargo` (right after `CARGO_INCREMENTAL=0`, inside the non-disabled branch), add:
     ```rust
     if should_inject_zero_ar_date(
         config.client.deterministic_build_scripts,
         std::env::var_os("ZERO_AR_DATE").as_deref(),
     ) {
         cmd.env("ZERO_AR_DATE", "1");
     }
     ```
4. Add comprehensive unit tests in `src/client/collect.rs` and `src/client/cargo_cmd.rs`.

### Tests
- In `src/client/collect.rs`:
  - `collect_out_dir_hygiene_filters_intermediates_and_dedups_native_archives_both_modes`:
    - Exercises BOTH `use_tree_bundles = true` and `use_tree_bundles = false` (and `collect_cargo_inputs_with_daemon_options` for parity):
    - `OUT_DIR` contains `gen.rs`, `huge.o` (exceeding `max_source_bytes`), `dep.d`, `CMakeFiles/tmp.o`, `libfoo.a`, `build/libsub.a`, `build/deep/libdeep.a`, `extra.o` (referenced via `-C link-arg=<OUT_DIR>/extra.o`), and a `--remap-path-prefix=<OUT_DIR>/remapped.o=/r` (must NOT keep `remapped.o`).
    - `-L native=<OUT_DIR>` and `-L native=<OUT_DIR>/build`.
    - Asserts:
      - Collection succeeds within a tight `max_source_bytes` (proving `huge.o` and deduplicated `libfoo.a`/`libsub.a` are excluded from the source budget).
      - `out` bundle / `out/...` entries contain `gen.rs`, `extra.o`, `build/deep/libdeep.a` — and do NOT contain `huge.o`, `dep.d`, `CMakeFiles/...`, `libfoo.a`, `build/libsub.a`, `remapped.o`.
      - `native/0/` contains `libfoo.a` and `extra.o` (CLI-referenced), and does NOT contain `huge.o`.
      - `native/1/` contains `libsub.a`.
  - `collect_out_dir_hygiene_disabled_restores_legacy_behavior`:
    - With `out_dir_hygiene = false`, `huge.o` causes budget exhaustion (`None`), and under a large budget `OUT_DIR` keeps `*.o`/`CMakeFiles/`/`libfoo.a` and `native/0/` sweeps `*.o`.
  - `collect_out_dir_hygiene_handles_symlinked_native_dir_alias`:
    - Place a symlink alias inside `cargo_target_dir` (e.g., `target_dir/sym_out -> out_dir`) and pass `-L native=<target_dir>/sym_out/build` with `cargo_target_dir = Some(&target_dir)` so `classify_rustc_args` lexically accepts it into `classified.native_search_dirs` while `dir_norm.strip_prefix(odir_norm)` fails and exercises the `fs::canonicalize` fallback, matching `"build"` in `dedup_archive_rel_dirs` so `build/libsub.a` is not duplicated.
  - `collect_native_dir_keeps_verbatim_dot_o_under_hygiene`:
    - `-l static:+verbatim=custom.o` keeps `native/0/custom.o` while skipping unreferenced `stray.o` in the same native dir.
- In `src/client/cargo_cmd.rs`:
  - `should_inject_zero_ar_date_respects_toggle_and_existing_env`:
    - `(true, None) => true`
    - `(true, Some("0")) => false`
    - `(true, Some("")) => false` (caller explicitly set empty string — respect caller's env var!)
    - `(false, None) => false`

### Done When
- `cargo test --lib client::collect::tests` passes.
- `cargo test --lib client::cargo_cmd::tests` passes.
- `cargo test --lib client::wrap::tests` passes.
- `cargo clippy --all-targets -- -D warnings` passes.

### Commit
`feat(m7a): wire uniform OUT_DIR/native-dir hygiene and ZERO_AR_DATE=1 injection`

---

## Phase 7a.4 — End-to-End Tests for Milestone 7a

### Goal
Add end-to-end integration tests verifying remote C-sys-like `OUT_DIR` hygiene, archive deduplication, `include_bytes!` automatic local fallback, `-l static:+verbatim=*.o` remote compilation, `MANY_RUSTS_OUT_DIR_HYGIENE=0` opt-out, and `many-rusts cargo` `ZERO_AR_DATE=1` behavior.

### Edit
- `tests/m7a_out_dir_hygiene_e2e.rs`

### Steps
1. Create `tests/m7a_out_dir_hygiene_e2e.rs` following the harness conventions in `tests/m6a1_tree_bundles_e2e.rs` (sanitizing `MANY_RUSTS_OUT_DIR_HYGIENE`, `MANY_RUSTS_DETERMINISTIC_BUILD_SCRIPTS`, `MANY_RUSTS_MAX_SOURCE_BYTES`, `ZERO_AR_DATE` in `SANITIZED_ENV_VARS`, and shutting down the client daemon in `Drop`).
2. Implement 5 focused E2E tests (reusing a helper that spins up an in-process coordinator + worker with a `CasStore` / worker tree dir so tests can assert exact remote execution counts and extracted tree contents):
   - **Test 1 (`m7a_c_sys_out_dir_hygiene_compiles_remotely_under_tight_budget`)**:
     - Create a crate with a `build.rs` that writes a valid minimal static archive `libm7a.a` (compiled from a tiny C file with `cc` + `ar rcs`, or `rustc --crate-type staticlib` if `cc` is absent — check `cc`/`ar` are available on Linux, as already used in `tests/m6d2_external_libs_e2e.rs:1207-1226`), leaves a `2 MiB` `big_intermediate.o`, `foo.d`, `CMakeFiles/junk.o`, and `gen.rs` in `OUT_DIR`, and emits `cargo:rustc-link-search=native=<OUT_DIR>` + `cargo:rustc-link-lib=static=m7a`.
     - Run `many-rusts cargo build` with `MANY_RUSTS_MAX_SOURCE_BYTES=524288` (`512 KiB`, smaller than the `2 MiB` `big_intermediate.o`).
     - Assert build succeeds, crate compiled **remotely** (Action Cache populated / coordinator job executed), worker's extracted `OUT_DIR` tree contains `gen.rs` and does NOT contain `big_intermediate.o`, `foo.d`, `CMakeFiles`, or `libm7a.a`, and the built library links & passes `cargo test`.
   - **Test 2 (`m7a_include_bytes_filtered_dot_o_falls_back_locally`)**:
     - Create a crate whose `build.rs` writes `OUT_DIR/embedded.o` (small bytes) and whose `src/lib.rs` does `pub const EMBEDDED: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/embedded.o"));`.
     - Run `many-rusts cargo test` with default `out_dir_hygiene = true`.
     - Assert the build and test succeed cleanly (remote attempt sees missing `embedded.o`, existing compile-error fallback retries locally and succeeds).
   - **Test 3 (`m7a_verbatim_dot_o_compiles_remotely_under_hygiene`)**:
     - Create a crate whose `build.rs` compiles a tiny C file (`cc -c -fPIC ... -o <tmp.o>`) and packages it into a valid `ar` static archive named `custom.o` via `ar rcs <OUT_DIR>/custom.o <tmp.o>` (exporting `m7a_verbatim_val() -> i32` returning `42`) while also leaving an unreferenced `2 MiB` `stray.o` in `OUT_DIR`, emitting `cargo:rustc-link-search=native=<OUT_DIR>` and `cargo:rustc-link-lib=static:+verbatim=custom.o`. Because `custom.o` ends in `.o`, `out_dir_hygiene` excludes it from both `OUT_DIR` and extension-based `native_search_dirs` scanning, proving it is collected solely via `is_verbatim`, while `rustc` validly bundles and links the archive.
     - Run `many-rusts cargo test` with `MANY_RUSTS_MAX_SOURCE_BYTES=524288`.
     - Assert the library compiles **remotely** (coordinator executes it, proving `custom.o` was collected via verbatim while `stray.o` was ignored) and the test asserts `m7a_verbatim_val() == 42`.
   - **Test 4 (`m7a_out_dir_hygiene_opt_out_disables_filtering`)**:
     - Using the crate from Test 1 (`2 MiB` `big_intermediate.o`) with `MANY_RUSTS_MAX_SOURCE_BYTES=524288` and `MANY_RUSTS_OUT_DIR_HYGIENE=0`:
     - Assert the build still succeeds via local fallback (0 remote executions for that lib crate because unfiltered `OUT_DIR` exceeds `512 KiB`).
   - **Test 5 (`m7a_cargo_zero_ar_date_injection_and_overrides`)**:
     - Create a tiny crate whose `build.rs` writes `env::var("ZERO_AR_DATE").unwrap_or_else(|_| "UNSET".into())` to the file path specified in `M7A_ZERO_AR_DATE_OUT`.
     - Run `many-rusts cargo check` under 4 env configs (with separate `CARGO_TARGET_DIR`s, output file paths, and `MANY_RUSTS_COORDINATOR` pointed at the in-process test coordinator so tests are hermetic and never contact any external coordinator on `127.0.0.1:9876`):
       1. Default (`ZERO_AR_DATE` unset, `deterministic_build_scripts` default `true`) → `build.rs` observes `"1"`.
       2. Caller sets `ZERO_AR_DATE=0` → `build.rs` observes `"0"`.
       3. `MANY_RUSTS_DETERMINISTIC_BUILD_SCRIPTS=0` (`ZERO_AR_DATE` unset) → `build.rs` observes `"UNSET"`.
       4. `MANY_RUSTS_DISABLE=1` (`ZERO_AR_DATE` unset) → `build.rs` observes `"UNSET"`.

### Done When
- `cargo test --test m7a_out_dir_hygiene_e2e` passes.
- Full test suite `cargo test` passes (all unit + E2E tests, including `m6d2_external_libs_e2e` and `m6a1_tree_bundles_e2e`).
- `cargo clippy --all-targets -- -D warnings` passes.

### Commit
`test(m7a): add end-to-end tests for OUT_DIR hygiene, native-dir narrowing, and ZERO_AR_DATE`
