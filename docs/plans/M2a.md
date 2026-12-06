# Milestone 2a Plan: Full Cargo Wrapper Fidelity (`RUSTC_WRAPPER`)

## Summary

Upgrade `many-rusts` from M1's standalone single-file `rlib` wrapper into a full-fidelity `RUSTC_WRAPPER` capable of remotely compiling real multi-crate Linux Cargo projects (`cargo build`, `cargo build --release`, `cargo check`, `cargo test --no-run`) on stable Rust. Adds `@<file>` response-file expansion, the complete 3-step `rustc` invocation classifier, strict `rustc` environment allowlist + `<OUT_DIR>/../output` `cargo:rustc-env` capture, lock-free path-independent persistent transitive DAG tracking (with real-time local JSON `stderr` artifact interception for Cargo pipelining), multi-root input collection (`CARGO_MANIFEST_DIR`, `OUT_DIR`, indexed `deps/<idx>` and `native/<idx>`), recursive JSON `stderr` & `.d`/`# env-dep:` rewriting with silent `option_env!` mismatch guards, intelligent compile-error local fallback, and real multi-crate Cargo E2E tests.

## Prerequisites

- Milestone 1 complete and verified on `milestone/m1` (`4f49c01`; 43/43 tests passing, 0 warnings).
- Branch `milestone/m2a` checked out in `/home/sebastien/travaux/many-rusts/.claude/worktrees/m1`.

## Read First

- [DESIGN.md](file:///home/sebastien/travaux/many-rusts/.claude/worktrees/m1/docs/DESIGN.md) — §3.2.B (Wrapper Shim, Transitive DAG Tracker, Invocation Classification, Input Collection & Environment, Canonical Path Virtualization, Output Materialization, Fallback Contract), §5 (Milestone 2a).
- Existing code: `Cargo.toml`, `src/client/mod.rs`, `src/client/wrap.rs`, `src/worker/executor.rs`, `src/config.rs`, `src/proto.rs`.

## What It Is, and What It Is Not

- **What works when done:**
  - `RUSTC_WRAPPER=/path/to/many-rusts cargo build` / `cargo build --release` / `cargo check` / `cargo test --no-run` works reliably on real multi-crate Linux Cargo workspaces (including crates with `build.rs` + `OUT_DIR` codegen + `cargo:rustc-env`, `proc-macro` crates compiled locally and invoked by remote `rlib`s, non-incremental `cargo check` on `--crate-type bin`, and local incremental dev builds preserved untouched).
  - Transitive dependencies are tracked cleanly via lock-free per-digest DAG files under `<data_dir>/client/dag/` without scanning `target/deps`.
  - `# env-dep:` verification prevents silent `option_env!` miscompiles and infinite Cargo dirty loops.
  - All existing M1 unit and E2E tests (`tests/m1_e2e.rs`) continue passing unchanged.
- **What is out of scope (deferred to later milestones):**
  - Persistent local client daemon, UDS, racy-mtime file hash cache, probe cache, local CPU semaphore, epoch-based local FIFO jobserver, `Ctrl-C` cancellation, `many-rusts cargo` (`M2b`).
  - Multi-worker scheduling, heartbeat leases, `TryLocal`, worker jobserver, retries, `many-rusts status` enhancements, `--auto-install-toolchains`, LAN benchmarks (`M3`).

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| D1 | `@<file>` literal newline-separated expansion runs recursively **before** hard local-only overrides. |
| D2 | Strict 3-step classifier precedence: Driver+response-file pre-pass → Hard local-only overrides (including `-C incremental=...`) → Metadata-only fast path vs `{lib, rlib}` compiled path. |
| D3 | Lock-free, path-independent DAG records at `<data_dir>/client/dag/<ab>/<cd>/<digest>.json` storing `Vec<DepEntry { filename, digest, artifact_kind }>` (empty `[]` for `proc-macro` `.so` outputs). Local `--json=...artifacts...` runs intercept `stderr` lines to write DAG entries *before* forwarding JSON artifact notifications to Cargo. |
| D4 | Strict `rustc` env allowlist (`CARGO_PKG_*`, `CARGO_CRATE_NAME`, `CARGO_BIN_NAME`, `CARGO_MANIFEST_*`, `CARGO_PRIMARY_PACKAGE`, `CARGO_FEATURE_*`, `CARGO_CFG_*`, `OUT_DIR`, `RUSTC_BOOTSTRAP`) + `<OUT_DIR>/../output` `cargo:rustc-env` key extraction (reading live client env, checking `OUT_DIR` before `CARGO_MANIFEST_DIR`) + `config.client.forward_env`. |
| D5 | External `-L native=<dir>` stripped from `normalized_args` unless bundling `-l static` requires an uncollected archive; `-L dependency=` always mapped to indexed `deps/<idx>/`; unqualified `-L <dir>` split into both `deps/<idx>` and `native/<idx>`. |
| D6 | Recursive JSON `stderr` normalization on Worker and Client; `.d` rewriting + `# env-dep:` verification against client env on Client; intelligent compile-error local fallback (loader/ABI, missing static lib, missing env var set locally, missing out-of-tree/existing-local file). |

## Versions

New dependencies verified via `cargo info` on 2026-12-05 (implementers must report exact resolved versions from `Cargo.lock`):

| Crate | Version | Features | Where | Why |
|---|---|---|---|---|
| `serde_json` | `1.0.154` | default | `[dependencies]` | DAG JSON files, recursive JSON `stderr` rewriting, Cargo artifact interception |
| `glob` | `0.3.4` | default | `[dependencies]` | Expanding `[workspace].members`/`exclude` patterns in root `Cargo.toml` |

## Dependency Graph

```
Phase 1 (Deps, Classifier, @file expansion, Env allowlist)
   │
   ├────────────────────────┐
   ▼                        ▼
Phase 2 (DAG Tracker +     Phase 3 (Path/JSON/.d Rewriter,
 Multi-Root Collector)      Fallback Checks, Worker JSON Norm)
   │                        │
   └───────────┬────────────┘
               ▼
Phase 4 (Wire Full Cargo Wrapper + Local Pipelining Interception in wrap.rs)
   │
   ▼
Phase 5 (Real Multi-Crate Cargo E2E Integration Tests)
```

- **Parallelizable:** Phase 2 (`src/client/dag.rs`, `src/client/collect.rs`) and Phase 3 (`src/client/rewrite.rs`, `src/worker/executor.rs`) have **zero overlapping files** and run in parallel after Phase 1.
- **Files per phase:**
  - Phase 1: `Cargo.toml` (+ `Cargo.lock`), `src/client/mod.rs`, `src/client/classify.rs`, `src/client/env.rs`, `src/client/dag.rs` (stub), `src/client/collect.rs` (stub), `src/client/rewrite.rs` (stub)
  - Phase 2: `src/client/dag.rs`, `src/client/collect.rs`
  - Phase 3: `src/client/rewrite.rs`, `src/worker/executor.rs`
  - Phase 4: `src/client/wrap.rs`
  - Phase 5: `tests/m2a_cargo_e2e.rs`

---

## Phase 1: Dependencies, Complete Classifier, `@<file>` Expansion & Env Allowlist

- **Goal:** Add `serde_json` and `glob`, declare the new `src/client/*` modules, implement recursive `@<file>` expansion and the complete 3-step `rustc` classifier (`src/client/classify.rs`), and implement the strict `rustc` env allowlist + `<OUT_DIR>/../output` `cargo:rustc-env` normalizer (`src/client/env.rs`).
- **Edit:**
  - `Cargo.toml` (and `Cargo.lock`)
  - `src/client/mod.rs`
  - `src/client/classify.rs`
  - `src/client/env.rs`
  - `src/client/dag.rs` (empty stub)
  - `src/client/collect.rs` (empty stub)
  - `src/client/rewrite.rs` (empty stub)

### Contracts

#### `src/client/mod.rs`
```rust
pub mod classify;
pub mod collect;
pub mod dag;
pub mod env;
pub mod rewrite;
pub mod wrap;
```

#### `src/client/classify.rs`
```rust
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectExtern {
    pub arg_idx: usize,       // index in normalized_args where `--extern` value lives (or attached arg)
    pub attached_eq: bool,    // true if `--extern=...`, false if `--extern` `<val>`
    pub prefix_with_eq: String, // e.g. "serde=" or "noprelude:serde="
    pub crate_name: String,
    pub path: PathBuf,        // lexically normalized absolute path on client
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchDir {
    pub path: PathBuf,        // lexically normalized absolute path on client
    pub idx: usize,           // sandbox index (deps/<idx> or native/<idx>)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagLocalContext {
    pub is_proc_macro_crate: bool,
    pub json_artifacts_requested: bool,
    pub direct_extern_paths: Vec<PathBuf>, // all explicit `--extern name=path` files
    pub out_dir: PathBuf,                  // resolved `--out-dir` or `cwd`
}

#[derive(Debug, Clone)]
pub struct ClassifiedRemote {
    pub input_rs_abs: PathBuf,
    pub input_rs_arg_idx: usize,
    pub client_out_dir: PathBuf,
    pub derived_target_root: Option<PathBuf>, // explicit --out-dir's direct parent if provided, else normalized cargo_target_dir_env
    pub cargo_target_dir: Option<PathBuf>,    // normalized cargo_target_dir_env if set
    pub target_triple: Option<String>,
    pub crate_name: Option<String>,
    pub is_metadata_only: bool,
    pub is_proc_macro_crate: bool,
    pub json_artifacts_requested: bool,
    pub direct_externs: Vec<DirectExtern>,
    pub dep_search_dirs: Vec<SearchDir>,    // mapped to /__many_rusts__/deps/<idx>
    pub native_search_dirs: Vec<SearchDir>, // mapped to /__many_rusts__/native/<idx>
    pub verbatim_static_files: Vec<String>, // filenames from `-l static:+verbatim=<name>`
    pub normalized_args: Vec<String>,       // --out-dir normalized/injected before `--`, external -L native stripped, -L rewritten, --remap-path-prefix translated/dropped
}

#[derive(Debug, Clone)]
pub enum Classification {
    RemoteEligible(ClassifiedRemote),
    LocalOnly {
        reason: &'static str,
        dag_ctx: DagLocalContext,
    },
}

pub fn lexical_normalize(path: &Path) -> PathBuf;

pub fn expand_response_files(args: &[String], cwd: &Path) -> Result<Vec<String>, &'static str>;

pub fn classify_rustc_args(
    args: &[String],
    cwd: &Path,
    manifest_dir: Option<&Path>,
    out_dir_env: Option<&Path>,
    cargo_target_dir_env: Option<&Path>,
    exclude_crates: &[String],
) -> Classification;
```

Exact rules in `src/client/classify.rs`:
1. **`expand_response_files`:**
   - Recursively expands any arg starting with `@` (non-empty path after `@`), reading the file relative to `cwd` via `contents.lines()` (literal newline-separated lines, handling `\r\n` and `\n`, no shell unquoting, matching `rustc`).
   - Max recursion depth 16 and cycle detection via a DFS active-ancestor stack (push path before recursing, pop after, so repeating the same `@common.rsp` sequentially is valid while cycles fail) → returns `Err("response file cycle/depth")`.
   - If total expanded arg bytes exceed `128 * 1024` AND any arg contains `\n` or `\r` → returns `Err("oversized args with newline")`.
2. **Strict 3-stage pass order in `classify_rustc_args`:**
   - Normalize `manifest_dir`, `out_dir_env`, and `cargo_target_dir_env` via `lexical_normalize(&cwd.join(p))`.
   - **Pass 1 (`expand_response_files` → `extract_dag_context`):** Expand `@<file>` first (falling back to raw `args` only if expansion fails, returning `LocalOnly` with `extract_dag_context(args, cwd)`). `extract_dag_context` scans expanded args (stopping flag scanning at `--` and skipping value tokens of other 2-arg flags so flag values are never misread as `--out-dir` or `--json`) to extract `is_proc_macro_crate` (handling comma-separated `--crate-type`), `json_artifacts_requested` (handling both `--json <val>` and `--json=<val>` comma-separated lists containing `"artifacts"`), all explicit non-empty `--extern` paths normalized via `lexical_normalize(&cwd.join(path))` (splitting on `=` *before* checking `:` for modifiers), `explicit_out_dir: Option<PathBuf>` (using the last `--out-dir` if repeated), and `out_dir = explicit_out_dir.unwrap_or(cwd)`. Compute `derived_target_root = explicit_out_dir.and_then(|d| d.parent().map(Path::to_path_buf)).filter(|p| *p != Path::new("/")).or_else(|| cargo_target_dir_norm.clone().filter(|p| *p != Path::new("/")))` **before** Pass 2!
   - **Pass 2 (Main rewrite & classification loop):**
     - Consume value tokens of all 2-arg value-taking `rustc` flags (handling both space-separated AND attached/`=` forms): `--crate-name`, `--crate-type`, `--edition`, `--out-dir`, `--target`, `--emit`, `-C`/`--codegen`, `--cfg`, `--check-cfg`, `--error-format`, `--json`, `--color`, `--diagnostic-width`, `--remap-path-prefix`, `--remap-path-scope`, `--cap-lints`, `-W`/`-A`/`-D`/`-F`, `--allow`/`--warn`/`--deny`/`--forbid`/`--force-warn`, `--sysroot`, `--extern`, `--print`, `--explain`, `-o`, `-L`, `-l`, `-Z` (including attached `-l<val>`, `-L<val>`, `-o<val>`, `-C<val>`).
     - Hard local-only overrides:
       - Probe/help flags: `-vV`, `-Vv`, `-V`, `--version`, `--print`, `--explain`, `-h`, `--help`, `-C help`, `-W help`, `-Z help` (NOT bare `-v`/`--verbose`), or stdin `-`.
       - `--crate-name` starting with `"build_script_"`, or crate name in `exclude_crates`.
       - `-C`/`--codegen` (normalizing `_` to `-`): `incremental=...`, `target-cpu=native`, `save-temps`, `split-debuginfo` != `off`, `profile-use=...`, `profile-sample-use=...`.
       - `--test`, `--sysroot`, `--target <path>` where `<path>` ends in `.json`, `--remap-path-scope` != `all`, any `-Z` flag.
       - Any `-o` / `-o<path>` or `--emit=<kind>=<path>` (containing `=` inside any comma-separated emit item).
       - Malformed empty path arguments (`--remap-path-prefix =<to>`, `-L <kind>=`, `--extern name=`) → `LocalOnly`.
     - `-L` classification (matching the 5 known prefixes `dependency=`, `crate=`, `native=`, `framework=`, `all=` via `strip_prefix` rather than blind `split_once('=')` so directories containing `=` are not misparsed; rejecting empty dir as `LocalOnly`; using already-known `derived_target_root`, `cargo_target_dir_norm`, and `out_dir_env_norm`; deduplicating `dep_search_dirs` and `native_search_dirs` by normalized path and reusing existing `idx`):
       - `-L dependency=<dir>`: **always allowed** (rewritten to `["-L", "dependency=/__many_rusts__/deps/<idx>"]`).
       - `-L framework=<dir>`: always `LocalOnly`.
       - `-L crate=<dir>`: `LocalOnly` if outside `derived_target_root`, `cargo_target_dir_norm`, and `OUT_DIR`; else allowed in `deps/<idx>` and rewritten to `["-L", "crate=/__many_rusts__/deps/<idx>"]`.
       - `-L native=<dir>`: if inside `derived_target_root`, `cargo_target_dir_norm`, or `OUT_DIR`, map to `native/<idx>`; if outside, **strip** from `normalized_args`.
       - Unqualified `-L <dir>` / `-L all=<dir>`: `LocalOnly` if outside allowed target roots and `OUT_DIR`; if inside, assign both `deps/<dep_idx>` and `native/<nat_idx>` and rewrite into **both** `["-L", "dependency=/__many_rusts__/deps/<dep_idx>", "-L", "native=/__many_rusts__/native/<nat_idx>"]`.
     - `-l` static bundling: during Pass 2, parse `-l [<KIND>[:<MODIFIERS>]=]<NAME>[:<RENAME>]`: scan comma-separated modifiers in order (`+bundle`/`-bundle`, `+verbatim`/`-verbatim`), strip `:<RENAME>`; whenever `<KIND> == "static"` and bundling is enabled (not `-bundle`), if `is_verbatim` and `<NAME>` contains `/` or `..` mark `LocalOnly`, else push a pending `(name, is_verbatim)` entry (validated in Pass 3 after ALL `-L` flags have been seen!).
     - `--extern` parsing: split value on first `=` **before** parsing `:` modifiers (`noprelude:`, `priv:`, `force:`):
       - If `=` present: parse `DirectExtern` (path resolved via `lexical_normalize(&cwd.join(path))`).
       - If no `=`: strip leading modifiers and allow ONLY sysroot crates `{"std", "core", "alloc", "proc_macro", "test"}`; any other bare `--extern <name>` → `LocalOnly`.
     - `--remap-path-prefix <from>=<to>`:
       - Split on the **last** `=` via `rsplit_once('=')`.
       - Resolve relative `<from>` via `lexical_normalize(&cwd.join(from))`.
       - Evaluate overlap independently against `out_dir_env_norm` (`/__many_rusts__/out`) and `manifest_dir_norm` (`/__many_rusts__/src`):
         - Helper `join_remap_target(to, rel_suffix)`: if `rel_suffix` is empty return `to`; if `to` is empty return `rel_suffix`; else `format!("{}/{}", to.trim_end_matches('/'), rel_suffix)`.
         - If `root.starts_with(from)`: emit `--remap-path-prefix /__many_rusts__/{out,src}=<join_remap_target(to, rel_suffix)>`.
         - Else if `from.starts_with(root)`: emit `--remap-path-prefix /__many_rusts__/{out,src}/<subpath>=<to>`.
       - If `<from>` overlaps neither root, **drop** the flag from `normalized_args`.
   - **Pass 3 (Post-loop validation & emit/crate-type rules):**
     - Verify positional `.rs` input count == 1, and when `manifest_dir_norm` is `Some(mdir)`, verify `input_rs_abs.starts_with(mdir)` (else `LocalOnly`).
     - Validate every pending bundling `-l static` `(name, is_verbatim)` against the complete `native_search_dirs`: search for literal `name` (if `is_verbatim`) or `format!("lib{name}.a")`; if absent from all `native_search_dirs` → `LocalOnly`; if found via `is_verbatim`, record `name` in `verbatim_static_files`.
     - **Metadata-only fast path:** If `--emit` is present and non-empty AND every kind is in `{"metadata", "dep-info"}` → `RemoteEligible { is_metadata_only: true, ... }` (even if `--crate-type` is `bin` or omitted!).
     - **Compiled library path:** Otherwise, if `--emit` is omitted OR every kind is in `{"dep-info", "metadata", "link"}`, require `crate_types` non-empty AND every type in `{"lib", "rlib"}` → `RemoteEligible { is_metadata_only: false, ... }`.
     - Otherwise → `LocalOnly`.
     - **`--out-dir` normalization:** If `--out-dir` was present, it was already rewritten in Pass 2 to `["--out-dir", "/__many_rusts__/emit"]`; if omitted, prepend `["--out-dir", "/__many_rusts__/emit"]` at index 0 (shifting `input_rs_arg_idx += 2` and every `DirectExtern.arg_idx += 2`) so it never lands after `--`.

#### `src/client/env.rs`
```rust
pub fn collect_normalized_env(
    client_env: &HashMap<String, String>,
    manifest_dir: Option<&Path>,
    out_dir: Option<&Path>,
    forward_env: &[String],
) -> Vec<crate::proto::EnvVar>;

pub fn parse_build_script_env_keys(output_file: &Path) -> Vec<String>;
```
Exact rules in `src/client/env.rs`:
1. **Allowlisted Cargo `rustc` vars:**
   - Exact names: `CARGO_CRATE_NAME`, `CARGO_BIN_NAME`, `CARGO_MANIFEST_DIR`, `CARGO_MANIFEST_PATH`, `CARGO_MANIFEST_LINKS`, `CARGO_PRIMARY_PACKAGE`, `OUT_DIR`, `RUSTC_BOOTSTRAP`.
   - Prefixes: `CARGO_PKG_`, `CARGO_FEATURE_`, `CARGO_CFG_`.
   - Explicitly **never** include `OPT_LEVEL`, `DEBUG`, `PROFILE`, `TARGET`, `HOST`, `DEP_*`, `CARGO_MAKEFLAGS`, `MAKEFLAGS`, `MFLAGS`, `LD_LIBRARY_PATH`, `CARGO`, `RUSTC`, `RUSTDOC`, `CARGO_HOME`, `RUSTUP_HOME`, `CARGO_TARGET_DIR`, `NUM_JOBS` (and enforce the hard denylist `CARGO_MAKEFLAGS`, `MAKEFLAGS`, `MFLAGS`, `LD_LIBRARY_PATH` across both `<OUT_DIR>/../output` `cargo:rustc-env` keys and `forward_env`!).
2. **`cargo:rustc-env` / `cargo::rustc-env` from build scripts:**
   - If `out_dir` is `Some(od)`, check `od.parent().map(|p| p.join("output"))`.
   - `parse_build_script_env_keys`: read file (if present, ignoring missing/unreadable); for each line trimmed of `\r\n`, strip `"cargo:rustc-env="` or `"cargo::rustc-env="` prefix first, then split on the first `=` and keep non-empty key names.
   - For each extracted key, look up its **live value** in `client_env` (ignoring if absent).
3. **Path value normalization (for `CARGO_MANIFEST_DIR`, `CARGO_MANIFEST_PATH`, `OUT_DIR`, and `cargo:rustc-env` values):**
   - Lexically normalize `out_dir` and `manifest_dir` (guarding `root != Path::new("/")`).
   - Check `out_dir` (`/__many_rusts__/out`) **FIRST**, then `manifest_dir` (`/__many_rusts__/src`) — critical because root-manifest packages nest `OUT_DIR` inside `CARGO_MANIFEST_DIR`!
   - Normalize exact matches and path-boundary prefix matches (`val == root` or `val.starts_with(format!("{root}/"))`).
4. Return sorted by `(key, value)` with deduplicated keys.

### Steps
1. Add `serde_json = "1.0.154"` and `glob = "0.3.4"` to `Cargo.toml`.
2. Update `src/client/mod.rs` and create empty stub files for `dag.rs`, `collect.rs`, `rewrite.rs`.
3. Implement `src/client/classify.rs` and `src/client/env.rs` with full unit tests.

### Tests
- `classify_response_file_expansion_and_cycle_guard`: expands nested `@file.rsp` before Step 2 overrides (verifies `-C incremental=...` inside `@file` triggers `LocalOnly`), rejects cyclic `@file`.
- `classify_metadata_only_bin_and_compiled_rlib_precedence`: `cargo check` (`--crate-type bin --emit=dep-info,metadata`) is `RemoteEligible { is_metadata_only: true }`, while `-C incremental=...` on the same check is `LocalOnly`; `--crate-type rlib,cdylib` with `link` is `LocalOnly`.
- `classify_search_dirs_and_static_bundling`: strips external `-L native=/usr/lib`, splits in-target unqualified `-L`, rejects missing bundling `-l static=z`, accepts `-l static:-bundle=z`, accepts `-l static:+verbatim=custom.obj` found in in-target `-L native=`.
- `classify_remap_path_prefix_multi_root_and_drop`: `<from> == CARGO_MANIFEST_DIR` with nested `OUT_DIR` emits both `/__many_rusts__/src=...` and `/__many_rusts__/out=...`; unrelated host prefix is dropped; `--remap-path-scope=debuginfo` is `LocalOnly`.
- `classify_extern_modifiers_and_sysroot_bare`: accepts `--extern noprelude:core=/p/libcore.rlib` and bare `--extern proc_macro`; rejects bare `--extern serde`.
- `classify_dag_local_context_for_proc_macro_and_incremental`: extracts `is_proc_macro_crate = true`, `json_artifacts_requested = true` from comma-separated `--json=diagnostic-rendered-ansi,artifacts`, and direct extern paths even when returning `LocalOnly`.
- `env_allowlist_excludes_build_rs_and_shell_noise`: excludes `OPT_LEVEL`, `DEBUG`, `HOST`, `TARGET`, `DEP_FOO_ROOT`, `CARGO_MAKEFLAGS`, `LD_LIBRARY_PATH`, `AWS_SECRET_ACCESS_KEY`; includes `CARGO_PKG_NAME`, `CARGO_BIN_NAME`, `CARGO_FEATURE_DEFAULT`, `RUSTC_BOOTSTRAP`.
- `env_build_script_rustc_env_and_nested_out_dir_precedence`: parses `cargo:rustc-env=` and `cargo::rustc-env=` from `<OUT_DIR>/../output`, reads live override from `client_env`, and normalizes a path inside nested `OUT_DIR` to `/__many_rusts__/out/...` (not `/__many_rusts__/src/target/...`).

### Done When
- `RUSTFLAGS="-D warnings" cargo test -- client::classify:: client::env::` passes.
- `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

### Commit
`feat(m2a): add full rustc classifier, response-file expansion, and env allowlist`

---

## Phase 2: Path-Independent Lock-Free Transitive DAG Tracker & Multi-Root Input Collector

- **Goal:** Implement the lock-free per-digest persistent DAG store (`src/client/dag.rs`) and the multi-root Cargo input collector (`src/client/collect.rs`) with workspace-member exclusion, `OUT_DIR` collection, and DAG-resolved `deps/<idx>` / `native/<idx>` packaging.
- **Edit:**
  - `src/client/dag.rs`
  - `src/client/collect.rs`

### Contracts

#### `src/client/dag.rs`
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactKind {
    Rmeta,
    Rlib,
    So,
    Other,
}

impl ArtifactKind {
    pub fn from_path(path: &Path) -> Self;
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DepEntry {
    pub filename: String,
    pub digest: String,
    pub artifact_kind: ArtifactKind,
}

#[derive(Debug, Clone)]
pub struct ResolvedDepFile {
    pub local_path: PathBuf,
    pub canonical_path: String, // e.g. "deps/0/libfoo-abc.rlib"
    pub digest: String,
    pub is_executable: bool,
    pub is_so: bool,
}

#[derive(Debug, Clone)]
pub struct ResolvedDeps {
    pub files: Vec<ResolvedDepFile>,
    pub direct_dep_entries: Vec<DepEntry>,                 // direct --extern DepEntry list for recording remote outputs in DagStore
    pub direct_extern_canonical: HashMap<PathBuf, String>, // client extern path -> "/__many_rusts__/deps/<idx>/<filename>"
    pub extra_dep_dirs: Vec<SearchDir>,                    // if a direct --extern resided outside explicit -L dependency= dirs
    pub has_so_inputs: bool,
}

pub struct DagStore {
    root: PathBuf, // <data_dir>/client/dag
}

impl DagStore {
    pub fn new(root: PathBuf) -> Self;
    pub fn record(&self, output_digest: &str, deps: &[DepEntry]) -> anyhow::Result<()>;
    pub fn load(&self, output_digest: &str) -> anyhow::Result<Option<Vec<DepEntry>>>;
    pub fn hash_file(path: &Path) -> anyhow::Result<String>;
    pub fn resolve_transitive_closure(
        &self,
        direct_externs: &[crate::client::classify::DirectExtern],
        dep_search_dirs: &[crate::client::classify::SearchDir],
    ) -> Option<ResolvedDeps>;
}
```
Exact `DagStore` rules:
- Sharded path: `<root>/<ab>/<cd>/<output_digest>.json` (validating 64-char hex via `CasStore::validate_digest`).
- `record`: creates parent dirs, writes JSON to `NamedTempFile::new_in(parent)`, calls `persist(final_path)` (atomic, lock-free across `N` concurrent wrapper processes!).
- `resolve_transitive_closure`:
  - Uses a local per-call `HashMap<PathBuf, String>` hash memo to avoid hashing the same file twice, and a `seen_canonical: HashSet<String>` to deduplicate `files` across **both** the initial `direct_externs` loop and the BFS loop (preventing duplicate `canonical_path` `EEXIST` errors in `SandboxManager::materialize`).
  - Maintains `dir_list: Vec<SearchDir>` starting from `dep_search_dirs`. If a `DirectExtern.path`'s parent directory is not yet in `dir_list`, allocates `next_idx = dir_list.iter().map(|d| d.idx + 1).max().unwrap_or(0)` and appends `SearchDir { path: parent, idx: next_idx }` (also recorded in `extra_dep_dirs`).
  - For each `DirectExtern`: hashes `ext.path` (returning `None` if missing/unreadable), computes `kind = ArtifactKind::from_path(&ext.path)`, `is_so = matches!(kind, ArtifactKind::So)`, `is_executable = is_so || (fs::metadata(&ext.path).ok()?.permissions().mode() & 0o111 != 0)`, records `DepEntry { filename, digest, artifact_kind: kind }` in `direct_dep_entries` (deduplicated by `(filename, digest)`), maps `ext.path -> /__many_rusts__/deps/<idx>/<filename>`, adds `ResolvedDepFile` (if `seen_canonical.insert(canonical_path)`), and pushes its `digest` onto the BFS work queue (deduplicated via `visited_digests`).
  - BFS over the queue: loads `self.load(&digest)` — if `None` (artifact compiled outside `many-rusts`, missing from DAG cache!), immediately returns `None` (triggers local fallback!). For each `DepEntry`: searches `dir_list` in order for `dir.path.join(&entry.filename)` whose `hash_file` equals `entry.digest`. If no directory contains a matching file with the exact `entry.digest`, immediately returns `None` (triggers local fallback!). Otherwise computes `is_so` and `is_executable` via the same rule, adds `ResolvedDepFile` (if `seen_canonical.insert(canonical_path)`), and pushes `entry.digest` to BFS queue if unvisited.
  - Sets `has_so_inputs = true` if any resolved file has `ArtifactKind::So` (`filename.ends_with(".so")`).

#### `src/client/collect.rs`
```rust
#[derive(Debug)]
pub struct CollectedCargoInputs {
    pub input_manifest: Vec<crate::proto::InputFile>,
    pub blob_bytes: HashMap<String, Vec<u8>>, // digest -> uncompressed bytes
    pub client_src_root: PathBuf,
    pub rel_rs_canonical: String,             // relative to src/, e.g. "src/lib.rs"
    pub has_so_inputs: bool,
}

pub fn collect_cargo_inputs(
    classified: &crate::client::classify::ClassifiedRemote,
    resolved_deps: &crate::client::dag::ResolvedDeps,
    manifest_dir: Option<&Path>,
    out_dir_env: Option<&Path>,
    max_source_bytes: u64,
) -> Option<CollectedCargoInputs>;

pub fn workspace_excluded_member_dirs(manifest_dir: &Path) -> Vec<PathBuf>;
```
Exact `collect_cargo_inputs` rules:
- **Source budget (`max_source_bytes`)** bounds ONLY `CARGO_MANIFEST_DIR` + `OUT_DIR` (NOT CAS-deduplicated `resolved_deps` or native archives). Pre-check `source_bytes.checked_add(meta.len()) > max_source_bytes` **before** calling `fs::read(...)` (and keep post-read check).
- **`CARGO_MANIFEST_DIR` walk:**
  - In `WalkDir::filter_entry`, directory skipping applies **ONLY when `e.depth() > 0 && e.file_type().is_dir()`** (never pruning `manifest_dir` itself!). Skip `.git`, depth-1 `target`, `node_modules`, `.venv`, and exact normalized path equality (`==`, NEVER `starts_with`) against `classified.derived_target_root`, `classified.cargo_target_dir`, `classified.client_out_dir`, `out_dir_env`, and `workspace_excluded_member_dirs(mdir)`.
  - **`workspace_excluded_member_dirs(mdir)`:** Parses `[workspace].members` and `[workspace].exclude` from `<mdir>/Cargo.toml` via `toml::Value`, escapes glob metacharacters in `mdir` via `glob::Pattern::escape`, expands both pattern lists relative to `mdir` with `glob::glob`, lexically normalizes all matches before computing `(members minus exclude)`, and returns only resolved directories `dir != mdir` where `dir.is_dir() && dir.join("Cargo.toml").is_file()` (so `members = ["*"]` never excludes `src/`!).
  - Skip non-regular/non-symlink entries (FIFOs, sockets, devices).
  - Track `saw_input_rs: bool` during the walk and return `None` if `classified.input_rs_abs` was not collected (e.g., missing file, inside a skipped dir, or escaping symlink).
  - For symlinks: validate step-by-step against `rel_path.parent()` (skipping symlinks escaping `mdir`), normalize target via canonical relative path (`(../)*normal(/normal)*`), emit `InputKind::Symlink`.
  - For standalone (`manifest_dir == None`): collect only `classified.input_rs_abs` under `src/<filename>`, with `client_src_root = input_rs_abs.parent()`.
- **`OUT_DIR` walk (when `out_dir_env` is `Some` and exists):**
  - Walk `out_dir_env` collecting regular files and non-escaping relative symlinks under `out/<rel>`.
- **Resolved transitive deps (`resolved_deps.files`):**
  - Add each `ResolvedDepFile` to `input_manifest` under `dep.canonical_path` (`deps/<idx>/<filename>`), reading bytes into `blob_bytes` (only if `digest` not already in `blob_bytes`) and verifying `blake3::hash(&bytes).to_hex().as_str() == dep.digest` (returning `None` on read error or TOCTOU digest mismatch so Coordinator `UploadBlob` never fails with `InvalidArgument`).
- **In-target native archives (`classified.native_search_dirs`):**
  - Non-recursive top-level `fs::read_dir` (matching `rustc`, skipping `ErrorKind::NotFound` for nonexistent dirs emitted by build scripts) using `fs::metadata(&path)` (`meta.is_file()`, so symlinks to `.a`/`.o`/`.lib` archives inside `OUT_DIR` are collected cleanly) collecting files whose extension is `a`, `o`, or `lib`, OR whose filename is in `classified.verbatim_static_files`, mapped to `native/<dir.idx>/<filename>`.
- Sort `input_manifest` deterministically by `canonical_path`.

### Steps
1. Implement `src/client/dag.rs` with atomic temp-file writes and transitive BFS closure verification.
2. Implement `src/client/collect.rs` with workspace member exclusion, `OUT_DIR`, transitive deps, and non-recursive native archive collection.

### Tests
- `dag_record_load_and_transitive_resolution`: records A → [], B → [A], C → [B, proc_macro.so]; resolves C's transitive closure across two `-L dependency=` dirs and verifies `has_so_inputs == true`.
- `dag_missing_entry_or_digest_mismatch_returns_none`: missing DAG file or modified `.rlib` on disk causes `resolve_transitive_closure` to return `None`.
- `dag_proc_macro_empty_edges_prevents_dragging_build_deps`: proc-macro `.so` recorded with `[]` stops traversal cleanly.
- `collect_workspace_root_skips_member_dirs_and_nested_out_dir`: root `Cargo.toml` with `[workspace] members = ["crates/*"]` skips `crates/sub`, skips nested `OUT_DIR` during `src/` walk while collecting `OUT_DIR` once under `out/`, and preserves `src/target/mod.rs`.
- `collect_native_dir_is_non_recursive_and_includes_verbatim`: collects top-level `libfoo.a` and verbatim `custom.obj` while ignoring nested `subdir/bar.o`.
- `collect_source_budget_excludes_deps_and_prechecks_oversized_file`: large dep `.rlib` does not trip `max_source_bytes`, while oversized source file returns `None`.

### Done When
- `RUSTFLAGS="-D warnings" cargo test -- client::dag:: client::collect::` passes.
- `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

### Commit
`feat(m2a): implement lock-free transitive DAG tracker and multi-root input collector`

---

## Phase 3: Path/JSON/`.d` Rewriter, Fallback Diagnostics & Worker JSON Normalization

- **Goal:** Implement full client-side rewriting (`src/client/rewrite.rs`: multi-root boundary-safe plain-text & recursive JSON `stderr`, `.d` + `# env-dep:` rewriting & silent `option_env!` mismatch guard, intelligent compile-error local fallback detection) and upgrade worker `stderr` normalization (`src/worker/executor.rs`) for JSON lines.
- **Edit:**
  - `src/client/rewrite.rs`
  - `src/worker/executor.rs`

### Contracts

#### `src/client/rewrite.rs`
```rust
#[derive(Debug, Clone)]
pub struct PathMapping {
    pub src_root: PathBuf,
    pub out_dir_root: Option<PathBuf>,
    pub emit_root: PathBuf,
    pub dep_dirs: Vec<(usize, PathBuf)>,
    pub native_dirs: Vec<(usize, PathBuf)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvDepMismatch {
    pub key: String,
    pub expected_local: Option<String>,
    pub observed_remote: Option<String>,
}

pub fn rewrite_prefixes_boundary_safe(input: &[u8], replacements: &[(&[u8], &[u8])]) -> Vec<u8>;
pub fn rewrite_stderr(stderr: &[u8], mapping: &PathMapping) -> Vec<u8>;
pub fn rewrite_dep_info_and_verify_env(
    dep_info: &[u8],
    mapping: &PathMapping,
    client_env: &HashMap<String, String>,
) -> Result<Vec<u8>, EnvDepMismatch>;

pub fn should_fallback_on_compile_error(
    rewritten_stderr: &[u8],
    manifest_dir: Option<&Path>,
    client_cwd: &Path,
    client_env: &HashMap<String, String>,
) -> bool;
```

Exact rules in `src/client/rewrite.rs`:
1. **`PathMapping::replacement_pairs()`:** Builds canonical prefix pairs (`/__many_rusts__/src`, `/__many_rusts__/out`, `/__many_rusts__/emit`, `/__many_rusts__/deps/<idx>`, `/__many_rusts__/native/<idx>`) sorted **longest-prefix-first** so `deps/10` is always checked before `deps/1`.
2. **`rewrite_prefixes_boundary_safe`:** Same ANSI CSI left-boundary + path-boundary right-boundary semantics proven in M1 (moving the helper into `rewrite.rs` so `wrap.rs` reuses it cleanly in Phase 4).
3. **`rewrite_stderr`:** Splits `stderr` line-by-line preserving each line's exact original line ending (`\n` or `\r\n` or none). For each line:
   - If the trimmed line starts with `{` and parses via `serde_json::from_slice::<serde_json::Value>`: recursively visit **every** `Value::String(s)` leaf (covering `file_name`, `artifact`, `rendered`, `message`, `children[*].spans[*].file_name`, `expansion.span.file_name`, etc.), rewrite canonical prefixes in `s`, re-serialize via `serde_json::to_vec`, and re-append the preserved line ending.
   - Otherwise rewrite as plain text via `rewrite_prefixes_boundary_safe` and re-append the preserved line ending.
4. **`rewrite_dep_info_and_verify_env`:** Processes `.d` line-by-line preserving original line endings (`\n` / `\r\n`):
   - Non-comment lines: rewrite canonical prefixes with Makefile space-escaping (` ` → `\ ` in replacement paths).
   - Lines starting with `#` that do **not** start with `# env-dep:`: rewrite canonical prefixes with unescaped replacement paths.
   - Lines starting with `# env-dep:`:
     - Strip trailing `\n`/`\r\n` before parsing rest after `# env-dep:`: if `=` present → `(key, Some(unescape_env_dep(raw_val)))`, else → `(key, None)`.
     - Use a **single-pass** unescaper for `rustc`'s `# env-dep:` escaping (`\\` → `\`, `\n` → newline, `\r` → CR) so `\\n` unescapes to literal `\n` (backslash + `n`), not backslash + newline.
     - If `remote_val` is `Some(v)`, rewrite canonical `/__many_rusts__/...` prefixes in `v` back to client paths!
     - Compare `(key, rewritten_remote_val)` against `client_env.get(key)`:
       - **Mismatch guard:** If `client_env.get(key).map(String::as_str) != rewritten_remote_val.as_deref()`, return `Err(EnvDepMismatch { ... })`!
     - Re-escape (`\` → `\\`, newline → `\n`, CR → `\r`) and emit the rewritten `# env-dep:` line with its preserved line ending.
5. **`should_fallback_on_compile_error`:**
   - Extracts diagnostic messages from `rewritten_stderr`: if lines parse as JSON diagnostics, extract `message` and `rendered` strings (and recursively `children[*].message`); otherwise use lossy UTF-8 text.
   - Returns `true` if ANY of:
     1. **Loader / ABI errors:** contains `"dlopen"`, `"GLIBC_"`, `"GLIBCXX_"`, `"cannot open shared object file"`, or (`"version "` and `" not found"`).
     2. **Missing static library:** contains `"could not find native static library"`.
     3. **Missing compile-time env var set locally:** matches `environment variable \`<KEY>\` not defined at compile time` (or `\`<KEY>\` not defined`) AND `client_env.contains_key(KEY)`.
     4. **Missing out-of-tree or locally-existing file:** matches `couldn't read ` / `file not found for module` / `E0583` / `No such file or directory` across extracted messages/`children[*].message`/`rendered` AND extracts a path (stripping trailing `:` and optional surrounding backticks `` ` ``, `'`, or `"`, e.g., `` couldn't read `/path`: No such file `` or `create file "/path"`) resolved lexically against `manifest_dir` or `client_cwd`: triggers when `path.exists()` on the client filesystem, OR (when `manifest_dir` is `Some(mdir)`) when `path` escapes `mdir`. (Returns `false` for genuine typos whose path stays inside `manifest_dir` and does NOT exist on disk!)

#### `src/worker/executor.rs`
- Replace `replace_bytes(&stderr_raw, sandbox_root_str.as_bytes(), CANONICAL_PREFIX.as_bytes())` with `normalize_worker_stderr(&stderr_raw, sandbox_root_str)`:
  - Process line-by-line preserving each line's exact original line ending (`\n` / `\r\n` / none): if a trimmed line starts with `{` and parses via `serde_json::from_slice::<serde_json::Value>`, recursively replace `sandbox_root_str` with `CANONICAL_PREFIX` in every `Value::String` leaf, re-serialize via `serde_json::to_vec`, and re-append the preserved line ending; otherwise run `replace_bytes` on the raw line.

### Steps
1. Implement `src/client/rewrite.rs` with full unit tests.
2. Update `src/worker/executor.rs` to use `normalize_worker_stderr` and add a unit test verifying JSON diagnostic string leaves (including nested `children`/`rendered`) are normalized cleanly.

### Tests
- `rewrite_stderr_recursive_json_and_ansi_plain_text`: verifies `file_name`, `artifact`, `rendered`, `children[0].spans[0].file_name`, `expansion.span.file_name`, and `deps/1` vs `deps/10` boundary safety + ANSI `\x1b[0m` prefix.
- `rewrite_dep_info_verifies_env_dep_and_detects_option_env_mismatch`: passes when `OUT_DIR` & `CARGO_MANIFEST_DIR` rewrite to match `client_env`; returns `Err(EnvDepMismatch)` when remote saw `# env-dep:MY_FLAG` (unset) while `client_env` has `MY_FLAG=1`; handles `\n`/`\\` escaping and spaces in paths.
- `fallback_error_detection_triggers_on_env_loader_and_out_of_tree_only`: returns `true` for `GLIBC_2.38 not found`, `could not find native static library`, missing `env!("FOO")` when `FOO` is in `client_env`, and missing `include_str!("../../README.md")` when file exists locally; returns `false` for syntax/type error and non-existent typo `include_str!("src/nope.rs")`.
- `executor_normalize_worker_stderr_handles_json_and_plain`: unit test in `src/worker/executor.rs` verifying `<sandbox_root>` replaced inside nested JSON fields and plain lines.

### Done When
- `RUSTFLAGS="-D warnings" cargo test -- client::rewrite:: worker::executor::` passes.
- `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

### Commit
`feat(m2a): add JSON/dep-info rewriter, env-dep guard, fallback checks, and worker JSON normalization`

---

## Phase 4: Wire Full Cargo Wrapper & Local Pipelining Interception in `src/client/wrap.rs`

- **Goal:** Integrate `classify`, `env`, `dag`, `collect`, and `rewrite` into `src/client/wrap.rs` and implement real-time `stderr` JSON artifact interception on local `rustc` runs so Cargo pipelining works cleanly across local and remote crates.
- **Edit:**
  - `src/client/wrap.rs`

### Contracts

Public API in `src/client/wrap.rs` (backward-compatible with M1 + `tests/m1_e2e.rs`!):
```rust
#[derive(Debug)]
pub struct WrapOutput {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

pub async fn run_wrap(
    config: &Config,
    rustc_path: &Path,
    args: &[String],
    cwd: &Path,
) -> anyhow::Result<i32>;

pub async fn run_wrap_captured(
    config: &Config,
    rustc_path: &Path,
    args: &[String],
    cwd: &Path,
    manifest_dir: Option<&Path>,
) -> anyhow::Result<WrapOutput>;

pub async fn run_wrap_with_env(
    config: &Config,
    rustc_path: &Path,
    args: &[String],
    cwd: &Path,
    client_env: &HashMap<String, String>,
) -> anyhow::Result<WrapOutput>;

pub async fn run_status(config: &Config) -> anyhow::Result<()>;
```

Exact wiring in `src/client/wrap.rs`:
1. **`run_wrap`** collects `std::env::vars().collect()` into `client_env`, delegates to internal streaming runner (`inherit_os_env = true`, streaming local `stderr` lines in real time when `json_artifacts_requested` is true, inheriting real OS env untouched on local `rustc` runs so non-UTF8 vars are preserved), and returns `exit_code`.
2. **`run_wrap_captured`** builds a `client_env: HashMap<String, String>` copying ONLY `HOME`, `PATH`, `RUSTUP_TOOLCHAIN`, `RUSTUP_HOME`, `CARGO_HOME`, `TMPDIR`, `LD_LIBRARY_PATH` (when set) plus `CARGO_MANIFEST_DIR` (when `manifest_dir` is `Some`) — excluding all other `CARGO_*` vars so `cargo test`'s own env never pollutes standalone M1 E2E tests — and calls `run_wrap_with_env`.
3. **Local execution with DAG recording (`run_local_with_dag`):**
   - For `run_wrap_with_env` (`inherit_os_env = false`), spawns local `rustc` with `.env_clear().envs(client_env)` so test-provided env vars (like in `wrap_remote_option_env_mismatch_falls_back_locally`) are observed accurately. For CLI `run_wrap` (`inherit_os_env = true`), inherits the real OS environment untouched.
   - **All-or-nothing pre-hash:** Pre-hash `dag_ctx.direct_extern_paths` into `Option<Vec<DepEntry>>`: `Some(vec![])` when `dag_ctx.is_proc_macro_crate` is `true`; otherwise hash every direct extern path, and if ANY extern fails to hash (e.g., invalid/non-existent path that local `rustc` should diagnose), set `None` and skip `dag_store.record` while still running local `rustc` normally! Likewise, never abort `run_local_with_dag` on DAG write or artifact hash errors (log `tracing::warn!` and continue).
   - **Streaming (`run_wrap`) vs Captured (`run_wrap_with_env`) stdio contract:**
     - When `dag_ctx.json_artifacts_requested` is `true` and `!config.client.disable`:
       - In `run_wrap` streaming mode: spawn local `rustc` with `.current_dir(cwd)`, `.stdin(Stdio::inherit())`, `.stdout(Stdio::inherit())`, `.stderr(Stdio::piped())`. Read `stderr` line-by-line (`BufReader::read_until(b'\n', ...)`): if `Some(ref entries) = dep_entries` and a line parses as JSON with `"$message_type": "artifact"` and `"artifact": "<path>"`, resolve `<path>` against `cwd`, and ONLY when `matches!(ArtifactKind::from_path(&path), ArtifactKind::Rmeta | ArtifactKind::Rlib | ArtifactKind::So)` hash the emitted artifact and best-effort call `dag_store.record(&digest, entries)` **before** writing and flushing (`stderr.flush()`) that line to process `stderr`.
       - In `run_wrap_with_env` captured mode: spawn local `rustc` with `.current_dir(cwd)`, `.stdin(Stdio::null())`, `.stdout(Stdio::piped())`, `.stderr(Stdio::piped())`, drain `stdout` concurrently while performing the same `stderr` line-by-line DAG interception and capturing both into `WrapOutput`.
     - When `dag_ctx.json_artifacts_requested` is `false` (or `config.client.disable`):
       - In `run_wrap` streaming mode: execute local `rustc` via `.status().await` with inherited `stdin`/`stdout`/`stderr` (preserving TTY & piped `rustc -` stdin!).
       - In `run_wrap_with_env` captured mode: execute local `rustc` via `.stdin(Stdio::null()).output().await` into `WrapOutput`.
     - Never scan shared `out_dir` directories on non-JSON builds (preventing cross-crate DAG corruption).
4. **Remote execution pipeline (`run_wrap_with_env`):**
   - Extract `CARGO_MANIFEST_DIR`, `OUT_DIR`, and `CARGO_TARGET_DIR` from `client_env` (filtering `.filter(|s| !s.is_empty())`) and normalize `manifest_dir` and `out_dir_env` via `lexical_normalize(&cwd.join(p))` **once** upfront so `classify_rustc_args`, `collect_cargo_inputs`, `collect_normalized_env`, `PathMapping`, and `should_fallback_on_compile_error` all see consistent canonical absolute paths.
   - Run `classify_rustc_args(args, cwd, manifest_dir, out_dir_env, cargo_target_dir_env, &config.client.exclude_crates)` **FIRST** (before `verify_driver_and_probe` so probe/local-only invocations never waste 2 `rustc` forks and always have a valid `DagLocalContext`!):
     - If `config.client.disable` or `Classification::LocalOnly { dag_ctx, .. }` → `run_local_with_dag`.
   - Run `verify_driver_and_probe(rustc_path, cwd, client_env)` (reading `PATH`/`HOME`/`RUSTUP_*` from `client_env` when `!inherit_os_env`, and extracting `rustup_toolchain_hint` from `client_env.get("RUSTUP_TOOLCHAIN")`) → on fail, `run_local_with_dag`.
   - Resolve transitive dependency closure via `dag_store.resolve_transitive_closure(&classified.direct_externs, &classified.dep_search_dirs)`:
     - If `None` → `run_local_with_dag`.
   - If `resolved_deps.has_so_inputs` and `detect_glibc_version().is_none()` → `run_local_with_dag`.
   - Collect inputs via `collect_cargo_inputs(&classified, &resolved_deps, manifest_dir, out_dir_env, config.client.max_source_bytes)` → if `None`, `run_local_with_dag`.
   - **Arg rewriting order (critical!):** FIRST rewrite `classified.normalized_args[classified.input_rs_arg_idx]` to `/__many_rusts__/src/<rel_rs_canonical>` AND rewrite every `DirectExtern` arg at `ext.arg_idx` to its resolved canonical path `/__many_rusts__/deps/<idx>/<filename>` (preserving `prefix_with_eq` and `attached_eq`). ONLY AFTER all index-based rewrites complete, splice any `resolved_deps.extra_dep_dirs` (`["-L", "dependency=/__many_rusts__/deps/<idx>"]`) before `"--"` (or at index 0)!
   - Collect env via `collect_normalized_env(client_env, manifest_dir, out_dir_env, &config.client.forward_env)`.
   - Build `ExecuteRequest` and `PathMapping` (including **both** `classified.dep_search_dirs` and `resolved_deps.extra_dep_dirs` in `PathMapping.dep_dirs`!).
   - Define ONE shared post-completion helper `finalize_remote_success(cas_client, &result, &mapping, client_env, &dag_store, &resolved_deps.direct_dep_entries)`:
     - Used by **BOTH** `GetActionResult` cache hits AND `Execute` `Completed(exit_code == 0)` responses!
     - Downloads all output blobs (verifying BLAKE3 digests; returning `NotFound` to fall through from `GetActionResult` → `Execute` or from `Execute` → local fallback).
     - For every `.d` output: runs `rewrite_dep_info_and_verify_env(&bytes, &mapping, client_env)`; if `Err(EnvDepMismatch)` → discards everything (does NOT persist any output file!) and triggers local fallback!
     - Atomically `NamedTempFile::new_in` + chmod `0o755`/`0o644` + `persist` all outputs into `client_out_dir`.
     - Records DAG entries in `DagStore` best-effort (`tracing::warn!` on error, never failing/falling back after outputs are persisted!) for every materialized `.rmeta`/`.rlib` output using `output.digest` directly and `resolved_deps.direct_dep_entries` **before** returning rewritten `stdout`/`stderr`!
   - Run `try_remote_execute`:
     - On `GetActionResult` hit → call `finalize_remote_success` (on `NotFound`, fall through to `Execute`; on `EnvDepMismatch`, return fallback signal directly without re-executing remotely!).
     - On `Execute` `Completed(result)` with `result.exit_code == 0` → call `finalize_remote_success` (on error/`EnvDepMismatch` → `run_local_with_dag`).
     - On `Execute` `Completed(result)` with `result.exit_code != 0`:
       - Rewrite `result.stderr` via `rewrite_stderr(&result.stderr, &mapping)`.
       - If `should_fallback_on_compile_error(&rewritten_stderr, manifest_dir, cwd, client_env)` → fall back to `run_local_with_dag`!
       - Otherwise return `WrapOutput` with `result.exit_code` and `rewritten_stderr`.
     - On `Unavailable` / `TryLocal` / transport/download error → `run_local_with_dag`.

### Steps
1. Refactor `src/client/wrap.rs` to replace M1's standalone-only parser/collector/rewriter with `classify`, `env`, `dag`, `collect`, and `rewrite`.
2. Implement `run_local_with_dag` with real-time `stderr` JSON artifact line interception and `run_wrap_with_env` / `run_wrap_captured` / `run_wrap`.
3. Update `src/client/wrap.rs` unit tests and confirm all existing `tests/m1_e2e.rs` tests pass untouched.

### Tests
- Unit test `wrap_local_json_artifact_interception_records_dag_entry`: runs a real local `rustc --crate-type rlib --emit=dep-info,metadata,link --error-format=json --json=artifacts` via `run_local_with_dag` and verifies both `.rmeta` and `.rlib` DAG entries are recorded in `DagStore` before exit.
- Unit test `wrap_remote_option_env_mismatch_falls_back_locally`: verifies `# env-dep:` mismatch triggers fallback without writing stale outputs.
- All existing unit tests + all 5 `tests/m1_e2e.rs` integration tests pass untouched!

### Done When
- `RUSTFLAGS="-D warnings" cargo test` passes completely (all unit tests + `tests/m1_e2e.rs`).
- `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

### Commit
`feat(m2a): wire full Cargo RUSTC_WRAPPER pipeline and local pipelining DAG interception`

---

## Phase 5: Real Multi-Crate Cargo E2E Integration Tests

- **Goal:** Prove end-to-end that `RUSTC_WRAPPER=/path/to/many-rusts` reliably compiles, caches, checks, and tests real multi-crate Linux Cargo workspaces (including `build.rs` + `OUT_DIR` + `cargo:rustc-env`, `proc-macro` consumers, incremental dev builds, non-incremental `cargo check` on bins, and `# env-dep:` fallback).
- **Edit:**
  - `tests/m2a_cargo_e2e.rs`

### Contracts
- Uses `env!("CARGO_BIN_EXE_many-rusts")` as `RUSTC_WRAPPER`, spinning up an in-process Coordinator (`127.0.0.1:0`) and Worker (`max_concurrent_jobs = 1`, `worker.allow_root = true` mirroring `tests/m1_e2e.rs`, isolated `TempDir` data dirs), waiting for worker readiness via `GetClusterStatus`.
- **Async runtime & non-blocking `cargo` execution (critical!):** Annotate tests with `#[tokio::test(flavor = "multi_thread", worker_threads = 2)]` AND spawn every `cargo` subprocess using **`tokio::process::Command`** awaited via `.output().await` (NEVER blocking `std::process::Command`, which would starve the in-process Coordinator/Worker!).
- Sets `MANY_RUSTS_COORDINATOR`, `MANY_RUSTS_DATA_DIR` (separate client `TempDir`!), and `XDG_CONFIG_HOME` (empty subdir inside client `TempDir` so host `~/.config/many-rusts/config.toml` never interferes), and runs real `cargo` subprocesses in a temporary multi-crate workspace fixture.
- **Env sanitization in test helper:** Explicitly `.env_remove(...)` `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS`, `CARGO_INCREMENTAL`, `CARGO_BUILD_INCREMENTAL`, `CARGO_TARGET_DIR`, `CARGO_BUILD_TARGET_DIR`, `CARGO_BUILD_TARGET`, `MANY_RUSTS_DISABLE`, `MANY_RUSTS_NO_CACHE`, `MANY_RUSTS_CONFIG`, `MANY_RUSTS_WRAPPER_MODE`, `RUSTC_WORKSPACE_WRAPPER` on spawned `cargo` commands so outer `RUSTFLAGS="-D warnings" cargo test` or developer shell Cargo env overrides never leak into fixture builds.

### Tests (`tests/m2a_cargo_e2e.rs`)
1. `e2e_cargo_workspace_release_build_and_cache_hit`:
   - Multi-crate workspace: `core_lib` (rlib), `mid_lib` (rlib depending on `core_lib`), `app` (bin depending on `mid_lib`).
   - Runs `cargo build --release` with `RUSTC_WRAPPER=many-rusts`.
   - Asserts `app` binary executes and prints expected output, AND Coordinator `action_cache_entries >= 2` (proving both `core_lib` and `mid_lib` compiled remotely!).
   - Runs `cargo clean` + stops the worker (verifying `workers.is_empty()`), then runs `cargo build --release` again → succeeds via Action Cache (`action_cache_hits >= 2`) and produces working `app` binary!
2. `e2e_cargo_build_rs_out_dir_and_rustc_env`:
   - Workspace crate with a **library target (`lib.rs`)** + `build.rs` writing `gen.rs` into `OUT_DIR` (included via `include!(concat!(env!("OUT_DIR"), "/gen.rs"))` inside a nested `src/sub/mod.rs`!) and emitting `println!("cargo:rustc-env=MY_BUILD_TAG=from-build-rs")`, consumed by a binary crate `app`.
   - Runs `cargo build --release` and verifies remote compilation (`action_cache_entries >= 1`) + binary outputs `"from-build-rs"` + generated value.
3. `e2e_cargo_proc_macro_local_and_consumer_remote`:
   - Workspace with a zero-dependency `proc-macro` crate (`my_macro` using only `extern crate proc_macro;` exposing `#[proc_macro] pub fn answer(...)` — 100% offline!) and a downstream `rlib` crate (`consumer`) invoking `my_macro::answer!()`, plus a binary calling `consumer`.
   - Runs `cargo build --release`; asserts `my_macro` compiles locally, `consumer` compiles **remotely** on the Linux worker (`action_cache_entries >= 1`), and final binary outputs the macro-generated answer!
4. `e2e_cargo_incremental_dev_preserves_freshness`:
   - Runs default dev `cargo build` (with Cargo's default `-C incremental=...` on workspace members) twice; asserts build 1 succeeds, build 2 is a clean 0-recompile freshness hit (`cargo` does not recompile anything).
5. `e2e_cargo_check_remote_on_bin`:
   - Runs `CARGO_INCREMENTAL=0 cargo check` on the workspace (including the `app` binary crate); asserts success and Coordinator `action_cache_entries >= 3` (`core_lib`, `mid_lib`, and `app` metadata check all executed remotely!).
6. `e2e_cargo_option_env_mismatch_falls_back_cleanly`:
   - Workspace with a **library crate (`flag_lib`, `lib.rs`)** reading `option_env!("UNFORWARDED_TEST_FLAG")` (not in `forward_env`) consumed by a binary crate `app`. Runs `cargo build --release` with `UNFORWARDED_TEST_FLAG=secret_ok` set in `cargo`'s env.
   - Asserts `action_cache_entries >= 1` after build 1 (proving `flag_lib` compiled remotely with the var unset and was caught by `# env-dep:` verification before falling back locally), asserts the resulting `app` binary prints `"secret_ok"` (never stale `None`), AND asserts a second `cargo build --release` stays fresh (`stderr` contains no `"Compiling "`, proving no infinite dirty loop!).

### Steps
1. Create `tests/m2a_cargo_e2e.rs` with reusable multi-crate workspace fixture builders and the 6 E2E tests above.
2. Run the full test suite, clippy, and release build.

### Done When
- `RUSTFLAGS="-D warnings" cargo test` passes completely (all unit tests + `tests/m1_e2e.rs` + `tests/m2a_cargo_e2e.rs`).
- `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.
- `cargo build --release` succeeds cleanly.

### Commit
`test(m2a): add multi-crate Cargo RUSTC_WRAPPER E2E integration tests`
