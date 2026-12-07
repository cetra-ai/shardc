# Milestone 6d-2a — External System Library Foundations (`Config`, `DagStore` `-l` Propagation, Augmented Sysroot Engine, Worker `missing_native_libs` & Classifier)

## Summary

Milestone 6d-2 is split cleanly into two sub-milestones across the foundation/integration boundary:
- **Milestone 6d-2a (this plan — 4 phases across 2 parallel waves):**
  - **Wave 1 (parallel, disjoint Edit lists):**
    - **Phase `6d-2a.1`:** `ClientConfig.bwob_max_external_static_bytes = 64 MiB` (`MANY_RUSTS_BWOB_MAX_EXTERNAL_STATIC_BYTES`), shared `action_key::args_are_proc_macro`, and path-independent `DagStore` `-l` spec persistence (`<digest>.libs.json`) + `ResolvedDeps.native_libs` transitive propagation.
    - **Phase `6d-2a.2`:** `SysrootMetadata.ext_dirs`, reusable `CachedBaseSysrootData`, stat-fingerprinted ELF64 stub cache, `build_augmented_sysroot` (`ext/<idx>/` `-L`-order resolution, GNU linker script `=/ext/<idx>/` rewriting, `allow_external_dylibs` `proc-macro` guard, `bwob_max_external_static_bytes` cap, reactive `AnyHint` resolution), `collect_in_target_native_so_entries` (in-target `OUT_DIR` `.so` stubs for `native/<idx>/`), and `worker::lld_driver` emitting `-L <sysroot>/<ext_dir>` ahead of `-L <sysroot>/lib` — verified live with `rust-lld`!
  - **Wave 2 (parallel, disjoint Edit lists):**
    - **Phase `6d-2a.3`:** Worker `executor.rs` `proc-macro`-scoped `DT_NEEDED` check for `ClientVirtualSysroot` (allowing external `.so` `DT_NEEDED` on `bin`/`--test` while keeping strict OS runtime allowlist on `proc-macro` and `WorkerNativeLibc`) + `parse_lld_missing_native_libs` populating `ExecutionOutcome::LinkFallback.missing_native_libs`.
    - **Phase `6d-2a.4`:** Classifier (`src/client/classify.rs`) extracting path-independent `cli_native_libs: Vec<NativeLibSpec>`, ordered `external_native_search_dirs: Vec<PathBuf>`, and `requires_external_native_linking: bool`, keeping `proc-macro` restricted to base glibc + static `.a` while enabling external dynamic & static libs for `bin`/`--test`.
- **Milestone 6d-2b (follow-up 3-phase plan drafted from compiled 6d-2a APIs):** Client daemon `BuildAugmentedSysroot` + `missing_native_libs` propagation + `InputSource::InMemory` for `InputKind::Regular`, `collect.rs`/`wrap.rs` DAG recording + in-target `native/<idx>/*.so` stubs + proactive resolution + single reactive `missing_native_libs` retry, and full E2E suite (`tests/m6d2_external_libs_e2e.rs`).

## Prerequisites

- `main` at `0cc3fdc` (Milestone 6d-1 complete & merged; 380 tests + clippy green).
- All Rust builds, `cargo clippy`, and `cargo test` commands run remotely on `precision-5770-vm` (never locally on `ragnarok`).

## Read first

- `docs/DESIGN_BWOB.md` §3.2.F, §6 (`Milestone 6d-2`).
- `src/config.rs`, `src/action_key.rs`, `src/client/dag.rs`.
- `src/client/sysroot.rs`, `src/worker/lld_driver.rs`.
- `src/worker/executor.rs`, `src/client/classify.rs`.

## What it is, and what it is not

**What it is:**
- Complete, independently unit- and live-`lld`-tested building blocks for Milestone 6d-2: config cap, path-independent DAG `-l` propagation, augmented sysroot builder + in-target `.so` stub synthesizer, `lld_driver` `ext/<idx>/` `-L` ordering, worker `missing_native_libs` extraction & `proc-macro`-scoped `DT_NEEDED` verification, and classifier external `-L native=` / `-l` extraction.

**What it is not (deferred to Milestone 6d-2b):**
- Wiring `BuildAugmentedSysroot` / `missing_native_libs` / `InputKind::Regular` in-memory blobs in `src/client/daemon.rs`, proactive + single reactive retry and `DagStore.record_native_libs` calls in `src/client/wrap.rs` & `src/client/collect.rs`, and `tests/m6d2_external_libs_e2e.rs`.

## Decisions this plan relies on

| ID | Summary |
|---|---|
| `DESIGN_BWOB` §3.2.F | External dynamic `.so` stubs are strictly scoped to `bin`/`--test`; `proc-macro` remains restricted to base glibc sysroot + static `.a` archives within cap + standard OS runtime `DT_NEEDED` allowlist. |
| `DESIGN_BWOB` §3.2.F | Path-independent `DagStore` persistence of `-l` specs (preserving `static:+bundle` vs `static:-bundle`, skipping already-bundled `static:+bundle` on `.rlib`s, recording `[]` for `proc-macro` `.so` outputs, NEVER storing checkout-specific `-L native=` paths in `DagStore`). |
| `DESIGN_BWOB` §3.2.F | Exact `-L` precedence: in-target `OUT_DIR` `.so` stubs mounted in `native/<idx>/` alongside `.a`; external `-L native=` & `cc -print-search-dirs` libraries mounted in indexed `sysroot/ext/<idx>/` ahead of `sysroot/lib/`; external static `.a` uploads bounded by `bwob_max_external_static_bytes = 64 MiB`. |
| `DESIGN_BWOB` §3.2.F | Worker parses `unable to find library -l<name>` / `-l:<file>` on `ClientVirtualSysroot` link failure into non-retryable `ExecutionOutcome::LinkFallback { missing_native_libs }`. |

## Versions

Zero new crate dependencies (`Cargo.toml` and `Cargo.lock` unchanged).

## Phase Dependency Graph

```text
Wave 1:   6d-2a.1 (config + action_key + dag)   ||   6d-2a.2 (sysroot ext engine + lld_driver)   [PARALLEL]
             │                                          │
             ├──────────────────────────────────────────┘
             ▼
Wave 2:   6d-2a.3 (worker executor)             ||   6d-2a.4 (client classify)                    [PARALLEL]
```

**Disjoint Edit lists:**
- **Wave 1:**
  - `6d-2a.1`: `src/config.rs`, `src/action_key.rs`, `src/client/dag.rs`, `src/client/collect.rs`, `src/client/wrap.rs`
  - `6d-2a.2`: `src/client/sysroot.rs`, `src/worker/lld_driver.rs`
- **Wave 2:**
  - `6d-2a.3`: `src/worker/executor.rs`
  - `6d-2a.4`: `src/client/classify.rs`, `src/client/wrap.rs`

---

## Phase 6d-2a.1 — `bwob_max_external_static_bytes`, `args_are_proc_macro` & Path-Independent `DagStore` `-l` Propagation

**Goal:** Add `ClientConfig.bwob_max_external_static_bytes` (`64 MiB`), extract `action_key::args_are_proc_macro`, and implement path-independent `<digest>.libs.json` sidecar persistence and transitive propagation in `src/client/dag.rs`.

**Edit:**
- `src/config.rs`
- `src/action_key.rs`
- `src/client/dag.rs`
- `src/client/collect.rs` (3 test literals: `ResolvedDeps` at `:1179, :1416, :1867`; note `ClientConfig` at `:1935` already uses `..Default::default()`)
- `src/client/wrap.rs` (1 test literal: `ResolvedDeps` at `:5264`)

**Contracts:**

1. `src/config.rs`:
   - Add `pub const DEFAULT_BWOB_MAX_EXTERNAL_STATIC_BYTES: u64 = 64 * 1024 * 1024;`.
   - Add `pub bwob_max_external_static_bytes: u64` to `ClientConfig` (default `DEFAULT_BWOB_MAX_EXTERNAL_STATIC_BYTES`, covered by `#[serde(default)]`).
   - Parse `MANY_RUSTS_BWOB_MAX_EXTERNAL_STATIC_BYTES` in `Config::load_with_env` right after `MANY_RUSTS_BWOB_MAX_LOCAL_HYDRATE_BYTES` using `parse_env_int`.

2. `src/action_key.rs`:
   - Extract `pub fn args_are_proc_macro(args: &[String]) -> bool` from `request_is_proc_macro(req: &ExecuteRequest) -> bool`, and have `request_is_proc_macro` call `args_are_proc_macro(&req.normalized_args)`.

3. `src/client/dag.rs`:
   ```rust
   fn default_true() -> bool {
       true
   }

   #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
   #[serde(rename_all = "snake_case")]
   pub enum NativeLibKind {
       Dylib,
       Static,
   }

   /// Path-independent native library link requirement observed from `-l` CLI flags.
   /// Never contains checkout-specific `-L native=` paths!
   #[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
   pub struct NativeLibSpec {
       pub kind: NativeLibKind,
       /// Resolved library name (`rename` when `-l NAME:RENAME` was passed, else `NAME`).
       pub name: String,
       /// True when `+verbatim` modifier was set (exact filename, not `lib<name>.{so,a}`).
       #[serde(default)]
       pub verbatim: bool,
       /// Relevant for `NativeLibKind::Static`: true when `+bundle` (default in rustc),
       /// false when `-bundle`.
       #[serde(default = "default_true")]
       pub bundle: bool,
   }

   /// Returns true for standard Linux glibc OS runtime libraries already shipped in the
   /// Client Base Sysroot (`sysroot/lib/`).
   pub fn is_standard_os_runtime_lib(name: &str) -> bool {
       matches!(name, "c" | "m" | "dl" | "pthread" | "rt" | "util" | "gcc_s")
   }

   /// Filters CLI native libs for recording on an emitted crate artifact:
   /// - If `is_proc_macro_output`: returns empty `Vec::new()` (never leak host proc-macro
   ///   link flags into downstream `bin`/`--test` links).
   /// - Otherwise (e.g. `.rlib` / `.rmeta`): omits `NativeLibKind::Static` entries with
   ///   `bundle == true` (already embedded inside the `.rlib`), deduplicating while
   ///   preserving first-seen order.
   pub fn filter_native_libs_for_dag_record(
       cli_libs: &[NativeLibSpec],
       is_proc_macro_output: bool,
   ) -> Vec<NativeLibSpec>;
   ```
   - Add `<digest>.libs.json` sidecar methods on `DagStore` (automatically pruned by `prune_expired_dag_files` in `src/client/cache.rs` since it ends in `.json`!):
     - `fn native_libs_path(&self, digest: &str) -> anyhow::Result<PathBuf>`: validates `CasStore::validate_digest(digest)?;` (matching `entry_path`/`linked_glibc_path`!) and returns `<dag_dir>/<ab>/<cd>/<digest>.libs.json`.
     - `pub fn record_native_libs(&self, output_digest: &str, libs: &[NativeLibSpec]) -> anyhow::Result<()>` (calls `self.native_libs_path(output_digest)?` and `write_json_atomic`).
     - `pub fn load_native_libs(&self, digest: &str) -> anyhow::Result<Option<Vec<NativeLibSpec>>>` (calls `self.native_libs_path(digest)?`, returns `Ok(None)` on `NotFound`, `Ok(Some(libs))` on hit).
   - Add `pub native_libs: Vec<NativeLibSpec>` to `ResolvedDeps` (update `src/client/dag.rs` lines `:757, :1211`, `src/client/collect.rs` lines `:1179, :1416, :1867`, `src/client/wrap.rs` line `:5264`).
   - Inside `ResolvedDepAccum` (shared by BOTH `resolve_transitive_closure_with_mode` and `resolve_transitive_closure_with_daemon_mode`!):
     - Track `native_libs: Vec<NativeLibSpec>` and `seen_native_libs: HashSet<NativeLibSpec>`.
     - Whenever a non-host-dylib dependency artifact (`!kind.is_host_dylib()`, i.e. NOT `.so` and NOT `.dylib`) is pushed into `ResolvedDepAccum::push`, load `dag_store.load_native_libs(&digest)` (best-effort: `Ok(Some(libs))` appends deduplicated specs in order; if `Ok(None)`, check paired sibling digest ONLY by artifact kind: `load_rmeta_pair` for `ArtifactKind::Rlib` or `load_rlib_pair` for `ArtifactKind::Rmeta`, so pipelined `.rmeta` and full `.rlib` both propagate `-l` specs seamlessly!).
     - Never propagate `-l` specs from `.so` / `.dylib` `proc-macro` inputs!

**Steps:**
1. Add `bwob_max_external_static_bytes` + env var parsing in `src/config.rs`.
2. Extract `args_are_proc_macro` in `src/action_key.rs`.
3. Implement `NativeLibKind`, `NativeLibSpec`, `is_standard_os_runtime_lib`, `filter_native_libs_for_dag_record`, `DagStore::{record_native_libs, load_native_libs}`, and `ResolvedDeps.native_libs` propagation in `src/client/dag.rs`, and update the 4 `ResolvedDeps` test literals (`collect.rs` × 3, `wrap.rs` × 1).

**Tests:**
- `config::tests::config_bwob_max_external_static_bytes_default_toml_and_env` (default `64 MiB`, TOML override, env override over TOML, invalid int rejection).
- `action_key::tests::args_are_proc_macro_matches_proc_macro_and_excludes_test_and_bin`.
- `client::dag::tests::dag_native_libs_sidecar_filtering_and_transitive_propagation` (verifies `static:+bundle` skipped on `.rlib`, `static:-bundle` and `dylib` preserved, `proc-macro` `.so` returns `[]` and never propagates into downstream `ResolvedDeps.native_libs`, and transitive `.rlib` -> `.rlib` -> `bin` propagation works in both sync and daemon-style closures including sibling `.rmeta`/`.rlib` fallback!).

**Done when:**
- On `precision-5770-vm`:
  - `cargo test --lib config::tests && cargo test --lib action_key::tests && cargo test --lib client::dag::tests` passes.
  - `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

**Commit:** `feat(m6d-2a): add bwob_max_external_static_bytes, args_are_proc_macro, and DagStore native lib propagation`

---

## Phase 6d-2a.2 — Augmented Sysroot Engine, In-Target `.so` Stubs & `lld_driver` `ext/<idx>/` Ordering

**Goal:** Extend `SysrootMetadata` with validated `ext_dirs`, implement `build_augmented_sysroot` (with stat-fingerprinted stub caching, `-L`-order `ext/<idx>/` resolution, `allow_external_dylibs`, `bwob_max_external_static_bytes` cap, and reactive `AnyHint` resolution) + `collect_in_target_native_so_entries` in `src/client/sysroot.rs`, and update `src/worker/lld_driver.rs` to pass `-L <sysroot>/<ext_dir>` ahead of `-L <sysroot>/lib` — verified live with `rust-lld`!

**Edit:**
- `src/client/sysroot.rs`
- `src/worker/lld_driver.rs`

**Contracts:**

1. `src/client/sysroot.rs` — `SysrootMetadata` extension:
   ```rust
   pub const MAX_SYSROOT_EXT_DIRS: usize = 128;

   #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
   pub struct SysrootMetadata {
       pub version: u32,
       pub target_triple: String,
       pub client_glibc: (u32, u32),
       pub pt_interp: String,
       pub has_pie_crt: bool,
       pub has_non_pie_crt: bool,
       /// Ordered external library subdirs inside the sysroot TreeBundle (e.g. `["ext/0", "ext/1"]`),
       /// passed to `ld.lld` via `-L <sysroot>/<dir>` in exact order ahead of `-L <sysroot>/lib`.
       #[serde(default)]
       pub ext_dirs: Vec<String>,
   }
   ```
   - In `load_sysroot_metadata(sysroot_dir)`: validate `ext_dirs`:
     - `ext_dirs.len() <= MAX_SYSROOT_EXT_DIRS`.
     - Each entry must match `"ext/<idx>"` where `<idx>` is non-empty ASCII digits only (`idx_str.bytes().all(|b| b.is_ascii_digit())`, rejecting `"+1"`!), has no leading zeros unless `"0"` (`idx_str == "0" || !idx_str.starts_with('0')`), parses as `u32`, and has strictly increasing numeric indices (so duplicate/traversal/out-of-order entries are rejected fail-closed!).

2. `src/client/sysroot.rs` — Reusable base data, stat-fingerprinted ELF64 stub cache & augmented sysroot engine:
   ```rust
   /// Cached unpacked client base sysroot data held in memory (e.g. by the client daemon)
   /// so augmented sysroot builds reuse `entries` and `cc_lib_dirs` without re-running `cc`
   /// or re-decoding the base TreeBundle.
   #[derive(Debug, Clone)]
   pub struct BaseSysrootCacheData {
       pub bundle: BaseSysrootBundle,
       pub entries: Vec<crate::tree_bundle::TreeEntry>,
       pub cc_lib_dirs: Vec<PathBuf>,
   }

   /// Builds both the packed `BaseSysrootBundle` and its reusable `BaseSysrootCacheData`.
   /// (`build_client_base_sysroot` delegates directly to this and returns `data.bundle`.)
   /// Non-Linux returns `Err(anyhow!("client virtual sysroot is only supported on Linux glibc hosts"))`.
   pub fn build_client_base_sysroot_with_data(
       target_triple: &str,
   ) -> anyhow::Result<BaseSysrootCacheData>;

   /// File stat fingerprint + fallback soname key for caching synthesized ELF64 stubs across builds.
   #[derive(Debug, Clone, PartialEq, Eq, Hash)]
   pub struct StubCacheKey {
       pub canonical_path: PathBuf,
       pub fallback_soname: String,
       pub len: u64,
       pub mtime_secs: i64,
       pub mtime_nanos: i64,
       pub dev: u64,
       pub ino: u64,
   }

   pub const MAX_ELF_STUB_CACHE_ENTRIES: usize = 512;

   /// Bounded in-memory cache of synthesized ELF64 stubs (clear-on-overflow at
   /// `MAX_ELF_STUB_CACHE_ENTRIES` = 512 so long-lived daemons stay bounded).
   #[derive(Debug, Default)]
   pub struct ElfStubCache {
       entries: HashMap<StubCacheKey, crate::elf_stub::SynthesizedElfStub>,
   }

   impl ElfStubCache {
       pub fn new() -> Self { Self::default() }
       pub fn len(&self) -> usize { self.entries.len() }
       pub fn is_empty(&self) -> bool { self.entries.is_empty() }
       pub fn get(&self, key: &StubCacheKey) -> Option<&crate::elf_stub::SynthesizedElfStub> {
           self.entries.get(key)
       }
       pub fn insert(&mut self, key: StubCacheKey, stub: crate::elf_stub::SynthesizedElfStub) {
           if self.entries.len() >= MAX_ELF_STUB_CACHE_ENTRIES && !self.entries.contains_key(&key) {
               self.entries.clear();
           }
           self.entries.insert(key, stub);
       }
   }
   ```
   *(All public methods on `ElfStubCache` are platform-agnostic, so non-Linux `cargo clippy --all-targets -- -D warnings` has 0 `dead_code` warnings! On `#[cfg(not(target_os = "linux"))]`, `build_client_base_sysroot_with_data`, `build_augmented_sysroot`, and `collect_in_target_native_so_entries` return clean `Err(...)` stubs.)*
   ```rust
   #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
   #[serde(rename_all = "snake_case")]
   pub enum ExternalLibKind {
       /// Dynamic library (`-l foo` or `-l dylib=foo`): searches `.so` first, then `.a`.
       Dylib,
       /// Static library (`-l static=foo`): searches `.a` only.
       Static,
       /// Reactive `missing_native_libs` hint (kind unknown): if `allow_external_dylibs`,
       /// captures `.so` stub AND (if a sibling `.a` exists in the same dir within cap) `.a`;
       /// if `!allow_external_dylibs`, captures `.a` only.
       AnyHint,
   }

   #[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
   pub struct ExternalLibRequest {
       pub kind: ExternalLibKind,
       pub name: String,
       #[serde(default)]
       pub verbatim: bool,
   }

   #[derive(Debug, thiserror::Error)]
   pub enum ExternalSysrootError {
       #[error("external static libraries exceed cap ({used_bytes} > {max_bytes} bytes)")]
       StaticCapExceeded { used_bytes: u64, max_bytes: u64 },
       #[error("external dynamic library {name} is disallowed for proc-macro remote linking")]
       DisallowedDylibForProcMacro { name: String },
       #[error("unable to resolve external library {name}")]
       UnresolvedLibrary { name: String },
       #[error("invalid or unsupported external library {path}: {reason}")]
       InvalidLibrary { path: String, reason: String },
       #[error("augmented sysroot error: {0}")]
       Other(String),
   }

   #[derive(Debug, Clone)]
   pub struct AugmentedSysrootRequest<'a> {
       /// Ordered external `-L native=<dir>` directories from the linking invocation's CLI.
       pub external_search_dirs: &'a [PathBuf],
       /// In-target `-L native=<dir>` directories from the linking invocation's CLI
       /// (used ONLY to skip external lookup when a library is already provided in-target!).
       pub in_target_native_dirs: &'a [PathBuf],
       /// External and/or reactive library requests to resolve.
       pub libs: &'a [ExternalLibRequest],
       /// True for `bin`/`--test` (allows `.so` stubs & GNU linker scripts);
       /// False for `proc-macro` (static `.a` archives ONLY — rejects any external `.so`!).
       pub allow_external_dylibs: bool,
       /// Cap on total unique external static `.a` archive bytes (e.g. `bwob_max_external_static_bytes`).
       pub max_external_static_bytes: u64,
   }

   /// Builds an augmented sysroot `TreeBundle` (`base + ext/<idx>/...`) preserving exact `-L`
   /// directory precedence (`ext/0` .. `ext/<N-1>` for CLI `external_search_dirs`, then
   /// `ext/<N>` for libraries resolved from default/compiler `cc_lib_dirs`, all ahead of `lib/`!).
   ///
   /// Exact rules (Note: reuse `STANDARD_RUNTIME_LIBS` in `src/client/sysroot.rs`; do NOT import
   /// from `crate::client::dag` because Wave 1 phases run in parallel!):
   /// 1. Deduplicate `libs` preserving order. Validate each `lib.name` with `validate_single_filename`
   ///    (rejecting empty, `"."`, `".."`, `'/'`, `'\0'`, `'"'`, or control chars).
   /// 2. Skip standard OS runtime libs (`STANDARD_RUNTIME_LIBS`: `c`, `m`, `dl`, `pthread`, `rt`,
   ///    `util`, `gcc_s`) ONLY when `!lib.verbatim && lib.kind != ExternalLibKind::Static` AND no
   ///    matching file for that lib exists in `external_search_dirs` (already in `lib/`! For
   ///    `ExternalLibKind::Static`, skip ONLY if `base.entries` already contains `lib/lib<name>.a`!).
   /// 3. Skip any `lib` already satisfied inside `in_target_native_dirs`:
   ///    - `Static`: `dir.join(verbatim ? name : format!("lib{name}.a"))` is a file starting with
   ///      `b"!<arch>\n"` (check first 8 bytes; never silently skip a thin archive!).
   ///    - `Dylib`: if `allow_external_dylibs`, `lib<name>.so` / verbatim `<name>` OR `lib<name>.a`
   ///      is a file; if `!allow_external_dylibs`, ONLY a file starting with `b"!<arch>\n"`!
   ///    - `AnyHint`: same as `Dylib` when `allow_external_dylibs`, else `Static` (must start with
   ///      `b"!<arch>\n"`, never skipping an in-target `.so` for `proc-macro`!).
   /// 4. Search `external_search_dirs` in exact index order `0..N`, then `base.cc_lib_dirs` (slot `N`):
   ///    - In each directory `dir`:
   ///      - `ExternalLibKind::Static`: look for `verbatim ? name : format!("lib{name}.a")`.
   ///      - `ExternalLibKind::Dylib`:
   ///        - If `verbatim`: look for `dir.join(name)`.
   ///        - Else: check `dir.join(format!("lib{name}.so"))` FIRST (if present and `!allow_external_dylibs`,
   ///          return `Err(ExternalSysrootError::DisallowedDylibForProcMacro { name })`!), else
   ///          `dir.join(format!("lib{name}.a"))`.
   ///      - `ExternalLibKind::AnyHint`:
   ///        - If `verbatim`: look for `dir.join(name)` (reject ELF `.so`/script with
   ///          `DisallowedDylibForProcMacro` if `!allow_external_dylibs`).
   ///        - Else: if `allow_external_dylibs`: check `lib<name>.so` and `lib<name>.a` in `dir`;
   ///          if `lib<name>.so` exists, capture it AND if sibling `lib<name>.a` also exists in `dir`,
   ///          pre-check its metadata size + first 8 bytes (`b"!<arch>\n"`) and capture it ONLY if
   ///          non-thin and fitting within remaining `max_external_static_bytes` (without mutating
   ///          `used_static_bytes`/`counted_static_paths` if oversized or thin!);
   ///          else if only `lib<name>.a` exists, capture `lib<name>.a` (enforcing cap!).
   ///          If `!allow_external_dylibs`: check `lib<name>.a` only (if only `lib<name>.so` exists
   ///          across all dirs, fail with `DisallowedDylibForProcMacro`).
   ///    - When a candidate file is found at slot `idx` (`dest_subdir = format!("ext/{idx}")`):
   ///      - Capture via generalized `capture_library_file_into(dest_subdir, ..., allow_dylibs, require_static, &mut static_budget, &mut visited, stub_cache)` where `visited` is keyed by `(dest_subdir.to_string(), canonical_path, entry_basename)` (never dropping a file needed in two distinct `ext/<idx>` slots!):
   ///        - **GNU linker script:** if `require_static` return `Err(ExternalSysrootError::InvalidLibrary { .. })`; if `!allow_dylibs` return `Err(ExternalSysrootError::DisallowedDylibForProcMacro { .. })`; otherwise parse & rewrite:
   ///          - `rewrite_file`: resolve via `[script_dir, external_search_dirs..., cc_lib_dirs...]`, recursively capture into `dest_subdir`, emit `format!("=/{dest_subdir}/{ref_base}")`!
   ///          - `rewrite_lib`: keep `flag.to_string()` AND if `flag` is `"-l<subname>"` / `"-l:<subfile>"` (not in `STANDARD_RUNTIME_LIBS`), queue it as a follow-up `ExternalLibRequest` (`Dylib`, `verbatim = flag.starts_with("-l:")`) so GNU linker scripts like `INPUT(libncurses.so.6 -ltinfo)` also pull in `-ltinfo`!
   ///        - **ELF64 `.so`:** if `require_static` return `Err(ExternalSysrootError::InvalidLibrary { .. })`; if `!allow_dylibs` return `Err(ExternalSysrootError::DisallowedDylibForProcMacro { .. })`; synthesize via `stub_cache` (stat fingerprint `StubCacheKey` using `MetadataExt::{len, mtime, mtime_nsec, dev, ino}`) + `synthesize_elf64_stub`, store at `{dest_subdir}/{soname}` + symlink `{dest_subdir}/{entry_basename} -> {soname}` if distinct.
   ///        - **Static archive (`.a`):** check `fs::metadata(path)?.len()` BEFORE reading full file into RAM; validate `!<arch>\n` (reject `!<thin>\n` with `InvalidLibrary`!), account its size against `static_budget` ONCE per unique canonical path (if `used_bytes > max_external_static_bytes`, return `Err(ExternalSysrootError::StaticCapExceeded { used_bytes, max_bytes })`!), store verbatim at `{dest_subdir}/{entry_basename}`.
   ///    - If no candidate found across all search dirs: return `Err(ExternalSysrootError::UnresolvedLibrary { name })`.
   /// 5. Fast path: if zero `ext/` entries were added, return `Ok(base.bundle.clone())` immediately!
   /// 6. Collect populated `ext_dirs` in strictly ascending numeric order (`"ext/0"`, `"ext/1"`, ...);
   ///    enforce `ext_dirs.len() <= MAX_SYSROOT_EXT_DIRS` (else `Err(ExternalSysrootError::Other(...))`).
   /// 7. Clone `base.entries`, replace `metadata.json` with updated `SysrootMetadata { ext_dirs, ..base.bundle.metadata.clone() }`,
   ///    append new `ext/` entries, deduplicate via `deduplicate_entries`, pack via `encode_tree_bundle`,
   ///    and return `BaseSysrootBundle`.
   pub fn build_augmented_sysroot(
       base: &BaseSysrootCacheData,
       req: &AugmentedSysrootRequest<'_>,
       stub_cache: &mut ElfStubCache,
   ) -> Result<BaseSysrootBundle, ExternalSysrootError>;
   ```

3. `src/client/sysroot.rs` — In-target `OUT_DIR` `.so` stub collector (for mounting in `native/<idx>/` alongside `.a` archives so `.so`-before-`.a` precedence is preserved!):
   ```rust
   #[derive(Debug, Clone, PartialEq, Eq)]
   pub enum InTargetNativeEntry {
       /// Synthesized ELF64 `.so` stub bytes to mount at `native/<idx>/<filename>`.
       StubBytes {
           filename: String,
           digest: String,
           bytes: Vec<u8>,
       },
       /// Relative symlink `native/<idx>/<filename> -> <target>` (e.g. `libfoo.so -> libfoo.so.1`).
       Symlink {
           filename: String,
           target: String,
       },
   }

   /// Helper: returns `true` iff `name` is a shared library filename: ends with `".so"` OR
   /// `rsplit_once(".so.")` has a non-empty suffix whose `.`-separated segments are all non-empty
   /// ASCII digits (e.g. `libfoo.so`, `libfoo.so.1`, `libfoo.so.1.2.3`; rejects auxiliary build
   /// files like `libfoo.so.d`, `libfoo.so.o`, `libfoo.so.tmp`!).
   pub fn is_shared_library_filename(name: &str) -> bool;

   /// Scans an in-target `-L native=<dir>` directory for ELF64 shared objects matching
   /// `is_shared_library_filename` (returning `Ok(Vec::new())` if `dir` does not exist with
   /// `ErrorKind::NotFound`, skipping directories) and synthesizes minimal ELF64 interface stubs
   /// + relative soname symlinks (using `stub_cache`) to be mounted in the exact same
   /// `native/<idx>/` sandbox directory alongside any `.a` archives!
   /// - Rejects GNU linker scripts or non-ELF `.so` files in `dir` with `Err` so caller falls back
   ///   cleanly to local linking rather than mis-linking.
   /// - Deterministic output sorted by filename; deduplicates identical entries and returns `Err`
   ///   on conflicting entries for the same `filename` (fail-closed, matching `deduplicate_entries`).
   pub fn collect_in_target_native_so_entries(
       dir: &Path,
       stub_cache: &mut ElfStubCache,
   ) -> anyhow::Result<Vec<InTargetNativeEntry>>;
   ```

4. `src/worker/lld_driver.rs`:
   - In `translate_cc_args_to_lld`: right BEFORE pushing `"-L", format!("{}/lib", sysroot_dir.display())`, iterate `for ext_dir in &meta.ext_dirs` and push `"-L"`, `sysroot_dir.join(ext_dir).to_string_lossy().into_owned()`!
   - Update `sample_meta` in `src/worker/lld_driver.rs:787` with `ext_dirs: Vec::new()`.

**Steps:**
1. Extend `SysrootMetadata` with `#[serde(default)] pub ext_dirs: Vec<String>` and validate it in `load_sysroot_metadata` (`src/client/sysroot.rs`).
2. Implement `BaseSysrootCacheData`, `build_client_base_sysroot_with_data`, `ElfStubCache`, `ExternalLibKind`/`ExternalLibRequest`/`ExternalSysrootError`/`AugmentedSysrootRequest`, `build_augmented_sysroot`, and `collect_in_target_native_so_entries` in `src/client/sysroot.rs` (gating Linux-only helpers cleanly under `#[cfg(target_os = "linux")]` with non-Linux error stubs so non-Linux `clippy --all-targets -- -D warnings` has 0 warnings!).
3. Update `src/worker/lld_driver.rs` to emit `-L <sysroot>/<ext_dir>` ahead of `-L <sysroot>/lib` and add unit test verifying exact `-L` order (`native/<idx>` -> `ext/0` -> `ext/1` -> `lib`).

**Tests:**
- `client::sysroot::tests::load_sysroot_metadata_validates_ext_dirs` (accepts empty, `["ext/0", "ext/2"]`; rejects unsorted `["ext/1", "ext/0"]`, duplicate `["ext/0", "ext/0"]`, traversal `["ext/../lib"]`, leading zero `["ext/01"]`, `> 128` entries).
- `client::sysroot::tests::build_augmented_sysroot_live_ext_so_script_copy_reloc_static_cap_and_proc_macro_guard` (`#[cfg(all(target_os = "linux", target_env = "gnu"))]`):
  - Compiles real external fixtures in a `TempDir` via `cc`:
    1. Versioned shared library `libm6d2ext.so.1` (with `-Wl,--version-script=...`, an exported function `m6d2_add`, AND an exported global variable `m6d2_magic` for `COPY` relocation!) plus a GNU linker script `libm6d2ext.so` (`GROUP ( <abs>/libm6d2ext.so.1 )`),
    2. Soname-less shared library `libnosoname.so` (built without `-Wl,-soname`),
    3. External static archive `libm6d2stat.a` (`ar rcs`),
    4. Thin archive `libthin.a` (`ar rcsT` — verifies rejection!).
  - Verifies:
    - `build_augmented_sysroot` with `allow_external_dylibs = true` builds a deterministic augmented `TreeBundle` containing `ext/0/libm6d2ext.so` (rewritten to `=/ext/0/libm6d2ext.so.1` with ZERO host paths!), tiny stub `ext/0/libm6d2ext.so.1`, stub `ext/0/libnosoname.so` (with `DT_SONAME == "libnosoname.so"`), and verbatim `ext/0/libm6d2stat.a`.
    - Unpacks read-only (with reverse-order RAII drop guard!), links a real C binary via `rust-lld` using `translate_cc_args_to_lld` (with `-lm6d2ext -lnosoname -lm6d2stat`, ZERO host `/usr/lib`!), and **executes the binary** with `LD_LIBRARY_PATH=<real_ext_dir>` asserting exit `0` and expected stdout!
    - `allow_external_dylibs = false` (`proc-macro` guard) rejects `libm6d2ext` with `ExternalSysrootError::DisallowedDylibForProcMacro`, while ALLOWING `libm6d2stat.a` (`Static`)!
    - `max_external_static_bytes = 1` rejects `libm6d2stat.a` with `ExternalSysrootError::StaticCapExceeded`!
    - Thin archive `libthin.a` is rejected with `ExternalSysrootError::InvalidLibrary`!
    - `collect_in_target_native_so_entries` synthesizes stubs + symlinks for `.so`s in an in-target dir and leaves `.a` untouched!
- `worker::lld_driver::tests::translate_cc_args_emits_ext_dirs_ahead_of_sysroot_lib` (verifies `-L <sandbox>/native/0` precedes `-L <sysroot>/ext/0`, `-L <sysroot>/ext/1`, `-L <sysroot>/lib`).

**Done when:**
- On `precision-5770-vm`:
  - `cargo test --lib client::sysroot::tests && cargo test --lib worker::lld_driver::tests` passes.
  - `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

**Commit:** `feat(m6d-2a): implement augmented sysroot resolver, in-target .so stub collector, and lld_driver ext_dirs`

---

## Phase 6d-2a.3 — Worker `executor.rs` `proc-macro`-Scoped `DT_NEEDED` Check & `missing_native_libs` Extraction

**Goal:** Scope `ClientVirtualSysroot` post-link `DT_NEEDED` allowlist verification strictly to `proc-macro` outputs (allowing external `.so` `DT_NEEDED` on `bin`/`--test`), and parse `lld` stderr `unable to find library -l<name>` diagnostics into `ExecutionOutcome::LinkFallback.missing_native_libs`.

**Edit:**
- `src/worker/executor.rs`

**Contracts:**

1. `pub(crate) fn parse_lld_missing_native_libs(stderr: &[u8]) -> Vec<String>`:
   - **JSON-aware decoding (CRITICAL for Cargo's `--error-format=json`!):**
     - Iterate lines of `String::from_utf8_lossy(stderr)`.
     - For any line whose trimmed content starts with `'{'`: try `serde_json::from_str::<serde_json::Value>(trimmed)` and recursively collect all `"rendered"`, `"message"`, and `"children"` strings into `texts` (mirroring `src/client/rewrite.rs::extract_diagnostic_texts`); if JSON parsing fails, push the raw line. Otherwise push the raw line.
   - Scan every line of every decoded text in `texts` for ALL occurrences of `"unable to find library -l"`:
     - Extract the substring immediately after `"unable to find library -l"`, take up to the first ASCII whitespace (stripping any trailing `'\r'`, `','`, `';'`, `')'`, `'"'`, `'\''`).
     - Validate token:
       - If it starts with `':'` (e.g. `":libfoo.so.1"` from `-l:libfoo.so.1`): validate the filename after `':'` is non-empty, `<= 128` bytes, not `"."`/`".."`, and contains no `'/'`, `'\\'`, `'\0'`, `'"'`, or control chars.
       - Otherwise (e.g. `"ssl"` from `-lssl`): validate non-empty, `<= 128` bytes, not `"."`/`".."`, and contains no `'/'`, `'\\'`, `'\0'`, `'"'`, or control chars.
     - Deduplicate preserving first-seen order, capped at `64` entries.

2. `LocalProcessExecutor::execute` in `src/worker/executor.rs`:
   - On non-zero exit when `ctx.link_mode == LinkMode::ClientVirtualSysroot`:
     - If `fallback_sentinel_path` exists: keep returning `ExecutionOutcome::LinkFallback { reason, missing_native_libs: Vec::new() }`.
     - Else if `stderr` contains a line with `"linking with "` and `"failed"`:
       - Compute `let missing_native_libs = parse_lld_missing_native_libs(&stderr);`.
       - Return `ExecutionOutcome::LinkFallback { reason, missing_native_libs }` (non-retryable by Coordinator, zero `speed_score` decay, structured hint forwarded to client!).
   - On zero exit, before uploading outputs (`src/worker/executor.rs:1106-1130`):
     - Compute `let enforce_os_dt_needed = ctx.link_mode == LinkMode::WorkerNativeLibc || (ctx.link_mode == LinkMode::ClientVirtualSysroot && crate::action_key::args_are_proc_macro(&ctx.normalized_args));`.
     - When `enforce_os_dt_needed && crate::elf::is_elf_bytes(&data)`: run `crate::elf::check_native_elf_dt_needed(&data)` -> `LinkFallback` on any disallowed `DT_NEEDED` or parse error!
     - When `ctx.link_mode == LinkMode::ClientVirtualSysroot && !enforce_os_dt_needed && crate::elf::is_elf_bytes(&data)`: still verify `crate::elf::parse_dt_needed(&data).is_ok()` (sanity check valid ELF, returning `LinkFallback` on corrupt ELF, while allowing external `.so` `DT_NEEDED` entries like `libssl.so.3` / `libm6d2ext.so.1`!).

**Steps:**
1. Implement `parse_lld_missing_native_libs` in `src/worker/executor.rs`.
2. Update `ClientVirtualSysroot` non-zero linker-failure handling and post-link `DT_NEEDED` check in `LocalProcessExecutor::execute`.
3. Add unit tests for `parse_lld_missing_native_libs` and for `ClientVirtualSysroot` `bin` (allowing external `DT_NEEDED`) vs `proc-macro` (rejecting external `DT_NEEDED`) and missing-lib `LinkFallback` extraction.

**Tests:**
- `worker::executor::tests::parse_lld_missing_native_libs_extracts_standard_verbatim_and_rejects_unsafe` (includes plain stderr, Cargo `--error-format=json` single-line JSON with escaped `\n` and multiple missing libs `-lfoo` + `-l:libbar.so.1`, and rejection of unsafe paths/backslashes/`..`).
- `worker::executor::tests::executor_virtual_sysroot_missing_lib_returns_link_fallback_with_hints`
- `worker::executor::tests::executor_virtual_sysroot_dt_needed_strict_for_proc_macro_and_open_for_bin`

**Done when:**
- On `precision-5770-vm`:
  - `cargo test --lib worker::executor::tests` passes.
  - `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

**Commit:** `feat(m6d-2a): scope virtual sysroot DT_NEEDED to proc-macro and extract missing_native_libs`

---

## Phase 6d-2a.4 — Classifier External `-L native=` & `-l` Spec Extraction (`src/client/classify.rs`)

**Goal:** Parse all `-l` flags into path-independent `cli_native_libs: Vec<NativeLibSpec>`, preserve ordered `external_native_search_dirs: Vec<PathBuf>` (stripped from `normalized_args`), and distinguish `proc-macro` (external static `.a` only) vs `bin`/`--test` (external dynamic `.so` + static `.a`) in `Classification::RemoteLinkable`.

**Edit:**
- `src/client/classify.rs`
- `src/client/wrap.rs` (2 `DagLocalContext` literals at `:381` and `:6088`, PLUS 1-line transitional guard at `:730` so `remote.requires_external_native_linking` falls back locally until Milestone `6d-2b` wires augmented sysroot linking — preserving 100% green `tests/m6c_remote_linking_e2e.rs` Test 6!)

**Contracts:**

1. `DagLocalContext` & `ClassifiedRemote` (`src/client/classify.rs`):
   - Add `pub cli_native_libs: Vec<crate::client::dag::NativeLibSpec>` to `DagLocalContext`.
   - Extract a shared `-l` value parser helper `parse_link_lib_value(val: &str) -> ParsedLinkLib` used by **BOTH** Pass 1 (`extract_dag_context` at `src/client/classify.rs:218-315`) **AND** Pass 2 (`classify_rustc_invocation` at `:1048-1128`):
     - In Pass 1 (`extract_dag_context`): handle both 2-arg `"-l"` and attached `"-l..."` **before** `is_two_arg_value_flag`, pushing every valid safe `Dylib`/`Static` `NativeLibSpec` into `DagLocalContext.cli_native_libs`! That ensures `LocalOnly` crates where `local_only!` fires early (e.g. `-C incremental=...` appearing before `-l z`) still preserve `cli_native_libs` for `DagStore`!
   - Add to `ClassifiedRemote`:
     ```rust
     pub cli_native_libs: Vec<crate::client::dag::NativeLibSpec>,
     pub external_native_search_dirs: Vec<PathBuf>,
     pub requires_external_native_linking: bool,
     ```
   - Exact field values at all 4 `ClassifiedRemote` construction sites in `src/client/classify.rs`:
     - `:1336` (metadata-only): `cli_native_libs`, `external_native_search_dirs`, `requires_external_native_linking: false`
     - `:1379` (compiled `lib`/`rlib`): `cli_native_libs`, `external_native_search_dirs`, `requires_external_native_linking: false`
     - `:1528` (`remote_shard` for `ShardableLocalLink`): `cli_native_libs: Vec::new()`, `external_native_search_dirs: Vec::new()`, `requires_external_native_linking: false`
     - `:1591` (`Classification::RemoteLinkable`): `cli_native_libs`, `external_native_search_dirs`, `requires_external_native_linking`
   - Remove now-unused private `fn is_allowed_native_link_lib` (`src/client/classify.rs:478-480`) in favor of `crate::client::dag::is_standard_os_runtime_lib` so `cargo clippy --all-targets -- -D warnings` has 0 `dead_code` warnings!
   - Update `src/client/wrap.rs`:
     - `:381` (`dag_context_from_classified`): `cli_native_libs: classified.cli_native_libs.clone()`.
     - `:6088` (test literal): `cli_native_libs: Vec::new()`.
     - `:730` (transitional guard in `run_wrap_inner` until `M6d-2b` wires augmented sysroots): `if !want_remote_link || remote.requires_external_native_linking` -> fall back via `run_shardable_or_local_fallback(...)`!

2. Exact `-L native=` & `-l` classification rules in `classify_rustc_invocation`:
   - **`LibSearchKind::Native(d)` (`src/client/classify.rs:1009-1024`):**
     - If `is_in_allowed_target_roots(&dir_abs)`: unchanged (intern into `native_search_dirs`, emit `-L native=/__many_rusts__/native/{idx}`).
     - Else (external `-L native=<dir>`): push `dir_abs` to `external_native_search_dirs` (deduplicating while preserving first-seen CLI order!) and set `has_external_native_search_dir = true`. Do **NOT** emit into `normalized_args` (never leak host paths to workers!) and do **NOT** immediately set `remote_link_disqualified = true`!
   - **`-l` parsing (`src/client/classify.rs:1048-1128`):**
     - Validate `lookup_name` is non-empty, not `"."`, not `".."`, and contains no `'/'`, `'\0'`, `'"'`, or control chars (else set `remote_link_disqualified = true`, and if bundled static `local_only!("unsafe static library name")`).
     - **`kind == "static"`:** parse `+bundle`/`-bundle` (default `true`) and `+verbatim`/`-verbatim` (default `false`); push `NativeLibSpec { kind: NativeLibKind::Static, name: lookup_name, verbatim: is_verbatim, bundle }` to `cli_native_libs`; keep existing `pending_static_libs` (when `bundle`) for `rlib` bundling and `remote_link_static_libs` for in-target verbatim collection!
     - **`kind == "dylib"`:** parse `+verbatim`/`-verbatim` (default `false`); push `NativeLibSpec { kind: NativeLibKind::Dylib, name: lookup_name, verbatim: is_verbatim, bundle: false }` to `cli_native_libs`; if `is_verbatim || !is_standard_os_runtime_lib(lookup_name)`, set `has_external_dylib_lib = true`!
     - **Bare `-l <name>[:<rename>]` (no `=`):** push `NativeLibSpec { kind: NativeLibKind::Dylib, name: lookup_name, verbatim: false, bundle: false }` to `cli_native_libs`; if `!is_standard_os_runtime_lib(lookup_name)`, set `has_external_dylib_lib = true`!
     - **Any other `kind`** (`framework`, `raw-dylib`, `link-arg`, etc.): set `remote_link_disqualified = true` (unchanged!).
   - **`RemoteLinkable` eligibility (`src/client/classify.rs:1416-1424` & `:1560-1620`):**
     - Compute `in_target_verbatim_static_files` and `has_external_static_lib`:
       - For each `(name, is_verbatim)` in `remote_link_static_libs`: check if `filename` (`name` if verbatim, else `lib{name}.a`) exists in `native_search_dirs`. If found and `is_verbatim`, add to `in_target_verbatim_static_files`; if NOT found in `native_search_dirs`, set `has_external_static_lib = true` (do NOT fail `RemoteLinkable` just because a static `.a` lives outside `target/`!).
     - `let proc_macro_disqualified = remote_link_kind == RemoteLinkKind::ProcMacro && has_external_dylib_lib;` (keeps `proc-macro` strictly free of external dynamic `.so`s while allowing external static `.a`s under `CLIENT_VIRTUAL_SYSROOT`!).
     - `let requires_external_native_linking = has_external_native_search_dir || has_external_dylib_lib || has_external_static_lib;`.
     - Return `Classification::RemoteLinkable` when `remote_link_kind != RemoteLinkKind::None && !remote_link_disqualified && !proc_macro_disqualified && !linker_plugin_lto`!
     - *(Note: `rlib` crates at line 1365 still require `pending_static_libs` [bundled `+bundle` static libs] to resolve in `native_search_dirs`, falling back to `LocalOnly` if an `rlib` bundles an external static `.a` — while preserving `cli_native_libs` in `DagLocalContext`!)*

**Steps:**
1. Update `extract_dag_context` (Pass 1), `DagLocalContext`, `ClassifiedRemote`, `LibSearchKind::Native`, `-l` parsing, and `RemoteLinkable` eligibility in `src/client/classify.rs` (removing dead `is_allowed_native_link_lib`).
2. Update `src/client/wrap.rs` (`:381`, `:6088`, and `:730` transitional `requires_external_native_linking` guard).
3. Update existing test `src/client/classify.rs:2667-2714` to match the new split (`-l ssl` / `-l alias:ssl` / `-l dylib=ssl` stay `LocalOnly` for `proc-macro` and become `RemoteLinkable { requires_external_native_linking: true }` for `bin`; `-L native=/usr/lib` and missing `-l static:-bundle=missing_foo` become `RemoteLinkable { requires_external_native_linking: true }` for both `bin` and `proc-macro`; `-l framework=` / `-C linker=` / `-C target-feature=+crt-static` / unsafe `-C link-arg=` remain disqualified for both!), and add dedicated M6d-2 classifier tests.

**Tests:**
- `client::classify::tests::classify_external_native_libs_bin_vs_proc_macro_and_modifiers`:
  - `bin` with `-L native=/opt/ext/lib -l ssl -l dylib:+verbatim=libcustom.so.1 -l static:-bundle=foo` -> `Classification::RemoteLinkable` with `requires_external_native_linking == true`, `external_native_search_dirs == ["/opt/ext/lib"]` (stripped from `normalized_args`!), and exact `cli_native_libs`.
  - `proc-macro` with `-l ssl` -> disqualified (`LocalOnly`, NOT `RemoteLinkable`!).
  - `proc-macro` with `-L native=/opt/ext/lib -l static=my_static` -> `Classification::RemoteLinkable` with `requires_external_native_linking == true`.
  - `rlib` with `-l static:-bundle=foo -l z` -> `Classification::RemoteEligible` with `cli_native_libs` preserved!
  - `LocalOnly` crate where `-C incremental=/tmp/inc` precedes `-l z` -> `DagLocalContext.cli_native_libs` preserves `z`!
  - `-l framework=Security` and unsafe `-l ../evil` / `-l .` still disqualify `RemoteLinkable`.

**Done when:**
- On `precision-5770-vm`:
  - `cargo test --lib client::classify::tests && cargo test --test m6c_remote_linking_e2e` passes.
  - `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

**Commit:** `feat(m6d-2a): extract external -L native dirs and -l specs in classifier`
