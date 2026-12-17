# Plan: Milestone 2 — `OUT_DIR` Hygiene, 128 MiB Source Cap & Granular Collection Diagnostics

This plan implements Milestone 2 of `docs/DESIGN_THIN_TARGET_AND_COMPAT.md`: expanding `OUT_DIR` tree-bundle hygiene to exclude native libraries (`*.a`, `*.lib`, `*.so`, `*.so.*`, `*.dylib`, `*.dll`), Rust intermediates (`*.rlib`, `*.rmeta`), and compiled native binaries detected by strict magic bytes (ELF/Mach-O/PE); raising both `client.max_source_bytes` and `coordinator.max_source_bytes` defaults from `64 MiB` to `128 MiB` while keeping `crates.io` zero-upload fetch digest-identical; and replacing opaque `"input_collection_failed"` fallbacks with granular trace sub-reasons (`input_collection_src_budget_exceeded`, `input_collection_out_dir_budget_exceeded`, `input_collection_out_dir_symlink`, `input_collection_io_error`, `input_collection_failed`).

## Prerequisites

- Base branch: `main` at `5af0543` or later (independent of Milestone 1).
- Toolchain: stable `rustc` / `cargo` (e.g. `1.99.1`) on Linux x86_64.
- Work in a git worktree under `.claude/worktrees/<name>` on a dedicated branch; never edit the primary checkout directly.

## Read first

- `docs/DESIGN_THIN_TARGET_AND_COMPAT.md` §2.2C, §3 (M2 row), §5 (Milestone 2).
- `src/tree_bundle.rs` lines 15–45, 530–685, 725–895, 1555–1695 (`TreePackExclusions`, `tree_dir_allowed`, `tree_entry_allowed`, `walk_tree_items`, `fingerprint_directory`, `pack_directory`).
- `src/config.rs` lines 135–155, 200–215, 295–315, 1360–1375, 2565–2585, 2895–2920.
- `src/client/daemon.rs` lines 1765–1815, 17745–17865 (`TreeBundleCache::exclusions_hash`, `tree_bundle_cache_exclusions_hash_distinguishes_hygiene_fields`).
- `src/client/collect.rs` lines 570–740, 840–935, 1005–1660, 2935–3135 (`walk_source_tree`, `walk_source_tree_pending`, `build_out_dir_tree_exclusions`, `collect_cargo_inputs_*`).
- `src/client/wrap.rs` lines 2470–2500, 3770–3820, 7115–7140 and `src/client/rustdoc_wrap.rs` lines 2010–2035.
- `tests/m7_trace_profiler_e2e.rs` lines 525–560 and `tests/m7a_out_dir_hygiene_e2e.rs` lines 890–1240.

## What it is, and what it is not

- **What works when done:**
  - `OUT_DIR` tree packing (both bundled `pack_directory`/`fingerprint_directory` and non-bundle `walk_source_tree`/`walk_source_tree_pending`) skips `*.a`, `*.lib`, `*.so`, `*.so.*`, `*.dylib`, `*.dll`, `*.rlib`, `*.rmeta`, and compiled ELF/Mach-O/PE binaries anywhere in `OUT_DIR` when `out_dir_hygiene` is enabled (honoring `keep_rel_paths` overrides and never following symlinks for magic-byte reads).
  - Default `max_source_bytes` is `128 MiB` on both client and coordinator (within `MAX_TREE_BUNDLE_EXTRACT_BYTES = 256 MiB`), so crates like `aws-lc-sys` (`68 MiB` source) and `protobuf-src` (`OUT_DIR` with `bin/protoc` and `lib*.a`) compile remotely instead of falling back locally.
  - Client traces report exact failure reasons (`input_collection_src_budget_exceeded`, `input_collection_out_dir_budget_exceeded`, `input_collection_out_dir_symlink`, `input_collection_io_error`, `input_collection_failed`).
- **What is out of scope:**
  - Do NOT filter files inside `CARGO_MANIFEST_DIR` (`src/`) for `-sys` crates (breaks coordinator `crates.io` zero-upload `TreeBundle` digest verification).
  - Do NOT skip oversized `OUT_DIR` trees based on static `.rs` scanning for `include*!`.
  - No client local CAS, overlay hydration, or thin-binary stubs (Milestones 3a, 3b, 4).

## Decisions this plan relies on

| ID | Summary |
|---|---|
| D1 | Expand `out_dir_hygiene` in `src/tree_bundle.rs` to exclude `*.a`, `*.lib`, `*.so`, `*.so.*`, `*.dylib`, `*.dll`, `*.rlib`, `*.rmeta`, and regular files matching strict compiled-binary magic bytes (ELF `\x7fELF`, Mach-O 32/64-bit or fat `0xCAFEBABE`/`0xBEBAFECA` with `nfat_arch` in `1..=16` and valid Mach-O `cputype` at offset `8..12`, PE `MZ` + `e_lfanew` -> `PE\0\0`). Never exclude by bare `+x` mode bits and never follow symlinks for magic-byte reads (`O_NOFOLLOW` + `metadata().is_file()`). Always honor `keep_rel_paths`. |
| D2 | Bump `STAT_FINGERPRINT_DOMAIN` to `"shardc-tree-stat-v2"` in `src/tree_bundle.rs` and hash `OUT_DIR_HYGIENE_RULES_VERSION: u8 = 2` into `TreeBundleCache::exclusions_hash` in `src/client/daemon.rs` so cached stat fingerprints and tree bundles invalidate cleanly. |
| D3 | Raise both `client.max_source_bytes` (`DEFAULT_CLIENT_MAX_SOURCE_BYTES`) and `coordinator.max_source_bytes` (`DEFAULT_COORDINATOR_MAX_SOURCE_BYTES`) from `64 MiB` to `128 MiB`. |
| D4 | Add `Result<CollectedCargoInputs, InputCollectionError>` variants (`try_collect_cargo_inputs_with_options`, `try_collect_cargo_inputs_with_daemon_options`) while keeping existing `Option`-returning `collect_cargo_inputs*` wrappers delegating via `.ok()`, avoiding churn across 25 existing unit tests. |

## Versions

No new crate dependencies are added.

## Phase dependency graph

```
Phase 1 (OUT_DIR hygiene + magic bytes + cache version) ──▶ Phase 3 (Granular InputCollectionError + E2E)
Phase 2 (Raise max_source_bytes defaults to 128 MiB)    [independent — runs in parallel with Phase 1!]
```

- **Wave 1 (parallel):** Phase 1 (`src/tree_bundle.rs`, `src/client/daemon.rs`, `src/client/collect.rs`) and Phase 2 (`src/config.rs`) have 100% disjoint **Edit** lists.
- **Wave 2:** Phase 3 runs after Phase 1 merges (shares `src/client/collect.rs`).

---

## Phase 1: Expand `OUT_DIR` hygiene (native libs + strict magic-byte binaries) & cache version

**Goal:** Exclude native libraries, Rust intermediates, and compiled ELF/Mach-O/PE binaries anywhere in `OUT_DIR` across both tree-bundle and non-bundle walkers while honoring `keep_rel_paths` and invalidating stale daemon bundle caches.

**Edit:**
- `src/tree_bundle.rs`
- `src/client/daemon.rs`
- `src/client/collect.rs`

**Contracts:**

In `src/tree_bundle.rs`:
```rust
const STAT_FINGERPRINT_DOMAIN: &str = "shardc-tree-stat-v2";

/// Monotonic version of `out_dir_hygiene` filtering rules, mixed into
/// `TreeBundleCache::exclusions_hash` so rule upgrades never hit stale cache entries.
pub(crate) const OUT_DIR_HYGIENE_RULES_VERSION: u8 = 2;

/// Returns `true` if `path` (opened with `O_NOFOLLOW` and verified `is_file()`,
/// never following symlinks) begins with strict compiled native binary magic bytes:
/// - ELF: `\x7fELF`
/// - Mach-O 32/64-bit: `0xFEEDFACE`, `0xCEFAEDFE`, `0xFEEDFACF`, `0xCFFAEDFE`
/// - Mach-O universal/fat: `0xCAFEBABE` (big-endian) or `0xBEBAFECA` (little-endian)
///   with `n >= 12`, `nfat_arch` (`hdr[4..8]`) in `1..=16`, and `cputype` (`hdr[8..12]`)
///   having `(cputype & !0x0300_0000)` in `{7 /* x86 */, 12 /* arm */, 18 /* ppc */}`
///   (distinguishing fat Mach-O binaries from Java `.class` files)
/// - PE/COFF: `b"MZ"` with valid `u32` LE `e_lfanew` at offset `0x3c` (`>= 0x40`, `<= 4096`)
///   pointing to `b"PE\0\0"`
/// Returns `false` on any I/O error, symlink (`ELOOP`), non-regular file, or short file.
pub(crate) fn is_compiled_native_binary(path: &Path) -> bool;

/// Returns `true` if `rel_str` is kept by `out_dir_hygiene` / `dedup_archive_rel_dirs`
/// and (when `exclusions.out_dir_hygiene` is `true` and `is_regular_file` is `true`
/// and `rel_str` is not in `exclusions.keep_rel_paths`) `entry_path` is not a compiled
/// native binary.
pub(crate) fn tree_entry_allowed_with_path(
    rel_str: &str,
    depth: usize,
    is_file: bool,
    entry_path: Option<&Path>,
    exclusions: &TreePackExclusions,
) -> bool;
```
Keep existing `pub(crate) fn tree_entry_allowed(rel_str: &str, depth: usize, is_file: bool, exclusions: &TreePackExclusions) -> bool` delegating to `tree_entry_allowed_with_path(rel_str, depth, is_file, None, exclusions)` so existing callers/tests compile unchanged.

**Delicate logic:**
1. **Shared-library versioned `.so.*` helper (`fn is_versioned_shared_object_name(file_name: &str) -> bool`):**
   - Split on the **first** `".so."`: `let Some((prefix, suffix)) = file_name.split_once(".so.") else { return false; };`.
   - Return `!prefix.is_empty() && !suffix.is_empty() && suffix.split('.').all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()))` (accepts `libfoo.so.1`, `libfoo.so.1.2.3`; rejects `libfoo.so.rs`, `foo.so.txt`, `foo.so..`, `foo.so.1.`, `.so.1`).
2. **Exact ordering inside `tree_entry_allowed_with_path` (preserving existing fast paths and `dedup_archive_rel_dirs`):**
   - First, keep the existing `skip_cargo_markers` check (`src/tree_bundle.rs:576–581`).
   - Second, keep the existing fast path `if !exclusions.out_dir_hygiene && exclusions.dedup_archive_rel_dirs.is_empty() { return true; }` (`src/tree_bundle.rs:582–584`) — critical so `src/` walks never open files for magic-byte sniffing.
   - Third, check `keep_rel_paths` exact match (`if exclusions.keep_rel_paths.iter().any(|k| k == rel_str) { return true; }`).
   - Fourth, when `exclusions.out_dir_hygiene` is `true`:
     - Extract `file_name` (`Path::new(rel_str).file_name().and_then(|n| n.to_str()).unwrap_or("")`) and `ext` (`Path::new(rel_str).extension().and_then(|e| e.to_str())`).
     - If `matches!(ext, Some("o" | "obj" | "d" | "dep" | "pdb" | "a" | "lib" | "so" | "dylib" | "dll" | "rlib" | "rmeta")) || is_versioned_shared_object_name(file_name)` -> return `false`.
     - If `is_file` and `let Some(path) = entry_path` and `is_compiled_native_binary(path)` -> return `false`.
   - Fifth, preserve the existing `if !exclusions.dedup_archive_rel_dirs.is_empty() && matches!(ext, Some("a" | "lib"))` block (`src/tree_bundle.rs:592–601`) for callers with `out_dir_hygiene: false`.
   - Otherwise return `true`.
3. **Strict symlink-safe magic-byte sniffing in `is_compiled_native_binary(path: &Path) -> bool`:**
   - Open `path` with `fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(path)` (using `std::os::unix::fs::OpenOptionsExt`; `libc` is already a direct dependency and `src/tree_bundle.rs` is Unix-only). If open fails (including `ELOOP` on symlinks) or `!file.metadata().is_ok_and(|m| m.is_file())`, return `false`.
   - Read up to 64 bytes (`let mut hdr = [0u8; 64];` looping on `read` until `n >= 64` or `Ok(0)`).
   - If `n < 4`, return `false`.
   - **ELF:** `&hdr[0..4] == b"\x7fELF"` -> `true`.
   - **Mach-O 32/64:** `matches!(&hdr[0..4], [0xfe, 0xed, 0xfa, 0xce] | [0xce, 0xfa, 0xed, 0xfe] | [0xfe, 0xed, 0xfa, 0xcf] | [0xcf, 0xfa, 0xed, 0xfe])` -> `true`.
   - **Mach-O fat/universal (disambiguated from Java `.class`):**
     - If `&hdr[0..4] == [0xca, 0xfe, 0xba, 0xbe]` (big-endian `FAT_MAGIC`): require `n >= 12`, read `nfat_arch = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]])` and `cputype = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]])`; return `(1..=16).contains(&nfat_arch) && matches!(cputype & !0x0300_0000, 7 | 12 | 18)`.
     - If `&hdr[0..4] == [0xbe, 0xba, 0xfe, 0xca]` (little-endian `FAT_CIGAM`): require `n >= 12`, read `nfat_arch = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]])` and `cputype = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]])`; return `(1..=16).contains(&nfat_arch) && matches!(cputype & !0x0300_0000, 7 | 12 | 18)`.
     - *(Java `.class` files have `0xCAFEBABE`, `minor_u16 = 0`, `major_u16 = 45..=70`, so `nfat_arch` is `>= 45`, rejected by `1..=16`, and `hdr[8..12]` is the constant pool, rejected by `cputype`.)*
   - **PE/COFF:** `&hdr[0..2] == b"MZ"` and `n >= 64`:
     - Read `e_lfanew = u32::from_le_bytes([hdr[0x3c], hdr[0x3d], hdr[0x3e], hdr[0x3f]])`.
     - Require `(0x40..=4096).contains(&e_lfanew)`.
     - Seek to `SeekFrom::Start(u64::from(e_lfanew))` and `read_exact(&mut sig)` (4 bytes); return `sig == *b"PE\0\0"`.
   - Otherwise return `false`.

**Steps:**

1. In `src/tree_bundle.rs`:
   - Bump `STAT_FINGERPRINT_DOMAIN` to `"shardc-tree-stat-v2"` and add `pub(crate) const OUT_DIR_HYGIENE_RULES_VERSION: u8 = 2;`.
   - Implement `is_versioned_shared_object_name`, `is_compiled_native_binary`, and `tree_entry_allowed_with_path` per the contract & delicate logic above, and delegate `tree_entry_allowed` to `tree_entry_allowed_with_path(..., None, exclusions)`.
   - In `walk_tree_items` (line ~649): call `tree_entry_allowed_with_path(&rel_str, entry.depth(), ft.is_file(), ft.is_file().then_some(entry.path()), exclusions)`.
   - Add unit tests in `src/tree_bundle.rs`:
     - `is_compiled_native_binary_distinguishes_elf_macho_pe_from_text_and_java_class` (tests ELF, Mach-O 64-bit, Mach-O fat arm64+x86_64 BE and LE, Java `.class` version 52 & 65, valid PE with `e_lfanew=0x80` -> `PE\0\0`, plain text `"MZ hello world"`, short/empty files, and a symlink pointing to an ELF file [must return `false`!]).
     - `out_dir_hygiene_excludes_libs_versioned_so_rlib_and_native_binaries_while_honoring_keep_paths` (tests `libfoo.a`, `sub/libbar.lib`, `libx.so`, `libx.so.1.2`, `libx.so.rs` [kept!], `foo.so..` [kept!], `foo.so.1.` [kept!], `.so.1` [kept!], `liby.dylib`, `z.dll`, `a.rlib`, `a.rmeta`, fake ELF `bin/protoc` [excluded!], executable script `gen.rs` with `0o755` [kept!], and a kept `keep_rel_paths` ELF binary [kept!]).

2. In `src/client/daemon.rs`:
   - In `TreeBundleCache::exclusions_hash` (lines ~1773–1777): include `crate::tree_bundle::OUT_DIR_HYGIENE_RULES_VERSION` in the initial byte array hashed into BLAKE3 when `exclusions.out_dir_hygiene` is `true` (e.g. `[u8::from(skip_standard_dirs), u8::from(skip_cargo_markers), if exclusions.out_dir_hygiene { crate::tree_bundle::OUT_DIR_HYGIENE_RULES_VERSION } else { 0 }]`).
   - Update `tree_bundle_cache_exclusions_hash_distinguishes_hygiene_fields` (`src/client/daemon.rs:17748–17859`):
     - Under `out_dir_hygiene: true`, `build/libfoo.a` is now excluded by `out_dir_hygiene` itself (`m_hygiene.entry_count == 1`). Update the assertions in this test cleanly:
       1. Keep all existing `exclusions_hash` assertions (`h_base`, `h_hygiene`, `h_dedup_a`, `h_dedup_reordered`, `h_keep_a`, `h_keep_reordered`).
       2. For `m_hygiene` (`with_hygiene`): assert `m_hygiene.entry_count == 1` (`gen.rs` only), `m_hygiene.digest != m_base.digest`, `pack_calls == 2`, `meta_hits == 0`.
       3. For `m_dedup` (`with_dedup_a`): assert `m_dedup.entry_count == 1`, **`assert_eq!(m_dedup.digest, m_hygiene.digest)`** (since both exclude `a.o` and `build/libfoo.a`), and `pack_calls == 3` (proving `exclusions_hash` keyed `with_dedup_a` separately from `with_hygiene`!).
       4. Keep `m_dedup_hit` (`with_dedup_reordered`, `pack_calls == 3`, `meta_hits == 1`) and `m_keep` (`with_keep_a`, `entry_count == 2`, `digest != m_dedup.digest`, `pack_calls == 4`).
       5. Add `dedup_only = TreePackExclusions { out_dir_hygiene: false, dedup_archive_rel_dirs: vec!["build".to_string()], ..Default::default() }` at the end of the test: pack `out_dir` into `m_dedup_only` and assert `m_dedup_only.entry_count == 2` (`gen.rs` + `a.o`), `m_dedup_only.digest != m_base.digest`, `m_dedup_only.digest != m_hygiene.digest`, and `pack_calls == 5`.

3. In `src/client/collect.rs`:
   - Update `walk_source_tree` (line ~611) and `walk_source_tree_pending` (line ~699) to call `crate::tree_bundle::tree_entry_allowed_with_path(&rel_str, entry.depth(), ft.is_file(), ft.is_file().then_some(entry.path()), exclusions)` so non-bundle mode matches bundle mode identically.
   - Update `collect_out_dir_hygiene_filters_intermediates_and_dedups_native_archives_both_modes` (`src/client/collect.rs:2937–3133`) so `build/deep/libdeep.a` is now verified **excluded** by `out_dir_hygiene` (expected `legacy_out_paths == ["out/extra.o", "out/gen.rs"]` and `bundled_out_paths == ["extra.o", "gen.rs"]`), and also add a fake ELF binary `bin/protoc` in that test verifying both legacy and bundled modes exclude it!

**Tests:**
- Unit (`src/tree_bundle.rs`):
  - `is_compiled_native_binary_distinguishes_elf_macho_pe_from_text_and_java_class`.
  - `out_dir_hygiene_excludes_libs_versioned_so_rlib_and_native_binaries_while_honoring_keep_paths`.
  - Existing `pack_and_fingerprint_out_dir_hygiene_filters_intermediates_and_honors_keep_paths` and `pack_directory_dedup_archive_rel_dirs_is_direct_child_only_and_honors_keep_paths`.
- Unit (`src/client/daemon.rs`):
  - `tree_bundle_cache_exclusions_hash_distinguishes_hygiene_fields`.
- Unit (`src/client/collect.rs`):
  - `collect_out_dir_hygiene_filters_intermediates_and_dedups_native_archives_both_modes`.

**Done when:**
- `XDG_CONFIG_HOME=/nonexistent cargo test --lib tree_bundle::tests -- --test-threads=8` passes.
- `XDG_CONFIG_HOME=/nonexistent cargo test --lib client::daemon::tests::tree_bundle_cache_exclusions_hash_distinguishes_hygiene_fields -- --test-threads=8` passes.
- `XDG_CONFIG_HOME=/nonexistent cargo test --lib client::collect::tests::collect_out_dir_hygiene -- --test-threads=8` passes.
- `cargo check --all-targets` passes.

**Commit:** `feat(out-dir): exclude native libs and compiled binaries in out_dir_hygiene`

---

## Phase 2: Raise default `max_source_bytes` to 128 MiB on client & coordinator

**Goal:** Allow large `-sys` registry crates like `aws-lc-sys` (`68 MiB`) to compile remotely with `crates.io` zero-upload fetch parity by raising both client and coordinator `max_source_bytes` defaults from `64 MiB` to `128 MiB`.

**Edit:**
- `src/config.rs`

**Contracts:**

In `src/config.rs`:
```rust
pub const DEFAULT_CLIENT_MAX_SOURCE_BYTES: u64 = 128 * 1024 * 1024;
pub const DEFAULT_COORDINATOR_MAX_SOURCE_BYTES: u64 = 128 * 1024 * 1024;
```

**Steps:**

1. In `src/config.rs`:
   - Define `pub const DEFAULT_CLIENT_MAX_SOURCE_BYTES: u64 = 128 * 1024 * 1024;` and use it in `ClientConfig::default()` (`max_source_bytes: DEFAULT_CLIENT_MAX_SOURCE_BYTES`, line ~144).
   - Update `DEFAULT_COORDINATOR_MAX_SOURCE_BYTES` (line ~205) from `64 * 1024 * 1024` to `128 * 1024 * 1024`.
   - Update `config_coordinator_crates_io_defaults_and_env_overrides` (line ~2575) to assert `128 * 1024 * 1024`.
   - Update `config_max_source_bytes_env_override_and_extract_limit_validation` (lines ~2899–2910):
     - Assert default is `128 * 1024 * 1024`.
     - Change the env override value from `"134217728"` (128 MiB, now equal to default) to `"201326592"` (192 MiB) so the test still genuinely verifies `SHARDC_MAX_SOURCE_BYTES` overrides the default while staying under the 256 MiB extract cap.

**Tests:**
- Unit (`src/config.rs`):
  - `config_coordinator_crates_io_defaults_and_env_overrides`.
  - `config_max_source_bytes_env_override_and_extract_limit_validation`.

**Done when:**
- `XDG_CONFIG_HOME=/nonexistent cargo test --lib config::tests -- --test-threads=8` passes.
- `cargo check --all-targets` passes.

**Commit:** `feat(config): raise default client and coordinator max_source_bytes to 128 MiB`

---

## Phase 3: Granular `InputCollectionError` diagnostics & E2E coverage

**Goal:** Distinguish `src` budget overflow, `OUT_DIR` budget overflow, `OUT_DIR` symlinks, and I/O errors in client traces instead of collapsing all failures into `"input_collection_failed"`, and verify `OUT_DIR` binary/library exclusion end-to-end.

**Edit:**
- `src/client/collect.rs`
- `src/client/wrap.rs`
- `src/client/rustdoc_wrap.rs`
- `tests/m7_trace_profiler_e2e.rs`
- `tests/m7a_out_dir_hygiene_e2e.rs`

**Contracts:**

In `src/client/collect.rs`:
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputCollectionError {
    SrcBudgetExceeded,
    OutDirBudgetExceeded,
    OutDirSymlink,
    IoError,
    Other,
}

impl InputCollectionError {
    pub fn fallback_reason(self) -> &'static str {
        match self {
            Self::SrcBudgetExceeded => "input_collection_src_budget_exceeded",
            Self::OutDirBudgetExceeded => "input_collection_out_dir_budget_exceeded",
            Self::OutDirSymlink => "input_collection_out_dir_symlink",
            Self::IoError => "input_collection_io_error",
            Self::Other => "input_collection_failed",
        }
    }
}

pub fn try_collect_cargo_inputs_with_options(
    classified: &ClassifiedRemote,
    resolved_deps: &ResolvedDeps,
    manifest_dir: Option<&Path>,
    out_dir_env: Option<&Path>,
    max_source_bytes: u64,
    options: CollectOptions,
) -> Result<CollectedCargoInputs, InputCollectionError>;

pub async fn try_collect_cargo_inputs_with_daemon_options(
    classified: &ClassifiedRemote,
    resolved_deps: &ResolvedDeps,
    manifest_dir: Option<&Path>,
    out_dir_env: Option<&Path>,
    max_source_bytes: u64,
    daemon: &DaemonClient,
    options: CollectOptions,
) -> Result<CollectedCargoInputs, InputCollectionError>;
```
Keep `collect_cargo_inputs`, `collect_cargo_inputs_with_mode`, `collect_cargo_inputs_with_options`, `collect_cargo_inputs_with_daemon`, `collect_cargo_inputs_with_daemon_mode`, and `collect_cargo_inputs_with_daemon_options` returning `Option<CollectedCargoInputs>` by delegating `.ok()` to `try_collect_cargo_inputs_*`, so all existing unit tests remain untouched.

**Steps:**

1. In `src/client/collect.rs`:
   - Define `InputCollectionError` and `fallback_reason()` per contract above.
   - Define an internal `enum TreeWalkError { BudgetExceeded, Io, Other }` and update private `walk_source_tree` (line ~572) and `walk_source_tree_pending` (line ~661) to return `Result<bool, TreeWalkError>` (returning `Err(TreeWalkError::BudgetExceeded)` on `checked_add` / `> max_source_bytes`, `Err(TreeWalkError::Other)` on `entry.path().strip_prefix(root_norm)` failure, and `Err(TreeWalkError::Io)` on `WalkDir`/metadata/read errors).
   - Implement `try_collect_cargo_inputs_with_options` and `try_collect_cargo_inputs_with_daemon_options` mapping every failure branch cleanly:
     - `manifest_dir` `src` bundle `pack_directory` / `daemon.pack_tree_bundle`: `Ok(None)` -> `SrcBudgetExceeded`, `Err(_)` -> `IoError`; non-bundle `walk_source_tree*`: `BudgetExceeded` -> `SrcBudgetExceeded`, `Io` -> `IoError`, `Other` -> `Other`; `strip_prefix` / `all_normal_components` / `!saw_tracked_path` -> `Other`.
     - Standalone `input_rs_abs` (`manifest_dir == None`): `meta.len()` or `data.len()` `> max_source_bytes` -> `SrcBudgetExceeded`; `!meta.is_file()` or invalid filename -> `Other`; metadata/read error -> `IoError`.
     - `OUT_DIR`: symlink -> `OutDirSymlink`; `symlink_metadata` non-`NotFound` error -> `IoError`; bundle `Ok(None)` -> `OutDirBudgetExceeded`, `Err(_)` -> `IoError`; non-bundle `BudgetExceeded` -> `OutDirBudgetExceeded`, `Io` -> `IoError`, `Other` -> `Other`.
     - Resolved deps / native search dirs / daemon `hash_files` errors -> `IoError` (BLAKE3 TOCTOU mismatch -> `IoError`).
   - Delegate `collect_cargo_inputs_with_options` and `collect_cargo_inputs_with_daemon_options` to `try_collect_cargo_inputs_*().ok()`.
   - Add unit tests in `src/client/collect.rs`:
     - `try_collect_cargo_inputs_distinguishes_src_budget_out_dir_budget_and_out_dir_symlink`.

2. In `src/client/wrap.rs` and `src/client/rustdoc_wrap.rs`:
   - Update `use crate::client::collect::{...}` imports in `src/client/wrap.rs:26` and `src/client/rustdoc_wrap.rs:21` to import `try_collect_cargo_inputs_with_options` / `try_collect_cargo_inputs_with_daemon_options` as needed.
   - Update `src/client/wrap.rs:2473` (daemon path) to call `try_collect_cargo_inputs_with_daemon_options` and record `err.fallback_reason().to_string()` in trace + `fallback_reason` + `tracing::debug!(reason = err.fallback_reason(), ...)`.
   - Update `src/client/wrap.rs:3774` (direct `--no-daemon` path) to call `try_collect_cargo_inputs_with_options` and pass `err.fallback_reason()` to `t.set_fallback(...)` and `run_shardable_or_local_fallback`.
   - Update `src/client/wrap.rs:7118` (`try_client_assembler_sharding`) to call `try_collect_cargo_inputs_with_daemon_options` and log `reason = err.fallback_reason()`.
   - Update `src/client/rustdoc_wrap.rs:2014` (`run_remote_rustdoc`) to call `try_collect_cargo_inputs_with_daemon_options` and set `fallback_reason = err.fallback_reason().to_string()`.

3. In `tests/m7_trace_profiler_e2e.rs` and `tests/m7a_out_dir_hygiene_e2e.rs`:
   - Update `tests/m7_trace_profiler_e2e.rs:551`: change `Some("input_collection_failed")` to `Some("input_collection_src_budget_exceeded")`.
   - In `tests/m7a_out_dir_hygiene_e2e.rs`: add `"SHARDC_TRACE_FILE"` to `SANITIZED_ENV_VARS` and import `shardc::client::trace::TraceRecord` for reading the JSONL trace file in Part 2.
   - Add E2E test `out_dir_hygiene_excludes_nested_archives_shared_libs_and_elf_binaries_and_reports_out_dir_budget` in `tests/m7a_out_dir_hygiene_e2e.rs`:
     - Part 1: Crate whose `build.rs` writes `gen.rs` (`pub fn answer() -> u32 { 42 }`) plus oversized (>600 KiB) `build/nested/libbig.a`, `lib/libfoo.so.1`, and `bin/protoc` (starting with `\x7fELF`), built with `SHARDC_MAX_SOURCE_BYTES=524288` -> compiles **remotely** with 0 fallbacks!
     - Part 2: Crate whose `build.rs` writes an oversized (>600 KiB) non-binary `.dat` file in `OUT_DIR`, built with `SHARDC_MAX_SOURCE_BYTES=524288` -> falls back locally with trace `fallback_reason == Some("input_collection_out_dir_budget_exceeded")`.

**Tests:**
- Unit (`src/client/collect.rs`):
  - `try_collect_cargo_inputs_distinguishes_src_budget_out_dir_budget_and_out_dir_symlink`.
- E2E (`tests/m7_trace_profiler_e2e.rs` & `tests/m7a_out_dir_hygiene_e2e.rs`):
  - Updated `m7_trace_profiler_e2e` (`input_collection_src_budget_exceeded`).
  - `out_dir_hygiene_excludes_nested_archives_shared_libs_and_elf_binaries_and_reports_out_dir_budget`.

**Done when:**
- `XDG_CONFIG_HOME=/nonexistent cargo test --lib client::collect::tests -- --test-threads=8` passes.
- `cargo test --test m7_trace_profiler_e2e --test m7a_out_dir_hygiene_e2e -- --test-threads=4` passes.
- `cargo check --all-targets` passes.

**Commit:** `feat(collect): report granular input collection failure reasons and add hygiene E2E`
