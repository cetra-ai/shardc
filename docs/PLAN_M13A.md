# Plan M13a: Dual-Host Proc-Macro Shadowing & Mach-O Path-Leak Scanning

This plan implements **Milestone M13a** of [DESIGN_M13_MACOS_SILICON.md](DESIGN_M13_MACOS_SILICON.md): enabling Apple Silicon (`aarch64-apple-darwin`) clients to offload Rust crates that depend on proc-macros (`serde`, `tokio`, `clap`, `thiserror`, `tracing`, etc.) onto Linux (`x86_64-unknown-linux-gnu` / `aarch64-unknown-linux-gnu`) workers via lazy recursive dual-host proc-macro shadowing, while adding Mach-O 64-bit canonical path-leak scanning (`.rlib` `.rcgu.o` members and standalone binaries) and pre-installing the `aarch64-apple-darwin` stdlib in the Linux worker image. Zero Coordinator code changes and zero new Cargo dependencies are required.

---

## Prerequisites

- Base commit: `d40a992` on branch `m13-macos-design` (from `origin/main` `c64b55c` + approved `docs/DESIGN_M13_MACOS_SILICON.md`).
- Build/test host: Rust compilation and tests run on `big-server-vm` (`flock /tmp/mr-big-build.lock`, `touch` synced files after `rsync`, unset `RUSTC_WRAPPER` / `RUSTC_WORKSPACE_WRAPPER` / `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER` / `RUSTUP_TOOLCHAIN`). Never run `cargo` or `rustc` locally on `ragnarok`.

## Read First

- `docs/DESIGN_M13_MACOS_SILICON.md` (§1, §2, §3.1, §3.4, §4 D13-2 / D13-7, §5, §6 M13a)
- `src/path_leak.rs` (lines 1–622)
- `deploy/Dockerfile.worker` (lines 1–59) and `scripts/test_packaging.sh` (Check 5, lines 485–556)
- `src/client/dag.rs` (lines 1–640)
- `src/client/env.rs` (lines 160–190, 915–1215)
- `src/client/collect.rs` (lines 25–60, 1108–1380)
- `src/client/wrap.rs` (lines 645–750, 1475–1900, 2015–2070, 2185–2385, 3615–3780, 4495–4765, 5265–5355, 8135–8215)
- `src/client/daemon.rs` (lines 350–640, 965–1160, 2300–2330, 3545–3575, 3940–4080, 5540–5610, 9230–9305, 9650–9690)
- `src/action_key.rs` (lines 140–249) and `src/coordinator/state.rs` (lines 4255–4561)

---

## What It Is, and What It Is Not

**What works when M13a is done:**
- Linux worker images pre-install the `aarch64-apple-darwin` rustup stdlib so tenants can compile Apple Silicon `.rlib` / `.rmeta` crates without auto-install privileges.
- `path_leak` inspects both ELF and Mach-O 64-bit objects (standalone and inside `ar` `.rlib` archives), catching `/__shardc__/src`, `/__shardc__/ws`, and `/__shardc__/out` canonical path leaks in Apple Silicon `.rlib`s from day one.
- Client `DagStore` durably persists host-target `BuildRecipe` files (`*.recipe.json`, indexed by `.rlib`, `.rmeta`, and `.dylib` digests) and `(macos_digest, worker_host_triple) -> ShadowMapping` files (`*.shadow.<triple>.json`, storing shadow `.rlib`, `.rmeta`, `.so`, `linked_glibc`, and `transitive_rlibs`), all `*.json` files automatically pruned by existing 30-day `prune_expired_dag_files`.
- When a non-Linux client (e.g., `aarch64-apple-darwin`) compiles a target crate that depends on a proc-macro `.dylib` (including nested proc-macros such as `sqlx-macros -> serde -> serde_derive`), the client queries the daemon for an eligible Linux worker triple and minimum `glibc`, deduplicates concurrent builds with an advisory `flock`, lazily shadow-compiles the proc-macro host subtree bottom-up on Linux (`LinkMode::WorkerNativeLibc`, `prefer_remote_queue = true`, `omit_output_blobs = true`, synthesized Linux `CARGO_CFG_*`, rewritten `-C split-debuginfo=off`), and swaps `.dylib` → `.so` with `min_worker_glibc` on the downstream remote request.
- Any incompatible proc-macro (untracked externs, native libs, Darwin-specific `--cfg`, missing local sources, or Linux compile failure) is negatively cached in the daemon and fails open to local compilation with zero broken builds. Evicted shadow `.so` CAS entries trigger clean invalidation + local fallback instead of failing the build.

**Out of scope (deferred to later M13 milestones):**
- Remote Mach-O linking (`bin` / `--test`), macOS `.tbd` Virtual Sysroot, `tapi stubify`, and `codesign` → **M13b-1 / M13b-2**.
- Remote C / C++ / Objective-C cross-compilation via `clang` → **M13c**.
- Cross-OS CGU / bitcode sharding (`try_client_assembler_sharding`), debug `.dSYM` linking (`llvm-dsymutil`), `shardc doctor` macOS diagnostics, and Linux `Prewarmer` support → **M13d**.

---

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| **D13-1** | 100% Linux worker fleet (`x86_64-unknown-linux-gnu` / `aarch64-unknown-linux-gnu`) cross-compiling for `aarch64-apple-darwin`. |
| **D13-2** | Durable Build Recipes in `DagStore` + lazy recursive bottom-up shadow compilation (`host_triple = target_triple = worker_host_triple`, `LinkMode::WorkerNativeLibc`, `max_worker_glibc` / `min_worker_glibc`, synthesized Linux `CARGO_CFG_*`, Cargo `-C metadata` preserved). |
| **D13-7** | Preserve M9a-2 multi-tenant Action Cache isolation strictly (no cross-tenant writes to `PUBLIC_NAMESPACE`; shadow `.so`/`.rlib` outputs stay in the caller's namespace in CAS with `omit_output_blobs = true`). |
| **User Q5** | Parallelize independent phases aggressively. |

---

## Versions

Zero new Cargo or system crate dependencies are added in M13a. All binary parsing (`src/path_leak.rs`) and `flock` locking (`libc::flock`, already `libc = "0.2.191"` in `Cargo.toml`) reuse existing dependencies.

---

## Phase Dependency Graph & Parallel Execution

```text
  Phase 13a.1 ──(src/path_leak.rs)───────────────────────────────────────────┐
  Phase 13a.2 ──(deploy/Dockerfile.worker, scripts/test_packaging.sh, docs)──┼──► Phase 13a.5
  Phase 13a.3 ──(src/client/{dag,env,shadow,mod}.rs) ──► Phase 13a.4 ────────┘    (tests/m13a_...rs)
                                                         (src/client/{daemon,wrap,shadow}.rs)
```

- **Wave 1 (3-way parallel, 100% disjoint Edit lists):** `13a.1`, `13a.2`, and `13a.3` cut from `d40a992` in separate worktrees.
- **Wave 2 (after merging `13a.3`):** `13a.4`.
- **Wave 3 (after merging `13a.1`, `13a.2`, `13a.4`):** `13a.5`.

---

## Phase 13a.1 — Mach-O 64-Bit Canonical Path-Leak Scanning

**Goal:** Extend `src/path_leak.rs` with zero-dependency Mach-O 64-bit section scanning so canonical sandbox path leaks are detected in both standalone Mach-O binaries and Mach-O `.rcgu.o` members inside `ar` `.rlib` archives.

**Edit:**
- `src/path_leak.rs`

**Contracts:**
Add these constants to `src/path_leak.rs` alongside the existing ELF/AR constants:
```rust
const MACHO_MAGIC_64_LE: &[u8; 4] = &[0xcf, 0xfa, 0xed, 0xfe]; // MH_MAGIC_64 (0xfeedfacf LE)
const MACHO_MAGIC_64_BE: &[u8; 4] = &[0xfe, 0xed, 0xfa, 0xcf]; // MH_CIGAM_64 (0xfeedfacf BE)
const MACHO_FAT_MAGIC: &[u8; 4] = &[0xca, 0xfe, 0xba, 0xbe];
const MACHO_FAT_CIGAM: &[u8; 4] = &[0xbe, 0xba, 0xfe, 0xca];
const MACHO_HEADER_64_LEN: u64 = 32;
const LC_SEGMENT_64: u32 = 0x19;
const SEGMENT_COMMAND_64_LEN: u64 = 72;
const SECTION_64_LEN: u64 = 80;
const MACHO_SECTION_TYPE_MASK: u32 = 0xff;
const S_ZEROFILL: u32 = 0x01;
const S_GB_ZEROFILL: u32 = 0x0c;
const S_THREAD_LOCAL_ZEROFILL: u32 = 0x12;
const MAX_MACHO_LOAD_COMMANDS: u32 = 65_536;
```

Exact Mach-O fixed-field C-string helper and target section filter:
```rust
fn trim_cstr_field(raw: &[u8]) -> &[u8] {
    match raw.iter().position(|&b| b == 0) {
        Some(pos) => &raw[..pos],
        None => raw,
    }
}

fn is_target_macho_section(segname: &[u8], sectname: &[u8]) -> bool {
    matches!(
        (segname, sectname),
        (b"__TEXT", b"__cstring")
            | (b"__TEXT", b"__const")
            | (b"__DATA_CONST", b"__const")
            | (b"__DATA", b"__const")
            | (b"__DATA", b"__data")
    )
}
```

Exact object dispatcher shared by `scan_reader` and `scan_ar_archive`:
```rust
fn scan_object_range(
    reader: &dyn RandomRead,
    base: u64,
    len: u64,
    needles: &PathLeakNeedles,
    out: &mut CanonicalPathLeaks,
)
```

**Steps:**
1. Add the Mach-O constants, `trim_cstr_field`, and `is_target_macho_section`.
2. Implement `scan_macho64_range(reader: &dyn RandomRead, base: u64, len: u64, needles: &PathLeakNeedles, out: &mut CanonicalPathLeaks)`:
   - Return early if `len < MACHO_HEADER_64_LEN`, `base.checked_add(len).is_none_or(|end| end > reader.len())`, or `out.both()`.
   - Read the 32-byte `mach_header_64` at `base`.
   - Select `Endian::Little` for `MACHO_MAGIC_64_LE`, `Endian::Big` for `MACHO_MAGIC_64_BE`; return early for any other magic (including `MACHO_FAT_MAGIC` / `MACHO_FAT_CIGAM`).
   - Parse `ncmds = endian.read_u32(&hdr, 16)` and `sizeofcmds = endian.read_u32(&hdr, 20) as u64` (using existing `Endian::read_u32(buf: &[u8], offset: usize)`).
   - Reject malformed/oversized headers: if `ncmds > MAX_MACHO_LOAD_COMMANDS`, return early; compute `cmds_end = MACHO_HEADER_64_LEN.checked_add(sizeofcmds)` and reject if `None` or `> len`.
   - Walk load commands starting at `cmd_rel = MACHO_HEADER_64_LEN` while `cmd_idx < ncmds && cmd_rel + 8 <= cmds_end && !out.both()`:
     - Read 8-byte `cmd_hdr` at `base + cmd_rel`; parse `cmd = endian.read_u32(&cmd_hdr, 0)` and `cmdsize = endian.read_u32(&cmd_hdr, 4)`. If `cmdsize < 8` or `cmd_rel.checked_add(cmdsize as u64).is_none_or(|end| end > cmds_end)`, break safely.
     - If `cmd == LC_SEGMENT_64` and `(cmdsize as u64) >= SEGMENT_COMMAND_64_LEN`:
       - Read 4-byte `nsects_buf` at `base + cmd_rel + 64`; `nsects = endian.read_u32(&nsects_buf, 0)`.
       - Validate `(nsects as u64).checked_mul(SECTION_64_LEN).and_then(|b| SEGMENT_COMMAND_64_LEN.checked_add(b)).is_some_and(|need| need <= cmdsize as u64)`.
       - For each `i in 0..nsects`:
         - Increment `total_sections += 1`; if `total_sections > MAX_SECTIONS`, return early.
         - Read 80-byte `sec` at `base + cmd_rel + SEGMENT_COMMAND_64_LEN + (i as u64) * SECTION_64_LEN`.
         - Extract `sectname = trim_cstr_field(&sec[0..16])`, `segname = trim_cstr_field(&sec[16..32])`, `size = endian.read_u64(&sec, 40)`, `offset = endian.read_u32(&sec, 48) as u64`, `flags = endian.read_u32(&sec, 64)`.
         - Skip if `!is_target_macho_section(segname, sectname)`, `size == 0`, `offset == 0`, or `(flags & MACHO_SECTION_TYPE_MASK)` is `S_ZEROFILL | S_GB_ZEROFILL | S_THREAD_LOCAL_ZEROFILL`.
         - Validate `offset.checked_add(size).is_some_and(|end| end <= len)` (skip corrupt section safely).
         - Call existing `scan_range_streaming(reader, base + offset, size, needles, out)`.
     - Advance `cmd_rel += cmdsize as u64`.
3. Implement `scan_object_range`: read the first 4 bytes at `base` (when `len >= 4`), match:
   - `ELF_MAGIC` → `scan_elf_range(reader, base, len, needles, out)`
   - `MACHO_MAGIC_64_LE | MACHO_MAGIC_64_BE` → `scan_macho64_range(reader, base, len, needles, out)`
   - `MACHO_FAT_MAGIC | MACHO_FAT_CIGAM` → explicit no-op (ensuring no `dead_code` warning under `-D warnings`)
   - `_` → no-op.
4. Update `scan_reader` (both the `>= 8` non-AR path and the `4..8` path) and `scan_ar_archive` (replacing the `ELF_MAGIC` check at line 535) to call `scan_object_range`. In `scan_ar_archive` right at the `resolved_name` filter (line 528, **after** BSD `#1/<len>` decoding), also skip `resolved_name == b"__.SYMDEF" || resolved_name == b"__.SYMDEF SORTED"`.

**Tests (in `src/path_leak.rs`):**
- `macho64_le_detects_src_in_cstring_and_out_in_data_const` (synthetic 64-bit LE Mach-O with `LC_SEGMENT_64`, `__TEXT,__cstring` containing `/__shardc__/src/foo.rs`, `__DATA_CONST,__const` containing `/__shardc__/out/gen.rs` → both `embeds_src` and `embeds_out` true).
- `macho64_ignores_debug_and_code_and_zerofill_sections` (needles placed in `__DWARF,__debug_str`, `__TEXT,__text`, and `S_ZEROFILL` `__DATA,__bss` → both false).
- `macho64_ar_rlib_with_bsd_long_name_and_symdef_detects_leak_and_skips_rmeta` (BSD `ar` archive containing `#1/16` `__.SYMDEF SORTED`, `lib.rmeta` with needle, and `#1/28` long-named Mach-O `.rcgu.o` with `/__shardc__/ws/crate` → detects `embeds_src` from `.rcgu.o`, ignores `lib.rmeta` and `__.SYMDEF SORTED`).
- `macho64_fat_universal_and_truncated_and_corrupt_cmdsize_fail_closed_no_panic` (fat `0xcafebabe`, `cmdsize == 0`, `nsects == u32::MAX`, out-of-bounds section `offset + size` → returns `CanonicalPathLeaks::default()` without panicking).
- `macho64_file_scanner_matches_bytes_scanner_across_chunk_boundary` (needle straddling the 64 KiB `CHUNK_SIZE` boundary inside `__TEXT,__const`, verified via both `scan_bytes_for_canonical_path_leaks` and `scan_file_for_canonical_path_leaks`).

**Done when:**
- On `big-server-vm`: `cargo test --lib path_leak` and `cargo clippy --all-targets -- -D warnings` pass with 0 warnings.

**Commit:**
`feat(path-leak): add Mach-O 64-bit and BSD ar member scanning`

---

## Phase 13a.2 — Worker Image `aarch64-apple-darwin` Stdlib Pre-Installation

**Goal:** Pre-install the `aarch64-apple-darwin` rustup cross-target stdlib in `deploy/Dockerfile.worker`, verify it in `scripts/test_packaging.sh`, and document it in `docs/DEPLOY_CLOUD.md`.

**Edit:**
- `deploy/Dockerfile.worker`
- `scripts/test_packaging.sh`
- `docs/DEPLOY_CLOUD.md`

**Steps:**
1. In `deploy/Dockerfile.worker`:
   - Directly after `ARG RUST_TOOLCHAIN=stable`, add `ARG RUST_EXTRA_TARGETS="aarch64-apple-darwin"`.
   - Inside the `USER 1000:1000` `RUN` block right after installing rustup with `--default-toolchain "${RUST_TOOLCHAIN}" --profile minimal --no-modify-path`, add:
     ```dockerfile
     && for target in ${RUST_EXTRA_TARGETS}; do rustup target add --toolchain "${RUST_TOOLCHAIN}" "${target}"; done \
     ```
     before `&& bwrap --version && rustc -vV && rustup target list --installed && /usr/bin/cc --version`.
2. In `scripts/test_packaging.sh` (Check 5, runtime checks for `deploy/Dockerfile.worker`):
   - Assert `ARG RUST_EXTRA_TARGETS` is declared after `FROM ${RUNTIME_BASE_IMAGE}` and includes `aarch64-apple-darwin`.
   - Assert a `RUN` line in the runtime stage invokes `rustup target add`.
3. In `docs/DEPLOY_CLOUD.md` (§2, worker build args):
   - Document `RUST_EXTRA_TARGETS` (default: `aarch64-apple-darwin`, pre-installing the Apple Silicon cross-target stdlib for macOS clients).

**Tests:**
- Run `bash scripts/test_packaging.sh` locally (all 5 checks pass).

**Done when:**
- `bash scripts/test_packaging.sh` passes with `ALL 5 PACKAGING SMOKE CHECKS PASSED`.

**Commit:**
`build(worker): pre-install aarch64-apple-darwin rustup target in worker image`

---

## Phase 13a.3 — Durable Build Recipes, Shadow Mappings & Shadow Rewrite Engine

**Goal:** Add durable `BuildRecipe` and `ShadowMapping` persistence to `DagStore`, expose `CARGO_CFG_*` rewriting helpers in `src/client/env.rs`, and implement the pure dual-host shadow eligibility, recipe rewriting, and advisory `flock` locking primitives in a new `src/client/shadow.rs` module.

**Edit:**
- `src/client/dag.rs`
- `src/client/env.rs`
- `src/client/shadow.rs` *(new)*
- `src/client/mod.rs`

**Contracts:**

1. In `src/client/dag.rs`, add these public types and `DagStore` methods:
```rust
pub const BUILD_RECIPE_VERSION: u32 = 1;
pub const SHADOW_MAPPING_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RecipeExtern {
    pub arg_idx: usize,
    pub attached_eq: bool,
    pub prefix_with_eq: String,
    pub filename: String,
    pub digest: String,
    pub artifact_kind: ArtifactKind,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BuildRecipe {
    pub version: u32,
    pub crate_name: String,
    pub is_proc_macro: bool,
    pub host_triple: String,
    pub target_triple: String,
    pub rustc_release: String,
    pub rustc_commit_hash: String,
    pub rustc_commit_date: String,
    pub llvm_version: String,
    pub normalized_args: Vec<String>,
    pub input_rs_abs: PathBuf,
    pub input_rs_arg_idx: usize,
    pub input_rs_is_relative: bool,
    pub manifest_dir: Option<PathBuf>,
    pub cwd: PathBuf,
    pub out_dir_env: Option<PathBuf>,
    pub normalized_env: Vec<(String, String)>,
    pub direct_externs: Vec<RecipeExtern>,
    pub cli_native_libs: Vec<NativeLibSpec>,
    pub has_untracked_externs: bool,
    pub has_native_search_dirs: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ShadowArtifactEntry {
    pub filename: String,
    pub digest: String,
    pub size_bytes: u64,
    pub is_executable: bool,
    pub artifact_kind: ArtifactKind,
    pub source_macos_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ShadowMapping {
    pub version: u32,
    pub worker_host_triple: String,
    pub rustc_release: String,
    pub rustc_commit_hash: String,
    pub rlib: Option<ShadowArtifactEntry>,
    pub rmeta: Option<ShadowArtifactEntry>,
    pub so: Option<ShadowArtifactEntry>,
    pub linked_glibc: Option<(u32, u32)>,
    pub transitive_rlibs: Vec<ShadowArtifactEntry>,
}
```
Methods on `DagStore`:
```rust
pub fn record_build_recipe(&self, artifact_digest: &str, recipe: &BuildRecipe) -> anyhow::Result<()>;
pub fn load_build_recipe(&self, artifact_digest: &str) -> anyhow::Result<Option<BuildRecipe>>;
pub fn record_shadow_mapping(
    &self,
    macos_digest: &str,
    worker_host_triple: &str,
    mapping: &ShadowMapping,
) -> anyhow::Result<()>;
pub fn load_shadow_mapping(
    &self,
    macos_digest: &str,
    worker_host_triple: &str,
) -> anyhow::Result<Option<ShadowMapping>>;
pub fn remove_shadow_mapping(
    &self,
    macos_digest: &str,
    worker_host_triple: &str,
) -> anyhow::Result<()>;
pub fn shadow_lock_path(
    &self,
    macos_digest: &str,
    worker_host_triple: &str,
) -> anyhow::Result<PathBuf>;
```
Storage paths (all inside `<root>/<ab>/<cd>/`, validated via `CasStore::validate_digest` and triple allowlist `[A-Za-z0-9_-]+` with `1 <= len <= 128`, atomic write via existing `write_json_atomic`):
- `<root>/<ab>/<cd>/<digest>.recipe.json`
- `<root>/<ab>/<cd>/<digest>.shadow.<worker_host_triple>.json`
- `<root>/<ab>/<cd>/<digest>.shadow.<worker_host_triple>.lock` *(advisory `flock` file; note `prune_expired_dag_files` sweeps `*.json` files)*

Load methods return `Ok(None)` on missing file, corrupted JSON, or mismatched `version`. `remove_shadow_mapping` ignores `ErrorKind::NotFound`.

2. In `src/client/env.rs`, add:
```rust
/// Rewrites host/target-derived `CARGO_CFG_*` entries in `env_vars` to match
/// `worker_host_triple` (`x86_64-unknown-linux-gnu` or `aarch64-unknown-linux-gnu`),
/// stripping macOS/Darwin-specific cfg vars and returning a deduplicated, key-sorted
/// `Vec<crate::proto::EnvVar>` (built via `BTreeMap`).
/// Returns `None` if `worker_host_triple` is unsupported.
pub fn synthesize_linux_shadow_env(
    env_vars: &[(String, String)],
    worker_host_triple: &str,
) -> Option<Vec<crate::proto::EnvVar>>
```
Exact rules:
- Accept only `"x86_64-unknown-linux-gnu"` (arch `"x86_64"`) and `"aarch64-unknown-linux-gnu"` (arch `"aarch64"`); return `None` otherwise.
- Insert all `(k, v)` from `env_vars` into a `BTreeMap<String, String>`, tracking `saw_any_cfg = true` if any `k.starts_with("CARGO_CFG_")`, while skipping keys matching `k.starts_with("CARGO_CFG_TARGET_")` or `matches!(k.as_str(), "CARGO_CFG_UNIX" | "CARGO_CFG_MACOS" | "CARGO_CFG_DARWIN" | "CARGO_CFG_WINDOWS" | "CARGO_CFG_APPLE")`.
- If `saw_any_cfg`: insert the 8 canonical Linux keys (`CARGO_CFG_TARGET_ARCH`, `CARGO_CFG_TARGET_ENDIAN="little"`, `CARGO_CFG_TARGET_ENV="gnu"`, `CARGO_CFG_TARGET_FAMILY="unix"`, `CARGO_CFG_TARGET_OS="linux"`, `CARGO_CFG_TARGET_POINTER_WIDTH="64"`, `CARGO_CFG_TARGET_VENDOR="unknown"`, `CARGO_CFG_UNIX=""`).
- Convert the `BTreeMap` into `Vec<crate::proto::EnvVar>`.

3. In `src/client/shadow.rs` (exported via `pub mod shadow;` in `src/client/mod.rs`), add:
```rust
pub const SUPPORTED_SHADOW_WORKER_TRIPLES: &[&str] = &[
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowHostSelection {
    pub worker_host_triple: String,
    pub min_native_linking_glibc: (u32, u32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowSubstitutionEntry {
    pub macos_digest: String,
    pub shadow_so_digest: String,
    pub local_path: PathBuf,
}

pub fn select_shadow_worker_host(
    workers: &[crate::proto::WorkerSummary],
    rustc_release: &str,
    commit_hash: &str,
    llvm_version: &str,
    target_triple: &str,
) -> Option<ShadowHostSelection>;

pub fn check_recipe_shadow_eligibility(recipe: &BuildRecipe) -> Result<(), &'static str>;

pub fn dylib_filename_to_so(filename: &str) -> Option<String>;

/// Rewrites any `-C split-debuginfo=...`, `-Csplit-debuginfo=...`, `--codegen=split-debuginfo=...`,
/// `--codegen split-debuginfo=...`, or underscore `split_debuginfo` spellings in `args` in-place
/// to `split-debuginfo=off` (preserving all argument indices).
pub fn normalize_shadow_split_debuginfo_in_place(args: &mut [String]);

/// Rewrites `resolved_deps` in place: replaces every `.dylib` entry in `resolved_deps.files`
/// with its Linux shadow `.so` (`is_so = true`, `is_stub = true`, `is_executable = true`,
/// `linked_glibc = Some(g)`), rewrites matching `CANONICAL_PREFIX`-prefixed values in
/// `resolved_deps.direct_extern_canonical`, clears `has_dylib_inputs`, sets `has_so_inputs = true`,
/// and returns `Vec<ShadowSubstitutionEntry>` preserving `macos_digest -> shadow_so_digest`.
pub fn apply_shadow_substitutions_to_resolved_deps(
    resolved_deps: &mut ResolvedDeps,
    substitutions: &HashMap<String, (ShadowArtifactEntry, (u32, u32))>,
) -> Result<Vec<ShadowSubstitutionEntry>, &'static str>;

pub struct ShadowFileLock { /* holds std::fs::File */ }
impl ShadowFileLock {
    pub fn acquire(lock_path: &Path) -> anyhow::Result<Self>;
}
```

**Steps:**
1. Implement `BuildRecipe`, `RecipeExtern`, `ShadowArtifactEntry`, `ShadowMapping`, and the 6 `DagStore` methods in `src/client/dag.rs`.
2. Implement `synthesize_linux_shadow_env` in `src/client/env.rs`.
3. Create `src/client/shadow.rs` and export `pub mod shadow;` in `src/client/mod.rs`:
   - `select_shadow_worker_host`: return `None` if `commit_hash.is_empty() || commit_hash == "unknown"`. Filter `workers` for `max_concurrent_jobs > 0 && supports_tree_bundles && supports_native_linking && glibc_version.is_some()` with a toolchain whose `commit_hash != "unknown"`, `rustc_release == rustc_release`, `commit_hash == commit_hash`, `llvm_version == llvm_version`, `SUPPORTED_SHADOW_WORKER_TRIPLES.contains(&tc.host_triple.as_str())`, `tc.target_triples.iter().any(|t| t == &tc.host_triple)` (self-target for shadow build), AND `tc.target_triples.iter().any(|t| t == target_triple)` (downstream target). Prefer `"x86_64-unknown-linux-gnu"` if any matching worker has it; else `"aarch64-unknown-linux-gnu"`. Compute `min_native_linking_glibc` as the minimum `(major, minor)` across all matching workers of the chosen `worker_host_triple`.
   - `check_recipe_shadow_eligibility`:
     - `"unsupported_recipe_version"` if `recipe.version != BUILD_RECIPE_VERSION`
     - `"untracked_externs"` if `recipe.has_untracked_externs`
     - `"native_search_dirs"` if `recipe.has_native_search_dirs`
     - `"native_libs"` if `!recipe.cli_native_libs.is_empty()`
     - `"darwin_specific_cfg_or_link_arg"` if:
       - Any `--cfg <val>` or `--cfg=<val>` (checking **only** `--cfg`, **never** `--check-cfg`!) contains a Darwin token when split on non-ASCII-alphanumeric boundaries (`val.to_ascii_lowercase().split(|c: char| !c.is_ascii_alphanumeric())` matching `"macos" | "darwin" | "apple" | "ios" | "objc" | "cocoa" | "framework"` — so `feature="bios"` / `"scenarios"` / `"various"` are NOT falsely rejected!), OR
       - Any arg is `-C link-arg=...`, `-C link-args=...`, `-C link_arg=...`, `-C link_args=...`, `-Clink-arg=...`, `-Clink-args=...`, `-Clink_arg=...`, `-Clink_args=...`, `--codegen link-arg=...`, `--codegen=link-arg=...`, `--codegen link-args=...`, `--codegen=link-args=...`, `--codegen link_arg=...`, `--codegen=link_arg=...`, `--codegen link_args=...`, `--codegen=link_args=...`, or `arg == "-l"` or `arg.starts_with("-l")`.
     - `"missing_local_source"` if `!recipe.input_rs_abs.is_file()` or (`recipe.manifest_dir` is `Some(d)` and `!d.is_dir()`)
     - `"missing_local_out_dir"` if `recipe.out_dir_env` is `Some(d)` and `!d.is_dir()`
   - `dylib_filename_to_so`: `filename.strip_suffix(".dylib").map(|stem| format!("{stem}.so"))`.
   - `normalize_shadow_split_debuginfo_in_place`: iterate `i in 0..args.len()`:
     - Handle two-token `-C <val>` / `--codegen <val>`: if `<val>` starts with `split-debuginfo=` or `split_debuginfo=`, replace `args[i + 1]` with `"split-debuginfo=off"`.
     - Handle attached `-Csplit-debuginfo=...` / `-Csplit_debuginfo=...` → `"-Csplit-debuginfo=off"`, and `--codegen=split-debuginfo=...` / `--codegen=split_debuginfo=...` → `"--codegen=split-debuginfo=off"`.
   - `apply_shadow_substitutions_to_resolved_deps`:
     - Import `CANONICAL_PREFIX` from `crate::proto::CANONICAL_PREFIX`.
     - For each `f` in `&mut resolved_deps.files` where `f.canonical_path.ends_with(".dylib")`:
       - Save `macos_digest = f.digest.clone()`, `old_canonical = f.canonical_path.clone()`.
       - Look up `macos_digest` in `substitutions`; if missing, return `Err("missing_shadow_mapping")`.
       - Compute `new_canonical = dylib_filename_to_so(&old_canonical).ok_or("invalid_dylib_canonical_path")?`.
       - Rewrite any value in `resolved_deps.direct_extern_canonical` matching `format!("{CANONICAL_PREFIX}/{old_canonical}")` to `format!("{CANONICAL_PREFIX}/{new_canonical}")`.
       - Update `f.canonical_path = new_canonical`, `f.digest = shadow_so.digest.clone()`, `f.size_bytes = shadow_so.size_bytes`, `f.is_executable = true`, `f.is_so = true`, `f.is_stub = true`, `f.linked_glibc = Some(*linked_glibc)`.
       - Push `ShadowSubstitutionEntry { macos_digest, shadow_so_digest: shadow_so.digest.clone(), local_path: f.local_path.clone() }`.
     - Set `resolved_deps.has_dylib_inputs = false`; if `!entries.is_empty()`, set `resolved_deps.has_so_inputs = true`.
     - Return `Ok(entries)`.
   - `ShadowFileLock::acquire`: create parent dirs, open/create `lock_path`, call `libc::flock(file.as_raw_fd(), libc::LOCK_EX)` (retrying `EINTR`); `Drop` closes file.

**Tests:**
- In `src/client/dag.rs`:
  - `dag_store_build_recipe_roundtrip_and_version_mismatch_returns_none`
  - `dag_store_shadow_mapping_roundtrip_remove_and_rejects_traversal_triple`
- In `src/client/env.rs`:
  - `synthesize_linux_shadow_env_rewrites_macos_cfgs_dedups_and_preserves_non_target_vars`
  - `synthesize_linux_shadow_env_rejects_unknown_triple_and_noop_without_cfgs`
- In `src/client/shadow.rs`:
  - `select_shadow_worker_host_prefers_x86_64_requires_self_and_downstream_target_and_computes_min_glibc`
  - `check_recipe_shadow_eligibility_accepts_bios_and_check_cfg_and_rejects_darwin_cfg_link_arg_native_libs`
  - `normalize_shadow_split_debuginfo_in_place_handles_all_spellings_without_shifting_indices`
  - `apply_shadow_substitutions_rewrites_canonical_prefix_externs_sets_glibc_and_preserves_macos_digest`
  - `shadow_file_lock_serializes_concurrent_threads`

**Done when:**
- On `big-server-vm`: `cargo test --lib client::dag client::env client::shadow` and `cargo clippy --all-targets -- -D warnings` pass with 0 warnings.

**Commit:**
`feat(client): add BuildRecipe, ShadowMapping, CARGO_CFG synthesis, and shadow helpers`

---

## Phase 13a.4 — Daemon Shadow Discovery/Negative Cache & Client Lazy Recursive Shadow Resolution

**Goal:** Add cached `ResolveShadowHost` and session negative caching to `daemon.rs`, implement lazy recursive bottom-up shadow compilation (including nested proc-macros, diamond memoization, and transitive `MissingStubs` invalidation) in `src/client/shadow.rs`, and wire single-site recipe recording + downstream `.dylib` → `.so` substitution and safe `MissingStubs` recovery into `src/client/wrap.rs`.

**Edit:**
- `src/client/daemon.rs`
- `src/client/shadow.rs`
- `src/client/wrap.rs`

**Contracts:**

1. In `src/client/daemon.rs`, add these `DaemonRequest` / `DaemonResponse` variants and `DaemonClient` methods:
```rust
// In DaemonRequest:
ResolveShadowHost {
    coordinator_url: String,
    rustc_release: String,
    commit_hash: String,
    llvm_version: String,
    target_triple: String,
},
CheckShadowNegative {
    coordinator_url: String,
    macos_digest: String,
    worker_host_triple: String,
},
RecordShadowNegative {
    coordinator_url: String,
    macos_digest: String,
    worker_host_triple: String,
    reason: String,
},

// In DaemonResponse:
ShadowHost {
    worker_host_triple: Option<String>,
    min_native_linking_glibc: Option<(u32, u32)>,
    probe_unavailable: bool,
},
ShadowNegative {
    is_negative: bool,
    reason: Option<String>,
},
// RecordShadowNegative reuses existing DaemonResponse::Ack!
```
`DaemonState` adds `shadow_negative_cache: std::sync::Mutex<HashMap<(String, String, String), (String, Instant)>>` (TTL = 600s, max 4,096 entries with oldest-eviction on insert). Update all **5** `DaemonState { ... }` initializers in `src/client/daemon.rs` (production at L3552 + 4 test helpers at L10726, L10836, L11020, L11991).

`DaemonClient` methods:
```rust
pub async fn resolve_shadow_host(
    &self,
    coordinator_url: &str,
    rustc_release: &str,
    commit_hash: &str,
    llvm_version: &str,
    target_triple: &str,
) -> anyhow::Result<Option<crate::client::shadow::ShadowHostSelection>>;

pub async fn check_shadow_negative(
    &self,
    coordinator_url: &str,
    macos_digest: &str,
    worker_host_triple: &str,
) -> anyhow::Result<Option<String>>;

pub async fn record_shadow_negative(
    &self,
    coordinator_url: &str,
    macos_digest: &str,
    worker_host_triple: &str,
    reason: &str,
) -> anyhow::Result<()>;
```

2. In `src/client/shadow.rs`, add the lazy recursive bottom-up shadow resolver:
```rust
pub struct ShadowResolveContext<'a> {
    pub config: &'a Config,
    pub daemon: &'a DaemonClient,
    pub dag_store: &'a DagStore,
    pub coordinator_url: &'a str,
    pub selection: &'a ShadowHostSelection,
    pub rustc_release: &'a str,
    pub rustc_commit_hash: &'a str,
}

pub async fn resolve_shadow_proc_macros(
    ctx: &ShadowResolveContext<'_>,
    resolved_deps: &ResolvedDeps,
) -> Result<HashMap<String, (ShadowArtifactEntry, (u32, u32))>, String>;
```

**Steps:**
1. **`src/client/daemon.rs`:**
   - Add `shadow_negative_cache` to `DaemonState` (initializing in all 5 construction sites), add the 3 `DaemonRequest` variants and 2 `DaemonResponse` variants, handle them in the UDS dispatcher (`ResolveShadowHost` calls `resolve_cluster_host_snapshot` + `select_shadow_worker_host`; `RecordShadowNegative` returns `DaemonResponse::Ack`), and add the 3 `DaemonClient` methods.
2. **`src/client/shadow.rs` — Recursive Bottom-Up Shadow Resolution (`resolve_shadow_proc_macros`):**
   - Collect unique `.dylib` digests from `resolved_deps.files` (deduplicating by `digest`).
   - Maintain a per-call in-memory diamond memoization cache `resolved: HashMap<String, ShadowMapping>` and a reverse index `shadow_digest_to_macos: HashMap<String, Vec<String>>` (mapping every shadow artifact digest—both direct outputs and `transitive_rlibs`—back to its owning `macos_digest`s for `MissingStubs` invalidation).
   - For each unique `dylib_digest`:
     1. Check `ctx.daemon.check_shadow_negative(ctx.coordinator_url, &dylib_digest, worker_host_triple)`: if `Ok(Some(reason))`, **immediately return `Err(reason)` without calling `record_shadow_negative`** (do not reset TTL).
     2. Acquire `ShadowFileLock::acquire(&ctx.dag_store.shadow_lock_path(&dylib_digest, worker_host_triple)?)` via `tokio::task::spawn_blocking`.
     3. Run an inner attempt loop (`attempt in 0..=1`, permitting 1 retry on `MissingStubs`):
        - Call boxed recursive `resolve_shadow_node<'a>(...) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<ShadowMapping, ShadowNodeErr>> + Send + 'a>>` (wrapped in `Box::pin(async move { ... })`):
          - **Inner memoization & disk cache check first:**
            - Check `resolved.get(digest)`; if present, return it immediately (prevents compiling `proc-macro2` 3× in a diamond DAG).
            - Check `dag_store.load_shadow_mapping(digest, worker_host_triple)`; if `Some(m)` with `m.rustc_release == ctx.rustc_release && m.rustc_commit_hash == ctx.rustc_commit_hash` and required output present (`m.so.is_some() && m.linked_glibc.is_some()` when `require_so`, else `m.rlib.is_some() || m.rmeta.is_some()`): populate `shadow_digest_to_macos` for `m.rlib`/`m.rmeta`/`m.so` (mapping to `digest`) AND for every `entry` in `&m.transitive_rlibs` (mapping `entry.digest` to **both** `digest` AND `entry.source_macos_digest`!), insert into `resolved`, and return it.
          - Guard cycles (`visiting_set`) and depth (`> 64`).
          - Load `recipe = dag_store.load_build_recipe(digest)` (else `Err(Fatal("missing_build_recipe"))`).
          - Run `check_recipe_shadow_eligibility(&recipe)` (else `Err(Fatal(reason))`).
          - Recursively resolve every `ext` in `&recipe.direct_externs`:
            - Collect direct shadow artifact (`so` + track `nested_min_glibc = max(...)` if `ext.artifact_kind == ArtifactKind::Dylib`; else `rlib` required when `recipe.is_proc_macro`, or `rmeta.or(rlib)` for non-proc-macro `.rlib`s).
            - Build `own_transitive_rlibs: Vec<ShadowArtifactEntry>`: for every non-`Dylib` direct extern, append its shadow `rlib` (if `Some`) plus all of `dep_mapping.transitive_rlibs`, deduplicated by `(filename, digest)`. Exclude `Dylib`/`.so` entries.
          - **Arg rewriting (exact order — in-place FIRST, splices AFTER!):**
            - Clone `mut args = recipe.normalized_args.clone()`.
            - Run `normalize_shadow_split_debuginfo_in_place(&mut args)` (rewrites macOS `-C split-debuginfo=unpacked|packed` → `off`).
            - Assign every direct + transitive shadow dep into `deps/<dir_idx>/<shadow_filename>` using **both** `assigned_by_entry: HashMap<(String, String), String>` (keyed by `(entry.filename, entry.digest)`) and `used_name_in_dir: HashSet<(usize, String)>`:
              - Always derive `shadow_filename` from the chosen `ShadowArtifactEntry.filename` (already `.so` for Linux proc-macros and handles `.rmeta`/`.rlib` cleanly).
              - If `(shadow_filename, entry.digest)` is already in `assigned_by_entry`, **reuse** its existing `canonical_path` without bumping `dir_idx` or emitting a duplicate `InputFile` (prevents `rustc` `error[E0464]` on direct + diamond dependencies!).
              - Otherwise pick the smallest `dir_idx >= 0` where `(dir_idx, shadow_filename)` is not in `used_name_in_dir`, record `deps/{dir_idx}/{shadow_filename}` in `assigned_by_entry` and `used_name_in_dir`, and add one `InputFile` entry.
            - Rewrite each `ext.arg_idx` in-place to `{--extern=}{prefix_with_eq}/__shardc__/{canonical_path}`.
            - Rewrite `args[recipe.input_rs_arg_idx]` in-place to the canonical `/__shardc__/src/...` path (relative to `manifest_dir` if `Some`, or `"/__shardc__/src/<filename>"` when `manifest_dir` is `None`).
            - **After all in-place rewrites:** splice `-L dependency=/__shardc__/deps/<idx>` for every used `dir_idx` not already present in `args`, and prepend `--remap-path-prefix /__shardc__/src=<sanitized_crate_name>` (sanitizing `recipe.crate_name` with `"crate"` fallback if empty, matching `wrap.rs:5519-5528`) plus `--remap-path-prefix /__shardc__/out=out` if `recipe.out_dir_env.is_some()`.
          - Synthesize Linux env via `synthesize_linux_shadow_env(&recipe.normalized_env, worker_host_triple)`.
          - Collect `src` & optional `out` inputs:
            - If `let Some(ref mdir) = recipe.manifest_dir`: construct `exclusions = TreePackExclusions { skip_standard_dirs: true, skip_cargo_markers: true, excluded_abs_dirs: ..., ..Default::default() }` (excluding `out_dir_env` if inside `mdir`), pack `src` via `daemon.pack_tree_bundle(mdir, &exclusions, Some(&rel_rs), ctx.config.client.max_source_bytes)`, verify `packed.saw_tracked_path`, add `TreeBundleSpec { root: mdir.clone(), exclusions, max_bytes: ctx.config.client.max_source_bytes, byte_len: packed.byte_len }` to `tree_bundle_specs`, and push `InputFile { canonical_path: "src", kind: TreeBundle, digest: packed.digest, ... }`.
            - If `recipe.manifest_dir.is_none()`: hash `recipe.input_rs_abs` via `DagStore::hash_file`, insert into `input_blob_paths`, and push `InputFile { canonical_path: "src/<filename>", kind: Regular, ... }`.
            - If `let Some(ref odir) = recipe.out_dir_env`: let `out_exclusions = TreePackExclusions::default()`, pack `out` via `daemon.pack_tree_bundle(odir, &out_exclusions, None, ctx.config.client.max_source_bytes)`; only if `packed.entry_count > 0` (matching `collect.rs:1237`) insert `TreeBundleSpec` into `tree_bundle_specs` and push `InputFile { canonical_path: "out", kind: TreeBundle, ... }`.
          - Push each unique assigned shadow dep into `input_manifest` as `InputKind::Regular` (with `is_executable = entry.is_executable || entry.artifact_kind == ArtifactKind::So`), inserting `(entry.digest, PathBuf::new())` into `stub_input_paths`. Sort `input_manifest` by `canonical_path`.
          - Construct `ExecuteRequest`:
            - `protocol_version: PROTOCOL_VERSION`
            - `rustc_release`, `rustc_commit_hash`, `rustc_commit_date`, `llvm_version` from `recipe`
            - **`host_triple: worker_host_triple.clone()`, `target_triple: worker_host_triple.clone()`**
            - `link_mode: if recipe.is_proc_macro { LinkMode::WorkerNativeLibc as i32 } else { LinkMode::None as i32 }`
            - `max_worker_glibc: if recipe.is_proc_macro { Some(GlibcVersion { major, minor }) } else { None }` (from `ctx.selection.min_native_linking_glibc`)
            - `min_worker_glibc: nested_min_glibc`
            - `client_glibc: None`, `prefer_remote_queue: true`, `allow_cgu_sharding: false`, `omit_output_blobs: true`, `no_cache: false`, `session_id: String::new()`
          - Execute via **`ctx.daemon.execute_remote_streaming(ctx.coordinator_url, &req, &input_blob_paths, &tree_bundle_specs, &stub_input_paths, ctx.config.client.colocated_worker, None, None, None)`** (NEVER `execute_remote`!).
          - Handle outcome:
            - `Completed { result, .. }` with `result.exit_code == 0`:
              - Extract `rlib`, `rmeta`, `so` from `result.outputs` via `ArtifactKind::from_path`, setting `source_macos_digest: digest.to_string()` on each newly created `ShadowArtifactEntry`.
              - If `recipe.is_proc_macro`: require `so.is_some()` and `result.linked_glibc.is_some()`.
              - If `!recipe.is_proc_macro`: require `rlib.is_some() || rmeta.is_some()`.
              - Build `ShadowMapping { version: SHADOW_MAPPING_VERSION, worker_host_triple, rustc_release, rustc_commit_hash, rlib, rmeta, so, linked_glibc, transitive_rlibs: own_transitive_rlibs }`.
              - Persist under `digest` AND under any paired macOS `.rlib`/`.rmeta` digest (`dag_store.load_rlib_pair(digest)` / `dag_store.load_rmeta_pair(digest)`) so pipelined `.rmeta` and `.rlib` lookups share one shadow mapping.
              - Update `shadow_digest_to_macos` (recording both own outputs and every `entry.source_macos_digest` in `transitive_rlibs`) and `resolved`, and return `Ok(mapping)`.
            - `MissingStubs { missing_stubs, .. }`: return `Err(ShadowNodeErr::MissingStubs(missing_stubs))`.
            - Any non-zero exit code / `Fallback` / transport error: return `Err(ShadowNodeErr::Fatal(reason))`.
        - If `Err(ShadowNodeErr::MissingStubs(missing))` and `attempt == 0`: for every `(evicted_digest, _)` in `missing`, remove every owning `macos_digest` from `dag_store` (`remove_shadow_mapping`) via `shadow_digest_to_macos` AND also remove any paired `.rlib`/`.rmeta` shadow mapping (`dag_store.load_rlib_pair` / `load_rmeta_pair`), clear `resolved` and `shadow_digest_to_macos`, and retry (`attempt = 1`).
        - If `Err(ShadowNodeErr::Fatal(reason))` or `attempt == 1` fails: call `ctx.daemon.record_shadow_negative(ctx.coordinator_url, &dylib_digest, worker_host_triple, &reason)` and return `Err(reason)`.
3. **`src/client/wrap.rs` — Single-Site Recipe Recording & Downstream Wire Substitution:**
   - **Single-site `host_build_recipe` construction (in `run_wrap_traced` right after `target_triple` is resolved, ~L1625):**
     - Guard: `target_triple == toolchain.host_triple && !is_test_crate && (!toolchain.host_triple.contains("linux") || std::env::var_os("SHARDC_ENABLE_SHADOW_RECIPES").is_some())`.
     - Build `Option<BuildRecipe>` once:
       - Call `collect_normalized_env_with_options(client_env, manifest_dir, out_dir_env, &config.client.forward_env, &EnvDiscoveryOptions { input_rs: Some(&classified.input_rs_abs), direct_extern_crates: &..., learned_keys: &[], auto_discovery: config.client.auto_env_discovery, preserve_manifest_env_paths: false, canonical_manifest_dir: None })` (exact parameter order: `manifest_dir` 2nd, `out_dir_env` 3rd, `&config.client.forward_env` 4th, `config.client.auto_env_discovery`!).
       - Hash each `ext` in `&classified.direct_externs` via `inspect_dep_file_uncached(&ext.path)` into `Vec<RecipeExtern>` (if any extern fails to hash, leave `host_build_recipe = None`).
       - Set `crate_name = classified.crate_name.clone().unwrap_or_default()`, and `has_native_search_dirs = !classified.native_search_dirs.is_empty() || !classified.external_native_search_dirs.is_empty()`.
     - Pass `host_build_recipe.as_ref()` through:
       - `run_shardable_or_local_fallback` → `run_local_fallback_traced` → `run_local_with_dag` (right at L5335 on `exit_code == 0`, for each `(_, kind, digest)` in `&emitted` where `matches!(kind, ArtifactKind::Rlib | ArtifactKind::Rmeta | ArtifactKind::Dylib)`, call `dag_store.record_build_recipe(digest, recipe)`).
       - `try_finalize_remote` → `materialize_remote_outputs` (iterating `&staged` right after the DAG loop at L8201 for every `entry` where `matches!(entry.kind, ArtifactKind::Rlib | ArtifactKind::Rmeta | ArtifactKind::Dylib)`, so neither pipelined `.rmeta`s nor `.dylib`s are skipped; also covers `finalize_remote_success`).
   - **Downstream `.dylib` → `.so` wire substitution (in `run_wrap_traced` right before `missing_client_glibc` at L1809):**
     - Make `resolved_deps` `mut` at L1717.
     - Initialize `let mut effective_host_triple = toolchain.host_triple.clone();`, `let mut shadow_so_to_macos: HashMap<String, String> = HashMap::new();`, and `let mut shadow_worker_host: Option<String> = None;`.
     - If `resolved_deps.has_dylib_inputs && !is_remote_link`, and `let Some(dc) = daemon`, and `matches!(dc.has_matching_host_worker(&config.client.coordinator_url, &toolchain.host_triple).await, Ok(Some(false)))`:
       - Call `dc.resolve_shadow_host(&config.client.coordinator_url, &toolchain.release, &toolchain.commit_hash, &toolchain.llvm_version, &target_triple).await`.
       - If `Ok(Some(selection))`:
         - Call `resolve_shadow_proc_macros(&ShadowResolveContext { config, daemon: dc, dag_store: &dag_store, coordinator_url: &config.client.coordinator_url, selection: &selection, rustc_release: &toolchain.release, rustc_commit_hash: &toolchain.commit_hash }, &resolved_deps).await`.
         - On `Ok(substitutions)` and `Ok(entries) = apply_shadow_substitutions_to_resolved_deps(&mut resolved_deps, &substitutions)`:
           - Populate `shadow_so_to_macos` from `entries` (`entry.shadow_so_digest -> entry.macos_digest`).
           - Set `effective_host_triple = selection.worker_host_triple.clone()` and `shadow_worker_host = Some(selection.worker_host_triple)`.
         - On `Err(reason)`: trace/debug log and fall through cleanly to `no_matching_host_worker` local fallback.
     - Use `&effective_host_triple` in the `has_matching_host_worker` check (L1844) and `ExecuteRequest.host_triple` (L2360).
     - Note: because `apply_shadow_substitutions_to_resolved_deps` sets `dep.is_stub = true`, `collect.rs:1350` automatically registers each substituted shadow `.so` digest in `collected.stub_input_paths`!
   - **Safe `MissingStubs` handling in `try_finalize_remote` (L4732-4745):**
     - Pass `shadow_so_to_macos: &HashMap<String, String>` and `shadow_worker_host: Option<&str>` into `try_finalize_remote`.
     - In the `Ok(RemoteDaemonOutcome::MissingStubs { missing_stubs, stats })` arm: check if any `(digest, _)` in `&missing_stubs` is in `shadow_so_to_macos`. If so, for each matching digest call `dag_store.remove_shadow_mapping(macos_digest, worker_host)`, set `t.merge_remote_stats(&stats); t.set_fallback("shadow_proc_macro_cas_evicted");` (NOT `t.set_outcome("error", Some("missing_stubs"))`!), and return `FinalizeRemoteOutcome::Fallback { ..., reason: Some("shadow_proc_macro_cas_evicted".to_string()) }` instead of `Completed(exit_code: 1)`!
   - *(Note: `try_client_assembler_sharding` is intentionally untouched in M13a because cross-OS CGU/bitcode sharding is out of scope until M13d.)*

**Tests:**
- In `src/client/daemon.rs`:
  - `daemon_resolve_shadow_host_and_negative_cache_roundtrip_and_ttl`
- In `src/client/shadow.rs`:
  - `shadow_node_rewrites_nested_proc_macro_args_split_debuginfo_and_glibc_bounds`
  - `shadow_resolve_negative_caches_failure_without_resetting_ttl_on_recheck`

**Done when:**
- On `big-server-vm`: `cargo test --lib` and `cargo clippy --all-targets -- -D warnings` pass with 0 warnings.

**Commit:**
`feat(client): wire lazy dual-host proc-macro shadowing and daemon host/negative cache`

---

## Phase 13a.5 — End-to-End M13a Dual-Host Proc-Macro & Mach-O Path-Leak Tests

**Goal:** Add a comprehensive integration test suite verifying dual-host proc-macro shadowing, nested proc-macros, glibc routing, `CARGO_CFG_TARGET_OS=linux` synthesis, `MissingStubs` eviction recovery, session negative caching, Mach-O `.rlib` path-leak detection, and multi-tenant Action Cache isolation against an in-process Coordinator, Linux worker, and client daemon.

**Edit:**
- `tests/m13a_dual_host_proc_macro_e2e.rs` *(new)*

**Tests (exact named tests in `tests/m13a_dual_host_proc_macro_e2e.rs`):**
1. `m13a_e2e_shadow_proc_macro_and_nested_proc_macro_offload_and_eviction_recovery`:
   - Spins up an in-process `CoordinatorState::open` + `serve_coordinator_on_listener`, a real Linux worker via `run_worker_with_shutdown`, and an in-process client daemon via `run_daemon_with_shutdown` + `DaemonClient::for_socket`.
   - Probes real host `rustc -vV` (`host_triple`, `release`, `commit_hash`, `commit_date`, `llvm_version`) and `detect_glibc_version()` (never hardcoding `2.36` or assuming `aarch64-apple-darwin` stdlib is installed on `big-server-vm`!).
   - Creates a real 4-crate temp workspace:
     - `dep_lib` (`rlib`, containing `const _: () = assert!(matches!(option_env!("CARGO_CFG_TARGET_OS"), Some("linux")));` so real `rustc` enforces the `CARGO_CFG_*` rewrite!),
     - `mid_lib` (`rlib`, depends on `dep_lib`),
     - `inner_macro` (`proc-macro`, depends on `dep_lib`),
     - `outer_macro` (`proc-macro`, depends on **both** `mid_lib` and `inner_macro`, exercising nested proc-macros + diamond dedup + non-empty `transitive_rlibs: [mid_lib, dep_lib]`!).
   - Records `BuildRecipe`s in `DagStore` with `CARGO_CFG_TARGET_OS=macos` and `-C split-debuginfo=unpacked`, then calls `daemon.resolve_shadow_host(..., &host_triple)` + `resolve_shadow_proc_macros` + `apply_shadow_substitutions_to_resolved_deps`:
     - Verifies Linux shadow `.rlib` and `.so` compile remotely via `LinkMode::WorkerNativeLibc` with `omit_output_blobs = true`, `linked_glibc == host_glibc`, and `ShadowMapping` persisted on disk with `transitive_rlibs` containing both `mid_lib` and `dep_lib` (with accurate `source_macos_digest`s).
     - Verifies a second call hits the persisted `ShadowMapping` with zero new remote executions.
     - Deletes **both** `dep_lib`'s indirect shadow `.rlib` blob **and** `outer_macro`'s shadow `.so` blob from Coordinator CAS (`cas_dir`) while removing ONLY `outer_macro`'s `ShadowMapping` from `dag_store` (leaving `mid_lib`'s, `inner_macro`'s, and `dep_lib`'s `ShadowMapping`s on disk), then re-invokes `resolve_shadow_proc_macros` — verifying that `outer_macro` hits `mid_lib`'s cached `ShadowMapping`, misses AC because `outer_macro.so` is evicted, stages `dep_lib.rlib`, receives `MissingStubs`, uses `source_macos_digest` to invalidate both `mid_lib` and leaf `dep_lib`, rebuilds cleanly on retry, and succeeds!
2. `m13a_e2e_incompatible_proc_macro_negative_cached_and_falls_back_cleanly`:
   - Tests a proc-macro recipe with `--cfg macos_only` (rejected pre-dispatch) and another with a deliberate Linux compile error (rejected post-dispatch).
   - Verifies `daemon.check_shadow_negative` returns `Some(reason)` and a second call short-circuits immediately without hitting the Coordinator.
3. `m13a_e2e_macho_rlib_path_leak_detection_and_multi_tenant_isolation`:
   - Verifies `scan_bytes_for_canonical_path_leaks` and `scan_file_for_canonical_path_leaks` detect `/__shardc__/src` and `/__shardc__/out` leaks inside a BSD `ar` `.rlib` containing a 64-bit LE Mach-O `.rcgu.o` member (while ignoring `lib.rmeta`, `__.SYMDEF SORTED`, and clean Mach-O `.rlib`s).
   - Follows `tests/m11_prewarm_and_cross_glibc_e2e.rs` (ephemeral TLS + `--multi-tenant` with `tenant-a` and `tenant-b` `AuthRole::Tenant` tokens) to verify `tenant-a`'s shadow proc-macro `.so` and Action Cache entries are strictly invisible to `tenant-b`.

**Done when:**
- On `big-server-vm`:
  - `cargo test --test m13a_dual_host_proc_macro_e2e`
  - `cargo test --lib`
  - `cargo clippy --all-targets -- -D warnings`
- Locally:
  - `bash scripts/test_packaging.sh`

**Commit:**
`test(m13a): add E2E tests for dual-host proc-macro shadowing, Mach-O path leaks, and tenant isolation`
