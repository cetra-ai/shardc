# Plan — M13b-2: macOS Virtual Sysroot & Remote Mach-O Linking (`ld64.lld` + Full BwoB for Release/No-Debuginfo)

**Summary:** Implement end-to-end remote Mach-O executable linking (`bin` and `--test` targeting `aarch64-apple-darwin` with `debuginfo=0`) on Linux `bwrap` workers using `rust-lld -flavor darwin` (`ld64.lld`) and a client-extracted two-mount private Darwin `.tbd` Virtual Sysroot (`sysroot/sdk` + `sysroot/metadata.json` + optional `sysroot/ext`), with `xcrun tapi stubify` external `.dylib` stubbing, reactive missing-library/framework retries, dual-host shadow proc-macro integration on Darwin remote links, single-arch ARM64 Mach-O output validation, and atomic client-side ad-hoc `codesign --force --sign -`. All core Darwin sysroot/driver/executor logic is platform-independent and verified on Linux (`big-server-vm`) using a real Linux worker with `aarch64-apple-darwin` stdlib and `rust-lld -flavor darwin`.

---

## Prerequisites

- **M13a** merged on `main` (`8d8b799`): dual-host proc-macro shadowing, Mach-O 64-bit `path_leak` scanning (`src/path_leak.rs`), worker `aarch64-apple-darwin` stdlib.
- **M13b-1** merged on `main` (`2d09c06`): `ToolchainInfo.supports_darwin_lld_linking`, `ClusterCapabilities.has_darwin_lld_worker`, flavor-tagged `SysrootMetadata` (`SysrootFlavor::{Linux, Darwin}`), two-mount manifest & sandbox support (`"sysroot/sdk"`, `"sysroot/metadata.json"`, `"sysroot/ext"`), `SysrootLldConfig.target_triple` flavor-vs-target verification, `DarwinLinkArgValidator`, `NativeLibKind::Framework` / `ExternalLibKind::Framework`, and `DARWIN_STANDARD_RUNTIME_LIBS`.
- **Worktree:** `.claude/worktrees/m13b2` on branch `m13b2-darwin-macho-linking` cut from `main` (`2d09c06`).
- **Build & test host:** Always compile and run Cargo tests on `sebastien@big-server-vm` under `flock /tmp/mr-big-build.lock` (never compile locally on `ragnarok`). Note: `big-server-vm` has `rustc 1.99.1-x86_64-unknown-linux-gnu` with the `aarch64-apple-darwin` stdlib target installed and `rust-lld` (`-flavor darwin`), enabling real Mach-O cross-linking E2E tests.

## Read First

- [docs/DESIGN_M13_MACOS_SILICON.md](../docs/DESIGN_M13_MACOS_SILICON.md) — §3.2 (macOS Virtual Sysroot & Remote Mach-O Linking), §3.4 (Multi-Tenant Security & Apple Licensing), §4 (Decisions D13-1..D13-8), §5 (Resolved Product Decisions #1, #3, #4).
- `src/worker/lld_driver.rs` — `expand_args_recursive`, `translate_cc_args_to_lld_with_options`, `apply_lld_thread_limit`, `run_lld_driver_inner`, and test `translate_cc_args_returns_unsupported_flavor_for_darwin_in_m13b1` (`L2056–2103`).
- `src/worker/executor.rs` — `parse_lld_missing_native_libs` (`L480–524`), `inspect_opened_elf` (`L1748–1796`), `SysrootLldEnv` setup (`L1850–1945`, `L2157–2320`), `LinkFallback` handling (`L3301–3350`), and emit validation (`L3759–3976`).
- `src/client/sysroot.rs` — `SysrootMetadata`, `BaseSysrootBundle`, `BaseSysrootCacheData`, `ElfStubCache`, `AugmentedSysrootRequest`, `InTargetNativeEntry`, `validate_sysroot_metadata` (`L366–440`), `linux::*`.
- `src/tree_bundle.rs` — `TreeEntry`, `TreeEntryKind`, `encode_tree_bundle`, `normalize_relative_symlink_target` (`L461–501`), `MAX_TREE_BUNDLE_ENTRIES`, `MAX_TREE_BUNDLE_EXTRACT_BYTES`.
- `src/client/classify.rs` — `ClassifiedRemote` (`L45–95`), `-C` / `--codegen` parsing (`L1178–1275`), `-O` / `-g` branch (`L1657–1664`), `build_shardable_local_link` (`L1880–1973`), and all 4 `ClassifiedRemote` literals (`L1731`, `L1787`, `L1939`, `L2018`).
- `src/client/shadow.rs` — `select_shadow_worker_host`, `ShadowHostSelection`.
- `src/client/daemon.rs` — `CachedBaseSysrootMeta` (`L322`), `DaemonRequest::{ResolveShadowHost, GetBaseSysroot, BuildAugmentedSysroot}` (`L422–462`), `get_or_build_base_sysroot_data` (`L3050`), `get_or_build_base_sysroot` (`L3094`), `mark_remote_digests_known` (`L3223`), `spawn_sysroot_prewarm` (`L3354`), `ExecuteRemote` / `ExecuteShards` auto-prewarm (`L4072`, `L4340`), `DaemonClient` (`L9872`, `L10182`, `L10209`).
- `src/client/cargo_cmd.rs` — `prewarm_target_for_cargo` (`L911–930`) and test `prewarm_target_for_cargo_gates_native_linux_gnu_bwob` (`L1823–1879`).
- `src/client/hydrate.rs` — `format_hydration_reason` (`L81–116`).
- `src/client/wrap.rs` — `is_native_linux_glibc_link_eligible` (`L687`), `should_prepare_base_sysroot*`, `select_remote_link_mode*`, `upsert_sysroot_manifest_entry` (`L968`), shadow resolution (`L1976–2032`), `allow_cgu_sharding` (`L2380`, `L7542`), reactive retry (`L3350–3399`, `L7923–7975`), `build_augmented_sysroot_direct` (`L7203`), `try_remote_execute` (`L3602`, `L7321`), `copy_staged_to_dest_atomic` (`L8230`), `materialize_remote_outputs` (`L8254–8462`).
- `tests/m6d2_external_libs_e2e.rs` & `tests/m13b1_sysroot_abstraction_e2e.rs` — real Coordinator + Worker harness (`run_worker_with_shutdown_with_driver_exe`, `WritableTempDir`, multi-tenant auth).

---

## What It Is, and What It Is Not

**What works when done:**
- Apple Silicon (`aarch64-apple-darwin`) `bin` and `--test` targets built with `debuginfo=0` (e.g., `--release` or `-C debuginfo=0`) link remotely on Linux `bwrap` workers via `rust-lld -flavor darwin` (`ld64.lld`) with full **Build-without-the-Bytes (BwoB)**: the Mac downloads only the final Mach-O executable, runs atomic staged `codesign --force --sign -`, and executes natively.
- Darwin `bin`/`--test` crates that depend on proc-macros (`serde`, `tokio`, `clap`, etc.) resolve Linux shadow proc-macro `.so`s on a Darwin-lld-capable Linux worker pool and link remotely in a single pass.
- Mac clients extract a deterministic, symlink-normalized, pruned `.tbd`-only SDK bundle (`sysroot/sdk`) once per macOS 13+ / Xcode CLT 15+ SDK version (~10–25 MiB compressed, counting normally against `max_private_cas_bytes`, reused by BLAKE3 hash with LRU refresh), plus optional per-crate `sysroot/ext` (`xcrun tapi stubify` stubs for external `.dylib`s and bounded `.a` archives, plus external `.framework` `.tbd` stubs) and per-invocation `sysroot/metadata.json`.
- Missing external libraries (`library not found for -l...`) and missing frameworks (`framework not found for -framework ...` / `framework not found ...`) trigger the reactive augmented-sysroot retry loop before falling back locally.
- Debug builds (`debuginfo > 0` / `-g`) and older macOS 11/12 SDKs transparently fall back to local Apple linking so `lldb` and panic line numbers never silently disappear.
- A real end-to-end test suite on Linux (`big-server-vm`) links real `rustc --target aarch64-apple-darwin -C debuginfo=0` binaries via `shardc-lld-driver` + `rust-lld -flavor darwin`, proving single-arch ARM64 Mach-O output, reactive missing-lib/framework retry, `debuginfo=2` Option B fallback, Mach-O `path_leak` detection, and multi-tenant CAS isolation.

**Out of scope (and where it goes):**
- Debug-build remote linking with `llvm-dsymutil` / `.dSYM` bundles (`-C split-debuginfo=packed`) → **M13d**.
- Mach-O bitcode CGU sharding (`llvm-ar` + Mach-O `.o` bitcode validation) → **M13d** (`allow_cgu_sharding` stays `false` for Darwin `ClientVirtualSysroot` in M13b-2).
- `shardc doctor` macOS readiness checks & `/dashboard` macOS offload telemetry → **M13d**.
- Remote C/C++/Objective-C cross-compilation (`ExecuteC`) → **M13c**.
- Remote linking of macOS `proc-macro`, `dylib`, or `cdylib` crate types, Intel macOS (`x86_64-apple-darwin`), fat/universal Mach-O binaries, and iOS targets → **Non-Goals**.

---

## Decisions This Plan Relies On

| ID | Summary |
|---|---|
| **D13-1** | 100% Linux workers cross-compiling & cross-linking for `aarch64-apple-darwin` (zero hosted macOS workers). |
| **D13-3** | Remote Mach-O linking uses `rust-lld -flavor darwin` (`ld64.lld`), scoped strictly to `bin` and `--test`, backed by a two-mount private `.tbd` sysroot (`sysroot/sdk` + `sysroot/metadata.json` + optional `sysroot/ext`). |
| **D13-4** | Client runs atomic staged `codesign --force --sign - <staged_tmp>` BEFORE `persist`/`rename`; CAS stores canonical `ld64.lld` output. |
| **D13-6** | External macOS `.dylib`s (and `OUT_DIR` `.dylib`s) are stubbed locally via Apple's `xcrun tapi stubify`, failing open to local linking on unsupported/universal `.dylib`s. |
| **D13-7** | Multi-tenant CAS/AC isolation preserved strictly: SDK `.tbd` bundles and linked Mach-O binaries stay strictly tenant-private via `cas-visibility.db` PoP; SDK bundle counts normally against `max_private_cas_bytes` (uploaded once per SDK version, reused by BLAKE3 hash). |
| **D13-8** | Builds directly on M13b-1's compiled, tested abstractions (`2d09c06`). |
| **User Decision #1 (Option B)** | M13b-2 remotely links `debuginfo=0` (`--release` / `-C debuginfo=0`) Mach-O builds only; builds with debuginfo enabled fall back locally. |
| **User Decision #3** | Minimum macOS SDK floor: macOS 13+ Ventura / Xcode CLT 15+ (`.tbd` v4/v5); older SDKs fall back locally. |

---

## Versions

No new external crate dependencies are added in M13b-2. All parsing (`.tbd` YAML/JSON re-exports, Mach-O 64-bit header inspection, `SDKSettings.json` via `serde_json`, `TreeBundle` encoding, `tempfile`, `walkdir`) uses crates already in `Cargo.toml`.

---

## Dependency Graph & Parallelism

```text
Wave 1 (parallel — disjoint Edit lists):
  ├── Phase 13b2.1  (Worker Darwin lld_driver & executor)
  │     Edit: src/worker/lld_driver.rs, src/worker/executor.rs
  └── Phase 13b2.2  (Client Darwin 2-mount .tbd sysroot & xcrun tapi stubify)
        Edit: src/client/sysroot.rs, src/client/daemon.rs (1 struct literal), src/client/wrap.rs (1 struct literal)

Wave 2 (depends on 13b2.2):
  └── Phase 13b2.3  (classify debuginfo, shadow Darwin-lld selection, daemon 2-mount caching/prewarm, cargo_cmd prewarm)
        Edit: src/client/classify.rs, src/client/shadow.rs, src/client/daemon.rs, src/client/cargo_cmd.rs,
              src/client/wrap.rs (2 test ClassifiedRemote literals)

Wave 3 (depends on 13b2.1, 13b2.2, 13b2.3):
  └── Phase 13b2.4  (wrap.rs Darwin debuginfo=0 linking, 2-mount manifest/retry, shadow+link wiring, atomic codesign, hydrate reason)
        Edit: src/client/wrap.rs, src/client/hydrate.rs

Wave 4 (depends on 13b2.4):
  └── Phase 13b2.5  (Real Linux-worker rustc --target aarch64-apple-darwin + rust-lld -flavor darwin E2E suite)
        Edit: tests/m13b2_darwin_macho_linking_e2e.rs (new)
```

---

## Phase 13b2.1 — Worker Darwin `shardc-lld-driver` & Mach-O `executor` Validation

**Goal:** Implement full `SysrootFlavor::Darwin` translation and empty-`cwd` response-file hardening in `shardc-lld-driver`, plus `SDKROOT` injection, Darwin missing-lib/framework parsing, and single-arch ARM64 Mach-O output validation in `executor.rs`.

**Edit:**
- `src/worker/lld_driver.rs`
- `src/worker/executor.rs`

### Contracts

In `src/worker/lld_driver.rs`:

```rust
fn is_valid_darwin_ident(ident: &str) -> bool {
    let bytes = ident.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_alphanumeric() || matches!(first, b'_' | b'+')) {
        return false;
    }
    if ident.contains("..") {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'+' | b'-'))
}

fn is_valid_darwin_rpath_value(val: &str) -> bool {
    if val.is_empty()
        || val.len() > 512
        || val.chars().any(|c| c.is_whitespace() || c.is_control())
        || val.contains('\\')
    {
        return false;
    }
    if matches!(val, "@rpath" | "@loader_path" | "@executable_path") {
        return true;
    }
    let Some(rest) = val
        .strip_prefix("@rpath/")
        .or_else(|| val.strip_prefix("@loader_path/"))
        .or_else(|| val.strip_prefix("@executable_path/"))
    else {
        return false;
    };
    if rest.is_empty() {
        return false;
    }
    rest.split('/').all(|seg| {
        !seg.is_empty()
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'+' | b'-'))
    })
}

/// Like `translate_cc_args_to_lld_with_options`, additionally resolving relative paths
/// against `cwd` (required on Darwin because `lld` is spawned inside an empty worker-owned
/// `current_dir` to neutralize `@rpath`/`@loader_path`/`@executable_path` response-file expansion).
pub fn translate_cc_args_to_lld_with_cwd(
    args: &[String],
    lld_bin: &Path,
    sysroot_dir: &Path,
    rustc_sysroot: &Path,
    meta: &crate::client::sysroot::SysrootMetadata,
    strip_lto_flags: bool,
    cwd: Option<&Path>,
) -> Result<(Vec<String>, Vec<String>), LldDriverError>
```

Keep `translate_cc_args_to_lld` and `translate_cc_args_to_lld_with_options` delegating to `translate_cc_args_to_lld_with_cwd(..., None)` so existing callers/tests compile unchanged.

In `src/worker/executor.rs`:

```rust
// Single-arch 64-bit little-endian ARM64 Mach-O executable header constants.
const MACHO_MAGIC_64_LE: [u8; 4] = [0xcf, 0xfa, 0xed, 0xfe]; // 0xfeedfacf LE
const MACHO_CPU_TYPE_ARM64: u32 = 0x0100_000c;               // CPU_TYPE_ARM64
const MACHO_FILETYPE_EXECUTE: u32 = 2;                       // MH_EXECUTE
const MACHO_HEADER_64_BYTES: usize = 32;

/// Validates that `header` (at least 32 bytes from offset 0 of a file of length `file_size`)
/// is a single-arch 64-bit little-endian ARM64 Mach-O executable (`MH_EXECUTE`), rejecting
/// fat/universal binaries (`0xcafebabe`/`0xbebafeca`/`0xcafebabf`/`0xbfbafeca`), ELF,
/// truncated load commands (`32 + sizeofcmds > file_size`), and non-ARM64 / non-executable Mach-O.
/// Exported `pub` so integration tests under `tests/` can assert directly on linked outputs.
pub fn validate_macho_arm64_executable_header(
    header: &[u8],
    file_size: u64,
) -> Result<(), String> {
    if header.len() < MACHO_HEADER_64_BYTES || file_size < MACHO_HEADER_64_BYTES as u64 {
        return Err(format!("Mach-O output too small ({file_size} bytes)"));
    }
    let magic = &header[0..4];
    if matches!(
        magic,
        [0xca, 0xfe, 0xba, 0xbe]
            | [0xbe, 0xba, 0xfe, 0xca]
            | [0xca, 0xfe, 0xba, 0xbf]
            | [0xbf, 0xba, 0xfe, 0xca]
    ) {
        return Err("fat/universal Mach-O executable is unsupported".to_string());
    }
    if magic != MACHO_MAGIC_64_LE {
        return Err(format!("unexpected Mach-O magic {:02x?}", magic));
    }
    let cputype = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
    if cputype != MACHO_CPU_TYPE_ARM64 {
        return Err(format!(
            "unexpected Mach-O cputype 0x{cputype:08x} (expected arm64)"
        ));
    }
    let filetype = u32::from_le_bytes([header[12], header[13], header[14], header[15]]);
    if filetype != MACHO_FILETYPE_EXECUTE {
        return Err(format!(
            "unexpected Mach-O filetype {filetype} (expected MH_EXECUTE=2)"
        ));
    }
    let sizeofcmds = u32::from_le_bytes([header[20], header[21], header[22], header[23]]) as u64;
    if (MACHO_HEADER_64_BYTES as u64).saturating_add(sizeofcmds) > file_size {
        return Err(format!(
            "Mach-O load commands (32 + {sizeofcmds}) exceed file size {file_size}"
        ));
    }
    Ok(())
}
```

### Steps

1. **Response-file expansion guard for `-rpath @...` (`src/worker/lld_driver.rs`):**
   - Update `expand_args_recursive` so `@<token>` is skipped both when the preceding token was `"-Xlinker"` and when it was `"-rpath"` (rename `prev_is_xlinker` to `prev_skips_at`, setting `*prev_skips_at = !*prev_skips_at && matches!(arg.as_str(), "-Xlinker" | "-rpath")`). This ensures `-rpath @loader_path/...` or `-rpath @rpath/...` is never treated as a response file, while `rustc` response files (`@/tmp/.../linker-arguments`) expand identically.
2. **Darwin translation in `translate_cc_args_to_lld_with_cwd` (`src/worker/lld_driver.rs`):**
   - Dispatch on `meta.flavor`:
     - `SysrootFlavor::Linux`: keep existing Linux translation unchanged.
     - `SysrootFlavor::Darwin`: call internal `translate_darwin_cc_args_to_lld(...)`.
   - Validate Darwin metadata fields up front:
     - `sdk_version = meta.sdk_version.as_deref().filter(|s| !s.is_empty()).ok_or(InvalidMetadata("missing sdk_version"))?`
     - `min_macos_version = meta.min_macos_version.as_deref().filter(|s| !s.is_empty()).ok_or(InvalidMetadata("missing min_macos_version"))?`
     - `arch = meta.arch.as_deref().filter(|a| *a == "arm64").ok_or(InvalidMetadata("expected arch=\"arm64\""))?`
     - `sdk_root = lexical_normalize(&norm_sysroot.join("sdk"))`
   - Define path confinement helpers (rejecting empty `raw.is_empty()` up front so `cwd.join("")` can never match `sandbox_root`!):
     - `absolutize(raw, cwd)`: reject if `raw.is_empty()`; if `Path::new(raw).is_relative()`, join with `cwd` (or return `UnsupportedFlag(raw)` when `cwd` is `None`); normalize with `lexical_normalize`.
     - `confine_to_sandbox(raw)`: `absolutize(raw, cwd)` must `starts_with(&sandbox_root)` (reject otherwise with `UnsupportedFlag`).
     - `confine_to_sandbox_or_rustlib(raw)`: `absolutize(raw, cwd)` must `starts_with(&sandbox_root)` or `starts_with(&rustlib_root)` (reject otherwise with `UnsupportedFlag`).
   - Expand `@<rsp>` args with `expand_args_recursive`, then translate expanded tokens:
     - **Strip cc-driver / overridden flags:** `-nodefaultlibs`, `-m64`, `-m32`, `-static-libgcc`, `-shared-libgcc`, `-fuse-ld=...`, `-B` (consuming next token) / `-B...` (except `-Bshareable` which is rejected), `-mmacosx-version-min=...`, `-mmacos-version-min=...`, `-mtargetos=...`.
     - **`-arch <val>`:** accept ONLY `<val> == "arm64"` (rejecting any non-`arm64` arch or missing value); strip because driver emits `-arch arm64`.
     - **`-isysroot <path>` / `-isysroot=<path>`:** absolutize/normalize `<path>` and accept & strip ONLY if it equals `sdk_root`; otherwise return `UnsupportedFlag`.
     - **Match `-library-path` / `--library-path` AND forbidden `-l*` flags BEFORE `-l<name>`** (since these start with `"-l"`!):
       - `-L <dir>`, `-L<dir>`, `-library-path <dir>`, `--library-path <dir>`, `-library-path=<dir>`, `--library-path=<dir>`: confine via `confine_to_sandbox_or_rustlib` and emit `["-L", abs_dir]`.
       - Explicitly reject forbidden `ld64.lld` `-l*` flags (`-lto_library`, `-lazy_library`, `-lazy_framework`, `-load_hidden`, `-ld_classic`, `-ld_new`, and any `-lazy-l*`) with `UnsupportedFlag` BEFORE matching `-l<name>`.
     - **`-F <dir>` / `-F<dir>`:** confine via `confine_to_sandbox_or_rustlib` and emit `["-F", abs_dir]`.
     - **`-o <path>` (two-token ONLY — do NOT accept joined `-o<path>`!):** `rustc` and `ld64.lld` always pass two-token `-o <path>`, and forbidding joined `-o<path>` prevents `-o*` flags such as `-object_path_lto` or forbidden `-order_file` from ever being misparsed as output paths! Confine `<path>` via `confine_to_sandbox` and emit `["-o", abs_path]`.
     - **`-l <name>` / `-l<name>`:** validate `is_valid_darwin_ident(name)` (rejecting `:` verbatim syntax and invalid idents) and emit `format!("-l{name}")`.
     - **`-framework <name>` / `-weak_framework <name>`:** validate `is_valid_darwin_ident(name)` and emit `[flag, name]`.
     - **`-rpath <val>`:** validate `is_valid_darwin_rpath_value(val)` and emit `["-rpath", val]`.
     - **`-undefined <mode>`:** allow ONLY `mode == "dynamic_lookup"`; emit `["-undefined", "dynamic_lookup"]`.
     - **`-exported_symbols_list <path>`, `-object_path_lto <path>`, `-cache_path_lto <path>`:** confine `<path>` strictly via `confine_to_sandbox` (emitted by `rustc` itself pointing into sandbox `TMPDIR`; Coordinator validator forbids clients from passing `-exported_symbols_list` via `-C link-arg`). Emit `[flag, abs_path]`.
     - **`-force_load <path>`:** confine `<path>` via `confine_to_sandbox_or_rustlib`; emit `["-force_load", abs_path]`.
     - **Standalone safe Darwin flags:** `-dead_strip`, `-ObjC`, `-all_load`, `-no_deduplicate`, `-pie`, `-s`, `-S`, `-x` (`-C strip=symbols`), `-no_exported_symbols`, `-fixup_chains`, `-no_fixup_chains`, `-no_adhoc_codesign`, `-adhoc_codesign`, `-no_warn_duplicate_libraries`, `-no_compact_unwind` → pass through verbatim.
     - **`-Wl,<csv>`:** split on `,` (rejecting empty subtokens) and process every raw subtoken through the exact same Darwin raw-token handler (including attached forms `-L<dir>`, `-F<dir>`, `-l<name>`, `-library-path=<dir>`, `--library-path=<dir>` — never joined `-o<path>` — and paired flags `-L`, `-library-path`, `--library-path`, `-F`, `-o`, `-l`, `-framework`, `-weak_framework`, `-rpath`, `-undefined`, `-exported_symbols_list`, `-object_path_lto`, `-cache_path_lto`, `-force_load`, rejecting forbidden `-l*` flags before `-l<name>`), rejecting any dangling paired flag at the end of the `-Wl,` slice.
     - **`-Xlinker <tok>`:** handle attached forms (never joined `-o<path>`) and standalone flags identically (rejecting forbidden `-l*` flags before `-l<name>`); for any paired flag (`-L`, `-library-path`, `--library-path`, `-F`, `-o`, `-l`, `-framework`, `-weak_framework`, `-rpath`, `-undefined`, `-exported_symbols_list`, `-object_path_lto`, `-cache_path_lto`, `-force_load`), **require** the next token to be another `"-Xlinker"` followed by the value token (consuming 4 tokens total, mirroring Linux `L600–615`, and rejecting e.g. `["-Xlinker", "-rpath", "main.o"]`).
     - **Positional input files (not starting with `-` and not starting with `@`):** confine via `confine_to_sandbox_or_rustlib` and emit `abs_path`.
     - **Everything else (including `-dylib`, `-dynamiclib`, `-shared`, `--shared`, `-Bshareable`, `-bundle`, `-r`, `-relocatable`, `--relocatable`, `-static`, `--static`, `-install_name`, `-dylib_install_name`, `-reexported_symbols_list`, `-unexported_symbols_list`, `-order_file`, `-sectcreate`, `-segcreate`, `-filelist`, `-syslibroot`, `-platform_version`, raw leading `@...` inside `-Wl,`/`-Xlinker` or bare `"@"`, unknown flags):** return `Err(LldDriverError::UnsupportedFlag(arg))`.
   - Build output `(prefix_args, lld_args)` for Darwin:
     - `prefix_args`: `vec!["-flavor", "darwin"]` when `lld_bin` basename is `"rust-lld"`, else `vec![]` (for `ld64.lld`).
     - `lld_args` prelude: `["-arch", arch, "-platform_version", "macos", min_macos_version, sdk_version, "-syslibroot", sdk_root]`.
     - Append `translated_args`.
     - Append `-L <sysroot_dir>/<ext_dir>` for each `ext_dir` in `&meta.ext_dirs`.
     - Append `-F <sysroot_dir>/<fw_dir>` for each `fw_dir` in `&meta.framework_dirs`.
   - Note: `LldDriverError::UnsupportedFlavor` remains in the enum (no breaking change), and replace the M13b-1 stub unit test `translate_cc_args_returns_unsupported_flavor_for_darwin_in_m13b1` (`L2056–2103`) per Test #1 below so `cargo test --lib worker::lld_driver::` passes cleanly.
3. **Empty-`cwd` & isolated `@rsp` directory hardening in `run_lld_driver_inner` (`src/worker/lld_driver.rs`):**
   - Capture `orig_cwd = std::env::current_dir()` before translation and pass `Some(orig_cwd.as_path())` into `translate_cc_args_to_lld_with_cwd`.
   - When `meta.flavor == SysrootFlavor::Darwin`:
     - Derive `tmp_dir` from `TMPDIR` (falling back to `std::env::temp_dir()`).
     - Create `empty_cwd = tempfile::TempDir::new_in(&tmp_dir)` and set `cmd.current_dir(empty_cwd.path())`, holding `_empty_cwd_guard` until `cmd.status()` finishes.
     - If `total_bytes > DRIVER_RSP_THRESHOLD_BYTES`: create a **separate** fresh empty `rsp_dir = tempfile::TempDir::new_in(&tmp_dir)` and write `args.rsp` at `rsp_dir.path().join("args.rsp")` (so LLVM's `RelativeNames = true` inside `@args.rsp` sees a directory containing ONLY `args.rsp`, never any `@rpath`/`@loader_path`/`@executable_path` file). Hold `_rsp_dir_guard` until `cmd.status()` finishes.
4. **`SDKROOT` injection, Darwin missing-lib/framework parsing, and Mach-O output validation (`src/worker/executor.rs`):**
   - In `SysrootLldEnv`: add `is_darwin: bool` (`sysroot_meta.flavor == SysrootFlavor::Darwin`).
   - In BOTH the `bwrap` (`L2157–2187`) and non-ns (`L2262–2314`) `rustc` env construction blocks:
     - When `sysroot_lld_env.as_ref().is_some_and(|e| e.is_darwin)`: filter out any existing `SDKROOT` from `normalized_env` and inject `SDKROOT = format!("{}/sdk", lld_env.env_sysroot_dir)` (`/__shardc__/sysroot/sdk` in `bwrap`, `<job_dir>/sysroot/sdk` in non-ns).
   - Extend `parse_lld_missing_native_libs(stderr: &[u8]) -> Vec<String>` (`L480–524`):
     - Keep GNU LLD needle `"unable to find library -l"` (accepting optional `:` verbatim prefix as today).
     - Add Darwin library needle `"library not found for -l"`: extract whitespace-delimited token, strip trailing `['\r', ',', ';', ')', '"', '\'']`, reject leading `':'`, validate via `is_valid_missing_native_lib_component(token)`, and emit `token`.
     - Add **single** Darwin framework needle `"framework not found "`: for each occurrence on `diag_line`, take `rest`, strip optional `"for -framework "` or `"for -weak_framework "` prefix from `rest`, then extract the whitespace-delimited token, strip trailing `['\r', ',', ';', ')', '"', '\'']`, validate via `is_valid_missing_native_lib_component(name)`, and emit `format!("framework:{name}")` (matching `wrap.rs:931` `missing_lib_token_to_request`, and NEVER matching `"for"` as a framework name!). Deduplicate across all needles and preserve `MAX_MISSING_NATIVE_LIBS`.
   - Add Darwin Mach-O executable output validation in `LocalProcessExecutor::execute` (`L3759–3976`):
     - Track `is_darwin_sysroot = sysroot_lld_env.as_ref().is_some_and(|e| e.is_darwin)` and `let mut saw_valid_macho_exe = false;`.
     - Exact candidate predicate: `let is_macho_exe_candidate = is_darwin_sysroot && !is_depfile && !rel_path.ends_with(".rmeta") && !rel_path.ends_with(".rlib") && !rel_path.contains(".dSYM/");`.
     - Skip Linux ELF `inspect_opened_elf` / `is_elf_bytes` checks whenever `is_darwin_sysroot` is true.
     - Instead, when `is_macho_exe_candidate`:
       - In the `Small` path: call `validate_macho_arm64_executable_header(&data, data.len() as u64)`. On `Err(reason)` return `ExecutionOutcome::LinkFallback { reason: format!("invalid Darwin Mach-O output {rel_path}: {reason}"), missing_native_libs: Vec::new() }`. On `Ok(())`, set `saw_valid_macho_exe = true`.
       - In the `Large` path (inside `spawn_blocking` before `hash_opened_file_streaming`): read up to 32 bytes from offset 0 using a short-read-safe loop over `std::os::unix::fs::FileExt::read_at(&file, &mut buf[read..], read as u64)` (retrying `std::io::ErrorKind::Interrupted`, mapping other I/O errors to `ExecutionOutcome::ExecutionError` matching `inspect_opened_elf`, and leaving the file cursor unchanged) and call `validate_macho_arm64_executable_header(&buf[..read], size_bytes)`. On `Err(reason)` return `ExecutionOutcome::LinkFallback`; return `is_valid_macho_exe: bool` on `CollectedEmitFile::Large` so the outer loop sets `saw_valid_macho_exe = true`.
     - After the emit loop, if `is_darwin_sysroot && !saw_valid_macho_exe`, return `ExecutionOutcome::LinkFallback { reason: "Darwin ClientVirtualSysroot link produced no valid ARM64 Mach-O executable".to_string(), missing_native_libs: Vec::new() }`.

### Tests

- **`src/worker/lld_driver.rs` unit tests:**
  1. Replace `translate_cc_args_returns_unsupported_flavor_for_darwin_in_m13b1` (`L2056–2103`) with `translate_cc_args_validates_darwin_and_linux_metadata_and_requires_cwd_for_relative_paths`: asserts missing `sdk_version`/`min_macos_version`/bad `arch` return `InvalidMetadata`, relative paths with `cwd == None` return `UnsupportedFlag`, and missing Linux `pt_interp` returns `InvalidMetadata`.
  2. `translate_darwin_basic_rustc_invocation_emits_flavor_platform_syslibroot_ext_and_frameworks`: verifies `rust-lld` gets `prefix_args == ["-flavor", "darwin"]` (and `ld64.lld` gets `[]`), `-arch arm64 -platform_version macos 13.0 14.5 -syslibroot <sysroot>/sdk`, strips `-mmacosx-version-min=...`, `-nodefaultlibs`, `-isysroot <sysroot>/sdk`, allows `-Wl,-x`, `-Wl,-no_exported_symbols`, `-library-path <sandbox>/deps`, absolutizes relative `.o`/`-o` against `cwd`, and appends `-L <sysroot>/ext/0` and `-F <sysroot>/ext/frameworks/0`.
  3. `translate_darwin_allows_rpath_at_tokens_without_rsp_expansion`: verifies `-Wl,-rpath,@loader_path/../lib` and `-Xlinker -rpath -Xlinker @rpath/Frameworks` pass through verbatim without opening a response file.
  4. `translate_darwin_allows_confined_rustc_paths_and_rejects_escape`: verifies `-Wl,-exported_symbols_list,<sandbox>/tmp/syms`, `-Wl,-object_path_lto,<sandbox>/tmp/lto.o`, `-Wl,-force_load,<rustlib>/libfoo.rlib`, `-framework CoreFoundation`, `-weak_framework Metal`, `-Wl,-undefined,dynamic_lookup` succeed; rejects `-exported_symbols_list /etc/passwd`, `-isysroot /host/sdk`, `-F /opt/homebrew/Frameworks`, `-L /usr/lib`, `-o /tmp/escape`, `-o ""`, `-oapp` (joined `-o`), `-order_file x`, `-Wl,-order_file,x`, `-lto_library /tmp/x`, `-lazy_library /tmp/x`, `-lazy_framework Foo`, `-load_hidden x`, positional `/etc/passwd`, `-dylib`, `-shared`, `-bundle`, `-install_name foo`, `-sectcreate a b c`, `-filelist x`, `-syslibroot /`, `-arch x86_64`, `["-Xlinker", "-rpath", "main.o"]`, `-Wl,@evil.rsp`, `["-Xlinker", "@evil.rsp"]`, bare `"@"`, and `-undefined suppress` with `UnsupportedFlag` (and missing `"@evil.rsp"` with `ResponseFile`).
  5. `run_lld_driver_darwin_spawns_in_empty_cwd_and_isolated_rsp_dir`: invokes a mock `ld64.lld` script (without mutating process-wide `std::env::set_current_dir` or `TMPDIR` in parallel unit tests!) verifying the child's canonicalized `pwd` is an empty temp dir under canonicalized `std::env::var_os("TMPDIR").filter(|v| !v.is_empty()).map(PathBuf::from).unwrap_or_else(std::env::temp_dir)` distinct from canonicalized `std::env::current_dir()`, and above `DRIVER_RSP_THRESHOLD_BYTES` verifies `@<rsp>` lives in a separate temp dir containing only `args.rsp`. Also verifies `translate_cc_args_to_lld_with_cwd(..., Some(decoy_dir))` with a decoy `@loader_path` file inside `decoy_dir` passes `-rpath @loader_path` through verbatim without reading it.
- **`src/worker/executor.rs` unit tests:**
  6. `parse_lld_missing_native_libs_parses_darwin_libs_and_frameworks`: verifies GNU `"unable to find library -lfoo"`, Darwin `"rust-lld: error: library not found for -lbar"`, `"rust-lld: error: framework not found for -framework CoreAudio"` (explicitly asserting `"framework:for"` is NOT emitted!), `"rust-lld: error: framework not found for -weak_framework Metal"`, `"ld64.lld: error: framework not found Security"`, JSON-wrapped rustc diagnostics, deduplication, and unsafe-name rejection (`../evil`, `:verbatim` on Darwin).
  7. `validate_macho_arm64_executable_header_accepts_arm64_exe_and_rejects_fat_elf_and_corrupt`: verifies valid 32-byte ARM64 `MH_EXECUTE` passes; rejects fat/universal (`0xcafebabe`, `0xbebafeca`, `0xcafebabf`), ELF (`\x7fELF`), x86_64 Mach-O (`0x0100_0007`), `MH_DYLIB` (`6`), `MH_OBJECT` (`1`), and truncated `sizeofcmds > file_size`.
  8. `executor_darwin_sysroot_injects_sdkroot_and_validates_small_and_large_macho_outputs`: executes a mock `rustc` under `ClientVirtualSysroot` with Darwin `metadata.json`, asserting `SDKROOT` equals `<env_sysroot_dir>/sdk`, and verifying both a `Small` and a `Large` (`> MAX_INLINE_OUTPUT_FILE_BYTES`) valid ARM64 Mach-O output succeed with `linked_glibc == None`, while an ELF or fat Mach-O output (both `Small` and `Large`) returns `ExecutionOutcome::LinkFallback`.

### Done When

```bash
ssh sebastien@big-server-vm 'flock /tmp/mr-big-build.lock bash -lc "cd ~/mr-work/m13b2 && cargo test --lib worker::lld_driver:: && cargo test --lib worker::executor::tests::parse_lld_missing && cargo test --lib worker::executor::tests::validate_macho && cargo test --lib worker::executor::tests::executor_darwin && cargo clippy --all-targets -- -D warnings"'
```

### Commit

`feat(worker): implement Darwin lld-driver translation and Mach-O output validation`

---

## Phase 13b2.2 — Client Two-Mount Darwin `.tbd` Virtual Sysroot & `xcrun tapi stubify`

**Goal:** Implement platform-independent, unit-tested Darwin two-mount Virtual Sysroot extraction (`sysroot/sdk` + `sysroot/metadata.json` + optional `sysroot/ext`), POSIX component-by-component symlink normalization/pruning, transitive `PrivateFrameworks` `.tbd` v4/v5 traversal, `xcrun tapi stubify` external & `OUT_DIR` `.dylib` stubbing with bounded caching, and macOS host probes.

**Edit:**
- `src/client/sysroot.rs`
- `src/client/daemon.rs` *(mechanical: add `external_framework_search_dirs: &[], min_macos_version: None` to the 1 `AugmentedSysrootRequest` literal at `L4733`)*
- `src/client/wrap.rs` *(mechanical: add `external_framework_search_dirs: &[], min_macos_version: None` to the 1 `AugmentedSysrootRequest` literal at `L7225`)*

### Contracts

In `src/client/sysroot.rs`:

```rust
pub const MAX_TBD_STUB_CACHE_ENTRIES: usize = 512;
pub const MIN_DARWIN_SDK_MAJOR: u32 = 13;
pub const MIN_DARWIN_DEPLOYMENT_MAJOR: u32 = 11;
pub const MAX_DARWIN_SDK_REEXPORT_DEPTH: usize = 8;

#[derive(Debug, Clone)]
pub struct BaseSysrootBundle {
    /// Primary TreeBundle digest: `"sysroot"` on Linux, `"sysroot/sdk"` on Darwin.
    pub digest: String,
    /// Primary TreeBundle bytes.
    pub bytes: Vec<u8>,
    /// Exact encoded primary TreeBundle length (`bytes.len() as u64`).
    pub byte_len: u64,
    pub metadata: SysrootMetadata,
    /// Darwin-only: BLAKE3 digest of `"sysroot/metadata.json"` regular file. `None` on Linux.
    pub metadata_digest: Option<String>,
    /// Darwin-only: serialized `"sysroot/metadata.json"` bytes. `None` on Linux.
    pub metadata_bytes: Option<Vec<u8>>,
    /// Darwin-only: optional BLAKE3 digest of `"sysroot/ext"` TreeBundle (present iff
    /// `ext_dirs` or `framework_dirs` is non-empty). `None` on Linux or base Darwin SDK.
    pub ext_digest: Option<String>,
    /// Darwin-only: encoded `"sysroot/ext"` TreeBundle bytes.
    pub ext_bytes: Option<Vec<u8>>,
    /// Darwin-only: encoded `"sysroot/ext"` TreeBundle byte length.
    pub ext_byte_len: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct AugmentedSysrootRequest<'a> {
    /// Ordered external `-L native=<dir>` directories from the linking invocation's CLI.
    pub external_search_dirs: &'a [PathBuf],
    /// Ordered external `-L framework=<dir>` directories from the linking invocation's CLI (Darwin).
    pub external_framework_search_dirs: &'a [PathBuf],
    /// In-target `-L native=<dir>` directories from the linking invocation's CLI.
    pub in_target_native_dirs: &'a [PathBuf],
    /// External and/or reactive library requests to resolve.
    pub libs: &'a [ExternalLibRequest],
    /// True for `bin`/`--test`; False for `proc-macro` (static `.a` archives ONLY).
    pub allow_external_dylibs: bool,
    /// Cap on total unique external static `.a` archive bytes.
    pub max_external_static_bytes: u64,
    /// Optional Darwin deployment-target override (e.g. from `MACOSX_DEPLOYMENT_TARGET`).
    pub min_macos_version: Option<&'a str>,
}
```

Extend `ElfStubCache` (without changing external struct construction):

```rust
#[derive(Debug, Default)]
pub struct ElfStubCache {
    entries: HashMap<StubCacheKey, crate::elf_stub::SynthesizedElfStub>,
    tbd_stubs: HashMap<StubCacheKey, Vec<u8>>,
}

impl ElfStubCache {
    pub fn get_tbd(&self, key: &StubCacheKey) -> Option<&[u8]> { ... }
    pub fn insert_tbd(&mut self, key: StubCacheKey, tbd_bytes: Vec<u8>) {
        if self.tbd_stubs.len() >= MAX_TBD_STUB_CACHE_ENTRIES && !self.tbd_stubs.contains_key(&key) {
            self.tbd_stubs.clear();
        }
        self.tbd_stubs.insert(key, tbd_bytes);
    }
}
```

Platform-independent Darwin APIs in `pub mod darwin` (compiled on ALL OSes so Linux unit & E2E tests exercise the exact production code):

```rust
/// Abstraction over `xcrun tapi stubify` so Linux unit tests can inject a deterministic stubifier.
pub type TapiStubifyFn = dyn Fn(&Path) -> Result<Vec<u8>, String>;

/// Returns `true` iff `name` is a macOS dynamic library filename (e.g. `libfoo.dylib`,
/// `libfoo.1.dylib`, `libfoo.1.2.3.dylib`; rejects `.dylib`, `libfoo.dylib.dSYM`).
pub fn is_darwin_dylib_filename(name: &str) -> bool

/// Converts a `.dylib` filename (e.g. `libfoo.dylib` or `libfoo.1.dylib`) to its `.tbd`
/// stub filename (`libfoo.tbd` or `libfoo.1.tbd`).
pub fn dylib_filename_to_tbd(name: &str) -> Option<String>

/// Parses a macOS SDK's `SDKSettings.json` bytes and returns its `"Version"` string.
pub fn parse_sdk_settings_version(json_bytes: &[u8]) -> anyhow::Result<String>

/// Extracts `/System/Library/PrivateFrameworks/...` install-name paths from `.tbd` v4 YAML
/// (including multi-line target-keyed `reexported-libraries:` -> `libraries: [ ... ]` blocks
/// and flat lists) and `.tbd` v5 JSON (`main_library.reexported_libraries[].names`).
pub fn extract_tbd_private_framework_reexports(tbd_bytes: &[u8]) -> Vec<String>

/// Extracts a deterministic, symlink-normalized, pruned `.tbd`-only `BaseSysrootCacheData`
/// from a macOS SDK root directory (`sdk_dir`). Enforces `sdk_version >= 13`,
/// `min_macos_version >= 11`, `MAX_TREE_BUNDLE_EXTRACT_BYTES`, and `MAX_TREE_BUNDLE_ENTRIES`.
pub fn build_darwin_base_sysroot_from_sdk_dir(
    sdk_dir: &Path,
    sdk_version: &str,
    min_macos_version: &str,
    target_triple: &str,
) -> anyhow::Result<BaseSysrootCacheData>

/// Serializes an updated Darwin `SysrootMetadata` with an optional `min_macos_version`
/// override (returning `(metadata, metadata_digest, metadata_bytes)` without re-encoding `sdk`).
pub fn build_darwin_metadata_override(
    base: &BaseSysrootCacheData,
    min_macos_version: Option<&str>,
) -> anyhow::Result<(SysrootMetadata, String, Vec<u8>)>

/// Builds a two-mount Darwin augmented sysroot (`sysroot/sdk` unchanged + updated
/// `sysroot/metadata.json` + optional `sysroot/ext` containing `<idx>/<lib>.tbd`,
/// `<idx>/<lib>.a`, and `frameworks/<idx>/<Name>.framework/...`).
pub fn build_augmented_sysroot_darwin_with_stubifier(
    base: &BaseSysrootCacheData,
    req: &AugmentedSysrootRequest<'_>,
    stub_cache: &mut ElfStubCache,
    stubify: &TapiStubifyFn,
) -> Result<BaseSysrootBundle, ExternalSysrootError>

/// Scans an in-target `-L native=<dir>` directory on macOS for `.dylib` (converted via
/// `xcrun tapi stubify`) and `.tbd` files, returning `InTargetNativeEntry` items with `.tbd`
/// filenames and relative symlinks for `native/<idx>/`.
pub fn collect_in_target_native_dylib_entries_with_stubifier(
    dir: &Path,
    stub_cache: &mut ElfStubCache,
    stubify: &TapiStubifyFn,
) -> anyhow::Result<Vec<InTargetNativeEntry>>
```

### Steps

1. **Extend `BaseSysrootBundle`, `AugmentedSysrootRequest`, `ElfStubCache`, and shared helpers (`src/client/sysroot.rs`):**
   - Add the new optional Darwin fields (`metadata_digest`, `metadata_bytes`, `ext_digest`, `ext_bytes`, `ext_byte_len`) to `BaseSysrootBundle`, initializing them to `None` in `linux::build_client_base_sysroot_with_data_impl` and `linux::build_augmented_sysroot_impl`.
   - Add `external_framework_search_dirs: &'a [PathBuf]` and `min_macos_version: Option<&'a str>` to `AugmentedSysrootRequest<'a>`, updating all existing test literals in `src/client/sysroot.rs` and the 1 literal each in `src/client/daemon.rs` (`L4733`) and `src/client/wrap.rs` (`L7225`).
   - Add `tbd_stubs` cache methods (`get_tbd`, `insert_tbd`) to `ElfStubCache`.
   - Update `validate_sysroot_metadata` (`L426`, `L430`) to reuse `MIN_DARWIN_SDK_MAJOR` and `MIN_DARWIN_DEPLOYMENT_MAJOR`.
   - Move shared `validate_single_filename`, `validate_static_archive`, `read_magic_prefix`, and `deduplicate_entries` out of `mod linux` into module scope in `src/client/sysroot.rs` so both `linux` and `darwin` reuse them cleanly (and update the existing unit test calls in `src/client/sysroot.rs:2197–2208` from `linux::validate_static_archive` / `linux::validate_single_filename` to the module-scoped functions).
2. **Implement Darwin SDK `.tbd` extractor with POSIX virtual-tree symlink resolution & pruning (`src/client/sysroot.rs` `pub mod darwin`):**
   - Validate `target_triple == "aarch64-apple-darwin"`, `validate_darwin_dotted_version("sdk_version", sdk_version, MIN_DARWIN_SDK_MAJOR)`, and `validate_darwin_dotted_version("min_macos_version", min_macos_version, MIN_DARWIN_DEPLOYMENT_MAJOR)`. (SDK `< 13` returns `Err`, triggering clean local fallback per User Decision #3.)
   - Walk `sdk_dir/usr/lib` and (when present on disk) `sdk_dir/System/Library/Frameworks` with `WalkDir::new(...).follow_links(false)`:
     - Collect regular `.tbd` files (`rel_path` relative to `sdk_dir`, validated normal UTF-8 components), tracking cumulative regular-file bytes `<= crate::tree_bundle::MAX_TREE_BUNDLE_EXTRACT_BYTES` and entry count `<= crate::tree_bundle::MAX_TREE_BUNDLE_ENTRIES`.
     - Collect symlinks as `(rel_path, raw_target)` for normalization/pruning.
     - **Skip** all `.h`, `.modulemap`, `.plist`, `.dylib`, `.a`, `.o`, headers, binaries, and resources (zero Apple binaries and zero headers!).
   - **Transitive `PrivateFrameworks` re-export traversal:**
     - `extract_tbd_private_framework_reexports(tbd_bytes)`:
       - For `.tbd` v5 JSON (starts with `{` after whitespace): parse via `serde_json::Value` and recursively walk `reexported_libraries` / `re-exports` arrays for strings starting with `"/System/Library/PrivateFrameworks/"`.
       - For `.tbd` v4 YAML: scan entire `reexported-libraries:` or `re-exports:` top-level sections — including the remainder of the header line itself (e.g. `re-exports: [ '/System/Library/PrivateFrameworks/...' ]`) AND all subsequent indented lines until the next zero-indented non-whitespace key, `...`, or `---` — extracting every `/System/Library/PrivateFrameworks/<Rest>` token across both nested multi-line `libraries: [ '...',\n '...' ]` blocks and flat `- '...'` / `[ '...' ]` lists (stripping surrounding quotes and trailing commas/brackets).
     - For each extracted `/System/Library/PrivateFrameworks/<FwName>.framework...` path (bounded by `MAX_DARWIN_SDK_REEXPORT_DEPTH = 8` and `visited_private_frameworks: HashSet<String>`):
       - Extract `<FwName>` and validate `validate_single_filename(fw_name, "PrivateFramework")`.
       - Probe `fw_dir = sdk_dir/System/Library/PrivateFrameworks/<FwName>.framework` via `fs::symlink_metadata(&fw_dir)`:
         - If `ErrorKind::NotFound`: skip silently (real macOS SDKs occasionally reference PrivateFrameworks omitted from a given SDK release).
         - If `fw_dir` is itself a symlink, collect the symlink `(rel_path, raw_target)`, resolve its target framework name within `System/Library/PrivateFrameworks`, and enqueue that target framework too.
         - If `fw_dir` is a directory, walk it with `WalkDir::new(&fw_dir).follow_links(false)`, collecting `.tbd` files and symlinks and enqueueing newly discovered `.tbd` files for further re-export scanning.
   - **Strict `TreeBundle` symlink normalization & POSIX queue-based virtual-tree resolution/pruning:**
     - Build `regular_paths: HashSet<String>` and `regular_dirs: HashSet<String>` (all non-empty directory prefixes of every path in `regular_paths`).
     - Normalize every candidate symlink via `crate::tree_bundle::normalize_relative_symlink_target(&rel_path, &raw_target)` (`src/tree_bundle.rs:461`). Drop any symlink that returns `None` or whose `rel_path` collides with `regular_paths` or `regular_dirs`. Store surviving candidates in `candidate_symlinks: HashMap<String, String>`.
     - Implement **POSIX queue-based component resolver** `resolve_virtual_path(start_path: &str, candidate_symlinks: &HashMap<String, String>) -> Option<String>`:
       - Initialize `remaining: VecDeque<&str> = start_path.split('/').collect()`, `resolved: Vec<String> = Vec::new()`, and `expansions = 0usize` (cap `16`).
       - While `let Some(comp) = remaining.pop_front()`:
         - Skip `""` and `"."`; on `".."` do `resolved.pop()?;`; otherwise `resolved.push(comp.to_string())`.
         - Compute `cur = resolved.join("/")`. If `let Some(target) = candidate_symlinks.get(&cur)`: increment `expansions` (returning `None` if `expansions > 16`), pop the symlink's own final component from `resolved` (leaving its parent directory), and **prepend** `target.split('/')` in order onto the front of `remaining` (`for seg in target.split('/').rev() { remaining.push_front(seg); }`).
       - When `remaining` is empty, return `(!resolved.is_empty()).then(|| resolved.join("/"))`.
       - Example: `.../CoreFoundation.framework/CoreFoundation.tbd` expands to `Versions/Current/CoreFoundation.tbd` prepended onto `remaining`; walking `Versions`, then `Current` hits `.../Versions/Current -> A`, prepending `A` before `CoreFoundation.tbd`, yielding `.../Versions/A/CoreFoundation.tbd` ∈ `regular_paths` → **KEPT**!
       - Example: `.../CoreFoundation.framework/Headers` expands through `Versions/Current -> A` to `.../Versions/A/Headers` ∉ `regular_paths` and ∉ `regular_dirs` → **PRUNED**!
     - Keep a candidate symlink `rel_path` iff `resolve_virtual_path(rel_path, &candidate_symlinks)` returns `Some(final_path)` where `regular_paths.contains(&final_path) || regular_dirs.contains(&final_path)`.
     - Verify `usr/lib/libSystem.tbd` exists in the final retained regular or symlink set; bail otherwise.
   - Deduplicate entries with `deduplicate_entries`, check total entry count `<= MAX_TREE_BUNDLE_ENTRIES`, encode `"sysroot/sdk"` via `encode_tree_bundle(&mut deduped)`, and compute `sdk_digest = blake3::hash(&sdk_bytes)`.
   - Construct `SysrootMetadata` (`version: 1`, `flavor: Darwin`, `target_triple: "aarch64-apple-darwin"`, `client_glibc: None`, `pt_interp: None`, `has_pie_crt: false`, `has_non_pie_crt: false`, `sdk_version: Some(...)`, `min_macos_version: Some(...)`, `arch: Some("arm64")`, `ext_dirs: Vec::new()`, `framework_dirs: Vec::new()`), validate via `validate_sysroot_metadata`, serialize with `serde_json::to_vec_pretty` (also used in `build_darwin_metadata_override` and `build_augmented_sysroot_darwin_with_stubifier` so unchanged metadata yields identical `metadata_digest`!), hash `metadata_digest`, and return `BaseSysrootCacheData` (`cc_lib_dirs: Vec::new()`).
3. **Implement `xcrun tapi stubify` runner & Darwin `sysroot/ext` builder (`src/client/sysroot.rs` `pub mod darwin`):**
   - `default_tapi_stubify(dylib_path: &Path) -> Result<Vec<u8>, String>`:
     - Creates a `tempfile::TempDir` for the output `.tbd` file, invokes `Command::new("xcrun").args(["tapi", "stubify", "--filetype=tbd-v4", "-o", tmp_tbd, dylib_path])` (with `LC_ALL=C`, `LANG=C`, `SHARDC_AUTH_TOKEN` removed, `stdin(Stdio::null())`). If `xcrun` is not found (`ErrorKind::NotFound`), falls back to `Command::new("tapi").args(["stubify", "--filetype=tbd-v4", "-o", tmp_tbd, dylib_path])`.
     - If the command exits non-zero, returns `Err(...)` (fail open to local linking on unsupported/universal `.dylib`s).
     - Reads the output `.tbd`, verifies size `<= 8 MiB` and trimmed prefix starts with `"--- !tapi-tbd"` or `"{"`.
   - `stubify_or_get_tbd(canonical, meta, stub_cache, stubify)`: builds `StubCacheKey` (`fallback_soname: String::new()`, `len`, `mtime_secs`, `mtime_nanos`, `dev`, `ino` on Unix), checks `stub_cache.get_tbd(&key)`, runs `stubify(canonical)` on miss, inserts via `stub_cache.insert_tbd(key, bytes)`.
   - `build_augmented_sysroot_darwin_with_stubifier(base, req, stub_cache, stubify)`:
     - Verify `base.bundle.metadata.flavor == SysrootFlavor::Darwin`.
     - Build `sdk_entry_paths: HashSet<&str>` from `base.entries`.
     - For each `ExternalLibRequest` in `req.libs`:
       - **`ExternalLibKind::Framework`:**
         - If `!req.allow_external_dylibs`: return `Err(ExternalSysrootError::DisallowedDylibForProcMacro { name })`.
         - Search `req.external_framework_search_dirs` in exact order for `<Name>.framework/<Name>.tbd` or `<Name>.framework/<Name>` (regular Mach-O dylib or symlink to one, stubified via `stubify_or_get_tbd` into `<Name>.tbd`).
         - If found in external framework dir `dir_idx`: place into `sysroot/ext` at `frameworks/<dir_idx>/<Name>.framework/<Name>.tbd` and record `ext/frameworks/<dir_idx>` in `framework_dirs` (strictly increasing, `<= MAX_SYSROOT_FRAMEWORK_DIRS`).
         - Else if `sdk_entry_paths` contains `System/Library/Frameworks/<Name>.framework/<Name>.tbd` or `System/Library/Frameworks/<Name>.framework/Versions/A/<Name>.tbd`: already provided by `sysroot/sdk` → no-op.
         - Else return `ExternalSysrootError::UnresolvedLibrary { name: format!("framework:{name}") }`.
       - **`ExternalLibKind::Dylib` / `Static` / `AnyHint`:**
         - Skip if satisfied by `req.in_target_native_dirs`: when `!req.allow_external_dylibs || lib.kind == ExternalLibKind::Static`, require a valid `!<arch>\n` static archive (`lib<name>.a` or verbatim `<name>`, rejecting `!<thin>\n`); otherwise allow `lib<name>.tbd`, `lib<name>.dylib`, `lib<name>.a`, or verbatim `<name>` (still rejecting `!<thin>\n`).
         - Search `req.external_search_dirs` in exact order:
           - `Static`: look for `lib<name>.a` (or verbatim `<name>`). Validate `validate_static_archive`, enforce `max_external_static_bytes` across unique canonical paths (`ExternalSysrootError::StaticCapExceeded`), place at `<dir_idx>/<filename>` in `sysroot/ext`.
           - `Dylib`: if `lib.verbatim`, inspect `<dir>/<name>` (copy `.tbd`, stubify `.dylib` to `dylib_filename_to_tbd`, or copy `.a` within cap, rejecting `.dylib`/`.tbd` when `!allow_external_dylibs`). Otherwise if `allow_external_dylibs`, check `<dir>/lib<name>.tbd`, then `<dir>/lib<name>.dylib` (stubified via `stubify_or_get_tbd` to `<dir_idx>/lib<name>.tbd`), then `<dir>/lib<name>.a` (within cap); if `!allow_external_dylibs`, reject `.dylib`/`.tbd` with `DisallowedDylibForProcMacro`.
           - `AnyHint`: if `lib.verbatim`, resolve `<dir>/<name>` using the same verbatim rules; otherwise if `allow_external_dylibs`, capture `.tbd` or stubified `.dylib` AND sibling `.a` (if present in same dir within cap); if `!allow_external_dylibs`, capture `.a` only (rejecting `.dylib`-only with `DisallowedDylibForProcMacro`).
         - If not found in `req.external_search_dirs`: check if `allow_external_dylibs && !lib.verbatim && lib.kind != ExternalLibKind::Static` and `sdk_entry_paths` contains `usr/lib/lib<name>.tbd` (covers `-l c`, `-l m`, `-l z`, `-l sqlite3`, `-l c++`, etc. provided by the macOS SDK). If so, no-op.
         - Otherwise return `ExternalSysrootError::UnresolvedLibrary`.
     - Entry paths inside `sysroot/ext` `TreeBundle`:
       - External libraries: `rel_path = "<idx>/<filename>"` → extracts to `<job_dir>/sysroot/ext/<idx>/<filename>`, matching `meta.ext_dirs = ["ext/<idx>"]`.
       - External frameworks: `rel_path = "frameworks/<idx>/<Name>.framework/<Name>.tbd"` → extracts to `<job_dir>/sysroot/ext/frameworks/<idx>/<Name>.framework/<Name>.tbd`, matching `meta.framework_dirs = ["ext/frameworks/<idx>"]`.
     - Encode `sysroot/ext` `TreeBundle` ONLY when `ext_entries` is non-empty (`ext_digest = Some(...)`, `ext_bytes = Some(...)`, `ext_byte_len = Some(...)`); otherwise `None`.
     - Build updated `SysrootMetadata` (applying `req.min_macos_version` override if provided, setting sorted `ext_dirs` and `framework_dirs`), validate via `validate_sysroot_metadata`, serialize JSON, hash `metadata_digest`, and return `BaseSysrootBundle` reusing `base.bundle.{digest, bytes, byte_len}` unchanged.
4. **Implement Darwin `OUT_DIR` `.dylib` stubbing (`collect_in_target_native_dylib_entries_with_stubifier`):**
   - Return `Ok(Vec::new())` if `fs::read_dir(dir)` returns `ErrorKind::NotFound` (matching Linux `src/client/sysroot.rs:1828`).
   - Collect all directory entries first and run a deterministic **two-pass** scan into `BTreeMap<String, InTargetNativeEntry>` (so `fs::read_dir` order never matters and an existing `.tbd` always wins over a same-stem `.dylib`):
     - **Pass 1 (`.tbd` regular files):** read bytes (capped at `8 MiB`), hash digest, insert `StubBytes { filename, digest, bytes }`.
     - **Pass 2 (`.dylib` entries):** skip any `.dylib` whose `dylib_filename_to_tbd(name)` is already present in the map. For `.dylib` symlinks whose normalized target (stripping leading `./`) is another `.dylib` filename in the same directory and exists via `fs::metadata`: insert `Symlink { filename: dylib_filename_to_tbd(name), target: dylib_filename_to_tbd(target) }`. For `.dylib` regular files (or cross-directory symlinks): canonicalize, run `stubify_or_get_tbd`, hash digest, insert `StubBytes { filename: dylib_filename_to_tbd(name), digest, bytes }`.
5. **Wire top-level dispatch & macOS host probes (`src/client/sysroot.rs`):**
   - `build_client_base_sysroot_with_data(target_triple)`:
     - `#[cfg(target_os = "linux")]`: reject Darwin targets cleanly; build Linux sysroot.
     - `#[cfg(target_os = "macos")]`: require `target_triple == "aarch64-apple-darwin"`, run `xcrun --sdk macosx --show-sdk-path`, probe `sdk_version` from `<sdk_dir>/SDKSettings.json` (fallback `xcrun --sdk macosx --show-sdk-version`), probe default `min_macos_version` from `sw_vers -productVersion` major (`"<major>.0"`, fallback `sdk_version`), and call `darwin::build_darwin_base_sysroot_from_sdk_dir`.
     - `#[cfg(not(any(target_os = "linux", target_os = "macos")))]`: keep fallback `Err` stub.
   - `build_augmented_sysroot(base, req, stub_cache)`:
     - Dispatch dynamically on `base.bundle.metadata.flavor`:
       - `SysrootFlavor::Linux` → `#[cfg(target_os = "linux")] linux::build_augmented_sysroot_impl(...)` (else `Err`).
       - `SysrootFlavor::Darwin` → `darwin::build_augmented_sysroot_darwin_with_stubifier(base, req, stub_cache, &darwin::default_tapi_stubify)` (compiled on ALL OSes).
   - `collect_in_target_native_so_entries(dir, stub_cache)`:
     - `#[cfg(target_os = "linux")]` → `linux::collect_in_target_native_so_entries_impl`.
     - `#[cfg(target_os = "macos")]` → `darwin::collect_in_target_native_dylib_entries_with_stubifier(dir, stub_cache, &darwin::default_tapi_stubify)`.
     - `#[cfg(not(any(target_os = "linux", target_os = "macos")))]`: keep fallback `Err` stub.

### Tests

All unit tests run on Linux (`big-server-vm`) in `src/client/sysroot.rs`:
1. `darwin_sdk_extractor_packs_tbd_only_normalizes_symlinks_prunes_dangling_and_traverses_private_frameworks`: synthetic SDK tree with `usr/lib/libSystem.tbd`, `usr/lib/libc.tbd -> ./libSystem.tbd`, `usr/include/stdio.h` (excluded), `usr/lib/libSystem.B.dylib` (excluded binary), `System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation.tbd` containing real Xcode CLT 15+ multi-line YAML `reexported-libraries:\n  - targets: [ arm64-macos ]\n    libraries: [ '/usr/lib/libobjc.A.dylib',\n                 '/System/Library/PrivateFrameworks/CoreServicesInternal.framework/Versions/A/CoreServicesInternal' ]`, `Versions/Current -> A`, `CoreFoundation.tbd -> Versions/Current/CoreFoundation.tbd`, `Headers -> Versions/Current/Headers` (dangling — must be pruned!), and `PrivateFrameworks/CoreServicesInternal.framework/Versions/A/CoreServicesInternal.tbd` + unrelated `PrivateFrameworks/Unused.framework/Unused.tbd` (must NOT be packed!). Verifies bundle decodes via `decode_tree_bundle`, unpacks via `unpack_to_readonly_dir`, retains BOTH `Versions/Current` and `CoreFoundation.tbd` symlinks, prunes `Headers`, contains zero `.h`/`.dylib` files, contains `CoreServicesInternal.tbd`, omits `Unused.tbd`, and is byte-for-byte deterministic across two runs.
2. `darwin_sdk_extractor_enforces_macos_13_sdk_floor_and_tbd_v5_reexports`: verifies `sdk_version = "12.3"` is rejected, `sdk_version = "14.5"` with `min_macos_version = "11.0"` succeeds, and `.tbd` v5 JSON `reexported_libraries` (including symlinked `PrivateFrameworks/<Alias>.framework -> Real.framework`) are extracted.
3. `darwin_augmented_sysroot_resolves_ext_dylib_tbd_static_cap_frameworks_and_sdk_fallback`: verifies external `.dylib` stubified via fake stubifier caches in `ElfStubCache::tbd_stubs` (called once across two builds), external `.a` enforces `StaticCapExceeded` and rejects `!<thin>\n`, external `-L framework=` packs `frameworks/<idx>/<Name>.framework/<Name>.tbd` with `framework_dirs = ["ext/frameworks/0"]`, SDK-provided `-l z` and `-l framework=CoreFoundation` succeed without creating `sysroot/ext`, `min_macos_version` override updates `metadata_digest` without changing `sdk` `digest`, and stubifier failure returns `ExternalSysrootError::InvalidLibrary`.
4. `darwin_in_target_native_dylib_collector_stubifies_dylibs_and_maps_symlinks`: verifies `libfoo.1.dylib` + symlink `libfoo.dylib -> ./libfoo.1.dylib` + `libbar.tbd` emit `libfoo.1.tbd` (`StubBytes`), `libfoo.tbd -> libfoo.1.tbd` (`Symlink`), and `libbar.tbd` (`StubBytes`).

### Done When

```bash
ssh sebastien@big-server-vm 'flock /tmp/mr-big-build.lock bash -lc "cd ~/mr-work/m13b2 && cargo test --lib client::sysroot:: && cargo clippy --all-targets -- -D warnings"'
```

### Commit

`feat(client): implement Darwin two-mount .tbd virtual sysroot and tapi stubify`

---

## Phase 13b2.3 — `classify` `debuginfo` Parsing, `shadow` Darwin-LLD Host Selection, `daemon` Two-Mount Caching/Prewarm, & `cargo_cmd` Prewarm

**Goal:** Parse `debuginfo` enabled state in `classify.rs`, support Darwin-LLD-capable shadow worker pool selection in `shadow.rs`, generalize `daemon.rs` sysroot caching/IPC/prewarm for two-mount Darwin sysroots, and extend `cargo_cmd.rs` sysroot prewarm for Apple Silicon macOS hosts.

**Edit:**
- `src/client/classify.rs`
- `src/client/shadow.rs`
- `src/client/daemon.rs`
- `src/client/cargo_cmd.rs`
- `src/client/wrap.rs` *(mechanical only: add `debuginfo_enabled: false` to the 2 explicit `ClassifiedRemote` unit-test literals at `L11693` and `L13857`)*

### Contracts

In `src/client/classify.rs`:

```rust
pub struct ClassifiedRemote {
    // ... existing fields unchanged ...
    /// True when `-g` or `-C debuginfo=<non-zero>` is active (last flag wins).
    pub debuginfo_enabled: bool,
}

/// Parses `-C debuginfo[=<val>]` (and underscore/hyphen spellings `debug_info` / `debug-info`):
/// bare `debuginfo` enables it; `"0"` or `"none"` disables it; any other level (`"1"`, `"2"`,
/// `"limited"`, `"full"`, `"line-tables-only"`, `"line-directives-only"`) enables it.
/// Last flag wins.
fn maybe_update_debuginfo(val: &str, debuginfo_enabled: &mut bool) {
    let (raw_key, opt_rhs) = match val.split_once('=') {
        Some((k, v)) => (k, Some(v)),
        None => (val, None),
    };
    if !matches!(raw_key.replace('_', "-").as_str(), "debuginfo" | "debug-info") {
        return;
    }
    *debuginfo_enabled = match opt_rhs {
        None => true,
        Some(v) => !matches!(v.to_ascii_lowercase().as_str(), "0" | "none"),
    };
}
```

In `src/client/shadow.rs`:

```rust
/// Selects a Linux worker host triple and minimum glibc version capable of shadow-compiling
/// proc-macros and cross-compiling for `target_triple`. When `require_darwin_lld` is true,
/// restricts eligible workers to toolchains that ALSO advertise `supports_darwin_lld_linking`
/// (used when a Darwin `bin`/`--test` crate both uses proc-macros and links remotely).
pub fn select_shadow_worker_host_for_link(
    workers: &[WorkerSummary],
    rustc_release: &str,
    commit_hash: &str,
    llvm_version: &str,
    target_triple: &str,
    require_darwin_lld: bool,
) -> Option<ShadowHostSelection>
```

Keep existing 5-arg `pub fn select_shadow_worker_host(...)` delegating to `select_shadow_worker_host_for_link(..., false)` so existing tests compile unchanged.

In `src/client/daemon.rs`:

```rust
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CachedBaseSysrootMeta {
    /// Primary TreeBundle digest (`"sysroot"` on Linux, `"sysroot/sdk"` on Darwin).
    pub digest: String,
    pub byte_len: u64,
    pub metadata: crate::client::sysroot::SysrootMetadata,
    /// Darwin-only: `"sysroot/metadata.json"` regular-file digest.
    #[serde(default)]
    pub metadata_digest: Option<String>,
    /// Darwin-only: optional `"sysroot/ext"` TreeBundle digest.
    #[serde(default)]
    pub ext_digest: Option<String>,
    /// Darwin-only: optional `"sysroot/ext"` TreeBundle byte length.
    #[serde(default)]
    pub ext_byte_len: Option<u64>,
}
```

Update `DaemonRequest` variants with `#[serde(default)]` for backwards-compatible framing:

```rust
    ResolveShadowHost {
        coordinator_url: String,
        rustc_release: String,
        commit_hash: String,
        llvm_version: String,
        target_triple: String,
        #[serde(default)]
        require_darwin_lld: bool,
    },
    GetBaseSysroot {
        target_triple: String,
        #[serde(default)]
        min_macos_version: Option<String>,
    },
    BuildAugmentedSysroot {
        target_triple: String,
        external_search_dirs: Vec<PathBuf>,
        #[serde(default)]
        external_framework_search_dirs: Vec<PathBuf>,
        in_target_native_dirs: Vec<PathBuf>,
        libs: Vec<crate::client::sysroot::ExternalLibRequest>,
        allow_external_dylibs: bool,
        max_external_static_bytes: u64,
        #[serde(default)]
        min_macos_version: Option<String>,
    },
```

Full `DaemonClient` method signatures in `src/client/daemon.rs` (keeping existing `resolve_shadow_host`, `get_base_sysroot`, and `build_augmented_sysroot` as thin wrappers delegating with `false` / `None` / `Vec::new()` so `wrap.rs` and `tests/m13a_dual_host_proc_macro_e2e.rs` stay green until Phase `13b2.4`):

```rust
    pub async fn resolve_shadow_host_for_link(
        &self,
        coordinator_url: &str,
        rustc_release: &str,
        commit_hash: &str,
        llvm_version: &str,
        target_triple: &str,
        require_darwin_lld: bool,
    ) -> anyhow::Result<Option<crate::client::shadow::ShadowHostSelection>>

    pub async fn get_base_sysroot_with_options(
        &self,
        target_triple: &str,
        min_macos_version: Option<String>,
    ) -> anyhow::Result<Option<CachedBaseSysrootMeta>>

    #[allow(clippy::too_many_arguments)]
    pub async fn build_augmented_sysroot_with_options(
        &self,
        target_triple: &str,
        external_search_dirs: Vec<PathBuf>,
        external_framework_search_dirs: Vec<PathBuf>,
        in_target_native_dirs: Vec<PathBuf>,
        libs: Vec<crate::client::sysroot::ExternalLibRequest>,
        allow_external_dylibs: bool,
        max_external_static_bytes: u64,
        min_macos_version: Option<String>,
    ) -> anyhow::Result<Result<CachedBaseSysrootMeta, String>>
```

In `src/client/cargo_cmd.rs`:

```rust
fn prewarm_target_for_cargo_on_host(
    host_os: &str,
    bwob_enabled: bool,
    cargo_args: &[String],
    client_env: &HashMap<String, String>,
    host_triple: Option<&str>,
) -> Option<String>
```

### Steps

1. **Parse `-g` and `-C debuginfo=...` in `src/client/classify.rs`:**
   - Initialize `let mut debuginfo_enabled = false;` inside `classify_rustc_args_for_host`.
   - In the standalone `-` flag pass-through block at `L1657–1664` (right next to `if arg == "-O"`), add `if arg == "-g" { debuginfo_enabled = true; }`.
   - Call `maybe_update_debuginfo(val, &mut debuginfo_enabled)` in ALL three `-C` / `--codegen=` / `-C<val>` branches (`L1187`, `L1220`, `L1250`).
   - Populate `debuginfo_enabled` in all 4 `ClassifiedRemote` literals in `src/client/classify.rs` (`L1731`, `L1787`, `L1939` capturing `debuginfo_enabled` by `Copy` inside `build_shardable_local_link`, and `L2018`), and add `debuginfo_enabled: false` to the 2 explicit unit-test literals in `src/client/wrap.rs` (`L11693`, `L13857`).
2. **Darwin-LLD-aware shadow worker host selection (`src/client/shadow.rs`):**
   - Implement `select_shadow_worker_host_for_link`: when `require_darwin_lld` is true, require `tc.supports_darwin_lld_linking` in the worker toolchain matching loop. Keep `select_shadow_worker_host` delegating with `false`.
3. **Two-mount Darwin sysroot caching, IPC, and prewarm (`src/client/daemon.rs`):**
   - Add helper `fn pin_base_sysroot_bytes(&self, bundle: &crate::client::sysroot::BaseSysrootBundle)` on `DaemonState` that inserts `bundle.digest -> Arc::new(bundle.bytes.clone())` AND (when `bundle.metadata_digest` + `bundle.metadata_bytes` are `Some`) `meta_digest -> Arc::new(meta_bytes.clone())` into `self.base_sysroot_bytes`. Call it from `get_or_build_base_sysroot_data` (`L3064`).
   - Update `DaemonState::get_or_build_base_sysroot(&self, target_triple: &str, min_macos_version: Option<&str>) -> Option<CachedBaseSysrootMeta>` (`L3094`):
     - Fetch `base_data = self.get_or_build_base_sysroot_data(target_triple).await?`.
     - If `base_data.bundle.metadata.flavor == SysrootFlavor::Darwin` and `min_macos_version.is_some()`:
       - Call `crate::client::sysroot::darwin::build_darwin_metadata_override(&base_data, min_macos_version).ok()?`.
       - If `self.get_base_sysroot_bytes(&meta_digest).is_none()`, insert `(meta_digest.clone(), Arc::new(meta_bytes))` into `self.in_memory_blobs`.
       - Return `Some(CachedBaseSysrootMeta { digest: base_data.bundle.digest.clone(), byte_len: base_data.bundle.byte_len, metadata, metadata_digest: Some(meta_digest), ext_digest: None, ext_byte_len: None })`.
     - Otherwise return `Some(CachedBaseSysrootMeta { digest: base_data.bundle.digest.clone(), byte_len: base_data.bundle.byte_len, metadata: base_data.bundle.metadata.clone(), metadata_digest: base_data.bundle.metadata_digest.clone(), ext_digest: None, ext_byte_len: None })`.
   - Call `state.get_or_build_base_sysroot(&target_triple, min_macos_version.as_deref()).await` from `DaemonRequest::GetBaseSysroot` (`L4715`).
   - In `DaemonRequest::BuildAugmentedSysroot` (`L4720`):
     - Pass `external_framework_search_dirs: &external_framework_search_dirs` and `min_macos_version: min_macos_version.as_deref()` into `AugmentedSysrootRequest`.
     - On `Ok(bundle)`:
       - If `state.get_base_sysroot_bytes(&bundle.digest).is_none()`, insert `(bundle.digest.clone(), Arc::new(bundle.bytes))` into `in_memory_blobs` (Linux augmented sysroot).
       - If `let (Some(md), Some(mb)) = (bundle.metadata_digest.as_ref(), bundle.metadata_bytes)` and `state.get_base_sysroot_bytes(md).is_none()`, insert `(md.clone(), Arc::new(mb))` into `in_memory_blobs`.
       - If `let (Some(ed), Some(eb)) = (bundle.ext_digest.as_ref(), bundle.ext_bytes)`, insert `(ed.clone(), Arc::new(eb))` into `in_memory_blobs`.
       - Return `Ok(CachedBaseSysrootMeta { digest: bundle.digest, byte_len: bundle.byte_len, metadata: bundle.metadata, metadata_digest: bundle.metadata_digest, ext_digest: bundle.ext_digest, ext_byte_len: bundle.ext_byte_len })`.
   - In `DaemonRequest::ResolveShadowHost` (`L4574`): pass `require_darwin_lld` to `select_shadow_worker_host_for_link`.
   - Update `spawn_sysroot_prewarm` (`L3354`) and auto-prewarm hooks in `ExecuteRemote` (`L4072`) and `ExecuteShards` (`L4340`):
     - Define pure helper `should_prewarm_sysroot_for_host(host_os: &str, target_triple: &str) -> bool`:
       - `(host_os == "linux" && target_triple.contains("-linux-gnu")) || (host_os == "macos" && target_triple == "aarch64-apple-darwin")`.
     - Inside `spawn_sysroot_prewarm`: gate on `should_prewarm_sysroot_for_host(std::env::consts::OS, &target_triple)`, check `s.capabilities.has_darwin_lld_worker` when `is_darwin_target(&target_triple)` else `s.capabilities.has_sysroot_lld_worker`.
     - Pre-upload ALL base digests: `[base_data.bundle.digest]` on Linux, and `[base_data.bundle.digest, metadata_digest]` (when `Some`) on Darwin. Filter to `unchecked` digests not yet in `is_remote_digest_known`, pass `unchecked` to `FindMissingBlobsRequest`, reuse existing `upload_missing_blobs_from_paths(&state, &coordinator_url, &cas_pool, &empty_paths, &empty_specs, &missing, &session_id, UploadPriority::Prewarm)` for `&missing` (which resolves bytes via `get_in_memory_blob_bytes` → `get_base_sysroot_bytes`), and call `state.mark_remote_digests_known(&coordinator_url, unchecked)` on both `missing.is_empty()` and upload `Ok(_)` so already-present digests (e.g., `sdk` when only `metadata.json` was missing) are also marked known.
     - In `ExecuteRemote` (`L4072`) and `ExecuteShards` (`L4340`): trigger `spawn_sysroot_prewarm` when `exec_req.omit_output_blobs` AND EITHER:
       - Linux path: `exec_req.target_triple == exec_req.host_triple && exec_req.client_glibc.is_some() && caps.has_sysroot_lld_worker`, OR
       - Darwin path: `cfg!(target_os = "macos") && exec_req.target_triple == "aarch64-apple-darwin" && caps.has_darwin_lld_worker` (do NOT require `target_triple == host_triple` or `client_glibc.is_some()` on Darwin, because shadow proc-macro builds rewrite `exec_req.host_triple` to Linux).
4. **Extend `prewarm_target_for_cargo` (`src/client/cargo_cmd.rs`):**
   - Extract `prewarm_target_for_cargo_on_host(host_os, bwob_enabled, cargo_args, client_env, host_triple)`:
     - Return `None` if `!bwob_enabled || is_non_project_cargo_invocation(cargo_args)`.
     - On `host_os == "linux"`: existing rule (`effective == host && effective.contains("-linux-gnu")`).
     - On `host_os == "macos"`: `effective == "aarch64-apple-darwin" && host == "aarch64-apple-darwin"` (keeping parity with Linux so `check` and `build` both warm the one-time SDK bundle ahead of `build`/`test`).
     - Otherwise `None`.
   - `prewarm_target_for_cargo` delegates to `prewarm_target_for_cargo_on_host(std::env::consts::OS, ...)`.
   - Update existing unit test `prewarm_target_for_cargo_gates_native_linux_gnu_bwob` (`L1871–1878`) so the `"aarch64-apple-darwin"` assertion expects `if cfg!(target_os = "macos") { Some("aarch64-apple-darwin".to_string()) } else { None }`.

### Tests

- **`src/client/classify.rs`:**
  1. `classify_parses_debuginfo_enabled_last_flag_wins`: verifies default is `false`, `-g` → `true`, `-C debuginfo=2` → `true`, `-C debuginfo=limited` → `true`, `-C debug_info=full` → `true`, `-C debuginfo` (bare) → `true`, `-g -C debuginfo=0` → `false`, `-C debuginfo=2 -C debuginfo=none` → `false`, `-C debuginfo=0 -g` → `true`.
- **`src/client/shadow.rs`:**
  2. `select_shadow_worker_host_for_link_filters_on_darwin_lld_capability`: verifies that when `x86_64` worker lacks `supports_darwin_lld_linking` while `aarch64` worker has `supports_darwin_lld_linking = true`, `require_darwin_lld = false` picks `x86_64` whereas `require_darwin_lld = true` picks `aarch64` (and returns `None` if no worker supports `supports_darwin_lld_linking`).
- **`src/client/daemon.rs`:**
  3. `daemon_darwin_two_mount_sysroot_rpc_caches_metadata_and_ext_blobs`: builds a synthetic Darwin `BaseSysrootCacheData` via `build_darwin_base_sysroot_from_sdk_dir`, pins its bytes via `state.pin_base_sysroot_bytes(&data.bundle)` and inserts it into `state.base_sysroots`, exercises `get_base_sysroot_with_options` (default and overridden `min_macos_version = Some("14.0")`) and `build_augmented_sysroot_with_options` (with external `.a` and `.framework`), and asserts `sdk` stays in `base_sysroot_bytes`, overridden `metadata.json` and `sysroot/ext` are resolvable via `get_in_memory_blob_bytes`, and invalid `min_macos_version = Some("10.15")` returns `None`.
  4. `daemon_resolve_shadow_host_for_link_honors_require_darwin_lld`: UDS roundtrip test verifying `require_darwin_lld = true` filters out non-Darwin-lld workers.
- **`src/client/cargo_cmd.rs`:**
  5. `prewarm_target_for_cargo_on_host_supports_apple_silicon_macos`: verifies `host_os = "macos"`, `host = "aarch64-apple-darwin"` returns `Some("aarch64-apple-darwin")` for `build --release` and `check`, and `None` for `--version`, `bwob_enabled = false`, cross-target `--target x86_64-unknown-linux-gnu`, or Intel `x86_64-apple-darwin`.

### Done When

```bash
ssh sebastien@big-server-vm 'flock /tmp/mr-big-build.lock bash -lc "cd ~/mr-work/m13b2 && cargo test --lib client::classify:: && cargo test --lib client::shadow:: && cargo test --lib client::cargo_cmd:: && cargo test --lib client::daemon::tests::daemon_darwin && cargo test --lib client::daemon::tests::daemon_resolve_shadow && cargo clippy --all-targets -- -D warnings"'
```

### Commit

`feat(client): add debuginfo classification, Darwin shadow selection, and 2-mount daemon sysroot caching`

---

## Phase 13b2.4 — `wrap.rs` Darwin `debuginfo=0` Remote Linking, Two-Mount Manifest/Retry, Shadow+Link Wiring, Atomic Staged `codesign`, & Hydration Reason

**Goal:** Enable Apple Silicon `aarch64-apple-darwin` `bin`/`--test` remote Mach-O linking (`debuginfo=0` only) in `wrap.rs`, wiring two-mount `"sysroot/sdk"` + `"sysroot/metadata.json"` + `"sysroot/ext"` manifest management & reactive retry, dual-host shadow proc-macro resolution during Darwin remote links, `allow_cgu_sharding = false` for Darwin `ClientVirtualSysroot`, atomic staged client-side `codesign --force --sign -`, and user-facing hydration reason formatting in `hydrate.rs`.

**Edit:**
- `src/client/wrap.rs`
- `src/client/hydrate.rs`

### Contracts

In `src/client/wrap.rs` (import `CachedBaseSysrootMeta` from `crate::client::daemon` and `SysrootFlavor` from `crate::client::sysroot`):

```rust
/// Tracks the active sysroot manifest digests across initial setup and reactive retry.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SysrootManifestDigests {
    /// `"sysroot"` on Linux, `"sysroot/sdk"` on Darwin.
    primary: String,
    /// Darwin-only `"sysroot/metadata.json"` digest.
    metadata: Option<String>,
    /// Darwin-only optional `"sysroot/ext"` digest.
    ext: Option<String>,
}

impl SysrootManifestDigests {
    fn from_cached_meta(meta: &CachedBaseSysrootMeta) -> Self {
        Self {
            primary: meta.digest.clone(),
            metadata: meta.metadata_digest.clone(),
            ext: meta.ext_digest.clone(),
        }
    }

    fn from_bundle(bundle: &crate::client::sysroot::BaseSysrootBundle) -> Self {
        Self {
            primary: bundle.digest.clone(),
            metadata: bundle.metadata_digest.clone(),
            ext: bundle.ext_digest.clone(),
        }
    }
}

/// Checks whether a `bin`/`--test`/`proc-macro` linking invocation is eligible for remote linking.
/// - Linux glibc: native `target == host`, `client_glibc.is_some()`, non-musl Linux.
/// - Apple Silicon macOS (Option B): native `aarch64-apple-darwin`, NOT `proc-macro`,
///   and `debuginfo_enabled == false` (`--release` / `-C debuginfo=0`).
fn is_remote_link_target_eligible(
    host_triple: &str,
    target_triple: &str,
    client_glibc: Option<GlibcVersion>,
    is_proc_macro_crate: bool,
    debuginfo_enabled: bool,
) -> Result<(), &'static str> {
    if crate::worker::toolchain::is_darwin_target(target_triple) {
        if target_triple != "aarch64-apple-darwin" || host_triple != "aarch64-apple-darwin" {
            return Err("ineligible_remote_link_target");
        }
        if is_proc_macro_crate {
            return Err("ineligible_remote_link_target");
        }
        if debuginfo_enabled {
            return Err("darwin_debuginfo_local_link");
        }
        return Ok(());
    }
    if target_triple == host_triple
        && client_glibc.is_some()
        && target_triple.contains("linux")
        && !target_triple.contains("musl")
    {
        Ok(())
    } else {
        Err("ineligible_remote_link_target")
    }
}

/// Upserts either Linux single-mount `"sysroot"` (when `digests.metadata.is_none()`)
/// or Darwin two-mount `"sysroot/sdk"` + `"sysroot/metadata.json"` + optional `"sysroot/ext"`
/// into `input_manifest`, removing any stale conflicting entries and keeping `input_manifest`
/// sorted by `canonical_path`.
fn upsert_sysroot_manifest_entries(
    input_manifest: &mut Vec<InputFile>,
    digests: &SysrootManifestDigests,
)

/// Direct-path augmented sysroot builder with explicit Darwin framework dirs & deployment target.
#[allow(clippy::too_many_arguments)]
async fn build_augmented_sysroot_direct(
    base_data: &Arc<BaseSysrootCacheData>,
    external_search_dirs: &[PathBuf],
    external_framework_search_dirs: &[PathBuf],
    in_target_native_dirs: &[PathBuf],
    libs: &[ExternalLibRequest],
    allow_external_dylibs: bool,
    max_external_static_bytes: u64,
    min_macos_version: Option<&str>,
    stub_cache: &mut ElfStubCache,
) -> anyhow::Result<
    Result<
        crate::client::sysroot::BaseSysrootBundle,
        crate::client::sysroot::ExternalSysrootError,
    >,
>

/// Direct-path remote executor (`src/client/wrap.rs:7321`, sole caller at `L3602`), extended
/// with `external_framework_search_dirs: &[PathBuf]` (immediately after `external_search_dirs`)
/// and `min_macos_version: Option<&str>` (immediately after `needs_external_sysroot`).
#[allow(clippy::too_many_arguments)]
async fn try_remote_execute(
    config: &Config,
    mut req: ExecuteRequest,
    blobs: &mut HashMap<String, Vec<u8>>,
    stub_input_paths: &HashMap<String, PathBuf>,
    emit_stubs: bool,
    is_remote_link: bool,
    is_proc_macro_crate: bool,
    is_test_crate: bool,
    manifest_env_ctx: &DirectManifestEnvCtx<'_>,
    external_search_dirs: &[PathBuf],
    external_framework_search_dirs: &[PathBuf],
    in_target_native_dirs: &[SearchDir],
    proactive_libs: &[ExternalLibRequest],
    needs_external_sysroot: bool,
    min_macos_version: Option<&str>,
    dag_native_libs: &[NativeLibSpec],
    mapping: &mut PathMapping,
    manifest_dir: Option<&Path>,
    cwd: &Path,
    client_env: &HashMap<String, String>,
    dag_store: &DagStore,
    direct_dep_entries: &[DepEntry],
    host_build_recipe: Option<&BuildRecipe>,
) -> anyhow::Result<RemoteExecuteOutcome>

/// Platform-independent testable inner codesign helper (gated `#[cfg(any(target_os = "macos", test))]`
/// so Linux non-test `clippy --all-targets -- -D warnings` has zero `dead_code` warnings).
#[cfg(any(target_os = "macos", test))]
fn codesign_macho_file_with_runner<F>(
    path: &Path,
    is_executable: bool,
    run_codesign: F,
) -> anyhow::Result<bool>
where
    F: FnOnce(&Path) -> anyhow::Result<()>,

/// Runs `codesign --force --sign - <path>` on a staged executable file BEFORE atomic
/// `persist`/`rename` when `is_executable` is true and the file starts with `MH_MAGIC_64`
/// (`[0xcf, 0xfa, 0xed, 0xfe]`). Zero-cost no-op on non-macOS hosts.
fn maybe_codesign_staged_macho(path: &Path, is_executable: bool) -> anyhow::Result<()>
```

In `src/client/hydrate.rs` (`format_hydration_reason`, `L81–116`):

```rust
        "darwin_debuginfo_local_link" => {
            "macOS debuginfo link (runs locally; use --release or debuginfo=0 for remote linking)"
                .to_string()
        }
```

### Steps

1. **Generalize remote-link eligibility (`src/client/wrap.rs` & `src/client/hydrate.rs`):**
   - Replace `is_native_linux_glibc_link_eligible` with `is_remote_link_target_eligible` at `L1825`.
   - On `Err(reason)`: trace and fall back locally with `Some(reason)` (`"darwin_debuginfo_local_link"` when `aarch64-apple-darwin` has `debuginfo_enabled == true`, else `"ineligible_remote_link_target"`).
   - Map `"darwin_debuginfo_local_link"` in `format_hydration_reason` (`src/client/hydrate.rs:108`).
   - Extract `min_macos_version_override`: when `is_darwin_target(&target_triple)`, read `client_env.get("MACOSX_DEPLOYMENT_TARGET").map(|s| s.trim().to_string()).filter(|s| !s.is_empty())`; else `None`.
2. **Enable dual-host shadow proc-macro resolution for Darwin remote links (`src/client/wrap.rs` `L1976–2032`):**
   - Allow shadow resolution when `resolved_deps.has_dylib_inputs && (!is_remote_link || (is_darwin_target(&target_triple) && !classified.is_proc_macro_crate))`.
   - Pass `require_darwin_lld = is_remote_link && is_darwin_target(&target_triple)` into `dc.resolve_shadow_host_for_link(...)`.
   - After shadow substitution, `effective_host_triple` becomes the selected Linux worker host, `resolved_deps.has_so_inputs` becomes `true`, `min_worker_glibc` becomes `Some(max(shadow_so.linked_glibc))`, and `target_triple` stays `"aarch64-apple-darwin"`. If shadow resolution fails, `has_host_dylib_inputs()` remains `true` and falls back cleanly at `L2067` with `"no_matching_host_worker"`.
3. **Disable CGU bitcode sharding for Darwin `ClientVirtualSysroot` (`src/client/wrap.rs` `L2380` & `L7542`):**
   - At `L2380` (daemon path): `(!is_remote_link || (selected_link_mode == Some(LinkMode::ClientVirtualSysroot) && !classified.is_proc_macro_crate && !crate::worker::toolchain::is_darwin_target(&target_triple))) && should_allow_cgu_sharding(...)`.
   - At `L7542` (direct path): `if !is_proc_macro_crate && !crate::worker::toolchain::is_darwin_target(&req.target_triple) { req.allow_cgu_sharding = ...; }`.
4. **Generalize two-mount sysroot manifest upsert, daemon calls, direct path, and reactive retry (`src/client/wrap.rs`):**
   - Replace `upsert_sysroot_manifest_entry` (`L968`) with `upsert_sysroot_manifest_entries`:
     - Retain only entries whose `canonical_path` is NOT in `["sysroot", "sysroot/sdk", "sysroot/metadata.json", "sysroot/ext"]`.
     - If `digests.metadata` is `Some(meta_digest)` (Darwin): push `("sysroot/sdk", TreeBundle, digests.primary)`, `("sysroot/metadata.json", Regular, meta_digest)`, and if `let Some(ext_digest) = &digests.ext` push `("sysroot/ext", TreeBundle, ext_digest)`.
     - Else (Linux): push `("sysroot", TreeBundle, digests.primary)`.
     - Sort `input_manifest` by `canonical_path`.
   - Update ALL 4 call sites + tracked `current_sysroot_digests: Option<SysrootManifestDigests>`:
     - Daemon proactive setup (`L2167–2200`): call `dc.build_augmented_sysroot_with_options(&target_triple, classified.external_native_search_dirs.clone(), classified.external_framework_search_dirs.clone(), in_target_native_dirs.clone(), proactive_libs.clone(), !classified.is_proc_macro_crate, config.client.bwob_max_external_static_bytes, min_macos_version_override.clone())` and `dc.get_base_sysroot_with_options(&target_triple, min_macos_version_override.clone())`.
     - Daemon initial manifest (`L2505`) & reactive tracker (`L2631`): call `upsert_sysroot_manifest_entries` at `L2505` and replace `let mut current_sysroot_digest = ...` at `L2631` with `let mut current_sysroot_digests = base_sysroot_meta.as_ref().map(SysrootManifestDigests::from_cached_meta);`.
     - Daemon reactive retry (`L3355–3377`): call `dc.build_augmented_sysroot_with_options(...)` with `external_framework_search_dirs` and `min_macos_version_override`; compute `new_digests = SysrootManifestDigests::from_cached_meta(&new_meta)`; retry iff `current_sysroot_digests.as_ref() != Some(&new_digests)` (CRITICAL: on Darwin, `primary` (`sdk`) does not change when `ext` is added!).
     - Direct path (`L3602`, `L7203`, `L7321`, `L7372`, `L7456–7570`, `L7923–7975`):
       - Update `build_augmented_sysroot_direct` and `try_remote_execute` signatures per Contracts above and update the sole caller at `L3602`.
       - When `needs_external_sysroot == false` on Darwin (`L7502–7504`) and `min_macos_version.is_some()`: apply `crate::client::sysroot::darwin::build_darwin_metadata_override(bd, min_macos_version)`; on `Ok((metadata, md, mb))`, clone `bd.bundle` with updated `metadata`, `metadata_digest = Some(md)`, `metadata_bytes = Some(mb)`; on `Err(_)`, set `initial_sysroot_bundle = None` so `select_remote_link_mode` falls back locally (matching daemon path).
       - Add helper `insert_sysroot_bundle_blobs(blobs: &mut HashMap<String, Vec<u8>>, bundle: crate::client::sysroot::BaseSysrootBundle)` inserting `bundle.bytes`, plus `bundle.metadata_bytes` and `bundle.ext_bytes` when `Some`.
       - On direct reactive retry (`L7944–7962`): replace `current_sysroot_digest: Option<String>` with `current_sysroot_digests: Option<SysrootManifestDigests>`, compare `current_sysroot_digests.as_ref() != Some(&new_digests)`, upsert manifest entries, prune each digest from the previous `SysrootManifestDigests` (`primary`, `metadata`, `ext`) ONLY if `!req.input_manifest.iter().any(|e| e.digest == old_digest)` (keeping unchanged `sysroot/sdk` bytes in `blobs`!), and insert the new bundle's blobs.
5. **Atomic staged ad-hoc `codesign --force --sign -` (`src/client/wrap.rs` `L8230–8462`):**
   - Implement `#[cfg(any(target_os = "macos", test))] fn codesign_macho_file_with_runner<F>(path, is_executable, run_codesign) -> anyhow::Result<bool>`:
     - Place `use std::io::Read;` inside `codesign_macho_file_with_runner` (not at top of `wrap.rs`, avoiding an `unused_imports` warning on Linux non-test builds under `clippy --all-targets -- -D warnings`).
     - If `!is_executable`, return `Ok(false)`.
     - Open `path` and read up to 4 bytes into `[0u8; 4]` using an `EINTR`/short-read-safe loop returning `Ok(false)` on EOF `< 4` (never erroring with `UnexpectedEof`); if `buf != [0xcf, 0xfa, 0xed, 0xfe]` (`MH_MAGIC_64` LE), return `Ok(false)`.
     - Call `run_codesign(path)?;` and return `Ok(true)`.
   - Implement `maybe_codesign_staged_macho(path: &Path, is_executable: bool) -> anyhow::Result<()>`:
     - `#[cfg(target_os = "macos")]`: calls `codesign_macho_file_with_runner(path, is_executable, |p| ...)` executing `/usr/bin/codesign` (fallback `"codesign"` if `NotFound`) with `["--force", "--sign", "-"]`, `p`, `.stdin(Stdio::null())`, and `.env_remove("SHARDC_AUTH_TOKEN")`, failing with stderr on non-zero status.
     - `#[cfg(not(target_os = "macos"))]`: `let _ = (path, is_executable); Ok(())`.
   - Call `maybe_codesign_staged_macho` BEFORE `persist`/`rename` in ALL THREE executable write paths in `wrap.rs`:
     1. `StagedContent::Real` (`L8418–8430`): flush + `set_permissions`, convert `let tmp_path = tmp.into_temp_path();` (closes write fd before invoking `codesign`), call `maybe_codesign_staged_macho(&tmp_path, *is_executable).map_err(MaterializeError::Other)?;`, then `tmp_path.persist(&dest).map_err(|e| MaterializeError::Other(e.error.into()))?;`.
     2. `copy_staged_to_dest_atomic` (`L8240–8246`): flush + `set_permissions`, convert `let tmp_path = tmp.into_temp_path();`, call `maybe_codesign_staged_macho(&tmp_path, is_executable)?;`, then `tmp_path.persist(dest).map_err(|e| e.error)?;`.
     3. `StagedContent::StagedFile` final-use rename (`L8448–8459`): `set_permissions(path, ...)`, call `maybe_codesign_staged_macho(path, *is_executable).map_err(MaterializeError::Other)?;`, then `fs::rename(path, &dest)` (on `EXDEV`, delegate to `copy_staged_to_dest_atomic`, where idempotent `codesign --force --sign -` safely re-signs the copied temp file before `persist`).

### Tests

- **`src/client/wrap.rs`:**
  1. `is_remote_link_target_eligible_gates_darwin_debuginfo_and_proc_macro`: verifies `aarch64-apple-darwin` `bin`/`--test` with `debuginfo_enabled = false` returns `Ok(())`; `debuginfo_enabled = true` returns `Err("darwin_debuginfo_local_link")`; `is_proc_macro_crate = true` returns `Err("ineligible_remote_link_target")`; `x86_64-apple-darwin` returns `Err("ineligible_remote_link_target")`; Linux glibc behavior unchanged.
  2. `upsert_sysroot_manifest_entries_handles_linux_and_darwin_two_mount_and_reactive_upgrade`: verifies Linux emits single `"sysroot"`, Darwin base emits `"sysroot/sdk"` (TreeBundle) + `"sysroot/metadata.json"` (Regular), Darwin reactive upgrade adds `"sysroot/ext"` (TreeBundle) + updates `"sysroot/metadata.json"` while keeping `"sysroot/sdk"` intact and manifest sorted, and `SysrootManifestDigests` inequality detects `ext` addition even when `primary` (`sdk`) digest is unchanged.
  3. `codesign_macho_file_with_runner_signs_only_macho_executables_and_propagates_failure`: verifies non-executable files, `< 4`-byte executable files, and ELF executables skip the runner (`Ok(false)`), executable `MH_MAGIC_64` invokes the runner (`Ok(true)`), and a failing runner returns `Err` (preventing `persist`/`rename` from exposing an unsigned binary).
- **`src/client/hydrate.rs`:**
  4. Assert `format_hydration_reason("darwin_debuginfo_local_link")` returns the human-readable macOS debuginfo explanation.

### Done When

```bash
ssh sebastien@big-server-vm 'flock /tmp/mr-big-build.lock bash -lc "cd ~/mr-work/m13b2 && cargo test --lib client::wrap:: && cargo test --lib client::hydrate:: && cargo clippy --all-targets -- -D warnings"'
```

### Commit

`feat(client): wire Darwin debuginfo=0 remote linking, 2-mount retry, and staged codesign`

---

## Phase 13b2.5 — Real Linux-Worker `rustc --target aarch64-apple-darwin` + `rust-lld -flavor darwin` E2E Suite

**Goal:** Prove full end-to-end remote Mach-O linking on real Coordinator + real Linux worker (`run_worker_with_shutdown_with_driver_exe` with `CARGO_BIN_EXE_shardc`) + real `rustc --target aarch64-apple-darwin` + real `rust-lld -flavor darwin` (`ld64.lld`) with a synthetic `.tbd` v4 macOS SDK bundle.

**Edit:**
- `tests/m13b2_darwin_macho_linking_e2e.rs` *(new)*

### Implementation Notes

- Gate the integration test file with `#![cfg(unix)]`.
- Discover local toolchains via `shardc::worker::toolchain::discover_toolchains()` (`src/worker/toolchain.rs:374`) and select the first `DiscoveredToolchain` where `tc.info.supports_darwin_lld_linking && tc.info.target_triples.iter().any(|t| t == "aarch64-apple-darwin")`; skip gracefully only if `None` (runs in full on `big-server-vm`!). Populate `ExecuteRequest` toolchain fields (`rustc_release`, `rustc_commit_hash`, `host_triple`, `llvm_version`) directly from `tc.info`.
- **Do NOT put `--target` in `ExecuteRequest.normalized_args`:** `coordinator/validate.rs` forbids `--target` in `normalized_args` (`validate.rs:1196`), and `worker/runner.rs` (`ensure_worker_target_arg`, `L4802`) automatically injects `--target <req.target_triple>` when `worker_host_triple != req.target_triple`.
- Pass `Some(PathBuf::from(env!("CARGO_BIN_EXE_shardc")))` to `run_worker_with_shutdown_with_driver_exe` (matching `tests/m6d2_external_libs_e2e.rs:49, 361–365`) so `shardc-lld-driver` symlinks to the freshly compiled binary.
- Use a `WritableTempDir` guard (as in `tests/m13b1_sysroot_abstraction_e2e.rs:143`) so any `0o555` directories unpacked by `unpack_to_readonly_dir` clean up cleanly on drop.
- Synthetic macOS 14.5 `.tbd` v4 SDK directory (note: Mach-O `.tbd` v4 `symbols:` entries require leading `_` prefixes such as `_malloc`, `_write`, `_custom_ext_sym`, `_custom_fw_sym`, with `targets: [ arm64-macos ]` and `install-name: '/usr/lib/libSystem.B.dylib'`) must include:
  - `usr/lib/libSystem.tbd` exporting the standard C/POSIX/pthread/dyld/unwind/mach symbols referenced by `aarch64-apple-darwin` `libstd`,
  - `usr/lib/libc.tbd -> libSystem.tbd`,
  - `usr/lib/libm.tbd -> libSystem.tbd`,
  - `usr/lib/libiconv.tbd -> libSystem.tbd` (required because `rustc --target aarch64-apple-darwin` `libstd` links `-liconv`!),
  - `System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation.tbd` with `Versions/Current -> A` and `CoreFoundation.tbd -> Versions/Current/CoreFoundation.tbd`.

### Tests

1. **`darwin_remote_macho_link_real_rustc_and_rust_lld_produces_arm64_macho_exe`:**
   - Packs the synthetic macOS 14.5 SDK via `shardc::client::sysroot::darwin::build_darwin_base_sysroot_from_sdk_dir` (exercising the real client extractor!).
   - Boots a real Coordinator + real Linux worker advertising `supports_darwin_lld_linking = true` and `aarch64-apple-darwin` target.
   - Uploads `"sysroot/sdk"`, `"sysroot/metadata.json"`, and `src/main.rs` (`fn main() { println!("hello darwin"); }`) to Coordinator CAS and dispatches `ExecuteRequest` with `target_triple = "aarch64-apple-darwin"`, `link_mode = LinkMode::ClientVirtualSysroot`, `-C debuginfo=0 --crate-type bin`.
   - Asserts `exit_code == 0`, `linked_glibc == None`, zero `xcrun` warning on stderr, and the emitted binary downloaded via `cas.download_blob` passes `shardc::worker::executor::validate_macho_arm64_executable_header` (`MH_MAGIC_64` LE `[0xcf, 0xfa, 0xed, 0xfe]`, `CPU_TYPE_ARM64 = 0x0100_000c`, `MH_EXECUTE = 2`, non-zero size).
2. **`darwin_reactive_missing_lib_and_framework_retry_with_sysroot_ext`:**
   - Compiles a `main.rs` calling `extern "C" { fn custom_ext_sym(); fn custom_fw_sym(); }` with `-l customext` and `-l framework=CustomFw`.
   - **Attempt 1** (base `sysroot/sdk` only): worker fails linking and returns `shardc::proto::execute_event::Event::LinkFallback(fb)` with `fb.missing_native_libs` containing `"customext"` (and/or `"framework:CustomFw"`, verifying `"framework:for"` is never emitted — test both a missing-lib case and a missing-framework case!).
   - **Attempt 2**: calls `build_augmented_sysroot_darwin_with_stubifier` (producing `sysroot/ext` with `0/libcustomext.tbd` exporting `_custom_ext_sym` and `frameworks/0/CustomFw.framework/CustomFw.tbd` exporting `_custom_fw_sym` + updated `sysroot/metadata.json`), uploads `"sysroot/ext"` + `"sysroot/metadata.json"` (NOT re-uploading `"sysroot/sdk"`!), and retries.
   - Asserts Attempt 2 exits `0` and produces a valid ARM64 `MH_EXECUTE` Mach-O binary.
3. **`darwin_path_leak_and_debuginfo_option_b_and_tenant_cas_isolation`:**
   - **Mach-O `path_leak` check:** compiles a Darwin `bin` using `println!("{}", env!("CARGO_MANIFEST_DIR"));` with `EnvVar { key: "CARGO_MANIFEST_DIR", value: "/__shardc__/src" }` in `ExecuteRequest.normalized_env`, and verifies the linked ARM64 Mach-O executable sets `result.embeds_canonical_src_path == true`.
   - **Option B `debuginfo=2` check:** verifies `classify_rustc_args_for_host` on `["--target", "aarch64-apple-darwin", "--crate-type", "bin", "-C", "debuginfo=2", ...]` yields `debuginfo_enabled == true`, and `-C debuginfo=0` yields `debuginfo_enabled == false`.
   - **Multi-tenant CAS PoP isolation check:** with multi-tenant auth enabled on the Coordinator, Tenant A uploads its private `"sysroot/sdk"` `.tbd` bundle; Tenant B calls `find_missing_blobs` (asserting `sdk_digest` is reported missing) and `download_blob(DownloadBlobRequest { digest: sdk_digest, preferred_zstd_level: 0 })` (asserting `PERMISSION_DENIED` or `NOT_FOUND` — zero cross-tenant Apple SDK visibility).

### Done When

```bash
ssh sebastien@big-server-vm 'flock /tmp/mr-big-build.lock bash -lc "cd ~/mr-work/m13b2 && cargo test --test m13b2_darwin_macho_linking_e2e && cargo test --test m13b1_sysroot_abstraction_e2e && cargo test --test m13a_dual_host_proc_macro_e2e && cargo test --test m6d2_external_libs_e2e && cargo clippy --all-targets -- -D warnings"'
```

### Commit

`test(e2e): add M13b-2 real Linux-worker Darwin Mach-O linking E2E suite`
