# Plan: Accurate ELF `DT_VERNEED` `linked_glibc` & Cargo 1.101+ New Build-Dir Target Root

## Summary

Fixes two interacting bugs exposed by benchmarking `databend` (`rustc 1.101.0-nightly`, Cargo new build-dir layout) from a glibc 2.43 client (`ovh-us`, Ubuntu 26.04) against glibc 2.39 workers (Ubuntu 24.04):
1. **Option 1 (`DT_VERNEED` `linked_glibc`):** Workers (`LocalProcessExecutor` and KVM `guest_verify`) currently stamp `sysroot_client_glibc` (e.g. `2.43`) or `worker_glibc` blindly onto `ActionResult.linked_glibc`, and the client similarly stamps host `client_glibc` onto locally compiled `.so` artifacts. Parsing the ELF `.gnu.version_r` (`DT_VERNEED` / `DT_VERNEEDNUM`) table in `src/elf.rs` reports the actual max `GLIBC_<major>.<minor>` symbol version required by the linked ELF (e.g. `2.35` / `2.34`), failing closed to `sysroot_client_glibc` / `worker_glibc` / `client_glibc` on `GLIBC_PRIVATE`, unknown `GLIBC_ABI_*`, parse errors, or absent `GLIBC_*` entries.
2. **Option 2 (Cargo 1.101+ new build-dir layout target root):** Under Cargo 1.101+'s new build-dir layout (`<profile_root>/build/<pkg>/<hex-hash>/out`), `derived_target_root` was computed via `explicit_out_dir.parent()`, yielding `<profile_root>/build/<pkg>/<hex-hash>` instead of `<profile_root>`. As a result, in-target sibling `-L native=<profile_root>/build/<sys-pkg>/<hash>/out` directories were misclassified as external host native search dirs when `CARGO_TARGET_DIR` was unset, needlessly forcing proc-macros (`rquickjs_macro`, `include_flate_codegen`) off `WorkerNativeLibc` onto `ClientVirtualSysroot` and narrowing source-tree exclusion roots.

## Prerequisites

- Repo: `/home/sebastien/travaux/many-rusts` at `main` (`eb8ba96` or newer).
- Local build/test commands must run with `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent`.

## Read first

- [src/elf.rs](file:///home/sebastien/travaux/many-rusts/src/elf.rs) — existing `PT_DYNAMIC` / `DT_STRTAB` / `map_vaddr_to_offset` / `parse_dt_needed` and `parse_dt_needed_from_file`.
- [src/worker/executor.rs](file:///home/sebastien/travaux/many-rusts/src/worker/executor.rs#L3825-L3840), [L3967-L4016](file:///home/sebastien/travaux/many-rusts/src/worker/executor.rs#L3967-L4016), [L6685-L7112](file:///home/sebastien/travaux/many-rusts/src/worker/executor.rs#L6685-L7112), [L8686-L9130](file:///home/sebastien/travaux/many-rusts/src/worker/executor.rs#L8686-L9130) — `CollectedEmitFile`, `inspect_opened_elf`, `LocalProcessExecutor::execute`, and existing `linked_glibc` tests.
- [src/worker/guest_verify.rs](file:///home/sebastien/travaux/many-rusts/src/worker/guest_verify.rs#L878-L1205), [L1342-L1483](file:///home/sebastien/travaux/many-rusts/src/worker/guest_verify.rs#L1342-L1483) — `HostOutputBlobReceiver::finish_and_verify_rustc` and `inspect_output_binary_and_leaks`.
- [src/client/dag.rs](file:///home/sebastien/travaux/many-rusts/src/client/dag.rs#L244-L271), [L367-L435](file:///home/sebastien/travaux/many-rusts/src/client/dag.rs#L367-L435) — `ResolvedDeps::min_worker_glibc` and `ResolvedDepAccum::push`.
- [src/client/wrap.rs](file:///home/sebastien/travaux/many-rusts/src/client/wrap.rs#L5940-L6024), [L7195-L7250](file:///home/sebastien/travaux/many-rusts/src/client/wrap.rs#L7195-L7250) — `maybe_record_local_json_artifact` and staged-fallback `.so` recording.
- [src/client/classify.rs](file:///home/sebastien/travaux/many-rusts/src/client/classify.rs#L1696-L1728), [L2247-L2290](file:///home/sebastien/travaux/many-rusts/src/client/classify.rs#L2247-L2290) — `derived_target_root` and `is_in_allowed_target_roots`.
- [src/client/rustdoc_wrap.rs](file:///home/sebastien/travaux/many-rusts/src/client/rustdoc_wrap.rs#L303-L329) — rustdoc `derived_target_root`.

## What it is, and what it is not

- **In scope:**
  - Pure-Rust, zero-new-dependency ELF32/ELF64 (LE/BE) `.gnu.version_r` (`DT_VERNEED` + `DT_VERNEEDNUM`) parser in `src/elf.rs` (both `&[u8]` and positional `&std::fs::File`).
  - Tightening `ActionResult.linked_glibc` on both `LocalProcessExecutor` (LinuxNs / None) and KVM microVM (`guest_verify.rs`) workers for `LinkMode::ClientVirtualSysroot` and `LinkMode::WorkerNativeLibc` Linux ELF outputs, failing closed on any unsupported/malformed version entry or absent `GLIBC_*` version.
  - Tightening local `.so` `linked_glibc` recording in `src/client/wrap.rs` and unrecorded local `.so` resolution in `src/client/dag.rs`, failing closed to host `client_glibc`.
  - Recognizing Cargo 1.101+ new build-dir layout `<profile_root>/build/<pkg>/<hex-hash>/out` in `derive_target_root_from_out_dir`, wired into both `src/client/classify.rs` and `src/client/rustdoc_wrap.rs`.
- **Out of scope:**
  - No proto changes (`ActionResult.linked_glibc` already uses `GlibcVersion { major, minor }` and `linked_glibc_compatible_for_request` already checks `built <= client_glibc`).
  - No coordinator changes (`worker_matches_spec` and `action_cache.rs` already compare `GlibcVersion` and prefer lower `linked_glibc`).
  - No relaxing of transitive `.so` `min_worker_glibc` checks (proc-macro re-exports require checking the transitive `.so` closure).
  - No parsing of non-`GLIBC_*` version namespaces (`GCC_*`, `CXXABI_*`, etc. — standard `libgcc_s.so.1` tags are ignored, and `is_allowed_native_dt_needed` already restricts proc-macro `DT_NEEDED` to standard OS runtime libs).

## Decisions this plan relies on

| ID | Summary |
|---|---|
| D1 | User approved **Option 1 + Option 2** together (accurate ELF `DT_VERNEED` `linked_glibc` on worker + client, plus Cargo 1.101+ new build-dir target-root fix so in-target `*-sys` `-L native=` dirs stay on `WorkerNativeLibc`). |
| D2 | **Fail-closed `GLIBC_*` policy:** Standard numeric tags `GLIBC_<u32>.<u32>` and `GLIBC_<u32>.<u32>.<u32>` map to `(major, minor)`. The upstream stable GNU ABI tag `GLIBC_ABI_DT_RELR` (introduced in glibc 2.36 for `-z pack-relative-relocs`, enabled by default on Ubuntu 24.10–26.04 / Fedora 40+) maps to `(2, 36)`. Every other `GLIBC_*` tag (including `GLIBC_PRIVATE`, `GLIBC_ABI_GNU2_TLS`, and any unknown `GLIBC_ABI_*` or non-numeric tag) returns `Err(ElfError::UnsupportedGlibcVersion(_))`, causing `ElfGlibcTracker` / client helpers to fail closed to `sysroot_client_glibc` / `worker_glibc` / `client_glibc` **without** failing the link (`LinkFallback`). |
| D3 | **Empty / relocatable ELF handling:** ELFs with `e_phnum == 0` (`.o`/`.dwo`), no `PT_DYNAMIC`, no `DT_VERNEED`, `DT_VERNEEDNUM == 0`, or zero `GLIBC_*` aux entries return `Ok(None)`. In `ElfGlibcTracker`, `Ok(None)` does not taint `failed_closed`; if no ELF output yields `Some(v)`, `resolve(fallback)` returns `Some(fallback)`. |
| D4 | **Never under-report:** `ElfGlibcTracker::resolve(Some(fallback))` never under-reports an observed `max_ver`. When `!failed_closed`, it returns `Some(max_ver.unwrap_or(fallback))`. When `failed_closed`, it returns `Some(max(fallback, max_ver))` so a multi-ELF job with both `GLIBC_2.40` and `GLIBC_PRIVATE` under `fallback = 2.39` still reports `2.40`. |
| D5 | **Cargo 1.101+ layout detection:** `derive_target_root_from_out_dir(out_dir)` matches `<profile_root>/build/<pkg>/<hash>/out` iff `out_dir.file_name() == Some("out")`, `<hash>` is 8..=64 lowercase ASCII hex digits (`0-9a-f`), `<pkg>` is a normal non-empty component, parent of `<pkg>` is `"build"`, and `<profile_root>` has a parent (is not a filesystem root like `/` or `C:\`). Otherwise it falls back to `out_dir.parent()` (also filtered to non-root). |

## Versions

No new dependencies.

## Phase dependency graph

```text
Phase 1 (src/elf.rs) ─────────────────────────► Phase 2 (executor.rs, guest_verify.rs, dag.rs, wrap.rs)
Phase 3 (classify.rs, rustdoc_wrap.rs)          [independent — runs in parallel with Phase 1]
```

- **Parallelizable:** Phase 1 and Phase 3 have completely disjoint **Edit** lists and zero dependency on each other.
- **Sequential:** Phase 2 depends on Phase 1's `src/elf.rs` public functions.

---

## Phase 1: ELF `DT_VERNEED` max `GLIBC_X.Y` parser

**Goal:** Add bounded, fail-closed ELF32/ELF64 (LE/BE) `DT_VERNEED` parsing to `src/elf.rs` for both byte slices and positional `&File` reads.

**Edit:**
- `src/elf.rs`

**Contracts:**

```rust
// Add to ElfError in src/elf.rs:
#[error("malformed ELF DT_VERNEED table")]
MalformedVerneed,
#[error("unsupported GLIBC symbol version tag: {0}")]
UnsupportedGlibcVersion(String),

// New constants in src/elf.rs:
const DT_VERNEED: i64 = 0x6ffffffe;
const DT_VERNEEDNUM: i64 = 0x6fffffff;
const VER_NEED_CURRENT: u16 = 1;
const VERNEED_ENTRY_SIZE: u64 = 16;
const MAX_VERNEED_ENTRIES: usize = 4_096;
const MAX_VERNAUX_TOTAL: usize = 65_536;
const VERNEED_INITIAL_WINDOW_BYTES: usize = 64 * 1024;

/// Parses the maximum required `(major, minor)` `GLIBC_*` symbol version from
/// `.gnu.version_r` (`DT_VERNEED` + `DT_VERNEEDNUM`) in an ELF32 or ELF64 binary
/// or shared object.
/// - Returns `Ok(None)` for relocatable objects (`e_phnum == 0`), static/dynamic ELFs
///   without `DT_VERNEED` or with `DT_VERNEEDNUM == 0`, or when no `GLIBC_*` version
///   tags are present.
/// - Maps `GLIBC_ABI_DT_RELR` to `(2, 36)` (upstream glibc 2.36+ DT_RELR ABI tag).
/// - Returns `Err(ElfError::UnsupportedGlibcVersion(_))` on any other non-numeric
///   `GLIBC_*` tag (e.g. `GLIBC_PRIVATE`, `GLIBC_ABI_GNU2_TLS`).
/// - Returns `Err(ElfError::MalformedVerneed | ElfError::OutOfBounds(_) | ElfError::MalformedStrtab)`
///   on truncated, inconsistent, overlapping, or cyclic `DT_VERNEED` metadata.
pub fn parse_max_glibc_version(data: &[u8]) -> Result<Option<(u32, u32)>, ElfError>;

/// Same as `parse_max_glibc_version`, reading directly from an opened `File` using
/// bounded positional reads (`file_read_exact_at`) without mutating the fd offset on Unix.
pub fn parse_max_glibc_version_from_file(file: &std::fs::File) -> Result<Option<(u32, u32)>, ElfError>;

/// Opens `path` and delegates to `parse_max_glibc_version_from_file`.
pub fn parse_max_glibc_version_file(path: &Path) -> Result<Option<(u32, u32)>, ElfError>;
```

**Short / delicate bodies in full:**

```rust
fn parse_glibc_verneed_tag(name: &str) -> Result<Option<(u32, u32)>, ElfError> {
    if name == "GLIBC_ABI_DT_RELR" {
        return Ok(Some((2, 36)));
    }
    let Some(rest) = name.strip_prefix("GLIBC_") else {
        return Ok(None);
    };
    let mut parts = rest.split('.');
    let parse_u32 = |s: &str| -> Option<u32> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse::<u32>().ok()
    };
    let Some(major) = parts.next().and_then(parse_u32) else {
        return Err(ElfError::UnsupportedGlibcVersion(name.to_string()));
    };
    let Some(minor) = parts.next().and_then(parse_u32) else {
        return Err(ElfError::UnsupportedGlibcVersion(name.to_string()));
    };
    if let Some(patch) = parts.next() {
        if parse_u32(patch).is_none() || parts.next().is_some() {
            return Err(ElfError::UnsupportedGlibcVersion(name.to_string()));
        }
    }
    Ok(Some((major, minor)))
}
```

**Steps:**

1. Extend `ElfError` with `MalformedVerneed` and `UnsupportedGlibcVersion(String)`.
2. Extend `DynamicSegmentInfo` and `parse_dynamic_segment` to capture `dt_verneed: Option<u64>` (`DT_VERNEED`) and `dt_verneednum: Option<u64>` (`DT_VERNEEDNUM`). Existing `parse_dt_needed` / `parse_dt_needed_from_file` behavior stays unchanged.
3. Add a small internal helper `read_cstr_from_strtab(strtab: &[u8], off: u64) -> Result<&str, ElfError>` (reusing the exact NUL-terminated UTF-8 bounds check from `extract_dt_needed_names`, and have `extract_dt_needed_names` delegate to it).
4. Add `map_vaddr_to_offset_labeled(loads: &[PtLoad], vaddr: u64, file_len: u64, overflow_label: &'static str, past_eof_label: &'static str, unmapped_err: ElfError) -> Result<u64, ElfError>` (and have existing `map_vaddr_to_offset` delegate to it with the existing `DT_STRTAB` labels / `ElfError::MalformedStrtab`) so `DT_VERNEED` errors report accurate `"DT_VERNEED ..."` / `ElfError::MalformedVerneed` diagnostics.
5. Add `parse_glibc_verneed_tag(name: &str) -> Result<Option<(u32, u32)>, ElfError>` exactly as specified above.
6. Add `walk_verneed_max_glibc(verneed_off: u64, verneednum: usize, endian: Endian, strtab: &[u8], read_16: &mut impl FnMut(u64) -> Result<[u8; 16], ElfError>) -> Result<Option<(u32, u32)>, ElfError>`:
   - `Elf32_Verneed` and `Elf64_Verneed` have identical 16-byte layout:
     - `+0..+2`: `vn_version: u16` (must equal `VER_NEED_CURRENT == 1`, else `Err(ElfError::MalformedVerneed)`)
     - `+2..+4`: `vn_cnt: u16`
     - `+4..+8`: `vn_file: u32` (validate readable in `strtab` via `read_cstr_from_strtab`)
     - `+8..+12`: `vn_aux: u32`
     - `+12..+16`: `vn_next: u32`
   - `Elf32_Vernaux` and `Elf64_Vernaux` have identical 16-byte layout:
     - `+0..+4`: `vna_hash: u32`
     - `+4..+6`: `vna_flags: u16`
     - `+6..+8`: `vna_other: u16`
     - `+8..+12`: `vna_name: u32`
     - `+12..+16`: `vna_next: u32`
   - Enforce `verneednum <= MAX_VERNEED_ENTRIES` (else `Err(ElfError::MalformedVerneed)`).
   - Maintain `cur_vn_off = verneed_off`, `total_aux: usize = 0`, and `max_ver: Option<(u32, u32)> = None`.
   - For `idx in 0..verneednum`:
     - Read 16 bytes at `cur_vn_off`. Validate `vn_version == VER_NEED_CURRENT` and `read_cstr_from_strtab(strtab, u64::from(vn_file))?`.
     - If `vn_cnt > 0`:
       - Require `u64::from(vn_aux) >= VERNEED_ENTRY_SIZE` (16 bytes; rejects zero and overlapping offsets with `Err(ElfError::MalformedVerneed)`).
       - `let mut cur_aux_off = cur_vn_off.checked_add(u64::from(vn_aux)).ok_or(ElfError::OutOfBounds("DT_VERNEED vn_aux"))?;`
       - For `aux_idx in 0..usize::from(vn_cnt)`:
         - `total_aux += 1;` if `total_aux > MAX_VERNAUX_TOTAL`, return `Err(ElfError::MalformedVerneed)`.
         - Read 16 bytes at `cur_aux_off`.
         - Read `vna_name` from `strtab` via `read_cstr_from_strtab(strtab, u64::from(vna_name))?`.
         - Call `parse_glibc_verneed_tag(name)?`; if `Some(ver)`, update `max_ver = Some(max_ver.map_or(ver, |cur| cur.max(ver)))`.
         - If `aux_idx + 1 < usize::from(vn_cnt)`: require `u64::from(vna_next) >= VERNEED_ENTRY_SIZE` (else `Err(ElfError::MalformedVerneed)`), and advance `cur_aux_off = cur_aux_off.checked_add(u64::from(vna_next)).ok_or(ElfError::OutOfBounds("DT_VERNEED vna_next"))?;`.
         - Else (`aux_idx + 1 == usize::from(vn_cnt)`): require `vna_next == 0` (else `Err(ElfError::MalformedVerneed)`).
     - If `idx + 1 < verneednum`: require `u64::from(vn_next) >= VERNEED_ENTRY_SIZE` (else `Err(ElfError::MalformedVerneed)`), and advance `cur_vn_off = cur_vn_off.checked_add(u64::from(vn_next)).ok_or(ElfError::OutOfBounds("DT_VERNEED vn_next"))?;`.
     - Else (`idx + 1 == verneednum`): require `vn_next == 0` (else `Err(ElfError::MalformedVerneed)`).
   - Return `Ok(max_ver)`.
7. Implement `validate_verneed_tags(dyn_info: &DynamicSegmentInfo) -> Result<Option<(u64, usize)>, ElfError>`:
   - `(None, None) | (Some(_), Some(0)) | (None, Some(0))` => `Ok(None)`
   - `(Some(vaddr), Some(num))` (where `num > 0`) => convert `num` to `usize`, require `<= MAX_VERNEED_ENTRIES` (else `Err(ElfError::MalformedVerneed)`), return `Ok(Some((vaddr, num)))`
   - `(Some(_), None) | (None, Some(_))` => `Err(ElfError::MalformedVerneed)`.
8. Implement `parse_max_glibc_version(data: &[u8])`:
   - Reuse `parse_elf_header`, `parse_program_headers`, `parse_dynamic_segment` (same structure as `parse_dt_needed`).
   - Return `Ok(None)` when `info.e_phnum == 0` or `ph.dynamic_seg.is_none()` or `validate_verneed_tags(&dyn_info)?` is `None`.
   - Resolve `strtab` slice (exact same logic as `parse_dt_needed`) and `verneed_off = map_vaddr_to_offset_labeled(&ph.loads, verneed_vaddr, data.len() as u64, "DT_VERNEED file offset overflow", "DT_VERNEED past end of file", ElfError::MalformedVerneed)?`.
   - Pass slice reader closure computing `let end = off.checked_add(VERNEED_ENTRY_SIZE).ok_or(ElfError::OutOfBounds("DT_VERNEED entry"))?;` and slicing `data` into `walk_verneed_max_glibc`.
9. Implement `parse_max_glibc_version_from_file(file: &std::fs::File)`:
   - Reuse bounded positional header / program-header / `PT_DYNAMIC` / `DT_STRTAB` reading (same structure and `MAX_ELF_TABLE_READ_BYTES` cap as `parse_dt_needed_from_file`).
   - Return `Ok(None)` when `info.e_phnum == 0` or `ph.dynamic_seg.is_none()` or `validate_verneed_tags(&dyn_info)?` is `None`.
   - Map `verneed_off = map_vaddr_to_offset_labeled(&ph.loads, verneed_vaddr, file_len, "DT_VERNEED file offset overflow", "DT_VERNEED past end of file", ElfError::MalformedVerneed)?`.
   - Read a single initial window of `min(file_len - verneed_off, VERNEED_INITIAL_WINDOW_BYTES as u64)` bytes via `file_read_exact_at` starting at `verneed_off`, and record `window_end = verneed_off + window.len() as u64`.
   - In the `read_16(abs_off)` closure:
     1. First compute `let end = abs_off.checked_add(VERNEED_ENTRY_SIZE).ok_or(ElfError::OutOfBounds("DT_VERNEED entry"))?;`
     2. If `end > file_len`, return `Err(ElfError::OutOfBounds("DT_VERNEED entry"))`.
     3. If `abs_off >= verneed_off && end <= window_end`, copy the 16 bytes directly from `&window[(abs_off - verneed_off) as usize..(end - verneed_off) as usize]`.
     4. Otherwise read 16 bytes via `crate::platform::file_read_exact_at(file, &mut buf, abs_off)?`.
10. Implement `parse_max_glibc_version_file(path: &Path)` opening the file and delegating to `parse_max_glibc_version_from_file`.
11. Expose a `#[cfg(test)] pub(crate) fn build_test_elf64_with_verneed(needed: &[&str], verneeds: &[(&str, &[&str])]) -> Vec<u8>` helper in `src/elf.rs` (constructing a valid ELF64 LE shared object with `PT_LOAD`, `PT_DYNAMIC`, `DT_NEEDED`, `DT_STRTAB`, `DT_STRSZ`, `DT_VERNEED`, and `DT_VERNEEDNUM`) so Phase 1 and Phase 2 unit tests share one canonical builder.

**Tests:**
Add unit tests in `src/elf.rs` (`mod tests`):
- `parse_max_glibc_version_elf64_le_extracts_max_and_ignores_gcc_tags`: multi-entry `Verneed` (`libgcc_s.so.1` with `GCC_3.0`/`GCC_4.2.0`, `libm.so.6` with `GLIBC_2.2.5`/`GLIBC_2.35`, `libc.so.6` with `GLIBC_2.3.4`/`GLIBC_2.34`) -> returns `Ok(Some((2, 35)))`; verify both `parse_max_glibc_version` and `parse_max_glibc_version_from_file` (and assert fd offset unchanged after `_from_file` under `#[cfg(unix)]`).
- `parse_max_glibc_version_elf32_be_and_elf64_be`: verifies ELF32 big-endian and ELF64 big-endian decoding (`GLIBC_2.17`, `GLIBC_2.38` -> `Ok(Some((2, 38)))`).
- `parse_max_glibc_version_dt_relr_and_fail_closed_tags`:
  - `GLIBC_ABI_DT_RELR` alongside `GLIBC_2.34` -> returns `Ok(Some((2, 36)))`; alongside `GLIBC_2.38` -> returns `Ok(Some((2, 38)))`.
  - `GLIBC_PRIVATE`, `GLIBC_ABI_GNU2_TLS`, `GLIBC_ABI_UNKNOWN`, `GLIBC_2`, `GLIBC_2.35.1.0`, `GLIBC_2.x` -> all return `Err(ElfError::UnsupportedGlibcVersion(_))` even when valid `GLIBC_2.34` entries also exist.
- `parse_max_glibc_version_none_for_relocatable_no_verneed_or_only_non_glibc`: `e_phnum == 0`, no `PT_DYNAMIC`, no `DT_VERNEED`, `DT_VERNEEDNUM == 0`, and `Verneed` containing only `GCC_3.0` -> all return `Ok(None)`.
- `parse_max_glibc_version_rejects_malformed_overlapping_and_cyclic_tables`: mismatched `DT_VERNEED` without `DT_VERNEEDNUM`, `DT_VERNEEDNUM > 0` without `DT_VERNEED`, `vn_version != 1`, `vn_next == 0` or `vn_next == 8` (overlapping) before last entry, `vn_next != 0` on last entry, `vn_aux == 0` or `vn_aux == 8` with `vn_cnt > 0`, `vna_next == 0` or `vna_next == 8` before last aux, `vna_next != 0` on last aux, truncated entry OOB -> all return `Err(ElfError::MalformedVerneed | ElfError::OutOfBounds(_))`.
- `parse_max_glibc_version_file_reads_past_initial_window`: crafts a file where `vn_next` jumps past `VERNEED_INITIAL_WINDOW_BYTES` (64 KiB) to verify the positional fallback read matches `parse_max_glibc_version`.
- `parse_max_glibc_version_current_test_exe_smoke` (`#[cfg(all(target_os = "linux", target_env = "gnu"))]`): reads `std::env::current_exe()` via both `parse_max_glibc_version_file` and `parse_max_glibc_version(&fs::read(...))`; because `ElfError` does not implement `PartialEq`, checks parity via `match (res_file, res_bytes)` — accepting `(Ok(Some((2, a))), Ok(Some((2, b))))` with `a == b && a >= 2`, or `(Err(ElfError::UnsupportedGlibcVersion(a)), Err(ElfError::UnsupportedGlibcVersion(b)))` with `a == b && a.starts_with("GLIBC_ABI_")`, and panicking on any other pair.

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib elf::tests` passes.
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --all-targets` passes.

**Commit:** `elf: parse DT_VERNEED max GLIBC version with fail-closed semantics`

---

## Phase 2: Worker, KVM verifier, and client `DT_VERNEED` `linked_glibc`

**Goal:** Wire `parse_max_glibc_version*` into `LocalProcessExecutor`, KVM `guest_verify`, and client local `.so` recording/resolution so `linked_glibc` reflects the actual ELF symbol requirement while failing closed on any error, unsupported `GLIBC_*` tag, or absent `GLIBC_*` entries.

**Edit:**
- `src/worker/executor.rs`
- `src/worker/guest_verify.rs`
- `src/client/dag.rs`
- `src/client/wrap.rs`
- `tests/m6c_remote_linking_e2e.rs`
- `tests/m6d1_sysroot_lld_e2e.rs`
- `tests/m6d2_external_libs_e2e.rs`
- `tests/phase_b3a_guest_agent_e2e.rs`
- `tests/phase_b4a_vmm_launcher_and_driver_e2e.rs`
- `tests/m13a_dual_host_proc_macro_e2e.rs`

**Contracts:**

In `src/worker/executor.rs`:
```rust
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ElfGlibcTracker {
    saw_elf: bool,
    failed_closed: bool,
    max_ver: Option<(u32, u32)>,
}

impl ElfGlibcTracker {
    pub(crate) fn record_result(
        &mut self,
        res: &Result<Option<(u32, u32)>, crate::elf::ElfError>,
    ) {
        self.saw_elf = true;
        match res {
            Ok(Some(ver)) => {
                self.max_ver = Some(self.max_ver.map_or(*ver, |cur| cur.max(*ver)));
            }
            Ok(None) => {}
            Err(_) => {
                self.failed_closed = true;
            }
        }
    }

    pub(crate) fn merge(&mut self, other: Self) {
        if !other.saw_elf {
            return;
        }
        self.saw_elf = true;
        self.failed_closed |= other.failed_closed;
        if let Some(ver) = other.max_ver {
            self.max_ver = Some(self.max_ver.map_or(ver, |cur| cur.max(ver)));
        }
    }

    pub(crate) fn resolve(self, fallback: Option<GlibcVersion>) -> Option<GlibcVersion> {
        let fallback = fallback?;
        if !self.saw_elf {
            return Some(fallback);
        }
        if self.failed_closed {
            let fb = (fallback.major, fallback.minor);
            let (major, minor) = self.max_ver.map_or(fb, |v| fb.max(v));
            return Some(GlibcVersion { major, minor });
        }
        match self.max_ver {
            Some((major, minor)) => Some(GlibcVersion { major, minor }),
            None => Some(fallback),
        }
    }
}
```

Update `inspect_opened_elf` in `src/worker/executor.rs`:
```rust
#[allow(clippy::result_large_err)]
pub(crate) fn inspect_opened_elf(
    file: &std::fs::File,
    rel_path: &str,
    full_path: &Path,
    enforce_os_dt_needed: bool,
) -> Result<ElfGlibcTracker, ExecutionOutcome>
```
- When `is_elf_from_file(file)` is `Ok(false)` -> returns `Ok(ElfGlibcTracker::default())`.
- When `is_elf_from_file(file)` is `Ok(true)`:
  - Performs the existing `check_native_elf_dt_needed_from_file` / `parse_dt_needed_from_file` check unchanged.
  - Then calls `crate::elf::parse_max_glibc_version_from_file(file)`:
    - `Err(crate::elf::ElfError::Io(e))` -> returns `Err(ExecutionOutcome::ExecutionError(format!("failed reading output {}: {e}", full_path.display())))`.
    - Any other `Ok(opt_ver)` or non-`Io` `Err(_)` -> pass `&ver_res` to `tracker.record_result(&ver_res)` (fail closed to `fallback`, **never** returns `LinkFallback`!).
  - Returns `Ok(tracker)`.

In `src/client/wrap.rs`:
```rust
fn resolve_local_so_linked_glibc(
    so_path: &Path,
    fallback_glibc: Option<(u32, u32)>,
) -> Option<(u32, u32)> {
    match crate::elf::parse_max_glibc_version_file(so_path) {
        Ok(Some(ver)) => Some(ver),
        Ok(None) | Err(_) => fallback_glibc,
    }
}
```

**Steps:**

1. **`src/worker/executor.rs`:**
   - Define `pub(crate) struct ElfGlibcTracker` with `record_result`, `merge`, `resolve`.
   - Update `inspect_opened_elf` signature and body as specified above.
   - Add `elf_glibc: ElfGlibcTracker` field to `CollectedEmitFile::Large`.
   - In `LocalProcessExecutor::execute`:
     - Initialize `let mut elf_glibc_tracker = ElfGlibcTracker::default();`.
     - In the `spawn_blocking` `Large` branch (lines 6781–6860): declare `let mut elf_glibc = ElfGlibcTracker::default();` before `if is_macho_exe_candidate`, populate `elf_glibc = inspect_opened_elf(&file, &rel_c, &full_c, enforce_os_dt_needed)?;` inside the `else` Linux ELF branch (line 6833), and store `elf_glibc` in `CollectedEmitFile::Large { ..., elf_glibc }`.
     - In the `CollectedEmitFile::Small` match arm (lines 6927–6965), right after the `DT_NEEDED` check passes on `crate::elf::is_elf_bytes(&data)`: call `elf_glibc_tracker.record_result(&crate::elf::parse_max_glibc_version(&data));`.
     - In the `CollectedEmitFile::Large` match arm (line 6993): bind `elf_glibc` and call `elf_glibc_tracker.merge(elf_glibc);`.
     - At `ActionResult { ..., linked_glibc: ... }` (line 7094):
       ```rust
       linked_glibc: match ctx.link_mode {
           LinkMode::WorkerNativeLibc => elf_glibc_tracker.resolve(ctx.worker_glibc),
           LinkMode::ClientVirtualSysroot => elf_glibc_tracker.resolve(sysroot_client_glibc),
           LinkMode::None | LinkMode::SelfContained => None,
       },
       ```
2. **`src/worker/guest_verify.rs`:**
   - Import `ElfGlibcTracker` from `crate::worker::executor`.
   - Initialize `let mut elf_glibc_tracker = ElfGlibcTracker::default();` in `HostOutputBlobReceiver::finish_and_verify_rustc` (before the `for output in &done.outputs` loop around line 1030).
   - Add `elf_glibc_tracker: &mut ElfGlibcTracker` parameter to `inspect_output_binary_and_leaks` (and pass `&mut elf_glibc_tracker` from its single caller at line 1076):
     - In `ReceivedBlobPayload::Bytes(data)` after the `DT_NEEDED` check passes on `check_elf && is_elf_bytes(data)`: call `elf_glibc_tracker.record_result(&crate::elf::parse_max_glibc_version(data));`.
     - In `ReceivedBlobPayload::File { path, size_bytes }` on `check_elf`: match `inspect_opened_elf(&file, rel_path, path, spec.enforce_os_dt_needed)`:
       - `Ok(tracker)` => `elf_glibc_tracker.merge(tracker);`
       - `Err(outcome)` => `return Ok(Some(outcome));`
   - At line 1176:
     ```rust
     let linked_glibc = match spec.link_mode {
         LinkMode::WorkerNativeLibc => elf_glibc_tracker.resolve(spec.guest_glibc),
         LinkMode::ClientVirtualSysroot => elf_glibc_tracker.resolve(spec.client_sysroot_glibc),
         LinkMode::None | LinkMode::SelfContained => None,
     };
     ```
3. **`src/client/wrap.rs`:**
   - Add `resolve_local_so_linked_glibc(so_path: &Path, fallback_glibc: Option<(u32, u32)>) -> Option<(u32, u32)>`.
   - In `maybe_record_local_json_artifact` (lines 6009–6021):
     - Compute `let fallback_glibc = local_glibc.or_else(|| detect_glibc_version().map(|g| (g.major, g.minor)));`
     - Compute `let glibc = resolve_local_so_linked_glibc(&artifact_path, fallback_glibc);`
   - In staged fallback (lines 7222–7232, after `fs::rename(entry.path(), &dest)?`):
     - Compute `if kind == ArtifactKind::So && let Some((maj, min)) = resolve_local_so_linked_glibc(&dest, host_glibc)`.
4. **`src/client/dag.rs`:**
   - In `ResolvedDepAccum::push` (lines 407–412):
     ```rust
     let linked_glibc = if is_so {
         info.linked_glibc
             .or_else(|| dag_store.load_linked_glibc(&info.digest).ok().flatten())
             .or_else(|| {
                 if info.is_stub {
                     None
                 } else {
                     crate::elf::parse_max_glibc_version_file(&local_path)
                         .ok()
                         .flatten()
                 }
             })
     } else {
         info.linked_glibc
     };
     ```
     (If the file is a stub, missing, non-ELF, has `GLIBC_PRIVATE`/unknown `GLIBC_ABI_*`, or has no `GLIBC_*` entries, `linked_glibc` stays `None` and `min_worker_glibc` falls back to `fallback_client_glibc` as before.)
5. **Update existing real-link tests in `src/worker/executor.rs`:**
   - In `executor_worker_native_libc_verifies_dt_needed_and_records_linked_glibc` (lines 8703, 8724–8787):
     - Update the inline comment at line 8703 to reflect `DT_VERNEED`-tightened `linked_glibc` (with fallback to `worker_glibc`).
     - Pass `real_uploader.clone()` into `.execute(...)` at line 8767 and bind `(res, inline_outputs)` at line 8771.
     - Find the executable `demo_bin` output in `res.outputs` and extract its `bin_bytes` from `inline_outputs` (via `decode_inline_blob`) or `real_uploader` batches (same helper pattern as `execute_client_virtual_sysroot_links_runnable_bin_and_records_client_glibc:9106-9126`).
     - Compute `let expected_linked_glibc = crate::elf::parse_max_glibc_version(&bin_bytes).ok().flatten().map(|(major, minor)| GlibcVersion { major, minor }).unwrap_or(worker_glibc);` and assert `assert_eq!(res.linked_glibc, Some(expected_linked_glibc));`.
   - In `execute_client_virtual_sysroot_links_runnable_bin_and_records_client_glibc` (lines 9105–9128):
     - Move the `res.linked_glibc` assertion to **after** `bin_bytes` is extracted (after line 9125, before `bin_bytes` is written to disk, borrowing `&bin_bytes`).
     - Compute `let expected_linked_glibc = crate::elf::parse_max_glibc_version(&bin_bytes).ok().flatten().map(|(major, minor)| GlibcVersion { major, minor }).unwrap_or(expected_client_glibc);`, assert `assert_eq!(res.linked_glibc, Some(expected_linked_glibc));`, and assert `(expected_linked_glibc.major, expected_linked_glibc.minor) <= (expected_client_glibc.major, expected_client_glibc.minor)`.
6. **Update existing E2E tests that asserted raw `host_glibc` / `expected_glibc` on real compiled Linux binaries/proc-macros:**
   - `tests/m6c_remote_linking_e2e.rs`:
     - Lines `1258–1266` (`e2e_m6c_remote_proc_macro_global_thin_target_non_thin_target_and_abi_safe_cache`): assert `let Some((maj, min)) = meta.linked_glibc else { panic!(...) };`, assert `maj == host_glibc.major && min <= host_glibc.minor`, and save `expected_macro_glibc = GlibcVersion { major: maj, minor: min }` (asserting all `macro_sos` stubs agree).
     - Line `1299`: assert `assert_eq!(lib_user_req.min_worker_glibc, Some(expected_macro_glibc));`.
     - Lines `1356–1360`: `bytes` is already read at line `1349`; compute `let expected_so_glibc = shardc::elf::parse_max_glibc_version(&bytes).ok().flatten().unwrap_or((host_glibc.major, host_glibc.minor));`, assert `env2_dag.load_linked_glibc(&digest).unwrap() == Some(expected_so_glibc)`, and assert `expected_so_glibc == (expected_macro_glibc.major, expected_macro_glibc.minor)`.
   - `tests/m6d1_sysroot_lld_e2e.rs`:
     - Helper `find_test_binaries` (lines `1044–1068`): if `profile_dir.join(crate_name)` exists, skip candidates in `deps/` that match it by `(dev, ino)` or BLAKE3 content hash (Cargo 1.101 keeps `deps/<bin>-<hash>` alongside `<profile>/<bin>`).
     - Lines `1329–1333` (`e2e_m6d1_newer_glibc_worker_links_runnable_bin_test_and_proc_macro_via_virtual_sysroot`): assert `meta.linked_glibc` is `Some((maj, min))` with `maj == host_glibc.major && min <= host_glibc.minor && (maj, min) != (2, 99)`.
     - Lines `1542–1546` (`e2e_m6d1_virtual_sysroot_proc_macro_action_cache_sharing_and_linked_glibc`): capture `let expected_macro_glibc = macro_completion.linked_glibc.expect("linked_glibc");`, assert `expected_macro_glibc.major == host_glibc.major && expected_macro_glibc.minor <= host_glibc.minor && expected_macro_glibc != GlibcVersion { major: 2, minor: 99 }`.
     - Lines `1608–1612`: assert `meta.linked_glibc == Some((expected_macro_glibc.major, expected_macro_glibc.minor))`.
   - `tests/m6d2_external_libs_e2e.rs`:
     - Lines `1760–1764` (`e2e_m6d2_external_static_archive_bin_and_proc_macro_within_cap`): capture `let expected_macro_glibc = macro_completion.linked_glibc.expect("linked_glibc");`, assert `expected_macro_glibc.major == host_glibc.major && expected_macro_glibc.minor <= host_glibc.minor && expected_macro_glibc != GlibcVersion { major: 2, minor: 99 }`.
     - Lines `1779–1783`: assert `meta.linked_glibc == Some((expected_macro_glibc.major, expected_macro_glibc.minor))`.
   - `tests/phase_b3a_guest_agent_e2e.rs`:
     - Move lines `1059–1063` into the block after `bytes` is fetched at line `1082`: compute `let expected_verneed = shardc::elf::parse_max_glibc_version(bytes).ok().flatten().map(|(major, minor)| GlibcVersion { major, minor }).unwrap_or(expected_glibc);`, assert `bin_result.linked_glibc == Some(expected_verneed)` and `(expected_verneed.major, expected_verneed.minor) <= (expected_glibc.major, expected_glibc.minor)`.
   - `tests/phase_b4a_vmm_launcher_and_driver_e2e.rs`:
     - Move line `1036` right after `exe_bytes` is extracted at line `1045`: compute `let expected_verneed = shardc::elf::parse_max_glibc_version(&exe_bytes).ok().flatten().map(|(major, minor)| GlibcVersion { major, minor }).unwrap_or(expected_glibc);`, assert `result.linked_glibc == Some(expected_verneed)` and `(expected_verneed.major, expected_verneed.minor) <= (expected_glibc.major, expected_glibc.minor)`.
   - `tests/m13a_dual_host_proc_macro_e2e.rs` (`m13a_e2e_shadow_proc_macro_and_nested_proc_macro_offload_and_eviction_recovery`):
     - Right after line `974`, resolve `let outer_blob_path_initial = coord.state.cas.blob_path(&CasBlobKey::new(&outer_so.digest, false)).unwrap();` and compute `let expected_outer_glibc = shardc::elf::parse_max_glibc_version_file(&outer_blob_path_initial).ok().flatten().unwrap_or((host_info.glibc.major, host_info.glibc.minor));` (asserting `expected_outer_glibc.0 == host_info.glibc.major && expected_outer_glibc.1 <= host_info.glibc.minor`).
     - Update lines `975`, `1005–1008`, `1009–1012`, and `1032–1035` to assert equality against `expected_outer_glibc` (and `GlibcVersion { major: expected_outer_glibc.0, minor: expected_outer_glibc.1 }` at line `1011`).

**Tests:**
- `src/worker/executor.rs`:
  - `elf_glibc_tracker_tightens_merges_and_fails_closed`: verifies tightening (`(2, 43)` fallback -> `(2, 35)`), multi-ELF merge (`(2, 34)` + `(2, 35)` + relocatable `Ok(None)` -> `(2, 35)`), fail-closed on `Err(UnsupportedGlibcVersion)` -> `(2, 43)`, multi-ELF never-under-report (`(2, 40)` + `Err(UnsupportedGlibcVersion)` with fallback `(2, 39)` -> `(2, 40)`), fail-closed when only `Ok(None)` -> `(2, 43)`, and `None` fallback -> `None`.
  - Updated `executor_worker_native_libc_verifies_dt_needed_and_records_linked_glibc` and `execute_client_virtual_sysroot_links_runnable_bin_and_records_client_glibc`.
- `src/worker/guest_verify.rs`:
  - `guest_verify_client_virtual_sysroot_tightens_linked_glibc_from_verneed_and_fails_closed`: uses `crate::elf::build_test_elf64_with_verneed` for both `ReceivedBlobPayload::Bytes` and staged `ReceivedBlobPayload::File` (padding past `MAX_INLINE_OUTPUT_FILE_BYTES` and streaming in chunks `<= DEFAULT_GUEST_BLOB_CHUNK_BYTES`) with `DT_VERNEED` `GLIBC_2.35` under `client_sysroot_glibc = Some((2, 43))` -> verifies `ActionResult.linked_glibc == Some((2, 35))`; repeats with `GLIBC_PRIVATE` -> verifies job STILL returns `Completed` (NOT `LinkFallback`) with `ActionResult.linked_glibc == Some((2, 43))`.
- `src/client/dag.rs`:
  - `dag_resolve_local_unrecorded_so_uses_elf_verneed_and_fails_closed`: uses `crate::elf::build_test_elf64_with_verneed` to verify an unrecorded local `.so` ELF with `GLIBC_2.34` resolves `min_worker_glibc(Some((2, 43))) == Some((2, 34))`, while an unrecorded local `.so` with `GLIBC_PRIVATE` or non-ELF bytes falls back to `Some((2, 43))`.
- `src/client/wrap.rs`:
  - `maybe_record_local_json_artifact_tightens_so_linked_glibc_from_elf_verneed`: uses `crate::elf::build_test_elf64_with_verneed` to write a synthetic ELF64 `.so` with `GLIBC_2.35` and verifies `maybe_record_local_json_artifact` with `local_glibc = Some((2, 43))` records `(2, 35)` in `DagStore`, while a `GLIBC_PRIVATE` `.so` records `(2, 43)`.

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib -- worker::executor::tests::elf_glibc_tracker worker::executor::tests::executor_worker_native_libc worker::executor::tests::execute_client_virtual_sysroot worker::guest_verify::tests client::dag::tests client::wrap::tests::maybe_record_local_json_artifact` passes.
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --test m6c_remote_linking_e2e -- e2e_m6c_remote_proc_macro_global_thin_target_non_thin_target_and_abi_safe_cache` passes.
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --test m6d1_sysroot_lld_e2e -- e2e_m6d1_newer_glibc_worker_links_runnable_bin_test_and_proc_macro_via_virtual_sysroot e2e_m6d1_virtual_sysroot_proc_macro_action_cache_sharing_and_linked_glibc` passes.
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --test m6d2_external_libs_e2e -- e2e_m6d2_external_static_archive_bin_and_proc_macro_within_cap` passes.
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --test m13a_dual_host_proc_macro_e2e -- m13a_e2e_shadow_proc_macro_and_nested_proc_macro_offload_and_eviction_recovery` passes.
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --all-targets` passes (also verifies `phase_b3a_guest_agent_e2e` and `phase_b4a_vmm_launcher_and_driver_e2e` compile cleanly with zero warnings).

**Commit:** `glibc: tighten linked_glibc from ELF DT_VERNEED on worker, KVM, and client`

---

## Phase 3: Cargo 1.101+ new build-dir layout target-root derivation

**Goal:** Recognize Cargo 1.101+'s `<profile_root>/build/<pkg>/<hex-hash>/out` layout when deriving `derived_target_root`, so in-target `-L native=` dirs stay in-target and proc-macros with `*-sys` crates stay on `WorkerNativeLibc`.

**Edit:**
- `src/client/classify.rs`
- `src/client/rustdoc_wrap.rs`

**Contracts:**

In `src/client/classify.rs`:
```rust
/// Derives the Cargo profile target root from a `--out-dir` or `-L dependency=` directory.
/// - Cargo 1.101+ new build-dir layout: `<profile_root>/build/<pkg>/<hex-hash>/out`
///   (where `<hex-hash>` is 8..=64 lowercase ASCII hex digits) -> `<profile_root>`.
/// - Classic Cargo layout: `<profile_root>/deps` (or `<profile_root>/examples`, etc.)
///   -> `out_dir.parent()`.
/// Returns `None` if the derived path would be a filesystem root (no parent, e.g. `/` or `C:\`).
pub(crate) fn derive_target_root_from_out_dir(out_dir: &Path) -> Option<PathBuf> {
    if out_dir.file_name() == Some(std::ffi::OsStr::new("out"))
        && let Some(hash_dir) = out_dir.parent()
        && let Some(hash_name) = hash_dir.file_name().and_then(|s| s.to_str())
        && (8..=64).contains(&hash_name.len())
        && hash_name
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        && let Some(pkg_dir) = hash_dir.parent()
        && pkg_dir.file_name().is_some()
        && let Some(build_dir) = pkg_dir.parent()
        && build_dir.file_name() == Some(std::ffi::OsStr::new("build"))
        && let Some(profile_root) = build_dir.parent()
        && profile_root.parent().is_some()
    {
        return Some(profile_root.to_path_buf());
    }
    out_dir
        .parent()
        .filter(|p| p.parent().is_some())
        .map(Path::to_path_buf)
}
```

**Steps:**

1. Add `pub(crate) fn derive_target_root_from_out_dir(out_dir: &Path) -> Option<PathBuf>` in `src/client/classify.rs` (exact body above).
2. In `src/client/classify.rs` (lines 1706–1710, preserving the `.or_else(...)` fallback at lines 1711–1715), replace `explicit_out_dir.as_deref().and_then(Path::parent).map(Path::to_path_buf).filter(|p| *p != Path::new("/"))` with `explicit_out_dir.as_deref().and_then(derive_target_root_from_out_dir)`.
3. In `src/client/rustdoc_wrap.rs` (lines 303–307, preserving the `.or_else(...)` fallback at lines 308–312), replace `first_dep_dir.as_deref().and_then(Path::parent).map(Path::to_path_buf).filter(|p| *p != Path::new("/"))` with `first_dep_dir.as_deref().and_then(crate::client::classify::derive_target_root_from_out_dir)`.

**Tests:**
- In `src/client/classify.rs`:
  - `derive_target_root_from_out_dir_handles_new_build_dir_layout_and_classic`:
    - `/repo/target/shardc/release/build/rquickjs-macro/532ce5775b25f75f/out` -> `Some("/repo/target/shardc/release")`
    - `/repo/target/x86_64-unknown-linux-gnu/release/build/foo/0123456789abcdef/out` -> `Some("/repo/target/x86_64-unknown-linux-gnu/release")`
    - `/repo/target/release/deps` -> `Some("/repo/target/release")`
    - Root-escape guard: `/build/pkg/532ce5775b25f75f/out` -> falls back to `Some("/build/pkg/532ce5775b25f75f")` (never `Some("/")`!)
    - Non-hex hash guard: `/repo/target/release/build/pkg/not-a-hex-hash!!/out` -> `Some("/repo/target/release/build/pkg/not-a-hex-hash!!")`
    - Short hash guard: `/repo/target/release/build/pkg/dead/out` -> `Some("/repo/target/release/build/pkg/dead")`
  - `classify_proc_macro_new_build_dir_layout_keeps_sibling_native_dir_in_target`:
    - Uses `TempDir::new()` (with `lexical_normalize` / chained `.join(...)` for Windows/Unix path-separator portability) with `profile_root = lexical_normalize(&dir.path().join("target").join("shardc").join("release"))`, `--out-dir <profile_root>/build/rquickjs-macro/532ce5775b25f75f/out`, `-L native=<profile_root>/build/rquickjs-sys/01a66baf870cb78c/out`, and `cargo_target_dir = None` / `out_dir_env = None`.
    - Asserts `Classification::RemoteLinkable`, `remote.derived_target_root == Some(profile_root)`, `remote.requires_external_native_linking == false`, `remote.external_native_search_dirs.is_empty()`, and `remote.native_search_dirs.iter().any(|d| d.path == native_dir)`.
- In `src/client/rustdoc_wrap.rs`:
  - `rustdoc_new_build_dir_layout_keeps_sibling_native_dir_in_target`:
    - Uses `TempDir::new()` with `profile_root = lexical_normalize(&dir.path().join("target").join("shardc").join("release"))`, `-L dependency=<profile_root>/build/foo/532ce5775b25f75f/out`, `-L native=<profile_root>/build/sys/01a66baf870cb78c/out`, and no `CARGO_TARGET_DIR`.
    - Asserts `derived_target_root == Some(profile_root)` and `requires_external_native_linking == false`.

**Done when:**
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent cargo test --lib -- client::classify::tests client::rustdoc_wrap::tests` passes.
- `SHARDC_DISABLE=1 XDG_CONFIG_HOME=/nonexistent RUSTFLAGS="-D warnings" cargo check --all-targets` passes.

**Commit:** `client: derive target root for Cargo 1.101+ build/<pkg>/<hash>/out layout`
