# Milestone 6d-1a — ELF64 Interface-Stub `.so` Synthesizer, GNU Linker Script Rewriter & Client Base Sysroot Bundle

## Summary

Milestone 6d-1 is split cleanly into two sub-milestones across the greenfield/integration boundary:
- **Milestone 6d-1a (this plan):** Pure, zero-dependency, deeply verified foundations (touching ZERO large existing modules):
  1. **Phase `6d-1a.1` (`src/elf_stub.rs`, `src/lib.rs`):** Linux ELF64 (`ET_DYN`, LE & BE) Interface-Stub `.so` synthesizer matching LLVM `ld.lld`'s `SharedFile` contract (zero-byte `SHT_NOBITS` placeholder sections preserving `sh_flags`/`sh_addr`/`sh_size`/`sh_addralign`, `PT_GNU_RELRO`, `PT_DYNAMIC` with `DT_SONAME` + basename fallback and omitted `DT_NEEDED`, `.dynsym`/`.dynstr` preserving `st_value`/`st_size`/`st_visibility`/`st_shndx` while omitting `SHN_UNDEF`, `.gnu.version`/`.gnu.version_d`, `.hash` + `.gnu.hash`, zero code/data payload bytes) plus ELF64 `PT_INTERP` reader, verified live against real host `libc.so.6`/`libm.so.6`/`libgcc_s.so.1` and `rust-lld`!
  2. **Phase `6d-1a.2` (`src/client/linker_script.rs`, `src/client/mod.rs`):** Recursive GNU linker script parser and `=/...` sysroot-rooted rewriter supporting `OUTPUT_FORMAT`, `GROUP`, `INPUT`, `AS_NEEDED`, `-l<name>`, comments, and quoted paths while failing closed on unsupported directives (`SECTIONS`, `MEMORY`, `VERSION`, etc.).
  3. **Phase `6d-1a.3` (`src/client/sysroot.rs`, `src/client/mod.rs`):** Cached Client Base Sysroot `TreeBundle` builder (`SysrootMetadata` in `metadata.json`, PIE & non-PIE CRT objects in `crt/`, compiler runtime archives + standard C runtime `.so` stubs / rewritten scripts / verbatim `.a` archives in `lib/`), verified by unpacking to a read-only directory and linking & executing a real binary with `rust-lld --sysroot=...`!
- **Milestone 6d-1b (follow-up plan drafted from compiled 6d-1a code):** `ToolchainInfo.supports_sysroot_lld_linking`, worker `sysroot/` sandbox + internal `many-rusts-lld-driver` (`argv[0]` dispatch), Coordinator scheduler & `auto_install_targets`, client daemon `GetBaseSysroot` cache + artifact-aware mode precedence over Milestone 6c, and Milestone 6d-1 E2E tests (`tests/m6d1_sysroot_lld_e2e.rs`).

## Prerequisites

- `main` at `8172262` (Milestone 6c complete & merged, 356 tests + clippy green).
- All Rust builds, `cargo clippy`, and `cargo test` commands run remotely on `precision-5770-vm` (never locally on `ragnarok`).

## Read first

- `docs/DESIGN_BWOB.md` §3.2.E, §4, §6 (`Milestone 6d-1`).
- `src/elf.rs` (existing ELF constants & bounds-checked `Endian` readers).
- `src/tree_bundle.rs` (`TreeEntry`, `TreeEntryKind`, `encode_tree_bundle`, `unpack_to_readonly_dir`).
- `src/worker/toolchain.rs` (`detect_glibc_version`).

## What it is, and what it is not

**What it is:**
- Complete, zero-dependency, `rust-lld`-verified ELF64 Interface Stub `.so` synthesizer, GNU linker script `=/...` rewriter, and Client Base Sysroot `TreeBundle` builder (`metadata.json`, `crt/`, `lib/`).

**What it is not (deferred to Milestone 6d-1b / 6d-2):**
- Proto3 `supports_sysroot_lld_linking`, worker `sysroot/` sandbox & `many-rusts-lld-driver`, Coordinator scheduler matching, client daemon caching & mode precedence (Milestone 6d-1b).
- External non-runtime system library resolution (`-lssl`, `-lpq`, `-lsqlite3`, etc.) (Milestone 6d-2).

## Decisions this plan relies on

| ID | Summary |
|---|---|
| `DESIGN_BWOB` §3.2.E | Zero-byte `SHT_NOBITS` placeholder sections preserving `sh_flags`, `sh_addr`, `sh_size`, and `sh_addralign`, plus `PT_GNU_RELRO` when present; `DT_SONAME` with basename fallback and omitted transitive `DT_NEEDED`; `.dynsym`/`.dynstr` preserving `st_value`/`st_size`/`st_visibility`/`st_shndx` while omitting `SHN_UNDEF`; `.gnu.version`/`.gnu.version_d`; `.gnu.hash`/`.hash`; zero payload bytes. |
| `DESIGN_BWOB` §3.2.E | GNU linker scripts (`libc.so`, `libm.so`, `libgcc_s.so`) rewritten to sysroot-rooted `=/...` paths so `ld.lld --sysroot=<sandbox>/sysroot` expands them natively inside read-only hardlinked worker tree caches. |
| `DESIGN_BWOB` §3.2.E | Base sysroot captures PIE & non-PIE CRT objects (`Scrt1.o`, `crt1.o`, `crti.o`, `crtn.o`, `crtbeginS.o`, `crtendS.o`, `crtbegin.o`, `crtend.o`), compiler archives (`libgcc.a`, `libgcc_eh.a`, `libc_nonshared.a`), `PT_INTERP`, `client_glibc`, and standard C runtime libs (`c`, `m`, `mvec` via `libm.so`, `pthread`, `dl`, `rt`, `util`, `gcc_s`) as stubs/scripts or verbatim `.a` archives (for glibc >= 2.34 merged libs). |

## Versions

Zero new crate dependencies (`Cargo.toml` and `Cargo.lock` unchanged).

## Phase Dependency Graph

```text
Wave 1:   6d-1a.1 (src/elf_stub.rs + src/lib.rs)   ||   6d-1a.2 (src/client/linker_script.rs + src/client/mod.rs)   [PARALLEL]
            │                                              │
            └──────────────────────┬───────────────────────┘
                                   ▼
Wave 2:   6d-1a.3 (src/client/sysroot.rs + src/client/mod.rs)
```

**Disjoint Edit lists in Wave 1:**
- **6d-1a.1:** `src/elf_stub.rs` (new), `src/lib.rs`
- **6d-1a.2:** `src/client/linker_script.rs` (new), `src/client/mod.rs`

---

## Phase 6d-1a.1 — ELF64 Interface-Stub `.so` Synthesizer & `PT_INTERP` Reader (`src/elf_stub.rs`)

**Goal:** Implement the zero-dependency Linux ELF64 (`ET_DYN`, LE & BE) Interface-Stub `.so` synthesizer matching LLVM `ld.lld`'s `SharedFile` contract plus an ELF64 `PT_INTERP` extractor, verified live by linking and executing a real binary with `rust-lld` against synthesized host `libc`/`libm` stubs.

**Edit:**
- `src/elf_stub.rs` (new)
- `src/lib.rs`

**Contracts:**

1. `src/lib.rs`: add `pub mod elf_stub;`.

2. `src/elf_stub.rs` public API:
```rust
#[derive(Debug, thiserror::Error)]
pub enum ElfStubError {
    #[error("invalid ELF64 input: {0}")]
    InvalidInput(&'static str),
    #[error("truncated or out-of-bounds ELF64 structure: {0}")]
    OutOfBounds(&'static str),
    #[error("malformed ELF64 metadata: {0}")]
    Malformed(&'static str),
}

#[derive(Debug, Clone)]
pub struct SynthesizedElfStub {
    /// Synthesized minimal ELF64 ET_DYN interface stub bytes (zero code/data payload).
    pub bytes: Vec<u8>,
    /// Effective `DT_SONAME` embedded in the stub (either original `DT_SONAME` or `fallback_soname`).
    pub soname: String,
    /// Number of exported defined symbols preserved in `.dynsym` (excluding index 0 `STN_UNDEF`).
    pub exported_symbol_count: usize,
}

/// Parses `PT_INTERP` from an ELF64 executable (`ET_EXEC` = 2 or PIE `ET_DYN` = 3, LE or BE),
/// returning the dynamic linker path without trailing NUL (e.g. `"/lib64/ld-linux-x86-64.so.2"`).
/// - Validates `\x7fELF`, `EI_CLASS == 2`, `EI_DATA` in `{1, 2}`, `e_type` in `{2, 3}`,
///   bounds-checked `e_phoff`/`e_phentsize >= 56`/`e_phnum`.
/// - Finds `PT_INTERP (3)`, bounds-checks `p_offset..p_offset + p_filesz`, strips trailing NUL
///   byte(s), and rejects embedded NULs, empty paths, non-UTF-8, or missing `PT_INTERP`.
pub fn parse_elf64_pt_interp(data: &[u8]) -> Result<String, ElfStubError>;

/// Synthesizes a minimal valid ELF64 `ET_DYN` interface stub from a real Linux ELF64 `.so`.
/// - `fallback_soname` is used as `DT_SONAME` ONLY when the input `.so` has no `DT_SONAME`
///   (e.g. filename basename `"libfoo.so"`, preventing `ld.lld` from embedding sandbox paths).
pub fn synthesize_elf64_stub(
    input: &[u8],
    fallback_soname: &str,
) -> Result<SynthesizedElfStub, ElfStubError>;
```

3. Exact ELF64 Interface-Stub layout contract (matching LLVM `ld.lld` `elf/InputFiles.cpp` `SharedFile::parse` and `elf/Relocations.cpp` `isReadOnly`):
- **Exact ELF64 numeric constants:**
  - `SHT_HASH = 5`, `SHT_DYNAMIC = 6`, `SHT_NOBITS = 8`, `SHT_DYNSYM = 11`, `SHT_STRTAB = 3`, `SHT_GNU_HASH = 0x6ffffff6`, `SHT_GNU_verdef = 0x6ffffffd`, `SHT_GNU_versym = 0x6fffffff`.
  - `DT_NULL = 0`, `DT_HASH = 4`, `DT_STRTAB = 5`, `DT_SYMTAB = 6`, `DT_STRSZ = 10`, `DT_SYMENT = 11`, `DT_SONAME = 14`, `DT_GNU_HASH = 0x6ffffef5`, `DT_VERSYM = 0x6ffffff0`, `DT_VERDEF = 0x6ffffffc`, `DT_VERDEFNUM = 0x6ffffffd`.
  - `PT_LOAD = 1`, `PT_DYNAMIC = 2`, `PT_INTERP = 3`, `PT_GNU_RELRO = 0x6474e552`.
  - `SHF_WRITE = 1`, `SHF_ALLOC = 2`, `SHF_EXECINSTR = 4`, `SHF_TLS = 0x400`.
  - `SHN_UNDEF = 0`, `SHN_LORESERVE = 0xff00`, `SHN_ABS = 0xfff1`, `SHN_COMMON = 0xfff2`, `SHN_XINDEX = 0xffff`.
  - `VER_NDX_LOCAL = 0`, `VER_NDX_GLOBAL = 1`, `VERSYM_HIDDEN = 0x8000`.
- **Input validation:**
  - Verify `\x7fELF`, `EI_CLASS == 2` (ELF64), `EI_DATA` in `{1 (LE), 2 (BE)}`, `e_type == 3` (`ET_DYN`), valid `e_shoff`/`e_shentsize >= 64`/`e_shnum` with `e_shnum > 0 && e_shnum < SHN_LORESERVE` (bounds-checked with `checked_mul`/`checked_add`).
  - Reject `fallback_soname` if empty, `"."`, `".."`, or containing `'/'` or `'\0'`.
  - Note: Do **NOT** bounds-check `sh_offset + sh_size <= input.len()` for input `SHT_NOBITS (8)` sections (`.bss`/`.tbss` occupy 0 bytes on disk!).
- **Input parsing:**
  - Read all `Elf64_Shdr` entries (`sh_name`, `sh_type`, `sh_flags`, `sh_addr`, `sh_offset`, `sh_size`, `sh_link`, `sh_info`, `sh_addralign`, `sh_entsize`).
  - Find `SHT_DYNSYM` (`11`): validate `sh_size >= 24`, `sh_size % 24 == 0`, `sh_entsize == 0 || sh_entsize == 24`, `sh_offset..sh_offset + sh_size <= input.len()`, and `sh_link < e_shnum` pointing to an `SHT_STRTAB` section within `input.len()` (`.dynstr`).
  - Find optional `SHT_GNU_versym`, optional `SHT_GNU_verdef`, and `SHT_DYNAMIC` (`6`, or `PT_DYNAMIC` fallback) for `DT_SONAME` (`14`).
  - If `SHT_GNU_versym` is present: validate `versym.sh_size == dynsym_count * 2` and `sh_offset..sh_offset + sh_size <= input.len()` (else `ElfStubError::Malformed`).
  - Read `Elf64_Phdr` entries (if `e_phnum > 0`, validating `e_phentsize >= 56`): collect **ALL** input read-only `PT_LOAD` segments (`p_type == PT_LOAD && (p_flags & PF_W) == 0`) AND `PT_GNU_RELRO` (`0x6474e552`) preserving `(p_type, p_flags, p_vaddr, p_memsz, p_align)`! (Required by LLVM `lld/ELF/Relocations.cpp` `isReadOnly` so both `.rodata` and `.data.rel.ro` `COPY` relocations land in `.bss.rel.ro`!)
  - Extract `DT_SONAME` from `SHT_DYNAMIC` using `.dynstr` (if absent or empty, use `fallback_soname`). **Explicitly ignore all `DT_NEEDED` entries** from input!
- **Symbol filtering, versioning & section remapping:**
  - Determine `emit_versioning`: emit `.gnu.version` + `.gnu.version_d` (and `DT_VERSYM`/`DT_VERDEF`/`DT_VERDEFNUM`) **iff** both `SHT_GNU_versym` and non-empty `SHT_GNU_verdef` (`sh_size > 0 && sh_info > 0`) are present!
  - When `emit_versioning` is true, parse `SHT_GNU_verdef`: validate `sh_offset..sh_offset + sh_size <= input.len()` and `sh_link < e_shnum` pointing to an `SHT_STRTAB` section within `input.len()` (used to resolve `vda_name`), walk `Elf64_Verdef` entries (20 bytes: `vd_version == 1`, `vd_flags`, `vd_ndx`, `vd_cnt`, `vd_hash`, `vd_aux`, `vd_next`; each `Elf64_Verdaux` is 8 bytes: `vda_name`, `vda_next`), verify entry count matches `sh_info` and guard against malformed cycles/out-of-bounds with visited-offset/entry caps, collecting valid `vd_ndx` values.
  - Iterate `Elf64_Sym` entries `1..num_dynsym` (keeping index `0` as all-zero `STN_UNDEF`; do **NOT** deduplicate kept symbols by name, because versioned libraries like `libc.so.6` export multiple `.dynsym` entries sharing the same `st_name` with different `versym` values such as `VERSYM_HIDDEN` compat + default!):
    - Keep symbol iff:
      1. `st_shndx != SHN_UNDEF (0)` (`SHN_UNDEF` is **explicitly omitted** so `ld.lld --no-allow-shlib-undefined` succeeds!),
      2. binding `st_info >> 4` is in `{STB_GLOBAL (1), STB_WEAK (2), STB_GNU_UNIQUE (10)}` (omit `STB_LOCAL (0)`!),
      3. visibility `st_other & 0x3` is in `{STV_DEFAULT (0), STV_PROTECTED (3)}` (omit `STV_INTERNAL (1)` and `STV_HIDDEN (2)`!),
      4. `st_name` resolves to a valid non-empty NUL-terminated string in input `.dynstr`,
      5. if `SHT_GNU_versym` is present: `(versym & 0x7fff) != VER_NDX_LOCAL (0)` (omit unexported local-versioned defined symbols so `ld.lld` never errors on `version definition index 0`!).
    - For each kept symbol with `st_shndx >= SHN_LORESERVE (0xff00)`:
      - Allow ONLY `SHN_ABS (0xfff1)` and `SHN_COMMON (0xfff2)` (preserved verbatim); reject `SHN_XINDEX (0xffff)` and any other `>= 0xff00` with `ElfStubError::Malformed`!
    - For each kept symbol with `st_shndx < SHN_LORESERVE`: validate `st_shndx < e_shnum` and mark input section `st_shndx` as referenced.
    - Versioning validation on kept symbols:
      - If `emit_versioning` is true: validate every kept symbol's `versym & 0x7fff` is either `VER_NDX_GLOBAL (1)` or present in parsed `verdef` `vd_ndx` set (else `ElfStubError::Malformed`).
      - If `SHT_GNU_versym` is present WITHOUT `SHT_GNU_verdef` (`!emit_versioning`, common on Linux shared libs like `libz.so`/`libsqlite3.so` that only import versioned libc symbols): validate every kept symbol has `(versym & 0x7fff) == VER_NDX_GLOBAL (1)` and `(versym & VERSYM_HIDDEN) == 0` (else `ElfStubError::Malformed`), and omit both `.gnu.version` and `.gnu.version_d` from the stub!
    - Keep **strictly all input sections referenced by kept symbols**, ordered by original input `shndx` ascending for determinism; emit each as **`SHT_NOBITS (8)`** with `sh_name = 0` (`""`), `sh_offset = 0`, preserving exact `sh_flags`, `sh_addr`, `sh_size`, and `sh_addralign` (**0 file bytes**!). Verify total output `e_shnum < SHN_LORESERVE (0xff00)`.
- **Exact hash & versioning encodings:**
  - `gnu_hash(name: &[u8]) -> u32`: `let mut h = 5381u32; for &b in name { h = h.wrapping_mul(33).wrapping_add(b as u32); } h`
  - `elf_hash(name: &[u8]) -> u32`: `let mut h = 0u32; for &b in name { h = (h << 4).wrapping_add(b as u32); let g = h & 0xf000_0000; if g != 0 { h ^= g >> 24; } h &= !g; } h`
  - **`.gnu.hash` (`nbuckets = (kept.len() / 2).max(1)` — ALWAYS `>= 1` even for 0 exported symbols to prevent `% 0` panic!):**
    - Sort `kept` stably by `(gnu_hash(sym.name) % nbuckets as u32)` (keeping each symbol's `versym` value attached to the symbol struct so post-sort `.gnu.version` stays aligned 1-to-1!).
    - `symoffset = 1u32`, `bloom_size = 1u32`, `bloom_shift = 6u32`; single `u64` bloom word = OR over kept symbols of `(1u64 << (h % 64)) | (1u64 << ((h >> 6) % 64))`; `buckets[b]` = first 1-based dynsym index in bucket `b` (or `0` if empty); `chains[i]` = `(h & !1) | u32::from(is_last_in_bucket)`.
  - **`.hash` (`nbucket = kept.len().max(1)`, `nchain = 1 + kept.len()`):** standard SysV bucket/chain indices over `1..=kept.len()`.
  - **`.gnu.version` (emitted iff `emit_versioning`):** `1 + kept.len()` `u16` entries: index `0` is **`0u16` (`VER_NDX_LOCAL` for `STN_UNDEF`)**, followed by the `kept.len()` `versym` `u16` values in post-`.gnu.hash`-sort order!
  - **`.gnu.version_d` (emitted iff `emit_versioning`):**
    - Intern all `vda_name` strings into new `.dynstr`.
    - For each `Verdef`: write 20-byte `Elf64_Verdef` (`vd_aux = if vd_cnt > 0 { 20 } else { 0 }`) + `vd_cnt` × 8-byte `Elf64_Verdaux` (`vda_next = 8` or `0` on last) + 4 bytes of zero padding to 8-byte alignment (included in `vd_next = aligned_entry_len`, or `0` on the final `Verdef`!).
- **Output ELF64 file structure (all offsets and addresses bounds-checked and aligned):**
  - `Elf64_Ehdr` (64 bytes): preserves `EI_DATA` (LE/BE), `e_ident[EI_OSABI]`, `e_ident[EI_ABIVERSION]`, `e_machine`, `e_flags`; sets `EI_CLASS = 2`, `EI_VERSION = 1`, `e_type = ET_DYN (3)`, `e_version = 1`, `e_phoff = 64`, `e_ehsize = 64`, `e_phentsize = 56`, `e_phnum` (validate `phdrs.len() < 0xffff` before casting to `u16`), `e_shoff`, `e_shentsize = 64`, `e_shnum`, `e_shstrndx = shstrtab_shndx`.
  - Program headers (`Elf64_Phdr`, 56 bytes each):
    1. `PT_DYNAMIC (2)` pointing to `.dynamic` (`p_offset`, `p_vaddr = p_offset`, `p_paddr = p_offset`, `p_filesz`, `p_memsz`, `p_flags = PF_R | PF_W`, `p_align = 8`).
    2. Every preserved read-only `PT_LOAD` (`!(p_flags & PF_W)`) AND optional `PT_GNU_RELRO` from input with **`p_offset = 0`, `p_filesz = 0`** (never out-of-bounds and never interfering with `parse_dt_needed`'s `delta < p_filesz` check!), preserving original `(p_vaddr, p_paddr = p_vaddr, p_memsz, p_flags, p_align)`.
  - Section headers & file layout (pad `out.len()` with zero bytes to each section's `sh_addralign` BEFORE writing its bytes so every `sh_offset % sh_addralign == 0`; each `SHF_ALLOC` section sets `sh_addr = sh_offset` so `DT_*` pointers equal `sh_addr`/`sh_offset`):
    - Index `0`: `SHT_NULL (0)` (all-zero `Elf64_Shdr`).
    - Index `1` (`dynstr_shndx`): `.dynstr` (`SHT_STRTAB`, `sh_flags = SHF_ALLOC`, `sh_link = 0`, `sh_info = 0`, `sh_addralign = 1`, `sh_entsize = 0`).
    - Index `2` (`dynsym_shndx`): `.dynsym` (`SHT_DYNSYM`, `sh_flags = SHF_ALLOC`, `sh_link = dynstr_shndx`, `sh_info = 1`, `sh_addralign = 8`, `sh_entsize = 24`).
    - Index `3`: `.gnu.hash` (`SHT_GNU_HASH`, `sh_flags = SHF_ALLOC`, `sh_link = dynsym_shndx`, `sh_info = 0`, `sh_addralign = 8`, `sh_entsize = 0`).
    - Index `4`: `.hash` (`SHT_HASH`, `sh_flags = SHF_ALLOC`, `sh_link = dynsym_shndx`, `sh_info = 0`, `sh_addralign = 4`, `sh_entsize = 4`).
    - Optional (iff `emit_versioning`):
      - `.gnu.version` (`SHT_GNU_versym`, `sh_flags = SHF_ALLOC`, `sh_link = dynsym_shndx`, `sh_info = 0`, `sh_addralign = 2`, `sh_entsize = 2`).
      - `.gnu.version_d` (`SHT_GNU_verdef`, `sh_flags = SHF_ALLOC`, `sh_link = dynstr_shndx`, `sh_info = verdefs.len() as u32`, `sh_addralign = 8`, `sh_entsize = 0`).
    - `.dynamic` (`SHT_DYNAMIC`, `sh_flags = SHF_ALLOC | SHF_WRITE`, `sh_link = dynstr_shndx`, `sh_info = 0`, `sh_addralign = 8`, `sh_entsize = 16`): exact `(d_tag, d_val)` pairs:
      - `(DT_SONAME, soname_strtab_offset)`
      - `(DT_STRTAB, dynstr.sh_addr)`, `(DT_STRSZ, dynstr.sh_size)`
      - `(DT_SYMTAB, dynsym.sh_addr)`, `(DT_SYMENT, 24)`
      - `(DT_HASH, hash.sh_addr)`, `(DT_GNU_HASH, gnu_hash.sh_addr)`
      - Iff `emit_versioning`: `(DT_VERSYM, versym.sh_addr)`, `(DT_VERDEF, verdef.sh_addr)`, `(DT_VERDEFNUM, verdefs.len() as u64)`
      - Terminated by `(DT_NULL, 0)`.
    - Zero-byte `SHT_NOBITS` placeholder sections (`sh_name = 0`, `sh_offset = 0`, original `sh_flags`/`sh_addr`/`sh_size`/`sh_addralign`).
    - `.shstrtab` (`SHT_STRTAB`, `sh_flags = 0`, `sh_addr = 0`, `sh_link = 0`, `sh_info = 0`, `sh_addralign = 1`, `sh_entsize = 0`).
    - 8-byte-aligned section header table (`Elf64_Shdr` × `e_shnum`) at end of file.

**Steps:**
1. Export `pub mod elf_stub;` in `src/lib.rs`.
2. Implement `src/elf_stub.rs` with `ElfStubError`, `SynthesizedElfStub`, `parse_elf64_pt_interp`, `synthesize_elf64_stub`, and both synthetic and live `rust-lld` unit tests.

**Tests:**
- `elf_stub::tests::parse_pt_interp_and_synthesize_real_libc_libm_and_link_with_lld` (`#[cfg(all(target_os = "linux", target_env = "gnu"))]`):
  - Parses `PT_INTERP` from `std::env::current_exe()` and asserts non-empty path starting with `'/'` containing `"ld-linux"`.
  - Locates real host `libc.so.6`, `libm.so.6`, and `libgcc_s.so.1`, synthesizes ELF64 stubs for each:
    - Asserts `libc` stub is `< 25%` of original `libc.so.6` size (zero `.text`/`.data` payload!), `soname == "libc.so.6"`, `exported_symbol_count > 1000`, `assert!(crate::elf::parse_dt_needed(&stub.bytes).unwrap().is_empty())`, and no `SHN_UNDEF` symbol exists in synthesized `.dynsym`.
  - Locates `rust-lld` via `<rustc --print sysroot>/lib/rustlib/<host_triple>/bin/rust-lld` (using `parse_rustc_vv`, falling back to `gcc-ld/ld.lld` or `ld.lld` on `PATH`; pass `-flavor gnu` **only** when the resolved binary basename is `rust-lld`, omitting it for `ld.lld`!).
  - Writes a tiny C file using `printf` (`libc`), `environ` (`COPY`-relocation data symbol in `libc`), and `volatile double x = 9.0; double r = sqrt(x);` (preventing GCC constant folding of `sqrt`!), compiles to `.o` via `cc -c -fPIE` (plus a second non-PIE `.o` via `cc -c -fno-pie` when `crt1.o`/`crtbegin.o`/`crtend.o` exist so `R_X86_64_COPY` on `environ` and `lld`'s `isReadOnly` are exercised live!), links each with `lld` (`-pie` or non-PIE) `--dynamic-linker=<pt_interp>` strictly against the synthesized stubs + real CRT objects + `libc_nonshared.a` (NO host `/usr/lib`!), and **executes the resulting binary/binaries** asserting exit `0` and expected stdout!
  - *(Gate Linux-only test helpers under `#[cfg(all(target_os = "linux", target_env = "gnu"))]` so non-Linux builds stay clippy-clean.)*
- `elf_stub::tests::synthesize_synthetic_cases_be_zero_syms_versioning_and_errors`:
  - Synthetic ELF64 LE **and BE** `.so` (including `PT_INTERP` LE/BE, soname-less fallback -> `fallback_soname`, 0-exported-symbol `.so` -> `nbuckets = 1`, read-only `PT_LOAD` & `PT_GNU_RELRO` preserved with `p_filesz == 0`, duplicate symbol names with distinct `versym` (`VERSYM_HIDDEN` + default), `VER_NDX_LOCAL` defined-symbol omission, `SHT_GNU_versym`-without-`SHT_GNU_verdef` omitting both versioning sections while keeping `VER_NDX_GLOBAL` symbols and dropping `VER_NDX_LOCAL` symbols, and `SHN_XINDEX` rejection).
  - Non-ELF, ELF32, `ET_EXEC`, truncated, and invalid `fallback_soname` (`""`, `"."`, `".."`, `"a/b"`) inputs return `Err(...)` cleanly without panicking.

**Done when:**
- On `precision-5770-vm`:
  - `cargo test --lib elf_stub::tests` passes (including the live `rust-lld` link & execute test!).
  - `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

**Commit:** `feat(m6d-1a): implement ELF64 interface-stub .so synthesizer and PT_INTERP parser`

---

## Phase 6d-1a.2 — GNU Linker Script Parser & `=/...` Sysroot Rewriter (`src/client/linker_script.rs`)

**Goal:** Implement a safe, recursive GNU linker script detector, parser, and sysroot-rooted `=/...` rewriter covering `OUTPUT_FORMAT`, `GROUP`, `INPUT`, `AS_NEEDED`, `-l<name>`, comments, and quoted paths while rejecting unsupported directives cleanly.

**Edit:**
- `src/client/linker_script.rs` (new)
- `src/client/mod.rs`

**Contracts:**

1. `src/client/mod.rs`: add `pub mod linker_script;`.

2. `src/client/linker_script.rs` public API:
```rust
pub const MAX_LINKER_SCRIPT_BYTES: usize = 256 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum LinkerScriptError {
    #[error("not a GNU linker script")]
    NotALinkerScript,
    #[error("linker script exceeds size cap ({0} bytes)")]
    TooLarge(usize),
    #[error("unsupported linker script directive: {0}")]
    UnsupportedDirective(String),
    #[error("malformed linker script syntax: {0}")]
    Syntax(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScriptItem {
    /// A file path or bare filename referenced inside `GROUP(...)` / `INPUT(...)` / `AS_NEEDED(...)`
    /// (e.g. `"/usr/lib/x86_64-linux-gnu/libc.so.6"` or `"libgcc_s.so.1"`).
    File(String),
    /// A `-l<name>` library reference (e.g. `"-lgcc"` inside Ubuntu's `libgcc_s.so`).
    LibFlag(String),
    /// Nested `AS_NEEDED ( ... )` group.
    AsNeeded(Vec<ScriptItem>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedLinkerScript {
    /// Optional `OUTPUT_FORMAT(...)` arguments (preserved verbatim when re-emitting).
    pub output_format: Option<Vec<String>>,
    /// Ordered list of top-level `GROUP(...)` / `INPUT(...)` directives (`is_group`, items).
    pub directives: Vec<(bool /* is_group */, Vec<ScriptItem>)>,
}

/// Fast heuristic check: returns `true` when `bytes` does NOT start with `\x7fELF`, `!<arch>\n`,
/// or `!<thin>\n`, is `<= MAX_LINKER_SCRIPT_BYTES`, is valid UTF-8, and contains a `GROUP` or
/// `INPUT` keyword.
pub fn looks_like_gnu_linker_script(bytes: &[u8]) -> bool;

/// Parses a GNU linker script supporting non-nested `/* ... */` block comments (ending at the
/// first `*/`, matching GNU ld `ldlex.l`), `# ...` line comments (ignored inside `"..."`),
/// quoted strings `"..."`, optional `;` separators, `OUTPUT_FORMAT(...)` (1 or 3 comma-separated
/// arguments), `GROUP(...)`, `INPUT(...)`, and nested `AS_NEEDED(...)` (recursion depth `<= 16`).
/// - Rejects `\x7fELF`, `!<arch>\n`, `!<thin>\n`, or non-UTF-8 bytes with `LinkerScriptError::NotALinkerScript`,
///   and `> MAX_LINKER_SCRIPT_BYTES` with `LinkerScriptError::TooLarge`.
/// - Returns `Err(LinkerScriptError::NotALinkerScript)` if valid UTF-8 contains zero `GROUP`/`INPUT`
///   directives (e.g., comment-only or `OUTPUT_FORMAT`-only).
/// - Rejects unsupported top-level directives (`SECTIONS`, `MEMORY`, `PHDRS`, `VERSION`, `INCLUDE`,
///   `SEARCH_DIR`, `ENTRY`, top-level `AS_NEEDED`, etc.) with `LinkerScriptError::UnsupportedDirective`.
/// - Inside `GROUP`/`INPUT`/`AS_NEEDED`:
///   - Quoted `"..."` strings always parse as `ScriptItem::File` (even if starting with `"-l"`).
///   - Unquoted tokens accept path/flag characters (`/`, `.`, `-`, `+`, `:`, `=`, alphanumerics, `_`,
///     stopping at whitespace, `(`, `)`, `,`, `;`, `"`, `#`, `/*`); unquoted `-l<name>` (non-empty `<name>`)
///     and `-l:<file>` (non-empty `<file>`) parse as `ScriptItem::LibFlag`, while bare `"-l"` / `"-l:"`
///     or unknown `-...` flags return `Err(LinkerScriptError::Syntax(...))`.
pub fn parse_gnu_linker_script(bytes: &[u8]) -> Result<ParsedLinkerScript, LinkerScriptError>;

/// Rewrites every `ScriptItem::File(path)` using `rewrite_file` (typically mapping into
/// `=/lib/<basename>` or `=/ext/<idx>/<basename>`) and every `ScriptItem::LibFlag(flag)`
/// using `rewrite_lib` (typically keeping `-lgcc` intact or rewriting to `=/lib/libgcc.a`),
/// quoting any rewritten token containing whitespace or script delimiters (`(`, `)`, `,`, `;`, `#`,
/// or `"/*"` — and for `ScriptItem::File`, also empty tokens, leading `'-'`, or `"AS_NEEDED"` so
/// parse-rewrite round-trips stay exact; note GNU `ld`/`ld.lld` `"..."` strings do not support `\"`
/// escapes, so callers must not emit embedded `"`), and emitting a canonical ASCII GNU linker script
/// compatible with `ld.lld --sysroot=...`.
pub fn rewrite_gnu_linker_script<F, L, E>(
    parsed: &ParsedLinkerScript,
    mut rewrite_file: F,
    mut rewrite_lib: L,
) -> Result<String, E>
where
    F: FnMut(&str) -> Result<String, E>,
    L: FnMut(&str) -> Result<String, E>;
```

**Steps:**
1. Export `pub mod linker_script;` in `src/client/mod.rs`.
2. Implement lexer (non-nested `/* ... */`, `# ...`, quoted strings, unquoted tokens, punctuation), recursive descent parser (`OUTPUT_FORMAT`, `GROUP`, `INPUT`, `AS_NEEDED` with depth cap `<= 16`), and canonical rewriter in `src/client/linker_script.rs`, plus unit tests.

**Tests:**
- `client::linker_script::tests::parse_and_rewrite_ubuntu_libc_libm_libgcc_scripts` — tests exact real-world scripts from Ubuntu/Debian/Fedora:
  - `OUTPUT_FORMAT(elf64-x86-64)\nGROUP ( /usr/lib/x86_64-linux-gnu/libc.so.6 /usr/lib/x86_64-linux-gnu/libc_nonshared.a AS_NEEDED ( /lib64/ld-linux-x86-64.so.2 ) )` -> rewrites to `=/lib/libc.so.6`, `=/lib/libc_nonshared.a`, `AS_NEEDED ( =/lib/ld-linux-x86-64.so.2 )`,
  - `libm.so` (`GROUP ( /usr/lib/x86_64-linux-gnu/libm.so.6 AS_NEEDED ( /usr/lib/x86_64-linux-gnu/libmvec.so.1 ) )`),
  - `libgcc_s.so` (`GROUP ( libgcc_s.so.1 -lgcc )` preserving `-lgcc`!),
  - Quoted paths with spaces (re-emitted quoted), commas & optional semicolons `;`, `INPUT(...)`, and `/* ... */` comments inside `GROUP(...)`/`AS_NEEDED(...)`.
- `client::linker_script::tests::rejects_elf_archive_and_unsupported_directives` — rejects `\x7fELF`, `!<arch>\n`, `!<thin>\n`, non-UTF-8 bytes, comment-only / `OUTPUT_FORMAT`-only (`NotALinkerScript`), `SECTIONS { ... }`, `INCLUDE foo.ld`, `SEARCH_DIR(/usr/lib)`, top-level `AS_NEEDED(...)`, bare `"-l"`/`"-l:"`, unknown `-foo` flag, `AS_NEEDED` nesting depth `> 16`, unclosed comments/parens, and oversized buffers; also verifies quoted `"-lfoo"` parses as `ScriptItem::File("-lfoo")`.

**Done when:**
- On `precision-5770-vm`:
  - `cargo test --lib client::linker_script::tests` passes.
  - `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

**Commit:** `feat(m6d-1a): implement GNU linker script parser and sysroot-rooted rewriter`

---

## Phase 6d-1a.3 — Client Base Sysroot `TreeBundle` Builder (`src/client/sysroot.rs`)

**Goal:** Build the deterministic Client Base Sysroot `TreeBundle` (`metadata.json`, `crt/`, `lib/`) from the Linux host's CRT objects, compiler runtime archives, and standard C runtime libraries (synthesizing ELF64 stubs, rewriting GNU linker scripts to `=/lib/...`, and capturing `.a` archives verbatim), verified live by unpacking read-only and linking & running a real binary via `rust-lld --sysroot=...`.

**Edit:**
- `src/client/sysroot.rs` (new)
- `src/client/mod.rs`

**Contracts:**

1. `src/client/mod.rs`: add `pub mod sysroot;`.

2. `src/client/sysroot.rs` public types & functions:
```rust
pub const SYSROOT_METADATA_REL_PATH: &str = "metadata.json";
pub const SYSROOT_METADATA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SysrootMetadata {
    pub version: u32,
    pub target_triple: String,
    pub client_glibc: (u32, u32),
    pub pt_interp: String,
    pub has_pie_crt: bool,
    pub has_non_pie_crt: bool,
}

#[derive(Debug, Clone)]
pub struct BaseSysrootBundle {
    pub digest: String,
    pub bytes: Vec<u8>,
    /// Exact encoded `TreeBundle` length (`bytes.len() as u64`).
    pub byte_len: u64,
    pub metadata: SysrootMetadata,
}

pub const MAX_SYSROOT_METADATA_BYTES: usize = 64 * 1024;

/// Parses and strictly validates `SysrootMetadata` from `<sandbox>/sysroot/metadata.json`
/// (executed on workers against untrusted client `TreeBundle`s in Milestone 6d-1b!):
/// 1. Check `std::fs::symlink_metadata(&path)`: reject symlinks, non-regular files, and
///    sizes `> MAX_SYSROOT_METADATA_BYTES` (64 KiB).
/// 2. Deserialize JSON and validate:
///    - `version == SYSROOT_METADATA_VERSION` (`1`),
///    - `crate::worker::toolchain::validate_toolchain_spec(&target_triple)` returns `true`,
///    - `client_glibc.0 >= 2`,
///    - `pt_interp` is non-empty, `<= 256` bytes, starts with `'/'`, contains no NUL, ASCII
///      whitespace, control chars, or `".."` path components,
///    - `has_pie_crt == true`.
pub fn load_sysroot_metadata(sysroot_dir: &Path) -> anyhow::Result<SysrootMetadata>;

/// Probes the local Linux glibc host and synthesizes a deterministic, job-path-independent
/// Client Base Sysroot `TreeBundle` (~100 KiB – 3 MiB uncompressed, ~50–500 KiB zstd).
/// Validates `target_triple` via `crate::worker::toolchain::validate_toolchain_spec`.
/// Returns `Err` on non-Linux / musl hosts or if required PIE CRT objects / `libc` / `PT_INTERP`
/// cannot be resolved cleanly.
pub fn build_client_base_sysroot(target_triple: &str) -> anyhow::Result<BaseSysrootBundle>;
```

3. Exact capture contract inside `build_client_base_sysroot(target_triple)` (gate Linux-only `use` imports and private helpers under `#[cfg(target_os = "linux")]` so non-Linux builds pass `clippy --all-targets -- -D warnings` with 0 `unused_imports` / `dead_code` warnings!):
- Validate `anyhow::ensure!(crate::worker::toolchain::validate_toolchain_spec(target_triple), "invalid target_triple: {target_triple:?}");`.
- `#[cfg(not(target_os = "linux"))]`: return `Err(anyhow::anyhow!("client virtual sysroot is only supported on Linux glibc hosts"))`.
- `#[cfg(target_os = "linux")]`:
  1. **Glibc & `PT_INTERP`:**
     - `let glibc = crate::worker::toolchain::detect_glibc_version().ok_or_else(|| anyhow!("client glibc version unavailable"))?;`
     - `let exe_bytes = std::fs::read(std::env::current_exe()?)?;`
     - `let pt_interp = crate::elf_stub::parse_elf64_pt_interp(&exe_bytes)?;`
  2. **Search directories from host `cc`:**
     - Run `cc -print-search-dirs` with `.env("LC_ALL", "C").env("LANG", "C").stdin(Stdio::null())` (ensuring `libraries: =` is never localized on non-English locales like `fr_FR.UTF-8`!), verify `out.status.success()`, and parse `libraries: =dir1:dir2:...` into `cc_lib_dirs: Vec<PathBuf>` (filtering to existing directories).
     - Helper `cc_print_file_name(name: &str) -> Option<PathBuf>`: runs `cc -print-file-name=<name>` with `.env("LC_ALL", "C").env("LANG", "C").stdin(Stdio::null())`, checks `out.status.success()`, and returns `Some(path)` iff `trimmed != name && path.is_absolute() && path.is_file()` (preventing CWD-shadowing when `cc` echoes `<name>` unchanged!).
     - Helper `resolve_lib_file(raw: &str, script_dir: Option<&Path>, cc_lib_dirs: &[PathBuf]) -> Option<PathBuf>`:
       - Strip any leading `'='` (`let raw = raw.strip_prefix('=').unwrap_or(raw);`) in case a host script uses `=/...`.
       - If `Path::new(raw).is_absolute()`: check `is_file()` (do NOT `canonicalize` here so symlinks like `libc.so.6 -> libc-2.31.so` keep clean `=/lib/libc.so.6` script basenames; canonicalize only inside `capture_library_file` for the `visited` dedup key!).
       - Else check `script_dir.map(|d| d.join(raw))`, then `cc_print_file_name(raw)`, then each `dir.join(raw)` in `cc_lib_dirs`.
  3. **CRT objects (`crt/<name>`):**
     - Required PIE CRT objects: `["Scrt1.o", "crti.o", "crtn.o", "crtbeginS.o", "crtendS.o"]` — fail with error if any is missing!
     - Optional non-PIE CRT objects: `["crt1.o", "crtbegin.o", "crtend.o"]` — include if all 3 exist (`has_non_pie_crt = true`, else `false`).
  4. **Compiler runtime archives (`lib/<name>`):**
     - Capture via shared static-archive validator (or `capture_library_file`) if present via `cc_print_file_name`: `libgcc.a`, `libgcc_eh.a`, `libc_nonshared.a` — validating `bytes.starts_with(b"!<arch>\n")` and rejecting `!<thin>\n` thin archives so host paths can never leak into the bundle!
  5. **Standard C runtime libraries (`lib/...`):**
     - Target set: `["c", "m", "pthread", "dl", "rt", "util", "gcc_s"]` (with `mvec` pulled in automatically when referenced by `libm.so`!).
     - Recursive helper `capture_library_file(path: &Path, entry_basename: &str, ...)`:
       - Deduplicates by `(canonical_path, entry_basename)` + tracks recursion depth cap (`<= 8`) to prevent cycles.
       - Reads file bytes (following symlinks via `std::fs::read(path)`):
         - **Case A — GNU linker script (`looks_like_gnu_linker_script(&bytes)`):**
           - Parse with `parse_gnu_linker_script(&bytes)`.
           - Rewrite with `rewrite_gnu_linker_script`:
             - For each `ScriptItem::File(ref_path)`: resolve via `resolve_lib_file(ref_path, path.parent(), &cc_lib_dirs)`, extract its filename basename `ref_base`, recursively call `capture_library_file(&resolved, &ref_base, ...)`, and emit `format!("=/lib/{ref_base}")`!
             - For each `ScriptItem::LibFlag(flag)` (e.g. `"-lgcc"`): keep `flag.to_string()` (since `libgcc.a` is already in `lib/`!).
           - Store rewritten UTF-8 script at `lib/<entry_basename>`.
         - **Case B — ELF64 shared object (`crate::elf::is_elf_bytes(&bytes)`):**
           - Synthesize stub via `crate::elf_stub::synthesize_elf64_stub(&bytes, entry_basename)`.
           - Validate `stub.soname` is a single safe filename component (non-empty, no `'/'` or `'\0'`, not `"."` or `".."`).
           - Store stub bytes at `lib/<stub.soname>` (regular non-exec file).
           - If `entry_basename != stub.soname`: also add a relative symlink `lib/<entry_basename>` -> `<stub.soname>` (`TreeEntryKind::Symlink { target: stub.soname }`, 100% valid inside `TreeBundle`!).
         - **Case C — Static archive (`bytes.starts_with(b"!<arch>\n")` or `bytes.starts_with(b"!<thin>\n")`):**
           - Reject thin archives (`bytes.starts_with(b"!<thin>\n")`) with error so host paths aren't leaked; store regular `!<arch>\n` bytes verbatim at `lib/<entry_basename>`.
         - **Other:** return `Err(...)`.
     - For each lib in `["c", "m", "pthread", "dl", "rt", "util", "gcc_s"]`:
       - Try `cc_print_file_name(&format!("lib{lib}.so"))` -> capture via `capture_library_file(&path, &format!("lib{lib}.so"), ...)`.
       - If `lib == "c"` and `libc.so` was not found: return `Err(...)` (do NOT fall back to static `libc.a`; virtual sysroot is dynamic glibc only!).
       - Else if `lib != "c"` and `lib{lib}.so` was not found: try `cc_print_file_name(&format!("lib{lib}.a"))` -> capture via `capture_library_file(&path, &format!("lib{lib}.a"), ...)` so thin-archive rejection is enforced (covers glibc >= 2.34 merged `libpthread.a`/`libdl.a`/`librt.a`/`libutil.a`!).
  6. **Manifest & deterministic packing:**
     - Build `SysrootMetadata` and add `metadata.json` (`serde_json::to_vec_pretty`) to `entries`.
     - Deduplicate `entries` by `rel_path`, checking full `TreeEntryKind` equality (erroring on any conflicting `TreeEntryKind` for the same `rel_path`), pack via `crate::tree_bundle::encode_tree_bundle(&mut entries)`, set `byte_len = bytes.len() as u64`, compute `digest = blake3::hash(&bytes).to_hex().to_string()`, and return `BaseSysrootBundle`.

**Steps:**
1. Export `pub mod sysroot;` in `src/client/mod.rs`.
2. Implement `SysrootMetadata`, `BaseSysrootBundle`, `load_sysroot_metadata`, and `build_client_base_sysroot` in `src/client/sysroot.rs`, plus unit tests.

**Tests:**
- `client::sysroot::tests::load_sysroot_metadata_validates_fields_and_rejects_malformed` — tests valid `metadata.json` roundtrip, plus rejecting missing file, malformed JSON, symlink `metadata.json`, oversized (`> 64 KiB`), wrong `version`, invalid `target_triple`, `client_glibc.0 < 2`, empty/relative/whitespace/`..` `pt_interp`, and `has_pie_crt == false`.
- `client::sysroot::tests::build_base_sysroot_is_deterministic_valid_and_links_runnable_binary_with_lld` (`#[cfg(all(target_os = "linux", target_env = "gnu"))]`):
  - Calls `build_client_base_sysroot(target_triple)` twice and asserts **identical `digest` and `bytes`** (`byte_len == bytes.len() as u64`)!
  - Unpacks `bundle.bytes` into a subdir `let unpacked = tempdir.path().join("sysroot");` via `crate::tree_bundle::unpack_to_readonly_dir` protected by a RAII drop guard that restores `0o700` permissions top-down even on assertion failure, calls `load_sysroot_metadata`, verifies `let host_glibc = detect_glibc_version().unwrap(); assert_eq!(meta.client_glibc, (host_glibc.major, host_glibc.minor));`, `pt_interp` non-empty, `has_pie_crt == true`, `crt/Scrt1.o`, `lib/libc.so` (asserts rewritten script contains `"=/lib/"` and NO `"/usr/"` or `"/lib64/"`!), `lib/libc.so.6` (is a tiny stub with `assert!(crate::elf::parse_dt_needed(&bytes).unwrap().is_empty())`!), and `lib/libm.so` present!
  - Locates `rust-lld` via `<rustc --print sysroot>/lib/rustlib/<host_triple>/bin/rust-lld` (using `parse_rustc_vv`, falling back to `gcc-ld/ld.lld` or `ld.lld` on `PATH`; pass `-flavor gnu` **only** when the resolved binary basename is `rust-lld`, omitting it for `ld.lld`!).
  - Compiles a real PIE `.o` referencing `printf`, `environ`, `volatile double x = 9.0; double r = sqrt(x);`, and `pthread_self()`, links it with `lld` (`-flavor gnu` if `rust-lld`) `--sysroot=<unpacked> -pie --dynamic-linker=<pt_interp> -L <unpacked>/lib <unpacked>/crt/Scrt1.o <unpacked>/crt/crti.o <unpacked>/crt/crtbeginS.o <obj.o> -lc -lm -lpthread -lgcc_s <unpacked>/crt/crtendS.o <unpacked>/crt/crtn.o -o <out_bin>` (ZERO host `/usr/lib` paths!), and **executes `<out_bin>`** verifying exit `0` and expected stdout! If `meta.has_non_pie_crt`, also compiles a non-PIE `.o` (`cc -c -fno-pie`), links it with `crt1.o`/`crtbegin.o`/`crtend.o` (without `-pie`) to exercise `R_X86_64_COPY` on `environ`, and executes it verifying exit `0` and expected stdout!
  - *(Gate Linux-only test helpers under `#[cfg(all(target_os = "linux", target_env = "gnu"))]` so non-Linux builds stay clippy-clean.)*

**Done when:**
- On `precision-5770-vm`:
  - `cargo test --lib client::sysroot::tests` passes (including live `rust-lld --sysroot=...` linking and executing the binary!).
  - `cargo clippy --all-targets -- -D warnings` passes with 0 warnings.

**Commit:** `feat(m6d-1a): implement deterministic client base sysroot TreeBundle builder`
