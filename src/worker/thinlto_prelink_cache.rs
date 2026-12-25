use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::cas::{CasBlobKey, CasStore, PinGuard};
use crate::worker::rlib_unpack::{
    HostStagePathRoots, ResolvedSandboxFile, resolve_sandbox_arg_to_host_file,
};
use crate::worker::safe_fs;

pub const PRELINK_CACHE_SCHEMA_VERSION: &str = "thinlto_prelink_v9";
const PRELINK_CACHE_DIR_NAME: &str = "thinlto_prelink";
const PRELINK_UNIVERSE_MAGIC: &[u8; 20] = b"SHARDC_PRELINK_U_V3\0";
const MAX_GUARD_WITNESSES: usize = 8;
const MAX_GUARDED_MEMBERS: usize = 65_536;
const MAX_UNIVERSE_HASH_COUNT: usize = 16_777_216;
const MAX_PRELINK_CACHE_ENTRIES: usize = 32;
const MAX_CACHED_UPSTREAM_UNIVERSES: usize = 64;
const MAX_CACHED_DIGEST_SYM_HASHES: usize = 4_096;
const MAX_ELF_SECTION_TABLE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_ELF_SYMTAB_BYTES: u64 = 256 * 1024 * 1024;
const MAX_LINKER_SCRIPT_BYTES: u64 = 64 * 1024;
const MAX_LINKER_SCRIPT_DEPTH: usize = 4;
const MAX_LINKER_SCRIPT_VISITS: usize = 64;
const MAX_BITCODE_ABBREVS: usize = 65_536;
const MAX_BITCODE_ABBREV_OPS: usize = 65_536;
const PRELINK_CAS_PIN_GRACE: Duration = Duration::from_secs(3600);
const PRELINK_PARALLEL_THREADS: usize = 8;
const MAX_AR_SYMTAB_BYTES: u64 = 128 * 1024 * 1024;
const MAX_PRELINK_MISS_WIRE_DIAG_BYTES: usize = 36;
const MAX_PRELINK_MISS_DETAIL_DIAG_BYTES: usize = 256;

const ELF_MAGIC: [u8; 4] = *b"\x7fELF";
const AR_MAGIC: [u8; 8] = *b"!<arch>\n";
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const ET_REL: u16 = 1;
const SHT_SYMTAB: u32 = 2;
const SHN_UNDEF: u16 = 0;
const SHN_COMMON: u16 = 0xfff2;
const SHN_XINDEX: u16 = 0xffff;
const STB_LOCAL: u8 = 0;
const STB_GLOBAL: u8 = 1;
const STB_WEAK: u8 = 2;
const STB_GNU_UNIQUE: u8 = 10;

const LLVM_BITCODE_STRTAB_BLOCK_ID: u64 = 23;
const LLVM_BITCODE_SYMTAB_BLOCK_ID: u64 = 25;
const LLVM_SYMTAB_BLOB_CODE: u64 = 1;
const LLVM_STRTAB_BLOB_CODE: u64 = 1;
const LLVM_IRSYMTAB_HEADER_BYTES: usize = 76;
const LLVM_IRSYMTAB_COMDAT_ENTRY_BYTES: usize = 12; // Name(u32, u32), SelectionKind(u32)
const LLVM_IRSYMTAB_SYMBOL_ENTRY_BYTES: usize = 24; // Name(u32, u32), IRName(u32, u32), ComdatIdx(u32), Flags(u32)
const IRSYMTAB_FB_UNDEFINED: u32 = 1 << 3;
const IRSYMTAB_FB_WEAK: u32 = 1 << 4;
const IRSYMTAB_FB_USED: u32 = 1 << 7;
const IRSYMTAB_FB_GLOBAL: u32 = 1 << 10;
const IRSYMTAB_FB_FORMAT_SPECIFIC: u32 = 1 << 11;
const MAX_BC_STRTAB_BYTES: usize = 256 * 1024 * 1024;
const MAX_BC_SYMTAB_BYTES: usize = 128 * 1024 * 1024;
const SHT_DYNSYM: u32 = 11;
const SHT_GROUP: u32 = 17;
const ET_DYN: u16 = 3;
const SHF_COMPRESSED: u64 = 0x800;
const STT_SECTION: u8 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrelinkLookupMissReason {
    NoUpstreamEntry,
    UniverseCorruptOrMissing,
    InterfaceChanged,
    CasObjectEvicted,
    ValidationFailed,
}

impl PrelinkLookupMissReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoUpstreamEntry => "miss_no_upstream_entry",
            Self::UniverseCorruptOrMissing => "miss_universe_corrupt",
            Self::InterfaceChanged => "miss_interface_changed",
            Self::CasObjectEvicted => "miss_cas_evicted",
            Self::ValidationFailed => "miss_validation_failed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrelinkMissDiag {
    /// Ultra-compact pure-ASCII summary (`<= 36` bytes) safe to embed in `prelink_miss_reason`
    /// ahead of `|shardc-thin-link|<stats>` without exceeding `scrub_dtlto_ascii_128`.
    pub wire_summary: String,
    /// Detailed pure-ASCII summary (`<= 256` bytes) logged at `tracing::info!` on the worker.
    pub detail: String,
}

#[derive(Debug, Clone, Default)]
struct PrelinkInterfaceSnapshot {
    /// Sorted, deduplicated `(name, tag_char)` for matched `undef_syms`, where `tag_char` is `'a'`
    /// (`u_undef_always`), `'v'` (`vis != 0`), `'f'` (`fallback_guarded`), or `'s'` (`__start_`/`__stop_`).
    undef_syms: Vec<(String, char)>,
    /// Sorted, deduplicated matched `def_syms` names.
    def_syms: Vec<String>,
    /// Sorted, deduplicated matched `comdat_groups` names.
    comdat_groups: Vec<String>,
}

fn decode_bitcode_char6(v: u64) -> Option<u8> {
    match v {
        0..=25 => Some(b'a' + v as u8),
        26..=51 => Some(b'A' + (v - 26) as u8),
        52..=61 => Some(b'0' + (v - 52) as u8),
        62 => Some(b'.'),
        63 => Some(b'_'),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfRelSymbols {
    /// Sorted, deduplicated `(name, binding, visibility)` for `STB_GLOBAL | STB_WEAK | STB_GNU_UNIQUE` undefined symbols.
    pub undef_syms: Vec<(String, u8, u8)>,
    /// Sorted, deduplicated `(name, binding, visibility, is_common, common_size)` for `STB_GLOBAL | STB_WEAK | STB_GNU_UNIQUE` defined symbols.
    pub defined_syms: Vec<(String, u8, u8, bool, u64)>,
    /// 128-bit BLAKE3 hashes of all non-empty symbol names in `.symtab` (including `STB_LOCAL`).
    pub all_sym_hashes: Vec<[u8; 16]>,
    /// Sorted, deduplicated `SHT_GROUP` COMDAT signature names.
    pub comdat_groups: Vec<String>,
}

pub fn sym_name_hash128(name: &str) -> [u8; 16] {
    sym_bytes_hash128(name.as_bytes())
}

fn sym_bytes_hash128(bytes: &[u8]) -> [u8; 16] {
    let h = blake3::hash(bytes);
    let mut out = [0u8; 16];
    out.copy_from_slice(&h.as_bytes()[..16]);
    out
}

fn push_sym_bytes_and_base_hash(out: &mut Vec<[u8; 16]>, bytes: &[u8]) {
    if bytes.is_empty() {
        return;
    }
    out.push(sym_bytes_hash128(bytes));
    if let Some(pos) = bytes.iter().position(|&b| b == b'@')
        && pos > 0
    {
        out.push(sym_bytes_hash128(&bytes[..pos]));
    }
}

fn push_sym_and_base_hash(out: &mut Vec<[u8; 16]>, name: &str) {
    push_sym_bytes_and_base_hash(out, name.as_bytes());
}

fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(buf[off..off + 2].try_into().expect("slice len 2"))
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(buf[off..off + 4].try_into().expect("slice len 4"))
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(buf[off..off + 8].try_into().expect("slice len 8"))
}

fn read_exact_at_file(file: &mut File, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(buf)
}

fn read_exact_at_slice(
    file: &mut File,
    base_off: u64,
    slice_len: u64,
    rel_off: u64,
    buf: &mut [u8],
) -> std::io::Result<bool> {
    let Some(end) = rel_off.checked_add(buf.len() as u64) else {
        return Ok(false);
    };
    if end > slice_len {
        return Ok(false);
    }
    let Some(abs_off) = base_off.checked_add(rel_off) else {
        return Ok(false);
    };
    if !buf.is_empty() {
        read_exact_at_file(file, abs_off, buf)?;
    }
    Ok(true)
}

fn cstr_at(table: &[u8], offset: usize) -> Option<&str> {
    let tail = table.get(offset..)?;
    let nul = tail.iter().position(|&b| b == 0)?;
    std::str::from_utf8(&tail[..nul]).ok()
}

struct Elf64Headers {
    e_type: u16,
    e_shnum: u64,
    e_shstrndx: u32,
    e_shentsize: u64,
    sh_buf: Vec<u8>,
}

impl Elf64Headers {
    fn parse(file: &mut File, base_off: u64, slice_len: u64) -> std::io::Result<Option<Self>> {
        if slice_len < 64 {
            return Ok(None);
        }
        let mut ehdr = [0u8; 64];
        if !read_exact_at_slice(file, base_off, slice_len, 0, &mut ehdr)? {
            return Ok(None);
        }
        if ehdr[0..4] != ELF_MAGIC || ehdr[4] != ELFCLASS64 || ehdr[5] != ELFDATA2LSB {
            return Ok(None);
        }
        let e_type = read_u16_le(&ehdr, 16);
        let e_shoff = read_u64_le(&ehdr, 40);
        let e_shentsize = read_u16_le(&ehdr, 58) as u64;
        let e_shnum_raw = read_u16_le(&ehdr, 60);
        let e_shstrndx_raw = read_u16_le(&ehdr, 62);

        if e_shoff == 0 || e_shentsize < 64 {
            return Ok(None);
        }

        let mut sh0 = [0u8; 64];
        if !read_exact_at_slice(file, base_off, slice_len, e_shoff, &mut sh0)? {
            return Ok(None);
        }

        let e_shnum: u64 = if e_shnum_raw == 0 {
            read_u64_le(&sh0, 32)
        } else {
            u64::from(e_shnum_raw)
        };
        let e_shstrndx: u32 = if e_shstrndx_raw == SHN_XINDEX {
            read_u32_le(&sh0, 40)
        } else {
            u32::from(e_shstrndx_raw)
        };

        let Some(sh_table_bytes) = e_shnum.checked_mul(e_shentsize) else {
            return Ok(None);
        };
        if sh_table_bytes == 0 || sh_table_bytes > MAX_ELF_SECTION_TABLE_BYTES {
            return Ok(None);
        }
        let Ok(sh_table_len) = usize::try_from(sh_table_bytes) else {
            return Ok(None);
        };
        let mut sh_buf = vec![0u8; sh_table_len];
        if !read_exact_at_slice(file, base_off, slice_len, e_shoff, &mut sh_buf)? {
            return Ok(None);
        }

        Ok(Some(Self {
            e_type,
            e_shnum,
            e_shstrndx,
            e_shentsize,
            sh_buf,
        }))
    }

    fn sh_entry(&self, idx: u64) -> Option<&[u8]> {
        if idx >= self.e_shnum {
            return None;
        }
        let start = usize::try_from(idx.checked_mul(self.e_shentsize)?).ok()?;
        let end = start.checked_add(64)?;
        self.sh_buf.get(start..end)
    }

    fn read_section_bytes(
        &self,
        file: &mut File,
        base_off: u64,
        slice_len: u64,
        hdr: &[u8],
        max_bytes: u64,
    ) -> std::io::Result<Option<Vec<u8>>> {
        let off = read_u64_le(hdr, 24);
        let size = read_u64_le(hdr, 32);
        if size > max_bytes {
            return Ok(None);
        }
        let Ok(size_usize) = usize::try_from(size) else {
            return Ok(None);
        };
        let mut buf = vec![0u8; size_usize];
        if !read_exact_at_slice(file, base_off, slice_len, off, &mut buf)? {
            return Ok(None);
        }
        Ok(Some(buf))
    }

    fn read_shstrtab(
        &self,
        file: &mut File,
        base_off: u64,
        slice_len: u64,
    ) -> std::io::Result<Option<Vec<u8>>> {
        if self.e_shstrndx == 0 || u64::from(self.e_shstrndx) >= self.e_shnum {
            return Ok(None);
        }
        let Some(shstr_hdr) = self.sh_entry(u64::from(self.e_shstrndx)) else {
            return Ok(None);
        };
        self.read_section_bytes(file, base_off, slice_len, shstr_hdr, MAX_ELF_SECTION_TABLE_BYTES)
    }
}

struct ElfSymtabData {
    sym_buf: Vec<u8>,
    stride: usize,
    str_buf: Vec<u8>,
}

fn load_elf_symtab_section(
    elf: &Elf64Headers,
    file: &mut File,
    base_off: u64,
    slice_len: u64,
    hdr: &[u8],
) -> std::io::Result<Option<ElfSymtabData>> {
    let sym_size = read_u64_le(hdr, 32);
    let strtab_idx = read_u32_le(hdr, 40);
    let sym_entsize = read_u64_le(hdr, 56);
    if sym_entsize < 24 || sym_size % sym_entsize != 0 {
        return Ok(None);
    }
    let Ok(stride) = usize::try_from(sym_entsize) else {
        return Ok(None);
    };
    let Some(sym_buf) =
        elf.read_section_bytes(file, base_off, slice_len, hdr, MAX_ELF_SYMTAB_BYTES)?
    else {
        return Ok(None);
    };
    let Some(str_hdr) = elf.sh_entry(u64::from(strtab_idx)) else {
        return Ok(None);
    };
    let Some(str_buf) =
        elf.read_section_bytes(file, base_off, slice_len, str_hdr, MAX_ELF_SYMTAB_BYTES)?
    else {
        return Ok(None);
    };
    Ok(Some(ElfSymtabData {
        sym_buf,
        stride,
        str_buf,
    }))
}

fn resolve_sht_group_signature<'a>(
    elf: &Elf64Headers,
    shstrtab: &'a [u8],
    symtabs: &'a HashMap<u32, ElfSymtabData>,
    hdr: &[u8],
) -> Option<(&'a str, u8, u8)> {
    let symtab_idx = read_u32_le(hdr, 40);
    let sym_idx = read_u32_le(hdr, 44);
    let sym_data = symtabs.get(&symtab_idx)?;
    if sym_idx == 0 {
        return None;
    }
    let count = sym_data.sym_buf.len() / sym_data.stride;
    let sym_idx_usize = usize::try_from(sym_idx).ok()?;
    if sym_idx_usize >= count {
        return None;
    }
    let base = sym_idx_usize * sym_data.stride;
    let st_name = read_u32_le(&sym_data.sym_buf, base) as usize;
    let st_info = sym_data.sym_buf[base + 4];
    let st_other = sym_data.sym_buf[base + 5];
    let st_shndx = read_u16_le(&sym_data.sym_buf, base + 6);
    let binding = st_info >> 4;
    let st_type = st_info & 0xf;
    let visibility = st_other & 0x3;

    let sig_name = if st_type == STT_SECTION {
        if st_shndx == SHN_UNDEF || st_shndx >= 0xff00 || u64::from(st_shndx) >= elf.e_shnum {
            return None;
        }
        let target_hdr = elf.sh_entry(u64::from(st_shndx))?;
        let name_off = read_u32_le(target_hdr, 0) as usize;
        cstr_at(shstrtab, name_off)?
    } else if st_name == 0 {
        ""
    } else {
        cstr_at(&sym_data.str_buf, st_name)?
    };
    Some((sig_name, binding, visibility))
}

/// Parses an ELF64 little-endian `ET_REL` object file's `.symtab` + `.strtab`.
///
/// Returns `Ok(None)` if the file is not ELF64 LE `ET_REL`, contains an `.llvmbc` or `.llvm.lto`
/// section (so bitcode / fat-LTO objects are never misclassified as native `.o`s), or has
/// malformed/oversized tables.
pub fn extract_elf64_rel_symbols(
    path: &Path,
    collect_all_hashes: bool,
) -> std::io::Result<Option<ElfRelSymbols>> {
    let file = File::open(path)?;
    extract_elf64_rel_symbols_from_file(file, collect_all_hashes)
}

fn extract_elf64_rel_symbols_from_file(
    mut file: File,
    collect_all_hashes: bool,
) -> std::io::Result<Option<ElfRelSymbols>> {
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Ok(None);
    }
    let file_len = meta.len();
    let Some(elf) = Elf64Headers::parse(&mut file, 0, file_len)? else {
        return Ok(None);
    };
    if elf.e_type != ET_REL {
        return Ok(None);
    }

    // Inspect section names to reject any `.llvmbc` embedded-bitcode object (fail closed if
    // `.shstrtab` is missing or out of bounds).
    let Some(shstrtab) = elf.read_shstrtab(&mut file, 0, file_len)? else {
        return Ok(None);
    };
    for idx in 0..elf.e_shnum {
        let Some(hdr) = elf.sh_entry(idx) else {
            return Ok(None);
        };
        let name_off = read_u32_le(hdr, 0) as usize;
        let Some(sec_name) = cstr_at(&shstrtab, name_off) else {
            return Ok(None);
        };
        if sec_name == ".llvmbc"
            || sec_name == ".llvm.lto"
            || sec_name.starts_with(".llvm.lto.")
        {
            return Ok(None);
        }
    }

    let mut undef_syms: Vec<(String, u8, u8)> = Vec::new();
    let mut defined_syms: Vec<(String, u8, u8, bool, u64)> = Vec::new();
    let mut all_sym_hashes: Vec<[u8; 16]> = Vec::new();
    let mut symtabs: HashMap<u32, ElfSymtabData> = HashMap::new();

    for idx in 0..elf.e_shnum {
        let Some(hdr) = elf.sh_entry(idx) else {
            return Ok(None);
        };
        if read_u32_le(hdr, 4) != SHT_SYMTAB {
            continue;
        }
        let Some(sym_data) = load_elf_symtab_section(&elf, &mut file, 0, file_len, hdr)? else {
            return Ok(None);
        };

        let count = sym_data.sym_buf.len() / sym_data.stride;
        for s_idx in 0..count {
            let base = s_idx * sym_data.stride;
            let st_name = read_u32_le(&sym_data.sym_buf, base) as usize;
            if st_name == 0 {
                continue;
            }
            let Some(name) = cstr_at(&sym_data.str_buf, st_name) else {
                return Ok(None);
            };
            if name.is_empty() {
                continue;
            }
            if collect_all_hashes {
                all_sym_hashes.push(sym_name_hash128(name));
            }
            let st_info = sym_data.sym_buf[base + 4];
            let st_other = sym_data.sym_buf[base + 5];
            let st_shndx = read_u16_le(&sym_data.sym_buf, base + 6);
            let binding = st_info >> 4;
            if binding == STB_LOCAL {
                continue;
            }
            if !matches!(binding, STB_GLOBAL | STB_WEAK | STB_GNU_UNIQUE) {
                return Ok(None);
            }
            let visibility = st_other & 0x3;
            if st_shndx == SHN_UNDEF {
                undef_syms.push((name.to_string(), binding, visibility));
            } else {
                let is_common = st_shndx == SHN_COMMON;
                let common_size = if is_common {
                    read_u64_le(&sym_data.sym_buf, base + 16)
                } else {
                    0
                };
                defined_syms.push((name.to_string(), binding, visibility, is_common, common_size));
            }
        }
        symtabs.insert(idx as u32, sym_data);
    }

    let mut comdat_groups: Vec<String> = Vec::new();
    for idx in 0..elf.e_shnum {
        let Some(hdr) = elf.sh_entry(idx) else {
            return Ok(None);
        };
        if read_u32_le(hdr, 4) != SHT_GROUP {
            continue;
        }
        let Some((sig_name, _binding, _visibility)) =
            resolve_sht_group_signature(&elf, &shstrtab, &symtabs, hdr)
        else {
            return Ok(None);
        };
        if !sig_name.is_empty() {
            comdat_groups.push(sig_name.to_string());
            if collect_all_hashes {
                all_sym_hashes.push(sym_name_hash128(sig_name));
            }
        }
    }

    undef_syms.sort_unstable();
    undef_syms.dedup();
    defined_syms.sort_unstable();
    defined_syms.dedup();
    comdat_groups.sort_unstable();
    comdat_groups.dedup();
    if collect_all_hashes {
        all_sym_hashes.sort_unstable();
        all_sym_hashes.dedup();
    }

    Ok(Some(ElfRelSymbols {
        undef_syms,
        defined_syms,
        all_sym_hashes,
        comdat_groups,
    }))
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NativeObjSyms {
    /// Sorted, deduplicated non-local (`STB_GLOBAL | STB_WEAK | STB_GNU_UNIQUE`) defined symbol hashes (full & base).
    pub def_hashes: Vec<[u8; 16]>,
    /// Sorted, deduplicated exact unversioned (`!contains('@')`) non-local defined symbol hashes
    /// (used as `trigger_syms` for `--start-lib` `NativeObj` so `@VER` defs never falsely trigger unversioned undefs).
    pub exact_def_hashes: Vec<[u8; 16]>,
    /// Sorted, deduplicated exact unversioned (`!contains('@')`) strong (`STB_GLOBAL`, `SHN_UNDEF`) undefined symbol hashes.
    pub strong_undef_hashes: Vec<[u8; 16]>,
    /// Sorted, deduplicated weak (`STB_WEAK`, `SHN_UNDEF`) undefined symbol hashes (full & base).
    pub weak_undef_hashes: Vec<[u8; 16]>,
    /// Sorted, deduplicated `SHT_GROUP` COMDAT signature hashes (full & base).
    pub comdat_hashes: Vec<[u8; 16]>,
    /// Sorted, deduplicated union of all non-local ELF symbols (full & base), COMDATs, and any embedded `.llvmbc` hashes (for `u_def`).
    pub all_sym_hashes: Vec<[u8; 16]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchiveMemberKind {
    Native(NativeObjSyms),
    Bitcode(BcSymRoles),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveMemberSyms {
    pub header_offset: u64,
    /// Sorted, deduplicated exact unversioned (`!contains('@')`) symbol hashes from the archive's
    /// `/` or `/SYM64/` symtab pointing to `header_offset`.
    pub symtab_hashes: Vec<[u8; 16]>,
    pub kind: ArchiveMemberKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamFileSyms {
    NativeObj(NativeObjSyms),
    SharedObj {
        /// Sorted, deduplicated non-local defined `.dynsym` symbol hashes (`st_shndx != SHN_UNDEF && binding != STB_LOCAL`).
        def_hashes: Vec<[u8; 16]>,
        /// Sorted, deduplicated union of all non-empty `.dynsym` symbol hashes (for `u_def`).
        all_sym_hashes: Vec<[u8; 16]>,
    },
    Bitcode(BcSymRoles),
    Archive {
        members: Vec<ArchiveMemberSyms>,
    },
}

impl UpstreamFileSyms {
    pub fn all_sym_hashes(&self) -> Vec<[u8; 16]> {
        match self {
            Self::NativeObj(obj) => obj.all_sym_hashes.clone(),
            Self::SharedObj { all_sym_hashes, .. } => all_sym_hashes.clone(),
            Self::Bitcode(roles) => roles.all_sym_hashes(),
            Self::Archive { members } => {
                let mut merged = Vec::new();
                for m in members {
                    match &m.kind {
                        ArchiveMemberKind::Native(obj) => {
                            merged.extend_from_slice(&obj.all_sym_hashes);
                        }
                        ArchiveMemberKind::Bitcode(roles) => {
                            merged.extend(roles.all_sym_hashes());
                        }
                    }
                }
                merged.sort_unstable();
                merged.dedup();
                merged
            }
        }
    }
}

fn parse_ar_symtab<R: Read + Seek>(
    reader: &mut R,
    span: crate::worker::rlib_unpack::ArSymtabSpan,
) -> std::io::Result<Option<HashMap<u64, Vec<[u8; 16]>>>> {
    if span.payload_len == 0 {
        return Ok(Some(HashMap::new()));
    }
    if span.payload_len > MAX_AR_SYMTAB_BYTES {
        return Ok(None);
    }
    let Ok(buf_len) = usize::try_from(span.payload_len) else {
        return Ok(None);
    };
    let mut buf = vec![0u8; buf_len];
    reader.seek(SeekFrom::Start(span.payload_offset))?;
    reader.read_exact(&mut buf)?;

    let (offsets, strings_start) = match span.kind {
        crate::worker::rlib_unpack::ArSymtabKind::SysV32 => {
            if buf.len() < 4 {
                return Ok(None);
            }
            let count = u32::from_be_bytes(buf[0..4].try_into().expect("4 bytes")) as usize;
            let Some(offsets_bytes) = count.checked_mul(4) else {
                return Ok(None);
            };
            let Some(strings_start) = 4usize.checked_add(offsets_bytes) else {
                return Ok(None);
            };
            if strings_start > buf.len() {
                return Ok(None);
            }
            let mut offsets = Vec::with_capacity(count);
            for i in 0..count {
                let off = 4 + i * 4;
                offsets.push(u64::from(u32::from_be_bytes(
                    buf[off..off + 4].try_into().expect("4 bytes"),
                )));
            }
            (offsets, strings_start)
        }
        crate::worker::rlib_unpack::ArSymtabKind::Sym64 => {
            if buf.len() < 8 {
                return Ok(None);
            }
            let Ok(count) =
                usize::try_from(u64::from_be_bytes(buf[0..8].try_into().expect("8 bytes")))
            else {
                return Ok(None);
            };
            let Some(offsets_bytes) = count.checked_mul(8) else {
                return Ok(None);
            };
            let Some(strings_start) = 8usize.checked_add(offsets_bytes) else {
                return Ok(None);
            };
            if strings_start > buf.len() {
                return Ok(None);
            }
            let mut offsets = Vec::with_capacity(count);
            for i in 0..count {
                let off = 8 + i * 8;
                offsets.push(u64::from_be_bytes(
                    buf[off..off + 8].try_into().expect("8 bytes"),
                ));
            }
            (offsets, strings_start)
        }
    };

    let mut by_offset: HashMap<u64, Vec<[u8; 16]>> = HashMap::new();
    let mut pos = strings_start;
    for off in offsets {
        let Some(tail) = buf.get(pos..) else {
            return Ok(None);
        };
        let Some(nul_rel) = tail.iter().position(|&b| b == 0) else {
            return Ok(None);
        };
        let name_bytes = &tail[..nul_rel];
        pos += nul_rel + 1;
        if !name_bytes.is_empty() && !name_bytes.contains(&b'@') {
            by_offset
                .entry(off)
                .or_default()
                .push(sym_bytes_hash128(name_bytes));
        }
    }
    for syms in by_offset.values_mut() {
        syms.sort_unstable();
        syms.dedup();
    }
    Ok(Some(by_offset))
}

fn extract_upstream_elf_syms(
    file: &mut File,
    base_off: u64,
    slice_len: u64,
) -> std::io::Result<Option<UpstreamFileSyms>> {
    let Some(elf) = Elf64Headers::parse(file, base_off, slice_len)? else {
        return Ok(None);
    };
    match elf.e_type {
        ET_REL => {
            let Some(shstrtab) = elf.read_shstrtab(file, base_off, slice_len)? else {
                return Ok(None);
            };
            let mut obj = NativeObjSyms::default();
            let mut symtabs: HashMap<u32, ElfSymtabData> = HashMap::new();
            for idx in 0..elf.e_shnum {
                let Some(hdr) = elf.sh_entry(idx) else {
                    return Ok(None);
                };
                let name_off = read_u32_le(hdr, 0) as usize;
                let Some(sec_name) = cstr_at(&shstrtab, name_off) else {
                    return Ok(None);
                };
                if sec_name == ".llvmbc"
                    || sec_name == ".llvm.lto"
                    || sec_name.starts_with(".llvm.lto.")
                {
                    let sh_flags = read_u64_le(hdr, 8);
                    let sh_offset = read_u64_le(hdr, 24);
                    let sh_size = read_u64_le(hdr, 32);
                    if sh_size == 0 {
                        continue;
                    }
                    if (sh_flags & SHF_COMPRESSED) != 0 {
                        return Ok(None);
                    }
                    if sh_offset
                        .checked_add(sh_size)
                        .is_none_or(|end| end > slice_len)
                    {
                        return Ok(None);
                    }
                    let Some(abs_off) = base_off.checked_add(sh_offset) else {
                        return Ok(None);
                    };
                    let bc_res = scan_bc_summary_and_irsymtab(&mut *file, abs_off, sh_size);
                    let Some(bc_syms) = bc_res.sym_hashes() else {
                        return Ok(None);
                    };
                    obj.all_sym_hashes.extend(bc_syms);
                    continue;
                }
                if read_u32_le(hdr, 4) != SHT_SYMTAB {
                    continue;
                }
                let Some(sym_data) =
                    load_elf_symtab_section(&elf, file, base_off, slice_len, hdr)?
                else {
                    return Ok(None);
                };
                let count = sym_data.sym_buf.len() / sym_data.stride;
                for s_idx in 0..count {
                    let base = s_idx * sym_data.stride;
                    let st_name = read_u32_le(&sym_data.sym_buf, base) as usize;
                    if st_name == 0 {
                        continue;
                    }
                    let Some(name) = cstr_at(&sym_data.str_buf, st_name) else {
                        return Ok(None);
                    };
                    if name.is_empty() {
                        continue;
                    }
                    let binding = sym_data.sym_buf[base + 4] >> 4;
                    if binding != STB_LOCAL {
                        let st_shndx = read_u16_le(&sym_data.sym_buf, base + 6);
                        push_sym_and_base_hash(&mut obj.all_sym_hashes, name);
                        if st_shndx == SHN_UNDEF {
                            if binding == STB_GLOBAL && !name.contains('@') {
                                obj.strong_undef_hashes.push(sym_name_hash128(name));
                            } else if binding == STB_WEAK {
                                push_sym_and_base_hash(&mut obj.weak_undef_hashes, name);
                            }
                        } else {
                            push_sym_and_base_hash(&mut obj.def_hashes, name);
                            if matches!(binding, STB_GLOBAL | STB_WEAK | STB_GNU_UNIQUE)
                                && !name.contains('@')
                            {
                                obj.exact_def_hashes.push(sym_name_hash128(name));
                            }
                        }
                    }
                }
                symtabs.insert(idx as u32, sym_data);
            }
            for idx in 0..elf.e_shnum {
                let Some(hdr) = elf.sh_entry(idx) else {
                    return Ok(None);
                };
                if read_u32_le(hdr, 4) != SHT_GROUP {
                    continue;
                }
                let Some((sig_name, _binding, _visibility)) =
                    resolve_sht_group_signature(&elf, &shstrtab, &symtabs, hdr)
                else {
                    return Ok(None);
                };
                if !sig_name.is_empty() {
                    push_sym_and_base_hash(&mut obj.comdat_hashes, sig_name);
                    push_sym_and_base_hash(&mut obj.all_sym_hashes, sig_name);
                }
            }
            obj.def_hashes.sort_unstable();
            obj.def_hashes.dedup();
            obj.exact_def_hashes.sort_unstable();
            obj.exact_def_hashes.dedup();
            obj.strong_undef_hashes.sort_unstable();
            obj.strong_undef_hashes.dedup();
            obj.weak_undef_hashes.sort_unstable();
            obj.weak_undef_hashes.dedup();
            obj.comdat_hashes.sort_unstable();
            obj.comdat_hashes.dedup();
            obj.all_sym_hashes.sort_unstable();
            obj.all_sym_hashes.dedup();
            Ok(Some(UpstreamFileSyms::NativeObj(obj)))
        }
        ET_DYN => {
            let mut saw_dynsym = false;
            let mut def_hashes: Vec<[u8; 16]> = Vec::new();
            let mut all_sym_hashes: Vec<[u8; 16]> = Vec::new();
            for idx in 0..elf.e_shnum {
                let Some(hdr) = elf.sh_entry(idx) else {
                    return Ok(None);
                };
                if read_u32_le(hdr, 4) != SHT_DYNSYM {
                    continue;
                }
                saw_dynsym = true;
                let Some(sym_data) =
                    load_elf_symtab_section(&elf, file, base_off, slice_len, hdr)?
                else {
                    return Ok(None);
                };
                let count = sym_data.sym_buf.len() / sym_data.stride;
                for s_idx in 0..count {
                    let base = s_idx * sym_data.stride;
                    let st_name = read_u32_le(&sym_data.sym_buf, base) as usize;
                    if st_name == 0 {
                        continue;
                    }
                    let Some(name) = cstr_at(&sym_data.str_buf, st_name) else {
                        return Ok(None);
                    };
                    if !name.is_empty() {
                        push_sym_and_base_hash(&mut all_sym_hashes, name);
                        let binding = sym_data.sym_buf[base + 4] >> 4;
                        let st_shndx = read_u16_le(&sym_data.sym_buf, base + 6);
                        if st_shndx != SHN_UNDEF && binding != STB_LOCAL {
                            push_sym_and_base_hash(&mut def_hashes, name);
                        }
                    }
                }
            }
            if !saw_dynsym {
                return Ok(None);
            }
            def_hashes.sort_unstable();
            def_hashes.dedup();
            all_sym_hashes.sort_unstable();
            all_sym_hashes.dedup();
            Ok(Some(UpstreamFileSyms::SharedObj {
                def_hashes,
                all_sym_hashes,
            }))
        }
        _ => Ok(None),
    }
}

pub fn extract_upstream_file_syms(path: &Path) -> anyhow::Result<Option<UpstreamFileSyms>> {
    use std::os::unix::fs::OpenOptionsExt as _;

    const BITCODE_WRAPPER_MAGIC: [u8; 4] = [0xde, 0xc0, 0x17, 0x0b];
    const LLVM_BC_MAGIC: [u8; 4] = *b"BC\xc0\xde";

    let mut opts = fs::OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let mut file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Ok(None);
    }
    let file_len = meta.len();
    if file_len < 4 {
        return Ok(None);
    }

    let head_len = file_len.min(8) as usize;
    let mut head = [0u8; 8];
    read_exact_at_file(&mut file, 0, &mut head[..head_len])?;

    if head[0..4] == ELF_MAGIC {
        Ok(extract_upstream_elf_syms(&mut file, 0, file_len)?)
    } else if head[0..4] == LLVM_BC_MAGIC || head[0..4] == BITCODE_WRAPPER_MAGIC {
        let res = scan_bc_summary_and_irsymtab(&mut file, 0, file_len);
        Ok(res.sym_roles.map(UpstreamFileSyms::Bitcode))
    } else if head_len == 8 && head == AR_MAGIC {
        let mut symtab_by_offset: Option<HashMap<u64, Vec<[u8; 16]>>> = None;
        let mut members: Vec<ArchiveMemberSyms> = Vec::new();
        let scan_res = crate::worker::rlib_unpack::scan_ar_members_with_symtab(
            &mut file,
            file_len,
            |reader, span| {
                if symtab_by_offset.is_some() {
                    return Err(crate::worker::rlib_unpack::ArScanError::InvalidFormat(
                        "duplicate archive symtab".to_string(),
                    ));
                }
                let Some(parsed) = parse_ar_symtab(reader, span)? else {
                    return Err(crate::worker::rlib_unpack::ArScanError::InvalidFormat(
                        "malformed archive symtab".to_string(),
                    ));
                };
                symtab_by_offset = Some(parsed);
                Ok(())
            },
            |reader, span| {
                if span.payload_len == 0
                    || crate::worker::rlib_unpack::is_skipped_rlib_member(&span.name)
                {
                    return Ok(());
                }
                if span.payload_len < 4 {
                    return Err(crate::worker::rlib_unpack::ArScanError::InvalidFormat(
                        format!("archive member {} too small", span.name),
                    ));
                }
                reader.seek(SeekFrom::Start(span.payload_offset))?;
                let mut m_magic = [0u8; 4];
                reader.read_exact(&mut m_magic)?;
                if m_magic == ELF_MAGIC {
                    let Some(UpstreamFileSyms::NativeObj(native)) = extract_upstream_elf_syms(
                        reader,
                        span.payload_offset,
                        span.payload_len,
                    )?
                    else {
                        return Err(crate::worker::rlib_unpack::ArScanError::InvalidFormat(
                            format!("malformed ELF archive member {}", span.name),
                        ));
                    };
                    members.push(ArchiveMemberSyms {
                        header_offset: span.header_offset,
                        symtab_hashes: Vec::new(),
                        kind: ArchiveMemberKind::Native(native),
                    });
                } else if m_magic == LLVM_BC_MAGIC || m_magic == BITCODE_WRAPPER_MAGIC {
                    let bc_res = scan_bc_summary_and_irsymtab(
                        &mut *reader,
                        span.payload_offset,
                        span.payload_len,
                    );
                    let Some(roles) = bc_res.sym_roles else {
                        return Err(crate::worker::rlib_unpack::ArScanError::InvalidFormat(
                            format!("malformed bitcode archive member {}", span.name),
                        ));
                    };
                    members.push(ArchiveMemberSyms {
                        header_offset: span.header_offset,
                        symtab_hashes: Vec::new(),
                        kind: ArchiveMemberKind::Bitcode(roles),
                    });
                } else {
                    return Err(crate::worker::rlib_unpack::ArScanError::InvalidFormat(
                        format!("unknown archive member magic in {}", span.name),
                    ));
                }
                Ok(())
            },
        );
        match scan_res {
            Ok(()) => {
                if let Some(mut map) = symtab_by_offset {
                    for m in &mut members {
                        m.symtab_hashes = map.remove(&m.header_offset).unwrap_or_default();
                    }
                }
                Ok(Some(UpstreamFileSyms::Archive { members }))
            }
            Err(
                crate::worker::rlib_unpack::ArScanError::ThinArchive
                | crate::worker::rlib_unpack::ArScanError::InvalidFormat(_),
            ) => Ok(None),
            Err(crate::worker::rlib_unpack::ArScanError::Io(e)) => Err(e.into()),
        }
    } else {
        Ok(None)
    }
}

#[cfg(test)]
pub(crate) fn extract_upstream_file_sym_hashes(
    path: &Path,
) -> anyhow::Result<Option<Vec<[u8; 16]>>> {
    Ok(extract_upstream_file_syms(path)?.map(|s| s.all_sym_hashes()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrelinkUpstreamItemKind {
    Bc(String),
    File { path: PathBuf, digest: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrelinkUpstreamItem {
    pub kind: PrelinkUpstreamItemKind,
    pub in_start_lib: bool,
    pub whole_archive: bool,
    pub as_needed: bool,
}

#[derive(Debug, Clone)]
pub struct PrelinkCandidate {
    /// Sound upstream key hashing schema v9, tenant_id, llvm_major, target, lld_id, split_dwarf,
    /// linker flags, all upstream `.bc`/`.rlib`/`.a`/`.so`/resolved `-l` digests, and the
    /// `"local_run_slot"` positional marker (without raw `local_undef`/`local_def` symbols).
    pub upstream_key: String,
    /// Sorted, deduplicated `(name, binding, visibility)` for writable local `.o` undefined symbols.
    pub local_undef_syms: Vec<(String, u8, u8)>,
    /// Sorted, deduplicated `(name, binding, visibility, is_common, common_size)` for writable local `.o`
    /// defined symbols.
    pub local_defined_syms: Vec<(String, u8, u8, bool, u64)>,
    /// Sorted, deduplicated `SHT_GROUP` COMDAT signature names across writable local `.o`s.
    pub local_comdat_groups: Vec<String>,
    /// Deduplicated `(canon_path, content_digest)` of all upstream non-`.bc` files (`dtlto/native/*.o`,
    /// positional RO files, `-l` libraries, GNU ld script targets).
    pub upstream_files: Vec<(PathBuf, String)>,
    /// Sorted, deduplicated 128-bit symbol hashes named by linker flags (`-u`, `-e`, `--init`,
    /// `--fini`, `--defsym`, `--wrap`, `--export-dynamic-symbol`, `--require-defined`).
    pub flag_sym_hashes: Vec<[u8; 16]>,
    /// Staged `.bc` basenames appearing outside `--start-lib ... --end-lib` (must all be compiled
    /// via DTLTO `Distribute` for the link to be eligible for prelink caching).
    pub unconditional_bc_names: Vec<String>,
    /// All staged `.bc` basenames referenced by the link (used to verify ThinLTO summary presence
    /// and extract upstream symbol universe `U` on populate).
    pub all_bc_names: Vec<String>,
    /// `(root_dir, rel_path, blake3_digest)` snapshots of every writable local `.o` read during
    /// `analyze_prelink_candidate`; re-verified at `Distribute` completion (before replying to
    /// `rust-lld` and before `rustc` unlinks its temp `symbols.o` / `*.rcgu.o`).
    pub local_obj_digests: Vec<(PathBuf, PathBuf, String)>,
    /// `(root_dir, rel_path)` of every ephemeral `/__shardc__/emit` or `/__shardc__/tmp` `-L` dir
    /// verified empty during `HostStage`; re-verified empty at `Distribute` completion.
    pub ephemeral_empty_dirs: Vec<(PathBuf, PathBuf)>,
    /// Split-DWARF scope directory under `dwo/` when `-C split-debuginfo=unpacked` is armed,
    /// or `None` when Split DWARF is off.
    pub split_dwarf_scope_dir: Option<String>,
    /// Ordered command-line upstream input stream (all `.bc`, `dtlto/native/*.o`, positional RO
    /// files, `-l` libraries, and expanded GNU ld script targets in exact linker encounter order,
    /// omitting `local_run_slot`).
    pub upstream_items: Vec<PrelinkUpstreamItem>,
    /// Sorted, deduplicated 128-bit symbol hashes for guaranteed unconditional strong undefined
    /// roots (`-u`, `--undefined`, `--require-defined`, plus `-e` / `--entry` only when
    /// `!is_shared`). Never includes conditional/rewriting flags (`--wrap`, `--defsym`).
    pub strong_undef_root_hashes: Vec<[u8; 16]>,
    /// True if `-shared` / `--shared` / `-Bshareable` / `--Bshareable` was passed.
    pub is_shared: bool,
    /// True if `--export-dynamic` / `-export-dynamic` / `-E` was passed (and not later cancelled
    /// by `--no-export-dynamic` / `-no-export-dynamic`).
    pub export_dynamic: bool,
    /// True if `--wrap` or `--defsym` was passed. Consumed by `V49-2b` to conservatively disable
    /// upstream-extracted lazy-member guarding (keeping all lazy defs in `u_undef_always`) because
    /// symbol redirection/aliasing can alter which archive member an upstream undef extracts.
    pub has_symbol_rewriting_flags: bool,
}

impl PrelinkCandidate {
    /// Re-verifies that every writable local `.o` analyzed during `HostStage` is still intact with
    /// an identical BLAKE3 digest AND every ephemeral empty `-L` dir is still empty. Must run
    /// BEFORE replying to `rust-lld`'s `Distribute` IPC (while `rustc`'s temp `symbols.o` /
    /// `*.rcgu.o` files still exist on disk).
    pub fn verify_mutable_inputs_unchanged(&self) -> bool {
        for (root_dir, rel_path, expected_digest) in &self.local_obj_digests {
            let Ok(mut f) = safe_fs::open_confined_regular_file(root_dir, rel_path) else {
                tracing::debug!(
                    rel_path = %rel_path.display(),
                    "prelink mutable-input verify failed: local .o disappeared before Distribute completion"
                );
                return false;
            };
            let Ok((actual_digest, _)) = safe_fs::hash_opened_file_streaming(&mut f) else {
                return false;
            };
            if actual_digest != *expected_digest {
                tracing::debug!(
                    rel_path = %rel_path.display(),
                    "prelink mutable-input verify failed: local .o mutated during link"
                );
                return false;
            }
        }
        for (root_dir, rel_path) in &self.ephemeral_empty_dirs {
            if !safe_fs::is_confined_dir_empty_nofollow(root_dir, rel_path).unwrap_or(false) {
                tracing::debug!(
                    rel_path = %rel_path.display(),
                    "prelink mutable-input verify failed: ephemeral -L dir became non-empty during link"
                );
                return false;
            }
        }
        true
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PrelinkCachedDwo {
    pub rel_path: String,
    pub digest: String,
    pub raw_size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PrelinkCachedObject {
    pub bc_name: String,
    pub obj_digest: String,
    pub obj_raw_size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dwo: Option<PrelinkCachedDwo>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct PersistedPrelinkEntry {
    schema: String,
    upstream_key: String,
    interface_digest: String,
    /// Compiled ThinLTO backend object entries (with optional paired `.dwo` metadata).
    entries: Vec<PrelinkCachedObject>,
}

pub struct PrelinkHit {
    pub entries: Vec<PrelinkCachedObject>,
    pub cas_pins: Vec<PinGuard>,
}

fn validate_prelink_entries(
    entries: &[PrelinkCachedObject],
    expected_scope_dir: Option<&str>,
) -> bool {
    if entries.is_empty() {
        return false;
    }
    let mut seen_bc_names: HashSet<&str> = HashSet::with_capacity(entries.len());
    let mut seen_dwo_rels: HashSet<&str> = HashSet::with_capacity(entries.len());
    let mut dwo_digest_sizes: HashMap<&str, u64> = HashMap::with_capacity(entries.len());

    for entry in entries {
        if entry.bc_name.is_empty() || !seen_bc_names.insert(entry.bc_name.as_str()) {
            return false;
        }
        if !crate::dtlto_validate::is_valid_blake3_hex(&entry.obj_digest)
            || entry.obj_raw_size == 0
            || entry.obj_raw_size > crate::worker::bitcode::MAX_BITCODE_OBJECT_BYTES as u64
        {
            return false;
        }
        match (expected_scope_dir, &entry.dwo) {
            (None, Some(_)) => return false,
            (Some(scope), Some(dwo)) => {
                let prefix = format!("dwo/{scope}/");
                let Some(stem) = dwo
                    .rel_path
                    .strip_prefix(&prefix)
                    .and_then(|s| s.strip_suffix(".dwo"))
                else {
                    return false;
                };
                if stem.is_empty()
                    || stem.len().saturating_add(4) > 255
                    || stem.contains("..")
                    || stem.chars().any(|c| {
                        c == '/'
                            || c == '\\'
                            || c == '\0'
                            || c.is_ascii_control()
                            || c.is_whitespace()
                    })
                {
                    return false;
                }
                if !seen_dwo_rels.insert(dwo.rel_path.as_str()) {
                    return false;
                }
                if !crate::dtlto_validate::is_valid_blake3_hex(&dwo.digest)
                    || dwo.raw_size == 0
                    || dwo.raw_size > crate::worker::bitcode::MAX_BITCODE_OBJECT_BYTES as u64
                {
                    return false;
                }
                if let Some(&prev_size) = dwo_digest_sizes.get(dwo.digest.as_str()) {
                    if prev_size != dwo.raw_size {
                        return false;
                    }
                } else {
                    dwo_digest_sizes.insert(dwo.digest.as_str(), dwo.raw_size);
                }
            }
            (None, None) | (Some(_), None) => {}
        }
    }

    true
}

fn sym_in_universe(name: &str, universe: &[[u8; 16]]) -> bool {
    universe.binary_search(&sym_name_hash128(name)).is_ok()
        || name
            .split_once('@')
            .filter(|(b, _)| !b.is_empty())
            .is_some_and(|(b, _)| universe.binary_search(&sym_name_hash128(b)).is_ok())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GuardedExtractedMember {
    /// Topological parent index (`Some(p)` with `p < own_idx`) if extraction depends on another
    /// guarded member, or `None` if directly triggered by unconditional upstream strong undefs
    /// (or local strong undefs when `require_local_undef` is `true`).
    pub parent_idx: Option<u32>,
    /// When `true`, proof requires at least one witness in `trigger_witnesses` to be present
    /// as a strong (`STB_GLOBAL`) unversioned undef in `local_undef_syms` AND NOT defined in
    /// `local_defined_syms` (used to anchor `--start-lib` `.bc` chains).
    /// When `false`, proof requires at least one witness NOT defined in `local_defined_syms`.
    pub require_local_undef: bool,
    /// 1..=`MAX_GUARD_WITNESSES` sorted, deduplicated unique-provider upstream witness hashes.
    pub trigger_witnesses: Vec<[u8; 16]>,
    /// Sorted, deduplicated defined symbol hashes of this native member (minus `u_undef_always`),
    /// checked against `local_undef_syms` ONLY if this member's witness proof fails at lookup time.
    pub guarded_undef_hashes: Vec<[u8; 16]>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct RoleSplitUniverse {
    /// Sorted, deduplicated hashes that always sensitize `STV_DEFAULT` `local_undef_syms`
    /// (`.bc` defs, unextracted lazy native defs, `--as-needed` DSO defs, `flag_sym_hashes`).
    pub u_undef_always: Vec<[u8; 16]>,
    /// Proven upstream-extracted lazy native members in topological order (`parent_idx < idx`).
    pub guarded_members: Vec<GuardedExtractedMember>,
    /// Sorted, deduplicated full upstream symbol universe (checked for `local_defined_syms` and
    /// any `local_undef_syms` with `vis != 0`).
    pub u_def: Vec<[u8; 16]>,
    /// Sorted, deduplicated upstream COMDAT signatures (`IRSymtab::Comdats` + `SHT_GROUP`).
    pub u_comdat: Vec<[u8; 16]>,
}

impl RoleSplitUniverse {
    pub(crate) fn encode_v3(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(PRELINK_UNIVERSE_MAGIC);
        let write_hashes = |buf: &mut Vec<u8>, hashes: &[[u8; 16]]| {
            let len = u32::try_from(hashes.len()).expect("hash count fits u32");
            buf.extend_from_slice(&len.to_le_bytes());
            for h in hashes {
                buf.extend_from_slice(h);
            }
        };
        write_hashes(&mut out, &self.u_undef_always);
        write_hashes(&mut out, &self.u_def);
        write_hashes(&mut out, &self.u_comdat);
        let m = u32::try_from(self.guarded_members.len()).expect("guarded_members len fits u32");
        out.extend_from_slice(&m.to_le_bytes());
        for g in &self.guarded_members {
            let parent_raw = g.parent_idx.unwrap_or(u32::MAX);
            out.extend_from_slice(&parent_raw.to_le_bytes());
            out.push(u8::from(g.require_local_undef));
            write_hashes(&mut out, &g.trigger_witnesses);
            write_hashes(&mut out, &g.guarded_undef_hashes);
        }
        out
    }

    pub(crate) fn decode_v3(raw: &[u8]) -> Option<Self> {
        if raw.len() < PRELINK_UNIVERSE_MAGIC.len()
            || &raw[..PRELINK_UNIVERSE_MAGIC.len()] != PRELINK_UNIVERSE_MAGIC
        {
            return None;
        }
        let mut cursor = PRELINK_UNIVERSE_MAGIC.len();
        let read_u32 = |cursor: &mut usize| -> Option<u32> {
            let end = cursor.checked_add(4)?;
            let slice = raw.get(*cursor..end)?;
            *cursor = end;
            Some(u32::from_le_bytes(slice.try_into().expect("4 bytes")))
        };
        let read_hashes =
            |cursor: &mut usize, min_len: usize, max_len: usize| -> Option<Vec<[u8; 16]>> {
                let len = usize::try_from(read_u32(cursor)?).ok()?;
                if len < min_len || len > max_len {
                    return None;
                }
                let bytes = len.checked_mul(16)?;
                if bytes > raw.len().saturating_sub(*cursor) {
                    return None;
                }
                let mut out = Vec::with_capacity(len);
                for _ in 0..len {
                    let end = *cursor + 16;
                    let arr: [u8; 16] = raw[*cursor..end].try_into().expect("16 bytes");
                    *cursor = end;
                    if let Some(prev) = out.last()
                        && *prev >= arr
                    {
                        return None;
                    }
                    out.push(arr);
                }
                Some(out)
            };

        let u_undef_always = read_hashes(&mut cursor, 0, MAX_UNIVERSE_HASH_COUNT)?;
        let u_def = read_hashes(&mut cursor, 0, MAX_UNIVERSE_HASH_COUNT)?;
        let u_comdat = read_hashes(&mut cursor, 0, MAX_UNIVERSE_HASH_COUNT)?;
        let m = usize::try_from(read_u32(&mut cursor)?).ok()?;
        if m > MAX_GUARDED_MEMBERS {
            return None;
        }
        if m.checked_mul(29)? > raw.len().saturating_sub(cursor) {
            return None;
        }
        let mut guarded_members = Vec::with_capacity(m);
        for idx in 0..m {
            let parent_raw = read_u32(&mut cursor)?;
            let parent_idx = if parent_raw == u32::MAX {
                None
            } else {
                let idx_u32 = u32::try_from(idx).ok()?;
                if parent_raw >= idx_u32 {
                    return None;
                }
                Some(parent_raw)
            };
            let req_byte = *raw.get(cursor)?;
            cursor += 1;
            let require_local_undef = match req_byte {
                0 => false,
                1 => true,
                _ => return None,
            };
            let trigger_witnesses = read_hashes(&mut cursor, 1, MAX_GUARD_WITNESSES)?;
            let guarded_undef_hashes = read_hashes(&mut cursor, 0, MAX_UNIVERSE_HASH_COUNT)?;
            guarded_members.push(GuardedExtractedMember {
                parent_idx,
                require_local_undef,
                trigger_witnesses,
                guarded_undef_hashes,
            });
        }
        if cursor != raw.len() {
            return None;
        }
        Some(Self {
            u_undef_always,
            guarded_members,
            u_def,
            u_comdat,
        })
    }
}

fn build_role_split_universe(
    candidate: &PrelinkCandidate,
    bc_roles_by_name: &HashMap<String, BcSymRoles>,
    file_syms_by_digest: &HashMap<String, Arc<UpstreamFileSyms>>,
) -> Option<RoleSplitUniverse> {
    let mut item_bc_names: HashSet<&str> = HashSet::new();
    let mut item_file_digests: HashSet<&str> = HashSet::new();
    for item in &candidate.upstream_items {
        match &item.kind {
            PrelinkUpstreamItemKind::Bc(name) => {
                item_bc_names.insert(name.as_str());
            }
            PrelinkUpstreamItemKind::File { digest, .. } => {
                item_file_digests.insert(digest.as_str());
            }
        }
    }
    for bc_name in &candidate.all_bc_names {
        if !bc_roles_by_name.contains_key(bc_name) || !item_bc_names.contains(bc_name.as_str()) {
            return None;
        }
    }
    for (_, digest) in &candidate.upstream_files {
        if !file_syms_by_digest.contains_key(digest)
            || !item_file_digests.contains(digest.as_str())
        {
            return None;
        }
    }

    struct LazyCandidate<'a> {
        is_bc: bool,
        trigger_syms: &'a [[u8; 16]],
        def_hashes: &'a [[u8; 16]],
        extra_symtab_hashes: &'a [[u8; 16]],
        strong_undef_hashes: &'a [[u8; 16]],
    }

    let mut u_def = candidate.flag_sym_hashes.clone();
    let mut u_undef_always = candidate.flag_sym_hashes.clone();
    let mut u_comdat: Vec<[u8; 16]> = Vec::new();
    let mut def_provider_count: HashMap<[u8; 16], u32> = HashMap::new();
    let strong_root_set: HashSet<[u8; 16]> =
        candidate.strong_undef_root_hashes.iter().copied().collect();
    let non_root_flag_syms: HashSet<[u8; 16]> = candidate
        .flag_sym_hashes
        .iter()
        .copied()
        .filter(|h| !strong_root_set.contains(h))
        .collect();
    let mut active_strong_undefs: HashMap<[u8; 16], Option<u32>> = candidate
        .strong_undef_root_hashes
        .iter()
        .map(|&h| (h, None))
        .collect();
    let mut lazy_candidates: Vec<LazyCandidate<'_>> = Vec::new();

    let mut count_provider = |defs: &[[u8; 16]], extra: &[[u8; 16]]| {
        for &h in defs {
            let c = def_provider_count.entry(h).or_insert(0);
            *c = c.saturating_add(1);
        }
        for &h in extra {
            if defs.binary_search(&h).is_err() {
                let c = def_provider_count.entry(h).or_insert(0);
                *c = c.saturating_add(1);
            }
        }
    };

    for item in &candidate.upstream_items {
        match &item.kind {
            PrelinkUpstreamItemKind::Bc(name) => {
                let roles = bc_roles_by_name.get(name)?;
                u_def.extend(roles.all_sym_hashes());
                u_comdat.extend_from_slice(&roles.comdat_hashes);
                u_undef_always.extend_from_slice(&roles.def_hashes);
                count_provider(&roles.def_hashes, &[]);
                if !item.in_start_lib {
                    for &u in &roles.strong_undef_hashes {
                        active_strong_undefs.insert(u, None);
                    }
                } else {
                    lazy_candidates.push(LazyCandidate {
                        is_bc: true,
                        trigger_syms: &roles.exact_def_hashes,
                        def_hashes: &[],
                        extra_symtab_hashes: &[],
                        strong_undef_hashes: &roles.strong_undef_hashes,
                    });
                }
            }
            PrelinkUpstreamItemKind::File { digest, .. } => {
                let file_syms = file_syms_by_digest.get(digest)?;
                match file_syms.as_ref() {
                    UpstreamFileSyms::NativeObj(obj) => {
                        u_def.extend_from_slice(&obj.all_sym_hashes);
                        u_comdat.extend_from_slice(&obj.comdat_hashes);
                        count_provider(&obj.def_hashes, &[]);
                        if !item.in_start_lib {
                            for &u in &obj.strong_undef_hashes {
                                active_strong_undefs.insert(u, None);
                            }
                        } else {
                            lazy_candidates.push(LazyCandidate {
                                is_bc: false,
                                trigger_syms: &obj.exact_def_hashes,
                                def_hashes: &obj.def_hashes,
                                extra_symtab_hashes: &[],
                                strong_undef_hashes: &obj.strong_undef_hashes,
                            });
                        }
                    }
                    UpstreamFileSyms::SharedObj {
                        def_hashes,
                        all_sym_hashes,
                    } => {
                        u_def.extend_from_slice(all_sym_hashes);
                        count_provider(def_hashes, &[]);
                        if item.as_needed {
                            u_undef_always.extend_from_slice(def_hashes);
                        }
                    }
                    UpstreamFileSyms::Bitcode(roles) => {
                        u_def.extend(roles.all_sym_hashes());
                        u_comdat.extend_from_slice(&roles.comdat_hashes);
                        u_undef_always.extend_from_slice(&roles.def_hashes);
                        count_provider(&roles.def_hashes, &[]);
                        if !item.in_start_lib {
                            for &u in &roles.strong_undef_hashes {
                                active_strong_undefs.insert(u, None);
                            }
                        } else {
                            lazy_candidates.push(LazyCandidate {
                                is_bc: true,
                                trigger_syms: &roles.exact_def_hashes,
                                def_hashes: &[],
                                extra_symtab_hashes: &[],
                                strong_undef_hashes: &roles.strong_undef_hashes,
                            });
                        }
                    }
                    UpstreamFileSyms::Archive { members } => {
                        for member in members {
                            u_def.extend_from_slice(&member.symtab_hashes);
                            match &member.kind {
                                ArchiveMemberKind::Bitcode(roles) => {
                                    u_def.extend(roles.all_sym_hashes());
                                    u_comdat.extend_from_slice(&roles.comdat_hashes);
                                    u_undef_always.extend_from_slice(&roles.def_hashes);
                                    u_undef_always.extend_from_slice(&member.symtab_hashes);
                                    count_provider(&roles.def_hashes, &member.symtab_hashes);
                                    if item.whole_archive {
                                        for &u in &roles.strong_undef_hashes {
                                            active_strong_undefs.insert(u, None);
                                        }
                                    } else {
                                        lazy_candidates.push(LazyCandidate {
                                            is_bc: true,
                                            trigger_syms: &member.symtab_hashes,
                                            def_hashes: &[],
                                            extra_symtab_hashes: &[],
                                            strong_undef_hashes: &roles.strong_undef_hashes,
                                        });
                                    }
                                }
                                ArchiveMemberKind::Native(obj) => {
                                    u_def.extend_from_slice(&obj.all_sym_hashes);
                                    u_comdat.extend_from_slice(&obj.comdat_hashes);
                                    count_provider(&obj.def_hashes, &member.symtab_hashes);
                                    if item.whole_archive {
                                        for &u in &obj.strong_undef_hashes {
                                            active_strong_undefs.insert(u, None);
                                        }
                                    } else {
                                        lazy_candidates.push(LazyCandidate {
                                            is_bc: false,
                                            trigger_syms: &member.symtab_hashes,
                                            def_hashes: &obj.def_hashes,
                                            extra_symtab_hashes: &member.symtab_hashes,
                                            strong_undef_hashes: &obj.strong_undef_hashes,
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let mut populating_local_def_vec = Vec::with_capacity(candidate.local_defined_syms.len() * 2);
    for (name, _, _, _, _) in &candidate.local_defined_syms {
        push_sym_and_base_hash(&mut populating_local_def_vec, name);
    }
    let populating_local_def_hashes: HashSet<[u8; 16]> =
        populating_local_def_vec.into_iter().collect();
    let populating_local_strong_undefs: HashSet<[u8; 16]> = candidate
        .local_undef_syms
        .iter()
        .filter_map(|(name, binding, _)| {
            if *binding == STB_GLOBAL && !name.is_empty() && !name.contains('@') {
                let h = sym_name_hash128(name);
                (!populating_local_def_hashes.contains(&h)).then_some(h)
            } else {
                None
            }
        })
        .collect();

    let mut extracted = vec![false; lazy_candidates.len()];
    let mut guarded_members: Vec<GuardedExtractedMember> = Vec::new();
    if !candidate.has_symbol_rewriting_flags {
        loop {
            if guarded_members.len() >= MAX_GUARDED_MEMBERS {
                break;
            }
            let mut progress = false;
            for (idx, c) in lazy_candidates.iter().enumerate() {
                if extracted[idx] {
                    continue;
                }
                if guarded_members.len() >= MAX_GUARDED_MEMBERS {
                    break;
                }
                if (!c.is_bc && c.def_hashes.is_empty() && c.extra_symtab_hashes.is_empty())
                    || (c.is_bc && c.strong_undef_hashes.is_empty())
                {
                    continue;
                }
                let mut direct: Vec<[u8; 16]> = Vec::new();
                let mut dep: Vec<(u32, [u8; 16])> = Vec::new();
                for &w in c.trigger_syms {
                    if def_provider_count.get(&w) == Some(&1)
                        && !non_root_flag_syms.contains(&w)
                        && let Some(&parent_opt) = active_strong_undefs.get(&w)
                    {
                        match parent_opt {
                            None => direct.push(w),
                            Some(p) => dep.push((p, w)),
                        }
                    }
                }
                let (parent_idx, require_local_undef, trigger_witnesses) = if !direct.is_empty() {
                    direct.sort_unstable();
                    direct.dedup();
                    direct.truncate(MAX_GUARD_WITNESSES);
                    (None, false, direct)
                } else if !dep.is_empty() {
                    let min_p = dep.iter().map(|&(p, _)| p).min().expect("non-empty dep");
                    let mut witnesses: Vec<[u8; 16]> = dep
                        .into_iter()
                        .filter_map(|(p, w)| (p == min_p).then_some(w))
                        .collect();
                    witnesses.sort_unstable();
                    witnesses.dedup();
                    witnesses.truncate(MAX_GUARD_WITNESSES);
                    (Some(min_p), false, witnesses)
                } else if c.is_bc {
                    let mut local_direct: Vec<[u8; 16]> = c
                        .trigger_syms
                        .iter()
                        .copied()
                        .filter(|w| {
                            def_provider_count.get(w) == Some(&1)
                                && !non_root_flag_syms.contains(w)
                                && populating_local_strong_undefs.contains(w)
                        })
                        .collect();
                    if local_direct.is_empty() {
                        continue;
                    }
                    local_direct.sort_unstable();
                    local_direct.dedup();
                    local_direct.truncate(MAX_GUARD_WITNESSES);
                    (None, true, local_direct)
                } else {
                    continue;
                };
                let g_idx = u32::try_from(guarded_members.len()).ok()?;
                let guarded_undef_hashes = if c.is_bc {
                    Vec::new()
                } else {
                    let mut v =
                        Vec::with_capacity(c.def_hashes.len() + c.extra_symtab_hashes.len());
                    v.extend_from_slice(c.def_hashes);
                    v.extend_from_slice(c.extra_symtab_hashes);
                    v.sort_unstable();
                    v.dedup();
                    v
                };
                guarded_members.push(GuardedExtractedMember {
                    parent_idx,
                    require_local_undef,
                    trigger_witnesses,
                    guarded_undef_hashes,
                });
                extracted[idx] = true;
                progress = true;
                for &u in c.strong_undef_hashes {
                    active_strong_undefs.entry(u).or_insert(Some(g_idx));
                }
            }
            if !progress {
                break;
            }
        }
    }

    for (idx, c) in lazy_candidates.iter().enumerate() {
        if !extracted[idx] {
            u_undef_always.extend_from_slice(c.def_hashes);
            u_undef_always.extend_from_slice(c.extra_symtab_hashes);
        }
    }

    u_undef_always.sort_unstable();
    u_undef_always.dedup();
    u_def.sort_unstable();
    u_def.dedup();
    u_comdat.sort_unstable();
    u_comdat.dedup();

    for g in &mut guarded_members {
        g.guarded_undef_hashes
            .retain(|h| u_undef_always.binary_search(h).is_err());
    }

    // Topological compaction: keep only entries with non-empty `guarded_undef_hashes` and their
    // ancestor chain, remapping `parent_idx` densely while preserving `parent_idx < own_idx`.
    let mut keep = vec![false; guarded_members.len()];
    for i in (0..guarded_members.len()).rev() {
        if !guarded_members[i].guarded_undef_hashes.is_empty() {
            keep[i] = true;
        }
        if keep[i]
            && let Some(p) = guarded_members[i].parent_idx
        {
            keep[p as usize] = true;
        }
    }
    let mut remap: Vec<Option<u32>> = vec![None; guarded_members.len()];
    let mut compacted: Vec<GuardedExtractedMember> = Vec::new();
    for (old_idx, mut g) in guarded_members.into_iter().enumerate() {
        if !keep[old_idx] {
            continue;
        }
        g.parent_idx = g
            .parent_idx
            .map(|old_p| remap[old_p as usize].expect("topological parent kept"));
        remap[old_idx] = Some(u32::try_from(compacted.len()).expect("compacted idx fits u32"));
        compacted.push(g);
    }
    guarded_members = compacted;

    if u_undef_always.len() > MAX_UNIVERSE_HASH_COUNT
        || u_def.len() > MAX_UNIVERSE_HASH_COUNT
        || u_comdat.len() > MAX_UNIVERSE_HASH_COUNT
        || guarded_members.len() > MAX_GUARDED_MEMBERS
        || guarded_members
            .iter()
            .any(|g| g.guarded_undef_hashes.len() > MAX_UNIVERSE_HASH_COUNT)
    {
        return None;
    }

    Some(RoleSplitUniverse {
        u_undef_always,
        guarded_members,
        u_def,
        u_comdat,
    })
}

#[cfg(test)]
fn compute_interface_digest(
    undef_syms: &[(String, u8, u8)],
    def_syms: &[(String, u8, u8, bool, u64)],
    comdat_groups: &[String],
    universe: &RoleSplitUniverse,
) -> String {
    compute_interface_digest_and_snapshot(undef_syms, def_syms, comdat_groups, universe).0
}

fn compute_interface_digest_and_snapshot(
    undef_syms: &[(String, u8, u8)],
    def_syms: &[(String, u8, u8, bool, u64)],
    comdat_groups: &[String],
    universe: &RoleSplitUniverse,
) -> (String, PrelinkInterfaceSnapshot, usize, usize) {
    let mut local_def_vec = Vec::with_capacity(def_syms.len() * 2);
    for (name, _, _, _, _) in def_syms {
        push_sym_and_base_hash(&mut local_def_vec, name);
    }
    let local_def_hashes: HashSet<[u8; 16]> = local_def_vec.into_iter().collect();
    let local_strong_undef_hashes: HashSet<[u8; 16]> = undef_syms
        .iter()
        .filter_map(|(name, binding, _)| {
            (*binding == STB_GLOBAL && !name.is_empty() && !name.contains('@'))
                .then(|| sym_name_hash128(name))
        })
        .collect();

    let mut proven_extracted = Vec::with_capacity(universe.guarded_members.len());
    for g in &universe.guarded_members {
        let parent_ok = g
            .parent_idx
            .is_none_or(|p| proven_extracted.get(p as usize).copied().unwrap_or(false));
        let witness_ok = if g.require_local_undef {
            g.trigger_witnesses.iter().any(|w| {
                local_strong_undef_hashes.contains(w) && !local_def_hashes.contains(w)
            })
        } else {
            g.trigger_witnesses
                .iter()
                .any(|w| !local_def_hashes.contains(w))
        };
        proven_extracted.push(parent_ok && witness_ok);
    }
    let proven_guarded_count = proven_extracted.iter().filter(|&&ok| ok).count();
    let total_guarded_count = universe.guarded_members.len();
    let fallback_guarded: Vec<&[[u8; 16]]> = universe
        .guarded_members
        .iter()
        .enumerate()
        .filter_map(|(i, g)| {
            (!proven_extracted[i] && !g.guarded_undef_hashes.is_empty())
                .then_some(g.guarded_undef_hashes.as_slice())
        })
        .collect();

    let mut snapshot = PrelinkInterfaceSnapshot::default();
    let mut h = blake3::Hasher::new();
    feed_str(&mut h, "iface_schema", PRELINK_CACHE_SCHEMA_VERSION);
    for (name, binding, vis) in undef_syms {
        let tag = if name.starts_with("__start_") || name.starts_with("__stop_") {
            Some('s')
        } else if *vis != 0 && sym_in_universe(name, &universe.u_def) {
            Some('v')
        } else if sym_in_universe(name, &universe.u_undef_always) {
            Some('a')
        } else if fallback_guarded.iter().any(|s| sym_in_universe(name, s)) {
            Some('f')
        } else {
            None
        };
        if let Some(tag) = tag {
            feed_str(&mut h, "iface_undef", name);
            h.update(&[*binding, *vis]);
            snapshot.undef_syms.push((name.clone(), tag));
        }
    }
    for (name, binding, vis, is_common, common_size) in def_syms {
        if sym_in_universe(name, &universe.u_def)
            || name.starts_with("__start_")
            || name.starts_with("__stop_")
        {
            feed_str(&mut h, "iface_def", name);
            h.update(&[*binding, *vis, u8::from(*is_common)]);
            h.update(&common_size.to_le_bytes());
            snapshot.def_syms.push(name.clone());
        }
    }
    for name in comdat_groups {
        if sym_in_universe(name, &universe.u_comdat) {
            feed_str(&mut h, "iface_comdat", name);
            snapshot.comdat_groups.push(name.clone());
        }
    }
    snapshot.undef_syms.sort_unstable();
    snapshot.undef_syms.dedup();
    snapshot.def_syms.sort_unstable();
    snapshot.def_syms.dedup();
    snapshot.comdat_groups.sort_unstable();
    snapshot.comdat_groups.dedup();
    feed_str(&mut h, "iface_end", "1");
    (
        h.finalize().to_hex().to_string(),
        snapshot,
        proven_guarded_count,
        total_guarded_count,
    )
}

fn sanitize_diag_sym(sym: &str, max_len: usize) -> String {
    sym.chars()
        .take(max_len)
        .map(|c| {
            if !c.is_ascii_graphic() || matches!(c, '|' | '(' | ')' | ',' | ':') {
                '_'
            } else {
                c
            }
        })
        .collect()
}

fn format_interface_miss_diag(
    proven: usize,
    total: usize,
    current: &PrelinkInterfaceSnapshot,
    cached: Option<&PrelinkInterfaceSnapshot>,
) -> PrelinkMissDiag {
    let Some(prev) = cached else {
        let mut s = format!(
            "g{proven}/{total},u{},d{},c{}",
            current.undef_syms.len(),
            current.def_syms.len(),
            current.comdat_groups.len(),
        );
        let mut wire_summary = s.clone();
        wire_summary.truncate(MAX_PRELINK_MISS_WIRE_DIAG_BYTES);
        s.truncate(MAX_PRELINK_MISS_DETAIL_DIAG_BYTES);
        return PrelinkMissDiag {
            wire_summary,
            detail: s,
        };
    };

    let added_undefs: Vec<(&str, char)> = current
        .undef_syms
        .iter()
        .filter(|item| prev.undef_syms.binary_search(item).is_err())
        .map(|(name, tag)| (name.as_str(), *tag))
        .collect();
    let ru = prev
        .undef_syms
        .iter()
        .filter(|item| current.undef_syms.binary_search(item).is_err())
        .count();

    let added_defs: Vec<&str> = current
        .def_syms
        .iter()
        .filter(|name| prev.def_syms.binary_search(name).is_err())
        .map(String::as_str)
        .collect();
    let rd = prev
        .def_syms
        .iter()
        .filter(|name| current.def_syms.binary_search(name).is_err())
        .count();

    let added_comdats: Vec<&str> = current
        .comdat_groups
        .iter()
        .filter(|name| prev.comdat_groups.binary_search(name).is_err())
        .map(String::as_str)
        .collect();
    let rc = prev
        .comdat_groups
        .iter()
        .filter(|name| current.comdat_groups.binary_search(name).is_err())
        .count();

    let all_zero = added_undefs.is_empty()
        && ru == 0
        && added_defs.is_empty()
        && rd == 0
        && added_comdats.is_empty()
        && rc == 0;

    let mut wire_summary = format!("g{proven}/{total}");
    if !added_undefs.is_empty() {
        wire_summary.push_str(&format!(
            ",+u{}{}:{}",
            added_undefs.len(),
            added_undefs[0].1,
            sanitize_diag_sym(added_undefs[0].0, 14)
        ));
    }
    if ru > 0 {
        wire_summary.push_str(&format!(",-u{ru}"));
    }
    if !added_defs.is_empty() {
        wire_summary.push_str(&format!(
            ",+d{}:{}",
            added_defs.len(),
            sanitize_diag_sym(added_defs[0], 14)
        ));
    }
    if rd > 0 {
        wire_summary.push_str(&format!(",-d{rd}"));
    }
    if !added_comdats.is_empty() {
        wire_summary.push_str(&format!(
            ",+c{}:{}",
            added_comdats.len(),
            sanitize_diag_sym(added_comdats[0], 14)
        ));
    }
    if rc > 0 {
        wire_summary.push_str(&format!(",-c{rc}"));
    }
    if all_zero {
        wire_summary.push_str(",meta");
    }
    wire_summary.truncate(MAX_PRELINK_MISS_WIRE_DIAG_BYTES);

    let mut detail = format!("g{proven}/{total}");
    if !added_undefs.is_empty() {
        let samples: Vec<String> = added_undefs
            .iter()
            .take(2)
            .map(|(s, _)| sanitize_diag_sym(s, 64))
            .collect();
        detail.push_str(&format!(
            ",+u{}{}:{}",
            added_undefs.len(),
            added_undefs[0].1,
            samples.join(";")
        ));
    }
    if ru > 0 {
        detail.push_str(&format!(",-u{ru}"));
    }
    if !added_defs.is_empty() {
        let samples: Vec<String> = added_defs
            .iter()
            .take(2)
            .map(|s| sanitize_diag_sym(s, 64))
            .collect();
        detail.push_str(&format!(",+d{}:{}", added_defs.len(), samples.join(";")));
    }
    if rd > 0 {
        detail.push_str(&format!(",-d{rd}"));
    }
    if !added_comdats.is_empty() {
        detail.push_str(&format!(
            ",+c{}:{}",
            added_comdats.len(),
            sanitize_diag_sym(added_comdats[0], 64)
        ));
    }
    if rc > 0 {
        detail.push_str(&format!(",-c{rc}"));
    }
    if all_zero {
        detail.push_str(",meta");
    }
    detail.truncate(MAX_PRELINK_MISS_DETAIL_DIAG_BYTES);

    PrelinkMissDiag {
        wire_summary,
        detail,
    }
}

#[derive(Debug, Default)]
struct PrelinkCacheInner {
    entries: HashMap<(String, String), Arc<PersistedPrelinkEntry>>,
    lru: VecDeque<(String, String)>,
    universes: HashMap<String, Arc<RoleSplitUniverse>>,
    universe_lru: VecDeque<String>,
    /// In-memory-only matched interface snapshots keyed by `upstream_key`, bounded alongside
    /// `universes` (`MAX_CACHED_UPSTREAM_UNIVERSES`).
    interface_snapshots: HashMap<String, PrelinkInterfaceSnapshot>,
    /// Stat-keyed digest cache for persistent immutable read-only files not in `input_rlib_digests`
    /// (e.g., rustc sysroot `.rlib`s, host system libs). Keyed by `(path, dev, ino, ctime, ctime_nsec, mtime, mtime_nsec, len)`.
    immutable_file_digests: HashMap<(PathBuf, u64, u64, i64, i64, i64, i64, u64), String>,
    /// Content-digest-keyed cache of extracted role-typed upstream symbols for immutable non-`.bc`
    /// inputs (`.o`, `.a`, `.rlib`, `.so`, `dtlto/native/*.o`).
    digest_file_syms: HashMap<String, Arc<UpstreamFileSyms>>,
}

#[derive(Debug)]
pub struct ThinLtoPrelinkCache {
    dir: PathBuf,
    inner: Mutex<PrelinkCacheInner>,
}

impl ThinLtoPrelinkCache {
    pub fn open(cas_dir: &Path) -> std::io::Result<Arc<Self>> {
        let dir = cas_dir.join(PRELINK_CACHE_DIR_NAME);
        fs::create_dir_all(&dir)?;

        // Seed entry & universe LRUs from existing v7 files sorted oldest -> newest, delete
        // legacy single-key v4/v5/v6 `*.json.zst` files, and prune orphan/excess files.
        let mut disk_entries: Vec<((i64, i64), (String, String), PathBuf)> = Vec::new();
        let mut disk_universes: Vec<((i64, i64), String, PathBuf)> = Vec::new();
        if let Ok(rd) = fs::read_dir(&dir) {
            for ent in rd.flatten() {
                let path = ent.path();
                let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    continue;
                };
                if !meta.file_type().is_file() {
                    continue;
                }
                if let Some(stem) = fname.strip_suffix(".json.zst") {
                    if let Some((up_key, iface_digest)) = stem.split_once('.')
                        && crate::dtlto_validate::is_valid_blake3_hex(up_key)
                        && crate::dtlto_validate::is_valid_blake3_hex(iface_digest)
                    {
                        disk_entries.push((
                            (meta.mtime(), meta.mtime_nsec()),
                            (up_key.to_string(), iface_digest.to_string()),
                            path,
                        ));
                    } else {
                        let _ = fs::remove_file(&path);
                    }
                } else if let Some(up_key) = fname.strip_suffix(".universe.zst") {
                    if crate::dtlto_validate::is_valid_blake3_hex(up_key) {
                        disk_universes.push((
                            (meta.mtime(), meta.mtime_nsec()),
                            up_key.to_string(),
                            path,
                        ));
                    } else {
                        let _ = fs::remove_file(&path);
                    }
                }
            }
        }
        disk_entries.sort_by(|a, b| a.0.cmp(&b.0));
        disk_universes.sort_by(|a, b| a.0.cmp(&b.0));

        let mut inner = PrelinkCacheInner::default();
        let excess_entries = disk_entries.len().saturating_sub(MAX_PRELINK_CACHE_ENTRIES);
        for (_, _, stale_path) in disk_entries.iter().take(excess_entries) {
            let _ = fs::remove_file(stale_path);
        }
        let mut live_upstream_keys: HashSet<String> = HashSet::new();
        for (_, key, _) in disk_entries.into_iter().skip(excess_entries) {
            live_upstream_keys.insert(key.0.clone());
            inner.lru.push_back(key);
        }

        let mut kept_universes: Vec<((i64, i64), String, PathBuf)> = Vec::new();
        for item in disk_universes {
            if live_upstream_keys.contains(&item.1) {
                kept_universes.push(item);
            } else {
                let _ = fs::remove_file(&item.2);
            }
        }
        let excess_universes = kept_universes
            .len()
            .saturating_sub(MAX_CACHED_UPSTREAM_UNIVERSES);
        for (_, _, stale_path) in kept_universes.iter().take(excess_universes) {
            let _ = fs::remove_file(stale_path);
        }
        for (_, up_key, _) in kept_universes.into_iter().skip(excess_universes) {
            inner.universe_lru.push_back(up_key);
        }

        Ok(Arc::new(Self {
            dir,
            inner: Mutex::new(inner),
        }))
    }

    fn resolve_immutable_file_digest_from_opened(
        &self,
        canon_path: &Path,
        file: &mut File,
        meta: &fs::Metadata,
        memoize: bool,
    ) -> Option<String> {
        if !meta.is_file() {
            return None;
        }
        let key = if memoize {
            Some((
                canon_path.to_path_buf(),
                meta.dev(),
                meta.ino(),
                meta.ctime(),
                meta.ctime_nsec(),
                meta.mtime(),
                meta.mtime_nsec(),
                meta.len(),
            ))
        } else {
            None
        };
        if let Some(ref k) = key
            && let Some(d) = self
                .inner
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .immutable_file_digests
                .get(k)
                .cloned()
        {
            return Some(d);
        }
        let (digest, _) = safe_fs::hash_opened_file_streaming(file).ok()?;
        if let Some(k) = key {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if guard.immutable_file_digests.len() >= 8192 {
                guard.immutable_file_digests.clear();
            }
            guard.immutable_file_digests.insert(k, digest.clone());
        }
        Some(digest)
    }

    fn universe_disk_path(&self, upstream_key: &str) -> PathBuf {
        self.dir.join(format!("{upstream_key}.universe.zst"))
    }

    fn entry_disk_path(&self, upstream_key: &str, interface_digest: &str) -> PathBuf {
        self.dir
            .join(format!("{upstream_key}.{interface_digest}.json.zst"))
    }

    fn load_universe(&self, upstream_key: &str) -> Result<Arc<RoleSplitUniverse>, PrelinkLookupMissReason> {
        {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(u) = guard.universes.get(upstream_key).cloned() {
                if let Some(pos) = guard.universe_lru.iter().position(|k| k == upstream_key) {
                    guard.universe_lru.remove(pos);
                }
                guard.universe_lru.push_back(upstream_key.to_string());
                return Ok(u);
            }
        }

        let path = self.universe_disk_path(upstream_key);
        let compressed = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(PrelinkLookupMissReason::NoUpstreamEntry);
            }
            Err(_) => {
                return Err(PrelinkLookupMissReason::UniverseCorruptOrMissing);
            }
        };
        let Ok(raw) = zstd::stream::decode_all(compressed.as_slice()) else {
            let _ = fs::remove_file(&path);
            return Err(PrelinkLookupMissReason::UniverseCorruptOrMissing);
        };
        let Some(universe) = RoleSplitUniverse::decode_v3(&raw) else {
            let _ = fs::remove_file(&path);
            return Err(PrelinkLookupMissReason::UniverseCorruptOrMissing);
        };

        let arc = Arc::new(universe);
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .universes
            .insert(upstream_key.to_string(), Arc::clone(&arc));
        if let Some(pos) = guard.universe_lru.iter().position(|k| k == upstream_key) {
            guard.universe_lru.remove(pos);
        }
        guard.universe_lru.push_back(upstream_key.to_string());
        while guard.universe_lru.len() > MAX_CACHED_UPSTREAM_UNIVERSES {
            if let Some(evicted) = guard.universe_lru.pop_front() {
                guard.universes.remove(&evicted);
                guard.interface_snapshots.remove(&evicted);
                let _ = fs::remove_file(self.universe_disk_path(&evicted));
            }
        }
        Ok(arc)
    }

    fn load_entry(
        &self,
        upstream_key: &str,
        interface_digest: &str,
    ) -> Result<Arc<PersistedPrelinkEntry>, PrelinkLookupMissReason> {
        let cache_key = (upstream_key.to_string(), interface_digest.to_string());
        {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = guard.entries.get(&cache_key).cloned() {
                if let Some(pos) = guard.lru.iter().position(|k| k == &cache_key) {
                    guard.lru.remove(pos);
                }
                guard.lru.push_back(cache_key);
                return Ok(entry);
            }
        }

        let path = self.entry_disk_path(upstream_key, interface_digest);
        let compressed = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(PrelinkLookupMissReason::InterfaceChanged);
            }
            Err(_) => {
                return Err(PrelinkLookupMissReason::ValidationFailed);
            }
        };
        let Ok(raw) = zstd::stream::decode_all(compressed.as_slice()) else {
            let _ = fs::remove_file(&path);
            return Err(PrelinkLookupMissReason::ValidationFailed);
        };
        let parsed: PersistedPrelinkEntry = match serde_json::from_slice(&raw) {
            Ok(p) => p,
            Err(_) => {
                let _ = fs::remove_file(&path);
                return Err(PrelinkLookupMissReason::ValidationFailed);
            }
        };
        if parsed.schema != PRELINK_CACHE_SCHEMA_VERSION
            || parsed.upstream_key != upstream_key
            || parsed.interface_digest != interface_digest
        {
            let _ = fs::remove_file(&path);
            return Err(PrelinkLookupMissReason::ValidationFailed);
        }
        let arc = Arc::new(parsed);
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.entries.insert(cache_key.clone(), Arc::clone(&arc));
        if let Some(pos) = guard.lru.iter().position(|k| k == &cache_key) {
            guard.lru.remove(pos);
        }
        guard.lru.push_back(cache_key);
        while guard.lru.len() > MAX_PRELINK_CACHE_ENTRIES {
            if let Some(evicted) = guard.lru.pop_front() {
                guard.entries.remove(&evicted);
                let _ = fs::remove_file(self.entry_disk_path(&evicted.0, &evicted.1));
            }
        }
        Ok(arc)
    }

    /// Checks whether `candidate` soundly hits the two-level pre-link cache (`upstream_key`
    /// universe + exact `(local_undef ∩ U, local_def ∩ U)` interface match) and pins every cached
    /// ThinLTO native `.o` in `cas`. Never probes local worker `cas` for `.dwo` blobs.
    pub fn lookup_and_pin(
        &self,
        candidate: &PrelinkCandidate,
        cas: &Arc<CasStore>,
    ) -> Result<PrelinkHit, PrelinkLookupMissReason> {
        self.lookup_and_pin_with_diag(candidate, cas)
            .map_err(|(r, _)| r)
    }

    /// Same as [`Self::lookup_and_pin`], returning compact interface-diff diagnostics on
    /// [`PrelinkLookupMissReason::InterfaceChanged`].
    pub fn lookup_and_pin_with_diag(
        &self,
        candidate: &PrelinkCandidate,
        cas: &Arc<CasStore>,
    ) -> Result<PrelinkHit, (PrelinkLookupMissReason, Option<PrelinkMissDiag>)> {
        let universe = self
            .load_universe(&candidate.upstream_key)
            .map_err(|r| (r, None))?;
        let (interface_digest, current_snapshot, proven, total) =
            compute_interface_digest_and_snapshot(
                &candidate.local_undef_syms,
                &candidate.local_defined_syms,
                &candidate.local_comdat_groups,
                &universe,
            );
        let entry = match self.load_entry(&candidate.upstream_key, &interface_digest) {
            Ok(entry) => entry,
            Err(PrelinkLookupMissReason::InterfaceChanged) => {
                let cached_snapshot = self
                    .inner
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .interface_snapshots
                    .get(&candidate.upstream_key)
                    .cloned();
                let diag = format_interface_miss_diag(
                    proven,
                    total,
                    &current_snapshot,
                    cached_snapshot.as_ref(),
                );
                return Err((PrelinkLookupMissReason::InterfaceChanged, Some(diag)));
            }
            Err(reason) => return Err((reason, None)),
        };
        if entry.schema != PRELINK_CACHE_SCHEMA_VERSION
            || entry.upstream_key != candidate.upstream_key
            || entry.interface_digest != interface_digest
            || !validate_prelink_entries(&entry.entries, candidate.split_dwarf_scope_dir.as_deref())
        {
            let cache_key = (candidate.upstream_key.clone(), interface_digest.clone());
            {
                let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                guard.entries.remove(&cache_key);
                guard.lru.retain(|k| k != &cache_key);
            }
            let _ = fs::remove_file(self.entry_disk_path(&candidate.upstream_key, &interface_digest));
            return Err((PrelinkLookupMissReason::ValidationFailed, None));
        }

        let mut cas_pins = Vec::with_capacity(entry.entries.len());
        let mut pinned_digests: HashSet<&str> = HashSet::with_capacity(entry.entries.len());
        for obj in &entry.entries {
            if !pinned_digests.insert(obj.obj_digest.as_str()) {
                continue;
            }
            let key = CasBlobKey::new(&obj.obj_digest, false);
            match cas.pin(&key, PRELINK_CAS_PIN_GRACE) {
                Ok(pin) => cas_pins.push(pin),
                Err(_) => return Err((PrelinkLookupMissReason::CasObjectEvicted, None)),
            }
        }

        Ok(PrelinkHit {
            entries: entry.entries.clone(),
            cas_pins,
        })
    }

    /// Persists a verified DTLTO pre-link result (after `Distribute` + `rust-lld` succeeded).
    /// Fails closed (returns `Ok(false)`) if `entries` fails validation, any unconditional `.bc`
    /// was absent from `entries`, any staged `.bc` lacks a ThinLTO summary block or valid
    /// `SYMTAB_BLOCK` (25), or any upstream non-`.bc` input cannot be parsed for `U`.
    pub fn insert_from_completed_in_cas(
        &self,
        candidate: &PrelinkCandidate,
        entries: Vec<PrelinkCachedObject>,
        dtlto_host_dir: &Path,
        cas: &Arc<CasStore>,
    ) -> anyhow::Result<bool> {
        if !validate_prelink_entries(&entries, candidate.split_dwarf_scope_dir.as_deref()) {
            return Ok(false);
        }

        let all_bc_set: HashSet<&str> = candidate
            .all_bc_names
            .iter()
            .map(String::as_str)
            .collect();
        let mut compiled_bcs: HashSet<&str> = HashSet::with_capacity(entries.len());
        for obj in &entries {
            if !all_bc_set.contains(obj.bc_name.as_str())
                || !compiled_bcs.insert(obj.bc_name.as_str())
            {
                tracing::debug!(
                    bc_name = %obj.bc_name,
                    "skipping prelink cache insert: duplicate or unknown bc_name in entries"
                );
                return Ok(false);
            }
        }
        for req_bc in &candidate.unconditional_bc_names {
            if !compiled_bcs.contains(req_bc.as_str()) {
                tracing::debug!(
                    bc_name = %req_bc,
                    "skipping prelink cache insert: unconditional .bc was not compiled via DTLTO Distribute"
                );
                return Ok(false);
            }
        }

        let mut bc_roles_by_name: HashMap<String, BcSymRoles> =
            HashMap::with_capacity(candidate.all_bc_names.len());

        // Parallel 8-thread pass over staged `.bc` files verifying ThinLTO summary presence
        // (and NO FullLTO/RegularLTO) while extracting role-typed `IRSymtab` symbols.
        if !candidate.all_bc_names.is_empty() {
            let num_threads = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
                .min(PRELINK_PARALLEL_THREADS)
                .min(candidate.all_bc_names.len())
                .max(1);
            let chunk_size = candidate.all_bc_names.len().div_ceil(num_threads);
            let bc_results: Vec<Option<Vec<(String, BcSymRoles)>>> = std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(num_threads);
                for chunk in candidate.all_bc_names.chunks(chunk_size) {
                    handles.push(scope.spawn(move || -> Option<Vec<(String, BcSymRoles)>> {
                        let mut out = Vec::with_capacity(chunk.len());
                        for name in chunk {
                            let p = dtlto_host_dir.join(name);
                            let res = scan_bc_file_summary_and_irsymtab(&p);
                            if !res.has_thinlto_summary {
                                return None;
                            }
                            let roles = res.sym_roles?;
                            out.push((name.clone(), roles));
                        }
                        Some(out)
                    }));
                }
                handles
                    .into_iter()
                    .map(|h| h.join().ok().flatten())
                    .collect()
            });
            for part in bc_results {
                let Some(items) = part else {
                    tracing::debug!(
                        "skipping prelink cache insert: staged .bc lacks ThinLTO summary, contains RegularLTO module, or lacks valid SYMTAB_BLOCK"
                    );
                    return Ok(false);
                };
                for (name, roles) in items {
                    bc_roles_by_name.insert(name, roles);
                }
            }
        }

        // Parallel 8-thread pass over deduplicated `candidate.upstream_files` (hitting
        // `digest_file_syms` RAM cache first, failing closed on any unrecognized/malformed file).
        let mut file_syms_by_digest: HashMap<String, Arc<UpstreamFileSyms>> =
            HashMap::with_capacity(candidate.upstream_files.len());
        if !candidate.upstream_files.is_empty() {
            let mut misses: Vec<(PathBuf, String)> = Vec::new();
            {
                let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                for (path, digest) in &candidate.upstream_files {
                    if let Some(cached) = guard.digest_file_syms.get(digest) {
                        file_syms_by_digest.insert(digest.clone(), Arc::clone(cached));
                    } else {
                        misses.push((path.clone(), digest.clone()));
                    }
                }
            }
            if !misses.is_empty() {
                let num_threads = std::thread::available_parallelism()
                    .map(|n| n.get())
                    .unwrap_or(1)
                    .min(PRELINK_PARALLEL_THREADS)
                    .min(misses.len())
                    .max(1);
                let chunk_size = misses.len().div_ceil(num_threads);
                let miss_results: Vec<Option<Vec<(String, UpstreamFileSyms)>>> =
                    std::thread::scope(|scope| {
                        let mut handles = Vec::with_capacity(num_threads);
                        for chunk in misses.chunks(chunk_size) {
                            handles.push(scope.spawn(
                                move || -> Option<Vec<(String, UpstreamFileSyms)>> {
                                    let mut out = Vec::with_capacity(chunk.len());
                                    for (path, digest) in chunk {
                                        let syms = extract_upstream_file_syms(path).ok()??;
                                        out.push((digest.clone(), syms));
                                    }
                                    Some(out)
                                },
                            ));
                        }
                        handles
                            .into_iter()
                            .map(|h| h.join().ok().flatten())
                            .collect()
                    });
                let mut newly_extracted: Vec<(String, Arc<UpstreamFileSyms>)> =
                    Vec::with_capacity(misses.len());
                for part in miss_results {
                    let Some(items) = part else {
                        tracing::debug!(
                            "skipping prelink cache insert: upstream file symbol universe extraction failed closed"
                        );
                        return Ok(false);
                    };
                    for (digest, syms) in items {
                        let arc = Arc::new(syms);
                        file_syms_by_digest.insert(digest.clone(), Arc::clone(&arc));
                        newly_extracted.push((digest, arc));
                    }
                }
                let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                for (digest, arc) in newly_extracted {
                    if guard.digest_file_syms.len() >= MAX_CACHED_DIGEST_SYM_HASHES {
                        guard.digest_file_syms.clear();
                    }
                    guard.digest_file_syms.insert(digest, arc);
                }
            }
        }

        // Verify every referenced `.o` blob exists in worker CAS before persisting (never check
        // worker local CAS for `.dwo` digests).
        for obj in &entries {
            let key = CasBlobKey::new(&obj.obj_digest, false);
            if !cas.contains_and_touch(&key) {
                return Ok(false);
            }
        }

        let Some(universe) =
            build_role_split_universe(candidate, &bc_roles_by_name, &file_syms_by_digest)
        else {
            return Ok(false);
        };

        let (interface_digest, snapshot, _, _) = compute_interface_digest_and_snapshot(
            &candidate.local_undef_syms,
            &candidate.local_defined_syms,
            &candidate.local_comdat_groups,
            &universe,
        );

        let universe_raw = universe.encode_v3();
        let universe_compressed = zstd::bulk::compress(&universe_raw, 1)?;
        let universe_path = self.universe_disk_path(&candidate.upstream_key);
        let mut tmp_u = tempfile::NamedTempFile::new_in(&self.dir)?;
        tmp_u.write_all(&universe_compressed)?;
        tmp_u.flush()?;
        tmp_u.persist(&universe_path).map_err(|e| e.error)?;

        let entry = Arc::new(PersistedPrelinkEntry {
            schema: PRELINK_CACHE_SCHEMA_VERSION.to_string(),
            upstream_key: candidate.upstream_key.clone(),
            interface_digest: interface_digest.clone(),
            entries,
        });
        let json_bytes = serde_json::to_vec(entry.as_ref())?;
        let compressed = zstd::bulk::compress(&json_bytes, 1)?;
        let final_path = self.entry_disk_path(&candidate.upstream_key, &interface_digest);
        let mut tmp = tempfile::NamedTempFile::new_in(&self.dir)?;
        tmp.write_all(&compressed)?;
        tmp.flush()?;
        tmp.persist(&final_path).map_err(|e| e.error)?;

        let universe_arc = Arc::new(universe);
        let cache_key = (candidate.upstream_key.clone(), interface_digest);
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .universes
            .insert(candidate.upstream_key.clone(), universe_arc);
        guard
            .interface_snapshots
            .insert(candidate.upstream_key.clone(), snapshot);
        if let Some(pos) = guard
            .universe_lru
            .iter()
            .position(|k| k == &candidate.upstream_key)
        {
            guard.universe_lru.remove(pos);
        }
        guard.universe_lru.push_back(candidate.upstream_key.clone());
        while guard.universe_lru.len() > MAX_CACHED_UPSTREAM_UNIVERSES {
            if let Some(evicted) = guard.universe_lru.pop_front() {
                guard.universes.remove(&evicted);
                guard.interface_snapshots.remove(&evicted);
                let _ = fs::remove_file(self.universe_disk_path(&evicted));
            }
        }

        guard.entries.insert(cache_key.clone(), Arc::clone(&entry));
        if let Some(pos) = guard.lru.iter().position(|k| k == &cache_key) {
            guard.lru.remove(pos);
        }
        guard.lru.push_back(cache_key);
        while guard.lru.len() > MAX_PRELINK_CACHE_ENTRIES {
            if let Some(evicted) = guard.lru.pop_front() {
                guard.entries.remove(&evicted);
                let _ = fs::remove_file(self.entry_disk_path(&evicted.0, &evicted.1));
            }
        }
        Ok(true)
    }
}

#[cfg(test)]
pub(crate) fn bc_bytes_have_thinlto_summary(raw: &[u8]) -> bool {
    scan_bc_summary_and_irsymtab_opts(std::io::Cursor::new(raw), 0, raw.len() as u64, false)
        .has_thinlto_summary
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BcSymRoles {
    /// Defined non-undefined symbol hashes (both full and base before `@`, from both `Name` and `IRName`).
    pub def_hashes: Vec<[u8; 16]>,
    /// Exact unversioned (`!contains('@')`) global non-format-specific defined symbol hashes
    /// (used as `trigger_syms` for `--start-lib` `.bc` anchor nodes).
    pub exact_def_hashes: Vec<[u8; 16]>,
    /// Subset of `def_hashes` with `FB_used` set.
    pub used_def_hashes: Vec<[u8; 16]>,
    /// Exact unversioned (`!contains('@')`) global non-format-specific undefined symbol hashes with `FB_undefined` set and `FB_weak` clear.
    pub strong_undef_hashes: Vec<[u8; 16]>,
    /// Undefined symbol hashes with `FB_undefined` and `FB_weak` both set.
    pub weak_undef_hashes: Vec<[u8; 16]>,
    /// COMDAT group signature hashes from `IRSymtab` `Comdats`.
    pub comdat_hashes: Vec<[u8; 16]>,
    /// Sorted, deduplicated union of all symbol hashes (`Name`, `IRName`, and `Comdats`, full & base).
    pub all_sym_hashes: Vec<[u8; 16]>,
}

impl BcSymRoles {
    /// Returns sorted, deduplicated union of all role hashes (v7 compatibility & full `u_def` universe).
    pub fn all_sym_hashes(&self) -> Vec<[u8; 16]> {
        self.all_sym_hashes.clone()
    }
}

pub(crate) struct BcSummaryAndSymbols {
    pub has_thinlto_summary: bool,
    /// `None` if `SYMTAB_BLOCK` / `STRTAB_BLOCK` was absent, duplicate, `Version` not in `3 | 4`, or malformed.
    pub sym_roles: Option<BcSymRoles>,
}

impl BcSummaryAndSymbols {
    pub(crate) fn sym_hashes(&self) -> Option<Vec<[u8; 16]>> {
        self.sym_roles.as_ref().map(BcSymRoles::all_sym_hashes)
    }
}

pub(crate) fn bc_file_has_thinlto_summary(path: &Path) -> bool {
    let Ok(file) = File::open(path) else {
        return false;
    };
    let Ok(meta) = file.metadata() else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    scan_bc_summary_and_irsymtab_opts(file, 0, meta.len(), false).has_thinlto_summary
}

pub(crate) fn scan_bc_file_summary_and_irsymtab(path: &Path) -> BcSummaryAndSymbols {
    let Ok(file) = File::open(path) else {
        return BcSummaryAndSymbols {
            has_thinlto_summary: false,
            sym_roles: None,
        };
    };
    let Ok(meta) = file.metadata() else {
        return BcSummaryAndSymbols {
            has_thinlto_summary: false,
            sym_roles: None,
        };
    };
    if !meta.is_file() {
        return BcSummaryAndSymbols {
            has_thinlto_summary: false,
            sym_roles: None,
        };
    }
    scan_bc_summary_and_irsymtab(file, 0, meta.len())
}

pub(crate) fn scan_bc_summary_and_irsymtab<R: Read + Seek>(
    src: R,
    base_off: u64,
    total_len: u64,
) -> BcSummaryAndSymbols {
    scan_bc_summary_and_irsymtab_opts(src, base_off, total_len, true)
}

fn scan_bc_summary_and_irsymtab_opts<R: Read + Seek>(
    mut src: R,
    base_off: u64,
    total_len: u64,
    parse_irsymtab: bool,
) -> BcSummaryAndSymbols {
    const BITCODE_WRAPPER_MAGIC: [u8; 4] = [0xde, 0xc0, 0x17, 0x0b];
    const LLVM_BC_MAGIC: [u8; 4] = *b"BC\xc0\xde";
    const BLOCKINFO_BLOCK_ID: u64 = 0;
    const BLOCKINFO_CODE_SETBID: u64 = 1;
    const MODULE_BLOCK_ID: u64 = 8;
    const GLOBALVAL_SUMMARY_BLOCK_ID: u64 = 20;
    const FULLLTO_GLOBALVAL_SUMMARY_BLOCK_ID: u64 = 24;
    const BUF_SIZE: usize = 64 * 1024;

    let fail = || BcSummaryAndSymbols {
        has_thinlto_summary: false,
        sym_roles: None,
    };

    if total_len < 4 {
        return fail();
    }
    if src.seek(SeekFrom::Start(base_off)).is_err() {
        return fail();
    }
    let mut head = [0u8; 20];
    let head_read = (total_len.min(20)) as usize;
    if src.read_exact(&mut head[..head_read]).is_err() {
        return fail();
    }

    let (stream_off, stream_len) =
        if head_read >= 20 && head[0..4] == BITCODE_WRAPPER_MAGIC {
            let rel_off = u64::from(read_u32_le(&head, 8));
            let sz = u64::from(read_u32_le(&head, 12));
            let Some(end) = rel_off.checked_add(sz) else {
                return fail();
            };
            if end > total_len {
                return fail();
            }
            let Some(abs_off) = base_off.checked_add(rel_off) else {
                return fail();
            };
            (abs_off, sz)
        } else {
            (base_off, total_len)
        };

    if stream_len < 4 {
        return fail();
    }
    if src.seek(SeekFrom::Start(stream_off)).is_err() {
        return fail();
    }
    let mut magic = [0u8; 4];
    if src.read_exact(&mut magic).is_err() || magic != LLVM_BC_MAGIC {
        return fail();
    }

    struct BcBitReader<S: Read + Seek> {
        src: S,
        base_off: u64,
        stream_len: u64,
        bit_pos: u64,
        buf: Vec<u8>,
        buf_start: u64,
        buf_len: usize,
    }

    impl<S: Read + Seek> BcBitReader<S> {
        fn new(src: S, base_off: u64, stream_len: u64) -> Self {
            Self {
                src,
                base_off,
                stream_len,
                bit_pos: 0,
                buf: vec![0u8; BUF_SIZE],
                buf_start: 0,
                buf_len: 0,
            }
        }
        fn total_bits(&self) -> Option<u64> {
            self.stream_len.checked_mul(8)
        }
        fn remaining_bits(&self) -> u64 {
            self.total_bits().unwrap_or(0).saturating_sub(self.bit_pos)
        }
        fn byte_at(&mut self, rel_byte: u64) -> Option<u8> {
            if rel_byte >= self.stream_len {
                return None;
            }
            if rel_byte >= self.buf_start && rel_byte < self.buf_start + self.buf_len as u64 {
                return Some(self.buf[(rel_byte - self.buf_start) as usize]);
            }
            let abs_off = self.base_off.checked_add(rel_byte)?;
            self.src.seek(SeekFrom::Start(abs_off)).ok()?;
            let to_read = ((self.stream_len - rel_byte).min(self.buf.len() as u64)) as usize;
            let mut filled = 0usize;
            while filled < to_read {
                match self.src.read(&mut self.buf[filled..to_read]) {
                    Ok(0) => break,
                    Ok(n) => filled += n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => return None,
                }
            }
            if filled == 0 {
                return None;
            }
            self.buf_start = rel_byte;
            self.buf_len = filled;
            Some(self.buf[0])
        }
        fn read_bytes_at(&mut self, rel_byte: u64, len: usize) -> Option<Vec<u8>> {
            let end_byte = rel_byte.checked_add(len as u64)?;
            if end_byte > self.stream_len {
                return None;
            }
            let abs_off = self.base_off.checked_add(rel_byte)?;
            self.src.seek(SeekFrom::Start(abs_off)).ok()?;
            let mut out = vec![0u8; len];
            self.src.read_exact(&mut out).ok()?;
            Some(out)
        }
        fn read_bits(&mut self, n: u32) -> Option<u64> {
            if n == 0 {
                return Some(0);
            }
            if n > 64 || u64::from(n) > self.remaining_bits() {
                return None;
            }
            let mut val = 0u64;
            let mut shift = 0u32;
            let mut rem = n;
            while rem > 0 {
                let byte_idx = self.bit_pos / 8;
                let bit_off = (self.bit_pos % 8) as u32;
                let avail = (8 - bit_off).min(rem);
                let mask = ((1u16 << avail) - 1) as u8;
                let b = self.byte_at(byte_idx)?;
                let bits = ((b >> bit_off) & mask) as u64;
                val |= bits << shift;
                self.bit_pos = self.bit_pos.checked_add(u64::from(avail))?;
                shift += avail;
                rem -= avail;
            }
            Some(val)
        }
        fn read_vbr(&mut self, width: u32) -> Option<u64> {
            if !(2..=32).contains(&width) {
                return None;
            }
            let cont_bit = 1u64 << (width - 1);
            let data_mask = cont_bit - 1;
            let mut result = 0u64;
            let mut shift = 0u32;
            loop {
                let piece = self.read_bits(width)?;
                let payload = piece & data_mask;
                if shift >= 64 || (shift > 0 && (payload >> (64 - shift)) != 0) {
                    return None;
                }
                result |= payload << shift;
                if (piece & cont_bit) == 0 {
                    return Some(result);
                }
                shift = shift.checked_add(width - 1)?;
            }
        }
        fn align32(&mut self) -> Option<()> {
            let rem = self.bit_pos % 32;
            if rem != 0 {
                let pad = 32 - rem;
                if pad > self.remaining_bits() {
                    return None;
                }
                self.bit_pos = self.bit_pos.checked_add(pad)?;
            }
            Some(())
        }
        fn skip_bytes(&mut self, bytes: u64) -> Option<()> {
            let bits = bytes.checked_mul(8)?;
            if bits > self.remaining_bits() {
                return None;
            }
            self.bit_pos = self.bit_pos.checked_add(bits)?;
            Some(())
        }
    }

    #[derive(Clone, Copy)]
    enum BcAbbrevOp {
        Literal(u64),
        Fixed(u32),
        Vbr(u32),
        Array,
        Char6,
        Blob,
    }

    fn parse_bc_abbrev<S: Read + Seek>(r: &mut BcBitReader<S>) -> Option<Vec<BcAbbrevOp>> {
        let num_ops = usize::try_from(r.read_vbr(5)?).ok()?;
        if num_ops > 1024 {
            return None;
        }
        let mut ops = Vec::with_capacity(num_ops);
        for _ in 0..num_ops {
            let is_lit = r.read_bits(1)?;
            if is_lit == 1 {
                let lit = r.read_vbr(8)?;
                ops.push(BcAbbrevOp::Literal(lit));
            } else {
                let enc = r.read_bits(3)?;
                match enc {
                    1 => {
                        let w = u32::try_from(r.read_vbr(5)?).ok()?;
                        if w > 64 {
                            return None;
                        }
                        ops.push(BcAbbrevOp::Fixed(w));
                    }
                    2 => {
                        let w = u32::try_from(r.read_vbr(5)?).ok()?;
                        if !(2..=32).contains(&w) {
                            return None;
                        }
                        ops.push(BcAbbrevOp::Vbr(w));
                    }
                    3 => ops.push(BcAbbrevOp::Array),
                    4 => ops.push(BcAbbrevOp::Char6),
                    5 => ops.push(BcAbbrevOp::Blob),
                    _ => return None,
                }
            }
        }
        Some(ops)
    }

    fn parse_bc_blockinfo_block<S: Read + Seek>(
        r: &mut BcBitReader<S>,
        abbrev_width: u32,
        block_end_bit: u64,
        blockinfo_abbrevs: &mut HashMap<u64, Vec<Vec<BcAbbrevOp>>>,
        total_abbrev_ops: &mut usize,
    ) -> Option<()> {
        let mut current_bid: Option<u64> = None;
        while r.bit_pos < block_end_bit {
            let id = r.read_bits(abbrev_width)?;
            match id {
                0 => {
                    r.align32()?;
                    return (r.bit_pos <= block_end_bit).then_some(());
                }
                2 => {
                    let bid = current_bid?;
                    let ops = parse_bc_abbrev(r)?;
                    *total_abbrev_ops = total_abbrev_ops.checked_add(ops.len())?;
                    if *total_abbrev_ops > MAX_BITCODE_ABBREV_OPS {
                        return None;
                    }
                    let list = blockinfo_abbrevs.entry(bid).or_default();
                    if list.len() >= MAX_BITCODE_ABBREVS {
                        return None;
                    }
                    list.push(ops);
                }
                3 => {
                    let code = r.read_vbr(6)?;
                    let num_ops = r.read_vbr(6)?;
                    if num_ops.checked_mul(6).is_none_or(|b| b > r.remaining_bits()) {
                        return None;
                    }
                    if code == BLOCKINFO_CODE_SETBID {
                        if num_ops == 0 {
                            return None;
                        }
                        current_bid = Some(r.read_vbr(6)?);
                        for _ in 1..num_ops {
                            r.read_vbr(6)?;
                        }
                    } else {
                        for _ in 0..num_ops {
                            r.read_vbr(6)?;
                        }
                    }
                }
                _ => return None,
            }
            if r.bit_pos > block_end_bit {
                return None;
            }
        }
        None
    }

    fn read_bc_scalar_op<S: Read + Seek>(r: &mut BcBitReader<S>, op: BcAbbrevOp) -> Option<u64> {
        match op {
            BcAbbrevOp::Literal(v) => Some(v),
            BcAbbrevOp::Fixed(w) => r.read_bits(w),
            BcAbbrevOp::Vbr(w) => r.read_vbr(w),
            BcAbbrevOp::Char6 => r.read_bits(6),
            BcAbbrevOp::Array | BcAbbrevOp::Blob => None,
        }
    }

    fn consume_bc_abbrev_tail_skip<S: Read + Seek>(
        r: &mut BcBitReader<S>,
        tail: &[BcAbbrevOp],
    ) -> Option<()> {
        let mut i = 0usize;
        while i < tail.len() {
            match tail[i] {
                BcAbbrevOp::Literal(_) => {}
                BcAbbrevOp::Fixed(w) => {
                    r.read_bits(w)?;
                }
                BcAbbrevOp::Vbr(w) => {
                    r.read_vbr(w)?;
                }
                BcAbbrevOp::Char6 => {
                    r.read_bits(6)?;
                }
                BcAbbrevOp::Array => {
                    let elem = *tail.get(i + 1)?;
                    let min_elem_bits: u64 = match elem {
                        BcAbbrevOp::Fixed(w) if w > 0 => u64::from(w),
                        BcAbbrevOp::Vbr(w) if w >= 2 => u64::from(w),
                        BcAbbrevOp::Char6 => 6,
                        _ => return None,
                    };
                    let count = r.read_vbr(6)?;
                    if count
                        .checked_mul(min_elem_bits)
                        .is_none_or(|b| b > r.remaining_bits())
                    {
                        return None;
                    }
                    for _ in 0..count {
                        read_bc_scalar_op(r, elem)?;
                    }
                    i += 1;
                }
                BcAbbrevOp::Blob => {
                    let len = r.read_vbr(6)?;
                    r.align32()?;
                    r.skip_bytes(len)?;
                    r.align32()?;
                }
            }
            i += 1;
        }
        Some(())
    }

    fn scan_module_block_summary<S: Read + Seek>(
        r: &mut BcBitReader<S>,
        abbrev_width: u32,
        block_end_bit: u64,
        blockinfo_abbrevs: &HashMap<u64, Vec<Vec<BcAbbrevOp>>>,
    ) -> Option<bool> {
        let mut saw_thin_summary = false;
        let mut saw_full_summary = false;
        let mut local_blockinfo: HashMap<u64, Vec<Vec<BcAbbrevOp>>> = blockinfo_abbrevs.clone();
        let mut abbrevs: Vec<Vec<BcAbbrevOp>> = local_blockinfo
            .get(&MODULE_BLOCK_ID)
            .cloned()
            .unwrap_or_default();
        let mut total_abbrev_ops: usize = abbrevs.iter().map(Vec::len).sum::<usize>()
            + local_blockinfo
                .values()
                .flat_map(|v| v.iter())
                .map(Vec::len)
                .sum::<usize>();
        while r.bit_pos < block_end_bit {
            let id = r.read_bits(abbrev_width)?;
            match id {
                0 => {
                    r.align32()?;
                    return (r.bit_pos <= block_end_bit)
                        .then_some(saw_thin_summary && !saw_full_summary);
                }
                1 => {
                    let child_id = r.read_vbr(8)?;
                    let child_abbrev = r.read_vbr(4)?;
                    if !(2..=32).contains(&child_abbrev) {
                        return None;
                    }
                    r.align32()?;
                    let words = r.read_bits(32)?;
                    let bytes = words.checked_mul(4)?;
                    let sub_end = bytes.checked_mul(8).and_then(|b| r.bit_pos.checked_add(b))?;
                    if sub_end > block_end_bit {
                        return None;
                    }
                    if child_id == FULLLTO_GLOBALVAL_SUMMARY_BLOCK_ID {
                        saw_full_summary = true;
                    } else if child_id == GLOBALVAL_SUMMARY_BLOCK_ID {
                        saw_thin_summary = true;
                    }
                    if child_id == BLOCKINFO_BLOCK_ID {
                        parse_bc_blockinfo_block(
                            r,
                            child_abbrev as u32,
                            sub_end,
                            &mut local_blockinfo,
                            &mut total_abbrev_ops,
                        )?;
                        r.bit_pos = sub_end;
                    } else {
                        r.skip_bytes(bytes)?;
                    }
                }
                2 => {
                    if abbrevs.len() >= MAX_BITCODE_ABBREVS {
                        return None;
                    }
                    let ops = parse_bc_abbrev(r)?;
                    total_abbrev_ops = total_abbrev_ops.checked_add(ops.len())?;
                    if total_abbrev_ops > MAX_BITCODE_ABBREV_OPS {
                        return None;
                    }
                    abbrevs.push(ops);
                }
                3 => {
                    let _code = r.read_vbr(6)?;
                    let num_ops = r.read_vbr(6)?;
                    if num_ops.checked_mul(6).is_none_or(|b| b > r.remaining_bits()) {
                        return None;
                    }
                    for _ in 0..num_ops {
                        r.read_vbr(6)?;
                    }
                }
                other => {
                    let idx = usize::try_from(other.checked_sub(4)?).ok()?;
                    let ops = abbrevs.get(idx)?;
                    let first = *ops.first()?;
                    read_bc_scalar_op(r, first)?;
                    consume_bc_abbrev_tail_skip(r, &ops[1..])?;
                }
            }
            if r.bit_pos > block_end_bit {
                return None;
            }
        }
        None
    }

    fn read_blob_block<S: Read + Seek>(
        r: &mut BcBitReader<S>,
        abbrev_width: u32,
        block_end_bit: u64,
        seeded_abbrevs: &[Vec<BcAbbrevOp>],
        expected_blob_code: u64,
        max_blob_bytes: usize,
    ) -> Option<Vec<u8>> {
        let mut blob_out: Option<Vec<u8>> = None;
        let mut abbrevs: Vec<Vec<BcAbbrevOp>> = seeded_abbrevs.to_vec();
        let mut total_abbrev_ops: usize = abbrevs.iter().map(Vec::len).sum();
        while r.bit_pos < block_end_bit {
            let id = r.read_bits(abbrev_width)?;
            match id {
                0 => {
                    r.align32()?;
                    if r.bit_pos > block_end_bit {
                        return None;
                    }
                    return blob_out;
                }
                1 => return None,
                2 => {
                    if abbrevs.len() >= MAX_BITCODE_ABBREVS {
                        return None;
                    }
                    let ops = parse_bc_abbrev(r)?;
                    total_abbrev_ops = total_abbrev_ops.checked_add(ops.len())?;
                    if total_abbrev_ops > MAX_BITCODE_ABBREV_OPS {
                        return None;
                    }
                    abbrevs.push(ops);
                }
                3 => {
                    let code = r.read_vbr(6)?;
                    let num_ops = r.read_vbr(6)?;
                    if num_ops.checked_mul(6).is_none_or(|b| b > r.remaining_bits()) {
                        return None;
                    }
                    if code == expected_blob_code {
                        if blob_out.is_some() {
                            return None;
                        }
                        let cap = usize::try_from(num_ops).ok()?;
                        if cap > max_blob_bytes {
                            return None;
                        }
                        let mut bytes = Vec::with_capacity(cap);
                        for _ in 0..num_ops {
                            bytes.push(u8::try_from(r.read_vbr(6)?).ok()?);
                        }
                        blob_out = Some(bytes);
                    } else {
                        for _ in 0..num_ops {
                            r.read_vbr(6)?;
                        }
                    }
                }
                other => {
                    let idx = usize::try_from(other.checked_sub(4)?).ok()?;
                    let ops = abbrevs.get(idx)?;
                    let first = *ops.first()?;
                    let code = read_bc_scalar_op(r, first)?;
                    if code == expected_blob_code {
                        if blob_out.is_some() {
                            return None;
                        }
                        let mut bytes: Vec<u8> = Vec::new();
                        let tail = &ops[1..];
                        let mut i = 0usize;
                        while i < tail.len() {
                            match tail[i] {
                                BcAbbrevOp::Literal(v) => {
                                    if bytes.len() >= max_blob_bytes {
                                        return None;
                                    }
                                    bytes.push(u8::try_from(v).ok()?);
                                }
                                BcAbbrevOp::Fixed(w) => {
                                    if bytes.len() >= max_blob_bytes {
                                        return None;
                                    }
                                    bytes.push(u8::try_from(r.read_bits(w)?).ok()?);
                                }
                                BcAbbrevOp::Vbr(w) => {
                                    if bytes.len() >= max_blob_bytes {
                                        return None;
                                    }
                                    bytes.push(u8::try_from(r.read_vbr(w)?).ok()?);
                                }
                                BcAbbrevOp::Char6 => {
                                    if bytes.len() >= max_blob_bytes {
                                        return None;
                                    }
                                    bytes.push(decode_bitcode_char6(r.read_bits(6)?)?);
                                }
                                BcAbbrevOp::Array => {
                                    let elem = *tail.get(i + 1)?;
                                    let min_elem_bits: u64 = match elem {
                                        BcAbbrevOp::Fixed(w) if w > 0 => u64::from(w),
                                        BcAbbrevOp::Vbr(w) if w >= 2 => u64::from(w),
                                        BcAbbrevOp::Char6 => 6,
                                        _ => return None,
                                    };
                                    let count = r.read_vbr(6)?;
                                    if count
                                        .checked_mul(min_elem_bits)
                                        .is_none_or(|b| b > r.remaining_bits())
                                    {
                                        return None;
                                    }
                                    let count_usize = usize::try_from(count).ok()?;
                                    if bytes
                                        .len()
                                        .checked_add(count_usize)
                                        .is_none_or(|t| t > max_blob_bytes)
                                    {
                                        return None;
                                    }
                                    bytes.reserve(count_usize);
                                    for _ in 0..count {
                                        let b = match elem {
                                            BcAbbrevOp::Char6 => {
                                                decode_bitcode_char6(r.read_bits(6)?)?
                                            }
                                            _ => u8::try_from(read_bc_scalar_op(r, elem)?).ok()?,
                                        };
                                        bytes.push(b);
                                    }
                                    i += 1;
                                }
                                BcAbbrevOp::Blob => {
                                    let len = r.read_vbr(6)?;
                                    r.align32()?;
                                    let len_usize = usize::try_from(len).ok()?;
                                    if bytes
                                        .len()
                                        .checked_add(len_usize)
                                        .is_none_or(|t| t > max_blob_bytes)
                                    {
                                        return None;
                                    }
                                    let avail_bytes = block_end_bit.saturating_sub(r.bit_pos) / 8;
                                    if len > avail_bytes {
                                        return None;
                                    }
                                    let start_byte = r.bit_pos / 8;
                                    let chunk = r.read_bytes_at(start_byte, len_usize)?;
                                    if bytes.is_empty() {
                                        bytes = chunk;
                                    } else {
                                        bytes.extend_from_slice(&chunk);
                                    }
                                    r.skip_bytes(len)?;
                                    r.align32()?;
                                }
                            }
                            i += 1;
                        }
                        blob_out = Some(bytes);
                    } else {
                        consume_bc_abbrev_tail_skip(r, &ops[1..])?;
                    }
                }
            }
            if r.bit_pos > block_end_bit {
                return None;
            }
        }
        None
    }

    fn parse_irsymtab_and_strtab(symtab: &[u8], strtab: &[u8]) -> Option<BcSymRoles> {
        if symtab.len() < LLVM_IRSYMTAB_HEADER_BYTES {
            return None;
        }
        let version = read_u32_le(symtab, 0);
        if !matches!(version, 3 | 4) {
            return None;
        }
        let comdats_off = usize::try_from(read_u32_le(symtab, 20)).ok()?;
        let comdats_cnt = usize::try_from(read_u32_le(symtab, 24)).ok()?;
        let symbols_off = usize::try_from(read_u32_le(symtab, 28)).ok()?;
        let symbols_cnt = usize::try_from(read_u32_le(symtab, 32)).ok()?;

        if comdats_cnt > 0 {
            if comdats_off < LLVM_IRSYMTAB_HEADER_BYTES {
                return None;
            }
            let span = comdats_cnt.checked_mul(LLVM_IRSYMTAB_COMDAT_ENTRY_BYTES)?;
            let end = comdats_off.checked_add(span)?;
            if end > symtab.len() {
                return None;
            }
        }
        if symbols_cnt > 0 {
            if symbols_off < LLVM_IRSYMTAB_HEADER_BYTES {
                return None;
            }
            let span = symbols_cnt.checked_mul(LLVM_IRSYMTAB_SYMBOL_ENTRY_BYTES)?;
            let end = symbols_off.checked_add(span)?;
            if end > symtab.len() {
                return None;
            }
        }

        let slice_strtab = |off: u32, size: u32| -> Option<&[u8]> {
            let start = usize::try_from(off).ok()?;
            let len = usize::try_from(size).ok()?;
            let end = start.checked_add(len)?;
            strtab.get(start..end)
        };

        let mut roles = BcSymRoles {
            comdat_hashes: Vec::with_capacity(comdats_cnt),
            ..BcSymRoles::default()
        };
        for idx in 0..comdats_cnt {
            let base = comdats_off + idx * LLVM_IRSYMTAB_COMDAT_ENTRY_BYTES;
            let name_off = read_u32_le(symtab, base);
            let name_sz = read_u32_le(symtab, base + 4);
            let name = slice_strtab(name_off, name_sz)?;
            push_sym_bytes_and_base_hash(&mut roles.comdat_hashes, name);
            push_sym_bytes_and_base_hash(&mut roles.all_sym_hashes, name);
        }
        for idx in 0..symbols_cnt {
            let base = symbols_off + idx * LLVM_IRSYMTAB_SYMBOL_ENTRY_BYTES;
            let name_off = read_u32_le(symtab, base);
            let name_sz = read_u32_le(symtab, base + 4);
            let ir_name_off = read_u32_le(symtab, base + 8);
            let ir_name_sz = read_u32_le(symtab, base + 12);
            let flags = read_u32_le(symtab, base + 20);
            let is_undef = (flags & IRSYMTAB_FB_UNDEFINED) != 0;
            let is_weak = (flags & IRSYMTAB_FB_WEAK) != 0;
            let is_used = (flags & IRSYMTAB_FB_USED) != 0;
            let is_global = (flags & IRSYMTAB_FB_GLOBAL) != 0;
            let is_format_specific = (flags & IRSYMTAB_FB_FORMAT_SPECIFIC) != 0;

            let name = slice_strtab(name_off, name_sz)?;
            let ir_name = slice_strtab(ir_name_off, ir_name_sz)?;
            push_sym_bytes_and_base_hash(&mut roles.all_sym_hashes, name);
            push_sym_bytes_and_base_hash(&mut roles.all_sym_hashes, ir_name);
            if is_undef {
                if is_weak {
                    push_sym_bytes_and_base_hash(&mut roles.weak_undef_hashes, name);
                    push_sym_bytes_and_base_hash(&mut roles.weak_undef_hashes, ir_name);
                } else if is_global
                    && !is_format_specific
                    && !name.is_empty()
                    && !name.contains(&b'@')
                {
                    roles.strong_undef_hashes.push(sym_bytes_hash128(name));
                }
            } else {
                push_sym_bytes_and_base_hash(&mut roles.def_hashes, name);
                push_sym_bytes_and_base_hash(&mut roles.def_hashes, ir_name);
                if is_global
                    && !is_format_specific
                    && !name.is_empty()
                    && !name.contains(&b'@')
                {
                    roles.exact_def_hashes.push(sym_bytes_hash128(name));
                }
                if is_used && is_global && !is_format_specific {
                    push_sym_bytes_and_base_hash(&mut roles.used_def_hashes, name);
                    push_sym_bytes_and_base_hash(&mut roles.used_def_hashes, ir_name);
                }
            }
        }
        roles.def_hashes.sort_unstable();
        roles.def_hashes.dedup();
        roles.exact_def_hashes.sort_unstable();
        roles.exact_def_hashes.dedup();
        roles.used_def_hashes.sort_unstable();
        roles.used_def_hashes.dedup();
        roles.strong_undef_hashes.sort_unstable();
        roles.strong_undef_hashes.dedup();
        roles.weak_undef_hashes.sort_unstable();
        roles.weak_undef_hashes.dedup();
        roles.comdat_hashes.sort_unstable();
        roles.comdat_hashes.dedup();
        roles.all_sym_hashes.sort_unstable();
        roles.all_sym_hashes.dedup();
        Some(roles)
    }

    let mut reader = BcBitReader::new(src, stream_off + 4, stream_len - 4);
    let Some(total_bits) = reader.total_bits() else {
        return fail();
    };
    let mut blockinfo_abbrevs: HashMap<u64, Vec<Vec<BcAbbrevOp>>> = HashMap::new();
    let mut blockinfo_total_ops: usize = 0;
    let mut saw_module = false;
    let mut all_modules_thin = true;
    let mut symtab_blob: Option<Vec<u8>> = None;
    let mut strtab_blob: Option<Vec<u8>> = None;

    while reader.remaining_bits() >= 2 {
        let Some(id) = reader.read_bits(2) else {
            break;
        };
        if id != 1 {
            return fail();
        }
        let Some(block_id) = reader.read_vbr(8) else {
            return fail();
        };
        let Some(new_abbrev_width) = reader.read_vbr(4) else {
            return fail();
        };
        if !(2..=32).contains(&new_abbrev_width) {
            return fail();
        }
        if reader.align32().is_none() {
            return fail();
        }
        let Some(words) = reader.read_bits(32) else {
            return fail();
        };
        let Some(bytes) = words.checked_mul(4) else {
            return fail();
        };
        let Some(end_bit) = bytes.checked_mul(8).and_then(|b| reader.bit_pos.checked_add(b)) else {
            return fail();
        };
        if end_bit > total_bits {
            return fail();
        }

        if block_id == BLOCKINFO_BLOCK_ID {
            if parse_bc_blockinfo_block(
                &mut reader,
                new_abbrev_width as u32,
                end_bit,
                &mut blockinfo_abbrevs,
                &mut blockinfo_total_ops,
            )
            .is_none()
            {
                return fail();
            }
            reader.bit_pos = end_bit;
        } else if block_id == MODULE_BLOCK_ID {
            saw_module = true;
            let Some(is_thin) = scan_module_block_summary(
                &mut reader,
                new_abbrev_width as u32,
                end_bit,
                &blockinfo_abbrevs,
            ) else {
                return fail();
            };
            if !is_thin {
                all_modules_thin = false;
                if !parse_irsymtab {
                    return fail();
                }
            }
            reader.bit_pos = end_bit;
        } else if parse_irsymtab && block_id == LLVM_BITCODE_SYMTAB_BLOCK_ID {
            if symtab_blob.is_some() {
                return fail();
            }
            let seeded = blockinfo_abbrevs
                .get(&LLVM_BITCODE_SYMTAB_BLOCK_ID)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let Some(blob) = read_blob_block(
                &mut reader,
                new_abbrev_width as u32,
                end_bit,
                seeded,
                LLVM_SYMTAB_BLOB_CODE,
                MAX_BC_SYMTAB_BYTES,
            ) else {
                return fail();
            };
            symtab_blob = Some(blob);
            reader.bit_pos = end_bit;
        } else if parse_irsymtab && block_id == LLVM_BITCODE_STRTAB_BLOCK_ID {
            if strtab_blob.is_some() {
                return fail();
            }
            let seeded = blockinfo_abbrevs
                .get(&LLVM_BITCODE_STRTAB_BLOCK_ID)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let Some(blob) = read_blob_block(
                &mut reader,
                new_abbrev_width as u32,
                end_bit,
                seeded,
                LLVM_STRTAB_BLOB_CODE,
                MAX_BC_STRTAB_BYTES,
            ) else {
                return fail();
            };
            strtab_blob = Some(blob);
            reader.bit_pos = end_bit;
        } else {
            reader.bit_pos = end_bit;
        }
    }

    let has_thinlto_summary = saw_module && all_modules_thin;
    let sym_roles = if parse_irsymtab {
        match (symtab_blob.as_deref(), strtab_blob.as_deref()) {
            (Some(symtab), Some(strtab)) => parse_irsymtab_and_strtab(symtab, strtab),
            _ => None,
        }
    } else {
        None
    };
    BcSummaryAndSymbols {
        has_thinlto_summary,
        sym_roles,
    }
}

#[cfg(test)]
fn make_synthetic_bc_with_irsymtab_version_and_flags(
    version: u32,
    has_thinlto_summary: bool,
    syms: &[(&str, u32)],
    comdats: &[&str],
) -> Vec<u8> {
    struct Bw {
        bytes: Vec<u8>,
        bit_len: usize,
    }
    impl Bw {
        fn new() -> Self {
            Self {
                bytes: Vec::new(),
                bit_len: 0,
            }
        }
        fn push_bits(&mut self, val: u64, n: u32) {
            for b in 0..n {
                let bit = ((val >> b) & 1) as u8;
                let idx = self.bit_len / 8;
                let off = self.bit_len % 8;
                if idx >= self.bytes.len() {
                    self.bytes.push(0);
                }
                self.bytes[idx] |= bit << off;
                self.bit_len += 1;
            }
        }
        fn push_vbr(&mut self, mut val: u64, width: u32) {
            let data_bits = width - 1;
            let mask = (1u64 << data_bits) - 1;
            let cont = 1u64 << data_bits;
            loop {
                let chunk = val & mask;
                val >>= data_bits;
                if val == 0 {
                    self.push_bits(chunk, width);
                    break;
                } else {
                    self.push_bits(chunk | cont, width);
                }
            }
        }
        fn align32(&mut self) {
            while !self.bit_len.is_multiple_of(32) {
                self.push_bits(0, 1);
            }
        }
        fn push_subblock(&mut self, parent_abw: u32, bid: u64, child_abw: u64, body: &[u8]) {
            assert!(body.len().is_multiple_of(4));
            self.push_bits(1, parent_abw);
            self.push_vbr(bid, 8);
            self.push_vbr(child_abw, 4);
            self.align32();
            self.push_bits((body.len() / 4) as u64, 32);
            for &b in body {
                self.push_bits(u64::from(b), 8);
            }
        }
        fn push_end_block(&mut self, abw: u32) {
            self.push_bits(0, abw);
            self.align32();
        }
        fn finish_aligned(mut self) -> Vec<u8> {
            self.align32();
            self.bytes
        }
    }

    let build_blob_block = |payload: &[u8]| -> Vec<u8> {
        let mut b = Bw::new();
        b.push_bits(2, 3);
        b.push_vbr(2, 5);
        b.push_bits(1, 1);
        b.push_vbr(1, 8); // Literal(1)
        b.push_bits(0, 1);
        b.push_bits(5, 3); // Blob
        b.push_bits(4, 3);
        b.push_vbr(payload.len() as u64, 6);
        b.align32();
        for &byte in payload {
            b.push_bits(u64::from(byte), 8);
        }
        b.align32();
        b.push_end_block(3);
        b.finish_aligned()
    };

    let mut strtab = vec![0u8];
    let push_str = |st: &mut Vec<u8>, s: &str| -> (u32, u32) {
        let off = st.len() as u32;
        st.extend_from_slice(s.as_bytes());
        (off, s.len() as u32)
    };

    let mut symtab = vec![0u8; LLVM_IRSYMTAB_HEADER_BYTES];
    let comdats_off = symtab.len() as u32;
    for c in comdats {
        let (off, sz) = push_str(&mut strtab, c);
        symtab.extend_from_slice(&off.to_le_bytes());
        symtab.extend_from_slice(&sz.to_le_bytes());
        symtab.extend_from_slice(&0u32.to_le_bytes());
    }
    let symbols_off = symtab.len() as u32;
    for &(s, flags) in syms {
        let (off, sz) = push_str(&mut strtab, s);
        symtab.extend_from_slice(&off.to_le_bytes());
        symtab.extend_from_slice(&sz.to_le_bytes());
        symtab.extend_from_slice(&0u32.to_le_bytes());
        symtab.extend_from_slice(&0u32.to_le_bytes());
        symtab.extend_from_slice(&u32::MAX.to_le_bytes());
        symtab.extend_from_slice(&flags.to_le_bytes());
    }
    symtab[0..4].copy_from_slice(&version.to_le_bytes());
    symtab[20..24].copy_from_slice(&comdats_off.to_le_bytes());
    symtab[24..28].copy_from_slice(&(comdats.len() as u32).to_le_bytes());
    symtab[28..32].copy_from_slice(&symbols_off.to_le_bytes());
    symtab[32..36].copy_from_slice(&(syms.len() as u32).to_le_bytes());

    let mut mod_bw = Bw::new();
    if has_thinlto_summary {
        let mut sum = Bw::new();
        sum.push_end_block(2);
        mod_bw.push_subblock(3, 20, 2, &sum.finish_aligned());
    }
    mod_bw.push_end_block(3);
    let mod_body = mod_bw.finish_aligned();

    let mut out = Bw::new();
    for &b in b"BC\xc0\xde" {
        out.push_bits(u64::from(b), 8);
    }
    out.push_subblock(2, 8, 3, &mod_body);
    out.push_subblock(2, LLVM_BITCODE_SYMTAB_BLOCK_ID, 3, &build_blob_block(&symtab));
    out.push_subblock(2, LLVM_BITCODE_STRTAB_BLOCK_ID, 3, &build_blob_block(&strtab));
    out.finish_aligned()
}

#[cfg(test)]
fn make_synthetic_bc_with_irsymtab_version(
    version: u32,
    has_thinlto_summary: bool,
    syms: &[&str],
    comdats: &[&str],
) -> Vec<u8> {
    let flagged: Vec<(&str, u32)> = syms.iter().map(|&s| (s, 0u32)).collect();
    make_synthetic_bc_with_irsymtab_version_and_flags(
        version,
        has_thinlto_summary,
        &flagged,
        comdats,
    )
}

#[cfg(test)]
fn make_synthetic_bc_with_irsymtab_flags(
    has_thinlto_summary: bool,
    syms: &[(&str, u32)],
    comdats: &[&str],
) -> Vec<u8> {
    make_synthetic_bc_with_irsymtab_version_and_flags(4, has_thinlto_summary, syms, comdats)
}

#[cfg(test)]
pub(crate) fn make_synthetic_bc_with_irsymtab(
    has_thinlto_summary: bool,
    syms: &[&str],
    comdats: &[&str],
) -> Vec<u8> {
    make_synthetic_bc_with_irsymtab_version(4, has_thinlto_summary, syms, comdats)
}

fn feed_str(h: &mut blake3::Hasher, tag: &str, value: &str) {
    h.update(tag.as_bytes());
    h.update(b"\0");
    h.update(&(value.len() as u64).to_le_bytes());
    h.update(value.as_bytes());
}

fn arg_takes_next_value(arg: &str) -> bool {
    matches!(
        arg,
        "-o" | "-L"
            | "-l"
            | "-m"
            | "-z"
            | "-u"
            | "-undefined"
            | "--undefined"
            | "-undefined-glob"
            | "--undefined-glob"
            | "-require-defined"
            | "--require-defined"
            | "-init"
            | "--init"
            | "-fini"
            | "--fini"
            | "-e"
            | "-entry"
            | "--entry"
            | "-h"
            | "-soname"
            | "--soname"
            | "--rpath"
            | "-rpath"
            | "--rpath-link"
            | "-rpath-link"
            | "--dynamic-linker"
            | "-I"
            | "--dependency-file"
            | "-Map"
            | "--Map"
            | "-sysroot"
            | "--sysroot"
            | "-plugin-opt"
            | "--plugin-opt"
            | "-defsym"
            | "--defsym"
            | "-wrap"
            | "--wrap"
            | "-export-dynamic-symbol"
            | "--export-dynamic-symbol"
    )
}

fn is_disqualifying_linker_flag(arg: &str) -> bool {
    let bare = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-'));
    if let Some(name) = bare {
        let key = name.split('=').next().unwrap_or(name);
        if matches!(
            key,
            "script"
                | "version-script"
                | "dynamic-list"
                | "export-dynamic-symbol-list"
                | "relocatable"
                | "just-symbols"
                | "retain-symbols-file"
                | "default-script"
                | "lto-sample-profile"
                | "lto-cs-profile-file"
                | "symbol-ordering-file"
                | "call-graph-ordering-file"
                | "remap-inputs-file"
                | "opt-remarks-filename"
                | "plugin"
                | "filter"
                | "auxiliary"
                | "fat-lto-objects"
        ) {
            return true;
        }
        if key == "plugin-opt"
            && let Some(val) = name.split_once('=').map(|(_, v)| v)
            && (val.starts_with("sample-profile=")
                || val.starts_with("cs-profile")
                || val.contains('/'))
        {
            return true;
        }
    }
    matches!(arg, "-T" | "-r" | "-R" | "-dT" | "-F" | "-f")
        || arg.starts_with("-T")
        || arg.starts_with("-R")
}

/// Resolves an ephemeral `/__shardc__/emit` or `/__shardc__/tmp` library search directory to
/// its `(root_dir, rel_path)` pair and verifies it is currently empty without following symlinks.
fn resolve_empty_ephemeral_dir(
    dir_arg: &str,
    sandbox_cwd: &str,
    roots: &HostStagePathRoots,
) -> Option<(PathBuf, PathBuf)> {
    let norm = normalize_abs_path(dir_arg, sandbox_cwd)?;
    let (root_dir, rel) = if let Ok(rel) = norm.strip_prefix("/__shardc__/emit") {
        (roots.job_dir.join("emit"), rel.to_path_buf())
    } else if let Ok(rel) = norm.strip_prefix("/__shardc__/tmp") {
        (roots.job_dir.join("tmp"), rel.to_path_buf())
    } else {
        return None;
    };
    if safe_fs::is_confined_dir_empty_nofollow(&root_dir, &rel).ok()? {
        Some((root_dir, rel))
    } else {
        None
    }
}

fn collect_allowed_ro_roots(
    roots: &HostStagePathRoots,
    sysroot_host: Option<&Path>,
) -> Vec<PathBuf> {
    let mut allowed = Vec::new();
    let mut push_canon = |p: &Path| {
        if let Ok(c) = fs::canonicalize(p)
            && !allowed.contains(&c)
        {
            allowed.push(c);
        }
    };
    for sub in ["deps", "native", "sysroot", "src", "out", "ws_extra"] {
        push_canon(&roots.job_dir.join(sub));
    }
    if roots.rustc_sysroot.is_absolute() {
        push_canon(&roots.rustc_sysroot);
    }
    if let Some(sr) = sysroot_host {
        push_canon(sr);
    } else {
        for host_ro in ["/usr", "/lib", "/lib64"] {
            push_canon(Path::new(host_ro));
        }
    }
    allowed
}

/// Canonicalizes `path`, verifies it resides inside one of `allowed_ro_roots`, and opens it once
/// with `O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW` + `fstat` (`S_IFREG`).
fn open_confined_ro_regular_file(
    path: &Path,
    allowed_ro_roots: &[PathBuf],
) -> Option<(File, fs::Metadata, PathBuf)> {
    use std::os::unix::fs::OpenOptionsExt as _;

    let canon = fs::canonicalize(path).ok()?;
    if !allowed_ro_roots.iter().any(|root| canon.starts_with(root)) {
        return None;
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let file = opts.open(&canon).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    Some((file, meta, canon))
}

fn is_allowed_host_ro_system_path(norm: &Path) -> bool {
    norm == Path::new("/usr")
        || norm.starts_with("/usr/")
        || norm == Path::new("/lib")
        || norm.starts_with("/lib/")
        || norm == Path::new("/lib64")
        || norm.starts_with("/lib64/")
}

fn normalize_abs_path(raw: &str, sandbox_cwd: &str) -> Option<PathBuf> {
    if raw.is_empty() || raw.contains('\0') || sandbox_cwd.contains('\0') || !sandbox_cwd.starts_with('/') {
        return None;
    }
    let joined = if Path::new(raw).is_absolute() {
        PathBuf::from(raw)
    } else {
        Path::new(sandbox_cwd).join(raw)
    };
    let mut stack: Vec<std::ffi::OsString> = Vec::new();
    for comp in joined.components() {
        match comp {
            Component::RootDir => stack.clear(),
            Component::CurDir => {}
            Component::ParentDir => {
                stack.pop()?;
            }
            Component::Normal(s) => stack.push(s.to_os_string()),
            Component::Prefix(_) => return None,
        }
    }
    let mut norm = PathBuf::from("/");
    for seg in stack {
        norm.push(seg);
    }
    Some(norm)
}

fn normalize_rel_under_root(root: &Path, raw_sub: &str) -> Option<PathBuf> {
    if raw_sub.contains('\0') {
        return None;
    }
    let mut stack: Vec<std::ffi::OsString> = Vec::new();
    for comp in Path::new(raw_sub).components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                stack.pop()?;
            }
            Component::Normal(s) => stack.push(s.to_os_string()),
            Component::Prefix(_) => return None,
        }
    }
    let mut out = root.to_path_buf();
    for seg in stack {
        out.push(seg);
    }
    Some(out)
}

/// Resolves a read-only library search directory or `--sysroot` argument to its host path.
/// Never maps mutable sandbox directories (`/__shardc__/emit`, `/__shardc__/tmp`), and when
/// `sysroot_host` is `None` restricts arbitrary host paths to the read-only system roots
/// (`/usr`, `/lib`, `/lib64`) plus `roots.rustc_sysroot`.
fn resolve_ro_lib_search_dir_to_host(
    dir_arg: &str,
    sandbox_cwd: &str,
    roots: &HostStagePathRoots,
    sysroot_host: Option<&Path>,
) -> Option<PathBuf> {
    if dir_arg.is_empty() || dir_arg.contains('\0') {
        return None;
    }
    // GNU ld `=` or `$SYSROOT` prefix means relative to `--sysroot` (require empty or `/`
    // separator so `$SYSROOT_EXTRA` / `=lib` fail closed instead of mis-resolving inside sysroot).
    if let Some(sr_sub) = dir_arg
        .strip_prefix('=')
        .or_else(|| dir_arg.strip_prefix("$SYSROOT"))
    {
        if !sr_sub.is_empty() && !sr_sub.starts_with('/') {
            return None;
        }
        let sr = sysroot_host?;
        return normalize_rel_under_root(sr, sr_sub);
    }
    let norm = normalize_abs_path(dir_arg, sandbox_cwd)?;
    for sub in ["out", "src", "deps", "native", "sysroot"] {
        let prefix = format!("/__shardc__/{sub}");
        if let Ok(rel) = norm.strip_prefix(&prefix) {
            let base = roots.job_dir.join(sub);
            return Some(if rel.as_os_str().is_empty() {
                base
            } else {
                base.join(rel)
            });
        }
    }
    if let Ok(rel) = norm.strip_prefix("/__shardc__/toolchain") {
        return Some(if rel.as_os_str().is_empty() {
            roots.rustc_sysroot.clone()
        } else {
            roots.rustc_sysroot.join(rel)
        });
    }
    if let Some(ws_rel) = roots.canonical_ws_rel_dir.as_deref() {
        let ws_src_prefix = if ws_rel.is_empty() {
            PathBuf::from("/__shardc__/ws")
        } else {
            PathBuf::from(format!("/__shardc__/ws/{ws_rel}"))
        };
        if let Ok(rel) = norm.strip_prefix(&ws_src_prefix) {
            return Some(roots.job_dir.join("src").join(rel));
        }
        if !ws_rel.is_empty()
            && let Ok(rel) = norm.strip_prefix("/__shardc__/ws")
        {
            return Some(roots.job_dir.join("ws_extra").join(rel));
        }
    }
    if norm.starts_with("/__shardc__") {
        return None;
    }
    if let Some(out_mount) = roots.real_out_dir_mount.as_deref()
        && let Ok(rel) = norm.strip_prefix(Path::new(out_mount))
    {
        return Some(roots.job_dir.join("out").join(rel));
    }
    if let Some(manifest_mount) = roots.real_manifest_dir_mount.as_deref()
        && let Ok(rel) = norm.strip_prefix(Path::new(manifest_mount))
    {
        return Some(roots.job_dir.join("src").join(rel));
    }
    if roots.rustc_sysroot.is_absolute()
        && let Ok(rel) = norm.strip_prefix(&roots.rustc_sysroot)
    {
        return Some(roots.rustc_sysroot.join(rel));
    }
    // Under `--sysroot`, never map host directories. Without `--sysroot`, only allow the
    // read-only system roots mounted inside bwrap (`/usr`, `/lib`, `/lib64`).
    if sysroot_host.is_some() || !is_allowed_host_ro_system_path(&norm) {
        return None;
    }
    Some(norm)
}

fn is_ephemeral_temp_lib_dir(dir_arg: &str, sandbox_cwd: &str) -> bool {
    if dir_arg.starts_with('=') || dir_arg.starts_with("$SYSROOT") {
        return false;
    }
    let Some(norm) = normalize_abs_path(dir_arg, sandbox_cwd) else {
        return false;
    };
    norm == Path::new("/__shardc__/emit")
        || norm.starts_with("/__shardc__/emit/")
        || norm == Path::new("/__shardc__/tmp")
        || norm.starts_with("/__shardc__/tmp/")
}

/// Fail-closed parser for GNU ld text library scripts (e.g. `libc.so`, `libm.so`, `libgcc_s.so`)
/// containing `OUTPUT_FORMAT(...)` / `OUTPUT_ARCH(...)` / `TARGET(...)` and `GROUP(...)` /
/// `INPUT(...)` with optional nested `AS_NEEDED(...)`. Returns `None` on any unknown directive,
/// unclosed comment/quote/paren, or empty target list. Each returned pair is `(target, as_needed)`.
fn parse_gnu_ld_lib_script(text: &str) -> Option<Vec<(String, bool)>> {
    // Strip `/* ... */` comments (fail closed on unclosed comment).
    let bytes = text.as_bytes();
    let mut cleaned = String::with_capacity(text.len());
    let mut idx = 0usize;
    while idx < bytes.len() {
        if idx + 1 < bytes.len() && bytes[idx] == b'/' && bytes[idx + 1] == b'*' {
            idx += 2;
            let mut closed = false;
            while idx + 1 < bytes.len() {
                if bytes[idx] == b'*' && bytes[idx + 1] == b'/' {
                    idx += 2;
                    closed = true;
                    break;
                }
                idx += 1;
            }
            if !closed {
                return None;
            }
            cleaned.push(' ');
        } else {
            let ch = text[idx..].chars().next()?;
            cleaned.push(ch);
            idx += ch.len_utf8();
        }
    }

    // Tokenize into `(`, `)`, `,`, `;`, quoted strings, and bare words.
    #[derive(Debug, PartialEq, Eq)]
    enum Tok {
        LParen,
        RParen,
        Comma,
        Semi,
        Word(String),
    }
    let mut toks: Vec<Tok> = Vec::new();
    let mut chars = cleaned.chars().peekable();
    while let Some(&ch) = chars.peek() {
        if ch.is_whitespace() {
            chars.next();
            continue;
        }
        match ch {
            '(' => {
                chars.next();
                toks.push(Tok::LParen);
            }
            ')' => {
                chars.next();
                toks.push(Tok::RParen);
            }
            ',' => {
                chars.next();
                toks.push(Tok::Comma);
            }
            ';' => {
                chars.next();
                toks.push(Tok::Semi);
            }
            '"' => {
                chars.next();
                let mut s = String::new();
                let mut closed = false;
                for c in chars.by_ref() {
                    if c == '"' {
                        closed = true;
                        break;
                    }
                    s.push(c);
                }
                if !closed || s.is_empty() {
                    return None;
                }
                toks.push(Tok::Word(s));
            }
            _ => {
                let mut s = String::new();
                while let Some(&c) = chars.peek() {
                    if c.is_whitespace() || matches!(c, '(' | ')' | ',' | ';' | '"') {
                        break;
                    }
                    s.push(c);
                    chars.next();
                }
                toks.push(Tok::Word(s));
            }
        }
    }

    fn skip_balanced_parens(toks: &[Tok], pos: &mut usize) -> Option<()> {
        if toks.get(*pos) != Some(&Tok::LParen) {
            return None;
        }
        *pos += 1;
        let mut depth = 1usize;
        while *pos < toks.len() && depth > 0 {
            match toks[*pos] {
                Tok::LParen => depth += 1,
                Tok::RParen => depth -= 1,
                _ => {}
            }
            *pos += 1;
        }
        (depth == 0).then_some(())
    }

    fn parse_file_list(
        toks: &[Tok],
        pos: &mut usize,
        targets: &mut Vec<(String, bool)>,
        depth: usize,
        in_as_needed: bool,
    ) -> Option<()> {
        if depth > 16 || toks.get(*pos) != Some(&Tok::LParen) {
            return None;
        }
        *pos += 1;
        while let Some(tok) = toks.get(*pos) {
            match tok {
                Tok::RParen => {
                    *pos += 1;
                    return Some(());
                }
                Tok::Comma => {
                    *pos += 1;
                }
                Tok::Word(w) if w == "AS_NEEDED" => {
                    *pos += 1;
                    parse_file_list(toks, pos, targets, depth + 1, true)?;
                }
                Tok::Word(w) => {
                    targets.push((w.clone(), in_as_needed));
                    *pos += 1;
                }
                Tok::LParen | Tok::Semi => return None,
            }
        }
        None
    }

    let mut pos = 0usize;
    let mut targets: Vec<(String, bool)> = Vec::new();
    while pos < toks.len() {
        match &toks[pos] {
            Tok::Semi => {
                pos += 1;
            }
            Tok::Word(cmd)
                if matches!(cmd.as_str(), "OUTPUT_FORMAT" | "OUTPUT_ARCH" | "TARGET") =>
            {
                pos += 1;
                skip_balanced_parens(&toks, &mut pos)?;
            }
            Tok::Word(cmd) if matches!(cmd.as_str(), "GROUP" | "INPUT") => {
                pos += 1;
                parse_file_list(&toks, &mut pos, &mut targets, 0, false)?;
            }
            _ => return None,
        }
    }

    (!targets.is_empty()).then_some(targets)
}

fn default_lib_search_dirs(sysroot_host: Option<&Path>) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(sr) = sysroot_host {
        for sub in [
            "lib",
            "lib64",
            "usr/lib",
            "usr/lib64",
            "lib/x86_64-linux-gnu",
            "usr/lib/x86_64-linux-gnu",
            "lib/aarch64-linux-gnu",
            "usr/lib/aarch64-linux-gnu",
        ] {
            let p = sr.join(sub);
            if p.is_dir() {
                dirs.push(p);
            }
        }
    } else {
        for sys in [
            "/usr/lib/x86_64-linux-gnu",
            "/usr/lib/aarch64-linux-gnu",
            "/usr/lib64",
            "/usr/lib",
            "/lib/x86_64-linux-gnu",
            "/lib/aarch64-linux-gnu",
            "/lib64",
            "/lib",
        ] {
            let p = Path::new(sys);
            if p.is_dir() {
                dirs.push(p.to_path_buf());
            }
        }
    }
    dirs
}

fn read_prefix_bytes(f: &mut File, buf: &mut [u8]) -> Option<usize> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match f.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    Some(filled)
}

fn opened_file_is_elf_or_ar(f: &mut File) -> Option<bool> {
    f.seek(SeekFrom::Start(0)).ok()?;
    let mut magic = [0u8; 8];
    let n = read_prefix_bytes(f, &mut magic)?;
    Some((n >= 4 && magic[..4] == ELF_MAGIC) || (n >= 8 && magic[..8] == AR_MAGIC))
}

struct UpstreamFileCollector {
    files: Vec<(PathBuf, String)>,
    seen_digests: HashSet<String>,
    items: Vec<PrelinkUpstreamItem>,
}

impl UpstreamFileCollector {
    fn new() -> Self {
        Self {
            files: Vec::new(),
            seen_digests: HashSet::new(),
            items: Vec::new(),
        }
    }

    fn push_file(
        &mut self,
        canon_path: PathBuf,
        digest: String,
        in_start_lib: bool,
        whole_archive: bool,
        as_needed: bool,
    ) {
        self.items.push(PrelinkUpstreamItem {
            kind: PrelinkUpstreamItemKind::File {
                path: canon_path.clone(),
                digest: digest.clone(),
            },
            in_start_lib,
            whole_archive,
            as_needed,
        });
        if self.seen_digests.insert(digest.clone()) {
            self.files.push((canon_path, digest));
        }
    }

    fn push_bc(&mut self, bc_name: String, in_start_lib: bool) {
        self.items.push(PrelinkUpstreamItem {
            kind: PrelinkUpstreamItemKind::Bc(bc_name),
            in_start_lib,
            whole_archive: false,
            as_needed: false,
        });
    }
}

fn parse_defsym_expr(expr: &str, out: &mut Vec<[u8; 16]>) -> Result<(), &'static str> {
    fn is_ident_start(b: u8) -> bool {
        b.is_ascii_alphabetic() || matches!(b, b'_' | b'.' | b'$')
    }
    fn is_ident_cont(b: u8) -> bool {
        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'$' | b'@')
    }

    let Some((lhs, rhs)) = expr.split_once('=') else {
        return Err("ineligible_malformed_defsym");
    };
    let lhs = lhs.trim();
    if lhs.is_empty() || rhs.trim().is_empty() {
        return Err("ineligible_malformed_defsym");
    }
    push_sym_and_base_hash(out, lhs);

    let bytes = rhs.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        if bytes[idx].is_ascii_digit() {
            while idx < bytes.len() && (bytes[idx].is_ascii_alphanumeric() || bytes[idx] == b'_') {
                idx += 1;
            }
        } else if is_ident_start(bytes[idx]) {
            let start = idx;
            idx += 1;
            while idx < bytes.len() && is_ident_cont(bytes[idx]) {
                idx += 1;
            }
            push_sym_and_base_hash(out, &rhs[start..idx]);
        } else {
            idx += 1;
        }
    }
    Ok(())
}

fn parse_linker_flag_symbols(
    flag: &str,
    val: Option<&str>,
    out: &mut Vec<[u8; 16]>,
    strong_roots: &mut Vec<[u8; 16]>,
    entry_roots: &mut Vec<[u8; 16]>,
    has_symbol_rewriting_flags: &mut bool,
) -> Result<(), &'static str> {
    let push_wrap = |sym: &str, out: &mut Vec<[u8; 16]>| {
        push_sym_and_base_hash(out, sym);
        if !sym.is_empty() {
            push_sym_and_base_hash(out, &format!("__wrap_{sym}"));
            push_sym_and_base_hash(out, &format!("__real_{sym}"));
        }
    };
    let check_export_dyn = |sym: &str, out: &mut Vec<[u8; 16]>| -> Result<(), &'static str> {
        if sym
            .chars()
            .any(|c| matches!(c, '*' | '?' | '[' | ']' | '\\' | '{'))
        {
            return Err("ineligible_wildcard_flag");
        }
        push_sym_and_base_hash(out, sym);
        Ok(())
    };

    if let Some(v) = val {
        let key = flag
            .strip_prefix("--")
            .or_else(|| flag.strip_prefix('-'))
            .unwrap_or(flag);
        match key {
            "undefined-glob" => return Err("ineligible_wildcard_flag"),
            "export-dynamic-symbol" => return check_export_dyn(v, out),
            "u" | "undefined" | "require-defined" => {
                push_sym_and_base_hash(out, v);
                if !v.is_empty() && !v.contains('@') {
                    strong_roots.push(sym_name_hash128(v));
                }
            }
            "e" | "entry" => {
                push_sym_and_base_hash(out, v);
                entry_roots.clear();
                if !v.is_empty() && !v.contains('@') {
                    entry_roots.push(sym_name_hash128(v));
                }
            }
            "init" | "fini" => {
                push_sym_and_base_hash(out, v);
            }
            "wrap" => {
                *has_symbol_rewriting_flags = true;
                push_wrap(v, out);
            }
            "defsym" => {
                *has_symbol_rewriting_flags = true;
                return parse_defsym_expr(v, out);
            }
            _ => {}
        }
        return Ok(());
    }

    let bare = flag.strip_prefix("--").or_else(|| flag.strip_prefix('-'));
    if let Some((key, v)) = bare.and_then(|b| b.split_once('=')) {
        match key {
            "undefined-glob" => return Err("ineligible_wildcard_flag"),
            "export-dynamic-symbol" => return check_export_dyn(v, out),
            "undefined" | "require-defined" => {
                push_sym_and_base_hash(out, v);
                if !v.is_empty() && !v.contains('@') {
                    strong_roots.push(sym_name_hash128(v));
                }
            }
            "entry" => {
                push_sym_and_base_hash(out, v);
                entry_roots.clear();
                if !v.is_empty() && !v.contains('@') {
                    entry_roots.push(sym_name_hash128(v));
                }
            }
            "init" | "fini" => {
                push_sym_and_base_hash(out, v);
            }
            "wrap" => {
                *has_symbol_rewriting_flags = true;
                push_wrap(v, out);
            }
            "defsym" => {
                *has_symbol_rewriting_flags = true;
                return parse_defsym_expr(v, out);
            }
            _ => {}
        }
        return Ok(());
    }
    if bare == Some("undefined-glob") {
        return Err("ineligible_wildcard_flag");
    }
    if let Some(sym) = flag.strip_prefix("-u")
        && !sym.is_empty()
        && flag != "-undefined"
        && !flag.starts_with("-undefined=")
        && flag != "-undefined-glob"
        && !flag.starts_with("-undefined-glob=")
        && flag != "-unresolved-symbols"
        && !flag.starts_with("-unresolved-symbols=")
        && flag != "-unique"
    {
        push_sym_and_base_hash(out, sym);
        if !sym.is_empty() && !sym.contains('@') {
            strong_roots.push(sym_name_hash128(sym));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn hash_resolved_library_file(
    path: &Path,
    static_mode: bool,
    in_start_lib: bool,
    whole_archive: bool,
    as_needed: bool,
    search_dirs: &[PathBuf],
    sysroot_host: Option<&Path>,
    allowed_ro_roots: &[PathBuf],
    job_dir: &Path,
    prelink_cache: &ThinLtoPrelinkCache,
    upstream_files: &mut UpstreamFileCollector,
    depth: usize,
    active_stack: &mut HashSet<PathBuf>,
    remaining_visits: &mut usize,
) -> Option<String> {
    if depth > MAX_LINKER_SCRIPT_DEPTH || *remaining_visits == 0 {
        return None;
    }
    *remaining_visits -= 1;

    let (mut f, meta, canon_path) = open_confined_ro_regular_file(path, allowed_ro_roots)?;
    let memoize = !canon_path.starts_with(job_dir);
    if opened_file_is_elf_or_ar(&mut f)? {
        let digest = prelink_cache.resolve_immutable_file_digest_from_opened(
            &canon_path,
            &mut f,
            &meta,
            memoize,
        )?;
        upstream_files.push_file(
            canon_path,
            digest.clone(),
            in_start_lib,
            whole_archive,
            as_needed,
        );
        return Some(digest);
    }
    // Text file: treat as a GNU ld linker script (e.g. `libc.so`, `libm.so`, `libgcc_s.so`) and
    // hash both the script text and every referenced target file recursively; fail closed on
    // cycles, visit-budget exhaustion, thin archives (`!<thin>\n`), unknown binary formats, or
    // unparseable scripts.
    if meta.len() == 0 || meta.len() > MAX_LINKER_SCRIPT_BYTES {
        return None;
    }
    if !active_stack.insert(canon_path.clone()) {
        return None;
    }
    let result = (|| -> Option<String> {
        f.seek(SeekFrom::Start(0)).ok()?;
        let raw = safe_fs::read_opened_file_bounded(&mut f, MAX_LINKER_SCRIPT_BYTES as usize).ok()?;
        let text = std::str::from_utf8(&raw).ok()?;
        let targets = parse_gnu_ld_lib_script(text)?;
        let script_digest = blake3::hash(&raw).to_hex().to_string();

        let mut combined = blake3::Hasher::new();
        feed_str(&mut combined, "ld_script", &script_digest);
        let script_parent = canon_path.parent();
        let sysroot_canon = sysroot_host.and_then(|sr| fs::canonicalize(sr).ok());
        for (target, target_as_needed) in &targets {
            let effective_as_needed = as_needed || *target_as_needed;
            let target_digest =
                if let Some(spec) = target.strip_prefix("-l").filter(|s| !s.is_empty()) {
                    resolve_dash_l_library_inner(
                        spec,
                        static_mode,
                        in_start_lib,
                        whole_archive,
                        effective_as_needed,
                        search_dirs,
                        sysroot_host,
                        allowed_ro_roots,
                        job_dir,
                        prelink_cache,
                        upstream_files,
                        depth + 1,
                        active_stack,
                        remaining_visits,
                    )?
                } else if let Some(sr_sub) = target
                    .strip_prefix('=')
                    .or_else(|| target.strip_prefix("$SYSROOT"))
                {
                    if !sr_sub.is_empty() && !sr_sub.starts_with('/') {
                        return None;
                    }
                    let sr = sysroot_host?;
                    let resolved = normalize_rel_under_root(sr, sr_sub)?;
                    hash_resolved_library_file(
                        &resolved,
                        static_mode,
                        in_start_lib,
                        whole_archive,
                        effective_as_needed,
                        search_dirs,
                        sysroot_host,
                        allowed_ro_roots,
                        job_dir,
                        prelink_cache,
                        upstream_files,
                        depth + 1,
                        active_stack,
                        remaining_visits,
                    )?
                } else if target.starts_with('/') {
                    let resolved = if let Some(sr) = sysroot_host {
                        // GNU ld / ld.lld only prefixes `--sysroot` to absolute paths inside
                        // scripts that themselves reside under `--sysroot`.
                        let sr_canon = sysroot_canon.as_deref()?;
                        if !canon_path.starts_with(sr_canon) {
                            return None;
                        }
                        normalize_rel_under_root(sr, target)?
                    } else {
                        let norm = normalize_abs_path(target, "/")?;
                        if !is_allowed_host_ro_system_path(&norm) {
                            return None;
                        }
                        norm
                    };
                    hash_resolved_library_file(
                        &resolved,
                        static_mode,
                        in_start_lib,
                        whole_archive,
                        effective_as_needed,
                        search_dirs,
                        sysroot_host,
                        allowed_ro_roots,
                        job_dir,
                        prelink_cache,
                        upstream_files,
                        depth + 1,
                        active_stack,
                        remaining_visits,
                    )?
                } else {
                    // Bare or relative filename (e.g. `libgcc_s.so.1`): search script's own dir
                    // first, then `search_dirs` + sysroot/default dirs.
                    let mut found = None;
                    let mut probe_dirs: Vec<PathBuf> = Vec::new();
                    if let Some(parent) = script_parent {
                        probe_dirs.push(parent.to_path_buf());
                    }
                    probe_dirs.extend_from_slice(search_dirs);
                    probe_dirs.extend(default_lib_search_dirs(sysroot_host));
                    for dir in &probe_dirs {
                        let Some(cand) = normalize_rel_under_root(dir, target) else {
                            continue;
                        };
                        if fs::symlink_metadata(&cand).is_ok() {
                            found = hash_resolved_library_file(
                                &cand,
                                static_mode,
                                in_start_lib,
                                whole_archive,
                                effective_as_needed,
                                search_dirs,
                                sysroot_host,
                                allowed_ro_roots,
                                job_dir,
                                prelink_cache,
                                upstream_files,
                                depth + 1,
                                active_stack,
                                remaining_visits,
                            );
                            break;
                        }
                    }
                    found?
                };
            feed_str(&mut combined, "ld_script_target", target);
            feed_str(&mut combined, "ld_script_digest", &target_digest);
        }
        Some(combined.finalize().to_hex().to_string())
    })();
    active_stack.remove(&canon_path);
    result
}

#[allow(clippy::too_many_arguments)]
fn resolve_dash_l_library_inner(
    spec: &str,
    static_mode: bool,
    in_start_lib: bool,
    whole_archive: bool,
    as_needed: bool,
    search_dirs: &[PathBuf],
    sysroot_host: Option<&Path>,
    allowed_ro_roots: &[PathBuf],
    job_dir: &Path,
    prelink_cache: &ThinLtoPrelinkCache,
    upstream_files: &mut UpstreamFileCollector,
    depth: usize,
    active_stack: &mut HashSet<PathBuf>,
    remaining_visits: &mut usize,
) -> Option<String> {
    if spec.is_empty() || spec.contains('\0') {
        return None;
    }
    let mut candidate_dirs: Vec<PathBuf> = search_dirs.to_vec();
    candidate_dirs.extend(default_lib_search_dirs(sysroot_host));

    let names: Vec<String> = if let Some(exact) = spec.strip_prefix(':') {
        // Reject absolute `-l:/abs/path` (fail closed rather than rewriting into a relative path).
        if exact.is_empty() || exact.starts_with('/') {
            return None;
        }
        vec![exact.to_string()]
    } else if static_mode {
        vec![format!("lib{spec}.a")]
    } else {
        vec![format!("lib{spec}.so"), format!("lib{spec}.a")]
    };

    for dir in &candidate_dirs {
        for name in &names {
            let Some(p) = normalize_rel_under_root(dir, name) else {
                continue;
            };
            if fs::symlink_metadata(&p).is_ok() {
                return hash_resolved_library_file(
                    &p,
                    static_mode,
                    in_start_lib,
                    whole_archive,
                    as_needed,
                    search_dirs,
                    sysroot_host,
                    allowed_ro_roots,
                    job_dir,
                    prelink_cache,
                    upstream_files,
                    depth,
                    active_stack,
                    remaining_visits,
                );
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn resolve_dash_l_library(
    spec: &str,
    static_mode: bool,
    in_start_lib: bool,
    whole_archive: bool,
    as_needed: bool,
    search_dirs: &[PathBuf],
    sysroot_host: Option<&Path>,
    allowed_ro_roots: &[PathBuf],
    job_dir: &Path,
    prelink_cache: &ThinLtoPrelinkCache,
    upstream_files: &mut UpstreamFileCollector,
) -> Option<String> {
    let mut active_stack = HashSet::new();
    let mut remaining_visits = MAX_LINKER_SCRIPT_VISITS;
    resolve_dash_l_library_inner(
        spec,
        static_mode,
        in_start_lib,
        whole_archive,
        as_needed,
        search_dirs,
        sysroot_host,
        allowed_ro_roots,
        job_dir,
        prelink_cache,
        upstream_files,
        0,
        &mut active_stack,
        &mut remaining_visits,
    )
}

/// Analyzes `rewritten_args` (produced by `stage_dtlto_inputs_with_cache`) and computes a
/// `PrelinkCandidate` (two-level `upstream_key` + local interface sets + upstream file paths),
/// or `Err(reason)` if the link is ineligible for pre-link caching.
#[allow(clippy::too_many_arguments)]
pub fn analyze_prelink_candidate(
    rewritten_args: &[String],
    sandbox_cwd: &str,
    canonical_dtlto_dir: &str,
    dtlto_host_dir: &Path,
    llvm_major: u32,
    target_triple: &str,
    tenant_id: &str,
    lld_bin: &Path,
    roots: &HostStagePathRoots,
    input_rlib_digests: &HashMap<String, String>,
    staged_bc_digests: &HashMap<String, (String, u64)>,
    prelink_cache: &ThinLtoPrelinkCache,
    split_dwarf: Option<&crate::worker::executor::DtltoSplitDwarfConfig>,
) -> Result<PrelinkCandidate, &'static str> {
    if staged_bc_digests.is_empty() {
        return Err("ineligible_no_staged_bc");
    }

    let canonical_base = canonical_dtlto_dir.trim_end_matches('/');
    let bc_prefix = format!("{canonical_base}/");
    let native_prefix = format!("{canonical_base}/native/");

    let mut hasher = blake3::Hasher::new();
    feed_str(&mut hasher, "schema", PRELINK_CACHE_SCHEMA_VERSION);
    feed_str(&mut hasher, "tenant_id", tenant_id);
    feed_str(&mut hasher, "llvm_major", &llvm_major.to_string());
    feed_str(&mut hasher, "target", target_triple);
    let lld_meta = fs::metadata(lld_bin).map_err(|_| "ineligible_lld_stat")?;
    feed_str(
        &mut hasher,
        "lld_id",
        &format!(
            "{}:{}:{}:{}",
            lld_bin.display(),
            lld_meta.len(),
            lld_meta.mtime(),
            lld_meta.mtime_nsec()
        ),
    );
    match split_dwarf {
        Some(sd) => {
            feed_str(&mut hasher, "split_dwarf_mode", "unpacked");
            feed_str(&mut hasher, "split_dwarf_target_out_dir", &sd.target_out_dir);
            feed_str(&mut hasher, "split_dwarf_scope_dir", &sd.scope_dir);
        }
        None => {
            feed_str(&mut hasher, "split_dwarf_mode", "off");
        }
    }

    // Pre-pass 1: discover `--sysroot` / `-sysroot` (global in GNU ld/lld regardless of arg order).
    // Strictly read-only: rejects mutable `/__shardc__/emit` or `/__shardc__/tmp`.
    let mut sysroot_host: Option<PathBuf> = None;
    {
        let mut p = 0usize;
        while p < rewritten_args.len() {
            let arg = &rewritten_args[p];
            if matches!(arg.as_str(), "--sysroot" | "-sysroot") {
                let sr_arg = rewritten_args
                    .get(p + 1)
                    .ok_or("ineligible_missing_flag_value")?;
                sysroot_host = Some(
                    resolve_ro_lib_search_dir_to_host(sr_arg, sandbox_cwd, roots, None)
                        .ok_or("ineligible_sysroot")?,
                );
                p += 2;
                continue;
            }
            if let Some(sr_arg) = arg
                .strip_prefix("--sysroot=")
                .or_else(|| arg.strip_prefix("-sysroot="))
            {
                sysroot_host = Some(
                    resolve_ro_lib_search_dir_to_host(sr_arg, sandbox_cwd, roots, None)
                        .ok_or("ineligible_sysroot")?,
                );
                p += 1;
                continue;
            }
            if matches!(
                arg.as_str(),
                "-o" | "--dependency-file"
                    | "-Map"
                    | "--Map"
                    | "-L"
                    | "-library-path"
                    | "--library-path"
                    | "-l"
                    | "-library"
                    | "--library"
            ) || arg_takes_next_value(arg)
            {
                p += 2;
                continue;
            }
            p += 1;
        }
    }

    let allowed_ro_roots = collect_allowed_ro_roots(roots, sysroot_host.as_deref());
    let job_dir_canon = fs::canonicalize(&roots.job_dir).unwrap_or_else(|_| roots.job_dir.clone());

    // Pre-pass 2: collect ALL `-L` / `--library-path` / `-library-path` search directories
    // globally (in GNU ld/lld, trailing `-L /__shardc__/sysroot/<ext_dir>` and
    // `-L /__shardc__/sysroot/lib` apply to every `-l` flag regardless of position).
    let mut all_lib_search_dirs: Vec<PathBuf> = Vec::new();
    let mut ephemeral_empty_dirs: Vec<(PathBuf, PathBuf)> = Vec::new();
    {
        let mut p = 0usize;
        while p < rewritten_args.len() {
            let arg = &rewritten_args[p];
            if matches!(arg.as_str(), "-L" | "--library-path" | "-library-path") {
                let dir_arg = rewritten_args
                    .get(p + 1)
                    .ok_or("ineligible_missing_flag_value")?;
                if is_ephemeral_temp_lib_dir(dir_arg, sandbox_cwd) {
                    ephemeral_empty_dirs.push(
                        resolve_empty_ephemeral_dir(dir_arg, sandbox_cwd, roots)
                            .ok_or("ineligible_nonempty_ephemeral_dir")?,
                    );
                } else {
                    all_lib_search_dirs.push(
                        resolve_ro_lib_search_dir_to_host(
                            dir_arg,
                            sandbox_cwd,
                            roots,
                            sysroot_host.as_deref(),
                        )
                        .ok_or("ineligible_lib_search_dir")?,
                    );
                }
                p += 2;
                continue;
            }
            if let Some(dir_arg) = arg
                .strip_prefix("-L")
                .or_else(|| arg.strip_prefix("--library-path="))
                .or_else(|| arg.strip_prefix("-library-path="))
            {
                if is_ephemeral_temp_lib_dir(dir_arg, sandbox_cwd) {
                    ephemeral_empty_dirs.push(
                        resolve_empty_ephemeral_dir(dir_arg, sandbox_cwd, roots)
                            .ok_or("ineligible_nonempty_ephemeral_dir")?,
                    );
                } else {
                    all_lib_search_dirs.push(
                        resolve_ro_lib_search_dir_to_host(
                            dir_arg,
                            sandbox_cwd,
                            roots,
                            sysroot_host.as_deref(),
                        )
                        .ok_or("ineligible_lib_search_dir")?,
                    );
                }
                p += 1;
                continue;
            }
            if matches!(
                arg.as_str(),
                "-o" | "--dependency-file"
                    | "-Map"
                    | "--Map"
                    | "-l"
                    | "-library"
                    | "--library"
                    | "--sysroot"
                    | "-sysroot"
            ) || arg_takes_next_value(arg)
            {
                p += 2;
                continue;
            }
            p += 1;
        }
    }

    let mut in_local_run = false;
    let mut local_run_count: usize = 0;
    let mut upstream_files = UpstreamFileCollector::new();
    let mut flag_sym_hashes: Vec<[u8; 16]> = Vec::new();
    let mut local_undef_syms: Vec<(String, u8, u8)> = Vec::new();
    let mut local_defined_syms: Vec<(String, u8, u8, bool, u64)> = Vec::new();
    let mut local_comdat_groups: Vec<String> = Vec::new();
    let mut local_obj_digests: Vec<(PathBuf, PathBuf, String)> = Vec::new();
    let flush_local_run = |hasher: &mut blake3::Hasher,
                           in_run: &mut bool,
                           run_count: &mut usize|
     -> Result<(), &'static str> {
        if !*in_run {
            return Ok(());
        }
        *in_run = false;
        *run_count += 1;
        if *run_count > 1 {
            return Err("ineligible_multi_local_run");
        }
        feed_str(hasher, "local_run_slot", "1");
        Ok(())
    };
    let mut unconditional_bc_names: Vec<String> = Vec::new();
    let mut all_bc_names: Vec<String> = Vec::new();
    let mut static_link_mode = false;
    let mut as_needed = false;
    let mut whole_archive = false;
    let mut is_shared = false;
    let mut export_dynamic = false;
    let mut has_symbol_rewriting_flags = false;
    let mut strong_undef_root_hashes: Vec<[u8; 16]> = Vec::new();
    let mut entry_root_hashes: Vec<[u8; 16]> = Vec::new();
    let mut mode_stack: Vec<(bool, bool, bool)> = Vec::new();
    let mut in_start_lib = false;
    let mut saw_any_bc = false;

    let mut i = 0usize;
    while i < rewritten_args.len() {
        let arg = &rewritten_args[i];
        if is_disqualifying_linker_flag(arg) {
            return Err("ineligible_disqualifying_flag");
        }

        // Track `--start-lib` / `-start-lib` / `--end-lib` / `-end-lib` so we distinguish
        // unconditional vs lazy `.bc` inputs; fail closed on nested/stray/unclosed groups.
        if matches!(arg.as_str(), "--start-lib" | "-start-lib") {
            if in_start_lib {
                return Err("ineligible_nested_start_lib");
            }
            flush_local_run(&mut hasher, &mut in_local_run, &mut local_run_count)?;
            in_start_lib = true;
            feed_str(&mut hasher, "flag", "--start-lib");
            i += 1;
            continue;
        }
        if matches!(arg.as_str(), "--end-lib" | "-end-lib") {
            if !in_start_lib {
                return Err("ineligible_stray_end_lib");
            }
            flush_local_run(&mut hasher, &mut in_local_run, &mut local_run_count)?;
            in_start_lib = false;
            feed_str(&mut hasher, "flag", "--end-lib");
            i += 1;
            continue;
        }

        // Track `--push-state` / `--pop-state` and `-Bstatic` / `-Bdynamic` (both single and
        // double dash spellings) for exact `-l` resolution and archive/as-needed flags.
        if matches!(arg.as_str(), "--push-state" | "-push-state") {
            mode_stack.push((static_link_mode, as_needed, whole_archive));
            feed_str(&mut hasher, "flag", arg);
            i += 1;
            continue;
        }
        if matches!(arg.as_str(), "--pop-state" | "-pop-state") {
            (static_link_mode, as_needed, whole_archive) =
                mode_stack.pop().ok_or("ineligible_unbalanced_pop_state")?;
            feed_str(&mut hasher, "flag", arg);
            i += 1;
            continue;
        }
        if matches!(
            arg.as_str(),
            "-Bstatic" | "--Bstatic" | "-dn" | "-non_shared" | "-static" | "--static"
        ) {
            static_link_mode = true;
            feed_str(&mut hasher, "flag", arg);
            i += 1;
            continue;
        }
        if matches!(
            arg.as_str(),
            "-Bdynamic" | "--Bdynamic" | "-dy" | "-call_shared"
        ) {
            static_link_mode = false;
            feed_str(&mut hasher, "flag", arg);
            i += 1;
            continue;
        }

        // Normalize output-only flags whose paths vary per job without affecting ThinLTO objects.
        if matches!(arg.as_str(), "-o" | "--dependency-file" | "-Map" | "--Map") {
            if rewritten_args.get(i + 1).is_none() {
                return Err("ineligible_missing_flag_value");
            }
            feed_str(&mut hasher, "flag_out", arg);
            i += 2;
            continue;
        }
        if arg.starts_with("-o")
            && arg.len() > 2
            && arg != "-omagic"
            && !arg.starts_with("-oformat")
            && !arg.starts_with("-orphan-handling")
            && !arg.starts_with("-opt-remarks-")
            && !arg.starts_with("-optimize-")
            && !arg.starts_with("-output")
        {
            feed_str(&mut hasher, "flag_out", "-o");
            i += 1;
            continue;
        }
        if arg.starts_with("--dependency-file=") || arg.starts_with("--Map=") {
            feed_str(
                &mut hasher,
                "flag_out",
                arg.split('=').next().unwrap_or(arg),
            );
            i += 1;
            continue;
        }

        // Normalize `-L <dir>` / `-L<dir>` / `--library-path=<dir>` / `-library-path=<dir>`:
        // search dirs were already collected globally in pre-pass 2; here we record the normalized
        // flag into `hasher`.
        if matches!(arg.as_str(), "-L" | "--library-path" | "-library-path") {
            let dir_arg = rewritten_args
                .get(i + 1)
                .ok_or("ineligible_missing_flag_value")?;
            let (tag, val) = normalize_lib_search_dir_entry(
                dir_arg,
                sandbox_cwd,
                roots,
                sysroot_host.as_deref(),
            )
            .ok_or("ineligible_lib_search_dir")?;
            feed_str(&mut hasher, tag, &val);
            i += 2;
            continue;
        }
        if let Some(dir_arg) = arg
            .strip_prefix("-L")
            .or_else(|| arg.strip_prefix("--library-path="))
            .or_else(|| arg.strip_prefix("-library-path="))
        {
            let (tag, val) = normalize_lib_search_dir_entry(
                dir_arg,
                sandbox_cwd,
                roots,
                sysroot_host.as_deref(),
            )
            .ok_or("ineligible_lib_search_dir")?;
            feed_str(&mut hasher, tag, &val);
            i += 1;
            continue;
        }

        // Resolve `-l <spec>` / `-l<spec>` / `--library <spec>` / `-library <spec>` to its exact
        // file content digest (fail closed if unresolved).
        if matches!(arg.as_str(), "-l" | "--library" | "-library") {
            flush_local_run(&mut hasher, &mut in_local_run, &mut local_run_count)?;
            let spec = rewritten_args
                .get(i + 1)
                .ok_or("ineligible_missing_flag_value")?;
            let lib_digest = resolve_dash_l_library(
                spec,
                static_link_mode,
                in_start_lib,
                whole_archive,
                as_needed,
                &all_lib_search_dirs,
                sysroot_host.as_deref(),
                &allowed_ro_roots,
                &job_dir_canon,
                prelink_cache,
                &mut upstream_files,
            )
            .ok_or("ineligible_unresolved_dash_l")?;
            feed_str(&mut hasher, "dash_l_spec", spec);
            feed_str(&mut hasher, "dash_l_digest", &lib_digest);
            i += 2;
            continue;
        }
        if let Some(spec) = arg
            .strip_prefix("--library=")
            .filter(|s| !s.is_empty())
            .or_else(|| arg.strip_prefix("-library=").filter(|s| !s.is_empty()))
            .or_else(|| arg.strip_prefix("-l").filter(|s| !s.is_empty()))
        {
            flush_local_run(&mut hasher, &mut in_local_run, &mut local_run_count)?;
            let lib_digest = resolve_dash_l_library(
                spec,
                static_link_mode,
                in_start_lib,
                whole_archive,
                as_needed,
                &all_lib_search_dirs,
                sysroot_host.as_deref(),
                &allowed_ro_roots,
                &job_dir_canon,
                prelink_cache,
                &mut upstream_files,
            )
            .ok_or("ineligible_unresolved_dash_l")?;
            feed_str(&mut hasher, "dash_l_spec", spec);
            feed_str(&mut hasher, "dash_l_digest", &lib_digest);
            i += 1;
            continue;
        }

        // Two-argument non-input flags (e.g. `-z relro`, `-m elf_x86_64`, `-u sym`).
        if arg_takes_next_value(arg) {
            let val = rewritten_args
                .get(i + 1)
                .ok_or("ineligible_missing_flag_value")?;
            // Reject file-referencing plugin-opt values (e.g. `-plugin-opt sample-profile=...`).
            if matches!(arg.as_str(), "-plugin-opt" | "--plugin-opt")
                && (val.starts_with("sample-profile=")
                    || val.starts_with("cs-profile")
                    || val.contains('/'))
            {
                return Err("ineligible_disqualifying_plugin_opt");
            }
            parse_linker_flag_symbols(
                arg,
                Some(val),
                &mut flag_sym_hashes,
                &mut strong_undef_root_hashes,
                &mut entry_root_hashes,
                &mut has_symbol_rewriting_flags,
            )?;
            feed_str(&mut hasher, "flag2", arg);
            feed_str(&mut hasher, "val2", val);
            i += 2;
            continue;
        }

        // Single-token linker flags.
        if arg.starts_with('-') {
            parse_linker_flag_symbols(
                arg,
                None,
                &mut flag_sym_hashes,
                &mut strong_undef_root_hashes,
                &mut entry_root_hashes,
                &mut has_symbol_rewriting_flags,
            )?;
            match arg.as_str() {
                "--as-needed" | "-as-needed" => as_needed = true,
                "--no-as-needed" | "-no-as-needed" => as_needed = false,
                "--whole-archive" | "-whole-archive" => whole_archive = true,
                "--no-whole-archive" | "-no-whole-archive" => whole_archive = false,
                "-shared" | "--shared" | "-Bshareable" | "--Bshareable" => is_shared = true,
                "--export-dynamic" | "-export-dynamic" | "-E" => export_dynamic = true,
                "--no-export-dynamic" | "-no-export-dynamic" => export_dynamic = false,
                _ => {}
            }
            // Skip thread count flags so varying thread limits never bust the ThinLTO cache.
            if arg.starts_with("--threads=") || arg.starts_with("-threads=") {
                i += 1;
                continue;
            }
            feed_str(&mut hasher, "flag", arg);
            i += 1;
            continue;
        }

        // Staged native `.o` extracted from a mixed `.rlib` into `dtlto/native/`.
        if let Some(rel_native) = arg.strip_prefix(&native_prefix) {
            flush_local_run(&mut hasher, &mut in_local_run, &mut local_run_count)?;
            if rel_native.is_empty()
                || rel_native.contains('/')
                || rel_native == "."
                || rel_native == ".."
            {
                return Err("ineligible_bad_native_path");
            }
            let native_dir = dtlto_host_dir.join("native");
            let mut f = safe_fs::open_confined_regular_file(&native_dir, Path::new(rel_native))
                .map_err(|_| "ineligible_native_open")?;
            let (digest, _) =
                safe_fs::hash_opened_file_streaming(&mut f).map_err(|_| "ineligible_native_hash")?;
            let canon_native = fs::canonicalize(native_dir.join(rel_native))
                .unwrap_or_else(|_| native_dir.join(rel_native));
            upstream_files.push_file(
                canon_native,
                digest.clone(),
                in_start_lib,
                whole_archive,
                as_needed,
            );
            feed_str(&mut hasher, "staged_native", &digest);
            i += 1;
            continue;
        }

        // Staged ThinLTO `.bc` bitcode file.
        if let Some(bc_name) = arg.strip_prefix(&bc_prefix)
            && bc_name.ends_with(".bc")
            && !bc_name.contains('/')
        {
            flush_local_run(&mut hasher, &mut in_local_run, &mut local_run_count)?;
            let (bc_digest, _) = staged_bc_digests
                .get(bc_name)
                .ok_or("ineligible_missing_staged_bc_digest")?;
            feed_str(&mut hasher, "bc", bc_digest);
            upstream_files.push_bc(bc_name.to_string(), in_start_lib);
            all_bc_names.push(bc_name.to_string());
            if !in_start_lib {
                unconditional_bc_names.push(bc_name.to_string());
            }
            saw_any_bc = true;
            i += 1;
            continue;
        }

        // Regular input file argument (`.rlib`, `.a`, `.so`, `.o`, CRT objects).
        match resolve_sandbox_arg_to_host_file(arg, sandbox_cwd, roots)
            .map_err(|_| "ineligible_input_resolve")?
        {
            ResolvedSandboxFile::ReadOnly {
                host_path,
                canonical_manifest_key,
            } => {
                flush_local_run(&mut hasher, &mut in_local_run, &mut local_run_count)?;
                // Fast-path ELF / standard archive inputs using `input_rlib_digests`; route any
                // non-ELF/non-AR positional input (e.g. GNU ld text scripts or thin archives)
                // through `hash_resolved_library_file` so script targets are recursively hashed
                // and thin archives fail closed.
                let (mut f, meta, canon_path) =
                    open_confined_ro_regular_file(&host_path, &allowed_ro_roots)
                        .ok_or("ineligible_ro_open")?;
                let digest = if opened_file_is_elf_or_ar(&mut f)
                    .ok_or("ineligible_ro_magic")?
                {
                    let digest = canonical_manifest_key
                        .as_deref()
                        .and_then(|k| input_rlib_digests.get(k))
                        .cloned()
                        .or_else(|| {
                            let memoize = !canon_path.starts_with(&job_dir_canon);
                            prelink_cache.resolve_immutable_file_digest_from_opened(
                                &canon_path,
                                &mut f,
                                &meta,
                                memoize,
                            )
                        })
                        .ok_or("ineligible_ro_digest")?;
                    upstream_files.push_file(
                        canon_path,
                        digest.clone(),
                        in_start_lib,
                        whole_archive,
                        as_needed,
                    );
                    digest
                } else {
                    drop(f);
                    let mut active_stack = HashSet::new();
                    let mut remaining_visits = MAX_LINKER_SCRIPT_VISITS;
                    hash_resolved_library_file(
                        &canon_path,
                        static_link_mode,
                        in_start_lib,
                        whole_archive,
                        as_needed,
                        &all_lib_search_dirs,
                        sysroot_host.as_deref(),
                        &allowed_ro_roots,
                        &job_dir_canon,
                        prelink_cache,
                        &mut upstream_files,
                        0,
                        &mut active_stack,
                        &mut remaining_visits,
                    )
                    .ok_or("ineligible_ro_script")?
                };
                feed_str(&mut hasher, "imm_file", &digest);
            }
            ResolvedSandboxFile::Writable { root_dir, rel_path } => {
                // Fail closed if a local writable `.o` appears after any `.bc` input or inside
                // `--start-lib ... --end-lib`.
                if saw_any_bc || in_start_lib {
                    return Err("ineligible_writable_obj_order");
                }
                let mut file = safe_fs::open_confined_regular_file(&root_dir, &rel_path)
                    .map_err(|_| "ineligible_writable_open")?;
                let (obj_digest, _) = safe_fs::hash_opened_file_streaming(&mut file)
                    .map_err(|_| "ineligible_writable_hash")?;
                let syms = extract_elf64_rel_symbols_from_file(file, false)
                    .map_err(|_| "ineligible_writable_elf")?
                    .ok_or("ineligible_writable_not_rel")?;
                local_obj_digests.push((root_dir, rel_path, obj_digest));
                local_undef_syms.extend(syms.undef_syms);
                local_defined_syms.extend(syms.defined_syms);
                local_comdat_groups.extend(syms.comdat_groups);
                in_local_run = true;
            }
        }
        i += 1;
    }

    flush_local_run(&mut hasher, &mut in_local_run, &mut local_run_count)?;

    if !saw_any_bc || in_start_lib {
        return Err("ineligible_missing_bc_or_unclosed_lib");
    }

    local_undef_syms.sort_unstable();
    local_undef_syms.dedup();
    local_defined_syms.sort_unstable();
    local_defined_syms.dedup();
    local_comdat_groups.sort_unstable();
    local_comdat_groups.dedup();
    flag_sym_hashes.sort_unstable();
    flag_sym_hashes.dedup();
    if !is_shared {
        strong_undef_root_hashes.extend(entry_root_hashes);
    }
    strong_undef_root_hashes.sort_unstable();
    strong_undef_root_hashes.dedup();

    Ok(PrelinkCandidate {
        upstream_key: hasher.finalize().to_hex().to_string(),
        local_undef_syms,
        local_defined_syms,
        local_comdat_groups,
        upstream_files: upstream_files.files,
        flag_sym_hashes,
        unconditional_bc_names,
        all_bc_names,
        local_obj_digests,
        ephemeral_empty_dirs,
        split_dwarf_scope_dir: split_dwarf.map(|sd| sd.scope_dir.clone()),
        upstream_items: upstream_files.items,
        strong_undef_root_hashes,
        is_shared,
        export_dynamic,
        has_symbol_rewriting_flags,
    })
}

fn normalize_lib_search_dir_entry(
    dir_arg: &str,
    sandbox_cwd: &str,
    roots: &HostStagePathRoots,
    sysroot_host: Option<&Path>,
) -> Option<(&'static str, String)> {
    if is_ephemeral_temp_lib_dir(dir_arg, sandbox_cwd) {
        if resolve_empty_ephemeral_dir(dir_arg, sandbox_cwd, roots).is_some() {
            return Some(("L_empty_temp", "1".to_string()));
        }
        // Non-empty temp/emit library directory could hold dynamically generated libs; skip cache.
        return None;
    }
    let _host_dir = resolve_ro_lib_search_dir_to_host(dir_arg, sandbox_cwd, roots, sysroot_host)?;
    Some(("L", dir_arg.to_string()))
}

/// Hardlinks all cached ThinLTO native `.o` files into `dtlto_host_dir/prelink/` in parallel and
/// rewrites `rewritten_args` to reference them directly with zero `.bc` bitcode inputs.
pub fn rewrite_args_for_prelink_hit(
    rewritten_args: &[String],
    canonical_dtlto_dir: &str,
    dtlto_host_dir: &Path,
    entries: &[PrelinkCachedObject],
    cas: &CasStore,
) -> Result<Vec<String>, String> {
    let canonical_base = canonical_dtlto_dir.trim_end_matches('/');
    let bc_prefix = format!("{canonical_base}/");
    let prelink_host_dir = dtlto_host_dir.join("prelink");
    fs::create_dir_all(&prelink_host_dir).map_err(|e| {
        format!(
            "failed creating prelink staging dir {}: {e}",
            prelink_host_dir.display()
        )
    })?;

    // Build lookup map and parallel hardlink plan.
    let mut bc_to_canonical_obj: HashMap<&str, String> = HashMap::with_capacity(entries.len());
    let mut link_plan: Vec<(PathBuf, PathBuf)> = Vec::with_capacity(entries.len());
    for (idx, entry) in entries.iter().enumerate() {
        let key = CasBlobKey::new(&entry.obj_digest, false);
        let src_path = cas.blob_path(&key).map_err(|e| {
            format!(
                "failed resolving CAS path for prelink .o {}: {e}",
                entry.obj_digest
            )
        })?;
        let file_name = format!("{idx:05}_{}.o", entry.obj_digest);
        let dst_path = prelink_host_dir.join(&file_name);
        link_plan.push((src_path, dst_path));
        bc_to_canonical_obj.insert(
            entry.bc_name.as_str(),
            format!("{canonical_base}/prelink/{file_name}"),
        );
    }

    if !link_plan.is_empty() {
        let num_threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .min(PRELINK_PARALLEL_THREADS)
            .min(link_plan.len())
            .max(1);
        let chunk_size = link_plan.len().div_ceil(num_threads);
        let link_res: Result<(), String> = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(num_threads);
            for chunk in link_plan.chunks(chunk_size) {
                handles.push(scope.spawn(move || -> Result<(), String> {
                    for (src, dst) in chunk {
                        match fs::hard_link(src, dst) {
                            Ok(()) => {}
                            Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {
                                fs::copy(src, dst).map_err(|ce| {
                                    format!(
                                        "failed copying prelink .o {} -> {}: {ce}",
                                        src.display(),
                                        dst.display()
                                    )
                                })?;
                            }
                            Err(e) => {
                                return Err(format!(
                                    "failed hardlinking prelink .o {} -> {}: {e}",
                                    src.display(),
                                    dst.display()
                                ));
                            }
                        }
                    }
                    Ok(())
                }));
            }
            for h in handles {
                match h.join() {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => return Err(e),
                    Err(_) => return Err("prelink hardlink thread panicked".to_string()),
                }
            }
            Ok(())
        });
        link_res?;
    }

    // Rewrite args: replace live `.bc` files with compiled `.o`s, drop unused `.bc` files, and
    // unwrap `--start-lib ... --end-lib` groups around compiled ThinLTO `.o`s so they are linked
    // unconditionally (matching post-ThinLTO `rust-lld` semantics).
    let mut out = Vec::with_capacity(rewritten_args.len());
    let mut i = 0usize;
    while i < rewritten_args.len() {
        if matches!(rewritten_args[i].as_str(), "--start-lib" | "-start-lib") {
            if let Some(end_rel) = rewritten_args[i + 1..]
                .iter()
                .position(|a| matches!(a.as_str(), "--end-lib" | "-end-lib"))
            {
                let end_idx = i + 1 + end_rel;
                let group = &rewritten_args[i + 1..end_idx];
                let mut compiled_objs = Vec::new();
                let mut remaining_lazy = Vec::new();
                for member in group {
                    if let Some(bc_name) = member.strip_prefix(&bc_prefix)
                        && bc_name.ends_with(".bc")
                        && !bc_name.contains('/')
                    {
                        if let Some(obj_canon) = bc_to_canonical_obj.get(bc_name) {
                            compiled_objs.push(obj_canon.clone());
                        }
                    } else {
                        remaining_lazy.push(member.clone());
                    }
                }
                // Emit compiled ThinLTO `.o` files unconditionally.
                out.extend(compiled_objs);
                // Preserve any non-bitcode native `.o` archive members lazily.
                if !remaining_lazy.is_empty() {
                    out.push("--start-lib".to_string());
                    out.extend(remaining_lazy);
                    out.push("--end-lib".to_string());
                }
                i = end_idx + 1;
                continue;
            }
        }

        let arg = &rewritten_args[i];
        if let Some(bc_name) = arg.strip_prefix(&bc_prefix)
            && bc_name.ends_with(".bc")
            && !bc_name.contains('/')
        {
            if let Some(obj_canon) = bc_to_canonical_obj.get(bc_name) {
                out.push(obj_canon.clone());
            }
            i += 1;
            continue;
        }
        out.push(arg.clone());
        i += 1;
    }

    stabilize_link_layout(&mut out);
    Ok(out)
}

/// Stabilizes ELF segment layout for smaller Binary Deltas without altering input object order:
/// adds `-z separate-code` (when no conflicting segment/script flag is set) so `.eh_frame`/`.rodata`
/// growth does not shift `.text`'s page-aligned virtual base address across upstream crates.
///
/// Only runs on non-shared, non-relocatable Linux GNU links without custom linker scripts.
pub fn stabilize_link_layout(args: &mut Vec<String>) {
    let mut has_separate_code = false;
    for (idx, arg) in args.iter().enumerate() {
        if matches!(
            arg.as_str(),
            "-shared"
                | "--shared"
                | "-Bshareable"
                | "-r"
                | "--relocatable"
                | "-n"
                | "-nmagic"
                | "--nmagic"
                | "-N"
                | "-omagic"
                | "--omagic"
                | "--no-rosegment"
                | "-no-rosegment"
        ) || is_disqualifying_linker_flag(arg)
        {
            return;
        }
        if arg == "-z"
            && let Some(next) = args.get(idx + 1)
            && matches!(
                next.as_str(),
                "separate-code" | "noseparate-code" | "separate-loadable-segments"
            )
        {
            has_separate_code = true;
        }
        if matches!(
            arg.as_str(),
            "-zseparate-code" | "-znoseparate-code" | "-zseparate-loadable-segments"
        ) {
            has_separate_code = true;
        }
    }

    if !has_separate_code {
        args.push("-z".to_string());
        args.push("separate-code".to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cas::CasKeyMode;

    fn make_elf64_rel(
        sections: &[(&str, u32, &[u8], u32, u64)],
        syms: &[(&str, u8, u8, u16)],
    ) -> Vec<u8> {
        let mut shstrtab = vec![0u8];
        let mut strtab = vec![0u8];
        let mut symtab = vec![0u8; 24]; // STN_UNDEF null entry

        for &(name, binding, vis, shndx) in syms {
            let name_off = strtab.len() as u32;
            strtab.extend_from_slice(name.as_bytes());
            strtab.push(0);
            let mut ent = [0u8; 24];
            ent[0..4].copy_from_slice(&name_off.to_le_bytes());
            ent[4] = (binding << 4) | 2; // STT_FUNC
            ent[5] = vis;
            ent[6..8].copy_from_slice(&shndx.to_le_bytes());
            symtab.extend_from_slice(&ent);
        }

        // Section layout: 0=NULL, 1..=N=custom, N+1=.strtab, N+2=.symtab, N+3=.shstrtab
        let mut body = vec![0u8; 64]; // reserve ELF header
        let mut shdrs: Vec<[u8; 64]> = vec![[0u8; 64]];

        let mut push_sec =
            |name: &str, sh_type: u32, data: &[u8], sh_link: u32, sh_entsize: u64| -> u32 {
                let idx = shdrs.len() as u32;
                let name_off = shstrtab.len() as u32;
                shstrtab.extend_from_slice(name.as_bytes());
                shstrtab.push(0);
                let off = body.len() as u64;
                body.extend_from_slice(data);
                let mut h = [0u8; 64];
                h[0..4].copy_from_slice(&name_off.to_le_bytes());
                h[4..8].copy_from_slice(&sh_type.to_le_bytes());
                h[24..32].copy_from_slice(&off.to_le_bytes());
                h[32..40].copy_from_slice(&(data.len() as u64).to_le_bytes());
                h[40..44].copy_from_slice(&sh_link.to_le_bytes());
                h[56..64].copy_from_slice(&sh_entsize.to_le_bytes());
                shdrs.push(h);
                idx
            };

        for &(name, stype, data, link, entsz) in sections {
            push_sec(name, stype, data, link, entsz);
        }
        let strtab_idx = push_sec(".strtab", 3, &strtab, 0, 0);
        push_sec(".symtab", SHT_SYMTAB, &symtab, strtab_idx, 24);
        drop(push_sec);
        let shstrtab_idx = shdrs.len() as u16;
        let shstr_name_off = shstrtab.len() as u32;
        shstrtab.extend_from_slice(b".shstrtab\0");
        let shstr_off = body.len() as u64;
        body.extend_from_slice(&shstrtab);
        let mut shstr_h = [0u8; 64];
        shstr_h[0..4].copy_from_slice(&shstr_name_off.to_le_bytes());
        shstr_h[4..8].copy_from_slice(&3u32.to_le_bytes());
        shstr_h[24..32].copy_from_slice(&shstr_off.to_le_bytes());
        shstr_h[32..40].copy_from_slice(&(shstrtab.len() as u64).to_le_bytes());
        shdrs.push(shstr_h);

        let shoff = body.len() as u64;
        for h in &shdrs {
            body.extend_from_slice(h);
        }

        // Fill ELF64 header
        body[0..4].copy_from_slice(&ELF_MAGIC);
        body[4] = ELFCLASS64;
        body[5] = ELFDATA2LSB;
        body[6] = 1;
        body[16..18].copy_from_slice(&ET_REL.to_le_bytes());
        body[40..48].copy_from_slice(&shoff.to_le_bytes());
        body[58..60].copy_from_slice(&64u16.to_le_bytes());
        body[60..62].copy_from_slice(&(shdrs.len() as u16).to_le_bytes());
        body[62..64].copy_from_slice(&shstrtab_idx.to_le_bytes());
        body
    }

    #[test]
    fn extract_elf64_rel_symbols_parses_globals_and_rejects_llvmbc() {
        let tmp = tempfile::tempdir().unwrap();
        let ok_path = tmp.path().join("ok.o");
        let elf = make_elf64_rel(
            &[(".text", 1, &[0xc3], 0, 0)],
            &[
                ("local_helper", STB_LOCAL, 0, 1),
                ("main", STB_GLOBAL, 0, 1),
                ("weak_fn", STB_WEAK, 2, 1),
                ("uniq_sym", STB_GNU_UNIQUE, 0, 1),
                ("common_var", STB_GLOBAL, 0, SHN_COMMON),
                ("ext_call", STB_GLOBAL, 0, SHN_UNDEF),
            ],
        );
        fs::write(&ok_path, &elf).unwrap();

        let syms = extract_elf64_rel_symbols(&ok_path, true)
            .unwrap()
            .expect("valid ELF64 ET_REL");
        assert_eq!(syms.undef_syms, vec![("ext_call".to_string(), STB_GLOBAL, 0)]);
        assert_eq!(
            syms.defined_syms,
            vec![
                ("common_var".to_string(), STB_GLOBAL, 0, true, 0),
                ("main".to_string(), STB_GLOBAL, 0, false, 0),
                ("uniq_sym".to_string(), STB_GNU_UNIQUE, 0, false, 0),
                ("weak_fn".to_string(), STB_WEAK, 2, false, 0),
            ]
        );
        assert!(
            syms.all_sym_hashes
                .binary_search(&sym_name_hash128("local_helper"))
                .is_ok()
        );

        let bc_path = tmp.path().join("embedded_bc.o");
        let bc_elf = make_elf64_rel(&[(".llvmbc", 1, b"BC\xc0\xde", 0, 0)], &[]);
        fs::write(&bc_path, &bc_elf).unwrap();
        assert!(extract_elf64_rel_symbols(&bc_path, false).unwrap().is_none());
    }

    fn make_synthetic_bc(module_child_block_ids: &[u64]) -> Vec<u8> {
        struct BitWriter {
            bytes: Vec<u8>,
            bit_len: usize,
        }
        impl BitWriter {
            fn new() -> Self {
                Self {
                    bytes: Vec::new(),
                    bit_len: 0,
                }
            }
            fn push_bits(&mut self, val: u64, n: u32) {
                for b in 0..n {
                    let bit = ((val >> b) & 1) as u8;
                    let idx = self.bit_len / 8;
                    let off = self.bit_len % 8;
                    if idx >= self.bytes.len() {
                        self.bytes.push(0);
                    }
                    self.bytes[idx] |= bit << off;
                    self.bit_len += 1;
                }
            }
            fn push_vbr(&mut self, mut val: u64, width: u32) {
                let data_bits = width - 1;
                let mask = (1u64 << data_bits) - 1;
                let cont = 1u64 << data_bits;
                loop {
                    let chunk = val & mask;
                    val >>= data_bits;
                    if val == 0 {
                        self.push_bits(chunk, width);
                        break;
                    } else {
                        self.push_bits(chunk | cont, width);
                    }
                }
            }
            fn align32(&mut self) {
                while !self.bit_len.is_multiple_of(32) {
                    self.push_bits(0, 1);
                }
            }
        }

        // Build inner MODULE_BLOCK body (abbrev_width = 3).
        let mut inner = BitWriter::new();
        for &cid in module_child_block_ids {
            inner.push_bits(1, 3); // ENTER_SUBBLOCK
            inner.push_vbr(cid, 8);
            inner.push_vbr(3, 4);
            inner.align32();
            inner.push_bits(1, 32); // 1 word (4 zero bytes)
            inner.push_bits(0, 32);
        }
        inner.push_bits(0, 3); // END_BLOCK
        inner.align32();
        let inner_words = (inner.bytes.len() / 4) as u64;

        let mut outer = BitWriter::new();
        outer.push_bits(1, 2); // ENTER_SUBBLOCK at top-level
        outer.push_vbr(8, 8); // MODULE_BLOCK_ID = 8
        outer.push_vbr(3, 4); // abbrev_width = 3
        outer.align32();
        outer.push_bits(inner_words, 32);
        let mut out = b"BC\xc0\xde".to_vec();
        out.extend_from_slice(&outer.bytes);
        out.extend_from_slice(&inner.bytes);
        out
    }

    #[test]
    fn bc_summary_accepts_operand_bundle_tags_21_and_rejects_full_lto_24() {
        // Real ThinLTO bitcode contains OPERAND_BUNDLE_TAGS_BLOCK (21) + GLOBALVAL_SUMMARY_BLOCK (20).
        let thin_bc = make_synthetic_bc(&[21, 20]);
        assert!(bc_bytes_have_thinlto_summary(&thin_bc));

        // FullLTO bitcode contains FULL_LTO_GLOBALVAL_SUMMARY_BLOCK (24) -> must be rejected.
        let full_bc = make_synthetic_bc(&[21, 24]);
        assert!(!bc_bytes_have_thinlto_summary(&full_bc));

        // Hybrid module with both 20 and 24 -> must be rejected.
        let hybrid_bc = make_synthetic_bc(&[20, 24]);
        assert!(!bc_bytes_have_thinlto_summary(&hybrid_bc));

        // Module with no summary block -> must be rejected.
        let no_summary_bc = make_synthetic_bc(&[21]);
        assert!(!bc_bytes_have_thinlto_summary(&no_summary_bc));
    }

    #[test]
    fn gnu_ld_script_and_trailing_dash_l_under_sysroot() {
        let tmp = tempfile::tempdir().unwrap();
        let job_dir = tmp.path().join("job");
        let sr_lib = job_dir.join("sysroot/lib");
        let sr_ext = job_dir.join("sysroot/ext0");
        fs::create_dir_all(&sr_lib).unwrap();
        fs::create_dir_all(&sr_ext).unwrap();

        let libc_so_6 = sr_lib.join("libc.so.6");
        let mut fake_elf = b"\x7fELF".to_vec();
        fake_elf.extend_from_slice(b"v1-libc-payload");
        fs::write(&libc_so_6, &fake_elf).unwrap();

        let libc_script = sr_lib.join("libc.so");
        fs::write(
            &libc_script,
            "/* GNU ld script */\nOUTPUT_FORMAT(elf64-x86-64)\nGROUP ( =/lib/libc.so.6 )\n",
        )
        .unwrap();

        let ext_a = sr_ext.join("libcustom.a");
        let mut fake_ar = b"!<arch>\n".to_vec();
        fake_ar.extend_from_slice(b"custom-v1");
        fs::write(&ext_a, &fake_ar).unwrap();

        let cache = ThinLtoPrelinkCache::open(&tmp.path().join("cas")).unwrap();
        let dtlto_dir = tmp.path().join("dtlto");
        fs::create_dir_all(&dtlto_dir).unwrap();
        let lld_bin = tmp.path().join("rust-lld");
        fs::write(&lld_bin, b"lld").unwrap();

        let roots = HostStagePathRoots {
            job_dir: job_dir.clone(),
            rustc_sysroot: tmp.path().join("rustc_sysroot"),
            canonical_ws_rel_dir: None,
            real_manifest_dir_mount: None,
            real_out_dir_mount: None,
        };
        let mut staged_bc_digests = HashMap::new();
        staged_bc_digests.insert("aaa.bc".to_string(), ("d".repeat(64), 100));

        // `-lc` and `-lcustom` appear BEFORE trailing `-L /__shardc__/sysroot/ext0` and `-L /__shardc__/sysroot/lib`.
        let args = vec![
            "--sysroot=/__shardc__/sysroot".to_string(),
            "/__shardc__/dtlto/aaa.bc".to_string(),
            "-lcustom".to_string(),
            "-lc".to_string(),
            "-L".to_string(),
            "/__shardc__/sysroot/ext0".to_string(),
            "-L".to_string(),
            "/__shardc__/sysroot/lib".to_string(),
        ];
        let cand1 = analyze_prelink_candidate(
            &args,
            "/__shardc__/emit",
            "/__shardc__/dtlto",
            &dtlto_dir,
            23,
            "x86_64-unknown-linux-gnu",
            "tenant-test",
            &lld_bin,
            &roots,
            &HashMap::new(),
            &staged_bc_digests,
            &cache,
            None,
        )
        .expect("trailing -L + GNU ld libc.so script must resolve cleanly");

        // Mutating the script target `libc.so.6` MUST change `upstream_key`.
        let mut fake_elf_v2 = b"\x7fELF".to_vec();
        fake_elf_v2.extend_from_slice(b"v2-libc-payload-changed");
        fs::write(&libc_so_6, &fake_elf_v2).unwrap();
        let cand2 = analyze_prelink_candidate(
            &args,
            "/__shardc__/emit",
            "/__shardc__/dtlto",
            &dtlto_dir,
            23,
            "x86_64-unknown-linux-gnu",
            "tenant-test",
            &lld_bin,
            &roots,
            &HashMap::new(),
            &staged_bc_digests,
            &cache,
            None,
        )
        .expect("updated libc.so.6 must resolve");
        assert_ne!(cand1.upstream_key, cand2.upstream_key);

        // Under `--sysroot`, missing `-lm` must fail closed (never fall back to worker host `/usr/lib`).
        let mut missing_args = args.clone();
        missing_args.push("-lm".to_string());
        assert!(
            analyze_prelink_candidate(
                &missing_args,
                "/__shardc__/emit",
                "/__shardc__/dtlto",
                &dtlto_dir,
                23,
                "x86_64-unknown-linux-gnu",
                "tenant-test",
                &lld_bin,
                &roots,
                &HashMap::new(),
                &staged_bc_digests,
                &cache,
                None,
            )
            .is_err()
        );
    }

    #[test]
    fn prelink_cache_exact_key_roundtrip_and_regular_lto_rejection() {
        let tmp = tempfile::tempdir().unwrap();
        let cas = CasStore::open(
            tmp.path().join("cas"),
            CasKeyMode::DigestAndExec,
            64 * 1024 * 1024,
        )
        .unwrap();
        let cache = ThinLtoPrelinkCache::open(&tmp.path().join("cas")).unwrap();
        let dtlto_dir = tmp.path().join("dtlto");
        fs::create_dir_all(&dtlto_dir).unwrap();
        fs::write(
            dtlto_dir.join("aaa.bc"),
            make_synthetic_bc_with_irsymtab(true, &["upstream_fn"], &[]),
        )
        .unwrap();
        fs::write(
            dtlto_dir.join("regular_lto.bc"),
            make_synthetic_bc_with_irsymtab(false, &["reg_fn"], &[]),
        )
        .unwrap();

        let obj_path = tmp.path().join("thin_out_0.o");
        let obj_bytes = make_elf64_rel(
            &[(".text", 1, &[0x90, 0xc3], 0, 0)],
            &[("upstream_fn", STB_GLOBAL, 0, 1)],
        );
        fs::write(&obj_path, &obj_bytes).unwrap();
        let obj_digest = blake3::hash(&obj_bytes).to_hex().to_string();
        cas.put_verified_file(&obj_digest, false, &obj_path, Duration::from_secs(3600))
            .unwrap();

        // Missing unconditional .bc in entries -> fails closed (returns Ok(false)).
        let missing_uncond_cand = PrelinkCandidate {
            upstream_key: "b".repeat(64),
            local_undef_syms: Vec::new(),
            local_defined_syms: Vec::new(),
            local_comdat_groups: Vec::new(),
            upstream_files: Vec::new(),
            flag_sym_hashes: Vec::new(),
            unconditional_bc_names: vec!["aaa.bc".to_string(), "regular_lto.bc".to_string()],
            all_bc_names: vec!["aaa.bc".to_string(), "regular_lto.bc".to_string()],
            local_obj_digests: Vec::new(),
            ephemeral_empty_dirs: Vec::new(),
            split_dwarf_scope_dir: None,
            upstream_items: vec![
                PrelinkUpstreamItem {
                    kind: PrelinkUpstreamItemKind::Bc("aaa.bc".to_string()),
                    in_start_lib: false,
                    whole_archive: false,
                    as_needed: false,
                },
                PrelinkUpstreamItem {
                    kind: PrelinkUpstreamItemKind::Bc("regular_lto.bc".to_string()),
                    in_start_lib: false,
                    whole_archive: false,
                    as_needed: false,
                },
            ],
            strong_undef_root_hashes: Vec::new(),
            is_shared: false,
            export_dynamic: false,
            has_symbol_rewriting_flags: false,
        };
        assert!(
            !cache
                .insert_from_completed_in_cas(
                    &missing_uncond_cand,
                    vec![PrelinkCachedObject {
                        bc_name: "aaa.bc".to_string(),
                        obj_digest: obj_digest.clone(),
                        obj_raw_size: obj_bytes.len() as u64,
                        dwo: None,
                    }],
                    &dtlto_dir,
                    &cas,
                )
                .unwrap()
        );

        // Even when compiled via Distribute, a RegularLTO `.bc` (with valid irsymtab, no ThinLTO
        // summary) in `all_bc_names` fails closed.
        assert!(
            !cache
                .insert_from_completed_in_cas(
                    &missing_uncond_cand,
                    vec![
                        PrelinkCachedObject {
                            bc_name: "aaa.bc".to_string(),
                            obj_digest: obj_digest.clone(),
                            obj_raw_size: obj_bytes.len() as u64,
                            dwo: None,
                        },
                        PrelinkCachedObject {
                            bc_name: "regular_lto.bc".to_string(),
                            obj_digest: obj_digest.clone(),
                            obj_raw_size: obj_bytes.len() as u64,
                            dwo: None,
                        },
                    ],
                    &dtlto_dir,
                    &cas,
                )
                .unwrap()
        );

        let base_cand = PrelinkCandidate {
            upstream_key: "a".repeat(64),
            local_undef_syms: Vec::new(),
            local_defined_syms: Vec::new(),
            local_comdat_groups: Vec::new(),
            upstream_files: Vec::new(),
            flag_sym_hashes: Vec::new(),
            unconditional_bc_names: vec!["aaa.bc".to_string()],
            all_bc_names: vec!["aaa.bc".to_string()],
            local_obj_digests: Vec::new(),
            ephemeral_empty_dirs: Vec::new(),
            split_dwarf_scope_dir: None,
            upstream_items: vec![PrelinkUpstreamItem {
                kind: PrelinkUpstreamItemKind::Bc("aaa.bc".to_string()),
                in_start_lib: false,
                whole_archive: false,
                as_needed: false,
            }],
            strong_undef_root_hashes: Vec::new(),
            is_shared: false,
            export_dynamic: false,
            has_symbol_rewriting_flags: false,
        };

        // Duplicate `bc_name` in entries -> fails closed.
        assert!(
            !cache
                .insert_from_completed_in_cas(
                    &base_cand,
                    vec![
                        PrelinkCachedObject {
                            bc_name: "aaa.bc".to_string(),
                            obj_digest: obj_digest.clone(),
                            obj_raw_size: obj_bytes.len() as u64,
                            dwo: None,
                        },
                        PrelinkCachedObject {
                            bc_name: "aaa.bc".to_string(),
                            obj_digest: obj_digest.clone(),
                            obj_raw_size: obj_bytes.len() as u64,
                            dwo: None,
                        },
                    ],
                    &dtlto_dir,
                    &cas,
                )
                .unwrap()
        );

        assert!(
            cache
                .insert_from_completed_in_cas(
                    &base_cand,
                    vec![PrelinkCachedObject {
                        bc_name: "aaa.bc".to_string(),
                        obj_digest: obj_digest.clone(),
                        obj_raw_size: obj_bytes.len() as u64,
                        dwo: None,
                    }],
                    &dtlto_dir,
                    &cas,
                )
                .unwrap()
        );

        // 1. Exact key match -> HIT.
        assert!(cache.lookup_and_pin(&base_cand, &cas).is_ok());

        // 2. Different upstream_key -> MISS.
        let diff_cand = PrelinkCandidate {
            upstream_key: "c".repeat(64),
            local_undef_syms: Vec::new(),
            local_defined_syms: Vec::new(),
            local_comdat_groups: Vec::new(),
            upstream_files: Vec::new(),
            flag_sym_hashes: Vec::new(),
            unconditional_bc_names: vec!["aaa.bc".to_string()],
            all_bc_names: vec!["aaa.bc".to_string()],
            local_obj_digests: Vec::new(),
            ephemeral_empty_dirs: Vec::new(),
            split_dwarf_scope_dir: None,
            upstream_items: vec![PrelinkUpstreamItem {
                kind: PrelinkUpstreamItemKind::Bc("aaa.bc".to_string()),
                in_start_lib: false,
                whole_archive: false,
                as_needed: false,
            }],
            strong_undef_root_hashes: Vec::new(),
            is_shared: false,
            export_dynamic: false,
            has_symbol_rewriting_flags: false,
        };
        assert!(cache.lookup_and_pin(&diff_cand, &cas).is_err());

        // 3. Disk reload in fresh cache instance -> HIT.
        let cache2 = ThinLtoPrelinkCache::open(&tmp.path().join("cas")).unwrap();
        assert!(cache2.lookup_and_pin(&base_cand, &cas).is_ok());
    }

    #[test]
    fn stabilize_link_layout_injects_separate_code_without_reordering_objects() {
        let mut args = vec![
            "/__shardc__/sysroot/Scrt1.o".to_string(),
            "/__shardc__/emit/rustc1234/symbols.o".to_string(),
            "/__shardc__/emit/app.cgu.00.rcgu.o".to_string(),
            "-Bstatic".to_string(),
            "/__shardc__/dtlto/prelink/00000_abc.o".to_string(),
            "-Bdynamic".to_string(),
            "-lc".to_string(),
        ];
        stabilize_link_layout(&mut args);
        assert_eq!(
            args,
            vec![
                "/__shardc__/sysroot/Scrt1.o",
                "/__shardc__/emit/rustc1234/symbols.o",
                "/__shardc__/emit/app.cgu.00.rcgu.o",
                "-Bstatic",
                "/__shardc__/dtlto/prelink/00000_abc.o",
                "-Bdynamic",
                "-lc",
                "-z",
                "separate-code",
            ]
        );

        // Disqualified by `-n` / `-z separate-loadable-segments` / `-script=...`.
        let mut nmagic = vec!["-n".to_string(), "a.o".to_string()];
        stabilize_link_layout(&mut nmagic);
        assert_eq!(nmagic, vec!["-n", "a.o"]);

        let mut sep_seg = vec!["-z".to_string(), "separate-loadable-segments".to_string()];
        stabilize_link_layout(&mut sep_seg);
        assert_eq!(sep_seg, vec!["-z", "separate-loadable-segments"]);
    }

    #[test]
    fn r3_security_and_soundness_regressions() {
        let tmp = tempfile::tempdir().unwrap();
        let job_dir = tmp.path().join("job");
        let sr_lib = job_dir.join("sysroot/lib");
        let emit_dir = job_dir.join("emit");
        fs::create_dir_all(&sr_lib).unwrap();
        fs::create_dir_all(&emit_dir).unwrap();

        // Both libfoo.a and libfoo.so exist so `--push-state -Bstatic --pop-state` matters.
        let mut foo_a = b"!<arch>\n".to_vec();
        foo_a.extend_from_slice(b"static-foo");
        fs::write(sr_lib.join("libfoo.a"), &foo_a).unwrap();
        let mut foo_so = b"\x7fELF".to_vec();
        foo_so.extend_from_slice(b"dynamic-foo-v1");
        fs::write(sr_lib.join("libfoo.so"), &foo_so).unwrap();

        // Thin archive must fail closed when passed positionally.
        let thin_ar = sr_lib.join("libthin.a");
        fs::write(&thin_ar, b"!<thin>\nfoo.o/").unwrap();

        let cache = ThinLtoPrelinkCache::open(&tmp.path().join("cas")).unwrap();
        let dtlto_dir = tmp.path().join("dtlto");
        fs::create_dir_all(dtlto_dir.join("native")).unwrap();
        let lld_bin = tmp.path().join("rust-lld");
        fs::write(&lld_bin, b"lld").unwrap();

        let roots = HostStagePathRoots {
            job_dir: job_dir.clone(),
            rustc_sysroot: tmp.path().join("rustc_sysroot"),
            canonical_ws_rel_dir: None,
            real_manifest_dir_mount: None,
            real_out_dir_mount: None,
        };
        let mut staged_bc_digests = HashMap::new();
        staged_bc_digests.insert("aaa.bc".to_string(), ("d".repeat(64), 100));

        // 1. native_prefix traversal must be rejected.
        let trav_args = vec![
            "-sysroot=/__shardc__/sysroot".to_string(),
            "/__shardc__/dtlto/native/../../etc/passwd".to_string(),
            "/__shardc__/dtlto/aaa.bc".to_string(),
        ];
        assert!(
            analyze_prelink_candidate(
                &trav_args,
                "/__shardc__/emit",
                "/__shardc__/dtlto",
                &dtlto_dir,
                23,
                "x86_64-unknown-linux-gnu",
                "tenant-test",
                &lld_bin,
                &roots,
                &HashMap::new(),
                &staged_bc_digests,
                &cache,
                None,
            )
            .is_err()
        );

        // 2. `--push-state -Bstatic --pop-state` restores dynamic mode for `-lfoo`, so modifying
        //    `libfoo.so` changes `upstream_key`.
        let push_pop_args = vec![
            "-sysroot=/__shardc__/sysroot".to_string(),
            "/__shardc__/dtlto/aaa.bc".to_string(),
            "--push-state".to_string(),
            "-Bstatic".to_string(),
            "-lfoo".to_string(),
            "--pop-state".to_string(),
            "-lfoo".to_string(),
            "-L/__shardc__/sysroot/lib".to_string(),
        ];
        let k1 = analyze_prelink_candidate(
            &push_pop_args,
            "/__shardc__/emit",
            "/__shardc__/dtlto",
            &dtlto_dir,
            23,
            "x86_64-unknown-linux-gnu",
            "tenant-test",
            &lld_bin,
            &roots,
            &HashMap::new(),
            &staged_bc_digests,
            &cache,
            None,
        )
        .expect("push-state/pop-state with -sysroot= must resolve")
        .upstream_key;

        let mut foo_so_v2 = b"\x7fELF".to_vec();
        foo_so_v2.extend_from_slice(b"dynamic-foo-v2-changed");
        fs::write(sr_lib.join("libfoo.so"), &foo_so_v2).unwrap();
        let k2 = analyze_prelink_candidate(
            &push_pop_args,
            "/__shardc__/emit",
            "/__shardc__/dtlto",
            &dtlto_dir,
            23,
            "x86_64-unknown-linux-gnu",
            "tenant-test",
            &lld_bin,
            &roots,
            &HashMap::new(),
            &staged_bc_digests,
            &cache,
            None,
        )
        .expect("updated libfoo.so must resolve")
        .upstream_key;
        assert_ne!(k1, k2);

        // 3. Positional thin archive fails closed.
        let thin_args = vec![
            "-sysroot=/__shardc__/sysroot".to_string(),
            "/__shardc__/dtlto/aaa.bc".to_string(),
            "/__shardc__/sysroot/lib/libthin.a".to_string(),
        ];
        assert!(
            analyze_prelink_candidate(
                &thin_args,
                "/__shardc__/emit",
                "/__shardc__/dtlto",
                &dtlto_dir,
                23,
                "x86_64-unknown-linux-gnu",
                "tenant-test",
                &lld_bin,
                &roots,
                &HashMap::new(),
                &staged_bc_digests,
                &cache,
                None,
            )
            .is_err()
        );

        // 4. `.llvm.lto` fat-LTO ELF object rejected.
        let fat_o = emit_dir.join("fat.o");
        fs::write(&fat_o, make_elf64_rel(&[(".llvm.lto", 1, b"BC", 0, 0)], &[])).unwrap();
        assert!(extract_elf64_rel_symbols(&fat_o, false).unwrap().is_none());

        // 5. File-referencing flags disqualify prelink caching.
        assert!(is_disqualifying_linker_flag("--lto-sample-profile=/tmp/p"));
        assert!(is_disqualifying_linker_flag("--symbol-ordering-file=/tmp/s"));
        assert!(is_disqualifying_linker_flag("-plugin-opt=sample-profile=/tmp/p"));
        assert!(is_disqualifying_linker_flag("-R/tmp/syms.o"));

        // 6. Mutable `--sysroot=/__shardc__/emit/...` and arbitrary host `-L /tmp` fail closed.
        let emit_sr = emit_dir.join("sr/lib");
        fs::create_dir_all(&emit_sr).unwrap();
        fs::write(emit_sr.join("libprobe.so"), b"\x7fELFprobe").unwrap();
        let mut_sr_args = vec![
            "--sysroot=/__shardc__/emit/sr".to_string(),
            "/__shardc__/dtlto/aaa.bc".to_string(),
            "-lprobe".to_string(),
        ];
        assert!(
            analyze_prelink_candidate(
                &mut_sr_args,
                "/__shardc__/emit",
                "/__shardc__/dtlto",
                &dtlto_dir,
                23,
                "x86_64-unknown-linux-gnu",
                "tenant-test",
                &lld_bin,
                &roots,
                &HashMap::new(),
                &staged_bc_digests,
                &cache,
                None,
            )
            .is_err()
        );
        let arb_host_args = vec![
            format!("-L{}", emit_sr.display()),
            "/__shardc__/dtlto/aaa.bc".to_string(),
            "-lprobe".to_string(),
        ];
        assert!(
            analyze_prelink_candidate(
                &arb_host_args,
                "/__shardc__/emit",
                "/__shardc__/dtlto",
                &dtlto_dir,
                23,
                "x86_64-unknown-linux-gnu",
                "tenant-test",
                &lld_bin,
                &roots,
                &HashMap::new(),
                &staged_bc_digests,
                &cache,
                None,
            )
            .is_err()
        );

        // 7. Self-referential / cyclic linker script fails closed immediately (no DoS).
        let cyc_targets = vec!["libcyc.so"; 200].join(" ");
        fs::write(sr_lib.join("libcyc.so"), format!("GROUP ( {cyc_targets} )\n")).unwrap();
        let cyc_args = vec![
            "--sysroot=/__shardc__/sysroot".to_string(),
            "/__shardc__/dtlto/aaa.bc".to_string(),
            "-lcyc".to_string(),
            "-L/__shardc__/sysroot/lib".to_string(),
        ];
        assert!(
            analyze_prelink_candidate(
                &cyc_args,
                "/__shardc__/emit",
                "/__shardc__/dtlto",
                &dtlto_dir,
                23,
                "x86_64-unknown-linux-gnu",
                "tenant-test",
                &lld_bin,
                &roots,
                &HashMap::new(),
                &staged_bc_digests,
                &cache,
                None,
            )
            .is_err()
        );

        // 8. Tenant isolation: distinct tenant_ids produce distinct upstream_keys.
        let k_a = analyze_prelink_candidate(
            &push_pop_args,
            "/__shardc__/emit",
            "/__shardc__/dtlto",
            &dtlto_dir,
            23,
            "x86_64-unknown-linux-gnu",
            "tenant-a",
            &lld_bin,
            &roots,
            &HashMap::new(),
            &staged_bc_digests,
            &cache,
            None,
        )
        .unwrap()
        .upstream_key;
        let k_b = analyze_prelink_candidate(
            &push_pop_args,
            "/__shardc__/emit",
            "/__shardc__/dtlto",
            &dtlto_dir,
            23,
            "x86_64-unknown-linux-gnu",
            "tenant-b",
            &lld_bin,
            &roots,
            &HashMap::new(),
            &staged_bc_digests,
            &cache,
            None,
        )
        .unwrap()
        .upstream_key;
        assert_ne!(k_a, k_b);

        // 9. Unclosed `--start-lib` and absolute `-l:/etc/passwd` fail closed.
        let unclosed_args = vec![
            "--sysroot=/__shardc__/sysroot".to_string(),
            "--start-lib".to_string(),
            "/__shardc__/dtlto/aaa.bc".to_string(),
        ];
        assert!(
            analyze_prelink_candidate(
                &unclosed_args,
                "/__shardc__/emit",
                "/__shardc__/dtlto",
                &dtlto_dir,
                23,
                "x86_64-unknown-linux-gnu",
                "tenant-test",
                &lld_bin,
                &roots,
                &HashMap::new(),
                &staged_bc_digests,
                &cache,
                None,
            )
            .is_err()
        );
        let abs_colon_args = vec![
            "--sysroot=/__shardc__/sysroot".to_string(),
            "/__shardc__/dtlto/aaa.bc".to_string(),
            "-l:/etc/passwd".to_string(),
        ];
        assert!(
            analyze_prelink_candidate(
                &abs_colon_args,
                "/__shardc__/emit",
                "/__shardc__/dtlto",
                &dtlto_dir,
                23,
                "x86_64-unknown-linux-gnu",
                "tenant-test",
                &lld_bin,
                &roots,
                &HashMap::new(),
                &staged_bc_digests,
                &cache,
                None,
            )
            .is_err()
        );
    }

    #[test]
    fn prelink_cache_v5_split_dwarf_key_separation_dwo_roundtrip_and_v4_rejection() {
        let tmp = tempfile::tempdir().unwrap();
        let job_dir = tmp.path().join("job");
        let sr_lib = job_dir.join("sysroot/lib");
        fs::create_dir_all(&sr_lib).unwrap();
        let cas = CasStore::open(
            tmp.path().join("cas"),
            CasKeyMode::DigestAndExec,
            64 * 1024 * 1024,
        )
        .unwrap();
        let cache = ThinLtoPrelinkCache::open(&tmp.path().join("cas")).unwrap();
        let dtlto_dir = tmp.path().join("dtlto");
        fs::create_dir_all(&dtlto_dir).unwrap();
        fs::write(
            dtlto_dir.join("aaa.bc"),
            make_synthetic_bc_with_irsymtab(true, &["sym_a"], &[]),
        )
        .unwrap();
        fs::write(
            dtlto_dir.join("bbb.bc"),
            make_synthetic_bc_with_irsymtab(true, &["sym_b"], &[]),
        )
        .unwrap();
        fs::write(
            dtlto_dir.join("ccc.bc"),
            make_synthetic_bc_with_irsymtab(true, &["sym_c"], &[]),
        )
        .unwrap();

        let lld_bin = tmp.path().join("rust-lld");
        fs::write(&lld_bin, b"lld").unwrap();

        let roots = HostStagePathRoots {
            job_dir: job_dir.clone(),
            rustc_sysroot: tmp.path().join("rustc_sysroot"),
            canonical_ws_rel_dir: None,
            real_manifest_dir_mount: None,
            real_out_dir_mount: None,
        };
        let mut staged_bc_digests = HashMap::new();
        staged_bc_digests.insert("aaa.bc".to_string(), ("1".repeat(64), 100));
        staged_bc_digests.insert("bbb.bc".to_string(), ("2".repeat(64), 120));
        staged_bc_digests.insert("ccc.bc".to_string(), ("3".repeat(64), 140));
        let args = vec![
            "--sysroot=/__shardc__/sysroot".to_string(),
            "/__shardc__/dtlto/aaa.bc".to_string(),
            "/__shardc__/dtlto/bbb.bc".to_string(),
            "/__shardc__/dtlto/ccc.bc".to_string(),
        ];

        // 1. Key separation: None vs sd1 vs sd2 (different scope_dir) vs sd3 (different target_out_dir).
        let sd1 = crate::worker::executor::DtltoSplitDwarfConfig {
            target_out_dir: "/ws/target/release/deps".to_string(),
            scope_dir: "app_bin-1111".to_string(),
        };
        let sd2 = crate::worker::executor::DtltoSplitDwarfConfig {
            target_out_dir: "/ws/target/release/deps".to_string(),
            scope_dir: "app_bin-2222".to_string(),
        };
        let sd3 = crate::worker::executor::DtltoSplitDwarfConfig {
            target_out_dir: "/ws/target/debug/deps".to_string(),
            scope_dir: "app_bin-1111".to_string(),
        };
        let cand_off = analyze_prelink_candidate(
            &args,
            "/__shardc__/emit",
            "/__shardc__/dtlto",
            &dtlto_dir,
            23,
            "x86_64-unknown-linux-gnu",
            "tenant-test",
            &lld_bin,
            &roots,
            &HashMap::new(),
            &staged_bc_digests,
            &cache,
            None,
        )
        .unwrap();
        let cand_sd1 = analyze_prelink_candidate(
            &args,
            "/__shardc__/emit",
            "/__shardc__/dtlto",
            &dtlto_dir,
            23,
            "x86_64-unknown-linux-gnu",
            "tenant-test",
            &lld_bin,
            &roots,
            &HashMap::new(),
            &staged_bc_digests,
            &cache,
            Some(&sd1),
        )
        .unwrap();
        let cand_sd2 = analyze_prelink_candidate(
            &args,
            "/__shardc__/emit",
            "/__shardc__/dtlto",
            &dtlto_dir,
            23,
            "x86_64-unknown-linux-gnu",
            "tenant-test",
            &lld_bin,
            &roots,
            &HashMap::new(),
            &staged_bc_digests,
            &cache,
            Some(&sd2),
        )
        .unwrap();
        let cand_sd3 = analyze_prelink_candidate(
            &args,
            "/__shardc__/emit",
            "/__shardc__/dtlto",
            &dtlto_dir,
            23,
            "x86_64-unknown-linux-gnu",
            "tenant-test",
            &lld_bin,
            &roots,
            &HashMap::new(),
            &staged_bc_digests,
            &cache,
            Some(&sd3),
        )
        .unwrap();
        assert_eq!(cand_off.split_dwarf_scope_dir, None);
        assert_eq!(
            cand_sd1.split_dwarf_scope_dir.as_deref(),
            Some("app_bin-1111")
        );
        let keys: HashSet<&str> = [
            cand_off.upstream_key.as_str(),
            cand_sd1.upstream_key.as_str(),
            cand_sd2.upstream_key.as_str(),
            cand_sd3.upstream_key.as_str(),
        ]
        .into_iter()
        .collect();
        assert_eq!(keys.len(), 4);

        // Put ONLY `.o` blobs into worker local CAS; `.dwo` digests MUST NOT be in local CAS.
        let obj_a = make_elf64_rel(&[(".text", 1, &[0x90, 0xc3], 0, 0)], &[]);
        let obj_b = make_elf64_rel(&[(".text", 1, &[0xc3], 0, 0)], &[]);
        let obj_a_path = tmp.path().join("obj_a.o");
        let obj_b_path = tmp.path().join("obj_b.o");
        fs::write(&obj_a_path, &obj_a).unwrap();
        fs::write(&obj_b_path, &obj_b).unwrap();
        let obj_a_digest = blake3::hash(&obj_a).to_hex().to_string();
        let obj_b_digest = blake3::hash(&obj_b).to_hex().to_string();
        cas.put_verified_file(&obj_a_digest, false, &obj_a_path, Duration::from_secs(3600))
            .unwrap();
        cas.put_verified_file(&obj_b_digest, false, &obj_b_path, Duration::from_secs(3600))
            .unwrap();

        let dwo_a_digest = "a".repeat(64);
        let dwo_b_digest = "b".repeat(64);
        assert!(
            !cas.contains_and_touch(&CasBlobKey::new(&dwo_a_digest, false)),
            "test precondition: .dwo digest must not exist in worker local CAS"
        );

        // 2. Round-trip mixed entries (Some(dwo) + debuginfo-free dwo: None) without `.dwo` in CAS.
        let valid_entries = vec![
            PrelinkCachedObject {
                bc_name: "aaa.bc".to_string(),
                obj_digest: obj_a_digest.clone(),
                obj_raw_size: obj_a.len() as u64,
                dwo: Some(PrelinkCachedDwo {
                    rel_path: "dwo/app_bin-1111/aaa.dwo".to_string(),
                    digest: dwo_a_digest.clone(),
                    raw_size: 4096,
                }),
            },
            PrelinkCachedObject {
                bc_name: "bbb.bc".to_string(),
                obj_digest: obj_b_digest.clone(),
                obj_raw_size: obj_b.len() as u64,
                dwo: Some(PrelinkCachedDwo {
                    rel_path: "dwo/app_bin-1111/bbb.dwo".to_string(),
                    digest: dwo_b_digest.clone(),
                    raw_size: 8192,
                }),
            },
            PrelinkCachedObject {
                bc_name: "ccc.bc".to_string(),
                obj_digest: obj_a_digest.clone(),
                obj_raw_size: obj_a.len() as u64,
                dwo: None,
            },
        ];
        assert!(
            cache
                .insert_from_completed_in_cas(&cand_sd1, valid_entries.clone(), &dtlto_dir, &cas)
                .unwrap()
        );
        let hit = cache
            .lookup_and_pin(&cand_sd1, &cas)
            .expect("v5 split-dwarf hit must succeed without .dwo in local CAS");
        assert_eq!(hit.entries, valid_entries);
        let rewritten = rewrite_args_for_prelink_hit(
            &args,
            "/__shardc__/dtlto",
            &dtlto_dir,
            &hit.entries,
            &cas,
        )
        .expect("rewrite_args_for_prelink_hit must succeed for v5 entries");
        assert!(rewritten.iter().all(|a| !a.ends_with(".bc")));

        // Fresh reload from disk preserves paired `.dwo` metadata.
        let cache_reloaded = ThinLtoPrelinkCache::open(&tmp.path().join("cas")).unwrap();
        let hit_reloaded = cache_reloaded
            .lookup_and_pin(&cand_sd1, &cas)
            .expect("reloaded v5 cache must hit");
        assert_eq!(hit_reloaded.entries, valid_entries);

        // 3. Invalid entries are rejected on insert.
        // 3a. Non-split entry carrying `.dwo`.
        assert!(
            !cache
                .insert_from_completed_in_cas(
                    &cand_off,
                    vec![
                        PrelinkCachedObject {
                            bc_name: "aaa.bc".to_string(),
                            obj_digest: obj_a_digest.clone(),
                            obj_raw_size: obj_a.len() as u64,
                            dwo: Some(PrelinkCachedDwo {
                                rel_path: "dwo/app_bin-1111/aaa.dwo".to_string(),
                                digest: dwo_a_digest.clone(),
                                raw_size: 4096,
                            }),
                        },
                        PrelinkCachedObject {
                            bc_name: "bbb.bc".to_string(),
                            obj_digest: obj_b_digest.clone(),
                            obj_raw_size: obj_b.len() as u64,
                            dwo: None,
                        },
                        PrelinkCachedObject {
                            bc_name: "ccc.bc".to_string(),
                            obj_digest: obj_a_digest.clone(),
                            obj_raw_size: obj_a.len() as u64,
                            dwo: None,
                        },
                    ],
                    &dtlto_dir,
                    &cas,
                )
                .unwrap()
        );
        // 3b. Wrong scope prefix.
        assert!(
            !cache
                .insert_from_completed_in_cas(
                    &cand_sd1,
                    vec![
                        PrelinkCachedObject {
                            bc_name: "aaa.bc".to_string(),
                            obj_digest: obj_a_digest.clone(),
                            obj_raw_size: obj_a.len() as u64,
                            dwo: Some(PrelinkCachedDwo {
                                rel_path: "dwo/other_scope/aaa.dwo".to_string(),
                                digest: dwo_a_digest.clone(),
                                raw_size: 4096,
                            }),
                        },
                        PrelinkCachedObject {
                            bc_name: "bbb.bc".to_string(),
                            obj_digest: obj_b_digest.clone(),
                            obj_raw_size: obj_b.len() as u64,
                            dwo: None,
                        },
                        PrelinkCachedObject {
                            bc_name: "ccc.bc".to_string(),
                            obj_digest: obj_a_digest.clone(),
                            obj_raw_size: obj_a.len() as u64,
                            dwo: None,
                        },
                    ],
                    &dtlto_dir,
                    &cas,
                )
                .unwrap()
        );
        // 3c. Nested `/` in stem.
        assert!(
            !cache
                .insert_from_completed_in_cas(
                    &cand_sd1,
                    vec![
                        PrelinkCachedObject {
                            bc_name: "aaa.bc".to_string(),
                            obj_digest: obj_a_digest.clone(),
                            obj_raw_size: obj_a.len() as u64,
                            dwo: Some(PrelinkCachedDwo {
                                rel_path: "dwo/app_bin-1111/sub/aaa.dwo".to_string(),
                                digest: dwo_a_digest.clone(),
                                raw_size: 4096,
                            }),
                        },
                        PrelinkCachedObject {
                            bc_name: "bbb.bc".to_string(),
                            obj_digest: obj_b_digest.clone(),
                            obj_raw_size: obj_b.len() as u64,
                            dwo: None,
                        },
                        PrelinkCachedObject {
                            bc_name: "ccc.bc".to_string(),
                            obj_digest: obj_a_digest.clone(),
                            obj_raw_size: obj_a.len() as u64,
                            dwo: None,
                        },
                    ],
                    &dtlto_dir,
                    &cas,
                )
                .unwrap()
        );
        // 3d. Duplicate `.dwo` `rel_path`.
        assert!(
            !cache
                .insert_from_completed_in_cas(
                    &cand_sd1,
                    vec![
                        PrelinkCachedObject {
                            bc_name: "aaa.bc".to_string(),
                            obj_digest: obj_a_digest.clone(),
                            obj_raw_size: obj_a.len() as u64,
                            dwo: Some(PrelinkCachedDwo {
                                rel_path: "dwo/app_bin-1111/dup.dwo".to_string(),
                                digest: dwo_a_digest.clone(),
                                raw_size: 4096,
                            }),
                        },
                        PrelinkCachedObject {
                            bc_name: "bbb.bc".to_string(),
                            obj_digest: obj_b_digest.clone(),
                            obj_raw_size: obj_b.len() as u64,
                            dwo: Some(PrelinkCachedDwo {
                                rel_path: "dwo/app_bin-1111/dup.dwo".to_string(),
                                digest: dwo_b_digest.clone(),
                                raw_size: 8192,
                            }),
                        },
                        PrelinkCachedObject {
                            bc_name: "ccc.bc".to_string(),
                            obj_digest: obj_a_digest.clone(),
                            obj_raw_size: obj_a.len() as u64,
                            dwo: None,
                        },
                    ],
                    &dtlto_dir,
                    &cas,
                )
                .unwrap()
        );
        // 3e. Conflicting `raw_size` for identical `dwo.digest`.
        assert!(
            !cache
                .insert_from_completed_in_cas(
                    &cand_sd1,
                    vec![
                        PrelinkCachedObject {
                            bc_name: "aaa.bc".to_string(),
                            obj_digest: obj_a_digest.clone(),
                            obj_raw_size: obj_a.len() as u64,
                            dwo: Some(PrelinkCachedDwo {
                                rel_path: "dwo/app_bin-1111/aaa.dwo".to_string(),
                                digest: dwo_a_digest.clone(),
                                raw_size: 4096,
                            }),
                        },
                        PrelinkCachedObject {
                            bc_name: "bbb.bc".to_string(),
                            obj_digest: obj_b_digest.clone(),
                            obj_raw_size: obj_b.len() as u64,
                            dwo: Some(PrelinkCachedDwo {
                                rel_path: "dwo/app_bin-1111/bbb.dwo".to_string(),
                                digest: dwo_a_digest.clone(),
                                raw_size: 9999,
                            }),
                        },
                        PrelinkCachedObject {
                            bc_name: "ccc.bc".to_string(),
                            obj_digest: obj_a_digest.clone(),
                            obj_raw_size: obj_a.len() as u64,
                            dwo: None,
                        },
                    ],
                    &dtlto_dir,
                    &cas,
                )
                .unwrap()
        );
        // 3f. Duplicate `bc_name`.
        assert!(
            !cache
                .insert_from_completed_in_cas(
                    &cand_sd1,
                    vec![
                        PrelinkCachedObject {
                            bc_name: "aaa.bc".to_string(),
                            obj_digest: obj_a_digest.clone(),
                            obj_raw_size: obj_a.len() as u64,
                            dwo: None,
                        },
                        PrelinkCachedObject {
                            bc_name: "aaa.bc".to_string(),
                            obj_digest: obj_b_digest.clone(),
                            obj_raw_size: obj_b.len() as u64,
                            dwo: None,
                        },
                    ],
                    &dtlto_dir,
                    &cas,
                )
                .unwrap()
        );

        // 4. Persisted corrupt v5 entry on disk (and in memory) is rejected & evicted from both
        //    in-memory cache and disk by `lookup_and_pin`.
        let bad_disk_cases = vec![
            (
                "wrong_scope",
                &cand_sd2,
                vec![PrelinkCachedObject {
                    bc_name: "aaa.bc".to_string(),
                    obj_digest: obj_a_digest.clone(),
                    obj_raw_size: obj_a.len() as u64,
                    dwo: Some(PrelinkCachedDwo {
                        rel_path: "dwo/wrong_scope/aaa.dwo".to_string(),
                        digest: dwo_a_digest.clone(),
                        raw_size: 4096,
                    }),
                }],
            ),
            (
                "nested_slash",
                &cand_sd2,
                vec![PrelinkCachedObject {
                    bc_name: "aaa.bc".to_string(),
                    obj_digest: obj_a_digest.clone(),
                    obj_raw_size: obj_a.len() as u64,
                    dwo: Some(PrelinkCachedDwo {
                        rel_path: "dwo/app_bin-2222/sub/aaa.dwo".to_string(),
                        digest: dwo_a_digest.clone(),
                        raw_size: 4096,
                    }),
                }],
            ),
            (
                "dup_rel",
                &cand_sd2,
                vec![
                    PrelinkCachedObject {
                        bc_name: "aaa.bc".to_string(),
                        obj_digest: obj_a_digest.clone(),
                        obj_raw_size: obj_a.len() as u64,
                        dwo: Some(PrelinkCachedDwo {
                            rel_path: "dwo/app_bin-2222/same.dwo".to_string(),
                            digest: dwo_a_digest.clone(),
                            raw_size: 4096,
                        }),
                    },
                    PrelinkCachedObject {
                        bc_name: "bbb.bc".to_string(),
                        obj_digest: obj_b_digest.clone(),
                        obj_raw_size: obj_b.len() as u64,
                        dwo: Some(PrelinkCachedDwo {
                            rel_path: "dwo/app_bin-2222/same.dwo".to_string(),
                            digest: dwo_b_digest.clone(),
                            raw_size: 8192,
                        }),
                    },
                ],
            ),
            (
                "conflict_size",
                &cand_sd2,
                vec![
                    PrelinkCachedObject {
                        bc_name: "aaa.bc".to_string(),
                        obj_digest: obj_a_digest.clone(),
                        obj_raw_size: obj_a.len() as u64,
                        dwo: Some(PrelinkCachedDwo {
                            rel_path: "dwo/app_bin-2222/a.dwo".to_string(),
                            digest: dwo_a_digest.clone(),
                            raw_size: 4096,
                        }),
                    },
                    PrelinkCachedObject {
                        bc_name: "bbb.bc".to_string(),
                        obj_digest: obj_b_digest.clone(),
                        obj_raw_size: obj_b.len() as u64,
                        dwo: Some(PrelinkCachedDwo {
                            rel_path: "dwo/app_bin-2222/b.dwo".to_string(),
                            digest: dwo_a_digest.clone(),
                            raw_size: 1234,
                        }),
                    },
                ],
            ),
            (
                "dup_bc",
                &cand_sd2,
                vec![
                    PrelinkCachedObject {
                        bc_name: "aaa.bc".to_string(),
                        obj_digest: obj_a_digest.clone(),
                        obj_raw_size: obj_a.len() as u64,
                        dwo: None,
                    },
                    PrelinkCachedObject {
                        bc_name: "aaa.bc".to_string(),
                        obj_digest: obj_b_digest.clone(),
                        obj_raw_size: obj_b.len() as u64,
                        dwo: None,
                    },
                ],
            ),
            (
                "non_split_with_dwo",
                &cand_off,
                vec![PrelinkCachedObject {
                    bc_name: "aaa.bc".to_string(),
                    obj_digest: obj_a_digest.clone(),
                    obj_raw_size: obj_a.len() as u64,
                    dwo: Some(PrelinkCachedDwo {
                        rel_path: "dwo/app_bin-1111/aaa.dwo".to_string(),
                        digest: dwo_a_digest.clone(),
                        raw_size: 4096,
                    }),
                }],
            ),
        ];

        for (label, cand, bad_entries) in bad_disk_cases {
            let universe = RoleSplitUniverse::default();
            let u_compressed = zstd::bulk::compress(&universe.encode_v3(), 1).unwrap();
            fs::write(cache.universe_disk_path(&cand.upstream_key), &u_compressed).unwrap();
            let iface_digest = compute_interface_digest(
                &cand.local_undef_syms,
                &cand.local_defined_syms,
                &cand.local_comdat_groups,
                &universe,
            );
            let persisted = Arc::new(PersistedPrelinkEntry {
                schema: PRELINK_CACHE_SCHEMA_VERSION.to_string(),
                upstream_key: cand.upstream_key.clone(),
                interface_digest: iface_digest.clone(),
                entries: bad_entries,
            });
            let disk_path = cache.entry_disk_path(&cand.upstream_key, &iface_digest);
            let compressed =
                zstd::bulk::compress(&serde_json::to_vec(persisted.as_ref()).unwrap(), 1).unwrap();
            fs::write(&disk_path, &compressed).unwrap();
            let cache_key = (cand.upstream_key.clone(), iface_digest.clone());
            {
                let mut guard = cache.inner.lock().unwrap();
                guard
                    .entries
                    .insert(cache_key.clone(), Arc::clone(&persisted));
                guard.lru.push_back(cache_key.clone());
            }
            assert_eq!(
                cache.lookup_and_pin(cand, &cas).err(),
                Some(PrelinkLookupMissReason::ValidationFailed),
                "case {label} must be rejected by lookup_and_pin"
            );
            assert!(
                !disk_path.exists(),
                "case {label} must remove corrupt entry from disk"
            );
            let guard = cache.inner.lock().unwrap();
            assert!(
                !guard.entries.contains_key(&cache_key),
                "case {label} must remove corrupt entry from memory"
            );
            assert!(
                !guard.lru.iter().any(|k| k == &cache_key),
                "case {label} must remove corrupt key from lru"
            );
        }

        // 5. Legacy `thinlto_prelink_v4` file on disk is cleanly rejected and removed without panic,
        //    and `open()` deletes legacy single-key `*.json.zst` files.
        let empty_universe = RoleSplitUniverse::default();
        let u_compressed = zstd::bulk::compress(&empty_universe.encode_v3(), 1).unwrap();
        fs::write(cache.universe_disk_path(&cand_sd3.upstream_key), &u_compressed).unwrap();
        let iface_sd3 = compute_interface_digest(
            &cand_sd3.local_undef_syms,
            &cand_sd3.local_defined_syms,
            &cand_sd3.local_comdat_groups,
            &empty_universe,
        );
        let v4_path = cache.entry_disk_path(&cand_sd3.upstream_key, &iface_sd3);
        let v4_json = serde_json::json!({
            "schema": "thinlto_prelink_v4",
            "upstream_key": cand_sd3.upstream_key,
            "interface_digest": iface_sd3,
            "bc_name_to_obj": [["aaa.bc", obj_a_digest, obj_a.len()]],
        });
        let v4_zst = zstd::bulk::compress(&serde_json::to_vec(&v4_json).unwrap(), 1).unwrap();
        fs::write(&v4_path, &v4_zst).unwrap();
        assert_eq!(
            cache.lookup_and_pin(&cand_sd3, &cas).err(),
            Some(PrelinkLookupMissReason::ValidationFailed)
        );
        assert!(
            !v4_path.exists(),
            "legacy v4 file must be evicted from disk on lookup"
        );

        let legacy_single_key = cache.dir.join(format!("{}.json.zst", "f".repeat(64)));
        fs::write(&legacy_single_key, &v4_zst).unwrap();
        let _reopened = ThinLtoPrelinkCache::open(&tmp.path().join("cas")).unwrap();
        assert!(
            !legacy_single_key.exists(),
            "ThinLtoPrelinkCache::open must delete legacy single-key v4/v5/v6 files"
        );
    }

    #[test]
    fn prelink_v7_hits_when_local_bin_adds_new_private_and_global_functions_outside_universe() {
        let tmp = tempfile::tempdir().unwrap();
        let job_dir = tmp.path().join("job");
        let emit_dir = job_dir.join("emit");
        let deps_dir = job_dir.join("deps");
        let dtlto_dir = job_dir.join("dtlto");
        fs::create_dir_all(&emit_dir).unwrap();
        fs::create_dir_all(&deps_dir).unwrap();
        fs::create_dir_all(&dtlto_dir).unwrap();

        let cas = CasStore::open(
            tmp.path().join("cas"),
            CasKeyMode::DigestAndExec,
            64 * 1024 * 1024,
        )
        .unwrap();
        let cache = ThinLtoPrelinkCache::open(&tmp.path().join("cas")).unwrap();
        let lld_bin = tmp.path().join("rust-lld");
        fs::write(&lld_bin, b"lld").unwrap();

        let bc_bytes = make_synthetic_bc_with_irsymtab(true, &["up_fn", "up_global"], &[]);
        let bc_digest = blake3::hash(&bc_bytes).to_hex().to_string();
        fs::write(dtlto_dir.join("up0.bc"), &bc_bytes).unwrap();
        let mut staged_bc = HashMap::new();
        staged_bc.insert("up0.bc".to_string(), (bc_digest, bc_bytes.len() as u64));

        // Upstream read-only object defining `ro_up_sym`.
        let ro_up = make_elf64_rel(
            &[(".text", 1, &[0xc3], 0, 0)],
            &[("ro_up_sym", STB_GLOBAL, 0, 1)],
        );
        fs::write(deps_dir.join("ro_up.o"), &ro_up).unwrap();

        // Compiled ThinLTO `.o` stored in CAS.
        let compiled_o = make_elf64_rel(
            &[(".text", 1, &[0x90, 0xc3], 0, 0)],
            &[("up_fn", STB_GLOBAL, 0, 1)],
        );
        let compiled_o_path = tmp.path().join("compiled.o");
        fs::write(&compiled_o_path, &compiled_o).unwrap();
        let compiled_o_digest = blake3::hash(&compiled_o).to_hex().to_string();
        cas.put_verified_file(
            &compiled_o_digest,
            false,
            &compiled_o_path,
            Duration::from_secs(3600),
        )
        .unwrap();

        let roots = HostStagePathRoots {
            job_dir: job_dir.clone(),
            rustc_sysroot: tmp.path().join("rustc_sysroot"),
            canonical_ws_rel_dir: None,
            real_manifest_dir_mount: None,
            real_out_dir_mount: None,
        };

        // Baseline single CGU calling `up_fn` + `ro_up_sym`.
        let cgu0_v1 = make_elf64_rel(
            &[(".text", 1, &[0xc3], 0, 0)],
            &[
                ("main", STB_GLOBAL, 0, 1),
                ("up_fn", STB_GLOBAL, 0, SHN_UNDEF),
                ("ro_up_sym", STB_GLOBAL, 0, SHN_UNDEF),
            ],
        );
        fs::write(emit_dir.join("cgu0.rcgu.o"), &cgu0_v1).unwrap();

        let args_v1 = vec![
            "/__shardc__/emit/cgu0.rcgu.o".to_string(),
            "/__shardc__/dtlto/up0.bc".to_string(),
            "/__shardc__/deps/ro_up.o".to_string(),
        ];
        let cand_v1 = analyze_prelink_candidate(
            &args_v1,
            "/__shardc__/emit",
            "/__shardc__/dtlto",
            &dtlto_dir,
            23,
            "x86_64-unknown-linux-gnu",
            "tenant-v7",
            &lld_bin,
            &roots,
            &HashMap::new(),
            &staged_bc,
            &cache,
            None,
        )
        .expect("v1 candidate must succeed");

        assert!(
            cache
                .insert_from_completed_in_cas(
                    &cand_v1,
                    vec![PrelinkCachedObject {
                        bc_name: "up0.bc".to_string(),
                        obj_digest: compiled_o_digest,
                        obj_raw_size: compiled_o.len() as u64,
                        dwo: None,
                    }],
                    &dtlto_dir,
                    &cas,
                )
                .unwrap()
        );

        // Now simulate editing the local binary crate:
        // - +8 KiB new global function `new_big_fn` (not in U)
        // - intra-local promoted call `helper.llvm.99999` (not in U)
        // - an extra CGU `cgu1.rcgu.o` defining `extra_cgu_fn` (not in U)
        // - an empty-globals local `.o` `empty.rcgu.o` (only STB_LOCAL)
        let big_text = vec![0x90u8; 8192];
        let cgu0_v2 = make_elf64_rel(
            &[(".text", 1, &big_text, 0, 0)],
            &[
                ("main", STB_GLOBAL, 0, 1),
                ("new_big_fn", STB_GLOBAL, 0, 1),
                ("helper.llvm.99999", STB_GLOBAL, 2, SHN_UNDEF),
                ("up_fn", STB_GLOBAL, 0, SHN_UNDEF),
                ("ro_up_sym", STB_GLOBAL, 0, SHN_UNDEF),
            ],
        );
        let cgu1_v2 = make_elf64_rel(
            &[(".text", 1, &[0xc3], 0, 0)],
            &[
                ("extra_cgu_fn", STB_GLOBAL, 0, 1),
                ("helper.llvm.99999", STB_GLOBAL, 2, 1),
            ],
        );
        let empty_v2 = make_elf64_rel(
            &[(".text", 1, &[0xc3], 0, 0)],
            &[("pure_local_sym", STB_LOCAL, 0, 1)],
        );
        fs::write(emit_dir.join("cgu0.rcgu.o"), &cgu0_v2).unwrap();
        fs::write(emit_dir.join("cgu1.rcgu.o"), &cgu1_v2).unwrap();
        fs::write(emit_dir.join("empty.rcgu.o"), &empty_v2).unwrap();

        let args_v2 = vec![
            "/__shardc__/emit/cgu0.rcgu.o".to_string(),
            "/__shardc__/emit/cgu1.rcgu.o".to_string(),
            "/__shardc__/emit/empty.rcgu.o".to_string(),
            "/__shardc__/dtlto/up0.bc".to_string(),
            "/__shardc__/deps/ro_up.o".to_string(),
        ];
        let cand_v2 = analyze_prelink_candidate(
            &args_v2,
            "/__shardc__/emit",
            "/__shardc__/dtlto",
            &dtlto_dir,
            23,
            "x86_64-unknown-linux-gnu",
            "tenant-v7",
            &lld_bin,
            &roots,
            &HashMap::new(),
            &staged_bc,
            &cache,
            None,
        )
        .expect("v2 candidate must succeed");
        assert_eq!(cand_v1.upstream_key, cand_v2.upstream_key);
        let hit = cache
            .lookup_and_pin(&cand_v2, &cas)
            .expect("adding non-universe globals, private calls, and extra CGUs must HIT");
        assert_eq!(hit.entries.len(), 1);

        // Verify `in_local_run` still emits `local_run_slot` when the single local run has 0
        // global symbols (`empty.rcgu.o` alone), differing from zero-local-run args.
        let empty_only_args = vec![
            "/__shardc__/emit/empty.rcgu.o".to_string(),
            "/__shardc__/dtlto/up0.bc".to_string(),
            "/__shardc__/deps/ro_up.o".to_string(),
        ];
        let no_local_args = vec![
            "/__shardc__/dtlto/up0.bc".to_string(),
            "/__shardc__/deps/ro_up.o".to_string(),
        ];
        let cand_empty_local = analyze_prelink_candidate(
            &empty_only_args,
            "/__shardc__/emit",
            "/__shardc__/dtlto",
            &dtlto_dir,
            23,
            "x86_64-unknown-linux-gnu",
            "tenant-v7",
            &lld_bin,
            &roots,
            &HashMap::new(),
            &staged_bc,
            &cache,
            None,
        )
        .unwrap();
        let cand_no_local = analyze_prelink_candidate(
            &no_local_args,
            "/__shardc__/emit",
            "/__shardc__/dtlto",
            &dtlto_dir,
            23,
            "x86_64-unknown-linux-gnu",
            "tenant-v7",
            &lld_bin,
            &roots,
            &HashMap::new(),
            &staged_bc,
            &cache,
            None,
        )
        .unwrap();
        assert_ne!(
            cand_empty_local.upstream_key, cand_no_local.upstream_key,
            "empty-globals local run must still emit local_run_slot"
        );
    }

    #[test]
    fn prelink_v7_misses_when_local_bin_changes_interface_with_upstream_universe() {
        let tmp = tempfile::tempdir().unwrap();
        let job_dir = tmp.path().join("job");
        let emit_dir = job_dir.join("emit");
        let dtlto_dir = job_dir.join("dtlto");
        fs::create_dir_all(&emit_dir).unwrap();
        fs::create_dir_all(&dtlto_dir).unwrap();

        let cas = CasStore::open(
            tmp.path().join("cas"),
            CasKeyMode::DigestAndExec,
            64 * 1024 * 1024,
        )
        .unwrap();
        let cache = ThinLtoPrelinkCache::open(&tmp.path().join("cas")).unwrap();
        let lld_bin = tmp.path().join("rust-lld");
        fs::write(&lld_bin, b"lld").unwrap();

        let bc_bytes = make_synthetic_bc_with_irsymtab(true, &["up_fn", "up_global"], &[]);
        let bc_digest = blake3::hash(&bc_bytes).to_hex().to_string();
        fs::write(dtlto_dir.join("up0.bc"), &bc_bytes).unwrap();
        let mut staged_bc = HashMap::new();
        staged_bc.insert("up0.bc".to_string(), (bc_digest, bc_bytes.len() as u64));

        let compiled_o = make_elf64_rel(
            &[(".text", 1, &[0xc3], 0, 0)],
            &[("up_fn", STB_GLOBAL, 0, 1)],
        );
        let compiled_o_path = tmp.path().join("compiled.o");
        fs::write(&compiled_o_path, &compiled_o).unwrap();
        let compiled_o_digest = blake3::hash(&compiled_o).to_hex().to_string();
        cas.put_verified_file(
            &compiled_o_digest,
            false,
            &compiled_o_path,
            Duration::from_secs(3600),
        )
        .unwrap();

        let roots = HostStagePathRoots {
            job_dir: job_dir.clone(),
            rustc_sysroot: tmp.path().join("rustc_sysroot"),
            canonical_ws_rel_dir: None,
            real_manifest_dir_mount: None,
            real_out_dir_mount: None,
        };
        let args = vec![
            "/__shardc__/emit/cgu0.rcgu.o".to_string(),
            "/__shardc__/dtlto/up0.bc".to_string(),
        ];

        let analyze_with_syms = |syms: &[(&str, u8, u8, u16)]| {
            let obj = make_elf64_rel(&[(".text", 1, &[0xc3], 0, 0)], syms);
            fs::write(emit_dir.join("cgu0.rcgu.o"), obj).unwrap();
            analyze_prelink_candidate(
                &args,
                "/__shardc__/emit",
                "/__shardc__/dtlto",
                &dtlto_dir,
                23,
                "x86_64-unknown-linux-gnu",
                "tenant-iface",
                &lld_bin,
                &roots,
                &HashMap::new(),
                &staged_bc,
                &cache,
                None,
            )
            .unwrap()
        };

        let cand_base = analyze_with_syms(&[
            ("main", STB_GLOBAL, 0, 1),
            ("up_fn", STB_GLOBAL, 0, SHN_UNDEF),
        ]);
        assert!(
            cache
                .insert_from_completed_in_cas(
                    &cand_base,
                    vec![PrelinkCachedObject {
                        bc_name: "up0.bc".to_string(),
                        obj_digest: compiled_o_digest,
                        obj_raw_size: compiled_o.len() as u64,
                        dwo: None,
                    }],
                    &dtlto_dir,
                    &cas,
                )
                .unwrap()
        );
        assert!(cache.lookup_and_pin(&cand_base, &cas).is_ok());

        // 1. Adding a UND symbol that is in U -> InterfaceChanged.
        let cand_add_und = analyze_with_syms(&[
            ("main", STB_GLOBAL, 0, 1),
            ("up_fn", STB_GLOBAL, 0, SHN_UNDEF),
            ("up_global", STB_GLOBAL, 0, SHN_UNDEF),
        ]);
        assert_eq!(
            cache.lookup_and_pin(&cand_add_und, &cas).err(),
            Some(PrelinkLookupMissReason::InterfaceChanged)
        );

        // 2. Removing a UND symbol that is in U -> InterfaceChanged.
        let cand_rem_und = analyze_with_syms(&[("main", STB_GLOBAL, 0, 1)]);
        assert_eq!(
            cache.lookup_and_pin(&cand_rem_und, &cas).err(),
            Some(PrelinkLookupMissReason::InterfaceChanged)
        );

        // 3. Overriding a DEF symbol that is in U -> InterfaceChanged.
        let cand_override_def = analyze_with_syms(&[
            ("main", STB_GLOBAL, 0, 1),
            ("up_fn", STB_GLOBAL, 0, SHN_UNDEF),
            ("up_global", STB_GLOBAL, 0, 1),
        ]);
        assert_eq!(
            cache.lookup_and_pin(&cand_override_def, &cas).err(),
            Some(PrelinkLookupMissReason::InterfaceChanged)
        );

        // 4. Adding `__start_my_sec` (or `__stop_my_sec`) to local_undef -> InterfaceChanged.
        let cand_start_sec = analyze_with_syms(&[
            ("main", STB_GLOBAL, 0, 1),
            ("up_fn", STB_GLOBAL, 0, SHN_UNDEF),
            ("__start_my_sec", STB_GLOBAL, 0, SHN_UNDEF),
        ]);
        assert_eq!(
            cache.lookup_and_pin(&cand_start_sec, &cas).err(),
            Some(PrelinkLookupMissReason::InterfaceChanged)
        );
    }

    #[test]
    fn prelink_v7_flag_parser_handles_defsym_wrap_attached_u_and_rejects_wildcards() {
        let tmp = tempfile::tempdir().unwrap();
        let job_dir = tmp.path().join("job");
        let emit_dir = job_dir.join("emit");
        let deps_dir = job_dir.join("deps");
        let dtlto_dir = job_dir.join("dtlto");
        fs::create_dir_all(&emit_dir).unwrap();
        fs::create_dir_all(&deps_dir).unwrap();
        fs::create_dir_all(&dtlto_dir).unwrap();

        let cache = ThinLtoPrelinkCache::open(&tmp.path().join("cas")).unwrap();
        let lld_bin = tmp.path().join("rust-lld");
        fs::write(&lld_bin, b"lld").unwrap();

        let bc_bytes = make_synthetic_bc_with_irsymtab(true, &["up_fn"], &[]);
        let bc_digest = blake3::hash(&bc_bytes).to_hex().to_string();
        fs::write(dtlto_dir.join("up0.bc"), &bc_bytes).unwrap();
        let mut staged_bc = HashMap::new();
        staged_bc.insert("up0.bc".to_string(), (bc_digest, bc_bytes.len() as u64));

        let empty_obj = make_elf64_rel(&[(".text", 1, &[0xc3], 0, 0)], &[]);
        fs::write(emit_dir.join("cgu0.o"), &empty_obj).unwrap();
        fs::write(emit_dir.join("cgu1.o"), &empty_obj).unwrap();
        fs::write(deps_dir.join("ro_sep.o"), &empty_obj).unwrap();

        let roots = HostStagePathRoots {
            job_dir,
            rustc_sysroot: tmp.path().join("rustc_sysroot"),
            canonical_ws_rel_dir: None,
            real_manifest_dir_mount: None,
            real_out_dir_mount: None,
        };

        let analyze = |args: &[String]| {
            analyze_prelink_candidate(
                args,
                "/__shardc__/emit",
                "/__shardc__/dtlto",
                &dtlto_dir,
                23,
                "x86_64-unknown-linux-gnu",
                "tenant-flags",
                &lld_bin,
                &roots,
                &HashMap::new(),
                &staged_bc,
                &cache,
                None,
            )
        };

        let good_args = vec![
            "--defsym=a=b+4".to_string(),
            "--defsym".to_string(),
            "a2=b2+0x10".to_string(),
            "-defsym=c=d".to_string(),
            "--wrap=malloc".to_string(),
            "-wrap".to_string(),
            "free".to_string(),
            "-uforced_sym".to_string(),
            "-u".to_string(),
            "sep_u".to_string(),
            "--undefined=und_eq".to_string(),
            "--require-defined=req_sym".to_string(),
            "-e".to_string(),
            "entry_sym".to_string(),
            "--init=init_sym".to_string(),
            "--fini=fini_sym".to_string(),
            "--export-dynamic-symbol=exact_sym".to_string(),
            // Must NOT be misparsed as attached `-u`!
            "-undefined".to_string(),
            "dynamic_lookup".to_string(),
            "-undefined=error".to_string(),
            "-unresolved-symbols=ignore-all".to_string(),
            "-unique".to_string(),
            "/__shardc__/emit/cgu0.o".to_string(),
            "/__shardc__/dtlto/up0.bc".to_string(),
        ];
        let cand = analyze(&good_args).expect("valid symbol-naming flags must succeed");
        for expected in [
            "a",
            "b",
            "a2",
            "b2",
            "c",
            "d",
            "malloc",
            "__wrap_malloc",
            "__real_malloc",
            "free",
            "__wrap_free",
            "__real_free",
            "forced_sym",
            "sep_u",
            "und_eq",
            "req_sym",
            "entry_sym",
            "init_sym",
            "fini_sym",
            "exact_sym",
            "dynamic_lookup",
        ] {
            assert!(
                cand.flag_sym_hashes
                    .binary_search(&sym_name_hash128(expected))
                    .is_ok(),
                "missing expected flag symbol hash for {expected}"
            );
        }
        for bogus in ["x10", "ndefined", "ndefined=error", "nresolved-symbols=ignore-all", "nique"]
        {
            assert!(
                cand.flag_sym_hashes
                    .binary_search(&sym_name_hash128(bogus))
                    .is_err(),
                "unexpected bogus flag symbol hash for {bogus}"
            );
        }

        // Wildcards and malformed defsym fail closed.
        for bad_flag in [
            vec!["--undefined-glob=foo*".to_string()],
            vec!["-undefined-glob".to_string(), "foo*".to_string()],
            vec!["--export-dynamic-symbol=foo*".to_string()],
            vec!["-export-dynamic-symbol".to_string(), "bar?".to_string()],
            vec!["--export-dynamic-symbol=baz[0]".to_string()],
        ] {
            let mut args = bad_flag.clone();
            args.push("/__shardc__/dtlto/up0.bc".to_string());
            assert_eq!(
                analyze(&args).err(),
                Some("ineligible_wildcard_flag"),
                "flag {bad_flag:?} must fail with ineligible_wildcard_flag"
            );
        }

        for bad_defsym in ["--defsym=no_equals", "--defsym==empty_lhs", "-defsym=lhs="] {
            let args = vec![bad_defsym.to_string(), "/__shardc__/dtlto/up0.bc".to_string()];
            assert_eq!(
                analyze(&args).err(),
                Some("ineligible_malformed_defsym"),
                "flag {bad_defsym} must fail with ineligible_malformed_defsym"
            );
        }

        // Multi-local-run fails closed even when both local `.o`s have 0 global symbols!
        let multi_local_args = vec![
            "/__shardc__/emit/cgu0.o".to_string(),
            "/__shardc__/deps/ro_sep.o".to_string(),
            "/__shardc__/emit/cgu1.o".to_string(),
            "/__shardc__/dtlto/up0.bc".to_string(),
        ];
        assert_eq!(
            analyze(&multi_local_args).err(),
            Some("ineligible_multi_local_run")
        );
    }

    #[test]
    fn prelink_v7_corrupt_universe_file_is_deleted_and_returns_universe_corrupt() {
        let tmp = tempfile::tempdir().unwrap();
        let cas = CasStore::open(
            tmp.path().join("cas"),
            CasKeyMode::DigestAndExec,
            64 * 1024 * 1024,
        )
        .unwrap();
        let cache = ThinLtoPrelinkCache::open(&tmp.path().join("cas")).unwrap();
        let dtlto_dir = tmp.path().join("dtlto");
        fs::create_dir_all(&dtlto_dir).unwrap();
        fs::write(
            dtlto_dir.join("aaa.bc"),
            make_synthetic_bc_with_irsymtab(true, &["up_fn"], &[]),
        )
        .unwrap();

        let obj_bytes = make_elf64_rel(&[(".text", 1, &[0xc3], 0, 0)], &[]);
        let obj_path = tmp.path().join("obj.o");
        fs::write(&obj_path, &obj_bytes).unwrap();
        let obj_digest = blake3::hash(&obj_bytes).to_hex().to_string();
        cas.put_verified_file(&obj_digest, false, &obj_path, Duration::from_secs(3600))
            .unwrap();

        let cand = PrelinkCandidate {
            upstream_key: "e".repeat(64),
            local_undef_syms: Vec::new(),
            local_defined_syms: Vec::new(),
            local_comdat_groups: Vec::new(),
            upstream_files: Vec::new(),
            flag_sym_hashes: Vec::new(),
            unconditional_bc_names: vec!["aaa.bc".to_string()],
            all_bc_names: vec!["aaa.bc".to_string()],
            local_obj_digests: Vec::new(),
            ephemeral_empty_dirs: Vec::new(),
            split_dwarf_scope_dir: None,
            upstream_items: vec![PrelinkUpstreamItem {
                kind: PrelinkUpstreamItemKind::Bc("aaa.bc".to_string()),
                in_start_lib: false,
                whole_archive: false,
                as_needed: false,
            }],
            strong_undef_root_hashes: Vec::new(),
            is_shared: false,
            export_dynamic: false,
            has_symbol_rewriting_flags: false,
        };
        assert!(
            cache
                .insert_from_completed_in_cas(
                    &cand,
                    vec![PrelinkCachedObject {
                        bc_name: "aaa.bc".to_string(),
                        obj_digest,
                        obj_raw_size: obj_bytes.len() as u64,
                        dwo: None,
                    }],
                    &dtlto_dir,
                    &cas,
                )
                .unwrap()
        );

        let universe_path = cache.universe_disk_path(&cand.upstream_key);
        assert!(universe_path.exists());

        // 1. Corrupt zstd payload -> deleted and returns UniverseCorruptOrMissing.
        fs::write(&universe_path, b"not-valid-zstd-universe").unwrap();
        let cache_reloaded1 = ThinLtoPrelinkCache::open(&tmp.path().join("cas")).unwrap();
        assert_eq!(
            cache_reloaded1.lookup_and_pin(&cand, &cas).err(),
            Some(PrelinkLookupMissReason::UniverseCorruptOrMissing)
        );
        assert!(
            !universe_path.exists(),
            "corrupt .universe.zst must be deleted from disk"
        );

        // 2. Valid zstd + magic, but unsorted [u8; 16] hashes in V2 -> deleted and returns UniverseCorruptOrMissing.
        let mut unsorted_raw = PRELINK_UNIVERSE_MAGIC.to_vec();
        unsorted_raw.extend_from_slice(&2u32.to_le_bytes()); // u_undef_always len = 2
        unsorted_raw.extend_from_slice(&[2u8; 16]);
        unsorted_raw.extend_from_slice(&[1u8; 16]);
        unsorted_raw.extend_from_slice(&0u32.to_le_bytes()); // u_def len = 0
        unsorted_raw.extend_from_slice(&0u32.to_le_bytes()); // u_comdat len = 0
        unsorted_raw.extend_from_slice(&0u32.to_le_bytes()); // guarded_members len = 0
        let unsorted_zst = zstd::bulk::compress(&unsorted_raw, 1).unwrap();
        fs::write(&universe_path, &unsorted_zst).unwrap();
        let cache_reloaded2 = ThinLtoPrelinkCache::open(&tmp.path().join("cas")).unwrap();
        assert_eq!(
            cache_reloaded2.lookup_and_pin(&cand, &cas).err(),
            Some(PrelinkLookupMissReason::UniverseCorruptOrMissing)
        );
        assert!(
            !universe_path.exists(),
            "unsorted .universe.zst must be deleted from disk"
        );

        // 3. Stale V1 universe magic -> deleted and returns UniverseCorruptOrMissing.
        let stale_v1_zst = zstd::bulk::compress(b"SHARDC_PRELINK_U_V1\0", 1).unwrap();
        fs::write(&universe_path, &stale_v1_zst).unwrap();
        let cache_reloaded3 = ThinLtoPrelinkCache::open(&tmp.path().join("cas")).unwrap();
        assert_eq!(
            cache_reloaded3.lookup_and_pin(&cand, &cas).err(),
            Some(PrelinkLookupMissReason::UniverseCorruptOrMissing)
        );
        assert!(
            !universe_path.exists(),
            "stale V1 .universe.zst must be deleted from disk"
        );

        // 4. Invalid parent_idx (>= own_idx) in guarded_members -> deleted and returns UniverseCorruptOrMissing.
        let mut bad_parent_raw = PRELINK_UNIVERSE_MAGIC.to_vec();
        bad_parent_raw.extend_from_slice(&0u32.to_le_bytes()); // u_undef_always len
        bad_parent_raw.extend_from_slice(&0u32.to_le_bytes()); // u_def len
        bad_parent_raw.extend_from_slice(&0u32.to_le_bytes()); // u_comdat len
        bad_parent_raw.extend_from_slice(&1u32.to_le_bytes()); // guarded_members len = 1
        bad_parent_raw.extend_from_slice(&0u32.to_le_bytes()); // parent_idx = Some(0) on idx 0
        bad_parent_raw.push(0u8); // require_local_undef = false
        bad_parent_raw.extend_from_slice(&1u32.to_le_bytes()); // witness len = 1
        bad_parent_raw.extend_from_slice(&[3u8; 16]);
        bad_parent_raw.extend_from_slice(&0u32.to_le_bytes()); // guarded_undef_hashes len = 0
        let bad_parent_zst = zstd::bulk::compress(&bad_parent_raw, 1).unwrap();
        fs::write(&universe_path, &bad_parent_zst).unwrap();
        let cache_reloaded4 = ThinLtoPrelinkCache::open(&tmp.path().join("cas")).unwrap();
        assert_eq!(
            cache_reloaded4.lookup_and_pin(&cand, &cas).err(),
            Some(PrelinkLookupMissReason::UniverseCorruptOrMissing)
        );
        assert!(
            !universe_path.exists(),
            "invalid parent_idx .universe.zst must be deleted from disk"
        );
    }

    #[test]
    fn scan_bc_summary_and_irsymtab_extracts_symbols_comdats_and_inline_asm() {
        let tmp = tempfile::tempdir().unwrap();
        let rs_path = tmp.path().join("irsymtab_probe.rs");
        let bc_path = tmp.path().join("irsymtab_probe.bc");
        fs::write(
            &rs_path,
            r#"
extern "C" {
    fn my_undef_fn();
}

#[no_mangle]
pub extern "C" fn my_exported_fn() {
    unsafe { my_undef_fn(); }
}

#[used]
#[no_mangle]
pub static MY_USED: u64 = 42;

core::arch::global_asm!(".globl my_asm_sym\nmy_asm_sym: ret");
"#,
        )
        .unwrap();
        let st = std::process::Command::new("rustc")
            .args([
                "--crate-type=rlib",
                "-C",
                "lto=thin",
                "-C",
                "embed-bitcode=yes",
                "--emit=llvm-bc",
                "-o",
            ])
            .arg(&bc_path)
            .arg(&rs_path)
            .status()
            .unwrap();
        assert!(st.success(), "rustc --emit=llvm-bc failed");

        let res = scan_bc_file_summary_and_irsymtab(&bc_path);
        assert!(res.has_thinlto_summary);
        let hashes = res.sym_hashes().expect("irsymtab hashes must be extracted");
        for sym in ["my_undef_fn", "my_exported_fn", "MY_USED", "my_asm_sym"] {
            assert!(
                hashes.binary_search(&sym_name_hash128(sym)).is_ok(),
                "missing symbol {sym} from real rustc bitcode irsymtab"
            );
        }
        let roles = res.sym_roles.expect("irsymtab roles must be extracted");
        assert!(roles.strong_undef_hashes.binary_search(&sym_name_hash128("my_undef_fn")).is_ok());
        assert!(roles.def_hashes.binary_search(&sym_name_hash128("my_undef_fn")).is_err());
        assert!(roles.def_hashes.binary_search(&sym_name_hash128("my_exported_fn")).is_ok());
        assert!(
            roles
                .exact_def_hashes
                .binary_search(&sym_name_hash128("my_exported_fn"))
                .is_ok()
        );
        assert!(
            roles
                .exact_def_hashes
                .binary_search(&sym_name_hash128("my_undef_fn"))
                .is_err()
        );
        assert!(
            roles
                .strong_undef_hashes
                .binary_search(&sym_name_hash128("my_exported_fn"))
                .is_err()
        );
        assert!(roles.used_def_hashes.binary_search(&sym_name_hash128("MY_USED")).is_ok());

        // Verify comdat names are also extracted from irsymtab.
        let syn_bc = make_synthetic_bc_with_irsymtab(
            false,
            &["syn_sym@VER_1"],
            &["my_comdat_group"],
        );
        let syn_res = scan_bc_summary_and_irsymtab(
            std::io::Cursor::new(&syn_bc),
            0,
            syn_bc.len() as u64,
        );
        assert!(!syn_res.has_thinlto_summary);
        let syn_hashes = syn_res
            .sym_hashes()
            .expect("non-ThinLTO bitcode must still extract SYMTAB_BLOCK");
        assert!(syn_hashes.binary_search(&sym_name_hash128("my_comdat_group")).is_ok());
        assert!(syn_hashes.binary_search(&sym_name_hash128("syn_sym@VER_1")).is_ok());
        assert!(syn_hashes.binary_search(&sym_name_hash128("syn_sym")).is_ok());

        // Synthetic role flags check: weak undefs, used global defs (excluding local / format-specific), comdats.
        let flagged_bc = make_synthetic_bc_with_irsymtab_flags(
            true,
            &[
                ("strong_u", IRSYMTAB_FB_UNDEFINED | IRSYMTAB_FB_GLOBAL),
                ("local_u", IRSYMTAB_FB_UNDEFINED),
                (
                    "fmt_u",
                    IRSYMTAB_FB_UNDEFINED | IRSYMTAB_FB_GLOBAL | IRSYMTAB_FB_FORMAT_SPECIFIC,
                ),
                ("ver_u@VER_1", IRSYMTAB_FB_UNDEFINED | IRSYMTAB_FB_GLOBAL),
                ("weak_u", IRSYMTAB_FB_UNDEFINED | IRSYMTAB_FB_WEAK),
                ("used_global_d", IRSYMTAB_FB_GLOBAL | IRSYMTAB_FB_USED),
                ("used_local_d", IRSYMTAB_FB_USED),
                (
                    "used_fmt_d",
                    IRSYMTAB_FB_GLOBAL | IRSYMTAB_FB_USED | IRSYMTAB_FB_FORMAT_SPECIFIC,
                ),
                ("ver_global_d@VER_1", IRSYMTAB_FB_GLOBAL),
            ],
            &["syn_comdat"],
        );
        let flagged_res = scan_bc_summary_and_irsymtab(
            std::io::Cursor::new(&flagged_bc),
            0,
            flagged_bc.len() as u64,
        );
        let flagged_roles = flagged_res.sym_roles.expect("flagged irsymtab roles");
        assert_eq!(flagged_roles.strong_undef_hashes, vec![sym_name_hash128("strong_u")]);
        assert_eq!(flagged_roles.weak_undef_hashes, vec![sym_name_hash128("weak_u")]);
        assert_eq!(flagged_roles.used_def_hashes, vec![sym_name_hash128("used_global_d")]);
        assert_eq!(
            flagged_roles.exact_def_hashes,
            vec![sym_name_hash128("used_global_d")]
        );
        assert_eq!(flagged_roles.comdat_hashes, vec![sym_name_hash128("syn_comdat")]);
        for d in ["used_global_d", "used_local_d", "used_fmt_d", "ver_global_d@VER_1"] {
            assert!(flagged_roles.def_hashes.binary_search(&sym_name_hash128(d)).is_ok());
        }
        for excluded in ["used_local_d", "used_fmt_d", "ver_global_d@VER_1", "strong_u"] {
            assert!(
                flagged_roles
                    .exact_def_hashes
                    .binary_search(&sym_name_hash128(excluded))
                    .is_err(),
                "{excluded} must be excluded from exact_def_hashes"
            );
        }
        let flagged_all = flagged_roles.all_sym_hashes();
        for s in ["local_u", "fmt_u", "ver_u@VER_1", "ver_u"] {
            assert!(
                flagged_all.binary_search(&sym_name_hash128(s)).is_ok(),
                "{s} must remain in all_sym_hashes()"
            );
            assert!(
                flagged_roles
                    .strong_undef_hashes
                    .binary_search(&sym_name_hash128(s))
                    .is_err(),
                "{s} must be excluded from strong_undef_hashes"
            );
        }
    }

    #[test]
    fn scan_bc_summary_and_irsymtab_accepts_v3_and_v4_and_fails_closed_on_bad_version_or_truncated() {
        let v3 = make_synthetic_bc_with_irsymtab_version(3, true, &["sym_v3"], &["comdat_v3"]);
        let r3 = scan_bc_summary_and_irsymtab(std::io::Cursor::new(&v3), 0, v3.len() as u64);
        assert!(r3.has_thinlto_summary);
        let h3 = r3.sym_hashes().expect("irsymtab v3 must be accepted");
        assert!(h3.binary_search(&sym_name_hash128("sym_v3")).is_ok());
        assert!(h3.binary_search(&sym_name_hash128("comdat_v3")).is_ok());

        let v4 = make_synthetic_bc_with_irsymtab(true, &["sym_v4"], &["comdat_v4"]);
        let r4 = scan_bc_summary_and_irsymtab(std::io::Cursor::new(&v4), 0, v4.len() as u64);
        assert!(r4.has_thinlto_summary);
        let h4 = r4.sym_hashes().expect("irsymtab v4 must be accepted");
        assert!(h4.binary_search(&sym_name_hash128("sym_v4")).is_ok());
        assert!(h4.binary_search(&sym_name_hash128("comdat_v4")).is_ok());

        for bad_ver in [2u32, 5u32] {
            let bad = make_synthetic_bc_with_irsymtab_version(bad_ver, true, &["s"], &[]);
            let r = scan_bc_summary_and_irsymtab(std::io::Cursor::new(&bad), 0, bad.len() as u64);
            assert!(
                r.sym_hashes().is_none(),
                "irsymtab version {bad_ver} must fail closed"
            );
        }

        // Duplicate STRTAB_BLOCK (append the second block of `v4` after `v4`).
        let mut dup_block = v4.clone();
        // Append the trailing STRTAB_BLOCK bytes (re-find second top-level block offset by re-building
        // a 2-STRTAB stream directly).
        let v4_extra = make_synthetic_bc_with_irsymtab_version(4, true, &["a"], &[]);
        // Top-level blocks start at byte 4: block 0 = MODULE (8), block 1 = SYMTAB (25), block 2 = STRTAB (23).
        let mut pos_bits = 32usize;
        let read_bits_raw = |data: &[u8], bp: &mut usize, n: usize| -> u64 {
            let mut val = 0u64;
            for b in 0..n {
                val |= u64::from((data[*bp / 8] >> (*bp % 8)) & 1) << b;
                *bp += 1;
            }
            val
        };
        let read_vbr_raw = |data: &[u8], bp: &mut usize, w: usize| -> u64 {
            let cont = 1u64 << (w - 1);
            let mask = cont - 1;
            let mut res = 0u64;
            let mut sh = 0usize;
            loop {
                let p = read_bits_raw(data, bp, w);
                res |= (p & mask) << sh;
                if (p & cont) == 0 {
                    return res;
                }
                sh += w - 1;
            }
        };
        let mut strtab_slice = None;
        while pos_bits + 2 <= v4_extra.len() * 8 {
            let start_byte = pos_bits / 8;
            let _id = read_bits_raw(&v4_extra, &mut pos_bits, 2);
            let bid = read_vbr_raw(&v4_extra, &mut pos_bits, 8);
            let _abw = read_vbr_raw(&v4_extra, &mut pos_bits, 4);
            while !pos_bits.is_multiple_of(32) {
                pos_bits += 1;
            }
            let words = read_bits_raw(&v4_extra, &mut pos_bits, 32) as usize;
            let end_byte = (pos_bits / 8) + words * 4;
            pos_bits = end_byte * 8;
            if bid == LLVM_BITCODE_STRTAB_BLOCK_ID {
                strtab_slice = Some(&v4_extra[start_byte..end_byte]);
            }
        }
        dup_block.extend_from_slice(strtab_slice.unwrap());
        let r_dup = scan_bc_summary_and_irsymtab(
            std::io::Cursor::new(&dup_block),
            0,
            dup_block.len() as u64,
        );
        assert!(r_dup.sym_hashes().is_none(), "duplicate STRTAB_BLOCK must fail closed");

        // Truncated bitcode stream -> fail closed.
        let r_trunc = scan_bc_summary_and_irsymtab(
            std::io::Cursor::new(&v4[..v4.len() - 4]),
            0,
            (v4.len() - 4) as u64,
        );
        assert!(r_trunc.sym_hashes().is_none());

        // Out-of-bounds strtab offset inside irsymtab blob -> fail closed.
        // Construct an irsymtab where Symbols[0].Name.Offset points past STRTAB length.
        let oob_offset_bc = {
            let mut strtab = b"\0ok\0".to_vec();
            let mut symtab = vec![0u8; LLVM_IRSYMTAB_HEADER_BYTES + LLVM_IRSYMTAB_SYMBOL_ENTRY_BYTES];
            symtab[0..4].copy_from_slice(&4u32.to_le_bytes());
            symtab[28..32].copy_from_slice(&(LLVM_IRSYMTAB_HEADER_BYTES as u32).to_le_bytes());
            symtab[32..36].copy_from_slice(&1u32.to_le_bytes());
            // Name.Offset = 9999 (out of bounds for 4-byte strtab), Name.Size = 2
            symtab[LLVM_IRSYMTAB_HEADER_BYTES..LLVM_IRSYMTAB_HEADER_BYTES + 4]
                .copy_from_slice(&9999u32.to_le_bytes());
            symtab[LLVM_IRSYMTAB_HEADER_BYTES + 4..LLVM_IRSYMTAB_HEADER_BYTES + 8]
                .copy_from_slice(&2u32.to_le_bytes());
            let mut out = Vec::new();
            out.extend_from_slice(b"BC\xc0\xde");
            let push_blk = |dst: &mut Vec<u8>, bid: u64, payload: &[u8]| {
                let mut bits = Vec::new();
                let push_b = |v: u64, n: u32, buf: &mut Vec<u8>, bl: &mut usize| {
                    for b in 0..n {
                        let idx = *bl / 8;
                        let off = *bl % 8;
                        if idx >= buf.len() {
                            buf.push(0);
                        }
                        buf[idx] |= (((v >> b) & 1) as u8) << off;
                        *bl += 1;
                    }
                };
                let push_v = |mut v: u64, w: u32, buf: &mut Vec<u8>, bl: &mut usize| {
                    let db = w - 1;
                    let mask = (1u64 << db) - 1;
                    let cont = 1u64 << db;
                    loop {
                        let c = v & mask;
                        v >>= db;
                        if v == 0 {
                            push_b(c, w, buf, bl);
                            break;
                        } else {
                            push_b(c | cont, w, buf, bl);
                        }
                    }
                };
                let mut body = Vec::new();
                let mut bbl = 0usize;
                push_b(2, 3, &mut body, &mut bbl);
                push_v(2, 5, &mut body, &mut bbl);
                push_b(1, 1, &mut body, &mut bbl);
                push_v(1, 8, &mut body, &mut bbl);
                push_b(0, 1, &mut body, &mut bbl);
                push_b(5, 3, &mut body, &mut bbl);
                push_b(4, 3, &mut body, &mut bbl);
                push_v(payload.len() as u64, 6, &mut body, &mut bbl);
                while !bbl.is_multiple_of(32) {
                    push_b(0, 1, &mut body, &mut bbl);
                }
                for &byte in payload {
                    push_b(u64::from(byte), 8, &mut body, &mut bbl);
                }
                while !bbl.is_multiple_of(32) {
                    push_b(0, 1, &mut body, &mut bbl);
                }
                push_b(0, 3, &mut body, &mut bbl);
                while !bbl.is_multiple_of(32) {
                    push_b(0, 1, &mut body, &mut bbl);
                }
                let mut hdr_bl = 0usize;
                push_b(1, 2, &mut bits, &mut hdr_bl);
                push_v(bid, 8, &mut bits, &mut hdr_bl);
                push_v(3, 4, &mut bits, &mut hdr_bl);
                while !hdr_bl.is_multiple_of(32) {
                    push_b(0, 1, &mut bits, &mut hdr_bl);
                }
                push_b((body.len() / 4) as u64, 32, &mut bits, &mut hdr_bl);
                dst.extend_from_slice(&bits);
                dst.extend_from_slice(&body);
            };
            push_blk(&mut out, LLVM_BITCODE_SYMTAB_BLOCK_ID, &symtab);
            push_blk(&mut out, LLVM_BITCODE_STRTAB_BLOCK_ID, &strtab);
            strtab.clear();
            out
        };
        let r_oob = scan_bc_summary_and_irsymtab(
            std::io::Cursor::new(&oob_offset_bc),
            0,
            oob_offset_bc.len() as u64,
        );
        assert!(
            r_oob.sym_hashes().is_none(),
            "out-of-bounds strtab offset must fail closed"
        );
    }

    #[test]
    fn extract_upstream_file_sym_hashes_handles_et_rel_et_dyn_rlib_and_versioned_symbols() {
        let tmp = tempfile::tempdir().unwrap();

        // 1. Real cdylib (.so / ET_DYN) compiled by rustc.
        let cdylib_rs = tmp.path().join("cdylib_up.rs");
        let cdylib_so = tmp.path().join("libcdylib_up.so");
        fs::write(
            &cdylib_rs,
            "#[no_mangle]\npub extern \"C\" fn up_cdylib_fn(x: u32) -> u32 { x + 7 }\n",
        )
        .unwrap();
        let st_so = std::process::Command::new("rustc")
            .args(["--crate-type=cdylib", "-o"])
            .arg(&cdylib_so)
            .arg(&cdylib_rs)
            .status()
            .unwrap();
        assert!(st_so.success());
        let so_hashes = extract_upstream_file_sym_hashes(&cdylib_so)
            .unwrap()
            .expect("cdylib .so must extract dynsym hashes");
        assert!(so_hashes.binary_search(&sym_name_hash128("up_cdylib_fn")).is_ok());

        // 2. Synthetic ET_DYN without .shstrtab (e_shstrndx = 0) + versioned symbol name.
        // Build a minimal ELF64 ET_DYN with [NULL, .dynstr, .dynsym] and e_shstrndx = 0.
        let no_shstr_dyn = {
            let mut dynstr = vec![0u8];
            let push_dyn = |buf: &mut Vec<u8>, s: &str| -> u32 {
                let off = buf.len() as u32;
                buf.extend_from_slice(s.as_bytes());
                buf.push(0);
                off
            };
            let ver_off = push_dyn(&mut dynstr, "ver_sym@GLIBC_2.2.5");
            let plain_off = push_dyn(&mut dynstr, "plain_dyn_sym");
            let mut dynsym = vec![0u8; 24];
            for off in [ver_off, plain_off] {
                let mut ent = [0u8; 24];
                ent[0..4].copy_from_slice(&off.to_le_bytes());
                ent[4] = (STB_GLOBAL << 4) | 2;
                ent[6..8].copy_from_slice(&1u16.to_le_bytes());
                dynsym.extend_from_slice(&ent);
            }
            let mut body = vec![0u8; 64];
            let dynstr_off = body.len() as u64;
            body.extend_from_slice(&dynstr);
            let dynsym_off = body.len() as u64;
            body.extend_from_slice(&dynsym);
            let shoff = body.len() as u64;
            let mut sh_null = [0u8; 64];
            sh_null[0..4].copy_from_slice(&0u32.to_le_bytes());
            let mut sh_str = [0u8; 64];
            sh_str[4..8].copy_from_slice(&3u32.to_le_bytes());
            sh_str[24..32].copy_from_slice(&dynstr_off.to_le_bytes());
            sh_str[32..40].copy_from_slice(&(dynstr.len() as u64).to_le_bytes());
            let mut sh_sym = [0u8; 64];
            sh_sym[4..8].copy_from_slice(&SHT_DYNSYM.to_le_bytes());
            sh_sym[24..32].copy_from_slice(&dynsym_off.to_le_bytes());
            sh_sym[32..40].copy_from_slice(&(dynsym.len() as u64).to_le_bytes());
            sh_sym[40..44].copy_from_slice(&1u32.to_le_bytes()); // sh_link = .dynstr
            sh_sym[56..64].copy_from_slice(&24u64.to_le_bytes());
            body.extend_from_slice(&sh_null);
            body.extend_from_slice(&sh_str);
            body.extend_from_slice(&sh_sym);
            body[0..4].copy_from_slice(&ELF_MAGIC);
            body[4] = ELFCLASS64;
            body[5] = ELFDATA2LSB;
            body[6] = 1;
            body[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
            body[40..48].copy_from_slice(&shoff.to_le_bytes());
            body[58..60].copy_from_slice(&64u16.to_le_bytes());
            body[60..62].copy_from_slice(&3u16.to_le_bytes());
            body[62..64].copy_from_slice(&0u16.to_le_bytes()); // no .shstrtab
            body
        };
        let no_shstr_so = tmp.path().join("no_shstr.so");
        fs::write(&no_shstr_so, &no_shstr_dyn).unwrap();
        let dyn_hashes = extract_upstream_file_sym_hashes(&no_shstr_so)
            .unwrap()
            .expect("ET_DYN without .shstrtab must succeed");
        assert!(dyn_hashes.binary_search(&sym_name_hash128("ver_sym@GLIBC_2.2.5")).is_ok());
        assert!(dyn_hashes.binary_search(&sym_name_hash128("ver_sym")).is_ok());
        assert!(dyn_hashes.binary_search(&sym_name_hash128("plain_dyn_sym")).is_ok());

        // 3. ET_REL with SHT_GROUP (local named + STT_SECTION) & embedded `.llvmbc`.
        let make_group_rel = |with_llvmbc: bool| -> Vec<u8> {
            let mut shstrtab = vec![0u8];
            let mut strtab = vec![0u8];
            let mut symtab = vec![0u8; 24]; // STN_UNDEF
            let mut push_sym = |name: &str, bind: u8, typ: u8, shndx: u16| -> u32 {
                let idx = (symtab.len() / 24) as u32;
                let off = if name.is_empty() {
                    0u32
                } else {
                    let o = strtab.len() as u32;
                    strtab.extend_from_slice(name.as_bytes());
                    strtab.push(0);
                    o
                };
                let mut ent = [0u8; 24];
                ent[0..4].copy_from_slice(&off.to_le_bytes());
                ent[4] = (bind << 4) | typ;
                ent[6..8].copy_from_slice(&shndx.to_le_bytes());
                symtab.extend_from_slice(&ent);
                idx
            };
            let _global_idx = push_sym("rel_global_fn", STB_GLOBAL, 2, 1);
            let _plain_local_idx = push_sym("rel_plain_local", STB_LOCAL, 2, 1);
            let grp_local_idx = push_sym("grp_local_sig", STB_LOCAL, 1, 1);
            let grp_sec_idx = push_sym("", STB_LOCAL, STT_SECTION, 1);

            let mut body = vec![0u8; 64];
            let mut shdrs = vec![[0u8; 64]];
            let mut push_sec =
                |name: &str, stype: u32, data: &[u8], link: u32, info: u32, entsz: u64| -> u32 {
                    let idx = shdrs.len() as u32;
                    let name_off = shstrtab.len() as u32;
                    shstrtab.extend_from_slice(name.as_bytes());
                    shstrtab.push(0);
                    let off = body.len() as u64;
                    body.extend_from_slice(data);
                    let mut h = [0u8; 64];
                    h[0..4].copy_from_slice(&name_off.to_le_bytes());
                    h[4..8].copy_from_slice(&stype.to_le_bytes());
                    h[24..32].copy_from_slice(&off.to_le_bytes());
                    h[32..40].copy_from_slice(&(data.len() as u64).to_le_bytes());
                    h[40..44].copy_from_slice(&link.to_le_bytes());
                    h[44..48].copy_from_slice(&info.to_le_bytes());
                    h[56..64].copy_from_slice(&entsz.to_le_bytes());
                    shdrs.push(h);
                    idx
                };
            // Section 1: .text.grp_sec
            push_sec(".text.grp_sec", 1, &[0xc3], 0, 0, 0);
            // Section 2: .strtab
            let strtab_idx = push_sec(".strtab", 3, &strtab, 0, 0, 0);
            // Section 3: .symtab
            let symtab_idx = push_sec(".symtab", SHT_SYMTAB, &symtab, strtab_idx, 0, 24);
            // Section 4 & 5: SHT_GROUP
            let grp_payload = [1u32, 1u32]
                .into_iter()
                .flat_map(u32::to_le_bytes)
                .collect::<Vec<u8>>();
            push_sec(".group", SHT_GROUP, &grp_payload, symtab_idx, grp_local_idx, 4);
            push_sec(".group", SHT_GROUP, &grp_payload, symtab_idx, grp_sec_idx, 4);
            if with_llvmbc {
                let emb_bc = make_synthetic_bc_with_irsymtab(
                    false,
                    &["embedded_bc_sym"],
                    &["embedded_comdat"],
                );
                push_sec(".llvmbc", 1, &emb_bc, 0, 0, 0);
            }
            drop(push_sec);

            let shstrtab_idx = shdrs.len() as u16;
            let shstr_name_off = shstrtab.len() as u32;
            shstrtab.extend_from_slice(b".shstrtab\0");
            let shstr_off = body.len() as u64;
            body.extend_from_slice(&shstrtab);
            let mut shstr_h = [0u8; 64];
            shstr_h[0..4].copy_from_slice(&shstr_name_off.to_le_bytes());
            shstr_h[4..8].copy_from_slice(&3u32.to_le_bytes());
            shstr_h[24..32].copy_from_slice(&shstr_off.to_le_bytes());
            shstr_h[32..40].copy_from_slice(&(shstrtab.len() as u64).to_le_bytes());
            shdrs.push(shstr_h);

            let shoff = body.len() as u64;
            for h in &shdrs {
                body.extend_from_slice(h);
            }
            body[0..4].copy_from_slice(&ELF_MAGIC);
            body[4] = ELFCLASS64;
            body[5] = ELFDATA2LSB;
            body[6] = 1;
            body[16..18].copy_from_slice(&ET_REL.to_le_bytes());
            body[40..48].copy_from_slice(&shoff.to_le_bytes());
            body[58..60].copy_from_slice(&64u16.to_le_bytes());
            body[60..62].copy_from_slice(&(shdrs.len() as u16).to_le_bytes());
            body[62..64].copy_from_slice(&shstrtab_idx.to_le_bytes());
            body
        };

        // Check `extract_elf64_rel_symbols` captures SHT_GROUP signatures in `comdat_groups`
        // without duplicating `STB_LOCAL` COMDAT entries into `defined_syms`.
        let local_grp_o = tmp.path().join("local_grp.o");
        fs::write(&local_grp_o, make_group_rel(false)).unwrap();
        let local_syms = extract_elf64_rel_symbols(&local_grp_o, true)
            .unwrap()
            .expect("ET_REL without .llvmbc");
        assert!(
            local_syms
                .comdat_groups
                .contains(&"grp_local_sig".to_string())
        );
        assert!(
            local_syms
                .comdat_groups
                .contains(&".text.grp_sec".to_string())
        );
        assert!(
            !local_syms
                .defined_syms
                .iter()
                .any(|(name, binding, _, _, _)| {
                    *binding == STB_LOCAL && (name == "grp_local_sig" || name == ".text.grp_sec")
                })
        );
        assert!(
            local_syms
                .all_sym_hashes
                .binary_search(&sym_name_hash128(".text.grp_sec"))
                .is_ok()
        );

        // Check upstream ET_REL with embedded `.llvmbc`.
        let up_grp_o = tmp.path().join("up_grp.o");
        let up_grp_bytes = make_group_rel(true);
        fs::write(&up_grp_o, &up_grp_bytes).unwrap();
        let rel_hashes = extract_upstream_file_sym_hashes(&up_grp_o)
            .unwrap()
            .expect("upstream ET_REL with .llvmbc");
        for sym in [
            "rel_global_fn",
            "grp_local_sig",
            ".text.grp_sec",
            "embedded_bc_sym",
            "embedded_comdat",
        ] {
            assert!(
                rel_hashes.binary_search(&sym_name_hash128(sym)).is_ok(),
                "missing {sym} from upstream ET_REL"
            );
        }
        assert!(
            rel_hashes
                .binary_search(&sym_name_hash128("rel_plain_local"))
                .is_err(),
            "non-group STB_LOCAL symbol must not be in upstream ET_REL hashes"
        );

        // 4. Real `.rlib` compiled by rustc + synthetic `.rlib` containing `lib.rmeta-link`.
        let rlib_rs = tmp.path().join("up_rlib.rs");
        let rlib_path = tmp.path().join("libup_rlib.rlib");
        fs::write(
            &rlib_rs,
            "#[no_mangle]\npub extern \"C\" fn up_rlib_fn(x: u64) -> u64 { x.wrapping_mul(3) }\n",
        )
        .unwrap();
        let st_rlib = std::process::Command::new("rustc")
            .args(["--crate-type=rlib", "-o"])
            .arg(&rlib_path)
            .arg(&rlib_rs)
            .status()
            .unwrap();
        assert!(st_rlib.success());
        let rlib_hashes = extract_upstream_file_sym_hashes(&rlib_path)
            .unwrap()
            .expect("real .rlib must extract member symbol hashes");
        assert!(rlib_hashes.binary_search(&sym_name_hash128("up_rlib_fn")).is_ok());

        let build_ar = |members: &[(&str, &[u8])]| -> Vec<u8> {
            let mut ar = b"!<arch>\n".to_vec();
            for &(name, data) in members {
                let hdr = format!(
                    "{:<16}0           0     0     100644  {:<10}`\n",
                    format!("{name}/"),
                    data.len()
                );
                assert_eq!(hdr.len(), 60);
                ar.extend_from_slice(hdr.as_bytes());
                ar.extend_from_slice(data);
                if data.len() % 2 == 1 {
                    ar.push(b'\n');
                }
            }
            ar
        };
        let ar_bc = make_synthetic_bc_with_irsymtab(false, &["ar_bc_sym@V2"], &["ar_comdat"]);
        let ar_bytes = build_ar(&[
            ("lib.rmeta-link", b"NOT-ELF-OR-BC"),
            ("empty.o", b""),
            ("up_grp.o", &up_grp_bytes),
            ("mod.bc", &ar_bc),
        ]);
        let syn_rlib = tmp.path().join("libsyn.rlib");
        fs::write(&syn_rlib, &ar_bytes).unwrap();
        let syn_ar_hashes = extract_upstream_file_sym_hashes(&syn_rlib)
            .unwrap()
            .expect("synthetic archive with lib.rmeta-link + ET_REL + BC");
        for sym in [
            "rel_global_fn",
            "embedded_bc_sym",
            "ar_bc_sym@V2",
            "ar_bc_sym",
            "ar_comdat",
        ] {
            assert!(
                syn_ar_hashes.binary_search(&sym_name_hash128(sym)).is_ok(),
                "missing {sym} from synthetic archive"
            );
        }

        // 5. Fail-closed checks: unknown magic, unknown archive member, SHF_COMPRESSED .llvmbc.
        let bad_magic = tmp.path().join("unknown.bin");
        fs::write(&bad_magic, b"UNKNOWN_MAGIC_BYTES").unwrap();
        assert!(extract_upstream_file_sym_hashes(&bad_magic).unwrap().is_none());

        let bad_ar = tmp.path().join("bad_member.a");
        fs::write(&bad_ar, build_ar(&[("junk.o", b"JUNK_MEMBER")])).unwrap();
        assert!(extract_upstream_file_sym_hashes(&bad_ar).unwrap().is_none());

        // SHF_COMPRESSED `.llvmbc` in ET_REL -> fail closed (`Ok(None)`).
        let mut comp_elf = make_elf64_rel(&[(".llvmbc", 1, b"BC\xc0\xde", 0, 0)], &[]);
        let shoff = read_u64_le(&comp_elf, 40) as usize;
        // Section 1 header starts at shoff + 64; sh_flags is at +8..+16.
        comp_elf[shoff + 64 + 8..shoff + 64 + 16].copy_from_slice(&SHF_COMPRESSED.to_le_bytes());
        let comp_o = tmp.path().join("compressed_bc.o");
        fs::write(&comp_o, &comp_elf).unwrap();
        assert!(extract_upstream_file_sym_hashes(&comp_o).unwrap().is_none());
    }

    #[test]
    fn prelink_v7_misses_when_local_obj_adds_global_or_weak_sht_group_comdat_in_universe() {
        let tmp = tempfile::tempdir().unwrap();
        let make_rel_with_opt_group = |sig_binding: u8, with_group: bool| -> Vec<u8> {
            let mut shstrtab = vec![0u8];
            let mut strtab = vec![0u8];
            let mut symtab = vec![0u8; 24]; // STN_UNDEF
            let name_off = strtab.len() as u32;
            strtab.extend_from_slice(b"comdat_sym\0");
            let mut ent = [0u8; 24];
            ent[0..4].copy_from_slice(&name_off.to_le_bytes());
            ent[4] = (sig_binding << 4) | 2; // STT_FUNC
            ent[6..8].copy_from_slice(&1u16.to_le_bytes());
            symtab.extend_from_slice(&ent);
            let sig_sym_idx = 1u32;

            let mut body = vec![0u8; 64];
            let mut shdrs = vec![[0u8; 64]];
            let mut push_sec =
                |name: &str, stype: u32, data: &[u8], link: u32, info: u32, entsz: u64| -> u32 {
                    let idx = shdrs.len() as u32;
                    let off_name = shstrtab.len() as u32;
                    shstrtab.extend_from_slice(name.as_bytes());
                    shstrtab.push(0);
                    let off = body.len() as u64;
                    body.extend_from_slice(data);
                    let mut h = [0u8; 64];
                    h[0..4].copy_from_slice(&off_name.to_le_bytes());
                    h[4..8].copy_from_slice(&stype.to_le_bytes());
                    h[24..32].copy_from_slice(&off.to_le_bytes());
                    h[32..40].copy_from_slice(&(data.len() as u64).to_le_bytes());
                    h[40..44].copy_from_slice(&link.to_le_bytes());
                    h[44..48].copy_from_slice(&info.to_le_bytes());
                    h[56..64].copy_from_slice(&entsz.to_le_bytes());
                    shdrs.push(h);
                    idx
                };
            push_sec(".text.comdat_sym", 1, &[0xc3], 0, 0, 0);
            let strtab_idx = push_sec(".strtab", 3, &strtab, 0, 0, 0);
            let symtab_idx = push_sec(".symtab", SHT_SYMTAB, &symtab, strtab_idx, 0, 24);
            if with_group {
                let grp_payload = [1u32, 1u32]
                    .into_iter()
                    .flat_map(u32::to_le_bytes)
                    .collect::<Vec<u8>>();
                push_sec(".group", SHT_GROUP, &grp_payload, symtab_idx, sig_sym_idx, 4);
            }
            drop(push_sec);

            let shstrtab_idx = shdrs.len() as u16;
            let shstr_name_off = shstrtab.len() as u32;
            shstrtab.extend_from_slice(b".shstrtab\0");
            let shstr_off = body.len() as u64;
            body.extend_from_slice(&shstrtab);
            let mut shstr_h = [0u8; 64];
            shstr_h[0..4].copy_from_slice(&shstr_name_off.to_le_bytes());
            shstr_h[4..8].copy_from_slice(&3u32.to_le_bytes());
            shstr_h[24..32].copy_from_slice(&shstr_off.to_le_bytes());
            shstr_h[32..40].copy_from_slice(&(shstrtab.len() as u64).to_le_bytes());
            shdrs.push(shstr_h);

            let shoff = body.len() as u64;
            for h in &shdrs {
                body.extend_from_slice(h);
            }
            body[0..4].copy_from_slice(&ELF_MAGIC);
            body[4] = ELFCLASS64;
            body[5] = ELFDATA2LSB;
            body[6] = 1;
            body[16..18].copy_from_slice(&ET_REL.to_le_bytes());
            body[40..48].copy_from_slice(&shoff.to_le_bytes());
            body[58..60].copy_from_slice(&64u16.to_le_bytes());
            body[60..62].copy_from_slice(&(shdrs.len() as u16).to_le_bytes());
            body[62..64].copy_from_slice(&shstrtab_idx.to_le_bytes());
            body
        };

        let non_comdat_weak_p = tmp.path().join("non_comdat_weak.o");
        let comdat_weak_p = tmp.path().join("comdat_weak.o");
        let comdat_global_p = tmp.path().join("comdat_global.o");
        fs::write(&non_comdat_weak_p, make_rel_with_opt_group(STB_WEAK, false)).unwrap();
        fs::write(&comdat_weak_p, make_rel_with_opt_group(STB_WEAK, true)).unwrap();
        fs::write(&comdat_global_p, make_rel_with_opt_group(STB_GLOBAL, true)).unwrap();

        let syms_non_comdat = extract_elf64_rel_symbols(&non_comdat_weak_p, true)
            .unwrap()
            .expect("non-COMDAT STB_WEAK");
        let syms_comdat_weak = extract_elf64_rel_symbols(&comdat_weak_p, true)
            .unwrap()
            .expect("COMDAT STB_WEAK");
        let syms_comdat_global = extract_elf64_rel_symbols(&comdat_global_p, true)
            .unwrap()
            .expect("COMDAT STB_GLOBAL");

        assert_eq!(syms_non_comdat.defined_syms, syms_comdat_weak.defined_syms);
        assert!(syms_non_comdat.comdat_groups.is_empty());
        assert_eq!(syms_comdat_weak.comdat_groups, vec!["comdat_sym".to_string()]);
        assert_eq!(syms_comdat_global.comdat_groups, vec!["comdat_sym".to_string()]);
        assert!(
            syms_comdat_weak
                .all_sym_hashes
                .binary_search(&sym_name_hash128("comdat_sym"))
                .is_ok()
        );

        let universe = RoleSplitUniverse {
            u_def: vec![sym_name_hash128("comdat_sym")],
            u_comdat: vec![sym_name_hash128("comdat_sym")],
            ..RoleSplitUniverse::default()
        };
        let digest_non_comdat = compute_interface_digest(
            &syms_non_comdat.undef_syms,
            &syms_non_comdat.defined_syms,
            &syms_non_comdat.comdat_groups,
            &universe,
        );
        let digest_comdat_weak = compute_interface_digest(
            &syms_comdat_weak.undef_syms,
            &syms_comdat_weak.defined_syms,
            &syms_comdat_weak.comdat_groups,
            &universe,
        );
        let digest_comdat_global = compute_interface_digest(
            &syms_comdat_global.undef_syms,
            &syms_comdat_global.defined_syms,
            &syms_comdat_global.comdat_groups,
            &universe,
        );
        assert_ne!(
            digest_non_comdat, digest_comdat_weak,
            "local .o with STB_WEAK SHT_GROUP COMDAT must not collide with non-COMDAT STB_WEAK"
        );
        assert_ne!(digest_non_comdat, digest_comdat_global);

        // End-to-end cache check: inserting non-COMDAT STB_WEAK must MISS when queried with COMDAT STB_WEAK.
        let cas = CasStore::open(tmp.path().join("cas"), CasKeyMode::DigestAndExec, 64 * 1024 * 1024)
            .unwrap();
        let cache = ThinLtoPrelinkCache::open(&tmp.path().join("cas")).unwrap();
        let dtlto_dir = tmp.path().join("dtlto");
        fs::create_dir_all(&dtlto_dir).unwrap();
        fs::write(
            dtlto_dir.join("aaa.bc"),
            make_synthetic_bc_with_irsymtab(true, &["comdat_sym"], &["comdat_sym"]),
        )
        .unwrap();
        let obj_bytes = make_elf64_rel(&[(".text", 1, &[0xc3], 0, 0)], &[]);
        let obj_path = tmp.path().join("thin_out.o");
        fs::write(&obj_path, &obj_bytes).unwrap();
        let obj_digest = blake3::hash(&obj_bytes).to_hex().to_string();
        cas.put_verified_file(&obj_digest, false, &obj_path, Duration::from_secs(3600))
            .unwrap();

        let cand_non_comdat = PrelinkCandidate {
            upstream_key: "f".repeat(64),
            local_undef_syms: syms_non_comdat.undef_syms,
            local_defined_syms: syms_non_comdat.defined_syms,
            local_comdat_groups: syms_non_comdat.comdat_groups,
            upstream_files: Vec::new(),
            flag_sym_hashes: Vec::new(),
            unconditional_bc_names: vec!["aaa.bc".to_string()],
            all_bc_names: vec!["aaa.bc".to_string()],
            local_obj_digests: Vec::new(),
            ephemeral_empty_dirs: Vec::new(),
            split_dwarf_scope_dir: None,
            upstream_items: vec![PrelinkUpstreamItem {
                kind: PrelinkUpstreamItemKind::Bc("aaa.bc".to_string()),
                in_start_lib: false,
                whole_archive: false,
                as_needed: false,
            }],
            strong_undef_root_hashes: Vec::new(),
            is_shared: false,
            export_dynamic: false,
            has_symbol_rewriting_flags: false,
        };
        let cand_comdat_weak = PrelinkCandidate {
            upstream_key: "f".repeat(64),
            local_undef_syms: syms_comdat_weak.undef_syms,
            local_defined_syms: syms_comdat_weak.defined_syms,
            local_comdat_groups: syms_comdat_weak.comdat_groups,
            upstream_files: Vec::new(),
            flag_sym_hashes: Vec::new(),
            unconditional_bc_names: vec!["aaa.bc".to_string()],
            all_bc_names: vec!["aaa.bc".to_string()],
            local_obj_digests: Vec::new(),
            ephemeral_empty_dirs: Vec::new(),
            split_dwarf_scope_dir: None,
            upstream_items: vec![PrelinkUpstreamItem {
                kind: PrelinkUpstreamItemKind::Bc("aaa.bc".to_string()),
                in_start_lib: false,
                whole_archive: false,
                as_needed: false,
            }],
            strong_undef_root_hashes: Vec::new(),
            is_shared: false,
            export_dynamic: false,
            has_symbol_rewriting_flags: false,
        };
        assert!(
            cache
                .insert_from_completed_in_cas(
                    &cand_non_comdat,
                    vec![PrelinkCachedObject {
                        bc_name: "aaa.bc".to_string(),
                        obj_digest,
                        obj_raw_size: obj_bytes.len() as u64,
                        dwo: None,
                    }],
                    &dtlto_dir,
                    &cas,
                )
                .unwrap()
        );
        assert!(cache.lookup_and_pin(&cand_non_comdat, &cas).is_ok());
        assert_eq!(
            cache.lookup_and_pin(&cand_comdat_weak, &cas).err(),
            Some(PrelinkLookupMissReason::InterfaceChanged)
        );
    }

    #[test]
    fn prelink_hardening_common_size_start_stop_def_and_fat_lto_objects() {
        let make_elf64_rel_with_sizes = |syms: &[(&str, u8, u8, u16, u64)]| -> Vec<u8> {
            let mut shstrtab = vec![0u8];
            let mut strtab = vec![0u8];
            let mut symtab = vec![0u8; 24];
            for &(name, binding, vis, shndx, st_size) in syms {
                let name_off = strtab.len() as u32;
                strtab.extend_from_slice(name.as_bytes());
                strtab.push(0);
                let mut ent = [0u8; 24];
                ent[0..4].copy_from_slice(&name_off.to_le_bytes());
                ent[4] = (binding << 4) | 1; // STT_OBJECT
                ent[5] = vis;
                ent[6..8].copy_from_slice(&shndx.to_le_bytes());
                ent[16..24].copy_from_slice(&st_size.to_le_bytes());
                symtab.extend_from_slice(&ent);
            }

            let mut body = vec![0u8; 64];
            let mut shdrs: Vec<[u8; 64]> = vec![[0u8; 64]];
            let mut push_sec =
                |name: &str, sh_type: u32, data: &[u8], sh_link: u32, sh_entsize: u64| -> u32 {
                    let idx = shdrs.len() as u32;
                    let name_off = shstrtab.len() as u32;
                    shstrtab.extend_from_slice(name.as_bytes());
                    shstrtab.push(0);
                    let off = body.len() as u64;
                    body.extend_from_slice(data);
                    let mut h = [0u8; 64];
                    h[0..4].copy_from_slice(&name_off.to_le_bytes());
                    h[4..8].copy_from_slice(&sh_type.to_le_bytes());
                    h[24..32].copy_from_slice(&off.to_le_bytes());
                    h[32..40].copy_from_slice(&(data.len() as u64).to_le_bytes());
                    h[40..44].copy_from_slice(&sh_link.to_le_bytes());
                    h[56..64].copy_from_slice(&sh_entsize.to_le_bytes());
                    shdrs.push(h);
                    idx
                };
            push_sec(".data", 1, &[0u8; 64], 0, 0);
            let strtab_idx = push_sec(".strtab", 3, &strtab, 0, 0);
            push_sec(".symtab", SHT_SYMTAB, &symtab, strtab_idx, 24);
            drop(push_sec);

            let shstrtab_idx = shdrs.len() as u16;
            let shstr_name_off = shstrtab.len() as u32;
            shstrtab.extend_from_slice(b".shstrtab\0");
            let shstr_off = body.len() as u64;
            body.extend_from_slice(&shstrtab);
            let mut shstr_h = [0u8; 64];
            shstr_h[0..4].copy_from_slice(&shstr_name_off.to_le_bytes());
            shstr_h[4..8].copy_from_slice(&3u32.to_le_bytes());
            shstr_h[24..32].copy_from_slice(&shstr_off.to_le_bytes());
            shstr_h[32..40].copy_from_slice(&(shstrtab.len() as u64).to_le_bytes());
            shdrs.push(shstr_h);

            let shoff = body.len() as u64;
            for h in &shdrs {
                body.extend_from_slice(h);
            }
            body[0..4].copy_from_slice(&ELF_MAGIC);
            body[4] = ELFCLASS64;
            body[5] = ELFDATA2LSB;
            body[6] = 1;
            body[16..18].copy_from_slice(&ET_REL.to_le_bytes());
            body[40..48].copy_from_slice(&shoff.to_le_bytes());
            body[58..60].copy_from_slice(&64u16.to_le_bytes());
            body[60..62].copy_from_slice(&(shdrs.len() as u16).to_le_bytes());
            body[62..64].copy_from_slice(&shstrtab_idx.to_le_bytes());
            body
        };

        let tmp = tempfile::tempdir().unwrap();
        let obj_path = tmp.path().join("common_size.o");
        let elf = make_elf64_rel_with_sizes(&[
            ("common_buf", STB_GLOBAL, 0, SHN_COMMON, 32),
            ("reg_obj", STB_GLOBAL, 0, 1, 64),
        ]);
        fs::write(&obj_path, &elf).unwrap();
        let syms = extract_elf64_rel_symbols(&obj_path, false)
            .unwrap()
            .expect("valid ELF64 ET_REL");
        assert_eq!(
            syms.defined_syms,
            vec![
                ("common_buf".to_string(), STB_GLOBAL, 0, true, 32),
                ("reg_obj".to_string(), STB_GLOBAL, 0, false, 0),
            ]
        );

        let universe = RoleSplitUniverse {
            u_def: vec![sym_name_hash128("common_buf")],
            ..RoleSplitUniverse::default()
        };
        let d4 = compute_interface_digest(
            &[],
            &[("common_buf".to_string(), STB_GLOBAL, 0, true, 4)],
            &[],
            &universe,
        );
        let d16 = compute_interface_digest(
            &[],
            &[("common_buf".to_string(), STB_GLOBAL, 0, true, 16)],
            &[],
            &universe,
        );
        assert_ne!(
            d4, d16,
            "SHN_COMMON st_size change must invalidate interface digest"
        );

        let empty_universe = RoleSplitUniverse::default();
        let d_empty = compute_interface_digest(&[], &[], &[], &empty_universe);
        let d_start = compute_interface_digest(
            &[],
            &[("__start_custom".to_string(), STB_GLOBAL, 0, false, 0)],
            &[],
            &empty_universe,
        );
        let d_stop = compute_interface_digest(
            &[],
            &[("__stop_custom".to_string(), STB_GLOBAL, 0, false, 0)],
            &[],
            &empty_universe,
        );
        assert_ne!(d_empty, d_start);
        assert_ne!(d_empty, d_stop);

        assert!(is_disqualifying_linker_flag("--fat-lto-objects"));
        assert!(is_disqualifying_linker_flag("-fat-lto-objects"));

        assert_eq!(
            parse_gnu_ld_lib_script(
                "GROUP ( /lib/libc.so.6 AS_NEEDED ( /lib/ld-linux.so.2 ) )"
            ),
            Some(vec![
                ("/lib/libc.so.6".to_string(), false),
                ("/lib/ld-linux.so.2".to_string(), true),
            ])
        );
    }

    #[test]
    fn analyze_prelink_candidate_tracks_ordered_upstream_items_push_pop_state_and_strong_roots() {
        let tmp = tempfile::tempdir().unwrap();
        let job_dir = tmp.path().join("job");
        let sr_lib = job_dir.join("sysroot/lib");
        let deps_dir = job_dir.join("deps");
        let emit_dir = job_dir.join("emit");
        let dtlto_dir = tmp.path().join("dtlto");
        fs::create_dir_all(&sr_lib).unwrap();
        fs::create_dir_all(&deps_dir).unwrap();
        fs::create_dir_all(&emit_dir).unwrap();
        fs::create_dir_all(dtlto_dir.join("native")).unwrap();

        let foo_a_bytes = b"!<arch>\nfoo-archive".to_vec();
        let foo_a_path = sr_lib.join("libfoo.a");
        fs::write(&foo_a_path, &foo_a_bytes).unwrap();
        let foo_a_canon = fs::canonicalize(&foo_a_path).unwrap();
        let foo_a_digest = blake3::hash(&foo_a_bytes).to_hex().to_string();

        let bar_so_bytes = b"\x7fELFbar-shared".to_vec();
        let bar_so_path = sr_lib.join("libbar.so");
        fs::write(&bar_so_path, &bar_so_bytes).unwrap();
        let bar_so_canon = fs::canonicalize(&bar_so_path).unwrap();
        let bar_so_digest = blake3::hash(&bar_so_bytes).to_hex().to_string();

        fs::write(
            sr_lib.join("libscript.so"),
            b"GROUP ( libbar.so AS_NEEDED ( libfoo.a ) )",
        )
        .unwrap();

        let pos_ro_bytes = b"!<arch>\npos-ro".to_vec();
        let pos_ro_path = deps_dir.join("pos_ro.a");
        fs::write(&pos_ro_path, &pos_ro_bytes).unwrap();
        let pos_ro_canon = fs::canonicalize(&pos_ro_path).unwrap();
        let pos_ro_digest = blake3::hash(&pos_ro_bytes).to_hex().to_string();

        let nat0_bytes = b"\x7fELFnat0".to_vec();
        let nat0_path = dtlto_dir.join("native/nat0.o");
        fs::write(&nat0_path, &nat0_bytes).unwrap();
        let nat0_canon = fs::canonicalize(&nat0_path).unwrap();
        let nat0_digest = blake3::hash(&nat0_bytes).to_hex().to_string();

        let cache = ThinLtoPrelinkCache::open(&tmp.path().join("cas")).unwrap();
        let lld_bin = tmp.path().join("rust-lld");
        fs::write(&lld_bin, b"lld").unwrap();

        let roots = HostStagePathRoots {
            job_dir: job_dir.clone(),
            rustc_sysroot: tmp.path().join("rustc_sysroot"),
            canonical_ws_rel_dir: None,
            real_manifest_dir_mount: None,
            real_out_dir_mount: None,
        };
        let mut staged_bc_digests = HashMap::new();
        staged_bc_digests.insert("aaa.bc".to_string(), ("a".repeat(64), 100));
        staged_bc_digests.insert("lazy.bc".to_string(), ("b".repeat(64), 100));

        let args1 = vec![
            "-sysroot=/__shardc__/sysroot".to_string(),
            "-L/__shardc__/sysroot/lib".to_string(),
            "-u".to_string(),
            "foo".to_string(),
            "-e".to_string(),
            "_ignored_old_entry".to_string(),
            "--entry=_start".to_string(),
            "--wrap=bar".to_string(),
            "--defsym=a=b".to_string(),
            "--export-dynamic".to_string(),
            "--no-export-dynamic".to_string(),
            "/__shardc__/dtlto/aaa.bc".to_string(),
            "--push-state".to_string(),
            "--whole-archive".to_string(),
            "--as-needed".to_string(),
            "-Bstatic".to_string(),
            "-lfoo".to_string(),
            "--pop-state".to_string(),
            "--start-lib".to_string(),
            "/__shardc__/dtlto/lazy.bc".to_string(),
            "/__shardc__/deps/pos_ro.a".to_string(),
            "--end-lib".to_string(),
            "/__shardc__/dtlto/native/nat0.o".to_string(),
            "-lscript".to_string(),
        ];
        let cand1 = analyze_prelink_candidate(
            &args1,
            "/__shardc__/emit",
            "/__shardc__/dtlto",
            &dtlto_dir,
            23,
            "x86_64-unknown-linux-gnu",
            "tenant-test",
            &lld_bin,
            &roots,
            &HashMap::new(),
            &staged_bc_digests,
            &cache,
            None,
        )
        .expect("cand1 must analyze");

        assert_eq!(
            cand1.upstream_items,
            vec![
                PrelinkUpstreamItem {
                    kind: PrelinkUpstreamItemKind::Bc("aaa.bc".to_string()),
                    in_start_lib: false,
                    whole_archive: false,
                    as_needed: false,
                },
                PrelinkUpstreamItem {
                    kind: PrelinkUpstreamItemKind::File {
                        path: foo_a_canon.clone(),
                        digest: foo_a_digest.clone(),
                    },
                    in_start_lib: false,
                    whole_archive: true,
                    as_needed: true,
                },
                PrelinkUpstreamItem {
                    kind: PrelinkUpstreamItemKind::Bc("lazy.bc".to_string()),
                    in_start_lib: true,
                    whole_archive: false,
                    as_needed: false,
                },
                PrelinkUpstreamItem {
                    kind: PrelinkUpstreamItemKind::File {
                        path: pos_ro_canon,
                        digest: pos_ro_digest,
                    },
                    in_start_lib: true,
                    whole_archive: false,
                    as_needed: false,
                },
                PrelinkUpstreamItem {
                    kind: PrelinkUpstreamItemKind::File {
                        path: nat0_canon,
                        digest: nat0_digest,
                    },
                    in_start_lib: false,
                    whole_archive: false,
                    as_needed: false,
                },
                PrelinkUpstreamItem {
                    kind: PrelinkUpstreamItemKind::File {
                        path: bar_so_canon,
                        digest: bar_so_digest,
                    },
                    in_start_lib: false,
                    whole_archive: false,
                    as_needed: false,
                },
                PrelinkUpstreamItem {
                    kind: PrelinkUpstreamItemKind::File {
                        path: foo_a_canon,
                        digest: foo_a_digest,
                    },
                    in_start_lib: false,
                    whole_archive: false,
                    as_needed: true,
                },
            ]
        );
        let mut expected_roots1 = vec![sym_name_hash128("foo"), sym_name_hash128("_start")];
        expected_roots1.sort_unstable();
        assert_eq!(cand1.strong_undef_root_hashes, expected_roots1);
        assert!(!cand1.is_shared);
        assert!(!cand1.export_dynamic);
        assert!(cand1.has_symbol_rewriting_flags);

        let args2 = vec![
            "-shared".to_string(),
            "--export-dynamic".to_string(),
            "-u".to_string(),
            "foo".to_string(),
            "--entry=_start".to_string(),
            "/__shardc__/dtlto/aaa.bc".to_string(),
        ];
        let cand2 = analyze_prelink_candidate(
            &args2,
            "/__shardc__/emit",
            "/__shardc__/dtlto",
            &dtlto_dir,
            23,
            "x86_64-unknown-linux-gnu",
            "tenant-test",
            &lld_bin,
            &roots,
            &HashMap::new(),
            &staged_bc_digests,
            &cache,
            None,
        )
        .expect("cand2 must analyze");

        assert!(cand2.is_shared);
        assert!(cand2.export_dynamic);
        assert!(!cand2.has_symbol_rewriting_flags);
        assert_eq!(
            cand2.strong_undef_root_hashes,
            vec![sym_name_hash128("foo")]
        );
    }

    #[test]
    fn extract_upstream_file_syms_parses_roles_and_ar_symtab_32_and_64() {
        let tmp = tempfile::tempdir().unwrap();

        // 1. ET_REL: separates def_hashes, exact_def_hashes, strong_undef_hashes, weak_undef_hashes,
        // comdat_hashes, and isolates embedded `.llvmbc` symbols to `all_sym_hashes` only.
        let rel_bytes = {
            let mut shstrtab = vec![0u8];
            let mut strtab = vec![0u8];
            let mut symtab = vec![0u8; 24]; // STN_UNDEF
            let mut push_sym = |name: &str, bind: u8, typ: u8, shndx: u16| -> u32 {
                let idx = (symtab.len() / 24) as u32;
                let off = if name.is_empty() {
                    0u32
                } else {
                    let o = strtab.len() as u32;
                    strtab.extend_from_slice(name.as_bytes());
                    strtab.push(0);
                    o
                };
                let mut ent = [0u8; 24];
                ent[0..4].copy_from_slice(&off.to_le_bytes());
                ent[4] = (bind << 4) | typ;
                ent[6..8].copy_from_slice(&shndx.to_le_bytes());
                symtab.extend_from_slice(&ent);
                idx
            };
            push_sym("rel_def", STB_GLOBAL, 2, 1);
            push_sym("rel_weak_def", STB_WEAK, 2, 1);
            push_sym("rel_unique_def", STB_GNU_UNIQUE, 1, 1);
            push_sym("ver_def@V1", STB_GLOBAL, 2, 1);
            push_sym("rel_strong_u", STB_GLOBAL, 2, SHN_UNDEF);
            push_sym("ver_undef@GLIBC_2.2.5", STB_GLOBAL, 2, SHN_UNDEF);
            push_sym("rel_weak_u", STB_WEAK, 2, SHN_UNDEF);
            push_sym("rel_local", STB_LOCAL, 2, 1);
            let grp_sig_idx = push_sym("rel_comdat", STB_LOCAL, 1, 1);

            let mut body = vec![0u8; 64];
            let mut shdrs = vec![[0u8; 64]];
            let mut push_sec =
                |name: &str, stype: u32, data: &[u8], link: u32, info: u32, entsz: u64| -> u32 {
                    let idx = shdrs.len() as u32;
                    let name_off = shstrtab.len() as u32;
                    shstrtab.extend_from_slice(name.as_bytes());
                    shstrtab.push(0);
                    let off = body.len() as u64;
                    body.extend_from_slice(data);
                    let mut h = [0u8; 64];
                    h[0..4].copy_from_slice(&name_off.to_le_bytes());
                    h[4..8].copy_from_slice(&stype.to_le_bytes());
                    h[24..32].copy_from_slice(&off.to_le_bytes());
                    h[32..40].copy_from_slice(&(data.len() as u64).to_le_bytes());
                    h[40..44].copy_from_slice(&link.to_le_bytes());
                    h[44..48].copy_from_slice(&info.to_le_bytes());
                    h[56..64].copy_from_slice(&entsz.to_le_bytes());
                    shdrs.push(h);
                    idx
                };
            push_sec(".text", 1, &[0xc3], 0, 0, 0);
            let strtab_idx = push_sec(".strtab", 3, &strtab, 0, 0, 0);
            let symtab_idx = push_sec(".symtab", SHT_SYMTAB, &symtab, strtab_idx, 0, 24);
            let grp_payload = [1u32, 1u32]
                .into_iter()
                .flat_map(u32::to_le_bytes)
                .collect::<Vec<u8>>();
            push_sec(".group", SHT_GROUP, &grp_payload, symtab_idx, grp_sig_idx, 4);
            let emb_bc =
                make_synthetic_bc_with_irsymtab(false, &["emb_bc_sym"], &["emb_comdat"]);
            push_sec(".llvmbc", 1, &emb_bc, 0, 0, 0);
            drop(push_sec);

            let shstrtab_idx = shdrs.len() as u16;
            let shstr_name_off = shstrtab.len() as u32;
            shstrtab.extend_from_slice(b".shstrtab\0");
            let shstr_off = body.len() as u64;
            body.extend_from_slice(&shstrtab);
            let mut shstr_h = [0u8; 64];
            shstr_h[0..4].copy_from_slice(&shstr_name_off.to_le_bytes());
            shstr_h[4..8].copy_from_slice(&3u32.to_le_bytes());
            shstr_h[24..32].copy_from_slice(&shstr_off.to_le_bytes());
            shstr_h[32..40].copy_from_slice(&(shstrtab.len() as u64).to_le_bytes());
            shdrs.push(shstr_h);

            let shoff = body.len() as u64;
            for h in &shdrs {
                body.extend_from_slice(h);
            }
            body[0..4].copy_from_slice(&ELF_MAGIC);
            body[4] = ELFCLASS64;
            body[5] = ELFDATA2LSB;
            body[6] = 1;
            body[16..18].copy_from_slice(&ET_REL.to_le_bytes());
            body[40..48].copy_from_slice(&shoff.to_le_bytes());
            body[58..60].copy_from_slice(&64u16.to_le_bytes());
            body[60..62].copy_from_slice(&(shdrs.len() as u16).to_le_bytes());
            body[62..64].copy_from_slice(&shstrtab_idx.to_le_bytes());
            body
        };
        let rel_path = tmp.path().join("roles.o");
        fs::write(&rel_path, &rel_bytes).unwrap();
        let UpstreamFileSyms::NativeObj(rel_syms) = extract_upstream_file_syms(&rel_path)
            .unwrap()
            .expect("ET_REL must parse into NativeObj")
        else {
            panic!("expected NativeObj");
        };
        for s in ["rel_def", "rel_weak_def", "rel_unique_def", "ver_def@V1", "ver_def"] {
            assert!(rel_syms.def_hashes.binary_search(&sym_name_hash128(s)).is_ok());
        }
        for s in ["emb_bc_sym", "emb_comdat", "rel_strong_u", "rel_weak_u", "rel_comdat"] {
            assert!(rel_syms.def_hashes.binary_search(&sym_name_hash128(s)).is_err());
        }
        for s in ["rel_def", "rel_weak_def", "rel_unique_def"] {
            assert!(
                rel_syms
                    .exact_def_hashes
                    .binary_search(&sym_name_hash128(s))
                    .is_ok()
            );
        }
        for s in ["ver_def@V1", "ver_def"] {
            assert!(
                rel_syms
                    .exact_def_hashes
                    .binary_search(&sym_name_hash128(s))
                    .is_err()
            );
        }
        assert_eq!(
            rel_syms.strong_undef_hashes,
            vec![sym_name_hash128("rel_strong_u")]
        );
        assert_eq!(
            rel_syms.weak_undef_hashes,
            vec![sym_name_hash128("rel_weak_u")]
        );
        assert_eq!(rel_syms.comdat_hashes, vec![sym_name_hash128("rel_comdat")]);
        for s in [
            "rel_def",
            "rel_strong_u",
            "rel_weak_u",
            "rel_comdat",
            "emb_bc_sym",
            "emb_comdat",
        ] {
            assert!(
                rel_syms
                    .all_sym_hashes
                    .binary_search(&sym_name_hash128(s))
                    .is_ok()
            );
        }
        assert!(
            rel_syms
                .all_sym_hashes
                .binary_search(&sym_name_hash128("rel_local"))
                .is_err()
        );

        // 2. ET_DYN: separates defined `.dynsym` (`st_shndx != SHN_UNDEF`) from undefined `.dynsym`.
        let dyn_bytes = {
            let mut dynstr = vec![0u8];
            let push_dyn = |buf: &mut Vec<u8>, s: &str| -> u32 {
                let off = buf.len() as u32;
                buf.extend_from_slice(s.as_bytes());
                buf.push(0);
                off
            };
            let def_off = push_dyn(&mut dynstr, "dyn_def");
            let undef_off = push_dyn(&mut dynstr, "dyn_undef");
            let local_off = push_dyn(&mut dynstr, "dyn_local");
            let mut dynsym = vec![0u8; 24];
            for (off, bind, shndx) in [
                (def_off, STB_GLOBAL, 1u16),
                (undef_off, STB_GLOBAL, SHN_UNDEF),
                (local_off, STB_LOCAL, 1u16),
            ] {
                let mut ent = [0u8; 24];
                ent[0..4].copy_from_slice(&off.to_le_bytes());
                ent[4] = (bind << 4) | 2;
                ent[6..8].copy_from_slice(&shndx.to_le_bytes());
                dynsym.extend_from_slice(&ent);
            }
            let mut body = vec![0u8; 64];
            let dynstr_off = body.len() as u64;
            body.extend_from_slice(&dynstr);
            let dynsym_off = body.len() as u64;
            body.extend_from_slice(&dynsym);
            let shoff = body.len() as u64;
            let sh_null = [0u8; 64];
            let mut sh_str = [0u8; 64];
            sh_str[4..8].copy_from_slice(&3u32.to_le_bytes());
            sh_str[24..32].copy_from_slice(&dynstr_off.to_le_bytes());
            sh_str[32..40].copy_from_slice(&(dynstr.len() as u64).to_le_bytes());
            let mut sh_sym = [0u8; 64];
            sh_sym[4..8].copy_from_slice(&SHT_DYNSYM.to_le_bytes());
            sh_sym[24..32].copy_from_slice(&dynsym_off.to_le_bytes());
            sh_sym[32..40].copy_from_slice(&(dynsym.len() as u64).to_le_bytes());
            sh_sym[40..44].copy_from_slice(&1u32.to_le_bytes());
            sh_sym[56..64].copy_from_slice(&24u64.to_le_bytes());
            body.extend_from_slice(&sh_null);
            body.extend_from_slice(&sh_str);
            body.extend_from_slice(&sh_sym);
            body[0..4].copy_from_slice(&ELF_MAGIC);
            body[4] = ELFCLASS64;
            body[5] = ELFDATA2LSB;
            body[6] = 1;
            body[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
            body[40..48].copy_from_slice(&shoff.to_le_bytes());
            body[58..60].copy_from_slice(&64u16.to_le_bytes());
            body[60..62].copy_from_slice(&3u16.to_le_bytes());
            body[62..64].copy_from_slice(&0u16.to_le_bytes());
            body
        };
        let dyn_path = tmp.path().join("roles.so");
        fs::write(&dyn_path, &dyn_bytes).unwrap();
        let UpstreamFileSyms::SharedObj {
            def_hashes: dyn_defs,
            all_sym_hashes: dyn_all,
        } = extract_upstream_file_syms(&dyn_path)
            .unwrap()
            .expect("ET_DYN must parse into SharedObj")
        else {
            panic!("expected SharedObj");
        };
        assert_eq!(dyn_defs, vec![sym_name_hash128("dyn_def")]);
        for s in ["dyn_def", "dyn_undef", "dyn_local"] {
            assert!(dyn_all.binary_search(&sym_name_hash128(s)).is_ok());
        }

        // 3. Archives with `/`, `/SYM64/`, 0-byte `/`, duplicate symtab, and truncated symtab.
        let m1_bytes = make_elf64_rel(&[], &[("m1_sym", STB_GLOBAL, 0, 1)]);
        let m2_bytes = make_synthetic_bc_with_irsymtab(false, &["m2_sym"], &[]);
        let push_ar_member = |ar: &mut Vec<u8>, raw_name: &str, data: &[u8]| -> u64 {
            let hdr_off = ar.len() as u64;
            let hdr = format!("{raw_name:<16}0           0     0     100644  {:<10}`\n", data.len());
            assert_eq!(hdr.len(), 60);
            ar.extend_from_slice(hdr.as_bytes());
            ar.extend_from_slice(data);
            if data.len() % 2 == 1 {
                ar.push(b'\n');
            }
            hdr_off
        };
        let build_ar_with_symtab = |symtab_raw_name: &str, is_64: bool, empty_symtab: bool| -> (Vec<u8>, u64, u64) {
            let mut body_only = Vec::new();
            let rel_off1 = push_ar_member(&mut body_only, "m1.o/", &m1_bytes);
            let rel_off2 = push_ar_member(&mut body_only, "m2.bc/", &m2_bytes);
            drop(body_only);

            // Calculate symtab byte length first so member header offsets are exact.
            let entries: Vec<(u64, &str)> = if empty_symtab {
                Vec::new()
            } else {
                // placeholders replaced once symtab_total is known
                vec![(0, "m1_sym"), (0, "foo@@V1"), (0, "m2_sym")]
            };
            let symtab_len = if empty_symtab {
                0usize
            } else {
                let hdr_bytes = if is_64 { 8 } else { 4 };
                let off_bytes = entries.len() * if is_64 { 8 } else { 4 };
                let str_bytes: usize = entries.iter().map(|(_, s)| s.len() + 1).sum();
                hdr_bytes + off_bytes + str_bytes
            };
            let symtab_padded = symtab_len + (symtab_len % 2);
            let base = 8u64 + 60u64 + symtab_padded as u64;
            let off1 = base + rel_off1;
            let off2 = base + rel_off2;

            let mut symtab_buf = Vec::with_capacity(symtab_len);
            if !empty_symtab {
                let real_entries = [(off1, "m1_sym"), (off1, "foo@@V1"), (off2, "m2_sym")];
                if is_64 {
                    symtab_buf.extend_from_slice(&(real_entries.len() as u64).to_be_bytes());
                    for (off, _) in &real_entries {
                        symtab_buf.extend_from_slice(&off.to_be_bytes());
                    }
                } else {
                    symtab_buf.extend_from_slice(&(real_entries.len() as u32).to_be_bytes());
                    for (off, _) in &real_entries {
                        symtab_buf.extend_from_slice(&(*off as u32).to_be_bytes());
                    }
                }
                for (_, s) in &real_entries {
                    symtab_buf.extend_from_slice(s.as_bytes());
                    symtab_buf.push(0);
                }
            }
            assert_eq!(symtab_buf.len(), symtab_len);

            let mut ar = b"!<arch>\n".to_vec();
            push_ar_member(&mut ar, symtab_raw_name, &symtab_buf);
            assert_eq!(ar.len() as u64, base);
            let actual_off1 = push_ar_member(&mut ar, "m1.o/", &m1_bytes);
            let actual_off2 = push_ar_member(&mut ar, "m2.bc/", &m2_bytes);
            assert_eq!(actual_off1, off1);
            assert_eq!(actual_off2, off2);
            (ar, off1, off2)
        };

        for (label, sym_name, is_64) in [("sysv32", "/", false), ("sym64", "/SYM64/", true)] {
            let (ar_bytes, off1, off2) = build_ar_with_symtab(sym_name, is_64, false);
            let ar_path = tmp.path().join(format!("lib_{label}.a"));
            fs::write(&ar_path, &ar_bytes).unwrap();
            let UpstreamFileSyms::Archive { members } = extract_upstream_file_syms(&ar_path)
                .unwrap()
                .unwrap_or_else(|| panic!("{label} archive must parse"))
            else {
                panic!("expected Archive");
            };
            assert_eq!(members.len(), 2, "{label}");
            assert_eq!(members[0].header_offset, off1);
            assert_eq!(members[0].symtab_hashes, vec![sym_name_hash128("m1_sym")]);
            assert!(matches!(members[0].kind, ArchiveMemberKind::Native(_)));
            assert_eq!(members[1].header_offset, off2);
            assert_eq!(members[1].symtab_hashes, vec![sym_name_hash128("m2_sym")]);
            assert!(matches!(members[1].kind, ArchiveMemberKind::Bitcode(_)));
        }

        // 0-byte `/` symtab is valid and yields empty symtab_hashes.
        let (empty_sym_ar, off1, off2) = build_ar_with_symtab("/", false, true);
        let empty_sym_path = tmp.path().join("lib_empty_symtab.a");
        fs::write(&empty_sym_path, &empty_sym_ar).unwrap();
        let UpstreamFileSyms::Archive { members } = extract_upstream_file_syms(&empty_sym_path)
            .unwrap()
            .expect("0-byte symtab archive must succeed")
        else {
            panic!("expected Archive");
        };
        assert_eq!(members.len(), 2);
        assert_eq!(members[0].header_offset, off1);
        assert!(members[0].symtab_hashes.is_empty());
        assert_eq!(members[1].header_offset, off2);
        assert!(members[1].symtab_hashes.is_empty());

        // Duplicate symtab must fail closed (`Ok(None)`).
        let mut dup_ar = b"!<arch>\n".to_vec();
        push_ar_member(&mut dup_ar, "/", &[]);
        push_ar_member(&mut dup_ar, "/SYM64/", &[]);
        push_ar_member(&mut dup_ar, "m1.o/", &m1_bytes);
        let dup_path = tmp.path().join("lib_dup_symtab.a");
        fs::write(&dup_path, &dup_ar).unwrap();
        assert!(extract_upstream_file_syms(&dup_path).unwrap().is_none());

        // Truncated symtabs (`1..=3` bytes) must fail closed (`Ok(None)`).
        for trunc_len in 1usize..=3 {
            let mut trunc_ar = b"!<arch>\n".to_vec();
            let trunc_payload = vec![0u8; trunc_len];
            push_ar_member(&mut trunc_ar, "/", &trunc_payload);
            push_ar_member(&mut trunc_ar, "m1.o/", &m1_bytes);
            let trunc_path = tmp.path().join(format!("lib_trunc_{trunc_len}.a"));
            fs::write(&trunc_path, &trunc_ar).unwrap();
            assert!(
                extract_upstream_file_syms(&trunc_path).unwrap().is_none(),
                "truncated {trunc_len}-byte symtab must fail closed"
            );
        }
    }

    fn make_ar_with_sysv32_symtab(members: &[(&str, &[u8], &[&str])]) -> Vec<u8> {
        let push_ar_member = |ar: &mut Vec<u8>, raw_name: &str, data: &[u8]| -> u64 {
            let hdr_off = ar.len() as u64;
            let hdr = format!("{raw_name:<16}0           0     0     100644  {:<10}`\n", data.len());
            assert_eq!(hdr.len(), 60);
            ar.extend_from_slice(hdr.as_bytes());
            ar.extend_from_slice(data);
            if data.len() % 2 == 1 {
                ar.push(b'\n');
            }
            hdr_off
        };
        let mut body_only = Vec::new();
        let mut rel_offsets = Vec::with_capacity(members.len());
        let mut entry_count = 0usize;
        let mut str_bytes = 0usize;
        for &(raw_name, data, sym_names) in members {
            rel_offsets.push(push_ar_member(&mut body_only, raw_name, data));
            for &sym in sym_names {
                entry_count += 1;
                str_bytes += sym.len() + 1;
            }
        }
        let symtab_len = 4 + entry_count * 4 + str_bytes;
        let symtab_padded = symtab_len + (symtab_len % 2);
        let base = 8u64 + 60u64 + symtab_padded as u64;

        let mut symtab_buf = Vec::with_capacity(symtab_len);
        symtab_buf.extend_from_slice(&(entry_count as u32).to_be_bytes());
        for (i, &(_, _, sym_names)) in members.iter().enumerate() {
            let off = (base + rel_offsets[i]) as u32;
            for _ in sym_names {
                symtab_buf.extend_from_slice(&off.to_be_bytes());
            }
        }
        for &(_, _, sym_names) in members {
            for &sym in sym_names {
                symtab_buf.extend_from_slice(sym.as_bytes());
                symtab_buf.push(0);
            }
        }
        assert_eq!(symtab_buf.len(), symtab_len);

        let mut ar = b"!<arch>\n".to_vec();
        push_ar_member(&mut ar, "/", &symtab_buf);
        assert_eq!(ar.len() as u64, base);
        for &(raw_name, data, _) in members {
            push_ar_member(&mut ar, raw_name, data);
        }
        ar
    }

    fn make_elf64_dyn(syms: &[(&str, u8, u16)]) -> Vec<u8> {
        let mut dynstr = vec![0u8];
        let mut dynsym = vec![0u8; 24];
        for &(name, bind, shndx) in syms {
            let off = dynstr.len() as u32;
            dynstr.extend_from_slice(name.as_bytes());
            dynstr.push(0);
            let mut ent = [0u8; 24];
            ent[0..4].copy_from_slice(&off.to_le_bytes());
            ent[4] = (bind << 4) | 2;
            ent[6..8].copy_from_slice(&shndx.to_le_bytes());
            dynsym.extend_from_slice(&ent);
        }
        let mut body = vec![0u8; 64];
        let dynstr_off = body.len() as u64;
        body.extend_from_slice(&dynstr);
        let dynsym_off = body.len() as u64;
        body.extend_from_slice(&dynsym);
        let shoff = body.len() as u64;
        let sh_null = [0u8; 64];
        let mut sh_str = [0u8; 64];
        sh_str[4..8].copy_from_slice(&3u32.to_le_bytes());
        sh_str[24..32].copy_from_slice(&dynstr_off.to_le_bytes());
        sh_str[32..40].copy_from_slice(&(dynstr.len() as u64).to_le_bytes());
        let mut sh_sym = [0u8; 64];
        sh_sym[4..8].copy_from_slice(&SHT_DYNSYM.to_le_bytes());
        sh_sym[24..32].copy_from_slice(&dynsym_off.to_le_bytes());
        sh_sym[32..40].copy_from_slice(&(dynsym.len() as u64).to_le_bytes());
        sh_sym[40..44].copy_from_slice(&1u32.to_le_bytes());
        sh_sym[56..64].copy_from_slice(&24u64.to_le_bytes());
        body.extend_from_slice(&sh_null);
        body.extend_from_slice(&sh_str);
        body.extend_from_slice(&sh_sym);
        body[0..4].copy_from_slice(&ELF_MAGIC);
        body[4] = ELFCLASS64;
        body[5] = ELFDATA2LSB;
        body[6] = 1;
        body[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
        body[40..48].copy_from_slice(&shoff.to_le_bytes());
        body[58..60].copy_from_slice(&64u16.to_le_bytes());
        body[60..62].copy_from_slice(&3u16.to_le_bytes());
        body[62..64].copy_from_slice(&0u16.to_le_bytes());
        body
    }

    #[test]
    fn prelink_v8_hits_when_local_bin_adds_undef_to_proven_extracted_native_archive_member() {
        let tmp = tempfile::tempdir().unwrap();
        let job_dir = tmp.path().join("job");
        let emit_dir = job_dir.join("emit");
        let deps_dir = job_dir.join("deps");
        let dtlto_dir = job_dir.join("dtlto");
        fs::create_dir_all(&emit_dir).unwrap();
        fs::create_dir_all(&deps_dir).unwrap();
        fs::create_dir_all(&dtlto_dir).unwrap();

        let cas = CasStore::open(
            tmp.path().join("cas"),
            CasKeyMode::DigestAndExec,
            64 * 1024 * 1024,
        )
        .unwrap();
        let cache = ThinLtoPrelinkCache::open(&tmp.path().join("cas")).unwrap();
        let lld_bin = tmp.path().join("rust-lld");
        fs::write(&lld_bin, b"lld").unwrap();

        let bc_bytes = make_synthetic_bc_with_irsymtab_flags(
            true,
            &[
                ("up_bc_def", 0),
                ("up_bc_def2", 0),
                ("std_witness_fn", IRSYMTAB_FB_UNDEFINED | IRSYMTAB_FB_GLOBAL),
                (
                    "DW.ref.rust_eh_personality",
                    IRSYMTAB_FB_UNDEFINED | IRSYMTAB_FB_GLOBAL,
                ),
            ],
            &[],
        );
        let bc_digest = blake3::hash(&bc_bytes).to_hex().to_string();
        fs::write(dtlto_dir.join("up0.bc"), &bc_bytes).unwrap();
        let mut staged_bc = HashMap::new();
        staged_bc.insert("up0.bc".to_string(), (bc_digest, bc_bytes.len() as u64));

        let emb_bc = make_synthetic_bc_with_irsymtab(false, &["emb_only_sym"], &[]);
        let std_extracted_obj = make_elf64_rel(
            &[
                (".text", 1, &[0xc3], 0, 0),
                (".llvmbc", 1, &emb_bc, 0, 0),
            ],
            &[
                ("std_witness_fn", STB_GLOBAL, 0, 1),
                ("std_env_args", STB_GLOBAL, 0, 1),
                ("DW.ref.rust_eh_personality", STB_WEAK, 0, 1),
            ],
        );
        let std_unused_obj = make_elf64_rel(
            &[(".text", 1, &[0xc3], 0, 0)],
            &[("unused_std_member_fn", STB_GLOBAL, 0, 1)],
        );
        let libstd_ar = make_ar_with_sysv32_symtab(&[
            (
                "std_extracted.o/",
                &std_extracted_obj,
                &["std_witness_fn", "std_env_args", "DW.ref.rust_eh_personality"],
            ),
            (
                "std_unused.o/",
                &std_unused_obj,
                &["unused_std_member_fn"],
            ),
        ]);
        fs::write(deps_dir.join("libstd_mock.rlib"), &libstd_ar).unwrap();

        let unwind_obj = make_elf64_rel(
            &[(".text", 1, &[0xc3], 0, 0)],
            &[
                ("DW.ref.rust_eh_personality", STB_WEAK, 0, 1),
                ("unwind_only_fn", STB_GLOBAL, 0, 1),
            ],
        );
        let libunwind_ar = make_ar_with_sysv32_symtab(&[(
            "unwind.o/",
            &unwind_obj,
            &["DW.ref.rust_eh_personality", "unwind_only_fn"],
        )]);
        fs::write(deps_dir.join("libunwind_mock.rlib"), &libunwind_ar).unwrap();

        let compiled_o = make_elf64_rel(
            &[(".text", 1, &[0x90, 0xc3], 0, 0)],
            &[("up_bc_def", STB_GLOBAL, 0, 1)],
        );
        let compiled_o_path = tmp.path().join("compiled.o");
        fs::write(&compiled_o_path, &compiled_o).unwrap();
        let compiled_o_digest = blake3::hash(&compiled_o).to_hex().to_string();
        cas.put_verified_file(
            &compiled_o_digest,
            false,
            &compiled_o_path,
            Duration::from_secs(3600),
        )
        .unwrap();

        let roots = HostStagePathRoots {
            job_dir: job_dir.clone(),
            rustc_sysroot: tmp.path().join("rustc_sysroot"),
            canonical_ws_rel_dir: None,
            real_manifest_dir_mount: None,
            real_out_dir_mount: None,
        };
        let args = vec![
            "/__shardc__/emit/cgu0.rcgu.o".to_string(),
            "/__shardc__/dtlto/up0.bc".to_string(),
            "/__shardc__/deps/libstd_mock.rlib".to_string(),
            "/__shardc__/deps/libunwind_mock.rlib".to_string(),
        ];
        let analyze = || {
            analyze_prelink_candidate(
                &args,
                "/__shardc__/emit",
                "/__shardc__/dtlto",
                &dtlto_dir,
                23,
                "x86_64-unknown-linux-gnu",
                "tenant-v8",
                &lld_bin,
                &roots,
                &HashMap::new(),
                &staged_bc,
                &cache,
                None,
            )
            .expect("candidate analysis must succeed")
        };

        // 1. Insert baseline with local `.o` #1.
        let cgu_1 = make_elf64_rel(
            &[(".text", 1, &[0xc3], 0, 0)],
            &[
                ("main", STB_GLOBAL, 0, 1),
                ("up_bc_def", STB_GLOBAL, 0, SHN_UNDEF),
            ],
        );
        fs::write(emit_dir.join("cgu0.rcgu.o"), &cgu_1).unwrap();
        let cand_1 = analyze();
        assert!(
            cache
                .insert_from_completed_in_cas(
                    &cand_1,
                    vec![PrelinkCachedObject {
                        bc_name: "up0.bc".to_string(),
                        obj_digest: compiled_o_digest.clone(),
                        obj_raw_size: compiled_o.len() as u64,
                        dwo: None,
                    }],
                    &dtlto_dir,
                    &cas,
                )
                .unwrap()
        );
        let universe = cache.load_universe(&cand_1.upstream_key).unwrap();
        assert_eq!(universe.guarded_members.len(), 1);
        assert_eq!(
            universe.guarded_members[0].trigger_witnesses,
            vec![sym_name_hash128("std_witness_fn")],
            "shared DW.ref.rust_eh_personality (def_provider_count == 2) must be excluded from witnesses"
        );

        // 2. Query #2: adds STV_DEFAULT undef to `std_env_args` + brand-new local def -> HIT!
        let cgu_2 = make_elf64_rel(
            &[(".text", 1, &[0x90; 8192], 0, 0)],
            &[
                ("main", STB_GLOBAL, 0, 1),
                ("shardc_bench_shift_pad", STB_GLOBAL, 0, 1),
                ("up_bc_def", STB_GLOBAL, 0, SHN_UNDEF),
                ("std_env_args", STB_GLOBAL, 0, SHN_UNDEF),
            ],
        );
        fs::write(emit_dir.join("cgu0.rcgu.o"), &cgu_2).unwrap();
        let cand_2 = analyze();
        assert!(cache.lookup_and_pin(&cand_2, &cas).is_ok());

        // 3. Query #3: adds undef to unextracted lazy member `unused_std_member_fn` -> MISS (InterfaceChanged).
        let cgu_3 = make_elf64_rel(
            &[(".text", 1, &[0xc3], 0, 0)],
            &[
                ("main", STB_GLOBAL, 0, 1),
                ("up_bc_def", STB_GLOBAL, 0, SHN_UNDEF),
                ("unused_std_member_fn", STB_GLOBAL, 0, SHN_UNDEF),
            ],
        );
        fs::write(emit_dir.join("cgu0.rcgu.o"), &cgu_3).unwrap();
        let cand_3 = analyze();
        assert_eq!(
            cache.lookup_and_pin(&cand_3, &cas).err(),
            Some(PrelinkLookupMissReason::InterfaceChanged)
        );

        // 4. Query #4: adds STV_HIDDEN (vis = 2) undef to `std_env_args` -> MISS (InterfaceChanged).
        let cgu_4 = make_elf64_rel(
            &[(".text", 1, &[0xc3], 0, 0)],
            &[
                ("main", STB_GLOBAL, 0, 1),
                ("up_bc_def", STB_GLOBAL, 0, SHN_UNDEF),
                ("std_env_args", STB_GLOBAL, 2, SHN_UNDEF),
            ],
        );
        fs::write(emit_dir.join("cgu0.rcgu.o"), &cgu_4).unwrap();
        let cand_4 = analyze();
        assert_eq!(
            cache.lookup_and_pin(&cand_4, &cas).err(),
            Some(PrelinkLookupMissReason::InterfaceChanged)
        );

        // 5. True `fallback_guarded` test with identical `iface_def`:
        //    #5a defines `std_witness_fn` (overriding sole witness, no `std_env_args` undef),
        //    #5b still defines exact same `std_witness_fn` AND adds `std_env_args` undef -> MISS.
        let cgu_5a = make_elf64_rel(
            &[(".text", 1, &[0xc3], 0, 0)],
            &[
                ("main", STB_GLOBAL, 0, 1),
                ("std_witness_fn", STB_GLOBAL, 0, 1),
                ("up_bc_def", STB_GLOBAL, 0, SHN_UNDEF),
            ],
        );
        fs::write(emit_dir.join("cgu0.rcgu.o"), &cgu_5a).unwrap();
        let cand_5a = analyze();
        assert!(
            cache
                .insert_from_completed_in_cas(
                    &cand_5a,
                    vec![PrelinkCachedObject {
                        bc_name: "up0.bc".to_string(),
                        obj_digest: compiled_o_digest,
                        obj_raw_size: compiled_o.len() as u64,
                        dwo: None,
                    }],
                    &dtlto_dir,
                    &cas,
                )
                .unwrap()
        );
        let cgu_5b = make_elf64_rel(
            &[(".text", 1, &[0xc3], 0, 0)],
            &[
                ("main", STB_GLOBAL, 0, 1),
                ("std_witness_fn", STB_GLOBAL, 0, 1),
                ("up_bc_def", STB_GLOBAL, 0, SHN_UNDEF),
                ("std_env_args", STB_GLOBAL, 0, SHN_UNDEF),
            ],
        );
        fs::write(emit_dir.join("cgu0.rcgu.o"), &cgu_5b).unwrap();
        let cand_5b = analyze();
        assert_eq!(
            cache.lookup_and_pin(&cand_5b, &cas).err(),
            Some(PrelinkLookupMissReason::InterfaceChanged)
        );

        // 6. Query #6: adds undef to `.bc`-defined symbol `up_bc_def2` -> MISS (InterfaceChanged).
        let cgu_6 = make_elf64_rel(
            &[(".text", 1, &[0xc3], 0, 0)],
            &[
                ("main", STB_GLOBAL, 0, 1),
                ("up_bc_def", STB_GLOBAL, 0, SHN_UNDEF),
                ("up_bc_def2", STB_GLOBAL, 0, SHN_UNDEF),
            ],
        );
        fs::write(emit_dir.join("cgu0.rcgu.o"), &cgu_6).unwrap();
        let cand_6 = analyze();
        assert_eq!(
            cache.lookup_and_pin(&cand_6, &cas).err(),
            Some(PrelinkLookupMissReason::InterfaceChanged)
        );
    }

    #[test]
    fn prelink_v8_guards_transitive_chain_and_disables_guarding_for_as_needed_dso_and_wrap() {
        let tmp = tempfile::tempdir().unwrap();
        let job_dir = tmp.path().join("job");
        let emit_dir = job_dir.join("emit");
        let deps_dir = job_dir.join("deps");
        let dtlto_dir = job_dir.join("dtlto");
        fs::create_dir_all(&emit_dir).unwrap();
        fs::create_dir_all(&deps_dir).unwrap();
        fs::create_dir_all(&dtlto_dir).unwrap();

        let cas = CasStore::open(
            tmp.path().join("cas"),
            CasKeyMode::DigestAndExec,
            64 * 1024 * 1024,
        )
        .unwrap();
        let cache = ThinLtoPrelinkCache::open(&tmp.path().join("cas")).unwrap();
        let lld_bin = tmp.path().join("rust-lld");
        fs::write(&lld_bin, b"lld").unwrap();

        let bc_bytes = make_synthetic_bc_with_irsymtab_flags(
            true,
            &[
                ("up_fn", 0),
                ("a_witness", IRSYMTAB_FB_UNDEFINED | IRSYMTAB_FB_GLOBAL),
            ],
            &[],
        );
        let bc_digest = blake3::hash(&bc_bytes).to_hex().to_string();
        fs::write(dtlto_dir.join("up0.bc"), &bc_bytes).unwrap();
        let mut staged_bc = HashMap::new();
        staged_bc.insert("up0.bc".to_string(), (bc_digest, bc_bytes.len() as u64));

        let a_obj = make_elf64_rel(
            &[(".text", 1, &[0xc3], 0, 0)],
            &[
                ("a_witness", STB_GLOBAL, 0, 1),
                ("b_witness", STB_GLOBAL, 0, SHN_UNDEF),
            ],
        );
        fs::write(
            deps_dir.join("liba.a"),
            make_ar_with_sysv32_symtab(&[("a.o/", &a_obj, &["a_witness"])]),
        )
        .unwrap();

        let b_obj = make_elf64_rel(
            &[(".text", 1, &[0xc3], 0, 0)],
            &[
                ("b_witness", STB_GLOBAL, 0, 1),
                ("b_leaf_fn", STB_GLOBAL, 0, 1),
            ],
        );
        fs::write(
            deps_dir.join("libb.a"),
            make_ar_with_sysv32_symtab(&[("b.o/", &b_obj, &["b_witness", "b_leaf_fn"])]),
        )
        .unwrap();

        let dso_as_needed = make_elf64_dyn(&[("as_needed_sym", STB_GLOBAL, 1)]);
        fs::write(deps_dir.join("libasneeded.so"), &dso_as_needed).unwrap();
        let dso_uncond = make_elf64_dyn(&[("uncond_dso_sym", STB_GLOBAL, 1)]);
        fs::write(deps_dir.join("libuncond.so"), &dso_uncond).unwrap();

        let compiled_o = make_elf64_rel(
            &[(".text", 1, &[0x90, 0xc3], 0, 0)],
            &[("up_fn", STB_GLOBAL, 0, 1)],
        );
        let compiled_o_path = tmp.path().join("compiled.o");
        fs::write(&compiled_o_path, &compiled_o).unwrap();
        let compiled_o_digest = blake3::hash(&compiled_o).to_hex().to_string();
        cas.put_verified_file(
            &compiled_o_digest,
            false,
            &compiled_o_path,
            Duration::from_secs(3600),
        )
        .unwrap();

        let roots = HostStagePathRoots {
            job_dir: job_dir.clone(),
            rustc_sysroot: tmp.path().join("rustc_sysroot"),
            canonical_ws_rel_dir: None,
            real_manifest_dir_mount: None,
            real_out_dir_mount: None,
        };
        let base_args = vec![
            "/__shardc__/emit/cgu0.rcgu.o".to_string(),
            "/__shardc__/dtlto/up0.bc".to_string(),
            "/__shardc__/deps/liba.a".to_string(),
            "/__shardc__/deps/libb.a".to_string(),
            "--as-needed".to_string(),
            "/__shardc__/deps/libasneeded.so".to_string(),
            "--no-as-needed".to_string(),
            "/__shardc__/deps/libuncond.so".to_string(),
        ];
        let analyze_with = |args: &[String]| {
            analyze_prelink_candidate(
                args,
                "/__shardc__/emit",
                "/__shardc__/dtlto",
                &dtlto_dir,
                23,
                "x86_64-unknown-linux-gnu",
                "tenant-v8",
                &lld_bin,
                &roots,
                &HashMap::new(),
                &staged_bc,
                &cache,
                None,
            )
            .expect("candidate analysis must succeed")
        };

        // 1. Transitive chain + DSO as-needed vs uncond.
        let cgu_base = make_elf64_rel(
            &[(".text", 1, &[0xc3], 0, 0)],
            &[
                ("main", STB_GLOBAL, 0, 1),
                ("up_fn", STB_GLOBAL, 0, SHN_UNDEF),
            ],
        );
        fs::write(emit_dir.join("cgu0.rcgu.o"), &cgu_base).unwrap();
        let cand_base = analyze_with(&base_args);
        assert!(
            cache
                .insert_from_completed_in_cas(
                    &cand_base,
                    vec![PrelinkCachedObject {
                        bc_name: "up0.bc".to_string(),
                        obj_digest: compiled_o_digest.clone(),
                        obj_raw_size: compiled_o.len() as u64,
                        dwo: None,
                    }],
                    &dtlto_dir,
                    &cas,
                )
                .unwrap()
        );

        let universe = cache.load_universe(&cand_base.upstream_key).unwrap();
        assert_eq!(universe.guarded_members.len(), 2);
        assert_eq!(universe.guarded_members[0].parent_idx, None);
        assert_eq!(
            universe.guarded_members[0].trigger_witnesses,
            vec![sym_name_hash128("a_witness")]
        );
        assert_eq!(universe.guarded_members[1].parent_idx, Some(0));
        assert_eq!(
            universe.guarded_members[1].trigger_witnesses,
            vec![sym_name_hash128("b_witness")]
        );
        assert!(
            universe
                .u_undef_always
                .binary_search(&sym_name_hash128("as_needed_sym"))
                .is_ok(),
            "--as-needed DSO defs must be in u_undef_always"
        );
        assert!(
            universe
                .u_undef_always
                .binary_search(&sym_name_hash128("uncond_dso_sym"))
                .is_err(),
            "unconditional DSO defs must NOT be in u_undef_always"
        );

        // Adding undef to transitive leaf `b_leaf_fn` or unconditional DSO `uncond_dso_sym` -> HIT!
        let cgu_leaf_hit = make_elf64_rel(
            &[(".text", 1, &[0xc3], 0, 0)],
            &[
                ("main", STB_GLOBAL, 0, 1),
                ("up_fn", STB_GLOBAL, 0, SHN_UNDEF),
                ("b_leaf_fn", STB_GLOBAL, 0, SHN_UNDEF),
                ("uncond_dso_sym", STB_GLOBAL, 0, SHN_UNDEF),
            ],
        );
        fs::write(emit_dir.join("cgu0.rcgu.o"), &cgu_leaf_hit).unwrap();
        let cand_leaf_hit = analyze_with(&base_args);
        assert!(cache.lookup_and_pin(&cand_leaf_hit, &cas).is_ok());

        // Adding undef to `--as-needed` DSO `as_needed_sym` -> MISS (InterfaceChanged).
        let cgu_as_needed_miss = make_elf64_rel(
            &[(".text", 1, &[0xc3], 0, 0)],
            &[
                ("main", STB_GLOBAL, 0, 1),
                ("up_fn", STB_GLOBAL, 0, SHN_UNDEF),
                ("as_needed_sym", STB_GLOBAL, 0, SHN_UNDEF),
            ],
        );
        fs::write(emit_dir.join("cgu0.rcgu.o"), &cgu_as_needed_miss).unwrap();
        let cand_as_needed_miss = analyze_with(&base_args);
        assert_eq!(
            cache.lookup_and_pin(&cand_as_needed_miss, &cas).err(),
            Some(PrelinkLookupMissReason::InterfaceChanged)
        );

        // True transitive `fallback_guarded` test with identical `iface_def`:
        // Insert with local `.o` defining `a_witness` (without `b_leaf_fn` undef),
        // then query with local `.o` still defining `a_witness` AND adding `b_leaf_fn` undef -> MISS.
        let cgu_override_a = make_elf64_rel(
            &[(".text", 1, &[0xc3], 0, 0)],
            &[
                ("main", STB_GLOBAL, 0, 1),
                ("a_witness", STB_GLOBAL, 0, 1),
                ("up_fn", STB_GLOBAL, 0, SHN_UNDEF),
            ],
        );
        fs::write(emit_dir.join("cgu0.rcgu.o"), &cgu_override_a).unwrap();
        let cand_override_a = analyze_with(&base_args);
        assert!(
            cache
                .insert_from_completed_in_cas(
                    &cand_override_a,
                    vec![PrelinkCachedObject {
                        bc_name: "up0.bc".to_string(),
                        obj_digest: compiled_o_digest.clone(),
                        obj_raw_size: compiled_o.len() as u64,
                        dwo: None,
                    }],
                    &dtlto_dir,
                    &cas,
                )
                .unwrap()
        );
        let cgu_override_a_plus_b_leaf = make_elf64_rel(
            &[(".text", 1, &[0xc3], 0, 0)],
            &[
                ("main", STB_GLOBAL, 0, 1),
                ("a_witness", STB_GLOBAL, 0, 1),
                ("up_fn", STB_GLOBAL, 0, SHN_UNDEF),
                ("b_leaf_fn", STB_GLOBAL, 0, SHN_UNDEF),
            ],
        );
        fs::write(emit_dir.join("cgu0.rcgu.o"), &cgu_override_a_plus_b_leaf).unwrap();
        let cand_override_a_plus_b_leaf = analyze_with(&base_args);
        assert_eq!(
            cache
                .lookup_and_pin(&cand_override_a_plus_b_leaf, &cas)
                .err(),
            Some(PrelinkLookupMissReason::InterfaceChanged)
        );

        // 2. `has_symbol_rewriting_flags == true` (`--wrap`) disables guarding completely.
        let mut wrap_args = base_args.clone();
        wrap_args.push("--wrap=a_witness".to_string());
        fs::write(emit_dir.join("cgu0.rcgu.o"), &cgu_base).unwrap();
        let cand_wrap = analyze_with(&wrap_args);
        assert!(cand_wrap.has_symbol_rewriting_flags);
        assert!(
            cache
                .insert_from_completed_in_cas(
                    &cand_wrap,
                    vec![PrelinkCachedObject {
                        bc_name: "up0.bc".to_string(),
                        obj_digest: compiled_o_digest,
                        obj_raw_size: compiled_o.len() as u64,
                        dwo: None,
                    }],
                    &dtlto_dir,
                    &cas,
                )
                .unwrap()
        );
        let wrap_universe = cache.load_universe(&cand_wrap.upstream_key).unwrap();
        assert!(wrap_universe.guarded_members.is_empty());
        for sym in ["a_witness", "b_witness", "b_leaf_fn"] {
            assert!(
                wrap_universe
                    .u_undef_always
                    .binary_search(&sym_name_hash128(sym))
                    .is_ok(),
                "--wrap must spill lazy native def {sym} into u_undef_always"
            );
        }
        fs::write(emit_dir.join("cgu0.rcgu.o"), &cgu_leaf_hit).unwrap();
        let cand_wrap_leaf = analyze_with(&wrap_args);
        assert_eq!(
            cache.lookup_and_pin(&cand_wrap_leaf, &cas).err(),
            Some(PrelinkLookupMissReason::InterfaceChanged)
        );
    }

    #[test]
    fn role_split_universe_v3_codec_roundtrip_and_rejects_corrupt_inputs() {
        let u = RoleSplitUniverse {
            u_undef_always: vec![[1u8; 16], [3u8; 16]],
            u_def: vec![[1u8; 16], [2u8; 16], [4u8; 16]],
            u_comdat: vec![[5u8; 16]],
            guarded_members: vec![
                GuardedExtractedMember {
                    parent_idx: None,
                    require_local_undef: true,
                    trigger_witnesses: vec![[10u8; 16], [11u8; 16]],
                    guarded_undef_hashes: vec![[20u8; 16], [21u8; 16]],
                },
                GuardedExtractedMember {
                    parent_idx: Some(0),
                    require_local_undef: false,
                    trigger_witnesses: vec![[12u8; 16]],
                    guarded_undef_hashes: Vec::new(),
                },
            ],
        };
        let encoded = u.encode_v3();
        assert_eq!(RoleSplitUniverse::decode_v3(&encoded), Some(u.clone()));

        // Stale V1 and V2 magics rejected.
        for stale_magic in [b"SHARDC_PRELINK_U_V1\0", b"SHARDC_PRELINK_U_V2\0"] {
            let mut stale = encoded.clone();
            stale[..PRELINK_UNIVERSE_MAGIC.len()].copy_from_slice(stale_magic);
            assert!(RoleSplitUniverse::decode_v3(&stale).is_none());
        }

        // Trailing bytes rejected.
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(RoleSplitUniverse::decode_v3(&trailing).is_none());

        // Invalid `require_local_undef` byte (`2u8`) rejected.
        let mut bad_req_flag = RoleSplitUniverse {
            guarded_members: vec![GuardedExtractedMember {
                parent_idx: None,
                require_local_undef: false,
                trigger_witnesses: vec![[1u8; 16]],
                guarded_undef_hashes: Vec::new(),
            }],
            ..RoleSplitUniverse::default()
        }
        .encode_v3();
        // Offset: 20 (magic) + 3 * 4 (empty u_* lens) + 4 (m) + 4 (parent_raw) = 40.
        assert_eq!(bad_req_flag[40], 0u8);
        bad_req_flag[40] = 2u8;
        assert!(RoleSplitUniverse::decode_v3(&bad_req_flag).is_none());

        // Unsorted hashes in u_undef_always / u_def / u_comdat / trigger_witnesses / guarded_undef_hashes rejected.
        let unsorted_cases = [
            RoleSplitUniverse {
                u_undef_always: vec![[2u8; 16], [1u8; 16]],
                ..RoleSplitUniverse::default()
            },
            RoleSplitUniverse {
                u_def: vec![[2u8; 16], [1u8; 16]],
                ..RoleSplitUniverse::default()
            },
            RoleSplitUniverse {
                u_comdat: vec![[2u8; 16], [1u8; 16]],
                ..RoleSplitUniverse::default()
            },
            RoleSplitUniverse {
                guarded_members: vec![GuardedExtractedMember {
                    parent_idx: None,
                    require_local_undef: false,
                    trigger_witnesses: vec![[2u8; 16], [1u8; 16]],
                    guarded_undef_hashes: Vec::new(),
                }],
                ..RoleSplitUniverse::default()
            },
            RoleSplitUniverse {
                guarded_members: vec![GuardedExtractedMember {
                    parent_idx: None,
                    require_local_undef: false,
                    trigger_witnesses: vec![[1u8; 16]],
                    guarded_undef_hashes: vec![[2u8; 16], [1u8; 16]],
                }],
                ..RoleSplitUniverse::default()
            },
        ];
        for bad in &unsorted_cases {
            assert!(RoleSplitUniverse::decode_v3(&bad.encode_v3()).is_none());
        }

        // parent_idx >= idx (cycle / forward ref) rejected.
        let bad_parent_self = RoleSplitUniverse {
            guarded_members: vec![GuardedExtractedMember {
                parent_idx: Some(0),
                require_local_undef: false,
                trigger_witnesses: vec![[1u8; 16]],
                guarded_undef_hashes: Vec::new(),
            }],
            ..RoleSplitUniverse::default()
        };
        assert!(RoleSplitUniverse::decode_v3(&bad_parent_self.encode_v3()).is_none());
        let bad_parent_forward = RoleSplitUniverse {
            guarded_members: vec![GuardedExtractedMember {
                parent_idx: Some(1),
                require_local_undef: false,
                trigger_witnesses: vec![[1u8; 16]],
                guarded_undef_hashes: Vec::new(),
            }],
            ..RoleSplitUniverse::default()
        };
        assert!(RoleSplitUniverse::decode_v3(&bad_parent_forward.encode_v3()).is_none());

        // witness_count == 0 and witness_count > MAX_GUARD_WITNESSES rejected.
        let bad_zero_witness = RoleSplitUniverse {
            guarded_members: vec![GuardedExtractedMember {
                parent_idx: None,
                require_local_undef: false,
                trigger_witnesses: Vec::new(),
                guarded_undef_hashes: Vec::new(),
            }],
            ..RoleSplitUniverse::default()
        };
        assert!(RoleSplitUniverse::decode_v3(&bad_zero_witness.encode_v3()).is_none());

        let too_many_witnesses: Vec<[u8; 16]> = (1u8..=(MAX_GUARD_WITNESSES as u8 + 1))
            .map(|i| [i; 16])
            .collect();
        let bad_many_witness = RoleSplitUniverse {
            guarded_members: vec![GuardedExtractedMember {
                parent_idx: None,
                require_local_undef: false,
                trigger_witnesses: too_many_witnesses,
                guarded_undef_hashes: Vec::new(),
            }],
            ..RoleSplitUniverse::default()
        };
        assert!(RoleSplitUniverse::decode_v3(&bad_many_witness.encode_v3()).is_none());

        // Oversized len and truncated 28-byte member (< 29) rejected without OOM.
        let mut oom_hashes = PRELINK_UNIVERSE_MAGIC.to_vec();
        oom_hashes.extend_from_slice(&1_000_000u32.to_le_bytes());
        oom_hashes.extend_from_slice(&[1u8; 16]);
        assert!(RoleSplitUniverse::decode_v3(&oom_hashes).is_none());

        let mut oom_members = PRELINK_UNIVERSE_MAGIC.to_vec();
        oom_members.extend_from_slice(&0u32.to_le_bytes());
        oom_members.extend_from_slice(&0u32.to_le_bytes());
        oom_members.extend_from_slice(&0u32.to_le_bytes());
        oom_members.extend_from_slice(&100_000u32.to_le_bytes());
        oom_members.extend_from_slice(&[0u8; 28]);
        assert!(RoleSplitUniverse::decode_v3(&oom_members).is_none());

        let mut trunc_member = PRELINK_UNIVERSE_MAGIC.to_vec();
        trunc_member.extend_from_slice(&0u32.to_le_bytes());
        trunc_member.extend_from_slice(&0u32.to_le_bytes());
        trunc_member.extend_from_slice(&0u32.to_le_bytes());
        trunc_member.extend_from_slice(&1u32.to_le_bytes());
        trunc_member.extend_from_slice(&[0u8; 28]);
        assert!(RoleSplitUniverse::decode_v3(&trunc_member).is_none());
    }

    #[test]
    fn prelink_lookup_with_diag_reports_added_undef_def_comdat_and_respects_wire_cap() {
        let tmp = tempfile::tempdir().unwrap();
        let cas = CasStore::open(
            tmp.path().join("cas"),
            CasKeyMode::DigestAndExec,
            64 * 1024 * 1024,
        )
        .unwrap();
        let cache = ThinLtoPrelinkCache::open(&tmp.path().join("cas")).unwrap();
        let dtlto_dir = tmp.path().join("dtlto");
        fs::create_dir_all(&dtlto_dir).unwrap();

        let long_undef = "very_long_added_upstream_undef_symbol_name_45";
        assert!(long_undef.len() > MAX_PRELINK_MISS_WIRE_DIAG_BYTES);
        let bc_bytes = make_synthetic_bc_with_irsymtab(
            true,
            &["up_fn", long_undef, "up_def_sym"],
            &["up_comdat"],
        );
        fs::write(dtlto_dir.join("up0.bc"), &bc_bytes).unwrap();

        let obj_bytes = make_elf64_rel(&[(".text", 1, &[0xc3], 0, 0)], &[]);
        let obj_path = tmp.path().join("up0.o");
        fs::write(&obj_path, &obj_bytes).unwrap();
        let obj_digest = blake3::hash(&obj_bytes).to_hex().to_string();
        cas.put_verified_file(&obj_digest, false, &obj_path, Duration::from_secs(3600))
            .unwrap();

        let base_cand = PrelinkCandidate {
            upstream_key: "c".repeat(64),
            local_undef_syms: vec![("up_fn".to_string(), STB_GLOBAL, 0)],
            local_defined_syms: vec![("main".to_string(), STB_GLOBAL, 0, false, 0)],
            local_comdat_groups: vec!["up_comdat".to_string()],
            upstream_files: Vec::new(),
            flag_sym_hashes: Vec::new(),
            unconditional_bc_names: vec!["up0.bc".to_string()],
            all_bc_names: vec!["up0.bc".to_string()],
            local_obj_digests: Vec::new(),
            ephemeral_empty_dirs: Vec::new(),
            split_dwarf_scope_dir: None,
            upstream_items: vec![PrelinkUpstreamItem {
                kind: PrelinkUpstreamItemKind::Bc("up0.bc".to_string()),
                in_start_lib: false,
                whole_archive: false,
                as_needed: false,
            }],
            strong_undef_root_hashes: Vec::new(),
            is_shared: false,
            export_dynamic: false,
            has_symbol_rewriting_flags: false,
        };
        assert!(
            cache
                .insert_from_completed_in_cas(
                    &base_cand,
                    vec![PrelinkCachedObject {
                        bc_name: "up0.bc".to_string(),
                        obj_digest,
                        obj_raw_size: obj_bytes.len() as u64,
                        dwo: None,
                    }],
                    &dtlto_dir,
                    &cas,
                )
                .unwrap()
        );

        // 1. Added `u_undef_always` undef reports `+u1a:` with full sample in `detail` and respects caps.
        let mut cand_add_undef = base_cand.clone();
        cand_add_undef
            .local_undef_syms
            .push((long_undef.to_string(), STB_GLOBAL, 0));
        let (reason, diag) = cache
            .lookup_and_pin_with_diag(&cand_add_undef, &cas)
            .err()
            .expect("added undef must miss");
        assert_eq!(reason, PrelinkLookupMissReason::InterfaceChanged);
        let diag = diag.expect("InterfaceChanged must produce diagnostics");
        assert!(diag.wire_summary.len() <= MAX_PRELINK_MISS_WIRE_DIAG_BYTES);
        assert!(diag.detail.len() <= MAX_PRELINK_MISS_DETAIL_DIAG_BYTES);
        assert!(diag.wire_summary.is_ascii());
        assert!(diag.detail.is_ascii());
        assert!(diag.wire_summary.contains("+u1a:"), "{}", diag.wire_summary);
        assert!(diag.detail.contains("+u1a:"), "{}", diag.detail);
        assert!(diag.detail.contains(long_undef), "{}", diag.detail);

        // 2. Added `u_def` local def reports `+d` in both `wire_summary` and `detail`.
        let mut cand_add_def = base_cand.clone();
        cand_add_def
            .local_defined_syms
            .push(("up_def_sym".to_string(), STB_GLOBAL, 0, false, 0));
        let (reason, diag) = cache
            .lookup_and_pin_with_diag(&cand_add_def, &cas)
            .err()
            .expect("added def must miss");
        assert_eq!(reason, PrelinkLookupMissReason::InterfaceChanged);
        let diag = diag.expect("InterfaceChanged must produce diagnostics");
        assert!(diag.wire_summary.len() <= MAX_PRELINK_MISS_WIRE_DIAG_BYTES);
        assert!(diag.detail.len() <= MAX_PRELINK_MISS_DETAIL_DIAG_BYTES);
        assert!(diag.wire_summary.contains("+d1:"), "{}", diag.wire_summary);
        assert!(diag.detail.contains("+d1:up_def_sym"), "{}", diag.detail);

        // 3. Removed COMDAT group reports `-c` (non-zero).
        let mut cand_rem_comdat = base_cand.clone();
        cand_rem_comdat.local_comdat_groups.clear();
        let (reason, diag) = cache
            .lookup_and_pin_with_diag(&cand_rem_comdat, &cas)
            .err()
            .expect("removed comdat must miss");
        assert_eq!(reason, PrelinkLookupMissReason::InterfaceChanged);
        let diag = diag.expect("InterfaceChanged must produce diagnostics");
        assert!(diag.wire_summary.len() <= MAX_PRELINK_MISS_WIRE_DIAG_BYTES);
        assert!(diag.wire_summary.contains("-c1"), "{}", diag.wire_summary);
        assert!(diag.detail.contains("-c1"), "{}", diag.detail);

        // 4. Freshly opened cache (empty RAM `interface_snapshots`) still reports `g...` + counts.
        let reopened = ThinLtoPrelinkCache::open(&tmp.path().join("cas")).unwrap();
        let (reason, diag) = reopened
            .lookup_and_pin_with_diag(&cand_add_undef, &cas)
            .err()
            .expect("reopened cache must miss");
        assert_eq!(reason, PrelinkLookupMissReason::InterfaceChanged);
        let diag = diag.expect("freshly opened cache must still produce diagnostics");
        assert!(diag.wire_summary.len() <= MAX_PRELINK_MISS_WIRE_DIAG_BYTES);
        assert!(diag.wire_summary.starts_with('g'), "{}", diag.wire_summary);
        assert!(diag.wire_summary.contains(",u"), "{}", diag.wire_summary);
        assert!(diag.wire_summary.contains(",d"), "{}", diag.wire_summary);
        assert!(diag.wire_summary.contains(",c"), "{}", diag.wire_summary);
        assert!(diag.detail.starts_with('g'), "{}", diag.detail);
    }

    #[test]
    fn prelink_v9_seeds_start_lib_bc_chain_from_local_undef_compacts_dead_anchors_and_falls_back() {
        let tmp = tempfile::tempdir().unwrap();
        let job_dir = tmp.path().join("job");
        let emit_dir = job_dir.join("emit");
        let deps_dir = job_dir.join("deps");
        let dtlto_dir = job_dir.join("dtlto");
        fs::create_dir_all(&emit_dir).unwrap();
        fs::create_dir_all(&deps_dir).unwrap();
        fs::create_dir_all(&dtlto_dir).unwrap();

        let cas = CasStore::open(
            tmp.path().join("cas"),
            CasKeyMode::DigestAndExec,
            64 * 1024 * 1024,
        )
        .unwrap();
        let cache = ThinLtoPrelinkCache::open(&tmp.path().join("cas")).unwrap();
        let lld_bin = tmp.path().join("rust-lld");
        fs::write(&lld_bin, b"lld").unwrap();

        let dead_anchor_bc = make_synthetic_bc_with_irsymtab_flags(
            true,
            &[
                ("dead_entry", IRSYMTAB_FB_GLOBAL),
                (
                    "dead_unresolved_ref",
                    IRSYMTAB_FB_UNDEFINED | IRSYMTAB_FB_GLOBAL,
                ),
            ],
            &[],
        );
        let dead_anchor_digest = blake3::hash(&dead_anchor_bc).to_hex().to_string();
        fs::write(dtlto_dir.join("dead_anchor.bc"), &dead_anchor_bc).unwrap();

        let up_lib_bc = make_synthetic_bc_with_irsymtab_flags(
            true,
            &[
                ("lib_entry", IRSYMTAB_FB_GLOBAL),
                (
                    "std_witness_fn",
                    IRSYMTAB_FB_UNDEFINED | IRSYMTAB_FB_GLOBAL,
                ),
            ],
            &[],
        );
        let up_lib_digest = blake3::hash(&up_lib_bc).to_hex().to_string();
        fs::write(dtlto_dir.join("up_lib.bc"), &up_lib_bc).unwrap();

        let mut staged_bc = HashMap::new();
        staged_bc.insert(
            "dead_anchor.bc".to_string(),
            (dead_anchor_digest, dead_anchor_bc.len() as u64),
        );
        staged_bc.insert(
            "up_lib.bc".to_string(),
            (up_lib_digest, up_lib_bc.len() as u64),
        );

        let std_member_o = make_elf64_rel(
            &[(".text", 1, &[0xc3], 0, 0)],
            &[
                ("std_witness_fn", STB_GLOBAL, 0, 1),
                ("std_env_args", STB_GLOBAL, 0, 1),
            ],
        );
        fs::write(
            deps_dir.join("libstd_mock.rlib"),
            make_ar_with_sysv32_symtab(&[(
                "std_member.o/",
                &std_member_o,
                &["std_witness_fn", "std_env_args"],
            )]),
        )
        .unwrap();

        let compiled_o = make_elf64_rel(
            &[(".text", 1, &[0x90, 0xc3], 0, 0)],
            &[("lib_entry", STB_GLOBAL, 0, 1)],
        );
        let compiled_o_path = tmp.path().join("up_lib.o");
        fs::write(&compiled_o_path, &compiled_o).unwrap();
        let compiled_o_digest = blake3::hash(&compiled_o).to_hex().to_string();
        cas.put_verified_file(
            &compiled_o_digest,
            false,
            &compiled_o_path,
            Duration::from_secs(3600),
        )
        .unwrap();

        let roots = HostStagePathRoots {
            job_dir: job_dir.clone(),
            rustc_sysroot: tmp.path().join("rustc_sysroot"),
            canonical_ws_rel_dir: None,
            real_manifest_dir_mount: None,
            real_out_dir_mount: None,
        };
        let args = vec![
            "/__shardc__/emit/cgu0.rcgu.o".to_string(),
            "--start-lib".to_string(),
            "/__shardc__/dtlto/dead_anchor.bc".to_string(),
            "/__shardc__/dtlto/up_lib.bc".to_string(),
            "--end-lib".to_string(),
            "/__shardc__/deps/libstd_mock.rlib".to_string(),
        ];
        let analyze = || {
            analyze_prelink_candidate(
                &args,
                "/__shardc__/emit",
                "/__shardc__/dtlto",
                &dtlto_dir,
                23,
                "x86_64-unknown-linux-gnu",
                "tenant-v9",
                &lld_bin,
                &roots,
                &HashMap::new(),
                &staged_bc,
                &cache,
                None,
            )
            .expect("candidate analysis must succeed")
        };

        // 1. Insert with local `.o` #1 (`STB_GLOBAL` undefs `dead_entry` and `lib_entry`).
        let cgu_1 = make_elf64_rel(
            &[(".text", 1, &[0xc3], 0, 0)],
            &[
                ("main", STB_GLOBAL, 0, 1),
                ("dead_entry", STB_GLOBAL, 0, SHN_UNDEF),
                ("lib_entry", STB_GLOBAL, 0, SHN_UNDEF),
            ],
        );
        fs::write(emit_dir.join("cgu0.rcgu.o"), &cgu_1).unwrap();
        let cand_1 = analyze();
        assert!(cand_1.unconditional_bc_names.is_empty());
        assert!(
            cache
                .insert_from_completed_in_cas(
                    &cand_1,
                    vec![PrelinkCachedObject {
                        bc_name: "up_lib.bc".to_string(),
                        obj_digest: compiled_o_digest,
                        obj_raw_size: compiled_o.len() as u64,
                        dwo: None,
                    }],
                    &dtlto_dir,
                    &cas,
                )
                .unwrap()
        );

        let universe = cache.load_universe(&cand_1.upstream_key).unwrap();
        assert_eq!(
            universe.guarded_members.len(),
            2,
            "dead_anchor.bc must be compacted out, leaving [up_lib.bc, libstd_mock.rlib]"
        );
        assert_eq!(universe.guarded_members[0].parent_idx, None);
        assert!(universe.guarded_members[0].require_local_undef);
        assert_eq!(
            universe.guarded_members[0].trigger_witnesses,
            vec![sym_name_hash128("lib_entry")]
        );
        assert!(universe.guarded_members[0].guarded_undef_hashes.is_empty());

        assert_eq!(universe.guarded_members[1].parent_idx, Some(0));
        assert!(!universe.guarded_members[1].require_local_undef);
        assert_eq!(
            universe.guarded_members[1].trigger_witnesses,
            vec![sym_name_hash128("std_witness_fn")]
        );

        // 2. Query with local `.o` #2 (adds `STV_DEFAULT` undef `std_env_args`) -> HIT!
        let cgu_2 = make_elf64_rel(
            &[(".text", 1, &[0x90; 4096], 0, 0)],
            &[
                ("main", STB_GLOBAL, 0, 1),
                ("dead_entry", STB_GLOBAL, 0, SHN_UNDEF),
                ("lib_entry", STB_GLOBAL, 0, SHN_UNDEF),
                ("std_env_args", STB_GLOBAL, 0, SHN_UNDEF),
            ],
        );
        fs::write(emit_dir.join("cgu0.rcgu.o"), &cgu_2).unwrap();
        let cand_2 = analyze();
        assert!(cache.lookup_and_pin(&cand_2, &cas).is_ok());

        // 3. Query with local `.o` #3 (drops `lib_entry` OR weakens `lib_entry` to `STB_WEAK`)
        //    -> `proven == 0` and activates `fallback_guarded` (tagging `std_env_args` with `'f'`).
        let cgu_3_weak = make_elf64_rel(
            &[(".text", 1, &[0xc3], 0, 0)],
            &[
                ("main", STB_GLOBAL, 0, 1),
                ("dead_entry", STB_GLOBAL, 0, SHN_UNDEF),
                ("lib_entry", STB_WEAK, 0, SHN_UNDEF),
                ("std_env_args", STB_GLOBAL, 0, SHN_UNDEF),
            ],
        );
        fs::write(emit_dir.join("cgu0.rcgu.o"), &cgu_3_weak).unwrap();
        let cand_3_weak = analyze();
        let (_digest_weak, snap_weak, proven_weak, total_weak) =
            compute_interface_digest_and_snapshot(
                &cand_3_weak.local_undef_syms,
                &cand_3_weak.local_defined_syms,
                &cand_3_weak.local_comdat_groups,
                &universe,
            );
        assert_eq!(proven_weak, 0);
        assert_eq!(total_weak, 2);
        assert!(
            snap_weak
                .undef_syms
                .contains(&("std_env_args".to_string(), 'f'))
        );

        let cgu_3_drop = make_elf64_rel(
            &[(".text", 1, &[0xc3], 0, 0)],
            &[
                ("main", STB_GLOBAL, 0, 1),
                ("dead_entry", STB_GLOBAL, 0, SHN_UNDEF),
                ("std_env_args", STB_GLOBAL, 0, SHN_UNDEF),
            ],
        );
        fs::write(emit_dir.join("cgu0.rcgu.o"), &cgu_3_drop).unwrap();
        let cand_3_drop = analyze();
        let (_digest_drop, snap_drop, proven_drop, total_drop) =
            compute_interface_digest_and_snapshot(
                &cand_3_drop.local_undef_syms,
                &cand_3_drop.local_defined_syms,
                &cand_3_drop.local_comdat_groups,
                &universe,
            );
        assert_eq!(proven_drop, 0);
        assert_eq!(total_drop, 2);
        assert!(
            snap_drop
                .undef_syms
                .contains(&("std_env_args".to_string(), 'f'))
        );
        assert_eq!(
            cache.lookup_and_pin(&cand_3_drop, &cas).err(),
            Some(PrelinkLookupMissReason::InterfaceChanged)
        );
    }
}
