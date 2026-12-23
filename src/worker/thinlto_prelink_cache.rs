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

const PRELINK_CACHE_SCHEMA_VERSION: &str = "thinlto_prelink_v6";
const PRELINK_CACHE_DIR_NAME: &str = "thinlto_prelink";
const MAX_PRELINK_CACHE_ENTRIES: usize = 32;
const MAX_ELF_SECTION_TABLE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_ELF_SYMTAB_BYTES: u64 = 256 * 1024 * 1024;
const MAX_LINKER_SCRIPT_BYTES: u64 = 64 * 1024;
const MAX_LINKER_SCRIPT_DEPTH: usize = 4;
const MAX_LINKER_SCRIPT_VISITS: usize = 64;
const MAX_BITCODE_ABBREVS: usize = 65_536;
const MAX_BITCODE_ABBREV_OPS: usize = 65_536;
const PRELINK_CAS_PIN_GRACE: Duration = Duration::from_secs(3600);
const PRELINK_PARALLEL_THREADS: usize = 8;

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
const STV_DEFAULT: u8 = 0;
const STV_HIDDEN: u8 = 2;

#[cfg_attr(not(test), allow(dead_code))]
const LLVM_BITCODE_STRTAB_BLOCK_ID: u64 = 23;
#[cfg_attr(not(test), allow(dead_code))]
const LLVM_BITCODE_SYMTAB_BLOCK_ID: u64 = 25;
#[cfg_attr(not(test), allow(dead_code))]
const LLVM_SYMTAB_BLOB_CODE: u64 = 1;
#[cfg_attr(not(test), allow(dead_code))]
const LLVM_STRTAB_BLOB_CODE: u64 = 1;
#[cfg_attr(not(test), allow(dead_code))]
const LLVM_IRSYMTAB_HEADER_BYTES: usize = 76;
#[cfg_attr(not(test), allow(dead_code))]
const LLVM_IRSYMTAB_COMDAT_ENTRY_BYTES: usize = 12; // Name(u32, u32), SelectionKind(u32)
#[cfg_attr(not(test), allow(dead_code))]
const LLVM_IRSYMTAB_SYMBOL_ENTRY_BYTES: usize = 24; // Name(u32, u32), IRName(u32, u32), ComdatIdx(u32), Flags(u32)
#[cfg_attr(not(test), allow(dead_code))]
const MAX_BC_STRTAB_BYTES: usize = 256 * 1024 * 1024;
#[cfg_attr(not(test), allow(dead_code))]
const MAX_BC_SYMTAB_BYTES: usize = 128 * 1024 * 1024;
#[cfg_attr(not(test), allow(dead_code))]
const SHT_DYNSYM: u32 = 11;
const SHT_GROUP: u32 = 17;
#[cfg_attr(not(test), allow(dead_code))]
const ET_DYN: u16 = 3;
#[cfg_attr(not(test), allow(dead_code))]
const SHF_COMPRESSED: u64 = 0x800;
const STT_SECTION: u8 = 3;

/// Returns `true` for LLVM crate-local ThinLTO promoted internal symbols
/// (`<name>.llvm.<canonical-u64-module-hash>`, `STB_GLOBAL`, `STV_HIDDEN`).
/// Upstream pre-ThinLTO `.rlib` bitcode modules never reference a downstream binary crate's
/// crate-local ThinLTO module hash (and `insert_from_completed_in_cas` verifies no staged `.bc`
/// contains `.llvm.<digit>`), so ignoring these private intra-crate definitions (and dropping
/// intra-run `UND` references satisfied by them) prevents spurious `static_key` misses on
/// 1-line edits to multi-CGU `lto=thin` binaries.
fn parse_llvm_thinlto_promoted_local_hash(name: &str) -> Option<u64> {
    let (prefix, hash_str) = name.rsplit_once(".llvm.")?;
    if prefix.is_empty()
        || hash_str.is_empty()
        || (hash_str != "0" && hash_str.starts_with('0'))
        || !hash_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    hash_str.parse::<u64>().ok()
}

fn is_llvm_thinlto_promoted_local_def(name: &str, binding: u8, visibility: u8) -> bool {
    binding == STB_GLOBAL
        && visibility == STV_HIDDEN
        && parse_llvm_thinlto_promoted_local_hash(name).is_some()
}

fn bytes_contain_llvm_promoted_suffix(bytes: &[u8]) -> bool {
    const NEEDLE: &[u8] = b".llvm.";
    bytes.len() >= NEEDLE.len() + 1
        && bytes
            .windows(NEEDLE.len() + 1)
            .any(|w| &w[..NEEDLE.len()] == NEEDLE && w[NEEDLE.len()].is_ascii_digit())
}

struct PromotedSuffixScanner {
    tail: [u8; 6],
    len: usize,
    matched: bool,
}

impl PromotedSuffixScanner {
    fn new() -> Self {
        Self {
            tail: [0u8; 6],
            len: 0,
            matched: false,
        }
    }

    fn reset(&mut self) {
        self.len = 0;
    }

    fn push_byte(&mut self, b: u8) {
        if self.matched {
            return;
        }
        if self.len == 6 && self.tail == *b".llvm." && b.is_ascii_digit() {
            self.matched = true;
            return;
        }
        if self.len < 6 {
            self.tail[self.len] = b;
            self.len += 1;
        } else {
            self.tail.copy_within(1..6, 0);
            self.tail[5] = b;
        }
    }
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

fn collect_llvm_promoted_hashes_from_slice(
    window: &[u8],
    is_eof: bool,
    out: &mut HashSet<u64>,
) {
    const NEEDLE: &[u8] = b".llvm.";
    let mut pos = 0usize;
    while pos + NEEDLE.len() < window.len() {
        let Some(rel) = window[pos..]
            .windows(NEEDLE.len())
            .position(|w| w == NEEDLE)
        else {
            break;
        };
        let match_start = pos + rel;
        let digits_start = match_start + NEEDLE.len();
        let mut digits_end = digits_start;
        while digits_end < window.len() && window[digits_end].is_ascii_digit() {
            digits_end += 1;
        }
        // If digits run right up to the end of a non-EOF chunk and fit within the 32-byte overlap
        // window, defer to the next chunk so we never parse a truncated prefix of a longer number.
        if digits_end == window.len() && !is_eof && (digits_end - digits_start) <= 20 {
            break;
        }
        let digits = &window[digits_start..digits_end];
        if !digits.is_empty()
            && digits.len() <= 20
            && (digits == b"0" || digits[0] != b'0')
            && let Ok(s) = std::str::from_utf8(digits)
            && let Ok(val) = s.parse::<u64>()
        {
            out.insert(val);
        }
        pos = match_start + 1;
    }
}

fn scan_opened_file_llvm_promoted_hashes(file: &mut File) -> Option<Vec<u64>> {
    const BUF_SIZE: usize = 64 * 1024;
    const OVERLAP: usize = 32;
    file.seek(SeekFrom::Start(0)).ok()?;
    let mut hashes: HashSet<u64> = HashSet::new();
    let mut scratch = vec![0u8; OVERLAP + BUF_SIZE];
    let mut prev_tail = [0u8; OVERLAP];
    let mut prev_len = 0usize;
    loop {
        scratch[..prev_len].copy_from_slice(&prev_tail[..prev_len]);
        let mut filled = 0usize;
        let mut hit_eof = false;
        while filled < BUF_SIZE {
            match file.read(&mut scratch[prev_len + filled..prev_len + BUF_SIZE]) {
                Ok(0) => {
                    hit_eof = true;
                    break;
                }
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return None,
            }
        }
        let window_len = prev_len + filled;
        if window_len > 0 {
            let window = &scratch[..window_len];
            collect_llvm_promoted_hashes_from_slice(window, hit_eof, &mut hashes);
            let keep = window_len.min(OVERLAP);
            prev_tail[..keep].copy_from_slice(&window[window_len - keep..]);
            prev_len = keep;
        }
        if hit_eof {
            break;
        }
    }
    let mut out: Vec<u64> = hashes.into_iter().collect();
    out.sort_unstable();
    Some(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfRelSymbols {
    /// Sorted, deduplicated `(name, binding, visibility)` for `STB_GLOBAL | STB_WEAK | STB_GNU_UNIQUE` undefined symbols.
    pub undef_syms: Vec<(String, u8, u8)>,
    /// Sorted, deduplicated `(name, binding, visibility, is_common)` for `STB_GLOBAL | STB_WEAK | STB_GNU_UNIQUE` defined symbols.
    pub defined_syms: Vec<(String, u8, u8, bool)>,
    /// 128-bit BLAKE3 hashes of all non-empty symbol names in `.symtab` (including `STB_LOCAL`).
    pub all_sym_hashes: Vec<[u8; 16]>,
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

#[cfg_attr(not(test), allow(dead_code))]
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

#[cfg_attr(not(test), allow(dead_code))]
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
    let mut defined_syms: Vec<(String, u8, u8, bool)> = Vec::new();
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
            if binding == STB_LOCAL
                || !matches!(binding, STB_GLOBAL | STB_WEAK | STB_GNU_UNIQUE)
            {
                continue;
            }
            let visibility = st_other & 0x3;
            if st_shndx == SHN_UNDEF {
                undef_syms.push((name.to_string(), binding, visibility));
            } else {
                let is_common = st_shndx == SHN_COMMON;
                defined_syms.push((name.to_string(), binding, visibility, is_common));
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
        let Some((sig_name, binding, visibility)) =
            resolve_sht_group_signature(&elf, &shstrtab, &symtabs, hdr)
        else {
            return Ok(None);
        };
        if binding == STB_LOCAL && !sig_name.is_empty() {
            defined_syms.push((sig_name.to_string(), STB_LOCAL, visibility, false));
            if collect_all_hashes {
                all_sym_hashes.push(sym_name_hash128(sig_name));
            }
        }
    }

    undef_syms.sort_unstable();
    undef_syms.dedup();
    defined_syms.sort_unstable();
    defined_syms.dedup();
    if collect_all_hashes {
        all_sym_hashes.sort_unstable();
        all_sym_hashes.dedup();
    }

    Ok(Some(ElfRelSymbols {
        undef_syms,
        defined_syms,
        all_sym_hashes,
    }))
}

#[cfg_attr(not(test), allow(dead_code))]
fn extract_upstream_elf_sym_hashes(
    file: &mut File,
    base_off: u64,
    slice_len: u64,
) -> std::io::Result<Option<Vec<[u8; 16]>>> {
    let Some(elf) = Elf64Headers::parse(file, base_off, slice_len)? else {
        return Ok(None);
    };
    let mut out: Vec<[u8; 16]> = Vec::new();
    match elf.e_type {
        ET_REL => {
            let Some(shstrtab) = elf.read_shstrtab(file, base_off, slice_len)? else {
                return Ok(None);
            };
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
                    let Some(bc_syms) = bc_res.sym_hashes else {
                        return Ok(None);
                    };
                    out.extend(bc_syms);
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
                        push_sym_and_base_hash(&mut out, name);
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
                    push_sym_and_base_hash(&mut out, sig_name);
                }
            }
            Ok(Some(out))
        }
        ET_DYN => {
            let mut saw_dynsym = false;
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
                        push_sym_and_base_hash(&mut out, name);
                    }
                }
            }
            if !saw_dynsym {
                return Ok(None);
            }
            Ok(Some(out))
        }
        _ => Ok(None),
    }
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn extract_upstream_file_sym_hashes(
    path: &Path,
) -> anyhow::Result<Option<Vec<[u8; 16]>>> {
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

    let mut out: Vec<[u8; 16]> = if head[0..4] == ELF_MAGIC {
        let Some(syms) = extract_upstream_elf_sym_hashes(&mut file, 0, file_len)? else {
            return Ok(None);
        };
        syms
    } else if head[0..4] == LLVM_BC_MAGIC || head[0..4] == BITCODE_WRAPPER_MAGIC {
        let res = scan_bc_summary_and_irsymtab(&mut file, 0, file_len);
        let Some(syms) = res.sym_hashes else {
            return Ok(None);
        };
        syms
    } else if head_len == 8 && head == AR_MAGIC {
        let mut ar_syms: Vec<[u8; 16]> = Vec::new();
        let scan_res = crate::worker::rlib_unpack::scan_ar_members(
            &mut file,
            file_len,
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
                    let Some(syms) = extract_upstream_elf_sym_hashes(
                        reader,
                        span.payload_offset,
                        span.payload_len,
                    )?
                    else {
                        return Err(crate::worker::rlib_unpack::ArScanError::InvalidFormat(
                            format!("malformed ELF archive member {}", span.name),
                        ));
                    };
                    ar_syms.extend(syms);
                } else if m_magic == LLVM_BC_MAGIC || m_magic == BITCODE_WRAPPER_MAGIC {
                    let bc_res = scan_bc_summary_and_irsymtab(
                        &mut *reader,
                        span.payload_offset,
                        span.payload_len,
                    );
                    let Some(syms) = bc_res.sym_hashes else {
                        return Err(crate::worker::rlib_unpack::ArScanError::InvalidFormat(
                            format!("malformed bitcode archive member {}", span.name),
                        ));
                    };
                    ar_syms.extend(syms);
                } else {
                    return Err(crate::worker::rlib_unpack::ArScanError::InvalidFormat(
                        format!("unknown archive member magic in {}", span.name),
                    ));
                }
                Ok(())
            },
        );
        match scan_res {
            Ok(()) => ar_syms,
            Err(
                crate::worker::rlib_unpack::ArScanError::ThinArchive
                | crate::worker::rlib_unpack::ArScanError::InvalidFormat(_),
            ) => return Ok(None),
            Err(crate::worker::rlib_unpack::ArScanError::Io(e)) => return Err(e.into()),
        }
    } else {
        return Ok(None);
    };

    out.sort_unstable();
    out.dedup();
    Ok(Some(out))
}

#[derive(Debug, Clone)]
pub struct PrelinkCandidate {
    /// Sound key hashing toolchain, tenant_id, linker flags, all upstream `.bc`/`.rlib`/`.a`/`.so`/
    /// resolved `-l` digests, AND both `local_undef_syms` and `local_defined_syms` of every
    /// writable local `.o` (excluding single-run crate-local ThinLTO `.llvm.<u64>` hidden
    /// globals not referenced by linker flags or upstream `.bc` modules).
    pub static_key: String,
    /// Staged `.bc` basenames appearing outside `--start-lib ... --end-lib` (must all be compiled
    /// via DTLTO `Distribute` for the link to be eligible for prelink caching).
    pub unconditional_bc_names: Vec<String>,
    /// All staged `.bc` basenames referenced by the link (used to verify ThinLTO summary presence
    /// on populate so RegularLTO `.bc` modules compiled in-process by `rust-lld` are never dropped).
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
    static_key: String,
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

#[derive(Debug, Default)]
struct PrelinkCacheInner {
    entries: HashMap<String, Arc<PersistedPrelinkEntry>>,
    lru: VecDeque<String>,
    /// Stat-keyed digest cache for persistent immutable read-only files not in `input_rlib_digests`
    /// (e.g., rustc sysroot `.rlib`s, host system libs). Keyed by `(path, dev, ino, ctime, ctime_nsec, mtime, mtime_nsec, len)`.
    immutable_file_digests: HashMap<(PathBuf, u64, u64, i64, i64, i64, i64, u64), String>,
    /// Content-digest-keyed cache of all canonical `<u64>` hashes appearing after `.llvm.` in
    /// immutable read-only native inputs (`.o`, `.a`, `.rlib`, `.so`, `staged_native/*.o`).
    digest_llvm_hashes: HashMap<String, Arc<Vec<u64>>>,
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

        // Seed LRU from existing `.json.zst` files sorted oldest -> newest and prune excess/stale
        // files across worker restarts.
        let mut disk_entries: Vec<((i64, i64), String, PathBuf)> = Vec::new();
        if let Ok(rd) = fs::read_dir(&dir) {
            for ent in rd.flatten() {
                let path = ent.path();
                let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                let Some(stem) = fname.strip_suffix(".json.zst") else {
                    continue;
                };
                if let Ok(meta) = fs::symlink_metadata(&path)
                    && meta.file_type().is_file()
                {
                    disk_entries.push(((meta.mtime(), meta.mtime_nsec()), stem.to_string(), path));
                }
            }
        }
        disk_entries.sort_by(|a, b| a.0.cmp(&b.0));

        let mut inner = PrelinkCacheInner::default();
        let excess = disk_entries.len().saturating_sub(MAX_PRELINK_CACHE_ENTRIES);
        for (_, _, stale_path) in disk_entries.iter().take(excess) {
            let _ = fs::remove_file(stale_path);
        }
        for (_, stem, _) in disk_entries.into_iter().skip(excess) {
            inner.lru.push_back(stem);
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

    fn collect_llvm_hashes_for_opened_file(
        &self,
        digest: &str,
        file: &mut File,
        ro_hashes: &mut HashSet<u64>,
    ) -> Option<()> {
        if let Some(cached) = self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .digest_llvm_hashes
            .get(digest)
            .cloned()
        {
            ro_hashes.extend(cached.iter().copied());
            return Some(());
        }
        let scanned = scan_opened_file_llvm_promoted_hashes(file)?;
        ro_hashes.extend(scanned.iter().copied());
        let arc = Arc::new(scanned);
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.digest_llvm_hashes.len() >= 8192 {
            guard.digest_llvm_hashes.clear();
        }
        guard.digest_llvm_hashes.insert(digest.to_string(), arc);
        Some(())
    }

    fn entry_disk_path(&self, static_key: &str) -> PathBuf {
        self.dir.join(format!("{static_key}.json.zst"))
    }

    fn load_entry(&self, static_key: &str) -> Option<Arc<PersistedPrelinkEntry>> {
        {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = guard.entries.get(static_key).cloned() {
                if let Some(pos) = guard.lru.iter().position(|k| k == static_key) {
                    guard.lru.remove(pos);
                }
                guard.lru.push_back(static_key.to_string());
                return Some(entry);
            }
        }

        let path = self.entry_disk_path(static_key);
        let compressed = fs::read(&path).ok()?;
        let raw = zstd::stream::decode_all(compressed.as_slice()).ok()?;
        let parsed: PersistedPrelinkEntry = match serde_json::from_slice(&raw) {
            Ok(p) => p,
            Err(_) => {
                let _ = fs::remove_file(&path);
                return None;
            }
        };
        if parsed.schema != PRELINK_CACHE_SCHEMA_VERSION || parsed.static_key != static_key {
            let _ = fs::remove_file(&path);
            return None;
        }
        let arc = Arc::new(parsed);
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.entries.insert(static_key.to_string(), Arc::clone(&arc));
        if let Some(pos) = guard.lru.iter().position(|k| k == static_key) {
            guard.lru.remove(pos);
        }
        guard.lru.push_back(static_key.to_string());
        while guard.lru.len() > MAX_PRELINK_CACHE_ENTRIES {
            if let Some(evicted) = guard.lru.pop_front() {
                guard.entries.remove(&evicted);
                let _ = fs::remove_file(self.entry_disk_path(&evicted));
            }
        }
        Some(arc)
    }

    /// Checks whether `candidate` soundly hits the pre-link cache (exact `static_key` match,
    /// including exact `O_local` defined + undefined symbol sets) and pins every cached ThinLTO
    /// native `.o` in `cas`. Returns `None` on miss or if any `.o` has been evicted from `cas`.
    /// Never probes local worker `cas` for `.dwo` blobs.
    pub fn lookup_and_pin(
        &self,
        candidate: &PrelinkCandidate,
        cas: &Arc<CasStore>,
    ) -> Option<PrelinkHit> {
        let entry = self.load_entry(&candidate.static_key)?;
        if !validate_prelink_entries(&entry.entries, candidate.split_dwarf_scope_dir.as_deref()) {
            {
                let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                guard.entries.remove(&candidate.static_key);
                guard.lru.retain(|k| k != &candidate.static_key);
            }
            let _ = fs::remove_file(self.entry_disk_path(&candidate.static_key));
            return None;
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
                Err(_) => return None,
            }
        }

        Some(PrelinkHit {
            entries: entry.entries.clone(),
            cas_pins,
        })
    }

    /// Persists a verified DTLTO pre-link result (after `Distribute` + `rust-lld` succeeded).
    /// Fails closed (returns `Ok(false)`) if `entries` fails validation, any unconditional `.bc`
    /// was absent from `entries`, or if any staged `.bc` lacks a ThinLTO summary block (RegularLTO
    /// `.bc` compiled in-process by `rust-lld` would otherwise be dropped on a cache hit).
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

        // Verify EVERY staged `.bc` (both compiled via Distribute and skipped lazy members)
        // contains only ThinLTO summary modules and NO FullLTO/RegularLTO modules. This catches
        // split-LTO-unit/hybrid `.bc` files that emit both a ThinLTO module (compiled via
        // Distribute) and a RegularLTO module (compiled in-process by rust-lld).
        // `bc_file_has_thinlto_summary` seeks over large subblocks with a 64 KiB buffer, so
        // checking all staged `.bc` files takes ~milliseconds and < 1 MiB RSS.
        let all_bc_paths: Vec<PathBuf> = candidate
            .all_bc_names
            .iter()
            .map(|name| dtlto_host_dir.join(name))
            .collect();
        if !all_bc_paths.is_empty() {
            let num_threads = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
                .min(PRELINK_PARALLEL_THREADS)
                .min(all_bc_paths.len())
                .max(1);
            let chunk_size = all_bc_paths.len().div_ceil(num_threads);
            let all_thinlto = std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(num_threads);
                for chunk in all_bc_paths.chunks(chunk_size) {
                    handles.push(scope.spawn(move || {
                        chunk.iter().all(|p| bc_file_has_thinlto_summary(p))
                    }));
                }
                handles
                    .into_iter()
                    .all(|h| h.join().unwrap_or(false))
            });
            if !all_thinlto {
                tracing::debug!(
                    "skipping prelink cache insert: staged .bc lacks ThinLTO summary or contains RegularLTO module"
                );
                return Ok(false);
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

        let entry = Arc::new(PersistedPrelinkEntry {
            schema: PRELINK_CACHE_SCHEMA_VERSION.to_string(),
            static_key: candidate.static_key.clone(),
            entries,
        });

        let json_bytes = serde_json::to_vec(entry.as_ref())?;
        let compressed = zstd::bulk::compress(&json_bytes, 1)?;
        let final_path = self.entry_disk_path(&candidate.static_key);
        let mut tmp = tempfile::NamedTempFile::new_in(&self.dir)?;
        tmp.write_all(&compressed)?;
        tmp.flush()?;
        tmp.persist(&final_path).map_err(|e| e.error)?;

        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .entries
            .insert(candidate.static_key.clone(), Arc::clone(&entry));
        if let Some(pos) = guard.lru.iter().position(|k| k == &candidate.static_key) {
            guard.lru.remove(pos);
        }
        guard.lru.push_back(candidate.static_key.clone());
        while guard.lru.len() > MAX_PRELINK_CACHE_ENTRIES {
            if let Some(evicted) = guard.lru.pop_front() {
                guard.entries.remove(&evicted);
                let _ = fs::remove_file(self.entry_disk_path(&evicted));
            }
        }
        Ok(true)
    }
}

/// Minimal streaming/seeking LLVM bitstream reader verifying that every `MODULE_BLOCK` (ID 8)
/// in a `.bc` stream contains a ThinLTO `GLOBALVAL_SUMMARY_BLOCK` (block ID 20) and does NOT
/// contain a `FULL_LTO_GLOBALVAL_SUMMARY_BLOCK` (block ID 24). Fails closed (`false`) on any
/// parse error, truncation, or unknown encoding.
#[cfg(test)]
pub(crate) fn bc_bytes_have_thinlto_summary(raw: &[u8]) -> bool {
    let len = raw.len() as u64;
    bc_reader_has_thinlto_summary(std::io::Cursor::new(raw), len)
}

fn bc_file_has_thinlto_summary(path: &Path) -> bool {
    let Ok(file) = File::open(path) else {
        return false;
    };
    let Ok(meta) = file.metadata() else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    bc_reader_has_thinlto_summary(file, meta.len())
}

fn bc_reader_has_thinlto_summary<R: Read + Seek>(mut src: R, total_len: u64) -> bool {
    const BITCODE_WRAPPER_MAGIC: [u8; 4] = [0xde, 0xc0, 0x17, 0x0b];
    const LLVM_BC_MAGIC: [u8; 4] = *b"BC\xc0\xde";
    const MODULE_BLOCK_ID: u64 = 8;
    const VALUE_SYMTAB_BLOCK_ID: u64 = 14;
    const GLOBALVAL_SUMMARY_BLOCK_ID: u64 = 20;
    const STRTAB_BLOCK_ID: u64 = 23;
    const FULLLTO_GLOBALVAL_SUMMARY_BLOCK_ID: u64 = 24;
    const MODULE_CODE_ASM: u64 = 4;
    const BUF_SIZE: usize = 64 * 1024;

    if total_len < 4 {
        return false;
    }
    let mut head = [0u8; 20];
    let head_read = (total_len.min(20)) as usize;
    if src.read_exact(&mut head[..head_read]).is_err() {
        return false;
    }

    let (stream_off, stream_len) =
        if head_read >= 20 && head[0..4] == BITCODE_WRAPPER_MAGIC {
            let off = u64::from(read_u32_le(&head, 8));
            let sz = u64::from(read_u32_le(&head, 12));
            let Some(end) = off.checked_add(sz) else {
                return false;
            };
            if end > total_len {
                return false;
            }
            (off, sz)
        } else {
            (0u64, total_len)
        };

    if stream_len < 4 {
        return false;
    }
    if src.seek(SeekFrom::Start(stream_off)).is_err() {
        return false;
    }
    let mut magic = [0u8; 4];
    if src.read_exact(&mut magic).is_err() || magic != LLVM_BC_MAGIC {
        return false;
    }

    struct BitReader<S: Read + Seek> {
        src: S,
        /// Start byte offset in `src` of the bitstream (right after `BC\xc0\xde`).
        base_off: u64,
        /// Total bitstream length in bytes (after `BC\xc0\xde`).
        stream_len: u64,
        /// Current bit position relative to `base_off`.
        bit_pos: u64,
        /// Cached window `[buf_start .. buf_start + buf_len)` relative to `base_off`.
        buf: Vec<u8>,
        buf_start: u64,
        buf_len: usize,
    }

    impl<S: Read + Seek> BitReader<S> {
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
        fn range_contains_llvm_promoted_suffix(
            &mut self,
            start_byte: u64,
            len: u64,
            seed_tail: &[u8],
        ) -> Option<bool> {
            let end_byte = start_byte.checked_add(len)?;
            if end_byte > self.stream_len {
                return None;
            }
            let mut prev_tail = [0u8; 6];
            let mut prev_len = seed_tail.len().min(6);
            prev_tail[..prev_len].copy_from_slice(&seed_tail[seed_tail.len() - prev_len..]);
            let mut pos = start_byte;
            let mut scratch = vec![0u8; BUF_SIZE + 6];
            while pos < end_byte {
                let to_read = (end_byte - pos).min(BUF_SIZE as u64) as usize;
                let abs_off = self.base_off.checked_add(pos)?;
                self.src.seek(SeekFrom::Start(abs_off)).ok()?;
                scratch[..prev_len].copy_from_slice(&prev_tail[..prev_len]);
                self.src
                    .read_exact(&mut scratch[prev_len..prev_len + to_read])
                    .ok()?;
                let window = &scratch[..prev_len + to_read];
                if bytes_contain_llvm_promoted_suffix(window) {
                    return Some(true);
                }
                let keep = window.len().min(6);
                prev_tail[..keep].copy_from_slice(&window[window.len() - keep..]);
                prev_len = keep;
                pos += to_read as u64;
            }
            Some(false)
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

    const BLOCKINFO_BLOCK_ID: u64 = 0;
    const BLOCKINFO_CODE_SETBID: u64 = 1;

    #[derive(Clone, Copy)]
    enum AbbrevOp {
        Literal(u64),
        Fixed(u32),
        Vbr(u32),
        Array,
        Char6,
        Blob,
    }

    fn parse_abbrev<S: Read + Seek>(r: &mut BitReader<S>) -> Option<Vec<AbbrevOp>> {
        let num_ops = r.read_vbr(5)? as usize;
        if num_ops > 1024 {
            return None;
        }
        let mut ops = Vec::with_capacity(num_ops);
        let mut i = 0;
        while i < num_ops {
            let is_lit = r.read_bits(1)?;
            if is_lit == 1 {
                let lit = r.read_vbr(8)?;
                ops.push(AbbrevOp::Literal(lit));
            } else {
                let enc = r.read_bits(3)?;
                match enc {
                    1 => {
                        let w = u32::try_from(r.read_vbr(5)?).ok()?;
                        if w > 64 {
                            return None;
                        }
                        ops.push(AbbrevOp::Fixed(w));
                    }
                    2 => {
                        let w = u32::try_from(r.read_vbr(5)?).ok()?;
                        if !(2..=32).contains(&w) {
                            return None;
                        }
                        ops.push(AbbrevOp::Vbr(w));
                    }
                    3 => ops.push(AbbrevOp::Array),
                    4 => ops.push(AbbrevOp::Char6),
                    5 => ops.push(AbbrevOp::Blob),
                    _ => return None,
                }
            }
            i += 1;
        }
        Some(ops)
    }

    /// Consumes an abbreviated record. Returns `Some(true)` if scanning was active and matched
    /// `.llvm.<digit>`, `Some(false)` if clean, or `None` on malformed/unsupported encoding.
    fn consume_abbrev_record<S: Read + Seek>(
        r: &mut BitReader<S>,
        ops: &[AbbrevOp],
        check_module_asm: bool,
        scan_all_strings: bool,
    ) -> Option<bool> {
        let first = *ops.first()?;
        let code = match first {
            AbbrevOp::Literal(v) => v,
            AbbrevOp::Fixed(w) => r.read_bits(w)?,
            AbbrevOp::Vbr(w) => r.read_vbr(w)?,
            AbbrevOp::Char6 => r.read_bits(6)?,
            AbbrevOp::Array | AbbrevOp::Blob => return None,
        };
        let scan_this = scan_all_strings || (check_module_asm && code == MODULE_CODE_ASM);
        let strict_bytes = check_module_asm && code == MODULE_CODE_ASM;
        let mut scalar_scanner = PromotedSuffixScanner::new();
        let mut i = 1usize;
        while i < ops.len() {
            match ops[i] {
                AbbrevOp::Literal(v) => {
                    if scan_this {
                        match u8::try_from(v) {
                            Ok(b) => scalar_scanner.push_byte(b),
                            Err(_) if strict_bytes => return None,
                            Err(_) => scalar_scanner.reset(),
                        }
                    }
                }
                AbbrevOp::Fixed(w) => {
                    let v = r.read_bits(w)?;
                    if scan_this {
                        match u8::try_from(v) {
                            Ok(b) => scalar_scanner.push_byte(b),
                            Err(_) if strict_bytes => return None,
                            Err(_) => scalar_scanner.reset(),
                        }
                    }
                }
                AbbrevOp::Vbr(w) => {
                    let v = r.read_vbr(w)?;
                    if scan_this {
                        match u8::try_from(v) {
                            Ok(b) => scalar_scanner.push_byte(b),
                            Err(_) if strict_bytes => return None,
                            Err(_) => scalar_scanner.reset(),
                        }
                    }
                }
                AbbrevOp::Char6 => {
                    let v = r.read_bits(6)?;
                    if scan_this {
                        scalar_scanner.push_byte(decode_bitcode_char6(v)?);
                    }
                }
                AbbrevOp::Array => {
                    let elem = *ops.get(i + 1)?;
                    // Every array element must consume >= 1 bit to prevent zero-width DoS loops.
                    let min_elem_bits: u64 = match elem {
                        AbbrevOp::Fixed(w) if w > 0 => u64::from(w),
                        AbbrevOp::Vbr(w) if w >= 2 => u64::from(w),
                        AbbrevOp::Char6 => 6,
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
                        match elem {
                            AbbrevOp::Fixed(w) => {
                                let v = r.read_bits(w)?;
                                if scan_this {
                                    let b = u8::try_from(v).ok()?;
                                    scalar_scanner.push_byte(b);
                                }
                            }
                            AbbrevOp::Vbr(w) => {
                                let v = r.read_vbr(w)?;
                                if scan_this {
                                    let b = u8::try_from(v).ok()?;
                                    scalar_scanner.push_byte(b);
                                }
                            }
                            AbbrevOp::Char6 => {
                                let v = r.read_bits(6)?;
                                if scan_this {
                                    scalar_scanner.push_byte(decode_bitcode_char6(v)?);
                                }
                            }
                            _ => return None,
                        }
                    }
                    if scan_this && scalar_scanner.matched {
                        return Some(true);
                    }
                    i += 1;
                }
                AbbrevOp::Blob => {
                    let len = r.read_vbr(6)?;
                    r.align32()?;
                    if scan_this {
                        let start_byte = r.bit_pos / 8;
                        if r.range_contains_llvm_promoted_suffix(
                            start_byte,
                            len,
                            &scalar_scanner.tail[..scalar_scanner.len],
                        )? {
                            return Some(true);
                        }
                        scalar_scanner.reset();
                    }
                    r.skip_bytes(len)?;
                    r.align32()?;
                }
            }
            if scan_this && scalar_scanner.matched {
                return Some(true);
            }
            i += 1;
        }
        Some(false)
    }

    fn parse_blockinfo_block<S: Read + Seek>(
        r: &mut BitReader<S>,
        abbrev_width: u32,
        block_end_bit: u64,
        blockinfo_abbrevs: &mut HashMap<u64, Vec<Vec<AbbrevOp>>>,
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
                    let ops = parse_abbrev(r)?;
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

    /// Parses a `STRTAB_BLOCK` (23) or `VALUE_SYMTAB_BLOCK` (14) and returns `Some(true)` iff
    /// `.llvm.<digit>` was found in any string/blob/array/record payload, `Some(false)` iff clean,
    /// or `None` on malformed bitstream.
    fn scan_symtab_or_strtab_block<S: Read + Seek>(
        r: &mut BitReader<S>,
        abbrev_width: u32,
        block_end_bit: u64,
        seeded_abbrevs: &[Vec<AbbrevOp>],
        strict_unabbrev_bytes: bool,
    ) -> Option<bool> {
        let mut abbrevs: Vec<Vec<AbbrevOp>> = seeded_abbrevs.to_vec();
        let mut total_abbrev_ops: usize = abbrevs.iter().map(Vec::len).sum();
        while r.bit_pos < block_end_bit {
            let id = r.read_bits(abbrev_width)?;
            match id {
                0 => {
                    r.align32()?;
                    return (r.bit_pos <= block_end_bit).then_some(false);
                }
                1 => {
                    // STRTAB_BLOCK / VALUE_SYMTAB_BLOCK have no valid subblocks; fail closed.
                    return None;
                }
                2 => {
                    if abbrevs.len() >= MAX_BITCODE_ABBREVS {
                        return None;
                    }
                    let ops = parse_abbrev(r)?;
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
                    let mut scanner = PromotedSuffixScanner::new();
                    for _ in 0..num_ops {
                        let v = r.read_vbr(6)?;
                        match u8::try_from(v) {
                            Ok(b) => scanner.push_byte(b),
                            Err(_) if strict_unabbrev_bytes => return None,
                            Err(_) => scanner.reset(),
                        }
                    }
                    if scanner.matched {
                        return Some(true);
                    }
                }
                other => {
                    let idx = usize::try_from(other.checked_sub(4)?).ok()?;
                    let ops = abbrevs.get(idx)?;
                    if consume_abbrev_record(r, ops, false, true)? {
                        return Some(true);
                    }
                }
            }
            if r.bit_pos > block_end_bit {
                return None;
            }
        }
        None
    }

    fn scan_module_block<S: Read + Seek>(
        r: &mut BitReader<S>,
        abbrev_width: u32,
        block_end_bit: u64,
        blockinfo_abbrevs: &HashMap<u64, Vec<Vec<AbbrevOp>>>,
    ) -> Option<bool> {
        let mut saw_thin_summary = false;
        let mut local_blockinfo: HashMap<u64, Vec<Vec<AbbrevOp>>> = blockinfo_abbrevs.clone();
        let mut abbrevs: Vec<Vec<AbbrevOp>> = local_blockinfo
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
                    // END_BLOCK
                    r.align32()?;
                    return (r.bit_pos <= block_end_bit).then_some(saw_thin_summary);
                }
                1 => {
                    // ENTER_SUBBLOCK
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
                        return Some(false);
                    }
                    if child_id == GLOBALVAL_SUMMARY_BLOCK_ID {
                        saw_thin_summary = true;
                    }
                    if child_id == BLOCKINFO_BLOCK_ID {
                        parse_blockinfo_block(
                            r,
                            child_abbrev as u32,
                            sub_end,
                            &mut local_blockinfo,
                            &mut total_abbrev_ops,
                        )?;
                        r.bit_pos = sub_end;
                    } else if child_id == VALUE_SYMTAB_BLOCK_ID {
                        let seeded = local_blockinfo
                            .get(&VALUE_SYMTAB_BLOCK_ID)
                            .map(Vec::as_slice)
                            .unwrap_or(&[]);
                        if scan_symtab_or_strtab_block(
                            r,
                            child_abbrev as u32,
                            sub_end,
                            seeded,
                            false,
                        )? {
                            return Some(false);
                        }
                        r.bit_pos = sub_end;
                    } else {
                        r.skip_bytes(bytes)?;
                    }
                }
                2 => {
                    // DEFINE_ABBREV
                    if abbrevs.len() >= MAX_BITCODE_ABBREVS {
                        return None;
                    }
                    let ops = parse_abbrev(r)?;
                    total_abbrev_ops = total_abbrev_ops.checked_add(ops.len())?;
                    if total_abbrev_ops > MAX_BITCODE_ABBREV_OPS {
                        return None;
                    }
                    abbrevs.push(ops);
                }
                3 => {
                    // UNABBREV_RECORD
                    let code = r.read_vbr(6)?;
                    let num_ops = r.read_vbr(6)?;
                    if num_ops.checked_mul(6).is_none_or(|b| b > r.remaining_bits()) {
                        return None;
                    }
                    if code == MODULE_CODE_ASM {
                        let mut scanner = PromotedSuffixScanner::new();
                        for _ in 0..num_ops {
                            let b = u8::try_from(r.read_vbr(6)?).ok()?;
                            scanner.push_byte(b);
                        }
                        if scanner.matched {
                            return Some(false);
                        }
                    } else {
                        for _ in 0..num_ops {
                            r.read_vbr(6)?;
                        }
                    }
                }
                other => {
                    let idx = usize::try_from(other.checked_sub(4)?).ok()?;
                    let ops = abbrevs.get(idx)?;
                    if consume_abbrev_record(r, ops, true, false)? {
                        return Some(false);
                    }
                }
            }
            if r.bit_pos > block_end_bit {
                return None;
            }
        }
        // Fail closed if MODULE_BLOCK ended without an explicit END_BLOCK record.
        None
    }

    let mut reader = BitReader::new(src, stream_off + 4, stream_len - 4);
    let Some(total_bits) = reader.total_bits() else {
        return false;
    };
    let mut blockinfo_abbrevs: HashMap<u64, Vec<Vec<AbbrevOp>>> = HashMap::new();
    let mut blockinfo_total_ops: usize = 0;
    let mut saw_module = false;
    let mut all_modules_thin = true;
    while reader.remaining_bits() >= 2 {
        let Some(id) = reader.read_bits(2) else {
            break;
        };
        if id != 1 {
            return false;
        }
        let Some(block_id) = reader.read_vbr(8) else {
            return false;
        };
        let Some(new_abbrev_width) = reader.read_vbr(4) else {
            return false;
        };
        if !(2..=32).contains(&new_abbrev_width) {
            return false;
        }
        if reader.align32().is_none() {
            return false;
        }
        let Some(words) = reader.read_bits(32) else {
            return false;
        };
        let Some(bytes) = words.checked_mul(4) else {
            return false;
        };
        let Some(end_bit) = bytes.checked_mul(8).and_then(|b| reader.bit_pos.checked_add(b)) else {
            return false;
        };
        if end_bit > total_bits {
            return false;
        }
        if block_id == BLOCKINFO_BLOCK_ID {
            if parse_blockinfo_block(
                &mut reader,
                new_abbrev_width as u32,
                end_bit,
                &mut blockinfo_abbrevs,
                &mut blockinfo_total_ops,
            )
            .is_none()
            {
                return false;
            }
            reader.bit_pos = end_bit;
        } else if block_id == MODULE_BLOCK_ID {
            saw_module = true;
            match scan_module_block(
                &mut reader,
                new_abbrev_width as u32,
                end_bit,
                &blockinfo_abbrevs,
            ) {
                Some(true) => {}
                _ => {
                    all_modules_thin = false;
                    break;
                }
            }
            reader.bit_pos = end_bit;
        } else if block_id == STRTAB_BLOCK_ID {
            let seeded = blockinfo_abbrevs
                .get(&STRTAB_BLOCK_ID)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            match scan_symtab_or_strtab_block(
                &mut reader,
                new_abbrev_width as u32,
                end_bit,
                seeded,
                true,
            ) {
                Some(false) => {}
                _ => {
                    all_modules_thin = false;
                    break;
                }
            }
            reader.bit_pos = end_bit;
        } else {
            reader.bit_pos = end_bit;
        }
    }
    saw_module && all_modules_thin
}

#[cfg_attr(not(test), allow(dead_code))] // live caller wired in Phase 4B.2
pub(crate) struct BcSummaryAndSymbols {
    pub has_thinlto_summary: bool,
    /// `None` if `SYMTAB_BLOCK` / `STRTAB_BLOCK` was absent, duplicate, `Version` not in `3 | 4`, or malformed.
    pub sym_hashes: Option<Vec<[u8; 16]>>,
}

#[cfg_attr(not(test), allow(dead_code))] // live caller wired in Phase 4B.2
pub(crate) fn scan_bc_file_summary_and_irsymtab(path: &Path) -> BcSummaryAndSymbols {
    let Ok(file) = File::open(path) else {
        return BcSummaryAndSymbols {
            has_thinlto_summary: false,
            sym_hashes: None,
        };
    };
    let Ok(meta) = file.metadata() else {
        return BcSummaryAndSymbols {
            has_thinlto_summary: false,
            sym_hashes: None,
        };
    };
    if !meta.is_file() {
        return BcSummaryAndSymbols {
            has_thinlto_summary: false,
            sym_hashes: None,
        };
    }
    scan_bc_summary_and_irsymtab(file, 0, meta.len())
}

#[cfg_attr(not(test), allow(dead_code))] // live caller wired in Phase 4B.2
pub(crate) fn scan_bc_summary_and_irsymtab<R: Read + Seek>(
    mut src: R,
    base_off: u64,
    total_len: u64,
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
        sym_hashes: None,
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
        let num_ops = r.read_vbr(5)? as usize;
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

    fn parse_irsymtab_and_strtab(symtab: &[u8], strtab: &[u8]) -> Option<Vec<[u8; 16]>> {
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

        let mut out: Vec<[u8; 16]> = Vec::with_capacity(comdats_cnt.saturating_add(symbols_cnt));
        for idx in 0..comdats_cnt {
            let base = comdats_off + idx * LLVM_IRSYMTAB_COMDAT_ENTRY_BYTES;
            let name_off = read_u32_le(symtab, base);
            let name_sz = read_u32_le(symtab, base + 4);
            let name = slice_strtab(name_off, name_sz)?;
            push_sym_bytes_and_base_hash(&mut out, name);
        }
        for idx in 0..symbols_cnt {
            let base = symbols_off + idx * LLVM_IRSYMTAB_SYMBOL_ENTRY_BYTES;
            let name_off = read_u32_le(symtab, base);
            let name_sz = read_u32_le(symtab, base + 4);
            let ir_name_off = read_u32_le(symtab, base + 8);
            let ir_name_sz = read_u32_le(symtab, base + 12);
            let name = slice_strtab(name_off, name_sz)?;
            push_sym_bytes_and_base_hash(&mut out, name);
            let ir_name = slice_strtab(ir_name_off, ir_name_sz)?;
            push_sym_bytes_and_base_hash(&mut out, ir_name);
        }
        out.sort_unstable();
        out.dedup();
        Some(out)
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
            }
            reader.bit_pos = end_bit;
        } else if block_id == LLVM_BITCODE_SYMTAB_BLOCK_ID {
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
        } else if block_id == LLVM_BITCODE_STRTAB_BLOCK_ID {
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
    let sym_hashes = match (symtab_blob.as_deref(), strtab_blob.as_deref()) {
        (Some(symtab), Some(strtab)) => parse_irsymtab_and_strtab(symtab, strtab),
        _ => None,
    };
    BcSummaryAndSymbols {
        has_thinlto_summary,
        sym_hashes,
    }
}

#[cfg(test)]
fn make_synthetic_bc_with_irsymtab_version(
    version: u32,
    has_thinlto_summary: bool,
    syms: &[&str],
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
    for s in syms {
        let (off, sz) = push_str(&mut strtab, s);
        symtab.extend_from_slice(&off.to_le_bytes());
        symtab.extend_from_slice(&sz.to_le_bytes());
        symtab.extend_from_slice(&0u32.to_le_bytes());
        symtab.extend_from_slice(&0u32.to_le_bytes());
        symtab.extend_from_slice(&u32::MAX.to_le_bytes());
        symtab.extend_from_slice(&0u32.to_le_bytes());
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

fn flag_disables_promoted_local_elision(flag: &str, value: Option<&str>) -> bool {
    if bytes_contain_llvm_promoted_suffix(flag.as_bytes())
        || value.is_some_and(|v| bytes_contain_llvm_promoted_suffix(v.as_bytes()))
    {
        return true;
    }
    if let Some(bare) = flag.strip_prefix("--").or_else(|| flag.strip_prefix('-')) {
        let key = bare.split('=').next().unwrap_or(bare);
        if matches!(key, "undefined-glob" | "export-dynamic-symbol") {
            return true;
        }
    }
    false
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
/// unclosed comment/quote/paren, or empty target list.
fn parse_gnu_ld_lib_script(text: &str) -> Option<Vec<String>> {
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
        targets: &mut Vec<String>,
        depth: usize,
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
                    parse_file_list(toks, pos, targets, depth + 1)?;
                }
                Tok::Word(w) => {
                    targets.push(w.clone());
                    *pos += 1;
                }
                Tok::LParen | Tok::Semi => return None,
            }
        }
        None
    }

    let mut pos = 0usize;
    let mut targets: Vec<String> = Vec::new();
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
                parse_file_list(&toks, &mut pos, &mut targets, 0)?;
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

#[allow(clippy::too_many_arguments)]
fn hash_resolved_library_file(
    path: &Path,
    static_mode: bool,
    search_dirs: &[PathBuf],
    sysroot_host: Option<&Path>,
    allowed_ro_roots: &[PathBuf],
    job_dir: &Path,
    prelink_cache: &ThinLtoPrelinkCache,
    ro_llvm_hashes: &mut HashSet<u64>,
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
        prelink_cache.collect_llvm_hashes_for_opened_file(&digest, &mut f, ro_llvm_hashes)?;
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
        collect_llvm_promoted_hashes_from_slice(&raw, true, ro_llvm_hashes);
        let text = std::str::from_utf8(&raw).ok()?;
        let targets = parse_gnu_ld_lib_script(text)?;
        let script_digest = blake3::hash(&raw).to_hex().to_string();

        let mut combined = blake3::Hasher::new();
        feed_str(&mut combined, "ld_script", &script_digest);
        let script_parent = canon_path.parent();
        let sysroot_canon = sysroot_host.and_then(|sr| fs::canonicalize(sr).ok());
        for target in &targets {
            let target_digest =
                if let Some(spec) = target.strip_prefix("-l").filter(|s| !s.is_empty()) {
                    resolve_dash_l_library_inner(
                        spec,
                        static_mode,
                        search_dirs,
                        sysroot_host,
                        allowed_ro_roots,
                        job_dir,
                        prelink_cache,
                        ro_llvm_hashes,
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
                        search_dirs,
                        sysroot_host,
                        allowed_ro_roots,
                        job_dir,
                        prelink_cache,
                        ro_llvm_hashes,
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
                        search_dirs,
                        sysroot_host,
                        allowed_ro_roots,
                        job_dir,
                        prelink_cache,
                        ro_llvm_hashes,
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
                                search_dirs,
                                sysroot_host,
                                allowed_ro_roots,
                                job_dir,
                                prelink_cache,
                                ro_llvm_hashes,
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
    search_dirs: &[PathBuf],
    sysroot_host: Option<&Path>,
    allowed_ro_roots: &[PathBuf],
    job_dir: &Path,
    prelink_cache: &ThinLtoPrelinkCache,
    ro_llvm_hashes: &mut HashSet<u64>,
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
                    search_dirs,
                    sysroot_host,
                    allowed_ro_roots,
                    job_dir,
                    prelink_cache,
                    ro_llvm_hashes,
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
    search_dirs: &[PathBuf],
    sysroot_host: Option<&Path>,
    allowed_ro_roots: &[PathBuf],
    job_dir: &Path,
    prelink_cache: &ThinLtoPrelinkCache,
    ro_llvm_hashes: &mut HashSet<u64>,
) -> Option<String> {
    let mut active_stack = HashSet::new();
    let mut remaining_visits = MAX_LINKER_SCRIPT_VISITS;
    resolve_dash_l_library_inner(
        spec,
        static_mode,
        search_dirs,
        sysroot_host,
        allowed_ro_roots,
        job_dir,
        prelink_cache,
        ro_llvm_hashes,
        0,
        &mut active_stack,
        &mut remaining_visits,
    )
}

/// Analyzes `rewritten_args` (produced by `stage_dtlto_inputs_with_cache`) and computes a
/// mathematically sound `PrelinkCandidate`, or `None` if the link is ineligible for pre-link caching.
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
) -> Option<PrelinkCandidate> {
    if staged_bc_digests.is_empty() {
        return None;
    }

    let canonical_base = canonical_dtlto_dir.trim_end_matches('/');
    let bc_prefix = format!("{canonical_base}/");
    let native_prefix = format!("{canonical_base}/native/");

    let mut hasher = blake3::Hasher::new();
    feed_str(&mut hasher, "schema", PRELINK_CACHE_SCHEMA_VERSION);
    feed_str(&mut hasher, "tenant_id", tenant_id);
    feed_str(&mut hasher, "llvm_major", &llvm_major.to_string());
    feed_str(&mut hasher, "target", target_triple);
    let lld_meta = fs::metadata(lld_bin).ok()?;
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
                let sr_arg = rewritten_args.get(p + 1)?;
                sysroot_host = Some(resolve_ro_lib_search_dir_to_host(
                    sr_arg,
                    sandbox_cwd,
                    roots,
                    None,
                )?);
                p += 2;
                continue;
            }
            if let Some(sr_arg) = arg
                .strip_prefix("--sysroot=")
                .or_else(|| arg.strip_prefix("-sysroot="))
            {
                sysroot_host = Some(resolve_ro_lib_search_dir_to_host(
                    sr_arg,
                    sandbox_cwd,
                    roots,
                    None,
                )?);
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
                let dir_arg = rewritten_args.get(p + 1)?;
                if is_ephemeral_temp_lib_dir(dir_arg, sandbox_cwd) {
                    ephemeral_empty_dirs.push(resolve_empty_ephemeral_dir(
                        dir_arg,
                        sandbox_cwd,
                        roots,
                    )?);
                } else {
                    all_lib_search_dirs.push(resolve_ro_lib_search_dir_to_host(
                        dir_arg,
                        sandbox_cwd,
                        roots,
                        sysroot_host.as_deref(),
                    )?);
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
                    ephemeral_empty_dirs.push(resolve_empty_ephemeral_dir(
                        dir_arg,
                        sandbox_cwd,
                        roots,
                    )?);
                } else {
                    all_lib_search_dirs.push(resolve_ro_lib_search_dir_to_host(
                        dir_arg,
                        sandbox_cwd,
                        roots,
                        sysroot_host.as_deref(),
                    )?);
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

    enum StaticKeyOp {
        Str(&'static str, String),
        LocalRun {
            undefs: Vec<(String, u8, u8)>,
            defs: Vec<(String, u8, u8, bool)>,
        },
    }

    let mut key_ops: Vec<StaticKeyOp> = Vec::with_capacity(rewritten_args.len() + 16);
    let mut allow_promoted_local_elision = true;
    let mut local_run_count: usize = 0;
    let mut ro_llvm_hashes: HashSet<u64> = HashSet::new();
    let mut local_undef_syms: Vec<(String, u8, u8)> = Vec::new();
    let mut local_defined_syms: Vec<(String, u8, u8, bool)> = Vec::new();
    let mut local_obj_digests: Vec<(PathBuf, PathBuf, String)> = Vec::new();
    let mut flush_local_run = |ops: &mut Vec<StaticKeyOp>,
                               undefs: &mut Vec<(String, u8, u8)>,
                               defs: &mut Vec<(String, u8, u8, bool)>| {
        if undefs.is_empty() && defs.is_empty() {
            return;
        }
        local_run_count += 1;
        ops.push(StaticKeyOp::LocalRun {
            undefs: std::mem::take(undefs),
            defs: std::mem::take(defs),
        });
    };
    let mut unconditional_bc_names: Vec<String> = Vec::new();
    let mut all_bc_names: Vec<String> = Vec::new();
    let mut static_link_mode = false;
    let mut static_mode_stack: Vec<bool> = Vec::new();
    let mut in_start_lib = false;
    let mut saw_any_bc = false;

    let mut i = 0usize;
    while i < rewritten_args.len() {
        let arg = &rewritten_args[i];
        if is_disqualifying_linker_flag(arg) {
            return None;
        }

        // Track `--start-lib` / `-start-lib` / `--end-lib` / `-end-lib` so we distinguish
        // unconditional vs lazy `.bc` inputs; fail closed on nested/stray/unclosed groups.
        if matches!(arg.as_str(), "--start-lib" | "-start-lib") {
            if in_start_lib {
                return None;
            }
            flush_local_run(&mut key_ops, &mut local_undef_syms, &mut local_defined_syms);
            in_start_lib = true;
            key_ops.push(StaticKeyOp::Str("flag", "--start-lib".to_string()));
            i += 1;
            continue;
        }
        if matches!(arg.as_str(), "--end-lib" | "-end-lib") {
            if !in_start_lib {
                return None;
            }
            flush_local_run(&mut key_ops, &mut local_undef_syms, &mut local_defined_syms);
            in_start_lib = false;
            key_ops.push(StaticKeyOp::Str("flag", "--end-lib".to_string()));
            i += 1;
            continue;
        }

        // Track `--push-state` / `--pop-state` and `-Bstatic` / `-Bdynamic` (both single and
        // double dash spellings) for exact `-l` resolution.
        if matches!(arg.as_str(), "--push-state" | "-push-state") {
            static_mode_stack.push(static_link_mode);
            key_ops.push(StaticKeyOp::Str("flag", arg.clone()));
            i += 1;
            continue;
        }
        if matches!(arg.as_str(), "--pop-state" | "-pop-state") {
            static_link_mode = static_mode_stack.pop()?;
            key_ops.push(StaticKeyOp::Str("flag", arg.clone()));
            i += 1;
            continue;
        }
        if matches!(
            arg.as_str(),
            "-Bstatic" | "--Bstatic" | "-dn" | "-non_shared" | "-static" | "--static"
        ) {
            static_link_mode = true;
            key_ops.push(StaticKeyOp::Str("flag", arg.clone()));
            i += 1;
            continue;
        }
        if matches!(
            arg.as_str(),
            "-Bdynamic" | "--Bdynamic" | "-dy" | "-call_shared"
        ) {
            static_link_mode = false;
            key_ops.push(StaticKeyOp::Str("flag", arg.clone()));
            i += 1;
            continue;
        }

        // Normalize output-only flags whose paths vary per job without affecting ThinLTO objects.
        if matches!(arg.as_str(), "-o" | "--dependency-file" | "-Map" | "--Map") {
            key_ops.push(StaticKeyOp::Str("flag_out", arg.clone()));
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
            key_ops.push(StaticKeyOp::Str("flag_out", "-o".to_string()));
            i += 1;
            continue;
        }
        if arg.starts_with("--dependency-file=") || arg.starts_with("--Map=") {
            key_ops.push(StaticKeyOp::Str(
                "flag_out",
                arg.split('=').next().unwrap_or(arg).to_string(),
            ));
            i += 1;
            continue;
        }

        // Normalize `-L <dir>` / `-L<dir>` / `--library-path=<dir>` / `-library-path=<dir>`:
        // search dirs were already collected globally in pre-pass 2; here we record the normalized
        // flag into `key_ops`.
        if matches!(arg.as_str(), "-L" | "--library-path" | "-library-path") {
            let dir_arg = rewritten_args.get(i + 1)?;
            let (tag, val) = normalize_lib_search_dir_entry(
                dir_arg,
                sandbox_cwd,
                roots,
                sysroot_host.as_deref(),
            )?;
            key_ops.push(StaticKeyOp::Str(tag, val));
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
            )?;
            key_ops.push(StaticKeyOp::Str(tag, val));
            i += 1;
            continue;
        }

        // Resolve `-l <spec>` / `-l<spec>` / `--library <spec>` / `-library <spec>` to its exact
        // file content digest (fail closed if unresolved).
        if matches!(arg.as_str(), "-l" | "--library" | "-library") {
            flush_local_run(&mut key_ops, &mut local_undef_syms, &mut local_defined_syms);
            let spec = rewritten_args.get(i + 1)?;
            let lib_digest = resolve_dash_l_library(
                spec,
                static_link_mode,
                &all_lib_search_dirs,
                sysroot_host.as_deref(),
                &allowed_ro_roots,
                &job_dir_canon,
                prelink_cache,
                &mut ro_llvm_hashes,
            )?;
            key_ops.push(StaticKeyOp::Str("dash_l_spec", spec.clone()));
            key_ops.push(StaticKeyOp::Str("dash_l_digest", lib_digest));
            i += 2;
            continue;
        }
        if let Some(spec) = arg
            .strip_prefix("--library=")
            .filter(|s| !s.is_empty())
            .or_else(|| arg.strip_prefix("-library=").filter(|s| !s.is_empty()))
            .or_else(|| arg.strip_prefix("-l").filter(|s| !s.is_empty()))
        {
            flush_local_run(&mut key_ops, &mut local_undef_syms, &mut local_defined_syms);
            let lib_digest = resolve_dash_l_library(
                spec,
                static_link_mode,
                &all_lib_search_dirs,
                sysroot_host.as_deref(),
                &allowed_ro_roots,
                &job_dir_canon,
                prelink_cache,
                &mut ro_llvm_hashes,
            )?;
            key_ops.push(StaticKeyOp::Str("dash_l_spec", spec.to_string()));
            key_ops.push(StaticKeyOp::Str("dash_l_digest", lib_digest));
            i += 1;
            continue;
        }

        // Two-argument non-input flags (e.g. `-z relro`, `-m elf_x86_64`).
        if arg_takes_next_value(arg) {
            let val = rewritten_args.get(i + 1)?;
            // Reject file-referencing plugin-opt values (e.g. `-plugin-opt sample-profile=...`).
            if matches!(arg.as_str(), "-plugin-opt" | "--plugin-opt")
                && (val.starts_with("sample-profile=")
                    || val.starts_with("cs-profile")
                    || val.contains('/'))
            {
                return None;
            }
            if flag_disables_promoted_local_elision(arg, Some(val)) {
                allow_promoted_local_elision = false;
            }
            key_ops.push(StaticKeyOp::Str("flag2", arg.clone()));
            key_ops.push(StaticKeyOp::Str("val2", val.clone()));
            i += 2;
            continue;
        }

        // Single-token linker flags.
        if arg.starts_with('-') {
            if flag_disables_promoted_local_elision(arg, None) {
                allow_promoted_local_elision = false;
            }
            // Skip thread count flags so varying thread limits never bust the ThinLTO cache.
            if arg.starts_with("--threads=") || arg.starts_with("-threads=") {
                i += 1;
                continue;
            }
            key_ops.push(StaticKeyOp::Str("flag", arg.clone()));
            i += 1;
            continue;
        }

        // Staged native `.o` extracted from a mixed `.rlib` into `dtlto/native/`.
        if let Some(rel_native) = arg.strip_prefix(&native_prefix) {
            flush_local_run(&mut key_ops, &mut local_undef_syms, &mut local_defined_syms);
            if rel_native.is_empty()
                || rel_native.contains('/')
                || rel_native == "."
                || rel_native == ".."
            {
                return None;
            }
            let native_dir = dtlto_host_dir.join("native");
            let mut f = safe_fs::open_confined_regular_file(&native_dir, Path::new(rel_native))
                .ok()?;
            let (digest, _) = safe_fs::hash_opened_file_streaming(&mut f).ok()?;
            prelink_cache.collect_llvm_hashes_for_opened_file(&digest, &mut f, &mut ro_llvm_hashes)?;
            key_ops.push(StaticKeyOp::Str("staged_native", digest));
            i += 1;
            continue;
        }

        // Staged ThinLTO `.bc` bitcode file.
        if let Some(bc_name) = arg.strip_prefix(&bc_prefix)
            && bc_name.ends_with(".bc")
            && !bc_name.contains('/')
        {
            flush_local_run(&mut key_ops, &mut local_undef_syms, &mut local_defined_syms);
            let (bc_digest, _) = staged_bc_digests.get(bc_name)?;
            key_ops.push(StaticKeyOp::Str("bc", bc_digest.clone()));
            all_bc_names.push(bc_name.to_string());
            if !in_start_lib {
                unconditional_bc_names.push(bc_name.to_string());
            }
            saw_any_bc = true;
            i += 1;
            continue;
        }

        // Regular input file argument (`.rlib`, `.a`, `.so`, `.o`, CRT objects).
        match resolve_sandbox_arg_to_host_file(arg, sandbox_cwd, roots).ok()? {
            ResolvedSandboxFile::ReadOnly {
                host_path,
                canonical_manifest_key,
            } => {
                flush_local_run(&mut key_ops, &mut local_undef_syms, &mut local_defined_syms);
                // Fast-path ELF / standard archive inputs using `input_rlib_digests`; route any
                // non-ELF/non-AR positional input (e.g. GNU ld text scripts or thin archives)
                // through `hash_resolved_library_file` so script targets are recursively hashed
                // and thin archives fail closed.
                let (mut f, meta, canon_path) =
                    open_confined_ro_regular_file(&host_path, &allowed_ro_roots)?;
                let digest = if opened_file_is_elf_or_ar(&mut f)? {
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
                        })?;
                    prelink_cache.collect_llvm_hashes_for_opened_file(
                        &digest,
                        &mut f,
                        &mut ro_llvm_hashes,
                    )?;
                    digest
                } else {
                    drop(f);
                    let mut active_stack = HashSet::new();
                    let mut remaining_visits = MAX_LINKER_SCRIPT_VISITS;
                    hash_resolved_library_file(
                        &canon_path,
                        static_link_mode,
                        &all_lib_search_dirs,
                        sysroot_host.as_deref(),
                        &allowed_ro_roots,
                        &job_dir_canon,
                        prelink_cache,
                        &mut ro_llvm_hashes,
                        0,
                        &mut active_stack,
                        &mut remaining_visits,
                    )?
                };
                key_ops.push(StaticKeyOp::Str("imm_file", digest));
            }
            ResolvedSandboxFile::Writable { root_dir, rel_path } => {
                // Fail closed if a local writable `.o` appears after any `.bc` input or inside
                // `--start-lib ... --end-lib`.
                if saw_any_bc || in_start_lib {
                    return None;
                }
                let mut file = safe_fs::open_confined_regular_file(&root_dir, &rel_path).ok()?;
                let (obj_digest, _) = safe_fs::hash_opened_file_streaming(&mut file).ok()?;
                let syms = extract_elf64_rel_symbols_from_file(file, false).ok()??;
                local_obj_digests.push((root_dir, rel_path, obj_digest));
                local_undef_syms.extend(syms.undef_syms);
                local_defined_syms.extend(syms.defined_syms);
                key_ops.push(StaticKeyOp::Str("local_obj", "1".to_string()));
            }
        }
        i += 1;
    }

    flush_local_run(&mut key_ops, &mut local_undef_syms, &mut local_defined_syms);

    if !saw_any_bc || in_start_lib {
        return None;
    }

    let allow_elision = allow_promoted_local_elision && local_run_count <= 1;
    for op in key_ops {
        match op {
            StaticKeyOp::Str(tag, val) => feed_str(&mut hasher, tag, &val),
            StaticKeyOp::LocalRun {
                mut undefs,
                mut defs,
            } => {
                undefs.sort_unstable();
                undefs.dedup();
                defs.sort_unstable();
                defs.dedup();

                let promoted_local_defs: HashSet<String> = if allow_elision {
                    let mut disqualified: HashSet<&str> = HashSet::new();
                    for (name, binding, visibility, is_common) in defs.iter() {
                        let hash = parse_llvm_thinlto_promoted_local_hash(name);
                        if *is_common
                            || *binding != STB_GLOBAL
                            || *visibility != STV_HIDDEN
                            || hash.is_none_or(|h| ro_llvm_hashes.contains(&h))
                        {
                            disqualified.insert(name.as_str());
                        }
                    }
                    for (name, binding, visibility) in undefs.iter() {
                        if *binding != STB_GLOBAL
                            || !matches!(*visibility, STV_DEFAULT | STV_HIDDEN)
                        {
                            disqualified.insert(name.as_str());
                        }
                    }
                    defs.iter()
                        .filter(|(name, binding, visibility, is_common)| {
                            !*is_common
                                && is_llvm_thinlto_promoted_local_def(name, *binding, *visibility)
                                && !disqualified.contains(name.as_str())
                        })
                        .map(|(name, _, _, _)| name.clone())
                        .collect()
                } else {
                    HashSet::new()
                };

                let kept_undefs: Vec<(String, u8, u8)> = undefs
                    .into_iter()
                    .filter(|(name, binding, visibility)| {
                        !(*binding == STB_GLOBAL
                            && matches!(*visibility, STV_DEFAULT | STV_HIDDEN)
                            && promoted_local_defs.contains(name.as_str()))
                    })
                    .collect();
                let kept_defs: Vec<(String, u8, u8, bool)> = defs
                    .into_iter()
                    .filter(|(name, _, _, is_common)| {
                        !(!*is_common && promoted_local_defs.contains(name.as_str()))
                    })
                    .collect();

                if kept_undefs.is_empty() && kept_defs.is_empty() {
                    continue;
                }
                feed_str(&mut hasher, "local_run_begin", "1");
                for (name, binding, visibility) in kept_undefs {
                    feed_str(&mut hasher, "local_undef", &name);
                    hasher.update(&[binding, visibility]);
                }
                for (name, binding, visibility, is_common) in kept_defs {
                    feed_str(&mut hasher, "local_def", &name);
                    hasher.update(&[binding, visibility, u8::from(is_common)]);
                }
                feed_str(&mut hasher, "local_run_end", "1");
            }
        }
    }

    Some(PrelinkCandidate {
        static_key: hasher.finalize().to_hex().to_string(),
        unconditional_bc_names,
        all_bc_names,
        local_obj_digests,
        ephemeral_empty_dirs,
        split_dwarf_scope_dir: split_dwarf.map(|sd| sd.scope_dir.clone()),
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
                ("common_var".to_string(), STB_GLOBAL, 0, true),
                ("main".to_string(), STB_GLOBAL, 0, false),
                ("uniq_sym".to_string(), STB_GNU_UNIQUE, 0, false),
                ("weak_fn".to_string(), STB_WEAK, 2, false),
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

        // Mutating the script target `libc.so.6` MUST change `static_key`.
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
        assert_ne!(cand1.static_key, cand2.static_key);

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
            .is_none()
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
        fs::write(dtlto_dir.join("aaa.bc"), make_synthetic_bc(&[21, 20])).unwrap();
        fs::write(dtlto_dir.join("regular_lto.bc"), make_synthetic_bc(&[21, 24])).unwrap();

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
            static_key: "b".repeat(64),
            unconditional_bc_names: vec!["aaa.bc".to_string(), "regular_lto.bc".to_string()],
            all_bc_names: vec!["aaa.bc".to_string(), "regular_lto.bc".to_string()],
            local_obj_digests: Vec::new(),
            ephemeral_empty_dirs: Vec::new(),
            split_dwarf_scope_dir: None,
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

        // Even when compiled via Distribute, a FullLTO `.bc` in `all_bc_names` fails closed.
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
            static_key: "a".repeat(64),
            unconditional_bc_names: vec!["aaa.bc".to_string()],
            all_bc_names: vec!["aaa.bc".to_string()],
            local_obj_digests: Vec::new(),
            ephemeral_empty_dirs: Vec::new(),
            split_dwarf_scope_dir: None,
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
        assert!(cache.lookup_and_pin(&base_cand, &cas).is_some());

        // 2. Different key (e.g., changed local_defined_syms) -> MISS.
        let diff_cand = PrelinkCandidate {
            static_key: "c".repeat(64),
            unconditional_bc_names: vec!["aaa.bc".to_string()],
            all_bc_names: vec!["aaa.bc".to_string()],
            local_obj_digests: Vec::new(),
            ephemeral_empty_dirs: Vec::new(),
            split_dwarf_scope_dir: None,
        };
        assert!(cache.lookup_and_pin(&diff_cand, &cas).is_none());

        // 3. Disk reload in fresh cache instance -> HIT.
        let cache2 = ThinLtoPrelinkCache::open(&tmp.path().join("cas")).unwrap();
        assert!(cache2.lookup_and_pin(&base_cand, &cas).is_some());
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
            .is_none()
        );

        // 2. `--push-state -Bstatic --pop-state` restores dynamic mode for `-lfoo`, so modifying
        //    `libfoo.so` changes `static_key`.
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
        .static_key;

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
        .static_key;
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
            .is_none()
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
            .is_none()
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
            .is_none()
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
            .is_none()
        );

        // 8. Tenant isolation: distinct tenant_ids produce distinct static_keys.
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
        .static_key;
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
        .static_key;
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
            .is_none()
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
            .is_none()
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
        fs::write(dtlto_dir.join("aaa.bc"), make_synthetic_bc(&[21, 20])).unwrap();
        fs::write(dtlto_dir.join("bbb.bc"), make_synthetic_bc(&[21, 20])).unwrap();
        fs::write(dtlto_dir.join("ccc.bc"), make_synthetic_bc(&[21, 20])).unwrap();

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
            cand_off.static_key.as_str(),
            cand_sd1.static_key.as_str(),
            cand_sd2.static_key.as_str(),
            cand_sd3.static_key.as_str(),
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
            let persisted = Arc::new(PersistedPrelinkEntry {
                schema: PRELINK_CACHE_SCHEMA_VERSION.to_string(),
                static_key: cand.static_key.clone(),
                entries: bad_entries,
            });
            let disk_path = cache.entry_disk_path(&cand.static_key);
            let compressed =
                zstd::bulk::compress(&serde_json::to_vec(persisted.as_ref()).unwrap(), 1).unwrap();
            fs::write(&disk_path, &compressed).unwrap();
            {
                let mut guard = cache.inner.lock().unwrap();
                guard
                    .entries
                    .insert(cand.static_key.clone(), Arc::clone(&persisted));
                guard.lru.push_back(cand.static_key.clone());
            }
            assert!(
                cache.lookup_and_pin(cand, &cas).is_none(),
                "case {label} must be rejected by lookup_and_pin"
            );
            assert!(
                !disk_path.exists(),
                "case {label} must remove corrupt entry from disk"
            );
            let guard = cache.inner.lock().unwrap();
            assert!(
                !guard.entries.contains_key(&cand.static_key),
                "case {label} must remove corrupt entry from memory"
            );
            assert!(
                !guard.lru.iter().any(|k| k == &cand.static_key),
                "case {label} must remove corrupt key from lru"
            );
        }

        // 5. Legacy `thinlto_prelink_v4` file on disk is cleanly rejected and removed without panic.
        let v4_path = cache.entry_disk_path(&cand_sd3.static_key);
        let v4_json = serde_json::json!({
            "schema": "thinlto_prelink_v4",
            "static_key": cand_sd3.static_key,
            "bc_name_to_obj": [["aaa.bc", obj_a_digest, obj_a.len()]],
        });
        let v4_zst = zstd::bulk::compress(&serde_json::to_vec(&v4_json).unwrap(), 1).unwrap();
        fs::write(&v4_path, &v4_zst).unwrap();
        assert!(cache.lookup_and_pin(&cand_sd3, &cas).is_none());
        assert!(
            !v4_path.exists(),
            "legacy v4 file must be evicted from disk on lookup"
        );
    }

    #[test]
    fn llvm_thinlto_promoted_local_def_filter_matches_only_hidden_global_numeric_suffix() {
        const STV_INTERNAL: u8 = 1;
        const STV_PROTECTED: u8 = 3;

        assert!(is_llvm_thinlto_promoted_local_def(
            "anon.c30c1b20.0.llvm.4268453708298850515",
            STB_GLOBAL,
            STV_HIDDEN
        ));
        assert!(is_llvm_thinlto_promoted_local_def(
            "_RNCINv_4demo.llvm.14552650823944847081",
            STB_GLOBAL,
            STV_HIDDEN
        ));
        assert!(is_llvm_thinlto_promoted_local_def(
            "anon.0.llvm.0",
            STB_GLOBAL,
            STV_HIDDEN
        ));
        for &(name, binding, vis) in &[
            ("anon.0.llvm.12345", STB_GLOBAL, STV_DEFAULT),
            ("anon.0.llvm.12345", STB_GLOBAL, STV_INTERNAL),
            ("anon.0.llvm.12345", STB_GLOBAL, STV_PROTECTED),
            ("anon.0.llvm.12345", STB_LOCAL, STV_HIDDEN),
            ("anon.0.llvm.12345", STB_WEAK, STV_HIDDEN),
            ("anon.0.llvm.12345", STB_GNU_UNIQUE, STV_HIDDEN),
            ("anon.0.llvm.abc", STB_GLOBAL, STV_HIDDEN),
            ("anon.0.llvm.", STB_GLOBAL, STV_HIDDEN),
            (".llvm.12345", STB_GLOBAL, STV_HIDDEN),
            ("anon.0.llvm.0123", STB_GLOBAL, STV_HIDDEN),
            ("anon.0.llvm.99999999999999999999", STB_GLOBAL, STV_HIDDEN),
            ("anon.0.llvm.123456789012345678901", STB_GLOBAL, STV_HIDDEN),
            ("plain_sym", STB_GLOBAL, STV_HIDDEN),
        ] {
            assert!(
                !is_llvm_thinlto_promoted_local_def(name, binding, vis),
                "unexpected match for ({name:?}, {binding}, {vis})"
            );
        }
    }

    #[test]
    fn analyze_prelink_candidate_promoted_local_elision_soundness_and_bc_strtab_guard() {
        const STV_INTERNAL: u8 = 1;
        const STV_PROTECTED: u8 = 3;

        let tmp = tempfile::tempdir().unwrap();
        let job_dir = tmp.path().join("job");
        let emit_dir = job_dir.join("emit");
        let deps_dir = job_dir.join("deps");
        let dtlto_dir = job_dir.join("dtlto");
        let cache_dir = tmp.path().join("cache");
        fs::create_dir_all(&emit_dir).unwrap();
        fs::create_dir_all(&deps_dir).unwrap();
        fs::create_dir_all(&dtlto_dir).unwrap();

        let lld_bin = tmp.path().join("fake-lld");
        fs::write(&lld_bin, b"lld").unwrap();
        let bc_bytes = b"BC\xc0\xdeplaceholder";
        fs::write(dtlto_dir.join("aaa.bc"), bc_bytes).unwrap();
        let bc_digest = blake3::hash(bc_bytes).to_hex().to_string();
        let mut staged_bc = HashMap::new();
        staged_bc.insert("aaa.bc".to_string(), (bc_digest, bc_bytes.len() as u64));

        // Read-only separator object for cross-local-run test.
        let ro_obj = make_elf64_rel(
            &[(".text", 1, &[0x90], 0, 0)],
            &[("ro_sep", STB_GLOBAL, STV_DEFAULT, 1)],
        );
        fs::write(deps_dir.join("ro_sep.o"), &ro_obj).unwrap();

        let roots = HostStagePathRoots {
            job_dir: job_dir.clone(),
            rustc_sysroot: tmp.path().join("rustc_sysroot"),
            canonical_ws_rel_dir: None,
            real_manifest_dir_mount: None,
            real_out_dir_mount: None,
        };
        let cache = ThinLtoPrelinkCache::open(&cache_dir).unwrap();

        let key_for = |args: &[String]| {
            analyze_prelink_candidate(
                args,
                "/__shardc__/emit",
                "/__shardc__/dtlto",
                &dtlto_dir,
                23,
                "x86_64-unknown-linux-gnu",
                "t1",
                &lld_bin,
                &roots,
                &HashMap::new(),
                &staged_bc,
                &cache,
                None,
            )
            .expect("candidate must succeed")
            .static_key
        };

        let write_obj = |name: &str, syms: &[(&str, u8, u8, u16)]| {
            let bytes = make_elf64_rel(&[(".text", 1, &[0x90], 0, 0)], syms);
            fs::write(emit_dir.join(name), bytes).unwrap();
        };

        let base_args = vec![
            "/__shardc__/emit/cgu0.o".to_string(),
            "/__shardc__/emit/cgu1.o".to_string(),
            "/__shardc__/dtlto/aaa.bc".to_string(),
        ];

        // 1. Changing `.llvm.<u64>` hidden global def + intra-run UND (STV_HIDDEN or STV_DEFAULT)
        // produces the exact same static_key.
        write_obj(
            "cgu0.o",
            &[
                ("main", STB_GLOBAL, STV_DEFAULT, 1),
                ("anon.0.llvm.11111", STB_GLOBAL, STV_HIDDEN, SHN_UNDEF),
                ("anon.1.llvm.11111", STB_GLOBAL, STV_DEFAULT, SHN_UNDEF),
            ],
        );
        write_obj(
            "cgu1.o",
            &[
                ("anon.0.llvm.11111", STB_GLOBAL, STV_HIDDEN, 1),
                ("anon.1.llvm.11111", STB_GLOBAL, STV_HIDDEN, 1),
                ("helper.llvm.11111", STB_GLOBAL, STV_HIDDEN, 1),
            ],
        );
        let k_hash1 = key_for(&base_args);

        write_obj(
            "cgu0.o",
            &[
                ("main", STB_GLOBAL, STV_DEFAULT, 1),
                ("anon.0.llvm.22222", STB_GLOBAL, STV_HIDDEN, SHN_UNDEF),
                ("anon.1.llvm.22222", STB_GLOBAL, STV_DEFAULT, SHN_UNDEF),
            ],
        );
        write_obj(
            "cgu1.o",
            &[
                ("anon.0.llvm.22222", STB_GLOBAL, STV_HIDDEN, 1),
                ("anon.1.llvm.22222", STB_GLOBAL, STV_HIDDEN, 1),
                ("helper.llvm.22222", STB_GLOBAL, STV_HIDDEN, 1),
            ],
        );
        let k_hash2 = key_for(&base_args);
        assert_eq!(k_hash1, k_hash2, "changing crate-local .llvm.<u64> hashes must hit");

        // 1b. Framing symmetry: local run containing only elided promoted symbols matches empty run.
        write_obj("cgu0.o", &[("only_promoted.llvm.33333", STB_GLOBAL, STV_HIDDEN, 1)]);
        write_obj("cgu1.o", &[]);
        let k_only_promoted = key_for(&base_args);
        write_obj("cgu0.o", &[]);
        write_obj("cgu1.o", &[]);
        let k_empty_local = key_for(&base_args);
        assert_eq!(k_only_promoted, k_empty_local);

        // 2. Unmatched UND foo.llvm.12345 (no promoted def in run) MUST change static_key.
        write_obj(
            "cgu0.o",
            &[
                ("main", STB_GLOBAL, STV_DEFAULT, 1),
                ("foo.llvm.12345", STB_GLOBAL, STV_HIDDEN, SHN_UNDEF),
            ],
        );
        write_obj("cgu1.o", &[]);
        assert_ne!(key_for(&base_args), k_hash1);

        // 3. SHN_COMMON def of foo.llvm.12345 MUST NOT be elided.
        write_obj(
            "cgu0.o",
            &[
                ("main", STB_GLOBAL, STV_DEFAULT, 1),
                ("foo.llvm.12345", STB_GLOBAL, STV_HIDDEN, SHN_COMMON),
            ],
        );
        write_obj("cgu1.o", &[]);
        assert_ne!(key_for(&base_args), k_hash1);

        // 4. Non-elidable UND (STB_WEAK / STV_PROTECTED / STV_INTERNAL) disqualifies promoted DEF.
        for &(und_binding, und_vis) in &[
            (STB_WEAK, STV_HIDDEN),
            (STB_GLOBAL, STV_PROTECTED),
            (STB_GLOBAL, STV_INTERNAL),
        ] {
            write_obj(
                "cgu0.o",
                &[
                    ("main", STB_GLOBAL, STV_DEFAULT, 1),
                    ("mix.llvm.12345", und_binding, und_vis, SHN_UNDEF),
                ],
            );
            write_obj("cgu1.o", &[("mix.llvm.12345", STB_GLOBAL, STV_HIDDEN, 1)]);
            let k_with_def = key_for(&base_args);

            write_obj("cgu1.o", &[]);
            let k_without_def = key_for(&base_args);
            assert_ne!(
                k_with_def, k_without_def,
                "promoted DEF must not be elided when paired with non-elidable UND ({und_binding}, {und_vis})"
            );
        }

        // 5. Mixed promoted + non-promoted DEF of the same name disqualifies elision.
        for &(other_binding, other_vis, other_shndx) in &[
            (STB_WEAK, STV_DEFAULT, 1),
            (STB_GLOBAL, STV_DEFAULT, 1),
            (STB_GLOBAL, STV_PROTECTED, 1),
            (STB_GLOBAL, STV_HIDDEN, SHN_COMMON),
        ] {
            write_obj(
                "cgu0.o",
                &[
                    ("main", STB_GLOBAL, STV_DEFAULT, 1),
                    ("dup.llvm.12345", other_binding, other_vis, other_shndx),
                ],
            );
            write_obj("cgu1.o", &[("dup.llvm.12345", STB_GLOBAL, STV_HIDDEN, 1)]);
            let k_with_promoted = key_for(&base_args);

            write_obj("cgu1.o", &[]);
            let k_without_promoted = key_for(&base_args);
            assert_ne!(
                k_with_promoted, k_without_promoted,
                "mixed promoted + non-promoted DEF ({other_binding}, {other_vis}, {other_shndx}) must not collide"
            );
        }

        // 6. Cross-local-run DEF vs UND separated by read-only object MUST NOT collide.
        let split_run_args = vec![
            "/__shardc__/emit/cgu0.o".to_string(),
            "/__shardc__/deps/ro_sep.o".to_string(),
            "/__shardc__/emit/cgu1.o".to_string(),
            "/__shardc__/dtlto/aaa.bc".to_string(),
        ];
        write_obj("cgu0.o", &[("cross.llvm.12345", STB_GLOBAL, STV_HIDDEN, 1)]);
        write_obj(
            "cgu1.o",
            &[("cross.llvm.12345", STB_GLOBAL, STV_HIDDEN, SHN_UNDEF)],
        );
        let k_cross_with_def = key_for(&split_run_args);
        write_obj("cgu0.o", &[]);
        let k_cross_without_def = key_for(&split_run_args);
        assert_ne!(
            k_cross_with_def, k_cross_without_def,
            "cross-local-run DEF must not be elided when another local run exists"
        );

        // 7. Linker flags referencing `.llvm.<digit>` or glob flags disable elision across all
        // spellings (single/double dash, `=`, 2-arg, attached, `--wrap`, `--require-defined`,
        // `--init`, `--fini`, `--defsym`, `--undefined-glob`, `--export-dynamic-symbol`).
        let flag_cases: &[Vec<&str>] = &[
            vec!["-u", "forced.llvm.12345"],
            vec!["--undefined=forced.llvm.12345"],
            vec!["-undefined=forced.llvm.12345"],
            vec!["-undefined", "forced.llvm.12345"],
            vec!["-uforced.llvm.12345"],
            vec!["-e", "forced.llvm.12345"],
            vec!["-entry", "forced.llvm.12345"],
            vec!["--wrap=forced.llvm.12345"],
            vec!["-wrap=forced.llvm.12345"],
            vec!["-wrap", "forced.llvm.12345"],
            vec!["--defsym=alias=forced.llvm.12345"],
            vec!["-defsym=alias=forced.llvm.12345"],
            vec!["-defsym", "alias=forced.llvm.12345"],
            vec!["--require-defined=forced.llvm.12345"],
            vec!["-require-defined", "forced.llvm.12345"],
            vec!["--init=forced.llvm.12345"],
            vec!["-init", "forced.llvm.12345"],
            vec!["--fini=forced.llvm.12345"],
            vec!["-fini", "forced.llvm.12345"],
            vec!["--undefined-glob=forced*"],
            vec!["-undefined-glob", "forced*"],
            vec!["--export-dynamic-symbol=forced*"],
            vec!["-export-dynamic-symbol", "forced*"],
        ];
        for flag_prefix in flag_cases {
            let mut args: Vec<String> = flag_prefix.iter().map(|s| s.to_string()).collect();
            args.push("/__shardc__/emit/cgu0.o".to_string());
            args.push("/__shardc__/dtlto/aaa.bc".to_string());

            write_obj(
                "cgu0.o",
                &[
                    ("main", STB_GLOBAL, STV_DEFAULT, 1),
                    ("forced.llvm.12345", STB_GLOBAL, STV_HIDDEN, 1),
                    ("__wrap_forced.llvm.12345", STB_GLOBAL, STV_HIDDEN, 1),
                ],
            );
            let k_with_def = key_for(&args);
            write_obj("cgu0.o", &[("main", STB_GLOBAL, STV_DEFAULT, 1)]);
            let k_without_def = key_for(&args);
            assert_ne!(
                k_with_def, k_without_def,
                "flag {flag_prefix:?} must prevent elision of matching promoted local DEF"
            );
        }

        // 7b. `-library-path <dir>` and `-end-lib` must not corrupt local-run boundary tracking.
        let lib_path_args = vec![
            "-library-path".to_string(),
            "/__shardc__/deps".to_string(),
            "/__shardc__/emit/cgu0.o".to_string(),
            "-start-lib".to_string(),
            "/__shardc__/dtlto/aaa.bc".to_string(),
            "-end-lib".to_string(),
        ];
        write_obj(
            "cgu0.o",
            &[
                ("main", STB_GLOBAL, STV_DEFAULT, 1),
                ("clean.llvm.44444", STB_GLOBAL, STV_HIDDEN, 1),
            ],
        );
        let k_lp1 = key_for(&lib_path_args);
        write_obj(
            "cgu0.o",
            &[
                ("main", STB_GLOBAL, STV_DEFAULT, 1),
                ("clean.llvm.55555", STB_GLOBAL, STV_HIDDEN, 1),
            ],
        );
        let k_lp2 = key_for(&lib_path_args);
        assert_eq!(
            k_lp1, k_lp2,
            "-library-path and -start-lib/-end-lib must preserve single-local-run elision"
        );

        // 8. Read-only native `.o` AFTER local run referencing `foo.llvm.12345` disqualifies
        // elision of `foo.llvm.12345` (Major 3 counterexample), while unrelated `.llvm.99999`
        // in read-only inputs (e.g. ThinLTO libstd) still allows elision of `foo.llvm.12345`.
        let ro_ref_obj = make_elf64_rel(
            &[(".text", 1, &[0x90], 0, 0)],
            &[
                ("ro_user", STB_GLOBAL, STV_DEFAULT, 1),
                ("foo.llvm.12345", STB_GLOBAL, STV_DEFAULT, SHN_UNDEF),
            ],
        );
        fs::write(deps_dir.join("ro_ref.o"), &ro_ref_obj).unwrap();
        let ro_after_args = vec![
            "/__shardc__/emit/cgu0.o".to_string(),
            "/__shardc__/deps/ro_ref.o".to_string(),
            "/__shardc__/dtlto/aaa.bc".to_string(),
        ];
        write_obj(
            "cgu0.o",
            &[
                ("main", STB_GLOBAL, STV_DEFAULT, 1),
                ("foo.llvm.12345", STB_GLOBAL, STV_HIDDEN, 1),
            ],
        );
        let k_ro_with = key_for(&ro_after_args);
        write_obj(
            "cgu0.o",
            &[
                ("main", STB_GLOBAL, STV_DEFAULT, 1),
                ("foo.llvm.77777", STB_GLOBAL, STV_HIDDEN, 1),
            ],
        );
        let k_ro_changed = key_for(&ro_after_args);
        assert_ne!(
            k_ro_with, k_ro_changed,
            "read-only native input referencing .llvm.12345 must prevent elision"
        );
        write_obj(
            "cgu0.o",
            &[
                ("main", STB_GLOBAL, STV_DEFAULT, 1),
                ("foo.llvm.88888", STB_GLOBAL, STV_HIDDEN, 1),
            ],
        );
        let k_ro_other = key_for(&ro_after_args);
        assert_eq!(
            k_ro_changed, k_ro_other,
            "unrelated .llvm.<u64> hashes not present in read-only inputs must still elide"
        );

        // 8b. Staged native `.o` under `dtlto/native/` referencing `.llvm.12345` also disqualifies.
        let staged_native_dir = dtlto_dir.join("native");
        fs::create_dir_all(&staged_native_dir).unwrap();
        fs::write(staged_native_dir.join("m0.o"), &ro_ref_obj).unwrap();
        let staged_native_args = vec![
            "/__shardc__/emit/cgu0.o".to_string(),
            "/__shardc__/dtlto/native/m0.o".to_string(),
            "/__shardc__/dtlto/aaa.bc".to_string(),
        ];
        write_obj(
            "cgu0.o",
            &[
                ("main", STB_GLOBAL, STV_DEFAULT, 1),
                ("foo.llvm.12345", STB_GLOBAL, STV_HIDDEN, 1),
            ],
        );
        let k_sn_with = key_for(&staged_native_args);
        write_obj("cgu0.o", &[("main", STB_GLOBAL, STV_DEFAULT, 1)]);
        let k_sn_without = key_for(&staged_native_args);
        assert_ne!(
            k_sn_with, k_sn_without,
            "staged native .o referencing .llvm.12345 must prevent elision"
        );

        // 9. Schema version bump rejects pre-guard `thinlto_prelink_v5` disk entries.
        let v5_key = "a".repeat(64);
        let v5_entry = PersistedPrelinkEntry {
            schema: "thinlto_prelink_v5".to_string(),
            static_key: v5_key.clone(),
            entries: vec![PrelinkCachedObject {
                bc_name: "aaa.bc".to_string(),
                obj_digest: "b".repeat(64),
                obj_raw_size: 16,
                dwo: None,
            }],
        };
        let v5_json = serde_json::to_vec(&v5_entry).unwrap();
        let v5_zst = zstd::stream::encode_all(v5_json.as_slice(), 1).unwrap();
        let v5_path = cache_dir
            .join(PRELINK_CACHE_DIR_NAME)
            .join(format!("{v5_key}.json.zst"));
        fs::write(&v5_path, v5_zst).unwrap();
        assert!(
            cache.load_entry(&v5_key).is_none(),
            "stale thinlto_prelink_v5 disk entry must be rejected and evicted"
        );
        assert!(!v5_path.exists());
    }

    #[test]
    fn bc_thinlto_summary_bitstream_promoted_suffix_guards_all_encodings() {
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
                self.push_bits(1, parent_abw); // ENTER_SUBBLOCK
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

        let char6_enc = |b: u8| -> u64 {
            match b {
                b'a'..=b'z' => u64::from(b - b'a'),
                b'A'..=b'Z' => u64::from(b - b'A') + 26,
                b'0'..=b'9' => u64::from(b - b'0') + 52,
                b'.' => 62,
                b'_' => 63,
                _ => panic!("non-char6 byte {b}"),
            }
        };

        // Helper: build a valid STRTAB_BLOCK with [Literal(1), Blob] abbreviation.
        let build_strtab_blob_block = |payload: &[u8]| -> Vec<u8> {
            let mut b = Bw::new();
            // DEFINE_ABBREV (id=2, abw=3): 2 ops: Literal(1), Blob(enc=5).
            b.push_bits(2, 3);
            b.push_vbr(2, 5);
            b.push_bits(1, 1);
            b.push_vbr(1, 8); // Literal(1)
            b.push_bits(0, 1);
            b.push_bits(5, 3); // Blob
            // Abbrev record id=4: Blob len + align32 + raw bytes + align32.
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

        // Helper: build a valid STRTAB_BLOCK with unabbreviated VBR(6) bytes.
        let build_strtab_unabbrev_block = |payload: &[u8]| -> Vec<u8> {
            let mut b = Bw::new();
            b.push_bits(3, 3); // UNABBREV_RECORD
            b.push_vbr(1, 6); // STRTAB_BLOB
            b.push_vbr(payload.len() as u64, 6);
            for &byte in payload {
                b.push_vbr(u64::from(byte), 6);
            }
            b.push_end_block(3);
            b.finish_aligned()
        };

        // Helper: wrap top-level blocks into a bitcode stream.
        let wrap_top_level = |blocks: &[(u64, u64, Vec<u8>)]| -> Vec<u8> {
            let mut out = Bw::new();
            for &b in b"BC\xc0\xde" {
                out.push_bits(u64::from(b), 8);
            }
            for (bid, abw, body) in blocks {
                out.push_subblock(2, *bid, *abw, body);
            }
            out.finish_aligned()
        };

        // Helper: minimal ThinLTO MODULE_BLOCK body with custom inner records/subblocks.
        let build_module_body = |extra: &dyn Fn(&mut Bw)| -> Vec<u8> {
            let mut m = Bw::new();
            // Empty GLOBALVAL_SUMMARY_BLOCK (20).
            let mut sum = Bw::new();
            sum.push_end_block(2);
            m.push_subblock(3, 20, 2, &sum.finish_aligned());
            extra(&mut m);
            m.push_end_block(3);
            m.finish_aligned()
        };

        // 1. Valid Blob STRTAB_BLOCK: clean passes, poisoned fails, 64 KiB boundary split fails.
        let clean_mod = build_module_body(&|_| {});
        let clean_blob_bc = wrap_top_level(&[
            (8, 3, clean_mod.clone()),
            (23, 3, build_strtab_blob_block(b"normal_sym\0llvm.memcpy\0")),
        ]);
        assert!(bc_bytes_have_thinlto_summary(&clean_blob_bc));

        let poisoned_blob_bc = wrap_top_level(&[
            (8, 3, clean_mod.clone()),
            (23, 3, build_strtab_blob_block(b"normal_sym\0foo.llvm.12345\0")),
        ]);
        assert!(!bc_bytes_have_thinlto_summary(&poisoned_blob_bc));

        // Straddle the 64 KiB BUF_SIZE boundary inside STRTAB_BLOCK Blob.
        let mut boundary_payload = vec![b'a'; 65_536 - 3];
        boundary_payload.extend_from_slice(b".llvm.7");
        boundary_payload.extend_from_slice(b"tail\0");
        let boundary_blob_bc = wrap_top_level(&[
            (8, 3, clean_mod.clone()),
            (23, 3, build_strtab_blob_block(&boundary_payload)),
        ]);
        assert!(!bc_bytes_have_thinlto_summary(&boundary_blob_bc));

        // 2. Non-Blob unabbreviated STRTAB_BLOCK: clean passes, poisoned fails.
        let clean_unabbrev_strtab = wrap_top_level(&[
            (8, 3, clean_mod.clone()),
            (23, 3, build_strtab_unabbrev_block(b"ok_sym\0")),
        ]);
        assert!(bc_bytes_have_thinlto_summary(&clean_unabbrev_strtab));
        let poisoned_unabbrev_strtab = wrap_top_level(&[
            (8, 3, clean_mod.clone()),
            (23, 3, build_strtab_unabbrev_block(b"bar.llvm.9\0")),
        ]);
        assert!(!bc_bytes_have_thinlto_summary(&poisoned_unabbrev_strtab));

        // 3. Unabbreviated MODULE_CODE_ASM (code 4) containing `.llvm.<digit>` fails closed,
        // while MODULE_CODE_TRIPLE (code 2) is NOT treated as MODULE_CODE_ASM.
        let unabbrev_asm_mod = build_module_body(&|m| {
            let asm = b".globl x.llvm.42\n";
            m.push_bits(3, 3); // UNABBREV_RECORD
            m.push_vbr(4, 6); // MODULE_CODE_ASM = 4
            m.push_vbr(asm.len() as u64, 6);
            for &byte in asm {
                m.push_vbr(u64::from(byte), 6);
            }
        });
        assert!(!bc_bytes_have_thinlto_summary(&wrap_top_level(&[(
            8,
            3,
            unabbrev_asm_mod,
        )])));
        let unabbrev_triple_mod = build_module_body(&|m| {
            let triple = b"x86_64-unknown-linux-gnu.llvm.42";
            m.push_bits(3, 3); // UNABBREV_RECORD
            m.push_vbr(2, 6); // MODULE_CODE_TRIPLE = 2 (not ASM)
            m.push_vbr(triple.len() as u64, 6);
            for &byte in triple {
                m.push_vbr(u64::from(byte), 6);
            }
        });
        assert!(bc_bytes_have_thinlto_summary(&wrap_top_level(&[(
            8,
            3,
            unabbrev_triple_mod,
        )])));

        // 4. Abbreviated MODULE_CODE_ASM ([Literal(4), Array, Fixed(8)], [Literal(4), Blob], and
        // scalar-to-Array / scalar-to-Blob straddling).
        let abbrev_asm_arr_mod = build_module_body(&|m| {
            // DEFINE_ABBREV id=4: Literal(4), Array(3), Fixed(8)
            m.push_bits(2, 3);
            m.push_vbr(3, 5);
            m.push_bits(1, 1);
            m.push_vbr(4, 8);
            m.push_bits(0, 1);
            m.push_bits(3, 3); // Array
            m.push_bits(0, 1);
            m.push_bits(1, 3); // Fixed
            m.push_vbr(8, 5);
            // Record id=4
            let asm = b"call foo.llvm.5\n";
            m.push_bits(4, 3);
            m.push_vbr(asm.len() as u64, 6);
            for &byte in asm {
                m.push_bits(u64::from(byte), 8);
            }
        });
        assert!(!bc_bytes_have_thinlto_summary(&wrap_top_level(&[(
            8,
            3,
            abbrev_asm_arr_mod,
        )])));

        let abbrev_asm_blob_mod = build_module_body(&|m| {
            // DEFINE_ABBREV id=4: Literal(4), Blob(5)
            m.push_bits(2, 3);
            m.push_vbr(2, 5);
            m.push_bits(1, 1);
            m.push_vbr(4, 8);
            m.push_bits(0, 1);
            m.push_bits(5, 3); // Blob
            let asm = b"jmp bar.llvm.0\n";
            m.push_bits(4, 3);
            m.push_vbr(asm.len() as u64, 6);
            m.align32();
            for &byte in asm {
                m.push_bits(u64::from(byte), 8);
            }
            m.align32();
        });
        assert!(!bc_bytes_have_thinlto_summary(&wrap_top_level(&[(
            8,
            3,
            abbrev_asm_blob_mod,
        )])));

        // Scalar-to-Array and Scalar-to-Blob straddling (`.llvm.` in scalars, digit in Array/Blob).
        let abbrev_asm_scalar_arr_straddle = build_module_body(&|m| {
            // DEFINE_ABBREV id=4: Literal(4), Fixed(8), Fixed(8), Fixed(8), Fixed(8), Fixed(8), Fixed(8), Array, Fixed(8)
            m.push_bits(2, 3);
            m.push_vbr(9, 5);
            m.push_bits(1, 1);
            m.push_vbr(4, 8);
            for _ in 0..6 {
                m.push_bits(0, 1);
                m.push_bits(1, 3);
                m.push_vbr(8, 5);
            }
            m.push_bits(0, 1);
            m.push_bits(3, 3); // Array
            m.push_bits(0, 1);
            m.push_bits(1, 3); // Fixed
            m.push_vbr(8, 5);
            m.push_bits(4, 3);
            for &byte in b".llvm." {
                m.push_bits(u64::from(byte), 8);
            }
            m.push_vbr(2, 6);
            m.push_bits(u64::from(b'9'), 8);
            m.push_bits(u64::from(b'\n'), 8);
        });
        assert!(!bc_bytes_have_thinlto_summary(&wrap_top_level(&[(
            8,
            3,
            abbrev_asm_scalar_arr_straddle,
        )])));

        let abbrev_asm_scalar_blob_straddle = build_module_body(&|m| {
            // DEFINE_ABBREV id=4: Literal(4), 6 x Fixed(8), Blob
            m.push_bits(2, 3);
            m.push_vbr(8, 5);
            m.push_bits(1, 1);
            m.push_vbr(4, 8);
            for _ in 0..6 {
                m.push_bits(0, 1);
                m.push_bits(1, 3);
                m.push_vbr(8, 5);
            }
            m.push_bits(0, 1);
            m.push_bits(5, 3); // Blob
            m.push_bits(4, 3);
            for &byte in b".llvm." {
                m.push_bits(u64::from(byte), 8);
            }
            m.push_vbr(2, 6);
            m.align32();
            m.push_bits(u64::from(b'8'), 8);
            m.push_bits(u64::from(b'\n'), 8);
            m.align32();
        });
        assert!(!bc_bytes_have_thinlto_summary(&wrap_top_level(&[(
            8,
            3,
            abbrev_asm_scalar_blob_straddle,
        )])));

        // 5. VALUE_SYMTAB_BLOCK (block 14) with Char6-encoded VST_CODE_ENTRY (both inline and via
        // BLOCKINFO block 0): clean passes, poisoned fails.
        let build_vst_char6 = |sym: &[u8], use_blockinfo: bool| -> Vec<u8> {
            let mut vst = Bw::new();
            if !use_blockinfo {
                // DEFINE_ABBREV id=4: Literal(1), VBR(8), Array, Char6
                vst.push_bits(2, 3);
                vst.push_vbr(4, 5);
                vst.push_bits(1, 1);
                vst.push_vbr(1, 8);
                vst.push_bits(0, 1);
                vst.push_bits(2, 3);
                vst.push_vbr(8, 5);
                vst.push_bits(0, 1);
                vst.push_bits(3, 3);
                vst.push_bits(0, 1);
                vst.push_bits(4, 3);
            }
            vst.push_bits(4, 3);
            vst.push_vbr(7, 8); // valueid
            vst.push_vbr(sym.len() as u64, 6);
            for &b in sym {
                vst.push_bits(char6_enc(b), 6);
            }
            vst.push_end_block(3);
            let vst_body = vst.finish_aligned();

            let mod_body = build_module_body(&|m| {
                m.push_subblock(3, 14, 3, &vst_body);
            });
            if use_blockinfo {
                let mut bi = Bw::new();
                // UNABBREV_RECORD SETBID(1) = [14]
                bi.push_bits(3, 2);
                bi.push_vbr(1, 6);
                bi.push_vbr(1, 6);
                bi.push_vbr(14, 6);
                // DEFINE_ABBREV for block 14: Literal(1), VBR(8), Array, Char6
                bi.push_bits(2, 2);
                bi.push_vbr(4, 5);
                bi.push_bits(1, 1);
                bi.push_vbr(1, 8);
                bi.push_bits(0, 1);
                bi.push_bits(2, 3);
                bi.push_vbr(8, 5);
                bi.push_bits(0, 1);
                bi.push_bits(3, 3);
                bi.push_bits(0, 1);
                bi.push_bits(4, 3);
                bi.push_end_block(2);
                wrap_top_level(&[(0, 2, bi.finish_aligned()), (8, 3, mod_body)])
            } else {
                wrap_top_level(&[(8, 3, mod_body)])
            }
        };
        assert!(bc_bytes_have_thinlto_summary(&build_vst_char6(b"safe_fn", false)));
        assert!(!bc_bytes_have_thinlto_summary(&build_vst_char6(b"foo.llvm.123", false)));
        assert!(bc_bytes_have_thinlto_summary(&build_vst_char6(b"safe_fn", true)));
        assert!(!bc_bytes_have_thinlto_summary(&build_vst_char6(b"foo.llvm.123", true)));

        // 6. End-to-end `insert_from_completed_in_cas` rejects a poisoned `.bc` and accepts clean.
        let tmp = tempfile::tempdir().unwrap();
        let cas = CasStore::open(
            tmp.path().join("cas"),
            CasKeyMode::DigestAndExec,
            64 * 1024 * 1024,
        )
        .unwrap();
        let cache = ThinLtoPrelinkCache::open(&tmp.path().join("prelink")).unwrap();
        let dtlto_dir = tmp.path().join("dtlto");
        fs::create_dir_all(&dtlto_dir).unwrap();
        let obj_bytes = b"fake-native-obj";
        let obj_path = tmp.path().join("obj.o");
        fs::write(&obj_path, obj_bytes).unwrap();
        let obj_digest = blake3::hash(obj_bytes).to_hex().to_string();
        cas.put_verified_file(&obj_digest, false, &obj_path, Duration::from_secs(3600))
            .unwrap();
        let entries = vec![PrelinkCachedObject {
            bc_name: "mod0.bc".to_string(),
            obj_digest,
            obj_raw_size: obj_bytes.len() as u64,
            dwo: None,
        }];
        let cand = PrelinkCandidate {
            static_key: "c".repeat(64),
            unconditional_bc_names: vec!["mod0.bc".to_string()],
            all_bc_names: vec!["mod0.bc".to_string()],
            local_obj_digests: Vec::new(),
            ephemeral_empty_dirs: Vec::new(),
            split_dwarf_scope_dir: None,
        };
        fs::write(dtlto_dir.join("mod0.bc"), &poisoned_blob_bc).unwrap();
        assert!(
            !cache
                .insert_from_completed_in_cas(&cand, entries.clone(), &dtlto_dir, &cas)
                .unwrap(),
            "insert_from_completed_in_cas must reject poisoned STRTAB_BLOCK .bc"
        );
        fs::write(dtlto_dir.join("mod0.bc"), &clean_blob_bc).unwrap();
        assert!(
            cache
                .insert_from_completed_in_cas(&cand, entries, &dtlto_dir, &cas)
                .unwrap(),
            "insert_from_completed_in_cas must accept clean ThinLTO STRTAB_BLOCK .bc"
        );

        // 7. Chunk-boundary tests for `scan_opened_file_llvm_promoted_hashes` across 64 KiB
        // BUF_SIZE: exact 64 KiB EOF, 20-digit u64::MAX straddling byte 65,536, and 21-digit
        // overflow straddling byte 65,536.
        let mut buf_exact_eof = vec![b'x'; 65_536 - 12];
        buf_exact_eof.extend_from_slice(b"a.llvm.12345");
        assert_eq!(buf_exact_eof.len(), 65_536);
        let p_eof = tmp.path().join("exact_64k_eof.bin");
        fs::write(&p_eof, &buf_exact_eof).unwrap();
        let mut f_eof = File::open(&p_eof).unwrap();
        assert_eq!(
            scan_opened_file_llvm_promoted_hashes(&mut f_eof).unwrap(),
            vec![12345]
        );

        let mut buf_straddle = vec![b'x'; 65_536 - 10];
        // `.llvm.1844` before 65,536, `6744073709551615\0` after 65,536 -> u64::MAX!
        buf_straddle.extend_from_slice(b".llvm.18446744073709551615\0");
        // 21-digit overflow straddling a second 64 KiB boundary -> must NOT be inserted.
        buf_straddle.resize(131_072 - 12, b'y');
        buf_straddle.extend_from_slice(b".llvm.123456789012345678901\0");
        let p_str = tmp.path().join("straddle_64k.bin");
        fs::write(&p_str, &buf_straddle).unwrap();
        let mut f_str = File::open(&p_str).unwrap();
        assert_eq!(
            scan_opened_file_llvm_promoted_hashes(&mut f_str).unwrap(),
            vec![u64::MAX]
        );

        // 8. Real rustc ThinLTO `.bc` verification: clean `global_asm!("nop")` passes, and
        // `global_asm!` referencing `.llvm.12345` fails closed (even when STRTAB_BLOCK is stripped).
        if std::process::Command::new("rustc")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            let clean_rs = tmp.path().join("clean_asm.rs");
            let clean_bc = tmp.path().join("clean_asm.bc");
            fs::write(
                &clean_rs,
                "core::arch::global_asm!(\"nop\");\npub fn f(x: u64) -> u64 { x.wrapping_add(1) }\n",
            )
            .unwrap();
            let st_clean = std::process::Command::new("rustc")
                .args([
                    "--crate-type=rlib",
                    "-C",
                    "lto=thin",
                    "-C",
                    "embed-bitcode=yes",
                    "--emit=llvm-bc",
                    "-o",
                ])
                .arg(&clean_bc)
                .arg(&clean_rs)
                .status()
                .unwrap();
            assert!(st_clean.success());
            assert!(
                bc_file_has_thinlto_summary(&clean_bc),
                "real rustc ThinLTO .bc with clean global_asm! must pass"
            );

            let bad_rs = tmp.path().join("bad_asm.rs");
            let bad_bc = tmp.path().join("bad_asm.bc");
            fs::write(
                &bad_rs,
                "core::arch::global_asm!(\".globl bad_sym.llvm.12345\\nbad_sym.llvm.12345:\\n\");\npub fn g(x: u64) -> u64 { x.wrapping_add(2) }\n",
            )
            .unwrap();
            let st_bad = std::process::Command::new("rustc")
                .args([
                    "--crate-type=rlib",
                    "-C",
                    "lto=thin",
                    "-C",
                    "embed-bitcode=yes",
                    "--emit=llvm-bc",
                    "-o",
                ])
                .arg(&bad_bc)
                .arg(&bad_rs)
                .status()
                .unwrap();
            assert!(st_bad.success());
            assert!(
                !bc_file_has_thinlto_summary(&bad_bc),
                "real rustc ThinLTO .bc with .llvm.12345 in global_asm! must fail closed"
            );

            // Also strip trailing SYMTAB/STRTAB blocks after MODULE_BLOCK so the test directly
            // exercises MODULE_CODE_ASM (code 4) inside MODULE_BLOCK.
            let raw_bad = fs::read(&bad_bc).unwrap();
            assert_eq!(&raw_bad[..4], b"BC\xc0\xde");
            // Walk top-level blocks and keep only blocks before STRTAB_BLOCK (23).
            let mut stripped = raw_bad[..4].to_vec();
            let mut bit_pos: usize = 32;
            let read_u_bits = |data: &[u8], bp: &mut usize, n: usize| -> Option<u64> {
                let mut v = 0u64;
                for b in 0..n {
                    let byte = *data.get(*bp / 8)?;
                    v |= u64::from((byte >> (*bp % 8)) & 1) << b;
                    *bp += 1;
                }
                Some(v)
            };
            let read_u_vbr = |data: &[u8], bp: &mut usize, w: usize| -> Option<u64> {
                let cont = 1u64 << (w - 1);
                let mask = cont - 1;
                let mut res = 0u64;
                let mut sh = 0usize;
                loop {
                    let p = read_u_bits(data, bp, w)?;
                    res |= (p & mask) << sh;
                    if (p & cont) == 0 {
                        return Some(res);
                    }
                    sh += w - 1;
                }
            };
            while bit_pos + 2 <= raw_bad.len() * 8 {
                let blk_start_byte = bit_pos / 8;
                let id = read_u_bits(&raw_bad, &mut bit_pos, 2).unwrap();
                assert_eq!(id, 1);
                let bid = read_u_vbr(&raw_bad, &mut bit_pos, 8).unwrap();
                let _abw = read_u_vbr(&raw_bad, &mut bit_pos, 4).unwrap();
                while !bit_pos.is_multiple_of(32) {
                    bit_pos += 1;
                }
                let words = read_u_bits(&raw_bad, &mut bit_pos, 32).unwrap() as usize;
                let blk_end_byte = (bit_pos / 8) + words * 4;
                bit_pos = blk_end_byte * 8;
                if bid != 23 {
                    stripped.extend_from_slice(&raw_bad[blk_start_byte..blk_end_byte]);
                }
            }
            assert!(
                !bc_bytes_have_thinlto_summary(&stripped),
                "real rustc MODULE_CODE_ASM (code 4) must reject .llvm.12345 even with STRTAB_BLOCK stripped"
            );
        }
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
        let hashes = res.sym_hashes.expect("irsymtab hashes must be extracted");
        for sym in ["my_undef_fn", "my_exported_fn", "my_asm_sym"] {
            assert!(
                hashes.binary_search(&sym_name_hash128(sym)).is_ok(),
                "missing symbol {sym} from real rustc bitcode irsymtab"
            );
        }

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
            .sym_hashes
            .expect("non-ThinLTO bitcode must still extract SYMTAB_BLOCK");
        assert!(syn_hashes.binary_search(&sym_name_hash128("my_comdat_group")).is_ok());
        assert!(syn_hashes.binary_search(&sym_name_hash128("syn_sym@VER_1")).is_ok());
        assert!(syn_hashes.binary_search(&sym_name_hash128("syn_sym")).is_ok());
    }

    #[test]
    fn scan_bc_summary_and_irsymtab_accepts_v3_and_v4_and_fails_closed_on_bad_version_or_truncated() {
        let v3 = make_synthetic_bc_with_irsymtab_version(3, true, &["sym_v3"], &["comdat_v3"]);
        let r3 = scan_bc_summary_and_irsymtab(std::io::Cursor::new(&v3), 0, v3.len() as u64);
        assert!(r3.has_thinlto_summary);
        let h3 = r3.sym_hashes.expect("irsymtab v3 must be accepted");
        assert!(h3.binary_search(&sym_name_hash128("sym_v3")).is_ok());
        assert!(h3.binary_search(&sym_name_hash128("comdat_v3")).is_ok());

        let v4 = make_synthetic_bc_with_irsymtab(true, &["sym_v4"], &["comdat_v4"]);
        let r4 = scan_bc_summary_and_irsymtab(std::io::Cursor::new(&v4), 0, v4.len() as u64);
        assert!(r4.has_thinlto_summary);
        let h4 = r4.sym_hashes.expect("irsymtab v4 must be accepted");
        assert!(h4.binary_search(&sym_name_hash128("sym_v4")).is_ok());
        assert!(h4.binary_search(&sym_name_hash128("comdat_v4")).is_ok());

        for bad_ver in [2u32, 5u32] {
            let bad = make_synthetic_bc_with_irsymtab_version(bad_ver, true, &["s"], &[]);
            let r = scan_bc_summary_and_irsymtab(std::io::Cursor::new(&bad), 0, bad.len() as u64);
            assert!(
                r.sym_hashes.is_none(),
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
        assert!(r_dup.sym_hashes.is_none(), "duplicate STRTAB_BLOCK must fail closed");

        // Truncated bitcode stream -> fail closed.
        let r_trunc = scan_bc_summary_and_irsymtab(
            std::io::Cursor::new(&v4[..v4.len() - 4]),
            0,
            (v4.len() - 4) as u64,
        );
        assert!(r_trunc.sym_hashes.is_none());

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
            r_oob.sym_hashes.is_none(),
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

        // Check `extract_elf64_rel_symbols` captures SHT_GROUP STB_LOCAL & STT_SECTION in defined_syms.
        let local_grp_o = tmp.path().join("local_grp.o");
        fs::write(&local_grp_o, make_group_rel(false)).unwrap();
        let local_syms = extract_elf64_rel_symbols(&local_grp_o, true)
            .unwrap()
            .expect("ET_REL without .llvmbc");
        assert!(
            local_syms
                .defined_syms
                .contains(&("grp_local_sig".to_string(), STB_LOCAL, 0, false))
        );
        assert!(
            local_syms
                .defined_syms
                .contains(&(".text.grp_sec".to_string(), STB_LOCAL, 0, false))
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
}
