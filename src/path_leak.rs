use std::fs::File;
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicBool, Ordering};

const CHUNK_SIZE: usize = 64 * 1024;
const PARALLEL_SCAN_THRESHOLD_BYTES: u64 = 16 * 1024 * 1024;
const PARALLEL_SCAN_MAX_THREADS: usize = 16;
const MAX_SHSTRTAB_BYTES: u64 = 16 * 1024 * 1024;
const MAX_AR_EXTENDED_NAMES_BYTES: u64 = 16 * 1024 * 1024;
const MAX_BSD_AR_NAME_LEN: u64 = 4096;
const MAX_SECTIONS: u64 = 1_000_000;

const SHT_NULL: u32 = 0;
const SHT_PROGBITS: u32 = 1;
const SHT_STRTAB: u32 = 3;
const SHT_NOBITS: u32 = 8;
const SHF_ALLOC: u64 = 0x2;
const SHF_COMPRESSED: u64 = 0x800;
const SHN_XINDEX: u16 = 0xffff;
const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;

const ELF_MAGIC: &[u8; 4] = b"\x7fELF";
const ELFCLASS32: u8 = 1;
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const ELFDATA2MSB: u8 = 2;

const AR_MAGIC: &[u8; 8] = b"!<arch>\n";
const AR_HEADER_LEN: u64 = 60;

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

const COFF_MACHINE_AMD64: u16 = 0x8664;
const COFF_HEADER_LEN: u64 = 20;
const COFF_BIGOBJ_HEADER_LEN: u64 = 56;
const COFF_SECTION_HEADER_LEN: u64 = 40;
const COFF_SYMBOL_LEN: u64 = 18;
const COFF_BIGOBJ_SYMBOL_LEN: u64 = 20;
const COFF_BIGOBJ_MAGIC: [u8; 4] = [0x00, 0x00, 0xff, 0xff];
const COFF_BIGOBJ_MIN_VERSION: u16 = 2;
/// Microsoft `ANON_OBJECT_HEADER_BIGOBJ::ClassID` (`{D1BAA1C7-BAEE-4BA9-AF20-FAF66AA4DCB8}` in LE GUID layout).
const COFF_BIGOBJ_CLASS_ID: [u8; 16] = [
    0xc7, 0xa1, 0xba, 0xd1, 0xee, 0xba, 0xa9, 0x4b, 0xaf, 0x20, 0xfa, 0xf6, 0x6a, 0xa4, 0xdc, 0xb8,
];
const MAX_COFF_STRING_TABLE_BYTES: u64 = 16 * 1024 * 1024;
const PE_OPTIONAL_HDR64_MAGIC: u16 = 0x020b;
const PE_DOS_HEADER_LEN: u64 = 64;
const PE_HEADER_PREFIX_LEN: u64 = 26;
const IMAGE_SCN_CNT_INITIALIZED_DATA: u32 = 0x0000_0040;
const IMAGE_SCN_MEM_DISCARDABLE: u32 = 0x0200_0000;
const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CanonicalPathLeaks {
    pub embeds_src: bool,
    pub embeds_out: bool,
}

impl CanonicalPathLeaks {
    pub fn any(self) -> bool {
        self.embeds_src || self.embeds_out
    }

    pub fn both(self) -> bool {
        self.embeds_src && self.embeds_out
    }

    pub fn merge(&mut self, other: Self) {
        self.embeds_src |= other.embeds_src;
        self.embeds_out |= other.embeds_out;
    }
}

#[derive(Debug, Clone)]
pub struct PathLeakNeedles {
    pub src_needles: Vec<Vec<u8>>,
    pub out_needles: Vec<Vec<u8>>,
}

fn canonical_needle(suffix: &[u8]) -> Vec<u8> {
    let prefix = crate::proto::CANONICAL_PREFIX.as_bytes();
    let mut out = Vec::with_capacity(prefix.len() + suffix.len());
    out.extend_from_slice(prefix);
    out.extend_from_slice(suffix);
    out
}

impl PathLeakNeedles {
    /// Needles for `linux-ns` (`bwrap`) workers:
    /// `src_needles = ["/__shardc__/src", "/__shardc__/ws"]`,
    /// `out_needles = ["/__shardc__/out"]`.
    pub fn canonical_bwrap() -> Self {
        Self {
            src_needles: vec![canonical_needle(b"/src"), canonical_needle(b"/ws")],
            out_needles: vec![canonical_needle(b"/out")],
        }
    }

    /// Needles for `non-ns` workers (which pass `<sandbox_root_str>/...` in env):
    /// includes BOTH `<sandbox_root_str>/{src,ws,out}` (with trailing `/` stripped;
    /// skipped if the trimmed root is empty) AND `/__shardc__/{src,ws,out}` (deduplicated).
    pub fn for_non_ns_sandbox(sandbox_root_str: &str) -> Self {
        let mut needles = Self::canonical_bwrap();
        let trimmed = sandbox_root_str.trim_end_matches('/');
        if !trimmed.is_empty() {
            push_unique(&mut needles.src_needles, format!("{trimmed}/src").into_bytes());
            push_unique(&mut needles.src_needles, format!("{trimmed}/ws").into_bytes());
            push_unique(&mut needles.out_needles, format!("{trimmed}/out").into_bytes());
        }
        needles
    }
}

fn push_unique(list: &mut Vec<Vec<u8>>, item: Vec<u8>) {
    if !list.contains(&item) {
        list.push(item);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArScanStatus {
    /// Archive framing reached EOF cleanly and every non-metadata member was
    /// recognized and cleanly section-scanned.
    AllRecognized,
    /// Archive framing reached EOF cleanly, but at least one non-metadata member
    /// was unrecognized (or `< 4` bytes). When `raw_fallback_on_unrecognized_member`
    /// is true, those unrecognized members were individually raw-scanned so valid
    /// ELF/Mach-O/COFF members in the same archive keep their DWARF immunity.
    ValidFramingWithUnrecognizedMember,
    /// Archive header/framing/extended-name parsing failed, EOF had trailing bytes,
    /// or an I/O read failed. Caller runs whole-file raw fallback when enabled.
    FramingError,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PathLeakScanOutcome {
    pub leaks: CanonicalPathLeaks,
    /// `true` iff the input matched a supported binary container/object format
    /// (ELF with valid section headers, Mach-O 64, COFF x86_64, PE32+ x86_64, or
    /// valid `!<arch>\n` archive where every non-metadata member was recognized)
    /// and section-aware scanning completed cleanly without header/framing errors.
    pub recognized_format: bool,
}

/// Scans an in-memory ELF binary/object/dylib, Mach-O 64-bit (`MH_MAGIC_64` / `MH_CIGAM_64`)
/// binary/object/dylib, COFF x86_64 object (standard or `bigobj`), or Unix/COFF `ar` `.rlib`
/// archive for canonical-path needles in allocated data/const sections (`.rodata*` / `.data*` /
/// `.data.rel.ro*` for ELF; `__TEXT,{__cstring,__const}`, `__DATA_CONST,__const`,
/// `__DATA,{__const,__data}` for Mach-O 64-bit; `.rdata*` / `.data*` for COFF x86_64).
/// Non-ELF/non-Mach-O/non-COFF/non-ar bytes or malformed headers safely return
/// `CanonicalPathLeaks::default()`.
pub fn scan_bytes_for_canonical_path_leaks(
    data: &[u8],
    needles: &PathLeakNeedles,
) -> CanonicalPathLeaks {
    scan_reader(&data, needles, false).leaks
}

/// Scans an already-opened regular file (ELF, Mach-O 64-bit `MH_MAGIC_64` / `MH_CIGAM_64`,
/// COFF x86_64 standard or `bigobj` object, or Unix/COFF `ar` `.rlib` archive) using bounded
/// positioned reads (`FileExt::read_at` / chunked 64 KiB buffer with `max_needle_len - 1` overlap;
/// never loads whole binaries or sections into RAM).
/// Non-ELF/non-Mach-O/non-COFF/non-ar files, I/O errors, or malformed headers safely return
/// partial/no-leak (`CanonicalPathLeaks`) without failing compilation.
pub fn scan_file_for_canonical_path_leaks(
    file: &File,
    file_len: u64,
    needles: &PathLeakNeedles,
) -> CanonicalPathLeaks {
    let reader = (file, file_len);
    scan_reader(&reader, needles, false).leaks
}

/// Scans `data` with section-aware binary parsing when recognized; if the format
/// is unrecognized, stripped (`e_shoff == 0`), malformed, or fat Mach-O, falls back
/// to a raw byte scan over `data` (with `recognized_format = false`). Inside valid
/// `!<arch>\n` archives, any non-metadata member that is unrecognized (or `< 4` bytes)
/// is raw-byte-scanned individually (setting `recognized_format = false`).
pub fn scan_bytes_for_canonical_path_leaks_with_raw_fallback(
    data: &[u8],
    needles: &PathLeakNeedles,
) -> PathLeakScanOutcome {
    scan_reader(&data, needles, true)
}

/// File-backed streaming equivalent of `scan_bytes_for_canonical_path_leaks_with_raw_fallback`.
pub fn scan_file_for_canonical_path_leaks_with_raw_fallback(
    file: &File,
    file_len: u64,
    needles: &PathLeakNeedles,
) -> PathLeakScanOutcome {
    let reader = (file, file_len);
    scan_reader(&reader, needles, true)
}

trait RandomRead: Sync {
    fn len(&self) -> u64;
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> bool;
}

impl RandomRead for &[u8] {
    fn len(&self) -> u64 {
        <[u8]>::len(self) as u64
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> bool {
        let Ok(start) = usize::try_from(offset) else {
            return false;
        };
        let Some(end) = start.checked_add(buf.len()) else {
            return false;
        };
        let Some(slice) = self.get(start..end) else {
            return false;
        };
        buf.copy_from_slice(slice);
        true
    }
}

impl RandomRead for (&File, u64) {
    fn len(&self) -> u64 {
        self.1
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> bool {
        let Some(end) = offset.checked_add(buf.len() as u64) else {
            return false;
        };
        if end > self.1 {
            return false;
        }
        let mut done = 0usize;
        while done < buf.len() {
            let Some(pos) = offset.checked_add(done as u64) else {
                return false;
            };
            match self.0.read_at(&mut buf[done..], pos) {
                Ok(0) => return false,
                Ok(n) => done += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return false,
            }
        }
        true
    }
}

#[derive(Clone, Copy)]
enum Endian {
    Little,
    Big,
}

impl Endian {
    fn read_u16(self, buf: &[u8], offset: usize) -> u16 {
        let bytes: [u8; 2] = buf[offset..offset + 2].try_into().unwrap();
        match self {
            Self::Little => u16::from_le_bytes(bytes),
            Self::Big => u16::from_be_bytes(bytes),
        }
    }

    fn read_u32(self, buf: &[u8], offset: usize) -> u32 {
        let bytes: [u8; 4] = buf[offset..offset + 4].try_into().unwrap();
        match self {
            Self::Little => u32::from_le_bytes(bytes),
            Self::Big => u32::from_be_bytes(bytes),
        }
    }

    fn read_u64(self, buf: &[u8], offset: usize) -> u64 {
        let bytes: [u8; 8] = buf[offset..offset + 8].try_into().unwrap();
        match self {
            Self::Little => u64::from_le_bytes(bytes),
            Self::Big => u64::from_be_bytes(bytes),
        }
    }
}

struct SectionHeader {
    sh_name: u32,
    sh_type: u32,
    sh_flags: u64,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
}

fn parse_shdr(buf: &[u8], is_64: bool, endian: Endian) -> SectionHeader {
    if is_64 {
        SectionHeader {
            sh_name: endian.read_u32(buf, 0),
            sh_type: endian.read_u32(buf, 4),
            sh_flags: endian.read_u64(buf, 8),
            sh_offset: endian.read_u64(buf, 24),
            sh_size: endian.read_u64(buf, 32),
            sh_link: endian.read_u32(buf, 40),
        }
    } else {
        SectionHeader {
            sh_name: endian.read_u32(buf, 0),
            sh_type: endian.read_u32(buf, 4),
            sh_flags: u64::from(endian.read_u32(buf, 8)),
            sh_offset: u64::from(endian.read_u32(buf, 16)),
            sh_size: u64::from(endian.read_u32(buf, 20)),
            sh_link: endian.read_u32(buf, 24),
        }
    }
}

fn is_target_data_section_name(name: &[u8]) -> bool {
    name == b".rodata"
        || name.starts_with(b".rodata.")
        || name == b".data"
        || name.starts_with(b".data.")
}

fn cstr_at(table: &[u8], offset: usize) -> Option<&[u8]> {
    let tail = table.get(offset..)?;
    let nul = tail.iter().position(|&b| b == 0)?;
    Some(&tail[..nul])
}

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
            | (b"__TEXT", b"__literals")
            | (b"__TEXT", b"__const")
            | (b"__DATA_CONST", b"__const")
            | (b"__DATA", b"__const")
            | (b"__DATA", b"__data")
    )
}

fn is_scannable_coff_section_name(name: &[u8]) -> bool {
    name == b".rdata"
        || name.starts_with(b".rdata$")
        || name == b".data"
        || name.starts_with(b".data$")
}

fn parse_coff_strtab_offset(raw_tail: &[u8]) -> Option<usize> {
    let trimmed = trim_cstr_field(raw_tail);
    if trimmed.is_empty() || !trimmed.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let off = std::str::from_utf8(trimmed).ok()?.parse::<usize>().ok()?;
    (off >= 4).then_some(off)
}

fn scan_object_range(
    reader: &dyn RandomRead,
    base: u64,
    len: u64,
    needles: &PathLeakNeedles,
    out: &mut CanonicalPathLeaks,
) -> bool {
    if len < 4 {
        return false;
    }
    let mut magic = [0u8; 4];
    if !reader.read_exact_at(base, &mut magic) {
        return false;
    }
    if &magic == ELF_MAGIC {
        scan_elf_range(reader, base, len, needles, out)
    } else if &magic == MACHO_MAGIC_64_LE || &magic == MACHO_MAGIC_64_BE {
        scan_macho64_range(reader, base, len, needles, out)
    } else if &magic == MACHO_FAT_MAGIC || &magic == MACHO_FAT_CIGAM {
        // Fat/universal Mach-O headers are ignored; only single-arch Mach-O 64-bit objects are scanned.
        false
    } else if magic[0] == 0x64 && magic[1] == 0x86 {
        scan_coff_x86_64_range(reader, base, len, false, needles, out)
    } else if magic == COFF_BIGOBJ_MAGIC {
        scan_coff_x86_64_range(reader, base, len, true, needles, out)
    } else if magic[0] == b'M' && magic[1] == b'Z' {
        scan_pe32plus_x86_64_range(reader, base, len, needles, out)
    } else {
        false
    }
}

fn scan_pe32plus_x86_64_range(
    reader: &dyn RandomRead,
    base: u64,
    len: u64,
    needles: &PathLeakNeedles,
    out: &mut CanonicalPathLeaks,
) -> bool {
    if len < PE_DOS_HEADER_LEN || base.checked_add(len).is_none_or(|end| end > reader.len()) {
        return false;
    }

    let mut lfanew_buf = [0u8; 4];
    if !reader.read_exact_at(base + 0x3c, &mut lfanew_buf) {
        return false;
    }
    let e_lfanew = u64::from(Endian::Little.read_u32(&lfanew_buf, 0));
    if e_lfanew < PE_DOS_HEADER_LEN
        || e_lfanew
            .checked_add(PE_HEADER_PREFIX_LEN)
            .is_none_or(|end| end > len)
    {
        return false;
    }

    let mut hdr = [0u8; 26];
    if !reader.read_exact_at(base + e_lfanew, &mut hdr) {
        return false;
    }
    if &hdr[0..4] != b"PE\0\0" {
        return false;
    }
    let machine = Endian::Little.read_u16(&hdr, 4);
    let num_sections = u64::from(Endian::Little.read_u16(&hdr, 6));
    let size_of_opt_header = u64::from(Endian::Little.read_u16(&hdr, 20));
    let opt_magic = Endian::Little.read_u16(&hdr, 24);
    if machine != COFF_MACHINE_AMD64
        || num_sections == 0
        || num_sections > MAX_SECTIONS
        || size_of_opt_header < 2
        || opt_magic != PE_OPTIONAL_HDR64_MAGIC
    {
        return false;
    }

    let Some(sec_table_off) = e_lfanew
        .checked_add(24)
        .and_then(|o| o.checked_add(size_of_opt_header))
    else {
        return false;
    };
    let Some(sec_table_bytes) = num_sections.checked_mul(COFF_SECTION_HEADER_LEN) else {
        return false;
    };
    let Some(sec_table_end) = sec_table_off.checked_add(sec_table_bytes) else {
        return false;
    };
    if sec_table_end > len {
        return false;
    }

    for idx in 0..num_sections {
        let sec_hdr_off = base + sec_table_off + idx * COFF_SECTION_HEADER_LEN;
        let mut shdr = [0u8; 40];
        if !reader.read_exact_at(sec_hdr_off, &mut shdr) {
            return false;
        }

        let size_of_raw_data = u64::from(Endian::Little.read_u32(&shdr, 16));
        let ptr_to_raw_data = u64::from(Endian::Little.read_u32(&shdr, 20));
        let characteristics = Endian::Little.read_u32(&shdr, 36);

        if size_of_raw_data == 0
            || ptr_to_raw_data == 0
            || (characteristics & IMAGE_SCN_CNT_INITIALIZED_DATA) == 0
            || (characteristics & IMAGE_SCN_MEM_DISCARDABLE) != 0
            || (characteristics & IMAGE_SCN_MEM_READ) == 0
        {
            continue;
        }

        let name = trim_cstr_field(&shdr[0..8]);
        if !is_scannable_coff_section_name(name) {
            continue;
        }

        if ptr_to_raw_data < sec_table_end
            || !ptr_to_raw_data
                .checked_add(size_of_raw_data)
                .is_some_and(|end| end <= len)
        {
            return false;
        }

        if !scan_range_streaming(
            reader,
            base + ptr_to_raw_data,
            size_of_raw_data,
            needles,
            out,
        ) {
            return false;
        }
    }

    true
}

fn scan_coff_x86_64_range(
    reader: &dyn RandomRead,
    base: u64,
    len: u64,
    is_bigobj: bool,
    needles: &PathLeakNeedles,
    out: &mut CanonicalPathLeaks,
) -> bool {
    if base.checked_add(len).is_none_or(|end| end > reader.len()) {
        return false;
    }

    let (sec_table_off, num_sections, ptr_to_symtab, num_symbols, sym_len) = if is_bigobj {
        if len < COFF_BIGOBJ_HEADER_LEN {
            return false;
        }
        let mut hdr = [0u8; 56];
        if !reader.read_exact_at(base, &mut hdr) {
            return false;
        }
        let version = Endian::Little.read_u16(&hdr, 4);
        let machine = Endian::Little.read_u16(&hdr, 6);
        if hdr[0..4] != COFF_BIGOBJ_MAGIC
            || version < COFF_BIGOBJ_MIN_VERSION
            || machine != COFF_MACHINE_AMD64
            || hdr[12..28] != COFF_BIGOBJ_CLASS_ID
        {
            return false;
        }
        let num_sections = u64::from(Endian::Little.read_u32(&hdr, 44));
        if num_sections == 0 || num_sections > MAX_SECTIONS {
            return false;
        }
        let ptr_to_symtab = u64::from(Endian::Little.read_u32(&hdr, 48));
        let num_symbols = u64::from(Endian::Little.read_u32(&hdr, 52));
        (
            COFF_BIGOBJ_HEADER_LEN,
            num_sections,
            ptr_to_symtab,
            num_symbols,
            COFF_BIGOBJ_SYMBOL_LEN,
        )
    } else {
        if len < COFF_HEADER_LEN {
            return false;
        }
        let mut hdr = [0u8; 20];
        if !reader.read_exact_at(base, &mut hdr) {
            return false;
        }
        let machine = Endian::Little.read_u16(&hdr, 0);
        let num_sections = u64::from(Endian::Little.read_u16(&hdr, 2));
        let ptr_to_symtab = u64::from(Endian::Little.read_u32(&hdr, 8));
        let num_symbols = u64::from(Endian::Little.read_u32(&hdr, 12));
        let size_of_opt_hdr = Endian::Little.read_u16(&hdr, 16);
        if machine != COFF_MACHINE_AMD64
            || size_of_opt_hdr != 0
            || num_sections == 0
            || num_sections > MAX_SECTIONS
        {
            return false;
        }
        (
            COFF_HEADER_LEN,
            num_sections,
            ptr_to_symtab,
            num_symbols,
            COFF_SYMBOL_LEN,
        )
    };

    let Some(sec_table_bytes) = num_sections.checked_mul(COFF_SECTION_HEADER_LEN) else {
        return false;
    };
    let Some(sec_table_end) = sec_table_off.checked_add(sec_table_bytes) else {
        return false;
    };
    if sec_table_end > len {
        return false;
    }

    // Lazily load COFF string table when needed.
    let strtab_span: Option<(u64, u64)> = if ptr_to_symtab != 0 && ptr_to_symtab >= sec_table_end {
        num_symbols
            .checked_mul(sym_len)
            .and_then(|symtab_bytes| ptr_to_symtab.checked_add(symtab_bytes))
            .filter(|&strtab_off| {
                strtab_off >= sec_table_end
                    && strtab_off.checked_add(4).is_some_and(|end| end <= len)
            })
            .and_then(|strtab_off| {
                let mut sz_buf = [0u8; 4];
                if !reader.read_exact_at(base + strtab_off, &mut sz_buf) {
                    return None;
                }
                let strtab_size = u64::from(Endian::Little.read_u32(&sz_buf, 0));
                if (4..=MAX_COFF_STRING_TABLE_BYTES).contains(&strtab_size)
                    && strtab_off
                        .checked_add(strtab_size)
                        .is_some_and(|end| end <= len)
                {
                    Some((strtab_off, strtab_size))
                } else {
                    None
                }
            })
    } else {
        None
    };
    let mut strtab_loaded = false;
    let mut strtab: Option<Vec<u8>> = None;

    for idx in 0..num_sections {
        let sec_hdr_off = base + sec_table_off + idx * COFF_SECTION_HEADER_LEN;
        let mut shdr = [0u8; 40];
        if !reader.read_exact_at(sec_hdr_off, &mut shdr) {
            return false;
        }

        let size_of_raw_data = u64::from(Endian::Little.read_u32(&shdr, 16));
        let ptr_to_raw_data = u64::from(Endian::Little.read_u32(&shdr, 20));
        let characteristics = Endian::Little.read_u32(&shdr, 36);

        if size_of_raw_data == 0
            || ptr_to_raw_data == 0
            || (characteristics & IMAGE_SCN_CNT_INITIALIZED_DATA) == 0
            || (characteristics & IMAGE_SCN_MEM_DISCARDABLE) != 0
            || (characteristics & IMAGE_SCN_MEM_READ) == 0
        {
            continue;
        }

        let is_target_name = if shdr[0] == b'/' {
            let Some(str_off) = parse_coff_strtab_offset(&shdr[1..8]) else {
                return false;
            };
            if !strtab_loaded {
                strtab_loaded = true;
                if let Some((strtab_off, strtab_size)) = strtab_span
                    && let Ok(sz) = usize::try_from(strtab_size)
                {
                    let mut buf = vec![0u8; sz];
                    if reader.read_exact_at(base + strtab_off, &mut buf) {
                        strtab = Some(buf);
                    }
                }
            }
            let Some(table) = strtab.as_deref() else {
                return false;
            };
            let Some(name) = cstr_at(table, str_off) else {
                return false;
            };
            is_scannable_coff_section_name(name)
        } else {
            let name = trim_cstr_field(&shdr[0..8]);
            is_scannable_coff_section_name(name)
        };

        if !is_target_name {
            continue;
        }

        if ptr_to_raw_data < sec_table_end
            || !ptr_to_raw_data
                .checked_add(size_of_raw_data)
                .is_some_and(|end| end <= len)
        {
            return false;
        }

        if !scan_range_streaming(
            reader,
            base + ptr_to_raw_data,
            size_of_raw_data,
            needles,
            out,
        ) {
            return false;
        }
    }

    true
}

fn scan_reader(
    reader: &dyn RandomRead,
    needles: &PathLeakNeedles,
    raw_fallback: bool,
) -> PathLeakScanOutcome {
    let mut out = CanonicalPathLeaks::default();
    let total_len = reader.len();
    if total_len < 4 {
        if raw_fallback && total_len > 0 {
            scan_range_streaming(reader, 0, total_len, needles, &mut out);
        }
        return PathLeakScanOutcome {
            leaks: out,
            recognized_format: false,
        };
    }
    if total_len >= 8 {
        let mut head = [0u8; 8];
        if !reader.read_exact_at(0, &mut head) {
            return PathLeakScanOutcome {
                leaks: out,
                recognized_format: false,
            };
        }
        if &head == AR_MAGIC {
            match scan_ar_archive(reader, needles, &mut out, raw_fallback) {
                ArScanStatus::AllRecognized => {
                    return PathLeakScanOutcome {
                        leaks: out,
                        recognized_format: true,
                    };
                }
                ArScanStatus::ValidFramingWithUnrecognizedMember => {
                    return PathLeakScanOutcome {
                        leaks: out,
                        recognized_format: false,
                    };
                }
                ArScanStatus::FramingError => {
                    if raw_fallback {
                        scan_range_streaming(reader, 0, total_len, needles, &mut out);
                    }
                    return PathLeakScanOutcome {
                        leaks: out,
                        recognized_format: false,
                    };
                }
            }
        }
    }
    let recognized = scan_object_range(reader, 0, total_len, needles, &mut out);
    if !recognized && raw_fallback {
        scan_range_streaming(reader, 0, total_len, needles, &mut out);
    }
    PathLeakScanOutcome {
        leaks: out,
        recognized_format: recognized,
    }
}

fn scan_macho64_range(
    reader: &dyn RandomRead,
    base: u64,
    len: u64,
    needles: &PathLeakNeedles,
    out: &mut CanonicalPathLeaks,
) -> bool {
    if len < MACHO_HEADER_64_LEN || base.checked_add(len).is_none_or(|end| end > reader.len()) {
        return false;
    }

    let mut hdr = [0u8; 32];
    if !reader.read_exact_at(base, &mut hdr) {
        return false;
    }

    let endian = if &hdr[..4] == MACHO_MAGIC_64_LE {
        Endian::Little
    } else if &hdr[..4] == MACHO_MAGIC_64_BE {
        Endian::Big
    } else {
        return false;
    };

    let ncmds = endian.read_u32(&hdr, 16);
    let sizeofcmds = u64::from(endian.read_u32(&hdr, 20));
    if ncmds > MAX_MACHO_LOAD_COMMANDS {
        return false;
    }
    let Some(cmds_end) = MACHO_HEADER_64_LEN.checked_add(sizeofcmds) else {
        return false;
    };
    if cmds_end > len {
        return false;
    }

    let mut cmd_rel = MACHO_HEADER_64_LEN;
    let mut cmd_idx = 0u32;
    let mut total_sections = 0u64;

    while cmd_idx < ncmds {
        if cmd_rel.checked_add(8).is_none_or(|e| e > cmds_end) {
            return false;
        }
        let mut cmd_hdr = [0u8; 8];
        if !reader.read_exact_at(base + cmd_rel, &mut cmd_hdr) {
            return false;
        }
        let cmd = endian.read_u32(&cmd_hdr, 0);
        let cmdsize = endian.read_u32(&cmd_hdr, 4);
        let cmdsize_u64 = u64::from(cmdsize);
        if cmdsize < 8 || cmd_rel.checked_add(cmdsize_u64).is_none_or(|end| end > cmds_end) {
            return false;
        }

        if cmd == LC_SEGMENT_64 {
            if cmdsize_u64 < SEGMENT_COMMAND_64_LEN {
                return false;
            }
            let mut nsects_buf = [0u8; 4];
            if !reader.read_exact_at(base + cmd_rel + 64, &mut nsects_buf) {
                return false;
            }
            let nsects = endian.read_u32(&nsects_buf, 0);
            let sects_fit = u64::from(nsects)
                .checked_mul(SECTION_64_LEN)
                .and_then(|b| SEGMENT_COMMAND_64_LEN.checked_add(b))
                .is_some_and(|need| need <= cmdsize_u64);
            if !sects_fit {
                return false;
            }
            for i in 0..nsects {
                total_sections += 1;
                if total_sections > MAX_SECTIONS {
                    return false;
                }
                let sec_off =
                    base + cmd_rel + SEGMENT_COMMAND_64_LEN + u64::from(i) * SECTION_64_LEN;
                let mut sec = [0u8; 80];
                if !reader.read_exact_at(sec_off, &mut sec) {
                    return false;
                }
                let sectname = trim_cstr_field(&sec[0..16]);
                let segname = trim_cstr_field(&sec[16..32]);
                let size = endian.read_u64(&sec, 40);
                let offset = u64::from(endian.read_u32(&sec, 48));
                let flags = endian.read_u32(&sec, 64);

                if !is_target_macho_section(segname, sectname)
                    || size == 0
                    || offset == 0
                    || matches!(
                        flags & MACHO_SECTION_TYPE_MASK,
                        S_ZEROFILL | S_GB_ZEROFILL | S_THREAD_LOCAL_ZEROFILL
                    )
                {
                    continue;
                }
                if !offset.checked_add(size).is_some_and(|end| end <= len) {
                    return false;
                }
                if !scan_range_streaming(reader, base + offset, size, needles, out) {
                    return false;
                }
            }
        }

        cmd_rel += cmdsize_u64;
        cmd_idx += 1;
    }

    true
}

fn scan_elf_range(
    reader: &dyn RandomRead,
    base: u64,
    len: u64,
    needles: &PathLeakNeedles,
    out: &mut CanonicalPathLeaks,
) -> bool {
    if len < 16 {
        return false;
    }
    let Some(range_end) = base.checked_add(len) else {
        return false;
    };
    if range_end > reader.len() {
        return false;
    }

    let mut ident = [0u8; 16];
    if !reader.read_exact_at(base, &mut ident) || &ident[..4] != ELF_MAGIC {
        return false;
    }

    let (is_64, ehdr_len, min_shentsize) = match ident[4] {
        ELFCLASS32 => (false, 52u64, 40usize),
        ELFCLASS64 => (true, 64u64, 64usize),
        _ => return false,
    };
    let endian = match ident[5] {
        ELFDATA2LSB => Endian::Little,
        ELFDATA2MSB => Endian::Big,
        _ => return false,
    };

    if len < ehdr_len {
        return false;
    }

    let mut ehdr = [0u8; 64];
    if !reader.read_exact_at(base, &mut ehdr[..ehdr_len as usize]) {
        return false;
    }

    let e_type = endian.read_u16(&ehdr, 16);
    let (e_shoff, e_shentsize, e_shnum, e_shstrndx) = if is_64 {
        (
            endian.read_u64(&ehdr, 40),
            endian.read_u16(&ehdr, 58) as usize,
            endian.read_u16(&ehdr, 60),
            endian.read_u16(&ehdr, 62),
        )
    } else {
        (
            u64::from(endian.read_u32(&ehdr, 32)),
            endian.read_u16(&ehdr, 46) as usize,
            endian.read_u16(&ehdr, 48),
            endian.read_u16(&ehdr, 50),
        )
    };

    if e_shoff == 0 || e_shentsize < min_shentsize {
        return false;
    }

    let mut shnum = u64::from(e_shnum);
    let mut shstrndx = u64::from(e_shstrndx);
    if shnum == 0 || e_shstrndx == SHN_XINDEX {
        let Some(sh0_end) = e_shoff.checked_add(e_shentsize as u64) else {
            return false;
        };
        if sh0_end > len {
            return false;
        }
        let mut sh0_buf = [0u8; 64];
        if !reader.read_exact_at(base + e_shoff, &mut sh0_buf[..min_shentsize]) {
            return false;
        }
        let sh0 = parse_shdr(&sh0_buf[..min_shentsize], is_64, endian);
        if shnum == 0 {
            shnum = sh0.sh_size;
        }
        if e_shstrndx == SHN_XINDEX {
            shstrndx = u64::from(sh0.sh_link);
        }
    }

    if shnum == 0 || shnum > MAX_SECTIONS || shstrndx == 0 || shstrndx >= shnum {
        return false;
    }
    let Some(sh_table_bytes) = shnum.checked_mul(e_shentsize as u64) else {
        return false;
    };
    let Some(sh_table_end) = e_shoff.checked_add(sh_table_bytes) else {
        return false;
    };
    if sh_table_end > len {
        return false;
    }

    let mut shdr_buf = [0u8; 64];
    let shstr_hdr_off = base + e_shoff + shstrndx * (e_shentsize as u64);
    if !reader.read_exact_at(shstr_hdr_off, &mut shdr_buf[..min_shentsize]) {
        return false;
    }
    let shstr_hdr = parse_shdr(&shdr_buf[..min_shentsize], is_64, endian);
    if shstr_hdr.sh_type != SHT_STRTAB
        || shstr_hdr.sh_size == 0
        || shstr_hdr.sh_size > MAX_SHSTRTAB_BYTES
    {
        return false;
    }
    let Some(shstr_end) = shstr_hdr.sh_offset.checked_add(shstr_hdr.sh_size) else {
        return false;
    };
    if shstr_end > len {
        return false;
    }

    let Ok(shstr_len) = usize::try_from(shstr_hdr.sh_size) else {
        return false;
    };
    let mut shstrtab = vec![0u8; shstr_len];
    if !reader.read_exact_at(base + shstr_hdr.sh_offset, &mut shstrtab) {
        return false;
    }

    for idx in 0..shnum {
        let hdr_off = base + e_shoff + idx * (e_shentsize as u64);
        if !reader.read_exact_at(hdr_off, &mut shdr_buf[..min_shentsize]) {
            return false;
        }
        let shdr = parse_shdr(&shdr_buf[..min_shentsize], is_64, endian);
        let Some(name) = cstr_at(&shstrtab, shdr.sh_name as usize) else {
            return false;
        };
        if shdr.sh_type != SHT_NULL
            && shdr.sh_type != SHT_NOBITS
            && shdr.sh_size != 0
            && !shdr
                .sh_offset
                .checked_add(shdr.sh_size)
                .is_some_and(|end| end <= len)
        {
            return false;
        }
        if (shdr.sh_flags & SHF_ALLOC) == 0
            || (shdr.sh_flags & SHF_COMPRESSED) != 0
            || shdr.sh_size == 0
        {
            continue;
        }
        let is_target_progbits = shdr.sh_type == SHT_PROGBITS && is_target_data_section_name(name);
        let is_target_dynstr = matches!(e_type, ET_EXEC | ET_DYN)
            && shdr.sh_type == SHT_STRTAB
            && name == b".dynstr";
        if !is_target_progbits && !is_target_dynstr {
            continue;
        }
        if !scan_range_streaming(reader, base + shdr.sh_offset, shdr.sh_size, needles, out) {
            return false;
        }
    }

    true
}

fn parse_ar_decimal(field: &[u8]) -> Option<u64> {
    let s = std::str::from_utf8(field).ok()?.trim();
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>().ok()
}

fn lookup_gnu_extended_name(ext_names: &[u8], offset: usize) -> Option<&[u8]> {
    let tail = ext_names.get(offset..)?;
    if tail.is_empty() {
        return None;
    }
    let end = tail
        .iter()
        .position(|&b| b == b'/' || b == b'\n' || b == b'\0')
        .unwrap_or(tail.len());
    (end > 0).then_some(&tail[..end])
}

fn scan_ar_archive(
    reader: &dyn RandomRead,
    needles: &PathLeakNeedles,
    out: &mut CanonicalPathLeaks,
    raw_fallback_on_unrecognized_member: bool,
) -> ArScanStatus {
    let total_len = reader.len();
    let mut ext_names: Vec<u8> = Vec::new();
    let mut offset: u64 = 8;
    let mut all_members_recognized = true;

    while offset < total_len {
        let Some(data_start) = offset.checked_add(AR_HEADER_LEN) else {
            return ArScanStatus::FramingError;
        };
        if data_start > total_len {
            return ArScanStatus::FramingError;
        }
        let mut hdr = [0u8; 60];
        if !reader.read_exact_at(offset, &mut hdr) {
            return ArScanStatus::FramingError;
        }
        if &hdr[58..60] != b"\x60\n" {
            return ArScanStatus::FramingError;
        }
        let Some(size) = parse_ar_decimal(&hdr[48..58]) else {
            return ArScanStatus::FramingError;
        };
        let Some(data_end) = data_start.checked_add(size) else {
            return ArScanStatus::FramingError;
        };
        if data_end > total_len {
            return ArScanStatus::FramingError;
        }
        let Some(next_offset) = data_end.checked_add(size & 1) else {
            return ArScanStatus::FramingError;
        };
        if next_offset > total_len {
            return ArScanStatus::FramingError;
        }

        let name_field = &hdr[0..16];
        if name_field == b"//              " {
            if size > MAX_AR_EXTENDED_NAMES_BYTES {
                return ArScanStatus::FramingError;
            }
            let Ok(table_len) = usize::try_from(size) else {
                return ArScanStatus::FramingError;
            };
            let mut table = vec![0u8; table_len];
            if !reader.read_exact_at(data_start, &mut table) {
                return ArScanStatus::FramingError;
            }
            ext_names = table;
            offset = next_offset;
            continue;
        }
        if name_field == b"/               " || name_field.starts_with(b"/SYM64/") {
            offset = next_offset;
            continue;
        }

        let mut member_data_start = data_start;
        let mut member_data_len = size;
        let mut bsd_name_buf = Vec::new();
        let resolved_name: &[u8] = if let Some(rest) = name_field.strip_prefix(b"#1/") {
            let Some(name_len) = parse_ar_decimal(rest) else {
                return ArScanStatus::FramingError;
            };
            if name_len > MAX_BSD_AR_NAME_LEN {
                return ArScanStatus::FramingError;
            }
            let Some(rem) = size.checked_sub(name_len) else {
                return ArScanStatus::FramingError;
            };
            bsd_name_buf.resize(name_len as usize, 0);
            if !reader.read_exact_at(data_start, &mut bsd_name_buf) {
                return ArScanStatus::FramingError;
            }
            while bsd_name_buf.last() == Some(&0) {
                bsd_name_buf.pop();
            }
            member_data_start = data_start + name_len;
            member_data_len = rem;
            &bsd_name_buf
        } else if let Some(rest) = name_field.strip_prefix(b"/") {
            let Some(ext_off) = parse_ar_decimal(rest).and_then(|v| usize::try_from(v).ok()) else {
                return ArScanStatus::FramingError;
            };
            let Some(name) = lookup_gnu_extended_name(&ext_names, ext_off) else {
                return ArScanStatus::FramingError;
            };
            name
        } else {
            let mut end = name_field.len();
            while end > 0 && name_field[end - 1] == b' ' {
                end -= 1;
            }
            while end > 0 && name_field[end - 1] == b'/' {
                end -= 1;
            }
            &name_field[..end]
        };

        if resolved_name == b"lib.rmeta"
            || resolved_name.ends_with(b".rmeta")
            || resolved_name == b"__.SYMDEF"
            || resolved_name == b"__.SYMDEF SORTED"
        {
            offset = next_offset;
            continue;
        }

        if member_data_len < 4
            || !scan_object_range(reader, member_data_start, member_data_len, needles, out)
        {
            all_members_recognized = false;
            if raw_fallback_on_unrecognized_member
                && !scan_range_streaming(reader, member_data_start, member_data_len, needles, out)
            {
                return ArScanStatus::FramingError;
            }
        }

        offset = next_offset;
    }

    if all_members_recognized {
        ArScanStatus::AllRecognized
    } else {
        ArScanStatus::ValidFramingWithUnrecognizedMember
    }
}

fn common_needle_prefix(needles: &PathLeakNeedles) -> &[u8] {
    let mut iter = needles
        .src_needles
        .iter()
        .chain(needles.out_needles.iter())
        .filter(|n| !n.is_empty());
    let Some(first) = iter.next() else {
        return &[];
    };
    let mut prefix = first.as_slice();
    for n in iter {
        let common = prefix
            .iter()
            .zip(n.iter())
            .take_while(|(a, b)| a == b)
            .count();
        prefix = &prefix[..common];
        if prefix.is_empty() {
            break;
        }
    }
    prefix
}

#[inline]
fn byte_rarity_rank(b: u8) -> u8 {
    match b {
        0x00 => 0,
        b' ' | b'/' | b'.' | b'-' => 1,
        b'e' | b't' | b'a' | b'o' | b'i' | b'n' | b's' | b'r' => 2,
        b'0'..=b'9' => 3,
        b'l' | b'd' | b'u' | b'c' | b'm' | b'p' | b'_' => 4,
        b'h' | b'g' | b'b' | b'f' | b'y' | b'w' | b'k' | b'v' => 5,
        b'x' | b'z' | b'j' | b'q' => 7,
        _ => 6,
    }
}

#[inline]
fn pick_anchor_index(needle: &[u8]) -> usize {
    let mut best_idx = 0usize;
    let mut best_rank = 0u8;
    for (idx, &b) in needle.iter().enumerate() {
        let rank = byte_rarity_rank(b);
        if rank > best_rank {
            best_rank = rank;
            best_idx = idx;
        }
    }
    best_idx
}

#[inline]
fn find_byte_simd(haystack: &[u8], byte: u8) -> Option<usize> {
    if haystack.is_empty() {
        return None;
    }
    #[cfg(unix)]
    {
        // SAFETY: `haystack.as_ptr()` is valid for `haystack.len()` bytes; `memchr` only reads
        // within `[ptr, ptr + len)` and returns either null or a pointer inside that slice.
        let ptr = unsafe {
            libc::memchr(
                haystack.as_ptr().cast::<libc::c_void>(),
                libc::c_int::from(byte),
                haystack.len(),
            )
        };
        if ptr.is_null() {
            None
        } else {
            // SAFETY: `libc::memchr` guarantees `ptr` points within `[haystack.as_ptr(),
            // haystack.as_ptr() + haystack.len())`, both are in the same Rust slice allocation
            // (`len <= isize::MAX`), and `ptr >= haystack.as_ptr()`.
            Some(unsafe { ptr.cast::<u8>().offset_from(haystack.as_ptr()) as usize })
        }
    }
    #[cfg(not(unix))]
    {
        haystack.iter().position(|&b| b == byte)
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_range_streaming_sequential(
    reader: &dyn RandomRead,
    start: u64,
    len: u64,
    needles: &PathLeakNeedles,
    max_needle: usize,
    shared_prefix: &[u8],
    use_shared_prefix: bool,
    found_src: &AtomicBool,
    found_out: &AtomicBool,
) -> bool {
    let overlap = max_needle - 1;
    let mut buf = vec![0u8; overlap + CHUNK_SIZE];
    let mut carry = 0usize;
    let mut pos = 0u64;

    while pos < len && !(found_src.load(Ordering::Relaxed) && found_out.load(Ordering::Relaxed)) {
        let to_read = (len - pos).min(CHUNK_SIZE as u64) as usize;
        let Some(read_off) = start.checked_add(pos) else {
            return false;
        };
        if !reader.read_exact_at(read_off, &mut buf[carry..carry + to_read]) {
            return false;
        }
        let window_len = carry + to_read;
        let window = &buf[..window_len];

        if !use_shared_prefix || contains_subslice(window, shared_prefix) {
            if !found_src.load(Ordering::Relaxed)
                && needles
                    .src_needles
                    .iter()
                    .any(|n| !n.is_empty() && contains_subslice(window, n))
            {
                found_src.store(true, Ordering::Relaxed);
            }
            if !found_out.load(Ordering::Relaxed)
                && needles
                    .out_needles
                    .iter()
                    .any(|n| !n.is_empty() && contains_subslice(window, n))
            {
                found_out.store(true, Ordering::Relaxed);
            }
        }

        let new_carry = window_len.min(overlap);
        buf.copy_within(window_len - new_carry..window_len, 0);
        carry = new_carry;
        pos += to_read as u64;
    }

    true
}

fn scan_range_streaming(
    reader: &dyn RandomRead,
    start: u64,
    len: u64,
    needles: &PathLeakNeedles,
    out: &mut CanonicalPathLeaks,
) -> bool {
    let max_needle = needles
        .src_needles
        .iter()
        .chain(needles.out_needles.iter())
        .filter(|n| !n.is_empty())
        .map(Vec::len)
        .max()
        .unwrap_or(0);
    if max_needle == 0 || len == 0 || out.both() {
        return true;
    }

    // When all needles share a prefix >= 4 bytes (e.g., `/__shardc__/` in linux-ns bwrap mode),
    // one SIMD prefilter scan per chunk skips all individual needle checks on 99.99%+ of chunks.
    let shared_prefix = common_needle_prefix(needles);
    let use_shared_prefix = shared_prefix.len() >= 4;

    let threads = if len >= PARALLEL_SCAN_THRESHOLD_BYTES {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .min(PARALLEL_SCAN_MAX_THREADS)
            .min(usize::try_from(len / (4 * 1024 * 1024)).unwrap_or(usize::MAX))
            .max(1)
    } else {
        1
    };

    let found_src = AtomicBool::new(out.embeds_src);
    let found_out = AtomicBool::new(out.embeds_out);

    let ok = if threads <= 1 {
        scan_range_streaming_sequential(
            reader,
            start,
            len,
            needles,
            max_needle,
            shared_prefix,
            use_shared_prefix,
            &found_src,
            &found_out,
        )
    } else {
        let overlap = (max_needle - 1) as u64;
        let chunk_size = len / (threads as u64);
        let mut slices = Vec::with_capacity(threads);
        for idx in 0..threads {
            let chunk_start = (idx as u64) * chunk_size;
            let chunk_end = if idx + 1 == threads {
                len
            } else {
                ((idx as u64) + 1) * chunk_size
            };
            let extra = overlap.min(len - chunk_end);
            let slice_len = (chunk_end - chunk_start) + extra;
            let Some(slice_start) = start.checked_add(chunk_start) else {
                return false;
            };
            slices.push((slice_start, slice_len));
        }

        std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(slices.len());
            for (slice_start, slice_len) in slices {
                let found_src = &found_src;
                let found_out = &found_out;
                handles.push(s.spawn(move || {
                    scan_range_streaming_sequential(
                        reader,
                        slice_start,
                        slice_len,
                        needles,
                        max_needle,
                        shared_prefix,
                        use_shared_prefix,
                        found_src,
                        found_out,
                    )
                }));
            }
            let mut all_ok = true;
            for handle in handles {
                match handle.join() {
                    Ok(res) => all_ok &= res,
                    Err(_) => all_ok = false,
                }
            }
            all_ok
        })
    };

    out.embeds_src |= found_src.load(Ordering::Relaxed);
    out.embeds_out |= found_out.load(Ordering::Relaxed);
    ok
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > haystack.len() {
        return false;
    }
    let anchor_idx = pick_anchor_index(needle);
    let anchor = needle[anchor_idx];
    let tail_after_anchor = needle.len() - 1 - anchor_idx;
    let mut start = 0usize;
    while start + needle.len() <= haystack.len() {
        let search_start = start + anchor_idx;
        let search_end = haystack.len() - tail_after_anchor;
        if let Some(rel) = find_byte_simd(&haystack[search_start..search_end], anchor) {
            let cand = start + rel;
            if &haystack[cand..cand + needle.len()] == needle {
                return true;
            }
            start = cand + 1;
        } else {
            break;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    struct SyntheticSection<'a> {
        name: &'a [u8],
        sh_type: u32,
        sh_flags: u64,
        data: &'a [u8],
    }

    fn push_u16(out: &mut Vec<u8>, endian: Endian, v: u16) {
        match endian {
            Endian::Little => out.extend_from_slice(&v.to_le_bytes()),
            Endian::Big => out.extend_from_slice(&v.to_be_bytes()),
        }
    }

    fn push_u32(out: &mut Vec<u8>, endian: Endian, v: u32) {
        match endian {
            Endian::Little => out.extend_from_slice(&v.to_le_bytes()),
            Endian::Big => out.extend_from_slice(&v.to_be_bytes()),
        }
    }

    fn push_u64(out: &mut Vec<u8>, endian: Endian, v: u64) {
        match endian {
            Endian::Little => out.extend_from_slice(&v.to_le_bytes()),
            Endian::Big => out.extend_from_slice(&v.to_be_bytes()),
        }
    }

    fn build_synthetic_elf(
        is_64: bool,
        endian: Endian,
        sections: &[SyntheticSection<'_>],
        force_extended_shnum: bool,
    ) -> Vec<u8> {
        let ehdr_size = if is_64 { 64usize } else { 52usize };
        let shdr_size = if is_64 { 64usize } else { 40usize };

        // Build .shstrtab with leading NUL + section names + ".shstrtab\0"
        let mut shstrtab = vec![0u8];
        let mut name_offsets = Vec::with_capacity(sections.len() + 2);
        // index 0 is SHT_NULL
        name_offsets.push(0u32);
        for s in sections {
            name_offsets.push(shstrtab.len() as u32);
            shstrtab.extend_from_slice(s.name);
            shstrtab.push(0);
        }
        let shstrtab_name_off = shstrtab.len() as u32;
        shstrtab.extend_from_slice(b".shstrtab\0");
        name_offsets.push(shstrtab_name_off);

        let mut out = vec![0u8; ehdr_size];
        out[0..4].copy_from_slice(ELF_MAGIC);
        out[4] = if is_64 { ELFCLASS64 } else { ELFCLASS32 };
        out[5] = match endian {
            Endian::Little => ELFDATA2LSB,
            Endian::Big => ELFDATA2MSB,
        };
        out[6] = 1; // EV_CURRENT

        let mut sec_offsets_and_sizes = Vec::with_capacity(sections.len() + 2);
        // SHT_NULL
        sec_offsets_and_sizes.push((0u64, 0u64));
        for s in sections {
            let off = out.len() as u64;
            out.extend_from_slice(s.data);
            sec_offsets_and_sizes.push((off, s.data.len() as u64));
        }
        let shstrtab_off = out.len() as u64;
        out.extend_from_slice(&shstrtab);
        sec_offsets_and_sizes.push((shstrtab_off, shstrtab.len() as u64));

        let shoff = out.len() as u64;
        let total_shnum = sections.len() + 2; // SHT_NULL + sections + .shstrtab
        let shstrndx = total_shnum - 1;

        // SHT_NULL (index 0)
        write_shdr(
            &mut out,
            is_64,
            endian,
            0,
            0,
            0,
            0,
            if force_extended_shnum {
                total_shnum as u64
            } else {
                0
            },
            if force_extended_shnum {
                shstrndx as u32
            } else {
                0
            },
        );
        for (i, s) in sections.iter().enumerate() {
            let (off, sz) = sec_offsets_and_sizes[i + 1];
            write_shdr(
                &mut out,
                is_64,
                endian,
                name_offsets[i + 1],
                s.sh_type,
                s.sh_flags,
                off,
                sz,
                0,
            );
        }
        // .shstrtab
        let (off, sz) = sec_offsets_and_sizes[shstrndx];
        write_shdr(
            &mut out,
            is_64,
            endian,
            name_offsets[shstrndx],
            3, // SHT_STRTAB
            0,
            off,
            sz,
            0,
        );

        let e_shnum_field = if force_extended_shnum {
            0u16
        } else {
            total_shnum as u16
        };
        let e_shstrndx_field = if force_extended_shnum {
            SHN_XINDEX
        } else {
            shstrndx as u16
        };

        let mut hdr_patch = Vec::new();
        if is_64 {
            // Patch e_shoff (40), e_shentsize (58), e_shnum (60), e_shstrndx (62)
            push_u64(&mut hdr_patch, endian, shoff);
            out[40..48].copy_from_slice(&hdr_patch);
            hdr_patch.clear();
            push_u16(&mut hdr_patch, endian, shdr_size as u16);
            push_u16(&mut hdr_patch, endian, e_shnum_field);
            push_u16(&mut hdr_patch, endian, e_shstrndx_field);
            out[58..64].copy_from_slice(&hdr_patch);
        } else {
            push_u32(&mut hdr_patch, endian, shoff as u32);
            out[32..36].copy_from_slice(&hdr_patch);
            hdr_patch.clear();
            push_u16(&mut hdr_patch, endian, shdr_size as u16);
            push_u16(&mut hdr_patch, endian, e_shnum_field);
            push_u16(&mut hdr_patch, endian, e_shstrndx_field);
            out[46..52].copy_from_slice(&hdr_patch);
        }

        out
    }

    #[allow(clippy::too_many_arguments)]
    fn write_shdr(
        out: &mut Vec<u8>,
        is_64: bool,
        endian: Endian,
        sh_name: u32,
        sh_type: u32,
        sh_flags: u64,
        sh_offset: u64,
        sh_size: u64,
        sh_link: u32,
    ) {
        if is_64 {
            push_u32(out, endian, sh_name);
            push_u32(out, endian, sh_type);
            push_u64(out, endian, sh_flags);
            push_u64(out, endian, 0); // sh_addr
            push_u64(out, endian, sh_offset);
            push_u64(out, endian, sh_size);
            push_u32(out, endian, sh_link);
            push_u32(out, endian, 0); // sh_info
            push_u64(out, endian, 1); // sh_addralign
            push_u64(out, endian, 0); // sh_entsize
        } else {
            push_u32(out, endian, sh_name);
            push_u32(out, endian, sh_type);
            push_u32(out, endian, sh_flags as u32);
            push_u32(out, endian, 0); // sh_addr
            push_u32(out, endian, sh_offset as u32);
            push_u32(out, endian, sh_size as u32);
            push_u32(out, endian, sh_link);
            push_u32(out, endian, 0); // sh_info
            push_u32(out, endian, 1); // sh_addralign
            push_u32(out, endian, 0); // sh_entsize
        }
    }

    fn push_ar_member(archive: &mut Vec<u8>, name_field: &[u8; 16], body: &[u8]) {
        archive.extend_from_slice(name_field);
        archive.extend_from_slice(b"0           "); // 12 bytes date
        archive.extend_from_slice(b"0     "); // 6 bytes uid
        archive.extend_from_slice(b"0     "); // 6 bytes gid
        archive.extend_from_slice(b"100644  "); // 8 bytes mode
        let size_str = format!("{:<10}", body.len());
        archive.extend_from_slice(size_str.as_bytes());
        archive.extend_from_slice(b"\x60\n");
        archive.extend_from_slice(body);
        if body.len() & 1 == 1 {
            archive.push(b'\n');
        }
    }

    #[test]
    fn elf64_lsb_detects_src_ws_and_out_in_rodata_and_data_and_ignores_debug_and_comment() {
        let needles = PathLeakNeedles::canonical_bwrap();

        let elf_both = build_synthetic_elf(
            true,
            Endian::Little,
            &[
                SyntheticSection {
                    name: b".rodata",
                    sh_type: SHT_PROGBITS,
                    sh_flags: SHF_ALLOC,
                    data: b"prefix/__shardc__/src/foo.rs\0/__shardc__/ws/bar.rs",
                },
                SyntheticSection {
                    name: b".data.rel.ro",
                    sh_type: SHT_PROGBITS,
                    sh_flags: SHF_ALLOC,
                    data: b"path=/__shardc__/out/gen.rs\0",
                },
                SyntheticSection {
                    name: b".debug_str",
                    sh_type: SHT_PROGBITS,
                    sh_flags: 0,
                    data: b"/__shardc__/src/ignored.rs",
                },
                SyntheticSection {
                    name: b".comment",
                    sh_type: SHT_PROGBITS,
                    sh_flags: 0,
                    data: b"/__shardc__/out/ignored.rs",
                },
                SyntheticSection {
                    name: b".rodata.z",
                    sh_type: SHT_PROGBITS,
                    sh_flags: SHF_ALLOC | SHF_COMPRESSED,
                    data: b"/__shardc__/src/compressed.rs",
                },
            ],
            false,
        );
        let res = scan_bytes_for_canonical_path_leaks(&elf_both, &needles);
        assert_eq!(
            res,
            CanonicalPathLeaks {
                embeds_src: true,
                embeds_out: true,
            }
        );

        let elf_ws_only = build_synthetic_elf(
            true,
            Endian::Little,
            &[
                SyntheticSection {
                    name: b".rodata",
                    sh_type: SHT_PROGBITS,
                    sh_flags: SHF_ALLOC,
                    data: b"ws=/__shardc__/ws/crates/a",
                },
                SyntheticSection {
                    name: b".debug_str",
                    sh_type: SHT_PROGBITS,
                    sh_flags: SHF_ALLOC, // even if SHF_ALLOC, .debug_str is not a target section
                    data: b"/__shardc__/out/ignored",
                },
                SyntheticSection {
                    name: b".comment",
                    sh_type: SHT_PROGBITS,
                    sh_flags: 0,
                    data: b"/__shardc__/out/ignored",
                },
                SyntheticSection {
                    name: b".rodata.z",
                    sh_type: SHT_PROGBITS,
                    sh_flags: SHF_ALLOC | SHF_COMPRESSED,
                    data: b"/__shardc__/out/compressed",
                },
            ],
            false,
        );
        let res_ws = scan_bytes_for_canonical_path_leaks(&elf_ws_only, &needles);
        assert_eq!(
            res_ws,
            CanonicalPathLeaks {
                embeds_src: true,
                embeds_out: false,
            }
        );
    }

    #[test]
    fn elf32_msb_detects_leaks() {
        let needles = PathLeakNeedles::canonical_bwrap();
        let elf = build_synthetic_elf(
            false,
            Endian::Big,
            &[SyntheticSection {
                name: b".rodata.str1.1",
                sh_type: SHT_PROGBITS,
                sh_flags: SHF_ALLOC,
                data: b"hello /__shardc__/src/main.rs\0",
            }],
            false,
        );
        let res = scan_bytes_for_canonical_path_leaks(&elf, &needles);
        assert_eq!(
            res,
            CanonicalPathLeaks {
                embeds_src: true,
                embeds_out: false,
            }
        );
    }

    #[test]
    fn elf64_extended_section_numbering_works() {
        let needles = PathLeakNeedles::canonical_bwrap();
        let elf = build_synthetic_elf(
            true,
            Endian::Little,
            &[SyntheticSection {
                name: b".rodata",
                sh_type: SHT_PROGBITS,
                sh_flags: SHF_ALLOC,
                data: b"/__shardc__/src/ext.rs",
            }],
            true,
        );
        let res = scan_bytes_for_canonical_path_leaks(&elf, &needles);
        assert_eq!(
            res,
            CanonicalPathLeaks {
                embeds_src: true,
                embeds_out: false,
            }
        );
    }

    #[test]
    fn unix_ar_rlib_scans_object_members_handles_gnu_extended_names_and_skips_rmeta() {
        let needles = PathLeakNeedles::canonical_bwrap();
        let rmeta_elf = build_synthetic_elf(
            true,
            Endian::Little,
            &[SyntheticSection {
                name: b".rodata",
                sh_type: SHT_PROGBITS,
                sh_flags: SHF_ALLOC,
                data: b"/__shardc__/src/must_be_skipped.rs",
            }],
            false,
        );
        let obj_elf = build_synthetic_elf(
            true,
            Endian::Little,
            &[SyntheticSection {
                name: b".rodata",
                sh_type: SHT_PROGBITS,
                sh_flags: SHF_ALLOC,
                data: b"/__shardc__/out/generated.rs",
            }],
            false,
        );

        let mut archive = AR_MAGIC.to_vec();
        // Symbol table "/"
        push_ar_member(&mut archive, b"/               ", b"\x00\x00\x00\x00");
        // GNU extended filename table "//"
        push_ar_member(
            &mut archive,
            b"//              ",
            b"very_long_crate_name-0123456789abcdef.rcgu.o/\n",
        );
        // lib.rmeta (contains /__shardc__/src inside an ELF section — MUST be skipped)
        push_ar_member(&mut archive, b"lib.rmeta/      ", &rmeta_elf);
        // Extended-named ELF object at offset 0 in "//"
        push_ar_member(&mut archive, b"/0              ", &obj_elf);

        let res = scan_bytes_for_canonical_path_leaks(&archive, &needles);
        assert_eq!(
            res,
            CanonicalPathLeaks {
                embeds_src: false,
                embeds_out: true,
            }
        );

        // Also verify BSD #1/<len> extended member names: skip .rmeta, scan .o
        let mut bsd_archive = AR_MAGIC.to_vec();
        let mut bsd_rmeta = b"long_crate.rmeta\0\0\0\0".to_vec(); // 20 bytes
        bsd_rmeta.extend_from_slice(&rmeta_elf);
        push_ar_member(&mut bsd_archive, b"#1/20           ", &bsd_rmeta);
        let mut bsd_obj = b"long_object_name.o\0\0".to_vec(); // 20 bytes
        bsd_obj.extend_from_slice(&obj_elf);
        push_ar_member(&mut bsd_archive, b"#1/20           ", &bsd_obj);
        assert_eq!(
            scan_bytes_for_canonical_path_leaks(&bsd_archive, &needles),
            CanonicalPathLeaks {
                embeds_src: false,
                embeds_out: true,
            }
        );
    }

    #[test]
    fn streaming_chunk_boundary_overlap_detects_split_needle_in_file() {
        let needles = PathLeakNeedles::canonical_bwrap();
        let mut rodata = vec![b'A'; 70 * 1024];
        let needle = b"/__shardc__/src";
        // Place needle straddling the exact 64 KiB (65536) chunk boundary.
        let split_offset = 65530usize;
        rodata[split_offset..split_offset + needle.len()].copy_from_slice(needle);

        let elf = build_synthetic_elf(
            true,
            Endian::Little,
            &[SyntheticSection {
                name: b".rodata",
                sh_type: SHT_PROGBITS,
                sh_flags: SHF_ALLOC,
                data: &rodata,
            }],
            false,
        );

        let mut tmp = NamedTempFile::new().expect("create temp file");
        tmp.write_all(&elf).expect("write synthetic ELF");
        tmp.flush().expect("flush temp file");
        let file = tmp.reopen().expect("reopen temp file");
        let file_len = file.metadata().expect("metadata").len();

        let res = scan_file_for_canonical_path_leaks(&file, file_len, &needles);
        assert_eq!(
            res,
            CanonicalPathLeaks {
                embeds_src: true,
                embeds_out: false,
            }
        );
    }

    #[test]
    fn non_ns_needles_match_both_sandbox_root_and_canonical_prefix() {
        let needles = PathLeakNeedles::for_non_ns_sandbox("/tmp/job123/");
        assert!(needles.src_needles.contains(&b"/tmp/job123/src".to_vec()));
        assert!(needles.src_needles.contains(&b"/tmp/job123/ws".to_vec()));
        assert!(needles.out_needles.contains(&b"/tmp/job123/out".to_vec()));
        assert!(needles.src_needles.contains(&b"/__shardc__/src".to_vec()));
        assert!(needles.src_needles.contains(&b"/__shardc__/ws".to_vec()));
        assert!(needles.out_needles.contains(&b"/__shardc__/out".to_vec()));

        for (payload, expected_src, expected_out) in [
            (b"/tmp/job123/src/lib.rs".as_slice(), true, false),
            (b"/tmp/job123/ws/crates/a.rs".as_slice(), true, false),
            (b"/tmp/job123/out/gen.rs".as_slice(), false, true),
            (b"/__shardc__/src/lib.rs".as_slice(), true, false),
            (b"/__shardc__/ws/lib.rs".as_slice(), true, false),
            (b"/__shardc__/out/gen.rs".as_slice(), false, true),
        ] {
            let elf = build_synthetic_elf(
                true,
                Endian::Little,
                &[SyntheticSection {
                    name: b".rodata",
                    sh_type: SHT_PROGBITS,
                    sh_flags: SHF_ALLOC,
                    data: payload,
                }],
                false,
            );
            let res = scan_bytes_for_canonical_path_leaks(&elf, &needles);
            assert_eq!(
                res,
                CanonicalPathLeaks {
                    embeds_src: expected_src,
                    embeds_out: expected_out,
                },
                "failed for payload {:?}",
                std::str::from_utf8(payload)
            );
        }

        let root_only = PathLeakNeedles::for_non_ns_sandbox("/");
        assert_eq!(root_only.src_needles.len(), 2);
        assert_eq!(root_only.out_needles.len(), 1);

        let dedup = PathLeakNeedles::for_non_ns_sandbox("/__shardc__/");
        assert_eq!(dedup.src_needles.len(), 2);
        assert_eq!(dedup.out_needles.len(), 1);
    }

    #[test]
    fn malformed_and_non_elf_inputs_return_false_without_panicking() {
        let needles = PathLeakNeedles::canonical_bwrap();

        // Empty and non-ELF
        assert_eq!(
            scan_bytes_for_canonical_path_leaks(b"", &needles),
            CanonicalPathLeaks::default()
        );
        assert_eq!(
            scan_bytes_for_canonical_path_leaks(b"not an elf /__shardc__/src", &needles),
            CanonicalPathLeaks::default()
        );

        // Truncated ELF
        assert_eq!(
            scan_bytes_for_canonical_path_leaks(b"\x7fELF\x02\x01\x01\x00", &needles),
            CanonicalPathLeaks::default()
        );

        // Invalid e_shoff
        let mut bad_shoff = vec![0u8; 64];
        bad_shoff[0..4].copy_from_slice(ELF_MAGIC);
        bad_shoff[4] = ELFCLASS64;
        bad_shoff[5] = ELFDATA2LSB;
        bad_shoff[40..48].copy_from_slice(&u64::MAX.to_le_bytes());
        bad_shoff[58..60].copy_from_slice(&64u16.to_le_bytes());
        bad_shoff[60..62].copy_from_slice(&1u16.to_le_bytes());
        bad_shoff[62..64].copy_from_slice(&0u16.to_le_bytes());
        assert_eq!(
            scan_bytes_for_canonical_path_leaks(&bad_shoff, &needles),
            CanonicalPathLeaks::default()
        );

        // Giant sh_size
        let mut giant_sh_size = build_synthetic_elf(
            true,
            Endian::Little,
            &[SyntheticSection {
                name: b".rodata",
                sh_type: SHT_PROGBITS,
                sh_flags: SHF_ALLOC,
                data: b"/__shardc__/src",
            }],
            false,
        );
        // Corrupt section 1's sh_size to u64::MAX
        let shoff = u64::from_le_bytes(giant_sh_size[40..48].try_into().unwrap()) as usize;
        let sec1_sh_size_off = shoff + 64 + 32;
        giant_sh_size[sec1_sh_size_off..sec1_sh_size_off + 8]
            .copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(
            scan_bytes_for_canonical_path_leaks(&giant_sh_size, &needles),
            CanonicalPathLeaks::default()
        );

        // Truncated ar header
        let mut trunc_ar = AR_MAGIC.to_vec();
        trunc_ar.extend_from_slice(b"foo.o/");
        assert_eq!(
            scan_bytes_for_canonical_path_leaks(&trunc_ar, &needles),
            CanonicalPathLeaks::default()
        );

        // Invalid ar size
        let mut bad_ar_size = AR_MAGIC.to_vec();
        bad_ar_size.extend_from_slice(b"foo.o/          ");
        bad_ar_size.extend_from_slice(b"0           0     0     100644  ");
        bad_ar_size.extend_from_slice(b"not_a_num ");
        bad_ar_size.extend_from_slice(b"\x60\n");
        assert_eq!(
            scan_bytes_for_canonical_path_leaks(&bad_ar_size, &needles),
            CanonicalPathLeaks::default()
        );

        // Oversized "//" table claim (> 16 MiB or > len)
        let mut giant_ext_ar = AR_MAGIC.to_vec();
        giant_ext_ar.extend_from_slice(b"//              ");
        giant_ext_ar.extend_from_slice(b"0           0     0     100644  ");
        giant_ext_ar.extend_from_slice(b"999999999 ");
        giant_ext_ar.extend_from_slice(b"\x60\n");
        assert_eq!(
            scan_bytes_for_canonical_path_leaks(&giant_ext_ar, &needles),
            CanonicalPathLeaks::default()
        );
    }

    struct SyntheticMachoSection<'a> {
        segname: &'a [u8],
        sectname: &'a [u8],
        flags: u32,
        data: &'a [u8],
    }

    fn write_fixed_16(out: &mut Vec<u8>, name: &[u8]) {
        let mut buf = [0u8; 16];
        let n = name.len().min(16);
        buf[..n].copy_from_slice(&name[..n]);
        out.extend_from_slice(&buf);
    }

    fn build_synthetic_macho64(
        endian: Endian,
        sections: &[SyntheticMachoSection<'_>],
    ) -> Vec<u8> {
        let cmdsize =
            SEGMENT_COMMAND_64_LEN as usize + sections.len() * (SECTION_64_LEN as usize);
        let data_start = (MACHO_HEADER_64_LEN as usize) + cmdsize;

        let mut out = Vec::new();
        // mach_header_64 (32 bytes)
        match endian {
            Endian::Little => out.extend_from_slice(MACHO_MAGIC_64_LE),
            Endian::Big => out.extend_from_slice(MACHO_MAGIC_64_BE),
        }
        push_u32(&mut out, endian, 0x0100_000c); // CPU_TYPE_ARM64
        push_u32(&mut out, endian, 0); // cpusubtype
        push_u32(&mut out, endian, 1); // MH_OBJECT
        push_u32(&mut out, endian, 1); // ncmds
        push_u32(&mut out, endian, cmdsize as u32); // sizeofcmds
        push_u32(&mut out, endian, 0); // flags
        push_u32(&mut out, endian, 0); // reserved

        // segment_command_64 (72 bytes)
        push_u32(&mut out, endian, LC_SEGMENT_64);
        push_u32(&mut out, endian, cmdsize as u32);
        write_fixed_16(&mut out, b"");
        push_u64(&mut out, endian, 0); // vmaddr
        push_u64(&mut out, endian, 0); // vmsize
        push_u64(&mut out, endian, data_start as u64); // fileoff
        let total_data: usize = sections.iter().map(|s| s.data.len()).sum();
        push_u64(&mut out, endian, total_data as u64); // filesize
        push_u32(&mut out, endian, 0); // maxprot
        push_u32(&mut out, endian, 0); // initprot
        push_u32(&mut out, endian, sections.len() as u32); // nsects
        push_u32(&mut out, endian, 0); // flags

        let mut cur_off = data_start;
        for s in sections {
            write_fixed_16(&mut out, s.sectname);
            write_fixed_16(&mut out, s.segname);
            push_u64(&mut out, endian, 0); // addr
            push_u64(&mut out, endian, s.data.len() as u64); // size
            push_u32(&mut out, endian, cur_off as u32); // offset
            push_u32(&mut out, endian, 0); // align
            push_u32(&mut out, endian, 0); // reloff
            push_u32(&mut out, endian, 0); // nreloc
            push_u32(&mut out, endian, s.flags); // flags
            push_u32(&mut out, endian, 0); // reserved1
            push_u32(&mut out, endian, 0); // reserved2
            push_u32(&mut out, endian, 0); // reserved3
            cur_off += s.data.len();
        }

        for s in sections {
            out.extend_from_slice(s.data);
        }
        out
    }

    #[test]
    fn macho64_le_detects_src_in_cstring_and_out_in_data_const() {
        let needles = PathLeakNeedles::canonical_bwrap();
        let macho = build_synthetic_macho64(
            Endian::Little,
            &[
                SyntheticMachoSection {
                    segname: b"__TEXT",
                    sectname: b"__cstring",
                    flags: 0x02, // S_CSTRING_LITERALS
                    data: b"prefix/__shardc__/src/foo.rs\0",
                },
                SyntheticMachoSection {
                    segname: b"__DATA_CONST",
                    sectname: b"__const",
                    flags: 0,
                    data: b"path=/__shardc__/out/gen.rs\0",
                },
            ],
        );
        assert_eq!(
            scan_bytes_for_canonical_path_leaks(&macho, &needles),
            CanonicalPathLeaks {
                embeds_src: true,
                embeds_out: true,
            }
        );
    }

    #[test]
    fn macho64_ignores_debug_and_code_and_zerofill_sections() {
        let needles = PathLeakNeedles::canonical_bwrap();
        let macho = build_synthetic_macho64(
            Endian::Little,
            &[
                SyntheticMachoSection {
                    segname: b"__DWARF",
                    sectname: b"__debug_str",
                    flags: 0,
                    data: b"/__shardc__/src/debug.rs\0",
                },
                SyntheticMachoSection {
                    segname: b"__TEXT",
                    sectname: b"__text",
                    flags: 0,
                    data: b"/__shardc__/out/code.rs\0",
                },
                SyntheticMachoSection {
                    segname: b"__DATA",
                    sectname: b"__bss",
                    flags: S_ZEROFILL,
                    data: b"/__shardc__/src/zerofill_bss.rs\0",
                },
                SyntheticMachoSection {
                    segname: b"__DATA",
                    sectname: b"__data",
                    flags: S_ZEROFILL,
                    data: b"/__shardc__/out/zerofill_data.rs\0",
                },
                SyntheticMachoSection {
                    segname: b"__DATA",
                    sectname: b"__const",
                    flags: S_GB_ZEROFILL,
                    data: b"/__shardc__/src/gb_zerofill.rs\0",
                },
                SyntheticMachoSection {
                    segname: b"__DATA",
                    sectname: b"__data",
                    flags: S_THREAD_LOCAL_ZEROFILL,
                    data: b"/__shardc__/out/tls_zerofill.rs\0",
                },
            ],
        );
        assert_eq!(
            scan_bytes_for_canonical_path_leaks(&macho, &needles),
            CanonicalPathLeaks::default()
        );
    }

    #[test]
    fn macho64_ar_rlib_with_bsd_long_name_and_symdef_detects_leak_and_skips_rmeta() {
        let needles = PathLeakNeedles::canonical_bwrap();
        let symdef_macho = build_synthetic_macho64(
            Endian::Little,
            &[SyntheticMachoSection {
                segname: b"__TEXT",
                sectname: b"__cstring",
                flags: 0,
                data: b"/__shardc__/out/must_ignore_symdef.rs\0",
            }],
        );
        let rmeta_macho = build_synthetic_macho64(
            Endian::Little,
            &[SyntheticMachoSection {
                segname: b"__TEXT",
                sectname: b"__cstring",
                flags: 0,
                data: b"/__shardc__/out/must_ignore_rmeta.rs\0",
            }],
        );
        let obj_macho = build_synthetic_macho64(
            Endian::Little,
            &[SyntheticMachoSection {
                segname: b"__TEXT",
                sectname: b"__cstring",
                flags: 0,
                data: b"/__shardc__/ws/crate/src/lib.rs\0",
            }],
        );

        let mut archive = AR_MAGIC.to_vec();

        // #1/16: "__.SYMDEF SORTED" (16 bytes)
        let symdef_name = b"__.SYMDEF SORTED";
        assert_eq!(symdef_name.len(), 16);
        let mut symdef_member = symdef_name.to_vec();
        symdef_member.extend_from_slice(&symdef_macho);
        push_ar_member(&mut archive, b"#1/16           ", &symdef_member);

        // lib.rmeta
        push_ar_member(&mut archive, b"lib.rmeta/      ", &rmeta_macho);

        // #1/28: "very_long_crate-01234.rcgu.o" (28 bytes)
        let obj_name = b"very_long_crate-01234.rcgu.o";
        assert_eq!(obj_name.len(), 28);
        let mut obj_member = obj_name.to_vec();
        obj_member.extend_from_slice(&obj_macho);
        push_ar_member(&mut archive, b"#1/28           ", &obj_member);

        assert_eq!(
            scan_bytes_for_canonical_path_leaks(&archive, &needles),
            CanonicalPathLeaks {
                embeds_src: true,
                embeds_out: false,
            }
        );
    }

    #[test]
    fn macho64_fat_universal_and_truncated_and_corrupt_cmdsize_fail_closed_no_panic() {
        let needles = PathLeakNeedles::canonical_bwrap();

        // Universal / fat Mach-O (0xcafebabe) with embedded LE Mach-O payload
        let inner_macho = build_synthetic_macho64(
            Endian::Little,
            &[SyntheticMachoSection {
                segname: b"__TEXT",
                sectname: b"__cstring",
                flags: 0,
                data: b"/__shardc__/src/in_fat.rs\0",
            }],
        );
        let mut fat = Vec::new();
        fat.extend_from_slice(MACHO_FAT_MAGIC);
        fat.extend_from_slice(&1u32.to_be_bytes());
        fat.extend_from_slice(&[0u8; 20]);
        fat.extend_from_slice(&inner_macho);
        assert_eq!(
            scan_bytes_for_canonical_path_leaks(&fat, &needles),
            CanonicalPathLeaks::default()
        );

        // Truncated Mach-O (< 32 bytes)
        let mut trunc = MACHO_MAGIC_64_LE.to_vec();
        trunc.extend_from_slice(&[0u8; 12]);
        assert_eq!(
            scan_bytes_for_canonical_path_leaks(&trunc, &needles),
            CanonicalPathLeaks::default()
        );

        // Corrupt cmdsize == 0
        let mut zero_cmdsize = build_synthetic_macho64(
            Endian::Little,
            &[SyntheticMachoSection {
                segname: b"__TEXT",
                sectname: b"__cstring",
                flags: 0,
                data: b"/__shardc__/src/ignored.rs\0",
            }],
        );
        // cmdsize is at offset 32 + 4 = 36
        zero_cmdsize[36..40].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            scan_bytes_for_canonical_path_leaks(&zero_cmdsize, &needles),
            CanonicalPathLeaks::default()
        );

        // Corrupt nsects == u32::MAX
        let mut giant_nsects = build_synthetic_macho64(
            Endian::Little,
            &[SyntheticMachoSection {
                segname: b"__TEXT",
                sectname: b"__cstring",
                flags: 0,
                data: b"/__shardc__/src/ignored.rs\0",
            }],
        );
        // nsects is at offset 32 + 64 = 96
        giant_nsects[96..100].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            scan_bytes_for_canonical_path_leaks(&giant_nsects, &needles),
            CanonicalPathLeaks::default()
        );

        // Out-of-bounds section offset + size
        let mut oob_sec = build_synthetic_macho64(
            Endian::Little,
            &[SyntheticMachoSection {
                segname: b"__TEXT",
                sectname: b"__cstring",
                flags: 0,
                data: b"/__shardc__/src/ignored.rs\0",
            }],
        );
        // First section_64 starts at 32 + 72 = 104; size is at 104 + 40 = 144
        oob_sec[144..152].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(
            scan_bytes_for_canonical_path_leaks(&oob_sec, &needles),
            CanonicalPathLeaks::default()
        );
    }

    #[test]
    fn macho64_file_scanner_matches_bytes_scanner_across_chunk_boundary() {
        let needles = PathLeakNeedles::canonical_bwrap();
        let mut sec_data = vec![b'B'; 70 * 1024];
        let needle = b"/__shardc__/src";
        let split_offset = CHUNK_SIZE - 6;
        sec_data[split_offset..split_offset + needle.len()].copy_from_slice(needle);

        let macho = build_synthetic_macho64(
            Endian::Little,
            &[SyntheticMachoSection {
                segname: b"__TEXT",
                sectname: b"__const",
                flags: 0,
                data: &sec_data,
            }],
        );

        let bytes_res = scan_bytes_for_canonical_path_leaks(&macho, &needles);
        assert_eq!(
            bytes_res,
            CanonicalPathLeaks {
                embeds_src: true,
                embeds_out: false,
            }
        );

        let mut tmp = NamedTempFile::new().expect("create temp file");
        tmp.write_all(&macho).expect("write synthetic Mach-O");
        tmp.flush().expect("flush temp file");
        let file = tmp.reopen().expect("reopen temp file");
        let file_len = file.metadata().expect("metadata").len();

        let file_res = scan_file_for_canonical_path_leaks(&file, file_len, &needles);
        assert_eq!(file_res, bytes_res);
    }

    #[test]
    fn macho64_le_detects_src_in_text_literals() {
        let needles = PathLeakNeedles::canonical_bwrap();
        let macho = build_synthetic_macho64(
            Endian::Little,
            &[SyntheticMachoSection {
                segname: b"__TEXT",
                sectname: b"__literals",
                flags: 0,
                data: b"/__shardc__/src/crate/lib.rs\0",
            }],
        );
        assert_eq!(
            scan_bytes_for_canonical_path_leaks(&macho, &needles),
            CanonicalPathLeaks {
                embeds_src: true,
                embeds_out: false,
            }
        );
    }

    #[test]
    fn canonical_bwrap_needles_match_expected_bytes() {
        let needles = PathLeakNeedles::canonical_bwrap();
        assert_eq!(
            needles.src_needles,
            vec![b"/__shardc__/src".to_vec(), b"/__shardc__/ws".to_vec()]
        );
        assert_eq!(needles.out_needles, vec![b"/__shardc__/out".to_vec()]);
    }

    struct SyntheticCoffSection<'a> {
        name: &'a [u8],
        characteristics: u32,
        data: &'a [u8],
    }

    fn build_coff_strtab_and_headers(
        sections: &[SyntheticCoffSection<'_>],
        header_len: usize,
    ) -> (Vec<u8>, Vec<u8>, usize) {
        let sec_table_len = sections.len() * (COFF_SECTION_HEADER_LEN as usize);
        let data_start = header_len + sec_table_len;
        let mut strtab = vec![0u8; 4];
        let mut sec_headers = Vec::with_capacity(sec_table_len);
        let mut raw_data = Vec::new();
        let mut cur_off = data_start;

        for s in sections {
            let mut shdr = [0u8; 40];
            if s.name.len() <= 8 {
                shdr[..s.name.len()].copy_from_slice(s.name);
            } else {
                let off = strtab.len();
                strtab.extend_from_slice(s.name);
                strtab.push(0);
                let ref_name = format!("/{off}");
                assert!(ref_name.len() <= 8, "synthetic COFF strtab ref too long");
                shdr[..ref_name.len()].copy_from_slice(ref_name.as_bytes());
            }
            shdr[16..20].copy_from_slice(&(s.data.len() as u32).to_le_bytes());
            let ptr = if s.data.is_empty() { 0 } else { cur_off as u32 };
            shdr[20..24].copy_from_slice(&ptr.to_le_bytes());
            shdr[36..40].copy_from_slice(&s.characteristics.to_le_bytes());
            sec_headers.extend_from_slice(&shdr);
            raw_data.extend_from_slice(s.data);
            cur_off += s.data.len();
        }

        let strtab_len = strtab.len() as u32;
        strtab[0..4].copy_from_slice(&strtab_len.to_le_bytes());
        let mut sec_plus_data = sec_headers;
        sec_plus_data.extend_from_slice(&raw_data);
        (sec_plus_data, strtab, data_start + raw_data.len())
    }

    fn build_synthetic_coff_x86_64(sections: &[SyntheticCoffSection<'_>]) -> Vec<u8> {
        let (sec_plus_data, strtab, symtab_off) =
            build_coff_strtab_and_headers(sections, COFF_HEADER_LEN as usize);
        let mut out = vec![0u8; COFF_HEADER_LEN as usize];
        out[0..2].copy_from_slice(&COFF_MACHINE_AMD64.to_le_bytes());
        out[2..4].copy_from_slice(&(sections.len() as u16).to_le_bytes());
        out[8..12].copy_from_slice(&(symtab_off as u32).to_le_bytes());
        out[12..16].copy_from_slice(&0u32.to_le_bytes()); // NumberOfSymbols = 0
        out[16..18].copy_from_slice(&0u16.to_le_bytes()); // SizeOfOptionalHeader = 0
        out.extend_from_slice(&sec_plus_data);
        out.extend_from_slice(&strtab);
        out
    }

    fn build_synthetic_coff_bigobj_x86_64(sections: &[SyntheticCoffSection<'_>]) -> Vec<u8> {
        let (sec_plus_data, strtab, symtab_off) =
            build_coff_strtab_and_headers(sections, COFF_BIGOBJ_HEADER_LEN as usize);
        let mut out = vec![0u8; COFF_BIGOBJ_HEADER_LEN as usize];
        out[0..4].copy_from_slice(&COFF_BIGOBJ_MAGIC);
        out[4..6].copy_from_slice(&COFF_BIGOBJ_MIN_VERSION.to_le_bytes());
        out[6..8].copy_from_slice(&COFF_MACHINE_AMD64.to_le_bytes());
        out[12..28].copy_from_slice(&COFF_BIGOBJ_CLASS_ID);
        out[44..48].copy_from_slice(&(sections.len() as u32).to_le_bytes());
        out[48..52].copy_from_slice(&(symtab_off as u32).to_le_bytes());
        out[52..56].copy_from_slice(&0u32.to_le_bytes()); // NumberOfSymbols = 0
        out.extend_from_slice(&sec_plus_data);
        out.extend_from_slice(&strtab);
        out
    }

    #[test]
    fn coff_x86_64_object_detects_src_and_out_leaks_in_rdata_and_data_and_ignores_debug_sections() {
        let needles = PathLeakNeedles::canonical_bwrap();
        let ro_flags = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;
        let rw_flags = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | 0x8000_0000;

        // Exercise inline .rdata/.data AND 10-byte .rdata$zzz via COFF string table (/4).
        let obj = build_synthetic_coff_x86_64(&[
            SyntheticCoffSection {
                name: b".rdata",
                characteristics: ro_flags,
                data: b"prefix/__shardc__/src/foo.rs\0",
            },
            SyntheticCoffSection {
                name: b".rdata$zzz",
                characteristics: ro_flags,
                data: b"out=/__shardc__/out/long_sec.rs\0",
            },
            SyntheticCoffSection {
                name: b".data",
                characteristics: rw_flags,
                data: b"ws=/__shardc__/ws/bar.rs\0",
            },
            SyntheticCoffSection {
                name: b".debug$S",
                characteristics: ro_flags | IMAGE_SCN_MEM_DISCARDABLE,
                data: b"/__shardc__/src/ignored_discardable.rs\0",
            },
            SyntheticCoffSection {
                name: b".text",
                characteristics: 0x0000_0020 | 0x2000_0000 | IMAGE_SCN_MEM_READ,
                data: b"/__shardc__/out/ignored_code.rs\0",
            },
        ]);
        assert_eq!(
            scan_bytes_for_canonical_path_leaks(&obj, &needles),
            CanonicalPathLeaks {
                embeds_src: true,
                embeds_out: true,
            }
        );

        // Verify .rdata$zzz via /4 is detected on its own (not masked by .rdata/.data).
        let long_sec_only = build_synthetic_coff_x86_64(&[SyntheticCoffSection {
            name: b".rdata$zzz",
            characteristics: ro_flags,
            data: b"/__shardc__/out/only_long_sec.rs\0",
        }]);
        assert_eq!(
            scan_bytes_for_canonical_path_leaks(&long_sec_only, &needles),
            CanonicalPathLeaks {
                embeds_src: false,
                embeds_out: true,
            }
        );

        // Verify .debug$S and .text alone yield no leaks.
        let ignored_only = build_synthetic_coff_x86_64(&[
            SyntheticCoffSection {
                name: b".debug$S",
                characteristics: ro_flags | IMAGE_SCN_MEM_DISCARDABLE,
                data: b"/__shardc__/src/ignored_debug.rs\0",
            },
            SyntheticCoffSection {
                name: b".text",
                characteristics: 0x0000_0020 | 0x2000_0000 | IMAGE_SCN_MEM_READ,
                data: b"/__shardc__/out/ignored_text.rs\0",
            },
        ]);
        assert_eq!(
            scan_bytes_for_canonical_path_leaks(&ignored_only, &needles),
            CanonicalPathLeaks::default()
        );
    }

    #[test]
    fn coff_x86_64_bigobj_detects_leaks_and_rejects_short_import_header() {
        let needles = PathLeakNeedles::canonical_bwrap();
        let ro_flags = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;

        let bigobj = build_synthetic_coff_bigobj_x86_64(&[
            SyntheticCoffSection {
                name: b".rdata",
                characteristics: ro_flags,
                data: b"/__shardc__/src/bigobj.rs\0",
            },
            SyntheticCoffSection {
                name: b".data$mysec",
                characteristics: ro_flags,
                data: b"/__shardc__/out/bigobj_out.rs\0",
            },
        ]);
        assert_eq!(
            scan_bytes_for_canonical_path_leaks(&bigobj, &needles),
            CanonicalPathLeaks {
                embeds_src: true,
                embeds_out: true,
            }
        );

        // Short import header: Sig1=0x0000, Sig2=0xFFFF, Version=0 (and wrong ClassID)
        let mut import_hdr = vec![0u8; 80];
        import_hdr[0..4].copy_from_slice(&COFF_BIGOBJ_MAGIC);
        import_hdr[4..6].copy_from_slice(&0u16.to_le_bytes()); // Version = 0
        import_hdr[6..8].copy_from_slice(&COFF_MACHINE_AMD64.to_le_bytes());
        import_hdr[20..46].copy_from_slice(b"/__shardc__/src/import.rs\0");
        assert_eq!(
            scan_bytes_for_canonical_path_leaks(&import_hdr, &needles),
            CanonicalPathLeaks::default()
        );

        // Version >= 2 but wrong ClassID must also be rejected
        let mut bad_class = bigobj.clone();
        bad_class[12] ^= 0xff;
        assert_eq!(
            scan_bytes_for_canonical_path_leaks(&bad_class, &needles),
            CanonicalPathLeaks::default()
        );
    }

    #[test]
    fn coff_x86_64_rlib_with_nul_terminated_longnames_scans_rcgu_o_and_skips_rmeta() {
        let needles = PathLeakNeedles::canonical_bwrap();
        let ro_flags = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;

        let rmeta_obj = build_synthetic_coff_x86_64(&[SyntheticCoffSection {
            name: b".rdata",
            characteristics: ro_flags,
            data: b"/__shardc__/src/must_skip_rmeta.rs\0",
        }]);
        let rcgu_obj = build_synthetic_coff_x86_64(&[SyntheticCoffSection {
            name: b".rdata",
            characteristics: ro_flags,
            data: b"/__shardc__/out/from_rcgu.rs\0",
        }]);

        let mut archive = AR_MAGIC.to_vec();
        push_ar_member(&mut archive, b"/               ", b"\x00\x00\x00\x00");
        // COFF `//` table: NUL-terminated entries without `/` or `\n` delimiters between names.
        // Put `lib.rmeta\0` first so any name bleed into `my_long_crate_name.rcgu.o` would break skipping!
        let coff_longnames = b"lib.rmeta\0my_long_crate_name.rcgu.o\0";
        push_ar_member(&mut archive, b"//              ", coff_longnames);
        push_ar_member(&mut archive, b"/0              ", &rmeta_obj);
        push_ar_member(&mut archive, b"/10             ", &rcgu_obj);

        assert_eq!(
            scan_bytes_for_canonical_path_leaks(&archive, &needles),
            CanonicalPathLeaks {
                embeds_src: false,
                embeds_out: true,
            }
        );
    }

    #[test]
    fn coff_x86_64_malformed_headers_and_oob_sections_do_not_panic() {
        let needles = PathLeakNeedles::canonical_bwrap();
        let ro_flags = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;

        // 1. Truncated standard COFF header (< 20 bytes)
        let trunc_coff = [0x64u8, 0x86, 0x01, 0x00, 0x00, 0x00];
        assert_eq!(
            scan_bytes_for_canonical_path_leaks(&trunc_coff, &needles),
            CanonicalPathLeaks::default()
        );

        // 2. Non-zero SizeOfOptionalHeader
        let mut opt_hdr_coff = build_synthetic_coff_x86_64(&[SyntheticCoffSection {
            name: b".rdata",
            characteristics: ro_flags,
            data: b"/__shardc__/src/ignored.rs\0",
        }]);
        opt_hdr_coff[16..18].copy_from_slice(&240u16.to_le_bytes());
        assert_eq!(
            scan_bytes_for_canonical_path_leaks(&opt_hdr_coff, &needles),
            CanonicalPathLeaks::default()
        );

        // 3. Giant bigobj NumberOfSections
        let mut giant_bigobj = build_synthetic_coff_bigobj_x86_64(&[SyntheticCoffSection {
            name: b".rdata",
            characteristics: ro_flags,
            data: b"/__shardc__/src/ignored.rs\0",
        }]);
        giant_bigobj[44..48].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            scan_bytes_for_canonical_path_leaks(&giant_bigobj, &needles),
            CanonicalPathLeaks::default()
        );

        // 4. Out-of-bounds PointerToRawData
        let mut oob_ptr = build_synthetic_coff_x86_64(&[SyntheticCoffSection {
            name: b".rdata",
            characteristics: ro_flags,
            data: b"/__shardc__/src/ignored.rs\0",
        }]);
        let sec0_off = COFF_HEADER_LEN as usize;
        oob_ptr[sec0_off + 20..sec0_off + 24].copy_from_slice(&999_999u32.to_le_bytes());
        assert_eq!(
            scan_bytes_for_canonical_path_leaks(&oob_ptr, &needles),
            CanonicalPathLeaks::default()
        );

        // 5. ptr_to_raw < sec_table_end (points into header/section table)
        let mut overlap_ptr = build_synthetic_coff_x86_64(&[SyntheticCoffSection {
            name: b".rdata",
            characteristics: ro_flags,
            data: b"/__shardc__/src/ignored.rs\0",
        }]);
        overlap_ptr[sec0_off + 20..sec0_off + 24].copy_from_slice(&4u32.to_le_bytes());
        assert_eq!(
            scan_bytes_for_canonical_path_leaks(&overlap_ptr, &needles),
            CanonicalPathLeaks::default()
        );

        // 6. Invalid /2 (inside 4-byte strtab length prefix) and /99999 (OOB strtab) section names
        let mut bad_strtab_refs = build_synthetic_coff_x86_64(&[
            SyntheticCoffSection {
                name: b".rdata$aaa",
                characteristics: ro_flags,
                data: b"/__shardc__/src/bad_prefix_off.rs\0",
            },
            SyntheticCoffSection {
                name: b".rdata$bbb",
                characteristics: ro_flags,
                data: b"/__shardc__/out/oob_off.rs\0",
            },
        ]);
        bad_strtab_refs[sec0_off..sec0_off + 8].copy_from_slice(b"/2\0\0\0\0\0\0");
        let sec1_off = sec0_off + COFF_SECTION_HEADER_LEN as usize;
        bad_strtab_refs[sec1_off..sec1_off + 8].copy_from_slice(b"/99999\0\0");
        assert_eq!(
            scan_bytes_for_canonical_path_leaks(&bad_strtab_refs, &needles),
            CanonicalPathLeaks::default()
        );
    }

    fn build_synthetic_pe32plus_x86_64(sections: &[SyntheticCoffSection<'_>]) -> Vec<u8> {
        let e_lfanew: usize = 0x80;
        let size_of_opt_header: usize = 240;
        let sec_table_off = e_lfanew + 24 + size_of_opt_header;
        let sec_table_len = sections.len() * (COFF_SECTION_HEADER_LEN as usize);
        let mut raw_data_cursor = sec_table_off + sec_table_len;

        let mut out = vec![0u8; raw_data_cursor];
        out[0..2].copy_from_slice(b"MZ");
        out[0x3c..0x40].copy_from_slice(&(e_lfanew as u32).to_le_bytes());

        out[e_lfanew..e_lfanew + 4].copy_from_slice(b"PE\0\0");
        out[e_lfanew + 4..e_lfanew + 6].copy_from_slice(&COFF_MACHINE_AMD64.to_le_bytes());
        out[e_lfanew + 6..e_lfanew + 8].copy_from_slice(&(sections.len() as u16).to_le_bytes());
        out[e_lfanew + 20..e_lfanew + 22]
            .copy_from_slice(&(size_of_opt_header as u16).to_le_bytes());
        out[e_lfanew + 22..e_lfanew + 24].copy_from_slice(&0x0022u16.to_le_bytes()); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
        out[e_lfanew + 24..e_lfanew + 26].copy_from_slice(&PE_OPTIONAL_HDR64_MAGIC.to_le_bytes());

        for (idx, sec) in sections.iter().enumerate() {
            let sh_off = sec_table_off + idx * (COFF_SECTION_HEADER_LEN as usize);
            let mut name_buf = [0u8; 8];
            let copy_len = sec.name.len().min(8);
            name_buf[..copy_len].copy_from_slice(&sec.name[..copy_len]);
            out[sh_off..sh_off + 8].copy_from_slice(&name_buf);
            out[sh_off + 16..sh_off + 20].copy_from_slice(&(sec.data.len() as u32).to_le_bytes());
            out[sh_off + 20..sh_off + 24].copy_from_slice(&(raw_data_cursor as u32).to_le_bytes());
            out[sh_off + 36..sh_off + 40].copy_from_slice(&sec.characteristics.to_le_bytes());
            out.extend_from_slice(sec.data);
            raw_data_cursor += sec.data.len();
        }
        out
    }

    #[test]
    fn pe32plus_x86_64_detects_src_and_out_leaks_in_rdata_and_ignores_debug_and_code() {
        let needles = PathLeakNeedles::canonical_bwrap();
        let ro_flags = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;
        let rw_flags = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | 0x8000_0000;

        let pe = build_synthetic_pe32plus_x86_64(&[
            SyntheticCoffSection {
                name: b".rdata",
                characteristics: ro_flags,
                data: b"prefix/__shardc__/src/win_main.rs\0",
            },
            SyntheticCoffSection {
                name: b".data",
                characteristics: rw_flags,
                data: b"out=/__shardc__/out/win_build.dll\0",
            },
            SyntheticCoffSection {
                name: b".debug_s",
                characteristics: ro_flags | IMAGE_SCN_MEM_DISCARDABLE,
                data: b"/__shardc__/src/ignored_debug.rs\0",
            },
            SyntheticCoffSection {
                name: b".text",
                characteristics: 0x0000_0020 | 0x2000_0000 | IMAGE_SCN_MEM_READ,
                data: b"/__shardc__/out/ignored_code.rs\0",
            },
        ]);
        assert_eq!(
            scan_bytes_for_canonical_path_leaks(&pe, &needles),
            CanonicalPathLeaks {
                embeds_src: true,
                embeds_out: true,
            }
        );

        // Also verify file-backed scanning via scan_file_for_canonical_path_leaks
        let mut tmp = tempfile::tempfile().unwrap();
        std::io::Write::write_all(&mut tmp, &pe).unwrap();
        assert_eq!(
            scan_file_for_canonical_path_leaks(&tmp, pe.len() as u64, &needles),
            CanonicalPathLeaks {
                embeds_src: true,
                embeds_out: true,
            }
        );

        // Ignored sections alone yield no leaks
        let clean_pe = build_synthetic_pe32plus_x86_64(&[
            SyntheticCoffSection {
                name: b".debug_s",
                characteristics: ro_flags | IMAGE_SCN_MEM_DISCARDABLE,
                data: b"/__shardc__/src/ignored_debug.rs\0",
            },
            SyntheticCoffSection {
                name: b".text",
                characteristics: 0x0000_0020 | 0x2000_0000 | IMAGE_SCN_MEM_READ,
                data: b"/__shardc__/out/ignored_code.rs\0",
            },
        ]);
        assert_eq!(
            scan_bytes_for_canonical_path_leaks(&clean_pe, &needles),
            CanonicalPathLeaks::default()
        );

        // PE32 (0x010b) and non-AMD64 machine must be ignored safely
        let mut pe32 = pe.clone();
        pe32[0x80 + 24..0x80 + 26].copy_from_slice(&0x010bu16.to_le_bytes());
        assert_eq!(
            scan_bytes_for_canonical_path_leaks(&pe32, &needles),
            CanonicalPathLeaks::default()
        );

        let mut arm64_pe = pe;
        arm64_pe[0x80 + 4..0x80 + 6].copy_from_slice(&0xaa64u16.to_le_bytes());
        assert_eq!(
            scan_bytes_for_canonical_path_leaks(&arm64_pe, &needles),
            CanonicalPathLeaks::default()
        );
    }

    fn set_elf_type(elf: &mut [u8], endian: Endian, e_type: u16) {
        let bytes = match endian {
            Endian::Little => e_type.to_le_bytes(),
            Endian::Big => e_type.to_be_bytes(),
        };
        elf[16..18].copy_from_slice(&bytes);
    }

    #[test]
    fn elf_dynstr_detects_rpath_leak_on_et_dyn_and_et_exec_but_not_et_rel() {
        let needles = PathLeakNeedles::canonical_bwrap();
        let build = |e_type: u16| {
            let mut elf = build_synthetic_elf(
                true,
                Endian::Little,
                &[
                    SyntheticSection {
                        name: b".dynstr",
                        sh_type: SHT_STRTAB,
                        sh_flags: SHF_ALLOC,
                        data: b"\0/__shardc__/out/lib\0",
                    },
                    SyntheticSection {
                        name: b".debug_str",
                        sh_type: SHT_PROGBITS,
                        sh_flags: 0,
                        data: b"/__shardc__/src/ignored.rs\0",
                    },
                    SyntheticSection {
                        name: b".bss",
                        sh_type: SHT_NOBITS,
                        sh_flags: SHF_ALLOC,
                        data: b"",
                    },
                ],
                false,
            );
            set_elf_type(&mut elf, Endian::Little, e_type);
            // Patch .bss (section index 3) sh_size to extend well past EOF (simulating NOBITS).
            let shoff = u64::from_le_bytes(elf[40..48].try_into().unwrap()) as usize;
            let bss_sh_size_off = shoff + 3 * 64 + 32;
            elf[bss_sh_size_off..bss_sh_size_off + 8]
                .copy_from_slice(&1_000_000u64.to_le_bytes());
            elf
        };

        let dyn_elf = build(ET_DYN);
        assert_eq!(
            scan_bytes_for_canonical_path_leaks_with_raw_fallback(&dyn_elf, &needles),
            PathLeakScanOutcome {
                leaks: CanonicalPathLeaks {
                    embeds_src: false,
                    embeds_out: true,
                },
                recognized_format: true,
            }
        );

        let exec_elf = build(ET_EXEC);
        assert_eq!(
            scan_bytes_for_canonical_path_leaks_with_raw_fallback(&exec_elf, &needles),
            PathLeakScanOutcome {
                leaks: CanonicalPathLeaks {
                    embeds_src: false,
                    embeds_out: true,
                },
                recognized_format: true,
            }
        );

        // ET_REL (1) must NOT scan .dynstr, while still recognizing ELF and ignoring .debug_str & .bss
        let rel_elf = build(1);
        assert_eq!(
            scan_bytes_for_canonical_path_leaks_with_raw_fallback(&rel_elf, &needles),
            PathLeakScanOutcome {
                leaks: CanonicalPathLeaks::default(),
                recognized_format: true,
            }
        );
    }

    #[test]
    fn stripped_elf_with_zero_shoff_triggers_raw_fallback() {
        let needles = PathLeakNeedles::canonical_bwrap();
        let mut stripped_elf = vec![0u8; 64];
        stripped_elf[0..4].copy_from_slice(ELF_MAGIC);
        stripped_elf[4] = ELFCLASS64;
        stripped_elf[5] = ELFDATA2LSB;
        stripped_elf[6] = 1;
        // e_shoff (40..48) stays 0; embed leak in raw payload after ELF header.
        stripped_elf.extend_from_slice(b"\0/__shardc__/out/stripped\0");

        assert_eq!(
            scan_bytes_for_canonical_path_leaks_with_raw_fallback(&stripped_elf, &needles),
            PathLeakScanOutcome {
                leaks: CanonicalPathLeaks {
                    embeds_src: false,
                    embeds_out: true,
                },
                recognized_format: false,
            }
        );
    }

    #[test]
    fn unrecognized_binary_and_short_file_trigger_raw_fallback() {
        let needles = PathLeakNeedles::canonical_bwrap();
        let raw_blob = b"\x89PNG\r\n\x1a\n.../__shardc__/out/asset.bin...";
        assert_eq!(
            scan_bytes_for_canonical_path_leaks_with_raw_fallback(raw_blob, &needles),
            PathLeakScanOutcome {
                leaks: CanonicalPathLeaks {
                    embeds_src: false,
                    embeds_out: true,
                },
                recognized_format: false,
            }
        );

        let short_needles = PathLeakNeedles {
            src_needles: vec![b"ab".to_vec()],
            out_needles: vec![],
        };
        assert_eq!(
            scan_bytes_for_canonical_path_leaks_with_raw_fallback(b"ab", &short_needles),
            PathLeakScanOutcome {
                leaks: CanonicalPathLeaks {
                    embeds_src: true,
                    embeds_out: false,
                },
                recognized_format: false,
            }
        );
    }

    #[test]
    fn ar_archive_raw_scans_unrecognized_member_while_ignoring_dwarf_in_valid_elf_member() {
        let needles = PathLeakNeedles::canonical_bwrap();
        let dwarf_only_elf = build_synthetic_elf(
            true,
            Endian::Little,
            &[SyntheticSection {
                name: b".debug_str",
                sh_type: SHT_PROGBITS,
                sh_flags: 0,
                data: b"/__shardc__/out/in_dwarf.rs\0",
            }],
            false,
        );
        let raw_member = b"CUSTOM_UNRECOGNIZED/__shardc__/src/secret\0";

        let mut archive = AR_MAGIC.to_vec();
        push_ar_member(&mut archive, b"valid.o/        ", &dwarf_only_elf);
        push_ar_member(&mut archive, b"blob.dat/       ", raw_member);

        assert_eq!(
            scan_bytes_for_canonical_path_leaks_with_raw_fallback(&archive, &needles),
            PathLeakScanOutcome {
                leaks: CanonicalPathLeaks {
                    embeds_src: true,
                    embeds_out: false,
                },
                recognized_format: false,
            }
        );
    }

    #[test]
    fn corrupt_ar_archive_and_trailing_garbage_trigger_whole_file_raw_fallback() {
        let needles = PathLeakNeedles::canonical_bwrap();

        // 1. Trailing < 60 bytes after archive magic
        let trailing_garbage = b"!<arch>\n/__shardc__/out";
        assert_eq!(
            scan_bytes_for_canonical_path_leaks_with_raw_fallback(trailing_garbage, &needles),
            PathLeakScanOutcome {
                leaks: CanonicalPathLeaks {
                    embeds_src: false,
                    embeds_out: true,
                },
                recognized_format: false,
            }
        );

        // 2. /0 GNU extended-name member with NO preceding // table
        let mut missing_table = AR_MAGIC.to_vec();
        push_ar_member(&mut missing_table, b"/0              ", b"/__shardc__/src/no_table\0");
        assert_eq!(
            scan_bytes_for_canonical_path_leaks_with_raw_fallback(&missing_table, &needles),
            PathLeakScanOutcome {
                leaks: CanonicalPathLeaks {
                    embeds_src: true,
                    embeds_out: false,
                },
                recognized_format: false,
            }
        );

        // 3. Corrupt/truncated member header embedding a needle
        let mut corrupt_hdr = AR_MAGIC.to_vec();
        corrupt_hdr.extend_from_slice(b"bad.o/          ");
        corrupt_hdr.extend_from_slice(b"0           0     0     100644  ");
        corrupt_hdr.extend_from_slice(b"999999    "); // exceeds file length
        corrupt_hdr.extend_from_slice(b"\x60\n");
        corrupt_hdr.extend_from_slice(b"/__shardc__/out/trunc");
        assert_eq!(
            scan_bytes_for_canonical_path_leaks_with_raw_fallback(&corrupt_hdr, &needles),
            PathLeakScanOutcome {
                leaks: CanonicalPathLeaks {
                    embeds_src: false,
                    embeds_out: true,
                },
                recognized_format: false,
            }
        );
    }

    #[test]
    fn corrupt_trailing_section_still_marks_unrecognized_even_after_both_leaks_found() {
        let needles = PathLeakNeedles::canonical_bwrap();
        let mut elf = build_synthetic_elf(
            true,
            Endian::Little,
            &[
                SyntheticSection {
                    name: b".rodata",
                    sh_type: SHT_PROGBITS,
                    sh_flags: SHF_ALLOC,
                    data: b"/__shardc__/src/a.rs\0/__shardc__/out/b.rs\0",
                },
                SyntheticSection {
                    name: b".rodata.tail",
                    sh_type: SHT_PROGBITS,
                    sh_flags: SHF_ALLOC,
                    data: b"ok",
                },
            ],
            false,
        );
        // Corrupt section 2 (.rodata.tail) sh_size to extend past EOF.
        let shoff = u64::from_le_bytes(elf[40..48].try_into().unwrap()) as usize;
        let sec2_sh_size_off = shoff + 2 * 64 + 32;
        elf[sec2_sh_size_off..sec2_sh_size_off + 8]
            .copy_from_slice(&999_999u64.to_le_bytes());

        assert_eq!(
            scan_bytes_for_canonical_path_leaks_with_raw_fallback(&elf, &needles),
            PathLeakScanOutcome {
                leaks: CanonicalPathLeaks {
                    embeds_src: true,
                    embeds_out: true,
                },
                recognized_format: false,
            }
        );
    }

    #[test]
    fn file_backed_raw_fallback_matches_bytes_api() {
        let needles = PathLeakNeedles::canonical_bwrap();

        let mut dyn_elf = build_synthetic_elf(
            true,
            Endian::Little,
            &[SyntheticSection {
                name: b".dynstr",
                sh_type: SHT_STRTAB,
                sh_flags: SHF_ALLOC,
                data: b"\0/__shardc__/out/rpath\0",
            }],
            false,
        );
        set_elf_type(&mut dyn_elf, Endian::Little, ET_DYN);

        for sample in [dyn_elf.as_slice(), b"RAW_BLOB/__shardc__/src/file.rs".as_slice()] {
            let expected = scan_bytes_for_canonical_path_leaks_with_raw_fallback(sample, &needles);
            let mut tmp = NamedTempFile::new().expect("create temp file");
            tmp.write_all(sample).expect("write sample");
            tmp.flush().expect("flush temp file");
            let file = tmp.reopen().expect("reopen temp file");
            let file_len = file.metadata().expect("metadata").len();

            assert_eq!(
                scan_file_for_canonical_path_leaks_with_raw_fallback(&file, file_len, &needles),
                expected
            );
        }
    }

    #[test]
    fn simd_contains_subslice_handles_boundaries_and_repeated_anchors() {
        assert!(contains_subslice(b"", b""));
        assert!(contains_subslice(b"abc", b""));
        assert!(!contains_subslice(b"", b"a"));
        assert!(!contains_subslice(b"ab", b"abc"));
        assert!(contains_subslice(b"/__shardc__/src", b"/__shardc__/src"));
        assert!(contains_subslice(b"____/__shardc__/out", b"/__shardc__/out"));
        assert!(contains_subslice(b"/__shardc__/ws____", b"/__shardc__/ws"));
        assert!(!contains_subslice(b"____/__shardc__/x___", b"/__shardc__/src"));
        assert!(contains_subslice(b"a", b"a"));
        assert!(contains_subslice(b"___abc_", b"abc_"));
        assert!(contains_subslice(b"\x00\x00\xff\xfe", b"\xff\xfe"));
    }

    #[test]
    fn parallel_scan_range_detects_needle_across_chunk_boundary() {
        let needles = PathLeakNeedles::canonical_bwrap();
        let len_usize = 20 * 1024 * 1024;
        let len = len_usize as u64;
        let mut buf = vec![b'A'; len_usize];

        let threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .min(PARALLEL_SCAN_MAX_THREADS)
            .min(usize::try_from(len / (4 * 1024 * 1024)).unwrap_or(usize::MAX))
            .max(1);
        let boundary = if threads >= 2 {
            len_usize / threads
        } else {
            len_usize / 2
        };

        let src_needle = b"/__shardc__/src/cross.rs";
        let src_pos = boundary - 8;
        buf[src_pos..src_pos + src_needle.len()].copy_from_slice(src_needle);

        let out_needle = b"/__shardc__/out/tail.rlib";
        let out_pos = len_usize - 64;
        buf[out_pos..out_pos + out_needle.len()].copy_from_slice(out_needle);

        let slice = buf.as_slice();
        let mut par_out = CanonicalPathLeaks::default();
        assert!(scan_range_streaming(&slice, 0, len, &needles, &mut par_out));
        assert_eq!(
            par_out,
            CanonicalPathLeaks {
                embeds_src: true,
                embeds_out: true,
            }
        );

        let max_needle = needles
            .src_needles
            .iter()
            .chain(needles.out_needles.iter())
            .filter(|n| !n.is_empty())
            .map(Vec::len)
            .max()
            .unwrap_or(0);
        let shared_prefix = common_needle_prefix(&needles);
        let use_shared_prefix = shared_prefix.len() >= 4;
        let seq_src = AtomicBool::new(false);
        let seq_out = AtomicBool::new(false);
        assert!(scan_range_streaming_sequential(
            &slice,
            0,
            len,
            &needles,
            max_needle,
            shared_prefix,
            use_shared_prefix,
            &seq_src,
            &seq_out,
        ));
        assert_eq!(par_out.embeds_src, seq_src.load(Ordering::Relaxed));
        assert_eq!(par_out.embeds_out, seq_out.load(Ordering::Relaxed));
    }

    #[test]
    fn parallel_scan_range_clean_buffer_returns_no_leaks() {
        let needles = PathLeakNeedles::canonical_bwrap();
        let buf = vec![b'Z'; 20 * 1024 * 1024];
        let slice = buf.as_slice();
        let mut out = CanonicalPathLeaks::default();
        assert!(scan_range_streaming(
            &slice,
            0,
            buf.len() as u64,
            &needles,
            &mut out,
        ));
        assert!(!out.embeds_src && !out.embeds_out);
    }
}
