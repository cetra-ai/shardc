use std::fs::File;
use std::os::unix::fs::FileExt;

const CHUNK_SIZE: usize = 64 * 1024;
const MAX_SHSTRTAB_BYTES: u64 = 16 * 1024 * 1024;
const MAX_AR_EXTENDED_NAMES_BYTES: u64 = 16 * 1024 * 1024;
const MAX_BSD_AR_NAME_LEN: u64 = 4096;
const MAX_SECTIONS: u64 = 1_000_000;

const SHT_PROGBITS: u32 = 1;
const SHF_ALLOC: u64 = 0x2;
const SHF_COMPRESSED: u64 = 0x800;
const SHN_XINDEX: u16 = 0xffff;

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

/// Scans an in-memory ELF binary/object/dylib, Mach-O 64-bit (`MH_MAGIC_64` / `MH_CIGAM_64`)
/// binary/object/dylib, or Unix GNU/BSD `ar` `.rlib` archive for canonical-path needles in
/// allocated data/const sections (`.rodata*` / `.data*` / `.data.rel.ro*` for ELF;
/// `__TEXT,{__cstring,__const}`, `__DATA_CONST,__const`, `__DATA,{__const,__data}` for Mach-O 64-bit).
/// Non-ELF/non-Mach-O/non-ar bytes or malformed headers safely return `CanonicalPathLeaks::default()`.
pub fn scan_bytes_for_canonical_path_leaks(
    data: &[u8],
    needles: &PathLeakNeedles,
) -> CanonicalPathLeaks {
    scan_reader(&data, needles)
}

/// Scans an already-opened regular file (ELF, Mach-O 64-bit `MH_MAGIC_64` / `MH_CIGAM_64`,
/// or Unix GNU/BSD `ar` `.rlib` archive) using bounded positioned reads (`FileExt::read_at` /
/// chunked 64 KiB buffer with `max_needle_len - 1` overlap; never loads whole binaries or sections into RAM).
/// Non-ELF/non-Mach-O/non-ar files, I/O errors, or malformed headers safely return partial/no-leak
/// (`CanonicalPathLeaks`) without failing compilation.
pub fn scan_file_for_canonical_path_leaks(
    file: &File,
    file_len: u64,
    needles: &PathLeakNeedles,
) -> CanonicalPathLeaks {
    let reader = (file, file_len);
    scan_reader(&reader, needles)
}

trait RandomRead {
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

fn scan_object_range(
    reader: &dyn RandomRead,
    base: u64,
    len: u64,
    needles: &PathLeakNeedles,
    out: &mut CanonicalPathLeaks,
) {
    if len < 4 || out.both() {
        return;
    }
    let mut magic = [0u8; 4];
    if !reader.read_exact_at(base, &mut magic) {
        return;
    }
    if &magic == ELF_MAGIC {
        scan_elf_range(reader, base, len, needles, out);
    } else if &magic == MACHO_MAGIC_64_LE || &magic == MACHO_MAGIC_64_BE {
        scan_macho64_range(reader, base, len, needles, out);
    } else if &magic == MACHO_FAT_MAGIC || &magic == MACHO_FAT_CIGAM {
        // Fat/universal Mach-O headers are ignored; only single-arch Mach-O 64-bit objects are scanned.
    }
}

fn scan_reader(reader: &dyn RandomRead, needles: &PathLeakNeedles) -> CanonicalPathLeaks {
    let mut out = CanonicalPathLeaks::default();
    let total_len = reader.len();
    if total_len < 4 {
        return out;
    }
    if total_len >= 8 {
        let mut head = [0u8; 8];
        if !reader.read_exact_at(0, &mut head) {
            return out;
        }
        if &head == AR_MAGIC {
            scan_ar_archive(reader, needles, &mut out);
            return out;
        }
        scan_object_range(reader, 0, total_len, needles, &mut out);
        return out;
    }
    scan_object_range(reader, 0, total_len, needles, &mut out);
    out
}

fn scan_macho64_range(
    reader: &dyn RandomRead,
    base: u64,
    len: u64,
    needles: &PathLeakNeedles,
    out: &mut CanonicalPathLeaks,
) {
    if len < MACHO_HEADER_64_LEN
        || base.checked_add(len).is_none_or(|end| end > reader.len())
        || out.both()
    {
        return;
    }

    let mut hdr = [0u8; 32];
    if !reader.read_exact_at(base, &mut hdr) {
        return;
    }

    let endian = if &hdr[..4] == MACHO_MAGIC_64_LE {
        Endian::Little
    } else if &hdr[..4] == MACHO_MAGIC_64_BE {
        Endian::Big
    } else {
        return;
    };

    let ncmds = endian.read_u32(&hdr, 16);
    let sizeofcmds = u64::from(endian.read_u32(&hdr, 20));
    if ncmds > MAX_MACHO_LOAD_COMMANDS {
        return;
    }
    let Some(cmds_end) = MACHO_HEADER_64_LEN.checked_add(sizeofcmds) else {
        return;
    };
    if cmds_end > len {
        return;
    }

    let mut cmd_rel = MACHO_HEADER_64_LEN;
    let mut cmd_idx = 0u32;
    let mut total_sections = 0u64;

    while cmd_idx < ncmds && cmd_rel.checked_add(8).is_some_and(|e| e <= cmds_end) && !out.both() {
        let mut cmd_hdr = [0u8; 8];
        if !reader.read_exact_at(base + cmd_rel, &mut cmd_hdr) {
            break;
        }
        let cmd = endian.read_u32(&cmd_hdr, 0);
        let cmdsize = endian.read_u32(&cmd_hdr, 4);
        let cmdsize_u64 = u64::from(cmdsize);
        if cmdsize < 8 || cmd_rel.checked_add(cmdsize_u64).is_none_or(|end| end > cmds_end) {
            break;
        }

        if cmd == LC_SEGMENT_64 && cmdsize_u64 >= SEGMENT_COMMAND_64_LEN {
            let mut nsects_buf = [0u8; 4];
            if !reader.read_exact_at(base + cmd_rel + 64, &mut nsects_buf) {
                break;
            }
            let nsects = endian.read_u32(&nsects_buf, 0);
            let sects_fit = u64::from(nsects)
                .checked_mul(SECTION_64_LEN)
                .and_then(|b| SEGMENT_COMMAND_64_LEN.checked_add(b))
                .is_some_and(|need| need <= cmdsize_u64);
            if sects_fit {
                for i in 0..nsects {
                    if out.both() {
                        break;
                    }
                    total_sections += 1;
                    if total_sections > MAX_SECTIONS {
                        return;
                    }
                    let sec_off =
                        base + cmd_rel + SEGMENT_COMMAND_64_LEN + u64::from(i) * SECTION_64_LEN;
                    let mut sec = [0u8; 80];
                    if !reader.read_exact_at(sec_off, &mut sec) {
                        break;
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
                        continue;
                    }
                    scan_range_streaming(reader, base + offset, size, needles, out);
                }
            }
        }

        cmd_rel += cmdsize_u64;
        cmd_idx += 1;
    }
}

fn scan_elf_range(
    reader: &dyn RandomRead,
    base: u64,
    len: u64,
    needles: &PathLeakNeedles,
    out: &mut CanonicalPathLeaks,
) {
    if len < 16 || out.both() {
        return;
    }
    let Some(range_end) = base.checked_add(len) else {
        return;
    };
    if range_end > reader.len() {
        return;
    }

    let mut ident = [0u8; 16];
    if !reader.read_exact_at(base, &mut ident) || &ident[..4] != ELF_MAGIC {
        return;
    }

    let (is_64, ehdr_len, min_shentsize) = match ident[4] {
        ELFCLASS32 => (false, 52u64, 40usize),
        ELFCLASS64 => (true, 64u64, 64usize),
        _ => return,
    };
    let endian = match ident[5] {
        ELFDATA2LSB => Endian::Little,
        ELFDATA2MSB => Endian::Big,
        _ => return,
    };

    if len < ehdr_len {
        return;
    }

    let mut ehdr = [0u8; 64];
    if !reader.read_exact_at(base, &mut ehdr[..ehdr_len as usize]) {
        return;
    }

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
        return;
    }

    let mut shnum = u64::from(e_shnum);
    let mut shstrndx = u64::from(e_shstrndx);
    if shnum == 0 || e_shstrndx == SHN_XINDEX {
        let Some(sh0_end) = e_shoff.checked_add(e_shentsize as u64) else {
            return;
        };
        if sh0_end > len {
            return;
        }
        let mut sh0_buf = [0u8; 64];
        if !reader.read_exact_at(base + e_shoff, &mut sh0_buf[..min_shentsize]) {
            return;
        }
        let sh0 = parse_shdr(&sh0_buf[..min_shentsize], is_64, endian);
        if shnum == 0 {
            shnum = sh0.sh_size;
        }
        if e_shstrndx == SHN_XINDEX {
            shstrndx = u64::from(sh0.sh_link);
        }
    }

    if shnum == 0 || shnum > MAX_SECTIONS || shstrndx >= shnum {
        return;
    }
    let Some(sh_table_bytes) = shnum.checked_mul(e_shentsize as u64) else {
        return;
    };
    let Some(sh_table_end) = e_shoff.checked_add(sh_table_bytes) else {
        return;
    };
    if sh_table_end > len {
        return;
    }

    let mut shdr_buf = [0u8; 64];
    let shstr_hdr_off = base + e_shoff + shstrndx * (e_shentsize as u64);
    if !reader.read_exact_at(shstr_hdr_off, &mut shdr_buf[..min_shentsize]) {
        return;
    }
    let shstr_hdr = parse_shdr(&shdr_buf[..min_shentsize], is_64, endian);
    if shstr_hdr.sh_size == 0 || shstr_hdr.sh_size > MAX_SHSTRTAB_BYTES {
        return;
    }
    let Some(shstr_end) = shstr_hdr.sh_offset.checked_add(shstr_hdr.sh_size) else {
        return;
    };
    if shstr_end > len {
        return;
    }

    let Ok(shstr_len) = usize::try_from(shstr_hdr.sh_size) else {
        return;
    };
    let mut shstrtab = vec![0u8; shstr_len];
    if !reader.read_exact_at(base + shstr_hdr.sh_offset, &mut shstrtab) {
        return;
    }

    for idx in 0..shnum {
        if out.both() {
            break;
        }
        let hdr_off = base + e_shoff + idx * (e_shentsize as u64);
        if !reader.read_exact_at(hdr_off, &mut shdr_buf[..min_shentsize]) {
            break;
        }
        let shdr = parse_shdr(&shdr_buf[..min_shentsize], is_64, endian);
        if shdr.sh_type != SHT_PROGBITS
            || (shdr.sh_flags & SHF_ALLOC) == 0
            || (shdr.sh_flags & SHF_COMPRESSED) != 0
            || shdr.sh_size == 0
        {
            continue;
        }
        let Some(sec_end) = shdr.sh_offset.checked_add(shdr.sh_size) else {
            continue;
        };
        if sec_end > len {
            continue;
        }
        let Some(name) = cstr_at(&shstrtab, shdr.sh_name as usize) else {
            continue;
        };
        if !is_target_data_section_name(name) {
            continue;
        }
        scan_range_streaming(reader, base + shdr.sh_offset, shdr.sh_size, needles, out);
    }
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
    let end = tail
        .iter()
        .position(|&b| b == b'/' || b == b'\n')
        .unwrap_or(tail.len());
    Some(&tail[..end])
}

fn scan_ar_archive(
    reader: &dyn RandomRead,
    needles: &PathLeakNeedles,
    out: &mut CanonicalPathLeaks,
) {
    let total_len = reader.len();
    let mut ext_names: Vec<u8> = Vec::new();
    let mut offset: u64 = 8;

    while let Some(data_start) = offset.checked_add(AR_HEADER_LEN) {
        if data_start > total_len || out.both() {
            break;
        }
        let mut hdr = [0u8; 60];
        if !reader.read_exact_at(offset, &mut hdr) {
            break;
        }
        if &hdr[58..60] != b"\x60\n" {
            break;
        }
        let Some(size) = parse_ar_decimal(&hdr[48..58]) else {
            break;
        };
        let Some(data_end) = data_start.checked_add(size) else {
            break;
        };
        if data_end > total_len {
            break;
        }
        let Some(next_offset) = data_end.checked_add(size & 1) else {
            break;
        };

        let name_field = &hdr[0..16];
        if name_field == b"//              " {
            if size <= MAX_AR_EXTENDED_NAMES_BYTES
                && let Ok(table_len) = usize::try_from(size)
            {
                let mut table = vec![0u8; table_len];
                if reader.read_exact_at(data_start, &mut table) {
                    ext_names = table;
                }
            }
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
                offset = next_offset;
                continue;
            };
            if name_len > MAX_BSD_AR_NAME_LEN {
                offset = next_offset;
                continue;
            }
            let Some(rem) = size.checked_sub(name_len) else {
                offset = next_offset;
                continue;
            };
            bsd_name_buf.resize(name_len as usize, 0);
            if !reader.read_exact_at(data_start, &mut bsd_name_buf) {
                break;
            }
            while bsd_name_buf.last() == Some(&0) {
                bsd_name_buf.pop();
            }
            member_data_start = data_start + name_len;
            member_data_len = rem;
            &bsd_name_buf
        } else if let Some(rest) = name_field.strip_prefix(b"/") {
            let Some(ext_off) = parse_ar_decimal(rest).and_then(|v| usize::try_from(v).ok()) else {
                offset = next_offset;
                continue;
            };
            lookup_gnu_extended_name(&ext_names, ext_off).unwrap_or(b"")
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

        if member_data_len >= 4 {
            scan_object_range(reader, member_data_start, member_data_len, needles, out);
        }

        offset = next_offset;
    }
}

fn scan_range_streaming(
    reader: &dyn RandomRead,
    start: u64,
    len: u64,
    needles: &PathLeakNeedles,
    out: &mut CanonicalPathLeaks,
) {
    let max_needle = needles
        .src_needles
        .iter()
        .chain(needles.out_needles.iter())
        .filter(|n| !n.is_empty())
        .map(Vec::len)
        .max()
        .unwrap_or(0);
    if max_needle == 0 || len == 0 {
        return;
    }

    let overlap = max_needle - 1;
    let mut buf = vec![0u8; overlap + CHUNK_SIZE];
    let mut carry = 0usize;
    let mut pos = 0u64;

    while pos < len && !out.both() {
        let to_read = (len - pos).min(CHUNK_SIZE as u64) as usize;
        if !reader.read_exact_at(start + pos, &mut buf[carry..carry + to_read]) {
            break;
        }
        let window_len = carry + to_read;
        let window = &buf[..window_len];

        if !out.embeds_src
            && needles
                .src_needles
                .iter()
                .any(|n| !n.is_empty() && contains_subslice(window, n))
        {
            out.embeds_src = true;
        }
        if !out.embeds_out
            && needles
                .out_needles
                .iter()
                .any(|n| !n.is_empty() && contains_subslice(window, n))
        {
            out.embeds_out = true;
        }

        let new_carry = window_len.min(overlap);
        buf.copy_within(window_len - new_carry..window_len, 0);
        carry = new_carry;
        pos += to_read as u64;
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    let Some((&first, rest)) = needle.split_first() else {
        return true;
    };
    if needle.len() > haystack.len() {
        return false;
    }
    let limit = haystack.len() - rest.len();
    let mut i = 0;
    while i < limit {
        if let Some(rel) = haystack[i..limit].iter().position(|&b| b == first) {
            let idx = i + rel;
            if &haystack[idx + 1..idx + 1 + rest.len()] == rest {
                return true;
            }
            i = idx + 1;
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
}
