use std::path::Path;

#[derive(Debug, thiserror::Error)]
pub enum ElfError {
    #[error("invalid ELF magic or truncated header")]
    InvalidHeader,
    #[error("unsupported ELF class {0} or endianness {1}")]
    UnsupportedFormat(u8, u8),
    #[error("truncated or out-of-bounds ELF structure: {0}")]
    OutOfBounds(&'static str),
    #[error("malformed ELF dynamic string table")]
    MalformedStrtab,
    #[error("malformed ELF DT_VERNEED table")]
    MalformedVerneed,
    #[error("unsupported GLIBC symbol version tag: {0}")]
    UnsupportedGlibcVersion(String),
    #[error("io error reading ELF file: {0}")]
    Io(#[from] std::io::Error),
}

const MAX_ELF_TABLE_READ_BYTES: usize = 16 * 1024 * 1024;
const MAX_VERNEED_ENTRIES: usize = 4_096;
const MAX_VERNAUX_TOTAL: usize = 65_536;
const VERNEED_INITIAL_WINDOW_BYTES: usize = 64 * 1024;
const VER_NEED_CURRENT: u16 = 1;
const VERNEED_ENTRY_SIZE: u64 = 16;

const ELF_MAGIC: &[u8; 4] = b"\x7fELF";
const EI_CLASS: usize = 4;
const EI_DATA: usize = 5;
const ELFCLASS32: u8 = 1;
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const ELFDATA2MSB: u8 = 2;

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;

const DT_NULL: i64 = 0;
const DT_NEEDED: i64 = 1;
const DT_STRTAB: i64 = 5;
const DT_STRSZ: i64 = 10;
const DT_VERNEED: i64 = 0x6ffffffe;
const DT_VERNEEDNUM: i64 = 0x6fffffff;

#[derive(Clone, Copy)]
enum Endian {
    Little,
    Big,
}

impl Endian {
    fn read_bytes<const N: usize>(
        data: &[u8],
        offset: usize,
        label: &'static str,
    ) -> Result<[u8; N], ElfError> {
        let end = offset.checked_add(N).ok_or(ElfError::OutOfBounds(label))?;
        data.get(offset..end)
            .and_then(|s| s.try_into().ok())
            .ok_or(ElfError::OutOfBounds(label))
    }

    fn read_u16(self, data: &[u8], offset: usize) -> Result<u16, ElfError> {
        let bytes = Self::read_bytes::<2>(data, offset, "u16")?;
        Ok(match self {
            Self::Little => u16::from_le_bytes(bytes),
            Self::Big => u16::from_be_bytes(bytes),
        })
    }

    fn read_u32(self, data: &[u8], offset: usize) -> Result<u32, ElfError> {
        let bytes = Self::read_bytes::<4>(data, offset, "u32")?;
        Ok(match self {
            Self::Little => u32::from_le_bytes(bytes),
            Self::Big => u32::from_be_bytes(bytes),
        })
    }

    fn read_i32(self, data: &[u8], offset: usize) -> Result<i32, ElfError> {
        let bytes = Self::read_bytes::<4>(data, offset, "i32")?;
        Ok(match self {
            Self::Little => i32::from_le_bytes(bytes),
            Self::Big => i32::from_be_bytes(bytes),
        })
    }

    fn read_u64(self, data: &[u8], offset: usize) -> Result<u64, ElfError> {
        let bytes = Self::read_bytes::<8>(data, offset, "u64")?;
        Ok(match self {
            Self::Little => u64::from_le_bytes(bytes),
            Self::Big => u64::from_be_bytes(bytes),
        })
    }

    fn read_i64(self, data: &[u8], offset: usize) -> Result<i64, ElfError> {
        let bytes = Self::read_bytes::<8>(data, offset, "i64")?;
        Ok(match self {
            Self::Little => i64::from_le_bytes(bytes),
            Self::Big => i64::from_be_bytes(bytes),
        })
    }
}

#[derive(Clone, Copy)]
struct PtLoad {
    p_vaddr: u64,
    p_filesz: u64,
    p_offset: u64,
}

/// Returns `true` when `data` begins with the 4-byte ELF magic `\x7fELF`.
pub fn is_elf_bytes(data: &[u8]) -> bool {
    data.starts_with(ELF_MAGIC)
}

/// Returns `true` when the opened `file` begins with the 4-byte ELF magic `\x7fELF`,
/// using positional `read_at` from offset `0` so the file descriptor offset is not mutated.
/// Files shorter than 4 bytes cleanly return `Ok(false)` without `UnexpectedEof`.
pub fn is_elf_from_file(file: &std::fs::File) -> Result<bool, ElfError> {
    let mut buf = [0u8; 4];
    let mut read_total = 0usize;
    while read_total < 4 {
        match crate::platform::file_read_at(file, &mut buf[read_total..], read_total as u64) {
            Ok(0) => break,
            Ok(n) => read_total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(ElfError::Io(e)),
        }
    }
    Ok(read_total == 4 && &buf == ELF_MAGIC)
}

/// Returns `true` when the file at `path` begins with the 4-byte ELF magic `\x7fELF`.
/// Files shorter than 4 bytes cleanly return `Ok(false)` without `UnexpectedEof`.
pub fn is_elf_file(path: &Path) -> Result<bool, ElfError> {
    let file = std::fs::File::open(path)?;
    is_elf_from_file(&file)
}

/// Returns `Ok(true)` iff `file` starts with a valid ELF header whose `e_type` is
/// `ET_EXEC` (2) or `ET_DYN` (3), respecting the ELF header's `EI_DATA` endianness
/// (1 = little-endian, 2 = big-endian). Returns `Ok(false)` for relocatable `.o`/`.dwo`
/// (`ET_REL = 1`), `.dwp` files, core dumps, truncated files (< 18 bytes), or non-ELF files.
pub fn is_elf_linked_image_from_file(file: &std::fs::File) -> Result<bool, ElfError> {
    let mut hdr = [0u8; 18];
    let mut read_total = 0usize;
    while read_total < hdr.len() {
        match crate::platform::file_read_at(file, &mut hdr[read_total..], read_total as u64) {
            Ok(0) => break,
            Ok(n) => read_total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(ElfError::Io(e)),
        }
    }
    if read_total < hdr.len() || &hdr[0..4] != ELF_MAGIC {
        return Ok(false);
    }
    if !matches!(hdr[EI_CLASS], ELFCLASS32 | ELFCLASS64) {
        return Ok(false);
    }
    let e_type_bytes = [hdr[16], hdr[17]];
    let e_type = match hdr[EI_DATA] {
        ELFDATA2LSB => u16::from_le_bytes(e_type_bytes),
        ELFDATA2MSB => u16::from_be_bytes(e_type_bytes),
        _ => return Ok(false),
    };
    Ok(e_type == 2 || e_type == 3)
}

struct ElfHeaderInfo {
    is_64: bool,
    endian: Endian,
    e_phoff: u64,
    e_phentsize: usize,
    e_phnum: usize,
}

fn parse_elf_header(hdr: &[u8]) -> Result<ElfHeaderInfo, ElfError> {
    if hdr.len() < 16 || !is_elf_bytes(hdr) {
        return Err(ElfError::InvalidHeader);
    }

    let ei_class = hdr[EI_CLASS];
    let ei_data = hdr[EI_DATA];

    let is_64 = match ei_class {
        ELFCLASS32 => false,
        ELFCLASS64 => true,
        _ => return Err(ElfError::UnsupportedFormat(ei_class, ei_data)),
    };

    let endian = match ei_data {
        ELFDATA2LSB => Endian::Little,
        ELFDATA2MSB => Endian::Big,
        _ => return Err(ElfError::UnsupportedFormat(ei_class, ei_data)),
    };

    let (min_ehdr, min_phdr) = if is_64 { (64usize, 56usize) } else { (52usize, 32usize) };
    if hdr.len() < min_ehdr {
        return Err(ElfError::InvalidHeader);
    }

    let (e_phoff, e_phentsize, e_phnum) = if is_64 {
        (
            endian.read_u64(hdr, 32)?,
            endian.read_u16(hdr, 54)? as usize,
            endian.read_u16(hdr, 56)? as usize,
        )
    } else {
        (
            u64::from(endian.read_u32(hdr, 28)?),
            endian.read_u16(hdr, 42)? as usize,
            endian.read_u16(hdr, 44)? as usize,
        )
    };

    if e_phnum > 0 && e_phentsize < min_phdr {
        return Err(ElfError::OutOfBounds("e_phentsize smaller than Phdr"));
    }

    Ok(ElfHeaderInfo {
        is_64,
        endian,
        e_phoff,
        e_phentsize,
        e_phnum,
    })
}

struct ProgramHeaders {
    loads: Vec<PtLoad>,
    dynamic_seg: Option<(u64, u64)>,
}

fn parse_program_headers(
    ph_table: &[u8],
    is_64: bool,
    endian: Endian,
    e_phentsize: usize,
    e_phnum: usize,
) -> Result<ProgramHeaders, ElfError> {
    let mut loads = Vec::new();
    let mut dynamic_seg: Option<(u64, u64)> = None;

    for idx in 0..e_phnum {
        let entry_off = idx * e_phentsize;
        let p_type = endian.read_u32(ph_table, entry_off)?;
        // ELF64 Phdr has p_flags at offset 4 before p_offset (8); ELF32 has p_offset at 4 and p_flags at 24.
        let (p_offset, p_vaddr, p_filesz) = if is_64 {
            (
                endian.read_u64(ph_table, entry_off + 8)?,
                endian.read_u64(ph_table, entry_off + 16)?,
                endian.read_u64(ph_table, entry_off + 32)?,
            )
        } else {
            (
                u64::from(endian.read_u32(ph_table, entry_off + 4)?),
                u64::from(endian.read_u32(ph_table, entry_off + 8)?),
                u64::from(endian.read_u32(ph_table, entry_off + 16)?),
            )
        };

        if p_type == PT_LOAD {
            loads.push(PtLoad {
                p_vaddr,
                p_filesz,
                p_offset,
            });
        } else if p_type == PT_DYNAMIC && dynamic_seg.is_none() {
            dynamic_seg = Some((p_offset, p_filesz));
        }
    }

    Ok(ProgramHeaders { loads, dynamic_seg })
}

struct DynamicSegmentInfo {
    needed_offsets: Vec<u64>,
    dt_strtab: Option<u64>,
    dt_strsz: Option<u64>,
    dt_verneed: Option<u64>,
    dt_verneednum: Option<u64>,
}

fn parse_dynamic_segment(
    dyn_slice: &[u8],
    is_64: bool,
    endian: Endian,
) -> Result<DynamicSegmentInfo, ElfError> {
    let dyn_ent_size = if is_64 { 16usize } else { 8usize };
    let mut needed_offsets = Vec::new();
    let mut dt_strtab: Option<u64> = None;
    let mut dt_strsz: Option<u64> = None;
    let mut dt_verneed: Option<u64> = None;
    let mut dt_verneednum: Option<u64> = None;

    let mut pos = 0usize;
    while pos + dyn_ent_size <= dyn_slice.len() {
        let (d_tag, d_val) = if is_64 {
            (
                endian.read_i64(dyn_slice, pos)?,
                endian.read_u64(dyn_slice, pos + 8)?,
            )
        } else {
            (
                i64::from(endian.read_i32(dyn_slice, pos)?),
                u64::from(endian.read_u32(dyn_slice, pos + 4)?),
            )
        };
        if d_tag == DT_NULL {
            break;
        }
        match d_tag {
            DT_NEEDED => needed_offsets.push(d_val),
            DT_STRTAB => dt_strtab = Some(d_val),
            DT_STRSZ => dt_strsz = Some(d_val),
            DT_VERNEED => dt_verneed = Some(d_val),
            DT_VERNEEDNUM => dt_verneednum = Some(d_val),
            _ => {}
        }
        pos += dyn_ent_size;
    }

    Ok(DynamicSegmentInfo {
        needed_offsets,
        dt_strtab,
        dt_strsz,
        dt_verneed,
        dt_verneednum,
    })
}

fn read_cstr_from_strtab(strtab: &[u8], off: u64) -> Result<&str, ElfError> {
    let start = usize::try_from(off).map_err(|_| ElfError::MalformedStrtab)?;
    if start >= strtab.len() {
        return Err(ElfError::MalformedStrtab);
    }
    let tail = &strtab[start..];
    let nul_pos = tail
        .iter()
        .position(|&b| b == 0)
        .ok_or(ElfError::MalformedStrtab)?;
    std::str::from_utf8(&tail[..nul_pos]).map_err(|_| ElfError::MalformedStrtab)
}

fn extract_dt_needed_names(
    strtab: &[u8],
    needed_offsets: &[u64],
) -> Result<Vec<String>, ElfError> {
    let mut needed = Vec::with_capacity(needed_offsets.len());
    for &name_off in needed_offsets {
        needed.push(read_cstr_from_strtab(strtab, name_off)?.to_string());
    }
    Ok(needed)
}

fn parse_dynamic_from_bytes(
    data: &[u8],
) -> Result<Option<(ElfHeaderInfo, ProgramHeaders, DynamicSegmentInfo)>, ElfError> {
    let info = parse_elf_header(data)?;

    // Relocatable objects (.o/.dwo) have e_phnum == 0 and e_phentsize == 0.
    if info.e_phnum == 0 {
        return Ok(None);
    }

    let ph_off = usize::try_from(info.e_phoff).map_err(|_| ElfError::OutOfBounds("e_phoff"))?;
    let ph_table_bytes = info
        .e_phnum
        .checked_mul(info.e_phentsize)
        .ok_or(ElfError::OutOfBounds("program header table size"))?;
    let ph_table_end = ph_off
        .checked_add(ph_table_bytes)
        .ok_or(ElfError::OutOfBounds("program header table end"))?;
    if ph_table_end > data.len() {
        return Err(ElfError::OutOfBounds("program header table"));
    }

    let ph = parse_program_headers(
        &data[ph_off..ph_table_end],
        info.is_64,
        info.endian,
        info.e_phentsize,
        info.e_phnum,
    )?;

    let Some((dyn_off_u64, dyn_sz_u64)) = ph.dynamic_seg else {
        return Ok(None);
    };

    let dyn_off = usize::try_from(dyn_off_u64).map_err(|_| ElfError::OutOfBounds("PT_DYNAMIC offset"))?;
    let dyn_sz = usize::try_from(dyn_sz_u64).map_err(|_| ElfError::OutOfBounds("PT_DYNAMIC size"))?;
    let dyn_end = dyn_off
        .checked_add(dyn_sz)
        .ok_or(ElfError::OutOfBounds("PT_DYNAMIC end"))?;
    if dyn_end > data.len() {
        return Err(ElfError::OutOfBounds("PT_DYNAMIC segment"));
    }

    let dyn_info = parse_dynamic_segment(&data[dyn_off..dyn_end], info.is_64, info.endian)?;
    Ok(Some((info, ph, dyn_info)))
}

fn resolve_strtab_from_bytes<'a>(
    data: &'a [u8],
    loads: &[PtLoad],
    dyn_info: &DynamicSegmentInfo,
) -> Result<&'a [u8], ElfError> {
    let strtab_vaddr = dyn_info.dt_strtab.ok_or(ElfError::MalformedStrtab)?;
    let strtab_off_u64 = map_vaddr_to_offset(loads, strtab_vaddr, data.len() as u64)?;
    let strtab_off = usize::try_from(strtab_off_u64)
        .map_err(|_| ElfError::OutOfBounds("DT_STRTAB file offset"))?;

    let strtab_end = match dyn_info.dt_strsz {
        Some(sz) => usize::try_from(sz)
            .ok()
            .and_then(|s| strtab_off.checked_add(s))
            .map(|end| end.min(data.len()))
            .unwrap_or(data.len()),
        None => data.len(),
    };

    Ok(&data[strtab_off..strtab_end])
}

fn parse_dynamic_from_file(
    file: &std::fs::File,
) -> Result<Option<(u64, ElfHeaderInfo, ProgramHeaders, DynamicSegmentInfo)>, ElfError> {
    let file_len = file.metadata()?.len();

    let hdr_len = usize::try_from(file_len.min(64)).unwrap_or(64);
    let mut hdr = [0u8; 64];
    crate::platform::file_read_exact_at(file, &mut hdr[..hdr_len], 0)?;

    let info = parse_elf_header(&hdr[..hdr_len])?;

    // Relocatable objects (.o/.dwo) have e_phnum == 0 and e_phentsize == 0.
    if info.e_phnum == 0 {
        return Ok(None);
    }

    let ph_table_bytes = info
        .e_phnum
        .checked_mul(info.e_phentsize)
        .ok_or(ElfError::OutOfBounds("program header table size"))?;
    if ph_table_bytes > MAX_ELF_TABLE_READ_BYTES {
        return Err(ElfError::OutOfBounds("program header table"));
    }
    let ph_table_end = info
        .e_phoff
        .checked_add(ph_table_bytes as u64)
        .ok_or(ElfError::OutOfBounds("program header table end"))?;
    if ph_table_end > file_len {
        return Err(ElfError::OutOfBounds("program header table"));
    }

    let mut ph_table = vec![0u8; ph_table_bytes];
    crate::platform::file_read_exact_at(file, &mut ph_table, info.e_phoff)?;

    let ph = parse_program_headers(
        &ph_table,
        info.is_64,
        info.endian,
        info.e_phentsize,
        info.e_phnum,
    )?;

    let Some((dyn_off_u64, dyn_sz_u64)) = ph.dynamic_seg else {
        return Ok(None);
    };

    let dyn_sz = usize::try_from(dyn_sz_u64)
        .ok()
        .filter(|&sz| sz <= MAX_ELF_TABLE_READ_BYTES)
        .ok_or(ElfError::OutOfBounds("PT_DYNAMIC size"))?;
    let dyn_end = dyn_off_u64
        .checked_add(dyn_sz_u64)
        .ok_or(ElfError::OutOfBounds("PT_DYNAMIC end"))?;
    if dyn_end > file_len {
        return Err(ElfError::OutOfBounds("PT_DYNAMIC segment"));
    }

    let mut dyn_buf = vec![0u8; dyn_sz];
    crate::platform::file_read_exact_at(file, &mut dyn_buf, dyn_off_u64)?;

    let dyn_info = parse_dynamic_segment(&dyn_buf, info.is_64, info.endian)?;
    Ok(Some((file_len, info, ph, dyn_info)))
}

fn read_strtab_from_file(
    file: &std::fs::File,
    file_len: u64,
    loads: &[PtLoad],
    dyn_info: &DynamicSegmentInfo,
) -> Result<Vec<u8>, ElfError> {
    let strtab_vaddr = dyn_info.dt_strtab.ok_or(ElfError::MalformedStrtab)?;
    let strtab_off = map_vaddr_to_offset(loads, strtab_vaddr, file_len)?;

    let strtab_len = match dyn_info.dt_strsz {
        Some(sz) => {
            if sz > MAX_ELF_TABLE_READ_BYTES as u64
                || !strtab_off
                    .checked_add(sz)
                    .is_some_and(|end| end <= file_len)
            {
                return Err(ElfError::OutOfBounds("DT_STRTAB"));
            }
            sz as usize
        }
        None => (file_len - strtab_off).min(MAX_ELF_TABLE_READ_BYTES as u64) as usize,
    };

    let mut strtab_buf = vec![0u8; strtab_len];
    crate::platform::file_read_exact_at(file, &mut strtab_buf, strtab_off)?;
    Ok(strtab_buf)
}

/// Parses all `DT_NEEDED` library names from an ELF32 or ELF64 (little- or big-endian)
/// binary or shared object without external crates.
pub fn parse_dt_needed(data: &[u8]) -> Result<Vec<String>, ElfError> {
    let Some((_info, ph, dyn_info)) = parse_dynamic_from_bytes(data)? else {
        return Ok(Vec::new());
    };

    if dyn_info.needed_offsets.is_empty() {
        return Ok(Vec::new());
    }

    let strtab = resolve_strtab_from_bytes(data, &ph.loads, &dyn_info)?;
    extract_dt_needed_names(strtab, &dyn_info.needed_offsets)
}

/// Parses all `DT_NEEDED` library names directly from an already-opened `File` using bounded
/// positional reads (`read_exact_at`), avoiding full-file buffering and without mutating fd offset.
pub fn parse_dt_needed_from_file(file: &std::fs::File) -> Result<Vec<String>, ElfError> {
    let Some((file_len, _info, ph, dyn_info)) = parse_dynamic_from_file(file)? else {
        return Ok(Vec::new());
    };

    if dyn_info.needed_offsets.is_empty() {
        return Ok(Vec::new());
    }

    let strtab_buf = read_strtab_from_file(file, file_len, &ph.loads, &dyn_info)?;
    extract_dt_needed_names(&strtab_buf, &dyn_info.needed_offsets)
}

/// Parses all `DT_NEEDED` library names directly from an ELF file on disk using bounded
/// positional reads (`read_exact_at`), avoiding full-file buffering.
pub fn parse_dt_needed_file(path: &Path) -> Result<Vec<String>, ElfError> {
    let file = std::fs::File::open(path)?;
    parse_dt_needed_from_file(&file)
}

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

fn validate_verneed_tags(dyn_info: &DynamicSegmentInfo) -> Result<Option<(u64, usize)>, ElfError> {
    match (dyn_info.dt_verneed, dyn_info.dt_verneednum) {
        (None, None) | (Some(_), Some(0)) | (None, Some(0)) => Ok(None),
        (Some(vaddr), Some(num)) => {
            let count = usize::try_from(num).map_err(|_| ElfError::MalformedVerneed)?;
            if count > MAX_VERNEED_ENTRIES {
                return Err(ElfError::MalformedVerneed);
            }
            Ok(Some((vaddr, count)))
        }
        (Some(_), None) | (None, Some(_)) => Err(ElfError::MalformedVerneed),
    }
}

fn walk_verneed_max_glibc(
    verneed_off: u64,
    verneednum: usize,
    endian: Endian,
    strtab: &[u8],
    read_16: &mut impl FnMut(u64) -> Result<[u8; 16], ElfError>,
) -> Result<Option<(u32, u32)>, ElfError> {
    if verneednum > MAX_VERNEED_ENTRIES {
        return Err(ElfError::MalformedVerneed);
    }
    let mut cur_vn_off = verneed_off;
    let mut total_aux: usize = 0;
    let mut max_ver: Option<(u32, u32)> = None;

    for idx in 0..verneednum {
        let vn = read_16(cur_vn_off)?;
        let vn_version = endian.read_u16(&vn, 0)?;
        if vn_version != VER_NEED_CURRENT {
            return Err(ElfError::MalformedVerneed);
        }
        let vn_cnt = endian.read_u16(&vn, 2)?;
        let vn_file = endian.read_u32(&vn, 4)?;
        let vn_aux = endian.read_u32(&vn, 8)?;
        let vn_next = endian.read_u32(&vn, 12)?;

        read_cstr_from_strtab(strtab, u64::from(vn_file))?;

        if vn_cnt > 0 {
            if u64::from(vn_aux) < VERNEED_ENTRY_SIZE {
                return Err(ElfError::MalformedVerneed);
            }
            let mut cur_aux_off = cur_vn_off
                .checked_add(u64::from(vn_aux))
                .ok_or(ElfError::OutOfBounds("DT_VERNEED vn_aux"))?;
            let aux_cnt = usize::from(vn_cnt);
            for aux_idx in 0..aux_cnt {
                total_aux += 1;
                if total_aux > MAX_VERNAUX_TOTAL {
                    return Err(ElfError::MalformedVerneed);
                }
                let vna = read_16(cur_aux_off)?;
                let vna_name = endian.read_u32(&vna, 8)?;
                let vna_next = endian.read_u32(&vna, 12)?;

                let name = read_cstr_from_strtab(strtab, u64::from(vna_name))?;
                if let Some(ver) = parse_glibc_verneed_tag(name)? {
                    max_ver = Some(max_ver.map_or(ver, |cur| cur.max(ver)));
                }

                if aux_idx + 1 < aux_cnt {
                    if u64::from(vna_next) < VERNEED_ENTRY_SIZE {
                        return Err(ElfError::MalformedVerneed);
                    }
                    cur_aux_off = cur_aux_off
                        .checked_add(u64::from(vna_next))
                        .ok_or(ElfError::OutOfBounds("DT_VERNEED vna_next"))?;
                } else if vna_next != 0 {
                    return Err(ElfError::MalformedVerneed);
                }
            }
        }

        if idx + 1 < verneednum {
            if u64::from(vn_next) < VERNEED_ENTRY_SIZE {
                return Err(ElfError::MalformedVerneed);
            }
            cur_vn_off = cur_vn_off
                .checked_add(u64::from(vn_next))
                .ok_or(ElfError::OutOfBounds("DT_VERNEED vn_next"))?;
        } else if vn_next != 0 {
            return Err(ElfError::MalformedVerneed);
        }
    }

    Ok(max_ver)
}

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
pub fn parse_max_glibc_version(data: &[u8]) -> Result<Option<(u32, u32)>, ElfError> {
    let Some((info, ph, dyn_info)) = parse_dynamic_from_bytes(data)? else {
        return Ok(None);
    };

    let Some((verneed_vaddr, verneednum)) = validate_verneed_tags(&dyn_info)? else {
        return Ok(None);
    };

    let strtab = resolve_strtab_from_bytes(data, &ph.loads, &dyn_info)?;
    let verneed_off = map_vaddr_to_offset_labeled(
        &ph.loads,
        verneed_vaddr,
        data.len() as u64,
        "DT_VERNEED file offset overflow",
        "DT_VERNEED past end of file",
        ElfError::MalformedVerneed,
    )?;

    let mut read_16 = |off: u64| -> Result<[u8; 16], ElfError> {
        let end = off
            .checked_add(VERNEED_ENTRY_SIZE)
            .ok_or(ElfError::OutOfBounds("DT_VERNEED entry"))?;
        let start = usize::try_from(off).map_err(|_| ElfError::OutOfBounds("DT_VERNEED entry"))?;
        let end = usize::try_from(end).map_err(|_| ElfError::OutOfBounds("DT_VERNEED entry"))?;
        data.get(start..end)
            .and_then(|s| s.try_into().ok())
            .ok_or(ElfError::OutOfBounds("DT_VERNEED entry"))
    };

    walk_verneed_max_glibc(verneed_off, verneednum, info.endian, strtab, &mut read_16)
}

/// Same as `parse_max_glibc_version`, reading directly from an opened `File` using
/// bounded positional reads (`file_read_exact_at`) without mutating the fd offset on Unix.
pub fn parse_max_glibc_version_from_file(file: &std::fs::File) -> Result<Option<(u32, u32)>, ElfError> {
    let Some((file_len, info, ph, dyn_info)) = parse_dynamic_from_file(file)? else {
        return Ok(None);
    };

    let Some((verneed_vaddr, verneednum)) = validate_verneed_tags(&dyn_info)? else {
        return Ok(None);
    };

    let strtab_buf = read_strtab_from_file(file, file_len, &ph.loads, &dyn_info)?;
    let verneed_off = map_vaddr_to_offset_labeled(
        &ph.loads,
        verneed_vaddr,
        file_len,
        "DT_VERNEED file offset overflow",
        "DT_VERNEED past end of file",
        ElfError::MalformedVerneed,
    )?;

    let initial_len = usize::try_from((file_len - verneed_off).min(VERNEED_INITIAL_WINDOW_BYTES as u64))
        .unwrap_or(VERNEED_INITIAL_WINDOW_BYTES);
    let mut window = vec![0u8; initial_len];
    crate::platform::file_read_exact_at(file, &mut window, verneed_off)?;
    let window_end = verneed_off + window.len() as u64;

    let mut read_16 = |abs_off: u64| -> Result<[u8; 16], ElfError> {
        let end = abs_off
            .checked_add(VERNEED_ENTRY_SIZE)
            .ok_or(ElfError::OutOfBounds("DT_VERNEED entry"))?;
        if end > file_len {
            return Err(ElfError::OutOfBounds("DT_VERNEED entry"));
        }
        if abs_off >= verneed_off && end <= window_end {
            let start = (abs_off - verneed_off) as usize;
            let end_rel = (end - verneed_off) as usize;
            let mut buf = [0u8; 16];
            buf.copy_from_slice(&window[start..end_rel]);
            return Ok(buf);
        }
        let mut buf = [0u8; 16];
        crate::platform::file_read_exact_at(file, &mut buf, abs_off)?;
        Ok(buf)
    };

    walk_verneed_max_glibc(
        verneed_off,
        verneednum,
        info.endian,
        &strtab_buf,
        &mut read_16,
    )
}

/// Opens `path` and delegates to `parse_max_glibc_version_from_file`.
pub fn parse_max_glibc_version_file(path: &Path) -> Result<Option<(u32, u32)>, ElfError> {
    let file = std::fs::File::open(path)?;
    parse_max_glibc_version_from_file(&file)
}

fn map_vaddr_to_offset_labeled(
    loads: &[PtLoad],
    vaddr: u64,
    file_len: u64,
    overflow_label: &'static str,
    past_eof_label: &'static str,
    unmapped_err: ElfError,
) -> Result<u64, ElfError> {
    for load in loads {
        if let Some(delta) = vaddr.checked_sub(load.p_vaddr)
            && delta < load.p_filesz
        {
            let file_off_u64 = load
                .p_offset
                .checked_add(delta)
                .ok_or(ElfError::OutOfBounds(overflow_label))?;
            if file_off_u64 >= file_len {
                return Err(ElfError::OutOfBounds(past_eof_label));
            }
            return Ok(file_off_u64);
        }
    }

    // Fallback: treat address as a direct file offset only when no PT_LOAD contains it.
    if vaddr < file_len {
        Ok(vaddr)
    } else {
        Err(unmapped_err)
    }
}

fn map_vaddr_to_offset(loads: &[PtLoad], vaddr: u64, file_len: u64) -> Result<u64, ElfError> {
    map_vaddr_to_offset_labeled(
        loads,
        vaddr,
        file_len,
        "DT_STRTAB file offset overflow",
        "DT_STRTAB past end of file",
        ElfError::MalformedStrtab,
    )
}

/// Strict Milestone 6c standard OS runtime `DT_NEEDED` allowlist:
/// exact match on `"libc.so.6" | "libm.so.6" | "libmvec.so.1" | "libdl.so.2" | "libpthread.so.0" | "librt.so.1" | "libutil.so.1" | "libgcc_s.so.1"`,
/// OR dynamic loader `"ld-linux-<arch>.so.<ver>"` with non-empty `<arch>` and `<ver>` and no `'/'`.
pub fn is_allowed_native_dt_needed(name: &str) -> bool {
    matches!(
        name,
        "libc.so.6"
            | "libm.so.6"
            | "libmvec.so.1"
            | "libdl.so.2"
            | "libpthread.so.0"
            | "librt.so.1"
            | "libutil.so.1"
            | "libgcc_s.so.1"
    ) || (name
        .strip_prefix("ld-linux-")
        .and_then(|r| r.split_once(".so."))
        .is_some_and(|(arch, ver)| !arch.is_empty() && !ver.is_empty())
        && !name.contains('/'))
}

/// Parses `DT_NEEDED` from `data` and returns any entries NOT in `is_allowed_native_dt_needed`.
/// An empty `Ok(vec![])` means the ELF passed the strict native runtime allowlist.
pub fn check_native_elf_dt_needed(data: &[u8]) -> Result<Vec<String>, ElfError> {
    let needed = parse_dt_needed(data)?;
    Ok(needed
        .into_iter()
        .filter(|name| !is_allowed_native_dt_needed(name))
        .collect())
}

/// Parses `DT_NEEDED` from an already-opened `File` and returns any entries NOT in
/// `is_allowed_native_dt_needed`.
/// An empty `Ok(vec![])` means the ELF passed the strict native runtime allowlist.
pub fn check_native_elf_dt_needed_from_file(
    file: &std::fs::File,
) -> Result<Vec<String>, ElfError> {
    let needed = parse_dt_needed_from_file(file)?;
    Ok(needed
        .into_iter()
        .filter(|name| !is_allowed_native_dt_needed(name))
        .collect())
}

/// Parses `DT_NEEDED` from the ELF file at `path` and returns any entries NOT in
/// `is_allowed_native_dt_needed`.
/// An empty `Ok(vec![])` means the ELF passed the strict native runtime allowlist.
pub fn check_native_elf_dt_needed_file(path: &Path) -> Result<Vec<String>, ElfError> {
    let file = std::fs::File::open(path)?;
    check_native_elf_dt_needed_from_file(&file)
}

#[cfg(test)]
fn put_u16(buf: &mut [u8], off: usize, v: u16, endian: Endian) {
    let b = match endian {
        Endian::Little => v.to_le_bytes(),
        Endian::Big => v.to_be_bytes(),
    };
    buf[off..off + 2].copy_from_slice(&b);
}

#[cfg(test)]
fn put_u32(buf: &mut [u8], off: usize, v: u32, endian: Endian) {
    let b = match endian {
        Endian::Little => v.to_le_bytes(),
        Endian::Big => v.to_be_bytes(),
    };
    buf[off..off + 4].copy_from_slice(&b);
}

#[cfg(test)]
fn put_u64(buf: &mut [u8], off: usize, v: u64, endian: Endian) {
    let b = match endian {
        Endian::Little => v.to_le_bytes(),
        Endian::Big => v.to_be_bytes(),
    };
    buf[off..off + 8].copy_from_slice(&b);
}

#[cfg(test)]
struct TestVerneedLayout {
    bytes: Vec<u8>,
    verneed_off: usize,
    dyn_off: usize,
    dt_verneed_idx: usize,
    dt_verneednum_idx: usize,
}

#[cfg(test)]
fn build_test_elf_with_verneed_layout(
    is_64: bool,
    endian: Endian,
    needed: &[&str],
    verneeds: &[(&str, &[&str])],
) -> TestVerneedLayout {
    let mut strtab = vec![0u8];
    let mut push_str = |s: &str| -> u64 {
        let off = strtab.len() as u64;
        strtab.extend_from_slice(s.as_bytes());
        strtab.push(0);
        off
    };

    let needed_offs: Vec<u64> = needed.iter().map(|s| push_str(s)).collect();
    let verneed_meta: Vec<(u64, Vec<u64>)> = verneeds
        .iter()
        .map(|(file, auxes)| {
            let foff = push_str(file);
            let aoffs = auxes.iter().map(|a| push_str(a)).collect();
            (foff, aoffs)
        })
        .collect();

    let ehdr_size = if is_64 { 64usize } else { 52usize };
    let phdr_size = if is_64 { 56usize } else { 32usize };
    let phnum = 2usize;
    let ph_off = ehdr_size;
    let strtab_off = ph_off + phnum * phdr_size;
    let verneed_off = strtab_off + strtab.len();

    let mut verneed_bytes = Vec::new();
    let mut vna_other: u16 = 2;
    for (i, (file_off, aux_offs)) in verneed_meta.iter().enumerate() {
        let mut vn = [0u8; 16];
        let vn_cnt = aux_offs.len() as u16;
        let vn_aux = if aux_offs.is_empty() { 0u32 } else { 16u32 };
        let vn_next = if i + 1 < verneed_meta.len() {
            (16 + aux_offs.len() * 16) as u32
        } else {
            0u32
        };
        put_u16(&mut vn, 0, VER_NEED_CURRENT, endian);
        put_u16(&mut vn, 2, vn_cnt, endian);
        put_u32(&mut vn, 4, *file_off as u32, endian);
        put_u32(&mut vn, 8, vn_aux, endian);
        put_u32(&mut vn, 12, vn_next, endian);
        verneed_bytes.extend_from_slice(&vn);

        for (j, &aux_off) in aux_offs.iter().enumerate() {
            let mut vna = [0u8; 16];
            let vna_next = if j + 1 < aux_offs.len() { 16u32 } else { 0u32 };
            put_u32(&mut vna, 0, 0, endian);
            put_u16(&mut vna, 4, 0, endian);
            put_u16(&mut vna, 6, vna_other, endian);
            vna_other = vna_other.saturating_add(1);
            put_u32(&mut vna, 8, aux_off as u32, endian);
            put_u32(&mut vna, 12, vna_next, endian);
            verneed_bytes.extend_from_slice(&vna);
        }
    }

    let has_verneed = !verneeds.is_empty();
    let dyn_entries = 2 + needed_offs.len() + if has_verneed { 2 } else { 0 } + 1;
    let dyn_ent_size = if is_64 { 16usize } else { 8usize };
    let dyn_off = verneed_off + verneed_bytes.len();
    let dyn_size = dyn_entries * dyn_ent_size;
    let total_len = dyn_off + dyn_size;

    let load_vaddr = if is_64 { 0x40_0000u64 } else { 0x0804_8000u64 };
    let strtab_vaddr = load_vaddr + strtab_off as u64;
    let verneed_vaddr = load_vaddr + verneed_off as u64;

    let mut buf = vec![0u8; total_len];
    buf[0..4].copy_from_slice(ELF_MAGIC);
    buf[EI_CLASS] = if is_64 { ELFCLASS64 } else { ELFCLASS32 };
    buf[EI_DATA] = match endian {
        Endian::Little => ELFDATA2LSB,
        Endian::Big => ELFDATA2MSB,
    };
    buf[6] = 1; // EV_CURRENT
    put_u16(&mut buf, 16, 3, endian); // ET_DYN
    if is_64 {
        put_u64(&mut buf, 32, ph_off as u64, endian);
        put_u16(&mut buf, 52, ehdr_size as u16, endian);
        put_u16(&mut buf, 54, phdr_size as u16, endian);
        put_u16(&mut buf, 56, phnum as u16, endian);

        put_u32(&mut buf, ph_off, PT_LOAD, endian);
        put_u32(&mut buf, ph_off + 4, 5, endian);
        put_u64(&mut buf, ph_off + 8, 0, endian);
        put_u64(&mut buf, ph_off + 16, load_vaddr, endian);
        put_u64(&mut buf, ph_off + 24, load_vaddr, endian);
        put_u64(&mut buf, ph_off + 32, total_len as u64, endian);
        put_u64(&mut buf, ph_off + 40, total_len as u64, endian);

        let ph1 = ph_off + phdr_size;
        put_u32(&mut buf, ph1, PT_DYNAMIC, endian);
        put_u32(&mut buf, ph1 + 4, 6, endian);
        put_u64(&mut buf, ph1 + 8, dyn_off as u64, endian);
        put_u64(&mut buf, ph1 + 16, load_vaddr + dyn_off as u64, endian);
        put_u64(&mut buf, ph1 + 24, load_vaddr + dyn_off as u64, endian);
        put_u64(&mut buf, ph1 + 32, dyn_size as u64, endian);
        put_u64(&mut buf, ph1 + 40, dyn_size as u64, endian);
    } else {
        put_u32(&mut buf, 28, ph_off as u32, endian);
        put_u16(&mut buf, 40, ehdr_size as u16, endian);
        put_u16(&mut buf, 42, phdr_size as u16, endian);
        put_u16(&mut buf, 44, phnum as u16, endian);

        put_u32(&mut buf, ph_off, PT_LOAD, endian);
        put_u32(&mut buf, ph_off + 4, 0, endian);
        put_u32(&mut buf, ph_off + 8, load_vaddr as u32, endian);
        put_u32(&mut buf, ph_off + 12, load_vaddr as u32, endian);
        put_u32(&mut buf, ph_off + 16, total_len as u32, endian);
        put_u32(&mut buf, ph_off + 20, total_len as u32, endian);
        put_u32(&mut buf, ph_off + 24, 5, endian);

        let ph1 = ph_off + phdr_size;
        put_u32(&mut buf, ph1, PT_DYNAMIC, endian);
        put_u32(&mut buf, ph1 + 4, dyn_off as u32, endian);
        put_u32(&mut buf, ph1 + 8, (load_vaddr + dyn_off as u64) as u32, endian);
        put_u32(&mut buf, ph1 + 12, (load_vaddr + dyn_off as u64) as u32, endian);
        put_u32(&mut buf, ph1 + 16, dyn_size as u32, endian);
        put_u32(&mut buf, ph1 + 20, dyn_size as u32, endian);
        put_u32(&mut buf, ph1 + 24, 6, endian);
    }

    buf[strtab_off..strtab_off + strtab.len()].copy_from_slice(&strtab);
    buf[verneed_off..verneed_off + verneed_bytes.len()].copy_from_slice(&verneed_bytes);

    let mut cur = dyn_off;
    let mut dyn_idx = 0usize;
    let mut push_dyn = |buf: &mut [u8], tag: i64, val: u64| -> usize {
        let idx = dyn_idx;
        if is_64 {
            put_u64(buf, cur, tag as u64, endian);
            put_u64(buf, cur + 8, val, endian);
        } else {
            put_u32(buf, cur, tag as u32, endian);
            put_u32(buf, cur + 4, val as u32, endian);
        }
        cur += dyn_ent_size;
        dyn_idx += 1;
        idx
    };

    push_dyn(&mut buf, DT_STRTAB, strtab_vaddr);
    push_dyn(&mut buf, DT_STRSZ, strtab.len() as u64);
    for noff in needed_offs {
        push_dyn(&mut buf, DT_NEEDED, noff);
    }
    let (dt_verneed_idx, dt_verneednum_idx) = if has_verneed {
        (
            push_dyn(&mut buf, DT_VERNEED, verneed_vaddr),
            push_dyn(&mut buf, DT_VERNEEDNUM, verneeds.len() as u64),
        )
    } else {
        (0, 0)
    };
    push_dyn(&mut buf, DT_NULL, 0);

    TestVerneedLayout {
        bytes: buf,
        verneed_off,
        dyn_off,
        dt_verneed_idx,
        dt_verneednum_idx,
    }
}

#[cfg(test)]
pub(crate) fn build_test_elf64_with_verneed(
    needed: &[&str],
    verneeds: &[(&str, &[&str])],
) -> Vec<u8> {
    build_test_elf_with_verneed_layout(true, Endian::Little, needed, verneeds).bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_strtab(names: &[&str]) -> (Vec<u8>, Vec<u64>) {
        let mut strtab = vec![0u8]; // index 0 is ""
        let mut offsets = Vec::with_capacity(names.len());
        for name in names {
            offsets.push(strtab.len() as u64);
            strtab.extend_from_slice(name.as_bytes());
            strtab.push(0);
        }
        (strtab, offsets)
    }

    fn build_synthetic_elf64(endian: Endian, names: &[&str], include_dynamic: bool) -> Vec<u8> {
        let ehdr_size = 64usize;
        let phdr_size = 56usize;
        let phnum = if include_dynamic { 2usize } else { 1usize };
        let ph_off = ehdr_size;
        let strtab_off = ph_off + phnum * phdr_size;
        let (strtab, name_offs) = build_strtab(names);

        let dyn_entries = if include_dynamic {
            // DT_STRTAB, DT_STRSZ, each DT_NEEDED, DT_NULL
            name_offs.len() + 3
        } else {
            0
        };
        let dyn_off = strtab_off + strtab.len();
        let dyn_size = dyn_entries * 16;
        let total_len = dyn_off + dyn_size;

        let load_vaddr = 0x40_0000u64;
        let strtab_vaddr = load_vaddr + strtab_off as u64;

        let mut buf = vec![0u8; total_len];
        buf[0..4].copy_from_slice(ELF_MAGIC);
        buf[EI_CLASS] = ELFCLASS64;
        buf[EI_DATA] = match endian {
            Endian::Little => ELFDATA2LSB,
            Endian::Big => ELFDATA2MSB,
        };
        buf[6] = 1; // EV_CURRENT
        put_u64(&mut buf, 32, ph_off as u64, endian);
        put_u16(&mut buf, 54, phdr_size as u16, endian);
        put_u16(&mut buf, 56, phnum as u16, endian);

        // Phdr 0: PT_LOAD covering entire file
        put_u32(&mut buf, ph_off, PT_LOAD, endian);
        put_u32(&mut buf, ph_off + 4, 5, endian); // p_flags = PF_R | PF_X
        put_u64(&mut buf, ph_off + 8, 0, endian); // p_offset
        put_u64(&mut buf, ph_off + 16, load_vaddr, endian); // p_vaddr
        put_u64(&mut buf, ph_off + 24, load_vaddr, endian); // p_paddr
        put_u64(&mut buf, ph_off + 32, total_len as u64, endian); // p_filesz
        put_u64(&mut buf, ph_off + 40, total_len as u64, endian); // p_memsz

        if include_dynamic {
            let ph1 = ph_off + phdr_size;
            put_u32(&mut buf, ph1, PT_DYNAMIC, endian);
            put_u32(&mut buf, ph1 + 4, 6, endian); // PF_R | PF_W
            put_u64(&mut buf, ph1 + 8, dyn_off as u64, endian);
            put_u64(&mut buf, ph1 + 16, load_vaddr + dyn_off as u64, endian);
            put_u64(&mut buf, ph1 + 24, load_vaddr + dyn_off as u64, endian);
            put_u64(&mut buf, ph1 + 32, dyn_size as u64, endian);
            put_u64(&mut buf, ph1 + 40, dyn_size as u64, endian);

            buf[strtab_off..strtab_off + strtab.len()].copy_from_slice(&strtab);

            let mut cur = dyn_off;
            put_u64(&mut buf, cur, DT_STRTAB as u64, endian);
            put_u64(&mut buf, cur + 8, strtab_vaddr, endian);
            cur += 16;

            put_u64(&mut buf, cur, DT_STRSZ as u64, endian);
            put_u64(&mut buf, cur + 8, strtab.len() as u64, endian);
            cur += 16;

            for noff in name_offs {
                put_u64(&mut buf, cur, DT_NEEDED as u64, endian);
                put_u64(&mut buf, cur + 8, noff, endian);
                cur += 16;
            }

            put_u64(&mut buf, cur, DT_NULL as u64, endian);
            put_u64(&mut buf, cur + 8, 0, endian);
        }

        buf
    }

    fn build_synthetic_elf32(endian: Endian, names: &[&str]) -> Vec<u8> {
        let ehdr_size = 52usize;
        let phdr_size = 32usize;
        let phnum = 2usize;
        let ph_off = ehdr_size;
        let strtab_off = ph_off + phnum * phdr_size;
        let (strtab, name_offs) = build_strtab(names);

        let dyn_entries = name_offs.len() + 3;
        let dyn_off = strtab_off + strtab.len();
        let dyn_size = dyn_entries * 8;
        let total_len = dyn_off + dyn_size;

        let load_vaddr = 0x0804_8000u32;
        let strtab_vaddr = load_vaddr + strtab_off as u32;

        let mut buf = vec![0u8; total_len];
        buf[0..4].copy_from_slice(ELF_MAGIC);
        buf[EI_CLASS] = ELFCLASS32;
        buf[EI_DATA] = match endian {
            Endian::Little => ELFDATA2LSB,
            Endian::Big => ELFDATA2MSB,
        };
        buf[6] = 1;
        put_u32(&mut buf, 28, ph_off as u32, endian);
        put_u16(&mut buf, 42, phdr_size as u16, endian);
        put_u16(&mut buf, 44, phnum as u16, endian);

        // ELF32 Phdr 0: PT_LOAD (p_offset at 4, p_vaddr at 8, p_filesz at 16, p_flags at 24)
        put_u32(&mut buf, ph_off, PT_LOAD, endian);
        put_u32(&mut buf, ph_off + 4, 0, endian);
        put_u32(&mut buf, ph_off + 8, load_vaddr, endian);
        put_u32(&mut buf, ph_off + 12, load_vaddr, endian);
        put_u32(&mut buf, ph_off + 16, total_len as u32, endian);
        put_u32(&mut buf, ph_off + 20, total_len as u32, endian);
        put_u32(&mut buf, ph_off + 24, 5, endian);

        // ELF32 Phdr 1: PT_DYNAMIC
        let ph1 = ph_off + phdr_size;
        put_u32(&mut buf, ph1, PT_DYNAMIC, endian);
        put_u32(&mut buf, ph1 + 4, dyn_off as u32, endian);
        put_u32(&mut buf, ph1 + 8, load_vaddr + dyn_off as u32, endian);
        put_u32(&mut buf, ph1 + 12, load_vaddr + dyn_off as u32, endian);
        put_u32(&mut buf, ph1 + 16, dyn_size as u32, endian);
        put_u32(&mut buf, ph1 + 20, dyn_size as u32, endian);
        put_u32(&mut buf, ph1 + 24, 6, endian);

        buf[strtab_off..strtab_off + strtab.len()].copy_from_slice(&strtab);

        let mut cur = dyn_off;
        put_u32(&mut buf, cur, DT_STRTAB as u32, endian);
        put_u32(&mut buf, cur + 4, strtab_vaddr, endian);
        cur += 8;

        put_u32(&mut buf, cur, DT_STRSZ as u32, endian);
        put_u32(&mut buf, cur + 4, strtab.len() as u32, endian);
        cur += 8;

        for noff in name_offs {
            put_u32(&mut buf, cur, DT_NEEDED as u32, endian);
            put_u32(&mut buf, cur + 4, noff as u32, endian);
            cur += 8;
        }

        put_u32(&mut buf, cur, DT_NULL as u32, endian);
        put_u32(&mut buf, cur + 4, 0, endian);

        buf
    }

    #[test]
    fn parse_dt_needed_elf64_le_be_elf32_and_allowlist() {
        let libs = [
            "libc.so.6",
            "libmvec.so.1",
            "ld-linux-x86-64.so.2",
            "libssl.so.3",
        ];
        let expected: Vec<String> = libs.iter().map(|s| (*s).to_string()).collect();

        for data in [
            build_synthetic_elf64(Endian::Little, &libs, true),
            build_synthetic_elf64(Endian::Big, &libs, true),
            build_synthetic_elf32(Endian::Little, &libs),
            build_synthetic_elf32(Endian::Big, &libs),
        ] {
            assert!(is_elf_bytes(&data));
            assert_eq!(parse_dt_needed(&data).unwrap(), expected);
            assert_eq!(
                check_native_elf_dt_needed(&data).unwrap(),
                vec!["libssl.so.3".to_string()]
            );
        }

        // Allowlist checks including path-traversal rejection.
        assert!(is_allowed_native_dt_needed("libc.so.6"));
        assert!(is_allowed_native_dt_needed("libm.so.6"));
        assert!(is_allowed_native_dt_needed("libmvec.so.1"));
        assert!(is_allowed_native_dt_needed("libdl.so.2"));
        assert!(is_allowed_native_dt_needed("libpthread.so.0"));
        assert!(is_allowed_native_dt_needed("librt.so.1"));
        assert!(is_allowed_native_dt_needed("libutil.so.1"));
        assert!(is_allowed_native_dt_needed("libgcc_s.so.1"));
        assert!(is_allowed_native_dt_needed("ld-linux-x86-64.so.2"));
        assert!(is_allowed_native_dt_needed("ld-linux-aarch64.so.1"));
        assert!(!is_allowed_native_dt_needed("/lib64/ld-linux-x86-64.so.2"));
        assert!(!is_allowed_native_dt_needed("ld-linux-x86-64/foo.so.2"));
        assert!(!is_allowed_native_dt_needed("ld-linux-.so."));
        assert!(!is_allowed_native_dt_needed("ld-linux-.so.2"));
        assert!(!is_allowed_native_dt_needed("ld-linux-x86-64.so."));
        assert!(!is_allowed_native_dt_needed("libssl.so.3"));

        // Static ELF (no PT_DYNAMIC) returns Ok(vec![]).
        let static_elf = build_synthetic_elf64(Endian::Little, &[], false);
        assert_eq!(parse_dt_needed(&static_elf).unwrap(), Vec::<String>::new());
        assert_eq!(
            check_native_elf_dt_needed(&static_elf).unwrap(),
            Vec::<String>::new()
        );

        // Relocatable ELF (.o/.dwo: e_phnum == 0, e_phentsize == 0) returns Ok(vec![]).
        let mut reloc_elf = vec![0u8; 64];
        reloc_elf[0..4].copy_from_slice(ELF_MAGIC);
        reloc_elf[EI_CLASS] = ELFCLASS64;
        reloc_elf[EI_DATA] = ELFDATA2LSB;
        assert_eq!(parse_dt_needed(&reloc_elf).unwrap(), Vec::<String>::new());

        // Truncated / OOB / malformed ELFs return Err(...).
        assert!(!is_elf_bytes(b"not-an-elf"));
        assert!(parse_dt_needed(b"\x7fELF\x02\x01").is_err());

        let mut oob_elf = build_synthetic_elf64(Endian::Little, &libs, true);
        oob_elf.truncate(oob_elf.len() - 4);
        assert!(parse_dt_needed(&oob_elf).is_err());

        // Malformed PT_LOAD claiming p_offset past end of file.
        let mut bad_load = build_synthetic_elf64(Endian::Little, &libs, true);
        put_u64(&mut bad_load, 64 + 8, 0x10_0000, Endian::Little);
        assert!(parse_dt_needed(&bad_load).is_err());

        // Offset overflow in Endian::read_* returns OutOfBounds cleanly instead of panicking.
        assert!(matches!(
            Endian::Little.read_u16(b"abcd", usize::MAX),
            Err(ElfError::OutOfBounds("u16"))
        ));
        assert!(matches!(
            Endian::Big.read_u64(b"abcdefgh", usize::MAX - 3),
            Err(ElfError::OutOfBounds("u64"))
        ));
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[test]
    fn parse_dt_needed_on_real_linux_binary() {
        let exe = std::env::current_exe().expect("current_exe");
        let bytes = std::fs::read(&exe).expect("read current_exe");
        assert!(is_elf_bytes(&bytes));
        let needed = parse_dt_needed(&bytes).expect("parse_dt_needed on current_exe");
        assert!(
            needed.iter().any(|lib| lib == "libc.so.6"),
            "expected libc.so.6 in {needed:?}"
        );
    }

    #[test]
    fn parse_dt_needed_file_matches_in_memory_parser() {
        let dir = tempfile::TempDir::new().unwrap();

        // 1. < 4 B non-ELF file: is_elf_file == Ok(false), parse_dt_needed_file == Err(InvalidHeader).
        let tiny_path = dir.path().join("tiny.bin");
        std::fs::write(&tiny_path, b"\x7fE").unwrap();
        assert!(!is_elf_file(&tiny_path).unwrap());
        assert!(matches!(
            parse_dt_needed_file(&tiny_path),
            Err(ElfError::InvalidHeader)
        ));

        // 2. Real Linux binary (std::env::current_exe()).
        #[cfg(target_os = "linux")]
        {
            let exe = std::env::current_exe().expect("current_exe");
            let bytes = std::fs::read(&exe).expect("read current_exe");
            assert!(is_elf_file(&exe).unwrap());
            assert_eq!(
                parse_dt_needed_file(&exe).unwrap(),
                parse_dt_needed(&bytes).unwrap()
            );
            assert_eq!(
                check_native_elf_dt_needed_file(&exe).unwrap(),
                check_native_elf_dt_needed(&bytes).unwrap()
            );
        }

        // 3. Synthetic ELF32 (52 B header) and ELF64 (LE & BE) + static ELF fixtures.
        let libs = [
            "libc.so.6",
            "libmvec.so.1",
            "ld-linux-x86-64.so.2",
            "libssl.so.3",
        ];
        let fixtures = [
            ("elf64_le", build_synthetic_elf64(Endian::Little, &libs, true)),
            ("elf64_be", build_synthetic_elf64(Endian::Big, &libs, true)),
            ("elf32_le", build_synthetic_elf32(Endian::Little, &libs)),
            ("elf32_be", build_synthetic_elf32(Endian::Big, &libs)),
            ("elf64_static", build_synthetic_elf64(Endian::Little, &[], false)),
        ];
        for (name, data) in fixtures {
            let path = dir.path().join(name);
            std::fs::write(&path, &data).unwrap();
            assert!(is_elf_file(&path).unwrap());
            assert_eq!(
                parse_dt_needed_file(&path).unwrap(),
                parse_dt_needed(&data).unwrap(),
                "parse_dt_needed parity mismatch for {name}"
            );
            assert_eq!(
                check_native_elf_dt_needed_file(&path).unwrap(),
                check_native_elf_dt_needed(&data).unwrap(),
                "check_native_elf_dt_needed parity mismatch for {name}"
            );
        }

        // 4. Truncated DT_STRSZ fixture returns ElfError::OutOfBounds.
        let mut trunc_strsz = build_synthetic_elf64(Endian::Little, &["libc.so.6"], true);
        let (_, offsets) = build_strtab(&["libc.so.6"]);
        let dyn_size = (offsets.len() + 3) * 16;
        let dyn_off = trunc_strsz.len() - dyn_size;
        // Second dynamic entry (dyn_off + 16) is DT_STRSZ; overwrite d_val at +8 to exceed file_len.
        let trunc_val = trunc_strsz.len() as u64 + 100;
        put_u64(
            &mut trunc_strsz,
            dyn_off + 16 + 8,
            trunc_val,
            Endian::Little,
        );
        let trunc_path = dir.path().join("trunc_strsz.elf");
        std::fs::write(&trunc_path, &trunc_strsz).unwrap();
        assert!(is_elf_file(&trunc_path).unwrap());
        assert!(matches!(
            parse_dt_needed_file(&trunc_path),
            Err(ElfError::OutOfBounds(_))
        ));
    }

    fn parse_both_verneed(data: &[u8]) -> Result<Option<(u32, u32)>, ElfError> {
        let mem = parse_max_glibc_version(data);
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("test.elf");
        std::fs::write(&path, data).unwrap();
        let file_res = parse_max_glibc_version_file(&path);
        match (&mem, &file_res) {
            (Ok(a), Ok(b)) => assert_eq!(a, b),
            (Err(a), Err(b)) => assert_eq!(
                std::mem::discriminant(a),
                std::mem::discriminant(b),
                "mem vs file error discriminant mismatch: {a:?} vs {b:?}"
            ),
            other => panic!("mem vs file result mismatch: {other:?}"),
        }
        mem
    }

    #[test]
    fn parse_max_glibc_version_elf64_le_extracts_max_and_ignores_gcc_tags() {
        let data = build_test_elf64_with_verneed(
            &["libgcc_s.so.1", "libm.so.6", "libc.so.6"],
            &[
                ("libgcc_s.so.1", &["GCC_3.0", "GCC_4.2.0"]),
                ("libm.so.6", &["GLIBC_2.2.5", "GLIBC_2.35"]),
                ("libc.so.6", &["GLIBC_2.3.4", "GLIBC_2.34"]),
            ],
        );
        assert_eq!(parse_max_glibc_version(&data).unwrap(), Some((2, 35)));

        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("libdemo.so");
        std::fs::write(&path, &data).unwrap();
        assert_eq!(parse_max_glibc_version_file(&path).unwrap(), Some((2, 35)));

        #[cfg(unix)]
        {
            use std::io::{Seek, SeekFrom};
            let mut file = std::fs::File::open(&path).unwrap();
            file.seek(SeekFrom::Start(17)).unwrap();
            assert_eq!(
                parse_max_glibc_version_from_file(&file).unwrap(),
                Some((2, 35))
            );
            assert_eq!(file.stream_position().unwrap(), 17);
        }
    }

    #[test]
    fn parse_max_glibc_version_elf32_be_and_elf64_be() {
        let verneeds = &[
            ("libc.so.6", &["GLIBC_2.17"][..]),
            ("libm.so.6", &["GLIBC_2.38"][..]),
        ];
        for is_64 in [false, true] {
            let layout = build_test_elf_with_verneed_layout(
                is_64,
                Endian::Big,
                &["libc.so.6", "libm.so.6"],
                verneeds,
            );
            assert_eq!(parse_both_verneed(&layout.bytes).unwrap(), Some((2, 38)));
        }
    }

    #[test]
    fn parse_max_glibc_version_dt_relr_and_fail_closed_tags() {
        let relr_34 = build_test_elf64_with_verneed(
            &["libc.so.6"],
            &[("libc.so.6", &["GLIBC_2.34", "GLIBC_ABI_DT_RELR"])],
        );
        assert_eq!(parse_both_verneed(&relr_34).unwrap(), Some((2, 36)));

        let relr_38 = build_test_elf64_with_verneed(
            &["libc.so.6"],
            &[("libc.so.6", &["GLIBC_ABI_DT_RELR", "GLIBC_2.38"])],
        );
        assert_eq!(parse_both_verneed(&relr_38).unwrap(), Some((2, 38)));

        for bad_tag in [
            "GLIBC_PRIVATE",
            "GLIBC_ABI_GNU2_TLS",
            "GLIBC_ABI_UNKNOWN",
            "GLIBC_2",
            "GLIBC_2.35.1.0",
            "GLIBC_2.x",
        ] {
            let data = build_test_elf64_with_verneed(
                &["libc.so.6"],
                &[("libc.so.6", &["GLIBC_2.34", bad_tag])],
            );
            let err = parse_both_verneed(&data).unwrap_err();
            assert!(
                matches!(err, ElfError::UnsupportedGlibcVersion(ref s) if s == bad_tag),
                "expected UnsupportedGlibcVersion({bad_tag}), got {err:?}"
            );
        }
    }

    #[test]
    fn parse_max_glibc_version_none_for_relocatable_no_verneed_or_only_non_glibc() {
        // Relocatable ELF (e_phnum == 0)
        let mut reloc_elf = vec![0u8; 64];
        reloc_elf[0..4].copy_from_slice(ELF_MAGIC);
        reloc_elf[EI_CLASS] = ELFCLASS64;
        reloc_elf[EI_DATA] = ELFDATA2LSB;
        assert_eq!(parse_both_verneed(&reloc_elf).unwrap(), None);

        // Static ELF (no PT_DYNAMIC)
        let static_elf = build_synthetic_elf64(Endian::Little, &[], false);
        assert_eq!(parse_both_verneed(&static_elf).unwrap(), None);

        // Dynamic ELF without DT_VERNEED
        let no_verneed = build_synthetic_elf64(Endian::Little, &["libc.so.6"], true);
        assert_eq!(parse_both_verneed(&no_verneed).unwrap(), None);

        // DT_VERNEED present with DT_VERNEEDNUM == 0
        let mut zero_num = build_test_elf_with_verneed_layout(
            true,
            Endian::Little,
            &["libc.so.6"],
            &[("libc.so.6", &["GLIBC_2.35"])],
        );
        put_u64(
            &mut zero_num.bytes,
            zero_num.dyn_off + zero_num.dt_verneednum_idx * 16 + 8,
            0,
            Endian::Little,
        );
        assert_eq!(parse_both_verneed(&zero_num.bytes).unwrap(), None);

        // Only non-GLIBC tags
        let only_gcc = build_test_elf64_with_verneed(
            &["libgcc_s.so.1"],
            &[("libgcc_s.so.1", &["GCC_3.0"])],
        );
        assert_eq!(parse_both_verneed(&only_gcc).unwrap(), None);
    }

    #[test]
    fn parse_max_glibc_version_rejects_malformed_overlapping_and_cyclic_tables() {
        let two_entries = &[
            ("libm.so.6", &["GLIBC_2.2.5", "GLIBC_2.35"][..]),
            ("libc.so.6", &["GLIBC_2.34"][..]),
        ];

        // 1. DT_VERNEED without DT_VERNEEDNUM
        let mut no_num =
            build_test_elf_with_verneed_layout(true, Endian::Little, &["libc.so.6"], two_entries);
        put_u64(
            &mut no_num.bytes,
            no_num.dyn_off + no_num.dt_verneednum_idx * 16,
            0x6fff_0000,
            Endian::Little,
        );
        assert!(matches!(
            parse_both_verneed(&no_num.bytes),
            Err(ElfError::MalformedVerneed)
        ));

        // 2. DT_VERNEEDNUM > 0 without DT_VERNEED
        let mut no_ptr =
            build_test_elf_with_verneed_layout(true, Endian::Little, &["libc.so.6"], two_entries);
        put_u64(
            &mut no_ptr.bytes,
            no_ptr.dyn_off + no_ptr.dt_verneed_idx * 16,
            0x6fff_0000,
            Endian::Little,
        );
        assert!(matches!(
            parse_both_verneed(&no_ptr.bytes),
            Err(ElfError::MalformedVerneed)
        ));

        // 3. vn_version != 1
        let mut bad_ver =
            build_test_elf_with_verneed_layout(true, Endian::Little, &["libc.so.6"], two_entries);
        put_u16(&mut bad_ver.bytes, bad_ver.verneed_off, 2, Endian::Little);
        assert!(matches!(
            parse_both_verneed(&bad_ver.bytes),
            Err(ElfError::MalformedVerneed)
        ));

        // 4. vn_next == 0 before last entry
        let mut early_zero_vn =
            build_test_elf_with_verneed_layout(true, Endian::Little, &["libc.so.6"], two_entries);
        put_u32(
            &mut early_zero_vn.bytes,
            early_zero_vn.verneed_off + 12,
            0,
            Endian::Little,
        );
        assert!(matches!(
            parse_both_verneed(&early_zero_vn.bytes),
            Err(ElfError::MalformedVerneed)
        ));

        // 5. vn_next == 8 (overlapping) before last entry
        let mut overlap_vn =
            build_test_elf_with_verneed_layout(true, Endian::Little, &["libc.so.6"], two_entries);
        put_u32(
            &mut overlap_vn.bytes,
            overlap_vn.verneed_off + 12,
            8,
            Endian::Little,
        );
        assert!(matches!(
            parse_both_verneed(&overlap_vn.bytes),
            Err(ElfError::MalformedVerneed)
        ));

        // 6. vn_next != 0 on last entry (entry 1 starts at verneed_off + 48)
        let mut trailing_vn =
            build_test_elf_with_verneed_layout(true, Endian::Little, &["libc.so.6"], two_entries);
        put_u32(
            &mut trailing_vn.bytes,
            trailing_vn.verneed_off + 48 + 12,
            16,
            Endian::Little,
        );
        assert!(matches!(
            parse_both_verneed(&trailing_vn.bytes),
            Err(ElfError::MalformedVerneed)
        ));

        // 7. vn_aux == 0 with vn_cnt > 0
        let mut zero_aux =
            build_test_elf_with_verneed_layout(true, Endian::Little, &["libc.so.6"], two_entries);
        put_u32(&mut zero_aux.bytes, zero_aux.verneed_off + 8, 0, Endian::Little);
        assert!(matches!(
            parse_both_verneed(&zero_aux.bytes),
            Err(ElfError::MalformedVerneed)
        ));

        // 8. vn_aux == 8 (overlapping) with vn_cnt > 0
        let mut overlap_aux =
            build_test_elf_with_verneed_layout(true, Endian::Little, &["libc.so.6"], two_entries);
        put_u32(
            &mut overlap_aux.bytes,
            overlap_aux.verneed_off + 8,
            8,
            Endian::Little,
        );
        assert!(matches!(
            parse_both_verneed(&overlap_aux.bytes),
            Err(ElfError::MalformedVerneed)
        ));

        // 9. vna_next == 0 before last aux (first aux is at verneed_off + 16)
        let mut early_zero_vna =
            build_test_elf_with_verneed_layout(true, Endian::Little, &["libc.so.6"], two_entries);
        put_u32(
            &mut early_zero_vna.bytes,
            early_zero_vna.verneed_off + 16 + 12,
            0,
            Endian::Little,
        );
        assert!(matches!(
            parse_both_verneed(&early_zero_vna.bytes),
            Err(ElfError::MalformedVerneed)
        ));

        // 10. vna_next == 8 (overlapping) before last aux
        let mut overlap_vna =
            build_test_elf_with_verneed_layout(true, Endian::Little, &["libc.so.6"], two_entries);
        put_u32(
            &mut overlap_vna.bytes,
            overlap_vna.verneed_off + 16 + 12,
            8,
            Endian::Little,
        );
        assert!(matches!(
            parse_both_verneed(&overlap_vna.bytes),
            Err(ElfError::MalformedVerneed)
        ));

        // 11. vna_next != 0 on last aux (second aux of entry 0 is at verneed_off + 32)
        let mut trailing_vna =
            build_test_elf_with_verneed_layout(true, Endian::Little, &["libc.so.6"], two_entries);
        put_u32(
            &mut trailing_vna.bytes,
            trailing_vna.verneed_off + 32 + 12,
            16,
            Endian::Little,
        );
        assert!(matches!(
            parse_both_verneed(&trailing_vna.bytes),
            Err(ElfError::MalformedVerneed)
        ));

        // 12. Truncated entry OOB (point entry 0 vn_next past end of file)
        let mut oob_vn =
            build_test_elf_with_verneed_layout(true, Endian::Little, &["libc.so.6"], two_entries);
        put_u32(
            &mut oob_vn.bytes,
            oob_vn.verneed_off + 12,
            0x10_0000,
            Endian::Little,
        );
        assert!(matches!(
            parse_both_verneed(&oob_vn.bytes),
            Err(ElfError::OutOfBounds(_))
        ));
    }

    #[test]
    fn parse_max_glibc_version_file_reads_past_initial_window() {
        let mut layout = build_test_elf_with_verneed_layout(
            true,
            Endian::Little,
            &["libm.so.6", "libc.so.6"],
            &[
                ("libm.so.6", &["GLIBC_2.17"]),
                ("libc.so.6", &["GLIBC_2.39"]),
            ],
        );

        let entry1_off = layout.verneed_off + 32;
        let entry1_bytes: [u8; 32] = layout.bytes[entry1_off..entry1_off + 32]
            .try_into()
            .unwrap();
        let far_off = layout.verneed_off + VERNEED_INITIAL_WINDOW_BYTES + 4096;
        let new_len = far_off + 32;
        layout.bytes.resize(new_len, 0);
        layout.bytes[far_off..far_off + 32].copy_from_slice(&entry1_bytes);

        // Extend PT_LOAD p_filesz and p_memsz to cover the resized file.
        put_u64(&mut layout.bytes, 64 + 32, new_len as u64, Endian::Little);
        put_u64(&mut layout.bytes, 64 + 40, new_len as u64, Endian::Little);

        // Point entry 0's vn_next past the 64 KiB initial window to far_off.
        put_u32(
            &mut layout.bytes,
            layout.verneed_off + 12,
            (far_off - layout.verneed_off) as u32,
            Endian::Little,
        );

        assert_eq!(parse_both_verneed(&layout.bytes).unwrap(), Some((2, 39)));
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[test]
    fn parse_max_glibc_version_current_test_exe_smoke() {
        let exe = std::env::current_exe().expect("current_exe");
        let bytes = std::fs::read(&exe).expect("read current_exe");
        let res_file = parse_max_glibc_version_file(&exe);
        let res_bytes = parse_max_glibc_version(&bytes);
        match (res_file, res_bytes) {
            (Ok(Some((2, a))), Ok(Some((2, b)))) if a == b && a >= 2 => {}
            (
                Err(ElfError::UnsupportedGlibcVersion(a)),
                Err(ElfError::UnsupportedGlibcVersion(b)),
            ) if a == b && a.starts_with("GLIBC_ABI_") => {}
            other => panic!("unexpected current_exe verneed parity result: {other:?}"),
        }
    }

    #[test]
    fn is_elf_linked_image_distinguishes_exec_dyn_from_rel_and_non_elf() {
        use std::io::Write as _;

        let write_temp = |bytes: &[u8]| -> tempfile::NamedTempFile {
            let mut f = tempfile::NamedTempFile::new().unwrap();
            f.write_all(bytes).unwrap();
            f.flush().unwrap();
            f
        };

        // Little-endian ET_EXEC (64-bit) -> true
        let mut le_exec = [0u8; 64];
        le_exec[0..4].copy_from_slice(ELF_MAGIC);
        le_exec[EI_CLASS] = ELFCLASS64;
        le_exec[EI_DATA] = ELFDATA2LSB;
        le_exec[16..18].copy_from_slice(&2u16.to_le_bytes());
        assert!(is_elf_linked_image_from_file(write_temp(&le_exec).as_file()).unwrap());

        // Little-endian ET_DYN (32-bit) -> true
        let mut le_dyn = [0u8; 52];
        le_dyn[0..4].copy_from_slice(ELF_MAGIC);
        le_dyn[EI_CLASS] = ELFCLASS32;
        le_dyn[EI_DATA] = ELFDATA2LSB;
        le_dyn[16..18].copy_from_slice(&3u16.to_le_bytes());
        assert!(is_elf_linked_image_from_file(write_temp(&le_dyn).as_file()).unwrap());

        // Big-endian ET_DYN (64-bit) -> true (LE u16 would read 0x0300 == 768 != 3)
        let mut be_dyn = [0u8; 64];
        be_dyn[0..4].copy_from_slice(ELF_MAGIC);
        be_dyn[EI_CLASS] = ELFCLASS64;
        be_dyn[EI_DATA] = ELFDATA2MSB;
        be_dyn[16..18].copy_from_slice(&3u16.to_be_bytes());
        assert!(is_elf_linked_image_from_file(write_temp(&be_dyn).as_file()).unwrap());

        // ET_REL (.o / .dwp) -> false
        let mut et_rel = le_exec;
        et_rel[16..18].copy_from_slice(&1u16.to_le_bytes());
        assert!(!is_elf_linked_image_from_file(write_temp(&et_rel).as_file()).unwrap());

        // ET_CORE -> false
        let mut et_core = le_exec;
        et_core[16..18].copy_from_slice(&4u16.to_le_bytes());
        assert!(!is_elf_linked_image_from_file(write_temp(&et_core).as_file()).unwrap());

        // Invalid EI_CLASS -> false
        let mut bad_class = le_exec;
        bad_class[EI_CLASS] = 0;
        assert!(!is_elf_linked_image_from_file(write_temp(&bad_class).as_file()).unwrap());

        // Invalid EI_DATA -> false
        let mut bad_data = le_exec;
        bad_data[EI_DATA] = 9;
        assert!(!is_elf_linked_image_from_file(write_temp(&bad_data).as_file()).unwrap());

        // Truncated (< 18 bytes) -> false
        assert!(!is_elf_linked_image_from_file(write_temp(&le_exec[..17]).as_file()).unwrap());
        assert!(!is_elf_linked_image_from_file(write_temp(&[]).as_file()).unwrap());

        // Non-ELF -> false
        assert!(!is_elf_linked_image_from_file(write_temp(b"MZnotanelf12345678").as_file()).unwrap());
    }
}
