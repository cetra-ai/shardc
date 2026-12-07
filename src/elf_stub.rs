use std::collections::{BTreeSet, HashMap, HashSet};

const ELF_MAGIC: &[u8; 4] = b"\x7fELF";
const EI_CLASS: usize = 4;
const EI_DATA: usize = 5;
const EI_VERSION: usize = 6;
const EI_OSABI: usize = 7;
const EI_ABIVERSION: usize = 8;

const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const ELFDATA2MSB: u8 = 2;
const EV_CURRENT: u8 = 1;

const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;

const EHDR64_SIZE: usize = 64;
const PHDR64_SIZE: usize = 56;
const SHDR64_SIZE: usize = 64;
const SYM64_SIZE: usize = 24;
const DYN64_SIZE: usize = 16;
const VERDEF_SIZE: usize = 20;
const VERDAUX_SIZE: usize = 8;

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PT_GNU_RELRO: u32 = 0x6474_e552;

const PF_W: u32 = 2;
const PF_R: u32 = 4;

const SHT_NULL: u32 = 0;
const SHT_STRTAB: u32 = 3;
const SHT_HASH: u32 = 5;
const SHT_DYNAMIC: u32 = 6;
const SHT_NOBITS: u32 = 8;
const SHT_DYNSYM: u32 = 11;
const SHT_GNU_HASH: u32 = 0x6fff_fff6;
const SHT_GNU_VERDEF: u32 = 0x6fff_fffd;
const SHT_GNU_VERSYM: u32 = 0x6fff_ffff;

const SHF_WRITE: u64 = 1;
const SHF_ALLOC: u64 = 2;

const SHN_UNDEF: u16 = 0;
const SHN_LORESERVE: u16 = 0xff00;
const SHN_ABS: u16 = 0xfff1;
const SHN_COMMON: u16 = 0xfff2;

const STB_GLOBAL: u8 = 1;
const STB_WEAK: u8 = 2;
const STB_GNU_UNIQUE: u8 = 10;

const STV_DEFAULT: u8 = 0;
const STV_PROTECTED: u8 = 3;

const DT_NULL: i64 = 0;
const DT_HASH: i64 = 4;
const DT_STRTAB: i64 = 5;
const DT_SYMTAB: i64 = 6;
const DT_STRSZ: i64 = 10;
const DT_SYMENT: i64 = 11;
const DT_SONAME: i64 = 14;
const DT_GNU_HASH: i64 = 0x6fff_fef5;
const DT_VERSYM: i64 = 0x6fff_fff0;
const DT_VERDEF: i64 = 0x6fff_fffc;
const DT_VERDEFNUM: i64 = 0x6fff_fffd;

const VER_DEF_CURRENT: u16 = 1;
const VER_NDX_LOCAL: u16 = 0;
const VER_NDX_GLOBAL: u16 = 1;
const VERSYM_HIDDEN: u16 = 0x8000;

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

#[derive(Clone, Copy)]
enum Endian {
    Little,
    Big,
}

impl Endian {
    fn from_ei_data(ei_data: u8) -> Result<Self, ElfStubError> {
        match ei_data {
            ELFDATA2LSB => Ok(Self::Little),
            ELFDATA2MSB => Ok(Self::Big),
            _ => Err(ElfStubError::InvalidInput("unsupported EI_DATA endianness")),
        }
    }

    fn ei_data(self) -> u8 {
        match self {
            Self::Little => ELFDATA2LSB,
            Self::Big => ELFDATA2MSB,
        }
    }

    fn read_bytes<const N: usize>(
        data: &[u8],
        offset: usize,
        label: &'static str,
    ) -> Result<[u8; N], ElfStubError> {
        let end = offset
            .checked_add(N)
            .ok_or(ElfStubError::OutOfBounds(label))?;
        data.get(offset..end)
            .and_then(|s| s.try_into().ok())
            .ok_or(ElfStubError::OutOfBounds(label))
    }

    fn read_u16(self, data: &[u8], offset: usize) -> Result<u16, ElfStubError> {
        let bytes = Self::read_bytes::<2>(data, offset, "u16")?;
        Ok(match self {
            Self::Little => u16::from_le_bytes(bytes),
            Self::Big => u16::from_be_bytes(bytes),
        })
    }

    fn read_u32(self, data: &[u8], offset: usize) -> Result<u32, ElfStubError> {
        let bytes = Self::read_bytes::<4>(data, offset, "u32")?;
        Ok(match self {
            Self::Little => u32::from_le_bytes(bytes),
            Self::Big => u32::from_be_bytes(bytes),
        })
    }

    fn read_u64(self, data: &[u8], offset: usize) -> Result<u64, ElfStubError> {
        let bytes = Self::read_bytes::<8>(data, offset, "u64")?;
        Ok(match self {
            Self::Little => u64::from_le_bytes(bytes),
            Self::Big => u64::from_be_bytes(bytes),
        })
    }

    fn read_i64(self, data: &[u8], offset: usize) -> Result<i64, ElfStubError> {
        let bytes = Self::read_bytes::<8>(data, offset, "i64")?;
        Ok(match self {
            Self::Little => i64::from_le_bytes(bytes),
            Self::Big => i64::from_be_bytes(bytes),
        })
    }

    fn write_u16(self, dst: &mut [u8], val: u16) {
        let b = match self {
            Self::Little => val.to_le_bytes(),
            Self::Big => val.to_be_bytes(),
        };
        dst.copy_from_slice(&b);
    }

    fn write_u32(self, dst: &mut [u8], val: u32) {
        let b = match self {
            Self::Little => val.to_le_bytes(),
            Self::Big => val.to_be_bytes(),
        };
        dst.copy_from_slice(&b);
    }

    fn write_u64(self, dst: &mut [u8], val: u64) {
        let b = match self {
            Self::Little => val.to_le_bytes(),
            Self::Big => val.to_be_bytes(),
        };
        dst.copy_from_slice(&b);
    }

    fn push_u16(self, out: &mut Vec<u8>, val: u16) {
        match self {
            Self::Little => out.extend_from_slice(&val.to_le_bytes()),
            Self::Big => out.extend_from_slice(&val.to_be_bytes()),
        }
    }

    fn push_u32(self, out: &mut Vec<u8>, val: u32) {
        match self {
            Self::Little => out.extend_from_slice(&val.to_le_bytes()),
            Self::Big => out.extend_from_slice(&val.to_be_bytes()),
        }
    }

    fn push_u64(self, out: &mut Vec<u8>, val: u64) {
        match self {
            Self::Little => out.extend_from_slice(&val.to_le_bytes()),
            Self::Big => out.extend_from_slice(&val.to_be_bytes()),
        }
    }

    fn push_i64(self, out: &mut Vec<u8>, val: i64) {
        match self {
            Self::Little => out.extend_from_slice(&val.to_le_bytes()),
            Self::Big => out.extend_from_slice(&val.to_be_bytes()),
        }
    }
}

#[derive(Clone, Copy)]
struct Shdr64 {
    sh_type: u32,
    sh_flags: u64,
    sh_addr: u64,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_info: u32,
    sh_addralign: u64,
    sh_entsize: u64,
}

#[derive(Clone, Copy)]
struct OutShdr64 {
    sh_name: u32,
    sh_type: u32,
    sh_flags: u64,
    sh_addr: u64,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_info: u32,
    sh_addralign: u64,
    sh_entsize: u64,
}

impl OutShdr64 {
    fn write_to(self, endian: Endian, out: &mut Vec<u8>) {
        endian.push_u32(out, self.sh_name);
        endian.push_u32(out, self.sh_type);
        endian.push_u64(out, self.sh_flags);
        endian.push_u64(out, self.sh_addr);
        endian.push_u64(out, self.sh_offset);
        endian.push_u64(out, self.sh_size);
        endian.push_u32(out, self.sh_link);
        endian.push_u32(out, self.sh_info);
        endian.push_u64(out, self.sh_addralign);
        endian.push_u64(out, self.sh_entsize);
    }
}

#[derive(Clone, Copy)]
struct Phdr64 {
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_paddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
}

impl Phdr64 {
    fn write_slice(self, endian: Endian, dst: &mut [u8]) {
        endian.write_u32(&mut dst[0..4], self.p_type);
        endian.write_u32(&mut dst[4..8], self.p_flags);
        endian.write_u64(&mut dst[8..16], self.p_offset);
        endian.write_u64(&mut dst[16..24], self.p_vaddr);
        endian.write_u64(&mut dst[24..32], self.p_paddr);
        endian.write_u64(&mut dst[32..40], self.p_filesz);
        endian.write_u64(&mut dst[40..48], self.p_memsz);
        endian.write_u64(&mut dst[48..56], self.p_align);
    }
}

struct ParsedVerdef {
    vd_flags: u16,
    vd_ndx: u16,
    vd_hash: u32,
    aux_names: Vec<Vec<u8>>,
}

struct KeptSymbol {
    name: Vec<u8>,
    st_info: u8,
    st_other: u8,
    st_shndx: u16,
    st_value: u64,
    st_size: u64,
    versym: u16,
}

struct StringInterner {
    buf: Vec<u8>,
    map: HashMap<Vec<u8>, u32>,
}

impl StringInterner {
    fn new() -> Self {
        Self {
            buf: vec![0u8],
            map: HashMap::new(),
        }
    }

    fn intern(&mut self, s: &[u8]) -> Result<u32, ElfStubError> {
        if s.is_empty() {
            return Ok(0);
        }
        if let Some(&off) = self.map.get(s) {
            return Ok(off);
        }
        let off = u32::try_from(self.buf.len())
            .map_err(|_| ElfStubError::Malformed("output string table exceeds 4 GiB"))?;
        self.buf.extend_from_slice(s);
        self.buf.push(0);
        self.map.insert(s.to_vec(), off);
        Ok(off)
    }
}

fn gnu_hash(name: &[u8]) -> u32 {
    let mut h = 5381u32;
    for &b in name {
        h = h.wrapping_mul(33).wrapping_add(u32::from(b));
    }
    h
}

fn elf_hash(name: &[u8]) -> u32 {
    let mut h = 0u32;
    for &b in name {
        h = (h << 4).wrapping_add(u32::from(b));
        let g = h & 0xf000_0000;
        if g != 0 {
            h ^= g >> 24;
        }
        h &= !g;
    }
    h
}

fn slice_range<'a>(
    data: &'a [u8],
    offset_u64: u64,
    size_u64: u64,
    label: &'static str,
) -> Result<&'a [u8], ElfStubError> {
    let off = usize::try_from(offset_u64).map_err(|_| ElfStubError::OutOfBounds(label))?;
    let sz = usize::try_from(size_u64).map_err(|_| ElfStubError::OutOfBounds(label))?;
    let end = off
        .checked_add(sz)
        .ok_or(ElfStubError::OutOfBounds(label))?;
    data.get(off..end).ok_or(ElfStubError::OutOfBounds(label))
}

fn read_strtab_cstr<'a>(
    strtab: &'a [u8],
    offset: u32,
    label: &'static str,
) -> Result<&'a [u8], ElfStubError> {
    let off = usize::try_from(offset).map_err(|_| ElfStubError::Malformed(label))?;
    let tail = strtab.get(off..).ok_or(ElfStubError::Malformed(label))?;
    let nul_pos = tail
        .iter()
        .position(|&b| b == 0)
        .ok_or(ElfStubError::Malformed(label))?;
    Ok(&tail[..nul_pos])
}

fn validate_elf64_ehdr(data: &[u8]) -> Result<Endian, ElfStubError> {
    if data.len() < EHDR64_SIZE || &data[0..4] != ELF_MAGIC {
        return Err(ElfStubError::InvalidInput("missing ELF64 magic or truncated header"));
    }
    if data[EI_CLASS] != ELFCLASS64 {
        return Err(ElfStubError::InvalidInput("expected ELFCLASS64"));
    }
    Endian::from_ei_data(data[EI_DATA])
}

fn read_phdrs(data: &[u8], endian: Endian) -> Result<Vec<Phdr64>, ElfStubError> {
    let e_phoff = endian.read_u64(data, 32)?;
    let e_phentsize = usize::from(endian.read_u16(data, 54)?);
    let e_phnum = usize::from(endian.read_u16(data, 56)?);

    if e_phnum == 0 {
        return Ok(Vec::new());
    }
    if e_phentsize < PHDR64_SIZE {
        return Err(ElfStubError::Malformed("e_phentsize smaller than Elf64_Phdr"));
    }

    let ph_table_bytes = e_phnum
        .checked_mul(e_phentsize)
        .ok_or(ElfStubError::OutOfBounds("program header table size"))?;
    let ph_off = usize::try_from(e_phoff).map_err(|_| ElfStubError::OutOfBounds("e_phoff"))?;
    let ph_end = ph_off
        .checked_add(ph_table_bytes)
        .ok_or(ElfStubError::OutOfBounds("program header table end"))?;
    if ph_end > data.len() {
        return Err(ElfStubError::OutOfBounds("program header table"));
    }

    let mut phdrs = Vec::with_capacity(e_phnum);
    for idx in 0..e_phnum {
        let off = ph_off + idx * e_phentsize;
        phdrs.push(Phdr64 {
            p_type: endian.read_u32(data, off)?,
            p_flags: endian.read_u32(data, off + 4)?,
            p_offset: endian.read_u64(data, off + 8)?,
            p_vaddr: endian.read_u64(data, off + 16)?,
            p_paddr: endian.read_u64(data, off + 24)?,
            p_filesz: endian.read_u64(data, off + 32)?,
            p_memsz: endian.read_u64(data, off + 40)?,
            p_align: endian.read_u64(data, off + 48)?,
        });
    }
    Ok(phdrs)
}

fn read_shdrs(data: &[u8], endian: Endian) -> Result<Vec<Shdr64>, ElfStubError> {
    let e_shoff = endian.read_u64(data, 40)?;
    let e_shentsize = usize::from(endian.read_u16(data, 58)?);
    let e_shnum = usize::from(endian.read_u16(data, 60)?);

    if e_shnum == 0 || e_shnum >= usize::from(SHN_LORESERVE) {
        return Err(ElfStubError::InvalidInput("unsupported or empty e_shnum"));
    }
    if e_shentsize < SHDR64_SIZE {
        return Err(ElfStubError::Malformed("e_shentsize smaller than Elf64_Shdr"));
    }

    let sh_table_bytes = e_shnum
        .checked_mul(e_shentsize)
        .ok_or(ElfStubError::OutOfBounds("section header table size"))?;
    let sh_off = usize::try_from(e_shoff).map_err(|_| ElfStubError::OutOfBounds("e_shoff"))?;
    let sh_end = sh_off
        .checked_add(sh_table_bytes)
        .ok_or(ElfStubError::OutOfBounds("section header table end"))?;
    if sh_end > data.len() {
        return Err(ElfStubError::OutOfBounds("section header table"));
    }

    let mut shdrs = Vec::with_capacity(e_shnum);
    for idx in 0..e_shnum {
        let off = sh_off + idx * e_shentsize;
        shdrs.push(Shdr64 {
            sh_type: endian.read_u32(data, off + 4)?,
            sh_flags: endian.read_u64(data, off + 8)?,
            sh_addr: endian.read_u64(data, off + 16)?,
            sh_offset: endian.read_u64(data, off + 24)?,
            sh_size: endian.read_u64(data, off + 32)?,
            sh_link: endian.read_u32(data, off + 40)?,
            sh_info: endian.read_u32(data, off + 44)?,
            sh_addralign: endian.read_u64(data, off + 48)?,
            sh_entsize: endian.read_u64(data, off + 56)?,
        });
    }
    Ok(shdrs)
}

/// Parses `PT_INTERP` from an ELF64 executable (`ET_EXEC` = 2 or PIE `ET_DYN` = 3, LE or BE),
/// returning the dynamic linker path without trailing NUL (e.g. `"/lib64/ld-linux-x86-64.so.2"`).
pub fn parse_elf64_pt_interp(data: &[u8]) -> Result<String, ElfStubError> {
    let endian = validate_elf64_ehdr(data)?;
    let e_type = endian.read_u16(data, 16)?;
    if e_type != ET_EXEC && e_type != ET_DYN {
        return Err(ElfStubError::InvalidInput("expected ET_EXEC or ET_DYN"));
    }

    let phdrs = read_phdrs(data, endian)?;
    let interp = phdrs
        .into_iter()
        .find(|p| p.p_type == PT_INTERP)
        .ok_or(ElfStubError::Malformed("missing PT_INTERP segment"))?;

    let raw = slice_range(data, interp.p_offset, interp.p_filesz, "PT_INTERP")?;
    let mut end = raw.len();
    while end > 0 && raw[end - 1] == 0 {
        end -= 1;
    }
    let trimmed = &raw[..end];
    if trimmed.is_empty() {
        return Err(ElfStubError::Malformed("empty PT_INTERP path"));
    }
    if trimmed.contains(&0) {
        return Err(ElfStubError::Malformed("embedded NUL in PT_INTERP path"));
    }
    let s = std::str::from_utf8(trimmed)
        .map_err(|_| ElfStubError::Malformed("non-UTF-8 PT_INTERP path"))?;
    Ok(s.to_string())
}

fn validate_fallback_soname(fallback_soname: &str) -> Result<(), ElfStubError> {
    if fallback_soname.is_empty()
        || fallback_soname == "."
        || fallback_soname == ".."
        || fallback_soname.contains('/')
        || fallback_soname.contains('\0')
    {
        return Err(ElfStubError::InvalidInput("invalid fallback_soname"));
    }
    Ok(())
}

fn extract_dt_soname(
    input: &[u8],
    endian: Endian,
    shdrs: &[Shdr64],
    phdrs: &[Phdr64],
    dynstr: &[u8],
) -> Result<Option<String>, ElfStubError> {
    let dyn_slice = if let Some(dyn_shdr) = shdrs.iter().find(|s| s.sh_type == SHT_DYNAMIC) {
        Some(slice_range(
            input,
            dyn_shdr.sh_offset,
            dyn_shdr.sh_size,
            "SHT_DYNAMIC",
        )?)
    } else if let Some(dyn_phdr) = phdrs.iter().find(|p| p.p_type == PT_DYNAMIC) {
        Some(slice_range(
            input,
            dyn_phdr.p_offset,
            dyn_phdr.p_filesz,
            "PT_DYNAMIC",
        )?)
    } else {
        None
    };

    let Some(dyn_bytes) = dyn_slice else {
        return Ok(None);
    };

    let mut pos = 0usize;
    while pos + DYN64_SIZE <= dyn_bytes.len() {
        let d_tag = endian.read_i64(dyn_bytes, pos)?;
        let d_val = endian.read_u64(dyn_bytes, pos + 8)?;
        if d_tag == DT_NULL {
            break;
        }
        if d_tag == DT_SONAME {
            let off = u32::try_from(d_val)
                .map_err(|_| ElfStubError::Malformed("DT_SONAME offset overflow"))?;
            let raw = read_strtab_cstr(dynstr, off, "DT_SONAME string")?;
            let s = std::str::from_utf8(raw)
                .map_err(|_| ElfStubError::Malformed("non-UTF-8 DT_SONAME"))?;
            if !s.is_empty() {
                return Ok(Some(s.to_string()));
            }
        }
        pos += DYN64_SIZE;
    }

    Ok(None)
}

fn parse_verdefs(
    input: &[u8],
    endian: Endian,
    shdrs: &[Shdr64],
    verdef_shdr: &Shdr64,
) -> Result<(Vec<ParsedVerdef>, HashSet<u16>), ElfStubError> {
    let verdef_bytes = slice_range(
        input,
        verdef_shdr.sh_offset,
        verdef_shdr.sh_size,
        "SHT_GNU_verdef",
    )?;
    let strtab_idx = usize::try_from(verdef_shdr.sh_link)
        .map_err(|_| ElfStubError::Malformed("verdef sh_link out of range"))?;
    let strtab_shdr = shdrs
        .get(strtab_idx)
        .ok_or(ElfStubError::Malformed("verdef sh_link out of range"))?;
    if strtab_shdr.sh_type != SHT_STRTAB {
        return Err(ElfStubError::Malformed("verdef sh_link is not SHT_STRTAB"));
    }
    let verdef_strtab = slice_range(
        input,
        strtab_shdr.sh_offset,
        strtab_shdr.sh_size,
        "verdef string table",
    )?;

    let expected_count = usize::try_from(verdef_shdr.sh_info)
        .map_err(|_| ElfStubError::Malformed("verdef sh_info overflow"))?;
    if expected_count > verdef_bytes.len() / VERDEF_SIZE {
        return Err(ElfStubError::Malformed("verdef sh_info exceeds section size"));
    }
    let mut visited_verdef = HashSet::new();
    let mut parsed = Vec::with_capacity(expected_count.min(1024));
    let mut valid_ndx = HashSet::new();
    let mut rel_off = 0usize;

    loop {
        if parsed.len() >= expected_count {
            return Err(ElfStubError::Malformed("verdef count exceeds sh_info"));
        }
        if !visited_verdef.insert(rel_off) {
            return Err(ElfStubError::Malformed("cycle in SHT_GNU_verdef"));
        }
        if rel_off
            .checked_add(VERDEF_SIZE)
            .is_none_or(|end| end > verdef_bytes.len())
        {
            return Err(ElfStubError::Malformed("truncated Elf64_Verdef"));
        }

        let vd_version = endian.read_u16(verdef_bytes, rel_off)?;
        if vd_version != VER_DEF_CURRENT {
            return Err(ElfStubError::Malformed("unsupported Elf64_Verdef version"));
        }
        let vd_flags = endian.read_u16(verdef_bytes, rel_off + 2)?;
        let vd_ndx = endian.read_u16(verdef_bytes, rel_off + 4)?;
        let vd_cnt = endian.read_u16(verdef_bytes, rel_off + 6)?;
        let vd_hash = endian.read_u32(verdef_bytes, rel_off + 8)?;
        let vd_aux = endian.read_u32(verdef_bytes, rel_off + 12)?;
        let vd_next = endian.read_u32(verdef_bytes, rel_off + 16)?;

        let vd_cnt_usize = usize::from(vd_cnt);
        if vd_cnt_usize > verdef_bytes.len() / VERDAUX_SIZE {
            return Err(ElfStubError::Malformed("verdef vd_cnt exceeds section size"));
        }
        let mut aux_names = Vec::with_capacity(vd_cnt_usize.min(64));
        if vd_cnt > 0 {
            let mut aux_off = rel_off
                .checked_add(usize::try_from(vd_aux).map_err(|_| ElfStubError::Malformed("vd_aux"))?)
                .ok_or(ElfStubError::Malformed("vd_aux overflow"))?;
            let mut visited_aux = HashSet::new();
            for aux_idx in 0..vd_cnt {
                if !visited_aux.insert(aux_off) {
                    return Err(ElfStubError::Malformed("cycle in Elf64_Verdaux"));
                }
                if aux_off
                    .checked_add(VERDAUX_SIZE)
                    .is_none_or(|end| end > verdef_bytes.len())
                {
                    return Err(ElfStubError::Malformed("truncated Elf64_Verdaux"));
                }
                let vda_name = endian.read_u32(verdef_bytes, aux_off)?;
                let vda_next = endian.read_u32(verdef_bytes, aux_off + 4)?;
                let name = read_strtab_cstr(verdef_strtab, vda_name, "vda_name")?;
                aux_names.push(name.to_vec());

                if aux_idx + 1 < vd_cnt {
                    if vda_next == 0 {
                        return Err(ElfStubError::Malformed("premature end of verdaux chain"));
                    }
                    aux_off = aux_off
                        .checked_add(
                            usize::try_from(vda_next)
                                .map_err(|_| ElfStubError::Malformed("vda_next"))?,
                        )
                        .ok_or(ElfStubError::Malformed("vda_next overflow"))?;
                }
            }
        }

        valid_ndx.insert(vd_ndx);
        parsed.push(ParsedVerdef {
            vd_flags,
            vd_ndx,
            vd_hash,
            aux_names,
        });

        if vd_next == 0 {
            break;
        }
        rel_off = rel_off
            .checked_add(
                usize::try_from(vd_next).map_err(|_| ElfStubError::Malformed("vd_next"))?,
            )
            .ok_or(ElfStubError::Malformed("vd_next overflow"))?;
    }

    if parsed.len() != expected_count {
        return Err(ElfStubError::Malformed("verdef count does not match sh_info"));
    }

    Ok((parsed, valid_ndx))
}

fn build_gnu_hash(endian: Endian, kept: &[KeptSymbol]) -> Vec<u8> {
    let nbuckets = (kept.len() / 2).max(1);
    let nbuckets_u32 = nbuckets as u32;
    let symoffset = 1u32;
    let bloom_size = 1u32;
    let bloom_shift = 6u32;

    let mut bloom_word = 0u64;
    let mut buckets = vec![0u32; nbuckets];
    let mut chains = Vec::with_capacity(kept.len());

    for (idx, sym) in kept.iter().enumerate() {
        let h = gnu_hash(&sym.name);
        bloom_word |= (1u64 << (h % 64)) | (1u64 << ((h >> bloom_shift) % 64));

        let b = (h % nbuckets_u32) as usize;
        if buckets[b] == 0 {
            buckets[b] = (idx + 1) as u32;
        }
        let is_last = match kept.get(idx + 1) {
            Some(next) => (gnu_hash(&next.name) % nbuckets_u32) as usize != b,
            None => true,
        };
        chains.push((h & !1) | u32::from(is_last));
    }

    let mut out = Vec::with_capacity(16 + 8 + nbuckets * 4 + chains.len() * 4);
    endian.push_u32(&mut out, nbuckets_u32);
    endian.push_u32(&mut out, symoffset);
    endian.push_u32(&mut out, bloom_size);
    endian.push_u32(&mut out, bloom_shift);
    endian.push_u64(&mut out, bloom_word);
    for b in buckets {
        endian.push_u32(&mut out, b);
    }
    for c in chains {
        endian.push_u32(&mut out, c);
    }
    out
}

fn build_sysv_hash(endian: Endian, kept: &[KeptSymbol]) -> Vec<u8> {
    let nbucket = kept.len().max(1);
    let nchain = 1 + kept.len();
    let mut buckets = vec![0u32; nbucket];
    let mut chains = vec![0u32; nchain];

    for (idx, sym) in kept.iter().enumerate() {
        let sym_idx = (idx + 1) as u32;
        let b = (elf_hash(&sym.name) % (nbucket as u32)) as usize;
        chains[sym_idx as usize] = buckets[b];
        buckets[b] = sym_idx;
    }

    let mut out = Vec::with_capacity(8 + nbucket * 4 + nchain * 4);
    endian.push_u32(&mut out, nbucket as u32);
    endian.push_u32(&mut out, nchain as u32);
    for b in buckets {
        endian.push_u32(&mut out, b);
    }
    for c in chains {
        endian.push_u32(&mut out, c);
    }
    out
}

fn build_versym(endian: Endian, kept: &[KeptSymbol]) -> Vec<u8> {
    let mut out = Vec::with_capacity((1 + kept.len()) * 2);
    endian.push_u16(&mut out, VER_NDX_LOCAL);
    for sym in kept {
        endian.push_u16(&mut out, sym.versym);
    }
    out
}

fn build_verdef(
    endian: Endian,
    verdefs: &[ParsedVerdef],
    interner: &mut StringInterner,
) -> Result<Vec<u8>, ElfStubError> {
    let mut out = Vec::new();
    for (idx, vd) in verdefs.iter().enumerate() {
        let vd_cnt = u16::try_from(vd.aux_names.len())
            .map_err(|_| ElfStubError::Malformed("too many verdaux entries"))?;
        let unaligned_len = VERDEF_SIZE + usize::from(vd_cnt) * VERDAUX_SIZE;
        // 20 + 8 * vd_cnt is always 4 mod 8; + 4 zero bytes aligns every entry to 8 bytes.
        let aligned_len = unaligned_len + 4;
        let is_last = idx + 1 == verdefs.len();
        let vd_aux = if vd_cnt > 0 { VERDEF_SIZE as u32 } else { 0 };
        let vd_next = if is_last {
            0
        } else {
            u32::try_from(aligned_len)
                .map_err(|_| ElfStubError::Malformed("verdef entry length overflow"))?
        };

        endian.push_u16(&mut out, VER_DEF_CURRENT);
        endian.push_u16(&mut out, vd.vd_flags);
        endian.push_u16(&mut out, vd.vd_ndx);
        endian.push_u16(&mut out, vd_cnt);
        endian.push_u32(&mut out, vd.vd_hash);
        endian.push_u32(&mut out, vd_aux);
        endian.push_u32(&mut out, vd_next);

        for (aux_idx, aux_name) in vd.aux_names.iter().enumerate() {
            let name_off = interner.intern(aux_name)?;
            let vda_next = if aux_idx + 1 < vd.aux_names.len() {
                VERDAUX_SIZE as u32
            } else {
                0
            };
            endian.push_u32(&mut out, name_off);
            endian.push_u32(&mut out, vda_next);
        }

        out.extend_from_slice(&[0u8; 4]);
    }
    Ok(out)
}

fn build_dynsym(
    endian: Endian,
    kept: &[KeptSymbol],
    interner: &mut StringInterner,
) -> Result<Vec<u8>, ElfStubError> {
    let mut out = Vec::with_capacity((1 + kept.len()) * SYM64_SIZE);
    out.extend_from_slice(&[0u8; SYM64_SIZE]);
    for sym in kept {
        let st_name = interner.intern(&sym.name)?;
        endian.push_u32(&mut out, st_name);
        out.push(sym.st_info);
        out.push(sym.st_other);
        endian.push_u16(&mut out, sym.st_shndx);
        endian.push_u64(&mut out, sym.st_value);
        endian.push_u64(&mut out, sym.st_size);
    }
    Ok(out)
}

fn align_up(out: &mut Vec<u8>, align: usize) {
    if align > 1 {
        let rem = out.len() % align;
        if rem != 0 {
            out.resize(out.len() + (align - rem), 0);
        }
    }
}

fn append_section_bytes(out: &mut Vec<u8>, bytes: &[u8], align: usize) -> (u64, u64) {
    align_up(out, align);
    let offset = out.len() as u64;
    out.extend_from_slice(bytes);
    (offset, bytes.len() as u64)
}

fn collect_kept_symbols(
    dynsym_bytes: &[u8],
    dynstr: &[u8],
    versym_bytes: Option<&[u8]>,
    shdrs: &[Shdr64],
    emit_versioning: bool,
    valid_vd_ndx: &HashSet<u16>,
    endian: Endian,
) -> Result<(Vec<KeptSymbol>, BTreeSet<u16>), ElfStubError> {
    let dynsym_count = dynsym_bytes.len() / SYM64_SIZE;
    let mut kept = Vec::new();
    let mut referenced_sections = BTreeSet::new();

    for idx in 1..dynsym_count {
        let off = idx * SYM64_SIZE;
        let st_name = endian.read_u32(dynsym_bytes, off)?;
        let st_info = dynsym_bytes[off + 4];
        let st_other = dynsym_bytes[off + 5];
        let st_shndx = endian.read_u16(dynsym_bytes, off + 6)?;
        let st_value = endian.read_u64(dynsym_bytes, off + 8)?;
        let st_size = endian.read_u64(dynsym_bytes, off + 16)?;

        if st_shndx == SHN_UNDEF {
            continue;
        }
        let bind = st_info >> 4;
        if bind != STB_GLOBAL && bind != STB_WEAK && bind != STB_GNU_UNIQUE {
            continue;
        }
        let visibility = st_other & 0x3;
        if visibility != STV_DEFAULT && visibility != STV_PROTECTED {
            continue;
        }

        let versym_val = match versym_bytes {
            Some(vs) => endian.read_u16(vs, idx * 2)?,
            None => VER_NDX_GLOBAL,
        };
        if versym_bytes.is_some() && (versym_val & 0x7fff) == VER_NDX_LOCAL {
            continue;
        }

        let name = read_strtab_cstr(dynstr, st_name, "dynsym st_name")?;
        if name.is_empty() {
            continue;
        }

        if st_shndx >= SHN_LORESERVE {
            if st_shndx != SHN_ABS && st_shndx != SHN_COMMON {
                return Err(ElfStubError::Malformed("unsupported special st_shndx"));
            }
        } else {
            if usize::from(st_shndx) >= shdrs.len() {
                return Err(ElfStubError::Malformed("st_shndx out of bounds"));
            }
            referenced_sections.insert(st_shndx);
        }

        if emit_versioning {
            let ver_ndx = versym_val & 0x7fff;
            if ver_ndx != VER_NDX_GLOBAL && !valid_vd_ndx.contains(&ver_ndx) {
                return Err(ElfStubError::Malformed(
                    "kept symbol references unknown version index",
                ));
            }
        } else if versym_bytes.is_some()
            && ((versym_val & 0x7fff) != VER_NDX_GLOBAL || (versym_val & VERSYM_HIDDEN) != 0)
        {
            return Err(ElfStubError::Malformed(
                "versym without verdef has non-global or hidden symbol",
            ));
        }

        kept.push(KeptSymbol {
            name: name.to_vec(),
            st_info,
            st_other,
            st_shndx,
            st_value,
            st_size,
            versym: versym_val,
        });
    }

    Ok((kept, referenced_sections))
}

struct StubDynamicEntries {
    soname_off: u32,
    dynstr_addr: u64,
    dynstr_size: u64,
    dynsym_addr: u64,
    hash_addr: u64,
    gnu_hash_addr: u64,
    versioning: Option<(u64, u64, u64)>,
}

fn build_dynamic_bytes(endian: Endian, d: &StubDynamicEntries) -> Vec<u8> {
    let mut tags: Vec<(i64, u64)> = vec![
        (DT_SONAME, u64::from(d.soname_off)),
        (DT_STRTAB, d.dynstr_addr),
        (DT_STRSZ, d.dynstr_size),
        (DT_SYMTAB, d.dynsym_addr),
        (DT_SYMENT, SYM64_SIZE as u64),
        (DT_HASH, d.hash_addr),
        (DT_GNU_HASH, d.gnu_hash_addr),
    ];
    if let Some((versym_addr, verdef_addr, verdefnum)) = d.versioning {
        tags.push((DT_VERSYM, versym_addr));
        tags.push((DT_VERDEF, verdef_addr));
        tags.push((DT_VERDEFNUM, verdefnum));
    }
    tags.push((DT_NULL, 0));

    let mut out = Vec::with_capacity(tags.len() * DYN64_SIZE);
    for (tag, val) in tags {
        endian.push_i64(&mut out, tag);
        endian.push_u64(&mut out, val);
    }
    out
}

/// Synthesizes a minimal valid ELF64 `ET_DYN` interface stub from a real Linux ELF64 `.so`.
/// - `fallback_soname` is used as `DT_SONAME` ONLY when the input `.so` has no `DT_SONAME`
///   (e.g. filename basename `"libfoo.so"`, preventing `ld.lld` from embedding sandbox paths).
pub fn synthesize_elf64_stub(
    input: &[u8],
    fallback_soname: &str,
) -> Result<SynthesizedElfStub, ElfStubError> {
    validate_fallback_soname(fallback_soname)?;
    let endian = validate_elf64_ehdr(input)?;
    let e_type = endian.read_u16(input, 16)?;
    if e_type != ET_DYN {
        return Err(ElfStubError::InvalidInput("expected ET_DYN shared object"));
    }

    let ei_osabi = input[EI_OSABI];
    let ei_abiversion = input[EI_ABIVERSION];
    let e_machine = endian.read_u16(input, 18)?;
    let e_flags = endian.read_u32(input, 48)?;

    let shdrs = read_shdrs(input, endian)?;
    let phdrs = read_phdrs(input, endian)?;

    let dynsym_shdr = shdrs
        .iter()
        .find(|s| s.sh_type == SHT_DYNSYM)
        .ok_or(ElfStubError::Malformed("missing SHT_DYNSYM"))?;
    if dynsym_shdr.sh_size < SYM64_SIZE as u64
        || dynsym_shdr.sh_size % (SYM64_SIZE as u64) != 0
        || (dynsym_shdr.sh_entsize != 0 && dynsym_shdr.sh_entsize != SYM64_SIZE as u64)
    {
        return Err(ElfStubError::Malformed("invalid SHT_DYNSYM entry layout"));
    }
    let dynsym_bytes = slice_range(input, dynsym_shdr.sh_offset, dynsym_shdr.sh_size, "SHT_DYNSYM")?;
    let dynsym_count = dynsym_bytes.len() / SYM64_SIZE;

    let dynstr_idx = usize::try_from(dynsym_shdr.sh_link)
        .map_err(|_| ElfStubError::Malformed("dynsym sh_link out of range"))?;
    let dynstr_shdr = shdrs
        .get(dynstr_idx)
        .ok_or(ElfStubError::Malformed("dynsym sh_link out of range"))?;
    if dynstr_shdr.sh_type != SHT_STRTAB {
        return Err(ElfStubError::Malformed("dynsym sh_link is not SHT_STRTAB"));
    }
    let dynstr = slice_range(input, dynstr_shdr.sh_offset, dynstr_shdr.sh_size, ".dynstr")?;

    let versym_bytes = match shdrs.iter().find(|s| s.sh_type == SHT_GNU_VERSYM) {
        Some(vs) => {
            let expected_sz = u64::try_from(dynsym_count)
                .ok()
                .and_then(|c| c.checked_mul(2))
                .ok_or(ElfStubError::Malformed("versym size overflow"))?;
            if vs.sh_size != expected_sz {
                return Err(ElfStubError::Malformed("SHT_GNU_versym size mismatch"));
            }
            Some(slice_range(input, vs.sh_offset, vs.sh_size, "SHT_GNU_versym")?)
        }
        None => None,
    };

    let verdef_shdr = shdrs
        .iter()
        .find(|s| s.sh_type == SHT_GNU_VERDEF)
        .filter(|s| s.sh_size > 0 && s.sh_info > 0);
    let emit_versioning = versym_bytes.is_some() && verdef_shdr.is_some();

    let (parsed_verdefs, valid_vd_ndx) = if emit_versioning {
        parse_verdefs(input, endian, &shdrs, verdef_shdr.expect("checked above"))?
    } else {
        (Vec::new(), HashSet::new())
    };

    let soname = extract_dt_soname(input, endian, &shdrs, &phdrs, dynstr)?
        .unwrap_or_else(|| fallback_soname.to_string());

    let (mut kept, referenced_sections) = collect_kept_symbols(
        dynsym_bytes,
        dynstr,
        versym_bytes,
        &shdrs,
        emit_versioning,
        &valid_vd_ndx,
        endian,
    )?;

    let nobits_start = if emit_versioning { 8usize } else { 6usize };
    let shstrtab_shndx = nobits_start + referenced_sections.len();
    let total_shnum = shstrtab_shndx + 1;
    if total_shnum >= usize::from(SHN_LORESERVE) {
        return Err(ElfStubError::Malformed("too many output sections"));
    }

    let mut shndx_remap = HashMap::with_capacity(referenced_sections.len());
    for (i, &old_idx) in referenced_sections.iter().enumerate() {
        shndx_remap.insert(old_idx, (nobits_start + i) as u16);
    }
    for sym in &mut kept {
        if sym.st_shndx < SHN_LORESERVE {
            sym.st_shndx = *shndx_remap
                .get(&sym.st_shndx)
                .ok_or(ElfStubError::Malformed("missing remapped section index"))?;
        }
    }

    // Sort stably by GNU hash bucket before constructing `.dynsym`, `.gnu.hash`, `.hash`, `.gnu.version`.
    let nbuckets = (kept.len() / 2).max(1) as u32;
    kept.sort_by_key(|sym| gnu_hash(&sym.name) % nbuckets);

    let mut dynstr_interner = StringInterner::new();
    let soname_off = dynstr_interner.intern(soname.as_bytes())?;
    let dynsym_bytes_out = build_dynsym(endian, &kept, &mut dynstr_interner)?;
    let gnu_hash_bytes = build_gnu_hash(endian, &kept);
    let hash_bytes = build_sysv_hash(endian, &kept);
    let versym_bytes_out = emit_versioning.then(|| build_versym(endian, &kept));
    let verdef_bytes_out = if emit_versioning {
        Some(build_verdef(endian, &parsed_verdefs, &mut dynstr_interner)?)
    } else {
        None
    };

    let mut shstrtab_interner = StringInterner::new();
    let name_dynstr = shstrtab_interner.intern(b".dynstr")?;
    let name_dynsym = shstrtab_interner.intern(b".dynsym")?;
    let name_gnu_hash = shstrtab_interner.intern(b".gnu.hash")?;
    let name_hash = shstrtab_interner.intern(b".hash")?;
    let name_versym = if emit_versioning {
        shstrtab_interner.intern(b".gnu.version")?
    } else {
        0
    };
    let name_verdef = if emit_versioning {
        shstrtab_interner.intern(b".gnu.version_d")?
    } else {
        0
    };
    let name_dynamic = shstrtab_interner.intern(b".dynamic")?;
    let name_shstrtab = shstrtab_interner.intern(b".shstrtab")?;

    let preserved_phdrs: Vec<Phdr64> = phdrs
        .into_iter()
        .filter(|p| (p.p_type == PT_LOAD && (p.p_flags & PF_W) == 0) || p.p_type == PT_GNU_RELRO)
        .map(|p| Phdr64 {
            p_type: p.p_type,
            p_flags: p.p_flags,
            p_offset: 0,
            p_vaddr: p.p_vaddr,
            p_paddr: p.p_vaddr,
            p_filesz: 0,
            p_memsz: p.p_memsz,
            p_align: p.p_align,
        })
        .collect();

    let phnum = 1 + preserved_phdrs.len();
    if phnum >= 0xffff {
        return Err(ElfStubError::Malformed("too many program headers"));
    }

    let mut out = vec![0u8; EHDR64_SIZE + phnum * PHDR64_SIZE];

    let dynstr_shndx = 1u32;
    let dynsym_shndx = 2u32;

    let (dynstr_off, dynstr_sz) = append_section_bytes(&mut out, &dynstr_interner.buf, 1);
    let (dynsym_off, dynsym_sz) = append_section_bytes(&mut out, &dynsym_bytes_out, 8);
    let (gnu_hash_off, gnu_hash_sz) = append_section_bytes(&mut out, &gnu_hash_bytes, 8);
    let (hash_off, hash_sz) = append_section_bytes(&mut out, &hash_bytes, 4);

    let versioning_layout = if emit_versioning {
        let (vs_off, vs_sz) = append_section_bytes(
            &mut out,
            versym_bytes_out.as_deref().expect("emit_versioning"),
            2,
        );
        let (vd_off, vd_sz) = append_section_bytes(
            &mut out,
            verdef_bytes_out.as_deref().expect("emit_versioning"),
            8,
        );
        Some((vs_off, vs_sz, vd_off, vd_sz))
    } else {
        None
    };

    let dyn_bytes = build_dynamic_bytes(
        endian,
        &StubDynamicEntries {
            soname_off,
            dynstr_addr: dynstr_off,
            dynstr_size: dynstr_sz,
            dynsym_addr: dynsym_off,
            hash_addr: hash_off,
            gnu_hash_addr: gnu_hash_off,
            versioning: versioning_layout
                .map(|(vs_off, _, vd_off, _)| (vs_off, vd_off, parsed_verdefs.len() as u64)),
        },
    );
    let (dynamic_off, dynamic_sz) = append_section_bytes(&mut out, &dyn_bytes, 8);
    let (shstrtab_off, shstrtab_sz) = append_section_bytes(&mut out, &shstrtab_interner.buf, 1);

    align_up(&mut out, 8);
    let e_shoff = out.len() as u64;

    let mut out_shdrs = Vec::with_capacity(total_shnum);
    // Index 0: SHT_NULL
    out_shdrs.push(OutShdr64 {
        sh_name: 0,
        sh_type: SHT_NULL,
        sh_flags: 0,
        sh_addr: 0,
        sh_offset: 0,
        sh_size: 0,
        sh_link: 0,
        sh_info: 0,
        sh_addralign: 0,
        sh_entsize: 0,
    });
    // Index 1: .dynstr
    out_shdrs.push(OutShdr64 {
        sh_name: name_dynstr,
        sh_type: SHT_STRTAB,
        sh_flags: SHF_ALLOC,
        sh_addr: dynstr_off,
        sh_offset: dynstr_off,
        sh_size: dynstr_sz,
        sh_link: 0,
        sh_info: 0,
        sh_addralign: 1,
        sh_entsize: 0,
    });
    // Index 2: .dynsym
    out_shdrs.push(OutShdr64 {
        sh_name: name_dynsym,
        sh_type: SHT_DYNSYM,
        sh_flags: SHF_ALLOC,
        sh_addr: dynsym_off,
        sh_offset: dynsym_off,
        sh_size: dynsym_sz,
        sh_link: dynstr_shndx,
        sh_info: 1,
        sh_addralign: 8,
        sh_entsize: SYM64_SIZE as u64,
    });
    // Index 3: .gnu.hash
    out_shdrs.push(OutShdr64 {
        sh_name: name_gnu_hash,
        sh_type: SHT_GNU_HASH,
        sh_flags: SHF_ALLOC,
        sh_addr: gnu_hash_off,
        sh_offset: gnu_hash_off,
        sh_size: gnu_hash_sz,
        sh_link: dynsym_shndx,
        sh_info: 0,
        sh_addralign: 8,
        sh_entsize: 0,
    });
    // Index 4: .hash
    out_shdrs.push(OutShdr64 {
        sh_name: name_hash,
        sh_type: SHT_HASH,
        sh_flags: SHF_ALLOC,
        sh_addr: hash_off,
        sh_offset: hash_off,
        sh_size: hash_sz,
        sh_link: dynsym_shndx,
        sh_info: 0,
        sh_addralign: 4,
        sh_entsize: 4,
    });
    // Optional Index 5, 6: .gnu.version, .gnu.version_d
    if let Some((vs_off, vs_sz, vd_off, vd_sz)) = versioning_layout {
        out_shdrs.push(OutShdr64 {
            sh_name: name_versym,
            sh_type: SHT_GNU_VERSYM,
            sh_flags: SHF_ALLOC,
            sh_addr: vs_off,
            sh_offset: vs_off,
            sh_size: vs_sz,
            sh_link: dynsym_shndx,
            sh_info: 0,
            sh_addralign: 2,
            sh_entsize: 2,
        });
        out_shdrs.push(OutShdr64 {
            sh_name: name_verdef,
            sh_type: SHT_GNU_VERDEF,
            sh_flags: SHF_ALLOC,
            sh_addr: vd_off,
            sh_offset: vd_off,
            sh_size: vd_sz,
            sh_link: dynstr_shndx,
            sh_info: parsed_verdefs.len() as u32,
            sh_addralign: 8,
            sh_entsize: 0,
        });
    }
    // .dynamic
    out_shdrs.push(OutShdr64 {
        sh_name: name_dynamic,
        sh_type: SHT_DYNAMIC,
        sh_flags: SHF_ALLOC | SHF_WRITE,
        sh_addr: dynamic_off,
        sh_offset: dynamic_off,
        sh_size: dynamic_sz,
        sh_link: dynstr_shndx,
        sh_info: 0,
        sh_addralign: 8,
        sh_entsize: DYN64_SIZE as u64,
    });
    // Zero-byte SHT_NOBITS placeholders for referenced input sections
    for old_idx in referenced_sections {
        let orig = shdrs[usize::from(old_idx)];
        out_shdrs.push(OutShdr64 {
            sh_name: 0,
            sh_type: SHT_NOBITS,
            sh_flags: orig.sh_flags,
            sh_addr: orig.sh_addr,
            sh_offset: 0,
            sh_size: orig.sh_size,
            sh_link: 0,
            sh_info: 0,
            sh_addralign: orig.sh_addralign,
            sh_entsize: 0,
        });
    }
    // .shstrtab
    out_shdrs.push(OutShdr64 {
        sh_name: name_shstrtab,
        sh_type: SHT_STRTAB,
        sh_flags: 0,
        sh_addr: 0,
        sh_offset: shstrtab_off,
        sh_size: shstrtab_sz,
        sh_link: 0,
        sh_info: 0,
        sh_addralign: 1,
        sh_entsize: 0,
    });

    for sh in out_shdrs {
        sh.write_to(endian, &mut out);
    }

    // Write Elf64_Ehdr
    out[0..4].copy_from_slice(ELF_MAGIC);
    out[EI_CLASS] = ELFCLASS64;
    out[EI_DATA] = endian.ei_data();
    out[EI_VERSION] = EV_CURRENT;
    out[EI_OSABI] = ei_osabi;
    out[EI_ABIVERSION] = ei_abiversion;
    endian.write_u16(&mut out[16..18], ET_DYN);
    endian.write_u16(&mut out[18..20], e_machine);
    endian.write_u32(&mut out[20..24], u32::from(EV_CURRENT));
    endian.write_u64(&mut out[32..40], EHDR64_SIZE as u64); // e_phoff
    endian.write_u64(&mut out[40..48], e_shoff);
    endian.write_u32(&mut out[48..52], e_flags);
    endian.write_u16(&mut out[52..54], EHDR64_SIZE as u16); // e_ehsize
    endian.write_u16(&mut out[54..56], PHDR64_SIZE as u16); // e_phentsize
    endian.write_u16(&mut out[56..58], phnum as u16); // e_phnum
    endian.write_u16(&mut out[58..60], SHDR64_SIZE as u16); // e_shentsize
    endian.write_u16(&mut out[60..62], total_shnum as u16); // e_shnum
    endian.write_u16(&mut out[62..64], shstrtab_shndx as u16); // e_shstrndx

    // Write Elf64_Phdr table
    let dyn_phdr = Phdr64 {
        p_type: PT_DYNAMIC,
        p_flags: PF_R | PF_W,
        p_offset: dynamic_off,
        p_vaddr: dynamic_off,
        p_paddr: dynamic_off,
        p_filesz: dynamic_sz,
        p_memsz: dynamic_sz,
        p_align: 8,
    };
    dyn_phdr.write_slice(endian, &mut out[EHDR64_SIZE..EHDR64_SIZE + PHDR64_SIZE]);
    for (i, ph) in preserved_phdrs.into_iter().enumerate() {
        let start = EHDR64_SIZE + (i + 1) * PHDR64_SIZE;
        ph.write_slice(endian, &mut out[start..start + PHDR64_SIZE]);
    }

    Ok(SynthesizedElfStub {
        bytes: out,
        soname,
        exported_symbol_count: kept.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHF_EXECINSTR: u64 = 4;
    const PF_X: u32 = 1;
    const STB_LOCAL: u8 = 0;
    const STV_HIDDEN: u8 = 2;
    const STT_FUNC: u8 = 2;
    const STT_OBJECT: u8 = 1;
    const DT_NEEDED: i64 = 1;
    const SHN_XINDEX: u16 = 0xffff;

    struct SyntheticSection {
        sh_type: u32,
        sh_flags: u64,
        sh_addr: u64,
        sh_link: u32,
        sh_info: u32,
        sh_addralign: u64,
        sh_entsize: u64,
        data: Vec<u8>,
    }

    struct SyntheticElfBuilder {
        endian: Endian,
        e_type: u16,
        e_machine: u16,
        phdrs: Vec<Phdr64>,
        sections: Vec<SyntheticSection>,
    }

    impl SyntheticElfBuilder {
        fn new(endian: Endian, e_type: u16) -> Self {
            Self {
                endian,
                e_type,
                e_machine: 62, // EM_X86_64
                phdrs: Vec::new(),
                sections: vec![SyntheticSection {
                    sh_type: SHT_NULL,
                    sh_flags: 0,
                    sh_addr: 0,
                    sh_link: 0,
                    sh_info: 0,
                    sh_addralign: 0,
                    sh_entsize: 0,
                    data: Vec::new(),
                }],
            }
        }

        fn add_section(&mut self, sec: SyntheticSection) -> u16 {
            let idx = self.sections.len() as u16;
            self.sections.push(sec);
            idx
        }

        fn build(self) -> Vec<u8> {
            let phnum = self.phdrs.len();
            let mut out = vec![0u8; EHDR64_SIZE + phnum * PHDR64_SIZE];

            let mut offsets = Vec::with_capacity(self.sections.len());
            for sec in &self.sections {
                if sec.sh_type == SHT_NULL || sec.sh_type == SHT_NOBITS {
                    offsets.push(0u64);
                } else {
                    align_up(&mut out, (sec.sh_addralign as usize).max(1));
                    let off = out.len() as u64;
                    out.extend_from_slice(&sec.data);
                    offsets.push(off);
                }
            }

            align_up(&mut out, 8);
            let e_shoff = out.len() as u64;
            for (i, sec) in self.sections.iter().enumerate() {
                OutShdr64 {
                    sh_name: 0,
                    sh_type: sec.sh_type,
                    sh_flags: sec.sh_flags,
                    sh_addr: sec.sh_addr,
                    sh_offset: offsets[i],
                    sh_size: sec.data.len() as u64,
                    sh_link: sec.sh_link,
                    sh_info: sec.sh_info,
                    sh_addralign: sec.sh_addralign,
                    sh_entsize: sec.sh_entsize,
                }
                .write_to(self.endian, &mut out);
            }

            out[0..4].copy_from_slice(ELF_MAGIC);
            out[EI_CLASS] = ELFCLASS64;
            out[EI_DATA] = self.endian.ei_data();
            out[EI_VERSION] = EV_CURRENT;
            self.endian.write_u16(&mut out[16..18], self.e_type);
            self.endian.write_u16(&mut out[18..20], self.e_machine);
            self.endian.write_u32(&mut out[20..24], u32::from(EV_CURRENT));
            self.endian.write_u64(
                &mut out[32..40],
                if phnum > 0 { EHDR64_SIZE as u64 } else { 0 },
            );
            self.endian.write_u64(&mut out[40..48], e_shoff);
            self.endian.write_u16(&mut out[52..54], EHDR64_SIZE as u16);
            self.endian.write_u16(&mut out[54..56], PHDR64_SIZE as u16);
            self.endian.write_u16(&mut out[56..58], phnum as u16);
            self.endian.write_u16(&mut out[58..60], SHDR64_SIZE as u16);
            self.endian
                .write_u16(&mut out[60..62], self.sections.len() as u16);
            self.endian.write_u16(&mut out[62..64], 0);

            for (i, ph) in self.phdrs.into_iter().enumerate() {
                let start = EHDR64_SIZE + i * PHDR64_SIZE;
                ph.write_slice(self.endian, &mut out[start..start + PHDR64_SIZE]);
            }

            out
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn push_sym64(
        buf: &mut Vec<u8>,
        endian: Endian,
        st_name: u32,
        st_info: u8,
        st_other: u8,
        st_shndx: u16,
        st_value: u64,
        st_size: u64,
    ) {
        endian.push_u32(buf, st_name);
        buf.push(st_info);
        buf.push(st_other);
        endian.push_u16(buf, st_shndx);
        endian.push_u64(buf, st_value);
        endian.push_u64(buf, st_size);
    }

    fn make_interp_elf64(endian: Endian, e_type: u16, interp_bytes: Option<&[u8]>) -> Vec<u8> {
        let mut out = vec![0u8; EHDR64_SIZE + if interp_bytes.is_some() { PHDR64_SIZE } else { 0 }];
        out[0..4].copy_from_slice(ELF_MAGIC);
        out[EI_CLASS] = ELFCLASS64;
        out[EI_DATA] = endian.ei_data();
        out[EI_VERSION] = EV_CURRENT;
        endian.write_u16(&mut out[16..18], e_type);

        if let Some(interp) = interp_bytes {
            let p_offset = out.len() as u64;
            out.extend_from_slice(interp);
            endian.write_u64(&mut out[32..40], EHDR64_SIZE as u64);
            endian.write_u16(&mut out[54..56], PHDR64_SIZE as u16);
            endian.write_u16(&mut out[56..58], 1);
            Phdr64 {
                p_type: PT_INTERP,
                p_flags: PF_R,
                p_offset,
                p_vaddr: 0x40_0000 + p_offset,
                p_paddr: 0x40_0000 + p_offset,
                p_filesz: interp.len() as u64,
                p_memsz: interp.len() as u64,
                p_align: 1,
            }
            .write_slice(endian, &mut out[EHDR64_SIZE..EHDR64_SIZE + PHDR64_SIZE]);
        }
        out
    }

    #[test]
    fn synthesize_synthetic_cases_be_zero_syms_versioning_and_errors() {
        // 1. PT_INTERP LE & BE + error cases
        for endian in [Endian::Little, Endian::Big] {
            let elf = make_interp_elf64(
                endian,
                ET_DYN,
                Some(b"/lib64/ld-linux-x86-64.so.2\0\0"),
            );
            assert_eq!(
                parse_elf64_pt_interp(&elf).unwrap(),
                "/lib64/ld-linux-x86-64.so.2"
            );

            let exec_elf = make_interp_elf64(endian, ET_EXEC, Some(b"/lib/ld-linux-aarch64.so.1\0"));
            assert_eq!(
                parse_elf64_pt_interp(&exec_elf).unwrap(),
                "/lib/ld-linux-aarch64.so.1"
            );
        }

        assert!(parse_elf64_pt_interp(&make_interp_elf64(Endian::Little, ET_DYN, None)).is_err());
        assert!(parse_elf64_pt_interp(&make_interp_elf64(Endian::Little, ET_DYN, Some(b"\0\0"))).is_err());
        assert!(parse_elf64_pt_interp(&make_interp_elf64(
            Endian::Little,
            ET_DYN,
            Some(b"/lib/ld\0bad.so\0")
        ))
        .is_err());
        assert!(parse_elf64_pt_interp(&make_interp_elf64(
            Endian::Little,
            ET_DYN,
            Some(b"/lib/\xff\xfe\0")
        ))
        .is_err());

        // 2. Full synthetic ELF64 LE & BE `.so`:
        // - fallback_soname (no DT_SONAME, has DT_NEEDED which must be ignored)
        // - read-only PT_LOAD + PT_GNU_RELRO preserved with p_filesz == 0, writable PT_LOAD omitted
        // - duplicate symbol names with distinct versym (VERSYM_HIDDEN + default)
        // - VER_NDX_LOCAL defined symbol omitted, SHN_UNDEF omitted, STB_LOCAL omitted, STV_HIDDEN omitted
        // - SHN_ABS and SHN_COMMON preserved
        // - input SHT_NOBITS (.bss) with large sh_size (larger than file!) not bounds-checked
        for endian in [Endian::Little, Endian::Big] {
            let mut b = SyntheticElfBuilder::new(endian, ET_DYN);
            b.phdrs.push(Phdr64 {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_X,
                p_offset: 0,
                p_vaddr: 0x1000,
                p_paddr: 0x1000,
                p_filesz: 0x500,
                p_memsz: 0x500,
                p_align: 0x1000,
            });
            b.phdrs.push(Phdr64 {
                p_type: PT_LOAD,
                p_flags: PF_R | PF_W,
                p_offset: 0x1000,
                p_vaddr: 0x2000,
                p_paddr: 0x2000,
                p_filesz: 0x100,
                p_memsz: 0x300,
                p_align: 0x1000,
            });
            b.phdrs.push(Phdr64 {
                p_type: PT_GNU_RELRO,
                p_flags: PF_R,
                p_offset: 0x1000,
                p_vaddr: 0x2000,
                p_paddr: 0x2000,
                p_filesz: 0x80,
                p_memsz: 0x80,
                p_align: 1,
            });

            let mut str_in = StringInterner::new();
            let off_needed = str_in.intern(b"libsecret.so.1").unwrap();
            let off_compat = str_in.intern(b"foo").unwrap();
            let off_local_ver = str_in.intern(b"hidden_ver_sym").unwrap();
            let off_undef = str_in.intern(b"missing_imp").unwrap();
            let off_local_bind = str_in.intern(b"local_sym").unwrap();
            let off_hidden_vis = str_in.intern(b"hidden_vis").unwrap();
            let off_abs = str_in.intern(b"abs_sym").unwrap();
            let off_bss = str_in.intern(b"bss_sym").unwrap();
            let off_ver1 = str_in.intern(b"LIBFOO_1.0").unwrap();
            let off_ver2 = str_in.intern(b"LIBFOO_2.0").unwrap();

            let text_idx = b.add_section(SyntheticSection {
                sh_type: 1, // SHT_PROGBITS
                sh_flags: SHF_ALLOC | SHF_EXECINSTR,
                sh_addr: 0x1100,
                sh_link: 0,
                sh_info: 0,
                sh_addralign: 16,
                sh_entsize: 0,
                data: vec![0xc3; 64],
            });
            let bss_idx = b.add_section(SyntheticSection {
                sh_type: SHT_NOBITS,
                sh_flags: SHF_ALLOC | SHF_WRITE,
                sh_addr: 0x2200,
                sh_link: 0,
                sh_info: 0,
                sh_addralign: 8,
                sh_entsize: 0,
                data: vec![0u8; 0x20000], // larger than file on disk!
            });
            // Keep SHT_NOBITS huge without allocating file bytes in builder by overriding via raw edit?
            // Actually 0x20000 in builder is fine, SHT_NOBITS writes 0 bytes to `out` in builder!
            let dynstr_idx = b.add_section(SyntheticSection {
                sh_type: SHT_STRTAB,
                sh_flags: SHF_ALLOC,
                sh_addr: 0x1200,
                sh_link: 0,
                sh_info: 0,
                sh_addralign: 1,
                sh_entsize: 0,
                data: str_in.buf,
            });

            let mut dynsym_data = Vec::new();
            let mut versym_data = Vec::new();
            // 0: STN_UNDEF
            push_sym64(&mut dynsym_data, endian, 0, 0, 0, 0, 0, 0);
            endian.push_u16(&mut versym_data, 0);
            // 1: foo@LIBFOO_1.0 (VERSYM_HIDDEN | 2)
            push_sym64(
                &mut dynsym_data,
                endian,
                off_compat,
                (STB_GLOBAL << 4) | STT_FUNC,
                STV_DEFAULT,
                text_idx,
                0x1100,
                16,
            );
            endian.push_u16(&mut versym_data, VERSYM_HIDDEN | 2);
            // 2: foo@@LIBFOO_2.0 (3)
            push_sym64(
                &mut dynsym_data,
                endian,
                off_compat,
                (STB_GLOBAL << 4) | STT_FUNC,
                STV_DEFAULT,
                text_idx,
                0x1110,
                16,
            );
            endian.push_u16(&mut versym_data, 3);
            // 3: VER_NDX_LOCAL defined symbol (must be omitted)
            push_sym64(
                &mut dynsym_data,
                endian,
                off_local_ver,
                (STB_GLOBAL << 4) | STT_FUNC,
                STV_DEFAULT,
                text_idx,
                0x1120,
                8,
            );
            endian.push_u16(&mut versym_data, VER_NDX_LOCAL);
            // 4: SHN_UNDEF (must be omitted)
            push_sym64(
                &mut dynsym_data,
                endian,
                off_undef,
                (STB_GLOBAL << 4) | STT_FUNC,
                STV_DEFAULT,
                SHN_UNDEF,
                0,
                0,
            );
            endian.push_u16(&mut versym_data, VER_NDX_GLOBAL);
            // 5: STB_LOCAL (must be omitted)
            push_sym64(
                &mut dynsym_data,
                endian,
                off_local_bind,
                (STB_LOCAL << 4) | STT_FUNC,
                STV_DEFAULT,
                text_idx,
                0x1128,
                4,
            );
            endian.push_u16(&mut versym_data, VER_NDX_GLOBAL);
            // 6: STV_HIDDEN (must be omitted)
            push_sym64(
                &mut dynsym_data,
                endian,
                off_hidden_vis,
                (STB_GLOBAL << 4) | STT_FUNC,
                STV_HIDDEN,
                text_idx,
                0x112c,
                4,
            );
            endian.push_u16(&mut versym_data, VER_NDX_GLOBAL);
            // 7: SHN_ABS
            push_sym64(
                &mut dynsym_data,
                endian,
                off_abs,
                (STB_GLOBAL << 4) | STT_OBJECT,
                STV_DEFAULT,
                SHN_ABS,
                0x42,
                8,
            );
            endian.push_u16(&mut versym_data, 2);
            // 8: bss_sym in SHT_NOBITS
            push_sym64(
                &mut dynsym_data,
                endian,
                off_bss,
                (STB_WEAK << 4) | STT_OBJECT,
                STV_PROTECTED,
                bss_idx,
                0x2210,
                16,
            );
            endian.push_u16(&mut versym_data, 3);

            let dynsym_idx = b.add_section(SyntheticSection {
                sh_type: SHT_DYNSYM,
                sh_flags: SHF_ALLOC,
                sh_addr: 0x1300,
                sh_link: u32::from(dynstr_idx),
                sh_info: 1,
                sh_addralign: 8,
                sh_entsize: SYM64_SIZE as u64,
                data: dynsym_data,
            });
            b.add_section(SyntheticSection {
                sh_type: SHT_GNU_VERSYM,
                sh_flags: SHF_ALLOC,
                sh_addr: 0x1400,
                sh_link: u32::from(dynsym_idx),
                sh_info: 0,
                sh_addralign: 2,
                sh_entsize: 2,
                data: versym_data,
            });

            // 2 verdef entries (ndx 2 and ndx 3)
            let mut verdef_data = Vec::new();
            // Entry 1 (ndx 2)
            endian.push_u16(&mut verdef_data, 1);
            endian.push_u16(&mut verdef_data, 0);
            endian.push_u16(&mut verdef_data, 2);
            endian.push_u16(&mut verdef_data, 1);
            endian.push_u32(&mut verdef_data, elf_hash(b"LIBFOO_1.0"));
            endian.push_u32(&mut verdef_data, 20);
            endian.push_u32(&mut verdef_data, 32);
            endian.push_u32(&mut verdef_data, off_ver1);
            endian.push_u32(&mut verdef_data, 0);
            verdef_data.extend_from_slice(&[0u8; 4]);
            // Entry 2 (ndx 3)
            endian.push_u16(&mut verdef_data, 1);
            endian.push_u16(&mut verdef_data, 0);
            endian.push_u16(&mut verdef_data, 3);
            endian.push_u16(&mut verdef_data, 1);
            endian.push_u32(&mut verdef_data, elf_hash(b"LIBFOO_2.0"));
            endian.push_u32(&mut verdef_data, 20);
            endian.push_u32(&mut verdef_data, 0);
            endian.push_u32(&mut verdef_data, off_ver2);
            endian.push_u32(&mut verdef_data, 0);
            verdef_data.extend_from_slice(&[0u8; 4]);

            b.add_section(SyntheticSection {
                sh_type: SHT_GNU_VERDEF,
                sh_flags: SHF_ALLOC,
                sh_addr: 0x1500,
                sh_link: u32::from(dynstr_idx),
                sh_info: 2,
                sh_addralign: 8,
                sh_entsize: 0,
                data: verdef_data,
            });

            let mut dyn_data = Vec::new();
            endian.push_i64(&mut dyn_data, DT_NEEDED);
            endian.push_u64(&mut dyn_data, u64::from(off_needed));
            endian.push_i64(&mut dyn_data, DT_NULL);
            endian.push_u64(&mut dyn_data, 0);
            b.add_section(SyntheticSection {
                sh_type: SHT_DYNAMIC,
                sh_flags: SHF_ALLOC | SHF_WRITE,
                sh_addr: 0x1600,
                sh_link: u32::from(dynstr_idx),
                sh_info: 0,
                sh_addralign: 8,
                sh_entsize: DYN64_SIZE as u64,
                data: dyn_data,
            });

            let raw = b.build();
            let stub = synthesize_elf64_stub(&raw, "libfallback.so").unwrap();
            assert_eq!(stub.soname, "libfallback.so");
            assert_eq!(stub.exported_symbol_count, 4); // foo@1, foo@@2, abs_sym, bss_sym
            assert!(crate::elf::parse_dt_needed(&stub.bytes).unwrap().is_empty());

            // Verify Phdrs: PT_DYNAMIC + read-only PT_LOAD + PT_GNU_RELRO (both with p_filesz == 0)
            let out_phdrs = read_phdrs(&stub.bytes, endian).unwrap();
            assert_eq!(out_phdrs.len(), 3);
            assert_eq!(out_phdrs[0].p_type, PT_DYNAMIC);
            assert_eq!(out_phdrs[1].p_type, PT_LOAD);
            assert_eq!(out_phdrs[1].p_filesz, 0);
            assert_eq!(out_phdrs[1].p_offset, 0);
            assert_eq!(out_phdrs[2].p_type, PT_GNU_RELRO);
            assert_eq!(out_phdrs[2].p_filesz, 0);
            assert_eq!(out_phdrs[2].p_offset, 0);

            // Verify `.dynsym` & `.gnu.version` 1-to-1 alignment after GNU hash sort
            let out_shdrs = read_shdrs(&stub.bytes, endian).unwrap();
            let out_dynsym = out_shdrs.iter().find(|s| s.sh_type == SHT_DYNSYM).unwrap();
            let out_dynstr_shdr = &out_shdrs[out_dynsym.sh_link as usize];
            let out_dynstr = slice_range(&stub.bytes, out_dynstr_shdr.sh_offset, out_dynstr_shdr.sh_size, "dynstr").unwrap();
            let out_dynsym_bytes = slice_range(&stub.bytes, out_dynsym.sh_offset, out_dynsym.sh_size, "dynsym").unwrap();
            let out_versym_shdr = out_shdrs.iter().find(|s| s.sh_type == SHT_GNU_VERSYM).unwrap();
            let out_versym_bytes = slice_range(&stub.bytes, out_versym_shdr.sh_offset, out_versym_shdr.sh_size, "versym").unwrap();
            assert_eq!(endian.read_u16(out_versym_bytes, 0).unwrap(), 0);

            let mut foo_vers = Vec::new();
            for i in 1..(out_dynsym_bytes.len() / SYM64_SIZE) {
                let st_name = endian.read_u32(out_dynsym_bytes, i * SYM64_SIZE).unwrap();
                let st_shndx = endian.read_u16(out_dynsym_bytes, i * SYM64_SIZE + 6).unwrap();
                assert_ne!(st_shndx, SHN_UNDEF);
                let name = read_strtab_cstr(out_dynstr, st_name, "sym").unwrap();
                let vs = endian.read_u16(out_versym_bytes, i * 2).unwrap();
                if name == b"foo" {
                    foo_vers.push(vs);
                }
            }
            foo_vers.sort_unstable();
            assert_eq!(foo_vers, vec![3, VERSYM_HIDDEN | 2]);
        }

        // 3. Zero-exported-symbol `.so` -> nbuckets == 1, no panic
        {
            let mut b = SyntheticElfBuilder::new(Endian::Little, ET_DYN);
            let mut str_in = StringInterner::new();
            let off_soname = str_in.intern(b"libempty.so.1").unwrap();
            let dynstr_idx = b.add_section(SyntheticSection {
                sh_type: SHT_STRTAB,
                sh_flags: SHF_ALLOC,
                sh_addr: 0x100,
                sh_link: 0,
                sh_info: 0,
                sh_addralign: 1,
                sh_entsize: 0,
                data: str_in.buf,
            });
            b.add_section(SyntheticSection {
                sh_type: SHT_DYNSYM,
                sh_flags: SHF_ALLOC,
                sh_addr: 0x200,
                sh_link: u32::from(dynstr_idx),
                sh_info: 1,
                sh_addralign: 8,
                sh_entsize: SYM64_SIZE as u64,
                data: vec![0u8; SYM64_SIZE],
            });
            let mut dyn_data = Vec::new();
            Endian::Little.push_i64(&mut dyn_data, DT_SONAME);
            Endian::Little.push_u64(&mut dyn_data, u64::from(off_soname));
            Endian::Little.push_i64(&mut dyn_data, DT_NULL);
            Endian::Little.push_u64(&mut dyn_data, 0);
            b.add_section(SyntheticSection {
                sh_type: SHT_DYNAMIC,
                sh_flags: SHF_ALLOC | SHF_WRITE,
                sh_addr: 0x300,
                sh_link: u32::from(dynstr_idx),
                sh_info: 0,
                sh_addralign: 8,
                sh_entsize: DYN64_SIZE as u64,
                data: dyn_data,
            });

            let stub = synthesize_elf64_stub(&b.build(), "fallback.so").unwrap();
            assert_eq!(stub.soname, "libempty.so.1");
            assert_eq!(stub.exported_symbol_count, 0);
            let out_shdrs = read_shdrs(&stub.bytes, Endian::Little).unwrap();
            let gh = out_shdrs.iter().find(|s| s.sh_type == SHT_GNU_HASH).unwrap();
            let nbuckets = Endian::Little.read_u32(&stub.bytes, gh.sh_offset as usize).unwrap();
            assert_eq!(nbuckets, 1);
        }

        // 4. SHT_GNU_versym without SHT_GNU_verdef -> omits both versioning sections, keeps VER_NDX_GLOBAL, drops VER_NDX_LOCAL
        {
            let mut b = SyntheticElfBuilder::new(Endian::Little, ET_DYN);
            let mut str_in = StringInterner::new();
            let off_global = str_in.intern(b"global_fn").unwrap();
            let off_local = str_in.intern(b"local_fn").unwrap();
            let text_idx = b.add_section(SyntheticSection {
                sh_type: 1,
                sh_flags: SHF_ALLOC | SHF_EXECINSTR,
                sh_addr: 0x1000,
                sh_link: 0,
                sh_info: 0,
                sh_addralign: 16,
                sh_entsize: 0,
                data: vec![0xc3; 16],
            });
            let dynstr_idx = b.add_section(SyntheticSection {
                sh_type: SHT_STRTAB,
                sh_flags: SHF_ALLOC,
                sh_addr: 0x1100,
                sh_link: 0,
                sh_info: 0,
                sh_addralign: 1,
                sh_entsize: 0,
                data: str_in.buf,
            });
            let mut dynsym_data = vec![0u8; SYM64_SIZE];
            let mut versym_data = vec![0u8; 2];
            push_sym64(
                &mut dynsym_data,
                Endian::Little,
                off_global,
                (STB_GLOBAL << 4) | STT_FUNC,
                STV_DEFAULT,
                text_idx,
                0x1000,
                8,
            );
            Endian::Little.push_u16(&mut versym_data, VER_NDX_GLOBAL);
            push_sym64(
                &mut dynsym_data,
                Endian::Little,
                off_local,
                (STB_GLOBAL << 4) | STT_FUNC,
                STV_DEFAULT,
                text_idx,
                0x1008,
                8,
            );
            Endian::Little.push_u16(&mut versym_data, VER_NDX_LOCAL);
            let dynsym_idx = b.add_section(SyntheticSection {
                sh_type: SHT_DYNSYM,
                sh_flags: SHF_ALLOC,
                sh_addr: 0x1200,
                sh_link: u32::from(dynstr_idx),
                sh_info: 1,
                sh_addralign: 8,
                sh_entsize: SYM64_SIZE as u64,
                data: dynsym_data,
            });
            b.add_section(SyntheticSection {
                sh_type: SHT_GNU_VERSYM,
                sh_flags: SHF_ALLOC,
                sh_addr: 0x1300,
                sh_link: u32::from(dynsym_idx),
                sh_info: 0,
                sh_addralign: 2,
                sh_entsize: 2,
                data: versym_data,
            });

            let stub = synthesize_elf64_stub(&b.build(), "libz.so").unwrap();
            assert_eq!(stub.exported_symbol_count, 1);
            let out_shdrs = read_shdrs(&stub.bytes, Endian::Little).unwrap();
            assert!(!out_shdrs.iter().any(|s| s.sh_type == SHT_GNU_VERSYM));
            assert!(!out_shdrs.iter().any(|s| s.sh_type == SHT_GNU_VERDEF));
        }

        // 5. SHN_XINDEX rejection
        {
            let mut b = SyntheticElfBuilder::new(Endian::Little, ET_DYN);
            let mut str_in = StringInterner::new();
            let off_x = str_in.intern(b"xindex_sym").unwrap();
            let dynstr_idx = b.add_section(SyntheticSection {
                sh_type: SHT_STRTAB,
                sh_flags: SHF_ALLOC,
                sh_addr: 0x100,
                sh_link: 0,
                sh_info: 0,
                sh_addralign: 1,
                sh_entsize: 0,
                data: str_in.buf,
            });
            let mut dynsym_data = vec![0u8; SYM64_SIZE];
            push_sym64(
                &mut dynsym_data,
                Endian::Little,
                off_x,
                (STB_GLOBAL << 4) | STT_FUNC,
                STV_DEFAULT,
                SHN_XINDEX,
                0,
                0,
            );
            b.add_section(SyntheticSection {
                sh_type: SHT_DYNSYM,
                sh_flags: SHF_ALLOC,
                sh_addr: 0x200,
                sh_link: u32::from(dynstr_idx),
                sh_info: 1,
                sh_addralign: 8,
                sh_entsize: SYM64_SIZE as u64,
                data: dynsym_data,
            });
            assert!(matches!(
                synthesize_elf64_stub(&b.build(), "libx.so"),
                Err(ElfStubError::Malformed(_))
            ));
        }

        // 6. Error inputs: non-ELF, ELF32, ET_EXEC, truncated, invalid fallback_soname
        assert!(synthesize_elf64_stub(b"not-an-elf", "libx.so").is_err());
        let mut elf32 = vec![0u8; 64];
        elf32[0..4].copy_from_slice(ELF_MAGIC);
        elf32[EI_CLASS] = 1;
        elf32[EI_DATA] = ELFDATA2LSB;
        assert!(synthesize_elf64_stub(&elf32, "libx.so").is_err());
        assert!(parse_elf64_pt_interp(&elf32).is_err());

        let exec = SyntheticElfBuilder::new(Endian::Little, ET_EXEC).build();
        assert!(synthesize_elf64_stub(&exec, "libx.so").is_err());
        assert!(synthesize_elf64_stub(&exec[..20], "libx.so").is_err());

        for bad in ["", ".", "..", "a/b", "a\0b"] {
            assert!(synthesize_elf64_stub(&exec, bad).is_err());
        }
    }

    #[test]
    fn synthesize_rejects_malformed_versioning_and_excessive_counts() {
        let make_base = |endian: Endian| {
            let mut b = SyntheticElfBuilder::new(endian, ET_DYN);
            let mut str_in = StringInterner::new();
            let off_sym = str_in.intern(b"ver_fn").unwrap();
            let off_ver = str_in.intern(b"LIBV_1.0").unwrap();
            let text_idx = b.add_section(SyntheticSection {
                sh_type: 1,
                sh_flags: SHF_ALLOC | SHF_EXECINSTR,
                sh_addr: 0x1000,
                sh_link: 0,
                sh_info: 0,
                sh_addralign: 16,
                sh_entsize: 0,
                data: vec![0xc3; 16],
            });
            let dynstr_idx = b.add_section(SyntheticSection {
                sh_type: SHT_STRTAB,
                sh_flags: SHF_ALLOC,
                sh_addr: 0x1100,
                sh_link: 0,
                sh_info: 0,
                sh_addralign: 1,
                sh_entsize: 0,
                data: str_in.buf,
            });
            (b, text_idx, dynstr_idx, off_sym, off_ver)
        };

        // 1. SHT_GNU_verdef with sh_info = u32::MAX -> Malformed without OOM/panic
        {
            let (mut b, text_idx, dynstr_idx, off_sym, off_ver) = make_base(Endian::Little);
            let mut dynsym_data = vec![0u8; SYM64_SIZE];
            push_sym64(
                &mut dynsym_data,
                Endian::Little,
                off_sym,
                (STB_GLOBAL << 4) | STT_FUNC,
                STV_DEFAULT,
                text_idx,
                0x1000,
                8,
            );
            let dynsym_idx = b.add_section(SyntheticSection {
                sh_type: SHT_DYNSYM,
                sh_flags: SHF_ALLOC,
                sh_addr: 0x1200,
                sh_link: u32::from(dynstr_idx),
                sh_info: 1,
                sh_addralign: 8,
                sh_entsize: SYM64_SIZE as u64,
                data: dynsym_data,
            });
            let mut versym_data = Vec::new();
            Endian::Little.push_u16(&mut versym_data, 0);
            Endian::Little.push_u16(&mut versym_data, 2);
            b.add_section(SyntheticSection {
                sh_type: SHT_GNU_VERSYM,
                sh_flags: SHF_ALLOC,
                sh_addr: 0x1300,
                sh_link: u32::from(dynsym_idx),
                sh_info: 0,
                sh_addralign: 2,
                sh_entsize: 2,
                data: versym_data,
            });
            let mut verdef_data = Vec::new();
            Endian::Little.push_u16(&mut verdef_data, VER_DEF_CURRENT);
            Endian::Little.push_u16(&mut verdef_data, 0);
            Endian::Little.push_u16(&mut verdef_data, 2);
            Endian::Little.push_u16(&mut verdef_data, 1);
            Endian::Little.push_u32(&mut verdef_data, elf_hash(b"LIBV_1.0"));
            Endian::Little.push_u32(&mut verdef_data, 20);
            Endian::Little.push_u32(&mut verdef_data, 0);
            Endian::Little.push_u32(&mut verdef_data, off_ver);
            Endian::Little.push_u32(&mut verdef_data, 0);
            b.add_section(SyntheticSection {
                sh_type: SHT_GNU_VERDEF,
                sh_flags: SHF_ALLOC,
                sh_addr: 0x1400,
                sh_link: u32::from(dynstr_idx),
                sh_info: u32::MAX,
                sh_addralign: 8,
                sh_entsize: 0,
                data: verdef_data,
            });
            assert!(matches!(
                synthesize_elf64_stub(&b.build(), "libv.so"),
                Err(ElfStubError::Malformed(_))
            ));
        }

        // 2. SHT_GNU_verdef with vd_next backward/wrapping offset and vda_next premature/wrapping chain
        for (vd_cnt, vd_next, vda_next, sh_info) in [
            // vd_next wrapping back to entry 0 (two's-complement -32)
            (1u16, 0xffff_ffe0u32, 0u32, 3u32),
            // vd_next == 0 while sh_info expects more entries
            (1u16, 0u32, 0u32, 2u32),
            // vda_next == 0 when vd_cnt == 2 (premature end of verdaux chain)
            (2u16, 0u32, 0u32, 1u32),
            // vda_next wrapping back (two's-complement -8) when vd_cnt == 2
            (2u16, 0u32, 0xffff_fff8u32, 1u32),
        ] {
            let (mut b, text_idx, dynstr_idx, off_sym, off_ver) = make_base(Endian::Little);
            let mut dynsym_data = vec![0u8; SYM64_SIZE];
            push_sym64(
                &mut dynsym_data,
                Endian::Little,
                off_sym,
                (STB_GLOBAL << 4) | STT_FUNC,
                STV_DEFAULT,
                text_idx,
                0x1000,
                8,
            );
            let dynsym_idx = b.add_section(SyntheticSection {
                sh_type: SHT_DYNSYM,
                sh_flags: SHF_ALLOC,
                sh_addr: 0x1200,
                sh_link: u32::from(dynstr_idx),
                sh_info: 1,
                sh_addralign: 8,
                sh_entsize: SYM64_SIZE as u64,
                data: dynsym_data,
            });
            let mut versym_data = Vec::new();
            Endian::Little.push_u16(&mut versym_data, 0);
            Endian::Little.push_u16(&mut versym_data, 2);
            b.add_section(SyntheticSection {
                sh_type: SHT_GNU_VERSYM,
                sh_flags: SHF_ALLOC,
                sh_addr: 0x1300,
                sh_link: u32::from(dynsym_idx),
                sh_info: 0,
                sh_addralign: 2,
                sh_entsize: 2,
                data: versym_data,
            });

            let mut verdef_data = Vec::new();
            // Entry 0 (offset 0, length 32)
            Endian::Little.push_u16(&mut verdef_data, VER_DEF_CURRENT);
            Endian::Little.push_u16(&mut verdef_data, 0);
            Endian::Little.push_u16(&mut verdef_data, 2);
            Endian::Little.push_u16(&mut verdef_data, vd_cnt);
            Endian::Little.push_u32(&mut verdef_data, elf_hash(b"LIBV_1.0"));
            Endian::Little.push_u32(&mut verdef_data, 20);
            Endian::Little.push_u32(&mut verdef_data, if sh_info == 3 { 32 } else { vd_next });
            Endian::Little.push_u32(&mut verdef_data, off_ver);
            Endian::Little.push_u32(&mut verdef_data, vda_next);
            verdef_data.extend_from_slice(&[0u8; 4]);
            // Entry 1 (offset 32) for the sh_info == 3 back-edge case
            if sh_info == 3 {
                Endian::Little.push_u16(&mut verdef_data, VER_DEF_CURRENT);
                Endian::Little.push_u16(&mut verdef_data, 0);
                Endian::Little.push_u16(&mut verdef_data, 3);
                Endian::Little.push_u16(&mut verdef_data, 1);
                Endian::Little.push_u32(&mut verdef_data, elf_hash(b"LIBV_1.0"));
                Endian::Little.push_u32(&mut verdef_data, 20);
                Endian::Little.push_u32(&mut verdef_data, vd_next);
                Endian::Little.push_u32(&mut verdef_data, off_ver);
                Endian::Little.push_u32(&mut verdef_data, 0);
                verdef_data.extend_from_slice(&[0u8; 4]);
            }
            b.add_section(SyntheticSection {
                sh_type: SHT_GNU_VERDEF,
                sh_flags: SHF_ALLOC,
                sh_addr: 0x1400,
                sh_link: u32::from(dynstr_idx),
                sh_info,
                sh_addralign: 8,
                sh_entsize: 0,
                data: verdef_data,
            });
            assert!(matches!(
                synthesize_elf64_stub(&b.build(), "libv.so"),
                Err(ElfStubError::Malformed(_))
            ));
        }

        // 3. SHT_GNU_versym referencing an unknown vd_ndx when verdef is present -> Malformed
        {
            let (mut b, text_idx, dynstr_idx, off_sym, off_ver) = make_base(Endian::Little);
            let mut dynsym_data = vec![0u8; SYM64_SIZE];
            push_sym64(
                &mut dynsym_data,
                Endian::Little,
                off_sym,
                (STB_GLOBAL << 4) | STT_FUNC,
                STV_DEFAULT,
                text_idx,
                0x1000,
                8,
            );
            let dynsym_idx = b.add_section(SyntheticSection {
                sh_type: SHT_DYNSYM,
                sh_flags: SHF_ALLOC,
                sh_addr: 0x1200,
                sh_link: u32::from(dynstr_idx),
                sh_info: 1,
                sh_addralign: 8,
                sh_entsize: SYM64_SIZE as u64,
                data: dynsym_data,
            });
            let mut versym_data = Vec::new();
            Endian::Little.push_u16(&mut versym_data, 0);
            Endian::Little.push_u16(&mut versym_data, 99); // unknown vd_ndx
            b.add_section(SyntheticSection {
                sh_type: SHT_GNU_VERSYM,
                sh_flags: SHF_ALLOC,
                sh_addr: 0x1300,
                sh_link: u32::from(dynsym_idx),
                sh_info: 0,
                sh_addralign: 2,
                sh_entsize: 2,
                data: versym_data,
            });
            let mut verdef_data = Vec::new();
            Endian::Little.push_u16(&mut verdef_data, VER_DEF_CURRENT);
            Endian::Little.push_u16(&mut verdef_data, 0);
            Endian::Little.push_u16(&mut verdef_data, 2);
            Endian::Little.push_u16(&mut verdef_data, 1);
            Endian::Little.push_u32(&mut verdef_data, elf_hash(b"LIBV_1.0"));
            Endian::Little.push_u32(&mut verdef_data, 20);
            Endian::Little.push_u32(&mut verdef_data, 0);
            Endian::Little.push_u32(&mut verdef_data, off_ver);
            Endian::Little.push_u32(&mut verdef_data, 0);
            verdef_data.extend_from_slice(&[0u8; 4]);
            b.add_section(SyntheticSection {
                sh_type: SHT_GNU_VERDEF,
                sh_flags: SHF_ALLOC,
                sh_addr: 0x1400,
                sh_link: u32::from(dynstr_idx),
                sh_info: 1,
                sh_addralign: 8,
                sh_entsize: 0,
                data: verdef_data,
            });
            assert!(matches!(
                synthesize_elf64_stub(&b.build(), "libv.so"),
                Err(ElfStubError::Malformed(_))
            ));
        }

        // 4. SHT_GNU_versym without SHT_GNU_verdef containing VERSYM_HIDDEN or non-VER_NDX_GLOBAL -> Malformed
        for bad_versym in [VERSYM_HIDDEN | VER_NDX_GLOBAL, 2u16] {
            let (mut b, text_idx, dynstr_idx, off_sym, _) = make_base(Endian::Little);
            let mut dynsym_data = vec![0u8; SYM64_SIZE];
            push_sym64(
                &mut dynsym_data,
                Endian::Little,
                off_sym,
                (STB_GLOBAL << 4) | STT_FUNC,
                STV_DEFAULT,
                text_idx,
                0x1000,
                8,
            );
            let dynsym_idx = b.add_section(SyntheticSection {
                sh_type: SHT_DYNSYM,
                sh_flags: SHF_ALLOC,
                sh_addr: 0x1200,
                sh_link: u32::from(dynstr_idx),
                sh_info: 1,
                sh_addralign: 8,
                sh_entsize: SYM64_SIZE as u64,
                data: dynsym_data,
            });
            let mut versym_data = Vec::new();
            Endian::Little.push_u16(&mut versym_data, 0);
            Endian::Little.push_u16(&mut versym_data, bad_versym);
            b.add_section(SyntheticSection {
                sh_type: SHT_GNU_VERSYM,
                sh_flags: SHF_ALLOC,
                sh_addr: 0x1300,
                sh_link: u32::from(dynsym_idx),
                sh_info: 0,
                sh_addralign: 2,
                sh_entsize: 2,
                data: versym_data,
            });
            assert!(matches!(
                synthesize_elf64_stub(&b.build(), "libv.so"),
                Err(ElfStubError::Malformed(_))
            ));
        }
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    fn cc_print_file_name(name: &str) -> Option<std::path::PathBuf> {
        let out = std::process::Command::new("cc")
            .arg(format!("-print-file-name={name}"))
            .env("LC_ALL", "C")
            .env("LANG", "C")
            .stdin(std::process::Stdio::null())
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if s == name || s.is_empty() {
            return None;
        }
        let p = std::path::PathBuf::from(&s);
        if p.is_absolute() && p.is_file() {
            Some(p)
        } else {
            None
        }
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    fn find_lld_binary() -> (std::path::PathBuf, bool) {
        if let Ok(vv) = std::process::Command::new("rustc").arg("-vV").output()
            && vv.status.success()
            && let Some((_, _, _, host_triple, _)) =
                crate::worker::toolchain::parse_rustc_vv(&String::from_utf8_lossy(&vv.stdout))
            && let Ok(sr) = std::process::Command::new("rustc")
                .args(["--print", "sysroot"])
                .output()
            && sr.status.success()
        {
            let sysroot = String::from_utf8_lossy(&sr.stdout).trim().to_string();
            let rust_lld = std::path::PathBuf::from(&sysroot)
                .join("lib")
                .join("rustlib")
                .join(&host_triple)
                .join("bin")
                .join("rust-lld");
            if rust_lld.is_file() {
                return (rust_lld, true);
            }
            let gcc_ld_lld = std::path::PathBuf::from(&sysroot)
                .join("lib")
                .join("rustlib")
                .join(&host_triple)
                .join("bin")
                .join("gcc-ld")
                .join("ld.lld");
            if gcc_ld_lld.is_file() {
                return (gcc_ld_lld, false);
            }
        }
        (std::path::PathBuf::from("ld.lld"), false)
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[test]
    fn parse_pt_interp_and_synthesize_real_libc_libm_and_link_with_lld() {
        let exe_bytes = std::fs::read(std::env::current_exe().expect("current_exe")).expect("read exe");
        let pt_interp = parse_elf64_pt_interp(&exe_bytes).expect("parse PT_INTERP");
        assert!(pt_interp.starts_with('/'), "pt_interp={pt_interp}");
        assert!(pt_interp.contains("ld-linux"), "pt_interp={pt_interp}");

        let libc_path = cc_print_file_name("libc.so.6").expect("libc.so.6");
        let libm_path = cc_print_file_name("libm.so.6").expect("libm.so.6");
        let libgcc_s_path = cc_print_file_name("libgcc_s.so.1").expect("libgcc_s.so.1");

        let libc_raw = std::fs::read(&libc_path).expect("read libc.so.6");
        let libm_raw = std::fs::read(&libm_path).expect("read libm.so.6");
        let libgcc_s_raw = std::fs::read(&libgcc_s_path).expect("read libgcc_s.so.1");

        let libc_stub = synthesize_elf64_stub(&libc_raw, "libc.so.6").expect("synthesize libc");
        let libm_stub = synthesize_elf64_stub(&libm_raw, "libm.so.6").expect("synthesize libm");
        let libgcc_s_stub =
            synthesize_elf64_stub(&libgcc_s_raw, "libgcc_s.so.1").expect("synthesize libgcc_s");

        assert!(
            libc_stub.bytes.len() * 4 < libc_raw.len(),
            "stub {} bytes >= 25% of libc {} bytes",
            libc_stub.bytes.len(),
            libc_raw.len()
        );
        assert_eq!(libc_stub.soname, "libc.so.6");
        assert!(libc_stub.exported_symbol_count > 1000);
        assert!(crate::elf::parse_dt_needed(&libc_stub.bytes)
            .unwrap()
            .is_empty());

        // Verify no SHN_UNDEF symbol exists in synthesized libc `.dynsym` (beyond index 0).
        let endian = validate_elf64_ehdr(&libc_stub.bytes).unwrap();
        let shdrs = read_shdrs(&libc_stub.bytes, endian).unwrap();
        let dynsym_shdr = shdrs.iter().find(|s| s.sh_type == SHT_DYNSYM).unwrap();
        let dynsym_bytes = slice_range(
            &libc_stub.bytes,
            dynsym_shdr.sh_offset,
            dynsym_shdr.sh_size,
            "stub dynsym",
        )
        .unwrap();
        assert!(dynsym_bytes[0..SYM64_SIZE].iter().all(|&b| b == 0));
        for i in 1..(dynsym_bytes.len() / SYM64_SIZE) {
            let st_shndx = endian.read_u16(dynsym_bytes, i * SYM64_SIZE + 6).unwrap();
            assert_ne!(st_shndx, SHN_UNDEF, "unexpected SHN_UNDEF at dynsym[{i}]");
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let libc_stub_path = dir.path().join("libc.so.6");
        let libm_stub_path = dir.path().join("libm.so.6");
        let libgcc_s_stub_path = dir.path().join("libgcc_s.so.1");
        std::fs::write(&libc_stub_path, &libc_stub.bytes).unwrap();
        std::fs::write(&libm_stub_path, &libm_stub.bytes).unwrap();
        std::fs::write(&libgcc_s_stub_path, &libgcc_s_stub.bytes).unwrap();

        let c_path = dir.path().join("test.c");
        std::fs::write(
            &c_path,
            r#"
#include <math.h>
#include <stdio.h>
extern char **environ;
int main(void) {
    volatile double x = 9.0;
    double r = sqrt(x);
    printf("ok:%d:%d\n", (int)r, environ != NULL ? 1 : 0);
    return 0;
}
"#,
        )
        .unwrap();

        let (lld_bin, needs_flavor_gnu) = find_lld_binary();
        let scrt1 = cc_print_file_name("Scrt1.o").expect("Scrt1.o");
        let crti = cc_print_file_name("crti.o").expect("crti.o");
        let crtn = cc_print_file_name("crtn.o").expect("crtn.o");
        let crtbegin_s = cc_print_file_name("crtbeginS.o").expect("crtbeginS.o");
        let crtend_s = cc_print_file_name("crtendS.o").expect("crtendS.o");
        let libc_nonshared = cc_print_file_name("libc_nonshared.a");
        let libgcc = cc_print_file_name("libgcc.a");

        // PIE compile + link + execute
        let pie_obj = dir.path().join("test_pie.o");
        let cc_pie = std::process::Command::new("cc")
            .args(["-c", "-fPIE", "-O2"])
            .arg(&c_path)
            .arg("-o")
            .arg(&pie_obj)
            .status()
            .expect("cc -fPIE");
        assert!(cc_pie.success());

        let pie_bin = dir.path().join("app_pie");
        let mut lld_cmd = std::process::Command::new(&lld_bin);
        if needs_flavor_gnu {
            lld_cmd.args(["-flavor", "gnu"]);
        }
        lld_cmd
            .arg("-pie")
            .arg(format!("--dynamic-linker={pt_interp}"))
            .arg(&scrt1)
            .arg(&crti)
            .arg(&crtbegin_s)
            .arg(&pie_obj)
            .arg(&libc_stub_path);
        if let Some(ref nonshared) = libc_nonshared {
            lld_cmd.arg(nonshared);
        }
        lld_cmd.arg(&libm_stub_path).arg(&libgcc_s_stub_path);
        if let Some(ref lgcc) = libgcc {
            lld_cmd.arg(lgcc);
        }
        lld_cmd.arg(&crtend_s).arg(&crtn).arg("-o").arg(&pie_bin);
        let lld_out = lld_cmd.output().expect("run lld PIE");
        assert!(
            lld_out.status.success(),
            "lld PIE failed: {}",
            String::from_utf8_lossy(&lld_out.stderr)
        );

        let run_pie = std::process::Command::new(&pie_bin)
            .output()
            .expect("exec pie_bin");
        assert!(run_pie.status.success());
        assert_eq!(String::from_utf8_lossy(&run_pie.stdout), "ok:3:1\n");

        // Non-PIE compile + link + execute (exercises R_*_COPY on `environ` and `isReadOnly`)
        if let (Some(crt1), Some(crtbegin), Some(crtend)) = (
            cc_print_file_name("crt1.o"),
            cc_print_file_name("crtbegin.o"),
            cc_print_file_name("crtend.o"),
        ) {
            let nopie_obj = dir.path().join("test_nopie.o");
            let cc_nopie = std::process::Command::new("cc")
                .args(["-c", "-fno-pie", "-O2"])
                .arg(&c_path)
                .arg("-o")
                .arg(&nopie_obj)
                .status()
                .expect("cc -fno-pie");
            assert!(cc_nopie.success());

            let nopie_bin = dir.path().join("app_nopie");
            let mut lld_cmd = std::process::Command::new(&lld_bin);
            if needs_flavor_gnu {
                lld_cmd.args(["-flavor", "gnu"]);
            }
            lld_cmd
                .arg(format!("--dynamic-linker={pt_interp}"))
                .arg(&crt1)
                .arg(&crti)
                .arg(&crtbegin)
                .arg(&nopie_obj)
                .arg(&libc_stub_path);
            if let Some(ref nonshared) = libc_nonshared {
                lld_cmd.arg(nonshared);
            }
            lld_cmd.arg(&libm_stub_path).arg(&libgcc_s_stub_path);
            if let Some(ref lgcc) = libgcc {
                lld_cmd.arg(lgcc);
            }
            lld_cmd.arg(&crtend).arg(&crtn).arg("-o").arg(&nopie_bin);
            let lld_out = lld_cmd.output().expect("run lld non-PIE");
            assert!(
                lld_out.status.success(),
                "lld non-PIE failed: {}",
                String::from_utf8_lossy(&lld_out.stderr)
            );

            let run_nopie = std::process::Command::new(&nopie_bin)
                .output()
                .expect("exec nopie_bin");
            assert!(run_nopie.status.success());
            assert_eq!(String::from_utf8_lossy(&run_nopie.stdout), "ok:3:1\n");
        }
    }
}
