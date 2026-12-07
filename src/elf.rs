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
}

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

/// Parses all `DT_NEEDED` library names from an ELF32 or ELF64 (little- or big-endian)
/// binary or shared object without external crates.
pub fn parse_dt_needed(data: &[u8]) -> Result<Vec<String>, ElfError> {
    if data.len() < 16 || !is_elf_bytes(data) {
        return Err(ElfError::InvalidHeader);
    }

    let ei_class = data[EI_CLASS];
    let ei_data = data[EI_DATA];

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
    if data.len() < min_ehdr {
        return Err(ElfError::InvalidHeader);
    }

    let (e_phoff, e_phentsize, e_phnum) = if is_64 {
        (
            endian.read_u64(data, 32)?,
            endian.read_u16(data, 54)? as usize,
            endian.read_u16(data, 56)? as usize,
        )
    } else {
        (
            u64::from(endian.read_u32(data, 28)?),
            endian.read_u16(data, 42)? as usize,
            endian.read_u16(data, 44)? as usize,
        )
    };

    // Relocatable objects (.o/.dwo) have e_phnum == 0 and e_phentsize == 0.
    if e_phnum == 0 {
        return Ok(Vec::new());
    }
    if e_phentsize < min_phdr {
        return Err(ElfError::OutOfBounds("e_phentsize smaller than Phdr"));
    }

    let ph_off = usize::try_from(e_phoff).map_err(|_| ElfError::OutOfBounds("e_phoff"))?;
    let ph_table_bytes = e_phnum
        .checked_mul(e_phentsize)
        .ok_or(ElfError::OutOfBounds("program header table size"))?;
    let ph_table_end = ph_off
        .checked_add(ph_table_bytes)
        .ok_or(ElfError::OutOfBounds("program header table end"))?;
    if ph_table_end > data.len() {
        return Err(ElfError::OutOfBounds("program header table"));
    }

    let mut loads = Vec::new();
    let mut dynamic_seg: Option<(u64, u64)> = None;

    for idx in 0..e_phnum {
        let entry_off = ph_off + idx * e_phentsize;
        let p_type = endian.read_u32(data, entry_off)?;
        // ELF64 Phdr has p_flags at offset 4 before p_offset (8); ELF32 has p_offset at 4 and p_flags at 24.
        let (p_offset, p_vaddr, p_filesz) = if is_64 {
            (
                endian.read_u64(data, entry_off + 8)?,
                endian.read_u64(data, entry_off + 16)?,
                endian.read_u64(data, entry_off + 32)?,
            )
        } else {
            (
                u64::from(endian.read_u32(data, entry_off + 4)?),
                u64::from(endian.read_u32(data, entry_off + 8)?),
                u64::from(endian.read_u32(data, entry_off + 16)?),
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

    let Some((dyn_off_u64, dyn_sz_u64)) = dynamic_seg else {
        return Ok(Vec::new());
    };

    let dyn_off = usize::try_from(dyn_off_u64).map_err(|_| ElfError::OutOfBounds("PT_DYNAMIC offset"))?;
    let dyn_sz = usize::try_from(dyn_sz_u64).map_err(|_| ElfError::OutOfBounds("PT_DYNAMIC size"))?;
    let dyn_end = dyn_off
        .checked_add(dyn_sz)
        .ok_or(ElfError::OutOfBounds("PT_DYNAMIC end"))?;
    if dyn_end > data.len() {
        return Err(ElfError::OutOfBounds("PT_DYNAMIC segment"));
    }

    let dyn_ent_size = if is_64 { 16usize } else { 8usize };
    let mut needed_offsets = Vec::new();
    let mut dt_strtab: Option<u64> = None;
    let mut dt_strsz: Option<u64> = None;

    let mut pos = dyn_off;
    while pos + dyn_ent_size <= dyn_end {
        let (d_tag, d_val) = if is_64 {
            (endian.read_i64(data, pos)?, endian.read_u64(data, pos + 8)?)
        } else {
            (
                i64::from(endian.read_i32(data, pos)?),
                u64::from(endian.read_u32(data, pos + 4)?),
            )
        };
        if d_tag == DT_NULL {
            break;
        }
        match d_tag {
            DT_NEEDED => needed_offsets.push(d_val),
            DT_STRTAB => dt_strtab = Some(d_val),
            DT_STRSZ => dt_strsz = Some(d_val),
            _ => {}
        }
        pos += dyn_ent_size;
    }

    if needed_offsets.is_empty() {
        return Ok(Vec::new());
    }

    let strtab_vaddr = dt_strtab.ok_or(ElfError::MalformedStrtab)?;
    let strtab_off = map_vaddr_to_offset(&loads, strtab_vaddr, data.len())?;

    let strtab_end = match dt_strsz {
        Some(sz) => usize::try_from(sz)
            .ok()
            .and_then(|s| strtab_off.checked_add(s))
            .map(|end| end.min(data.len()))
            .unwrap_or(data.len()),
        None => data.len(),
    };

    let mut needed = Vec::with_capacity(needed_offsets.len());
    for name_off in needed_offsets {
        let rel = usize::try_from(name_off).map_err(|_| ElfError::MalformedStrtab)?;
        let start = strtab_off
            .checked_add(rel)
            .ok_or(ElfError::MalformedStrtab)?;
        if start >= strtab_end {
            return Err(ElfError::MalformedStrtab);
        }
        let tail = &data[start..strtab_end];
        let nul_pos = tail
            .iter()
            .position(|&b| b == 0)
            .ok_or(ElfError::MalformedStrtab)?;
        let name = std::str::from_utf8(&tail[..nul_pos]).map_err(|_| ElfError::MalformedStrtab)?;
        needed.push(name.to_string());
    }

    Ok(needed)
}

fn map_vaddr_to_offset(loads: &[PtLoad], vaddr: u64, data_len: usize) -> Result<usize, ElfError> {
    for load in loads {
        if let Some(delta) = vaddr.checked_sub(load.p_vaddr)
            && delta < load.p_filesz
        {
            let file_off_u64 = load
                .p_offset
                .checked_add(delta)
                .ok_or(ElfError::OutOfBounds("DT_STRTAB file offset overflow"))?;
            let file_off = usize::try_from(file_off_u64)
                .map_err(|_| ElfError::OutOfBounds("DT_STRTAB file offset"))?;
            if file_off >= data_len {
                return Err(ElfError::OutOfBounds("DT_STRTAB past end of file"));
            }
            return Ok(file_off);
        }
    }

    // Fallback: treat DT_STRTAB as a direct file offset only when no PT_LOAD contains it.
    let direct_off = usize::try_from(vaddr).map_err(|_| ElfError::MalformedStrtab)?;
    if direct_off < data_len {
        Ok(direct_off)
    } else {
        Err(ElfError::MalformedStrtab)
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn put_u16(buf: &mut [u8], off: usize, v: u16, endian: Endian) {
        let b = match endian {
            Endian::Little => v.to_le_bytes(),
            Endian::Big => v.to_be_bytes(),
        };
        buf[off..off + 2].copy_from_slice(&b);
    }

    fn put_u32(buf: &mut [u8], off: usize, v: u32, endian: Endian) {
        let b = match endian {
            Endian::Little => v.to_le_bytes(),
            Endian::Big => v.to_be_bytes(),
        };
        buf[off..off + 4].copy_from_slice(&b);
    }

    fn put_u64(buf: &mut [u8], off: usize, v: u64, endian: Endian) {
        let b = match endian {
            Endian::Little => v.to_le_bytes(),
            Endian::Big => v.to_be_bytes(),
        };
        buf[off..off + 8].copy_from_slice(&b);
    }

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
}
