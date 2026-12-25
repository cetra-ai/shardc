use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use anyhow::Context;
use tempfile::{NamedTempFile, TempDir};

pub use crate::action_key::BitcodeCodeGenSpec;
pub use crate::cli::INTERNAL_BITCODE_COMPILE_SUBCOMMAND;
pub const MAX_BITCODE_INPUT_BYTES: usize = 512 * 1024 * 1024;
pub const MAX_BITCODE_SPEC_BYTES: usize = 64 * 1024;
pub const MAX_BITCODE_OBJECT_BYTES: usize = 1024 * 1024 * 1024; // 1 GiB
pub const MAX_WATCHED_BITCODE_CGUS: usize = 512;
const MAX_AR_STDERR_BYTES: usize = 16 * 1024;

pub const BITCODE_INLINE_MAX_COMPRESSED_BYTES: usize = 512 * 1024;
pub const BITCODE_INLINE_MAX_RAW_BYTES: usize = 16 * 1024 * 1024;
pub const LLVM_BITCODE_MAGIC: [u8; 4] = [0x42, 0x43, 0xc0, 0xde]; // "BC\xc0\xde"
pub const LLVM_BITCODE_WRAPPER_MAGIC: [u8; 4] = [0xde, 0xc0, 0x17, 0x0b]; // Darwin 0x0B17C0DE wrapper
pub const BITCODE_ZSTD_LEVEL: i32 = 1;

const ELF_MAGIC: &[u8; 4] = b"\x7fELF";
const EI_CLASS: usize = 4;
const EI_DATA: usize = 5;
const ELFCLASS32: u8 = 1;
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const ELFDATA2MSB: u8 = 2;
const SHT_PROGBITS: u32 = 1;
const SHT_NOBITS: u32 = 8;
const SHF_COMPRESSED: u64 = 0x800;
const SHF_EXCLUDE: u64 = 0x8000_0000;
const MAX_ELF_SHENTSIZE: usize = 4096;
const MAX_ELF_SHNUM: usize = 1_048_576;
const MAX_ELF_SECTION_TABLE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_ELF_SHSTRTAB_BYTES: u64 = 64 * 1024 * 1024;
const LLVM_LTO_NAME: &[u8] = b".llvm.lto";
const LLVM_BC_PADDED: &[u8; 10] = b".llvmbc\0\0\0";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlvmLibProbe {
    pub llvm_lib_path: PathBuf,
    pub llvm_targets: Vec<String>,
}

/// Returns true iff `bytes` begins with raw LLVM bitcode magic (`42 43 c0 de`) or a
/// Darwin/LLVM bitcode wrapper (`de c0 17 0b` with `42 43 c0 de` at its header offset).
pub fn is_llvm_bitcode_bytes(bytes: &[u8]) -> bool {
    if bytes.starts_with(&LLVM_BITCODE_MAGIC) {
        return true;
    }
    if bytes.len() >= 24 && bytes.starts_with(&LLVM_BITCODE_WRAPPER_MAGIC) {
        let offset = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
        return offset >= 20
            && offset
                .checked_add(4)
                .and_then(|end| bytes.get(offset..end))
                .is_some_and(|magic| magic == LLVM_BITCODE_MAGIC);
    }
    false
}

/// Streaming O(1)-RAM check for raw LLVM bitcode (`42 43 c0 de`) or a Darwin/LLVM bitcode
/// wrapper (`de c0 17 0b` with `42 43 c0 de` at its header offset) within `start_offset..start_offset + len`.
pub fn is_llvm_bitcode_reader<R: std::io::Read + std::io::Seek>(
    reader: &mut R,
    start_offset: u64,
    len: u64,
) -> std::io::Result<bool> {
    if len < 4 {
        return Ok(false);
    }
    reader.seek(std::io::SeekFrom::Start(start_offset))?;
    let mut magic = [0u8; 4];
    reader.read_exact(&mut magic)?;
    if magic == LLVM_BITCODE_MAGIC {
        return Ok(true);
    }
    if len >= 24 && magic == LLVM_BITCODE_WRAPPER_MAGIC {
        let Some(offset_pos) = start_offset.checked_add(8) else {
            return Ok(false);
        };
        reader.seek(std::io::SeekFrom::Start(offset_pos))?;
        let mut off_bytes = [0u8; 4];
        reader.read_exact(&mut off_bytes)?;
        let offset = u32::from_le_bytes(off_bytes) as u64;
        if offset < 20 || !offset.checked_add(4).is_some_and(|end| end <= len) {
            return Ok(false);
        }
        let Some(target) = start_offset.checked_add(offset) else {
            return Ok(false);
        };
        reader.seek(std::io::SeekFrom::Start(target))?;
        let mut inner_magic = [0u8; 4];
        reader.read_exact(&mut inner_magic)?;
        return Ok(inner_magic == LLVM_BITCODE_MAGIC);
    }
    Ok(false)
}

/// Validates a bitcode CGU identifier stem (`1..=MAX_BITCODE_CGU_ID_BYTES`, not `.` or `..`,
/// and free of path separators, NUL, and control characters).
pub fn validate_bitcode_cgu_id(cgu_id: &str) -> bool {
    !cgu_id.is_empty()
        && cgu_id.len() <= crate::guest_proto::MAX_BITCODE_CGU_ID_BYTES
        && cgu_id != "."
        && cgu_id != ".."
        && !cgu_id
            .chars()
            .any(|c| matches!(c, '/' | '\\' | '\0') || c.is_control())
}

/// Validates a compiled bitcode object buffer for `target_triple`:
/// - `Some(t)` where `is_darwin_target(t) || t.ends_with("-windows-msvc")`: delegates to
///   `crate::worker::clang::is_valid_object_for_target(bytes, t)` (ARM64 Mach-O `MH_OBJECT` or
///   x86_64 COFF relocatable object).
/// - `Some(_)` (non-Darwin, non-MSVC): delegates to `crate::elf::is_elf_bytes(bytes)`.
/// - `None` (peer `CompileBitcodeCgu` worker without full triple):
///   `crate::elf::is_elf_bytes(bytes) || crate::worker::clang::is_valid_object_for_target(bytes, "aarch64-apple-darwin") || crate::worker::clang::is_valid_object_for_target(bytes, "x86_64-pc-windows-msvc")`.
pub fn is_valid_bitcode_object_bytes(bytes: &[u8], target_triple: Option<&str>) -> bool {
    match target_triple {
        Some(t)
            if crate::worker::toolchain::is_darwin_target(t)
                || t.ends_with("-windows-msvc") =>
        {
            crate::worker::clang::is_valid_object_for_target(bytes, t)
        }
        Some(_) => crate::elf::is_elf_bytes(bytes),
        None => {
            crate::elf::is_elf_bytes(bytes)
                || crate::worker::clang::is_valid_object_for_target(bytes, "aarch64-apple-darwin")
                || crate::worker::clang::is_valid_object_for_target(
                    bytes,
                    "x86_64-pc-windows-msvc",
                )
        }
    }
}

/// Compresses a non-empty `.bc` or `.o` payload at `BITCODE_ZSTD_LEVEL` (`1`).
/// Rejects empty (`0`-byte) payloads with an error so `zstd_inline.is_empty()` unambiguously means "in CAS".
/// Short-circuits `Ok(None)` when `raw.len() > BITCODE_INLINE_MAX_RAW_BYTES` before running zstd.
/// Returns `Ok(Some(zstd_bytes))` iff `zstd_bytes.len() <= BITCODE_INLINE_MAX_COMPRESSED_BYTES`;
/// otherwise `Ok(None)` (caller uses CAS).
pub fn compress_bitcode_inline(raw: &[u8]) -> anyhow::Result<Option<Vec<u8>>> {
    anyhow::ensure!(
        !raw.is_empty(),
        "cannot compress empty bitcode/object payload for inline transport"
    );
    if raw.len() > BITCODE_INLINE_MAX_RAW_BYTES {
        return Ok(None);
    }
    let compressed = zstd::bulk::compress(raw, BITCODE_ZSTD_LEVEL)
        .context("zstd compress failed for inline bitcode/object payload")?;
    if compressed.len() <= BITCODE_INLINE_MAX_COMPRESSED_BYTES {
        Ok(Some(compressed))
    } else {
        Ok(None)
    }
}

/// Maximum permitted compressed wire size for an inline zstd bitcode/object
/// payload of `raw_len` bytes (prevents skippable-frame wire bloat while
/// accommodating incompressible zstd frame overhead up to `BITCODE_INLINE_MAX_COMPRESSED_BYTES`).
pub fn bitcode_inline_max_wire_bytes(raw_len: usize) -> usize {
    raw_len
        .saturating_add(raw_len >> 8)
        .saturating_add(128)
        .min(BITCODE_INLINE_MAX_COMPRESSED_BYTES)
}

/// Decompresses an inline zstd-compressed `.bc` or `.o` payload (`0 < raw_len <= BITCODE_INLINE_MAX_RAW_BYTES`,
/// `0 < zstd_data.len() <= bitcode_inline_max_wire_bytes(raw_len)`) via `zstd::bulk::decompress`,
/// verifying exact output length == `raw_len`.
/// (Does NOT use `crate::cas::decompress_chunk`, which rejects payloads > 1 MiB `CHUNK_SIZE_BYTES`!)
pub fn decompress_bitcode_inline(zstd_data: &[u8], raw_len: usize) -> anyhow::Result<Vec<u8>> {
    anyhow::ensure!(
        raw_len > 0 && raw_len <= BITCODE_INLINE_MAX_RAW_BYTES,
        "invalid inline bitcode raw_len {raw_len} (must be 1..={BITCODE_INLINE_MAX_RAW_BYTES})"
    );
    let max_wire = bitcode_inline_max_wire_bytes(raw_len);
    anyhow::ensure!(
        !zstd_data.is_empty() && zstd_data.len() <= max_wire,
        "invalid inline bitcode compressed size {} (must be 1..={max_wire} for raw_len={raw_len})",
        zstd_data.len()
    );
    let out = zstd::bulk::decompress(zstd_data, raw_len)
        .context("zstd decompress failed for inline bitcode/object payload")?;
    anyhow::ensure!(
        out.len() == raw_len,
        "decompressed inline payload length {} != expected {raw_len}",
        out.len()
    );
    Ok(out)
}

/// Extracts and normalizes the canonical LLVM target arch from a Rust target triple.
pub fn target_arch_from_triple(triple: &str) -> &str {
    let arch = triple.split('-').next().unwrap_or(triple);
    if arch.starts_with("x86_64") {
        "x86_64"
    } else if matches!(arch, "i386" | "i586" | "i686" | "x86") {
        "x86"
    } else if arch.starts_with("aarch64") {
        "aarch64"
    } else if arch.starts_with("arm") || arch.starts_with("thumb") {
        "arm"
    } else if arch.starts_with("riscv64") {
        "riscv64"
    } else if arch.starts_with("riscv32") {
        "riscv32"
    } else if arch.starts_with("wasm32") {
        "wasm32"
    } else if arch.starts_with("wasm64") {
        "wasm64"
    } else {
        arch
    }
}

#[derive(Clone, Copy)]
enum ElfEndian {
    Little,
    Big,
}

impl ElfEndian {
    fn read_u16(self, data: &[u8], off: usize) -> anyhow::Result<u16> {
        let slice = data
            .get(off..off + 2)
            .ok_or_else(|| anyhow::anyhow!("ELF truncated reading u16 at {off}"))?;
        let arr: [u8; 2] = slice.try_into()?;
        Ok(match self {
            Self::Little => u16::from_le_bytes(arr),
            Self::Big => u16::from_be_bytes(arr),
        })
    }

    fn read_u32(self, data: &[u8], off: usize) -> anyhow::Result<u32> {
        let slice = data
            .get(off..off + 4)
            .ok_or_else(|| anyhow::anyhow!("ELF truncated reading u32 at {off}"))?;
        let arr: [u8; 4] = slice.try_into()?;
        Ok(match self {
            Self::Little => u32::from_le_bytes(arr),
            Self::Big => u32::from_be_bytes(arr),
        })
    }

    fn read_u64(self, data: &[u8], off: usize) -> anyhow::Result<u64> {
        let slice = data
            .get(off..off + 8)
            .ok_or_else(|| anyhow::anyhow!("ELF truncated reading u64 at {off}"))?;
        let arr: [u8; 8] = slice.try_into()?;
        Ok(match self {
            Self::Little => u64::from_le_bytes(arr),
            Self::Big => u64::from_be_bytes(arr),
        })
    }

    fn write_u32(self, data: &mut [u8], off: usize, val: u32) -> anyhow::Result<()> {
        let slice = data
            .get_mut(off..off + 4)
            .ok_or_else(|| anyhow::anyhow!("ELF truncated writing u32 at {off}"))?;
        let bytes = match self {
            Self::Little => val.to_le_bytes(),
            Self::Big => val.to_be_bytes(),
        };
        slice.copy_from_slice(&bytes);
        Ok(())
    }

    fn write_u64(self, data: &mut [u8], off: usize, val: u64) -> anyhow::Result<()> {
        let slice = data
            .get_mut(off..off + 8)
            .ok_or_else(|| anyhow::anyhow!("ELF truncated writing u64 at {off}"))?;
        let bytes = match self {
            Self::Little => val.to_le_bytes(),
            Self::Big => val.to_be_bytes(),
        };
        slice.copy_from_slice(&bytes);
        Ok(())
    }
}

fn read_strtab_cstr_end(strtab: &[u8], name_off: usize) -> anyhow::Result<usize> {
    let tail = strtab
        .get(name_off..)
        .ok_or_else(|| anyhow::anyhow!("ELF sh_name offset {name_off} out of .shstrtab bounds"))?;
    let rel_nul = tail
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| anyhow::anyhow!("unterminated ELF section name at offset {name_off}"))?;
    Ok(name_off + rel_nul)
}

/// In-memory ELF64 / ELF32 section rewrite: finds `.llvm.lto` in `.shstrtab`, rewrites it in place
/// to `.llvmbc`, and sets `sh_type = SHT_PROGBITS (1)`, `sh_flags |= SHF_EXCLUDE (0x8000_0000)`,
/// `sh_addralign = 1`. Returns `Ok(true)` if rewritten, `Ok(false)` if `.llvm.lto` was absent.
pub fn rename_llvm_lto_to_llvmbc(obj_bytes: &mut [u8]) -> anyhow::Result<bool> {
    anyhow::ensure!(
        obj_bytes.len() >= 16 && obj_bytes.starts_with(ELF_MAGIC),
        "invalid ELF magic or truncated header"
    );
    let ei_class = obj_bytes[EI_CLASS];
    let ei_data = obj_bytes[EI_DATA];
    let is_64 = match ei_class {
        ELFCLASS32 => false,
        ELFCLASS64 => true,
        _ => anyhow::bail!("unsupported ELF class {ei_class}"),
    };
    let endian = match ei_data {
        ELFDATA2LSB => ElfEndian::Little,
        ELFDATA2MSB => ElfEndian::Big,
        _ => anyhow::bail!("unsupported ELF endianness {ei_data}"),
    };

    let (min_ehdr, min_shdr) = if is_64 { (64usize, 64usize) } else { (52usize, 40usize) };
    anyhow::ensure!(obj_bytes.len() >= min_ehdr, "truncated ELF header");

    let (e_shoff, e_shentsize, e_shnum, e_shstrndx) = if is_64 {
        (
            endian.read_u64(obj_bytes, 40)?,
            endian.read_u16(obj_bytes, 58)? as usize,
            endian.read_u16(obj_bytes, 60)?,
            endian.read_u16(obj_bytes, 62)?,
        )
    } else {
        (
            u64::from(endian.read_u32(obj_bytes, 32)?),
            endian.read_u16(obj_bytes, 46)? as usize,
            endian.read_u16(obj_bytes, 48)?,
            endian.read_u16(obj_bytes, 50)?,
        )
    };

    if e_shoff == 0 {
        return Ok(false);
    }
    anyhow::ensure!(
        e_shentsize >= min_shdr,
        "ELF e_shentsize {e_shentsize} smaller than minimum {min_shdr}"
    );
    let shoff = usize::try_from(e_shoff).context("ELF e_shoff overflows usize")?;

    let (shnum, shstrndx) = if e_shnum == 0 || e_shstrndx == 0xffff {
        let sh0_end = shoff
            .checked_add(e_shentsize)
            .ok_or_else(|| anyhow::anyhow!("ELF section 0 header offset overflow"))?;
        anyhow::ensure!(
            sh0_end <= obj_bytes.len(),
            "ELF section 0 header out of bounds"
        );
        let sh0_size = if is_64 {
            endian.read_u64(obj_bytes, shoff + 32)?
        } else {
            u64::from(endian.read_u32(obj_bytes, shoff + 20)?)
        };
        let sh0_link = if is_64 {
            endian.read_u32(obj_bytes, shoff + 40)?
        } else {
            endian.read_u32(obj_bytes, shoff + 24)?
        };
        let resolved_shnum = if e_shnum == 0 {
            usize::try_from(sh0_size).context("ELF sh0.sh_size overflows usize")?
        } else {
            usize::from(e_shnum)
        };
        let resolved_shstrndx = if e_shstrndx == 0xffff {
            usize::try_from(sh0_link).context("ELF sh0.sh_link overflows usize")?
        } else {
            usize::from(e_shstrndx)
        };
        (resolved_shnum, resolved_shstrndx)
    } else {
        (usize::from(e_shnum), usize::from(e_shstrndx))
    };

    if shnum == 0 || shstrndx == 0 {
        return Ok(false);
    }
    anyhow::ensure!(
        shstrndx < shnum,
        "ELF shstrndx {shstrndx} >= shnum {shnum}"
    );

    let sh_table_bytes = shnum
        .checked_mul(e_shentsize)
        .ok_or_else(|| anyhow::anyhow!("ELF section header table size overflow"))?;
    let sh_table_end = shoff
        .checked_add(sh_table_bytes)
        .ok_or_else(|| anyhow::anyhow!("ELF section header table end overflow"))?;
    anyhow::ensure!(
        sh_table_end <= obj_bytes.len(),
        "ELF section header table out of bounds"
    );

    let strtab_hdr_off = shoff + shstrndx * e_shentsize;
    let (strtab_off_u64, strtab_size_u64) = if is_64 {
        (
            endian.read_u64(obj_bytes, strtab_hdr_off + 24)?,
            endian.read_u64(obj_bytes, strtab_hdr_off + 32)?,
        )
    } else {
        (
            u64::from(endian.read_u32(obj_bytes, strtab_hdr_off + 16)?),
            u64::from(endian.read_u32(obj_bytes, strtab_hdr_off + 20)?),
        )
    };
    let strtab_off = usize::try_from(strtab_off_u64).context("ELF .shstrtab offset overflows usize")?;
    let strtab_size = usize::try_from(strtab_size_u64).context("ELF .shstrtab size overflows usize")?;
    let strtab_end = strtab_off
        .checked_add(strtab_size)
        .ok_or_else(|| anyhow::anyhow!("ELF .shstrtab end overflow"))?;
    anyhow::ensure!(
        strtab_end <= obj_bytes.len(),
        "ELF .shstrtab section out of bounds"
    );

    let strtab = &obj_bytes[strtab_off..strtab_end];
    let mut found: Option<(usize, usize)> = None;
    for idx in 1..shnum {
        let hdr_off = shoff + idx * e_shentsize;
        let name_off = endian.read_u32(obj_bytes, hdr_off)? as usize;
        let nul_pos = read_strtab_cstr_end(strtab, name_off)?;
        if &strtab[name_off..nul_pos] == LLVM_LTO_NAME {
            found = Some((idx, name_off));
            break;
        }
    }

    let Some((target_idx, name_off)) = found else {
        return Ok(false);
    };

    // Guard against tail-merged strings overlapping the 10-byte ".llvm.lto\0" span.
    let target_span_end = name_off + LLVM_BC_PADDED.len();
    for idx in 0..shnum {
        if idx == target_idx {
            continue;
        }
        let hdr_off = shoff + idx * e_shentsize;
        let other_off = endian.read_u32(obj_bytes, hdr_off)? as usize;
        let other_nul = read_strtab_cstr_end(strtab, other_off)?;
        if other_off < target_span_end && other_nul >= name_off {
            anyhow::bail!("cannot rename tail-merged .llvm.lto section in place");
        }
    }

    let abs_name_start = strtab_off + name_off;
    obj_bytes[abs_name_start..abs_name_start + LLVM_BC_PADDED.len()]
        .copy_from_slice(LLVM_BC_PADDED);

    let target_hdr_off = shoff + target_idx * e_shentsize;
    endian.write_u32(obj_bytes, target_hdr_off + 4, SHT_PROGBITS)?;
    if is_64 {
        let flags = endian.read_u64(obj_bytes, target_hdr_off + 8)?;
        endian.write_u64(obj_bytes, target_hdr_off + 8, flags | SHF_EXCLUDE)?;
        endian.write_u64(obj_bytes, target_hdr_off + 48, 1)?;
    } else {
        let flags = endian.read_u32(obj_bytes, target_hdr_off + 8)?;
        endian.write_u32(
            obj_bytes,
            target_hdr_off + 8,
            flags | (SHF_EXCLUDE as u32),
        )?;
        endian.write_u32(obj_bytes, target_hdr_off + 32, 1)?;
    }

    Ok(true)
}

/// Locates a named section (e.g. `b".llvmbc"`) inside an ELF32/ELF64 relocatable object
/// spanning `[obj_offset .. obj_offset + obj_len)` in `reader` without loading the full object.
/// Handles little/big-endian, `SHN_XINDEX` (`e_shnum == 0`, `e_shstrndx == 0xffff`), bounds caps
/// (`e_shentsize <= 4096`, `shnum <= 65_536`, `.shstrtab <= 16 MiB`), streams section headers
/// sequentially into a single reusable `e_shentsize`-byte buffer (true O(1) section-header RAM),
/// validates `.shstrtab` (`sh_type != SHT_NOBITS`, `sh_flags & SHF_COMPRESSED == 0`, checked OOB
/// via `checked_add`, `<= 16 MiB`), checks `SHF_COMPRESSED` (`0x800`) BEFORE skipping `sh_size == 0`,
/// skips `SHT_NOBITS` / 0-size non-compressed sections, and fails closed (`Err`) on `SHF_COMPRESSED`,
/// duplicate matching sections, or any OOB / integer-overflow spans (`checked_add` everywhere).
/// Returns `Ok(Some((rel_section_offset, section_len)))` or `Ok(None)` if absent.
pub fn find_elf_section_span_reader<R: std::io::Read + std::io::Seek>(
    reader: &mut R,
    obj_offset: u64,
    obj_len: u64,
    section_name: &[u8],
) -> anyhow::Result<Option<(u64, u64)>> {
    use std::io::SeekFrom;

    let _obj_end = obj_offset
        .checked_add(obj_len)
        .ok_or_else(|| anyhow::anyhow!("ELF object span overflow"))?;
    anyhow::ensure!(obj_len >= 16, "invalid ELF magic or truncated header");

    let mut ident = [0u8; 16];
    reader.seek(SeekFrom::Start(obj_offset))?;
    reader.read_exact(&mut ident)?;
    anyhow::ensure!(&ident[..4] == ELF_MAGIC, "invalid ELF magic");

    let is_64 = match ident[EI_CLASS] {
        ELFCLASS32 => false,
        ELFCLASS64 => true,
        other => anyhow::bail!("unsupported ELF class {other}"),
    };
    let endian = match ident[EI_DATA] {
        ELFDATA2LSB => ElfEndian::Little,
        ELFDATA2MSB => ElfEndian::Big,
        other => anyhow::bail!("unsupported ELF endianness {other}"),
    };

    let (min_ehdr, min_shdr) = if is_64 { (64usize, 64usize) } else { (52usize, 40usize) };
    anyhow::ensure!(obj_len >= min_ehdr as u64, "truncated ELF header");

    let mut ehdr = [0u8; 64];
    ehdr[..16].copy_from_slice(&ident);
    reader.read_exact(&mut ehdr[16..min_ehdr])?;

    let (e_shoff, e_shentsize, e_shnum, e_shstrndx) = if is_64 {
        (
            endian.read_u64(&ehdr, 40)?,
            endian.read_u16(&ehdr, 58)? as usize,
            endian.read_u16(&ehdr, 60)?,
            endian.read_u16(&ehdr, 62)?,
        )
    } else {
        (
            u64::from(endian.read_u32(&ehdr, 32)?),
            endian.read_u16(&ehdr, 46)? as usize,
            endian.read_u16(&ehdr, 48)?,
            endian.read_u16(&ehdr, 50)?,
        )
    };

    if e_shoff == 0 {
        return Ok(None);
    }
    anyhow::ensure!(
        e_shentsize >= min_shdr && e_shentsize <= MAX_ELF_SHENTSIZE,
        "ELF e_shentsize {e_shentsize} outside {min_shdr}..={MAX_ELF_SHENTSIZE}"
    );

    let mut shdr_buf = vec![0u8; e_shentsize];

    let (shnum, shstrndx) = if e_shnum == 0 || e_shstrndx == 0xffff {
        let sh0_end = e_shoff
            .checked_add(e_shentsize as u64)
            .ok_or_else(|| anyhow::anyhow!("ELF section 0 header offset overflow"))?;
        anyhow::ensure!(sh0_end <= obj_len, "ELF section 0 header out of bounds");
        let abs_sh0_off = obj_offset
            .checked_add(e_shoff)
            .ok_or_else(|| anyhow::anyhow!("ELF section 0 absolute offset overflow"))?;
        reader.seek(SeekFrom::Start(abs_sh0_off))?;
        reader.read_exact(&mut shdr_buf)?;
        let (sh0_size, sh0_link) = if is_64 {
            (
                endian.read_u64(&shdr_buf, 32)?,
                endian.read_u32(&shdr_buf, 40)?,
            )
        } else {
            (
                u64::from(endian.read_u32(&shdr_buf, 20)?),
                endian.read_u32(&shdr_buf, 24)?,
            )
        };
        let resolved_shnum = if e_shnum == 0 {
            usize::try_from(sh0_size).context("ELF sh0.sh_size overflows usize")?
        } else {
            usize::from(e_shnum)
        };
        let resolved_shstrndx = if e_shstrndx == 0xffff {
            usize::try_from(sh0_link).context("ELF sh0.sh_link overflows usize")?
        } else {
            usize::from(e_shstrndx)
        };
        (resolved_shnum, resolved_shstrndx)
    } else {
        (usize::from(e_shnum), usize::from(e_shstrndx))
    };

    anyhow::ensure!(
        shnum <= MAX_ELF_SHNUM,
        "ELF shnum {shnum} exceeds max {MAX_ELF_SHNUM}"
    );
    if shnum == 0 || shstrndx == 0 {
        return Ok(None);
    }
    anyhow::ensure!(
        shstrndx < shnum,
        "ELF shstrndx {shstrndx} >= shnum {shnum}"
    );

    let sh_table_bytes = (shnum as u64)
        .checked_mul(e_shentsize as u64)
        .ok_or_else(|| anyhow::anyhow!("ELF section header table size overflow"))?;
    anyhow::ensure!(
        sh_table_bytes <= MAX_ELF_SECTION_TABLE_BYTES,
        "ELF section header table size {sh_table_bytes} exceeds max {MAX_ELF_SECTION_TABLE_BYTES}"
    );
    let sh_table_end = e_shoff
        .checked_add(sh_table_bytes)
        .ok_or_else(|| anyhow::anyhow!("ELF section header table end overflow"))?;
    anyhow::ensure!(
        sh_table_end <= obj_len,
        "ELF section header table out of bounds"
    );
    let _abs_sh_table_end = obj_offset
        .checked_add(sh_table_end)
        .ok_or_else(|| anyhow::anyhow!("ELF section header table absolute end overflow"))?;

    let strtab_hdr_rel = (shstrndx as u64)
        .checked_mul(e_shentsize as u64)
        .and_then(|off| e_shoff.checked_add(off))
        .ok_or_else(|| anyhow::anyhow!("ELF .shstrtab header offset overflow"))?;
    let strtab_hdr_abs = obj_offset
        .checked_add(strtab_hdr_rel)
        .ok_or_else(|| anyhow::anyhow!("ELF .shstrtab header absolute offset overflow"))?;
    reader.seek(SeekFrom::Start(strtab_hdr_abs))?;
    reader.read_exact(&mut shdr_buf)?;

    let (strtab_type, strtab_flags, strtab_off, strtab_size) = if is_64 {
        (
            endian.read_u32(&shdr_buf, 4)?,
            endian.read_u64(&shdr_buf, 8)?,
            endian.read_u64(&shdr_buf, 24)?,
            endian.read_u64(&shdr_buf, 32)?,
        )
    } else {
        (
            endian.read_u32(&shdr_buf, 4)?,
            u64::from(endian.read_u32(&shdr_buf, 8)?),
            u64::from(endian.read_u32(&shdr_buf, 16)?),
            u64::from(endian.read_u32(&shdr_buf, 20)?),
        )
    };
    anyhow::ensure!(
        strtab_type != SHT_NOBITS,
        "ELF .shstrtab cannot have type SHT_NOBITS"
    );
    anyhow::ensure!(
        (strtab_flags & SHF_COMPRESSED) == 0,
        "ELF .shstrtab cannot be SHF_COMPRESSED"
    );
    anyhow::ensure!(
        strtab_size <= MAX_ELF_SHSTRTAB_BYTES,
        "ELF .shstrtab size {strtab_size} exceeds max {MAX_ELF_SHSTRTAB_BYTES}"
    );
    let strtab_end = strtab_off
        .checked_add(strtab_size)
        .ok_or_else(|| anyhow::anyhow!("ELF .shstrtab end overflow"))?;
    anyhow::ensure!(strtab_end <= obj_len, "ELF .shstrtab section out of bounds");
    let abs_strtab_off = obj_offset
        .checked_add(strtab_off)
        .ok_or_else(|| anyhow::anyhow!("ELF .shstrtab absolute offset overflow"))?;

    let mut strtab = vec![0u8; strtab_size as usize];
    reader.seek(SeekFrom::Start(abs_strtab_off))?;
    reader.read_exact(&mut strtab)?;
    anyhow::ensure!(strtab.last() == Some(&0), "unterminated ELF .shstrtab");

    let abs_sh1_off = e_shoff
        .checked_add(e_shentsize as u64)
        .and_then(|rel| obj_offset.checked_add(rel))
        .ok_or_else(|| anyhow::anyhow!("ELF section 1 header offset overflow"))?;
    reader.seek(SeekFrom::Start(abs_sh1_off))?;

    let mut found: Option<(u64, u64)> = None;
    let remaining_entries = shnum - 1;
    let batch_entries = (64 * 1024 / e_shentsize).max(1).min(remaining_entries);
    let mut batch_buf = vec![0u8; batch_entries * e_shentsize];
    let mut entries_done = 0usize;
    while entries_done < remaining_entries {
        let count = (remaining_entries - entries_done).min(batch_entries);
        let byte_len = count * e_shentsize;
        reader.read_exact(&mut batch_buf[..byte_len])?;
        for chunk in batch_buf[..byte_len].chunks_exact(e_shentsize) {
            let sh_name = endian.read_u32(chunk, 0)? as usize;
            anyhow::ensure!(
                sh_name < strtab.len(),
                "ELF sh_name offset {sh_name} out of .shstrtab bounds"
            );
            let tail = &strtab[sh_name..];
            if !(tail.starts_with(section_name) && tail.get(section_name.len()) == Some(&0)) {
                continue;
            }
            let sh_type = endian.read_u32(chunk, 4)?;
            let (sh_flags, sh_offset, sh_size) = if is_64 {
                (
                    endian.read_u64(chunk, 8)?,
                    endian.read_u64(chunk, 24)?,
                    endian.read_u64(chunk, 32)?,
                )
            } else {
                (
                    u64::from(endian.read_u32(chunk, 8)?),
                    u64::from(endian.read_u32(chunk, 16)?),
                    u64::from(endian.read_u32(chunk, 20)?),
                )
            };
            if (sh_flags & SHF_COMPRESSED) != 0 {
                anyhow::bail!(
                    "ELF section {} has SHF_COMPRESSED set",
                    String::from_utf8_lossy(section_name)
                );
            }
            if sh_type == SHT_NOBITS || sh_size == 0 {
                continue;
            }
            let sec_end = sh_offset
                .checked_add(sh_size)
                .ok_or_else(|| anyhow::anyhow!("ELF section span overflow"))?;
            anyhow::ensure!(sec_end <= obj_len, "ELF section out of bounds");
            let _abs_sec_end = obj_offset
                .checked_add(sec_end)
                .ok_or_else(|| anyhow::anyhow!("ELF section absolute span overflow"))?;
            if found.is_some() {
                anyhow::bail!(
                    "duplicate ELF section {}",
                    String::from_utf8_lossy(section_name)
                );
            }
            found = Some((sh_offset, sh_size));
        }
        entries_done += count;
    }

    Ok(found)
}

fn validate_rlib_member_name(member_name: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        !member_name.is_empty()
            && !member_name.starts_with('-')
            && !member_name.starts_with('@')
            && !member_name.contains('/')
            && !member_name.contains('\\')
            && !member_name.contains('\0')
            && !member_name.contains("..")
            && member_name != ".",
        "invalid rlib member name {member_name:?}"
    );
    Ok(())
}

/// Rewinds `file` to byte 0 and verifies the 8-byte `ar` header equals `b"!<arch>\n"`,
/// explicitly rejecting GNU thin archives (`b"!<thin>\n"`) and any other format.
pub fn verify_standard_ar_magic(file: &mut std::fs::File) -> anyhow::Result<()> {
    use std::io::{Read as _, Seek as _, SeekFrom};
    file.seek(SeekFrom::Start(0))?;
    let mut magic = [0u8; 8];
    file.read_exact(&mut magic)
        .context("archive file is truncated or missing 8-byte ar magic header")?;
    if &magic == b"!<thin>\n" {
        anyhow::bail!("GNU thin archives (!<thin>) are rejected for security");
    }
    anyhow::ensure!(
        &magic == b"!<arch>\n",
        "invalid ar archive header (expected !<arch>\\n, got {:?})",
        String::from_utf8_lossy(&magic)
    );
    Ok(())
}

fn read_capped_to_eof<R: std::io::Read>(mut reader: R, cap: usize) -> Vec<u8> {
    let mut kept = Vec::new();
    let mut scratch = [0u8; 4096];
    loop {
        match reader.read(&mut scratch) {
            Ok(0) => break,
            Ok(n) => {
                let rem = cap.saturating_sub(kept.len());
                if rem > 0 {
                    kept.extend_from_slice(&scratch[..n.min(rem)]);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    kept
}

fn read_file_bounded(path: &Path, max_bytes: usize, label: &str) -> anyhow::Result<Vec<u8>> {
    use std::io::Read as _;
    let file = std::fs::File::open(path)
        .with_context(|| format!("failed to open {label} {}", path.display()))?;
    let mut buf = Vec::new();
    let limit = (max_bytes as u64).saturating_add(1);
    file.take(limit)
        .read_to_end(&mut buf)
        .with_context(|| format!("failed to read {label} {}", path.display()))?;
    anyhow::ensure!(
        buf.len() <= max_bytes,
        "{label} {} exceeds max size of {max_bytes} bytes",
        path.display()
    );
    Ok(buf)
}

const MAX_AR_LIST_STDOUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_AR_REPACK_STDOUT_BYTES: usize = 1024 * 1024;

/// Runs `ar_bin` with the given arguments while draining stderr concurrently (capped at
/// `max_stderr_bytes`) and bounding stdout to `max_stdout_bytes`, killing and reaping the
/// child process if stdout exceeds `max_stdout_bytes` or reading fails.
fn run_ar_bounded(
    ar_bin: &Path,
    args: &[&std::ffi::OsStr],
    max_stdout_bytes: usize,
    max_stderr_bytes: usize,
) -> anyhow::Result<Vec<u8>> {
    use std::io::Read as _;
    use std::process::Stdio;

    let mut child = Command::new(ar_bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("failed to execute {}", ar_bin.display()))?;
    let stdout = child.stdout.take().expect("piped stdout");
    let stderr = child.stderr.take().expect("piped stderr");

    let (stdout_res, stderr_bytes) = std::thread::scope(|s| {
        let stderr_handle = s.spawn(|| read_capped_to_eof(stderr, max_stderr_bytes));
        let mut out_buf = Vec::new();
        let limit = (max_stdout_bytes as u64).saturating_add(1);
        let read_res = stdout.take(limit).read_to_end(&mut out_buf);
        let err_bytes = stderr_handle.join().unwrap_or_default();
        (read_res.map(|_| out_buf), err_bytes)
    });

    let out_buf = match stdout_res {
        Ok(buf) => buf,
        Err(err) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(err).with_context(|| format!("failed reading stdout from {}", ar_bin.display()));
        }
    };

    if out_buf.len() > max_stdout_bytes {
        let _ = child.kill();
        let _ = child.wait();
        anyhow::bail!(
            "{} stdout exceeds max size of {max_stdout_bytes} bytes",
            ar_bin.display()
        );
    }

    let status = child
        .wait()
        .with_context(|| format!("failed waiting for {}", ar_bin.display()))?;
    anyhow::ensure!(
        status.success(),
        "{} failed (status={}): {}",
        ar_bin.display(),
        status,
        String::from_utf8_lossy(&stderr_bytes).trim()
    );
    Ok(out_buf)
}

/// Lists archive member names using `ar_bin` (or `"ar"` when `None`).
pub fn list_rlib_members_with_ar(
    rlib_path: &Path,
    ar_bin: Option<&Path>,
) -> anyhow::Result<Vec<String>> {
    let resolved_ar = ar_bin.unwrap_or_else(|| Path::new("ar"));
    let mut rlib_file = std::fs::File::open(rlib_path)
        .with_context(|| format!("failed to open rlib {}", rlib_path.display()))?;
    verify_standard_ar_magic(&mut rlib_file)
        .with_context(|| format!("invalid archive magic for {}", rlib_path.display()))?;
    drop(rlib_file);

    let args = [std::ffi::OsStr::new("t"), rlib_path.as_os_str()];
    let stdout_bytes = run_ar_bounded(
        resolved_ar,
        &args,
        MAX_AR_LIST_STDOUT_BYTES,
        MAX_AR_STDERR_BYTES,
    )
    .with_context(|| format!("{} t {} failed", resolved_ar.display(), rlib_path.display()))?;
    let stdout = String::from_utf8(stdout_bytes).with_context(|| {
        format!(
            "non-UTF-8 member list from {} t {}",
            resolved_ar.display(),
            rlib_path.display()
        )
    })?;
    Ok(stdout
        .lines()
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect())
}

/// Lists member names of an archive via `ar t <rlib_path>` (asserting standard `!<arch>\n` magic
/// and exit status 0 with stderr context).
pub fn list_rlib_members(rlib_path: &Path) -> anyhow::Result<Vec<String>> {
    list_rlib_members_with_ar(rlib_path, None)
}

/// Extracts a single archive member using `ar_bin` (or `"ar"` when `None`).
pub fn extract_rlib_member_with_ar(
    rlib_path: &Path,
    member_name: &str,
    ar_bin: Option<&Path>,
) -> anyhow::Result<Vec<u8>> {
    validate_rlib_member_name(member_name)?;
    let resolved_ar = ar_bin.unwrap_or_else(|| Path::new("ar"));
    let mut rlib_file = std::fs::File::open(rlib_path)
        .with_context(|| format!("failed to open rlib {}", rlib_path.display()))?;
    verify_standard_ar_magic(&mut rlib_file)
        .with_context(|| format!("invalid archive magic for {}", rlib_path.display()))?;
    drop(rlib_file);

    let args = [
        std::ffi::OsStr::new("p"),
        rlib_path.as_os_str(),
        std::ffi::OsStr::new(member_name),
    ];
    run_ar_bounded(
        resolved_ar,
        &args,
        MAX_BITCODE_INPUT_BYTES,
        MAX_AR_STDERR_BYTES,
    )
    .with_context(|| {
        format!(
            "{} p {} {member_name} failed",
            resolved_ar.display(),
            rlib_path.display()
        )
    })
}

/// Extracts a single named member from `<rlib_path>` via `ar p <rlib_path> <member_name>`,
/// verifying `!<arch>\n` magic, draining stderr concurrently (capped at 16 KiB), and bounding
/// stdout to `MAX_BITCODE_INPUT_BYTES`.
pub fn extract_rlib_member(rlib_path: &Path, member_name: &str) -> anyhow::Result<Vec<u8>> {
    extract_rlib_member_with_ar(rlib_path, member_name, None)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RlibArchiveFormat {
    Gnu,
    Darwin,
    Coff,
}

impl RlibArchiveFormat {
    pub fn from_target_triple(target_triple: &str) -> Self {
        if crate::worker::toolchain::is_darwin_target(target_triple) {
            Self::Darwin
        } else if target_triple.ends_with("-windows-msvc") {
            Self::Coff
        } else {
            Self::Gnu
        }
    }

    pub fn requires_llvm_ar(self) -> bool {
        matches!(self, Self::Darwin | Self::Coff)
    }

    pub fn llvm_ar_format_arg(self) -> Option<&'static str> {
        match self {
            Self::Gnu => None,
            Self::Darwin => Some("--format=darwin"),
            Self::Coff => Some("--format=coff"),
        }
    }
}

/// Archive repacking accepting an optional custom `ar` binary and explicit [`RlibArchiveFormat`]:
/// - When `format.requires_llvm_ar()` is `true`, fails closed if `ar_bin` is `None`, uses `ar_bin`
///   for `list_rlib_members_with_ar`, `extract_rlib_member_with_ar`, and repacks via
///   `<ar_bin> [--format=darwin|--format=coff] rcsD <tmp_rlib> <objs...>`.
/// - When `format` is `RlibArchiveFormat::Gnu`, uses `ar_bin.unwrap_or(Path::new("ar"))` with `rcsD`.
pub fn repack_rlib_with_objects_for_format(
    rlib_path: &Path,
    replacements: &HashMap<String, PathBuf>,
    ar_bin: Option<&Path>,
    format: RlibArchiveFormat,
) -> anyhow::Result<()> {
    let resolved_ar: &Path = if format.requires_llvm_ar() {
        ar_bin.ok_or_else(|| {
            anyhow::anyhow!("{format:?} .rlib repacking requires llvm-ar binary (fail-closed)")
        })?
    } else {
        ar_bin.unwrap_or_else(|| Path::new("ar"))
    };

    let mut rlib_file = std::fs::File::open(rlib_path)
        .with_context(|| format!("failed to open rlib {}", rlib_path.display()))?;
    verify_standard_ar_magic(&mut rlib_file)
        .with_context(|| format!("invalid archive magic for {}", rlib_path.display()))?;
    drop(rlib_file);

    let parent = rlib_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let existing_members: HashSet<String> =
        list_rlib_members_with_ar(rlib_path, Some(resolved_ar))?
            .into_iter()
            .collect();

    for member_name in replacements.keys() {
        validate_rlib_member_name(member_name)?;
        anyhow::ensure!(
            existing_members.contains(member_name),
            "rlib {} does not contain member {member_name}",
            rlib_path.display()
        );
    }

    let tmp_rlib_path = NamedTempFile::new_in(parent)
        .with_context(|| format!("failed to create temp rlib in {}", parent.display()))?
        .into_temp_path();
    std::fs::copy(rlib_path, &tmp_rlib_path).with_context(|| {
        format!(
            "failed to copy {} to {}",
            rlib_path.display(),
            tmp_rlib_path.display()
        )
    })?;

    if !replacements.is_empty() {
        let stage_dir = TempDir::new_in(parent)
            .with_context(|| format!("failed to create staging dir in {}", parent.display()))?;
        let mut keys: Vec<&String> = replacements.keys().collect();
        keys.sort();

        let mut staged_paths = Vec::with_capacity(keys.len());
        for member_name in keys {
            let src = &replacements[member_name];
            let dst = stage_dir.path().join(member_name);
            if std::fs::hard_link(src, &dst).is_err() {
                std::fs::copy(src, &dst).with_context(|| {
                    format!(
                        "failed to stage object {} -> {}",
                        src.display(),
                        dst.display()
                    )
                })?;
            }
            staged_paths.push(dst);
        }

        let mut ar_args: Vec<&std::ffi::OsStr> =
            Vec::with_capacity(3 + staged_paths.len());
        if let Some(flag) = format.llvm_ar_format_arg() {
            ar_args.push(std::ffi::OsStr::new(flag));
        }
        ar_args.push(std::ffi::OsStr::new("rcsD"));
        ar_args.push(tmp_rlib_path.as_os_str());
        for p in &staged_paths {
            ar_args.push(p.as_os_str());
        }
        run_ar_bounded(
            resolved_ar,
            &ar_args,
            MAX_AR_REPACK_STDOUT_BYTES,
            MAX_AR_STDERR_BYTES,
        )
        .with_context(|| {
            format!(
                "{} rcsD {} failed",
                resolved_ar.display(),
                tmp_rlib_path.display()
            )
        })?;
    }

    // Unconditional bitcode-leak check, even when `replacements` is empty.
    for member in list_rlib_members_with_ar(&tmp_rlib_path, Some(resolved_ar))? {
        if member.ends_with(".rcgu.o") {
            let bytes = extract_rlib_member_with_ar(&tmp_rlib_path, &member, Some(resolved_ar))?;
            anyhow::ensure!(
                !is_llvm_bitcode_bytes(&bytes),
                "unreplaced LLVM bitcode detected in rlib {} member {member}",
                rlib_path.display()
            );
        }
    }

    if !replacements.is_empty() {
        tmp_rlib_path.persist(rlib_path).map_err(|e| {
            anyhow::anyhow!(
                "failed to persist repacked rlib {}: {}",
                rlib_path.display(),
                e.error
            )
        })?;
    }

    Ok(())
}

/// Archive repacking accepting an optional custom `ar` binary and Darwin format flag:
/// - When `use_darwin_format` is `true`, delegates to `RlibArchiveFormat::Darwin`.
/// - When `use_darwin_format` is `false`, delegates to `RlibArchiveFormat::Gnu`.
pub fn repack_rlib_with_objects_for_target(
    rlib_path: &Path,
    replacements: &HashMap<String, PathBuf>,
    ar_bin: Option<&Path>,
    use_darwin_format: bool,
) -> anyhow::Result<()> {
    let format = if use_darwin_format {
        RlibArchiveFormat::Darwin
    } else {
        RlibArchiveFormat::Gnu
    };
    repack_rlib_with_objects_for_format(rlib_path, replacements, ar_bin, format)
}

/// Replaces `.rcgu.o` members in `rlib_path` deterministically via `ar rcsD` and verifies zero
/// `*.rcgu.o` members start with `LLVM_BITCODE_MAGIC` (`42 43 c0 de`).
pub fn repack_rlib_with_objects(
    rlib_path: &Path,
    replacements: &HashMap<String, PathBuf>,
) -> anyhow::Result<()> {
    repack_rlib_with_objects_for_target(rlib_path, replacements, None, false)
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use super::*;
    use std::ffi::{CStr, CString, c_void};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::sync::atomic::Ordering;
    use std::sync::{Mutex, OnceLock};

    type LLVMBool = libc::c_int;
    const LLVM_APPENDING_LINKAGE: u32 = 7;
    const LLVM_PRIVATE_LINKAGE: u32 = 9;
    const LLVM_ARRAY_TYPE_KIND: u32 = 11;

    fn is_darwin_module_triple(triple: &str) -> bool {
        triple.contains("-darwin") || triple.contains("-apple-")
    }

    pub(super) fn is_windows_msvc_module_triple(triple: &str) -> bool {
        triple.contains("-windows-msvc")
    }

    #[allow(non_snake_case)]
    struct LlvmRuntime {
        llvm_targets: Vec<String>,
        llvm_major_version: Option<u32>,
        LLVMContextCreate: unsafe extern "C" fn() -> *mut c_void,
        LLVMContextDispose: unsafe extern "C" fn(ctx: *mut c_void),
        LLVMCreateMemoryBufferWithMemoryRangeCopy: unsafe extern "C" fn(
            input_data: *const libc::c_char,
            input_len: usize,
            buf_name: *const libc::c_char,
        ) -> *mut c_void,
        LLVMDisposeMemoryBuffer: unsafe extern "C" fn(mem_buf: *mut c_void),
        LLVMParseBitcodeInContext2: unsafe extern "C" fn(
            ctx: *mut c_void,
            mem_buf: *mut c_void,
            out_module: *mut *mut c_void,
        ) -> LLVMBool,
        LLVMDisposeModule: unsafe extern "C" fn(m: *mut c_void),
        LLVMGetTarget: unsafe extern "C" fn(m: *mut c_void) -> *const libc::c_char,
        LLVMGetTargetFromTriple: unsafe extern "C" fn(
            triple: *const libc::c_char,
            out_target: *mut *mut c_void,
            out_err: *mut *mut libc::c_char,
        ) -> LLVMBool,
        LLVMCreateTargetMachineOptions: unsafe extern "C" fn() -> *mut c_void,
        LLVMDisposeTargetMachineOptions: unsafe extern "C" fn(opts: *mut c_void),
        LLVMTargetMachineOptionsSetCPU:
            unsafe extern "C" fn(opts: *mut c_void, cpu: *const libc::c_char),
        LLVMTargetMachineOptionsSetFeatures:
            unsafe extern "C" fn(opts: *mut c_void, features: *const libc::c_char),
        LLVMTargetMachineOptionsSetCodeGenOptLevel:
            unsafe extern "C" fn(opts: *mut c_void, level: u32),
        LLVMTargetMachineOptionsSetRelocMode: unsafe extern "C" fn(opts: *mut c_void, reloc: u32),
        LLVMTargetMachineOptionsSetCodeModel: unsafe extern "C" fn(opts: *mut c_void, model: u32),
        LLVMCreateTargetMachineWithOptions: unsafe extern "C" fn(
            target: *mut c_void,
            triple: *const libc::c_char,
            opts: *mut c_void,
        ) -> *mut c_void,
        LLVMDisposeTargetMachine: unsafe extern "C" fn(tm: *mut c_void),
        LLVMCreatePassBuilderOptions: unsafe extern "C" fn() -> *mut c_void,
        LLVMDisposePassBuilderOptions: unsafe extern "C" fn(opts: *mut c_void),
        LLVMRunPasses: unsafe extern "C" fn(
            m: *mut c_void,
            passes: *const libc::c_char,
            tm: *mut c_void,
            opts: *mut c_void,
        ) -> *mut c_void,
        LLVMTargetMachineEmitToMemoryBuffer: unsafe extern "C" fn(
            tm: *mut c_void,
            m: *mut c_void,
            codegen: u32,
            error_message: *mut *mut libc::c_char,
            out_mem_buf: *mut *mut c_void,
        ) -> LLVMBool,
        LLVMDisposeMessage: unsafe extern "C" fn(msg: *mut libc::c_char),
        LLVMGetBufferStart: unsafe extern "C" fn(mem_buf: *mut c_void) -> *const libc::c_char,
        LLVMGetBufferSize: unsafe extern "C" fn(mem_buf: *mut c_void) -> usize,
        LLVMGetErrorMessage: unsafe extern "C" fn(err: *mut c_void) -> *mut libc::c_char,
        LLVMDisposeErrorMessage: unsafe extern "C" fn(err_msg: *mut libc::c_char),
        LLVMWriteBitcodeToMemoryBuffer: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
        LLVMInt8TypeInContext: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
        LLVMPointerTypeInContext: unsafe extern "C" fn(*mut c_void, u32) -> *mut c_void,
        LLVMArrayType: unsafe extern "C" fn(*mut c_void, u32) -> *mut c_void,
        LLVMConstStringInContext:
            unsafe extern "C" fn(*mut c_void, *const libc::c_char, u32, i32) -> *mut c_void,
        LLVMConstArray:
            unsafe extern "C" fn(*mut c_void, *mut *mut c_void, u32) -> *mut c_void,
        LLVMAddGlobal:
            unsafe extern "C" fn(*mut c_void, *mut c_void, *const libc::c_char) -> *mut c_void,
        LLVMGetNamedGlobal:
            unsafe extern "C" fn(*mut c_void, *const libc::c_char) -> *mut c_void,
        LLVMGetInitializer: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
        LLVMSetInitializer: unsafe extern "C" fn(*mut c_void, *mut c_void),
        LLVMSetGlobalConstant: unsafe extern "C" fn(*mut c_void, i32),
        LLVMSetLinkage: unsafe extern "C" fn(*mut c_void, u32),
        LLVMSetSection: unsafe extern "C" fn(*mut c_void, *const libc::c_char),
        LLVMSetAlignment: unsafe extern "C" fn(*mut c_void, u32),
        LLVMDeleteGlobal: unsafe extern "C" fn(*mut c_void),
        LLVMTypeOf: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
        LLVMGetTypeKind: unsafe extern "C" fn(*mut c_void) -> u32,
        LLVMGetFirstUse: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
        LLVMGetArrayLength: unsafe extern "C" fn(*mut c_void) -> u32,
        LLVMGetAggregateElement: unsafe extern "C" fn(*mut c_void, u32) -> *mut c_void,
    }

    static LLVM_RUNTIMES: OnceLock<Mutex<HashMap<PathBuf, Arc<LlvmRuntime>>>> = OnceLock::new();

    struct DisposeGuard {
        ptr: *mut c_void,
        dispose: unsafe extern "C" fn(*mut c_void),
    }

    impl Drop for DisposeGuard {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                unsafe { (self.dispose)(self.ptr) };
            }
        }
    }

    unsafe fn dlsym_opt<T: Copy>(handle: *mut c_void, name: &CStr) -> Option<T> {
        let sym = unsafe { libc::dlsym(handle, name.as_ptr()) };
        if sym.is_null() {
            None
        } else {
            Some(unsafe { std::mem::transmute_copy::<*mut c_void, T>(&sym) })
        }
    }

    unsafe fn dlsym_req<T: Copy>(handle: *mut c_void, name: &CStr) -> anyhow::Result<T> {
        unsafe { dlsym_opt(handle, name) }.ok_or_else(|| {
            anyhow::anyhow!("missing required LLVM C API symbol {:?}", name.to_string_lossy())
        })
    }

    fn resolve_runtime_symbols(handle: *mut c_void) -> anyhow::Result<LlvmRuntime> {
        const TARGET_FAMILIES: &[(&str, &[&str])] = &[
            ("X86", &["x86_64", "x86"]),
            ("AArch64", &["aarch64"]),
            ("ARM", &["arm"]),
            ("RISCV", &["riscv64", "riscv32"]),
            ("WebAssembly", &["wasm32", "wasm64"]),
        ];

        let llvm_major_version = unsafe {
            dlsym_opt::<
                unsafe extern "C" fn(*mut libc::c_uint, *mut libc::c_uint, *mut libc::c_uint),
            >(handle, c"LLVMGetVersion")
            .map(|get_version| {
                let mut major: libc::c_uint = 0;
                let mut minor: libc::c_uint = 0;
                let mut patch: libc::c_uint = 0;
                get_version(&mut major, &mut minor, &mut patch);
                major
            })
        };

        let mut rt = unsafe {
            LlvmRuntime {
                llvm_targets: Vec::new(),
                llvm_major_version,
                LLVMContextCreate: dlsym_req(handle, c"LLVMContextCreate")?,
                LLVMContextDispose: dlsym_req(handle, c"LLVMContextDispose")?,
                LLVMCreateMemoryBufferWithMemoryRangeCopy: dlsym_req(
                    handle,
                    c"LLVMCreateMemoryBufferWithMemoryRangeCopy",
                )?,
                LLVMDisposeMemoryBuffer: dlsym_req(handle, c"LLVMDisposeMemoryBuffer")?,
                LLVMParseBitcodeInContext2: dlsym_req(handle, c"LLVMParseBitcodeInContext2")?,
                LLVMDisposeModule: dlsym_req(handle, c"LLVMDisposeModule")?,
                LLVMGetTarget: dlsym_req(handle, c"LLVMGetTarget")?,
                LLVMGetTargetFromTriple: dlsym_req(handle, c"LLVMGetTargetFromTriple")?,
                LLVMCreateTargetMachineOptions: dlsym_req(
                    handle,
                    c"LLVMCreateTargetMachineOptions",
                )?,
                LLVMDisposeTargetMachineOptions: dlsym_req(
                    handle,
                    c"LLVMDisposeTargetMachineOptions",
                )?,
                LLVMTargetMachineOptionsSetCPU: dlsym_req(
                    handle,
                    c"LLVMTargetMachineOptionsSetCPU",
                )?,
                LLVMTargetMachineOptionsSetFeatures: dlsym_req(
                    handle,
                    c"LLVMTargetMachineOptionsSetFeatures",
                )?,
                LLVMTargetMachineOptionsSetCodeGenOptLevel: dlsym_req(
                    handle,
                    c"LLVMTargetMachineOptionsSetCodeGenOptLevel",
                )?,
                LLVMTargetMachineOptionsSetRelocMode: dlsym_req(
                    handle,
                    c"LLVMTargetMachineOptionsSetRelocMode",
                )?,
                LLVMTargetMachineOptionsSetCodeModel: dlsym_req(
                    handle,
                    c"LLVMTargetMachineOptionsSetCodeModel",
                )?,
                LLVMCreateTargetMachineWithOptions: dlsym_req(
                    handle,
                    c"LLVMCreateTargetMachineWithOptions",
                )?,
                LLVMDisposeTargetMachine: dlsym_req(handle, c"LLVMDisposeTargetMachine")?,
                LLVMCreatePassBuilderOptions: dlsym_req(handle, c"LLVMCreatePassBuilderOptions")?,
                LLVMDisposePassBuilderOptions: dlsym_req(
                    handle,
                    c"LLVMDisposePassBuilderOptions",
                )?,
                LLVMRunPasses: dlsym_req(handle, c"LLVMRunPasses")?,
                LLVMTargetMachineEmitToMemoryBuffer: dlsym_req(
                    handle,
                    c"LLVMTargetMachineEmitToMemoryBuffer",
                )?,
                LLVMDisposeMessage: dlsym_req(handle, c"LLVMDisposeMessage")?,
                LLVMGetBufferStart: dlsym_req(handle, c"LLVMGetBufferStart")?,
                LLVMGetBufferSize: dlsym_req(handle, c"LLVMGetBufferSize")?,
                LLVMGetErrorMessage: dlsym_req(handle, c"LLVMGetErrorMessage")?,
                LLVMDisposeErrorMessage: dlsym_req(handle, c"LLVMDisposeErrorMessage")?,
                LLVMWriteBitcodeToMemoryBuffer: dlsym_req(
                    handle,
                    c"LLVMWriteBitcodeToMemoryBuffer",
                )?,
                LLVMInt8TypeInContext: dlsym_req(handle, c"LLVMInt8TypeInContext")?,
                LLVMPointerTypeInContext: dlsym_req(handle, c"LLVMPointerTypeInContext")?,
                LLVMArrayType: dlsym_req(handle, c"LLVMArrayType")?,
                LLVMConstStringInContext: dlsym_req(handle, c"LLVMConstStringInContext")?,
                LLVMConstArray: dlsym_req(handle, c"LLVMConstArray")?,
                LLVMAddGlobal: dlsym_req(handle, c"LLVMAddGlobal")?,
                LLVMGetNamedGlobal: dlsym_req(handle, c"LLVMGetNamedGlobal")?,
                LLVMGetInitializer: dlsym_req(handle, c"LLVMGetInitializer")?,
                LLVMSetInitializer: dlsym_req(handle, c"LLVMSetInitializer")?,
                LLVMSetGlobalConstant: dlsym_req(handle, c"LLVMSetGlobalConstant")?,
                LLVMSetLinkage: dlsym_req(handle, c"LLVMSetLinkage")?,
                LLVMSetSection: dlsym_req(handle, c"LLVMSetSection")?,
                LLVMSetAlignment: dlsym_req(handle, c"LLVMSetAlignment")?,
                LLVMDeleteGlobal: dlsym_req(handle, c"LLVMDeleteGlobal")?,
                LLVMTypeOf: dlsym_req(handle, c"LLVMTypeOf")?,
                LLVMGetTypeKind: dlsym_req(handle, c"LLVMGetTypeKind")?,
                LLVMGetFirstUse: dlsym_req(handle, c"LLVMGetFirstUse")?,
                LLVMGetArrayLength: dlsym_req(handle, c"LLVMGetArrayLength")?,
                LLVMGetAggregateElement: dlsym_req(handle, c"LLVMGetAggregateElement")?,
            }
        };

        for (family, archs) in TARGET_FAMILIES {
            let suffixes = ["TargetInfo", "Target", "TargetMC", "AsmPrinter", "AsmParser"];
            let mut inits: [Option<unsafe extern "C" fn()>; 5] = [None; 5];
            let mut all_present = true;
            for (slot, suffix) in inits.iter_mut().zip(suffixes) {
                let Ok(sym_name) = CString::new(format!("LLVMInitialize{family}{suffix}")) else {
                    all_present = false;
                    break;
                };
                *slot = unsafe { dlsym_opt(handle, &sym_name) };
                if slot.is_none() {
                    all_present = false;
                    break;
                }
            }
            if all_present {
                for init in inits.into_iter().flatten() {
                    unsafe { init() };
                }
                for arch in *archs {
                    rt.llvm_targets.push((*arch).to_string());
                }
            }
        }

        Ok(rt)
    }

    fn load_or_get_runtime(llvm_lib_path: &Path) -> anyhow::Result<Arc<LlvmRuntime>> {
        let canonical =
            std::fs::canonicalize(llvm_lib_path).unwrap_or_else(|_| llvm_lib_path.to_path_buf());
        let cache = LLVM_RUNTIMES.get_or_init(|| Mutex::new(HashMap::new()));
        let mut guard = cache
            .lock()
            .map_err(|_| anyhow::anyhow!("LLVM runtimes mutex poisoned"))?;
        if let Some(rt) = guard.get(&canonical) {
            return Ok(Arc::clone(rt));
        }

        let c_path = CString::new(canonical.as_os_str().as_bytes())
            .context("invalid libLLVM path for dlopen")?;
        let handle = unsafe { libc::dlopen(c_path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if handle.is_null() {
            let err_ptr = unsafe { libc::dlerror() };
            let err_msg = if err_ptr.is_null() {
                "unknown dlopen error".to_string()
            } else {
                unsafe { CStr::from_ptr(err_ptr) }
                    .to_string_lossy()
                    .into_owned()
            };
            anyhow::bail!("dlopen({}) failed: {err_msg}", canonical.display());
        }

        let rt = match resolve_runtime_symbols(handle) {
            Ok(rt) => Arc::new(rt),
            Err(err) => {
                unsafe { libc::dlclose(handle) };
                return Err(err).with_context(|| {
                    format!("failed to resolve LLVM C API symbols in {}", canonical.display())
                });
            }
        };
        guard.insert(canonical, Arc::clone(&rt));
        Ok(rt)
    }

    fn sorted_llvm_lib_candidates(sysroot: &Path) -> Option<Vec<PathBuf>> {
        let lib_dir = sysroot.join("lib");
        let entries = std::fs::read_dir(&lib_dir).ok()?;
        let mut candidates: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("libLLVM.so."))
                    && p.is_file()
            })
            .collect();
        candidates.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
        Some(candidates)
    }

    pub fn find_llvm_lib_path_for_toolchain(sysroot: &Path) -> Option<PathBuf> {
        for candidate in sorted_llvm_lib_candidates(sysroot)? {
            if matches!(crate::elf::is_elf_file(&candidate), Ok(true)) {
                return Some(std::fs::canonicalize(&candidate).unwrap_or(candidate));
            }
        }
        None
    }

    pub fn probe_llvm_lib_for_toolchain(sysroot: &Path) -> Option<LlvmLibProbe> {
        for candidate in sorted_llvm_lib_candidates(sysroot)? {
            if !matches!(crate::elf::is_elf_file(&candidate), Ok(true)) {
                continue;
            }
            let canonical = std::fs::canonicalize(&candidate).unwrap_or(candidate);
            if let Ok(rt) = load_or_get_runtime(&canonical)
                && !rt.llvm_targets.is_empty()
            {
                return Some(LlvmLibProbe {
                    llvm_lib_path: canonical,
                    llvm_targets: rt.llvm_targets.clone(),
                });
            }
        }
        None
    }

    fn run_llvm_passes_once(
        rt: &LlvmRuntime,
        module_ptr: *mut c_void,
        tm_ptr: *mut c_void,
        pb_opts_ptr: *mut c_void,
        pipeline: &str,
    ) -> anyhow::Result<Result<(), String>> {
        let c_pipeline = CString::new(pipeline).context("invalid pipeline string")?;
        let llvm_err =
            unsafe { (rt.LLVMRunPasses)(module_ptr, c_pipeline.as_ptr(), tm_ptr, pb_opts_ptr) };
        if llvm_err.is_null() {
            return Ok(Ok(()));
        }
        let err_msg_ptr = unsafe { (rt.LLVMGetErrorMessage)(llvm_err) };
        let msg = if !err_msg_ptr.is_null() {
            let s = unsafe { CStr::from_ptr(err_msg_ptr) }
                .to_string_lossy()
                .into_owned();
            unsafe { (rt.LLVMDisposeErrorMessage)(err_msg_ptr) };
            s
        } else {
            "unknown LLVMRunPasses error".to_string()
        };
        Ok(Err(msg))
    }

    pub(super) fn resolve_llvm_opt_pass_and_codegen_level(
        opt_level: &str,
        llvm_major_version: Option<u32>,
    ) -> anyhow::Result<(&'static str, u32)> {
        // LLVM 23 removed `default<Os>` and `default<Oz>` from PassBuilder with a fatal error
        // ("The optimization level 'Os' is no longer supported. Use O2 in conjunction with the
        // optsize attribute instead."). `rustc` already annotates functions with `optsize`
        // (`-C opt-level=s`) and `minsize optsize` (`-C opt-level=z`) in the emitted `.rcgu.bc`,
        // so `default<O2>` preserves size optimization on LLVM >= 23.
        let use_o2_for_size = llvm_major_version.is_some_and(|major| major >= 23);
        match opt_level {
            "1" => Ok(("default<O1>", 1u32)),
            "2" => Ok(("default<O2>", 2u32)),
            "3" => Ok(("default<O3>", 3u32)),
            "s" => Ok((
                if use_o2_for_size {
                    "default<O2>"
                } else {
                    "default<Os>"
                },
                2u32,
            )),
            "z" => Ok((
                if use_o2_for_size {
                    "default<O2>"
                } else {
                    "default<Oz>"
                },
                2u32,
            )),
            other => anyhow::bail!("unsupported bitcode opt_level {other:?}"),
        }
    }

    pub fn compile_bc_to_obj(
        llvm_lib_path: &Path,
        bc_bytes: &[u8],
        spec: &BitcodeCodeGenSpec,
    ) -> anyhow::Result<Vec<u8>> {
        anyhow::ensure!(!bc_bytes.is_empty(), "LLVM bitcode input is empty");
        anyhow::ensure!(
            spec.reloc_model <= 6,
            "invalid LLVM reloc_model {}",
            spec.reloc_model
        );
        anyhow::ensure!(
            spec.code_model == 0 || (2..=6).contains(&spec.code_model),
            "invalid LLVM code_model {}",
            spec.code_model
        );
        resolve_llvm_opt_pass_and_codegen_level(&spec.opt_level, None)?;
        let c_cpu = CString::new(spec.target_cpu.as_str()).context("invalid target_cpu")?;
        let c_features =
            CString::new(spec.target_features.as_str()).context("invalid target_features")?;

        let rt = load_or_get_runtime(llvm_lib_path)?;
        let (opt_pass, llvm_opt_level) =
            resolve_llvm_opt_pass_and_codegen_level(&spec.opt_level, rt.llvm_major_version)?;

        // Declaration order enforces drop order: out_mem_buf -> pb_opts -> tm -> tm_opts -> module -> in_mem_buf -> ctx.
        let ctx_ptr = unsafe { (rt.LLVMContextCreate)() };
        anyhow::ensure!(!ctx_ptr.is_null(), "LLVMContextCreate returned null");
        let ctx = DisposeGuard {
            ptr: ctx_ptr,
            dispose: rt.LLVMContextDispose,
        };

        let in_buf_ptr = unsafe {
            (rt.LLVMCreateMemoryBufferWithMemoryRangeCopy)(
                bc_bytes.as_ptr().cast::<libc::c_char>(),
                bc_bytes.len(),
                c"cgu.bc".as_ptr(),
            )
        };
        anyhow::ensure!(
            !in_buf_ptr.is_null(),
            "LLVMCreateMemoryBufferWithMemoryRangeCopy returned null"
        );
        let in_mem_buf = DisposeGuard {
            ptr: in_buf_ptr,
            dispose: rt.LLVMDisposeMemoryBuffer,
        };

        let mut module_ptr: *mut c_void = std::ptr::null_mut();
        let parse_rc =
            unsafe { (rt.LLVMParseBitcodeInContext2)(ctx.ptr, in_mem_buf.ptr, &mut module_ptr) };
        let module = DisposeGuard {
            ptr: module_ptr,
            dispose: rt.LLVMDisposeModule,
        };
        anyhow::ensure!(
            parse_rc == 0 && !module.ptr.is_null(),
            "LLVMParseBitcodeInContext2 failed (rc={parse_rc})"
        );

        let triple_ptr = unsafe { (rt.LLVMGetTarget)(module.ptr) };
        anyhow::ensure!(!triple_ptr.is_null(), "LLVMGetTarget returned null");
        let triple_cstr = unsafe { CStr::from_ptr(triple_ptr) }.to_owned();
        anyhow::ensure!(
            !triple_cstr.to_bytes().is_empty(),
            "LLVMGetTarget returned empty triple"
        );

        let mut target_ptr: *mut c_void = std::ptr::null_mut();
        let mut target_err_ptr: *mut libc::c_char = std::ptr::null_mut();
        let target_rc = unsafe {
            (rt.LLVMGetTargetFromTriple)(
                triple_cstr.as_ptr(),
                &mut target_ptr,
                &mut target_err_ptr,
            )
        };
        let target_err_msg = if !target_err_ptr.is_null() {
            let msg = unsafe { CStr::from_ptr(target_err_ptr) }
                .to_string_lossy()
                .into_owned();
            unsafe { (rt.LLVMDisposeMessage)(target_err_ptr) };
            Some(msg)
        } else {
            None
        };
        anyhow::ensure!(
            target_rc == 0 && !target_ptr.is_null(),
            "LLVMGetTargetFromTriple({}) failed (rc={target_rc}): {}",
            triple_cstr.to_string_lossy(),
            target_err_msg.unwrap_or_default()
        );

        let tm_opts_ptr = unsafe { (rt.LLVMCreateTargetMachineOptions)() };
        anyhow::ensure!(
            !tm_opts_ptr.is_null(),
            "LLVMCreateTargetMachineOptions returned null"
        );
        let tm_opts = DisposeGuard {
            ptr: tm_opts_ptr,
            dispose: rt.LLVMDisposeTargetMachineOptions,
        };
        unsafe {
            (rt.LLVMTargetMachineOptionsSetCPU)(tm_opts.ptr, c_cpu.as_ptr());
            (rt.LLVMTargetMachineOptionsSetFeatures)(tm_opts.ptr, c_features.as_ptr());
            (rt.LLVMTargetMachineOptionsSetCodeGenOptLevel)(tm_opts.ptr, llvm_opt_level);
            (rt.LLVMTargetMachineOptionsSetRelocMode)(tm_opts.ptr, spec.reloc_model);
            (rt.LLVMTargetMachineOptionsSetCodeModel)(tm_opts.ptr, spec.code_model);
        }

        let tm_ptr = unsafe {
            (rt.LLVMCreateTargetMachineWithOptions)(
                target_ptr,
                triple_cstr.as_ptr(),
                tm_opts.ptr,
            )
        };
        anyhow::ensure!(
            !tm_ptr.is_null(),
            "LLVMCreateTargetMachineWithOptions returned null for triple {:?}",
            triple_cstr.to_string_lossy()
        );
        let tm = DisposeGuard {
            ptr: tm_ptr,
            dispose: rt.LLVMDisposeTargetMachine,
        };

        let pb_opts_ptr = unsafe { (rt.LLVMCreatePassBuilderOptions)() };
        anyhow::ensure!(
            !pb_opts_ptr.is_null(),
            "LLVMCreatePassBuilderOptions returned null"
        );
        let pb_opts = DisposeGuard {
            ptr: pb_opts_ptr,
            dispose: rt.LLVMDisposePassBuilderOptions,
        };

        let triple_str = triple_cstr.to_string_lossy();
        let is_darwin_module = is_darwin_module_triple(&triple_str);
        let is_windows_msvc_module = is_windows_msvc_module_triple(&triple_str);
        anyhow::ensure!(
            !(spec.embed_bitcode && is_windows_msvc_module),
            "COFF bitcode compilation does not support embed_bitcode=true (fail-closed)"
        );
        if spec.embed_bitcode && is_darwin_module {
            if let Err(msg) =
                run_llvm_passes_once(&rt, module.ptr, tm.ptr, pb_opts.ptr, opt_pass)?
            {
                anyhow::bail!("LLVMRunPasses({opt_pass}) failed: {msg}");
            }
            let bc_buf_ptr = unsafe { (rt.LLVMWriteBitcodeToMemoryBuffer)(module.ptr) };
            anyhow::ensure!(
                !bc_buf_ptr.is_null(),
                "LLVMWriteBitcodeToMemoryBuffer returned null"
            );
            let bc_mem_buf = DisposeGuard {
                ptr: bc_buf_ptr,
                dispose: rt.LLVMDisposeMemoryBuffer,
            };
            let bc_ptr = unsafe { (rt.LLVMGetBufferStart)(bc_mem_buf.ptr) };
            let bc_len = unsafe { (rt.LLVMGetBufferSize)(bc_mem_buf.ptr) };
            anyhow::ensure!(
                !bc_ptr.is_null() && bc_len > 0 && bc_len <= u32::MAX as usize,
                "invalid Darwin bitcode memory buffer size ({bc_len} bytes)"
            );
            let bc_len_u32 = bc_len as u32;

            unsafe {
                let i8_ty = (rt.LLVMInt8TypeInContext)(ctx.ptr);
                let bc_arr_ty = (rt.LLVMArrayType)(i8_ty, bc_len_u32);
                let bc_const = (rt.LLVMConstStringInContext)(ctx.ptr, bc_ptr, bc_len_u32, 1);
                anyhow::ensure!(
                    !bc_const.is_null(),
                    "LLVMConstStringInContext(llvm.embedded.module) returned null"
                );
                let bc_global =
                    (rt.LLVMAddGlobal)(module.ptr, bc_arr_ty, c"llvm.embedded.module".as_ptr());
                anyhow::ensure!(
                    !bc_global.is_null(),
                    "LLVMAddGlobal(llvm.embedded.module) returned null"
                );
                (rt.LLVMSetInitializer)(bc_global, bc_const);
                (rt.LLVMSetGlobalConstant)(bc_global, 1);
                (rt.LLVMSetLinkage)(bc_global, LLVM_PRIVATE_LINKAGE);
                (rt.LLVMSetSection)(bc_global, c"__LLVM,__bitcode".as_ptr());
                (rt.LLVMSetAlignment)(bc_global, 1);

                let cmdline_arr_ty = (rt.LLVMArrayType)(i8_ty, 1);
                let cmdline_const = (rt.LLVMConstStringInContext)(ctx.ptr, c"".as_ptr(), 1, 1);
                anyhow::ensure!(
                    !cmdline_const.is_null(),
                    "LLVMConstStringInContext(llvm.cmdline) returned null"
                );
                let cmdline_global =
                    (rt.LLVMAddGlobal)(module.ptr, cmdline_arr_ty, c"llvm.cmdline".as_ptr());
                anyhow::ensure!(
                    !cmdline_global.is_null(),
                    "LLVMAddGlobal(llvm.cmdline) returned null"
                );
                (rt.LLVMSetInitializer)(cmdline_global, cmdline_const);
                (rt.LLVMSetGlobalConstant)(cmdline_global, 1);
                (rt.LLVMSetLinkage)(cmdline_global, LLVM_PRIVATE_LINKAGE);
                (rt.LLVMSetSection)(cmdline_global, c"__LLVM,__cmdline".as_ptr());
                (rt.LLVMSetAlignment)(cmdline_global, 1);

                let ptr_ty = (rt.LLVMPointerTypeInContext)(ctx.ptr, 0);
                anyhow::ensure!(!ptr_ty.is_null(), "LLVMPointerTypeInContext returned null");

                let mut elems: Vec<*mut c_void> = Vec::new();
                let existing_used =
                    (rt.LLVMGetNamedGlobal)(module.ptr, c"llvm.compiler.used".as_ptr());
                if !existing_used.is_null() {
                    anyhow::ensure!(
                        (rt.LLVMGetFirstUse)(existing_used).is_null(),
                        "existing @llvm.compiler.used has active uses; refusing to replace"
                    );
                    let init_ptr = (rt.LLVMGetInitializer)(existing_used);
                    if !init_ptr.is_null() {
                        let init_ty = (rt.LLVMTypeOf)(init_ptr);
                        anyhow::ensure!(
                            !init_ty.is_null()
                                && (rt.LLVMGetTypeKind)(init_ty) == LLVM_ARRAY_TYPE_KIND,
                            "existing @llvm.compiler.used initializer is not an LLVM array"
                        );
                        let len = (rt.LLVMGetArrayLength)(init_ty);
                        for idx in 0..len {
                            let el = (rt.LLVMGetAggregateElement)(init_ptr, idx);
                            if !el.is_null() {
                                anyhow::ensure!(
                                    (rt.LLVMTypeOf)(el) == ptr_ty,
                                    "existing @llvm.compiler.used element type mismatch"
                                );
                                elems.push(el);
                            }
                        }
                    }
                    (rt.LLVMDeleteGlobal)(existing_used);
                }
                elems.push(bc_global);
                elems.push(cmdline_global);

                let elem_count =
                    u32::try_from(elems.len()).context("llvm.compiler.used length overflow")?;
                let arr_ty = (rt.LLVMArrayType)(ptr_ty, elem_count);
                anyhow::ensure!(
                    !arr_ty.is_null(),
                    "LLVMArrayType(llvm.compiler.used) returned null"
                );
                let arr_init = (rt.LLVMConstArray)(ptr_ty, elems.as_mut_ptr(), elem_count);
                anyhow::ensure!(
                    !arr_init.is_null(),
                    "LLVMConstArray(llvm.compiler.used) returned null"
                );
                let used_global =
                    (rt.LLVMAddGlobal)(module.ptr, arr_ty, c"llvm.compiler.used".as_ptr());
                anyhow::ensure!(
                    !used_global.is_null(),
                    "LLVMAddGlobal(llvm.compiler.used) returned null"
                );
                (rt.LLVMSetInitializer)(used_global, arr_init);
                (rt.LLVMSetLinkage)(used_global, LLVM_APPENDING_LINKAGE);
                (rt.LLVMSetSection)(used_global, c"llvm.metadata".as_ptr());
            }
        } else if spec.embed_bitcode {
            // LLVM 23 `embed-bitcode<thinlto>` requires `!guid` metadata on every function definition;
            // running `assign-guid` before it populates missing GUIDs without altering existing ones.
            // LLVM 18-22 lacks `assign-guid` and rejects it during pipeline parsing before mutating
            // `module`, so fall back once to `embed-bitcode<thinlto>` if `assign-guid` is rejected.
            let pipeline_v23 = format!("{opt_pass},assign-guid,embed-bitcode<thinlto>");
            if let Err(msg) =
                run_llvm_passes_once(&rt, module.ptr, tm.ptr, pb_opts.ptr, &pipeline_v23)?
            {
                if msg.contains("assign-guid") {
                    let fallback = format!("{opt_pass},embed-bitcode<thinlto>");
                    if let Err(fallback_msg) =
                        run_llvm_passes_once(&rt, module.ptr, tm.ptr, pb_opts.ptr, &fallback)?
                    {
                        anyhow::bail!("LLVMRunPasses({fallback}) failed: {fallback_msg}");
                    }
                } else {
                    anyhow::bail!("LLVMRunPasses({pipeline_v23}) failed: {msg}");
                }
            }
        } else if let Err(msg) =
            run_llvm_passes_once(&rt, module.ptr, tm.ptr, pb_opts.ptr, opt_pass)?
        {
            anyhow::bail!("LLVMRunPasses({opt_pass}) failed: {msg}");
        }

        let mut emit_err_ptr: *mut libc::c_char = std::ptr::null_mut();
        let mut out_buf_ptr: *mut c_void = std::ptr::null_mut();
        let emit_rc = unsafe {
            (rt.LLVMTargetMachineEmitToMemoryBuffer)(
                tm.ptr,
                module.ptr,
                1, // LLVMObjectFile
                &mut emit_err_ptr,
                &mut out_buf_ptr,
            )
        };
        let out_mem_buf = DisposeGuard {
            ptr: out_buf_ptr,
            dispose: rt.LLVMDisposeMemoryBuffer,
        };
        let emit_err_msg = if !emit_err_ptr.is_null() {
            let s = unsafe { CStr::from_ptr(emit_err_ptr) }
                .to_string_lossy()
                .into_owned();
            unsafe { (rt.LLVMDisposeMessage)(emit_err_ptr) };
            Some(s)
        } else {
            None
        };
        anyhow::ensure!(
            emit_rc == 0 && !out_mem_buf.ptr.is_null(),
            "LLVMTargetMachineEmitToMemoryBuffer failed (rc={emit_rc}): {}",
            emit_err_msg.unwrap_or_default()
        );

        let start = unsafe { (rt.LLVMGetBufferStart)(out_mem_buf.ptr) };
        let len = unsafe { (rt.LLVMGetBufferSize)(out_mem_buf.ptr) };
        if len == 0 || start.is_null() {
            anyhow::bail!("LLVM emitted empty object buffer");
        }
        let mut obj_bytes = unsafe { std::slice::from_raw_parts(start.cast::<u8>(), len) }.to_vec();

        if spec.embed_bitcode && !is_darwin_module {
            let _ = rename_llvm_lto_to_llvmbc(&mut obj_bytes)?;
        }
        Ok(obj_bytes)
    }

    fn scan_rcgu_bc_entries(
        dir: &Path,
        entries: std::fs::ReadDir,
        seen: &mut HashSet<String>,
        tx: &tokio::sync::mpsc::UnboundedSender<PathBuf>,
    ) -> bool {
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if !ft.is_file() {
                continue;
            }
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if name.ends_with(".rcgu.bc") && !seen.contains(&name) {
                if seen.len() >= MAX_WATCHED_BITCODE_CGUS {
                    tracing::warn!(
                        limit = MAX_WATCHED_BITCODE_CGUS,
                        dir = %dir.display(),
                        "bitcode CGU watcher reached maximum watched files; stopping watch"
                    );
                    return false;
                }
                seen.insert(name.clone());
                if tx.send(dir.join(name)).is_err() {
                    return false;
                }
            }
        }
        true
    }

    fn drain_inotify_fd(
        fd: &OwnedFd,
        dir: &Path,
        buf: &mut [u8],
        seen: &mut HashSet<String>,
        tx: &tokio::sync::mpsc::UnboundedSender<PathBuf>,
    ) -> bool {
        let hdr_size = std::mem::size_of::<libc::inotify_event>();
        loop {
            let n = unsafe {
                libc::read(
                    fd.as_raw_fd(),
                    buf.as_mut_ptr().cast::<c_void>(),
                    buf.len(),
                )
            };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                if err.kind() == std::io::ErrorKind::WouldBlock {
                    return true;
                }
                return false;
            }
            if n == 0 {
                return false;
            }
            let n_usize = n as usize;
            let mut off = 0usize;
            while off + hdr_size <= n_usize {
                let ev = unsafe {
                    std::ptr::read_unaligned(buf.as_ptr().add(off).cast::<libc::inotify_event>())
                };
                let ev_len = ev.len as usize;
                let Some(next_off) = off.checked_add(hdr_size).and_then(|v| v.checked_add(ev_len))
                else {
                    break;
                };
                if next_off > n_usize {
                    break;
                }
                if ev.mask & libc::IN_Q_OVERFLOW != 0 {
                    if let Ok(entries) = std::fs::read_dir(dir)
                        && !scan_rcgu_bc_entries(dir, entries, seen, tx)
                    {
                        return false;
                    }
                } else if ev.mask & libc::IN_ISDIR == 0 && ev_len > 0 {
                    let name_bytes = &buf[off + hdr_size..next_off];
                    if let Some(raw_name) = name_bytes.split(|&b| b == 0).next()
                        && !raw_name.is_empty()
                        && let Ok(name) = std::str::from_utf8(raw_name)
                        && name.ends_with(".rcgu.bc")
                        && !seen.contains(name)
                    {
                        if seen.len() >= MAX_WATCHED_BITCODE_CGUS {
                            tracing::warn!(
                                limit = MAX_WATCHED_BITCODE_CGUS,
                                dir = %dir.display(),
                                "bitcode CGU watcher reached maximum watched files; stopping watch"
                            );
                            return false;
                        }
                        seen.insert(name.to_string());
                        if tx.send(dir.join(name)).is_err() {
                            return false;
                        }
                    }
                }
                off = next_off;
            }
        }
    }

    pub fn spawn_rcgu_bc_watcher(
        dir: PathBuf,
        stop: Arc<AtomicBool>,
        tx: tokio::sync::mpsc::UnboundedSender<PathBuf>,
    ) -> anyhow::Result<tokio::task::JoinHandle<()>> {
        let c_dir = CString::new(dir.as_os_str().as_bytes())
            .context("invalid directory path for inotify watcher")?;
        let raw_fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        if raw_fd < 0 {
            return Err(std::io::Error::last_os_error()).context("inotify_init1 failed");
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        let wd = unsafe {
            libc::inotify_add_watch(
                fd.as_raw_fd(),
                c_dir.as_ptr(),
                libc::IN_CLOSE_WRITE | libc::IN_MOVED_TO,
            )
        };
        if wd < 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("inotify_add_watch failed on {}", dir.display()));
        }

        let mut seen = HashSet::new();
        let initial_entries = std::fs::read_dir(&dir)
            .with_context(|| format!("failed to scan initial directory {}", dir.display()))?;
        if !scan_rcgu_bc_entries(&dir, initial_entries, &mut seen, &tx) {
            return Ok(tokio::spawn(async {}));
        }

        Ok(tokio::task::spawn_blocking(move || {
            let mut buf = vec![0u8; 8192];
            while !stop.load(Ordering::Acquire) && !tx.is_closed() {
                let mut pfd = libc::pollfd {
                    fd: fd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                let prc = unsafe { libc::poll(&mut pfd, 1, 50) };
                if prc < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }
                if prc > 0 && (pfd.revents & libc::POLLIN != 0) {
                    if !drain_inotify_fd(&fd, &dir, &mut buf, &mut seen, &tx)
                        || (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0)
                    {
                        break;
                    }
                } else if prc > 0
                    && (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0)
                {
                    break;
                }
            }
            if !tx.is_closed() && seen.len() < MAX_WATCHED_BITCODE_CGUS {
                let _ = drain_inotify_fd(&fd, &dir, &mut buf, &mut seen, &tx);
            }
        }))
    }
}

#[cfg(not(target_os = "linux"))]
mod linux_impl {
    use super::*;

    pub fn find_llvm_lib_path_for_toolchain(_sysroot: &Path) -> Option<PathBuf> {
        None
    }

    pub fn probe_llvm_lib_for_toolchain(_sysroot: &Path) -> Option<LlvmLibProbe> {
        None
    }

    pub fn compile_bc_to_obj(
        _llvm_lib_path: &Path,
        _bc_bytes: &[u8],
        _spec: &BitcodeCodeGenSpec,
    ) -> anyhow::Result<Vec<u8>> {
        anyhow::bail!("LLVM bitcode compilation via libLLVM.so is only supported on Linux")
    }

    pub fn spawn_rcgu_bc_watcher(
        _dir: PathBuf,
        _stop: Arc<AtomicBool>,
        _tx: tokio::sync::mpsc::UnboundedSender<PathBuf>,
    ) -> anyhow::Result<tokio::task::JoinHandle<()>> {
        Ok(tokio::spawn(async {}))
    }
}

/// Scans `<sysroot>/lib` (sorted deterministically by filename) for a real ELF `libLLVM.so.*`
/// shared library without calling `dlopen` (avoiding pinning EROFS toolchain mounts).
/// On non-Linux targets returns `None`.
pub fn find_llvm_lib_path_for_toolchain(sysroot: &Path) -> Option<PathBuf> {
    linux_impl::find_llvm_lib_path_for_toolchain(sysroot)
}

/// Scans `<sysroot>/lib` (sorted deterministically by filename) for a real ELF `libLLVM.so.*`
/// shared library, loads/caches `Arc<LlvmRuntime>`, and returns `Some(LlvmLibProbe)`.
/// On non-Linux targets returns `None`.
pub fn probe_llvm_lib_for_toolchain(sysroot: &Path) -> Option<LlvmLibProbe> {
    linux_impl::probe_llvm_lib_for_toolchain(sysroot)
}

/// Compiles raw LLVM bitcode bytes into an ELF relocatable object (`.o`) using the cached
/// `LlvmRuntime` at `llvm_lib_path` and `spec`. On non-Linux targets returns `Err(...)`.
pub fn compile_bc_to_obj(
    llvm_lib_path: &Path,
    bc_bytes: &[u8],
    spec: &BitcodeCodeGenSpec,
) -> anyhow::Result<Vec<u8>> {
    linux_impl::compile_bc_to_obj(llvm_lib_path, bc_bytes, spec)
}

/// Compiles raw LLVM bitcode bytes into an ELF relocatable object (`.o`) respecting `sandbox_mode`:
/// - `WorkerSandboxMode::None`: runs `compile_bc_to_obj` in `spawn_blocking` bounded by `timeout`.
/// - `WorkerSandboxMode::LinuxNs`: executes `shardc __internal-bitcode-compile` inside a fresh
///   `bwrap --unshare-all` sandbox via `helper_exe` (failing closed if `helper_exe` is `None`).
pub async fn compile_bc_to_obj_in_sandbox(
    sandbox_mode: &crate::worker::bwrap::WorkerSandboxMode,
    llvm_lib_path: PathBuf,
    bc_bytes: Vec<u8>,
    spec: BitcodeCodeGenSpec,
    timeout: std::time::Duration,
    target_triple: Option<&str>,
) -> anyhow::Result<Vec<u8>> {
    match sandbox_mode {
        crate::worker::bwrap::WorkerSandboxMode::None => {
            let target_triple_owned = target_triple.map(str::to_owned);
            let task = tokio::task::spawn_blocking(move || {
                let obj_bytes = compile_bc_to_obj(&llvm_lib_path, &bc_bytes, &spec)?;
                anyhow::ensure!(
                    is_valid_bitcode_object_bytes(&obj_bytes, target_triple_owned.as_deref()),
                    "compile_bc_to_obj output is empty or not a valid ELF/Mach-O/COFF object ({} bytes)",
                    obj_bytes.len()
                );
                Ok(obj_bytes)
            });
            match tokio::time::timeout(timeout, task).await {
                Ok(Ok(res)) => res,
                Ok(Err(join_err)) => {
                    Err(anyhow::anyhow!("compile_bc_to_obj task failed: {join_err}"))
                }
                Err(_elapsed) => anyhow::bail!("compile_bc_to_obj timed out after {timeout:?}"),
            }
        }
        crate::worker::bwrap::WorkerSandboxMode::LinuxNs {
            bwrap_bin,
            max_job_fsize_bytes,
            helper_exe,
            cgroup_cpu,
            seccomp_mode,
        } => {
            let helper = helper_exe.as_deref().ok_or_else(|| {
                anyhow::anyhow!("linux-ns bitcode compile requires helper_exe (fail-closed)")
            })?;
            crate::worker::bwrap::run_bwrap_bitcode_compile_with_cgroup(
                bwrap_bin,
                helper,
                &llvm_lib_path,
                &bc_bytes,
                &spec,
                *max_job_fsize_bytes,
                timeout,
                cgroup_cpu,
                *seccomp_mode,
                target_triple,
            )
            .await
        }
    }
}

/// Synchronous internal helper entrypoint invoked inside `bwrap` via
/// `shardc __internal-bitcode-compile --llvm-lib <path> --input <path> --spec <path> --output <path>`.
pub fn run_internal_bitcode_compile_cli(args: &[String]) -> anyhow::Result<()> {
    use std::io::Write as _;

    let mut llvm_lib: Option<PathBuf> = None;
    let mut input: Option<PathBuf> = None;
    let mut spec_path: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;

    let mut idx = 0usize;
    while idx < args.len() {
        let flag = args[idx].as_str();
        let slot = match flag {
            "--llvm-lib" => &mut llvm_lib,
            "--input" => &mut input,
            "--spec" => &mut spec_path,
            "--output" => &mut output,
            other => anyhow::bail!("unknown or unexpected argument {other:?}"),
        };
        if slot.is_some() {
            anyhow::bail!("duplicate flag {flag}");
        }
        idx += 1;
        let val = args
            .get(idx)
            .ok_or_else(|| anyhow::anyhow!("missing value for {flag}"))?;
        anyhow::ensure!(!val.is_empty(), "empty value for {flag}");
        *slot = Some(PathBuf::from(val));
        idx += 1;
    }

    let llvm_lib = llvm_lib.ok_or_else(|| anyhow::anyhow!("missing required flag --llvm-lib"))?;
    let input = input.ok_or_else(|| anyhow::anyhow!("missing required flag --input"))?;
    let spec_path = spec_path.ok_or_else(|| anyhow::anyhow!("missing required flag --spec"))?;
    let output = output.ok_or_else(|| anyhow::anyhow!("missing required flag --output"))?;

    let bc_bytes = read_file_bounded(&input, MAX_BITCODE_INPUT_BYTES, "bitcode input")?;
    let spec_bytes = read_file_bounded(&spec_path, MAX_BITCODE_SPEC_BYTES, "bitcode spec")?;
    let spec: BitcodeCodeGenSpec = serde_json::from_slice(&spec_bytes)
        .with_context(|| format!("failed to parse BitcodeCodeGenSpec JSON {}", spec_path.display()))?;

    let obj_bytes = compile_bc_to_obj(&llvm_lib, &bc_bytes, &spec)?;

    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut tmp = NamedTempFile::new_in(parent)
        .with_context(|| format!("failed to create temp object in {}", parent.display()))?;
    tmp.write_all(&obj_bytes)
        .with_context(|| format!("failed to write object output to {}", tmp.path().display()))?;
    tmp.persist(&output).map_err(|e| {
        anyhow::anyhow!(
            "failed to persist compiled object {}: {}",
            output.display(),
            e.error
        )
    })?;
    Ok(())
}

/// Synchronously initializes Linux `inotify` on `dir`, performs the initial `read_dir` scan,
/// and spawns a blocking poll task emitting deduplicated `*.rcgu.bc` `PathBuf`s to `tx`.
/// On non-Linux targets returns a no-op `JoinHandle`.
pub fn spawn_rcgu_bc_watcher(
    dir: PathBuf,
    stop: Arc<AtomicBool>,
    tx: tokio::sync::mpsc::UnboundedSender<PathBuf>,
) -> anyhow::Result<tokio::task::JoinHandle<()>> {
    linux_impl::spawn_rcgu_bc_watcher(dir, stop, tx)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn find_elf64_section(obj_bytes: &[u8], target_name: &[u8]) -> Option<(u32, u64, u64)> {
        let shoff = u64::from_le_bytes(obj_bytes[40..48].try_into().ok()?) as usize;
        let shentsize = u16::from_le_bytes(obj_bytes[58..60].try_into().ok()?) as usize;
        let raw_shnum = u16::from_le_bytes(obj_bytes[60..62].try_into().ok()?);
        let raw_shstrndx = u16::from_le_bytes(obj_bytes[62..64].try_into().ok()?);
        let shnum = if raw_shnum == 0 {
            u64::from_le_bytes(obj_bytes[shoff + 32..shoff + 40].try_into().ok()?) as usize
        } else {
            usize::from(raw_shnum)
        };
        let shstrndx = if raw_shstrndx == 0xffff {
            u32::from_le_bytes(obj_bytes[shoff + 40..shoff + 44].try_into().ok()?) as usize
        } else {
            usize::from(raw_shstrndx)
        };
        let strtab_hdr = shoff + shstrndx * shentsize;
        let strtab_off =
            u64::from_le_bytes(obj_bytes[strtab_hdr + 24..strtab_hdr + 32].try_into().ok()?)
                as usize;
        let strtab_size =
            u64::from_le_bytes(obj_bytes[strtab_hdr + 32..strtab_hdr + 40].try_into().ok()?)
                as usize;
        let strtab = &obj_bytes[strtab_off..strtab_off + strtab_size];
        for idx in 1..shnum {
            let hdr = shoff + idx * shentsize;
            let name_off = u32::from_le_bytes(obj_bytes[hdr..hdr + 4].try_into().ok()?) as usize;
            let nul = strtab[name_off..].iter().position(|&b| b == 0)?;
            if &strtab[name_off..name_off + nul] == target_name {
                let sh_type = u32::from_le_bytes(obj_bytes[hdr + 4..hdr + 8].try_into().ok()?);
                let sh_flags = u64::from_le_bytes(obj_bytes[hdr + 8..hdr + 16].try_into().ok()?);
                let sh_addralign =
                    u64::from_le_bytes(obj_bytes[hdr + 48..hdr + 56].try_into().ok()?);
                return Some((sh_type, sh_flags, sh_addralign));
            }
        }
        None
    }

    fn build_synthetic_elf(
        is_64: bool,
        big_endian: bool,
        shstrtab: &[u8],
        section_names: &[u32],
        use_shn_xindex: bool,
    ) -> Vec<u8> {
        let endian = if big_endian {
            ElfEndian::Big
        } else {
            ElfEndian::Little
        };
        let ehsize = if is_64 { 64usize } else { 52usize };
        let shentsize = if is_64 { 64usize } else { 40usize };
        let shnum = section_names.len() + 1; // +1 for .shstrtab at end
        let shstrndx = section_names.len();
        let strtab_off = ehsize;
        let shoff = strtab_off + shstrtab.len();
        let total = shoff + shnum * shentsize;
        let mut buf = vec![0u8; total];

        buf[0..4].copy_from_slice(ELF_MAGIC);
        buf[EI_CLASS] = if is_64 { ELFCLASS64 } else { ELFCLASS32 };
        buf[EI_DATA] = if big_endian { ELFDATA2MSB } else { ELFDATA2LSB };
        buf[6] = 1; // EV_CURRENT

        let write_u16 = |b: &mut [u8], off: usize, v: u16| {
            let bytes = if big_endian {
                v.to_be_bytes()
            } else {
                v.to_le_bytes()
            };
            b[off..off + 2].copy_from_slice(&bytes);
        };

        if is_64 {
            endian.write_u64(&mut buf, 40, shoff as u64).unwrap();
            write_u16(&mut buf, 58, shentsize as u16);
            write_u16(&mut buf, 60, if use_shn_xindex { 0 } else { shnum as u16 });
            write_u16(
                &mut buf,
                62,
                if use_shn_xindex {
                    0xffff
                } else {
                    shstrndx as u16
                },
            );
        } else {
            endian.write_u32(&mut buf, 32, shoff as u32).unwrap();
            write_u16(&mut buf, 46, shentsize as u16);
            write_u16(&mut buf, 48, if use_shn_xindex { 0 } else { shnum as u16 });
            write_u16(
                &mut buf,
                50,
                if use_shn_xindex {
                    0xffff
                } else {
                    shstrndx as u16
                },
            );
        }

        buf[strtab_off..strtab_off + shstrtab.len()].copy_from_slice(shstrtab);

        for (idx, &name_off) in section_names.iter().enumerate() {
            let hdr = shoff + idx * shentsize;
            endian.write_u32(&mut buf, hdr, name_off).unwrap();
            if idx == 0 && use_shn_xindex {
                if is_64 {
                    endian.write_u64(&mut buf, hdr + 32, shnum as u64).unwrap();
                    endian.write_u32(&mut buf, hdr + 40, shstrndx as u32).unwrap();
                } else {
                    endian.write_u32(&mut buf, hdr + 20, shnum as u32).unwrap();
                    endian.write_u32(&mut buf, hdr + 24, shstrndx as u32).unwrap();
                }
            } else if idx > 0 {
                // Arbitrary initial section type/flags/align for non-null sections.
                endian.write_u32(&mut buf, hdr + 4, 0x6fff_4c0c).unwrap();
                if is_64 {
                    endian.write_u64(&mut buf, hdr + 8, 0).unwrap();
                    endian.write_u64(&mut buf, hdr + 48, 8).unwrap();
                } else {
                    endian.write_u32(&mut buf, hdr + 8, 0).unwrap();
                    endian.write_u32(&mut buf, hdr + 32, 8).unwrap();
                }
            }
        }

        let strtab_hdr = shoff + shstrndx * shentsize;
        endian.write_u32(&mut buf, strtab_hdr, 0).unwrap();
        endian.write_u32(&mut buf, strtab_hdr + 4, 3).unwrap(); // SHT_STRTAB
        if is_64 {
            endian
                .write_u64(&mut buf, strtab_hdr + 24, strtab_off as u64)
                .unwrap();
            endian
                .write_u64(&mut buf, strtab_hdr + 32, shstrtab.len() as u64)
                .unwrap();
        } else {
            endian
                .write_u32(&mut buf, strtab_hdr + 16, strtab_off as u32)
                .unwrap();
            endian
                .write_u32(&mut buf, strtab_hdr + 20, shstrtab.len() as u32)
                .unwrap();
        }
        buf
    }

    #[test]
    fn bitcode_inline_zstd_handles_over_1mib_raw_and_rejects_empty() {
        let mut raw = Vec::with_capacity(2 * 1024 * 1024);
        for i in 0..(2 * 1024 * 1024 / 8) {
            raw.extend_from_slice(&(i as u64 % 64).to_le_bytes());
        }
        let compressed = compress_bitcode_inline(&raw)
            .expect("compress should succeed")
            .expect("2 MiB patterned payload should compress below 512 KiB");
        assert!(compressed.len() <= BITCODE_INLINE_MAX_COMPRESSED_BYTES);
        let roundtrip =
            decompress_bitcode_inline(&compressed, raw.len()).expect("decompress should succeed");
        assert_eq!(roundtrip, raw);

        assert!(compress_bitcode_inline(&[]).is_err());

        let too_large_raw = vec![0u8; BITCODE_INLINE_MAX_RAW_BYTES + 1];
        assert_eq!(compress_bitcode_inline(&too_large_raw).unwrap(), None);

        assert!(decompress_bitcode_inline(&[], 16).is_err());
        assert!(decompress_bitcode_inline(&compressed, 0).is_err());
        assert!(decompress_bitcode_inline(&compressed, BITCODE_INLINE_MAX_RAW_BYTES + 1).is_err());
        assert!(
            decompress_bitcode_inline(
                &vec![0u8; BITCODE_INLINE_MAX_COMPRESSED_BYTES + 1],
                16
            )
            .is_err()
        );
        // Proportional wire-bloat check: 16-byte raw_len cannot carry 4 KiB of zstd skippable frames.
        assert!(decompress_bitcode_inline(&vec![0u8; 4096], 16).is_err());
        assert!(decompress_bitcode_inline(&compressed, raw.len() + 1).is_err());
    }

    #[test]
    fn rename_llvm_lto_to_llvmbc_edge_and_error_cases() {
        // 1. Tail-merged prefix overlap: "foo.llvm.lto\0" and ".llvm.lto\0" at offset 4.
        let mut tail_prefix = build_synthetic_elf(true, false, b"\0foo.llvm.lto\0", &[0, 1, 4], false);
        let err = rename_llvm_lto_to_llvmbc(&mut tail_prefix).unwrap_err();
        assert!(err.to_string().contains("tail-merged"), "{err:#}");

        // 2. Tail-merged suffix overlap: ".llvm.lto\0" at offset 1 and ".lto\0" at offset 6.
        let mut tail_suffix = build_synthetic_elf(true, false, b"\0.llvm.lto\0", &[0, 1, 6], false);
        let err = rename_llvm_lto_to_llvmbc(&mut tail_suffix).unwrap_err();
        assert!(err.to_string().contains("tail-merged"), "{err:#}");

        // 3. e_shoff == 0 -> Ok(false).
        let mut no_sh = vec![0u8; 64];
        no_sh[0..4].copy_from_slice(ELF_MAGIC);
        no_sh[EI_CLASS] = ELFCLASS64;
        no_sh[EI_DATA] = ELFDATA2LSB;
        assert!(!rename_llvm_lto_to_llvmbc(&mut no_sh).unwrap());

        // 4. SHN_XINDEX (e_shnum == 0 && e_shstrndx == 0xffff).
        let mut xindex =
            build_synthetic_elf(true, false, b"\0.text\0.llvm.lto\0", &[0, 1, 7], true);
        assert!(rename_llvm_lto_to_llvmbc(&mut xindex).unwrap());
        let (ty, flags, align) =
            find_elf64_section(&xindex, b".llvmbc").expect(".llvmbc section should exist");
        assert_eq!(ty, SHT_PROGBITS);
        assert_ne!(flags & SHF_EXCLUDE, 0);
        assert_eq!(align, 1);
        assert!(find_elf64_section(&xindex, b".llvm.lto").is_none());
        assert!(!rename_llvm_lto_to_llvmbc(&mut xindex).unwrap());

        // 5. ELF32 + big-endian rewrite.
        let mut elf32_be =
            build_synthetic_elf(false, true, b"\0.text\0.llvm.lto\0", &[0, 1, 7], false);
        assert!(rename_llvm_lto_to_llvmbc(&mut elf32_be).unwrap());
        let shoff32 = ElfEndian::Big.read_u32(&elf32_be, 32).unwrap() as usize;
        let hdr2 = shoff32 + 2 * 40;
        assert_eq!(ElfEndian::Big.read_u32(&elf32_be, hdr2 + 4).unwrap(), SHT_PROGBITS);
        assert_ne!(
            ElfEndian::Big.read_u32(&elf32_be, hdr2 + 8).unwrap() & (SHF_EXCLUDE as u32),
            0
        );
        assert_eq!(ElfEndian::Big.read_u32(&elf32_be, hdr2 + 32).unwrap(), 1);
        assert_eq!(&elf32_be[52 + 7..52 + 17], b".llvmbc\0\0\0");

        // 6. Truncated / invalid ELF -> Err.
        assert!(rename_llvm_lto_to_llvmbc(&mut [0u8; 4]).is_err());
        assert!(rename_llvm_lto_to_llvmbc(&mut [0x7f, b'E', b'L', b'F', 2, 1, 1]).is_err());
    }

    #[test]
    fn target_arch_from_triple_normalizes_all_families() {
        assert_eq!(target_arch_from_triple("x86_64-unknown-linux-gnu"), "x86_64");
        assert_eq!(target_arch_from_triple("x86_64h-apple-darwin"), "x86_64");
        assert_eq!(target_arch_from_triple("i386-unknown-linux-gnu"), "x86");
        assert_eq!(target_arch_from_triple("i586-unknown-linux-gnu"), "x86");
        assert_eq!(target_arch_from_triple("i686-pc-windows-msvc"), "x86");
        assert_eq!(target_arch_from_triple("x86-unknown-none"), "x86");
        assert_eq!(target_arch_from_triple("aarch64-unknown-linux-gnu"), "aarch64");
        assert_eq!(
            target_arch_from_triple("aarch64_be-unknown-linux-gnu"),
            "aarch64"
        );
        assert_eq!(
            target_arch_from_triple("armv7-unknown-linux-gnueabihf"),
            "arm"
        );
        assert_eq!(target_arch_from_triple("thumbv7em-none-eabihf"), "arm");
        assert_eq!(
            target_arch_from_triple("riscv64gc-unknown-linux-gnu"),
            "riscv64"
        );
        assert_eq!(
            target_arch_from_triple("riscv32imac-unknown-none-elf"),
            "riscv32"
        );
        assert_eq!(target_arch_from_triple("wasm32-unknown-unknown"), "wasm32");
        assert_eq!(target_arch_from_triple("wasm64-unknown-unknown"), "wasm64");
        assert_eq!(target_arch_from_triple("s390x-unknown-linux-gnu"), "s390x");
    }

    #[cfg(target_os = "linux")]
    fn host_rustc_sysroot() -> PathBuf {
        let out = Command::new("rustc")
            .args(["--print", "sysroot"])
            .output()
            .expect("rustc --print sysroot should run");
        assert!(out.status.success(), "rustc --print sysroot failed");
        PathBuf::from(String::from_utf8(out.stdout).unwrap().trim())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn probe_host_rustc_llvm_lib_and_compile_bc_with_embed_bitcode_and_repack_rlib() {
        let sysroot = host_rustc_sysroot();
        let probe = probe_llvm_lib_for_toolchain(&sysroot)
            .expect("host rustc sysroot must contain usable libLLVM.so");
        assert!(
            probe.llvm_targets.iter().any(|t| t == "x86_64"),
            "missing x86_64 target in {:?}",
            probe.llvm_targets
        );
        assert!(
            probe.llvm_targets.iter().any(|t| t == "aarch64"),
            "missing aarch64 target in {:?}",
            probe.llvm_targets
        );

        let dir = TempDir::new().unwrap();
        let lib_rs = dir.path().join("mylib.rs");
        std::fs::write(
            &lib_rs,
            r#"
pub mod alpha {
    #[inline(never)]
    pub fn compute_alpha(x: i32) -> i32 {
        x.wrapping_mul(3).wrapping_add(7)
    }
}

pub mod beta {
    #[inline(never)]
    pub fn compute_beta(x: i32) -> i32 {
        x.wrapping_mul(5).wrapping_sub(2)
    }
}
"#,
        )
        .unwrap();

        let out_dir = dir.path().join("out");
        std::fs::create_dir_all(&out_dir).unwrap();
        let rustc_out = Command::new("rustc")
            .arg("--crate-name")
            .arg("mylib")
            .arg("--crate-type")
            .arg("rlib")
            .args(["-C", "opt-level=2", "-C", "codegen-units=2"])
            .arg("--emit=dep-info,metadata,link")
            .arg("--emit=llvm-bc")
            .args([
                "-C",
                "linker-plugin-lto",
                "-C",
                "no-prepopulate-passes",
                "-C",
                "lto=no",
                "-C",
                "embed-bitcode=yes",
            ])
            .arg("--out-dir")
            .arg(&out_dir)
            .arg(&lib_rs)
            .output()
            .unwrap();
        assert!(
            rustc_out.status.success(),
            "rustc rlib emit failed: {}",
            String::from_utf8_lossy(&rustc_out.stderr)
        );

        let rlib_path = out_dir.join("libmylib.rlib");
        assert!(rlib_path.is_file());

        let mut compiled_objs: HashMap<String, PathBuf> = HashMap::new();
        for entry in std::fs::read_dir(&out_dir).unwrap().flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some(bc_stem) = name.strip_suffix(".rcgu.bc") else {
                continue;
            };
            let bc_bytes = std::fs::read(&path).unwrap();
            assert!(is_llvm_bitcode_bytes(&bc_bytes));
            let obj = compile_bc_to_obj(&probe.llvm_lib_path, &bc_bytes, &BitcodeCodeGenSpec::default())
                .expect("compile_bc_to_obj must succeed");
            assert!(crate::elf::is_elf_bytes(&obj));
            let (ty, flags, align) =
                find_elf64_section(&obj, b".llvmbc").expect("compiled .o must have .llvmbc");
            assert_eq!(ty, SHT_PROGBITS);
            assert_ne!(flags & SHF_EXCLUDE, 0);
            assert_eq!(align, 1);
            assert!(find_elf64_section(&obj, b".llvm.lto").is_none());

            let obj_path = out_dir.join(format!("{bc_stem}.compiled.o"));
            std::fs::write(&obj_path, &obj).unwrap();
            compiled_objs.insert(bc_stem.to_string(), obj_path);
        }
        assert!(
            compiled_objs.len() >= 2,
            "expected at least 2 .rcgu.bc files, found {}",
            compiled_objs.len()
        );

        let members = list_rlib_members(&rlib_path).unwrap();
        let mut replacements = HashMap::new();
        for member in &members {
            let Some(member_stem) = member.strip_suffix(".rcgu.o") else {
                continue;
            };
            let matched = compiled_objs
                .get(member_stem)
                .or_else(|| {
                    member_stem
                        .strip_prefix("lib")
                        .and_then(|s| compiled_objs.get(s))
                })
                .or_else(|| {
                    member_stem
                        .split_once('.')
                        .and_then(|(_, suffix)| compiled_objs.get(suffix))
                })
                .unwrap_or_else(|| {
                    panic!(
                        "no compiled .o matched rlib member {member} (available: {:?})",
                        compiled_objs.keys().collect::<Vec<_>>()
                    )
                });
            replacements.insert(member.clone(), matched.clone());
        }
        assert!(!replacements.is_empty());

        repack_rlib_with_objects(&rlib_path, &replacements).expect("repack_rlib_with_objects");

        let main_rs = dir.path().join("main.rs");
        std::fs::write(
            &main_rs,
            r#"
fn main() {
    let a = mylib::alpha::compute_alpha(10);
    let b = mylib::beta::compute_beta(10);
    assert_eq!(a + b, 37 + 48);
}
"#,
        )
        .unwrap();

        for lto_mode in ["no", "thin", "fat"] {
            let bin_path = dir.path().join(format!("bin_{lto_mode}"));
            let link_out = Command::new("rustc")
                .arg("--crate-type")
                .arg("bin")
                .args(["-C", "opt-level=2"])
                .arg("-C")
                .arg(format!("lto={lto_mode}"))
                .arg("--extern")
                .arg(format!("mylib={}", rlib_path.display()))
                .arg("-o")
                .arg(&bin_path)
                .arg(&main_rs)
                .output()
                .unwrap();
            assert!(
                link_out.status.success(),
                "downstream -C lto={lto_mode} link failed: {}",
                String::from_utf8_lossy(&link_out.stderr)
            );
            let run_out = Command::new(&bin_path).output().unwrap();
            assert!(
                run_out.status.success(),
                "downstream -C lto={lto_mode} binary failed"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn compile_x86_64_bc_on_current_host_emits_valid_x86_64_elf() {
        use std::ffi::{CString, c_void};
        use std::os::unix::ffi::OsStrExt;

        let sysroot = host_rustc_sysroot();
        let probe = probe_llvm_lib_for_toolchain(&sysroot).unwrap();

        let c_path = CString::new(probe.llvm_lib_path.as_os_str().as_bytes()).unwrap();
        let handle = unsafe { libc::dlopen(c_path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        assert!(!handle.is_null());

        unsafe fn sym<T: Copy>(handle: *mut c_void, name: &std::ffi::CStr) -> T {
            let p = unsafe { libc::dlsym(handle, name.as_ptr()) };
            assert!(!p.is_null(), "missing symbol {name:?}");
            unsafe { std::mem::transmute_copy::<*mut c_void, T>(&p) }
        }

        type LLVMBool = libc::c_int;
        let bc_bytes = unsafe {
            let ctx_create: unsafe extern "C" fn() -> *mut c_void = sym(handle, c"LLVMContextCreate");
            let ctx_dispose: unsafe extern "C" fn(*mut c_void) = sym(handle, c"LLVMContextDispose");
            let mod_create: unsafe extern "C" fn(*const libc::c_char, *mut c_void) -> *mut c_void =
                sym(handle, c"LLVMModuleCreateWithNameInContext");
            let mod_dispose: unsafe extern "C" fn(*mut c_void) = sym(handle, c"LLVMDisposeModule");
            let set_target: unsafe extern "C" fn(*mut c_void, *const libc::c_char) =
                sym(handle, c"LLVMSetTarget");
            let i32_type: unsafe extern "C" fn(*mut c_void) -> *mut c_void =
                sym(handle, c"LLVMInt32TypeInContext");
            let fn_type: unsafe extern "C" fn(
                *mut c_void,
                *mut *mut c_void,
                u32,
                LLVMBool,
            ) -> *mut c_void = sym(handle, c"LLVMFunctionType");
            let add_fn: unsafe extern "C" fn(
                *mut c_void,
                *const libc::c_char,
                *mut c_void,
            ) -> *mut c_void = sym(handle, c"LLVMAddFunction");
            let append_bb: unsafe extern "C" fn(
                *mut c_void,
                *mut c_void,
                *const libc::c_char,
            ) -> *mut c_void = sym(handle, c"LLVMAppendBasicBlockInContext");
            let create_builder: unsafe extern "C" fn(*mut c_void) -> *mut c_void =
                sym(handle, c"LLVMCreateBuilderInContext");
            let dispose_builder: unsafe extern "C" fn(*mut c_void) =
                sym(handle, c"LLVMDisposeBuilder");
            let pos_builder: unsafe extern "C" fn(*mut c_void, *mut c_void) =
                sym(handle, c"LLVMPositionBuilderAtEnd");
            let const_int: unsafe extern "C" fn(*mut c_void, u64, LLVMBool) -> *mut c_void =
                sym(handle, c"LLVMConstInt");
            let build_ret: unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void =
                sym(handle, c"LLVMBuildRet");
            let write_bc: unsafe extern "C" fn(*mut c_void) -> *mut c_void =
                sym(handle, c"LLVMWriteBitcodeToMemoryBuffer");
            let buf_start: unsafe extern "C" fn(*mut c_void) -> *const libc::c_char =
                sym(handle, c"LLVMGetBufferStart");
            let buf_size: unsafe extern "C" fn(*mut c_void) -> usize =
                sym(handle, c"LLVMGetBufferSize");
            let buf_dispose: unsafe extern "C" fn(*mut c_void) =
                sym(handle, c"LLVMDisposeMemoryBuffer");

            let ctx = ctx_create();
            assert!(!ctx.is_null());
            let m = mod_create(c"x86_test".as_ptr(), ctx);
            assert!(!m.is_null());
            set_target(m, c"x86_64-unknown-linux-gnu".as_ptr());

            let i32_ty = i32_type(ctx);
            let f_ty = fn_type(i32_ty, std::ptr::null_mut(), 0, 0);
            let f = add_fn(m, c"test_ret42".as_ptr(), f_ty);
            let bb = append_bb(ctx, f, c"entry".as_ptr());
            let builder = create_builder(ctx);
            pos_builder(builder, bb);
            let c42 = const_int(i32_ty, 42, 0);
            let _ = build_ret(builder, c42);
            dispose_builder(builder);

            let mem_buf = write_bc(m);
            assert!(!mem_buf.is_null());
            let start = buf_start(mem_buf);
            let len = buf_size(mem_buf);
            assert!(!start.is_null() && len > 0);
            let bytes = std::slice::from_raw_parts(start.cast::<u8>(), len).to_vec();
            buf_dispose(mem_buf);
            mod_dispose(m);
            ctx_dispose(ctx);
            libc::dlclose(handle);
            bytes
        };

        assert!(is_llvm_bitcode_bytes(&bc_bytes));
        let obj = compile_bc_to_obj(
            &probe.llvm_lib_path,
            &bc_bytes,
            &BitcodeCodeGenSpec {
                embed_bitcode: true,
                ..Default::default()
            },
        )
        .expect("cross-arch x86_64 compile_bc_to_obj must succeed");
        assert!(crate::elf::is_elf_bytes(&obj));
        let e_machine = u16::from_le_bytes(obj[18..20].try_into().unwrap());
        assert_eq!(e_machine, 62, "expected EM_X86_64 (62)");
        let (ty, flags, align) =
            find_elf64_section(&obj, b".llvmbc").expect("expected .llvmbc section");
        assert_eq!(ty, SHT_PROGBITS);
        assert_ne!(flags & SHF_EXCLUDE, 0);
        assert_eq!(align, 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn repack_rlib_validation_and_bitcode_leak_guard() {
        let dir = TempDir::new().unwrap();
        let rlib_path = dir.path().join("libtest.rlib");
        let clean_o = dir.path().join("clean.rcgu.o");
        let leak_o = dir.path().join("leak.rcgu.o");
        std::fs::write(&clean_o, b"\x7fELFdummy").unwrap();
        std::fs::write(&leak_o, b"BC\xc0\xde_fake_bitcode").unwrap();

        let ar_out = Command::new("ar")
            .arg("rcsD")
            .arg(&rlib_path)
            .arg(&clean_o)
            .arg(&leak_o)
            .output()
            .unwrap();
        assert!(ar_out.status.success());

        assert!(validate_rlib_member_name("@evil.rsp").is_err());
        assert!(extract_rlib_member(&rlib_path, "@evil.rsp").is_err());
        assert!(extract_rlib_member(&rlib_path, "-x").is_err());
        assert!(extract_rlib_member(&rlib_path, "../x").is_err());
        assert!(extract_rlib_member(&rlib_path, "a/b").is_err());
        assert!(extract_rlib_member(&rlib_path, "").is_err());

        for bad_key in ["-x", "@evil.rsp", "../x", "a/b", "missing.rcgu.o"] {
            let mut bad_map = HashMap::new();
            bad_map.insert(bad_key.to_string(), clean_o.clone());
            assert!(
                repack_rlib_with_objects(&rlib_path, &bad_map).is_err(),
                "expected error for key {bad_key:?}"
            );
        }

        // Empty replacements must still catch unreplaced bitcode *.rcgu.o members.
        let err = repack_rlib_with_objects(&rlib_path, &HashMap::new()).unwrap_err();
        assert!(err.to_string().contains("leak.rcgu.o"), "{err:#}");

        // Replacing the leaked member with a valid non-bitcode .o succeeds.
        let mut fix = HashMap::new();
        fix.insert("leak.rcgu.o".to_string(), clean_o);
        repack_rlib_with_objects(&rlib_path, &fix).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn inotify_rcgu_bc_watcher_detects_existing_and_newly_closed_files() {
        let dir = TempDir::new().unwrap();
        let existing_bc = dir.path().join("crate_a.cgu-0.rcgu.bc");
        let non_cgu_bc = dir.path().join("crate_a.bc");
        let rmeta = dir.path().join("libcrate_a.rmeta");
        let dir_named_bc = dir.path().join("sub.rcgu.bc");

        std::fs::write(&existing_bc, b"BC\xc0\xde0").unwrap();
        std::fs::write(&non_cgu_bc, b"BC\xc0\xde_all").unwrap();
        std::fs::write(&rmeta, b"meta").unwrap();
        std::fs::create_dir(&dir_named_bc).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let handle = spawn_rcgu_bc_watcher(dir.path().to_path_buf(), Arc::clone(&stop), tx)
            .expect("spawn_rcgu_bc_watcher should succeed");

        let first = tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv())
            .await
            .expect("timeout waiting for pre-existing .rcgu.bc")
            .expect("channel closed");
        assert_eq!(first, existing_bc);

        // Write and close a new .rcgu.bc file and an ignored .o file.
        let ignored_o = dir.path().join("ignored.o");
        let new_bc = dir.path().join("crate_a.cgu-1.rcgu.bc");
        std::fs::write(&ignored_o, b"obj").unwrap();
        std::fs::write(&new_bc, b"BC\xc0\xde1").unwrap();

        let second = tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv())
            .await
            .expect("timeout waiting for newly closed .rcgu.bc")
            .expect("channel closed");
        assert_eq!(second, new_bc);

        stop.store(true, std::sync::atomic::Ordering::Release);
        tokio::time::timeout(std::time::Duration::from_secs(2), handle)
            .await
            .expect("watcher task did not exit promptly")
            .expect("watcher task panicked");

        // Ensure no unexpected files (like crate_a.bc, .rmeta, sub.rcgu.bc, ignored.o) were emitted.
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn bitcode_codegen_spec_proto_roundtrip_and_validation() {
        let spec = BitcodeCodeGenSpec {
            opt_level: "s".to_string(),
            target_cpu: "znver3".to_string(),
            target_features: "+avx2,+fma".to_string(),
            reloc_model: 2,
            code_model: 3,
            embed_bitcode: false,
        };
        let proto = spec.to_proto();
        let decoded = BitcodeCodeGenSpec::try_from_proto(&proto).unwrap();
        assert_eq!(decoded, spec);

        for opt in ["1", "2", "3", "s", "z"] {
            let p = crate::proto::BitcodeCodeGenSpecProto {
                opt_level: opt.to_string(),
                reloc_model: 0,
                code_model: 0,
                ..Default::default()
            };
            assert!(BitcodeCodeGenSpec::try_from_proto(&p).is_ok());
        }
        for bad_opt in ["0", "4", "", "O2"] {
            let p = crate::proto::BitcodeCodeGenSpecProto {
                opt_level: bad_opt.to_string(),
                reloc_model: 2,
                code_model: 0,
                ..Default::default()
            };
            assert!(
                BitcodeCodeGenSpec::try_from_proto(&p).is_err(),
                "expected error for opt_level={bad_opt:?}"
            );
        }

        let mut bad_reloc = spec.to_proto();
        bad_reloc.reloc_model = 7;
        assert!(BitcodeCodeGenSpec::try_from_proto(&bad_reloc).is_err());

        for bad_cm in [1, 7] {
            let mut bad = spec.to_proto();
            bad.code_model = bad_cm;
            assert!(
                BitcodeCodeGenSpec::try_from_proto(&bad).is_err(),
                "expected error for code_model={bad_cm}"
            );
        }
    }

    #[test]
    fn internal_bitcode_compile_cli_and_thin_archive_rejection() {
        let dir = TempDir::new().unwrap();
        let bc_path = dir.path().join("in.bc");
        let spec_path = dir.path().join("spec.json");
        let out_path = dir.path().join("out.o");
        let dummy_llvm = dir.path().join("libLLVM.so");
        std::fs::write(&dummy_llvm, b"\x7fELFdummy").unwrap();
        std::fs::write(&bc_path, b"BC\xc0\xde_dummy").unwrap();
        std::fs::write(
            &spec_path,
            serde_json::to_vec(&BitcodeCodeGenSpec::default()).unwrap(),
        )
        .unwrap();

        let s = |p: &Path| p.to_string_lossy().to_string();

        // Missing flags
        assert!(run_internal_bitcode_compile_cli(&[]).is_err());
        assert!(
            run_internal_bitcode_compile_cli(&[
                "--llvm-lib".into(),
                s(&dummy_llvm),
                "--input".into(),
                s(&bc_path),
                "--spec".into(),
                s(&spec_path),
            ])
            .is_err()
        );
        // Missing value
        assert!(
            run_internal_bitcode_compile_cli(&[
                "--llvm-lib".into(),
                s(&dummy_llvm),
                "--input".into(),
                s(&bc_path),
                "--spec".into(),
                s(&spec_path),
                "--output".into(),
            ])
            .is_err()
        );
        // Unknown flag
        assert!(
            run_internal_bitcode_compile_cli(&[
                "--bogus".into(),
                "1".into(),
                "--llvm-lib".into(),
                s(&dummy_llvm),
                "--input".into(),
                s(&bc_path),
                "--spec".into(),
                s(&spec_path),
                "--output".into(),
                s(&out_path),
            ])
            .is_err()
        );
        // Duplicate flag
        assert!(
            run_internal_bitcode_compile_cli(&[
                "--llvm-lib".into(),
                s(&dummy_llvm),
                "--llvm-lib".into(),
                s(&dummy_llvm),
                "--input".into(),
                s(&bc_path),
                "--spec".into(),
                s(&spec_path),
                "--output".into(),
                s(&out_path),
            ])
            .is_err()
        );

        // Oversized spec rejected before compilation
        let big_spec = dir.path().join("big_spec.json");
        std::fs::write(&big_spec, vec![b' '; MAX_BITCODE_SPEC_BYTES + 1]).unwrap();
        let spec_err = run_internal_bitcode_compile_cli(&[
            "--llvm-lib".into(),
            s(&dummy_llvm),
            "--input".into(),
            s(&bc_path),
            "--spec".into(),
            s(&big_spec),
            "--output".into(),
            s(&out_path),
        ])
        .unwrap_err();
        assert!(
            spec_err.to_string().contains("exceeds max size"),
            "{spec_err:#}"
        );

        // Oversized input rejected (sparse file avoids disk usage)
        let big_bc = dir.path().join("big.bc");
        let f = std::fs::File::create(&big_bc).unwrap();
        f.set_len((MAX_BITCODE_INPUT_BYTES + 1) as u64).unwrap();
        drop(f);
        let input_err = run_internal_bitcode_compile_cli(&[
            "--llvm-lib".into(),
            s(&dummy_llvm),
            "--input".into(),
            s(&big_bc),
            "--spec".into(),
            s(&spec_path),
            "--output".into(),
            s(&out_path),
        ])
        .unwrap_err();
        assert!(
            input_err.to_string().contains("exceeds max size"),
            "{input_err:#}"
        );
        let _ = std::fs::remove_file(&big_bc);

        // GNU thin archive (!<thin>\n) rejected by verify_standard_ar_magic, list, extract, repack
        let thin_rlib = dir.path().join("libthin.rlib");
        std::fs::write(&thin_rlib, b"!<thin>\nfoo.rcgu.o/  0 0 0 644 4 `\n/etc\n").unwrap();
        let mut thin_file = std::fs::File::open(&thin_rlib).unwrap();
        let magic_err = verify_standard_ar_magic(&mut thin_file).unwrap_err();
        assert!(
            magic_err.to_string().contains("thin"),
            "expected thin archive error, got {magic_err:#}"
        );
        assert!(list_rlib_members(&thin_rlib).is_err());
        assert!(extract_rlib_member(&thin_rlib, "foo.rcgu.o").is_err());
        assert!(repack_rlib_with_objects(&thin_rlib, &HashMap::new()).is_err());

        #[cfg(target_os = "linux")]
        {
            let sysroot = host_rustc_sysroot();
            let probe = probe_llvm_lib_for_toolchain(&sysroot)
                .expect("host rustc sysroot must contain usable libLLVM.so");
            let lib_rs = dir.path().join("cli_lib.rs");
            std::fs::write(
                &lib_rs,
                "#[inline(never)]\npub fn answer(x: i32) -> i32 { x.wrapping_add(42) }\n",
            )
            .unwrap();
            let emit_dir = dir.path().join("emit");
            std::fs::create_dir_all(&emit_dir).unwrap();
            let rustc_out = Command::new("rustc")
                .arg("--crate-name")
                .arg("cli_lib")
                .arg("--crate-type")
                .arg("rlib")
                .args([
                    "-C",
                    "opt-level=2",
                    "-C",
                    "codegen-units=1",
                    "--emit=llvm-bc",
                    "-C",
                    "linker-plugin-lto",
                    "-C",
                    "no-prepopulate-passes",
                    "-C",
                    "lto=no",
                    "-C",
                    "embed-bitcode=yes",
                ])
                .arg("--out-dir")
                .arg(&emit_dir)
                .arg(&lib_rs)
                .output()
                .unwrap();
            assert!(
                rustc_out.status.success(),
                "rustc failed: {}",
                String::from_utf8_lossy(&rustc_out.stderr)
            );
            let real_bc = std::fs::read_dir(&emit_dir)
                .unwrap()
                .flatten()
                .map(|e| e.path())
                .find(|p| p.extension().and_then(|e| e.to_str()) == Some("bc"))
                .expect("expected .bc file from rustc");
            let real_out = dir.path().join("real_compiled.o");

            run_internal_bitcode_compile_cli(&[
                "--llvm-lib".into(),
                s(&probe.llvm_lib_path),
                "--input".into(),
                s(&real_bc),
                "--spec".into(),
                s(&spec_path),
                "--output".into(),
                s(&real_out),
            ])
            .expect("run_internal_bitcode_compile_cli must succeed on real .bc");
            let obj_bytes = std::fs::read(&real_out).unwrap();
            assert!(crate::elf::is_elf_bytes(&obj_bytes));
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn rcgu_bc_watcher_stops_at_max_watched_bitcode_cgus() {
        // Case 1: pre-existing + live inotify writes exceeding MAX_WATCHED_BITCODE_CGUS.
        let dir_live = TempDir::new().unwrap();
        let pre_count = MAX_WATCHED_BITCODE_CGUS - 10;
        for idx in 0..pre_count {
            std::fs::write(
                dir_live.path().join(format!("cgu_{idx:04}.rcgu.bc")),
                b"BC\xc0\xde",
            )
            .unwrap();
        }
        // Non-.rcgu.bc files must not count toward MAX_WATCHED_BITCODE_CGUS.
        for idx in 0..10 {
            std::fs::write(
                dir_live.path().join(format!("ignored_{idx:02}.o")),
                b"obj",
            )
            .unwrap();
        }

        let stop = Arc::new(AtomicBool::new(false));
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let handle = spawn_rcgu_bc_watcher(dir_live.path().to_path_buf(), Arc::clone(&stop), tx)
            .expect("spawn_rcgu_bc_watcher should succeed");

        for idx in pre_count..(MAX_WATCHED_BITCODE_CGUS + 20) {
            std::fs::write(
                dir_live.path().join(format!("cgu_{idx:04}.rcgu.bc")),
                b"BC\xc0\xde",
            )
            .unwrap();
        }

        tokio::time::timeout(std::time::Duration::from_secs(5), handle)
            .await
            .expect("watcher should exit cleanly upon hitting MAX_WATCHED_BITCODE_CGUS")
            .expect("watcher task panicked");

        let mut emitted = HashSet::new();
        while let Some(path) = rx.recv().await {
            emitted.insert(path);
        }
        assert_eq!(emitted.len(), MAX_WATCHED_BITCODE_CGUS);

        // Case 2: initial scan alone already exceeds MAX_WATCHED_BITCODE_CGUS.
        let dir_pre = TempDir::new().unwrap();
        for idx in 0..(MAX_WATCHED_BITCODE_CGUS + 20) {
            std::fs::write(
                dir_pre.path().join(format!("pre_{idx:04}.rcgu.bc")),
                b"BC\xc0\xde",
            )
            .unwrap();
        }
        let stop2 = Arc::new(AtomicBool::new(false));
        let (tx2, mut rx2) = tokio::sync::mpsc::unbounded_channel();
        let handle2 = spawn_rcgu_bc_watcher(dir_pre.path().to_path_buf(), stop2, tx2)
            .expect("spawn_rcgu_bc_watcher should succeed");
        tokio::time::timeout(std::time::Duration::from_secs(2), handle2)
            .await
            .expect("initial-cap watcher should exit immediately")
            .expect("watcher task panicked");
        let mut emitted2 = HashSet::new();
        while let Some(path) = rx2.recv().await {
            emitted2.insert(path);
        }
        assert_eq!(emitted2.len(), MAX_WATCHED_BITCODE_CGUS);
    }

    #[cfg(target_os = "linux")]
    fn find_macho64_section<'a>(
        obj_bytes: &'a [u8],
        segname_target: &str,
        sectname_target: &str,
    ) -> Option<&'a [u8]> {
        if obj_bytes.len() < 32 || obj_bytes[0..4] != [0xcf, 0xfa, 0xed, 0xfe] {
            return None;
        }
        let ncmds = u32::from_le_bytes(obj_bytes[16..20].try_into().ok()?) as usize;
        let mut off = 32usize;
        for _ in 0..ncmds {
            let cmd = u32::from_le_bytes(obj_bytes.get(off..off + 4)?.try_into().ok()?);
            let cmdsize = u32::from_le_bytes(obj_bytes.get(off + 4..off + 8)?.try_into().ok()?) as usize;
            if cmdsize < 8 || off + cmdsize > obj_bytes.len() {
                return None;
            }
            if cmd == 0x19 {
                let nsects =
                    u32::from_le_bytes(obj_bytes.get(off + 64..off + 68)?.try_into().ok()?) as usize;
                let mut sec_off = off + 72;
                for _ in 0..nsects {
                    if sec_off + 80 > off + cmdsize {
                        return None;
                    }
                    let sect_raw = &obj_bytes[sec_off..sec_off + 16];
                    let seg_raw = &obj_bytes[sec_off + 16..sec_off + 32];
                    fn trim_nul(b: &[u8]) -> Option<&str> {
                        let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
                        std::str::from_utf8(&b[..end]).ok()
                    }
                    if trim_nul(seg_raw) == Some(segname_target)
                        && trim_nul(sect_raw) == Some(sectname_target)
                    {
                        let size = u64::from_le_bytes(
                            obj_bytes[sec_off + 40..sec_off + 48].try_into().ok()?,
                        ) as usize;
                        let fileoff = u32::from_le_bytes(
                            obj_bytes[sec_off + 48..sec_off + 52].try_into().ok()?,
                        ) as usize;
                        return obj_bytes.get(fileoff..fileoff.checked_add(size)?);
                    }
                    sec_off += 80;
                }
            }
            off += cmdsize;
        }
        None
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn compile_bc_to_obj_darwin_embed_bitcode_emits_macho_llvm_bitcode_section() {
        let toolchains = crate::worker::toolchain::discover_toolchains();
        let tc = toolchains
            .into_iter()
            .find(|t| {
                t.llvm_lib_path.is_some()
                    && t.info
                        .llvm_targets
                        .iter()
                        .any(|arch| arch == "aarch64")
                    && t.info
                        .target_triples
                        .iter()
                        .any(|tr| tr == "aarch64-apple-darwin")
            })
            .expect("expected Linux toolchain with aarch64-apple-darwin target and libLLVM.so");
        let llvm_lib_path = tc.llvm_lib_path.unwrap();

        let dir = TempDir::new().unwrap();
        let lib_rs = dir.path().join("darwin_bc_test.rs");
        std::fs::write(
            &lib_rs,
            "#[inline(never)]\npub fn darwin_add(a: i32, b: i32) -> i32 { a.wrapping_add(b) }\n",
        )
        .unwrap();
        let emit_dir = dir.path().join("emit");
        std::fs::create_dir_all(&emit_dir).unwrap();
        let rustc_out = Command::new(&tc.rustc_bin)
            .args([
                "--crate-name",
                "darwin_bc_test",
                "--crate-type",
                "rlib",
                "--target",
                "aarch64-apple-darwin",
                "-C",
                "opt-level=2",
                "-C",
                "codegen-units=1",
                "--emit=llvm-bc",
                "-C",
                "linker-plugin-lto",
                "-C",
                "no-prepopulate-passes",
                "-C",
                "lto=no",
                "-C",
                "embed-bitcode=yes",
            ])
            .arg("--out-dir")
            .arg(&emit_dir)
            .arg(&lib_rs)
            .output()
            .unwrap();
        assert!(
            rustc_out.status.success(),
            "rustc --target aarch64-apple-darwin --emit=llvm-bc failed: {}",
            String::from_utf8_lossy(&rustc_out.stderr)
        );
        let bc_path = std::fs::read_dir(&emit_dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| p.extension().and_then(|e| e.to_str()) == Some("bc"))
            .expect("expected emitted .bc file");
        let bc_bytes = std::fs::read(&bc_path).unwrap();
        assert!(is_llvm_bitcode_bytes(&bc_bytes));

        let spec = BitcodeCodeGenSpec {
            opt_level: "2".to_string(),
            embed_bitcode: true,
            ..Default::default()
        };
        let obj_bytes = compile_bc_to_obj(&llvm_lib_path, &bc_bytes, &spec)
            .expect("compile_bc_to_obj on aarch64-apple-darwin must succeed");
        assert!(
            is_valid_bitcode_object_bytes(&obj_bytes, Some("aarch64-apple-darwin")),
            "expected valid ARM64 Mach-O MH_OBJECT"
        );
        let bitcode_sec = find_macho64_section(&obj_bytes, "__LLVM", "__bitcode")
            .expect("expected __LLVM,__bitcode section in Darwin Mach-O object");
        assert!(
            is_llvm_bitcode_bytes(bitcode_sec),
            "expected __LLVM,__bitcode section to start with LLVM bitcode magic"
        );
        let cmdline_sec = find_macho64_section(&obj_bytes, "__LLVM", "__cmdline")
            .expect("expected __LLVM,__cmdline section in Darwin Mach-O object");
        assert_eq!(cmdline_sec, &[0u8]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn repack_rlib_with_objects_for_target_darwin_produces_bsd_archive_with_llvm_ar() {
        let llvm_ar = crate::worker::toolchain::discover_darwin_llvm_ar(None)
            .expect("expected llvm-ar installed on Linux test host");
        let tc = crate::worker::toolchain::discover_toolchains()
            .into_iter()
            .find(|t| {
                t.llvm_lib_path.is_some()
                    && t.info.llvm_targets.iter().any(|arch| arch == "aarch64")
                    && t.info
                        .target_triples
                        .iter()
                        .any(|tr| tr == "aarch64-apple-darwin")
            })
            .expect("expected Linux toolchain with aarch64-apple-darwin target and libLLVM.so");
        let llvm_lib_path = tc.llvm_lib_path.unwrap();

        let dir = TempDir::new().unwrap();
        let lib_rs = dir.path().join("demo.rs");
        std::fs::write(
            &lib_rs,
            "#[inline(never)]\npub fn darwin_demo(x: i32) -> i32 { x.wrapping_mul(3) }\n",
        )
        .unwrap();
        let out_dir = dir.path().join("out");
        std::fs::create_dir_all(&out_dir).unwrap();
        let rustc_out = Command::new(&tc.rustc_bin)
            .args([
                "--crate-name",
                "demo",
                "--crate-type",
                "rlib",
                "--target",
                "aarch64-apple-darwin",
                "-C",
                "opt-level=2",
                "-C",
                "codegen-units=1",
                "--emit=metadata,link,llvm-bc",
                "-C",
                "linker-plugin-lto",
                "-C",
                "no-prepopulate-passes",
                "-C",
                "lto=no",
                "-C",
                "embed-bitcode=yes",
            ])
            .arg("--out-dir")
            .arg(&out_dir)
            .arg(&lib_rs)
            .output()
            .unwrap();
        assert!(
            rustc_out.status.success(),
            "rustc --target aarch64-apple-darwin failed: {}",
            String::from_utf8_lossy(&rustc_out.stderr)
        );

        let rlib_path = out_dir.join("libdemo.rlib");
        let members_before = list_rlib_members_with_ar(&rlib_path, Some(&llvm_ar))
            .expect("list_rlib_members_with_ar before repack must succeed");
        let rcgu_member = members_before
            .iter()
            .find(|m| m.ends_with(".rcgu.o"))
            .cloned()
            .expect("expected .rcgu.o member in Darwin rlib");
        let orig_member_bytes =
            extract_rlib_member_with_ar(&rlib_path, &rcgu_member, Some(&llvm_ar))
                .expect("extract_rlib_member_with_ar of bitcode member must succeed");
        assert!(
            is_llvm_bitcode_bytes(&orig_member_bytes),
            "expected Darwin-wrapped LLVM bitcode in original .rcgu.o"
        );

        let compiled_obj_bytes = compile_bc_to_obj(
            &llvm_lib_path,
            &orig_member_bytes,
            &BitcodeCodeGenSpec {
                opt_level: "2".to_string(),
                embed_bitcode: true,
                ..Default::default()
            },
        )
        .expect("compile_bc_to_obj on extracted Darwin bitcode must succeed");
        assert!(is_valid_bitcode_object_bytes(
            &compiled_obj_bytes,
            Some("aarch64-apple-darwin")
        ));
        let replacement_obj = dir.path().join("compiled_cgu0.o");
        std::fs::write(&replacement_obj, &compiled_obj_bytes).unwrap();

        let mut replacements = HashMap::new();
        replacements.insert(rcgu_member.clone(), replacement_obj);

        // Fail closed when use_darwin_format == true and ar_bin == None.
        let err = repack_rlib_with_objects_for_target(&rlib_path, &replacements, None, true)
            .expect_err("use_darwin_format without llvm-ar must fail closed");
        assert!(
            err.to_string().contains("requires llvm-ar"),
            "unexpected error: {err:#}"
        );

        repack_rlib_with_objects_for_target(&rlib_path, &replacements, Some(&llvm_ar), true)
            .expect("darwin repack with llvm-ar must succeed");

        let members = list_rlib_members_with_ar(&rlib_path, Some(&llvm_ar))
            .expect("list_rlib_members_with_ar must succeed");
        assert!(members.contains(&rcgu_member));
        assert!(members.contains(&"lib.rmeta".to_string()));
        assert!(
            members.iter().all(|m| !m.ends_with('/')),
            "BSD/Darwin archive member names must not have GNU '/' suffix: {members:?}"
        );

        let extracted = extract_rlib_member_with_ar(&rlib_path, &rcgu_member, Some(&llvm_ar))
            .expect("extract_rlib_member_with_ar must succeed");
        assert_eq!(extracted, compiled_obj_bytes);
    }

    #[test]
    fn find_llvm_lib_path_bitcode_reader_and_cgu_id_validation() {
        // 1. find_llvm_lib_path_for_toolchain: rejects non-ELF, finds mock ELF without dlopen.
        let dir = TempDir::new().unwrap();
        let lib_dir = dir.path().join("lib");
        std::fs::create_dir_all(&lib_dir).unwrap();
        std::fs::write(lib_dir.join("libLLVM.so.18"), b"not-an-elf-file").unwrap();
        assert!(find_llvm_lib_path_for_toolchain(dir.path()).is_none());

        let mock_elf_path = lib_dir.join("libLLVM.so.19");
        std::fs::write(&mock_elf_path, b"\x7fELFnot-dlopenable-mock").unwrap();
        #[cfg(target_os = "linux")]
        {
            let found = find_llvm_lib_path_for_toolchain(dir.path()).unwrap();
            assert_eq!(found, std::fs::canonicalize(&mock_elf_path).unwrap());
        }
        #[cfg(not(target_os = "linux"))]
        {
            assert!(find_llvm_lib_path_for_toolchain(dir.path()).is_none());
        }

        // 2. is_llvm_bitcode_reader: raw bitcode, Darwin wrappers with arbitrary valid offsets,
        //    < 4 byte members, invalid offsets, and non-bitcode.
        let mut raw_with_prefix = vec![0xaa; 10];
        raw_with_prefix.extend_from_slice(&LLVM_BITCODE_MAGIC);
        raw_with_prefix.extend_from_slice(&[0u8; 8]);
        let mut cursor = std::io::Cursor::new(&raw_with_prefix);
        assert!(is_llvm_bitcode_reader(&mut cursor, 10, 12).unwrap());
        assert!(!is_llvm_bitcode_reader(&mut cursor, 10, 3).unwrap());
        assert!(!is_llvm_bitcode_reader(&mut cursor, 0, 10).unwrap());

        // Darwin wrapper with offset = 20 at start_offset = 7
        let mut wrapper_20 = vec![0u8; 7];
        wrapper_20.extend_from_slice(&LLVM_BITCODE_WRAPPER_MAGIC);
        wrapper_20.extend_from_slice(&0u32.to_le_bytes()); // version
        wrapper_20.extend_from_slice(&20u32.to_le_bytes()); // offset = 20
        wrapper_20.extend_from_slice(&4u32.to_le_bytes()); // size
        wrapper_20.extend_from_slice(&0u32.to_le_bytes()); // cputype
        wrapper_20.extend_from_slice(&LLVM_BITCODE_MAGIC);
        let mut cur20 = std::io::Cursor::new(&wrapper_20);
        assert!(is_llvm_bitcode_reader(&mut cur20, 7, 24).unwrap());
        // Truncated len (< offset + 4) must be rejected cleanly
        assert!(!is_llvm_bitcode_reader(&mut cur20, 7, 23).unwrap());

        // Darwin wrapper with arbitrary valid offset = 32
        let mut wrapper_32 = Vec::new();
        wrapper_32.extend_from_slice(&LLVM_BITCODE_WRAPPER_MAGIC);
        wrapper_32.extend_from_slice(&0u32.to_le_bytes());
        wrapper_32.extend_from_slice(&32u32.to_le_bytes());
        wrapper_32.extend_from_slice(&4u32.to_le_bytes());
        wrapper_32.extend_from_slice(&0u32.to_le_bytes());
        wrapper_32.extend_from_slice(&[0u8; 12]); // padding to offset 32
        wrapper_32.extend_from_slice(&LLVM_BITCODE_MAGIC);
        let mut cur32 = std::io::Cursor::new(&wrapper_32);
        assert!(is_llvm_bitcode_reader(&mut cur32, 0, wrapper_32.len() as u64).unwrap());

        // Invalid wrapper offset < 20
        let mut bad_small_off = wrapper_20[7..].to_vec();
        bad_small_off[8..12].copy_from_slice(&16u32.to_le_bytes());
        let mut cur_bad_off = std::io::Cursor::new(&bad_small_off);
        assert!(!is_llvm_bitcode_reader(&mut cur_bad_off, 0, bad_small_off.len() as u64).unwrap());

        // Wrapper whose inner magic is not LLVM bitcode
        let mut bad_inner = wrapper_20[7..].to_vec();
        bad_inner[20..24].copy_from_slice(b"NOPE");
        let mut cur_bad_inner = std::io::Cursor::new(&bad_inner);
        assert!(!is_llvm_bitcode_reader(&mut cur_bad_inner, 0, bad_inner.len() as u64).unwrap());

        // Invalid wrapper offset > len (offset + 4 > len)
        let mut cur_max_off = wrapper_20[7..].to_vec();
        cur_max_off[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        let mut cur_max = std::io::Cursor::new(&cur_max_off);
        assert!(!is_llvm_bitcode_reader(&mut cur_max, 0, cur_max_off.len() as u64).unwrap());

        // Overflowing start_offset + offset
        let mut cur_overflow = std::io::Cursor::new(&wrapper_20[7..]);
        assert!(!is_llvm_bitcode_reader(&mut cur_overflow, 0, 20).unwrap());

        struct ShiftedReader<'a> {
            base: u64,
            pos: usize,
            data: &'a [u8],
        }
        impl std::io::Read for ShiftedReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let avail = self.data.get(self.pos..).unwrap_or(&[]);
                let n = buf.len().min(avail.len());
                buf[..n].copy_from_slice(&avail[..n]);
                self.pos += n;
                Ok(n)
            }
        }
        impl std::io::Seek for ShiftedReader<'_> {
            fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
                let std::io::SeekFrom::Start(abs) = pos else {
                    return Err(std::io::Error::other("unsupported seek"));
                };
                let rel = abs
                    .checked_sub(self.base)
                    .ok_or_else(|| std::io::Error::other("before base"))?;
                self.pos = usize::try_from(rel).unwrap_or(usize::MAX);
                Ok(abs)
            }
        }
        let mut shifted_data = wrapper_20[7..].to_vec();
        shifted_data[8..12].copy_from_slice(&30u32.to_le_bytes());
        let base = u64::MAX - 24;
        let mut shifted = ShiftedReader {
            base,
            pos: 0,
            data: &shifted_data,
        };
        assert!(!is_llvm_bitcode_reader(&mut shifted, base, 34).unwrap());

        // 3. validate_bitcode_cgu_id
        assert!(validate_bitcode_cgu_id("my_crate.cgu-0.rcgu"));
        assert!(validate_bitcode_cgu_id(&"a".repeat(crate::guest_proto::MAX_BITCODE_CGU_ID_BYTES)));
        assert!(!validate_bitcode_cgu_id(""));
        assert!(!validate_bitcode_cgu_id("."));
        assert!(!validate_bitcode_cgu_id(".."));
        assert!(!validate_bitcode_cgu_id("a/b"));
        assert!(!validate_bitcode_cgu_id("a\\b"));
        assert!(!validate_bitcode_cgu_id("a\0b"));
        assert!(!validate_bitcode_cgu_id("a\nb"));
        assert!(!validate_bitcode_cgu_id(
            &"a".repeat(crate::guest_proto::MAX_BITCODE_CGU_ID_BYTES + 1)
        ));
    }

    fn make_minimal_valid_coff_x86_64_obj() -> Vec<u8> {
        let mut buf = vec![0u8; 20 + 40 + 4];
        // IMAGE_FILE_HEADER: Machine = AMD64 (0x8664), NumberOfSections = 1, PtrToSymtab = 0, NumSymbols = 0, OptHdr = 0
        buf[0..2].copy_from_slice(&0x8664u16.to_le_bytes());
        buf[2..4].copy_from_slice(&1u16.to_le_bytes());
        // IMAGE_SECTION_HEADER: ".text"
        buf[20..28].copy_from_slice(b".text\0\0\0");
        buf[36..40].copy_from_slice(&4u32.to_le_bytes()); // SizeOfRawData = 4
        buf[40..44].copy_from_slice(&60u32.to_le_bytes()); // PointerToRawData = 60
        buf[56..60].copy_from_slice(&0x6000_0020u32.to_le_bytes()); // CNT_CODE | MEM_EXECUTE | MEM_READ
        buf[60..64].copy_from_slice(&[0xc3, 0x90, 0x90, 0x90]);
        buf
    }

    #[test]
    fn is_valid_bitcode_object_bytes_accepts_coff_x86_64_for_windows_msvc_and_none_triple() {
        let coff = make_minimal_valid_coff_x86_64_obj();
        assert!(is_valid_bitcode_object_bytes(
            &coff,
            Some("x86_64-pc-windows-msvc")
        ));
        assert!(is_valid_bitcode_object_bytes(&coff, None));
        assert!(!is_valid_bitcode_object_bytes(
            &coff,
            Some("x86_64-unknown-linux-gnu")
        ));
        assert!(!is_valid_bitcode_object_bytes(
            &coff,
            Some("aarch64-apple-darwin")
        ));
        assert!(!is_valid_bitcode_object_bytes(
            &coff,
            Some("aarch64-pc-windows-msvc")
        ));
        assert!(!is_valid_bitcode_object_bytes(
            b"MZ\x90\x00not-a-coff-object",
            Some("x86_64-pc-windows-msvc")
        ));
        assert!(!is_valid_bitcode_object_bytes(
            b"MZ\x90\x00not-a-coff-object",
            None
        ));
    }

    #[test]
    fn rlib_archive_format_and_windows_msvc_module_triple_detection() {
        assert_eq!(
            RlibArchiveFormat::from_target_triple("x86_64-unknown-linux-gnu"),
            RlibArchiveFormat::Gnu
        );
        assert!(!RlibArchiveFormat::Gnu.requires_llvm_ar());
        assert_eq!(RlibArchiveFormat::Gnu.llvm_ar_format_arg(), None);

        assert_eq!(
            RlibArchiveFormat::from_target_triple("aarch64-apple-darwin"),
            RlibArchiveFormat::Darwin
        );
        assert!(RlibArchiveFormat::Darwin.requires_llvm_ar());
        assert_eq!(
            RlibArchiveFormat::Darwin.llvm_ar_format_arg(),
            Some("--format=darwin")
        );

        assert_eq!(
            RlibArchiveFormat::from_target_triple("x86_64-pc-windows-msvc"),
            RlibArchiveFormat::Coff
        );
        assert!(RlibArchiveFormat::Coff.requires_llvm_ar());
        assert_eq!(
            RlibArchiveFormat::Coff.llvm_ar_format_arg(),
            Some("--format=coff")
        );

        #[cfg(target_os = "linux")]
        {
            assert!(linux_impl::is_windows_msvc_module_triple(
                "x86_64-pc-windows-msvc"
            ));
            assert!(linux_impl::is_windows_msvc_module_triple(
                "x86_64-pc-windows-msvc19.38.0"
            ));
            assert!(!linux_impl::is_windows_msvc_module_triple(
                "x86_64-unknown-linux-gnu"
            ));
            assert!(!linux_impl::is_windows_msvc_module_triple(
                "aarch64-apple-darwin"
            ));
        }
    }

    #[test]
    fn repack_rlib_with_objects_for_format_coff_requires_llvm_ar_and_repacks_coff_archive() {
        let dir = TempDir::new().unwrap();
        let long_member = "long_crate_name_test.rcgu.o";
        let rlib_path = dir.path().join("libcoff_test.rlib");

        // 1. Fail-closed when ar_bin is None for RlibArchiveFormat::Coff.
        let mut fake_replacements = HashMap::new();
        fake_replacements.insert(long_member.to_string(), dir.path().join("missing.o"));
        let err = repack_rlib_with_objects_for_format(
            &rlib_path,
            &fake_replacements,
            None,
            RlibArchiveFormat::Coff,
        )
        .expect_err("Coff format without llvm-ar must fail closed");
        assert!(
            err.to_string().contains("requires llvm-ar"),
            "unexpected error: {err:#}"
        );

        // 2. When llvm-ar is available on the test host, construct a synthetic COFF .rlib via
        //    `<llvm-ar> --format=coff rcSD` containing lib.rmeta + >16-char bitcode member,
        //    repack with a valid COFF x86_64 .obj, and verify no bitcode + `\0` longname table.
        let Some(llvm_ar) = crate::worker::toolchain::discover_darwin_llvm_ar(None) else {
            eprintln!(
                "skipping live llvm-ar COFF repack check: no llvm-ar installed on test host"
            );
            return;
        };

        let rmeta_src = dir.path().join("lib.rmeta");
        std::fs::write(&rmeta_src, b"rust\0\0\0\x01metadata").unwrap();
        let bc_src = dir.path().join(long_member);
        let mut fake_bc = LLVM_BITCODE_MAGIC.to_vec();
        fake_bc.extend_from_slice(&[0u8; 16]);
        std::fs::write(&bc_src, &fake_bc).unwrap();

        let init_out = Command::new(&llvm_ar)
            .args(["--format=coff", "rcSD"])
            .arg(&rlib_path)
            .arg(&rmeta_src)
            .arg(&bc_src)
            .output()
            .expect("failed to invoke llvm-ar --format=coff rcSD");
        assert!(
            init_out.status.success(),
            "llvm-ar --format=coff rcSD failed: {}",
            String::from_utf8_lossy(&init_out.stderr)
        );

        let valid_coff_obj = make_minimal_valid_coff_x86_64_obj();
        let obj_path = dir.path().join("compiled_cgu0.o");
        std::fs::write(&obj_path, &valid_coff_obj).unwrap();

        let mut replacements = HashMap::new();
        replacements.insert(long_member.to_string(), obj_path);

        repack_rlib_with_objects_for_format(
            &rlib_path,
            &replacements,
            Some(&llvm_ar),
            RlibArchiveFormat::Coff,
        )
        .expect("Coff repack with llvm-ar must succeed");

        let members = list_rlib_members_with_ar(&rlib_path, Some(&llvm_ar))
            .expect("list_rlib_members_with_ar must succeed");
        assert!(members.contains(&"lib.rmeta".to_string()));
        assert!(members.contains(&long_member.to_string()));

        let extracted = extract_rlib_member_with_ar(&rlib_path, long_member, Some(&llvm_ar))
            .expect("extract_rlib_member_with_ar must succeed");
        assert_eq!(extracted, valid_coff_obj);

        let rlib_bytes = std::fs::read(&rlib_path).unwrap();
        let mut cursor = std::io::Cursor::new(&rlib_bytes);
        crate::worker::guest_verify::verify_rlib_has_no_bitcode_members(
            &mut cursor,
            rlib_bytes.len() as u64,
            "libcoff_test.rlib",
        )
        .expect("verify_rlib_has_no_bitcode_members must accept repacked COFF .rlib");

        // Verify the `//` longname table uses `\0`-terminated COFF entries.
        let mut pos = 8usize;
        let mut found_coff_longnames = false;
        while pos + 60 <= rlib_bytes.len() {
            let hdr = &rlib_bytes[pos..pos + 60];
            let name = &hdr[0..16];
            let size_str = std::str::from_utf8(&hdr[48..58]).unwrap().trim();
            let size: usize = size_str.parse().unwrap();
            let payload_start = pos + 60;
            let payload_end = payload_start + size;
            if name.starts_with(b"// ") || name == b"//              " {
                let raw_payload = &rlib_bytes[payload_start..payload_end];
                let payload = raw_payload.strip_suffix(b"\n").unwrap_or(raw_payload);
                assert!(
                    payload.ends_with(b"\0") && !payload.contains(&b'\n'),
                    "expected COFF NUL-terminated `//` longname table, got {raw_payload:?}"
                );
                assert!(
                    payload
                        .windows(long_member.len() + 1)
                        .any(|w| &w[..long_member.len()] == long_member.as_bytes()
                            && w[long_member.len()] == 0),
                    "expected {long_member} NUL-terminated in `//` table: {payload:?}"
                );
                found_coff_longnames = true;
                break;
            }
            pos = payload_end + (size & 1);
        }
        assert!(
            found_coff_longnames,
            "expected `//` longname member in repacked COFF .rlib"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn resolve_llvm_opt_pass_maps_size_levels_for_llvm_23_and_older() {
        for ver in [None, Some(19), Some(22)] {
            assert_eq!(
                linux_impl::resolve_llvm_opt_pass_and_codegen_level("1", ver).unwrap(),
                ("default<O1>", 1)
            );
            assert_eq!(
                linux_impl::resolve_llvm_opt_pass_and_codegen_level("2", ver).unwrap(),
                ("default<O2>", 2)
            );
            assert_eq!(
                linux_impl::resolve_llvm_opt_pass_and_codegen_level("3", ver).unwrap(),
                ("default<O3>", 3)
            );
            assert_eq!(
                linux_impl::resolve_llvm_opt_pass_and_codegen_level("s", ver).unwrap(),
                ("default<Os>", 2)
            );
            assert_eq!(
                linux_impl::resolve_llvm_opt_pass_and_codegen_level("z", ver).unwrap(),
                ("default<Oz>", 2)
            );
        }
        for ver in [Some(23), Some(24)] {
            assert_eq!(
                linux_impl::resolve_llvm_opt_pass_and_codegen_level("1", ver).unwrap(),
                ("default<O1>", 1)
            );
            assert_eq!(
                linux_impl::resolve_llvm_opt_pass_and_codegen_level("2", ver).unwrap(),
                ("default<O2>", 2)
            );
            assert_eq!(
                linux_impl::resolve_llvm_opt_pass_and_codegen_level("3", ver).unwrap(),
                ("default<O3>", 3)
            );
            assert_eq!(
                linux_impl::resolve_llvm_opt_pass_and_codegen_level("s", ver).unwrap(),
                ("default<O2>", 2)
            );
            assert_eq!(
                linux_impl::resolve_llvm_opt_pass_and_codegen_level("z", ver).unwrap(),
                ("default<O2>", 2)
            );
        }
        for bad in ["0", "4", "", "Os"] {
            assert!(linux_impl::resolve_llvm_opt_pass_and_codegen_level(bad, Some(23)).is_err());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn compile_bc_to_obj_supports_opt_level_s_and_z() {
        let tc = crate::worker::toolchain::discover_toolchains()
            .into_iter()
            .find(|t| t.llvm_lib_path.is_some())
            .expect("expected Linux toolchain with libLLVM.so");
        let llvm_lib_path = tc.llvm_lib_path.unwrap();
        let dir = TempDir::new().unwrap();
        let lib_rs = dir.path().join("size_opt.rs");
        std::fs::write(
            &lib_rs,
            "#[inline(never)]\npub fn size_add(a: u32, b: u32) -> u32 { a.wrapping_add(b) }\n",
        )
        .unwrap();

        for opt in ["s", "z"] {
            let emit_dir = dir.path().join(format!("emit_{opt}"));
            std::fs::create_dir_all(&emit_dir).unwrap();
            let rustc_out = Command::new(&tc.rustc_bin)
                .args([
                    "--crate-name",
                    "size_opt",
                    "--crate-type",
                    "rlib",
                    "--emit=llvm-bc",
                    "-C",
                    &format!("opt-level={opt}"),
                    "-C",
                    "codegen-units=1",
                    "-C",
                    "no-prepopulate-passes",
                    "-C",
                    "lto=no",
                ])
                .arg("--out-dir")
                .arg(&emit_dir)
                .arg(&lib_rs)
                .output()
                .unwrap();
            assert!(
                rustc_out.status.success(),
                "rustc -C opt-level={opt} failed: {}",
                String::from_utf8_lossy(&rustc_out.stderr)
            );
            let bc_path = std::fs::read_dir(&emit_dir)
                .unwrap()
                .flatten()
                .map(|e| e.path())
                .find(|p| p.extension().and_then(|e| e.to_str()) == Some("bc"))
                .expect("expected emitted .bc file");
            let bc_bytes = std::fs::read(&bc_path).unwrap();
            let spec = BitcodeCodeGenSpec {
                opt_level: opt.to_string(),
                ..Default::default()
            };
            let obj_bytes = compile_bc_to_obj(&llvm_lib_path, &bc_bytes, &spec)
                .unwrap_or_else(|e| panic!("compile_bc_to_obj(opt-level={opt}) failed: {e:#}"));
            assert!(
                is_valid_bitcode_object_bytes(&obj_bytes, None),
                "expected valid ELF object for opt-level={opt}"
            );
        }
    }

    #[derive(Clone, Copy)]
    struct TestElfSection<'a> {
        name: &'a [u8],
        sh_type: u32,
        sh_flags: u64,
        data: &'a [u8],
        oob_offset: Option<u64>,
        oob_size: Option<u64>,
    }

    fn build_test_elf64_le_with_sections(
        sections: &[TestElfSection<'_>],
        use_shn_xindex: bool,
        corrupt_shstrtab_compressed: bool,
    ) -> Vec<u8> {
        let mut shstrtab = vec![0u8];
        let mut name_offsets = Vec::with_capacity(sections.len());
        for sec in sections {
            name_offsets.push(shstrtab.len() as u32);
            shstrtab.extend_from_slice(sec.name);
            shstrtab.push(0);
        }
        let shstrtab_name_off = shstrtab.len() as u32;
        shstrtab.extend_from_slice(b".shstrtab\0");

        let mut buf = vec![0u8; 64];
        let mut sec_offsets = Vec::with_capacity(sections.len());
        for sec in sections {
            let off = buf.len() as u64;
            buf.extend_from_slice(sec.data);
            sec_offsets.push(off);
        }
        let shstrtab_off = buf.len() as u64;
        let shstrtab_size = shstrtab.len() as u64;
        buf.extend_from_slice(&shstrtab);
        while buf.len() % 8 != 0 {
            buf.push(0);
        }

        let shoff = buf.len() as u64;
        let shnum = 1 + sections.len() + 1;
        let shstrndx = 1 + sections.len();

        buf[0..4].copy_from_slice(ELF_MAGIC);
        buf[4] = ELFCLASS64;
        buf[5] = ELFDATA2LSB;
        buf[6] = 1;
        buf[16..18].copy_from_slice(&1u16.to_le_bytes()); // ET_REL
        buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        buf[20..24].copy_from_slice(&1u32.to_le_bytes());
        buf[40..48].copy_from_slice(&shoff.to_le_bytes());
        buf[52..54].copy_from_slice(&64u16.to_le_bytes());
        buf[58..60].copy_from_slice(&64u16.to_le_bytes());
        if use_shn_xindex {
            buf[60..62].copy_from_slice(&0u16.to_le_bytes());
            buf[62..64].copy_from_slice(&0xffffu16.to_le_bytes());
        } else {
            buf[60..62].copy_from_slice(&(shnum as u16).to_le_bytes());
            buf[62..64].copy_from_slice(&(shstrndx as u16).to_le_bytes());
        }

        // Section 0 (null header; carries sh_size=shnum and sh_link=shstrndx when SHN_XINDEX)
        let mut sh0 = [0u8; 64];
        if use_shn_xindex {
            sh0[32..40].copy_from_slice(&(shnum as u64).to_le_bytes());
            sh0[40..44].copy_from_slice(&(shstrndx as u32).to_le_bytes());
        }
        buf.extend_from_slice(&sh0);

        for (i, sec) in sections.iter().enumerate() {
            let mut sh = [0u8; 64];
            sh[0..4].copy_from_slice(&name_offsets[i].to_le_bytes());
            sh[4..8].copy_from_slice(&sec.sh_type.to_le_bytes());
            sh[8..16].copy_from_slice(&sec.sh_flags.to_le_bytes());
            let off = sec.oob_offset.unwrap_or(sec_offsets[i]);
            let size = sec.oob_size.unwrap_or(sec.data.len() as u64);
            sh[24..32].copy_from_slice(&off.to_le_bytes());
            sh[32..40].copy_from_slice(&size.to_le_bytes());
            buf.extend_from_slice(&sh);
        }

        let mut sh_strtab = [0u8; 64];
        sh_strtab[0..4].copy_from_slice(&shstrtab_name_off.to_le_bytes());
        sh_strtab[4..8].copy_from_slice(&3u32.to_le_bytes()); // SHT_STRTAB
        if corrupt_shstrtab_compressed {
            sh_strtab[8..16].copy_from_slice(&SHF_COMPRESSED.to_le_bytes());
        }
        sh_strtab[24..32].copy_from_slice(&shstrtab_off.to_le_bytes());
        sh_strtab[32..40].copy_from_slice(&shstrtab_size.to_le_bytes());
        buf.extend_from_slice(&sh_strtab);

        buf
    }

    #[test]
    fn find_elf_section_span_reader_handles_elf64_shn_xindex_and_rejects_compressed() {
        let bc_payload = b"BC\xc0\xde-embedded-bitcode-payload";
        let elf_ok = build_test_elf64_le_with_sections(
            &[
                TestElfSection {
                    name: b".text",
                    sh_type: SHT_PROGBITS,
                    sh_flags: 0x6,
                    data: b"\xc3",
                    oob_offset: None,
                    oob_size: None,
                },
                TestElfSection {
                    name: b".llvmbc",
                    sh_type: SHT_PROGBITS,
                    sh_flags: SHF_EXCLUDE,
                    data: bc_payload,
                    oob_offset: None,
                    oob_size: None,
                },
            ],
            true,
            false,
        );
        // Test with non-zero obj_offset inside a larger stream (simulating an ar member).
        let mut framed = vec![0xaa; 37];
        framed.extend_from_slice(&elf_ok);
        framed.extend_from_slice(b"trailing");
        let mut cur = std::io::Cursor::new(&framed);
        let (rel_off, len) =
            find_elf_section_span_reader(&mut cur, 37, elf_ok.len() as u64, b".llvmbc")
                .expect("valid SHN_XINDEX ELF64 should parse")
                .expect("expected .llvmbc section");
        assert_eq!(len, bc_payload.len() as u64);
        let abs_start = 37 + rel_off as usize;
        assert_eq!(&framed[abs_start..abs_start + len as usize], bc_payload);

        // Absent .llvmbc -> Ok(None)
        let elf_absent = build_test_elf64_le_with_sections(
            &[TestElfSection {
                name: b".text",
                sh_type: SHT_PROGBITS,
                sh_flags: 0x6,
                data: b"\xc3",
                oob_offset: None,
                oob_size: None,
            }],
            false,
            false,
        );
        assert_eq!(
            find_elf_section_span_reader(
                &mut std::io::Cursor::new(&elf_absent),
                0,
                elf_absent.len() as u64,
                b".llvmbc"
            )
            .unwrap(),
            None
        );

        // SHT_NOBITS and 0-size non-compressed .llvmbc -> Ok(None)
        let elf_nobits = build_test_elf64_le_with_sections(
            &[
                TestElfSection {
                    name: b".llvmbc",
                    sh_type: SHT_NOBITS,
                    sh_flags: 0,
                    data: b"",
                    oob_offset: None,
                    oob_size: Some(64),
                },
                TestElfSection {
                    name: b".llvmbc",
                    sh_type: SHT_PROGBITS,
                    sh_flags: 0,
                    data: b"",
                    oob_offset: None,
                    oob_size: None,
                },
            ],
            false,
            false,
        );
        assert_eq!(
            find_elf_section_span_reader(
                &mut std::io::Cursor::new(&elf_nobits),
                0,
                elf_nobits.len() as u64,
                b".llvmbc"
            )
            .unwrap(),
            None
        );

        // 0-byte with SHF_COMPRESSED -> Err (SHF_COMPRESSED checked BEFORE sh_size == 0)
        let elf_zero_compressed = build_test_elf64_le_with_sections(
            &[TestElfSection {
                name: b".llvmbc",
                sh_type: SHT_PROGBITS,
                sh_flags: SHF_COMPRESSED,
                data: b"",
                oob_offset: None,
                oob_size: None,
            }],
            false,
            false,
        );
        assert!(
            find_elf_section_span_reader(
                &mut std::io::Cursor::new(&elf_zero_compressed),
                0,
                elf_zero_compressed.len() as u64,
                b".llvmbc"
            )
            .is_err()
        );

        // Non-empty SHF_COMPRESSED -> Err
        let elf_compressed = build_test_elf64_le_with_sections(
            &[TestElfSection {
                name: b".llvmbc",
                sh_type: SHT_PROGBITS,
                sh_flags: SHF_COMPRESSED | SHF_EXCLUDE,
                data: bc_payload,
                oob_offset: None,
                oob_size: None,
            }],
            false,
            false,
        );
        assert!(
            find_elf_section_span_reader(
                &mut std::io::Cursor::new(&elf_compressed),
                0,
                elf_compressed.len() as u64,
                b".llvmbc"
            )
            .is_err()
        );

        // Compressed .shstrtab -> Err
        let elf_bad_strtab = build_test_elf64_le_with_sections(&[], false, true);
        assert!(
            find_elf_section_span_reader(
                &mut std::io::Cursor::new(&elf_bad_strtab),
                0,
                elf_bad_strtab.len() as u64,
                b".llvmbc"
            )
            .is_err()
        );

        // Duplicate .llvmbc -> Err
        let elf_dup = build_test_elf64_le_with_sections(
            &[
                TestElfSection {
                    name: b".llvmbc",
                    sh_type: SHT_PROGBITS,
                    sh_flags: SHF_EXCLUDE,
                    data: bc_payload,
                    oob_offset: None,
                    oob_size: None,
                },
                TestElfSection {
                    name: b".llvmbc",
                    sh_type: SHT_PROGBITS,
                    sh_flags: SHF_EXCLUDE,
                    data: bc_payload,
                    oob_offset: None,
                    oob_size: None,
                },
            ],
            false,
            false,
        );
        assert!(
            find_elf_section_span_reader(
                &mut std::io::Cursor::new(&elf_dup),
                0,
                elf_dup.len() as u64,
                b".llvmbc"
            )
            .is_err()
        );

        // OOB / integer overflow span -> Err
        let elf_oob = build_test_elf64_le_with_sections(
            &[TestElfSection {
                name: b".llvmbc",
                sh_type: SHT_PROGBITS,
                sh_flags: SHF_EXCLUDE,
                data: bc_payload,
                oob_offset: Some(u64::MAX - 4),
                oob_size: Some(32),
            }],
            false,
            false,
        );
        assert!(
            find_elf_section_span_reader(
                &mut std::io::Cursor::new(&elf_oob),
                0,
                elf_oob.len() as u64,
                b".llvmbc"
            )
            .is_err()
        );
    }

    #[test]
    fn find_elf_section_span_reader_rejects_unterminated_shstrtab_and_scans_large_strtab_linearly() {
        // Unterminated .shstrtab -> Err in O(1) before scanning sections.
        let mut elf_unterminated = build_test_elf64_le_with_sections(
            &[TestElfSection {
                name: b".llvmbc",
                sh_type: SHT_PROGBITS,
                sh_flags: SHF_EXCLUDE,
                data: b"BC\xc0\xde",
                oob_offset: None,
                oob_size: None,
            }],
            false,
            false,
        );
        // Locate shstrtab section header (last 64-byte header) to flip its last byte from NUL.
        let sh_strtab_hdr_start = elf_unterminated.len() - 64;
        let strtab_off = u64::from_le_bytes(
            elf_unterminated[sh_strtab_hdr_start + 24..sh_strtab_hdr_start + 32]
                .try_into()
                .unwrap(),
        ) as usize;
        let strtab_size = u64::from_le_bytes(
            elf_unterminated[sh_strtab_hdr_start + 32..sh_strtab_hdr_start + 40]
                .try_into()
                .unwrap(),
        ) as usize;
        assert_eq!(elf_unterminated[strtab_off + strtab_size - 1], 0);
        elf_unterminated[strtab_off + strtab_size - 1] = b'X';
        assert!(
            find_elf_section_span_reader(
                &mut std::io::Cursor::new(&elf_unterminated),
                0,
                elf_unterminated.len() as u64,
                b".llvmbc"
            )
            .is_err()
        );

        // Large non-matching .shstrtab with many sections pointing to a 512 KiB name must scan
        // in O(shnum) without quadratic strlen scans.
        let long_name = vec![b'a'; 512 * 1024];
        let mut sections = Vec::with_capacity(2001);
        for _ in 0..2000 {
            sections.push(TestElfSection {
                name: &long_name,
                sh_type: SHT_PROGBITS,
                sh_flags: 0,
                data: b"",
                oob_offset: None,
                oob_size: None,
            });
        }
        // Build with 2000 non-matching sections that share the same huge sh_name offset (offset 1)
        // by overriding sh_name after construction, plus a final .llvmbc section.
        sections.clear();
        sections.push(TestElfSection {
            name: &long_name,
            sh_type: SHT_PROGBITS,
            sh_flags: 0,
            data: b"",
            oob_offset: None,
            oob_size: None,
        });
        for _ in 0..1999 {
            sections.push(TestElfSection {
                name: b".x",
                sh_type: SHT_PROGBITS,
                sh_flags: 0,
                data: b"",
                oob_offset: None,
                oob_size: None,
            });
        }
        let payload = b"BC\xc0\xde-linear";
        sections.push(TestElfSection {
            name: b".llvmbc",
            sh_type: SHT_PROGBITS,
            sh_flags: SHF_EXCLUDE,
            data: payload,
            oob_offset: None,
            oob_size: None,
        });
        let mut elf_large = build_test_elf64_le_with_sections(&sections, false, false);
        let e_shoff = u64::from_le_bytes(elf_large[40..48].try_into().unwrap()) as usize;
        // Point sections 2..=2000 to offset 1 (the 512 KiB non-matching string).
        for idx in 2..=2000 {
            let hdr_off = e_shoff + idx * 64;
            elf_large[hdr_off..hdr_off + 4].copy_from_slice(&1u32.to_le_bytes());
        }
        let span = find_elf_section_span_reader(
            &mut std::io::Cursor::new(&elf_large),
            0,
            elf_large.len() as u64,
            b".llvmbc",
        )
        .unwrap()
        .expect("expected .llvmbc section");
        assert_eq!(span.1, payload.len() as u64);
        assert_eq!(
            &elf_large[span.0 as usize..span.0 as usize + span.1 as usize],
            payload
        );
    }

    #[test]
    fn find_elf_section_span_handles_extended_shnum_above_65536() {
        // Real large crates (e.g. aws-sdk-glue at cgu=1 with -ffunction-sections) produce ELF64
        // objects with > 65,536 sections via SHN_XINDEX (e_shnum=0, sh0.sh_size=N, e_shstrndx=0xffff,
        // sh0.sh_link=idx). Verify scanning works cleanly both with and without `.llvmbc`.
        let total_shnum: usize = 70_000;
        let shstrtab: &[u8] = b"\0.text\0.llvmbc\0.shstrtab\0";
        let payload: &[u8] = b"BC\xc0\xde-xindex";

        let make_extended_elf = |include_llvmbc: bool| -> Vec<u8> {
            let mut out = vec![0u8; 64];
            let strtab_off = out.len() as u64;
            out.extend_from_slice(shstrtab);
            let payload_off = out.len() as u64;
            out.extend_from_slice(payload);
            while !out.len().is_multiple_of(8) {
                out.push(0);
            }
            let e_shoff = out.len() as u64;
            let shstrndx = (total_shnum - 1) as u32;

            // ELF64 LE header with e_shnum = 0 and e_shstrndx = 0xffff (SHN_XINDEX).
            out[0..4].copy_from_slice(ELF_MAGIC);
            out[4] = ELFCLASS64;
            out[5] = ELFDATA2LSB;
            out[6] = 1;
            out[40..48].copy_from_slice(&e_shoff.to_le_bytes());
            out[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
            out[60..62].copy_from_slice(&0u16.to_le_bytes()); // e_shnum = 0 -> sh0.sh_size
            out[62..64].copy_from_slice(&0xffffu16.to_le_bytes()); // e_shstrndx = SHN_XINDEX -> sh0.sh_link

            out.resize(out.len() + total_shnum * 64, 0);
            let mut write_shdr = |idx: usize, sh_name: u32, sh_type: u32, sh_flags: u64, sh_off: u64, sh_size: u64, sh_link: u32| {
                let base = e_shoff as usize + idx * 64;
                out[base..base + 4].copy_from_slice(&sh_name.to_le_bytes());
                out[base + 4..base + 8].copy_from_slice(&sh_type.to_le_bytes());
                out[base + 8..base + 16].copy_from_slice(&sh_flags.to_le_bytes());
                out[base + 24..base + 32].copy_from_slice(&sh_off.to_le_bytes());
                out[base + 32..base + 40].copy_from_slice(&sh_size.to_le_bytes());
                out[base + 40..base + 44].copy_from_slice(&sh_link.to_le_bytes());
            };
            // Section 0 carries extended shnum in sh_size and extended shstrndx in sh_link.
            write_shdr(0, 0, 0, 0, 0, total_shnum as u64, shstrndx);
            for idx in 1..(total_shnum - 2) {
                write_shdr(idx, 1, SHT_PROGBITS, 0, 0, 0, 0); // ".text"
            }
            if include_llvmbc {
                write_shdr(
                    total_shnum - 2,
                    7, // ".llvmbc"
                    SHT_PROGBITS,
                    SHF_EXCLUDE,
                    payload_off,
                    payload.len() as u64,
                    0,
                );
            } else {
                write_shdr(total_shnum - 2, 1, SHT_PROGBITS, 0, 0, 0, 0);
            }
            write_shdr(
                total_shnum - 1,
                15, // ".shstrtab"
                3,  // SHT_STRTAB
                0,
                strtab_off,
                shstrtab.len() as u64,
                0,
            );
            out
        };

        let native_elf = make_extended_elf(false);
        assert_eq!(
            find_elf_section_span_reader(
                &mut std::io::Cursor::new(&native_elf),
                0,
                native_elf.len() as u64,
                b".llvmbc",
            )
            .unwrap(),
            None
        );

        let bc_elf = make_extended_elf(true);
        let span = find_elf_section_span_reader(
            &mut std::io::Cursor::new(&bc_elf),
            0,
            bc_elf.len() as u64,
            b".llvmbc",
        )
        .unwrap()
        .expect("expected .llvmbc section in extended-shnum ELF");
        assert_eq!(
            &bc_elf[span.0 as usize..span.0 as usize + span.1 as usize],
            payload
        );
    }
}
