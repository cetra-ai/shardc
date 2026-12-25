use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use anyhow::Context;
use uuid::Uuid;
use walkdir::WalkDir;

use crate::cas::CasStore;
use crate::proto::CANONICAL_PREFIX;
use crate::worker::bitcode::is_llvm_bitcode_reader;
use crate::worker::sandbox::make_dirs_writable;

pub const DEFAULT_RLIB_UNPACK_CACHE_MAX_BYTES: u64 = 16 * 1024 * 1024 * 1024; // 16 GiB
pub const RLIB_UNPACK_PIN_GRACE: std::time::Duration = std::time::Duration::from_secs(30);
const MAX_SYSROOT_DIGEST_CACHE_ENTRIES: usize = 8192;
const RLIB_STAT_CACHE_FILE_NAME: &str = "rlib_unpack_stat_cache_v1.json";
const MAX_RLIB_STAT_CACHE_FILE_BYTES: u64 = 8 * 1024 * 1024;

pub const MAX_RLIB_AR_MEMBERS: usize = 65_536;
pub const MAX_GNU_LONG_NAMES_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_BSD_LONG_NAME_BYTES: usize = 4_096;
pub const DEFAULT_MAX_DTLTO_STAGED_BYTES: u64 = 16 * 1024 * 1024 * 1024; // 16 GiB
pub const GIANT_BITCODE_SPLIT_THRESHOLD_BYTES: u64 =
    crate::dtlto_validate::RLIB_SPLIT_MIN_MEMBER_BYTES;
pub const MEDIUM_BITCODE_SPLIT_THRESHOLD_BYTES: u64 =
    crate::dtlto_validate::RLIB_SPLIT_MEDIUM_MEMBER_BYTES;
pub const LARGE_BITCODE_SPLIT_THRESHOLD_BYTES: u64 =
    crate::dtlto_validate::RLIB_SPLIT_LARGE_MEMBER_BYTES;
pub const XLARGE_BITCODE_SPLIT_THRESHOLD_BYTES: u64 =
    crate::dtlto_validate::RLIB_SPLIT_XLARGE_MEMBER_BYTES;
pub const MEGA_BITCODE_SPLIT_THRESHOLD_BYTES: u64 =
    crate::dtlto_validate::RLIB_SPLIT_MEGA_MEMBER_BYTES;
pub const SMALL_BITCODE_SPLIT_WAYS: usize = crate::dtlto_validate::RLIB_SPLIT_WAYS_SMALL;
pub const MEDIUM_BITCODE_SPLIT_WAYS: usize = crate::dtlto_validate::RLIB_SPLIT_WAYS_MEDIUM;
pub const GIANT_BITCODE_SPLIT_WAYS: usize = crate::dtlto_validate::RLIB_SPLIT_WAYS_DEFAULT;
pub const XLARGE_BITCODE_SPLIT_WAYS: usize = crate::dtlto_validate::RLIB_SPLIT_WAYS_XLARGE;
pub const MEGA_BITCODE_SPLIT_WAYS: usize = crate::dtlto_validate::RLIB_SPLIT_WAYS_MEGA;
/// Timeout per giant bitcode member split (covers `shardc-bc-split` or 3-tool fallback).
/// A 1.5 GiB `codegen-units=1` member (e.g. `libdatabend_common_functions`) takes ~183s idle
/// and ~260–350s under concurrent build contention, so 600s avoids spurious unsplit fallback.
const GIANT_BITCODE_SPLIT_TIMEOUT_SECS: u64 = 600;
const MAX_CONCURRENT_GIANT_SPLITS: usize = 48;
const MAX_PARALLEL_STAGE_RLIB_WORKERS: usize = 48;
const MAX_CONCURRENT_MEMBER_EXTRACTS: usize = 16;
const SINGLEFLIGHT_WAIT_POLL_MS: u64 = 50;
pub const PROACTIVE_RLIB_PREWARM_MIN_BYTES: u64 =
    crate::dtlto_validate::RLIB_SPLIT_MIN_MEMBER_BYTES;
const PROACTIVE_PREWARM_MAX_WORKERS: usize = 16;
const PROACTIVE_PREWARM_MAX_QUEUE: usize = 256;
#[cfg(target_os = "linux")]
const PROACTIVE_PREWARM_NICE: i32 = 5;
pub const INTERNAL_UNIQUIFY_BC_SUBCOMMAND: &str = "__internal-uniquify-bc";

/// Selects the bitcode split partition count for an eligible giant bitcode member:
/// `32` slices for monoliths `>= 384 MiB` (e.g. `databend_common_functions` 587 MiB cgu.00),
/// `16` slices for `80..384 MiB`, `8` slices for `40..80 MiB`, `4` slices for `20..40 MiB`,
/// and `2` slices for `10..20 MiB`.
pub(crate) fn giant_bitcode_split_ways(member_bytes: u64) -> usize {
    crate::dtlto_validate::rlib_split_expected_ways(member_bytes)
}

const STREAM_CHUNK_BYTES: usize = 64 * 1024;
const ELF_MAGIC: &[u8; 4] = b"\x7fELF";

static UNPACK_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone)]
pub struct ArMemberSpan {
    pub name: String,
    pub header_offset: u64,
    pub payload_offset: u64,
    pub payload_len: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArSymtabKind {
    SysV32,
    Sym64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArSymtabSpan {
    pub kind: ArSymtabKind,
    pub payload_offset: u64,
    pub payload_len: u64,
}

#[derive(Debug)]
pub enum ArScanError {
    ThinArchive,
    InvalidFormat(String),
    Io(std::io::Error),
}

impl fmt::Display for ArScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ThinArchive => write!(f, "thin archive not allowed"),
            Self::InvalidFormat(msg) => write!(f, "{msg}"),
            Self::Io(err) => write!(f, "I/O error: {err}"),
        }
    }
}

impl std::error::Error for ArScanError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for ArScanError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

/// Sequential streaming `!<arch>\n` scanner handling standard 16-byte short names,
/// GNU `//` long-name table (both `\n`/`/` and COFF NUL-terminated, preserving the exact
/// `"embedded NUL byte in GNU long member name"` error message!), BSD `#1/<len>` (capped at
/// `MAX_BSD_LONG_NAME_BYTES`), reporting `/` and `/SYM64/` via `on_symtab`, and rejecting
/// `!<thin>\n` and trailing garbage.
pub fn scan_ar_members_with_symtab<R, S, F>(
    reader: &mut R,
    total_len: u64,
    mut on_symtab: S,
    mut on_member: F,
) -> Result<(), ArScanError>
where
    R: Read + Seek,
    S: FnMut(&mut R, ArSymtabSpan) -> Result<(), ArScanError>,
    F: FnMut(&mut R, ArMemberSpan) -> Result<(), ArScanError>,
{
    if total_len < 8 {
        return Err(ArScanError::InvalidFormat(format!(
            "archive truncated ({total_len} < 8 bytes)"
        )));
    }
    reader.seek(SeekFrom::Start(0))?;
    let mut magic = [0u8; 8];
    reader.read_exact(&mut magic)?;
    if &magic == b"!<thin>\n" {
        return Err(ArScanError::ThinArchive);
    }
    if &magic != b"!<arch>\n" {
        return Err(ArScanError::InvalidFormat(
            "invalid ar archive magic".to_string(),
        ));
    }

    let mut offset: u64 = 8;
    let mut member_count: usize = 0;
    let mut gnu_long_names: Vec<u8> = Vec::new();
    let mut saw_gnu_long_names = false;
    let mut is_coff_longnames = false;

    while offset < total_len {
        if member_count >= MAX_RLIB_AR_MEMBERS {
            return Err(ArScanError::InvalidFormat(format!(
                "archive exceeded max {MAX_RLIB_AR_MEMBERS} members"
            )));
        }
        member_count += 1;

        let Some(body_start) = offset.checked_add(60).filter(|&end| end <= total_len) else {
            return Err(ArScanError::InvalidFormat(format!(
                "truncated ar member header at offset {offset}"
            )));
        };
        reader.seek(SeekFrom::Start(offset))?;
        let mut header = [0u8; 60];
        reader.read_exact(&mut header)?;
        if &header[58..60] != b"`\n" {
            return Err(ArScanError::InvalidFormat(format!(
                "invalid ar member trailer at offset {offset}"
            )));
        }

        let size_str = std::str::from_utf8(&header[48..58])
            .map_err(|e| ArScanError::InvalidFormat(format!("non-UTF8 ar member size: {e}")))?
            .trim();
        let member_size: u64 = size_str.parse().map_err(|e| {
            ArScanError::InvalidFormat(format!("invalid ar member size {size_str:?}: {e}"))
        })?;
        let Some(body_end) = body_start
            .checked_add(member_size)
            .filter(|&end| end <= total_len)
        else {
            return Err(ArScanError::InvalidFormat(format!(
                "ar member size {member_size} exceeds total length {total_len}"
            )));
        };
        let next_offset = if (member_size & 1) == 1 && body_end < total_len {
            body_end
                .checked_add(1)
                .ok_or_else(|| ArScanError::InvalidFormat("ar member offset overflow".to_string()))?
        } else {
            body_end
        };

        let raw_name = std::str::from_utf8(&header[0..16])
            .map_err(|e| ArScanError::InvalidFormat(format!("non-UTF8 ar member name: {e}")))?
            .trim_end_matches(' ');

        let (name, payload_offset, payload_len) = if raw_name == "/" || raw_name == "/SYM64/" {
            on_symtab(
                reader,
                ArSymtabSpan {
                    kind: if raw_name == "/SYM64/" {
                        ArSymtabKind::Sym64
                    } else {
                        ArSymtabKind::SysV32
                    },
                    payload_offset: body_start,
                    payload_len: member_size,
                },
            )?;
            offset = next_offset;
            continue;
        } else if raw_name == "//" {
            if saw_gnu_long_names {
                return Err(ArScanError::InvalidFormat(
                    "duplicate GNU long-name table".to_string(),
                ));
            }
            if member_size > MAX_GNU_LONG_NAMES_BYTES {
                return Err(ArScanError::InvalidFormat(format!(
                    "GNU long-name table size {member_size} exceeds max {MAX_GNU_LONG_NAMES_BYTES}"
                )));
            }
            gnu_long_names = vec![0u8; member_size as usize];
            reader.seek(SeekFrom::Start(body_start))?;
            reader.read_exact(&mut gnu_long_names)?;
            let coff_table_body = gnu_long_names
                .strip_suffix(b"\n")
                .unwrap_or(&gnu_long_names);
            is_coff_longnames = coff_table_body.ends_with(b"\0") && !coff_table_body.contains(&b'\n');
            saw_gnu_long_names = true;
            offset = next_offset;
            continue;
        } else if let Some(off_str) = raw_name.strip_prefix('/') {
            let name_off: usize = off_str.parse().map_err(|e| {
                ArScanError::InvalidFormat(format!(
                    "invalid GNU long-name offset {off_str:?}: {e}"
                ))
            })?;
            let slice = gnu_long_names.get(name_off..).ok_or_else(|| {
                ArScanError::InvalidFormat(format!(
                    "GNU long-name offset {name_off} out of bounds"
                ))
            })?;

            let name_bytes = if is_coff_longnames {
                let nul_pos = slice.iter().position(|&b| b == 0).ok_or_else(|| {
                    ArScanError::InvalidFormat(format!(
                        "unterminated COFF long member name at offset {name_off}"
                    ))
                })?;
                let bytes = &slice[..nul_pos];
                if bytes.is_empty() {
                    return Err(ArScanError::InvalidFormat(format!(
                        "empty COFF long member name at offset {name_off}"
                    )));
                }
                if bytes.contains(&b'/') || bytes.contains(&b'\\') {
                    return Err(ArScanError::InvalidFormat(format!(
                        "path separator in COFF long member name at offset {name_off}"
                    )));
                }
                bytes
            } else {
                let nl_pos = slice.iter().position(|&b| b == b'\n').ok_or_else(|| {
                    ArScanError::InvalidFormat(format!(
                        "unterminated GNU long member name at offset {name_off}"
                    ))
                })?;
                let mut bytes = &slice[..nl_pos];
                if let Some(stripped) = bytes.strip_suffix(b"/") {
                    bytes = stripped;
                }
                if bytes.contains(&0) {
                    return Err(ArScanError::InvalidFormat(
                        "embedded NUL byte in GNU long member name".to_string(),
                    ));
                }
                bytes
            };
            let name = std::str::from_utf8(name_bytes)
                .map_err(|e| {
                    ArScanError::InvalidFormat(format!("non-UTF8 long member name: {e}"))
                })?
                .to_string();
            (name, body_start, member_size)
        } else if let Some(len_str) = raw_name.strip_prefix("#1/") {
            let name_len: u64 = len_str.parse().map_err(|e| {
                ArScanError::InvalidFormat(format!(
                    "invalid BSD long-name length {len_str:?}: {e}"
                ))
            })?;
            let max_name_len = (MAX_BSD_LONG_NAME_BYTES as u64).min(member_size);
            if name_len > max_name_len {
                return Err(ArScanError::InvalidFormat(format!(
                    "BSD long-name length {name_len} exceeds max {max_name_len}"
                )));
            }
            let mut name_buf = vec![0u8; name_len as usize];
            reader.seek(SeekFrom::Start(body_start))?;
            reader.read_exact(&mut name_buf)?;
            let name_raw = std::str::from_utf8(&name_buf).map_err(|e| {
                ArScanError::InvalidFormat(format!("non-UTF8 BSD long member name: {e}"))
            })?;
            let trimmed = name_raw.trim_end_matches('\0');
            if trimmed.contains('\0') {
                return Err(ArScanError::InvalidFormat(
                    "interior NUL byte in BSD long member name".to_string(),
                ));
            }
            let payload_start = body_start.checked_add(name_len).ok_or_else(|| {
                ArScanError::InvalidFormat("BSD ar payload offset overflow".to_string())
            })?;
            (trimmed.to_string(), payload_start, member_size - name_len)
        } else {
            if raw_name.contains('\0') {
                return Err(ArScanError::InvalidFormat(format!(
                    "NUL byte in ar member name {raw_name:?}"
                )));
            }
            (
                raw_name.trim_end_matches('/').to_string(),
                body_start,
                member_size,
            )
        };

        on_member(
            reader,
            ArMemberSpan {
                name,
                header_offset: offset,
                payload_offset,
                payload_len,
            },
        )?;

        offset = next_offset;
    }

    if offset != total_len {
        return Err(ArScanError::InvalidFormat(format!(
            "archive has trailing bytes ({offset} != {total_len})"
        )));
    }
    Ok(())
}

/// Sequential streaming `!<arch>\n` scanner skipping `/` and `/SYM64/` symbol tables.
pub fn scan_ar_members<R, F>(
    reader: &mut R,
    total_len: u64,
    on_member: F,
) -> Result<(), ArScanError>
where
    R: Read + Seek,
    F: FnMut(&mut R, ArMemberSpan) -> Result<(), ArScanError>,
{
    scan_ar_members_with_symtab(reader, total_len, |_, _| Ok(()), on_member)
}

/// Shared GNU `ld.lld` value-taking flag predicate (also delegated to by `lld_driver::is_value_taking_lld_flag`).
pub fn is_value_taking_gnu_lld_flag(arg: &str) -> bool {
    matches!(
        arg,
        "-o" | "--output"
            | "-L"
            | "--library-path"
            | "-library-path"
            | "--dynamic-linker"
            | "-dynamic-linker"
            | "-soname"
            | "--soname"
            | "-h"
            | "-rpath"
            | "--rpath"
            | "--version-script"
            | "-version-script"
            | "-z"
            | "-u"
            | "--undefined"
            | "-e"
            | "--entry"
            | "-m"
            | "-l"
            | "--library"
            | "-Map"
            | "--Map"
            | "-T"
            | "--script"
            | "-script"
            | "-R"
            | "--just-symbols"
            | "-O"
            | "--plugin-opt"
            | "-plugin-opt"
            | "-mllvm"
            | "--mllvm"
            | "--threads"
            | "-threads"
            | "--thinlto-jobs"
            | "-thinlto-jobs"
            | "--defsym"
            | "-defsym"
            | "--wrap"
            | "-wrap"
            | "--dynamic-list"
            | "-dynamic-list"
            | "--exclude-libs"
            | "-exclude-libs"
            | "--sysroot"
            | "-sysroot"
            | "--export-dynamic-symbol"
            | "-export-dynamic-symbol"
            | "--export-dynamic-symbol-list"
            | "-export-dynamic-symbol-list"
            | "--dependency-file"
            | "-dependency-file"
            | "--thinlto-distributor"
            | "--thinlto-distributor-arg"
            | "--thinlto-remote-compiler"
            | "--thinlto-remote-compiler-arg"
            | "--thinlto-remote-compiler-prepend-arg"
    )
}

#[derive(Debug, Clone)]
pub struct UnpackRlibsOutcome {
    pub rewritten_args: Vec<String>,
    pub staged_bitcode_count: usize,
    pub staged_native_count: usize,
    pub staged_total_bytes: u64,
}

#[derive(Debug)]
pub enum UnpackRlibsError {
    /// Fail-closed fallback condition (unsupported thin archive, malformed ar, unknown non-ELF member,
    /// unbalanced `--pop-state`, nested `--start-lib`, staged byte cap exceeded, I/O error).
    Fallback(String),
}

impl fmt::Display for UnpackRlibsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fallback(reason) => write!(f, "{reason}"),
        }
    }
}

impl std::error::Error for UnpackRlibsError {}

impl From<ArScanError> for UnpackRlibsError {
    fn from(err: ArScanError) -> Self {
        Self::Fallback(err.to_string())
    }
}

struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = fs::remove_file(p);
        }
    }
}

pub(crate) fn is_skipped_rlib_member(name: &str) -> bool {
    name == "lib.rmeta"
        || name == "lib.rmeta-link"
        || name.ends_with(".rmeta")
        || name.ends_with(".rmeta-link")
        || name.ends_with(".dwo")
        || name == "rust.metadata.bin"
        || name.starts_with("__.SYMDEF")
}

fn is_excluded_builtins_rlib(path: &Path) -> bool {
    let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
        return false;
    };
    stem == "libcompiler_builtins"
        || stem.starts_with("libcompiler_builtins-")
        || stem == "libprofiler_builtins"
        || stem.starts_with("libprofiler_builtins-")
}

fn stream_slice_to_temp<R: Read + Seek>(
    reader: &mut R,
    offset: u64,
    len: u64,
    temp_dir: &Path,
    current_staged_bytes: u64,
    max_staged_bytes: u64,
    cancel: Option<&AtomicBool>,
) -> Result<(TempFileGuard, PathBuf, String, u64), UnpackRlibsError> {
    if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
        return Err(UnpackRlibsError::Fallback(
            "DTLTO input staging cancelled".to_string(),
        ));
    }
    let seq = UNPACK_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = temp_dir.join(format!(".tmp.unpack.{}.{seq}", std::process::id()));
    let mut tmp_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|e| {
            UnpackRlibsError::Fallback(format!(
                "failed creating temp stage file {}: {e}",
                tmp_path.display()
            ))
        })?;
    let guard = TempFileGuard::new(tmp_path.clone());

    reader.seek(SeekFrom::Start(offset)).map_err(|e| {
        UnpackRlibsError::Fallback(format!("failed seeking input at {offset}: {e}"))
    })?;

    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; STREAM_CHUNK_BYTES];
    let mut remaining = len;
    let mut written_bytes: u64 = 0;

    while remaining > 0 {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(UnpackRlibsError::Fallback(
                "DTLTO input staging cancelled".to_string(),
            ));
        }
        let to_read = (remaining.min(STREAM_CHUNK_BYTES as u64)) as usize;
        let n = match reader.read(&mut buf[..to_read]) {
            Ok(0) => {
                return Err(UnpackRlibsError::Fallback(
                    "unexpected EOF while streaming input".to_string(),
                ));
            }
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(UnpackRlibsError::Fallback(format!(
                    "failed reading input slice: {e}"
                )));
            }
        };

        written_bytes = written_bytes.checked_add(n as u64).ok_or_else(|| {
            UnpackRlibsError::Fallback("staged byte count overflow".to_string())
        })?;
        let projected = current_staged_bytes
            .checked_add(written_bytes)
            .ok_or_else(|| UnpackRlibsError::Fallback("staged byte count overflow".to_string()))?;
        if projected > max_staged_bytes {
            return Err(UnpackRlibsError::Fallback(format!(
                "DTLTO staged bytes exceeded cap ({projected} > {max_staged_bytes})"
            )));
        }

        hasher.update(&buf[..n]);
        tmp_file.write_all(&buf[..n]).map_err(|e| {
            UnpackRlibsError::Fallback(format!(
                "failed writing temp stage file {}: {e}",
                tmp_path.display()
            ))
        })?;
        remaining -= n as u64;
    }

    tmp_file.flush().map_err(|e| {
        UnpackRlibsError::Fallback(format!(
            "failed flushing temp stage file {}: {e}",
            tmp_path.display()
        ))
    })?;
    drop(tmp_file);

    let digest = hasher.finalize().to_hex().to_string();
    Ok((guard, tmp_path, digest, written_bytes))
}

struct PreadCursor<'a> {
    file: &'a File,
    pos: u64,
}

impl<'a> PreadCursor<'a> {
    fn new(file: &'a File) -> Self {
        Self { file, pos: 0 }
    }
}

impl Read for PreadCursor<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        use std::os::unix::fs::FileExt;
        let n = self.file.read_at(buf, self.pos)?;
        self.pos = self.pos.saturating_add(n as u64);
        Ok(n)
    }
}

impl Seek for PreadCursor<'_> {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        match pos {
            SeekFrom::Start(offset) => {
                self.pos = offset;
                Ok(self.pos)
            }
            SeekFrom::Current(delta) => {
                let next = if delta >= 0 {
                    self.pos.checked_add(delta as u64)
                } else {
                    self.pos.checked_sub(delta.unsigned_abs())
                }
                .ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "invalid seek offset on PreadCursor",
                    )
                })?;
                self.pos = next;
                Ok(self.pos)
            }
            SeekFrom::End(delta) => {
                let len = self.file.metadata()?.len();
                let next = if delta >= 0 {
                    len.checked_add(delta as u64)
                } else {
                    len.checked_sub(delta.unsigned_abs())
                }
                .ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "invalid seek-from-end offset on PreadCursor",
                    )
                })?;
                self.pos = next;
                Ok(self.pos)
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn stage_bitcode_slice<R: Read + Seek>(
    reader: &mut R,
    offset: u64,
    len: u64,
    dtlto_stage_dir: &Path,
    canonical_base: &str,
    max_staged_bytes: u64,
    staged_dir_created: &mut bool,
    staged_total_bytes: &mut u64,
    staged_bitcode_count: &mut usize,
    bitcode_digest_counts: &mut HashMap<String, usize>,
    mut staged_bc_digests: Option<&mut HashMap<String, (String, u64)>>,
    cancel: Option<&AtomicBool>,
) -> Result<String, UnpackRlibsError> {
    if !*staged_dir_created {
        fs::create_dir_all(dtlto_stage_dir).map_err(|e| {
            UnpackRlibsError::Fallback(format!(
                "failed creating DTLTO stage dir {}: {e}",
                dtlto_stage_dir.display()
            ))
        })?;
        *staged_dir_created = true;
    }

    let (mut guard, tmp_path, digest, written_bytes) = stream_slice_to_temp(
        reader,
        offset,
        len,
        dtlto_stage_dir,
        *staged_total_bytes,
        max_staged_bytes,
        cancel,
    )?;

    let canonical_path = if let Some(count) = bitcode_digest_counts.get_mut(&digest) {
        let suffix_idx = *count;
        *count += 1;
        // Remove the temp file so identical-byte inputs consume 0 extra disk bytes.
        drop(guard);
        let first_path = dtlto_stage_dir.join(format!("{digest}.bc"));
        let link_name = format!("{digest}_{suffix_idx}.bc");
        let link_path = dtlto_stage_dir.join(&link_name);
        fs::hard_link(&first_path, &link_path).map_err(|e| {
            UnpackRlibsError::Fallback(format!(
                "failed hardlinking {} -> {}: {e}",
                first_path.display(),
                link_path.display()
            ))
        })?;
        if let Some(map) = staged_bc_digests.as_deref_mut() {
            map.insert(link_name.clone(), (digest, written_bytes));
        }
        format!("{canonical_base}/{link_name}")
    } else {
        let final_name = format!("{digest}.bc");
        let final_path = dtlto_stage_dir.join(&final_name);
        fs::rename(&tmp_path, &final_path).map_err(|e| {
            UnpackRlibsError::Fallback(format!(
                "failed renaming {} -> {}: {e}",
                tmp_path.display(),
                final_path.display()
            ))
        })?;
        guard.disarm();
        *staged_total_bytes += written_bytes;
        if let Some(map) = staged_bc_digests.as_deref_mut() {
            map.insert(final_name.clone(), (digest.clone(), written_bytes));
        }
        bitcode_digest_counts.insert(digest, 1);
        format!("{canonical_base}/{final_name}")
    };

    *staged_bitcode_count += 1;
    Ok(canonical_path)
}

#[allow(clippy::too_many_arguments)]
fn stage_native_slice<R: Read + Seek>(
    reader: &mut R,
    offset: u64,
    len: u64,
    archive_idx: usize,
    member_idx: usize,
    dtlto_stage_dir: &Path,
    canonical_base: &str,
    max_staged_bytes: u64,
    staged_dir_created: &mut bool,
    native_dir_created: &mut bool,
    staged_total_bytes: &mut u64,
    staged_native_count: &mut usize,
    cancel: Option<&AtomicBool>,
) -> Result<String, UnpackRlibsError> {
    let native_dir = dtlto_stage_dir.join("native");
    if !*native_dir_created {
        fs::create_dir_all(&native_dir).map_err(|e| {
            UnpackRlibsError::Fallback(format!(
                "failed creating DTLTO native stage dir {}: {e}",
                native_dir.display()
            ))
        })?;
        *staged_dir_created = true;
        *native_dir_created = true;
    }

    let (mut guard, tmp_path, digest, written_bytes) = stream_slice_to_temp(
        reader,
        offset,
        len,
        &native_dir,
        *staged_total_bytes,
        max_staged_bytes,
        cancel,
    )?;

    let final_name = format!("{archive_idx}_{member_idx}_{digest}.o");
    let final_path = native_dir.join(&final_name);
    fs::rename(&tmp_path, &final_path).map_err(|e| {
        UnpackRlibsError::Fallback(format!(
            "failed renaming {} -> {}: {e}",
            tmp_path.display(),
            final_path.display()
        ))
    })?;
    guard.disarm();
    *staged_total_bytes += written_bytes;
    *staged_native_count += 1;
    Ok(format!("{canonical_base}/native/{final_name}"))
}

#[derive(Debug, Clone, Copy)]
enum RlibMemberKind {
    RawBitcode,
    EmbeddedLlvmbc { rel_off: u64, len: u64 },
    NativeElf,
}

fn scan_rlib_members_for_unpack(
    file: &mut File,
    total_len: u64,
    extract_embedded_llvmbc: bool,
    cancel: Option<&AtomicBool>,
) -> Result<(usize, Vec<(RlibMemberKind, u64, u64)>), UnpackRlibsError> {
    let mut bitcode_members: usize = 0;
    let mut cached_members: Vec<(RlibMemberKind, u64, u64)> = Vec::new();
    scan_ar_members(file, total_len, |r, member| {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(ArScanError::InvalidFormat(
                "DTLTO input staging cancelled".to_string(),
            ));
        }
        if is_skipped_rlib_member(&member.name) {
            return Ok(());
        }
        let is_bc = is_llvm_bitcode_reader(r, member.payload_offset, member.payload_len)?;
        if is_bc {
            bitcode_members += 1;
            cached_members.push((
                RlibMemberKind::RawBitcode,
                member.payload_offset,
                member.payload_len,
            ));
            return Ok(());
        }
        if member.payload_len < 4 {
            return Err(ArScanError::InvalidFormat(format!(
                "unsupported non-ELF rlib member {:?} ({} bytes)",
                member.name, member.payload_len
            )));
        }
        r.seek(SeekFrom::Start(member.payload_offset))?;
        let mut magic = [0u8; 4];
        r.read_exact(&mut magic)?;
        if &magic != ELF_MAGIC {
            return Err(ArScanError::InvalidFormat(format!(
                "unsupported non-ELF rlib member {:?}",
                member.name
            )));
        }
        if extract_embedded_llvmbc {
            match crate::worker::bitcode::find_elf_section_span_reader(
                r,
                member.payload_offset,
                member.payload_len,
                b".llvmbc",
            ) {
                Ok(Some((rel_off, len))) => {
                    let sec_abs = member.payload_offset.checked_add(rel_off).ok_or_else(|| {
                        ArScanError::InvalidFormat(format!(
                            "rlib member {:?} .llvmbc offset overflow",
                            member.name
                        ))
                    })?;
                    if !is_llvm_bitcode_reader(r, sec_abs, len)? {
                        return Err(ArScanError::InvalidFormat(format!(
                            "non-bitcode .llvmbc section in rlib member {:?}",
                            member.name
                        )));
                    }
                    bitcode_members += 1;
                    cached_members.push((
                        RlibMemberKind::EmbeddedLlvmbc { rel_off, len },
                        member.payload_offset,
                        member.payload_len,
                    ));
                }
                Ok(None) => {
                    cached_members.push((
                        RlibMemberKind::NativeElf,
                        member.payload_offset,
                        member.payload_len,
                    ));
                }
                Err(err) => {
                    return Err(ArScanError::InvalidFormat(format!(
                        "invalid .llvmbc ELF section in rlib member {:?}: {err}",
                        member.name
                    )));
                }
            }
        } else {
            cached_members.push((
                RlibMemberKind::NativeElf,
                member.payload_offset,
                member.payload_len,
            ));
        }
        Ok(())
    })?;
    Ok((bitcode_members, cached_members))
}

#[allow(clippy::too_many_arguments)]
fn unpack_single_rlib_direct(
    mut file: File,
    orig_arg: &str,
    display_path: &Path,
    in_start_lib: bool,
    whole_archive: bool,
    extract_embedded_llvmbc: bool,
    dtlto_stage_dir: &Path,
    canonical_base: &str,
    max_staged_bytes: u64,
    staged_dir_created: &mut bool,
    native_dir_created: &mut bool,
    staged_total_bytes: &mut u64,
    staged_bitcode_count: &mut usize,
    staged_native_count: &mut usize,
    bitcode_digest_counts: &mut HashMap<String, usize>,
    mut staged_bc_digests: Option<&mut HashMap<String, (String, u64)>>,
    next_archive_idx: &mut usize,
    rewritten_args: &mut Vec<String>,
    cancel: Option<&AtomicBool>,
) -> Result<(), UnpackRlibsError> {
    let meta = file.metadata().map_err(|e| {
        UnpackRlibsError::Fallback(format!(
            "failed statting .rlib {}: {e}",
            display_path.display()
        ))
    })?;
    if !meta.is_file() {
        return Err(UnpackRlibsError::Fallback(format!(
            ".rlib path {} is not a regular file",
            display_path.display()
        )));
    }
    let total_len = meta.len();

    // Pass 1 (O(1) RAM): validate every non-metadata member is LLVM bitcode or ELF,
    // cache member kind + spans, and count bitcode members.
    let (bitcode_members, cached_members) =
        scan_rlib_members_for_unpack(&mut file, total_len, extract_embedded_llvmbc, cancel)?;

    if bitcode_members == 0 {
        // Pure-native .rlib: pass through unchanged without staging any files.
        rewritten_args.push(orig_arg.to_string());
        return Ok(());
    }

    if in_start_lib {
        return Err(UnpackRlibsError::Fallback(format!(
            "cannot unpack .rlib {} inside active --start-lib",
            display_path.display()
        )));
    }

    let archive_idx = *next_archive_idx;
    *next_archive_idx += 1;
    let mut staged_members: Vec<String> = Vec::with_capacity(cached_members.len());

    // Pass 2 (O(1) RAM): stream cached bitcode, embedded .llvmbc, and native ELF spans to disk.
    for (cur_member_idx, (kind, payload_offset, payload_len)) in
        cached_members.into_iter().enumerate()
    {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(UnpackRlibsError::Fallback(
                "DTLTO input staging cancelled".to_string(),
            ));
        }
        let staged_path = match kind {
            RlibMemberKind::RawBitcode => stage_bitcode_slice(
                &mut file,
                payload_offset,
                payload_len,
                dtlto_stage_dir,
                canonical_base,
                max_staged_bytes,
                staged_dir_created,
                staged_total_bytes,
                staged_bitcode_count,
                bitcode_digest_counts,
                staged_bc_digests.as_deref_mut(),
                cancel,
            )?,
            RlibMemberKind::EmbeddedLlvmbc { rel_off, len } => {
                let sec_abs = payload_offset.checked_add(rel_off).ok_or_else(|| {
                    UnpackRlibsError::Fallback("rlib .llvmbc section offset overflow".to_string())
                })?;
                stage_bitcode_slice(
                    &mut file,
                    sec_abs,
                    len,
                    dtlto_stage_dir,
                    canonical_base,
                    max_staged_bytes,
                    staged_dir_created,
                    staged_total_bytes,
                    staged_bitcode_count,
                    bitcode_digest_counts,
                    staged_bc_digests.as_deref_mut(),
                    cancel,
                )?
            }
            RlibMemberKind::NativeElf => stage_native_slice(
                &mut file,
                payload_offset,
                payload_len,
                archive_idx,
                cur_member_idx,
                dtlto_stage_dir,
                canonical_base,
                max_staged_bytes,
                staged_dir_created,
                native_dir_created,
                staged_total_bytes,
                staged_native_count,
                cancel,
            )?,
        };
        staged_members.push(staged_path);
    }

    if whole_archive {
        rewritten_args.extend(staged_members);
    } else {
        rewritten_args.push("--start-lib".to_string());
        rewritten_args.extend(staged_members);
        rewritten_args.push("--end-lib".to_string());
    }
    Ok(())
}

#[derive(Default)]
struct LldLinkFlagState {
    whole_archive: bool,
    state_stack: Vec<bool>,
    in_start_lib: bool,
}

impl LldLinkFlagState {
    fn try_consume(
        &mut self,
        lld_args: &[String],
        i: &mut usize,
        rewritten_args: &mut Vec<String>,
    ) -> Result<bool, UnpackRlibsError> {
        let arg = &lld_args[*i];
        if is_value_taking_gnu_lld_flag(arg) {
            rewritten_args.push(arg.clone());
            if *i + 1 < lld_args.len() {
                rewritten_args.push(lld_args[*i + 1].clone());
                *i += 2;
            } else {
                *i += 1;
            }
            return Ok(true);
        }
        if matches!(arg.as_str(), "--push-state" | "-push-state") {
            self.state_stack.push(self.whole_archive);
            rewritten_args.push(arg.clone());
            *i += 1;
            return Ok(true);
        }
        if matches!(arg.as_str(), "--pop-state" | "-pop-state") {
            let Some(prev) = self.state_stack.pop() else {
                return Err(UnpackRlibsError::Fallback(
                    "unbalanced --pop-state in lld args".to_string(),
                ));
            };
            self.whole_archive = prev;
            rewritten_args.push(arg.clone());
            *i += 1;
            return Ok(true);
        }
        if matches!(arg.as_str(), "--whole-archive" | "-whole-archive") {
            self.whole_archive = true;
            rewritten_args.push(arg.clone());
            *i += 1;
            return Ok(true);
        }
        if matches!(arg.as_str(), "--no-whole-archive" | "-no-whole-archive") {
            self.whole_archive = false;
            rewritten_args.push(arg.clone());
            *i += 1;
            return Ok(true);
        }
        if matches!(arg.as_str(), "--start-lib" | "-start-lib") {
            self.in_start_lib = true;
            rewritten_args.push(arg.clone());
            *i += 1;
            return Ok(true);
        }
        if matches!(arg.as_str(), "--end-lib" | "-end-lib") {
            self.in_start_lib = false;
            rewritten_args.push(arg.clone());
            *i += 1;
            return Ok(true);
        }
        if arg.starts_with('-') {
            rewritten_args.push(arg.clone());
            *i += 1;
            return Ok(true);
        }
        Ok(false)
    }
}

pub fn unpack_rlibs_for_dtlto(
    lld_args: &[String],
    dtlto_stage_dir: &Path,
    canonical_dtlto_dir: &str,
    max_staged_bytes: u64,
    cwd: &Path,
    extract_embedded_llvmbc: bool,
) -> Result<UnpackRlibsOutcome, UnpackRlibsError> {
    let canonical_base = canonical_dtlto_dir.trim_end_matches('/');
    let mut rewritten_args = Vec::with_capacity(lld_args.len());
    let mut flags = LldLinkFlagState::default();

    let mut staged_bitcode_count: usize = 0;
    let mut staged_native_count: usize = 0;
    let mut staged_total_bytes: u64 = 0;
    let mut bitcode_digest_counts: HashMap<String, usize> = HashMap::new();
    let mut staged_dir_created = false;
    let mut native_dir_created = false;
    let mut next_archive_idx: usize = 0;

    let mut i = 0;
    while i < lld_args.len() {
        if flags.try_consume(lld_args, &mut i, &mut rewritten_args)? {
            continue;
        }
        let arg = &lld_args[i];

        let abs_path = if Path::new(arg).is_absolute() {
            PathBuf::from(arg)
        } else {
            cwd.join(arg)
        };
        let file_name = abs_path.file_name().and_then(|n| n.to_str()).unwrap_or("");

        if is_excluded_builtins_rlib(&abs_path) {
            rewritten_args.push(arg.clone());
            i += 1;
            continue;
        }

        if file_name.ends_with(".rlib") {
            let file = File::open(&abs_path).map_err(|e| {
                UnpackRlibsError::Fallback(format!(
                    "failed opening .rlib {}: {e}",
                    abs_path.display()
                ))
            })?;
            unpack_single_rlib_direct(
                file,
                arg,
                &abs_path,
                flags.in_start_lib,
                flags.whole_archive,
                extract_embedded_llvmbc,
                dtlto_stage_dir,
                canonical_base,
                max_staged_bytes,
                &mut staged_dir_created,
                &mut native_dir_created,
                &mut staged_total_bytes,
                &mut staged_bitcode_count,
                &mut staged_native_count,
                &mut bitcode_digest_counts,
                None,
                &mut next_archive_idx,
                &mut rewritten_args,
                None,
            )?;
            i += 1;
            continue;
        }

        if file_name.ends_with(".o") {
            let mut file = File::open(&abs_path).map_err(|e| {
                UnpackRlibsError::Fallback(format!(
                    "failed opening positional object {}: {e}",
                    abs_path.display()
                ))
            })?;
            let meta = file.metadata().map_err(|e| {
                UnpackRlibsError::Fallback(format!(
                    "failed statting positional object {}: {e}",
                    abs_path.display()
                ))
            })?;
            let file_len = meta.len();
            if meta.is_file() {
                let is_bc = is_llvm_bitcode_reader(&mut file, 0, file_len).map_err(|e| {
                    UnpackRlibsError::Fallback(format!(
                        "failed reading positional object {}: {e}",
                        abs_path.display()
                    ))
                })?;
                if is_bc {
                    let staged_path = stage_bitcode_slice(
                        &mut file,
                        0,
                        file_len,
                        dtlto_stage_dir,
                        canonical_base,
                        max_staged_bytes,
                        &mut staged_dir_created,
                        &mut staged_total_bytes,
                        &mut staged_bitcode_count,
                        &mut bitcode_digest_counts,
                        None,
                        None,
                    )?;
                    rewritten_args.push(staged_path);
                    i += 1;
                    continue;
                }
            }
        }

        rewritten_args.push(arg.clone());
        i += 1;
    }

    Ok(UnpackRlibsOutcome {
        rewritten_args,
        staged_bitcode_count,
        staged_native_count,
        staged_total_bytes,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RlibUnpackCacheKey {
    pub rlib_digest: String,
    pub extract_embedded_llvmbc: bool,
    /// `0` = unsplit (legacy `_e{0|1}` leaf); `> 0` = split using LLVM `<major>`
    /// (`_e{0|1}_s{major}_u{0|1}` leaf).
    pub split_llvm_major: u32,
    /// When `split_llvm_major > 0`, distinguishes `libLLVM` uniquified splits (`_u1`) from
    /// `--preserve-locals` fallback splits (`_u0`). Always `false` when `split_llvm_major == 0`.
    pub split_uniquified: bool,
}

impl RlibUnpackCacheKey {
    /// Returns safe directory name `{rlib_digest}_e{0|1}` (when `split_llvm_major == 0`)
    /// or `{rlib_digest}_e{0|1}_s{major}_u{0|1}` (when `split_llvm_major > 0`).
    pub fn dir_name(&self) -> String {
        let emb = u8::from(self.extract_embedded_llvmbc);
        if self.split_llvm_major == 0 {
            format!("{}_e{}", self.rlib_digest, emb)
        } else {
            format!(
                "{}_e{}_s{}_u{}",
                self.rlib_digest,
                emb,
                self.split_llvm_major,
                u8::from(self.split_uniquified)
            )
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CachedRlibMember {
    Bitcode {
        file_name: String, // single-component "m{idx}.bc"
        digest: String,    // 64-hex BLAKE3 of extracted bitcode payload
        size_bytes: u64,
    },
    Native {
        file_name: String, // single-component "m{idx}.o"
        digest: String,    // 64-hex BLAKE3 of native ELF member
        size_bytes: u64,
    },
}

pub const CACHED_RLIB_MANIFEST_VERSION_UNSPLIT: u32 = 4;
pub const CACHED_RLIB_MANIFEST_VERSION_SPLIT: u32 = 13;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CachedRlibSplitSlice {
    pub file_name: String,
    pub digest: String,
    pub raw_size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CachedRlibSplitMember {
    pub member_idx: u32,
    pub orig_bitcode_size: u64,
    pub slices: Vec<CachedRlibSplitSlice>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CachedRlibManifest {
    /// `4` for unsplit entries (`split_llvm_major == 0`), `13` for split entries
    /// (uniquified + `has_embedded_llvmbc` + adaptive 2/4/8/16/32-way split schema at
    /// 10/20/40/80/384 MiB with `.dwo` members skipped, invalidating pre-existing v1–v12 manifests).
    pub version: u32,
    pub pure_native: bool,
    #[serde(default)]
    pub split_uniquified: bool,
    #[serde(default)]
    pub has_embedded_llvmbc: bool,
    pub members: Vec<CachedRlibMember>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub split_members: Vec<CachedRlibSplitMember>,
}

impl CachedRlibManifest {
    pub fn to_split_manifest_proto(&self) -> Option<crate::proto::RlibSplitManifestProto> {
        if self.split_members.is_empty() {
            return None;
        }
        Some(crate::proto::RlibSplitManifestProto {
            members: self
                .split_members
                .iter()
                .map(|m| crate::proto::RlibSplitMemberSpec {
                    member_idx: m.member_idx,
                    orig_bitcode_size: m.orig_bitcode_size,
                    slices: m
                        .slices
                        .iter()
                        .map(|s| crate::proto::RlibSplitSliceSpec {
                            file_name: s.file_name.clone(),
                            digest: s.digest.clone(),
                            raw_size: s.raw_size,
                        })
                        .collect(),
                })
                .collect(),
        })
    }
}

pub trait RlibSplitPublisher: Send + Sync + std::fmt::Debug {
    /// Asynchronously publishes split slices for `key` from `entry_dir`.
    /// Ownership of `pin` is transferred so `RlibUnpackCache` LRU eviction cannot delete
    /// slice files while the async upload is paused or in progress.
    fn publish_split(
        &self,
        key: RlibUnpackCacheKey,
        entry_dir: PathBuf,
        manifest: CachedRlibManifest,
        pin: RlibUnpackPinGuard,
    );
}

#[derive(Debug, Clone)]
pub struct RemoteRlibSplitHit {
    pub manifest: crate::proto::RlibSplitManifestProto,
    pub downloads: Vec<crate::proto::RlibSplitSliceDownload>,
}

#[derive(Debug)]
pub enum RemoteRlibSplitLookup {
    Hit(RemoteRlibSplitHit),
    /// Server miss (`grant_recorded == true` iff Coordinator returned `hit == false` cleanly,
    /// recording a `(link_job_id, rlib_digest)` publish grant) or fail-open error (`grant_recorded == false`).
    Miss { grant_recorded: bool },
    Cancelled,
}

pub trait RlibSplitRemoteFetcher: Send + Sync + std::fmt::Debug {
    fn lookup_split_manifest(
        &self,
        key: &RlibUnpackCacheKey,
        cancel: &AtomicBool,
    ) -> RemoteRlibSplitLookup;

    /// Downloads every requested unique slice in parallel into `dest_dir` (e.g., `dl_<digest>.bc`),
    /// verifying exact `raw_size`, BLAKE3 `digest`, and LLVM bitcode magic (`is_llvm_bitcode_reader`).
    /// Returns `Ok(HashMap<digest, downloaded_path>)`, `Err(true)` if cancelled, or `Err(false)` on
    /// fail-open download/verification failure.
    fn download_split_slices(
        &self,
        downloads: &[crate::proto::RlibSplitSliceDownload],
        dest_dir: &Path,
        cancel: &AtomicBool,
    ) -> Result<HashMap<String, PathBuf>, bool>;
}

#[derive(Debug)]
pub struct RlibUnpackPinGuard {
    cache: Arc<RlibUnpackCache>,
    key: RlibUnpackCacheKey,
}

impl Drop for RlibUnpackPinGuard {
    fn drop(&mut self) {
        if let Ok(mut inner) = self.cache.inner.lock()
            && let Some(entry) = inner.entries.get_mut(&self.key)
        {
            entry.pin_count = entry.pin_count.saturating_sub(1);
        }
    }
}

#[derive(Debug)]
struct RlibUnpackEntry {
    size_bytes: u64,
    pin_count: usize,
    grace_until: Instant,
    last_used_seq: u64,
}

#[derive(Debug, Default)]
struct RlibUnpackCacheIndex {
    entries: HashMap<RlibUnpackCacheKey, RlibUnpackEntry>,
    total_bytes: u64,
    next_seq: u64,
}

impl RlibUnpackCacheIndex {
    fn alloc_seq(&mut self) -> u64 {
        self.next_seq += 1;
        self.next_seq
    }
}

struct TempDirGuard {
    path: Option<PathBuf>,
}

impl TempDirGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            make_dirs_writable(&path);
            let _ = fs::remove_dir_all(&path);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct HostRlibStatEntry {
    dev: u64,
    ino: u64,
    ctime_sec: i64,
    ctime_nsec: i64,
    mtime_sec: i64,
    mtime_nsec: i64,
    len: u64,
    digest: String,
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct PersistedRlibStatCache {
    version: u32,
    entries: HashMap<String, HostRlibStatEntry>,
}

#[derive(Debug)]
pub(crate) struct OptPermitPool {
    state: Mutex<usize>,
    cvar: std::sync::Condvar,
}

impl OptPermitPool {
    fn new(limit: usize) -> Self {
        Self {
            state: Mutex::new(limit.max(1)),
            cvar: std::sync::Condvar::new(),
        }
    }

    fn acquire(
        self: &Arc<Self>,
        cancel: &AtomicBool,
        local_abort: &AtomicBool,
        deadline: Instant,
    ) -> Option<OptPermitGuard> {
        if cancel.load(Ordering::Acquire)
            || local_abort.load(Ordering::Acquire)
            || Instant::now() >= deadline
        {
            return None;
        }
        let mut avail = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while *avail == 0 {
            let now = Instant::now();
            if cancel.load(Ordering::Acquire)
                || local_abort.load(Ordering::Acquire)
                || now >= deadline
            {
                return None;
            }
            let wait_for = deadline
                .saturating_duration_since(now)
                .min(Duration::from_millis(50));
            let (guard, _) = self
                .cvar
                .wait_timeout(avail, wait_for)
                .unwrap_or_else(|e| e.into_inner());
            avail = guard;
        }
        *avail -= 1;
        Some(OptPermitGuard {
            pool: Arc::clone(self),
        })
    }

    fn try_acquire(self: &Arc<Self>) -> Option<OptPermitGuard> {
        let mut avail = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if *avail == 0 {
            return None;
        }
        *avail -= 1;
        Some(OptPermitGuard {
            pool: Arc::clone(self),
        })
    }
}

struct OptPermitGuard {
    pool: Arc<OptPermitPool>,
}

impl Drop for OptPermitGuard {
    fn drop(&mut self) {
        let mut avail = self.pool.state.lock().unwrap_or_else(|e| e.into_inner());
        *avail += 1;
        self.pool.cvar.notify_one();
    }
}

#[cfg(target_os = "linux")]
fn current_linux_tid() -> Option<i32> {
    // SAFETY: SYS_gettid is a read-only syscall taking no arguments that returns the caller's TID.
    let tid = unsafe { libc::syscall(libc::SYS_gettid) };
    i32::try_from(tid).ok().filter(|&t| t > 0)
}

#[cfg(target_os = "linux")]
fn can_restore_nice_zero() -> bool {
    static CAN_RESTORE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *CAN_RESTORE.get_or_init(|| {
        // SAFETY: geteuid takes no arguments and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            return true;
        }
        let mut lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // Linux RLIMIT_NICE ceiling is `20 - nice`, so `rlim_cur >= 20` permits lowering
        // nice back to 0 without CAP_SYS_NICE.
        // SAFETY: getrlimit with RLIMIT_NICE writes into a valid mutable rlimit struct.
        unsafe { libc::getrlimit(libc::RLIMIT_NICE, &mut lim) == 0 && lim.rlim_cur >= 20 }
    })
}

#[cfg(target_os = "linux")]
fn lower_prewarm_thread_priority() {
    if can_restore_nice_zero() {
        // SAFETY: setpriority with PRIO_PROCESS and pid 0 is a safe Linux syscall
        // affecting only the calling thread under NPTL.
        unsafe {
            let _ = libc::setpriority(libc::PRIO_PROCESS, 0, PROACTIVE_PREWARM_NICE);
        }
    } else {
        // Unprivileged Linux processes with RLIMIT_NICE < 20 cannot reverse a nice penalty,
        // so use SCHED_BATCH instead: it yields wakeup preemption to interactive tasks and
        // can be restored to SCHED_OTHER unprivileged on foreground boost.
        let param = libc::sched_param { sched_priority: 0 };
        // SAFETY: sched_setscheduler with pid 0 and a valid sched_param pointer sets only
        // the calling thread's scheduling policy.
        unsafe {
            let _ = libc::sched_setscheduler(0, libc::SCHED_BATCH, &param);
        }
    }
}

#[cfg(target_os = "linux")]
fn best_effort_boost_pid_to_foreground(id: i32) {
    if id <= 0 {
        return;
    }
    let param = libc::sched_param { sched_priority: 0 };
    // SAFETY: sched_setscheduler with a positive TID/PID and valid sched_param pointer
    // restores SCHED_BATCH -> SCHED_OTHER unprivileged; failure (e.g. ESRCH) is non-fatal.
    unsafe {
        let _ = libc::sched_setscheduler(id, libc::SCHED_OTHER, &param);
    }
    if can_restore_nice_zero() {
        // SAFETY: setpriority with PRIO_PROCESS and a positive TID/PID takes no pointer
        // arguments; failure (e.g. ESRCH if exited) is non-fatal, while EACCES/EPERM is
        // logged once to surface misconfiguration.
        let rc = unsafe { libc::setpriority(libc::PRIO_PROCESS, id as libc::id_t, 0) };
        if rc == -1 {
            let err = std::io::Error::last_os_error().raw_os_error();
            if matches!(err, Some(libc::EACCES | libc::EPERM)) {
                static BOOST_EACCES_WARNED: AtomicBool = AtomicBool::new(false);
                if !BOOST_EACCES_WARNED.swap(true, Ordering::Relaxed) {
                    tracing::warn!(
                        id,
                        errno = err,
                        "failed to restore foreground nice 0 via setpriority (EACCES/EPERM)"
                    );
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct InFlightPriorityState {
    is_background: bool,
    boosted: bool,
    active_ids: Vec<i32>,
}

#[derive(Debug)]
struct InFlightUnpackSlot {
    done: Mutex<bool>,
    cvar: std::sync::Condvar,
    #[cfg(target_os = "linux")]
    priority: Mutex<InFlightPriorityState>,
}

struct ActivePriorityIdGuard<'a> {
    #[cfg(target_os = "linux")]
    slot: Option<&'a InFlightUnpackSlot>,
    #[cfg(target_os = "linux")]
    id: i32,
    #[cfg(not(target_os = "linux"))]
    _marker: std::marker::PhantomData<&'a InFlightUnpackSlot>,
}

impl ActivePriorityIdGuard<'_> {
    fn none() -> Self {
        Self {
            #[cfg(target_os = "linux")]
            slot: None,
            #[cfg(target_os = "linux")]
            id: 0,
            #[cfg(not(target_os = "linux"))]
            _marker: std::marker::PhantomData,
        }
    }
}

impl Drop for ActivePriorityIdGuard<'_> {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        if let Some(slot) = self.slot {
            let mut st = slot.priority.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(pos) = st.active_ids.iter().position(|&x| x == self.id) {
                st.active_ids.swap_remove(pos);
            }
        }
    }
}

impl InFlightUnpackSlot {
    fn new(is_background: bool) -> Self {
        #[cfg(target_os = "linux")]
        let priority = {
            let mut active_ids = Vec::new();
            if is_background && let Some(tid) = current_linux_tid() {
                active_ids.push(tid);
            }
            Mutex::new(InFlightPriorityState {
                is_background,
                boosted: false,
                active_ids,
            })
        };
        #[cfg(not(target_os = "linux"))]
        let _ = is_background;
        Self {
            done: Mutex::new(false),
            cvar: std::sync::Condvar::new(),
            #[cfg(target_os = "linux")]
            priority,
        }
    }

    #[cfg(target_os = "linux")]
    fn register_active_id(&self, id: i32) -> ActivePriorityIdGuard<'_> {
        if id <= 0 {
            return ActivePriorityIdGuard::none();
        }
        let mut st = self.priority.lock().unwrap_or_else(|e| e.into_inner());
        if !st.is_background {
            return ActivePriorityIdGuard::none();
        }
        st.active_ids.push(id);
        if st.boosted {
            best_effort_boost_pid_to_foreground(id);
        }
        drop(st);
        ActivePriorityIdGuard {
            slot: Some(self),
            id,
        }
    }

    fn register_current_thread(&self) -> ActivePriorityIdGuard<'_> {
        #[cfg(target_os = "linux")]
        {
            current_linux_tid().map_or_else(ActivePriorityIdGuard::none, |tid| {
                self.register_active_id(tid)
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            ActivePriorityIdGuard::none()
        }
    }

    fn register_child_pid(&self, pid: u32) -> ActivePriorityIdGuard<'_> {
        #[cfg(target_os = "linux")]
        {
            i32::try_from(pid)
                .ok()
                .filter(|&p| p > 0)
                .map_or_else(ActivePriorityIdGuard::none, |p| self.register_active_id(p))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = pid;
            ActivePriorityIdGuard::none()
        }
    }

    fn request_foreground_boost(&self) {
        #[cfg(target_os = "linux")]
        {
            let mut st = self.priority.lock().unwrap_or_else(|e| e.into_inner());
            if !st.is_background {
                return;
            }
            st.boosted = true;
            for &id in &st.active_ids {
                best_effort_boost_pid_to_foreground(id);
            }
        }
    }
}

struct InFlightLeaderGuard<'a> {
    cache: &'a RlibUnpackCache,
    key: RlibUnpackCacheKey,
    slot: Arc<InFlightUnpackSlot>,
}

impl Drop for InFlightLeaderGuard<'_> {
    fn drop(&mut self) {
        {
            let mut map = self
                .cache
                .in_flight
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if map.get(&self.key).is_some_and(|s| Arc::ptr_eq(s, &self.slot)) {
                map.remove(&self.key);
            }
        }
        #[cfg(target_os = "linux")]
        {
            self.slot
                .priority
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .active_ids
                .clear();
        }
        let mut done = self.slot.done.lock().unwrap_or_else(|e| e.into_inner());
        *done = true;
        self.slot.cvar.notify_all();
    }
}

#[derive(Debug)]
pub struct RlibUnpackCache {
    inner: Mutex<RlibUnpackCacheIndex>,
    in_flight: Mutex<HashMap<RlibUnpackCacheKey, Arc<InFlightUnpackSlot>>>,
    root_dir: PathBuf, // <cas_dir>/rlib_unpack
    tmp_dir: PathBuf,  // <cas_dir>/rlib_unpack_tmp
    max_bytes: u64,
    pin_grace: Duration,
    opt_pool: Arc<OptPermitPool>,
    extract_pool: Arc<OptPermitPool>,
    /// Memoizes `(dev, ino, ctime, mtime, len) -> blake3_digest`
    /// for immutable host-mounted .rlib files not directly listed in `input_manifest`
    /// (e.g. Rust toolchain sysroot `libstd-*.rlib` / `libcore-*.rlib` or TreeBundle `.rlib`s).
    host_file_digests: Mutex<HashMap<PathBuf, HostRlibStatEntry>>,
    host_file_digests_dirty: AtomicBool,
    stat_cache_path: PathBuf,
}

/// Allowed host roots for translating in-sandbox paths during LinuxNs host-side DTLTO staging.
#[derive(Debug, Clone)]
pub struct HostStagePathRoots {
    pub job_dir: PathBuf,
    pub rustc_sysroot: PathBuf,
    pub canonical_ws_rel_dir: Option<String>,
    pub real_manifest_dir_mount: Option<String>,
    pub real_out_dir_mount: Option<String>,
}

#[derive(Debug, Default)]
pub struct StageBreakdownStats {
    pub local_hits: AtomicUsize,
    pub s3_split_hits: AtomicUsize,
    pub local_splits: AtomicUsize,
    pub fused_fallbacks: AtomicUsize,
    pub inflight_waits: AtomicUsize,
    pub inflight_wait_ms: AtomicU64,
    pub slowest_rlib: Mutex<Option<(String, u64, usize)>>,
}

impl StageBreakdownStats {
    pub fn record_rlib_timing(&self, rlib_path: &Path, elapsed_ms: u64, max_split_ways: usize) {
        if elapsed_ms == 0 {
            return;
        }
        let raw_name = rlib_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("rlib");
        let mut guard = self.slowest_rlib.lock().unwrap_or_else(|e| e.into_inner());
        let replace = match guard.as_ref() {
            None => true,
            Some((_, prev_ms, prev_ways)) => {
                elapsed_ms > *prev_ms || (elapsed_ms == *prev_ms && max_split_ways > *prev_ways)
            }
        };
        if replace {
            *guard = Some((raw_name.to_string(), elapsed_ms, max_split_ways));
        }
    }

    pub fn format_compact(&self) -> String {
        let local_hits = self.local_hits.load(Ordering::Relaxed);
        let s3_split_hits = self.s3_split_hits.load(Ordering::Relaxed);
        let local_splits = self.local_splits.load(Ordering::Relaxed);
        let fused_fallbacks = self.fused_fallbacks.load(Ordering::Relaxed);
        let inflight_waits = self.inflight_waits.load(Ordering::Relaxed);
        let inflight_wait_ms = self.inflight_wait_ms.load(Ordering::Relaxed);

        let mut out = format!(
            "hits={local_hits},s3={s3_split_hits},spl={local_splits},fb={fused_fallbacks},wait={inflight_waits}/{inflight_wait_ms}ms"
        );

        let slowest = self
            .slowest_rlib
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some((raw_name, top_ms, top_ways)) = slowest
            && top_ms > 0
        {
            let base = raw_name.rsplit(['/', '\\']).next().unwrap_or(&raw_name);
            let mut top_name: String = base
                .chars()
                .filter(|c| c.is_ascii_graphic())
                .take(32)
                .collect();
            if top_name.is_empty() {
                top_name = "rlib".to_string();
            }
            out.push_str(&format!(",top={top_name}:{top_ms}ms(w{top_ways})"));
        }

        if out.len() > 128 {
            out.truncate(128);
        }
        out
    }
}

struct InFlightWaitTimer<'a> {
    stats: Option<&'a StageBreakdownStats>,
    started: Instant,
}

impl<'a> InFlightWaitTimer<'a> {
    fn start(stats: Option<&'a StageBreakdownStats>) -> Self {
        Self {
            stats,
            started: Instant::now(),
        }
    }
}

impl Drop for InFlightWaitTimer<'_> {
    fn drop(&mut self) {
        if let Some(s) = self.stats {
            let elapsed_ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
            s.inflight_waits.fetch_add(1, Ordering::Relaxed);
            s.inflight_wait_ms.fetch_add(elapsed_ms, Ordering::Relaxed);
        }
    }
}

#[derive(Debug)]
pub struct HostStageOutcome {
    pub outcome: UnpackRlibsOutcome,
    pub pins: Vec<RlibUnpackPinGuard>,
    pub cache_hits: usize,
    pub cache_misses: usize,
    pub pure_native_hits: usize,
    pub staged_bc_digests: HashMap<String, (String, u64)>,
    pub stage_breakdown: String,
}

fn open_nonblocking_regular_file(host_path: &Path) -> Result<(File, fs::Metadata), UnpackRlibsError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NONBLOCK);
    }
    let file = opts.open(host_path).map_err(|e| {
        UnpackRlibsError::Fallback(format!(
            "failed opening host file {}: {e}",
            host_path.display()
        ))
    })?;
    let meta = file.metadata().map_err(|e| {
        UnpackRlibsError::Fallback(format!(
            "failed statting host file {}: {e}",
            host_path.display()
        ))
    })?;
    if !meta.is_file() {
        return Err(UnpackRlibsError::Fallback(format!(
            "host path {} is not a regular file",
            host_path.display()
        )));
    }
    Ok((file, meta))
}

fn is_valid_cached_member_file_name(file_name: &str) -> bool {
    if file_name.is_empty()
        || file_name == "manifest.json"
        || file_name.contains('/')
        || file_name.contains('\\')
        || file_name.contains('\0')
    {
        return false;
    }
    let mut comps = Path::new(file_name).components();
    matches!((comps.next(), comps.next()), (Some(Component::Normal(_)), None))
}

fn hardlink_or_copy_readonly(src: &Path, dst: &Path) -> std::io::Result<()> {
    match fs::hard_link(src, dst) {
        Ok(()) => Ok(()),
        Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {
            let parent = dst.parent().ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("destination has no parent: {}", dst.display()),
                )
            })?;
            let seq = UNPACK_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let tmp = parent.join(format!(".tmp.copy.{}.{seq}", std::process::id()));
            let mut guard = TempFileGuard::new(tmp.clone());
            fs::copy(src, &tmp)?;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o444))?;
            fs::rename(&tmp, dst)?;
            guard.disarm();
            Ok(())
        }
        Err(e) => Err(e),
    }
}

enum SplitChildWaitOutcome {
    Exited(std::process::ExitStatus),
    Cancelled,
    Aborted,
    TimedOut,
    Error(std::io::Error),
}

fn wait_split_child(
    child: &mut std::process::Child,
    cancel: &AtomicBool,
    local_abort: Option<&AtomicBool>,
    deadline: Instant,
    in_flight_slot: Option<&InFlightUnpackSlot>,
) -> SplitChildWaitOutcome {
    let pid_guard = in_flight_slot.map(|s| s.register_child_pid(child.id()));
    loop {
        if cancel.load(Ordering::Acquire) {
            drop(pid_guard);
            let _ = child.kill();
            let _ = child.wait();
            return SplitChildWaitOutcome::Cancelled;
        }
        if local_abort.is_some_and(|flag| flag.load(Ordering::Acquire)) {
            drop(pid_guard);
            let _ = child.kill();
            let _ = child.wait();
            return SplitChildWaitOutcome::Aborted;
        }
        match child.try_wait() {
            Ok(Some(status)) => return SplitChildWaitOutcome::Exited(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    drop(pid_guard);
                    let _ = child.kill();
                    let _ = child.wait();
                    return SplitChildWaitOutcome::TimedOut;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                drop(pid_guard);
                let _ = child.kill();
                let _ = child.wait();
                return SplitChildWaitOutcome::Error(e);
            }
        }
    }
}

/// Hidden internal subprocess entrypoint:
/// `shardc __internal-uniquify-bc <in_bc> <out_bc> <suffix> <libllvm_path>`
///
/// Loads the matching `libLLVM` shared library via `dlopen` in an isolated short-lived process,
/// suffixes all defined `internal` (`8`) and `private` (`9`) functions, globals, aliases, and
/// ifuncs (skipping `llvm.*` intrinsic globals) with `.shardc_s.<suffix>` (or
/// `.shardc_anon_<n>.<suffix>` for unnamed locals), and writes the resulting bitcode to `out_bc`.
/// Fails open (non-zero exit) if the module contains non-empty module-level inline assembly or
/// on any LLVM error.
pub fn run_internal_uniquify_bc_cli(raw_args: &[std::ffi::OsString]) -> anyhow::Result<i32> {
    use std::ffi::{CStr, CString, c_char, c_int, c_void};
    use std::os::unix::ffi::OsStrExt;

    if raw_args.len() != 6 {
        anyhow::bail!(
            "usage: {} {} <in_bc> <out_bc> <suffix> <libllvm_path>",
            raw_args
                .first()
                .map(|s| s.to_string_lossy())
                .unwrap_or_default(),
            INTERNAL_UNIQUIFY_BC_SUBCOMMAND
        );
    }
    let in_bc = &raw_args[2];
    let out_bc = &raw_args[3];
    let suffix = raw_args[4].as_bytes();
    let libllvm_path = &raw_args[5];
    anyhow::ensure!(
        !suffix.is_empty() && !suffix.contains(&0),
        "invalid uniquify suffix"
    );

    let c_in = CString::new(in_bc.as_bytes())
        .map_err(|_| anyhow::anyhow!("in_bc path contains interior NUL"))?;
    let c_out = CString::new(out_bc.as_bytes())
        .map_err(|_| anyhow::anyhow!("out_bc path contains interior NUL"))?;
    let c_lib = CString::new(libllvm_path.as_bytes())
        .map_err(|_| anyhow::anyhow!("libllvm path contains interior NUL"))?;

    struct DlGuard(*mut c_void);
    impl Drop for DlGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    libc::dlclose(self.0);
                }
            }
        }
    }

    let handle = unsafe { libc::dlopen(c_lib.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
    if handle.is_null() {
        let err_msg = unsafe {
            let p = libc::dlerror();
            if p.is_null() {
                "unknown dlopen error".to_string()
            } else {
                CStr::from_ptr(p).to_string_lossy().into_owned()
            }
        };
        anyhow::bail!("dlopen({}) failed: {err_msg}", libllvm_path.to_string_lossy());
    }
    let _dl = DlGuard(handle);

    unsafe fn load_sym<T>(handle: *mut c_void, name: &'static [u8]) -> anyhow::Result<T> {
        let sym = unsafe { libc::dlsym(handle, name.as_ptr() as *const c_char) };
        if sym.is_null() {
            let s = CStr::from_bytes_with_nul(name)
                .map(|c| c.to_string_lossy().into_owned())
                .unwrap_or_default();
            anyhow::bail!("missing required LLVM-C symbol {s}");
        }
        Ok(unsafe { std::mem::transmute_copy(&sym) })
    }

    unsafe fn load_opt_sym<T>(handle: *mut c_void, name: &'static [u8]) -> Option<T> {
        let sym = unsafe { libc::dlsym(handle, name.as_ptr() as *const c_char) };
        if sym.is_null() {
            None
        } else {
            Some(unsafe { std::mem::transmute_copy(&sym) })
        }
    }

    type FnCtxCreate = unsafe extern "C" fn() -> *mut c_void;
    type FnCtxDispose = unsafe extern "C" fn(*mut c_void);
    type FnCreateMemBuf =
        unsafe extern "C" fn(*const c_char, *mut *mut c_void, *mut *mut c_char) -> c_int;
    type FnDisposeMsg = unsafe extern "C" fn(*mut c_char);
    type FnDisposeMemBuf = unsafe extern "C" fn(*mut c_void);
    type FnParseBc = unsafe extern "C" fn(*mut c_void, *mut c_void, *mut *mut c_void) -> c_int;
    type FnDisposeMod = unsafe extern "C" fn(*mut c_void);
    type FnWriteBc = unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int;
    type FnGetInlineAsm = unsafe extern "C" fn(*mut c_void, *mut usize) -> *const c_char;
    type FnIterGv = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
    type FnIsDecl = unsafe extern "C" fn(*mut c_void) -> c_int;
    type FnGetLinkage = unsafe extern "C" fn(*mut c_void) -> c_int;
    type FnGetName2 = unsafe extern "C" fn(*mut c_void, *mut usize) -> *const c_char;
    type FnSetName2 = unsafe extern "C" fn(*mut c_void, *const c_char, usize);

    let llvm_context_create: FnCtxCreate = unsafe { load_sym(handle, b"LLVMContextCreate\0")? };
    let llvm_context_dispose: FnCtxDispose = unsafe { load_sym(handle, b"LLVMContextDispose\0")? };
    let llvm_create_mem_buf: FnCreateMemBuf =
        unsafe { load_sym(handle, b"LLVMCreateMemoryBufferWithContentsOfFile\0")? };
    let llvm_dispose_message: FnDisposeMsg = unsafe { load_sym(handle, b"LLVMDisposeMessage\0")? };
    let llvm_dispose_mem_buf: FnDisposeMemBuf =
        unsafe { load_sym(handle, b"LLVMDisposeMemoryBuffer\0")? };
    let llvm_parse_bc: FnParseBc =
        unsafe { load_sym(handle, b"LLVMParseBitcodeInContext2\0")? };
    let llvm_dispose_mod: FnDisposeMod = unsafe { load_sym(handle, b"LLVMDisposeModule\0")? };
    let llvm_write_bc: FnWriteBc = unsafe { load_sym(handle, b"LLVMWriteBitcodeToFile\0")? };
    let llvm_get_inline_asm: FnGetInlineAsm =
        unsafe { load_sym(handle, b"LLVMGetModuleInlineAsm\0")? };
    let llvm_first_fn: FnIterGv = unsafe { load_sym(handle, b"LLVMGetFirstFunction\0")? };
    let llvm_next_fn: FnIterGv = unsafe { load_sym(handle, b"LLVMGetNextFunction\0")? };
    let llvm_first_global: FnIterGv = unsafe { load_sym(handle, b"LLVMGetFirstGlobal\0")? };
    let llvm_next_global: FnIterGv = unsafe { load_sym(handle, b"LLVMGetNextGlobal\0")? };
    let llvm_first_alias: FnIterGv = unsafe { load_sym(handle, b"LLVMGetFirstGlobalAlias\0")? };
    let llvm_next_alias: FnIterGv = unsafe { load_sym(handle, b"LLVMGetNextGlobalAlias\0")? };
    let llvm_first_ifunc: Option<FnIterGv> =
        unsafe { load_opt_sym(handle, b"LLVMGetFirstGlobalIFunc\0") };
    let llvm_next_ifunc: Option<FnIterGv> =
        unsafe { load_opt_sym(handle, b"LLVMGetNextGlobalIFunc\0") };
    let llvm_is_decl: FnIsDecl = unsafe { load_sym(handle, b"LLVMIsDeclaration\0")? };
    let llvm_get_linkage: FnGetLinkage = unsafe { load_sym(handle, b"LLVMGetLinkage\0")? };
    let llvm_get_name2: FnGetName2 = unsafe { load_sym(handle, b"LLVMGetValueName2\0")? };
    let llvm_set_name2: FnSetName2 = unsafe { load_sym(handle, b"LLVMSetValueName2\0")? };

    struct CtxGuard {
        ptr: *mut c_void,
        dispose: FnCtxDispose,
    }
    impl Drop for CtxGuard {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                unsafe { (self.dispose)(self.ptr) };
            }
        }
    }
    struct ModGuard {
        ptr: *mut c_void,
        dispose: FnDisposeMod,
    }
    impl Drop for ModGuard {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                unsafe { (self.dispose)(self.ptr) };
            }
        }
    }

    let ctx = unsafe { llvm_context_create() };
    anyhow::ensure!(!ctx.is_null(), "LLVMContextCreate returned null");
    let _ctx_guard = CtxGuard {
        ptr: ctx,
        dispose: llvm_context_dispose,
    };

    let mut mem_buf: *mut c_void = std::ptr::null_mut();
    let mut err_ptr: *mut c_char = std::ptr::null_mut();
    let read_rc = unsafe { llvm_create_mem_buf(c_in.as_ptr(), &mut mem_buf, &mut err_ptr) };
    if read_rc != 0 || mem_buf.is_null() {
        let msg = if err_ptr.is_null() {
            "unknown error".to_string()
        } else {
            let s = unsafe { CStr::from_ptr(err_ptr) }
                .to_string_lossy()
                .into_owned();
            unsafe { llvm_dispose_message(err_ptr) };
            s
        };
        anyhow::bail!("LLVMCreateMemoryBufferWithContentsOfFile failed: {msg}");
    }

    let mut module: *mut c_void = std::ptr::null_mut();
    let parse_rc = unsafe { llvm_parse_bc(ctx, mem_buf, &mut module) };
    unsafe { llvm_dispose_mem_buf(mem_buf) };
    anyhow::ensure!(
        parse_rc == 0 && !module.is_null(),
        "LLVMParseBitcodeInContext2 failed"
    );
    let _mod_guard = ModGuard {
        ptr: module,
        dispose: llvm_dispose_mod,
    };

    let mut asm_len: usize = 0;
    let asm_ptr = unsafe { llvm_get_inline_asm(module, &mut asm_len) };
    if !asm_ptr.is_null() && asm_len > 0 {
        let asm_bytes = unsafe { std::slice::from_raw_parts(asm_ptr as *const u8, asm_len) };
        if asm_bytes.iter().any(|b| !b.is_ascii_whitespace()) {
            anyhow::bail!("module has non-empty inline assembly; skipping split");
        }
    }

    // LLVM-C `LLVMLinkage`: `LLVMInternalLinkage = 8`, `LLVMPrivateLinkage = 9`.
    const LLVM_INTERNAL_LINKAGE: c_int = 8;
    const LLVM_PRIVATE_LINKAGE: c_int = 9;

    let mut anon_idx: usize = 0;
    let mut new_name_buf: Vec<u8> = Vec::with_capacity(256);
    let mut rename_list = |first_fn: FnIterGv, next_fn: FnIterGv| {
        let mut gv = unsafe { first_fn(module) };
        while !gv.is_null() {
            let next = unsafe { next_fn(gv) };
            let is_decl = unsafe { llvm_is_decl(gv) } != 0;
            if !is_decl {
                let linkage = unsafe { llvm_get_linkage(gv) };
                if linkage == LLVM_INTERNAL_LINKAGE || linkage == LLVM_PRIVATE_LINKAGE {
                    let mut nlen: usize = 0;
                    let nptr = unsafe { llvm_get_name2(gv, &mut nlen) };
                    let name: &[u8] = if nptr.is_null() || nlen == 0 {
                        &[]
                    } else {
                        unsafe { std::slice::from_raw_parts(nptr as *const u8, nlen) }
                    };
                    if !name.starts_with(b"llvm.") {
                        new_name_buf.clear();
                        if name.is_empty() {
                            use std::io::Write as _;
                            let _ = write!(new_name_buf, "__shardc_anon_{anon_idx}.");
                            new_name_buf.extend_from_slice(suffix);
                            anon_idx += 1;
                        } else if let Some(rest) = name.strip_prefix(b".L") {
                            new_name_buf.extend_from_slice(b"shardc_p_");
                            new_name_buf.extend_from_slice(rest);
                            new_name_buf.extend_from_slice(b".shardc_s.");
                            new_name_buf.extend_from_slice(suffix);
                        } else {
                            new_name_buf.extend_from_slice(name);
                            new_name_buf.extend_from_slice(b".shardc_s.");
                            new_name_buf.extend_from_slice(suffix);
                        }
                        unsafe {
                            llvm_set_name2(
                                gv,
                                new_name_buf.as_ptr() as *const c_char,
                                new_name_buf.len(),
                            );
                        }
                    }
                }
            }
            gv = next;
        }
    };

    rename_list(llvm_first_fn, llvm_next_fn);
    rename_list(llvm_first_global, llvm_next_global);
    rename_list(llvm_first_alias, llvm_next_alias);
    if let (Some(f), Some(n)) = (llvm_first_ifunc, llvm_next_ifunc) {
        rename_list(f, n);
    }

    let write_rc = unsafe { llvm_write_bc(module, c_out.as_ptr()) };
    anyhow::ensure!(write_rc == 0, "LLVMWriteBitcodeToFile failed");
    Ok(0)
}

fn cleanup_raw_splits(temp_dir: &Path, member_idx: usize, split_ways: usize) {
    let _ = fs::remove_file(temp_dir.join(format!("split_uniq_{member_idx}.bc")));
    for p in 0..split_ways {
        let _ = fs::remove_file(temp_dir.join(format!("split_raw_{member_idx}_{p}")));
    }
}

fn cleanup_split_artifacts(temp_dir: &Path, member_idx: usize, split_ways: usize) {
    cleanup_raw_splits(temp_dir, member_idx, split_ways);
    for p in 0..split_ways {
        let _ = fs::remove_file(temp_dir.join(format!("m{member_idx}_p{p}.bc")));
    }
}

enum FusedSplitOutcome {
    Succeeded(Vec<CachedRlibMember>),
    FallbackToThreeTool,
    FailOpenUnsplit,
}

fn verify_and_hash_split_bitcode(
    out_p: &Path,
    check_bitcode_magic: bool,
    cancel: &AtomicBool,
    local_abort: &AtomicBool,
) -> Option<(String, u64)> {
    let Ok(meta) = fs::symlink_metadata(out_p) else {
        local_abort.store(true, Ordering::Release);
        return None;
    };
    if !meta.file_type().is_file() || meta.len() == 0 {
        local_abort.store(true, Ordering::Release);
        return None;
    }
    let Ok(mut file) = File::open(out_p) else {
        local_abort.store(true, Ordering::Release);
        return None;
    };
    if check_bitcode_magic {
        if !is_llvm_bitcode_reader(&mut file, 0, meta.len()).is_ok_and(|ok| ok) {
            local_abort.store(true, Ordering::Release);
            return None;
        }
        if file.seek(SeekFrom::Start(0)).is_err() {
            local_abort.store(true, Ordering::Release);
            return None;
        }
    }
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; STREAM_CHUNK_BYTES];
    let mut hashed_bytes: u64 = 0;
    loop {
        if cancel.load(Ordering::Acquire) || local_abort.load(Ordering::Acquire) {
            return None;
        }
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
                hashed_bytes = match hashed_bytes.checked_add(n as u64) {
                    Some(v) => v,
                    None => {
                        local_abort.store(true, Ordering::Release);
                        return None;
                    }
                };
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => {
                local_abort.store(true, Ordering::Release);
                return None;
            }
        }
    }
    if hashed_bytes == 0 || hashed_bytes != meta.len() {
        local_abort.store(true, Ordering::Release);
        return None;
    }
    Some((hasher.finalize().to_hex().to_string(), hashed_bytes))
}

#[allow(clippy::too_many_arguments)]
fn try_run_fused_split_binary(
    fused_bin: &Path,
    bc_path: &Path,
    temp_dir: &Path,
    member_idx: usize,
    unique_suffix: &str,
    split_ways: usize,
    remaining_budget_bytes: u64,
    deadline: Instant,
    cancel: &AtomicBool,
    in_flight_slot: Option<&InFlightUnpackSlot>,
) -> Result<FusedSplitOutcome, UnpackRlibsError> {
    let out_prefix = temp_dir.join(format!("m{member_idx}_p"));
    let mut child = match std::process::Command::new(fused_bin)
        .arg("--ways")
        .arg(split_ways.to_string())
        .arg("--suffix")
        .arg(unique_suffix)
        .arg("--out-prefix")
        .arg(&out_prefix)
        .arg(bc_path)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(
                bc_path = %bc_path.display(),
                fused_bin = %fused_bin.display(),
                error = %e,
                "failed spawning shardc-bc-split; falling back to 3-tool split pipeline"
            );
            return Ok(FusedSplitOutcome::FallbackToThreeTool);
        }
    };

    match wait_split_child(&mut child, cancel, None, deadline, in_flight_slot) {
        SplitChildWaitOutcome::Exited(status) if status.success() => {}
        SplitChildWaitOutcome::Cancelled => {
            cleanup_split_artifacts(temp_dir, member_idx, split_ways);
            return Err(UnpackRlibsError::Fallback(
                "DTLTO input staging cancelled".to_string(),
            ));
        }
        SplitChildWaitOutcome::TimedOut => {
            tracing::warn!(
                bc_path = %bc_path.display(),
                fused_bin = %fused_bin.display(),
                timeout_secs = GIANT_BITCODE_SPLIT_TIMEOUT_SECS,
                "shardc-bc-split timed out on giant bitcode member; failing open unsplit"
            );
            cleanup_split_artifacts(temp_dir, member_idx, split_ways);
            return Ok(FusedSplitOutcome::FailOpenUnsplit);
        }
        SplitChildWaitOutcome::Exited(status) if status.code() == Some(2) => {
            tracing::debug!(
                bc_path = %bc_path.display(),
                fused_bin = %fused_bin.display(),
                "shardc-bc-split detected non-empty module inline asm (exit 2); failing open unsplit"
            );
            cleanup_split_artifacts(temp_dir, member_idx, split_ways);
            return Ok(FusedSplitOutcome::FailOpenUnsplit);
        }
        SplitChildWaitOutcome::Exited(status) => {
            tracing::warn!(
                bc_path = %bc_path.display(),
                fused_bin = %fused_bin.display(),
                exit_status = ?status.code(),
                "shardc-bc-split failed on giant bitcode member"
            );
            cleanup_split_artifacts(temp_dir, member_idx, split_ways);
            if Instant::now() >= deadline {
                return Ok(FusedSplitOutcome::FailOpenUnsplit);
            }
            return Ok(FusedSplitOutcome::FallbackToThreeTool);
        }
        SplitChildWaitOutcome::Aborted => {
            tracing::warn!(
                bc_path = %bc_path.display(),
                fused_bin = %fused_bin.display(),
                "shardc-bc-split wait aborted; falling back to 3-tool split pipeline"
            );
            cleanup_split_artifacts(temp_dir, member_idx, split_ways);
            return Ok(FusedSplitOutcome::FallbackToThreeTool);
        }
        SplitChildWaitOutcome::Error(e) => {
            tracing::warn!(
                bc_path = %bc_path.display(),
                fused_bin = %fused_bin.display(),
                error = %e,
                "failed waiting on shardc-bc-split; falling back to 3-tool split pipeline"
            );
            cleanup_split_artifacts(temp_dir, member_idx, split_ways);
            return Ok(FusedSplitOutcome::FallbackToThreeTool);
        }
    }

    let local_abort = AtomicBool::new(false);
    let slots: Vec<Mutex<Option<CachedRlibMember>>> =
        (0..split_ways).map(|_| Mutex::new(None)).collect();

    std::thread::scope(|s| {
        for (p, slot) in slots.iter().enumerate() {
            let local_abort = &local_abort;
            s.spawn(move || {
                let _tid_guard = in_flight_slot.map(|slot| slot.register_current_thread());
                if cancel.load(Ordering::Acquire) || local_abort.load(Ordering::Acquire) {
                    return;
                }
                let out_name = format!("m{member_idx}_p{p}.bc");
                let out_p = temp_dir.join(&out_name);
                if let Some((digest, hashed_bytes)) =
                    verify_and_hash_split_bitcode(&out_p, true, cancel, local_abort)
                {
                    *slot.lock().unwrap_or_else(|e| e.into_inner()) =
                        Some(CachedRlibMember::Bitcode {
                            file_name: out_name,
                            digest,
                            size_bytes: hashed_bytes,
                        });
                }
            });
        }
    });

    if cancel.load(Ordering::Acquire) {
        cleanup_split_artifacts(temp_dir, member_idx, split_ways);
        return Err(UnpackRlibsError::Fallback(
            "DTLTO input staging cancelled".to_string(),
        ));
    }

    if local_abort.load(Ordering::Acquire) {
        tracing::warn!(
            bc_path = %bc_path.display(),
            fused_bin = %fused_bin.display(),
            "shardc-bc-split output verification failed; falling back to 3-tool split pipeline"
        );
        cleanup_split_artifacts(temp_dir, member_idx, split_ways);
        return Ok(FusedSplitOutcome::FallbackToThreeTool);
    }

    let mut members = Vec::with_capacity(split_ways);
    let mut total_split_bytes: u64 = 0;
    for slot in slots {
        let Some(member) = slot.lock().unwrap_or_else(|e| e.into_inner()).take() else {
            tracing::warn!(
                bc_path = %bc_path.display(),
                fused_bin = %fused_bin.display(),
                "shardc-bc-split missed split partition output; falling back to 3-tool split pipeline"
            );
            cleanup_split_artifacts(temp_dir, member_idx, split_ways);
            return Ok(FusedSplitOutcome::FallbackToThreeTool);
        };
        let member_size = match &member {
            CachedRlibMember::Bitcode { size_bytes, .. }
            | CachedRlibMember::Native { size_bytes, .. } => *size_bytes,
        };
        let Some(next_total) = total_split_bytes.checked_add(member_size) else {
            tracing::warn!(
                bc_path = %bc_path.display(),
                "fused split output size overflowed; failing open unsplit"
            );
            cleanup_split_artifacts(temp_dir, member_idx, split_ways);
            return Ok(FusedSplitOutcome::FailOpenUnsplit);
        };
        total_split_bytes = next_total;
        members.push(member);
    }

    if total_split_bytes > remaining_budget_bytes {
        tracing::warn!(
            bc_path = %bc_path.display(),
            total_split_bytes,
            remaining_budget_bytes,
            "giant bitcode fused split outputs exceed remaining unpack budget; failing open"
        );
        cleanup_split_artifacts(temp_dir, member_idx, split_ways);
        return Ok(FusedSplitOutcome::FailOpenUnsplit);
    }

    if let Err(e) = fs::remove_file(bc_path) {
        tracing::warn!(
            bc_path = %bc_path.display(),
            error = %e,
            "failed removing unsplit giant bitcode member after fused split; failing open"
        );
        cleanup_split_artifacts(temp_dir, member_idx, split_ways);
        return Ok(FusedSplitOutcome::FailOpenUnsplit);
    }

    Ok(FusedSplitOutcome::Succeeded(members))
}

/// Fail-open splits `bc_path` into `split_ways` ThinLTO bitcode files (`m{member_idx}_p0.bc ..`)
/// inside `temp_dir`. When `tools.fused_split_bin` is present, prefers the single-process
/// `shardc-bc-split` binary and falls back to the 3-tool pipeline on recoverable failures
/// (or fails open unsplit on module inline assembly, timeout, or budget overflow).
/// Otherwise, when `tools.libllvm_path` is present, runs an isolated
/// `shardc __internal-uniquify-bc` subprocess first to suffix `internal`/`private` definitions
/// with `unique_suffix` so `llvm-split -j={split_ways}` produces balanced slices without
/// cross-module duplicate-symbol collisions; otherwise passes `--preserve-locals` to `llvm-split`.
/// Followed by parallel `opt --thinlto-bc -passes=""`.
/// Returns `Ok(None)` immediately if `split_ways < 2`.
/// Honors `cancel` and bounded timeout (`GIANT_BITCODE_SPLIT_TIMEOUT_SECS`).
/// Uses `Stdio::null()` for stdin/stdout/stderr and reaps children with `kill() + wait()` on cancel/timeout.
/// Returns `Ok(Some(vec_of_members))` on success (having removed the unsplit `bc_path` and intermediate
/// raw split files), or `Ok(None)` on any tool failure/timeout (cleaning up all partial split files
/// and leaving `bc_path` intact so the caller keeps the unsplit member!).
/// Returns `Err(UnpackRlibsError::Fallback("DTLTO input staging cancelled"))` ONLY if `cancel` fired
/// (after cleaning up partial `split_uniq_*`, `split_raw_*`, and `m{member_idx}_p*.bc` files).
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn try_split_giant_bitcode_member(
    bc_path: &Path,
    temp_dir: &Path,
    member_idx: usize,
    unique_suffix: &str,
    tools: &crate::worker::clang::LlvmSplitTools,
    split_ways: usize,
    remaining_budget_bytes: u64,
    opt_pool: &Arc<OptPermitPool>,
    cancel: &AtomicBool,
) -> Result<Option<Vec<CachedRlibMember>>, UnpackRlibsError> {
    try_split_giant_bitcode_member_with_slot(
        bc_path,
        temp_dir,
        member_idx,
        unique_suffix,
        tools,
        split_ways,
        remaining_budget_bytes,
        opt_pool,
        cancel,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn try_split_giant_bitcode_member_with_slot(
    bc_path: &Path,
    temp_dir: &Path,
    member_idx: usize,
    unique_suffix: &str,
    tools: &crate::worker::clang::LlvmSplitTools,
    split_ways: usize,
    remaining_budget_bytes: u64,
    opt_pool: &Arc<OptPermitPool>,
    cancel: &AtomicBool,
    in_flight_slot: Option<&InFlightUnpackSlot>,
    stats: Option<&StageBreakdownStats>,
) -> Result<Option<Vec<CachedRlibMember>>, UnpackRlibsError> {
    if split_ways < 2 {
        return Ok(None);
    }
    if cancel.load(Ordering::Acquire) {
        return Err(UnpackRlibsError::Fallback(
            "DTLTO input staging cancelled".to_string(),
        ));
    }

    let deadline = Instant::now() + Duration::from_secs(GIANT_BITCODE_SPLIT_TIMEOUT_SECS);
    if let Some(ref fused_bin) = tools.fused_split_bin {
        let local_abort = AtomicBool::new(false);
        let Some(_fused_permit) = opt_pool.acquire(cancel, &local_abort, deadline) else {
            if cancel.load(Ordering::Acquire) {
                return Err(UnpackRlibsError::Fallback(
                    "DTLTO input staging cancelled".to_string(),
                ));
            }
            tracing::warn!(
                bc_path = %bc_path.display(),
                "timed out waiting for split permit before fused shardc-bc-split; failing open"
            );
            return Ok(None);
        };
        match try_run_fused_split_binary(
            fused_bin,
            bc_path,
            temp_dir,
            member_idx,
            unique_suffix,
            split_ways,
            remaining_budget_bytes,
            deadline,
            cancel,
            in_flight_slot,
        )? {
            FusedSplitOutcome::Succeeded(members) => {
                if let Some(s) = stats {
                    s.local_splits.fetch_add(1, Ordering::Relaxed);
                }
                return Ok(Some(members));
            }
            FusedSplitOutcome::FailOpenUnsplit => return Ok(None),
            FusedSplitOutcome::FallbackToThreeTool => {
                if let Some(s) = stats {
                    s.fused_fallbacks.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    let uniq_bc = temp_dir.join(format!("split_uniq_{member_idx}.bc"));
    let (split_input_path, use_preserve_locals) = if let Some(ref libllvm_path) = tools.libllvm_path
    {
        let self_exe = match std::env::current_exe() {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(
                    bc_path = %bc_path.display(),
                    error = %e,
                    "failed locating current_exe for bitcode uniquify; failing open"
                );
                cleanup_split_artifacts(temp_dir, member_idx, split_ways);
                return Ok(None);
            }
        };
        let mut uniq_child = match std::process::Command::new(&self_exe)
            .arg(INTERNAL_UNIQUIFY_BC_SUBCOMMAND)
            .arg(bc_path)
            .arg(&uniq_bc)
            .arg(unique_suffix)
            .arg(libllvm_path)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(
                    bc_path = %bc_path.display(),
                    error = %e,
                    "failed spawning __internal-uniquify-bc; failing open"
                );
                cleanup_split_artifacts(temp_dir, member_idx, split_ways);
                return Ok(None);
            }
        };
        match wait_split_child(&mut uniq_child, cancel, None, deadline, in_flight_slot) {
            SplitChildWaitOutcome::Exited(status) if status.success() => {
                if !fs::symlink_metadata(&uniq_bc)
                    .is_ok_and(|m| m.file_type().is_file() && m.len() > 0)
                {
                    tracing::warn!(
                        bc_path = %bc_path.display(),
                        "__internal-uniquify-bc produced missing or empty output; failing open"
                    );
                    cleanup_split_artifacts(temp_dir, member_idx, split_ways);
                    return Ok(None);
                }
                (uniq_bc.as_path(), false)
            }
            SplitChildWaitOutcome::Cancelled => {
                cleanup_split_artifacts(temp_dir, member_idx, split_ways);
                return Err(UnpackRlibsError::Fallback(
                    "DTLTO input staging cancelled".to_string(),
                ));
            }
            SplitChildWaitOutcome::Exited(status) => {
                tracing::warn!(
                    bc_path = %bc_path.display(),
                    exit_status = ?status.code(),
                    "__internal-uniquify-bc failed on giant bitcode member; failing open"
                );
                cleanup_split_artifacts(temp_dir, member_idx, split_ways);
                return Ok(None);
            }
            SplitChildWaitOutcome::TimedOut => {
                tracing::warn!(
                    bc_path = %bc_path.display(),
                    timeout_secs = GIANT_BITCODE_SPLIT_TIMEOUT_SECS,
                    "__internal-uniquify-bc timed out on giant bitcode member; failing open"
                );
                cleanup_split_artifacts(temp_dir, member_idx, split_ways);
                return Ok(None);
            }
            SplitChildWaitOutcome::Aborted => {
                cleanup_split_artifacts(temp_dir, member_idx, split_ways);
                return Ok(None);
            }
            SplitChildWaitOutcome::Error(e) => {
                tracing::warn!(
                    bc_path = %bc_path.display(),
                    error = %e,
                    "failed waiting on __internal-uniquify-bc; failing open"
                );
                cleanup_split_artifacts(temp_dir, member_idx, split_ways);
                return Ok(None);
            }
        }
    } else {
        (bc_path, true)
    };

    let raw_prefix = temp_dir.join(format!("split_raw_{member_idx}_"));
    let mut split_cmd = std::process::Command::new(&tools.llvm_split_bin);
    if use_preserve_locals {
        split_cmd.arg("--preserve-locals");
    }
    let mut split_child = match split_cmd
        .arg(format!("-j={split_ways}"))
        .arg("-o")
        .arg(&raw_prefix)
        .arg(split_input_path)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        Ok(child) => child,
        Err(e) => {
            tracing::warn!(
                bc_path = %bc_path.display(),
                llvm_split = %tools.llvm_split_bin.display(),
                error = %e,
                "failed spawning llvm-split for giant bitcode member; failing open"
            );
            cleanup_split_artifacts(temp_dir, member_idx, split_ways);
            return Ok(None);
        }
    };

    let split_wait = wait_split_child(&mut split_child, cancel, None, deadline, in_flight_slot);
    let _ = fs::remove_file(&uniq_bc);
    match split_wait {
        SplitChildWaitOutcome::Exited(status) if status.success() => {}
        SplitChildWaitOutcome::Cancelled => {
            cleanup_split_artifacts(temp_dir, member_idx, split_ways);
            return Err(UnpackRlibsError::Fallback(
                "DTLTO input staging cancelled".to_string(),
            ));
        }
        SplitChildWaitOutcome::Exited(status) => {
            tracing::warn!(
                bc_path = %bc_path.display(),
                exit_status = ?status.code(),
                "llvm-split failed on giant bitcode member; failing open"
            );
            cleanup_split_artifacts(temp_dir, member_idx, split_ways);
            return Ok(None);
        }
        SplitChildWaitOutcome::TimedOut => {
            tracing::warn!(
                bc_path = %bc_path.display(),
                timeout_secs = GIANT_BITCODE_SPLIT_TIMEOUT_SECS,
                "llvm-split timed out on giant bitcode member; failing open"
            );
            cleanup_split_artifacts(temp_dir, member_idx, split_ways);
            return Ok(None);
        }
        SplitChildWaitOutcome::Aborted => {
            cleanup_split_artifacts(temp_dir, member_idx, split_ways);
            return Ok(None);
        }
        SplitChildWaitOutcome::Error(e) => {
            tracing::warn!(
                bc_path = %bc_path.display(),
                error = %e,
                "failed waiting on llvm-split for giant bitcode member; failing open"
            );
            cleanup_split_artifacts(temp_dir, member_idx, split_ways);
            return Ok(None);
        }
    }

    for p in 0..split_ways {
        let raw_p = temp_dir.join(format!("split_raw_{member_idx}_{p}"));
        let ok = fs::symlink_metadata(&raw_p)
            .is_ok_and(|m| m.file_type().is_file() && m.len() > 0);
        if !ok {
            tracing::warn!(
                bc_path = %bc_path.display(),
                partition = p,
                raw_path = %raw_p.display(),
                "llvm-split produced missing or empty partition; failing open"
            );
            cleanup_split_artifacts(temp_dir, member_idx, split_ways);
            return Ok(None);
        }
    }

    let local_abort = AtomicBool::new(false);
    let slots: Vec<Mutex<Option<CachedRlibMember>>> =
        (0..split_ways).map(|_| Mutex::new(None)).collect();

    std::thread::scope(|s| {
        for p in 0..split_ways {
            let slot = &slots[p];
            let local_abort = &local_abort;
            s.spawn(move || {
                let _tid_guard = in_flight_slot.map(|slot| slot.register_current_thread());
                if cancel.load(Ordering::Acquire) || local_abort.load(Ordering::Acquire) {
                    return;
                }
                let Some(_opt_permit) = opt_pool.acquire(cancel, local_abort, deadline) else {
                    if !cancel.load(Ordering::Acquire) {
                        local_abort.store(true, Ordering::Release);
                    }
                    return;
                };
                if cancel.load(Ordering::Acquire) || local_abort.load(Ordering::Acquire) {
                    return;
                }
                let raw_p = temp_dir.join(format!("split_raw_{member_idx}_{p}"));
                let out_name = format!("m{member_idx}_p{p}.bc");
                let out_p = temp_dir.join(&out_name);
                let mut child = match std::process::Command::new(&tools.opt_bin)
                    .arg("--thinlto-bc")
                    .arg("-passes=")
                    .arg(&raw_p)
                    .arg("-o")
                    .arg(&out_p)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                {
                    Ok(c) => c,
                    Err(e) => {
                        tracing::warn!(
                            partition = p,
                            opt_bin = %tools.opt_bin.display(),
                            error = %e,
                            "failed spawning opt for giant bitcode split; failing open"
                        );
                        local_abort.store(true, Ordering::Release);
                        return;
                    }
                };

                match wait_split_child(&mut child, cancel, Some(local_abort), deadline, in_flight_slot) {
                    SplitChildWaitOutcome::Exited(status) if status.success() => {}
                    SplitChildWaitOutcome::Cancelled | SplitChildWaitOutcome::Aborted => {
                        return;
                    }
                    SplitChildWaitOutcome::Exited(status) => {
                        tracing::warn!(
                            partition = p,
                            exit_status = ?status.code(),
                            "opt --thinlto-bc failed on split partition; failing open"
                        );
                        local_abort.store(true, Ordering::Release);
                        return;
                    }
                    SplitChildWaitOutcome::TimedOut => {
                        tracing::warn!(
                            partition = p,
                            timeout_secs = GIANT_BITCODE_SPLIT_TIMEOUT_SECS,
                            "opt --thinlto-bc timed out on split partition; failing open"
                        );
                        local_abort.store(true, Ordering::Release);
                        return;
                    }
                    SplitChildWaitOutcome::Error(e) => {
                        tracing::warn!(
                            partition = p,
                            error = %e,
                            "failed waiting on opt for split partition; failing open"
                        );
                        local_abort.store(true, Ordering::Release);
                        return;
                    }
                }

                if let Some((digest, hashed_bytes)) =
                    verify_and_hash_split_bitcode(&out_p, false, cancel, local_abort)
                {
                    *slot.lock().unwrap_or_else(|e| e.into_inner()) =
                        Some(CachedRlibMember::Bitcode {
                            file_name: out_name,
                            digest,
                            size_bytes: hashed_bytes,
                        });
                }
            });
        }
    });

    cleanup_raw_splits(temp_dir, member_idx, split_ways);

    if cancel.load(Ordering::Acquire) {
        cleanup_split_artifacts(temp_dir, member_idx, split_ways);
        return Err(UnpackRlibsError::Fallback(
            "DTLTO input staging cancelled".to_string(),
        ));
    }

    if local_abort.load(Ordering::Acquire) {
        cleanup_split_artifacts(temp_dir, member_idx, split_ways);
        return Ok(None);
    }

    let mut members = Vec::with_capacity(split_ways);
    let mut total_split_bytes: u64 = 0;
    for slot in slots {
        let Some(member) = slot.lock().unwrap_or_else(|e| e.into_inner()).take() else {
            tracing::warn!(
                bc_path = %bc_path.display(),
                "missing split partition output; failing open"
            );
            cleanup_split_artifacts(temp_dir, member_idx, split_ways);
            return Ok(None);
        };
        let member_size = match &member {
            CachedRlibMember::Bitcode { size_bytes, .. }
            | CachedRlibMember::Native { size_bytes, .. } => *size_bytes,
        };
        let Some(next_total) = total_split_bytes.checked_add(member_size) else {
            cleanup_split_artifacts(temp_dir, member_idx, split_ways);
            return Ok(None);
        };
        total_split_bytes = next_total;
        members.push(member);
    }

    if total_split_bytes > remaining_budget_bytes {
        tracing::warn!(
            bc_path = %bc_path.display(),
            total_split_bytes,
            remaining_budget_bytes,
            "giant bitcode split outputs exceed remaining unpack budget; failing open"
        );
        cleanup_split_artifacts(temp_dir, member_idx, split_ways);
        return Ok(None);
    }

    if let Err(e) = fs::remove_file(bc_path) {
        tracing::warn!(
            bc_path = %bc_path.display(),
            error = %e,
            "failed removing unsplit giant bitcode member after split; failing open"
        );
        cleanup_split_artifacts(temp_dir, member_idx, split_ways);
        return Ok(None);
    }

    if let Some(s) = stats {
        s.local_splits.fetch_add(1, Ordering::Relaxed);
    }

    Ok(Some(members))
}

impl RlibUnpackCache {
    pub fn open(cas_dir: &Path, max_bytes: u64) -> anyhow::Result<Arc<Self>> {
        Self::open_with_grace(cas_dir, max_bytes, RLIB_UNPACK_PIN_GRACE)
    }

    pub(crate) fn open_with_grace(
        cas_dir: &Path,
        max_bytes: u64,
        pin_grace: Duration,
    ) -> anyhow::Result<Arc<Self>> {
        let root_dir = cas_dir.join("rlib_unpack");
        let tmp_dir = cas_dir.join("rlib_unpack_tmp");
        fs::create_dir_all(&root_dir)
            .with_context(|| format!("failed to create rlib_unpack dir {}", root_dir.display()))?;
        fs::create_dir_all(&tmp_dir).with_context(|| {
            format!("failed to create rlib_unpack_tmp dir {}", tmp_dir.display())
        })?;

        for entry in fs::read_dir(&tmp_dir).with_context(|| {
            format!("failed to read rlib_unpack_tmp dir {}", tmp_dir.display())
        })? {
            let entry = entry?;
            let path = entry.path();
            if entry.file_type()?.is_dir() {
                make_dirs_writable(&path);
                fs::remove_dir_all(&path).with_context(|| {
                    format!("failed to clean stale rlib_unpack_tmp dir {}", path.display())
                })?;
            } else {
                fs::remove_file(&path).with_context(|| {
                    format!(
                        "failed to clean stale rlib_unpack_tmp file {}",
                        path.display()
                    )
                })?;
            }
        }

        let mut found: Vec<(SystemTime, RlibUnpackCacheKey, u64)> = Vec::new();
        for entry_res in WalkDir::new(&root_dir)
            .min_depth(3)
            .max_depth(3)
            .follow_links(false)
        {
            let entry = entry_res.map_err(std::io::Error::other)?;
            if !entry.file_type().is_dir() {
                continue;
            }
            let Some(key) = Self::parse_cache_entry_path(&root_dir, entry.path()) else {
                make_dirs_writable(entry.path());
                let _ = fs::remove_dir_all(entry.path());
                continue;
            };
            let Some((_manifest, size_bytes)) =
                Self::load_and_validate_manifest(entry.path(), key.split_llvm_major > 0)
            else {
                make_dirs_writable(entry.path());
                let _ = fs::remove_dir_all(entry.path());
                continue;
            };
            let mtime = entry
                .metadata()
                .map_err(std::io::Error::other)?
                .modified()
                .unwrap_or(SystemTime::UNIX_EPOCH);
            found.push((mtime, key, size_bytes));
        }

        found.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.rlib_digest.cmp(&b.1.rlib_digest))
                .then_with(|| a.1.extract_embedded_llvmbc.cmp(&b.1.extract_embedded_llvmbc))
                .then_with(|| a.1.split_llvm_major.cmp(&b.1.split_llvm_major))
        });

        let now = Instant::now();
        let mut index = RlibUnpackCacheIndex::default();
        for (_mtime, key, size_bytes) in found {
            let seq = index.alloc_seq();
            index.total_bytes = index.total_bytes.saturating_add(size_bytes);
            index.entries.insert(
                key,
                RlibUnpackEntry {
                    size_bytes,
                    pin_count: 0,
                    grace_until: now,
                    last_used_seq: seq,
                },
            );
        }

        let stat_cache_path = cas_dir.join(RLIB_STAT_CACHE_FILE_NAME);
        let mut loaded_host_digests = HashMap::new();
        if let Ok(meta) = fs::symlink_metadata(&stat_cache_path)
            && meta.file_type().is_file()
            && meta.len() <= MAX_RLIB_STAT_CACHE_FILE_BYTES
            && let Ok(bytes) = fs::read(&stat_cache_path)
            && let Ok(persisted) = serde_json::from_slice::<PersistedRlibStatCache>(&bytes)
            && persisted.version == 1
        {
            for (path_str, entry) in persisted.entries {
                if loaded_host_digests.len() >= MAX_SYSROOT_DIGEST_CACHE_ENTRIES {
                    break;
                }
                if !path_str.is_empty() && CasStore::validate_digest(&entry.digest).is_ok() {
                    loaded_host_digests.insert(PathBuf::from(path_str), entry);
                }
            }
        }

        let opt_limit = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(4, 48);
        Ok(Arc::new(Self {
            inner: Mutex::new(index),
            in_flight: Mutex::new(HashMap::new()),
            root_dir,
            tmp_dir,
            max_bytes,
            pin_grace,
            opt_pool: Arc::new(OptPermitPool::new(opt_limit)),
            extract_pool: Arc::new(OptPermitPool::new(opt_limit)),
            host_file_digests: Mutex::new(loaded_host_digests),
            host_file_digests_dirty: AtomicBool::new(false),
            stat_cache_path,
        }))
    }

    fn entry_dir_path(&self, key: &RlibUnpackCacheKey) -> Result<PathBuf, UnpackRlibsError> {
        CasStore::validate_digest(&key.rlib_digest).map_err(|e| {
            UnpackRlibsError::Fallback(format!(
                "invalid rlib cache digest {:?}: {e}",
                key.rlib_digest
            ))
        })?;
        let ab = &key.rlib_digest[0..2];
        let cd = &key.rlib_digest[2..4];
        Ok(self.root_dir.join(ab).join(cd).join(key.dir_name()))
    }

    fn parse_cache_entry_path(root_dir: &Path, entry_path: &Path) -> Option<RlibUnpackCacheKey> {
        let rel = entry_path.strip_prefix(root_dir).ok()?;
        let mut components = rel.components();
        let ab = components.next()?.as_os_str().to_str()?;
        let cd = components.next()?.as_os_str().to_str()?;
        let leaf = components.next()?.as_os_str().to_str()?;
        if components.next().is_some() {
            return None;
        }
        let (digest, extract_embedded_llvmbc, split_llvm_major, split_uniquified) =
            if let Some(d) = leaf.strip_suffix("_e0") {
                (d, false, 0, false)
            } else if let Some(d) = leaf.strip_suffix("_e1") {
                (d, true, 0, false)
            } else if let Some((rest, uniq_flag)) = leaf
                .strip_suffix("_u0")
                .map(|r| (r, false))
                .or_else(|| leaf.strip_suffix("_u1").map(|r| (r, true)))
            {
                let Some((prefix, major_str)) = rest.rsplit_once("_s") else {
                    return None;
                };
                let (d, extract_emb) = if let Some(d) = prefix.strip_suffix("_e0") {
                    (d, false)
                } else if let Some(d) = prefix.strip_suffix("_e1") {
                    (d, true)
                } else {
                    return None;
                };
                let major: u32 = major_str.parse().ok()?;
                if major < crate::worker::clang::MIN_DTLTO_CLANG_MAJOR
                    || major_str != major.to_string()
                {
                    return None;
                }
                (d, extract_emb, major, uniq_flag)
            } else {
                return None;
            };
        CasStore::validate_digest(digest).ok()?;
        if ab != &digest[0..2] || cd != &digest[2..4] {
            return None;
        }
        Some(RlibUnpackCacheKey {
            rlib_digest: digest.to_string(),
            extract_embedded_llvmbc,
            split_llvm_major,
            split_uniquified,
        })
    }

    fn load_and_validate_manifest(
        entry_dir: &Path,
        is_split_entry: bool,
    ) -> Option<(CachedRlibManifest, u64)> {
        let dir_meta = fs::symlink_metadata(entry_dir).ok()?;
        if !dir_meta.file_type().is_dir() {
            return None;
        }
        let manifest_path = entry_dir.join("manifest.json");
        let manifest_meta = fs::symlink_metadata(&manifest_path).ok()?;
        if !manifest_meta.file_type().is_file() {
            return None;
        }
        let manifest_bytes = fs::read(&manifest_path).ok()?;
        let manifest: CachedRlibManifest = serde_json::from_slice(&manifest_bytes).ok()?;
        let expected_version = if is_split_entry {
            CACHED_RLIB_MANIFEST_VERSION_SPLIT
        } else {
            CACHED_RLIB_MANIFEST_VERSION_UNSPLIT
        };
        if manifest.version != expected_version {
            return None;
        }
        if !is_split_entry && !manifest.split_members.is_empty() {
            return None;
        }
        if manifest.pure_native && !manifest.members.is_empty() {
            return None;
        }
        if !manifest.pure_native
            && !manifest
                .members
                .iter()
                .any(|m| matches!(m, CachedRlibMember::Bitcode { .. }))
        {
            return None;
        }

        let mut total_bytes = manifest_bytes.len() as u64;
        let mut seen_files: HashSet<&str> = HashSet::with_capacity(manifest.members.len());
        let mut bitcode_members_by_name: HashMap<&str, (&str, u64)> = HashMap::new();
        for member in &manifest.members {
            let (file_name, digest, size_bytes, is_bitcode) = match member {
                CachedRlibMember::Bitcode {
                    file_name,
                    digest,
                    size_bytes,
                } => (file_name.as_str(), digest.as_str(), *size_bytes, true),
                CachedRlibMember::Native {
                    file_name,
                    digest,
                    size_bytes,
                } => (file_name.as_str(), digest.as_str(), *size_bytes, false),
            };
            if !is_valid_cached_member_file_name(file_name) || !seen_files.insert(file_name) {
                return None;
            }
            CasStore::validate_digest(digest).ok()?;
            let member_meta = fs::symlink_metadata(entry_dir.join(file_name)).ok()?;
            if !member_meta.file_type().is_file() || member_meta.len() != size_bytes {
                return None;
            }
            total_bytes = total_bytes.checked_add(size_bytes)?;
            if is_bitcode {
                bitcode_members_by_name.insert(file_name, (digest, size_bytes));
            }
        }

        if !manifest.split_members.is_empty() {
            if manifest.pure_native {
                return None;
            }
            let mut seen_split_member_idxs: HashSet<u32> =
                HashSet::with_capacity(manifest.split_members.len());
            for sm in &manifest.split_members {
                if !seen_split_member_idxs.insert(sm.member_idx)
                    || sm.orig_bitcode_size == 0
                    || sm.slices.is_empty()
                {
                    return None;
                }
                for (p, s) in sm.slices.iter().enumerate() {
                    if s.file_name != format!("m{}_p{p}.bc", sm.member_idx)
                        || !is_valid_cached_member_file_name(&s.file_name)
                        || s.raw_size == 0
                        || CasStore::validate_digest(&s.digest).is_err()
                    {
                        return None;
                    }
                    if bitcode_members_by_name.get(s.file_name.as_str())
                        != Some(&(s.digest.as_str(), s.raw_size))
                    {
                        return None;
                    }
                }
            }
        }

        Some((manifest, total_bytes))
    }

    fn cleanup_trash_dirs(trash_dirs: Vec<PathBuf>) {
        for trash_dir in trash_dirs {
            if fs::symlink_metadata(&trash_dir).is_ok_and(|m| !m.file_type().is_dir()) {
                let _ = fs::remove_file(&trash_dir);
            } else {
                make_dirs_writable(&trash_dir);
                let _ = fs::remove_dir_all(&trash_dir);
            }
        }
    }

    fn evict_locked(
        &self,
        inner: &mut RlibUnpackCacheIndex,
        skip_key: Option<&RlibUnpackCacheKey>,
    ) -> Vec<PathBuf> {
        if inner.total_bytes <= self.max_bytes {
            return Vec::new();
        }

        let now = Instant::now();
        let mut candidates: Vec<(u64, RlibUnpackCacheKey, u64)> = inner
            .entries
            .iter()
            .filter(|(key, entry)| {
                skip_key != Some(*key) && entry.pin_count == 0 && entry.grace_until <= now
            })
            .map(|(key, entry)| (entry.last_used_seq, key.clone(), entry.size_bytes))
            .collect();

        candidates.sort_by_key(|(seq, _, _)| *seq);

        let mut trash_dirs = Vec::new();
        for (_seq, victim_key, victim_size) in candidates {
            if inner.total_bytes <= self.max_bytes {
                break;
            }
            if inner.entries.remove(&victim_key).is_some() {
                inner.total_bytes = inner.total_bytes.saturating_sub(victim_size);
                if let Ok(victim_final_dir) = self.entry_dir_path(&victim_key) {
                    let _ = fs::set_permissions(
                        &victim_final_dir,
                        fs::Permissions::from_mode(0o700),
                    );
                    let trash_dir = self.tmp_dir.join(format!("evict-{}", Uuid::new_v4()));
                    if fs::rename(&victim_final_dir, &trash_dir).is_ok() {
                        trash_dirs.push(trash_dir);
                    }
                }
            }
        }

        trash_dirs
    }

    /// Computes or returns cached BLAKE3 digest for an immutable host `.rlib` file (opening
    /// with `O_NONBLOCK`, checking `file.metadata().is_file()` via `fstat`, and streaming in
    /// 64 KiB chunks while checking `cancel`). When `memoize` is `true` (persistent
    /// `rustc_sysroot` / client `.rlib` files), memoizes `(dev, ino, ctime, mtime, len) -> blake3_digest`
    /// (clearing the map if it exceeds `MAX_SYSROOT_DIGEST_CACHE_ENTRIES`); when `false`
    /// (ephemeral per-job `job_dir` TreeBundle files), hashes without polluting the persistent
    /// sysroot map.
    pub fn resolve_immutable_rlib_digest(
        &self,
        host_path: &Path,
        memoize: bool,
        cancel: &AtomicBool,
    ) -> Result<String, UnpackRlibsError> {
        if cancel.load(Ordering::Acquire) {
            return Err(UnpackRlibsError::Fallback(
                "DTLTO input staging cancelled".to_string(),
            ));
        }

        let (mut file, meta) = open_nonblocking_regular_file(host_path)?;
        let stat_snapshot = if memoize {
            Some((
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
        let lookup_path = if memoize {
            Some(fs::canonicalize(host_path).unwrap_or_else(|_| host_path.to_path_buf()))
        } else {
            None
        };

        if let (
            Some(canon_path),
            Some((dev, ino, ctime_sec, ctime_nsec, mtime_sec, mtime_nsec, len)),
        ) = (&lookup_path, stat_snapshot)
            && let Ok(map) = self.host_file_digests.lock()
            && let Some(cached) = map.get(canon_path)
            && cached.dev == dev
            && cached.ino == ino
            && cached.ctime_sec == ctime_sec
            && cached.ctime_nsec == ctime_nsec
            && cached.mtime_sec == mtime_sec
            && cached.mtime_nsec == mtime_nsec
            && cached.len == len
        {
            return Ok(cached.digest.clone());
        }

        let mut hasher = blake3::Hasher::new();
        let mut buf = [0u8; STREAM_CHUNK_BYTES];
        loop {
            if cancel.load(Ordering::Acquire) {
                return Err(UnpackRlibsError::Fallback(
                    "DTLTO input staging cancelled".to_string(),
                ));
            }
            match file.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    hasher.update(&buf[..n]);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    return Err(UnpackRlibsError::Fallback(format!(
                        "failed reading host .rlib {}: {e}",
                        host_path.display()
                    )));
                }
            }
        }

        let digest = hasher.finalize().to_hex().to_string();
        if let (
            Some(canon_path),
            Some((dev, ino, ctime_sec, ctime_nsec, mtime_sec, mtime_nsec, len)),
        ) = (lookup_path, stat_snapshot)
            && let Ok(mut map) = self.host_file_digests.lock()
        {
            if map.len() >= MAX_SYSROOT_DIGEST_CACHE_ENTRIES && !map.contains_key(&canon_path) {
                map.clear();
            }
            map.insert(
                canon_path,
                HostRlibStatEntry {
                    dev,
                    ino,
                    ctime_sec,
                    ctime_nsec,
                    mtime_sec,
                    mtime_nsec,
                    len,
                    digest: digest.clone(),
                },
            );
            self.host_file_digests_dirty.store(true, Ordering::Release);
        }

        Ok(digest)
    }

    pub fn flush_host_file_digests(&self) {
        if !self.host_file_digests_dirty.swap(false, Ordering::AcqRel) {
            return;
        }
        let entries: HashMap<String, HostRlibStatEntry> = {
            let Ok(map) = self.host_file_digests.lock() else {
                return;
            };
            map.iter()
                .filter_map(|(path, entry)| path.to_str().map(|s| (s.to_string(), entry.clone())))
                .collect()
        };
        let payload = PersistedRlibStatCache {
            version: 1,
            entries,
        };
        let Ok(bytes) = serde_json::to_vec(&payload) else {
            return;
        };
        let tmp_path = self
            .tmp_dir
            .join(format!("stat-cache-{}.tmp", Uuid::new_v4()));
        let mut tmp_guard = TempFileGuard::new(tmp_path.clone());
        let Ok(mut file) = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
        else {
            return;
        };
        if file.write_all(&bytes).is_err() || file.flush().is_err() {
            return;
        }
        drop(file);
        if fs::rename(&tmp_path, &self.stat_cache_path).is_ok() {
            tmp_guard.disarm();
        }
    }

    /// Looks up `(rlib_digest, extract_embedded_llvmbc)` in cache (validating `key.rlib_digest`
    /// via `CasStore::validate_digest` first). On hit, pins the entry, validates on-disk
    /// `manifest.json` + member files (evicting/returning `None` if corrupt), updates LRU
    /// recency, and returns `(entry_dir, manifest, pin_guard)`.
    pub fn get_and_pin(
        self: &Arc<Self>,
        key: &RlibUnpackCacheKey,
    ) -> Result<Option<(PathBuf, CachedRlibManifest, RlibUnpackPinGuard)>, UnpackRlibsError> {
        let final_dir = self.entry_dir_path(key)?;
        let mut trash_dirs = Vec::new();
        let result = {
            let mut inner = self
                .inner
                .lock()
                .expect("rlib unpack cache mutex poisoned");
            if inner.entries.contains_key(key) {
                if let Some((manifest, _)) =
                    Self::load_and_validate_manifest(&final_dir, key.split_llvm_major > 0)
                {
                    let now = Instant::now();
                    let seq = inner.alloc_seq();
                    if let Some(entry) = inner.entries.get_mut(key) {
                        entry.pin_count += 1;
                        entry.grace_until = entry.grace_until.max(now + self.pin_grace);
                        entry.last_used_seq = seq;
                    }
                    Some((
                        final_dir,
                        manifest,
                        RlibUnpackPinGuard {
                            cache: Arc::clone(self),
                            key: key.clone(),
                        },
                    ))
                } else {
                    if let Some(removed) = inner.entries.remove(key) {
                        inner.total_bytes = inner.total_bytes.saturating_sub(removed.size_bytes);
                    }
                    if fs::symlink_metadata(&final_dir).is_ok() {
                        if fs::symlink_metadata(&final_dir).is_ok_and(|m| m.file_type().is_dir()) {
                            let _ = fs::set_permissions(
                                &final_dir,
                                fs::Permissions::from_mode(0o700),
                            );
                        }
                        let trash_dir = self.tmp_dir.join(format!("evict-{}", Uuid::new_v4()));
                        if fs::rename(&final_dir, &trash_dir).is_ok() {
                            trash_dirs.push(trash_dir);
                        }
                    }
                    None
                }
            } else {
                None
            }
        };
        Self::cleanup_trash_dirs(trash_dirs);
        Ok(result)
    }

    /// Increments `pin_count` for an already-pinned entry without touching disk.
    pub(crate) fn clone_pin(self: &Arc<Self>, pin: &RlibUnpackPinGuard) -> RlibUnpackPinGuard {
        let mut inner = self
            .inner
            .lock()
            .expect("rlib unpack cache mutex poisoned");
        if let Some(entry) = inner.entries.get_mut(&pin.key) {
            entry.pin_count += 1;
            entry.grace_until = entry.grace_until.max(Instant::now() + self.pin_grace);
        }
        RlibUnpackPinGuard {
            cache: Arc::clone(self),
            key: pin.key.clone(),
        }
    }

    fn acquire_in_flight_or_wait(
        &self,
        key: &RlibUnpackCacheKey,
        cancel: &AtomicBool,
        is_foreground: bool,
        stats: Option<&StageBreakdownStats>,
    ) -> Result<Option<InFlightLeaderGuard<'_>>, UnpackRlibsError> {
        if cancel.load(Ordering::Acquire) {
            return Err(UnpackRlibsError::Fallback(
                "DTLTO input staging cancelled".to_string(),
            ));
        }
        let wait_slot = {
            let mut map = self.in_flight.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = map.get(key) {
                Arc::clone(existing)
            } else {
                let slot = Arc::new(InFlightUnpackSlot::new(!is_foreground));
                map.insert(key.clone(), Arc::clone(&slot));
                return Ok(Some(InFlightLeaderGuard {
                    cache: self,
                    key: key.clone(),
                    slot,
                }));
            }
        };
        let _wait_timer = InFlightWaitTimer::start(stats);
        if is_foreground {
            wait_slot.request_foreground_boost();
        }
        let mut done = wait_slot.done.lock().unwrap_or_else(|e| e.into_inner());
        while !*done {
            if cancel.load(Ordering::Acquire) {
                return Err(UnpackRlibsError::Fallback(
                    "DTLTO input staging cancelled".to_string(),
                ));
            }
            let (guard, _) = wait_slot
                .cvar
                .wait_timeout(done, Duration::from_millis(SINGLEFLIGHT_WAIT_POLL_MS))
                .unwrap_or_else(|e| e.into_inner());
            done = guard;
        }
        Ok(None)
    }

    /// Waits for an already in-flight unpack of `key` to finish without inserting a new slot.
    /// Returns `Ok(true)` if an in-flight slot was observed and awaited, `Ok(false)` if none existed.
    fn wait_if_in_flight(
        &self,
        key: &RlibUnpackCacheKey,
        cancel: &AtomicBool,
        is_foreground: bool,
        stats: Option<&StageBreakdownStats>,
    ) -> Result<bool, UnpackRlibsError> {
        if cancel.load(Ordering::Acquire) {
            return Err(UnpackRlibsError::Fallback(
                "DTLTO input staging cancelled".to_string(),
            ));
        }
        let wait_slot = {
            let map = self.in_flight.lock().unwrap_or_else(|e| e.into_inner());
            map.get(key).cloned()
        };
        let Some(wait_slot) = wait_slot else {
            return Ok(false);
        };
        let _wait_timer = InFlightWaitTimer::start(stats);
        if is_foreground {
            wait_slot.request_foreground_boost();
        }
        let mut done = wait_slot.done.lock().unwrap_or_else(|e| e.into_inner());
        while !*done {
            if cancel.load(Ordering::Acquire) {
                return Err(UnpackRlibsError::Fallback(
                    "DTLTO input staging cancelled".to_string(),
                ));
            }
            let (guard, _) = wait_slot
                .cvar
                .wait_timeout(done, Duration::from_millis(SINGLEFLIGHT_WAIT_POLL_MS))
                .unwrap_or_else(|e| e.into_inner());
            done = guard;
        }
        Ok(true)
    }

    /// Returns a pinned cache entry for `key`, unpacking `rlib_host_path` on miss using
    /// `WorkerTreeCache`'s race-free locking protocol (holding `self.inner` across re-check,
    /// orphan trash move, `0o700 -> rename -> 0o555`, index insertion with `pin_count: 1`,
    /// and victim `0o700 -> rename` into `tmp_dir/evict-*`, deleting trash dirs outside mutex).
    pub fn get_or_unpack_and_pin(
        self: &Arc<Self>,
        rlib_host_path: &Path,
        key: &RlibUnpackCacheKey,
        max_rlib_extract_bytes: u64,
        cancel: &AtomicBool,
    ) -> Result<(PathBuf, CachedRlibManifest, RlibUnpackPinGuard, bool), UnpackRlibsError> {
        self.get_or_unpack_and_pin_inner(
            rlib_host_path,
            key,
            max_rlib_extract_bytes,
            None,
            GIANT_BITCODE_SPLIT_THRESHOLD_BYTES,
            None,
            None,
            cancel,
        )
    }

    pub fn get_or_unpack_and_pin_with_split(
        self: &Arc<Self>,
        rlib_host_path: &Path,
        key: &RlibUnpackCacheKey,
        max_rlib_extract_bytes: u64,
        split_tools: Option<&crate::worker::clang::LlvmSplitTools>,
        cancel: &AtomicBool,
    ) -> Result<(PathBuf, CachedRlibManifest, RlibUnpackPinGuard, bool), UnpackRlibsError> {
        self.get_or_unpack_and_pin_inner(
            rlib_host_path,
            key,
            max_rlib_extract_bytes,
            split_tools,
            GIANT_BITCODE_SPLIT_THRESHOLD_BYTES,
            None,
            None,
            cancel,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn get_or_unpack_and_pin_with_split_and_remote(
        self: &Arc<Self>,
        rlib_host_path: &Path,
        key: &RlibUnpackCacheKey,
        max_rlib_extract_bytes: u64,
        split_tools: Option<&crate::worker::clang::LlvmSplitTools>,
        remote_fetcher: Option<&dyn RlibSplitRemoteFetcher>,
        split_publisher: Option<&Arc<dyn RlibSplitPublisher>>,
        cancel: &AtomicBool,
    ) -> Result<(PathBuf, CachedRlibManifest, RlibUnpackPinGuard, bool), UnpackRlibsError> {
        self.get_or_unpack_and_pin_inner(
            rlib_host_path,
            key,
            max_rlib_extract_bytes,
            split_tools,
            GIANT_BITCODE_SPLIT_THRESHOLD_BYTES,
            remote_fetcher,
            split_publisher,
            cancel,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn get_or_unpack_and_pin_with_split_and_remote_stats(
        self: &Arc<Self>,
        rlib_host_path: &Path,
        key: &RlibUnpackCacheKey,
        max_rlib_extract_bytes: u64,
        split_tools: Option<&crate::worker::clang::LlvmSplitTools>,
        remote_fetcher: Option<&dyn RlibSplitRemoteFetcher>,
        split_publisher: Option<&Arc<dyn RlibSplitPublisher>>,
        cancel: &AtomicBool,
        stats: Option<&StageBreakdownStats>,
    ) -> Result<(PathBuf, CachedRlibManifest, RlibUnpackPinGuard, bool), UnpackRlibsError> {
        self.get_or_unpack_and_pin_inner_with_priority(
            rlib_host_path,
            key,
            max_rlib_extract_bytes,
            split_tools,
            GIANT_BITCODE_SPLIT_THRESHOLD_BYTES,
            remote_fetcher,
            split_publisher,
            cancel,
            true,
            stats,
        )
    }

    /// Internal seam allowing unit tests to exercise splitting with a small threshold (e.g. 16 bytes)
    /// without allocating a 48 MiB `.rlib` fixture.
    #[allow(clippy::too_many_arguments)]
    fn get_or_unpack_and_pin_inner(
        self: &Arc<Self>,
        rlib_host_path: &Path,
        key: &RlibUnpackCacheKey,
        max_rlib_extract_bytes: u64,
        split_tools: Option<&crate::worker::clang::LlvmSplitTools>,
        split_threshold_bytes: u64,
        remote_fetcher: Option<&dyn RlibSplitRemoteFetcher>,
        split_publisher: Option<&Arc<dyn RlibSplitPublisher>>,
        cancel: &AtomicBool,
    ) -> Result<(PathBuf, CachedRlibManifest, RlibUnpackPinGuard, bool), UnpackRlibsError> {
        self.get_or_unpack_and_pin_inner_with_priority(
            rlib_host_path,
            key,
            max_rlib_extract_bytes,
            split_tools,
            split_threshold_bytes,
            remote_fetcher,
            split_publisher,
            cancel,
            true,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn get_or_unpack_and_pin_inner_with_priority(
        self: &Arc<Self>,
        rlib_host_path: &Path,
        key: &RlibUnpackCacheKey,
        max_rlib_extract_bytes: u64,
        split_tools: Option<&crate::worker::clang::LlvmSplitTools>,
        split_threshold_bytes: u64,
        remote_fetcher: Option<&dyn RlibSplitRemoteFetcher>,
        split_publisher: Option<&Arc<dyn RlibSplitPublisher>>,
        cancel: &AtomicBool,
        is_foreground: bool,
        stats: Option<&StageBreakdownStats>,
    ) -> Result<(PathBuf, CachedRlibManifest, RlibUnpackPinGuard, bool), UnpackRlibsError> {
        let rlib_started = Instant::now();
        let res = self.get_or_unpack_and_pin_inner_with_priority_impl(
            rlib_host_path,
            key,
            max_rlib_extract_bytes,
            split_tools,
            split_threshold_bytes,
            remote_fetcher,
            split_publisher,
            cancel,
            is_foreground,
            stats,
        );
        if let Ok((_, ref manifest, _, _)) = res
            && let Some(s) = stats
        {
            let elapsed_ms = u64::try_from(rlib_started.elapsed().as_millis()).unwrap_or(u64::MAX);
            let max_ways = manifest
                .split_members
                .iter()
                .map(|m| m.slices.len())
                .max()
                .unwrap_or(0);
            s.record_rlib_timing(rlib_host_path, elapsed_ms, max_ways);
        }
        res
    }

    #[allow(clippy::too_many_arguments)]
    fn get_or_unpack_and_pin_inner_with_priority_impl(
        self: &Arc<Self>,
        rlib_host_path: &Path,
        key: &RlibUnpackCacheKey,
        max_rlib_extract_bytes: u64,
        split_tools: Option<&crate::worker::clang::LlvmSplitTools>,
        split_threshold_bytes: u64,
        remote_fetcher: Option<&dyn RlibSplitRemoteFetcher>,
        split_publisher: Option<&Arc<dyn RlibSplitPublisher>>,
        cancel: &AtomicBool,
        is_foreground: bool,
        stats: Option<&StageBreakdownStats>,
    ) -> Result<(PathBuf, CachedRlibManifest, RlibUnpackPinGuard, bool), UnpackRlibsError> {
        if cancel.load(Ordering::Acquire) {
            return Err(UnpackRlibsError::Fallback(
                "DTLTO input staging cancelled".to_string(),
            ));
        }

        let final_dir = self.entry_dir_path(key)?;
        let leader_guard = loop {
            if cancel.load(Ordering::Acquire) {
                return Err(UnpackRlibsError::Fallback(
                    "DTLTO input staging cancelled".to_string(),
                ));
            }
            if let Some((dir, manifest, pin)) = self.get_and_pin(key)? {
                return Ok((dir, manifest, pin, true));
            }
            match self.acquire_in_flight_or_wait(key, cancel, is_foreground, stats)? {
                Some(guard) => {
                    if let Some((dir, manifest, pin)) = self.get_and_pin(key)? {
                        return Ok((dir, manifest, pin, true));
                    }
                    break guard;
                }
                None => continue,
            }
        };

        let (mut file, meta) = open_nonblocking_regular_file(rlib_host_path)?;
        let total_len = meta.len();

        let (bitcode_members, cached_members) = scan_rlib_members_for_unpack(
            &mut file,
            total_len,
            key.extract_embedded_llvmbc,
            Some(cancel),
        )?;
        let has_embedded_llvmbc = cached_members
            .iter()
            .any(|(kind, _, _)| matches!(kind, RlibMemberKind::EmbeddedLlvmbc { .. }));

        // Local cache reuse + strictly unidirectional single-flight coalescing (`_e1 -> _e0` only):
        // pure-bitcode `.rlib`s produce identical unpacked members regardless of `extract_embedded_llvmbc`.
        if bitcode_members > 0 && !has_embedded_llvmbc && key.extract_embedded_llvmbc {
            let raw_only_key = RlibUnpackCacheKey {
                extract_embedded_llvmbc: false,
                ..key.clone()
            };
            if let Some((dir, manifest, pin)) = self.get_and_pin(&raw_only_key)?
                && !manifest.has_embedded_llvmbc
            {
                drop(leader_guard);
                return Ok((dir, manifest, pin, true));
            }
            let _ = self.wait_if_in_flight(&raw_only_key, cancel, is_foreground, stats)?;
            if let Some((dir, manifest, pin)) = self.get_and_pin(&raw_only_key)?
                && !manifest.has_embedded_llvmbc
            {
                drop(leader_guard);
                return Ok((dir, manifest, pin, true));
            }
        } else if bitcode_members > 0 && !has_embedded_llvmbc && !key.extract_embedded_llvmbc {
            // Strictly non-blocking check ONLY (never wait on `emb_key`, preventing AB-BA deadlock).
            let emb_key = RlibUnpackCacheKey {
                extract_embedded_llvmbc: true,
                ..key.clone()
            };
            if let Some((dir, manifest, pin)) = self.get_and_pin(&emb_key)?
                && !manifest.has_embedded_llvmbc
            {
                drop(leader_guard);
                return Ok((dir, manifest, pin, true));
            }
        }

        let temp_dir = self.tmp_dir.join(format!("unpack-{}", Uuid::new_v4()));
        {
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(&temp_dir).map_err(|e| {
                UnpackRlibsError::Fallback(format!(
                    "failed creating rlib unpack temp dir {}: {e}",
                    temp_dir.display()
                ))
            })?;
        }
        let mut tmp_guard = TempDirGuard::new(temp_dir.clone());

        let has_giant_bitcode = cached_members.iter().any(|(kind, _, payload_len)| match kind {
            RlibMemberKind::RawBitcode => *payload_len >= split_threshold_bytes,
            RlibMemberKind::EmbeddedLlvmbc { len, .. } => *len >= split_threshold_bytes,
            RlibMemberKind::NativeElf => false,
        });
        let mut remote_covered: HashMap<usize, (u64, Vec<CachedRlibMember>, CachedRlibSplitMember)> =
            HashMap::new();
        let mut should_publish_on_miss = false;

        let effective_split_tools = split_tools.filter(|_| key.split_llvm_major > 0);
        let remote_split_key = RlibUnpackCacheKey {
            extract_embedded_llvmbc: has_embedded_llvmbc,
            ..key.clone()
        };

        if bitcode_members > 0
            && effective_split_tools.is_some()
            && has_giant_bitcode
            && let Some(fetcher) = remote_fetcher
        {
            match fetcher.lookup_split_manifest(&remote_split_key, cancel) {
                RemoteRlibSplitLookup::Cancelled => {
                    return Err(UnpackRlibsError::Fallback(
                        "DTLTO input staging cancelled".to_string(),
                    ));
                }
                RemoteRlibSplitLookup::Miss { grant_recorded } => {
                    should_publish_on_miss = grant_recorded;
                }
                RemoteRlibSplitLookup::Hit(hit) => {
                    match validate_remote_split_hit(&hit, &cached_members, max_rlib_extract_bytes) {
                        Err(reason) => {
                            tracing::warn!(
                                rlib_digest = %key.rlib_digest,
                                error = %reason,
                                "invalid remote rlib split hit; failing open to local split"
                            );
                        }
                        Ok((validated, needed_downloads)) => {
                            let dl_dir = temp_dir.join("remote_dl");
                            let dl_dir_created = {
                                let mut builder = fs::DirBuilder::new();
                                #[cfg(unix)]
                                {
                                    use std::os::unix::fs::DirBuilderExt;
                                    builder.mode(0o700);
                                }
                                builder.create(&dl_dir)
                            };
                            match dl_dir_created {
                                Err(e) => {
                                    tracing::warn!(
                                        rlib_digest = %key.rlib_digest,
                                        error = %e,
                                        "failed creating remote split download dir; failing open to local split"
                                    );
                                }
                                Ok(()) => {
                                    let dl_guard = TempDirGuard::new(dl_dir.clone());
                                    match fetcher.download_split_slices(
                                        &needed_downloads,
                                        &dl_dir,
                                        cancel,
                                    ) {
                                        Err(true) => {
                                            return Err(UnpackRlibsError::Fallback(
                                                "DTLTO input staging cancelled".to_string(),
                                            ));
                                        }
                                        Err(false) => {
                                            tracing::warn!(
                                                rlib_digest = %key.rlib_digest,
                                                "remote rlib split slice download failed; failing open to local split"
                                            );
                                        }
                                        Ok(mut downloaded_by_digest) => {
                                            let all_present = validated.unique_slices.iter().all(|s| {
                                                downloaded_by_digest.get(&s.digest).is_some_and(|p| {
                                                    p.parent() == Some(dl_dir.as_path())
                                                        && fs::symlink_metadata(p).is_ok_and(|m| {
                                                            m.file_type().is_file()
                                                                && m.len() == s.raw_size
                                                        })
                                                })
                                            });
                                            if !all_present {
                                                tracing::warn!(
                                                    rlib_digest = %key.rlib_digest,
                                                    "downloaded remote rlib split slices failed local verification; failing open to local split"
                                                );
                                            } else {
                                                let mut ref_counts: HashMap<&str, usize> =
                                                    HashMap::new();
                                                for m in &hit.manifest.members {
                                                    for s in &m.slices {
                                                        *ref_counts
                                                            .entry(s.digest.as_str())
                                                            .or_insert(0) += 1;
                                                    }
                                                }
                                                let mut placed_files: Vec<PathBuf> = Vec::new();
                                                let mut placement_err: Option<std::io::Error> =
                                                    None;
                                                'place: for m in &hit.manifest.members {
                                                    for s in &m.slices {
                                                        let rem = ref_counts
                                                            .get_mut(s.digest.as_str())
                                                            .expect("ref count initialized");
                                                        *rem -= 1;
                                                        let dst = temp_dir.join(&s.file_name);
                                                        let res = if *rem > 0 {
                                                            let src = downloaded_by_digest
                                                                .get(&s.digest)
                                                                .expect("verified present");
                                                            fs::hard_link(src, &dst)
                                                        } else {
                                                            let src = downloaded_by_digest
                                                                .remove(&s.digest)
                                                                .expect("verified present");
                                                            fs::rename(&src, &dst)
                                                        };
                                                        if let Err(e) = res {
                                                            placement_err = Some(e);
                                                            break 'place;
                                                        }
                                                        placed_files.push(dst);
                                                    }
                                                }
                                                if let Some(e) = placement_err {
                                                    for p in placed_files {
                                                        let _ = fs::remove_file(p);
                                                    }
                                                    tracing::warn!(
                                                        rlib_digest = %key.rlib_digest,
                                                        error = %e,
                                                        "failed placing remote rlib split slices; failing open to local split"
                                                    );
                                                } else {
                                                    for m in &hit.manifest.members {
                                                        let slice_total_bytes: u64 = m
                                                            .slices
                                                            .iter()
                                                            .map(|s| s.raw_size)
                                                            .sum();
                                                        let remote_members = m
                                                            .slices
                                                            .iter()
                                                            .map(|s| CachedRlibMember::Bitcode {
                                                                file_name: s.file_name.clone(),
                                                                digest: s.digest.clone(),
                                                                size_bytes: s.raw_size,
                                                            })
                                                            .collect();
                                                        let remote_split_meta =
                                                            CachedRlibSplitMember {
                                                                member_idx: m.member_idx,
                                                                orig_bitcode_size: m
                                                                    .orig_bitcode_size,
                                                                slices: m
                                                                    .slices
                                                                    .iter()
                                                                    .map(|s| CachedRlibSplitSlice {
                                                                        file_name: s
                                                                            .file_name
                                                                            .clone(),
                                                                        digest: s.digest.clone(),
                                                                        raw_size: s.raw_size,
                                                                    })
                                                                    .collect(),
                                                            };
                                                        remote_covered.insert(
                                                            m.member_idx as usize,
                                                            (
                                                                slice_total_bytes,
                                                                remote_members,
                                                                remote_split_meta,
                                                            ),
                                                        );
                                                    }
                                                    if !remote_covered.is_empty()
                                                        && let Some(s) = stats
                                                    {
                                                        s.s3_split_hits
                                                            .fetch_add(1, Ordering::Relaxed);
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    drop(dl_guard);
                                }
                            }
                        }
                    }
                }
            }
        }

        let manifest_version = if key.split_llvm_major > 0 {
            CACHED_RLIB_MANIFEST_VERSION_SPLIT
        } else {
            CACHED_RLIB_MANIFEST_VERSION_UNSPLIT
        };
        let mut extracted_bytes: u64 = 0;
        let manifest = if bitcode_members == 0 {
            CachedRlibManifest {
                version: manifest_version,
                pure_native: true,
                split_uniquified: key.split_uniquified,
                has_embedded_llvmbc: false,
                members: Vec::new(),
                split_members: Vec::new(),
            }
        } else {
            enum ExtractedMemberPayload {
                Local {
                    dst: PathBuf,
                    member: CachedRlibMember,
                    written_bytes: u64,
                    eligible_for_split: bool,
                },
                RemoteSplit {
                    members: Vec<CachedRlibMember>,
                    split_meta: CachedRlibSplitMember,
                },
            }
            struct ExtractedEntry {
                member_idx: usize,
                payload: ExtractedMemberPayload,
            }
            struct LocalExtractJob {
                member_idx: usize,
                is_bitcode: bool,
                src_offset: u64,
                src_len: u64,
            }
            let member_count = cached_members.len();
            let mut entries_slots: Vec<Option<ExtractedEntry>> =
                (0..member_count).map(|_| None).collect();
            let mut planned_bytes: u64 = 0;
            let mut remote_bytes: u64 = 0;
            let mut local_jobs: Vec<LocalExtractJob> = Vec::new();
            for (cur_member_idx, (kind, payload_offset, payload_len)) in
                cached_members.into_iter().enumerate()
            {
                if cancel.load(Ordering::Acquire) {
                    return Err(UnpackRlibsError::Fallback(
                        "DTLTO input staging cancelled".to_string(),
                    ));
                }
                if let Some((slice_total_bytes, remote_members, remote_split_meta)) =
                    remote_covered.remove(&cur_member_idx)
                {
                    planned_bytes = planned_bytes
                        .checked_add(slice_total_bytes)
                        .ok_or_else(|| {
                            UnpackRlibsError::Fallback("rlib unpack byte overflow".to_string())
                        })?;
                    if planned_bytes > max_rlib_extract_bytes {
                        return Err(UnpackRlibsError::Fallback(format!(
                            "DTLTO staged bytes exceeded cap ({planned_bytes} > {max_rlib_extract_bytes})"
                        )));
                    }
                    remote_bytes = remote_bytes
                        .checked_add(slice_total_bytes)
                        .ok_or_else(|| {
                            UnpackRlibsError::Fallback("rlib unpack byte overflow".to_string())
                        })?;
                    entries_slots[cur_member_idx] = Some(ExtractedEntry {
                        member_idx: cur_member_idx,
                        payload: ExtractedMemberPayload::RemoteSplit {
                            members: remote_members,
                            split_meta: remote_split_meta,
                        },
                    });
                    continue;
                }
                let (is_bitcode, src_offset, src_len) = match kind {
                    RlibMemberKind::RawBitcode => (true, payload_offset, payload_len),
                    RlibMemberKind::EmbeddedLlvmbc { rel_off, len } => {
                        let sec_abs = payload_offset.checked_add(rel_off).ok_or_else(|| {
                            UnpackRlibsError::Fallback(
                                "rlib .llvmbc section offset overflow".to_string(),
                            )
                        })?;
                        (true, sec_abs, len)
                    }
                    RlibMemberKind::NativeElf => (false, payload_offset, payload_len),
                };
                planned_bytes = planned_bytes.checked_add(src_len).ok_or_else(|| {
                    UnpackRlibsError::Fallback("rlib unpack byte overflow".to_string())
                })?;
                if planned_bytes > max_rlib_extract_bytes {
                    return Err(UnpackRlibsError::Fallback(format!(
                        "DTLTO staged bytes exceeded cap ({planned_bytes} > {max_rlib_extract_bytes})"
                    )));
                }
                local_jobs.push(LocalExtractJob {
                    member_idx: cur_member_idx,
                    is_bitcode,
                    src_offset,
                    src_len,
                });
            }

            let has_split_tools = effective_split_tools.is_some();
            fn extract_one(
                file: &File,
                job: &LocalExtractJob,
                temp_dir: &Path,
                split_threshold_bytes: u64,
                has_split_tools: bool,
                cancel: &AtomicBool,
            ) -> Result<ExtractedEntry, UnpackRlibsError> {
                let mut cursor = PreadCursor::new(file);
                let (mut file_guard, tmp_path, digest, written_bytes) = stream_slice_to_temp(
                    &mut cursor,
                    job.src_offset,
                    job.src_len,
                    temp_dir,
                    0,
                    job.src_len,
                    Some(cancel),
                )?;
                let ext = if job.is_bitcode { "bc" } else { "o" };
                let file_name = format!("m{}.{ext}", job.member_idx);
                let dst = temp_dir.join(&file_name);
                fs::rename(&tmp_path, &dst).map_err(|e| {
                    UnpackRlibsError::Fallback(format!(
                        "failed renaming {} -> {}: {e}",
                        tmp_path.display(),
                        dst.display()
                    ))
                })?;
                file_guard.disarm();
                let eligible_for_split =
                    job.is_bitcode && written_bytes >= split_threshold_bytes && has_split_tools;
                let member = if job.is_bitcode {
                    CachedRlibMember::Bitcode {
                        file_name,
                        digest,
                        size_bytes: written_bytes,
                    }
                } else {
                    CachedRlibMember::Native {
                        file_name,
                        digest,
                        size_bytes: written_bytes,
                    }
                };
                Ok(ExtractedEntry {
                    member_idx: job.member_idx,
                    payload: ExtractedMemberPayload::Local {
                        dst,
                        member,
                        written_bytes,
                        eligible_for_split,
                    },
                })
            }

            match local_jobs.len() {
                0 => {}
                1 => {
                    let entry = extract_one(
                        &file,
                        &local_jobs[0],
                        &temp_dir,
                        split_threshold_bytes,
                        has_split_tools,
                        cancel,
                    )?;
                    let member_idx = entry.member_idx;
                    entries_slots[member_idx] = Some(entry);
                }
                _ => {
                    local_jobs.sort_by(|a, b| {
                        b.src_len
                            .cmp(&a.src_len)
                            .then_with(|| a.member_idx.cmp(&b.member_idx))
                    });
                    let max_extra = local_jobs
                        .len()
                        .min(MAX_CONCURRENT_MEMBER_EXTRACTS)
                        .saturating_sub(1);
                    let mut extra_permits = Vec::with_capacity(max_extra);
                    for _ in 0..max_extra {
                        let Some(permit) = self.extract_pool.try_acquire() else {
                            break;
                        };
                        extra_permits.push(permit);
                    }
                    if extra_permits.is_empty() {
                        for job in &local_jobs {
                            if cancel.load(Ordering::Acquire) {
                                return Err(UnpackRlibsError::Fallback(
                                    "DTLTO input staging cancelled".to_string(),
                                ));
                            }
                            let entry = extract_one(
                                &file,
                                job,
                                &temp_dir,
                                split_threshold_bytes,
                                has_split_tools,
                                cancel,
                            )?;
                            let member_idx = entry.member_idx;
                            entries_slots[member_idx] = Some(entry);
                        }
                    } else {
                        let next_job = AtomicUsize::new(0);
                        let local_stop = AtomicBool::new(false);
                        let first_err: Mutex<Option<UnpackRlibsError>> = Mutex::new(None);
                        let results_slots: Vec<Mutex<Option<ExtractedEntry>>> =
                            (0..local_jobs.len()).map(|_| Mutex::new(None)).collect();

                        let file_ref = &file;
                        let local_jobs_ref = &local_jobs;
                        let temp_dir_ref = &temp_dir;
                        let next_job_ref = &next_job;
                        let local_stop_ref = &local_stop;
                        let first_err_ref = &first_err;
                        let results_slots_ref = &results_slots;
                        let run_worker = || {
                            loop {
                                if cancel.load(Ordering::Acquire)
                                    || local_stop_ref.load(Ordering::Acquire)
                                {
                                    break;
                                }
                                let pos = next_job_ref.fetch_add(1, Ordering::Relaxed);
                                if pos >= local_jobs_ref.len() {
                                    break;
                                }
                                match extract_one(
                                    file_ref,
                                    &local_jobs_ref[pos],
                                    temp_dir_ref,
                                    split_threshold_bytes,
                                    has_split_tools,
                                    cancel,
                                ) {
                                    Ok(entry) => {
                                        *results_slots_ref[pos]
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner()) = Some(entry);
                                    }
                                    Err(err) => {
                                        let mut guard = first_err_ref
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner());
                                        if guard.is_none() {
                                            *guard = Some(err);
                                        }
                                        local_stop_ref.store(true, Ordering::Release);
                                        break;
                                    }
                                }
                            }
                        };
                        let run_worker_ref = &run_worker;

                        let leader_slot: &InFlightUnpackSlot = &leader_guard.slot;
                        std::thread::scope(|s| {
                            for permit in extra_permits {
                                s.spawn(move || {
                                    let _permit = permit;
                                    let _tid_guard = leader_slot.register_current_thread();
                                    run_worker_ref();
                                });
                            }
                            run_worker_ref();
                        });

                        if let Some(err) =
                            first_err.into_inner().unwrap_or_else(|e| e.into_inner())
                        {
                            return Err(err);
                        }
                        if cancel.load(Ordering::Acquire) {
                            return Err(UnpackRlibsError::Fallback(
                                "DTLTO input staging cancelled".to_string(),
                            ));
                        }
                        for slot in results_slots {
                            let entry = slot
                                .into_inner()
                                .unwrap_or_else(|e| e.into_inner())
                                .expect("every local extraction job populated");
                            let member_idx = entry.member_idx;
                            entries_slots[member_idx] = Some(entry);
                        }
                    }
                }
            }

            let entries: Vec<ExtractedEntry> = entries_slots
                .into_iter()
                .map(|e| e.expect("every member populated"))
                .collect();
            let mut raw_extracted_bytes: u64 = remote_bytes;
            for entry in &entries {
                if let ExtractedMemberPayload::Local { written_bytes, .. } = &entry.payload {
                    raw_extracted_bytes =
                        raw_extracted_bytes.checked_add(*written_bytes).ok_or_else(|| {
                            UnpackRlibsError::Fallback("rlib unpack byte overflow".to_string())
                        })?;
                    if raw_extracted_bytes > max_rlib_extract_bytes {
                        return Err(UnpackRlibsError::Fallback(format!(
                            "DTLTO staged bytes exceeded cap ({raw_extracted_bytes} > {max_rlib_extract_bytes})"
                        )));
                    }
                }
            }

            let giant_indices: Vec<usize> = entries
                .iter()
                .enumerate()
                .filter_map(|(pos, e)| match &e.payload {
                    ExtractedMemberPayload::Local {
                        eligible_for_split: true,
                        ..
                    } => Some(pos),
                    _ => None,
                })
                .collect();

            let mut split_results: Vec<Option<Vec<CachedRlibMember>>> = vec![None; entries.len()];
            if let Some(tools) = effective_split_tools
                && !giant_indices.is_empty()
            {
                let digest_prefix = &key.rlib_digest[..key.rlib_digest.len().min(16)];
                // Reserve room for all non-split members plus other unsplit giant members, and
                // grant each giant member its fair share of any extra headroom (always at least
                // its own written_bytes + headroom / giant_count).
                let extra_headroom = max_rlib_extract_bytes.saturating_sub(raw_extracted_bytes);
                let per_giant_extra = extra_headroom / (giant_indices.len() as u64);
                let next_job = AtomicUsize::new(0);
                let worker_count = giant_indices.len().min(MAX_CONCURRENT_GIANT_SPLITS);
                let results_slots: Vec<Mutex<Option<Result<Option<Vec<CachedRlibMember>>, UnpackRlibsError>>>> =
                    (0..giant_indices.len()).map(|_| Mutex::new(None)).collect();

                let leader_slot: &InFlightUnpackSlot = &leader_guard.slot;
                std::thread::scope(|s| {
                    for _ in 0..worker_count {
                        let next_job = &next_job;
                        let giant_indices = &giant_indices;
                        let entries = &entries;
                        let results_slots = &results_slots;
                        let temp_dir = &temp_dir;
                        s.spawn(move || {
                            let _tid_guard = leader_slot.register_current_thread();
                            loop {
                                let slot_idx = next_job.fetch_add(1, Ordering::Relaxed);
                                if slot_idx >= giant_indices.len() {
                                    break;
                                }
                                let entry = &entries[giant_indices[slot_idx]];
                                let ExtractedMemberPayload::Local {
                                    dst, written_bytes, ..
                                } = &entry.payload
                                else {
                                    continue;
                                };
                                let budget = written_bytes.saturating_add(per_giant_extra);
                                let unique_suffix =
                                    format!("{digest_prefix}_{}", entry.member_idx);
                                let res = try_split_giant_bitcode_member_with_slot(
                                    dst,
                                    temp_dir,
                                    entry.member_idx,
                                    &unique_suffix,
                                    tools,
                                    giant_bitcode_split_ways(*written_bytes),
                                    budget,
                                    &self.opt_pool,
                                    cancel,
                                    Some(leader_slot),
                                    stats,
                                );
                                *results_slots[slot_idx]
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner()) = Some(res);
                            }
                        });
                    }
                });

                for (slot_idx, slot) in results_slots.into_iter().enumerate() {
                    if let Some(res) = slot.lock().unwrap_or_else(|e| e.into_inner()).take() {
                        split_results[giant_indices[slot_idx]] = res?;
                    }
                }
            }

            let mut members = Vec::with_capacity(entries.len());
            let mut split_members: Vec<CachedRlibSplitMember> = Vec::new();
            for (entry, maybe_split) in entries.into_iter().zip(split_results.into_iter()) {
                match entry.payload {
                    ExtractedMemberPayload::RemoteSplit {
                        members: remote_members,
                        split_meta,
                    } => {
                        let split_total: u64 = remote_members
                            .iter()
                            .try_fold(0u64, |acc, m| match m {
                                CachedRlibMember::Bitcode { size_bytes, .. }
                                | CachedRlibMember::Native { size_bytes, .. } => {
                                    acc.checked_add(*size_bytes)
                                }
                            })
                            .ok_or_else(|| {
                                UnpackRlibsError::Fallback(
                                    "rlib unpack split byte overflow".to_string(),
                                )
                            })?;
                        extracted_bytes =
                            extracted_bytes.checked_add(split_total).ok_or_else(|| {
                                UnpackRlibsError::Fallback("rlib unpack byte overflow".to_string())
                            })?;
                        members.extend(remote_members);
                        split_members.push(split_meta);
                    }
                    ExtractedMemberPayload::Local {
                        member,
                        written_bytes,
                        ..
                    } => {
                        if let Some(local_split_members) = maybe_split {
                            let split_total: u64 = local_split_members
                                .iter()
                                .try_fold(0u64, |acc, m| match m {
                                    CachedRlibMember::Bitcode { size_bytes, .. }
                                    | CachedRlibMember::Native { size_bytes, .. } => {
                                        acc.checked_add(*size_bytes)
                                    }
                                })
                                .ok_or_else(|| {
                                    UnpackRlibsError::Fallback(
                                        "rlib unpack split byte overflow".to_string(),
                                    )
                                })?;
                            extracted_bytes =
                                extracted_bytes.checked_add(split_total).ok_or_else(|| {
                                    UnpackRlibsError::Fallback(
                                        "rlib unpack byte overflow".to_string(),
                                    )
                                })?;
                            let member_idx_u32 = u32::try_from(entry.member_idx).map_err(|_| {
                                UnpackRlibsError::Fallback("rlib member_idx overflow".to_string())
                            })?;
                            let slices = local_split_members
                                .iter()
                                .filter_map(|m| match m {
                                    CachedRlibMember::Bitcode {
                                        file_name,
                                        digest,
                                        size_bytes,
                                    } => Some(CachedRlibSplitSlice {
                                        file_name: file_name.clone(),
                                        digest: digest.clone(),
                                        raw_size: *size_bytes,
                                    }),
                                    CachedRlibMember::Native { .. } => None,
                                })
                                .collect();
                            split_members.push(CachedRlibSplitMember {
                                member_idx: member_idx_u32,
                                orig_bitcode_size: written_bytes,
                                slices,
                            });
                            members.extend(local_split_members);
                        } else {
                            extracted_bytes =
                                extracted_bytes.checked_add(written_bytes).ok_or_else(|| {
                                    UnpackRlibsError::Fallback(
                                        "rlib unpack byte overflow".to_string(),
                                    )
                                })?;
                            members.push(member);
                        }
                    }
                }
            }
            if extracted_bytes > max_rlib_extract_bytes {
                return Err(UnpackRlibsError::Fallback(format!(
                    "DTLTO staged bytes exceeded cap ({extracted_bytes} > {max_rlib_extract_bytes})"
                )));
            }
            CachedRlibManifest {
                version: manifest_version,
                pure_native: false,
                split_uniquified: key.split_uniquified,
                has_embedded_llvmbc,
                members,
                split_members,
            }
        };

        let manifest_bytes = serde_json::to_vec(&manifest).map_err(|e| {
            UnpackRlibsError::Fallback(format!("failed serializing rlib cache manifest: {e}"))
        })?;
        let manifest_path = temp_dir.join("manifest.json");
        fs::write(&manifest_path, &manifest_bytes).map_err(|e| {
            UnpackRlibsError::Fallback(format!(
                "failed writing rlib cache manifest {}: {e}",
                manifest_path.display()
            ))
        })?;
        let entry_size_bytes = extracted_bytes
            .checked_add(manifest_bytes.len() as u64)
            .ok_or_else(|| {
                UnpackRlibsError::Fallback("rlib unpack entry size overflow".to_string())
            })?;

        for entry_res in fs::read_dir(&temp_dir).map_err(|e| {
            UnpackRlibsError::Fallback(format!(
                "failed reading rlib unpack temp dir {}: {e}",
                temp_dir.display()
            ))
        })? {
            let entry = entry_res.map_err(|e| {
                UnpackRlibsError::Fallback(format!("failed iterating rlib unpack temp dir: {e}"))
            })?;
            if entry.file_type().is_ok_and(|ft| ft.is_file()) {
                fs::set_permissions(entry.path(), fs::Permissions::from_mode(0o444)).map_err(
                    |e| {
                        UnpackRlibsError::Fallback(format!(
                            "failed chmod 0o444 on {}: {e}",
                            entry.path().display()
                        ))
                    },
                )?;
            }
        }
        // Keep `temp_dir` at 0o700 until after `rename(2)` into `final_dir`.
        fs::set_permissions(&temp_dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
            UnpackRlibsError::Fallback(format!(
                "failed setting 0o700 on {}: {e}",
                temp_dir.display()
            ))
        })?;

        let mut trash_dirs = Vec::new();
        {
            let mut inner = self
                .inner
                .lock()
                .expect("rlib unpack cache mutex poisoned");
            if inner.entries.contains_key(key) {
                if let Some((existing_manifest, _)) =
                    Self::load_and_validate_manifest(&final_dir, key.split_llvm_major > 0)
                {
                    let now = Instant::now();
                    let seq = inner.alloc_seq();
                    if let Some(entry) = inner.entries.get_mut(key) {
                        entry.pin_count += 1;
                        entry.grace_until = entry.grace_until.max(now + self.pin_grace);
                        entry.last_used_seq = seq;
                    }
                    drop(inner);
                    drop(tmp_guard);
                    return Ok((
                        final_dir,
                        existing_manifest,
                        RlibUnpackPinGuard {
                            cache: Arc::clone(self),
                            key: key.clone(),
                        },
                        true,
                    ));
                } else if let Some(removed) = inner.entries.remove(key) {
                    inner.total_bytes = inner.total_bytes.saturating_sub(removed.size_bytes);
                }
            }

            if let Some(parent) = final_dir.parent() {
                fs::create_dir_all(parent).map_err(|e| {
                    UnpackRlibsError::Fallback(format!(
                        "failed creating rlib cache parent {}: {e}",
                        parent.display()
                    ))
                })?;
            }

            if fs::symlink_metadata(&final_dir).is_ok() {
                if fs::symlink_metadata(&final_dir).is_ok_and(|m| m.file_type().is_dir()) {
                    let _ = fs::set_permissions(&final_dir, fs::Permissions::from_mode(0o700));
                }
                let orphan_trash = self.tmp_dir.join(format!("evict-{}", Uuid::new_v4()));
                fs::rename(&final_dir, &orphan_trash).map_err(|e| {
                    UnpackRlibsError::Fallback(format!(
                        "failed moving orphaned rlib cache dir {} -> {}: {e}",
                        final_dir.display(),
                        orphan_trash.display()
                    ))
                })?;
                trash_dirs.push(orphan_trash);
            }

            if let Err(e) = fs::rename(&temp_dir, &final_dir) {
                drop(inner);
                Self::cleanup_trash_dirs(trash_dirs);
                return Err(UnpackRlibsError::Fallback(format!(
                    "failed committing rlib cache dir {} -> {}: {e}",
                    temp_dir.display(),
                    final_dir.display()
                )));
            }
            tmp_guard.disarm();

            if let Err(e) = fs::set_permissions(&final_dir, fs::Permissions::from_mode(0o555)) {
                let rollback_trash = self.tmp_dir.join(format!("evict-{}", Uuid::new_v4()));
                let _ = fs::set_permissions(&final_dir, fs::Permissions::from_mode(0o700));
                if fs::rename(&final_dir, &rollback_trash).is_ok() {
                    trash_dirs.push(rollback_trash);
                }
                drop(inner);
                Self::cleanup_trash_dirs(trash_dirs);
                return Err(UnpackRlibsError::Fallback(format!(
                    "failed setting 0o555 on {}: {e}",
                    final_dir.display()
                )));
            }

            let now = Instant::now();
            let seq = inner.alloc_seq();
            inner.entries.insert(
                key.clone(),
                RlibUnpackEntry {
                    size_bytes: entry_size_bytes,
                    pin_count: 1,
                    grace_until: now + self.pin_grace,
                    last_used_seq: seq,
                },
            );
            inner.total_bytes = inner.total_bytes.saturating_add(entry_size_bytes);

            let mut evicted_trash = self.evict_locked(&mut inner, Some(key));
            trash_dirs.append(&mut evicted_trash);
        }

        drop(leader_guard);
        Self::cleanup_trash_dirs(trash_dirs);
        let pin = RlibUnpackPinGuard {
            cache: Arc::clone(self),
            key: key.clone(),
        };
        if should_publish_on_miss
            && !manifest.split_members.is_empty()
            && !cancel.load(Ordering::Acquire)
            && let Some(publisher) = split_publisher
        {
            let pub_pin = self.clone_pin(&pin);
            publisher.publish_split(
                remote_split_key.clone(),
                final_dir.clone(),
                manifest.clone(),
                pub_pin,
            );
        }
        Ok((final_dir, manifest, pin, false))
    }

    pub(crate) fn contains_key(&self, key: &RlibUnpackCacheKey) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .contains_key(key)
    }

    pub(crate) fn is_in_flight(&self, key: &RlibUnpackCacheKey) -> bool {
        self.in_flight
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(key)
    }
}

fn validate_remote_split_hit(
    hit: &RemoteRlibSplitHit,
    scanned_members: &[(RlibMemberKind, u64, u64)],
    max_rlib_extract_bytes: u64,
) -> Result<
    (
        crate::dtlto_validate::ValidatedRlibSplitManifest,
        Vec<crate::proto::RlibSplitSliceDownload>,
    ),
    String,
> {
    let validated = crate::dtlto_validate::validate_rlib_split_manifest(&hit.manifest)?;

    for member in &hit.manifest.members {
        let idx = usize::try_from(member.member_idx)
            .map_err(|_| format!("member_idx {} out of usize range", member.member_idx))?;
        let Some((kind, _payload_offset, payload_len)) = scanned_members.get(idx) else {
            return Err(format!(
                "remote split member_idx {idx} out of bounds (scanned {})",
                scanned_members.len()
            ));
        };
        let local_src_len = match kind {
            RlibMemberKind::RawBitcode => *payload_len,
            RlibMemberKind::EmbeddedLlvmbc { len, .. } => *len,
            RlibMemberKind::NativeElf => {
                return Err(format!(
                    "remote split member_idx {idx} targets native ELF member"
                ));
            }
        };
        if local_src_len != member.orig_bitcode_size {
            return Err(format!(
                "remote split member_idx {idx} orig_bitcode_size mismatch: local {local_src_len} != remote {}",
                member.orig_bitcode_size
            ));
        }
    }

    let mut downloads_by_digest: HashMap<&str, &crate::proto::RlibSplitSliceDownload> =
        HashMap::with_capacity(hit.downloads.len());
    for dl in &hit.downloads {
        if let Some(prev) = downloads_by_digest.get(dl.digest.as_str()) {
            if prev.raw_size != dl.raw_size || prev.presigned_get_url != dl.presigned_get_url {
                return Err(format!(
                    "conflicting duplicate download entry for split slice {}",
                    dl.digest
                ));
            }
        } else {
            downloads_by_digest.insert(dl.digest.as_str(), dl);
        }
    }

    let mut needed_downloads = Vec::with_capacity(validated.unique_slices.len());
    for slice in &validated.unique_slices {
        let Some(dl) = downloads_by_digest.get(slice.digest.as_str()) else {
            return Err(format!(
                "missing download entry for split slice {}",
                slice.digest
            ));
        };
        if dl.raw_size != slice.raw_size {
            return Err(format!(
                "download raw_size mismatch for {}: {} != {}",
                slice.digest, dl.raw_size, slice.raw_size
            ));
        }
        needed_downloads.push((*dl).clone());
    }

    let covered: HashSet<usize> = hit
        .manifest
        .members
        .iter()
        .map(|m| m.member_idx as usize)
        .collect();
    let mut non_covered_bytes: u64 = 0;
    for (idx, (kind, _, payload_len)) in scanned_members.iter().enumerate() {
        if covered.contains(&idx) {
            continue;
        }
        let src_len = match kind {
            RlibMemberKind::RawBitcode => *payload_len,
            RlibMemberKind::EmbeddedLlvmbc { len, .. } => *len,
            RlibMemberKind::NativeElf => *payload_len,
        };
        non_covered_bytes = non_covered_bytes
            .checked_add(src_len)
            .ok_or_else(|| "non-covered rlib member byte overflow".to_string())?;
    }
    let total_projected = non_covered_bytes
        .checked_add(validated.total_manifest_bytes)
        .ok_or_else(|| "remote split projected byte overflow".to_string())?;
    if total_projected > max_rlib_extract_bytes {
        return Err(format!(
            "remote split projected bytes ({total_projected}) exceed cap ({max_rlib_extract_bytes})"
        ));
    }

    Ok((validated, needed_downloads))
}

#[derive(Debug)]
pub struct ProactiveRlibUnpackJob {
    pub rlib_path: PathBuf,
    pub key: RlibUnpackCacheKey,
    pub max_rlib_extract_bytes: u64,
    pub split_tools: Option<crate::worker::clang::LlvmSplitTools>,
    pub split_publisher: Option<Arc<dyn RlibSplitPublisher>>,
    /// Keeps the source `.rlib` pinned in `CasStore` until unpack finishes or is cancelled.
    pub _cas_pin: crate::cas::PinGuard,
}

#[derive(Debug)]
struct ProactiveQueueState {
    queue: VecDeque<ProactiveRlibUnpackJob>,
    queued_keys: HashSet<RlibUnpackCacheKey>,
    closed: bool,
}

#[derive(Debug)]
struct ProactivePrewarmerState {
    queue: Mutex<ProactiveQueueState>,
    cvar: std::sync::Condvar,
}

#[derive(Debug)]
pub struct ProactiveRlibPrewarmer {
    cache: Arc<RlibUnpackCache>,
    state: Arc<ProactivePrewarmerState>,
    cancel: Arc<AtomicBool>,
    max_workers: usize,
    workers: Mutex<Vec<std::thread::JoinHandle<()>>>,
}

impl ProactiveRlibPrewarmer {
    pub fn new(cache: Arc<RlibUnpackCache>) -> Arc<Self> {
        Self::new_with_workers_inner(cache, PROACTIVE_PREWARM_MAX_WORKERS)
    }

    #[cfg(test)]
    pub(crate) fn new_with_workers(cache: Arc<RlibUnpackCache>, max_workers: usize) -> Arc<Self> {
        Self::new_with_workers_inner(cache, max_workers)
    }

    fn new_with_workers_inner(cache: Arc<RlibUnpackCache>, max_workers: usize) -> Arc<Self> {
        Arc::new(Self {
            cache,
            state: Arc::new(ProactivePrewarmerState {
                queue: Mutex::new(ProactiveQueueState {
                    queue: VecDeque::new(),
                    queued_keys: HashSet::new(),
                    closed: false,
                }),
                cvar: std::sync::Condvar::new(),
            }),
            cancel: Arc::new(AtomicBool::new(false)),
            max_workers,
            workers: Mutex::new(Vec::new()),
        })
    }

    fn ensure_workers_spawned(&self) {
        let mut handles = self.workers.lock().unwrap_or_else(|e| e.into_inner());
        if !handles.is_empty() || self.max_workers == 0 || self.cancel.load(Ordering::Acquire) {
            return;
        }
        for worker_idx in 0..self.max_workers {
            let cache = Arc::clone(&self.cache);
            let state = Arc::clone(&self.state);
            let cancel = Arc::clone(&self.cancel);
            let name = format!("shardc-rlib-prewarm-{worker_idx}");
            match std::thread::Builder::new().name(name).spawn(move || {
                loop {
                    let job = {
                        let mut q = state.queue.lock().unwrap_or_else(|e| e.into_inner());
                        while q.queue.is_empty() && !q.closed && !cancel.load(Ordering::Acquire) {
                            q = state.cvar.wait(q).unwrap_or_else(|e| e.into_inner());
                        }
                        if q.closed || cancel.load(Ordering::Acquire) {
                            break;
                        }
                        let Some(job) = q.queue.pop_front() else {
                            continue;
                        };
                        q.queued_keys.remove(&job.key);
                        job
                    };
                    #[cfg(target_os = "linux")]
                    // Reset priority/scheduling policy at the start of every job so a
                    // foreground boost on an earlier singleflight slot never leaks onto
                    // subsequent background jobs.
                    lower_prewarm_thread_priority();
                    let started = Instant::now();
                    let res = cache.get_or_unpack_and_pin_inner_with_priority(
                        &job.rlib_path,
                        &job.key,
                        job.max_rlib_extract_bytes,
                        job.split_tools.as_ref(),
                        GIANT_BITCODE_SPLIT_THRESHOLD_BYTES,
                        None,
                        None,
                        &cancel,
                        false,
                        None,
                    );
                    let elapsed_ms = started.elapsed().as_millis();
                    match res {
                        Ok((dir, manifest, pin, cache_hit)) => {
                            tracing::debug!(
                                rlib_digest = %job.key.rlib_digest,
                                cache_hit,
                                elapsed_ms,
                                "proactive rlib pre-unpack completed"
                            );
                            if !cancel.load(Ordering::Acquire)
                                && job.key.split_llvm_major > 0
                                && !manifest.split_members.is_empty()
                                && let Some(publisher) = job.split_publisher
                            {
                                let publish_key = RlibUnpackCacheKey {
                                    extract_embedded_llvmbc: manifest.has_embedded_llvmbc,
                                    ..job.key.clone()
                                };
                                publisher.publish_split(publish_key, dir, manifest, pin);
                            } else {
                                drop(pin);
                            }
                        }
                        Err(err) => {
                            tracing::debug!(
                                rlib_digest = %job.key.rlib_digest,
                                elapsed_ms,
                                error = %err,
                                "proactive rlib pre-unpack skipped or failed"
                            );
                        }
                    }
                    drop(job._cas_pin);
                }
            }) {
                Ok(handle) => handles.push(handle),
                Err(err) => {
                    tracing::warn!(
                        worker_idx,
                        error = %err,
                        "failed spawning proactive rlib prewarm worker"
                    );
                }
            }
        }
    }

    pub fn try_enqueue(&self, job: ProactiveRlibUnpackJob) -> bool {
        if self.cancel.load(Ordering::Acquire)
            || self.cache.contains_key(&job.key)
            || self.cache.is_in_flight(&job.key)
        {
            return false;
        }
        let enqueued = {
            let mut q = self.state.queue.lock().unwrap_or_else(|e| e.into_inner());
            if q.closed
                || q.queue.len() >= PROACTIVE_PREWARM_MAX_QUEUE
                || q.queued_keys.contains(&job.key)
            {
                false
            } else {
                q.queued_keys.insert(job.key.clone());
                q.queue.push_back(job);
                self.state.cvar.notify_one();
                true
            }
        };
        if !enqueued {
            return false;
        }
        self.ensure_workers_spawned();
        true
    }

    pub fn shutdown(&self) {
        self.cancel.store(true, Ordering::Release);
        let drained = {
            let mut q = self.state.queue.lock().unwrap_or_else(|e| e.into_inner());
            q.closed = true;
            q.queued_keys.clear();
            let drained = std::mem::take(&mut q.queue);
            self.state.cvar.notify_all();
            drained
        };
        drop(drained);
        let handles =
            std::mem::take(&mut *self.workers.lock().unwrap_or_else(|e| e.into_inner()));
        for handle in handles {
            let _ = handle.join();
        }
    }
}

impl Drop for ProactiveRlibPrewarmer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[derive(Debug)]
pub(crate) enum ResolvedSandboxFile {
    ReadOnly {
        host_path: PathBuf,
        canonical_manifest_key: Option<String>,
    },
    Writable {
        root_dir: PathBuf,
        rel_path: PathBuf,
    },
}

fn confine_readonly_subroot(
    sub_root: PathBuf,
    rel: &Path,
    manifest_subdir: Option<&str>,
) -> Result<ResolvedSandboxFile, UnpackRlibsError> {
    if rel.as_os_str().is_empty() {
        return Err(UnpackRlibsError::Fallback(
            "empty relative path under sandbox root".to_string(),
        ));
    }
    let canon_sub = fs::canonicalize(&sub_root).map_err(|e| {
        UnpackRlibsError::Fallback(format!(
            "failed canonicalizing host root {}: {e}",
            sub_root.display()
        ))
    })?;
    let candidate = sub_root.join(rel);
    let canon_target = fs::canonicalize(&candidate).map_err(|e| {
        UnpackRlibsError::Fallback(format!(
            "failed canonicalizing host path {}: {e}",
            candidate.display()
        ))
    })?;
    let canon_rel = canon_target.strip_prefix(&canon_sub).map_err(|_| {
        UnpackRlibsError::Fallback(format!(
            "sandbox path {} escapes host root {}",
            candidate.display(),
            sub_root.display()
        ))
    })?;
    if canon_rel.as_os_str().is_empty() {
        return Err(UnpackRlibsError::Fallback(format!(
            "sandbox path {} resolves to root directory itself",
            candidate.display()
        )));
    }
    let canonical_manifest_key = match manifest_subdir {
        Some(sub) => {
            let rel_str = canon_rel.to_str().ok_or_else(|| {
                UnpackRlibsError::Fallback("non-UTF8 canonical path under sandbox root".to_string())
            })?;
            Some(format!("{CANONICAL_PREFIX}/{sub}/{rel_str}"))
        }
        None => None,
    };
    Ok(ResolvedSandboxFile::ReadOnly {
        host_path: canon_target,
        canonical_manifest_key,
    })
}

pub(crate) fn resolve_sandbox_arg_to_host_file(
    raw_arg: &str,
    sandbox_cwd: &str,
    roots: &HostStagePathRoots,
) -> Result<ResolvedSandboxFile, UnpackRlibsError> {
    if raw_arg.is_empty() || raw_arg.contains('\0') || sandbox_cwd.contains('\0') {
        return Err(UnpackRlibsError::Fallback(
            "invalid empty or NUL-containing path in DTLTO host staging".to_string(),
        ));
    }
    if !sandbox_cwd.starts_with('/') {
        return Err(UnpackRlibsError::Fallback(format!(
            "sandbox_cwd must be absolute, got {sandbox_cwd:?}"
        )));
    }

    let joined = if Path::new(raw_arg).is_absolute() {
        PathBuf::from(raw_arg)
    } else {
        Path::new(sandbox_cwd).join(raw_arg)
    };
    let mut stack: Vec<std::ffi::OsString> = Vec::new();
    for comp in joined.components() {
        match comp {
            Component::RootDir => stack.clear(),
            Component::CurDir => {}
            Component::ParentDir => {
                if stack.pop().is_none() {
                    return Err(UnpackRlibsError::Fallback(format!(
                        "sandbox path {raw_arg:?} traverses above root"
                    )));
                }
            }
            Component::Normal(s) => stack.push(s.to_os_string()),
            Component::Prefix(_) => {
                return Err(UnpackRlibsError::Fallback(format!(
                    "unsupported path prefix in {raw_arg:?}"
                )));
            }
        }
    }
    let mut norm_path = PathBuf::from("/");
    for seg in &stack {
        norm_path.push(seg);
    }

    for sub in ["deps", "native", "sysroot", "src", "out"] {
        let prefix = format!("{CANONICAL_PREFIX}/{sub}");
        if let Ok(rel) = norm_path.strip_prefix(&prefix) {
            return confine_readonly_subroot(roots.job_dir.join(sub), rel, Some(sub));
        }
    }

    if let Some(ws_rel) = roots.canonical_ws_rel_dir.as_deref() {
        let ws_src_prefix = if ws_rel.is_empty() {
            PathBuf::from(format!("{CANONICAL_PREFIX}/ws"))
        } else {
            PathBuf::from(format!("{CANONICAL_PREFIX}/ws/{ws_rel}"))
        };
        if let Ok(rel) = norm_path.strip_prefix(&ws_src_prefix) {
            return confine_readonly_subroot(roots.job_dir.join("src"), rel, Some("src"));
        }
        if !ws_rel.is_empty()
            && let Ok(rel) = norm_path.strip_prefix(format!("{CANONICAL_PREFIX}/ws"))
        {
            return confine_readonly_subroot(
                roots.job_dir.join("ws_extra"),
                rel,
                Some("ws_extra"),
            );
        }
    }

    if let Some(out_mount) = roots.real_out_dir_mount.as_deref()
        && let Ok(rel) = norm_path.strip_prefix(Path::new(out_mount))
    {
        return confine_readonly_subroot(roots.job_dir.join("out"), rel, Some("out"));
    }

    if let Some(manifest_mount) = roots.real_manifest_dir_mount.as_deref()
        && let Ok(rel) = norm_path.strip_prefix(Path::new(manifest_mount))
    {
        return confine_readonly_subroot(roots.job_dir.join("src"), rel, Some("src"));
    }

    if roots.rustc_sysroot.is_absolute()
        && let Ok(rel) = norm_path.strip_prefix(&roots.rustc_sysroot)
    {
        return confine_readonly_subroot(roots.rustc_sysroot.clone(), rel, None);
    }

    for sub in ["emit", "tmp"] {
        let prefix = format!("{CANONICAL_PREFIX}/{sub}");
        if let Ok(rel) = norm_path.strip_prefix(&prefix) {
            if rel.as_os_str().is_empty() {
                return Err(UnpackRlibsError::Fallback(format!(
                    "sandbox path {raw_arg:?} resolves to writable root {prefix}"
                )));
            }
            return Ok(ResolvedSandboxFile::Writable {
                root_dir: roots.job_dir.join(sub),
                rel_path: rel.to_path_buf(),
            });
        }
    }

    Err(UnpackRlibsError::Fallback(format!(
        "unmapped or disallowed sandbox path for DTLTO host staging: {}",
        norm_path.display()
    )))
}

#[allow(clippy::too_many_arguments)]
fn stage_cached_rlib_manifest_members(
    entry_dir: &Path,
    manifest: &CachedRlibManifest,
    display_path: &Path,
    in_start_lib: bool,
    whole_archive: bool,
    dtlto_host_dir: &Path,
    canonical_base: &str,
    max_staged_bytes: u64,
    staged_dir_created: &mut bool,
    native_dir_created: &mut bool,
    staged_total_bytes: &mut u64,
    staged_bitcode_count: &mut usize,
    staged_native_count: &mut usize,
    bitcode_digest_counts: &mut HashMap<String, usize>,
    staged_bc_digests: &mut HashMap<String, (String, u64)>,
    next_archive_idx: &mut usize,
    rewritten_args: &mut Vec<String>,
    cancel: &AtomicBool,
) -> Result<(), UnpackRlibsError> {
    if in_start_lib {
        return Err(UnpackRlibsError::Fallback(format!(
            "cannot unpack .rlib {} inside active --start-lib",
            display_path.display()
        )));
    }

    let archive_idx = *next_archive_idx;
    *next_archive_idx += 1;
    let mut staged_members: Vec<String> = Vec::with_capacity(manifest.members.len());

    for (cur_member_idx, member) in manifest.members.iter().enumerate() {
        if cancel.load(Ordering::Acquire) {
            return Err(UnpackRlibsError::Fallback(
                "DTLTO input staging cancelled".to_string(),
            ));
        }
        match member {
            CachedRlibMember::Bitcode {
                file_name,
                digest,
                size_bytes,
            } => {
                let staged_path = if let Some(count) = bitcode_digest_counts.get_mut(digest) {
                    let suffix_idx = *count;
                    *count += 1;
                    let first_path = dtlto_host_dir.join(format!("{digest}.bc"));
                    let link_name = format!("{digest}_{suffix_idx}.bc");
                    let link_path = dtlto_host_dir.join(&link_name);
                    fs::hard_link(&first_path, &link_path).map_err(|e| {
                        UnpackRlibsError::Fallback(format!(
                            "failed hardlinking {} -> {}: {e}",
                            first_path.display(),
                            link_path.display()
                        ))
                    })?;
                    staged_bc_digests.insert(link_name.clone(), (digest.clone(), *size_bytes));
                    format!("{canonical_base}/{link_name}")
                } else {
                    let projected = staged_total_bytes.checked_add(*size_bytes).ok_or_else(|| {
                        UnpackRlibsError::Fallback("staged byte count overflow".to_string())
                    })?;
                    if projected > max_staged_bytes {
                        return Err(UnpackRlibsError::Fallback(format!(
                            "DTLTO staged bytes exceeded cap ({projected} > {max_staged_bytes})"
                        )));
                    }
                    if !*staged_dir_created {
                        fs::create_dir_all(dtlto_host_dir).map_err(|e| {
                            UnpackRlibsError::Fallback(format!(
                                "failed creating DTLTO stage dir {}: {e}",
                                dtlto_host_dir.display()
                            ))
                        })?;
                        *staged_dir_created = true;
                    }
                    let final_name = format!("{digest}.bc");
                    let final_path = dtlto_host_dir.join(&final_name);
                    hardlink_or_copy_readonly(&entry_dir.join(file_name), &final_path).map_err(
                        |e| {
                            UnpackRlibsError::Fallback(format!(
                                "failed staging cached bitcode {} -> {}: {e}",
                                entry_dir.join(file_name).display(),
                                final_path.display()
                            ))
                        },
                    )?;
                    *staged_total_bytes = projected;
                    bitcode_digest_counts.insert(digest.clone(), 1);
                    staged_bc_digests.insert(final_name.clone(), (digest.clone(), *size_bytes));
                    format!("{canonical_base}/{final_name}")
                };
                *staged_bitcode_count += 1;
                staged_members.push(staged_path);
            }
            CachedRlibMember::Native {
                file_name,
                digest,
                size_bytes,
            } => {
                let projected = staged_total_bytes.checked_add(*size_bytes).ok_or_else(|| {
                    UnpackRlibsError::Fallback("staged byte count overflow".to_string())
                })?;
                if projected > max_staged_bytes {
                    return Err(UnpackRlibsError::Fallback(format!(
                        "DTLTO staged bytes exceeded cap ({projected} > {max_staged_bytes})"
                    )));
                }
                let native_dir = dtlto_host_dir.join("native");
                if !*native_dir_created {
                    fs::create_dir_all(&native_dir).map_err(|e| {
                        UnpackRlibsError::Fallback(format!(
                            "failed creating DTLTO native stage dir {}: {e}",
                            native_dir.display()
                        ))
                    })?;
                    *staged_dir_created = true;
                    *native_dir_created = true;
                }
                let target_name = format!("{archive_idx}_{cur_member_idx}_{digest}.o");
                let target_path = native_dir.join(&target_name);
                hardlink_or_copy_readonly(&entry_dir.join(file_name), &target_path).map_err(
                    |e| {
                        UnpackRlibsError::Fallback(format!(
                            "failed staging cached native object {} -> {}: {e}",
                            entry_dir.join(file_name).display(),
                            target_path.display()
                        ))
                    },
                )?;
                *staged_total_bytes = projected;
                *staged_native_count += 1;
                staged_members.push(format!("{canonical_base}/native/{target_name}"));
            }
        }
    }

    if whole_archive {
        rewritten_args.extend(staged_members);
    } else {
        rewritten_args.push("--start-lib".to_string());
        rewritten_args.extend(staged_members);
        rewritten_args.push("--end-lib".to_string());
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn stage_dtlto_inputs_with_cache(
    lld_args: &[String],
    sandbox_cwd: &str,
    dtlto_host_dir: &Path,
    canonical_dtlto_dir: &str,
    max_staged_bytes: u64,
    extract_embedded_llvmbc: bool,
    roots: &HostStagePathRoots,
    input_rlib_digests: &HashMap<String, String>,
    cache: &Arc<RlibUnpackCache>,
    cancel: &AtomicBool,
    split_tools: Option<&crate::worker::clang::LlvmSplitTools>,
) -> Result<HostStageOutcome, UnpackRlibsError> {
    stage_dtlto_inputs_with_cache_and_remote(
        lld_args,
        sandbox_cwd,
        dtlto_host_dir,
        canonical_dtlto_dir,
        max_staged_bytes,
        extract_embedded_llvmbc,
        roots,
        input_rlib_digests,
        cache,
        cancel,
        split_tools,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn stage_dtlto_inputs_with_cache_and_remote(
    lld_args: &[String],
    sandbox_cwd: &str,
    dtlto_host_dir: &Path,
    canonical_dtlto_dir: &str,
    max_staged_bytes: u64,
    extract_embedded_llvmbc: bool,
    roots: &HostStagePathRoots,
    input_rlib_digests: &HashMap<String, String>,
    cache: &Arc<RlibUnpackCache>,
    cancel: &AtomicBool,
    split_tools: Option<&crate::worker::clang::LlvmSplitTools>,
    remote_fetcher: Option<&Arc<dyn RlibSplitRemoteFetcher>>,
    split_publisher: Option<&Arc<dyn RlibSplitPublisher>>,
) -> Result<HostStageOutcome, UnpackRlibsError> {
    let canonical_base = canonical_dtlto_dir.trim_end_matches('/');
    let mut rewritten_args = Vec::with_capacity(lld_args.len());
    let mut flags = LldLinkFlagState::default();

    let mut staged_bitcode_count: usize = 0;
    let mut staged_native_count: usize = 0;
    let mut staged_total_bytes: u64 = 0;
    let mut bitcode_digest_counts: HashMap<String, usize> = HashMap::new();
    let mut staged_bc_digests: HashMap<String, (String, u64)> = HashMap::new();
    let mut staged_dir_created = false;
    let mut native_dir_created = false;
    let mut next_archive_idx: usize = 0;

    let mut pins: Vec<RlibUnpackPinGuard> = Vec::new();
    let mut cache_hits: usize = 0;
    let mut cache_misses: usize = 0;
    let mut pure_native_hits: usize = 0;
    let stats = StageBreakdownStats::default();

    let split_llvm_major = split_tools.map_or(0, |t| t.llvm_major);
    let split_uniquified = split_tools.is_some_and(|t| t.supports_uniquified_split());

    // Phase 1: pre-scan lld_args up to the first flag/resolution/digest error, deduplicate
    // read-only .rlib inputs by cache key, and unpack/split in parallel in LPT order.
    let mut scan_flags = LldLinkFlagState::default();
    let mut sink = Vec::new();
    let mut resolved_by_arg_idx: HashMap<usize, (PathBuf, RlibUnpackCacheKey, bool)> =
        HashMap::new();
    let mut unique_rlibs: Vec<(usize, PathBuf, RlibUnpackCacheKey, u64, bool)> = Vec::new();
    let mut seen_keys: HashSet<RlibUnpackCacheKey> = HashSet::new();
    let mut scan_i = 0;
    while scan_i < lld_args.len() {
        if cancel.load(Ordering::Acquire) {
            break;
        }
        match scan_flags.try_consume(lld_args, &mut scan_i, &mut sink) {
            Ok(true) => continue,
            Ok(false) => {}
            Err(_) => break,
        }
        let arg_idx = scan_i;
        let arg = &lld_args[arg_idx];
        scan_i += 1;

        let arg_path = Path::new(arg);
        let file_name = arg_path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if file_name.ends_with(".rlib") && !is_excluded_builtins_rlib(arg_path) {
            match resolve_sandbox_arg_to_host_file(arg, sandbox_cwd, roots) {
                Ok(ResolvedSandboxFile::ReadOnly {
                    host_path,
                    canonical_manifest_key,
                }) => {
                    let in_input_manifest = canonical_manifest_key
                        .as_deref()
                        .is_some_and(|k| input_rlib_digests.contains_key(k));
                    let rlib_digest = match canonical_manifest_key
                        .as_deref()
                        .and_then(|k| input_rlib_digests.get(k))
                    {
                        Some(digest) => digest.clone(),
                        None => match cache.resolve_immutable_rlib_digest(
                            &host_path,
                            canonical_manifest_key.is_none(),
                            cancel,
                        ) {
                            Ok(digest) => digest,
                            Err(_) => break,
                        },
                    };
                    let key = RlibUnpackCacheKey {
                        rlib_digest,
                        extract_embedded_llvmbc,
                        split_llvm_major,
                        split_uniquified,
                    };
                    resolved_by_arg_idx.insert(
                        arg_idx,
                        (host_path.clone(), key.clone(), in_input_manifest),
                    );
                    if seen_keys.insert(key.clone()) {
                        let file_len = fs::metadata(&host_path).map_or(0, |m| m.len());
                        unique_rlibs.push((
                            arg_idx,
                            host_path,
                            key,
                            file_len,
                            in_input_manifest,
                        ));
                    } else if in_input_manifest
                        && let Some(existing) = unique_rlibs.iter_mut().find(|u| u.2 == key)
                    {
                        existing.4 = true;
                    }
                }
                Ok(ResolvedSandboxFile::Writable { .. }) => continue,
                Err(_) => break,
            }
        }
    }

    let mut prewarmed_by_key: HashMap<RlibUnpackCacheKey, (PathBuf, CachedRlibManifest, bool)> =
        HashMap::new();
    let mut counted_first_touch: HashSet<RlibUnpackCacheKey> = HashSet::new();

    if unique_rlibs.len() >= 2 {
        unique_rlibs.sort_by(|a, b| b.3.cmp(&a.3).then_with(|| a.0.cmp(&b.0)));
        let worker_count = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .min(MAX_PARALLEL_STAGE_RLIB_WORKERS)
            .min(unique_rlibs.len())
            .max(1);
        let local_stop = AtomicBool::new(false);
        let next_idx = AtomicUsize::new(0);
        let prewarmed_out: Mutex<HashMap<RlibUnpackCacheKey, (PathBuf, CachedRlibManifest, bool)>> =
            Mutex::new(HashMap::with_capacity(unique_rlibs.len()));
        let pins_out: Mutex<Vec<RlibUnpackPinGuard>> =
            Mutex::new(Vec::with_capacity(unique_rlibs.len()));

        std::thread::scope(|s| {
            for _ in 0..worker_count {
                let unique_rlibs = &unique_rlibs;
                let local_stop = &local_stop;
                let next_idx = &next_idx;
                let prewarmed_out = &prewarmed_out;
                let pins_out = &pins_out;
                let stats_ref = &stats;
                s.spawn(move || {
                    while !local_stop.load(Ordering::Acquire) && !cancel.load(Ordering::Acquire) {
                        let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                        let Some((_, host_path, key, _, in_input_manifest)) = unique_rlibs.get(idx)
                        else {
                            break;
                        };
                        let fetcher_ref = if *in_input_manifest {
                            remote_fetcher.map(|f| f.as_ref())
                        } else {
                            None
                        };
                        let publisher_ref = if *in_input_manifest {
                            split_publisher
                        } else {
                            None
                        };
                        match cache.get_or_unpack_and_pin_with_split_and_remote_stats(
                            host_path,
                            key,
                            max_staged_bytes,
                            split_tools,
                            fetcher_ref,
                            publisher_ref,
                            cancel,
                            Some(stats_ref),
                        ) {
                            Ok((entry_dir, manifest, pin, cache_hit)) => {
                                prewarmed_out
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .insert(key.clone(), (entry_dir, manifest, cache_hit));
                                pins_out.lock().unwrap_or_else(|e| e.into_inner()).push(pin);
                            }
                            Err(_) => {
                                local_stop.store(true, Ordering::Release);
                                break;
                            }
                        }
                    }
                });
            }
        });

        pins.extend(pins_out.into_inner().unwrap_or_else(|e| e.into_inner()));
        prewarmed_by_key = prewarmed_out
            .into_inner()
            .unwrap_or_else(|e| e.into_inner());
    }

    let mut i = 0;
    while i < lld_args.len() {
        if cancel.load(Ordering::Acquire) {
            return Err(UnpackRlibsError::Fallback(
                "DTLTO input staging cancelled".to_string(),
            ));
        }

        if flags.try_consume(lld_args, &mut i, &mut rewritten_args)? {
            continue;
        }
        let arg = &lld_args[i];

        let arg_path = Path::new(arg);
        let file_name = arg_path.file_name().and_then(|n| n.to_str()).unwrap_or("");

        if is_excluded_builtins_rlib(arg_path) {
            rewritten_args.push(arg.clone());
            i += 1;
            continue;
        }

        if file_name.ends_with(".rlib") {
            enum StagedRlibEntry<'a> {
                Borrowed(&'a Path, &'a CachedRlibManifest),
                Owned(PathBuf, CachedRlibManifest),
            }
            impl<'a> StagedRlibEntry<'a> {
                fn as_parts(&self) -> (&Path, &CachedRlibManifest) {
                    match self {
                        Self::Borrowed(dir, m) => (dir, m),
                        Self::Owned(dir, m) => (dir.as_path(), m),
                    }
                }
            }

            let (host_path, entry, effective_hit) =
                if let Some((host_path, key, in_input_manifest)) = resolved_by_arg_idx.remove(&i)
                {
                    if let Some((entry_dir, manifest, was_hit)) = prewarmed_by_key.get(&key) {
                        let effective_hit = if counted_first_touch.insert(key) {
                            *was_hit
                        } else {
                            true
                        };
                        (
                            host_path,
                            StagedRlibEntry::Borrowed(entry_dir.as_path(), manifest),
                            effective_hit,
                        )
                    } else {
                        let (entry_dir, manifest, pin, cache_hit) = cache
                            .get_or_unpack_and_pin_with_split_and_remote_stats(
                                &host_path,
                                &key,
                                max_staged_bytes,
                                split_tools,
                                if in_input_manifest {
                                    remote_fetcher.map(|f| f.as_ref())
                                } else {
                                    None
                                },
                                if in_input_manifest {
                                    split_publisher
                                } else {
                                    None
                                },
                                cancel,
                                Some(&stats),
                            )?;
                        pins.push(pin);
                        (
                            host_path,
                            StagedRlibEntry::Owned(entry_dir, manifest),
                            cache_hit,
                        )
                    }
                } else {
                    match resolve_sandbox_arg_to_host_file(arg, sandbox_cwd, roots)? {
                        ResolvedSandboxFile::ReadOnly {
                            host_path,
                            canonical_manifest_key,
                        } => {
                            let in_input_manifest = canonical_manifest_key
                                .as_deref()
                                .is_some_and(|k| input_rlib_digests.contains_key(k));
                            let rlib_digest = match canonical_manifest_key
                                .as_deref()
                                .and_then(|k| input_rlib_digests.get(k))
                            {
                                Some(digest) => digest.clone(),
                                None => cache.resolve_immutable_rlib_digest(
                                    &host_path,
                                    canonical_manifest_key.is_none(),
                                    cancel,
                                )?,
                            };
                            let key = RlibUnpackCacheKey {
                                rlib_digest,
                                extract_embedded_llvmbc,
                                split_llvm_major,
                                split_uniquified,
                            };
                            let (entry_dir, manifest, pin, cache_hit) = cache
                                .get_or_unpack_and_pin_with_split_and_remote_stats(
                                    &host_path,
                                    &key,
                                    max_staged_bytes,
                                    split_tools,
                                    if in_input_manifest {
                                        remote_fetcher.map(|f| f.as_ref())
                                    } else {
                                        None
                                    },
                                    if in_input_manifest {
                                        split_publisher
                                    } else {
                                        None
                                    },
                                    cancel,
                                    Some(&stats),
                                )?;
                            pins.push(pin);
                            (
                                host_path,
                                StagedRlibEntry::Owned(entry_dir, manifest),
                                cache_hit,
                            )
                        }
                        ResolvedSandboxFile::Writable { root_dir, rel_path } => {
                            let file = crate::worker::safe_fs::open_confined_regular_file(
                                &root_dir,
                                &rel_path,
                            )
                            .map_err(|e| {
                                UnpackRlibsError::Fallback(format!(
                                    "failed safely opening writable .rlib {}: {e}",
                                    root_dir.join(&rel_path).display()
                                ))
                            })?;
                            let writable_started = Instant::now();
                            unpack_single_rlib_direct(
                                file,
                                arg,
                                &root_dir.join(&rel_path),
                                flags.in_start_lib,
                                flags.whole_archive,
                                extract_embedded_llvmbc,
                                dtlto_host_dir,
                                canonical_base,
                                max_staged_bytes,
                                &mut staged_dir_created,
                                &mut native_dir_created,
                                &mut staged_total_bytes,
                                &mut staged_bitcode_count,
                                &mut staged_native_count,
                                &mut bitcode_digest_counts,
                                Some(&mut staged_bc_digests),
                                &mut next_archive_idx,
                                &mut rewritten_args,
                                Some(cancel),
                            )?;
                            let writable_ms =
                                u64::try_from(writable_started.elapsed().as_millis())
                                    .unwrap_or(u64::MAX);
                            stats.record_rlib_timing(&root_dir.join(&rel_path), writable_ms, 0);
                            i += 1;
                            continue;
                        }
                    }
                };

            if effective_hit {
                cache_hits += 1;
            } else {
                cache_misses += 1;
            }

            let (entry_dir, manifest) = entry.as_parts();
            if manifest.pure_native {
                if effective_hit {
                    pure_native_hits += 1;
                }
                rewritten_args.push(arg.clone());
                i += 1;
                continue;
            }

            let stage_member_started = Instant::now();
            stage_cached_rlib_manifest_members(
                entry_dir,
                manifest,
                &host_path,
                flags.in_start_lib,
                flags.whole_archive,
                dtlto_host_dir,
                canonical_base,
                max_staged_bytes,
                &mut staged_dir_created,
                &mut native_dir_created,
                &mut staged_total_bytes,
                &mut staged_bitcode_count,
                &mut staged_native_count,
                &mut bitcode_digest_counts,
                &mut staged_bc_digests,
                &mut next_archive_idx,
                &mut rewritten_args,
                cancel,
            )?;
            let stage_member_ms =
                u64::try_from(stage_member_started.elapsed().as_millis()).unwrap_or(u64::MAX);
            let max_ways = manifest
                .split_members
                .iter()
                .map(|m| m.slices.len())
                .max()
                .unwrap_or(0);
            stats.record_rlib_timing(&host_path, stage_member_ms, max_ways);
            i += 1;
            continue;
        }

        if file_name.ends_with(".o") {
            let (mut file, file_len, display_path) =
                match resolve_sandbox_arg_to_host_file(arg, sandbox_cwd, roots)? {
                    ResolvedSandboxFile::ReadOnly { host_path, .. } => {
                        let (file, meta) = open_nonblocking_regular_file(&host_path)?;
                        let len = meta.len();
                        (file, len, host_path)
                    }
                    ResolvedSandboxFile::Writable { root_dir, rel_path } => {
                        let file = crate::worker::safe_fs::open_confined_regular_file(
                            &root_dir,
                            &rel_path,
                        )
                        .map_err(|e| {
                            UnpackRlibsError::Fallback(format!(
                                "failed safely opening writable positional object {}: {e}",
                                root_dir.join(&rel_path).display()
                            ))
                        })?;
                        let len = file
                            .metadata()
                            .map_err(|e| {
                                UnpackRlibsError::Fallback(format!(
                                    "failed statting positional object {}: {e}",
                                    root_dir.join(&rel_path).display()
                                ))
                            })?
                            .len();
                        (file, len, root_dir.join(&rel_path))
                    }
                };
            let is_bc = is_llvm_bitcode_reader(&mut file, 0, file_len).map_err(|e| {
                UnpackRlibsError::Fallback(format!(
                    "failed reading positional object {}: {e}",
                    display_path.display()
                ))
            })?;
            if is_bc {
                let staged_path = stage_bitcode_slice(
                    &mut file,
                    0,
                    file_len,
                    dtlto_host_dir,
                    canonical_base,
                    max_staged_bytes,
                    &mut staged_dir_created,
                    &mut staged_total_bytes,
                    &mut staged_bitcode_count,
                    &mut bitcode_digest_counts,
                    Some(&mut staged_bc_digests),
                    Some(cancel),
                )?;
                rewritten_args.push(staged_path);
                i += 1;
                continue;
            }
        }

        rewritten_args.push(arg.clone());
        i += 1;
    }

    cache.flush_host_file_digests();
    stats.local_hits.store(cache_hits, Ordering::Relaxed);
    let stage_breakdown = stats.format_compact();

    Ok(HostStageOutcome {
        outcome: UnpackRlibsOutcome {
            rewritten_args,
            staged_bitcode_count,
            staged_native_count,
            staged_total_bytes,
        },
        pins,
        cache_hits,
        cache_misses,
        pure_native_hits,
        staged_bc_digests,
        stage_breakdown,
    })
}

struct ResolvedLocalRlib {
    entry_dir: PathBuf,
    manifest: CachedRlibManifest,
    pin: Option<RlibUnpackPinGuard>,
    cache_hit: bool,
}

fn resolve_single_local_rlib(
    abs_path: &Path,
    max_staged_bytes: u64,
    precomputed_rlib_digests: &HashMap<PathBuf, String>,
    cache: &Arc<RlibUnpackCache>,
    cancel: &AtomicBool,
    split_tools: Option<&crate::worker::clang::LlvmSplitTools>,
    stats: &StageBreakdownStats,
) -> Result<ResolvedLocalRlib, UnpackRlibsError> {
    let canon_key = fs::canonicalize(abs_path).unwrap_or_else(|_| abs_path.to_path_buf());
    let rlib_digest = match precomputed_rlib_digests
        .get(&canon_key)
        .or_else(|| precomputed_rlib_digests.get(abs_path))
    {
        Some(digest) => digest.clone(),
        None => cache.resolve_immutable_rlib_digest(abs_path, true, cancel)?,
    };
    let key = RlibUnpackCacheKey {
        rlib_digest,
        extract_embedded_llvmbc: false,
        split_llvm_major: split_tools.map_or(0, |t| t.llvm_major),
        split_uniquified: split_tools.is_some_and(|t| t.supports_uniquified_split()),
    };
    let (entry_dir, manifest, pin, cache_hit) = cache
        .get_or_unpack_and_pin_with_split_and_remote_stats(
            abs_path,
            &key,
            max_staged_bytes,
            split_tools,
            None,
            None,
            cancel,
            Some(stats),
        )?;
    Ok(ResolvedLocalRlib {
        entry_dir,
        manifest,
        pin: Some(pin),
        cache_hit,
    })
}

/// Host-path DTLTO input staging companion for local-leader DTLTO (`M6b`).
///
/// Reuses `RlibUnpackCache` with `extract_embedded_llvmbc: false`, resolves `.rlib` and `.o` paths
/// relative to `host_cwd`, hardlinks cached bitcode/native members into `dtlto_host_dir`, and
/// stages raw bitcode `.o`/`.rcgu.o` objects as `<canonical_dtlto_dir>/<blake3>.bc`.
#[allow(clippy::too_many_arguments)]
pub fn stage_local_dtlto_inputs_with_cache(
    lld_args: &[String],
    host_cwd: &Path,
    dtlto_host_dir: &Path,
    canonical_dtlto_dir: &str,
    max_staged_bytes: u64,
    precomputed_rlib_digests: &HashMap<PathBuf, String>,
    cache: &Arc<RlibUnpackCache>,
    cancel: &AtomicBool,
    split_tools: Option<&crate::worker::clang::LlvmSplitTools>,
) -> Result<HostStageOutcome, UnpackRlibsError> {
    if cancel.load(Ordering::Acquire) {
        return Err(UnpackRlibsError::Fallback(
            "DTLTO input staging cancelled".to_string(),
        ));
    }

    // Dry scan to collect distinct non-excluded .rlib paths for parallel digest + unpack.
    let mut scan_flags = LldLinkFlagState::default();
    let mut scratch_args = Vec::with_capacity(lld_args.len());
    let mut unique_rlibs: Vec<PathBuf> = Vec::new();
    let mut seen_rlibs: HashSet<PathBuf> = HashSet::new();
    let mut scan_i = 0;
    while scan_i < lld_args.len() {
        if scan_flags.try_consume(lld_args, &mut scan_i, &mut scratch_args)? {
            continue;
        }
        let arg = &lld_args[scan_i];
        let abs_path = if Path::new(arg).is_absolute() {
            PathBuf::from(arg)
        } else {
            host_cwd.join(arg)
        };
        let file_name = abs_path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if !is_excluded_builtins_rlib(&abs_path)
            && file_name.ends_with(".rlib")
            && seen_rlibs.insert(abs_path.clone())
        {
            unique_rlibs.push(abs_path);
        }
        scan_i += 1;
    }

    let stats = StageBreakdownStats::default();
    let mut resolved_rlibs: HashMap<PathBuf, ResolvedLocalRlib> =
        HashMap::with_capacity(unique_rlibs.len());
    if unique_rlibs.len() > 1 {
        let num_workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(1, 8)
            .min(unique_rlibs.len());
        let next_idx = AtomicUsize::new(0);
        let local_abort = AtomicBool::new(false);
        let slots: Vec<Mutex<Option<Result<ResolvedLocalRlib, UnpackRlibsError>>>> =
            (0..unique_rlibs.len()).map(|_| Mutex::new(None)).collect();

        std::thread::scope(|s| {
            for _ in 0..num_workers {
                let stats_ref = &stats;
                s.spawn(|| {
                    loop {
                        if local_abort.load(Ordering::Acquire) {
                            break;
                        }
                        if cancel.load(Ordering::Acquire) {
                            local_abort.store(true, Ordering::Release);
                            break;
                        }
                        let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                        if idx >= unique_rlibs.len() {
                            break;
                        }
                        let res = resolve_single_local_rlib(
                            &unique_rlibs[idx],
                            max_staged_bytes,
                            precomputed_rlib_digests,
                            cache,
                            cancel,
                            split_tools,
                            stats_ref,
                        );
                        if res.is_err() {
                            local_abort.store(true, Ordering::Release);
                        }
                        *slots[idx].lock().unwrap_or_else(|e| e.into_inner()) = Some(res);
                    }
                });
            }
        });

        for (idx, path) in unique_rlibs.into_iter().enumerate() {
            let slot_res = slots[idx].lock().unwrap_or_else(|e| e.into_inner()).take();
            match slot_res {
                Some(Ok(resolved)) => {
                    resolved_rlibs.insert(path, resolved);
                }
                Some(Err(err)) => return Err(err),
                None => {
                    return Err(UnpackRlibsError::Fallback(
                        "DTLTO input staging cancelled".to_string(),
                    ));
                }
            }
        }
    }

    let canonical_base = canonical_dtlto_dir.trim_end_matches('/');
    let mut rewritten_args = Vec::with_capacity(lld_args.len());
    let mut flags = LldLinkFlagState::default();

    let mut staged_bitcode_count: usize = 0;
    let mut staged_native_count: usize = 0;
    let mut staged_total_bytes: u64 = 0;
    let mut bitcode_digest_counts: HashMap<String, usize> = HashMap::new();
    let mut staged_bc_digests: HashMap<String, (String, u64)> = HashMap::new();
    let mut staged_dir_created = false;
    let mut native_dir_created = false;
    let mut next_archive_idx: usize = 0;

    let mut pins: Vec<RlibUnpackPinGuard> = Vec::new();
    let mut cache_hits: usize = 0;
    let mut cache_misses: usize = 0;
    let mut pure_native_hits: usize = 0;
    let stats = StageBreakdownStats::default();

    let mut i = 0;
    while i < lld_args.len() {
        if cancel.load(Ordering::Acquire) {
            return Err(UnpackRlibsError::Fallback(
                "DTLTO input staging cancelled".to_string(),
            ));
        }

        if flags.try_consume(lld_args, &mut i, &mut rewritten_args)? {
            continue;
        }
        let arg = &lld_args[i];

        let abs_path = if Path::new(arg).is_absolute() {
            PathBuf::from(arg)
        } else {
            host_cwd.join(arg)
        };
        let file_name = abs_path.file_name().and_then(|n| n.to_str()).unwrap_or("");

        if is_excluded_builtins_rlib(&abs_path) {
            rewritten_args.push(arg.clone());
            i += 1;
            continue;
        }

        if file_name.ends_with(".rlib") {
            if !resolved_rlibs.contains_key(&abs_path) {
                let resolved = resolve_single_local_rlib(
                    &abs_path,
                    max_staged_bytes,
                    precomputed_rlib_digests,
                    cache,
                    cancel,
                    split_tools,
                    &stats,
                )?;
                resolved_rlibs.insert(abs_path.clone(), resolved);
            }
            let resolved = resolved_rlibs
                .get_mut(&abs_path)
                .expect("resolved_rlibs entry inserted above");
            if let Some(pin) = resolved.pin.take() {
                pins.push(pin);
                if resolved.cache_hit {
                    cache_hits += 1;
                } else {
                    cache_misses += 1;
                }
                if resolved.manifest.pure_native && resolved.cache_hit {
                    pure_native_hits += 1;
                }
            } else {
                // Repeated .rlib occurrence on command line: already pinned and cached above.
                cache_hits += 1;
                if resolved.manifest.pure_native {
                    pure_native_hits += 1;
                }
            }

            if resolved.manifest.pure_native {
                rewritten_args.push(arg.clone());
                i += 1;
                continue;
            }

            let stage_member_started = Instant::now();
            stage_cached_rlib_manifest_members(
                &resolved.entry_dir,
                &resolved.manifest,
                &abs_path,
                flags.in_start_lib,
                flags.whole_archive,
                dtlto_host_dir,
                canonical_base,
                max_staged_bytes,
                &mut staged_dir_created,
                &mut native_dir_created,
                &mut staged_total_bytes,
                &mut staged_bitcode_count,
                &mut staged_native_count,
                &mut bitcode_digest_counts,
                &mut staged_bc_digests,
                &mut next_archive_idx,
                &mut rewritten_args,
                cancel,
            )?;
            let stage_member_ms =
                u64::try_from(stage_member_started.elapsed().as_millis()).unwrap_or(u64::MAX);
            let max_ways = resolved
                .manifest
                .split_members
                .iter()
                .map(|m| m.slices.len())
                .max()
                .unwrap_or(0);
            stats.record_rlib_timing(&abs_path, stage_member_ms, max_ways);
            i += 1;
            continue;
        }

        if file_name.ends_with(".o") {
            let (mut file, meta) = open_nonblocking_regular_file(&abs_path)?;
            let file_len = meta.len();
            let is_bc = is_llvm_bitcode_reader(&mut file, 0, file_len).map_err(|e| {
                UnpackRlibsError::Fallback(format!(
                    "failed reading positional object {}: {e}",
                    abs_path.display()
                ))
            })?;
            if is_bc {
                let staged_path = stage_bitcode_slice(
                    &mut file,
                    0,
                    file_len,
                    dtlto_host_dir,
                    canonical_base,
                    max_staged_bytes,
                    &mut staged_dir_created,
                    &mut staged_total_bytes,
                    &mut staged_bitcode_count,
                    &mut bitcode_digest_counts,
                    Some(&mut staged_bc_digests),
                    Some(cancel),
                )?;
                rewritten_args.push(staged_path);
                i += 1;
                continue;
            }
        }

        rewritten_args.push(arg.clone());
        i += 1;
    }

    cache.flush_host_file_digests();
    stats.local_hits.store(cache_hits, Ordering::Relaxed);
    let stage_breakdown = stats.format_compact();

    Ok(HostStageOutcome {
        outcome: UnpackRlibsOutcome {
            rewritten_args,
            staged_bitcode_count,
            staged_native_count,
            staged_total_bytes,
        },
        pins,
        cache_hits,
        cache_misses,
        pure_native_hits,
        staged_bc_digests,
        stage_breakdown,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::worker::bitcode::LLVM_BITCODE_MAGIC;

    fn make_minimal_elf64_le_rel(payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; 64];
        out[0..4].copy_from_slice(ELF_MAGIC);
        out[4] = 2; // ELFCLASS64
        out[5] = 1; // ELFDATA2LSB
        out[6] = 1; // EV_CURRENT
        out[16..18].copy_from_slice(&1u16.to_le_bytes()); // ET_REL
        out[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        out.extend_from_slice(payload);
        out
    }

    fn make_bitcode(tag: &[u8]) -> Vec<u8> {
        let mut out = LLVM_BITCODE_MAGIC.to_vec();
        out.extend_from_slice(tag);
        out
    }

    fn push_ar_member(archive: &mut Vec<u8>, raw_name: &str, data: &[u8]) {
        let mut hdr = [b' '; 60];
        let name_bytes = raw_name.as_bytes();
        assert!(name_bytes.len() <= 16, "raw_name too long: {raw_name}");
        hdr[..name_bytes.len()].copy_from_slice(name_bytes);
        let size_str = format!("{}", data.len());
        hdr[48..48 + size_str.len()].copy_from_slice(size_str.as_bytes());
        hdr[58..60].copy_from_slice(b"`\n");
        archive.extend_from_slice(&hdr);
        archive.extend_from_slice(data);
        if (data.len() & 1) == 1 {
            archive.push(b'\n');
        }
    }

    #[test]
    fn scan_ar_members_with_symtab_reports_symtab_and_header_offsets() {
        // 1. SysV32 `/` symtab + odd-sized member + second member (verifies 2-byte alignment padding).
        let mut ar32 = b"!<arch>\n".to_vec();
        let sym32_payload = [0u8, 0, 0, 1, 0, 0, 0, 68, b'f', b'o', b'o', 0];
        push_ar_member(&mut ar32, "/", &sym32_payload);
        // Header at 8..68, payload at 68..80 (even len 12) => first member header at 80.
        push_ar_member(&mut ar32, "odd.o/", b"123");
        // Header at 80..140, payload at 140..143 (len 3) + 1 pad byte => second member header at 144.
        push_ar_member(&mut ar32, "two.o/", b"abcd");

        let mut symtabs32 = Vec::new();
        let mut members32 = Vec::new();
        let total32 = ar32.len() as u64;
        let mut cur32 = std::io::Cursor::new(ar32);
        scan_ar_members_with_symtab(
            &mut cur32,
            total32,
            |_, s| {
                symtabs32.push(s);
                Ok(())
            },
            |_, m| {
                members32.push(m);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            symtabs32,
            vec![ArSymtabSpan {
                kind: ArSymtabKind::SysV32,
                payload_offset: 8 + 60,
                payload_len: sym32_payload.len() as u64,
            }]
        );
        assert_eq!(members32.len(), 2);
        assert_eq!(members32[0].name, "odd.o");
        assert_eq!(members32[0].header_offset, 80);
        assert_eq!(members32[0].payload_offset, 140);
        assert_eq!(members32[0].payload_len, 3);
        assert_eq!(members32[1].name, "two.o");
        assert_eq!(members32[1].header_offset, 144);
        assert_eq!(members32[1].payload_offset, 204);
        assert_eq!(members32[1].payload_len, 4);

        // 2. `/SYM64/` symtab + odd-sized member + second member.
        let mut ar64 = b"!<arch>\n".to_vec();
        let sym64_payload = vec![0u8; 17]; // odd-length symtab payload (padded before next member)
        push_ar_member(&mut ar64, "/SYM64/", &sym64_payload);
        // Header at 8..68, payload at 68..85 + 1 pad byte => first member header at 86.
        push_ar_member(&mut ar64, "a.o/", b"x");
        // Header at 86..146, payload at 146..147 + 1 pad byte => second member header at 148.
        push_ar_member(&mut ar64, "b.o/", b"yy");

        let mut symtabs64 = Vec::new();
        let mut members64 = Vec::new();
        let total64 = ar64.len() as u64;
        let mut cur64 = std::io::Cursor::new(ar64);
        scan_ar_members_with_symtab(
            &mut cur64,
            total64,
            |_, s| {
                symtabs64.push(s);
                Ok(())
            },
            |_, m| {
                members64.push(m);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            symtabs64,
            vec![ArSymtabSpan {
                kind: ArSymtabKind::Sym64,
                payload_offset: 8 + 60,
                payload_len: sym64_payload.len() as u64,
            }]
        );
        assert_eq!(members64.len(), 2);
        assert_eq!(members64[0].name, "a.o");
        assert_eq!(members64[0].header_offset, 86);
        assert_eq!(members64[0].payload_offset, 146);
        assert_eq!(members64[0].payload_len, 1);
        assert_eq!(members64[1].name, "b.o");
        assert_eq!(members64[1].header_offset, 148);
        assert_eq!(members64[1].payload_offset, 208);
        assert_eq!(members64[1].payload_len, 2);
    }

    #[test]
    fn unpack_rlibs_preserves_whole_archive_excludes_builtins_isolates_native_and_handles_ar_variants()
    {
        let tmp = tempfile::tempdir().unwrap();
        let work = tmp.path().join("work");
        let stage = tmp.path().join("stage");
        fs::create_dir_all(&work).unwrap();

        let elf1 = make_minimal_elf64_le_rel(b"native-stub-one");
        let elf2 = make_minimal_elf64_le_rel(b"native-stub-two");
        let elf_rmeta_link = make_minimal_elf64_le_rel(b"elf-rmeta-link");
        let bc_a = make_bitcode(b"module-alpha");
        let bc_b = make_bitcode(b"module-beta");
        let bc_pos = make_bitcode(b"positional-main");

        let digest_a = blake3::hash(&bc_a).to_hex().to_string();
        let digest_b = blake3::hash(&bc_b).to_hex().to_string();
        let digest_pos = blake3::hash(&bc_pos).to_hex().to_string();

        // 1. GNU `//` long-name rlib with lib.rmeta + ELF-headed lib.rmeta-link + bitcode + duplicate native stub.o
        let mut gnu_rlib = b"!<arch>\n".to_vec();
        push_ar_member(&mut gnu_rlib, "/", b"\0\0\0\0");
        push_ar_member(
            &mut gnu_rlib,
            "//",
            b"very_long_crate_name.cgu0.rcgu.o/\nvery_long_crate_name.cgu1.rcgu.o/\n",
        );
        push_ar_member(&mut gnu_rlib, "lib.rmeta/", b"rmeta-bytes");
        push_ar_member(&mut gnu_rlib, "lib.rmeta-link/", &elf_rmeta_link);
        push_ar_member(&mut gnu_rlib, "/0", &bc_a);
        push_ar_member(&mut gnu_rlib, "/34", &bc_b);
        push_ar_member(&mut gnu_rlib, "stub.o/", &elf1);
        fs::write(work.join("libfoo-1234.rlib"), &gnu_rlib).unwrap();

        // 2. BSD `#1/<len>` rlib with identical-byte bitcode `bc_a` + duplicate native `stub.o`
        let mut bsd_rlib = b"!<arch>\n".to_vec();
        let bsd_name_bc = b"bsd_long_member_name.cgu0.rcgu.o\0";
        let mut bsd_bc_payload = bsd_name_bc.to_vec();
        bsd_bc_payload.extend_from_slice(&bc_a);
        push_ar_member(
            &mut bsd_rlib,
            &format!("#1/{}", bsd_name_bc.len()),
            &bsd_bc_payload,
        );
        let bsd_name_nat = b"stub.o\0\0";
        let mut bsd_nat_payload = bsd_name_nat.to_vec();
        bsd_nat_payload.extend_from_slice(&elf2);
        push_ar_member(
            &mut bsd_rlib,
            &format!("#1/{}", bsd_name_nat.len()),
            &bsd_nat_payload,
        );
        fs::write(work.join("libbar-5678.rlib"), &bsd_rlib).unwrap();

        // 3. Excluded builtins rlibs (even if they contain bitcode)
        let mut builtins_rlib = b"!<arch>\n".to_vec();
        push_ar_member(&mut builtins_rlib, "builtins.rcgu.o/", &bc_a);
        fs::write(work.join("libcompiler_builtins-aaaa.rlib"), &builtins_rlib).unwrap();
        fs::write(work.join("libprofiler_builtins-bbbb.rlib"), &builtins_rlib).unwrap();

        // 4. Pure-native rlib (zero bitcode members)
        let mut native_rlib = b"!<arch>\n".to_vec();
        push_ar_member(&mut native_rlib, "lib.rmeta/", b"meta");
        push_ar_member(&mut native_rlib, "pure.o/", &elf1);
        fs::write(work.join("libnative_only.rlib"), &native_rlib).unwrap();

        // 5. Positional bitcode .o and native .o
        fs::write(work.join("main.rcgu.o"), &bc_pos).unwrap();
        fs::write(work.join("crt_native.o"), &elf1).unwrap();

        let args = vec![
            "-o".to_string(),
            "libfoo-1234.rlib".to_string(), // value of -o must NOT be unpacked!
            "main.rcgu.o".to_string(),
            "crt_native.o".to_string(),
            "libfoo-1234.rlib".to_string(),
            "--push-state".to_string(),
            "--whole-archive".to_string(),
            "libbar-5678.rlib".to_string(),
            "--pop-state".to_string(),
            "libcompiler_builtins-aaaa.rlib".to_string(),
            "libprofiler_builtins-bbbb.rlib".to_string(),
            "libnative_only.rlib".to_string(),
            "-l".to_string(),
            "c".to_string(),
        ];

        let outcome = unpack_rlibs_for_dtlto(
            &args,
            &stage,
            "/__shardc__/dtlto",
            DEFAULT_MAX_DTLTO_STAGED_BYTES,
            &work,
            false,
        )
        .expect("unpack should succeed");

        // 4 bitcode files (bc_pos, bc_a, bc_b, bc_a_1), 2 native .o files (elf1, elf2)
        assert_eq!(outcome.staged_bitcode_count, 4);
        assert_eq!(outcome.staged_native_count, 2);
        // Identical bc_a second copy was hardlinked (0 extra disk bytes!)
        let expected_bytes = (bc_pos.len() + bc_a.len() + bc_b.len() + elf1.len() + elf2.len()) as u64;
        assert_eq!(outcome.staged_total_bytes, expected_bytes);

        let expected_args = vec![
            "-o".to_string(),
            "libfoo-1234.rlib".to_string(),
            format!("/__shardc__/dtlto/{digest_pos}.bc"),
            "crt_native.o".to_string(),
            "--start-lib".to_string(),
            format!("/__shardc__/dtlto/{digest_a}.bc"),
            format!("/__shardc__/dtlto/{digest_b}.bc"),
            format!(
                "/__shardc__/dtlto/native/0_2_{}.o",
                blake3::hash(&elf1).to_hex()
            ),
            "--end-lib".to_string(),
            "--push-state".to_string(),
            "--whole-archive".to_string(),
            format!("/__shardc__/dtlto/{digest_a}_1.bc"),
            format!(
                "/__shardc__/dtlto/native/1_1_{}.o",
                blake3::hash(&elf2).to_hex()
            ),
            "--pop-state".to_string(),
            "libcompiler_builtins-aaaa.rlib".to_string(),
            "libprofiler_builtins-bbbb.rlib".to_string(),
            "libnative_only.rlib".to_string(),
            "-l".to_string(),
            "c".to_string(),
        ];
        assert_eq!(outcome.rewritten_args, expected_args);

        // Verify hardlink on disk for <H>.bc -> <H>_1.bc
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let m0 = fs::metadata(stage.join(format!("{digest_a}.bc"))).unwrap();
            let m1 = fs::metadata(stage.join(format!("{digest_a}_1.bc"))).unwrap();
            assert_eq!(m0.ino(), m1.ino());
            assert_eq!(m0.nlink(), 2);
        }
        assert_eq!(fs::read(stage.join(format!("{digest_a}_1.bc"))).unwrap(), bc_a);
        assert_eq!(fs::read(stage.join(format!("{digest_pos}.bc"))).unwrap(), bc_pos);

        // 6. Test ELF-headed lib.rmeta-link skipping with NO native/.o staged
        let stage_no_native = tmp.path().join("stage_no_native");
        let mut rlib_rmeta_only = b"!<arch>\n".to_vec();
        push_ar_member(&mut rlib_rmeta_only, "lib.rmeta/", b"meta");
        push_ar_member(&mut rlib_rmeta_only, "lib.rmeta-link/", &elf_rmeta_link);
        push_ar_member(&mut rlib_rmeta_only, "cgu.rcgu.o/", &bc_a);
        fs::write(work.join("librmeta_link.rlib"), &rlib_rmeta_only).unwrap();
        let res_no_nat = unpack_rlibs_for_dtlto(
            &["librmeta_link.rlib".to_string()],
            &stage_no_native,
            "/__shardc__/dtlto",
            DEFAULT_MAX_DTLTO_STAGED_BYTES,
            &work,
            false,
        )
        .unwrap();
        assert_eq!(res_no_nat.staged_bitcode_count, 1);
        assert_eq!(res_no_nat.staged_native_count, 0);
        assert!(!stage_no_native.join("native").exists());

        // 7. Unknown non-ELF member fails closed
        let mut bad_rlib = b"!<arch>\n".to_vec();
        push_ar_member(&mut bad_rlib, "weird.bin/", b"not-elf-or-bc");
        fs::write(work.join("libbad.rlib"), &bad_rlib).unwrap();
        assert!(matches!(
            unpack_rlibs_for_dtlto(
                &["libbad.rlib".to_string()],
                &tmp.path().join("stage_bad"),
                "/__shardc__/dtlto",
                DEFAULT_MAX_DTLTO_STAGED_BYTES,
                &work,
                false,
            ),
            Err(UnpackRlibsError::Fallback(_))
        ));

        // 8. Thin archive !<thin>\n fails closed
        fs::write(work.join("libthin.rlib"), b"!<thin>\n").unwrap();
        assert!(matches!(
            unpack_rlibs_for_dtlto(
                &["libthin.rlib".to_string()],
                &tmp.path().join("stage_thin"),
                "/__shardc__/dtlto",
                DEFAULT_MAX_DTLTO_STAGED_BYTES,
                &work,
                false,
            ),
            Err(UnpackRlibsError::Fallback(_))
        ));

        // 9. Unbalanced --pop-state fails closed
        assert!(matches!(
            unpack_rlibs_for_dtlto(
                &["--pop-state".to_string()],
                &tmp.path().join("stage_pop"),
                "/__shardc__/dtlto",
                DEFAULT_MAX_DTLTO_STAGED_BYTES,
                &work,
                false,
            ),
            Err(UnpackRlibsError::Fallback(_))
        ));

        // 10. Nested --start-lib with unpackable .rlib fails closed
        assert!(matches!(
            unpack_rlibs_for_dtlto(
                &[
                    "--start-lib".to_string(),
                    "librmeta_link.rlib".to_string(),
                    "--end-lib".to_string(),
                ],
                &tmp.path().join("stage_start_lib"),
                "/__shardc__/dtlto",
                DEFAULT_MAX_DTLTO_STAGED_BYTES,
                &work,
                false,
            ),
            Err(UnpackRlibsError::Fallback(_))
        ));

        // 11. Unified max_staged_bytes cap across bitcode + native + positional .o
        let cap_stage = tmp.path().join("stage_cap");
        let cap_err = unpack_rlibs_for_dtlto(
            &args,
            &cap_stage,
            "/__shardc__/dtlto",
            expected_bytes - 1,
            &work,
            false,
        )
        .expect_err("cap exceeded must fail closed");
        assert!(matches!(cap_err, UnpackRlibsError::Fallback(_)));
    }

    fn make_elf64_le_with_llvmbc(llvmbc_payload: Option<&[u8]>) -> Vec<u8> {
        let shstrtab: &[u8] = if llvmbc_payload.is_some() {
            b"\0.shstrtab\0.llvmbc\0"
        } else {
            b"\0.shstrtab\0.text\0"
        };
        let sec_data = llvmbc_payload.unwrap_or(b"\xc3");
        let sec_off = 64usize;
        let shstrtab_off = sec_off + sec_data.len();
        let shdr_off = (shstrtab_off + shstrtab.len() + 7) & !7;
        let shnum = 3usize;
        let mut buf = vec![0u8; shdr_off + shnum * 64];

        buf[0..4].copy_from_slice(ELF_MAGIC);
        buf[4] = 2; // ELFCLASS64
        buf[5] = 1; // ELFDATA2LSB
        buf[6] = 1; // EV_CURRENT
        buf[16..18].copy_from_slice(&1u16.to_le_bytes()); // ET_REL
        buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        buf[20..24].copy_from_slice(&1u32.to_le_bytes());
        buf[40..48].copy_from_slice(&(shdr_off as u64).to_le_bytes());
        buf[52..54].copy_from_slice(&64u16.to_le_bytes());
        buf[58..60].copy_from_slice(&64u16.to_le_bytes());
        buf[60..62].copy_from_slice(&(shnum as u16).to_le_bytes());
        buf[62..64].copy_from_slice(&2u16.to_le_bytes());

        buf[sec_off..sec_off + sec_data.len()].copy_from_slice(sec_data);
        buf[shstrtab_off..shstrtab_off + shstrtab.len()].copy_from_slice(shstrtab);

        let s1 = shdr_off + 64;
        buf[s1..s1 + 4].copy_from_slice(&11u32.to_le_bytes());
        buf[s1 + 4..s1 + 8].copy_from_slice(&1u32.to_le_bytes()); // SHT_PROGBITS
        buf[s1 + 8..s1 + 16].copy_from_slice(&0x8000_0000u64.to_le_bytes());
        buf[s1 + 24..s1 + 32].copy_from_slice(&(sec_off as u64).to_le_bytes());
        buf[s1 + 32..s1 + 40].copy_from_slice(&(sec_data.len() as u64).to_le_bytes());

        let s2 = shdr_off + 128;
        buf[s2..s2 + 4].copy_from_slice(&1u32.to_le_bytes());
        buf[s2 + 4..s2 + 8].copy_from_slice(&3u32.to_le_bytes()); // SHT_STRTAB
        buf[s2 + 24..s2 + 32].copy_from_slice(&(shstrtab_off as u64).to_le_bytes());
        buf[s2 + 32..s2 + 40].copy_from_slice(&(shstrtab.len() as u64).to_le_bytes());

        buf
    }

    #[test]
    fn unpack_rlibs_extracts_embedded_llvmbc_only_when_enabled_and_preserves_native_and_builtins() {
        let tmp = tempfile::tempdir().unwrap();
        let work = tmp.path().join("work");
        fs::create_dir_all(&work).unwrap();

        let embedded_bc = make_bitcode(b"embedded-cgu-0");
        let digest_bc = blake3::hash(&embedded_bc).to_hex().to_string();
        let elf_with_bc = make_elf64_le_with_llvmbc(Some(&embedded_bc));
        let elf_native_c = make_elf64_le_with_llvmbc(None);
        let native_digest = blake3::hash(&elf_native_c).to_hex().to_string();

        // Standard unmodified .rlib containing an ELF .o with .llvmbc + a native C .o without .llvmbc
        let mut mixed_rlib = b"!<arch>\n".to_vec();
        push_ar_member(&mut mixed_rlib, "lib.rmeta/", b"rmeta-bytes");
        push_ar_member(&mut mixed_rlib, "cgu0.rcgu.o/", &elf_with_bc);
        push_ar_member(&mut mixed_rlib, "c_helper.o/", &elf_native_c);
        fs::write(work.join("libmixed-1111.rlib"), &mixed_rlib).unwrap();

        // Pure-native .rlib (only native ELF without .llvmbc)
        let mut pure_native_rlib = b"!<arch>\n".to_vec();
        push_ar_member(&mut pure_native_rlib, "pure_c.o/", &elf_native_c);
        fs::write(work.join("libpure_native.rlib"), &pure_native_rlib).unwrap();

        // Excluded compiler_builtins .rlib even with .llvmbc
        let mut builtins_rlib = b"!<arch>\n".to_vec();
        push_ar_member(&mut builtins_rlib, "cb.rcgu.o/", &elf_with_bc);
        fs::write(work.join("libcompiler_builtins-9999.rlib"), &builtins_rlib).unwrap();

        let args = vec![
            "libmixed-1111.rlib".to_string(),
            "libpure_native.rlib".to_string(),
            "libcompiler_builtins-9999.rlib".to_string(),
        ];

        // 1. extract_embedded_llvmbc = false leaves ELF .o with .llvmbc untouched.
        let stage_disabled = tmp.path().join("stage_disabled");
        let out_disabled = unpack_rlibs_for_dtlto(
            &args,
            &stage_disabled,
            "/__shardc__/dtlto",
            DEFAULT_MAX_DTLTO_STAGED_BYTES,
            &work,
            false,
        )
        .expect("extract_embedded_llvmbc=false should succeed");
        assert_eq!(out_disabled.staged_bitcode_count, 0);
        assert_eq!(out_disabled.staged_native_count, 0);
        assert_eq!(out_disabled.rewritten_args, args);
        assert!(!stage_disabled.exists());

        // 2. extract_embedded_llvmbc = true extracts .llvmbc, keeps native C .o in native/,
        //    passes through pure-native .rlib and excludes libcompiler_builtins*.
        let stage_enabled = tmp.path().join("stage_enabled");
        let out_enabled = unpack_rlibs_for_dtlto(
            &args,
            &stage_enabled,
            "/__shardc__/dtlto",
            DEFAULT_MAX_DTLTO_STAGED_BYTES,
            &work,
            true,
        )
        .expect("extract_embedded_llvmbc=true should succeed");
        assert_eq!(out_enabled.staged_bitcode_count, 1);
        assert_eq!(out_enabled.staged_native_count, 1);
        assert_eq!(
            out_enabled.staged_total_bytes,
            (embedded_bc.len() + elf_native_c.len()) as u64
        );
        assert_eq!(
            out_enabled.rewritten_args,
            vec![
                "--start-lib".to_string(),
                format!("/__shardc__/dtlto/{digest_bc}.bc"),
                format!("/__shardc__/dtlto/native/0_1_{native_digest}.o"),
                "--end-lib".to_string(),
                "libpure_native.rlib".to_string(),
                "libcompiler_builtins-9999.rlib".to_string(),
            ]
        );
        assert_eq!(
            fs::read(stage_enabled.join(format!("{digest_bc}.bc"))).unwrap(),
            embedded_bc
        );
        assert_eq!(
            fs::read(stage_enabled.join(format!("native/0_1_{native_digest}.o"))).unwrap(),
            elf_native_c
        );

        // 3. Non-bitcode .llvmbc section fails closed with Fallback.
        let mut non_bc_rlib = b"!<arch>\n".to_vec();
        let bad_elf = make_elf64_le_with_llvmbc(Some(b"NOT_LLVM_BITCODE"));
        push_ar_member(&mut non_bc_rlib, "bad.rcgu.o/", &bad_elf);
        fs::write(work.join("libnon_bc_llvmbc.rlib"), &non_bc_rlib).unwrap();
        assert!(matches!(
            unpack_rlibs_for_dtlto(
                &["libnon_bc_llvmbc.rlib".to_string()],
                &tmp.path().join("stage_bad_llvmbc"),
                "/__shardc__/dtlto",
                DEFAULT_MAX_DTLTO_STAGED_BYTES,
                &work,
                true,
            ),
            Err(UnpackRlibsError::Fallback(_))
        ));
    }

    fn make_test_roots(base: &Path) -> HostStagePathRoots {
        let job_dir = base.join("job");
        let rustc_sysroot = base.join("rustc_sysroot");
        for sub in ["deps", "native", "sysroot", "src", "out", "emit", "tmp", "ws_extra"] {
            fs::create_dir_all(job_dir.join(sub)).unwrap();
        }
        fs::create_dir_all(&rustc_sysroot).unwrap();
        HostStagePathRoots {
            job_dir,
            rustc_sysroot,
            canonical_ws_rel_dir: None,
            real_manifest_dir_mount: None,
            real_out_dir_mount: None,
        }
    }

    #[test]
    fn rlib_unpack_cache_hits_hardlinks_pure_native_and_extract_flag_isolation() {
        use std::os::unix::fs::MetadataExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let cas_dir = tmp.path().join("cas");
        let cache = RlibUnpackCache::open(&cas_dir, 64 * 1024 * 1024).unwrap();
        let roots = make_test_roots(tmp.path());
        let cancel = AtomicBool::new(false);

        let bc_a = make_bitcode(b"cached-alpha");
        let bc_pos = make_bitcode(b"positional-main");
        let elf_native = make_minimal_elf64_le_rel(b"native-stub");
        let digest_a = blake3::hash(&bc_a).to_hex().to_string();
        let digest_pos = blake3::hash(&bc_pos).to_hex().to_string();
        let digest_native = blake3::hash(&elf_native).to_hex().to_string();

        // Mixed bitcode + native .rlib in deps/
        let mut mixed_rlib = b"!<arch>\n".to_vec();
        push_ar_member(&mut mixed_rlib, "lib.rmeta/", b"rmeta");
        push_ar_member(&mut mixed_rlib, "cgu0.rcgu.o/", &bc_a);
        push_ar_member(&mut mixed_rlib, "stub.o/", &elf_native);
        let mixed_path = roots.job_dir.join("deps/libmixed-1111.rlib");
        fs::write(&mixed_path, &mixed_rlib).unwrap();
        let mixed_digest = blake3::hash(&mixed_rlib).to_hex().to_string();

        // Pure-native .rlib in deps/
        let mut pure_rlib = b"!<arch>\n".to_vec();
        push_ar_member(&mut pure_rlib, "pure.o/", &elf_native);
        let pure_path = roots.job_dir.join("deps/libpure_native.rlib");
        fs::write(&pure_path, &pure_rlib).unwrap();
        let pure_digest = blake3::hash(&pure_rlib).to_hex().to_string();

        // Positional bitcode .o in emit/
        fs::write(roots.job_dir.join("emit/main.rcgu.o"), &bc_pos).unwrap();

        let mut input_rlib_digests = HashMap::new();
        input_rlib_digests.insert(
            format!("{CANONICAL_PREFIX}/deps/libmixed-1111.rlib"),
            mixed_digest.clone(),
        );
        input_rlib_digests.insert(
            format!("{CANONICAL_PREFIX}/deps/libpure_native.rlib"),
            pure_digest.clone(),
        );

        let args = vec![
            format!("{CANONICAL_PREFIX}/emit/main.rcgu.o"),
            format!("{CANONICAL_PREFIX}/deps/libmixed-1111.rlib"),
            format!("{CANONICAL_PREFIX}/deps/libpure_native.rlib"),
        ];

        // 1. Cold staging run.
        let dtlto_dir_1 = tmp.path().join("dtlto_1");
        let staged_1 = stage_dtlto_inputs_with_cache(
            &args,
            &format!("{CANONICAL_PREFIX}/emit"),
            &dtlto_dir_1,
            "/__shardc__/dtlto",
            DEFAULT_MAX_DTLTO_STAGED_BYTES,
            false,
            &roots,
            &input_rlib_digests,
            &cache,
            &cancel,
            None,
        )
        .expect("first host staging should succeed");

        assert_eq!(staged_1.cache_misses, 2);
        assert_eq!(staged_1.cache_hits, 0);
        assert_eq!(staged_1.pure_native_hits, 0);
        assert_eq!(staged_1.pins.len(), 2);
        assert_eq!(staged_1.outcome.staged_bitcode_count, 2);
        assert_eq!(staged_1.outcome.staged_native_count, 1);
        assert_eq!(
            staged_1.outcome.staged_total_bytes,
            (bc_pos.len() + bc_a.len() + elf_native.len()) as u64
        );
        assert_eq!(
            staged_1.outcome.rewritten_args,
            vec![
                format!("/__shardc__/dtlto/{digest_pos}.bc"),
                "--start-lib".to_string(),
                format!("/__shardc__/dtlto/{digest_a}.bc"),
                format!("/__shardc__/dtlto/native/0_1_{digest_native}.o"),
                "--end-lib".to_string(),
                format!("{CANONICAL_PREFIX}/deps/libpure_native.rlib"),
            ]
        );

        let staged_bc_1 = dtlto_dir_1.join(format!("{digest_a}.bc"));
        let staged_bc_meta_1 = fs::metadata(&staged_bc_1).unwrap();
        assert_eq!(staged_bc_meta_1.permissions().mode() & 0o777, 0o444);
        assert!(staged_bc_meta_1.nlink() >= 2);

        let mixed_cache_dir = cache
            .entry_dir_path(&RlibUnpackCacheKey {
                rlib_digest: mixed_digest.clone(),
                extract_embedded_llvmbc: false,
                split_llvm_major: 0,
                split_uniquified: false,
            })
            .unwrap();
        let cache_bc_meta = fs::metadata(mixed_cache_dir.join("m0.bc")).unwrap();
        assert_eq!(staged_bc_meta_1.ino(), cache_bc_meta.ino());

        // 2. Warm staging run into fresh dtlto_host_dir_2.
        let dtlto_dir_2 = tmp.path().join("dtlto_2");
        let staged_2 = stage_dtlto_inputs_with_cache(
            &args,
            &format!("{CANONICAL_PREFIX}/emit"),
            &dtlto_dir_2,
            "/__shardc__/dtlto",
            DEFAULT_MAX_DTLTO_STAGED_BYTES,
            false,
            &roots,
            &input_rlib_digests,
            &cache,
            &cancel,
            None,
        )
        .expect("second host staging should hit cache");

        assert_eq!(staged_2.cache_hits, 2);
        assert_eq!(staged_2.cache_misses, 0);
        assert_eq!(staged_2.pure_native_hits, 1);
        let staged_bc_meta_2 = fs::metadata(dtlto_dir_2.join(format!("{digest_a}.bc"))).unwrap();
        assert_eq!(staged_bc_meta_2.ino(), cache_bc_meta.ino());
        assert_eq!(staged_bc_meta_2.permissions().mode() & 0o777, 0o444);

        // 3. extract_embedded_llvmbc = false vs true uses distinct _e0 vs _e1 cache entries.
        let embedded_bc = make_bitcode(b"embedded-llvmbc");
        let digest_emb = blake3::hash(&embedded_bc).to_hex().to_string();
        let elf_with_emb = make_elf64_le_with_llvmbc(Some(&embedded_bc));
        let mut emb_rlib = b"!<arch>\n".to_vec();
        push_ar_member(&mut emb_rlib, "emb.rcgu.o/", &elf_with_emb);
        fs::write(roots.job_dir.join("deps/libemb-2222.rlib"), &emb_rlib).unwrap();
        let emb_digest = blake3::hash(&emb_rlib).to_hex().to_string();
        input_rlib_digests.insert(
            format!("{CANONICAL_PREFIX}/deps/libemb-2222.rlib"),
            emb_digest.clone(),
        );
        let emb_args = vec![format!("{CANONICAL_PREFIX}/deps/libemb-2222.rlib")];

        let out_e0 = stage_dtlto_inputs_with_cache(
            &emb_args,
            &format!("{CANONICAL_PREFIX}/emit"),
            &tmp.path().join("dtlto_e0"),
            "/__shardc__/dtlto",
            DEFAULT_MAX_DTLTO_STAGED_BYTES,
            false,
            &roots,
            &input_rlib_digests,
            &cache,
            &cancel,
            None,
        )
        .unwrap();
        assert_eq!(out_e0.outcome.rewritten_args, emb_args);
        assert_eq!(out_e0.cache_misses, 1);

        let out_e1 = stage_dtlto_inputs_with_cache(
            &emb_args,
            &format!("{CANONICAL_PREFIX}/emit"),
            &tmp.path().join("dtlto_e1"),
            "/__shardc__/dtlto",
            DEFAULT_MAX_DTLTO_STAGED_BYTES,
            true,
            &roots,
            &input_rlib_digests,
            &cache,
            &cancel,
            None,
        )
        .unwrap();
        assert_eq!(out_e1.cache_misses, 1);
        assert_eq!(
            out_e1.outcome.rewritten_args,
            vec![
                "--start-lib".to_string(),
                format!("/__shardc__/dtlto/{digest_emb}.bc"),
                "--end-lib".to_string(),
            ]
        );
        assert!(
            cache
                .entry_dir_path(&RlibUnpackCacheKey {
                    rlib_digest: emb_digest.clone(),
                    extract_embedded_llvmbc: false,
                    split_llvm_major: 0,
                    split_uniquified: false,
                })
                .unwrap()
                .exists()
        );
        assert!(
            cache
                .entry_dir_path(&RlibUnpackCacheKey {
                    rlib_digest: emb_digest,
                    extract_embedded_llvmbc: true,
                    split_llvm_major: 0,
                    split_uniquified: false,
                })
                .unwrap()
                .exists()
        );

        // 4. Duplicate bitcode digest across cached .rlib and positional .o creates {digest}_1.bc
        //    via hardlink without double-counting staged_total_bytes.
        fs::write(roots.job_dir.join("emit/dup.rcgu.o"), &bc_a).unwrap();
        let dup_dir = tmp.path().join("dtlto_dup");
        let dup_args = vec![
            format!("{CANONICAL_PREFIX}/deps/libmixed-1111.rlib"),
            format!("{CANONICAL_PREFIX}/emit/dup.rcgu.o"),
        ];
        let dup_out = stage_dtlto_inputs_with_cache(
            &dup_args,
            &format!("{CANONICAL_PREFIX}/emit"),
            &dup_dir,
            "/__shardc__/dtlto",
            DEFAULT_MAX_DTLTO_STAGED_BYTES,
            false,
            &roots,
            &input_rlib_digests,
            &cache,
            &cancel,
            None,
        )
        .unwrap();
        assert_eq!(dup_out.outcome.staged_bitcode_count, 2);
        assert_eq!(dup_out.outcome.staged_native_count, 1);
        assert_eq!(
            dup_out.outcome.staged_total_bytes,
            (bc_a.len() + elf_native.len()) as u64
        );
        assert_eq!(
            dup_out.outcome.rewritten_args,
            vec![
                "--start-lib".to_string(),
                format!("/__shardc__/dtlto/{digest_a}.bc"),
                format!("/__shardc__/dtlto/native/0_1_{digest_native}.o"),
                "--end-lib".to_string(),
                format!("/__shardc__/dtlto/{digest_a}_1.bc"),
            ]
        );
        let m_first = fs::metadata(dup_dir.join(format!("{digest_a}.bc"))).unwrap();
        let m_second = fs::metadata(dup_dir.join(format!("{digest_a}_1.bc"))).unwrap();
        assert_eq!(m_first.ino(), m_second.ino());
    }

    #[test]
    fn rlib_unpack_cache_lru_eviction_restart_and_concurrent_miss_race() {
        use std::os::unix::fs::MetadataExt as _;
        use std::sync::Barrier;

        let tmp = tempfile::tempdir().unwrap();
        let cas_dir = tmp.path().join("cas");
        let work = tmp.path().join("work");
        fs::create_dir_all(&work).unwrap();
        let cancel = AtomicBool::new(false);

        let make_rlib = |name: &str, payload_tag: &[u8]| -> (PathBuf, RlibUnpackCacheKey) {
            let bc = make_bitcode(payload_tag);
            let mut rlib = b"!<arch>\n".to_vec();
            push_ar_member(&mut rlib, "cgu.rcgu.o/", &bc);
            let path = work.join(name);
            fs::write(&path, &rlib).unwrap();
            let digest = blake3::hash(&rlib).to_hex().to_string();
            (
                path,
                RlibUnpackCacheKey {
                    rlib_digest: digest,
                    extract_embedded_llvmbc: false,
                    split_llvm_major: 0,
                    split_uniquified: false,
                },
            )
        };

        let (r1_path, k1) = make_rlib("lib1.rlib", &[b'1'; 200]);
        let (r2_path, k2) = make_rlib("lib2.rlib", &[b'2'; 200]);
        let (r3_path, k3) = make_rlib("lib3.rlib", &[b'3'; 200]);

        // 1. Pinned entries survive eviction while unpinned entries with expired grace are evicted.
        // Budget allows ~1 entry (member + manifest ~ 360 bytes), not 2 (> 700 bytes).
        let cache = RlibUnpackCache::open_with_grace(&cas_dir, 450, Duration::ZERO).unwrap();
        let (d1, _m1, pin1, hit1) = cache
            .get_or_unpack_and_pin(&r1_path, &k1, DEFAULT_MAX_DTLTO_STAGED_BYTES, &cancel)
            .unwrap();
        assert!(!hit1);
        let (d2, _m2, pin2, hit2) = cache
            .get_or_unpack_and_pin(&r2_path, &k2, DEFAULT_MAX_DTLTO_STAGED_BYTES, &cancel)
            .unwrap();
        assert!(!hit2);

        // Unpin r2 (so r2 is evictable) while keeping r1 pinned!
        drop(pin2);

        // Insert r3 -> must evict r2 (unpinned) and spare r1 (pinned).
        let (_d3, _m3, pin3, hit3) = cache
            .get_or_unpack_and_pin(&r3_path, &k3, DEFAULT_MAX_DTLTO_STAGED_BYTES, &cancel)
            .unwrap();
        assert!(!hit3);
        assert!(d1.exists(), "pinned entry r1 must not be evicted");
        assert!(!d2.exists(), "unpinned entry r2 must be evicted");
        assert!(fs::read_dir(&cache.tmp_dir).unwrap().count() == 0);

        // Re-unpacking evicted r2 succeeds cleanly as a miss.
        drop(pin1);
        drop(pin3);
        let (d2_re, _m2_re, pin2_re, hit2_re) = cache
            .get_or_unpack_and_pin(&r2_path, &k2, DEFAULT_MAX_DTLTO_STAGED_BYTES, &cancel)
            .unwrap();
        assert!(!hit2_re);
        assert!(d2_re.exists());
        drop(pin2_re);

        // 2. Restart recovery: stale rlib_unpack_tmp entries swept, corrupt 0o555 entry purged,
        //    valid committed entries reloaded.
        let stale_tmp_dir = cache.tmp_dir.join("unpack-stale");
        fs::create_dir_all(&stale_tmp_dir).unwrap();
        fs::write(stale_tmp_dir.join("partial.bc"), b"junk").unwrap();
        fs::set_permissions(&stale_tmp_dir, fs::Permissions::from_mode(0o555)).unwrap();
        fs::write(cache.tmp_dir.join("stale_file"), b"junk").unwrap();

        let corrupt_key = RlibUnpackCacheKey {
            rlib_digest: "a".repeat(64),
            extract_embedded_llvmbc: false,
            split_llvm_major: 0,
            split_uniquified: false,
        };
        let corrupt_dir = cache.entry_dir_path(&corrupt_key).unwrap();
        fs::create_dir_all(&corrupt_dir).unwrap();
        fs::write(corrupt_dir.join("manifest.json"), b"{not-valid-json").unwrap();
        fs::set_permissions(&corrupt_dir, fs::Permissions::from_mode(0o555)).unwrap();

        let surviving_dir = cache.entry_dir_path(&k2).unwrap();
        assert!(surviving_dir.exists());
        drop(cache);

        let reopened = RlibUnpackCache::open(&cas_dir, 64 * 1024 * 1024).unwrap();
        assert!(!stale_tmp_dir.exists());
        assert!(!cache_tmp_has_files(&reopened.tmp_dir));
        assert!(!corrupt_dir.exists());
        let hit_reopened = reopened.get_and_pin(&k2).unwrap();
        assert!(hit_reopened.is_some(), "valid entry must reload across restart");
        drop(hit_reopened);

        // 3. 8 threads racing get_or_unpack_and_pin behind a Barrier share the exact same inode.
        let (race_path, race_key) = make_rlib("librace.rlib", b"concurrent-race-payload");
        let barrier = Arc::new(Barrier::new(8));
        let mut handles = Vec::with_capacity(8);
        for _ in 0..8 {
            let cache_c = Arc::clone(&reopened);
            let path_c = race_path.clone();
            let key_c = race_key.clone();
            let barrier_c = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                let c = AtomicBool::new(false);
                barrier_c.wait();
                let (dir, _manifest, pin, _hit) = cache_c
                    .get_or_unpack_and_pin(&path_c, &key_c, DEFAULT_MAX_DTLTO_STAGED_BYTES, &c)
                    .expect("concurrent get_or_unpack_and_pin must succeed");
                let ino = fs::metadata(dir.join("m0.bc")).unwrap().ino();
                drop(pin);
                ino
            }));
        }
        let inodes: Vec<u64> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert!(inodes.windows(2).all(|w| w[0] == w[1]));
    }

    fn cache_tmp_has_files(tmp_dir: &Path) -> bool {
        fs::read_dir(tmp_dir)
            .map(|mut rd| rd.next().is_some())
            .unwrap_or(false)
    }

    #[test]
    fn host_stage_path_confinement_rejects_traversal_cross_root_symlink_and_fifo() {
        use std::ffi::CString;
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let cas_dir = tmp.path().join("cas");
        let cache = RlibUnpackCache::open(&cas_dir, 64 * 1024 * 1024).unwrap();
        let mut roots = make_test_roots(tmp.path());
        roots.canonical_ws_rel_dir = Some("crates/app".to_string());
        roots.real_manifest_dir_mount = Some("/workspace/crates/app".to_string());
        roots.real_out_dir_mount = Some("/workspace/target/out".to_string());
        let cancel = AtomicBool::new(false);

        let bc = make_bitcode(b"confined-bc");
        let digest_bc = blake3::hash(&bc).to_hex().to_string();
        let mut sample_rlib = b"!<arch>\n".to_vec();
        push_ar_member(&mut sample_rlib, "cgu.rcgu.o/", &bc);
        let sample_digest = blake3::hash(&sample_rlib).to_hex().to_string();

        // 1. Reject `..` traversal above root.
        let err_trav = stage_dtlto_inputs_with_cache(
            &[format!("{CANONICAL_PREFIX}/deps/../../etc/passwd.rlib")],
            &format!("{CANONICAL_PREFIX}/emit"),
            &tmp.path().join("dtlto_trav"),
            "/__shardc__/dtlto",
            DEFAULT_MAX_DTLTO_STAGED_BYTES,
            false,
            &roots,
            &HashMap::new(),
            &cache,
            &cancel,
            None,
        )
        .expect_err(".. traversal must fail closed");
        assert!(matches!(err_trav, UnpackRlibsError::Fallback(_)));

        // 2. Reject cross-root symlink deps/trap.rlib -> ../emit/mutable.rlib.
        fs::write(roots.job_dir.join("emit/mutable.rlib"), &sample_rlib).unwrap();
        symlink("../emit/mutable.rlib", roots.job_dir.join("deps/trap.rlib")).unwrap();
        let err_cross = stage_dtlto_inputs_with_cache(
            &[format!("{CANONICAL_PREFIX}/deps/trap.rlib")],
            &format!("{CANONICAL_PREFIX}/emit"),
            &tmp.path().join("dtlto_cross"),
            "/__shardc__/dtlto",
            DEFAULT_MAX_DTLTO_STAGED_BYTES,
            false,
            &roots,
            &HashMap::new(),
            &cache,
            &cancel,
            None,
        )
        .expect_err("cross-root symlink must fail closed");
        assert!(matches!(err_cross, UnpackRlibsError::Fallback(_)));

        // 3. Reject symlink inside writable emit/ pointing outside emit/.
        let outside = tmp.path().join("outside.rlib");
        fs::write(&outside, &sample_rlib).unwrap();
        symlink(&outside, roots.job_dir.join("emit/escape.rlib")).unwrap();
        let err_write_sym = stage_dtlto_inputs_with_cache(
            &[format!("{CANONICAL_PREFIX}/emit/escape.rlib")],
            &format!("{CANONICAL_PREFIX}/emit"),
            &tmp.path().join("dtlto_write_sym"),
            "/__shardc__/dtlto",
            DEFAULT_MAX_DTLTO_STAGED_BYTES,
            false,
            &roots,
            &HashMap::new(),
            &cache,
            &cancel,
            None,
        )
        .expect_err("symlink inside writable emit/ must fail closed");
        assert!(matches!(err_write_sym, UnpackRlibsError::Fallback(_)));

        // 4. Reject POSIX FIFO inside writable emit/ without hanging.
        let fifo_path = roots.job_dir.join("emit/pipe.rlib");
        let c_fifo = CString::new(fifo_path.as_os_str().as_encoded_bytes()).unwrap();
        let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo should succeed");
        let err_fifo = stage_dtlto_inputs_with_cache(
            &[format!("{CANONICAL_PREFIX}/emit/pipe.rlib")],
            &format!("{CANONICAL_PREFIX}/emit"),
            &tmp.path().join("dtlto_fifo"),
            "/__shardc__/dtlto",
            DEFAULT_MAX_DTLTO_STAGED_BYTES,
            false,
            &roots,
            &HashMap::new(),
            &cache,
            &cancel,
            None,
        )
        .expect_err("FIFO inside emit/ must fail closed without hanging");
        assert!(matches!(err_fifo, UnpackRlibsError::Fallback(_)));

        // 5. Normalize ws/<ws_rel>, real_manifest_dir_mount, and real_out_dir_mount to
        //    canonical /__shardc__/src/... and /__shardc__/out/... manifest keys so
        //    input_rlib_digests hits cleanly (even with bogus on-disk digest vs manifest key,
        //    or verifying cache lookup uses the manifest digest).
        fs::write(roots.job_dir.join("src/from_src.rlib"), &sample_rlib).unwrap();
        fs::write(roots.job_dir.join("out/from_out.rlib"), &sample_rlib).unwrap();
        let bogus_or_real_digests = HashMap::from([
            (
                format!("{CANONICAL_PREFIX}/src/from_src.rlib"),
                sample_digest.clone(),
            ),
            (
                format!("{CANONICAL_PREFIX}/out/from_out.rlib"),
                sample_digest.clone(),
            ),
        ]);

        let ws_resolved = resolve_sandbox_arg_to_host_file(
            &format!("{CANONICAL_PREFIX}/ws/crates/app/from_src.rlib"),
            &format!("{CANONICAL_PREFIX}/emit"),
            &roots,
        )
        .unwrap();
        assert!(matches!(
            ws_resolved,
            ResolvedSandboxFile::ReadOnly { canonical_manifest_key: Some(ref k), .. }
            if k == &format!("{CANONICAL_PREFIX}/src/from_src.rlib")
        ));

        let manifest_mount_resolved = resolve_sandbox_arg_to_host_file(
            "/workspace/crates/app/from_src.rlib",
            &format!("{CANONICAL_PREFIX}/emit"),
            &roots,
        )
        .unwrap();
        assert!(matches!(
            manifest_mount_resolved,
            ResolvedSandboxFile::ReadOnly { canonical_manifest_key: Some(ref k), .. }
            if k == &format!("{CANONICAL_PREFIX}/src/from_src.rlib")
        ));

        let out_mount_resolved = resolve_sandbox_arg_to_host_file(
            "/workspace/target/out/from_out.rlib",
            &format!("{CANONICAL_PREFIX}/emit"),
            &roots,
        )
        .unwrap();
        assert!(matches!(
            out_mount_resolved,
            ResolvedSandboxFile::ReadOnly { canonical_manifest_key: Some(ref k), .. }
            if k == &format!("{CANONICAL_PREFIX}/out/from_out.rlib")
        ));

        let norm_out = stage_dtlto_inputs_with_cache(
            &[
                format!("{CANONICAL_PREFIX}/ws/crates/app/from_src.rlib"),
                "/workspace/crates/app/from_src.rlib".to_string(),
                "/workspace/target/out/from_out.rlib".to_string(),
            ],
            &format!("{CANONICAL_PREFIX}/emit"),
            &tmp.path().join("dtlto_norm"),
            "/__shardc__/dtlto",
            DEFAULT_MAX_DTLTO_STAGED_BYTES,
            false,
            &roots,
            &bogus_or_real_digests,
            &cache,
            &cancel,
            None,
        )
        .unwrap();
        assert_eq!(norm_out.cache_misses, 1);
        assert_eq!(norm_out.cache_hits, 2);
        assert_eq!(
            norm_out.outcome.rewritten_args,
            vec![
                "--start-lib".to_string(),
                format!("/__shardc__/dtlto/{digest_bc}.bc"),
                "--end-lib".to_string(),
                "--start-lib".to_string(),
                format!("/__shardc__/dtlto/{digest_bc}_1.bc"),
                "--end-lib".to_string(),
                "--start-lib".to_string(),
                format!("/__shardc__/dtlto/{digest_bc}_2.bc"),
                "--end-lib".to_string(),
            ]
        );

        // 6. Pre-set cancel = true fails immediately with UnpackRlibsError::Fallback.
        let pre_cancel = AtomicBool::new(true);
        let err_cancel = stage_dtlto_inputs_with_cache(
            &[format!("{CANONICAL_PREFIX}/ws/crates/app/from_src.rlib")],
            &format!("{CANONICAL_PREFIX}/emit"),
            &tmp.path().join("dtlto_cancel"),
            "/__shardc__/dtlto",
            DEFAULT_MAX_DTLTO_STAGED_BYTES,
            false,
            &roots,
            &bogus_or_real_digests,
            &cache,
            &pre_cancel,
            None,
        )
        .expect_err("pre-cancelled staging must fail immediately");
        assert!(matches!(err_cancel, UnpackRlibsError::Fallback(_)));
    }

    #[test]
    fn stage_local_dtlto_inputs_uses_cache_and_stages_raw_bc() {
        use std::os::unix::fs::MetadataExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let cas_dir = tmp.path().join("cas");
        let cache = RlibUnpackCache::open(&cas_dir, 64 * 1024 * 1024).unwrap();
        let cancel = AtomicBool::new(false);

        let host_cwd = tmp.path().join("workspace");
        let deps_dir = host_cwd.join("target/release/deps");
        fs::create_dir_all(&deps_dir).unwrap();

        let bc_lib = make_bitcode(b"local-lib-bc");
        let bc_bin = make_bitcode(b"local-bin-cgu");
        let elf_native = make_minimal_elf64_le_rel(b"local-native-obj");
        let digest_lib = blake3::hash(&bc_lib).to_hex().to_string();
        let digest_bin = blake3::hash(&bc_bin).to_hex().to_string();
        let digest_native = blake3::hash(&elf_native).to_hex().to_string();

        // Mixed bitcode + native .rlib (passed relative to host_cwd).
        let mut mixed_rlib = b"!<arch>\n".to_vec();
        push_ar_member(&mut mixed_rlib, "lib.rmeta/", b"rmeta");
        push_ar_member(&mut mixed_rlib, "cgu0.rcgu.o/", &bc_lib);
        push_ar_member(&mut mixed_rlib, "stub.o/", &elf_native);
        let mixed_path = deps_dir.join("libmixed-local.rlib");
        fs::write(&mixed_path, &mixed_rlib).unwrap();
        let mixed_digest = blake3::hash(&mixed_rlib).to_hex().to_string();

        // Pure-native .rlib (passed via absolute path).
        let mut pure_rlib = b"!<arch>\n".to_vec();
        push_ar_member(&mut pure_rlib, "pure.o/", &elf_native);
        let pure_path = deps_dir.join("libpure-local.rlib");
        fs::write(&pure_path, &pure_rlib).unwrap();

        // Positional raw bitcode .rcgu.o and native ELF .o.
        let raw_bc_path = deps_dir.join("app.0.rcgu.o");
        let native_o_path = deps_dir.join("crt.o");
        fs::write(&raw_bc_path, &bc_bin).unwrap();
        fs::write(&native_o_path, &elf_native).unwrap();

        let mut precomputed = HashMap::new();
        precomputed.insert(fs::canonicalize(&mixed_path).unwrap(), mixed_digest.clone());

        let lld_args = vec![
            "-o".to_string(),
            "target/release/app".to_string(),
            "target/release/deps/app.0.rcgu.o".to_string(),
            native_o_path.to_string_lossy().into_owned(),
            "target/release/deps/libmixed-local.rlib".to_string(),
            pure_path.to_string_lossy().into_owned(),
        ];

        // 1. Cold local staging run.
        let stage_1 = tmp.path().join("stage_1");
        let out_1 = stage_local_dtlto_inputs_with_cache(
            &lld_args,
            &host_cwd,
            &stage_1,
            "/__shardc__/dtlto",
            DEFAULT_MAX_DTLTO_STAGED_BYTES,
            &precomputed,
            &cache,
            &cancel,
            None,
        )
        .expect("first local staging should succeed");

        assert_eq!(out_1.cache_misses, 2);
        assert_eq!(out_1.cache_hits, 0);
        assert_eq!(out_1.outcome.staged_bitcode_count, 2);
        assert_eq!(out_1.outcome.staged_native_count, 1);
        assert_eq!(
            out_1.outcome.rewritten_args,
            vec![
                "-o".to_string(),
                "target/release/app".to_string(),
                format!("/__shardc__/dtlto/{digest_bin}.bc"),
                native_o_path.to_string_lossy().into_owned(),
                "--start-lib".to_string(),
                format!("/__shardc__/dtlto/{digest_lib}.bc"),
                format!("/__shardc__/dtlto/native/0_1_{digest_native}.o"),
                "--end-lib".to_string(),
                pure_path.to_string_lossy().into_owned(),
            ]
        );
        let staged_meta_1 = fs::metadata(stage_1.join(format!("{digest_lib}.bc"))).unwrap();
        let cache_dir = cache
            .entry_dir_path(&RlibUnpackCacheKey {
                rlib_digest: mixed_digest,
                extract_embedded_llvmbc: false,
                split_llvm_major: 0,
                split_uniquified: false,
            })
            .unwrap();
        let cache_meta = fs::metadata(cache_dir.join("m0.bc")).unwrap();
        assert_eq!(staged_meta_1.ino(), cache_meta.ino());

        // 2. Warm local staging run hits cache for both .rlibs.
        let stage_2 = tmp.path().join("stage_2");
        let out_2 = stage_local_dtlto_inputs_with_cache(
            &lld_args,
            &host_cwd,
            &stage_2,
            "/__shardc__/dtlto",
            DEFAULT_MAX_DTLTO_STAGED_BYTES,
            &precomputed,
            &cache,
            &cancel,
            None,
        )
        .expect("second local staging should hit cache");

        assert_eq!(out_2.cache_hits, 2);
        assert_eq!(out_2.cache_misses, 0);
        assert_eq!(out_2.pure_native_hits, 1);
        assert_eq!(out_2.outcome.rewritten_args, out_1.outcome.rewritten_args);
        assert_eq!(out_2.staged_bc_digests, out_1.staged_bc_digests);
    }

    #[test]
    fn stage_local_dtlto_inputs_parallel_multi_rlib_duplicate_and_staged_bc_digests() {
        let tmp = tempfile::tempdir().unwrap();
        let cas_dir = tmp.path().join("cas");
        let cache = RlibUnpackCache::open(&cas_dir, 64 * 1024 * 1024).unwrap();
        let cancel = AtomicBool::new(false);

        let host_cwd = tmp.path().join("workspace");
        let deps_dir = host_cwd.join("target/release/deps");
        fs::create_dir_all(&deps_dir).unwrap();

        let bc_a = make_bitcode(b"alpha-cgu-0");
        let bc_shared = make_bitcode(b"shared-cgu-payload");
        let bc_b = make_bitcode(b"beta-cgu-0");
        let bc_pos = make_bitcode(b"positional-cgu");
        let elf_native = make_minimal_elf64_le_rel(b"native-member");

        let d_a = blake3::hash(&bc_a).to_hex().to_string();
        let d_shared = blake3::hash(&bc_shared).to_hex().to_string();
        let d_b = blake3::hash(&bc_b).to_hex().to_string();
        let d_pos = blake3::hash(&bc_pos).to_hex().to_string();
        let d_native = blake3::hash(&elf_native).to_hex().to_string();

        let mut rlib_a = b"!<arch>\n".to_vec();
        push_ar_member(&mut rlib_a, "cgu0.rcgu.o/", &bc_a);
        push_ar_member(&mut rlib_a, "shared.rcgu.o/", &bc_shared);
        let path_a = deps_dir.join("libalpha.rlib");
        fs::write(&path_a, &rlib_a).unwrap();

        let mut rlib_b = b"!<arch>\n".to_vec();
        push_ar_member(&mut rlib_b, "shared.rcgu.o/", &bc_shared);
        push_ar_member(&mut rlib_b, "cgu1.rcgu.o/", &bc_b);
        push_ar_member(&mut rlib_b, "asm.o/", &elf_native);
        let path_b = deps_dir.join("libbeta.rlib");
        fs::write(&path_b, &rlib_b).unwrap();

        let mut rlib_pure = b"!<arch>\n".to_vec();
        push_ar_member(&mut rlib_pure, "pure.o/", &elf_native);
        let path_pure = deps_dir.join("libpure.rlib");
        fs::write(&path_pure, &rlib_pure).unwrap();

        let pos_o = deps_dir.join("app.0.rcgu.o");
        fs::write(&pos_o, &bc_pos).unwrap();

        let precomputed = HashMap::new();
        let lld_args = vec![
            "-o".to_string(),
            "target/release/app".to_string(),
            "target/release/deps/app.0.rcgu.o".to_string(),
            "target/release/deps/libalpha.rlib".to_string(),
            "target/release/deps/libpure.rlib".to_string(),
            "target/release/deps/libbeta.rlib".to_string(),
            // Duplicate .rlib arg must reuse pre-resolved entry without re-unpacking.
            "target/release/deps/libalpha.rlib".to_string(),
        ];

        let stage_dir = tmp.path().join("stage_parallel");
        let out = stage_local_dtlto_inputs_with_cache(
            &lld_args,
            &host_cwd,
            &stage_dir,
            "/__shardc__/dtlto",
            DEFAULT_MAX_DTLTO_STAGED_BYTES,
            &precomputed,
            &cache,
            &cancel,
            None,
        )
        .expect("parallel multi-rlib staging must succeed");

        assert_eq!(out.cache_misses, 3);
        assert_eq!(out.cache_hits, 1);
        assert_eq!(out.pure_native_hits, 0);
        assert_eq!(
            out.outcome.rewritten_args,
            vec![
                "-o".to_string(),
                "target/release/app".to_string(),
                format!("/__shardc__/dtlto/{d_pos}.bc"),
                "--start-lib".to_string(),
                format!("/__shardc__/dtlto/{d_a}.bc"),
                format!("/__shardc__/dtlto/{d_shared}.bc"),
                "--end-lib".to_string(),
                "target/release/deps/libpure.rlib".to_string(),
                "--start-lib".to_string(),
                format!("/__shardc__/dtlto/{d_shared}_1.bc"),
                format!("/__shardc__/dtlto/{d_b}.bc"),
                format!("/__shardc__/dtlto/native/1_2_{d_native}.o"),
                "--end-lib".to_string(),
                "--start-lib".to_string(),
                format!("/__shardc__/dtlto/{d_a}_1.bc"),
                format!("/__shardc__/dtlto/{d_shared}_2.bc"),
                "--end-lib".to_string(),
            ]
        );

        let expected_entries = vec![
            (format!("{d_pos}.bc"), d_pos.clone(), bc_pos.len() as u64),
            (format!("{d_a}.bc"), d_a.clone(), bc_a.len() as u64),
            (format!("{d_a}_1.bc"), d_a, bc_a.len() as u64),
            (format!("{d_shared}.bc"), d_shared.clone(), bc_shared.len() as u64),
            (format!("{d_shared}_1.bc"), d_shared.clone(), bc_shared.len() as u64),
            (format!("{d_shared}_2.bc"), d_shared, bc_shared.len() as u64),
            (format!("{d_b}.bc"), d_b, bc_b.len() as u64),
        ];
        assert_eq!(out.staged_bc_digests.len(), expected_entries.len());
        for (file_name, expected_digest, expected_len) in expected_entries {
            let entry = out
                .staged_bc_digests
                .get(&file_name)
                .unwrap_or_else(|| panic!("missing staged_bc_digests entry for {file_name}"));
            assert_eq!(entry.0, expected_digest);
            assert_eq!(entry.1, expected_len);
            let actual_bytes = fs::read(stage_dir.join(&file_name)).unwrap();
            assert_eq!(actual_bytes.len() as u64, expected_len);
            assert_eq!(
                blake3::hash(&actual_bytes).to_hex().to_string(),
                expected_digest
            );
        }
    }

    #[test]
    fn rlib_unpack_cache_persists_host_stat_digests_and_ignores_corrupt_or_oversized_files() {
        let tmp = tempfile::tempdir().unwrap();
        let cas_dir = tmp.path().join("cas");
        let rlib_path = tmp.path().join("libpersisted.rlib");
        let cancel = AtomicBool::new(false);

        let initial_bytes = b"!<arch>\ninitial-rlib-bytes";
        let initial_digest = blake3::hash(initial_bytes).to_hex().to_string();
        fs::write(&rlib_path, initial_bytes).unwrap();
        let canon_rlib = fs::canonicalize(&rlib_path).unwrap();

        // 1. Cold resolve + flush persists rlib_unpack_stat_cache_v1.json.
        {
            let cache_1 = RlibUnpackCache::open(&cas_dir, 64 * 1024 * 1024).unwrap();
            let d1 = cache_1
                .resolve_immutable_rlib_digest(&rlib_path, true, &cancel)
                .unwrap();
            assert_eq!(d1, initial_digest);
            assert!(cache_1.host_file_digests_dirty.load(Ordering::Acquire));
            cache_1.flush_host_file_digests();
            assert!(!cache_1.host_file_digests_dirty.load(Ordering::Acquire));
            assert!(cas_dir.join(RLIB_STAT_CACHE_FILE_NAME).is_file());
        }

        // 2. New RlibUnpackCache::open loads the persisted entry; unchanged file hits without re-hashing,
        //    and modifying file content/length/mtime invalidates and recomputes the digest.
        {
            let cache_2 = RlibUnpackCache::open(&cas_dir, 64 * 1024 * 1024).unwrap();
            {
                let map = cache_2.host_file_digests.lock().unwrap();
                let entry = map
                    .get(&canon_rlib)
                    .expect("persisted stat cache entry must be loaded on open");
                assert_eq!(entry.digest, initial_digest);
                assert_eq!(entry.len, initial_bytes.len() as u64);
            }
            let d2 = cache_2
                .resolve_immutable_rlib_digest(&rlib_path, true, &cancel)
                .unwrap();
            assert_eq!(d2, initial_digest);
            assert!(!cache_2.host_file_digests_dirty.load(Ordering::Acquire));

            let updated_bytes = b"!<arch>\nupdated-rlib-bytes-longer";
            let updated_digest = blake3::hash(updated_bytes).to_hex().to_string();
            fs::write(&rlib_path, updated_bytes).unwrap();
            let d3 = cache_2
                .resolve_immutable_rlib_digest(&rlib_path, true, &cancel)
                .unwrap();
            assert_eq!(d3, updated_digest);
            assert!(cache_2.host_file_digests_dirty.load(Ordering::Acquire));
            cache_2.flush_host_file_digests();
        }

        // 3. Corrupt JSON stat cache file is safely ignored on open.
        let stat_file = cas_dir.join(RLIB_STAT_CACHE_FILE_NAME);
        fs::write(&stat_file, b"{corrupt json").unwrap();
        let cache_corrupt = RlibUnpackCache::open(&cas_dir, 64 * 1024 * 1024).unwrap();
        assert!(cache_corrupt.host_file_digests.lock().unwrap().is_empty());

        // 4. Oversized (> MAX_RLIB_STAT_CACHE_FILE_BYTES) stat cache file is safely ignored on open.
        let big = vec![b' '; (MAX_RLIB_STAT_CACHE_FILE_BYTES + 1) as usize];
        fs::write(&stat_file, big).unwrap();
        let cache_oversized = RlibUnpackCache::open(&cas_dir, 64 * 1024 * 1024).unwrap();
        assert!(cache_oversized.host_file_digests.lock().unwrap().is_empty());
    }

    #[test]
    fn cache_key_dir_name_and_parse_support_unsplit_and_split() {
        let tmp = tempfile::tempdir().unwrap();
        let root_dir = tmp.path().join("rlib_unpack");
        let digest = "ab12".to_string() + &"cd".repeat(30);
        assert_eq!(digest.len(), 64);

        let cases = [
            (
                RlibUnpackCacheKey {
                    rlib_digest: digest.clone(),
                    extract_embedded_llvmbc: false,
                    split_llvm_major: 0,
                    split_uniquified: false,
                },
                format!("{digest}_e0"),
            ),
            (
                RlibUnpackCacheKey {
                    rlib_digest: digest.clone(),
                    extract_embedded_llvmbc: true,
                    split_llvm_major: 0,
                    split_uniquified: false,
                },
                format!("{digest}_e1"),
            ),
            (
                RlibUnpackCacheKey {
                    rlib_digest: digest.clone(),
                    extract_embedded_llvmbc: false,
                    split_llvm_major: 23,
                    split_uniquified: false,
                },
                format!("{digest}_e0_s23_u0"),
            ),
            (
                RlibUnpackCacheKey {
                    rlib_digest: digest.clone(),
                    extract_embedded_llvmbc: true,
                    split_llvm_major: 23,
                    split_uniquified: true,
                },
                format!("{digest}_e1_s23_u1"),
            ),
        ];

        for (key, expected_leaf) in cases {
            assert_eq!(key.dir_name(), expected_leaf);
            let entry_path = root_dir
                .join(&digest[0..2])
                .join(&digest[2..4])
                .join(&expected_leaf);
            let parsed = RlibUnpackCache::parse_cache_entry_path(&root_dir, &entry_path)
                .unwrap_or_else(|| panic!("expected {expected_leaf} to parse"));
            assert_eq!(parsed, key);
        }

        let invalid_suffixes = [
            "_e0_s0",
            "_e0_s19",
            "_e0_s21",
            "_e0_s023",
            "_e0_s+23",
            "_e0_s",
            "_e0_s23_extra",
            "_e2_s23",
            "_e0_bogus",
            "_e0_s23_s24",
        ];
        for suffix in invalid_suffixes {
            let bad_path = root_dir
                .join(&digest[0..2])
                .join(&digest[2..4])
                .join(format!("{digest}{suffix}"));
            assert_eq!(
                RlibUnpackCache::parse_cache_entry_path(&root_dir, &bad_path),
                None,
                "invalid suffix {suffix} must be rejected"
            );
        }
    }

    #[test]
    fn try_split_giant_bitcode_member_success_and_fail_open() {
        let write_exec_script = |path: &Path, body: &str| {
            let parent = path.parent().unwrap();
            let tmp_path = parent.join(format!(
                ".tmp.{}.{}",
                path.file_name().unwrap().to_string_lossy(),
                Uuid::new_v4()
            ));
            {
                let mut f = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&tmp_path)
                    .unwrap();
                f.write_all(body.as_bytes()).unwrap();
                f.flush().unwrap();
            }
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o755)).unwrap();
            fs::rename(&tmp_path, path).unwrap();
        };

        let tmp = tempfile::tempdir().unwrap();
        let tools_dir = tmp.path().join("tools");
        fs::create_dir_all(&tools_dir).unwrap();

        let fake_split = tools_dir.join("llvm-split-23");
        write_exec_script(
            &fake_split,
            r#"#!/bin/sh
j=0
prefix=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -j=*) j="${1#-j=}" ;;
    -o) shift; prefix="$1" ;;
  esac
  shift
done
i=0
while [ "$i" -lt "$j" ]; do
  printf 'BC\300\336raw-part-%s' "$i" > "${prefix}${i}"
  i=$((i + 1))
done
"#,
        );

        let fake_opt_ok = tools_dir.join("opt-23-ok");
        write_exec_script(
            &fake_opt_ok,
            r#"#!/bin/sh
out=""
in=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --thinlto-bc|-passes=*) ;;
    -o) shift; out="$1" ;;
    *) in="$1" ;;
  esac
  shift
done
cat "$in" > "$out"
printf '%s' '-thinlto' >> "$out"
"#,
        );

        let fake_opt_fail = tools_dir.join("opt-23-fail");
        write_exec_script(
            &fake_opt_fail,
            r#"#!/bin/sh
out=""
in=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --thinlto-bc|-passes=*) ;;
    -o) shift; out="$1" ;;
    *) in="$1" ;;
  esac
  shift
done
case "$in" in
  *_1|*_3) exit 1 ;;
esac
cat "$in" > "$out"
"#,
        );

        let bc = make_bitcode(b"giant-bitcode-payload-over-16-bytes");
        let bc_digest = blake3::hash(&bc).to_hex().to_string();
        let mut rlib = b"!<arch>\n".to_vec();
        push_ar_member(&mut rlib, "giant.rcgu.o/", &bc);
        let rlib_path = tmp.path().join("libgiant.rlib");
        fs::write(&rlib_path, &rlib).unwrap();
        let rlib_digest = blake3::hash(&rlib).to_hex().to_string();

        let cas_ok = tmp.path().join("cas_ok");
        let cache_ok = RlibUnpackCache::open(&cas_ok, 64 * 1024 * 1024).unwrap();
        let cancel = AtomicBool::new(false);
        let key_split = RlibUnpackCacheKey {
            rlib_digest: rlib_digest.clone(),
            extract_embedded_llvmbc: false,
            split_llvm_major: 23,
            split_uniquified: false,
        };
        let tools_ok = crate::worker::clang::LlvmSplitTools {
            llvm_major: 23,
            llvm_split_bin: fake_split.clone(),
            opt_bin: fake_opt_ok,
            libllvm_path: None,
            fused_split_bin: None,
            thin_link_bin: None,
        };

        // (a) Successful 2-way split removes unsplit m0.bc and split_raw_*, persists manifest.json.
        let (entry_dir, manifest, pin, hit) = cache_ok
            .get_or_unpack_and_pin_inner(
                &rlib_path,
                &key_split,
                DEFAULT_MAX_DTLTO_STAGED_BYTES,
                Some(&tools_ok),
                16,
                None,
                None,
                &cancel,
            )
            .expect("split unpack should succeed");
        assert!(!hit);
        assert_eq!(manifest.members.len(), SMALL_BITCODE_SPLIT_WAYS);
        assert!(!entry_dir.join("m0.bc").exists());
        for p in 0..SMALL_BITCODE_SPLIT_WAYS {
            assert!(!entry_dir.join(format!("split_raw_0_{p}")).exists());
            let mut expected_bytes = b"BC\xc0\xde".to_vec();
            expected_bytes.extend_from_slice(format!("raw-part-{p}-thinlto").as_bytes());
            let expected_digest = blake3::hash(&expected_bytes).to_hex().to_string();
            match &manifest.members[p] {
                CachedRlibMember::Bitcode {
                    file_name,
                    digest,
                    size_bytes,
                } => {
                    assert_eq!(file_name, &format!("m0_p{p}.bc"));
                    assert_eq!(digest, &expected_digest);
                    assert_eq!(*size_bytes, expected_bytes.len() as u64);
                    assert_eq!(fs::read(entry_dir.join(file_name)).unwrap(), expected_bytes);
                }
                other => panic!("expected split bitcode member, got {other:?}"),
            }
        }
        drop(pin);
        drop(cache_ok);

        // Reopen validates persisted split manifest cleanly.
        assert_eq!(
            giant_bitcode_split_ways(GIANT_BITCODE_SPLIT_THRESHOLD_BYTES),
            SMALL_BITCODE_SPLIT_WAYS
        );
        assert_eq!(
            giant_bitcode_split_ways(MEDIUM_BITCODE_SPLIT_THRESHOLD_BYTES - 1),
            SMALL_BITCODE_SPLIT_WAYS
        );
        assert_eq!(
            giant_bitcode_split_ways(MEDIUM_BITCODE_SPLIT_THRESHOLD_BYTES),
            MEDIUM_BITCODE_SPLIT_WAYS
        );
        assert_eq!(
            giant_bitcode_split_ways(LARGE_BITCODE_SPLIT_THRESHOLD_BYTES - 1),
            MEDIUM_BITCODE_SPLIT_WAYS
        );
        assert_eq!(
            giant_bitcode_split_ways(LARGE_BITCODE_SPLIT_THRESHOLD_BYTES),
            GIANT_BITCODE_SPLIT_WAYS
        );
        assert_eq!(
            giant_bitcode_split_ways(XLARGE_BITCODE_SPLIT_THRESHOLD_BYTES - 1),
            GIANT_BITCODE_SPLIT_WAYS
        );
        assert_eq!(
            giant_bitcode_split_ways(XLARGE_BITCODE_SPLIT_THRESHOLD_BYTES),
            XLARGE_BITCODE_SPLIT_WAYS
        );
        assert_eq!(
            giant_bitcode_split_ways(MEGA_BITCODE_SPLIT_THRESHOLD_BYTES - 1),
            XLARGE_BITCODE_SPLIT_WAYS
        );
        assert_eq!(
            giant_bitcode_split_ways(MEGA_BITCODE_SPLIT_THRESHOLD_BYTES),
            MEGA_BITCODE_SPLIT_WAYS
        );
        assert_eq!(
            giant_bitcode_split_ways(587 * 1024 * 1024),
            MEGA_BITCODE_SPLIT_WAYS
        );
        // Cache reopen loads and validates the _e0_s23 manifest cleanly.
        let reopened = RlibUnpackCache::open(&cas_ok, 64 * 1024 * 1024).unwrap();
        let (reopened_dir, reopened_manifest, reopened_pin) = reopened
            .get_and_pin(&key_split)
            .unwrap()
            .expect("split cache entry must survive reopen");
        assert_eq!(reopened_dir, entry_dir);
        assert_eq!(reopened_manifest.members.len(), SMALL_BITCODE_SPLIT_WAYS);
        drop(reopened_pin);

        // (b) Failing `opt` script fails open cleanly: leaves m0.bc intact & cleans partial split files.
        let cas_fail = tmp.path().join("cas_fail");
        let cache_fail = RlibUnpackCache::open(&cas_fail, 64 * 1024 * 1024).unwrap();
        let tools_fail = crate::worker::clang::LlvmSplitTools {
            llvm_major: 23,
            llvm_split_bin: fake_split,
            opt_bin: fake_opt_fail,
            libllvm_path: None,
            fused_split_bin: None,
            thin_link_bin: None,
        };
        let (fail_dir, fail_manifest, fail_pin, fail_hit) = cache_fail
            .get_or_unpack_and_pin_inner(
                &rlib_path,
                &key_split,
                DEFAULT_MAX_DTLTO_STAGED_BYTES,
                Some(&tools_fail),
                16,
                None,
                None,
                &cancel,
            )
            .expect("failing opt must fail open to unsplit bitcode");
        assert!(!fail_hit);
        assert_eq!(fail_manifest.members.len(), 1);
        match &fail_manifest.members[0] {
            CachedRlibMember::Bitcode {
                file_name,
                digest,
                size_bytes,
            } => {
                assert_eq!(file_name, "m0.bc");
                assert_eq!(digest, &bc_digest);
                assert_eq!(*size_bytes, bc.len() as u64);
            }
            other => panic!("expected unsplit bitcode member, got {other:?}"),
        }
        assert_eq!(fs::read(fail_dir.join("m0.bc")).unwrap(), bc);
        for p in 0..SMALL_BITCODE_SPLIT_WAYS {
            assert!(!fail_dir.join(format!("split_raw_0_{p}")).exists());
            assert!(!fail_dir.join(format!("m0_p{p}.bc")).exists());
        }
        drop(fail_pin);

        // (c) Budget exceeded during split fails open without double-counting written_bytes.
        let cas_budget = tmp.path().join("cas_budget");
        let cache_budget = RlibUnpackCache::open(&cas_budget, 64 * 1024 * 1024).unwrap();
        let (_b_dir, b_manifest, b_pin, _) = cache_budget
            .get_or_unpack_and_pin_inner(
                &rlib_path,
                &key_split,
                bc.len() as u64,
                Some(&tools_ok),
                16,
                None,
                None,
                &cancel,
            )
            .expect("over-budget split must fail open cleanly");
        assert_eq!(b_manifest.members.len(), 1);
        assert!(matches!(
            &b_manifest.members[0],
            CachedRlibMember::Bitcode { file_name, .. } if file_name == "m0.bc"
        ));
        drop(b_pin);
    }

    #[test]
    fn rlib_unpack_singleflight_deduplicates_concurrent_miss_and_wakes_waiters() {
        use std::os::unix::fs::MetadataExt as _;
        use std::sync::Barrier;

        let tmp = tempfile::tempdir().unwrap();
        let cas_dir = tmp.path().join("cas");
        let cache = RlibUnpackCache::open(&cas_dir, 64 * 1024 * 1024).unwrap();
        let tools_dir = tmp.path().join("tools");
        fs::create_dir_all(&tools_dir).unwrap();
        let split_log = tmp.path().join("split_invocations.log");

        let write_exec_script = |path: &Path, body: &str| {
            let parent = path.parent().unwrap();
            let tmp_path = parent.join(format!(
                ".tmp.{}.{}",
                path.file_name().unwrap().to_string_lossy(),
                Uuid::new_v4()
            ));
            {
                let mut f = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&tmp_path)
                    .unwrap();
                f.write_all(body.as_bytes()).unwrap();
                f.flush().unwrap();
            }
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o755)).unwrap();
            fs::rename(&tmp_path, path).unwrap();
        };

        let fake_split = tools_dir.join("llvm-split-23");
        write_exec_script(
            &fake_split,
            &format!(
                r#"#!/bin/sh
echo split >> "{}"
sleep 0.15
j=0
prefix=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -j=*) j="${{1#-j=}}" ;;
    -o) shift; prefix="$1" ;;
  esac
  shift
done
i=0
while [ "$i" -lt "$j" ]; do
  printf 'BC\300\336sf-part-%s' "$i" > "${{prefix}}${{i}}"
  i=$((i + 1))
done
"#,
                split_log.display()
            ),
        );

        let fake_opt = tools_dir.join("opt-23");
        write_exec_script(
            &fake_opt,
            r#"#!/bin/sh
out=""
in=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --thinlto-bc|-passes=*) ;;
    -o) shift; out="$1" ;;
    *) in="$1" ;;
  esac
  shift
done
cat "$in" > "$out"
"#,
        );

        let bc = make_bitcode(b"singleflight-giant-bitcode-payload-over-16");
        let mut rlib = b"!<arch>\n".to_vec();
        push_ar_member(&mut rlib, "giant.rcgu.o/", &bc);
        let rlib_path = tmp.path().join("libsingleflight.rlib");
        fs::write(&rlib_path, &rlib).unwrap();
        let key = RlibUnpackCacheKey {
            rlib_digest: blake3::hash(&rlib).to_hex().to_string(),
            extract_embedded_llvmbc: false,
            split_llvm_major: 23,
            split_uniquified: false,
        };
        let tools = Arc::new(crate::worker::clang::LlvmSplitTools {
            llvm_major: 23,
            llvm_split_bin: fake_split,
            opt_bin: fake_opt,
            libllvm_path: None,
            fused_split_bin: None,
            thin_link_bin: None,
        });

        let barrier = Arc::new(Barrier::new(8));
        let mut handles = Vec::with_capacity(8);
        for _ in 0..8 {
            let cache_c = Arc::clone(&cache);
            let path_c = rlib_path.clone();
            let key_c = key.clone();
            let tools_c = Arc::clone(&tools);
            let barrier_c = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                let c = AtomicBool::new(false);
                barrier_c.wait();
                let (dir, manifest, pin, hit) = cache_c
                    .get_or_unpack_and_pin_inner(
                        &path_c,
                        &key_c,
                        DEFAULT_MAX_DTLTO_STAGED_BYTES,
                        Some(&tools_c),
                        16,
                        None,
                        None,
                        &c,
                    )
                    .expect("singleflight concurrent call must succeed");
                assert_eq!(manifest.members.len(), SMALL_BITCODE_SPLIT_WAYS);
                let ino = fs::metadata(dir.join("m0_p0.bc")).unwrap().ino();
                drop(pin);
                (ino, hit)
            }));
        }
        let results: Vec<(u64, bool)> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert!(results.windows(2).all(|w| w[0].0 == w[1].0));
        assert_eq!(results.iter().filter(|(_, hit)| !*hit).count(), 1);
        assert_eq!(results.iter().filter(|(_, hit)| *hit).count(), 7);
        assert_eq!(
            fs::read_to_string(&split_log).unwrap().lines().count(),
            1,
            "single-flight must run unpack+split exactly once"
        );
        assert!(cache.in_flight.lock().unwrap().is_empty());
    }

    #[test]
    fn rlib_unpack_singleflight_waiter_respects_cancel() {
        let tmp = tempfile::tempdir().unwrap();
        let cas_dir = tmp.path().join("cas");
        let cache = RlibUnpackCache::open(&cas_dir, 64 * 1024 * 1024).unwrap();

        let bc = make_bitcode(b"waiter-cancel-payload");
        let mut rlib = b"!<arch>\n".to_vec();
        push_ar_member(&mut rlib, "cgu.rcgu.o/", &bc);
        let rlib_path = tmp.path().join("libwait_cancel.rlib");
        fs::write(&rlib_path, &rlib).unwrap();
        let key = RlibUnpackCacheKey {
            rlib_digest: blake3::hash(&rlib).to_hex().to_string(),
            extract_embedded_llvmbc: false,
            split_llvm_major: 0,
            split_uniquified: false,
        };

        let leader_cancel = AtomicBool::new(false);
        let leader_guard = cache
            .acquire_in_flight_or_wait(&key, &leader_cancel, true, None)
            .unwrap()
            .expect("leader must acquire in-flight slot");

        let waiter_cancel = Arc::new(AtomicBool::new(false));
        let waiter_cancel_c = Arc::clone(&waiter_cancel);
        let cache_c = Arc::clone(&cache);
        let path_c = rlib_path.clone();
        let key_c = key.clone();
        let handle = std::thread::spawn(move || {
            cache_c.get_or_unpack_and_pin(
                &path_c,
                &key_c,
                DEFAULT_MAX_DTLTO_STAGED_BYTES,
                &waiter_cancel_c,
            )
        });

        std::thread::sleep(Duration::from_millis(20));
        waiter_cancel.store(true, Ordering::Release);

        let err = handle
            .join()
            .unwrap()
            .expect_err("cancelled single-flight waiter must fail closed");
        assert!(
            matches!(&err, UnpackRlibsError::Fallback(msg) if msg.contains("cancelled")),
            "unexpected error: {err}"
        );

        drop(leader_guard);
        assert!(cache.in_flight.lock().unwrap().is_empty());
    }

    #[test]
    fn rlib_unpack_singleflight_leader_failure_allows_waiter_retry() {
        let tmp = tempfile::tempdir().unwrap();
        let cas_dir = tmp.path().join("cas");
        let cache = RlibUnpackCache::open(&cas_dir, 64 * 1024 * 1024).unwrap();
        let cancel = AtomicBool::new(false);

        let bc = make_bitcode(b"retry-after-leader-fail");
        let mut rlib = b"!<arch>\n".to_vec();
        push_ar_member(&mut rlib, "cgu.rcgu.o/", &bc);
        let valid_path = tmp.path().join("libvalid_retry.rlib");
        fs::write(&valid_path, &rlib).unwrap();
        let key = RlibUnpackCacheKey {
            rlib_digest: blake3::hash(&rlib).to_hex().to_string(),
            extract_embedded_llvmbc: false,
            split_llvm_major: 0,
            split_uniquified: false,
        };

        // 1. Failing leader removes its in_flight slot and does not poison the key.
        let missing_path = tmp.path().join("missing.rlib");
        let leader_err = cache
            .get_or_unpack_and_pin(&missing_path, &key, DEFAULT_MAX_DTLTO_STAGED_BYTES, &cancel)
            .expect_err("missing rlib must fail");
        assert!(matches!(leader_err, UnpackRlibsError::Fallback(_)));
        assert!(cache.in_flight.lock().unwrap().is_empty());

        // 2. Blocked waiter wakes when leader drops without committing, acquires leadership, and succeeds.
        let leader_guard = cache
            .acquire_in_flight_or_wait(&key, &cancel, true, None)
            .unwrap()
            .expect("leader must acquire in-flight slot");
        let cache_c = Arc::clone(&cache);
        let path_c = valid_path.clone();
        let key_c = key.clone();
        let handle = std::thread::spawn(move || {
            let waiter_cancel = AtomicBool::new(false);
            cache_c.get_or_unpack_and_pin(
                &path_c,
                &key_c,
                DEFAULT_MAX_DTLTO_STAGED_BYTES,
                &waiter_cancel,
            )
        });

        std::thread::sleep(Duration::from_millis(30));
        drop(leader_guard);

        let (dir, manifest, pin, hit) = handle
            .join()
            .unwrap()
            .expect("waiter must retry and succeed after leader fails");
        assert!(!hit);
        assert_eq!(manifest.members.len(), 1);
        assert!(dir.join("m0.bc").is_file());
        drop(pin);
        assert!(cache.in_flight.lock().unwrap().is_empty());
    }

    #[test]
    fn stage_dtlto_inputs_parallel_prewarm_matches_sequential_output_and_counts() {
        let tmp = tempfile::tempdir().unwrap();
        let cas_dir = tmp.path().join("cas");
        let cache = RlibUnpackCache::open(&cas_dir, 64 * 1024 * 1024).unwrap();
        let roots = make_test_roots(tmp.path());
        let cancel = AtomicBool::new(false);

        let bc_pos = make_bitcode(b"pos-main-cgu");
        let bc_small = make_bitcode(b"small-rlib-cgu");
        let bc_large_1 = make_bitcode(&vec![b'L'; 512]);
        let bc_large_2 = make_bitcode(&vec![b'M'; 512]);
        let elf_native = make_minimal_elf64_le_rel(b"native-obj");

        let d_pos = blake3::hash(&bc_pos).to_hex().to_string();
        let d_small = blake3::hash(&bc_small).to_hex().to_string();
        let d_large_1 = blake3::hash(&bc_large_1).to_hex().to_string();
        let d_large_2 = blake3::hash(&bc_large_2).to_hex().to_string();
        let d_native = blake3::hash(&elf_native).to_hex().to_string();

        fs::write(roots.job_dir.join("emit/main.rcgu.o"), &bc_pos).unwrap();

        let mut small_rlib = b"!<arch>\n".to_vec();
        push_ar_member(&mut small_rlib, "lib.rmeta/", b"rmeta");
        push_ar_member(&mut small_rlib, "small.rcgu.o/", &bc_small);
        push_ar_member(&mut small_rlib, "stub.o/", &elf_native);
        fs::write(roots.job_dir.join("deps/libsmall-1111.rlib"), &small_rlib).unwrap();

        let mut pure_rlib = b"!<arch>\n".to_vec();
        push_ar_member(&mut pure_rlib, "pure.o/", &elf_native);
        fs::write(roots.job_dir.join("deps/libpure_native-2222.rlib"), &pure_rlib).unwrap();

        let mut large_rlib = b"!<arch>\n".to_vec();
        push_ar_member(&mut large_rlib, "large0.rcgu.o/", &bc_large_1);
        push_ar_member(&mut large_rlib, "large1.rcgu.o/", &bc_large_2);
        fs::write(roots.job_dir.join("deps/liblarge-3333.rlib"), &large_rlib).unwrap();

        let input_rlib_digests = HashMap::from([
            (
                format!("{CANONICAL_PREFIX}/deps/libsmall-1111.rlib"),
                blake3::hash(&small_rlib).to_hex().to_string(),
            ),
            (
                format!("{CANONICAL_PREFIX}/deps/libpure_native-2222.rlib"),
                blake3::hash(&pure_rlib).to_hex().to_string(),
            ),
            (
                format!("{CANONICAL_PREFIX}/deps/liblarge-3333.rlib"),
                blake3::hash(&large_rlib).to_hex().to_string(),
            ),
        ]);

        let args = vec![
            format!("{CANONICAL_PREFIX}/emit/main.rcgu.o"),
            format!("{CANONICAL_PREFIX}/deps/libsmall-1111.rlib"),
            format!("{CANONICAL_PREFIX}/deps/libpure_native-2222.rlib"),
            format!("{CANONICAL_PREFIX}/deps/liblarge-3333.rlib"),
            format!("{CANONICAL_PREFIX}/deps/libsmall-1111.rlib"),
        ];

        // 1. Cold pass: 3 unique read-only .rlibs (including 1 pure-native) + 1 duplicate arg.
        let cold_dir = tmp.path().join("dtlto_cold");
        let cold_out = stage_dtlto_inputs_with_cache(
            &args,
            &format!("{CANONICAL_PREFIX}/emit"),
            &cold_dir,
            "/__shardc__/dtlto",
            DEFAULT_MAX_DTLTO_STAGED_BYTES,
            false,
            &roots,
            &input_rlib_digests,
            &cache,
            &cancel,
            None,
        )
        .expect("cold parallel staging must succeed");

        assert_eq!(cold_out.cache_misses, 3);
        assert_eq!(cold_out.cache_hits, 1);
        assert_eq!(cold_out.pure_native_hits, 0);
        assert_eq!(cold_out.pins.len(), 3);
        assert_eq!(cold_out.outcome.staged_bitcode_count, 5);
        assert_eq!(cold_out.outcome.staged_native_count, 2);

        let expected_rewritten_args = vec![
            format!("/__shardc__/dtlto/{d_pos}.bc"),
            "--start-lib".to_string(),
            format!("/__shardc__/dtlto/{d_small}.bc"),
            format!("/__shardc__/dtlto/native/0_1_{d_native}.o"),
            "--end-lib".to_string(),
            format!("{CANONICAL_PREFIX}/deps/libpure_native-2222.rlib"),
            "--start-lib".to_string(),
            format!("/__shardc__/dtlto/{d_large_1}.bc"),
            format!("/__shardc__/dtlto/{d_large_2}.bc"),
            "--end-lib".to_string(),
            "--start-lib".to_string(),
            format!("/__shardc__/dtlto/{d_small}_1.bc"),
            format!("/__shardc__/dtlto/native/2_1_{d_native}.o"),
            "--end-lib".to_string(),
        ];
        assert_eq!(cold_out.outcome.rewritten_args, expected_rewritten_args);

        let expected_bc_digests = HashMap::from([
            (format!("{d_pos}.bc"), (d_pos.clone(), bc_pos.len() as u64)),
            (
                format!("{d_small}.bc"),
                (d_small.clone(), bc_small.len() as u64),
            ),
            (
                format!("{d_small}_1.bc"),
                (d_small, bc_small.len() as u64),
            ),
            (
                format!("{d_large_1}.bc"),
                (d_large_1, bc_large_1.len() as u64),
            ),
            (
                format!("{d_large_2}.bc"),
                (d_large_2, bc_large_2.len() as u64),
            ),
        ]);
        assert_eq!(cold_out.staged_bc_digests, expected_bc_digests);

        // 2. Warm pass: all 4 .rlib occurrences hit cache, pure-native hits == 1.
        let warm_dir = tmp.path().join("dtlto_warm");
        let warm_out = stage_dtlto_inputs_with_cache(
            &args,
            &format!("{CANONICAL_PREFIX}/emit"),
            &warm_dir,
            "/__shardc__/dtlto",
            DEFAULT_MAX_DTLTO_STAGED_BYTES,
            false,
            &roots,
            &input_rlib_digests,
            &cache,
            &cancel,
            None,
        )
        .expect("warm parallel staging must succeed");

        assert_eq!(warm_out.cache_misses, 0);
        assert_eq!(warm_out.cache_hits, 4);
        assert_eq!(warm_out.pure_native_hits, 1);
        assert_eq!(warm_out.pins.len(), 3);
        assert_eq!(warm_out.outcome.rewritten_args, expected_rewritten_args);
        assert_eq!(warm_out.staged_bc_digests, expected_bc_digests);
        assert_eq!(
            warm_out.outcome.staged_total_bytes,
            cold_out.outcome.staged_total_bytes
        );
    }

    #[test]
    fn stage_dtlto_inputs_parallel_prewarm_preserves_earliest_error_order() {
        let tmp = tempfile::tempdir().unwrap();
        let cas_dir = tmp.path().join("cas");
        let cache = RlibUnpackCache::open(&cas_dir, 64 * 1024 * 1024).unwrap();
        let roots = make_test_roots(tmp.path());
        let cancel = AtomicBool::new(false);

        let bc_valid = make_bitcode(b"valid-rlib-cgu");
        let mut valid_rlib = b"!<arch>\n".to_vec();
        push_ar_member(&mut valid_rlib, "valid.rcgu.o/", &bc_valid);
        fs::write(roots.job_dir.join("deps/libvalid.rlib"), &valid_rlib).unwrap();
        fs::write(
            roots.job_dir.join("deps/libcorrupt.rlib"),
            b"not-a-valid-ar-archive",
        )
        .unwrap();

        // Subcase 1: [invalid.o, valid.rlib, corrupt.rlib] runs Phase 1 parallel pre-warm over 2
        // read-only .rlibs and still reports arg 0's error rather than corrupt.rlib's worker error.
        let subcase1_args = vec![
            format!("{CANONICAL_PREFIX}/deps/missing_invalid.o"),
            format!("{CANONICAL_PREFIX}/deps/libvalid.rlib"),
            format!("{CANONICAL_PREFIX}/deps/libcorrupt.rlib"),
        ];
        let err1 = stage_dtlto_inputs_with_cache(
            &subcase1_args,
            &format!("{CANONICAL_PREFIX}/emit"),
            &tmp.path().join("dtlto_err1"),
            "/__shardc__/dtlto",
            DEFAULT_MAX_DTLTO_STAGED_BYTES,
            false,
            &roots,
            &HashMap::new(),
            &cache,
            &cancel,
            None,
        )
        .expect_err("arg 0 invalid.o must fail");
        assert!(
            matches!(
                &err1,
                UnpackRlibsError::Fallback(msg)
                    if msg.contains("missing_invalid.o") && !msg.contains("invalid ar archive magic")
            ),
            "expected earliest arg 0 error, got: {err1}"
        );

        // Subcase 2: [--pop-state, rlib1.rlib, rlib2.rlib] breaks pre-scan on flag error and
        // returns arg 0's unbalanced --pop-state error.
        let subcase2_args = vec![
            "--pop-state".to_string(),
            format!("{CANONICAL_PREFIX}/deps/libvalid.rlib"),
            format!("{CANONICAL_PREFIX}/deps/libcorrupt.rlib"),
        ];
        let err2 = stage_dtlto_inputs_with_cache(
            &subcase2_args,
            &format!("{CANONICAL_PREFIX}/emit"),
            &tmp.path().join("dtlto_err2"),
            "/__shardc__/dtlto",
            DEFAULT_MAX_DTLTO_STAGED_BYTES,
            false,
            &roots,
            &HashMap::new(),
            &cache,
            &cancel,
            None,
        )
        .expect_err("arg 0 --pop-state must fail");
        assert!(
            matches!(&err2, UnpackRlibsError::Fallback(msg) if msg.contains("unbalanced --pop-state")),
            "expected unbalanced --pop-state error, got: {err2}"
        );
    }

    #[test]
    fn proactive_prewarmer_unpacks_pinned_rlib_and_deduplicates_queue() {
        let tmp = tempfile::tempdir().unwrap();
        let cas_dir = tmp.path().join("cas");
        let cas = CasStore::open(
            cas_dir.clone(),
            crate::cas::CasKeyMode::DigestOnly,
            64 * 1024 * 1024,
        )
        .unwrap();
        let cache = RlibUnpackCache::open(&cas_dir, 64 * 1024 * 1024).unwrap();

        let bc = make_bitcode(b"proactive-prewarm-cgu");
        let mut rlib = b"!<arch>\n".to_vec();
        push_ar_member(&mut rlib, "prewarm.rcgu.o/", &bc);

        // 1. Verify queue deduplication deterministically using 0 workers.
        let (digest, pin_a) = cas
            .put_bytes_and_pin(None, false, &rlib, Duration::ZERO)
            .unwrap();
        let (_digest_dup, pin_b) = cas
            .put_bytes_and_pin(Some(&digest), false, &rlib, Duration::ZERO)
            .unwrap();
        let rlib_cas_path = pin_a.path().unwrap();
        let key = RlibUnpackCacheKey {
            rlib_digest: digest.clone(),
            extract_embedded_llvmbc: false,
            split_llvm_major: 0,
            split_uniquified: false,
        };

        let dedup_prewarmer = ProactiveRlibPrewarmer::new_with_workers(Arc::clone(&cache), 0);
        assert!(dedup_prewarmer.try_enqueue(ProactiveRlibUnpackJob {
            rlib_path: rlib_cas_path.clone(),
            key: key.clone(),
            max_rlib_extract_bytes: DEFAULT_MAX_DTLTO_STAGED_BYTES,
            split_tools: None,
            split_publisher: None,
            _cas_pin: pin_a,
        }));
        assert!(
            !dedup_prewarmer.try_enqueue(ProactiveRlibUnpackJob {
                rlib_path: rlib_cas_path.clone(),
                key: key.clone(),
                max_rlib_extract_bytes: DEFAULT_MAX_DTLTO_STAGED_BYTES,
                split_tools: None,
                split_publisher: None,
                _cas_pin: pin_b,
            }),
            "duplicate key already in queue must be rejected"
        );
        dedup_prewarmer.shutdown();
        assert!(!cas.is_pinned(&digest));

        // 2. Verify lazy-spawned pool unpacks into cache, releases CAS pin, and skips cached keys.
        let prewarmer = ProactiveRlibPrewarmer::new(Arc::clone(&cache));
        assert!(
            prewarmer.workers.lock().unwrap().is_empty(),
            "ProactiveRlibPrewarmer::new must spawn zero idle threads"
        );

        let (_d2, pin_worker) = cas
            .put_bytes_and_pin(Some(&digest), false, &rlib, Duration::ZERO)
            .unwrap();
        assert!(cas.is_pinned(&digest));
        assert!(prewarmer.try_enqueue(ProactiveRlibUnpackJob {
            rlib_path: rlib_cas_path.clone(),
            key: key.clone(),
            max_rlib_extract_bytes: DEFAULT_MAX_DTLTO_STAGED_BYTES,
            split_tools: None,
            split_publisher: None,
            _cas_pin: pin_worker,
        }));
        assert_eq!(prewarmer.workers.lock().unwrap().len(), PROACTIVE_PREWARM_MAX_WORKERS);

        let deadline = Instant::now() + Duration::from_secs(5);
        while (!cache.contains_key(&key) || cas.is_pinned(&digest)) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(cache.contains_key(&key), "prewarmer must unpack rlib into cache");
        assert!(
            !cas.is_pinned(&digest),
            "prewarmer must drop _cas_pin immediately after unpacking"
        );

        let cancel = AtomicBool::new(false);
        let (_dir, manifest, cache_pin, hit) = cache
            .get_or_unpack_and_pin(&rlib_cas_path, &key, DEFAULT_MAX_DTLTO_STAGED_BYTES, &cancel)
            .unwrap();
        assert!(hit, "prewarmed entry must be a cache hit");
        assert_eq!(manifest.members.len(), 1);
        drop(cache_pin);

        // Subsequent enqueue for already-cached key is fast-path skipped and drops its CAS pin.
        let (_d3, pin_skip) = cas
            .put_bytes_and_pin(Some(&digest), false, &rlib, Duration::ZERO)
            .unwrap();
        assert!(!prewarmer.try_enqueue(ProactiveRlibUnpackJob {
            rlib_path: rlib_cas_path,
            key,
            max_rlib_extract_bytes: DEFAULT_MAX_DTLTO_STAGED_BYTES,
            split_tools: None,
            split_publisher: None,
            _cas_pin: pin_skip,
        }));
        assert!(!cas.is_pinned(&digest));
        prewarmer.shutdown();
    }

    #[test]
    fn proactive_prewarmer_bounds_queue_and_shuts_down_cleanly() {
        let tmp = tempfile::tempdir().unwrap();
        let cas_dir = tmp.path().join("cas");
        let cas = CasStore::open(
            cas_dir.clone(),
            crate::cas::CasKeyMode::DigestOnly,
            64 * 1024 * 1024,
        )
        .unwrap();
        let cache = RlibUnpackCache::open(&cas_dir, 64 * 1024 * 1024).unwrap();

        let prewarmer = ProactiveRlibPrewarmer::new_with_workers(Arc::clone(&cache), 0);
        let mut accepted_digests = Vec::with_capacity(PROACTIVE_PREWARM_MAX_QUEUE);
        for idx in 0..PROACTIVE_PREWARM_MAX_QUEUE {
            let bc = make_bitcode(format!("bounded-queue-cgu-{idx}").as_bytes());
            let mut rlib = b"!<arch>\n".to_vec();
            push_ar_member(&mut rlib, "q.rcgu.o/", &bc);
            let (digest, pin) = cas
                .put_bytes_and_pin(None, false, &rlib, Duration::ZERO)
                .unwrap();
            let path = pin.path().unwrap();
            assert!(
                prewarmer.try_enqueue(ProactiveRlibUnpackJob {
                    rlib_path: path,
                    key: RlibUnpackCacheKey {
                        rlib_digest: digest.clone(),
                        extract_embedded_llvmbc: false,
                        split_llvm_major: 0,
                        split_uniquified: false,
                    },
                    max_rlib_extract_bytes: DEFAULT_MAX_DTLTO_STAGED_BYTES,
                    split_tools: None,
                    split_publisher: None,
                    _cas_pin: pin,
                }),
                "job {idx} within queue capacity must be accepted"
            );
            assert!(cas.is_pinned(&digest));
            accepted_digests.push(digest);
        }
        assert!(prewarmer.workers.lock().unwrap().is_empty());

        // Job exceeding PROACTIVE_PREWARM_MAX_QUEUE must be rejected and its CAS pin dropped immediately.
        let bc_extra = make_bitcode(b"bounded-queue-overflow-extra");
        let mut rlib_extra = b"!<arch>\n".to_vec();
        push_ar_member(&mut rlib_extra, "qextra.rcgu.o/", &bc_extra);
        let (digest_extra, pin_extra) = cas
            .put_bytes_and_pin(None, false, &rlib_extra, Duration::ZERO)
            .unwrap();
        let path_extra = pin_extra.path().unwrap();
        assert!(
            !prewarmer.try_enqueue(ProactiveRlibUnpackJob {
                rlib_path: path_extra.clone(),
                key: RlibUnpackCacheKey {
                    rlib_digest: digest_extra.clone(),
                    extract_embedded_llvmbc: false,
                    split_llvm_major: 0,
                    split_uniquified: false,
                },
                max_rlib_extract_bytes: DEFAULT_MAX_DTLTO_STAGED_BYTES,
                split_tools: None,
                split_publisher: None,
                _cas_pin: pin_extra,
            }),
            "job exceeding PROACTIVE_PREWARM_MAX_QUEUE must be rejected"
        );
        assert!(!cas.is_pinned(&digest_extra));

        // Shutdown clears pending queue, drops all queued CAS pins, and rejects future enqueues.
        prewarmer.shutdown();
        {
            let q = prewarmer.state.queue.lock().unwrap();
            assert!(q.closed);
            assert!(q.queue.is_empty());
            assert!(q.queued_keys.is_empty());
        }
        for digest in &accepted_digests {
            assert!(
                !cas.is_pinned(digest),
                "shutdown must drop queued CAS pin for {digest}"
            );
        }
        let (_d, pin_after_close) = cas
            .put_bytes_and_pin(Some(&digest_extra), false, &rlib_extra, Duration::ZERO)
            .unwrap();
        assert!(!prewarmer.try_enqueue(ProactiveRlibUnpackJob {
            rlib_path: path_extra.clone(),
            key: RlibUnpackCacheKey {
                rlib_digest: digest_extra.clone(),
                extract_embedded_llvmbc: false,
                split_llvm_major: 0,
                split_uniquified: false,
            },
            max_rlib_extract_bytes: DEFAULT_MAX_DTLTO_STAGED_BYTES,
            split_tools: None,
            split_publisher: None,
            _cas_pin: pin_after_close,
        }));
        assert!(!cas.is_pinned(&digest_extra));

        // Also verify 2-worker pool spawns lazily on first enqueue and joins cleanly on shutdown.
        let pool = ProactiveRlibPrewarmer::new_with_workers(Arc::clone(&cache), 2);
        assert!(pool.workers.lock().unwrap().is_empty());
        let (_d, pin_live) = cas
            .put_bytes_and_pin(Some(&digest_extra), false, &rlib_extra, Duration::ZERO)
            .unwrap();
        assert!(pool.try_enqueue(ProactiveRlibUnpackJob {
            rlib_path: path_extra,
            key: RlibUnpackCacheKey {
                rlib_digest: digest_extra,
                extract_embedded_llvmbc: false,
                split_llvm_major: 0,
                split_uniquified: false,
            },
            max_rlib_extract_bytes: DEFAULT_MAX_DTLTO_STAGED_BYTES,
            split_tools: None,
            split_publisher: None,
            _cas_pin: pin_live,
        }));
        assert_eq!(pool.workers.lock().unwrap().len(), 2);
        pool.shutdown();
        assert!(pool.workers.lock().unwrap().is_empty());
        pool.shutdown();
    }

    #[test]
    fn proactive_prewarmer_singleflight_coalesces_with_foreground_stage() {
        let tmp = tempfile::tempdir().unwrap();
        let cas_dir = tmp.path().join("cas");
        let cas = CasStore::open(
            cas_dir.clone(),
            crate::cas::CasKeyMode::DigestOnly,
            64 * 1024 * 1024,
        )
        .unwrap();
        let cache = RlibUnpackCache::open(&cas_dir, 64 * 1024 * 1024).unwrap();
        let roots = make_test_roots(tmp.path());
        let prewarmer = ProactiveRlibPrewarmer::new(Arc::clone(&cache));

        // 1. When foreground holds the single-flight slot, try_enqueue sees is_in_flight() and skips.
        let bc1 = make_bitcode(b"singleflight-fg-first-cgu");
        let mut rlib1 = b"!<arch>\n".to_vec();
        push_ar_member(&mut rlib1, "fg.rcgu.o/", &bc1);
        let (digest1, pin1) = cas
            .put_bytes_and_pin(None, false, &rlib1, Duration::ZERO)
            .unwrap();
        let cas_path1 = pin1.path().unwrap();
        fs::write(roots.job_dir.join("deps/libfg_first-1111.rlib"), &rlib1).unwrap();
        let key1 = RlibUnpackCacheKey {
            rlib_digest: digest1.clone(),
            extract_embedded_llvmbc: false,
            split_llvm_major: 0,
            split_uniquified: false,
        };

        let leader_cancel = AtomicBool::new(false);
        let leader_guard = cache
            .acquire_in_flight_or_wait(&key1, &leader_cancel, true, None)
            .unwrap()
            .expect("leader must acquire in-flight slot");
        assert!(
            !prewarmer.try_enqueue(ProactiveRlibUnpackJob {
                rlib_path: cas_path1,
                key: key1.clone(),
                max_rlib_extract_bytes: DEFAULT_MAX_DTLTO_STAGED_BYTES,
                split_tools: None,
                split_publisher: None,
                _cas_pin: pin1,
            }),
            "in-flight key must be skipped by try_enqueue"
        );
        assert!(!cas.is_pinned(&digest1));

        let cache_fg = Arc::clone(&cache);
        let roots_fg = roots.clone();
        let dtlto_dir1 = tmp.path().join("dtlto_fg1");
        let digests1 = HashMap::from([(
            format!("{CANONICAL_PREFIX}/deps/libfg_first-1111.rlib"),
            digest1,
        )]);
        let args1 = vec![format!("{CANONICAL_PREFIX}/deps/libfg_first-1111.rlib")];
        let fg_handle = std::thread::spawn(move || {
            let cancel = AtomicBool::new(false);
            stage_dtlto_inputs_with_cache(
                &args1,
                &format!("{CANONICAL_PREFIX}/emit"),
                &dtlto_dir1,
                "/__shardc__/dtlto",
                DEFAULT_MAX_DTLTO_STAGED_BYTES,
                false,
                &roots_fg,
                &digests1,
                &cache_fg,
                &cancel,
                None,
            )
        });
        std::thread::sleep(Duration::from_millis(20));
        drop(leader_guard);
        let fg_out1 = fg_handle.join().unwrap().unwrap();
        assert_eq!(fg_out1.cache_misses, 1);
        assert_eq!(fg_out1.cache_hits, 0);
        let d_bc1 = blake3::hash(&bc1).to_hex().to_string();
        assert_eq!(
            fg_out1.outcome.rewritten_args,
            vec![
                "--start-lib".to_string(),
                format!("/__shardc__/dtlto/{d_bc1}.bc"),
                "--end-lib".to_string(),
            ]
        );

        // 2. Concurrent prewarm + foreground stage coalesce via single-flight with exact output.
        let bc2 = make_bitcode(b"singleflight-bg-fg-coalesce-cgu");
        let mut rlib2 = b"!<arch>\n".to_vec();
        push_ar_member(&mut rlib2, "bgfg.rcgu.o/", &bc2);
        let (digest2, pin2) = cas
            .put_bytes_and_pin(None, false, &rlib2, Duration::ZERO)
            .unwrap();
        let cas_path2 = pin2.path().unwrap();
        fs::write(roots.job_dir.join("deps/libbg_fg-2222.rlib"), &rlib2).unwrap();
        let key2 = RlibUnpackCacheKey {
            rlib_digest: digest2.clone(),
            extract_embedded_llvmbc: false,
            split_llvm_major: 0,
            split_uniquified: false,
        };

        assert!(prewarmer.try_enqueue(ProactiveRlibUnpackJob {
            rlib_path: cas_path2,
            key: key2.clone(),
            max_rlib_extract_bytes: DEFAULT_MAX_DTLTO_STAGED_BYTES,
            split_tools: None,
            split_publisher: None,
            _cas_pin: pin2,
        }));

        let cancel2 = AtomicBool::new(false);
        let digests2 = HashMap::from([(
            format!("{CANONICAL_PREFIX}/deps/libbg_fg-2222.rlib"),
            digest2.clone(),
        )]);
        let fg_out2 = stage_dtlto_inputs_with_cache(
            &[format!("{CANONICAL_PREFIX}/deps/libbg_fg-2222.rlib")],
            &format!("{CANONICAL_PREFIX}/emit"),
            &tmp.path().join("dtlto_fg2"),
            "/__shardc__/dtlto",
            DEFAULT_MAX_DTLTO_STAGED_BYTES,
            false,
            &roots,
            &digests2,
            &cache,
            &cancel2,
            None,
        )
        .unwrap();
        assert_eq!(fg_out2.cache_hits + fg_out2.cache_misses, 1);
        let d_bc2 = blake3::hash(&bc2).to_hex().to_string();
        assert_eq!(
            fg_out2.outcome.rewritten_args,
            vec![
                "--start-lib".to_string(),
                format!("/__shardc__/dtlto/{d_bc2}.bc"),
                "--end-lib".to_string(),
            ]
        );
        assert_eq!(
            fg_out2.staged_bc_digests,
            HashMap::from([(format!("{d_bc2}.bc"), (d_bc2, bc2.len() as u64))])
        );

        let deadline = Instant::now() + Duration::from_secs(5);
        while (!cache.contains_key(&key2) || cas.is_pinned(&digest2)) && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(cache.contains_key(&key2));
        assert!(!cas.is_pinned(&digest2));
        assert!(cache.in_flight.lock().unwrap().is_empty());

        prewarmer.shutdown();
    }

    #[test]
    fn try_split_giant_bitcode_member_prefers_fused_split_bin_and_handles_fallback_and_inline_asm() {
        let write_exec_script = |path: &Path, body: &str| {
            let parent = path.parent().unwrap();
            let tmp_path = parent.join(format!(
                ".tmp.{}.{}",
                path.file_name().unwrap().to_string_lossy(),
                Uuid::new_v4()
            ));
            {
                let mut f = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&tmp_path)
                    .unwrap();
                f.write_all(body.as_bytes()).unwrap();
                f.flush().unwrap();
            }
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o755)).unwrap();
            fs::rename(&tmp_path, path).unwrap();
        };

        let tmp = tempfile::tempdir().unwrap();
        let tools_dir = tmp.path().join("tools");
        fs::create_dir_all(&tools_dir).unwrap();
        let opt_pool = Arc::new(OptPermitPool::new(8));

        let sentinel_marker = tmp.path().join("llvm_split_invoked.marker");
        let sentinel_split = tools_dir.join("llvm-split-sentinel");
        write_exec_script(
            &sentinel_split,
            &format!(
                "#!/bin/sh\ntouch \"{}\"\nexit 99\n",
                sentinel_marker.display()
            ),
        );
        let sentinel_opt = tools_dir.join("opt-sentinel");
        write_exec_script(
            &sentinel_opt,
            &format!(
                "#!/bin/sh\ntouch \"{}\"\nexit 99\n",
                sentinel_marker.display()
            ),
        );

        let working_split = tools_dir.join("llvm-split-23");
        write_exec_script(
            &working_split,
            r#"#!/bin/sh
j=0
prefix=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -j=*) j="${1#-j=}" ;;
    -o) shift; prefix="$1" ;;
  esac
  shift
done
i=0
while [ "$i" -lt "$j" ]; do
  printf 'BC\300\336three-tool-part-%s' "$i" > "${prefix}${i}"
  i=$((i + 1))
done
"#,
        );
        let working_opt = tools_dir.join("opt-23");
        write_exec_script(
            &working_opt,
            r#"#!/bin/sh
out=""
in=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --thinlto-bc|-passes=*) ;;
    -o) shift; out="$1" ;;
    *) in="$1" ;;
  esac
  shift
done
cat "$in" > "$out"
"#,
        );

        // 1. Fused splitter succeeds without invoking llvm-split or opt, removes original bc_path,
        //    and returns 8 CachedRlibMember::Bitcode entries with exact full-file BLAKE3 digests.
        let fused_ok = tools_dir.join("shardc-bc-split-ok");
        write_exec_script(
            &fused_ok,
            r#"#!/bin/sh
ways=""
suffix=""
prefix=""
while [ "$#" -gt 1 ]; do
  case "$1" in
    --ways) ways="$2"; shift 2 ;;
    --suffix) suffix="$2"; shift 2 ;;
    --out-prefix) prefix="$2"; shift 2 ;;
    *) break ;;
  esac
done
[ "$ways" = "8" ] || exit 11
[ "$suffix" = "u_0" ] || exit 12
[ -n "$prefix" ] || exit 13
[ -f "$1" ] || exit 14
i=0
while [ "$i" -lt "$ways" ]; do
  printf 'BC\300\336fused-part-%s-%s' "$i" "$suffix" > "${prefix}${i}.bc"
  i=$((i + 1))
done
"#,
        );
        let case1_dir = tmp.path().join("case1");
        fs::create_dir_all(&case1_dir).unwrap();
        let bc1 = case1_dir.join("m0.bc");
        let bc_payload = make_bitcode(b"fused-giant-input");
        fs::write(&bc1, &bc_payload).unwrap();
        let tools_fused_ok = crate::worker::clang::LlvmSplitTools {
            llvm_major: 23,
            llvm_split_bin: sentinel_split.clone(),
            opt_bin: sentinel_opt.clone(),
            libllvm_path: None,
            fused_split_bin: Some(fused_ok.clone()),
            thin_link_bin: None,
        };
        let cancel = AtomicBool::new(false);
        let members1 = try_split_giant_bitcode_member(
            &bc1,
            &case1_dir,
            0,
            "u_0",
            &tools_fused_ok,
            8,
            DEFAULT_MAX_DTLTO_STAGED_BYTES,
            &opt_pool,
            &cancel,
        )
        .expect("fused split must not error")
        .expect("fused split must return Some(members)");
        assert!(!sentinel_marker.exists(), "llvm-split/opt must not run");
        assert!(!bc1.exists(), "original bc_path must be removed");
        assert_eq!(members1.len(), 8);
        for (p, m) in members1.iter().enumerate() {
            let mut expected = b"BC\xc0\xde".to_vec();
            expected.extend_from_slice(format!("fused-part-{p}-u_0").as_bytes());
            let expected_digest = blake3::hash(&expected).to_hex().to_string();
            match m {
                CachedRlibMember::Bitcode {
                    file_name,
                    digest,
                    size_bytes,
                } => {
                    assert_eq!(file_name, &format!("m0_p{p}.bc"));
                    assert_eq!(digest, &expected_digest);
                    assert_eq!(*size_bytes, expected.len() as u64);
                }
                other => panic!("expected bitcode member, got {other:?}"),
            }
        }

        // 2. Exit code 2 (module inline asm) -> Ok(None) immediately, bc_path intact, no 3-tool fallback.
        let fused_asm = tools_dir.join("shardc-bc-split-asm");
        write_exec_script(&fused_asm, "#!/bin/sh\nexit 2\n");
        let case2_dir = tmp.path().join("case2");
        fs::create_dir_all(&case2_dir).unwrap();
        let bc2 = case2_dir.join("m0.bc");
        fs::write(&bc2, &bc_payload).unwrap();
        let tools_fused_asm = crate::worker::clang::LlvmSplitTools {
            llvm_major: 23,
            llvm_split_bin: sentinel_split.clone(),
            opt_bin: sentinel_opt.clone(),
            libllvm_path: None,
            fused_split_bin: Some(fused_asm),
            thin_link_bin: None,
        };
        let res2 = try_split_giant_bitcode_member(
            &bc2,
            &case2_dir,
            0,
            "u_2",
            &tools_fused_asm,
            8,
            DEFAULT_MAX_DTLTO_STAGED_BYTES,
            &opt_pool,
            &cancel,
        )
        .expect("inline-asm exit 2 must fail open");
        assert!(res2.is_none());
        assert!(bc2.is_file(), "bc_path must remain intact on inline-asm fail-open");
        assert!(!sentinel_marker.exists(), "exit 2 must not fall back to llvm-split");

        // 3. Exit code 1 -> cleans partial files and falls back transparently to 3-tool pipeline.
        let fused_err = tools_dir.join("shardc-bc-split-err");
        write_exec_script(
            &fused_err,
            r#"#!/bin/sh
prefix=""
while [ "$#" -gt 1 ]; do
  case "$1" in
    --out-prefix) prefix="$2"; shift 2 ;;
    *) shift ;;
  esac
done
printf 'partial' > "${prefix}0.bc"
exit 1
"#,
        );
        let case3_dir = tmp.path().join("case3");
        fs::create_dir_all(&case3_dir).unwrap();
        let bc3 = case3_dir.join("m0.bc");
        fs::write(&bc3, &bc_payload).unwrap();
        let tools_fallback = crate::worker::clang::LlvmSplitTools {
            llvm_major: 23,
            llvm_split_bin: working_split,
            opt_bin: working_opt,
            libllvm_path: None,
            fused_split_bin: Some(fused_err),
            thin_link_bin: None,
        };
        let members3 = try_split_giant_bitcode_member(
            &bc3,
            &case3_dir,
            0,
            "u_3",
            &tools_fallback,
            8,
            DEFAULT_MAX_DTLTO_STAGED_BYTES,
            &opt_pool,
            &cancel,
        )
        .expect("fallback to 3-tool pipeline must not error")
        .expect("3-tool fallback must succeed");
        assert!(!bc3.exists());
        assert_eq!(members3.len(), 8);
        let mut expected_p0 = b"BC\xc0\xde".to_vec();
        expected_p0.extend_from_slice(b"three-tool-part-0");
        assert_eq!(fs::read(case3_dir.join("m0_p0.bc")).unwrap(), expected_p0);

        // 4. Over-budget fused output -> cleans partial files, returns Ok(None), bc_path intact, no 3-tool fallback.
        let case4_dir = tmp.path().join("case4");
        fs::create_dir_all(&case4_dir).unwrap();
        let bc4 = case4_dir.join("m0.bc");
        fs::write(&bc4, &bc_payload).unwrap();
        let res4 = try_split_giant_bitcode_member(
            &bc4,
            &case4_dir,
            0,
            "u_0",
            &tools_fused_ok,
            8,
            10,
            &opt_pool,
            &cancel,
        )
        .expect("over-budget fused split must fail open");
        assert!(res4.is_none());
        assert!(bc4.is_file());
        assert!(!sentinel_marker.exists(), "over-budget must not fall back to llvm-split");
        for p in 0..8 {
            assert!(!case4_dir.join(format!("m0_p{p}.bc")).exists());
        }

        // 5. Cancelled while fused_split_bin sleeps -> kills child, cleans partial outputs, returns Fallback error.
        let fused_sleep = tools_dir.join("shardc-bc-split-sleep");
        write_exec_script(
            &fused_sleep,
            r#"#!/bin/sh
prefix=""
while [ "$#" -gt 1 ]; do
  case "$1" in
    --out-prefix) prefix="$2"; shift 2 ;;
    *) shift ;;
  esac
done
printf 'BC\300\336partial' > "${prefix}0.bc"
exec sleep 30
"#,
        );
        let case5_dir = tmp.path().join("case5");
        fs::create_dir_all(&case5_dir).unwrap();
        let bc5 = case5_dir.join("m0.bc");
        fs::write(&bc5, &bc_payload).unwrap();
        let tools_sleep = crate::worker::clang::LlvmSplitTools {
            llvm_major: 23,
            llvm_split_bin: sentinel_split,
            opt_bin: sentinel_opt,
            libllvm_path: None,
            fused_split_bin: Some(fused_sleep),
            thin_link_bin: None,
        };
        let cancel5 = Arc::new(AtomicBool::new(false));
        let cancel5_c = Arc::clone(&cancel5);
        let partial_p0 = case5_dir.join("m0_p0.bc");
        let killer = std::thread::spawn(move || {
            let start = Instant::now();
            while !partial_p0.exists() && start.elapsed() < Duration::from_secs(5) {
                std::thread::sleep(Duration::from_millis(10));
            }
            cancel5_c.store(true, Ordering::Release);
        });
        let err5 = try_split_giant_bitcode_member(
            &bc5,
            &case5_dir,
            0,
            "u_5",
            &tools_sleep,
            8,
            DEFAULT_MAX_DTLTO_STAGED_BYTES,
            &opt_pool,
            &cancel5,
        )
        .expect_err("cancelled fused split must fail closed");
        killer.join().unwrap();
        assert!(
            matches!(&err5, UnpackRlibsError::Fallback(msg) if msg.contains("cancelled")),
            "unexpected error: {err5}"
        );
        assert!(!case5_dir.join("m0_p0.bc").exists());
        assert!(bc5.is_file());
    }

    fn write_exec_script_for_test(path: &Path, body: &str) {
        let parent = path.parent().unwrap();
        let tmp_path = parent.join(format!(
            ".tmp.{}.{}",
            path.file_name().unwrap().to_string_lossy(),
            Uuid::new_v4()
        ));
        {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)
                .unwrap();
            f.write_all(body.as_bytes()).unwrap();
            f.flush().unwrap();
        }
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o755)).unwrap();
        fs::rename(&tmp_path, path).unwrap();
    }

    fn write_sparse_128mib_rlib(
        path: &Path,
        small_bc: Option<&[u8]>,
        native_elf: Option<&[u8]>,
    ) -> String {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
            .unwrap();
        f.write_all(b"!<arch>\n").unwrap();

        let write_ar_header = |file: &mut File, raw_name: &str, data_len: u64| {
            let mut hdr = [b' '; 60];
            let name_bytes = raw_name.as_bytes();
            assert!(name_bytes.len() <= 16);
            hdr[..name_bytes.len()].copy_from_slice(name_bytes);
            let size_str = format!("{data_len}");
            hdr[48..48 + size_str.len()].copy_from_slice(size_str.as_bytes());
            hdr[58..60].copy_from_slice(b"`\n");
            file.write_all(&hdr).unwrap();
        };

        // Member 0: 36 MiB sparse raw bitcode (even length, no ar padding needed).
        let giant_len = MEDIUM_BITCODE_SPLIT_THRESHOLD_BYTES;
        write_ar_header(&mut f, "giant.rcgu.o/", giant_len);
        let giant_start = f.stream_position().unwrap();
        f.write_all(&LLVM_BITCODE_MAGIC).unwrap();
        let mut end_pos = giant_start + giant_len;
        f.set_len(end_pos).unwrap();
        f.seek(SeekFrom::Start(end_pos)).unwrap();

        if let Some(bc) = small_bc {
            write_ar_header(&mut f, "small.rcgu.o/", bc.len() as u64);
            f.write_all(bc).unwrap();
            if (bc.len() & 1) == 1 {
                f.write_all(b"\n").unwrap();
            }
            end_pos = f.stream_position().unwrap();
        }
        if let Some(elf) = native_elf {
            write_ar_header(&mut f, "native.o/", elf.len() as u64);
            f.write_all(elf).unwrap();
            if (elf.len() & 1) == 1 {
                f.write_all(b"\n").unwrap();
            }
            end_pos = f.stream_position().unwrap();
        }
        f.flush().unwrap();
        assert_eq!(f.metadata().unwrap().len(), end_pos);

        f.seek(SeekFrom::Start(0)).unwrap();
        let mut hasher = blake3::Hasher::new();
        hasher.update_reader(&mut f).unwrap();
        hasher.finalize().to_hex().to_string()
    }

    struct MockRemoteSplitFetcher {
        lookup_count: AtomicUsize,
        download_count: AtomicUsize,
        lookup_fn: Box<dyn Fn(&RlibUnpackCacheKey, &AtomicBool) -> RemoteRlibSplitLookup + Send + Sync>,
        download_fn: Box<
            dyn Fn(&[crate::proto::RlibSplitSliceDownload], &Path, &AtomicBool) -> Result<HashMap<String, PathBuf>, bool>
                + Send
                + Sync,
        >,
    }

    impl fmt::Debug for MockRemoteSplitFetcher {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("MockRemoteSplitFetcher")
                .field("lookup_count", &self.lookup_count)
                .field("download_count", &self.download_count)
                .finish()
        }
    }

    impl RlibSplitRemoteFetcher for MockRemoteSplitFetcher {
        fn lookup_split_manifest(
            &self,
            key: &RlibUnpackCacheKey,
            cancel: &AtomicBool,
        ) -> RemoteRlibSplitLookup {
            self.lookup_count.fetch_add(1, Ordering::SeqCst);
            (self.lookup_fn)(key, cancel)
        }

        fn download_split_slices(
            &self,
            downloads: &[crate::proto::RlibSplitSliceDownload],
            dest_dir: &Path,
            cancel: &AtomicBool,
        ) -> Result<HashMap<String, PathBuf>, bool> {
            self.download_count.fetch_add(1, Ordering::SeqCst);
            (self.download_fn)(downloads, dest_dir, cancel)
        }
    }

    #[derive(Debug, Default)]
    struct MockSplitPublisher {
        published: Mutex<Vec<(RlibUnpackCacheKey, PathBuf, CachedRlibManifest, RlibUnpackPinGuard)>>,
    }

    impl RlibSplitPublisher for MockSplitPublisher {
        fn publish_split(
            &self,
            key: RlibUnpackCacheKey,
            entry_dir: PathBuf,
            manifest: CachedRlibManifest,
            pin: RlibUnpackPinGuard,
        ) {
            self.published
                .lock()
                .unwrap()
                .push((key, entry_dir, manifest, pin));
        }
    }

    #[test]
    fn cached_rlib_manifest_split_members_backward_compat_and_validation() {
        let tmp = tempfile::tempdir().unwrap();

        // 1. Legacy manifest.json without split_members deserializes cleanly.
        let legacy_json =
            r#"{"version":1,"pure_native":false,"split_uniquified":false,"members":[]}"#;
        let legacy: CachedRlibManifest = serde_json::from_str(legacy_json).unwrap();
        assert!(legacy.split_members.is_empty());
        assert!(legacy.to_split_manifest_proto().is_none());

        // 2. Split unpack persists split_members and survives reopen.
        let tools_dir = tmp.path().join("tools");
        fs::create_dir_all(&tools_dir).unwrap();
        let fake_split = tools_dir.join("llvm-split-23");
        write_exec_script_for_test(
            &fake_split,
            r#"#!/bin/sh
j=0; prefix=""
while [ "$#" -gt 0 ]; do
  case "$1" in -j=*) j="${1#-j=}" ;; -o) shift; prefix="$1" ;; esac
  shift
done
i=0
while [ "$i" -lt "$j" ]; do
  printf 'BC\300\336compat-part-%s' "$i" > "${prefix}${i}"
  i=$((i + 1))
done
"#,
        );
        let fake_opt = tools_dir.join("opt-23");
        write_exec_script_for_test(
            &fake_opt,
            r#"#!/bin/sh
out=""; in=""
while [ "$#" -gt 0 ]; do
  case "$1" in --thinlto-bc|-passes=*) ;; -o) shift; out="$1" ;; *) in="$1" ;; esac
  shift
done
cat "$in" > "$out"
"#,
        );

        let bc = make_bitcode(b"split-compat-giant-bitcode-payload");
        let mut rlib = b"!<arch>\n".to_vec();
        push_ar_member(&mut rlib, "giant.rcgu.o/", &bc);
        let rlib_path = tmp.path().join("libcompat.rlib");
        fs::write(&rlib_path, &rlib).unwrap();
        let key = RlibUnpackCacheKey {
            rlib_digest: blake3::hash(&rlib).to_hex().to_string(),
            extract_embedded_llvmbc: false,
            split_llvm_major: 23,
            split_uniquified: false,
        };
        let tools = crate::worker::clang::LlvmSplitTools {
            llvm_major: 23,
            llvm_split_bin: fake_split,
            opt_bin: fake_opt,
            libllvm_path: None,
            fused_split_bin: None,
            thin_link_bin: None,
        };

        let cas_dir = tmp.path().join("cas");
        let cache = RlibUnpackCache::open(&cas_dir, 64 * 1024 * 1024).unwrap();
        let cancel = AtomicBool::new(false);
        let (entry_dir, manifest, pin, hit) = cache
            .get_or_unpack_and_pin_inner(
                &rlib_path,
                &key,
                DEFAULT_MAX_DTLTO_STAGED_BYTES,
                Some(&tools),
                16,
                None,
                None,
                &cancel,
            )
            .unwrap();
        assert!(!hit);
        assert_eq!(manifest.split_members.len(), 1);
        assert_eq!(manifest.split_members[0].member_idx, 0);
        assert_eq!(manifest.split_members[0].orig_bitcode_size, bc.len() as u64);
        assert_eq!(manifest.split_members[0].slices.len(), SMALL_BITCODE_SPLIT_WAYS);
        for (p, slice) in manifest.split_members[0].slices.iter().enumerate() {
            assert_eq!(slice.file_name, format!("m0_p{p}.bc"));
            let data = fs::read(entry_dir.join(&slice.file_name)).unwrap();
            assert_eq!(slice.raw_size, data.len() as u64);
            assert_eq!(slice.digest, blake3::hash(&data).to_hex().to_string());
        }
        assert!(manifest.to_split_manifest_proto().is_some());
        drop(pin);
        drop(cache);

        let reopened = RlibUnpackCache::open(&cas_dir, 64 * 1024 * 1024).unwrap();
        let (_d2, reloaded, pin2) = reopened.get_and_pin(&key).unwrap().unwrap();
        assert_eq!(reloaded.split_members, manifest.split_members);
        drop(pin2);

        // 3. Tampered split_members cases are rejected by load_and_validate_manifest.
        let copy_entry = |name: &str, m: &CachedRlibManifest| -> PathBuf {
            let dir = tmp.path().join(name);
            fs::create_dir_all(&dir).unwrap();
            for member in &manifest.members {
                let fname = match member {
                    CachedRlibMember::Bitcode { file_name, .. }
                    | CachedRlibMember::Native { file_name, .. } => file_name,
                };
                fs::copy(entry_dir.join(fname), dir.join(fname)).unwrap();
            }
            fs::write(dir.join("manifest.json"), serde_json::to_vec(m).unwrap()).unwrap();
            dir
        };

        let mut bad_digest = manifest.clone();
        bad_digest.split_members[0].slices[0].digest = "0".repeat(64);
        let dir_bad_digest = copy_entry("tamper_digest", &bad_digest);
        assert!(RlibUnpackCache::load_and_validate_manifest(&dir_bad_digest, true).is_none());

        let mut bad_fname = manifest.clone();
        bad_fname.split_members[0].slices[0].file_name = "unknown.bc".to_string();
        let dir_bad_fname = copy_entry("tamper_fname", &bad_fname);
        assert!(RlibUnpackCache::load_and_validate_manifest(&dir_bad_fname, true).is_none());

        let mut dup_idx = manifest.clone();
        let dup_clone = dup_idx.split_members[0].clone();
        dup_idx.split_members.push(dup_clone);
        let dir_dup = copy_entry("tamper_dup", &dup_idx);
        assert!(RlibUnpackCache::load_and_validate_manifest(&dir_dup, true).is_none());

        let mut unsplit_with_split = manifest.clone();
        unsplit_with_split.version = CACHED_RLIB_MANIFEST_VERSION_UNSPLIT;
        let dir_unsplit = copy_entry("tamper_unsplit", &unsplit_with_split);
        assert!(RlibUnpackCache::load_and_validate_manifest(&dir_unsplit, false).is_none());

        // Legacy v1 unsplit and v2 split manifest versions must be invalidated.
        let mut stale_v1_unsplit = manifest.clone();
        stale_v1_unsplit.version = 1;
        stale_v1_unsplit.split_members.clear();
        let dir_v1 = copy_entry("stale_v1", &stale_v1_unsplit);
        assert!(RlibUnpackCache::load_and_validate_manifest(&dir_v1, false).is_none());

        let mut stale_v2_split = manifest.clone();
        stale_v2_split.version = 2;
        let dir_v2 = copy_entry("stale_v2", &stale_v2_split);
        assert!(RlibUnpackCache::load_and_validate_manifest(&dir_v2, true).is_none());

        let mut stale_v4_split = manifest.clone();
        stale_v4_split.version = 4;
        let dir_v4 = copy_entry("stale_v4", &stale_v4_split);
        assert!(RlibUnpackCache::load_and_validate_manifest(&dir_v4, true).is_none());

        let mut stale_v3_unsplit = manifest.clone();
        stale_v3_unsplit.version = 3;
        stale_v3_unsplit.split_members.clear();
        let dir_v3_unsplit = copy_entry("stale_v3_unsplit", &stale_v3_unsplit);
        assert!(RlibUnpackCache::load_and_validate_manifest(&dir_v3_unsplit, false).is_none());

        let mut stale_v5_split = manifest.clone();
        stale_v5_split.version = 5;
        let dir_v5 = copy_entry("stale_v5", &stale_v5_split);
        assert!(RlibUnpackCache::load_and_validate_manifest(&dir_v5, true).is_none());

        let mut stale_v6_split = manifest.clone();
        stale_v6_split.version = 6;
        let dir_v6 = copy_entry("stale_v6", &stale_v6_split);
        assert!(RlibUnpackCache::load_and_validate_manifest(&dir_v6, true).is_none());

        let mut stale_v7_split = manifest.clone();
        stale_v7_split.version = 7;
        let dir_v7 = copy_entry("stale_v7", &stale_v7_split);
        assert!(RlibUnpackCache::load_and_validate_manifest(&dir_v7, true).is_none());

        let mut stale_v8_split = manifest.clone();
        stale_v8_split.version = 8;
        let dir_v8 = copy_entry("stale_v8", &stale_v8_split);
        assert!(RlibUnpackCache::load_and_validate_manifest(&dir_v8, true).is_none());

        let mut stale_v9_split = manifest.clone();
        stale_v9_split.version = 9;
        let dir_v9 = copy_entry("stale_v9", &stale_v9_split);
        assert!(RlibUnpackCache::load_and_validate_manifest(&dir_v9, true).is_none());

        let mut stale_v10_split = manifest.clone();
        stale_v10_split.version = 10;
        let dir_v10 = copy_entry("stale_v10", &stale_v10_split);
        assert!(RlibUnpackCache::load_and_validate_manifest(&dir_v10, true).is_none());

        let mut stale_v11_split = manifest.clone();
        stale_v11_split.version = 11;
        let dir_v11 = copy_entry("stale_v11", &stale_v11_split);
        assert!(RlibUnpackCache::load_and_validate_manifest(&dir_v11, true).is_none());

        let mut stale_v12_split = manifest.clone();
        stale_v12_split.version = 12;
        let dir_v12 = copy_entry("stale_v12", &stale_v12_split);
        assert!(RlibUnpackCache::load_and_validate_manifest(&dir_v12, true).is_none());
    }

    #[test]
    fn remote_split_hit_skips_local_split_and_extracts_small_members() {
        let tmp = tempfile::tempdir().unwrap();
        let small_bc = make_bitcode(&[b'S'; 28]); // 32 bytes
        let native_elf = make_minimal_elf64_le_rel(&[]); // 64 bytes
        let rlib_path = tmp.path().join("libremote_hit.rlib");
        let rlib_digest = write_sparse_128mib_rlib(&rlib_path, Some(&small_bc), Some(&native_elf));

        let tools_dir = tmp.path().join("tools");
        fs::create_dir_all(&tools_dir).unwrap();
        let split_log = tmp.path().join("split_should_not_run.log");
        let fail_split = tools_dir.join("llvm-split-23");
        write_exec_script_for_test(
            &fail_split,
            &format!("#!/bin/sh\necho ran >> \"{}\"\nexit 1\n", split_log.display()),
        );
        let fail_opt = tools_dir.join("opt-23");
        write_exec_script_for_test(&fail_opt, "#!/bin/sh\nexit 1\n");
        let tools = crate::worker::clang::LlvmSplitTools {
            llvm_major: 23,
            llvm_split_bin: fail_split,
            opt_bin: fail_opt,
            libllvm_path: None,
            fused_split_bin: None,
            thin_link_bin: None,
        };

        // 4 slices where p=0 and p=1 share identical content/digest to test hardlink placement.
        let mut slice_bytes_by_digest: HashMap<String, Vec<u8>> = HashMap::new();
        let mut slice_specs = Vec::with_capacity(MEDIUM_BITCODE_SPLIT_WAYS);
        let mut downloads = Vec::new();
        for p in 0..MEDIUM_BITCODE_SPLIT_WAYS {
            let payload = if p <= 1 {
                make_bitcode(b"shared-slice-0-and-1")
            } else {
                make_bitcode(format!("remote-slice-{p}").as_bytes())
            };
            let digest = blake3::hash(&payload).to_hex().to_string();
            let raw_size = payload.len() as u64;
            if !slice_bytes_by_digest.contains_key(&digest) {
                slice_bytes_by_digest.insert(digest.clone(), payload);
                downloads.push(crate::proto::RlibSplitSliceDownload {
                    digest: digest.clone(),
                    raw_size,
                    presigned_get_url: String::new(),
                    expires_at_unix_secs: 0,
                });
            }
            slice_specs.push(crate::proto::RlibSplitSliceSpec {
                file_name: format!("m0_p{p}.bc"),
                digest,
                raw_size,
            });
        }
        let expected_slice_bytes = slice_bytes_by_digest.clone();
        let hit_manifest = crate::proto::RlibSplitManifestProto {
            members: vec![crate::proto::RlibSplitMemberSpec {
                member_idx: 0,
                orig_bitcode_size: MEDIUM_BITCODE_SPLIT_THRESHOLD_BYTES,
                slices: slice_specs.clone(),
            }],
        };

        let fetcher = MockRemoteSplitFetcher {
            lookup_count: AtomicUsize::new(0),
            download_count: AtomicUsize::new(0),
            lookup_fn: Box::new(move |_, _| {
                RemoteRlibSplitLookup::Hit(RemoteRlibSplitHit {
                    manifest: hit_manifest.clone(),
                    downloads: downloads.clone(),
                })
            }),
            download_fn: Box::new(move |reqs, dest_dir, _| {
                let mut out = HashMap::new();
                for dl in reqs {
                    let bytes = expected_slice_bytes.get(&dl.digest).unwrap();
                    let p = dest_dir.join(format!("dl_{}.bc", dl.digest));
                    fs::write(&p, bytes).unwrap();
                    out.insert(dl.digest.clone(), p);
                }
                Ok(out)
            }),
        };

        let cas_dir = tmp.path().join("cas");
        let cache = RlibUnpackCache::open(&cas_dir, 64 * 1024 * 1024).unwrap();
        let key = RlibUnpackCacheKey {
            rlib_digest,
            extract_embedded_llvmbc: false,
            split_llvm_major: 23,
            split_uniquified: false,
        };
        let cancel = AtomicBool::new(false);
        let (entry_dir, manifest, pin, hit) = cache
            .get_or_unpack_and_pin_with_split_and_remote(
                &rlib_path,
                &key,
                DEFAULT_MAX_DTLTO_STAGED_BYTES,
                Some(&tools),
                Some(&fetcher),
                None,
                &cancel,
            )
            .expect("remote split hit must succeed without running llvm-split");
        assert!(!hit);
        assert!(!split_log.exists(), "llvm-split must not be invoked on remote hit");
        assert_eq!(fetcher.lookup_count.load(Ordering::SeqCst), 1);
        assert_eq!(fetcher.download_count.load(Ordering::SeqCst), 1);
        assert!(!entry_dir.join("m0.bc").exists());
        assert!(!entry_dir.join("remote_dl").exists());

        for spec in &slice_specs {
            let actual = fs::read(entry_dir.join(&spec.file_name)).unwrap();
            assert_eq!(actual, slice_bytes_by_digest[&spec.digest]);
        }
        assert_eq!(fs::read(entry_dir.join("m1.bc")).unwrap(), small_bc);
        assert_eq!(fs::read(entry_dir.join("m2.o")).unwrap(), native_elf);

        assert_eq!(manifest.split_members.len(), 1);
        assert_eq!(manifest.split_members[0].member_idx, 0);
        assert_eq!(
            manifest.split_members[0].orig_bitcode_size,
            MEDIUM_BITCODE_SPLIT_THRESHOLD_BYTES
        );
        assert_eq!(manifest.split_members[0].slices.len(), MEDIUM_BITCODE_SPLIT_WAYS);
        drop(pin);
        drop(cache);

        let reopened = RlibUnpackCache::open(&cas_dir, 64 * 1024 * 1024).unwrap();
        let (_d2, reloaded, pin2) = reopened.get_and_pin(&key).unwrap().unwrap();
        assert_eq!(reloaded.split_members, manifest.split_members);
        drop(pin2);
    }

    #[test]
    fn remote_split_validation_rejects_corrupt_or_mismatched_manifests_and_fails_open() {
        let tmp = tempfile::tempdir().unwrap();
        let native_elf = make_minimal_elf64_le_rel(&[]);
        let giant_rlib_path = tmp.path().join("libfailopen.rlib");
        let giant_digest = write_sparse_128mib_rlib(&giant_rlib_path, None, Some(&native_elf));

        let tools_dir = tmp.path().join("tools");
        fs::create_dir_all(&tools_dir).unwrap();
        let split_log = tmp.path().join("split_runs.log");
        let fake_split = tools_dir.join("llvm-split-23");
        write_exec_script_for_test(
            &fake_split,
            &format!(
                r#"#!/bin/sh
echo ran >> "{}"
j=0; prefix=""
while [ "$#" -gt 0 ]; do
  case "$1" in -j=*) j="${{1#-j=}}" ;; -o) shift; prefix="$1" ;; esac
  shift
done
i=0
while [ "$i" -lt "$j" ]; do
  printf 'BC\300\336local-part-%s' "$i" > "${{prefix}}${{i}}"
  i=$((i + 1))
done
"#,
                split_log.display()
            ),
        );
        let fake_opt = tools_dir.join("opt-23");
        write_exec_script_for_test(
            &fake_opt,
            r#"#!/bin/sh
out=""; in=""
while [ "$#" -gt 0 ]; do
  case "$1" in --thinlto-bc|-passes=*) ;; -o) shift; out="$1" ;; *) in="$1" ;; esac
  shift
done
cat "$in" > "$out"
"#,
        );
        let tools = crate::worker::clang::LlvmSplitTools {
            llvm_major: 23,
            llvm_split_bin: fake_split,
            opt_bin: fake_opt,
            libllvm_path: None,
            fused_split_bin: None,
            thin_link_bin: None,
        };

        let make_valid_hit = |member_idx: u32, orig_size: u64, slice_size: u64| {
            let mut slices = Vec::with_capacity(MEDIUM_BITCODE_SPLIT_WAYS);
            let mut downloads = Vec::with_capacity(MEDIUM_BITCODE_SPLIT_WAYS);
            for p in 0..MEDIUM_BITCODE_SPLIT_WAYS {
                let d = format!("{:064x}", p + 1);
                slices.push(crate::proto::RlibSplitSliceSpec {
                    file_name: format!("m{member_idx}_p{p}.bc"),
                    digest: d.clone(),
                    raw_size: slice_size,
                });
                downloads.push(crate::proto::RlibSplitSliceDownload {
                    digest: d,
                    raw_size: slice_size,
                    presigned_get_url: String::new(),
                    expires_at_unix_secs: 0,
                });
            }
            RemoteRlibSplitHit {
                manifest: crate::proto::RlibSplitManifestProto {
                    members: vec![crate::proto::RlibSplitMemberSpec {
                        member_idx,
                        orig_bitcode_size: orig_size,
                        slices,
                    }],
                },
                downloads,
            }
        };

        let cancel = AtomicBool::new(false);

        // 1. Corrupt/mismatched hits and download errors all fail open cleanly to local split.
        let cases: Vec<(&str, u64, RemoteRlibSplitHit, bool)> = vec![
            (
                "native_member",
                DEFAULT_MAX_DTLTO_STAGED_BYTES,
                make_valid_hit(1, MEDIUM_BITCODE_SPLIT_THRESHOLD_BYTES, 32),
                false,
            ),
            (
                "size_mismatch",
                DEFAULT_MAX_DTLTO_STAGED_BYTES,
                make_valid_hit(0, MEDIUM_BITCODE_SPLIT_THRESHOLD_BYTES + 1, 32),
                false,
            ),
            (
                "oob_member",
                DEFAULT_MAX_DTLTO_STAGED_BYTES,
                make_valid_hit(99, MEDIUM_BITCODE_SPLIT_THRESHOLD_BYTES, 32),
                false,
            ),
            (
                "dl_err",
                DEFAULT_MAX_DTLTO_STAGED_BYTES,
                make_valid_hit(0, MEDIUM_BITCODE_SPLIT_THRESHOLD_BYTES, 32),
                true,
            ),
            (
                "exceeds_cap",
                MEDIUM_BITCODE_SPLIT_THRESHOLD_BYTES + native_elf.len() as u64,
                make_valid_hit(
                    0,
                    MEDIUM_BITCODE_SPLIT_THRESHOLD_BYTES,
                    (MEDIUM_BITCODE_SPLIT_THRESHOLD_BYTES / (MEDIUM_BITCODE_SPLIT_WAYS as u64))
                        + 16,
                ),
                false,
            ),
        ];

        for (idx, (label, cap, hit, allow_dl)) in cases.into_iter().enumerate() {
            let cas_dir = tmp.path().join(format!("cas_{label}"));
            let cache = RlibUnpackCache::open(&cas_dir, 256 * 1024 * 1024).unwrap();
            let hit_c = hit.clone();
            let fetcher = MockRemoteSplitFetcher {
                lookup_count: AtomicUsize::new(0),
                download_count: AtomicUsize::new(0),
                lookup_fn: Box::new(move |_, _| RemoteRlibSplitLookup::Hit(hit_c.clone())),
                download_fn: Box::new(|_, _, _| Err(false)),
            };
            let key = RlibUnpackCacheKey {
                rlib_digest: giant_digest.clone(),
                extract_embedded_llvmbc: false,
                split_llvm_major: 23,
                split_uniquified: false,
            };
            let (_dir, manifest, pin, cache_hit) = cache
                .get_or_unpack_and_pin_with_split_and_remote(
                    &giant_rlib_path,
                    &key,
                    cap,
                    Some(&tools),
                    Some(&fetcher),
                    None,
                    &cancel,
                )
                .unwrap_or_else(|e| panic!("case {label} must fail open: {e}"));
            assert!(!cache_hit);
            assert_eq!(fetcher.lookup_count.load(Ordering::SeqCst), 1, "{label}");
            assert_eq!(
                fetcher.download_count.load(Ordering::SeqCst),
                usize::from(allow_dl),
                "{label}"
            );
            assert_eq!(manifest.split_members.len(), 1, "{label}");
            assert_eq!(
                fs::read_to_string(&split_log).unwrap().lines().count(),
                idx + 1,
                "case {label} must fall back to local llvm-split"
            );
            drop(pin);
        }

        // 2. split_llvm_major == 0 never calls lookup_split_manifest.
        let never_fetcher = MockRemoteSplitFetcher {
            lookup_count: AtomicUsize::new(0),
            download_count: AtomicUsize::new(0),
            lookup_fn: Box::new(|_, _| panic!("must not call lookup_split_manifest")),
            download_fn: Box::new(|_, _, _| panic!("must not call download_split_slices")),
        };
        let cas_unsplit = tmp.path().join("cas_unsplit");
        let cache_unsplit = RlibUnpackCache::open(&cas_unsplit, 256 * 1024 * 1024).unwrap();
        let key_unsplit = RlibUnpackCacheKey {
            rlib_digest: giant_digest,
            extract_embedded_llvmbc: false,
            split_llvm_major: 0,
            split_uniquified: false,
        };
        let (_d, manifest_unsplit, pin, _) = cache_unsplit
            .get_or_unpack_and_pin_with_split_and_remote(
                &giant_rlib_path,
                &key_unsplit,
                DEFAULT_MAX_DTLTO_STAGED_BYTES,
                Some(&tools),
                Some(&never_fetcher),
                None,
                &cancel,
            )
            .unwrap();
        assert_eq!(never_fetcher.lookup_count.load(Ordering::SeqCst), 0);
        assert!(manifest_unsplit.split_members.is_empty());
        drop(pin);
        assert!(cache_unsplit.get_and_pin(&key_unsplit).unwrap().is_some());

        // 3. No member >= split_threshold_bytes never calls lookup_split_manifest.
        let small_bc = make_bitcode(b"under-threshold-bitcode");
        let mut small_rlib = b"!<arch>\n".to_vec();
        push_ar_member(&mut small_rlib, "small.rcgu.o/", &small_bc);
        let small_rlib_path = tmp.path().join("libsmall_no_lookup.rlib");
        fs::write(&small_rlib_path, &small_rlib).unwrap();
        let key_small = RlibUnpackCacheKey {
            rlib_digest: blake3::hash(&small_rlib).to_hex().to_string(),
            extract_embedded_llvmbc: false,
            split_llvm_major: 23,
            split_uniquified: false,
        };
        let (_d, _m, pin, _) = cache_unsplit
            .get_or_unpack_and_pin_with_split_and_remote(
                &small_rlib_path,
                &key_small,
                DEFAULT_MAX_DTLTO_STAGED_BYTES,
                Some(&tools),
                Some(&never_fetcher),
                None,
                &cancel,
            )
            .unwrap();
        assert_eq!(never_fetcher.lookup_count.load(Ordering::SeqCst), 0);
        drop(pin);
    }

    #[test]
    fn remote_split_cancel_aborts_immediately() {
        let tmp = tempfile::tempdir().unwrap();
        let rlib_path = tmp.path().join("libcancel.rlib");
        let rlib_digest = write_sparse_128mib_rlib(&rlib_path, None, None);

        let tools_dir = tmp.path().join("tools");
        fs::create_dir_all(&tools_dir).unwrap();
        let split_log = tmp.path().join("split_cancel.log");
        let fake_split = tools_dir.join("llvm-split-23");
        write_exec_script_for_test(
            &fake_split,
            &format!("#!/bin/sh\necho ran >> \"{}\"\nexit 1\n", split_log.display()),
        );
        let fake_opt = tools_dir.join("opt-23");
        write_exec_script_for_test(&fake_opt, "#!/bin/sh\nexit 1\n");
        let tools = crate::worker::clang::LlvmSplitTools {
            llvm_major: 23,
            llvm_split_bin: fake_split,
            opt_bin: fake_opt,
            libllvm_path: None,
            fused_split_bin: None,
            thin_link_bin: None,
        };

        let key = RlibUnpackCacheKey {
            rlib_digest,
            extract_embedded_llvmbc: false,
            split_llvm_major: 23,
            split_uniquified: false,
        };
        let cancel = AtomicBool::new(false);

        // 1. Cancelled during lookup_split_manifest.
        let cas1 = tmp.path().join("cas1");
        let cache1 = RlibUnpackCache::open(&cas1, 64 * 1024 * 1024).unwrap();
        let fetcher_lookup_cancel = MockRemoteSplitFetcher {
            lookup_count: AtomicUsize::new(0),
            download_count: AtomicUsize::new(0),
            lookup_fn: Box::new(|_, _| RemoteRlibSplitLookup::Cancelled),
            download_fn: Box::new(|_, _, _| panic!("must not download after lookup cancel")),
        };
        let err1 = cache1
            .get_or_unpack_and_pin_with_split_and_remote(
                &rlib_path,
                &key,
                DEFAULT_MAX_DTLTO_STAGED_BYTES,
                Some(&tools),
                Some(&fetcher_lookup_cancel),
                None,
                &cancel,
            )
            .expect_err("lookup cancellation must abort");
        assert!(
            matches!(&err1, UnpackRlibsError::Fallback(msg) if msg.contains("cancelled")),
            "unexpected error: {err1}"
        );
        assert!(!split_log.exists());
        assert!(!cache1.contains_key(&key));

        // 2. Cancelled during download_split_slices (Err(true)).
        let cas2 = tmp.path().join("cas2");
        let cache2 = RlibUnpackCache::open(&cas2, 64 * 1024 * 1024).unwrap();
        let mut slices = Vec::with_capacity(MEDIUM_BITCODE_SPLIT_WAYS);
        let mut downloads = Vec::with_capacity(MEDIUM_BITCODE_SPLIT_WAYS);
        for p in 0..MEDIUM_BITCODE_SPLIT_WAYS {
            let d = format!("{:064x}", p + 10);
            slices.push(crate::proto::RlibSplitSliceSpec {
                file_name: format!("m0_p{p}.bc"),
                digest: d.clone(),
                raw_size: 32,
            });
            downloads.push(crate::proto::RlibSplitSliceDownload {
                digest: d,
                raw_size: 32,
                presigned_get_url: String::new(),
                expires_at_unix_secs: 0,
            });
        }
        let hit = RemoteRlibSplitHit {
            manifest: crate::proto::RlibSplitManifestProto {
                members: vec![crate::proto::RlibSplitMemberSpec {
                    member_idx: 0,
                    orig_bitcode_size: MEDIUM_BITCODE_SPLIT_THRESHOLD_BYTES,
                    slices,
                }],
            },
            downloads,
        };
        let fetcher_dl_cancel = MockRemoteSplitFetcher {
            lookup_count: AtomicUsize::new(0),
            download_count: AtomicUsize::new(0),
            lookup_fn: Box::new(move |_, _| RemoteRlibSplitLookup::Hit(hit.clone())),
            download_fn: Box::new(|_, _, _| Err(true)),
        };
        let err2 = cache2
            .get_or_unpack_and_pin_with_split_and_remote(
                &rlib_path,
                &key,
                DEFAULT_MAX_DTLTO_STAGED_BYTES,
                Some(&tools),
                Some(&fetcher_dl_cancel),
                None,
                &cancel,
            )
            .expect_err("download cancellation must abort");
        assert!(
            matches!(&err2, UnpackRlibsError::Fallback(msg) if msg.contains("cancelled")),
            "unexpected error: {err2}"
        );
        assert!(!split_log.exists());
        assert!(!cache2.contains_key(&key));
    }

    #[test]
    fn proactive_prewarmer_and_link_miss_transfer_pin_guard_to_publisher() {
        let tmp = tempfile::tempdir().unwrap();
        let cas_dir = tmp.path().join("cas");
        let cas = CasStore::open(
            cas_dir.clone(),
            crate::cas::CasKeyMode::DigestOnly,
            256 * 1024 * 1024,
        )
        .unwrap();
        let cache = RlibUnpackCache::open(&cas_dir, 256 * 1024 * 1024).unwrap();

        let tools_dir = tmp.path().join("tools");
        fs::create_dir_all(&tools_dir).unwrap();
        let fake_split = tools_dir.join("llvm-split-23");
        write_exec_script_for_test(
            &fake_split,
            r#"#!/bin/sh
j=0; prefix=""
while [ "$#" -gt 0 ]; do
  case "$1" in -j=*) j="${1#-j=}" ;; -o) shift; prefix="$1" ;; esac
  shift
done
i=0
while [ "$i" -lt "$j" ]; do
  printf 'BC\300\336pub-part-%s' "$i" > "${prefix}${i}"
  i=$((i + 1))
done
"#,
        );
        let fake_opt = tools_dir.join("opt-23");
        write_exec_script_for_test(
            &fake_opt,
            r#"#!/bin/sh
out=""; in=""
while [ "$#" -gt 0 ]; do
  case "$1" in --thinlto-bc|-passes=*) ;; -o) shift; out="$1" ;; *) in="$1" ;; esac
  shift
done
cat "$in" > "$out"
"#,
        );
        let tools = crate::worker::clang::LlvmSplitTools {
            llvm_major: 23,
            llvm_split_bin: fake_split,
            opt_bin: fake_opt,
            libllvm_path: None,
            fused_split_bin: None,
            thin_link_bin: None,
        };

        // 1. ProactiveRlibPrewarmer transfers pin only for split entries.
        let giant_src = tmp.path().join("libgiant_src.rlib");
        let giant_digest = write_sparse_128mib_rlib(&giant_src, None, None);
        let (giant_cas_pin, giant_cas_path, _) = cas
            .put_verified_file_and_pin(&giant_digest, false, &giant_src, Duration::ZERO)
            .unwrap();
        let key_giant = RlibUnpackCacheKey {
            rlib_digest: giant_digest.clone(),
            extract_embedded_llvmbc: false,
            split_llvm_major: 23,
            split_uniquified: false,
        };

        let small_bc = make_bitcode(b"small-prewarm-no-split");
        let mut small_rlib = b"!<arch>\n".to_vec();
        push_ar_member(&mut small_rlib, "small.rcgu.o/", &small_bc);
        let (small_digest, small_cas_pin) = cas
            .put_bytes_and_pin(None, false, &small_rlib, Duration::ZERO)
            .unwrap();
        let small_cas_path = small_cas_pin.path().unwrap();
        let key_small = RlibUnpackCacheKey {
            rlib_digest: small_digest.clone(),
            extract_embedded_llvmbc: false,
            split_llvm_major: 23,
            split_uniquified: false,
        };

        let publisher = Arc::new(MockSplitPublisher::default());
        let prewarmer = ProactiveRlibPrewarmer::new(Arc::clone(&cache));
        assert!(prewarmer.try_enqueue(ProactiveRlibUnpackJob {
            rlib_path: giant_cas_path,
            key: key_giant.clone(),
            max_rlib_extract_bytes: DEFAULT_MAX_DTLTO_STAGED_BYTES,
            split_tools: Some(tools.clone()),
            split_publisher: Some(Arc::clone(&publisher) as Arc<dyn RlibSplitPublisher>),
            _cas_pin: giant_cas_pin,
        }));
        assert!(prewarmer.try_enqueue(ProactiveRlibUnpackJob {
            rlib_path: small_cas_path,
            key: key_small.clone(),
            max_rlib_extract_bytes: DEFAULT_MAX_DTLTO_STAGED_BYTES,
            split_tools: Some(tools.clone()),
            split_publisher: Some(Arc::clone(&publisher) as Arc<dyn RlibSplitPublisher>),
            _cas_pin: small_cas_pin,
        }));

        let deadline = Instant::now() + Duration::from_secs(10);
        while (!cache.contains_key(&key_giant)
            || !cache.contains_key(&key_small)
            || cas.is_pinned(&giant_digest)
            || cas.is_pinned(&small_digest)
            || publisher.published.lock().unwrap().is_empty())
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(cache.contains_key(&key_giant));
        assert!(cache.contains_key(&key_small));
        assert!(!cas.is_pinned(&giant_digest));
        assert!(!cas.is_pinned(&small_digest));

        // Wait briefly to confirm small entry did not trigger publish_split.
        std::thread::sleep(Duration::from_millis(50));
        {
            let published = publisher.published.lock().unwrap();
            assert_eq!(published.len(), 1);
            assert_eq!(published[0].0, key_giant);
            assert!(!published[0].2.split_members.is_empty());
        }
        assert!(
            cache.inner.lock().unwrap().entries[&key_giant].pin_count >= 1,
            "publisher must hold pin_count >= 1 across handoff"
        );
        publisher.published.lock().unwrap().clear();
        assert_eq!(
            cache.inner.lock().unwrap().entries[&key_giant].pin_count,
            0,
            "dropping publisher pin must release pin_count to 0"
        );
        prewarmer.shutdown();

        // 2. Link-leader miss (grant_recorded == true) triggers publish_split with cloned pin.
        let cas_dir2 = tmp.path().join("cas_link_miss");
        let cache2 = RlibUnpackCache::open(&cas_dir2, 256 * 1024 * 1024).unwrap();
        let roots = make_test_roots(tmp.path());
        let link_rlib_path = roots.job_dir.join("deps/liblink_miss-1111.rlib");
        let link_digest = write_sparse_128mib_rlib(&link_rlib_path, None, None);
        let key_link = RlibUnpackCacheKey {
            rlib_digest: link_digest.clone(),
            extract_embedded_llvmbc: false,
            split_llvm_major: 23,
            split_uniquified: false,
        };
        let input_digests = HashMap::from([(
            format!("{CANONICAL_PREFIX}/deps/liblink_miss-1111.rlib"),
            link_digest,
        )]);
        let miss_fetcher: Arc<dyn RlibSplitRemoteFetcher> = Arc::new(MockRemoteSplitFetcher {
            lookup_count: AtomicUsize::new(0),
            download_count: AtomicUsize::new(0),
            lookup_fn: Box::new(|_, _| RemoteRlibSplitLookup::Miss {
                grant_recorded: true,
            }),
            download_fn: Box::new(|_, _, _| panic!("must not download on miss")),
        });
        let link_publisher = Arc::new(MockSplitPublisher::default());
        let link_publisher_dyn: Arc<dyn RlibSplitPublisher> = link_publisher.clone();
        let cancel = AtomicBool::new(false);
        let mut outcome = stage_dtlto_inputs_with_cache_and_remote(
            &[format!("{CANONICAL_PREFIX}/deps/liblink_miss-1111.rlib")],
            &format!("{CANONICAL_PREFIX}/emit"),
            &tmp.path().join("dtlto_miss_stage"),
            "/__shardc__/dtlto",
            DEFAULT_MAX_DTLTO_STAGED_BYTES,
            false,
            &roots,
            &input_digests,
            &cache2,
            &cancel,
            Some(&tools),
            Some(&miss_fetcher),
            Some(&link_publisher_dyn),
        )
        .expect("link-leader miss must unpack, locally split, and publish");
        assert!(!outcome.stage_breakdown.is_empty());
        assert!(outcome.stage_breakdown.len() <= 128);
        assert!(outcome.stage_breakdown.is_ascii());
        assert!(outcome.stage_breakdown.contains("spl=1"));

        {
            let published = link_publisher.published.lock().unwrap();
            assert_eq!(published.len(), 1);
            assert_eq!(published[0].0, key_link);
            assert!(!published[0].2.split_members.is_empty());
        }
        assert_eq!(cache2.inner.lock().unwrap().entries[&key_link].pin_count, 2);
        outcome.pins.clear();
        assert_eq!(
            cache2.inner.lock().unwrap().entries[&key_link].pin_count,
            1,
            "cloned publisher pin must remain held after caller drops stage pins"
        );
        link_publisher.published.lock().unwrap().clear();
        assert_eq!(cache2.inner.lock().unwrap().entries[&key_link].pin_count, 0);
    }

    #[test]
    fn proactive_prewarm_stage_breakdown_formats_counters_and_bounds_ascii() {
        let stats = StageBreakdownStats::default();
        stats.local_hits.store(4, Ordering::Relaxed);
        stats.s3_split_hits.store(2, Ordering::Relaxed);
        stats.local_splits.store(1, Ordering::Relaxed);
        stats.fused_fallbacks.store(1, Ordering::Relaxed);
        stats.inflight_waits.store(3, Ordering::Relaxed);
        stats.inflight_wait_ms.store(75, Ordering::Relaxed);

        let zero_only = stats.format_compact();
        assert_eq!(zero_only, "hits=4,s3=2,spl=1,fb=1,wait=3/75ms");

        stats.record_rlib_timing(
            Path::new("/tmp/deps/libvery_long_crate_name_with_non_ascii_\u{2603}_suffix-1234567890.rlib"),
            1234,
            8,
        );
        let with_top = stats.format_compact();
        assert!(with_top.len() <= 128);
        assert!(with_top.is_ascii());
        assert!(with_top.starts_with("hits=4,s3=2,spl=1,fb=1,wait=3/75ms,top="));
        assert!(with_top.ends_with(":1234ms(w8)"));
        let top_part = with_top
            .split(",top=")
            .nth(1)
            .unwrap()
            .split(':')
            .next()
            .unwrap();
        assert!(top_part.len() <= 32);
    }

    #[test]
    fn skipped_rlib_member_skips_dwo_in_scan_rlib_members_for_unpack() {
        assert!(is_skipped_rlib_member("foo.rcgu.dwo"));
        assert!(!is_skipped_rlib_member("foo.rcgu.o"));

        let tmp = tempfile::tempdir().unwrap();
        let rlib_path = tmp.path().join("libwith_dwo-1234.rlib");
        let bc = make_bitcode(b"cgu0-bitcode");
        let elf_obj = make_minimal_elf64_le_rel(b"native-obj");
        let elf_dwo = make_minimal_elf64_le_rel(b"split-dwarf-dwo");

        let mut ar = b"!<arch>\n".to_vec();
        push_ar_member(&mut ar, "lib.rmeta/", b"rmeta");
        push_ar_member(&mut ar, "cgu0.rcgu.o/", &bc);
        push_ar_member(&mut ar, "cgu0.rcgu.dwo/", &elf_dwo);
        push_ar_member(&mut ar, "native.o/", &elf_obj);
        fs::write(&rlib_path, &ar).unwrap();

        let total_len = fs::metadata(&rlib_path).unwrap().len();
        let mut file = File::open(&rlib_path).unwrap();
        let (bitcode_count, members) =
            scan_rlib_members_for_unpack(&mut file, total_len, false, None).unwrap();

        assert_eq!(bitcode_count, 1);
        assert_eq!(members.len(), 2);
        assert!(matches!(members[0].0, RlibMemberKind::RawBitcode));
        assert!(matches!(members[1].0, RlibMemberKind::NativeElf));

        // Also verify extract_embedded_llvmbc = true + GNU `//` long-name `*.rcgu.dwo` member.
        let rlib_long_path = tmp.path().join("libwith_long_dwo-5678.rlib");
        let embedded_bc = make_bitcode(b"embedded-cgu0-bitcode");
        let elf_with_llvmbc = make_elf64_le_with_llvmbc(Some(&embedded_bc));
        let elf_native_c = make_elf64_le_with_llvmbc(None);
        let long_o_name = "very_long_crate_name_for_split_dwarf_test.cgu0.rcgu.o/\n";
        let long_dwo_name = "very_long_crate_name_for_split_dwarf_test.cgu0.rcgu.dwo/\n";
        let mut long_table = Vec::new();
        long_table.extend_from_slice(long_o_name.as_bytes());
        let dwo_name_off = long_table.len();
        long_table.extend_from_slice(long_dwo_name.as_bytes());

        let mut gnu_ar = b"!<arch>\n".to_vec();
        push_ar_member(&mut gnu_ar, "/", b"\0\0\0\0");
        push_ar_member(&mut gnu_ar, "//", &long_table);
        push_ar_member(&mut gnu_ar, "lib.rmeta/", b"rmeta");
        push_ar_member(&mut gnu_ar, "/0", &elf_with_llvmbc);
        push_ar_member(&mut gnu_ar, &format!("/{dwo_name_off}"), &elf_dwo);
        push_ar_member(&mut gnu_ar, "c_helper.o/", &elf_native_c);
        fs::write(&rlib_long_path, &gnu_ar).unwrap();

        let long_total_len = fs::metadata(&rlib_long_path).unwrap().len();
        let mut long_file = File::open(&rlib_long_path).unwrap();
        let (long_bitcode_count, long_members) =
            scan_rlib_members_for_unpack(&mut long_file, long_total_len, true, None).unwrap();

        assert_eq!(long_bitcode_count, 1);
        assert_eq!(long_members.len(), 2);
        assert!(matches!(
            long_members[0].0,
            RlibMemberKind::EmbeddedLlvmbc { .. }
        ));
        assert!(matches!(long_members[1].0, RlibMemberKind::NativeElf));
    }

    #[test]
    fn pure_bitcode_rlib_reuses_local_e0_cache_on_e1_lookup() {
        let tmp = tempfile::tempdir().unwrap();
        let cas_dir = tmp.path().join("cas");
        let cache = RlibUnpackCache::open(&cas_dir, 64 * 1024 * 1024).unwrap();
        let tools_dir = tmp.path().join("tools");
        fs::create_dir_all(&tools_dir).unwrap();
        let split_log = tmp.path().join("split.log");

        let fake_split = tools_dir.join("llvm-split-23");
        write_exec_script_for_test(
            &fake_split,
            &format!(
                r#"#!/bin/sh
echo ran >> "{}"
j=0; prefix=""
while [ "$#" -gt 0 ]; do
  case "$1" in -j=*) j="${{1#-j=}}" ;; -o) shift; prefix="$1" ;; esac
  shift
done
i=0
while [ "$i" -lt "$j" ]; do
  printf 'BC\300\336e0-reuse-part-%s' "$i" > "${{prefix}}${{i}}"
  i=$((i + 1))
done
"#,
                split_log.display()
            ),
        );
        let fake_opt = tools_dir.join("opt-23");
        write_exec_script_for_test(
            &fake_opt,
            r#"#!/bin/sh
out=""; in=""
while [ "$#" -gt 0 ]; do
  case "$1" in --thinlto-bc|-passes=*) ;; -o) shift; out="$1" ;; *) in="$1" ;; esac
  shift
done
cat "$in" > "$out"
"#,
        );
        let tools = crate::worker::clang::LlvmSplitTools {
            llvm_major: 23,
            llvm_split_bin: fake_split,
            opt_bin: fake_opt,
            libllvm_path: None,
            fused_split_bin: None,
            thin_link_bin: None,
        };

        let bc = make_bitcode(b"pure-bitcode-reuse-e0-payload");
        let native_elf = make_minimal_elf64_le_rel(b"plain-native");
        let mut rlib = b"!<arch>\n".to_vec();
        push_ar_member(&mut rlib, "giant.rcgu.o/", &bc);
        push_ar_member(&mut rlib, "native.o/", &native_elf);
        let rlib_path = tmp.path().join("libpure_reuse.rlib");
        fs::write(&rlib_path, &rlib).unwrap();
        let rlib_digest = blake3::hash(&rlib).to_hex().to_string();

        let key_e0 = RlibUnpackCacheKey {
            rlib_digest: rlib_digest.clone(),
            extract_embedded_llvmbc: false,
            split_llvm_major: 23,
            split_uniquified: false,
        };
        let key_e1 = RlibUnpackCacheKey {
            rlib_digest,
            extract_embedded_llvmbc: true,
            split_llvm_major: 23,
            split_uniquified: false,
        };
        let cancel = AtomicBool::new(false);

        let (dir_e0, manifest_e0, pin_e0, hit_e0) = cache
            .get_or_unpack_and_pin_inner(
                &rlib_path,
                &key_e0,
                DEFAULT_MAX_DTLTO_STAGED_BYTES,
                Some(&tools),
                16,
                None,
                None,
                &cancel,
            )
            .unwrap();
        assert!(!hit_e0);
        assert!(!manifest_e0.has_embedded_llvmbc);
        assert_eq!(fs::read_to_string(&split_log).unwrap().lines().count(), 1);
        drop(pin_e0);

        let (dir_e1, manifest_e1, pin_e1, hit_e1) = cache
            .get_or_unpack_and_pin_inner(
                &rlib_path,
                &key_e1,
                DEFAULT_MAX_DTLTO_STAGED_BYTES,
                Some(&tools),
                16,
                None,
                None,
                &cancel,
            )
            .unwrap();
        assert!(hit_e1, "_e1 lookup on pure-bitcode .rlib must reuse _e0 entry");
        assert_eq!(dir_e1, dir_e0);
        assert!(!manifest_e1.has_embedded_llvmbc);
        assert_eq!(manifest_e1.split_members, manifest_e0.split_members);
        assert_eq!(
            fs::read_to_string(&split_log).unwrap().lines().count(),
            1,
            "reusing _e0 must trigger zero re-splits"
        );
        assert!(!cache.contains_key(&key_e1));
        drop(pin_e1);
    }

    #[test]
    fn pure_bitcode_rlib_e1_coalesces_onto_in_flight_e0_split_and_honors_cancel() {
        let tmp = tempfile::tempdir().unwrap();
        let cas_dir = tmp.path().join("cas");
        let cache = RlibUnpackCache::open(&cas_dir, 64 * 1024 * 1024).unwrap();
        let tools_dir = tmp.path().join("tools");
        fs::create_dir_all(&tools_dir).unwrap();
        let split_log = tmp.path().join("coalesce_split.log");
        let started_marker = tmp.path().join("split_started");
        let release_marker = tmp.path().join("split_release");

        let fake_split = tools_dir.join("llvm-split-23");
        write_exec_script_for_test(
            &fake_split,
            &format!(
                r#"#!/bin/sh
echo ran >> "{}"
touch "{}"
tries=0
while [ ! -f "{}" ] && [ "$tries" -lt 250 ]; do
  sleep 0.02
  tries=$((tries + 1))
done
j=0; prefix=""
while [ "$#" -gt 0 ]; do
  case "$1" in -j=*) j="${{1#-j=}}" ;; -o) shift; prefix="$1" ;; esac
  shift
done
i=0
while [ "$i" -lt "$j" ]; do
  printf 'BC\300\336coalesce-part-%s' "$i" > "${{prefix}}${{i}}"
  i=$((i + 1))
done
"#,
                split_log.display(),
                started_marker.display(),
                release_marker.display()
            ),
        );
        let fake_opt = tools_dir.join("opt-23");
        write_exec_script_for_test(
            &fake_opt,
            r#"#!/bin/sh
out=""; in=""
while [ "$#" -gt 0 ]; do
  case "$1" in --thinlto-bc|-passes=*) ;; -o) shift; out="$1" ;; *) in="$1" ;; esac
  shift
done
cat "$in" > "$out"
"#,
        );
        let tools = Arc::new(crate::worker::clang::LlvmSplitTools {
            llvm_major: 23,
            llvm_split_bin: fake_split,
            opt_bin: fake_opt,
            libllvm_path: None,
            fused_split_bin: None,
            thin_link_bin: None,
        });

        let bc = make_bitcode(b"pure-bitcode-coalesce-e1-onto-e0");
        let mut rlib = b"!<arch>\n".to_vec();
        push_ar_member(&mut rlib, "giant.rcgu.o/", &bc);
        let rlib_path = tmp.path().join("libpure_coalesce.rlib");
        fs::write(&rlib_path, &rlib).unwrap();
        let rlib_digest = blake3::hash(&rlib).to_hex().to_string();

        let key_e0 = RlibUnpackCacheKey {
            rlib_digest: rlib_digest.clone(),
            extract_embedded_llvmbc: false,
            split_llvm_major: 23,
            split_uniquified: false,
        };
        let key_e1 = RlibUnpackCacheKey {
            rlib_digest,
            extract_embedded_llvmbc: true,
            split_llvm_major: 23,
            split_uniquified: false,
        };

        let cache_e0 = Arc::clone(&cache);
        let path_e0 = rlib_path.clone();
        let tools_e0 = Arc::clone(&tools);
        let key_e0_c = key_e0.clone();
        let h_e0 = std::thread::spawn(move || {
            let cancel = AtomicBool::new(false);
            cache_e0
                .get_or_unpack_and_pin_inner(
                    &path_e0,
                    &key_e0_c,
                    DEFAULT_MAX_DTLTO_STAGED_BYTES,
                    Some(&tools_e0),
                    16,
                    None,
                    None,
                    &cancel,
                )
                .map(|(dir, manifest, pin, hit)| {
                    drop(pin);
                    (dir, manifest, hit)
                })
        });

        let wait_deadline = Instant::now() + Duration::from_secs(5);
        while !started_marker.exists() && Instant::now() < wait_deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(started_marker.exists(), "_e0 split must start and block");

        // A cancelled _e1 lookup must abort promptly in `wait_if_in_flight` while _e0 is blocked.
        let cancel_e1 = Arc::new(AtomicBool::new(false));
        let cancel_e1_c = Arc::clone(&cancel_e1);
        let cache_cancel = Arc::clone(&cache);
        let path_cancel = rlib_path.clone();
        let tools_cancel = Arc::clone(&tools);
        let key_cancel = key_e1.clone();
        let h_cancel = std::thread::spawn(move || {
            cache_cancel.get_or_unpack_and_pin_inner(
                &path_cancel,
                &key_cancel,
                DEFAULT_MAX_DTLTO_STAGED_BYTES,
                Some(&tools_cancel),
                16,
                None,
                None,
                &cancel_e1_c,
            )
        });
        std::thread::sleep(Duration::from_millis(30));
        cancel_e1.store(true, Ordering::Release);
        let cancel_err = h_cancel
            .join()
            .unwrap()
            .expect_err("cancelled _e1 lookup must abort while _e0 is still blocked");
        assert!(
            matches!(&cancel_err, UnpackRlibsError::Fallback(msg) if msg.contains("cancelled")),
            "unexpected cancel error: {cancel_err}"
        );

        let cache_e1 = Arc::clone(&cache);
        let path_e1 = rlib_path;
        let tools_e1 = Arc::clone(&tools);
        let h_e1 = std::thread::spawn(move || {
            let cancel = AtomicBool::new(false);
            cache_e1
                .get_or_unpack_and_pin_inner(
                    &path_e1,
                    &key_e1,
                    DEFAULT_MAX_DTLTO_STAGED_BYTES,
                    Some(&tools_e1),
                    16,
                    None,
                    None,
                    &cancel,
                )
                .map(|(dir, manifest, pin, hit)| {
                    drop(pin);
                    (dir, manifest, hit)
                })
        });
        std::thread::sleep(Duration::from_millis(30));

        // Release _e0 split and verify _e1 waiter coalesced onto _e0 with 1 total split.
        fs::write(&release_marker, b"go").unwrap();
        let (dir_e0, manifest_e0, hit_e0) = h_e0.join().unwrap().unwrap();
        let (dir_e1, manifest_e1, hit_e1) = h_e1.join().unwrap().unwrap();
        assert!(!hit_e0);
        assert!(hit_e1, "_e1 must coalesce onto in-flight _e0 and report hit");
        assert_eq!(dir_e1, dir_e0);
        assert_eq!(manifest_e1.split_members, manifest_e0.split_members);
        assert_eq!(fs::read_to_string(&split_log).unwrap().lines().count(), 1);
    }

    #[test]
    fn pure_bitcode_rlib_uses_canonical_false_remote_split_key() {
        let tmp = tempfile::tempdir().unwrap();
        let cas_dir_a = tmp.path().join("cas_a");
        let cas_a = CasStore::open(
            cas_dir_a.clone(),
            crate::cas::CasKeyMode::DigestOnly,
            256 * 1024 * 1024,
        )
        .unwrap();
        let cache_a = RlibUnpackCache::open(&cas_dir_a, 256 * 1024 * 1024).unwrap();

        let tools_dir = tmp.path().join("tools");
        fs::create_dir_all(&tools_dir).unwrap();
        let fake_split = tools_dir.join("llvm-split-23");
        write_exec_script_for_test(
            &fake_split,
            r#"#!/bin/sh
j=0; prefix=""
while [ "$#" -gt 0 ]; do
  case "$1" in -j=*) j="${1#-j=}" ;; -o) shift; prefix="$1" ;; esac
  shift
done
i=0
while [ "$i" -lt "$j" ]; do
  printf 'BC\300\336canon-remote-%s' "$i" > "${prefix}${i}"
  i=$((i + 1))
done
"#,
        );
        let fake_opt = tools_dir.join("opt-23");
        write_exec_script_for_test(
            &fake_opt,
            r#"#!/bin/sh
out=""; in=""
while [ "$#" -gt 0 ]; do
  case "$1" in --thinlto-bc|-passes=*) ;; -o) shift; out="$1" ;; *) in="$1" ;; esac
  shift
done
cat "$in" > "$out"
"#,
        );
        let tools = crate::worker::clang::LlvmSplitTools {
            llvm_major: 23,
            llvm_split_bin: fake_split,
            opt_bin: fake_opt,
            libllvm_path: None,
            fused_split_bin: None,
            thin_link_bin: None,
        };

        let rlib_src = tmp.path().join("libcanon_remote.rlib");
        let rlib_digest = write_sparse_128mib_rlib(&rlib_src, None, None);
        let (cas_pin_a, rlib_cas_path_a, _) = cas_a
            .put_verified_file_and_pin(&rlib_digest, false, &rlib_src, Duration::ZERO)
            .unwrap();

        let publisher_a = Arc::new(MockSplitPublisher::default());
        let prewarmer_a = ProactiveRlibPrewarmer::new(Arc::clone(&cache_a));
        let key_e0 = RlibUnpackCacheKey {
            rlib_digest: rlib_digest.clone(),
            extract_embedded_llvmbc: false,
            split_llvm_major: 23,
            split_uniquified: false,
        };
        assert!(prewarmer_a.try_enqueue(ProactiveRlibUnpackJob {
            rlib_path: rlib_cas_path_a,
            key: key_e0.clone(),
            max_rlib_extract_bytes: DEFAULT_MAX_DTLTO_STAGED_BYTES,
            split_tools: Some(tools.clone()),
            split_publisher: Some(Arc::clone(&publisher_a) as Arc<dyn RlibSplitPublisher>),
            _cas_pin: cas_pin_a,
        }));

        let deadline = Instant::now() + Duration::from_secs(10);
        while publisher_a.published.lock().unwrap().is_empty() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        let published_item = {
            let mut guard = publisher_a.published.lock().unwrap();
            assert_eq!(guard.len(), 1);
            guard.remove(0)
        };
        assert!(!published_item.0.extract_embedded_llvmbc);
        assert!(!published_item.2.has_embedded_llvmbc);
        let remote_proto = published_item.2.to_split_manifest_proto().unwrap();
        let mut slice_bytes_by_digest: HashMap<String, Vec<u8>> = HashMap::new();
        let mut downloads = Vec::new();
        for s in &published_item.2.split_members[0].slices {
            let bytes = fs::read(published_item.1.join(&s.file_name)).unwrap();
            if slice_bytes_by_digest.insert(s.digest.clone(), bytes).is_none() {
                downloads.push(crate::proto::RlibSplitSliceDownload {
                    digest: s.digest.clone(),
                    raw_size: s.raw_size,
                    presigned_get_url: String::new(),
                    expires_at_unix_secs: 0,
                });
            }
        }
        drop(published_item);
        prewarmer_a.shutdown();

        // Separate Worker B queried with `extract_embedded_llvmbc = true` must look up remote
        // split cache using canonical `extract_embedded_llvmbc = false`.
        let cas_dir_b = tmp.path().join("cas_b");
        let cache_b = RlibUnpackCache::open(&cas_dir_b, 256 * 1024 * 1024).unwrap();
        let observed_lookup_emb = Arc::new(Mutex::new(Vec::new()));
        let observed_lookup_emb_c = Arc::clone(&observed_lookup_emb);
        let fetcher_hit = MockRemoteSplitFetcher {
            lookup_count: AtomicUsize::new(0),
            download_count: AtomicUsize::new(0),
            lookup_fn: Box::new(move |k, _| {
                observed_lookup_emb_c
                    .lock()
                    .unwrap()
                    .push(k.extract_embedded_llvmbc);
                RemoteRlibSplitLookup::Hit(RemoteRlibSplitHit {
                    manifest: remote_proto.clone(),
                    downloads: downloads.clone(),
                })
            }),
            download_fn: Box::new(move |reqs, dest_dir, _| {
                let mut out = HashMap::new();
                for dl in reqs {
                    let p = dest_dir.join(format!("dl_{}.bc", dl.digest));
                    fs::write(&p, &slice_bytes_by_digest[&dl.digest]).unwrap();
                    out.insert(dl.digest.clone(), p);
                }
                Ok(out)
            }),
        };
        let key_e1 = RlibUnpackCacheKey {
            rlib_digest,
            extract_embedded_llvmbc: true,
            split_llvm_major: 23,
            split_uniquified: false,
        };
        let cancel = AtomicBool::new(false);
        let (_dir_b, manifest_b, pin_b, hit_b) = cache_b
            .get_or_unpack_and_pin_with_split_and_remote(
                &rlib_src,
                &key_e1,
                DEFAULT_MAX_DTLTO_STAGED_BYTES,
                Some(&tools),
                Some(&fetcher_hit),
                None,
                &cancel,
            )
            .unwrap();
        assert!(!hit_b);
        assert!(!manifest_b.has_embedded_llvmbc);
        assert_eq!(*observed_lookup_emb.lock().unwrap(), vec![false]);
        drop(pin_b);

        // On a remote miss from Worker C (`extract_embedded_llvmbc = true`), `publish_split` must
        // also emit `extract_embedded_llvmbc = false`.
        let cas_dir_c = tmp.path().join("cas_c");
        let cache_c = RlibUnpackCache::open(&cas_dir_c, 256 * 1024 * 1024).unwrap();
        let miss_lookup_emb = Arc::new(Mutex::new(Vec::new()));
        let miss_lookup_emb_c = Arc::clone(&miss_lookup_emb);
        let fetcher_miss = MockRemoteSplitFetcher {
            lookup_count: AtomicUsize::new(0),
            download_count: AtomicUsize::new(0),
            lookup_fn: Box::new(move |k, _| {
                miss_lookup_emb_c
                    .lock()
                    .unwrap()
                    .push(k.extract_embedded_llvmbc);
                RemoteRlibSplitLookup::Miss {
                    grant_recorded: true,
                }
            }),
            download_fn: Box::new(|_, _, _| panic!("must not download on miss")),
        };
        let publisher_c = Arc::new(MockSplitPublisher::default());
        let publisher_c_dyn: Arc<dyn RlibSplitPublisher> = publisher_c.clone();
        let (_dir_c, manifest_c, pin_c, hit_c) = cache_c
            .get_or_unpack_and_pin_with_split_and_remote(
                &rlib_src,
                &key_e1,
                DEFAULT_MAX_DTLTO_STAGED_BYTES,
                Some(&tools),
                Some(&fetcher_miss),
                Some(&publisher_c_dyn),
                &cancel,
            )
            .unwrap();
        assert!(!hit_c);
        assert!(!manifest_c.has_embedded_llvmbc);
        assert_eq!(*miss_lookup_emb.lock().unwrap(), vec![false]);
        {
            let pub_c = publisher_c.published.lock().unwrap();
            assert_eq!(pub_c.len(), 1);
            assert!(!pub_c[0].0.extract_embedded_llvmbc);
            assert!(!pub_c[0].2.has_embedded_llvmbc);
        }
        publisher_c.published.lock().unwrap().clear();
        drop(pin_c);
    }

    #[test]
    fn embedded_llvmbc_rlib_keeps_extract_embedded_true_in_remote_key() {
        let tmp = tempfile::tempdir().unwrap();
        let cas_dir = tmp.path().join("cas");
        let cache = RlibUnpackCache::open(&cas_dir, 64 * 1024 * 1024).unwrap();
        let tools_dir = tmp.path().join("tools");
        fs::create_dir_all(&tools_dir).unwrap();

        let fake_split = tools_dir.join("llvm-split-23");
        write_exec_script_for_test(
            &fake_split,
            r#"#!/bin/sh
j=0; prefix=""
while [ "$#" -gt 0 ]; do
  case "$1" in -j=*) j="${1#-j=}" ;; -o) shift; prefix="$1" ;; esac
  shift
done
i=0
while [ "$i" -lt "$j" ]; do
  printf 'BC\300\336emb-part-%s' "$i" > "${prefix}${i}"
  i=$((i + 1))
done
"#,
        );
        let fake_opt = tools_dir.join("opt-23");
        write_exec_script_for_test(
            &fake_opt,
            r#"#!/bin/sh
out=""; in=""
while [ "$#" -gt 0 ]; do
  case "$1" in --thinlto-bc|-passes=*) ;; -o) shift; out="$1" ;; *) in="$1" ;; esac
  shift
done
cat "$in" > "$out"
"#,
        );
        let tools = crate::worker::clang::LlvmSplitTools {
            llvm_major: 23,
            llvm_split_bin: fake_split,
            opt_bin: fake_opt,
            libllvm_path: None,
            fused_split_bin: None,
            thin_link_bin: None,
        };

        let embedded_bc = make_bitcode(b"embedded-llvmbc-section-over-16-bytes");
        let elf_with_llvmbc = make_elf64_le_with_llvmbc(Some(&embedded_bc));
        let mut rlib = b"!<arch>\n".to_vec();
        push_ar_member(&mut rlib, "emb.o/", &elf_with_llvmbc);
        let rlib_path = tmp.path().join("libembedded_llvmbc.rlib");
        fs::write(&rlib_path, &rlib).unwrap();
        let rlib_digest = blake3::hash(&rlib).to_hex().to_string();

        let key_e0 = RlibUnpackCacheKey {
            rlib_digest: rlib_digest.clone(),
            extract_embedded_llvmbc: false,
            split_llvm_major: 23,
            split_uniquified: false,
        };
        let key_e1 = RlibUnpackCacheKey {
            rlib_digest,
            extract_embedded_llvmbc: true,
            split_llvm_major: 23,
            split_uniquified: false,
        };
        let cancel = AtomicBool::new(false);

        // Pre-populate `_e0` (which ignores `.llvmbc` and records `pure_native = true`).
        let (dir_e0, manifest_e0, pin_e0, hit_e0) = cache
            .get_or_unpack_and_pin_inner(
                &rlib_path,
                &key_e0,
                DEFAULT_MAX_DTLTO_STAGED_BYTES,
                Some(&tools),
                16,
                None,
                None,
                &cancel,
            )
            .unwrap();
        assert!(!hit_e0);
        assert!(manifest_e0.pure_native);
        assert!(!manifest_e0.has_embedded_llvmbc);
        drop(pin_e0);

        let observed_lookup_emb = Arc::new(Mutex::new(Vec::new()));
        let observed_lookup_emb_c = Arc::clone(&observed_lookup_emb);
        let fetcher = MockRemoteSplitFetcher {
            lookup_count: AtomicUsize::new(0),
            download_count: AtomicUsize::new(0),
            lookup_fn: Box::new(move |k, _| {
                observed_lookup_emb_c
                    .lock()
                    .unwrap()
                    .push(k.extract_embedded_llvmbc);
                RemoteRlibSplitLookup::Miss {
                    grant_recorded: true,
                }
            }),
            download_fn: Box::new(|_, _, _| panic!("must not download on miss")),
        };
        let publisher = Arc::new(MockSplitPublisher::default());
        let publisher_dyn: Arc<dyn RlibSplitPublisher> = publisher.clone();

        let (dir_e1, manifest_e1, pin_e1, hit_e1) = cache
            .get_or_unpack_and_pin_inner(
                &rlib_path,
                &key_e1,
                DEFAULT_MAX_DTLTO_STAGED_BYTES,
                Some(&tools),
                16,
                Some(&fetcher),
                Some(&publisher_dyn),
                &cancel,
            )
            .unwrap();
        assert!(!hit_e1);
        assert_ne!(dir_e1, dir_e0);
        assert!(!manifest_e1.pure_native);
        assert!(manifest_e1.has_embedded_llvmbc);
        assert_eq!(manifest_e1.split_members.len(), 1);
        assert_eq!(*observed_lookup_emb.lock().unwrap(), vec![true]);
        {
            let pub_guard = publisher.published.lock().unwrap();
            assert_eq!(pub_guard.len(), 1);
            assert!(pub_guard[0].0.extract_embedded_llvmbc);
            assert!(pub_guard[0].2.has_embedded_llvmbc);
        }
        publisher.published.lock().unwrap().clear();
        drop(pin_e1);
    }

    #[test]
    fn parallel_member_extraction_preserves_order_digests_and_byte_cap() {
        let tmp = tempfile::tempdir().unwrap();
        let mut rlib = b"!<arch>\n".to_vec();
        let mut expected: Vec<(bool, String, u64, Vec<u8>)> = Vec::with_capacity(20);
        let mut total_expected_bytes: u64 = 0;

        for idx in 0..20usize {
            let payload_len = ((idx * 7 + 3) % 20 + 1) * 4096 + idx * 137;
            let fill: Vec<u8> = (0..payload_len)
                .map(|j| ((idx.wrapping_mul(31).wrapping_add(j)) & 0xff) as u8)
                .collect();
            let is_bitcode = idx % 2 == 0;
            let data = if is_bitcode {
                make_bitcode(&fill)
            } else {
                make_minimal_elf64_le_rel(&fill)
            };
            let digest = blake3::hash(&data).to_hex().to_string();
            let size_bytes = data.len() as u64;
            total_expected_bytes += size_bytes;
            let name = format!("mem{idx:02}.o/");
            push_ar_member(&mut rlib, &name, &data);
            expected.push((is_bitcode, digest, size_bytes, data));
        }

        let rlib_path = tmp.path().join("libparallel20.rlib");
        fs::write(&rlib_path, &rlib).unwrap();
        let rlib_digest = blake3::hash(&rlib).to_hex().to_string();
        let key = RlibUnpackCacheKey {
            rlib_digest,
            extract_embedded_llvmbc: false,
            split_llvm_major: 0,
            split_uniquified: false,
        };
        let cancel = AtomicBool::new(false);

        let cache1 = RlibUnpackCache::open(&tmp.path().join("cas1"), DEFAULT_RLIB_UNPACK_CACHE_MAX_BYTES)
            .unwrap();
        let (entry_dir, manifest, pin, hit) = cache1
            .get_or_unpack_and_pin_inner(
                &rlib_path,
                &key,
                DEFAULT_MAX_DTLTO_STAGED_BYTES,
                None,
                GIANT_BITCODE_SPLIT_THRESHOLD_BYTES,
                None,
                None,
                &cancel,
            )
            .unwrap();
        assert!(!hit);
        assert!(!manifest.pure_native);
        assert_eq!(manifest.members.len(), 20);

        for (idx, (member, (exp_bc, exp_digest, exp_size, exp_bytes))) in
            manifest.members.iter().zip(expected.iter()).enumerate()
        {
            match (member, *exp_bc) {
                (
                    CachedRlibMember::Bitcode {
                        file_name,
                        digest,
                        size_bytes,
                    },
                    true,
                ) => {
                    assert_eq!(file_name, &format!("m{idx}.bc"));
                    assert_eq!(digest, exp_digest);
                    assert_eq!(size_bytes, exp_size);
                    assert_eq!(fs::read(entry_dir.join(file_name)).unwrap(), *exp_bytes);
                }
                (
                    CachedRlibMember::Native {
                        file_name,
                        digest,
                        size_bytes,
                    },
                    false,
                ) => {
                    assert_eq!(file_name, &format!("m{idx}.o"));
                    assert_eq!(digest, exp_digest);
                    assert_eq!(size_bytes, exp_size);
                    assert_eq!(fs::read(entry_dir.join(file_name)).unwrap(), *exp_bytes);
                }
                _ => panic!("member {idx} kind mismatch"),
            }
        }
        drop(pin);

        let cache2 = RlibUnpackCache::open(&tmp.path().join("cas2"), DEFAULT_RLIB_UNPACK_CACHE_MAX_BYTES)
            .unwrap();
        let err = cache2
            .get_or_unpack_and_pin_inner(
                &rlib_path,
                &key,
                total_expected_bytes - 1,
                None,
                GIANT_BITCODE_SPLIT_THRESHOLD_BYTES,
                None,
                None,
                &cancel,
            )
            .expect_err("cap exceeded by 1 byte must fail closed");
        assert!(matches!(err, UnpackRlibsError::Fallback(_)));
        assert_eq!(fs::read_dir(&cache2.tmp_dir).unwrap().count(), 0);
    }

    #[test]
    fn parallel_member_extraction_handles_cancel_without_panicking() {
        let tmp = tempfile::tempdir().unwrap();

        // 1. PreadCursor read/seek round-trip (Start, Current +/-, End, out-of-bounds).
        let cursor_path = tmp.path().join("cursor.bin");
        fs::write(&cursor_path, b"0123456789abcdef").unwrap();
        let cursor_file = File::open(&cursor_path).unwrap();
        let mut cursor = PreadCursor::new(&cursor_file);

        let mut buf = [0u8; 4];
        assert_eq!(cursor.seek(SeekFrom::Start(4)).unwrap(), 4);
        cursor.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"4567");

        let mut two = [0u8; 2];
        assert_eq!(cursor.seek(SeekFrom::Current(2)).unwrap(), 10);
        cursor.read_exact(&mut two).unwrap();
        assert_eq!(&two, b"ab");

        assert_eq!(cursor.seek(SeekFrom::Current(-4)).unwrap(), 8);
        cursor.read_exact(&mut two).unwrap();
        assert_eq!(&two, b"89");

        let neg_cur_err = cursor.seek(SeekFrom::Current(-100)).unwrap_err();
        assert_eq!(neg_cur_err.kind(), std::io::ErrorKind::InvalidInput);

        assert_eq!(cursor.seek(SeekFrom::End(-4)).unwrap(), 12);
        cursor.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"cdef");

        let neg_end_err = cursor.seek(SeekFrom::End(-100)).unwrap_err();
        assert_eq!(neg_end_err.kind(), std::io::ErrorKind::InvalidInput);

        assert_eq!(cursor.seek(SeekFrom::End(0)).unwrap(), 16);
        assert_eq!(cursor.read(&mut two).unwrap(), 0);

        // 2. OptPermitPool::try_acquire exhaustion and drop-release.
        let pool = Arc::new(OptPermitPool::new(2));
        let p1 = pool.try_acquire().expect("first permit");
        let p2 = pool.try_acquire().expect("second permit");
        assert!(pool.try_acquire().is_none(), "pool must be exhausted");
        drop(p1);
        let p3 = pool.try_acquire().expect("released permit re-acquired");
        assert!(pool.try_acquire().is_none(), "pool exhausted again");
        drop((p2, p3));
        assert!(pool.try_acquire().is_some(), "all permits released");

        // 3. Cancellation: deterministic early return + concurrent cancel flip during unpack.
        let mut rlib = b"!<arch>\n".to_vec();
        let big_bc = make_bitcode(&vec![0xABu8; 256 * 1024]);
        for idx in 0..16usize {
            push_ar_member(&mut rlib, &format!("c{idx:02}.o/"), &big_bc);
        }
        let rlib_path = tmp.path().join("libcancel.rlib");
        fs::write(&rlib_path, &rlib).unwrap();
        let rlib_digest = blake3::hash(&rlib).to_hex().to_string();
        let key = RlibUnpackCacheKey {
            rlib_digest,
            extract_embedded_llvmbc: false,
            split_llvm_major: 0,
            split_uniquified: false,
        };

        let cache = RlibUnpackCache::open(&tmp.path().join("cas_cancel"), DEFAULT_RLIB_UNPACK_CACHE_MAX_BYTES)
            .unwrap();
        let cancel_early = AtomicBool::new(true);
        let err = cache
            .get_or_unpack_and_pin_inner(
                &rlib_path,
                &key,
                DEFAULT_MAX_DTLTO_STAGED_BYTES,
                None,
                GIANT_BITCODE_SPLIT_THRESHOLD_BYTES,
                None,
                None,
                &cancel_early,
            )
            .expect_err("pre-cancelled unpack must return Fallback");
        assert!(matches!(err, UnpackRlibsError::Fallback(_)));
        assert_eq!(fs::read_dir(&cache.tmp_dir).unwrap().count(), 0);

        let cache_concurrent = RlibUnpackCache::open(
            &tmp.path().join("cas_concurrent_cancel"),
            DEFAULT_RLIB_UNPACK_CACHE_MAX_BYTES,
        )
        .unwrap();
        let cancel_live = AtomicBool::new(false);
        std::thread::scope(|s| {
            let cancel_ref = &cancel_live;
            let flipper = s.spawn(move || {
                std::thread::sleep(Duration::from_millis(1));
                cancel_ref.store(true, Ordering::Release);
            });
            let res = cache_concurrent.get_or_unpack_and_pin_inner(
                &rlib_path,
                &key,
                DEFAULT_MAX_DTLTO_STAGED_BYTES,
                None,
                GIANT_BITCODE_SPLIT_THRESHOLD_BYTES,
                None,
                None,
                &cancel_live,
            );
            flipper.join().unwrap();
            match res {
                Err(UnpackRlibsError::Fallback(_)) => {}
                Ok((_, _, pin, _)) => drop(pin),
            }
        });
        assert_eq!(fs::read_dir(&cache_concurrent.tmp_dir).unwrap().count(), 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn proactive_prewarm_worker_lowers_priority_without_affecting_caller_thread() {
        use std::sync::atomic::AtomicI32;

        #[derive(Debug)]
        struct PriorityRecordingPublisher {
            worker_nice: Arc<AtomicI32>,
            worker_sched: Arc<AtomicI32>,
            done: Arc<(Mutex<bool>, std::sync::Condvar)>,
        }

        impl RlibSplitPublisher for PriorityRecordingPublisher {
            fn publish_split(
                &self,
                _key: RlibUnpackCacheKey,
                _entry_dir: PathBuf,
                _manifest: CachedRlibManifest,
                _pin: RlibUnpackPinGuard,
            ) {
                let nice = unsafe { libc::getpriority(libc::PRIO_PROCESS, 0) };
                let sched = unsafe { libc::sched_getscheduler(0) };
                self.worker_nice.store(nice, Ordering::Release);
                self.worker_sched.store(sched, Ordering::Release);
                let (lock, cvar) = &*self.done;
                let mut finished = lock.lock().unwrap();
                *finished = true;
                cvar.notify_all();
            }
        }

        let caller_nice = unsafe { libc::getpriority(libc::PRIO_PROCESS, 0) };
        let caller_sched = unsafe { libc::sched_getscheduler(0) };

        let tmp = tempfile::tempdir().unwrap();
        let cas_dir = tmp.path().join("cas");
        let cas = CasStore::open(
            cas_dir.clone(),
            crate::cas::CasKeyMode::DigestOnly,
            256 * 1024 * 1024,
        )
        .unwrap();
        let cache = RlibUnpackCache::open(&cas_dir, 256 * 1024 * 1024).unwrap();

        let tools_dir = tmp.path().join("tools");
        fs::create_dir_all(&tools_dir).unwrap();
        let fake_split = tools_dir.join("llvm-split-23");
        write_exec_script_for_test(
            &fake_split,
            r#"#!/bin/sh
j=0; prefix=""
while [ "$#" -gt 0 ]; do
  case "$1" in -j=*) j="${1#-j=}" ;; -o) shift; prefix="$1" ;; esac
  shift
done
i=0
while [ "$i" -lt "$j" ]; do
  printf 'BC\300\336nice-part-%s' "$i" > "${prefix}${i}"
  i=$((i + 1))
done
"#,
        );
        let fake_opt = tools_dir.join("opt-23");
        write_exec_script_for_test(
            &fake_opt,
            r#"#!/bin/sh
out=""; in=""
while [ "$#" -gt 0 ]; do
  case "$1" in --thinlto-bc|-passes=*) ;; -o) shift; out="$1" ;; *) in="$1" ;; esac
  shift
done
cat "$in" > "$out"
"#,
        );
        let tools = crate::worker::clang::LlvmSplitTools {
            llvm_major: 23,
            llvm_split_bin: fake_split,
            opt_bin: fake_opt,
            libllvm_path: None,
            fused_split_bin: None,
            thin_link_bin: None,
        };

        let giant_src = tmp.path().join("libgiant_nice.rlib");
        let giant_digest = write_sparse_128mib_rlib(&giant_src, None, None);
        let (giant_cas_pin, giant_cas_path, _) = cas
            .put_verified_file_and_pin(&giant_digest, false, &giant_src, Duration::ZERO)
            .unwrap();
        let key = RlibUnpackCacheKey {
            rlib_digest: giant_digest,
            extract_embedded_llvmbc: false,
            split_llvm_major: 23,
            split_uniquified: false,
        };

        let worker_nice = Arc::new(AtomicI32::new(i32::MIN));
        let worker_sched = Arc::new(AtomicI32::new(i32::MIN));
        let done = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let publisher = Arc::new(PriorityRecordingPublisher {
            worker_nice: Arc::clone(&worker_nice),
            worker_sched: Arc::clone(&worker_sched),
            done: Arc::clone(&done),
        });

        let prewarmer = ProactiveRlibPrewarmer::new_with_workers(Arc::clone(&cache), 1);
        assert!(prewarmer.try_enqueue(ProactiveRlibUnpackJob {
            rlib_path: giant_cas_path,
            key,
            max_rlib_extract_bytes: DEFAULT_MAX_DTLTO_STAGED_BYTES,
            split_tools: Some(tools),
            split_publisher: Some(publisher as Arc<dyn RlibSplitPublisher>),
            _cas_pin: giant_cas_pin,
        }));

        let (lock, cvar) = &*done;
        let finished = cvar
            .wait_timeout_while(lock.lock().unwrap(), Duration::from_secs(10), |done| !*done)
            .unwrap();
        assert!(*finished.0, "prewarm publisher must complete within 10s");

        let recorded_worker_nice = worker_nice.load(Ordering::Acquire);
        let recorded_worker_sched = worker_sched.load(Ordering::Acquire);
        if can_restore_nice_zero() {
            if caller_nice <= PROACTIVE_PREWARM_NICE {
                assert_eq!(recorded_worker_nice, PROACTIVE_PREWARM_NICE);
            } else {
                assert!(recorded_worker_nice >= PROACTIVE_PREWARM_NICE);
            }
        } else {
            assert_eq!(recorded_worker_sched, libc::SCHED_BATCH);
            assert_eq!(recorded_worker_nice, caller_nice);
        }
        let caller_nice_after = unsafe { libc::getpriority(libc::PRIO_PROCESS, 0) };
        let caller_sched_after = unsafe { libc::sched_getscheduler(0) };
        assert_eq!(caller_nice_after, caller_nice);
        assert_eq!(caller_sched_after, caller_sched);

        prewarmer.shutdown();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn in_flight_unpack_slot_foreground_wait_marks_boosted_and_tracks_child_pids() {
        let creator_tid = current_linux_tid().expect("Linux thread must have positive TID");

        // 1. Background slot records creator TID before exposure, tracks scoped thread & child
        //    PID guards, and flips boosted = true on request_foreground_boost().
        let bg_slot = InFlightUnpackSlot::new(true);
        {
            let st = bg_slot.priority.lock().unwrap();
            assert!(st.is_background);
            assert!(!st.boosted);
            assert_eq!(st.active_ids, vec![creator_tid]);
        }

        let self_pid = std::process::id();
        let self_pid_i32 = i32::try_from(self_pid).unwrap();
        let pid_guard = bg_slot.register_child_pid(self_pid);
        let scoped_tid = std::thread::scope(|s| {
            s.spawn(|| {
                let tid = current_linux_tid().unwrap();
                let _tid_guard = bg_slot.register_current_thread();
                let st = bg_slot.priority.lock().unwrap();
                assert!(st.active_ids.contains(&creator_tid));
                assert!(st.active_ids.contains(&self_pid_i32));
                assert!(st.active_ids.contains(&tid));
                assert!(!st.boosted);
                tid
            })
            .join()
            .unwrap()
        });
        {
            let st = bg_slot.priority.lock().unwrap();
            assert!(!st.active_ids.contains(&scoped_tid));
            assert!(st.active_ids.contains(&self_pid_i32));
        }

        bg_slot.request_foreground_boost();
        {
            let st = bg_slot.priority.lock().unwrap();
            assert!(st.boosted);
            assert!(st.active_ids.contains(&creator_tid));
            assert!(st.active_ids.contains(&self_pid_i32));
        }

        // Registering another child PID while already boosted triggers best-effort boost and
        // cleanly unregisters on guard drop.
        let pid_guard2 = bg_slot.register_child_pid(self_pid);
        assert_eq!(
            bg_slot
                .priority
                .lock()
                .unwrap()
                .active_ids
                .iter()
                .filter(|&&id| id == self_pid_i32)
                .count(),
            2
        );
        drop(pid_guard2);
        drop(pid_guard);
        assert_eq!(
            bg_slot.priority.lock().unwrap().active_ids,
            vec![creator_tid]
        );

        // 2. Foreground slot keeps active_ids empty and boosted == false even after
        //    request_foreground_boost() and guard registrations.
        let fg_slot = InFlightUnpackSlot::new(false);
        {
            let _tid_guard = fg_slot.register_current_thread();
            let _pid_guard = fg_slot.register_child_pid(self_pid);
            let st = fg_slot.priority.lock().unwrap();
            assert!(!st.is_background);
            assert!(!st.boosted);
            assert!(st.active_ids.is_empty());
        }
        fg_slot.request_foreground_boost();
        {
            let st = fg_slot.priority.lock().unwrap();
            assert!(!st.boosted);
            assert!(st.active_ids.is_empty());
        }

        // 3. Verify an actual kernel priority/policy boost on a real background thread.
        let (slot_tx, slot_rx) = std::sync::mpsc::channel();
        let (boosted_tx, boosted_rx) = std::sync::mpsc::channel();
        let bg_handle = std::thread::spawn(move || {
            lower_prewarm_thread_priority();
            let nice_before = unsafe { libc::getpriority(libc::PRIO_PROCESS, 0) };
            let sched_before = unsafe { libc::sched_getscheduler(0) };
            let slot = Arc::new(InFlightUnpackSlot::new(true));
            slot_tx.send(Arc::clone(&slot)).unwrap();
            boosted_rx.recv().unwrap();
            let nice_after = unsafe { libc::getpriority(libc::PRIO_PROCESS, 0) };
            let sched_after = unsafe { libc::sched_getscheduler(0) };
            (nice_before, sched_before, nice_after, sched_after)
        });
        let live_slot = slot_rx.recv().unwrap();
        live_slot.request_foreground_boost();
        boosted_tx.send(()).unwrap();
        let (nice_before, sched_before, nice_after, sched_after) = bg_handle.join().unwrap();
        if can_restore_nice_zero() {
            assert_eq!(nice_before, PROACTIVE_PREWARM_NICE);
            assert_eq!(nice_after, 0);
        } else {
            assert_eq!(sched_before, libc::SCHED_BATCH);
            assert_eq!(sched_after, libc::SCHED_OTHER);
        }
    }
}
