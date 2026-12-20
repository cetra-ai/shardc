use std::collections::HashMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::worker::bitcode::is_llvm_bitcode_reader;

pub const MAX_RLIB_AR_MEMBERS: usize = 65_536;
pub const MAX_GNU_LONG_NAMES_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_BSD_LONG_NAME_BYTES: usize = 4_096;
pub const DEFAULT_MAX_DTLTO_STAGED_BYTES: u64 = 16 * 1024 * 1024 * 1024; // 16 GiB

const STREAM_CHUNK_BYTES: usize = 64 * 1024;
const ELF_MAGIC: &[u8; 4] = b"\x7fELF";

static UNPACK_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone)]
pub struct ArMemberSpan {
    pub name: String,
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
/// `MAX_BSD_LONG_NAME_BYTES`), skipping `/` and `/SYM64/`, rejecting `!<thin>\n` and trailing garbage.
pub fn scan_ar_members<R, F>(
    reader: &mut R,
    total_len: u64,
    mut on_member: F,
) -> Result<(), ArScanError>
where
    R: Read + Seek,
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

fn is_skipped_rlib_member(name: &str) -> bool {
    name == "lib.rmeta"
        || name == "lib.rmeta-link"
        || name.ends_with(".rmeta")
        || name.ends_with(".rmeta-link")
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
) -> Result<(TempFileGuard, PathBuf, String, u64), UnpackRlibsError> {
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
    let mut whole_archive = false;
    let mut state_stack: Vec<bool> = Vec::new();
    let mut in_start_lib = false;

    let mut staged_bitcode_count: usize = 0;
    let mut staged_native_count: usize = 0;
    let mut staged_total_bytes: u64 = 0;
    let mut bitcode_digest_counts: HashMap<String, usize> = HashMap::new();
    let mut staged_dir_created = false;
    let mut native_dir_created = false;
    let mut next_archive_idx: usize = 0;

    let mut i = 0;
    while i < lld_args.len() {
        let arg = &lld_args[i];

        if is_value_taking_gnu_lld_flag(arg) {
            rewritten_args.push(arg.clone());
            if i + 1 < lld_args.len() {
                rewritten_args.push(lld_args[i + 1].clone());
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }

        if matches!(arg.as_str(), "--push-state" | "-push-state") {
            state_stack.push(whole_archive);
            rewritten_args.push(arg.clone());
            i += 1;
            continue;
        }
        if matches!(arg.as_str(), "--pop-state" | "-pop-state") {
            let Some(prev) = state_stack.pop() else {
                return Err(UnpackRlibsError::Fallback(
                    "unbalanced --pop-state in lld args".to_string(),
                ));
            };
            whole_archive = prev;
            rewritten_args.push(arg.clone());
            i += 1;
            continue;
        }
        if matches!(arg.as_str(), "--whole-archive" | "-whole-archive") {
            whole_archive = true;
            rewritten_args.push(arg.clone());
            i += 1;
            continue;
        }
        if matches!(arg.as_str(), "--no-whole-archive" | "-no-whole-archive") {
            whole_archive = false;
            rewritten_args.push(arg.clone());
            i += 1;
            continue;
        }
        if matches!(arg.as_str(), "--start-lib" | "-start-lib") {
            in_start_lib = true;
            rewritten_args.push(arg.clone());
            i += 1;
            continue;
        }
        if matches!(arg.as_str(), "--end-lib" | "-end-lib") {
            in_start_lib = false;
            rewritten_args.push(arg.clone());
            i += 1;
            continue;
        }

        if arg.starts_with('-') {
            rewritten_args.push(arg.clone());
            i += 1;
            continue;
        }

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
            let mut file = File::open(&abs_path).map_err(|e| {
                UnpackRlibsError::Fallback(format!(
                    "failed opening .rlib {}: {e}",
                    abs_path.display()
                ))
            })?;
            let total_len = file
                .metadata()
                .map_err(|e| {
                    UnpackRlibsError::Fallback(format!(
                        "failed statting .rlib {}: {e}",
                        abs_path.display()
                    ))
                })?
                .len();

            // Pass 1 (O(1) RAM): validate every non-metadata member is LLVM bitcode or ELF,
            // cache member kind + spans, and count bitcode members.
            let mut bitcode_members: usize = 0;
            let mut cached_members: Vec<(RlibMemberKind, u64, u64)> = Vec::new();
            scan_ar_members(&mut file, total_len, |r, member| {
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
                            let sec_abs =
                                member.payload_offset.checked_add(rel_off).ok_or_else(|| {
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

            if bitcode_members == 0 {
                // Pure-native .rlib: pass through unchanged without staging any files.
                rewritten_args.push(arg.clone());
                i += 1;
                continue;
            }

            if in_start_lib {
                return Err(UnpackRlibsError::Fallback(format!(
                    "cannot unpack .rlib {} inside active --start-lib",
                    abs_path.display()
                )));
            }

            let archive_idx = next_archive_idx;
            next_archive_idx += 1;
            let mut staged_members: Vec<String> = Vec::with_capacity(cached_members.len());

            // Pass 2 (O(1) RAM): stream cached bitcode, embedded .llvmbc, and native ELF spans to disk.
            for (cur_member_idx, (kind, payload_offset, payload_len)) in
                cached_members.into_iter().enumerate()
            {
                let staged_path = match kind {
                    RlibMemberKind::RawBitcode => stage_bitcode_slice(
                        &mut file,
                        payload_offset,
                        payload_len,
                        dtlto_stage_dir,
                        canonical_base,
                        max_staged_bytes,
                        &mut staged_dir_created,
                        &mut staged_total_bytes,
                        &mut staged_bitcode_count,
                        &mut bitcode_digest_counts,
                    )?,
                    RlibMemberKind::EmbeddedLlvmbc { rel_off, len } => {
                        let sec_abs = payload_offset.checked_add(rel_off).ok_or_else(|| {
                            UnpackRlibsError::Fallback(
                                "rlib .llvmbc section offset overflow".to_string(),
                            )
                        })?;
                        stage_bitcode_slice(
                            &mut file,
                            sec_abs,
                            len,
                            dtlto_stage_dir,
                            canonical_base,
                            max_staged_bytes,
                            &mut staged_dir_created,
                            &mut staged_total_bytes,
                            &mut staged_bitcode_count,
                            &mut bitcode_digest_counts,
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
                        &mut staged_dir_created,
                        &mut native_dir_created,
                        &mut staged_total_bytes,
                        &mut staged_native_count,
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
}
