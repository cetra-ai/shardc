use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;

use zstd::zstd_safe::{CCtx, CParameter, DCtx, DParameter, compress_bound, get_error_name};

pub const DELTA_MAGIC: &[u8; 8] = b"SHDCBD01";
pub const DELTA_MAGIC_V2: &[u8; 8] = b"SHDCBD02";
pub const DELTA_MAGIC_V3: &[u8; 8] = b"SHDCBD03";
pub const DELTA_HEADER_BYTES: usize = 8 + 32 + 32 + 8 + 8 + 4 + 4 + 1 + 3 + 4; // 104 bytes (3 reserved zero bytes for alignment)
pub const STRIPE_ENTRY_BYTES: usize = 8; // v1/v2: compressed_len: u32 + raw_len: u32
pub const STRIPE_ENTRY_V3_BYTES: usize = 16; // v3: compressed_len: u32 + raw_len: u32 + base_offset: u64

pub const DEFAULT_STRIPE_SIZE: u32 = 16 * 1024 * 1024; // 16 MiB
pub const MIN_STRIPE_SIZE: u32 = 1024 * 1024; // 1 MiB
pub const MAX_STRIPE_SIZE: u32 = 128 * 1024 * 1024; // 128 MiB

pub const DEFAULT_OVERLAP_BYTES: u32 = 8 * 1024 * 1024; // 8 MiB
pub const MAX_OVERLAP_BYTES: u32 = 64 * 1024 * 1024; // 64 MiB

pub const DEFAULT_WINDOW_LOG: u8 = 26; // 64 MiB
pub const MIN_WINDOW_LOG: u8 = 20; // 1 MiB
pub const MAX_WINDOW_LOG: u8 = 27; // 128 MiB

pub const MAX_DELTA_TARGET_BYTES: u64 = 4 * 1024 * 1024 * 1024; // 4 GiB (matches MAX_BINARY_BLOB_BYTES)
pub const MAX_DELTA_STRIPES: u32 = 4_096;
pub const MAX_DELTA_PAYLOAD_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB
pub const DEFAULT_COMPRESSION_LEVEL: i32 = 1;
pub const DEFAULT_MAX_ENCODE_THREADS: usize = 16;
pub const DEFAULT_MAX_DECODE_THREADS: usize = 16;
pub const DEFAULT_IN_PLACE_MIN_BYTES: u64 = 64 * 1024 * 1024;

const VERIFY_HASH_CHUNK_BYTES: usize = 4 * 1024 * 1024;
const IDENTICAL_CHECK_CHUNK_BYTES: usize = 512 * 1024;
const IDENTICAL_COPY_HASH_CHUNK_BYTES: usize = 512 * 1024;
pub(crate) const PARALLEL_FILE_HASH_SUBTREE_BYTES: u64 = 16 * 1024 * 1024;
#[cfg_attr(not(unix), allow(dead_code))]
const PARALLEL_FILE_HASH_CHUNK_BYTES: usize = 512 * 1024;

fn merge_blake3_subtree_cvs_non_root(cvs: &[[u8; 32]]) -> [u8; 32] {
    if cvs.len() == 1 {
        return cvs[0];
    }
    let left_len = 1usize << (usize::BITS - 1 - (cvs.len() - 1).leading_zeros());
    let left = merge_blake3_subtree_cvs_non_root(&cvs[..left_len]);
    let right = merge_blake3_subtree_cvs_non_root(&cvs[left_len..]);
    blake3::hazmat::merge_subtrees_non_root(&left, &right, blake3::hazmat::Mode::Hash)
}

/// Reduces `>= 2` BLAKE3 subtree chaining values (each covering an equal power-of-two
/// byte range `S = 2^k * 1024`, with the final subtree permitted to be shorter `1..=S`)
/// into the exact cryptographic BLAKE3 root hash.
pub(crate) fn merge_blake3_subtree_cvs_root(cvs: &[[u8; 32]]) -> blake3::Hash {
    assert!(cvs.len() >= 2, "merge_blake3_subtree_cvs_root requires >= 2 subtrees");
    let left_len = 1usize << (usize::BITS - 1 - (cvs.len() - 1).leading_zeros());
    let left = merge_blake3_subtree_cvs_non_root(&cvs[..left_len]);
    let right = merge_blake3_subtree_cvs_non_root(&cvs[left_len..]);
    blake3::hazmat::merge_subtrees_root(&left, &right, blake3::hazmat::Mode::Hash)
}

/// Computes the exact BLAKE3 hash of an immutable regular file of length `total_len`
/// using parallel `pread` across `16 MiB` power-of-two subtrees (no `mmap`, fd-confined,
/// L3-cache-friendly `512 KiB` read buffers).
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn hash_file_parallel_pread(
    file: &File,
    total_len: u64,
    max_threads: usize,
) -> io::Result<blake3::Hash> {
    hash_file_parallel_pread_with_subtrees(file, total_len, max_threads).map(|(h, _)| h)
}

/// Computes the exact BLAKE3 hash of an immutable regular file of length `total_len`
/// together with its `16 MiB` subtree chaining values (populated whenever
/// `total_len > PARALLEL_FILE_HASH_SUBTREE_BYTES`, i.e., `subtree_count >= 2`).
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn hash_file_parallel_pread_with_subtrees(
    file: &File,
    total_len: u64,
    max_threads: usize,
) -> io::Result<(blake3::Hash, Vec<[u8; 32]>)> {
    if total_len == 0 {
        return Ok((blake3::Hasher::new().finalize(), Vec::new()));
    }
    let subtree_size = PARALLEL_FILE_HASH_SUBTREE_BYTES;
    let subtree_count = total_len.div_ceil(subtree_size) as usize;
    if subtree_count <= 1 {
        let mut hasher = blake3::Hasher::new();
        let mut buf = vec![0u8; PARALLEL_FILE_HASH_CHUNK_BYTES];
        let mut offset = 0u64;
        while offset < total_len {
            let to_read = (total_len - offset).min(buf.len() as u64) as usize;
            crate::platform::file_read_exact_at(file, &mut buf[..to_read], offset)?;
            hasher.update(&buf[..to_read]);
            offset += to_read as u64;
        }
        return Ok((hasher.finalize(), Vec::new()));
    }

    let available = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let worker_count = max_threads.min(available).min(subtree_count).max(1);
    let next_idx = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    let first_err: Mutex<Option<io::Error>> = Mutex::new(None);
    let cvs: Vec<Mutex<[u8; 32]>> = (0..subtree_count).map(|_| Mutex::new([0u8; 32])).collect();

    std::thread::scope(|scope| {
        for _ in 0..worker_count {
            scope.spawn(|| {
                use blake3::hazmat::HasherExt as _;
                let mut buf = vec![0u8; PARALLEL_FILE_HASH_CHUNK_BYTES];
                loop {
                    if failed.load(Ordering::Relaxed) {
                        break;
                    }
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    if idx >= subtree_count {
                        break;
                    }
                    let start = (idx as u64) * subtree_size;
                    let end = (start + subtree_size).min(total_len);
                    let mut hasher = blake3::Hasher::new();
                    hasher.set_input_offset(start);
                    let mut pos = start;
                    while pos < end {
                        let to_read = (end - pos).min(buf.len() as u64) as usize;
                        if let Err(e) =
                            crate::platform::file_read_exact_at(file, &mut buf[..to_read], pos)
                        {
                            let mut guard = first_err.lock().unwrap_or_else(|p| p.into_inner());
                            if guard.is_none() {
                                *guard = Some(e);
                            }
                            failed.store(true, Ordering::Relaxed);
                            return;
                        }
                        hasher.update(&buf[..to_read]);
                        pos += to_read as u64;
                    }
                    let cv = hasher.finalize_non_root();
                    *cvs[idx].lock().unwrap_or_else(|p| p.into_inner()) = cv;
                }
            });
        }
    });

    if let Some(err) = first_err.into_inner().unwrap_or_else(|e| e.into_inner()) {
        return Err(err);
    }

    let collected: Vec<[u8; 32]> = cvs
        .into_iter()
        .map(|m| m.into_inner().unwrap_or_else(|e| e.into_inner()))
        .collect();
    let root = merge_blake3_subtree_cvs_root(&collected);
    Ok((root, collected))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeltaHeader {
    pub base_digest: [u8; 32],
    pub target_digest: [u8; 32],
    pub base_size: u64,
    pub target_size: u64,
    pub stripe_size: u32,
    pub overlap_bytes: u32,
    pub window_log: u8,
    pub stripe_count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StripeEntry {
    pub compressed_len: u32,
    pub raw_len: u32,
}

#[derive(Debug, Clone)]
pub struct DeltaEncodeOptions {
    pub stripe_size: u32,
    pub overlap_bytes: u32,
    pub window_log: u8,
    pub compression_level: i32,
    pub max_threads: usize,
    /// Hard byte budget for the full container (header + stripe table + compressed stripes).
    /// Encoding aborts early with `DeltaEncodeOutcome::AbortedBudgetExceeded` if exceeded.
    pub max_delta_bytes: u64,
}

impl Default for DeltaEncodeOptions {
    fn default() -> Self {
        Self {
            stripe_size: DEFAULT_STRIPE_SIZE,
            overlap_bytes: DEFAULT_OVERLAP_BYTES,
            window_log: DEFAULT_WINDOW_LOG,
            compression_level: DEFAULT_COMPRESSION_LEVEL,
            max_threads: DEFAULT_MAX_ENCODE_THREADS,
            max_delta_bytes: MAX_DELTA_PAYLOAD_BYTES,
        }
    }
}

#[derive(Debug, Clone)]
pub struct DeltaDecodeOptions {
    pub max_threads: usize,
    /// Optional path to a disposable `EmitFile` base binary on the same filesystem as
    /// `output_target_path`. When set on Linux and `FICLONE` is unavailable (e.g., ext4),
    /// `decode_delta_from_file` may atomically rename this file to `output_target_path` and
    /// patch only the changed stripes in place after verifying the full BLAKE3 target digest in
    /// a read-only Phase A pass. Never set for immutable `LocalCas` bases.
    pub in_place_base_path: Option<PathBuf>,
    /// Optional single Cargo-uplifted hardlink peer (`target/<profile>/<bin>`) that shares the
    /// exact same `(dev, ino)` as `in_place_base_path` (`nlink == 2`). Kept untouched throughout
    /// Phase A and unlinked immediately before Phase B (only after BLAKE3 verification and
    /// verifying `nlink` drops to `1`). Ignored if `nlink > 2` or inode does not match.
    pub in_place_cargo_peer_path: Option<PathBuf>,
    /// Minimum target size in bytes before attempting atomic in-place patching (defaults to
    /// 64 MiB; exposed for unit testing).
    pub in_place_min_bytes: u64,
    /// Optional cooperative cancellation flag (e.g., flipped when the client UDS disconnects).
    /// Checked during Phase A and immediately before unlinking any Cargo peer or starting Phase B
    /// so cancelled builds restore the untouched base cleanly.
    pub cancel: Option<std::sync::Arc<AtomicBool>>,
}

impl Default for DeltaDecodeOptions {
    fn default() -> Self {
        Self {
            max_threads: DEFAULT_MAX_DECODE_THREADS,
            in_place_base_path: None,
            in_place_cargo_peer_path: None,
            in_place_min_bytes: DEFAULT_IN_PLACE_MIN_BYTES,
            cancel: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedDelta {
    pub delta_digest: String, // 64-hex lowercase BLAKE3 of full container
    pub delta_size: u64,
    pub stripe_count: u32,
    pub encode_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeltaEncodeOutcome {
    Encoded(EncodedDelta),
    AbortedBudgetExceeded,
}

#[derive(Debug, Clone, Copy)]
pub enum DeltaSource<'a> {
    Bytes(&'a [u8]),
    File(&'a Path),
}

#[derive(Debug, thiserror::Error)]
pub enum DeltaError {
    #[error("invalid delta header: {0}")]
    InvalidHeader(String),
    #[error("invalid delta options: {0}")]
    InvalidOptions(String),
    #[error("invalid digest: {0}")]
    InvalidDigest(String),
    #[error("base size mismatch: expected {expected}, actual {actual}")]
    BaseSizeMismatch { expected: u64, actual: u64 },
    #[error("base digest mismatch: expected {expected}, header has {actual}")]
    BaseDigestMismatch { expected: String, actual: String },
    #[error("target digest mismatch: expected {expected}, got {actual}")]
    TargetDigestMismatch { expected: String, actual: String },
    #[error("target size mismatch: expected {expected}, got {actual}")]
    TargetSizeMismatch { expected: u64, actual: u64 },
    #[error("zstd codec error on stripe {stripe_index}: {message}")]
    Codec { stripe_index: u32, message: String },
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Computes the inclusive-start, exclusive-end byte range in the base binary used as a
/// prefix dictionary for compressing or decompressing `stripe_index`.
pub fn stripe_reference_window(
    stripe_index: u32,
    stripe_size: u32,
    overlap_bytes: u32,
    base_size: u64,
) -> (u64, u64) {
    let start = u64::from(stripe_index).saturating_mul(u64::from(stripe_size));
    let end = start.saturating_add(u64::from(stripe_size));
    let ref_start = start.saturating_sub(u64::from(overlap_bytes)).min(base_size);
    let ref_end = end.saturating_add(u64::from(overlap_bytes)).min(base_size);
    (ref_start, ref_end)
}

/// Parses a 64-character lowercase hexadecimal BLAKE3 digest into raw 32-byte form.
pub fn parse_hex_digest(hex: &str) -> Result<[u8; 32], DeltaError> {
    crate::cas::CasStore::validate_digest(hex)
        .map_err(|e| DeltaError::InvalidDigest(e.to_string()))?;

    let bytes = hex.as_bytes();
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, DeltaError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(DeltaError::InvalidDigest(format!(
            "unexpected non-lowercase-hex byte {b}"
        ))),
    }
}

/// Formats raw 32-byte digest bytes as a 64-character lowercase hexadecimal string.
pub fn format_hex_digest(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Serializes a `DeltaHeader` into its fixed 104-byte little-endian wire representation (v1 magic).
pub fn encode_header(header: &DeltaHeader) -> [u8; DELTA_HEADER_BYTES] {
    encode_header_with_magic(header, DELTA_MAGIC)
}

fn encode_header_with_magic(header: &DeltaHeader, magic: &[u8; 8]) -> [u8; DELTA_HEADER_BYTES] {
    let mut buf = [0u8; DELTA_HEADER_BYTES];
    buf[0..8].copy_from_slice(magic);
    buf[8..40].copy_from_slice(&header.base_digest);
    buf[40..72].copy_from_slice(&header.target_digest);
    buf[72..80].copy_from_slice(&header.base_size.to_le_bytes());
    buf[80..88].copy_from_slice(&header.target_size.to_le_bytes());
    buf[88..92].copy_from_slice(&header.stripe_size.to_le_bytes());
    buf[92..96].copy_from_slice(&header.overlap_bytes.to_le_bytes());
    buf[96] = header.window_log;
    // bytes 97..100 remain zero (reserved)
    buf[100..104].copy_from_slice(&header.stripe_count.to_le_bytes());
    buf
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeltaFormatVersion {
    V1,
    V2,
    V3,
}

fn decode_header_with_version(bytes: &[u8]) -> Result<(DeltaHeader, DeltaFormatVersion), DeltaError> {
    if bytes.len() < DELTA_HEADER_BYTES {
        return Err(DeltaError::InvalidHeader(format!(
            "header too short: {} bytes (expected at least {DELTA_HEADER_BYTES})",
            bytes.len()
        )));
    }
    let format_version = if &bytes[0..8] == DELTA_MAGIC {
        DeltaFormatVersion::V1
    } else if &bytes[0..8] == DELTA_MAGIC_V2 {
        DeltaFormatVersion::V2
    } else if &bytes[0..8] == DELTA_MAGIC_V3 {
        DeltaFormatVersion::V3
    } else {
        return Err(DeltaError::InvalidHeader(
            "magic mismatch (expected SHDCBD01, SHDCBD02, or SHDCBD03)".to_string(),
        ));
    };
    if bytes[97..100] != [0, 0, 0] {
        return Err(DeltaError::InvalidHeader(
            "non-zero reserved header bytes".to_string(),
        ));
    }

    let mut base_digest = [0u8; 32];
    base_digest.copy_from_slice(&bytes[8..40]);
    let mut target_digest = [0u8; 32];
    target_digest.copy_from_slice(&bytes[40..72]);

    let header = DeltaHeader {
        base_digest,
        target_digest,
        base_size: u64::from_le_bytes(bytes[72..80].try_into().expect("8 bytes")),
        target_size: u64::from_le_bytes(bytes[80..88].try_into().expect("8 bytes")),
        stripe_size: u32::from_le_bytes(bytes[88..92].try_into().expect("4 bytes")),
        overlap_bytes: u32::from_le_bytes(bytes[92..96].try_into().expect("4 bytes")),
        window_log: bytes[96],
        stripe_count: u32::from_le_bytes(bytes[100..104].try_into().expect("4 bytes")),
    };
    validate_header(&header)?;
    Ok((header, format_version))
}

/// Parses and validates a `DeltaHeader` from a byte slice of at least `DELTA_HEADER_BYTES`.
pub fn decode_header(bytes: &[u8]) -> Result<DeltaHeader, DeltaError> {
    decode_header_with_version(bytes).map(|(h, _)| h)
}

/// Validates all size, stripe, overlap, and window bounds of a `DeltaHeader`.
pub fn validate_header(header: &DeltaHeader) -> Result<(), DeltaError> {
    if header.target_size == 0 || header.target_size > MAX_DELTA_TARGET_BYTES {
        return Err(DeltaError::InvalidHeader(format!(
            "target_size {} out of bounds (1..={MAX_DELTA_TARGET_BYTES})",
            header.target_size
        )));
    }
    if header.base_size > MAX_DELTA_TARGET_BYTES {
        return Err(DeltaError::InvalidHeader(format!(
            "base_size {} exceeds max {MAX_DELTA_TARGET_BYTES}",
            header.base_size
        )));
    }
    if !(MIN_STRIPE_SIZE..=MAX_STRIPE_SIZE).contains(&header.stripe_size) {
        return Err(DeltaError::InvalidHeader(format!(
            "stripe_size {} out of bounds ({MIN_STRIPE_SIZE}..={MAX_STRIPE_SIZE})",
            header.stripe_size
        )));
    }
    if header.overlap_bytes > MAX_OVERLAP_BYTES {
        return Err(DeltaError::InvalidHeader(format!(
            "overlap_bytes {} exceeds max {MAX_OVERLAP_BYTES}",
            header.overlap_bytes
        )));
    }
    if !(MIN_WINDOW_LOG..=MAX_WINDOW_LOG).contains(&header.window_log) {
        return Err(DeltaError::InvalidHeader(format!(
            "window_log {} out of bounds ({MIN_WINDOW_LOG}..={MAX_WINDOW_LOG})",
            header.window_log
        )));
    }

    let expected_stripes_u64 = header.target_size.div_ceil(u64::from(header.stripe_size));
    if expected_stripes_u64 > u64::from(MAX_DELTA_STRIPES) {
        return Err(DeltaError::InvalidHeader(format!(
            "expected stripe count {expected_stripes_u64} exceeds max {MAX_DELTA_STRIPES}"
        )));
    }
    let expected_stripes = u32::try_from(expected_stripes_u64).map_err(|_| {
        DeltaError::InvalidHeader(format!(
            "expected stripe count {expected_stripes_u64} overflows u32"
        ))
    })?;
    if header.stripe_count != expected_stripes {
        return Err(DeltaError::InvalidHeader(format!(
            "stripe_count {} does not match expected {expected_stripes}",
            header.stripe_count
        )));
    }
    Ok(())
}

/// Cross-platform positioned write of the entire `buf` at `offset`.
fn write_all_at_portable(file: &File, offset: u64, buf: &[u8]) -> io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::FileExt::write_all_at(file, buf, offset)
    }
    #[cfg(windows)]
    {
        let (mut buf, mut cur_offset) = (buf, offset);
        while !buf.is_empty() {
            match std::os::windows::fs::FileExt::seek_write(file, buf, cur_offset) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to write whole buffer",
                    ));
                }
                Ok(n) => {
                    buf = &buf[n..];
                    cur_offset = cur_offset.checked_add(n as u64).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidInput, "file offset overflow")
                    })?;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

fn expected_raw_len_for_stripe(stripe_index: u32, stripe_size: u32, target_size: u64) -> u32 {
    let start = u64::from(stripe_index).saturating_mul(u64::from(stripe_size));
    target_size
        .saturating_sub(start)
        .min(u64::from(stripe_size)) as u32
}

fn record_first_err(slot: &Mutex<Option<DeltaError>>, err: DeltaError) {
    let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
    if guard.is_none() {
        *guard = Some(err);
    }
}

fn zstd_err(stripe_index: u32, code: usize) -> DeltaError {
    DeltaError::Codec {
        stripe_index,
        message: get_error_name(code).to_string(),
    }
}

struct HashingWriter<W: Write> {
    inner: W,
    hasher: blake3::Hasher,
    written: u64,
}

impl<W: Write> HashingWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: blake3::Hasher::new(),
            written: 0,
        }
    }

    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        self.inner.write_all(buf)?;
        self.hasher.update(buf);
        self.written = self.written.saturating_add(buf.len() as u64);
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }

    fn finish(self) -> (String, u64) {
        let hash = self.hasher.finalize();
        (format_hex_digest(hash.as_bytes()), self.written)
    }
}

enum EncodedStripe {
    IdenticalSameOffset { raw_len: u32 },
    CopyShifted { base_offset: u64, raw_len: u32 },
    Compressed { bytes: Box<[u8]>, raw_len: u32 },
}

fn streams_equal_at(
    target_file: &File,
    target_off: u64,
    base_file: &File,
    base_off: u64,
    len: usize,
    target_buf: &mut [u8],
    base_buf: &mut [u8],
) -> io::Result<bool> {
    let mut checked = 0usize;
    while checked < len {
        let step = (len - checked).min(IDENTICAL_CHECK_CHUNK_BYTES);
        crate::platform::file_read_exact_at(
            target_file,
            &mut target_buf[..step],
            target_off + checked as u64,
        )?;
        crate::platform::file_read_exact_at(
            base_file,
            &mut base_buf[..step],
            base_off + checked as u64,
        )?;
        if target_buf[..step] != base_buf[..step] {
            return Ok(false);
        }
        checked += step;
    }
    Ok(true)
}

/// Encodes a binary delta from `base_path` to `target_path` using parallel striped Zstd prefix
/// dictionaries, writing the `SHDCBD01`/`SHDCBD02`/`SHDCBD03` container to `output_delta_path`.
pub fn encode_delta_to_file(
    base_path: &Path,
    base_digest_hex: &str,
    target_path: &Path,
    target_digest_hex: &str,
    options: &DeltaEncodeOptions,
    output_delta_path: &Path,
) -> Result<DeltaEncodeOutcome, DeltaError> {
    encode_delta_to_file_with_subtrees(
        base_path,
        base_digest_hex,
        target_path,
        target_digest_hex,
        None,
        None,
        options,
        output_delta_path,
    )
}

/// Same as `encode_delta_to_file`, optionally accepting precomputed `16 MiB` BLAKE3 subtree
/// chaining values for `base_path` and `target_path` to skip disk reads for unchanged stripes.
#[allow(clippy::too_many_arguments)]
pub fn encode_delta_to_file_with_subtrees(
    base_path: &Path,
    base_digest_hex: &str,
    target_path: &Path,
    target_digest_hex: &str,
    base_subtree_cvs: Option<&[[u8; 32]]>,
    target_subtree_cvs: Option<&[[u8; 32]]>,
    options: &DeltaEncodeOptions,
    output_delta_path: &Path,
) -> Result<DeltaEncodeOutcome, DeltaError> {
    let started = Instant::now();

    if !(MIN_STRIPE_SIZE..=MAX_STRIPE_SIZE).contains(&options.stripe_size) {
        return Err(DeltaError::InvalidOptions(format!(
            "stripe_size {} out of bounds ({MIN_STRIPE_SIZE}..={MAX_STRIPE_SIZE})",
            options.stripe_size
        )));
    }
    if options.overlap_bytes > MAX_OVERLAP_BYTES {
        return Err(DeltaError::InvalidOptions(format!(
            "overlap_bytes {} exceeds max {MAX_OVERLAP_BYTES}",
            options.overlap_bytes
        )));
    }
    if !(MIN_WINDOW_LOG..=MAX_WINDOW_LOG).contains(&options.window_log) {
        return Err(DeltaError::InvalidOptions(format!(
            "window_log {} out of bounds ({MIN_WINDOW_LOG}..={MAX_WINDOW_LOG})",
            options.window_log
        )));
    }
    if options.max_threads == 0 {
        return Err(DeltaError::InvalidOptions(
            "max_threads must be >= 1".to_string(),
        ));
    }
    if options.max_delta_bytes > MAX_DELTA_PAYLOAD_BYTES {
        return Err(DeltaError::InvalidOptions(format!(
            "max_delta_bytes {} exceeds max {MAX_DELTA_PAYLOAD_BYTES}",
            options.max_delta_bytes
        )));
    }

    let base_digest = parse_hex_digest(base_digest_hex)?;
    let target_digest = parse_hex_digest(target_digest_hex)?;

    let base_file = File::open(base_path)?;
    let target_file = File::open(target_path)?;
    let base_size = base_file.metadata()?.len();
    let target_size = target_file.metadata()?.len();

    if target_size == 0 || target_size > MAX_DELTA_TARGET_BYTES {
        return Err(DeltaError::InvalidHeader(format!(
            "target_size {target_size} out of bounds (1..={MAX_DELTA_TARGET_BYTES})"
        )));
    }
    if base_size > MAX_DELTA_TARGET_BYTES {
        return Err(DeltaError::InvalidHeader(format!(
            "base_size {base_size} exceeds max {MAX_DELTA_TARGET_BYTES}"
        )));
    }

    let stripe_count_u64 = target_size.div_ceil(u64::from(options.stripe_size));
    if stripe_count_u64 > u64::from(MAX_DELTA_STRIPES) {
        return Err(DeltaError::InvalidHeader(format!(
            "stripe_count {stripe_count_u64} exceeds max {MAX_DELTA_STRIPES}"
        )));
    }
    let stripe_count = u32::try_from(stripe_count_u64).map_err(|_| {
        DeltaError::InvalidHeader(format!("stripe_count {stripe_count_u64} overflows u32"))
    })?;

    let header = DeltaHeader {
        base_digest,
        target_digest,
        base_size,
        target_size,
        stripe_size: options.stripe_size,
        overlap_bytes: options.overlap_bytes,
        window_log: options.window_log,
        stripe_count,
    };
    validate_header(&header)?;

    let metadata_overhead =
        DELTA_HEADER_BYTES as u64 + u64::from(stripe_count) * STRIPE_ENTRY_BYTES as u64;
    if metadata_overhead > options.max_delta_bytes {
        return Ok(DeltaEncodeOutcome::AbortedBudgetExceeded);
    }

    let verified_subtrees: Option<(&[[u8; 32]], &[[u8; 32]])> =
        if u64::from(options.stripe_size) == PARALLEL_FILE_HASH_SUBTREE_BYTES
            && let (Some(b_cvs), Some(t_cvs)) = (base_subtree_cvs, target_subtree_cvs)
        {
            let expected_base_subtrees =
                base_size.div_ceil(PARALLEL_FILE_HASH_SUBTREE_BYTES) as usize;
            let expected_target_subtrees =
                target_size.div_ceil(PARALLEL_FILE_HASH_SUBTREE_BYTES) as usize;
            if b_cvs.len() >= 2
                && t_cvs.len() >= 2
                && b_cvs.len() == expected_base_subtrees
                && t_cvs.len() == expected_target_subtrees
                && merge_blake3_subtree_cvs_root(b_cvs).as_bytes() == &base_digest
                && merge_blake3_subtree_cvs_root(t_cvs).as_bytes() == &target_digest
            {
                Some((b_cvs, t_cvs))
            } else {
                None
            }
        } else {
            None
        };

    let available_parallelism = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let worker_count = options
        .max_threads
        .min(available_parallelism)
        .min(stripe_count as usize)
        .max(1);

    let next_stripe = AtomicU32::new(0);
    let cumulative_bytes = AtomicU64::new(metadata_overhead);
    let aborted = AtomicBool::new(false);
    let first_err: Mutex<Option<DeltaError>> = Mutex::new(None);
    let stripes: Vec<Mutex<Option<EncodedStripe>>> =
        (0..stripe_count).map(|_| Mutex::new(None)).collect();

    std::thread::scope(|scope| {
        for _ in 0..worker_count {
            scope.spawn(|| {
                let mut cmp_target_buf = vec![0u8; IDENTICAL_CHECK_CHUNK_BYTES];
                let mut cmp_base_buf = vec![0u8; IDENTICAL_CHECK_CHUNK_BYTES];
                let mut target_buf = Vec::<u8>::new();
                let mut ref_buf = Vec::<u8>::new();
                let mut comp_scratch = Vec::<u8>::new();

                loop {
                    if aborted.load(Ordering::Relaxed) {
                        break;
                    }
                    let idx = next_stripe.fetch_add(1, Ordering::Relaxed);
                    if idx >= stripe_count {
                        break;
                    }

                    let target_start = u64::from(idx) * u64::from(options.stripe_size);
                    let raw_len = expected_raw_len_for_stripe(idx, options.stripe_size, target_size);
                    let raw_len_usize = raw_len as usize;

                    // Step A: same-offset identical check (via verified BLAKE3 subtree CVs or
                    // L3-cache-friendly 512 KiB streaming memcmp).
                    let exact_fits_in_base = target_start
                        .checked_add(u64::from(raw_len))
                        .is_some_and(|end| end <= base_size);
                    if let Some((b_cvs, t_cvs)) = verified_subtrees {
                        let base_stripe_len = base_size
                            .saturating_sub(target_start)
                            .min(u64::from(options.stripe_size));
                        if base_stripe_len == u64::from(raw_len)
                            && b_cvs.get(idx as usize) == Some(&t_cvs[idx as usize])
                        {
                            let mut slot = stripes[idx as usize]
                                .lock()
                                .unwrap_or_else(|e| e.into_inner());
                            *slot = Some(EncodedStripe::IdenticalSameOffset { raw_len });
                            continue;
                        }
                    } else if exact_fits_in_base {
                        match streams_equal_at(
                            &target_file,
                            target_start,
                            &base_file,
                            target_start,
                            raw_len_usize,
                            &mut cmp_target_buf,
                            &mut cmp_base_buf,
                        ) {
                            Ok(true) => {
                                let mut slot = stripes[idx as usize]
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner());
                                *slot = Some(EncodedStripe::IdenticalSameOffset { raw_len });
                                continue;
                            }
                            Ok(false) => {}
                            Err(e) => {
                                record_first_err(&first_err, DeltaError::Io(e));
                                aborted.store(true, Ordering::Relaxed);
                                break;
                            }
                        }
                    }

                    // Step B: CopyShifted check when target_size != base_size.
                    if target_size != base_size {
                        let size_delta: i128 = i128::from(target_size) - i128::from(base_size);
                        let shifted_base_i128: i128 = i128::from(target_start) - size_delta;
                        if shifted_base_i128 >= 0 {
                            let shifted_base = shifted_base_i128 as u64;
                            if shifted_base != target_start
                                && shifted_base
                                    .checked_add(u64::from(raw_len))
                                    .is_some_and(|end| end <= base_size)
                            {
                                match streams_equal_at(
                                    &target_file,
                                    target_start,
                                    &base_file,
                                    shifted_base,
                                    raw_len_usize,
                                    &mut cmp_target_buf,
                                    &mut cmp_base_buf,
                                ) {
                                    Ok(true) => {
                                        let mut slot = stripes[idx as usize]
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner());
                                        *slot = Some(EncodedStripe::CopyShifted {
                                            base_offset: shifted_base,
                                            raw_len,
                                        });
                                        continue;
                                    }
                                    Ok(false) => {}
                                    Err(e) => {
                                        record_first_err(&first_err, DeltaError::Io(e));
                                        aborted.store(true, Ordering::Relaxed);
                                        break;
                                    }
                                }
                            }
                        }
                    }

                    // Step C: Zstd fallback.
                    target_buf.resize(raw_len_usize, 0);
                    if let Err(e) =
                        crate::platform::file_read_exact_at(&target_file, &mut target_buf, target_start)
                    {
                        record_first_err(&first_err, DeltaError::Io(e));
                        aborted.store(true, Ordering::Relaxed);
                        break;
                    }

                    let (ref_start, ref_end) = stripe_reference_window(
                        idx,
                        options.stripe_size,
                        options.overlap_bytes,
                        base_size,
                    );
                    let ref_len = (ref_end - ref_start) as usize;

                    ref_buf.resize(ref_len, 0);
                    if ref_len > 0
                        && let Err(e) =
                            crate::platform::file_read_exact_at(&base_file, &mut ref_buf, ref_start)
                    {
                        record_first_err(&first_err, DeltaError::Io(e));
                        aborted.store(true, Ordering::Relaxed);
                        break;
                    }

                    let comp_len_res: Result<(), DeltaError> = (|| {
                        // Fresh CCtx per changed stripe: `CCtx<'a>` borrows `&ref_buf` until drop.
                        let mut cctx = CCtx::create();
                        cctx.set_parameter(CParameter::CompressionLevel(options.compression_level))
                            .map_err(|code| zstd_err(idx, code))?;
                        cctx.set_parameter(CParameter::EnableLongDistanceMatching(true))
                            .map_err(|code| zstd_err(idx, code))?;
                        cctx.set_parameter(CParameter::WindowLog(u32::from(options.window_log)))
                            .map_err(|code| zstd_err(idx, code))?;
                        if !ref_buf.is_empty() {
                            cctx.ref_prefix(&ref_buf).map_err(|code| zstd_err(idx, code))?;
                        }
                        comp_scratch.clear();
                        let bound = compress_bound(target_buf.len());
                        if comp_scratch.capacity() < bound {
                            comp_scratch.reserve(bound);
                        }
                        cctx.compress2(&mut comp_scratch, &target_buf)
                            .map_err(|code| zstd_err(idx, code))?;
                        Ok(())
                    })();

                    if let Err(err) = comp_len_res {
                        record_first_err(&first_err, err);
                        aborted.store(true, Ordering::Relaxed);
                        break;
                    }

                    let comp_len = comp_scratch.len() as u64;
                    let prev_total = cumulative_bytes.fetch_add(comp_len, Ordering::Relaxed);
                    let new_total = prev_total.saturating_add(comp_len);
                    if new_total > options.max_delta_bytes {
                        aborted.store(true, Ordering::Relaxed);
                        break;
                    }

                    let boxed: Box<[u8]> = comp_scratch.as_slice().into();
                    let mut slot = stripes[idx as usize]
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    *slot = Some(EncodedStripe::Compressed {
                        bytes: boxed,
                        raw_len,
                    });
                }
            });
        }
    });

    if let Some(err) = first_err.into_inner().unwrap_or_else(|e| e.into_inner()) {
        return Err(err);
    }
    if aborted.load(Ordering::Relaxed) {
        return Ok(DeltaEncodeOutcome::AbortedBudgetExceeded);
    }

    let mut owned_stripes = Vec::with_capacity(stripe_count as usize);
    let mut has_shifted_copy = false;
    let mut has_identical_same_offset = false;
    let mut payload_bytes = 0u64;
    for (idx, mutex_slot) in stripes.into_iter().enumerate() {
        let entry = mutex_slot
            .into_inner()
            .unwrap_or_else(|e| e.into_inner())
            .ok_or_else(|| DeltaError::Codec {
                stripe_index: idx as u32,
                message: "missing encoded stripe output".to_string(),
            })?;
        match &entry {
            EncodedStripe::IdenticalSameOffset { .. } => has_identical_same_offset = true,
            EncodedStripe::CopyShifted { .. } => has_shifted_copy = true,
            EncodedStripe::Compressed { bytes, .. } => {
                payload_bytes = payload_bytes.saturating_add(bytes.len() as u64);
            }
        }
        owned_stripes.push(entry);
    }

    let (magic, entry_bytes) = if has_shifted_copy {
        (DELTA_MAGIC_V3, STRIPE_ENTRY_V3_BYTES)
    } else if has_identical_same_offset {
        (DELTA_MAGIC_V2, STRIPE_ENTRY_BYTES)
    } else {
        (DELTA_MAGIC, STRIPE_ENTRY_BYTES)
    };

    let final_delta_size = DELTA_HEADER_BYTES as u64
        + u64::from(stripe_count) * entry_bytes as u64
        + payload_bytes;
    if final_delta_size > options.max_delta_bytes {
        return Ok(DeltaEncodeOutcome::AbortedBudgetExceeded);
    }

    let out_file = File::create(output_delta_path)?;
    let mut writer = HashingWriter::new(BufWriter::new(out_file));

    writer.write_all(&encode_header_with_magic(&header, magic))?;
    for (idx, stripe) in owned_stripes.iter().enumerate() {
        let (comp_len, raw_len, base_offset) = match stripe {
            EncodedStripe::IdenticalSameOffset { raw_len } => {
                let target_start = u64::from(idx as u32) * u64::from(options.stripe_size);
                (0u32, *raw_len, target_start)
            }
            EncodedStripe::CopyShifted {
                base_offset,
                raw_len,
            } => (0u32, *raw_len, *base_offset),
            EncodedStripe::Compressed { bytes, raw_len } => {
                let comp_len = u32::try_from(bytes.len()).map_err(|_| DeltaError::Codec {
                    stripe_index: idx as u32,
                    message: format!("compressed stripe length {} overflows u32", bytes.len()),
                })?;
                (comp_len, *raw_len, 0u64)
            }
        };
        writer.write_all(&comp_len.to_le_bytes())?;
        writer.write_all(&raw_len.to_le_bytes())?;
        if magic == DELTA_MAGIC_V3 {
            writer.write_all(&base_offset.to_le_bytes())?;
        }
    }
    for stripe in &owned_stripes {
        if let EncodedStripe::Compressed { bytes, .. } = stripe {
            writer.write_all(bytes)?;
        }
    }
    writer.flush()?;

    let (delta_digest, delta_size) = writer.finish();
    if delta_size > options.max_delta_bytes {
        return Ok(DeltaEncodeOutcome::AbortedBudgetExceeded);
    }

    let encode_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(DeltaEncodeOutcome::Encoded(EncodedDelta {
        delta_digest,
        delta_size,
        stripe_count,
        encode_ms,
    }))
}

#[derive(Debug, Clone, Copy)]
struct DecodedStripePlan {
    delta_offset: u64,
    compressed_len: u32,
    raw_len: u32,
    target_offset: u64,
    base_offset: u64,
}

fn build_decode_work_order(stripe_plans: &[DecodedStripePlan]) -> Vec<u32> {
    let mut order: Vec<u32> = (0..stripe_plans.len() as u32).collect();
    order.sort_by_key(|&idx| {
        let p = stripe_plans[idx as usize];
        let tier: u8 = if p.compressed_len > 0 {
            0
        } else if p.base_offset != p.target_offset {
            1
        } else {
            2
        };
        (tier, std::cmp::Reverse(p.compressed_len), idx)
    });
    order
}

/// Decodes a `SHDCBD01`/`SHDCBD02`/`SHDCBD03` delta from `delta_source` against `base_path` into
/// `output_target_path` in parallel, then verifies exact target size and BLAKE3 digest.
pub fn decode_delta_to_file(
    base_path: &Path,
    expected_base_digest_hex: &str,
    expected_target_digest_hex: &str,
    expected_target_size: u64,
    delta_source: DeltaSource<'_>,
    options: &DeltaDecodeOptions,
    output_target_path: &Path,
) -> Result<(), DeltaError> {
    let base_file = File::open(base_path)?;
    decode_delta_from_file(
        &base_file,
        expected_base_digest_hex,
        expected_target_digest_hex,
        expected_target_size,
        delta_source,
        options,
        output_target_path,
    )
}

/// Same as `decode_delta_to_file`, but reads the base binary from an already-opened
/// read-only `File` handle (closing symlink/replacement TOCTOU after `O_NOFOLLOW` + `fstat`).
pub fn decode_delta_from_file(
    base_file: &std::fs::File,
    expected_base_digest_hex: &str,
    expected_target_digest_hex: &str,
    expected_target_size: u64,
    delta_source: DeltaSource<'_>,
    options: &DeltaDecodeOptions,
    output_target_path: &std::path::Path,
) -> Result<(), DeltaError> {
    if options.max_threads == 0 {
        return Err(DeltaError::InvalidOptions(
            "max_threads must be >= 1".to_string(),
        ));
    }

    let expected_base_digest = parse_hex_digest(expected_base_digest_hex)?;
    let expected_target_digest = parse_hex_digest(expected_target_digest_hex)?;

    let actual_base_size = base_file.metadata()?.len();

    let (delta_file_opt, total_len) = match delta_source {
        DeltaSource::Bytes(buf) => (None, buf.len() as u64),
        DeltaSource::File(path) => {
            let f = File::open(path)?;
            let len = f.metadata()?.len();
            (Some(f), len)
        }
    };

    if total_len < DELTA_HEADER_BYTES as u64 || total_len > MAX_DELTA_PAYLOAD_BYTES {
        return Err(DeltaError::InvalidHeader(format!(
            "delta payload size {total_len} out of bounds ({DELTA_HEADER_BYTES}..={MAX_DELTA_PAYLOAD_BYTES})"
        )));
    }

    let mut header_buf = [0u8; DELTA_HEADER_BYTES];
    match (&delta_source, &delta_file_opt) {
        (DeltaSource::Bytes(buf), _) => header_buf.copy_from_slice(&buf[..DELTA_HEADER_BYTES]),
        (DeltaSource::File(_), Some(f)) => {
            crate::platform::file_read_exact_at(f, &mut header_buf, 0)?;
        }
        (DeltaSource::File(_), None) => unreachable!(),
    }

    let (header, format_version) = decode_header_with_version(&header_buf)?;

    if header.base_digest != expected_base_digest {
        return Err(DeltaError::BaseDigestMismatch {
            expected: expected_base_digest_hex.to_string(),
            actual: format_hex_digest(&header.base_digest),
        });
    }
    if header.target_digest != expected_target_digest {
        return Err(DeltaError::TargetDigestMismatch {
            expected: expected_target_digest_hex.to_string(),
            actual: format_hex_digest(&header.target_digest),
        });
    }
    if header.target_size != expected_target_size {
        return Err(DeltaError::TargetSizeMismatch {
            expected: expected_target_size,
            actual: header.target_size,
        });
    }
    if actual_base_size != header.base_size {
        return Err(DeltaError::BaseSizeMismatch {
            expected: header.base_size,
            actual: actual_base_size,
        });
    }

    let entry_bytes = if format_version == DeltaFormatVersion::V3 {
        STRIPE_ENTRY_V3_BYTES
    } else {
        STRIPE_ENTRY_BYTES
    };
    let table_bytes = u64::from(header.stripe_count) * entry_bytes as u64;
    let table_end = DELTA_HEADER_BYTES as u64 + table_bytes;
    if table_end > total_len {
        return Err(DeltaError::InvalidHeader(format!(
            "stripe table ends at {table_end}, exceeding delta size {total_len}"
        )));
    }

    let mut table_buf = vec![0u8; table_bytes as usize];
    match (&delta_source, &delta_file_opt) {
        (DeltaSource::Bytes(buf), _) => {
            table_buf.copy_from_slice(&buf[DELTA_HEADER_BYTES..table_end as usize]);
        }
        (DeltaSource::File(_), Some(f)) => {
            crate::platform::file_read_exact_at(f, &mut table_buf, DELTA_HEADER_BYTES as u64)?;
        }
        (DeltaSource::File(_), None) => unreachable!(),
    }

    let mut stripe_plans = Vec::with_capacity(header.stripe_count as usize);
    let mut cur_delta_offset = table_end;
    let mut cur_target_offset = 0u64;

    for i in 0..header.stripe_count {
        let base = i as usize * entry_bytes;
        let compressed_len =
            u32::from_le_bytes(table_buf[base..base + 4].try_into().expect("4 bytes"));
        let raw_len =
            u32::from_le_bytes(table_buf[base + 4..base + 8].try_into().expect("4 bytes"));
        let base_offset = if format_version == DeltaFormatVersion::V3 {
            u64::from_le_bytes(table_buf[base + 8..base + 16].try_into().expect("8 bytes"))
        } else if compressed_len == 0 {
            cur_target_offset
        } else {
            0
        };

        let expected_raw_len =
            expected_raw_len_for_stripe(i, header.stripe_size, header.target_size);
        if raw_len == 0 || raw_len != expected_raw_len {
            return Err(DeltaError::InvalidHeader(format!(
                "stripe {i} raw_len {raw_len} != expected {expected_raw_len}"
            )));
        }
        if compressed_len == 0 {
            if format_version == DeltaFormatVersion::V1 {
                return Err(DeltaError::InvalidHeader(format!(
                    "stripe {i} has zero compressed_len"
                )));
            }
            if base_offset
                .checked_add(u64::from(raw_len))
                .is_none_or(|end| end > header.base_size)
            {
                return Err(DeltaError::InvalidHeader(format!(
                    "copy stripe {i} base range [{base_offset}..+{raw_len}) exceeds base_size {}",
                    header.base_size
                )));
            }
        } else if format_version == DeltaFormatVersion::V3 && base_offset != 0 {
            return Err(DeltaError::InvalidHeader(format!(
                "compressed stripe {i} has non-zero base_offset {base_offset}"
            )));
        }

        let next_delta_offset = cur_delta_offset
            .checked_add(u64::from(compressed_len))
            .ok_or_else(|| {
                DeltaError::InvalidHeader(format!("stripe {i} delta offset overflow"))
            })?;
        if next_delta_offset > total_len {
            return Err(DeltaError::InvalidHeader(format!(
                "stripe {i} ends at {next_delta_offset}, exceeding delta size {total_len}"
            )));
        }

        let next_target_offset = cur_target_offset
            .checked_add(u64::from(raw_len))
            .ok_or_else(|| {
                DeltaError::InvalidHeader(format!("stripe {i} target offset overflow"))
            })?;
        if next_target_offset > header.target_size {
            return Err(DeltaError::InvalidHeader(format!(
                "stripe {i} target offset {next_target_offset} exceeds target_size {}",
                header.target_size
            )));
        }

        stripe_plans.push(DecodedStripePlan {
            delta_offset: cur_delta_offset,
            compressed_len,
            raw_len,
            target_offset: cur_target_offset,
            base_offset,
        });
        cur_delta_offset = next_delta_offset;
        cur_target_offset = next_target_offset;
    }

    if cur_target_offset != header.target_size {
        return Err(DeltaError::InvalidHeader(format!(
            "sum of stripe raw_len {cur_target_offset} != target_size {}",
            header.target_size
        )));
    }
    if cur_delta_offset != total_len {
        return Err(DeltaError::InvalidHeader(format!(
            "delta payload size mismatch: expected {cur_delta_offset}, got {total_len}"
        )));
    }

    // Avoid passing O_TRUNC on newly created staging files: on Linux ext4 (`auto_da_alloc`),
    // opening an existing file with O_TRUNC causes `close()` to synchronously flush gigabytes
    // of dirty pages. Prefer `create_new(true)`; if already present, open without O_TRUNC and
    // shrink via `f.set_len(0)` on the opened fd only when non-empty.
    let mut out_file = match OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(output_target_path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let f = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .open(output_target_path)?;
            if f.metadata()?.len() > 0 {
                f.set_len(0)?;
            }
            f
        }
        Err(e) => return Err(DeltaError::Io(e)),
    };

    let identical_stripes = stripe_plans
        .iter()
        .filter(|p| p.compressed_len == 0 && p.base_offset == p.target_offset)
        .count();
    let shifted_copy_stripes = stripe_plans
        .iter()
        .filter(|p| p.compressed_len == 0 && p.base_offset != p.target_offset)
        .count();
    let zstd_stripes = stripe_plans.len() - identical_stripes - shifted_copy_stripes;
    // Power-of-two stripe sizes >= 1024 align every stripe boundary to a BLAKE3 Merkle subtree,
    // allowing all decode workers to compute per-stripe chaining values in a single L3-warm pass
    // instead of re-reading the entire multi-gigabyte output file afterwards.
    let can_inline_blake3 = header.stripe_size.is_power_of_two()
        && (header.stripe_size as usize) >= blake3::CHUNK_LEN;

    // On CoW filesystems (Btrfs/XFS), FICLONE clones the entire base file in ~0.1ms with zero
    // data writes; only changed stripes are written afterwards. Returns false in ~1us on ext4.
    #[cfg(target_os = "linux")]
    let ficloned = if shifted_copy_stripes == 0
        && identical_stripes > 0
        && header.target_size == header.base_size
        && header.target_size >= 64 * 1024 * 1024
    {
        try_ficlone(base_file, &out_file)
    } else {
        false
    };
    #[cfg(not(target_os = "linux"))]
    let ficloned = false;

    // On non-CoW filesystems (e.g., Linux ext4) when most stripes are identical and only a small
    // number of stripes changed (bounded <= 256 MiB in RAM), atomically rename a verified
    // disposable base binary (`nlink == 1`, or `nlink == 2` with a verified Cargo uplifted peer)
    // into `output_target_path`, run a strictly read-only Phase A pass that verifies the exact
    // full BLAKE3 target digest BEFORE writing a single byte, and then `pwrite` only the changed
    // stripes in Phase B (eliminating multi-GiB copies).
    #[cfg(target_os = "linux")]
    let (in_place_patched, in_place_meta): (bool, Option<InPlaceAcquiredMeta>) = {
        const MAX_IN_PLACE_ZSTD_STRIPES: usize = 16;
        const MAX_IN_PLACE_BUFFER_BYTES: u64 = 256 * 1024 * 1024;
        let zstd_raw_bytes: u64 = stripe_plans
            .iter()
            .filter(|p| p.compressed_len > 0)
            .map(|p| u64::from(p.raw_len))
            .sum();
        if !ficloned
            && shifted_copy_stripes == 0
            && can_inline_blake3
            && identical_stripes > 0
            && identical_stripes.saturating_mul(2) >= stripe_plans.len()
            && zstd_stripes <= MAX_IN_PLACE_ZSTD_STRIPES
            && zstd_raw_bytes <= MAX_IN_PLACE_BUFFER_BYTES
            && header.target_size >= options.in_place_min_bytes
            && !options
                .cancel
                .as_ref()
                .is_some_and(|c| c.load(Ordering::Acquire))
            && let Some(in_place_path) = options.in_place_base_path.as_deref()
            && in_place_path != output_target_path
        {
            match try_acquire_in_place_base(
                base_file,
                in_place_path,
                options.in_place_cargo_peer_path.as_deref(),
                output_target_path,
                header.base_size,
            ) {
                InPlaceAcquire::Acquired { file: rw_file, meta } => {
                    out_file = rw_file;
                    (true, Some(meta))
                }
                InPlaceAcquire::FallbackOriginalIntact => (false, None),
                InPlaceAcquire::RolledBackNeedsRecreate => {
                    out_file = OpenOptions::new()
                        .read(true)
                        .write(true)
                        .create_new(true)
                        .open(output_target_path)?;
                    (false, None)
                }
            }
        } else {
            (false, None)
        }
    };
    #[cfg(not(target_os = "linux"))]
    let in_place_patched = false;

    // RAII rollback guard: any error or early return before Phase B restores the untouched
    // in-place base without clobbering any concurrently recreated file at `in_place_path`.
    struct InPlaceRollbackGuard<'a> {
        output_target_path: &'a Path,
        in_place_path: Option<&'a Path>,
    }
    impl InPlaceRollbackGuard<'_> {
        fn disarm(&mut self) {
            self.in_place_path = None;
        }
    }
    impl Drop for InPlaceRollbackGuard<'_> {
        fn drop(&mut self) {
            if let Some(in_place_path) = self.in_place_path.take() {
                restore_untouched_in_place_base(self.output_target_path, in_place_path);
            }
        }
    }
    let mut in_place_rollback = InPlaceRollbackGuard {
        output_target_path,
        in_place_path: if in_place_patched {
            options.in_place_base_path.as_deref()
        } else {
            None
        },
    };

    let skip_identical_writes = ficloned || in_place_patched;

    if !skip_identical_writes {
        preallocate_output_file(&out_file, header.target_size)?;
    }

    let available_parallelism = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let worker_count = options
        .max_threads
        .min(available_parallelism)
        .min(header.stripe_count as usize)
        .max(1);

    let decode_started = Instant::now();
    let stripe_cvs: Vec<Mutex<[u8; 32]>> = if can_inline_blake3 {
        (0..header.stripe_count)
            .map(|_| Mutex::new([0u8; 32]))
            .collect()
    } else {
        Vec::new()
    };
    let single_stripe_root: Mutex<Option<blake3::Hash>> = Mutex::new(None);
    let pending_in_place_writes: Vec<Mutex<Option<(u64, Vec<u8>)>>> = if in_place_patched {
        (0..header.stripe_count).map(|_| Mutex::new(None)).collect()
    } else {
        Vec::new()
    };

    let work_order = build_decode_work_order(&stripe_plans);
    let work_order_ref = &work_order;
    let next_stripe = AtomicU32::new(0);
    let failed = AtomicBool::new(false);
    let first_err: Mutex<Option<DeltaError>> = Mutex::new(None);
    let plans_ref = &stripe_plans;
    let delta_bytes_opt = match delta_source {
        DeltaSource::Bytes(buf) => Some(buf),
        DeltaSource::File(_) => None,
    };
    let delta_file_ref = delta_file_opt.as_ref();

    std::thread::scope(|scope| {
        for _ in 0..worker_count {
            scope.spawn(|| {
                use blake3::hazmat::HasherExt as _;
                let mut comp_buf = Vec::<u8>::new();
                let mut ref_buf = Vec::<u8>::new();
                let mut raw_buf = Vec::<u8>::new();
                let mut io_chunk_buf = Vec::<u8>::new();

                loop {
                    if failed.load(Ordering::Relaxed) {
                        break;
                    }
                    if options
                        .cancel
                        .as_ref()
                        .is_some_and(|c| c.load(Ordering::Acquire))
                    {
                        record_first_err(
                            &first_err,
                            DeltaError::Io(io::Error::new(
                                io::ErrorKind::Interrupted,
                                "binary delta decode cancelled",
                            )),
                        );
                        failed.store(true, Ordering::Relaxed);
                        break;
                    }
                    let pos = next_stripe.fetch_add(1, Ordering::Relaxed) as usize;
                    if pos >= work_order_ref.len() {
                        break;
                    }
                    let idx = work_order_ref[pos];

                    let plan = plans_ref[idx as usize];
                    if plan.compressed_len == 0 {
                        let is_same_offset = plan.base_offset == plan.target_offset;
                        let skip_write = skip_identical_writes && is_same_offset;
                        if can_inline_blake3 {
                            // Single-pass L3-warm read + BLAKE3 subtree hash (+ pwrite unless
                            // FICLONE/in-place already preserved identical same-offset bytes).
                            let raw_len = plan.raw_len as usize;
                            let chunk_cap = raw_len.min(IDENTICAL_COPY_HASH_CHUNK_BYTES);
                            if io_chunk_buf.len() < chunk_cap {
                                io_chunk_buf.resize(chunk_cap, 0);
                            }
                            let mut stripe_hasher = blake3::Hasher::new();
                            if header.stripe_count > 1 && plan.target_offset > 0 {
                                stripe_hasher.set_input_offset(plan.target_offset);
                            }
                            let read_src = if skip_write {
                                &out_file
                            } else {
                                base_file
                            };
                            let mut done = 0usize;
                            while done < raw_len {
                                let step = (raw_len - done).min(chunk_cap);
                                let src_off = plan.base_offset + done as u64;
                                let dst_off = plan.target_offset + done as u64;
                                if let Err(e) = crate::platform::file_read_exact_at(
                                    read_src,
                                    &mut io_chunk_buf[..step],
                                    src_off,
                                ) {
                                    record_first_err(&first_err, DeltaError::Io(e));
                                    failed.store(true, Ordering::Relaxed);
                                    break;
                                }
                                stripe_hasher.update(&io_chunk_buf[..step]);
                                if !skip_write
                                    && let Err(e) = write_all_at_portable(
                                        &out_file,
                                        dst_off,
                                        &io_chunk_buf[..step],
                                    )
                                {
                                    record_first_err(&first_err, DeltaError::Io(e));
                                    failed.store(true, Ordering::Relaxed);
                                    break;
                                }
                                done += step;
                            }
                            if failed.load(Ordering::Relaxed) {
                                break;
                            }
                            if header.stripe_count == 1 {
                                *single_stripe_root.lock().unwrap_or_else(|p| p.into_inner()) =
                                    Some(stripe_hasher.finalize());
                            } else {
                                *stripe_cvs[idx as usize]
                                    .lock()
                                    .unwrap_or_else(|p| p.into_inner()) =
                                    stripe_hasher.finalize_non_root();
                            }
                            continue;
                        }

                        if ficloned && is_same_offset {
                            continue;
                        }

                        // Fallback for non-power-of-two stripe sizes: copy in kernel or userspace,
                        // verified by the full-file post-pass below.
                        #[cfg(target_os = "linux")]
                        let copied_in_kernel = copy_file_range_exact(
                            base_file,
                            plan.base_offset,
                            &out_file,
                            plan.target_offset,
                            plan.raw_len as usize,
                        );
                        #[cfg(not(target_os = "linux"))]
                        let copied_in_kernel = Ok(false);

                        match copied_in_kernel {
                            Ok(true) => continue,
                            Ok(false) => {}
                            Err(e) => {
                                record_first_err(&first_err, DeltaError::Io(e));
                                failed.store(true, Ordering::Relaxed);
                                break;
                            }
                        }

                        raw_buf.resize(plan.raw_len as usize, 0);
                        if let Err(e) = crate::platform::file_read_exact_at(
                            base_file,
                            &mut raw_buf,
                            plan.base_offset,
                        ) {
                            record_first_err(&first_err, DeltaError::Io(e));
                            failed.store(true, Ordering::Relaxed);
                            break;
                        }
                        if let Err(e) = write_all_at_portable(&out_file, plan.target_offset, &raw_buf)
                        {
                            record_first_err(&first_err, DeltaError::Io(e));
                            failed.store(true, Ordering::Relaxed);
                            break;
                        }
                        continue;
                    }
                    let comp_slice: &[u8] = if let Some(all_bytes) = delta_bytes_opt {
                        let start = plan.delta_offset as usize;
                        let end = start + plan.compressed_len as usize;
                        &all_bytes[start..end]
                    } else if let Some(f) = delta_file_ref {
                        comp_buf.resize(plan.compressed_len as usize, 0);
                        if let Err(e) = crate::platform::file_read_exact_at(
                            f,
                            &mut comp_buf,
                            plan.delta_offset,
                        ) {
                            record_first_err(&first_err, DeltaError::Io(e));
                            failed.store(true, Ordering::Relaxed);
                            break;
                        }
                        &comp_buf
                    } else {
                        unreachable!()
                    };

                    let (ref_start, ref_end) = stripe_reference_window(
                        idx,
                        header.stripe_size,
                        header.overlap_bytes,
                        header.base_size,
                    );
                    let ref_len = (ref_end - ref_start) as usize;
                    ref_buf.resize(ref_len, 0);
                    if ref_len > 0
                        && let Err(e) =
                            crate::platform::file_read_exact_at(base_file, &mut ref_buf, ref_start)
                    {
                        record_first_err(&first_err, DeltaError::Io(e));
                        failed.store(true, Ordering::Relaxed);
                        break;
                    }

                    let decomp_res: Result<(), DeltaError> = (|| {
                        // Fresh DCtx per iteration: `DCtx<'a>` borrows `&ref_buf` until drop, so it
                        // must be dropped before `ref_buf.resize(...)` on the next stripe.
                        let mut dctx = DCtx::create();
                        dctx.set_parameter(DParameter::WindowLogMax(u32::from(header.window_log)))
                            .map_err(|code| zstd_err(idx, code))?;
                        if !ref_buf.is_empty() {
                            dctx.ref_prefix(&ref_buf).map_err(|code| zstd_err(idx, code))?;
                        }
                        raw_buf.clear();
                        let needed = plan.raw_len as usize;
                        if raw_buf.capacity() < needed {
                            raw_buf.reserve(needed);
                        }
                        dctx.decompress(&mut raw_buf, comp_slice)
                            .map_err(|code| zstd_err(idx, code))?;
                        if raw_buf.len() != needed {
                            return Err(DeltaError::Codec {
                                stripe_index: idx,
                                message: format!(
                                    "decompressed stripe length {} != expected {}",
                                    raw_buf.len(),
                                    plan.raw_len
                                ),
                            });
                        }
                        Ok(())
                    })();

                    if let Err(err) = decomp_res {
                        record_first_err(&first_err, err);
                        failed.store(true, Ordering::Relaxed);
                        break;
                    }

                    if can_inline_blake3 {
                        let mut stripe_hasher = blake3::Hasher::new();
                        if header.stripe_count > 1 && plan.target_offset > 0 {
                            stripe_hasher.set_input_offset(plan.target_offset);
                        }
                        stripe_hasher.update(&raw_buf);
                        if header.stripe_count == 1 {
                            *single_stripe_root.lock().unwrap_or_else(|p| p.into_inner()) =
                                Some(stripe_hasher.finalize());
                        } else {
                            *stripe_cvs[idx as usize]
                                .lock()
                                .unwrap_or_else(|p| p.into_inner()) =
                                stripe_hasher.finalize_non_root();
                        }
                    }

                    if in_place_patched {
                        // Phase A is strictly read-only on `out_file` (unmodified base): buffer
                        // the decoded stripe until after all threads finish reading AND the full
                        // BLAKE3 target digest is verified.
                        let owned = std::mem::take(&mut raw_buf);
                        *pending_in_place_writes[idx as usize]
                            .lock()
                            .unwrap_or_else(|p| p.into_inner()) = Some((plan.target_offset, owned));
                    } else if let Err(e) =
                        write_all_at_portable(&out_file, plan.target_offset, &raw_buf)
                    {
                        record_first_err(&first_err, DeltaError::Io(e));
                        failed.store(true, Ordering::Relaxed);
                        break;
                    }
                }
            });
        }
    });

    if let Some(err) = first_err.into_inner().unwrap_or_else(|e| e.into_inner()) {
        return Err(err);
    }

    let stripes_ms = decode_started.elapsed().as_millis() as u64;
    let verify_started = Instant::now();

    let actual_digest_hash = if can_inline_blake3 {
        if !in_place_patched {
            out_file.flush()?;
            let actual_len = out_file.metadata()?.len();
            if actual_len != expected_target_size {
                return Err(DeltaError::TargetSizeMismatch {
                    expected: expected_target_size,
                    actual: actual_len,
                });
            }
        }
        if header.stripe_count == 1 {
            single_stripe_root
                .into_inner()
                .unwrap_or_else(|e| e.into_inner())
                .ok_or_else(|| DeltaError::Codec {
                    stripe_index: 0,
                    message: "missing single-stripe BLAKE3 hash".to_string(),
                })?
        } else {
            let cvs: Vec<[u8; 32]> = stripe_cvs
                .into_iter()
                .map(|m| m.into_inner().unwrap_or_else(|e| e.into_inner()))
                .collect();
            merge_blake3_subtree_cvs_root(&cvs)
        }
    } else {
        out_file.flush()?;
        out_file.seek(SeekFrom::Start(0))?;
        let mut hasher = blake3::Hasher::new();
        let mut chunk = vec![0u8; VERIFY_HASH_CHUNK_BYTES];
        let mut total_hashed = 0u64;
        loop {
            let mut filled = 0usize;
            while filled < chunk.len() {
                match out_file.read(&mut chunk[filled..]) {
                    Ok(0) => break,
                    Ok(n) => filled += n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(DeltaError::Io(e)),
                }
            }
            if filled == 0 {
                break;
            }
            hasher.update_rayon(&chunk[..filled]);
            total_hashed = total_hashed.saturating_add(filled as u64);
        }
        if total_hashed != expected_target_size {
            return Err(DeltaError::TargetSizeMismatch {
                expected: expected_target_size,
                actual: total_hashed,
            });
        }
        hasher.finalize()
    };

    if actual_digest_hash.as_bytes() != &expected_target_digest {
        return Err(DeltaError::TargetDigestMismatch {
            expected: expected_target_digest_hex.to_string(),
            actual: format_hex_digest(actual_digest_hash.as_bytes()),
        });
    }

    if options
        .cancel
        .as_ref()
        .is_some_and(|c| c.load(Ordering::Acquire))
    {
        return Err(DeltaError::Io(io::Error::new(
            io::ErrorKind::Interrupted,
            "binary delta decode cancelled",
        )));
    }

    #[cfg(target_os = "linux")]
    if let Some(meta) = in_place_meta {
        use std::os::unix::fs::MetadataExt;
        let expected_dev = meta.expected_dev;
        let expected_ino = meta.expected_ino;
        let base_mtime = meta.base_mtime;
        let base_mtime_nsec = meta.base_mtime_nsec;
        let verify_fstat_and_lstat = |expected_nlink: u64| -> bool {
            match (
                out_file.metadata(),
                std::fs::symlink_metadata(output_target_path),
            ) {
                (Ok(fm), Ok(om)) => {
                    fm.nlink() == expected_nlink
                        && fm.dev() == expected_dev
                        && fm.ino() == expected_ino
                        && fm.len() == header.base_size
                        && fm.mtime() == base_mtime
                        && fm.mtime_nsec() == base_mtime_nsec
                        && om.is_file()
                        && om.dev() == expected_dev
                        && om.ino() == expected_ino
                }
                _ => false,
            }
        };
        // Final ownership gate right before Phase B writes:
        // - If acquired with a Cargo uplifted hardlink peer (`nlink == 2`), verify both paths
        //   still reference the exact `(dev, ino)` with `nlink == 2` and unchanged size/mtime,
        //   unlink the uplifted peer (note: POSIX lacks an atomic `unlink_if_inode`, so under
        //   normal Cargo builds this relies on Cargo's target lock and the cancellation check
        //   above), and re-verify `fstat` + `lstat(output_target_path)` with `nlink == 1`.
        // - If acquired as `nlink == 1`, re-verify `fstat` + `lstat(output_target_path)` with
        //   `nlink == 1` and unchanged size/mtime before writing a single byte.
        if let Some(peer_path) = meta.peer_to_unlink {
            let peer_ok = std::fs::symlink_metadata(&peer_path).is_ok_and(|pm| {
                pm.is_file() && pm.dev() == expected_dev && pm.ino() == expected_ino
            });
            if !peer_ok || !verify_fstat_and_lstat(2) {
                return Err(DeltaError::Io(io::Error::other(
                    "in-place delta base hardlink peer changed before Phase B",
                )));
            }
            std::fs::remove_file(&peer_path)?;
            if !verify_fstat_and_lstat(1) {
                if std::fs::symlink_metadata(output_target_path).is_ok_and(|om| {
                    om.is_file() && om.dev() == expected_dev && om.ino() == expected_ino
                }) {
                    let _ = std::fs::hard_link(output_target_path, &peer_path);
                }
                return Err(DeltaError::Io(io::Error::other(
                    "in-place delta base gained external hardlink before Phase B",
                )));
            }
        } else if !verify_fstat_and_lstat(1) {
            return Err(DeltaError::Io(io::Error::other(
                "in-place delta base changed or gained external hardlink during Phase A",
            )));
        }
    }

    in_place_rollback.disarm();

    if in_place_patched {
        // Phase B: BLAKE3 target digest is already verified. Resize if needed and pwrite ONLY
        // the buffered changed stripes into `out_file`.
        let mut mutated = false;
        if expected_target_size > header.base_size {
            preallocate_output_file(&out_file, expected_target_size)?;
            mutated = true;
        } else if expected_target_size < header.base_size {
            out_file.set_len(expected_target_size)?;
            mutated = true;
        }
        for slot in pending_in_place_writes {
            if let Some((off, buf)) = slot.into_inner().unwrap_or_else(|e| e.into_inner()) {
                write_all_at_portable(&out_file, off, &buf)?;
                mutated = true;
            }
        }
        if !mutated {
            let _ = out_file.set_modified(std::time::SystemTime::now());
        }
        out_file.flush()?;
        let actual_len = out_file.metadata()?.len();
        if actual_len != expected_target_size {
            return Err(DeltaError::TargetSizeMismatch {
                expected: expected_target_size,
                actual: actual_len,
            });
        }
    }

    if expected_target_size >= 64 * 1024 * 1024 {
        tracing::debug!(
            target_size = expected_target_size,
            worker_count,
            identical_stripes,
            shifted_copy_stripes,
            zstd_stripes,
            ficloned,
            in_place_patched,
            can_inline_blake3,
            stripes_ms,
            verify_ms = verify_started.elapsed().as_millis() as u64,
            "binary_delta decode_delta_from_file timing"
        );
    }

    Ok(())
}

fn preallocate_output_file(out_file: &File, target_size: u64) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    if target_size > 0 && target_size <= libc::off_t::MAX as u64 {
        use std::os::unix::io::AsRawFd;
        loop {
            let rc = unsafe { libc::fallocate(out_file.as_raw_fd(), 0, 0, target_size as libc::off_t) };
            if rc == 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if matches!(
                err.raw_os_error(),
                Some(libc::EOPNOTSUPP | libc::ENOSYS | libc::EINVAL)
            ) {
                break;
            }
            return Err(err);
        }
    }
    out_file.set_len(target_size)
}

#[cfg(target_os = "linux")]
fn try_ficlone(src: &File, dst: &File) -> bool {
    use std::os::unix::io::AsRawFd;
    let rc = unsafe { libc::ioctl(dst.as_raw_fd(), libc::FICLONE as _, src.as_raw_fd()) };
    rc == 0
}

fn restore_untouched_in_place_base(output_target_path: &Path, in_place_path: &Path) {
    // Non-clobbering restore: `hard_link` fails with EEXIST if another process recreated
    // `in_place_path`, avoiding overwriting it while still removing `output_target_path` so
    // any fallback `create_new` open succeeds cleanly.
    match std::fs::hard_link(output_target_path, in_place_path) {
        Ok(()) => {
            let _ = std::fs::remove_file(output_target_path);
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let _ = std::fs::remove_file(output_target_path);
        }
        Err(_) => {
            #[cfg(target_os = "linux")]
            {
                use std::ffi::CString;
                use std::os::unix::ffi::OsStrExt;
                if let (Ok(src_c), Ok(dst_c)) = (
                    CString::new(output_target_path.as_os_str().as_bytes()),
                    CString::new(in_place_path.as_os_str().as_bytes()),
                ) {
                    let rc = unsafe {
                        libc::syscall(
                            libc::SYS_renameat2,
                            libc::AT_FDCWD,
                            src_c.as_ptr(),
                            libc::AT_FDCWD,
                            dst_c.as_ptr(),
                            libc::RENAME_NOREPLACE,
                        )
                    };
                    if rc != 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EEXIST) {
                        let _ = std::fs::remove_file(output_target_path);
                    }
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
struct InPlaceAcquiredMeta {
    peer_to_unlink: Option<PathBuf>,
    expected_dev: u64,
    expected_ino: u64,
    base_mtime: i64,
    base_mtime_nsec: i64,
}

#[cfg(target_os = "linux")]
enum InPlaceAcquire {
    Acquired {
        file: File,
        meta: InPlaceAcquiredMeta,
    },
    FallbackOriginalIntact,
    RolledBackNeedsRecreate,
}

#[cfg(target_os = "linux")]
fn try_acquire_in_place_base(
    base_file: &File,
    in_place_path: &Path,
    cargo_peer_path: Option<&Path>,
    output_target_path: &Path,
    expected_base_size: u64,
) -> InPlaceAcquire {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let Ok(base_meta) = base_file.metadata() else {
        return InPlaceAcquire::FallbackOriginalIntact;
    };
    let my_uid = unsafe { libc::geteuid() };
    if !base_meta.is_file()
        || base_meta.len() != expected_base_size
        || base_meta.uid() != my_uid
    {
        return InPlaceAcquire::FallbackOriginalIntact;
    }

    let (expected_nlink, verified_peer): (u64, Option<&Path>) = match base_meta.nlink() {
        1 => (1, None),
        2 => {
            let Some(peer) = cargo_peer_path else {
                return InPlaceAcquire::FallbackOriginalIntact;
            };
            if peer == in_place_path || peer == output_target_path {
                return InPlaceAcquire::FallbackOriginalIntact;
            }
            let Ok(peer_meta) = std::fs::symlink_metadata(peer) else {
                return InPlaceAcquire::FallbackOriginalIntact;
            };
            if !peer_meta.is_file()
                || peer_meta.dev() != base_meta.dev()
                || peer_meta.ino() != base_meta.ino()
                || peer_meta.uid() != my_uid
            {
                return InPlaceAcquire::FallbackOriginalIntact;
            }
            (2, Some(peer))
        }
        _ => return InPlaceAcquire::FallbackOriginalIntact,
    };

    let Ok(rw_file) = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(in_place_path)
    else {
        return InPlaceAcquire::FallbackOriginalIntact;
    };
    let Ok(rw_meta) = rw_file.metadata() else {
        return InPlaceAcquire::FallbackOriginalIntact;
    };
    if !rw_meta.is_file()
        || rw_meta.dev() != base_meta.dev()
        || rw_meta.ino() != base_meta.ino()
        || rw_meta.len() != expected_base_size
        || rw_meta.mtime() != base_meta.mtime()
        || rw_meta.mtime_nsec() != base_meta.mtime_nsec()
        || rw_meta.nlink() != expected_nlink
        || rw_meta.uid() != my_uid
    {
        return InPlaceAcquire::FallbackOriginalIntact;
    }

    // Atomically move `in_place_path` to the private `output_target_path` (replacing the empty
    // staging file on the same filesystem; fails with EXDEV across filesystems without mutating
    // `in_place_path`).
    if std::fs::rename(in_place_path, output_target_path).is_err() {
        return InPlaceAcquire::FallbackOriginalIntact;
    }

    // Re-verify after rename that `output_target_path` itself (via lstat) is a regular file
    // pointing to `rw_file`'s exact `(dev, ino)` AND (when `nlink == 2`) that `verified_peer`
    // also points to `(dev, ino)`, AND that `rw_file` still has `nlink == expected_nlink` and
    // identical size/mtime. Proving this mathematically guarantees no external hardlink exists.
    let peer_still_ok = match verified_peer {
        None => true,
        Some(peer) => std::fs::symlink_metadata(peer).is_ok_and(|pm| {
            pm.is_file() && pm.dev() == rw_meta.dev() && pm.ino() == rw_meta.ino()
        }),
    };
    match (rw_file.metadata(), std::fs::symlink_metadata(output_target_path)) {
        (Ok(after_meta), Ok(out_meta))
            if peer_still_ok
                && out_meta.is_file()
                && out_meta.dev() == rw_meta.dev()
                && out_meta.ino() == rw_meta.ino()
                && after_meta.nlink() == expected_nlink
                && after_meta.len() == expected_base_size
                && after_meta.mtime() == base_meta.mtime()
                && after_meta.mtime_nsec() == base_meta.mtime_nsec() =>
        {
            InPlaceAcquire::Acquired {
                file: rw_file,
                meta: InPlaceAcquiredMeta {
                    peer_to_unlink: verified_peer.map(Path::to_path_buf),
                    expected_dev: rw_meta.dev(),
                    expected_ino: rw_meta.ino(),
                    base_mtime: base_meta.mtime(),
                    base_mtime_nsec: base_meta.mtime_nsec(),
                },
            }
        }
        _ => {
            restore_untouched_in_place_base(output_target_path, in_place_path);
            InPlaceAcquire::RolledBackNeedsRecreate
        }
    }
}

#[cfg(target_os = "linux")]
fn copy_file_range_exact(
    src: &File,
    src_off: u64,
    dst: &File,
    dst_off: u64,
    len: usize,
) -> io::Result<bool> {
    use std::os::unix::io::AsRawFd;
    let src_fd = src.as_raw_fd();
    let dst_fd = dst.as_raw_fd();
    let mut in_off = src_off as libc::off64_t;
    let mut out_off = dst_off as libc::off64_t;
    let mut remaining = len;
    while remaining > 0 {
        let n = unsafe {
            libc::copy_file_range(src_fd, &mut in_off, dst_fd, &mut out_off, remaining, 0)
        };
        if n > 0 {
            remaining -= n as usize;
        } else if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "copy_file_range hit unexpected EOF",
            ));
        } else {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if matches!(
                err.raw_os_error(),
                Some(libc::EXDEV | libc::ENOSYS | libc::EOPNOTSUPP | libc::EINVAL)
            ) && remaining == len
            {
                return Ok(false);
            }
            return Err(err);
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    fn hash_bytes(data: &[u8]) -> String {
        format_hex_digest(blake3::hash(data).as_bytes())
    }

    fn make_deterministic_bytes(len: usize, seed: u64) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        let mut state = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        while out.len() < len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            out.extend_from_slice(&state.to_le_bytes());
        }
        out.truncate(len);
        out
    }

    #[test]
    fn header_roundtrip_and_bounds_validation() {
        let valid = DeltaHeader {
            base_digest: [0x11; 32],
            target_digest: [0x22; 32],
            base_size: 3 * 1024 * 1024 + 123,
            target_size: 4 * 1024 * 1024 + 456,
            stripe_size: MIN_STRIPE_SIZE,
            overlap_bytes: 256 * 1024,
            window_log: DEFAULT_WINDOW_LOG,
            stripe_count: 5,
        };
        let encoded = encode_header(&valid);
        assert_eq!(encoded.len(), DELTA_HEADER_BYTES);
        let decoded = decode_header(&encoded).expect("valid header should decode");
        assert_eq!(decoded, valid);

        // Short header
        assert!(matches!(
            decode_header(&encoded[..DELTA_HEADER_BYTES - 1]),
            Err(DeltaError::InvalidHeader(_))
        ));

        // Bad magic
        let mut bad_magic = encoded;
        bad_magic[0] = b'X';
        assert!(matches!(
            decode_header(&bad_magic),
            Err(DeltaError::InvalidHeader(_))
        ));

        // Non-zero reserved bytes
        for offset in 97..100 {
            let mut bad_reserved = encoded;
            bad_reserved[offset] = 1;
            assert!(matches!(
                decode_header(&bad_reserved),
                Err(DeltaError::InvalidHeader(_))
            ));
        }

        // target_size == 0
        let mut h = valid.clone();
        h.target_size = 0;
        assert!(matches!(
            decode_header(&encode_header(&h)),
            Err(DeltaError::InvalidHeader(_))
        ));

        // target_size > MAX_DELTA_TARGET_BYTES
        let mut h = valid.clone();
        h.target_size = MAX_DELTA_TARGET_BYTES + 1;
        assert!(matches!(
            decode_header(&encode_header(&h)),
            Err(DeltaError::InvalidHeader(_))
        ));

        // window_log < 20 or > 27
        for bad_wlog in [MIN_WINDOW_LOG - 1, MAX_WINDOW_LOG + 1] {
            let mut h = valid.clone();
            h.window_log = bad_wlog;
            assert!(matches!(
                decode_header(&encode_header(&h)),
                Err(DeltaError::InvalidHeader(_))
            ));
        }

        // stripe_size < 1 MiB or > 128 MiB
        for bad_stripe in [MIN_STRIPE_SIZE - 1, MAX_STRIPE_SIZE + 1] {
            let mut h = valid.clone();
            h.stripe_size = bad_stripe;
            assert!(matches!(
                decode_header(&encode_header(&h)),
                Err(DeltaError::InvalidHeader(_))
            ));
        }

        // overlap_bytes > 64 MiB
        let mut h = valid.clone();
        h.overlap_bytes = MAX_OVERLAP_BYTES + 1;
        assert!(matches!(
            decode_header(&encode_header(&h)),
            Err(DeltaError::InvalidHeader(_))
        ));

        // mismatched stripe_count
        let mut h = valid.clone();
        h.stripe_count = 4;
        assert!(matches!(
            decode_header(&encode_header(&h)),
            Err(DeltaError::InvalidHeader(_))
        ));
    }

    #[test]
    fn encode_decode_identical_multistripe_in_place_and_shifted() {
        let tmp = TempDir::new().unwrap();
        let base_len = 3 * 1024 * 1024 + 512 * 1024; // 3.5 MiB
        let base_bytes = make_deterministic_bytes(base_len, 42);
        let base_digest = hash_bytes(&base_bytes);
        let base_path = tmp.path().join("base.bin");
        fs::write(&base_path, &base_bytes).unwrap();

        let opts = DeltaEncodeOptions {
            stripe_size: MIN_STRIPE_SIZE, // 1 MiB -> 4 stripes
            overlap_bytes: 256 * 1024,    // 256 KiB
            window_log: DEFAULT_WINDOW_LOG,
            compression_level: DEFAULT_COMPRESSION_LEVEL,
            max_threads: 4,
            max_delta_bytes: MAX_DELTA_PAYLOAD_BYTES,
        };
        let dec_opts = DeltaDecodeOptions {
            max_threads: 4,
            ..Default::default()
        };

        // (a) Identical files
        {
            let target_path = tmp.path().join("target_identical.bin");
            let delta_path = tmp.path().join("delta_identical.shdcbd");
            let out_bytes_path = tmp.path().join("out_identical_bytes.bin");
            let out_file_path = tmp.path().join("out_identical_file.bin");
            fs::write(&target_path, &base_bytes).unwrap();

            let outcome = encode_delta_to_file(
                &base_path,
                &base_digest,
                &target_path,
                &base_digest,
                &opts,
                &delta_path,
            )
            .unwrap();
            let encoded = match outcome {
                DeltaEncodeOutcome::Encoded(e) => e,
                DeltaEncodeOutcome::AbortedBudgetExceeded => panic!("unexpected abort"),
            };
            assert_eq!(encoded.stripe_count, 4);
            assert!(
                encoded.delta_size < (base_len as u64) / 20,
                "expected tiny identical delta, got {}",
                encoded.delta_size
            );

            let delta_bytes = fs::read(&delta_path).unwrap();
            assert_eq!(hash_bytes(&delta_bytes), encoded.delta_digest);
            assert_eq!(delta_bytes.len() as u64, encoded.delta_size);

            decode_delta_to_file(
                &base_path,
                &base_digest,
                &base_digest,
                base_len as u64,
                DeltaSource::Bytes(&delta_bytes),
                &dec_opts,
                &out_bytes_path,
            )
            .unwrap();
            assert_eq!(fs::read(&out_bytes_path).unwrap(), base_bytes);

            decode_delta_to_file(
                &base_path,
                &base_digest,
                &base_digest,
                base_len as u64,
                DeltaSource::File(&delta_path),
                &dec_opts,
                &out_file_path,
            )
            .unwrap();
            assert_eq!(fs::read(&out_file_path).unwrap(), base_bytes);
        }

        // (b) 16-byte in-place edit
        {
            let mut target_bytes = base_bytes.clone();
            let edit_off = 1_500_000;
            target_bytes[edit_off..edit_off + 16].copy_from_slice(b"SHARDC_EDIT_0016");
            let target_digest = hash_bytes(&target_bytes);

            let target_path = tmp.path().join("target_inplace.bin");
            let delta_path = tmp.path().join("delta_inplace.shdcbd");
            let out_bytes_path = tmp.path().join("out_inplace_bytes.bin");
            let out_file_path = tmp.path().join("out_inplace_file.bin");
            fs::write(&target_path, &target_bytes).unwrap();

            let encoded = match encode_delta_to_file(
                &base_path,
                &base_digest,
                &target_path,
                &target_digest,
                &opts,
                &delta_path,
            )
            .unwrap()
            {
                DeltaEncodeOutcome::Encoded(e) => e,
                DeltaEncodeOutcome::AbortedBudgetExceeded => panic!("unexpected abort"),
            };
            assert!(
                encoded.delta_size < (target_bytes.len() as u64) / 20,
                "expected small in-place delta, got {}",
                encoded.delta_size
            );

            let delta_bytes = fs::read(&delta_path).unwrap();
            decode_delta_to_file(
                &base_path,
                &base_digest,
                &target_digest,
                target_bytes.len() as u64,
                DeltaSource::Bytes(&delta_bytes),
                &dec_opts,
                &out_bytes_path,
            )
            .unwrap();
            assert_eq!(fs::read(&out_bytes_path).unwrap(), target_bytes);

            decode_delta_to_file(
                &base_path,
                &base_digest,
                &target_digest,
                target_bytes.len() as u64,
                DeltaSource::File(&delta_path),
                &dec_opts,
                &out_file_path,
            )
            .unwrap();
            assert_eq!(fs::read(&out_file_path).unwrap(), target_bytes);
        }

        // (c) +8 KiB insertion at offset 100 KiB shifting all subsequent stripes
        {
            let insert_off = 100 * 1024;
            let insert_bytes = make_deterministic_bytes(8 * 1024, 999);
            let mut target_bytes = Vec::with_capacity(base_bytes.len() + insert_bytes.len());
            target_bytes.extend_from_slice(&base_bytes[..insert_off]);
            target_bytes.extend_from_slice(&insert_bytes);
            target_bytes.extend_from_slice(&base_bytes[insert_off..]);
            let target_digest = hash_bytes(&target_bytes);

            let target_path = tmp.path().join("target_shifted.bin");
            let delta_path = tmp.path().join("delta_shifted.shdcbd");
            let out_bytes_path = tmp.path().join("out_shifted_bytes.bin");
            let out_file_path = tmp.path().join("out_shifted_file.bin");
            fs::write(&target_path, &target_bytes).unwrap();

            let encoded = match encode_delta_to_file(
                &base_path,
                &base_digest,
                &target_path,
                &target_digest,
                &opts,
                &delta_path,
            )
            .unwrap()
            {
                DeltaEncodeOutcome::Encoded(e) => e,
                DeltaEncodeOutcome::AbortedBudgetExceeded => panic!("unexpected abort"),
            };
            assert!(
                encoded.delta_size < (target_bytes.len() as u64) / 10,
                "expected small shifted delta, got {}",
                encoded.delta_size
            );

            let delta_bytes = fs::read(&delta_path).unwrap();
            decode_delta_to_file(
                &base_path,
                &base_digest,
                &target_digest,
                target_bytes.len() as u64,
                DeltaSource::Bytes(&delta_bytes),
                &dec_opts,
                &out_bytes_path,
            )
            .unwrap();
            assert_eq!(fs::read(&out_bytes_path).unwrap(), target_bytes);

            decode_delta_to_file(
                &base_path,
                &base_digest,
                &target_digest,
                target_bytes.len() as u64,
                DeltaSource::File(&delta_path),
                &dec_opts,
                &out_file_path,
            )
            .unwrap();
            assert_eq!(fs::read(&out_file_path).unwrap(), target_bytes);
        }
    }

    #[test]
    fn encode_decode_target_larger_and_smaller_than_base() {
        let tmp = TempDir::new().unwrap();
        let opts = DeltaEncodeOptions {
            stripe_size: MIN_STRIPE_SIZE,
            overlap_bytes: 256 * 1024,
            window_log: DEFAULT_WINDOW_LOG,
            compression_level: DEFAULT_COMPRESSION_LEVEL,
            max_threads: 4,
            max_delta_bytes: MAX_DELTA_PAYLOAD_BYTES,
        };
        let dec_opts = DeltaDecodeOptions {
            max_threads: 4,
            ..Default::default()
        };

        // Growing > 2 stripes past base (tail stripes have ref_start == ref_end == base_size)
        let small_base = make_deterministic_bytes(1_200_000, 7);
        let small_base_digest = hash_bytes(&small_base);
        let small_base_path = tmp.path().join("small_base.bin");
        fs::write(&small_base_path, &small_base).unwrap();

        let mut larger_target = small_base.clone();
        larger_target.extend_from_slice(&make_deterministic_bytes(3_000_000, 8));
        let larger_digest = hash_bytes(&larger_target);
        let larger_path = tmp.path().join("larger_target.bin");
        fs::write(&larger_path, &larger_target).unwrap();

        let delta_grow = tmp.path().join("grow.shdcbd");
        let out_grow = tmp.path().join("out_grow.bin");
        let encoded = match encode_delta_to_file(
            &small_base_path,
            &small_base_digest,
            &larger_path,
            &larger_digest,
            &opts,
            &delta_grow,
        )
        .unwrap()
        {
            DeltaEncodeOutcome::Encoded(e) => e,
            DeltaEncodeOutcome::AbortedBudgetExceeded => panic!("unexpected abort"),
        };
        assert_eq!(encoded.stripe_count, 5);

        decode_delta_to_file(
            &small_base_path,
            &small_base_digest,
            &larger_digest,
            larger_target.len() as u64,
            DeltaSource::File(&delta_grow),
            &dec_opts,
            &out_grow,
        )
        .unwrap();
        assert_eq!(fs::read(&out_grow).unwrap(), larger_target);

        // Shrinking target < base_size
        let big_base_path = tmp.path().join("big_base.bin");
        fs::write(&big_base_path, &larger_target).unwrap();
        let smaller_target = larger_target[..900_000].to_vec();
        let smaller_digest = hash_bytes(&smaller_target);
        let smaller_path = tmp.path().join("smaller_target.bin");
        fs::write(&smaller_path, &smaller_target).unwrap();

        let delta_shrink = tmp.path().join("shrink.shdcbd");
        let out_shrink = tmp.path().join("out_shrink.bin");
        let encoded_shrink = match encode_delta_to_file(
            &big_base_path,
            &larger_digest,
            &smaller_path,
            &smaller_digest,
            &opts,
            &delta_shrink,
        )
        .unwrap()
        {
            DeltaEncodeOutcome::Encoded(e) => e,
            DeltaEncodeOutcome::AbortedBudgetExceeded => panic!("unexpected abort"),
        };
        assert_eq!(encoded_shrink.stripe_count, 1);

        decode_delta_to_file(
            &big_base_path,
            &larger_digest,
            &smaller_digest,
            smaller_target.len() as u64,
            DeltaSource::File(&delta_shrink),
            &dec_opts,
            &out_shrink,
        )
        .unwrap();
        assert_eq!(fs::read(&out_shrink).unwrap(), smaller_target);
    }

    #[test]
    fn encode_aborts_early_when_budget_exceeded() {
        let tmp = TempDir::new().unwrap();
        let base_bytes = make_deterministic_bytes(1024 * 1024, 100);
        let target_bytes = make_deterministic_bytes(2 * 1024 * 1024 + 512 * 1024, 200);
        let base_digest = hash_bytes(&base_bytes);
        let target_digest = hash_bytes(&target_bytes);

        let base_path = tmp.path().join("base.bin");
        let target_path = tmp.path().join("target.bin");
        let delta_path = tmp.path().join("delta.shdcbd");
        fs::write(&base_path, &base_bytes).unwrap();
        fs::write(&target_path, &target_bytes).unwrap();

        let opts = DeltaEncodeOptions {
            stripe_size: MIN_STRIPE_SIZE,
            overlap_bytes: 256 * 1024,
            window_log: DEFAULT_WINDOW_LOG,
            compression_level: DEFAULT_COMPRESSION_LEVEL,
            max_threads: 4,
            max_delta_bytes: 64 * 1024, // far smaller than ~2.5 MiB incompressible output
        };

        let outcome = encode_delta_to_file(
            &base_path,
            &base_digest,
            &target_path,
            &target_digest,
            &opts,
            &delta_path,
        )
        .unwrap();
        assert_eq!(outcome, DeltaEncodeOutcome::AbortedBudgetExceeded);
    }

    #[test]
    fn decode_rejects_corrupt_table_trailing_bytes_truncated_and_bad_digests() {
        let tmp = TempDir::new().unwrap();
        let base_bytes = make_deterministic_bytes(2 * 1024 * 1024 + 1234, 55);
        let mut target_bytes = base_bytes.clone();
        target_bytes[500..516].copy_from_slice(b"MUTATION_0123456");

        let base_digest = hash_bytes(&base_bytes);
        let target_digest = hash_bytes(&target_bytes);
        let target_size = target_bytes.len() as u64;

        let base_path = tmp.path().join("base.bin");
        let target_path = tmp.path().join("target.bin");
        let delta_path = tmp.path().join("delta.shdcbd");
        fs::write(&base_path, &base_bytes).unwrap();
        fs::write(&target_path, &target_bytes).unwrap();

        let opts = DeltaEncodeOptions {
            stripe_size: MIN_STRIPE_SIZE,
            overlap_bytes: 256 * 1024,
            window_log: DEFAULT_WINDOW_LOG,
            compression_level: DEFAULT_COMPRESSION_LEVEL,
            max_threads: 2,
            max_delta_bytes: MAX_DELTA_PAYLOAD_BYTES,
        };
        let dec_opts = DeltaDecodeOptions {
            max_threads: 2,
            ..Default::default()
        };

        assert!(matches!(
            encode_delta_to_file(
                &base_path,
                &base_digest,
                &target_path,
                &target_digest,
                &opts,
                &delta_path,
            )
            .unwrap(),
            DeltaEncodeOutcome::Encoded(_)
        ));

        let delta_bytes = fs::read(&delta_path).unwrap();
        let out_path = tmp.path().join("out.bin");

        // 1. Truncated container
        assert!(matches!(
            decode_delta_to_file(
                &base_path,
                &base_digest,
                &target_digest,
                target_size,
                DeltaSource::Bytes(&delta_bytes[..delta_bytes.len() - 1]),
                &dec_opts,
                &out_path,
            ),
            Err(DeltaError::InvalidHeader(_))
        ));

        // 2. Trailing garbage byte
        let mut with_trailing = delta_bytes.clone();
        with_trailing.push(0xaa);
        assert!(matches!(
            decode_delta_to_file(
                &base_path,
                &base_digest,
                &target_digest,
                target_size,
                DeltaSource::Bytes(&with_trailing),
                &dec_opts,
                &out_path,
            ),
            Err(DeltaError::InvalidHeader(_))
        ));

        // 3. Corrupted compressed_len in stripe table
        let mut bad_comp_len = delta_bytes.clone();
        bad_comp_len[DELTA_HEADER_BYTES..DELTA_HEADER_BYTES + 4]
            .copy_from_slice(&0u32.to_le_bytes());
        assert!(matches!(
            decode_delta_to_file(
                &base_path,
                &base_digest,
                &target_digest,
                target_size,
                DeltaSource::Bytes(&bad_comp_len),
                &dec_opts,
                &out_path,
            ),
            Err(DeltaError::InvalidHeader(_))
        ));

        // 4. Corrupted raw_len in stripe table
        let mut bad_raw_len = delta_bytes.clone();
        bad_raw_len[DELTA_HEADER_BYTES + 4..DELTA_HEADER_BYTES + 8]
            .copy_from_slice(&123u32.to_le_bytes());
        assert!(matches!(
            decode_delta_to_file(
                &base_path,
                &base_digest,
                &target_digest,
                target_size,
                DeltaSource::Bytes(&bad_raw_len),
                &dec_opts,
                &out_path,
            ),
            Err(DeltaError::InvalidHeader(_))
        ));

        // 5. Flipped byte in compressed payload
        let mut bad_payload = delta_bytes.clone();
        let last_idx = bad_payload.len() - 1;
        bad_payload[last_idx] ^= 0xff;
        assert!(decode_delta_to_file(
            &base_path,
            &base_digest,
            &target_digest,
            target_size,
            DeltaSource::Bytes(&bad_payload),
            &dec_opts,
            &out_path,
        )
        .is_err());

        // 6. Wrong expected_base_digest
        let wrong_digest = "0".repeat(64);
        assert!(matches!(
            decode_delta_to_file(
                &base_path,
                &wrong_digest,
                &target_digest,
                target_size,
                DeltaSource::Bytes(&delta_bytes),
                &dec_opts,
                &out_path,
            ),
            Err(DeltaError::BaseDigestMismatch { .. })
        ));

        // 7. Wrong expected_target_digest
        assert!(matches!(
            decode_delta_to_file(
                &base_path,
                &base_digest,
                &wrong_digest,
                target_size,
                DeltaSource::Bytes(&delta_bytes),
                &dec_opts,
                &out_path,
            ),
            Err(DeltaError::TargetDigestMismatch { .. })
        ));

        // 8. Wrong expected_target_size
        assert!(matches!(
            decode_delta_to_file(
                &base_path,
                &base_digest,
                &target_digest,
                target_size + 1,
                DeltaSource::Bytes(&delta_bytes),
                &dec_opts,
                &out_path,
            ),
            Err(DeltaError::TargetSizeMismatch { .. })
        ));

        // 9. Mutated base file (wrong size)
        let short_base_path = tmp.path().join("short_base.bin");
        fs::write(&short_base_path, &base_bytes[..base_bytes.len() - 10]).unwrap();
        assert!(matches!(
            decode_delta_to_file(
                &short_base_path,
                &base_digest,
                &target_digest,
                target_size,
                DeltaSource::Bytes(&delta_bytes),
                &dec_opts,
                &out_path,
            ),
            Err(DeltaError::BaseSizeMismatch { .. })
        ));

        // 10. Mutated base file (same size, mutated bytes -> caught by BLAKE3 or codec!)
        let mut mutated_base = base_bytes.clone();
        mutated_base[1024..1056].fill(0x5a);
        let mutated_base_path = tmp.path().join("mutated_base.bin");
        fs::write(&mutated_base_path, &mutated_base).unwrap();
        let res = decode_delta_to_file(
            &mutated_base_path,
            &base_digest,
            &target_digest,
            target_size,
            DeltaSource::Bytes(&delta_bytes),
            &dec_opts,
            &out_path,
        );
        assert!(
            matches!(
                res,
                Err(DeltaError::TargetDigestMismatch { .. } | DeltaError::Codec { .. })
            ),
            "expected digest or codec error on mutated base, got {res:?}"
        );
    }

    #[test]
    fn stripe_reference_window_edge_cases() {
        let stripe_size = 64 * 1024 * 1024;
        let overlap = 16 * 1024 * 1024;
        let base_size = 150 * 1024 * 1024;

        // Stripe 0: saturating_sub at 0
        assert_eq!(
            stripe_reference_window(0, stripe_size, overlap, base_size),
            (0, 80 * 1024 * 1024)
        );

        // Middle stripe (stripe 1: 64..128 MiB -> 48..144 MiB)
        assert_eq!(
            stripe_reference_window(1, stripe_size, overlap, base_size),
            (48 * 1024 * 1024, 144 * 1024 * 1024)
        );

        // Tail stripe overlapping end of base (stripe 2: 128..192 MiB -> 112..150 MiB)
        assert_eq!(
            stripe_reference_window(2, stripe_size, overlap, base_size),
            (112 * 1024 * 1024, base_size)
        );

        // Tail stripe completely past base_size (stripe 4: 256..320 MiB -> empty at base_size)
        assert_eq!(
            stripe_reference_window(4, stripe_size, overlap, base_size),
            (base_size, base_size)
        );

        // base_size == 0
        assert_eq!(stripe_reference_window(0, stripe_size, overlap, 0), (0, 0));
    }

    #[test]
    fn decode_delta_from_file_uses_opened_handle() {
        let tmp = TempDir::new().unwrap();
        let base_bytes = make_deterministic_bytes(2 * 1024 * 1024 + 4096, 77);
        let mut target_bytes = base_bytes.clone();
        target_bytes[1_200_000..1_200_016].copy_from_slice(b"FROM_FILE_012345");
        let base_digest = hash_bytes(&base_bytes);
        let target_digest = hash_bytes(&target_bytes);

        let base_path = tmp.path().join("base.bin");
        let target_path = tmp.path().join("target.bin");
        let delta_path = tmp.path().join("delta.shdcbd");
        fs::write(&base_path, &base_bytes).unwrap();
        fs::write(&target_path, &target_bytes).unwrap();

        let opts = DeltaEncodeOptions {
            stripe_size: MIN_STRIPE_SIZE,
            overlap_bytes: 256 * 1024,
            window_log: DEFAULT_WINDOW_LOG,
            compression_level: DEFAULT_COMPRESSION_LEVEL,
            max_threads: 2,
            max_delta_bytes: MAX_DELTA_PAYLOAD_BYTES,
        };
        let dec_opts = DeltaDecodeOptions {
            max_threads: 2,
            ..Default::default()
        };
        assert!(matches!(
            encode_delta_to_file(
                &base_path,
                &base_digest,
                &target_path,
                &target_digest,
                &opts,
                &delta_path,
            )
            .unwrap(),
            DeltaEncodeOutcome::Encoded(_)
        ));
        let delta_bytes = fs::read(&delta_path).unwrap();

        let base_file = File::open(&base_path).unwrap();
        #[cfg(unix)]
        {
            fs::remove_file(&base_path).unwrap();
        }

        let out_bytes_path = tmp.path().join("out_bytes.bin");
        decode_delta_from_file(
            &base_file,
            &base_digest,
            &target_digest,
            target_bytes.len() as u64,
            DeltaSource::Bytes(&delta_bytes),
            &dec_opts,
            &out_bytes_path,
        )
        .unwrap();
        assert_eq!(fs::read(&out_bytes_path).unwrap(), target_bytes);

        let out_file_path = tmp.path().join("out_file.bin");
        decode_delta_from_file(
            &base_file,
            &base_digest,
            &target_digest,
            target_bytes.len() as u64,
            DeltaSource::File(&delta_path),
            &dec_opts,
            &out_file_path,
        )
        .unwrap();
        assert_eq!(fs::read(&out_file_path).unwrap(), target_bytes);
    }

    #[test]
    fn blake3_subtree_merge_and_parallel_pread_match_reference() {
        use blake3::hazmat::HasherExt as _;

        // Test merge_blake3_subtree_cvs_root across many subtree counts (2..=45)
        // including powers of two, odd counts, and tiny final subtrees.
        let subtree_size = 4096usize; // 4 chunks (power of 2)
        for &len in &[
            subtree_size + 1,
            subtree_size * 2 - 1,
            subtree_size * 2,
            subtree_size * 2 + 1,
            subtree_size * 3 + 42,
            subtree_size * 7 + 17,
            subtree_size * 16,
            subtree_size * 44 + 123,
        ] {
            let data = make_deterministic_bytes(len, len as u64);
            let expected = blake3::hash(&data);
            let mut cvs = Vec::new();
            let mut off = 0usize;
            while off < data.len() {
                let end = (off + subtree_size).min(data.len());
                let mut h = blake3::Hasher::new();
                if off > 0 {
                    h.set_input_offset(off as u64);
                }
                h.update(&data[off..end]);
                cvs.push(h.finalize_non_root());
                off = end;
            }
            let merged = merge_blake3_subtree_cvs_root(&cvs);
            assert_eq!(merged, expected, "subtree merge mismatch for len={len}");
        }

        // Test hash_file_parallel_pread across 0, small, and multi-16MiB sizes.
        let tmp = TempDir::new().unwrap();
        for &len in &[
            0usize,
            1,
            1023,
            1024,
            1025,
            65_536,
            16 * 1024 * 1024 - 1,
            16 * 1024 * 1024,
            16 * 1024 * 1024 + 1,
            33 * 1024 * 1024 + 7,
        ] {
            let data = make_deterministic_bytes(len, (len as u64) ^ 0x55AA);
            let expected = blake3::hash(&data);
            let p = tmp.path().join(format!("f_{len}.bin"));
            fs::write(&p, &data).unwrap();
            let f = File::open(&p).unwrap();
            let actual = hash_file_parallel_pread(&f, len as u64, 4).unwrap();
            assert_eq!(actual, expected, "parallel pread hash mismatch for len={len}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn atomic_in_place_patch_handles_same_grow_shrink_hardlink_and_corrupt_restore() {
        use std::os::unix::fs::MetadataExt;

        let tmp = TempDir::new().unwrap();
        let stripe_size = 1024 * 1024u32;
        let base_bytes = make_deterministic_bytes(4 * stripe_size as usize, 0x1234);
        let base_digest = blake3::hash(&base_bytes).to_hex().to_string();

        // 1. Same-size in-place edit (3/4 identical stripes, 1 changed stripe) reuses inode.
        let mut target_same = base_bytes.clone();
        target_same[2 * stripe_size as usize + 100..2 * stripe_size as usize + 200].fill(0xEE);
        let target_same_digest = blake3::hash(&target_same).to_hex().to_string();
        let base_p1 = tmp.path().join("base1.bin");
        let target_p1 = tmp.path().join("target1.bin");
        let delta_p1 = tmp.path().join("delta1.bin");
        let out_p1 = tmp.path().join("out1.bin");
        fs::write(&base_p1, &base_bytes).unwrap();
        fs::write(&target_p1, &target_same).unwrap();
        let orig_ino1 = fs::metadata(&base_p1).unwrap().ino();
        let enc_opts = DeltaEncodeOptions {
            stripe_size,
            overlap_bytes: 8 * 1024,
            window_log: 20,
            compression_level: 1,
            max_threads: 2,
            max_delta_bytes: 16 * 1024 * 1024,
        };
        let DeltaEncodeOutcome::Encoded(_) = encode_delta_to_file(
            &base_p1,
            &base_digest,
            &target_p1,
            &target_same_digest,
            &enc_opts,
            &delta_p1,
        )
        .unwrap() else {
            panic!("expected encoded delta");
        };
        let delta_bytes1 = fs::read(&delta_p1).unwrap();
        let base_f1 = File::open(&base_p1).unwrap();
        decode_delta_from_file(
            &base_f1,
            &base_digest,
            &target_same_digest,
            target_same.len() as u64,
            DeltaSource::Bytes(&delta_bytes1),
            &DeltaDecodeOptions {
                max_threads: 2,
                in_place_base_path: Some(base_p1.clone()),
                in_place_cargo_peer_path: None,
                in_place_min_bytes: 1024,
                cancel: None,
            },
            &out_p1,
        )
        .unwrap();
        drop(base_f1);
        assert_eq!(fs::read(&out_p1).unwrap(), target_same);
        assert_eq!(fs::metadata(&out_p1).unwrap().ino(), orig_ino1);
        assert!(!base_p1.exists(), "in-place base was atomically renamed to out_p1");

        // 2. Growing & shrinking targets (including shrinking with a modified final partial
        // stripe so Phase B exercises both `set_len` shrink AND `pwrite`!).
        let mut target_grow = base_bytes.clone();
        target_grow.extend_from_slice(&[0xAB; 4096]);
        let mut target_shrink_modified = base_bytes[..base_bytes.len() - 4096].to_vec();
        let shrink_len = target_shrink_modified.len();
        target_shrink_modified[shrink_len - 256..shrink_len].fill(0xCD);
        for (idx, target) in [target_grow, target_shrink_modified].into_iter().enumerate() {
            let bp = tmp.path().join(format!("base_sz_{idx}.bin"));
            let tp = tmp.path().join(format!("target_sz_{idx}.bin"));
            let dp = tmp.path().join(format!("delta_sz_{idx}.bin"));
            let op = tmp.path().join(format!("out_sz_{idx}.bin"));
            fs::write(&bp, &base_bytes).unwrap();
            fs::write(&tp, &target).unwrap();
            let td = blake3::hash(&target).to_hex().to_string();
            let orig_ino = fs::metadata(&bp).unwrap().ino();
            encode_delta_to_file(&bp, &base_digest, &tp, &td, &enc_opts, &dp).unwrap();
            let bf = File::open(&bp).unwrap();
            decode_delta_from_file(
                &bf,
                &base_digest,
                &td,
                target.len() as u64,
                DeltaSource::File(&dp),
                &DeltaDecodeOptions {
                    max_threads: 2,
                    in_place_base_path: Some(bp.clone()),
                    in_place_cargo_peer_path: None,
                    in_place_min_bytes: 1024,
                    cancel: None,
                },
                &op,
            )
            .unwrap();
            assert_eq!(fs::read(&op).unwrap(), target);
            assert_eq!(fs::metadata(&op).unwrap().ino(), orig_ino);
        }

        // 3. Hardlinked base (`nlink == 2`) refuses in-place patching and leaves both links untouched.
        let bp_hl = tmp.path().join("base_hl.bin");
        let hl_peer = tmp.path().join("base_hl_peer.bin");
        let op_hl = tmp.path().join("out_hl.bin");
        fs::write(&bp_hl, &base_bytes).unwrap();
        fs::hard_link(&bp_hl, &hl_peer).unwrap();
        let hl_ino = fs::metadata(&bp_hl).unwrap().ino();
        let bf_hl = File::open(&bp_hl).unwrap();
        decode_delta_from_file(
            &bf_hl,
            &base_digest,
            &target_same_digest,
            target_same.len() as u64,
            DeltaSource::Bytes(&delta_bytes1),
            &DeltaDecodeOptions {
                max_threads: 2,
                in_place_base_path: Some(bp_hl.clone()),
                in_place_cargo_peer_path: None,
                in_place_min_bytes: 1024,
                cancel: None,
            },
            &op_hl,
        )
        .unwrap();
        assert_eq!(fs::read(&op_hl).unwrap(), target_same);
        assert_ne!(fs::metadata(&op_hl).unwrap().ino(), hl_ino);
        assert_eq!(fs::read(&hl_peer).unwrap(), base_bytes);

        // 4. Corrupt delta in Phase A fails BEFORE writing any byte and restores untouched base.
        let bp_corrupt = tmp.path().join("base_corrupt.bin");
        let op_corrupt = tmp.path().join("out_corrupt.bin");
        fs::write(&bp_corrupt, &base_bytes).unwrap();
        let mut bad_delta = delta_bytes1.clone();
        let last = bad_delta.len() - 1;
        bad_delta[last] ^= 0xFF;
        let bf_c = File::open(&bp_corrupt).unwrap();
        let err = decode_delta_from_file(
            &bf_c,
            &base_digest,
            &target_same_digest,
            target_same.len() as u64,
            DeltaSource::Bytes(&bad_delta),
            &DeltaDecodeOptions {
                max_threads: 2,
                in_place_base_path: Some(bp_corrupt.clone()),
                in_place_cargo_peer_path: None,
                in_place_min_bytes: 1024,
                cancel: None,
            },
            &op_corrupt,
        );
        assert!(err.is_err());
        assert_eq!(fs::read(&bp_corrupt).unwrap(), base_bytes);

        // 5. TargetDigestMismatch AFTER Phase A (patch header target_digest bytes 40..72 so
        // header validation succeeds, in-place acquisition & Phase A actually run, and Phase A
        // BLAKE3 mismatch triggers InPlaceRollbackGuard!).
        let bp_mismatch = tmp.path().join("base_mismatch.bin");
        let op_mismatch = tmp.path().join("out_mismatch.bin");
        fs::write(&bp_mismatch, &base_bytes).unwrap();
        let mismatch_orig_ino = fs::metadata(&bp_mismatch).unwrap().ino();
        let wrong_target_digest = "00".repeat(32);
        let mut mismatch_delta = delta_bytes1.clone();
        mismatch_delta[40..72].fill(0x00);
        let bf_m = File::open(&bp_mismatch).unwrap();
        let err_m = decode_delta_from_file(
            &bf_m,
            &base_digest,
            &wrong_target_digest,
            target_same.len() as u64,
            DeltaSource::Bytes(&mismatch_delta),
            &DeltaDecodeOptions {
                max_threads: 2,
                in_place_base_path: Some(bp_mismatch.clone()),
                in_place_cargo_peer_path: None,
                in_place_min_bytes: 1024,
                cancel: None,
            },
            &op_mismatch,
        );
        assert!(matches!(err_m, Err(DeltaError::TargetDigestMismatch { .. })));
        assert!(!op_mismatch.exists());
        assert_eq!(fs::metadata(&bp_mismatch).unwrap().ino(), mismatch_orig_ino);
        assert_eq!(fs::read(&bp_mismatch).unwrap(), base_bytes);

        // 6. Symlink base (`O_NOFOLLOW`) refuses in-place patching and leaves target untouched.
        let bp_real = tmp.path().join("base_sym_real.bin");
        let bp_sym = tmp.path().join("base_sym_link.bin");
        let op_sym = tmp.path().join("out_sym.bin");
        fs::write(&bp_real, &base_bytes).unwrap();
        std::os::unix::fs::symlink(&bp_real, &bp_sym).unwrap();
        let real_ino = fs::metadata(&bp_real).unwrap().ino();
        let bf_sym = File::open(&bp_real).unwrap();
        decode_delta_from_file(
            &bf_sym,
            &base_digest,
            &target_same_digest,
            target_same.len() as u64,
            DeltaSource::Bytes(&delta_bytes1),
            &DeltaDecodeOptions {
                max_threads: 2,
                in_place_base_path: Some(bp_sym.clone()),
                in_place_cargo_peer_path: None,
                in_place_min_bytes: 1024,
                cancel: None,
            },
            &op_sym,
        )
        .unwrap();
        assert_eq!(fs::read(&op_sym).unwrap(), target_same);
        assert_ne!(fs::metadata(&op_sym).unwrap().ino(), real_ino);
        assert_eq!(fs::read(&bp_real).unwrap(), base_bytes);

        // 7. Non-clobbering restore when `in_place_path` was recreated preserves new file
        // AND removes `output_target_path` so a fallback `create_new` succeeds.
        let staged_p = tmp.path().join("staged_restore.bin");
        let existing_p = tmp.path().join("existing_in_place.bin");
        fs::write(&staged_p, b"old-base").unwrap();
        fs::write(&existing_p, b"new-concurrent-file").unwrap();
        restore_untouched_in_place_base(&staged_p, &existing_p);
        assert_eq!(fs::read(&existing_p).unwrap(), b"new-concurrent-file");
        assert!(!staged_p.exists());

        // 8. Cargo uplifted hardlink peer (`nlink == 2`):
        // (a) succeeds in-place, unlinks uplifted peer right before Phase B, reuses inode.
        let bp_peer = tmp.path().join("emit_peer.bin");
        let uplifted_peer = tmp.path().join("uplifted_peer.bin");
        let op_peer = tmp.path().join("out_peer.bin");
        fs::write(&bp_peer, &base_bytes).unwrap();
        fs::hard_link(&bp_peer, &uplifted_peer).unwrap();
        let peer_ino = fs::metadata(&bp_peer).unwrap().ino();
        let bf_peer = File::open(&bp_peer).unwrap();
        decode_delta_from_file(
            &bf_peer,
            &base_digest,
            &target_same_digest,
            target_same.len() as u64,
            DeltaSource::Bytes(&delta_bytes1),
            &DeltaDecodeOptions {
                max_threads: 2,
                in_place_base_path: Some(bp_peer.clone()),
                in_place_cargo_peer_path: Some(uplifted_peer.clone()),
                in_place_min_bytes: 1024,
                cancel: None,
            },
            &op_peer,
        )
        .unwrap();
        drop(bf_peer);
        assert_eq!(fs::read(&op_peer).unwrap(), target_same);
        assert_eq!(fs::metadata(&op_peer).unwrap().ino(), peer_ino);
        assert_eq!(fs::metadata(&op_peer).unwrap().nlink(), 1);
        assert!(!bp_peer.exists());
        assert!(!uplifted_peer.exists());

        // (b) `nlink == 3` (an external 3rd hardlink exists) refuses in-place patching and
        // leaves all 3 links completely untouched.
        let bp_n3 = tmp.path().join("emit_n3.bin");
        let peer_n3 = tmp.path().join("uplifted_n3.bin");
        let ext_n3 = tmp.path().join("external_backup_n3.bin");
        let op_n3 = tmp.path().join("out_n3.bin");
        fs::write(&bp_n3, &base_bytes).unwrap();
        fs::hard_link(&bp_n3, &peer_n3).unwrap();
        fs::hard_link(&bp_n3, &ext_n3).unwrap();
        let n3_ino = fs::metadata(&bp_n3).unwrap().ino();
        let bf_n3 = File::open(&bp_n3).unwrap();
        decode_delta_from_file(
            &bf_n3,
            &base_digest,
            &target_same_digest,
            target_same.len() as u64,
            DeltaSource::Bytes(&delta_bytes1),
            &DeltaDecodeOptions {
                max_threads: 2,
                in_place_base_path: Some(bp_n3.clone()),
                in_place_cargo_peer_path: Some(peer_n3.clone()),
                in_place_min_bytes: 1024,
                cancel: None,
            },
            &op_n3,
        )
        .unwrap();
        assert_eq!(fs::read(&op_n3).unwrap(), target_same);
        assert_ne!(fs::metadata(&op_n3).unwrap().ino(), n3_ino);
        assert_eq!(fs::read(&ext_n3).unwrap(), base_bytes);
        assert_eq!(fs::read(&peer_n3).unwrap(), base_bytes);

        // (c) `nlink == 2` with Phase A TargetDigestMismatch (actually running Phase A!)
        // restores `emit`, leaves `uplifted_peer` intact (`nlink == 2`), and removes `out`.
        let bp_p2_err = tmp.path().join("emit_p2_err.bin");
        let peer_p2_err = tmp.path().join("uplifted_p2_err.bin");
        let op_p2_err = tmp.path().join("out_p2_err.bin");
        fs::write(&bp_p2_err, &base_bytes).unwrap();
        fs::hard_link(&bp_p2_err, &peer_p2_err).unwrap();
        let p2_orig_ino = fs::metadata(&bp_p2_err).unwrap().ino();
        let bf_p2_err = File::open(&bp_p2_err).unwrap();
        let err_p2 = decode_delta_from_file(
            &bf_p2_err,
            &base_digest,
            &wrong_target_digest,
            target_same.len() as u64,
            DeltaSource::Bytes(&mismatch_delta),
            &DeltaDecodeOptions {
                max_threads: 2,
                in_place_base_path: Some(bp_p2_err.clone()),
                in_place_cargo_peer_path: Some(peer_p2_err.clone()),
                in_place_min_bytes: 1024,
                cancel: None,
            },
            &op_p2_err,
        );
        assert!(matches!(err_p2, Err(DeltaError::TargetDigestMismatch { .. })));
        assert!(!op_p2_err.exists());
        assert_eq!(fs::metadata(&bp_p2_err).unwrap().ino(), p2_orig_ino);
        assert_eq!(fs::metadata(&bp_p2_err).unwrap().nlink(), 2);
        assert_eq!(fs::read(&bp_p2_err).unwrap(), base_bytes);
        assert_eq!(fs::read(&peer_p2_err).unwrap(), base_bytes);

        // (d) Cooperative cancellation aborts without touching `in_place_path` or `peer_path`.
        let cancel_flag = std::sync::Arc::new(AtomicBool::new(true));
        let op_cancel = tmp.path().join("out_p2_cancel.bin");
        let err_cancel = decode_delta_from_file(
            &bf_p2_err,
            &base_digest,
            &target_same_digest,
            target_same.len() as u64,
            DeltaSource::Bytes(&delta_bytes1),
            &DeltaDecodeOptions {
                max_threads: 2,
                in_place_base_path: Some(bp_p2_err.clone()),
                in_place_cargo_peer_path: Some(peer_p2_err.clone()),
                in_place_min_bytes: 1024,
                cancel: Some(cancel_flag),
            },
            &op_cancel,
        );
        assert!(matches!(err_cancel, Err(DeltaError::Io(_))));
        assert_eq!(fs::metadata(&bp_p2_err).unwrap().nlink(), 2);
        assert_eq!(fs::read(&bp_p2_err).unwrap(), base_bytes);
        assert_eq!(fs::read(&peer_p2_err).unwrap(), base_bytes);
    }

    #[test]
    fn hash_file_parallel_pread_with_subtrees_matches_reference_and_cv_root() {
        let tmp = TempDir::new().unwrap();
        let cases: &[(usize, usize)] = &[
            (0, 0),
            (1024 * 1024, 0),
            (16 * 1024 * 1024, 0),
            (33 * 1024 * 1024, 3),
        ];
        for &(len, expected_cv_count) in cases {
            let data = make_deterministic_bytes(len, (len as u64) ^ 0xA5A5);
            let expected = blake3::hash(&data);
            let path = tmp.path().join(format!("subtrees_{len}.bin"));
            fs::write(&path, &data).unwrap();
            let file = File::open(&path).unwrap();

            for threads in [1usize, 4] {
                let (actual, cvs) =
                    hash_file_parallel_pread_with_subtrees(&file, len as u64, threads).unwrap();
                assert_eq!(actual, expected, "hash mismatch len={len} threads={threads}");
                assert_eq!(
                    cvs.len(),
                    expected_cv_count,
                    "cv count mismatch len={len} threads={threads}"
                );
                if expected_cv_count >= 2 {
                    assert_eq!(
                        merge_blake3_subtree_cvs_root(&cvs),
                        actual,
                        "merged root mismatch len={len} threads={threads}"
                    );
                }
            }
        }
    }

    #[test]
    fn encode_decode_v3_copy_shifted_grow_shrink_and_blocks_in_place() {
        let tmp = TempDir::new().unwrap();
        let opts = DeltaEncodeOptions {
            stripe_size: MIN_STRIPE_SIZE, // 1 MiB
            overlap_bytes: 256 * 1024,
            window_log: DEFAULT_WINDOW_LOG,
            compression_level: DEFAULT_COMPRESSION_LEVEL,
            max_threads: 4,
            max_delta_bytes: MAX_DELTA_PAYLOAD_BYTES,
        };
        let dec_opts = DeltaDecodeOptions {
            max_threads: 4,
            ..Default::default()
        };

        // 1. Mixed same-offset + shifted Grow: 5 MiB base + 8 KiB insertion at 3 MiB + 100 KiB.
        // Stripes 0..3: IdenticalSameOffset (3 >= 6/2), stripe 3: Compressed (1 <= 16),
        // stripes 4..6: CopyShifted (2). Only `shifted_copy_stripes == 0` blocks in-place.
        {
            let base_bytes = make_deterministic_bytes(5 * 1024 * 1024, 0x3141);
            let base_digest = hash_bytes(&base_bytes);
            let base_path = tmp.path().join("base_5m.bin");
            fs::write(&base_path, &base_bytes).unwrap();

            let insert_off = 3 * 1024 * 1024 + 100 * 1024;
            let insert_bytes = make_deterministic_bytes(8 * 1024, 0x2718);
            let mut target_bytes = Vec::with_capacity(base_bytes.len() + insert_bytes.len());
            target_bytes.extend_from_slice(&base_bytes[..insert_off]);
            target_bytes.extend_from_slice(&insert_bytes);
            target_bytes.extend_from_slice(&base_bytes[insert_off..]);
            let target_digest = hash_bytes(&target_bytes);

            let target_path = tmp.path().join("target_mixed_grow.bin");
            let delta_path = tmp.path().join("delta_mixed_grow.shdcbd");
            fs::write(&target_path, &target_bytes).unwrap();

            let encoded = match encode_delta_to_file(
                &base_path,
                &base_digest,
                &target_path,
                &target_digest,
                &opts,
                &delta_path,
            )
            .unwrap()
            {
                DeltaEncodeOutcome::Encoded(e) => e,
                DeltaEncodeOutcome::AbortedBudgetExceeded => panic!("unexpected abort"),
            };
            assert_eq!(encoded.stripe_count, 6);
            assert!(
                encoded.delta_size < 128 * 1024,
                "expected tiny V3 delta, got {}",
                encoded.delta_size
            );

            let delta_bytes = fs::read(&delta_path).unwrap();
            assert_eq!(&delta_bytes[..8], DELTA_MAGIC_V3);

            let out_bytes_path = tmp.path().join("out_mixed_bytes.bin");
            let out_file_path = tmp.path().join("out_mixed_file.bin");
            decode_delta_to_file(
                &base_path,
                &base_digest,
                &target_digest,
                target_bytes.len() as u64,
                DeltaSource::Bytes(&delta_bytes),
                &dec_opts,
                &out_bytes_path,
            )
            .unwrap();
            assert_eq!(fs::read(&out_bytes_path).unwrap(), target_bytes);

            decode_delta_to_file(
                &base_path,
                &base_digest,
                &target_digest,
                target_bytes.len() as u64,
                DeltaSource::File(&delta_path),
                &dec_opts,
                &out_file_path,
            )
            .unwrap();
            assert_eq!(fs::read(&out_file_path).unwrap(), target_bytes);

            // In-place patching MUST stay disabled when shifted_copy_stripes > 0.
            let disposable_base_path = tmp.path().join("disposable_base_5m.bin");
            let out_no_inplace_path = tmp.path().join("out_mixed_no_inplace.bin");
            fs::write(&disposable_base_path, &base_bytes).unwrap();
            let base_file = File::open(&disposable_base_path).unwrap();
            decode_delta_from_file(
                &base_file,
                &base_digest,
                &target_digest,
                target_bytes.len() as u64,
                DeltaSource::Bytes(&delta_bytes),
                &DeltaDecodeOptions {
                    max_threads: 4,
                    in_place_base_path: Some(disposable_base_path.clone()),
                    in_place_cargo_peer_path: None,
                    in_place_min_bytes: 1,
                    cancel: None,
                },
                &out_no_inplace_path,
            )
            .unwrap();
            assert_eq!(fs::read(&out_no_inplace_path).unwrap(), target_bytes);
            assert!(disposable_base_path.exists());
            assert_eq!(fs::read(&disposable_base_path).unwrap(), base_bytes);
            #[cfg(target_os = "linux")]
            {
                use std::os::unix::fs::MetadataExt;
                assert_ne!(
                    fs::metadata(&out_no_inplace_path).unwrap().ino(),
                    fs::metadata(&disposable_base_path).unwrap().ino()
                );
            }
        }

        // 2. Early-offset Grow: 4 MiB base + 8 KiB insertion at 100 KiB.
        {
            let base_bytes = make_deterministic_bytes(4 * 1024 * 1024, 0x4444);
            let base_digest = hash_bytes(&base_bytes);
            let base_path = tmp.path().join("base_4m.bin");
            fs::write(&base_path, &base_bytes).unwrap();

            let insert_off = 100 * 1024;
            let insert_bytes = make_deterministic_bytes(8 * 1024, 0x5555);
            let mut target_bytes = Vec::with_capacity(base_bytes.len() + insert_bytes.len());
            target_bytes.extend_from_slice(&base_bytes[..insert_off]);
            target_bytes.extend_from_slice(&insert_bytes);
            target_bytes.extend_from_slice(&base_bytes[insert_off..]);
            let target_digest = hash_bytes(&target_bytes);

            let target_path = tmp.path().join("target_early_grow.bin");
            let delta_path = tmp.path().join("delta_early_grow.shdcbd");
            let out_path = tmp.path().join("out_early_grow.bin");
            fs::write(&target_path, &target_bytes).unwrap();

            let encoded = match encode_delta_to_file(
                &base_path,
                &base_digest,
                &target_path,
                &target_digest,
                &opts,
                &delta_path,
            )
            .unwrap()
            {
                DeltaEncodeOutcome::Encoded(e) => e,
                DeltaEncodeOutcome::AbortedBudgetExceeded => panic!("unexpected abort"),
            };
            assert!(
                encoded.delta_size < 64 * 1024,
                "expected < 64 KiB V3 delta, got {}",
                encoded.delta_size
            );
            let delta_bytes = fs::read(&delta_path).unwrap();
            assert_eq!(&delta_bytes[..8], DELTA_MAGIC_V3);

            decode_delta_to_file(
                &base_path,
                &base_digest,
                &target_digest,
                target_bytes.len() as u64,
                DeltaSource::Bytes(&delta_bytes),
                &dec_opts,
                &out_path,
            )
            .unwrap();
            assert_eq!(fs::read(&out_path).unwrap(), target_bytes);
        }

        // 3. Shrink: 4 MiB base with 8 KiB deletion at 100 KiB.
        {
            let base_bytes = make_deterministic_bytes(4 * 1024 * 1024, 0x6666);
            let base_digest = hash_bytes(&base_bytes);
            let base_path = tmp.path().join("base_shrink_4m.bin");
            fs::write(&base_path, &base_bytes).unwrap();

            let del_off = 100 * 1024;
            let del_len = 8 * 1024;
            let mut target_bytes = Vec::with_capacity(base_bytes.len() - del_len);
            target_bytes.extend_from_slice(&base_bytes[..del_off]);
            target_bytes.extend_from_slice(&base_bytes[del_off + del_len..]);
            let target_digest = hash_bytes(&target_bytes);

            let target_path = tmp.path().join("target_shrink.bin");
            let delta_path = tmp.path().join("delta_shrink.shdcbd");
            let out_path = tmp.path().join("out_shrink_v3.bin");
            fs::write(&target_path, &target_bytes).unwrap();

            let encoded = match encode_delta_to_file(
                &base_path,
                &base_digest,
                &target_path,
                &target_digest,
                &opts,
                &delta_path,
            )
            .unwrap()
            {
                DeltaEncodeOutcome::Encoded(e) => e,
                DeltaEncodeOutcome::AbortedBudgetExceeded => panic!("unexpected abort"),
            };
            assert!(
                encoded.delta_size < 64 * 1024,
                "expected < 64 KiB V3 shrink delta, got {}",
                encoded.delta_size
            );
            let delta_bytes = fs::read(&delta_path).unwrap();
            assert_eq!(&delta_bytes[..8], DELTA_MAGIC_V3);

            decode_delta_to_file(
                &base_path,
                &base_digest,
                &target_digest,
                target_bytes.len() as u64,
                DeltaSource::File(&delta_path),
                &dec_opts,
                &out_path,
            )
            .unwrap();
            assert_eq!(fs::read(&out_path).unwrap(), target_bytes);
        }

        // 4. Non-power-of-two stripe_size (1.5 MiB) with CopyShifted (!can_inline_blake3 path).
        {
            let non_pow2_opts = DeltaEncodeOptions {
                stripe_size: 3 * 512 * 1024, // 1.5 MiB
                overlap_bytes: 256 * 1024,
                window_log: DEFAULT_WINDOW_LOG,
                compression_level: DEFAULT_COMPRESSION_LEVEL,
                max_threads: 4,
                max_delta_bytes: MAX_DELTA_PAYLOAD_BYTES,
            };
            let base_bytes = make_deterministic_bytes(4 * 1024 * 1024, 0x7171);
            let base_digest = hash_bytes(&base_bytes);
            let base_path = tmp.path().join("base_non_pow2_4m.bin");
            fs::write(&base_path, &base_bytes).unwrap();

            let insert_off = 100 * 1024;
            let insert_bytes = make_deterministic_bytes(8 * 1024, 0x8282);
            let mut target_bytes = Vec::with_capacity(base_bytes.len() + insert_bytes.len());
            target_bytes.extend_from_slice(&base_bytes[..insert_off]);
            target_bytes.extend_from_slice(&insert_bytes);
            target_bytes.extend_from_slice(&base_bytes[insert_off..]);
            let target_digest = hash_bytes(&target_bytes);

            let target_path = tmp.path().join("target_non_pow2.bin");
            let delta_path = tmp.path().join("delta_non_pow2.shdcbd");
            let out_path = tmp.path().join("out_non_pow2.bin");
            fs::write(&target_path, &target_bytes).unwrap();

            let encoded = match encode_delta_to_file(
                &base_path,
                &base_digest,
                &target_path,
                &target_digest,
                &non_pow2_opts,
                &delta_path,
            )
            .unwrap()
            {
                DeltaEncodeOutcome::Encoded(e) => e,
                DeltaEncodeOutcome::AbortedBudgetExceeded => panic!("unexpected abort"),
            };
            assert!(
                encoded.delta_size < 64 * 1024,
                "expected < 64 KiB V3 non-pow2 delta, got {}",
                encoded.delta_size
            );
            let delta_bytes = fs::read(&delta_path).unwrap();
            assert_eq!(&delta_bytes[..8], DELTA_MAGIC_V3);

            decode_delta_to_file(
                &base_path,
                &base_digest,
                &target_digest,
                target_bytes.len() as u64,
                DeltaSource::Bytes(&delta_bytes),
                &dec_opts,
                &out_path,
            )
            .unwrap();
            assert_eq!(fs::read(&out_path).unwrap(), target_bytes);
        }
    }

    #[test]
    fn decode_v3_rejects_corrupt_base_offset_and_truncated_table() {
        let tmp = TempDir::new().unwrap();
        let base_bytes = make_deterministic_bytes(3 * 1024 * 1024, 0x7777);
        let base_digest = hash_bytes(&base_bytes);
        let base_path = tmp.path().join("base.bin");
        fs::write(&base_path, &base_bytes).unwrap();

        let insert_off = 100 * 1024;
        let insert_bytes = make_deterministic_bytes(8 * 1024, 0x8888);
        let mut target_bytes = Vec::with_capacity(base_bytes.len() + insert_bytes.len());
        target_bytes.extend_from_slice(&base_bytes[..insert_off]);
        target_bytes.extend_from_slice(&insert_bytes);
        target_bytes.extend_from_slice(&base_bytes[insert_off..]);
        let target_digest = hash_bytes(&target_bytes);
        let target_size = target_bytes.len() as u64;

        let target_path = tmp.path().join("target.bin");
        let delta_path = tmp.path().join("delta.shdcbd");
        let out_path = tmp.path().join("out.bin");
        fs::write(&target_path, &target_bytes).unwrap();

        let opts = DeltaEncodeOptions {
            stripe_size: MIN_STRIPE_SIZE,
            overlap_bytes: 256 * 1024,
            window_log: DEFAULT_WINDOW_LOG,
            compression_level: DEFAULT_COMPRESSION_LEVEL,
            max_threads: 2,
            max_delta_bytes: MAX_DELTA_PAYLOAD_BYTES,
        };
        let dec_opts = DeltaDecodeOptions {
            max_threads: 2,
            ..Default::default()
        };
        assert!(matches!(
            encode_delta_to_file(
                &base_path,
                &base_digest,
                &target_path,
                &target_digest,
                &opts,
                &delta_path,
            )
            .unwrap(),
            DeltaEncodeOutcome::Encoded(_)
        ));
        let delta_bytes = fs::read(&delta_path).unwrap();
        assert_eq!(&delta_bytes[..8], DELTA_MAGIC_V3);
        let header = decode_header(&delta_bytes).unwrap();
        assert_eq!(header.stripe_count, 4);

        // (a) Copy stripe (stripe 1: compressed_len == 0) with base_offset + raw_len > base_size.
        let mut bad_copy_offset = delta_bytes.clone();
        let stripe1_off = DELTA_HEADER_BYTES + STRIPE_ENTRY_V3_BYTES;
        let bad_off = (base_bytes.len() as u64) - 1024;
        bad_copy_offset[stripe1_off + 8..stripe1_off + 16].copy_from_slice(&bad_off.to_le_bytes());
        assert!(matches!(
            decode_delta_to_file(
                &base_path,
                &base_digest,
                &target_digest,
                target_size,
                DeltaSource::Bytes(&bad_copy_offset),
                &dec_opts,
                &out_path,
            ),
            Err(DeltaError::InvalidHeader(_))
        ));

        // (b) Compressed stripe (stripe 0: compressed_len > 0) with non-zero base_offset.
        let mut bad_comp_offset = delta_bytes.clone();
        let stripe0_off = DELTA_HEADER_BYTES;
        bad_comp_offset[stripe0_off + 8..stripe0_off + 16].copy_from_slice(&1u64.to_le_bytes());
        assert!(matches!(
            decode_delta_to_file(
                &base_path,
                &base_digest,
                &target_digest,
                target_size,
                DeltaSource::Bytes(&bad_comp_offset),
                &dec_opts,
                &out_path,
            ),
            Err(DeltaError::InvalidHeader(_))
        ));

        // (c) Truncated stripe table (< header + 16 * stripe_count).
        let truncated_len = DELTA_HEADER_BYTES + STRIPE_ENTRY_V3_BYTES * 4 - 1;
        assert!(matches!(
            decode_delta_to_file(
                &base_path,
                &base_digest,
                &target_digest,
                target_size,
                DeltaSource::Bytes(&delta_bytes[..truncated_len]),
                &dec_opts,
                &out_path,
            ),
            Err(DeltaError::InvalidHeader(_))
        ));

        // (d) Copy stripe (stripe 1: compressed_len == 0) with base_offset == u64::MAX (overflow check).
        let mut overflow_copy_offset = delta_bytes.clone();
        overflow_copy_offset[stripe1_off + 8..stripe1_off + 16]
            .copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(matches!(
            decode_delta_to_file(
                &base_path,
                &base_digest,
                &target_digest,
                target_size,
                DeltaSource::Bytes(&overflow_copy_offset),
                &dec_opts,
                &out_path,
            ),
            Err(DeltaError::InvalidHeader(_))
        ));
    }

    #[test]
    fn encode_with_subtrees_skips_unchanged_stripes_and_rejects_poisoned_cvs() {
        let tmp = TempDir::new().unwrap();
        let base_len = 34 * 1024 * 1024usize;
        let base_bytes = make_deterministic_bytes(base_len, 0x9999);
        let base_path = tmp.path().join("base_34m.bin");
        fs::write(&base_path, &base_bytes).unwrap();
        let base_file = File::open(&base_path).unwrap();
        let (base_hash, base_cvs) =
            hash_file_parallel_pread_with_subtrees(&base_file, base_len as u64, 4).unwrap();
        let base_digest = format_hex_digest(base_hash.as_bytes());
        assert_eq!(base_cvs.len(), 3);

        // Mutate 1 byte in stripe 1 (offset 17 MiB).
        let mut target_bytes = base_bytes.clone();
        target_bytes[17 * 1024 * 1024] ^= 0x01;
        let target_path = tmp.path().join("target_34m.bin");
        fs::write(&target_path, &target_bytes).unwrap();
        let target_file = File::open(&target_path).unwrap();
        let (target_hash, target_cvs) =
            hash_file_parallel_pread_with_subtrees(&target_file, target_bytes.len() as u64, 4)
                .unwrap();
        let target_digest = format_hex_digest(target_hash.as_bytes());
        assert_eq!(target_cvs.len(), 3);

        let opts = DeltaEncodeOptions::default();
        assert_eq!(opts.stripe_size, DEFAULT_STRIPE_SIZE);
        let dec_opts = DeltaDecodeOptions::default();

        // 1. Valid subtree CVs produce SHDCBD02 with 2 identical stripes (0 and 2) and 1 compressed (1).
        let delta_path = tmp.path().join("delta_subtree.shdcbd");
        let encoded = match encode_delta_to_file_with_subtrees(
            &base_path,
            &base_digest,
            &target_path,
            &target_digest,
            Some(&base_cvs),
            Some(&target_cvs),
            &opts,
            &delta_path,
        )
        .unwrap()
        {
            DeltaEncodeOutcome::Encoded(e) => e,
            DeltaEncodeOutcome::AbortedBudgetExceeded => panic!("unexpected abort"),
        };
        assert_eq!(encoded.stripe_count, 3);
        let delta_bytes = fs::read(&delta_path).unwrap();
        assert_eq!(&delta_bytes[..8], DELTA_MAGIC_V2);

        let read_comp_len = |bytes: &[u8], idx: usize| -> u32 {
            let off = DELTA_HEADER_BYTES + idx * STRIPE_ENTRY_BYTES;
            u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap())
        };
        assert_eq!(read_comp_len(&delta_bytes, 0), 0);
        assert!(read_comp_len(&delta_bytes, 1) > 0);
        assert_eq!(read_comp_len(&delta_bytes, 2), 0);

        let out_path = tmp.path().join("out_subtree.bin");
        decode_delta_to_file(
            &base_path,
            &base_digest,
            &target_digest,
            target_bytes.len() as u64,
            DeltaSource::Bytes(&delta_bytes),
            &dec_opts,
            &out_path,
        )
        .unwrap();
        assert_eq!(fs::read(&out_path).unwrap(), target_bytes);

        // 2. Poisoned CV (flip 1 byte in base_cvs[0]) falls back to streaming memcmp and produces
        // the exact same valid delta.
        let mut poisoned_base_cvs = base_cvs.clone();
        poisoned_base_cvs[0][0] ^= 0xff;
        let delta_poisoned_path = tmp.path().join("delta_poisoned.shdcbd");
        assert!(matches!(
            encode_delta_to_file_with_subtrees(
                &base_path,
                &base_digest,
                &target_path,
                &target_digest,
                Some(&poisoned_base_cvs),
                Some(&target_cvs),
                &opts,
                &delta_poisoned_path,
            )
            .unwrap(),
            DeltaEncodeOutcome::Encoded(_)
        ));
        let delta_poisoned_bytes = fs::read(&delta_poisoned_path).unwrap();
        assert_eq!(delta_poisoned_bytes, delta_bytes);

        // 3. Truncated target (33 MiB vs 34 MiB base): final stripe length differs, so it must
        // never be falsely marked identical even though stripes 0 and 1 match.
        let trunc_target_bytes = base_bytes[..33 * 1024 * 1024].to_vec();
        let trunc_target_path = tmp.path().join("target_33m.bin");
        fs::write(&trunc_target_path, &trunc_target_bytes).unwrap();
        let trunc_file = File::open(&trunc_target_path).unwrap();
        let (trunc_hash, trunc_cvs) =
            hash_file_parallel_pread_with_subtrees(&trunc_file, trunc_target_bytes.len() as u64, 4)
                .unwrap();
        let trunc_digest = format_hex_digest(trunc_hash.as_bytes());

        let delta_trunc_path = tmp.path().join("delta_trunc_33m.shdcbd");
        let encoded_trunc = match encode_delta_to_file_with_subtrees(
            &base_path,
            &base_digest,
            &trunc_target_path,
            &trunc_digest,
            Some(&base_cvs),
            Some(&trunc_cvs),
            &opts,
            &delta_trunc_path,
        )
        .unwrap()
        {
            DeltaEncodeOutcome::Encoded(e) => e,
            DeltaEncodeOutcome::AbortedBudgetExceeded => panic!("unexpected abort"),
        };
        assert_eq!(encoded_trunc.stripe_count, 3);
        let delta_trunc_bytes = fs::read(&delta_trunc_path).unwrap();
        assert_eq!(&delta_trunc_bytes[..8], DELTA_MAGIC_V2);
        assert_eq!(read_comp_len(&delta_trunc_bytes, 0), 0);
        assert_eq!(read_comp_len(&delta_trunc_bytes, 1), 0);
        assert!(read_comp_len(&delta_trunc_bytes, 2) > 0);

        let out_trunc_path = tmp.path().join("out_trunc_33m.bin");
        decode_delta_to_file(
            &base_path,
            &base_digest,
            &trunc_digest,
            trunc_target_bytes.len() as u64,
            DeltaSource::Bytes(&delta_trunc_bytes),
            &dec_opts,
            &out_trunc_path,
        )
        .unwrap();
        assert_eq!(fs::read(&out_trunc_path).unwrap(), trunc_target_bytes);
    }

    #[test]
    fn decode_work_order_prioritizes_largest_zstd_then_shifted_then_identical() {
        let plans = vec![
            // 0: identical same-offset
            DecodedStripePlan {
                delta_offset: 0,
                compressed_len: 0,
                raw_len: 1024,
                target_offset: 0,
                base_offset: 0,
            },
            // 1: shifted copy
            DecodedStripePlan {
                delta_offset: 0,
                compressed_len: 0,
                raw_len: 1024,
                target_offset: 1024,
                base_offset: 2048,
            },
            // 2: small Zstd
            DecodedStripePlan {
                delta_offset: 0,
                compressed_len: 100,
                raw_len: 1024,
                target_offset: 2048,
                base_offset: 2048,
            },
            // 3: identical same-offset
            DecodedStripePlan {
                delta_offset: 0,
                compressed_len: 0,
                raw_len: 1024,
                target_offset: 3072,
                base_offset: 3072,
            },
            // 4: large Zstd
            DecodedStripePlan {
                delta_offset: 100,
                compressed_len: 5000,
                raw_len: 1024,
                target_offset: 4096,
                base_offset: 4096,
            },
            // 5: shifted copy
            DecodedStripePlan {
                delta_offset: 0,
                compressed_len: 0,
                raw_len: 1024,
                target_offset: 5120,
                base_offset: 6144,
            },
        ];

        assert_eq!(build_decode_work_order(&plans), vec![4, 2, 1, 5, 0, 3]);
    }
}
