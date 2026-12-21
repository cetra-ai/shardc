use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::Instant;

use zstd::zstd_safe::{CCtx, CParameter, DCtx, DParameter, compress_bound, get_error_name};

pub const DELTA_MAGIC: &[u8; 8] = b"SHDCBD01";
pub const DELTA_HEADER_BYTES: usize = 8 + 32 + 32 + 8 + 8 + 4 + 4 + 1 + 3 + 4; // 104 bytes (3 reserved zero bytes for alignment)
pub const STRIPE_ENTRY_BYTES: usize = 8; // compressed_len: u32 + raw_len: u32

pub const DEFAULT_STRIPE_SIZE: u32 = 64 * 1024 * 1024; // 64 MiB
pub const MIN_STRIPE_SIZE: u32 = 1024 * 1024; // 1 MiB
pub const MAX_STRIPE_SIZE: u32 = 128 * 1024 * 1024; // 128 MiB

pub const DEFAULT_OVERLAP_BYTES: u32 = 16 * 1024 * 1024; // 16 MiB
pub const MAX_OVERLAP_BYTES: u32 = 64 * 1024 * 1024; // 64 MiB

pub const DEFAULT_WINDOW_LOG: u8 = 27; // 128 MiB
pub const MIN_WINDOW_LOG: u8 = 20; // 1 MiB
pub const MAX_WINDOW_LOG: u8 = 27; // 128 MiB

pub const MAX_DELTA_TARGET_BYTES: u64 = 4 * 1024 * 1024 * 1024; // 4 GiB (matches MAX_BINARY_BLOB_BYTES)
pub const MAX_DELTA_STRIPES: u32 = 4_096;
pub const MAX_DELTA_PAYLOAD_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB
pub const DEFAULT_COMPRESSION_LEVEL: i32 = 1;
pub const DEFAULT_MAX_ENCODE_THREADS: usize = 16;
pub const DEFAULT_MAX_DECODE_THREADS: usize = 8;

const VERIFY_HASH_CHUNK_BYTES: usize = 256 * 1024;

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
}

impl Default for DeltaDecodeOptions {
    fn default() -> Self {
        Self {
            max_threads: DEFAULT_MAX_DECODE_THREADS,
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

/// Serializes a `DeltaHeader` into its fixed 104-byte little-endian wire representation.
pub fn encode_header(header: &DeltaHeader) -> [u8; DELTA_HEADER_BYTES] {
    let mut buf = [0u8; DELTA_HEADER_BYTES];
    buf[0..8].copy_from_slice(DELTA_MAGIC);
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

/// Parses and validates a `DeltaHeader` from a byte slice of at least `DELTA_HEADER_BYTES`.
pub fn decode_header(bytes: &[u8]) -> Result<DeltaHeader, DeltaError> {
    if bytes.len() < DELTA_HEADER_BYTES {
        return Err(DeltaError::InvalidHeader(format!(
            "header too short: {} bytes (expected at least {DELTA_HEADER_BYTES})",
            bytes.len()
        )));
    }
    if &bytes[0..8] != DELTA_MAGIC {
        return Err(DeltaError::InvalidHeader(
            "magic mismatch (expected SHDCBD01)".to_string(),
        ));
    }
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
    Ok(header)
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

/// Encodes a binary delta from `base_path` to `target_path` using parallel striped Zstd prefix
/// dictionaries, writing the `SHARDC_DELTA_V1` container to `output_delta_path`.
pub fn encode_delta_to_file(
    base_path: &Path,
    base_digest_hex: &str,
    target_path: &Path,
    target_digest_hex: &str,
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
    let stripes: Vec<Mutex<Option<(Box<[u8]>, u32)>>> =
        (0..stripe_count).map(|_| Mutex::new(None)).collect();

    std::thread::scope(|scope| {
        for _ in 0..worker_count {
            scope.spawn(|| {
                let mut target_buf = Vec::<u8>::new();
                let mut ref_buf = Vec::<u8>::new();
                let mut comp_scratch =
                    Vec::<u8>::with_capacity(compress_bound(options.stripe_size as usize));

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
                    let (ref_start, ref_end) = stripe_reference_window(
                        idx,
                        options.stripe_size,
                        options.overlap_bytes,
                        base_size,
                    );
                    let ref_len = (ref_end - ref_start) as usize;

                    target_buf.resize(raw_len as usize, 0);
                    if let Err(e) =
                        crate::platform::file_read_exact_at(&target_file, &mut target_buf, target_start)
                    {
                        record_first_err(&first_err, DeltaError::Io(e));
                        aborted.store(true, Ordering::Relaxed);
                        break;
                    }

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
                        // Fresh CCtx per iteration: `CCtx<'a>` borrows `&ref_buf` until drop, so it
                        // must be dropped before `ref_buf.resize(...)` on the next stripe.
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
                    *slot = Some((boxed, raw_len));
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
    for (idx, mutex_slot) in stripes.into_iter().enumerate() {
        let entry = mutex_slot
            .into_inner()
            .unwrap_or_else(|e| e.into_inner())
            .ok_or_else(|| DeltaError::Codec {
                stripe_index: idx as u32,
                message: "missing encoded stripe output".to_string(),
            })?;
        owned_stripes.push(entry);
    }

    let out_file = File::create(output_delta_path)?;
    let mut writer = HashingWriter::new(BufWriter::new(out_file));

    writer.write_all(&encode_header(&header))?;
    for (idx, (comp_bytes, raw_len)) in owned_stripes.iter().enumerate() {
        let comp_len = u32::try_from(comp_bytes.len()).map_err(|_| DeltaError::Codec {
            stripe_index: idx as u32,
            message: format!("compressed stripe length {} overflows u32", comp_bytes.len()),
        })?;
        writer.write_all(&comp_len.to_le_bytes())?;
        writer.write_all(&raw_len.to_le_bytes())?;
    }
    for (comp_bytes, _) in &owned_stripes {
        writer.write_all(comp_bytes)?;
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
}

/// Decodes a `SHARDC_DELTA_V1` delta from `delta_source` against `base_path` into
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

    let header = decode_header(&header_buf)?;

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

    let table_bytes = u64::from(header.stripe_count) * STRIPE_ENTRY_BYTES as u64;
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
        let base = i as usize * STRIPE_ENTRY_BYTES;
        let compressed_len =
            u32::from_le_bytes(table_buf[base..base + 4].try_into().expect("4 bytes"));
        let raw_len =
            u32::from_le_bytes(table_buf[base + 4..base + 8].try_into().expect("4 bytes"));

        let expected_raw_len =
            expected_raw_len_for_stripe(i, header.stripe_size, header.target_size);
        if raw_len == 0 || raw_len != expected_raw_len {
            return Err(DeltaError::InvalidHeader(format!(
                "stripe {i} raw_len {raw_len} != expected {expected_raw_len}"
            )));
        }
        if compressed_len == 0 {
            return Err(DeltaError::InvalidHeader(format!(
                "stripe {i} has zero compressed_len"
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

    let mut out_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(output_target_path)?;
    out_file.set_len(header.target_size)?;

    let available_parallelism = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let worker_count = options
        .max_threads
        .min(available_parallelism)
        .min(header.stripe_count as usize)
        .max(1);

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
                let mut comp_buf = Vec::<u8>::new();
                let mut ref_buf = Vec::<u8>::new();
                let mut raw_buf = Vec::<u8>::new();

                loop {
                    if failed.load(Ordering::Relaxed) {
                        break;
                    }
                    let idx = next_stripe.fetch_add(1, Ordering::Relaxed);
                    if idx >= header.stripe_count {
                        break;
                    }

                    let plan = plans_ref[idx as usize];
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

                    if let Err(e) = write_all_at_portable(&out_file, plan.target_offset, &raw_buf) {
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

    out_file.flush()?;
    out_file.seek(SeekFrom::Start(0))?;

    let mut hasher = blake3::Hasher::new();
    let mut chunk = vec![0u8; VERIFY_HASH_CHUNK_BYTES];
    let mut total_hashed = 0u64;
    loop {
        let n = out_file.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        hasher.update(&chunk[..n]);
        total_hashed = total_hashed.saturating_add(n as u64);
    }

    if total_hashed != expected_target_size {
        return Err(DeltaError::TargetSizeMismatch {
            expected: expected_target_size,
            actual: total_hashed,
        });
    }

    let actual_digest_hash = hasher.finalize();
    if actual_digest_hash.as_bytes() != &expected_target_digest {
        return Err(DeltaError::TargetDigestMismatch {
            expected: expected_target_digest_hex.to_string(),
            actual: format_hex_digest(actual_digest_hash.as_bytes()),
        });
    }

    Ok(())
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
        let dec_opts = DeltaDecodeOptions { max_threads: 4 };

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
        let dec_opts = DeltaDecodeOptions { max_threads: 4 };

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
        let dec_opts = DeltaDecodeOptions { max_threads: 2 };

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
        let dec_opts = DeltaDecodeOptions { max_threads: 2 };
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
}
