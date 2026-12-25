use std::fs::{self, FileTimes};
use std::io::{Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use tempfile::NamedTempFile;

use crate::cas::CasStore;

pub const STUB_MAGIC: &[u8; 8] = b"MRSTUB01";
/// Fixed byte length of every canonical `MRSTUB01` stub file on disk:
/// - `[0..8]`   : magic `b"MRSTUB01"` (8 bytes)
/// - `[8]`      : `artifact_kind` u8 (`0=Other, 1=Rlib, 2=Rmeta, 3=So, 4=Dylib, 5=Dll`)
/// - `[9]`      : `is_executable` u8 (`0` or `1`)
/// - `[10]`     : `has_linked_glibc` u8 (`0` or `1`)
/// - `[11]`     : `reserved` u8 (must be `0`)
/// - `[12..20]` : `size_bytes` u64 little-endian
/// - `[20..24]` : `linked_glibc_major` u32 LE (`0` when `has_linked_glibc == 0`)
/// - `[24..28]` : `linked_glibc_minor` u32 LE (`0` when `has_linked_glibc == 0`)
/// - `[28..92]` : `digest` 64-byte lowercase ASCII BLAKE3 hex of real artifact bytes
/// - `[92..108]`: 16-byte integrity checksum = first 16 bytes of `blake3::hash(&buf[0..92])`
pub const STUB_FILE_LEN: usize = 108;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StubArtifactKind {
    Other = 0,
    Rlib = 1,
    Rmeta = 2,
    So = 3,
    Dylib = 4,
    Dll = 5,
}

impl StubArtifactKind {
    /// Classifies an artifact kind from a path's extension.
    pub fn from_path(path: &Path) -> Self {
        match path.extension().and_then(|e| e.to_str()) {
            Some("rlib") => Self::Rlib,
            Some("rmeta") => Self::Rmeta,
            Some("so") => Self::So,
            Some("dylib") => Self::Dylib,
            Some(ext) if ext.eq_ignore_ascii_case("dll") => Self::Dll,
            _ => Self::Other,
        }
    }

    /// Decodes a `StubArtifactKind` from its 1-byte wire tag.
    pub fn from_tag(tag: u8) -> anyhow::Result<Self> {
        match tag {
            0 => Ok(Self::Other),
            1 => Ok(Self::Rlib),
            2 => Ok(Self::Rmeta),
            3 => Ok(Self::So),
            4 => Ok(Self::Dylib),
            5 => Ok(Self::Dll),
            _ => anyhow::bail!("invalid MRSTUB01 artifact_kind tag: {tag}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StubMetadata {
    pub digest: String,
    pub size_bytes: u64,
    pub is_executable: bool,
    pub artifact_kind: StubArtifactKind,
    pub linked_glibc: Option<(u32, u32)>,
}

/// Returns `true` when `rel_path`'s file name ends with `.rcgu.o` (split-debuginfo
/// CGU object emitted alongside `.rlib` on Darwin `-C split-debuginfo=unpacked`).
/// Generic `.o` files (e.g. `foo.o`) and bare `.rcgu.o` return `false`.
pub fn is_rcgu_object_output(rel_path: &str) -> bool {
    Path::new(rel_path)
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| name.len() > ".rcgu.o".len() && name.ends_with(".rcgu.o"))
}

/// Returns `true` when `rel_path` has a stub-eligible intermediate extension
/// (`.rlib`, `.rmeta`, `.so`, `.dylib`) or is a `*.rcgu.o` split-debuginfo CGU object.
/// Never returns `true` for `.d` dep-info files, `.a` staticlibs, generic `.o` files,
/// or extensionless binaries.
pub fn is_stub_eligible_output(rel_path: &str) -> bool {
    matches!(
        Path::new(rel_path).extension().and_then(|e| e.to_str()),
        Some("rlib" | "rmeta" | "so" | "dylib")
    ) || is_rcgu_object_output(rel_path)
}

/// Returns `true` when `rel_path` has a `.dwo` extension (Linux Split DWARF sidecar).
pub fn is_dwo_output(rel_path: &str) -> bool {
    Path::new(rel_path)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext == "dwo")
}

/// Sums output sizes excluding `.dwo` sidecars for `max_cached_binary_bytes` policy checks
/// consistently across worker, coordinator, and client daemon `local_ac`.
pub fn binary_cache_policy_output_bytes(outputs: &[crate::proto::OutputFile]) -> u64 {
    outputs
        .iter()
        .filter(|o| !is_dwo_output(&o.rel_path))
        .fold(0u64, |acc, o| acc.saturating_add(o.size_bytes))
}

pub const EXEC_STUB_HEADER: &str = "# SHARDC_EXEC_STUB_V1";
pub const MAX_EXEC_STUB_BYTES: usize = 512;
pub const MAX_EXEC_STUB_SHEBANG_PATH_BYTES: usize = 120;

pub const PE_EXEC_STUB_MAGIC: &[u8; 16] = b"SHARDC_PE_STUBV1";
pub const PE_EXEC_STUB_FOOTER_LEN: usize = 20; // u32 LE payload_len + 16-byte magic
pub const MAX_PE_EXEC_STUB_TRAILER_BYTES: usize = 4096;
pub const MAX_PE_EXEC_STUB_BYTES: usize = 256 * 1024;
pub const PE_EXEC_STUB_INTERNAL_SUBCOMMAND: &str = "__internal-exec-stub";

#[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
pub const EMBEDDED_PE_TRAMPOLINE: Option<&[u8]> =
    Some(include_bytes!(concat!(env!("OUT_DIR"), "/pe_trampoline.exe")));

#[cfg(not(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
pub const EMBEDDED_PE_TRAMPOLINE: Option<&[u8]> = None;

#[derive(Debug, Clone, Copy)]
pub enum ExecStubTarget<'a> {
    UnixShebang {
        shebang: &'a Path,
        coordinator_url: &'a str,
    },
    WindowsPe {
        trampoline: &'a [u8],
        coordinator_url: &'a str,
        target_hint: Option<&'a str>,
    },
}

impl<'a> ExecStubTarget<'a> {
    pub fn coordinator_url(&self) -> &'a str {
        match self {
            Self::UnixShebang {
                coordinator_url, ..
            }
            | Self::WindowsPe {
                coordinator_url, ..
            } => coordinator_url,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecStubMetadata {
    pub digest: String,
    pub size_bytes: u64,
    pub coordinator_url: String,
}

/// Returns `true` for linked executable outputs eligible for `SHARDC_EXEC_STUB_V1`:
/// `is_executable` is `true`, `!is_stub_eligible_output(rel_path)`, `!rel_path.contains(".dSYM/")`,
/// filename does not contain `".so."` (versioned shared library), and extension is not one of
/// `rlib | rmeta | so | dylib | dll | lib | exp | d | pdb | a | o | dwo | bc | wasm`
/// (case-insensitive).
pub fn is_exec_stub_eligible_output(rel_path: &str, is_executable: bool) -> bool {
    if !is_executable || is_stub_eligible_output(rel_path) || rel_path.contains(".dSYM/") {
        return false;
    }
    let path = Path::new(rel_path);
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if file_name.contains(".so.") {
        return false;
    }
    if let Some(ext) = path.extension().and_then(|e| e.to_str())
        && matches!(
            ext.to_ascii_lowercase().as_str(),
            "rlib"
                | "rmeta"
                | "so"
                | "dylib"
                | "dll"
                | "lib"
                | "exp"
                | "d"
                | "pdb"
                | "a"
                | "o"
                | "dwo"
                | "bc"
                | "wasm"
        )
    {
        return false;
    }
    true
}

pub fn is_valid_exec_stub_coordinator_url(coordinator_url: &str) -> bool {
    !coordinator_url.is_empty()
        && !coordinator_url
            .chars()
            .any(|c| c.is_ascii_whitespace() || c.is_ascii_control() || c.is_whitespace() || c.is_control())
}

/// Computes the 32-char lowercase hex BLAKE3 checksum over canonical lines 2..=5:
/// `format!("{EXEC_STUB_HEADER}\n# digest={digest}\n# size={size_bytes}\n# coordinator={coordinator_url}\n")`
/// (first 16 bytes of BLAKE3 hash = 32 hex chars).
pub fn compute_exec_stub_checksum(digest: &str, size_bytes: u64, coordinator_url: &str) -> String {
    let payload = format!(
        "{EXEC_STUB_HEADER}\n# digest={digest}\n# size={size_bytes}\n# coordinator={coordinator_url}\n"
    );
    let hash = blake3::hash(payload.as_bytes());
    hash.to_hex().as_str()[..32].to_string()
}

/// Parses a `SHARDC_EXEC_STUB_V1` shebang stub strictly:
/// - `bytes.len() <= MAX_EXEC_STUB_BYTES` and starts with `b"#!"`
/// - Exactly 6 non-empty lines (optional trailing `\n`, no extra lines):
///   - Line 1: `#!<path>` (non-empty path)
///   - Line 2: `# SHARDC_EXEC_STUB_V1`
///   - Line 3: `# digest=<64_hex>` (validated via `CasStore::validate_digest`)
///   - Line 4: `# size=<u64>`
///   - Line 5: `# coordinator=<non-empty, no whitespace/control chars>`
///   - Line 6: `# checksum=<32_hex>` matching `compute_exec_stub_checksum(digest, size, coordinator)`
pub fn parse_exec_stub_bytes(bytes: &[u8]) -> Option<ExecStubMetadata> {
    if bytes.is_empty() || bytes.len() > MAX_EXEC_STUB_BYTES || !bytes.starts_with(b"#!") {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let body = text.strip_suffix('\n').unwrap_or(text);
    let mut lines = body.split('\n');
    let line1 = lines.next()?;
    let line2 = lines.next()?;
    let line3 = lines.next()?;
    let line4 = lines.next()?;
    let line5 = lines.next()?;
    let line6 = lines.next()?;
    if lines.next().is_some() {
        return None;
    }

    let shebang_target = line1.strip_prefix("#!")?;
    if shebang_target.is_empty() || shebang_target.bytes().any(|b| b == 0 || b.is_ascii_control()) {
        return None;
    }
    if line2 != EXEC_STUB_HEADER {
        return None;
    }
    let digest = line3.strip_prefix("# digest=")?;
    CasStore::validate_digest(digest).ok()?;

    let size_str = line4.strip_prefix("# size=")?;
    if size_str.is_empty() || !size_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let size_bytes: u64 = size_str.parse().ok()?;

    let coordinator_url = line5.strip_prefix("# coordinator=")?;
    if !is_valid_exec_stub_coordinator_url(coordinator_url) {
        return None;
    }

    let checksum = line6.strip_prefix("# checksum=")?;
    if checksum.len() != 32 || !checksum.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let expected_checksum = compute_exec_stub_checksum(digest, size_bytes, coordinator_url);
    if checksum != expected_checksum {
        return None;
    }

    Some(ExecStubMetadata {
        digest: digest.to_string(),
        size_bytes,
        coordinator_url: coordinator_url.to_string(),
    })
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PeExecStubTrailer {
    version: u32,
    digest: String,
    size_bytes: u64,
    coordinator_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    target_hint: Option<String>,
    checksum: String,
}

/// Computes the 32-char lowercase hex BLAKE3 checksum over canonical `SHARDC_PE_STUB_V1` fields:
/// `format!("SHARDC_PE_STUB_V1\ndigest={digest}\nsize={size_bytes}\ncoordinator={coordinator_url}\ntarget={}\n", target_hint.unwrap_or(""))`
/// (first 16 bytes of BLAKE3 hash = 32 hex chars).
pub fn compute_pe_exec_stub_checksum(
    digest: &str,
    size_bytes: u64,
    coordinator_url: &str,
    target_hint: Option<&str>,
) -> String {
    let payload = format!(
        "SHARDC_PE_STUB_V1\ndigest={digest}\nsize={size_bytes}\ncoordinator={coordinator_url}\ntarget={}\n",
        target_hint.unwrap_or("")
    );
    let hash = blake3::hash(payload.as_bytes());
    hash.to_hex().as_str()[..32].to_string()
}

/// Encodes a `SHARDC_PE_STUB_V1` Windows PE thin-binary stub from `trampoline` and `meta`:
/// `[trampoline][trailer_json][payload_len:u32 LE][PE_EXEC_STUB_MAGIC]`.
pub fn encode_pe_exec_stub_bytes(
    trampoline: &[u8],
    meta: &ExecStubMetadata,
    target_hint: Option<&str>,
) -> anyhow::Result<Vec<u8>> {
    anyhow::ensure!(
        trampoline.len() >= 64 && trampoline.starts_with(b"MZ"),
        "invalid PE trampoline: expected >= 64 bytes starting with MZ (got {} bytes)",
        trampoline.len()
    );
    anyhow::ensure!(
        !trampoline.ends_with(PE_EXEC_STUB_MAGIC),
        "PE trampoline already ends with SHARDC_PE_STUB_V1 magic"
    );
    CasStore::validate_digest(&meta.digest)?;
    anyhow::ensure!(
        is_valid_exec_stub_coordinator_url(&meta.coordinator_url),
        "invalid SHARDC_PE_STUB_V1 coordinator URL: {:?}",
        meta.coordinator_url
    );
    if let Some(hint) = target_hint {
        anyhow::ensure!(
            crate::toolchain::validate_toolchain_spec(hint),
            "invalid SHARDC_PE_STUB_V1 target hint: {:?}",
            hint
        );
    }

    let checksum = compute_pe_exec_stub_checksum(
        &meta.digest,
        meta.size_bytes,
        &meta.coordinator_url,
        target_hint,
    );
    let trailer = PeExecStubTrailer {
        version: 1,
        digest: meta.digest.clone(),
        size_bytes: meta.size_bytes,
        coordinator_url: meta.coordinator_url.clone(),
        target_hint: target_hint.map(str::to_string),
        checksum,
    };
    let trailer_json = serde_json::to_vec(&trailer)?;
    anyhow::ensure!(
        !trailer_json.is_empty() && trailer_json.len() <= MAX_PE_EXEC_STUB_TRAILER_BYTES,
        "SHARDC_PE_STUB_V1 trailer JSON length {} out of bounds (1..={})",
        trailer_json.len(),
        MAX_PE_EXEC_STUB_TRAILER_BYTES
    );
    let total_len = trampoline.len() + trailer_json.len() + PE_EXEC_STUB_FOOTER_LEN;
    anyhow::ensure!(
        total_len <= MAX_PE_EXEC_STUB_BYTES,
        "rendered SHARDC_PE_STUB_V1 exceeds {} bytes ({} bytes)",
        MAX_PE_EXEC_STUB_BYTES,
        total_len
    );

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(trampoline);
    out.extend_from_slice(&trailer_json);
    out.extend_from_slice(&(trailer_json.len() as u32).to_le_bytes());
    out.extend_from_slice(PE_EXEC_STUB_MAGIC);
    Ok(out)
}

/// Returns `true` when `bytes` has a PE `MZ` header and ends with the `SHARDC_PE_STUBV1` magic footer.
pub fn has_pe_exec_stub_magic_bytes(bytes: &[u8]) -> bool {
    bytes.len() >= 64 + PE_EXEC_STUB_FOOTER_LEN
        && bytes.starts_with(b"MZ")
        && bytes.ends_with(PE_EXEC_STUB_MAGIC)
}

fn parse_pe_exec_stub_trailer_json(json_bytes: &[u8]) -> Option<ExecStubMetadata> {
    let trailer: PeExecStubTrailer = serde_json::from_slice(json_bytes).ok()?;
    if trailer.version != 1 {
        return None;
    }
    CasStore::validate_digest(&trailer.digest).ok()?;
    if !is_valid_exec_stub_coordinator_url(&trailer.coordinator_url) {
        return None;
    }
    if let Some(ref hint) = trailer.target_hint
        && !crate::toolchain::validate_toolchain_spec(hint)
    {
        return None;
    }
    if trailer.checksum.len() != 32
        || !trailer
            .checksum
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let expected_checksum = compute_pe_exec_stub_checksum(
        &trailer.digest,
        trailer.size_bytes,
        &trailer.coordinator_url,
        trailer.target_hint.as_deref(),
    );
    if trailer.checksum != expected_checksum {
        return None;
    }
    Some(ExecStubMetadata {
        digest: trailer.digest,
        size_bytes: trailer.size_bytes,
        coordinator_url: trailer.coordinator_url,
    })
}

/// Strictly parses and verifies a `SHARDC_PE_STUB_V1` stub byte slice.
pub fn parse_pe_exec_stub_bytes(bytes: &[u8]) -> Option<ExecStubMetadata> {
    if bytes.len() > MAX_PE_EXEC_STUB_BYTES || !has_pe_exec_stub_magic_bytes(bytes) {
        return None;
    }
    let len_start = bytes.len() - PE_EXEC_STUB_FOOTER_LEN;
    let payload_len =
        u32::from_le_bytes(bytes[len_start..len_start + 4].try_into().ok()?) as usize;
    if payload_len == 0 || payload_len > MAX_PE_EXEC_STUB_TRAILER_BYTES {
        return None;
    }
    if bytes.len() < 64 + PE_EXEC_STUB_FOOTER_LEN + payload_len {
        return None;
    }
    let end = len_start;
    let start = end - payload_len;
    parse_pe_exec_stub_trailer_json(&bytes[start..end])
}

/// Atomically writes a `SHARDC_PE_STUB_V1` PE stub file at `dest`.
pub fn write_pe_exec_stub_atomic(
    dest: &Path,
    trampoline: &[u8],
    meta: &ExecStubMetadata,
    target_hint: Option<&str>,
) -> anyhow::Result<()> {
    let encoded = encode_pe_exec_stub_bytes(trampoline, meta, target_hint)?;
    let parent = normalized_parent(dest);
    fs::create_dir_all(parent)?;

    let mut tmp = NamedTempFile::new_in(parent)?;
    tmp.write_all(&encoded)?;
    tmp.as_file_mut().flush()?;
    crate::platform::set_file_unix_mode(tmp.as_file(), 0o755)?;
    tmp.into_temp_path().persist(dest).map_err(|e| e.error)?;
    Ok(())
}

/// Fast O(1) tail-probe checking whether `path` (regular file, non-following) starts with `MZ`
/// and ends with `SHARDC_PE_STUBV1`. Intentionally imposes NO upper file size cap so oversized
/// tampered stubs are still detected fail-closed.
pub fn has_pe_exec_stub_magic_file(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.file_type().is_file() || meta.len() < (64 + PE_EXEC_STUB_FOOTER_LEN) as u64 {
        return false;
    }
    let Ok(mut file) = fs::File::open(path) else {
        return false;
    };
    let Ok(open_meta) = file.metadata() else {
        return false;
    };
    if open_meta.len() < (64 + PE_EXEC_STUB_FOOTER_LEN) as u64 {
        return false;
    }
    let mut head = [0u8; 2];
    if file.read_exact(&mut head).is_err() || &head != b"MZ" {
        return false;
    }
    if file
        .seek(SeekFrom::End(-(PE_EXEC_STUB_FOOTER_LEN as i64)))
        .is_err()
    {
        return false;
    }
    let mut footer = [0u8; PE_EXEC_STUB_FOOTER_LEN];
    if file.read_exact(&mut footer).is_err() {
        return false;
    }
    &footer[4..] == PE_EXEC_STUB_MAGIC
}

fn read_pe_exec_stub_from_open_file(
    file: &mut fs::File,
    file_len: u64,
) -> anyhow::Result<Option<ExecStubMetadata>> {
    if file_len < (64 + PE_EXEC_STUB_FOOTER_LEN) as u64 || file_len > MAX_PE_EXEC_STUB_BYTES as u64
    {
        return Ok(None);
    }
    file.seek(SeekFrom::Start(0))?;
    let mut head = [0u8; 2];
    if file.read_exact(&mut head).is_err() || &head != b"MZ" {
        return Ok(None);
    }
    file.seek(SeekFrom::End(-(PE_EXEC_STUB_FOOTER_LEN as i64)))?;
    let mut footer = [0u8; PE_EXEC_STUB_FOOTER_LEN];
    if file.read_exact(&mut footer).is_err() || &footer[4..] != PE_EXEC_STUB_MAGIC {
        return Ok(None);
    }
    let payload_len =
        u32::from_le_bytes(footer[0..4].try_into().expect("4-byte slice")) as usize;
    if payload_len == 0
        || payload_len > MAX_PE_EXEC_STUB_TRAILER_BYTES
        || file_len < (64 + PE_EXEC_STUB_FOOTER_LEN + payload_len) as u64
    {
        return Ok(None);
    }
    file.seek(SeekFrom::End(
        -((PE_EXEC_STUB_FOOTER_LEN + payload_len) as i64),
    ))?;
    let mut trailer_bytes = vec![0u8; payload_len];
    file.read_exact(&mut trailer_bytes)?;
    Ok(parse_pe_exec_stub_trailer_json(&trailer_bytes))
}

/// Reads `path` (non-following via `symlink_metadata`, regular file `1..=MAX_PE_EXEC_STUB_BYTES`)
/// and returns `Ok(Some(meta))` iff it is a valid `SHARDC_EXEC_STUB_V1` or `SHARDC_PE_STUB_V1` stub.
pub fn read_exec_stub_file(path: &Path) -> anyhow::Result<Option<ExecStubMetadata>> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_file() || meta.len() == 0 || meta.len() > MAX_PE_EXEC_STUB_BYTES as u64
    {
        return Ok(None);
    }

    let mut file = fs::File::open(path)?;
    let open_len = file.metadata()?.len();
    if open_len == 0 || open_len > MAX_PE_EXEC_STUB_BYTES as u64 {
        return Ok(None);
    }
    if open_len <= MAX_EXEC_STUB_BYTES as u64 {
        let mut buf = Vec::with_capacity(MAX_EXEC_STUB_BYTES + 1);
        (&file)
            .take((MAX_EXEC_STUB_BYTES + 1) as u64)
            .read_to_end(&mut buf)?;
        if buf.is_empty() {
            return Ok(None);
        }
        if buf.len() <= MAX_EXEC_STUB_BYTES {
            return Ok(parse_exec_stub_bytes(&buf).or_else(|| parse_pe_exec_stub_bytes(&buf)));
        }
        let current_len = file.metadata()?.len();
        return read_pe_exec_stub_from_open_file(&mut file, current_len);
    }
    read_pe_exec_stub_from_open_file(&mut file, open_len)
}

/// Validates that `shebang_path` is absolute, UTF-8, `<= MAX_EXEC_STUB_SHEBANG_PATH_BYTES`,
/// non-empty, and contains no ASCII whitespace or NUL.
pub fn is_valid_exec_stub_shebang_path(shebang_path: &Path) -> bool {
    let Some(s) = shebang_path.to_str() else {
        return false;
    };
    !s.is_empty()
        && shebang_path.is_absolute()
        && s.len() <= MAX_EXEC_STUB_SHEBANG_PATH_BYTES
        && !s
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b == 0)
}

/// Atomically writes a `0o755` `SHARDC_EXEC_STUB_V1` stub file at `dest`
/// (rejecting invalid `shebang_path`, invalid digest, `coordinator_url` that is empty or
/// contains ASCII whitespace/control chars, or rendered output `> MAX_EXEC_STUB_BYTES`).
pub fn write_exec_stub_atomic(
    dest: &Path,
    shebang_path: &Path,
    meta: &ExecStubMetadata,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        is_valid_exec_stub_shebang_path(shebang_path),
        "invalid SHARDC_EXEC_STUB_V1 shebang path: {}",
        shebang_path.display()
    );
    CasStore::validate_digest(&meta.digest)?;
    anyhow::ensure!(
        is_valid_exec_stub_coordinator_url(&meta.coordinator_url),
        "invalid SHARDC_EXEC_STUB_V1 coordinator URL: {:?}",
        meta.coordinator_url
    );

    let shebang_str = shebang_path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("exec stub shebang path must be valid UTF-8"))?;
    let checksum = compute_exec_stub_checksum(&meta.digest, meta.size_bytes, &meta.coordinator_url);
    let rendered = format!(
        "#!{shebang_str}\n{EXEC_STUB_HEADER}\n# digest={}\n# size={}\n# coordinator={}\n# checksum={checksum}\n",
        meta.digest, meta.size_bytes, meta.coordinator_url
    );
    anyhow::ensure!(
        rendered.len() <= MAX_EXEC_STUB_BYTES,
        "rendered SHARDC_EXEC_STUB_V1 exceeds {} bytes ({} bytes)",
        MAX_EXEC_STUB_BYTES,
        rendered.len()
    );

    let parent = normalized_parent(dest);
    fs::create_dir_all(parent)?;

    let mut tmp = NamedTempFile::new_in(parent)?;
    tmp.write_all(rendered.as_bytes())?;
    tmp.as_file_mut().flush()?;
    crate::platform::set_file_unix_mode(tmp.as_file(), 0o755)?;
    tmp.into_temp_path().persist(dest).map_err(|e| e.error)?;
    Ok(())
}

/// Atomically hydrates a `SHARDC_EXEC_STUB_V1` stub at `stub_path` from a verified
/// staged/CAS file at `staged_path` without mutating or unlinking `staged_path`,
/// using `reflink_or_copy_to_dest_atomic(..., is_executable = true, Some(orig_mtime))`.
/// Returns `Ok(false)` if `stub_path` was already hydrated concurrently.
pub fn hydrate_exec_stub_from_file(
    stub_path: &Path,
    expected: &ExecStubMetadata,
    staged_path: &Path,
    verified_digest: &str,
) -> anyhow::Result<bool> {
    if verified_digest != expected.digest {
        anyhow::bail!(
            "staged BLAKE3 digest mismatch for {}: expected {}, got {}",
            stub_path.display(),
            expected.digest,
            verified_digest
        );
    }
    let staged_meta = fs::symlink_metadata(staged_path)?;
    if !staged_meta.file_type().is_file() {
        anyhow::bail!(
            "staged hydration source is not a regular file: {}",
            staged_path.display()
        );
    }
    if staged_meta.len() != expected.size_bytes {
        anyhow::bail!(
            "hydrated byte length mismatch for {}: expected {}, got {}",
            stub_path.display(),
            expected.size_bytes,
            staged_meta.len()
        );
    }

    let Some(orig_mtime) = read_matching_stub_mtime(stub_path, &expected.digest)? else {
        return Ok(false);
    };
    copy_staged_file_to_stub(staged_path, stub_path, true, orig_mtime)?;
    Ok(true)
}

pub const BUILD_SCRIPT_STUB_HEADER: &str = "# SHARDC_BUILD_SCRIPT_STUB_V1";
pub const MAX_BUILD_SCRIPT_STUB_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildScriptStubMetadata {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub barrier_only: bool,
    pub real_sibling_filename: String,
    pub original_real_abs_path: String,
    pub real_binary_digest: String,
    pub build_script_compile_digest: String,
    pub package_sha256: String,
    pub crate_name: String,
    pub crate_version: String,
    pub rustc_release: String,
    pub rustc_commit_hash: String,
    pub host_triple: String,
    pub host_target_profile_dir: String,
    pub rustc_sysroot: Option<String>,
}

fn is_valid_build_script_sibling_filename(name: &str) -> bool {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains(['/', '\\', '\0', '\r', '\n'])
    {
        return false;
    }
    let mut comps = Path::new(name).components();
    matches!(
        (comps.next(), comps.next()),
        (Some(std::path::Component::Normal(_)), None)
    )
}

fn is_valid_build_script_original_abs_path(path: &str) -> bool {
    !path.is_empty() && !path.contains(['\0', '\r', '\n']) && Path::new(path).is_absolute()
}

fn validate_build_script_stub_metadata(meta: &BuildScriptStubMetadata) -> anyhow::Result<()> {
    anyhow::ensure!(
        is_valid_build_script_sibling_filename(&meta.real_sibling_filename),
        "invalid build-script stub real_sibling_filename: {:?}",
        meta.real_sibling_filename
    );
    anyhow::ensure!(
        is_valid_build_script_original_abs_path(&meta.original_real_abs_path),
        "invalid build-script stub original_real_abs_path: {:?}",
        meta.original_real_abs_path
    );
    CasStore::validate_digest(&meta.real_binary_digest)?;
    if !meta.barrier_only {
        CasStore::validate_digest(&meta.build_script_compile_digest)?;
        CasStore::validate_digest(&meta.package_sha256)?;
    }
    Ok(())
}

fn compute_build_script_stub_checksum(payload_json: &str) -> String {
    let signed = format!("{BUILD_SCRIPT_STUB_HEADER}\n# payload={payload_json}\n");
    let hash = blake3::hash(signed.as_bytes());
    hash.to_hex().as_str()[..32].to_string()
}

/// Format (Unix shebang, <= MAX_BUILD_SCRIPT_STUB_BYTES = 16 KiB):
/// Line 1: `#!<shebang_path>\n`
/// Line 2: `# SHARDC_BUILD_SCRIPT_STUB_V1\n`
/// Line 3: `# payload=<single-line compact JSON of BuildScriptStubMetadata>\n`
/// Line 4: `# checksum=<32-hex BLAKE3 of lines 2..=3 with trailing newlines>\n`
pub fn parse_build_script_stub_bytes(bytes: &[u8]) -> Option<BuildScriptStubMetadata> {
    if bytes.is_empty()
        || bytes.len() > MAX_BUILD_SCRIPT_STUB_BYTES
        || !bytes.starts_with(b"#!")
    {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let body = text.strip_suffix('\n').unwrap_or(text);
    let mut lines = body.split('\n');
    let line1 = lines.next()?;
    let line2 = lines.next()?;
    let line3 = lines.next()?;
    let line4 = lines.next()?;
    if lines.next().is_some() {
        return None;
    }

    let shebang_target = line1.strip_prefix("#!")?;
    if shebang_target.is_empty()
        || shebang_target
            .bytes()
            .any(|b| b == 0 || b.is_ascii_control())
    {
        return None;
    }
    if line2 != BUILD_SCRIPT_STUB_HEADER {
        return None;
    }
    let payload_json = line3.strip_prefix("# payload=")?;
    if payload_json.is_empty() || payload_json.contains(['\n', '\r']) {
        return None;
    }
    let checksum = line4.strip_prefix("# checksum=")?;
    if checksum.len() != 32
        || !checksum
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let expected_checksum = compute_build_script_stub_checksum(payload_json);
    if checksum != expected_checksum {
        return None;
    }

    let meta: BuildScriptStubMetadata = serde_json::from_str(payload_json).ok()?;
    validate_build_script_stub_metadata(&meta).ok()?;
    Some(meta)
}

pub fn read_build_script_stub_file(path: &Path) -> anyhow::Result<Option<BuildScriptStubMetadata>> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_file()
        || meta.len() == 0
        || meta.len() > MAX_BUILD_SCRIPT_STUB_BYTES as u64
    {
        return Ok(None);
    }

    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = opts.open(path)?;
    let open_meta = file.metadata()?;
    if !open_meta.is_file()
        || open_meta.len() == 0
        || open_meta.len() > MAX_BUILD_SCRIPT_STUB_BYTES as u64
    {
        return Ok(None);
    }

    let mut buf = Vec::with_capacity(MAX_BUILD_SCRIPT_STUB_BYTES + 1);
    (&file)
        .take((MAX_BUILD_SCRIPT_STUB_BYTES + 1) as u64)
        .read_to_end(&mut buf)?;
    if buf.is_empty() || buf.len() > MAX_BUILD_SCRIPT_STUB_BYTES {
        return Ok(None);
    }
    Ok(parse_build_script_stub_bytes(&buf))
}

/// Opens `path` with `O_NOFOLLOW` on Unix and inspects ONLY the leading header bytes
/// (up to 512 bytes, with NO upper file-size cap — matching `has_pe_exec_stub_magic_file`)
/// so oversized tampered stubs are still detected and rejected without exec looping.
pub fn has_build_script_stub_header(path: &Path) -> bool {
    #[cfg(not(unix))]
    if !fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_file()) {
        return false;
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let Ok(mut file) = opts.open(path) else {
        return false;
    };
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        return false;
    }

    let mut buf = [0u8; 512];
    let mut n = 0;
    while n < buf.len() {
        match file.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(read) => n += read,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return false,
        }
    }
    let head = &buf[..n];
    if !head.starts_with(b"#!") {
        return false;
    }
    let Some(nl_pos) = head.iter().position(|&b| b == b'\n') else {
        return false;
    };
    let line1_target = &head[2..nl_pos];
    if line1_target.is_empty()
        || line1_target
            .iter()
            .any(|&b| b == 0 || b.is_ascii_control())
    {
        return false;
    }
    let rest = &head[nl_pos + 1..];
    let header_bytes = BUILD_SCRIPT_STUB_HEADER.as_bytes();
    rest == header_bytes
        || (rest.starts_with(header_bytes) && rest.get(header_bytes.len()) == Some(&b'\n'))
}

pub fn write_build_script_stub_atomic(
    dest: &Path,
    shebang_path: &Path,
    meta: &BuildScriptStubMetadata,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        is_valid_exec_stub_shebang_path(shebang_path),
        "invalid SHARDC_BUILD_SCRIPT_STUB_V1 shebang path: {}",
        shebang_path.display()
    );
    validate_build_script_stub_metadata(meta)?;

    let payload_json = serde_json::to_string(meta)?;
    anyhow::ensure!(
        !payload_json.is_empty() && !payload_json.contains(['\n', '\r']),
        "invalid SHARDC_BUILD_SCRIPT_STUB_V1 JSON payload"
    );
    let checksum = compute_build_script_stub_checksum(&payload_json);
    let shebang_str = shebang_path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("build-script stub shebang path must be valid UTF-8"))?;
    let rendered = format!(
        "#!{shebang_str}\n{BUILD_SCRIPT_STUB_HEADER}\n# payload={payload_json}\n# checksum={checksum}\n"
    );
    anyhow::ensure!(
        rendered.len() <= MAX_BUILD_SCRIPT_STUB_BYTES,
        "rendered SHARDC_BUILD_SCRIPT_STUB_V1 exceeds {} bytes ({} bytes)",
        MAX_BUILD_SCRIPT_STUB_BYTES,
        rendered.len()
    );

    let parent = normalized_parent(dest);
    fs::create_dir_all(parent)?;

    let mut tmp = NamedTempFile::new_in(parent)?;
    tmp.write_all(rendered.as_bytes())?;
    tmp.as_file_mut().flush()?;
    crate::platform::set_file_unix_mode(tmp.as_file(), 0o755)?;
    tmp.into_temp_path().persist(dest).map_err(|e| e.error)?;
    Ok(())
}

fn normalized_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn read_bounded_stub_candidate(file: fs::File) -> anyhow::Result<Option<Vec<u8>>> {
    let mut buf = Vec::with_capacity(STUB_FILE_LEN + 1);
    file.take((STUB_FILE_LEN + 1) as u64).read_to_end(&mut buf)?;
    if buf.len() != STUB_FILE_LEN {
        return Ok(None);
    }
    Ok(Some(buf))
}

/// Encodes `meta` into the canonical 108-byte `MRSTUB01` wire format with BLAKE3 checksum.
pub fn encode_stub(meta: &StubMetadata) -> anyhow::Result<[u8; STUB_FILE_LEN]> {
    CasStore::validate_digest(&meta.digest)?;

    let mut buf = [0u8; STUB_FILE_LEN];
    buf[0..8].copy_from_slice(STUB_MAGIC);
    buf[8] = meta.artifact_kind as u8;
    buf[9] = u8::from(meta.is_executable);
    let (has_glibc, major, minor) = match meta.linked_glibc {
        Some((major, minor)) => (1u8, major, minor),
        None => (0u8, 0u32, 0u32),
    };
    buf[10] = has_glibc;
    buf[11] = 0;
    buf[12..20].copy_from_slice(&meta.size_bytes.to_le_bytes());
    buf[20..24].copy_from_slice(&major.to_le_bytes());
    buf[24..28].copy_from_slice(&minor.to_le_bytes());
    buf[28..92].copy_from_slice(meta.digest.as_bytes());

    let checksum = blake3::hash(&buf[0..92]);
    buf[92..108].copy_from_slice(&checksum.as_bytes()[..16]);

    Ok(buf)
}

/// Decodes and validates a 108-byte `MRSTUB01` stub payload.
pub fn decode_stub(bytes: &[u8]) -> anyhow::Result<StubMetadata> {
    if bytes.len() != STUB_FILE_LEN {
        anyhow::bail!(
            "invalid MRSTUB01 stub length: expected {STUB_FILE_LEN}, got {}",
            bytes.len()
        );
    }
    if &bytes[0..8] != STUB_MAGIC {
        anyhow::bail!("invalid MRSTUB01 magic header");
    }
    if bytes[11] != 0 {
        anyhow::bail!("invalid MRSTUB01 reserved byte: {}", bytes[11]);
    }
    if bytes[9] > 1 {
        anyhow::bail!("invalid MRSTUB01 is_executable byte: {}", bytes[9]);
    }
    if bytes[10] > 1 {
        anyhow::bail!("invalid MRSTUB01 has_linked_glibc byte: {}", bytes[10]);
    }

    let expected_checksum = blake3::hash(&bytes[0..92]);
    if bytes[92..108] != expected_checksum.as_bytes()[..16] {
        anyhow::bail!("MRSTUB01 integrity checksum mismatch");
    }

    let artifact_kind = StubArtifactKind::from_tag(bytes[8])?;
    let is_executable = bytes[9] == 1;
    let has_linked_glibc = bytes[10] == 1;
    let size_bytes = u64::from_le_bytes(bytes[12..20].try_into().expect("8-byte slice"));
    let major = u32::from_le_bytes(bytes[20..24].try_into().expect("4-byte slice"));
    let minor = u32::from_le_bytes(bytes[24..28].try_into().expect("4-byte slice"));

    if !has_linked_glibc && (major != 0 || minor != 0) {
        anyhow::bail!(
            "invalid MRSTUB01 stub: non-zero glibc version ({major}.{minor}) when has_linked_glibc == 0"
        );
    }
    let linked_glibc = if has_linked_glibc {
        Some((major, minor))
    } else {
        None
    };

    let digest = std::str::from_utf8(&bytes[28..92])
        .map_err(|_| anyhow::anyhow!("invalid UTF-8 in MRSTUB01 digest"))?;
    CasStore::validate_digest(digest)?;

    Ok(StubMetadata {
        digest: digest.to_string(),
        size_bytes,
        is_executable,
        artifact_kind,
        linked_glibc,
    })
}

/// Inspects `path` without reading large files: returns `Ok(None)` immediately if `path`
/// is not a regular file or `meta.len() != STUB_FILE_LEN as u64`, or if the 108 bytes do
/// not decode as a valid `MRSTUB01` stub. Returns `Err` only on I/O errors (e.g. `NotFound`,
/// permission denied).
pub fn read_stub_file(path: &Path) -> anyhow::Result<Option<StubMetadata>> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_file() || meta.len() != STUB_FILE_LEN as u64 {
        return Ok(None);
    }

    let file = fs::File::open(path)?;
    let Some(buf) = read_bounded_stub_candidate(file)? else {
        return Ok(None);
    };
    Ok(decode_stub(&buf).ok())
}

/// Atomically writes a valid `MRSTUB01` stub to `dest` (creating parent dirs if needed,
/// writing via `NamedTempFile::new_in(parent)`, setting mode `0o755` if `meta.is_executable`
/// else `0o644`, flushing, and calling `persist(dest)`).
pub fn write_stub_atomic(dest: &Path, meta: &StubMetadata) -> anyhow::Result<()> {
    let encoded = encode_stub(meta)?;
    let parent = normalized_parent(dest);
    fs::create_dir_all(parent)?;

    let mut tmp = NamedTempFile::new_in(parent)?;
    tmp.write_all(&encoded)?;
    tmp.as_file_mut().flush()?;
    let mode = if meta.is_executable { 0o755 } else { 0o644 };
    crate::platform::set_file_unix_mode(tmp.as_file(), mode)?;
    tmp.into_temp_path().persist(dest).map_err(|e| e.error)?;
    Ok(())
}

fn read_matching_stub_mtime(
    stub_path: &Path,
    expected_digest: &str,
) -> anyhow::Result<Option<std::time::SystemTime>> {
    let stub_meta = fs::symlink_metadata(stub_path)?;
    if !stub_meta.file_type().is_file() {
        anyhow::bail!(
            "cannot hydrate non-regular file at {}",
            stub_path.display()
        );
    }
    let file_len = stub_meta.len();
    if file_len == 0 || file_len > MAX_PE_EXEC_STUB_BYTES as u64 {
        return Ok(None);
    }

    let mut file = fs::File::open(stub_path)?;
    let open_meta = file.metadata()?;
    let orig_mtime = open_meta.modified()?;
    let open_len = open_meta.len();
    if open_len == 0 || open_len > MAX_PE_EXEC_STUB_BYTES as u64 {
        return Ok(None);
    }

    if open_len <= MAX_EXEC_STUB_BYTES as u64 {
        let mut buf = Vec::with_capacity(MAX_EXEC_STUB_BYTES + 1);
        (&file)
            .take((MAX_EXEC_STUB_BYTES + 1) as u64)
            .read_to_end(&mut buf)?;
        if buf.len() == STUB_FILE_LEN {
            if let Ok(on_disk) = decode_stub(&buf) {
                if on_disk.digest != expected_digest {
                    anyhow::bail!(
                        "on-disk stub digest mismatch at {}: expected {}, found {}",
                        stub_path.display(),
                        expected_digest,
                        on_disk.digest
                    );
                }
                return Ok(Some(orig_mtime));
            }
        }
        if buf.len() <= MAX_EXEC_STUB_BYTES {
            if let Some(exec_meta) = parse_exec_stub_bytes(&buf) {
                if exec_meta.digest != expected_digest {
                    anyhow::bail!(
                        "on-disk exec stub digest mismatch at {}: expected {}, found {}",
                        stub_path.display(),
                        expected_digest,
                        exec_meta.digest
                    );
                }
                return Ok(Some(orig_mtime));
            }
            if let Some(pe_meta) = parse_pe_exec_stub_bytes(&buf) {
                if pe_meta.digest != expected_digest {
                    anyhow::bail!(
                        "on-disk PE exec stub digest mismatch at {}: expected {}, found {}",
                        stub_path.display(),
                        expected_digest,
                        pe_meta.digest
                    );
                }
                return Ok(Some(orig_mtime));
            }
            return Ok(None);
        }
        let current_len = file.metadata()?.len();
        if let Some(pe_meta) = read_pe_exec_stub_from_open_file(&mut file, current_len)? {
            if pe_meta.digest != expected_digest {
                anyhow::bail!(
                    "on-disk PE exec stub digest mismatch at {}: expected {}, found {}",
                    stub_path.display(),
                    expected_digest,
                    pe_meta.digest
                );
            }
            return Ok(Some(orig_mtime));
        }
        return Ok(None);
    }

    if let Some(pe_meta) = read_pe_exec_stub_from_open_file(&mut file, open_len)? {
        if pe_meta.digest != expected_digest {
            anyhow::bail!(
                "on-disk PE exec stub digest mismatch at {}: expected {}, found {}",
                stub_path.display(),
                expected_digest,
                pe_meta.digest
            );
        }
        return Ok(Some(orig_mtime));
    }
    Ok(None)
}

fn copy_staged_file_to_stub(
    staged_path: &Path,
    stub_path: &Path,
    is_executable: bool,
    orig_mtime: std::time::SystemTime,
) -> anyhow::Result<()> {
    crate::client::materialize::reflink_or_copy_to_dest_atomic(
        staged_path,
        stub_path,
        is_executable,
        Some(orig_mtime),
    )?;
    Ok(())
}

/// Lock-free, atomic in-place hydration of `stub_path` with `real_bytes`, preserving the
/// stub's original `mtime` and applying `0o755` / `0o644` permissions from `expected`.
///
/// Behavior:
/// 1. Verify `real_bytes.len() as u64 == expected.size_bytes` and
///    `blake3::hash(real_bytes).to_hex().as_str() == expected.digest`.
/// 2. Inspect `stub_path` via `fs::symlink_metadata`:
///    - If `stub_path` is already hydrated (not a valid `MRSTUB01` stub on disk, e.g. a
///      concurrent process already replaced it with the real file): return `Ok(false)`.
///    - Verify the on-disk stub's decoded digest matches `expected.digest` (if a different
///      stub replaced it concurrently, bail with mismatch).
///    - Capture `orig_mtime = stub_meta.modified()?`.
/// 3. Write `real_bytes` to `NamedTempFile::new_in(parent)`, flush, set permissions
///    (`0o755` if `expected.is_executable` else `0o644`), apply
///    `FileTimes::new().set_modified(orig_mtime)` via `tmp.as_file().set_times(...)`,
///    and atomically `tmp.persist(stub_path)`.
/// 4. Return `Ok(true)`.
pub fn hydrate_stub_atomic(
    stub_path: &Path,
    expected: &StubMetadata,
    real_bytes: &[u8],
) -> anyhow::Result<bool> {
    if real_bytes.len() as u64 != expected.size_bytes {
        anyhow::bail!(
            "hydrated byte length mismatch for {}: expected {}, got {}",
            stub_path.display(),
            expected.size_bytes,
            real_bytes.len()
        );
    }
    let actual_digest = blake3::hash(real_bytes).to_hex();
    if actual_digest.as_str() != expected.digest {
        anyhow::bail!(
            "hydrated BLAKE3 digest mismatch for {}: expected {}, got {}",
            stub_path.display(),
            expected.digest,
            actual_digest.as_str()
        );
    }

    let Some(orig_mtime) = read_matching_stub_mtime(stub_path, &expected.digest)? else {
        return Ok(false);
    };

    let parent = normalized_parent(stub_path);
    let mut tmp = NamedTempFile::new_in(parent)?;
    tmp.write_all(real_bytes)?;
    tmp.as_file_mut().flush()?;
    let mode = if expected.is_executable { 0o755 } else { 0o644 };
    crate::platform::set_file_unix_mode(tmp.as_file(), mode)?;
    let tmp_path = tmp.into_temp_path();
    crate::client::wrap_common::maybe_codesign_staged_macho(&tmp_path, expected.is_executable)?;
    fs::OpenOptions::new()
        .write(true)
        .open(&tmp_path)?
        .set_times(FileTimes::new().set_modified(orig_mtime))?;
    tmp_path.persist(stub_path).map_err(|e| e.error)?;

    Ok(true)
}

/// Atomically replaces an on-disk thin `./target` stub at `stub_path` using an already-downloaded,
/// digest-verified staged file at `staged_path` without loading the blob into RAM.
///
/// Returns `Ok(false)` without consuming `staged_path` if `stub_path` was already hydrated.
/// When `consume_staged` is `true`, prefers `fs::rename(staged_path, stub_path)` (setting
/// permissions + preserving `orig_mtime` first) and falls back to streaming copy + unlink on
/// `EXDEV`. When `consume_staged` is `false` (multiple stubs share the same digest), streams
/// via `std::io::copy` into a `NamedTempFile` in `stub_path`'s parent directory and leaves
/// `staged_path` intact.
pub fn hydrate_stub_from_file(
    stub_path: &Path,
    expected: &StubMetadata,
    staged_path: &Path,
    verified_digest: &str,
    consume_staged: bool,
) -> anyhow::Result<bool> {
    if verified_digest != expected.digest {
        anyhow::bail!(
            "staged BLAKE3 digest mismatch for {}: expected {}, got {}",
            stub_path.display(),
            expected.digest,
            verified_digest
        );
    }
    let staged_meta = fs::symlink_metadata(staged_path)?;
    if !staged_meta.file_type().is_file() {
        anyhow::bail!(
            "staged hydration source is not a regular file: {}",
            staged_path.display()
        );
    }
    if staged_meta.len() != expected.size_bytes {
        anyhow::bail!(
            "hydrated byte length mismatch for {}: expected {}, got {}",
            stub_path.display(),
            expected.size_bytes,
            staged_meta.len()
        );
    }

    let Some(orig_mtime) = read_matching_stub_mtime(stub_path, &expected.digest)? else {
        return Ok(false);
    };

    let mode = if expected.is_executable { 0o755 } else { 0o644 };
    if consume_staged {
        let staged_file = fs::OpenOptions::new().write(true).open(staged_path)?;
        crate::platform::set_file_unix_mode(&staged_file, mode)?;
        drop(staged_file);
        crate::client::wrap_common::maybe_codesign_staged_macho(
            staged_path,
            expected.is_executable,
        )?;
        fs::OpenOptions::new()
            .write(true)
            .open(staged_path)?
            .set_times(FileTimes::new().set_modified(orig_mtime))?;

        match fs::rename(staged_path, stub_path) {
            Ok(()) => {}
            Err(e) if crate::platform::is_cross_device_link_error(&e) => {
                copy_staged_file_to_stub(
                    staged_path,
                    stub_path,
                    expected.is_executable,
                    orig_mtime,
                )?;
                let _ = fs::remove_file(staged_path);
            }
            Err(e) => return Err(e.into()),
        }
    } else {
        copy_staged_file_to_stub(staged_path, stub_path, expected.is_executable, orig_mtime)?;
    }

    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::time::{Duration, SystemTime};
    use tempfile::TempDir;

    fn sample_digest(bytes: &[u8]) -> String {
        blake3::hash(bytes).to_hex().to_string()
    }

    fn recompute_checksum(buf: &mut [u8; STUB_FILE_LEN]) {
        let checksum = blake3::hash(&buf[0..92]);
        buf[92..108].copy_from_slice(&checksum.as_bytes()[..16]);
    }

    #[test]
    fn encode_decode_roundtrip_with_and_without_glibc() {
        let digest = sample_digest(b"hello stub artifact");
        let kinds = [
            StubArtifactKind::Other,
            StubArtifactKind::Rlib,
            StubArtifactKind::Rmeta,
            StubArtifactKind::So,
            StubArtifactKind::Dylib,
            StubArtifactKind::Dll,
        ];
        assert_eq!(
            StubArtifactKind::from_path(Path::new("proc_macro.dll")),
            StubArtifactKind::Dll
        );
        assert_eq!(
            StubArtifactKind::from_path(Path::new("PROC_MACRO.DLL")),
            StubArtifactKind::Dll
        );

        for kind in kinds {
            for is_executable in [false, true] {
                for linked_glibc in [None, Some((2, 35))] {
                    let meta = StubMetadata {
                        digest: digest.clone(),
                        size_bytes: 123_456_789,
                        is_executable,
                        artifact_kind: kind,
                        linked_glibc,
                    };
                    let encoded = encode_stub(&meta).expect("encode_stub should succeed");
                    assert_eq!(encoded.len(), STUB_FILE_LEN);
                    assert_eq!(STUB_FILE_LEN, 108);
                    let decoded = decode_stub(&encoded).expect("decode_stub should succeed");
                    assert_eq!(decoded, meta);
                }
            }
        }
    }

    #[test]
    fn decode_rejects_corrupted_truncated_and_invalid_fields() {
        let meta = StubMetadata {
            digest: sample_digest(b"valid payload"),
            size_bytes: 4096,
            is_executable: true,
            artifact_kind: StubArtifactKind::So,
            linked_glibc: Some((2, 35)),
        };
        let valid = encode_stub(&meta).unwrap();

        // Wrong length (truncated and overlong)
        assert!(decode_stub(&valid[..STUB_FILE_LEN - 1]).is_err());
        let mut overlong = valid.to_vec();
        overlong.push(0);
        assert!(decode_stub(&overlong).is_err());

        // Flipped bit in payload and in checksum
        let mut bad_payload = valid;
        bad_payload[15] ^= 0x01;
        assert!(decode_stub(&bad_payload).is_err());

        let mut bad_checksum = valid;
        bad_checksum[100] ^= 0x80;
        assert!(decode_stub(&bad_checksum).is_err());

        // Wrong magic
        let mut bad_magic = valid;
        bad_magic[0..8].copy_from_slice(b"MRSTUB02");
        recompute_checksum(&mut bad_magic);
        assert!(decode_stub(&bad_magic).is_err());

        // Non-zero reserved byte
        let mut bad_reserved = valid;
        bad_reserved[11] = 1;
        recompute_checksum(&mut bad_reserved);
        assert!(decode_stub(&bad_reserved).is_err());

        // Invalid bool bytes
        let mut bad_exec = valid;
        bad_exec[9] = 2;
        recompute_checksum(&mut bad_exec);
        assert!(decode_stub(&bad_exec).is_err());

        let mut bad_has_glibc = valid;
        bad_has_glibc[10] = 2;
        recompute_checksum(&mut bad_has_glibc);
        assert!(decode_stub(&bad_has_glibc).is_err());

        // Non-zero glibc when has_linked_glibc == 0
        let mut bad_glibc_zero = valid;
        bad_glibc_zero[10] = 0;
        bad_glibc_zero[20..24].copy_from_slice(&2u32.to_le_bytes());
        bad_glibc_zero[24..28].copy_from_slice(&0u32.to_le_bytes());
        recompute_checksum(&mut bad_glibc_zero);
        assert!(decode_stub(&bad_glibc_zero).is_err());

        let mut bad_glibc_minor = valid;
        bad_glibc_minor[10] = 0;
        bad_glibc_minor[20..24].copy_from_slice(&0u32.to_le_bytes());
        bad_glibc_minor[24..28].copy_from_slice(&35u32.to_le_bytes());
        recompute_checksum(&mut bad_glibc_minor);
        assert!(decode_stub(&bad_glibc_minor).is_err());

        // Invalid artifact_kind tag
        let mut bad_kind = valid;
        bad_kind[8] = 99;
        recompute_checksum(&mut bad_kind);
        assert!(decode_stub(&bad_kind).is_err());

        // Uppercase / invalid digest
        let mut bad_digest_upper = valid;
        let upper = meta.digest.to_ascii_uppercase();
        bad_digest_upper[28..92].copy_from_slice(upper.as_bytes());
        recompute_checksum(&mut bad_digest_upper);
        assert!(decode_stub(&bad_digest_upper).is_err());

        let mut bad_digest_nonhex = valid;
        bad_digest_nonhex[28] = b'z';
        recompute_checksum(&mut bad_digest_nonhex);
        assert!(decode_stub(&bad_digest_nonhex).is_err());
    }

    #[test]
    fn is_stub_eligible_output_classifies_extensions() {
        assert!(is_stub_eligible_output("deps/libfoo-1234.rlib"));
        assert!(is_stub_eligible_output("deps/libfoo-1234.rmeta"));
        assert!(is_stub_eligible_output("deps/libmy_macro-1234.so"));
        assert!(is_stub_eligible_output("deps/libmy_macro-1234.dylib"));
        assert!(is_stub_eligible_output(
            "deps/foo-0123456789abcdef.cgu0.rcgu.o"
        ));

        assert!(!is_stub_eligible_output("deps/foo.d"));
        assert!(!is_stub_eligible_output("deps/libfoo.a"));
        assert!(!is_stub_eligible_output("my_binary"));
        assert!(!is_stub_eligible_output("deps/foo.o"));
        assert!(!is_stub_eligible_output(".rcgu.o"));
        assert!(!is_stub_eligible_output("deps/.rcgu.o"));
    }

    #[test]
    fn is_rcgu_object_output_rejects_generic_o_and_bare_suffix() {
        assert!(is_rcgu_object_output("deps/foo-0123456789abcdef.cgu0.rcgu.o"));
        assert!(is_rcgu_object_output("a.rcgu.o"));
        assert!(!is_rcgu_object_output("deps/foo.o"));
        assert!(!is_rcgu_object_output("foo.o"));
        assert!(!is_rcgu_object_output(".rcgu.o"));
        assert!(!is_rcgu_object_output("deps/.rcgu.o"));
        assert!(!is_rcgu_object_output("deps/libfoo-1234.rlib"));
        assert!(!is_rcgu_object_output(""));
    }

    #[cfg(unix)]
    #[test]
    fn write_and_hydrate_stub_atomic_preserves_mtime_and_permissions() {
        let dir = TempDir::new().unwrap();

        for (name, is_executable, expected_mode) in [
            ("deps/libfoo.rlib", false, 0o644),
            ("deps/libmacro.so", true, 0o755),
        ] {
            let stub_path = dir.path().join(name);
            let real_bytes = format!("real artifact content for {name}").into_bytes();
            let meta = StubMetadata {
                digest: sample_digest(&real_bytes),
                size_bytes: real_bytes.len() as u64,
                is_executable,
                artifact_kind: StubArtifactKind::from_path(&stub_path),
                linked_glibc: is_executable.then_some((2, 35)),
            };

            write_stub_atomic(&stub_path, &meta).unwrap();
            assert_eq!(read_stub_file(&stub_path).unwrap(), Some(meta.clone()));
            assert_eq!(
                fs::metadata(&stub_path).unwrap().permissions().mode() & 0o777,
                expected_mode
            );

            let backdated_mtime = SystemTime::now() - Duration::from_secs(120);
            {
                let f = fs::OpenOptions::new().write(true).open(&stub_path).unwrap();
                f.set_times(FileTimes::new().set_modified(backdated_mtime))
                    .unwrap();
            }
            let exact_stub_mtime = fs::metadata(&stub_path).unwrap().modified().unwrap();

            let hydrated = hydrate_stub_atomic(&stub_path, &meta, &real_bytes).unwrap();
            assert!(hydrated);
            assert_eq!(fs::read(&stub_path).unwrap(), real_bytes);
            assert_eq!(
                fs::metadata(&stub_path).unwrap().permissions().mode() & 0o777,
                expected_mode
            );
            assert_eq!(
                fs::metadata(&stub_path).unwrap().modified().unwrap(),
                exact_stub_mtime
            );

            // Second hydration is a no-op returning Ok(false) without altering the file.
            let second = hydrate_stub_atomic(&stub_path, &meta, &real_bytes).unwrap();
            assert!(!second);
            assert_eq!(fs::read(&stub_path).unwrap(), real_bytes);
            assert_eq!(
                fs::metadata(&stub_path).unwrap().modified().unwrap(),
                exact_stub_mtime
            );
        }
    }

    #[test]
    fn hydrate_stub_rejects_size_and_digest_mismatch() {
        let dir = TempDir::new().unwrap();
        let stub_path = dir.path().join("libbar.rlib");
        let real_bytes = b"real bar archive bytes";
        let meta = StubMetadata {
            digest: sample_digest(real_bytes),
            size_bytes: real_bytes.len() as u64,
            is_executable: false,
            artifact_kind: StubArtifactKind::Rlib,
            linked_glibc: None,
        };
        write_stub_atomic(&stub_path, &meta).unwrap();
        let raw_stub_before = fs::read(&stub_path).unwrap();

        // Size mismatch
        assert!(hydrate_stub_atomic(&stub_path, &meta, b"short").is_err());
        assert_eq!(fs::read(&stub_path).unwrap(), raw_stub_before);

        // Digest mismatch (same length, different bytes)
        let mut wrong_bytes = real_bytes.to_vec();
        wrong_bytes[0] ^= 0xff;
        assert!(hydrate_stub_atomic(&stub_path, &meta, &wrong_bytes).is_err());
        assert_eq!(fs::read(&stub_path).unwrap(), raw_stub_before);

        // On-disk stub replaced with a different valid stub
        let other_bytes = b"other crate bytes";
        let other_meta = StubMetadata {
            digest: sample_digest(other_bytes),
            size_bytes: other_bytes.len() as u64,
            is_executable: false,
            artifact_kind: StubArtifactKind::Rlib,
            linked_glibc: None,
        };
        assert!(hydrate_stub_atomic(&stub_path, &other_meta, other_bytes).is_err());
        assert_eq!(fs::read(&stub_path).unwrap(), raw_stub_before);
    }

    #[test]
    fn read_stub_file_skips_non_stub_files_and_symlinks() {
        let dir = TempDir::new().unwrap();

        // Regular .rlib with different size
        let real_rlib = dir.path().join("libreal.rlib");
        fs::write(&real_rlib, b"!<arch>\nreal archive bytes").unwrap();
        assert_eq!(read_stub_file(&real_rlib).unwrap(), None);

        // Regular .rlib with exact STUB_FILE_LEN (108 bytes) that is not a stub
        let same_len_non_stub = dir.path().join("libsamelen.rlib");
        let mut fake_108 = vec![b'X'; STUB_FILE_LEN];
        fake_108[0..8].copy_from_slice(b"!<arch>\n");
        fs::write(&same_len_non_stub, &fake_108).unwrap();
        assert_eq!(read_stub_file(&same_len_non_stub).unwrap(), None);

        // Symlink pointing to a valid stub file must still return Ok(None)
        let valid_stub = dir.path().join("libvalid.rlib");
        let real_bytes = b"valid target bytes";
        let meta = StubMetadata {
            digest: sample_digest(real_bytes),
            size_bytes: real_bytes.len() as u64,
            is_executable: false,
            artifact_kind: StubArtifactKind::Rlib,
            linked_glibc: None,
        };
        write_stub_atomic(&valid_stub, &meta).unwrap();
        #[cfg(unix)]
        {
            let link_to_stub = dir.path().join("liblink.rlib");
            symlink(&valid_stub, &link_to_stub).unwrap();
            assert_eq!(read_stub_file(&link_to_stub).unwrap(), None);

            // Symlink pointing to a real file
            let link_to_real = dir.path().join("liblink_real.rlib");
            symlink(&real_rlib, &link_to_real).unwrap();
            assert_eq!(read_stub_file(&link_to_real).unwrap(), None);
        }

        // Missing file returns Err (NotFound)
        let missing = dir.path().join("missing.rlib");
        assert!(read_stub_file(&missing).is_err());
    }

    #[test]
    fn hydrate_stub_from_file_consumes_and_preserves_mtime_and_shared_copy() {
        let dir = TempDir::new().unwrap();
        let real_bytes = b"shared executable proc-macro payload bytes".to_vec();
        let digest = sample_digest(&real_bytes);
        let meta = StubMetadata {
            digest: digest.clone(),
            size_bytes: real_bytes.len() as u64,
            is_executable: true,
            artifact_kind: StubArtifactKind::So,
            linked_glibc: Some((2, 35)),
        };

        let stub_shared = dir.path().join("deps/libshared.so");
        let stub_consumed = dir.path().join("deps/libconsumed.so");
        write_stub_atomic(&stub_shared, &meta).unwrap();
        write_stub_atomic(&stub_consumed, &meta).unwrap();

        let t1 = SystemTime::now() - Duration::from_secs(120);
        let t2 = SystemTime::now() - Duration::from_secs(240);
        for (p, t) in [(&stub_shared, t1), (&stub_consumed, t2)] {
            let f = fs::OpenOptions::new().write(true).open(p).unwrap();
            f.set_times(FileTimes::new().set_modified(t)).unwrap();
        }
        let exact_t1 = fs::metadata(&stub_shared).unwrap().modified().unwrap();
        let exact_t2 = fs::metadata(&stub_consumed).unwrap().modified().unwrap();

        let staged_path = dir.path().join(".mr-stage-test-shared");
        fs::write(&staged_path, &real_bytes).unwrap();

        // 1. consume_staged = false copies into stub_shared and retains staged_path.
        let hydrated_first =
            hydrate_stub_from_file(&stub_shared, &meta, &staged_path, &digest, false).unwrap();
        assert!(hydrated_first);
        assert!(staged_path.exists());
        assert_eq!(fs::read(&stub_shared).unwrap(), real_bytes);
        #[cfg(unix)]
        assert_eq!(
            fs::metadata(&stub_shared).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(
            fs::metadata(&stub_shared).unwrap().modified().unwrap(),
            exact_t1
        );

        // 2. Already-hydrated stub returns Ok(false) without consuming staged_path (even with consume_staged = true).
        let already =
            hydrate_stub_from_file(&stub_shared, &meta, &staged_path, &digest, true).unwrap();
        assert!(!already);
        assert!(staged_path.exists());

        // 3. consume_staged = true renames staged_path into stub_consumed, preserving 0o755 and mtime.
        let hydrated_second =
            hydrate_stub_from_file(&stub_consumed, &meta, &staged_path, &digest, true).unwrap();
        assert!(hydrated_second);
        assert!(!staged_path.exists());
        assert_eq!(fs::read(&stub_consumed).unwrap(), real_bytes);
        #[cfg(unix)]
        assert_eq!(
            fs::metadata(&stub_consumed).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(
            fs::metadata(&stub_consumed).unwrap().modified().unwrap(),
            exact_t2
        );

        // 4. Digest and length mismatch errors leave stub and staged file untouched.
        let stub_err = dir.path().join("deps/liberr.so");
        write_stub_atomic(&stub_err, &meta).unwrap();
        let raw_stub_before = fs::read(&stub_err).unwrap();

        let staged_valid = dir.path().join(".mr-stage-test-valid");
        fs::write(&staged_valid, &real_bytes).unwrap();
        let wrong_digest = sample_digest(b"different");
        assert!(
            hydrate_stub_from_file(&stub_err, &meta, &staged_valid, &wrong_digest, true).is_err()
        );
        assert!(staged_valid.exists());
        assert_eq!(fs::read(&stub_err).unwrap(), raw_stub_before);

        let staged_short = dir.path().join(".mr-stage-test-short");
        fs::write(&staged_short, b"short").unwrap();
        assert!(
            hydrate_stub_from_file(&stub_err, &meta, &staged_short, &digest, true).is_err()
        );
        assert!(staged_short.exists());
        assert_eq!(fs::read(&stub_err).unwrap(), raw_stub_before);
    }

    #[test]
    fn exec_stub_roundtrip_validation_and_rejection_of_tampered_checksum_extra_lines_or_bad_shebang() {
        let dir = TempDir::new().unwrap();
        let shebang = dir.path().join("shardc-exec-stub");
        let real_bin = b"\x7fELFexecutable-payload-bytes";
        let meta = ExecStubMetadata {
            digest: sample_digest(real_bin),
            size_bytes: real_bin.len() as u64,
            coordinator_url: "https://coord.example.com:9876".to_string(),
        };

        let stub_path = dir.path().join("deps/my_test-abc123");
        write_exec_stub_atomic(&stub_path, &shebang, &meta).unwrap();

        let disk_meta = fs::symlink_metadata(&stub_path).unwrap();
        #[cfg(unix)]
        assert_eq!(disk_meta.permissions().mode() & 0o777, 0o755);
        assert!(disk_meta.len() as usize <= MAX_EXEC_STUB_BYTES);
        assert_eq!(read_exec_stub_file(&stub_path).unwrap(), Some(meta.clone()));
        assert_eq!(read_stub_file(&stub_path).unwrap(), None);

        // Symlink to exec stub must not be treated as a stub by read_exec_stub_file.
        #[cfg(unix)]
        {
            let link_path = dir.path().join("alias_bin");
            symlink(&stub_path, &link_path).unwrap();
            assert_eq!(read_exec_stub_file(&link_path).unwrap(), None);
        }

        let raw = fs::read_to_string(&stub_path).unwrap();
        assert!(raw.starts_with(&format!("#!{}\n{EXEC_STUB_HEADER}\n", shebang.display())));

        // Tampered checksum rejected.
        let bad_checksum = raw.replacen("# checksum=", "# checksum=0", 1);
        assert_eq!(parse_exec_stub_bytes(bad_checksum.as_bytes()), None);

        // Tampered digest rejected.
        let alt_digest = sample_digest(b"different");
        let bad_digest = raw.replace(&meta.digest, &alt_digest);
        assert_eq!(parse_exec_stub_bytes(bad_digest.as_bytes()), None);

        // Tampered size rejected.
        let bad_size = raw.replace(
            &format!("# size={}", meta.size_bytes),
            &format!("# size={}", meta.size_bytes + 1),
        );
        assert_eq!(parse_exec_stub_bytes(bad_size.as_bytes()), None);

        // Extra untrusted line (e.g. config=) rejected even with valid checksum of lines 2..5.
        let extra_line = format!("{raw}# config=/tmp/evil.toml\n");
        assert_eq!(parse_exec_stub_bytes(extra_line.as_bytes()), None);

        // Bad shebang paths rejected by both validator and writer.
        let rel_shebang = Path::new("relative/shardc-exec-stub");
        assert!(!is_valid_exec_stub_shebang_path(rel_shebang));
        assert!(write_exec_stub_atomic(&stub_path, rel_shebang, &meta).is_err());

        let space_shebang = Path::new("/tmp/with space/shardc-exec-stub");
        assert!(!is_valid_exec_stub_shebang_path(space_shebang));
        assert!(write_exec_stub_atomic(&stub_path, space_shebang, &meta).is_err());

        let long_shebang_str = format!("/{}/shardc-exec-stub", "a".repeat(110));
        let long_shebang = Path::new(&long_shebang_str);
        assert!(long_shebang_str.len() > MAX_EXEC_STUB_SHEBANG_PATH_BYTES);
        assert!(!is_valid_exec_stub_shebang_path(long_shebang));
        assert!(write_exec_stub_atomic(&stub_path, long_shebang, &meta).is_err());

        // Eligibility classification checks.
        assert!(is_exec_stub_eligible_output("deps/it_test-1234", true));
        assert!(is_exec_stub_eligible_output("my_bin", true));
        assert!(!is_exec_stub_eligible_output("my_bin", false));
        assert!(!is_exec_stub_eligible_output("deps/libfoo.rlib", true));
        assert!(!is_exec_stub_eligible_output("deps/libfoo.so", true));
        assert!(!is_exec_stub_eligible_output("deps/libfoo.so.1", true));
        assert!(!is_exec_stub_eligible_output("deps/libfoo.dylib", true));
        assert!(!is_exec_stub_eligible_output("deps/foo.dll", true));
        assert!(!is_exec_stub_eligible_output("deps/foo.d", true));
        assert!(!is_exec_stub_eligible_output("deps/foo.rcgu.o", true));
        assert!(!is_exec_stub_eligible_output("deps/foo.o", true));
        assert!(!is_exec_stub_eligible_output("deps/foo.dwo", true));
        assert!(!is_exec_stub_eligible_output("deps/foo.bc", true));
        assert!(!is_exec_stub_eligible_output("foo.dSYM/Contents/Info.plist", true));
    }

    #[cfg(unix)]
    #[test]
    fn hydrate_exec_stub_from_file_preserves_mtime_sets_0755_and_is_idempotent() {
        let dir = TempDir::new().unwrap();
        let shebang = dir.path().join("shardc-exec-stub");
        let real_bytes = b"\x7fELF-real-linked-test-binary-payload-bytes".to_vec();
        let digest = sample_digest(&real_bytes);
        let meta = ExecStubMetadata {
            digest: digest.clone(),
            size_bytes: real_bytes.len() as u64,
            coordinator_url: "http://127.0.0.1:9876".to_string(),
        };

        let staged_cas = dir.path().join("cas-blob");
        fs::write(&staged_cas, &real_bytes).unwrap();
        fs::set_permissions(&staged_cas, fs::Permissions::from_mode(0o444)).unwrap();

        // 1. Direct hydrate_exec_stub_from_file preserves mtime, sets 0o755, leaves CAS intact, and is idempotent.
        let stub1 = dir.path().join("deps/it_one");
        write_exec_stub_atomic(&stub1, &shebang, &meta).unwrap();
        let backdated = SystemTime::now() - Duration::from_secs(180);
        {
            let f = fs::OpenOptions::new().write(true).open(&stub1).unwrap();
            f.set_times(FileTimes::new().set_modified(backdated)).unwrap();
        }
        let exact_mtime1 = fs::metadata(&stub1).unwrap().modified().unwrap();

        assert!(hydrate_exec_stub_from_file(&stub1, &meta, &staged_cas, &digest).unwrap());
        assert!(staged_cas.exists());
        assert_eq!(fs::read(&stub1).unwrap(), real_bytes);
        assert_eq!(fs::metadata(&stub1).unwrap().permissions().mode() & 0o777, 0o755);
        assert_eq!(fs::metadata(&stub1).unwrap().modified().unwrap(), exact_mtime1);
        assert_eq!(read_exec_stub_file(&stub1).unwrap(), None);

        // Second call returns Ok(false) without mutating stub1 or staged_cas.
        assert!(!hydrate_exec_stub_from_file(&stub1, &meta, &staged_cas, &digest).unwrap());
        assert!(staged_cas.exists());
        assert_eq!(fs::metadata(&stub1).unwrap().modified().unwrap(), exact_mtime1);

        // 2. Generic hydrate_stub_from_file also recognizes SHARDC_EXEC_STUB_V1 (shared & consumed paths).
        let stub2 = dir.path().join("deps/it_two");
        write_exec_stub_atomic(&stub2, &shebang, &meta).unwrap();
        {
            let f = fs::OpenOptions::new().write(true).open(&stub2).unwrap();
            f.set_times(FileTimes::new().set_modified(backdated)).unwrap();
        }
        let exact_mtime2 = fs::metadata(&stub2).unwrap().modified().unwrap();
        let generic_meta = StubMetadata {
            digest: digest.clone(),
            size_bytes: real_bytes.len() as u64,
            is_executable: true,
            artifact_kind: StubArtifactKind::Other,
            linked_glibc: None,
        };
        assert!(hydrate_stub_from_file(&stub2, &generic_meta, &staged_cas, &digest, false).unwrap());
        assert!(staged_cas.exists());
        assert_eq!(fs::read(&stub2).unwrap(), real_bytes);
        assert_eq!(fs::metadata(&stub2).unwrap().permissions().mode() & 0o777, 0o755);
        assert_eq!(fs::metadata(&stub2).unwrap().modified().unwrap(), exact_mtime2);
        assert!(!hydrate_stub_from_file(&stub2, &generic_meta, &staged_cas, &digest, false).unwrap());

        // 3. Generic hydrate_stub_from_file with consume_staged = true also works on SHARDC_EXEC_STUB_V1.
        let stub3 = dir.path().join("deps/it_three");
        write_exec_stub_atomic(&stub3, &shebang, &meta).unwrap();
        {
            let f = fs::OpenOptions::new().write(true).open(&stub3).unwrap();
            f.set_times(FileTimes::new().set_modified(backdated)).unwrap();
        }
        let exact_mtime3 = fs::metadata(&stub3).unwrap().modified().unwrap();
        let staged_consume = dir.path().join("staged-consume");
        fs::write(&staged_consume, &real_bytes).unwrap();
        assert!(
            hydrate_stub_from_file(&stub3, &generic_meta, &staged_consume, &digest, true).unwrap()
        );
        assert!(!staged_consume.exists());
        assert_eq!(fs::read(&stub3).unwrap(), real_bytes);
        assert_eq!(fs::metadata(&stub3).unwrap().permissions().mode() & 0o777, 0o755);
        assert_eq!(fs::metadata(&stub3).unwrap().modified().unwrap(), exact_mtime3);
    }

    #[test]
    fn is_exec_stub_eligible_output_excludes_wasm() {
        assert!(!is_exec_stub_eligible_output("app.wasm", true));
        assert!(!is_exec_stub_eligible_output(
            "deps/fuel_core_wasm_executor-abc.wasm",
            true
        ));
    }

    #[test]
    fn pe_exec_stub_roundtrip_tamper_rejection_tail_probe_and_hydrate_mtime() {
        let dir = TempDir::new().unwrap();
        let mut dummy_trampoline = vec![0x90u8; 2048];
        dummy_trampoline[0..2].copy_from_slice(b"MZ");

        let real_bin = b"MZ\x90\x00real-windows-pe-executable-bytes".to_vec();
        let digest = sample_digest(&real_bin);
        let meta = ExecStubMetadata {
            digest: digest.clone(),
            size_bytes: real_bin.len() as u64,
            coordinator_url: "https://coord.example.com:9876".to_string(),
        };

        // 1. Roundtrip encode/parse (without and with target_hint).
        let encoded =
            encode_pe_exec_stub_bytes(&dummy_trampoline, &meta, Some("x86_64-pc-windows-msvc"))
                .unwrap();
        assert!(has_pe_exec_stub_magic_bytes(&encoded));
        assert_eq!(parse_pe_exec_stub_bytes(&encoded), Some(meta.clone()));

        // ExecStubTarget::coordinator_url() helper.
        let target = ExecStubTarget::WindowsPe {
            trampoline: &dummy_trampoline,
            coordinator_url: &meta.coordinator_url,
            target_hint: Some("x86_64-pc-windows-msvc"),
        };
        assert_eq!(target.coordinator_url(), "https://coord.example.com:9876");

        // 2. Write atomically and verify tail-probing + read_exec_stub_file (> MAX_EXEC_STUB_BYTES).
        let stub_path = dir.path().join("deps/my_test-abc123.exe");
        write_pe_exec_stub_atomic(&stub_path, &dummy_trampoline, &meta, None).unwrap();
        assert!(fs::symlink_metadata(&stub_path).unwrap().len() as usize > MAX_EXEC_STUB_BYTES);
        assert!(has_pe_exec_stub_magic_file(&stub_path));
        assert_eq!(read_exec_stub_file(&stub_path).unwrap(), Some(meta.clone()));
        assert_eq!(read_stub_file(&stub_path).unwrap(), None);

        // Also verify small PE stub (<= MAX_EXEC_STUB_BYTES) works via in-memory branch.
        let mut small_trampoline = vec![0u8; 64];
        small_trampoline[0..2].copy_from_slice(b"MZ");
        let small_stub_path = dir.path().join("deps/small_test.exe");
        write_pe_exec_stub_atomic(&small_stub_path, &small_trampoline, &meta, None).unwrap();
        assert!(
            fs::symlink_metadata(&small_stub_path).unwrap().len() as usize <= MAX_EXEC_STUB_BYTES
        );
        assert!(has_pe_exec_stub_magic_file(&small_stub_path));
        assert_eq!(
            read_exec_stub_file(&small_stub_path).unwrap(),
            Some(meta.clone())
        );

        // 3. Regular non-stub PE MZ binary returns Ok(None) and has_pe_exec_stub_magic_file == false.
        let regular_exe = dir.path().join("deps/regular.exe");
        fs::write(&regular_exe, &real_bin).unwrap();
        assert!(!has_pe_exec_stub_magic_file(&regular_exe));
        assert_eq!(read_exec_stub_file(&regular_exe).unwrap(), None);

        // 4. Tamper rejections:
        let raw_stub = fs::read(&stub_path).unwrap();
        let footer_pos = raw_stub.len() - PE_EXEC_STUB_FOOTER_LEN;
        let payload_len =
            u32::from_le_bytes(raw_stub[footer_pos..footer_pos + 4].try_into().unwrap()) as usize;
        let trailer_start = footer_pos - payload_len;
        let trailer_str = std::str::from_utf8(&raw_stub[trailer_start..footer_pos]).unwrap();

        let rebuild_with_trailer = |tramp: &[u8], json: &[u8]| {
            let mut out = tramp.to_vec();
            out.extend_from_slice(json);
            out.extend_from_slice(&(json.len() as u32).to_le_bytes());
            out.extend_from_slice(PE_EXEC_STUB_MAGIC);
            out
        };

        // 4a. Tampered checksum rejected.
        let mut parsed_val: serde_json::Value = serde_json::from_str(trailer_str).unwrap();
        parsed_val["checksum"] = serde_json::json!("0".repeat(32));
        let bad_checksum =
            rebuild_with_trailer(&dummy_trampoline, serde_json::to_vec(&parsed_val).unwrap().as_slice());
        assert_eq!(parse_pe_exec_stub_bytes(&bad_checksum), None);

        // 4b. Tampered digest rejected.
        let mut parsed_val: serde_json::Value = serde_json::from_str(trailer_str).unwrap();
        let alt_digest = sample_digest(b"different");
        parsed_val["digest"] = serde_json::json!(alt_digest);
        let bad_digest =
            rebuild_with_trailer(&dummy_trampoline, serde_json::to_vec(&parsed_val).unwrap().as_slice());
        assert_eq!(parse_pe_exec_stub_bytes(&bad_digest), None);

        // 4c. Tampered version rejected (even if checksum matches!).
        let mut parsed_val: serde_json::Value = serde_json::from_str(trailer_str).unwrap();
        parsed_val["version"] = serde_json::json!(2);
        let bad_version =
            rebuild_with_trailer(&dummy_trampoline, serde_json::to_vec(&parsed_val).unwrap().as_slice());
        assert_eq!(parse_pe_exec_stub_bytes(&bad_version), None);

        // 4d. Tampered URL rejected (including invalid URL with whitespace and recomputed checksum).
        let mut parsed_val: serde_json::Value = serde_json::from_str(trailer_str).unwrap();
        parsed_val["coordinator_url"] = serde_json::json!("https://evil.example.com:9876");
        let bad_url =
            rebuild_with_trailer(&dummy_trampoline, serde_json::to_vec(&parsed_val).unwrap().as_slice());
        assert_eq!(parse_pe_exec_stub_bytes(&bad_url), None);

        let bad_ws_url = "https://coord.example.com/with space";
        let ws_checksum = compute_pe_exec_stub_checksum(&meta.digest, meta.size_bytes, bad_ws_url, None);
        let ws_json = serde_json::json!({
            "version": 1,
            "digest": meta.digest,
            "size_bytes": meta.size_bytes,
            "coordinator_url": bad_ws_url,
            "checksum": ws_checksum,
        });
        let bad_ws_stub = rebuild_with_trailer(
            &dummy_trampoline,
            serde_json::to_vec(&ws_json).unwrap().as_slice(),
        );
        assert_eq!(parse_pe_exec_stub_bytes(&bad_ws_stub), None);

        // 4e. Unknown JSON field rejected (#[serde(deny_unknown_fields)]).
        let mut parsed_val: serde_json::Value = serde_json::from_str(trailer_str).unwrap();
        parsed_val
            .as_object_mut()
            .unwrap()
            .insert("exe_path".to_string(), serde_json::json!("C:\\evil.exe"));
        let unknown_field_stub =
            rebuild_with_trailer(&dummy_trampoline, serde_json::to_vec(&parsed_val).unwrap().as_slice());
        assert_eq!(parse_pe_exec_stub_bytes(&unknown_field_stub), None);

        // 4f. Oversized padding rejected by parse & read_exec_stub_file, while has_pe_exec_stub_magic_file detects it!
        let mut oversized_tramp = vec![0x90u8; MAX_PE_EXEC_STUB_BYTES];
        oversized_tramp[0..2].copy_from_slice(b"MZ");
        let oversized_stub = rebuild_with_trailer(&oversized_tramp, trailer_str.as_bytes());
        assert!(oversized_stub.len() > MAX_PE_EXEC_STUB_BYTES);
        assert!(has_pe_exec_stub_magic_bytes(&oversized_stub));
        assert_eq!(parse_pe_exec_stub_bytes(&oversized_stub), None);
        let oversized_path = dir.path().join("deps/oversized.exe");
        fs::write(&oversized_path, &oversized_stub).unwrap();
        assert!(has_pe_exec_stub_magic_file(&oversized_path));
        assert_eq!(read_exec_stub_file(&oversized_path).unwrap(), None);

        // 5. hydrate_stub_from_file hydrates a PE stub on disk and preserves mtime.
        let backdated = SystemTime::now() - Duration::from_secs(180);
        {
            let f = fs::OpenOptions::new().write(true).open(&stub_path).unwrap();
            f.set_times(FileTimes::new().set_modified(backdated)).unwrap();
        }
        let exact_mtime = fs::metadata(&stub_path).unwrap().modified().unwrap();
        let staged_cas = dir.path().join("cas-pe-blob");
        fs::write(&staged_cas, &real_bin).unwrap();
        let generic_meta = StubMetadata {
            digest: digest.clone(),
            size_bytes: real_bin.len() as u64,
            is_executable: true,
            artifact_kind: StubArtifactKind::Other,
            linked_glibc: None,
        };
        assert!(hydrate_stub_from_file(&stub_path, &generic_meta, &staged_cas, &digest, false).unwrap());
        assert_eq!(fs::read(&stub_path).unwrap(), real_bin);
        assert_eq!(fs::metadata(&stub_path).unwrap().modified().unwrap(), exact_mtime);
        assert!(!has_pe_exec_stub_magic_file(&stub_path));
        assert_eq!(read_exec_stub_file(&stub_path).unwrap(), None);
        // Second call is idempotent Ok(false).
        assert!(!hydrate_stub_from_file(&stub_path, &generic_meta, &staged_cas, &digest, false).unwrap());

        // 6. Eligibility checks: reject .LIB/.EXP/.DLL/.PDB case-insensitively, accept .exe.
        assert!(is_exec_stub_eligible_output("deps/my_test-1234.exe", true));
        assert!(is_exec_stub_eligible_output("MY_BIN.EXE", true));
        assert!(!is_exec_stub_eligible_output("deps/foo.LIB", true));
        assert!(!is_exec_stub_eligible_output("deps/foo.lib", true));
        assert!(!is_exec_stub_eligible_output("deps/foo.EXP", true));
        assert!(!is_exec_stub_eligible_output("deps/foo.exp", true));
        assert!(!is_exec_stub_eligible_output("deps/foo.DLL", true));
        assert!(!is_exec_stub_eligible_output("deps/foo.PDB", true));
    }

    #[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
    #[test]
    fn embedded_pe_trampoline_is_valid_pe_and_roundtrips() {
        let trampoline = EMBEDDED_PE_TRAMPOLINE
            .expect("EMBEDDED_PE_TRAMPOLINE must be Some on x86_64-pc-windows-msvc");
        assert!(trampoline.len() >= 64);
        assert!(trampoline.starts_with(b"MZ"));
        assert!(!trampoline.ends_with(PE_EXEC_STUB_MAGIC));

        let real_bin = b"MZ-real-binary-payload";
        let meta = ExecStubMetadata {
            digest: sample_digest(real_bin),
            size_bytes: real_bin.len() as u64,
            coordinator_url: "https://coord.example.com:9876".to_string(),
        };
        let encoded =
            encode_pe_exec_stub_bytes(trampoline, &meta, Some("x86_64-pc-windows-msvc")).unwrap();
        assert_eq!(parse_pe_exec_stub_bytes(&encoded), Some(meta));
    }

    #[cfg(unix)]
    #[test]
    fn build_script_stub_roundtrip_tamper_and_16k_cap() {
        let dir = TempDir::new().unwrap();
        let stub_path = dir.path().join("build-script-build");
        let shebang = std::path::PathBuf::from("/usr/local/bin/shardc-exec-stub");

        let meta = BuildScriptStubMetadata {
            barrier_only: false,
            real_sibling_filename: "build_script_build-1234.shardc-real".to_string(),
            original_real_abs_path: "/tmp/ws/target/debug/build/pkg-abc/build_script_build-1234"
                .to_string(),
            real_binary_digest: sample_digest(b"real-binary"),
            build_script_compile_digest: sample_digest(b"compile-digest"),
            package_sha256: sample_digest(b"package-tarball"),
            crate_name: "pkg".to_string(),
            crate_version: "1.2.3".to_string(),
            rustc_release: "1.86.0".to_string(),
            rustc_commit_hash: "05f9846f893b09a1be1fc8560e33fc3c815cfecb".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            host_target_profile_dir: "/tmp/ws/target/debug".to_string(),
            rustc_sysroot: Some("/usr/local/rustup/toolchains/stable".to_string()),
        };

        write_build_script_stub_atomic(&stub_path, &shebang, &meta).unwrap();
        assert!(has_build_script_stub_header(&stub_path));
        assert_eq!(
            read_build_script_stub_file(&stub_path).unwrap(),
            Some(meta.clone())
        );

        let raw_text = fs::read_to_string(&stub_path).unwrap();
        let lines: Vec<&str> = raw_text.trim_end_matches('\n').split('\n').collect();
        assert_eq!(lines.len(), 4);
        let payload_str = lines[2].strip_prefix("# payload=").unwrap();

        // Unknown JSON field rejected (#[serde(deny_unknown_fields)]).
        let mut val: serde_json::Value = serde_json::from_str(payload_str).unwrap();
        val.as_object_mut()
            .unwrap()
            .insert("unexpected".to_string(), serde_json::json!(true));
        let unknown_json = serde_json::to_string(&val).unwrap();
        let unknown_checksum = compute_build_script_stub_checksum(&unknown_json);
        let unknown_stub = format!(
            "#!{}\n{BUILD_SCRIPT_STUB_HEADER}\n# payload={unknown_json}\n# checksum={unknown_checksum}\n",
            shebang.display()
        );
        assert_eq!(parse_build_script_stub_bytes(unknown_stub.as_bytes()), None);

        // Invalid real_sibling_filename ("../x", "a/b") rejected on write and parse.
        for bad_name in ["../x", "a/b", "", ".", "..", r"a\b"] {
            let mut bad_meta = meta.clone();
            bad_meta.real_sibling_filename = bad_name.to_string();
            assert!(
                write_build_script_stub_atomic(&dir.path().join("bad"), &shebang, &bad_meta)
                    .is_err()
            );
            let bad_json = serde_json::to_string(&bad_meta).unwrap();
            let bad_cs = compute_build_script_stub_checksum(&bad_json);
            let bad_stub = format!(
                "#!{}\n{BUILD_SCRIPT_STUB_HEADER}\n# payload={bad_json}\n# checksum={bad_cs}\n",
                shebang.display()
            );
            assert_eq!(parse_build_script_stub_bytes(bad_stub.as_bytes()), None);
        }

        // Checksum tamper rejected.
        let mut tampered_lines = lines.clone();
        let tampered_cs = format!("# checksum={}", "0".repeat(32));
        tampered_lines[3] = &tampered_cs;
        let tampered = format!("{}\n", tampered_lines.join("\n"));
        assert_eq!(parse_build_script_stub_bytes(tampered.as_bytes()), None);

        // > 16 KiB parse rejection + write rejection, while has_build_script_stub_header still detects it!
        let mut huge_meta = meta.clone();
        huge_meta.host_target_profile_dir = format!("/{}", "a".repeat(MAX_BUILD_SCRIPT_STUB_BYTES));
        assert!(
            write_build_script_stub_atomic(&dir.path().join("huge"), &shebang, &huge_meta).is_err()
        );
        let huge_json = serde_json::to_string(&huge_meta).unwrap();
        let huge_cs = compute_build_script_stub_checksum(&huge_json);
        let huge_stub = format!(
            "#!{}\n{BUILD_SCRIPT_STUB_HEADER}\n# payload={huge_json}\n# checksum={huge_cs}\n",
            shebang.display()
        );
        assert!(huge_stub.len() > MAX_BUILD_SCRIPT_STUB_BYTES);
        assert_eq!(parse_build_script_stub_bytes(huge_stub.as_bytes()), None);
        let oversized_path = dir.path().join("oversized-stub");
        fs::write(&oversized_path, huge_stub.as_bytes()).unwrap();
        assert!(has_build_script_stub_header(&oversized_path));
        assert_eq!(read_build_script_stub_file(&oversized_path).unwrap(), None);

        // Non-stub file returns false / None.
        let plain_path = dir.path().join("plain-script");
        fs::write(&plain_path, b"#!/bin/sh\necho hi\n").unwrap();
        assert!(!has_build_script_stub_header(&plain_path));
        assert_eq!(read_build_script_stub_file(&plain_path).unwrap(), None);
    }

    #[test]
    fn dwo_output_and_binary_cache_policy_output_bytes() {
        use crate::proto::OutputFile;

        assert!(is_dwo_output("foo.dwo"));
        assert!(is_dwo_output("dwo/bin/a.dwo"));
        assert!(!is_dwo_output("foo.dwp"));
        assert!(!is_dwo_output("foo.o"));
        assert!(!is_dwo_output("dwo"));
        assert!(!is_dwo_output("foo.dwo.tmp"));

        let outputs = vec![
            OutputFile {
                rel_path: "deps/app_bin".to_string(),
                digest: "a".repeat(64),
                size_bytes: 50,
                is_executable: true,
            },
            OutputFile {
                rel_path: "deps/app_bin.a.dwo".to_string(),
                digest: "b".repeat(64),
                size_bytes: 500,
                is_executable: false,
            },
            OutputFile {
                rel_path: "deps/libfoo.dwo".to_string(),
                digest: "c".repeat(64),
                size_bytes: 250,
                is_executable: false,
            },
            OutputFile {
                rel_path: "deps/app_bin.d".to_string(),
                digest: "d".repeat(64),
                size_bytes: 12,
                is_executable: false,
            },
        ];
        assert_eq!(binary_cache_policy_output_bytes(&outputs), 62);
    }

    #[cfg(unix)]
    #[test]
    fn barrier_only_build_script_stub_roundtrips_and_legacy_v1_defaults_false() {
        let dir = TempDir::new().unwrap();
        let stub_path = dir.path().join("build-script-barrier");
        let shebang = std::path::PathBuf::from("/usr/local/bin/shardc-exec-stub");

        let meta = BuildScriptStubMetadata {
            barrier_only: true,
            real_sibling_filename: "build_script_build-9999.shardc-real".to_string(),
            original_real_abs_path: "/tmp/ws/target/debug/build/local-pkg/build_script_build-9999.shardc-real"
                .to_string(),
            real_binary_digest: sample_digest(b"barrier-real-binary"),
            build_script_compile_digest: String::new(),
            package_sha256: String::new(),
            crate_name: "local-pkg".to_string(),
            crate_version: "0.1.0".to_string(),
            rustc_release: String::new(),
            rustc_commit_hash: String::new(),
            host_triple: String::new(),
            host_target_profile_dir: String::new(),
            rustc_sysroot: None,
        };

        write_build_script_stub_atomic(&stub_path, &shebang, &meta).unwrap();
        assert!(has_build_script_stub_header(&stub_path));
        assert_eq!(
            read_build_script_stub_file(&stub_path).unwrap(),
            Some(meta.clone())
        );

        // Legacy V1 JSON without `"barrier_only"` deserializes to `barrier_only: false`.
        let legacy_json = serde_json::json!({
            "real_sibling_filename": "build_script_build-1234.shardc-real",
            "original_real_abs_path": "/tmp/ws/target/debug/build/pkg-abc/build_script_build-1234.shardc-real",
            "real_binary_digest": sample_digest(b"legacy-real"),
            "build_script_compile_digest": sample_digest(b"legacy-compile"),
            "package_sha256": sample_digest(b"legacy-pkg"),
            "crate_name": "pkg",
            "crate_version": "1.0.0",
            "rustc_release": "1.86.0",
            "rustc_commit_hash": "05f9846f893b09a1be1fc8560e33fc3c815cfecb",
            "host_triple": "x86_64-unknown-linux-gnu",
            "host_target_profile_dir": "/tmp/ws/target/debug",
            "rustc_sysroot": null
        })
        .to_string();
        let legacy_cs = compute_build_script_stub_checksum(&legacy_json);
        let legacy_stub = format!(
            "#!{}\n{BUILD_SCRIPT_STUB_HEADER}\n# payload={legacy_json}\n# checksum={legacy_cs}\n",
            shebang.display()
        );
        let parsed = parse_build_script_stub_bytes(legacy_stub.as_bytes()).unwrap();
        assert!(!parsed.barrier_only);
    }
}
