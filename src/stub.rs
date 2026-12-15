use std::fs::{self, FileTimes};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use tempfile::NamedTempFile;

use crate::cas::CasStore;

pub const STUB_MAGIC: &[u8; 8] = b"MRSTUB01";
/// Fixed byte length of every canonical `MRSTUB01` stub file on disk:
/// - `[0..8]`   : magic `b"MRSTUB01"` (8 bytes)
/// - `[8]`      : `artifact_kind` u8 (`0=Other, 1=Rlib, 2=Rmeta, 3=So, 4=Dylib`)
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
}

impl StubArtifactKind {
    /// Classifies an artifact kind from a path's extension.
    pub fn from_path(path: &Path) -> Self {
        match path.extension().and_then(|e| e.to_str()) {
            Some("rlib") => Self::Rlib,
            Some("rmeta") => Self::Rmeta,
            Some("so") => Self::So,
            Some("dylib") => Self::Dylib,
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
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    tmp.persist(dest).map_err(|e| e.error)?;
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
    if stub_meta.len() != STUB_FILE_LEN as u64 {
        return Ok(None);
    }

    let file = fs::File::open(stub_path)?;
    let orig_mtime = file.metadata()?.modified()?;
    let Some(buf) = read_bounded_stub_candidate(file)? else {
        return Ok(None);
    };
    let Ok(on_disk) = decode_stub(&buf) else {
        return Ok(None);
    };
    if on_disk.digest != expected_digest {
        anyhow::bail!(
            "on-disk stub digest mismatch at {}: expected {}, found {}",
            stub_path.display(),
            expected_digest,
            on_disk.digest
        );
    }
    Ok(Some(orig_mtime))
}

fn copy_staged_file_to_stub(
    staged_path: &Path,
    stub_path: &Path,
    mode: u32,
    orig_mtime: std::time::SystemTime,
) -> anyhow::Result<()> {
    let mut src = fs::File::open(staged_path)?;
    let parent = normalized_parent(stub_path);
    let mut tmp = NamedTempFile::new_in(parent)?;
    std::io::copy(&mut src, &mut tmp)?;
    tmp.as_file_mut().flush()?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    tmp.as_file()
        .set_times(FileTimes::new().set_modified(orig_mtime))?;
    tmp.persist(stub_path).map_err(|e| e.error)?;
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
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    tmp.as_file()
        .set_times(FileTimes::new().set_modified(orig_mtime))?;
    tmp.persist(stub_path).map_err(|e| e.error)?;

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
        staged_file.set_permissions(fs::Permissions::from_mode(mode))?;
        staged_file.set_times(FileTimes::new().set_modified(orig_mtime))?;
        drop(staged_file);

        match fs::rename(staged_path, stub_path) {
            Ok(()) => {}
            Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {
                copy_staged_file_to_stub(staged_path, stub_path, mode, orig_mtime)?;
                let _ = fs::remove_file(staged_path);
            }
            Err(e) => return Err(e.into()),
        }
    } else {
        copy_staged_file_to_stub(staged_path, stub_path, mode, orig_mtime)?;
    }

    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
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
        ];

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
        let link_to_stub = dir.path().join("liblink.rlib");
        symlink(&valid_stub, &link_to_stub).unwrap();
        assert_eq!(read_stub_file(&link_to_stub).unwrap(), None);

        // Symlink pointing to a real file
        let link_to_real = dir.path().join("liblink_real.rlib");
        symlink(&real_rlib, &link_to_real).unwrap();
        assert_eq!(read_stub_file(&link_to_real).unwrap(), None);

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
}
