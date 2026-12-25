use std::collections::HashSet;
use std::fs;
use std::io::{self, Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, symlink};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::Context;
use walkdir::{DirEntry, WalkDir};

use crate::client::classify::lexical_normalize;

pub const TREE_BUNDLE_MAGIC: &[u8; 8] = b"MRTB0001";
pub const MAX_TREE_BUNDLE_ENTRIES: u32 = 200_000;
pub const MAX_TREE_BUNDLE_PATH_BYTES: usize = 4096;
pub const MAX_TREE_BUNDLE_SYMLINK_BYTES: usize = 4096;
pub const MAX_TREE_BUNDLE_EXTRACT_BYTES: u64 = 256 * 1024 * 1024;

const KIND_REGULAR_NON_EXEC: u8 = 0;
const KIND_REGULAR_EXEC: u8 = 1;
const KIND_SYMLINK: u8 = 2;
const STAT_FINGERPRINT_DOMAIN: &str = "shardc-tree-stat-v2";

/// Monotonic version of `out_dir_hygiene` filtering rules, mixed into
/// `TreeBundleCache::exclusions_hash` so rule upgrades never hit stale cache entries.
pub(crate) const OUT_DIR_HYGIENE_RULES_VERSION: u8 = 2;

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct TreePackExclusions {
    /// Skip `.git`, `node_modules`, `.venv` at any depth, plus depth-1 `target`.
    pub skip_standard_dirs: bool,
    /// Skip depth-1 `.cargo-checksum.json` and `.cargo-ok` regular files.
    pub skip_cargo_markers: bool,
    /// Sorted, deduplicated lexically normalized absolute directory paths to prune.
    pub excluded_abs_dirs: Vec<PathBuf>,
    /// Skip C/C++ build intermediates (`CMakeFiles/` dirs, `*.o`, `*.obj`, `*.d`, `*.dep`, `*.pdb`),
    /// native libraries (`*.a`, `*.lib`, `*.so`, `*.so.*`, `*.dylib`, `*.dll`), Rust intermediates
    /// (`*.rlib`, `*.rmeta`), and compiled ELF/Mach-O/PE native binaries (detected by strict magic
    /// bytes without following symlinks) unless explicitly listed in `keep_rel_paths`.
    pub out_dir_hygiene: bool,
    /// Sorted, deduplicated `/`-separated relative directory paths within the root (`""` for root)
    /// whose *direct-child* `*.a` and `*.lib` entries are skipped unless in `keep_rel_paths`.
    pub dedup_archive_rel_dirs: Vec<String>,
    /// Sorted, deduplicated `/`-separated relative file paths within the root that must never
    /// be excluded by `out_dir_hygiene` or `dedup_archive_rel_dirs`.
    pub keep_rel_paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TreeEntryKind {
    Regular { is_executable: bool, data: Vec<u8> },
    Symlink { target: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeEntry {
    pub rel_path: String,
    pub kind: TreeEntryKind,
}

#[derive(Debug, Clone)]
pub struct PackedTreeBundle {
    pub digest: String,
    pub bytes: Vec<u8>,
    pub total_file_bytes: u64,
    pub entry_count: u32,
    pub saw_tracked_path: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeStatFingerprint {
    /// 64-char lowercase BLAKE3 hex over sorted stat metadata of all included entries.
    pub fingerprint: String,
    pub total_file_bytes: u64,
    pub entry_count: u32,
    pub saw_tracked_path: bool,
    /// True if any included regular file's mtime is within 1 second of `now` or in the future.
    pub is_racy: bool,
}

/// Validates a relative path inside a `TreeBundle` archive.
pub fn validate_bundle_rel_path(rel_path: &str) -> anyhow::Result<()> {
    if rel_path.is_empty()
        || rel_path.len() > MAX_TREE_BUNDLE_PATH_BYTES
        || rel_path.contains('\0')
    {
        anyhow::bail!("invalid tree bundle rel_path: {rel_path:?}");
    }
    if rel_path
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        anyhow::bail!(
            "tree bundle rel_path contains empty segment, '.', or '..': {rel_path:?}"
        );
    }
    for comp in Path::new(rel_path).components() {
        match comp {
            Component::Normal(_) => {}
            _ => anyhow::bail!("non-normal component in tree bundle rel_path: {rel_path:?}"),
        }
    }
    Ok(())
}

/// Validates that a symlink target is normalized, relative, and resolves strictly inside the bundle root.
pub fn validate_bundle_symlink_target(rel_path: &str, target: &str) -> anyhow::Result<()> {
    validate_bundle_rel_path(rel_path)?;
    if target.is_empty()
        || target.len() > MAX_TREE_BUNDLE_SYMLINK_BYTES
        || target.contains('\0')
    {
        anyhow::bail!("invalid tree bundle symlink target: {target:?}");
    }
    if target.split('/').any(|seg| seg.is_empty() || seg == ".") {
        anyhow::bail!(
            "tree bundle symlink target must not contain '.' or empty segments: {target:?}"
        );
    }
    let target_path = Path::new(target);
    if !target_path.is_relative() {
        anyhow::bail!("tree bundle symlink target must be relative: {target:?}");
    }

    let mut stack: Vec<std::ffi::OsString> = match Path::new(rel_path).parent() {
        Some(parent) => parent
            .components()
            .filter_map(|c| match c {
                Component::Normal(s) => Some(s.to_os_string()),
                _ => None,
            })
            .collect(),
        None => Vec::new(),
    };

    let mut saw_normal = false;
    for comp in target_path.components() {
        match comp {
            Component::CurDir => {
                anyhow::bail!("tree bundle symlink target must not contain '.': {target:?}");
            }
            Component::ParentDir => {
                if saw_normal {
                    anyhow::bail!(
                        "tree bundle symlink target {target:?} contains '..' after normal component"
                    );
                }
                if stack.pop().is_none() {
                    anyhow::bail!(
                        "tree bundle symlink target {target:?} escapes bundle root from {rel_path:?}"
                    );
                }
            }
            Component::Normal(s) => {
                saw_normal = true;
                stack.push(s.to_os_string());
            }
            Component::RootDir | Component::Prefix(_) => {
                anyhow::bail!("tree bundle symlink target must be relative: {target:?}");
            }
        }
    }

    if stack.is_empty() {
        anyhow::bail!(
            "tree bundle symlink target {target:?} resolves to bundle root rather than strictly inside it"
        );
    }

    Ok(())
}

fn check_no_prefix_collisions(entries: &[TreeEntry]) -> anyhow::Result<()> {
    let mut ancestor_dirs: HashSet<&str> = HashSet::new();
    for entry in entries {
        for (idx, b) in entry.rel_path.bytes().enumerate() {
            if b == b'/' {
                ancestor_dirs.insert(&entry.rel_path[..idx]);
            }
        }
    }
    for entry in entries {
        if ancestor_dirs.contains(entry.rel_path.as_str()) {
            anyhow::bail!(
                "tree bundle path collision: {:?} is both an entry and an ancestor directory",
                entry.rel_path
            );
        }
    }
    Ok(())
}

/// Encodes entries into canonical deterministic `MRTB0001` binary format, sorting `entries` in place.
pub fn encode_tree_bundle(entries: &mut [TreeEntry]) -> anyhow::Result<Vec<u8>> {
    if entries.len() > MAX_TREE_BUNDLE_ENTRIES as usize {
        anyhow::bail!(
            "tree bundle entry count {} exceeds max {}",
            entries.len(),
            MAX_TREE_BUNDLE_ENTRIES
        );
    }

    for entry in entries.iter() {
        validate_bundle_rel_path(&entry.rel_path)?;
        if let TreeEntryKind::Symlink { target } = &entry.kind {
            validate_bundle_symlink_target(&entry.rel_path, target)?;
        }
    }

    entries.sort_by(|a, b| a.rel_path.as_bytes().cmp(b.rel_path.as_bytes()));
    for pair in entries.windows(2) {
        if pair[0].rel_path == pair[1].rel_path {
            anyhow::bail!("duplicate tree bundle rel_path: {:?}", pair[0].rel_path);
        }
    }
    check_no_prefix_collisions(entries)?;

    let mut payload_hint = 12usize;
    for entry in entries.iter() {
        payload_hint = payload_hint.saturating_add(1 + 4 + entry.rel_path.len());
        match &entry.kind {
            TreeEntryKind::Regular { data, .. } => {
                payload_hint = payload_hint.saturating_add(8 + data.len());
            }
            TreeEntryKind::Symlink { target } => {
                payload_hint = payload_hint.saturating_add(4 + target.len());
            }
        }
    }

    let mut out = Vec::with_capacity(payload_hint);
    out.extend_from_slice(TREE_BUNDLE_MAGIC);
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());

    for entry in entries.iter() {
        match &entry.kind {
            TreeEntryKind::Regular {
                is_executable,
                data,
            } => {
                out.push(if *is_executable {
                    KIND_REGULAR_EXEC
                } else {
                    KIND_REGULAR_NON_EXEC
                });
                out.extend_from_slice(&(entry.rel_path.len() as u32).to_le_bytes());
                out.extend_from_slice(entry.rel_path.as_bytes());
                out.extend_from_slice(&(data.len() as u64).to_le_bytes());
                out.extend_from_slice(data);
            }
            TreeEntryKind::Symlink { target } => {
                out.push(KIND_SYMLINK);
                out.extend_from_slice(&(entry.rel_path.len() as u32).to_le_bytes());
                out.extend_from_slice(entry.rel_path.as_bytes());
                out.extend_from_slice(&(target.len() as u32).to_le_bytes());
                out.extend_from_slice(target.as_bytes());
            }
        }
    }

    Ok(out)
}

struct ByteCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> ByteCursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn read_exact_slice(&mut self, len: usize) -> anyhow::Result<&'a [u8]> {
        if self.remaining() < len {
            anyhow::bail!(
                "truncated tree bundle: need {len} bytes, only {} remaining",
                self.remaining()
            );
        }
        let end = self.pos + len;
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> anyhow::Result<u8> {
        Ok(self.read_exact_slice(1)?[0])
    }

    fn read_u32_le(&mut self) -> anyhow::Result<u32> {
        let bytes: [u8; 4] = self
            .read_exact_slice(4)?
            .try_into()
            .expect("slice length is 4");
        Ok(u32::from_le_bytes(bytes))
    }

    fn read_u64_le(&mut self) -> anyhow::Result<u64> {
        let bytes: [u8; 8] = self
            .read_exact_slice(8)?
            .try_into()
            .expect("slice length is 8");
        Ok(u64::from_le_bytes(bytes))
    }
}

/// Decodes and validates a canonical `MRTB0001` binary buffer.
pub fn decode_tree_bundle(bytes: &[u8], max_total_file_bytes: u64) -> anyhow::Result<Vec<TreeEntry>> {
    let mut cur = ByteCursor::new(bytes);
    let magic = cur
        .read_exact_slice(TREE_BUNDLE_MAGIC.len())
        .context("truncated tree bundle header")?;
    if magic != TREE_BUNDLE_MAGIC {
        anyhow::bail!("invalid tree bundle magic");
    }

    let entry_count = cur
        .read_u32_le()
        .context("truncated tree bundle entry_count")?;
    if entry_count > MAX_TREE_BUNDLE_ENTRIES {
        anyhow::bail!(
            "tree bundle entry_count {entry_count} exceeds max {MAX_TREE_BUNDLE_ENTRIES}"
        );
    }

    let mut entries: Vec<TreeEntry> = Vec::with_capacity((entry_count as usize).min(1024));
    let mut total_file_bytes: u64 = 0;

    for _ in 0..entry_count {
        let kind_tag = cur.read_u8()?;
        let path_len = cur.read_u32_le()? as usize;
        if path_len == 0 || path_len > MAX_TREE_BUNDLE_PATH_BYTES {
            anyhow::bail!("invalid tree bundle path_len: {path_len}");
        }
        let path_bytes = cur.read_exact_slice(path_len)?;
        let rel_path = std::str::from_utf8(path_bytes)
            .context("invalid UTF-8 in tree bundle rel_path")?
            .to_owned();
        validate_bundle_rel_path(&rel_path)?;

        if let Some(prev) = entries.last()
            && rel_path.as_bytes() <= prev.rel_path.as_bytes()
        {
            anyhow::bail!(
                "tree bundle entries not strictly ascending: {:?} after {:?}",
                rel_path,
                prev.rel_path
            );
        }

        let kind = match kind_tag {
            KIND_REGULAR_NON_EXEC | KIND_REGULAR_EXEC => {
                let data_len = cur.read_u64_le()?;
                total_file_bytes = total_file_bytes
                    .checked_add(data_len)
                    .ok_or_else(|| anyhow::anyhow!("tree bundle file byte total overflow"))?;
                if total_file_bytes > max_total_file_bytes {
                    anyhow::bail!(
                        "tree bundle total file bytes {total_file_bytes} exceeds max {max_total_file_bytes}"
                    );
                }
                let data_len_usize = usize::try_from(data_len)
                    .context("tree bundle entry length exceeds platform usize")?;
                let data = cur.read_exact_slice(data_len_usize)?.to_vec();
                TreeEntryKind::Regular {
                    is_executable: kind_tag == KIND_REGULAR_EXEC,
                    data,
                }
            }
            KIND_SYMLINK => {
                let target_len = cur.read_u32_le()? as usize;
                if target_len == 0 || target_len > MAX_TREE_BUNDLE_SYMLINK_BYTES {
                    anyhow::bail!("invalid tree bundle symlink target_len: {target_len}");
                }
                let target_bytes = cur.read_exact_slice(target_len)?;
                let target = std::str::from_utf8(target_bytes)
                    .context("invalid UTF-8 in tree bundle symlink target")?
                    .to_owned();
                validate_bundle_symlink_target(&rel_path, &target)?;
                TreeEntryKind::Symlink { target }
            }
            _ => anyhow::bail!("unknown tree bundle entry kind tag: {kind_tag}"),
        };

        entries.push(TreeEntry { rel_path, kind });
    }

    if cur.remaining() != 0 {
        anyhow::bail!(
            "trailing {} bytes after tree bundle entries",
            cur.remaining()
        );
    }

    check_no_prefix_collisions(&entries)?;
    Ok(entries)
}

fn all_normal_components(path: &Path) -> Option<String> {
    let mut parts = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(s) => {
                let s_str = s.to_str()?;
                if s_str.contains('\0') {
                    return None;
                }
                parts.push(s_str);
            }
            _ => return None,
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

fn relative_path_from_to(base_rel: &Path, target_rel: &Path) -> String {
    let base_comps: Vec<_> = base_rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s),
            _ => None,
        })
        .collect();
    let target_comps: Vec<_> = target_rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s),
            _ => None,
        })
        .collect();

    let mut common = 0;
    while common < base_comps.len()
        && common < target_comps.len()
        && base_comps[common] == target_comps[common]
    {
        common += 1;
    }

    let mut parts: Vec<String> =
        Vec::with_capacity((base_comps.len() - common) + (target_comps.len() - common));
    for _ in 0..(base_comps.len() - common) {
        parts.push("..".to_string());
    }
    for comp in &target_comps[common..] {
        parts.push(comp.to_string_lossy().into_owned());
    }
    if parts.is_empty() {
        ".".to_string()
    } else {
        parts.join("/")
    }
}

/// Normalizes a relative symlink target inside a tree bundle relative to `rel_path`
/// (e.g. `"sub/link"` with raw target `"./../src/lib.rs"` -> `Some("../src/lib.rs")`).
/// Returns `None` if `raw_target` is absolute, contains NUL, escapes the bundle root,
/// resolves to the bundle root itself, or fails `validate_bundle_symlink_target`.
pub fn normalize_relative_symlink_target(rel_path: &Path, raw_target: &Path) -> Option<String> {
    if raw_target.is_absolute() {
        return None;
    }
    let rel_str = all_normal_components(rel_path)?;
    let base_rel = rel_path.parent().unwrap_or_else(|| Path::new(""));
    let mut stack: Vec<std::ffi::OsString> = base_rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_os_string()),
            _ => None,
        })
        .collect();
    for comp in raw_target.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                stack.pop()?;
            }
            Component::Normal(s) => {
                if s.to_str().is_none_or(|st| st.contains('\0')) {
                    return None;
                }
                stack.push(s.to_os_string());
            }
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if stack.is_empty() {
        return None;
    }
    let mut resolved_rel = PathBuf::new();
    for s in stack {
        resolved_rel.push(s);
    }
    let target_str = relative_path_from_to(base_rel, &resolved_rel);
    if validate_bundle_symlink_target(&rel_str, &target_str).is_err() {
        return None;
    }
    Some(target_str)
}

fn resolve_bundle_symlink_target(
    entry_path: &Path,
    root_norm: &Path,
    rel_path: &Path,
    rel_str: &str,
) -> anyhow::Result<Option<String>> {
    let raw_target = fs::read_link(entry_path)
        .with_context(|| format!("failed to read symlink {}", entry_path.display()))?;
    if !raw_target.is_absolute() {
        return Ok(normalize_relative_symlink_target(rel_path, &raw_target));
    }

    let base_rel = rel_path.parent().unwrap_or_else(|| Path::new(""));
    let resolved = lexical_normalize(&raw_target);
    let Ok(stripped) = resolved.strip_prefix(root_norm) else {
        return Ok(None);
    };
    if all_normal_components(stripped).is_none() {
        return Ok(None);
    }

    let target_str = relative_path_from_to(base_rel, stripped);
    if validate_bundle_symlink_target(rel_str, &target_str).is_err() {
        return Ok(None);
    }
    Ok(Some(target_str))
}

pub(crate) fn tree_dir_allowed(
    root_norm: &Path,
    e: &DirEntry,
    exclusions: &TreePackExclusions,
) -> bool {
    if e.depth() > 0 && e.file_type().is_dir() {
        let name = e.file_name();
        if exclusions.skip_standard_dirs
            && (name == ".git"
                || name == "node_modules"
                || name == ".venv"
                || (e.depth() == 1 && name == "target"))
        {
            return false;
        }
        if !exclusions.excluded_abs_dirs.is_empty() {
            let dir_norm = lexical_normalize(e.path());
            if exclusions.excluded_abs_dirs.contains(&dir_norm) {
                return false;
            }
        }
        if exclusions.out_dir_hygiene
            && name == "CMakeFiles"
            && let Ok(rel_path) = e.path().strip_prefix(root_norm)
            && let Some(rel_dir) = all_normal_components(rel_path)
        {
            let prefix = format!("{rel_dir}/");
            let has_keep_descendant = exclusions
                .keep_rel_paths
                .iter()
                .any(|k| k == &rel_dir || k.starts_with(&prefix));
            if !has_keep_descendant {
                return false;
            }
        }
    }
    true
}

pub(crate) fn is_versioned_shared_object_name(file_name: &str) -> bool {
    let Some((prefix, suffix)) = file_name.split_once(".so.") else {
        return false;
    };
    !prefix.is_empty()
        && !suffix.is_empty()
        && suffix
            .split('.')
            .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()))
}

/// Returns `true` if `path` (opened with `O_NOFOLLOW` and verified `is_file()`,
/// never following symlinks) begins with strict compiled native binary magic bytes:
/// - ELF: `\x7fELF`
/// - Mach-O 32/64-bit: `0xFEEDFACE`, `0xCEFAEDFE`, `0xFEEDFACF`, `0xCFFAEDFE`
/// - Mach-O universal/fat: `0xCAFEBABE` (big-endian) or `0xBEBAFECA` (little-endian)
///   with `n >= 12`, `nfat_arch` (`hdr[4..8]`) in `1..=16`, and `cputype` (`hdr[8..12]`)
///   having `(cputype & !0x0300_0000)` in `{7 /* x86 */, 12 /* arm */, 18 /* ppc */}`
///   (distinguishing fat Mach-O binaries from Java `.class` files)
/// - PE/COFF: `b"MZ"` with valid `u32` LE `e_lfanew` at offset `0x3c` (`>= 0x40`, `<= 4096`)
///   pointing to `b"PE\0\0"`
/// Returns `false` on any I/O error, symlink (`ELOOP`), non-regular file, or short file.
pub(crate) fn is_compiled_native_binary(path: &Path) -> bool {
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

    let mut hdr = [0u8; 64];
    let mut n = 0;
    while n < hdr.len() {
        match file.read(&mut hdr[n..]) {
            Ok(0) => break,
            Ok(read) => n += read,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return false,
        }
    }
    if n < 4 {
        return false;
    }

    if &hdr[0..4] == b"\x7fELF" {
        return true;
    }

    if matches!(
        &hdr[0..4],
        [0xfe, 0xed, 0xfa, 0xce]
            | [0xce, 0xfa, 0xed, 0xfe]
            | [0xfe, 0xed, 0xfa, 0xcf]
            | [0xcf, 0xfa, 0xed, 0xfe]
    ) {
        return true;
    }

    if hdr[0..4] == [0xca, 0xfe, 0xba, 0xbe] {
        if n < 12 {
            return false;
        }
        let nfat_arch = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
        let cputype = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
        return (1..=16).contains(&nfat_arch) && matches!(cputype & !0x0300_0000, 7 | 12 | 18);
    }

    if hdr[0..4] == [0xbe, 0xba, 0xfe, 0xca] {
        if n < 12 {
            return false;
        }
        let nfat_arch = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
        let cputype = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
        return (1..=16).contains(&nfat_arch) && matches!(cputype & !0x0300_0000, 7 | 12 | 18);
    }

    if &hdr[0..2] == b"MZ" && n >= 64 {
        let e_lfanew = u32::from_le_bytes([hdr[0x3c], hdr[0x3d], hdr[0x3e], hdr[0x3f]]);
        if !(0x40..=4096).contains(&e_lfanew) {
            return false;
        }
        if file.seek(SeekFrom::Start(u64::from(e_lfanew))).is_err() {
            return false;
        }
        let mut sig = [0u8; 4];
        if file.read_exact(&mut sig).is_err() {
            return false;
        }
        return sig == *b"PE\0\0";
    }

    false
}

/// Returns `true` if `rel_str` is kept by `out_dir_hygiene` / `dedup_archive_rel_dirs`
/// and (when `exclusions.out_dir_hygiene` is `true` and `is_file` is `true`
/// and `rel_str` is not in `exclusions.keep_rel_paths`) `entry_path` is not a compiled
/// native binary.
pub(crate) fn tree_entry_allowed_with_path(
    rel_str: &str,
    depth: usize,
    is_file: bool,
    entry_path: Option<&Path>,
    exclusions: &TreePackExclusions,
) -> bool {
    if exclusions.skip_cargo_markers && depth == 1 && is_file {
        let file_name = rel_str.rsplit('/').next().unwrap_or(rel_str);
        if matches!(file_name, ".cargo-checksum.json" | ".cargo-ok") {
            return false;
        }
    }
    if !exclusions.out_dir_hygiene && exclusions.dedup_archive_rel_dirs.is_empty() {
        return true;
    }
    if exclusions.keep_rel_paths.iter().any(|k| k == rel_str) {
        return true;
    }
    let ext = Path::new(rel_str)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    if exclusions.out_dir_hygiene {
        let file_name = Path::new(rel_str)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("");
        if matches!(
            ext.as_deref(),
            Some(
                "o" | "obj"
                    | "d"
                    | "dep"
                    | "pdb"
                    | "a"
                    | "lib"
                    | "so"
                    | "dylib"
                    | "dll"
                    | "rlib"
                    | "rmeta"
            )
        ) || is_versioned_shared_object_name(file_name)
        {
            return false;
        }
        if is_file && let Some(path) = entry_path && is_compiled_native_binary(path) {
            return false;
        }
    }
    if !exclusions.dedup_archive_rel_dirs.is_empty()
        && matches!(ext.as_deref(), Some("a" | "lib"))
    {
        let parent_dir = rel_str.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
        if exclusions
            .dedup_archive_rel_dirs
            .iter()
            .any(|d| d == parent_dir)
        {
            return false;
        }
    }
    true
}

#[allow(dead_code)]
pub(crate) fn tree_entry_allowed(
    rel_str: &str,
    depth: usize,
    is_file: bool,
    exclusions: &TreePackExclusions,
) -> bool {
    tree_entry_allowed_with_path(rel_str, depth, is_file, None, exclusions)
}

enum WalkTreeItem<'a> {
    Regular {
        rel_str: String,
        path: &'a Path,
        meta: fs::Metadata,
    },
    Symlink {
        rel_str: String,
        target: String,
    },
}

fn walk_tree_items<F>(
    root_norm: &Path,
    exclusions: &TreePackExclusions,
    track_rel_path: Option<&str>,
    mut on_item: F,
) -> anyhow::Result<Option<bool>>
where
    F: FnMut(WalkTreeItem<'_>) -> anyhow::Result<bool>,
{
    let root_norm = lexical_normalize(root_norm);
    let mut saw_tracked_path = false;

    let walker = WalkDir::new(&root_norm)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| tree_dir_allowed(&root_norm, e, exclusions));

    for entry_res in walker {
        let entry = entry_res
            .with_context(|| format!("failed walking directory {}", root_norm.display()))?;
        let ft = entry.file_type();
        if ft.is_dir() || (!ft.is_file() && !ft.is_symlink()) {
            continue;
        }

        let rel_path = entry
            .path()
            .strip_prefix(&root_norm)
            .with_context(|| format!("entry {} not under root {}", entry.path().display(), root_norm.display()))?;
        let Some(rel_str) = all_normal_components(rel_path) else {
            continue;
        };
        if !tree_entry_allowed_with_path(
            &rel_str,
            entry.depth(),
            ft.is_file(),
            ft.is_file().then_some(entry.path()),
            exclusions,
        ) {
            continue;
        }

        if ft.is_file() {
            let meta = entry
                .metadata()
                .with_context(|| format!("failed to stat {}", entry.path().display()))?;
            if track_rel_path == Some(rel_str.as_str()) {
                saw_tracked_path = true;
            }
            if !on_item(WalkTreeItem::Regular {
                rel_str,
                path: entry.path(),
                meta,
            })? {
                return Ok(None);
            }
        } else if ft.is_symlink()
            && let Some(target) =
                resolve_bundle_symlink_target(entry.path(), &root_norm, rel_path, &rel_str)?
        {
            if track_rel_path == Some(rel_str.as_str()) {
                saw_tracked_path = true;
            }
            if !on_item(WalkTreeItem::Symlink { rel_str, target })? {
                return Ok(None);
            }
        }
    }

    Ok(Some(saw_tracked_path))
}

fn is_racy_mtime(meta: &fs::Metadata, now: SystemTime) -> bool {
    let Ok(mtime) = meta.modified() else {
        return true;
    };
    match now.duration_since(mtime) {
        Ok(elapsed) => elapsed < Duration::from_secs(1),
        Err(_) => true,
    }
}

enum StatRecord {
    Regular {
        rel_path: String,
        len: u64,
        dev: u64,
        ino: u64,
        mtime: i64,
        mtime_nsec: i64,
        ctime: i64,
        ctime_nsec: i64,
        is_executable: u8,
    },
    Symlink {
        rel_path: String,
        target: String,
    },
}

impl StatRecord {
    fn rel_path(&self) -> &str {
        match self {
            Self::Regular { rel_path, .. } | Self::Symlink { rel_path, .. } => rel_path,
        }
    }
}

fn write_str(h: &mut blake3::Hasher, s: &str) {
    h.update(&(s.len() as u64).to_le_bytes());
    h.update(s.as_bytes());
}

#[cfg(not(unix))]
fn system_time_to_unix_parts(t: Option<SystemTime>) -> (i64, i64) {
    match t {
        Some(ts) => match ts.duration_since(SystemTime::UNIX_EPOCH) {
            Ok(d) => (d.as_secs() as i64, i64::from(d.subsec_nanos())),
            Err(e) => {
                let d = e.duration();
                (-(d.as_secs() as i64), -i64::from(d.subsec_nanos()))
            }
        },
        None => (0, 0),
    }
}

fn build_stat_record_regular(rel_path: String, path: &Path, meta: &fs::Metadata) -> StatRecord {
    #[cfg(unix)]
    let _ = path;
    let is_executable = u8::from(crate::platform::metadata_is_unix_executable(meta));
    #[cfg(unix)]
    let (dev, ino, mtime, mtime_nsec, ctime, ctime_nsec) = (
        meta.dev(),
        meta.ino(),
        meta.mtime(),
        meta.mtime_nsec(),
        meta.ctime(),
        meta.ctime_nsec(),
    );
    #[cfg(not(unix))]
    let (dev, ino, mtime, mtime_nsec, ctime, ctime_nsec) = {
        let (dev, ino) = crate::platform::file_identity_from_path(path)
            .map(|id| (id.dev, id.ino))
            .unwrap_or((0, 0));
        let (mtime, mtime_nsec) = system_time_to_unix_parts(meta.modified().ok());
        let (ctime, ctime_nsec) = system_time_to_unix_parts(meta.created().ok());
        (dev, ino, mtime, mtime_nsec, ctime, ctime_nsec)
    };
    StatRecord::Regular {
        rel_path,
        len: meta.len(),
        dev,
        ino,
        mtime,
        mtime_nsec,
        ctime,
        ctime_nsec,
        is_executable,
    }
}

fn finalize_stat_fingerprint(
    mut records: Vec<StatRecord>,
    total_file_bytes: u64,
    saw_tracked_path: bool,
    is_racy: bool,
) -> anyhow::Result<TreeStatFingerprint> {
    if records.len() > MAX_TREE_BUNDLE_ENTRIES as usize {
        anyhow::bail!(
            "directory entry count {} exceeds max {}",
            records.len(),
            MAX_TREE_BUNDLE_ENTRIES
        );
    }

    records.sort_by(|a, b| a.rel_path().as_bytes().cmp(b.rel_path().as_bytes()));

    let mut h = blake3::Hasher::new();
    write_str(&mut h, STAT_FINGERPRINT_DOMAIN);
    h.update(&(records.len() as u64).to_le_bytes());
    for rec in &records {
        match rec {
            StatRecord::Regular {
                rel_path,
                len,
                dev,
                ino,
                mtime,
                mtime_nsec,
                ctime,
                ctime_nsec,
                is_executable,
            } => {
                h.update(&[0u8]);
                write_str(&mut h, rel_path);
                h.update(&len.to_le_bytes());
                h.update(&dev.to_le_bytes());
                h.update(&ino.to_le_bytes());
                h.update(&mtime.to_le_bytes());
                h.update(&mtime_nsec.to_le_bytes());
                h.update(&ctime.to_le_bytes());
                h.update(&ctime_nsec.to_le_bytes());
                h.update(&[*is_executable]);
            }
            StatRecord::Symlink { rel_path, target } => {
                h.update(&[1u8]);
                write_str(&mut h, rel_path);
                write_str(&mut h, target);
            }
        }
    }

    Ok(TreeStatFingerprint {
        fingerprint: h.finalize().to_hex().to_string(),
        total_file_bytes,
        entry_count: records.len() as u32,
        saw_tracked_path,
        is_racy,
    })
}

/// Computes a deterministic stat-only BLAKE3 fingerprint and racy-mtime flag for a directory tree.
pub fn fingerprint_directory(
    root_norm: &Path,
    exclusions: &TreePackExclusions,
    track_rel_path: Option<&str>,
    max_file_bytes: u64,
) -> anyhow::Result<Option<TreeStatFingerprint>> {
    let mut records: Vec<StatRecord> = Vec::new();
    let mut total_file_bytes: u64 = 0;
    let mut is_racy = false;
    let now = SystemTime::now();

    let Some(saw_tracked_path) =
        walk_tree_items(root_norm, exclusions, track_rel_path, |item| {
            match item {
                WalkTreeItem::Regular { rel_str, path, meta } => {
                    let Some(next_total) = total_file_bytes.checked_add(meta.len()) else {
                        return Ok(false);
                    };
                    if next_total > max_file_bytes {
                        return Ok(false);
                    }
                    total_file_bytes = next_total;
                    if is_racy_mtime(&meta, now) {
                        is_racy = true;
                    }
                    records.push(build_stat_record_regular(rel_str, path, &meta));
                }
                WalkTreeItem::Symlink { rel_str, target } => {
                    records.push(StatRecord::Symlink {
                        rel_path: rel_str,
                        target,
                    });
                }
            }
            Ok(true)
        })?
    else {
        return Ok(None);
    };

    finalize_stat_fingerprint(records, total_file_bytes, saw_tracked_path, is_racy).map(Some)
}

fn pack_directory_inner(
    root_norm: &Path,
    exclusions: &TreePackExclusions,
    track_rel_path: Option<&str>,
    max_file_bytes: u64,
    collect_fp: bool,
) -> anyhow::Result<Option<(PackedTreeBundle, Option<TreeStatFingerprint>)>> {
    let mut entries: Vec<TreeEntry> = Vec::new();
    let mut total_file_bytes: u64 = 0;
    let mut records: Vec<StatRecord> = Vec::new();
    let mut stat_total_bytes: u64 = 0;
    let mut is_racy = false;
    let now = SystemTime::now();

    let Some(saw_tracked_path) =
        walk_tree_items(root_norm, exclusions, track_rel_path, |item| {
            match item {
                WalkTreeItem::Regular {
                    rel_str,
                    path,
                    meta,
                } => {
                    let Some(projected_total) = total_file_bytes.checked_add(meta.len()) else {
                        return Ok(false);
                    };
                    if projected_total > max_file_bytes {
                        return Ok(false);
                    }
                    let data = fs::read(path)
                        .with_context(|| format!("failed to read {}", path.display()))?;
                    let Some(actual_total) = total_file_bytes.checked_add(data.len() as u64) else {
                        return Ok(false);
                    };
                    if actual_total > max_file_bytes {
                        return Ok(false);
                    }
                    total_file_bytes = actual_total;
                    if collect_fp {
                        stat_total_bytes = stat_total_bytes.saturating_add(meta.len());
                        if data.len() as u64 != meta.len() || is_racy_mtime(&meta, now) {
                            is_racy = true;
                        }
                        records.push(build_stat_record_regular(rel_str.clone(), path, &meta));
                    }
                    let is_executable = crate::platform::metadata_is_unix_executable(&meta);
                    entries.push(TreeEntry {
                        rel_path: rel_str,
                        kind: TreeEntryKind::Regular {
                            is_executable,
                            data,
                        },
                    });
                }
                WalkTreeItem::Symlink { rel_str, target } => {
                    if collect_fp {
                        records.push(StatRecord::Symlink {
                            rel_path: rel_str.clone(),
                            target: target.clone(),
                        });
                    }
                    entries.push(TreeEntry {
                        rel_path: rel_str,
                        kind: TreeEntryKind::Symlink { target },
                    });
                }
            }
            Ok(true)
        })?
    else {
        return Ok(None);
    };

    let bytes = encode_tree_bundle(&mut entries)?;
    let digest = blake3::hash(&bytes).to_hex().to_string();
    let fp = if collect_fp {
        Some(finalize_stat_fingerprint(
            records,
            stat_total_bytes,
            saw_tracked_path,
            is_racy,
        )?)
    } else {
        None
    };

    Ok(Some((
        PackedTreeBundle {
            digest,
            bytes,
            total_file_bytes,
            entry_count: entries.len() as u32,
            saw_tracked_path,
        },
        fp,
    )))
}

/// Packs a directory tree into a canonical `MRTB0001` `TreeBundle`, returning `Ok(None)` if `max_file_bytes` is exceeded.
pub fn pack_directory(
    root_norm: &Path,
    exclusions: &TreePackExclusions,
    track_rel_path: Option<&str>,
    max_file_bytes: u64,
) -> anyhow::Result<Option<PackedTreeBundle>> {
    Ok(
        pack_directory_inner(root_norm, exclusions, track_rel_path, max_file_bytes, false)?
            .map(|(packed, _)| packed),
    )
}

/// Packs a directory tree into a canonical `MRTB0001` `TreeBundle` while simultaneously computing its pre-pack `TreeStatFingerprint`.
pub fn pack_directory_with_pre_fingerprint(
    root_norm: &Path,
    exclusions: &TreePackExclusions,
    track_rel_path: Option<&str>,
    max_file_bytes: u64,
) -> anyhow::Result<Option<(PackedTreeBundle, TreeStatFingerprint)>> {
    Ok(
        pack_directory_inner(root_norm, exclusions, track_rel_path, max_file_bytes, true)?
            .map(|(packed, fp)| (packed, fp.expect("pre-fingerprint collected"))),
    )
}

fn unpack_entries_inner(
    entries: &[TreeEntry],
    dest_dir: &Path,
    readonly: bool,
) -> anyhow::Result<u64> {
    fs::create_dir_all(dest_dir)
        .with_context(|| format!("failed to create unpack dest_dir {}", dest_dir.display()))?;

    let mut created_dirs: HashSet<PathBuf> = HashSet::new();
    let mut total_file_bytes: u64 = 0;

    for entry in entries {
        let rel_path = Path::new(&entry.rel_path);
        let dest = dest_dir.join(rel_path);

        let mut cur = dest_dir.to_path_buf();
        let mut missing = false;
        let comps: Vec<_> = rel_path.components().collect();
        for (idx, comp) in comps.iter().enumerate() {
            cur.push(comp);
            let is_last = idx + 1 == comps.len();
            if !is_last {
                created_dirs.insert(cur.clone());
            }
            if !missing {
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            anyhow::bail!(
                                "symlink encountered along unpack path {}",
                                cur.display()
                            );
                        }
                        if is_last {
                            anyhow::bail!("destination already exists: {}", cur.display());
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        missing = true;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        }

        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).with_context(|| {
                format!("failed to create parent dirs for {}", dest.display())
            })?;
        }

        match &entry.kind {
            TreeEntryKind::Regular {
                is_executable,
                data,
            } => {
                let mut opts = fs::OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(unix)]
                opts.custom_flags(libc::O_NOFOLLOW);
                let mut file = opts
                    .open(&dest)
                    .with_context(|| format!("failed to create unpacked file {}", dest.display()))?;
                file.write_all(data)
                    .with_context(|| format!("failed to write unpacked file {}", dest.display()))?;
                let mode = match (readonly, *is_executable) {
                    (true, true) => 0o555,
                    (true, false) => 0o444,
                    (false, true) => 0o755,
                    (false, false) => 0o644,
                };
                crate::platform::set_file_unix_mode(&file, mode).with_context(
                    || format!("failed to chmod unpacked file {}", dest.display()),
                )?;
                total_file_bytes = total_file_bytes
                    .checked_add(data.len() as u64)
                    .ok_or_else(|| anyhow::anyhow!("unpacked byte count overflow"))?;
            }
            TreeEntryKind::Symlink { target } => {
                #[cfg(unix)]
                symlink(target, &dest).with_context(|| {
                    format!("failed to create symlink {} -> {target}", dest.display())
                })?;
                #[cfg(not(unix))]
                anyhow::bail!(
                    "cannot unpack symlink {} -> {target} on non-Unix platform",
                    dest.display()
                );
            }
        }
    }

    let dir_mode = if readonly { 0o555 } else { 0o755 };
    let mut dirs: Vec<PathBuf> = created_dirs.into_iter().collect();
    dirs.sort_by(|a, b| {
        b.components()
            .count()
            .cmp(&a.components().count())
            .then_with(|| b.cmp(a))
    });
    for dir in dirs {
        crate::platform::set_unix_mode(&dir, dir_mode)
            .with_context(|| format!("failed to chmod {dir_mode:#o} dir {}", dir.display()))?;
    }
    crate::platform::set_unix_mode(dest_dir, dir_mode).with_context(|| {
        format!(
            "failed to chmod {dir_mode:#o} root dir {}",
            dest_dir.display()
        )
    })?;

    Ok(total_file_bytes)
}

/// Unpacks a validated `MRTB0001` bundle into `dest_dir` and marks files, subdirs, and `dest_dir` read-only.
pub fn unpack_to_readonly_dir(
    bundle_bytes: &[u8],
    dest_dir: &Path,
    max_total_file_bytes: u64,
) -> anyhow::Result<u64> {
    let entries = decode_tree_bundle(bundle_bytes, max_total_file_bytes)?;
    unpack_entries_inner(&entries, dest_dir, true)
}

/// Unpacks already-decoded `TreeEntry`s into an empty writable `dest_dir`
/// (`0o755` executable / `0o644` regular files, `0o755` directories — never read-only).
/// Re-validates every entry (`validate_bundle_rel_path`, `validate_bundle_symlink_target`,
/// `check_no_prefix_collisions`, `max_total_file_bytes`), creates files with
/// `OpenOptions::new().write(true).create_new(true)` + `O_NOFOLLOW` on Unix, and
/// shares the core unpack implementation with `unpack_to_readonly_dir`.
pub fn unpack_entries_to_writable_dir(
    entries: &[TreeEntry],
    dest_dir: &Path,
    max_total_file_bytes: u64,
) -> anyhow::Result<u64> {
    if entries.len() > MAX_TREE_BUNDLE_ENTRIES as usize {
        anyhow::bail!(
            "tree bundle entry count {} exceeds max {}",
            entries.len(),
            MAX_TREE_BUNDLE_ENTRIES
        );
    }
    let mut seen_paths: HashSet<&str> = HashSet::with_capacity(entries.len());
    let mut total_file_bytes: u64 = 0;
    for entry in entries {
        validate_bundle_rel_path(&entry.rel_path)?;
        if !seen_paths.insert(entry.rel_path.as_str()) {
            anyhow::bail!("duplicate tree bundle rel_path: {:?}", entry.rel_path);
        }
        match &entry.kind {
            TreeEntryKind::Regular { data, .. } => {
                total_file_bytes = total_file_bytes
                    .checked_add(data.len() as u64)
                    .ok_or_else(|| anyhow::anyhow!("tree bundle file byte total overflow"))?;
                if total_file_bytes > max_total_file_bytes {
                    anyhow::bail!(
                        "tree bundle total file bytes {total_file_bytes} exceeds max {max_total_file_bytes}"
                    );
                }
            }
            TreeEntryKind::Symlink { target } => {
                validate_bundle_symlink_target(&entry.rel_path, target)?;
            }
        }
    }
    check_no_prefix_collisions(entries)?;
    unpack_entries_inner(entries, dest_dir, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    #[cfg(unix)]
    fn make_dirs_writable(root: &Path) {
        for entry in WalkDir::new(root)
            .follow_links(false)
            .contents_first(false)
            .into_iter()
            .flatten()
        {
            if entry.file_type().is_dir()
                && let Ok(meta) = entry.metadata()
            {
                let mode = meta.permissions().mode();
                if (mode & 0o700) != 0o700 {
                    let _ = fs::set_permissions(
                        entry.path(),
                        fs::Permissions::from_mode(mode | 0o700),
                    );
                }
            }
        }
    }

    #[test]
    fn tree_bundle_roundtrip_sorted_deterministic() {
        let mut entries_a = vec![
            TreeEntry {
                rel_path: "src/lib.rs".to_string(),
                kind: TreeEntryKind::Regular {
                    is_executable: false,
                    data: b"pub fn hi() {}\n".to_vec(),
                },
            },
            TreeEntry {
                rel_path: "bin/tool.sh".to_string(),
                kind: TreeEntryKind::Regular {
                    is_executable: true,
                    data: b"#!/bin/sh\necho ok\n".to_vec(),
                },
            },
            TreeEntry {
                rel_path: "src/alias.rs".to_string(),
                kind: TreeEntryKind::Symlink {
                    target: "lib.rs".to_string(),
                },
            },
            TreeEntry {
                rel_path: "empty.txt".to_string(),
                kind: TreeEntryKind::Regular {
                    is_executable: false,
                    data: Vec::new(),
                },
            },
        ];

        let mut entries_b = entries_a.clone();
        entries_b.reverse();

        let bytes_a = encode_tree_bundle(&mut entries_a).unwrap();
        let bytes_b = encode_tree_bundle(&mut entries_b).unwrap();
        assert_eq!(bytes_a, bytes_b);

        let decoded = decode_tree_bundle(&bytes_a, MAX_TREE_BUNDLE_EXTRACT_BYTES).unwrap();
        assert_eq!(decoded, entries_a);
        assert_eq!(
            decoded
                .iter()
                .map(|e| e.rel_path.as_str())
                .collect::<Vec<_>>(),
            vec!["bin/tool.sh", "empty.txt", "src/alias.rs", "src/lib.rs"]
        );
    }

    #[test]
    fn tree_bundle_rejects_bad_magic_unsorted_duplicates_and_non_adjacent_prefix_collision() {
        let mut valid = vec![
            TreeEntry {
                rel_path: "a.rs".to_string(),
                kind: TreeEntryKind::Regular {
                    is_executable: false,
                    data: b"a".to_vec(),
                },
            },
            TreeEntry {
                rel_path: "b.rs".to_string(),
                kind: TreeEntryKind::Regular {
                    is_executable: false,
                    data: b"b".to_vec(),
                },
            },
        ];
        let good_bytes = encode_tree_bundle(&mut valid).unwrap();

        // Bad magic
        let mut bad_magic = good_bytes.clone();
        bad_magic[0] = b'X';
        assert!(decode_tree_bundle(&bad_magic, MAX_TREE_BUNDLE_EXTRACT_BYTES).is_err());

        // Truncated buffer
        assert!(decode_tree_bundle(&good_bytes[..good_bytes.len() - 1], MAX_TREE_BUNDLE_EXTRACT_BYTES).is_err());
        assert!(decode_tree_bundle(&good_bytes[..8], MAX_TREE_BUNDLE_EXTRACT_BYTES).is_err());

        // Trailing bytes
        let mut trailing = good_bytes.clone();
        trailing.push(0);
        assert!(decode_tree_bundle(&trailing, MAX_TREE_BUNDLE_EXTRACT_BYTES).is_err());

        // Huge entry_count in truncated buffer must fail cleanly without OOM
        let mut huge_count = Vec::new();
        huge_count.extend_from_slice(TREE_BUNDLE_MAGIC);
        huge_count.extend_from_slice(&199_999u32.to_le_bytes());
        assert!(decode_tree_bundle(&huge_count, MAX_TREE_BUNDLE_EXTRACT_BYTES).is_err());

        // Duplicate paths in encode
        let mut dup = vec![
            TreeEntry {
                rel_path: "a.rs".to_string(),
                kind: TreeEntryKind::Regular {
                    is_executable: false,
                    data: b"1".to_vec(),
                },
            },
            TreeEntry {
                rel_path: "a.rs".to_string(),
                kind: TreeEntryKind::Regular {
                    is_executable: false,
                    data: b"2".to_vec(),
                },
            },
        ];
        assert!(encode_tree_bundle(&mut dup).is_err());

        // Unsorted and duplicate raw wire streams
        let mut unsorted_wire = Vec::new();
        unsorted_wire.extend_from_slice(TREE_BUNDLE_MAGIC);
        unsorted_wire.extend_from_slice(&2u32.to_le_bytes());
        for path in ["b.rs", "a.rs"] {
            unsorted_wire.push(KIND_REGULAR_NON_EXEC);
            unsorted_wire.extend_from_slice(&(path.len() as u32).to_le_bytes());
            unsorted_wire.extend_from_slice(path.as_bytes());
            unsorted_wire.extend_from_slice(&0u64.to_le_bytes());
        }
        assert!(decode_tree_bundle(&unsorted_wire, MAX_TREE_BUNDLE_EXTRACT_BYTES).is_err());

        let mut dup_wire = Vec::new();
        dup_wire.extend_from_slice(TREE_BUNDLE_MAGIC);
        dup_wire.extend_from_slice(&2u32.to_le_bytes());
        for path in ["a.rs", "a.rs"] {
            dup_wire.push(KIND_REGULAR_NON_EXEC);
            dup_wire.extend_from_slice(&(path.len() as u32).to_le_bytes());
            dup_wire.extend_from_slice(path.as_bytes());
            dup_wire.extend_from_slice(&0u64.to_le_bytes());
        }
        assert!(decode_tree_bundle(&dup_wire, MAX_TREE_BUNDLE_EXTRACT_BYTES).is_err());

        // Invalid relative paths
        for bad_path in ["../escape", "/abs", "a//b", "a/", ".", "..", "a/./b", ""] {
            let mut bad = vec![TreeEntry {
                rel_path: bad_path.to_string(),
                kind: TreeEntryKind::Regular {
                    is_executable: false,
                    data: Vec::new(),
                },
            }];
            assert!(
                encode_tree_bundle(&mut bad).is_err(),
                "expected rel_path {bad_path:?} to be rejected"
            );
        }

        // Non-adjacent prefix collision: "a", "a.rs", "a/b" ('.' sorts before '/')
        let mut regular_collision = vec![
            TreeEntry {
                rel_path: "a".to_string(),
                kind: TreeEntryKind::Regular {
                    is_executable: false,
                    data: b"file".to_vec(),
                },
            },
            TreeEntry {
                rel_path: "a.rs".to_string(),
                kind: TreeEntryKind::Regular {
                    is_executable: false,
                    data: b"rs".to_vec(),
                },
            },
            TreeEntry {
                rel_path: "a/b".to_string(),
                kind: TreeEntryKind::Regular {
                    is_executable: false,
                    data: b"nested".to_vec(),
                },
            },
        ];
        assert!(encode_tree_bundle(&mut regular_collision).is_err());

        let mut symlink_collision = vec![
            TreeEntry {
                rel_path: "a".to_string(),
                kind: TreeEntryKind::Symlink {
                    target: "a.rs".to_string(),
                },
            },
            TreeEntry {
                rel_path: "a.rs".to_string(),
                kind: TreeEntryKind::Regular {
                    is_executable: false,
                    data: b"rs".to_vec(),
                },
            },
            TreeEntry {
                rel_path: "a/b".to_string(),
                kind: TreeEntryKind::Regular {
                    is_executable: false,
                    data: b"nested".to_vec(),
                },
            },
        ];
        assert!(encode_tree_bundle(&mut symlink_collision).is_err());

        // Same non-adjacent prefix collision crafted directly in wire format must fail decode
        let mut wire_collision = Vec::new();
        wire_collision.extend_from_slice(TREE_BUNDLE_MAGIC);
        wire_collision.extend_from_slice(&3u32.to_le_bytes());
        for path in ["a", "a.rs", "a/b"] {
            wire_collision.push(KIND_REGULAR_NON_EXEC);
            wire_collision.extend_from_slice(&(path.len() as u32).to_le_bytes());
            wire_collision.extend_from_slice(path.as_bytes());
            wire_collision.extend_from_slice(&0u64.to_le_bytes());
        }
        assert!(decode_tree_bundle(&wire_collision, MAX_TREE_BUNDLE_EXTRACT_BYTES).is_err());
    }

    #[test]
    fn tree_bundle_rejects_escaping_and_non_normalized_symlink_targets() {
        assert!(validate_bundle_symlink_target("src/link", "../Cargo.toml").is_ok());
        assert!(validate_bundle_symlink_target("src/sub/link", "..").is_ok());

        for (rel, target) in [
            ("src/link", "../../outside"),
            ("src/link", "/etc/passwd"),
            ("src/link", "."),
            ("src/link", "./lib.rs"),
            ("src/link", "sub/../file"),
            ("src/link", ".."),
            ("link", ".."),
            ("src/link", "a//b"),
            ("src/link", ""),
        ] {
            assert!(
                validate_bundle_symlink_target(rel, target).is_err(),
                "expected ({rel:?}, {target:?}) to fail validation"
            );
            let mut entries = vec![TreeEntry {
                rel_path: rel.to_string(),
                kind: TreeEntryKind::Symlink {
                    target: target.to_string(),
                },
            }];
            assert!(encode_tree_bundle(&mut entries).is_err());
        }
    }

    #[test]
    fn pack_directory_applies_exclusions_and_cargo_markers() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();

        fs::create_dir_all(root.join("src/target")).unwrap();
        fs::create_dir_all(root.join("target/debug")).unwrap();
        fs::create_dir_all(root.join(".git/objects")).unwrap();
        fs::create_dir_all(root.join("node_modules/pkg")).unwrap();
        fs::create_dir_all(root.join(".venv/lib")).unwrap();
        fs::create_dir_all(root.join("excluded_member")).unwrap();
        fs::create_dir_all(root.join("sub")).unwrap();

        fs::write(root.join("Cargo.toml"), "[package]\nname = \"x\"\n").unwrap();
        fs::write(root.join("src/lib.rs"), "pub fn x() {}\n").unwrap();
        fs::write(root.join("src/target/mod.rs"), "pub fn t() {}\n").unwrap();
        fs::write(root.join("target/debug/junk"), "junk").unwrap();
        fs::write(root.join(".git/objects/obj"), "obj").unwrap();
        fs::write(root.join("node_modules/pkg/index.js"), "js").unwrap();
        fs::write(root.join(".venv/lib/py.py"), "py").unwrap();
        fs::write(root.join("excluded_member/Cargo.toml"), "excluded").unwrap();
        fs::write(root.join(".cargo-checksum.json"), "{}").unwrap();
        fs::write(root.join(".cargo-ok"), "").unwrap();
        fs::write(root.join("sub/.cargo-ok"), "keep-nested").unwrap();
        fs::write(root.join("README.md"), "# readme\n").unwrap();

        #[cfg(unix)]
        {
            // Valid internal absolute symlink -> converted to canonical relative target
            symlink(root.join("src/lib.rs"), root.join("sub/abs_link.rs")).unwrap();
            // Escaping symlinks -> skipped
            symlink("/etc/passwd", root.join("sub/outside_abs")).unwrap();
            symlink("../../outside", root.join("sub/outside_rel")).unwrap();
            // Root-pointing symlink -> skipped
            symlink("..", root.join("sub/root_rel")).unwrap();
        }

        let exclusions = TreePackExclusions {
            skip_standard_dirs: true,
            skip_cargo_markers: true,
            excluded_abs_dirs: vec![lexical_normalize(&root.join("excluded_member"))],
            ..Default::default()
        };

        let packed = pack_directory(root, &exclusions, Some("src/lib.rs"), 10 * 1024 * 1024)
            .unwrap()
            .unwrap();
        assert!(packed.saw_tracked_path);

        let decoded = decode_tree_bundle(&packed.bytes, MAX_TREE_BUNDLE_EXTRACT_BYTES).unwrap();
        let rels: Vec<&str> = decoded.iter().map(|e| e.rel_path.as_str()).collect();
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut expected_rels = vec![
            "Cargo.toml",
            "README.md",
            "src/lib.rs",
            "src/target/mod.rs",
            "sub/.cargo-ok",
        ];
        #[cfg(unix)]
        expected_rels.push("sub/abs_link.rs");
        assert_eq!(rels, expected_rels);
        #[cfg(unix)]
        assert_eq!(
            decoded
                .iter()
                .find(|e| e.rel_path == "sub/abs_link.rs")
                .unwrap()
                .kind,
            TreeEntryKind::Symlink {
                target: "../src/lib.rs".to_string()
            }
        );
    }

    #[test]
    fn pack_directory_enforces_max_file_bytes_and_tracks_path() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/lib.rs"), b"12345").unwrap();
        fs::write(root.join("src/extra.rs"), b"67890").unwrap();

        let exclusions = TreePackExclusions {
            skip_standard_dirs: true,
            skip_cargo_markers: true,
            excluded_abs_dirs: Vec::new(),
            ..Default::default()
        };

        // Total is 10 bytes: budget 9 returns Ok(None)
        assert!(
            pack_directory(root, &exclusions, Some("src/lib.rs"), 9)
                .unwrap()
                .is_none()
        );
        assert!(
            fingerprint_directory(root, &exclusions, Some("src/lib.rs"), 9)
                .unwrap()
                .is_none()
        );

        // Budget 10 succeeds, tracks existing path, misses non-existent tracked path
        let packed = pack_directory(root, &exclusions, Some("src/lib.rs"), 10)
            .unwrap()
            .unwrap();
        assert_eq!(packed.total_file_bytes, 10);
        assert_eq!(packed.entry_count, 2);
        assert!(packed.saw_tracked_path);

        let packed_miss = pack_directory(root, &exclusions, Some("src/main.rs"), 10)
            .unwrap()
            .unwrap();
        assert!(!packed_miss.saw_tracked_path);
    }

    #[test]
    fn fingerprint_directory_changes_on_edit_and_flags_racy_or_future_mtime() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src")).unwrap();
        let file_path = root.join("src/lib.rs");
        fs::write(&file_path, b"fn a() {}\n").unwrap();

        let exclusions = TreePackExclusions {
            skip_standard_dirs: true,
            skip_cargo_markers: true,
            excluded_abs_dirs: Vec::new(),
            ..Default::default()
        };

        // Freshly written file has racy mtime (< 1s old)
        let racy_fp = fingerprint_directory(root, &exclusions, Some("src/lib.rs"), 1024 * 1024)
            .unwrap()
            .unwrap();
        assert!(racy_fp.is_racy);
        assert!(racy_fp.saw_tracked_path);

        // Set mtime to 10s in the past -> non-racy
        let past = SystemTime::now() - Duration::from_secs(10);
        fs::OpenOptions::new()
            .write(true)
            .open(&file_path)
            .unwrap()
            .set_modified(past)
            .unwrap();

        let clean_fp = fingerprint_directory(root, &exclusions, Some("src/lib.rs"), 1024 * 1024)
            .unwrap()
            .unwrap();
        assert!(!clean_fp.is_racy);

        // Edit file content -> fingerprint changes
        fs::write(&file_path, b"fn a_edited() {}\n").unwrap();
        fs::OpenOptions::new()
            .write(true)
            .open(&file_path)
            .unwrap()
            .set_modified(past)
            .unwrap();
        let edited_fp = fingerprint_directory(root, &exclusions, Some("src/lib.rs"), 1024 * 1024)
            .unwrap()
            .unwrap();
        assert_ne!(clean_fp.fingerprint, edited_fp.fingerprint);

        #[cfg(unix)]
        {
            // Flip executable mode -> fingerprint changes
            fs::set_permissions(&file_path, fs::Permissions::from_mode(0o755)).unwrap();
            let mode_fp = fingerprint_directory(root, &exclusions, Some("src/lib.rs"), 1024 * 1024)
                .unwrap()
                .unwrap();
            assert_ne!(edited_fp.fingerprint, mode_fp.fingerprint);

            // Add and edit symlink -> fingerprint changes
            let link_path = root.join("src/link.rs");
            symlink("lib.rs", &link_path).unwrap();
            let link_fp = fingerprint_directory(root, &exclusions, Some("src/lib.rs"), 1024 * 1024)
                .unwrap()
                .unwrap();
            assert_ne!(mode_fp.fingerprint, link_fp.fingerprint);
        }

        // Future mtime -> is_racy = true
        let future = SystemTime::now() + Duration::from_secs(60);
        fs::OpenOptions::new()
            .write(true)
            .open(&file_path)
            .unwrap()
            .set_modified(future)
            .unwrap();
        let future_fp = fingerprint_directory(root, &exclusions, Some("src/lib.rs"), 1024 * 1024)
            .unwrap()
            .unwrap();
        assert!(future_fp.is_racy);
    }

    #[cfg(unix)]
    #[test]
    fn unpack_to_readonly_dir_sets_permissions_and_preserves_symlinks() {
        let mut entries = vec![
            TreeEntry {
                rel_path: "a/b/file.txt".to_string(),
                kind: TreeEntryKind::Regular {
                    is_executable: false,
                    data: b"hello".to_vec(),
                },
            },
            TreeEntry {
                rel_path: "bin/run".to_string(),
                kind: TreeEntryKind::Regular {
                    is_executable: true,
                    data: b"#!/bin/sh\n".to_vec(),
                },
            },
            TreeEntry {
                rel_path: "a/link.txt".to_string(),
                kind: TreeEntryKind::Symlink {
                    target: "b/file.txt".to_string(),
                },
            },
        ];
        let bundle = encode_tree_bundle(&mut entries).unwrap();

        let dir = TempDir::new().unwrap();
        let dest = dir.path().join("extracted");

        let total_bytes =
            unpack_to_readonly_dir(&bundle, &dest, MAX_TREE_BUNDLE_EXTRACT_BYTES).unwrap();
        assert_eq!(total_bytes, 15);

        let file_mode = fs::symlink_metadata(dest.join("a/b/file.txt"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o444);

        let exec_mode = fs::symlink_metadata(dest.join("bin/run"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(exec_mode, 0o555);

        for subdir in ["a/b", "a", "bin"] {
            let dir_mode = fs::symlink_metadata(dest.join(subdir))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o555, "subdir {subdir} must be 0o555");
        }

        let root_mode = fs::symlink_metadata(&dest).unwrap().permissions().mode() & 0o777;
        assert_eq!(root_mode, 0o555);

        let link_meta = fs::symlink_metadata(dest.join("a/link.txt")).unwrap();
        assert!(link_meta.file_type().is_symlink());
        assert_eq!(
            fs::read_link(dest.join("a/link.txt")).unwrap(),
            PathBuf::from("b/file.txt")
        );

        make_dirs_writable(&dest);
    }

    #[test]
    fn normalize_relative_symlink_target_cases() {
        assert_eq!(
            normalize_relative_symlink_target(Path::new("sub/link"), Path::new("./../src/lib.rs"))
                .as_deref(),
            Some("../src/lib.rs")
        );
        assert_eq!(
            normalize_relative_symlink_target(Path::new("src/sub/link"), Path::new(".."))
                .as_deref(),
            Some("..")
        );
        assert_eq!(
            normalize_relative_symlink_target(Path::new("sub/link"), Path::new("a/./b"))
                .as_deref(),
            Some("a/b")
        );

        // Escapes bundle root -> None
        assert!(
            normalize_relative_symlink_target(Path::new("sub/link"), Path::new("../../outside"))
                .is_none()
        );
        // Resolves to bundle root itself -> None
        assert!(
            normalize_relative_symlink_target(Path::new("sub/link"), Path::new("..")).is_none()
        );
        assert!(
            normalize_relative_symlink_target(Path::new("sub/link"), Path::new(".")).is_none()
        );
        // Absolute target -> None
        assert!(
            normalize_relative_symlink_target(Path::new("sub/link"), Path::new("/etc/passwd"))
                .is_none()
        );
        // NUL byte -> None
        assert!(
            normalize_relative_symlink_target(Path::new("sub/link"), Path::new("a\0b")).is_none()
        );
    }

    #[test]
    fn pack_and_fingerprint_out_dir_hygiene_filters_intermediates_and_honors_keep_paths() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("CMakeFiles")).unwrap();
        fs::create_dir_all(root.join("sub/CMakeFiles")).unwrap();

        fs::write(root.join("gen.rs"), b"pub const X: u32 = 1;\n").unwrap();
        fs::write(root.join("foo.o"), b"obj").unwrap();
        fs::write(root.join("bar.obj"), b"obj").unwrap();
        fs::write(root.join("baz.d"), b"dep").unwrap();
        fs::write(root.join("qux.dep"), b"dep").unwrap();
        fs::write(root.join("dbg.pdb"), b"pdb").unwrap();
        #[cfg(unix)]
        symlink(root.join("gen.rs"), root.join("link_to_obj.o")).unwrap();
        fs::write(root.join("CMakeFiles/a.o"), b"cmake_obj").unwrap();
        fs::write(root.join("CMakeFiles/meta.txt"), b"cmake_meta").unwrap();
        fs::write(root.join("sub/CMakeFiles/keep.o"), b"keep_cmake").unwrap();
        fs::write(root.join("sub/CMakeFiles/drop.o"), b"drop_cmake").unwrap();
        fs::write(root.join("sub/CMakeFiles/drop.txt"), b"keep_sibling").unwrap();
        fs::write(root.join("keep_root.o"), b"keep_root").unwrap();

        let exclusions_on = TreePackExclusions {
            out_dir_hygiene: true,
            keep_rel_paths: vec![
                "keep_root.o".to_string(),
                "sub/CMakeFiles/keep.o".to_string(),
            ],
            ..Default::default()
        };

        let packed_on = pack_directory(root, &exclusions_on, None, 1024 * 1024)
            .unwrap()
            .unwrap();
        let decoded_on = decode_tree_bundle(&packed_on.bytes, MAX_TREE_BUNDLE_EXTRACT_BYTES).unwrap();
        let rels_on: Vec<&str> = decoded_on.iter().map(|e| e.rel_path.as_str()).collect();
        assert_eq!(
            rels_on,
            vec![
                "gen.rs",
                "keep_root.o",
                "sub/CMakeFiles/drop.txt",
                "sub/CMakeFiles/keep.o",
            ]
        );
        let fp_on = fingerprint_directory(root, &exclusions_on, None, 1024 * 1024)
            .unwrap()
            .unwrap();
        assert_eq!(fp_on.entry_count, 4);
        assert_eq!(fp_on.total_file_bytes, packed_on.total_file_bytes);

        // Oversized excluded file (> max_file_bytes) must NOT fail pack_directory or fingerprint_directory.
        let tight_budget = packed_on.total_file_bytes;
        fs::write(root.join("huge.o"), vec![0xAAu8; (tight_budget as usize) + 128]).unwrap();
        let packed_huge = pack_directory(root, &exclusions_on, None, tight_budget)
            .unwrap()
            .expect("excluded huge.o must not count toward max_file_bytes");
        assert_eq!(packed_huge.digest, packed_on.digest);
        let fp_huge = fingerprint_directory(root, &exclusions_on, None, tight_budget)
            .unwrap()
            .expect("excluded huge.o must not count toward fingerprint max_file_bytes");
        assert_eq!(fp_huge.entry_count, 4);

        // With out_dir_hygiene = false, all intermediates and CMakeFiles/ are included.
        fs::remove_file(root.join("huge.o")).unwrap();
        let exclusions_off = TreePackExclusions {
            out_dir_hygiene: false,
            keep_rel_paths: vec![
                "keep_root.o".to_string(),
                "sub/CMakeFiles/keep.o".to_string(),
            ],
            ..Default::default()
        };
        let packed_off = pack_directory(root, &exclusions_off, None, 1024 * 1024)
            .unwrap()
            .unwrap();
        let decoded_off = decode_tree_bundle(&packed_off.bytes, MAX_TREE_BUNDLE_EXTRACT_BYTES).unwrap();
        let rels_off: Vec<&str> = decoded_off.iter().map(|e| e.rel_path.as_str()).collect();
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut expected_off = vec![
            "CMakeFiles/a.o",
            "CMakeFiles/meta.txt",
            "bar.obj",
            "baz.d",
            "dbg.pdb",
            "foo.o",
            "gen.rs",
            "keep_root.o",
            "qux.dep",
            "sub/CMakeFiles/drop.o",
            "sub/CMakeFiles/drop.txt",
            "sub/CMakeFiles/keep.o",
        ];
        #[cfg(unix)]
        expected_off.insert(8, "link_to_obj.o");
        assert_eq!(rels_off, expected_off);
    }

    #[test]
    fn pack_directory_dedup_archive_rel_dirs_is_direct_child_only_and_honors_keep_paths() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("build/nested")).unwrap();
        fs::create_dir_all(root.join("other")).unwrap();

        fs::write(root.join("gen.rs"), b"pub fn g() {}\n").unwrap();
        fs::write(root.join("libroot.a"), b"arch_root").unwrap();
        fs::write(root.join("root.lib"), b"lib_root").unwrap();
        #[cfg(unix)]
        symlink(root.join("gen.rs"), root.join("symlink_root.a")).unwrap();
        fs::write(root.join("keep.a"), b"arch_keep").unwrap();
        fs::write(root.join("build/libsub.a"), b"arch_sub").unwrap();
        fs::write(root.join("build/nested/libdeep.a"), b"arch_deep").unwrap();
        fs::write(root.join("other/libother.a"), b"arch_other").unwrap();

        let exclusions = TreePackExclusions {
            dedup_archive_rel_dirs: vec![String::new(), "build".to_string()],
            keep_rel_paths: vec!["keep.a".to_string()],
            ..Default::default()
        };

        let packed = pack_directory(root, &exclusions, None, 1024 * 1024)
            .unwrap()
            .unwrap();
        let decoded = decode_tree_bundle(&packed.bytes, MAX_TREE_BUNDLE_EXTRACT_BYTES).unwrap();
        let rels: Vec<&str> = decoded.iter().map(|e| e.rel_path.as_str()).collect();
        assert_eq!(
            rels,
            vec![
                "build/nested/libdeep.a",
                "gen.rs",
                "keep.a",
                "other/libother.a",
            ]
        );
    }

    #[test]
    fn is_compiled_native_binary_distinguishes_elf_macho_pe_from_text_and_java_class() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();

        // ELF
        let elf = root.join("prog.elf");
        fs::write(&elf, b"\x7fELF\x02\x01\x01\x00").unwrap();
        assert!(is_compiled_native_binary(&elf));

        // Symlink to ELF must return false (O_NOFOLLOW).
        #[cfg(unix)]
        {
            let elf_link = root.join("prog_link");
            symlink(&elf, &elf_link).unwrap();
            assert!(!is_compiled_native_binary(&elf_link));
        }

        // Mach-O 32/64-bit
        for (i, magic) in [
            [0xfe, 0xed, 0xfa, 0xce],
            [0xce, 0xfa, 0xed, 0xfe],
            [0xfe, 0xed, 0xfa, 0xcf],
            [0xcf, 0xfa, 0xed, 0xfe],
        ]
        .iter()
        .enumerate()
        {
            let p = root.join(format!("macho_{i}"));
            fs::write(&p, magic).unwrap();
            assert!(is_compiled_native_binary(&p), "macho_{i} should match");
        }

        // Mach-O fat BE (arm64 + x86_64: nfat_arch=2, cputype=0x0100000c)
        let fat_be = root.join("fat_be");
        let mut fat_be_bytes = vec![0xca, 0xfe, 0xba, 0xbe];
        fat_be_bytes.extend_from_slice(&2u32.to_be_bytes());
        fat_be_bytes.extend_from_slice(&0x0100_000cu32.to_be_bytes());
        fs::write(&fat_be, fat_be_bytes).unwrap();
        assert!(is_compiled_native_binary(&fat_be));

        // Mach-O fat LE (x86_64: nfat_arch=1, cputype=0x01000007)
        let fat_le = root.join("fat_le");
        let mut fat_le_bytes = vec![0xbe, 0xba, 0xfe, 0xca];
        fat_le_bytes.extend_from_slice(&1u32.to_le_bytes());
        fat_le_bytes.extend_from_slice(&0x0100_0007u32.to_le_bytes());
        fs::write(&fat_le, fat_le_bytes).unwrap();
        assert!(is_compiled_native_binary(&fat_le));

        // Java .class (version 52 and 65): 0xCAFEBABE, minor=0, major=52 / 65
        for major in [52u16, 65u16] {
            let class_file = root.join(format!("Test_{major}.class"));
            let mut bytes = vec![0xca, 0xfe, 0xba, 0xbe];
            bytes.extend_from_slice(&0u16.to_be_bytes());
            bytes.extend_from_slice(&major.to_be_bytes());
            bytes.extend_from_slice(&[0x00, 0x10, 0x0a, 0x00]);
            fs::write(&class_file, bytes).unwrap();
            assert!(
                !is_compiled_native_binary(&class_file),
                "Java .class major {major} must not match"
            );
        }

        // Valid PE with e_lfanew = 0x80 -> "PE\0\0"
        let pe = root.join("prog.exe");
        let mut pe_bytes = vec![0u8; 0x84];
        pe_bytes[0] = b'M';
        pe_bytes[1] = b'Z';
        pe_bytes[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe_bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        fs::write(&pe, pe_bytes).unwrap();
        assert!(is_compiled_native_binary(&pe));

        // Plain text starting with MZ
        let mz_text = root.join("mz.txt");
        fs::write(&mz_text, b"MZ hello world").unwrap();
        assert!(!is_compiled_native_binary(&mz_text));

        // Short / empty / nonexistent
        let empty = root.join("empty");
        fs::write(&empty, b"").unwrap();
        assert!(!is_compiled_native_binary(&empty));

        let short = root.join("short");
        fs::write(&short, b"\x7fEL").unwrap();
        assert!(!is_compiled_native_binary(&short));

        assert!(!is_compiled_native_binary(&root.join("missing")));
    }

    #[test]
    fn out_dir_hygiene_excludes_libs_versioned_so_rlib_and_native_binaries_while_honoring_keep_paths() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::create_dir_all(root.join("bin")).unwrap();

        fs::write(root.join("libfoo.a"), b"archive").unwrap();
        fs::write(root.join("sub/libbar.lib"), b"lib").unwrap();
        fs::write(root.join("libx.so"), b"so").unwrap();
        fs::write(root.join("libx.so.1.2"), b"versioned so").unwrap();
        fs::write(root.join("libx.so.rs"), b"pub fn kept() {}\n").unwrap();
        #[cfg(unix)]
        {
            fs::write(root.join("foo.so.."), b"kept").unwrap();
            fs::write(root.join("foo.so.1."), b"kept").unwrap();
        }
        fs::write(root.join(".so.1"), b"kept").unwrap();
        fs::write(root.join("liby.dylib"), b"dylib").unwrap();
        fs::write(root.join("z.dll"), b"dll").unwrap();
        fs::write(root.join("a.rlib"), b"rlib").unwrap();
        fs::write(root.join("a.rmeta"), b"rmeta").unwrap();
        fs::write(root.join("bin/protoc"), b"\x7fELF\x02\x01\x01\x00").unwrap();
        fs::write(root.join("bin/kept_tool"), b"\x7fELF\x02\x01\x01\x00").unwrap();

        let script = root.join("gen.rs");
        fs::write(&script, b"#!/usr/bin/env rust\npub const V: u32 = 7;\n").unwrap();
        crate::platform::set_unix_mode(&script, 0o755).unwrap();

        let exclusions = TreePackExclusions {
            out_dir_hygiene: true,
            keep_rel_paths: vec!["bin/kept_tool".to_string()],
            ..Default::default()
        };

        let packed = pack_directory(root, &exclusions, None, 1024 * 1024)
            .unwrap()
            .unwrap();
        let decoded = decode_tree_bundle(&packed.bytes, MAX_TREE_BUNDLE_EXTRACT_BYTES).unwrap();
        let rels: Vec<&str> = decoded.iter().map(|e| e.rel_path.as_str()).collect();
        #[cfg(unix)]
        let expected = vec![
            ".so.1",
            "bin/kept_tool",
            "foo.so..",
            "foo.so.1.",
            "gen.rs",
            "libx.so.rs",
        ];
        #[cfg(not(unix))]
        let expected = vec![".so.1", "bin/kept_tool", "gen.rs", "libx.so.rs"];
        assert_eq!(rels, expected);
    }

    #[test]
    fn relative_path_from_to_always_uses_forward_slashes() {
        let base = PathBuf::from("a").join("b");
        let target = PathBuf::from("a").join("c").join("d.rs");
        assert_eq!(relative_path_from_to(&base, &target), "../c/d.rs");

        let same = PathBuf::from("a").join("b");
        assert_eq!(relative_path_from_to(&base, &same), ".");
    }

    #[test]
    fn unpack_entries_to_writable_dir_leaves_writable_perms_and_rejects_escapes() {
        let dir = TempDir::new().unwrap();

        // 1. Writable unpack leaves 0o644 / 0o755 files and 0o755 dirs, modifiable & deletable.
        let out_dir = dir.path().join("writable-out");
        let entries = vec![
            TreeEntry {
                rel_path: "sub/data.txt".to_string(),
                kind: TreeEntryKind::Regular {
                    is_executable: false,
                    data: b"hello".to_vec(),
                },
            },
            TreeEntry {
                rel_path: "sub/tool.sh".to_string(),
                kind: TreeEntryKind::Regular {
                    is_executable: true,
                    data: b"#!/bin/sh\n".to_vec(),
                },
            },
            #[cfg(unix)]
            TreeEntry {
                rel_path: "sub/link.txt".to_string(),
                kind: TreeEntryKind::Symlink {
                    target: "data.txt".to_string(),
                },
            },
        ];

        let total = unpack_entries_to_writable_dir(&entries, &out_dir, 1024).unwrap();
        assert_eq!(total, 15);
        assert_eq!(fs::read(out_dir.join("sub/data.txt")).unwrap(), b"hello");

        #[cfg(unix)]
        {
            assert_eq!(
                fs::metadata(&out_dir).unwrap().permissions().mode() & 0o777,
                0o755
            );
            assert_eq!(
                fs::metadata(out_dir.join("sub"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o755
            );
            assert_eq!(
                fs::metadata(out_dir.join("sub/data.txt"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o644
            );
            assert_eq!(
                fs::metadata(out_dir.join("sub/tool.sh"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o755
            );
        }

        // Modify and delete unpacked files without needing chmod.
        fs::write(out_dir.join("sub/data.txt"), b"updated").unwrap();
        fs::write(out_dir.join("sub/extra.txt"), b"more").unwrap();
        fs::remove_dir_all(&out_dir).unwrap();

        // 2. Rejects escaping symlinks.
        let escape_dir = dir.path().join("escape");
        let escape_entries = vec![TreeEntry {
            rel_path: "sub/bad".to_string(),
            kind: TreeEntryKind::Symlink {
                target: "../../outside".to_string(),
            },
        }];
        assert!(unpack_entries_to_writable_dir(&escape_entries, &escape_dir, 1024).is_err());
        assert!(!escape_dir.exists());

        // 3. Rejects prefix collisions.
        let collision_dir = dir.path().join("collision");
        let collision_entries = vec![
            TreeEntry {
                rel_path: "a".to_string(),
                kind: TreeEntryKind::Regular {
                    is_executable: false,
                    data: b"1".to_vec(),
                },
            },
            TreeEntry {
                rel_path: "a/b".to_string(),
                kind: TreeEntryKind::Regular {
                    is_executable: false,
                    data: b"2".to_vec(),
                },
            },
        ];
        assert!(unpack_entries_to_writable_dir(&collision_entries, &collision_dir, 1024).is_err());
        assert!(!collision_dir.exists());

        // 4. Rejects cap overflows.
        let cap_dir = dir.path().join("cap");
        let cap_entries = vec![TreeEntry {
            rel_path: "big.bin".to_string(),
            kind: TreeEntryKind::Regular {
                is_executable: false,
                data: vec![0u8; 64],
            },
        }];
        assert!(unpack_entries_to_writable_dir(&cap_entries, &cap_dir, 32).is_err());
        assert!(!cap_dir.exists());
    }

    #[test]
    fn pack_directory_with_pre_fingerprint_matches_fingerprint_directory_hash() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src/nested")).unwrap();
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::create_dir_all(root.join("excluded_dir")).unwrap();

        let lib_rs = root.join("src/lib.rs");
        let deep_rs = root.join("src/nested/deep.rs");
        let tool_sh = root.join("src/tool.sh");
        let git_cfg = root.join(".git/config");
        let excl_txt = root.join("excluded_dir/ignored.txt");

        fs::write(&lib_rs, b"pub fn hello() {}\n").unwrap();
        fs::write(&deep_rs, b"pub const X: u32 = 42;\n").unwrap();
        fs::write(&tool_sh, b"#!/bin/sh\necho hi\n").unwrap();
        crate::platform::set_unix_mode(&tool_sh, 0o755).unwrap();
        fs::write(&git_cfg, b"[core]\n").unwrap();
        fs::write(&excl_txt, b"ignore me\n").unwrap();
        #[cfg(unix)]
        symlink("deep.rs", root.join("src/nested/link.rs")).unwrap();

        let past = SystemTime::now() - Duration::from_secs(10);
        for f in [&lib_rs, &deep_rs, &tool_sh, &git_cfg, &excl_txt] {
            fs::OpenOptions::new()
                .write(true)
                .open(f)
                .unwrap()
                .set_modified(past)
                .unwrap();
        }

        let exclusions = TreePackExclusions {
            skip_standard_dirs: true,
            skip_cargo_markers: true,
            excluded_abs_dirs: vec![lexical_normalize(&root.join("excluded_dir"))],
            ..Default::default()
        };

        let fp = fingerprint_directory(root, &exclusions, Some("src/nested/deep.rs"), 1024 * 1024)
            .unwrap()
            .unwrap();
        let (packed, pre_fp) =
            pack_directory_with_pre_fingerprint(root, &exclusions, Some("src/nested/deep.rs"), 1024 * 1024)
                .unwrap()
                .unwrap();
        let plain_packed =
            pack_directory(root, &exclusions, Some("src/nested/deep.rs"), 1024 * 1024)
                .unwrap()
                .unwrap();

        assert!(!fp.is_racy);
        assert!(!pre_fp.is_racy);
        assert_eq!(pre_fp.fingerprint, fp.fingerprint);
        assert_eq!(pre_fp, fp);
        assert_eq!(packed.digest, plain_packed.digest);
        assert_eq!(packed.bytes, plain_packed.bytes);
        assert!(pre_fp.saw_tracked_path);
        assert!(packed.saw_tracked_path);
    }
}
