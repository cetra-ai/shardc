//! Client Base Sysroot `TreeBundle` builder and worker-side `metadata.json` validator.

use std::collections::HashMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use anyhow::Context;

pub const SYSROOT_METADATA_REL_PATH: &str = "metadata.json";
pub const SYSROOT_METADATA_VERSION: u32 = 1;
pub const MAX_SYSROOT_METADATA_BYTES: usize = 64 * 1024;
pub const MAX_SYSROOT_EXT_DIRS: usize = 128;
pub const MAX_SYSROOT_FRAMEWORK_DIRS: usize = 128;
pub const MAX_ELF_STUB_CACHE_ENTRIES: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SysrootFlavor {
    #[default]
    Linux,
    Darwin,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SysrootMetadata {
    pub version: u32,
    #[serde(default)]
    pub flavor: SysrootFlavor,
    pub target_triple: String,
    /// Linux-only: client glibc `(major, minor)`. `None` for Darwin.
    #[serde(default)]
    pub client_glibc: Option<(u32, u32)>,
    /// Linux-only: PT_INTERP dynamic linker path. `None` for Darwin.
    #[serde(default)]
    pub pt_interp: Option<String>,
    /// Linux-only: whether `Scrt1.o` PIE CRT objects are present.
    #[serde(default)]
    pub has_pie_crt: bool,
    /// Linux-only: whether `crt1.o` non-PIE CRT objects are present.
    #[serde(default)]
    pub has_non_pie_crt: bool,
    /// Darwin-only: macOS SDK version (e.g. `"14.5"`). `None` for Linux.
    #[serde(default)]
    pub sdk_version: Option<String>,
    /// Darwin-only: minimum macOS deployment version (e.g. `"13.0"`). `None` for Linux.
    #[serde(default)]
    pub min_macos_version: Option<String>,
    /// Darwin-only: Mach-O architecture (e.g. `"arm64"`). `None` for Linux.
    #[serde(default)]
    pub arch: Option<String>,
    /// Ordered external library subdirs inside the sysroot (`ext/0`, `ext/1`, ...).
    #[serde(default)]
    pub ext_dirs: Vec<String>,
    /// Darwin-only: ordered external framework subdirs (`ext/frameworks/0`, ...).
    #[serde(default)]
    pub framework_dirs: Vec<String>,
}

impl SysrootMetadata {
    pub fn linux_client_glibc(&self) -> Option<(u32, u32)> {
        (self.flavor == SysrootFlavor::Linux)
            .then_some(self.client_glibc)
            .flatten()
    }

    pub fn expected_flavor_for_target(target_triple: &str) -> SysrootFlavor {
        if crate::worker::toolchain::is_darwin_target(target_triple) {
            SysrootFlavor::Darwin
        } else {
            SysrootFlavor::Linux
        }
    }
}

/// Validates `meta.flavor` and `meta.target_triple` match `req_target_triple`
/// (prevents cross-flavor spoofing on the worker).
pub fn validate_sysroot_flavor_matches_target(
    meta: &SysrootMetadata,
    req_target_triple: &str,
) -> anyhow::Result<()> {
    let expected = SysrootMetadata::expected_flavor_for_target(req_target_triple);
    anyhow::ensure!(
        meta.flavor == expected,
        "sysroot flavor {:?} does not match request target {:?} (expected {:?})",
        meta.flavor,
        req_target_triple,
        expected
    );
    anyhow::ensure!(
        meta.target_triple == req_target_triple,
        "sysroot target_triple {:?} does not match request target_triple {:?}",
        meta.target_triple,
        req_target_triple
    );
    Ok(())
}

#[derive(Debug, Clone)]
pub struct BaseSysrootBundle {
    pub digest: String,
    pub bytes: Vec<u8>,
    /// Exact encoded `TreeBundle` length (`bytes.len() as u64`).
    pub byte_len: u64,
    pub metadata: SysrootMetadata,
}

/// Cached unpacked client base sysroot data held in memory (e.g. by the client daemon)
/// so augmented sysroot builds reuse `entries` and `cc_lib_dirs` without re-running `cc`
/// or re-decoding the base TreeBundle.
#[derive(Debug, Clone)]
pub struct BaseSysrootCacheData {
    pub bundle: BaseSysrootBundle,
    pub entries: Vec<crate::tree_bundle::TreeEntry>,
    pub cc_lib_dirs: Vec<PathBuf>,
}

/// File stat fingerprint + fallback soname key for caching synthesized ELF64 stubs across builds.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StubCacheKey {
    pub canonical_path: PathBuf,
    pub fallback_soname: String,
    pub len: u64,
    pub mtime_secs: i64,
    pub mtime_nanos: i64,
    pub dev: u64,
    pub ino: u64,
}

/// Bounded in-memory cache of synthesized ELF64 stubs (clear-on-overflow at
/// `MAX_ELF_STUB_CACHE_ENTRIES` = 512 so long-lived daemons stay bounded).
#[derive(Debug, Default)]
pub struct ElfStubCache {
    entries: HashMap<StubCacheKey, crate::elf_stub::SynthesizedElfStub>,
}

impl ElfStubCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn get(&self, key: &StubCacheKey) -> Option<&crate::elf_stub::SynthesizedElfStub> {
        self.entries.get(key)
    }

    pub fn insert(&mut self, key: StubCacheKey, stub: crate::elf_stub::SynthesizedElfStub) {
        if self.entries.len() >= MAX_ELF_STUB_CACHE_ENTRIES && !self.entries.contains_key(&key) {
            self.entries.clear();
        }
        self.entries.insert(key, stub);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalLibKind {
    /// Dynamic library (`-l foo` or `-l dylib=foo`): searches `.so` first, then `.a`.
    Dylib,
    /// Static library (`-l static=foo`): searches `.a` only.
    Static,
    /// Apple framework (`-l framework=Foo`): handled by Darwin sysroot builder (`sysroot/ext`),
    /// rejected on Linux.
    Framework,
    /// Reactive `missing_native_libs` hint (kind unknown): if `allow_external_dylibs`,
    /// captures `.so` stub AND (if a sibling `.a` exists in the same dir within cap) `.a`;
    /// if `!allow_external_dylibs`, captures `.a` only.
    AnyHint,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct ExternalLibRequest {
    pub kind: ExternalLibKind,
    pub name: String,
    #[serde(default)]
    pub verbatim: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum ExternalSysrootError {
    #[error("external static libraries exceed cap ({used_bytes} > {max_bytes} bytes)")]
    StaticCapExceeded { used_bytes: u64, max_bytes: u64 },
    #[error("external dynamic library {name} is disallowed for proc-macro remote linking")]
    DisallowedDylibForProcMacro { name: String },
    #[error("unable to resolve external library {name}")]
    UnresolvedLibrary { name: String },
    #[error("invalid or unsupported external library {path}: {reason}")]
    InvalidLibrary { path: String, reason: String },
    #[error("augmented sysroot error: {0}")]
    Other(String),
}

#[derive(Debug, Clone)]
pub struct AugmentedSysrootRequest<'a> {
    /// Ordered external `-L native=<dir>` directories from the linking invocation's CLI.
    pub external_search_dirs: &'a [PathBuf],
    /// In-target `-L native=<dir>` directories from the linking invocation's CLI
    /// (used ONLY to skip external lookup when a library is already provided in-target!).
    pub in_target_native_dirs: &'a [PathBuf],
    /// External and/or reactive library requests to resolve.
    pub libs: &'a [ExternalLibRequest],
    /// True for `bin`/`--test` (allows `.so` stubs & GNU linker scripts);
    /// False for `proc-macro` (static `.a` archives ONLY — rejects any external `.so`!).
    pub allow_external_dylibs: bool,
    /// Cap on total unique external static `.a` archive bytes (e.g. `bwob_max_external_static_bytes`).
    pub max_external_static_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InTargetNativeEntry {
    /// Synthesized ELF64 `.so` stub bytes to mount at `native/<idx>/<filename>`.
    StubBytes {
        filename: String,
        digest: String,
        bytes: Vec<u8>,
    },
    /// Relative symlink `native/<idx>/<filename> -> <target>` (e.g. `libfoo.so -> libfoo.so.1`).
    Symlink {
        filename: String,
        target: String,
    },
}

/// Returns `true` iff `name` is a shared library filename: has a non-empty stem before `".so"`
/// (ending with `".so"`) OR `rsplit_once(".so.")` has a non-empty stem and a non-empty suffix
/// whose `.`-separated segments are all non-empty ASCII digits (e.g. `libfoo.so`, `libfoo.so.1`,
/// `libfoo.so.1.2.3`; rejects `".so"`, `".so.1"`, and auxiliary build files like `libfoo.so.d`,
/// `libfoo.so.o`, `libfoo.so.tmp`).
pub fn is_shared_library_filename(name: &str) -> bool {
    if let Some(stem) = name.strip_suffix(".so") {
        return !stem.is_empty();
    }
    if let Some((stem, suffix)) = name.rsplit_once(".so.") {
        return !stem.is_empty()
            && !suffix.is_empty()
            && suffix
                .split('.')
                .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()));
    }
    false
}

fn validate_pt_interp(pt_interp: &str) -> anyhow::Result<()> {
    anyhow::ensure!(!pt_interp.is_empty(), "pt_interp must not be empty");
    anyhow::ensure!(
        pt_interp.len() <= 256,
        "pt_interp exceeds 256 bytes ({} bytes)",
        pt_interp.len()
    );
    anyhow::ensure!(
        pt_interp.starts_with('/'),
        "pt_interp must be an absolute path: {pt_interp:?}"
    );
    anyhow::ensure!(
        !pt_interp.contains('\0'),
        "pt_interp must not contain NUL bytes"
    );
    anyhow::ensure!(
        !pt_interp.bytes().any(|b| b.is_ascii_whitespace()),
        "pt_interp must not contain ASCII whitespace: {pt_interp:?}"
    );
    anyhow::ensure!(
        !pt_interp.chars().any(char::is_control),
        "pt_interp must not contain control characters"
    );
    anyhow::ensure!(
        !pt_interp.split('/').any(|seg| seg == "..")
            && !Path::new(pt_interp)
                .components()
                .any(|c| matches!(c, Component::ParentDir)),
        "pt_interp must not contain '..' path components: {pt_interp:?}"
    );
    Ok(())
}

fn validate_indexed_subdirs(
    dirs: &[String],
    prefix: &str,
    max_len: usize,
    label: &str,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        dirs.len() <= max_len,
        "sysroot metadata {label} count {} exceeds max {max_len}",
        dirs.len()
    );
    let mut prev_idx: Option<u32> = None;
    for dir in dirs {
        let idx_str = dir.strip_prefix(prefix).ok_or_else(|| {
            anyhow::anyhow!("invalid sysroot {label} entry {dir:?} (expected {prefix}<idx>)")
        })?;
        anyhow::ensure!(
            !idx_str.is_empty() && idx_str.bytes().all(|b| b.is_ascii_digit()),
            "invalid sysroot {label} index in {dir:?}"
        );
        anyhow::ensure!(
            idx_str == "0" || !idx_str.starts_with('0'),
            "sysroot {label} index must not have leading zeros: {dir:?}"
        );
        let idx: u32 = idx_str
            .parse()
            .with_context(|| format!("invalid sysroot {label} index in {dir:?}"))?;
        if let Some(prev) = prev_idx {
            anyhow::ensure!(
                idx > prev,
                "sysroot {label} must have strictly increasing indices (got {dir:?} after {prefix}{prev})"
            );
        }
        prev_idx = Some(idx);
    }
    Ok(())
}

fn validate_ext_dirs(ext_dirs: &[String]) -> anyhow::Result<()> {
    validate_indexed_subdirs(ext_dirs, "ext/", MAX_SYSROOT_EXT_DIRS, "ext_dirs")
}

fn validate_framework_dirs(framework_dirs: &[String]) -> anyhow::Result<()> {
    validate_indexed_subdirs(
        framework_dirs,
        "ext/frameworks/",
        MAX_SYSROOT_FRAMEWORK_DIRS,
        "framework_dirs",
    )
}

fn validate_darwin_dotted_version(label: &str, v: &str, min_major: u32) -> anyhow::Result<()> {
    anyhow::ensure!(
        !v.is_empty() && v.len() <= 16,
        "invalid sysroot {label} {v:?} (must be 1..=16 bytes)"
    );
    let parts: Vec<&str> = v.split('.').collect();
    anyhow::ensure!(
        (1..=3).contains(&parts.len()),
        "invalid sysroot {label} {v:?} (expected 1 to 3 numeric segments)"
    );
    for seg in &parts {
        anyhow::ensure!(
            !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()),
            "invalid sysroot {label} segment {seg:?} in {v:?}"
        );
        anyhow::ensure!(
            *seg == "0" || !seg.starts_with('0'),
            "sysroot {label} segment {seg:?} in {v:?} must not have leading zeros"
        );
        let _: u32 = seg
            .parse()
            .with_context(|| format!("sysroot {label} segment {seg:?} overflows u32"))?;
    }
    let major: u32 = parts[0]
        .parse()
        .with_context(|| format!("invalid sysroot {label} major in {v:?}"))?;
    anyhow::ensure!(
        major >= min_major,
        "sysroot {label} {v:?} major {major} is below minimum {min_major}"
    );
    Ok(())
}

fn validate_sysroot_metadata(meta: &SysrootMetadata) -> anyhow::Result<()> {
    anyhow::ensure!(
        meta.version == SYSROOT_METADATA_VERSION,
        "unsupported sysroot metadata version {} (expected {SYSROOT_METADATA_VERSION})",
        meta.version
    );
    anyhow::ensure!(
        crate::worker::toolchain::validate_toolchain_spec(&meta.target_triple)
            && !meta.target_triple.to_ascii_lowercase().ends_with(".json"),
        "invalid sysroot target_triple: {:?}",
        meta.target_triple
    );
    validate_ext_dirs(&meta.ext_dirs)?;

    match meta.flavor {
        SysrootFlavor::Linux => {
            anyhow::ensure!(
                !crate::worker::toolchain::is_darwin_target(&meta.target_triple),
                "Linux sysroot metadata cannot target Darwin {:?}",
                meta.target_triple
            );
            let Some((major, minor)) = meta.client_glibc else {
                anyhow::bail!("Linux sysroot metadata requires client_glibc");
            };
            anyhow::ensure!(
                major >= 2,
                "invalid sysroot client_glibc major version: {major}.{minor}"
            );
            let Some(ref pt_interp) = meta.pt_interp else {
                anyhow::bail!("Linux sysroot metadata requires pt_interp");
            };
            validate_pt_interp(pt_interp)?;
            anyhow::ensure!(
                meta.has_pie_crt,
                "sysroot metadata must provide PIE CRT objects (has_pie_crt == true)"
            );
            anyhow::ensure!(
                meta.sdk_version.is_none()
                    && meta.min_macos_version.is_none()
                    && meta.arch.is_none()
                    && meta.framework_dirs.is_empty(),
                "Linux sysroot metadata must not set Darwin-only fields"
            );
        }
        SysrootFlavor::Darwin => {
            anyhow::ensure!(
                meta.target_triple == "aarch64-apple-darwin",
                "Darwin sysroot metadata target_triple must be \"aarch64-apple-darwin\", got {:?}",
                meta.target_triple
            );
            anyhow::ensure!(
                meta.client_glibc.is_none()
                    && meta.pt_interp.is_none()
                    && !meta.has_pie_crt
                    && !meta.has_non_pie_crt,
                "Darwin sysroot metadata must not set Linux-only fields"
            );
            let Some(ref sdk_version) = meta.sdk_version else {
                anyhow::bail!("Darwin sysroot metadata requires sdk_version");
            };
            validate_darwin_dotted_version("sdk_version", sdk_version, 13)?;
            let Some(ref min_macos_version) = meta.min_macos_version else {
                anyhow::bail!("Darwin sysroot metadata requires min_macos_version");
            };
            validate_darwin_dotted_version("min_macos_version", min_macos_version, 11)?;
            anyhow::ensure!(
                meta.arch.as_deref() == Some("arm64"),
                "Darwin sysroot metadata arch must be Some(\"arm64\"), got {:?}",
                meta.arch
            );
            validate_framework_dirs(&meta.framework_dirs)?;
        }
    }
    Ok(())
}

/// Parses and strictly validates `SysrootMetadata` from `<sandbox>/sysroot/metadata.json`.
pub fn load_sysroot_metadata(sysroot_dir: &Path) -> anyhow::Result<SysrootMetadata> {
    let path = sysroot_dir.join(SYSROOT_METADATA_REL_PATH);
    let fs_meta = fs::symlink_metadata(&path)
        .with_context(|| format!("failed to stat sysroot metadata {}", path.display()))?;
    anyhow::ensure!(
        !fs_meta.file_type().is_symlink(),
        "sysroot metadata {} must not be a symlink",
        path.display()
    );
    anyhow::ensure!(
        fs_meta.file_type().is_file(),
        "sysroot metadata {} must be a regular file",
        path.display()
    );
    anyhow::ensure!(
        fs_meta.len() <= MAX_SYSROOT_METADATA_BYTES as u64,
        "sysroot metadata {} exceeds {} bytes ({} bytes)",
        path.display(),
        MAX_SYSROOT_METADATA_BYTES,
        fs_meta.len()
    );

    let bytes = fs::read(&path)
        .with_context(|| format!("failed to read sysroot metadata {}", path.display()))?;
    anyhow::ensure!(
        bytes.len() <= MAX_SYSROOT_METADATA_BYTES,
        "sysroot metadata {} exceeds {} bytes ({} bytes)",
        path.display(),
        MAX_SYSROOT_METADATA_BYTES,
        bytes.len()
    );

    let meta: SysrootMetadata = serde_json::from_slice(&bytes)
        .with_context(|| format!("failed to parse sysroot metadata {}", path.display()))?;
    validate_sysroot_metadata(&meta)?;
    Ok(meta)
}

/// Probes the local Linux glibc host and synthesizes both the packed `BaseSysrootBundle`
/// and its reusable `BaseSysrootCacheData`.
#[cfg(not(target_os = "linux"))]
pub fn build_client_base_sysroot_with_data(
    target_triple: &str,
) -> anyhow::Result<BaseSysrootCacheData> {
    anyhow::ensure!(
        crate::worker::toolchain::validate_toolchain_spec(target_triple),
        "invalid target_triple: {target_triple:?}"
    );
    Err(anyhow::anyhow!(
        "client virtual sysroot is only supported on Linux glibc hosts"
    ))
}

/// Probes the local Linux glibc host and synthesizes both the packed `BaseSysrootBundle`
/// and its reusable `BaseSysrootCacheData`.
#[cfg(target_os = "linux")]
pub fn build_client_base_sysroot_with_data(
    target_triple: &str,
) -> anyhow::Result<BaseSysrootCacheData> {
    linux::build_client_base_sysroot_with_data_impl(target_triple)
}

/// Probes the local Linux glibc host and synthesizes a deterministic, job-path-independent
/// Client Base Sysroot `TreeBundle`.
pub fn build_client_base_sysroot(target_triple: &str) -> anyhow::Result<BaseSysrootBundle> {
    build_client_base_sysroot_with_data(target_triple).map(|data| data.bundle)
}

/// Builds an augmented sysroot `TreeBundle` (`base + ext/<idx>/...`) preserving exact `-L`
/// directory precedence.
#[cfg(not(target_os = "linux"))]
pub fn build_augmented_sysroot(
    _base: &BaseSysrootCacheData,
    _req: &AugmentedSysrootRequest<'_>,
    _stub_cache: &mut ElfStubCache,
) -> Result<BaseSysrootBundle, ExternalSysrootError> {
    Err(ExternalSysrootError::Other(
        "client virtual sysroot is only supported on Linux glibc hosts".to_string(),
    ))
}

/// Builds an augmented sysroot `TreeBundle` (`base + ext/<idx>/...`) preserving exact `-L`
/// directory precedence.
#[cfg(target_os = "linux")]
pub fn build_augmented_sysroot(
    base: &BaseSysrootCacheData,
    req: &AugmentedSysrootRequest<'_>,
    stub_cache: &mut ElfStubCache,
) -> Result<BaseSysrootBundle, ExternalSysrootError> {
    linux::build_augmented_sysroot_impl(base, req, stub_cache)
}

/// Scans an in-target `-L native=<dir>` directory for ELF64 shared objects matching
/// `is_shared_library_filename` and synthesizes minimal ELF64 interface stubs + relative
/// soname symlinks to mount in `native/<idx>/` alongside `.a` archives.
#[cfg(not(target_os = "linux"))]
pub fn collect_in_target_native_so_entries(
    _dir: &Path,
    _stub_cache: &mut ElfStubCache,
) -> anyhow::Result<Vec<InTargetNativeEntry>> {
    Err(anyhow::anyhow!(
        "client virtual sysroot is only supported on Linux glibc hosts"
    ))
}

/// Scans an in-target `-L native=<dir>` directory for ELF64 shared objects matching
/// `is_shared_library_filename` and synthesizes minimal ELF64 interface stubs + relative
/// soname symlinks to mount in `native/<idx>/` alongside `.a` archives.
#[cfg(target_os = "linux")]
pub fn collect_in_target_native_so_entries(
    dir: &Path,
    stub_cache: &mut ElfStubCache,
) -> anyhow::Result<Vec<InTargetNativeEntry>> {
    linux::collect_in_target_native_so_entries_impl(dir, stub_cache)
}

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
    use std::fs::{self, File};
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};

    use anyhow::Context;

    use super::{
        AugmentedSysrootRequest, BaseSysrootBundle, BaseSysrootCacheData, ElfStubCache,
        ExternalLibKind, ExternalLibRequest, ExternalSysrootError, InTargetNativeEntry,
        MAX_SYSROOT_EXT_DIRS, MAX_SYSROOT_METADATA_BYTES, SYSROOT_METADATA_REL_PATH,
        SYSROOT_METADATA_VERSION, StubCacheKey, SysrootFlavor, SysrootMetadata,
        is_shared_library_filename, validate_pt_interp,
    };
    use crate::client::linker_script::{
        MAX_LINKER_SCRIPT_BYTES, looks_like_gnu_linker_script, parse_gnu_linker_script,
        rewrite_gnu_linker_script,
    };
    use crate::elf::is_elf_bytes;
    use crate::elf_stub::{SynthesizedElfStub, parse_elf64_pt_interp, synthesize_elf64_stub};
    use crate::tree_bundle::{TreeEntry, TreeEntryKind, encode_tree_bundle};
    use crate::worker::toolchain::{detect_glibc_version, validate_toolchain_spec};

    const MAX_CAPTURE_DEPTH: usize = 8;
    const REQUIRED_PIE_CRTS: &[&str] =
        &["Scrt1.o", "crti.o", "crtn.o", "crtbeginS.o", "crtendS.o"];
    const OPTIONAL_NON_PIE_CRTS: &[&str] = &["crt1.o", "crtbegin.o", "crtend.o"];
    const COMPILER_RUNTIME_ARCHIVES: &[&str] = &["libgcc.a", "libgcc_eh.a", "libc_nonshared.a"];

    pub(super) fn validate_single_filename(name: &str, label: &str) -> anyhow::Result<()> {
        anyhow::ensure!(
            !name.is_empty()
                && name != "."
                && name != ".."
                && !name.contains('/')
                && !name.contains('\0')
                && !name.contains('"')
                && !name.chars().any(char::is_control),
            "invalid {label} filename: {name:?}"
        );
        Ok(())
    }

    pub(super) fn validate_static_archive(bytes: &[u8], path: &Path) -> anyhow::Result<()> {
        if bytes.starts_with(b"!<thin>\n") {
            anyhow::bail!(
                "thin static archive {} is unsupported in virtual sysroot (would leak host paths)",
                path.display()
            );
        }
        anyhow::ensure!(
            bytes.starts_with(b"!<arch>\n"),
            "expected standard static archive magic in {}",
            path.display()
        );
        Ok(())
    }

    fn query_cc_search_lib_dirs() -> anyhow::Result<Vec<PathBuf>> {
        let out = Command::new("cc")
            .arg("-print-search-dirs")
            .env("LC_ALL", "C")
            .env("LANG", "C")
            .env_remove("SHARDC_AUTH_TOKEN")
            .stdin(Stdio::null())
            .output()
            .context("failed to execute `cc -print-search-dirs`")?;
        anyhow::ensure!(
            out.status.success(),
            "`cc -print-search-dirs` failed with status {}",
            out.status
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines() {
            let trimmed = line.trim_start();
            if let Some(rest) = trimmed.strip_prefix("libraries:") {
                let raw_list = rest.trim().strip_prefix('=').unwrap_or(rest.trim());
                let dirs = raw_list
                    .split(':')
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from)
                    .filter(|p| p.is_dir())
                    .collect();
                return Ok(dirs);
            }
        }
        anyhow::bail!("`cc -print-search-dirs` output missing `libraries:` line");
    }

    fn cc_print_file_name(name: &str) -> Option<PathBuf> {
        let out = Command::new("cc")
            .arg(format!("-print-file-name={name}"))
            .env("LC_ALL", "C")
            .env("LANG", "C")
            .env_remove("SHARDC_AUTH_TOKEN")
            .stdin(Stdio::null())
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let trimmed = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if trimmed.is_empty() || trimmed == name {
            return None;
        }
        let path = PathBuf::from(&trimmed);
        if path.is_absolute() && path.is_file() {
            Some(path)
        } else {
            None
        }
    }

    fn resolve_lib_file(
        raw: &str,
        script_dir: Option<&Path>,
        cc_lib_dirs: &[PathBuf],
    ) -> Option<PathBuf> {
        let raw = raw.strip_prefix('=').unwrap_or(raw);
        if raw.is_empty() {
            return None;
        }
        let p = Path::new(raw);
        if p.is_absolute() {
            return p.is_file().then(|| p.to_path_buf());
        }
        if let Some(dir) = script_dir {
            let candidate = dir.join(p);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        if let Some(found) = cc_print_file_name(raw) {
            return Some(found);
        }
        for dir in cc_lib_dirs {
            let candidate = dir.join(p);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        None
    }

    fn capture_library_file(
        path: &Path,
        entry_basename: &str,
        depth: usize,
        cc_lib_dirs: &[PathBuf],
        visited: &mut HashSet<(PathBuf, String)>,
        entries: &mut Vec<TreeEntry>,
    ) -> anyhow::Result<()> {
        validate_single_filename(entry_basename, "library entry")?;
        let canonical = fs::canonicalize(path)
            .with_context(|| format!("failed to canonicalize library path {}", path.display()))?;
        let visit_key = (canonical, entry_basename.to_string());
        if visited.contains(&visit_key) {
            return Ok(());
        }
        if depth > MAX_CAPTURE_DEPTH {
            anyhow::bail!(
                "library capture recursion depth exceeded {MAX_CAPTURE_DEPTH} at {}",
                path.display()
            );
        }
        visited.insert(visit_key);

        let bytes = fs::read(path)
            .with_context(|| format!("failed to read library file {}", path.display()))?;

        if looks_like_gnu_linker_script(&bytes) {
            let parsed = parse_gnu_linker_script(&bytes).with_context(|| {
                format!("failed to parse GNU linker script {}", path.display())
            })?;
            let script_dir = path.parent();
            let rewritten = rewrite_gnu_linker_script(
                &parsed,
                |ref_path| -> anyhow::Result<String> {
                    let resolved = resolve_lib_file(ref_path, script_dir, cc_lib_dirs)
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "failed to resolve linker script reference {ref_path:?} from {}",
                                path.display()
                            )
                        })?;
                    let ref_base = resolved
                        .file_name()
                        .and_then(|n| n.to_str())
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "resolved linker script reference {} has non-UTF-8 or missing filename",
                                resolved.display()
                            )
                        })?;
                    validate_single_filename(ref_base, "referenced library")?;
                    capture_library_file(
                        &resolved,
                        ref_base,
                        depth + 1,
                        cc_lib_dirs,
                        visited,
                        entries,
                    )?;
                    Ok(format!("=/lib/{ref_base}"))
                },
                |flag| Ok(flag.to_string()),
            )?;
            entries.push(TreeEntry {
                rel_path: format!("lib/{entry_basename}"),
                kind: TreeEntryKind::Regular {
                    is_executable: false,
                    data: rewritten.into_bytes(),
                },
            });
            return Ok(());
        }

        if is_elf_bytes(&bytes) {
            let stub = synthesize_elf64_stub(&bytes, entry_basename).with_context(|| {
                format!("failed to synthesize ELF64 stub for {}", path.display())
            })?;
            validate_single_filename(&stub.soname, "DT_SONAME")?;
            let soname = stub.soname;
            entries.push(TreeEntry {
                rel_path: format!("lib/{soname}"),
                kind: TreeEntryKind::Regular {
                    is_executable: false,
                    data: stub.bytes,
                },
            });
            if entry_basename != soname {
                entries.push(TreeEntry {
                    rel_path: format!("lib/{entry_basename}"),
                    kind: TreeEntryKind::Symlink { target: soname },
                });
            }
            return Ok(());
        }

        if bytes.starts_with(b"!<arch>\n") || bytes.starts_with(b"!<thin>\n") {
            validate_static_archive(&bytes, path)?;
            entries.push(TreeEntry {
                rel_path: format!("lib/{entry_basename}"),
                kind: TreeEntryKind::Regular {
                    is_executable: false,
                    data: bytes,
                },
            });
            return Ok(());
        }

        anyhow::bail!(
            "unsupported library format at {} (expected GNU linker script, ELF64 .so, or static archive)",
            path.display()
        )
    }

    fn deduplicate_entries(entries: Vec<TreeEntry>) -> anyhow::Result<Vec<TreeEntry>> {
        let mut deduped: Vec<TreeEntry> = Vec::with_capacity(entries.len());
        let mut index_by_path: HashMap<String, usize> = HashMap::with_capacity(entries.len());

        for entry in entries {
            if let Some(&idx) = index_by_path.get(&entry.rel_path) {
                anyhow::ensure!(
                    deduped[idx].kind == entry.kind,
                    "conflicting sysroot entry contents for {:?}",
                    entry.rel_path
                );
            } else {
                let idx = deduped.len();
                index_by_path.insert(entry.rel_path.clone(), idx);
                deduped.push(entry);
            }
        }
        Ok(deduped)
    }

    pub(super) fn build_client_base_sysroot_with_data_impl(
        target_triple: &str,
    ) -> anyhow::Result<BaseSysrootCacheData> {
        anyhow::ensure!(
            validate_toolchain_spec(target_triple),
            "invalid target_triple: {target_triple:?}"
        );

        let glibc = detect_glibc_version()
            .ok_or_else(|| anyhow::anyhow!("client glibc version unavailable"))?;
        anyhow::ensure!(
            glibc.major >= 2,
            "unsupported glibc version {}.{}",
            glibc.major,
            glibc.minor
        );

        let exe_path = std::env::current_exe().context("failed to locate current_exe")?;
        let exe_bytes = fs::read(&exe_path)
            .with_context(|| format!("failed to read current_exe {}", exe_path.display()))?;
        let pt_interp = parse_elf64_pt_interp(&exe_bytes)
            .context("failed to parse PT_INTERP from current_exe")?;
        validate_pt_interp(&pt_interp)?;

        let cc_lib_dirs = query_cc_search_lib_dirs()?;

        let mut entries: Vec<TreeEntry> = Vec::new();
        let mut visited: HashSet<(PathBuf, String)> = HashSet::new();

        // 1. Required PIE CRT objects.
        for name in REQUIRED_PIE_CRTS {
            let path = cc_print_file_name(name).ok_or_else(|| {
                anyhow::anyhow!("missing required PIE CRT object {name} via `cc -print-file-name`")
            })?;
            let data = fs::read(&path)
                .with_context(|| format!("failed to read CRT object {}", path.display()))?;
            entries.push(TreeEntry {
                rel_path: format!("crt/{name}"),
                kind: TreeEntryKind::Regular {
                    is_executable: false,
                    data,
                },
            });
        }

        // 2. Optional non-PIE CRT objects (included iff all 3 are present).
        let non_pie_paths: Option<Vec<(&str, PathBuf)>> = OPTIONAL_NON_PIE_CRTS
            .iter()
            .map(|&name| cc_print_file_name(name).map(|p| (name, p)))
            .collect();
        let has_non_pie_crt = if let Some(paths) = non_pie_paths {
            for (name, path) in paths {
                let data = fs::read(&path).with_context(|| {
                    format!("failed to read non-PIE CRT object {}", path.display())
                })?;
                entries.push(TreeEntry {
                    rel_path: format!("crt/{name}"),
                    kind: TreeEntryKind::Regular {
                        is_executable: false,
                        data,
                    },
                });
            }
            true
        } else {
            false
        };

        // 3. Compiler runtime archives (`libgcc.a`, `libgcc_eh.a`, `libc_nonshared.a`).
        for name in COMPILER_RUNTIME_ARCHIVES {
            if let Some(path) = cc_print_file_name(name) {
                let canonical = fs::canonicalize(&path).with_context(|| {
                    format!("failed to canonicalize archive path {}", path.display())
                })?;
                let bytes = fs::read(&path)
                    .with_context(|| format!("failed to read archive {}", path.display()))?;
                validate_static_archive(&bytes, &path)?;
                visited.insert((canonical, (*name).to_string()));
                entries.push(TreeEntry {
                    rel_path: format!("lib/{name}"),
                    kind: TreeEntryKind::Regular {
                        is_executable: false,
                        data: bytes,
                    },
                });
            }
        }

        // 4. Standard C runtime libraries.
        for lib in crate::client::dag::LINUX_STANDARD_RUNTIME_LIBS {
            let so_name = format!("lib{lib}.so");
            if let Some(path) = cc_print_file_name(&so_name) {
                capture_library_file(
                    &path,
                    &so_name,
                    0,
                    &cc_lib_dirs,
                    &mut visited,
                    &mut entries,
                )?;
            } else if *lib == "c" {
                anyhow::bail!("missing required libc.so via `cc -print-file-name=libc.so`");
            } else {
                let a_name = format!("lib{lib}.a");
                if let Some(path) = cc_print_file_name(&a_name) {
                    capture_library_file(
                        &path,
                        &a_name,
                        0,
                        &cc_lib_dirs,
                        &mut visited,
                        &mut entries,
                    )?;
                }
            }
        }

        // 5. Manifest & deterministic packing.
        let metadata = SysrootMetadata {
            version: SYSROOT_METADATA_VERSION,
            flavor: SysrootFlavor::Linux,
            target_triple: target_triple.to_string(),
            client_glibc: Some((glibc.major, glibc.minor)),
            pt_interp: Some(pt_interp),
            has_pie_crt: true,
            has_non_pie_crt,
            sdk_version: None,
            min_macos_version: None,
            arch: None,
            ext_dirs: Vec::new(),
            framework_dirs: Vec::new(),
        };
        let meta_bytes =
            serde_json::to_vec_pretty(&metadata).context("failed to serialize SysrootMetadata")?;
        anyhow::ensure!(
            meta_bytes.len() <= MAX_SYSROOT_METADATA_BYTES,
            "serialized SysrootMetadata exceeds {MAX_SYSROOT_METADATA_BYTES} bytes"
        );
        entries.push(TreeEntry {
            rel_path: SYSROOT_METADATA_REL_PATH.to_string(),
            kind: TreeEntryKind::Regular {
                is_executable: false,
                data: meta_bytes,
            },
        });

        let mut deduped = deduplicate_entries(entries)?;
        let bytes = encode_tree_bundle(&mut deduped)?;
        let byte_len = bytes.len() as u64;
        let digest = blake3::hash(&bytes).to_hex().to_string();

        Ok(BaseSysrootCacheData {
            bundle: BaseSysrootBundle {
                digest,
                bytes,
                byte_len,
                metadata,
            },
            entries: deduped,
            cc_lib_dirs,
        })
    }

    struct StaticBudget {
        used_bytes: u64,
        max_bytes: u64,
        counted_paths: HashSet<PathBuf>,
    }

    fn read_magic_prefix(path: &Path) -> std::io::Result<([u8; 8], usize)> {
        let mut file = File::open(path)?;
        let mut buf = [0u8; 8];
        let mut read = 0;
        while read < buf.len() {
            let n = file.read(&mut buf[read..])?;
            if n == 0 {
                break;
            }
            read += n;
        }
        Ok((buf, read))
    }

    fn file_starts_with_ar_magic(path: &Path) -> bool {
        if !path.is_file() {
            return false;
        }
        matches!(read_magic_prefix(path), Ok((buf, len)) if buf[..len].starts_with(b"!<arch>\n"))
    }

    fn resolve_external_lib_file(
        raw: &str,
        script_dir: Option<&Path>,
        external_search_dirs: &[PathBuf],
        cc_lib_dirs: &[PathBuf],
    ) -> Option<PathBuf> {
        let raw = raw.strip_prefix('=').unwrap_or(raw);
        if raw.is_empty() {
            return None;
        }
        let p = Path::new(raw);
        if p.is_absolute() {
            return p.is_file().then(|| p.to_path_buf());
        }
        if let Some(dir) = script_dir {
            let candidate = dir.join(p);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        for dir in external_search_dirs {
            let candidate = dir.join(p);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        for dir in cc_lib_dirs {
            let candidate = dir.join(p);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        cc_print_file_name(raw)
    }

    fn synthesize_or_get_stub(
        canonical: &Path,
        entry_basename: &str,
        meta: &fs::Metadata,
        stub_cache: &mut ElfStubCache,
    ) -> Result<SynthesizedElfStub, ExternalSysrootError> {
        let cache_key = StubCacheKey {
            canonical_path: canonical.to_path_buf(),
            fallback_soname: entry_basename.to_string(),
            len: meta.len(),
            mtime_secs: meta.mtime(),
            mtime_nanos: meta.mtime_nsec(),
            dev: meta.dev(),
            ino: meta.ino(),
        };
        if let Some(cached) = stub_cache.get(&cache_key) {
            return Ok(cached.clone());
        }
        let bytes = fs::read(canonical).map_err(|e| ExternalSysrootError::InvalidLibrary {
            path: canonical.display().to_string(),
            reason: format!("failed to read ELF64 library: {e}"),
        })?;
        let stub = synthesize_elf64_stub(&bytes, entry_basename).map_err(|e| {
            ExternalSysrootError::InvalidLibrary {
                path: canonical.display().to_string(),
                reason: format!("failed to synthesize ELF64 stub: {e}"),
            }
        })?;
        validate_single_filename(&stub.soname, "DT_SONAME").map_err(|e| {
            ExternalSysrootError::InvalidLibrary {
                path: canonical.display().to_string(),
                reason: e.to_string(),
            }
        })?;
        stub_cache.insert(cache_key, stub.clone());
        Ok(stub)
    }

    #[allow(clippy::too_many_arguments)]
    fn capture_library_file_into(
        path: &Path,
        entry_basename: &str,
        dest_subdir: &str,
        depth: usize,
        allow_dylibs: bool,
        require_static: bool,
        external_search_dirs: &[PathBuf],
        cc_lib_dirs: &[PathBuf],
        static_budget: &mut StaticBudget,
        visited: &mut HashSet<(String, PathBuf, String)>,
        entries: &mut Vec<TreeEntry>,
        stub_cache: &mut ElfStubCache,
        followups: &mut Vec<ExternalLibRequest>,
    ) -> Result<(), ExternalSysrootError> {
        validate_single_filename(entry_basename, "library entry").map_err(|e| {
            ExternalSysrootError::InvalidLibrary {
                path: path.display().to_string(),
                reason: e.to_string(),
            }
        })?;
        let canonical =
            fs::canonicalize(path).map_err(|e| ExternalSysrootError::InvalidLibrary {
                path: path.display().to_string(),
                reason: format!("failed to canonicalize library path: {e}"),
            })?;
        let visit_key = (
            dest_subdir.to_string(),
            canonical.clone(),
            entry_basename.to_string(),
        );
        if visited.contains(&visit_key) {
            return Ok(());
        }
        if depth > MAX_CAPTURE_DEPTH {
            return Err(ExternalSysrootError::InvalidLibrary {
                path: path.display().to_string(),
                reason: format!("library capture recursion depth exceeded {MAX_CAPTURE_DEPTH}"),
            });
        }
        visited.insert(visit_key);

        let meta = fs::metadata(&canonical).map_err(|e| ExternalSysrootError::InvalidLibrary {
            path: path.display().to_string(),
            reason: format!("failed to stat library file: {e}"),
        })?;
        let (head_buf, head_len) =
            read_magic_prefix(&canonical).map_err(|e| ExternalSysrootError::InvalidLibrary {
                path: path.display().to_string(),
                reason: format!("failed to read library header: {e}"),
            })?;
        let head = &head_buf[..head_len];

        if head.starts_with(b"!<thin>\n") {
            return Err(ExternalSysrootError::InvalidLibrary {
                path: path.display().to_string(),
                reason: "thin static archive is unsupported in virtual sysroot (would leak host paths)".to_string(),
            });
        }

        if head.starts_with(b"!<arch>\n") {
            let file_len = meta.len();
            if !static_budget.counted_paths.contains(&canonical) {
                let new_used = static_budget.used_bytes.saturating_add(file_len);
                if new_used > static_budget.max_bytes {
                    return Err(ExternalSysrootError::StaticCapExceeded {
                        used_bytes: new_used,
                        max_bytes: static_budget.max_bytes,
                    });
                }
                static_budget.counted_paths.insert(canonical.clone());
                static_budget.used_bytes = new_used;
            }
            let bytes = fs::read(&canonical).map_err(|e| ExternalSysrootError::InvalidLibrary {
                path: path.display().to_string(),
                reason: format!("failed to read static archive: {e}"),
            })?;
            validate_static_archive(&bytes, path).map_err(|e| {
                ExternalSysrootError::InvalidLibrary {
                    path: path.display().to_string(),
                    reason: e.to_string(),
                }
            })?;
            entries.push(TreeEntry {
                rel_path: format!("{dest_subdir}/{entry_basename}"),
                kind: TreeEntryKind::Regular {
                    is_executable: false,
                    data: bytes,
                },
            });
            return Ok(());
        }

        if head.starts_with(b"\x7fELF") {
            if require_static {
                return Err(ExternalSysrootError::InvalidLibrary {
                    path: path.display().to_string(),
                    reason: "expected static archive, found ELF shared object".to_string(),
                });
            }
            if !allow_dylibs {
                return Err(ExternalSysrootError::DisallowedDylibForProcMacro {
                    name: entry_basename.to_string(),
                });
            }
            let stub = synthesize_or_get_stub(&canonical, entry_basename, &meta, stub_cache)?;
            let soname = stub.soname;
            entries.push(TreeEntry {
                rel_path: format!("{dest_subdir}/{soname}"),
                kind: TreeEntryKind::Regular {
                    is_executable: false,
                    data: stub.bytes,
                },
            });
            if entry_basename != soname {
                entries.push(TreeEntry {
                    rel_path: format!("{dest_subdir}/{entry_basename}"),
                    kind: TreeEntryKind::Symlink { target: soname },
                });
            }
            return Ok(());
        }

        if meta.len() > MAX_LINKER_SCRIPT_BYTES as u64 {
            return Err(ExternalSysrootError::InvalidLibrary {
                path: path.display().to_string(),
                reason: "unsupported library format (oversized non-ELF, non-archive file)".to_string(),
            });
        }

        let bytes = fs::read(&canonical).map_err(|e| ExternalSysrootError::InvalidLibrary {
            path: path.display().to_string(),
            reason: format!("failed to read library file: {e}"),
        })?;

        if looks_like_gnu_linker_script(&bytes) {
            if require_static {
                return Err(ExternalSysrootError::InvalidLibrary {
                    path: path.display().to_string(),
                    reason: "expected static archive, found GNU linker script".to_string(),
                });
            }
            if !allow_dylibs {
                return Err(ExternalSysrootError::DisallowedDylibForProcMacro {
                    name: entry_basename.to_string(),
                });
            }
            let parsed = parse_gnu_linker_script(&bytes).map_err(|e| {
                ExternalSysrootError::InvalidLibrary {
                    path: path.display().to_string(),
                    reason: format!("failed to parse GNU linker script: {e}"),
                }
            })?;
            let script_dir = path.parent();
            let mut local_followups = Vec::new();
            let rewritten = rewrite_gnu_linker_script(
                &parsed,
                |ref_path| -> Result<String, ExternalSysrootError> {
                    let resolved = resolve_external_lib_file(
                        ref_path,
                        script_dir,
                        external_search_dirs,
                        cc_lib_dirs,
                    )
                    .ok_or_else(|| ExternalSysrootError::InvalidLibrary {
                        path: path.display().to_string(),
                        reason: format!("failed to resolve linker script reference {ref_path:?}"),
                    })?;
                    let ref_base = resolved.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
                        ExternalSysrootError::InvalidLibrary {
                            path: resolved.display().to_string(),
                            reason: "resolved linker script reference has non-UTF-8 or missing filename".to_string(),
                        }
                    })?;
                    validate_single_filename(ref_base, "referenced library").map_err(|e| {
                        ExternalSysrootError::InvalidLibrary {
                            path: resolved.display().to_string(),
                            reason: e.to_string(),
                        }
                    })?;
                    capture_library_file_into(
                        &resolved,
                        ref_base,
                        dest_subdir,
                        depth + 1,
                        allow_dylibs,
                        false,
                        external_search_dirs,
                        cc_lib_dirs,
                        static_budget,
                        visited,
                        entries,
                        stub_cache,
                        followups,
                    )?;
                    Ok(format!("=/{dest_subdir}/{ref_base}"))
                },
                |flag| -> Result<String, ExternalSysrootError> {
                    if let Some(rest) = flag.strip_prefix("-l") {
                        let (verbatim, subname) = if let Some(v) = rest.strip_prefix(':') {
                            (true, v)
                        } else {
                            (false, rest)
                        };
                        validate_single_filename(subname, "linker script -l library").map_err(
                            |e| ExternalSysrootError::InvalidLibrary {
                                path: path.display().to_string(),
                                reason: e.to_string(),
                            },
                        )?;
                        if verbatim || !crate::client::dag::is_standard_os_runtime_lib(subname) {
                            local_followups.push(ExternalLibRequest {
                                kind: ExternalLibKind::Dylib,
                                name: subname.to_string(),
                                verbatim,
                            });
                        }
                    }
                    Ok(flag.to_string())
                },
            )?;
            followups.extend(local_followups);
            entries.push(TreeEntry {
                rel_path: format!("{dest_subdir}/{entry_basename}"),
                kind: TreeEntryKind::Regular {
                    is_executable: false,
                    data: rewritten.into_bytes(),
                },
            });
            return Ok(());
        }

        Err(ExternalSysrootError::InvalidLibrary {
            path: path.display().to_string(),
            reason: "unsupported library format (expected GNU linker script, ELF64 .so, or static archive)".to_string(),
        })
    }

    fn is_satisfied_in_target(
        lib: &ExternalLibRequest,
        in_target_native_dirs: &[PathBuf],
        allow_external_dylibs: bool,
    ) -> bool {
        for dir in in_target_native_dirs {
            match lib.kind {
                ExternalLibKind::Framework => return false,
                ExternalLibKind::Static => {
                    let fname = if lib.verbatim {
                        lib.name.clone()
                    } else {
                        format!("lib{}.a", lib.name)
                    };
                    if file_starts_with_ar_magic(&dir.join(&fname)) {
                        return true;
                    }
                }
                ExternalLibKind::Dylib | ExternalLibKind::AnyHint => {
                    if allow_external_dylibs {
                        if lib.verbatim {
                            if dir.join(&lib.name).is_file() {
                                return true;
                            }
                        } else if dir.join(format!("lib{}.so", lib.name)).is_file()
                            || file_starts_with_ar_magic(&dir.join(format!("lib{}.a", lib.name)))
                        {
                            return true;
                        }
                    } else {
                        let fname = if lib.verbatim {
                            lib.name.clone()
                        } else {
                            format!("lib{}.a", lib.name)
                        };
                        if file_starts_with_ar_magic(&dir.join(&fname)) {
                            return true;
                        }
                    }
                }
            }
        }
        false
    }

    fn can_capture_sibling_static_within_budget(
        a_path: &Path,
        static_budget: &StaticBudget,
    ) -> bool {
        let Ok(canon) = fs::canonicalize(a_path) else {
            return false;
        };
        let Ok(meta) = fs::metadata(&canon) else {
            return false;
        };
        let Ok((head, head_len)) = read_magic_prefix(&canon) else {
            return false;
        };
        if !head[..head_len].starts_with(b"!<arch>\n") {
            return false;
        }
        let extra = if static_budget.counted_paths.contains(&canon) {
            0
        } else {
            meta.len()
        };
        static_budget
            .used_bytes
            .checked_add(extra)
            .is_some_and(|total| total <= static_budget.max_bytes)
    }

    pub(super) fn build_augmented_sysroot_impl(
        base: &BaseSysrootCacheData,
        req: &AugmentedSysrootRequest<'_>,
        stub_cache: &mut ElfStubCache,
    ) -> Result<BaseSysrootBundle, ExternalSysrootError> {
        // 1. Validate & deduplicate initial requests preserving order.
        let mut queue: VecDeque<ExternalLibRequest> = VecDeque::new();
        let mut seen_requests: HashSet<ExternalLibRequest> = HashSet::new();
        for lib in req.libs {
            validate_single_filename(&lib.name, "external library").map_err(|e| {
                ExternalSysrootError::InvalidLibrary {
                    path: lib.name.clone(),
                    reason: e.to_string(),
                }
            })?;
            if seen_requests.insert(lib.clone()) {
                queue.push_back(lib.clone());
            }
        }

        let mut static_budget = StaticBudget {
            used_bytes: 0,
            max_bytes: req.max_external_static_bytes,
            counted_paths: HashSet::new(),
        };
        let mut visited: HashSet<(String, PathBuf, String)> = HashSet::new();
        let mut ext_entries: Vec<TreeEntry> = Vec::new();
        let mut populated_slots: BTreeSet<usize> = BTreeSet::new();

        let n_ext = req.external_search_dirs.len();
        let base_cc_canon_dirs: HashSet<PathBuf> = base
            .cc_lib_dirs
            .iter()
            .filter_map(|d| fs::canonicalize(d).ok())
            .collect();
        let non_system_ext_dirs: Vec<&PathBuf> = req
            .external_search_dirs
            .iter()
            .filter(|d| {
                !fs::canonicalize(d)
                    .ok()
                    .is_some_and(|c| base_cc_canon_dirs.contains(&c))
            })
            .collect();

        while let Some(lib) = queue.pop_front() {
            if lib.kind == ExternalLibKind::Framework {
                return Err(ExternalSysrootError::InvalidLibrary {
                    path: lib.name.clone(),
                    reason: "framework libraries require darwin sysroot".to_string(),
                });
            }

            // 2. Skip standard OS runtime libs and base sysroot archives unless overridden
            // in a non-system external search dir.
            if !lib.verbatim {
                let a_name = format!("lib{}.a", lib.name);
                let expected_a_rel = format!("lib/{a_name}");
                let in_base_archive = base.entries.iter().any(|e| e.rel_path == expected_a_rel);
                if lib.kind == ExternalLibKind::Static {
                    let in_ext_dirs = non_system_ext_dirs
                        .iter()
                        .any(|d| d.join(&a_name).is_file());
                    if in_base_archive && !in_ext_dirs {
                        continue;
                    }
                } else if crate::client::dag::is_standard_os_runtime_lib(&lib.name)
                    || in_base_archive
                {
                    let so_name = format!("lib{}.so", lib.name);
                    let in_ext_dirs = non_system_ext_dirs
                        .iter()
                        .any(|d| d.join(&so_name).is_file() || d.join(&a_name).is_file());
                    if !in_ext_dirs {
                        continue;
                    }
                }
            }

            // 3. Skip libs already satisfied inside in_target_native_dirs.
            if is_satisfied_in_target(&lib, req.in_target_native_dirs, req.allow_external_dylibs) {
                continue;
            }

            // 4. Search external_search_dirs[0..N] then base.cc_lib_dirs (slot N).
            let mut resolved_any = false;
            let mut saw_disallowed_dylib_for_hint = false;
            let mut followups: Vec<ExternalLibRequest> = Vec::new();

            'search: for slot_idx in 0..=n_ext {
                let dirs: &[PathBuf] = if slot_idx < n_ext {
                    std::slice::from_ref(&req.external_search_dirs[slot_idx])
                } else {
                    &base.cc_lib_dirs
                };
                let dest_subdir = format!("ext/{slot_idx}");

                for dir in dirs {
                    match lib.kind {
                        ExternalLibKind::Framework => {
                            return Err(ExternalSysrootError::InvalidLibrary {
                                path: lib.name.clone(),
                                reason: "framework libraries require darwin sysroot".to_string(),
                            });
                        }
                        ExternalLibKind::Static => {
                            let fname = if lib.verbatim {
                                lib.name.clone()
                            } else {
                                format!("lib{}.a", lib.name)
                            };
                            let candidate = dir.join(&fname);
                            if candidate.is_file() {
                                capture_library_file_into(
                                    &candidate,
                                    &fname,
                                    &dest_subdir,
                                    0,
                                    req.allow_external_dylibs,
                                    true,
                                    req.external_search_dirs,
                                    &base.cc_lib_dirs,
                                    &mut static_budget,
                                    &mut visited,
                                    &mut ext_entries,
                                    stub_cache,
                                    &mut followups,
                                )?;
                                populated_slots.insert(slot_idx);
                                resolved_any = true;
                                break 'search;
                            }
                        }
                        ExternalLibKind::Dylib => {
                            if lib.verbatim {
                                let candidate = dir.join(&lib.name);
                                if candidate.is_file() {
                                    capture_library_file_into(
                                        &candidate,
                                        &lib.name,
                                        &dest_subdir,
                                        0,
                                        req.allow_external_dylibs,
                                        false,
                                        req.external_search_dirs,
                                        &base.cc_lib_dirs,
                                        &mut static_budget,
                                        &mut visited,
                                        &mut ext_entries,
                                        stub_cache,
                                        &mut followups,
                                    )?;
                                    populated_slots.insert(slot_idx);
                                    resolved_any = true;
                                    break 'search;
                                }
                            } else {
                                let so_name = format!("lib{}.so", lib.name);
                                let so_path = dir.join(&so_name);
                                if so_path.is_file() {
                                    if !req.allow_external_dylibs {
                                        return Err(
                                            ExternalSysrootError::DisallowedDylibForProcMacro {
                                                name: lib.name.clone(),
                                            },
                                        );
                                    }
                                    capture_library_file_into(
                                        &so_path,
                                        &so_name,
                                        &dest_subdir,
                                        0,
                                        true,
                                        false,
                                        req.external_search_dirs,
                                        &base.cc_lib_dirs,
                                        &mut static_budget,
                                        &mut visited,
                                        &mut ext_entries,
                                        stub_cache,
                                        &mut followups,
                                    )?;
                                    populated_slots.insert(slot_idx);
                                    resolved_any = true;
                                    break 'search;
                                }
                                let a_name = format!("lib{}.a", lib.name);
                                let a_path = dir.join(&a_name);
                                if a_path.is_file() {
                                    capture_library_file_into(
                                        &a_path,
                                        &a_name,
                                        &dest_subdir,
                                        0,
                                        req.allow_external_dylibs,
                                        true,
                                        req.external_search_dirs,
                                        &base.cc_lib_dirs,
                                        &mut static_budget,
                                        &mut visited,
                                        &mut ext_entries,
                                        stub_cache,
                                        &mut followups,
                                    )?;
                                    populated_slots.insert(slot_idx);
                                    resolved_any = true;
                                    break 'search;
                                }
                            }
                        }
                        ExternalLibKind::AnyHint => {
                            if lib.verbatim {
                                let candidate = dir.join(&lib.name);
                                if candidate.is_file() {
                                    capture_library_file_into(
                                        &candidate,
                                        &lib.name,
                                        &dest_subdir,
                                        0,
                                        req.allow_external_dylibs,
                                        false,
                                        req.external_search_dirs,
                                        &base.cc_lib_dirs,
                                        &mut static_budget,
                                        &mut visited,
                                        &mut ext_entries,
                                        stub_cache,
                                        &mut followups,
                                    )?;
                                    populated_slots.insert(slot_idx);
                                    resolved_any = true;
                                    break 'search;
                                }
                            } else if req.allow_external_dylibs {
                                let so_name = format!("lib{}.so", lib.name);
                                let a_name = format!("lib{}.a", lib.name);
                                let so_path = dir.join(&so_name);
                                let a_path = dir.join(&a_name);
                                if so_path.is_file() {
                                    capture_library_file_into(
                                        &so_path,
                                        &so_name,
                                        &dest_subdir,
                                        0,
                                        true,
                                        false,
                                        req.external_search_dirs,
                                        &base.cc_lib_dirs,
                                        &mut static_budget,
                                        &mut visited,
                                        &mut ext_entries,
                                        stub_cache,
                                        &mut followups,
                                    )?;
                                    if a_path.is_file()
                                        && can_capture_sibling_static_within_budget(
                                            &a_path,
                                            &static_budget,
                                        )
                                    {
                                        capture_library_file_into(
                                            &a_path,
                                            &a_name,
                                            &dest_subdir,
                                            0,
                                            true,
                                            true,
                                            req.external_search_dirs,
                                            &base.cc_lib_dirs,
                                            &mut static_budget,
                                            &mut visited,
                                            &mut ext_entries,
                                            stub_cache,
                                            &mut followups,
                                        )?;
                                    }
                                    populated_slots.insert(slot_idx);
                                    resolved_any = true;
                                    break 'search;
                                } else if a_path.is_file() {
                                    capture_library_file_into(
                                        &a_path,
                                        &a_name,
                                        &dest_subdir,
                                        0,
                                        true,
                                        true,
                                        req.external_search_dirs,
                                        &base.cc_lib_dirs,
                                        &mut static_budget,
                                        &mut visited,
                                        &mut ext_entries,
                                        stub_cache,
                                        &mut followups,
                                    )?;
                                    populated_slots.insert(slot_idx);
                                    resolved_any = true;
                                    break 'search;
                                }
                            } else {
                                let so_name = format!("lib{}.so", lib.name);
                                if dir.join(&so_name).is_file() {
                                    saw_disallowed_dylib_for_hint = true;
                                }
                                let a_name = format!("lib{}.a", lib.name);
                                let a_path = dir.join(&a_name);
                                if a_path.is_file() {
                                    capture_library_file_into(
                                        &a_path,
                                        &a_name,
                                        &dest_subdir,
                                        0,
                                        false,
                                        true,
                                        req.external_search_dirs,
                                        &base.cc_lib_dirs,
                                        &mut static_budget,
                                        &mut visited,
                                        &mut ext_entries,
                                        stub_cache,
                                        &mut followups,
                                    )?;
                                    populated_slots.insert(slot_idx);
                                    resolved_any = true;
                                    break 'search;
                                }
                            }
                        }
                    }
                }
            }

            if !resolved_any {
                if saw_disallowed_dylib_for_hint {
                    return Err(ExternalSysrootError::DisallowedDylibForProcMacro {
                        name: lib.name,
                    });
                }
                return Err(ExternalSysrootError::UnresolvedLibrary { name: lib.name });
            }

            for f in followups {
                if seen_requests.insert(f.clone()) {
                    queue.push_back(f);
                }
            }
        }

        // 5. Fast path: zero ext/ entries added.
        if ext_entries.is_empty() {
            return Ok(base.bundle.clone());
        }

        // 6. Collect populated ext_dirs in strictly ascending numeric order.
        let ext_dirs: Vec<String> = populated_slots
            .into_iter()
            .map(|idx| format!("ext/{idx}"))
            .collect();
        if ext_dirs.len() > MAX_SYSROOT_EXT_DIRS {
            return Err(ExternalSysrootError::Other(format!(
                "augmented sysroot ext_dirs count {} exceeds max {MAX_SYSROOT_EXT_DIRS}",
                ext_dirs.len()
            )));
        }

        // 7. Clone base entries, replace metadata.json, append ext/ entries, deduplicate & pack.
        let metadata = SysrootMetadata {
            ext_dirs,
            ..base.bundle.metadata.clone()
        };
        let meta_bytes = serde_json::to_vec_pretty(&metadata)
            .map_err(|e| ExternalSysrootError::Other(format!("serialize metadata: {e}")))?;
        if meta_bytes.len() > MAX_SYSROOT_METADATA_BYTES {
            return Err(ExternalSysrootError::Other(format!(
                "serialized SysrootMetadata exceeds {MAX_SYSROOT_METADATA_BYTES} bytes"
            )));
        }

        let mut entries = Vec::with_capacity(base.entries.len() + ext_entries.len() + 1);
        for entry in &base.entries {
            if entry.rel_path != SYSROOT_METADATA_REL_PATH {
                entries.push(entry.clone());
            }
        }
        entries.push(TreeEntry {
            rel_path: SYSROOT_METADATA_REL_PATH.to_string(),
            kind: TreeEntryKind::Regular {
                is_executable: false,
                data: meta_bytes,
            },
        });
        entries.extend(ext_entries);

        let mut deduped = deduplicate_entries(entries)
            .map_err(|e| ExternalSysrootError::Other(e.to_string()))?;
        let bytes = encode_tree_bundle(&mut deduped)
            .map_err(|e| ExternalSysrootError::Other(e.to_string()))?;
        let byte_len = bytes.len() as u64;
        let digest = blake3::hash(&bytes).to_hex().to_string();

        Ok(BaseSysrootBundle {
            digest,
            bytes,
            byte_len,
            metadata,
        })
    }

    pub(super) fn collect_in_target_native_so_entries_impl(
        dir: &Path,
        stub_cache: &mut ElfStubCache,
    ) -> anyhow::Result<Vec<InTargetNativeEntry>> {
        let read_dir = match fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("failed to read in-target native dir {}", dir.display())
                });
            }
        };

        let mut by_filename: BTreeMap<String, InTargetNativeEntry> = BTreeMap::new();
        let mut insert_checked = |filename: String, entry: InTargetNativeEntry| -> anyhow::Result<()> {
            if let Some(existing) = by_filename.get(&filename) {
                anyhow::ensure!(
                    existing == &entry,
                    "conflicting in-target native entry for {:?}",
                    filename
                );
            } else {
                by_filename.insert(filename, entry);
            }
            Ok(())
        };

        for entry_res in read_dir {
            let dir_entry = entry_res.with_context(|| {
                format!("failed reading directory entry in {}", dir.display())
            })?;
            let file_name_os = dir_entry.file_name();
            let Some(name) = file_name_os.to_str() else {
                let lossy = file_name_os.to_string_lossy();
                if is_shared_library_filename(&lossy) {
                    anyhow::bail!(
                        "in-target shared library {:?} in {} has non-UTF-8 filename",
                        lossy,
                        dir.display()
                    );
                }
                continue;
            };
            if !is_shared_library_filename(name) {
                continue;
            }
            let path = dir_entry.path();
            let sym_meta = fs::symlink_metadata(&path).with_context(|| {
                format!("failed to stat in-target entry {}", path.display())
            })?;
            if sym_meta.file_type().is_dir() {
                continue;
            }
            let meta = fs::metadata(&path).with_context(|| {
                format!("failed to stat in-target shared library {}", path.display())
            })?;
            if meta.is_dir() {
                continue;
            }
            anyhow::ensure!(
                meta.file_type().is_file(),
                "in-target native library {} is not a regular file",
                path.display()
            );
            validate_single_filename(name, "in-target shared library")?;

            let (head, head_len) = read_magic_prefix(&path).with_context(|| {
                format!("failed to read header of in-target shared library {}", path.display())
            })?;
            anyhow::ensure!(
                head[..head_len].starts_with(b"\x7fELF"),
                "in-target shared library {} is not an ELF64 shared object",
                path.display()
            );

            let canonical = fs::canonicalize(&path).with_context(|| {
                format!("failed to canonicalize in-target shared library {}", path.display())
            })?;
            let canon_meta = fs::metadata(&canonical).with_context(|| {
                format!("failed to stat canonical shared library {}", canonical.display())
            })?;
            let stub = synthesize_or_get_stub(&canonical, name, &canon_meta, stub_cache)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            let digest = blake3::hash(&stub.bytes).to_hex().to_string();
            let soname = stub.soname;

            insert_checked(
                soname.clone(),
                InTargetNativeEntry::StubBytes {
                    filename: soname.clone(),
                    digest,
                    bytes: stub.bytes,
                },
            )?;
            if name != soname {
                insert_checked(
                    name.to_string(),
                    InTargetNativeEntry::Symlink {
                        filename: name.to_string(),
                        target: soname,
                    },
                )?;
            }
        }

        Ok(by_filename.into_values().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    fn valid_sample_metadata() -> SysrootMetadata {
        SysrootMetadata {
            version: SYSROOT_METADATA_VERSION,
            flavor: SysrootFlavor::Linux,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            client_glibc: Some((2, 39)),
            pt_interp: Some("/lib64/ld-linux-x86-64.so.2".to_string()),
            has_pie_crt: true,
            has_non_pie_crt: true,
            sdk_version: None,
            min_macos_version: None,
            arch: None,
            ext_dirs: Vec::new(),
            framework_dirs: Vec::new(),
        }
    }

    fn valid_darwin_sample_metadata() -> SysrootMetadata {
        SysrootMetadata {
            version: SYSROOT_METADATA_VERSION,
            flavor: SysrootFlavor::Darwin,
            target_triple: "aarch64-apple-darwin".to_string(),
            client_glibc: None,
            pt_interp: None,
            has_pie_crt: false,
            has_non_pie_crt: false,
            sdk_version: Some("14.5".to_string()),
            min_macos_version: Some("13.0".to_string()),
            arch: Some("arm64".to_string()),
            ext_dirs: Vec::new(),
            framework_dirs: Vec::new(),
        }
    }

    #[test]
    fn load_sysroot_metadata_validates_ext_dirs() {
        let dir = TempDir::new().unwrap();
        let meta_path = dir.path().join(SYSROOT_METADATA_REL_PATH);

        // Missing ext_dirs field in JSON defaults to empty via #[serde(default)].
        let legacy_json = r#"{
            "version": 1,
            "target_triple": "x86_64-unknown-linux-gnu",
            "client_glibc": [2, 39],
            "pt_interp": "/lib64/ld-linux-x86-64.so.2",
            "has_pie_crt": true,
            "has_non_pie_crt": true
        }"#;
        fs::write(&meta_path, legacy_json).unwrap();
        assert_eq!(load_sysroot_metadata(dir.path()).unwrap().ext_dirs, Vec::<String>::new());

        // Accepts ["ext/0", "ext/2"].
        let mut ok_sparse = valid_sample_metadata();
        ok_sparse.ext_dirs = vec!["ext/0".to_string(), "ext/2".to_string()];
        fs::write(&meta_path, serde_json::to_vec_pretty(&ok_sparse).unwrap()).unwrap();
        assert_eq!(load_sysroot_metadata(dir.path()).unwrap(), ok_sparse);

        // Accepts up to MAX_SYSROOT_EXT_DIRS entries.
        let mut ok_max = valid_sample_metadata();
        ok_max.ext_dirs = (0..MAX_SYSROOT_EXT_DIRS).map(|i| format!("ext/{i}")).collect();
        fs::write(&meta_path, serde_json::to_vec_pretty(&ok_max).unwrap()).unwrap();
        assert_eq!(load_sysroot_metadata(dir.path()).unwrap().ext_dirs.len(), MAX_SYSROOT_EXT_DIRS);

        // Rejects unsorted, duplicate, traversal, leading zero, plus sign, non-digit, > MAX_SYSROOT_EXT_DIRS.
        let mut too_many = valid_sample_metadata();
        too_many.ext_dirs = (0..=MAX_SYSROOT_EXT_DIRS).map(|i| format!("ext/{i}")).collect();
        let bad_ext_lists: Vec<Vec<String>> = vec![
            vec!["ext/1".into(), "ext/0".into()],
            vec!["ext/0".into(), "ext/0".into()],
            vec!["ext/../lib".into()],
            vec!["ext/01".into()],
            vec!["ext/+1".into()],
            vec!["ext/".into()],
            vec!["lib".into()],
            vec!["ext/0/sub".into()],
            too_many.ext_dirs,
        ];
        for bad_ext_dirs in bad_ext_lists {
            let mut m = valid_sample_metadata();
            m.ext_dirs = bad_ext_dirs.clone();
            fs::write(&meta_path, serde_json::to_vec_pretty(&m).unwrap()).unwrap();
            assert!(
                load_sysroot_metadata(dir.path()).is_err(),
                "expected rejection for ext_dirs: {bad_ext_dirs:?}"
            );
        }
    }

    #[test]
    fn shared_library_filename_and_stub_cache_bounds() {
        assert!(is_shared_library_filename("libfoo.so"));
        assert!(is_shared_library_filename("libfoo.so.1"));
        assert!(is_shared_library_filename("libfoo.so.1.2.3"));
        assert!(!is_shared_library_filename(".so"));
        assert!(!is_shared_library_filename(".so.1"));
        assert!(!is_shared_library_filename("libfoo.so."));
        assert!(!is_shared_library_filename("libfoo.so.1."));
        assert!(!is_shared_library_filename("libfoo.so..1"));
        assert!(!is_shared_library_filename("libfoo.so.d"));
        assert!(!is_shared_library_filename("libfoo.so.o"));
        assert!(!is_shared_library_filename("libfoo.so.tmp"));
        assert!(!is_shared_library_filename("libfoo.a"));

        let mut cache = ElfStubCache::new();
        assert!(cache.is_empty());
        for i in 0..MAX_ELF_STUB_CACHE_ENTRIES {
            let key = StubCacheKey {
                canonical_path: PathBuf::from(format!("/tmp/lib{i}.so")),
                fallback_soname: format!("lib{i}.so"),
                len: 100,
                mtime_secs: 1,
                mtime_nanos: 0,
                dev: 1,
                ino: i as u64,
            };
            cache.insert(
                key,
                crate::elf_stub::SynthesizedElfStub {
                    bytes: vec![1],
                    soname: format!("lib{i}.so"),
                    exported_symbol_count: 0,
                },
            );
        }
        assert_eq!(cache.len(), MAX_ELF_STUB_CACHE_ENTRIES);

        // Inserting one more clears and holds just the new entry.
        let overflow_key = StubCacheKey {
            canonical_path: PathBuf::from("/tmp/overflow.so"),
            fallback_soname: "liboverflow.so".to_string(),
            len: 100,
            mtime_secs: 1,
            mtime_nanos: 0,
            dev: 1,
            ino: 99999,
        };
        cache.insert(
            overflow_key.clone(),
            crate::elf_stub::SynthesizedElfStub {
                bytes: vec![2],
                soname: "liboverflow.so".to_string(),
                exported_symbol_count: 0,
            },
        );
        assert_eq!(cache.len(), 1);
        assert!(cache.get(&overflow_key).is_some());
    }

    #[test]
    fn load_sysroot_metadata_validates_fields_and_rejects_malformed() {
        let dir = TempDir::new().unwrap();
        let meta_path = dir.path().join(SYSROOT_METADATA_REL_PATH);

        // Missing file -> Err
        assert!(load_sysroot_metadata(dir.path()).is_err());

        // Valid roundtrip
        let valid = valid_sample_metadata();
        fs::write(&meta_path, serde_json::to_vec_pretty(&valid).unwrap()).unwrap();
        assert_eq!(load_sysroot_metadata(dir.path()).unwrap(), valid);

        // Malformed JSON -> Err
        fs::write(&meta_path, b"{not valid json").unwrap();
        assert!(load_sysroot_metadata(dir.path()).is_err());

        // Symlink metadata.json -> Err
        let target_file = dir.path().join("other.json");
        fs::write(&target_file, serde_json::to_vec_pretty(&valid).unwrap()).unwrap();
        fs::remove_file(&meta_path).unwrap();
        symlink(&target_file, &meta_path).unwrap();
        assert!(load_sysroot_metadata(dir.path()).is_err());
        fs::remove_file(&meta_path).unwrap();

        // Directory named metadata.json -> Err
        fs::create_dir(&meta_path).unwrap();
        assert!(load_sysroot_metadata(dir.path()).is_err());
        fs::remove_dir(&meta_path).unwrap();

        // Oversized (> 64 KiB) -> Err
        let mut oversized = valid.clone();
        oversized.target_triple = "a".repeat(MAX_SYSROOT_METADATA_BYTES + 1);
        let oversized_bytes = serde_json::to_vec(&oversized).unwrap();
        assert!(oversized_bytes.len() > MAX_SYSROOT_METADATA_BYTES);
        fs::write(&meta_path, &oversized_bytes).unwrap();
        assert!(load_sysroot_metadata(dir.path()).is_err());

        // Field validation rejections
        let mut bad_cases: Vec<SysrootMetadata> = Vec::new();
        let mut m = valid.clone();
        m.version = 2;
        bad_cases.push(m);

        for bad_triple in ["", "-bad", "a/b", "x86_64..gnu"] {
            let mut m = valid.clone();
            m.target_triple = bad_triple.to_string();
            bad_cases.push(m);
        }

        let mut m = valid.clone();
        m.client_glibc = Some((1, 99));
        bad_cases.push(m);

        let mut m = valid.clone();
        m.client_glibc = None;
        bad_cases.push(m);

        let mut m = valid.clone();
        m.pt_interp = None;
        bad_cases.push(m);

        for bad_interp in [
            "".to_string(),
            "lib64/ld-linux-x86-64.so.2".to_string(),
            "/lib64/ld linux.so.2".to_string(),
            "/lib64/ld\nlinux.so.2".to_string(),
            "/lib64/../etc/ld.so".to_string(),
            format!("/{}", "a".repeat(256)),
        ] {
            let mut m = valid.clone();
            m.pt_interp = Some(bad_interp);
            bad_cases.push(m);
        }

        let mut m = valid.clone();
        m.has_pie_crt = false;
        bad_cases.push(m);

        let mut m = valid.clone();
        m.target_triple = "aarch64-apple-darwin".to_string();
        bad_cases.push(m);

        let mut m = valid.clone();
        m.sdk_version = Some("14.5".to_string());
        bad_cases.push(m);

        let mut m = valid;
        m.framework_dirs = vec!["ext/frameworks/0".to_string()];
        bad_cases.push(m);

        for case in bad_cases {
            fs::write(&meta_path, serde_json::to_vec_pretty(&case).unwrap()).unwrap();
            assert!(
                load_sysroot_metadata(dir.path()).is_err(),
                "expected rejection for metadata: {case:?}"
            );
        }
    }

    #[test]
    fn build_client_base_sysroot_rejects_invalid_target_triple() {
        assert!(build_client_base_sysroot("../bad").is_err());
        assert!(build_client_base_sysroot("").is_err());
        assert!(build_client_base_sysroot("x86_64/unknown-linux-gnu").is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_validates_static_archives_and_filenames() {
        assert!(
            linux::validate_static_archive(b"!<thin>\n/bad/path\n", Path::new("libthin.a")).is_err()
        );
        assert!(linux::validate_static_archive(b"not-an-archive", Path::new("libbad.a")).is_err());
        assert!(linux::validate_static_archive(b"!<arch>\n", Path::new("libgood.a")).is_ok());

        for bad in ["", ".", "..", "a/b", "a\0b", "bad\"name.so", "bad\nname.so", "bad\x1b.so"] {
            assert!(
                linux::validate_single_filename(bad, "soname").is_err(),
                "expected rejection for {bad:?}"
            );
        }
        assert!(linux::validate_single_filename("libc.so.6", "soname").is_ok());
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    fn make_dirs_writable_top_down(root: &Path) {
        use std::os::unix::fs::PermissionsExt;
        if !root.exists() {
            return;
        }
        for entry in walkdir::WalkDir::new(root)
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

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    fn find_host_triple_and_lld() -> (String, std::path::PathBuf, bool) {
        let vv = std::process::Command::new("rustc")
            .arg("-vV")
            .output()
            .expect("rustc -vV");
        assert!(vv.status.success());
        let (_, _, _, host_triple, _) =
            crate::worker::toolchain::parse_rustc_vv(&String::from_utf8_lossy(&vv.stdout))
                .expect("parse rustc -vV");

        if let Ok(sr) = std::process::Command::new("rustc")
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
                return (host_triple, rust_lld, true);
            }
            let gcc_ld_lld = std::path::PathBuf::from(&sysroot)
                .join("lib")
                .join("rustlib")
                .join(&host_triple)
                .join("bin")
                .join("gcc-ld")
                .join("ld.lld");
            if gcc_ld_lld.is_file() {
                return (host_triple, gcc_ld_lld, false);
            }
        }
        (host_triple, std::path::PathBuf::from("ld.lld"), false)
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[test]
    fn build_base_sysroot_is_deterministic_valid_and_links_runnable_binary_with_lld() {
        let (host_triple, lld_bin, needs_flavor_gnu) = find_host_triple_and_lld();

        let bundle_a = build_client_base_sysroot(&host_triple).expect("build sysroot A");
        let bundle_b = build_client_base_sysroot(&host_triple).expect("build sysroot B");
        assert_eq!(bundle_a.digest, bundle_b.digest);
        assert_eq!(bundle_a.bytes, bundle_b.bytes);
        assert_eq!(bundle_a.byte_len, bundle_a.bytes.len() as u64);

        // Declare tempdir BEFORE the RAII drop guard so reverse drop order restores 0o700
        // before TempDir::drop invokes remove_dir_all.
        let tempdir = TempDir::new().expect("tempdir");
        let unpacked = tempdir.path().join("sysroot");
        struct RestoreWritableGuard(std::path::PathBuf);
        impl Drop for RestoreWritableGuard {
            fn drop(&mut self) {
                make_dirs_writable_top_down(&self.0);
            }
        }
        let _restore_guard = RestoreWritableGuard(unpacked.clone());

        crate::tree_bundle::unpack_to_readonly_dir(
            &bundle_a.bytes,
            &unpacked,
            crate::tree_bundle::MAX_TREE_BUNDLE_EXTRACT_BYTES,
        )
        .expect("unpack sysroot read-only");

        let meta = load_sysroot_metadata(&unpacked).expect("load_sysroot_metadata");
        let host_glibc =
            crate::worker::toolchain::detect_glibc_version().expect("host glibc version");
        assert_eq!(meta.client_glibc, Some((host_glibc.major, host_glibc.minor)));
        let pt_interp = meta.pt_interp.as_deref().expect("pt_interp");
        assert!(!pt_interp.is_empty());
        assert!(meta.has_pie_crt);

        assert!(unpacked.join("crt/Scrt1.o").is_file());
        let libc_so_path = unpacked.join("lib/libc.so");
        assert!(libc_so_path.exists(), "missing lib/libc.so");
        let libc_so_text = fs::read_to_string(&libc_so_path).expect("read lib/libc.so");
        assert!(
            libc_so_text.contains("=/lib/"),
            "expected sysroot-rooted =/lib/ in lib/libc.so, got: {libc_so_text}"
        );
        assert!(
            !libc_so_text.contains("/usr/") && !libc_so_text.contains("/lib64/"),
            "unexpected host path leaked in lib/libc.so: {libc_so_text}"
        );

        let libc_so_6 = fs::read(unpacked.join("lib/libc.so.6")).expect("read lib/libc.so.6");
        assert!(
            crate::elf::parse_dt_needed(&libc_so_6)
                .expect("parse_dt_needed on libc.so.6 stub")
                .is_empty()
        );
        assert!(unpacked.join("lib/libm.so").exists(), "missing lib/libm.so");

        // Compile & link real PIE binary using ONLY the unpacked virtual sysroot.
        let work_dir = tempdir.path().join("work");
        fs::create_dir_all(&work_dir).unwrap();
        let c_path = work_dir.join("sysroot_test.c");
        fs::write(
            &c_path,
            r#"
#include <math.h>
#include <pthread.h>
#include <stdio.h>
extern char **environ;
int main(void) {
    volatile double x = 9.0;
    double r = sqrt(x);
    pthread_t self = pthread_self();
    printf("sysroot-ok:%d:%d:%d\n", (int)r, environ != NULL ? 1 : 0, self != 0 ? 1 : 0);
    return 0;
}
"#,
        )
        .unwrap();

        let pie_obj = work_dir.join("test_pie.o");
        let cc_pie = std::process::Command::new("cc")
            .args(["-c", "-fPIE", "-O2"])
            .arg(&c_path)
            .arg("-o")
            .arg(&pie_obj)
            .status()
            .expect("cc -c -fPIE");
        assert!(cc_pie.success());

        let pie_bin = work_dir.join("app_pie");
        let mut lld_cmd = std::process::Command::new(&lld_bin);
        if needs_flavor_gnu {
            lld_cmd.args(["-flavor", "gnu"]);
        }
        lld_cmd
            .arg(format!("--sysroot={}", unpacked.display()))
            .arg("-pie")
            .arg(format!("--dynamic-linker={pt_interp}"))
            .arg("-L")
            .arg(unpacked.join("lib"))
            .arg(unpacked.join("crt/Scrt1.o"))
            .arg(unpacked.join("crt/crti.o"))
            .arg(unpacked.join("crt/crtbeginS.o"))
            .arg(&pie_obj)
            .args(["-lc", "-lm", "-lpthread", "-lgcc_s"])
            .arg(unpacked.join("crt/crtendS.o"))
            .arg(unpacked.join("crt/crtn.o"))
            .arg("-o")
            .arg(&pie_bin);
        let lld_out = lld_cmd.output().expect("run lld PIE");
        assert!(
            lld_out.status.success(),
            "lld PIE link failed: {}",
            String::from_utf8_lossy(&lld_out.stderr)
        );

        let run_pie = std::process::Command::new(&pie_bin)
            .output()
            .expect("run pie_bin");
        assert!(run_pie.status.success());
        assert_eq!(String::from_utf8_lossy(&run_pie.stdout), "sysroot-ok:3:1:1\n");

        if meta.has_non_pie_crt {
            let nopie_obj = work_dir.join("test_nopie.o");
            let cc_nopie = std::process::Command::new("cc")
                .args(["-c", "-fno-pie", "-O2"])
                .arg(&c_path)
                .arg("-o")
                .arg(&nopie_obj)
                .status()
                .expect("cc -c -fno-pie");
            assert!(cc_nopie.success());

            let nopie_bin = work_dir.join("app_nopie");
            let mut lld_cmd = std::process::Command::new(&lld_bin);
            if needs_flavor_gnu {
                lld_cmd.args(["-flavor", "gnu"]);
            }
            lld_cmd
                .arg(format!("--sysroot={}", unpacked.display()))
                .arg(format!("--dynamic-linker={pt_interp}"))
                .arg("-L")
                .arg(unpacked.join("lib"))
                .arg(unpacked.join("crt/crt1.o"))
                .arg(unpacked.join("crt/crti.o"))
                .arg(unpacked.join("crt/crtbegin.o"))
                .arg(&nopie_obj)
                .args(["-lc", "-lm", "-lpthread", "-lgcc_s"])
                .arg(unpacked.join("crt/crtend.o"))
                .arg(unpacked.join("crt/crtn.o"))
                .arg("-o")
                .arg(&nopie_bin);
            let lld_out = lld_cmd.output().expect("run lld non-PIE");
            assert!(
                lld_out.status.success(),
                "lld non-PIE link failed: {}",
                String::from_utf8_lossy(&lld_out.stderr)
            );

            let run_nopie = std::process::Command::new(&nopie_bin)
                .output()
                .expect("run nopie_bin");
            assert!(run_nopie.status.success());
            assert_eq!(
                String::from_utf8_lossy(&run_nopie.stdout),
                "sysroot-ok:3:1:1\n"
            );
        }
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[test]
    fn build_augmented_sysroot_live_ext_so_script_copy_reloc_static_cap_and_proc_macro_guard() {
        let (host_triple, lld_bin, needs_flavor_gnu) = find_host_triple_and_lld();
        let base = build_client_base_sysroot_with_data(&host_triple)
            .expect("build_client_base_sysroot_with_data");

        let tempdir = TempDir::new().expect("tempdir");
        let ext_dir = tempdir.path().join("ext_libs");
        let ext_dir_2 = tempdir.path().join("ext_libs_2");
        let in_target_dir = tempdir.path().join("target_native");
        let build_dir = tempdir.path().join("build");
        fs::create_dir_all(&ext_dir).unwrap();
        fs::create_dir_all(&ext_dir_2).unwrap();
        fs::create_dir_all(&in_target_dir).unwrap();
        fs::create_dir_all(&build_dir).unwrap();

        // 1. Versioned shared library libm6d2ext.so.1 (with version script, exported func,
        //    and exported global data symbol for COPY relocation) + GNU linker script libm6d2ext.so.
        let ext_c = build_dir.join("ext.c");
        fs::write(
            &ext_c,
            r#"
int m6d2_magic = 42;
int m6d2_add(int a, int b) {
    return a + b + m6d2_magic;
}
"#,
        )
        .unwrap();
        let ver_script = build_dir.join("ext.ver");
        fs::write(
            &ver_script,
            "M6D2_1.0 {\n  global:\n    m6d2_magic;\n    m6d2_add;\n  local:\n    *;\n};\n",
        )
        .unwrap();
        let ext_so_1 = ext_dir.join("libm6d2ext.so.1");
        let st = std::process::Command::new("cc")
            .args([
                "-shared",
                "-fPIC",
                "-O2",
                "-Wl,-soname,libm6d2ext.so.1",
                &format!("-Wl,--version-script={}", ver_script.display()),
            ])
            .arg(&ext_c)
            .arg("-o")
            .arg(&ext_so_1)
            .status()
            .expect("compile libm6d2ext.so.1");
        assert!(st.success());

        let ext_linker_script = ext_dir.join("libm6d2ext.so");
        fs::write(
            &ext_linker_script,
            format!("GROUP ( {} -lc )\n", ext_so_1.display()),
        )
        .unwrap();

        // 2. Soname-less shared library libnosoname.so.
        let nosoname_c = build_dir.join("nosoname.c");
        fs::write(
            &nosoname_c,
            "int m6d2_mul(int a, int b) { return a * b; }\n",
        )
        .unwrap();
        let nosoname_so = ext_dir.join("libnosoname.so");
        let st = std::process::Command::new("cc")
            .args(["-shared", "-fPIC", "-O2"])
            .arg(&nosoname_c)
            .arg("-o")
            .arg(&nosoname_so)
            .status()
            .expect("compile libnosoname.so");
        assert!(st.success());

        // 3. External static archive libm6d2stat.a (ar rcs).
        let stat_c = build_dir.join("stat.c");
        fs::write(&stat_c, "int m6d2_sub(int a, int b) { return a - b; }\n").unwrap();
        let stat_o = build_dir.join("stat.o");
        let st = std::process::Command::new("cc")
            .args(["-c", "-fPIC", "-O2"])
            .arg(&stat_c)
            .arg("-o")
            .arg(&stat_o)
            .status()
            .expect("compile stat.o");
        assert!(st.success());
        let stat_a = ext_dir.join("libm6d2stat.a");
        let st = std::process::Command::new("ar")
            .args(["rcs"])
            .arg(&stat_a)
            .arg(&stat_o)
            .status()
            .expect("ar rcs libm6d2stat.a");
        assert!(st.success());

        // 4. Thin archive libthin.a (ar rcsT).
        let thin_a = ext_dir.join("libthin.a");
        let st = std::process::Command::new("ar")
            .args(["rcsT"])
            .arg(&thin_a)
            .arg(&stat_o)
            .status()
            .expect("ar rcsT libthin.a");
        assert!(st.success());

        // 5. Sibling .so + .a in ext_dir_2 for AnyHint budget-cap test + script -l followup test.
        let sibling_so = ext_dir_2.join("libsib.so");
        fs::copy(&nosoname_so, &sibling_so).unwrap();
        let sibling_a = ext_dir_2.join("libsib.a");
        fs::copy(&stat_a, &sibling_a).unwrap();

        let mut stub_cache = ElfStubCache::new();
        let ext_dirs_slice = [ext_dir.clone()];
        let libs = vec![
            ExternalLibRequest {
                kind: ExternalLibKind::Dylib,
                name: "m6d2ext".to_string(),
                verbatim: false,
            },
            ExternalLibRequest {
                kind: ExternalLibKind::Dylib,
                name: "nosoname".to_string(),
                verbatim: false,
            },
            ExternalLibRequest {
                kind: ExternalLibKind::Static,
                name: "m6d2stat".to_string(),
                verbatim: false,
            },
            // Standard OS runtime lib already in base sysroot should be skipped.
            ExternalLibRequest {
                kind: ExternalLibKind::Dylib,
                name: "m".to_string(),
                verbatim: false,
            },
        ];

        let req = AugmentedSysrootRequest {
            external_search_dirs: &ext_dirs_slice,
            in_target_native_dirs: &[],
            libs: &libs,
            allow_external_dylibs: true,
            max_external_static_bytes: 64 * 1024 * 1024,
        };
        let aug_a = build_augmented_sysroot(&base, &req, &mut stub_cache)
            .expect("build_augmented_sysroot A");
        let aug_b = build_augmented_sysroot(&base, &req, &mut stub_cache)
            .expect("build_augmented_sysroot B");
        assert_eq!(aug_a.digest, aug_b.digest);
        assert_eq!(aug_a.bytes, aug_b.bytes);
        assert!(stub_cache.len() >= 2);
        assert_eq!(aug_a.metadata.ext_dirs, vec!["ext/0".to_string()]);

        // Unpack read-only (declare guard AFTER tempdir).
        let sandbox_dir = tempdir.path().join("sandbox");
        let unpacked = sandbox_dir.join("sysroot");
        struct RestoreWritableGuard(std::path::PathBuf);
        impl Drop for RestoreWritableGuard {
            fn drop(&mut self) {
                make_dirs_writable_top_down(&self.0);
            }
        }
        let _restore_guard = RestoreWritableGuard(unpacked.clone());
        crate::tree_bundle::unpack_to_readonly_dir(
            &aug_a.bytes,
            &unpacked,
            crate::tree_bundle::MAX_TREE_BUNDLE_EXTRACT_BYTES,
        )
        .expect("unpack augmented sysroot");

        let meta = load_sysroot_metadata(&unpacked).expect("load augmented metadata");
        assert_eq!(meta.ext_dirs, vec!["ext/0".to_string()]);

        let rewritten_script =
            fs::read_to_string(unpacked.join("ext/0/libm6d2ext.so")).expect("read rewritten script");
        assert!(
            rewritten_script.contains("=/ext/0/libm6d2ext.so.1"),
            "unexpected script: {rewritten_script}"
        );
        assert!(
            !rewritten_script.contains(ext_dir.to_string_lossy().as_ref()),
            "host path leaked in script: {rewritten_script}"
        );

        let stub_so_1 =
            fs::read(unpacked.join("ext/0/libm6d2ext.so.1")).expect("read stub libm6d2ext.so.1");
        assert!(stub_so_1.len() < fs::metadata(&ext_so_1).unwrap().len() as usize);
        assert!(crate::elf::parse_dt_needed(&stub_so_1).unwrap().is_empty());

        let stub_nosoname =
            fs::read(unpacked.join("ext/0/libnosoname.so")).expect("read stub libnosoname.so");
        let resynth = crate::elf_stub::synthesize_elf64_stub(&stub_nosoname, "fallback.so")
            .expect("inspect stub soname");
        assert_eq!(resynth.soname, "libnosoname.so");

        assert_eq!(
            fs::read(unpacked.join("ext/0/libm6d2stat.a")).unwrap(),
            fs::read(&stat_a).unwrap()
        );

        // Compile & link real C binary via translate_cc_args_to_lld + rust-lld (ZERO host /usr/lib!).
        let main_c = build_dir.join("main.c");
        fs::write(
            &main_c,
            r#"
#include <stdio.h>
extern int m6d2_magic;
extern int m6d2_add(int a, int b);
extern int m6d2_mul(int a, int b);
extern int m6d2_sub(int a, int b);
int main(void) {
    printf("ext-ok:%d:%d:%d:%d\n", m6d2_magic, m6d2_add(3, 5), m6d2_mul(6, 7), m6d2_sub(20, 9));
    return 0;
}
"#,
        )
        .unwrap();
        let main_o = build_dir.join("main.o");
        let st = std::process::Command::new("cc")
            .args(["-c", "-fno-pie", "-O2"])
            .arg(&main_c)
            .arg("-o")
            .arg(&main_o)
            .status()
            .expect("compile main.c");
        assert!(st.success());

        let app_bin = build_dir.join("ext_app");
        let rustc_sysroot = tempdir.path().join("fake_rustc_sysroot");
        fs::create_dir_all(&rustc_sysroot).unwrap();
        let (prefix, lld_args) = crate::worker::lld_driver::translate_cc_args_to_lld(
            &[
                "-no-pie".into(),
                main_o.to_string_lossy().into_owned(),
                "-lm6d2ext".into(),
                "-lnosoname".into(),
                "-lm6d2stat".into(),
                "-lc".into(),
                "-lgcc_s".into(),
                "-o".into(),
                app_bin.to_string_lossy().into_owned(),
            ],
            &lld_bin,
            &unpacked,
            &rustc_sysroot,
            &meta,
        )
        .expect("translate_cc_args_to_lld");
        let _ = needs_flavor_gnu;
        let lld_out = std::process::Command::new(&lld_bin)
            .args(&prefix)
            .args(&lld_args)
            .output()
            .expect("run lld");
        assert!(
            lld_out.status.success(),
            "lld link failed: {}",
            String::from_utf8_lossy(&lld_out.stderr)
        );

        let run_app = std::process::Command::new(&app_bin)
            .env("LD_LIBRARY_PATH", &ext_dir)
            .output()
            .expect("run ext_app");
        assert!(
            run_app.status.success(),
            "ext_app failed: {}",
            String::from_utf8_lossy(&run_app.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&run_app.stdout),
            "ext-ok:42:50:42:11\n"
        );

        // Guard checks: proc-macro disallows external dylibs, allows external static .a.
        let pm_dylib_err = build_augmented_sysroot(
            &base,
            &AugmentedSysrootRequest {
                external_search_dirs: &ext_dirs_slice,
                in_target_native_dirs: &[],
                libs: &[ExternalLibRequest {
                    kind: ExternalLibKind::Dylib,
                    name: "m6d2ext".to_string(),
                    verbatim: false,
                }],
                allow_external_dylibs: false,
                max_external_static_bytes: 64 * 1024 * 1024,
            },
            &mut stub_cache,
        )
        .unwrap_err();
        assert!(matches!(
            pm_dylib_err,
            ExternalSysrootError::DisallowedDylibForProcMacro { .. }
        ));

        let pm_hint_err = build_augmented_sysroot(
            &base,
            &AugmentedSysrootRequest {
                external_search_dirs: &ext_dirs_slice,
                in_target_native_dirs: &[],
                libs: &[ExternalLibRequest {
                    kind: ExternalLibKind::AnyHint,
                    name: "m6d2ext".to_string(),
                    verbatim: false,
                }],
                allow_external_dylibs: false,
                max_external_static_bytes: 64 * 1024 * 1024,
            },
            &mut stub_cache,
        )
        .unwrap_err();
        assert!(matches!(
            pm_hint_err,
            ExternalSysrootError::DisallowedDylibForProcMacro { .. }
        ));

        let pm_static_ok = build_augmented_sysroot(
            &base,
            &AugmentedSysrootRequest {
                external_search_dirs: &ext_dirs_slice,
                in_target_native_dirs: &[],
                libs: &[ExternalLibRequest {
                    kind: ExternalLibKind::Static,
                    name: "m6d2stat".to_string(),
                    verbatim: false,
                }],
                allow_external_dylibs: false,
                max_external_static_bytes: 64 * 1024 * 1024,
            },
            &mut stub_cache,
        )
        .expect("proc-macro allows static .a");
        assert_eq!(pm_static_ok.metadata.ext_dirs, vec!["ext/0".to_string()]);

        // Static cap exceeded -> StaticCapExceeded.
        let cap_err = build_augmented_sysroot(
            &base,
            &AugmentedSysrootRequest {
                external_search_dirs: &ext_dirs_slice,
                in_target_native_dirs: &[],
                libs: &[ExternalLibRequest {
                    kind: ExternalLibKind::Static,
                    name: "m6d2stat".to_string(),
                    verbatim: false,
                }],
                allow_external_dylibs: true,
                max_external_static_bytes: 1,
            },
            &mut stub_cache,
        )
        .unwrap_err();
        assert!(matches!(
            cap_err,
            ExternalSysrootError::StaticCapExceeded { .. }
        ));

        // AnyHint skips oversized sibling .a without failing!
        let hint_sib_ok = build_augmented_sysroot(
            &base,
            &AugmentedSysrootRequest {
                external_search_dirs: std::slice::from_ref(&ext_dir_2),
                in_target_native_dirs: &[],
                libs: &[ExternalLibRequest {
                    kind: ExternalLibKind::AnyHint,
                    name: "sib".to_string(),
                    verbatim: false,
                }],
                allow_external_dylibs: true,
                max_external_static_bytes: 1,
            },
            &mut stub_cache,
        )
        .expect("AnyHint skips oversized sibling .a");
        assert_eq!(hint_sib_ok.metadata.ext_dirs, vec!["ext/0".to_string()]);

        // Thin archive -> InvalidLibrary.
        let thin_err = build_augmented_sysroot(
            &base,
            &AugmentedSysrootRequest {
                external_search_dirs: &ext_dirs_slice,
                in_target_native_dirs: &[],
                libs: &[ExternalLibRequest {
                    kind: ExternalLibKind::Static,
                    name: "thin".to_string(),
                    verbatim: false,
                }],
                allow_external_dylibs: true,
                max_external_static_bytes: 64 * 1024 * 1024,
            },
            &mut stub_cache,
        )
        .unwrap_err();
        assert!(matches!(
            thin_err,
            ExternalSysrootError::InvalidLibrary { .. }
        ));

        // Fast path when satisfied in_target_native_dirs -> base.bundle unchanged.
        fs::copy(&stat_a, in_target_dir.join("libm6d2stat.a")).unwrap();
        let fast_path = build_augmented_sysroot(
            &base,
            &AugmentedSysrootRequest {
                external_search_dirs: &ext_dirs_slice,
                in_target_native_dirs: std::slice::from_ref(&in_target_dir),
                libs: &[ExternalLibRequest {
                    kind: ExternalLibKind::Static,
                    name: "m6d2stat".to_string(),
                    verbatim: false,
                }],
                allow_external_dylibs: true,
                max_external_static_bytes: 64 * 1024 * 1024,
            },
            &mut stub_cache,
        )
        .expect("satisfied in-target skips external capture");
        assert_eq!(fast_path.digest, base.bundle.digest);
        assert!(fast_path.metadata.ext_dirs.is_empty());

        // collect_in_target_native_so_entries: synthesizes stubs + symlinks for .so, ignores .a and .d.
        fs::copy(&ext_so_1, in_target_dir.join("libm6d2ext.so.1")).unwrap();
        symlink("libm6d2ext.so.1", in_target_dir.join("libm6d2ext.so")).unwrap();
        fs::copy(&nosoname_so, in_target_dir.join("libnosoname.so")).unwrap();
        fs::write(in_target_dir.join("libnosoname.so.d"), b"depfile").unwrap();
        let collected =
            collect_in_target_native_so_entries(&in_target_dir, &mut stub_cache)
                .expect("collect_in_target_native_so_entries");
        assert_eq!(collected.len(), 3);
        assert!(matches!(
            &collected[0],
            InTargetNativeEntry::Symlink { filename, target }
                if filename == "libm6d2ext.so" && target == "libm6d2ext.so.1"
        ));
        assert!(matches!(
            &collected[1],
            InTargetNativeEntry::StubBytes { filename, .. } if filename == "libm6d2ext.so.1"
        ));
        assert!(matches!(
            &collected[2],
            InTargetNativeEntry::StubBytes { filename, .. } if filename == "libnosoname.so"
        ));

        // Non-ELF .so in in-target dir -> Err.
        fs::write(in_target_dir.join("libbroken.so"), b"GROUP ( /usr/lib/libc.so )").unwrap();
        assert!(collect_in_target_native_so_entries(&in_target_dir, &mut stub_cache).is_err());

        // Base cc_lib_dirs appearing in external_search_dirs (e.g., from pkg-config
        // `-L native=/usr/lib/x86_64-linux-gnu`) must not cause standard runtime libs
        // or base compiler archives (-lgcc, -lgcc_eh) to be re-captured or rejected
        // on proc-macros.
        assert!(!base.cc_lib_dirs.is_empty());
        let mut cc_plus_ext = base.cc_lib_dirs.clone();
        cc_plus_ext.push(ext_dir.clone());
        let mut runtime_libs = vec![
            ExternalLibRequest {
                kind: ExternalLibKind::Dylib,
                name: "m".to_string(),
                verbatim: false,
            },
            ExternalLibRequest {
                kind: ExternalLibKind::AnyHint,
                name: "m".to_string(),
                verbatim: false,
            },
        ];
        if base.entries.iter().any(|e| e.rel_path == "lib/libgcc.a") {
            runtime_libs.push(ExternalLibRequest {
                kind: ExternalLibKind::AnyHint,
                name: "gcc".to_string(),
                verbatim: false,
            });
        }
        if base.entries.iter().any(|e| e.rel_path == "lib/libgcc_eh.a") {
            runtime_libs.push(ExternalLibRequest {
                kind: ExternalLibKind::AnyHint,
                name: "gcc_eh".to_string(),
                verbatim: false,
            });
        }
        for allow_dylibs in [false, true] {
            let sys_in_ext = build_augmented_sysroot(
                &base,
                &AugmentedSysrootRequest {
                    external_search_dirs: &cc_plus_ext,
                    in_target_native_dirs: &[],
                    libs: &runtime_libs,
                    allow_external_dylibs: allow_dylibs,
                    max_external_static_bytes: 64 * 1024 * 1024,
                },
                &mut stub_cache,
            )
            .expect("base.cc_lib_dirs in external_search_dirs should fast-path");
            assert_eq!(sys_in_ext.digest, base.bundle.digest);
            assert!(sys_in_ext.metadata.ext_dirs.is_empty());
        }

        // Thin archive in in_target_native_dirs must NOT satisfy AnyHint when
        // allow_external_dylibs = true; it falls through and is rejected.
        fs::copy(&thin_a, in_target_dir.join("libthin.a")).unwrap();
        let thin_in_target_err = build_augmented_sysroot(
            &base,
            &AugmentedSysrootRequest {
                external_search_dirs: &ext_dirs_slice,
                in_target_native_dirs: std::slice::from_ref(&in_target_dir),
                libs: &[ExternalLibRequest {
                    kind: ExternalLibKind::AnyHint,
                    name: "thin".to_string(),
                    verbatim: false,
                }],
                allow_external_dylibs: true,
                max_external_static_bytes: 64 * 1024 * 1024,
            },
            &mut stub_cache,
        )
        .unwrap_err();
        assert!(matches!(
            thin_in_target_err,
            ExternalSysrootError::InvalidLibrary { .. }
        ));

        // ExternalLibKind::Framework is rejected on Linux even if name happens to match a
        // standard Linux runtime lib (check must precede the standard-runtime skip!).
        for fw_name in ["Security", "c"] {
            let fw_err = build_augmented_sysroot(
                &base,
                &AugmentedSysrootRequest {
                    external_search_dirs: &ext_dirs_slice,
                    in_target_native_dirs: &[],
                    libs: &[ExternalLibRequest {
                        kind: ExternalLibKind::Framework,
                        name: fw_name.to_string(),
                        verbatim: false,
                    }],
                    allow_external_dylibs: true,
                    max_external_static_bytes: 64 * 1024 * 1024,
                },
                &mut stub_cache,
            )
            .unwrap_err();
            assert!(
                matches!(
                    fw_err,
                    ExternalSysrootError::InvalidLibrary { ref reason, .. }
                        if reason == "framework libraries require darwin sysroot"
                ),
                "unexpected error for framework {fw_name}: {fw_err:?}"
            );
        }

        // Non-regular file (FIFO) named *.so in in-target dir -> Err without blocking.
        let fifo_dir = tempdir.path().join("fifo_target");
        fs::create_dir_all(&fifo_dir).unwrap();
        let fifo_so = fifo_dir.join("libfifo.so");
        let mkfifo_st = std::process::Command::new("mkfifo")
            .arg(&fifo_so)
            .status()
            .expect("mkfifo");
        assert!(mkfifo_st.success());
        assert!(collect_in_target_native_so_entries(&fifo_dir, &mut stub_cache).is_err());
    }

    #[test]
    fn sysroot_metadata_v1_linux_json_without_flavor_deserializes_as_linux() {
        let dir = TempDir::new().unwrap();
        let meta_path = dir.path().join(SYSROOT_METADATA_REL_PATH);
        let legacy_json = r#"{
            "version": 1,
            "target_triple": "x86_64-unknown-linux-gnu",
            "client_glibc": [2, 36],
            "pt_interp": "/lib64/ld-linux-x86-64.so.2",
            "has_pie_crt": true,
            "has_non_pie_crt": true
        }"#;
        fs::write(&meta_path, legacy_json).unwrap();
        let loaded = load_sysroot_metadata(dir.path()).expect("legacy v1 Linux JSON must load");
        assert_eq!(loaded.flavor, SysrootFlavor::Linux);
        assert_eq!(loaded.client_glibc, Some((2, 36)));
        assert_eq!(loaded.linux_client_glibc(), Some((2, 36)));
        assert_eq!(
            loaded.pt_interp.as_deref(),
            Some("/lib64/ld-linux-x86-64.so.2")
        );
        assert!(loaded.sdk_version.is_none());
        assert!(loaded.min_macos_version.is_none());
        assert!(loaded.arch.is_none());
        assert!(loaded.framework_dirs.is_empty());
    }

    #[test]
    fn sysroot_metadata_darwin_validates_sdk_floor_arch_and_rejects_linux_fields() {
        let dir = TempDir::new().unwrap();
        let meta_path = dir.path().join(SYSROOT_METADATA_REL_PATH);

        let mut ok = valid_darwin_sample_metadata();
        ok.ext_dirs = vec!["ext/0".to_string(), "ext/2".to_string()];
        ok.framework_dirs = vec![
            "ext/frameworks/0".to_string(),
            "ext/frameworks/3".to_string(),
        ];
        fs::write(&meta_path, serde_json::to_vec_pretty(&ok).unwrap()).unwrap();
        let loaded = load_sysroot_metadata(dir.path()).expect("valid Darwin metadata");
        assert_eq!(loaded, ok);
        assert_eq!(loaded.linux_client_glibc(), None);

        let mut bad_cases: Vec<SysrootMetadata> = Vec::new();
        // Wrong target triple (non-Apple-Silicon)
        for bad_target in ["x86_64-apple-darwin", "x86_64-unknown-linux-gnu"] {
            let mut m = ok.clone();
            m.target_triple = bad_target.to_string();
            bad_cases.push(m);
        }
        // Linux-only fields set on Darwin
        let mut m = ok.clone();
        m.client_glibc = Some((2, 36));
        bad_cases.push(m);
        let mut m = ok.clone();
        m.pt_interp = Some("/lib64/ld-linux-x86-64.so.2".to_string());
        bad_cases.push(m);
        let mut m = ok.clone();
        m.has_pie_crt = true;
        bad_cases.push(m);
        let mut m = ok.clone();
        m.has_non_pie_crt = true;
        bad_cases.push(m);

        // Invalid or below-floor sdk_version
        let mut m = ok.clone();
        m.sdk_version = None;
        bad_cases.push(m);
        for bad_sdk in ["12.9", "014.5", "14.05", "14.", "", "14.5.1.2", "14.a"] {
            let mut m = ok.clone();
            m.sdk_version = Some(bad_sdk.to_string());
            bad_cases.push(m);
        }

        // Invalid or below-floor min_macos_version
        let mut m = ok.clone();
        m.min_macos_version = None;
        bad_cases.push(m);
        for bad_min in ["10.15", "013.0", "13.01", ""] {
            let mut m = ok.clone();
            m.min_macos_version = Some(bad_min.to_string());
            bad_cases.push(m);
        }

        // Invalid arch
        let mut m = ok.clone();
        m.arch = None;
        bad_cases.push(m);
        let mut m = ok.clone();
        m.arch = Some("x86_64".to_string());
        bad_cases.push(m);

        // Invalid framework_dirs
        for bad_fw in [
            vec!["ext/frameworks/1".into(), "ext/frameworks/0".into()],
            vec!["ext/frameworks/0".into(), "ext/frameworks/0".into()],
            vec!["ext/frameworks/01".into()],
            vec!["ext/0".into()],
            vec!["ext/frameworks/../0".into()],
            (0..=MAX_SYSROOT_FRAMEWORK_DIRS)
                .map(|i| format!("ext/frameworks/{i}"))
                .collect(),
        ] {
            let mut m = ok.clone();
            m.framework_dirs = bad_fw;
            bad_cases.push(m);
        }

        for case in bad_cases {
            fs::write(&meta_path, serde_json::to_vec_pretty(&case).unwrap()).unwrap();
            assert!(
                load_sysroot_metadata(dir.path()).is_err(),
                "expected rejection for Darwin metadata: {case:?}"
            );
        }
    }

    #[test]
    fn validate_sysroot_flavor_matches_target_rejects_cross_flavor_spoofing() {
        let linux_meta = valid_sample_metadata();
        let darwin_meta = valid_darwin_sample_metadata();

        assert!(validate_sysroot_flavor_matches_target(
            &linux_meta,
            "x86_64-unknown-linux-gnu"
        )
        .is_ok());
        assert!(validate_sysroot_flavor_matches_target(
            &darwin_meta,
            "aarch64-apple-darwin"
        )
        .is_ok());

        // Cross-flavor spoofing
        assert!(validate_sysroot_flavor_matches_target(
            &linux_meta,
            "aarch64-apple-darwin"
        )
        .is_err());
        assert!(validate_sysroot_flavor_matches_target(
            &darwin_meta,
            "x86_64-unknown-linux-gnu"
        )
        .is_err());

        // Same flavor but mismatched target_triple
        assert!(validate_sysroot_flavor_matches_target(
            &linux_meta,
            "aarch64-unknown-linux-gnu"
        )
        .is_err());
        assert!(validate_sysroot_flavor_matches_target(
            &darwin_meta,
            "x86_64-apple-darwin"
        )
        .is_err());
    }
}
