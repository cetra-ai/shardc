//! Client Base Sysroot `TreeBundle` builder and worker-side `metadata.json` validator.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use anyhow::Context;

pub const SYSROOT_METADATA_REL_PATH: &str = "metadata.json";
pub const SYSROOT_METADATA_VERSION: u32 = 1;
pub const MAX_SYSROOT_METADATA_BYTES: usize = 64 * 1024;
pub const MAX_SYSROOT_EXT_DIRS: usize = 128;
pub const MAX_SYSROOT_FRAMEWORK_DIRS: usize = 128;
pub const MAX_SYSROOT_SDK_LIB_DIRS: usize = 16;
pub const MAX_ELF_STUB_CACHE_ENTRIES: usize = 512;
pub const MAX_TBD_STUB_CACHE_ENTRIES: usize = 512;
pub const MIN_DARWIN_SDK_MAJOR: u32 = 13;
pub const MIN_DARWIN_DEPLOYMENT_MAJOR: u32 = 11;
pub const MAX_DARWIN_SDK_REEXPORT_DEPTH: usize = 8;
const MAX_TBD_FILE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SysrootFlavor {
    #[default]
    Linux,
    Darwin,
    WindowsMsvc,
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
    /// Darwin and WindowsMsvc: SDK version (e.g. `"14.5"` for Darwin, `"10.0.26100.0"` for WindowsMsvc).
    /// `None` for Linux.
    #[serde(default)]
    pub sdk_version: Option<String>,
    /// Darwin-only: minimum macOS deployment version (e.g. `"13.0"`). `None` for Linux/WindowsMsvc.
    #[serde(default)]
    pub min_macos_version: Option<String>,
    /// Darwin and WindowsMsvc: target architecture (e.g. `"arm64"` for Darwin, `"x64"` for WindowsMsvc).
    /// `None` for Linux.
    #[serde(default)]
    pub arch: Option<String>,
    /// Ordered external library subdirs inside the sysroot (`ext/0`, `ext/1`, ...).
    #[serde(default)]
    pub ext_dirs: Vec<String>,
    /// Darwin-only: ordered external framework subdirs (`ext/frameworks/0`, ...).
    #[serde(default)]
    pub framework_dirs: Vec<String>,
    /// WindowsMsvc-only: MSVC toolset version (e.g. `"14.42.34433"`). `None` for Linux/Darwin.
    #[serde(default)]
    pub msvc_version: Option<String>,
    /// WindowsMsvc-only: ordered relative library subdirs inside the sysroot
    /// (e.g. `["sdk/msvc/lib/x64", "sdk/ucrt/x64", "sdk/um/x64"]`). Empty for Linux/Darwin.
    #[serde(default)]
    pub sdk_lib_dirs: Vec<String>,
}

impl SysrootMetadata {
    pub fn linux_client_glibc(&self) -> Option<(u32, u32)> {
        (self.flavor == SysrootFlavor::Linux)
            .then_some(self.client_glibc)
            .flatten()
    }

    pub fn expected_flavor_for_target(target_triple: &str) -> SysrootFlavor {
        if crate::toolchain::is_darwin_target(target_triple) {
            SysrootFlavor::Darwin
        } else if crate::toolchain::is_windows_msvc_target(target_triple) {
            SysrootFlavor::WindowsMsvc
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
    /// Primary TreeBundle digest: `"sysroot"` on Linux, `"sysroot/sdk"` on Darwin.
    pub digest: String,
    /// Primary TreeBundle bytes.
    pub bytes: Vec<u8>,
    /// Exact encoded primary TreeBundle length (`bytes.len() as u64`).
    pub byte_len: u64,
    pub metadata: SysrootMetadata,
    /// Darwin-only: BLAKE3 digest of `"sysroot/metadata.json"` regular file. `None` on Linux.
    pub metadata_digest: Option<String>,
    /// Darwin-only: serialized `"sysroot/metadata.json"` bytes. `None` on Linux.
    pub metadata_bytes: Option<Vec<u8>>,
    /// Darwin-only: optional BLAKE3 digest of `"sysroot/ext"` TreeBundle (present iff
    /// `ext_dirs` or `framework_dirs` is non-empty). `None` on Linux or base Darwin SDK.
    pub ext_digest: Option<String>,
    /// Darwin-only: encoded `"sysroot/ext"` TreeBundle bytes.
    pub ext_bytes: Option<Vec<u8>>,
    /// Darwin-only: encoded `"sysroot/ext"` TreeBundle byte length.
    pub ext_byte_len: Option<u64>,
    /// Optional stat snapshots of every filesystem path probed during an augmented sysroot
    /// build (populated on Linux when all probed paths could be snapshotted cleanly; `None`
    /// disables caching fail-closed).
    pub watched_files: Option<Vec<(PathBuf, WatchedPathStat)>>,
}

/// Platform stat fingerprint for validating cached augmented sysroot inputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatFingerprint {
    pub len: u64,
    pub mtime_secs: i64,
    pub mtime_nanos: i64,
    pub ctime_secs: i64,
    pub ctime_nanos: i64,
    pub dev: u64,
    pub ino: u64,
    pub mode: u32,
}

/// Paired `lstat` + `stat` snapshot for a watched file or directory.
/// Captures creation/deletion (`None` vs `Some`), symlink retargeting (`lstat` + `stat`),
/// in-place mutation (`mtime`/`ctime`/`len`), and inode replacement (`dev`/`ino`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WatchedPathStat {
    pub lstat: Option<StatFingerprint>,
    pub stat: Option<StatFingerprint>,
}

/// Captures a fail-closed paired `lstat` + `stat` snapshot for `path`.
/// Returns `None` on non-Unix platforms or on any I/O error other than `NotFound`
/// (e.g. `EACCES`, `ELOOP`), signaling callers to skip caching / treat as a cache miss.
pub fn snapshot_watched_path_stat(path: &Path) -> Option<WatchedPathStat> {
    if path.as_os_str().is_empty() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::io::ErrorKind;
        use std::os::unix::fs::MetadataExt;

        let fp = |meta: &fs::Metadata| StatFingerprint {
            len: meta.len(),
            mtime_secs: meta.mtime(),
            mtime_nanos: meta.mtime_nsec(),
            ctime_secs: meta.ctime(),
            ctime_nanos: meta.ctime_nsec(),
            dev: meta.dev(),
            ino: meta.ino(),
            mode: meta.mode(),
        };

        let lstat = match fs::symlink_metadata(path) {
            Ok(m) => Some(fp(&m)),
            Err(e) if e.kind() == ErrorKind::NotFound => None,
            Err(_) => return None,
        };
        let stat = match fs::metadata(path) {
            Ok(m) => Some(fp(&m)),
            Err(e) if e.kind() == ErrorKind::NotFound => None,
            Err(_) => return None,
        };
        Some(WatchedPathStat { lstat, stat })
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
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

/// Bounded in-memory cache of synthesized ELF64 and Darwin `.tbd` stubs (clear-on-overflow
/// so long-lived daemons stay bounded).
#[derive(Debug, Default)]
pub struct ElfStubCache {
    entries: HashMap<StubCacheKey, crate::elf_stub::SynthesizedElfStub>,
    tbd_stubs: HashMap<StubCacheKey, Vec<u8>>,
}

impl ElfStubCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len() + self.tbd_stubs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.tbd_stubs.is_empty()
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

    pub fn get_tbd(&self, key: &StubCacheKey) -> Option<&[u8]> {
        self.tbd_stubs.get(key).map(Vec::as_slice)
    }

    pub fn insert_tbd(&mut self, key: StubCacheKey, tbd_bytes: Vec<u8>) {
        if self.tbd_stubs.len() >= MAX_TBD_STUB_CACHE_ENTRIES && !self.tbd_stubs.contains_key(&key)
        {
            self.tbd_stubs.clear();
        }
        self.tbd_stubs.insert(key, tbd_bytes);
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
    /// Ordered external `-L framework=<dir>` directories from the linking invocation's CLI (Darwin).
    pub external_framework_search_dirs: &'a [PathBuf],
    /// In-target `-L native=<dir>` directories from the linking invocation's CLI
    /// (used ONLY to skip external lookup when a library is already provided in-target!).
    pub in_target_native_dirs: &'a [PathBuf],
    /// External and/or reactive library requests to resolve.
    pub libs: &'a [ExternalLibRequest],
    /// True for `bin`/`--test` (allows `.so`/`.dylib` stubs & GNU linker scripts);
    /// False for `proc-macro` (static `.a` archives ONLY — rejects any external `.so`!).
    pub allow_external_dylibs: bool,
    /// Cap on total unique external static `.a` archive bytes (e.g. `thin_target_max_external_static_bytes`).
    pub max_external_static_bytes: u64,
    /// Optional Darwin deployment-target override (e.g. from `MACOSX_DEPLOYMENT_TARGET`).
    pub min_macos_version: Option<&'a str>,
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

fn validate_windows_dotted_version(label: &str, v: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        !v.is_empty() && v.len() <= 64,
        "invalid WindowsMsvc sysroot {label} {v:?} (must be 1..=64 bytes)"
    );
    let parts: Vec<&str> = v.split('.').collect();
    anyhow::ensure!(
        (1..=4).contains(&parts.len()),
        "invalid WindowsMsvc sysroot {label} {v:?} (expected 1 to 4 numeric segments)"
    );
    for seg in &parts {
        anyhow::ensure!(
            !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()),
            "invalid WindowsMsvc sysroot {label} segment {seg:?} in {v:?}"
        );
    }
    Ok(())
}

fn validate_sdk_lib_dirs(dirs: &[String]) -> anyhow::Result<()> {
    anyhow::ensure!(
        !dirs.is_empty(),
        "WindowsMsvc sysroot metadata requires non-empty sdk_lib_dirs"
    );
    anyhow::ensure!(
        dirs.len() <= MAX_SYSROOT_SDK_LIB_DIRS,
        "WindowsMsvc sysroot metadata sdk_lib_dirs count {} exceeds max {MAX_SYSROOT_SDK_LIB_DIRS}",
        dirs.len()
    );
    let mut seen = HashSet::with_capacity(dirs.len());
    for dir in dirs {
        anyhow::ensure!(
            dir.len() <= 256,
            "WindowsMsvc sysroot sdk_lib_dirs entry exceeds 256 bytes: {dir:?}"
        );
        anyhow::ensure!(
            dir.starts_with("sdk/")
                && !dir.contains('\\')
                && !dir.starts_with('/')
                && !dir.ends_with('/'),
            "invalid WindowsMsvc sysroot sdk_lib_dirs entry {dir:?}"
        );
        for seg in dir.split('/') {
            anyhow::ensure!(
                !seg.is_empty()
                    && seg != "."
                    && seg != ".."
                    && seg
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')),
                "invalid WindowsMsvc sysroot sdk_lib_dirs segment {seg:?} in {dir:?}"
            );
        }
        anyhow::ensure!(
            seen.insert(dir.as_str()),
            "duplicate WindowsMsvc sysroot sdk_lib_dirs entry: {dir:?}"
        );
    }
    Ok(())
}

fn validate_sysroot_metadata(meta: &SysrootMetadata) -> anyhow::Result<()> {
    anyhow::ensure!(
        meta.version == SYSROOT_METADATA_VERSION,
        "unsupported sysroot metadata version {} (expected {SYSROOT_METADATA_VERSION})",
        meta.version
    );
    anyhow::ensure!(
        crate::toolchain::validate_toolchain_spec(&meta.target_triple)
            && !meta.target_triple.to_ascii_lowercase().ends_with(".json"),
        "invalid sysroot target_triple: {:?}",
        meta.target_triple
    );
    validate_ext_dirs(&meta.ext_dirs)?;

    match meta.flavor {
        SysrootFlavor::Linux => {
            anyhow::ensure!(
                !crate::toolchain::is_darwin_target(&meta.target_triple)
                    && !crate::toolchain::is_windows_msvc_target(&meta.target_triple),
                "Linux sysroot metadata cannot target Darwin or Windows MSVC {:?}",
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
                    && meta.framework_dirs.is_empty()
                    && meta.msvc_version.is_none()
                    && meta.sdk_lib_dirs.is_empty(),
                "Linux sysroot metadata must not set Darwin-only or WindowsMsvc-only fields"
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
                    && !meta.has_non_pie_crt
                    && meta.msvc_version.is_none()
                    && meta.sdk_lib_dirs.is_empty(),
                "Darwin sysroot metadata must not set Linux-only or WindowsMsvc-only fields"
            );
            let Some(ref sdk_version) = meta.sdk_version else {
                anyhow::bail!("Darwin sysroot metadata requires sdk_version");
            };
            validate_darwin_dotted_version("sdk_version", sdk_version, MIN_DARWIN_SDK_MAJOR)?;
            let Some(ref min_macos_version) = meta.min_macos_version else {
                anyhow::bail!("Darwin sysroot metadata requires min_macos_version");
            };
            validate_darwin_dotted_version(
                "min_macos_version",
                min_macos_version,
                MIN_DARWIN_DEPLOYMENT_MAJOR,
            )?;
            anyhow::ensure!(
                meta.arch.as_deref() == Some("arm64"),
                "Darwin sysroot metadata arch must be Some(\"arm64\"), got {:?}",
                meta.arch
            );
            validate_framework_dirs(&meta.framework_dirs)?;
        }
        SysrootFlavor::WindowsMsvc => {
            anyhow::ensure!(
                meta.target_triple == "x86_64-pc-windows-msvc",
                "WindowsMsvc sysroot metadata target_triple must be \"x86_64-pc-windows-msvc\", got {:?}",
                meta.target_triple
            );
            anyhow::ensure!(
                meta.client_glibc.is_none()
                    && meta.pt_interp.is_none()
                    && !meta.has_pie_crt
                    && !meta.has_non_pie_crt
                    && meta.min_macos_version.is_none()
                    && meta.framework_dirs.is_empty(),
                "WindowsMsvc sysroot metadata must not set Linux-only or Darwin-only fields"
            );
            anyhow::ensure!(
                meta.arch.as_deref() == Some("x64"),
                "WindowsMsvc sysroot metadata arch must be Some(\"x64\"), got {:?}",
                meta.arch
            );
            let Some(ref msvc_version) = meta.msvc_version else {
                anyhow::bail!("WindowsMsvc sysroot metadata requires msvc_version");
            };
            validate_windows_dotted_version("msvc_version", msvc_version)?;
            let Some(ref sdk_version) = meta.sdk_version else {
                anyhow::bail!("WindowsMsvc sysroot metadata requires sdk_version");
            };
            validate_windows_dotted_version("sdk_version", sdk_version)?;
            validate_sdk_lib_dirs(&meta.sdk_lib_dirs)?;
        }
    }
    Ok(())
}

/// Parses and strictly validates `SysrootMetadata` from raw `metadata.json` bytes.
pub fn parse_sysroot_metadata_bytes(bytes: &[u8]) -> anyhow::Result<SysrootMetadata> {
    anyhow::ensure!(
        bytes.len() <= MAX_SYSROOT_METADATA_BYTES,
        "sysroot metadata exceeds {} bytes ({} bytes)",
        MAX_SYSROOT_METADATA_BYTES,
        bytes.len()
    );
    let meta: SysrootMetadata = serde_json::from_slice(bytes)
        .context("failed to parse sysroot metadata bytes")?;
    validate_sysroot_metadata(&meta)?;
    Ok(meta)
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
    parse_sysroot_metadata_bytes(&bytes)
        .with_context(|| format!("invalid sysroot metadata {}", path.display()))
}

fn validate_single_filename(name: &str, label: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        !name.is_empty()
            && name != "."
            && name != ".."
            && !name.contains('/')
            && !name.contains('\\')
            && !name.contains('\0')
            && !name.contains('"')
            && !name.chars().any(char::is_control),
        "invalid {label} filename: {name:?}"
    );
    Ok(())
}

fn validate_static_archive(bytes: &[u8], path: &Path) -> anyhow::Result<()> {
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

fn file_starts_with_thin_ar_magic(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    matches!(read_magic_prefix(path), Ok((buf, len)) if buf[..len].starts_with(b"!<thin>\n"))
}

fn deduplicate_entries(
    entries: Vec<crate::tree_bundle::TreeEntry>,
) -> anyhow::Result<Vec<crate::tree_bundle::TreeEntry>> {
    let mut deduped: Vec<crate::tree_bundle::TreeEntry> = Vec::with_capacity(entries.len());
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

struct StaticBudget {
    used_bytes: u64,
    max_bytes: u64,
    counted_paths: HashSet<PathBuf>,
}

impl StaticBudget {
    fn new(max_bytes: u64) -> Self {
        Self {
            used_bytes: 0,
            max_bytes,
            counted_paths: HashSet::new(),
        }
    }

    fn reserve(&mut self, canonical: &Path, file_len: u64) -> Result<(), ExternalSysrootError> {
        if !self.counted_paths.contains(canonical) {
            let new_used = self.used_bytes.saturating_add(file_len);
            if new_used > self.max_bytes {
                return Err(ExternalSysrootError::StaticCapExceeded {
                    used_bytes: new_used,
                    max_bytes: self.max_bytes,
                });
            }
            self.counted_paths.insert(canonical.to_path_buf());
            self.used_bytes = new_used;
        }
        Ok(())
    }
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

fn make_stub_cache_key(
    canonical: &Path,
    fallback_soname: String,
    meta: &fs::Metadata,
) -> StubCacheKey {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        StubCacheKey {
            canonical_path: canonical.to_path_buf(),
            fallback_soname,
            len: meta.len(),
            mtime_secs: meta.mtime(),
            mtime_nanos: meta.mtime_nsec(),
            dev: meta.dev(),
            ino: meta.ino(),
        }
    }
    #[cfg(not(unix))]
    {
        StubCacheKey {
            canonical_path: canonical.to_path_buf(),
            fallback_soname,
            len: meta.len(),
            mtime_secs: 0,
            mtime_nanos: 0,
            dev: 0,
            ino: 0,
        }
    }
}

fn rel_path_to_unix_string(rel_path: &Path) -> Option<String> {
    let mut parts = Vec::new();
    for comp in rel_path.components() {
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

/// Probes the local host and synthesizes both the packed `BaseSysrootBundle`
/// and its reusable `BaseSysrootCacheData`.
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub fn build_client_base_sysroot_with_data(
    target_triple: &str,
) -> anyhow::Result<BaseSysrootCacheData> {
    anyhow::ensure!(
        crate::toolchain::validate_toolchain_spec(target_triple),
        "invalid target_triple: {target_triple:?}"
    );
    Err(anyhow::anyhow!(
        "client virtual sysroot is only supported on Linux glibc, Apple Silicon macOS, and Windows MSVC hosts"
    ))
}

/// Probes the local Linux glibc host and synthesizes both the packed `BaseSysrootBundle`
/// and its reusable `BaseSysrootCacheData`.
#[cfg(target_os = "linux")]
pub fn build_client_base_sysroot_with_data(
    target_triple: &str,
) -> anyhow::Result<BaseSysrootCacheData> {
    anyhow::ensure!(
        crate::toolchain::validate_toolchain_spec(target_triple),
        "invalid target_triple: {target_triple:?}"
    );
    if crate::toolchain::is_darwin_target(target_triple) {
        anyhow::bail!(
            "Darwin client virtual sysroot cannot be built on a Linux host for {target_triple:?}"
        );
    }
    if crate::toolchain::is_windows_msvc_target(target_triple) {
        anyhow::bail!(
            "Windows MSVC client virtual sysroot cannot be built on a Linux host for {target_triple:?}"
        );
    }
    linux::build_client_base_sysroot_with_data_impl(target_triple)
}

/// Probes the local macOS Xcode/CLT SDK and synthesizes both the packed `BaseSysrootBundle`
/// and its reusable `BaseSysrootCacheData`.
#[cfg(target_os = "macos")]
pub fn build_client_base_sysroot_with_data(
    target_triple: &str,
) -> anyhow::Result<BaseSysrootCacheData> {
    anyhow::ensure!(
        crate::toolchain::validate_toolchain_spec(target_triple),
        "invalid target_triple: {target_triple:?}"
    );
    darwin::build_macos_host_base_sysroot_with_data(target_triple)
}

/// Probes the local Windows MSVC/SDK installation and synthesizes both the packed
/// `BaseSysrootBundle` and its reusable `BaseSysrootCacheData`.
#[cfg(target_os = "windows")]
pub fn build_client_base_sysroot_with_data(
    target_triple: &str,
) -> anyhow::Result<BaseSysrootCacheData> {
    anyhow::ensure!(
        crate::toolchain::validate_toolchain_spec(target_triple),
        "invalid target_triple: {target_triple:?}"
    );
    windows_msvc::build_windows_host_base_sysroot_with_data(target_triple)
}

/// Probes the local host and synthesizes a deterministic, job-path-independent
/// Client Base Sysroot `TreeBundle`.
pub fn build_client_base_sysroot(target_triple: &str) -> anyhow::Result<BaseSysrootBundle> {
    build_client_base_sysroot_with_data(target_triple).map(|data| data.bundle)
}

/// Builds an augmented sysroot (`base + ext/<idx>/...`) preserving exact `-L`/`-F`
/// directory precedence.
pub fn build_augmented_sysroot(
    base: &BaseSysrootCacheData,
    req: &AugmentedSysrootRequest<'_>,
    stub_cache: &mut ElfStubCache,
) -> Result<BaseSysrootBundle, ExternalSysrootError> {
    match base.bundle.metadata.flavor {
        SysrootFlavor::Linux => {
            #[cfg(target_os = "linux")]
            {
                linux::build_augmented_sysroot_impl(base, req, stub_cache)
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (req, stub_cache);
                Err(ExternalSysrootError::Other(
                    "Linux client virtual sysroot is only supported on Linux glibc hosts"
                        .to_string(),
                ))
            }
        }
        SysrootFlavor::Darwin => darwin::build_augmented_sysroot_darwin_with_stubifier(
            base,
            req,
            stub_cache,
            &darwin::default_tapi_stubify,
        ),
        SysrootFlavor::WindowsMsvc => {
            let _ = stub_cache;
            windows_msvc::build_augmented_sysroot_windows_msvc(base, req)
        }
    }
}

/// Scans an in-target `-L native=<dir>` directory for shared objects / `.dylib`s and
/// synthesizes minimal interface stubs + relative symlinks to mount in `native/<idx>/`
/// alongside `.a` archives.
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub fn collect_in_target_native_so_entries(
    _dir: &Path,
    _stub_cache: &mut ElfStubCache,
) -> anyhow::Result<Vec<InTargetNativeEntry>> {
    Err(anyhow::anyhow!(
        "client virtual sysroot is only supported on Linux glibc, Apple Silicon macOS, and Windows MSVC hosts"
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

/// Scans an in-target `-L native=<dir>` directory on macOS for `.dylib` (converted via
/// `xcrun tapi stubify`) and `.tbd` files.
#[cfg(target_os = "macos")]
pub fn collect_in_target_native_so_entries(
    dir: &Path,
    stub_cache: &mut ElfStubCache,
) -> anyhow::Result<Vec<InTargetNativeEntry>> {
    darwin::collect_in_target_native_dylib_entries_with_stubifier(
        dir,
        stub_cache,
        &darwin::default_tapi_stubify,
    )
}

#[cfg(target_os = "windows")]
pub fn collect_in_target_native_so_entries(
    _dir: &Path,
    _stub_cache: &mut ElfStubCache,
) -> anyhow::Result<Vec<InTargetNativeEntry>> {
    // Windows in-target `-L native=` directories hold `.lib`/`.a` archives already
    // collected by `collect.rs`; no ELF/Mach-O interface stub generation is needed.
    Ok(Vec::new())
}

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};

    use anyhow::Context;

    use super::{
        AugmentedSysrootRequest, BaseSysrootBundle, BaseSysrootCacheData, ElfStubCache,
        ExternalLibKind, ExternalLibRequest, ExternalSysrootError, InTargetNativeEntry,
        MAX_SYSROOT_EXT_DIRS, MAX_SYSROOT_METADATA_BYTES, SYSROOT_METADATA_REL_PATH,
        SYSROOT_METADATA_VERSION, StaticBudget, SysrootFlavor, SysrootMetadata, WatchedPathStat,
        can_capture_sibling_static_within_budget, deduplicate_entries, file_starts_with_ar_magic,
        is_shared_library_filename, make_stub_cache_key, read_magic_prefix,
        snapshot_watched_path_stat, validate_pt_interp, validate_single_filename,
        validate_static_archive,
    };
    use crate::client::linker_script::{
        MAX_LINKER_SCRIPT_BYTES, looks_like_gnu_linker_script, parse_gnu_linker_script,
        rewrite_gnu_linker_script,
    };
    use crate::elf::is_elf_bytes;
    use crate::elf_stub::{SynthesizedElfStub, parse_elf64_pt_interp, synthesize_elf64_stub};
    use crate::tree_bundle::{TreeEntry, TreeEntryKind, encode_tree_bundle};
    use crate::toolchain::{detect_glibc_version, validate_toolchain_spec};

    const MAX_CAPTURE_DEPTH: usize = 8;
    const REQUIRED_PIE_CRTS: &[&str] =
        &["Scrt1.o", "crti.o", "crtn.o", "crtbeginS.o", "crtendS.o"];
    const OPTIONAL_NON_PIE_CRTS: &[&str] = &["crt1.o", "crtbegin.o", "crtend.o"];
    const COMPILER_RUNTIME_ARCHIVES: &[&str] = &["libgcc.a", "libgcc_eh.a", "libc_nonshared.a"];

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
            msvc_version: None,
            sdk_lib_dirs: Vec::new(),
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
                metadata_digest: None,
                metadata_bytes: None,
                ext_digest: None,
                ext_bytes: None,
                ext_byte_len: None,
                watched_files: None,
            },
            entries: deduped,
            cc_lib_dirs,
        })
    }

    fn record_watched_path(
        path: &Path,
        watched: &mut BTreeMap<PathBuf, WatchedPathStat>,
        watch_incomplete: &mut bool,
    ) {
        if *watch_incomplete || watched.contains_key(path) {
            return;
        }
        match snapshot_watched_path_stat(path) {
            Some(st) => {
                watched.insert(path.to_path_buf(), st);
            }
            None => {
                *watch_incomplete = true;
            }
        }
    }

    fn is_file_watched(
        path: &Path,
        watched: &mut BTreeMap<PathBuf, WatchedPathStat>,
        watch_incomplete: &mut bool,
    ) -> bool {
        match fs::symlink_metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Ok(_) => {
                record_watched_path(path, watched, watch_incomplete);
                path.is_file()
            }
            Err(_) => {
                *watch_incomplete = true;
                path.is_file()
            }
        }
    }

    fn file_starts_with_ar_magic_watched(
        path: &Path,
        watched: &mut BTreeMap<PathBuf, WatchedPathStat>,
        watch_incomplete: &mut bool,
    ) -> bool {
        match fs::symlink_metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Ok(_) => {
                record_watched_path(path, watched, watch_incomplete);
                file_starts_with_ar_magic(path)
            }
            Err(_) => {
                *watch_incomplete = true;
                file_starts_with_ar_magic(path)
            }
        }
    }

    fn resolve_external_lib_file(
        raw: &str,
        script_dir: Option<&Path>,
        external_search_dirs: &[PathBuf],
        cc_lib_dirs: &[PathBuf],
        watched: &mut BTreeMap<PathBuf, WatchedPathStat>,
        watch_incomplete: &mut bool,
    ) -> Option<PathBuf> {
        let raw = raw.strip_prefix('=').unwrap_or(raw);
        if raw.is_empty() {
            return None;
        }
        let p = Path::new(raw);
        if p.is_absolute() {
            return is_file_watched(p, watched, watch_incomplete).then(|| p.to_path_buf());
        }
        if p.parent().is_some_and(|par| !par.as_os_str().is_empty()) {
            *watch_incomplete = true;
        }
        if let Some(dir) = script_dir {
            let candidate = dir.join(p);
            if is_file_watched(&candidate, watched, watch_incomplete) {
                return Some(candidate);
            }
        }
        for dir in external_search_dirs {
            let candidate = dir.join(p);
            if is_file_watched(&candidate, watched, watch_incomplete) {
                return Some(candidate);
            }
        }
        for dir in cc_lib_dirs {
            let candidate = dir.join(p);
            if is_file_watched(&candidate, watched, watch_incomplete) {
                return Some(candidate);
            }
        }
        *watch_incomplete = true;
        cc_print_file_name(raw)
    }

    fn synthesize_or_get_stub(
        canonical: &Path,
        entry_basename: &str,
        meta: &fs::Metadata,
        stub_cache: &mut ElfStubCache,
    ) -> Result<SynthesizedElfStub, ExternalSysrootError> {
        let cache_key = make_stub_cache_key(canonical, entry_basename.to_string(), meta);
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
        watched: &mut BTreeMap<PathBuf, WatchedPathStat>,
        watch_incomplete: &mut bool,
    ) -> Result<(), ExternalSysrootError> {
        validate_single_filename(entry_basename, "library entry").map_err(|e| {
            ExternalSysrootError::InvalidLibrary {
                path: path.display().to_string(),
                reason: e.to_string(),
            }
        })?;
        record_watched_path(path, watched, watch_incomplete);
        let canonical =
            fs::canonicalize(path).map_err(|e| ExternalSysrootError::InvalidLibrary {
                path: path.display().to_string(),
                reason: format!("failed to canonicalize library path: {e}"),
            })?;
        record_watched_path(&canonical, watched, watch_incomplete);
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
            static_budget.reserve(&canonical, meta.len())?;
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
            if let Some(sd) = script_dir {
                record_watched_path(sd, watched, watch_incomplete);
            }
            let mut local_followups = Vec::new();
            let rewritten = rewrite_gnu_linker_script(
                &parsed,
                |ref_path| -> Result<String, ExternalSysrootError> {
                    let resolved = resolve_external_lib_file(
                        ref_path,
                        script_dir,
                        external_search_dirs,
                        cc_lib_dirs,
                        watched,
                        watch_incomplete,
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
                        watched,
                        watch_incomplete,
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
        watched: &mut BTreeMap<PathBuf, WatchedPathStat>,
        watch_incomplete: &mut bool,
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
                    if file_starts_with_ar_magic_watched(&dir.join(&fname), watched, watch_incomplete)
                    {
                        return true;
                    }
                }
                ExternalLibKind::Dylib | ExternalLibKind::AnyHint => {
                    if allow_external_dylibs {
                        if lib.verbatim {
                            if is_file_watched(&dir.join(&lib.name), watched, watch_incomplete) {
                                return true;
                            }
                        } else if is_file_watched(
                            &dir.join(format!("lib{}.so", lib.name)),
                            watched,
                            watch_incomplete,
                        ) || file_starts_with_ar_magic_watched(
                            &dir.join(format!("lib{}.a", lib.name)),
                            watched,
                            watch_incomplete,
                        ) {
                            return true;
                        }
                    } else {
                        let fname = if lib.verbatim {
                            lib.name.clone()
                        } else {
                            format!("lib{}.a", lib.name)
                        };
                        if file_starts_with_ar_magic_watched(
                            &dir.join(&fname),
                            watched,
                            watch_incomplete,
                        ) {
                            return true;
                        }
                    }
                }
            }
        }
        false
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

        let mut static_budget = StaticBudget::new(req.max_external_static_bytes);
        let mut visited: HashSet<(String, PathBuf, String)> = HashSet::new();
        let mut ext_entries: Vec<TreeEntry> = Vec::new();
        let mut populated_slots: BTreeSet<usize> = BTreeSet::new();
        let mut watched_paths: BTreeMap<PathBuf, WatchedPathStat> = BTreeMap::new();
        let mut watch_incomplete = false;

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
                    let in_ext_dirs = non_system_ext_dirs.iter().any(|d| {
                        is_file_watched(&d.join(&a_name), &mut watched_paths, &mut watch_incomplete)
                    });
                    if in_base_archive && !in_ext_dirs {
                        continue;
                    }
                } else if crate::client::dag::is_standard_os_runtime_lib(&lib.name)
                    || in_base_archive
                {
                    let so_name = format!("lib{}.so", lib.name);
                    let in_ext_dirs = non_system_ext_dirs.iter().any(|d| {
                        is_file_watched(
                            &d.join(&so_name),
                            &mut watched_paths,
                            &mut watch_incomplete,
                        ) || is_file_watched(
                            &d.join(&a_name),
                            &mut watched_paths,
                            &mut watch_incomplete,
                        )
                    });
                    if !in_ext_dirs {
                        continue;
                    }
                }
            }

            // 3. Skip libs already satisfied inside in_target_native_dirs.
            if is_satisfied_in_target(
                &lib,
                req.in_target_native_dirs,
                req.allow_external_dylibs,
                &mut watched_paths,
                &mut watch_incomplete,
            ) {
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
                            if is_file_watched(&candidate, &mut watched_paths, &mut watch_incomplete)
                            {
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
                                    &mut watched_paths,
                                    &mut watch_incomplete,
                                )?;
                                populated_slots.insert(slot_idx);
                                resolved_any = true;
                                break 'search;
                            }
                        }
                        ExternalLibKind::Dylib => {
                            if lib.verbatim {
                                let candidate = dir.join(&lib.name);
                                if is_file_watched(
                                    &candidate,
                                    &mut watched_paths,
                                    &mut watch_incomplete,
                                ) {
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
                                        &mut watched_paths,
                                        &mut watch_incomplete,
                                    )?;
                                    populated_slots.insert(slot_idx);
                                    resolved_any = true;
                                    break 'search;
                                }
                            } else {
                                let so_name = format!("lib{}.so", lib.name);
                                let so_path = dir.join(&so_name);
                                if is_file_watched(
                                    &so_path,
                                    &mut watched_paths,
                                    &mut watch_incomplete,
                                ) {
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
                                        &mut watched_paths,
                                        &mut watch_incomplete,
                                    )?;
                                    populated_slots.insert(slot_idx);
                                    resolved_any = true;
                                    break 'search;
                                }
                                let a_name = format!("lib{}.a", lib.name);
                                let a_path = dir.join(&a_name);
                                if is_file_watched(
                                    &a_path,
                                    &mut watched_paths,
                                    &mut watch_incomplete,
                                ) {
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
                                        &mut watched_paths,
                                        &mut watch_incomplete,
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
                                if is_file_watched(
                                    &candidate,
                                    &mut watched_paths,
                                    &mut watch_incomplete,
                                ) {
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
                                        &mut watched_paths,
                                        &mut watch_incomplete,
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
                                if is_file_watched(
                                    &so_path,
                                    &mut watched_paths,
                                    &mut watch_incomplete,
                                ) {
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
                                        &mut watched_paths,
                                        &mut watch_incomplete,
                                    )?;
                                    if is_file_watched(
                                        &a_path,
                                        &mut watched_paths,
                                        &mut watch_incomplete,
                                    ) && can_capture_sibling_static_within_budget(
                                        &a_path,
                                        &static_budget,
                                    ) {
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
                                            &mut watched_paths,
                                            &mut watch_incomplete,
                                        )?;
                                    }
                                    populated_slots.insert(slot_idx);
                                    resolved_any = true;
                                    break 'search;
                                } else if is_file_watched(
                                    &a_path,
                                    &mut watched_paths,
                                    &mut watch_incomplete,
                                ) {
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
                                        &mut watched_paths,
                                        &mut watch_incomplete,
                                    )?;
                                    populated_slots.insert(slot_idx);
                                    resolved_any = true;
                                    break 'search;
                                }
                            } else {
                                let so_name = format!("lib{}.so", lib.name);
                                if is_file_watched(
                                    &dir.join(&so_name),
                                    &mut watched_paths,
                                    &mut watch_incomplete,
                                ) {
                                    saw_disallowed_dylib_for_hint = true;
                                }
                                let a_name = format!("lib{}.a", lib.name);
                                let a_path = dir.join(&a_name);
                                if is_file_watched(
                                    &a_path,
                                    &mut watched_paths,
                                    &mut watch_incomplete,
                                ) {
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
                                        &mut watched_paths,
                                        &mut watch_incomplete,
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

        let watched_files = (!watch_incomplete).then(|| watched_paths.into_iter().collect());

        // 5. Fast path: zero ext/ entries added.
        if ext_entries.is_empty() {
            let mut out = base.bundle.clone();
            out.watched_files = watched_files;
            return Ok(out);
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
            metadata_digest: None,
            metadata_bytes: None,
            ext_digest: None,
            ext_bytes: None,
            ext_byte_len: None,
            watched_files,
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

pub mod darwin {
    use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};

    use anyhow::Context;
    use walkdir::WalkDir;

    use super::{
        AugmentedSysrootRequest, BaseSysrootBundle, BaseSysrootCacheData, ElfStubCache,
        ExternalLibKind, ExternalLibRequest, ExternalSysrootError, InTargetNativeEntry,
        MAX_DARWIN_SDK_REEXPORT_DEPTH, MAX_SYSROOT_EXT_DIRS, MAX_SYSROOT_FRAMEWORK_DIRS,
        MAX_SYSROOT_METADATA_BYTES, MAX_TBD_FILE_BYTES, MIN_DARWIN_DEPLOYMENT_MAJOR,
        MIN_DARWIN_SDK_MAJOR, SYSROOT_METADATA_VERSION, StaticBudget, SysrootFlavor,
        SysrootMetadata, can_capture_sibling_static_within_budget, deduplicate_entries,
        file_starts_with_ar_magic, file_starts_with_thin_ar_magic, make_stub_cache_key,
        read_magic_prefix, rel_path_to_unix_string, validate_darwin_dotted_version,
        validate_single_filename, validate_static_archive, validate_sysroot_metadata,
    };
    use crate::client::classify::lexical_normalize;
    use crate::tree_bundle::{
        MAX_TREE_BUNDLE_ENTRIES, MAX_TREE_BUNDLE_EXTRACT_BYTES, TreeEntry, TreeEntryKind,
        encode_tree_bundle, normalize_relative_symlink_target,
    };

    /// Abstraction over `xcrun tapi stubify` so Linux unit tests can inject a deterministic stubifier.
    pub type TapiStubifyFn = dyn Fn(&Path) -> Result<Vec<u8>, String>;

    const PRIVATE_FRAMEWORKS_PREFIX: &str = "/System/Library/PrivateFrameworks/";
    const MAX_SYMLINK_RESOLVE_EXPANSIONS: usize = 16;

    /// Returns `true` iff `name` is a macOS dynamic library filename (e.g. `libfoo.dylib`,
    /// `libfoo.1.dylib`, `libfoo.1.2.3.dylib`; rejects `.dylib`, `libfoo.dylib.dSYM`).
    pub fn is_darwin_dylib_filename(name: &str) -> bool {
        matches!(
            name.strip_suffix(".dylib"),
            Some(stem) if !stem.is_empty() && !name.contains('/') && !name.contains('\0')
        )
    }

    /// Converts a `.dylib` filename (e.g. `libfoo.dylib` or `libfoo.1.dylib`) to its `.tbd`
    /// stub filename (`libfoo.tbd` or `libfoo.1.tbd`).
    pub fn dylib_filename_to_tbd(name: &str) -> Option<String> {
        let stem = name.strip_suffix(".dylib")?;
        if stem.is_empty() || name.contains('/') || name.contains('\0') {
            return None;
        }
        Some(format!("{stem}.tbd"))
    }

    /// Parses a macOS SDK's `SDKSettings.json` bytes and returns its `"Version"` string.
    pub fn parse_sdk_settings_version(json_bytes: &[u8]) -> anyhow::Result<String> {
        let val: serde_json::Value = serde_json::from_slice(json_bytes)
            .context("failed to parse SDKSettings.json")?;
        let version = val
            .get("Version")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("SDKSettings.json missing non-empty \"Version\" string"))?;
        Ok(version.to_string())
    }

    /// Parses `rustc --print deployment-target --target <triple>` stdout for a
    /// valid `MACOSX_DEPLOYMENT_TARGET=<ver>` line (major >= `MIN_DARWIN_DEPLOYMENT_MAJOR`).
    pub fn parse_rustc_deployment_target_output(stdout: &str) -> Option<String> {
        for line in stdout.lines() {
            let trimmed = line.trim();
            if let Some(raw_ver) = trimmed.strip_prefix("MACOSX_DEPLOYMENT_TARGET=") {
                let ver = raw_ver.trim();
                if validate_darwin_dotted_version(
                    "min_macos_version",
                    ver,
                    MIN_DARWIN_DEPLOYMENT_MAJOR,
                )
                .is_ok()
                {
                    return Some(ver.to_string());
                }
            }
        }
        None
    }

    /// Returns the fallback default minimum macOS deployment target version when
    /// `rustc --print deployment-target` cannot be probed.
    pub fn default_min_macos_version_for_target(_target_triple: &str) -> &'static str {
        "11.0"
    }

    fn walk_json_for_reexports(
        val: &serde_json::Value,
        in_reexport_section: bool,
        seen: &mut HashSet<String>,
        out: &mut Vec<String>,
    ) {
        match val {
            serde_json::Value::Object(map) => {
                for (key, child) in map {
                    let next_in_reexport = in_reexport_section
                        || matches!(
                            key.as_str(),
                            "reexported_libraries" | "re-exports" | "reexported-libraries"
                        );
                    walk_json_for_reexports(child, next_in_reexport, seen, out);
                }
            }
            serde_json::Value::Array(arr) => {
                for child in arr {
                    walk_json_for_reexports(child, in_reexport_section, seen, out);
                }
            }
            serde_json::Value::String(s)
                if in_reexport_section
                    && s.starts_with(PRIVATE_FRAMEWORKS_PREFIX)
                    && s.len() > PRIVATE_FRAMEWORKS_PREFIX.len()
                    && seen.insert(s.clone()) =>
            {
                out.push(s.clone());
            }
            _ => {}
        }
    }

    fn extract_private_framework_paths_from_fragment(
        fragment: &str,
        seen: &mut HashSet<String>,
        out: &mut Vec<String>,
    ) {
        let mut cursor = fragment;
        while let Some(idx) = cursor.find(PRIVATE_FRAMEWORKS_PREFIX) {
            let quote = cursor[..idx]
                .chars()
                .next_back()
                .filter(|&c| c == '\'' || c == '"');
            let after_start = &cursor[idx..];
            let end_offset = if let Some(q) = quote {
                after_start.find(q).unwrap_or(after_start.len())
            } else {
                after_start
                    .find(|c: char| {
                        c.is_whitespace() || matches!(c, ',' | ']' | '\'' | '"' | '#')
                    })
                    .unwrap_or(after_start.len())
            };
            let cleaned = after_start[..end_offset].trim_end_matches([',', ']', '\'', '"']);
            if cleaned.len() > PRIVATE_FRAMEWORKS_PREFIX.len() && seen.insert(cleaned.to_string())
            {
                out.push(cleaned.to_string());
            }
            cursor = &after_start[end_offset.max(PRIVATE_FRAMEWORKS_PREFIX.len())..];
        }
    }

    /// Extracts `/System/Library/PrivateFrameworks/...` install-name paths from `.tbd` v4 YAML
    /// (including multi-line target-keyed `reexported-libraries:` -> `libraries: [ ... ]` blocks
    /// and flat lists) and `.tbd` v5 JSON (`main_library.reexported_libraries[].names`).
    pub fn extract_tbd_private_framework_reexports(tbd_bytes: &[u8]) -> Vec<String> {
        let Ok(text) = std::str::from_utf8(tbd_bytes) else {
            return Vec::new();
        };
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        if text.trim_start().starts_with('{') {
            if let Ok(val) = serde_json::from_slice::<serde_json::Value>(tbd_bytes) {
                walk_json_for_reexports(&val, false, &mut seen, &mut out);
            }
            return out;
        }

        let mut in_reexports_section = false;
        for raw_line in text.lines() {
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let is_top_level = !line.starts_with(' ') && !line.starts_with('\t');
            if is_top_level {
                if trimmed == "..." || trimmed.starts_with("---") {
                    in_reexports_section = false;
                    continue;
                }
                if let Some(rest) = trimmed
                    .strip_prefix("reexported-libraries:")
                    .or_else(|| trimmed.strip_prefix("re-exports:"))
                {
                    in_reexports_section = true;
                    extract_private_framework_paths_from_fragment(rest, &mut seen, &mut out);
                } else {
                    in_reexports_section = false;
                }
            } else if in_reexports_section {
                extract_private_framework_paths_from_fragment(line, &mut seen, &mut out);
            }
        }
        out
    }

    fn is_dotted_tapi_arch_target(raw_tok: &str) -> bool {
        let tok = raw_tok.trim().trim_matches(|c| c == '\'' || c == '"');
        let Some((arch, platform)) = tok.split_once('-') else {
            return false;
        };
        !arch.is_empty() && !platform.is_empty() && arch.contains('.')
    }

    /// Sanitizes `.tbd` v4 YAML files for upstream LLVM `rust-lld` (`TextAPI`) compatibility:
    /// Apple Xcode 27 / macOS 27+ SDKs emit dotted pointer-auth sub-arch targets such as
    /// `arm64e.x1-macos` and `arm64e.x1-maccatalyst` that LLVM 23's `TextAPI` parser rejects
    /// with `unknown target`, aborting parsing of the entire `.tbd` file.
    ///
    /// - Strips any target token whose `<arch>` contains `.` from `targets: [ ... ]` lists
    ///   (including multi-line lists).
    /// - Drops any `- target: <dotted>, value: ...` line in `uuids:` blocks.
    /// - If a `- targets: [ ... ]` list item becomes empty after stripping, drops that entire
    ///   YAML sequence item (until the next sibling `- ` or dedented line) so `targets: []` is
    ///   never emitted.
    /// - Leaves `.tbd` v5 JSON (`{...}`) and non-UTF-8 inputs untouched; zero-copy fast path
    ///   when no dotted target token is present.
    pub fn sanitize_tbd_v4_targets(tbd_bytes: Vec<u8>) -> Vec<u8> {
        let Ok(text) = std::str::from_utf8(&tbd_bytes) else {
            return tbd_bytes;
        };
        if text.trim_start().starts_with('{') || !text.contains('.') {
            return tbd_bytes;
        }
        // Fast check: only allocate/rewrite if a target line actually contains a dotted arch token.
        let has_dotted_target = text.contains("targets:") || text.contains("target:");
        if !has_dotted_target {
            return tbd_bytes;
        }

        let lines: Vec<&str> = text.split_inclusive('\n').collect();
        let mut out = String::with_capacity(text.len());
        let mut modified = false;
        let mut i = 0usize;

        while i < lines.len() {
            let line = lines[i];
            let no_nl = line.trim_end_matches(['\r', '\n']);
            let trimmed = no_nl.trim_start();
            let indent = no_nl.len() - trimmed.len();

            // Case 1: `- target: arm64e.x1-macos, value: ...`
            if let Some(after_dash) = trimmed.strip_prefix("- target:") {
                let target_tok = after_dash
                    .split(',')
                    .next()
                    .unwrap_or("")
                    .trim();
                if is_dotted_tapi_arch_target(target_tok) {
                    modified = true;
                    i += 1;
                    continue;
                }
            }

            // Case 2: `targets: [ ... ]` or `- targets: [ ... ]` (single-line or multi-line)
            let targets_prefix_len = if trimmed.starts_with("targets:") {
                Some("targets:".len())
            } else if trimmed.starts_with("- targets:") {
                Some("- targets:".len())
            } else {
                None
            };
            if let Some(prefix_len) = targets_prefix_len {
                let after_key = &trimmed[prefix_len..];
                if let Some(open_rel) = after_key.find('[') {
                    let prefix_end_in_line = indent + prefix_len + open_rel;
                    let mut combined = String::new();
                    combined.push_str(&no_nl[prefix_end_in_line + 1..]);
                    let mut end_idx = i;
                    let mut close_pos = combined.find(']');
                    while close_pos.is_none() && end_idx + 1 < lines.len() {
                        end_idx += 1;
                        combined.push(' ');
                        combined.push_str(lines[end_idx].trim_end_matches(['\r', '\n']));
                        close_pos = combined.find(']');
                    }
                    if let Some(close_idx) = close_pos {
                        let inside = &combined[..close_idx];
                        let trailing = &combined[close_idx + 1..];
                        let raw_tokens: Vec<&str> = inside
                            .split(',')
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .collect();
                        let had_dotted = raw_tokens.iter().any(|t| is_dotted_tapi_arch_target(t));
                        if had_dotted {
                            modified = true;
                            let kept: Vec<&str> = raw_tokens
                                .into_iter()
                                .filter(|t| !is_dotted_tapi_arch_target(t))
                                .collect();
                            if kept.is_empty() && trimmed.starts_with("- targets:") {
                                // Drop this entire `- targets:` YAML sequence item so no empty
                                // `targets: []` block is emitted.
                                i = end_idx + 1;
                                while i < lines.len() {
                                    let next_no_nl = lines[i].trim_end_matches(['\r', '\n']);
                                    let next_trimmed = next_no_nl.trim_start();
                                    let next_indent = next_no_nl.len() - next_trimmed.len();
                                    if !next_trimmed.is_empty() && next_indent <= indent {
                                        break;
                                    }
                                    i += 1;
                                }
                                continue;
                            }
                            out.push_str(&no_nl[..prefix_end_in_line]);
                            out.push_str("[ ");
                            out.push_str(&kept.join(", "));
                            out.push_str(" ]");
                            out.push_str(trailing);
                            if lines[end_idx].ends_with("\r\n") {
                                out.push_str("\r\n");
                            } else if lines[end_idx].ends_with('\n') {
                                out.push('\n');
                            }
                            i = end_idx + 1;
                            continue;
                        }
                    }
                }
            }

            out.push_str(line);
            i += 1;
        }

        if modified { out.into_bytes() } else { tbd_bytes }
    }

    fn parse_private_framework_name(install_name: &str) -> Option<&str> {
        let after = install_name.strip_prefix(PRIVATE_FRAMEWORKS_PREFIX)?;
        let first_seg = after.split('/').next()?;
        first_seg.strip_suffix(".framework")
    }

    struct SdkCollectionState {
        regular_entries: Vec<TreeEntry>,
        raw_symlinks: Vec<(String, PathBuf)>,
        total_regular_bytes: u64,
        pending_reexports: VecDeque<(String, usize)>,
        visited_private_frameworks: HashSet<String>,
    }

    fn collect_sdk_tbd_subtree(
        sdk_dir: &Path,
        walk_root: &Path,
        depth: usize,
        state: &mut SdkCollectionState,
    ) -> anyhow::Result<()> {
        for entry_res in WalkDir::new(walk_root).follow_links(false) {
            let entry = entry_res.with_context(|| {
                format!("failed walking macOS SDK directory {}", walk_root.display())
            })?;
            let ft = entry.file_type();
            if ft.is_dir() {
                continue;
            }
            let rel_path = entry.path().strip_prefix(sdk_dir).with_context(|| {
                format!(
                    "SDK entry {} is not under {}",
                    entry.path().display(),
                    sdk_dir.display()
                )
            })?;

            if ft.is_symlink() {
                let Some(rel_str) = rel_path_to_unix_string(rel_path) else {
                    continue;
                };
                let raw_target = fs::read_link(entry.path()).with_context(|| {
                    format!("failed to read SDK symlink {}", entry.path().display())
                })?;
                state.raw_symlinks.push((rel_str, raw_target));
                continue;
            }

            if !ft.is_file() {
                continue;
            }
            let is_tbd = entry
                .file_name()
                .to_str()
                .is_some_and(|n| n.ends_with(".tbd"));
            if !is_tbd {
                continue;
            }
            let rel_str = rel_path_to_unix_string(rel_path).ok_or_else(|| {
                anyhow::anyhow!(
                    "SDK .tbd path {} has non-UTF-8 or invalid components",
                    entry.path().display()
                )
            })?;
            anyhow::ensure!(
                state.regular_entries.len() < MAX_TREE_BUNDLE_ENTRIES as usize,
                "macOS SDK .tbd entry count exceeds max {MAX_TREE_BUNDLE_ENTRIES}"
            );
            let meta = entry.metadata().with_context(|| {
                format!("failed to stat SDK .tbd {}", entry.path().display())
            })?;
            let projected = state
                .total_regular_bytes
                .checked_add(meta.len())
                .ok_or_else(|| anyhow::anyhow!("macOS SDK byte total overflow"))?;
            anyhow::ensure!(
                projected <= MAX_TREE_BUNDLE_EXTRACT_BYTES,
                "macOS SDK .tbd total bytes exceeds max {MAX_TREE_BUNDLE_EXTRACT_BYTES}"
            );
            let data = fs::read(entry.path()).with_context(|| {
                format!("failed to read SDK .tbd {}", entry.path().display())
            })?;
            let data = sanitize_tbd_v4_targets(data);
            let actual_total = state
                .total_regular_bytes
                .checked_add(data.len() as u64)
                .ok_or_else(|| anyhow::anyhow!("macOS SDK byte total overflow"))?;
            anyhow::ensure!(
                actual_total <= MAX_TREE_BUNDLE_EXTRACT_BYTES,
                "macOS SDK .tbd total bytes exceeds max {MAX_TREE_BUNDLE_EXTRACT_BYTES}"
            );
            state.total_regular_bytes = actual_total;

            if depth < MAX_DARWIN_SDK_REEXPORT_DEPTH {
                for reexport in extract_tbd_private_framework_reexports(&data) {
                    if let Some(fw_name) = parse_private_framework_name(&reexport) {
                        validate_single_filename(fw_name, "PrivateFramework")?;
                        if state
                            .visited_private_frameworks
                            .insert(fw_name.to_string())
                        {
                            state
                                .pending_reexports
                                .push_back((fw_name.to_string(), depth + 1));
                        }
                    }
                }
            }

            state.regular_entries.push(TreeEntry {
                rel_path: rel_str,
                kind: TreeEntryKind::Regular {
                    is_executable: false,
                    data,
                },
            });
        }
        Ok(())
    }

    fn resolve_virtual_path(
        start_path: &str,
        candidate_symlinks: &HashMap<String, String>,
    ) -> Option<String> {
        let mut remaining: VecDeque<String> =
            start_path.split('/').map(str::to_string).collect();
        let mut resolved: Vec<String> = Vec::new();
        let mut expansions: usize = 0;

        while let Some(comp) = remaining.pop_front() {
            if comp.is_empty() || comp == "." {
                continue;
            }
            if comp == ".." {
                resolved.pop()?;
                continue;
            }
            resolved.push(comp);
            let cur = resolved.join("/");
            if let Some(target) = candidate_symlinks.get(&cur) {
                expansions += 1;
                if expansions > MAX_SYMLINK_RESOLVE_EXPANSIONS {
                    return None;
                }
                resolved.pop();
                for seg in target.split('/').rev() {
                    remaining.push_front(seg.to_string());
                }
            }
        }
        (!resolved.is_empty()).then(|| resolved.join("/"))
    }

    /// Extracts a deterministic, symlink-normalized, pruned `.tbd`-only `BaseSysrootCacheData`
    /// from a macOS SDK root directory (`sdk_dir`). Enforces `sdk_version >= 13`,
    /// `min_macos_version >= 11`, `MAX_TREE_BUNDLE_EXTRACT_BYTES`, and `MAX_TREE_BUNDLE_ENTRIES`.
    pub fn build_darwin_base_sysroot_from_sdk_dir(
        sdk_dir: &Path,
        sdk_version: &str,
        min_macos_version: &str,
        target_triple: &str,
    ) -> anyhow::Result<BaseSysrootCacheData> {
        anyhow::ensure!(
            target_triple == "aarch64-apple-darwin",
            "Darwin virtual sysroot only supports aarch64-apple-darwin, got {target_triple:?}"
        );
        validate_darwin_dotted_version("sdk_version", sdk_version, MIN_DARWIN_SDK_MAJOR)?;
        validate_darwin_dotted_version(
            "min_macos_version",
            min_macos_version,
            MIN_DARWIN_DEPLOYMENT_MAJOR,
        )?;

        let usr_lib_dir = sdk_dir.join("usr/lib");
        anyhow::ensure!(
            usr_lib_dir.is_dir(),
            "macOS SDK at {} is missing usr/lib",
            sdk_dir.display()
        );

        let mut state = SdkCollectionState {
            regular_entries: Vec::new(),
            raw_symlinks: Vec::new(),
            total_regular_bytes: 0,
            pending_reexports: VecDeque::new(),
            visited_private_frameworks: HashSet::new(),
        };

        collect_sdk_tbd_subtree(sdk_dir, &usr_lib_dir, 0, &mut state)?;

        let frameworks_dir = sdk_dir.join("System/Library/Frameworks");
        if frameworks_dir.exists() {
            collect_sdk_tbd_subtree(sdk_dir, &frameworks_dir, 0, &mut state)?;
        }

        while let Some((fw_name, depth)) = state.pending_reexports.pop_front() {
            let fw_rel = format!("System/Library/PrivateFrameworks/{fw_name}.framework");
            let fw_dir = sdk_dir.join(&fw_rel);
            let sym_meta = match fs::symlink_metadata(&fw_dir) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    return Err(e).with_context(|| {
                        format!(
                            "failed to stat PrivateFramework {}",
                            fw_dir.display()
                        )
                    });
                }
            };
            if sym_meta.file_type().is_symlink() {
                let raw_target = fs::read_link(&fw_dir).with_context(|| {
                    format!("failed to read symlink {}", fw_dir.display())
                })?;
                state.raw_symlinks.push((fw_rel.clone(), raw_target.clone()));
                if depth < MAX_DARWIN_SDK_REEXPORT_DEPTH
                    && let Some(norm_target) =
                        normalize_relative_symlink_target(Path::new(&fw_rel), &raw_target)
                {
                    let joined = lexical_normalize(
                        &Path::new("System/Library/PrivateFrameworks").join(&norm_target),
                    );
                    if let Some(joined_str) = rel_path_to_unix_string(&joined)
                        && let Some(target_fw) =
                            parse_private_framework_name(&format!("/{joined_str}"))
                    {
                        validate_single_filename(target_fw, "PrivateFramework")?;
                        if state
                            .visited_private_frameworks
                            .insert(target_fw.to_string())
                        {
                            state
                                .pending_reexports
                                .push_back((target_fw.to_string(), depth + 1));
                        }
                    }
                }
            } else if sym_meta.file_type().is_dir() {
                collect_sdk_tbd_subtree(sdk_dir, &fw_dir, depth, &mut state)?;
            }
        }

        fn insert_dir_prefixes(path: &str, dirs: &mut HashSet<String>) {
            for (idx, b) in path.bytes().enumerate() {
                if b == b'/' {
                    dirs.insert(path[..idx].to_string());
                }
            }
        }

        let regular_paths: HashSet<String> = state
            .regular_entries
            .iter()
            .map(|e| e.rel_path.clone())
            .collect();
        let mut regular_dirs: HashSet<String> = HashSet::new();
        for p in &regular_paths {
            insert_dir_prefixes(p, &mut regular_dirs);
        }

        let mut candidate_symlinks: HashMap<String, String> = HashMap::new();
        for (rel_path, raw_target) in state.raw_symlinks {
            if regular_paths.contains(&rel_path) || regular_dirs.contains(&rel_path) {
                continue;
            }
            if let Some(norm_target) =
                normalize_relative_symlink_target(Path::new(&rel_path), &raw_target)
            {
                candidate_symlinks.entry(rel_path).or_insert(norm_target);
            }
        }

        // Pass A (upward fixed-point, max 16 iterations): retain symlinks whose
        // virtual resolution lands on a regular path or a retained directory,
        // propagating directory prefixes of newly retained symlinks.
        let mut retained_dirs = regular_dirs.clone();
        let mut retained: HashMap<String, String> = HashMap::new();
        for _ in 0..16 {
            let mut added = false;
            for (rel, target) in &candidate_symlinks {
                if retained.contains_key(rel) {
                    continue;
                }
                if let Some(final_path) = resolve_virtual_path(rel, &candidate_symlinks)
                    && (regular_paths.contains(&final_path) || retained_dirs.contains(&final_path))
                {
                    retained.insert(rel.clone(), target.clone());
                    insert_dir_prefixes(rel, &mut retained_dirs);
                    added = true;
                }
            }
            if !added {
                break;
            }
        }

        // Pass B (downward pruning, max 16 iterations): ensure zero prefix
        // collisions with active directories and ensure every retained symlink
        // resolves strictly through retained symlinks.
        for _ in 0..16 {
            let prev_len = retained.len();
            let mut active_dirs = regular_dirs.clone();
            for rel in retained.keys() {
                insert_dir_prefixes(rel, &mut active_dirs);
            }
            let snapshot = retained.clone();
            retained.retain(|rel, _| {
                !active_dirs.contains(rel)
                    && resolve_virtual_path(rel, &snapshot).is_some_and(|final_path| {
                        regular_paths.contains(&final_path) || active_dirs.contains(&final_path)
                    })
            });
            if retained.len() == prev_len {
                break;
            }
        }

        let mut entries = state.regular_entries;
        let mut retained_paths: Vec<String> = retained.keys().cloned().collect();
        retained_paths.sort();
        for rel_path in retained_paths {
            if let Some(target) = retained.remove(&rel_path) {
                entries.push(TreeEntry {
                    rel_path,
                    kind: TreeEntryKind::Symlink { target },
                });
            }
        }

        let mut deduped = deduplicate_entries(entries)?;
        anyhow::ensure!(
            deduped.len() <= MAX_TREE_BUNDLE_ENTRIES as usize,
            "macOS SDK bundle entry count {} exceeds max {MAX_TREE_BUNDLE_ENTRIES}",
            deduped.len()
        );
        anyhow::ensure!(
            deduped.iter().any(|e| e.rel_path == "usr/lib/libSystem.tbd"),
            "macOS SDK at {} is missing required usr/lib/libSystem.tbd",
            sdk_dir.display()
        );

        let sdk_bytes = encode_tree_bundle(&mut deduped)?;
        let byte_len = sdk_bytes.len() as u64;
        let sdk_digest = blake3::hash(&sdk_bytes).to_hex().to_string();

        let metadata = SysrootMetadata {
            version: SYSROOT_METADATA_VERSION,
            flavor: SysrootFlavor::Darwin,
            target_triple: target_triple.to_string(),
            client_glibc: None,
            pt_interp: None,
            has_pie_crt: false,
            has_non_pie_crt: false,
            sdk_version: Some(sdk_version.to_string()),
            min_macos_version: Some(min_macos_version.to_string()),
            arch: Some("arm64".to_string()),
            ext_dirs: Vec::new(),
            framework_dirs: Vec::new(),
            msvc_version: None,
            sdk_lib_dirs: Vec::new(),
        };
        validate_sysroot_metadata(&metadata)?;
        let meta_bytes = serde_json::to_vec_pretty(&metadata)
            .context("failed to serialize Darwin SysrootMetadata")?;
        anyhow::ensure!(
            meta_bytes.len() <= MAX_SYSROOT_METADATA_BYTES,
            "serialized Darwin SysrootMetadata exceeds {MAX_SYSROOT_METADATA_BYTES} bytes"
        );
        let meta_digest = blake3::hash(&meta_bytes).to_hex().to_string();

        Ok(BaseSysrootCacheData {
            bundle: BaseSysrootBundle {
                digest: sdk_digest,
                bytes: sdk_bytes,
                byte_len,
                metadata,
                metadata_digest: Some(meta_digest),
                metadata_bytes: Some(meta_bytes),
                ext_digest: None,
                ext_bytes: None,
                ext_byte_len: None,
                watched_files: None,
            },
            entries: deduped,
            cc_lib_dirs: Vec::new(),
        })
    }

    /// Serializes an updated Darwin `SysrootMetadata` with an optional `min_macos_version`
    /// override (returning `(metadata, metadata_digest, metadata_bytes)` without re-encoding `sdk`).
    pub fn build_darwin_metadata_override(
        base: &BaseSysrootCacheData,
        min_macos_version: Option<&str>,
    ) -> anyhow::Result<(SysrootMetadata, String, Vec<u8>)> {
        anyhow::ensure!(
            base.bundle.metadata.flavor == SysrootFlavor::Darwin,
            "build_darwin_metadata_override requires Darwin base sysroot"
        );
        let mut metadata = base.bundle.metadata.clone();
        if let Some(ver) = min_macos_version {
            validate_darwin_dotted_version(
                "min_macos_version",
                ver,
                MIN_DARWIN_DEPLOYMENT_MAJOR,
            )?;
            metadata.min_macos_version = Some(ver.to_string());
        }
        validate_sysroot_metadata(&metadata)?;
        let meta_bytes = serde_json::to_vec_pretty(&metadata)
            .context("failed to serialize Darwin SysrootMetadata")?;
        anyhow::ensure!(
            meta_bytes.len() <= MAX_SYSROOT_METADATA_BYTES,
            "serialized Darwin SysrootMetadata exceeds {MAX_SYSROOT_METADATA_BYTES} bytes"
        );
        let meta_digest = blake3::hash(&meta_bytes).to_hex().to_string();
        Ok((metadata, meta_digest, meta_bytes))
    }

    /// Invokes Apple's `xcrun tapi stubify --filetype=tbd-v4` (falling back to `tapi`) on
    /// `dylib_path` and returns the `.tbd` stub bytes.
    pub fn default_tapi_stubify(dylib_path: &Path) -> Result<Vec<u8>, String> {
        let tmp_dir = tempfile::TempDir::new()
            .map_err(|e| format!("failed to create temp dir for tapi stubify: {e}"))?;
        let out_tbd = tmp_dir.path().join("stub.tbd");

        let run_cmd = |program: &str, args: &[&str]| {
            Command::new(program)
                .args(args)
                .arg("-o")
                .arg(&out_tbd)
                .arg(dylib_path)
                .env("LC_ALL", "C")
                .env("LANG", "C")
                .env_remove("SHARDC_AUTH_TOKEN")
                .stdin(Stdio::null())
                .output()
        };

        let output = match run_cmd("xcrun", &["tapi", "stubify", "--filetype=tbd-v4"]) {
            Ok(out) => out,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                run_cmd("tapi", &["stubify", "--filetype=tbd-v4"])
                    .map_err(|e2| format!("failed to execute tapi stubify: {e2}"))?
            }
            Err(e) => return Err(format!("failed to execute xcrun tapi stubify: {e}")),
        };

        if !output.status.success() {
            return Err(format!(
                "xcrun tapi stubify failed for {} (status {}): {}",
                dylib_path.display(),
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }

        let bytes = fs::read(&out_tbd).map_err(|e| {
            format!("failed to read tapi stubify output {}: {e}", out_tbd.display())
        })?;
        if bytes.len() > MAX_TBD_FILE_BYTES {
            return Err(format!(
                "tapi stubify output for {} exceeds {MAX_TBD_FILE_BYTES} bytes",
                dylib_path.display()
            ));
        }
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| "tapi stubify output is not valid UTF-8".to_string())?;
        let trimmed = text.trim_start();
        if !trimmed.starts_with("--- !tapi-tbd") && !trimmed.starts_with('{') {
            return Err(format!(
                "tapi stubify output for {} has unexpected .tbd header",
                dylib_path.display()
            ));
        }
        Ok(bytes)
    }

    fn stubify_or_get_tbd(
        canonical: &Path,
        meta: &fs::Metadata,
        stub_cache: &mut ElfStubCache,
        stubify: &TapiStubifyFn,
    ) -> Result<Vec<u8>, ExternalSysrootError> {
        let cache_key = make_stub_cache_key(canonical, String::new(), meta);
        if let Some(cached) = stub_cache.get_tbd(&cache_key) {
            return Ok(cached.to_vec());
        }
        let bytes = stubify(canonical).map_err(|reason| ExternalSysrootError::InvalidLibrary {
            path: canonical.display().to_string(),
            reason,
        })?;
        if bytes.len() > MAX_TBD_FILE_BYTES {
            return Err(ExternalSysrootError::InvalidLibrary {
                path: canonical.display().to_string(),
                reason: format!("stubified .tbd exceeds {MAX_TBD_FILE_BYTES} bytes"),
            });
        }
        stub_cache.insert_tbd(cache_key, bytes.clone());
        Ok(bytes)
    }

    fn is_satisfied_in_target_darwin(
        lib: &ExternalLibRequest,
        in_target_native_dirs: &[PathBuf],
        allow_external_dylibs: bool,
    ) -> bool {
        if lib.kind == ExternalLibKind::Framework {
            return false;
        }
        for dir in in_target_native_dirs {
            if !allow_external_dylibs || lib.kind == ExternalLibKind::Static {
                let fname = if lib.verbatim {
                    lib.name.clone()
                } else {
                    format!("lib{}.a", lib.name)
                };
                if file_starts_with_ar_magic(&dir.join(&fname)) {
                    return true;
                }
            } else if lib.verbatim {
                let candidate = dir.join(&lib.name);
                if candidate.is_file() && !file_starts_with_thin_ar_magic(&candidate) {
                    return true;
                }
            } else if dir.join(format!("lib{}.tbd", lib.name)).is_file()
                || dir.join(format!("lib{}.dylib", lib.name)).is_file()
                || file_starts_with_ar_magic(&dir.join(format!("lib{}.a", lib.name)))
            {
                return true;
            }
        }
        false
    }

    fn read_capped_tbd_file(path: &Path) -> Result<Vec<u8>, ExternalSysrootError> {
        let meta = fs::metadata(path).map_err(|e| ExternalSysrootError::InvalidLibrary {
            path: path.display().to_string(),
            reason: format!("failed to stat .tbd file: {e}"),
        })?;
        if meta.len() > MAX_TBD_FILE_BYTES as u64 {
            return Err(ExternalSysrootError::InvalidLibrary {
                path: path.display().to_string(),
                reason: format!(".tbd file exceeds {MAX_TBD_FILE_BYTES} bytes"),
            });
        }
        let bytes = fs::read(path).map_err(|e| ExternalSysrootError::InvalidLibrary {
            path: path.display().to_string(),
            reason: format!("failed to read .tbd file: {e}"),
        })?;
        if bytes.len() > MAX_TBD_FILE_BYTES {
            return Err(ExternalSysrootError::InvalidLibrary {
                path: path.display().to_string(),
                reason: format!(".tbd file exceeds {MAX_TBD_FILE_BYTES} bytes"),
            });
        }
        Ok(bytes)
    }

    fn capture_darwin_tbd(
        path: &Path,
        entry_basename: &str,
        dest_subdir: &str,
        visited: &mut HashSet<(String, PathBuf, String)>,
        entries: &mut Vec<TreeEntry>,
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
                reason: format!("failed to canonicalize .tbd path: {e}"),
            })?;
        let visit_key = (
            dest_subdir.to_string(),
            canonical.clone(),
            entry_basename.to_string(),
        );
        if !visited.insert(visit_key) {
            return Ok(());
        }
        let data = read_capped_tbd_file(&canonical)?;
        entries.push(TreeEntry {
            rel_path: format!("{dest_subdir}/{entry_basename}"),
            kind: TreeEntryKind::Regular {
                is_executable: false,
                data,
            },
        });
        Ok(())
    }

    fn capture_darwin_dylib(
        path: &Path,
        tbd_basename: &str,
        dest_subdir: &str,
        visited: &mut HashSet<(String, PathBuf, String)>,
        entries: &mut Vec<TreeEntry>,
        stub_cache: &mut ElfStubCache,
        stubify: &TapiStubifyFn,
    ) -> Result<(), ExternalSysrootError> {
        validate_single_filename(tbd_basename, "library entry").map_err(|e| {
            ExternalSysrootError::InvalidLibrary {
                path: path.display().to_string(),
                reason: e.to_string(),
            }
        })?;
        let canonical =
            fs::canonicalize(path).map_err(|e| ExternalSysrootError::InvalidLibrary {
                path: path.display().to_string(),
                reason: format!("failed to canonicalize .dylib path: {e}"),
            })?;
        let visit_key = (
            dest_subdir.to_string(),
            canonical.clone(),
            tbd_basename.to_string(),
        );
        if !visited.insert(visit_key) {
            return Ok(());
        }
        let meta = fs::metadata(&canonical).map_err(|e| ExternalSysrootError::InvalidLibrary {
            path: path.display().to_string(),
            reason: format!("failed to stat .dylib file: {e}"),
        })?;
        let data = stubify_or_get_tbd(&canonical, &meta, stub_cache, stubify)?;
        entries.push(TreeEntry {
            rel_path: format!("{dest_subdir}/{tbd_basename}"),
            kind: TreeEntryKind::Regular {
                is_executable: false,
                data,
            },
        });
        Ok(())
    }

    fn capture_darwin_static_archive(
        path: &Path,
        entry_basename: &str,
        dest_subdir: &str,
        static_budget: &mut StaticBudget,
        visited: &mut HashSet<(String, PathBuf, String)>,
        entries: &mut Vec<TreeEntry>,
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
                reason: format!("failed to canonicalize static archive path: {e}"),
            })?;
        let visit_key = (
            dest_subdir.to_string(),
            canonical.clone(),
            entry_basename.to_string(),
        );
        if !visited.insert(visit_key) {
            return Ok(());
        }
        let meta = fs::metadata(&canonical).map_err(|e| ExternalSysrootError::InvalidLibrary {
            path: path.display().to_string(),
            reason: format!("failed to stat static archive: {e}"),
        })?;
        let (head_buf, head_len) =
            read_magic_prefix(&canonical).map_err(|e| ExternalSysrootError::InvalidLibrary {
                path: path.display().to_string(),
                reason: format!("failed to read static archive header: {e}"),
            })?;
        let head = &head_buf[..head_len];
        if head.starts_with(b"!<thin>\n") {
            return Err(ExternalSysrootError::InvalidLibrary {
                path: path.display().to_string(),
                reason: "thin static archive is unsupported in virtual sysroot (would leak host paths)".to_string(),
            });
        }
        if !head.starts_with(b"!<arch>\n") {
            return Err(ExternalSysrootError::InvalidLibrary {
                path: path.display().to_string(),
                reason: "expected static archive (`!<arch>`)".to_string(),
            });
        }
        static_budget.reserve(&canonical, meta.len())?;
        let bytes = fs::read(&canonical).map_err(|e| ExternalSysrootError::InvalidLibrary {
            path: path.display().to_string(),
            reason: format!("failed to read static archive: {e}"),
        })?;
        validate_static_archive(&bytes, path).map_err(|e| ExternalSysrootError::InvalidLibrary {
            path: path.display().to_string(),
            reason: e.to_string(),
        })?;
        entries.push(TreeEntry {
            rel_path: format!("{dest_subdir}/{entry_basename}"),
            kind: TreeEntryKind::Regular {
                is_executable: false,
                data: bytes,
            },
        });
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn capture_darwin_verbatim_file(
        candidate: &Path,
        raw_name: &str,
        dest_subdir: &str,
        allow_external_dylibs: bool,
        static_budget: &mut StaticBudget,
        visited: &mut HashSet<(String, PathBuf, String)>,
        entries: &mut Vec<TreeEntry>,
        stub_cache: &mut ElfStubCache,
        stubify: &TapiStubifyFn,
    ) -> Result<(), ExternalSysrootError> {
        if raw_name.ends_with(".tbd") {
            if !allow_external_dylibs {
                return Err(ExternalSysrootError::DisallowedDylibForProcMacro {
                    name: raw_name.to_string(),
                });
            }
            return capture_darwin_tbd(candidate, raw_name, dest_subdir, visited, entries);
        }
        if let Some(tbd_name) = dylib_filename_to_tbd(raw_name) {
            if !allow_external_dylibs {
                return Err(ExternalSysrootError::DisallowedDylibForProcMacro {
                    name: raw_name.to_string(),
                });
            }
            return capture_darwin_dylib(
                candidate,
                &tbd_name,
                dest_subdir,
                visited,
                entries,
                stub_cache,
                stubify,
            );
        }
        let (head_buf, head_len) =
            read_magic_prefix(candidate).map_err(|e| ExternalSysrootError::InvalidLibrary {
                path: candidate.display().to_string(),
                reason: format!("failed to read library header: {e}"),
            })?;
        let head = &head_buf[..head_len];
        if head.starts_with(b"!<arch>\n") || head.starts_with(b"!<thin>\n") {
            return capture_darwin_static_archive(
                candidate,
                raw_name,
                dest_subdir,
                static_budget,
                visited,
                entries,
            );
        }
        Err(ExternalSysrootError::InvalidLibrary {
            path: candidate.display().to_string(),
            reason: "unsupported Darwin verbatim library format (expected .tbd, .dylib, or static archive)".to_string(),
        })
    }

    /// Builds a two-mount Darwin augmented sysroot (`sysroot/sdk` unchanged + updated
    /// `sysroot/metadata.json` + optional `sysroot/ext` containing `<idx>/<lib>.tbd`,
    /// `<idx>/<lib>.a`, and `frameworks/<idx>/<Name>.framework/...`).
    pub fn build_augmented_sysroot_darwin_with_stubifier(
        base: &BaseSysrootCacheData,
        req: &AugmentedSysrootRequest<'_>,
        stub_cache: &mut ElfStubCache,
        stubify: &TapiStubifyFn,
    ) -> Result<BaseSysrootBundle, ExternalSysrootError> {
        if base.bundle.metadata.flavor != SysrootFlavor::Darwin {
            return Err(ExternalSysrootError::Other(
                "Darwin augmented sysroot builder requires Darwin base sysroot".to_string(),
            ));
        }

        let mut deduped_libs: Vec<ExternalLibRequest> = Vec::new();
        let mut seen_requests: HashSet<ExternalLibRequest> = HashSet::new();
        for lib in req.libs {
            validate_single_filename(&lib.name, "external library").map_err(|e| {
                ExternalSysrootError::InvalidLibrary {
                    path: lib.name.clone(),
                    reason: e.to_string(),
                }
            })?;
            if seen_requests.insert(lib.clone()) {
                deduped_libs.push(lib.clone());
            }
        }

        let sdk_entry_paths: HashSet<&str> = base
            .entries
            .iter()
            .map(|e| e.rel_path.as_str())
            .collect();

        let mut static_budget = StaticBudget::new(req.max_external_static_bytes);
        let mut visited: HashSet<(String, PathBuf, String)> = HashSet::new();
        let mut ext_entries: Vec<TreeEntry> = Vec::new();
        let mut populated_ext_slots: BTreeSet<usize> = BTreeSet::new();
        let mut populated_fw_slots: BTreeSet<usize> = BTreeSet::new();

        for lib in deduped_libs {
            if lib.kind == ExternalLibKind::Framework {
                if !req.allow_external_dylibs {
                    return Err(ExternalSysrootError::DisallowedDylibForProcMacro {
                        name: lib.name,
                    });
                }
                let mut resolved_fw = false;
                for (fw_idx, fw_dir) in req.external_framework_search_dirs.iter().enumerate() {
                    let fw_sub = format!("frameworks/{fw_idx}/{}.framework", lib.name);
                    let tbd_name = format!("{}.tbd", lib.name);
                    let tbd_path = fw_dir.join(format!("{}.framework/{}.tbd", lib.name, lib.name));
                    if tbd_path.is_file() {
                        capture_darwin_tbd(
                            &tbd_path,
                            &tbd_name,
                            &fw_sub,
                            &mut visited,
                            &mut ext_entries,
                        )?;
                        populated_fw_slots.insert(fw_idx);
                        resolved_fw = true;
                        break;
                    }
                    let dylib_path = fw_dir.join(format!("{}.framework/{}", lib.name, lib.name));
                    if dylib_path.is_file() {
                        capture_darwin_dylib(
                            &dylib_path,
                            &tbd_name,
                            &fw_sub,
                            &mut visited,
                            &mut ext_entries,
                            stub_cache,
                            stubify,
                        )?;
                        populated_fw_slots.insert(fw_idx);
                        resolved_fw = true;
                        break;
                    }
                }
                if resolved_fw {
                    continue;
                }
                let sdk_flat = format!("System/Library/Frameworks/{}.framework/{}.tbd", lib.name, lib.name);
                let sdk_ver_a = format!(
                    "System/Library/Frameworks/{}.framework/Versions/A/{}.tbd",
                    lib.name, lib.name
                );
                if sdk_entry_paths.contains(sdk_flat.as_str())
                    || sdk_entry_paths.contains(sdk_ver_a.as_str())
                {
                    continue;
                }
                return Err(ExternalSysrootError::UnresolvedLibrary {
                    name: format!("framework:{}", lib.name),
                });
            }

            if is_satisfied_in_target_darwin(&lib, req.in_target_native_dirs, req.allow_external_dylibs)
            {
                continue;
            }

            let mut resolved_any = false;
            let mut saw_disallowed_dylib_for_hint = false;

            for (slot_idx, dir) in req.external_search_dirs.iter().enumerate() {
                let dest_subdir = slot_idx.to_string();
                match lib.kind {
                    ExternalLibKind::Framework => unreachable!("handled above"),
                    ExternalLibKind::Static => {
                        let fname = if lib.verbatim {
                            lib.name.clone()
                        } else {
                            format!("lib{}.a", lib.name)
                        };
                        let candidate = dir.join(&fname);
                        if candidate.is_file() {
                            capture_darwin_static_archive(
                                &candidate,
                                &fname,
                                &dest_subdir,
                                &mut static_budget,
                                &mut visited,
                                &mut ext_entries,
                            )?;
                            populated_ext_slots.insert(slot_idx);
                            resolved_any = true;
                            break;
                        }
                    }
                    ExternalLibKind::Dylib => {
                        if lib.verbatim {
                            let candidate = dir.join(&lib.name);
                            if candidate.is_file() {
                                capture_darwin_verbatim_file(
                                    &candidate,
                                    &lib.name,
                                    &dest_subdir,
                                    req.allow_external_dylibs,
                                    &mut static_budget,
                                    &mut visited,
                                    &mut ext_entries,
                                    stub_cache,
                                    stubify,
                                )?;
                                populated_ext_slots.insert(slot_idx);
                                resolved_any = true;
                                break;
                            }
                        } else {
                            let tbd_name = format!("lib{}.tbd", lib.name);
                            let dylib_name = format!("lib{}.dylib", lib.name);
                            let a_name = format!("lib{}.a", lib.name);
                            let tbd_path = dir.join(&tbd_name);
                            let dylib_path = dir.join(&dylib_name);
                            let a_path = dir.join(&a_name);
                            if tbd_path.is_file() {
                                if !req.allow_external_dylibs {
                                    return Err(ExternalSysrootError::DisallowedDylibForProcMacro {
                                        name: lib.name.clone(),
                                    });
                                }
                                capture_darwin_tbd(
                                    &tbd_path,
                                    &tbd_name,
                                    &dest_subdir,
                                    &mut visited,
                                    &mut ext_entries,
                                )?;
                                populated_ext_slots.insert(slot_idx);
                                resolved_any = true;
                                break;
                            } else if dylib_path.is_file() {
                                if !req.allow_external_dylibs {
                                    return Err(ExternalSysrootError::DisallowedDylibForProcMacro {
                                        name: lib.name.clone(),
                                    });
                                }
                                capture_darwin_dylib(
                                    &dylib_path,
                                    &tbd_name,
                                    &dest_subdir,
                                    &mut visited,
                                    &mut ext_entries,
                                    stub_cache,
                                    stubify,
                                )?;
                                populated_ext_slots.insert(slot_idx);
                                resolved_any = true;
                                break;
                            } else if a_path.is_file() {
                                capture_darwin_static_archive(
                                    &a_path,
                                    &a_name,
                                    &dest_subdir,
                                    &mut static_budget,
                                    &mut visited,
                                    &mut ext_entries,
                                )?;
                                populated_ext_slots.insert(slot_idx);
                                resolved_any = true;
                                break;
                            }
                        }
                    }
                    ExternalLibKind::AnyHint => {
                        if lib.verbatim {
                            let candidate = dir.join(&lib.name);
                            if candidate.is_file() {
                                capture_darwin_verbatim_file(
                                    &candidate,
                                    &lib.name,
                                    &dest_subdir,
                                    req.allow_external_dylibs,
                                    &mut static_budget,
                                    &mut visited,
                                    &mut ext_entries,
                                    stub_cache,
                                    stubify,
                                )?;
                                populated_ext_slots.insert(slot_idx);
                                resolved_any = true;
                                break;
                            }
                        } else if req.allow_external_dylibs {
                            let tbd_name = format!("lib{}.tbd", lib.name);
                            let dylib_name = format!("lib{}.dylib", lib.name);
                            let a_name = format!("lib{}.a", lib.name);
                            let tbd_path = dir.join(&tbd_name);
                            let dylib_path = dir.join(&dylib_name);
                            let a_path = dir.join(&a_name);
                            if tbd_path.is_file() {
                                capture_darwin_tbd(
                                    &tbd_path,
                                    &tbd_name,
                                    &dest_subdir,
                                    &mut visited,
                                    &mut ext_entries,
                                )?;
                                if a_path.is_file()
                                    && can_capture_sibling_static_within_budget(
                                        &a_path,
                                        &static_budget,
                                    )
                                {
                                    capture_darwin_static_archive(
                                        &a_path,
                                        &a_name,
                                        &dest_subdir,
                                        &mut static_budget,
                                        &mut visited,
                                        &mut ext_entries,
                                    )?;
                                }
                                populated_ext_slots.insert(slot_idx);
                                resolved_any = true;
                                break;
                            } else if dylib_path.is_file() {
                                capture_darwin_dylib(
                                    &dylib_path,
                                    &tbd_name,
                                    &dest_subdir,
                                    &mut visited,
                                    &mut ext_entries,
                                    stub_cache,
                                    stubify,
                                )?;
                                if a_path.is_file()
                                    && can_capture_sibling_static_within_budget(
                                        &a_path,
                                        &static_budget,
                                    )
                                {
                                    capture_darwin_static_archive(
                                        &a_path,
                                        &a_name,
                                        &dest_subdir,
                                        &mut static_budget,
                                        &mut visited,
                                        &mut ext_entries,
                                    )?;
                                }
                                populated_ext_slots.insert(slot_idx);
                                resolved_any = true;
                                break;
                            } else if a_path.is_file() {
                                capture_darwin_static_archive(
                                    &a_path,
                                    &a_name,
                                    &dest_subdir,
                                    &mut static_budget,
                                    &mut visited,
                                    &mut ext_entries,
                                )?;
                                populated_ext_slots.insert(slot_idx);
                                resolved_any = true;
                                break;
                            }
                        } else {
                            let tbd_path = dir.join(format!("lib{}.tbd", lib.name));
                            let dylib_path = dir.join(format!("lib{}.dylib", lib.name));
                            if tbd_path.is_file() || dylib_path.is_file() {
                                saw_disallowed_dylib_for_hint = true;
                            }
                            let a_name = format!("lib{}.a", lib.name);
                            let a_path = dir.join(&a_name);
                            if a_path.is_file() {
                                capture_darwin_static_archive(
                                    &a_path,
                                    &a_name,
                                    &dest_subdir,
                                    &mut static_budget,
                                    &mut visited,
                                    &mut ext_entries,
                                )?;
                                populated_ext_slots.insert(slot_idx);
                                resolved_any = true;
                                break;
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
                if req.allow_external_dylibs
                    && !lib.verbatim
                    && lib.kind != ExternalLibKind::Static
                {
                    let sdk_lib_rel = format!("usr/lib/lib{}.tbd", lib.name);
                    if sdk_entry_paths.contains(sdk_lib_rel.as_str()) {
                        continue;
                    }
                }
                return Err(ExternalSysrootError::UnresolvedLibrary { name: lib.name });
            }
        }

        let ext_dirs: Vec<String> = populated_ext_slots
            .into_iter()
            .map(|idx| format!("ext/{idx}"))
            .collect();
        if ext_dirs.len() > MAX_SYSROOT_EXT_DIRS {
            return Err(ExternalSysrootError::Other(format!(
                "augmented sysroot ext_dirs count {} exceeds max {MAX_SYSROOT_EXT_DIRS}",
                ext_dirs.len()
            )));
        }

        let framework_dirs: Vec<String> = populated_fw_slots
            .into_iter()
            .map(|idx| format!("ext/frameworks/{idx}"))
            .collect();
        if framework_dirs.len() > MAX_SYSROOT_FRAMEWORK_DIRS {
            return Err(ExternalSysrootError::Other(format!(
                "augmented sysroot framework_dirs count {} exceeds max {MAX_SYSROOT_FRAMEWORK_DIRS}",
                framework_dirs.len()
            )));
        }

        let (ext_digest, ext_bytes, ext_byte_len) = if ext_entries.is_empty() {
            (None, None, None)
        } else {
            let mut deduped = deduplicate_entries(ext_entries)
                .map_err(|e| ExternalSysrootError::Other(e.to_string()))?;
            let bytes = encode_tree_bundle(&mut deduped)
                .map_err(|e| ExternalSysrootError::Other(e.to_string()))?;
            let byte_len = bytes.len() as u64;
            let digest = blake3::hash(&bytes).to_hex().to_string();
            (Some(digest), Some(bytes), Some(byte_len))
        };

        let mut metadata = base.bundle.metadata.clone();
        if let Some(min_ver) = req.min_macos_version {
            validate_darwin_dotted_version(
                "min_macos_version",
                min_ver,
                MIN_DARWIN_DEPLOYMENT_MAJOR,
            )
            .map_err(|e| ExternalSysrootError::Other(e.to_string()))?;
            metadata.min_macos_version = Some(min_ver.to_string());
        }
        metadata.ext_dirs = ext_dirs;
        metadata.framework_dirs = framework_dirs;
        validate_sysroot_metadata(&metadata)
            .map_err(|e| ExternalSysrootError::Other(e.to_string()))?;

        let meta_bytes = serde_json::to_vec_pretty(&metadata)
            .map_err(|e| ExternalSysrootError::Other(format!("serialize metadata: {e}")))?;
        if meta_bytes.len() > MAX_SYSROOT_METADATA_BYTES {
            return Err(ExternalSysrootError::Other(format!(
                "serialized SysrootMetadata exceeds {MAX_SYSROOT_METADATA_BYTES} bytes"
            )));
        }
        let meta_digest = blake3::hash(&meta_bytes).to_hex().to_string();

        Ok(BaseSysrootBundle {
            digest: base.bundle.digest.clone(),
            bytes: base.bundle.bytes.clone(),
            byte_len: base.bundle.byte_len,
            metadata,
            metadata_digest: Some(meta_digest),
            metadata_bytes: Some(meta_bytes),
            ext_digest,
            ext_bytes,
            ext_byte_len,
            watched_files: None,
        })
    }

    /// Scans an in-target `-L native=<dir>` directory on macOS for `.dylib` (converted via
    /// `xcrun tapi stubify`) and `.tbd` files, returning `InTargetNativeEntry` items with `.tbd`
    /// filenames and relative symlinks for `native/<idx>/`.
    pub fn collect_in_target_native_dylib_entries_with_stubifier(
        dir: &Path,
        stub_cache: &mut ElfStubCache,
        stubify: &TapiStubifyFn,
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

        let mut raw_entries: Vec<(String, PathBuf)> = Vec::new();
        for entry_res in read_dir {
            let dir_entry = entry_res.with_context(|| {
                format!("failed reading directory entry in {}", dir.display())
            })?;
            let file_name_os = dir_entry.file_name();
            let Some(name) = file_name_os.to_str() else {
                let lossy = file_name_os.to_string_lossy();
                if is_darwin_dylib_filename(&lossy) || lossy.ends_with(".tbd") {
                    anyhow::bail!(
                        "in-target native library {:?} in {} has non-UTF-8 filename",
                        lossy,
                        dir.display()
                    );
                }
                continue;
            };
            raw_entries.push((name.to_string(), dir_entry.path()));
        }
        raw_entries.sort_by(|a, b| a.0.cmp(&b.0));

        let mut by_filename: BTreeMap<String, InTargetNativeEntry> = BTreeMap::new();

        // Pass 1: .tbd regular files always take precedence over same-stem .dylib entries.
        for (name, path) in &raw_entries {
            if !name.ends_with(".tbd") {
                continue;
            }
            let sym_meta = fs::symlink_metadata(path)
                .with_context(|| format!("failed to stat in-target entry {}", path.display()))?;
            if sym_meta.file_type().is_dir() {
                continue;
            }
            let meta = fs::metadata(path)
                .with_context(|| format!("failed to stat in-target .tbd {}", path.display()))?;
            if meta.is_dir() {
                continue;
            }
            anyhow::ensure!(
                meta.file_type().is_file(),
                "in-target native library {} is not a regular file",
                path.display()
            );
            validate_single_filename(name, "in-target .tbd")?;
            let bytes = read_capped_tbd_file(path).map_err(|e| anyhow::anyhow!("{e}"))?;
            let digest = blake3::hash(&bytes).to_hex().to_string();
            by_filename.insert(
                name.clone(),
                InTargetNativeEntry::StubBytes {
                    filename: name.clone(),
                    digest,
                    bytes,
                },
            );
        }

        // Pass 2: .dylib files and symlinks.
        for (name, path) in &raw_entries {
            if !is_darwin_dylib_filename(name) {
                continue;
            }
            let Some(tbd_name) = dylib_filename_to_tbd(name) else {
                continue;
            };
            if by_filename.contains_key(&tbd_name) {
                continue;
            }
            let sym_meta = fs::symlink_metadata(path)
                .with_context(|| format!("failed to stat in-target entry {}", path.display()))?;
            if sym_meta.file_type().is_dir() {
                continue;
            }
            validate_single_filename(&tbd_name, "in-target .tbd")?;

            if sym_meta.file_type().is_symlink() {
                let raw_target = fs::read_link(path).with_context(|| {
                    format!("failed to read symlink {}", path.display())
                })?;
                if !raw_target.is_absolute()
                    && let Some(raw_str) = raw_target.to_str()
                {
                    let mut norm_target = raw_str;
                    while let Some(rest) = norm_target.strip_prefix("./") {
                        norm_target = rest;
                    }
                    if !norm_target.contains('/')
                        && is_darwin_dylib_filename(norm_target)
                        && let Some(target_tbd) = dylib_filename_to_tbd(norm_target)
                    {
                        let target_meta = fs::metadata(path).with_context(|| {
                            format!("failed to stat symlink target {}", path.display())
                        })?;
                        if target_meta.is_dir() {
                            continue;
                        }
                        anyhow::ensure!(
                            target_meta.file_type().is_file(),
                            "in-target native library {} does not point to a regular file",
                            path.display()
                        );
                        validate_single_filename(&target_tbd, "in-target .tbd target")?;
                        by_filename.insert(
                            tbd_name.clone(),
                            InTargetNativeEntry::Symlink {
                                filename: tbd_name,
                                target: target_tbd,
                            },
                        );
                        continue;
                    }
                }
            }

            let meta = fs::metadata(path).with_context(|| {
                format!("failed to stat in-target .dylib {}", path.display())
            })?;
            if meta.is_dir() {
                continue;
            }
            anyhow::ensure!(
                meta.file_type().is_file(),
                "in-target native library {} is not a regular file",
                path.display()
            );
            let canonical = fs::canonicalize(path).with_context(|| {
                format!("failed to canonicalize in-target .dylib {}", path.display())
            })?;
            let canon_meta = fs::metadata(&canonical).with_context(|| {
                format!("failed to stat canonical .dylib {}", canonical.display())
            })?;
            let bytes = stubify_or_get_tbd(&canonical, &canon_meta, stub_cache, stubify)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            let digest = blake3::hash(&bytes).to_hex().to_string();
            by_filename.insert(
                tbd_name.clone(),
                InTargetNativeEntry::StubBytes {
                    filename: tbd_name,
                    digest,
                    bytes,
                },
            );
        }

        Ok(by_filename.into_values().collect())
    }

    #[cfg(target_os = "macos")]
    fn run_probe_stdout(program: &str, args: &[&str]) -> anyhow::Result<String> {
        let out = Command::new(program)
            .args(args)
            .env("LC_ALL", "C")
            .env("LANG", "C")
            .env_remove("SHARDC_AUTH_TOKEN")
            .stdin(Stdio::null())
            .output()
            .with_context(|| format!("failed to execute `{program} {}`", args.join(" ")))?;
        anyhow::ensure!(
            out.status.success(),
            "`{program} {}` failed with status {}",
            args.join(" "),
            out.status
        );
        let trimmed = String::from_utf8_lossy(&out.stdout).trim().to_string();
        anyhow::ensure!(
            !trimmed.is_empty(),
            "`{program} {}` produced empty stdout",
            args.join(" ")
        );
        Ok(trimmed)
    }

    #[cfg(target_os = "macos")]
    fn probe_rustc_default_deployment_target(target_triple: &str) -> Option<String> {
        let rustc_bin = std::env::var_os("RUSTC")
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| std::ffi::OsString::from("rustc"));
        let output = Command::new(&rustc_bin)
            .args(["--print", "deployment-target", "--target", target_triple])
            .stdin(Stdio::null())
            .env("LC_ALL", "C")
            .env("LANG", "C")
            .env_remove("SHARDC_AUTH_TOKEN")
            .env_remove("MACOSX_DEPLOYMENT_TARGET")
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let stdout = std::str::from_utf8(&output.stdout).ok()?;
        parse_rustc_deployment_target_output(stdout)
    }

    #[cfg(target_os = "macos")]
    pub(super) fn build_macos_host_base_sysroot_with_data(
        target_triple: &str,
    ) -> anyhow::Result<BaseSysrootCacheData> {
        anyhow::ensure!(
            target_triple == "aarch64-apple-darwin",
            "Darwin client virtual sysroot only supports aarch64-apple-darwin, got {target_triple:?}"
        );
        let sdk_path_str = run_probe_stdout("xcrun", &["--sdk", "macosx", "--show-sdk-path"])?;
        let sdk_dir = PathBuf::from(&sdk_path_str);

        let sdk_version = match fs::read(sdk_dir.join("SDKSettings.json")) {
            Ok(bytes) => match parse_sdk_settings_version(&bytes) {
                Ok(ver) => ver,
                Err(_) => run_probe_stdout("xcrun", &["--sdk", "macosx", "--show-sdk-version"])?,
            },
            Err(_) => run_probe_stdout("xcrun", &["--sdk", "macosx", "--show-sdk-version"])?,
        };

        let min_macos_version = probe_rustc_default_deployment_target(target_triple)
            .unwrap_or_else(|| default_min_macos_version_for_target(target_triple).to_string());

        build_darwin_base_sysroot_from_sdk_dir(
            &sdk_dir,
            &sdk_version,
            &min_macos_version,
            target_triple,
        )
    }
}

pub mod windows_msvc {
    use std::collections::{BTreeSet, HashMap, HashSet};
    use std::fs;
    use std::path::{Component, Path, PathBuf};

    use anyhow::Context;

    use super::{
        AugmentedSysrootRequest, BaseSysrootBundle, BaseSysrootCacheData, ExternalLibKind,
        ExternalLibRequest, ExternalSysrootError, MAX_SYSROOT_EXT_DIRS,
        MAX_SYSROOT_METADATA_BYTES, SYSROOT_METADATA_VERSION, StaticBudget, SysrootFlavor,
        SysrootMetadata, deduplicate_entries, file_starts_with_ar_magic, read_magic_prefix,
        validate_single_filename, validate_static_archive, validate_sysroot_metadata,
        validate_windows_dotted_version,
    };
    use crate::client::classify::lexical_normalize;
    use crate::tree_bundle::{
        MAX_TREE_BUNDLE_ENTRIES, MAX_TREE_BUNDLE_EXTRACT_BYTES, TreeEntry, TreeEntryKind,
        encode_tree_bundle,
    };

    /// Discovered local Visual Studio MSVC toolset and Windows 10/11 SDK directory layout.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct WindowsMsvcToolchainPaths {
        pub vc_tools_dir: PathBuf,
        pub msvc_version: String,
        pub msvc_lib_x64: PathBuf,
        pub msvc_bin_x64: PathBuf,
        pub msvc_include_dir: PathBuf,
        pub sdk_root: PathBuf,
        pub sdk_version: String,
        pub sdk_ucrt_lib_x64: PathBuf,
        pub sdk_um_lib_x64: PathBuf,
        pub sdk_include_dirs: Vec<PathBuf>,
    }

    /// Parses a 1-to-4 segment dotted numeric version string into `u64` segments for numeric
    /// comparison, returning `None` if validation fails or any segment overflows `u64`.
    pub fn parse_dotted_numeric_version(s: &str) -> Option<Vec<u64>> {
        if validate_windows_dotted_version("version", s).is_err() {
            return None;
        }
        s.split('.').map(|seg| seg.parse::<u64>().ok()).collect()
    }

    /// Finds a regular file (or symlink to a regular file) inside `dir` whose UTF-8 filename
    /// matches `target_name` ASCII case-insensitively, choosing the lexicographically first match.
    pub fn find_file_case_insensitive(dir: &Path, target_name: &str) -> Option<(String, PathBuf)> {
        let read_dir = fs::read_dir(dir).ok()?;
        let mut matches: Vec<(String, PathBuf)> = Vec::new();
        for entry_res in read_dir {
            let Ok(entry) = entry_res else {
                continue;
            };
            let file_name_os = entry.file_name();
            let Some(name) = file_name_os.to_str() else {
                continue;
            };
            if !name.eq_ignore_ascii_case(target_name) {
                continue;
            }
            let path = entry.path();
            if fs::metadata(&path).is_ok_and(|m| m.file_type().is_file()) {
                matches.push((name.to_string(), path));
            }
        }
        matches.sort_by(|a, b| a.0.cmp(&b.0));
        matches.into_iter().next()
    }

    /// Scans direct child directories of `vc_msvc_root` for the highest valid MSVC toolset
    /// version containing `lib/x64/msvcrt.lib` (case-insensitive).
    pub fn pick_highest_msvc_version_dir(vc_msvc_root: &Path) -> Option<(String, PathBuf)> {
        let read_dir = fs::read_dir(vc_msvc_root).ok()?;
        let mut best: Option<(Vec<u64>, String, PathBuf)> = None;
        for entry_res in read_dir {
            let Ok(entry) = entry_res else {
                continue;
            };
            let path = entry.path();
            if !fs::metadata(&path).is_ok_and(|m| m.file_type().is_dir()) {
                continue;
            }
            let file_name_os = entry.file_name();
            let Some(ver_str) = file_name_os.to_str() else {
                continue;
            };
            let Some(parsed) = parse_dotted_numeric_version(ver_str) else {
                continue;
            };
            let lib_x64 = path.join("lib").join("x64");
            if find_file_case_insensitive(&lib_x64, "msvcrt.lib").is_none() {
                continue;
            }
            let ver_owned = ver_str.to_string();
            let replace = match &best {
                None => true,
                Some((best_parsed, best_ver, _)) => {
                    (&parsed, &ver_owned) > (best_parsed, best_ver)
                }
            };
            if replace {
                best = Some((parsed, ver_owned, path));
            }
        }
        best.map(|(_, ver, dir)| (ver, dir))
    }

    /// Scans direct child directories of `<kits_root>/Lib` for the highest valid Windows SDK
    /// version containing both `ucrt/x64/ucrt.lib` and `um/x64/kernel32.lib`.
    pub fn pick_highest_winsdk_version_dir(
        kits_root: &Path,
    ) -> Option<(String, PathBuf, PathBuf)> {
        let lib_root = kits_root.join("Lib");
        let read_dir = fs::read_dir(lib_root).ok()?;
        let mut best: Option<(Vec<u64>, String, PathBuf, PathBuf)> = None;
        for entry_res in read_dir {
            let Ok(entry) = entry_res else {
                continue;
            };
            let path = entry.path();
            if !fs::metadata(&path).is_ok_and(|m| m.file_type().is_dir()) {
                continue;
            }
            let file_name_os = entry.file_name();
            let Some(ver_str) = file_name_os.to_str() else {
                continue;
            };
            let Some(parsed) = parse_dotted_numeric_version(ver_str) else {
                continue;
            };
            let ucrt_x64 = path.join("ucrt").join("x64");
            let um_x64 = path.join("um").join("x64");
            if find_file_case_insensitive(&ucrt_x64, "ucrt.lib").is_none()
                || find_file_case_insensitive(&um_x64, "kernel32.lib").is_none()
            {
                continue;
            }
            let ver_owned = ver_str.to_string();
            let replace = match &best {
                None => true,
                Some((best_parsed, best_ver, _, _)) => {
                    (&parsed, &ver_owned) > (best_parsed, best_ver)
                }
            };
            if replace {
                best = Some((parsed, ver_owned, ucrt_x64, um_x64));
            }
        }
        best.map(|(_, ver, ucrt, um)| (ver, ucrt, um))
    }

    fn normalize_path_key_ci(p: &Path) -> String {
        lexical_normalize(p)
            .to_string_lossy()
            .replace('\\', "/")
            .to_ascii_lowercase()
    }

    fn trim_version_hint(raw: &str) -> &str {
        raw.trim_matches(|c: char| c.is_whitespace() || c == '/' || c == '\\')
    }

    /// Resolves `(msvc_version, vc_tools_dir)` from `VCToolsInstallDir`/`VCToolsVersion`,
    /// `LIB` directories, and Visual Studio installation roots in priority order.
    pub fn discover_msvc_from_hints(
        vc_tools_install_dir: Option<&Path>,
        vc_tools_version: Option<&str>,
        lib_env_dirs: &[PathBuf],
        vs_install_roots: &[PathBuf],
    ) -> anyhow::Result<(String, PathBuf)> {
        if let Some(raw_dir) = vc_tools_install_dir {
            let dir = lexical_normalize(raw_dir);
            if find_file_case_insensitive(&dir.join("lib").join("x64"), "msvcrt.lib").is_some() {
                let ver_from_env = vc_tools_version
                    .map(trim_version_hint)
                    .filter(|v| parse_dotted_numeric_version(v).is_some())
                    .map(str::to_string);
                let ver_from_dir = dir
                    .file_name()
                    .and_then(|n| n.to_str())
                    .filter(|v| parse_dotted_numeric_version(v).is_some())
                    .map(str::to_string);
                if let Some(ver) = ver_from_env.or(ver_from_dir) {
                    return Ok((ver, dir));
                }
            }
        }

        for raw_dir in lib_env_dirs {
            let dir = lexical_normalize(raw_dir);
            if find_file_case_insensitive(&dir, "msvcrt.lib").is_none() {
                continue;
            }
            let comps: Vec<Component<'_>> = dir.components().collect();
            let n = comps.len();
            if n >= 4
                && let (
                    Component::Normal(msvc_os),
                    Component::Normal(ver_os),
                    Component::Normal(lib_os),
                    Component::Normal(arch_os),
                ) = (comps[n - 4], comps[n - 3], comps[n - 2], comps[n - 1])
                && msvc_os.to_str().is_some_and(|s| s.eq_ignore_ascii_case("msvc"))
                && lib_os.to_str().is_some_and(|s| s.eq_ignore_ascii_case("lib"))
                && arch_os.to_str().is_some_and(|s| s.eq_ignore_ascii_case("x64"))
                && let Some(ver) = ver_os
                    .to_str()
                    .filter(|v| parse_dotted_numeric_version(v).is_some())
            {
                let vc_tools_dir: PathBuf = comps[..n - 2].iter().collect();
                if !vc_tools_dir.as_os_str().is_empty() {
                    return Ok((ver.to_string(), vc_tools_dir));
                }
            }
        }

        let mut best: Option<(Vec<u64>, String, PathBuf)> = None;
        for root in vs_install_roots {
            let norm_root = lexical_normalize(root);
            for candidate_msvc_root in [norm_root.join("VC").join("Tools").join("MSVC"), norm_root]
            {
                if let Some((ver, vc_tools_dir)) =
                    pick_highest_msvc_version_dir(&candidate_msvc_root)
                    && let Some(parsed) = parse_dotted_numeric_version(&ver)
                {
                    let replace = match &best {
                        None => true,
                        Some((best_parsed, best_ver, _)) => {
                            (&parsed, &ver) > (best_parsed, best_ver)
                        }
                    };
                    if replace {
                        best = Some((parsed, ver, vc_tools_dir));
                    }
                }
            }
        }
        if let Some((_, ver, vc_tools_dir)) = best {
            return Ok((ver, vc_tools_dir));
        }

        anyhow::bail!(
            "unable to locate MSVC x64 Build Tools (VC\\Tools\\MSVC\\<ver>\\lib\\x64\\msvcrt.lib); \
             checked VCToolsInstallDir, LIB, and Visual Studio installation roots"
        )
    }

    /// Resolves `(sdk_version, sdk_root, ucrt_lib_x64, um_lib_x64)` from
    /// `WindowsSdkDir`/`WindowsSDKVersion`, `LIB` directories, and Windows Kits roots.
    pub fn discover_winsdk_from_hints(
        windows_sdk_dir: Option<&Path>,
        windows_sdk_version: Option<&str>,
        lib_env_dirs: &[PathBuf],
        candidate_kits_roots: &[PathBuf],
    ) -> anyhow::Result<(String, PathBuf, PathBuf, PathBuf)> {
        if let Some(raw_root) = windows_sdk_dir {
            let root = lexical_normalize(raw_root);
            if let Some(ver) = windows_sdk_version
                .map(trim_version_hint)
                .filter(|v| parse_dotted_numeric_version(v).is_some())
            {
                let ucrt = root.join("Lib").join(ver).join("ucrt").join("x64");
                let um = root.join("Lib").join(ver).join("um").join("x64");
                if find_file_case_insensitive(&ucrt, "ucrt.lib").is_some()
                    && find_file_case_insensitive(&um, "kernel32.lib").is_some()
                {
                    return Ok((ver.to_string(), root, ucrt, um));
                }
            }
            if let Some((ver, ucrt, um)) = pick_highest_winsdk_version_dir(&root) {
                return Ok((ver, root, ucrt, um));
            }
        }

        struct PartialSdkPair {
            sdk_root: PathBuf,
            ucrt: Option<PathBuf>,
            um: Option<PathBuf>,
        }
        let mut partial_pairs: HashMap<(String, String), PartialSdkPair> = HashMap::new();
        for raw_dir in lib_env_dirs {
            let dir = lexical_normalize(raw_dir);
            let comps: Vec<Component<'_>> = dir.components().collect();
            let n = comps.len();
            if n < 5 {
                continue;
            }
            let (
                Component::Normal(lib_os),
                Component::Normal(ver_os),
                Component::Normal(sub_os),
                Component::Normal(arch_os),
            ) = (comps[n - 4], comps[n - 3], comps[n - 2], comps[n - 1])
            else {
                continue;
            };
            if !lib_os.to_str().is_some_and(|s| s.eq_ignore_ascii_case("lib"))
                || !arch_os.to_str().is_some_and(|s| s.eq_ignore_ascii_case("x64"))
            {
                continue;
            }
            let Some(ver) = ver_os
                .to_str()
                .filter(|v| parse_dotted_numeric_version(v).is_some())
            else {
                continue;
            };
            let Some(sub) = sub_os.to_str() else {
                continue;
            };
            let sdk_root: PathBuf = comps[..n - 4].iter().collect();
            if sdk_root.as_os_str().is_empty() {
                continue;
            }

            let is_ucrt = sub.eq_ignore_ascii_case("ucrt")
                && find_file_case_insensitive(&dir, "ucrt.lib").is_some();
            let is_um = sub.eq_ignore_ascii_case("um")
                && find_file_case_insensitive(&dir, "kernel32.lib").is_some();
            if !is_ucrt && !is_um {
                continue;
            }

            let ver_owned = ver.to_string();
            let key = (normalize_path_key_ci(&sdk_root), ver_owned.clone());
            let entry = partial_pairs.entry(key).or_insert_with(|| PartialSdkPair {
                sdk_root,
                ucrt: None,
                um: None,
            });
            if is_ucrt && entry.ucrt.is_none() {
                entry.ucrt = Some(dir);
            } else if is_um && entry.um.is_none() {
                entry.um = Some(dir);
            }
            if let (Some(ucrt), Some(um)) = (&entry.ucrt, &entry.um) {
                return Ok((
                    ver_owned,
                    entry.sdk_root.clone(),
                    ucrt.clone(),
                    um.clone(),
                ));
            }
        }

        let mut best: Option<(Vec<u64>, String, PathBuf, PathBuf, PathBuf)> = None;
        for root in candidate_kits_roots {
            let norm_root = lexical_normalize(root);
            if let Some((ver, ucrt, um)) = pick_highest_winsdk_version_dir(&norm_root)
                && let Some(parsed) = parse_dotted_numeric_version(&ver)
            {
                let replace = match &best {
                    None => true,
                    Some((best_parsed, best_ver, _, _, _)) => {
                        (&parsed, &ver) > (best_parsed, best_ver)
                    }
                };
                if replace {
                    best = Some((parsed, ver, norm_root, ucrt, um));
                }
            }
        }
        if let Some((_, ver, sdk_root, ucrt, um)) = best {
            return Ok((ver, sdk_root, ucrt, um));
        }

        anyhow::bail!(
            "unable to locate Windows 10/11 SDK (Lib\\<ver>\\{{ucrt,um}}\\x64 with ucrt.lib and kernel32.lib); \
             checked WindowsSdkDir, LIB, and Windows Kits roots"
        )
    }

    /// Assembles full `WindowsMsvcToolchainPaths` including `bin/Hostx64/x64` and include paths.
    pub fn assemble_windows_msvc_toolchain_paths(
        msvc_version: String,
        vc_tools_dir: PathBuf,
        sdk_version: String,
        sdk_root: PathBuf,
        sdk_ucrt_lib_x64: PathBuf,
        sdk_um_lib_x64: PathBuf,
    ) -> WindowsMsvcToolchainPaths {
        let msvc_lib_x64 = vc_tools_dir.join("lib").join("x64");
        let msvc_bin_x64 = vc_tools_dir.join("bin").join("Hostx64").join("x64");
        let msvc_include_dir = vc_tools_dir.join("include");
        let sdk_include_base = sdk_root.join("Include").join(&sdk_version);
        let sdk_include_dirs = ["ucrt", "shared", "um", "winrt", "cppwinrt"]
            .into_iter()
            .map(|sub| sdk_include_base.join(sub))
            .filter(|dir| dir.is_dir())
            .collect();
        WindowsMsvcToolchainPaths {
            vc_tools_dir,
            msvc_version,
            msvc_lib_x64,
            msvc_bin_x64,
            msvc_include_dir,
            sdk_root,
            sdk_version,
            sdk_ucrt_lib_x64,
            sdk_um_lib_x64,
            sdk_include_dirs,
        }
    }

    /// Returns `true` iff `filename` in `VC/Tools/MSVC/<ver>/lib/x64` should be included in the
    /// sliced Windows MSVC base sysroot bundle (excluding sanitizers, static C++ stdlib, debug CRTs,
    /// CLR, PGO, and AMP bloat).
    pub fn should_include_msvc_sdk_lib(filename: &str) -> bool {
        let lower = filename.to_ascii_lowercase();
        if lower.len() <= 4 || !lower.ends_with(".lib") {
            return false;
        }
        let s = &lower[..lower.len() - 4];
        !(lower.starts_with("clang_rt.")
            || s.starts_with("libcpmt")
            || s.starts_with("libconcrt")
            || s.starts_with("msvcmrt")
            || s.starts_with("vccorlib")
            || s.starts_with("vcamp")
            || s.starts_with("vcasan")
            || s.starts_with("libvcasan")
            || s.starts_with("ptrustm")
            || s.starts_with("sancov")
            || s.starts_with("libsancov")
            || s.starts_with("pgort")
            || s.starts_with("pgobootrun")
            || s == "stl_asan"
            || matches!(
                s,
                "msvcrtd"
                    | "msvcprtd"
                    | "vcruntimed"
                    | "libvcruntimed"
                    | "libcmtd"
                    | "concrtd"
                    | "comsuppd"
                    | "comsuppwd"
                    | "libompd"
                    | "vcompd"
            ))
    }

    /// Returns `true` iff `filename` in `Lib/<ver>/ucrt/x64` should be included in the sliced
    /// Windows MSVC base sysroot bundle (excluding static/debug UCRT archives).
    pub fn should_include_ucrt_sdk_lib(filename: &str) -> bool {
        let lower = filename.to_ascii_lowercase();
        if lower.len() <= 4 || !lower.ends_with(".lib") {
            return false;
        }
        let s = &lower[..lower.len() - 4];
        !(s == "libucrt" || s == "libucrtd" || s == "ucrtd" || s.starts_with("ucrtd."))
    }

    /// Returns `true` iff `filename` in `Lib/<ver>/um/x64` should be included in the sliced
    /// Windows MSVC base sysroot bundle (excluding giant NT stress-test libraries).
    pub fn should_include_um_sdk_lib(filename: &str) -> bool {
        let lower = filename.to_ascii_lowercase();
        if lower.len() <= 4 || !lower.ends_with(".lib") {
            return false;
        }
        let s = &lower[..lower.len() - 4];
        !(s == "ntstc_msvcrt" || s == "ntstc_libcmt")
    }

    fn collect_windows_lib_dir(
        dir: &Path,
        bundle_prefix: &str,
        required_file_ci: &str,
        predicate: fn(&str) -> bool,
        total_bytes: &mut u64,
        entries: &mut Vec<TreeEntry>,
    ) -> anyhow::Result<()> {
        let read_dir = fs::read_dir(dir).with_context(|| {
            format!("failed to read Windows SDK library directory {}", dir.display())
        })?;
        let mut candidates: Vec<(String, PathBuf, u64)> = Vec::new();
        for entry_res in read_dir {
            let entry = entry_res.with_context(|| {
                format!("failed reading directory entry in {}", dir.display())
            })?;
            let file_name_os = entry.file_name();
            let Some(name) = file_name_os.to_str() else {
                continue;
            };
            let path = entry.path();
            let Ok(meta) = fs::metadata(&path) else {
                continue;
            };
            if !meta.file_type().is_file() || !predicate(name) {
                continue;
            }
            validate_single_filename(name, "Windows SDK library")?;
            candidates.push((name.to_string(), path, meta.len()));
        }

        candidates.sort_by(|a, b| a.0.cmp(&b.0));

        let mut seen_lower: HashSet<String> = HashSet::with_capacity(candidates.len());
        let mut selected: Vec<(String, PathBuf, u64)> = Vec::with_capacity(candidates.len());
        for (name, path, len) in candidates {
            if seen_lower.insert(name.to_ascii_lowercase()) {
                selected.push((name, path, len));
            }
        }

        anyhow::ensure!(
            seen_lower.contains(&required_file_ci.to_ascii_lowercase()),
            "Windows SDK directory {} is missing required library {}",
            dir.display(),
            required_file_ci
        );

        for (name, path, file_len) in selected {
            anyhow::ensure!(
                entries.len() < MAX_TREE_BUNDLE_ENTRIES as usize,
                "Windows MSVC base sysroot entry count exceeds max {MAX_TREE_BUNDLE_ENTRIES}"
            );
            let planned_total = total_bytes.checked_add(file_len).ok_or_else(|| {
                anyhow::anyhow!(
                    "Windows MSVC base sysroot total bytes overflows u64 at {}",
                    path.display()
                )
            })?;
            anyhow::ensure!(
                planned_total <= MAX_TREE_BUNDLE_EXTRACT_BYTES,
                "Windows MSVC base sysroot exceeds {} byte extract cap ({} bytes before reading {})",
                MAX_TREE_BUNDLE_EXTRACT_BYTES,
                planned_total,
                path.display()
            );

            let data = fs::read(&path).with_context(|| {
                format!("failed to read Windows SDK library {}", path.display())
            })?;
            let actual_total = total_bytes
                .checked_add(data.len() as u64)
                .ok_or_else(|| anyhow::anyhow!("Windows MSVC base sysroot total bytes overflow"))?;
            anyhow::ensure!(
                actual_total <= MAX_TREE_BUNDLE_EXTRACT_BYTES,
                "Windows MSVC base sysroot exceeds {} byte extract cap ({} bytes)",
                MAX_TREE_BUNDLE_EXTRACT_BYTES,
                actual_total
            );
            *total_bytes = actual_total;

            validate_static_archive(&data, &path)?;
            entries.push(TreeEntry {
                rel_path: format!("{bundle_prefix}/{name}"),
                kind: TreeEntryKind::Regular {
                    is_executable: false,
                    data,
                },
            });
        }

        Ok(())
    }

    /// Bundles a deterministic, `< 256 MiB` sliced `sysroot/sdk` + `sysroot/metadata.json` from
    /// discovered local MSVC + Windows SDK directories.
    pub fn build_windows_msvc_base_sysroot_from_dirs(
        paths: &WindowsMsvcToolchainPaths,
        target_triple: &str,
    ) -> anyhow::Result<BaseSysrootCacheData> {
        anyhow::ensure!(
            target_triple == "x86_64-pc-windows-msvc",
            "Windows MSVC base sysroot only supports x86_64-pc-windows-msvc, got {target_triple:?}"
        );
        validate_windows_dotted_version("msvc_version", &paths.msvc_version)?;
        validate_windows_dotted_version("sdk_version", &paths.sdk_version)?;

        let mut total_bytes: u64 = 0;
        let mut entries: Vec<TreeEntry> = Vec::new();
        collect_windows_lib_dir(
            &paths.msvc_lib_x64,
            "msvc/lib/x64",
            "msvcrt.lib",
            should_include_msvc_sdk_lib,
            &mut total_bytes,
            &mut entries,
        )?;
        collect_windows_lib_dir(
            &paths.sdk_ucrt_lib_x64,
            "ucrt/x64",
            "ucrt.lib",
            should_include_ucrt_sdk_lib,
            &mut total_bytes,
            &mut entries,
        )?;
        collect_windows_lib_dir(
            &paths.sdk_um_lib_x64,
            "um/x64",
            "kernel32.lib",
            should_include_um_sdk_lib,
            &mut total_bytes,
            &mut entries,
        )?;

        let mut deduped = deduplicate_entries(entries)?;
        anyhow::ensure!(
            deduped.len() <= MAX_TREE_BUNDLE_ENTRIES as usize,
            "Windows MSVC base sysroot entry count {} exceeds max {MAX_TREE_BUNDLE_ENTRIES}",
            deduped.len()
        );

        let sdk_bytes = encode_tree_bundle(&mut deduped)?;
        let byte_len = sdk_bytes.len() as u64;
        anyhow::ensure!(
            byte_len <= MAX_TREE_BUNDLE_EXTRACT_BYTES,
            "encoded Windows MSVC base sysroot ({byte_len} bytes) exceeds max {MAX_TREE_BUNDLE_EXTRACT_BYTES}"
        );
        let sdk_digest = blake3::hash(&sdk_bytes).to_hex().to_string();

        let metadata = SysrootMetadata {
            version: SYSROOT_METADATA_VERSION,
            flavor: SysrootFlavor::WindowsMsvc,
            target_triple: target_triple.to_string(),
            client_glibc: None,
            pt_interp: None,
            has_pie_crt: false,
            has_non_pie_crt: false,
            sdk_version: Some(paths.sdk_version.clone()),
            min_macos_version: None,
            arch: Some("x64".to_string()),
            ext_dirs: Vec::new(),
            framework_dirs: Vec::new(),
            msvc_version: Some(paths.msvc_version.clone()),
            sdk_lib_dirs: vec![
                "sdk/msvc/lib/x64".to_string(),
                "sdk/ucrt/x64".to_string(),
                "sdk/um/x64".to_string(),
            ],
        };
        validate_sysroot_metadata(&metadata)?;
        let meta_bytes = serde_json::to_vec_pretty(&metadata)
            .context("failed to serialize WindowsMsvc SysrootMetadata")?;
        anyhow::ensure!(
            meta_bytes.len() <= MAX_SYSROOT_METADATA_BYTES,
            "serialized WindowsMsvc SysrootMetadata exceeds {MAX_SYSROOT_METADATA_BYTES} bytes"
        );
        let meta_digest = blake3::hash(&meta_bytes).to_hex().to_string();

        Ok(BaseSysrootCacheData {
            bundle: BaseSysrootBundle {
                digest: sdk_digest,
                bytes: sdk_bytes,
                byte_len,
                metadata,
                metadata_digest: Some(meta_digest),
                metadata_bytes: Some(meta_bytes),
                ext_digest: None,
                ext_bytes: None,
                ext_byte_len: None,
                watched_files: None,
            },
            entries: deduped,
            cc_lib_dirs: vec![
                paths.msvc_lib_x64.clone(),
                paths.sdk_ucrt_lib_x64.clone(),
                paths.sdk_um_lib_x64.clone(),
            ],
        })
    }

    fn capture_windows_msvc_lib(
        path: &Path,
        exact_name: &str,
        primary_lld_name: Option<&str>,
        dest_subdir: &str,
        static_budget: &mut StaticBudget,
        visited: &mut HashSet<(String, PathBuf, String)>,
        entries: &mut Vec<TreeEntry>,
    ) -> Result<(), ExternalSysrootError> {
        validate_single_filename(exact_name, "library entry").map_err(|e| {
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
            exact_name.to_ascii_lowercase(),
        );
        if visited.insert(visit_key) {
            let meta = fs::metadata(&canonical).map_err(|e| {
                ExternalSysrootError::InvalidLibrary {
                    path: path.display().to_string(),
                    reason: format!("failed to stat library: {e}"),
                }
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
            if !head.starts_with(b"!<arch>\n") {
                return Err(ExternalSysrootError::InvalidLibrary {
                    path: path.display().to_string(),
                    reason: "expected standard COFF/static archive (`!<arch>`)".to_string(),
                });
            }
            static_budget.reserve(&canonical, meta.len())?;
            let data = fs::read(&canonical).map_err(|e| ExternalSysrootError::InvalidLibrary {
                path: path.display().to_string(),
                reason: format!("failed to read library: {e}"),
            })?;
            validate_static_archive(&data, path).map_err(|e| {
                ExternalSysrootError::InvalidLibrary {
                    path: path.display().to_string(),
                    reason: e.to_string(),
                }
            })?;
            entries.push(TreeEntry {
                rel_path: format!("{dest_subdir}/{exact_name}"),
                kind: TreeEntryKind::Regular {
                    is_executable: false,
                    data,
                },
            });
        }

        if let Some(primary) = primary_lld_name
            && !exact_name.eq_ignore_ascii_case(primary)
        {
            validate_single_filename(primary, "library symlink").map_err(|e| {
                ExternalSysrootError::InvalidLibrary {
                    path: path.display().to_string(),
                    reason: e.to_string(),
                }
            })?;
            entries.push(TreeEntry {
                rel_path: format!("{dest_subdir}/{primary}"),
                kind: TreeEntryKind::Symlink {
                    target: exact_name.to_string(),
                },
            });
        }

        Ok(())
    }

    /// Builds an augmented Windows MSVC sysroot (`sysroot/sdk` unchanged + updated
    /// `sysroot/metadata.json` + optional `sysroot/ext`).
    pub fn build_augmented_sysroot_windows_msvc(
        base: &BaseSysrootCacheData,
        req: &AugmentedSysrootRequest<'_>,
    ) -> Result<BaseSysrootBundle, ExternalSysrootError> {
        if base.bundle.metadata.flavor != SysrootFlavor::WindowsMsvc {
            return Err(ExternalSysrootError::Other(
                "Windows MSVC augmented sysroot builder requires WindowsMsvc base sysroot"
                    .to_string(),
            ));
        }

        let mut deduped_libs: Vec<ExternalLibRequest> = Vec::new();
        let mut seen_requests: HashSet<ExternalLibRequest> = HashSet::new();
        for lib in req.libs {
            validate_single_filename(&lib.name, "external library").map_err(|e| {
                ExternalSysrootError::InvalidLibrary {
                    path: lib.name.clone(),
                    reason: e.to_string(),
                }
            })?;
            if lib.kind == ExternalLibKind::Framework {
                return Err(ExternalSysrootError::InvalidLibrary {
                    path: lib.name.clone(),
                    reason: "frameworks are only supported on Darwin sysroots".to_string(),
                });
            }
            if !req.allow_external_dylibs && lib.kind == ExternalLibKind::Dylib {
                return Err(ExternalSysrootError::DisallowedDylibForProcMacro {
                    name: lib.name.clone(),
                });
            }
            if seen_requests.insert(lib.clone()) {
                deduped_libs.push(lib.clone());
            }
        }

        let sdk_basenames_lower: HashSet<String> = base
            .entries
            .iter()
            .map(|e| {
                e.rel_path
                    .rsplit('/')
                    .next()
                    .unwrap_or(&e.rel_path)
                    .to_ascii_lowercase()
            })
            .collect();
        let base_cc_dir_keys: HashSet<String> = base
            .cc_lib_dirs
            .iter()
            .map(|d| normalize_path_key_ci(d))
            .collect();

        let mut static_budget = StaticBudget::new(req.max_external_static_bytes);
        let mut visited: HashSet<(String, PathBuf, String)> = HashSet::new();
        let mut ext_entries: Vec<TreeEntry> = Vec::new();
        let mut populated_ext_slots: BTreeSet<usize> = BTreeSet::new();

        for lib in deduped_libs {
            let (candidates, primary_lld_name): (Vec<String>, Option<String>) = if lib.verbatim
                || (lib.name.len() > 4
                    && lib.name.as_bytes()[lib.name.len() - 4..].eq_ignore_ascii_case(b".lib"))
            {
                (vec![lib.name.clone()], None)
            } else if lib.kind == ExternalLibKind::Static {
                let primary = format!("{}.lib", lib.name);
                (vec![primary.clone(), format!("lib{}.a", lib.name)], Some(primary))
            } else {
                let primary = format!("{}.lib", lib.name);
                (
                    vec![
                        primary.clone(),
                        format!("{}.dll.lib", lib.name),
                        format!("lib{}.a", lib.name),
                    ],
                    Some(primary),
                )
            };

            let mut satisfied_in_target = false;
            'in_target: for dir in req.in_target_native_dirs {
                for cand in &candidates {
                    if let Some((_, found_path)) = find_file_case_insensitive(dir, cand)
                        && file_starts_with_ar_magic(&found_path)
                    {
                        satisfied_in_target = true;
                        break 'in_target;
                    }
                }
            }
            if satisfied_in_target {
                continue;
            }

            let mut resolved = false;
            'ext_search: for (slot_idx, dir) in req.external_search_dirs.iter().enumerate() {
                u32::try_from(slot_idx).map_err(|_| {
                    ExternalSysrootError::Other(format!(
                        "external search dir index {slot_idx} exceeds u32"
                    ))
                })?;
                let dir_key = normalize_path_key_ci(dir);
                for cand in &candidates {
                    if let Some((exact_name, found_path)) = find_file_case_insensitive(dir, cand) {
                        if base_cc_dir_keys.contains(&dir_key)
                            && sdk_basenames_lower.contains(&exact_name.to_ascii_lowercase())
                            && primary_lld_name
                                .as_deref()
                                .is_none_or(|p| exact_name.eq_ignore_ascii_case(p))
                        {
                            resolved = true;
                            break 'ext_search;
                        }
                        let dest_subdir = slot_idx.to_string();
                        capture_windows_msvc_lib(
                            &found_path,
                            &exact_name,
                            primary_lld_name.as_deref(),
                            &dest_subdir,
                            &mut static_budget,
                            &mut visited,
                            &mut ext_entries,
                        )?;
                        populated_ext_slots.insert(slot_idx);
                        resolved = true;
                        break 'ext_search;
                    }
                }
            }

            if !resolved {
                let sdk_lookup_lower = primary_lld_name
                    .as_deref()
                    .unwrap_or(&lib.name)
                    .to_ascii_lowercase();
                if sdk_basenames_lower.contains(&sdk_lookup_lower) {
                    continue;
                }

                'cc_fallback: for (cc_idx, dir) in base.cc_lib_dirs.iter().enumerate() {
                    let fallback_slot = req
                        .external_search_dirs
                        .len()
                        .checked_add(cc_idx)
                        .and_then(|v| u32::try_from(v).ok())
                        .ok_or_else(|| {
                            ExternalSysrootError::Other(
                                "fallback sysroot ext slot index exceeds u32".to_string(),
                            )
                        })? as usize;
                    for cand in &candidates {
                        if let Some((exact_name, found_path)) =
                            find_file_case_insensitive(dir, cand)
                        {
                            let dest_subdir = fallback_slot.to_string();
                            capture_windows_msvc_lib(
                                &found_path,
                                &exact_name,
                                primary_lld_name.as_deref(),
                                &dest_subdir,
                                &mut static_budget,
                                &mut visited,
                                &mut ext_entries,
                            )?;
                            populated_ext_slots.insert(fallback_slot);
                            resolved = true;
                            break 'cc_fallback;
                        }
                    }
                }

                if !resolved {
                    return Err(ExternalSysrootError::UnresolvedLibrary { name: lib.name });
                }
            }
        }

        let ext_dirs: Vec<String> = populated_ext_slots
            .into_iter()
            .map(|idx| format!("ext/{idx}"))
            .collect();
        if ext_dirs.len() > MAX_SYSROOT_EXT_DIRS {
            return Err(ExternalSysrootError::Other(format!(
                "augmented sysroot ext_dirs count {} exceeds max {MAX_SYSROOT_EXT_DIRS}",
                ext_dirs.len()
            )));
        }

        let (ext_digest, ext_bytes, ext_byte_len) = if ext_entries.is_empty() {
            (None, None, None)
        } else {
            let mut deduped = deduplicate_entries(ext_entries)
                .map_err(|e| ExternalSysrootError::Other(e.to_string()))?;
            let bytes = encode_tree_bundle(&mut deduped)
                .map_err(|e| ExternalSysrootError::Other(e.to_string()))?;
            let byte_len = bytes.len() as u64;
            if byte_len > MAX_TREE_BUNDLE_EXTRACT_BYTES {
                return Err(ExternalSysrootError::Other(format!(
                    "encoded Windows MSVC ext bundle ({byte_len} bytes) exceeds max {MAX_TREE_BUNDLE_EXTRACT_BYTES}"
                )));
            }
            let digest = blake3::hash(&bytes).to_hex().to_string();
            (Some(digest), Some(bytes), Some(byte_len))
        };

        let mut metadata = base.bundle.metadata.clone();
        metadata.ext_dirs = ext_dirs;
        validate_sysroot_metadata(&metadata)
            .map_err(|e| ExternalSysrootError::Other(e.to_string()))?;

        let meta_bytes = serde_json::to_vec_pretty(&metadata)
            .map_err(|e| ExternalSysrootError::Other(format!("serialize metadata: {e}")))?;
        if meta_bytes.len() > MAX_SYSROOT_METADATA_BYTES {
            return Err(ExternalSysrootError::Other(format!(
                "serialized SysrootMetadata exceeds {MAX_SYSROOT_METADATA_BYTES} bytes"
            )));
        }
        let meta_digest = blake3::hash(&meta_bytes).to_hex().to_string();

        Ok(BaseSysrootBundle {
            digest: base.bundle.digest.clone(),
            bytes: base.bundle.bytes.clone(),
            byte_len: base.bundle.byte_len,
            metadata,
            metadata_digest: Some(meta_digest),
            metadata_bytes: Some(meta_bytes),
            ext_digest,
            ext_bytes,
            ext_byte_len,
            watched_files: None,
        })
    }

    #[cfg(target_os = "windows")]
    fn non_empty_env_path(name: &str) -> Option<PathBuf> {
        let val = std::env::var_os(name)?;
        if val.to_string_lossy().trim().is_empty() {
            None
        } else {
            Some(PathBuf::from(val))
        }
    }

    #[cfg(target_os = "windows")]
    fn non_empty_env_str(name: &str) -> Option<String> {
        let val = std::env::var(name).ok()?;
        let trimmed = val.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    }

    #[cfg(target_os = "windows")]
    fn run_vswhere_install_paths() -> Vec<PathBuf> {
        use std::io::Read;
        use std::os::windows::process::CommandExt;
        use std::process::{Command, Stdio};
        use std::time::{Duration, Instant};
        use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

        const MAX_VSWHERE_STDOUT_BYTES: usize = 64 * 1024;

        let vswhere_exe = ["ProgramFiles(x86)", "ProgramFiles"]
            .into_iter()
            .filter_map(non_empty_env_path)
            .map(|pf| {
                pf.join("Microsoft Visual Studio")
                    .join("Installer")
                    .join("vswhere.exe")
            })
            .find(|p| p.is_file())
            .unwrap_or_else(|| PathBuf::from("vswhere.exe"));

        let Ok(mut child) = Command::new(&vswhere_exe)
            .args([
                "-latest",
                "-products",
                "*",
                "-requires",
                "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
                "-property",
                "installationPath",
                "-utf8",
            ])
            .env_remove("SHARDC_AUTH_TOKEN")
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        else {
            return Vec::new();
        };

        let Some(mut stdout) = child.stdout.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Vec::new();
        };

        let reader_handle = std::thread::spawn(move || {
            let mut captured = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                match stdout.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if captured.len() < MAX_VSWHERE_STDOUT_BYTES {
                            let take = n.min(MAX_VSWHERE_STDOUT_BYTES - captured.len());
                            captured.extend_from_slice(&buf[..take]);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            captured
        });

        let deadline = Instant::now() + Duration::from_secs(10);
        let exited_ok = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status.success(),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Vec::new();
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Vec::new();
                }
            }
        };

        if !exited_ok {
            return Vec::new();
        }

        let output_bytes = reader_handle.join().unwrap_or_default();
        String::from_utf8_lossy(&output_bytes)
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(PathBuf::from)
            .collect()
    }

    #[cfg(target_os = "windows")]
    fn read_winsdk_kits_root_from_registry() -> Vec<PathBuf> {
        use std::ffi::OsString;
        use std::os::windows::ffi::OsStringExt;
        use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS};
        use windows_sys::Win32::System::Registry::{
            HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, REG_EXPAND_SZ, REG_SZ,
            REG_VALUE_TYPE, RegCloseKey, RegOpenKeyExW, RegQueryValueExW,
        };

        const MAX_REG_VALUE_BYTES: u32 = 64 * 1024;

        struct RegKeyGuard(HKEY);
        impl Drop for RegKeyGuard {
            fn drop(&mut self) {
                if !self.0.is_null() {
                    // SAFETY: `self.0` is an open HKEY returned by `RegOpenKeyExW`.
                    unsafe {
                        RegCloseKey(self.0);
                    }
                }
            }
        }

        fn to_wide_z(s: &str) -> Vec<u16> {
            s.encode_utf16().chain(std::iter::once(0)).collect()
        }

        let subkey = to_wide_z("SOFTWARE\\Microsoft\\Windows Kits\\Installed Roots");
        let value_name = to_wide_z("KitsRoot10");
        let mut roots = Vec::new();

        for sam in [KEY_READ, KEY_READ | KEY_WOW64_32KEY] {
            let mut hkey: HKEY = std::ptr::null_mut();
            // SAFETY: `subkey` is null-terminated UTF-16; `hkey` receives the opened key handle.
            let open_status = unsafe {
                RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey.as_ptr(), 0, sam, &mut hkey)
            };
            if open_status != ERROR_SUCCESS {
                continue;
            }
            let _guard = RegKeyGuard(hkey);

            let mut reg_type: REG_VALUE_TYPE = 0;
            let mut byte_len: u32 = 0;
            // SAFETY: `hkey` is valid; `lpdata` is null to query required buffer size and type.
            let size_status = unsafe {
                RegQueryValueExW(
                    hkey,
                    value_name.as_ptr(),
                    std::ptr::null(),
                    &mut reg_type,
                    std::ptr::null_mut(),
                    &mut byte_len,
                )
            };
            if size_status != ERROR_SUCCESS
                || byte_len == 0
                || byte_len > MAX_REG_VALUE_BYTES
                || (reg_type != REG_SZ && reg_type != REG_EXPAND_SZ)
            {
                continue;
            }

            let mut buf: Vec<u16> = Vec::new();
            let mut read_bytes: u32 = 0;
            let mut succeeded = false;
            for _ in 0..3 {
                if byte_len == 0 || byte_len > MAX_REG_VALUE_BYTES {
                    break;
                }
                let u16_len = (byte_len as usize).div_ceil(2);
                buf.resize(u16_len, 0);
                let Ok(mut buf_bytes) = u32::try_from(buf.len() * 2) else {
                    break;
                };
                // SAFETY: `buf` is aligned for `u16` and sized to `buf_bytes` bytes.
                let query_status = unsafe {
                    RegQueryValueExW(
                        hkey,
                        value_name.as_ptr(),
                        std::ptr::null(),
                        &mut reg_type,
                        buf.as_mut_ptr().cast::<u8>(),
                        &mut buf_bytes,
                    )
                };
                if query_status == ERROR_SUCCESS {
                    read_bytes = buf_bytes;
                    succeeded = true;
                    break;
                }
                if query_status == ERROR_MORE_DATA {
                    byte_len = buf_bytes;
                    continue;
                }
                break;
            }
            if !succeeded
                || read_bytes == 0
                || (reg_type != REG_SZ && reg_type != REG_EXPAND_SZ)
            {
                continue;
            }

            let valid_u16s = (read_bytes as usize) / 2;
            let slice = &buf[..valid_u16s.min(buf.len())];
            let trimmed_len = slice
                .iter()
                .rposition(|&c| c != 0)
                .map_or(0, |idx| idx + 1);
            let os_str = OsString::from_wide(&slice[..trimmed_len]);
            let lossy = os_str.to_string_lossy();
            let trimmed = lossy.trim();
            if !trimmed.is_empty() {
                roots.push(PathBuf::from(trimmed));
            }
        }

        roots
    }

    /// Probes the local Windows host for Visual Studio MSVC Build Tools and Windows 10/11 SDK.
    #[cfg(target_os = "windows")]
    pub fn discover_windows_msvc_toolchain() -> anyhow::Result<WindowsMsvcToolchainPaths> {
        let vc_tools_install_dir = non_empty_env_path("VCToolsInstallDir");
        let vc_tools_version = non_empty_env_str("VCToolsVersion");
        let windows_sdk_dir = non_empty_env_path("WindowsSdkDir");
        let windows_sdk_version = non_empty_env_str("WindowsSDKVersion");
        let lib_env_dirs: Vec<PathBuf> = std::env::var_os("LIB")
            .map(|v| {
                std::env::split_paths(&v)
                    .filter(|p| !p.as_os_str().is_empty())
                    .collect()
            })
            .unwrap_or_default();

        let mut vs_install_roots = run_vswhere_install_paths();
        for pf_var in ["ProgramFiles(x86)", "ProgramFiles"] {
            if let Some(pf) = non_empty_env_path(pf_var) {
                for year in ["2022", "2019"] {
                    for edition in ["BuildTools", "Community", "Professional", "Enterprise"] {
                        vs_install_roots.push(
                            pf.join("Microsoft Visual Studio")
                                .join(year)
                                .join(edition),
                        );
                    }
                }
            }
        }

        let mut candidate_kits_roots = read_winsdk_kits_root_from_registry();
        for pf_var in ["ProgramFiles(x86)", "ProgramFiles"] {
            if let Some(pf) = non_empty_env_path(pf_var) {
                candidate_kits_roots.push(pf.join("Windows Kits").join("10"));
            }
        }

        let (msvc_version, vc_tools_dir) = discover_msvc_from_hints(
            vc_tools_install_dir.as_deref(),
            vc_tools_version.as_deref(),
            &lib_env_dirs,
            &vs_install_roots,
        )?;
        let (sdk_version, sdk_root, sdk_ucrt_lib_x64, sdk_um_lib_x64) = discover_winsdk_from_hints(
            windows_sdk_dir.as_deref(),
            windows_sdk_version.as_deref(),
            &lib_env_dirs,
            &candidate_kits_roots,
        )?;

        Ok(assemble_windows_msvc_toolchain_paths(
            msvc_version,
            vc_tools_dir,
            sdk_version,
            sdk_root,
            sdk_ucrt_lib_x64,
            sdk_um_lib_x64,
        ))
    }

    #[cfg(target_os = "windows")]
    pub(super) fn build_windows_host_base_sysroot_with_data(
        target_triple: &str,
    ) -> anyhow::Result<BaseSysrootCacheData> {
        anyhow::ensure!(
            target_triple == "x86_64-pc-windows-msvc",
            "Windows MSVC client virtual sysroot only supports x86_64-pc-windows-msvc, got {target_triple:?}"
        );
        let paths = discover_windows_msvc_toolchain()?;
        build_windows_msvc_base_sysroot_from_dirs(&paths, target_triple)
    }
}

#[cfg(all(test, unix))]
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
            msvc_version: None,
            sdk_lib_dirs: Vec::new(),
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
            msvc_version: None,
            sdk_lib_dirs: Vec::new(),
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

    #[test]
    fn validates_static_archives_and_filenames() {
        assert!(
            validate_static_archive(b"!<thin>\n/bad/path\n", Path::new("libthin.a")).is_err()
        );
        assert!(validate_static_archive(b"not-an-archive", Path::new("libbad.a")).is_err());
        assert!(validate_static_archive(b"!<arch>\n", Path::new("libgood.a")).is_ok());

        for bad in ["", ".", "..", "a/b", "a\0b", "bad\"name.so", "bad\nname.so", "bad\x1b.so"] {
            assert!(
                validate_single_filename(bad, "soname").is_err(),
                "expected rejection for {bad:?}"
            );
        }
        assert!(validate_single_filename("libc.so.6", "soname").is_ok());
    }

    #[cfg(unix)]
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
            crate::toolchain::parse_rustc_vv(&String::from_utf8_lossy(&vv.stdout))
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
            crate::toolchain::detect_glibc_version().expect("host glibc version");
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
            external_framework_search_dirs: &[],
            in_target_native_dirs: &[],
            libs: &libs,
            allow_external_dylibs: true,
            max_external_static_bytes: 64 * 1024 * 1024,
            min_macos_version: None,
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
                external_framework_search_dirs: &[],
                in_target_native_dirs: &[],
                libs: &[ExternalLibRequest {
                    kind: ExternalLibKind::Dylib,
                    name: "m6d2ext".to_string(),
                    verbatim: false,
                }],
                allow_external_dylibs: false,
                max_external_static_bytes: 64 * 1024 * 1024,
                min_macos_version: None,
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
                external_framework_search_dirs: &[],
                in_target_native_dirs: &[],
                libs: &[ExternalLibRequest {
                    kind: ExternalLibKind::AnyHint,
                    name: "m6d2ext".to_string(),
                    verbatim: false,
                }],
                allow_external_dylibs: false,
                max_external_static_bytes: 64 * 1024 * 1024,
                min_macos_version: None,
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
                external_framework_search_dirs: &[],
                in_target_native_dirs: &[],
                libs: &[ExternalLibRequest {
                    kind: ExternalLibKind::Static,
                    name: "m6d2stat".to_string(),
                    verbatim: false,
                }],
                allow_external_dylibs: false,
                max_external_static_bytes: 64 * 1024 * 1024,
                min_macos_version: None,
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
                external_framework_search_dirs: &[],
                in_target_native_dirs: &[],
                libs: &[ExternalLibRequest {
                    kind: ExternalLibKind::Static,
                    name: "m6d2stat".to_string(),
                    verbatim: false,
                }],
                allow_external_dylibs: true,
                max_external_static_bytes: 1,
                min_macos_version: None,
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
                external_framework_search_dirs: &[],
                in_target_native_dirs: &[],
                libs: &[ExternalLibRequest {
                    kind: ExternalLibKind::AnyHint,
                    name: "sib".to_string(),
                    verbatim: false,
                }],
                allow_external_dylibs: true,
                max_external_static_bytes: 1,
                min_macos_version: None,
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
                external_framework_search_dirs: &[],
                in_target_native_dirs: &[],
                libs: &[ExternalLibRequest {
                    kind: ExternalLibKind::Static,
                    name: "thin".to_string(),
                    verbatim: false,
                }],
                allow_external_dylibs: true,
                max_external_static_bytes: 64 * 1024 * 1024,
                min_macos_version: None,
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
                external_framework_search_dirs: &[],
                in_target_native_dirs: std::slice::from_ref(&in_target_dir),
                libs: &[ExternalLibRequest {
                    kind: ExternalLibKind::Static,
                    name: "m6d2stat".to_string(),
                    verbatim: false,
                }],
                allow_external_dylibs: true,
                max_external_static_bytes: 64 * 1024 * 1024,
                min_macos_version: None,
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
                    external_framework_search_dirs: &[],
                    in_target_native_dirs: &[],
                    libs: &runtime_libs,
                    allow_external_dylibs: allow_dylibs,
                    max_external_static_bytes: 64 * 1024 * 1024,
                    min_macos_version: None,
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
                external_framework_search_dirs: &[],
                in_target_native_dirs: std::slice::from_ref(&in_target_dir),
                libs: &[ExternalLibRequest {
                    kind: ExternalLibKind::AnyHint,
                    name: "thin".to_string(),
                    verbatim: false,
                }],
                allow_external_dylibs: true,
                max_external_static_bytes: 64 * 1024 * 1024,
                min_macos_version: None,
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
                    external_framework_search_dirs: &[],
                    in_target_native_dirs: &[],
                    libs: &[ExternalLibRequest {
                        kind: ExternalLibKind::Framework,
                        name: fw_name.to_string(),
                        verbatim: false,
                    }],
                    allow_external_dylibs: true,
                    max_external_static_bytes: 64 * 1024 * 1024,
                    min_macos_version: None,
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

    #[test]
    fn darwin_sdk_extractor_packs_tbd_only_normalizes_symlinks_prunes_dangling_and_traverses_private_frameworks()
    {
        let tempdir = TempDir::new().unwrap();
        let sdk_dir = tempdir.path().join("MacOSX.sdk");

        fs::create_dir_all(sdk_dir.join("usr/lib")).unwrap();
        fs::create_dir_all(sdk_dir.join("usr/include")).unwrap();
        fs::write(
            sdk_dir.join("usr/lib/libSystem.tbd"),
            b"--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: '/usr/lib/libSystem.B.dylib'\n...\n",
        )
        .unwrap();
        symlink("./libSystem.tbd", sdk_dir.join("usr/lib/libc.tbd")).unwrap();
        // Excluded header & binary files.
        fs::write(sdk_dir.join("usr/include/stdio.h"), b"int printf(const char *, ...);\n")
            .unwrap();
        fs::write(sdk_dir.join("usr/lib/libSystem.B.dylib"), b"\xcf\xfa\xed\xfe").unwrap();

        let cf_dir = sdk_dir.join("System/Library/Frameworks/CoreFoundation.framework");
        fs::create_dir_all(cf_dir.join("Versions/A/Headers")).unwrap();
        fs::write(
            cf_dir.join("Versions/A/Headers/CFBase.h"),
            b"// excluded header\n",
        )
        .unwrap();
        fs::write(
            cf_dir.join("Versions/A/CoreFoundation.tbd"),
            br#"--- !tapi-tbd
tbd-version:     4
targets:         [ x86_64-macos, arm64-macos ]
install-name:    '/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation'
reexported-libraries:
  - targets: [ arm64-macos ]
    libraries: [ '/usr/lib/libobjc.A.dylib',
                 '/System/Library/PrivateFrameworks/CoreServicesInternal.framework/Versions/A/CoreServicesInternal' ]
...
"#,
        )
        .unwrap();
        symlink("A", cf_dir.join("Versions/Current")).unwrap();
        symlink(
            "Versions/Current/CoreFoundation.tbd",
            cf_dir.join("CoreFoundation.tbd"),
        )
        .unwrap();
        // Dangling in the .tbd-only virtual tree (Headers are excluded).
        symlink("Versions/Current/Headers", cf_dir.join("Headers")).unwrap();

        let csi_dir = sdk_dir.join("System/Library/PrivateFrameworks/CoreServicesInternal.framework");
        fs::create_dir_all(csi_dir.join("Versions/A")).unwrap();
        fs::write(
            csi_dir.join("Versions/A/CoreServicesInternal.tbd"),
            b"--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: '/System/Library/PrivateFrameworks/CoreServicesInternal.framework/Versions/A/CoreServicesInternal'\n...\n",
        )
        .unwrap();

        let unused_dir = sdk_dir.join("System/Library/PrivateFrameworks/Unused.framework");
        fs::create_dir_all(&unused_dir).unwrap();
        fs::write(
            unused_dir.join("Unused.tbd"),
            b"--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: '/System/Library/PrivateFrameworks/Unused.framework/Unused'\n...\n",
        )
        .unwrap();

        let data_a = darwin::build_darwin_base_sysroot_from_sdk_dir(
            &sdk_dir,
            "14.5",
            "13.0",
            "aarch64-apple-darwin",
        )
        .expect("build Darwin base sysroot A");
        let data_b = darwin::build_darwin_base_sysroot_from_sdk_dir(
            &sdk_dir,
            "14.5",
            "13.0",
            "aarch64-apple-darwin",
        )
        .expect("build Darwin base sysroot B");

        assert_eq!(data_a.bundle.digest, data_b.bundle.digest);
        assert_eq!(data_a.bundle.bytes, data_b.bundle.bytes);
        assert_eq!(data_a.bundle.byte_len, data_a.bundle.bytes.len() as u64);
        assert_eq!(data_a.bundle.metadata_digest, data_b.bundle.metadata_digest);
        assert_eq!(data_a.bundle.metadata_bytes, data_b.bundle.metadata_bytes);
        assert!(data_a.bundle.metadata_digest.is_some());
        assert!(data_a.bundle.ext_digest.is_none());
        assert_eq!(data_a.bundle.metadata.flavor, SysrootFlavor::Darwin);
        assert_eq!(data_a.bundle.metadata.sdk_version.as_deref(), Some("14.5"));
        assert_eq!(
            data_a.bundle.metadata.min_macos_version.as_deref(),
            Some("13.0")
        );
        assert_eq!(data_a.bundle.metadata.arch.as_deref(), Some("arm64"));

        let decoded = crate::tree_bundle::decode_tree_bundle(
            &data_a.bundle.bytes,
            crate::tree_bundle::MAX_TREE_BUNDLE_EXTRACT_BYTES,
        )
        .expect("decode Darwin sdk bundle");

        let paths: Vec<&str> = decoded.iter().map(|e| e.rel_path.as_str()).collect();
        assert!(paths.contains(&"usr/lib/libSystem.tbd"));
        assert!(paths.contains(&"usr/lib/libc.tbd"));
        assert!(paths.contains(
            &"System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation.tbd"
        ));
        assert!(
            paths.contains(&"System/Library/Frameworks/CoreFoundation.framework/Versions/Current")
        );
        assert!(
            paths.contains(&"System/Library/Frameworks/CoreFoundation.framework/CoreFoundation.tbd")
        );
        assert!(paths.contains(
            &"System/Library/PrivateFrameworks/CoreServicesInternal.framework/Versions/A/CoreServicesInternal.tbd"
        ));
        assert!(!paths.iter().any(|p| p.ends_with(".h") || p.ends_with(".dylib")));
        assert!(!paths.iter().any(|p| p.contains("Headers")));
        assert!(!paths.iter().any(|p| p.contains("Unused.framework")));

        // Verify normalized symlink target for usr/lib/libc.tbd -> libSystem.tbd.
        let libc_entry = decoded.iter().find(|e| e.rel_path == "usr/lib/libc.tbd").unwrap();
        assert_eq!(
            libc_entry.kind,
            crate::tree_bundle::TreeEntryKind::Symlink {
                target: "libSystem.tbd".to_string()
            }
        );

        let unpacked_sdk = tempdir.path().join("sysroot/sdk");
        struct RestoreWritableGuard(std::path::PathBuf);
        impl Drop for RestoreWritableGuard {
            fn drop(&mut self) {
                make_dirs_writable_top_down(&self.0);
            }
        }
        let _restore_guard = RestoreWritableGuard(unpacked_sdk.clone());
        crate::tree_bundle::unpack_to_readonly_dir(
            &data_a.bundle.bytes,
            &unpacked_sdk,
            crate::tree_bundle::MAX_TREE_BUNDLE_EXTRACT_BYTES,
        )
        .expect("unpack Darwin sdk bundle");

        assert!(
            unpacked_sdk
                .join("System/Library/Frameworks/CoreFoundation.framework/CoreFoundation.tbd")
                .exists()
        );
        assert!(
            !unpacked_sdk
                .join("System/Library/Frameworks/CoreFoundation.framework/Headers")
                .exists()
        );
        assert!(
            !unpacked_sdk
                .join("System/Library/PrivateFrameworks/Unused.framework")
                .exists()
        );
    }

    #[test]
    fn darwin_sdk_extractor_enforces_macos_13_sdk_floor_and_tbd_v5_reexports() {
        let tempdir = TempDir::new().unwrap();
        let sdk_dir = tempdir.path().join("MacOSX.sdk");

        fs::create_dir_all(sdk_dir.join("usr/lib")).unwrap();
        fs::write(
            sdk_dir.join("usr/lib/libSystem.tbd"),
            b"--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: '/usr/lib/libSystem.B.dylib'\n...\n",
        )
        .unwrap();

        assert_eq!(
            darwin::parse_sdk_settings_version(br#"{"Version":"14.5","CanonicalName":"macosx14.5"}"#)
                .unwrap(),
            "14.5"
        );
        assert!(darwin::parse_sdk_settings_version(br#"{"CanonicalName":"macosx"}"#).is_err());

        // macOS 12 SDK below floor -> Err.
        assert!(
            darwin::build_darwin_base_sysroot_from_sdk_dir(
                &sdk_dir,
                "12.3",
                "11.0",
                "aarch64-apple-darwin",
            )
            .is_err()
        );

        // .tbd v5 JSON reexported_libraries + symlinked PrivateFramework.
        let fw_dir = sdk_dir.join("System/Library/Frameworks/AppKit.framework/Versions/A");
        fs::create_dir_all(&fw_dir).unwrap();
        fs::write(
            fw_dir.join("AppKit.tbd"),
            br#"{
  "tapi_tbd_version": 5,
  "main_library": {
    "reexported_libraries": [
      {
        "targets": ["arm64-macos"],
        "names": [
          "/System/Library/PrivateFrameworks/Alias.framework/Versions/A/Alias"
        ]
      }
    ]
  }
}"#,
        )
        .unwrap();
        let pf_dir = sdk_dir.join("System/Library/PrivateFrameworks");
        fs::create_dir_all(pf_dir.join("Real.framework/Versions/A")).unwrap();
        fs::write(
            pf_dir.join("Real.framework/Versions/A/Real.tbd"),
            b"{\"tapi_tbd_version\": 5}\n",
        )
        .unwrap();
        symlink("Real.framework", pf_dir.join("Alias.framework")).unwrap();

        let data = darwin::build_darwin_base_sysroot_from_sdk_dir(
            &sdk_dir,
            "14.5",
            "11.0",
            "aarch64-apple-darwin",
        )
        .expect("SDK 14.5 with min_macos_version 11.0 must succeed");

        let decoded = crate::tree_bundle::decode_tree_bundle(
            &data.bundle.bytes,
            crate::tree_bundle::MAX_TREE_BUNDLE_EXTRACT_BYTES,
        )
        .unwrap();
        let paths: Vec<&str> = decoded.iter().map(|e| e.rel_path.as_str()).collect();
        assert!(paths.contains(&"System/Library/PrivateFrameworks/Alias.framework"));
        assert!(
            paths.contains(&"System/Library/PrivateFrameworks/Real.framework/Versions/A/Real.tbd")
        );
    }

    #[test]
    fn darwin_augmented_sysroot_resolves_ext_dylib_tbd_static_cap_frameworks_and_sdk_fallback() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let tempdir = TempDir::new().unwrap();
        let sdk_dir = tempdir.path().join("MacOSX.sdk");
        fs::create_dir_all(sdk_dir.join("usr/lib")).unwrap();
        fs::write(
            sdk_dir.join("usr/lib/libSystem.tbd"),
            b"--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: '/usr/lib/libSystem.B.dylib'\n...\n",
        )
        .unwrap();
        fs::write(
            sdk_dir.join("usr/lib/libz.tbd"),
            b"--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: '/usr/lib/libz.1.dylib'\n...\n",
        )
        .unwrap();
        let cf_dir = sdk_dir.join("System/Library/Frameworks/CoreFoundation.framework");
        fs::create_dir_all(cf_dir.join("Versions/A")).unwrap();
        fs::write(
            cf_dir.join("Versions/A/CoreFoundation.tbd"),
            b"--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: '/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation'\n...\n",
        )
        .unwrap();
        symlink("A", cf_dir.join("Versions/Current")).unwrap();
        symlink(
            "Versions/Current/CoreFoundation.tbd",
            cf_dir.join("CoreFoundation.tbd"),
        )
        .unwrap();

        let base = darwin::build_darwin_base_sysroot_from_sdk_dir(
            &sdk_dir,
            "14.5",
            "13.0",
            "aarch64-apple-darwin",
        )
        .unwrap();

        let stubify_calls = Arc::new(AtomicUsize::new(0));
        let stubify_calls_ref = Arc::clone(&stubify_calls);
        let fake_stubify = move |p: &Path| -> Result<Vec<u8>, String> {
            stubify_calls_ref.fetch_add(1, Ordering::SeqCst);
            Ok(format!(
                "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: '{}'\n...\n",
                p.file_name().unwrap_or_default().to_string_lossy()
            )
            .into_bytes())
        };
        let mut stub_cache = ElfStubCache::new();

        // 1. SDK-provided -l z and -l framework=CoreFoundation succeed without creating sysroot/ext.
        let sdk_only = darwin::build_augmented_sysroot_darwin_with_stubifier(
            &base,
            &AugmentedSysrootRequest {
                external_search_dirs: &[],
                external_framework_search_dirs: &[],
                in_target_native_dirs: &[],
                libs: &[
                    ExternalLibRequest {
                        kind: ExternalLibKind::Dylib,
                        name: "z".to_string(),
                        verbatim: false,
                    },
                    ExternalLibRequest {
                        kind: ExternalLibKind::Framework,
                        name: "CoreFoundation".to_string(),
                        verbatim: false,
                    },
                ],
                allow_external_dylibs: true,
                max_external_static_bytes: 1024 * 1024,
                min_macos_version: Some("14.0"),
            },
            &mut stub_cache,
            &fake_stubify,
        )
        .expect("SDK-provided lib and framework succeed");
        assert_eq!(sdk_only.digest, base.bundle.digest);
        assert!(sdk_only.ext_digest.is_none());
        assert!(sdk_only.ext_bytes.is_none());
        assert!(sdk_only.ext_byte_len.is_none());
        assert_eq!(sdk_only.metadata.min_macos_version.as_deref(), Some("14.0"));
        assert_ne!(sdk_only.metadata_digest, base.bundle.metadata_digest);

        // 2. External .dylib + .tbd + .a + external framework.
        let ext_dir_0 = tempdir.path().join("ext0");
        let ext_dir_1 = tempdir.path().join("ext1");
        let fw_dir_0 = tempdir.path().join("fw0");
        fs::create_dir_all(&ext_dir_0).unwrap();
        fs::create_dir_all(&ext_dir_1).unwrap();
        fs::create_dir_all(fw_dir_0.join("MyExt.framework")).unwrap();

        fs::write(ext_dir_0.join("libdyn.dylib"), b"\xcf\xfa\xed\xfe").unwrap();
        fs::write(ext_dir_1.join("libstat.a"), b"!<arch>\n0123456789abcdef").unwrap();
        fs::write(ext_dir_1.join("libthin.a"), b"!<thin>\n/bad/path\n").unwrap();
        fs::write(
            fw_dir_0.join("MyExt.framework/MyExt.tbd"),
            b"--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: '@rpath/MyExt.framework/MyExt'\n...\n",
        )
        .unwrap();

        let ext_dirs = [ext_dir_0.clone(), ext_dir_1.clone()];
        let fw_dirs = [fw_dir_0.clone()];
        let ext_req = AugmentedSysrootRequest {
            external_search_dirs: &ext_dirs,
            external_framework_search_dirs: &fw_dirs,
            in_target_native_dirs: &[],
            libs: &[
                ExternalLibRequest {
                    kind: ExternalLibKind::Dylib,
                    name: "dyn".to_string(),
                    verbatim: false,
                },
                ExternalLibRequest {
                    kind: ExternalLibKind::Static,
                    name: "stat".to_string(),
                    verbatim: false,
                },
                ExternalLibRequest {
                    kind: ExternalLibKind::Framework,
                    name: "MyExt".to_string(),
                    verbatim: false,
                },
            ],
            allow_external_dylibs: true,
            max_external_static_bytes: 1024 * 1024,
            min_macos_version: None,
        };
        let aug_a = darwin::build_augmented_sysroot_darwin_with_stubifier(
            &base,
            &ext_req,
            &mut stub_cache,
            &fake_stubify,
        )
        .expect("build Darwin augmented sysroot A");
        let aug_b = darwin::build_augmented_sysroot_darwin_with_stubifier(
            &base,
            &ext_req,
            &mut stub_cache,
            &fake_stubify,
        )
        .expect("build Darwin augmented sysroot B");

        assert_eq!(stubify_calls.load(Ordering::SeqCst), 1);
        assert_eq!(aug_a.digest, base.bundle.digest);
        assert_eq!(aug_a.ext_digest, aug_b.ext_digest);
        assert_eq!(aug_a.metadata.ext_dirs, vec!["ext/0", "ext/1"]);
        assert_eq!(aug_a.metadata.framework_dirs, vec!["ext/frameworks/0"]);

        let ext_entries = crate::tree_bundle::decode_tree_bundle(
            aug_a.ext_bytes.as_ref().unwrap(),
            crate::tree_bundle::MAX_TREE_BUNDLE_EXTRACT_BYTES,
        )
        .unwrap();
        let ext_paths: Vec<&str> = ext_entries.iter().map(|e| e.rel_path.as_str()).collect();
        assert!(ext_paths.contains(&"0/libdyn.tbd"));
        assert!(ext_paths.contains(&"1/libstat.a"));
        assert!(ext_paths.contains(&"frameworks/0/MyExt.framework/MyExt.tbd"));

        // 3. Static cap exceeded, thin archive rejected, stubifier failure -> InvalidLibrary.
        let cap_err = darwin::build_augmented_sysroot_darwin_with_stubifier(
            &base,
            &AugmentedSysrootRequest {
                external_search_dirs: &ext_dirs,
                external_framework_search_dirs: &[],
                in_target_native_dirs: &[],
                libs: &[ExternalLibRequest {
                    kind: ExternalLibKind::Static,
                    name: "stat".to_string(),
                    verbatim: false,
                }],
                allow_external_dylibs: true,
                max_external_static_bytes: 1,
                min_macos_version: None,
            },
            &mut stub_cache,
            &fake_stubify,
        )
        .unwrap_err();
        assert!(matches!(cap_err, ExternalSysrootError::StaticCapExceeded { .. }));

        let thin_err = darwin::build_augmented_sysroot_darwin_with_stubifier(
            &base,
            &AugmentedSysrootRequest {
                external_search_dirs: &ext_dirs,
                external_framework_search_dirs: &[],
                in_target_native_dirs: &[],
                libs: &[ExternalLibRequest {
                    kind: ExternalLibKind::Static,
                    name: "thin".to_string(),
                    verbatim: false,
                }],
                allow_external_dylibs: true,
                max_external_static_bytes: 1024 * 1024,
                min_macos_version: None,
            },
            &mut stub_cache,
            &fake_stubify,
        )
        .unwrap_err();
        assert!(matches!(thin_err, ExternalSysrootError::InvalidLibrary { .. }));

        fs::write(ext_dir_0.join("libbad.dylib"), b"universal-fat").unwrap();
        let failing_stubify = |_p: &Path| -> Result<Vec<u8>, String> {
            Err("unsupported universal dylib".to_string())
        };
        let stub_err = darwin::build_augmented_sysroot_darwin_with_stubifier(
            &base,
            &AugmentedSysrootRequest {
                external_search_dirs: &ext_dirs,
                external_framework_search_dirs: &[],
                in_target_native_dirs: &[],
                libs: &[ExternalLibRequest {
                    kind: ExternalLibKind::Dylib,
                    name: "bad".to_string(),
                    verbatim: false,
                }],
                allow_external_dylibs: true,
                max_external_static_bytes: 1024 * 1024,
                min_macos_version: None,
            },
            &mut stub_cache,
            &failing_stubify,
        )
        .unwrap_err();
        assert!(matches!(stub_err, ExternalSysrootError::InvalidLibrary { .. }));
    }

    #[test]
    fn darwin_in_target_native_dylib_collector_stubifies_dylibs_and_maps_symlinks() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        assert!(darwin::is_darwin_dylib_filename("libfoo.dylib"));
        assert!(darwin::is_darwin_dylib_filename("libfoo.1.dylib"));
        assert!(darwin::is_darwin_dylib_filename("libfoo.1.2.3.dylib"));
        assert!(!darwin::is_darwin_dylib_filename(".dylib"));
        assert!(!darwin::is_darwin_dylib_filename("libfoo.dylib.dSYM"));
        assert_eq!(
            darwin::dylib_filename_to_tbd("libfoo.1.dylib").as_deref(),
            Some("libfoo.1.tbd")
        );
        assert_eq!(darwin::dylib_filename_to_tbd(".dylib"), None);

        let tempdir = TempDir::new().unwrap();
        let native_dir = tempdir.path().join("native");
        fs::create_dir_all(&native_dir).unwrap();

        fs::write(native_dir.join("libfoo.1.dylib"), b"\xcf\xfa\xed\xfe").unwrap();
        symlink("./libfoo.1.dylib", native_dir.join("libfoo.dylib")).unwrap();
        fs::write(
            native_dir.join("libbar.tbd"),
            b"--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: '@rpath/libbar.dylib'\n...\n",
        )
        .unwrap();
        fs::write(native_dir.join("libignored.a"), b"!<arch>\n").unwrap();
        fs::create_dir_all(native_dir.join("libfoo.dylib.dSYM")).unwrap();

        let stubify_calls = Arc::new(AtomicUsize::new(0));
        let stubify_calls_ref = Arc::clone(&stubify_calls);
        let fake_stubify = move |_p: &Path| -> Result<Vec<u8>, String> {
            stubify_calls_ref.fetch_add(1, Ordering::SeqCst);
            Ok(b"--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: '@rpath/libfoo.1.dylib'\n...\n".to_vec())
        };
        let mut stub_cache = ElfStubCache::new();

        let entries = darwin::collect_in_target_native_dylib_entries_with_stubifier(
            &native_dir,
            &mut stub_cache,
            &fake_stubify,
        )
        .expect("collect Darwin in-target entries");
        assert_eq!(entries.len(), 3);
        assert!(matches!(
            &entries[0],
            InTargetNativeEntry::StubBytes { filename, .. } if filename == "libbar.tbd"
        ));
        assert!(matches!(
            &entries[1],
            InTargetNativeEntry::StubBytes { filename, .. } if filename == "libfoo.1.tbd"
        ));
        assert!(matches!(
            &entries[2],
            InTargetNativeEntry::Symlink { filename, target }
                if filename == "libfoo.tbd" && target == "libfoo.1.tbd"
        ));

        // Second call hits tbd_stubs cache.
        let entries_2 = darwin::collect_in_target_native_dylib_entries_with_stubifier(
            &native_dir,
            &mut stub_cache,
            &fake_stubify,
        )
        .unwrap();
        assert_eq!(entries_2, entries);
        assert_eq!(stubify_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn darwin_symlink_only_framework_and_stub_cache_len_reflects_tbd() {
        let tempdir = TempDir::new().unwrap();
        let sdk_dir = tempdir.path().join("MacOSX.sdk");

        fs::create_dir_all(sdk_dir.join("usr/lib")).unwrap();
        fs::write(
            sdk_dir.join("usr/lib/libSystem.tbd"),
            b"--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: '/usr/lib/libSystem.B.dylib'\n...\n",
        )
        .unwrap();

        // Symlink-only framework (no regular files inside Foo.framework):
        // Versions/A/Foo.tbd -> ../../../../../../usr/lib/libSystem.tbd
        // Versions/Current -> A
        // Foo.tbd -> Versions/Current/Foo.tbd
        let foo_dir = sdk_dir.join("System/Library/Frameworks/Foo.framework");
        fs::create_dir_all(foo_dir.join("Versions/A")).unwrap();
        symlink(
            "../../../../../../usr/lib/libSystem.tbd",
            foo_dir.join("Versions/A/Foo.tbd"),
        )
        .unwrap();
        symlink("A", foo_dir.join("Versions/Current")).unwrap();
        symlink("Versions/Current/Foo.tbd", foo_dir.join("Foo.tbd")).unwrap();
        // Dangling symlink in the same framework must be pruned.
        symlink("Versions/Current/Missing.tbd", foo_dir.join("Missing.tbd")).unwrap();

        let data = darwin::build_darwin_base_sysroot_from_sdk_dir(
            &sdk_dir,
            "14.5",
            "13.0",
            "aarch64-apple-darwin",
        )
        .expect("build Darwin base sysroot with symlink-only framework");

        let decoded = crate::tree_bundle::decode_tree_bundle(
            &data.bundle.bytes,
            crate::tree_bundle::MAX_TREE_BUNDLE_EXTRACT_BYTES,
        )
        .expect("decode Darwin sdk bundle");
        let paths: Vec<&str> = decoded.iter().map(|e| e.rel_path.as_str()).collect();
        assert!(paths.contains(&"System/Library/Frameworks/Foo.framework/Versions/A/Foo.tbd"));
        assert!(paths.contains(&"System/Library/Frameworks/Foo.framework/Versions/Current"));
        assert!(paths.contains(&"System/Library/Frameworks/Foo.framework/Foo.tbd"));
        assert!(!paths.contains(&"System/Library/Frameworks/Foo.framework/Missing.tbd"));

        // Verify ElfStubCache::len() and is_empty() reflect tbd_stubs.
        let mut cache = ElfStubCache::new();
        assert!(cache.is_empty());
        assert_eq!(cache.len(), 0);
        cache.insert_tbd(
            StubCacheKey {
                canonical_path: PathBuf::from("/tmp/libfoo.1.dylib"),
                fallback_soname: "libfoo.1.dylib".to_string(),
                len: 42,
                mtime_secs: 1,
                mtime_nanos: 2,
                dev: 3,
                ino: 4,
            },
            b"--- !tapi-tbd\n...\n".to_vec(),
        );
        assert!(!cache.is_empty());
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn darwin_sanitize_tbd_v4_targets_strips_dotted_subarch_and_empty_blocks() {
        let macos27_tbd = "\
--- !tapi-tbd
tbd-version:     4
targets:         [ x86_64-macos, x86_64-maccatalyst, arm64e-macos, arm64e-maccatalyst,
                   arm64e.x1-macos, arm64e.x1-maccatalyst ]
uuids:
  - target: arm64e-macos, value: 11111111-1111-1111-1111-111111111111
  - target: arm64e.x1-macos, value: 22222222-2222-2222-2222-222222222222
install-name:    '/usr/lib/libSystem.B.dylib'
exports:
  - targets:         [ arm64e.x1-macos, arm64e.x1-maccatalyst ]
    symbols:         [ _only_x1_sym ]
  - targets:         [ x86_64-macos, arm64-macos, arm64e-macos, arm64e.x1-macos ]
    symbols:         [ _printf, _exit ]
...
";
        let sanitized = String::from_utf8(darwin::sanitize_tbd_v4_targets(
            macos27_tbd.as_bytes().to_vec(),
        ))
        .unwrap();
        assert!(
            !sanitized.contains("arm64e.x1"),
            "dotted sub-arch target must be stripped:\n{sanitized}"
        );
        assert!(
            !sanitized.contains("_only_x1_sym"),
            "sub-block whose targets became empty must be dropped:\n{sanitized}"
        );
        assert!(sanitized.contains("targets:         [ x86_64-macos, x86_64-maccatalyst, arm64e-macos, arm64e-maccatalyst ]"));
        assert!(sanitized.contains("11111111-1111-1111-1111-111111111111"));
        assert!(!sanitized.contains("22222222-2222-2222-2222-222222222222"));
        assert!(sanitized.contains("targets:         [ x86_64-macos, arm64-macos, arm64e-macos ]"));
        assert!(sanitized.contains("_printf, _exit"));

        // Standard macOS 15 .tbd v4 without dotted sub-arch is returned verbatim.
        let clean = b"--- !tapi-tbd\ntbd-version: 4\ntargets: [ x86_64-macos, arm64-macos ]\n...\n";
        assert_eq!(darwin::sanitize_tbd_v4_targets(clean.to_vec()), clean);

        // JSON v5 .tbd is returned verbatim.
        let json_v5 = b"{\"tapi_tbd_version\":5,\"main_library\":{\"target_info\":[{\"target\":\"arm64-macos\"}]}}";
        assert_eq!(darwin::sanitize_tbd_v4_targets(json_v5.to_vec()), json_v5);
    }

    #[test]
    fn parse_rustc_deployment_target_output_parses_valid_and_rejects_malformed() {
        assert_eq!(
            darwin::parse_rustc_deployment_target_output("MACOSX_DEPLOYMENT_TARGET=11.0\n"),
            Some("11.0".to_string())
        );
        assert_eq!(
            darwin::parse_rustc_deployment_target_output("MACOSX_DEPLOYMENT_TARGET=13.5\n"),
            Some("13.5".to_string())
        );
        assert_eq!(
            darwin::parse_rustc_deployment_target_output("MACOSX_DEPLOYMENT_TARGET=14.2.1\n"),
            Some("14.2.1".to_string())
        );
        assert_eq!(
            darwin::parse_rustc_deployment_target_output(
                "deployment_target:\n  MACOSX_DEPLOYMENT_TARGET= 12.4 \nother=ignored\n"
            ),
            Some("12.4".to_string())
        );

        for invalid in [
            "",
            "unrelated=11.0\n",
            "MACOSX_DEPLOYMENT_TARGET=abc\n",
            "MACOSX_DEPLOYMENT_TARGET=11..0\n",
            "MACOSX_DEPLOYMENT_TARGET=.11\n",
            "MACOSX_DEPLOYMENT_TARGET=011.0\n",
            "MACOSX_DEPLOYMENT_TARGET=10.12\n",
            "MACOSX_DEPLOYMENT_TARGET=11.0.0.1\n",
        ] {
            assert_eq!(
                darwin::parse_rustc_deployment_target_output(invalid),
                None,
                "expected None for {invalid:?}"
            );
        }
    }

    #[test]
    fn default_min_macos_version_for_target_returns_11_0_for_arm64_darwin() {
        assert_eq!(
            darwin::default_min_macos_version_for_target("aarch64-apple-darwin"),
            "11.0"
        );
    }

    #[test]
    fn parse_sysroot_metadata_bytes_validates_and_rejects_oversized() {
        let valid_meta = SysrootMetadata {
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
            ext_dirs: vec!["ext/0".to_string()],
            framework_dirs: Vec::new(),
            msvc_version: None,
            sdk_lib_dirs: Vec::new(),
        };
        let bytes = serde_json::to_vec(&valid_meta).unwrap();
        let parsed = parse_sysroot_metadata_bytes(&bytes).unwrap();
        assert_eq!(parsed, valid_meta);

        let oversized = vec![b' '; MAX_SYSROOT_METADATA_BYTES + 1];
        let err = parse_sysroot_metadata_bytes(&oversized).unwrap_err();
        assert!(
            err.to_string().contains("exceeds"),
            "unexpected oversized error: {err:#}"
        );

        let bad_ext = SysrootMetadata {
            ext_dirs: vec!["../escape".to_string()],
            ..valid_meta
        };
        let bad_bytes = serde_json::to_vec(&bad_ext).unwrap();
        assert!(parse_sysroot_metadata_bytes(&bad_bytes).is_err());
        assert!(parse_sysroot_metadata_bytes(b"{not json").is_err());
    }

    #[test]
    fn validate_windows_msvc_sysroot_metadata_accepts_valid_and_rejects_cross_flavor_and_traversal() {
        assert_eq!(
            SysrootMetadata::expected_flavor_for_target("x86_64-pc-windows-msvc"),
            SysrootFlavor::WindowsMsvc
        );
        let valid_win = SysrootMetadata {
            version: SYSROOT_METADATA_VERSION,
            flavor: SysrootFlavor::WindowsMsvc,
            target_triple: "x86_64-pc-windows-msvc".to_string(),
            client_glibc: None,
            pt_interp: None,
            has_pie_crt: false,
            has_non_pie_crt: false,
            sdk_version: Some("10.0.26100.0".to_string()),
            min_macos_version: None,
            arch: Some("x64".to_string()),
            ext_dirs: vec!["ext/0".to_string()],
            framework_dirs: Vec::new(),
            msvc_version: Some("14.42.34433".to_string()),
            sdk_lib_dirs: vec![
                "sdk/msvc/lib/x64".to_string(),
                "sdk/ucrt/x64".to_string(),
                "sdk/um/x64".to_string(),
            ],
        };
        let bytes = serde_json::to_vec(&valid_win).unwrap();
        let parsed = parse_sysroot_metadata_bytes(&bytes).unwrap();
        assert_eq!(parsed, valid_win);
        assert!(validate_sysroot_flavor_matches_target(&parsed, "x86_64-pc-windows-msvc").is_ok());
        assert!(validate_sysroot_flavor_matches_target(&parsed, "x86_64-unknown-linux-gnu").is_err());

        // Reject cross-flavor fields on WindowsMsvc
        assert!(
            validate_sysroot_metadata(&SysrootMetadata {
                client_glibc: Some((2, 39)),
                ..valid_win.clone()
            })
            .is_err()
        );
        assert!(
            validate_sysroot_metadata(&SysrootMetadata {
                pt_interp: Some("/lib64/ld-linux-x86-64.so.2".to_string()),
                ..valid_win.clone()
            })
            .is_err()
        );
        assert!(
            validate_sysroot_metadata(&SysrootMetadata {
                has_pie_crt: true,
                ..valid_win.clone()
            })
            .is_err()
        );
        assert!(
            validate_sysroot_metadata(&SysrootMetadata {
                min_macos_version: Some("13.0".to_string()),
                ..valid_win.clone()
            })
            .is_err()
        );
        assert!(
            validate_sysroot_metadata(&SysrootMetadata {
                framework_dirs: vec!["ext/frameworks/0".to_string()],
                ..valid_win.clone()
            })
            .is_err()
        );
        assert!(
            validate_sysroot_metadata(&SysrootMetadata {
                arch: Some("arm64".to_string()),
                ..valid_win.clone()
            })
            .is_err()
        );
        assert!(
            validate_sysroot_metadata(&SysrootMetadata {
                target_triple: "aarch64-apple-darwin".to_string(),
                ..valid_win.clone()
            })
            .is_err()
        );

        // Reject WindowsMsvc-only fields on Linux and Darwin
        assert!(
            validate_sysroot_metadata(&SysrootMetadata {
                msvc_version: Some("14.42.34433".to_string()),
                ..valid_sample_metadata()
            })
            .is_err()
        );
        assert!(
            validate_sysroot_metadata(&SysrootMetadata {
                sdk_lib_dirs: vec!["sdk/um/x64".to_string()],
                ..valid_darwin_sample_metadata()
            })
            .is_err()
        );

        // Reject traversal, backslash, empty, non-sdk prefix, trailing slash, and duplicates in sdk_lib_dirs
        for bad_dirs in [
            vec![],
            vec!["sdk/.".to_string()],
            vec!["sdk/../x64".to_string()],
            vec!["sdk\\msvc\\x64".to_string()],
            vec!["other/x64".to_string()],
            vec!["/sdk/x64".to_string()],
            vec!["sdk/x64/".to_string()],
            vec!["sdk/x64".to_string(), "sdk/x64".to_string()],
        ] {
            assert!(
                validate_sysroot_metadata(&SysrootMetadata {
                    sdk_lib_dirs: bad_dirs.clone(),
                    ..valid_win.clone()
                })
                .is_err(),
                "expected sdk_lib_dirs rejection for {bad_dirs:?}"
            );
        }

        // Reject invalid versions
        for bad_ver in ["", "14.42.abc", "1.2.3.4.5", "14..34433"] {
            assert!(
                validate_sysroot_metadata(&SysrootMetadata {
                    msvc_version: Some(bad_ver.to_string()),
                    ..valid_win.clone()
                })
                .is_err(),
                "expected msvc_version rejection for {bad_ver:?}"
            );
        }
    }
}

#[cfg(test)]
mod windows_msvc_tests {
    use super::windows_msvc::*;
    use super::*;
    use tempfile::TempDir;

    fn write_fake_ar_lib(path: &Path, tag: &[u8]) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        let mut bytes = b"!<arch>\n".to_vec();
        bytes.extend_from_slice(tag);
        fs::write(path, bytes).unwrap();
    }

    #[test]
    fn windows_msvc_version_parsing_and_env_vs_directory_discovery_priority() {
        assert_eq!(
            parse_dotted_numeric_version("14.44.35207"),
            Some(vec![14, 44, 35207])
        );
        assert!(
            parse_dotted_numeric_version("14.44.35207").unwrap()
                > parse_dotted_numeric_version("14.9.100").unwrap()
        );
        assert!(
            parse_dotted_numeric_version("10.0.26100.0").unwrap()
                > parse_dotted_numeric_version("10.0.19041.0").unwrap()
        );
        assert_eq!(
            parse_dotted_numeric_version("99999999999999999999999"),
            None
        );
        assert_eq!(parse_dotted_numeric_version("14.44.abc"), None);
        assert_eq!(parse_dotted_numeric_version(""), None);

        let tmp = TempDir::new().unwrap();
        let root = tmp.path();

        // Populate VS root with two MSVC versions (14.9.100 and 14.44.35207) and an older
        // explicit VCToolsInstallDir target (14.38.33130).
        let vs_root = root.join("VS2022");
        let msvc_low = vs_root.join("VC/Tools/MSVC/14.9.100");
        let msvc_high = vs_root.join("VC/Tools/MSVC/14.44.35207");
        let msvc_env = root.join("CustomVC/14.38.33130");
        write_fake_ar_lib(&msvc_low.join("lib/x64/msvcrt.lib"), b"low");
        write_fake_ar_lib(&msvc_high.join("lib/x64/MSVCRT.LIB"), b"high");
        write_fake_ar_lib(&msvc_env.join("lib/x64/msvcrt.lib"), b"env");

        // Populate Kits roots with two SDK versions and an explicit WindowsSdkDir.
        let kits_root = root.join("Kits10");
        write_fake_ar_lib(
            &kits_root.join("Lib/10.0.19041.0/ucrt/x64/ucrt.lib"),
            b"ucrt-old",
        );
        write_fake_ar_lib(
            &kits_root.join("Lib/10.0.19041.0/um/x64/kernel32.lib"),
            b"um-old",
        );
        write_fake_ar_lib(
            &kits_root.join("Lib/10.0.26100.0/ucrt/x64/UCRT.LIB"),
            b"ucrt-new",
        );
        write_fake_ar_lib(
            &kits_root.join("Lib/10.0.26100.0/um/x64/KERNEL32.LIB"),
            b"um-new",
        );

        let sdk_env = root.join("EnvSdk");
        write_fake_ar_lib(
            &sdk_env.join("Lib/10.0.22621.0/ucrt/x64/ucrt.lib"),
            b"ucrt-env",
        );
        write_fake_ar_lib(
            &sdk_env.join("Lib/10.0.22621.0/um/x64/kernel32.lib"),
            b"um-env",
        );

        // 1) VCToolsInstallDir / WindowsSdkDir take priority when valid.
        let (ver, dir) = discover_msvc_from_hints(
            Some(&msvc_env),
            Some("14.38.33130\\"),
            &[msvc_high.join("lib/x64")],
            &[vs_root.clone()],
        )
        .unwrap();
        assert_eq!(ver, "14.38.33130");
        assert_eq!(dir, msvc_env);

        let (sdk_ver, sdk_root, ucrt_dir, um_dir) = discover_winsdk_from_hints(
            Some(&sdk_env),
            Some("10.0.22621.0\\"),
            &[
                kits_root.join("Lib/10.0.26100.0/ucrt/x64"),
                kits_root.join("Lib/10.0.26100.0/um/x64"),
            ],
            &[kits_root.clone()],
        )
        .unwrap();
        assert_eq!(sdk_ver, "10.0.22621.0");
        assert_eq!(sdk_root, sdk_env);
        assert_eq!(ucrt_dir, sdk_env.join("Lib/10.0.22621.0/ucrt/x64"));
        assert_eq!(um_dir, sdk_env.join("Lib/10.0.22621.0/um/x64"));

        // 2) Stale VCToolsInstallDir / WindowsSdkDir fall through cleanly to LIB.
        let stale = root.join("DoesNotExist");
        let (ver_lib, dir_lib) = discover_msvc_from_hints(
            Some(&stale),
            Some("14.99.0"),
            &[msvc_low.join("lib/x64")],
            &[vs_root.clone()],
        )
        .unwrap();
        assert_eq!(ver_lib, "14.9.100");
        assert_eq!(dir_lib, msvc_low);

        // LIB with lowercase `lib` and redundant `.`/`..` normalizes and pairs ucrt + um.
        let lib_kits = root.join("LibKits");
        write_fake_ar_lib(
            &lib_kits.join("lib/10.0.26100.0/ucrt/x64/ucrt.lib"),
            b"ucrt-lib",
        );
        write_fake_ar_lib(
            &lib_kits.join("lib/10.0.26100.0/um/x64/kernel32.lib"),
            b"um-lib",
        );
        let (sdk_ver_lib, sdk_root_lib, ucrt_lib, um_lib) = discover_winsdk_from_hints(
            Some(&stale),
            Some("10.0.19041.0\\"),
            &[
                lib_kits.join("sub/../lib/10.0.26100.0/ucrt/x64"),
                lib_kits.join("lib/10.0.26100.0/um/x64"),
            ],
            &[kits_root.clone()],
        )
        .unwrap();
        assert_eq!(sdk_ver_lib, "10.0.26100.0");
        assert_eq!(sdk_root_lib, lib_kits);
        assert_eq!(ucrt_lib, lib_kits.join("lib/10.0.26100.0/ucrt/x64"));
        assert_eq!(um_lib, lib_kits.join("lib/10.0.26100.0/um/x64"));

        // 3) Without env or LIB, directory discovery picks highest numeric version
        // (14.44.35207 > 14.9.100 and 10.0.26100.0 > 10.0.19041.0).
        let (ver_dir, vc_dir) =
            discover_msvc_from_hints(None, None, &[], &[vs_root.clone()]).unwrap();
        assert_eq!(ver_dir, "14.44.35207");
        assert_eq!(vc_dir, msvc_high);

        let (sdk_ver_dir, sdk_root_dir, _, _) =
            discover_winsdk_from_hints(None, None, &[], &[kits_root.clone()]).unwrap();
        assert_eq!(sdk_ver_dir, "10.0.26100.0");
        assert_eq!(sdk_root_dir, kits_root);

        // 4) Missing SDK and missing MSVC produce clear errors.
        let empty_dir = root.join("Empty");
        fs::create_dir_all(&empty_dir).unwrap();
        assert!(discover_msvc_from_hints(None, None, &[], &[empty_dir.clone()]).is_err());
        assert!(discover_winsdk_from_hints(None, None, &[], &[empty_dir]).is_err());
    }

    #[test]
    fn windows_msvc_base_sysroot_slices_core_libs_excludes_bloat_and_is_deterministic() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        let vc_dir = root.join("VC/Tools/MSVC/14.44.35207");
        let sdk_root = root.join("Kits/10");
        let sdk_ver = "10.0.26100.0";

        let msvc_lib = vc_dir.join("lib/x64");
        let ucrt_lib = sdk_root.join(format!("Lib/{sdk_ver}/ucrt/x64"));
        let um_lib = sdk_root.join(format!("Lib/{sdk_ver}/um/x64"));
        fs::create_dir_all(sdk_root.join(format!("Include/{sdk_ver}/ucrt"))).unwrap();

        // Included core libs + bloat/bare files in MSVC dir.
        write_fake_ar_lib(&msvc_lib.join("msvcrt.lib"), b"msvcrt");
        write_fake_ar_lib(
            &msvc_lib.join("clang_rt.fuzzer_MT-x86_64.lib"),
            b"clang-rt",
        );
        write_fake_ar_lib(&msvc_lib.join("libcpmt.lib"), b"libcpmt");
        write_fake_ar_lib(&msvc_lib.join("msvcrtd.lib"), b"msvcrtd");
        write_fake_ar_lib(&msvc_lib.join(".lib"), b"bare");

        // Included + excluded in UCRT dir.
        write_fake_ar_lib(&ucrt_lib.join("ucrt.lib"), b"ucrt");
        write_fake_ar_lib(&ucrt_lib.join("libucrt.lib"), b"libucrt");

        // Included + excluded in UM dir.
        write_fake_ar_lib(&um_lib.join("kernel32.lib"), b"kernel32");
        write_fake_ar_lib(&um_lib.join("Uuid.Lib"), b"uuid");
        write_fake_ar_lib(&um_lib.join("ntstc_msvcrt.lib"), b"ntstc");

        let paths = assemble_windows_msvc_toolchain_paths(
            "14.44.35207".to_string(),
            vc_dir,
            sdk_ver.to_string(),
            sdk_root,
            ucrt_lib.clone(),
            um_lib.clone(),
        );
        assert_eq!(paths.sdk_include_dirs.len(), 1);

        let a = build_windows_msvc_base_sysroot_from_dirs(&paths, "x86_64-pc-windows-msvc")
            .unwrap();
        let b = build_windows_msvc_base_sysroot_from_dirs(&paths, "x86_64-pc-windows-msvc")
            .unwrap();
        assert_eq!(a.bundle.digest, b.bundle.digest);
        assert_eq!(a.bundle.bytes, b.bundle.bytes);
        assert_eq!(a.bundle.metadata_digest, b.bundle.metadata_digest);
        assert!(a.bundle.metadata_digest.is_some());
        assert!(a.bundle.ext_digest.is_none());

        let parsed_meta =
            parse_sysroot_metadata_bytes(a.bundle.metadata_bytes.as_deref().unwrap()).unwrap();
        assert_eq!(parsed_meta.flavor, SysrootFlavor::WindowsMsvc);
        assert_eq!(
            parsed_meta.sdk_lib_dirs,
            vec![
                "sdk/msvc/lib/x64".to_string(),
                "sdk/ucrt/x64".to_string(),
                "sdk/um/x64".to_string(),
            ]
        );
        assert_eq!(parsed_meta.msvc_version.as_deref(), Some("14.44.35207"));
        assert_eq!(parsed_meta.sdk_version.as_deref(), Some(sdk_ver));

        let decoded = crate::tree_bundle::decode_tree_bundle(
            &a.bundle.bytes,
            crate::tree_bundle::MAX_TREE_BUNDLE_EXTRACT_BYTES,
        )
        .unwrap();
        let rels: Vec<&str> = decoded.iter().map(|e| e.rel_path.as_str()).collect();
        assert_eq!(
            rels,
            vec![
                "msvc/lib/x64/msvcrt.lib",
                "ucrt/x64/ucrt.lib",
                "um/x64/Uuid.Lib",
                "um/x64/kernel32.lib",
            ]
        );

        // Thin archive in an included slot must be rejected fail-closed.
        fs::write(msvc_lib.join("msvcrt.lib"), b"!<thin>\nfoo.obj/\n").unwrap();
        let err = build_windows_msvc_base_sysroot_from_dirs(&paths, "x86_64-pc-windows-msvc")
            .unwrap_err();
        assert!(
            err.to_string().contains("thin static archive"),
            "unexpected thin archive error: {err:#}"
        );
    }

    #[test]
    fn windows_msvc_augmented_sysroot_resolves_external_case_insensitive_sdk_hit_cc_fallback_and_static_cap()
    {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        let vc_dir = root.join("VC/Tools/MSVC/14.44.35207");
        let sdk_root = root.join("Kits/10");
        let sdk_ver = "10.0.26100.0";

        let msvc_lib = vc_dir.join("lib/x64");
        let ucrt_lib = sdk_root.join(format!("Lib/{sdk_ver}/ucrt/x64"));
        let um_lib = sdk_root.join(format!("Lib/{sdk_ver}/um/x64"));
        write_fake_ar_lib(&msvc_lib.join("msvcrt.lib"), b"msvcrt");
        write_fake_ar_lib(&ucrt_lib.join("ucrt.lib"), b"ucrt");
        // Excluded from base sysroot, present on disk for reactive cc_lib_dirs fallback:
        write_fake_ar_lib(&ucrt_lib.join("libucrt.lib"), b"libucrt-static");
        write_fake_ar_lib(&um_lib.join("kernel32.lib"), b"kernel32");
        write_fake_ar_lib(&um_lib.join("Uuid.Lib"), b"uuid");

        let paths = assemble_windows_msvc_toolchain_paths(
            "14.44.35207".to_string(),
            vc_dir,
            sdk_ver.to_string(),
            sdk_root,
            ucrt_lib.clone(),
            um_lib.clone(),
        );
        let base =
            build_windows_msvc_base_sysroot_from_dirs(&paths, "x86_64-pc-windows-msvc").unwrap();

        let ext0 = root.join("ext0");
        write_fake_ar_lib(&ext0.join("MyExt.Lib"), b"myext");
        write_fake_ar_lib(&ext0.join("foo.dll.lib"), b"foodll");
        write_fake_ar_lib(&ext0.join("libbar.a"), b"libbar");

        let search_dirs = vec![ext0.clone(), um_lib.clone()];
        let libs = vec![
            // Case-insensitive external .lib
            ExternalLibRequest {
                kind: ExternalLibKind::Static,
                name: "myext".to_string(),
                verbatim: false,
            },
            // Verbatim `foo.dll.lib` followed by non-verbatim `foo`: `visited` must not
            // suppress the `0/foo.lib -> foo.dll.lib` symlink on the second request.
            ExternalLibRequest {
                kind: ExternalLibKind::Dylib,
                name: "foo.dll.lib".to_string(),
                verbatim: true,
            },
            ExternalLibRequest {
                kind: ExternalLibKind::Dylib,
                name: "foo".to_string(),
                verbatim: false,
            },
            // `libbar.a` emits `0/bar.lib -> libbar.a`
            ExternalLibRequest {
                kind: ExternalLibKind::Static,
                name: "bar".to_string(),
                verbatim: false,
            },
            // Case-insensitive verbatim `:UUID.LIB` SDK pass-through (not duplicated in ext)
            ExternalLibRequest {
                kind: ExternalLibKind::AnyHint,
                name: "UUID.LIB".to_string(),
                verbatim: true,
            },
            // Reactive `:libucrt.lib` recovered from `base.cc_lib_dirs[1]` -> slot `search_dirs.len() + 1 = 3`
            ExternalLibRequest {
                kind: ExternalLibKind::AnyHint,
                name: "libucrt.lib".to_string(),
                verbatim: true,
            },
        ];

        let req = AugmentedSysrootRequest {
            external_search_dirs: &search_dirs,
            external_framework_search_dirs: &[],
            in_target_native_dirs: &[],
            libs: &libs,
            allow_external_dylibs: true,
            max_external_static_bytes: 1024 * 1024,
            min_macos_version: None,
        };
        let aug = build_augmented_sysroot_windows_msvc(&base, &req).unwrap();
        assert_eq!(aug.digest, base.bundle.digest);
        assert_eq!(
            aug.metadata.ext_dirs,
            vec!["ext/0".to_string(), "ext/3".to_string()]
        );

        let ext_entries = crate::tree_bundle::decode_tree_bundle(
            aug.ext_bytes.as_deref().unwrap(),
            crate::tree_bundle::MAX_TREE_BUNDLE_EXTRACT_BYTES,
        )
        .unwrap();
        let entry_map: HashMap<&str, &crate::tree_bundle::TreeEntryKind> = ext_entries
            .iter()
            .map(|e| (e.rel_path.as_str(), &e.kind))
            .collect();
        assert!(matches!(
            entry_map.get("0/MyExt.Lib"),
            Some(crate::tree_bundle::TreeEntryKind::Regular { .. })
        ));
        assert!(matches!(
            entry_map.get("0/foo.dll.lib"),
            Some(crate::tree_bundle::TreeEntryKind::Regular { .. })
        ));
        assert_eq!(
            entry_map.get("0/foo.lib").copied(),
            Some(&crate::tree_bundle::TreeEntryKind::Symlink {
                target: "foo.dll.lib".to_string(),
            })
        );
        assert!(matches!(
            entry_map.get("0/libbar.a"),
            Some(crate::tree_bundle::TreeEntryKind::Regular { .. })
        ));
        assert_eq!(
            entry_map.get("0/bar.lib").copied(),
            Some(&crate::tree_bundle::TreeEntryKind::Symlink {
                target: "libbar.a".to_string(),
            })
        );
        assert!(matches!(
            entry_map.get("3/libucrt.lib"),
            Some(crate::tree_bundle::TreeEntryKind::Regular { .. })
        ));
        assert!(!entry_map.keys().any(|k| k.to_ascii_lowercase().contains("uuid")));

        // `allow_external_dylibs == false` rejects `ExternalLibKind::Dylib`
        let disallowed_req = AugmentedSysrootRequest {
            external_search_dirs: &search_dirs,
            external_framework_search_dirs: &[],
            in_target_native_dirs: &[],
            libs: &[ExternalLibRequest {
                kind: ExternalLibKind::Dylib,
                name: "foo".to_string(),
                verbatim: false,
            }],
            allow_external_dylibs: false,
            max_external_static_bytes: 1024 * 1024,
            min_macos_version: None,
        };
        assert!(matches!(
            build_augmented_sysroot_windows_msvc(&base, &disallowed_req),
            Err(ExternalSysrootError::DisallowedDylibForProcMacro { .. })
        ));

        // Framework rejection
        let fw_req = AugmentedSysrootRequest {
            external_search_dirs: &search_dirs,
            external_framework_search_dirs: &[],
            in_target_native_dirs: &[],
            libs: &[ExternalLibRequest {
                kind: ExternalLibKind::Framework,
                name: "Security".to_string(),
                verbatim: false,
            }],
            allow_external_dylibs: true,
            max_external_static_bytes: 1024 * 1024,
            min_macos_version: None,
        };
        assert!(matches!(
            build_augmented_sysroot_windows_msvc(&base, &fw_req),
            Err(ExternalSysrootError::InvalidLibrary { .. })
        ));

        // Thin archive rejection
        fs::write(ext0.join("thin.lib"), b"!<thin>\nfoo.obj/\n").unwrap();
        let thin_req = AugmentedSysrootRequest {
            external_search_dirs: &search_dirs,
            external_framework_search_dirs: &[],
            in_target_native_dirs: &[],
            libs: &[ExternalLibRequest {
                kind: ExternalLibKind::Static,
                name: "thin".to_string(),
                verbatim: false,
            }],
            allow_external_dylibs: true,
            max_external_static_bytes: 1024 * 1024,
            min_macos_version: None,
        };
        assert!(matches!(
            build_augmented_sysroot_windows_msvc(&base, &thin_req),
            Err(ExternalSysrootError::InvalidLibrary { .. })
        ));

        // StaticCapExceeded
        let cap_req = AugmentedSysrootRequest {
            external_search_dirs: &search_dirs,
            external_framework_search_dirs: &[],
            in_target_native_dirs: &[],
            libs: &[ExternalLibRequest {
                kind: ExternalLibKind::Static,
                name: "myext".to_string(),
                verbatim: false,
            }],
            allow_external_dylibs: true,
            max_external_static_bytes: 4,
            min_macos_version: None,
        };
        assert!(matches!(
            build_augmented_sysroot_windows_msvc(&base, &cap_req),
            Err(ExternalSysrootError::StaticCapExceeded { .. })
        ));

        // Backslash rejection in `validate_single_filename`
        let backslash_req = AugmentedSysrootRequest {
            external_search_dirs: &search_dirs,
            external_framework_search_dirs: &[],
            in_target_native_dirs: &[],
            libs: &[ExternalLibRequest {
                kind: ExternalLibKind::Static,
                name: "dir\\foo".to_string(),
                verbatim: true,
            }],
            allow_external_dylibs: true,
            max_external_static_bytes: 1024 * 1024,
            min_macos_version: None,
        };
        assert!(matches!(
            build_augmented_sysroot(&base, &backslash_req, &mut ElfStubCache::new()),
            Err(ExternalSysrootError::InvalidLibrary { .. })
        ));

        // Top-level `build_augmented_sysroot` dispatch works for `SysrootFlavor::WindowsMsvc`.
        let mut stub_cache = ElfStubCache::new();
        let dispatched = build_augmented_sysroot(&base, &req, &mut stub_cache).unwrap();
        assert_eq!(dispatched.ext_digest, aug.ext_digest);
    }
}
