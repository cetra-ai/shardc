use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::proto::{ClangTargetCapability, ClangToolchainInfo, DtltoClangBackend, ToolchainInfo};
use crate::worker::clang::{
    DEFAULT_CLANG_DIRS, DEFAULT_CLANG_NAMES, DEFAULT_DTLTO_CLANG_NAMES, DiscoveredClang,
    DiscoveredDtltoClang, discover_clang, discover_dtlto_clang_backends,
    dtlto_clang_search_dirs_with_env, is_executable_file,
};
use crate::worker::toolchain::{
    DEFAULT_DARWIN_DSYMUTIL_NAMES, DEFAULT_DARWIN_LLVM_AR_NAMES, DEFAULT_LLVM_TOOL_DIRS,
    DiscoveredToolchain, discover_darwin_dsymutil, discover_darwin_llvm_ar, discover_toolchains,
    is_executable_tool_file,
};

pub const DISCOVERY_CACHE_SCHEMA_VERSION: u32 = 6;

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FileFingerprint {
    pub size: u64,
    pub mtime_secs: i64,
    pub mtime_nanos: u32,
    /// Unix file mode bits (`std::os::unix::fs::PermissionsExt::mode()`), `0` on non-Unix.
    pub mode: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PathFingerprint {
    pub path: PathBuf,
    pub canonical_path: Option<PathBuf>,
    pub meta: Option<FileFingerprint>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ToolchainDirEntry {
    pub name: String,
    pub symlink_target: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct WorkerDiscoveryResult {
    pub toolchains: Vec<DiscoveredToolchain>,
    pub clang: Option<DiscoveredClang>,
    pub dsymutil_bin: Option<PathBuf>,
    pub llvm_ar_bin: Option<PathBuf>,
    pub dtlto_clang_backends: Vec<DiscoveredDtltoClang>,
    pub cache_hit: bool,
    pub cache_miss_reason: Option<String>,
}

pub(crate) struct DiscoveryProbes<'a> {
    pub rustc_toolchains: &'a (dyn Fn() -> Vec<DiscoveredToolchain> + Sync),
    pub clang: &'a (dyn Fn(Option<&Path>) -> Option<DiscoveredClang> + Sync),
    pub dsymutil: &'a (dyn Fn(Option<&Path>) -> Option<PathBuf> + Sync),
    pub llvm_ar: &'a (dyn Fn(Option<&Path>) -> Option<PathBuf> + Sync),
    pub dtlto_clang_backends: &'a (dyn Fn() -> Vec<DiscoveredDtltoClang> + Sync),
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct CachedToolchainInfo {
    rustc_release: String,
    commit_hash: String,
    commit_date: String,
    host_triple: String,
    llvm_version: String,
    target_triples: Vec<String>,
    cgu_sharding_supported: bool,
    supports_sysroot_lld_linking: bool,
    bitcode_sharding_supported: bool,
    llvm_targets: Vec<String>,
    parallel_frontend_supported: bool,
    cranelift_supported: bool,
    supports_darwin_lld_linking: bool,
    supports_msvc_lld_linking: bool,
    clippy_supported: bool,
    rustdoc_supported: bool,
    supports_bundled_rust_lld: bool,
    supports_dtlto_leader: bool,
}

impl From<&ToolchainInfo> for CachedToolchainInfo {
    fn from(info: &ToolchainInfo) -> Self {
        Self {
            rustc_release: info.rustc_release.clone(),
            commit_hash: info.commit_hash.clone(),
            commit_date: info.commit_date.clone(),
            host_triple: info.host_triple.clone(),
            llvm_version: info.llvm_version.clone(),
            target_triples: info.target_triples.clone(),
            cgu_sharding_supported: info.cgu_sharding_supported,
            supports_sysroot_lld_linking: info.supports_sysroot_lld_linking,
            bitcode_sharding_supported: info.bitcode_sharding_supported,
            llvm_targets: info.llvm_targets.clone(),
            parallel_frontend_supported: info.parallel_frontend_supported,
            cranelift_supported: info.cranelift_supported,
            supports_darwin_lld_linking: info.supports_darwin_lld_linking,
            supports_msvc_lld_linking: info.supports_msvc_lld_linking,
            clippy_supported: info.clippy_supported,
            rustdoc_supported: info.rustdoc_supported,
            supports_bundled_rust_lld: info.supports_bundled_rust_lld,
            supports_dtlto_leader: info.supports_dtlto_leader,
        }
    }
}

impl From<CachedToolchainInfo> for ToolchainInfo {
    fn from(info: CachedToolchainInfo) -> Self {
        Self {
            rustc_release: info.rustc_release,
            commit_hash: info.commit_hash,
            commit_date: info.commit_date,
            host_triple: info.host_triple,
            llvm_version: info.llvm_version,
            target_triples: info.target_triples,
            cgu_sharding_supported: info.cgu_sharding_supported,
            supports_sysroot_lld_linking: info.supports_sysroot_lld_linking,
            bitcode_sharding_supported: info.bitcode_sharding_supported,
            llvm_targets: info.llvm_targets,
            parallel_frontend_supported: info.parallel_frontend_supported,
            cranelift_supported: info.cranelift_supported,
            supports_darwin_lld_linking: info.supports_darwin_lld_linking,
            supports_msvc_lld_linking: info.supports_msvc_lld_linking,
            clippy_supported: info.clippy_supported,
            rustdoc_supported: info.rustdoc_supported,
            supports_bundled_rust_lld: info.supports_bundled_rust_lld,
            supports_dtlto_leader: info.supports_dtlto_leader,
            supports_fast_rmeta: false,
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct CachedToolchainEntry {
    info: CachedToolchainInfo,
    rustc_bin: PathBuf,
    clippy_bin: Option<PathBuf>,
    rustdoc_bin: Option<PathBuf>,
    lld_bin: Option<PathBuf>,
    darwin_lld_bin: Option<PathBuf>,
    msvc_lld_bin: Option<PathBuf>,
    llvm_lib_path: Option<PathBuf>,
    rustup_toolchain_name: Option<String>,
    rustc_bin_fp: PathFingerprint,
    clippy_bin_fp: PathFingerprint,
    rustdoc_bin_fp: PathFingerprint,
    llvm_lib_fp: Option<PathFingerprint>,
    sysroot_llvm_libs: Vec<PathFingerprint>,
    lld_candidates: Vec<PathFingerprint>,
    rustlib_targets: Vec<String>,
    rustlib_components_fp: Option<FileFingerprint>,
    codegen_backends: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct CachedClangInfo {
    clang_version: String,
    version_banner: String,
    supported_targets: Vec<String>,
    supported_languages: Vec<String>,
    #[serde(default)]
    target_capabilities: Vec<(String, Vec<String>)>,
}

impl From<&ClangToolchainInfo> for CachedClangInfo {
    fn from(info: &ClangToolchainInfo) -> Self {
        Self {
            clang_version: info.clang_version.clone(),
            version_banner: info.version_banner.clone(),
            supported_targets: info.supported_targets.clone(),
            supported_languages: info.supported_languages.clone(),
            target_capabilities: info
                .target_capabilities
                .iter()
                .map(|cap| (cap.target_triple.clone(), cap.languages.clone()))
                .collect(),
        }
    }
}

impl From<CachedClangInfo> for ClangToolchainInfo {
    fn from(info: CachedClangInfo) -> Self {
        Self {
            clang_version: info.clang_version,
            version_banner: info.version_banner,
            supported_targets: info.supported_targets,
            supported_languages: info.supported_languages,
            target_capabilities: info
                .target_capabilities
                .into_iter()
                .map(|(target_triple, languages)| ClangTargetCapability {
                    target_triple,
                    languages,
                })
                .collect(),
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct CachedClangEntry {
    clang_bin: PathBuf,
    info: CachedClangInfo,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct CachedDtltoClangEntry {
    clang_bin: PathBuf,
    llvm_major: u32,
    supported_targets: Vec<String>,
}

impl From<&DiscoveredDtltoClang> for CachedDtltoClangEntry {
    fn from(d: &DiscoveredDtltoClang) -> Self {
        Self {
            clang_bin: d.clang_bin.clone(),
            llvm_major: d.info.llvm_major,
            supported_targets: d.info.supported_targets.clone(),
        }
    }
}

impl From<CachedDtltoClangEntry> for DiscoveredDtltoClang {
    fn from(e: CachedDtltoClangEntry) -> Self {
        Self {
            clang_bin: e.clang_bin,
            info: DtltoClangBackend {
                llvm_major: e.llvm_major,
                supported_targets: e.supported_targets,
            },
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct DiscoveryCacheFile {
    schema_version: u32,
    shardc_version: String,
    shardc_exe_fp: Option<FileFingerprint>,
    rustup_home: Option<PathBuf>,
    rustup_settings_fp: Option<FileFingerprint>,
    rustup_toolchains: Vec<ToolchainDirEntry>,
    path_rustup_fp: Option<PathFingerprint>,
    path_rustc_fp: Option<PathFingerprint>,
    toolchains: Vec<CachedToolchainEntry>,
    configured_clang_path: Option<PathBuf>,
    clang_candidates: Vec<PathFingerprint>,
    clang: Option<CachedClangEntry>,
    configured_dsymutil_path: Option<PathBuf>,
    dsymutil_candidates: Vec<PathFingerprint>,
    dsymutil_bin: Option<PathBuf>,
    configured_llvm_ar_path: Option<PathBuf>,
    llvm_ar_candidates: Vec<PathFingerprint>,
    llvm_ar_bin: Option<PathBuf>,
    dtlto_clang_candidates: Vec<PathFingerprint>,
    dtlto_clang_backends: Vec<CachedDtltoClangEntry>,
}

struct SysrootFingerprints {
    clippy_bin_fp: PathFingerprint,
    rustdoc_bin_fp: PathFingerprint,
    sysroot_llvm_libs: Vec<PathFingerprint>,
    lld_candidates: Vec<PathFingerprint>,
    rustlib_targets: Vec<String>,
    rustlib_components_fp: Option<FileFingerprint>,
    codegen_backends: Vec<String>,
}

struct EnvSnapshot {
    shardc_exe_fp: Option<FileFingerprint>,
    rustup_home: Option<PathBuf>,
    rustup_settings_fp: Option<FileFingerprint>,
    rustup_toolchains: Vec<ToolchainDirEntry>,
    path_rustup_fp: Option<PathFingerprint>,
    path_rustc_fp: Option<PathFingerprint>,
    configured_clang_path: Option<PathBuf>,
    clang_candidates: Vec<PathFingerprint>,
    configured_dsymutil_path: Option<PathBuf>,
    dsymutil_candidates: Vec<PathFingerprint>,
    configured_llvm_ar_path: Option<PathBuf>,
    llvm_ar_candidates: Vec<PathFingerprint>,
    dtlto_clang_candidates: Vec<PathFingerprint>,
}

fn file_fingerprint(path: &Path) -> Option<FileFingerprint> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let size = meta.len();
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt as _;
        meta.permissions().mode()
    };
    #[cfg(not(unix))]
    let mode = 0;

    let (mtime_secs, mtime_nanos) = match meta.modified() {
        Ok(t) => match t.duration_since(std::time::UNIX_EPOCH) {
            Ok(d) => (d.as_secs() as i64, d.subsec_nanos()),
            Err(err) => {
                let d = err.duration();
                let secs = d.as_secs() as i64;
                let nanos = d.subsec_nanos();
                if nanos == 0 {
                    (-secs, 0)
                } else {
                    (-secs - 1, 1_000_000_000 - nanos)
                }
            }
        },
        Err(_) => return None,
    };

    Some(FileFingerprint {
        size,
        mtime_secs,
        mtime_nanos,
        mode,
    })
}

fn path_fingerprint(path: &Path) -> PathFingerprint {
    PathFingerprint {
        path: path.to_path_buf(),
        canonical_path: std::fs::canonicalize(path).ok(),
        meta: file_fingerprint(path),
    }
}

fn find_executable_in_path_with_env(
    name: &Path,
    env: &dyn Fn(&str) -> Option<OsString>,
) -> Option<PathBuf> {
    let path_env = env("PATH")?;
    for dir in std::env::split_paths(&path_env) {
        let candidate = dir.join(name);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn resolve_rustup_home(env: &dyn Fn(&str) -> Option<OsString>) -> Option<PathBuf> {
    if let Some(val) = env("RUSTUP_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(val));
    }
    let home = env("HOME").filter(|v| !v.is_empty())?;
    let candidate = PathBuf::from(home).join(".rustup");
    candidate.is_dir().then_some(candidate)
}

fn snapshot_rustup_toolchains(rustup_home: Option<&Path>) -> Vec<ToolchainDirEntry> {
    let Some(home) = rustup_home else {
        return Vec::new();
    };
    let Ok(entries) = std::fs::read_dir(home.join("toolchains")) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let symlink_target = std::fs::read_link(entry.path()).ok();
        out.push(ToolchainDirEntry {
            name,
            symlink_target,
        });
    }
    out.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.symlink_target.cmp(&b.symlink_target))
    });
    out
}

fn snapshot_path_tool(
    name: &str,
    env: &dyn Fn(&str) -> Option<OsString>,
) -> Option<PathFingerprint> {
    find_executable_in_path_with_env(Path::new(name), env).map(|p| path_fingerprint(&p))
}

fn snapshot_sysroot_fingerprints(
    rustc_bin: &Path,
    host_triple: &str,
) -> Option<SysrootFingerprints> {
    let sysroot = rustc_bin
        .parent()
        .and_then(Path::parent)
        .filter(|p| !p.as_os_str().is_empty())?;

    let mut llvm_lib_paths = Vec::new();
    if let Ok(entries) = std::fs::read_dir(sysroot.join("lib")) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("libLLVM.so."))
                && path.is_file()
            {
                llvm_lib_paths.push(path);
            }
        }
    }
    llvm_lib_paths.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
    let sysroot_llvm_libs = llvm_lib_paths
        .iter()
        .map(|p| path_fingerprint(p))
        .collect();

    let lld_paths = [
        sysroot
            .join("lib")
            .join("rustlib")
            .join(host_triple)
            .join("bin")
            .join("rust-lld"),
        sysroot
            .join("lib")
            .join("rustlib")
            .join(host_triple)
            .join("bin")
            .join("gcc-ld")
            .join("ld.lld"),
        PathBuf::from("/usr/bin/ld.lld"),
        PathBuf::from("/bin/ld.lld"),
        PathBuf::from("/usr/bin/ld64.lld"),
        PathBuf::from("/bin/ld64.lld"),
        PathBuf::from("/usr/bin/lld-link"),
        PathBuf::from("/bin/lld-link"),
    ];
    let lld_candidates = lld_paths.iter().map(|p| path_fingerprint(p)).collect();

    let rustlib_dir = sysroot.join("lib").join("rustlib");
    let mut rustlib_targets = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&rustlib_dir) {
        for entry in entries.flatten() {
            if entry.path().is_dir() {
                rustlib_targets.push(entry.file_name().to_string_lossy().into_owned());
            }
        }
    }
    rustlib_targets.sort();

    let rustlib_components_fp = file_fingerprint(&rustlib_dir.join("components"));

    let mut codegen_backends = Vec::new();
    let codegen_dir = rustlib_dir.join(host_triple).join("codegen-backends");
    if let Ok(entries) = std::fs::read_dir(&codegen_dir) {
        for entry in entries.flatten() {
            if entry.path().is_file() {
                codegen_backends.push(entry.file_name().to_string_lossy().into_owned());
            }
        }
    }
    codegen_backends.sort();

    let clippy_bin_fp = path_fingerprint(&sysroot.join("bin").join("clippy-driver"));
    let rustdoc_bin_fp = path_fingerprint(&sysroot.join("bin").join("rustdoc"));

    Some(SysrootFingerprints {
        clippy_bin_fp,
        rustdoc_bin_fp,
        sysroot_llvm_libs,
        lld_candidates,
        rustlib_targets,
        rustlib_components_fp,
        codegen_backends,
    })
}

fn snapshot_clang_candidates(
    configured: Option<&Path>,
    env: &dyn Fn(&str) -> Option<OsString>,
) -> Vec<PathFingerprint> {
    if let Some(p) = configured {
        if p.as_os_str().is_empty() {
            return Vec::new();
        }
        let resolved = if p.components().count() == 1 && !p.is_absolute() {
            let Some(found) = find_executable_in_path_with_env(p, env) else {
                return Vec::new();
            };
            found
        } else {
            p.to_path_buf()
        };
        let normalized = if resolved.is_absolute() {
            crate::client::classify::lexical_normalize(&resolved)
        } else {
            let Ok(cwd) = std::env::current_dir() else {
                return Vec::new();
            };
            crate::client::classify::lexical_normalize(&cwd.join(&resolved))
        };
        return vec![path_fingerprint(&normalized)];
    }

    let mut out = Vec::with_capacity(DEFAULT_CLANG_NAMES.len() * DEFAULT_CLANG_DIRS.len());
    for &name in DEFAULT_CLANG_NAMES {
        for &dir in DEFAULT_CLANG_DIRS {
            out.push(path_fingerprint(&Path::new(dir).join(name)));
        }
    }
    out
}

fn snapshot_dtlto_clang_candidates(
    env: &dyn Fn(&str) -> Option<OsString>,
) -> Vec<PathFingerprint> {
    let dirs = dtlto_clang_search_dirs_with_env(env);
    let mut out = Vec::with_capacity(DEFAULT_DTLTO_CLANG_NAMES.len() * dirs.len());
    for &name in DEFAULT_DTLTO_CLANG_NAMES {
        for dir in &dirs {
            out.push(path_fingerprint(&dir.join(name)));
        }
    }
    out
}

fn snapshot_llvm_tool_candidates(
    configured: Option<&Path>,
    names: &[&str],
    env: &dyn Fn(&str) -> Option<OsString>,
) -> Vec<PathFingerprint> {
    if let Some(p) = configured {
        if p.as_os_str().is_empty() {
            return Vec::new();
        }
        let resolved = if p.components().count() == 1 && !p.is_absolute() {
            let Some(found) = find_executable_in_path_with_env(p, env) else {
                return Vec::new();
            };
            found
        } else {
            p.to_path_buf()
        };
        return vec![path_fingerprint(&resolved)];
    }

    let path_dirs: Vec<PathBuf> = env("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    let mut out = Vec::new();
    for &name in names {
        for dir in path_dirs
            .iter()
            .map(PathBuf::as_path)
            .chain(DEFAULT_LLVM_TOOL_DIRS.iter().map(Path::new))
        {
            let candidate = dir.join(name);
            if is_executable_tool_file(&candidate) {
                out.push(path_fingerprint(&candidate));
            }
        }
    }
    out
}

fn capture_env_snapshot(
    clang_path: Option<&Path>,
    dsymutil_path: Option<&Path>,
    llvm_ar_path: Option<&Path>,
    env: &dyn Fn(&str) -> Option<OsString>,
    shardc_exe: Option<&Path>,
) -> EnvSnapshot {
    let rustup_home = resolve_rustup_home(env);
    let rustup_settings_fp = rustup_home
        .as_deref()
        .and_then(|h| file_fingerprint(&h.join("settings.toml")));
    let rustup_toolchains = snapshot_rustup_toolchains(rustup_home.as_deref());
    let path_rustup_fp = snapshot_path_tool("rustup", env);
    let path_rustc_fp = snapshot_path_tool("rustc", env);

    EnvSnapshot {
        shardc_exe_fp: shardc_exe.and_then(file_fingerprint),
        rustup_home,
        rustup_settings_fp,
        rustup_toolchains,
        path_rustup_fp,
        path_rustc_fp,
        configured_clang_path: clang_path.map(Path::to_path_buf),
        clang_candidates: snapshot_clang_candidates(clang_path, env),
        configured_dsymutil_path: dsymutil_path.map(Path::to_path_buf),
        dsymutil_candidates: snapshot_llvm_tool_candidates(
            dsymutil_path,
            DEFAULT_DARWIN_DSYMUTIL_NAMES,
            env,
        ),
        configured_llvm_ar_path: llvm_ar_path.map(Path::to_path_buf),
        llvm_ar_candidates: snapshot_llvm_tool_candidates(
            llvm_ar_path,
            DEFAULT_DARWIN_LLVM_AR_NAMES,
            env,
        ),
        dtlto_clang_candidates: snapshot_dtlto_clang_candidates(env),
    }
}

fn try_load_valid_cache(
    cache_path: &Path,
    snap: &EnvSnapshot,
) -> Result<WorkerDiscoveryResult, String> {
    let bytes = std::fs::read(cache_path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            "cache file missing".to_string()
        } else {
            format!("cache read failed: {err}")
        }
    })?;
    let file: DiscoveryCacheFile =
        serde_json::from_slice(&bytes).map_err(|err| format!("invalid cache JSON: {err}"))?;

    if file.schema_version != DISCOVERY_CACHE_SCHEMA_VERSION {
        return Err(format!(
            "schema version mismatch (cached={}, expected={DISCOVERY_CACHE_SCHEMA_VERSION})",
            file.schema_version
        ));
    }
    if file.shardc_version != env!("CARGO_PKG_VERSION") {
        return Err("shardc version mismatch".to_string());
    }
    if file.shardc_exe_fp != snap.shardc_exe_fp {
        return Err("shardc binary fingerprint changed".to_string());
    }
    if file.rustup_home != snap.rustup_home {
        return Err("rustup home changed".to_string());
    }
    if file.rustup_settings_fp != snap.rustup_settings_fp {
        return Err("rustup settings.toml changed".to_string());
    }
    if file.rustup_toolchains != snap.rustup_toolchains {
        return Err("rustup toolchains directory changed".to_string());
    }
    if file.path_rustup_fp != snap.path_rustup_fp {
        return Err("PATH rustup binary changed".to_string());
    }
    if file.path_rustc_fp != snap.path_rustc_fp {
        return Err("PATH rustc binary changed".to_string());
    }

    let mut toolchains = Vec::with_capacity(file.toolchains.len());
    for entry in file.toolchains {
        if entry.rustc_bin_fp.meta.is_none()
            || entry.rustc_bin_fp != path_fingerprint(&entry.rustc_bin)
        {
            return Err(format!(
                "rustc binary fingerprint changed for {}",
                entry.rustc_bin.display()
            ));
        }
        if entry.llvm_lib_path.is_some() {
            if !entry
                .llvm_lib_fp
                .as_ref()
                .is_some_and(|fp| fp.meta.is_some())
            {
                return Err(format!(
                    "cached llvm_lib_fp missing metadata for {}",
                    entry.rustc_bin.display()
                ));
            }
        } else if entry.llvm_lib_fp.is_some() {
            return Err(format!(
                "cached llvm_lib_fp unexpected for {}",
                entry.rustc_bin.display()
            ));
        }
        if entry.llvm_lib_fp != entry.llvm_lib_path.as_deref().map(path_fingerprint) {
            return Err(format!(
                "llvm_lib fingerprint changed for {}",
                entry.rustc_bin.display()
            ));
        }
        let Some(sysroot_fp) =
            snapshot_sysroot_fingerprints(&entry.rustc_bin, &entry.info.host_triple)
        else {
            return Err(format!(
                "invalid sysroot path for {}",
                entry.rustc_bin.display()
            ));
        };
        if entry.sysroot_llvm_libs != sysroot_fp.sysroot_llvm_libs {
            return Err(format!(
                "sysroot libLLVM changed for {}",
                entry.rustc_bin.display()
            ));
        }
        if entry.lld_candidates != sysroot_fp.lld_candidates {
            return Err(format!(
                "sysroot/system lld candidates changed for {}",
                entry.rustc_bin.display()
            ));
        }
        if entry.rustlib_targets != sysroot_fp.rustlib_targets {
            return Err(format!(
                "rustlib targets changed for {}",
                entry.rustc_bin.display()
            ));
        }
        if entry.rustlib_components_fp != sysroot_fp.rustlib_components_fp {
            return Err(format!(
                "rustlib components manifest changed for {}",
                entry.rustc_bin.display()
            ));
        }
        if entry.clippy_bin_fp != sysroot_fp.clippy_bin_fp {
            return Err(format!(
                "sysroot clippy-driver changed for {}",
                entry.rustc_bin.display()
            ));
        }
        if let Some(ref bin) = entry.clippy_bin
            && !is_executable_tool_file(bin)
        {
            return Err(format!(
                "cached clippy-driver binary is no longer executable: {}",
                bin.display()
            ));
        }
        if entry.rustdoc_bin_fp != sysroot_fp.rustdoc_bin_fp {
            return Err(format!(
                "sysroot rustdoc changed for {}",
                entry.rustc_bin.display()
            ));
        }
        if let Some(ref bin) = entry.rustdoc_bin
            && !is_executable_tool_file(bin)
        {
            return Err(format!(
                "cached rustdoc binary is no longer executable: {}",
                bin.display()
            ));
        }
        if entry.codegen_backends != sysroot_fp.codegen_backends {
            return Err(format!(
                "codegen-backends changed for {}",
                entry.rustc_bin.display()
            ));
        }

        toolchains.push(DiscoveredToolchain {
            info: entry.info.into(),
            rustc_bin: entry.rustc_bin,
            clippy_bin: entry.clippy_bin,
            rustdoc_bin: entry.rustdoc_bin,
            cgu_plugin_path: None,
            lld_bin: entry.lld_bin,
            darwin_lld_bin: entry.darwin_lld_bin,
            msvc_lld_bin: entry.msvc_lld_bin,
            llvm_lib_path: entry.llvm_lib_path,
            rustup_toolchain_name: entry.rustup_toolchain_name,
        });
    }

    if file.configured_clang_path != snap.configured_clang_path
        || file.clang_candidates != snap.clang_candidates
    {
        return Err("clang configuration or candidates changed".to_string());
    }
    if file.configured_dsymutil_path != snap.configured_dsymutil_path
        || file.dsymutil_candidates != snap.dsymutil_candidates
    {
        return Err("dsymutil configuration or candidates changed".to_string());
    }
    if file.configured_llvm_ar_path != snap.configured_llvm_ar_path
        || file.llvm_ar_candidates != snap.llvm_ar_candidates
    {
        return Err("llvm-ar configuration or candidates changed".to_string());
    }
    if file.dtlto_clang_candidates != snap.dtlto_clang_candidates {
        return Err("dtlto clang candidates changed".to_string());
    }

    let clang = match file.clang {
        Some(c) => {
            if !is_executable_file(&c.clang_bin) {
                return Err(format!(
                    "cached clang binary is no longer executable: {}",
                    c.clang_bin.display()
                ));
            }
            Some(DiscoveredClang {
                clang_bin: c.clang_bin,
                info: c.info.into(),
            })
        }
        None => None,
    };

    let mut dtlto_clang_backends = Vec::with_capacity(file.dtlto_clang_backends.len());
    for entry in file.dtlto_clang_backends {
        if !is_executable_file(&entry.clang_bin) {
            return Err(format!(
                "cached dtlto clang binary is no longer executable: {}",
                entry.clang_bin.display()
            ));
        }
        dtlto_clang_backends.push(DiscoveredDtltoClang::from(entry));
    }

    if let Some(ref bin) = file.dsymutil_bin
        && !is_executable_tool_file(bin)
    {
        return Err(format!(
            "cached dsymutil binary is no longer executable: {}",
            bin.display()
        ));
    }
    if let Some(ref bin) = file.llvm_ar_bin
        && !is_executable_tool_file(bin)
    {
        return Err(format!(
            "cached llvm-ar binary is no longer executable: {}",
            bin.display()
        ));
    }

    Ok(WorkerDiscoveryResult {
        toolchains,
        clang,
        dsymutil_bin: file.dsymutil_bin,
        llvm_ar_bin: file.llvm_ar_bin,
        dtlto_clang_backends,
        cache_hit: true,
        cache_miss_reason: None,
    })
}

fn build_cache_file(
    snap: &EnvSnapshot,
    toolchains: &[DiscoveredToolchain],
    clang: Option<&DiscoveredClang>,
    dsymutil_bin: Option<&Path>,
    llvm_ar_bin: Option<&Path>,
    dtlto_clang_backends: &[DiscoveredDtltoClang],
) -> anyhow::Result<DiscoveryCacheFile> {
    let mut cached_toolchains = Vec::with_capacity(toolchains.len());
    for tc in toolchains {
        let rustc_bin_fp = path_fingerprint(&tc.rustc_bin);
        anyhow::ensure!(
            rustc_bin_fp.meta.is_some(),
            "cannot cache toolchain with missing rustc binary metadata: {}",
            tc.rustc_bin.display()
        );
        let llvm_lib_fp = tc.llvm_lib_path.as_deref().map(path_fingerprint);
        if tc.llvm_lib_path.is_some() {
            anyhow::ensure!(
                llvm_lib_fp.as_ref().is_some_and(|fp| fp.meta.is_some()),
                "cannot cache toolchain with missing llvm_lib metadata: {}",
                tc.rustc_bin.display()
            );
        }
        let sysroot_fp = snapshot_sysroot_fingerprints(&tc.rustc_bin, &tc.info.host_triple)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "cannot cache toolchain without valid sysroot parent: {}",
                    tc.rustc_bin.display()
                )
            })?;
        cached_toolchains.push(CachedToolchainEntry {
            info: CachedToolchainInfo::from(&tc.info),
            rustc_bin: tc.rustc_bin.clone(),
            clippy_bin: tc.clippy_bin.clone(),
            rustdoc_bin: tc.rustdoc_bin.clone(),
            lld_bin: tc.lld_bin.clone(),
            darwin_lld_bin: tc.darwin_lld_bin.clone(),
            msvc_lld_bin: tc.msvc_lld_bin.clone(),
            llvm_lib_path: tc.llvm_lib_path.clone(),
            rustup_toolchain_name: tc.rustup_toolchain_name.clone(),
            rustc_bin_fp,
            clippy_bin_fp: sysroot_fp.clippy_bin_fp,
            rustdoc_bin_fp: sysroot_fp.rustdoc_bin_fp,
            llvm_lib_fp,
            sysroot_llvm_libs: sysroot_fp.sysroot_llvm_libs,
            lld_candidates: sysroot_fp.lld_candidates,
            rustlib_targets: sysroot_fp.rustlib_targets,
            rustlib_components_fp: sysroot_fp.rustlib_components_fp,
            codegen_backends: sysroot_fp.codegen_backends,
        });
    }

    Ok(DiscoveryCacheFile {
        schema_version: DISCOVERY_CACHE_SCHEMA_VERSION,
        shardc_version: env!("CARGO_PKG_VERSION").to_string(),
        shardc_exe_fp: snap.shardc_exe_fp.clone(),
        rustup_home: snap.rustup_home.clone(),
        rustup_settings_fp: snap.rustup_settings_fp.clone(),
        rustup_toolchains: snap.rustup_toolchains.clone(),
        path_rustup_fp: snap.path_rustup_fp.clone(),
        path_rustc_fp: snap.path_rustc_fp.clone(),
        toolchains: cached_toolchains,
        configured_clang_path: snap.configured_clang_path.clone(),
        clang_candidates: snap.clang_candidates.clone(),
        clang: clang.map(|c| CachedClangEntry {
            clang_bin: c.clang_bin.clone(),
            info: CachedClangInfo::from(&c.info),
        }),
        configured_dsymutil_path: snap.configured_dsymutil_path.clone(),
        dsymutil_candidates: snap.dsymutil_candidates.clone(),
        dsymutil_bin: dsymutil_bin.map(Path::to_path_buf),
        configured_llvm_ar_path: snap.configured_llvm_ar_path.clone(),
        llvm_ar_candidates: snap.llvm_ar_candidates.clone(),
        llvm_ar_bin: llvm_ar_bin.map(Path::to_path_buf),
        dtlto_clang_candidates: snap.dtlto_clang_candidates.clone(),
        dtlto_clang_backends: dtlto_clang_backends
            .iter()
            .map(CachedDtltoClangEntry::from)
            .collect(),
    })
}

fn write_cache_atomic(cache_path: &Path, cache_file: &DiscoveryCacheFile) -> anyhow::Result<()> {
    if let Some(parent) = cache_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(cache_file)?;
    let seq = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut tmp_os = cache_path.as_os_str().to_os_string();
    tmp_os.push(format!(".tmp.{}.{seq}", std::process::id()));
    let tmp_path = PathBuf::from(tmp_os);

    if let Err(err) = std::fs::write(&tmp_path, &bytes) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    if let Err(err) = std::fs::rename(&tmp_path, cache_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    Ok(())
}

fn run_probes_in_parallel(
    probes: &DiscoveryProbes<'_>,
    clang_path: Option<&Path>,
    dsymutil_path: Option<&Path>,
    llvm_ar_path: Option<&Path>,
) -> (
    Vec<DiscoveredToolchain>,
    Option<DiscoveredClang>,
    Option<PathBuf>,
    Option<PathBuf>,
    Vec<DiscoveredDtltoClang>,
) {
    std::thread::scope(|s| {
        let h_tc = s.spawn(|| (probes.rustc_toolchains)());
        let h_clang = s.spawn(|| (probes.clang)(clang_path));
        let h_dsym = s.spawn(|| (probes.dsymutil)(dsymutil_path));
        let h_ar = s.spawn(|| (probes.llvm_ar)(llvm_ar_path));
        let h_dtlto = s.spawn(|| (probes.dtlto_clang_backends)());
        (
            h_tc.join().expect("rustc toolchains probe thread panicked"),
            h_clang.join().expect("clang probe thread panicked"),
            h_dsym.join().expect("dsymutil probe thread panicked"),
            h_ar.join().expect("llvm-ar probe thread panicked"),
            h_dtlto
                .join()
                .expect("dtlto clang backends probe thread panicked"),
        )
    })
}

/// Loads and validates `cache_path` (when `Some` and `!force_refresh`).
/// On cache hit, returns immediately using only `stat`/`readdir`/`read_link` syscalls.
/// On cache miss (or `force_refresh`), runs full discovery in parallel and atomically
/// writes the fresh cache to `cache_path` (best-effort when `fail_on_write_error == false`).
pub fn discover_worker_capabilities_cached(
    cache_path: Option<&Path>,
    clang_path: Option<&Path>,
    dsymutil_path: Option<&Path>,
    llvm_ar_path: Option<&Path>,
    force_refresh: bool,
    fail_on_write_error: bool,
) -> anyhow::Result<WorkerDiscoveryResult> {
    let probes = DiscoveryProbes {
        rustc_toolchains: &discover_toolchains,
        clang: &discover_clang,
        dsymutil: &discover_darwin_dsymutil,
        llvm_ar: &discover_darwin_llvm_ar,
        dtlto_clang_backends: &discover_dtlto_clang_backends,
    };
    let current_exe = std::env::current_exe().ok();
    discover_worker_capabilities_with_probes(
        cache_path,
        clang_path,
        dsymutil_path,
        llvm_ar_path,
        force_refresh,
        fail_on_write_error,
        &|k| std::env::var_os(k),
        current_exe.as_deref(),
        &probes,
    )
}

/// Testable entry point with injected env lookup (safe under Rust 2024 parallel tests),
/// explicit `shardc_exe` path (normally `std::env::current_exe().ok()`), and probe closures.
#[allow(clippy::too_many_arguments)]
pub(crate) fn discover_worker_capabilities_with_probes(
    cache_path: Option<&Path>,
    clang_path: Option<&Path>,
    dsymutil_path: Option<&Path>,
    llvm_ar_path: Option<&Path>,
    force_refresh: bool,
    fail_on_write_error: bool,
    env: &(dyn Fn(&str) -> Option<OsString> + Sync),
    shardc_exe: Option<&Path>,
    probes: &DiscoveryProbes<'_>,
) -> anyhow::Result<WorkerDiscoveryResult> {
    let Some(cache_path) = cache_path else {
        let (toolchains, clang, dsymutil_bin, llvm_ar_bin, dtlto_clang_backends) =
            run_probes_in_parallel(probes, clang_path, dsymutil_path, llvm_ar_path);
        return Ok(WorkerDiscoveryResult {
            toolchains,
            clang,
            dsymutil_bin,
            llvm_ar_bin,
            dtlto_clang_backends,
            cache_hit: false,
            cache_miss_reason: Some("cache disabled".to_string()),
        });
    };

    let snap = capture_env_snapshot(clang_path, dsymutil_path, llvm_ar_path, env, shardc_exe);
    let miss_reason = if force_refresh {
        "force refresh".to_string()
    } else {
        match try_load_valid_cache(cache_path, &snap) {
            Ok(result) => return Ok(result),
            Err(reason) => reason,
        }
    };

    let (toolchains, clang, dsymutil_bin, llvm_ar_bin, dtlto_clang_backends) =
        run_probes_in_parallel(probes, clang_path, dsymutil_path, llvm_ar_path);

    match build_cache_file(
        &snap,
        &toolchains,
        clang.as_ref(),
        dsymutil_bin.as_deref(),
        llvm_ar_bin.as_deref(),
        &dtlto_clang_backends,
    )
    .and_then(|cache_file| write_cache_atomic(cache_path, &cache_file))
    {
        Ok(()) => {}
        Err(err) if fail_on_write_error => return Err(err),
        Err(err) => {
            tracing::debug!(
                error = %err,
                cache_path = %cache_path.display(),
                "best-effort worker discovery cache write failed"
            );
        }
    }

    Ok(WorkerDiscoveryResult {
        toolchains,
        clang,
        dsymutil_bin,
        llvm_ar_bin,
        dtlto_clang_backends,
        cache_hit: false,
        cache_miss_reason: Some(miss_reason),
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::atomic::AtomicUsize;

    use super::*;

    struct FakeEnvFixture {
        _tmp: tempfile::TempDir,
        cache_path: PathBuf,
        shardc_exe: PathBuf,
        rustup_home: PathBuf,
        path_dir: PathBuf,
        sysroot: PathBuf,
        rustc_bin: PathBuf,
        llvm_lib_path: PathBuf,
        lld_bin: PathBuf,
        clang_bin: PathBuf,
        dsymutil_bin: PathBuf,
        llvm_ar_bin: PathBuf,
        host_triple: String,
    }

    fn write_exec_file(path: &Path, contents: &[u8]) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, contents).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    impl FakeEnvFixture {
        fn new() -> Self {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path();
            let host_triple = "x86_64-unknown-linux-gnu".to_string();

            let cache_path = root.join("cache").join("discovery-cache.json");
            let shardc_exe = root.join("bin").join("shardc");
            write_exec_file(&shardc_exe, b"shardc-v1");

            let rustup_home = root.join("rustup");
            std::fs::create_dir_all(rustup_home.join("toolchains").join("stable-x86_64")).unwrap();
            std::fs::write(rustup_home.join("settings.toml"), "version = \"12\"\n").unwrap();

            let path_dir = root.join("path_bin");
            write_exec_file(&path_dir.join("rustup"), b"rustup-proxy");
            write_exec_file(&path_dir.join("rustc"), b"rustc-proxy");

            let sysroot = rustup_home.join("toolchains").join("stable-x86_64");
            let rustc_bin = sysroot.join("bin").join("rustc");
            write_exec_file(&rustc_bin, b"real-rustc-v1");

            let llvm_lib_path = sysroot.join("lib").join("libLLVM.so.20");
            write_exec_file(&llvm_lib_path, b"elf-llvm-20");

            let lld_bin = sysroot
                .join("lib")
                .join("rustlib")
                .join(&host_triple)
                .join("bin")
                .join("rust-lld");
            write_exec_file(&lld_bin, b"rust-lld");

            std::fs::create_dir_all(sysroot.join("lib").join("rustlib").join(&host_triple)).unwrap();
            std::fs::write(
                sysroot.join("lib").join("rustlib").join("components"),
                "rustc\nrust-std-x86_64-unknown-linux-gnu\n",
            )
            .unwrap();
            std::fs::create_dir_all(
                sysroot
                    .join("lib")
                    .join("rustlib")
                    .join(&host_triple)
                    .join("codegen-backends"),
            )
            .unwrap();

            let clang_bin = root.join("tools").join("clang-20");
            write_exec_file(&clang_bin, b"clang-20");
            let dsymutil_bin = root.join("tools").join("dsymutil");
            write_exec_file(&dsymutil_bin, b"dsymutil");
            let llvm_ar_bin = root.join("tools").join("llvm-ar");
            write_exec_file(&llvm_ar_bin, b"llvm-ar");

            Self {
                _tmp: tmp,
                cache_path,
                shardc_exe,
                rustup_home,
                path_dir,
                sysroot,
                rustc_bin,
                llvm_lib_path,
                lld_bin,
                clang_bin,
                dsymutil_bin,
                llvm_ar_bin,
                host_triple,
            }
        }

        fn env_map(&self) -> HashMap<String, OsString> {
            let mut m = HashMap::new();
            m.insert(
                "RUSTUP_HOME".to_string(),
                self.rustup_home.as_os_str().to_os_string(),
            );
            m.insert(
                "PATH".to_string(),
                self.path_dir.as_os_str().to_os_string(),
            );
            m
        }

        fn sample_toolchain(&self) -> DiscoveredToolchain {
            DiscoveredToolchain {
                info: ToolchainInfo {
                    rustc_release: "1.86.0".to_string(),
                    commit_hash: "0".repeat(40),
                    commit_date: "2025-04-03".to_string(),
                    host_triple: self.host_triple.clone(),
                    llvm_version: "20.1.0".to_string(),
                    target_triples: vec![self.host_triple.clone()],
                    cgu_sharding_supported: false,
                    supports_sysroot_lld_linking: true,
                    bitcode_sharding_supported: true,
                    llvm_targets: vec!["x86_64".to_string()],
                    parallel_frontend_supported: false,
                    cranelift_supported: false,
                    supports_darwin_lld_linking: false,
                    supports_msvc_lld_linking: false,
                    clippy_supported: false,
                    rustdoc_supported: false,
                    supports_bundled_rust_lld: false,
                    supports_dtlto_leader: false,
                    supports_fast_rmeta: false,
                },
                rustc_bin: self.rustc_bin.clone(),
                clippy_bin: None,
                rustdoc_bin: None,
                cgu_plugin_path: None,
                lld_bin: Some(self.lld_bin.clone()),
                darwin_lld_bin: None,
                msvc_lld_bin: None,
                llvm_lib_path: Some(self.llvm_lib_path.clone()),
                rustup_toolchain_name: Some("stable-x86_64".to_string()),
            }
        }

        fn sample_clang(&self) -> DiscoveredClang {
            DiscoveredClang {
                clang_bin: self.clang_bin.clone(),
                info: ClangToolchainInfo {
                    clang_version: "20.1.0".to_string(),
                    version_banner: "clang version 20.1.0".to_string(),
                    supported_targets: vec![self.host_triple.clone()],
                    supported_languages: vec!["c".to_string(), "c++".to_string()],
                    target_capabilities: vec![ClangTargetCapability {
                        target_triple: self.host_triple.clone(),
                        languages: vec!["c".to_string(), "c++".to_string()],
                    }],
                },
            }
        }
    }

    struct ProbeCounters {
        tc: AtomicUsize,
        clang: AtomicUsize,
        dsymutil: AtomicUsize,
        llvm_ar: AtomicUsize,
    }

    impl ProbeCounters {
        fn new() -> Self {
            Self {
                tc: AtomicUsize::new(0),
                clang: AtomicUsize::new(0),
                dsymutil: AtomicUsize::new(0),
                llvm_ar: AtomicUsize::new(0),
            }
        }

        fn counts(&self) -> (usize, usize, usize, usize) {
            (
                self.tc.load(Ordering::SeqCst),
                self.clang.load(Ordering::SeqCst),
                self.dsymutil.load(Ordering::SeqCst),
                self.llvm_ar.load(Ordering::SeqCst),
            )
        }
    }

    fn run_with_fixture(
        fix: &FakeEnvFixture,
        env_map: &HashMap<String, OsString>,
        counters: &ProbeCounters,
        clang_path: Option<&Path>,
        dsymutil_path: Option<&Path>,
        llvm_ar_path: Option<&Path>,
        force_refresh: bool,
    ) -> anyhow::Result<WorkerDiscoveryResult> {
        let tc = fix.sample_toolchain();
        let cl = fix.sample_clang();
        let dsym = fix.dsymutil_bin.clone();
        let ar = fix.llvm_ar_bin.clone();
        let probes = DiscoveryProbes {
            rustc_toolchains: &|| {
                counters.tc.fetch_add(1, Ordering::SeqCst);
                vec![tc.clone()]
            },
            clang: &|p| {
                counters.clang.fetch_add(1, Ordering::SeqCst);
                if p.is_some_and(|path| path.as_os_str().is_empty() || !is_executable_file(path)) {
                    None
                } else {
                    Some(cl.clone())
                }
            },
            dsymutil: &|p| {
                counters.dsymutil.fetch_add(1, Ordering::SeqCst);
                if p.is_some_and(|path| path.as_os_str().is_empty()) {
                    None
                } else {
                    Some(dsym.clone())
                }
            },
            llvm_ar: &|p| {
                counters.llvm_ar.fetch_add(1, Ordering::SeqCst);
                if p.is_some_and(|path| path.as_os_str().is_empty()) {
                    None
                } else {
                    Some(ar.clone())
                }
            },
            dtlto_clang_backends: &Vec::new,
        };
        discover_worker_capabilities_with_probes(
            Some(&fix.cache_path),
            clang_path,
            dsymutil_path,
            llvm_ar_path,
            force_refresh,
            true,
            &|k| env_map.get(k).cloned(),
            Some(&fix.shardc_exe),
            &probes,
        )
    }

    #[test]
    fn discovery_cache_hit_skips_all_probes() {
        let fix = FakeEnvFixture::new();
        let env = fix.env_map();
        let counters = ProbeCounters::new();

        let first = run_with_fixture(
            &fix,
            &env,
            &counters,
            Some(&fix.clang_bin),
            Some(&fix.dsymutil_bin),
            Some(&fix.llvm_ar_bin),
            false,
        )
        .unwrap();
        assert!(!first.cache_hit);
        assert_eq!(counters.counts(), (1, 1, 1, 1));

        let second = run_with_fixture(
            &fix,
            &env,
            &counters,
            Some(&fix.clang_bin),
            Some(&fix.dsymutil_bin),
            Some(&fix.llvm_ar_bin),
            false,
        )
        .unwrap();
        assert!(second.cache_hit);
        assert!(second.cache_miss_reason.is_none());
        assert_eq!(counters.counts(), (1, 1, 1, 1));
        assert_eq!(second.toolchains.len(), first.toolchains.len());
        assert_eq!(second.toolchains[0].rustc_bin, first.toolchains[0].rustc_bin);
        assert_eq!(second.toolchains[0].info, first.toolchains[0].info);
        assert_eq!(
            second.clang.as_ref().map(|c| &c.clang_bin),
            first.clang.as_ref().map(|c| &c.clang_bin)
        );
        assert_eq!(
            second.clang.as_ref().map(|c| &c.info),
            first.clang.as_ref().map(|c| &c.info)
        );
        assert_eq!(second.dsymutil_bin, first.dsymutil_bin);
        assert_eq!(second.llvm_ar_bin, first.llvm_ar_bin);
    }

    #[test]
    fn discovery_cache_invalidates_on_rustc_mtime_or_size_change() {
        let fix = FakeEnvFixture::new();
        let env = fix.env_map();
        let counters = ProbeCounters::new();

        run_with_fixture(
            &fix,
            &env,
            &counters,
            Some(&fix.clang_bin),
            Some(&fix.dsymutil_bin),
            Some(&fix.llvm_ar_bin),
            false,
        )
        .unwrap();
        assert_eq!(counters.counts(), (1, 1, 1, 1));

        write_exec_file(&fix.rustc_bin, b"real-rustc-v2-longer");
        let after = run_with_fixture(
            &fix,
            &env,
            &counters,
            Some(&fix.clang_bin),
            Some(&fix.dsymutil_bin),
            Some(&fix.llvm_ar_bin),
            false,
        )
        .unwrap();
        assert!(!after.cache_hit);
        assert_eq!(counters.counts(), (2, 2, 2, 2));
    }

    #[cfg(unix)]
    #[test]
    fn discovery_cache_invalidates_on_chmod_mode_change() {
        use std::os::unix::fs::PermissionsExt as _;

        let fix = FakeEnvFixture::new();
        let env = fix.env_map();
        let counters = ProbeCounters::new();

        // Start with non-executable clang binary.
        std::fs::set_permissions(&fix.clang_bin, std::fs::Permissions::from_mode(0o644)).unwrap();
        let first = run_with_fixture(
            &fix,
            &env,
            &counters,
            Some(&fix.clang_bin),
            Some(&fix.dsymutil_bin),
            Some(&fix.llvm_ar_bin),
            false,
        )
        .unwrap();
        assert!(!first.cache_hit);
        assert!(first.clang.is_none());
        assert_eq!(counters.counts(), (1, 1, 1, 1));

        // chmod +x without changing file size or contents.
        std::fs::set_permissions(&fix.clang_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let second = run_with_fixture(
            &fix,
            &env,
            &counters,
            Some(&fix.clang_bin),
            Some(&fix.dsymutil_bin),
            Some(&fix.llvm_ar_bin),
            false,
        )
        .unwrap();
        assert!(!second.cache_hit);
        assert!(second.clang.is_some());
        assert_eq!(counters.counts(), (2, 2, 2, 2));
    }

    #[test]
    fn discovery_cache_invalidates_on_added_or_removed_rustlib_target_or_components() {
        let fix = FakeEnvFixture::new();
        let env = fix.env_map();
        let counters = ProbeCounters::new();

        run_with_fixture(
            &fix,
            &env,
            &counters,
            Some(&fix.clang_bin),
            Some(&fix.dsymutil_bin),
            Some(&fix.llvm_ar_bin),
            false,
        )
        .unwrap();

        let new_target_dir = fix
            .sysroot
            .join("lib")
            .join("rustlib")
            .join("aarch64-unknown-linux-gnu");
        std::fs::create_dir_all(&new_target_dir).unwrap();
        let res1 = run_with_fixture(
            &fix,
            &env,
            &counters,
            Some(&fix.clang_bin),
            Some(&fix.dsymutil_bin),
            Some(&fix.llvm_ar_bin),
            false,
        )
        .unwrap();
        assert!(!res1.cache_hit);
        assert_eq!(counters.counts(), (2, 2, 2, 2));

        std::fs::write(
            fix.sysroot.join("lib").join("rustlib").join("components"),
            "rustc\nrust-std-x86_64-unknown-linux-gnu\nrust-std-aarch64-unknown-linux-gnu\n",
        )
        .unwrap();
        let res2 = run_with_fixture(
            &fix,
            &env,
            &counters,
            Some(&fix.clang_bin),
            Some(&fix.dsymutil_bin),
            Some(&fix.llvm_ar_bin),
            false,
        )
        .unwrap();
        assert!(!res2.cache_hit);
        assert_eq!(counters.counts(), (3, 3, 3, 3));
    }

    #[test]
    fn discovery_cache_invalidates_on_codegen_backend_or_llvm_lib_change() {
        let fix = FakeEnvFixture::new();
        let env = fix.env_map();
        let counters = ProbeCounters::new();

        run_with_fixture(
            &fix,
            &env,
            &counters,
            Some(&fix.clang_bin),
            Some(&fix.dsymutil_bin),
            Some(&fix.llvm_ar_bin),
            false,
        )
        .unwrap();

        let backend_file = fix
            .sysroot
            .join("lib")
            .join("rustlib")
            .join(&fix.host_triple)
            .join("codegen-backends")
            .join("librustc_codegen_cranelift-2025.so");
        write_exec_file(&backend_file, b"cranelift");
        let res1 = run_with_fixture(
            &fix,
            &env,
            &counters,
            Some(&fix.clang_bin),
            Some(&fix.dsymutil_bin),
            Some(&fix.llvm_ar_bin),
            false,
        )
        .unwrap();
        assert!(!res1.cache_hit);
        assert_eq!(counters.counts(), (2, 2, 2, 2));

        write_exec_file(&fix.llvm_lib_path, b"elf-llvm-20-updated");
        let res2 = run_with_fixture(
            &fix,
            &env,
            &counters,
            Some(&fix.clang_bin),
            Some(&fix.dsymutil_bin),
            Some(&fix.llvm_ar_bin),
            false,
        )
        .unwrap();
        assert!(!res2.cache_hit);
        assert_eq!(counters.counts(), (3, 3, 3, 3));
    }

    #[test]
    fn discovery_cache_invalidates_on_rustup_toolchain_dir_or_path_change() {
        let mut fix = FakeEnvFixture::new();
        let mut env = fix.env_map();
        let counters = ProbeCounters::new();

        run_with_fixture(
            &fix,
            &env,
            &counters,
            Some(&fix.clang_bin),
            Some(&fix.dsymutil_bin),
            Some(&fix.llvm_ar_bin),
            false,
        )
        .unwrap();

        // Adding a toolchain directory in RUSTUP_HOME/toolchains invalidates.
        std::fs::create_dir_all(fix.rustup_home.join("toolchains").join("nightly-2025-04-01"))
            .unwrap();
        let res1 = run_with_fixture(
            &fix,
            &env,
            &counters,
            Some(&fix.clang_bin),
            Some(&fix.dsymutil_bin),
            Some(&fix.llvm_ar_bin),
            false,
        )
        .unwrap();
        assert!(!res1.cache_hit);
        assert_eq!(counters.counts(), (2, 2, 2, 2));

        // Repointing a symlink in RUSTUP_HOME/toolchains invalidates.
        #[cfg(unix)]
        {
            let link_path = fix.rustup_home.join("toolchains").join("linked-tc");
            let target_a = fix._tmp.path().join("target_a");
            let target_b = fix._tmp.path().join("target_b");
            std::fs::create_dir_all(&target_a).unwrap();
            std::fs::create_dir_all(&target_b).unwrap();
            std::os::unix::fs::symlink(&target_a, &link_path).unwrap();
            run_with_fixture(
                &fix,
                &env,
                &counters,
                Some(&fix.clang_bin),
                Some(&fix.dsymutil_bin),
                Some(&fix.llvm_ar_bin),
                false,
            )
            .unwrap();
            std::fs::remove_file(&link_path).unwrap();
            std::os::unix::fs::symlink(&target_b, &link_path).unwrap();
            let res_link = run_with_fixture(
                &fix,
                &env,
                &counters,
                Some(&fix.clang_bin),
                Some(&fix.dsymutil_bin),
                Some(&fix.llvm_ar_bin),
                false,
            )
            .unwrap();
            assert!(!res_link.cache_hit);
        }

        // Changing PATH rustc invalidates.
        let prev_counts = counters.counts();
        let alt_path = fix._tmp.path().join("alt_path_bin");
        write_exec_file(&alt_path.join("rustup"), b"rustup-proxy");
        write_exec_file(&alt_path.join("rustc"), b"rustc-proxy-v2");
        env.insert("PATH".to_string(), alt_path.as_os_str().to_os_string());
        let res_path = run_with_fixture(
            &fix,
            &env,
            &counters,
            Some(&fix.clang_bin),
            Some(&fix.dsymutil_bin),
            Some(&fix.llvm_ar_bin),
            false,
        )
        .unwrap();
        assert!(!res_path.cache_hit);
        assert_eq!(counters.tc.load(Ordering::SeqCst), prev_counts.0 + 1);

        // Changing shardc_exe size invalidates.
        write_exec_file(&fix.shardc_exe, b"shardc-v2-upgraded");
        let res_exe = run_with_fixture(
            &fix,
            &env,
            &counters,
            Some(&fix.clang_bin),
            Some(&fix.dsymutil_bin),
            Some(&fix.llvm_ar_bin),
            false,
        )
        .unwrap();
        assert!(!res_exe.cache_hit);

        // Removing shardc_exe metadata (non-existent path) also invalidates.
        fix.shardc_exe = fix._tmp.path().join("missing-shardc");
        let res_missing = run_with_fixture(
            &fix,
            &env,
            &counters,
            Some(&fix.clang_bin),
            Some(&fix.dsymutil_bin),
            Some(&fix.llvm_ar_bin),
            false,
        )
        .unwrap();
        assert!(!res_missing.cache_hit);
    }

    #[test]
    fn discovery_cache_invalidates_on_clang_or_llvm_tool_change() {
        let fix = FakeEnvFixture::new();
        let env = fix.env_map();
        let counters = ProbeCounters::new();

        run_with_fixture(
            &fix,
            &env,
            &counters,
            Some(&fix.clang_bin),
            Some(&fix.dsymutil_bin),
            Some(&fix.llvm_ar_bin),
            false,
        )
        .unwrap();
        assert_eq!(counters.counts(), (1, 1, 1, 1));

        // Fail-closed empty path invalidates.
        let res_empty = run_with_fixture(
            &fix,
            &env,
            &counters,
            Some(Path::new("")),
            Some(&fix.dsymutil_bin),
            Some(&fix.llvm_ar_bin),
            false,
        )
        .unwrap();
        assert!(!res_empty.cache_hit);
        assert!(res_empty.clang.is_none());
        assert_eq!(counters.counts(), (2, 2, 2, 2));

        // Switching back to Some(&fix.clang_bin) invalidates.
        let res_restored = run_with_fixture(
            &fix,
            &env,
            &counters,
            Some(&fix.clang_bin),
            Some(&fix.dsymutil_bin),
            Some(&fix.llvm_ar_bin),
            false,
        )
        .unwrap();
        assert!(!res_restored.cache_hit);
        assert!(res_restored.clang.is_some());
        assert_eq!(counters.counts(), (3, 3, 3, 3));

        // Modifying dsymutil binary invalidates.
        write_exec_file(&fix.dsymutil_bin, b"dsymutil-v2-longer");
        let res_dsym = run_with_fixture(
            &fix,
            &env,
            &counters,
            Some(&fix.clang_bin),
            Some(&fix.dsymutil_bin),
            Some(&fix.llvm_ar_bin),
            false,
        )
        .unwrap();
        assert!(!res_dsym.cache_hit);
        assert_eq!(counters.counts(), (4, 4, 4, 4));
    }

    #[test]
    fn discovery_cache_handles_corrupt_json_and_schema_mismatch() {
        let fix = FakeEnvFixture::new();
        let env = fix.env_map();
        let counters = ProbeCounters::new();

        std::fs::create_dir_all(fix.cache_path.parent().unwrap()).unwrap();
        std::fs::write(&fix.cache_path, b"{not valid json").unwrap();
        let res1 = run_with_fixture(
            &fix,
            &env,
            &counters,
            Some(&fix.clang_bin),
            Some(&fix.dsymutil_bin),
            Some(&fix.llvm_ar_bin),
            false,
        )
        .unwrap();
        assert!(!res1.cache_hit);
        assert_eq!(counters.counts(), (1, 1, 1, 1));

        // Mutate schema_version to 999.
        let raw: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&fix.cache_path).unwrap()).unwrap();
        let mut obj = raw.as_object().unwrap().clone();
        obj.insert("schema_version".to_string(), serde_json::json!(999));
        std::fs::write(&fix.cache_path, serde_json::to_vec(&obj).unwrap()).unwrap();

        let res2 = run_with_fixture(
            &fix,
            &env,
            &counters,
            Some(&fix.clang_bin),
            Some(&fix.dsymutil_bin),
            Some(&fix.llvm_ar_bin),
            false,
        )
        .unwrap();
        assert!(!res2.cache_hit);
        assert_eq!(counters.counts(), (2, 2, 2, 2));

        // Next call hits the freshly overwritten valid cache.
        let res3 = run_with_fixture(
            &fix,
            &env,
            &counters,
            Some(&fix.clang_bin),
            Some(&fix.dsymutil_bin),
            Some(&fix.llvm_ar_bin),
            false,
        )
        .unwrap();
        assert!(res3.cache_hit);
        assert_eq!(counters.counts(), (2, 2, 2, 2));
    }

    #[test]
    fn discovery_cache_force_refresh_always_reprobes() {
        let fix = FakeEnvFixture::new();
        let env = fix.env_map();
        let counters = ProbeCounters::new();

        let first = run_with_fixture(
            &fix,
            &env,
            &counters,
            Some(&fix.clang_bin),
            Some(&fix.dsymutil_bin),
            Some(&fix.llvm_ar_bin),
            false,
        )
        .unwrap();
        assert!(!first.cache_hit);
        assert_eq!(counters.counts(), (1, 1, 1, 1));

        let refreshed = run_with_fixture(
            &fix,
            &env,
            &counters,
            Some(&fix.clang_bin),
            Some(&fix.dsymutil_bin),
            Some(&fix.llvm_ar_bin),
            true,
        )
        .unwrap();
        assert!(!refreshed.cache_hit);
        assert_eq!(refreshed.cache_miss_reason.as_deref(), Some("force refresh"));
        assert_eq!(counters.counts(), (2, 2, 2, 2));
    }

    #[test]
    fn discovery_cache_guards_relative_sysroot_disabled_cache_and_missing_llvm_meta() {
        // Two-component relative path "bin/rustc" must not treat "" as a valid sysroot.
        assert!(snapshot_sysroot_fingerprints(Path::new("bin/rustc"), "x86_64-unknown-linux-gnu").is_none());

        let fix = FakeEnvFixture::new();
        let env = fix.env_map();
        let counters = ProbeCounters::new();
        let tc = fix.sample_toolchain();
        let cl = fix.sample_clang();
        let dsym = fix.dsymutil_bin.clone();
        let ar = fix.llvm_ar_bin.clone();
        let probes = DiscoveryProbes {
            rustc_toolchains: &|| {
                counters.tc.fetch_add(1, Ordering::SeqCst);
                vec![tc.clone()]
            },
            clang: &|_| {
                counters.clang.fetch_add(1, Ordering::SeqCst);
                Some(cl.clone())
            },
            dsymutil: &|_| {
                counters.dsymutil.fetch_add(1, Ordering::SeqCst);
                Some(dsym.clone())
            },
            llvm_ar: &|_| {
                counters.llvm_ar.fetch_add(1, Ordering::SeqCst);
                Some(ar.clone())
            },
            dtlto_clang_backends: &Vec::new,
        };

        let disabled = discover_worker_capabilities_with_probes(
            None,
            Some(&fix.clang_bin),
            Some(&fix.dsymutil_bin),
            Some(&fix.llvm_ar_bin),
            false,
            true,
            &|k| env.get(k).cloned(),
            Some(&fix.shardc_exe),
            &probes,
        )
        .unwrap();
        assert!(!disabled.cache_hit);
        assert_eq!(disabled.cache_miss_reason.as_deref(), Some("cache disabled"));
        assert!(!fix.cache_path.exists());

        // Warm cache, then corrupt cached llvm_lib_fp.meta to null and delete llvm_lib_path:
        // validation must reject rather than treating (meta: None == meta: None) as a hit.
        run_with_fixture(
            &fix,
            &env,
            &counters,
            Some(&fix.clang_bin),
            Some(&fix.dsymutil_bin),
            Some(&fix.llvm_ar_bin),
            false,
        )
        .unwrap();
        let mut raw: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&fix.cache_path).unwrap()).unwrap();
        raw["toolchains"][0]["llvm_lib_fp"]["meta"] = serde_json::Value::Null;
        std::fs::write(&fix.cache_path, serde_json::to_vec(&raw).unwrap()).unwrap();
        std::fs::remove_file(&fix.llvm_lib_path).unwrap();

        let snap = capture_env_snapshot(
            Some(&fix.clang_bin),
            Some(&fix.dsymutil_bin),
            Some(&fix.llvm_ar_bin),
            &|k| env.get(k).cloned(),
            Some(&fix.shardc_exe),
        );
        let err = try_load_valid_cache(&fix.cache_path, &snap).unwrap_err();
        assert!(err.contains("llvm_lib_fp"), "unexpected error: {err}");
    }

    #[test]
    fn rustdoc_bin_fingerprint_invalidates_cache() {
        let fix = FakeEnvFixture::new();
        let env = fix.env_map();
        let counters = ProbeCounters::new();

        // Populate rustdoc binary inside sysroot and warm the cache.
        let rustdoc_bin = fix.sysroot.join("bin").join("rustdoc");
        write_exec_file(&rustdoc_bin, b"rustdoc-v1");

        let mut tc = fix.sample_toolchain();
        tc.info.rustdoc_supported = true;
        tc.rustdoc_bin = Some(rustdoc_bin.clone());
        let cl = fix.sample_clang();
        let dsym = fix.dsymutil_bin.clone();
        let ar = fix.llvm_ar_bin.clone();
        let probes = DiscoveryProbes {
            rustc_toolchains: &|| {
                counters.tc.fetch_add(1, Ordering::SeqCst);
                vec![tc.clone()]
            },
            clang: &|_| {
                counters.clang.fetch_add(1, Ordering::SeqCst);
                Some(cl.clone())
            },
            dsymutil: &|_| {
                counters.dsymutil.fetch_add(1, Ordering::SeqCst);
                Some(dsym.clone())
            },
            llvm_ar: &|_| {
                counters.llvm_ar.fetch_add(1, Ordering::SeqCst);
                Some(ar.clone())
            },
            dtlto_clang_backends: &Vec::new,
        };

        let first = discover_worker_capabilities_with_probes(
            Some(&fix.cache_path),
            Some(&fix.clang_bin),
            Some(&fix.dsymutil_bin),
            Some(&fix.llvm_ar_bin),
            false,
            true,
            &|k| env.get(k).cloned(),
            Some(&fix.shardc_exe),
            &probes,
        )
        .unwrap();
        assert!(!first.cache_hit);
        assert_eq!(first.toolchains[0].rustdoc_bin.as_ref(), Some(&rustdoc_bin));

        let hit = discover_worker_capabilities_with_probes(
            Some(&fix.cache_path),
            Some(&fix.clang_bin),
            Some(&fix.dsymutil_bin),
            Some(&fix.llvm_ar_bin),
            false,
            true,
            &|k| env.get(k).cloned(),
            Some(&fix.shardc_exe),
            &probes,
        )
        .unwrap();
        assert!(hit.cache_hit);

        // Modifying <sysroot>/bin/rustdoc invalidates the cache via rustdoc_bin_fp.
        write_exec_file(&rustdoc_bin, b"rustdoc-v2-longer");
        let invalidated = discover_worker_capabilities_with_probes(
            Some(&fix.cache_path),
            Some(&fix.clang_bin),
            Some(&fix.dsymutil_bin),
            Some(&fix.llvm_ar_bin),
            false,
            true,
            &|k| env.get(k).cloned(),
            Some(&fix.shardc_exe),
            &probes,
        )
        .unwrap();
        assert!(!invalidated.cache_hit);
        assert!(
            invalidated
                .cache_miss_reason
                .as_deref()
                .is_some_and(|r| r.contains("sysroot rustdoc changed")),
            "unexpected miss reason: {:?}",
            invalidated.cache_miss_reason
        );
        assert_eq!(counters.tc.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn schema_v4_roundtrip_persists_msvc_lld_capability_and_bin() {
        let fix = FakeEnvFixture::new();
        let env = fix.env_map();
        let counters = ProbeCounters::new();

        let mut tc = fix.sample_toolchain();
        let msvc_lld = PathBuf::from("/usr/bin/lld-link");
        tc.info.supports_msvc_lld_linking = true;
        tc.msvc_lld_bin = Some(msvc_lld.clone());
        let cl = fix.sample_clang();
        let dsym = fix.dsymutil_bin.clone();
        let ar = fix.llvm_ar_bin.clone();
        let probes = DiscoveryProbes {
            rustc_toolchains: &|| {
                counters.tc.fetch_add(1, Ordering::SeqCst);
                vec![tc.clone()]
            },
            clang: &|_| {
                counters.clang.fetch_add(1, Ordering::SeqCst);
                Some(cl.clone())
            },
            dsymutil: &|_| {
                counters.dsymutil.fetch_add(1, Ordering::SeqCst);
                Some(dsym.clone())
            },
            llvm_ar: &|_| {
                counters.llvm_ar.fetch_add(1, Ordering::SeqCst);
                Some(ar.clone())
            },
            dtlto_clang_backends: &Vec::new,
        };

        let first = discover_worker_capabilities_with_probes(
            Some(&fix.cache_path),
            Some(&fix.clang_bin),
            Some(&fix.dsymutil_bin),
            Some(&fix.llvm_ar_bin),
            false,
            true,
            &|k| env.get(k).cloned(),
            Some(&fix.shardc_exe),
            &probes,
        )
        .unwrap();
        assert!(!first.cache_hit);
        assert!(first.toolchains[0].info.supports_msvc_lld_linking);
        assert_eq!(first.toolchains[0].msvc_lld_bin, Some(msvc_lld.clone()));

        let raw_json = std::fs::read_to_string(&fix.cache_path).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&raw_json).unwrap();
        assert_eq!(parsed["schema_version"], DISCOVERY_CACHE_SCHEMA_VERSION);

        let hit = discover_worker_capabilities_with_probes(
            Some(&fix.cache_path),
            Some(&fix.clang_bin),
            Some(&fix.dsymutil_bin),
            Some(&fix.llvm_ar_bin),
            false,
            true,
            &|k| env.get(k).cloned(),
            Some(&fix.shardc_exe),
            &probes,
        )
        .unwrap();
        assert!(hit.cache_hit);
        assert!(hit.toolchains[0].info.supports_msvc_lld_linking);
        assert_eq!(hit.toolchains[0].msvc_lld_bin, Some(msvc_lld));
        assert_eq!(counters.tc.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn schema_v5_roundtrip_persists_target_capabilities() {
        let fix = FakeEnvFixture::new();
        let env = fix.env_map();
        let counters = ProbeCounters::new();

        let tc = fix.sample_toolchain();
        let mut cl = fix.sample_clang();
        cl.info.supported_targets = vec![
            "aarch64-apple-darwin".to_string(),
            "x86_64-pc-windows-msvc".to_string(),
        ];
        cl.info.supported_languages = vec!["c".to_string(), "c++".to_string()];
        cl.info.target_capabilities = vec![
            ClangTargetCapability {
                target_triple: "aarch64-apple-darwin".to_string(),
                languages: vec![
                    "c".to_string(),
                    "c++".to_string(),
                    "objective-c".to_string(),
                    "objective-c++".to_string(),
                ],
            },
            ClangTargetCapability {
                target_triple: "x86_64-pc-windows-msvc".to_string(),
                languages: vec!["c".to_string(), "c++".to_string()],
            },
        ];
        let dsym = fix.dsymutil_bin.clone();
        let ar = fix.llvm_ar_bin.clone();
        let probes = DiscoveryProbes {
            rustc_toolchains: &|| {
                counters.tc.fetch_add(1, Ordering::SeqCst);
                vec![tc.clone()]
            },
            clang: &|_| {
                counters.clang.fetch_add(1, Ordering::SeqCst);
                Some(cl.clone())
            },
            dsymutil: &|_| {
                counters.dsymutil.fetch_add(1, Ordering::SeqCst);
                Some(dsym.clone())
            },
            llvm_ar: &|_| {
                counters.llvm_ar.fetch_add(1, Ordering::SeqCst);
                Some(ar.clone())
            },
            dtlto_clang_backends: &Vec::new,
        };

        let first = discover_worker_capabilities_with_probes(
            Some(&fix.cache_path),
            Some(&fix.clang_bin),
            Some(&fix.dsymutil_bin),
            Some(&fix.llvm_ar_bin),
            false,
            true,
            &|k| env.get(k).cloned(),
            Some(&fix.shardc_exe),
            &probes,
        )
        .unwrap();
        assert!(!first.cache_hit);

        let raw_json = std::fs::read_to_string(&fix.cache_path).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&raw_json).unwrap();
        assert_eq!(parsed["schema_version"], DISCOVERY_CACHE_SCHEMA_VERSION);

        let hit = discover_worker_capabilities_with_probes(
            Some(&fix.cache_path),
            Some(&fix.clang_bin),
            Some(&fix.dsymutil_bin),
            Some(&fix.llvm_ar_bin),
            false,
            true,
            &|k| env.get(k).cloned(),
            Some(&fix.shardc_exe),
            &probes,
        )
        .unwrap();
        assert!(hit.cache_hit);
        assert_eq!(
            hit.clang.as_ref().unwrap().info.target_capabilities,
            cl.info.target_capabilities
        );
        assert_eq!(counters.clang.load(Ordering::SeqCst), 1);
    }

    #[cfg(unix)]
    #[test]
    fn discovery_cache_v6_roundtrip_and_dtlto_invalidation() {
        use std::os::unix::fs::PermissionsExt as _;

        let fix = FakeEnvFixture::new();
        let env = fix.env_map();
        let counters = ProbeCounters::new();

        let mut tc = fix.sample_toolchain();
        tc.info.supports_bundled_rust_lld = true;
        tc.info.supports_dtlto_leader = true;
        let cl = fix.sample_clang();
        let dsym = fix.dsymutil_bin.clone();
        let ar = fix.llvm_ar_bin.clone();

        let fake_clang_22 = fix._tmp.path().join("bin").join("clang-22");
        write_exec_file(&fake_clang_22, b"#!/bin/sh\nexit 0\n");
        let fake_clang_23 = fix._tmp.path().join("bin").join("clang-23");
        write_exec_file(&fake_clang_23, b"#!/bin/sh\nexit 0\n");
        let dtlto_list = vec![
            DiscoveredDtltoClang {
                clang_bin: fake_clang_22.clone(),
                info: DtltoClangBackend {
                    llvm_major: 22,
                    supported_targets: vec!["x86_64-unknown-linux-gnu".to_string()],
                },
            },
            DiscoveredDtltoClang {
                clang_bin: fake_clang_23.clone(),
                info: DtltoClangBackend {
                    llvm_major: 23,
                    supported_targets: vec![
                        "x86_64-unknown-linux-gnu".to_string(),
                        "aarch64-unknown-linux-gnu".to_string(),
                    ],
                },
            },
        ];

        let dtlto_probe_calls = AtomicUsize::new(0);
        let probes = DiscoveryProbes {
            rustc_toolchains: &|| {
                counters.tc.fetch_add(1, Ordering::SeqCst);
                vec![tc.clone()]
            },
            clang: &|_| {
                counters.clang.fetch_add(1, Ordering::SeqCst);
                Some(cl.clone())
            },
            dsymutil: &|_| {
                counters.dsymutil.fetch_add(1, Ordering::SeqCst);
                Some(dsym.clone())
            },
            llvm_ar: &|_| {
                counters.llvm_ar.fetch_add(1, Ordering::SeqCst);
                Some(ar.clone())
            },
            dtlto_clang_backends: &|| {
                dtlto_probe_calls.fetch_add(1, Ordering::SeqCst);
                dtlto_list.clone()
            },
        };

        // 1. Cold probe populates v6 cache with bundled rust-lld, DTLTO leader, and clang-22/23.
        let first = discover_worker_capabilities_with_probes(
            Some(&fix.cache_path),
            Some(&fix.clang_bin),
            Some(&fix.dsymutil_bin),
            Some(&fix.llvm_ar_bin),
            false,
            true,
            &|k| env.get(k).cloned(),
            Some(&fix.shardc_exe),
            &probes,
        )
        .unwrap();
        assert!(!first.cache_hit);
        assert_eq!(dtlto_probe_calls.load(Ordering::SeqCst), 1);

        let raw_json = std::fs::read_to_string(&fix.cache_path).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&raw_json).unwrap();
        assert_eq!(parsed["schema_version"], 6);

        // 2. Warm hit preserves all DTLTO fields without invoking probes.
        let hit = discover_worker_capabilities_with_probes(
            Some(&fix.cache_path),
            Some(&fix.clang_bin),
            Some(&fix.dsymutil_bin),
            Some(&fix.llvm_ar_bin),
            false,
            true,
            &|k| env.get(k).cloned(),
            Some(&fix.shardc_exe),
            &probes,
        )
        .unwrap();
        assert!(hit.cache_hit);
        assert!(hit.toolchains[0].info.supports_bundled_rust_lld);
        assert!(hit.toolchains[0].info.supports_dtlto_leader);
        assert_eq!(hit.dtlto_clang_backends, dtlto_list);
        assert_eq!(dtlto_probe_calls.load(Ordering::SeqCst), 1);

        // 3. Un-chmod'ing cached clang_bin invalidates the cache.
        std::fs::set_permissions(&fake_clang_22, std::fs::Permissions::from_mode(0o644)).unwrap();
        let miss_unchmod = discover_worker_capabilities_with_probes(
            Some(&fix.cache_path),
            Some(&fix.clang_bin),
            Some(&fix.dsymutil_bin),
            Some(&fix.llvm_ar_bin),
            false,
            true,
            &|k| env.get(k).cloned(),
            Some(&fix.shardc_exe),
            &probes,
        )
        .unwrap();
        assert!(!miss_unchmod.cache_hit);
        assert!(
            miss_unchmod
                .cache_miss_reason
                .as_deref()
                .is_some_and(|r| r.contains("dtlto clang binary")),
            "unexpected miss reason: {:?}",
            miss_unchmod.cache_miss_reason
        );
        assert_eq!(dtlto_probe_calls.load(Ordering::SeqCst), 2);

        // Restore permissions and warm cache again, then mutate dtlto_clang_candidates in JSON.
        std::fs::set_permissions(&fake_clang_22, std::fs::Permissions::from_mode(0o755)).unwrap();
        let rehit = discover_worker_capabilities_with_probes(
            Some(&fix.cache_path),
            Some(&fix.clang_bin),
            Some(&fix.dsymutil_bin),
            Some(&fix.llvm_ar_bin),
            false,
            true,
            &|k| env.get(k).cloned(),
            Some(&fix.shardc_exe),
            &probes,
        )
        .unwrap();
        assert!(rehit.cache_hit);

        let mut json_mut: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&fix.cache_path).unwrap()).unwrap();
        json_mut["dtlto_clang_candidates"][0]["meta"] = serde_json::json!({
            "size": 12345,
            "mtime_secs": 999,
            "mtime_nanos": 0,
            "mode": 33261
        });
        std::fs::write(&fix.cache_path, serde_json::to_vec(&json_mut).unwrap()).unwrap();

        let miss_cand = discover_worker_capabilities_with_probes(
            Some(&fix.cache_path),
            Some(&fix.clang_bin),
            Some(&fix.dsymutil_bin),
            Some(&fix.llvm_ar_bin),
            false,
            true,
            &|k| env.get(k).cloned(),
            Some(&fix.shardc_exe),
            &probes,
        )
        .unwrap();
        assert!(!miss_cand.cache_hit);
        assert!(
            miss_cand
                .cache_miss_reason
                .as_deref()
                .is_some_and(|r| r.contains("dtlto clang candidates changed")),
            "unexpected miss reason: {:?}",
            miss_cand.cache_miss_reason
        );
        assert_eq!(dtlto_probe_calls.load(Ordering::SeqCst), 3);
    }
}
