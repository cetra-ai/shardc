use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io::Read;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use crate::cas::CasStore;
use crate::client::cache::DepFileInfo;
use crate::client::classify::{DirectExtern, SearchDir};
use crate::client::daemon::DaemonClient;
use crate::proto::CANONICAL_PREFIX;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactKind {
    Rmeta,
    Rlib,
    So,
    Dylib,
    Dll,
    Other,
}

impl ArtifactKind {
    pub fn from_path(path: &Path) -> Self {
        match path.extension().and_then(|e| e.to_str()) {
            Some(ext) if ext.eq_ignore_ascii_case("rmeta") => Self::Rmeta,
            Some(ext) if ext.eq_ignore_ascii_case("rlib") => Self::Rlib,
            Some(ext) if ext.eq_ignore_ascii_case("so") => Self::So,
            Some(ext) if ext.eq_ignore_ascii_case("dylib") => Self::Dylib,
            Some(ext) if ext.eq_ignore_ascii_case("dll") => Self::Dll,
            _ => Self::Other,
        }
    }

    pub fn is_host_dylib(self) -> bool {
        matches!(self, Self::So | Self::Dylib | Self::Dll)
    }

    pub fn is_shadowable_host_dylib(self) -> bool {
        matches!(self, Self::Dylib | Self::Dll)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepEntry {
    pub filename: String,
    pub digest: String,
    pub artifact_kind: ArtifactKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RmetaPair {
    pub filename: String,
    pub digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RlibPair {
    pub filename: String,
    pub digest: String,
}

pub const DAG_BUNDLE_VERSION: u32 = 2;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DagBundle {
    pub v: u32,
    pub deps: Vec<DepEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub native_libs: Vec<NativeLibSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rmeta_pair: Option<RmetaPair>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rlib_pair: Option<RlibPair>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linked_glibc: Option<(u32, u32)>,
}

enum LoadedDagFile {
    V1Deps(Vec<DepEntry>),
    V2Bundle(DagBundle),
}

fn is_valid_dep_filename(filename: &str) -> bool {
    !filename.is_empty()
        && filename != "."
        && filename != ".."
        && !filename.contains('/')
        && !filename.contains('\0')
}

fn is_valid_rmeta_filename(filename: &str) -> bool {
    is_valid_dep_filename(filename) && filename.ends_with(".rmeta")
}

fn is_valid_rlib_filename(filename: &str) -> bool {
    is_valid_dep_filename(filename) && filename.ends_with(".rlib")
}

fn resolve_or_insert_dir_idx(
    dir_list: &mut Vec<SearchDir>,
    extra_dep_dirs: &mut Vec<SearchDir>,
    parent: &Path,
) -> usize {
    if let Some(existing) = dir_list.iter().find(|d| d.path == parent) {
        existing.idx
    } else {
        let next_idx = dir_list.iter().map(|d| d.idx + 1).max().unwrap_or(0);
        let new_dir = SearchDir {
            path: parent.to_path_buf(),
            idx: next_idx,
        };
        dir_list.push(new_dir.clone());
        extra_dep_dirs.push(new_dir);
        next_idx
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedDepFile {
    pub local_path: PathBuf,
    pub canonical_path: String,
    pub digest: String,
    pub size_bytes: u64,
    pub is_executable: bool,
    pub is_so: bool,
    pub is_stub: bool,
    pub linked_glibc: Option<(u32, u32)>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeLibKind {
    Dylib,
    Static,
    Framework,
}

pub const LINUX_STANDARD_RUNTIME_LIBS: &[&str] = &[
    "c", "m", "pthread", "dl", "rt", "util", "gcc_s",
];
pub const DARWIN_STANDARD_RUNTIME_LIBS: &[&str] = &[
    "System", "iconv", "resolv", "objc",
];
pub const WINDOWS_MSVC_STANDARD_RUNTIME_LIBS: &[&str] = &[
    "advapi32", "bcrypt", "bcryptprimitives", "cabinet", "cfgmgr32", "comctl32",
    "comdlg32", "credui", "crypt32", "cryptnet", "d2d1", "d3d11", "d3d12",
    "dbghelp", "delayimp", "dnsapi", "dwmapi", "dwrite", "dxgi", "gdi32",
    "gdiplus", "hid", "httpapi", "imm32", "iphlpapi", "kernel32",
    "legacy_stdio_definitions", "legacy_stdio_wide_specifiers", "libcmt",
    "libvcruntime", "mmdevapi", "mpr", "msimg32", "msvcprt", "msvcrt", "mswsock",
    "ncrypt", "netapi32", "ntdll", "odbc32", "oldnames", "ole32", "oleaut32",
    "opengl32", "pdh", "powrprof", "propsys", "psapi", "rpcrt4", "runtimeobject",
    "schannel", "secur32", "setupapi", "shcore", "shell32", "shlwapi",
    "synchronization", "ucrt", "urlmon", "user32", "userenv", "uuid", "uxtheme",
    "vcruntime", "version", "wevtapi", "winhttp", "wininet", "winmm",
    "winspool", "wintrust", "ws2_32", "wtsapi32",
];

/// Path-independent native library link requirement observed from `-l` CLI flags.
/// Never contains checkout-specific `-L native=` paths!
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NativeLibSpec {
    pub kind: NativeLibKind,
    /// Resolved library name (`rename` when `-l NAME:RENAME` was passed, else `NAME`).
    pub name: String,
    /// True when `+verbatim` modifier was set (exact filename, not `lib<name>.{so,a}`).
    #[serde(default)]
    pub verbatim: bool,
    /// Relevant for `NativeLibKind::Static`: true when `+bundle` (default in rustc),
    /// false when `-bundle`.
    #[serde(default = "default_true")]
    pub bundle: bool,
}

/// Returns true for standard Linux glibc OS runtime libraries already shipped in the
/// Client Base Sysroot (`sysroot/lib/`).
pub fn is_standard_os_runtime_lib(name: &str) -> bool {
    LINUX_STANDARD_RUNTIME_LIBS.contains(&name)
}

/// Returns `true` iff `name` is a standard OS runtime library provided by the
/// base virtual sysroot for `target_triple`.
pub fn is_standard_os_runtime_lib_for_target(name: &str, target_triple: &str) -> bool {
    if crate::toolchain::is_self_contained_wasm_target(target_triple) {
        false
    } else if crate::toolchain::is_darwin_target(target_triple) {
        DARWIN_STANDARD_RUNTIME_LIBS.contains(&name)
    } else if crate::toolchain::is_windows_msvc_target(target_triple) {
        let trimmed = name
            .strip_suffix(".lib")
            .or_else(|| name.strip_suffix(".LIB"))
            .unwrap_or_else(|| {
                if name.len() > 4 && name.as_bytes()[name.len() - 4..].eq_ignore_ascii_case(b".lib")
                {
                    &name[..name.len() - 4]
                } else {
                    name
                }
            });
        WINDOWS_MSVC_STANDARD_RUNTIME_LIBS
            .iter()
            .any(|lib| lib.eq_ignore_ascii_case(trimmed))
    } else {
        is_standard_os_runtime_lib(name)
    }
}

/// Filters CLI native libs for recording on an emitted crate artifact:
/// - If `is_proc_macro_output`: returns empty `Vec::new()` (never leak host proc-macro
///   link flags into downstream `bin`/`--test` links).
/// - Otherwise (e.g. `.rlib` / `.rmeta`): omits `NativeLibKind::Static` entries with
///   `bundle == true` (already embedded inside the `.rlib`), deduplicating while
///   preserving first-seen order.
pub fn filter_native_libs_for_dag_record(
    cli_libs: &[NativeLibSpec],
    is_proc_macro_output: bool,
) -> Vec<NativeLibSpec> {
    if is_proc_macro_output {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for spec in cli_libs {
        if spec.kind == NativeLibKind::Static && spec.bundle {
            continue;
        }
        if seen.insert(spec.clone()) {
            out.push(spec.clone());
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedDeps {
    pub files: Vec<ResolvedDepFile>,
    pub direct_dep_entries: Vec<DepEntry>,
    pub direct_extern_canonical: HashMap<PathBuf, String>,
    pub extra_dep_dirs: Vec<SearchDir>,
    pub has_so_inputs: bool,
    pub has_dylib_inputs: bool,
    pub stub_bytes_to_hydrate: u64,
    pub native_libs: Vec<NativeLibSpec>,
    pub has_shadow_tainted_inputs: bool,
}

impl ResolvedDeps {
    pub fn has_host_dylib_inputs(&self) -> bool {
        self.has_so_inputs || self.has_dylib_inputs
    }

    pub fn has_stub_inputs(&self) -> bool {
        self.stub_bytes_to_hydrate > 0 || self.files.iter().any(|f| f.is_stub)
    }

    /// Computes `min_worker_glibc = max(G_built)` across all `deps/` `.so` inputs in `self.files`.
    /// Returns `None` when `!self.has_so_inputs`.
    /// For each `f` where `f.is_so`, resolves `let ver = f.linked_glibc.or_else(|| fallback_client_glibc.map(|g| (g.major, g.minor)))?;`
    /// — failing closed (`return None`) if ANY `.so` has neither a recorded `linked_glibc` nor a
    /// `fallback_client_glibc` (never silently ignoring an unknown `.so`!).
    pub fn min_worker_glibc(
        &self,
        fallback_client_glibc: Option<crate::proto::GlibcVersion>,
    ) -> Option<crate::proto::GlibcVersion> {
        if !self.has_so_inputs {
            return None;
        }
        let mut max_ver: Option<(u32, u32)> = None;
        for f in &self.files {
            if !f.is_so {
                continue;
            }
            let ver = f
                .linked_glibc
                .or_else(|| fallback_client_glibc.map(|g| (g.major, g.minor)))?;
            max_ver = Some(match max_ver {
                Some(cur) => cur.max(ver),
                None => ver,
            });
        }
        max_ver.map(|(major, minor)| crate::proto::GlibcVersion { major, minor })
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ResolvedDepsWire {
    pub files: Vec<ResolvedDepFile>,
    pub direct_dep_entries: Vec<DepEntry>,
    pub direct_extern_canonical: Vec<(PathBuf, String)>,
    pub extra_dep_dirs: Vec<SearchDir>,
    pub has_so_inputs: bool,
    pub has_dylib_inputs: bool,
    pub stub_bytes_to_hydrate: u64,
    pub native_libs: Vec<NativeLibSpec>,
    pub has_shadow_tainted_inputs: bool,
}

impl From<ResolvedDeps> for ResolvedDepsWire {
    fn from(d: ResolvedDeps) -> Self {
        Self {
            files: d.files,
            direct_dep_entries: d.direct_dep_entries,
            direct_extern_canonical: d.direct_extern_canonical.into_iter().collect(),
            extra_dep_dirs: d.extra_dep_dirs,
            has_so_inputs: d.has_so_inputs,
            has_dylib_inputs: d.has_dylib_inputs,
            stub_bytes_to_hydrate: d.stub_bytes_to_hydrate,
            native_libs: d.native_libs,
            has_shadow_tainted_inputs: d.has_shadow_tainted_inputs,
        }
    }
}

impl From<ResolvedDepsWire> for ResolvedDeps {
    fn from(w: ResolvedDepsWire) -> Self {
        Self {
            files: w.files,
            direct_dep_entries: w.direct_dep_entries,
            direct_extern_canonical: w.direct_extern_canonical.into_iter().collect(),
            extra_dep_dirs: w.extra_dep_dirs,
            has_so_inputs: w.has_so_inputs,
            has_dylib_inputs: w.has_dylib_inputs,
            stub_bytes_to_hydrate: w.stub_bytes_to_hydrate,
            native_libs: w.native_libs,
            has_shadow_tainted_inputs: w.has_shadow_tainted_inputs,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct LinkedGlibcRecord {
    major: u32,
    minor: u32,
}

pub const BUILD_RECIPE_VERSION: u32 = 1;
pub const SHADOW_MAPPING_VERSION: u32 = 1;
pub const SHADOW_TAINT_RECORD_VERSION: u32 = 1;

/// Durable local-rebuild recipe written ONLY for remote `.rlib`/`.rmeta` artifacts
/// compiled with a shadow proc-macro `.so` (or transitively depending on one).
/// Stored at `<dag_root>/<ab>/<cd>/<digest>.taint.json` with `0o600` permissions on Unix
/// (auto-pruned by `prune_expired_dag_files`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ShadowTaintRecord {
    pub version: u32,
    pub crate_name: String,
    pub rustc_path: PathBuf,
    /// Pre-expanded local `rustc` arguments (`@response_file` already expanded).
    pub raw_args: Vec<String>,
    pub cwd: PathBuf,
    pub emit_root: PathBuf,
    /// Filtered local environment (`SHARDC_AUTH_TOKEN`, `RUSTC_WRAPPER`,
    /// `RUSTC_WORKSPACE_WRAPPER`, `MAKEFLAGS`, `CARGO_MAKEFLAGS`, `MFLAGS` stripped).
    pub client_env: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RecipeExtern {
    pub arg_idx: usize,
    pub attached_eq: bool,
    pub prefix_with_eq: String,
    pub filename: String,
    pub digest: String,
    pub artifact_kind: ArtifactKind,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BuildRecipe {
    pub version: u32,
    pub crate_name: String,
    pub is_proc_macro: bool,
    pub host_triple: String,
    pub target_triple: String,
    pub rustc_release: String,
    pub rustc_commit_hash: String,
    pub rustc_commit_date: String,
    pub llvm_version: String,
    pub normalized_args: Vec<String>,
    pub input_rs_abs: PathBuf,
    pub input_rs_arg_idx: usize,
    pub input_rs_is_relative: bool,
    pub manifest_dir: Option<PathBuf>,
    pub cwd: PathBuf,
    pub out_dir_env: Option<PathBuf>,
    pub normalized_env: Vec<(String, String)>,
    pub direct_externs: Vec<RecipeExtern>,
    pub cli_native_libs: Vec<NativeLibSpec>,
    pub has_untracked_externs: bool,
    pub has_native_search_dirs: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ShadowArtifactEntry {
    pub filename: String,
    pub digest: String,
    pub size_bytes: u64,
    pub is_executable: bool,
    pub artifact_kind: ArtifactKind,
    pub source_macos_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ShadowMapping {
    pub version: u32,
    pub worker_host_triple: String,
    pub rustc_release: String,
    pub rustc_commit_hash: String,
    pub rlib: Option<ShadowArtifactEntry>,
    pub rmeta: Option<ShadowArtifactEntry>,
    pub so: Option<ShadowArtifactEntry>,
    pub linked_glibc: Option<(u32, u32)>,
    pub transitive_rlibs: Vec<ShadowArtifactEntry>,
}

fn record_hydrate_stub_size(hydrate_stub_sizes: &mut HashMap<String, u64>, info: &DepFileInfo) {
    if info.is_stub {
        hydrate_stub_sizes
            .entry(info.digest.clone())
            .or_insert(info.size_bytes);
    }
}

struct ResolvedDepAccum {
    files: Vec<ResolvedDepFile>,
    seen_canonical: HashSet<String>,
    has_so_inputs: bool,
    has_dylib_inputs: bool,
    native_libs: Vec<NativeLibSpec>,
    seen_native_libs: HashSet<NativeLibSpec>,
    has_shadow_tainted_inputs: bool,
}

impl ResolvedDepAccum {
    fn new() -> Self {
        Self {
            files: Vec::new(),
            seen_canonical: HashSet::new(),
            has_so_inputs: false,
            has_dylib_inputs: false,
            native_libs: Vec::new(),
            seen_native_libs: HashSet::new(),
            has_shadow_tainted_inputs: false,
        }
    }

    fn push(
        &mut self,
        dag_store: &DagStore,
        local_path: PathBuf,
        canonical_path: String,
        info: &DepFileInfo,
        kind: ArtifactKind,
    ) {
        let is_so = matches!(kind, ArtifactKind::So);
        if is_so {
            self.has_so_inputs = true;
        }
        if kind.is_shadowable_host_dylib() {
            self.has_dylib_inputs = true;
        }
        let is_executable = info.is_executable || kind.is_host_dylib();
        if self.seen_canonical.insert(canonical_path.clone()) {
            let linked_glibc = if is_so {
                info.linked_glibc
                    .or_else(|| dag_store.load_linked_glibc(&info.digest).ok().flatten())
                    .or_else(|| {
                        if info.is_stub {
                            None
                        } else {
                            crate::elf::parse_max_glibc_version_file(&local_path)
                                .ok()
                                .flatten()
                        }
                    })
            } else {
                info.linked_glibc
            };
            self.files.push(ResolvedDepFile {
                local_path,
                canonical_path,
                digest: info.digest.clone(),
                size_bytes: info.size_bytes,
                is_executable,
                is_so,
                is_stub: info.is_stub,
                linked_glibc,
            });
            if !kind.is_host_dylib() {
                let libs = dag_store
                    .load_native_libs(&info.digest)
                    .ok()
                    .flatten()
                    .or_else(|| match kind {
                        ArtifactKind::Rlib => dag_store
                            .load_rmeta_pair(&info.digest)
                            .ok()
                            .flatten()
                            .and_then(|pair| {
                                dag_store.load_native_libs(&pair.digest).ok().flatten()
                            }),
                        ArtifactKind::Rmeta => dag_store
                            .load_rlib_pair(&info.digest)
                            .ok()
                            .flatten()
                            .and_then(|pair| {
                                dag_store.load_native_libs(&pair.digest).ok().flatten()
                            }),
                        ArtifactKind::So
                        | ArtifactKind::Dylib
                        | ArtifactKind::Dll
                        | ArtifactKind::Other => None,
                    });
                if let Some(libs) = libs {
                    for spec in libs {
                        if self.seen_native_libs.insert(spec.clone()) {
                            self.native_libs.push(spec);
                        }
                    }
                }
                if !self.has_shadow_tainted_inputs {
                    let direct_tainted = dag_store.is_shadow_tainted(&info.digest);
                    let paired_tainted = !direct_tainted
                        && match kind {
                            ArtifactKind::Rlib => dag_store
                                .load_rmeta_pair(&info.digest)
                                .ok()
                                .flatten()
                                .is_some_and(|pair| dag_store.is_shadow_tainted(&pair.digest)),
                            ArtifactKind::Rmeta => dag_store
                                .load_rlib_pair(&info.digest)
                                .ok()
                                .flatten()
                                .is_some_and(|pair| dag_store.is_shadow_tainted(&pair.digest)),
                            ArtifactKind::So
                            | ArtifactKind::Dylib
                            | ArtifactKind::Dll
                            | ArtifactKind::Other => false,
                        };
                    if direct_tainted || paired_tainted {
                        self.has_shadow_tainted_inputs = true;
                    }
                }
            }
        }
    }
}

/// Directory count threshold at or above which `DirFileLookup` builds a lazy
/// `fs::read_dir` filename index instead of probing every search dir directly.
/// Keeps Cargo < 1.100 single-`target/deps` layouts O(1) without scanning
/// thousands of unrelated files, while eliminating O(edges * dirs) `stat()`
/// loops on Cargo >= 1.100 per-crate `build/<pkg>/<hash>/out` layouts.
const DIR_FILE_INDEX_MIN_DIRS: usize = 5;

#[cfg(any(windows, target_os = "macos"))]
const CASE_INSENSITIVE_DIR_INDEX: bool = true;
#[cfg(not(any(windows, target_os = "macos")))]
const CASE_INSENSITIVE_DIR_INDEX: bool = false;

struct DirFileIndex {
    case_insensitive: bool,
    by_key: HashMap<String, Vec<usize>>,
}

impl DirFileIndex {
    fn build(dir_list: &[SearchDir]) -> Self {
        Self::build_with_case_folding(dir_list, CASE_INSENSITIVE_DIR_INDEX)
    }

    fn build_with_case_folding(dir_list: &[SearchDir], case_insensitive: bool) -> Self {
        let mut by_key: HashMap<String, Vec<usize>> = HashMap::new();
        for (slot, dir) in dir_list.iter().enumerate() {
            let scan_path = if dir.path.as_os_str().is_empty() {
                Path::new(".")
            } else {
                dir.path.as_path()
            };
            let Ok(read_dir) = fs::read_dir(scan_path) else {
                continue;
            };
            for entry in read_dir.flatten() {
                // Prefer d_type from `read_dir` so subdirectories are skipped before
                // allocating Strings/PathBufs, while following symlinks and Windows
                // reparse points via `is_file()`.
                let is_file = match entry.file_type() {
                    Ok(ft) if ft.is_file() => true,
                    Ok(ft) if ft.is_dir() => continue,
                    _ => dir.path.join(entry.file_name()).is_file(),
                };
                if !is_file {
                    continue;
                }
                let fname = entry.file_name();
                let Some(name) = fname.to_str() else {
                    continue;
                };
                let key = if case_insensitive {
                    name.to_lowercase()
                } else {
                    name.to_string()
                };
                let slots = by_key.entry(key).or_default();
                if slots.last().copied() != Some(slot) {
                    slots.push(slot);
                }
            }
        }
        Self {
            case_insensitive,
            by_key,
        }
    }

    fn slots_for(&self, filename: &str) -> &[usize] {
        if self.case_insensitive {
            self.by_key
                .get(&filename.to_lowercase())
                .map(Vec::as_slice)
                .unwrap_or(&[])
        } else {
            self.by_key
                .get(filename)
                .map(Vec::as_slice)
                .unwrap_or(&[])
        }
    }
}

enum DirFileLookup<'a> {
    Direct(&'a [SearchDir]),
    LazyIndex {
        dir_list: &'a [SearchDir],
        index: Option<DirFileIndex>,
    },
}

impl<'a> DirFileLookup<'a> {
    fn new(dir_list: &'a [SearchDir]) -> Self {
        if dir_list.len() < DIR_FILE_INDEX_MIN_DIRS {
            Self::Direct(dir_list)
        } else {
            Self::LazyIndex {
                dir_list,
                index: None,
            }
        }
    }

    fn for_each_existing_candidate(
        &mut self,
        filename: &str,
        mut f: impl FnMut(usize, &Path) -> bool,
    ) {
        match self {
            Self::Direct(dirs) => {
                for dir in *dirs {
                    let candidate = dir.path.join(filename);
                    if candidate.is_file() && f(dir.idx, &candidate) {
                        return;
                    }
                }
            }
            Self::LazyIndex { dir_list, index } => {
                let idx = index.get_or_insert_with(|| DirFileIndex::build(dir_list));
                for &slot in idx.slots_for(filename) {
                    let dir = &dir_list[slot];
                    let candidate = dir.path.join(filename);
                    // On Windows/macOS where the index is case-folded, check
                    // `candidate.is_file()` with the queried filename casing so
                    // case-sensitive volumes match `Direct` identically.
                    if (!idx.case_insensitive || candidate.is_file()) && f(dir.idx, &candidate) {
                        return;
                    }
                }
            }
        }
    }

    fn for_each_candidate(&mut self, filename: &str, mut f: impl FnMut(usize, &Path) -> bool) {
        match self {
            Self::Direct(dirs) => {
                for dir in *dirs {
                    let candidate = dir.path.join(filename);
                    if f(dir.idx, &candidate) {
                        return;
                    }
                }
            }
            Self::LazyIndex { dir_list, index } => {
                let idx = index.get_or_insert_with(|| DirFileIndex::build(dir_list));
                for &slot in idx.slots_for(filename) {
                    let dir = &dir_list[slot];
                    let candidate = dir.path.join(filename);
                    if f(dir.idx, &candidate) {
                        return;
                    }
                }
            }
        }
    }
}

fn find_matching_dep_in_dirs_memo(
    info_memo: &HashMap<PathBuf, DepFileInfo>,
    dir_lookup: &mut DirFileLookup<'_>,
    filename: &str,
    expected_digest: &str,
) -> Option<(usize, PathBuf, DepFileInfo)> {
    let mut found = None;
    dir_lookup.for_each_candidate(filename, |dir_idx, candidate| {
        if let Some(info) = info_memo.get(candidate)
            && info.digest == expected_digest
        {
            found = Some((dir_idx, candidate.to_path_buf(), info.clone()));
            return true;
        }
        false
    });
    found
}

fn find_matching_dep_in_dirs_sync<F>(
    info_memo: &mut HashMap<PathBuf, DepFileInfo>,
    dir_lookup: &mut DirFileLookup<'_>,
    filename: &str,
    expected_digest: &str,
    inspect_file: &F,
) -> Option<(usize, PathBuf, DepFileInfo)>
where
    F: Fn(&Path) -> Option<DepFileInfo>,
{
    let mut found = None;
    dir_lookup.for_each_candidate(filename, |dir_idx, candidate| {
        if let Some(info) = DagStore::inspect_dep_file_memo(info_memo, candidate, inspect_file)
            && info.digest == expected_digest
        {
            found = Some((dir_idx, candidate.to_path_buf(), info));
            return true;
        }
        false
    });
    found
}

#[derive(Debug, Default)]
pub struct DagReadCache {
    deps: RwLock<HashMap<(PathBuf, String), Vec<DepEntry>>>,
    rmeta_pairs: RwLock<HashMap<(PathBuf, String), RmetaPair>>,
    rlib_pairs: RwLock<HashMap<(PathBuf, String), RlibPair>>,
    linked_glibc: RwLock<HashMap<(PathBuf, String), (u32, u32)>>,
    native_libs: RwLock<HashMap<(PathBuf, String), Vec<NativeLibSpec>>>,
    shadow_tainted: RwLock<HashSet<(PathBuf, String)>>,
}

impl DagReadCache {
    const MAX_ENTRIES: usize = 65_536;

    fn get_map<V: Clone>(
        lock: &RwLock<HashMap<(PathBuf, String), V>>,
        root: &Path,
        digest: &str,
    ) -> Option<V> {
        let key = (root.to_path_buf(), digest.to_string());
        lock.read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .cloned()
    }

    fn insert_map<V>(
        lock: &RwLock<HashMap<(PathBuf, String), V>>,
        root: &Path,
        digest: &str,
        val: V,
    ) {
        let key = (root.to_path_buf(), digest.to_string());
        let mut guard = lock.write().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= Self::MAX_ENTRIES && !guard.contains_key(&key) {
            guard.clear();
        }
        guard.insert(key, val);
    }

    fn remove_map<V>(
        lock: &RwLock<HashMap<(PathBuf, String), V>>,
        root: &Path,
        digest: &str,
    ) {
        let key = (root.to_path_buf(), digest.to_string());
        lock.write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&key);
    }

    fn contains_set(
        lock: &RwLock<HashSet<(PathBuf, String)>>,
        root: &Path,
        digest: &str,
    ) -> bool {
        let key = (root.to_path_buf(), digest.to_string());
        lock.read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&key)
    }

    fn insert_set(lock: &RwLock<HashSet<(PathBuf, String)>>, root: &Path, digest: &str) {
        let key = (root.to_path_buf(), digest.to_string());
        let mut guard = lock.write().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= Self::MAX_ENTRIES && !guard.contains(&key) {
            guard.clear();
        }
        guard.insert(key);
    }
}

#[derive(Debug, Clone)]
pub struct DagStore {
    root: PathBuf,
    cache: Option<Arc<DagReadCache>>,
    skip_bidirectional_pair_writes: bool,
}

impl DagStore {
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            cache: None,
            skip_bidirectional_pair_writes: false,
        }
    }

    pub fn with_read_cache(root: PathBuf, cache: Arc<DagReadCache>) -> Self {
        Self {
            root,
            cache: Some(cache),
            skip_bidirectional_pair_writes: false,
        }
    }

    pub fn with_skip_bidirectional_pair_writes(mut self, skip: bool) -> Self {
        self.skip_bidirectional_pair_writes = skip;
        self
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn entry_path(&self, output_digest: &str) -> anyhow::Result<PathBuf> {
        CasStore::validate_digest(output_digest)?;
        let ab = &output_digest[0..2];
        let cd = &output_digest[2..4];
        Ok(self
            .root
            .join(ab)
            .join(cd)
            .join(format!("{output_digest}.json")))
    }

    fn write_json_atomic<T: Serialize>(final_path: &Path, val: &T) -> anyhow::Result<()> {
        let parent = final_path
            .parent()
            .ok_or_else(|| anyhow::anyhow!("dag path missing parent: {}", final_path.display()))?;
        fs::create_dir_all(parent)?;

        let json_bytes = serde_json::to_vec(val)?;
        let mut tmp = NamedTempFile::new_in(parent)?;
        tmp.write_all(&json_bytes)?;
        tmp.as_file_mut().flush()?;
        tmp.into_temp_path().persist(final_path).map_err(|e| e.error)?;
        Ok(())
    }

    fn write_json_atomic_private<T: Serialize>(final_path: &Path, val: &T) -> anyhow::Result<()> {
        let parent = final_path
            .parent()
            .ok_or_else(|| anyhow::anyhow!("dag path missing parent: {}", final_path.display()))?;
        fs::create_dir_all(parent)?;

        let json_bytes = serde_json::to_vec(val)?;
        let mut tmp = NamedTempFile::new_in(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tmp.as_file()
                .set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        tmp.write_all(&json_bytes)?;
        tmp.as_file_mut().flush()?;
        tmp.into_temp_path().persist(final_path).map_err(|e| e.error)?;
        Ok(())
    }

    fn validate_bundle_pairs(bundle: &DagBundle) -> anyhow::Result<()> {
        if let Some(ref pair) = bundle.rmeta_pair {
            CasStore::validate_digest(&pair.digest)?;
            anyhow::ensure!(
                is_valid_rmeta_filename(&pair.filename),
                "invalid rmeta pair filename: {:?}",
                pair.filename
            );
        }
        if let Some(ref pair) = bundle.rlib_pair {
            CasStore::validate_digest(&pair.digest)?;
            anyhow::ensure!(
                is_valid_rlib_filename(&pair.filename),
                "invalid rlib pair filename: {:?}",
                pair.filename
            );
        }
        Ok(())
    }

    fn load_entry_file(&self, output_digest: &str) -> anyhow::Result<Option<LoadedDagFile>> {
        let path = self.entry_path(output_digest)?;
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let first_non_ws = bytes.iter().copied().find(|b| !b.is_ascii_whitespace());
        match first_non_ws {
            Some(b'[') => {
                let deps: Vec<DepEntry> = serde_json::from_slice(&bytes)?;
                Ok(Some(LoadedDagFile::V1Deps(deps)))
            }
            Some(b'{') => {
                let bundle: DagBundle = serde_json::from_slice(&bytes)?;
                if bundle.v != DAG_BUNDLE_VERSION {
                    return Ok(None);
                }
                Ok(Some(LoadedDagFile::V2Bundle(bundle)))
            }
            _ => {
                let deps: Vec<DepEntry> = serde_json::from_slice(&bytes)?;
                Ok(Some(LoadedDagFile::V1Deps(deps)))
            }
        }
    }

    /// Atomically persists a coalesced V2 `DagBundle` to `<output_digest>.json`.
    pub fn record_bundle(&self, output_digest: &str, bundle: &DagBundle) -> anyhow::Result<()> {
        anyhow::ensure!(
            bundle.v == DAG_BUNDLE_VERSION,
            "unexpected DagBundle version: {}",
            bundle.v
        );
        let stripped;
        let to_write = if self.skip_bidirectional_pair_writes
            && (bundle.rmeta_pair.is_some() || bundle.rlib_pair.is_some())
        {
            stripped = DagBundle {
                rmeta_pair: None,
                rlib_pair: None,
                ..bundle.clone()
            };
            &stripped
        } else {
            bundle
        };
        Self::validate_bundle_pairs(to_write)?;
        let final_path = self.entry_path(output_digest)?;
        Self::write_json_atomic(&final_path, to_write)
    }

    pub fn record(&self, output_digest: &str, deps: &[DepEntry]) -> anyhow::Result<()> {
        let final_path = self.entry_path(output_digest)?;
        if let Ok(Some(LoadedDagFile::V2Bundle(mut b))) = self.load_entry_file(output_digest) {
            b.deps = deps.to_vec();
            return Self::write_json_atomic(&final_path, &b);
        }
        Self::write_json_atomic(&final_path, &deps)
    }

    pub fn load(&self, output_digest: &str) -> anyhow::Result<Option<Vec<DepEntry>>> {
        if let Some(ref cache) = self.cache
            && let Some(cached) = DagReadCache::get_map(&cache.deps, &self.root, output_digest)
        {
            return Ok(Some(cached));
        }
        self.load_from_disk(output_digest, false)
    }

    /// Reads `<output_digest>.json` directly from disk, bypassing `DagReadCache`,
    /// and refreshes `cache.deps` if present.
    ///
    /// Needed because a deterministic `.rmeta` (or `.rlib`) digest can be produced
    /// across builds whose upstream proc-macro `.so` or dependency digests differ
    /// (e.g. `SHARDC_NO_CACHE=1` Run 1A followed by cloud-AC-hit Run 1D in the same
    /// daemon), making `DagReadCache.deps` stale until refreshed.
    pub fn load_uncached(&self, output_digest: &str) -> anyhow::Result<Option<Vec<DepEntry>>> {
        self.load_from_disk(output_digest, true)
    }

    fn load_from_disk(
        &self,
        output_digest: &str,
        refresh_stale: bool,
    ) -> anyhow::Result<Option<Vec<DepEntry>>> {
        match self.load_entry_file(output_digest)? {
            None => Ok(None),
            Some(LoadedDagFile::V1Deps(deps)) => {
                if let Some(ref cache) = self.cache {
                    DagReadCache::insert_map(
                        &cache.deps,
                        &self.root,
                        output_digest,
                        deps.clone(),
                    );
                }
                Ok(Some(deps))
            }
            Some(LoadedDagFile::V2Bundle(b)) => {
                if let Some(ref cache) = self.cache {
                    DagReadCache::insert_map(
                        &cache.deps,
                        &self.root,
                        output_digest,
                        b.deps.clone(),
                    );
                    DagReadCache::insert_map(
                        &cache.native_libs,
                        &self.root,
                        output_digest,
                        b.native_libs,
                    );
                    if let Some(pair) = b.rmeta_pair.filter(|p| {
                        CasStore::validate_digest(&p.digest).is_ok()
                            && is_valid_rmeta_filename(&p.filename)
                    }) {
                        DagReadCache::insert_map(
                            &cache.rmeta_pairs,
                            &self.root,
                            output_digest,
                            pair,
                        );
                    } else if refresh_stale {
                        DagReadCache::remove_map(&cache.rmeta_pairs, &self.root, output_digest);
                    }
                    if let Some(pair) = b.rlib_pair.filter(|p| {
                        CasStore::validate_digest(&p.digest).is_ok()
                            && is_valid_rlib_filename(&p.filename)
                    }) {
                        DagReadCache::insert_map(
                            &cache.rlib_pairs,
                            &self.root,
                            output_digest,
                            pair,
                        );
                    } else if refresh_stale {
                        DagReadCache::remove_map(&cache.rlib_pairs, &self.root, output_digest);
                    }
                    if let Some(ver) = b.linked_glibc {
                        DagReadCache::insert_map(
                            &cache.linked_glibc,
                            &self.root,
                            output_digest,
                            ver,
                        );
                    } else if refresh_stale {
                        DagReadCache::remove_map(&cache.linked_glibc, &self.root, output_digest);
                    }
                }
                Ok(Some(b.deps))
            }
        }
    }

    fn rmeta_pair_path(&self, rlib_digest: &str) -> anyhow::Result<PathBuf> {
        CasStore::validate_digest(rlib_digest)?;
        let ab = &rlib_digest[0..2];
        let cd = &rlib_digest[2..4];
        Ok(self
            .root
            .join(ab)
            .join(cd)
            .join(format!("{rlib_digest}.rmeta.json")))
    }

    pub fn record_rmeta_pair(
        &self,
        rlib_digest: &str,
        rmeta_filename: &str,
        rmeta_digest: &str,
    ) -> anyhow::Result<()> {
        let final_path = self.rmeta_pair_path(rlib_digest)?;
        CasStore::validate_digest(rmeta_digest)?;
        anyhow::ensure!(
            is_valid_rmeta_filename(rmeta_filename),
            "invalid rmeta pair filename: {rmeta_filename:?}"
        );
        let pair = RmetaPair {
            filename: rmeta_filename.to_string(),
            digest: rmeta_digest.to_string(),
        };
        if let Ok(Some(LoadedDagFile::V2Bundle(mut b))) = self.load_entry_file(rlib_digest) {
            let entry_path = self.entry_path(rlib_digest)?;
            b.rmeta_pair = Some(pair);
            return Self::write_json_atomic(&entry_path, &b);
        }
        Self::write_json_atomic(&final_path, &pair)
    }

    pub fn load_rmeta_pair(&self, rlib_digest: &str) -> anyhow::Result<Option<RmetaPair>> {
        if let Some(ref cache) = self.cache
            && let Some(cached) = DagReadCache::get_map(&cache.rmeta_pairs, &self.root, rlib_digest)
        {
            return Ok(Some(cached));
        }
        if let Some(LoadedDagFile::V2Bundle(b)) = self.load_entry_file(rlib_digest)?
            && let Some(pair) = b.rmeta_pair
            && CasStore::validate_digest(&pair.digest).is_ok()
            && is_valid_rmeta_filename(&pair.filename)
        {
            if let Some(ref cache) = self.cache {
                DagReadCache::insert_map(
                    &cache.rmeta_pairs,
                    &self.root,
                    rlib_digest,
                    pair.clone(),
                );
            }
            return Ok(Some(pair));
        }
        let path = self.rmeta_pair_path(rlib_digest)?;
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let pair: RmetaPair = serde_json::from_slice(&bytes)?;
        if CasStore::validate_digest(&pair.digest).is_err()
            || !is_valid_rmeta_filename(&pair.filename)
        {
            return Ok(None);
        }
        if let Some(ref cache) = self.cache {
            DagReadCache::insert_map(
                &cache.rmeta_pairs,
                &self.root,
                rlib_digest,
                pair.clone(),
            );
        }
        Ok(Some(pair))
    }

    fn rlib_pair_path(&self, rmeta_digest: &str) -> anyhow::Result<PathBuf> {
        CasStore::validate_digest(rmeta_digest)?;
        let ab = &rmeta_digest[0..2];
        let cd = &rmeta_digest[2..4];
        Ok(self
            .root
            .join(ab)
            .join(cd)
            .join(format!("{rmeta_digest}.rlib.json")))
    }

    pub fn record_rlib_pair(
        &self,
        rmeta_digest: &str,
        rlib_filename: &str,
        rlib_digest: &str,
    ) -> anyhow::Result<()> {
        let final_path = self.rlib_pair_path(rmeta_digest)?;
        CasStore::validate_digest(rlib_digest)?;
        anyhow::ensure!(
            is_valid_rlib_filename(rlib_filename),
            "invalid rlib pair filename: {rlib_filename:?}"
        );
        let pair = RlibPair {
            filename: rlib_filename.to_string(),
            digest: rlib_digest.to_string(),
        };
        if let Ok(Some(LoadedDagFile::V2Bundle(mut b))) = self.load_entry_file(rmeta_digest) {
            let entry_path = self.entry_path(rmeta_digest)?;
            b.rlib_pair = Some(pair);
            return Self::write_json_atomic(&entry_path, &b);
        }
        Self::write_json_atomic(&final_path, &pair)
    }

    pub fn load_rlib_pair(&self, rmeta_digest: &str) -> anyhow::Result<Option<RlibPair>> {
        if let Some(ref cache) = self.cache
            && let Some(cached) = DagReadCache::get_map(&cache.rlib_pairs, &self.root, rmeta_digest)
        {
            return Ok(Some(cached));
        }
        self.load_rlib_pair_uncached(rmeta_digest)
    }

    /// Reads `<rmeta_digest>.json` (V2 bundle) or `<rmeta_digest>.rlib.json` directly from disk,
    /// bypassing `DagReadCache`, and updates the cache with the latest mapping if present.
    ///
    /// Needed because a deterministic `.rmeta` digest can be paired with a newer `.rlib`
    /// digest across builds (e.g., `SHARDC_NO_CACHE=1` or speculative `fast-rmeta` Phase A
    /// followed by Phase B overwriting `<rmeta_digest>.rlib.json`) while the daemon's
    /// `DagReadCache` still holds the previous build's `RlibPair`.
    pub fn load_rlib_pair_uncached(&self, rmeta_digest: &str) -> anyhow::Result<Option<RlibPair>> {
        let mut saw_v2_bundle = false;
        if let Some(LoadedDagFile::V2Bundle(b)) = self.load_entry_file(rmeta_digest)? {
            saw_v2_bundle = true;
            if let Some(pair) = b.rlib_pair
                && CasStore::validate_digest(&pair.digest).is_ok()
                && is_valid_rlib_filename(&pair.filename)
            {
                if let Some(ref cache) = self.cache {
                    DagReadCache::insert_map(
                        &cache.rlib_pairs,
                        &self.root,
                        rmeta_digest,
                        pair.clone(),
                    );
                }
                return Ok(Some(pair));
            }
        }
        let path = self.rlib_pair_path(rmeta_digest)?;
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if saw_v2_bundle && let Some(ref cache) = self.cache {
                    DagReadCache::remove_map(&cache.rlib_pairs, &self.root, rmeta_digest);
                }
                return Ok(None);
            }
            Err(e) => return Err(e.into()),
        };
        let pair: RlibPair = serde_json::from_slice(&bytes)?;
        if CasStore::validate_digest(&pair.digest).is_err()
            || !is_valid_rlib_filename(&pair.filename)
        {
            if saw_v2_bundle && let Some(ref cache) = self.cache {
                DagReadCache::remove_map(&cache.rlib_pairs, &self.root, rmeta_digest);
            }
            return Ok(None);
        }
        if let Some(ref cache) = self.cache {
            DagReadCache::insert_map(
                &cache.rlib_pairs,
                &self.root,
                rmeta_digest,
                pair.clone(),
            );
        }
        Ok(Some(pair))
    }

    fn linked_glibc_path(&self, digest: &str) -> anyhow::Result<PathBuf> {
        CasStore::validate_digest(digest)?;
        let ab = &digest[0..2];
        let cd = &digest[2..4];
        Ok(self
            .root
            .join(ab)
            .join(cd)
            .join(format!("{digest}.glibc.json")))
    }

    /// Atomically persists `<digest>.glibc.json` (or updates an existing V2 `<digest>.json`)
    /// recording the glibc version `(major, minor)` against which a `.so` artifact (`digest`)
    /// was linked (`G_built`).
    /// Automatically covered by `prune_expired_dag_files` (which sweeps all `*.json` files).
    pub fn record_linked_glibc(&self, digest: &str, glibc: (u32, u32)) -> anyhow::Result<()> {
        let final_path = self.linked_glibc_path(digest)?;
        if let Ok(Some(LoadedDagFile::V2Bundle(mut b))) = self.load_entry_file(digest) {
            let entry_path = self.entry_path(digest)?;
            b.linked_glibc = Some(glibc);
            return Self::write_json_atomic(&entry_path, &b);
        }
        let record = LinkedGlibcRecord {
            major: glibc.0,
            minor: glibc.1,
        };
        Self::write_json_atomic(&final_path, &record)
    }

    /// Loads the persisted `(major, minor)` glibc version for `digest`, or `Ok(None)` if absent.
    pub fn load_linked_glibc(&self, digest: &str) -> anyhow::Result<Option<(u32, u32)>> {
        if let Some(ref cache) = self.cache
            && let Some(cached) = DagReadCache::get_map(&cache.linked_glibc, &self.root, digest)
        {
            return Ok(Some(cached));
        }
        if let Some(LoadedDagFile::V2Bundle(b)) = self.load_entry_file(digest)?
            && let Some(ver) = b.linked_glibc
        {
            if let Some(ref cache) = self.cache {
                DagReadCache::insert_map(&cache.linked_glibc, &self.root, digest, ver);
            }
            return Ok(Some(ver));
        }
        let path = self.linked_glibc_path(digest)?;
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let record: LinkedGlibcRecord = serde_json::from_slice(&bytes)?;
        let ver = (record.major, record.minor);
        if let Some(ref cache) = self.cache {
            DagReadCache::insert_map(&cache.linked_glibc, &self.root, digest, ver);
        }
        Ok(Some(ver))
    }

    fn native_libs_path(&self, digest: &str) -> anyhow::Result<PathBuf> {
        CasStore::validate_digest(digest)?;
        let ab = &digest[0..2];
        let cd = &digest[2..4];
        Ok(self
            .root
            .join(ab)
            .join(cd)
            .join(format!("{digest}.libs.json")))
    }

    /// Atomically persists `<output_digest>.libs.json` (or updates an existing V2 `<output_digest>.json`)
    /// recording path-independent `-l` specs.
    /// Automatically covered by `prune_expired_dag_files` (which sweeps all `*.json` files).
    pub fn record_native_libs(
        &self,
        output_digest: &str,
        libs: &[NativeLibSpec],
    ) -> anyhow::Result<()> {
        let final_path = self.native_libs_path(output_digest)?;
        if let Ok(Some(LoadedDagFile::V2Bundle(mut b))) = self.load_entry_file(output_digest) {
            let entry_path = self.entry_path(output_digest)?;
            b.native_libs = libs.to_vec();
            return Self::write_json_atomic(&entry_path, &b);
        }
        Self::write_json_atomic(&final_path, &libs)
    }

    /// Loads persisted `-l` specs for `digest`, or `Ok(None)` if absent.
    pub fn load_native_libs(&self, digest: &str) -> anyhow::Result<Option<Vec<NativeLibSpec>>> {
        if let Some(ref cache) = self.cache
            && let Some(cached) = DagReadCache::get_map(&cache.native_libs, &self.root, digest)
        {
            return Ok(Some(cached));
        }
        if let Some(LoadedDagFile::V2Bundle(b)) = self.load_entry_file(digest)? {
            if let Some(ref cache) = self.cache {
                DagReadCache::insert_map(
                    &cache.native_libs,
                    &self.root,
                    digest,
                    b.native_libs.clone(),
                );
            }
            return Ok(Some(b.native_libs));
        }
        let path = self.native_libs_path(digest)?;
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let libs: Vec<NativeLibSpec> = serde_json::from_slice(&bytes)?;
        if let Some(ref cache) = self.cache {
            DagReadCache::insert_map(&cache.native_libs, &self.root, digest, libs.clone());
        }
        Ok(Some(libs))
    }

    fn build_recipe_path(&self, artifact_digest: &str) -> anyhow::Result<PathBuf> {
        CasStore::validate_digest(artifact_digest)?;
        let ab = &artifact_digest[0..2];
        let cd = &artifact_digest[2..4];
        Ok(self
            .root
            .join(ab)
            .join(cd)
            .join(format!("{artifact_digest}.recipe.json")))
    }

    fn validate_worker_host_triple(triple: &str) -> anyhow::Result<()> {
        anyhow::ensure!(
            (1..=128).contains(&triple.len())
                && triple
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'),
            "invalid worker host triple: {triple:?}"
        );
        Ok(())
    }

    fn shadow_mapping_path(
        &self,
        macos_digest: &str,
        worker_host_triple: &str,
    ) -> anyhow::Result<PathBuf> {
        CasStore::validate_digest(macos_digest)?;
        Self::validate_worker_host_triple(worker_host_triple)?;
        let ab = &macos_digest[0..2];
        let cd = &macos_digest[2..4];
        Ok(self
            .root
            .join(ab)
            .join(cd)
            .join(format!("{macos_digest}.shadow.{worker_host_triple}.json")))
    }

    /// Atomically persists `<artifact_digest>.recipe.json`.
    pub fn record_build_recipe(
        &self,
        artifact_digest: &str,
        recipe: &BuildRecipe,
    ) -> anyhow::Result<()> {
        let final_path = self.build_recipe_path(artifact_digest)?;
        Self::write_json_atomic(&final_path, recipe)
    }

    /// Loads persisted `BuildRecipe` for `artifact_digest`, returning `Ok(None)` on
    /// missing file, corrupted JSON, or mismatched `version`.
    pub fn load_build_recipe(&self, artifact_digest: &str) -> anyhow::Result<Option<BuildRecipe>> {
        let path = self.build_recipe_path(artifact_digest)?;
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let Ok(recipe) = serde_json::from_slice::<BuildRecipe>(&bytes) else {
            return Ok(None);
        };
        if recipe.version != BUILD_RECIPE_VERSION {
            return Ok(None);
        }
        Ok(Some(recipe))
    }

    /// Atomically persists `<macos_digest>.shadow.<worker_host_triple>.json`.
    pub fn record_shadow_mapping(
        &self,
        macos_digest: &str,
        worker_host_triple: &str,
        mapping: &ShadowMapping,
    ) -> anyhow::Result<()> {
        let final_path = self.shadow_mapping_path(macos_digest, worker_host_triple)?;
        Self::write_json_atomic(&final_path, mapping)
    }

    /// Loads persisted `ShadowMapping` for `(macos_digest, worker_host_triple)`, returning
    /// `Ok(None)` on missing file, corrupted JSON, or mismatched `version`.
    pub fn load_shadow_mapping(
        &self,
        macos_digest: &str,
        worker_host_triple: &str,
    ) -> anyhow::Result<Option<ShadowMapping>> {
        let path = self.shadow_mapping_path(macos_digest, worker_host_triple)?;
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let Ok(mapping) = serde_json::from_slice::<ShadowMapping>(&bytes) else {
            return Ok(None);
        };
        if mapping.version != SHADOW_MAPPING_VERSION {
            return Ok(None);
        }
        Ok(Some(mapping))
    }

    /// Removes `<macos_digest>.shadow.<worker_host_triple>.json`, ignoring `NotFound`.
    pub fn remove_shadow_mapping(
        &self,
        macos_digest: &str,
        worker_host_triple: &str,
    ) -> anyhow::Result<()> {
        let path = self.shadow_mapping_path(macos_digest, worker_host_triple)?;
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Returns the advisory `flock` path `<root>/<ab>/<cd>/<macos_digest>.shadow.<worker_host_triple>.lock`.
    pub fn shadow_lock_path(
        &self,
        macos_digest: &str,
        worker_host_triple: &str,
    ) -> anyhow::Result<PathBuf> {
        CasStore::validate_digest(macos_digest)?;
        Self::validate_worker_host_triple(worker_host_triple)?;
        let ab = &macos_digest[0..2];
        let cd = &macos_digest[2..4];
        Ok(self
            .root
            .join(ab)
            .join(cd)
            .join(format!("{macos_digest}.shadow.{worker_host_triple}.lock")))
    }

    fn shadow_taint_path(&self, artifact_digest: &str) -> anyhow::Result<PathBuf> {
        CasStore::validate_digest(artifact_digest)?;
        let ab = &artifact_digest[0..2];
        let cd = &artifact_digest[2..4];
        Ok(self
            .root
            .join(ab)
            .join(cd)
            .join(format!("{artifact_digest}.taint.json")))
    }

    /// Atomically persists `<artifact_digest>.taint.json` with `0o600` permissions on Unix.
    pub fn record_shadow_taint(
        &self,
        artifact_digest: &str,
        record: &ShadowTaintRecord,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            record.version == SHADOW_TAINT_RECORD_VERSION,
            "unexpected ShadowTaintRecord version: {}",
            record.version
        );
        let final_path = self.shadow_taint_path(artifact_digest)?;
        Self::write_json_atomic_private(&final_path, record)
    }

    /// Loads persisted `ShadowTaintRecord` for `artifact_digest`, returning `Ok(None)` on
    /// missing file, corrupted JSON, or mismatched `version`.
    pub fn load_shadow_taint(
        &self,
        artifact_digest: &str,
    ) -> anyhow::Result<Option<ShadowTaintRecord>> {
        let path = self.shadow_taint_path(artifact_digest)?;
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let Ok(record) = serde_json::from_slice::<ShadowTaintRecord>(&bytes) else {
            return Ok(None);
        };
        if record.version != SHADOW_TAINT_RECORD_VERSION {
            return Ok(None);
        }
        Ok(Some(record))
    }

    /// Fast check returning `true` iff `<digest>.taint.json` exists and parses with
    /// `version == SHADOW_TAINT_RECORD_VERSION` (returns `false` on invalid digest / missing / corrupt).
    pub fn is_shadow_tainted(&self, artifact_digest: &str) -> bool {
        if let Some(ref cache) = self.cache
            && DagReadCache::contains_set(&cache.shadow_tainted, &self.root, artifact_digest)
        {
            return true;
        }
        let Ok(path) = self.shadow_taint_path(artifact_digest) else {
            return false;
        };
        if !path.is_file() {
            return false;
        }
        let tainted = self
            .load_shadow_taint(artifact_digest)
            .ok()
            .flatten()
            .is_some();
        if tainted && let Some(ref cache) = self.cache {
            DagReadCache::insert_set(&cache.shadow_tainted, &self.root, artifact_digest);
        }
        tainted
    }

    /// Returns `<dag_root>/<ab>/<cd>/<digest>.rebuild.lock` (validating `artifact_digest`),
    /// used with `ShadowFileLock::acquire` to serialize concurrent local rebuilds.
    pub fn shadow_taint_lock_path(&self, artifact_digest: &str) -> anyhow::Result<PathBuf> {
        CasStore::validate_digest(artifact_digest)?;
        let ab = &artifact_digest[0..2];
        let cd = &artifact_digest[2..4];
        Ok(self
            .root
            .join(ab)
            .join(cd)
            .join(format!("{artifact_digest}.rebuild.lock")))
    }

    pub fn record_bidirectional_pair(
        &self,
        rlib_filename: &str,
        rlib_digest: &str,
        rmeta_filename: &str,
        rmeta_digest: &str,
    ) -> anyhow::Result<()> {
        if self.skip_bidirectional_pair_writes {
            return Ok(());
        }
        CasStore::validate_digest(rlib_digest)?;
        CasStore::validate_digest(rmeta_digest)?;
        anyhow::ensure!(
            is_valid_rlib_filename(rlib_filename),
            "invalid rlib pair filename: {rlib_filename:?}"
        );
        anyhow::ensure!(
            is_valid_rmeta_filename(rmeta_filename),
            "invalid rmeta pair filename: {rmeta_filename:?}"
        );
        self.record_rmeta_pair(rlib_digest, rmeta_filename, rmeta_digest)?;
        self.record_rlib_pair(rmeta_digest, rlib_filename, rlib_digest)?;
        Ok(())
    }

    fn valid_rmeta_pair_for_rlib(&self, rlib_digest: &str) -> Option<RmetaPair> {
        let pair = self.load_rmeta_pair(rlib_digest).ok().flatten()?;
        self.load(&pair.digest).ok().flatten()?;
        Some(pair)
    }

    pub fn hash_file(path: &Path) -> anyhow::Result<String> {
        let mut file = fs::File::open(path)?;
        let mut hasher = blake3::Hasher::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        Ok(hasher.finalize().to_hex().to_string())
    }

    fn inspect_dep_file_memo<F>(
        memo: &mut HashMap<PathBuf, DepFileInfo>,
        path: &Path,
        inspect_file: &F,
    ) -> Option<DepFileInfo>
    where
        F: Fn(&Path) -> Option<DepFileInfo>,
    {
        if let Some(info) = memo.get(path) {
            return Some(info.clone());
        }
        let info = inspect_file(path)?;
        memo.insert(path.to_path_buf(), info.clone());
        Some(info)
    }

    pub fn resolve_transitive_closure(
        &self,
        direct_externs: &[DirectExtern],
        dep_search_dirs: &[SearchDir],
    ) -> Option<ResolvedDeps> {
        self.resolve_transitive_closure_with_mode(direct_externs, dep_search_dirs, false)
    }

    pub fn resolve_transitive_closure_with_mode(
        &self,
        direct_externs: &[DirectExtern],
        dep_search_dirs: &[SearchDir],
        prefer_rmeta: bool,
    ) -> Option<ResolvedDeps> {
        let direct_extern_paths: Vec<PathBuf> =
            direct_externs.iter().map(|e| e.path.clone()).collect();
        self.resolve_transitive_closure_in_process(
            &direct_extern_paths,
            dep_search_dirs,
            prefer_rmeta,
            |p| crate::client::cache::inspect_dep_file_uncached(p).ok(),
        )
    }

    pub fn resolve_transitive_closure_in_process<F>(
        &self,
        direct_extern_paths: &[PathBuf],
        dep_search_dirs: &[SearchDir],
        prefer_rmeta: bool,
        inspect_file: F,
    ) -> Option<ResolvedDeps>
    where
        F: Fn(&Path) -> Option<DepFileInfo>,
    {
        let mut info_memo: HashMap<PathBuf, DepFileInfo> = HashMap::new();
        let mut visited_digests: HashSet<String> = HashSet::new();
        let mut queue: VecDeque<String> = VecDeque::new();

        let mut dir_list: Vec<SearchDir> = dep_search_dirs.to_vec();
        let mut extra_dep_dirs: Vec<SearchDir> = Vec::new();
        let mut accum = ResolvedDepAccum::new();
        let mut hydrate_stub_sizes: HashMap<String, u64> = HashMap::new();
        let mut direct_dep_entries: Vec<DepEntry> = Vec::new();
        let mut seen_direct_entries: HashSet<(String, String)> = HashSet::new();
        let mut direct_extern_canonical: HashMap<PathBuf, String> = HashMap::new();

        for ext_path in direct_extern_paths {
            let filename = ext_path.file_name()?.to_str()?.to_string();
            if filename.is_empty() || filename.contains('\0') {
                return None;
            }
            let parent = ext_path.parent()?.to_path_buf();
            let dir_idx = resolve_or_insert_dir_idx(&mut dir_list, &mut extra_dep_dirs, &parent);

            let orig_info = Self::inspect_dep_file_memo(&mut info_memo, ext_path, &inspect_file)?;
            record_hydrate_stub_size(&mut hydrate_stub_sizes, &orig_info);
            let orig_kind = ArtifactKind::from_path(ext_path);

            if seen_direct_entries.insert((filename.clone(), orig_info.digest.clone())) {
                direct_dep_entries.push(DepEntry {
                    filename: filename.clone(),
                    digest: orig_info.digest.clone(),
                    artifact_kind: orig_kind,
                });
            }

            let substituted = if prefer_rmeta
                && orig_kind == ArtifactKind::Rlib
                && let Some(pair) = self.valid_rmeta_pair_for_rlib(&orig_info.digest)
            {
                let rmeta_path = parent.join(&pair.filename);
                if let Some(rmeta_info) =
                    Self::inspect_dep_file_memo(&mut info_memo, &rmeta_path, &inspect_file)
                    && rmeta_info.digest == pair.digest
                {
                    Some((pair.filename, rmeta_path, rmeta_info))
                } else {
                    None
                }
            } else {
                None
            };

            let (used_filename, used_path, used_info, used_kind) =
                if let Some((rmeta_filename, rmeta_path, rmeta_info)) = substituted {
                    (rmeta_filename, rmeta_path, rmeta_info, ArtifactKind::Rmeta)
                } else {
                    if !prefer_rmeta
                        && orig_kind == ArtifactKind::Rlib
                        && let Some(rmeta_pair) = self.load_rmeta_pair(&orig_info.digest).ok().flatten()
                    {
                        let companion_path = parent.join(&rmeta_pair.filename);
                        if let Some(rmeta_info) = Self::inspect_dep_file_memo(
                            &mut info_memo,
                            &companion_path,
                            &inspect_file,
                        ) && rmeta_info.digest == rmeta_pair.digest
                        {
                            record_hydrate_stub_size(&mut hydrate_stub_sizes, &rmeta_info);
                            accum.push(
                                self,
                                companion_path,
                                format!("deps/{dir_idx}/{}", rmeta_pair.filename),
                                &rmeta_info,
                                ArtifactKind::Rmeta,
                            );
                        }
                    }
                    (filename, ext_path.clone(), orig_info, orig_kind)
                };

            direct_extern_canonical.insert(
                ext_path.clone(),
                format!("{CANONICAL_PREFIX}/deps/{dir_idx}/{used_filename}"),
            );

            accum.push(
                self,
                used_path,
                format!("deps/{dir_idx}/{used_filename}"),
                &used_info,
                used_kind,
            );

            if visited_digests.insert(used_info.digest.clone()) {
                queue.push_back(used_info.digest);
            }
        }

        let mut dir_lookup = DirFileLookup::new(&dir_list);
        let mut seen_edges: HashSet<(String, String, ArtifactKind)> = HashSet::new();

        while let Some(digest) = queue.pop_front() {
            let mut entries = self.load(&digest).ok()??;
            let mut refreshed_entries = false;
            'retry_digest: loop {
                let mut need_refresh = false;
                for entry in &entries {
                    if !is_valid_dep_filename(&entry.filename) {
                        return None;
                    }
                    let edge_key = (
                        entry.digest.clone(),
                        entry.filename.clone(),
                        entry.artifact_kind,
                    );
                    if seen_edges.contains(&edge_key) {
                        continue;
                    }

                    if prefer_rmeta {
                        if entry.artifact_kind == ArtifactKind::Rlib
                            && let Some(pair) = self.valid_rmeta_pair_for_rlib(&entry.digest)
                            && let Some((dir_idx, matched_path, info)) =
                                find_matching_dep_in_dirs_sync(
                                    &mut info_memo,
                                    &mut dir_lookup,
                                    &pair.filename,
                                    &pair.digest,
                                    &inspect_file,
                                )
                        {
                            seen_edges.insert(edge_key);
                            record_hydrate_stub_size(&mut hydrate_stub_sizes, &info);
                            accum.push(
                                self,
                                matched_path,
                                format!("deps/{dir_idx}/{}", pair.filename),
                                &info,
                                ArtifactKind::Rmeta,
                            );
                            if visited_digests.insert(pair.digest.clone()) {
                                queue.push_back(pair.digest);
                            }
                            continue;
                        }

                        let Some((dir_idx, matched_path, info)) = find_matching_dep_in_dirs_sync(
                            &mut info_memo,
                            &mut dir_lookup,
                            &entry.filename,
                            &entry.digest,
                            &inspect_file,
                        ) else {
                            need_refresh = true;
                            break;
                        };
                        seen_edges.insert(edge_key);
                        record_hydrate_stub_size(&mut hydrate_stub_sizes, &info);
                        accum.push(
                            self,
                            matched_path,
                            format!("deps/{dir_idx}/{}", entry.filename),
                            &info,
                            entry.artifact_kind,
                        );
                        if visited_digests.insert(entry.digest.clone()) {
                            queue.push_back(entry.digest.clone());
                        }
                        continue;
                    }

                    match entry.artifact_kind {
                        ArtifactKind::Rmeta => {
                            let Some(mut rlib_pair) = self.load_rlib_pair(&entry.digest).ok().flatten() else {
                                need_refresh = true;
                                break;
                            };
                            let Some((dir_idx, rlib_path, rlib_info)) = find_matching_dep_in_dirs_sync(
                                &mut info_memo,
                                &mut dir_lookup,
                                &rlib_pair.filename,
                                &rlib_pair.digest,
                                &inspect_file,
                            )
                            .or_else(|| {
                                let refreshed =
                                    self.load_rlib_pair_uncached(&entry.digest).ok().flatten()?;
                                if refreshed == rlib_pair {
                                    return None;
                                }
                                rlib_pair = refreshed;
                                find_matching_dep_in_dirs_sync(
                                    &mut info_memo,
                                    &mut dir_lookup,
                                    &rlib_pair.filename,
                                    &rlib_pair.digest,
                                    &inspect_file,
                                )
                            }) else {
                                need_refresh = true;
                                break;
                            };
                            seen_edges.insert(edge_key);
                            record_hydrate_stub_size(&mut hydrate_stub_sizes, &rlib_info);
                            accum.push(
                                self,
                                rlib_path.clone(),
                                format!("deps/{dir_idx}/{}", rlib_pair.filename),
                                &rlib_info,
                                ArtifactKind::Rlib,
                            );

                            if let Some(dir_path) = rlib_path.parent() {
                                let companion_path = dir_path.join(&entry.filename);
                                if let Some(companion_info) = Self::inspect_dep_file_memo(
                                    &mut info_memo,
                                    &companion_path,
                                    &inspect_file,
                                ) && companion_info.digest == entry.digest
                                {
                                    record_hydrate_stub_size(
                                        &mut hydrate_stub_sizes,
                                        &companion_info,
                                    );
                                    accum.push(
                                        self,
                                        companion_path,
                                        format!("deps/{dir_idx}/{}", entry.filename),
                                        &companion_info,
                                        ArtifactKind::Rmeta,
                                    );
                                }
                            }

                            let next_digest =
                                if self.load(&rlib_pair.digest).ok().flatten().is_some() {
                                    rlib_pair.digest
                                } else {
                                    entry.digest.clone()
                                };
                            if visited_digests.insert(next_digest.clone()) {
                                queue.push_back(next_digest);
                            }
                        }
                        ArtifactKind::Rlib => {
                            let Some((dir_idx, matched_path, info)) =
                                find_matching_dep_in_dirs_sync(
                                    &mut info_memo,
                                    &mut dir_lookup,
                                    &entry.filename,
                                    &entry.digest,
                                    &inspect_file,
                                )
                            else {
                                need_refresh = true;
                                break;
                            };
                            seen_edges.insert(edge_key);
                            record_hydrate_stub_size(&mut hydrate_stub_sizes, &info);
                            accum.push(
                                self,
                                matched_path.clone(),
                                format!("deps/{dir_idx}/{}", entry.filename),
                                &info,
                                ArtifactKind::Rlib,
                            );

                            if let Some(rmeta_pair) =
                                self.load_rmeta_pair(&entry.digest).ok().flatten()
                                && let Some(dir_path) = matched_path.parent()
                            {
                                let companion_path = dir_path.join(&rmeta_pair.filename);
                                if let Some(rmeta_info) = Self::inspect_dep_file_memo(
                                    &mut info_memo,
                                    &companion_path,
                                    &inspect_file,
                                ) && rmeta_info.digest == rmeta_pair.digest
                                {
                                    record_hydrate_stub_size(&mut hydrate_stub_sizes, &rmeta_info);
                                    accum.push(
                                        self,
                                        companion_path,
                                        format!("deps/{dir_idx}/{}", rmeta_pair.filename),
                                        &rmeta_info,
                                        ArtifactKind::Rmeta,
                                    );
                                }
                            }

                            if visited_digests.insert(entry.digest.clone()) {
                                queue.push_back(entry.digest.clone());
                            }
                        }
                        ArtifactKind::So
                        | ArtifactKind::Dylib
                        | ArtifactKind::Dll
                        | ArtifactKind::Other => {
                            let Some((dir_idx, matched_path, info)) =
                                find_matching_dep_in_dirs_sync(
                                    &mut info_memo,
                                    &mut dir_lookup,
                                    &entry.filename,
                                    &entry.digest,
                                    &inspect_file,
                                )
                            else {
                                need_refresh = true;
                                break;
                            };
                            seen_edges.insert(edge_key);
                            record_hydrate_stub_size(&mut hydrate_stub_sizes, &info);
                            accum.push(
                                self,
                                matched_path,
                                format!("deps/{dir_idx}/{}", entry.filename),
                                &info,
                                entry.artifact_kind,
                            );
                            if visited_digests.insert(entry.digest.clone()) {
                                queue.push_back(entry.digest.clone());
                            }
                        }
                    }
                }
                if need_refresh {
                    if !refreshed_entries {
                        refreshed_entries = true;
                        if let Some(fresh) = self.load_uncached(&digest).ok().flatten()
                            && fresh != entries
                        {
                            entries = fresh;
                            continue 'retry_digest;
                        }
                    }
                    return None;
                }
                break;
            }
        }

        let stub_bytes_to_hydrate = hydrate_stub_sizes
            .values()
            .copied()
            .fold(0u64, u64::saturating_add);

        Some(ResolvedDeps {
            files: accum.files,
            direct_dep_entries,
            direct_extern_canonical,
            extra_dep_dirs,
            has_so_inputs: accum.has_so_inputs,
            has_dylib_inputs: accum.has_dylib_inputs,
            stub_bytes_to_hydrate,
            native_libs: accum.native_libs,
            has_shadow_tainted_inputs: accum.has_shadow_tainted_inputs,
        })
    }

    async fn batch_inspect_paths(
        memo: &mut HashMap<PathBuf, DepFileInfo>,
        paths: &[PathBuf],
        daemon: &DaemonClient,
    ) {
        let mut pending = Vec::new();
        let mut seen = HashSet::new();
        for p in paths {
            if !memo.contains_key(p) && seen.insert(p.clone()) {
                pending.push(p.clone());
            }
        }
        if pending.is_empty() {
            return;
        }

        match daemon.inspect_dep_files(&pending).await {
            Ok(entries) if entries.len() == pending.len() => {
                for (path, maybe_info) in pending.into_iter().zip(entries) {
                    if let Some(info) = maybe_info {
                        memo.insert(path, info);
                    }
                }
            }
            _ => {
                let inspected = tokio::task::spawn_blocking(move || {
                    pending
                        .into_iter()
                        .filter_map(|path| {
                            let info =
                                crate::client::cache::inspect_dep_file_uncached(&path).ok()?;
                            Some((path, info))
                        })
                        .collect::<Vec<_>>()
                })
                .await
                .unwrap_or_default();
                for (path, info) in inspected {
                    memo.insert(path, info);
                }
            }
        }
    }

    /// Resolves the transitive dependency closure using level-by-level BFS batch
    /// inspection via `daemon.inspect_dep_files` (direct probing when `dir_list` is
    /// small, and a lazy per-invocation filename index for multi-dir Cargo 1.100+ layouts).
    pub async fn resolve_transitive_closure_with_daemon(
        &self,
        direct_externs: &[DirectExtern],
        dep_search_dirs: &[SearchDir],
        daemon: &DaemonClient,
    ) -> Option<ResolvedDeps> {
        self.resolve_transitive_closure_with_daemon_mode(
            direct_externs,
            dep_search_dirs,
            daemon,
            false,
        )
        .await
    }

    pub async fn resolve_transitive_closure_with_daemon_mode(
        &self,
        direct_externs: &[DirectExtern],
        dep_search_dirs: &[SearchDir],
        daemon: &DaemonClient,
        prefer_rmeta: bool,
    ) -> Option<ResolvedDeps> {
        let mut info_memo: HashMap<PathBuf, DepFileInfo> = HashMap::new();
        let mut visited_digests: HashSet<String> = HashSet::new();
        let mut frontier: Vec<String> = Vec::new();

        let mut dir_list: Vec<SearchDir> = dep_search_dirs.to_vec();
        let mut extra_dep_dirs: Vec<SearchDir> = Vec::new();
        let mut accum = ResolvedDepAccum::new();
        let mut hydrate_stub_sizes: HashMap<String, u64> = HashMap::new();
        let mut direct_dep_entries: Vec<DepEntry> = Vec::new();
        let mut seen_direct_entries: HashSet<(String, String)> = HashSet::new();
        let mut direct_extern_canonical: HashMap<PathBuf, String> = HashMap::new();

        let direct_paths: Vec<PathBuf> = direct_externs.iter().map(|e| e.path.clone()).collect();
        Self::batch_inspect_paths(&mut info_memo, &direct_paths, daemon).await;

        let mut direct_rmeta_candidates: Vec<Option<(RmetaPair, PathBuf)>> =
            vec![None; direct_externs.len()];
        {
            let mut rmeta_batch: Vec<PathBuf> = Vec::new();
            let mut seen_rmeta: HashSet<PathBuf> = HashSet::new();
            for (idx, ext) in direct_externs.iter().enumerate() {
                if ArtifactKind::from_path(&ext.path) != ArtifactKind::Rlib {
                    continue;
                }
                let Some(parent) = ext.path.parent() else {
                    continue;
                };
                let Some(orig_info) = info_memo.get(&ext.path) else {
                    continue;
                };
                let pair = if prefer_rmeta {
                    self.valid_rmeta_pair_for_rlib(&orig_info.digest)
                } else {
                    self.load_rmeta_pair(&orig_info.digest).ok().flatten()
                };
                let Some(pair) = pair else {
                    continue;
                };
                let rmeta_path = parent.join(&pair.filename);
                if !info_memo.contains_key(&rmeta_path)
                    && rmeta_path.is_file()
                    && seen_rmeta.insert(rmeta_path.clone())
                {
                    rmeta_batch.push(rmeta_path.clone());
                }
                direct_rmeta_candidates[idx] = Some((pair, rmeta_path));
            }
            Self::batch_inspect_paths(&mut info_memo, &rmeta_batch, daemon).await;
        }

        for (idx, ext) in direct_externs.iter().enumerate() {
            let filename = ext.path.file_name()?.to_str()?.to_string();
            if filename.is_empty() || filename.contains('\0') {
                return None;
            }
            let parent = ext.path.parent()?.to_path_buf();
            let dir_idx = resolve_or_insert_dir_idx(&mut dir_list, &mut extra_dep_dirs, &parent);

            let orig_info = info_memo.get(&ext.path)?.clone();
            record_hydrate_stub_size(&mut hydrate_stub_sizes, &orig_info);
            let orig_kind = ArtifactKind::from_path(&ext.path);

            if seen_direct_entries.insert((filename.clone(), orig_info.digest.clone())) {
                direct_dep_entries.push(DepEntry {
                    filename: filename.clone(),
                    digest: orig_info.digest.clone(),
                    artifact_kind: orig_kind,
                });
            }

            let candidate = direct_rmeta_candidates[idx].take();
            let (used_filename, used_path, used_info, used_kind) = if prefer_rmeta {
                if let Some((pair, rmeta_path)) = candidate
                    && let Some(rmeta_info) = info_memo.get(&rmeta_path).cloned()
                    && rmeta_info.digest == pair.digest
                {
                    (pair.filename, rmeta_path, rmeta_info, ArtifactKind::Rmeta)
                } else {
                    (filename, ext.path.clone(), orig_info, orig_kind)
                }
            } else {
                if let Some((pair, companion_path)) = candidate
                    && let Some(rmeta_info) = info_memo.get(&companion_path).cloned()
                    && rmeta_info.digest == pair.digest
                {
                    record_hydrate_stub_size(&mut hydrate_stub_sizes, &rmeta_info);
                    accum.push(
                        self,
                        companion_path,
                        format!("deps/{dir_idx}/{}", pair.filename),
                        &rmeta_info,
                        ArtifactKind::Rmeta,
                    );
                }
                (filename, ext.path.clone(), orig_info, orig_kind)
            };

            direct_extern_canonical.insert(
                ext.path.clone(),
                format!("{CANONICAL_PREFIX}/deps/{dir_idx}/{used_filename}"),
            );

            accum.push(
                self,
                used_path,
                format!("deps/{dir_idx}/{used_filename}"),
                &used_info,
                used_kind,
            );

            if visited_digests.insert(used_info.digest.clone()) {
                frontier.push(used_info.digest);
            }
        }

        let mut dir_lookup = DirFileLookup::new(&dir_list);
        let mut seen_edges: HashSet<(String, String, ArtifactKind)> = HashSet::new();

        while !frontier.is_empty() {
            struct LevelEntry {
                entry: DepEntry,
                rmeta_pair: Option<RmetaPair>,
                rlib_pair: Option<RlibPair>,
            }
            let mut level_entries: Vec<LevelEntry> = Vec::new();
            let mut first_batch: Vec<PathBuf> = Vec::new();
            let mut seen_first: HashSet<PathBuf> = HashSet::new();

            for digest in frontier {
                let entries = self.load(&digest).ok()??;
                for entry in entries {
                    if !is_valid_dep_filename(&entry.filename) {
                        return None;
                    }
                    if !seen_edges.insert((
                        entry.digest.clone(),
                        entry.filename.clone(),
                        entry.artifact_kind,
                    )) {
                        continue;
                    }
                    let (rmeta_pair, rlib_pair, target_filename) = if prefer_rmeta {
                        let rmeta_pair = if entry.artifact_kind == ArtifactKind::Rlib {
                            self.valid_rmeta_pair_for_rlib(&entry.digest)
                        } else {
                            None
                        };
                        let target_filename = match rmeta_pair.as_ref() {
                            Some(pair) => pair.filename.clone(),
                            None => entry.filename.clone(),
                        };
                        (rmeta_pair, None, target_filename)
                    } else {
                        match entry.artifact_kind {
                            ArtifactKind::Rmeta => {
                                let rlib_pair = self.load_rlib_pair(&entry.digest).ok().flatten()?;
                                let target_filename = rlib_pair.filename.clone();
                                (None, Some(rlib_pair), target_filename)
                            }
                            ArtifactKind::Rlib => {
                                let rmeta_pair =
                                    self.load_rmeta_pair(&entry.digest).ok().flatten();
                                (rmeta_pair, None, entry.filename.clone())
                            }
                            ArtifactKind::So
                            | ArtifactKind::Dylib
                            | ArtifactKind::Dll
                            | ArtifactKind::Other => {
                                (None, None, entry.filename.clone())
                            }
                        }
                    };
                    dir_lookup.for_each_existing_candidate(&target_filename, |_, candidate| {
                        if !info_memo.contains_key(candidate) {
                            let owned = candidate.to_path_buf();
                            if seen_first.insert(owned.clone()) {
                                first_batch.push(owned);
                            }
                        }
                        false
                    });
                    level_entries.push(LevelEntry {
                        entry,
                        rmeta_pair,
                        rlib_pair,
                    });
                }
            }

            Self::batch_inspect_paths(&mut info_memo, &first_batch, daemon).await;

            let mut second_batch: Vec<PathBuf> = Vec::new();
            let mut seen_second: HashSet<PathBuf> = HashSet::new();
            let mut resolved_rmetas: Vec<Option<(usize, PathBuf, RmetaPair, DepFileInfo)>> =
                Vec::with_capacity(level_entries.len());

            for item in &level_entries {
                if prefer_rmeta {
                    let mut rmeta_match = None;
                    if let Some(ref pair) = item.rmeta_pair {
                        if let Some((dir_idx, candidate, info)) = find_matching_dep_in_dirs_memo(
                            &info_memo,
                            &mut dir_lookup,
                            &pair.filename,
                            &pair.digest,
                        ) {
                            rmeta_match = Some((dir_idx, candidate, pair.clone(), info));
                        } else {
                            dir_lookup.for_each_existing_candidate(
                                &item.entry.filename,
                                |_, candidate| {
                                    if !info_memo.contains_key(candidate) {
                                        let owned = candidate.to_path_buf();
                                        if seen_second.insert(owned.clone()) {
                                            second_batch.push(owned);
                                        }
                                    }
                                    false
                                },
                            );
                        }
                    }
                    resolved_rmetas.push(rmeta_match);
                } else {
                    resolved_rmetas.push(None);
                    if let Some(ref rlib_pair) = item.rlib_pair {
                        if let Some((_dir_idx, rlib_path, _)) = find_matching_dep_in_dirs_memo(
                            &info_memo,
                            &mut dir_lookup,
                            &rlib_pair.filename,
                            &rlib_pair.digest,
                        ) && let Some(dir_path) = rlib_path.parent()
                        {
                            let companion = dir_path.join(&item.entry.filename);
                            if !info_memo.contains_key(&companion)
                                && companion.is_file()
                                && seen_second.insert(companion.clone())
                            {
                                second_batch.push(companion);
                            }
                        }
                    } else if let Some(ref rmeta_pair) = item.rmeta_pair
                        && let Some((_dir_idx, rlib_path, _)) = find_matching_dep_in_dirs_memo(
                            &info_memo,
                            &mut dir_lookup,
                            &item.entry.filename,
                            &item.entry.digest,
                        )
                        && let Some(dir_path) = rlib_path.parent()
                    {
                        let companion = dir_path.join(&rmeta_pair.filename);
                        if !info_memo.contains_key(&companion)
                            && companion.is_file()
                            && seen_second.insert(companion.clone())
                        {
                            second_batch.push(companion);
                        }
                    }
                }
            }

            Self::batch_inspect_paths(&mut info_memo, &second_batch, daemon).await;

            let mut next_frontier = Vec::new();
            for (item, rmeta_match) in level_entries.into_iter().zip(resolved_rmetas) {
                if prefer_rmeta {
                    if let Some((dir_idx, matched_path, pair, info)) = rmeta_match {
                        record_hydrate_stub_size(&mut hydrate_stub_sizes, &info);
                        accum.push(
                            self,
                            matched_path,
                            format!("deps/{dir_idx}/{}", pair.filename),
                            &info,
                            ArtifactKind::Rmeta,
                        );
                        if visited_digests.insert(pair.digest.clone()) {
                            next_frontier.push(pair.digest);
                        }
                        continue;
                    }

                    let entry = item.entry;
                    let (dir_idx, matched_path, info) = find_matching_dep_in_dirs_memo(
                        &info_memo,
                        &mut dir_lookup,
                        &entry.filename,
                        &entry.digest,
                    )?;
                    record_hydrate_stub_size(&mut hydrate_stub_sizes, &info);
                    accum.push(
                        self,
                        matched_path,
                        format!("deps/{dir_idx}/{}", entry.filename),
                        &info,
                        entry.artifact_kind,
                    );
                    if visited_digests.insert(entry.digest.clone()) {
                        next_frontier.push(entry.digest);
                    }
                    continue;
                }

                if let Some(rlib_pair) = item.rlib_pair {
                    let (dir_idx, rlib_path, rlib_info) = find_matching_dep_in_dirs_memo(
                        &info_memo,
                        &mut dir_lookup,
                        &rlib_pair.filename,
                        &rlib_pair.digest,
                    )?;
                    record_hydrate_stub_size(&mut hydrate_stub_sizes, &rlib_info);
                    accum.push(
                        self,
                        rlib_path.clone(),
                        format!("deps/{dir_idx}/{}", rlib_pair.filename),
                        &rlib_info,
                        ArtifactKind::Rlib,
                    );

                    if let Some(dir_path) = rlib_path.parent() {
                        let companion_path = dir_path.join(&item.entry.filename);
                        if let Some(companion_info) = info_memo.get(&companion_path).cloned()
                            && companion_info.digest == item.entry.digest
                        {
                            record_hydrate_stub_size(&mut hydrate_stub_sizes, &companion_info);
                            accum.push(
                                self,
                                companion_path,
                                format!("deps/{dir_idx}/{}", item.entry.filename),
                                &companion_info,
                                ArtifactKind::Rmeta,
                            );
                        }
                    }

                    let next_digest = if self.load(&rlib_pair.digest).ok().flatten().is_some() {
                        rlib_pair.digest
                    } else {
                        item.entry.digest
                    };
                    if visited_digests.insert(next_digest.clone()) {
                        next_frontier.push(next_digest);
                    }
                } else {
                    let entry = item.entry;
                    let (dir_idx, matched_path, info) = find_matching_dep_in_dirs_memo(
                        &info_memo,
                        &mut dir_lookup,
                        &entry.filename,
                        &entry.digest,
                    )?;
                    record_hydrate_stub_size(&mut hydrate_stub_sizes, &info);
                    accum.push(
                        self,
                        matched_path.clone(),
                        format!("deps/{dir_idx}/{}", entry.filename),
                        &info,
                        entry.artifact_kind,
                    );

                    if let Some(rmeta_pair) = item.rmeta_pair
                        && let Some(dir_path) = matched_path.parent()
                    {
                        let companion_path = dir_path.join(&rmeta_pair.filename);
                        if let Some(rmeta_info) = info_memo.get(&companion_path).cloned()
                            && rmeta_info.digest == rmeta_pair.digest
                        {
                            record_hydrate_stub_size(&mut hydrate_stub_sizes, &rmeta_info);
                            accum.push(
                                self,
                                companion_path,
                                format!("deps/{dir_idx}/{}", rmeta_pair.filename),
                                &rmeta_info,
                                ArtifactKind::Rmeta,
                            );
                        }
                    }

                    if visited_digests.insert(entry.digest.clone()) {
                        next_frontier.push(entry.digest);
                    }
                }
            }

            frontier = next_frontier;
        }

        let stub_bytes_to_hydrate = hydrate_stub_sizes
            .values()
            .copied()
            .fold(0u64, u64::saturating_add);

        Some(ResolvedDeps {
            files: accum.files,
            direct_dep_entries,
            direct_extern_canonical,
            extra_dep_dirs,
            has_so_inputs: accum.has_so_inputs,
            has_dylib_inputs: accum.has_dylib_inputs,
            stub_bytes_to_hydrate,
            native_libs: accum.native_libs,
            has_shadow_tainted_inputs: accum.has_shadow_tainted_inputs,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    fn write_and_hash(path: &Path, data: &[u8]) -> String {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, data).unwrap();
        DagStore::hash_file(path).unwrap()
    }

    #[test]
    fn dag_record_load_and_transitive_resolution() {
        let tmp = TempDir::new().unwrap();
        let dag = DagStore::new(tmp.path().join("dag"));
        let deps0 = tmp.path().join("deps0");
        let deps1 = tmp.path().join("deps1");

        let a_path = deps0.join("liba-111.rlib");
        let b_path = deps1.join("libb-222.rlib");
        let pm_path = deps0.join("libpm-333.so");
        let c_path = deps1.join("libc-444.rlib");

        let a_digest = write_and_hash(&a_path, b"crate a");
        let b_digest = write_and_hash(&b_path, b"crate b");
        let pm_digest = write_and_hash(&pm_path, b"proc macro so");
        let c_digest = write_and_hash(&c_path, b"crate c");

        dag.record(&a_digest, &[]).unwrap();
        dag.record(
            &b_digest,
            &[DepEntry {
                filename: "liba-111.rlib".to_string(),
                digest: a_digest.clone(),
                artifact_kind: ArtifactKind::Rlib,
            }],
        )
        .unwrap();
        dag.record(&pm_digest, &[]).unwrap();
        dag.record(
            &c_digest,
            &[
                DepEntry {
                    filename: "libb-222.rlib".to_string(),
                    digest: b_digest.clone(),
                    artifact_kind: ArtifactKind::Rlib,
                },
                DepEntry {
                    filename: "libpm-333.so".to_string(),
                    digest: pm_digest.clone(),
                    artifact_kind: ArtifactKind::So,
                },
            ],
        )
        .unwrap();

        assert_eq!(dag.load(&a_digest).unwrap().unwrap().len(), 0);
        assert_eq!(dag.load(&c_digest).unwrap().unwrap().len(), 2);

        let direct_externs = vec![DirectExtern {
            arg_idx: 1,
            attached_eq: false,
            prefix_with_eq: "c=".to_string(),
            crate_name: "c".to_string(),
            path: c_path.clone(),
        }];
        let search_dirs = vec![
            SearchDir {
                path: deps0.clone(),
                idx: 0,
            },
            SearchDir {
                path: deps1.clone(),
                idx: 1,
            },
        ];

        let resolved = dag
            .resolve_transitive_closure(&direct_externs, &search_dirs)
            .expect("transitive closure should resolve");

        assert!(resolved.has_so_inputs);
        assert!(resolved.extra_dep_dirs.is_empty());
        assert_eq!(
            resolved.direct_extern_canonical.get(&c_path).map(String::as_str),
            Some("/__shardc__/deps/1/libc-444.rlib")
        );
        assert_eq!(resolved.direct_dep_entries.len(), 1);
        assert_eq!(resolved.direct_dep_entries[0].digest, c_digest);

        let mut canonicals: Vec<String> = resolved
            .files
            .iter()
            .map(|f| f.canonical_path.clone())
            .collect();
        canonicals.sort();
        assert_eq!(
            canonicals,
            vec![
                "deps/0/liba-111.rlib",
                "deps/0/libpm-333.so",
                "deps/1/libb-222.rlib",
                "deps/1/libc-444.rlib",
            ]
        );

        let pm_entry = resolved
            .files
            .iter()
            .find(|f| f.canonical_path == "deps/0/libpm-333.so")
            .unwrap();
        assert!(pm_entry.is_so);
        assert!(pm_entry.is_executable);
    }

    #[test]
    fn dag_missing_entry_or_digest_mismatch_returns_none() {
        let tmp = TempDir::new().unwrap();
        let dag = DagStore::new(tmp.path().join("dag"));
        let deps = tmp.path().join("deps");

        let a_path = deps.join("liba.rlib");
        let b_path = deps.join("libb.rlib");
        let a_digest = write_and_hash(&a_path, b"a v1");
        let b_digest = write_and_hash(&b_path, b"b v1");

        // Missing DAG record for b_digest
        let direct_externs = vec![DirectExtern {
            arg_idx: 0,
            attached_eq: false,
            prefix_with_eq: "b=".to_string(),
            crate_name: "b".to_string(),
            path: b_path.clone(),
        }];
        let search_dirs = vec![SearchDir {
            path: deps.clone(),
            idx: 0,
        }];
        assert!(
            dag.resolve_transitive_closure(&direct_externs, &search_dirs)
                .is_none()
        );

        // Record B -> [A], A -> [], then modify A on disk so digest mismatches.
        dag.record(&a_digest, &[]).unwrap();
        dag.record(
            &b_digest,
            &[DepEntry {
                filename: "liba.rlib".to_string(),
                digest: a_digest,
                artifact_kind: ArtifactKind::Rlib,
            }],
        )
        .unwrap();
        assert!(
            dag.resolve_transitive_closure(&direct_externs, &search_dirs)
                .is_some()
        );

        fs::write(&a_path, b"a v2 modified").unwrap();
        assert!(
            dag.resolve_transitive_closure(&direct_externs, &search_dirs)
                .is_none()
        );
    }

    #[test]
    fn dag_proc_macro_empty_edges_prevents_dragging_build_deps() {
        let tmp = TempDir::new().unwrap();
        let dag = DagStore::new(tmp.path().join("dag"));
        let deps = tmp.path().join("deps");

        // Build-only dep (not recorded in DAG, shouldn't even be touched)
        let syn_path = deps.join("libsyn.rlib");
        let _syn_digest = write_and_hash(&syn_path, b"syn");

        let pm_path = deps.join("libmy_macro.so");
        let pm_digest = write_and_hash(&pm_path, b"macro so");
        dag.record(&pm_digest, &[]).unwrap();

        let direct_externs = vec![DirectExtern {
            arg_idx: 0,
            attached_eq: false,
            prefix_with_eq: "my_macro=".to_string(),
            crate_name: "my_macro".to_string(),
            path: pm_path,
        }];
        let resolved = dag
            .resolve_transitive_closure(
                &direct_externs,
                &[SearchDir {
                    path: deps,
                    idx: 0,
                }],
            )
            .expect("proc-macro with [] should resolve cleanly");

        assert!(resolved.has_so_inputs);
        assert_eq!(resolved.files.len(), 1);
        assert_eq!(resolved.files[0].canonical_path, "deps/0/libmy_macro.so");
    }

    #[tokio::test]
    async fn dag_records_and_resolves_dylib_executable_without_has_so_inputs() {
        assert_eq!(
            ArtifactKind::from_path(Path::new("libpm.dylib")),
            ArtifactKind::Dylib
        );
        assert!(ArtifactKind::Dylib.is_host_dylib());
        assert!(ArtifactKind::So.is_host_dylib());
        assert!(!ArtifactKind::Rlib.is_host_dylib());
        assert!(!ArtifactKind::Rmeta.is_host_dylib());
        assert!(!ArtifactKind::Other.is_host_dylib());

        let tmp = TempDir::new().unwrap();
        let dag = DagStore::new(tmp.path().join("dag"));
        let deps = tmp.path().join("deps");

        // Ensure 0644 permissions on the .dylib so `is_executable` is proven to come from `is_host_dylib()`.
        let dylib_path = deps.join("libpm-123.dylib");
        let rlib_path = deps.join("libconsumer-456.rlib");
        let dylib_digest = write_and_hash(&dylib_path, b"macos dylib");
        #[cfg(unix)]
        fs::set_permissions(&dylib_path, fs::Permissions::from_mode(0o644)).unwrap();
        let rlib_digest = write_and_hash(&rlib_path, b"consumer rlib");

        dag.record(&dylib_digest, &[]).unwrap();
        dag.record(
            &rlib_digest,
            &[DepEntry {
                filename: "libpm-123.dylib".to_string(),
                digest: dylib_digest.clone(),
                artifact_kind: ArtifactKind::Dylib,
            }],
        )
        .unwrap();

        let direct_externs = vec![DirectExtern {
            arg_idx: 0,
            attached_eq: false,
            prefix_with_eq: "consumer=".to_string(),
            crate_name: "consumer".to_string(),
            path: rlib_path.clone(),
        }];
        let search_dirs = vec![SearchDir {
            path: deps.clone(),
            idx: 0,
        }];

        // Sync resolution path (transitive .dylib via .rlib)
        let sync_resolved = dag
            .resolve_transitive_closure(&direct_externs, &search_dirs)
            .expect("sync transitive closure with .dylib should resolve");
        assert!(!sync_resolved.has_so_inputs);
        let sync_dylib = sync_resolved
            .files
            .iter()
            .find(|f| f.canonical_path == "deps/0/libpm-123.dylib")
            .unwrap();
        assert!(sync_dylib.is_executable);
        assert!(!sync_dylib.is_so);

        // Daemon-batched resolution path (transitive .dylib via .rlib)
        let daemon = DaemonClient::for_socket(tmp.path().join("unused-daemon.sock"));
        let daemon_resolved = dag
            .resolve_transitive_closure_with_daemon(&direct_externs, &search_dirs, &daemon)
            .await
            .expect("daemon-batched transitive closure with .dylib should resolve");
        assert!(!daemon_resolved.has_so_inputs);
        assert!(daemon_resolved.has_dylib_inputs);
        assert!(daemon_resolved.has_host_dylib_inputs());
        let daemon_dylib = daemon_resolved
            .files
            .iter()
            .find(|f| f.canonical_path == "deps/0/libpm-123.dylib")
            .unwrap();
        assert!(daemon_dylib.is_executable);
        assert!(!daemon_dylib.is_so);

        // Direct .dylib extern (both sync and daemon-batched)
        let direct_dylib_externs = vec![DirectExtern {
            arg_idx: 0,
            attached_eq: false,
            prefix_with_eq: "pm=".to_string(),
            crate_name: "pm".to_string(),
            path: dylib_path,
        }];
        let direct_sync = dag
            .resolve_transitive_closure(&direct_dylib_externs, &search_dirs)
            .expect("sync direct .dylib should resolve");
        assert!(!direct_sync.has_so_inputs);
        assert!(direct_sync.has_dylib_inputs);
        assert!(direct_sync.has_host_dylib_inputs());
        assert!(direct_sync.files[0].is_executable);
        assert!(!direct_sync.files[0].is_so);

        let direct_daemon = dag
            .resolve_transitive_closure_with_daemon(&direct_dylib_externs, &search_dirs, &daemon)
            .await
            .expect("daemon direct .dylib should resolve");
        assert!(!direct_daemon.has_so_inputs);
        assert!(direct_daemon.has_dylib_inputs);
        assert!(direct_daemon.has_host_dylib_inputs());
        assert!(direct_daemon.files[0].is_executable);
        assert!(!direct_daemon.files[0].is_so);
    }

    #[tokio::test]
    async fn dag_prefer_rmeta_substitutes_direct_and_transitive_rlibs_and_guards_stale_rmeta() {
        let tmp = TempDir::new().unwrap();
        let dag = DagStore::new(tmp.path().join("dag"));
        let deps0 = tmp.path().join("deps0");
        let deps1 = tmp.path().join("deps1");

        // Transitive leaf: A (.rmeta + .rlib) and proc-macro .so (must never be substituted)
        let a_rmeta_path = deps0.join("liba-111.rmeta");
        let a_rlib_path = deps0.join("liba-111.rlib");
        let pm_path = deps0.join("libpm-333.so");

        let a_rmeta_digest = write_and_hash(&a_rmeta_path, b"crate a rmeta");
        let a_rlib_digest = write_and_hash(&a_rlib_path, b"crate a rlib larger payload");
        let pm_digest = write_and_hash(&pm_path, b"proc macro so");

        dag.record(&a_rmeta_digest, &[]).unwrap();
        dag.record(&a_rlib_digest, &[]).unwrap();
        dag.record_rmeta_pair(&a_rlib_digest, "liba-111.rmeta", &a_rmeta_digest)
            .unwrap();
        dag.record(&pm_digest, &[]).unwrap();

        // Direct extern: B (.rmeta + .rlib), depending on A (.rlib) and pm (.so)
        let b_rmeta_path = deps1.join("libb-222.rmeta");
        let b_rlib_path = deps1.join("libb-222.rlib");
        let b_rmeta_digest = write_and_hash(&b_rmeta_path, b"crate b rmeta");
        let b_rlib_digest = write_and_hash(&b_rlib_path, b"crate b rlib larger payload");

        let b_deps = vec![
            DepEntry {
                filename: "liba-111.rlib".to_string(),
                digest: a_rlib_digest.clone(),
                artifact_kind: ArtifactKind::Rlib,
            },
            DepEntry {
                filename: "libpm-333.so".to_string(),
                digest: pm_digest.clone(),
                artifact_kind: ArtifactKind::So,
            },
        ];
        dag.record(&b_rmeta_digest, &b_deps).unwrap();
        dag.record(&b_rlib_digest, &b_deps).unwrap();
        dag.record_rmeta_pair(&b_rlib_digest, "libb-222.rmeta", &b_rmeta_digest)
            .unwrap();

        assert_eq!(
            dag.load_rmeta_pair(&b_rlib_digest).unwrap(),
            Some(RmetaPair {
                filename: "libb-222.rmeta".to_string(),
                digest: b_rmeta_digest.clone(),
            })
        );
        // Validation rejects invalid pair filenames on record.
        assert!(
            dag.record_rmeta_pair(&b_rlib_digest, "libb-222.rlib", &b_rmeta_digest)
                .is_err()
        );
        assert!(
            dag.record_rmeta_pair(&b_rlib_digest, "../libb.rmeta", &b_rmeta_digest)
                .is_err()
        );

        let direct_externs = vec![DirectExtern {
            arg_idx: 0,
            attached_eq: false,
            prefix_with_eq: "b=".to_string(),
            crate_name: "b".to_string(),
            path: b_rlib_path.clone(),
        }];
        let search_dirs = vec![
            SearchDir {
                path: deps0.clone(),
                idx: 0,
            },
            SearchDir {
                path: deps1.clone(),
                idx: 1,
            },
        ];

        // 1. prefer_rmeta = false keeps .rlib
        let conservative = dag
            .resolve_transitive_closure_with_mode(&direct_externs, &search_dirs, false)
            .expect("conservative closure should resolve");
        assert_eq!(
            conservative
                .direct_extern_canonical
                .get(&b_rlib_path)
                .map(String::as_str),
            Some("/__shardc__/deps/1/libb-222.rlib")
        );
        assert_eq!(
            conservative.direct_dep_entries,
            vec![DepEntry {
                filename: "libb-222.rlib".to_string(),
                digest: b_rlib_digest.clone(),
                artifact_kind: ArtifactKind::Rlib,
            }]
        );

        // 2. prefer_rmeta = true substitutes direct and transitive .rlib -> .rmeta (sync & daemon)
        let daemon = DaemonClient::for_socket(tmp.path().join("unused-daemon.sock"));
        for resolved in [
            dag.resolve_transitive_closure_with_mode(&direct_externs, &search_dirs, true)
                .expect("sync prefer_rmeta should resolve"),
            dag.resolve_transitive_closure_with_daemon_mode(
                &direct_externs,
                &search_dirs,
                &daemon,
                true,
            )
            .await
            .expect("daemon prefer_rmeta should resolve"),
        ] {
            assert!(resolved.has_so_inputs);
            assert_eq!(
                resolved
                    .direct_extern_canonical
                    .get(&b_rlib_path)
                    .map(String::as_str),
                Some("/__shardc__/deps/1/libb-222.rmeta")
            );
            assert_eq!(
                resolved.direct_dep_entries,
                vec![DepEntry {
                    filename: "libb-222.rlib".to_string(),
                    digest: b_rlib_digest.clone(),
                    artifact_kind: ArtifactKind::Rlib,
                }]
            );
            let mut canonicals: Vec<String> = resolved
                .files
                .iter()
                .map(|f| f.canonical_path.clone())
                .collect();
            canonicals.sort();
            assert_eq!(
                canonicals,
                vec![
                    "deps/0/liba-111.rmeta",
                    "deps/0/libpm-333.so",
                    "deps/1/libb-222.rmeta",
                ]
            );
            let pm = resolved
                .files
                .iter()
                .find(|f| f.canonical_path == "deps/0/libpm-333.so")
                .unwrap();
            assert!(pm.is_so && pm.is_executable);
        }

        // 3. Stale/tampered sibling .rmeta falls back safely to .rlib (transitive A)
        fs::write(&a_rmeta_path, b"tampered stale rmeta").unwrap();
        for resolved in [
            dag.resolve_transitive_closure_with_mode(&direct_externs, &search_dirs, true)
                .expect("sync fallback for tampered transitive .rmeta"),
            dag.resolve_transitive_closure_with_daemon_mode(
                &direct_externs,
                &search_dirs,
                &daemon,
                true,
            )
            .await
            .expect("daemon fallback for tampered transitive .rmeta"),
        ] {
            let mut canonicals: Vec<String> = resolved
                .files
                .iter()
                .map(|f| f.canonical_path.clone())
                .collect();
            canonicals.sort();
            assert_eq!(
                canonicals,
                vec![
                    "deps/0/liba-111.rlib",
                    "deps/0/libpm-333.so",
                    "deps/1/libb-222.rmeta",
                ]
            );
        }

        // 4. Deleted sibling .rmeta falls back safely to .rlib (direct B)
        fs::remove_file(&b_rmeta_path).unwrap();
        for resolved in [
            dag.resolve_transitive_closure_with_mode(&direct_externs, &search_dirs, true)
                .expect("sync fallback for missing direct .rmeta"),
            dag.resolve_transitive_closure_with_daemon_mode(
                &direct_externs,
                &search_dirs,
                &daemon,
                true,
            )
            .await
            .expect("daemon fallback for missing direct .rmeta"),
        ] {
            assert_eq!(
                resolved
                    .direct_extern_canonical
                    .get(&b_rlib_path)
                    .map(String::as_str),
                Some("/__shardc__/deps/1/libb-222.rlib")
            );
            assert_eq!(
                resolved.direct_dep_entries,
                vec![DepEntry {
                    filename: "libb-222.rlib".to_string(),
                    digest: b_rlib_digest.clone(),
                    artifact_kind: ArtifactKind::Rlib,
                }]
            );
            let mut canonicals: Vec<String> = resolved
                .files
                .iter()
                .map(|f| f.canonical_path.clone())
                .collect();
            canonicals.sort();
            assert_eq!(
                canonicals,
                vec![
                    "deps/0/liba-111.rlib",
                    "deps/0/libpm-333.so",
                    "deps/1/libb-222.rlib",
                ]
            );
        }

        // 5. Rebuilt .rlib (new digest, no pair recorded) does not match old .rmeta even if restored
        let _new_a_digest = write_and_hash(&a_rmeta_path, b"crate a rmeta");
        let b_rlib_v2_digest = write_and_hash(&b_rlib_path, b"crate b rlib v2");
        dag.record(&b_rlib_v2_digest, &b_deps).unwrap();
        let resolved_v2 = dag
            .resolve_transitive_closure_with_mode(&direct_externs, &search_dirs, true)
            .expect("rebuilt .rlib without pair should resolve via .rlib");
        assert_eq!(
            resolved_v2
                .direct_extern_canonical
                .get(&b_rlib_path)
                .map(String::as_str),
            Some("/__shardc__/deps/1/libb-222.rlib")
        );
    }

    #[tokio::test]
    async fn dag_prefer_rmeta_preserves_unsubstituted_rlib_direct_edges() {
        let tmp = TempDir::new().unwrap();
        let dag = DagStore::new(tmp.path().join("dag"));
        let deps = tmp.path().join("deps");

        let a_rmeta_path = deps.join("liba-111.rmeta");
        let a_rlib_path = deps.join("liba-111.rlib");
        let a_rmeta_digest = write_and_hash(&a_rmeta_path, b"crate a rmeta");
        let a_rlib_digest = write_and_hash(&a_rlib_path, b"crate a rlib");

        dag.record(&a_rmeta_digest, &[]).unwrap();
        dag.record(&a_rlib_digest, &[]).unwrap();
        dag.record_bidirectional_pair("liba-111.rlib", &a_rlib_digest, "liba-111.rmeta", &a_rmeta_digest)
            .unwrap();

        let direct_externs = vec![DirectExtern {
            arg_idx: 0,
            attached_eq: false,
            prefix_with_eq: "a=".to_string(),
            crate_name: "a".to_string(),
            path: a_rlib_path.clone(),
        }];
        let search_dirs = vec![SearchDir {
            path: deps.clone(),
            idx: 0,
        }];
        let daemon = DaemonClient::for_socket(tmp.path().join("unused-daemon.sock"));

        for resolved in [
            dag.resolve_transitive_closure_with_mode(&direct_externs, &search_dirs, true)
                .unwrap(),
            dag.resolve_transitive_closure_with_daemon_mode(
                &direct_externs,
                &search_dirs,
                &daemon,
                true,
            )
            .await
            .unwrap(),
        ] {
            assert_eq!(
                resolved
                    .direct_extern_canonical
                    .get(&a_rlib_path)
                    .map(String::as_str),
                Some("/__shardc__/deps/0/liba-111.rmeta")
            );
            assert_eq!(resolved.files.len(), 1);
            assert_eq!(resolved.files[0].canonical_path, "deps/0/liba-111.rmeta");
            assert_eq!(
                resolved.direct_dep_entries,
                vec![DepEntry {
                    filename: "liba-111.rlib".to_string(),
                    digest: a_rlib_digest.clone(),
                    artifact_kind: ArtifactKind::Rlib,
                }]
            );
        }
    }

    #[tokio::test]
    async fn dag_bidirectional_pair_upgrades_transitive_rmeta_and_includes_companion_rmeta() {
        use crate::stub::{StubArtifactKind, StubMetadata, write_stub_atomic};

        let tmp = TempDir::new().unwrap();
        let dag = DagStore::new(tmp.path().join("dag"));
        let deps0 = tmp.path().join("deps0");
        let deps1 = tmp.path().join("deps1");

        // Validate atomic bidirectional validation (rejects bad inputs with zero partial writes).
        let valid_d1 = blake3::hash(b"valid-1").to_hex().to_string();
        let valid_d2 = blake3::hash(b"valid-2").to_hex().to_string();
        assert!(
            dag.record_bidirectional_pair("libx.rmeta", &valid_d1, "libx.rmeta", &valid_d2)
                .is_err()
        );
        assert!(dag.load_rmeta_pair(&valid_d1).unwrap().is_none());
        assert!(dag.load_rlib_pair(&valid_d2).unwrap().is_none());

        assert!(
            dag.record_bidirectional_pair("libx.rlib", &valid_d1, "libx.rlib", &valid_d2)
                .is_err()
        );
        assert!(dag.load_rmeta_pair(&valid_d1).unwrap().is_none());
        assert!(dag.load_rlib_pair(&valid_d2).unwrap().is_none());

        // Crate A: stubbed liba.rlib + stubbed liba.rmeta with bidirectional pair.
        let a_rlib_bytes = b"real crate a rlib bytes";
        let a_rmeta_bytes = b"real crate a rmeta bytes";
        let a_rlib_digest = blake3::hash(a_rlib_bytes).to_hex().to_string();
        let a_rmeta_digest = blake3::hash(a_rmeta_bytes).to_hex().to_string();
        let a_rlib_path = deps0.join("liba-111.rlib");
        let a_rmeta_path = deps0.join("liba-111.rmeta");
        write_stub_atomic(
            &a_rlib_path,
            &StubMetadata {
                digest: a_rlib_digest.clone(),
                size_bytes: 100_001,
                is_executable: false,
                artifact_kind: StubArtifactKind::Rlib,
                linked_glibc: None,
            },
        )
        .unwrap();
        write_stub_atomic(
            &a_rmeta_path,
            &StubMetadata {
                digest: a_rmeta_digest.clone(),
                size_bytes: 20_001,
                is_executable: false,
                artifact_kind: StubArtifactKind::Rmeta,
                linked_glibc: None,
            },
        )
        .unwrap();

        dag.record(&a_rlib_digest, &[]).unwrap();
        dag.record(&a_rmeta_digest, &[]).unwrap();
        dag.record_bidirectional_pair(
            "liba-111.rlib",
            &a_rlib_digest,
            "liba-111.rmeta",
            &a_rmeta_digest,
        )
        .unwrap();
        assert_eq!(
            dag.load_rlib_pair(&a_rmeta_digest).unwrap(),
            Some(RlibPair {
                filename: "liba-111.rlib".to_string(),
                digest: a_rlib_digest.clone(),
            })
        );

        // Crate B: depends on liba-111.rmeta (pipelining), emitted as stubbed libb.rlib + companion libb.rmeta.
        let b_rlib_digest = blake3::hash(b"real crate b rlib bytes").to_hex().to_string();
        let b_rmeta_digest = blake3::hash(b"real crate b rmeta bytes")
            .to_hex()
            .to_string();
        let b_rlib_path = deps1.join("libb-222.rlib");
        let b_rmeta_path = deps1.join("libb-222.rmeta");
        write_stub_atomic(
            &b_rlib_path,
            &StubMetadata {
                digest: b_rlib_digest.clone(),
                size_bytes: 100_002,
                is_executable: false,
                artifact_kind: StubArtifactKind::Rlib,
                linked_glibc: None,
            },
        )
        .unwrap();
        write_stub_atomic(
            &b_rmeta_path,
            &StubMetadata {
                digest: b_rmeta_digest.clone(),
                size_bytes: 20_002,
                is_executable: false,
                artifact_kind: StubArtifactKind::Rmeta,
                linked_glibc: None,
            },
        )
        .unwrap();

        let b_deps = vec![DepEntry {
            filename: "liba-111.rmeta".to_string(),
            digest: a_rmeta_digest.clone(),
            artifact_kind: ArtifactKind::Rmeta,
        }];
        dag.record(&b_rlib_digest, &b_deps).unwrap();
        dag.record(&b_rmeta_digest, &b_deps).unwrap();
        dag.record_bidirectional_pair(
            "libb-222.rlib",
            &b_rlib_digest,
            "libb-222.rmeta",
            &b_rmeta_digest,
        )
        .unwrap();

        // Crate C links against B (prefer_rmeta = false) in both sync and daemon modes.
        let direct_externs = vec![DirectExtern {
            arg_idx: 0,
            attached_eq: false,
            prefix_with_eq: "b=".to_string(),
            crate_name: "b".to_string(),
            path: b_rlib_path.clone(),
        }];
        let search_dirs = vec![
            SearchDir {
                path: deps0.clone(),
                idx: 0,
            },
            SearchDir {
                path: deps1.clone(),
                idx: 1,
            },
        ];
        let daemon = DaemonClient::for_socket(tmp.path().join("unused-daemon.sock"));

        for resolved in [
            dag.resolve_transitive_closure_with_mode(&direct_externs, &search_dirs, false)
                .expect("sync linking resolution should upgrade transitive rmeta and include companions"),
            dag.resolve_transitive_closure_with_daemon_mode(
                &direct_externs,
                &search_dirs,
                &daemon,
                false,
            )
            .await
            .expect("daemon linking resolution should upgrade transitive rmeta and include companions"),
        ] {
            assert!(resolved.has_stub_inputs());
            let by_canon: HashMap<&str, &ResolvedDepFile> = resolved
                .files
                .iter()
                .map(|f| (f.canonical_path.as_str(), f))
                .collect();
            assert_eq!(by_canon.len(), 4);

            let a_rlib = by_canon["deps/0/liba-111.rlib"];
            assert!(a_rlib.is_stub);
            assert_eq!(a_rlib.digest, a_rlib_digest);
            assert_eq!(a_rlib.size_bytes, 100_001);

            let a_rmeta = by_canon["deps/0/liba-111.rmeta"];
            assert!(a_rmeta.is_stub);
            assert_eq!(a_rmeta.digest, a_rmeta_digest);
            assert_eq!(a_rmeta.size_bytes, 20_001);

            let b_rlib = by_canon["deps/1/libb-222.rlib"];
            assert!(b_rlib.is_stub);
            assert_eq!(b_rlib.digest, b_rlib_digest);
            assert_eq!(b_rlib.size_bytes, 100_002);

            let b_rmeta = by_canon["deps/1/libb-222.rmeta"];
            assert!(b_rmeta.is_stub);
            assert_eq!(b_rmeta.digest, b_rmeta_digest);
            assert_eq!(b_rmeta.size_bytes, 20_002);
        }

        // Deleting liba-111.rlib must fail prefer_rmeta = false rather than silently returning only .rmeta.
        fs::remove_file(&a_rlib_path).unwrap();
        assert!(
            dag.resolve_transitive_closure_with_mode(&direct_externs, &search_dirs, false)
                .is_none()
        );
        assert!(
            dag.resolve_transitive_closure_with_daemon_mode(
                &direct_externs,
                &search_dirs,
                &daemon,
                false,
            )
            .await
            .is_none()
        );

        // Missing RlibPair for a transitive .rmeta entry must also fail prefer_rmeta = false.
        let unlinked_rmeta_path = deps0.join("libu-999.rmeta");
        let unlinked_rmeta_digest = write_and_hash(&unlinked_rmeta_path, b"unpaired rmeta");
        dag.record(&unlinked_rmeta_digest, &[]).unwrap();
        let d_rlib_path = deps1.join("libd-888.rlib");
        let d_rlib_digest = write_and_hash(&d_rlib_path, b"crate d rlib");
        dag.record(
            &d_rlib_digest,
            &[DepEntry {
                filename: "libu-999.rmeta".to_string(),
                digest: unlinked_rmeta_digest,
                artifact_kind: ArtifactKind::Rmeta,
            }],
        )
        .unwrap();
        let d_externs = vec![DirectExtern {
            arg_idx: 0,
            attached_eq: false,
            prefix_with_eq: "d=".to_string(),
            crate_name: "d".to_string(),
            path: d_rlib_path,
        }];
        assert!(
            dag.resolve_transitive_closure_with_mode(&d_externs, &search_dirs, false)
                .is_none()
        );
        assert!(
            dag.resolve_transitive_closure_with_daemon_mode(&d_externs, &search_dirs, &daemon, false)
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn resolved_deps_computes_exact_stub_bytes_to_hydrate() {
        use crate::stub::{StubArtifactKind, StubMetadata, write_stub_atomic};

        let tmp = TempDir::new().unwrap();
        let dag = DagStore::new(tmp.path().join("dag"));
        let deps0 = tmp.path().join("deps0");
        let deps1 = tmp.path().join("deps1");

        // Transitive leaf A (.rmeta stub, 35_000 bytes), also reachable via a duplicate filename
        // sharing the exact same digest (must be deduplicated by digest).
        let a_rmeta_digest = blake3::hash(b"transitive leaf a rmeta payload")
            .to_hex()
            .to_string();
        let a_rmeta_size = 35_000u64;
        let a_rmeta_path = deps0.join("liba-111.rmeta");
        let a_dup_path = deps0.join("liba_dup-111.rmeta");
        let a_stub = StubMetadata {
            digest: a_rmeta_digest.clone(),
            size_bytes: a_rmeta_size,
            is_executable: false,
            artifact_kind: StubArtifactKind::Rmeta,
            linked_glibc: None,
        };
        write_stub_atomic(&a_rmeta_path, &a_stub).unwrap();
        write_stub_atomic(&a_dup_path, &a_stub).unwrap();
        dag.record(&a_rmeta_digest, &[]).unwrap();

        // Transitive hydrated intermediary M (real .rmeta, 0 stub bytes) depending on liba_dup-111.rmeta.
        let m_rmeta_path = deps0.join("libm-222.rmeta");
        let m_rmeta_digest = write_and_hash(&m_rmeta_path, b"hydrated intermediary m rmeta");
        dag.record(
            &m_rmeta_digest,
            &[DepEntry {
                filename: "liba_dup-111.rmeta".to_string(),
                digest: a_rmeta_digest.clone(),
                artifact_kind: ArtifactKind::Rmeta,
            }],
        )
        .unwrap();

        // Direct extern B: .rlib is a stub (150_000 bytes), while sibling .rmeta is already hydrated.
        let b_rlib_digest = blake3::hash(b"direct b rlib payload").to_hex().to_string();
        let b_rlib_size = 150_000u64;
        let b_rlib_path = deps1.join("libb-333.rlib");
        write_stub_atomic(
            &b_rlib_path,
            &StubMetadata {
                digest: b_rlib_digest.clone(),
                size_bytes: b_rlib_size,
                is_executable: false,
                artifact_kind: StubArtifactKind::Rlib,
                linked_glibc: None,
            },
        )
        .unwrap();
        let b_rmeta_path = deps1.join("libb-333.rmeta");
        let b_rmeta_digest = write_and_hash(&b_rmeta_path, b"hydrated direct b rmeta payload");

        let b_deps = vec![
            DepEntry {
                filename: "liba-111.rmeta".to_string(),
                digest: a_rmeta_digest.clone(),
                artifact_kind: ArtifactKind::Rmeta,
            },
            DepEntry {
                filename: "libm-222.rmeta".to_string(),
                digest: m_rmeta_digest.clone(),
                artifact_kind: ArtifactKind::Rmeta,
            },
        ];
        dag.record(&b_rlib_digest, &b_deps).unwrap();
        dag.record(&b_rmeta_digest, &b_deps).unwrap();
        dag.record_bidirectional_pair(
            "libb-333.rlib",
            &b_rlib_digest,
            "libb-333.rmeta",
            &b_rmeta_digest,
        )
        .unwrap();

        let direct_externs = vec![DirectExtern {
            arg_idx: 0,
            attached_eq: false,
            prefix_with_eq: "b=".to_string(),
            crate_name: "b".to_string(),
            path: b_rlib_path.clone(),
        }];
        let search_dirs = vec![
            SearchDir {
                path: deps0.clone(),
                idx: 0,
            },
            SearchDir {
                path: deps1.clone(),
                idx: 1,
            },
        ];
        let daemon = DaemonClient::for_socket(tmp.path().join("unused-daemon.sock"));

        for resolved in [
            dag.resolve_transitive_closure_with_mode(&direct_externs, &search_dirs, true)
                .expect("sync prefer_rmeta should resolve"),
            dag.resolve_transitive_closure_with_daemon_mode(
                &direct_externs,
                &search_dirs,
                &daemon,
                true,
            )
            .await
            .expect("daemon prefer_rmeta should resolve"),
        ] {
            assert!(resolved.has_stub_inputs());
            assert_eq!(
                resolved.stub_bytes_to_hydrate,
                b_rlib_size + a_rmeta_size,
                "expected verbatim direct .rlib stub + deduplicated transitive .rmeta stub"
            );
        }

        // Also verify when prefer_rmeta substitutes direct .rlib stub with its hydrated .rmeta
        // and all transitive files are hydrated (zero `f.is_stub` in `resolved.files`),
        // `stub_bytes_to_hydrate` and `has_stub_inputs()` still reflect the verbatim direct .rlib stub.
        let c_rlib_digest = blake3::hash(b"direct c rlib payload").to_hex().to_string();
        let c_rlib_size = 90_000u64;
        let c_rlib_path = deps1.join("libc-444.rlib");
        write_stub_atomic(
            &c_rlib_path,
            &StubMetadata {
                digest: c_rlib_digest.clone(),
                size_bytes: c_rlib_size,
                is_executable: false,
                artifact_kind: StubArtifactKind::Rlib,
                linked_glibc: None,
            },
        )
        .unwrap();
        let c_rmeta_path = deps1.join("libc-444.rmeta");
        let c_rmeta_digest = write_and_hash(&c_rmeta_path, b"hydrated direct c rmeta payload");
        dag.record(&c_rlib_digest, &[]).unwrap();
        dag.record(&c_rmeta_digest, &[]).unwrap();
        dag.record_bidirectional_pair(
            "libc-444.rlib",
            &c_rlib_digest,
            "libc-444.rmeta",
            &c_rmeta_digest,
        )
        .unwrap();
        let c_externs = vec![DirectExtern {
            arg_idx: 0,
            attached_eq: false,
            prefix_with_eq: "c=".to_string(),
            crate_name: "c".to_string(),
            path: c_rlib_path,
        }];
        for resolved in [
            dag.resolve_transitive_closure_with_mode(&c_externs, &search_dirs, true)
                .expect("sync prefer_rmeta should resolve"),
            dag.resolve_transitive_closure_with_daemon_mode(&c_externs, &search_dirs, &daemon, true)
                .await
                .expect("daemon prefer_rmeta should resolve"),
        ] {
            assert!(resolved.files.iter().all(|f| !f.is_stub));
            assert_eq!(resolved.stub_bytes_to_hydrate, c_rlib_size);
            assert!(resolved.has_stub_inputs());
        }

        // Verify !prefer_rmeta (linking) includes companion .rmeta stub + upgraded transitive .rlib/.rmeta stubs.
        let e_rlib_digest = blake3::hash(b"e rlib").to_hex().to_string();
        let e_rmeta_digest = blake3::hash(b"e rmeta").to_hex().to_string();
        let e_rlib_size = 70_000u64;
        let e_rmeta_size = 12_000u64;
        write_stub_atomic(
            &deps0.join("libe-555.rlib"),
            &StubMetadata {
                digest: e_rlib_digest.clone(),
                size_bytes: e_rlib_size,
                is_executable: false,
                artifact_kind: StubArtifactKind::Rlib,
                linked_glibc: None,
            },
        )
        .unwrap();
        write_stub_atomic(
            &deps0.join("libe-555.rmeta"),
            &StubMetadata {
                digest: e_rmeta_digest.clone(),
                size_bytes: e_rmeta_size,
                is_executable: false,
                artifact_kind: StubArtifactKind::Rmeta,
                linked_glibc: None,
            },
        )
        .unwrap();
        dag.record(&e_rlib_digest, &[]).unwrap();
        dag.record(&e_rmeta_digest, &[]).unwrap();
        dag.record_bidirectional_pair("libe-555.rlib", &e_rlib_digest, "libe-555.rmeta", &e_rmeta_digest)
            .unwrap();

        let f_rlib_digest = blake3::hash(b"f rlib").to_hex().to_string();
        let f_rmeta_digest = blake3::hash(b"f rmeta").to_hex().to_string();
        let f_rlib_size = 80_000u64;
        let f_rmeta_size = 15_000u64;
        let f_rlib_path = deps1.join("libf-666.rlib");
        write_stub_atomic(
            &f_rlib_path,
            &StubMetadata {
                digest: f_rlib_digest.clone(),
                size_bytes: f_rlib_size,
                is_executable: false,
                artifact_kind: StubArtifactKind::Rlib,
                linked_glibc: None,
            },
        )
        .unwrap();
        write_stub_atomic(
            &deps1.join("libf-666.rmeta"),
            &StubMetadata {
                digest: f_rmeta_digest.clone(),
                size_bytes: f_rmeta_size,
                is_executable: false,
                artifact_kind: StubArtifactKind::Rmeta,
                linked_glibc: None,
            },
        )
        .unwrap();
        let f_deps = vec![DepEntry {
            filename: "libe-555.rmeta".to_string(),
            digest: e_rmeta_digest,
            artifact_kind: ArtifactKind::Rmeta,
        }];
        dag.record(&f_rlib_digest, &f_deps).unwrap();
        dag.record(&f_rmeta_digest, &f_deps).unwrap();
        dag.record_bidirectional_pair("libf-666.rlib", &f_rlib_digest, "libf-666.rmeta", &f_rmeta_digest)
            .unwrap();

        let f_externs = vec![DirectExtern {
            arg_idx: 0,
            attached_eq: false,
            prefix_with_eq: "f=".to_string(),
            crate_name: "f".to_string(),
            path: f_rlib_path,
        }];
        for resolved in [
            dag.resolve_transitive_closure_with_mode(&f_externs, &search_dirs, false)
                .expect("sync linking should resolve"),
            dag.resolve_transitive_closure_with_daemon_mode(&f_externs, &search_dirs, &daemon, false)
                .await
                .expect("daemon linking should resolve"),
        ] {
            assert_eq!(
                resolved.stub_bytes_to_hydrate,
                f_rlib_size + f_rmeta_size + e_rlib_size + e_rmeta_size
            );
            assert!(resolved.has_stub_inputs());
        }
    }

    #[tokio::test]
    async fn dag_store_linked_glibc_roundtrip_and_resolved_min_worker_glibc() {
        use crate::proto::GlibcVersion;
        use crate::stub::{StubArtifactKind, StubMetadata, write_stub_atomic};

        let tmp = TempDir::new().unwrap();
        let dag = DagStore::new(tmp.path().join("dag"));
        let deps = tmp.path().join("deps");

        // 1. Roundtrip & absent & invalid digest check.
        let sample_digest = blake3::hash(b"sample-so").to_hex().to_string();
        assert_eq!(dag.load_linked_glibc(&sample_digest).unwrap(), None);
        assert!(dag.record_linked_glibc("bad-digest", (2, 35)).is_err());
        assert!(dag.load_linked_glibc("bad-digest").is_err());
        dag.record_linked_glibc(&sample_digest, (2, 35)).unwrap();
        assert_eq!(dag.load_linked_glibc(&sample_digest).unwrap(), Some((2, 35)));

        // 2. No .so inputs -> min_worker_glibc returns None (even with fallback).
        let rlib_path = deps.join("liba-111.rlib");
        let rlib_digest = write_and_hash(&rlib_path, b"plain rlib");
        dag.record(&rlib_digest, &[]).unwrap();
        let search_dirs = vec![SearchDir {
            path: deps.clone(),
            idx: 0,
        }];
        let daemon = DaemonClient::for_socket(tmp.path().join("unused-daemon.sock"));
        let rlib_only = dag
            .resolve_transitive_closure_with_mode(
                &[DirectExtern {
                    arg_idx: 0,
                    attached_eq: false,
                    prefix_with_eq: "a=".to_string(),
                    crate_name: "a".to_string(),
                    path: rlib_path.clone(),
                }],
                &search_dirs,
                false,
            )
            .unwrap();
        assert!(!rlib_only.has_so_inputs);
        assert_eq!(
            rlib_only.min_worker_glibc(Some(GlibcVersion {
                major: 2,
                minor: 35,
            })),
            None
        );

        // 3. Two .so inputs: one stub (linked_glibc = 2.35) and one real .so (linked_glibc = 2.38 via DagStore)
        //    -> min_worker_glibc == 2.38 in both sync and daemon modes.
        let stub_so_digest = blake3::hash(b"stub proc macro 2.35").to_hex().to_string();
        let stub_so_path = deps.join("libpm_stub-111.so");
        write_stub_atomic(
            &stub_so_path,
            &StubMetadata {
                digest: stub_so_digest.clone(),
                size_bytes: 4096,
                is_executable: true,
                artifact_kind: StubArtifactKind::So,
                linked_glibc: Some((2, 35)),
            },
        )
        .unwrap();
        dag.record(&stub_so_digest, &[]).unwrap();

        let real_so_path = deps.join("libpm_real-222.so");
        let real_so_digest = write_and_hash(&real_so_path, b"hydrated real proc macro 2.38");
        dag.record(&real_so_digest, &[]).unwrap();
        dag.record_linked_glibc(&real_so_digest, (2, 38)).unwrap();

        let consumer_path = deps.join("libconsumer-333.rlib");
        let consumer_digest = write_and_hash(&consumer_path, b"consumer rlib");
        dag.record(
            &consumer_digest,
            &[
                DepEntry {
                    filename: "libpm_stub-111.so".to_string(),
                    digest: stub_so_digest,
                    artifact_kind: ArtifactKind::So,
                },
                DepEntry {
                    filename: "libpm_real-222.so".to_string(),
                    digest: real_so_digest,
                    artifact_kind: ArtifactKind::So,
                },
            ],
        )
        .unwrap();

        let consumer_externs = vec![DirectExtern {
            arg_idx: 0,
            attached_eq: false,
            prefix_with_eq: "consumer=".to_string(),
            crate_name: "consumer".to_string(),
            path: consumer_path.clone(),
        }];
        for resolved in [
            dag.resolve_transitive_closure_with_mode(&consumer_externs, &search_dirs, false)
                .unwrap(),
            dag.resolve_transitive_closure_with_daemon_mode(
                &consumer_externs,
                &search_dirs,
                &daemon,
                false,
            )
            .await
            .unwrap(),
        ] {
            assert!(resolved.has_so_inputs);
            assert_eq!(
                resolved.min_worker_glibc(None),
                Some(GlibcVersion {
                    major: 2,
                    minor: 38,
                })
            );
        }

        // 4. Unknown .so (no stub linked_glibc, no DagStore sidecar):
        //    - fails closed (None) when fallback_client_glibc is None
        //    - uses fallback_client_glibc when Some(...)
        let unknown_so_path = deps.join("libpm_unknown-444.so");
        let unknown_so_digest = write_and_hash(&unknown_so_path, b"legacy real proc macro");
        dag.record(&unknown_so_digest, &[]).unwrap();

        let mixed_path = deps.join("libmixed-555.rlib");
        let mixed_digest = write_and_hash(&mixed_path, b"mixed consumer rlib");
        dag.record(
            &mixed_digest,
            &[
                DepEntry {
                    filename: "libpm_stub-111.so".to_string(),
                    digest: blake3::hash(b"stub proc macro 2.35").to_hex().to_string(),
                    artifact_kind: ArtifactKind::So,
                },
                DepEntry {
                    filename: "libpm_unknown-444.so".to_string(),
                    digest: unknown_so_digest,
                    artifact_kind: ArtifactKind::So,
                },
            ],
        )
        .unwrap();
        let mixed_externs = vec![DirectExtern {
            arg_idx: 0,
            attached_eq: false,
            prefix_with_eq: "mixed=".to_string(),
            crate_name: "mixed".to_string(),
            path: mixed_path,
        }];
        let mixed_resolved = dag
            .resolve_transitive_closure_with_mode(&mixed_externs, &search_dirs, false)
            .unwrap();
        assert_eq!(mixed_resolved.min_worker_glibc(None), None);
        assert_eq!(
            mixed_resolved.min_worker_glibc(Some(GlibcVersion {
                major: 2,
                minor: 39,
            })),
            Some(GlibcVersion {
                major: 2,
                minor: 39,
            })
        );
        assert_eq!(
            mixed_resolved.min_worker_glibc(Some(GlibcVersion {
                major: 2,
                minor: 31,
            })),
            Some(GlibcVersion {
                major: 2,
                minor: 35,
            })
        );
    }

    #[tokio::test]
    async fn dag_native_libs_sidecar_filtering_and_transitive_propagation() {
        let tmp = TempDir::new().unwrap();
        let dag = DagStore::new(tmp.path().join("dag"));
        let deps0 = tmp.path().join("deps0");
        let deps1 = tmp.path().join("deps1");

        // 1. Standard OS runtime helper & filtering rules.
        for std_lib in ["c", "m", "dl", "pthread", "rt", "util", "gcc_s"] {
            assert!(is_standard_os_runtime_lib(std_lib));
        }
        assert!(!is_standard_os_runtime_lib("ssl"));
        assert!(!is_standard_os_runtime_lib("z"));

        let bundled_static = NativeLibSpec {
            kind: NativeLibKind::Static,
            name: "bundled_foo".to_string(),
            verbatim: false,
            bundle: true,
        };
        let unbundled_static = NativeLibSpec {
            kind: NativeLibKind::Static,
            name: "unbundled_bar".to_string(),
            verbatim: false,
            bundle: false,
        };
        let ext_dylib = NativeLibSpec {
            kind: NativeLibKind::Dylib,
            name: "ssl".to_string(),
            verbatim: false,
            bundle: false,
        };
        let verbatim_dylib = NativeLibSpec {
            kind: NativeLibKind::Dylib,
            name: "libcustom.so.1".to_string(),
            verbatim: true,
            bundle: false,
        };

        // Proc-macro output records empty native libs regardless of CLI -l flags.
        assert!(
            filter_native_libs_for_dag_record(
                &[
                    bundled_static.clone(),
                    unbundled_static.clone(),
                    ext_dylib.clone(),
                ],
                true,
            )
            .is_empty()
        );

        // .rlib / .rmeta output drops static:+bundle and deduplicates while preserving order.
        let filtered = filter_native_libs_for_dag_record(
            &[
                bundled_static,
                unbundled_static.clone(),
                ext_dylib.clone(),
                unbundled_static.clone(),
                verbatim_dylib.clone(),
            ],
            false,
        );
        assert_eq!(
            filtered,
            vec![
                unbundled_static.clone(),
                ext_dylib.clone(),
                verbatim_dylib.clone(),
            ]
        );

        // 2. Sidecar roundtrip, missing None, invalid digest error, and serde defaults.
        let missing_digest = blake3::hash(b"missing").to_hex().to_string();
        assert_eq!(dag.load_native_libs(&missing_digest).unwrap(), None);
        assert!(dag.record_native_libs("bad-digest", &filtered).is_err());
        assert!(dag.load_native_libs("bad-digest").is_err());

        let roundtrip_digest = blake3::hash(b"roundtrip").to_hex().to_string();
        dag.record_native_libs(&roundtrip_digest, &filtered).unwrap();
        assert_eq!(
            dag.load_native_libs(&roundtrip_digest).unwrap(),
            Some(filtered.clone())
        );

        // Verify serde defaults: omitted `verbatim` -> false, omitted `bundle` -> true.
        let parsed_default: NativeLibSpec =
            serde_json::from_str(r#"{"kind":"static","name":"foo"}"#).unwrap();
        assert_eq!(
            parsed_default,
            NativeLibSpec {
                kind: NativeLibKind::Static,
                name: "foo".to_string(),
                verbatim: false,
                bundle: true,
            }
        );

        // 3. Transitive propagation: A (.rlib + .rmeta) -> B (.rlib + .rmeta) -> bin, plus proc-macro .so & .dylib.
        let a_rlib_path = deps0.join("liba-111.rlib");
        let a_rmeta_path = deps0.join("liba-111.rmeta");
        let a_rlib_digest = write_and_hash(&a_rlib_path, b"crate a rlib");
        let a_rmeta_digest = write_and_hash(&a_rmeta_path, b"crate a rmeta");
        dag.record(&a_rlib_digest, &[]).unwrap();
        dag.record(&a_rmeta_digest, &[]).unwrap();
        dag.record_bidirectional_pair("liba-111.rlib", &a_rlib_digest, "liba-111.rmeta", &a_rmeta_digest)
            .unwrap();
        // Record native libs ONLY on a_rlib_digest (testing sibling rlib_pair fallback when prefer_rmeta = true!).
        dag.record_native_libs(&a_rlib_digest, &[unbundled_static.clone(), ext_dylib.clone()])
            .unwrap();

        // Proc-macro .so & .dylib: even if someone wrote a sidecar for them, they MUST NEVER propagate!
        let pm_so_path = deps0.join("libpm-222.so");
        let pm_so_digest = write_and_hash(&pm_so_path, b"proc macro so");
        dag.record(&pm_so_digest, &[]).unwrap();
        let pm_leaked = NativeLibSpec {
            kind: NativeLibKind::Dylib,
            name: "never_leak_from_pm".to_string(),
            verbatim: false,
            bundle: false,
        };
        dag.record_native_libs(&pm_so_digest, std::slice::from_ref(&pm_leaked))
            .unwrap();
        // Also check realistic proc-macro recording: filter_native_libs_for_dag_record(..., true) -> []
        let pm_empty = filter_native_libs_for_dag_record(std::slice::from_ref(&pm_leaked), true);
        assert!(pm_empty.is_empty());

        let pm_dylib_path = deps0.join("libpm-222.dylib");
        let pm_dylib_digest = write_and_hash(&pm_dylib_path, b"proc macro dylib");
        dag.record(&pm_dylib_digest, &[]).unwrap();
        dag.record_native_libs(&pm_dylib_digest, &[pm_leaked]).unwrap();

        // Crate B: depends on A, pm_so, and pm_dylib; records its own native libs ONLY on b_rmeta_digest
        // (testing sibling rmeta_pair fallback when prefer_rmeta = false!).
        let b_rlib_path = deps1.join("libb-333.rlib");
        let b_rmeta_path = deps1.join("libb-333.rmeta");
        let b_rlib_digest = write_and_hash(&b_rlib_path, b"crate b rlib");
        let b_rmeta_digest = write_and_hash(&b_rmeta_path, b"crate b rmeta");
        let b_deps = vec![
            DepEntry {
                filename: "liba-111.rlib".to_string(),
                digest: a_rlib_digest,
                artifact_kind: ArtifactKind::Rlib,
            },
            DepEntry {
                filename: "libpm-222.so".to_string(),
                digest: pm_so_digest,
                artifact_kind: ArtifactKind::So,
            },
            DepEntry {
                filename: "libpm-222.dylib".to_string(),
                digest: pm_dylib_digest,
                artifact_kind: ArtifactKind::Dylib,
            },
        ];
        dag.record(&b_rlib_digest, &b_deps).unwrap();
        dag.record(&b_rmeta_digest, &b_deps).unwrap();
        dag.record_bidirectional_pair("libb-333.rlib", &b_rlib_digest, "libb-333.rmeta", &b_rmeta_digest)
            .unwrap();
        // Includes duplicate ext_dylib to verify deduplication across crates.
        dag.record_native_libs(&b_rmeta_digest, &[ext_dylib.clone(), verbatim_dylib.clone()])
            .unwrap();

        let direct_externs = vec![DirectExtern {
            arg_idx: 0,
            attached_eq: false,
            prefix_with_eq: "b=".to_string(),
            crate_name: "b".to_string(),
            path: b_rlib_path,
        }];
        let search_dirs = vec![
            SearchDir {
                path: deps0,
                idx: 0,
            },
            SearchDir {
                path: deps1,
                idx: 1,
            },
        ];
        let daemon = DaemonClient::for_socket(tmp.path().join("unused-daemon.sock"));

        let expected_libs = vec![ext_dylib, verbatim_dylib, unbundled_static];
        for (label, resolved) in [
            (
                "sync !prefer_rmeta",
                dag.resolve_transitive_closure_with_mode(&direct_externs, &search_dirs, false)
                    .unwrap(),
            ),
            (
                "daemon !prefer_rmeta",
                dag.resolve_transitive_closure_with_daemon_mode(
                    &direct_externs,
                    &search_dirs,
                    &daemon,
                    false,
                )
                .await
                .unwrap(),
            ),
            (
                "sync prefer_rmeta",
                dag.resolve_transitive_closure_with_mode(&direct_externs, &search_dirs, true)
                    .unwrap(),
            ),
            (
                "daemon prefer_rmeta",
                dag.resolve_transitive_closure_with_daemon_mode(
                    &direct_externs,
                    &search_dirs,
                    &daemon,
                    true,
                )
                .await
                .unwrap(),
            ),
        ] {
            assert_eq!(
                resolved.native_libs, expected_libs,
                "native_libs mismatch in {label}"
            );
        }
    }

    #[test]
    fn dag_store_build_recipe_roundtrip_and_version_mismatch_returns_none() {
        let tmp = TempDir::new().unwrap();
        let dag = DagStore::new(tmp.path().join("dag"));
        let digest = blake3::hash(b"proc-macro-dylib").to_hex().to_string();

        assert_eq!(dag.load_build_recipe(&digest).unwrap(), None);

        let recipe = BuildRecipe {
            version: BUILD_RECIPE_VERSION,
            crate_name: "my_macro".to_string(),
            is_proc_macro: true,
            host_triple: "aarch64-apple-darwin".to_string(),
            target_triple: "aarch64-apple-darwin".to_string(),
            rustc_release: "1.99.0".to_string(),
            rustc_commit_hash: "deadbeef".to_string(),
            rustc_commit_date: "2026-10-01".to_string(),
            llvm_version: "22.1".to_string(),
            normalized_args: vec![
                "--crate-name".to_string(),
                "my_macro".to_string(),
                "--crate-type".to_string(),
                "proc-macro".to_string(),
                "/__shardc__/src/lib.rs".to_string(),
            ],
            input_rs_abs: PathBuf::from("/ws/my_macro/src/lib.rs"),
            input_rs_arg_idx: 4,
            input_rs_is_relative: false,
            manifest_dir: Some(PathBuf::from("/ws/my_macro")),
            cwd: PathBuf::from("/ws"),
            out_dir_env: Some(PathBuf::from("/ws/target/debug/build/my_macro/out")),
            normalized_env: vec![
                ("CARGO_PKG_NAME".to_string(), "my_macro".to_string()),
                ("CARGO_CFG_TARGET_OS".to_string(), "macos".to_string()),
            ],
            direct_externs: vec![RecipeExtern {
                arg_idx: 2,
                attached_eq: false,
                prefix_with_eq: "proc_macro2=".to_string(),
                filename: "libproc_macro2-123.rlib".to_string(),
                digest: blake3::hash(b"proc-macro2").to_hex().to_string(),
                artifact_kind: ArtifactKind::Rlib,
            }],
            cli_native_libs: Vec::new(),
            has_untracked_externs: false,
            has_native_search_dirs: false,
        };

        dag.record_build_recipe(&digest, &recipe).unwrap();
        assert_eq!(dag.load_build_recipe(&digest).unwrap(), Some(recipe.clone()));

        // Version mismatch returns Ok(None).
        let mut bad_version_recipe = recipe;
        bad_version_recipe.version = BUILD_RECIPE_VERSION + 1;
        dag.record_build_recipe(&digest, &bad_version_recipe).unwrap();
        assert_eq!(dag.load_build_recipe(&digest).unwrap(), None);

        // Corrupted JSON returns Ok(None).
        let recipe_path = dag.build_recipe_path(&digest).unwrap();
        fs::write(&recipe_path, b"{not valid json").unwrap();
        assert_eq!(dag.load_build_recipe(&digest).unwrap(), None);

        // Invalid digest is rejected.
        assert!(dag.record_build_recipe("../bad", &bad_version_recipe).is_err());
        assert!(dag.load_build_recipe("../bad").is_err());
    }

    #[test]
    fn dag_store_shadow_mapping_roundtrip_remove_and_rejects_traversal_triple() {
        let tmp = TempDir::new().unwrap();
        let dag = DagStore::new(tmp.path().join("dag"));
        let macos_digest = blake3::hash(b"macos-dylib").to_hex().to_string();
        let dep_macos_digest = blake3::hash(b"macos-dep-rlib").to_hex().to_string();
        let so_digest = blake3::hash(b"linux-so").to_hex().to_string();
        let dep_rlib_digest = blake3::hash(b"linux-dep-rlib").to_hex().to_string();
        let triple = "x86_64-unknown-linux-gnu";

        // Missing file returns Ok(None); remove_shadow_mapping ignores NotFound.
        assert_eq!(dag.load_shadow_mapping(&macos_digest, triple).unwrap(), None);
        dag.remove_shadow_mapping(&macos_digest, triple).unwrap();

        let mapping = ShadowMapping {
            version: SHADOW_MAPPING_VERSION,
            worker_host_triple: triple.to_string(),
            rustc_release: "1.99.0".to_string(),
            rustc_commit_hash: "deadbeef".to_string(),
            rlib: None,
            rmeta: None,
            so: Some(ShadowArtifactEntry {
                filename: "libmy_macro-123.so".to_string(),
                digest: so_digest,
                size_bytes: 8192,
                is_executable: true,
                artifact_kind: ArtifactKind::So,
                source_macos_digest: macos_digest.clone(),
            }),
            linked_glibc: Some((2, 35)),
            transitive_rlibs: vec![ShadowArtifactEntry {
                filename: "libproc_macro2-456.rlib".to_string(),
                digest: dep_rlib_digest,
                size_bytes: 4096,
                is_executable: false,
                artifact_kind: ArtifactKind::Rlib,
                source_macos_digest: dep_macos_digest,
            }],
        };

        dag.record_shadow_mapping(&macos_digest, triple, &mapping).unwrap();
        assert_eq!(
            dag.load_shadow_mapping(&macos_digest, triple).unwrap(),
            Some(mapping.clone())
        );

        let lock_path = dag.shadow_lock_path(&macos_digest, triple).unwrap();
        assert!(lock_path.ends_with(format!("{macos_digest}.shadow.{triple}.lock")));

        // Version mismatch returns Ok(None).
        let mut stale = mapping.clone();
        stale.version = SHADOW_MAPPING_VERSION + 1;
        dag.record_shadow_mapping(&macos_digest, triple, &stale).unwrap();
        assert_eq!(dag.load_shadow_mapping(&macos_digest, triple).unwrap(), None);

        // Corrupted JSON returns Ok(None).
        let mapping_path = dag.shadow_mapping_path(&macos_digest, triple).unwrap();
        fs::write(&mapping_path, b"corrupt").unwrap();
        assert_eq!(dag.load_shadow_mapping(&macos_digest, triple).unwrap(), None);

        // Remove deletes file and subsequent remove is a no-op.
        dag.record_shadow_mapping(&macos_digest, triple, &mapping).unwrap();
        dag.remove_shadow_mapping(&macos_digest, triple).unwrap();
        assert_eq!(dag.load_shadow_mapping(&macos_digest, triple).unwrap(), None);
        dag.remove_shadow_mapping(&macos_digest, triple).unwrap();

        // Reject traversal, empty, slash, dot, and >128-char triples.
        let too_long = "a".repeat(129);
        for bad_triple in ["", "../etc", "foo/bar", "a.b", "..", &too_long] {
            assert!(
                dag.record_shadow_mapping(&macos_digest, bad_triple, &mapping)
                    .is_err(),
                "expected record error for triple {bad_triple:?}"
            );
            assert!(
                dag.load_shadow_mapping(&macos_digest, bad_triple).is_err(),
                "expected load error for triple {bad_triple:?}"
            );
            assert!(
                dag.remove_shadow_mapping(&macos_digest, bad_triple).is_err(),
                "expected remove error for triple {bad_triple:?}"
            );
            assert!(
                dag.shadow_lock_path(&macos_digest, bad_triple).is_err(),
                "expected lock path error for triple {bad_triple:?}"
            );
        }
    }

    #[test]
    fn is_standard_os_runtime_lib_for_target_distinguishes_linux_and_darwin() {
        for lib in LINUX_STANDARD_RUNTIME_LIBS {
            assert!(is_standard_os_runtime_lib(lib));
            assert!(is_standard_os_runtime_lib_for_target(
                lib,
                "x86_64-unknown-linux-gnu"
            ));
            assert!(is_standard_os_runtime_lib_for_target(
                lib,
                "aarch64-unknown-linux-gnu"
            ));
            assert!(!is_standard_os_runtime_lib_for_target(
                lib,
                "aarch64-apple-darwin"
            ));
        }
        for lib in DARWIN_STANDARD_RUNTIME_LIBS {
            assert!(!is_standard_os_runtime_lib(lib));
            assert!(!is_standard_os_runtime_lib_for_target(
                lib,
                "x86_64-unknown-linux-gnu"
            ));
            assert!(is_standard_os_runtime_lib_for_target(
                lib,
                "aarch64-apple-darwin"
            ));
            assert!(is_standard_os_runtime_lib_for_target(
                lib,
                "x86_64-apple-darwin"
            ));
        }
        for ext in ["ssl", "z", "Security", "CoreFoundation"] {
            assert!(!is_standard_os_runtime_lib(ext));
            assert!(!is_standard_os_runtime_lib_for_target(
                ext,
                "x86_64-unknown-linux-gnu"
            ));
            assert!(!is_standard_os_runtime_lib_for_target(
                ext,
                "aarch64-apple-darwin"
            ));
        }
    }

    #[test]
    fn windows_msvc_standard_runtime_libs_case_insensitive_and_lib_suffix() {
        let win_msvc = "x86_64-pc-windows-msvc";
        for lib in [
            "kernel32",
            "Kernel32",
            "KERNEL32.LIB",
            "Kernel32.Lib",
            "ws2_32.lib",
            "bcrypt",
            "ntdll",
            "legacy_stdio_definitions",
            "ucrt",
        ] {
            assert!(
                is_standard_os_runtime_lib_for_target(lib, win_msvc),
                "expected {lib:?} to be standard Win32 runtime lib"
            );
        }
        for non_std in ["custom_native", "foo.lib", ".lib", "ssl", "z"] {
            assert!(
                !is_standard_os_runtime_lib_for_target(non_std, win_msvc),
                "expected {non_std:?} NOT to be standard Win32 runtime lib"
            );
        }
        assert!(!is_standard_os_runtime_lib_for_target(
            "kernel32",
            "x86_64-unknown-linux-gnu"
        ));
        assert!(!is_standard_os_runtime_lib_for_target(
            "kernel32",
            "x86_64-pc-windows-gnu"
        ));
    }

    #[test]
    fn is_standard_os_runtime_lib_for_target_returns_false_for_wasm32() {
        assert!(!is_standard_os_runtime_lib_for_target(
            "c",
            "wasm32-unknown-unknown"
        ));
        assert!(!is_standard_os_runtime_lib_for_target(
            "m",
            "wasm32-unknown-unknown"
        ));
    }

    #[test]
    fn dag_native_libs_propagates_framework_specs_transitively() {
        let tmp = TempDir::new().unwrap();
        let dag = DagStore::new(tmp.path().join("dag"));
        let deps0 = tmp.path().join("deps0");
        let deps1 = tmp.path().join("deps1");

        let cf_fw = NativeLibSpec {
            kind: NativeLibKind::Framework,
            name: "CoreFoundation".to_string(),
            verbatim: false,
            bundle: false,
        };
        let sec_fw = NativeLibSpec {
            kind: NativeLibKind::Framework,
            name: "Security".to_string(),
            verbatim: false,
            bundle: false,
        };
        let bundled_static = NativeLibSpec {
            kind: NativeLibKind::Static,
            name: "internal_a".to_string(),
            verbatim: false,
            bundle: true,
        };

        // Serde roundtrip uses "framework" snake_case variant.
        let json = serde_json::to_string(&cf_fw).unwrap();
        assert!(json.contains(r#""kind":"framework""#), "got {json}");
        assert_eq!(
            serde_json::from_str::<NativeLibSpec>(&json).unwrap(),
            cf_fw
        );

        // Non-proc-macro records preserve Framework and deduplicate; proc-macro drops all.
        assert!(filter_native_libs_for_dag_record(std::slice::from_ref(&cf_fw), true).is_empty());
        let filtered = filter_native_libs_for_dag_record(
            &[bundled_static, cf_fw.clone(), sec_fw.clone(), cf_fw.clone()],
            false,
        );
        assert_eq!(filtered, vec![cf_fw.clone(), sec_fw.clone()]);

        // Upstream sys crate records CoreFoundation; mid crate depends on sys and adds Security;
        // proc-macro .dylib dep with a sidecar must not leak.
        let sys_rlib = deps0.join("libcore_foundation_sys-111.rlib");
        let sys_rmeta = deps0.join("libcore_foundation_sys-111.rmeta");
        let sys_rlib_digest = write_and_hash(&sys_rlib, b"sys rlib");
        let sys_rmeta_digest = write_and_hash(&sys_rmeta, b"sys rmeta");
        dag.record(&sys_rlib_digest, &[]).unwrap();
        dag.record(&sys_rmeta_digest, &[]).unwrap();
        dag.record_bidirectional_pair(
            "libcore_foundation_sys-111.rlib",
            &sys_rlib_digest,
            "libcore_foundation_sys-111.rmeta",
            &sys_rmeta_digest,
        )
        .unwrap();
        dag.record_native_libs(&sys_rlib_digest, std::slice::from_ref(&cf_fw))
            .unwrap();

        let pm_dylib = deps0.join("libmacro_helper-222.dylib");
        let pm_dylib_digest = write_and_hash(&pm_dylib, b"pm dylib");
        dag.record(&pm_dylib_digest, &[]).unwrap();
        dag.record_native_libs(
            &pm_dylib_digest,
            &[NativeLibSpec {
                kind: NativeLibKind::Framework,
                name: "LeakedFromProcMacro".to_string(),
                verbatim: false,
                bundle: false,
            }],
        )
        .unwrap();

        let mid_rlib = deps1.join("libmid-333.rlib");
        let mid_rmeta = deps1.join("libmid-333.rmeta");
        let mid_rlib_digest = write_and_hash(&mid_rlib, b"mid rlib");
        let mid_rmeta_digest = write_and_hash(&mid_rmeta, b"mid rmeta");
        let mid_deps = vec![
            DepEntry {
                filename: "libcore_foundation_sys-111.rlib".to_string(),
                digest: sys_rlib_digest,
                artifact_kind: ArtifactKind::Rlib,
            },
            DepEntry {
                filename: "libmacro_helper-222.dylib".to_string(),
                digest: pm_dylib_digest,
                artifact_kind: ArtifactKind::Dylib,
            },
        ];
        dag.record(&mid_rlib_digest, &mid_deps).unwrap();
        dag.record(&mid_rmeta_digest, &mid_deps).unwrap();
        dag.record_bidirectional_pair(
            "libmid-333.rlib",
            &mid_rlib_digest,
            "libmid-333.rmeta",
            &mid_rmeta_digest,
        )
        .unwrap();
        dag.record_native_libs(&mid_rmeta_digest, &[sec_fw.clone(), cf_fw.clone()])
            .unwrap();

        let direct_externs = vec![DirectExtern {
            arg_idx: 0,
            attached_eq: false,
            prefix_with_eq: "mid=".to_string(),
            crate_name: "mid".to_string(),
            path: mid_rlib,
        }];
        let search_dirs = vec![
            SearchDir { path: deps0, idx: 0 },
            SearchDir { path: deps1, idx: 1 },
        ];

        for prefer_rmeta in [false, true] {
            let resolved = dag
                .resolve_transitive_closure_with_mode(&direct_externs, &search_dirs, prefer_rmeta)
                .unwrap();
            assert_eq!(
                resolved.native_libs,
                vec![sec_fw.clone(), cf_fw.clone()],
                "prefer_rmeta={prefer_rmeta}"
            );
        }
    }

    #[test]
    fn shadow_taint_record_roundtrip_0600_perms_and_lock_path() {
        let tmp = TempDir::new().unwrap();
        let dag = DagStore::new(tmp.path().join("dag"));
        let digest = blake3::hash(b"tainted-rlib").to_hex().to_string();

        assert!(!dag.is_shadow_tainted(&digest));
        assert!(!dag.is_shadow_tainted("not-a-valid-digest"));
        assert!(dag.load_shadow_taint(&digest).unwrap().is_none());
        assert!(dag.load_shadow_taint("invalid").is_err());

        let record = ShadowTaintRecord {
            version: SHADOW_TAINT_RECORD_VERSION,
            crate_name: "my_crate".to_string(),
            rustc_path: PathBuf::from("/usr/bin/rustc"),
            raw_args: vec![
                "--crate-name".to_string(),
                "my_crate".to_string(),
                "--emit=dep-info,metadata,link".to_string(),
            ],
            cwd: PathBuf::from("/workspace/pkg"),
            emit_root: PathBuf::from("/workspace/target/debug/deps"),
            client_env: vec![("CARGO_PKG_NAME".to_string(), "my_crate".to_string())],
        };

        dag.record_shadow_taint(&digest, &record).unwrap();
        assert!(dag.is_shadow_tainted(&digest));
        assert_eq!(dag.load_shadow_taint(&digest).unwrap(), Some(record.clone()));

        let taint_path = dag.shadow_taint_path(&digest).unwrap();
        assert_eq!(
            taint_path,
            tmp.path()
                .join("dag")
                .join(&digest[0..2])
                .join(&digest[2..4])
                .join(format!("{digest}.taint.json"))
        );
        #[cfg(unix)]
        {
            let mode = fs::metadata(&taint_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "taint sidecar must be private 0o600");
        }

        let lock_path = dag.shadow_taint_lock_path(&digest).unwrap();
        assert_eq!(
            lock_path,
            tmp.path()
                .join("dag")
                .join(&digest[0..2])
                .join(&digest[2..4])
                .join(format!("{digest}.rebuild.lock"))
        );
        assert!(dag.shadow_taint_lock_path("bad").is_err());

        // Recording an unsupported version fails closed.
        let mut wrong_ver = record.clone();
        wrong_ver.version = SHADOW_TAINT_RECORD_VERSION + 1;
        assert!(dag.record_shadow_taint(&digest, &wrong_ver).is_err());

        // Persisted JSON with wrong version or corruption returns Ok(None) / false.
        let wrong_json = serde_json::to_vec(&wrong_ver).unwrap();
        fs::write(&taint_path, wrong_json).unwrap();
        assert!(!dag.is_shadow_tainted(&digest));
        assert_eq!(dag.load_shadow_taint(&digest).unwrap(), None);

        fs::write(&taint_path, b"{not valid json").unwrap();
        assert!(!dag.is_shadow_tainted(&digest));
        assert_eq!(dag.load_shadow_taint(&digest).unwrap(), None);
    }

    #[test]
    fn resolve_transitive_closure_propagates_has_shadow_tainted_inputs() {
        let tmp = TempDir::new().unwrap();
        let dag = DagStore::new(tmp.path().join("dag"));
        let deps = tmp.path().join("deps");

        let make_taint = |crate_name: &str| ShadowTaintRecord {
            version: SHADOW_TAINT_RECORD_VERSION,
            crate_name: crate_name.to_string(),
            rustc_path: PathBuf::from("/usr/bin/rustc"),
            raw_args: vec!["--crate-name".to_string(), crate_name.to_string()],
            cwd: tmp.path().to_path_buf(),
            emit_root: deps.clone(),
            client_env: Vec::new(),
        };

        // 1. Untainted crate -> has_shadow_tainted_inputs == false
        let clean_rlib = deps.join("libclean-111.rlib");
        let clean_digest = write_and_hash(&clean_rlib, b"clean rlib");
        dag.record(&clean_digest, &[]).unwrap();

        let search_dirs = vec![SearchDir {
            path: deps.clone(),
            idx: 0,
        }];
        let clean_externs = vec![DirectExtern {
            arg_idx: 0,
            attached_eq: false,
            prefix_with_eq: "clean=".to_string(),
            crate_name: "clean".to_string(),
            path: clean_rlib.clone(),
        }];
        for prefer_rmeta in [false, true] {
            let resolved = dag
                .resolve_transitive_closure_with_mode(&clean_externs, &search_dirs, prefer_rmeta)
                .unwrap();
            assert!(!resolved.has_shadow_tainted_inputs);
        }

        // 2. Direct tainted .rlib -> has_shadow_tainted_inputs == true
        let direct_rlib = deps.join("libdirect-222.rlib");
        let direct_digest = write_and_hash(&direct_rlib, b"direct tainted");
        dag.record(&direct_digest, &[]).unwrap();
        dag.record_shadow_taint(&direct_digest, &make_taint("direct"))
            .unwrap();

        let direct_externs = vec![DirectExtern {
            arg_idx: 0,
            attached_eq: false,
            prefix_with_eq: "direct=".to_string(),
            crate_name: "direct".to_string(),
            path: direct_rlib.clone(),
        }];
        let resolved = dag
            .resolve_transitive_closure_with_mode(&direct_externs, &search_dirs, false)
            .unwrap();
        assert!(resolved.has_shadow_tainted_inputs);

        // 3. Transitive .rlib -> .rlib -> has_shadow_tainted_inputs == true
        let mid_rlib = deps.join("libmid-333.rlib");
        let mid_digest = write_and_hash(&mid_rlib, b"mid untainted directly");
        dag.record(
            &mid_digest,
            &[DepEntry {
                filename: "libdirect-222.rlib".to_string(),
                digest: direct_digest.clone(),
                artifact_kind: ArtifactKind::Rlib,
            }],
        )
        .unwrap();
        let mid_externs = vec![DirectExtern {
            arg_idx: 0,
            attached_eq: false,
            prefix_with_eq: "mid=".to_string(),
            crate_name: "mid".to_string(),
            path: mid_rlib,
        }];
        let resolved = dag
            .resolve_transitive_closure_with_mode(&mid_externs, &search_dirs, false)
            .unwrap();
        assert!(resolved.has_shadow_tainted_inputs);

        // 4. Paired .rmeta-only taint (rlib itself has no .taint.json, only its paired .rmeta does)
        let paired_rlib = deps.join("libpaired-444.rlib");
        let paired_rmeta = deps.join("libpaired-444.rmeta");
        let paired_rlib_digest = write_and_hash(&paired_rlib, b"paired rlib");
        let paired_rmeta_digest = write_and_hash(&paired_rmeta, b"paired rmeta");
        dag.record(&paired_rlib_digest, &[]).unwrap();
        dag.record(&paired_rmeta_digest, &[]).unwrap();
        dag.record_bidirectional_pair(
            "libpaired-444.rlib",
            &paired_rlib_digest,
            "libpaired-444.rmeta",
            &paired_rmeta_digest,
        )
        .unwrap();
        dag.record_shadow_taint(&paired_rmeta_digest, &make_taint("paired"))
            .unwrap();

        let paired_externs = vec![DirectExtern {
            arg_idx: 0,
            attached_eq: false,
            prefix_with_eq: "paired=".to_string(),
            crate_name: "paired".to_string(),
            path: paired_rlib,
        }];
        for prefer_rmeta in [false, true] {
            let resolved = dag
                .resolve_transitive_closure_with_mode(&paired_externs, &search_dirs, prefer_rmeta)
                .unwrap();
            assert!(
                resolved.has_shadow_tainted_inputs,
                "prefer_rmeta={prefer_rmeta}"
            );
        }
    }

    #[test]
    fn artifact_kind_dll_marks_has_dylib_inputs() {
        assert_eq!(
            ArtifactKind::from_path(Path::new("proc_macro.dll")),
            ArtifactKind::Dll
        );
        assert_eq!(
            ArtifactKind::from_path(Path::new("PROC_MACRO.DLL")),
            ArtifactKind::Dll
        );
        assert!(ArtifactKind::Dll.is_host_dylib());
        assert!(ArtifactKind::Dll.is_shadowable_host_dylib());
        assert!(ArtifactKind::Dylib.is_shadowable_host_dylib());
        assert!(!ArtifactKind::So.is_shadowable_host_dylib());

        let tmp = TempDir::new().unwrap();
        let dag = DagStore::new(tmp.path().join("dag"));
        let deps = tmp.path().join("deps");

        let dll_path = deps.join("pm-123.dll");
        let rlib_path = deps.join("libconsumer-456.rlib");
        let dll_digest = write_and_hash(&dll_path, b"windows dll");
        let rlib_digest = write_and_hash(&rlib_path, b"consumer rlib");

        dag.record(&dll_digest, &[]).unwrap();
        dag.record(
            &rlib_digest,
            &[DepEntry {
                filename: "pm-123.dll".to_string(),
                digest: dll_digest,
                artifact_kind: ArtifactKind::Dll,
            }],
        )
        .unwrap();

        let direct_externs = vec![DirectExtern {
            arg_idx: 0,
            attached_eq: false,
            prefix_with_eq: "consumer=".to_string(),
            crate_name: "consumer".to_string(),
            path: rlib_path,
        }];
        let search_dirs = vec![SearchDir {
            path: deps,
            idx: 0,
        }];

        let resolved = dag
            .resolve_transitive_closure(&direct_externs, &search_dirs)
            .expect("sync transitive closure with .dll should resolve");
        assert!(resolved.has_dylib_inputs);
        assert!(!resolved.has_so_inputs);
        assert_eq!(resolved.files.len(), 2);
        let dll_entry = resolved
            .files
            .iter()
            .find(|f| f.canonical_path == "deps/0/pm-123.dll")
            .expect("dll should be in resolved files");
        assert!(dll_entry.is_executable);
        assert!(!dll_entry.is_so);
    }

    #[test]
    fn dir_file_index_resolves_multi_dir_diamond_dag_preserving_precedence() {
        let dir = tempfile::tempdir().unwrap();
        let dag = DagStore::new(dir.path().join("dag"));

        // Simulate Cargo 1.100+ per-crate output dirs: 64 search dirs, with
        // duplicate filename in an earlier dir (wrong digest) and the matching
        // file in a later dir, plus a diamond dependency (a -> {b, c} -> leaf).
        let mut search_dirs = Vec::new();
        for idx in 0..64 {
            let p = dir.path().join(format!("build/crate_{idx}/out"));
            fs::create_dir_all(&p).unwrap();
            search_dirs.push(SearchDir { path: p, idx });
        }

        // Wrong-digest decoy of libleaf.rlib in dir 2; matching real-leaf in BOTH
        // dir 30 and dir 50 (dir 30 must win by dir_list precedence).
        fs::write(search_dirs[2].path.join("libleaf.rlib"), b"decoy-leaf").unwrap();
        let leaf_first_path = search_dirs[30].path.join("libleaf.rlib");
        fs::write(&leaf_first_path, b"real-leaf").unwrap();
        fs::write(search_dirs[50].path.join("libleaf.rlib"), b"real-leaf").unwrap();
        let leaf_digest = crate::client::cache::inspect_dep_file_uncached(&leaf_first_path)
            .unwrap()
            .digest;
        dag.record(&leaf_digest, &[]).unwrap();

        let leaf_rmeta_path = search_dirs[30].path.join("libleaf.rmeta");
        fs::write(&leaf_rmeta_path, b"real-leaf-rmeta").unwrap();
        let leaf_rmeta_digest =
            crate::client::cache::inspect_dep_file_uncached(&leaf_rmeta_path)
                .unwrap()
                .digest;
        dag.record(&leaf_rmeta_digest, &[]).unwrap();
        dag.record_rmeta_pair(&leaf_digest, "libleaf.rmeta", &leaf_rmeta_digest)
            .unwrap();
        dag.record_rlib_pair(&leaf_rmeta_digest, "libleaf.rlib", &leaf_digest)
            .unwrap();

        let b_path = search_dirs[10].path.join("libb.rlib");
        fs::write(&b_path, b"crate-b").unwrap();
        let b_digest = crate::client::cache::inspect_dep_file_uncached(&b_path)
            .unwrap()
            .digest;
        dag.record(
            &b_digest,
            &[DepEntry {
                filename: "libleaf.rlib".to_string(),
                digest: leaf_digest.clone(),
                artifact_kind: ArtifactKind::Rlib,
            }],
        )
        .unwrap();

        let c_path = search_dirs[20].path.join("libc.rlib");
        fs::write(&c_path, b"crate-c").unwrap();
        let c_digest = crate::client::cache::inspect_dep_file_uncached(&c_path)
            .unwrap()
            .digest;
        dag.record(
            &c_digest,
            &[DepEntry {
                filename: "libleaf.rlib".to_string(),
                digest: leaf_digest.clone(),
                artifact_kind: ArtifactKind::Rlib,
            }],
        )
        .unwrap();

        let direct_externs = vec![
            DirectExtern {
                arg_idx: 0,
                attached_eq: false,
                prefix_with_eq: "b=".to_string(),
                crate_name: "b".to_string(),
                path: b_path,
            },
            DirectExtern {
                arg_idx: 2,
                attached_eq: false,
                prefix_with_eq: "c=".to_string(),
                crate_name: "c".to_string(),
                path: c_path,
            },
        ];

        // 1. prefer_rmeta = false: dir 30 beats dir 50 for libleaf.rlib and brings companion rmeta.
        let resolved = dag
            .resolve_transitive_closure(&direct_externs, &search_dirs)
            .expect("multi-dir diamond DAG should resolve cleanly");
        assert!(
            resolved
                .files
                .iter()
                .any(|f| f.canonical_path == "deps/30/libleaf.rlib" && f.digest == leaf_digest)
        );
        assert!(resolved.files.iter().any(|f| {
            f.canonical_path == "deps/30/libleaf.rmeta" && f.digest == leaf_rmeta_digest
        }));
        assert!(
            !resolved
                .files
                .iter()
                .any(|f| f.canonical_path == "deps/50/libleaf.rlib")
        );

        // 2. prefer_rmeta = true: resolves paired libleaf.rmeta from dir 30.
        let resolved_rmeta = dag
            .resolve_transitive_closure_with_mode(&direct_externs, &search_dirs, true)
            .expect("multi-dir diamond DAG with prefer_rmeta=true should resolve cleanly");
        assert!(
            resolved_rmeta.files.iter().any(|f| {
                f.canonical_path == "deps/30/libleaf.rmeta" && f.digest == leaf_rmeta_digest
            })
        );
    }

    #[tokio::test]
    async fn dir_file_index_daemon_mode_first_and_second_batch_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let dag = DagStore::new(dir.path().join("dag"));
        let daemon = DaemonClient::for_socket(dir.path().join("unused-daemon.sock"));

        let mut search_dirs = Vec::new();
        for idx in 0..16 {
            let p = dir.path().join(format!("build/crate_{idx}/out"));
            fs::create_dir_all(&p).unwrap();
            search_dirs.push(SearchDir { path: p, idx });
        }

        // Leaf with paired rmeta in dir 7 and matching rlib in dir 7 & dir 11.
        let leaf_rlib_path = search_dirs[7].path.join("libleaf.rlib");
        fs::write(&leaf_rlib_path, b"daemon-leaf-rlib").unwrap();
        fs::write(search_dirs[11].path.join("libleaf.rlib"), b"daemon-leaf-rlib").unwrap();
        let leaf_rlib_digest = crate::client::cache::inspect_dep_file_uncached(&leaf_rlib_path)
            .unwrap()
            .digest;
        dag.record(&leaf_rlib_digest, &[]).unwrap();

        let leaf_rmeta_path = search_dirs[7].path.join("libleaf.rmeta");
        fs::write(&leaf_rmeta_path, b"daemon-leaf-rmeta").unwrap();
        let leaf_rmeta_digest = crate::client::cache::inspect_dep_file_uncached(&leaf_rmeta_path)
            .unwrap()
            .digest;
        dag.record(&leaf_rmeta_digest, &[]).unwrap();
        dag.record_rmeta_pair(&leaf_rlib_digest, "libleaf.rmeta", &leaf_rmeta_digest)
            .unwrap();
        dag.record_rlib_pair(&leaf_rmeta_digest, "libleaf.rlib", &leaf_rlib_digest)
            .unwrap();

        // Second leaf whose paired rmeta on disk is stale (wrong bytes), forcing
        // prefer_rmeta=true to miss in first_batch and fall back to second_batch rlib.
        let stale_rlib_path = search_dirs[9].path.join("libstale.rlib");
        fs::write(&stale_rlib_path, b"daemon-stale-rlib").unwrap();
        let stale_rlib_digest = crate::client::cache::inspect_dep_file_uncached(&stale_rlib_path)
            .unwrap()
            .digest;
        dag.record(&stale_rlib_digest, &[]).unwrap();

        let stale_rmeta_path = search_dirs[9].path.join("libstale.rmeta");
        fs::write(&stale_rmeta_path, b"expected-rmeta-bytes").unwrap();
        let stale_rmeta_digest = crate::client::cache::inspect_dep_file_uncached(&stale_rmeta_path)
            .unwrap()
            .digest;
        dag.record(&stale_rmeta_digest, &[]).unwrap();
        dag.record_rmeta_pair(&stale_rlib_digest, "libstale.rmeta", &stale_rmeta_digest)
            .unwrap();
        // Overwrite on-disk rmeta so digest check fails and second_batch must inspect libstale.rlib.
        fs::write(&stale_rmeta_path, b"corrupted-rmeta-bytes").unwrap();

        let b_path = search_dirs[3].path.join("libb.rlib");
        fs::write(&b_path, b"daemon-crate-b").unwrap();
        let b_digest = crate::client::cache::inspect_dep_file_uncached(&b_path)
            .unwrap()
            .digest;
        dag.record(
            &b_digest,
            &[
                DepEntry {
                    filename: "libleaf.rlib".to_string(),
                    digest: leaf_rlib_digest.clone(),
                    artifact_kind: ArtifactKind::Rlib,
                },
                DepEntry {
                    filename: "libstale.rlib".to_string(),
                    digest: stale_rlib_digest.clone(),
                    artifact_kind: ArtifactKind::Rlib,
                },
            ],
        )
        .unwrap();

        let direct_externs = vec![DirectExtern {
            arg_idx: 0,
            attached_eq: false,
            prefix_with_eq: "b=".to_string(),
            crate_name: "b".to_string(),
            path: b_path,
        }];

        // 1. Daemon mode prefer_rmeta = false: exercises first_batch via LazyIndex + companion rmeta.
        let resolved_full = dag
            .resolve_transitive_closure_with_daemon_mode(
                &direct_externs,
                &search_dirs,
                &daemon,
                false,
            )
            .await
            .expect("daemon mode multi-dir prefer_rmeta=false should resolve");
        assert!(resolved_full.files.iter().any(|f| {
            f.canonical_path == "deps/7/libleaf.rlib" && f.digest == leaf_rlib_digest
        }));
        assert!(resolved_full.files.iter().any(|f| {
            f.canonical_path == "deps/7/libleaf.rmeta" && f.digest == leaf_rmeta_digest
        }));
        assert!(resolved_full.files.iter().any(|f| {
            f.canonical_path == "deps/9/libstale.rlib" && f.digest == stale_rlib_digest
        }));

        // 2. Daemon mode prefer_rmeta = true: libleaf hits paired rmeta in first_batch;
        //    libstale misses on stale rmeta and falls back to libstale.rlib via second_batch.
        let resolved_rmeta = dag
            .resolve_transitive_closure_with_daemon_mode(
                &direct_externs,
                &search_dirs,
                &daemon,
                true,
            )
            .await
            .expect("daemon mode multi-dir prefer_rmeta=true should resolve with rlib fallback");
        assert!(resolved_rmeta.files.iter().any(|f| {
            f.canonical_path == "deps/7/libleaf.rmeta" && f.digest == leaf_rmeta_digest
        }));
        assert!(resolved_rmeta.files.iter().any(|f| {
            f.canonical_path == "deps/9/libstale.rlib" && f.digest == stale_rlib_digest
        }));
        assert!(
            !resolved_rmeta
                .files
                .iter()
                .any(|f| f.canonical_path == "deps/9/libstale.rmeta")
        );
    }

    #[cfg(unix)]
    #[test]
    fn dir_file_index_handles_symlinks_and_empty_dir_path() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let target_file = dir.path().join("real_target.rlib");
        fs::write(&target_file, b"symlinked-rlib").unwrap();
        let target_subdir = dir.path().join("real_subdir");
        fs::create_dir(&target_subdir).unwrap();

        let mut search_dirs = Vec::new();
        for idx in 0..DIR_FILE_INDEX_MIN_DIRS {
            let p = dir.path().join(format!("d{idx}"));
            fs::create_dir_all(&p).unwrap();
            search_dirs.push(SearchDir { path: p, idx });
        }

        // File symlink -> indexed; dir symlink & broken symlink -> skipped.
        symlink(&target_file, search_dirs[1].path.join("liblinked.rlib")).unwrap();
        symlink(&target_subdir, search_dirs[1].path.join("libdirlink.rlib")).unwrap();
        symlink(
            dir.path().join("does-not-exist"),
            search_dirs[1].path.join("libbroken.rlib"),
        )
        .unwrap();
        // Real subdirectory with a crate-like name -> skipped.
        fs::create_dir(search_dirs[1].path.join("librealdir.rlib")).unwrap();

        let idx = DirFileIndex::build(&search_dirs);
        assert_eq!(idx.slots_for("liblinked.rlib"), &[1]);
        assert!(idx.slots_for("libdirlink.rlib").is_empty());
        assert!(idx.slots_for("libbroken.rlib").is_empty());
        assert!(idx.slots_for("librealdir.rlib").is_empty());

        // Empty dir.path falls back to "." for read_dir while yielding relative candidate paths.
        let mut empty_dirs = vec![SearchDir {
            path: PathBuf::new(),
            idx: 0,
        }];
        for idx in 1..DIR_FILE_INDEX_MIN_DIRS {
            empty_dirs.push(SearchDir {
                path: dir.path().join(format!("empty_pad_{idx}")),
                idx,
            });
        }
        if let Some(cwd_file_name) = fs::read_dir(".")
            .ok()
            .and_then(|rd| {
                rd.flatten().find_map(|e| {
                    let is_file = e.file_type().map(|ft| ft.is_file()).unwrap_or(false);
                    if is_file {
                        e.file_name().to_str().map(str::to_string)
                    } else {
                        None
                    }
                })
            })
        {
            let mut lookup = DirFileLookup::new(&empty_dirs);
            let mut seen = Vec::new();
            lookup.for_each_existing_candidate(&cwd_file_name, |dir_idx, candidate| {
                seen.push((dir_idx, candidate.to_path_buf()));
                false
            });
            assert_eq!(seen, vec![(0, PathBuf::from(&cwd_file_name))]);
        }
    }

    #[test]
    fn dir_file_index_case_folded_preserves_dir_precedence_and_case_sensitive_parity() {
        let dir = tempfile::tempdir().unwrap();
        let mut search_dirs = Vec::new();
        for idx in 0..DIR_FILE_INDEX_MIN_DIRS {
            let p = dir.path().join(format!("d{idx}"));
            fs::create_dir_all(&p).unwrap();
            search_dirs.push(SearchDir { path: p, idx });
        }

        // Case-variant in dir 0, exact-case in dir 1, uppercase in dir 2,
        // plus non-ASCII Unicode case variant in dir 3.
        fs::write(search_dirs[0].path.join("LibFoo.rlib"), b"dir0").unwrap();
        fs::write(search_dirs[1].path.join("libfoo.rlib"), b"dir1").unwrap();
        fs::write(search_dirs[2].path.join("LIBFOO.RLIB"), b"dir2").unwrap();
        fs::write(search_dirs[3].path.join("lib\u{00C9}.rlib"), b"dir3-unicode").unwrap();

        let idx = DirFileIndex::build_with_case_folding(&search_dirs, true);
        // Must preserve strict dir_list order [0, 1, 2] without short-circuiting on exact dir 1.
        assert_eq!(idx.slots_for("libfoo.rlib"), &[0, 1, 2]);
        assert_eq!(idx.slots_for("LibFoo.rlib"), &[0, 1, 2]);
        // Unicode to_lowercase() folding matches É <-> é.
        assert_eq!(idx.slots_for("lib\u{00E9}.rlib"), &[3]);

        // Verify DirFileLookup::for_each_existing_candidate with case-folded index matches
        // Direct's exact candidate set (on both case-sensitive and case-insensitive volumes).
        let mut direct = DirFileLookup::Direct(&search_dirs);
        let mut direct_hits = Vec::new();
        direct.for_each_existing_candidate("libfoo.rlib", |dir_idx, candidate| {
            direct_hits.push((dir_idx, candidate.to_path_buf()));
            false
        });

        let mut lazy = DirFileLookup::LazyIndex {
            dir_list: &search_dirs,
            index: Some(idx),
        };
        let mut lazy_hits = Vec::new();
        lazy.for_each_existing_candidate("libfoo.rlib", |dir_idx, candidate| {
            lazy_hits.push((dir_idx, candidate.to_path_buf()));
            false
        });
        assert_eq!(lazy_hits, direct_hits);
    }

    #[test]
    fn dag_resolve_local_unrecorded_so_uses_elf_verneed_and_fails_closed() {
        use crate::proto::GlibcVersion;

        let tmp = TempDir::new().unwrap();
        let dag = DagStore::new(tmp.path().join("dag"));
        let deps = tmp.path().join("deps");
        let search_dirs = vec![SearchDir {
            path: deps.clone(),
            idx: 0,
        }];
        let fallback = Some(GlibcVersion {
            major: 2,
            minor: 43,
        });

        let resolve_for_so = |so_name: &str, bytes: &[u8], consumer_name: &str| {
            let so_path = deps.join(so_name);
            let so_digest = write_and_hash(&so_path, bytes);
            dag.record(&so_digest, &[]).unwrap();

            let consumer_path = deps.join(format!("lib{consumer_name}-111.rlib"));
            let consumer_digest = write_and_hash(&consumer_path, b"consumer rlib");
            dag.record(
                &consumer_digest,
                &[DepEntry {
                    filename: so_name.to_string(),
                    digest: so_digest,
                    artifact_kind: ArtifactKind::So,
                }],
            )
            .unwrap();

            dag.resolve_transitive_closure_with_mode(
                &[DirectExtern {
                    arg_idx: 0,
                    attached_eq: false,
                    prefix_with_eq: format!("{consumer_name}="),
                    crate_name: consumer_name.to_string(),
                    path: consumer_path,
                }],
                &search_dirs,
                false,
            )
            .unwrap()
        };

        // 1. Unrecorded local .so ELF with GLIBC_2.34 resolves to 2.34.
        let elf_234 = crate::elf::build_test_elf64_with_verneed(
            &["libc.so.6"],
            &[("libc.so.6", &["GLIBC_2.34"])],
        );
        let res_234 = resolve_for_so("libpm_234-111.so", &elf_234, "user_234");
        assert_eq!(
            res_234.min_worker_glibc(fallback),
            Some(GlibcVersion {
                major: 2,
                minor: 34,
            })
        );

        // 2. Unrecorded local .so with GLIBC_PRIVATE fails closed to fallback 2.43.
        let elf_priv = crate::elf::build_test_elf64_with_verneed(
            &["libc.so.6"],
            &[("libc.so.6", &["GLIBC_2.34", "GLIBC_PRIVATE"])],
        );
        let res_priv = resolve_for_so("libpm_priv-222.so", &elf_priv, "user_priv");
        assert_eq!(res_priv.min_worker_glibc(fallback), fallback);

        // 3. Unrecorded local .so with non-ELF bytes fails closed to fallback 2.43.
        let res_non_elf = resolve_for_so("libpm_nonelf-333.so", b"not an elf", "user_nonelf");
        assert_eq!(res_non_elf.min_worker_glibc(fallback), fallback);
    }

    #[test]
    fn dag_read_cache_caches_positive_and_never_caches_negative() {
        let tmp = TempDir::new().unwrap();
        let dag_root = tmp.path().join("dag");
        let cache = Arc::new(DagReadCache::default());
        let writer = DagStore::new(dag_root.clone());
        let reader = DagStore::with_read_cache(dag_root.clone(), Arc::clone(&cache));

        let digest_a = blake3::hash(b"artifact-a").to_hex().to_string();
        let digest_b = blake3::hash(b"artifact-b").to_hex().to_string();
        let digest_rmeta = blake3::hash(b"artifact-rmeta").to_hex().to_string();
        let digest_so = blake3::hash(b"artifact-so").to_hex().to_string();
        let digest_taint = blake3::hash(b"artifact-taint").to_hex().to_string();

        // 1. Before files exist: negative reads return None/false.
        assert_eq!(reader.load(&digest_a).unwrap(), None);
        assert_eq!(reader.load_native_libs(&digest_a).unwrap(), None);
        assert_eq!(reader.load_rmeta_pair(&digest_a).unwrap(), None);
        assert_eq!(reader.load_rlib_pair(&digest_rmeta).unwrap(), None);
        assert_eq!(reader.load_linked_glibc(&digest_so).unwrap(), None);
        assert!(!reader.is_shadow_tainted(&digest_taint));

        // 2. Write files to disk via uncached writer.
        let expected_deps = vec![DepEntry {
            filename: "libb-111.rlib".to_string(),
            digest: digest_b.clone(),
            artifact_kind: ArtifactKind::Rlib,
        }];
        writer.record(&digest_a, &expected_deps).unwrap();

        let expected_libs = vec![NativeLibSpec {
            kind: NativeLibKind::Dylib,
            name: "z".to_string(),
            verbatim: false,
            bundle: true,
        }];
        writer.record_native_libs(&digest_a, &expected_libs).unwrap();
        writer
            .record_bidirectional_pair("liba-111.rlib", &digest_a, "liba-111.rmeta", &digest_rmeta)
            .unwrap();
        writer.record_linked_glibc(&digest_so, (2, 34)).unwrap();
        writer
            .record_shadow_taint(
                &digest_taint,
                &ShadowTaintRecord {
                    version: SHADOW_TAINT_RECORD_VERSION,
                    crate_name: "tainted_crate".to_string(),
                    rustc_path: PathBuf::from("/usr/bin/rustc"),
                    raw_args: vec!["--crate-type=lib".to_string()],
                    cwd: PathBuf::from("/tmp/work"),
                    emit_root: PathBuf::from("/tmp/work/target/deps"),
                    client_env: vec![],
                },
            )
            .unwrap();

        // 3. Negative results were NOT cached: reader sees newly written files.
        assert_eq!(reader.load(&digest_a).unwrap(), Some(expected_deps.clone()));
        assert_eq!(
            reader.load_native_libs(&digest_a).unwrap(),
            Some(expected_libs.clone())
        );
        assert_eq!(
            reader.load_rmeta_pair(&digest_a).unwrap(),
            Some(RmetaPair {
                filename: "liba-111.rmeta".to_string(),
                digest: digest_rmeta.clone(),
            })
        );
        assert_eq!(
            reader.load_rlib_pair(&digest_rmeta).unwrap(),
            Some(RlibPair {
                filename: "liba-111.rlib".to_string(),
                digest: digest_a.clone(),
            })
        );
        assert_eq!(reader.load_linked_glibc(&digest_so).unwrap(), Some((2, 34)));
        assert!(reader.is_shadow_tainted(&digest_taint));

        // 4. Remove files from disk; positive results remain cached.
        fs::remove_dir_all(&dag_root).unwrap();
        assert_eq!(reader.load(&digest_a).unwrap(), Some(expected_deps));
        assert_eq!(reader.load_native_libs(&digest_a).unwrap(), Some(expected_libs));
        assert_eq!(
            reader.load_rmeta_pair(&digest_a).unwrap(),
            Some(RmetaPair {
                filename: "liba-111.rmeta".to_string(),
                digest: digest_rmeta.clone(),
            })
        );
        assert_eq!(
            reader.load_rlib_pair(&digest_rmeta).unwrap(),
            Some(RlibPair {
                filename: "liba-111.rlib".to_string(),
                digest: digest_a,
            })
        );
        assert_eq!(reader.load_linked_glibc(&digest_so).unwrap(), Some((2, 34)));
        assert!(reader.is_shadow_tainted(&digest_taint));
    }

    #[test]
    fn dag_read_cache_refreshes_stale_rlib_pair_on_disk_mismatch() {
        let tmp = TempDir::new().unwrap();
        let dag_root = tmp.path().join("dag");
        let deps_dir = tmp.path().join("deps");
        fs::create_dir_all(&deps_dir).unwrap();

        let cache = Arc::new(DagReadCache::default());
        let writer = DagStore::new(dag_root.clone());
        let reader = DagStore::with_read_cache(dag_root.clone(), Arc::clone(&cache));

        // Build 1: crate A has deterministic .rmeta + old .rlib digest.
        let rmeta_a = deps_dir.join("liba-111.rmeta");
        let rlib_a = deps_dir.join("liba-111.rlib");
        fs::write(&rmeta_a, b"deterministic-rmeta-a").unwrap();
        fs::write(&rlib_a, b"old-rlib-a-v1").unwrap();
        let digest_rmeta_a = blake3::hash(b"deterministic-rmeta-a").to_hex().to_string();
        let digest_rlib_a_v1 = blake3::hash(b"old-rlib-a-v1").to_hex().to_string();
        writer.record(&digest_rmeta_a, &[]).unwrap();
        writer.record(&digest_rlib_a_v1, &[]).unwrap();
        writer
            .record_bidirectional_pair("liba-111.rlib", &digest_rlib_a_v1, "liba-111.rmeta", &digest_rmeta_a)
            .unwrap();

        // Warm reader's DagReadCache with the v1 rlib_pair (simulating a daemon read
        // during fast-rmeta Phase A before Phase B overwrites .rlib.json).
        assert_eq!(
            reader.load_rlib_pair(&digest_rmeta_a).unwrap().unwrap().digest,
            digest_rlib_a_v1
        );

        // Build 2: crate A's Phase B finishes with a new .rlib digest for the same .rmeta.
        fs::write(&rlib_a, b"new-rlib-a-v2").unwrap();
        let digest_rlib_a_v2 = blake3::hash(b"new-rlib-a-v2").to_hex().to_string();
        writer.record(&digest_rlib_a_v2, &[]).unwrap();
        writer
            .record_bidirectional_pair("liba-111.rlib", &digest_rlib_a_v2, "liba-111.rmeta", &digest_rmeta_a)
            .unwrap();

        // Crate B depends on liba-111.rmeta; bin C links against B (prefer_rmeta = false).
        let rlib_b = deps_dir.join("libb-222.rlib");
        fs::write(&rlib_b, b"rlib-b").unwrap();
        let digest_rlib_b = blake3::hash(b"rlib-b").to_hex().to_string();
        writer
            .record(
                &digest_rlib_b,
                &[DepEntry {
                    filename: "liba-111.rmeta".to_string(),
                    digest: digest_rmeta_a.clone(),
                    artifact_kind: ArtifactKind::Rmeta,
                }],
            )
            .unwrap();

        let search_dirs = vec![SearchDir {
            path: deps_dir.clone(),
            idx: 0,
        }];
        let resolved = reader
            .resolve_transitive_closure_in_process(
                &[rlib_b],
                &search_dirs,
                false,
                |p| crate::client::cache::inspect_dep_file_uncached(p).ok(),
            )
            .expect("stale cached rlib_pair must refresh from disk and succeed");

        assert!(
            resolved.files.iter().any(|f| f.digest == digest_rlib_a_v2),
            "expected refreshed v2 rlib digest in resolved closure"
        );
        assert_eq!(
            reader.load_rlib_pair(&digest_rmeta_a).unwrap().unwrap().digest,
            digest_rlib_a_v2
        );
    }

    #[test]
    fn dag_read_cache_refreshes_stale_deps_on_disk_mismatch() {
        let tmp = TempDir::new().unwrap();
        let dag_root = tmp.path().join("dag");
        let deps_dir = tmp.path().join("deps");
        fs::create_dir_all(&deps_dir).unwrap();

        let cache = Arc::new(DagReadCache::default());
        let writer = DagStore::new(dag_root.clone());
        let reader = DagStore::with_read_cache(dag_root.clone(), Arc::clone(&cache));

        // Build 1 (Run 1A): deterministic libinclude_flate.rmeta depends on proc-macro .so v1.
        let pm_so = deps_dir.join("libpm-111.so");
        let flate_rmeta = deps_dir.join("libflate-222.rmeta");
        fs::write(&pm_so, b"proc-macro-so-v1").unwrap();
        fs::write(&flate_rmeta, b"deterministic-flate-rmeta").unwrap();
        let digest_pm_v1 = blake3::hash(b"proc-macro-so-v1").to_hex().to_string();
        let digest_flate = blake3::hash(b"deterministic-flate-rmeta").to_hex().to_string();
        writer.record(&digest_pm_v1, &[]).unwrap();
        writer
            .record(
                &digest_flate,
                &[DepEntry {
                    filename: "libpm-111.so".to_string(),
                    digest: digest_pm_v1.clone(),
                    artifact_kind: ArtifactKind::So,
                }],
            )
            .unwrap();

        // Warm daemon DagReadCache.deps with Run 1A's deps for flate.rmeta.
        assert_eq!(reader.load(&digest_flate).unwrap().unwrap()[0].digest, digest_pm_v1);

        // Build 2 (Run 1D): cloud AC hit gives proc-macro .so v2 and overwrites flate.rmeta.json.
        fs::write(&pm_so, b"proc-macro-so-v2").unwrap();
        let digest_pm_v2 = blake3::hash(b"proc-macro-so-v2").to_hex().to_string();
        writer.record(&digest_pm_v2, &[]).unwrap();
        writer
            .record(
                &digest_flate,
                &[DepEntry {
                    filename: "libpm-111.so".to_string(),
                    digest: digest_pm_v2.clone(),
                    artifact_kind: ArtifactKind::So,
                }],
            )
            .unwrap();

        // Downstream lib (prefer_rmeta = true) resolves flate.rmeta cleanly by refreshing deps.
        let search_dirs = vec![SearchDir {
            path: deps_dir.clone(),
            idx: 0,
        }];
        let resolved = reader
            .resolve_transitive_closure_in_process(
                &[flate_rmeta],
                &search_dirs,
                true,
                |p| crate::client::cache::inspect_dep_file_uncached(p).ok(),
            )
            .expect("stale cached deps must refresh from disk on mismatch");

        assert!(
            resolved.files.iter().any(|f| f.digest == digest_pm_v2),
            "expected refreshed v2 proc-macro digest in resolved closure"
        );
        assert_eq!(reader.load(&digest_flate).unwrap().unwrap()[0].digest, digest_pm_v2);
    }

    #[test]
    fn resolved_deps_wire_roundtrip_preserves_all_fields() {
        let mut direct_extern_canonical = HashMap::new();
        direct_extern_canonical.insert(
            PathBuf::from("/proj/target/debug/deps/libfoo-111.rlib"),
            format!("{CANONICAL_PREFIX}/deps/0/libfoo-111.rlib"),
        );
        direct_extern_canonical.insert(
            PathBuf::from("/proj/target/debug/deps/libbar-222.so"),
            format!("{CANONICAL_PREFIX}/deps/1/libbar-222.so"),
        );

        let original = ResolvedDeps {
            files: vec![
                ResolvedDepFile {
                    local_path: PathBuf::from("/proj/target/debug/deps/libfoo-111.rlib"),
                    canonical_path: "deps/0/libfoo-111.rlib".to_string(),
                    digest: blake3::hash(b"foo").to_hex().to_string(),
                    size_bytes: 4096,
                    is_executable: false,
                    is_so: false,
                    is_stub: true,
                    linked_glibc: None,
                },
                ResolvedDepFile {
                    local_path: PathBuf::from("/proj/target/debug/deps/libbar-222.so"),
                    canonical_path: "deps/1/libbar-222.so".to_string(),
                    digest: blake3::hash(b"bar").to_hex().to_string(),
                    size_bytes: 8192,
                    is_executable: true,
                    is_so: true,
                    is_stub: false,
                    linked_glibc: Some((2, 35)),
                },
            ],
            direct_dep_entries: vec![DepEntry {
                filename: "libfoo-111.rlib".to_string(),
                digest: blake3::hash(b"foo").to_hex().to_string(),
                artifact_kind: ArtifactKind::Rlib,
            }],
            direct_extern_canonical,
            extra_dep_dirs: vec![SearchDir {
                path: PathBuf::from("/proj/target/debug/deps/extra"),
                idx: 2,
            }],
            has_so_inputs: true,
            has_dylib_inputs: true,
            stub_bytes_to_hydrate: 4096,
            native_libs: vec![NativeLibSpec {
                kind: NativeLibKind::Static,
                name: "ssl".to_string(),
                verbatim: false,
                bundle: false,
            }],
            has_shadow_tainted_inputs: true,
        };

        let wire = ResolvedDepsWire::from(original.clone());
        let json = serde_json::to_string(&wire).unwrap();
        let decoded_wire: ResolvedDepsWire = serde_json::from_str(&json).unwrap();
        let roundtripped = ResolvedDeps::from(decoded_wire);

        assert_eq!(roundtripped, original);
    }

    #[test]
    fn v2_bundle_roundtrip_populates_all_fields_and_empty_native_libs_is_some() {
        let tmp = TempDir::new().unwrap();
        let dag_root = tmp.path().join("dag");
        let cache = Arc::new(DagReadCache::default());
        let dag = DagStore::with_read_cache(dag_root.clone(), cache.clone());

        let out_digest = blake3::hash(b"out").to_hex().to_string();
        let dep_digest = blake3::hash(b"dep").to_hex().to_string();
        let rmeta_digest = blake3::hash(b"rmeta").to_hex().to_string();
        let rlib_digest = blake3::hash(b"rlib").to_hex().to_string();

        let bundle = DagBundle {
            v: DAG_BUNDLE_VERSION,
            deps: vec![DepEntry {
                filename: "libdep-111.rlib".to_string(),
                digest: dep_digest,
                artifact_kind: ArtifactKind::Rlib,
            }],
            native_libs: Vec::new(),
            rmeta_pair: Some(RmetaPair {
                filename: "libout-222.rmeta".to_string(),
                digest: rmeta_digest.clone(),
            }),
            rlib_pair: Some(RlibPair {
                filename: "libout-222.rlib".to_string(),
                digest: rlib_digest.clone(),
            }),
            linked_glibc: Some((2, 35)),
        };

        dag.record_bundle(&out_digest, &bundle).unwrap();

        let entry_path = dag.entry_path(&out_digest).unwrap();
        assert!(entry_path.is_file());
        assert!(!dag.native_libs_path(&out_digest).unwrap().exists());
        assert!(!dag.rmeta_pair_path(&out_digest).unwrap().exists());
        assert!(!dag.rlib_pair_path(&out_digest).unwrap().exists());
        assert!(!dag.linked_glibc_path(&out_digest).unwrap().exists());

        // Single disk read via load() populates all DagReadCache maps.
        assert_eq!(dag.load(&out_digest).unwrap().as_ref(), Some(&bundle.deps));
        assert_eq!(
            DagReadCache::get_map(&cache.deps, &dag_root, &out_digest).as_ref(),
            Some(&bundle.deps)
        );
        assert_eq!(
            DagReadCache::get_map(&cache.native_libs, &dag_root, &out_digest),
            Some(Vec::new())
        );
        assert_eq!(
            DagReadCache::get_map(&cache.rmeta_pairs, &dag_root, &out_digest),
            bundle.rmeta_pair
        );
        assert_eq!(
            DagReadCache::get_map(&cache.rlib_pairs, &dag_root, &out_digest),
            bundle.rlib_pair
        );
        assert_eq!(
            DagReadCache::get_map(&cache.linked_glibc, &dag_root, &out_digest),
            Some((2, 35))
        );

        // Remove the file on disk and verify all load* methods serve from DagReadCache.
        fs::remove_file(&entry_path).unwrap();
        assert_eq!(dag.load_native_libs(&out_digest).unwrap(), Some(Vec::new()));
        assert_eq!(dag.load_rmeta_pair(&out_digest).unwrap(), bundle.rmeta_pair);
        assert_eq!(dag.load_rlib_pair(&out_digest).unwrap(), bundle.rlib_pair);
        assert_eq!(dag.load_linked_glibc(&out_digest).unwrap(), Some((2, 35)));
    }

    #[test]
    fn v2_bundle_respects_skip_bidirectional_pair_writes() {
        let tmp = TempDir::new().unwrap();
        let dag = DagStore::new(tmp.path().join("dag")).with_skip_bidirectional_pair_writes(true);

        let out_digest = blake3::hash(b"skip-pairs").to_hex().to_string();
        let dep_digest = blake3::hash(b"dep").to_hex().to_string();
        let rmeta_digest = blake3::hash(b"rmeta").to_hex().to_string();
        let rlib_digest = blake3::hash(b"rlib").to_hex().to_string();

        let bundle = DagBundle {
            v: DAG_BUNDLE_VERSION,
            deps: vec![DepEntry {
                filename: "libdep-111.rlib".to_string(),
                digest: dep_digest,
                artifact_kind: ArtifactKind::Rlib,
            }],
            native_libs: vec![NativeLibSpec {
                kind: NativeLibKind::Dylib,
                name: "z".to_string(),
                verbatim: false,
                bundle: true,
            }],
            rmeta_pair: Some(RmetaPair {
                filename: "libout-222.rmeta".to_string(),
                digest: rmeta_digest,
            }),
            rlib_pair: Some(RlibPair {
                filename: "libout-222.rlib".to_string(),
                digest: rlib_digest,
            }),
            linked_glibc: Some((2, 31)),
        };

        dag.record_bundle(&out_digest, &bundle).unwrap();

        assert_eq!(dag.load(&out_digest).unwrap().as_ref(), Some(&bundle.deps));
        assert_eq!(
            dag.load_native_libs(&out_digest).unwrap().as_ref(),
            Some(&bundle.native_libs)
        );
        assert_eq!(dag.load_linked_glibc(&out_digest).unwrap(), Some((2, 31)));
        assert_eq!(dag.load_rmeta_pair(&out_digest).unwrap(), None);
        assert_eq!(dag.load_rlib_pair(&out_digest).unwrap(), None);
    }

    #[test]
    fn v2_bundle_refresh_on_mismatch_updates_stale_rlib_pair_and_deps() {
        let tmp = TempDir::new().unwrap();
        let cache = Arc::new(DagReadCache::default());
        let dag = DagStore::with_read_cache(tmp.path().join("dag"), cache);

        let rmeta_digest = blake3::hash(b"rmeta-v1").to_hex().to_string();
        let dep_v1 = blake3::hash(b"dep-v1").to_hex().to_string();
        let dep_v2 = blake3::hash(b"dep-v2").to_hex().to_string();
        let rlib_v1 = blake3::hash(b"rlib-v1").to_hex().to_string();
        let rlib_v2 = blake3::hash(b"rlib-v2").to_hex().to_string();

        let bundle_v1 = DagBundle {
            v: DAG_BUNDLE_VERSION,
            deps: vec![DepEntry {
                filename: "libdep-111.rlib".to_string(),
                digest: dep_v1,
                artifact_kind: ArtifactKind::Rlib,
            }],
            native_libs: Vec::new(),
            rmeta_pair: None,
            rlib_pair: Some(RlibPair {
                filename: "libfoo-111.rlib".to_string(),
                digest: rlib_v1.clone(),
            }),
            linked_glibc: None,
        };
        dag.record_bundle(&rmeta_digest, &bundle_v1).unwrap();

        // Warm DagReadCache with v1.
        assert_eq!(
            dag.load(&rmeta_digest).unwrap().as_ref(),
            Some(&bundle_v1.deps)
        );
        assert_eq!(
            dag.load_rlib_pair(&rmeta_digest).unwrap(),
            bundle_v1.rlib_pair
        );

        // Overwrite <digest>.json with v2 (new deps and new rlib_pair).
        let bundle_v2 = DagBundle {
            v: DAG_BUNDLE_VERSION,
            deps: vec![DepEntry {
                filename: "libdep-222.rlib".to_string(),
                digest: dep_v2,
                artifact_kind: ArtifactKind::Rlib,
            }],
            native_libs: Vec::new(),
            rmeta_pair: None,
            rlib_pair: Some(RlibPair {
                filename: "libfoo-222.rlib".to_string(),
                digest: rlib_v2.clone(),
            }),
            linked_glibc: None,
        };
        dag.record_bundle(&rmeta_digest, &bundle_v2).unwrap();

        // Cached reads still see v1 until uncached refresh is triggered.
        assert_eq!(
            dag.load(&rmeta_digest).unwrap().as_ref(),
            Some(&bundle_v1.deps)
        );
        assert_eq!(
            dag.load_rlib_pair(&rmeta_digest).unwrap(),
            bundle_v1.rlib_pair
        );

        // Uncached refresh returns v2 and updates DagReadCache.
        assert_eq!(
            dag.load_uncached(&rmeta_digest).unwrap().as_ref(),
            Some(&bundle_v2.deps)
        );
        assert_eq!(
            dag.load_rlib_pair_uncached(&rmeta_digest).unwrap(),
            bundle_v2.rlib_pair
        );
        assert_eq!(
            dag.load(&rmeta_digest).unwrap().as_ref(),
            Some(&bundle_v2.deps)
        );
        assert_eq!(
            dag.load_rlib_pair(&rmeta_digest).unwrap(),
            bundle_v2.rlib_pair
        );
    }

    #[test]
    fn v1_legacy_files_still_load_cleanly() {
        let tmp = TempDir::new().unwrap();
        let cache = Arc::new(DagReadCache::default());
        let dag = DagStore::with_read_cache(tmp.path().join("dag"), cache);

        let digest = blake3::hash(b"legacy-v1").to_hex().to_string();
        let dep_digest = blake3::hash(b"legacy-dep").to_hex().to_string();
        let rmeta_digest = blake3::hash(b"legacy-rmeta").to_hex().to_string();
        let rlib_digest = blake3::hash(b"legacy-rlib").to_hex().to_string();

        let deps = vec![DepEntry {
            filename: "liblegacy-111.rlib".to_string(),
            digest: dep_digest,
            artifact_kind: ArtifactKind::Rlib,
        }];
        let libs = vec![NativeLibSpec {
            kind: NativeLibKind::Static,
            name: "ssl".to_string(),
            verbatim: false,
            bundle: false,
        }];

        dag.record(&digest, &deps).unwrap();
        dag.record_native_libs(&digest, &libs).unwrap();
        dag.record_rmeta_pair(&digest, "liblegacy-222.rmeta", &rmeta_digest)
            .unwrap();
        dag.record_rlib_pair(&digest, "liblegacy-222.rlib", &rlib_digest)
            .unwrap();
        dag.record_linked_glibc(&digest, (2, 34)).unwrap();

        assert!(dag.entry_path(&digest).unwrap().is_file());
        assert!(dag.native_libs_path(&digest).unwrap().is_file());
        assert!(dag.rmeta_pair_path(&digest).unwrap().is_file());
        assert!(dag.rlib_pair_path(&digest).unwrap().is_file());
        assert!(dag.linked_glibc_path(&digest).unwrap().is_file());

        assert_eq!(dag.load(&digest).unwrap(), Some(deps));
        assert_eq!(dag.load_native_libs(&digest).unwrap(), Some(libs));
        assert_eq!(
            dag.load_rmeta_pair(&digest).unwrap(),
            Some(RmetaPair {
                filename: "liblegacy-222.rmeta".to_string(),
                digest: rmeta_digest,
            })
        );
        assert_eq!(
            dag.load_rlib_pair(&digest).unwrap(),
            Some(RlibPair {
                filename: "liblegacy-222.rlib".to_string(),
                digest: rlib_digest,
            })
        );
        assert_eq!(dag.load_linked_glibc(&digest).unwrap(), Some((2, 34)));
    }

    #[test]
    fn v2_standalone_record_methods_update_bundle_in_place() {
        let tmp = TempDir::new().unwrap();
        let dag = DagStore::new(tmp.path().join("dag"));

        let digest = blake3::hash(b"v2-inplace").to_hex().to_string();
        let dep1 = blake3::hash(b"dep1").to_hex().to_string();
        let dep2 = blake3::hash(b"dep2").to_hex().to_string();
        let rmeta_digest = blake3::hash(b"rmeta").to_hex().to_string();
        let rlib_digest = blake3::hash(b"rlib").to_hex().to_string();

        let initial = DagBundle {
            v: DAG_BUNDLE_VERSION,
            deps: vec![DepEntry {
                filename: "libdep1.rlib".to_string(),
                digest: dep1,
                artifact_kind: ArtifactKind::Rlib,
            }],
            native_libs: Vec::new(),
            rmeta_pair: None,
            rlib_pair: None,
            linked_glibc: None,
        };
        dag.record_bundle(&digest, &initial).unwrap();

        let new_deps = vec![DepEntry {
            filename: "libdep2.rlib".to_string(),
            digest: dep2,
            artifact_kind: ArtifactKind::Rlib,
        }];
        let new_libs = vec![NativeLibSpec {
            kind: NativeLibKind::Dylib,
            name: "m".to_string(),
            verbatim: false,
            bundle: true,
        }];

        dag.record(&digest, &new_deps).unwrap();
        dag.record_native_libs(&digest, &new_libs).unwrap();
        dag.record_rmeta_pair(&digest, "libout.rmeta", &rmeta_digest)
            .unwrap();
        dag.record_rlib_pair(&digest, "libout.rlib", &rlib_digest)
            .unwrap();
        dag.record_linked_glibc(&digest, (2, 36)).unwrap();

        assert!(!dag.native_libs_path(&digest).unwrap().exists());
        assert!(!dag.rmeta_pair_path(&digest).unwrap().exists());
        assert!(!dag.rlib_pair_path(&digest).unwrap().exists());
        assert!(!dag.linked_glibc_path(&digest).unwrap().exists());

        assert_eq!(dag.load(&digest).unwrap(), Some(new_deps));
        assert_eq!(dag.load_native_libs(&digest).unwrap(), Some(new_libs));
        assert_eq!(
            dag.load_rmeta_pair(&digest).unwrap(),
            Some(RmetaPair {
                filename: "libout.rmeta".to_string(),
                digest: rmeta_digest,
            })
        );
        assert_eq!(
            dag.load_rlib_pair(&digest).unwrap(),
            Some(RlibPair {
                filename: "libout.rlib".to_string(),
                digest: rlib_digest,
            })
        );
        assert_eq!(dag.load_linked_glibc(&digest).unwrap(), Some((2, 36)));
    }
}
