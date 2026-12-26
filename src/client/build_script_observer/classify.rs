#![cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::ffi::{CString, OsStr, OsString};
use std::fs;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use super::bpf::OpenHow;

use super::types::{
    DisqualificationReason, MAX_BINFMT_SCRIPT_RECURSION, MAX_EXTERNAL_DIR_LISTINGS,
    MAX_EXTERNAL_EXISTING_FILES, MAX_EXTERNAL_MISSING_PATHS, MAX_SYMLINK_DEPTH, ObservedOutcome,
    ObservedPathSpec, ObservedTier, ObserverConfig, ObserverStats, RawExternalObs,
};

const FORBIDDEN_VCS_OR_CARGO_TOOLS: &[&str] = &["git", "hg", "svn", "cargo", "curl", "wget"];

const STANDARD_SYSTEM_LIB_DIRS: &[&str] = &[
    "/lib",
    "/lib64",
    "/usr/lib",
    "/usr/lib64",
    "/usr/lib/x86_64-linux-gnu",
    "/usr/lib/aarch64-linux-gnu",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SyscallReply {
    Continue,
    ReplyErrno(libc::c_int),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TtyPathContext {
    /// Non-open, non-stat/access syscalls (unlink, chmod, chown, truncate, utimensat, exec, getdents, etc.).
    Other,
    /// Read-only metadata probes (`stat`, `lstat`, `newfstatat`, `statx`, `access`, `faccessat`, `faccessat2`).
    MetadataProbe,
    /// `open`/`openat`/`openat2` with `O_RDONLY` (no create/trunc/append/tmpfile).
    OpenReadOnly,
    /// `open`/`openat`/`openat2`/`creat` with write, read-write, create, trunc, append, or tmpfile flags.
    OpenWriteOrCreate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AccessKind {
    ReadOrStat { follow_symlinks: bool },
    DirListing,
    Exec,
    /// `follow_symlinks`: `true` for `open(O_WRONLY/O_RDWR/O_CREAT/O_TRUNC/O_APPEND/O_TMPFILE)`
    /// (unless `O_NOFOLLOW`), `chmod`/`fchmodat`/`fchmodat2` (unless `AT_SYMLINK_NOFOLLOW`),
    /// `chown`/`fchownat` (unless `AT_SYMLINK_NOFOLLOW`), `truncate`, `utime`/`utimes`/`utimensat`
    /// (unless `AT_SYMLINK_NOFOLLOW`), `setxattr`/`removexattr`;
    /// `false` for `unlink*`/`rmdir`/`mkdir*`/`symlink*`/`mknod*`/`lchown`/`lsetxattr`/`lremovexattr`.
    Mutation { follow_symlinks: bool },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SocketEndpoint {
    UnixPath(PathBuf),
    AbstractUnix(Vec<u8>),
    UnnamedUnix,
    OtherDomain(i32),
}

/// Classification of a raw `/proc/<tid>/fd/<fd>` readlink target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FdTargetKind {
    /// Non-filesystem kernel object (`pipe:[...]`, `socket:[...]`, `anon_inode:*`, `/memfd:*`).
    NonFilesystemPseudo,
    /// Real filesystem path (with trailing `" (deleted)"` stripped if present so unlinked
    /// external files are never silently ignored as benign).
    FilesystemPath(PathBuf),
}

/// Classifies a `/proc/<tid>/fd/<fd>` symlink target into a non-filesystem pseudo-path
/// or a real filesystem path (stripping `" (deleted)"` suffix when present).
pub(crate) fn classify_proc_fd_target(raw_target: &Path) -> FdTargetKind {
    let bytes = raw_target.as_os_str().as_bytes();
    if bytes.starts_with(b"pipe:[")
        || bytes.starts_with(b"socket:[")
        || bytes.starts_with(b"anon_inode:")
        || bytes.starts_with(b"/memfd:")
    {
        return FdTargetKind::NonFilesystemPseudo;
    }
    if let Some(stripped) = bytes.strip_suffix(b" (deleted)") {
        return FdTargetKind::FilesystemPath(PathBuf::from(OsStr::from_bytes(stripped)));
    }
    FdTargetKind::FilesystemPath(raw_target.to_path_buf())
}

/// Pure helper: parses a `#!` shebang header from the first <= 256 bytes of a file,
/// returning `Some(interpreter_path)` (trimmed of leading spaces, split at first whitespace).
pub(crate) fn parse_shebang_interpreter(head: &[u8]) -> Option<PathBuf> {
    let rest = head.strip_prefix(b"#!")?;
    let limit = rest.len().min(254);
    let line_end = rest[..limit]
        .iter()
        .position(|&b| b == b'\n' || b == b'\0')
        .unwrap_or(limit);
    let line = &rest[..line_end];
    let start = line.iter().position(|&b| b != b' ' && b != b'\t')?;
    let trimmed = &line[start..];
    let end = trimmed
        .iter()
        .position(|b| b.is_ascii_whitespace())
        .unwrap_or(trimmed.len());
    let interp = &trimmed[..end];
    if interp.is_empty() {
        None
    } else {
        Some(PathBuf::from(OsStr::from_bytes(interp)))
    }
}

/// Pure helper: checks whether a filename is an exempted versioned runtime DSO
/// (excluding unversioned `*.so` linker dev symlinks such as `libz.so`, `libc.so`, `libm.so`).
pub(crate) fn is_exempt_runtime_dso_name(filename: &str, is_rustc_proc: bool) -> bool {
    filename.starts_with("ld-linux")
        || (filename.starts_with("ld-") && filename.ends_with(".so"))
        || filename == "libc.so.6"
        || (filename.starts_with("libc-") && filename.ends_with(".so"))
        || filename == "libm.so.6"
        || (filename.starts_with("libm-") && filename.ends_with(".so"))
        || filename == "libgcc_s.so.1"
        || (filename.starts_with("libgcc_s-") && filename.ends_with(".so.1"))
        || filename == "libpthread.so.0"
        || (filename.starts_with("libpthread-") && filename.ends_with(".so"))
        || filename == "libdl.so.2"
        || (filename.starts_with("libdl-") && filename.ends_with(".so"))
        || filename == "librt.so.1"
        || (filename.starts_with("librt-") && filename.ends_with(".so"))
        || (is_rustc_proc && (filename == "libz.so.1" || filename.starts_with("libz.so.1.")))
}

/// Pure helper: checks whether a filename is a `$RUSTC` sysroot DSO (`librustc_driver-*.so`,
/// `libLLVM-*.so`, `libLLVM.so.*`).
pub(crate) fn is_rustc_sysroot_dso_name(filename: &str) -> bool {
    (filename.starts_with("librustc_driver-") && filename.ends_with(".so"))
        || (filename.starts_with("libLLVM-") && filename.ends_with(".so"))
        || filename.starts_with("libLLVM.so.")
}

#[derive(Debug, Clone)]
struct RootPair {
    lexical: PathBuf,
    canonical: Option<PathBuf>,
}

impl RootPair {
    fn new(raw: &Path) -> Self {
        let lexical = lexical_clean(raw);
        let canonical = canonicalize_best_effort(&lexical).filter(|c| c != &lexical);
        Self { lexical, canonical }
    }

    fn matches_exact(&self, path: &Path) -> bool {
        path == self.lexical || self.canonical.as_deref().is_some_and(|c| path == c)
    }

    fn contains(&self, path: &Path) -> bool {
        path.starts_with(&self.lexical)
            || self
                .canonical
                .as_deref()
                .is_some_and(|c| path.starts_with(c))
    }

    fn strictly_contains(&self, path: &Path) -> bool {
        self.contains(path) && !self.matches_exact(path)
    }

    fn strip_strict_prefix<'a>(&self, path: &'a Path) -> Option<&'a Path> {
        if let Ok(rel) = path.strip_prefix(&self.lexical)
            && !rel.as_os_str().is_empty()
        {
            return Some(rel);
        }
        if let Some(canon) = self.canonical.as_deref()
            && let Ok(rel) = path.strip_prefix(canon)
            && !rel.as_os_str().is_empty()
        {
            return Some(rel);
        }
        None
    }

    fn insert_strict_ancestors(&self, out: &mut HashSet<PathBuf>) {
        for anc in self.lexical.ancestors().skip(1) {
            out.insert(anc.to_path_buf());
        }
        if let Some(canon) = &self.canonical {
            for anc in canon.ancestors().skip(1) {
                out.insert(anc.to_path_buf());
            }
        }
    }
}

#[derive(Debug, Clone)]
struct DepRootEntry {
    env_key: String,
    root: RootPair,
}

#[derive(Debug, Clone)]
enum PathProbeOutcome {
    ExemptMissing,
    Missing {
        obs: Vec<RawExternalObs>,
    },
    FoundExec {
        lexical_path: PathBuf,
        obs: Vec<RawExternalObs>,
    },
    NonCollapsible,
}

#[derive(Debug, Clone)]
enum PendingComp {
    Root,
    Cur,
    Parent,
    Normal(OsString),
}

const MAX_PATH_META_CACHE_ENTRIES: usize = 16_384;
const MAX_MANIFEST_SCAN_ENTRIES: usize = 4_096;
const FAST_READ_NOFOLLOW: u8 = 1 << 0;
const FAST_READ_FOLLOW: u8 = 1 << 1;

#[derive(Debug, Clone)]
enum CachedMetaEntry {
    Dir,
    NonDir,
    Symlink(PathBuf),
    /// `symlink_metadata` succeeded with `is_symlink() == true`, but `fs::read_link` failed.
    /// Never cached in `immutable_meta_cache`; preserves exact `symlink_depth` &
    /// unconditional `missing_intermediate = true` semantics.
    UnreadableSymlink,
    Missing,
}

#[derive(Debug, Clone)]
struct CachedExecInfo {
    is_regular_file: bool,
    is_executable: bool,
    shebang: Option<PathBuf>,
}

#[derive(Debug, Clone)]
enum ResolveOutcome {
    Resolved {
        path: PathBuf,
        staged_symlinks: Vec<(PathBuf, PathBuf)>,
        /// True when traversal already hit a missing component or `..` on a non-dir.
        missing_intermediate: bool,
        all_components_immutable: bool,
    },
    NonFilesystemPseudo,
    ProcLinkReadError(String),
    SymlinkLoop,
}

/// Stateful per-run classifier fed by `supervisor.rs` (and directly unit-testable
/// without seccomp).
pub(crate) struct ObserverState {
    allow_tier2: bool,
    allow_failed_git_probe: bool,
    manifest_dir: RootPair,
    out_dir: RootPair,
    private_tmp_dir: RootPair,
    private_tmp_dir_exact_canon: Option<PathBuf>,
    real_binary_path: RootPair,
    rustc_sysroot: Option<RootPair>,
    cargo_host_target_lib_dirs: Vec<RootPair>,
    relocatable_dep_roots: Vec<DepRootEntry>,
    shardc_readonly_paths: Vec<RootPair>,
    shardc_rw_dirs: Vec<RootPair>,
    shardc_staging_dir: Option<RootPair>,
    daemon_socket_path: Option<RootPair>,
    daemon_socket_parent_dir: Option<RootPair>,
    strict_exempt_ancestors: HashSet<PathBuf>,

    abs_outer_path_prefix: Vec<PathBuf>,
    outer_path_all_absolute: bool,
    raw_outer_path_joined: String,
    outer_path_entries_empty: bool,

    rustc_tgids: HashSet<u32>,
    modified_path_tgids: HashSet<u32>,
    pending_failed_git_tgids: HashSet<u32>,
    disqualified: Option<DisqualificationReason>,

    external_obs: BTreeSet<RawExternalObs>,
    direct_external_obs: HashSet<RawExternalObs>,
    path_probes: BTreeMap<(u32, String), BTreeMap<usize, PathProbeOutcome>>,

    live_existing_and_symlink_count: usize,
    live_missing_count: usize,
    live_dir_listing_count: usize,
    notifications_handled: AtomicU64,
    immutable_meta_cache: HashMap<PathBuf, CachedMetaEntry>,
    immutable_exec_cache: HashMap<PathBuf, CachedExecInfo>,
    immutable_read_fast_map: HashMap<OsString, u8>,
    out_dir_fd: Option<OwnedFd>,
    private_tmp_dir_fd: Option<OwnedFd>,
    out_dir_symlink_free: bool,
    private_tmp_dir_symlink_free: bool,
    manifest_dir_symlink_free: bool,
    out_dir_fast_root_safe: bool,
    private_tmp_dir_fast_root_safe: bool,
    manifest_dir_fast_root_safe: bool,
}

impl ObserverState {
    pub(crate) fn new(config: &ObserverConfig, private_tmp_dir: PathBuf) -> Self {
        let manifest_dir = RootPair::new(&config.manifest_dir);
        let out_dir = RootPair::new(&config.out_dir);
        let private_tmp_dir_exact_canon = fs::canonicalize(&private_tmp_dir).ok();
        let private_tmp_pair = RootPair::new(&private_tmp_dir);
        let real_binary_path = RootPair::new(&config.real_binary_path);
        let rustc_sysroot = config.rustc_sysroot.as_deref().map(RootPair::new);
        let cargo_host_target_lib_dirs: Vec<RootPair> = config
            .cargo_host_target_lib_dirs
            .iter()
            .map(|p| RootPair::new(p))
            .collect();
        let relocatable_dep_roots: Vec<DepRootEntry> = config
            .relocatable_dep_roots
            .iter()
            .map(|(k, p)| DepRootEntry {
                env_key: k.clone(),
                root: RootPair::new(p),
            })
            .collect();
        let shardc_readonly_paths: Vec<RootPair> = config
            .shardc_readonly_paths
            .iter()
            .map(|p| RootPair::new(p))
            .collect();
        let shardc_rw_dirs: Vec<RootPair> = config
            .shardc_rw_dirs
            .iter()
            .map(|p| RootPair::new(p))
            .collect();
        let shardc_staging_dir = config.shardc_staging_dir.as_deref().map(RootPair::new);
        let daemon_socket_path = config.daemon_socket_path.as_deref().map(RootPair::new);
        let daemon_socket_parent_dir = config
            .daemon_socket_parent_dir
            .as_deref()
            .map(RootPair::new);

        let mut strict_exempt_ancestors = HashSet::new();
        manifest_dir.insert_strict_ancestors(&mut strict_exempt_ancestors);
        out_dir.insert_strict_ancestors(&mut strict_exempt_ancestors);
        private_tmp_pair.insert_strict_ancestors(&mut strict_exempt_ancestors);
        real_binary_path.insert_strict_ancestors(&mut strict_exempt_ancestors);
        if let Some(ref sysroot) = rustc_sysroot {
            sysroot.insert_strict_ancestors(&mut strict_exempt_ancestors);
        }
        for p in &shardc_rw_dirs {
            p.insert_strict_ancestors(&mut strict_exempt_ancestors);
        }
        for p in &shardc_readonly_paths {
            p.insert_strict_ancestors(&mut strict_exempt_ancestors);
        }

        let abs_outer_path_prefix: Vec<PathBuf> = config
            .outer_path_entries
            .iter()
            .take_while(|p| p.is_absolute())
            .map(|p| lexical_clean(p))
            .collect();
        let outer_path_all_absolute =
            !config.outer_path_entries.is_empty() && config.outer_path_entries.iter().all(|p| p.is_absolute());
        let raw_outer_path_joined = config
            .outer_path_entries
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join(":");
        let outer_path_entries_empty = config.outer_path_entries.is_empty();
        let out_dir_fd = out_dir
            .lexical
            .is_absolute()
            .then(|| {
                openat2_o_path(
                    libc::AT_FDCWD,
                    &out_dir.lexical,
                    libc::O_DIRECTORY,
                    libc::RESOLVE_NO_SYMLINKS,
                )
                .ok()
            })
            .flatten();
        let private_tmp_dir_fd = private_tmp_pair
            .lexical
            .is_absolute()
            .then(|| {
                openat2_o_path(
                    libc::AT_FDCWD,
                    &private_tmp_pair.lexical,
                    libc::O_DIRECTORY,
                    libc::RESOLVE_NO_SYMLINKS,
                )
                .ok()
            })
            .flatten();
        let out_dir_symlink_free =
            out_dir_fd.is_some() && is_dir_shallow_symlink_free(&out_dir.lexical);
        let private_tmp_dir_symlink_free =
            private_tmp_dir_fd.is_some() && is_dir_shallow_symlink_free(&private_tmp_pair.lexical);
        let manifest_dir_disjoint_from_mutable = !roots_overlap(&manifest_dir, &out_dir)
            && !roots_overlap(&manifest_dir, &private_tmp_pair)
            && shardc_rw_dirs
                .iter()
                .all(|r| !roots_overlap(&manifest_dir, r))
            && !shardc_staging_dir
                .as_ref()
                .is_some_and(|r| roots_overlap(&manifest_dir, r))
            && !daemon_socket_path
                .as_ref()
                .is_some_and(|r| roots_overlap(&manifest_dir, r));
        let manifest_dir_symlink_free = manifest_dir.lexical.is_absolute()
            && manifest_dir.lexical != Path::new("/")
            && manifest_dir_disjoint_from_mutable
            && !has_git_component(&manifest_dir.lexical)
            && openat2_o_path(
                libc::AT_FDCWD,
                &manifest_dir.lexical,
                libc::O_DIRECTORY,
                libc::RESOLVE_NO_SYMLINKS,
            )
            .is_ok()
            && is_tree_symlink_and_git_free(&manifest_dir.lexical, MAX_MANIFEST_SCAN_ENTRIES);
        let out_dir_fast_root_safe = is_fast_root_safe(&out_dir.lexical, &abs_outer_path_prefix);
        let private_tmp_dir_fast_root_safe =
            is_fast_root_safe(&private_tmp_pair.lexical, &abs_outer_path_prefix);
        let manifest_dir_fast_root_safe =
            is_fast_root_safe(&manifest_dir.lexical, &abs_outer_path_prefix);

        Self {
            allow_tier2: config.allow_tier2,
            allow_failed_git_probe: config.allow_failed_git_probe,
            manifest_dir,
            out_dir,
            private_tmp_dir: private_tmp_pair,
            private_tmp_dir_exact_canon,
            real_binary_path,
            rustc_sysroot,
            cargo_host_target_lib_dirs,
            relocatable_dep_roots,
            shardc_readonly_paths,
            shardc_rw_dirs,
            shardc_staging_dir,
            daemon_socket_path,
            daemon_socket_parent_dir,
            strict_exempt_ancestors,
            abs_outer_path_prefix,
            outer_path_all_absolute,
            raw_outer_path_joined,
            outer_path_entries_empty,
            rustc_tgids: HashSet::new(),
            modified_path_tgids: HashSet::new(),
            pending_failed_git_tgids: HashSet::new(),
            disqualified: None,
            external_obs: BTreeSet::new(),
            direct_external_obs: HashSet::new(),
            path_probes: BTreeMap::new(),
            live_existing_and_symlink_count: 0,
            live_missing_count: 0,
            live_dir_listing_count: 0,
            notifications_handled: AtomicU64::new(0),
            immutable_meta_cache: HashMap::new(),
            immutable_exec_cache: HashMap::new(),
            immutable_read_fast_map: HashMap::new(),
            out_dir_fd,
            private_tmp_dir_fd,
            out_dir_symlink_free,
            private_tmp_dir_symlink_free,
            manifest_dir_symlink_free,
            out_dir_fast_root_safe,
            private_tmp_dir_fast_root_safe,
            manifest_dir_fast_root_safe,
        }
    }

    fn invalidate_scratch_fds_for_path(&mut self, path: &Path) {
        if self.out_dir.lexical.starts_with(path)
            || self
                .out_dir
                .canonical
                .as_deref()
                .is_some_and(|c| c.starts_with(path))
        {
            self.out_dir_fd = None;
            self.out_dir_symlink_free = false;
        }
        if self.private_tmp_dir.lexical.starts_with(path)
            || self
                .private_tmp_dir
                .canonical
                .as_deref()
                .is_some_and(|c| c.starts_with(path))
        {
            self.private_tmp_dir_fd = None;
            self.private_tmp_dir_symlink_free = false;
        }
        if self.manifest_dir.lexical.starts_with(path)
            || self
                .manifest_dir
                .canonical
                .as_deref()
                .is_some_and(|c| c.starts_with(path))
        {
            self.manifest_dir_symlink_free = false;
        }
    }

    pub(crate) fn mark_scratch_may_contain_symlinks(&mut self) {
        self.out_dir_symlink_free = false;
        self.private_tmp_dir_symlink_free = false;
    }

    #[allow(clippy::too_many_arguments)]
    fn maybe_cache_immutable_read(
        &mut self,
        raw_path: &Path,
        lexical_abs: &Path,
        resolved_path: &Path,
        kind: AccessKind,
        restricted_openat2_resolve: bool,
        is_rustc: bool,
        all_components_immutable: bool,
    ) {
        let AccessKind::ReadOrStat { follow_symlinks } = kind else {
            return;
        };
        if self.is_disqualified()
            || restricted_openat2_resolve
            || is_rustc
            || !all_components_immutable
            || !raw_path.is_absolute()
            || raw_path.as_os_str() != lexical_abs.as_os_str()
        {
            return;
        }
        if has_git_component(raw_path)
            || has_git_component(resolved_path)
            || resolved_path == Path::new("/dev/tty")
            || resolved_path == Path::new("/etc/ld.so.preload")
            || resolved_path == Path::new("/etc/malloc.conf")
        {
            return;
        }
        if !self.is_cacheable_immutable_path(resolved_path)
            || (follow_symlinks && self.match_outer_path_indices(raw_path).is_some())
        {
            return;
        }
        let bit = if follow_symlinks {
            FAST_READ_FOLLOW
        } else {
            FAST_READ_NOFOLLOW
        };
        if self.immutable_read_fast_map.len() >= MAX_PATH_META_CACHE_ENTRIES
            && !self.immutable_read_fast_map.contains_key(raw_path.as_os_str())
        {
            self.immutable_read_fast_map.clear();
        }
        *self
            .immutable_read_fast_map
            .entry(raw_path.as_os_str().to_os_string())
            .or_insert(0) |= bit;
    }

    fn is_cacheable_immutable_path(&self, path: &Path) -> bool {
        if self.out_dir.contains(path)
            || self.private_tmp_dir.contains(path)
            || self
                .cargo_host_target_lib_dirs
                .iter()
                .any(|r| r.contains(path))
            || self.shardc_rw_dirs.iter().any(|r| r.contains(path))
            || self
                .shardc_staging_dir
                .as_ref()
                .is_some_and(|r| r.contains(path))
            || self
                .daemon_socket_path
                .as_ref()
                .is_some_and(|r| r.contains(path))
            || path.starts_with("/proc")
            || path.starts_with("/sys")
            || path.starts_with("/tmp")
            || path.starts_with("/var/tmp")
            || path.starts_with("/dev")
            || path.starts_with("/run")
        {
            return false;
        }
        path == Path::new("/")
            || path.starts_with("/usr")
            || path.starts_with("/lib")
            || path.starts_with("/lib64")
            || path.starts_with("/bin")
            || path.starts_with("/sbin")
            || path.starts_with("/etc")
            || self.strict_exempt_ancestors.contains(path)
            || self.manifest_dir.contains(path)
            || self.rustc_sysroot.as_ref().is_some_and(|r| r.contains(path))
            || self
                .relocatable_dep_roots
                .iter()
                .any(|e| e.root.contains(path))
            || self.shardc_readonly_paths.iter().any(|r| r.contains(path))
    }

    fn is_in_unconditional_exempt_root(&self, path: &Path) -> bool {
        self.manifest_dir.contains(path)
            || self.out_dir.contains(path)
            || self.private_tmp_dir.contains(path)
            || self.real_binary_path.contains(path)
            || self
                .rustc_sysroot
                .as_ref()
                .is_some_and(|r| r.contains(path))
            || self
                .shardc_readonly_paths
                .iter()
                .any(|r| r.contains(path))
            || self
                .shardc_rw_dirs
                .iter()
                .any(|r| r.contains(path))
    }

    fn lookup_or_stat_immutable(&mut self, path: &Path) -> CachedMetaEntry {
        let cacheable = self.is_cacheable_immutable_path(path);
        if cacheable
            && let Some(entry) = self.immutable_meta_cache.get(path)
        {
            return entry.clone();
        }
        let entry = match fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => match fs::read_link(path) {
                Ok(target) => CachedMetaEntry::Symlink(target),
                Err(_) => CachedMetaEntry::UnreadableSymlink,
            },
            Ok(meta) if meta.is_dir() => CachedMetaEntry::Dir,
            Ok(_) => CachedMetaEntry::NonDir,
            Err(_) => CachedMetaEntry::Missing,
        };
        if cacheable && !matches!(entry, CachedMetaEntry::UnreadableSymlink) {
            if self.immutable_meta_cache.len() >= MAX_PATH_META_CACHE_ENTRIES {
                self.immutable_meta_cache.clear();
            }
            self.immutable_meta_cache
                .insert(path.to_path_buf(), entry.clone());
        }
        entry
    }

    fn lookup_exec_info(&mut self, path: &Path) -> CachedExecInfo {
        let cacheable = self.is_cacheable_immutable_path(path);
        if cacheable
            && let Some(cached) = self.immutable_exec_cache.get(path)
        {
            return cached.clone();
        }
        let info = match fs::metadata(path) {
            Ok(m) if m.is_file() => {
                let is_executable = (m.permissions().mode() & 0o111) != 0;
                let shebang = fs::File::open(path).ok().and_then(|mut file| {
                    let mut head = [0u8; 256];
                    let n = file.read(&mut head).ok()?;
                    parse_shebang_interpreter(&head[..n])
                });
                CachedExecInfo {
                    is_regular_file: true,
                    is_executable,
                    shebang,
                }
            }
            _ => CachedExecInfo {
                is_regular_file: false,
                is_executable: false,
                shebang: None,
            },
        };
        if cacheable {
            if self.immutable_exec_cache.len() >= MAX_PATH_META_CACHE_ENTRIES {
                self.immutable_exec_cache.clear();
            }
            self.immutable_exec_cache
                .insert(path.to_path_buf(), info.clone());
        }
        info
    }

    fn resolve_path_components(
        &mut self,
        tgid: u32,
        tid: u32,
        joined: &Path,
        follow_final_symlinks: bool,
    ) -> ResolveOutcome {
        let mut pending: VecDeque<PendingComp> = VecDeque::new();
        push_path_components_front(joined, &mut pending);

        let mut current = PathBuf::new();
        let mut symlink_depth = 0usize;
        let mut staged_symlinks: Vec<(PathBuf, PathBuf)> = Vec::new();
        let mut missing_intermediate = false;
        let mut all_components_immutable = true;

        while let Some(comp) = pending.pop_front() {
            match comp {
                PendingComp::Root => {
                    current = PathBuf::from("/");
                }
                PendingComp::Cur => {}
                PendingComp::Parent => {
                    all_components_immutable = false;
                    if missing_intermediate {
                        return ResolveOutcome::Resolved {
                            path: current,
                            staged_symlinks,
                            missing_intermediate: true,
                            all_components_immutable,
                        };
                    }
                    match self.lookup_or_stat_immutable(&current) {
                        CachedMetaEntry::Dir => {
                            current.pop();
                        }
                        CachedMetaEntry::NonDir
                        | CachedMetaEntry::Symlink(_)
                        | CachedMetaEntry::UnreadableSymlink => {
                            // Current prefix is a non-directory (file/symlink not followed); cannot pop `..`.
                            current.push("..");
                            return ResolveOutcome::Resolved {
                                path: current,
                                staged_symlinks,
                                missing_intermediate: true,
                                all_components_immutable,
                            };
                        }
                        CachedMetaEntry::Missing => {
                            // Current prefix does not exist; stop without popping `..`.
                            return ResolveOutcome::Resolved {
                                path: current,
                                staged_symlinks,
                                missing_intermediate: true,
                                all_components_immutable,
                            };
                        }
                    }
                }
                PendingComp::Normal(name) => {
                    // In-walker `/proc/self` & `/proc/thread-self` translation.
                    if current == Path::new("/proc") {
                        if name == OsStr::new("self") {
                            all_components_immutable = false;
                            pending.push_front(PendingComp::Normal(OsString::from(
                                tgid.to_string(),
                            )));
                            continue;
                        }
                        if name == OsStr::new("thread-self") {
                            all_components_immutable = false;
                            pending.push_front(PendingComp::Normal(OsString::from(
                                tid.to_string(),
                            )));
                            pending.push_front(PendingComp::Normal(OsString::from("task")));
                            pending.push_front(PendingComp::Normal(OsString::from(
                                tgid.to_string(),
                            )));
                            continue;
                        }
                    }

                    current.push(&name);
                    if !self.is_cacheable_immutable_path(&current) {
                        all_components_immutable = false;
                    }

                    if missing_intermediate {
                        continue;
                    }

                    if is_proc_magic_symlink_path(&current) {
                        symlink_depth += 1;
                        if symlink_depth > MAX_SYMLINK_DEPTH {
                            return ResolveOutcome::SymlinkLoop;
                        }
                        match fs::read_link(&current) {
                            Ok(target) => match classify_proc_fd_target(&target) {
                                FdTargetKind::NonFilesystemPseudo => {
                                    return ResolveOutcome::NonFilesystemPseudo;
                                }
                                FdTargetKind::FilesystemPath(real) => {
                                    if real.is_absolute() {
                                        current = PathBuf::new();
                                    } else {
                                        current.pop();
                                    }
                                    push_path_components_front(&real, &mut pending);
                                    continue;
                                }
                            },
                            Err(e) => {
                                return ResolveOutcome::ProcLinkReadError(format!(
                                    "failed to readlink {}: {e}",
                                    current.display()
                                ));
                            }
                        }
                    }

                    if pending.is_empty() && !follow_final_symlinks {
                        break;
                    }

                    match self.lookup_or_stat_immutable(&current) {
                        CachedMetaEntry::Symlink(target) => {
                            symlink_depth += 1;
                            if symlink_depth > MAX_SYMLINK_DEPTH {
                                return ResolveOutcome::SymlinkLoop;
                            }
                            staged_symlinks.push((current.clone(), target.clone()));
                            if target.is_absolute() {
                                current = PathBuf::new();
                            } else {
                                current.pop();
                            }
                            push_path_components_front(&target, &mut pending);
                        }
                        CachedMetaEntry::UnreadableSymlink => {
                            all_components_immutable = false;
                            symlink_depth += 1;
                            if symlink_depth > MAX_SYMLINK_DEPTH {
                                return ResolveOutcome::SymlinkLoop;
                            }
                            missing_intermediate = true;
                        }
                        CachedMetaEntry::Dir => {}
                        CachedMetaEntry::NonDir | CachedMetaEntry::Missing => {
                            if !pending.is_empty() {
                                missing_intermediate = true;
                            }
                        }
                    }
                }
            }
        }

        ResolveOutcome::Resolved {
            path: current,
            staged_symlinks,
            missing_intermediate,
            all_components_immutable,
        }
    }

    pub(crate) fn private_tmp_dir_canonical(&self) -> Option<&Path> {
        self.private_tmp_dir_exact_canon.as_deref()
    }

    pub(crate) fn is_disqualified(&self) -> bool {
        self.disqualified.is_some()
    }

    pub(crate) fn disqualify(&mut self, reason: DisqualificationReason) {
        if self.disqualified.is_none() {
            self.disqualified = Some(reason);
        }
        self.immutable_read_fast_map.clear();
        self.immutable_exec_cache.clear();
        self.out_dir_fd = None;
        self.private_tmp_dir_fd = None;
        self.out_dir_symlink_free = false;
        self.private_tmp_dir_symlink_free = false;
        self.manifest_dir_symlink_free = false;
    }

    pub(crate) fn note_process_is_rustc(&mut self, tgid: u32, is_rustc: bool) {
        if is_rustc {
            self.rustc_tgids.insert(tgid);
        } else {
            self.rustc_tgids.remove(&tgid);
        }
    }

    pub(crate) fn is_rustc_process(&self, tgid: u32) -> bool {
        self.rustc_tgids.contains(&tgid)
    }

    pub(crate) fn has_rustc_processes(&self) -> bool {
        !self.rustc_tgids.is_empty()
    }

    /// Records a process exit (`SYS_exit_group` `status` argument) for `tgid`.
    /// If `tgid` is a pending failed-git probe:
    /// - `exit_code != 0` removes `tgid` from `pending_failed_git_tgids`.
    /// - `exit_code == 0` immediately disqualifies with `DisqualificationReason::VcsOrNestedCargo`.
    pub(crate) fn observe_process_exit(&mut self, tgid: u32, exit_code: i32) {
        if self.pending_failed_git_tgids.remove(&tgid) && exit_code == 0 {
            self.disqualify(DisqualificationReason::VcsOrNestedCargo(
                "git probe exited 0".to_string(),
            ));
        }
    }

    /// Lock-free (shared `&self`) fast-path check for hot path operations (`ReadOrStat` and
    /// `DirListing`) that never mutate `ObserverState` (neither `immutable_read_fast_map` nor
    /// scratch fd invalidation). Returns `Some(SyscallReply::Continue)` on hit, or `None`
    /// when the caller must acquire a write lock and invoke `observe_path_op_with_tty_ctx`.
    pub(crate) fn try_fast_observe_path_op(
        &self,
        tgid: u32,
        base_dir: &Path,
        raw_path: &Path,
        kind: AccessKind,
        restricted_openat2_resolve: bool,
    ) -> Option<SyscallReply> {
        if self.is_disqualified() {
            return Some(SyscallReply::Continue);
        }
        if !self.pending_failed_git_tgids.is_empty() {
            return None;
        }
        if raw_path.as_os_str().is_empty() {
            self.notifications_handled.fetch_add(1, Ordering::Relaxed);
            return Some(SyscallReply::Continue);
        }

        if let AccessKind::ReadOrStat { follow_symlinks } = kind
            && !restricted_openat2_resolve
            && raw_path.is_absolute()
            && !self.is_rustc_process(tgid)
        {
            let bit = if follow_symlinks {
                FAST_READ_FOLLOW
            } else {
                FAST_READ_NOFOLLOW
            };
            if self
                .immutable_read_fast_map
                .get(raw_path.as_os_str())
                .is_some_and(|&mask| (mask & bit) != 0)
            {
                self.notifications_handled.fetch_add(1, Ordering::Relaxed);
                return Some(SyscallReply::Continue);
            }
        }

        if !restricted_openat2_resolve
            && matches!(kind, AccessKind::ReadOrStat { .. } | AccessKind::DirListing)
            && (self.out_dir_fd.is_some()
                || self.private_tmp_dir_fd.is_some()
                || self.manifest_dir_symlink_free)
        {
            if (self.out_dir_symlink_free
                && self.out_dir_fast_root_safe
                && path_is_strictly_beneath_clean(&self.out_dir.lexical, base_dir, raw_path))
                || (self.private_tmp_dir_symlink_free
                    && self.private_tmp_dir_fast_root_safe
                    && path_is_strictly_beneath_clean(
                        &self.private_tmp_dir.lexical,
                        base_dir,
                        raw_path,
                    ))
                || (self.manifest_dir_symlink_free
                    && self.manifest_dir_fast_root_safe
                    && path_is_strictly_beneath_clean(
                        &self.manifest_dir.lexical,
                        base_dir,
                        raw_path,
                    ))
            {
                self.notifications_handled.fetch_add(1, Ordering::Relaxed);
                return Some(SyscallReply::Continue);
            }

            let joined = join_raw(base_dir, raw_path);
            if !has_git_component(&joined) && !path_has_parent_dir(&joined) {
                let lexical_abs = lexical_clean(&joined);
                if lexical_abs != Path::new("/dev/tty")
                    && lexical_abs != Path::new("/etc/ld.so.preload")
                    && lexical_abs != Path::new("/etc/malloc.conf")
                {
                    let scratch_target = if let Some(ref fd) = self.out_dir_fd
                        && let Ok(rel) = lexical_abs.strip_prefix(&self.out_dir.lexical)
                        && !rel.as_os_str().is_empty()
                    {
                        Some((fd.as_raw_fd(), rel, self.out_dir_symlink_free))
                    } else if let Some(ref fd) = self.private_tmp_dir_fd
                        && let Ok(rel) = lexical_abs.strip_prefix(&self.private_tmp_dir.lexical)
                        && !rel.as_os_str().is_empty()
                    {
                        Some((fd.as_raw_fd(), rel, self.private_tmp_dir_symlink_free))
                    } else {
                        None
                    };
                    if let Some((root_fd, rel, symlink_free)) = scratch_target {
                        if self.match_outer_path_indices(&lexical_abs).is_none()
                            && (symlink_free || verify_rel_beneath_no_symlinks(root_fd, rel))
                        {
                            self.notifications_handled.fetch_add(1, Ordering::Relaxed);
                            return Some(SyscallReply::Continue);
                        }
                    } else if self.manifest_dir_symlink_free
                        && let Ok(rel) = lexical_abs.strip_prefix(&self.manifest_dir.lexical)
                        && !rel.as_os_str().is_empty()
                        && self.match_outer_path_indices(&lexical_abs).is_none()
                    {
                        self.notifications_handled.fetch_add(1, Ordering::Relaxed);
                        return Some(SyscallReply::Continue);
                    }
                }
            }
        }

        None
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn observe_path_op_with_tty_ctx(
        &mut self,
        tgid: u32,
        tid: u32,
        base_dir: &Path,
        raw_path: &Path,
        kind: AccessKind,
        tty_ctx: TtyPathContext,
        restricted_openat2_resolve: bool,
    ) -> SyscallReply {
        if self.is_disqualified() {
            return SyscallReply::Continue;
        }
        self.notifications_handled.fetch_add(1, Ordering::Relaxed);
        let reply = self.observe_path_op_inner(
            tgid,
            tid,
            base_dir,
            raw_path,
            kind,
            tty_ctx,
            restricted_openat2_resolve,
            true,
        );
        if matches!(kind, AccessKind::Mutation { .. }) && self.is_disqualified() {
            self.immutable_meta_cache.clear();
        }
        reply
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn observe_path_op(
        &mut self,
        tgid: u32,
        tid: u32,
        base_dir: &Path,
        raw_path: &Path,
        kind: AccessKind,
        is_tty_readonly_open: bool,
        restricted_openat2_resolve: bool,
    ) -> SyscallReply {
        let tty_ctx = if is_tty_readonly_open {
            TtyPathContext::OpenReadOnly
        } else {
            TtyPathContext::Other
        };
        self.observe_path_op_with_tty_ctx(
            tgid,
            tid,
            base_dir,
            raw_path,
            kind,
            tty_ctx,
            restricted_openat2_resolve,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn observe_path_op_inner(
        &mut self,
        tgid: u32,
        tid: u32,
        base_dir: &Path,
        raw_path: &Path,
        kind: AccessKind,
        tty_ctx: TtyPathContext,
        restricted_openat2_resolve: bool,
        allow_outer_path_probe: bool,
    ) -> SyscallReply {
        if self.is_disqualified() || raw_path.as_os_str().is_empty() {
            return SyscallReply::Continue;
        }

        if self.pending_failed_git_tgids.contains(&tgid) {
            if restricted_openat2_resolve
                || !matches!(
                    kind,
                    AccessKind::ReadOrStat { .. } | AccessKind::Mutation { .. }
                )
            {
                self.disqualify(DisqualificationReason::VcsOrNestedCargo(format!(
                    "pending git probe performed non-read op: {}",
                    raw_path.display()
                )));
                return SyscallReply::Continue;
            }
            let joined = join_raw(base_dir, raw_path);
            let follow_symlinks = matches!(
                kind,
                AccessKind::ReadOrStat { follow_symlinks: true }
                    | AccessKind::Mutation { follow_symlinks: true }
            );
            match self.resolve_path_components(tgid, tid, &joined, follow_symlinks) {
                ResolveOutcome::Resolved {
                    path,
                    missing_intermediate,
                    ..
                } => {
                    if matches!(kind, AccessKind::Mutation { .. }) {
                        if missing_intermediate || path != Path::new("/dev/null") {
                            self.disqualify(DisqualificationReason::VcsOrNestedCargo(format!(
                                "pending git probe performed non-read op: {}",
                                path.display()
                            )));
                        }
                    } else if has_git_component(&joined) || has_git_component(&path) {
                        let is_missing = matches!(
                            std::fs::symlink_metadata(&path),
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound
                        );
                        if !is_missing {
                            self.disqualify(DisqualificationReason::VcsOrNestedCargo(format!(
                                "pending git probe accessed existing .git path: {}",
                                path.display()
                            )));
                        }
                    }
                }
                ResolveOutcome::NonFilesystemPseudo => {
                    if matches!(kind, AccessKind::Mutation { .. }) {
                        self.disqualify(DisqualificationReason::VcsOrNestedCargo(format!(
                            "pending git probe performed non-read op: {}",
                            joined.display()
                        )));
                    } else if has_git_component(&joined) {
                        self.disqualify(DisqualificationReason::VcsOrNestedCargo(format!(
                            "pending git probe accessed .git pseudo path: {}",
                            joined.display()
                        )));
                    }
                }
                _ => {
                    self.disqualify(DisqualificationReason::VcsOrNestedCargo(format!(
                        "pending git probe unresolvable path: {}",
                        joined.display()
                    )));
                }
            }
            return SyscallReply::Continue;
        }

        if let AccessKind::ReadOrStat { follow_symlinks } = kind
            && !restricted_openat2_resolve
            && raw_path.is_absolute()
            && !self.is_rustc_process(tgid)
        {
            let bit = if follow_symlinks {
                FAST_READ_FOLLOW
            } else {
                FAST_READ_NOFOLLOW
            };
            if self
                .immutable_read_fast_map
                .get(raw_path.as_os_str())
                .is_some_and(|&mask| (mask & bit) != 0)
            {
                return SyscallReply::Continue;
            }
        }

        if !restricted_openat2_resolve
            && !matches!(kind, AccessKind::Exec)
            && ((self.out_dir_symlink_free
                && self.out_dir_fast_root_safe
                && path_is_strictly_beneath_clean(&self.out_dir.lexical, base_dir, raw_path))
                || (self.private_tmp_dir_symlink_free
                    && self.private_tmp_dir_fast_root_safe
                    && path_is_strictly_beneath_clean(
                        &self.private_tmp_dir.lexical,
                        base_dir,
                        raw_path,
                    )))
        {
            // `invalidate_scratch_fds_for_path` is unnecessary here: `path_is_strictly_beneath_clean`
            // proves the path is strictly beneath `out_dir`/`private_tmp_dir` (never the root or an
            // ancestor), `is_dir_shallow_symlink_free` rejects pre-existing subdirs so neither scratch
            // root can contain the other, and `manifest_dir_symlink_free` enforces `!roots_overlap`
            // with both. `manifest_dir` is intentionally omitted here because mutations in
            // `manifest_dir` must still disqualify in Rule C.
            return SyscallReply::Continue;
        }

        let joined = join_raw(base_dir, raw_path);
        let lexical_abs = lexical_clean(&joined);

        // Rule A (lexical): `.git` component anywhere in joined path, except a
        // `ReadOrStat` probe targeting exact `<CARGO_MANIFEST_DIR>/.git` (deferred
        // until after path resolution to verify ENOENT and absence of symlinks).
        if has_git_component(&joined)
            && !(matches!(kind, AccessKind::ReadOrStat { .. })
                && self.is_exact_manifest_dot_git(&lexical_abs))
        {
            self.disqualify(DisqualificationReason::VcsOrNestedCargo(format!(
                "accessed .git path: {}",
                joined.display()
            )));
            return SyscallReply::Continue;
        }

        if !restricted_openat2_resolve
            && !matches!(kind, AccessKind::Exec)
            && !has_git_component(&joined)
            && !path_has_parent_dir(&joined)
            && lexical_abs != Path::new("/dev/tty")
            && lexical_abs != Path::new("/etc/ld.so.preload")
            && lexical_abs != Path::new("/etc/malloc.conf")
        {
            let scratch_target = if let Some(ref fd) = self.out_dir_fd
                && let Ok(rel) = lexical_abs.strip_prefix(&self.out_dir.lexical)
                && !rel.as_os_str().is_empty()
            {
                Some((fd.as_raw_fd(), rel, self.out_dir_symlink_free))
            } else if let Some(ref fd) = self.private_tmp_dir_fd
                && let Ok(rel) = lexical_abs.strip_prefix(&self.private_tmp_dir.lexical)
                && !rel.as_os_str().is_empty()
            {
                Some((fd.as_raw_fd(), rel, self.private_tmp_dir_symlink_free))
            } else {
                None
            };
            if let Some((root_fd, rel, symlink_free)) = scratch_target
                && self.match_outer_path_indices(&lexical_abs).is_none()
                && (symlink_free || verify_rel_beneath_no_symlinks(root_fd, rel))
            {
                if matches!(kind, AccessKind::Mutation { .. }) {
                    self.invalidate_scratch_fds_for_path(&lexical_abs);
                }
                return SyscallReply::Continue;
            }
        }

        let follow_symlinks = match kind {
            AccessKind::ReadOrStat { follow_symlinks } => follow_symlinks,
            AccessKind::DirListing | AccessKind::Exec => true,
            AccessKind::Mutation { follow_symlinks } => follow_symlinks,
        };

        let resolved_outcome = self.resolve_path_components(tgid, tid, &joined, follow_symlinks);

        // Rule B: `openat2` with `RESOLVE_IN_ROOT` or `RESOLVE_BENEATH` requires BOTH
        // resolved `base_dir` and resolved target to stay strictly within scratch roots.
        if restricted_openat2_resolve {
            let base_ok = match self.resolve_path_components(tgid, tid, base_dir, true) {
                ResolveOutcome::Resolved { path, .. } => self.is_in_scratch_roots(&path),
                _ => false,
            };
            let target_ok = match &resolved_outcome {
                ResolveOutcome::Resolved { path, .. } => self.is_in_scratch_roots(path),
                _ => false,
            };
            if !base_ok || !target_ok {
                self.disqualify(DisqualificationReason::UnsupportedSandboxOrAsyncIo(
                    format!(
                        "openat2 RESOLVE_IN_ROOT/RESOLVE_BENEATH escaped scratch roots: base={}, target={}",
                        base_dir.display(),
                        raw_path.display()
                    ),
                ));
                return SyscallReply::Continue;
            }
        }

        let (resolved_path, staged_symlinks, missing_intermediate, all_components_immutable) =
            match resolved_outcome {
                ResolveOutcome::Resolved {
                    path,
                    staged_symlinks,
                    missing_intermediate,
                    all_components_immutable,
                } => (
                    path,
                    staged_symlinks,
                    missing_intermediate,
                    all_components_immutable,
                ),
            ResolveOutcome::NonFilesystemPseudo => {
                if has_git_component(&joined) {
                    self.disqualify(DisqualificationReason::VcsOrNestedCargo(format!(
                        "accessed .git path: {}",
                        joined.display()
                    )));
                }
                return SyscallReply::Continue;
            }
            ResolveOutcome::ProcLinkReadError(msg) => {
                if has_git_component(&joined) {
                    self.disqualify(DisqualificationReason::VcsOrNestedCargo(format!(
                        "accessed .git path: {}",
                        joined.display()
                    )));
                } else if matches!(kind, AccessKind::Mutation { .. }) {
                    self.disqualify(DisqualificationReason::SideEffectOutsideOutDir(msg));
                }
                // On read/stat, treat unread proc magic symlink as ENOENT at lexical_abs;
                // since `/proc/...` is not an exempted non-magic path, classify it cleanly
                // unless exempted.
                else {
                    self.classify_missing_non_magic_fallback(
                        tgid,
                        &lexical_abs,
                        follow_symlinks,
                        kind,
                        allow_outer_path_probe,
                    );
                }
                return SyscallReply::Continue;
            }
            ResolveOutcome::SymlinkLoop => {
                if has_git_component(&joined) {
                    self.disqualify(DisqualificationReason::VcsOrNestedCargo(format!(
                        "accessed .git path: {}",
                        joined.display()
                    )));
                } else if matches!(kind, AccessKind::Mutation { .. }) {
                    self.disqualify(DisqualificationReason::SideEffectOutsideOutDir(format!(
                        "symlink loop on mutation: {}",
                        joined.display()
                    )));
                } else {
                    self.disqualify(DisqualificationReason::UnboundedExternalScan(format!(
                        "symlink loop exceeded MAX_SYMLINK_DEPTH: {}",
                        joined.display()
                    )));
                }
                return SyscallReply::Continue;
            }
        };

        // Rule A (resolved): `.git` component anywhere in lexical or resolved path,
        // allowing only a genuine ENOENT `ReadOrStat` probe of `<CARGO_MANIFEST_DIR>/.git`.
        if has_git_component(&joined) || has_git_component(&resolved_path) {
            let staged_ancestors_only = staged_symlinks.iter().all(|(sym, _)| {
                self.manifest_dir.lexical.starts_with(sym)
                    || self
                        .manifest_dir
                        .canonical
                        .as_deref()
                        .is_some_and(|c| c.starts_with(sym))
            });
            let allow_missing_manifest_dot_git = matches!(kind, AccessKind::ReadOrStat { .. })
                && !missing_intermediate
                && self.is_exact_manifest_dot_git(&lexical_abs)
                && self.is_exact_manifest_dot_git(&resolved_path)
                && staged_ancestors_only
                && matches!(
                    fs::symlink_metadata(&resolved_path),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound
                );
            if allow_missing_manifest_dot_git {
                return SyscallReply::Continue;
            }
            self.disqualify(DisqualificationReason::VcsOrNestedCargo(format!(
                "accessed .git path: {}",
                resolved_path.display()
            )));
            return SyscallReply::Continue;
        }

        // `/dev/tty` interception (strictly after Rule B & path resolution, before Rule C).
        if resolved_path == Path::new("/dev/tty")
            && !missing_intermediate
            && staged_symlinks.is_empty()
        {
            match tty_ctx {
                TtyPathContext::OpenReadOnly if matches!(kind, AccessKind::ReadOrStat { .. }) => {
                    if self.is_rustc_process(tgid) {
                        return SyscallReply::Continue;
                    }
                    return SyscallReply::ReplyErrno(libc::ENXIO);
                }
                TtyPathContext::OpenWriteOrCreate => {
                    return SyscallReply::ReplyErrno(libc::ENXIO);
                }
                TtyPathContext::MetadataProbe if matches!(kind, AccessKind::ReadOrStat { .. }) => {
                    return SyscallReply::Continue;
                }
                TtyPathContext::Other
                | TtyPathContext::OpenReadOnly
                | TtyPathContext::MetadataProbe => {}
            }
        }

        // Rule C: Mutations.
        if matches!(kind, AccessKind::Mutation { .. }) {
            if self.is_allowed_single_mutation(&resolved_path, tgid, tid) {
                self.invalidate_scratch_fds_for_path(&resolved_path);
                return SyscallReply::Continue;
            }
            self.disqualify(DisqualificationReason::SideEffectOutsideOutDir(format!(
                "mutation outside allowed roots: {}",
                resolved_path.display()
            )));
            return SyscallReply::Continue;
        }

        let outer_matches = if allow_outer_path_probe
            && matches!(
                kind,
                AccessKind::Exec | AccessKind::ReadOrStat { follow_symlinks: true }
            )
            && !self.modified_path_tgids.contains(&tgid)
        {
            self.match_outer_path_indices(&lexical_abs)
        } else {
            None
        };
        let outer_matches_is_none = outer_matches.is_none();

        if outer_matches_is_none
            && resolved_path != Path::new("/etc/ld.so.preload")
            && resolved_path != Path::new("/etc/malloc.conf")
            && self.is_in_unconditional_exempt_root(&resolved_path)
        {
            let is_rustc = self.is_rustc_process(tgid);
            self.maybe_cache_immutable_read(
                raw_path,
                &lexical_abs,
                &resolved_path,
                kind,
                restricted_openat2_resolve,
                is_rustc,
                all_components_immutable,
            );
            return SyscallReply::Continue;
        }

        // Query final metadata at `resolved_path`.
        let meta_opt = if missing_intermediate {
            None
        } else if follow_symlinks {
            fs::metadata(&resolved_path).ok()
        } else {
            fs::symlink_metadata(&resolved_path).ok()
        };

        // Rule E: `/etc/ld.so.preload` & `/etc/malloc.conf`.
        if resolved_path == Path::new("/etc/ld.so.preload") {
            if meta_opt.is_some() {
                self.disqualify(DisqualificationReason::LdSoPreloadExists);
            }
            return SyscallReply::Continue;
        }
        if resolved_path == Path::new("/etc/malloc.conf") && meta_opt.is_none() {
            return SyscallReply::Continue;
        }

        let is_rustc = self.is_rustc_process(tgid);

        // Rule F: Exempted roots & empirical Linux ld.so/rustc exemptions.
        if self.is_exempt_by_rule_f(
            tgid,
            tid,
            &resolved_path,
            kind,
            meta_opt.as_ref(),
            is_rustc,
        ) {
            if self.is_disqualified() {
                return SyscallReply::Continue;
            }
            if meta_opt.is_none()
                && let Some((name, indices)) = outer_matches
            {
                self.record_outer_path_probe(tgid, &name, &indices, PathProbeOutcome::ExemptMissing);
            }
            if outer_matches_is_none {
                self.maybe_cache_immutable_read(
                    raw_path,
                    &lexical_abs,
                    &resolved_path,
                    kind,
                    restricted_openat2_resolve,
                    is_rustc,
                    all_components_immutable,
                );
            }
            return SyscallReply::Continue;
        }
        if self.is_disqualified() {
            return SyscallReply::Continue;
        }

        // Rule G: External special files.
        if let Some(ref meta) = meta_opt {
            let ft = meta.file_type();
            if ft.is_fifo() || ft.is_socket() || ft.is_char_device() || ft.is_block_device() {
                self.disqualify(DisqualificationReason::ExternalSpecialFile(format!(
                    "accessed external special file: {}",
                    resolved_path.display()
                )));
                return SyscallReply::Continue;
            }
        }

        // Rule H: External observation, bounds & staged symlink commit.
        if !self.allow_tier2 {
            self.disqualify(DisqualificationReason::ExternalDependencyInTier1Only(
                resolved_path.display().to_string(),
            ));
            return SyscallReply::Continue;
        }

        let mut committed_obs = Vec::with_capacity(staged_symlinks.len() + 1);
        for (sym_abs, target) in staged_symlinks {
            committed_obs.push(RawExternalObs::SymlinkTarget {
                spec: self.to_path_spec(&sym_abs),
                target,
            });
        }

        let mut is_found_exec = false;
        let mut is_missing_probe = false;

        let main_obs = match kind {
            AccessKind::DirListing => match meta_opt {
                Some(ref meta) if meta.is_dir() => RawExternalObs::DirListing {
                    spec: self.to_path_spec(&resolved_path),
                    local_path: resolved_path.clone(),
                },
                Some(_) => RawExternalObs::FileExists {
                    spec: self.to_path_spec(&resolved_path),
                    local_path: resolved_path.clone(),
                },
                None => RawExternalObs::PathMissing {
                    spec: self.to_path_spec(&resolved_path),
                    follow_symlinks: true,
                },
            },
            AccessKind::ReadOrStat { .. } | AccessKind::Exec => match meta_opt {
                None => {
                    is_missing_probe = true;
                    RawExternalObs::PathMissing {
                        spec: self.to_path_spec(&resolved_path),
                        follow_symlinks,
                    }
                }
                Some(ref meta) if meta.file_type().is_symlink() => {
                    match fs::read_link(&resolved_path) {
                        Ok(target) => RawExternalObs::SymlinkTarget {
                            spec: self.to_path_spec(&resolved_path),
                            target,
                        },
                        Err(_) => RawExternalObs::PathMissing {
                            spec: self.to_path_spec(&resolved_path),
                            follow_symlinks,
                        },
                    }
                }
                Some(ref meta) if meta.is_dir() => RawExternalObs::DirExists {
                    spec: self.to_path_spec(&resolved_path),
                },
                Some(ref meta) => {
                    if meta.is_file() && (meta.permissions().mode() & 0o111) != 0 {
                        is_found_exec = true;
                    }
                    RawExternalObs::FileExists {
                        spec: self.to_path_spec(&resolved_path),
                        local_path: resolved_path.clone(),
                    }
                }
            },
            AccessKind::Mutation { .. } => unreachable!(),
        };
        committed_obs.push(main_obs);

        for obs in &committed_obs {
            self.insert_external_obs(obs.clone());
            if self.is_disqualified() {
                return SyscallReply::Continue;
            }
        }

        if let Some((name, indices)) = outer_matches {
            if is_missing_probe {
                self.record_outer_path_probe(
                    tgid,
                    &name,
                    &indices,
                    PathProbeOutcome::Missing { obs: committed_obs },
                );
            } else if is_found_exec {
                self.record_outer_path_probe(
                    tgid,
                    &name,
                    &indices,
                    PathProbeOutcome::FoundExec {
                        lexical_path: lexical_abs,
                        obs: committed_obs,
                    },
                );
            } else {
                for obs in committed_obs {
                    self.direct_external_obs.insert(obs);
                }
                self.record_outer_path_probe(
                    tgid,
                    &name,
                    &indices,
                    PathProbeOutcome::NonCollapsible,
                );
            }
        } else {
            for obs in committed_obs {
                self.direct_external_obs.insert(obs);
            }
            self.maybe_cache_immutable_read(
                raw_path,
                &lexical_abs,
                &resolved_path,
                kind,
                restricted_openat2_resolve,
                is_rustc,
                all_components_immutable,
            );
        }

        SyscallReply::Continue
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn observe_dual_path_mutation(
        &mut self,
        tgid: u32,
        tid: u32,
        old_base: &Path,
        old_raw: &Path,
        old_follow_symlinks: bool,
        new_base: &Path,
        new_raw: &Path,
        is_rename: bool,
    ) {
        if self.is_disqualified() {
            return;
        }
        self.notifications_handled.fetch_add(1, Ordering::Relaxed);
        if self.pending_failed_git_tgids.contains(&tgid) {
            self.disqualify(DisqualificationReason::VcsOrNestedCargo(format!(
                "pending git probe performed dual-path mutation: {} -> {}",
                old_raw.display(),
                new_raw.display()
            )));
            self.immutable_meta_cache.clear();
            return;
        }
        self.observe_dual_path_mutation_inner(
            tgid,
            tid,
            old_base,
            old_raw,
            old_follow_symlinks,
            new_base,
            new_raw,
            is_rename,
        );
        if self.is_disqualified() {
            self.immutable_meta_cache.clear();
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn observe_dual_path_mutation_inner(
        &mut self,
        tgid: u32,
        tid: u32,
        old_base: &Path,
        old_raw: &Path,
        old_follow_symlinks: bool,
        new_base: &Path,
        new_raw: &Path,
        is_rename: bool,
    ) {
        if old_raw.as_os_str().is_empty() || new_raw.as_os_str().is_empty() {
            return;
        }

        let old_joined = join_raw(old_base, old_raw);
        let new_joined = join_raw(new_base, new_raw);
        if has_git_component(&old_joined) || has_git_component(&new_joined) {
            self.disqualify(DisqualificationReason::VcsOrNestedCargo(format!(
                "dual-path mutation on .git path: {} -> {}",
                old_joined.display(),
                new_joined.display()
            )));
            return;
        }

        let old_resolved =
            match self.resolve_path_components(tgid, tid, &old_joined, old_follow_symlinks) {
                ResolveOutcome::Resolved { path, .. } => path,
                ResolveOutcome::NonFilesystemPseudo
                | ResolveOutcome::ProcLinkReadError(_)
                | ResolveOutcome::SymlinkLoop => {
                    self.disqualify(DisqualificationReason::SideEffectOutsideOutDir(format!(
                        "dual-path mutation failed resolution on old path: {}",
                        old_joined.display()
                    )));
                    return;
                }
            };
        let new_resolved = match self.resolve_path_components(tgid, tid, &new_joined, false) {
            ResolveOutcome::Resolved { path, .. } => path,
            ResolveOutcome::NonFilesystemPseudo
            | ResolveOutcome::ProcLinkReadError(_)
            | ResolveOutcome::SymlinkLoop => {
                self.disqualify(DisqualificationReason::SideEffectOutsideOutDir(format!(
                    "dual-path mutation failed resolution on new path: {}",
                    new_joined.display()
                )));
                return;
            }
        };

        if has_git_component(&old_resolved) || has_git_component(&new_resolved) {
            self.disqualify(DisqualificationReason::VcsOrNestedCargo(format!(
                "dual-path mutation on .git path: {} -> {}",
                old_resolved.display(),
                new_resolved.display()
            )));
            return;
        }

        let allowed = (self.is_in_scratch_roots(&old_resolved)
            && self.is_in_scratch_roots(&new_resolved))
            || (self.is_in_shardc_rw_dirs(&old_resolved)
                && self.is_in_shardc_rw_dirs(&new_resolved))
            || (is_rename
                && self
                    .shardc_staging_dir
                    .as_ref()
                    .is_some_and(|s| s.contains(&old_resolved))
                && self.is_in_scratch_roots(&new_resolved));

        if !allowed {
            self.disqualify(DisqualificationReason::SideEffectOutsideOutDir(format!(
                "dual-path mutation outside allowed roots: {} -> {}",
                old_resolved.display(),
                new_resolved.display()
            )));
            return;
        }
        if self.out_dir_symlink_free
            && (self.out_dir.contains(&old_resolved) != self.out_dir.contains(&new_resolved))
        {
            self.out_dir_symlink_free = false;
        }
        if self.private_tmp_dir_symlink_free
            && (self.private_tmp_dir.contains(&old_resolved)
                != self.private_tmp_dir.contains(&new_resolved))
        {
            self.private_tmp_dir_symlink_free = false;
        }
        self.invalidate_scratch_fds_for_path(&old_resolved);
        self.invalidate_scratch_fds_for_path(&new_resolved);
    }

    pub(crate) fn observe_exec(
        &mut self,
        tgid: u32,
        tid: u32,
        base_dir: &Path,
        raw_path: &Path,
        tracee_cwd: Option<&Path>,
        child_path_env: Option<&str>,
    ) {
        if self.is_disqualified() {
            return;
        }
        self.notifications_handled.fetch_add(1, Ordering::Relaxed);
        if self.pending_failed_git_tgids.contains(&tgid) {
            self.disqualify(DisqualificationReason::VcsOrNestedCargo(
                "pending git probe executed nested binary".to_string(),
            ));
            return;
        }

        let path_modified = match child_path_env {
            Some(p) => p != self.raw_outer_path_joined,
            None => !self.outer_path_entries_empty,
        };
        if path_modified {
            self.modified_path_tgids.insert(tgid);
        }

        if raw_path.as_os_str().is_empty() {
            return;
        }

        if is_forbidden_tool_name(raw_path)
            && !(self.allow_failed_git_probe && is_git_tool_name(raw_path))
        {
            self.disqualify(DisqualificationReason::VcsOrNestedCargo(format!(
                "forbidden tool exec: {}",
                raw_path.display()
            )));
            return;
        }

        let joined = join_raw(base_dir, raw_path);
        let initial_shebang: Option<PathBuf> =
            match self.resolve_path_components(tgid, tid, &joined, true) {
                ResolveOutcome::Resolved {
                    path,
                    missing_intermediate,
                    ..
                } => {
                    if is_forbidden_tool_name(raw_path) || is_forbidden_tool_name(&path) {
                        let allowed_git_probe = self.allow_failed_git_probe
                            && is_git_tool_name(&path)
                            && tracee_cwd
                                .is_some_and(|c| self.manifest_dir.contains(&lexical_clean(c)))
                            && self.manifest_ancestors_contain_no_dot_git();
                        if !allowed_git_probe {
                            self.disqualify(DisqualificationReason::VcsOrNestedCargo(format!(
                                "forbidden tool exec (resolved): {}",
                                path.display()
                            )));
                            return;
                        }
                        if missing_intermediate
                            || matches!(
                                fs::symlink_metadata(&path),
                                Err(e) if e.kind() == std::io::ErrorKind::NotFound
                            )
                        {
                            return;
                        }
                        let info = self.lookup_exec_info(&path);
                        if info.is_regular_file && info.is_executable && info.shebang.is_none() {
                            self.pending_failed_git_tgids.insert(tgid);
                            return;
                        }
                        self.disqualify(DisqualificationReason::VcsOrNestedCargo(format!(
                            "forbidden git probe executable: {}",
                            path.display()
                        )));
                        return;
                    }
                    if !missing_intermediate {
                        let info = self.lookup_exec_info(&path);
                        if info.is_regular_file {
                            if info.is_executable {
                                let is_rustc = self.is_under_rustc_sysroot(&path);
                                self.note_process_is_rustc(tgid, is_rustc);
                            }
                            info.shebang
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                }
                ResolveOutcome::NonFilesystemPseudo
                | ResolveOutcome::ProcLinkReadError(_)
                | ResolveOutcome::SymlinkLoop => {
                    if is_forbidden_tool_name(raw_path) {
                        self.disqualify(DisqualificationReason::VcsOrNestedCargo(format!(
                            "forbidden tool exec (unresolvable): {}",
                            raw_path.display()
                        )));
                        return;
                    }
                    None
                }
            };

        let _ = self.observe_path_op_inner(
            tgid,
            tid,
            base_dir,
            raw_path,
            AccessKind::Exec,
            TtyPathContext::Other,
            false,
            true,
        );
        if self.is_disqualified() {
            return;
        }

        let mut next_shebang: Option<PathBuf> = initial_shebang;

        for _ in 0..MAX_BINFMT_SCRIPT_RECURSION {
            let Some(interp_raw) = next_shebang.take() else {
                break;
            };
            if is_forbidden_tool_name(&interp_raw) {
                self.disqualify(DisqualificationReason::VcsOrNestedCargo(format!(
                    "forbidden shebang interpreter: {}",
                    interp_raw.display()
                )));
                return;
            }
            let interp_base = if interp_raw.is_absolute() {
                Path::new("/")
            } else if let Some(cwd) = tracee_cwd {
                cwd
            } else {
                self.disqualify(DisqualificationReason::TraceeMemoryReadFailed(format!(
                    "missing tracee cwd for relative shebang interpreter {}",
                    interp_raw.display()
                )));
                return;
            };
            let interp_joined = join_raw(interp_base, &interp_raw);
            let next_interp_shebang: Option<PathBuf> =
                match self.resolve_path_components(tgid, tid, &interp_joined, true) {
                    ResolveOutcome::Resolved {
                        path,
                        missing_intermediate,
                        ..
                    } => {
                        if is_forbidden_tool_name(&path) {
                            self.disqualify(DisqualificationReason::VcsOrNestedCargo(format!(
                                "forbidden shebang interpreter (resolved): {}",
                                path.display()
                            )));
                            return;
                        }
                        if !missing_intermediate {
                            let interp_info = self.lookup_exec_info(&path);
                            if interp_info.is_regular_file {
                                interp_info.shebang
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    }
                    _ => None,
                };
            let _ = self.observe_path_op_inner(
                tgid,
                tid,
                interp_base,
                &interp_raw,
                AccessKind::Exec,
                TtyPathContext::Other,
                false,
                false,
            );
            if self.is_disqualified() {
                return;
            }
            next_shebang = next_interp_shebang;
        }
    }

    pub(crate) fn observe_socket_op(
        &mut self,
        tgid: u32,
        tid: u32,
        op_name: &'static str,
        is_bind: bool,
        base_dir: &Path,
        endpoint: SocketEndpoint,
    ) {
        if self.is_disqualified() {
            return;
        }
        self.notifications_handled.fetch_add(1, Ordering::Relaxed);
        if self.pending_failed_git_tgids.contains(&tgid) {
            self.disqualify(DisqualificationReason::VcsOrNestedCargo(format!(
                "pending git probe performed socket op: {op_name}"
            )));
            if is_bind {
                self.immutable_meta_cache.clear();
            }
            return;
        }
        self.observe_socket_op_inner(tgid, tid, op_name, is_bind, base_dir, endpoint);
        if is_bind && self.is_disqualified() {
            self.immutable_meta_cache.clear();
        }
    }

    fn observe_socket_op_inner(
        &mut self,
        tgid: u32,
        tid: u32,
        op_name: &'static str,
        is_bind: bool,
        base_dir: &Path,
        endpoint: SocketEndpoint,
    ) {
        match endpoint {
            SocketEndpoint::OtherDomain(d) => {
                self.disqualify(DisqualificationReason::NetworkAccess(format!(
                    "{op_name} used non-AF_UNIX domain {d}"
                )));
            }
            SocketEndpoint::AbstractUnix(_) => {
                self.disqualify(DisqualificationReason::ExternalSocketAccess(format!(
                    "{op_name} targeted abstract Unix socket"
                )));
            }
            SocketEndpoint::UnnamedUnix => {}
            SocketEndpoint::UnixPath(p) => {
                if p.as_os_str().is_empty() {
                    self.disqualify(DisqualificationReason::ExternalSocketAccess(format!(
                        "{op_name} targeted empty Unix socket path"
                    )));
                    return;
                }
                let joined = join_raw(base_dir, &p);
                if has_git_component(&joined) {
                    self.disqualify(DisqualificationReason::VcsOrNestedCargo(format!(
                        "{op_name} socket path contains .git: {}",
                        joined.display()
                    )));
                    return;
                }
                let resolved = match self.resolve_path_components(tgid, tid, &joined, !is_bind) {
                    ResolveOutcome::Resolved { path, .. } => path,
                    _ => {
                        self.disqualify(DisqualificationReason::ExternalSocketAccess(format!(
                            "{op_name} Unix socket failed path resolution: {}",
                            joined.display()
                        )));
                        return;
                    }
                };
                if has_git_component(&resolved) {
                    self.disqualify(DisqualificationReason::VcsOrNestedCargo(format!(
                        "{op_name} socket path contains .git: {}",
                        resolved.display()
                    )));
                    return;
                }
                let allowed = if is_bind {
                    self.is_in_scratch_roots(&resolved)
                } else {
                    self.is_in_scratch_roots(&resolved)
                        || self
                            .daemon_socket_path
                            .as_ref()
                            .is_some_and(|sock| sock.matches_exact(&resolved))
                };
                if !allowed {
                    self.disqualify(DisqualificationReason::ExternalSocketAccess(format!(
                        "{op_name} Unix socket outside allowed scope: {}",
                        resolved.display()
                    )));
                } else if is_bind {
                    self.invalidate_scratch_fds_for_path(&resolved);
                }
            }
        }
    }

    pub(crate) fn finish(mut self, exit_code: i32) -> (ObservedOutcome, ObserverStats) {
        if let Some(reason) = self.disqualified.take() {
            let stats = self.build_stats();
            return (ObservedOutcome::Disqualified(reason), stats);
        }
        if exit_code != 0 {
            let stats = self.build_stats();
            return (
                ObservedOutcome::Disqualified(DisqualificationReason::NonZeroExit(exit_code)),
                stats,
            );
        }
        if !self.pending_failed_git_tgids.is_empty() {
            let stats = self.build_stats();
            return (
                ObservedOutcome::Disqualified(DisqualificationReason::VcsOrNestedCargo(
                    "pending git probe did not exit non-zero".to_string(),
                )),
                stats,
            );
        }

        // Collapse outer-`$PATH` probes per `(tgid, name)` while retaining any observations
        // also belonging to `direct_external_obs` OR any uncollapsed `(tgid, name)` entries.
        let mut retained_obs = self.direct_external_obs.clone();
        let mut collapsed_obs_to_remove: HashSet<RawExternalObs> = HashSet::new();
        let mut collapsed_path_executables: Vec<RawExternalObs> = Vec::new();

        for ((_tgid, name), by_idx) in &self.path_probes {
            let mut prefix_obs: Vec<RawExternalObs> = Vec::new();
            let mut has_external_obs = false;
            let mut collapsed_at: Option<(usize, Option<PathBuf>)> = None;

            for idx in 0..self.abs_outer_path_prefix.len() {
                match by_idx.get(&idx) {
                    Some(PathProbeOutcome::ExemptMissing) => {}
                    Some(PathProbeOutcome::Missing { obs }) => {
                        has_external_obs = true;
                        prefix_obs.extend(obs.iter().cloned());
                    }
                    Some(PathProbeOutcome::FoundExec { lexical_path, obs }) => {
                        has_external_obs = true;
                        prefix_obs.extend(obs.iter().cloned());
                        collapsed_at = Some((idx, Some(lexical_path.clone())));
                        break;
                    }
                    Some(PathProbeOutcome::NonCollapsible) | None => {
                        break;
                    }
                }
                if idx + 1 == self.abs_outer_path_prefix.len()
                    && self.outer_path_all_absolute
                    && !self.abs_outer_path_prefix.is_empty()
                    && has_external_obs
                {
                    collapsed_at = Some((idx, None));
                }
            }

            if let Some((last_idx, resolved_path)) = collapsed_at
                && has_external_obs
            {
                collapsed_obs_to_remove.extend(prefix_obs);
                collapsed_path_executables.push(RawExternalObs::PathExecutable {
                    name: name.clone(),
                    resolved_path,
                });
                // Retain any observations in this map at indices beyond the collapsed prefix.
                for (&idx, outcome) in by_idx {
                    if idx > last_idx {
                        retain_probe_outcome(outcome, &mut retained_obs);
                    }
                }
            } else {
                for outcome in by_idx.values() {
                    retain_probe_outcome(outcome, &mut retained_obs);
                }
            }
        }

        for obs in collapsed_obs_to_remove {
            if !retained_obs.contains(&obs) {
                self.external_obs.remove(&obs);
            }
        }
        for path_exec in collapsed_path_executables {
            self.external_obs.insert(path_exec);
        }

        if !self.allow_tier2 && !self.external_obs.is_empty() {
            let first = self
                .external_obs
                .iter()
                .next()
                .map(|o| format!("{o:?}"))
                .unwrap_or_default();
            let stats = self.build_stats();
            return (
                ObservedOutcome::Disqualified(
                    DisqualificationReason::ExternalDependencyInTier1Only(first),
                ),
                stats,
            );
        }

        let tier = if self.external_obs.is_empty() {
            ObservedTier::Tier1Portable
        } else {
            ObservedTier::Tier2Observed
        };
        let stats = self.build_stats();
        (
            ObservedOutcome::Qualified {
                tier,
                external_deps: self.external_obs,
            },
            stats,
        )
    }

    fn build_stats(&self) -> ObserverStats {
        let mut stats = ObserverStats {
            notifications_handled: self.notifications_handled.load(Ordering::Relaxed),
            ..ObserverStats::default()
        };
        for obs in &self.external_obs {
            match obs {
                RawExternalObs::FileExists { .. } | RawExternalObs::DirExists { .. } => {
                    stats.existing_files_observed += 1;
                }
                RawExternalObs::PathMissing { .. } => {
                    stats.missing_paths_observed += 1;
                }
                RawExternalObs::DirListing { .. } => {
                    stats.dir_listings_observed += 1;
                }
                RawExternalObs::PathExecutable { .. } => {
                    stats.path_executables_observed += 1;
                }
                RawExternalObs::SymlinkTarget { .. } => {
                    stats.symlinks_observed += 1;
                }
            }
        }
        stats
    }

    fn insert_external_obs(&mut self, obs: RawExternalObs) {
        if !self.external_obs.insert(obs.clone()) {
            return;
        }
        match obs {
            RawExternalObs::FileExists { .. }
            | RawExternalObs::DirExists { .. }
            | RawExternalObs::SymlinkTarget { .. } => {
                self.live_existing_and_symlink_count += 1;
                if self.live_existing_and_symlink_count > MAX_EXTERNAL_EXISTING_FILES {
                    self.disqualify(DisqualificationReason::UnboundedExternalScan(format!(
                        "exceeded MAX_EXTERNAL_EXISTING_FILES ({MAX_EXTERNAL_EXISTING_FILES})"
                    )));
                }
            }
            RawExternalObs::PathMissing { .. } => {
                self.live_missing_count += 1;
                if self.live_missing_count > MAX_EXTERNAL_MISSING_PATHS {
                    self.disqualify(DisqualificationReason::UnboundedExternalScan(format!(
                        "exceeded MAX_EXTERNAL_MISSING_PATHS ({MAX_EXTERNAL_MISSING_PATHS})"
                    )));
                }
            }
            RawExternalObs::DirListing { .. } => {
                self.live_dir_listing_count += 1;
                if self.live_dir_listing_count > MAX_EXTERNAL_DIR_LISTINGS {
                    self.disqualify(DisqualificationReason::UnboundedExternalScan(format!(
                        "exceeded MAX_EXTERNAL_DIR_LISTINGS ({MAX_EXTERNAL_DIR_LISTINGS})"
                    )));
                }
            }
            RawExternalObs::PathExecutable { .. } => {}
        }
    }

    fn classify_missing_non_magic_fallback(
        &mut self,
        tgid: u32,
        lexical_abs: &Path,
        follow_symlinks: bool,
        kind: AccessKind,
        allow_outer_path_probe: bool,
    ) {
        if !self.allow_tier2 {
            self.disqualify(DisqualificationReason::ExternalDependencyInTier1Only(
                lexical_abs.display().to_string(),
            ));
            return;
        }
        let obs = RawExternalObs::PathMissing {
            spec: self.to_path_spec(lexical_abs),
            follow_symlinks,
        };
        self.insert_external_obs(obs.clone());
        if self.is_disqualified() {
            return;
        }
        if allow_outer_path_probe
            && matches!(
                kind,
                AccessKind::Exec | AccessKind::ReadOrStat { follow_symlinks: true }
            )
            && !self.modified_path_tgids.contains(&tgid)
            && let Some((name, indices)) = self.match_outer_path_indices(lexical_abs)
        {
            self.record_outer_path_probe(
                tgid,
                &name,
                &indices,
                PathProbeOutcome::Missing { obs: vec![obs] },
            );
            return;
        }
        self.direct_external_obs.insert(obs);
    }

    fn match_outer_path_indices(&self, lexical_abs: &Path) -> Option<(String, Vec<usize>)> {
        if self.abs_outer_path_prefix.is_empty() {
            return None;
        }
        let name_os = lexical_abs.file_name()?;
        let name = name_os.to_str()?;
        if name.is_empty() || name == "." || name == ".." || name.contains('/') {
            return None;
        }
        let indices: Vec<usize> = self
            .abs_outer_path_prefix
            .iter()
            .enumerate()
            .filter_map(|(i, prefix)| (prefix.join(name) == lexical_abs).then_some(i))
            .collect();
        if indices.is_empty() {
            None
        } else {
            Some((name.to_string(), indices))
        }
    }

    fn record_outer_path_probe(
        &mut self,
        tgid: u32,
        name: &str,
        indices: &[usize],
        outcome: PathProbeOutcome,
    ) {
        let entry = self
            .path_probes
            .entry((tgid, name.to_string()))
            .or_default();
        for &idx in indices {
            // Never overwrite a NonCollapsible marker at the same index.
            if matches!(entry.get(&idx), Some(PathProbeOutcome::NonCollapsible)) {
                continue;
            }
            entry.insert(idx, outcome.clone());
        }
    }

    fn is_in_scratch_roots(&self, path: &Path) -> bool {
        self.out_dir.contains(path) || self.private_tmp_dir.contains(path)
    }

    fn is_in_shardc_rw_dirs(&self, path: &Path) -> bool {
        self.shardc_rw_dirs.iter().any(|r| r.contains(path))
    }

    fn is_under_rustc_sysroot(&self, path: &Path) -> bool {
        self.rustc_sysroot
            .as_ref()
            .is_some_and(|sysroot| sysroot.strictly_contains(path))
    }

    fn is_exact_manifest_dot_git(&self, resolved_path: &Path) -> bool {
        resolved_path == self.manifest_dir.lexical.join(".git")
            || self
                .manifest_dir
                .canonical
                .as_ref()
                .is_some_and(|c| resolved_path == c.join(".git"))
    }

    fn manifest_ancestors_contain_no_dot_git(&self) -> bool {
        ancestors_contain_no_dot_git(&self.manifest_dir.lexical)
            && self
                .manifest_dir
                .canonical
                .as_deref()
                .is_none_or(ancestors_contain_no_dot_git)
    }

    fn is_allowed_single_mutation(&self, resolved_path: &Path, tgid: u32, tid: u32) -> bool {
        self.is_in_scratch_roots(resolved_path)
            || resolved_path == Path::new("/dev/null")
            || self.is_in_shardc_rw_dirs(resolved_path)
            || self
                .daemon_socket_path
                .as_ref()
                .is_some_and(|s| s.matches_exact(resolved_path))
            || is_allowed_proc_comm_mutation(resolved_path, tgid, tid)
    }

    #[allow(clippy::too_many_arguments)]
    fn is_exempt_by_rule_f(
        &self,
        tgid: u32,
        tid: u32,
        resolved_path: &Path,
        kind: AccessKind,
        meta_opt: Option<&fs::Metadata>,
        is_rustc: bool,
    ) -> bool {
        // 1. Inside exempted roots (all access kinds including DirListing).
        if self.is_in_unconditional_exempt_root(resolved_path) {
            return true;
        }

        if matches!(kind, AccessKind::ReadOrStat { .. } | AccessKind::DirListing)
            && is_exempt_proc_fd_dir(resolved_path, tgid, tid)
        {
            return true;
        }

        // Remaining Rule F exemptions apply strictly to ReadOrStat (never DirListing or Exec).
        if !matches!(kind, AccessKind::ReadOrStat { .. }) {
            return false;
        }

        // 2. Daemon socket / parent dir / strict path ancestors of exempted roots.
        if self
            .daemon_socket_path
            .as_ref()
            .is_some_and(|r| r.matches_exact(resolved_path))
            || self
                .daemon_socket_parent_dir
                .as_ref()
                .is_some_and(|r| r.matches_exact(resolved_path))
            || self.strict_exempt_ancestors.contains(resolved_path)
        {
            return true;
        }

        // 3. `ReadOrStat` on `cargo_host_target_lib_dirs` itself.
        if self
            .cargo_host_target_lib_dirs
            .iter()
            .any(|r| r.matches_exact(resolved_path))
        {
            return true;
        }

        let fname = resolved_path.file_name().and_then(|f| f.to_str());

        // 4. Inside `cargo_host_target_lib_dirs`: strictly ENOENT probes on `glibc-hwcaps*`/`tls*`
        //    first relative component or versioned runtime/rustc sysroot DSO names.
        if meta_opt.is_none()
            && self.cargo_host_target_lib_dirs.iter().any(|dir| {
                dir.strip_strict_prefix(resolved_path)
                    .is_some_and(is_hwcaps_or_tls_rel_path)
            })
        {
            return true;
        }
        if meta_opt.is_none()
            && self
                .cargo_host_target_lib_dirs
                .iter()
                .any(|dir| dir.strictly_contains(resolved_path))
            && fname.is_some_and(|f| {
                is_exempt_runtime_dso_name(f, is_rustc) || is_rustc_sysroot_dso_name(f)
            })
        {
            return true;
        }

        // 5. Standard system lib dirs.
        let in_std_lib_dir = STANDARD_SYSTEM_LIB_DIRS.iter().any(|dir| {
            resolved_path
                .strip_prefix(dir)
                .is_ok_and(|rel| !rel.as_os_str().is_empty())
        });
        if in_std_lib_dir {
            if meta_opt.is_none() {
                let is_hwcaps_or_tls = STANDARD_SYSTEM_LIB_DIRS.iter().any(|dir| {
                    resolved_path
                        .strip_prefix(dir)
                        .is_ok_and(|rel| !rel.as_os_str().is_empty() && is_hwcaps_or_tls_rel_path(rel))
                });
                if is_hwcaps_or_tls
                    || fname.is_some_and(|f| {
                        is_exempt_runtime_dso_name(f, is_rustc) || is_rustc_sysroot_dso_name(f)
                    })
                {
                    return true;
                }
            } else if fname.is_some_and(|f| is_exempt_runtime_dso_name(f, is_rustc)) {
                return true;
            }
        }

        // 6. Benign runtime/procfs/sysfs/dev files.
        if resolved_path == Path::new("/etc/ld.so.cache")
            || resolved_path == Path::new("/dev/null")
            || resolved_path == Path::new("/dev/urandom")
            || resolved_path == Path::new("/proc/cpuinfo")
            || resolved_path == Path::new("/proc/meminfo")
            || resolved_path == Path::new("/proc/stat")
            || resolved_path == Path::new("/proc/loadavg")
            || resolved_path == Path::new("/proc/uptime")
            || resolved_path == Path::new("/proc/sys/vm/overcommit_memory")
            || resolved_path == Path::new("/sys/kernel/mm/transparent_hugepage/enabled")
            || resolved_path == Path::new("/sys/devices/system/cpu")
            || resolved_path.starts_with("/sys/devices/system/cpu/")
            || is_exempt_cgroup_cpu_file(resolved_path)
            || is_exempt_proc_metadata(resolved_path, tgid, tid)
        {
            return true;
        }

        false
    }

    fn to_path_spec(&self, resolved_path: &Path) -> ObservedPathSpec {
        let mut best: Option<(usize, &str, &Path)> = None;
        for entry in &self.relocatable_dep_roots {
            for candidate_root in std::iter::once(entry.root.lexical.as_path())
                .chain(entry.root.canonical.as_deref())
            {
                if let Ok(rel) = resolved_path.strip_prefix(candidate_root) {
                    let root_len = candidate_root.as_os_str().as_bytes().len();
                    let replace = match best {
                        None => true,
                        Some((best_len, best_key, _)) => {
                            root_len > best_len
                                || (root_len == best_len && entry.env_key.as_str() < best_key)
                        }
                    };
                    if replace {
                        best = Some((root_len, entry.env_key.as_str(), rel));
                    }
                }
            }
        }
        if let Some((_, env_key, rel)) = best
            && let Some(rel_str) = rel.to_str()
        {
            return ObservedPathSpec::DepRoot {
                env_key: env_key.to_string(),
                rel_path: rel_str.to_string(),
            };
        }
        ObservedPathSpec::Absolute(resolved_path.to_path_buf())
    }
}

fn retain_probe_outcome(outcome: &PathProbeOutcome, retained: &mut HashSet<RawExternalObs>) {
    match outcome {
        PathProbeOutcome::Missing { obs } | PathProbeOutcome::FoundExec { obs, .. } => {
            for item in obs {
                retained.insert(item.clone());
            }
        }
        PathProbeOutcome::ExemptMissing | PathProbeOutcome::NonCollapsible => {}
    }
}

fn join_raw(base_dir: &Path, raw_path: &Path) -> PathBuf {
    if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else {
        base_dir.join(raw_path)
    }
}

fn lexical_clean(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    let mut rooted = false;
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => {
                out = PathBuf::from("/");
                rooted = true;
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if let Some(Component::Normal(_)) = out.components().next_back() {
                    out.pop();
                } else if !rooted {
                    out.push("..");
                }
            }
            Component::Normal(c) => out.push(c),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

fn canonicalize_best_effort(path: &Path) -> Option<PathBuf> {
    if let Ok(canon) = fs::canonicalize(path) {
        return Some(canon);
    }
    let cleaned = lexical_clean(path);
    let mut tail: Vec<OsString> = Vec::new();
    let mut cur = cleaned.as_path();
    while let Some(name) = cur.file_name() {
        tail.push(name.to_os_string());
        let parent = cur.parent()?;
        if let Ok(parent_canon) = fs::canonicalize(parent) {
            let mut out = parent_canon;
            for comp in tail.into_iter().rev() {
                out.push(comp);
            }
            return Some(out);
        }
        cur = parent;
    }
    None
}

fn has_git_component(path: &Path) -> bool {
    path.components()
        .any(|c| c == Component::Normal(OsStr::new(".git")))
}

fn is_forbidden_tool_name(path: &Path) -> bool {
    path.file_name()
        .and_then(|f| f.to_str())
        .is_some_and(|name| FORBIDDEN_VCS_OR_CARGO_TOOLS.contains(&name))
}

fn is_git_tool_name(path: &Path) -> bool {
    path.file_name().and_then(|s| s.to_str()) == Some("git")
}

fn ancestors_contain_no_dot_git(dir: &Path) -> bool {
    dir.ancestors().all(|a| {
        matches!(
            fs::symlink_metadata(a.join(".git")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound
        )
    })
}

fn is_hwcaps_or_tls_rel_path(rel: &Path) -> bool {
    rel.components().next().is_some_and(|c| match c {
        Component::Normal(name) => {
            let s = name.to_string_lossy();
            s.starts_with("glibc-hwcaps") || s.starts_with("tls")
        }
        _ => false,
    })
}

fn is_exempt_cgroup_cpu_file(path: &Path) -> bool {
    path.starts_with("/sys/fs/cgroup")
        && path != Path::new("/sys/fs/cgroup")
        && path.file_name().and_then(|f| f.to_str()).is_some_and(|f| {
            matches!(
                f,
                "cpu.max" | "cpu.cfs_quota_us" | "cpu.cfs_period_us" | "cgroup.controllers"
            )
        })
}

fn is_all_ascii_digits(s: &OsStr) -> bool {
    let bytes = s.as_bytes();
    !bytes.is_empty() && bytes.iter().all(|b| b.is_ascii_digit())
}

fn is_proc_magic_symlink_path(path: &Path) -> bool {
    let mut comps = path.components();
    if comps.next() != Some(Component::RootDir) {
        return false;
    }
    if comps.next() != Some(Component::Normal(OsStr::new("proc"))) {
        return false;
    }
    let Some(Component::Normal(pid)) = comps.next() else {
        return false;
    };
    if !is_all_ascii_digits(pid) {
        return false;
    }
    let Some(Component::Normal(first)) = comps.next() else {
        return false;
    };
    let check_sub = |sub: &OsStr, rest: &mut std::path::Components<'_>| -> bool {
        if sub == OsStr::new("cwd") || sub == OsStr::new("root") || sub == OsStr::new("exe") {
            return rest.next().is_none();
        }
        if sub == OsStr::new("fd") || sub == OsStr::new("map_files") {
            return matches!(rest.next(), Some(Component::Normal(_))) && rest.next().is_none();
        }
        false
    };
    if first == OsStr::new("task") {
        let Some(Component::Normal(tid)) = comps.next() else {
            return false;
        };
        if !is_all_ascii_digits(tid) {
            return false;
        }
        let Some(Component::Normal(sub)) = comps.next() else {
            return false;
        };
        check_sub(sub, &mut comps)
    } else {
        check_sub(first, &mut comps)
    }
}

fn is_allowed_proc_comm_mutation(path: &Path, tgid: u32, tid: u32) -> bool {
    let tgid_s = tgid.to_string();
    let tid_s = tid.to_string();
    let mut comps = path.components();
    if comps.next() != Some(Component::RootDir) {
        return false;
    }
    if comps.next() != Some(Component::Normal(OsStr::new("proc"))) {
        return false;
    }
    let Some(Component::Normal(pid)) = comps.next() else {
        return false;
    };
    let Some(Component::Normal(next)) = comps.next() else {
        return false;
    };
    if pid == OsStr::new(&tgid_s) && next == OsStr::new("task") {
        let Some(Component::Normal(task_tid)) = comps.next() else {
            return false;
        };
        if !is_all_ascii_digits(task_tid) {
            return false;
        }
        return comps.next() == Some(Component::Normal(OsStr::new("comm")))
            && comps.next().is_none();
    }
    (pid == OsStr::new(&tgid_s) || pid == OsStr::new(&tid_s))
        && next == OsStr::new("comm")
        && comps.next().is_none()
}

fn proc_thread_leaf(path: &Path, tgid: u32, tid: u32) -> Option<&OsStr> {
    let tgid_s = tgid.to_string();
    let tid_s = tid.to_string();
    let mut comps = path.components();
    if comps.next() != Some(Component::RootDir) {
        return None;
    }
    if comps.next() != Some(Component::Normal(OsStr::new("proc"))) {
        return None;
    }
    let Some(Component::Normal(pid)) = comps.next() else {
        return None;
    };
    let Some(Component::Normal(next)) = comps.next() else {
        return None;
    };
    if pid == OsStr::new(&tgid_s) && next == OsStr::new("task") {
        let Some(Component::Normal(task_tid)) = comps.next() else {
            return None;
        };
        if !is_all_ascii_digits(task_tid) {
            return None;
        }
        let Some(Component::Normal(leaf)) = comps.next() else {
            return None;
        };
        return comps.next().is_none().then_some(leaf);
    }
    ((pid == OsStr::new(&tgid_s) || pid == OsStr::new(&tid_s)) && comps.next().is_none())
        .then_some(next)
}

/// Returns `true` iff `path` is the exact `/proc/<tgid>/fd`, `/proc/<tid>/fd`,
/// or `/proc/<tgid>/task/<task_tid>/fd` directory (no trailing `/<N>` component).
/// Safe to exempt for both `ReadOrStat` and `DirListing` because `comps.next().is_none()`
/// guarantees `/proc/<pid>/fd/<N>` magic symlinks never match and continue to resolve
/// via `is_proc_magic_symlink_path` to their real target path.
fn is_exempt_proc_fd_dir(path: &Path, tgid: u32, tid: u32) -> bool {
    proc_thread_leaf(path, tgid, tid) == Some(OsStr::new("fd"))
}

fn is_exempt_proc_metadata(path: &Path, tgid: u32, tid: u32) -> bool {
    proc_thread_leaf(path, tgid, tid).is_some_and(|leaf| {
        matches!(
            leaf.to_str(),
            Some(
                "stat"
                    | "statm"
                    | "status"
                    | "maps"
                    | "smaps"
                    | "auxv"
                    | "cmdline"
                    | "environ"
                    | "limits"
                    | "mountinfo"
                    | "cgroup"
                    | "comm"
                    | "fd"
            )
        )
    })
}

fn openat2_o_path(
    dirfd: RawFd,
    path: &Path,
    extra_flags: libc::c_int,
    resolve: u64,
) -> Result<OwnedFd, i32> {
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return Err(libc::EINVAL);
    };
    let how = OpenHow {
        flags: (libc::O_PATH | libc::O_CLOEXEC | extra_flags) as u64,
        _mode: 0,
        resolve,
    };
    loop {
        // SAFETY: `c_path` is NUL-terminated and `how` is valid for `size_of::<OpenHow>()`.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                dirfd,
                c_path.as_ptr(),
                (&raw const how).cast::<libc::c_void>(),
                std::mem::size_of::<OpenHow>(),
            )
        };
        if rc >= 0 {
            // SAFETY: kernel returned a newly opened O_CLOEXEC fd.
            return Ok(unsafe { OwnedFd::from_raw_fd(rc as RawFd) });
        }
        let err = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO);
        if err == libc::EINTR {
            continue;
        }
        return Err(err);
    }
}

fn fstatat_is_enoent_nofollow(dirfd: RawFd, name: &OsStr) -> bool {
    let Ok(c_name) = CString::new(name.as_bytes()) else {
        return false;
    };
    // SAFETY: libc::stat is a C POD struct where all-zero bytes are valid.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `c_name` is NUL-terminated and `st` is valid stack storage.
    let rc = unsafe { libc::fstatat(dirfd, c_name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
    if rc == 0 {
        return false;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT)
}

/// Returns `true` iff `path` is readable as a directory and contains zero symlinks
/// and zero subdirectories (flat regular files / FIFOs such as `.shardc-jobserver.fifo`
/// are allowed because they cannot be traversed as symlinks or contain nested symlinks).
fn is_dir_shallow_symlink_free(path: &Path) -> bool {
    let Ok(entries) = fs::read_dir(path) else {
        return false;
    };
    for entry_res in entries {
        let Ok(entry) = entry_res else {
            return false;
        };
        let Ok(ft) = entry.file_type() else {
            return false;
        };
        if ft.is_symlink() || ft.is_dir() {
            return false;
        }
    }
    true
}

/// Returns `true` iff `a` and `b` overlap in either direction across both their
/// lexical and canonical paths (e.g., `out_dir` nested inside `manifest_dir` or
/// `manifest_dir` nested inside `out_dir`).
fn roots_overlap(a: &RootPair, b: &RootPair) -> bool {
    a.contains(&b.lexical)
        || b.contains(&a.lexical)
        || b.canonical.as_deref().is_some_and(|c| a.contains(c))
        || a.canonical.as_deref().is_some_and(|c| b.contains(c))
}

/// Iterative bounded walk of `root` returning `true` iff every visited entry
/// (up to `max_entries` total across all subdirectories) is readable, is NOT a
/// symlink, and is NOT named `.git`. Returns `false` if any I/O error occurs,
/// any symlink or `.git` entry is found, or the entry count exceeds `max_entries`.
fn is_tree_symlink_and_git_free(root: &Path, max_entries: usize) -> bool {
    let mut stack = vec![root.to_path_buf()];
    let mut visited = 0usize;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            return false;
        };
        for entry_res in entries {
            let Ok(entry) = entry_res else {
                return false;
            };
            visited += 1;
            if visited > max_entries {
                return false;
            }
            if entry.file_name() == OsStr::new(".git") {
                return false;
            }
            let Ok(ft) = entry.file_type() else {
                return false;
            };
            if ft.is_symlink() {
                return false;
            }
            if ft.is_dir() {
                stack.push(entry.path());
            }
        }
    }
    true
}

/// Returns `true` iff `root` is an absolute non-root path (`root != "/"`) that does not
/// overlap any entry in `abs_outer_path_prefix` (in either prefix direction) and cannot
/// contain or equal `/dev/tty`, `/etc/ld.so.preload`, or `/etc/malloc.conf`.
fn is_fast_root_safe(root: &Path, abs_outer_path_prefix: &[PathBuf]) -> bool {
    if !root.is_absolute() || root == Path::new("/") || has_git_component(root) {
        return false;
    }
    if abs_outer_path_prefix
        .iter()
        .any(|p| root.starts_with(p) || p.starts_with(root))
    {
        return false;
    }
    for special in [
        Path::new("/dev/tty"),
        Path::new("/etc/ld.so.preload"),
        Path::new("/etc/malloc.conf"),
    ] {
        if special.starts_with(root) || root.starts_with(special) {
            return false;
        }
    }
    true
}

/// Zero-allocation byte-slice check: returns `true` iff `join(base_dir, raw_path)` is
/// guaranteed to have no `..` or `.git` components and to lie strictly beneath `root`
/// (with at least one real path component below `root`). Returns `false` conservatively
/// on any `..`, `.git`, empty `raw_path`, non-strict match (`root/.`), or non-prefix.
fn path_is_strictly_beneath_clean(root: &Path, base_dir: &Path, raw_path: &Path) -> bool {
    let mut root_bytes = root.as_os_str().as_bytes();
    while root_bytes.len() > 1 && root_bytes.ends_with(b"/") {
        root_bytes = &root_bytes[..root_bytes.len() - 1];
    }
    if !root_bytes.starts_with(b"/") || root_bytes == b"/" {
        return false;
    }
    let raw_bytes = raw_path.as_os_str().as_bytes();
    if raw_bytes.is_empty() {
        return false;
    }
    let has_dotdot_or_git =
        |b: &[u8]| b.split(|&c| c == b'/').any(|seg| seg == b".." || seg == b".git");
    let has_real_component =
        |b: &[u8]| b.split(|&c| c == b'/').any(|seg| !seg.is_empty() && seg != b".");
    if has_dotdot_or_git(raw_bytes) {
        return false;
    }
    if raw_bytes[0] == b'/' {
        raw_bytes.starts_with(root_bytes)
            && raw_bytes.get(root_bytes.len()) == Some(&b'/')
            && has_real_component(&raw_bytes[root_bytes.len() + 1..])
    } else {
        let mut base_bytes = base_dir.as_os_str().as_bytes();
        if has_dotdot_or_git(base_bytes) {
            return false;
        }
        while base_bytes.len() > 1 && base_bytes.ends_with(b"/") {
            base_bytes = &base_bytes[..base_bytes.len() - 1];
        }
        if base_bytes == root_bytes {
            has_real_component(raw_bytes)
        } else if base_bytes.starts_with(root_bytes)
            && base_bytes.get(root_bytes.len()) == Some(&b'/')
        {
            has_real_component(&base_bytes[root_bytes.len() + 1..]) || has_real_component(raw_bytes)
        } else {
            false
        }
    }
}

/// Returns `true` iff the Linux kernel proves that `rel` stays strictly beneath `root_fd`
/// with zero symlinks on every traversed component (either existing or missing leaf whose
/// parent exists with zero symlinks and whose leaf returns `ENOENT` on `fstatat(AT_SYMLINK_NOFOLLOW)`).
fn verify_rel_beneath_no_symlinks(root_fd: RawFd, rel: &Path) -> bool {
    if rel.as_os_str().is_empty() || rel.is_absolute() {
        return false;
    }
    let resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS;
    match openat2_o_path(root_fd, rel, 0, resolve) {
        Ok(_fd) => true,
        Err(libc::ENOENT) => {
            let Some(leaf) = rel.file_name() else {
                return false;
            };
            match rel.parent() {
                Some(parent) if !parent.as_os_str().is_empty() => {
                    match openat2_o_path(root_fd, parent, libc::O_DIRECTORY, resolve) {
                        Ok(parent_fd) => fstatat_is_enoent_nofollow(parent_fd.as_raw_fd(), leaf),
                        Err(_) => false,
                    }
                }
                _ => fstatat_is_enoent_nofollow(root_fd, leaf),
            }
        }
        Err(_) => false,
    }
}

fn path_has_parent_dir(path: &Path) -> bool {
    path.components().any(|c| matches!(c, Component::ParentDir))
}

fn push_path_components_front(path: &Path, pending: &mut VecDeque<PendingComp>) {
    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() {
        return;
    }
    let mut items = Vec::new();
    if bytes.starts_with(b"/") {
        items.push(PendingComp::Root);
    }
    for seg in bytes.split(|&b| b == b'/') {
        match seg {
            b"" => {}
            b"." => items.push(PendingComp::Cur),
            b".." => items.push(PendingComp::Parent),
            _ => items.push(PendingComp::Normal(OsStr::from_bytes(seg).to_os_string())),
        }
    }
    // Preserve trailing `/` (e.g. `<out_dir>/link/`): Linux path_resolution(7)
    // always dereferences the preceding symlink even on AT_SYMLINK_NOFOLLOW / lstat.
    if bytes.len() > 1 && bytes.ends_with(b"/") {
        items.push(PendingComp::Cur);
    }
    for item in items.into_iter().rev() {
        pending.push_front(item);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::os::unix::io::AsRawFd;

    fn base_test_config(root: &Path) -> ObserverConfig {
        ObserverConfig {
            manifest_dir: root.join("manifest"),
            out_dir: root.join("out"),
            private_tmp_parent: root.join("tmp_parent"),
            real_binary_path: root.join("bin/build-script-build.shardc-real"),
            rustc_sysroot: Some(root.join("sysroot")),
            cargo_host_target_lib_dirs: vec![root.join("target/debug/deps")],
            relocatable_dep_roots: Vec::new(),
            shardc_readonly_paths: vec![root.join("config/shardc.toml")],
            shardc_rw_dirs: vec![root.join("data"), root.join("cache")],
            shardc_staging_dir: Some(root.join("data/client/staging")),
            daemon_socket_path: Some(root.join("runtime/daemon.sock")),
            daemon_socket_parent_dir: Some(root.join("runtime")),
            outer_path_entries: Vec::new(),
            allow_tier2: true,
            allow_failed_git_probe: false,
            private_jobserver_tokens: None,
        }
    }

    #[test]
    fn shebang_parser_handles_whitespace_args_and_non_scripts() {
        assert_eq!(
            parse_shebang_interpreter(b"#!/bin/sh\necho hi\n"),
            Some(PathBuf::from("/bin/sh"))
        );
        assert_eq!(
            parse_shebang_interpreter(b"#!   /usr/bin/env -S python3 -u\nprint(1)\n"),
            Some(PathBuf::from("/usr/bin/env"))
        );
        assert_eq!(
            parse_shebang_interpreter(b"#!\t/usr/bin/python3\r\n"),
            Some(PathBuf::from("/usr/bin/python3"))
        );
        assert_eq!(
            parse_shebang_interpreter(b"#!/bin/bash"),
            Some(PathBuf::from("/bin/bash"))
        );
        assert_eq!(parse_shebang_interpreter(b"#!   \n/bin/sh\n"), None);
        assert_eq!(parse_shebang_interpreter(b"\x7fELF\x02\x01"), None);
        assert_eq!(parse_shebang_interpreter(b""), None);
    }

    #[test]
    fn dso_name_matcher_allows_versioned_and_fedora_and_rejects_unversioned_dev_symlinks() {
        assert!(is_exempt_runtime_dso_name("libc.so.6", false));
        assert!(is_exempt_runtime_dso_name("libc-2.31.so", false));
        assert!(is_exempt_runtime_dso_name("libm.so.6", false));
        assert!(is_exempt_runtime_dso_name("libm-2.31.so", false));
        assert!(is_exempt_runtime_dso_name("ld-linux-x86-64.so.2", false));
        assert!(is_exempt_runtime_dso_name("ld-linux-aarch64.so.1", false));
        assert!(is_exempt_runtime_dso_name("ld-2.31.so", false));
        assert!(is_exempt_runtime_dso_name("libgcc_s.so.1", false));
        assert!(is_exempt_runtime_dso_name(
            "libgcc_s-16-20261029.so.1",
            false
        ));
        assert!(is_exempt_runtime_dso_name("libpthread.so.0", false));
        assert!(is_exempt_runtime_dso_name("libdl.so.2", false));
        assert!(is_exempt_runtime_dso_name("librt.so.1", false));

        // libz.so.1* strictly scoped to `$RUSTC` processes.
        assert!(!is_exempt_runtime_dso_name("libz.so.1", false));
        assert!(!is_exempt_runtime_dso_name("libz.so.1.3.1.zlib-ng", false));
        assert!(is_exempt_runtime_dso_name("libz.so.1", true));
        assert!(is_exempt_runtime_dso_name("libz.so.1.3.1.zlib-ng", true));

        // Reject unversioned linker dev symlinks even for rustc.
        assert!(!is_exempt_runtime_dso_name("libz.so", true));
        assert!(!is_exempt_runtime_dso_name("libc.so", true));
        assert!(!is_exempt_runtime_dso_name("libm.so", true));
        assert!(!is_exempt_runtime_dso_name("libssl.so.3", true));

        // Sysroot DSO matcher.
        assert!(is_rustc_sysroot_dso_name("librustc_driver-abc123.so"));
        assert!(is_rustc_sysroot_dso_name("libLLVM-19-rust-1.82.0.so"));
        assert!(is_rustc_sysroot_dso_name("libLLVM.so.23.1-rust-1.101.0"));
        assert!(!is_rustc_sysroot_dso_name("libLLVM.so"));
    }

    #[test]
    fn classify_proc_fd_target_handles_pseudo_and_deleted_paths() {
        assert_eq!(
            classify_proc_fd_target(Path::new("pipe:[1]")),
            FdTargetKind::NonFilesystemPseudo
        );
        assert_eq!(
            classify_proc_fd_target(Path::new("socket:[2]")),
            FdTargetKind::NonFilesystemPseudo
        );
        assert_eq!(
            classify_proc_fd_target(Path::new("anon_inode:[eventfd]")),
            FdTargetKind::NonFilesystemPseudo
        );
        assert_eq!(
            classify_proc_fd_target(Path::new("/memfd:foo (deleted)")),
            FdTargetKind::NonFilesystemPseudo
        );
        assert_eq!(
            classify_proc_fd_target(Path::new("/etc/foo (deleted)")),
            FdTargetKind::FilesystemPath(PathBuf::from("/etc/foo"))
        );
        assert_eq!(
            classify_proc_fd_target(Path::new("/tmp/plain")),
            FdTargetKind::FilesystemPath(PathBuf::from("/tmp/plain"))
        );
    }

    #[test]
    fn usr_merge_and_root_ancestor_symlinks_stay_tier1() {
        let td = tempfile::tempdir().unwrap();
        let real_root = td.path().join("real");
        fs::create_dir_all(real_root.join("manifest/src")).unwrap();
        fs::create_dir_all(real_root.join("out")).unwrap();
        fs::create_dir_all(real_root.join("private_tmp")).unwrap();
        fs::create_dir_all(real_root.join("sysroot/bin")).unwrap();
        fs::create_dir_all(real_root.join("target/debug/deps")).unwrap();
        fs::write(real_root.join("manifest/src/lib.rs"), b"pub fn f() {}").unwrap();

        let sym_root = td.path().join("sym");
        symlink(&real_root, &sym_root).unwrap();

        let cfg = base_test_config(&sym_root);
        let mut state = ObserverState::new(&cfg, sym_root.join("private_tmp"));
        assert!(state.private_tmp_dir_canonical().is_some());

        // `lstat` on symlinked ancestor of exempted root stays exempt.
        state.observe_path_op(
            100,
            100,
            Path::new("/"),
            &sym_root,
            AccessKind::ReadOrStat {
                follow_symlinks: false,
            },
            false,
            false,
        );
        // Reading manifest file through symlinked root stays exempt (staged symlink discarded).
        state.observe_path_op(
            100,
            100,
            &sym_root.join("manifest"),
            Path::new("src/lib.rs"),
            AccessKind::ReadOrStat {
                follow_symlinks: true,
            },
            false,
            false,
        );
        // `DirListing` on manifest_dir stays exempt.
        state.observe_path_op(
            100,
            100,
            &sym_root.join("manifest"),
            Path::new("src"),
            AccessKind::DirListing,
            false,
            false,
        );
        // Direct `/sys/fs/cgroup/cpu.max` and nested `glibc-hwcaps/x86-64-v3/` ENOENT probes stay exempt.
        state.observe_path_op(
            100,
            100,
            Path::new("/"),
            Path::new("/sys/fs/cgroup/cpu.max"),
            AccessKind::ReadOrStat {
                follow_symlinks: true,
            },
            false,
            false,
        );
        state.observe_path_op(
            100,
            100,
            Path::new("/"),
            &sym_root.join("target/debug/deps/glibc-hwcaps/x86-64-v3"),
            AccessKind::ReadOrStat {
                follow_symlinks: true,
            },
            false,
            false,
        );
        state.observe_path_op(
            100,
            100,
            Path::new("/"),
            Path::new("/usr/lib/x86_64-linux-gnu/glibc-hwcaps/x86-64-v3/libc.so.6"),
            AccessKind::ReadOrStat {
                follow_symlinks: true,
            },
            false,
            false,
        );
        // `..` on a nonexistent path inside out_dir never pops out to external `/etc/passwd`.
        state.observe_path_op(
            100,
            100,
            &sym_root.join("out"),
            Path::new("nonexistent/../../../../../etc/passwd"),
            AccessKind::ReadOrStat {
                follow_symlinks: true,
            },
            false,
            false,
        );

        let (outcome, _stats) = state.finish(0);
        match outcome {
            ObservedOutcome::Qualified {
                tier,
                external_deps,
            } => {
                assert_eq!(tier, ObservedTier::Tier1Portable);
                assert!(external_deps.is_empty(), "unexpected deps: {external_deps:?}");
            }
            other => panic!("expected Tier1Portable, got {other:?}"),
        }
    }

    #[test]
    fn proc_self_fd_magic_symlink_does_not_escape() {
        let td = tempfile::tempdir().unwrap();
        let cfg = base_test_config(td.path());
        fs::create_dir_all(&cfg.out_dir).unwrap();
        let private_tmp = td.path().join("priv");
        fs::create_dir_all(&private_tmp).unwrap();

        let ext_file = td.path().join("external_secret.txt");
        fs::write(&ext_file, b"secret").unwrap();
        let opened = fs::File::open(&ext_file).unwrap();
        let self_pid = std::process::id();
        let fd_path = PathBuf::from(format!("/proc/self/fd/{}", opened.as_raw_fd()));

        // Write through `/proc/self/fd/<N>` to an external file must disqualify!
        let mut state = ObserverState::new(&cfg, private_tmp.clone());
        state.observe_path_op(
            self_pid,
            self_pid,
            Path::new("/"),
            &fd_path,
            AccessKind::Mutation {
                follow_symlinks: true,
            },
            false,
            false,
        );
        let (outcome, _) = state.finish(0);
        assert!(matches!(
            outcome,
            ObservedOutcome::Disqualified(DisqualificationReason::SideEffectOutsideOutDir(_))
        ));

        // Write through an in-OUT_DIR symlink pointing outside OUT_DIR must also disqualify!
        let escape_link = cfg.out_dir.join("escape");
        symlink(&ext_file, &escape_link).unwrap();
        let mut state2 = ObserverState::new(&cfg, private_tmp);
        state2.observe_path_op(
            self_pid,
            self_pid,
            &cfg.out_dir,
            Path::new("escape"),
            AccessKind::Mutation {
                follow_symlinks: true,
            },
            false,
            false,
        );
        let (outcome2, _) = state2.finish(0);
        assert!(matches!(
            outcome2,
            ObservedOutcome::Disqualified(DisqualificationReason::SideEffectOutsideOutDir(_))
        ));
    }

    #[test]
    fn external_file_dir_missing_dep_root_and_empty_rel_path() {
        let td = tempfile::tempdir().unwrap();
        let mut cfg = base_test_config(td.path());
        let dep_inc = td.path().join("dep_foo/include");
        fs::create_dir_all(&dep_inc).unwrap();
        fs::write(dep_inc.join("foo.h"), b"// header").unwrap();
        let ext_dir = td.path().join("ext_dir");
        fs::create_dir_all(&ext_dir).unwrap();
        let ext_file = ext_dir.join("bar.txt");
        fs::write(&ext_file, b"bar").unwrap();
        fs::create_dir_all(cfg.out_dir.clone()).unwrap();
        let priv_tmp = td.path().join("priv");
        fs::create_dir_all(&priv_tmp).unwrap();

        cfg.relocatable_dep_roots = vec![("DEP_FOO_INCLUDE".to_string(), dep_inc.clone())];

        let mut state = ObserverState::new(&cfg, priv_tmp);
        // DepRoot itself (`rel_path == ""`).
        state.observe_path_op(
            1,
            1,
            Path::new("/"),
            &dep_inc,
            AccessKind::ReadOrStat {
                follow_symlinks: true,
            },
            false,
            false,
        );
        // File inside DepRoot (`rel_path == "foo.h"`).
        state.observe_path_op(
            1,
            1,
            &dep_inc,
            Path::new("foo.h"),
            AccessKind::ReadOrStat {
                follow_symlinks: true,
            },
            false,
            false,
        );
        // External file & dir.
        state.observe_path_op(
            1,
            1,
            Path::new("/"),
            &ext_file,
            AccessKind::ReadOrStat {
                follow_symlinks: true,
            },
            false,
            false,
        );
        state.observe_path_op(
            1,
            1,
            Path::new("/"),
            &ext_dir,
            AccessKind::ReadOrStat {
                follow_symlinks: true,
            },
            false,
            false,
        );
        // Missing paths with both `follow_symlinks: true` and `false`.
        state.observe_path_op(
            1,
            1,
            &dep_inc,
            Path::new("missing_follow.h"),
            AccessKind::ReadOrStat {
                follow_symlinks: true,
            },
            false,
            false,
        );
        state.observe_path_op(
            1,
            1,
            &dep_inc,
            Path::new("missing_nofollow.h"),
            AccessKind::ReadOrStat {
                follow_symlinks: false,
            },
            false,
            false,
        );
        // `daemon_socket_path` ReadOrStat exemption.
        let sock_path = cfg.daemon_socket_path.clone().unwrap();
        state.observe_path_op(
            1,
            1,
            Path::new("/"),
            &sock_path,
            AccessKind::ReadOrStat {
                follow_symlinks: true,
            },
            false,
            false,
        );

        let (outcome, _) = state.finish(0);
        let ObservedOutcome::Qualified {
            tier,
            external_deps,
        } = outcome
        else {
            panic!("expected Qualified, got {outcome:?}");
        };
        assert_eq!(tier, ObservedTier::Tier2Observed);
        assert!(external_deps.contains(&RawExternalObs::DirExists {
            spec: ObservedPathSpec::DepRoot {
                env_key: "DEP_FOO_INCLUDE".to_string(),
                rel_path: String::new(),
            },
        }));
        assert!(external_deps.contains(&RawExternalObs::FileExists {
            spec: ObservedPathSpec::DepRoot {
                env_key: "DEP_FOO_INCLUDE".to_string(),
                rel_path: "foo.h".to_string(),
            },
            local_path: fs::canonicalize(dep_inc.join("foo.h")).unwrap(),
        }));
        assert!(external_deps.contains(&RawExternalObs::PathMissing {
            spec: ObservedPathSpec::DepRoot {
                env_key: "DEP_FOO_INCLUDE".to_string(),
                rel_path: "missing_follow.h".to_string(),
            },
            follow_symlinks: true,
        }));
        assert!(external_deps.contains(&RawExternalObs::PathMissing {
            spec: ObservedPathSpec::DepRoot {
                env_key: "DEP_FOO_INCLUDE".to_string(),
                rel_path: "missing_nofollow.h".to_string(),
            },
            follow_symlinks: false,
        }));
        assert!(external_deps.contains(&RawExternalObs::DirExists {
            spec: ObservedPathSpec::Absolute(fs::canonicalize(&ext_dir).unwrap()),
        }));
        assert!(external_deps.contains(&RawExternalObs::FileExists {
            spec: ObservedPathSpec::Absolute(fs::canonicalize(&ext_file).unwrap()),
            local_path: fs::canonicalize(&ext_file).unwrap(),
        }));
        assert!(!external_deps.iter().any(|o| format!("{o:?}").contains("daemon.sock")));
    }

    #[test]
    fn outer_path_prefix_collapses_positive_and_negative_symlinked_tool_while_direct_stays_concrete()
    {
        let td = tempfile::tempdir().unwrap();
        let mut cfg = base_test_config(td.path());
        fs::create_dir_all(cfg.rustc_sysroot.as_ref().unwrap().join("bin")).unwrap();
        let p1 = td.path().join("path1");
        let p2_real = td.path().join("path2_real");
        let p2_link = td.path().join("path2_link");
        fs::create_dir_all(&p1).unwrap();
        fs::create_dir_all(&p2_real).unwrap();
        symlink(&p2_real, &p2_link).unwrap();

        let tool_real = p2_real.join("mytool-1.0");
        fs::write(&tool_real, b"#!/bin/true\n").unwrap();
        fs::set_permissions(&tool_real, fs::Permissions::from_mode(0o755)).unwrap();
        symlink(&tool_real, p2_real.join("mytool")).unwrap();

        let non_exec = p2_real.join("non_exec");
        fs::write(&non_exec, b"data").unwrap();
        fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o644)).unwrap();

        let direct_other = td.path().join("other/direct_file");
        fs::create_dir_all(direct_other.parent().unwrap()).unwrap();
        fs::write(&direct_other, b"x").unwrap();

        // Trailing slash on `p2_link` exercises Precision Note #3.
        let p2_with_slash = PathBuf::from(format!("{}/", p2_link.display()));
        cfg.outer_path_entries = vec![
            cfg.rustc_sysroot.as_ref().unwrap().join("bin"),
            p1.clone(),
            p2_with_slash.clone(),
        ];
        let joined_outer_path = format!(
            "{}:{}:{}",
            cfg.outer_path_entries[0].display(),
            p1.display(),
            p2_with_slash.display()
        );

        let priv_tmp = td.path().join("priv");
        fs::create_dir_all(&priv_tmp).unwrap();
        let mut state = ObserverState::new(&cfg, priv_tmp);

        // 1. Positive `$PATH` walk in tgid=10 (index 0 exempt missing, index 1 missing, index 2 FoundExec).
        state.observe_exec(10, 10, Path::new("/"), &cfg.outer_path_entries[0].join("mytool"), Some(Path::new("/")), Some(&joined_outer_path));
        state.observe_exec(10, 10, Path::new("/"), &p1.join("mytool"), Some(Path::new("/")), Some(&joined_outer_path));
        state.observe_exec(10, 10, Path::new("/"), &p2_link.join("mytool"), Some(Path::new("/")), Some(&joined_outer_path));

        // 2. Negative `$PATH` walk in tgid=10 for `absent_tool`.
        for dir in &cfg.outer_path_entries {
            state.observe_path_op(
                10,
                10,
                Path::new("/"),
                &dir.join("absent_tool"),
                AccessKind::ReadOrStat { follow_symlinks: true },
                false,
                false,
            );
        }

        // 3. Non-executable file in `p2_link` does NOT collapse.
        for dir in &cfg.outer_path_entries {
            state.observe_path_op(
                10,
                10,
                Path::new("/"),
                &dir.join("non_exec"),
                AccessKind::ReadOrStat { follow_symlinks: true },
                false,
                false,
            );
        }

        // 4. Direct non-prefix probe stays concrete FileExists.
        state.observe_path_op(
            10,
            10,
            Path::new("/"),
            &direct_other,
            AccessKind::ReadOrStat { follow_symlinks: true },
            false,
            false,
        );

        // 5. Partial `$PATH` probe by tgid=20 on `partial_only` vs full walk by tgid=21 (Precision Note #1).
        state.observe_path_op(
            20,
            20,
            Path::new("/"),
            &p1.join("shared_probe"),
            AccessKind::ReadOrStat { follow_symlinks: true },
            false,
            false,
        );
        state.observe_path_op(
            21,
            21,
            Path::new("/"),
            &cfg.outer_path_entries[0].join("shared_probe"),
            AccessKind::ReadOrStat { follow_symlinks: true },
            false,
            false,
        );
        state.observe_path_op(
            21,
            21,
            Path::new("/"),
            &p1.join("shared_probe"),
            AccessKind::ReadOrStat { follow_symlinks: true },
            false,
            false,
        );
        state.observe_path_op(
            21,
            21,
            Path::new("/"),
            &p2_link.join("shared_probe"),
            AccessKind::ReadOrStat { follow_symlinks: true },
            false,
            false,
        );

        // 6. Child-modified `$PATH` (tgid=30) stays concrete rather than collapsing.
        state.observe_exec(
            30,
            30,
            Path::new("/"),
            &p1.join("mod_tool"),
            Some(Path::new("/")),
            Some("/custom/bin"),
        );

        let (outcome, _) = state.finish(0);
        let ObservedOutcome::Qualified {
            tier,
            external_deps,
        } = outcome
        else {
            panic!("expected Qualified, got {outcome:?}");
        };
        assert_eq!(tier, ObservedTier::Tier2Observed);

        assert!(external_deps.contains(&RawExternalObs::PathExecutable {
            name: "mytool".to_string(),
            resolved_path: Some(p2_link.join("mytool")),
        }));
        // Collapsed `mytool` probes and symlinks should be removed.
        assert!(!external_deps.iter().any(|o| matches!(
            o,
            RawExternalObs::FileExists { local_path, .. } if local_path.ends_with("mytool-1.0")
        )));
        assert!(external_deps.contains(&RawExternalObs::PathExecutable {
            name: "absent_tool".to_string(),
            resolved_path: None,
        }));
        // Non-executable stays concrete FileExists (not PathExecutable).
        assert!(!external_deps.iter().any(|o| matches!(
            o,
            RawExternalObs::PathExecutable { name, .. } if name == "non_exec"
        )));
        assert!(external_deps.iter().any(|o| matches!(
            o,
            RawExternalObs::FileExists { local_path, .. } if local_path.ends_with("non_exec")
        )));
        // Direct probe stays concrete.
        assert!(external_deps.iter().any(|o| matches!(
            o,
            RawExternalObs::FileExists { local_path, .. } if local_path.ends_with("direct_file")
        )));
        // Cross-tgid partial probe retention: `p1/shared_probe` retained AND `PathExecutable("shared_probe")` added.
        assert!(external_deps.contains(&RawExternalObs::PathExecutable {
            name: "shared_probe".to_string(),
            resolved_path: None,
        }));
        assert!(external_deps.contains(&RawExternalObs::PathMissing {
            spec: ObservedPathSpec::Absolute(fs::canonicalize(&p1).unwrap().join("shared_probe")),
            follow_symlinks: true,
        }));
        // Modified `$PATH` probe stays concrete PathMissing.
        assert!(external_deps.contains(&RawExternalObs::PathMissing {
            spec: ObservedPathSpec::Absolute(fs::canonicalize(&p1).unwrap().join("mod_tool")),
            follow_symlinks: true,
        }));
    }

    #[test]
    fn rustc_tty_readonly_exempt_only_for_sysroot_rustc_and_resets_on_other_exec() {
        let td = tempfile::tempdir().unwrap();
        let cfg = base_test_config(td.path());
        let sysroot_rustc = cfg.rustc_sysroot.as_ref().unwrap().join("bin/rustc");
        fs::create_dir_all(sysroot_rustc.parent().unwrap()).unwrap();
        fs::write(&sysroot_rustc, b"\x7fELF").unwrap();
        fs::set_permissions(&sysroot_rustc, fs::Permissions::from_mode(0o755)).unwrap();

        let fake_rustc = td.path().join("fake/rustc");
        fs::create_dir_all(fake_rustc.parent().unwrap()).unwrap();
        fs::write(&fake_rustc, b"\x7fELF").unwrap();
        fs::set_permissions(&fake_rustc, fs::Permissions::from_mode(0o755)).unwrap();

        let non_exec_fake = td.path().join("fake/non_exec_rustc");
        fs::write(&non_exec_fake, b"\x7fELF").unwrap();

        let priv_tmp = td.path().join("priv");
        fs::create_dir_all(&priv_tmp).unwrap();

        // Sysroot rustc + O_RDONLY /dev/tty -> exempt!
        let mut state = ObserverState::new(&cfg, priv_tmp.clone());
        state.observe_exec(42, 42, Path::new("/"), &sysroot_rustc, Some(Path::new("/")), None);
        assert!(state.is_rustc_process(42));
        // ENOENT exec leaves `is_rustc_process` unchanged.
        state.observe_exec(42, 42, Path::new("/"), &td.path().join("no_such_bin"), Some(Path::new("/")), None);
        assert!(state.is_rustc_process(42));
        // Non-executable file (mode 0644, EACCES) leaves `is_rustc_process` unchanged.
        state.observe_exec(42, 42, Path::new("/"), &non_exec_fake, Some(Path::new("/")), None);
        assert!(state.is_rustc_process(42));

        let reply_rustc = state.observe_path_op(
            42,
            42,
            Path::new("/"),
            Path::new("/dev/tty"),
            AccessKind::ReadOrStat {
                follow_symlinks: true,
            },
            true,
            false,
        );
        assert_eq!(reply_rustc, SyscallReply::Continue);
        assert!(!state.is_disqualified());

        // Exec'ing a non-sysroot binary named `rustc` resets `is_rustc_process(42)` to false.
        state.observe_exec(42, 42, Path::new("/"), &fake_rustc, Some(Path::new("/")), None);
        assert!(!state.is_rustc_process(42));
        let reply_fake_rustc = state.observe_path_op(
            42,
            42,
            Path::new("/"),
            Path::new("/dev/tty"),
            AccessKind::ReadOrStat {
                follow_symlinks: true,
            },
            true,
            false,
        );
        assert_eq!(reply_fake_rustc, SyscallReply::ReplyErrno(libc::ENXIO));
        assert!(!state.is_disqualified());
        assert!(matches!(
            state.finish(0).0,
            ObservedOutcome::Qualified {
                tier: ObservedTier::Tier2Observed,
                ..
            }
        ));

        // Non-open mutation (`TtyPathContext::Other`, e.g., `chmod`/`unlink` on `/dev/tty`) -> disqualified!
        let mut state_wr = ObserverState::new(&cfg, priv_tmp.clone());
        state_wr.observe_exec(43, 43, Path::new("/"), &sysroot_rustc, Some(Path::new("/")), None);
        let reply_wr = state_wr.observe_path_op(
            43,
            43,
            Path::new("/"),
            Path::new("/dev/tty"),
            AccessKind::Mutation {
                follow_symlinks: true,
            },
            false,
            false,
        );
        assert_eq!(reply_wr, SyscallReply::Continue);
        assert!(matches!(
            state_wr.finish(0).0,
            ObservedOutcome::Disqualified(DisqualificationReason::SideEffectOutsideOutDir(_))
        ));

        // Fresh ObserverState sub-cases verifying Tier1Portable (empty external_deps):
        // 1. $RUSTC OpenReadOnly -> SyscallReply::Continue.
        let mut s_rustc_ro = ObserverState::new(&cfg, priv_tmp.clone());
        s_rustc_ro.note_process_is_rustc(100, true);
        assert_eq!(
            s_rustc_ro.observe_path_op_with_tty_ctx(
                100,
                100,
                Path::new("/"),
                Path::new("/dev/tty"),
                AccessKind::ReadOrStat {
                    follow_symlinks: true,
                },
                TtyPathContext::OpenReadOnly,
                false,
            ),
            SyscallReply::Continue
        );
        assert!(matches!(
            s_rustc_ro.finish(0).0,
            ObservedOutcome::Qualified {
                tier: ObservedTier::Tier1Portable,
                ref external_deps,
            } if external_deps.is_empty()
        ));

        // 2. Non-$RUSTC OpenReadOnly -> SyscallReply::ReplyErrno(libc::ENXIO).
        let mut s_non_rustc_ro = ObserverState::new(&cfg, priv_tmp.clone());
        assert_eq!(
            s_non_rustc_ro.observe_path_op_with_tty_ctx(
                101,
                101,
                Path::new("/"),
                Path::new("/dev/tty"),
                AccessKind::ReadOrStat {
                    follow_symlinks: true,
                },
                TtyPathContext::OpenReadOnly,
                false,
            ),
            SyscallReply::ReplyErrno(libc::ENXIO)
        );
        assert!(matches!(
            s_non_rustc_ro.finish(0).0,
            ObservedOutcome::Qualified {
                tier: ObservedTier::Tier1Portable,
                ref external_deps,
            } if external_deps.is_empty()
        ));

        // 3. Non-$RUSTC OpenWriteOrCreate and $RUSTC OpenWriteOrCreate -> SyscallReply::ReplyErrno(libc::ENXIO).
        let mut s_non_rustc_rw = ObserverState::new(&cfg, priv_tmp.clone());
        assert_eq!(
            s_non_rustc_rw.observe_path_op_with_tty_ctx(
                102,
                102,
                Path::new("/"),
                Path::new("/dev/tty"),
                AccessKind::Mutation {
                    follow_symlinks: true,
                },
                TtyPathContext::OpenWriteOrCreate,
                false,
            ),
            SyscallReply::ReplyErrno(libc::ENXIO)
        );
        assert!(matches!(
            s_non_rustc_rw.finish(0).0,
            ObservedOutcome::Qualified {
                tier: ObservedTier::Tier1Portable,
                ref external_deps,
            } if external_deps.is_empty()
        ));

        let mut s_rustc_rw = ObserverState::new(&cfg, priv_tmp.clone());
        s_rustc_rw.note_process_is_rustc(103, true);
        assert_eq!(
            s_rustc_rw.observe_path_op_with_tty_ctx(
                103,
                103,
                Path::new("/"),
                Path::new("/dev/tty"),
                AccessKind::Mutation {
                    follow_symlinks: true,
                },
                TtyPathContext::OpenWriteOrCreate,
                false,
            ),
            SyscallReply::ReplyErrno(libc::ENXIO)
        );
        assert!(matches!(
            s_rustc_rw.finish(0).0,
            ObservedOutcome::Qualified {
                tier: ObservedTier::Tier1Portable,
                ref external_deps,
            } if external_deps.is_empty()
        ));

        // 4. Non-$RUSTC MetadataProbe -> SyscallReply::Continue.
        let mut s_meta = ObserverState::new(&cfg, priv_tmp.clone());
        assert_eq!(
            s_meta.observe_path_op_with_tty_ctx(
                104,
                104,
                Path::new("/"),
                Path::new("/dev/tty"),
                AccessKind::ReadOrStat {
                    follow_symlinks: true,
                },
                TtyPathContext::MetadataProbe,
                false,
            ),
            SyscallReply::Continue
        );
        assert!(matches!(
            s_meta.finish(0).0,
            ObservedOutcome::Qualified {
                tier: ObservedTier::Tier1Portable,
                ref external_deps,
            } if external_deps.is_empty()
        ));

        // Fail-closed sub-cases on fresh ObserverState instances (`allow_tier2: true`):
        // 5. Non-open mutation (TtyPathContext::Other) -> SyscallReply::Continue + Disqualified(SideEffectOutsideOutDir).
        let mut s_other_mut = ObserverState::new(&cfg, priv_tmp.clone());
        assert_eq!(
            s_other_mut.observe_path_op_with_tty_ctx(
                105,
                105,
                Path::new("/"),
                Path::new("/dev/tty"),
                AccessKind::Mutation {
                    follow_symlinks: true,
                },
                TtyPathContext::Other,
                false,
            ),
            SyscallReply::Continue
        );
        assert!(matches!(
            s_other_mut.finish(0).0,
            ObservedOutcome::Disqualified(DisqualificationReason::SideEffectOutsideOutDir(_))
        ));

        // 6. External symlink `/ext/link -> /dev/tty` (`!staged_symlinks.is_empty()`):
        let ext_dir = td.path().join("ext_tty_sym");
        fs::create_dir_all(&ext_dir).unwrap();
        let ext_tty_link = ext_dir.join("link");
        symlink("/dev/tty", &ext_tty_link).unwrap();

        let mut s_sym_ro = ObserverState::new(&cfg, priv_tmp.clone());
        assert_eq!(
            s_sym_ro.observe_path_op_with_tty_ctx(
                106,
                106,
                Path::new("/"),
                &ext_tty_link,
                AccessKind::ReadOrStat {
                    follow_symlinks: true,
                },
                TtyPathContext::OpenReadOnly,
                false,
            ),
            SyscallReply::Continue
        );
        assert!(matches!(
            s_sym_ro.finish(0).0,
            ObservedOutcome::Disqualified(DisqualificationReason::ExternalSpecialFile(_))
        ));

        let mut s_sym_rw = ObserverState::new(&cfg, priv_tmp.clone());
        assert_eq!(
            s_sym_rw.observe_path_op_with_tty_ctx(
                107,
                107,
                Path::new("/"),
                &ext_tty_link,
                AccessKind::Mutation {
                    follow_symlinks: true,
                },
                TtyPathContext::OpenWriteOrCreate,
                false,
            ),
            SyscallReply::Continue
        );
        assert!(matches!(
            s_sym_rw.finish(0).0,
            ObservedOutcome::Disqualified(DisqualificationReason::SideEffectOutsideOutDir(_))
        ));

        // 7. `/dev/tty/` (`missing_intermediate == true`):
        let mut s_slash_rw = ObserverState::new(&cfg, priv_tmp.clone());
        assert_eq!(
            s_slash_rw.observe_path_op_with_tty_ctx(
                108,
                108,
                Path::new("/"),
                Path::new("/dev/tty/"),
                AccessKind::Mutation {
                    follow_symlinks: true,
                },
                TtyPathContext::OpenWriteOrCreate,
                false,
            ),
            SyscallReply::Continue
        );
        assert!(matches!(
            s_slash_rw.finish(0).0,
            ObservedOutcome::Disqualified(DisqualificationReason::SideEffectOutsideOutDir(_))
        ));

        let mut s_slash_ro = ObserverState::new(&cfg, priv_tmp.clone());
        assert_eq!(
            s_slash_ro.observe_path_op_with_tty_ctx(
                109,
                109,
                Path::new("/"),
                Path::new("/dev/tty/"),
                AccessKind::ReadOrStat {
                    follow_symlinks: true,
                },
                TtyPathContext::OpenReadOnly,
                false,
            ),
            SyscallReply::Continue
        );
        assert!(matches!(
            s_slash_ro.finish(0).0,
            ObservedOutcome::Qualified {
                tier: ObservedTier::Tier2Observed,
                ref external_deps,
            } if external_deps.contains(&RawExternalObs::PathMissing {
                spec: ObservedPathSpec::Absolute(PathBuf::from("/dev/tty")),
                follow_symlinks: true,
            })
        ));

        // 8. `openat2` with `RESOLVE_IN_ROOT` (`restricted_openat2_resolve = true`) on `/dev/tty`:
        let mut s_openat2_tty = ObserverState::new(&cfg, priv_tmp);
        assert_eq!(
            s_openat2_tty.observe_path_op_with_tty_ctx(
                110,
                110,
                Path::new("/"),
                Path::new("/dev/tty"),
                AccessKind::ReadOrStat {
                    follow_symlinks: true,
                },
                TtyPathContext::OpenReadOnly,
                true,
            ),
            SyscallReply::Continue
        );
        assert!(matches!(
            s_openat2_tty.finish(0).0,
            ObservedOutcome::Disqualified(DisqualificationReason::UnsupportedSandboxOrAsyncIo(_))
        ));
    }

    #[test]
    fn dual_mutation_allows_out_dir_and_shardc_staging_and_rejects_external_hardlink_and_symlink_follow()
     {
        let td = tempfile::tempdir().unwrap();
        let cfg = base_test_config(td.path());
        fs::create_dir_all(&cfg.out_dir).unwrap();
        fs::create_dir_all(cfg.shardc_staging_dir.as_ref().unwrap()).unwrap();
        fs::create_dir_all(&cfg.shardc_rw_dirs[0]).unwrap();
        fs::create_dir_all(&cfg.shardc_rw_dirs[1]).unwrap();
        let priv_tmp = td.path().join("priv");
        fs::create_dir_all(&priv_tmp).unwrap();

        let ext = td.path().join("ext.txt");
        fs::write(&ext, b"ext").unwrap();
        let out_sym_to_ext = cfg.out_dir.join("sym_to_ext");
        symlink(&ext, &out_sym_to_ext).unwrap();

        // Allowed: staging -> out_dir (rename), data -> cache (rename), out_dir -> out_dir.
        let mut ok_state = ObserverState::new(&cfg, priv_tmp.clone());
        ok_state.observe_dual_path_mutation(
            1,
            1,
            Path::new("/"),
            &cfg.shardc_staging_dir.as_ref().unwrap().join("tmp.o"),
            false,
            Path::new("/"),
            &cfg.out_dir.join("foo.o"),
            true,
        );
        ok_state.observe_dual_path_mutation(
            1,
            1,
            Path::new("/"),
            &cfg.shardc_rw_dirs[0].join("tmp.json"),
            false,
            Path::new("/"),
            &cfg.shardc_rw_dirs[1].join("cc_probe_cache.json"),
            true,
        );
        assert!(matches!(
            ok_state.finish(0).0,
            ObservedOutcome::Qualified {
                tier: ObservedTier::Tier1Portable,
                ..
            }
        ));

        // Rejected: link(external, out_dir).
        let mut bad1 = ObserverState::new(&cfg, priv_tmp.clone());
        bad1.observe_dual_path_mutation(
            1,
            1,
            Path::new("/"),
            &ext,
            false,
            &cfg.out_dir,
            Path::new("hardlink"),
            false,
        );
        assert!(matches!(
            bad1.finish(0).0,
            ObservedOutcome::Disqualified(DisqualificationReason::SideEffectOutsideOutDir(_))
        ));

        // Rejected: linkat(out_dir/sym_to_ext, out_dir/x, AT_SYMLINK_FOLLOW).
        let mut bad2 = ObserverState::new(&cfg, priv_tmp);
        bad2.observe_dual_path_mutation(
            1,
            1,
            &cfg.out_dir,
            Path::new("sym_to_ext"),
            true,
            &cfg.out_dir,
            Path::new("x"),
            false,
        );
        assert!(matches!(
            bad2.finish(0).0,
            ObservedOutcome::Disqualified(DisqualificationReason::SideEffectOutsideOutDir(_))
        ));
    }

    #[test]
    fn socket_openat2_git_and_bounds_disqualifications() {
        let td = tempfile::tempdir().unwrap();
        let cfg = base_test_config(td.path());
        fs::create_dir_all(&cfg.out_dir).unwrap();
        let priv_tmp = td.path().join("priv");
        fs::create_dir_all(&priv_tmp).unwrap();

        // AF_INET / AF_NETLINK -> NetworkAccess.
        let mut s_net = ObserverState::new(&cfg, priv_tmp.clone());
        s_net.observe_socket_op(1, 1, "socket", false, Path::new("/"), SocketEndpoint::OtherDomain(libc::AF_INET));
        assert!(matches!(
            s_net.finish(0).0,
            ObservedOutcome::Disqualified(DisqualificationReason::NetworkAccess(_))
        ));
        let mut s_nl = ObserverState::new(&cfg, priv_tmp.clone());
        s_nl.observe_socket_op(1, 1, "socket", false, Path::new("/"), SocketEndpoint::OtherDomain(libc::AF_NETLINK));
        assert!(matches!(
            s_nl.finish(0).0,
            ObservedOutcome::Disqualified(DisqualificationReason::NetworkAccess(_))
        ));

        // Abstract & external Unix sockets -> ExternalSocketAccess; daemon socket -> allowed.
        let mut s_abs = ObserverState::new(&cfg, priv_tmp.clone());
        s_abs.observe_socket_op(1, 1, "connect", false, Path::new("/"), SocketEndpoint::AbstractUnix(b"dbus".to_vec()));
        assert!(matches!(
            s_abs.finish(0).0,
            ObservedOutcome::Disqualified(DisqualificationReason::ExternalSocketAccess(_))
        ));
        let mut s_ext = ObserverState::new(&cfg, priv_tmp.clone());
        s_ext.observe_socket_op(1, 1, "connect", false, Path::new("/"), SocketEndpoint::UnixPath(PathBuf::from("/var/run/docker.sock")));
        assert!(matches!(
            s_ext.finish(0).0,
            ObservedOutcome::Disqualified(DisqualificationReason::ExternalSocketAccess(_))
        ));
        let mut s_daemon = ObserverState::new(&cfg, priv_tmp.clone());
        s_daemon.observe_socket_op(
            1,
            1,
            "connect",
            false,
            Path::new("/"),
            SocketEndpoint::UnixPath(cfg.daemon_socket_path.clone().unwrap()),
        );
        assert!(matches!(
            s_daemon.finish(0).0,
            ObservedOutcome::Qualified {
                tier: ObservedTier::Tier1Portable,
                ..
            }
        ));

        // `openat2` RESOLVE_BENEATH outside scratch -> UnsupportedSandboxOrAsyncIo.
        let mut s_openat2 = ObserverState::new(&cfg, priv_tmp.clone());
        s_openat2.observe_path_op(
            1,
            1,
            td.path(),
            Path::new("out/foo"),
            AccessKind::ReadOrStat {
                follow_symlinks: true,
            },
            false,
            true,
        );
        assert!(matches!(
            s_openat2.finish(0).0,
            ObservedOutcome::Disqualified(DisqualificationReason::UnsupportedSandboxOrAsyncIo(_))
        ));

        // `.git` path & `git` exec -> VcsOrNestedCargo.
        let mut s_dotgit = ObserverState::new(&cfg, priv_tmp.clone());
        s_dotgit.observe_path_op(
            1,
            1,
            &cfg.manifest_dir,
            Path::new(".git/HEAD"),
            AccessKind::ReadOrStat {
                follow_symlinks: true,
            },
            false,
            false,
        );
        assert!(matches!(
            s_dotgit.finish(0).0,
            ObservedOutcome::Disqualified(DisqualificationReason::VcsOrNestedCargo(_))
        ));
        let mut s_git = ObserverState::new(&cfg, priv_tmp.clone());
        s_git.observe_exec(1, 1, Path::new("/"), Path::new("/usr/bin/git"), Some(Path::new("/")), None);
        assert!(matches!(
            s_git.finish(0).0,
            ObservedOutcome::Disqualified(DisqualificationReason::VcsOrNestedCargo(_))
        ));

        // `DirExists` counts toward `MAX_EXTERNAL_EXISTING_FILES` (8,192).
        let mut s_bounds = ObserverState::new(&cfg, priv_tmp.clone());
        for i in 0..=MAX_EXTERNAL_EXISTING_FILES {
            let obs = RawExternalObs::DirExists {
                spec: ObservedPathSpec::Absolute(PathBuf::from(format!("/nonexistent_bound_dir/{i}"))),
            };
            s_bounds.insert_external_obs(obs);
        }
        assert!(matches!(
            s_bounds.finish(0).0,
            ObservedOutcome::Disqualified(DisqualificationReason::UnboundedExternalScan(_))
        ));

        // `#!` binfmt_script interpreter chain tracks external interpreter and rejects `#!.../git`.
        let interp = td.path().join("ext_interp");
        fs::write(&interp, b"\x7fELF").unwrap();
        let script = cfg.out_dir.join("run.sh");
        fs::write(&script, format!("#!{}\necho hi\n", interp.display())).unwrap();
        let mut s_shebang = ObserverState::new(&cfg, priv_tmp.clone());
        s_shebang.observe_exec(50, 50, Path::new("/"), &script, Some(Path::new("/")), None);
        let ObservedOutcome::Qualified {
            tier,
            external_deps,
        } = s_shebang.finish(0).0
        else {
            panic!("expected Tier2Observed for external shebang interpreter");
        };
        assert_eq!(tier, ObservedTier::Tier2Observed);
        assert!(external_deps.contains(&RawExternalObs::FileExists {
            spec: ObservedPathSpec::Absolute(fs::canonicalize(&interp).unwrap()),
            local_path: fs::canonicalize(&interp).unwrap(),
        }));

        let bad_script = cfg.out_dir.join("bad_git.sh");
        fs::write(&bad_script, b"#!/usr/bin/git\n").unwrap();
        let mut s_bad_shebang = ObserverState::new(&cfg, priv_tmp.clone());
        s_bad_shebang.observe_exec(51, 51, Path::new("/"), &bad_script, Some(Path::new("/")), None);
        assert!(matches!(
            s_bad_shebang.finish(0).0,
            ObservedOutcome::Disqualified(DisqualificationReason::VcsOrNestedCargo(_))
        ));

        // Relative `#!` interpreter must resolve against `tracee_cwd` (NOT `base_dir`).
        let rel_cwd = td.path().join("rel_cwd");
        fs::create_dir_all(&rel_cwd).unwrap();
        let rel_interp = rel_cwd.join("my_rel_interp");
        fs::write(&rel_interp, b"\x7fELF").unwrap();
        let rel_script = cfg.out_dir.join("rel_shebang.sh");
        fs::write(&rel_script, b"#!./my_rel_interp\necho hi\n").unwrap();
        let mut s_rel_shebang = ObserverState::new(&cfg, priv_tmp.clone());
        // Pass `base_dir = &cfg.out_dir` to ensure relative `#!` uses `tracee_cwd` (`rel_cwd`).
        s_rel_shebang.observe_exec(
            52,
            52,
            &cfg.out_dir,
            Path::new("rel_shebang.sh"),
            Some(&rel_cwd),
            None,
        );
        let ObservedOutcome::Qualified {
            tier: rel_tier,
            external_deps: rel_deps,
        } = s_rel_shebang.finish(0).0
        else {
            panic!("expected Tier2Observed for relative shebang interpreter");
        };
        assert_eq!(rel_tier, ObservedTier::Tier2Observed);
        assert!(rel_deps.contains(&RawExternalObs::FileExists {
            spec: ObservedPathSpec::Absolute(fs::canonicalize(&rel_interp).unwrap()),
            local_path: fs::canonicalize(&rel_interp).unwrap(),
        }));

        // Missing `tracee_cwd` with relative `#!` interpreter must fail closed.
        let mut s_rel_missing_cwd = ObserverState::new(&cfg, priv_tmp);
        s_rel_missing_cwd.observe_exec(53, 53, Path::new("/"), &rel_script, None, None);
        assert!(matches!(
            s_rel_missing_cwd.finish(0).0,
            ObservedOutcome::Disqualified(DisqualificationReason::TraceeMemoryReadFailed(_))
        ));
    }

    #[test]
    fn trailing_slash_and_dot_on_nofollow_symlinks_resolve_target() {
        let td = tempfile::tempdir().unwrap();
        let cfg = base_test_config(td.path());
        fs::create_dir_all(&cfg.out_dir).unwrap();
        let ext_dir = td.path().join("ext_target_dir");
        fs::create_dir_all(&ext_dir).unwrap();
        let canonical_ext_dir = fs::canonicalize(&ext_dir).unwrap();

        let link_in_out = cfg.out_dir.join("link");
        symlink(&ext_dir, &link_in_out).unwrap();

        let priv_tmp = td.path().join("priv");
        fs::create_dir_all(&priv_tmp).unwrap();

        // `utimensat(AT_FDCWD, "<out_dir>/link/", ..., AT_SYMLINK_NOFOLLOW)` must resolve `link`
        // and disqualify as `SideEffectOutsideOutDir`.
        let mut s_mut = ObserverState::new(&cfg, priv_tmp.clone());
        let trailing_slash = PathBuf::from(format!("{}/", link_in_out.display()));
        s_mut.observe_path_op(
            60,
            60,
            Path::new("/"),
            &trailing_slash,
            AccessKind::Mutation {
                follow_symlinks: false,
            },
            false,
            false,
        );
        assert!(matches!(
            s_mut.finish(0).0,
            ObservedOutcome::Disqualified(DisqualificationReason::SideEffectOutsideOutDir(_))
        ));

        // `lstat("<out_dir>/link/")` and `lstat("<out_dir>/link/.")` must resolve `link` and
        // record external `DirExists` (not exempt inside `out_dir`).
        for probe in [
            PathBuf::from(format!("{}/", link_in_out.display())),
            PathBuf::from(format!("{}/.", link_in_out.display())),
        ] {
            let mut s_lstat = ObserverState::new(&cfg, priv_tmp.clone());
            s_lstat.observe_path_op(
                61,
                61,
                Path::new("/"),
                &probe,
                AccessKind::ReadOrStat {
                    follow_symlinks: false,
                },
                true,
                false,
            );
            let ObservedOutcome::Qualified { tier, external_deps } = s_lstat.finish(0).0 else {
                panic!("expected Tier2Observed for lstat on {}, got disqualified", probe.display());
            };
            assert_eq!(tier, ObservedTier::Tier2Observed);
            assert!(
                external_deps.contains(&RawExternalObs::DirExists {
                    spec: ObservedPathSpec::Absolute(canonical_ext_dir.clone()),
                }),
                "expected external DirExists for {}, got {external_deps:?}",
                probe.display()
            );
        }
    }

    #[test]
    fn missing_manifest_dot_git_read_or_stat_allowed_and_edge_cases_disqualified() {
        let td = tempfile::tempdir().unwrap();
        let cfg = base_test_config(td.path());
        fs::create_dir_all(&cfg.manifest_dir).unwrap();
        let priv_tmp = td.path().join("priv");
        fs::create_dir_all(&priv_tmp).unwrap();

        // 1. ReadOrStat on missing `<manifest_dir>/.git` -> Qualified(Tier1Portable) with empty external_deps.
        for follow_symlinks in [true, false] {
            let mut s_missing = ObserverState::new(&cfg, priv_tmp.clone());
            assert_eq!(
                s_missing.observe_path_op_with_tty_ctx(
                    70,
                    70,
                    &cfg.manifest_dir,
                    Path::new(".git"),
                    AccessKind::ReadOrStat { follow_symlinks },
                    TtyPathContext::MetadataProbe,
                    false,
                ),
                SyscallReply::Continue
            );
            assert!(matches!(
                s_missing.finish(0).0,
                ObservedOutcome::Qualified {
                    tier: ObservedTier::Tier1Portable,
                    ref external_deps,
                } if external_deps.is_empty()
            ));
        }

        // 2. ReadOrStat on missing `<manifest_dir>/.git` when `manifest_dir` is under a symlinked ancestor.
        let real_parent = td.path().join("real_parent");
        let real_manifest = real_parent.join("manifest");
        fs::create_dir_all(&real_manifest).unwrap();
        let sym_parent = td.path().join("sym_parent");
        symlink(&real_parent, &sym_parent).unwrap();
        let mut sym_cfg = cfg.clone();
        sym_cfg.manifest_dir = sym_parent.join("manifest");
        let mut s_sym_ancestor = ObserverState::new(&sym_cfg, priv_tmp.clone());
        assert_eq!(
            s_sym_ancestor.observe_path_op_with_tty_ctx(
                71,
                71,
                &sym_cfg.manifest_dir,
                Path::new(".git"),
                AccessKind::ReadOrStat {
                    follow_symlinks: true,
                },
                TtyPathContext::MetadataProbe,
                false,
            ),
            SyscallReply::Continue
        );
        assert!(matches!(
            s_sym_ancestor.finish(0).0,
            ObservedOutcome::Qualified {
                tier: ObservedTier::Tier1Portable,
                ref external_deps,
            } if external_deps.is_empty()
        ));

        // 5. ReadOrStat on `<manifest_dir>/.git/../.git` -> Disqualified(VcsOrNestedCargo).
        let mut s_dotdot = ObserverState::new(&cfg, priv_tmp.clone());
        s_dotdot.observe_path_op_with_tty_ctx(
            72,
            72,
            &cfg.manifest_dir,
            Path::new(".git/../.git"),
            AccessKind::ReadOrStat {
                follow_symlinks: true,
            },
            TtyPathContext::MetadataProbe,
            false,
        );
        assert!(matches!(
            s_dotdot.finish(0).0,
            ObservedOutcome::Disqualified(DisqualificationReason::VcsOrNestedCargo(_))
        ));

        // 6. Missing `<manifest_dir>/.git/HEAD`, missing parent `../.git`, and `/proc/self/fd/999999/../../../../<manifest_dir>/.git`.
        let mut s_head = ObserverState::new(&cfg, priv_tmp.clone());
        s_head.observe_path_op_with_tty_ctx(
            73,
            73,
            &cfg.manifest_dir,
            Path::new(".git/HEAD"),
            AccessKind::ReadOrStat {
                follow_symlinks: true,
            },
            TtyPathContext::MetadataProbe,
            false,
        );
        assert!(matches!(
            s_head.finish(0).0,
            ObservedOutcome::Disqualified(DisqualificationReason::VcsOrNestedCargo(_))
        ));

        let mut s_parent_git = ObserverState::new(&cfg, priv_tmp.clone());
        s_parent_git.observe_path_op_with_tty_ctx(
            74,
            74,
            &cfg.manifest_dir,
            Path::new("../.git"),
            AccessKind::ReadOrStat {
                follow_symlinks: true,
            },
            TtyPathContext::MetadataProbe,
            false,
        );
        assert!(matches!(
            s_parent_git.finish(0).0,
            ObservedOutcome::Disqualified(DisqualificationReason::VcsOrNestedCargo(_))
        ));

        let canonical_manifest = fs::canonicalize(&cfg.manifest_dir).unwrap();
        let proc_bypass = PathBuf::from(format!(
            "/proc/self/fd/999999/../../../..{}/.git",
            canonical_manifest.display()
        ));
        let mut s_proc_bypass = ObserverState::new(&cfg, priv_tmp.clone());
        s_proc_bypass.observe_path_op_with_tty_ctx(
            75,
            75,
            Path::new("/"),
            &proc_bypass,
            AccessKind::ReadOrStat {
                follow_symlinks: true,
            },
            TtyPathContext::MetadataProbe,
            false,
        );
        assert!(matches!(
            s_proc_bypass.finish(0).0,
            ObservedOutcome::Disqualified(DisqualificationReason::VcsOrNestedCargo(_))
        ));

        // 7. Mutation / DirListing on missing `<manifest_dir>/.git` -> Disqualified(VcsOrNestedCargo).
        for (idx, kind) in [
            AccessKind::Mutation {
                follow_symlinks: true,
            },
            AccessKind::DirListing,
        ]
        .into_iter()
        .enumerate()
        {
            let mut s_non_read = ObserverState::new(&cfg, priv_tmp.clone());
            s_non_read.observe_path_op_with_tty_ctx(
                76 + idx as u32,
                76 + idx as u32,
                &cfg.manifest_dir,
                Path::new(".git"),
                kind,
                TtyPathContext::Other,
                false,
            );
            assert!(matches!(
                s_non_read.finish(0).0,
                ObservedOutcome::Disqualified(DisqualificationReason::VcsOrNestedCargo(_))
            ));
        }

        // 3 & 4. Existing `<manifest_dir>/.git` (dir, regular worktree file, dangling symlink) and `.git/` / `.git/.` on file.
        let dot_git = cfg.manifest_dir.join(".git");

        fs::create_dir_all(&dot_git).unwrap();
        let mut s_existing_dir = ObserverState::new(&cfg, priv_tmp.clone());
        s_existing_dir.observe_path_op_with_tty_ctx(
            78,
            78,
            &cfg.manifest_dir,
            Path::new(".git"),
            AccessKind::ReadOrStat {
                follow_symlinks: true,
            },
            TtyPathContext::MetadataProbe,
            false,
        );
        assert!(matches!(
            s_existing_dir.finish(0).0,
            ObservedOutcome::Disqualified(DisqualificationReason::VcsOrNestedCargo(_))
        ));
        fs::remove_dir_all(&dot_git).unwrap();

        fs::write(&dot_git, b"gitdir: /tmp/worktree\n").unwrap();
        for probe in [".git", ".git/", ".git/."] {
            let mut s_existing_file = ObserverState::new(&cfg, priv_tmp.clone());
            s_existing_file.observe_path_op_with_tty_ctx(
                79,
                79,
                &cfg.manifest_dir,
                Path::new(probe),
                AccessKind::ReadOrStat {
                    follow_symlinks: true,
                },
                TtyPathContext::MetadataProbe,
                false,
            );
            assert!(
                matches!(
                    s_existing_file.finish(0).0,
                    ObservedOutcome::Disqualified(DisqualificationReason::VcsOrNestedCargo(_))
                ),
                "expected VcsOrNestedCargo for existing .git file probe {probe}"
            );
        }
        fs::remove_file(&dot_git).unwrap();

        symlink(td.path().join("missing_git_target"), &dot_git).unwrap();
        for follow_symlinks in [true, false] {
            let mut s_dangling = ObserverState::new(&cfg, priv_tmp.clone());
            s_dangling.observe_path_op_with_tty_ctx(
                80,
                80,
                &cfg.manifest_dir,
                Path::new(".git"),
                AccessKind::ReadOrStat { follow_symlinks },
                TtyPathContext::MetadataProbe,
                false,
            );
            assert!(
                matches!(
                    s_dangling.finish(0).0,
                    ObservedOutcome::Disqualified(DisqualificationReason::VcsOrNestedCargo(_))
                ),
                "expected VcsOrNestedCargo for dangling .git symlink (follow_symlinks={follow_symlinks})"
            );
        }
    }

    #[test]
    fn is_exempt_proc_fd_dir_and_dir_listing_exempt_own_fd_dir_only() {
        assert!(is_exempt_proc_fd_dir(Path::new("/proc/1234/fd"), 1234, 1234));
        assert!(is_exempt_proc_fd_dir(Path::new("/proc/1235/fd"), 1234, 1235));
        assert!(is_exempt_proc_fd_dir(
            Path::new("/proc/1234/task/1235/fd"),
            1234,
            1235
        ));
        assert!(!is_exempt_proc_fd_dir(
            Path::new("/proc/1234/fd/3"),
            1234,
            1234
        ));
        assert!(!is_exempt_proc_fd_dir(Path::new("/proc/9999/fd"), 1234, 1234));
        assert!(!is_exempt_proc_fd_dir(
            Path::new("/proc/1234/task/1235/fd/3"),
            1234,
            1235
        ));

        assert!(is_exempt_proc_metadata(Path::new("/proc/1234/fd"), 1234, 1234));
        assert!(is_exempt_proc_metadata(Path::new("/proc/1235/fd"), 1234, 1235));
        assert!(is_exempt_proc_metadata(
            Path::new("/proc/1234/task/1235/fd"),
            1234,
            1235
        ));
        assert!(!is_exempt_proc_metadata(
            Path::new("/proc/1234/fd/3"),
            1234,
            1234
        ));
        assert!(!is_exempt_proc_metadata(
            Path::new("/proc/9999/fd"),
            1234,
            1234
        ));
        assert!(!is_exempt_proc_metadata(
            Path::new("/proc/1234/task/1235/fd/3"),
            1234,
            1235
        ));

        let td = tempfile::tempdir().unwrap();
        let cfg = base_test_config(td.path());
        fs::create_dir_all(&cfg.manifest_dir).unwrap();
        fs::create_dir_all(&cfg.out_dir).unwrap();
        let priv_tmp = td.path().join("priv");
        fs::create_dir_all(&priv_tmp).unwrap();

        let self_tgid = std::process::id();
        let self_tid = unsafe { libc::syscall(libc::SYS_gettid) as u32 };
        let tgid_fd = PathBuf::from(format!("/proc/{self_tgid}/fd"));
        let tid_fd = PathBuf::from(format!("/proc/{self_tid}/fd"));
        let task_tid_fd = PathBuf::from(format!("/proc/{self_tgid}/task/{self_tid}/fd"));

        let mut state = ObserverState::new(&cfg, priv_tmp.clone());
        for p in [
            Path::new("/proc/self/fd"),
            Path::new("/proc/thread-self/fd"),
            tgid_fd.as_path(),
            tid_fd.as_path(),
            task_tid_fd.as_path(),
        ] {
            let reply = state.observe_path_op(
                self_tgid,
                self_tid,
                Path::new("/"),
                p,
                AccessKind::DirListing,
                false,
                false,
            );
            assert_eq!(reply, SyscallReply::Continue);
        }
        let (outcome, _) = state.finish(0);
        assert!(
            matches!(
                outcome,
                ObservedOutcome::Qualified {
                    tier: ObservedTier::Tier1Portable,
                    ref external_deps,
                } if external_deps.is_empty()
            ),
            "expected Tier1Portable with empty external_deps for own /proc/*/fd DirListing, got {outcome:?}"
        );

        let mut other_pid_state = ObserverState::new(&cfg, priv_tmp.clone());
        other_pid_state.observe_path_op(
            self_tgid,
            self_tid,
            Path::new("/"),
            Path::new("/proc/999999999/fd"),
            AccessKind::DirListing,
            false,
            false,
        );
        let (other_outcome, _) = other_pid_state.finish(0);
        assert!(
            matches!(
                other_outcome,
                ObservedOutcome::Qualified {
                    tier: ObservedTier::Tier2Observed,
                    ref external_deps,
                } if !external_deps.is_empty()
            ),
            "other PID's /proc/<pid>/fd must not be exempted, got {other_outcome:?}"
        );

        let mut mut_state = ObserverState::new(&cfg, priv_tmp);
        mut_state.observe_path_op(
            self_tgid,
            self_tid,
            Path::new("/"),
            Path::new("/proc/self/fd"),
            AccessKind::Mutation {
                follow_symlinks: true,
            },
            false,
            false,
        );
        let (mut_outcome, _) = mut_state.finish(0);
        assert!(
            matches!(
                mut_outcome,
                ObservedOutcome::Disqualified(DisqualificationReason::SideEffectOutsideOutDir(_))
            ),
            "Mutation on /proc/self/fd must still disqualify, got {mut_outcome:?}"
        );
    }

    #[test]
    fn immutable_meta_cache_caches_readonly_roots_and_skips_mutable_roots() {
        let ws = Path::new("/opt/test-ws");
        let mut cfg = base_test_config(ws);
        cfg.manifest_dir = PathBuf::from("/opt/test-ws/crate");
        cfg.out_dir = PathBuf::from("/opt/test-ws/target/release/build/foo/out");
        cfg.rustc_sysroot = Some(PathBuf::from("/opt/test-sysroot"));
        cfg.cargo_host_target_lib_dirs = vec![PathBuf::from("/opt/test-ws/target/release/deps")];
        cfg.relocatable_dep_roots = vec![(
            "DEP_FOO_ROOT".to_string(),
            PathBuf::from("/opt/test-dep-root"),
        )];
        let state = ObserverState::new(&cfg, PathBuf::from("/opt/test-ws/private_tmp"));

        assert!(state.is_cacheable_immutable_path(Path::new("/")));
        assert!(state.is_cacheable_immutable_path(Path::new("/usr/include/stdio.h")));
        assert!(state.is_cacheable_immutable_path(Path::new("/opt/test-sysroot/lib/libstd.so")));
        assert!(state.is_cacheable_immutable_path(Path::new("/opt/test-dep-root/include/foo.h")));
        assert!(state.is_cacheable_immutable_path(Path::new("/opt/test-ws/config/shardc.toml")));
        assert!(state.is_cacheable_immutable_path(Path::new("/opt/test-ws/crate/build.rs")));
        assert!(state.is_cacheable_immutable_path(Path::new("/opt/test-ws/target/release/build/foo")));
        assert!(state.is_cacheable_immutable_path(Path::new("/opt/test-ws")));

        assert!(!state.is_cacheable_immutable_path(Path::new(
            "/opt/test-ws/target/release/build/foo/out/generated.rs"
        )));
        assert!(!state.is_cacheable_immutable_path(Path::new("/opt/test-ws/private_tmp/scratch")));
        assert!(!state.is_cacheable_immutable_path(Path::new(
            "/opt/test-ws/target/release/deps/libfoo.rlib"
        )));
        assert!(!state.is_cacheable_immutable_path(Path::new("/opt/test-ws/data/foo")));
        assert!(!state.is_cacheable_immutable_path(Path::new("/opt/test-ws/data/client/staging/x")));
        assert!(!state.is_cacheable_immutable_path(Path::new("/opt/test-ws/runtime/daemon.sock")));
        assert!(!state.is_cacheable_immutable_path(Path::new("/proc/self/status")));
        assert!(!state.is_cacheable_immutable_path(Path::new("/sys/devices/system/cpu/online")));
        assert!(!state.is_cacheable_immutable_path(Path::new("/tmp/foo")));
        assert!(!state.is_cacheable_immutable_path(Path::new("/var/tmp/bar")));
        assert!(!state.is_cacheable_immutable_path(Path::new("/dev/null")));
        assert!(!state.is_cacheable_immutable_path(Path::new("/run/udev/data")));

        // Nested overlap: mutable roots nested inside `manifest_dir`, `/usr`, `/etc`, or
        // `shardc_rw_dirs` (including strict ancestors inside `shardc_rw_dirs`) must still
        // return `false`, while sibling paths in `manifest_dir` return `true`.
        let mut nested_cfg = base_test_config(ws);
        nested_cfg.manifest_dir = PathBuf::from("/usr/local/src/crate");
        nested_cfg.out_dir = PathBuf::from("/usr/local/src/crate/target/out");
        nested_cfg.daemon_socket_path = Some(PathBuf::from("/etc/shardc/daemon.sock"));
        nested_cfg.shardc_rw_dirs = vec![PathBuf::from("/opt/rw")];
        let nested_state = ObserverState::new(
            &nested_cfg,
            PathBuf::from("/opt/rw/nested/private_tmp"),
        );
        assert!(nested_state.is_cacheable_immutable_path(Path::new("/usr/include/stdio.h")));
        assert!(nested_state.is_cacheable_immutable_path(Path::new(
            "/usr/local/src/crate/src/lib.rs"
        )));
        assert!(!nested_state.is_cacheable_immutable_path(Path::new(
            "/usr/local/src/crate/target/out/generated.rs"
        )));
        assert!(!nested_state.is_cacheable_immutable_path(Path::new("/etc/shardc/daemon.sock")));
        assert!(!nested_state.is_cacheable_immutable_path(Path::new("/opt/rw/nested")));
    }

    #[test]
    fn immutable_meta_cache_preserved_on_allowed_mutations_and_cleared_on_disqualification() {
        let td = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        assert!(
            !td.path().starts_with("/tmp"),
            "tempdir_in(current_dir) must not live under /tmp: {}",
            td.path().display()
        );
        let root = td.path();
        let dep_root = root.join("dep_root");
        let real_dir = dep_root.join("real_dir");
        fs::create_dir_all(&real_dir).unwrap();
        let target_file = real_dir.join("header.h");
        fs::write(&target_file, b"// ok\n").unwrap();
        let link_dir = dep_root.join("link_dir");
        symlink("real_dir", &link_dir).unwrap();

        let priv_tmp = root.join("priv");
        fs::create_dir_all(&priv_tmp).unwrap();
        let mut cfg = base_test_config(root);
        fs::create_dir_all(&cfg.manifest_dir).unwrap();
        fs::create_dir_all(&cfg.out_dir).unwrap();
        cfg.relocatable_dep_roots = vec![("DEP_TEST_ROOT".to_string(), dep_root.clone())];

        let query_path = link_dir.join("header.h");

        // 1. First resolve populates `immutable_meta_cache` and stages symlink.
        let mut state = ObserverState::new(&cfg, priv_tmp.clone());
        let (path1, staged1, missing1) =
            match state.resolve_path_components(1, 1, &query_path, true) {
                ResolveOutcome::Resolved {
                    path,
                    staged_symlinks,
                    missing_intermediate,
                    ..
                } => (path, staged_symlinks, missing_intermediate),
                other => panic!("unexpected resolve outcome: {other:?}"),
            };
        assert!(!missing1);
        assert!(staged1.iter().any(|(s, t)| s == &link_dir && t == Path::new("real_dir")));
        assert!(state.immutable_meta_cache.contains_key(&dep_root));
        assert!(state.immutable_meta_cache.contains_key(&link_dir));
        assert!(state.immutable_meta_cache.contains_key(&target_file));

        // 2. Second resolve hits `immutable_meta_cache` and produces identical path + staged symlinks.
        let (path2, staged2, missing2) =
            match state.resolve_path_components(1, 1, &query_path, true) {
                ResolveOutcome::Resolved {
                    path,
                    staged_symlinks,
                    missing_intermediate,
                    ..
                } => (path, staged_symlinks, missing_intermediate),
                other => panic!("unexpected second resolve outcome: {other:?}"),
            };
        assert_eq!(path1, path2);
        assert_eq!(staged1, staged2);
        assert_eq!(missing1, missing2);

        // 3. Allowed single mutation, dual-path mutation, and Unix socket bind inside `out_dir`
        //    must preserve `immutable_meta_cache` without disqualifying.
        state.observe_path_op_with_tty_ctx(
            1,
            1,
            Path::new("/"),
            &cfg.out_dir.join("generated.rs"),
            AccessKind::Mutation {
                follow_symlinks: false,
            },
            TtyPathContext::Other,
            false,
        );
        assert!(!state.is_disqualified());
        assert!(state.immutable_meta_cache.contains_key(&dep_root));
        assert!(state.immutable_meta_cache.contains_key(&link_dir));
        assert!(state.immutable_meta_cache.contains_key(&target_file));

        state.observe_dual_path_mutation(
            1,
            1,
            Path::new("/"),
            &cfg.out_dir.join("a"),
            false,
            Path::new("/"),
            &cfg.out_dir.join("b"),
            true,
        );
        assert!(!state.is_disqualified());
        assert!(state.immutable_meta_cache.contains_key(&dep_root));
        assert!(state.immutable_meta_cache.contains_key(&link_dir));
        assert!(state.immutable_meta_cache.contains_key(&target_file));

        state.observe_socket_op(
            1,
            1,
            "bind",
            true,
            Path::new("/"),
            SocketEndpoint::UnixPath(cfg.out_dir.join("test.sock")),
        );
        assert!(!state.is_disqualified());
        assert!(state.immutable_meta_cache.contains_key(&dep_root));
        assert!(state.immutable_meta_cache.contains_key(&link_dir));
        assert!(state.immutable_meta_cache.contains_key(&target_file));

        // 4. Disallowed single mutation disqualifies and clears `immutable_meta_cache`.
        state.observe_path_op_with_tty_ctx(
            1,
            1,
            Path::new("/"),
            &query_path,
            AccessKind::Mutation {
                follow_symlinks: false,
            },
            TtyPathContext::Other,
            false,
        );
        assert!(state.is_disqualified());
        assert!(
            state.immutable_meta_cache.is_empty(),
            "immutable_meta_cache must be empty after disqualifying AccessKind::Mutation"
        );

        // 5. Fresh `ObserverState` for disqualifying `observe_dual_path_mutation`.
        let mut dual_state = ObserverState::new(&cfg, priv_tmp.clone());
        assert!(matches!(
            dual_state.resolve_path_components(1, 1, &query_path, true),
            ResolveOutcome::Resolved { .. }
        ));
        assert!(!dual_state.immutable_meta_cache.is_empty());
        dual_state.observe_dual_path_mutation(
            1,
            1,
            Path::new("/"),
            &query_path,
            false,
            Path::new("/"),
            &link_dir.join("renamed.h"),
            true,
        );
        assert!(dual_state.is_disqualified());
        assert!(
            dual_state.immutable_meta_cache.is_empty(),
            "immutable_meta_cache must be empty after disqualifying observe_dual_path_mutation"
        );

        // 6. Fresh `ObserverState` for disqualifying `observe_socket_op(..., is_bind = true, ...)`.
        let mut sock_state = ObserverState::new(&cfg, priv_tmp.clone());
        assert!(matches!(
            sock_state.resolve_path_components(1, 1, &query_path, true),
            ResolveOutcome::Resolved { .. }
        ));
        assert!(!sock_state.immutable_meta_cache.is_empty());
        sock_state.observe_socket_op(
            1,
            1,
            "bind",
            true,
            Path::new("/"),
            SocketEndpoint::UnixPath(link_dir.join("test.sock")),
        );
        assert!(sock_state.is_disqualified());
        assert!(
            sock_state.immutable_meta_cache.is_empty(),
            "immutable_meta_cache must be empty after disqualifying observe_socket_op(is_bind = true)"
        );

        // 7. `/etc/ld.so.preload` and `/etc/malloc.conf` still follow Rule E even if `/etc`
        //    is configured inside an unconditional exempt root (`shardc_readonly_paths`).
        let mut etc_cfg = base_test_config(root);
        etc_cfg.shardc_readonly_paths.push(PathBuf::from("/etc"));
        etc_cfg.outer_path_entries = vec![PathBuf::from("/etc")];
        let mut etc_state = ObserverState::new(&etc_cfg, priv_tmp);
        assert_eq!(
            etc_state.observe_path_op(
                1,
                1,
                Path::new("/"),
                Path::new("/etc/ld.so.preload"),
                AccessKind::ReadOrStat {
                    follow_symlinks: true,
                },
                false,
                false,
            ),
            SyscallReply::Continue
        );
        if fs::metadata("/etc/ld.so.preload").is_ok() {
            assert!(matches!(
                etc_state.disqualified,
                Some(DisqualificationReason::LdSoPreloadExists)
            ));
        } else {
            assert!(!etc_state.is_disqualified());
            assert!(
                etc_state.path_probes.is_empty(),
                "Rule E must return early for missing /etc/ld.so.preload before outer PATH probe recording"
            );
            if fs::metadata("/etc/malloc.conf").is_err() {
                assert_eq!(
                    etc_state.observe_path_op(
                        1,
                        1,
                        Path::new("/"),
                        Path::new("/etc/malloc.conf"),
                        AccessKind::ReadOrStat {
                            follow_symlinks: true,
                        },
                        false,
                        false,
                    ),
                    SyscallReply::Continue
                );
                assert!(
                    etc_state.path_probes.is_empty(),
                    "Rule E must return early for missing /etc/malloc.conf before outer PATH probe recording"
                );
            }
            // Control check: a different missing path under `/etc` skips Rule E and records the probe.
            assert_eq!(
                etc_state.observe_path_op(
                    1,
                    1,
                    Path::new("/"),
                    Path::new("/etc/shardc_nonexistent_rule_e_control"),
                    AccessKind::ReadOrStat {
                        follow_symlinks: true,
                    },
                    false,
                    false,
                ),
                SyscallReply::Continue
            );
            assert!(!etc_state.path_probes.is_empty());
        }
    }

    #[test]
    fn immutable_read_fast_map_caches_clean_immutable_reads_and_skips_unsafe_cases() {
        let td = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        assert!(
            !td.path().starts_with("/tmp"),
            "tempdir_in(current_dir) must not live under /tmp: {}",
            td.path().display()
        );
        let root = fs::canonicalize(td.path()).unwrap();
        let dep_root = root.join("dep_root");
        let dep_sub = dep_root.join("sub");
        fs::create_dir_all(&dep_sub).unwrap();
        let header = dep_root.join("header.h");
        fs::write(&header, b"// ok\n").unwrap();
        let tool = dep_root.join("tool");
        fs::write(&tool, b"#!/bin/sh\n").unwrap();

        let priv_tmp = root.join("priv");
        fs::create_dir_all(&priv_tmp).unwrap();
        let mut cfg = base_test_config(&root);
        fs::create_dir_all(&cfg.manifest_dir).unwrap();
        fs::create_dir_all(&cfg.out_dir).unwrap();
        cfg.relocatable_dep_roots = vec![("DEP_TEST_ROOT".to_string(), dep_root.clone())];

        // 1. Clean absolute Tier-2 file read populates `immutable_read_fast_map` with
        //    FAST_READ_FOLLOW (not FAST_READ_NOFOLLOW until a nofollow read runs), and
        //    a second identical read hits the fast map with identical `external_obs`.
        let mut state = ObserverState::new(&cfg, priv_tmp.clone());
        assert!(state.out_dir_fd.is_some());
        assert!(state.private_tmp_dir_fd.is_some());

        assert_eq!(
            state.observe_path_op_with_tty_ctx(
                1,
                1,
                Path::new("/"),
                &header,
                AccessKind::ReadOrStat {
                    follow_symlinks: true,
                },
                TtyPathContext::OpenReadOnly,
                false,
            ),
            SyscallReply::Continue
        );
        assert_eq!(
            state.immutable_read_fast_map.get(header.as_os_str()).copied(),
            Some(FAST_READ_FOLLOW)
        );
        let obs_after_first = state.external_obs.clone();
        assert!(!obs_after_first.is_empty());

        assert_eq!(
            state.observe_path_op_with_tty_ctx(
                1,
                1,
                Path::new("/"),
                &header,
                AccessKind::ReadOrStat {
                    follow_symlinks: true,
                },
                TtyPathContext::OpenReadOnly,
                false,
            ),
            SyscallReply::Continue
        );
        assert_eq!(state.external_obs, obs_after_first);

        // Nofollow read adds FAST_READ_NOFOLLOW bit.
        assert_eq!(
            state.observe_path_op_with_tty_ctx(
                1,
                1,
                Path::new("/"),
                &header,
                AccessKind::ReadOrStat {
                    follow_symlinks: false,
                },
                TtyPathContext::MetadataProbe,
                false,
            ),
            SyscallReply::Continue
        );
        assert_eq!(
            state.immutable_read_fast_map.get(header.as_os_str()).copied(),
            Some(FAST_READ_FOLLOW | FAST_READ_NOFOLLOW)
        );

        // 2. Trailing-slash / `/.` symlink dereference regression test.
        let outside_file = root.join("outside.txt");
        fs::write(&outside_file, b"outside").unwrap();
        let escape_link = cfg.manifest_dir.join("escape_link");
        symlink(&outside_file, &escape_link).unwrap();

        let mut tier1_cfg = cfg.clone();
        tier1_cfg.allow_tier2 = false;

        let mut state_a = ObserverState::new(&tier1_cfg, priv_tmp.clone());
        assert_eq!(
            state_a.observe_path_op_with_tty_ctx(
                1,
                1,
                Path::new("/"),
                &escape_link,
                AccessKind::ReadOrStat {
                    follow_symlinks: false,
                },
                TtyPathContext::MetadataProbe,
                false,
            ),
            SyscallReply::Continue
        );
        assert!(!state_a.is_disqualified());
        assert_eq!(
            state_a
                .immutable_read_fast_map
                .get(escape_link.as_os_str())
                .copied(),
            Some(FAST_READ_NOFOLLOW)
        );

        let escape_trailing_slash = PathBuf::from(format!("{}/", escape_link.display()));
        state_a.observe_path_op_with_tty_ctx(
            1,
            1,
            Path::new("/"),
            &escape_trailing_slash,
            AccessKind::ReadOrStat {
                follow_symlinks: false,
            },
            TtyPathContext::MetadataProbe,
            false,
        );
        assert!(matches!(
            state_a.disqualified,
            Some(DisqualificationReason::ExternalDependencyInTier1Only(_))
        ));

        let mut state_b = ObserverState::new(&tier1_cfg, priv_tmp.clone());
        assert_eq!(
            state_b.observe_path_op_with_tty_ctx(
                1,
                1,
                Path::new("/"),
                &escape_link,
                AccessKind::ReadOrStat {
                    follow_symlinks: false,
                },
                TtyPathContext::MetadataProbe,
                false,
            ),
            SyscallReply::Continue
        );
        assert!(!state_b.is_disqualified());
        let escape_trailing_dot = PathBuf::from(format!("{}/.", escape_link.display()));
        state_b.observe_path_op_with_tty_ctx(
            1,
            1,
            Path::new("/"),
            &escape_trailing_dot,
            AccessKind::ReadOrStat {
                follow_symlinks: false,
            },
            TtyPathContext::MetadataProbe,
            false,
        );
        assert!(matches!(
            state_b.disqualified,
            Some(DisqualificationReason::ExternalDependencyInTier1Only(_))
        ));

        // 3. Cases that must NOT be cached in `immutable_read_fast_map`:
        // 3a. Relative and non-clean (`..` / `//`) paths.
        let non_clean_parent = dep_root.join("sub/../sub");
        let non_clean_slash = PathBuf::from(format!("{}//sub", dep_root.display()));
        let mut skip_state = ObserverState::new(&cfg, priv_tmp.clone());
        skip_state.observe_path_op_with_tty_ctx(
            1,
            1,
            &dep_root,
            Path::new("sub"),
            AccessKind::ReadOrStat {
                follow_symlinks: true,
            },
            TtyPathContext::OpenReadOnly,
            false,
        );
        skip_state.observe_path_op_with_tty_ctx(
            1,
            1,
            Path::new("/"),
            &non_clean_parent,
            AccessKind::ReadOrStat {
                follow_symlinks: true,
            },
            TtyPathContext::OpenReadOnly,
            false,
        );
        skip_state.observe_path_op_with_tty_ctx(
            1,
            1,
            Path::new("/"),
            &non_clean_slash,
            AccessKind::ReadOrStat {
                follow_symlinks: true,
            },
            TtyPathContext::OpenReadOnly,
            false,
        );
        assert!(skip_state.immutable_read_fast_map.is_empty());

        // 3b. `is_rustc_process(tgid) == true`.
        skip_state.note_process_is_rustc(77, true);
        skip_state.observe_path_op_with_tty_ctx(
            77,
            77,
            Path::new("/"),
            &header,
            AccessKind::ReadOrStat {
                follow_symlinks: true,
            },
            TtyPathContext::OpenReadOnly,
            false,
        );
        assert!(!skip_state.immutable_read_fast_map.contains_key(header.as_os_str()));

        // 3c. `raw_path` matches `abs_outer_path_prefix` (even when `modified_path_tgids` contains `tgid`).
        let mut outer_cfg = cfg.clone();
        outer_cfg.outer_path_entries = vec![dep_root.clone()];
        let mut outer_state = ObserverState::new(&outer_cfg, priv_tmp.clone());
        outer_state.observe_exec(
            55,
            55,
            Path::new("/"),
            &cfg.real_binary_path,
            None,
            Some("/other"),
        );
        assert!(outer_state.modified_path_tgids.contains(&55));
        outer_state.observe_path_op_with_tty_ctx(
            55,
            55,
            Path::new("/"),
            &tool,
            AccessKind::ReadOrStat {
                follow_symlinks: true,
            },
            TtyPathContext::OpenReadOnly,
            false,
        );
        assert!(!outer_state.is_disqualified());
        assert!(
            !outer_state
                .immutable_read_fast_map
                .contains_key(tool.as_os_str())
        );

        // 3d. Path traverses a symlink inside `out_dir` (`all_components_immutable == false`),
        //     even if the resolved target itself is under an immutable `dep_root`.
        let out_to_dep = cfg.out_dir.join("sym_to_dep");
        symlink(&dep_root, &out_to_dep).unwrap();
        let via_out_sym = out_to_dep.join("header.h");
        skip_state.observe_path_op_with_tty_ctx(
            1,
            1,
            Path::new("/"),
            &via_out_sym,
            AccessKind::ReadOrStat {
                follow_symlinks: true,
            },
            TtyPathContext::OpenReadOnly,
            false,
        );
        assert!(
            !skip_state
                .immutable_read_fast_map
                .contains_key(via_out_sym.as_os_str())
        );

        // 3e. `/dev/tty`, `<manifest_dir>/.git` (ENOENT), `/etc/ld.so.preload`, `/etc/malloc.conf`.
        let manifest_git = cfg.manifest_dir.join(".git");
        skip_state.observe_path_op_with_tty_ctx(
            1,
            1,
            Path::new("/"),
            &manifest_git,
            AccessKind::ReadOrStat {
                follow_symlinks: false,
            },
            TtyPathContext::MetadataProbe,
            false,
        );
        assert!(
            !skip_state
                .immutable_read_fast_map
                .contains_key(manifest_git.as_os_str())
        );

        skip_state.observe_path_op_with_tty_ctx(
            1,
            1,
            Path::new("/"),
            Path::new("/dev/tty"),
            AccessKind::ReadOrStat {
                follow_symlinks: true,
            },
            TtyPathContext::MetadataProbe,
            false,
        );
        assert!(
            !skip_state
                .immutable_read_fast_map
                .contains_key(OsStr::new("/dev/tty"))
        );

        let mut etc_cfg = cfg.clone();
        etc_cfg.shardc_readonly_paths.push(PathBuf::from("/etc"));
        let mut etc_state = ObserverState::new(&etc_cfg, priv_tmp.clone());
        if fs::metadata("/etc/ld.so.preload").is_err() {
            etc_state.observe_path_op_with_tty_ctx(
                1,
                1,
                Path::new("/"),
                Path::new("/etc/ld.so.preload"),
                AccessKind::ReadOrStat {
                    follow_symlinks: true,
                },
                TtyPathContext::OpenReadOnly,
                false,
            );
            assert!(
                !etc_state
                    .immutable_read_fast_map
                    .contains_key(OsStr::new("/etc/ld.so.preload"))
            );
        }
        if fs::metadata("/etc/malloc.conf").is_err() {
            etc_state.observe_path_op_with_tty_ctx(
                1,
                1,
                Path::new("/"),
                Path::new("/etc/malloc.conf"),
                AccessKind::ReadOrStat {
                    follow_symlinks: true,
                },
                TtyPathContext::OpenReadOnly,
                false,
            );
            assert!(
                !etc_state
                    .immutable_read_fast_map
                    .contains_key(OsStr::new("/etc/malloc.conf"))
            );
        }

        // 4. `disqualify(...)` clears `immutable_read_fast_map`, `out_dir_fd`, and `private_tmp_dir_fd`.
        assert!(!state.immutable_read_fast_map.is_empty());
        assert!(state.out_dir_fd.is_some());
        assert!(state.private_tmp_dir_fd.is_some());
        state.disqualify(DisqualificationReason::NonZeroExit(1));
        assert!(state.immutable_read_fast_map.is_empty());
        assert!(state.out_dir_fd.is_none());
        assert!(state.private_tmp_dir_fd.is_none());
    }

    #[test]
    fn openat2_scratch_fastpath_allows_clean_paths_and_falls_back_on_symlinks_and_root_replacement() {
        let td = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let root = fs::canonicalize(td.path()).unwrap();
        let priv_tmp = root.join("priv");
        fs::create_dir_all(&priv_tmp).unwrap();

        let mut cfg = base_test_config(&root);
        cfg.allow_tier2 = false;
        fs::create_dir_all(&cfg.manifest_dir).unwrap();
        let sub_dir = cfg.out_dir.join("sub");
        fs::create_dir_all(&sub_dir).unwrap();
        let header = sub_dir.join("header.h");
        fs::write(&header, b"// ok\n").unwrap();

        let escape_sym = sub_dir.join("escape");
        symlink("/etc/passwd", &escape_sym).unwrap();
        let link_dir = cfg.out_dir.join("link_dir");
        symlink("/etc", &link_dir).unwrap();
        let dangling = cfg.out_dir.join("dangling");
        symlink("/nonexistent_outside", &dangling).unwrap();

        // 1. Direct `verify_rel_beneath_no_symlinks` checks.
        let state = ObserverState::new(&cfg, priv_tmp.clone());
        let out_fd = state
            .out_dir_fd
            .as_ref()
            .expect("canonicalized out_dir should open out_dir_fd")
            .as_raw_fd();
        assert!(verify_rel_beneath_no_symlinks(out_fd, Path::new("sub/header.h")));
        assert!(verify_rel_beneath_no_symlinks(out_fd, Path::new("sub/missing.h")));
        assert!(!verify_rel_beneath_no_symlinks(
            out_fd,
            Path::new("sub/missing_dir/file.h")
        ));
        assert!(!verify_rel_beneath_no_symlinks(out_fd, Path::new("sub/escape")));
        assert!(!verify_rel_beneath_no_symlinks(
            out_fd,
            Path::new("link_dir/passwd")
        ));
        assert!(!verify_rel_beneath_no_symlinks(out_fd, Path::new("dangling")));

        // 2. Clean path and missing leaf in existing dir succeed via openat2 fast-path.
        let mut clean_state = ObserverState::new(&cfg, priv_tmp.clone());
        assert_eq!(
            clean_state.observe_path_op_with_tty_ctx(
                1,
                1,
                Path::new("/"),
                &header,
                AccessKind::ReadOrStat {
                    follow_symlinks: true,
                },
                TtyPathContext::OpenReadOnly,
                false,
            ),
            SyscallReply::Continue
        );
        assert!(!clean_state.is_disqualified());
        assert_eq!(
            clean_state.observe_path_op_with_tty_ctx(
                1,
                1,
                Path::new("/"),
                &sub_dir.join("missing.h"),
                AccessKind::ReadOrStat {
                    follow_symlinks: true,
                },
                TtyPathContext::MetadataProbe,
                false,
            ),
            SyscallReply::Continue
        );
        assert!(!clean_state.is_disqualified());

        // 3. Symlink leaf and symlink dir fall back to `resolve_path_components` and disqualify in Tier-1.
        let mut sym_leaf_state = ObserverState::new(&cfg, priv_tmp.clone());
        sym_leaf_state.observe_path_op_with_tty_ctx(
            1,
            1,
            Path::new("/"),
            &escape_sym,
            AccessKind::ReadOrStat {
                follow_symlinks: true,
            },
            TtyPathContext::OpenReadOnly,
            false,
        );
        assert!(matches!(
            sym_leaf_state.disqualified,
            Some(DisqualificationReason::ExternalDependencyInTier1Only(_))
        ));

        let mut sym_dir_state = ObserverState::new(&cfg, priv_tmp.clone());
        sym_dir_state.observe_path_op_with_tty_ctx(
            1,
            1,
            Path::new("/"),
            &link_dir.join("passwd"),
            AccessKind::ReadOrStat {
                follow_symlinks: true,
            },
            TtyPathContext::OpenReadOnly,
            false,
        );
        assert!(matches!(
            sym_dir_state.disqualified,
            Some(DisqualificationReason::ExternalDependencyInTier1Only(_))
        ));

        // 4. `..` (`path_has_parent_dir == true`) bypasses `openat2` and falls back.
        let mut parent_dir_state = ObserverState::new(&cfg, priv_tmp.clone());
        parent_dir_state.observe_path_op_with_tty_ctx(
            1,
            1,
            Path::new("/"),
            &cfg.out_dir.join("link_dir/../sub/header.h"),
            AccessKind::ReadOrStat {
                follow_symlinks: true,
            },
            TtyPathContext::OpenReadOnly,
            false,
        );
        assert!(matches!(
            parent_dir_state.disqualified,
            Some(DisqualificationReason::ExternalDependencyInTier1Only(_))
        ));

        // 5. `AccessKind::Exec` inside `out_dir` bypasses `openat2`.
        assert_eq!(
            clean_state.observe_path_op_with_tty_ctx(
                1,
                1,
                Path::new("/"),
                &header,
                AccessKind::Exec,
                TtyPathContext::Other,
                false,
            ),
            SyscallReply::Continue
        );
        assert!(!clean_state.is_disqualified());

        let bypass_root = root.join("exec_bypass_case");
        let mut bypass_cfg = base_test_config(&bypass_root);
        bypass_cfg.allow_tier2 = false;
        let bypass_priv = bypass_root.join("priv");
        fs::create_dir_all(&bypass_cfg.manifest_dir).unwrap();
        fs::create_dir_all(&bypass_cfg.out_dir).unwrap();
        fs::create_dir_all(&bypass_priv).unwrap();
        fs::write(bypass_cfg.out_dir.join("passwd"), b"inside").unwrap();
        let mut bypass_state = ObserverState::new(&bypass_cfg, bypass_priv);
        assert!(bypass_state.out_dir_fd.is_some());
        // Swap `out_dir` on disk behind the cached fd to verify `AccessKind::Exec`
        // bypasses `out_dir_fd` and resolves from `/`.
        fs::rename(&bypass_cfg.out_dir, bypass_root.join("old_out_dir")).unwrap();
        symlink("/etc", &bypass_cfg.out_dir).unwrap();
        bypass_state.observe_path_op_with_tty_ctx(
            1,
            1,
            Path::new("/"),
            &bypass_cfg.out_dir.join("passwd"),
            AccessKind::Exec,
            TtyPathContext::Other,
            false,
        );
        assert!(matches!(
            bypass_state.disqualified,
            Some(DisqualificationReason::ExternalDependencyInTier1Only(_))
        ));

        // 6. Root replacement regression test (dual-path rename + single-path rmdir).
        let mut replace_state = ObserverState::new(&cfg, priv_tmp.clone());
        assert!(replace_state.out_dir_fd.is_some());
        let old_out = priv_tmp.join("old_out");
        replace_state.observe_dual_path_mutation(
            1,
            1,
            Path::new("/"),
            &cfg.out_dir,
            false,
            Path::new("/"),
            &old_out,
            true,
        );
        assert!(!replace_state.is_disqualified());
        assert!(replace_state.out_dir_fd.is_none());
        fs::rename(&cfg.out_dir, &old_out).unwrap();
        symlink("/etc", &cfg.out_dir).unwrap();

        replace_state.observe_path_op_with_tty_ctx(
            1,
            1,
            Path::new("/"),
            &cfg.out_dir.join("passwd"),
            AccessKind::ReadOrStat {
                follow_symlinks: true,
            },
            TtyPathContext::OpenReadOnly,
            false,
        );
        assert!(matches!(
            replace_state.disqualified,
            Some(DisqualificationReason::ExternalDependencyInTier1Only(_))
        ));

        // Restore real directory for single-path mutation invalidation test.
        fs::remove_file(&cfg.out_dir).unwrap();
        fs::rename(&old_out, &cfg.out_dir).unwrap();
        let mut rmdir_state = ObserverState::new(&cfg, priv_tmp.clone());
        assert!(rmdir_state.out_dir_fd.is_some());
        rmdir_state.observe_path_op_with_tty_ctx(
            1,
            1,
            Path::new("/"),
            &cfg.out_dir,
            AccessKind::Mutation {
                follow_symlinks: false,
            },
            TtyPathContext::Other,
            false,
        );
        assert!(!rmdir_state.is_disqualified());
        assert!(rmdir_state.out_dir_fd.is_none());

        // 7. `.git` inside `out_dir` regression test.
        let mut git_cfg = cfg.clone();
        git_cfg.manifest_dir = cfg.out_dir.join("nested_manifest");
        fs::create_dir_all(git_cfg.manifest_dir.join(".git")).unwrap();
        let mut git_state = ObserverState::new(&git_cfg, priv_tmp);
        git_state.observe_path_op_with_tty_ctx(
            1,
            1,
            Path::new("/"),
            &git_cfg.manifest_dir.join(".git"),
            AccessKind::ReadOrStat {
                follow_symlinks: false,
            },
            TtyPathContext::MetadataProbe,
            false,
        );
        assert!(matches!(
            git_state.disqualified,
            Some(DisqualificationReason::VcsOrNestedCargo(_))
        ));
    }

    #[test]
    fn try_fast_observe_path_op_hits_immutable_map_and_readonly_scratch_and_skips_mutations() {
        let td = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let root = fs::canonicalize(td.path()).unwrap();
        let priv_tmp = root.join("priv");
        fs::create_dir_all(&priv_tmp).unwrap();

        let dep_root = root.join("dep_root");
        fs::create_dir_all(&dep_root).unwrap();
        let immut_cached = dep_root.join("cached.h");
        let immut_uncached = dep_root.join("uncached.h");
        fs::write(&immut_cached, b"// cached\n").unwrap();
        fs::write(&immut_uncached, b"// uncached\n").unwrap();

        let mut cfg = base_test_config(&root);
        fs::create_dir_all(&cfg.manifest_dir).unwrap();
        let out_sub = cfg.out_dir.join("sub");
        fs::create_dir_all(&out_sub).unwrap();
        let out_file = out_sub.join("out.h");
        fs::write(&out_file, b"// out\n").unwrap();
        let out_sym = out_sub.join("sym");
        symlink("/etc/passwd", &out_sym).unwrap();
        cfg.relocatable_dep_roots = vec![("DEP_TEST_ROOT".to_string(), dep_root)];

        let mut state = ObserverState::new(&cfg, priv_tmp);
        assert!(state.out_dir_fd.is_some());

        // Populate `immutable_read_fast_map` for `immut_cached`.
        assert_eq!(
            state.observe_path_op_with_tty_ctx(
                1,
                1,
                Path::new("/"),
                &immut_cached,
                AccessKind::ReadOrStat {
                    follow_symlinks: true,
                },
                TtyPathContext::OpenReadOnly,
                false,
            ),
            SyscallReply::Continue
        );
        assert_eq!(state.notifications_handled.load(Ordering::Relaxed), 1);

        // Cached immutable read hits and increments `notifications_handled`.
        assert_eq!(
            state.try_fast_observe_path_op(
                1,
                Path::new("/"),
                &immut_cached,
                AccessKind::ReadOrStat {
                    follow_symlinks: true,
                },
                false,
            ),
            Some(SyscallReply::Continue)
        );
        assert_eq!(state.notifications_handled.load(Ordering::Relaxed), 2);

        // Uncached immutable read misses without incrementing `notifications_handled`.
        assert_eq!(
            state.try_fast_observe_path_op(
                1,
                Path::new("/"),
                &immut_uncached,
                AccessKind::ReadOrStat {
                    follow_symlinks: true,
                },
                false,
            ),
            None
        );
        assert_eq!(state.notifications_handled.load(Ordering::Relaxed), 2);

        // Clean `ReadOrStat` and `DirListing` under `out_dir` hit and increment `notifications_handled`.
        assert_eq!(
            state.try_fast_observe_path_op(
                1,
                Path::new("/"),
                &out_file,
                AccessKind::ReadOrStat {
                    follow_symlinks: true,
                },
                false,
            ),
            Some(SyscallReply::Continue)
        );
        assert_eq!(state.notifications_handled.load(Ordering::Relaxed), 3);

        assert_eq!(
            state.try_fast_observe_path_op(
                1,
                Path::new("/"),
                &out_sub,
                AccessKind::DirListing,
                false,
            ),
            Some(SyscallReply::Continue)
        );
        assert_eq!(state.notifications_handled.load(Ordering::Relaxed), 4);

        // `AccessKind::Mutation` under `out_dir` misses.
        assert_eq!(
            state.try_fast_observe_path_op(
                1,
                Path::new("/"),
                &out_file,
                AccessKind::Mutation {
                    follow_symlinks: true,
                },
                false,
            ),
            None
        );
        assert_eq!(state.notifications_handled.load(Ordering::Relaxed), 4);

        // `AccessKind::Exec` under `out_dir` misses.
        assert_eq!(
            state.try_fast_observe_path_op(
                1,
                Path::new("/"),
                &out_file,
                AccessKind::Exec,
                false,
            ),
            None
        );
        assert_eq!(state.notifications_handled.load(Ordering::Relaxed), 4);

        // Symlink inside `out_dir` misses.
        assert_eq!(
            state.try_fast_observe_path_op(
                1,
                Path::new("/"),
                &out_sym,
                AccessKind::ReadOrStat {
                    follow_symlinks: true,
                },
                false,
            ),
            None
        );
        assert_eq!(state.notifications_handled.load(Ordering::Relaxed), 4);

        // `is_rustc_process(tgid) == true` misses on cached immutable read.
        state.note_process_is_rustc(77, true);
        assert_eq!(
            state.try_fast_observe_path_op(
                77,
                Path::new("/"),
                &immut_cached,
                AccessKind::ReadOrStat {
                    follow_symlinks: true,
                },
                false,
            ),
            None
        );
        assert_eq!(state.notifications_handled.load(Ordering::Relaxed), 4);

        // `restricted_openat2_resolve == true` misses.
        assert_eq!(
            state.try_fast_observe_path_op(
                1,
                Path::new("/"),
                &immut_cached,
                AccessKind::ReadOrStat {
                    follow_symlinks: true,
                },
                true,
            ),
            None
        );
        assert_eq!(
            state.try_fast_observe_path_op(
                1,
                Path::new("/"),
                &out_file,
                AccessKind::ReadOrStat {
                    follow_symlinks: true,
                },
                true,
            ),
            None
        );
        assert_eq!(state.notifications_handled.load(Ordering::Relaxed), 4);

        // Disqualified state returns `Some(Continue)` without incrementing `notifications_handled`.
        state.disqualify(DisqualificationReason::NonZeroExit(1));
        assert_eq!(
            state.try_fast_observe_path_op(
                1,
                Path::new("/"),
                &out_file,
                AccessKind::ReadOrStat {
                    follow_symlinks: true,
                },
                false,
            ),
            Some(SyscallReply::Continue)
        );
        assert_eq!(state.notifications_handled.load(Ordering::Relaxed), 4);
    }

    #[test]
    fn immutable_exec_cache_caches_manifest_scripts_skips_mutable_out_dir_and_clears_on_disqualify()
    {
        let td = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        assert!(
            !td.path().starts_with("/tmp"),
            "tempdir_in(current_dir) must not live under /tmp: {}",
            td.path().display()
        );
        let root = fs::canonicalize(td.path()).unwrap();
        let priv_tmp = root.join("priv");
        fs::create_dir_all(&priv_tmp).unwrap();
        let cfg = base_test_config(&root);
        fs::create_dir_all(&cfg.manifest_dir).unwrap();
        fs::create_dir_all(&cfg.out_dir).unwrap();

        let manifest_script = cfg.manifest_dir.join("helper.sh");
        fs::write(&manifest_script, b"#!/bin/sh\necho hi\n").unwrap();
        fs::set_permissions(&manifest_script, fs::Permissions::from_mode(0o755)).unwrap();

        let out_dir_script = cfg.out_dir.join("generated.sh");
        fs::write(&out_dir_script, b"#!/bin/sh\necho hi\n").unwrap();
        fs::set_permissions(&out_dir_script, fs::Permissions::from_mode(0o755)).unwrap();

        let mut state = ObserverState::new(&cfg, priv_tmp);

        // 1. Executing immutable manifest script caches both the script and resolved `/bin/sh`.
        state.observe_exec(
            100,
            100,
            Path::new("/"),
            &manifest_script,
            Some(Path::new("/")),
            None,
        );
        assert!(!state.is_disqualified());
        let cached_manifest = state
            .immutable_exec_cache
            .get(&manifest_script)
            .expect("manifest script must be cached in immutable_exec_cache");
        assert!(cached_manifest.is_regular_file);
        assert!(cached_manifest.is_executable);
        assert_eq!(cached_manifest.shebang, Some(PathBuf::from("/bin/sh")));

        let resolved_sh = fs::canonicalize("/bin/sh").unwrap();
        let cached_sh = state
            .immutable_exec_cache
            .get(&resolved_sh)
            .expect("resolved /bin/sh target must be cached in immutable_exec_cache");
        assert!(cached_sh.is_regular_file);
        assert!(cached_sh.is_executable);

        // 2. Executing mutable OUT_DIR script must NOT cache the OUT_DIR script.
        state.observe_exec(
            101,
            101,
            Path::new("/"),
            &out_dir_script,
            Some(Path::new("/")),
            None,
        );
        assert!(!state.is_disqualified());
        assert!(
            !state.immutable_exec_cache.contains_key(&out_dir_script),
            "mutable out_dir script must never be cached"
        );

        // 3. Rewriting the OUT_DIR script to a forbidden shebang is observed live,
        //    disqualifies with VcsOrNestedCargo, and clears `immutable_exec_cache`.
        fs::write(&out_dir_script, b"#!/usr/bin/git\necho bad\n").unwrap();
        state.observe_exec(
            102,
            102,
            Path::new("/"),
            &out_dir_script,
            Some(Path::new("/")),
            None,
        );
        assert!(matches!(
            state.disqualified,
            Some(DisqualificationReason::VcsOrNestedCargo(_))
        ));
        assert!(
            state.immutable_exec_cache.is_empty(),
            "immutable_exec_cache must be cleared on disqualification"
        );
    }

    #[test]
    fn scratch_symlink_free_flag_startup_and_invalidation() {
        let td = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let root = fs::canonicalize(td.path()).unwrap();

        // 1. Empty `out_dir` + `private_tmp_dir` containing a flat regular file initialize both
        //    `out_dir_symlink_free == true` and `private_tmp_dir_symlink_free == true`.
        let priv_tmp = root.join("priv");
        fs::create_dir_all(&priv_tmp).unwrap();
        fs::write(priv_tmp.join(".shardc-jobserver.fifo"), b"flat").unwrap();
        let mut cfg = base_test_config(&root);
        cfg.allow_tier2 = false;
        fs::create_dir_all(&cfg.manifest_dir).unwrap();
        fs::create_dir_all(&cfg.out_dir).unwrap();

        let mut state = ObserverState::new(&cfg, priv_tmp.clone());
        assert!(state.out_dir_fd.is_some());
        assert!(state.private_tmp_dir_fd.is_some());
        assert!(state.out_dir_symlink_free);
        assert!(state.private_tmp_dir_symlink_free);

        // 2. `out_dir` containing a subdirectory or symlink initializes `out_dir_symlink_free == false`.
        let sub_dir_root = root.join("with_subdir");
        let sub_priv = sub_dir_root.join("priv");
        fs::create_dir_all(&sub_priv).unwrap();
        let sub_cfg = base_test_config(&sub_dir_root);
        fs::create_dir_all(&sub_cfg.manifest_dir).unwrap();
        fs::create_dir_all(sub_cfg.out_dir.join("nested")).unwrap();
        let sub_state = ObserverState::new(&sub_cfg, sub_priv);
        assert!(sub_state.out_dir_fd.is_some());
        assert!(!sub_state.out_dir_symlink_free);
        assert!(sub_state.private_tmp_dir_symlink_free);

        let sym_root = root.join("with_symlink");
        let sym_priv = sym_root.join("priv");
        fs::create_dir_all(&sym_priv).unwrap();
        let sym_cfg = base_test_config(&sym_root);
        fs::create_dir_all(&sym_cfg.manifest_dir).unwrap();
        fs::create_dir_all(&sym_cfg.out_dir).unwrap();
        symlink("/etc/passwd", sym_cfg.out_dir.join("escape")).unwrap();
        let sym_state = ObserverState::new(&sym_cfg, sym_priv);
        assert!(sym_state.out_dir_fd.is_some());
        assert!(!sym_state.out_dir_symlink_free);
        assert!(sym_state.private_tmp_dir_symlink_free);

        // 3. Calling `mark_scratch_may_contain_symlinks()` flips both to `false`, and a
        //    subsequent read of a symlink escaping `out_dir` falls back to
        //    `verify_rel_beneath_no_symlinks` -> `resolve_path_components` and disqualifies in Tier-1.
        let escape_link = cfg.out_dir.join("escape");
        symlink("/etc/passwd", &escape_link).unwrap();
        state.mark_scratch_may_contain_symlinks();
        assert!(!state.out_dir_symlink_free);
        assert!(!state.private_tmp_dir_symlink_free);
        assert_eq!(
            state.try_fast_observe_path_op(
                1,
                Path::new("/"),
                &escape_link,
                AccessKind::ReadOrStat {
                    follow_symlinks: true,
                },
                false,
            ),
            None
        );
        state.observe_path_op_with_tty_ctx(
            1,
            1,
            Path::new("/"),
            &escape_link,
            AccessKind::ReadOrStat {
                follow_symlinks: true,
            },
            TtyPathContext::OpenReadOnly,
            false,
        );
        assert!(matches!(
            state.disqualified,
            Some(DisqualificationReason::ExternalDependencyInTier1Only(_))
        ));
        assert!(!state.out_dir_symlink_free);
        assert!(!state.private_tmp_dir_symlink_free);

        // 4. Cross-root `observe_dual_path_mutation` in BOTH directions (`private_tmp_dir -> out_dir`
        //    and `out_dir -> private_tmp_dir`, modeling `RENAME_EXCHANGE`) flips `out_dir_symlink_free`
        //    to `false`.
        let dir_a_root = root.join("cross_a");
        let dir_a_priv = dir_a_root.join("priv");
        fs::create_dir_all(&dir_a_priv).unwrap();
        let cfg_a = base_test_config(&dir_a_root);
        fs::create_dir_all(&cfg_a.manifest_dir).unwrap();
        fs::create_dir_all(&cfg_a.out_dir).unwrap();
        let mut state_a = ObserverState::new(&cfg_a, dir_a_priv.clone());
        assert!(state_a.out_dir_symlink_free);
        assert!(state_a.private_tmp_dir_symlink_free);
        state_a.observe_dual_path_mutation(
            1,
            1,
            Path::new("/"),
            &dir_a_priv.join("src"),
            false,
            Path::new("/"),
            &cfg_a.out_dir.join("dst"),
            true,
        );
        assert!(!state_a.is_disqualified());
        assert!(!state_a.out_dir_symlink_free);
        assert!(!state_a.private_tmp_dir_symlink_free);

        let dir_b_root = root.join("cross_b");
        let dir_b_priv = dir_b_root.join("priv");
        fs::create_dir_all(&dir_b_priv).unwrap();
        let cfg_b = base_test_config(&dir_b_root);
        fs::create_dir_all(&cfg_b.manifest_dir).unwrap();
        fs::create_dir_all(&cfg_b.out_dir).unwrap();
        let mut state_b = ObserverState::new(&cfg_b, dir_b_priv.clone());
        assert!(state_b.out_dir_symlink_free);
        assert!(state_b.private_tmp_dir_symlink_free);
        state_b.observe_dual_path_mutation(
            1,
            1,
            Path::new("/"),
            &cfg_b.out_dir.join("src"),
            false,
            Path::new("/"),
            &dir_b_priv.join("dst"),
            true,
        );
        assert!(!state_b.is_disqualified());
        assert!(!state_b.out_dir_symlink_free);
        assert!(!state_b.private_tmp_dir_symlink_free);
    }

    #[test]
    fn immutable_read_fast_map_caches_nofollow_under_outer_path_only() {
        let td = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        assert!(
            !td.path().starts_with("/tmp"),
            "tempdir_in(current_dir) must not live under /tmp: {}",
            td.path().display()
        );
        let root = fs::canonicalize(td.path()).unwrap();
        let dep_root = root.join("dep_root");
        fs::create_dir_all(&dep_root).unwrap();
        let tool = dep_root.join("gcc");
        fs::write(&tool, b"#!/bin/sh\n").unwrap();

        let priv_tmp = root.join("priv");
        fs::create_dir_all(&priv_tmp).unwrap();
        let mut cfg = base_test_config(&root);
        fs::create_dir_all(&cfg.manifest_dir).unwrap();
        fs::create_dir_all(&cfg.out_dir).unwrap();
        cfg.relocatable_dep_roots = vec![("DEP_TEST_ROOT".to_string(), dep_root.clone())];
        cfg.outer_path_entries = vec![dep_root];

        let mut state = ObserverState::new(&cfg, priv_tmp);

        // `follow_symlinks: true` under outer_path_entries must NOT be cached.
        assert_eq!(
            state.observe_path_op_with_tty_ctx(
                1,
                1,
                Path::new("/"),
                &tool,
                AccessKind::ReadOrStat {
                    follow_symlinks: true,
                },
                TtyPathContext::OpenReadOnly,
                false,
            ),
            SyscallReply::Continue
        );
        assert_eq!(
            state.immutable_read_fast_map.get(tool.as_os_str()).copied(),
            None
        );

        // `follow_symlinks: false` under outer_path_entries IS cached with FAST_READ_NOFOLLOW only.
        assert_eq!(
            state.observe_path_op_with_tty_ctx(
                1,
                1,
                Path::new("/"),
                &tool,
                AccessKind::ReadOrStat {
                    follow_symlinks: false,
                },
                TtyPathContext::MetadataProbe,
                false,
            ),
            SyscallReply::Continue
        );
        assert_eq!(
            state.immutable_read_fast_map.get(tool.as_os_str()).copied(),
            Some(FAST_READ_NOFOLLOW)
        );
        assert_eq!(
            state.try_fast_observe_path_op(
                1,
                Path::new("/"),
                &tool,
                AccessKind::ReadOrStat {
                    follow_symlinks: false,
                },
                false,
            ),
            Some(SyscallReply::Continue)
        );
        assert_eq!(
            state.try_fast_observe_path_op(
                1,
                Path::new("/"),
                &tool,
                AccessKind::ReadOrStat {
                    follow_symlinks: true,
                },
                false,
            ),
            None
        );
    }

    #[test]
    fn manifest_dir_symlink_free_startup_and_fast_path() {
        let td = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let root = fs::canonicalize(td.path()).unwrap();

        // 1. Clean `manifest_dir` (with nested subdir + file) sets `manifest_dir_symlink_free == true`
        //    and hits `try_fast_observe_path_op` for both relative and absolute ReadOrStat/DirListing,
        //    while missing for Mutation and Exec.
        let clean_root = root.join("clean");
        let clean_priv = clean_root.join("priv");
        fs::create_dir_all(&clean_priv).unwrap();
        let clean_cfg = base_test_config(&clean_root);
        let sub = clean_cfg.manifest_dir.join("sub");
        fs::create_dir_all(&sub).unwrap();
        let file_h = sub.join("file.h");
        fs::write(&file_h, b"// ok\n").unwrap();
        fs::create_dir_all(&clean_cfg.out_dir).unwrap();

        let mut clean_state = ObserverState::new(&clean_cfg, clean_priv);
        assert!(clean_state.manifest_dir_symlink_free);
        assert_eq!(
            clean_state.try_fast_observe_path_op(
                1,
                &clean_cfg.manifest_dir,
                Path::new("sub/file.h"),
                AccessKind::ReadOrStat {
                    follow_symlinks: true,
                },
                false,
            ),
            Some(SyscallReply::Continue)
        );
        assert_eq!(
            clean_state.try_fast_observe_path_op(
                1,
                Path::new("/"),
                &file_h,
                AccessKind::ReadOrStat {
                    follow_symlinks: false,
                },
                false,
            ),
            Some(SyscallReply::Continue)
        );
        assert_eq!(
            clean_state.try_fast_observe_path_op(
                1,
                Path::new("/"),
                &sub,
                AccessKind::DirListing,
                false,
            ),
            Some(SyscallReply::Continue)
        );
        assert_eq!(
            clean_state.try_fast_observe_path_op(
                1,
                &clean_cfg.manifest_dir,
                Path::new("sub/file.h"),
                AccessKind::Mutation {
                    follow_symlinks: true,
                },
                false,
            ),
            None
        );
        assert_eq!(
            clean_state.try_fast_observe_path_op(
                1,
                &clean_cfg.manifest_dir,
                Path::new("sub/file.h"),
                AccessKind::Exec,
                false,
            ),
            None
        );

        // 5. `mark_scratch_may_contain_symlinks()` keeps `manifest_dir_symlink_free == true`,
        //    while `disqualify(...)` clears it to `false`.
        clean_state.mark_scratch_may_contain_symlinks();
        assert!(clean_state.manifest_dir_symlink_free);
        clean_state.disqualify(DisqualificationReason::NonZeroExit(1));
        assert!(!clean_state.manifest_dir_symlink_free);

        // 2. `manifest_dir` containing a nested symlink sets `manifest_dir_symlink_free == false`.
        let sym_root = root.join("sym_inside");
        let sym_priv = sym_root.join("priv");
        fs::create_dir_all(&sym_priv).unwrap();
        let sym_cfg = base_test_config(&sym_root);
        fs::create_dir_all(sym_cfg.manifest_dir.join("sub")).unwrap();
        fs::create_dir_all(&sym_cfg.out_dir).unwrap();
        symlink("/etc/passwd", sym_cfg.manifest_dir.join("sub/link")).unwrap();
        let sym_state = ObserverState::new(&sym_cfg, sym_priv);
        assert!(!sym_state.manifest_dir_symlink_free);

        // 3. `manifest_dir` containing a `.git` file or dir sets `manifest_dir_symlink_free == false`.
        let git_file_root = root.join("git_file");
        let git_file_priv = git_file_root.join("priv");
        fs::create_dir_all(&git_file_priv).unwrap();
        let git_file_cfg = base_test_config(&git_file_root);
        fs::create_dir_all(&git_file_cfg.manifest_dir).unwrap();
        fs::create_dir_all(&git_file_cfg.out_dir).unwrap();
        fs::write(git_file_cfg.manifest_dir.join(".git"), b"gitdir: ../.git\n").unwrap();
        let git_file_state = ObserverState::new(&git_file_cfg, git_file_priv);
        assert!(!git_file_state.manifest_dir_symlink_free);

        let git_dir_root = root.join("git_dir");
        let git_dir_priv = git_dir_root.join("priv");
        fs::create_dir_all(&git_dir_priv).unwrap();
        let git_dir_cfg = base_test_config(&git_dir_root);
        fs::create_dir_all(git_dir_cfg.manifest_dir.join(".git")).unwrap();
        fs::create_dir_all(&git_dir_cfg.out_dir).unwrap();
        let git_dir_state = ObserverState::new(&git_dir_cfg, git_dir_priv);
        assert!(!git_dir_state.manifest_dir_symlink_free);

        // 4. Overlap with mutable roots and symlinked parent all set `manifest_dir_symlink_free == false`.
        // 4a. `manifest_dir` nested inside `out_dir`.
        let nested_in_out_root = root.join("nested_in_out");
        let nested_in_out_priv = nested_in_out_root.join("priv");
        fs::create_dir_all(&nested_in_out_priv).unwrap();
        let mut nested_in_out_cfg = base_test_config(&nested_in_out_root);
        nested_in_out_cfg.manifest_dir = nested_in_out_cfg.out_dir.join("manifest");
        fs::create_dir_all(&nested_in_out_cfg.manifest_dir).unwrap();
        let nested_in_out_state = ObserverState::new(&nested_in_out_cfg, nested_in_out_priv);
        assert!(!nested_in_out_state.manifest_dir_symlink_free);

        // 4b. `out_dir` nested inside `manifest_dir` (Cargo default `<manifest_dir>/target/.../out`).
        let out_in_manifest_root = root.join("out_in_manifest");
        let out_in_manifest_priv = out_in_manifest_root.join("priv");
        fs::create_dir_all(&out_in_manifest_priv).unwrap();
        let mut out_in_manifest_cfg = base_test_config(&out_in_manifest_root);
        out_in_manifest_cfg.out_dir = out_in_manifest_cfg.manifest_dir.join("target/debug/out");
        fs::create_dir_all(&out_in_manifest_cfg.out_dir).unwrap();
        let out_in_manifest_state = ObserverState::new(&out_in_manifest_cfg, out_in_manifest_priv);
        assert!(!out_in_manifest_state.manifest_dir_symlink_free);

        // 4c. `shardc_rw_dirs` overlapping `manifest_dir`.
        let rw_overlap_root = root.join("rw_overlap");
        let rw_overlap_priv = rw_overlap_root.join("priv");
        fs::create_dir_all(&rw_overlap_priv).unwrap();
        let mut rw_overlap_cfg = base_test_config(&rw_overlap_root);
        fs::create_dir_all(&rw_overlap_cfg.manifest_dir).unwrap();
        fs::create_dir_all(&rw_overlap_cfg.out_dir).unwrap();
        rw_overlap_cfg.shardc_rw_dirs.push(rw_overlap_cfg.manifest_dir.join("rw"));
        let rw_overlap_state = ObserverState::new(&rw_overlap_cfg, rw_overlap_priv);
        assert!(!rw_overlap_state.manifest_dir_symlink_free);

        // 4d. `shardc_staging_dir` overlapping `manifest_dir`.
        let staging_overlap_root = root.join("staging_overlap");
        let staging_overlap_priv = staging_overlap_root.join("priv");
        fs::create_dir_all(&staging_overlap_priv).unwrap();
        let mut staging_overlap_cfg = base_test_config(&staging_overlap_root);
        fs::create_dir_all(&staging_overlap_cfg.manifest_dir).unwrap();
        fs::create_dir_all(&staging_overlap_cfg.out_dir).unwrap();
        staging_overlap_cfg.shardc_staging_dir =
            Some(staging_overlap_cfg.manifest_dir.join("staging"));
        let staging_overlap_state = ObserverState::new(&staging_overlap_cfg, staging_overlap_priv);
        assert!(!staging_overlap_state.manifest_dir_symlink_free);

        // 4e. `daemon_socket_path` overlapping `manifest_dir`.
        let sock_overlap_root = root.join("sock_overlap");
        let sock_overlap_priv = sock_overlap_root.join("priv");
        fs::create_dir_all(&sock_overlap_priv).unwrap();
        let mut sock_overlap_cfg = base_test_config(&sock_overlap_root);
        fs::create_dir_all(&sock_overlap_cfg.manifest_dir).unwrap();
        fs::create_dir_all(&sock_overlap_cfg.out_dir).unwrap();
        sock_overlap_cfg.daemon_socket_path =
            Some(sock_overlap_cfg.manifest_dir.join("daemon.sock"));
        let sock_overlap_state = ObserverState::new(&sock_overlap_cfg, sock_overlap_priv);
        assert!(!sock_overlap_state.manifest_dir_symlink_free);

        // 4f. `manifest_dir` behind a symlinked parent.
        let parent_sym_root = root.join("parent_sym");
        let parent_sym_priv = parent_sym_root.join("priv");
        fs::create_dir_all(&parent_sym_priv).unwrap();
        let real_parent = parent_sym_root.join("real_parent");
        fs::create_dir_all(real_parent.join("manifest")).unwrap();
        let sym_parent = parent_sym_root.join("sym_parent");
        symlink(&real_parent, &sym_parent).unwrap();
        let mut parent_sym_cfg = base_test_config(&parent_sym_root);
        parent_sym_cfg.manifest_dir = sym_parent.join("manifest");
        fs::create_dir_all(&parent_sym_cfg.out_dir).unwrap();
        let parent_sym_state = ObserverState::new(&parent_sym_cfg, parent_sym_priv);
        assert!(!parent_sym_state.manifest_dir_symlink_free);

        // 6. `is_tree_symlink_and_git_free` entry limit check (3 files: false for 2, true for 3).
        let bound_dir = root.join("bound_dir");
        fs::create_dir_all(&bound_dir).unwrap();
        fs::write(bound_dir.join("a"), b"1").unwrap();
        fs::write(bound_dir.join("b"), b"2").unwrap();
        fs::write(bound_dir.join("c"), b"3").unwrap();
        assert!(!is_tree_symlink_and_git_free(&bound_dir, 2));
        assert!(is_tree_symlink_and_git_free(&bound_dir, 3));
    }

    #[test]
    fn path_is_strictly_beneath_clean_handles_edge_cases() {
        let root = Path::new("/tmp/out");
        assert!(path_is_strictly_beneath_clean(
            root,
            root,
            Path::new("conftest.c")
        ));
        assert!(path_is_strictly_beneath_clean(
            root,
            Path::new("/tmp/out/sub"),
            Path::new(".")
        ));
        assert!(path_is_strictly_beneath_clean(
            root,
            Path::new("/"),
            Path::new("/tmp/out/a/b.o")
        ));
        assert!(path_is_strictly_beneath_clean(
            root,
            Path::new("/"),
            Path::new("/tmp/out//a")
        ));

        assert!(!path_is_strictly_beneath_clean(root, root, Path::new("")));
        assert!(!path_is_strictly_beneath_clean(root, root, Path::new(".")));
        assert!(!path_is_strictly_beneath_clean(
            root,
            root,
            Path::new("./.")
        ));
        assert!(!path_is_strictly_beneath_clean(
            root,
            Path::new("/tmp/out/."),
            Path::new(".")
        ));
        assert!(!path_is_strictly_beneath_clean(
            root,
            Path::new("/"),
            Path::new("/tmp/out")
        ));
        assert!(!path_is_strictly_beneath_clean(
            root,
            Path::new("/"),
            Path::new("/tmp/out/")
        ));
        assert!(!path_is_strictly_beneath_clean(
            root,
            Path::new("/"),
            Path::new("/tmp/out/.")
        ));
        assert!(!path_is_strictly_beneath_clean(
            root,
            Path::new("/"),
            Path::new("/tmp/out2/foo")
        ));
        assert!(!path_is_strictly_beneath_clean(
            root,
            root,
            Path::new("../escape")
        ));
        assert!(!path_is_strictly_beneath_clean(
            root,
            root,
            Path::new("sub/.git/HEAD")
        ));
        assert!(!path_is_strictly_beneath_clean(
            root,
            Path::new("/tmp/out/.git"),
            Path::new("HEAD")
        ));
        assert!(!path_is_strictly_beneath_clean(
            Path::new("/"),
            Path::new("/"),
            Path::new("tmp/out/foo")
        ));
    }

    #[test]
    fn is_fast_root_safe_rejects_outer_path_and_special_overlaps() {
        let outer = vec![PathBuf::from("/usr/bin")];
        assert!(!is_fast_root_safe(Path::new("/"), &outer));
        assert!(!is_fast_root_safe(Path::new("/dev"), &outer));
        assert!(!is_fast_root_safe(Path::new("/etc"), &outer));
        assert!(!is_fast_root_safe(Path::new("/usr/bin"), &outer));
        assert!(!is_fast_root_safe(Path::new("/usr/bin/sub"), &outer));
        assert!(!is_fast_root_safe(Path::new("/usr"), &outer));
        assert!(is_fast_root_safe(Path::new("/tmp/out"), &outer));

        // Verify `observe_path_op_with_tty_ctx` with `AccessKind::Mutation` strictly beneath
        // `manifest_dir` still disqualifies, while the same under `out_dir` succeeds.
        let td = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let root = fs::canonicalize(td.path()).unwrap();
        let priv_tmp = root.join("priv");
        fs::create_dir_all(&priv_tmp).unwrap();
        let cfg = base_test_config(&root);
        fs::create_dir_all(&cfg.manifest_dir).unwrap();
        fs::create_dir_all(&cfg.out_dir).unwrap();

        let mut out_state = ObserverState::new(&cfg, priv_tmp.clone());
        assert!(out_state.out_dir_symlink_free);
        assert!(out_state.out_dir_fast_root_safe);
        assert!(out_state.manifest_dir_symlink_free);
        assert!(out_state.manifest_dir_fast_root_safe);
        assert_eq!(
            out_state.observe_path_op_with_tty_ctx(
                1,
                1,
                &cfg.out_dir,
                Path::new("generated.c"),
                AccessKind::Mutation {
                    follow_symlinks: true,
                },
                TtyPathContext::OpenWriteOrCreate,
                false,
            ),
            SyscallReply::Continue
        );
        assert!(!out_state.is_disqualified());

        let mut manifest_state = ObserverState::new(&cfg, priv_tmp);
        assert!(manifest_state.manifest_dir_symlink_free);
        assert!(manifest_state.manifest_dir_fast_root_safe);
        assert_eq!(
            manifest_state.observe_path_op_with_tty_ctx(
                1,
                1,
                &cfg.manifest_dir,
                Path::new("dirty.c"),
                AccessKind::Mutation {
                    follow_symlinks: true,
                },
                TtyPathContext::OpenWriteOrCreate,
                false,
            ),
            SyscallReply::Continue
        );
        assert!(matches!(
            manifest_state.disqualified,
            Some(DisqualificationReason::SideEffectOutsideOutDir(_))
        ));
    }

    #[test]
    fn volatile_proc_telemetry_files_are_exempt_from_external_deps() {
        let td = tempfile::tempdir().unwrap();
        let root = td.path();
        let priv_tmp = root.join("private_tmp");
        fs::create_dir_all(&priv_tmp).unwrap();
        let cfg = base_test_config(root);

        let mut state = ObserverState::new(&cfg, priv_tmp.clone());
        for p in [
            "/proc/meminfo",
            "/proc/stat",
            "/proc/loadavg",
            "/proc/uptime",
        ] {
            let reply = state.observe_path_op(
                100,
                100,
                Path::new("/"),
                Path::new(p),
                AccessKind::ReadOrStat {
                    follow_symlinks: true,
                },
                false,
                false,
            );
            assert_eq!(reply, SyscallReply::Continue);
        }
        let (outcome, _) = state.finish(0);
        assert!(
            matches!(
                outcome,
                ObservedOutcome::Qualified {
                    tier: ObservedTier::Tier1Portable,
                    ref external_deps,
                } if external_deps.is_empty()
            ),
            "volatile /proc telemetry files must be exempt, got {outcome:?}"
        );

        let mut non_exempt_state = ObserverState::new(&cfg, priv_tmp);
        let reply = non_exempt_state.observe_path_op(
            100,
            100,
            Path::new("/"),
            Path::new("/proc/filesystems"),
            AccessKind::ReadOrStat {
                follow_symlinks: true,
            },
            false,
            false,
        );
        assert_eq!(reply, SyscallReply::Continue);
        let (non_exempt_outcome, _) = non_exempt_state.finish(0);
        assert!(
            matches!(
                non_exempt_outcome,
                ObservedOutcome::Qualified {
                    tier: ObservedTier::Tier2Observed,
                    ref external_deps,
                } if external_deps.iter().any(|obs| matches!(
                    obs,
                    RawExternalObs::FileExists {
                        spec: ObservedPathSpec::Absolute(p),
                        ..
                    } | RawExternalObs::PathMissing {
                        spec: ObservedPathSpec::Absolute(p),
                        ..
                    } if p == Path::new("/proc/filesystems")
                ))
            ),
            "non-exempt /proc/filesystems must still be recorded, got {non_exempt_outcome:?}"
        );
    }

    fn write_dummy_elf_exe(path: &Path) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, b"\x7fELF\x02\x01\x01\x00").unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn failed_git_probe_allowed_when_enabled_handles_path_misses_and_exits_nonzero() {
        let td = tempfile::tempdir().unwrap();
        let root = td.path();
        let priv_tmp = root.join("private_tmp");
        let mut cfg = base_test_config(root);
        cfg.allow_tier2 = false;
        cfg.allow_failed_git_probe = true;
        fs::create_dir_all(&cfg.manifest_dir).unwrap();
        fs::create_dir_all(&cfg.out_dir).unwrap();
        fs::create_dir_all(&priv_tmp).unwrap();

        let bin_dir = root.join("bin_dir");
        let git_bin = bin_dir.join("git");
        write_dummy_elf_exe(&git_bin);
        let missing_git = root.join("missing_dir/git");

        let mut state = ObserverState::new(&cfg, priv_tmp);
        let git_tgid = 200;

        // Missing $PATH probe on git_tgid is ignored without polluting external_deps.
        state.observe_exec(
            git_tgid,
            git_tgid,
            Path::new("/"),
            &missing_git,
            Some(&cfg.manifest_dir),
            None,
        );
        assert!(!state.is_disqualified());
        assert!(state.pending_failed_git_tgids.is_empty());

        // Real ELF git executable marks git_tgid pending.
        state.observe_exec(
            git_tgid,
            git_tgid,
            Path::new("/"),
            &git_bin,
            Some(&cfg.manifest_dir),
            None,
        );
        assert!(!state.is_disqualified());
        assert!(state.pending_failed_git_tgids.contains(&git_tgid));

        // Fast path must return None while a pending git probe exists.
        assert!(
            state
                .try_fast_observe_path_op(
                    git_tgid,
                    &cfg.manifest_dir,
                    Path::new("Cargo.toml"),
                    AccessKind::ReadOrStat {
                        follow_symlinks: true,
                    },
                    false,
                )
                .is_none()
        );

        // ReadOrStat probes on missing .git paths (manifest, nested HEAD, parent) and /etc/gitconfig
        // stay allowed and do not pollute external_deps.
        let parent_dir = cfg.manifest_dir.parent().unwrap().to_path_buf();
        for probe_path in [
            cfg.manifest_dir.join(".git"),
            cfg.manifest_dir.join(".git/HEAD"),
            parent_dir.join(".git"),
            PathBuf::from("/etc/gitconfig"),
        ] {
            let reply = state.observe_path_op(
                git_tgid,
                git_tgid,
                Path::new("/"),
                &probe_path,
                AccessKind::ReadOrStat {
                    follow_symlinks: true,
                },
                false,
                false,
            );
            assert_eq!(reply, SyscallReply::Continue);
            assert!(!state.is_disqualified(), "unexpected disq on {probe_path:?}");
        }

        // `openat("/dev/null", O_RDWR)` (Mutation) is allowed without polluting external_deps.
        let reply = state.observe_path_op(
            git_tgid,
            git_tgid,
            Path::new("/"),
            Path::new("/dev/null"),
            AccessKind::Mutation {
                follow_symlinks: true,
            },
            false,
            false,
        );
        assert_eq!(reply, SyscallReply::Continue);
        assert!(!state.is_disqualified(), "unexpected disq on /dev/null Mutation");

        state.observe_process_exit(git_tgid, 128);
        assert!(state.pending_failed_git_tgids.is_empty());

        let (outcome, _stats) = state.finish(0);
        match outcome {
            ObservedOutcome::Qualified {
                tier,
                external_deps,
            } => {
                assert_eq!(tier, ObservedTier::Tier1Portable);
                assert!(
                    external_deps.is_empty(),
                    "expected empty external_deps, got {external_deps:?}"
                );
            }
            other => panic!("expected Tier1Portable, got {other:?}"),
        }
    }

    #[test]
    fn failed_git_probe_disqualifies_on_exit_zero_missing_exit_existing_dot_git_mutation_shebang_or_symlink() {
        // 1. exit_code == 0 disqualifies.
        {
            let td = tempfile::tempdir().unwrap();
            let root = td.path();
            let priv_tmp = root.join("private_tmp");
            let mut cfg = base_test_config(root);
            cfg.allow_failed_git_probe = true;
            fs::create_dir_all(&cfg.manifest_dir).unwrap();
            fs::create_dir_all(&cfg.out_dir).unwrap();
            fs::create_dir_all(&priv_tmp).unwrap();
            let git_bin = root.join("bin/git");
            write_dummy_elf_exe(&git_bin);

            let mut state = ObserverState::new(&cfg, priv_tmp);
            state.observe_exec(201, 201, Path::new("/"), &git_bin, Some(&cfg.manifest_dir), None);
            state.observe_process_exit(201, 0);
            assert!(matches!(
                state.finish(0).0,
                ObservedOutcome::Disqualified(DisqualificationReason::VcsOrNestedCargo(_))
            ));
        }

        // 2. Missing exit before finish() disqualifies.
        {
            let td = tempfile::tempdir().unwrap();
            let root = td.path();
            let priv_tmp = root.join("private_tmp");
            let mut cfg = base_test_config(root);
            cfg.allow_failed_git_probe = true;
            fs::create_dir_all(&cfg.manifest_dir).unwrap();
            fs::create_dir_all(&cfg.out_dir).unwrap();
            fs::create_dir_all(&priv_tmp).unwrap();
            let git_bin = root.join("bin/git");
            write_dummy_elf_exe(&git_bin);

            let mut state = ObserverState::new(&cfg, priv_tmp);
            state.observe_exec(202, 202, Path::new("/"), &git_bin, Some(&cfg.manifest_dir), None);
            assert!(matches!(
                state.finish(0).0,
                ObservedOutcome::Disqualified(DisqualificationReason::VcsOrNestedCargo(_))
            ));
        }

        // 3a. Existing .git directory in manifest_dir disqualifies on exec.
        {
            let td = tempfile::tempdir().unwrap();
            let root = td.path();
            let priv_tmp = root.join("private_tmp");
            let mut cfg = base_test_config(root);
            cfg.allow_failed_git_probe = true;
            fs::create_dir_all(cfg.manifest_dir.join(".git")).unwrap();
            fs::create_dir_all(&cfg.out_dir).unwrap();
            fs::create_dir_all(&priv_tmp).unwrap();
            let git_bin = root.join("bin/git");
            write_dummy_elf_exe(&git_bin);

            let mut state = ObserverState::new(&cfg, priv_tmp);
            state.observe_exec(203, 203, Path::new("/"), &git_bin, Some(&cfg.manifest_dir), None);
            assert!(matches!(
                state.finish(0).0,
                ObservedOutcome::Disqualified(DisqualificationReason::VcsOrNestedCargo(_))
            ));
        }

        // 3b. Existing .git regular file in ancestor disqualifies on exec.
        {
            let td = tempfile::tempdir().unwrap();
            let root = td.path();
            let priv_tmp = root.join("private_tmp");
            let mut cfg = base_test_config(root);
            cfg.allow_failed_git_probe = true;
            fs::create_dir_all(&cfg.manifest_dir).unwrap();
            fs::create_dir_all(&cfg.out_dir).unwrap();
            fs::create_dir_all(&priv_tmp).unwrap();
            fs::write(root.join(".git"), b"gitdir: /somewhere\n").unwrap();
            let git_bin = root.join("bin/git");
            write_dummy_elf_exe(&git_bin);

            let mut state = ObserverState::new(&cfg, priv_tmp);
            state.observe_exec(204, 204, Path::new("/"), &git_bin, Some(&cfg.manifest_dir), None);
            assert!(matches!(
                state.finish(0).0,
                ObservedOutcome::Disqualified(DisqualificationReason::VcsOrNestedCargo(_))
            ));
        }

        // 3c. Existing .git file probed while pending disqualifies.
        {
            let td = tempfile::tempdir().unwrap();
            let root = td.path();
            let priv_tmp = root.join("private_tmp");
            let mut cfg = base_test_config(root);
            cfg.allow_failed_git_probe = true;
            fs::create_dir_all(&cfg.manifest_dir).unwrap();
            fs::create_dir_all(&cfg.out_dir).unwrap();
            fs::create_dir_all(&priv_tmp).unwrap();
            let other_git = root.join("other/.git");
            fs::create_dir_all(other_git.parent().unwrap()).unwrap();
            fs::write(&other_git, b"gitdir: /x\n").unwrap();
            let git_bin = root.join("bin/git");
            write_dummy_elf_exe(&git_bin);

            let mut state = ObserverState::new(&cfg, priv_tmp);
            state.observe_exec(205, 205, Path::new("/"), &git_bin, Some(&cfg.manifest_dir), None);
            state.observe_path_op(
                205,
                205,
                Path::new("/"),
                &other_git,
                AccessKind::ReadOrStat {
                    follow_symlinks: true,
                },
                false,
                false,
            );
            state.observe_process_exit(205, 128);
            assert!(matches!(
                state.finish(0).0,
                ObservedOutcome::Disqualified(DisqualificationReason::VcsOrNestedCargo(_))
            ));
        }

        // 4. Mutation in out_dir while pending disqualifies.
        {
            let td = tempfile::tempdir().unwrap();
            let root = td.path();
            let priv_tmp = root.join("private_tmp");
            let mut cfg = base_test_config(root);
            cfg.allow_failed_git_probe = true;
            fs::create_dir_all(&cfg.manifest_dir).unwrap();
            fs::create_dir_all(&cfg.out_dir).unwrap();
            fs::create_dir_all(&priv_tmp).unwrap();
            let git_bin = root.join("bin/git");
            write_dummy_elf_exe(&git_bin);

            let mut state = ObserverState::new(&cfg, priv_tmp);
            state.observe_exec(206, 206, Path::new("/"), &git_bin, Some(&cfg.manifest_dir), None);
            state.observe_path_op(
                206,
                206,
                &cfg.out_dir,
                Path::new("touched.txt"),
                AccessKind::Mutation {
                    follow_symlinks: true,
                },
                false,
                false,
            );
            state.observe_process_exit(206, 128);
            assert!(matches!(
                state.finish(0).0,
                ObservedOutcome::Disqualified(DisqualificationReason::VcsOrNestedCargo(_))
            ));
        }

        // 4b. Mutation via symlink to non-/dev/null and restricted_openat2_resolve /dev/null disqualify.
        {
            let td = tempfile::tempdir().unwrap();
            let root = td.path();
            let priv_tmp = root.join("private_tmp");
            let mut cfg = base_test_config(root);
            cfg.allow_failed_git_probe = true;
            fs::create_dir_all(&cfg.manifest_dir).unwrap();
            fs::create_dir_all(&cfg.out_dir).unwrap();
            fs::create_dir_all(&priv_tmp).unwrap();
            let git_bin = root.join("bin/git");
            write_dummy_elf_exe(&git_bin);
            let real_target = cfg.out_dir.join("real.txt");
            fs::write(&real_target, b"x").unwrap();
            let sym_null = cfg.out_dir.join("fake_null");
            std::os::unix::fs::symlink(&real_target, &sym_null).unwrap();

            let mut state = ObserverState::new(&cfg, priv_tmp.clone());
            state.observe_exec(2061, 2061, Path::new("/"), &git_bin, Some(&cfg.manifest_dir), None);
            state.observe_path_op(
                2061,
                2061,
                Path::new("/"),
                &sym_null,
                AccessKind::Mutation {
                    follow_symlinks: true,
                },
                false,
                false,
            );
            state.observe_process_exit(2061, 128);
            assert!(matches!(
                state.finish(0).0,
                ObservedOutcome::Disqualified(DisqualificationReason::VcsOrNestedCargo(_))
            ));

            let mut state_openat2 = ObserverState::new(&cfg, priv_tmp.clone());
            state_openat2.observe_exec(2062, 2062, Path::new("/"), &git_bin, Some(&cfg.manifest_dir), None);
            state_openat2.observe_path_op(
                2062,
                2062,
                Path::new("/"),
                Path::new("/dev/null"),
                AccessKind::Mutation {
                    follow_symlinks: true,
                },
                false,
                true,
            );
            state_openat2.observe_process_exit(2062, 128);
            assert!(matches!(
                state_openat2.finish(0).0,
                ObservedOutcome::Disqualified(DisqualificationReason::VcsOrNestedCargo(_))
            ));

            let mut state_dir = ObserverState::new(&cfg, priv_tmp);
            state_dir.observe_exec(2063, 2063, Path::new("/"), &git_bin, Some(&cfg.manifest_dir), None);
            state_dir.observe_path_op(
                2063,
                2063,
                Path::new("/"),
                &cfg.manifest_dir,
                AccessKind::DirListing,
                false,
                false,
            );
            state_dir.observe_process_exit(2063, 128);
            assert!(matches!(
                state_dir.finish(0).0,
                ObservedOutcome::Disqualified(DisqualificationReason::VcsOrNestedCargo(_))
            ));
        }

        // 5. `#!` wrapper script named `git` disqualifies.
        {
            let td = tempfile::tempdir().unwrap();
            let root = td.path();
            let priv_tmp = root.join("private_tmp");
            let mut cfg = base_test_config(root);
            cfg.allow_failed_git_probe = true;
            fs::create_dir_all(&cfg.manifest_dir).unwrap();
            fs::create_dir_all(&cfg.out_dir).unwrap();
            fs::create_dir_all(&priv_tmp).unwrap();
            let git_script = root.join("bin/git");
            fs::create_dir_all(git_script.parent().unwrap()).unwrap();
            fs::write(&git_script, b"#!/bin/sh\nexit 1\n").unwrap();
            fs::set_permissions(&git_script, fs::Permissions::from_mode(0o755)).unwrap();

            let mut state = ObserverState::new(&cfg, priv_tmp);
            state.observe_exec(207, 207, Path::new("/"), &git_script, Some(&cfg.manifest_dir), None);
            assert!(matches!(
                state.finish(0).0,
                ObservedOutcome::Disqualified(DisqualificationReason::VcsOrNestedCargo(_))
            ));
        }

        // 6. Symlink `git -> fake_tool` disqualifies.
        {
            let td = tempfile::tempdir().unwrap();
            let root = td.path();
            let priv_tmp = root.join("private_tmp");
            let mut cfg = base_test_config(root);
            cfg.allow_failed_git_probe = true;
            fs::create_dir_all(&cfg.manifest_dir).unwrap();
            fs::create_dir_all(&cfg.out_dir).unwrap();
            fs::create_dir_all(&priv_tmp).unwrap();
            let fake_tool = root.join("bin/fake_tool");
            write_dummy_elf_exe(&fake_tool);
            let git_link = root.join("bin/git");
            symlink(&fake_tool, &git_link).unwrap();

            let mut state = ObserverState::new(&cfg, priv_tmp);
            state.observe_exec(208, 208, Path::new("/"), &git_link, Some(&cfg.manifest_dir), None);
            assert!(matches!(
                state.finish(0).0,
                ObservedOutcome::Disqualified(DisqualificationReason::VcsOrNestedCargo(_))
            ));
        }
    }

    #[test]
    fn failed_git_probe_disabled_by_default_still_disqualifies() {
        let td = tempfile::tempdir().unwrap();
        let root = td.path();
        let priv_tmp = root.join("private_tmp");
        let cfg = base_test_config(root);
        assert!(!cfg.allow_failed_git_probe);
        fs::create_dir_all(&cfg.manifest_dir).unwrap();
        fs::create_dir_all(&cfg.out_dir).unwrap();
        fs::create_dir_all(&priv_tmp).unwrap();
        let git_bin = root.join("bin/git");
        write_dummy_elf_exe(&git_bin);

        let mut state = ObserverState::new(&cfg, priv_tmp);
        state.observe_exec(
            209,
            209,
            Path::new("/"),
            &git_bin,
            Some(&cfg.manifest_dir),
            None,
        );
        assert!(matches!(
            state.finish(0).0,
            ObservedOutcome::Disqualified(DisqualificationReason::VcsOrNestedCargo(_))
        ));
    }
}
