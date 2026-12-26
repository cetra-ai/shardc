use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::PathBuf;

/// Environment variable injected into the observed child so nested `shardc`
/// invocations (`RUSTC_WRAPPER`, `RUSTDOC`, `cc_wrap`, trampolines) fast-bypass
/// config/daemon-spawn inside the seccomp filter.
pub const ENV_IN_BUILD_SCRIPT_OBSERVER: &str = "SHARDC_IN_BUILD_SCRIPT_OBSERVER";

/// Decoupled external observation bounds (§2.3 Rule 6).
/// Note: `DirExists` and `SymlinkTarget` count toward `MAX_EXTERNAL_EXISTING_FILES`
/// so runaway `stat`-dir / `lstat` loops cannot bypass `UnboundedExternalScan`.
pub const MAX_EXTERNAL_EXISTING_FILES: usize = 8_192;
pub const MAX_EXTERNAL_MISSING_PATHS: usize = 16_384;
pub const MAX_EXTERNAL_DIR_LISTINGS: usize = 128;
pub const MAX_EXTERNAL_DIR_LISTING_ENTRIES: usize = 4_096;
pub const MAX_BINFMT_SCRIPT_RECURSION: usize = 4;
pub const MAX_SYMLINK_DEPTH: usize = 40;
pub const MAX_TRACEE_PATH_BYTES: usize = 4_096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObserverSupportStatus {
    Supported,
    UnsupportedPlatform,
    Unavailable(String),
}

/// Configuration of tracked, allowed, and exempted paths passed to the observer.
#[derive(Debug, Clone)]
pub struct ObserverConfig {
    /// Crate's immutable `CARGO_MANIFEST_DIR` (read-only allowed; writes disqualified).
    pub manifest_dir: PathBuf,
    /// Crate's `OUT_DIR` (read/write scratch & outputs).
    pub out_dir: PathBuf,
    /// Parent directory under `<data_dir>/client/tmp` where a fresh per-run
    /// private `TMPDIR` (`<private_tmp_parent>/<uuid>`) will be created and cleaned up.
    pub private_tmp_parent: PathBuf,
    /// Path to the real build-script binary (`<stem>.shardc-real`).
    pub real_binary_path: PathBuf,
    /// Active `$RUSTC` sysroot / toolchain root (read-only allowed for probes;
    /// also used to scope `$RUSTC`-only exemptions like `libz.so.1*` and `/dev/tty`).
    pub rustc_sysroot: Option<PathBuf>,
    /// Cargo-injected host target profile library dirs (`<host_profile>/deps`, `<host_profile>`),
    /// derived from the trampoline's host `.../build/` parent.
    pub cargo_host_target_lib_dirs: Vec<PathBuf>,
    /// Relocatable `DEP_<LINKS>_<KEY>` roots: `(env_key, abs_root_path)`.
    /// Tracked (NOT exempted): accesses promote to `Tier2Observed` and record
    /// `ObservedPathSpec::DepRoot { env_key, rel_path }`.
    pub relocatable_dep_roots: Vec<(String, PathBuf)>,
    /// Exempted `shardc` read-only paths (`shardc` exe, `SHARDC_CONFIG`, config dir,
    /// `auth_token_file`, `tls_ca_cert`).
    pub shardc_readonly_paths: Vec<PathBuf>,
    /// Exempted `shardc` read-write dirs (`<data_dir>`, `<cache_dir>`).
    pub shardc_rw_dirs: Vec<PathBuf>,
    /// Optional `<data_dir>/client/staging` dir for `cc_wrap` staging-fallback `rename`
    /// into `OUT_DIR` or `<private_dir>`.
    pub shardc_staging_dir: Option<PathBuf>,
    /// Optional daemon Unix socket path (allowed for `AF_UNIX` `connect` and `ReadOrStat`).
    pub daemon_socket_path: Option<PathBuf>,
    /// Optional daemon socket parent runtime directory (`$XDG_RUNTIME_DIR/shardc`
    /// or `/tmp/shardc-<uid>`), exempted strictly for read-only `stat`/`lstat`.
    pub daemon_socket_parent_dir: Option<PathBuf>,
    /// Initial outer `$PATH` split into raw segments (used for outer-`$PATH`
    /// `PathExecutable` prefix collapsing across strictly absolute leading segments).
    pub outer_path_entries: Vec<PathBuf>,
    /// When `false` (M1b/M2 Tier 1 mode), any external observation disqualifies caching
    /// as `DisqualificationReason::ExternalDependencyInTier1Only`.
    pub allow_tier2: bool,
    /// When `true` (ONLY for verified immutable `crates.io` registry packages),
    /// permits a child `git` process that resolves to a real non-shebang `git`
    /// executable, never accesses an existing `.git` path, performs no
    /// mutations/listings/network/nested-execs, and exits non-zero via
    /// `exit_group` without disqualifying or polluting Tier 2 external deps.
    pub allow_failed_git_probe: bool,
    /// Optional private jobserver token budget for observed build scripts whose
    /// `CARGO_MAKEFLAGS` or `MAKEFLAGS` carries `--jobserver-auth=` / `--jobserver-fds=`.
    /// When `Some(n)` (`n >= 1`), the supervisor creates an isolated FIFO inside
    /// `private_tmp_dir` (for `fifo:` jobservers) or an isolated anonymous pipe
    /// (for `<r>,<w>` FD jobservers), pre-fills `n.clamp(1, 64) - 1` `'+'` tokens,
    /// and rewrites `CARGO_MAKEFLAGS` / `MAKEFLAGS` in the child environment.
    /// When `None`, `CARGO_MAKEFLAGS` / `MAKEFLAGS` are passed through unmodified.
    pub private_jobserver_tokens: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct ObservedCommand {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    pub current_dir: PathBuf,
    /// Full environment to pass to the child. The supervisor overrides `TMPDIR`
    /// with the fresh per-run private directory and injects
    /// `SHARDC_IN_BUILD_SCRIPT_OBSERVER=1`.
    pub env: Vec<(OsString, OsString)>,
}

/// Path representation in `ObservedOutcome` (relocatable across `DEP_*` roots).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ObservedPathSpec {
    Absolute(PathBuf),
    DepRoot {
        env_key: String,
        /// Empty string `""` denotes the `DEP_*` root itself (e.g. `-I $DEP_FOO_INCLUDE`).
        rel_path: String,
    },
}

/// Unhashed observation recorded during execution (BLAKE3 hashing is deferred post-exit).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RawExternalObs {
    /// Existing regular file read, stat'd, or exec'd (to be hashed post-exit).
    FileExists {
        spec: ObservedPathSpec,
        /// Concrete local path on this host to hash post-exit.
        local_path: PathBuf,
    },
    /// Existing directory probed without `getdents`.
    DirExists { spec: ObservedPathSpec },
    /// Negative lookup (`ENOENT`).
    PathMissing {
        spec: ObservedPathSpec,
        follow_symlinks: bool,
    },
    /// External symlink traversed on an external path or directly inspected via `lstat`/`readlink`.
    SymlinkTarget {
        spec: ObservedPathSpec,
        target: PathBuf,
    },
    /// Outer-`$PATH` executable lookup (`resolved_path: Some(lexical_path_entry_join_name)`
    /// or `None` if absent across all outer `$PATH` dirs).
    PathExecutable {
        name: String,
        resolved_path: Option<PathBuf>,
    },
    /// External directory enumerated via `getdents`/`getdents64`.
    DirListing {
        spec: ObservedPathSpec,
        /// Concrete local path on this host to enumerate & hash entry names post-exit.
        local_path: PathBuf,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservedTier {
    Tier1Portable,
    Tier2Observed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DisqualificationReason {
    ObserverUnavailable(String),
    NonZeroExit(i32),
    SideEffectOutsideOutDir(String),
    NetworkAccess(String),
    ExternalSocketAccess(String),
    UnsupportedSandboxOrAsyncIo(String),
    UnsupportedCompatSyscall(String),
    ExternalSpecialFile(String),
    VcsOrNestedCargo(String),
    UnboundedExternalScan(String),
    BackgroundProcessLeaked,
    LdSoPreloadExists,
    ExternalDependencyInTier1Only(String),
    TraceeMemoryReadFailed(String),
}

#[derive(Debug, Clone)]
pub enum ObservedOutcome {
    Qualified {
        tier: ObservedTier,
        /// Deduplicated, deterministically sorted raw external observations
        /// (always empty when `tier == ObservedTier::Tier1Portable`).
        external_deps: BTreeSet<RawExternalObs>,
    },
    Disqualified(DisqualificationReason),
}

#[derive(Debug, Clone)]
pub struct ObservedRun {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// Exact lexical and canonicalized path of the per-run private `TMPDIR`
    /// created for this execution (already removed on return; provided so M1b
    /// can scan stdout/stderr/`OUT_DIR` for `<private_dir>` leaks).
    pub private_tmp_dir: PathBuf,
    pub private_tmp_dir_canonical: Option<PathBuf>,
    pub outcome: ObservedOutcome,
    /// Diagnostic counters for telemetry/debugging.
    pub stats: ObserverStats,
}

#[derive(Debug, Clone, Default)]
pub struct ObserverStats {
    pub notifications_handled: u64,
    pub existing_files_observed: usize,
    pub missing_paths_observed: usize,
    pub dir_listings_observed: usize,
    pub path_executables_observed: usize,
    pub symlinks_observed: usize,
    pub extra_metadata: BTreeMap<String, u64>,
}
