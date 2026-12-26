use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(all(unix, test))]
use std::os::unix::fs::PermissionsExt;
#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};

use anyhow::Context;
use prost::Message;
use walkdir::WalkDir;

use crate::client::classify::{DirectExtern, SearchDir, lexical_normalize, take_eq_or_next};
use crate::client::dag::{ArtifactKind, DagStore};
use crate::client::rewrite::{parse_env_dep_line, rewrite_prefixes_with_attached_flags};
#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
use crate::platform::exit_code_from_status;
use crate::platform::{canonicalize_clean, metadata_is_unix_executable, set_unix_mode, strip_exe_suffix};
use crate::stub::BuildScriptStubMetadata;
use crate::tree_bundle::{
    MAX_TREE_BUNDLE_ENTRIES, TreeEntry, TreeEntryKind, decode_tree_bundle, encode_tree_bundle,
    is_compiled_native_binary, is_versioned_shared_object_name, normalize_relative_symlink_target,
    unpack_entries_to_writable_dir, validate_bundle_rel_path,
};

pub const MAX_BUILD_SCRIPT_STDOUT_BYTES: usize = 1024 * 1024;
pub const MAX_BUILD_SCRIPT_STDERR_BYTES: usize = 256 * 1024;
pub const MAX_BUILD_SCRIPT_OUT_DIR_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_BUILD_SCRIPT_WATCHED_ENV_VARS: usize = 64;
pub const MAX_BUILD_SCRIPT_EMPTY_DIRS: usize = 4_096;
pub const MAX_BUILD_SCRIPT_REWRITE_REL_PATHS: usize = 4_096;
pub const MAX_BUILD_SCRIPT_RESULT_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_BUILD_SCRIPT_VARIANT_COMPRESSED_BYTES: usize = 512 * 1024;
pub const MAX_BUILD_SCRIPT_VARIANT_UNCOMPRESSED_BYTES: usize = 2 * 1024 * 1024;
pub const MIN_MRTB0001_BYTES: u64 = 12;
const BUILD_SCRIPT_TREE_ZSTD_LEVEL: i32 = 1;
const BUILD_SCRIPT_MT_ZSTD_MIN_BYTES: usize = 1024 * 1024;
#[cfg(unix)]
const BUILD_SCRIPT_MT_ZSTD_MAX_THREADS: usize = 8;

fn compress_build_script_tree_zstd(uncompressed: &[u8]) -> std::io::Result<Vec<u8>> {
    #[cfg(unix)]
    if uncompressed.len() >= BUILD_SCRIPT_MT_ZSTD_MIN_BYTES {
        let threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .min(BUILD_SCRIPT_MT_ZSTD_MAX_THREADS) as u32;
        if threads >= 2 {
            let mut encoder =
                zstd::stream::write::Encoder::new(Vec::new(), BUILD_SCRIPT_TREE_ZSTD_LEVEL)?;
            encoder.multithread(threads)?;
            encoder.write_all(uncompressed)?;
            return encoder.finish();
        }
    }
    zstd::encode_all(uncompressed, BUILD_SCRIPT_TREE_ZSTD_LEVEL)
}

fn hash_build_script_tree_blob(zstd_bytes: &[u8]) -> String {
    if zstd_bytes.len() >= BUILD_SCRIPT_MT_ZSTD_MIN_BYTES {
        let mut hasher = blake3::Hasher::new();
        hasher.update_rayon(zstd_bytes);
        hasher.finalize().to_hex().to_string()
    } else {
        blake3::hash(zstd_bytes).to_hex().to_string()
    }
}

const BUILD_SCRIPT_COMPILE_DIGEST_DOMAIN: &str = "shardc-build-script-compile-v1";
const TIER1_MANIFEST_KEY_DOMAIN: &str = "shardc-build-script-t1-manifest-v1";
pub const TIER2_MANIFEST_KEY_DOMAIN: &str = "shardc-build-script-t2-manifest-v1";
const TIER1_CONCRETE_KEY_DOMAIN: &str = "shardc-build-script-result-v1";
pub const DIR_LISTING_DIGEST_DOMAIN: &str = "shardc-build-script-dir-listing-v1";
const DEP_PLACEHOLDER_PREFIX: &[u8] = b"/__shardc__/dep/";
const TMP_PLACEHOLDER: &str = "/__shardc__/tmp";

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
pub(crate) fn private_build_script_jobserver_tokens(remote_c_compiles: bool) -> usize {
    if remote_c_compiles {
        64
    } else {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .clamp(1, 64)
    }
}

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
const MIN_OBSERVER_TMPFS_FREE_BYTES: u128 = 256 * 1024 * 1024;

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
fn path_is_usable_exec_tmpfs(dir: &Path) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let Ok(c_path) = CString::new(dir.as_os_str().as_bytes()) else {
        return false;
    };
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c_path` is a valid NUL-terminated path and `stat` is valid writable memory.
    if unsafe { libc::statfs(c_path.as_ptr(), &mut stat) } != 0 {
        return false;
    }
    // Cast both sides to `u64` for cross-libc compatibility (`f_type` is `i64` on glibc, `u64` on musl).
    if (stat.f_type as u64) != (libc::TMPFS_MAGIC as u64) {
        return false;
    }
    let mut vfs: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c_path` is a valid NUL-terminated path and `vfs` is valid writable memory.
    if unsafe { libc::statvfs(c_path.as_ptr(), &mut vfs) } != 0 {
        return false;
    }
    if (vfs.f_flag & (libc::ST_NOEXEC | libc::ST_RDONLY)) != 0 {
        return false;
    }
    let free_bytes = u128::from(vfs.f_bavail).saturating_mul(u128::from(vfs.f_frsize));
    free_bytes >= MIN_OBSERVER_TMPFS_FREE_BYTES
}

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
fn try_prepare_secure_dir_in(base: &Path, uid: u32) -> Option<PathBuf> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    let candidate = base.join(format!("shardc-bs-tmp-{uid}"));
    match std::fs::DirBuilder::new().mode(0o700).create(&candidate) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => return None,
    }
    let meta = std::fs::symlink_metadata(&candidate).ok()?;
    if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != uid {
        return None;
    }
    if (meta.permissions().mode() & 0o777) != 0o700 {
        std::fs::set_permissions(&candidate, std::fs::Permissions::from_mode(0o700)).ok()?;
        let recheck = std::fs::symlink_metadata(&candidate).ok()?;
        if recheck.file_type().is_symlink()
            || !recheck.is_dir()
            || recheck.uid() != uid
            || (recheck.permissions().mode() & 0o777) != 0o700
        {
            return None;
        }
    }
    Some(candidate)
}

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
fn try_prepare_secure_tmpfs_parent(base: &Path, uid: u32) -> Option<PathBuf> {
    if !path_is_usable_exec_tmpfs(base) {
        return None;
    }
    try_prepare_secure_dir_in(base, uid)
}

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
fn resolve_observer_private_tmp_parent(data_dir: &Path) -> PathBuf {
    // SAFETY: `geteuid` is always safe to call and has no failure modes.
    let uid = unsafe { libc::geteuid() };
    for base in [Path::new("/tmp"), Path::new("/dev/shm")] {
        if let Some(dir) = try_prepare_secure_tmpfs_parent(base, uid) {
            return dir;
        }
    }
    data_dir.join("client").join("tmp")
}

/// Encodes `variant` as prost bytes and zstd-compresses at level 3 (matching
/// `cas::ZSTD_LEVEL_DEFAULT` / `window_log_max(22)`), enforcing
/// `<= MAX_BUILD_SCRIPT_VARIANT_UNCOMPRESSED_BYTES` and `<= MAX_BUILD_SCRIPT_VARIANT_COMPRESSED_BYTES`.
pub fn encode_manifest_variant_zstd(
    variant: &crate::proto::BuildScriptManifestVariant,
) -> anyhow::Result<Vec<u8>> {
    let raw = variant.encode_to_vec();
    anyhow::ensure!(
        raw.len() <= MAX_BUILD_SCRIPT_VARIANT_UNCOMPRESSED_BYTES,
        "BuildScriptManifestVariant encoded size {} exceeds MAX_BUILD_SCRIPT_VARIANT_UNCOMPRESSED_BYTES ({})",
        raw.len(),
        MAX_BUILD_SCRIPT_VARIANT_UNCOMPRESSED_BYTES
    );
    let compressed = zstd::encode_all(raw.as_slice(), crate::cas::ZSTD_LEVEL_DEFAULT)
        .context("failed to zstd-compress BuildScriptManifestVariant")?;
    anyhow::ensure!(
        !compressed.is_empty() && compressed.len() <= MAX_BUILD_SCRIPT_VARIANT_COMPRESSED_BYTES,
        "BuildScriptManifestVariant compressed size {} must be in 1..={MAX_BUILD_SCRIPT_VARIANT_COMPRESSED_BYTES}",
        compressed.len()
    );
    Ok(compressed)
}

/// Bounded streaming zstd decode (`window_log_max(22)`, `.take(MAX_BUILD_SCRIPT_VARIANT_UNCOMPRESSED_BYTES + 1)`)
/// and prost decode of `BuildScriptManifestVariant`. Rejects empty or `> 512 KiB` compressed input.
pub fn decode_manifest_variant_zstd(
    variant_zstd: &[u8],
) -> anyhow::Result<crate::proto::BuildScriptManifestVariant> {
    anyhow::ensure!(
        !variant_zstd.is_empty() && variant_zstd.len() <= MAX_BUILD_SCRIPT_VARIANT_COMPRESSED_BYTES,
        "variant_zstd size {} must be in 1..={MAX_BUILD_SCRIPT_VARIANT_COMPRESSED_BYTES}",
        variant_zstd.len()
    );
    let mut decoder = zstd::stream::read::Decoder::new(variant_zstd)
        .context("failed to initialize zstd decoder for manifest variant")?;
    decoder
        .window_log_max(22)
        .context("failed to set zstd window_log_max(22) for manifest variant")?;
    let mut raw = Vec::new();
    (&mut decoder)
        .take((MAX_BUILD_SCRIPT_VARIANT_UNCOMPRESSED_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .context("failed to zstd-decompress BuildScriptManifestVariant")?;
    anyhow::ensure!(
        raw.len() <= MAX_BUILD_SCRIPT_VARIANT_UNCOMPRESSED_BYTES,
        "decompressed BuildScriptManifestVariant exceeds MAX_BUILD_SCRIPT_VARIANT_UNCOMPRESSED_BYTES ({MAX_BUILD_SCRIPT_VARIANT_UNCOMPRESSED_BYTES})"
    );
    crate::proto::BuildScriptManifestVariant::decode(raw.as_slice())
        .context("failed to decode BuildScriptManifestVariant proto")
}

/// Typed capture result preserving stable snake_case reason codes for telemetry.
#[derive(Debug)]
pub enum CaptureBuildScriptOutcome {
    Captured {
        result: crate::proto::BuildScriptResult,
        zstd_tree_bytes: Vec<u8>,
        watched_env_vars: Vec<String>,
    },
    Disqualified(&'static str),
}

/// Maps M1a `DisqualificationReason` to a static snake_case telemetry code (zero paths/secrets).
#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
pub fn observer_disqualification_code(
    reason: &crate::client::build_script_observer::DisqualificationReason,
) -> &'static str {
    use crate::client::build_script_observer::DisqualificationReason;
    match reason {
        DisqualificationReason::ObserverUnavailable(_) => "observer_unavailable",
        DisqualificationReason::NonZeroExit(_) => "non_zero_exit",
        DisqualificationReason::SideEffectOutsideOutDir(_) => "side_effect_outside_out_dir",
        DisqualificationReason::NetworkAccess(_) => "network_access",
        DisqualificationReason::ExternalSocketAccess(_) => "external_socket_access",
        DisqualificationReason::UnsupportedSandboxOrAsyncIo(_) => {
            "unsupported_sandbox_or_async_io"
        }
        DisqualificationReason::UnsupportedCompatSyscall(_) => "unsupported_compat_syscall",
        DisqualificationReason::ExternalSpecialFile(_) => "external_special_file",
        DisqualificationReason::VcsOrNestedCargo(_) => "vcs_or_nested_cargo",
        DisqualificationReason::UnboundedExternalScan(_) => "unbounded_external_scan",
        DisqualificationReason::BackgroundProcessLeaked => "background_process_leaked",
        DisqualificationReason::LdSoPreloadExists => "ld_so_preload_exists",
        DisqualificationReason::ExternalDependencyInTier1Only(_) => "external_dep_tier1_only",
        DisqualificationReason::TraceeMemoryReadFailed(_) => "tracee_memory_read_failed",
    }
}

/// Manifest lookup outcome returned by [`BuildScriptCacheBackend::lookup_manifest`].
#[derive(Debug, Default)]
pub struct ManifestLookupResult {
    pub tier1_variants_zstd: Vec<Vec<u8>>,
    pub tier2_variants_zstd: Vec<Vec<u8>>,
    pub cache_epoch: String,
    pub inline_fast_path: Option<(String, crate::proto::BuildScriptResult, Vec<u8>)>,
}

/// Abstract backend so unit tests run cleanly without coupling to `daemon.rs`
/// (`DaemonBuildScriptBackend` delegates to `DaemonClient`).
#[async_trait::async_trait]
pub trait BuildScriptCacheBackend: Send + Sync {
    async fn lookup_manifest(
        &self,
        tier1_manifest_key: Option<&str>,
        tier2_manifest_key: Option<&str>,
    ) -> anyhow::Result<ManifestLookupResult>;

    async fn fetch_result(
        &self,
        cache_epoch: &str,
        concrete_key: &str,
    ) -> anyhow::Result<
        Option<(
            crate::proto::BuildScriptResult,
            Vec<u8>,
            crate::client::daemon::BuildScriptHitSource,
        )>,
    >;

    #[allow(clippy::too_many_arguments)]
    async fn publish(
        &self,
        cache_epoch: &str,
        manifest_key: &str,
        variant_zstd: Vec<u8>,
        concrete_key: &str,
        result: crate::proto::BuildScriptResult,
        zstd_tree_bytes: Vec<u8>,
    ) -> anyhow::Result<(bool, bool)>;

    async fn record_event(&self, event: crate::client::daemon::BuildScriptTelemetryEvent);

    async fn record_event_with_meta(
        &self,
        event: crate::client::daemon::BuildScriptTelemetryEvent,
        _meta: Option<crate::client::daemon::BuildScriptEventMeta>,
    ) {
        self.record_event(event).await;
    }

    async fn record_hint(
        &self,
        _hint_key: String,
        _hint: crate::client::build_script_hints::BuildScriptHintRecord,
    ) {
    }

    async fn lookup_hint(
        &self,
        _hint_key: &str,
    ) -> Option<crate::client::build_script_hints::BuildScriptHintRecord> {
        None
    }

    async fn start_speculative(
        &self,
        _build_id: String,
        _canonical_out_dir: PathBuf,
        _hint_key: String,
        _predicted_canonical_directives: Vec<String>,
        _req: crate::client::build_script_speculative::InternalRunObservedRequest,
    ) -> anyhow::Result<bool> {
        Ok(false)
    }

    async fn hash_files(&self, paths: &[PathBuf]) -> anyhow::Result<Vec<Option<String>>>;

    async fn get_host_glibc(&self) -> anyhow::Result<Option<(u32, u32)>>;

    /// Optional target details for publishing from a detached speculative
    /// `__internal-run-observed` subprocess:
    /// `(coordinator_url, staging_dir, async_publish, local_ac_enabled)`.
    fn speculative_publish_target(&self) -> Option<(String, PathBuf, bool, bool)> {
        None
    }
}

/// Parsed eligible `build_script_*` `rustc` invocation at link time.
#[derive(Debug, Clone)]
pub struct EligibleBuildScriptCompile {
    pub build_script_crate_name: String,
    pub binary_path: PathBuf,
    pub dep_info_path: PathBuf,
    pub host_target_profile_dir: PathBuf,
    pub build_script_compile_digest: String,
}

fn hash_str(hasher: &mut blake3::Hasher, s: &str) {
    hasher.update(&(s.len() as u64).to_le_bytes());
    hasher.update(s.as_bytes());
}

fn hash_opt_str(hasher: &mut blake3::Hasher, opt: Option<&str>) {
    match opt {
        Some(s) => {
            hasher.update(&[1]);
            hash_str(hasher, s);
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

fn starts_with_semver_major_minor(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == 0 || i >= bytes.len() || bytes[i] != b'.' {
        return false;
    }
    i += 1;
    let minor_start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    i > minor_start
}

fn is_valid_dep_env_key(env_key: &str) -> bool {
    env_key.starts_with("DEP_")
        && env_key.len() > 4
        && env_key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Classifies an upstream `DEP_<LINKS>_<KEY>` value as a relocatable root if and only if
/// it is an absolute path without `..` or `=` under either Cargo's `.../build/<pkg>-<hash>`
/// / `.../build/<pkg>/<hash>` dir or Cargo's immutable `.../registry/src/<reg>/<crate>-<ver>` dir.
/// Returns `Some((crate_id, normalized_rel_tail))`.
pub fn parse_relocatable_dep_root(env_key: &str, value: &str) -> Option<(String, String)> {
    if !is_valid_dep_env_key(env_key)
        || value.is_empty()
        || value.contains('\0')
        || value.contains('=')
    {
        return None;
    }
    let raw_path = Path::new(value);
    if !raw_path.is_absolute()
        || raw_path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return None;
    }

    let norm = lexical_normalize(raw_path);
    let mut segs: Vec<&str> = Vec::new();
    for comp in norm.components() {
        match comp {
            Component::Normal(os) => segs.push(os.to_str()?),
            Component::RootDir | Component::Prefix(_) => {}
            Component::CurDir | Component::ParentDir => return None,
        }
    }

    // 1. Scan `"build"` from right to left so checkouts under `/.../build/repo-12345678/target/...`
    //    never false-match an ancestor directory.
    for i in (1..segs.len()).rev() {
        if segs[i] != "build" {
            continue;
        }
        // Cargo < 1.100: .../build/<pkg>-<hex8+>[/...]
        if let Some(pkg_hash) = segs.get(i + 1)
            && let Some((pkg, hash)) = pkg_hash.rsplit_once('-')
            && !pkg.is_empty()
            && hash.len() >= 8
            && hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            let crate_id = format!("build:{pkg}");
            let tail = segs[i + 2..].join("/");
            return Some((crate_id, tail));
        }
        // Cargo >= 1.100: .../build/<pkg>/<hex8+>[/...]
        if let Some(pkg) = segs.get(i + 1)
            && !pkg.is_empty()
            && let Some(hash) = segs.get(i + 2)
            && hash.len() >= 8
            && hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            let crate_id = format!("build:{pkg}");
            let tail = segs[i + 3..].join("/");
            return Some((crate_id, tail));
        }
    }

    // 2. Immutable crates.io registry source tree: .../registry/src/<reg>/<crate>-<ver>[/...]
    for i in 0..segs.len() {
        if segs.get(i..i + 2) == Some(&["registry", "src"])
            && let Some(reg_host) = segs.get(i + 2)
            && !reg_host.is_empty()
            && let Some(crate_dir) = segs.get(i + 3)
            && crate_dir.match_indices('-').any(|(dash_idx, _)| {
                let crate_name = &crate_dir[..dash_idx];
                let ver = &crate_dir[dash_idx + 1..];
                !crate_name.is_empty() && starts_with_semver_major_minor(ver)
            })
        {
            let crate_id = format!("registry:{crate_dir}");
            let tail = segs[i + 4..].join("/");
            return Some((crate_id, tail));
        }
    }

    None
}

/// Splits `LD_LIBRARY_PATH` into user-supplied segments (everything NOT matching
/// `cargo_host_target_lib_dirs` or `<rustc_sysroot>/lib[/rustlib/<host>/lib]`,
/// preserving empty `""` and relative segments in order; unset or `""` returns empty `Vec`,
/// whereas `":"` returns `vec!["", ""]`).
/// - Empty return => safe for Tier 1 (`tier1_manifest_key` allowed).
/// - Non-empty return => Tier 1 bypassed; hashed verbatim into `tier2_manifest_key`.
pub fn extract_user_ld_library_path(
    meta: &BuildScriptStubMetadata,
    env: &HashMap<String, String>,
    cargo_host_target_lib_dirs: &[PathBuf],
) -> Vec<String> {
    let Some(raw) = env.get("LD_LIBRARY_PATH") else {
        return Vec::new();
    };
    if raw.is_empty() {
        return Vec::new();
    }

    let mut allowed: HashSet<PathBuf> = HashSet::new();
    let mut add_candidate = |p: &Path| {
        let lex = lexical_normalize(p);
        allowed.insert(lex);
        if let Ok(canon) = canonicalize_clean(p) {
            allowed.insert(canon);
        }
    };

    for dir in cargo_host_target_lib_dirs {
        add_candidate(dir);
    }
    if let Some(sysroot) = meta.rustc_sysroot.as_deref()
        && !sysroot.is_empty()
    {
        let sysroot_path = Path::new(sysroot);
        add_candidate(
            &sysroot_path
                .join("lib")
                .join("rustlib")
                .join(&meta.host_triple)
                .join("lib"),
        );
        add_candidate(&sysroot_path.join("lib"));
    }

    let sep = if cfg!(windows) { ';' } else { ':' };
    let mut user_segments = Vec::new();
    for seg in raw.split(sep) {
        // Any empty segment in POSIX LD_LIBRARY_PATH means CWD `.`.
        if seg.is_empty() {
            user_segments.push(String::new());
            continue;
        }
        let seg_path = Path::new(seg);
        if !seg_path.is_absolute() {
            user_segments.push(seg.to_string());
            continue;
        }
        let seg_lex = lexical_normalize(seg_path);
        if allowed.contains(&seg_lex) {
            continue;
        }
        if canonicalize_clean(seg_path)
            .ok()
            .is_some_and(|canon| allowed.contains(&canon))
        {
            continue;
        }
        user_segments.push(seg.to_string());
    }

    user_segments
}

fn has_only_cargo_injected_ld_library_path(
    meta: &BuildScriptStubMetadata,
    env: &HashMap<String, String>,
    cargo_host_target_lib_dirs: &[PathBuf],
) -> bool {
    extract_user_ld_library_path(meta, env, cargo_host_target_lib_dirs).is_empty()
}

fn normalize_codegen_flag_for_rustflags(val: &str, out: &mut Vec<(String, String)>) -> bool {
    if val.is_empty() {
        return false;
    }
    let (raw_key, opt_rhs) = val
        .split_once('=')
        .map(|(k, v)| (k, Some(v)))
        .unwrap_or((val, None));
    let norm_key = raw_key.replace('_', "-");
    match norm_key.as_str() {
        "linker" => opt_rhs.is_some_and(|v| !v.is_empty()),
        "incremental" => opt_rhs.is_some(),
        "link-arg" => opt_rhs.is_some_and(|v| v.starts_with("-fuse-ld=")),
        "opt-level"
        | "debuginfo"
        | "codegen-units"
        | "panic"
        | "target-feature"
        | "relocation-model"
        | "strip"
        | "split-debuginfo"
        | "symbol-mangling-version" => {
            let Some(rhs) = opt_rhs else {
                return false;
            };
            if rhs.is_empty() {
                return false;
            }
            out.push(("-C".to_string(), format!("{norm_key}={rhs}")));
            true
        }
        "target-cpu" => {
            let Some(rhs) = opt_rhs else {
                return false;
            };
            if rhs.is_empty() || rhs.eq_ignore_ascii_case("native") {
                return false;
            }
            out.push(("-C".to_string(), format!("target-cpu={rhs}")));
            true
        }
        "lto"
        | "overflow-checks"
        | "debug-assertions"
        | "prefer-dynamic"
        | "embed-bitcode"
        | "force-frame-pointers"
        | "control-flow-guard"
        | "instrument-coverage" => {
            let canonical = match opt_rhs {
                Some(rhs) => {
                    if rhs.is_empty() {
                        return false;
                    }
                    format!("{norm_key}={rhs}")
                }
                None => norm_key,
            };
            out.push(("-C".to_string(), canonical));
            true
        }
        _ => false,
    }
}

fn take_token_eq_or_next<'a>(
    tokens: &[&'a str],
    i: usize,
    flag: &str,
) -> Option<Result<(&'a str, bool), ()>> {
    let tok = tokens[i];
    if tok == flag {
        match tokens.get(i + 1) {
            Some(val) => Some(Ok((*val, true))),
            None => Some(Err(())),
        }
    } else if let Some(rest) = tok.strip_prefix(flag).and_then(|r| r.strip_prefix('=')) {
        Some(Ok((rest, false)))
    } else {
        None
    }
}

fn normalize_encoded_rustflags(raw: &str) -> Option<Vec<(String, String)>> {
    if raw.is_empty() {
        return Some(Vec::new());
    }
    let tokens: Vec<&str> = raw.split('\x1f').collect();
    let mut kept: Vec<(String, String)> = Vec::new();
    let mut i = 0usize;
    while i < tokens.len() {
        let tok = tokens[i];
        if tok.is_empty() {
            return None;
        }

        // Stripped flags
        if let Some(res) = take_token_eq_or_next(&tokens, i, "--remap-path-prefix") {
            let (val, two) = res.ok()?;
            if val.is_empty() {
                return None;
            }
            i += if two { 2 } else { 1 };
            continue;
        }
        if let Some(res) = take_token_eq_or_next(&tokens, i, "--error-format")
            .or_else(|| take_token_eq_or_next(&tokens, i, "--color"))
            .or_else(|| take_token_eq_or_next(&tokens, i, "--json"))
            .or_else(|| take_token_eq_or_next(&tokens, i, "--diagnostic-width"))
        {
            let (val, two) = res.ok()?;
            if val.is_empty() {
                return None;
            }
            i += if two { 2 } else { 1 };
            continue;
        }
        if tok == "-L" {
            let val = *tokens.get(i + 1)?;
            if !val.starts_with("dependency=") || val == "dependency=" {
                return None;
            }
            i += 2;
            continue;
        }
        if let Some(val) = tok.strip_prefix("-L") {
            if !val.starts_with("dependency=") || val == "dependency=" {
                return None;
            }
            i += 1;
            continue;
        }

        // Codegen flags (-C / --codegen)
        if tok == "-C" || tok == "--codegen" {
            let val = *tokens.get(i + 1)?;
            if !normalize_codegen_flag_for_rustflags(val, &mut kept) {
                return None;
            }
            i += 2;
            continue;
        }
        if let Some(val) = tok.strip_prefix("--codegen=") {
            if !normalize_codegen_flag_for_rustflags(val, &mut kept) {
                return None;
            }
            i += 1;
            continue;
        }
        if let Some(val) = tok.strip_prefix("-C") {
            if !normalize_codegen_flag_for_rustflags(val, &mut kept) {
                return None;
            }
            i += 1;
            continue;
        }

        // Portable semantic flags
        if let Some(res) = take_token_eq_or_next(&tokens, i, "--cfg") {
            let (val, two) = res.ok()?;
            if val.is_empty() {
                return None;
            }
            kept.push(("--cfg".to_string(), val.to_string()));
            i += if two { 2 } else { 1 };
            continue;
        }
        if let Some(res) = take_token_eq_or_next(&tokens, i, "--check-cfg") {
            let (val, two) = res.ok()?;
            if val.is_empty() {
                return None;
            }
            kept.push(("--check-cfg".to_string(), val.to_string()));
            i += if two { 2 } else { 1 };
            continue;
        }
        if let Some(res) = take_token_eq_or_next(&tokens, i, "--edition") {
            let (val, two) = res.ok()?;
            if val.is_empty() {
                return None;
            }
            kept.push(("--edition".to_string(), val.to_string()));
            i += if two { 2 } else { 1 };
            continue;
        }
        if let Some(res) = take_token_eq_or_next(&tokens, i, "--cap-lints") {
            let (val, two) = res.ok()?;
            if val.is_empty() {
                return None;
            }
            kept.push(("--cap-lints".to_string(), val.to_string()));
            i += if two { 2 } else { 1 };
            continue;
        }

        let long_lint = [
            ("--allow", "--allow"),
            ("--warn", "--warn"),
            ("--deny", "--deny"),
            ("--forbid", "--forbid"),
        ]
        .into_iter()
        .find_map(|(flag, canon)| {
            take_token_eq_or_next(&tokens, i, flag).map(|res| (canon, res))
        });
        if let Some((canon, res)) = long_lint {
            let (val, two) = res.ok()?;
            if val.is_empty() || (canon == "--warn" && val == "help") {
                return None;
            }
            kept.push((canon.to_string(), val.to_string()));
            i += if two { 2 } else { 1 };
            continue;
        }

        if let Some((short_flag, canon)) = [
            ("-A", "--allow"),
            ("-W", "--warn"),
            ("-D", "--deny"),
            ("-F", "--forbid"),
        ]
        .into_iter()
        .find(|(f, _)| tok.starts_with(f))
        {
            if tok == short_flag {
                let val = *tokens.get(i + 1)?;
                if val.is_empty() || (canon == "--warn" && val == "help") {
                    return None;
                }
                kept.push((canon.to_string(), val.to_string()));
                i += 2;
                continue;
            }
            let rest = &tok[2..];
            let val = rest.strip_prefix('=').unwrap_or(rest);
            if val.is_empty() || (canon == "--warn" && val == "help") {
                return None;
            }
            kept.push((canon.to_string(), val.to_string()));
            i += 1;
            continue;
        }

        if tok == "-g" || tok == "-O" {
            kept.push((tok.to_string(), String::new()));
            i += 1;
            continue;
        }

        return None;
    }

    Some(kept)
}

fn normalize_compile_codegen_flag(
    val: &str,
    kept: &mut Vec<(String, String)>,
    extra_filename: &mut Option<String>,
) -> bool {
    if val.is_empty() {
        return false;
    }
    let (raw_key, opt_rhs) = val
        .split_once('=')
        .map(|(k, v)| (k, Some(v)))
        .unwrap_or((val, None));
    let norm_key = raw_key.replace('_', "-");
    match norm_key.as_str() {
        "metadata" | "linker" => opt_rhs.is_some_and(|v| !v.is_empty()),
        "extra-filename" => {
            let Some(rhs) = opt_rhs else {
                return false;
            };
            if rhs.contains(['/', '\\', '\0']) || rhs.contains("..") {
                return false;
            }
            *extra_filename = Some(rhs.to_string());
            true
        }
        "link-arg" => opt_rhs.is_some_and(|v| v.starts_with("-fuse-ld=")),
        "opt-level"
        | "debuginfo"
        | "codegen-units"
        | "panic"
        | "target-feature"
        | "relocation-model"
        | "strip"
        | "split-debuginfo" => {
            let Some(rhs) = opt_rhs else {
                return false;
            };
            if rhs.is_empty() {
                return false;
            }
            kept.push(("-C".to_string(), format!("{norm_key}={rhs}")));
            true
        }
        "target-cpu" => {
            let Some(rhs) = opt_rhs else {
                return false;
            };
            if rhs.is_empty() || rhs.eq_ignore_ascii_case("native") {
                return false;
            }
            kept.push(("-C".to_string(), format!("target-cpu={rhs}")));
            true
        }
        "embed-bitcode"
        | "overflow-checks"
        | "debug-assertions"
        | "lto"
        | "prefer-dynamic" => {
            let canonical = match opt_rhs {
                Some(rhs) => {
                    if rhs.is_empty() {
                        return false;
                    }
                    format!("{norm_key}={rhs}")
                }
                None => norm_key,
            };
            kept.push(("-C".to_string(), canonical));
            true
        }
        _ => false,
    }
}

fn path_to_forward_slash_string(path: &Path) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(s) => parts.push(s.to_str()?),
            _ => return None,
        }
    }
    if parts.is_empty() {
        return None;
    }
    Some(parts.join("/"))
}

fn split_dep_rule_target_deps(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b':' {
            let target = &line[..i];
            let deps = &line[i + 1..];
            if target.trim().is_empty() {
                return None;
            }
            return Some((target, deps));
        }
        i += 1;
    }
    None
}

fn split_makefile_tokens(raw: &str) -> Option<Vec<String>> {
    let bytes = raw.as_bytes();
    let mut tokens = Vec::new();
    let mut cur = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            if i + 1 >= bytes.len() {
                return None;
            }
            let next = bytes[i + 1];
            match next {
                b' ' | b'\\' | b':' | b'#' => cur.push(next),
                _ => {
                    cur.push(b'\\');
                    cur.push(next);
                }
            }
            i += 2;
            continue;
        }
        if b.is_ascii_whitespace() {
            if !cur.is_empty() {
                tokens.push(String::from_utf8(std::mem::take(&mut cur)).ok()?);
            }
            i += 1;
            continue;
        }
        cur.push(b);
        i += 1;
    }
    if !cur.is_empty() {
        tokens.push(String::from_utf8(cur).ok()?);
    }
    Some(tokens)
}

fn is_strict_inside_dir_lex_and_canon(
    candidate: &Path,
    cwd: &Path,
    dir_lex: &Path,
    dir_canon: &Path,
) -> bool {
    let lex = lexical_normalize(&cwd.join(candidate));
    if !lex.starts_with(dir_lex) || lex == dir_lex {
        return false;
    }
    let Ok(canon) = canonicalize_clean(&lex) else {
        return false;
    };
    canon.starts_with(dir_canon) && canon != dir_canon
}

fn is_target_inside_out_dir_lex_and_canon(
    candidate: &Path,
    cwd: &Path,
    out_lex: &Path,
    out_canon: &Path,
) -> bool {
    let lex = lexical_normalize(&cwd.join(candidate));
    if !lex.starts_with(out_lex) || lex == out_lex {
        return false;
    }
    if fs::symlink_metadata(&lex).is_ok() {
        canonicalize_clean(&lex)
            .ok()
            .is_some_and(|canon| canon.starts_with(out_canon) && canon != out_canon)
    } else {
        lex.parent()
            .and_then(|p| canonicalize_clean(p).ok())
            .is_some_and(|parent_canon| parent_canon.starts_with(out_canon))
    }
}

fn path_matches_lex_or_canon(
    candidate: &Path,
    cwd: &Path,
    expected_lex: &Path,
    expected_canon: Option<&Path>,
) -> bool {
    let lex = lexical_normalize(&cwd.join(candidate));
    if lex == expected_lex {
        return true;
    }
    if let Some(exp_c) = expected_canon {
        if lex == exp_c {
            return true;
        }
        if let Ok(cand_c) = canonicalize_clean(&lex)
            && cand_c == exp_c
        {
            return true;
        }
    }
    false
}

fn is_allowlisted_dep_info_env_key(key: &str) -> bool {
    key.starts_with("CARGO_PKG_")
        || key == "CARGO_MANIFEST_LINKS"
        || key.starts_with("CARGO_FEATURE_")
        || key.starts_with("CARGO_CFG_")
        || matches!(
            key,
            "TARGET" | "HOST" | "PROFILE" | "OPT_LEVEL" | "DEBUG" | "RUSTC_BOOTSTRAP"
        )
}

/// Validates strict eligibility & computes portable `build_script_compile_digest` (§2.1):
/// - `--crate-name` starts with `"build_script_"`, `--crate-type` includes `"bin"`,
///   `--emit` includes BOTH `"link"` and `"dep-info"`, `--out-dir` contains a `"build"`
///   component,
/// - Strict flag allowlist,
/// - Resolves full transitive build-dep closure via `DagStore` (`prefer_rmeta = false`),
///   excluding optional companion `ArtifactKind::Rmeta` entries and `deps/<idx>/` paths,
///   hashing only sorted unique linkable artifact digests (fails closed if closure incomplete),
/// - Verifies emitted `.d` dep-info exists, every source path is inside `manifest_dir`,
///   and every `# env-dep:` line (set or unset) is in the strict allowlist (plus normalized
///   `CARGO_MANIFEST_DIR`/`CARGO_MANIFEST_PATH`), failing closed on any other key!
#[allow(clippy::too_many_arguments)]
pub fn analyze_eligible_build_script_compile(
    args: &[String],
    cwd: &Path,
    manifest_dir: &Path,
    package_sha256: &str,
    rustc_release: &str,
    rustc_commit_hash: &str,
    host_triple: &str,
    dag_store: &DagStore,
) -> Option<EligibleBuildScriptCompile> {
    let mut crate_name: Option<String> = None;
    let mut has_bin_crate_type = false;
    let mut has_link_emit = false;
    let mut has_dep_info_emit = false;
    let mut out_dir_raw: Option<String> = None;
    let mut extra_filename: Option<String> = None;
    let mut entry_rs_raw: Option<String> = None;
    let mut kept_flags: Vec<(String, String)> = Vec::new();
    let mut dep_search_dirs: Vec<SearchDir> = Vec::new();
    let mut direct_externs: Vec<DirectExtern> = Vec::new();
    let mut direct_alias_paths: Vec<(String, PathBuf)> = Vec::new();

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" || arg == "-" || arg.starts_with('@') {
            return None;
        }

        if let Some(res) = take_eq_or_next(args, i, "--crate-name") {
            let (val, two) = res.ok()?;
            if val.is_empty() {
                return None;
            }
            crate_name = Some(val.to_string());
            kept_flags.push(("--crate-name".to_string(), val.to_string()));
            i += if two { 2 } else { 1 };
            continue;
        }

        if let Some(res) = take_eq_or_next(args, i, "--crate-type") {
            let (val, two) = res.ok()?;
            if val.is_empty() {
                return None;
            }
            for item in val.split(',') {
                if item.is_empty() {
                    return None;
                }
                if item == "bin" {
                    has_bin_crate_type = true;
                }
            }
            kept_flags.push(("--crate-type".to_string(), val.to_string()));
            i += if two { 2 } else { 1 };
            continue;
        }

        if let Some(res) = take_eq_or_next(args, i, "--emit") {
            let (val, two) = res.ok()?;
            if val.is_empty() {
                return None;
            }
            for item in val.split(',') {
                if item.is_empty() || item.contains('=') {
                    return None;
                }
                if item == "link" {
                    has_link_emit = true;
                } else if item == "dep-info" {
                    has_dep_info_emit = true;
                }
            }
            kept_flags.push(("--emit".to_string(), val.to_string()));
            i += if two { 2 } else { 1 };
            continue;
        }

        if let Some(res) = take_eq_or_next(args, i, "--out-dir") {
            let (val, two) = res.ok()?;
            if val.is_empty() {
                return None;
            }
            out_dir_raw = Some(val.to_string());
            i += if two { 2 } else { 1 };
            continue;
        }

        if let Some(res) = take_eq_or_next(args, i, "--target") {
            let (val, two) = res.ok()?;
            if val != host_triple {
                return None;
            }
            kept_flags.push(("--target".to_string(), val.to_string()));
            i += if two { 2 } else { 1 };
            continue;
        }

        if let Some(res) = take_eq_or_next(args, i, "--edition") {
            let (val, two) = res.ok()?;
            if val.is_empty() {
                return None;
            }
            kept_flags.push(("--edition".to_string(), val.to_string()));
            i += if two { 2 } else { 1 };
            continue;
        }

        if let Some(res) = take_eq_or_next(args, i, "--cfg") {
            let (val, two) = res.ok()?;
            if val.is_empty() {
                return None;
            }
            kept_flags.push(("--cfg".to_string(), val.to_string()));
            i += if two { 2 } else { 1 };
            continue;
        }

        if let Some(res) = take_eq_or_next(args, i, "--check-cfg") {
            let (val, two) = res.ok()?;
            if val.is_empty() {
                return None;
            }
            kept_flags.push(("--check-cfg".to_string(), val.to_string()));
            i += if two { 2 } else { 1 };
            continue;
        }

        if let Some(res) = take_eq_or_next(args, i, "--error-format")
            .or_else(|| take_eq_or_next(args, i, "--json"))
            .or_else(|| take_eq_or_next(args, i, "--color"))
            .or_else(|| take_eq_or_next(args, i, "--diagnostic-width"))
            .or_else(|| take_eq_or_next(args, i, "--remap-path-prefix"))
        {
            let (val, two) = res.ok()?;
            if val.is_empty() {
                return None;
            }
            i += if two { 2 } else { 1 };
            continue;
        }

        if arg == "-L" {
            let val = args.get(i + 1)?.as_str();
            let dir = val.strip_prefix("dependency=")?;
            if dir.is_empty() {
                return None;
            }
            let idx = dep_search_dirs.len();
            dep_search_dirs.push(SearchDir {
                path: lexical_normalize(&cwd.join(dir)),
                idx,
            });
            i += 2;
            continue;
        }
        if let Some(val) = arg.strip_prefix("-L") {
            let dir = val.strip_prefix("dependency=")?;
            if dir.is_empty() {
                return None;
            }
            let idx = dep_search_dirs.len();
            dep_search_dirs.push(SearchDir {
                path: lexical_normalize(&cwd.join(dir)),
                idx,
            });
            i += 1;
            continue;
        }

        if let Some(res) = take_eq_or_next(args, i, "--extern") {
            let (val, two) = res.ok()?;
            let (lhs, path_part) = val.split_once('=')?;
            if lhs.is_empty() || path_part.is_empty() {
                return None;
            }
            let ext_crate = lhs.rsplit(':').next().unwrap_or(lhs);
            if ext_crate.is_empty() {
                return None;
            }
            let abs_path = lexical_normalize(&cwd.join(path_part));
            direct_alias_paths.push((lhs.to_string(), abs_path.clone()));
            direct_externs.push(DirectExtern {
                arg_idx: 0,
                attached_eq: !two,
                prefix_with_eq: format!("{lhs}="),
                crate_name: ext_crate.to_string(),
                path: abs_path,
            });
            i += if two { 2 } else { 1 };
            continue;
        }

        if arg == "-C" || arg == "--codegen" {
            let val = args.get(i + 1)?.as_str();
            if !normalize_compile_codegen_flag(val, &mut kept_flags, &mut extra_filename) {
                return None;
            }
            i += 2;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--codegen=") {
            if !normalize_compile_codegen_flag(val, &mut kept_flags, &mut extra_filename) {
                return None;
            }
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("-C") {
            if !normalize_compile_codegen_flag(val, &mut kept_flags, &mut extra_filename) {
                return None;
            }
            i += 1;
            continue;
        }

        if let Some(res) = take_eq_or_next(args, i, "--cap-lints") {
            let (val, two) = res.ok()?;
            if val.is_empty() {
                return None;
            }
            kept_flags.push(("--cap-lints".to_string(), val.to_string()));
            i += if two { 2 } else { 1 };
            continue;
        }

        let long_lint = [
            ("--allow", "--allow"),
            ("--warn", "--warn"),
            ("--force-warn", "--force-warn"),
            ("--deny", "--deny"),
            ("--forbid", "--forbid"),
        ]
        .into_iter()
        .find_map(|(flag, canon)| take_eq_or_next(args, i, flag).map(|res| (canon, res)));
        if let Some((canon, res)) = long_lint {
            let (val, two) = res.ok()?;
            if val.is_empty() || (matches!(canon, "--warn" | "--force-warn") && val == "help") {
                return None;
            }
            kept_flags.push((canon.to_string(), val.to_string()));
            i += if two { 2 } else { 1 };
            continue;
        }

        if let Some((short_flag, canon)) = [
            ("-A", "--allow"),
            ("-W", "--warn"),
            ("-D", "--deny"),
            ("-F", "--forbid"),
        ]
        .into_iter()
        .find(|(f, _)| arg.starts_with(f))
        {
            if arg == short_flag {
                let val = args.get(i + 1)?.as_str();
                if val.is_empty() || (canon == "--warn" && val == "help") {
                    return None;
                }
                kept_flags.push((canon.to_string(), val.to_string()));
                i += 2;
                continue;
            }
            let rest = &arg[2..];
            let val = rest.strip_prefix('=').unwrap_or(rest);
            if val.is_empty() || (canon == "--warn" && val == "help") {
                return None;
            }
            kept_flags.push((canon.to_string(), val.to_string()));
            i += 1;
            continue;
        }

        if arg == "-g" || arg == "-O" {
            kept_flags.push((arg.to_string(), String::new()));
            i += 1;
            continue;
        }

        if arg.starts_with('-') {
            return None;
        }

        if entry_rs_raw.is_some() {
            return None;
        }
        entry_rs_raw = Some(arg.to_string());
        i += 1;
    }

    let build_script_crate_name = crate_name?;
    if !build_script_crate_name.starts_with("build_script_")
        || !has_bin_crate_type
        || !has_link_emit
        || !has_dep_info_emit
    {
        return None;
    }

    let abs_out_dir = lexical_normalize(&cwd.join(out_dir_raw?));
    let out_comps: Vec<Component<'_>> = abs_out_dir.components().collect();
    let last_build_idx = out_comps
        .iter()
        .rposition(|c| matches!(c, Component::Normal(s) if *s == "build"))?;
    if last_build_idx == 0 {
        return None;
    }
    let mut host_target_profile_dir = PathBuf::new();
    for c in &out_comps[..last_build_idx] {
        host_target_profile_dir.push(c.as_os_str());
    }
    if host_target_profile_dir.as_os_str().is_empty()
        || host_target_profile_dir == Path::new("/")
    {
        return None;
    }

    let manifest_lex = lexical_normalize(manifest_dir);
    let manifest_canon = canonicalize_clean(manifest_dir).ok()?;

    let entry_lex = lexical_normalize(&cwd.join(entry_rs_raw?));
    let rel_entry_lex = entry_lex.strip_prefix(&manifest_lex).ok()?;
    let rel_entry_norm = path_to_forward_slash_string(rel_entry_lex)?;
    let entry_canon = canonicalize_clean(&entry_lex).ok()?;
    let rel_entry_canon = entry_canon.strip_prefix(&manifest_canon).ok()?;
    if rel_entry_canon.as_os_str().is_empty() {
        return None;
    }

    let extra = extra_filename.unwrap_or_default();
    let binary_path = abs_out_dir.join(format!("{build_script_crate_name}{extra}"));
    let dep_info_path = abs_out_dir.join(format!("{build_script_crate_name}{extra}.d"));

    // Resolve full transitive build-dep closure (`prefer_rmeta = false`).
    let resolved =
        dag_store.resolve_transitive_closure_with_mode(&direct_externs, &dep_search_dirs, false)?;
    if !resolved.native_libs.is_empty() {
        return None;
    }

    let mut path_to_digest: HashMap<&Path, &str> = HashMap::new();
    for f in &resolved.files {
        path_to_digest.insert(f.local_path.as_path(), f.digest.as_str());
    }

    let mut sorted_direct_externs: Vec<(String, String)> =
        Vec::with_capacity(direct_alias_paths.len());
    for (alias, abs_path) in &direct_alias_paths {
        let digest = (*path_to_digest.get(abs_path.as_path())?).to_string();
        sorted_direct_externs.push((alias.clone(), digest));
    }
    sorted_direct_externs.sort();

    let mut transitive_linkable_digests: BTreeSet<String> = BTreeSet::new();
    for f in &resolved.files {
        if ArtifactKind::from_path(&f.local_path) != ArtifactKind::Rmeta {
            transitive_linkable_digests.insert(f.digest.clone());
        }
    }

    // Verify emitted `.d` dep-info file.
    let dep_bytes = fs::read(&dep_info_path).ok()?;
    let dep_text = std::str::from_utf8(&dep_bytes).ok()?;

    let out_lex = lexical_normalize(&abs_out_dir);
    let out_canon = canonicalize_clean(&abs_out_dir).ok()?;
    let binary_lex = lexical_normalize(&binary_path);
    let binary_canon = canonicalize_clean(&binary_path).ok();
    let dep_info_lex = lexical_normalize(&dep_info_path);
    let dep_info_canon = canonicalize_clean(&dep_info_path).ok();

    let manifest_cargo_toml_lex = manifest_lex.join("Cargo.toml");
    let manifest_cargo_toml_canon = manifest_canon.join("Cargo.toml");

    let mut saw_primary_target = false;
    let mut env_deps: BTreeSet<(String, Option<String>)> = BTreeSet::new();

    for raw_line in dep_text.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.trim().is_empty() {
            continue;
        }
        if line.as_bytes().starts_with(b"# env-dep:") {
            let (key, opt_val) = match parse_env_dep_line(line.as_bytes()) {
                Some(Ok(pair)) => pair,
                Some(Err(_)) | None => return None,
            };
            if is_allowlisted_dep_info_env_key(&key) {
                env_deps.insert((key, opt_val));
            } else if key == "CARGO_MANIFEST_DIR" {
                let val = opt_val?;
                if !path_matches_lex_or_canon(
                    Path::new(&val),
                    cwd,
                    &manifest_lex,
                    Some(&manifest_canon),
                ) {
                    return None;
                }
                env_deps.insert((key, Some("/__shardc__/src".to_string())));
            } else if key == "CARGO_MANIFEST_PATH" {
                let val = opt_val?;
                if !path_matches_lex_or_canon(
                    Path::new(&val),
                    cwd,
                    &manifest_cargo_toml_lex,
                    Some(&manifest_cargo_toml_canon),
                ) {
                    return None;
                }
                env_deps.insert((key, Some("/__shardc__/src/Cargo.toml".to_string())));
            } else {
                return None;
            }
            continue;
        }
        if line.starts_with('#') {
            return None;
        }
        if line.ends_with('\\') {
            return None;
        }

        let (target_raw, deps_raw) = split_dep_rule_target_deps(line)?;
        let targets = split_makefile_tokens(target_raw)?;
        if targets.is_empty() {
            return None;
        }
        let deps = split_makefile_tokens(deps_raw)?;

        if deps.is_empty() {
            // Phony rule: target must be inside manifest_dir OR equal binary_path / dep_info_path.
            for t in &targets {
                let tp = Path::new(t);
                let in_manifest =
                    is_strict_inside_dir_lex_and_canon(tp, cwd, &manifest_lex, &manifest_canon);
                let is_primary =
                    path_matches_lex_or_canon(tp, cwd, &binary_lex, binary_canon.as_deref())
                        || path_matches_lex_or_canon(
                            tp,
                            cwd,
                            &dep_info_lex,
                            dep_info_canon.as_deref(),
                        );
                if !in_manifest && !is_primary {
                    return None;
                }
            }
        } else {
            for t in &targets {
                let tp = Path::new(t);
                if !is_target_inside_out_dir_lex_and_canon(tp, cwd, &out_lex, &out_canon) {
                    return None;
                }
                if path_matches_lex_or_canon(tp, cwd, &binary_lex, binary_canon.as_deref())
                    || path_matches_lex_or_canon(
                        tp,
                        cwd,
                        &dep_info_lex,
                        dep_info_canon.as_deref(),
                    )
                {
                    saw_primary_target = true;
                }
            }
            for d in &deps {
                if !is_strict_inside_dir_lex_and_canon(
                    Path::new(d),
                    cwd,
                    &manifest_lex,
                    &manifest_canon,
                ) {
                    return None;
                }
            }
        }
    }

    if !saw_primary_target {
        return None;
    }

    let mut hasher = blake3::Hasher::new();
    hash_str(&mut hasher, BUILD_SCRIPT_COMPILE_DIGEST_DOMAIN);
    hash_str(&mut hasher, package_sha256);
    hash_str(&mut hasher, rustc_release);
    hash_str(&mut hasher, rustc_commit_hash);
    hash_str(&mut hasher, host_triple);
    hash_str(&mut hasher, &rel_entry_norm);

    hasher.update(&(kept_flags.len() as u64).to_le_bytes());
    for (flag, val) in &kept_flags {
        hash_str(&mut hasher, flag);
        hash_str(&mut hasher, val);
    }

    hasher.update(&(sorted_direct_externs.len() as u64).to_le_bytes());
    for (alias, digest) in &sorted_direct_externs {
        hash_str(&mut hasher, alias);
        hash_str(&mut hasher, digest);
    }

    hasher.update(&(transitive_linkable_digests.len() as u64).to_le_bytes());
    for digest in &transitive_linkable_digests {
        hash_str(&mut hasher, digest);
    }

    hasher.update(&(env_deps.len() as u64).to_le_bytes());
    for (key, opt_val) in &env_deps {
        hash_str(&mut hasher, key);
        hash_opt_str(&mut hasher, opt_val.as_deref());
    }

    let build_script_compile_digest = hasher.finalize().to_hex().to_string();
    Some(EligibleBuildScriptCompile {
        build_script_crate_name,
        binary_path,
        dep_info_path,
        host_target_profile_dir,
        build_script_compile_digest,
    })
}

fn hash_tier1_manifest_inputs(
    hasher: &mut blake3::Hasher,
    meta: &BuildScriptStubMetadata,
    env: &HashMap<String, String>,
    normalized_rustflags: &[(String, String)],
) {
    // 1. build_script_compile_digest
    hash_str(hasher, &meta.build_script_compile_digest);

    // 2. Toolchain identity
    hash_str(hasher, &meta.rustc_release);
    hash_str(hasher, &meta.rustc_commit_hash);
    hash_str(hasher, &meta.host_triple);

    // 3. Scalar Cargo vars
    const SCALAR_CARGO_VARS: &[&str] = &[
        "TARGET",
        "HOST",
        "PROFILE",
        "OPT_LEVEL",
        "DEBUG",
        "CARGO_PKG_NAME",
        "CARGO_PKG_VERSION",
        "CARGO_MANIFEST_LINKS",
        "RUSTC_BOOTSTRAP",
    ];
    for key in SCALAR_CARGO_VARS {
        hash_str(hasher, key);
        hash_opt_str(hasher, env.get(*key).map(String::as_str));
    }

    // 4. Sorted CARGO_FEATURE_* and CARGO_CFG_*
    let mut features: BTreeMap<&str, &str> = BTreeMap::new();
    let mut cfgs: BTreeMap<&str, &str> = BTreeMap::new();
    let mut deps: BTreeMap<&str, &str> = BTreeMap::new();
    for (k, v) in env {
        if k.starts_with("CARGO_FEATURE_") {
            features.insert(k.as_str(), v.as_str());
        } else if k.starts_with("CARGO_CFG_") {
            cfgs.insert(k.as_str(), v.as_str());
        } else if k.starts_with("DEP_") {
            deps.insert(k.as_str(), v.as_str());
        }
    }

    hasher.update(&(features.len() as u64).to_le_bytes());
    for (k, v) in &features {
        hash_str(hasher, k);
        hash_str(hasher, v);
    }

    hasher.update(&(cfgs.len() as u64).to_le_bytes());
    for (k, v) in &cfgs {
        hash_str(hasher, k);
        hash_str(hasher, v);
    }

    // 5. Normalized CARGO_ENCODED_RUSTFLAGS
    hasher.update(&(normalized_rustflags.len() as u64).to_le_bytes());
    for (flag, val) in normalized_rustflags {
        hash_str(hasher, flag);
        hash_str(hasher, val);
    }

    // 6. Sorted ALL DEP_*
    hasher.update(&(deps.len() as u64).to_le_bytes());
    for (k, v) in &deps {
        hash_str(hasher, k);
        if let Some((crate_id, tail)) = parse_relocatable_dep_root(k, v) {
            hasher.update(&[1]);
            hash_str(hasher, &crate_id);
            hash_str(hasher, &tail);
        } else {
            hasher.update(&[0]);
            hash_str(hasher, v);
        }
    }

    // 7. Determinism & crate-scoped vars
    for key in ["DOCS_RS", "SOURCE_DATE_EPOCH", "ZERO_AR_DATE"] {
        hash_str(hasher, key);
        hash_opt_str(hasher, env.get(key).map(String::as_str));
    }

    let crate_prefix = (!meta.crate_name.is_empty())
        .then(|| format!("{}_", meta.crate_name.replace('-', "_").to_ascii_uppercase()));
    let links_prefix = env
        .get("CARGO_MANIFEST_LINKS")
        .filter(|s| !s.is_empty())
        .map(|s| format!("{}_", s.replace('-', "_").to_ascii_uppercase()));

    let mut crate_scoped: BTreeMap<&str, &str> = BTreeMap::new();
    for (k, v) in env {
        let matches_crate = crate_prefix.as_deref().is_some_and(|p| k.starts_with(p));
        let matches_links = links_prefix.as_deref().is_some_and(|p| k.starts_with(p));
        if matches_crate || matches_links {
            crate_scoped.insert(k.as_str(), v.as_str());
        }
    }

    hasher.update(&(crate_scoped.len() as u64).to_le_bytes());
    for (k, v) in &crate_scoped {
        hash_str(hasher, k);
        hash_str(hasher, v);
    }
}

/// Computes `tier1_manifest_key` (`"shardc-build-script-t1-manifest-v1"`), returning `None`
/// if user-supplied `LD_LIBRARY_PATH` is non-empty or `CARGO_ENCODED_RUSTFLAGS` fails
/// normalization (e.g., `-C target-cpu=native` or unrecognized host-path flag).
pub fn compute_tier1_manifest_key(
    meta: &BuildScriptStubMetadata,
    env: &HashMap<String, String>,
    cargo_host_target_lib_dirs: &[PathBuf],
) -> Option<String> {
    if !has_only_cargo_injected_ld_library_path(meta, env, cargo_host_target_lib_dirs) {
        return None;
    }

    let rustflags = env
        .get("CARGO_ENCODED_RUSTFLAGS")
        .map(String::as_str)
        .unwrap_or("");
    let normalized_rustflags = normalize_encoded_rustflags(rustflags)?;

    let mut hasher = blake3::Hasher::new();
    hash_str(&mut hasher, TIER1_MANIFEST_KEY_DOMAIN);
    hash_tier1_manifest_inputs(&mut hasher, meta, env, &normalized_rustflags);

    Some(hasher.finalize().to_hex().to_string())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostToolchainFingerprint {
    pub os: String,
    pub arch: String,
    pub glibc: Option<(u32, u32)>,
    pub cc_identity: Option<crate::client::cc_wrap::CompilerIdentity>,
    pub cxx_identity: Option<crate::client::cc_wrap::CompilerIdentity>,
    /// Effective `ar` binary `(canonical_path, blake3_hex)` from daemon `FileHashCache`.
    pub ar_fingerprint: Option<(String, String)>,
}

fn resolve_tool_candidate(
    raw_val: &str,
    path_env: Option<&str>,
    cwd: &Path,
    client_bin_dir: &Path,
    self_exe: &Path,
) -> Option<PathBuf> {
    let token = raw_val.split_whitespace().next()?;
    if token.chars().any(std::path::is_separator) {
        let p = lexical_normalize(&cwd.join(token));
        if !crate::client::cc_wrap::is_shardc_cc_wrapper_path(&p, client_bin_dir, self_exe)
            && crate::platform::is_executable_file(&p)
        {
            return Some(p);
        }
        return None;
    }

    if crate::client::cc_wrap::is_shardc_cc_wrapper_path(
        Path::new(token),
        client_bin_dir,
        self_exe,
    ) {
        return None;
    }

    let path_val = path_env.filter(|s| !s.is_empty())?;
    for dir in std::env::split_paths(path_val) {
        let base = if dir.as_os_str().is_empty() {
            cwd.to_path_buf()
        } else if dir.is_relative() {
            cwd.join(&dir)
        } else {
            dir
        };
        let cand = lexical_normalize(&base.join(token));
        if !crate::client::cc_wrap::is_shardc_cc_wrapper_path(&cand, client_bin_dir, self_exe)
            && crate::platform::is_executable_file(&cand)
        {
            return Some(cand);
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn resolve_toolchain_bin(
    base_name: &str,
    effective_target: &str,
    is_host_target: bool,
    env: &HashMap<String, String>,
    path_env: Option<&str>,
    cwd: &Path,
    client_bin_dir: &Path,
    self_exe: &Path,
) -> Option<PathBuf> {
    let mut keys: Vec<String> = Vec::with_capacity(5);
    if !effective_target.is_empty() {
        keys.push(format!("{base_name}_{}", effective_target.replace('-', "_")));
        keys.push(format!("{base_name}_{effective_target}"));
    }
    keys.push(format!("TARGET_{base_name}"));
    if is_host_target {
        keys.push(format!("HOST_{base_name}"));
    }
    keys.push(base_name.to_string());

    for key in keys {
        if let Some(raw_val) = env.get(&key).filter(|s| !s.trim().is_empty())
            && let Some(resolved) =
                resolve_tool_candidate(raw_val, path_env, cwd, client_bin_dir, self_exe)
        {
            return Some(resolved);
        }
    }
    None
}

/// Probes host OS/arch, daemon-cached glibc, effective C/C++ `CompilerIdentity`
/// (reusing `cc_wrap::probe_compiler_identity` with disk cache), and effective `ar`
/// binary fingerprint (via `backend.hash_files`).
/// Missing or unprobable tools yield `None` (with `tracing::debug!`) so non-C Tier 2
/// crates (e.g. Wayland XML / pkg-config) still cache cleanly.
pub async fn probe_host_toolchain_fingerprint(
    config: &crate::config::Config,
    meta: &BuildScriptStubMetadata,
    env: &HashMap<String, String>,
    cwd: &Path,
    backend: &dyn BuildScriptCacheBackend,
    client_bin_dir: &Path,
    self_exe: &Path,
) -> HostToolchainFingerprint {
    let os = std::env::consts::OS.to_string();
    let arch = std::env::consts::ARCH.to_string();
    let glibc = match backend.get_host_glibc().await {
        Ok(g) => g,
        Err(err) => {
            tracing::debug!(
                error = %err,
                "failed to fetch host glibc from daemon for Tier 2 fingerprint"
            );
            None
        }
    };

    let host = env
        .get("HOST")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(&meta.host_triple);
    let target = env
        .get("TARGET")
        .map(String::as_str)
        .filter(|s| !s.is_empty());
    let effective_target = target.unwrap_or(host);
    let is_host_target = target.is_none() || target == Some(host);
    let path_env = env.get("PATH").map(String::as_str);

    let cc_path = resolve_toolchain_bin(
        "CC",
        effective_target,
        is_host_target,
        env,
        path_env,
        cwd,
        client_bin_dir,
        self_exe,
    )
    .or_else(|| {
        crate::client::cc_wrap::resolve_real_compiler(
            false,
            cwd,
            client_bin_dir,
            self_exe,
            path_env.map(OsStr::new),
        )
        .ok()
    });

    let cxx_path = resolve_toolchain_bin(
        "CXX",
        effective_target,
        is_host_target,
        env,
        path_env,
        cwd,
        client_bin_dir,
        self_exe,
    )
    .or_else(|| {
        crate::client::cc_wrap::resolve_real_compiler(
            true,
            cwd,
            client_bin_dir,
            self_exe,
            path_env.map(OsStr::new),
        )
        .ok()
    });

    let ar_path = resolve_toolchain_bin(
        "AR",
        effective_target,
        is_host_target,
        env,
        path_env,
        cwd,
        client_bin_dir,
        self_exe,
    )
    .or_else(|| resolve_tool_candidate("ar", path_env, cwd, client_bin_dir, self_exe));

    // Probe C and C++ sequentially because `probe_compiler_identity` persists
    // `cc_probe_cache.json` via a shared temp filename.
    let cc_identity = match cc_path {
        Some(ref p) => {
            match crate::client::cc_wrap::probe_compiler_identity(config, p, "c", cwd).await {
                Ok(id) => Some(id),
                Err(err) => {
                    tracing::debug!(
                        error = %err,
                        compiler = %p.display(),
                        "failed to probe C compiler identity for Tier 2 fingerprint"
                    );
                    None
                }
            }
        }
        None => None,
    };

    let cxx_identity = match cxx_path {
        Some(ref p) => {
            match crate::client::cc_wrap::probe_compiler_identity(config, p, "c++", cwd).await {
                Ok(id) => Some(id),
                Err(err) => {
                    tracing::debug!(
                        error = %err,
                        compiler = %p.display(),
                        "failed to probe C++ compiler identity for Tier 2 fingerprint"
                    );
                    None
                }
            }
        }
        None => None,
    };

    let ar_fingerprint = if let Some(ar_path) = ar_path {
        let canon_ar = canonicalize_clean(&ar_path).unwrap_or(ar_path);
        match backend.hash_files(std::slice::from_ref(&canon_ar)).await {
            Ok(hashes) => hashes
                .into_iter()
                .next()
                .flatten()
                .map(|hex| (canon_ar.to_string_lossy().into_owned(), hex)),
            Err(err) => {
                tracing::debug!(
                    error = %err,
                    path = %canon_ar.display(),
                    "failed to hash ar binary for Tier 2 fingerprint"
                );
                None
            }
        }
    } else {
        None
    };

    HostToolchainFingerprint {
        os,
        arch,
        glibc,
        cc_identity,
        cxx_identity,
        ar_fingerprint,
    }
}

fn push_triple_suffixes(out: &mut Vec<String>, triple: &str) {
    if triple.is_empty() {
        return;
    }
    if !out.iter().any(|s| s == triple) {
        out.push(triple.to_string());
    }
    let underscored = triple.replace('-', "_");
    if !out.iter().any(|s| s == &underscored) {
        out.push(underscored);
    }
}

fn tier2_triple_suffixes_from_opts(
    host_triple_meta: &str,
    host_env: Option<&str>,
    target_env: Option<&str>,
) -> Vec<String> {
    let mut suffixes = Vec::new();
    let host = host_env
        .filter(|s| !s.is_empty())
        .unwrap_or(host_triple_meta);
    push_triple_suffixes(&mut suffixes, host);
    if let Some(target) = target_env.filter(|s| !s.is_empty()) {
        push_triple_suffixes(&mut suffixes, target);
    }
    suffixes
}

fn tier2_triple_suffixes(
    meta: &BuildScriptStubMetadata,
    env: &HashMap<String, String>,
) -> Vec<String> {
    tier2_triple_suffixes_from_opts(
        &meta.host_triple,
        env.get("HOST").map(String::as_str),
        env.get("TARGET").map(String::as_str),
    )
}

fn is_tier2_native_env_key_with_suffixes(key: &str, suffixes: &[String]) -> bool {
    if matches!(
        key,
        "CC" | "CXX"
            | "AR"
            | "LD"
            | "RANLIB"
            | "HOST_CC"
            | "HOST_CXX"
            | "HOST_AR"
            | "HOST_CFLAGS"
            | "HOST_CXXFLAGS"
            | "TARGET_CC"
            | "TARGET_CXX"
            | "TARGET_AR"
            | "TARGET_CFLAGS"
            | "TARGET_CXXFLAGS"
            | "CFLAGS"
            | "CXXFLAGS"
            | "CPPFLAGS"
            | "LDFLAGS"
            | "CRATE_CC_NO_DEFAULTS"
            | "RUSTC_LINKER"
            | "CROSS_COMPILE"
    ) {
        return true;
    }

    for prefix in [
        "CC_",
        "CXX_",
        "AR_",
        "CFLAGS_",
        "CXXFLAGS_",
        "CPPFLAGS_",
        "LDFLAGS_",
    ] {
        if let Some(rest) = key.strip_prefix(prefix)
            && suffixes.iter().any(|s| s == rest)
        {
            return true;
        }
    }

    (key.starts_with("CMAKE_") && key != "CMAKE_BUILD_PARALLEL_LEVEL")
        || key.starts_with("PKG_CONFIG")
        || key.starts_with("BINDGEN_")
        || key.starts_with("LIBCLANG_")
        || key.starts_with("PROTOC")
        || key.starts_with("VCPKG_")
}

fn is_tier2_native_env_key(
    key: &str,
    meta: &BuildScriptStubMetadata,
    env: &HashMap<String, String>,
) -> bool {
    let suffixes = tier2_triple_suffixes(meta, env);
    is_tier2_native_env_key_with_suffixes(key, &suffixes)
}

fn is_tier2_compiler_path_env_key(key: &str, suffixes: &[String]) -> bool {
    matches!(
        key,
        "CC" | "CXX" | "HOST_CC" | "HOST_CXX" | "TARGET_CC" | "TARGET_CXX"
    ) || key
        .strip_prefix("CC_")
        .is_some_and(|rest| suffixes.iter().any(|s| s == rest))
        || key
            .strip_prefix("CXX_")
            .is_some_and(|rest| suffixes.iter().any(|s| s == rest))
}

fn hash_compiler_identity(
    hasher: &mut blake3::Hasher,
    id: Option<&crate::client::cc_wrap::CompilerIdentity>,
) {
    match id {
        Some(c) => {
            hasher.update(&[1]);
            hash_str(hasher, &c.version_banner);
            hash_str(hasher, &c.target_triple);
            hash_str(hasher, &c.default_defines_digest);
            hasher.update(&[u8::from(c.supports_debug_prefix_map)]);
            hasher.update(&[u8::from(c.supports_macro_prefix_map)]);
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

/// Computes `tier2_manifest_key` (`"shardc-build-script-t2-manifest-v1"`), extending
/// all Tier 1 key inputs with `HostToolchainFingerprint`, `user_ld_library_path`, and
/// the exact set of sanitized native toolchain env vars (OMITTING any compiler-path var
/// whose value matches `cc_wrap::is_shardc_cc_wrapper_path`, and excluding Cargo-injected
/// `LD_LIBRARY_PATH` & `CMAKE_BUILD_PARALLEL_LEVEL`).
/// Returns `None` if `CARGO_ENCODED_RUSTFLAGS` fails normalization.
pub fn compute_tier2_manifest_key(
    meta: &BuildScriptStubMetadata,
    env: &HashMap<String, String>,
    cargo_host_target_lib_dirs: &[PathBuf],
    fingerprint: &HostToolchainFingerprint,
    client_bin_dir: &Path,
    self_exe: &Path,
) -> Option<String> {
    let rustflags = env
        .get("CARGO_ENCODED_RUSTFLAGS")
        .map(String::as_str)
        .unwrap_or("");
    let normalized_rustflags = normalize_encoded_rustflags(rustflags)?;

    let mut hasher = blake3::Hasher::new();
    hash_str(&mut hasher, TIER2_MANIFEST_KEY_DOMAIN);
    hash_tier1_manifest_inputs(&mut hasher, meta, env, &normalized_rustflags);

    // HostToolchainFingerprint
    hash_str(&mut hasher, &fingerprint.os);
    hash_str(&mut hasher, &fingerprint.arch);
    match fingerprint.glibc {
        Some((major, minor)) => {
            hasher.update(&[1]);
            hasher.update(&major.to_le_bytes());
            hasher.update(&minor.to_le_bytes());
        }
        None => {
            hasher.update(&[0]);
        }
    }
    hash_compiler_identity(&mut hasher, fingerprint.cc_identity.as_ref());
    hash_compiler_identity(&mut hasher, fingerprint.cxx_identity.as_ref());
    match &fingerprint.ar_fingerprint {
        Some((path, hex)) => {
            hasher.update(&[1]);
            hash_str(&mut hasher, path);
            hash_str(&mut hasher, hex);
        }
        None => {
            hasher.update(&[0]);
        }
    }

    // User-supplied LD_LIBRARY_PATH segments
    let user_ld_library_path = extract_user_ld_library_path(meta, env, cargo_host_target_lib_dirs);
    hasher.update(&(user_ld_library_path.len() as u64).to_le_bytes());
    for seg in &user_ld_library_path {
        hash_str(&mut hasher, seg);
    }

    // Sanitized native toolchain env vars (omitting shardc cc-wrap shims completely)
    let suffixes = tier2_triple_suffixes(meta, env);
    let mut native_env: BTreeMap<&str, &str> = BTreeMap::new();
    for (k, v) in env {
        if !is_tier2_native_env_key_with_suffixes(k, &suffixes) {
            continue;
        }
        if is_tier2_compiler_path_env_key(k, &suffixes)
            && crate::client::cc_wrap::is_shardc_cc_wrapper_path(
                Path::new(v),
                client_bin_dir,
                self_exe,
            )
        {
            continue;
        }
        native_env.insert(k.as_str(), v.as_str());
    }
    hasher.update(&(native_env.len() as u64).to_le_bytes());
    for (k, v) in &native_env {
        hash_str(&mut hasher, k);
        hash_str(&mut hasher, v);
    }

    Some(hasher.finalize().to_hex().to_string())
}

/// Exact predicate of env var keys semantically covered by `tier2_manifest_key`:
/// `is_covered_by_tier1_manifest_key(key, meta, env) || key == "LD_LIBRARY_PATH"
/// || is_tier2_native_env_key(key, meta, env)`.
pub fn is_covered_by_tier2_manifest_key(
    key: &str,
    meta: &BuildScriptStubMetadata,
    env: &HashMap<String, String>,
) -> bool {
    is_covered_by_tier1_manifest_key(key, meta, env)
        || key == "LD_LIBRARY_PATH"
        || is_tier2_native_env_key(key, meta, env)
}

fn is_covered_by_tier1_manifest_key(
    key: &str,
    meta: &BuildScriptStubMetadata,
    env: &HashMap<String, String>,
) -> bool {
    if matches!(
        key,
        "TARGET"
            | "HOST"
            | "PROFILE"
            | "OPT_LEVEL"
            | "DEBUG"
            | "CARGO_MANIFEST_LINKS"
            | "RUSTC_BOOTSTRAP"
            | "CARGO_ENCODED_RUSTFLAGS"
            | "DOCS_RS"
            | "SOURCE_DATE_EPOCH"
            | "ZERO_AR_DATE"
            | "RUSTC"
            | "NUM_JOBS"
            | "CARGO_MAKEFLAGS"
            | "CMAKE_BUILD_PARALLEL_LEVEL"
    ) {
        return true;
    }
    if key.starts_with("CARGO_PKG_")
        || key.starts_with("CARGO_FEATURE_")
        || key.starts_with("CARGO_CFG_")
        || key.starts_with("DEP_")
    {
        return true;
    }
    if !meta.crate_name.is_empty() {
        let crate_prefix = format!("{}_", meta.crate_name.replace('-', "_").to_ascii_uppercase());
        if key.starts_with(&crate_prefix) {
            return true;
        }
    }
    if let Some(links) = env.get("CARGO_MANIFEST_LINKS").filter(|s| !s.is_empty()) {
        let links_prefix = format!("{}_", links.replace('-', "_").to_ascii_uppercase());
        if key.starts_with(&links_prefix) {
            return true;
        }
    }
    false
}

fn is_shardc_wrapper_path_value(val: &str, self_exe: &Path, data_dir: &Path) -> bool {
    if val.is_empty() {
        return false;
    }
    let p = Path::new(val);
    if p.components().count() == 1 && strip_exe_suffix(val) == "shardc" {
        return true;
    }
    let p_lex = lexical_normalize(p);
    let self_lex = lexical_normalize(self_exe);
    if p == self_exe || p_lex == self_lex {
        return true;
    }
    let bin_dir = data_dir.join("client").join("bin");
    let cc_wrap_dir = lexical_normalize(&bin_dir.join("cc-wrap"));
    if p_lex.starts_with(&cc_wrap_dir) {
        return true;
    }
    for known in [
        bin_dir.join("shardc"),
        bin_dir.join("shardc.exe"),
        bin_dir.join("shardc-rustdoc"),
        bin_dir.join("shardc-rustdoc.exe"),
        bin_dir.join("shardc-cc"),
        bin_dir.join("shardc-cxx"),
    ] {
        if p_lex == lexical_normalize(&known) {
            return true;
        }
    }
    if crate::platform::files_match_by_identity_or_hash(p, self_exe) {
        return true;
    }
    if let (Ok(canon_p), Ok(canon_self)) = (canonicalize_clean(p), canonicalize_clean(self_exe))
        && canon_p == canon_self
    {
        return true;
    }
    false
}

fn normalize_watched_env_value<'a>(
    key: &str,
    env: &'a HashMap<String, String>,
    self_exe: &Path,
    data_dir: &Path,
) -> Option<&'a str> {
    let val = env.get(key)?.as_str();
    if key == "RUSTC_WRAPPER" && is_shardc_wrapper_path_value(val, self_exe, data_dir) {
        return None;
    }
    // Normalize explicit cc-wrap shim paths in any watched env var to unset (`None`).
    let client_bin_dir = data_dir.join("client").join("bin");
    if crate::client::cc_wrap::is_shardc_cc_wrapper_path(Path::new(val), &client_bin_dir, self_exe)
    {
        return None;
    }
    Some(val)
}

fn path_spec_sort_key(
    spec: Option<&crate::proto::BuildScriptPathSpec>,
) -> (u8, &str, &str) {
    match spec.and_then(|s| s.kind.as_ref()) {
        None => (0, "", ""),
        Some(crate::proto::build_script_path_spec::Kind::AbsolutePath(p)) => (1, p.as_str(), ""),
        Some(crate::proto::build_script_path_spec::Kind::DepRoot(dr)) => {
            (2, dr.env_key.as_str(), dr.rel_path.as_str())
        }
    }
}

type ExternalDepSortKey<'a> = (
    u8,
    (u8, &'a str, &'a str),
    &'a [u8],
    bool,
    &'a str,
    Option<&'a str>,
    Option<&'a [u8]>,
);

fn external_dep_sort_key(dep: &crate::proto::BuildScriptExternalDep) -> ExternalDepSortKey<'_> {
    use crate::proto::build_script_external_dep::Kind;
    match dep.kind.as_ref() {
        None => (0, (0, "", ""), &[][..], false, "", None, None),
        Some(Kind::FileExists(fe)) => (
            1,
            path_spec_sort_key(fe.path_spec.as_ref()),
            fe.blake3_digest.as_slice(),
            false,
            "",
            None,
            None,
        ),
        Some(Kind::DirExists(spec)) => {
            (2, path_spec_sort_key(Some(spec)), &[][..], false, "", None, None)
        }
        Some(Kind::PathMissing(pm)) => (
            3,
            path_spec_sort_key(pm.path_spec.as_ref()),
            &[][..],
            pm.follow_symlinks,
            "",
            None,
            None,
        ),
        Some(Kind::SymlinkTarget(st)) => (
            4,
            path_spec_sort_key(st.path_spec.as_ref()),
            &[][..],
            false,
            st.target.as_str(),
            None,
            None,
        ),
        Some(Kind::PathExecutable(pe)) => (
            5,
            (0, "", ""),
            &[][..],
            false,
            pe.name.as_str(),
            pe.resolved_path.as_deref(),
            pe.blake3_digest.as_deref(),
        ),
        Some(Kind::DirListing(dl)) => (
            6,
            path_spec_sort_key(dl.path_spec.as_ref()),
            dl.sorted_names_blake3.as_slice(),
            false,
            "",
            None,
            None,
        ),
    }
}

/// Canonically sorts and deduplicates `observed_external_deps` in total deterministic
/// order across all 6 `BuildScriptExternalDep::Kind` variants and both
/// `BuildScriptPathSpec::Kind` variants so identical observations always produce
/// bit-identical `variant_zstd` bytes and `concrete_key` hashes.
pub fn canonical_sort_external_deps(deps: &mut Vec<crate::proto::BuildScriptExternalDep>) {
    deps.sort_by(|a, b| external_dep_sort_key(a).cmp(&external_dep_sort_key(b)));
    deps.dedup();
}

fn hash_bytes(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

fn hash_opt_bytes(hasher: &mut blake3::Hasher, opt: Option<&[u8]>) {
    match opt {
        Some(bytes) => {
            hasher.update(&[1]);
            hash_bytes(hasher, bytes);
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

fn hash_path_spec(
    hasher: &mut blake3::Hasher,
    spec: Option<&crate::proto::BuildScriptPathSpec>,
) {
    match spec.and_then(|s| s.kind.as_ref()) {
        None => {
            hasher.update(&[0]);
        }
        Some(crate::proto::build_script_path_spec::Kind::AbsolutePath(p)) => {
            hasher.update(&[1]);
            hash_str(hasher, p);
        }
        Some(crate::proto::build_script_path_spec::Kind::DepRoot(dr)) => {
            hasher.update(&[2]);
            hash_str(hasher, &dr.env_key);
            hash_str(hasher, &dr.rel_path);
        }
    }
}

fn hash_external_dep(hasher: &mut blake3::Hasher, dep: &crate::proto::BuildScriptExternalDep) {
    use crate::proto::build_script_external_dep::Kind;
    match dep.kind.as_ref() {
        None => {
            hasher.update(&[0]);
        }
        Some(Kind::FileExists(fe)) => {
            hasher.update(&[1]);
            hash_path_spec(hasher, fe.path_spec.as_ref());
            hash_bytes(hasher, &fe.blake3_digest);
        }
        Some(Kind::DirExists(spec)) => {
            hasher.update(&[2]);
            hash_path_spec(hasher, Some(spec));
        }
        Some(Kind::PathMissing(pm)) => {
            hasher.update(&[3]);
            hash_path_spec(hasher, pm.path_spec.as_ref());
            hasher.update(&[u8::from(pm.follow_symlinks)]);
        }
        Some(Kind::SymlinkTarget(st)) => {
            hasher.update(&[4]);
            hash_path_spec(hasher, st.path_spec.as_ref());
            hash_str(hasher, &st.target);
        }
        Some(Kind::PathExecutable(pe)) => {
            hasher.update(&[5]);
            hash_str(hasher, &pe.name);
            hash_opt_str(hasher, pe.resolved_path.as_deref());
            hash_opt_bytes(hasher, pe.blake3_digest.as_deref());
        }
        Some(Kind::DirListing(dl)) => {
            hasher.update(&[6]);
            hash_path_spec(hasher, dl.path_spec.as_ref());
            hash_bytes(hasher, &dl.sorted_names_blake3);
        }
    }
}

/// Generalized Level-2 `concrete_key` (`"shardc-build-script-result-v1"`):
/// hashes `manifest_key`, canonically sorted/deduplicated `observed_external_deps`
/// (length-prefixed; when empty, writes `0u64` — 100% bit-identical to M1b's
/// `compute_tier1_concrete_key`!), and normalized `watched_env_vars`.
pub fn compute_concrete_key(
    manifest_key: &str,
    observed_external_deps: &[crate::proto::BuildScriptExternalDep],
    watched_env_vars: &[String],
    env: &HashMap<String, String>,
    self_exe: &Path,
    data_dir: &Path,
) -> String {
    let mut sorted_deps_owned: Vec<crate::proto::BuildScriptExternalDep>;
    let sorted_deps: &[crate::proto::BuildScriptExternalDep] = if observed_external_deps.is_empty()
    {
        &[]
    } else {
        sorted_deps_owned = observed_external_deps.to_vec();
        canonical_sort_external_deps(&mut sorted_deps_owned);
        &sorted_deps_owned
    };

    let mut sorted_keys: BTreeSet<&str> = BTreeSet::new();
    for k in watched_env_vars {
        sorted_keys.insert(k.as_str());
    }

    let mut hasher = blake3::Hasher::new();
    hash_str(&mut hasher, TIER1_CONCRETE_KEY_DOMAIN);
    hash_str(&mut hasher, manifest_key);
    hasher.update(&(sorted_deps.len() as u64).to_le_bytes());
    for dep in sorted_deps {
        hash_external_dep(&mut hasher, dep);
    }
    hasher.update(&(sorted_keys.len() as u64).to_le_bytes());
    for key in sorted_keys {
        hash_str(&mut hasher, key);
        let norm_val = normalize_watched_env_value(key, env, self_exe, data_dir);
        hash_opt_str(&mut hasher, norm_val);
    }

    hasher.finalize().to_hex().to_string()
}

/// Computes Level-2 `concrete_key` (`"shardc-build-script-result-v1"`) for Tier 1
/// (empty external deps + normalized filtered `watched_env_vars`).
pub fn compute_tier1_concrete_key(
    tier1_manifest_key: &str,
    watched_env_vars: &[String],
    env: &HashMap<String, String>,
    self_exe: &Path,
    data_dir: &Path,
) -> String {
    compute_concrete_key(
        tier1_manifest_key,
        &[],
        watched_env_vars,
        env,
        self_exe,
        data_dir,
    )
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_blake3_hex(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[2 * i])?;
        let lo = hex_nibble(bytes[2 * i + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

/// Computes bounded sorted-names BLAKE3 (`<= 4_096` entries) for `DirListing`.
/// Returns `Ok(None)` if the directory is missing, not a directory, unreadable
/// (`NotFound`/`NotADirectory`/`PermissionDenied`), or contains `> 4_096` entries.
pub fn compute_dir_listing_digest(dir: &Path) -> anyhow::Result<Option<[u8; 32]>> {
    use crate::client::build_script_observer::MAX_EXTERNAL_DIR_LISTING_ENTRIES;

    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound
                    | io::ErrorKind::NotADirectory
                    | io::ErrorKind::PermissionDenied
            ) =>
        {
            return Ok(None);
        }
        Err(e) => return Err(e.into()),
    };

    let mut names: Vec<Vec<u8>> = Vec::new();
    for entry_res in entries {
        let entry = match entry_res {
            Ok(e) => e,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound
                        | io::ErrorKind::NotADirectory
                        | io::ErrorKind::PermissionDenied
                ) =>
            {
                return Ok(None);
            }
            Err(e) => return Err(e.into()),
        };
        if names.len() >= MAX_EXTERNAL_DIR_LISTING_ENTRIES {
            return Ok(None);
        }
        names.push(entry.file_name().as_encoded_bytes().to_vec());
    }

    names.sort_unstable();
    let mut hasher = blake3::Hasher::new();
    hash_str(&mut hasher, DIR_LISTING_DIGEST_DOMAIN);
    hasher.update(&(names.len() as u64).to_le_bytes());
    for name in &names {
        hash_bytes(&mut hasher, name);
    }
    Ok(Some(*hasher.finalize().as_bytes()))
}

fn validate_path_spec_proto(spec: &crate::proto::BuildScriptPathSpec) -> bool {
    use crate::client::build_script_observer::MAX_TRACEE_PATH_BYTES;
    use crate::proto::build_script_path_spec::Kind;

    match spec.kind.as_ref() {
        Some(Kind::AbsolutePath(p)) => {
            !p.is_empty()
                && p.starts_with('/')
                && p.len() <= MAX_TRACEE_PATH_BYTES
                && !p.contains('\0')
        }
        Some(Kind::DepRoot(dr)) => {
            dr.env_key.starts_with("DEP_")
                && dr.env_key.len() > "DEP_".len()
                && dr.env_key.len() <= 256
                && !dr.env_key.contains(['=', '/', '\0'])
                && (dr.rel_path.is_empty() || validate_bundle_rel_path(&dr.rel_path).is_ok())
        }
        None => false,
    }
}

fn validate_external_dep_proto_list(deps: &[crate::proto::BuildScriptExternalDep]) -> bool {
    use crate::client::build_script_observer::{
        MAX_EXTERNAL_DIR_LISTINGS, MAX_EXTERNAL_EXISTING_FILES, MAX_EXTERNAL_MISSING_PATHS,
        MAX_TRACEE_PATH_BYTES,
    };
    use crate::proto::build_script_external_dep::Kind;

    let mut existing_count: usize = 0;
    let mut missing_count: usize = 0;
    let mut dir_listing_count: usize = 0;

    for dep in deps {
        match dep.kind.as_ref() {
            Some(Kind::FileExists(fe)) => {
                existing_count += 1;
                if existing_count > MAX_EXTERNAL_EXISTING_FILES {
                    return false;
                }
                let Some(spec) = fe.path_spec.as_ref() else {
                    return false;
                };
                if !validate_path_spec_proto(spec) || fe.blake3_digest.len() != 32 {
                    return false;
                }
            }
            Some(Kind::DirExists(spec)) => {
                existing_count += 1;
                if existing_count > MAX_EXTERNAL_EXISTING_FILES {
                    return false;
                }
                if !validate_path_spec_proto(spec) {
                    return false;
                }
            }
            Some(Kind::PathMissing(pm)) => {
                missing_count += 1;
                if missing_count > MAX_EXTERNAL_MISSING_PATHS {
                    return false;
                }
                let Some(spec) = pm.path_spec.as_ref() else {
                    return false;
                };
                if !validate_path_spec_proto(spec) {
                    return false;
                }
            }
            Some(Kind::SymlinkTarget(st)) => {
                existing_count += 1;
                if existing_count > MAX_EXTERNAL_EXISTING_FILES {
                    return false;
                }
                let Some(spec) = st.path_spec.as_ref() else {
                    return false;
                };
                if !validate_path_spec_proto(spec) {
                    return false;
                }
                if st.target.is_empty()
                    || st.target.len() > MAX_TRACEE_PATH_BYTES
                    || st.target.contains('\0')
                {
                    return false;
                }
            }
            Some(Kind::PathExecutable(pe)) => {
                if pe.name.is_empty()
                    || pe.name.len() > 256
                    || pe.name == "."
                    || pe.name == ".."
                    || pe.name.contains('/')
                    || pe.name.contains('\0')
                {
                    return false;
                }
                if pe.resolved_path.is_some() != pe.blake3_digest.is_some() {
                    return false;
                }
                if let (Some(resolved), Some(digest)) = (&pe.resolved_path, &pe.blake3_digest) {
                    existing_count += 1;
                    if existing_count > MAX_EXTERNAL_EXISTING_FILES {
                        return false;
                    }
                    if resolved.is_empty()
                        || !resolved.starts_with('/')
                        || resolved.len() > MAX_TRACEE_PATH_BYTES
                        || resolved.contains('\0')
                        || digest.len() != 32
                    {
                        return false;
                    }
                } else {
                    missing_count += 1;
                    if missing_count > MAX_EXTERNAL_MISSING_PATHS {
                        return false;
                    }
                }
            }
            Some(Kind::DirListing(dl)) => {
                dir_listing_count += 1;
                if dir_listing_count > MAX_EXTERNAL_DIR_LISTINGS {
                    return false;
                }
                let Some(spec) = dl.path_spec.as_ref() else {
                    return false;
                };
                if !validate_path_spec_proto(spec) || dl.sorted_names_blake3.len() != 32 {
                    return false;
                }
            }
            None => return false,
        }
    }

    true
}

fn observed_path_spec_to_proto(
    spec: &crate::client::build_script_observer::ObservedPathSpec,
) -> Option<crate::proto::BuildScriptPathSpec> {
    use crate::client::build_script_observer::{MAX_TRACEE_PATH_BYTES, ObservedPathSpec};
    use crate::proto::{BuildScriptDepRootPath, BuildScriptPathSpec, build_script_path_spec::Kind};

    let proto_spec = match spec {
        ObservedPathSpec::Absolute(p) => {
            let s = p.to_str()?;
            if s.is_empty()
                || !s.starts_with('/')
                || s.len() > MAX_TRACEE_PATH_BYTES
                || s.contains('\0')
            {
                return None;
            }
            BuildScriptPathSpec {
                kind: Some(Kind::AbsolutePath(s.to_string())),
            }
        }
        ObservedPathSpec::DepRoot { env_key, rel_path } => BuildScriptPathSpec {
            kind: Some(Kind::DepRoot(BuildScriptDepRootPath {
                env_key: env_key.clone(),
                rel_path: rel_path.clone(),
            })),
        },
    };
    validate_path_spec_proto(&proto_spec).then_some(proto_spec)
}

/// Converts M1a's raw post-exit `BTreeSet<RawExternalObs>` into canonically sorted,
/// server-validatable `Vec<BuildScriptExternalDep>` using ONE batched `backend.hash_files`
/// call and bounded `compute_dir_listing_digest` (`<= 4_096` entries/dir).
/// Returns `Ok(None)` (fail-closed, do not cache) if any file vanished (`hash_files` -> `None`),
/// any path/symlink target is non-UTF-8 or exceeds `4_096` bytes, any `DepRoot` or
/// `PathExecutable.name` fails server-parity validation, any `DirListing` fails or exceeds
/// `4_096` entries, or deduplicated counts exceed `MAX_EXTERNAL_*` caps.
/// (Cross-platform: `RawExternalObs` is unconditional across OSes.)
pub async fn finalize_observed_external_deps(
    raw_obs: &BTreeSet<crate::client::build_script_observer::RawExternalObs>,
    backend: &dyn BuildScriptCacheBackend,
) -> anyhow::Result<Option<Vec<crate::proto::BuildScriptExternalDep>>> {
    use crate::client::build_script_observer::{MAX_TRACEE_PATH_BYTES, RawExternalObs};
    use crate::proto::{
        BuildScriptDirListing, BuildScriptExternalDep, BuildScriptFileExists,
        BuildScriptPathExecutable, BuildScriptPathMissing, BuildScriptSymlinkTarget,
        build_script_external_dep::Kind,
    };

    let mut unique_paths: Vec<PathBuf> = Vec::new();
    let mut seen_paths: HashSet<PathBuf> = HashSet::new();
    for obs in raw_obs {
        let maybe_path = match obs {
            RawExternalObs::FileExists { local_path, .. } => Some(local_path),
            RawExternalObs::PathExecutable { resolved_path, .. } => resolved_path.as_ref(),
            RawExternalObs::DirExists { .. }
            | RawExternalObs::PathMissing { .. }
            | RawExternalObs::SymlinkTarget { .. }
            | RawExternalObs::DirListing { .. } => None,
        };
        if let Some(p) = maybe_path
            && seen_paths.insert(p.clone())
        {
            unique_paths.push(p.clone());
        }
    }

    let mut hashed: HashMap<PathBuf, [u8; 32]> = HashMap::with_capacity(unique_paths.len());
    if !unique_paths.is_empty() {
        let hashes = backend.hash_files(&unique_paths).await?;
        if hashes.len() != unique_paths.len() {
            return Ok(None);
        }
        for (path, opt_hex) in unique_paths.into_iter().zip(hashes.into_iter()) {
            let Some(hex) = opt_hex else {
                return Ok(None);
            };
            let Some(digest) = decode_blake3_hex(&hex) else {
                return Ok(None);
            };
            hashed.insert(path, digest);
        }
    }

    let mut deps: Vec<BuildScriptExternalDep> = Vec::with_capacity(raw_obs.len());
    for obs in raw_obs {
        let dep_kind = match obs {
            RawExternalObs::FileExists { spec, local_path } => {
                let Some(path_spec) = observed_path_spec_to_proto(spec) else {
                    return Ok(None);
                };
                let Some(&digest) = hashed.get(local_path) else {
                    return Ok(None);
                };
                Kind::FileExists(BuildScriptFileExists {
                    path_spec: Some(path_spec),
                    blake3_digest: digest.to_vec(),
                })
            }
            RawExternalObs::DirExists { spec } => {
                let Some(path_spec) = observed_path_spec_to_proto(spec) else {
                    return Ok(None);
                };
                Kind::DirExists(path_spec)
            }
            RawExternalObs::PathMissing {
                spec,
                follow_symlinks,
            } => {
                let Some(path_spec) = observed_path_spec_to_proto(spec) else {
                    return Ok(None);
                };
                Kind::PathMissing(BuildScriptPathMissing {
                    path_spec: Some(path_spec),
                    follow_symlinks: *follow_symlinks,
                })
            }
            RawExternalObs::SymlinkTarget { spec, target } => {
                let Some(path_spec) = observed_path_spec_to_proto(spec) else {
                    return Ok(None);
                };
                let Some(target_str) = target.to_str() else {
                    return Ok(None);
                };
                if target_str.is_empty()
                    || target_str.len() > MAX_TRACEE_PATH_BYTES
                    || target_str.contains('\0')
                {
                    return Ok(None);
                }
                Kind::SymlinkTarget(BuildScriptSymlinkTarget {
                    path_spec: Some(path_spec),
                    target: target_str.to_string(),
                })
            }
            RawExternalObs::PathExecutable {
                name,
                resolved_path,
            } => {
                let (resolved_str, digest_bytes) = match resolved_path {
                    Some(p) => {
                        let Some(s) = p.to_str() else {
                            return Ok(None);
                        };
                        let Some(&digest) = hashed.get(p) else {
                            return Ok(None);
                        };
                        (Some(s.to_string()), Some(digest.to_vec()))
                    }
                    None => (None, None),
                };
                Kind::PathExecutable(BuildScriptPathExecutable {
                    name: name.clone(),
                    resolved_path: resolved_str,
                    blake3_digest: digest_bytes,
                })
            }
            RawExternalObs::DirListing { spec, local_path } => {
                let Some(path_spec) = observed_path_spec_to_proto(spec) else {
                    return Ok(None);
                };
                let Ok(Some(digest)) = compute_dir_listing_digest(local_path) else {
                    return Ok(None);
                };
                Kind::DirListing(BuildScriptDirListing {
                    path_spec: Some(path_spec),
                    sorted_names_blake3: digest.to_vec(),
                })
            }
        };
        deps.push(BuildScriptExternalDep {
            kind: Some(dep_kind),
        });
    }

    canonical_sort_external_deps(&mut deps);
    if !validate_external_dep_proto_list(&deps) {
        return Ok(None);
    }
    Ok(Some(deps))
}

fn resolve_dep_path(
    spec: &crate::proto::BuildScriptPathSpec,
    env: &HashMap<String, String>,
) -> Option<PathBuf> {
    match spec.kind.as_ref()? {
        crate::proto::build_script_path_spec::Kind::AbsolutePath(p) => Some(PathBuf::from(p)),
        crate::proto::build_script_path_spec::Kind::DepRoot(dr) => {
            if !dr.rel_path.is_empty() && validate_bundle_rel_path(&dr.rel_path).is_err() {
                return None;
            }
            let val = env.get(&dr.env_key)?;
            parse_relocatable_dep_root(&dr.env_key, val)?;
            let joined = if dr.rel_path.is_empty() {
                PathBuf::from(val)
            } else {
                Path::new(val).join(&dr.rel_path)
            };
            Some(lexical_normalize(&joined))
        }
    }
}

/// Verifies all `observed_external_deps` of a candidate `Tier2Observed` manifest variant
/// against the live host filesystem, outer `$PATH`, and relocatable `DEP_*` env vars,
/// batching file hashes through `backend.hash_files` and memoizing into `hash_memo` across
/// variants of the same lookup! Validates untrusted proto invariants upfront (returning
/// `Ok(false)` on any malformed entry or cap overflow). Returns `Ok(true)` iff EVERY
/// dependency matches.
pub async fn verify_observed_external_deps(
    deps: &[crate::proto::BuildScriptExternalDep],
    env: &HashMap<String, String>,
    outer_path_entries: &[PathBuf],
    backend: &dyn BuildScriptCacheBackend,
    hash_memo: &mut HashMap<PathBuf, Option<[u8; 32]>>,
) -> anyhow::Result<bool> {
    use crate::proto::build_script_external_dep::Kind;

    if !validate_external_dep_proto_list(deps) {
        return Ok(false);
    }

    let mut pending_hashes: Vec<(PathBuf, [u8; 32])> = Vec::new();
    for dep in deps {
        match dep.kind.as_ref() {
            Some(Kind::FileExists(fe)) => {
                let Some(spec) = fe.path_spec.as_ref() else {
                    return Ok(false);
                };
                let Some(p) = resolve_dep_path(spec, env) else {
                    return Ok(false);
                };
                let Ok(expected_digest): Result<[u8; 32], _> = fe.blake3_digest.as_slice().try_into()
                else {
                    return Ok(false);
                };
                if let Some(&cached) = hash_memo.get(&p)
                    && cached != Some(expected_digest)
                {
                    return Ok(false);
                }
                pending_hashes.push((p, expected_digest));
            }
            Some(Kind::DirExists(spec)) => {
                let Some(p) = resolve_dep_path(spec, env) else {
                    return Ok(false);
                };
                if !fs::metadata(&p).is_ok_and(|m| m.is_dir()) {
                    return Ok(false);
                }
            }
            Some(Kind::PathMissing(pm)) => {
                let Some(spec) = pm.path_spec.as_ref() else {
                    return Ok(false);
                };
                let Some(p) = resolve_dep_path(spec, env) else {
                    return Ok(false);
                };
                let meta_res = if pm.follow_symlinks {
                    fs::metadata(&p)
                } else {
                    fs::symlink_metadata(&p)
                };
                match meta_res {
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                        ) => {}
                    _ => return Ok(false),
                }
            }
            Some(Kind::SymlinkTarget(st)) => {
                let Some(spec) = st.path_spec.as_ref() else {
                    return Ok(false);
                };
                let Some(p) = resolve_dep_path(spec, env) else {
                    return Ok(false);
                };
                if fs::read_link(&p).ok().as_deref() != Some(Path::new(&st.target)) {
                    return Ok(false);
                }
            }
            Some(Kind::PathExecutable(pe)) => {
                if outer_path_entries.is_empty() {
                    return Ok(false);
                }
                if let (Some(expected_path), Some(digest_bytes)) =
                    (&pe.resolved_path, &pe.blake3_digest)
                {
                    let mut matched: Option<PathBuf> = None;
                    for dir in outer_path_entries {
                        if dir.as_os_str().is_empty() || !dir.is_absolute() {
                            return Ok(false);
                        }
                        let cand = lexical_normalize(&dir.join(&pe.name));
                        if crate::platform::is_executable_file(&cand) {
                            matched = Some(cand);
                            break;
                        }
                    }
                    let Some(cand) = matched else {
                        return Ok(false);
                    };
                    if cand != Path::new(expected_path) {
                        return Ok(false);
                    }
                    let Ok(expected_digest): Result<[u8; 32], _> =
                        digest_bytes.as_slice().try_into()
                    else {
                        return Ok(false);
                    };
                    if let Some(&cached) = hash_memo.get(&cand)
                        && cached != Some(expected_digest)
                    {
                        return Ok(false);
                    }
                    pending_hashes.push((cand, expected_digest));
                } else {
                    for dir in outer_path_entries {
                        if dir.as_os_str().is_empty() || !dir.is_absolute() {
                            return Ok(false);
                        }
                        let cand = lexical_normalize(&dir.join(&pe.name));
                        if crate::platform::is_executable_file(&cand) {
                            return Ok(false);
                        }
                    }
                }
            }
            Some(Kind::DirListing(dl)) => {
                let Some(spec) = dl.path_spec.as_ref() else {
                    return Ok(false);
                };
                let Some(p) = resolve_dep_path(spec, env) else {
                    return Ok(false);
                };
                if compute_dir_listing_digest(&p)
                    .ok()
                    .flatten()
                    .is_none_or(|d| d.as_slice() != dl.sorted_names_blake3.as_slice())
                {
                    return Ok(false);
                }
            }
            None => return Ok(false),
        }
    }

    let mut to_hash: Vec<PathBuf> = Vec::new();
    let mut queued: HashSet<PathBuf> = HashSet::new();
    for (path, _) in &pending_hashes {
        if !hash_memo.contains_key(path) && queued.insert(path.clone()) {
            to_hash.push(path.clone());
        }
    }

    if !to_hash.is_empty() {
        let hashes = backend.hash_files(&to_hash).await?;
        if hashes.len() != to_hash.len() {
            return Ok(false);
        }
        for (path, opt_hex) in to_hash.into_iter().zip(hashes.into_iter()) {
            let decoded = opt_hex.as_deref().and_then(decode_blake3_hex);
            hash_memo.insert(path, decoded);
        }
    }

    for (path, expected_digest) in pending_hashes {
        if hash_memo.get(&path).and_then(|o| *o) != Some(expected_digest) {
            return Ok(false);
        }
    }

    Ok(true)
}

fn push_unique_path_needle(needles: &mut Vec<Vec<u8>>, seen: &mut HashSet<Vec<u8>>, path: &Path) {
    let lex = lexical_normalize(path);
    let raw_bytes = path.as_os_str().as_encoded_bytes();
    let lex_bytes = lex.as_os_str().as_encoded_bytes();
    for cand in [raw_bytes, lex_bytes] {
        if !cand.is_empty() && cand != b"/" && seen.insert(cand.to_vec()) {
            needles.push(cand.to_vec());
        }
    }
    if let Ok(canon) = canonicalize_clean(path) {
        let canon_bytes = canon.as_os_str().as_encoded_bytes();
        if !canon_bytes.is_empty() && canon_bytes != b"/" && seen.insert(canon_bytes.to_vec()) {
            needles.push(canon_bytes.to_vec());
        }
    }
}

fn push_replacement_rule(
    rules: &mut Vec<(Vec<u8>, Vec<u8>)>,
    seen: &mut HashSet<(Vec<u8>, Vec<u8>)>,
    from: &Path,
    to: &str,
) {
    let from_lex = lexical_normalize(from);
    let to_bytes = to.as_bytes().to_vec();
    for cand in [from.as_os_str().as_encoded_bytes(), from_lex.as_os_str().as_encoded_bytes()] {
        if !cand.is_empty() && cand != b"/" {
            let pair = (cand.to_vec(), to_bytes.clone());
            if seen.insert(pair.clone()) {
                rules.push(pair);
            }
        }
    }
    if let Ok(canon) = canonicalize_clean(from) {
        let canon_bytes = canon.as_os_str().as_encoded_bytes();
        if !canon_bytes.is_empty() && canon_bytes != b"/" {
            let pair = (canon_bytes.to_vec(), to_bytes);
            if seen.insert(pair.clone()) {
                rules.push(pair);
            }
        }
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return false;
    }
    if haystack.len() < needle.len() {
        return false;
    }
    let first = needle[0];
    let mut i = 0usize;
    while i + needle.len() <= haystack.len() {
        let Some(rel) = haystack[i..].iter().position(|&b| b == first) else {
            return false;
        };
        let pos = i + rel;
        if pos + needle.len() > haystack.len() {
            return false;
        }
        if &haystack[pos..pos + needle.len()] == needle {
            return true;
        }
        i = pos + 1;
    }
    false
}

fn contains_any_needle(haystack: &[u8], needles: &[Vec<u8>]) -> bool {
    needles.iter().any(|n| contains_subslice(haystack, n))
}

fn contains_any_needle_streaming<R: Read>(mut reader: R, needles: &[Vec<u8>]) -> io::Result<bool> {
    let max_len = needles.iter().map(Vec::len).max().unwrap_or(0);
    if max_len == 0 {
        return Ok(false);
    }
    const CHUNK_SIZE: usize = 64 * 1024;
    let overlap = max_len.saturating_sub(1);
    let mut buf = vec![0u8; overlap + CHUNK_SIZE];
    let mut carry = 0usize;

    loop {
        let n = match reader.read(&mut buf[carry..]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        let total = carry + n;
        if contains_any_needle(&buf[..total], needles) {
            return Ok(true);
        }
        if overlap > 0 {
            let keep = total.min(overlap);
            buf.copy_within(total - keep..total, 0);
            carry = keep;
        } else {
            carry = 0;
        }
    }

    Ok(false)
}

fn is_ar_archive_magic(path: &Path) -> bool {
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

    let mut hdr = [0u8; 8];
    let mut n = 0;
    while n < hdr.len() {
        match file.read(&mut hdr[n..]) {
            Ok(0) => break,
            Ok(read) => n += read,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return false,
        }
    }
    n == 8 && &hdr == b"!<arch>\n"
}

fn is_disallowed_tier1_native_artifact(path: &Path, file_name: &str) -> bool {
    if let Some(ext) = path.extension().and_then(|e| e.to_str())
        && matches!(
            ext.to_ascii_lowercase().as_str(),
            "a" | "o" | "obj" | "lib" | "so" | "dylib" | "dll" | "rlib" | "rmeta"
        )
    {
        return true;
    }
    if is_versioned_shared_object_name(file_name) {
        return true;
    }
    is_compiled_native_binary(path) || is_ar_archive_magic(path)
}

fn canonicalize_with_nonexistent_tail(path: &Path) -> Option<PathBuf> {
    match fs::symlink_metadata(path) {
        Ok(_) => canonicalize_clean(path).ok(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let mut cur = path.parent();
            while let Some(anc) = cur {
                match fs::symlink_metadata(anc) {
                    Ok(_) => {
                        let canon_anc = canonicalize_clean(anc).ok()?;
                        let tail = path.strip_prefix(anc).ok()?;
                        return Some(canon_anc.join(tail));
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {
                        cur = anc.parent();
                    }
                    Err(_) => return None,
                }
            }
            None
        }
        Err(_) => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_rerun_if_changed_path(
    raw_path_str: &str,
    manifest_dir: &Path,
    manifest_lex: &Path,
    manifest_canon: Option<&Path>,
    out_lex: &Path,
    out_canon: Option<&Path>,
    observed_external_deps: &[crate::proto::BuildScriptExternalDep],
    env: &HashMap<String, String>,
) -> bool {
    if raw_path_str.contains('\0') {
        return false;
    }
    let raw_path = Path::new(raw_path_str);
    if raw_path
        .components()
        .any(|c| matches!(c, Component::Normal(s) if s == ".git"))
    {
        return false;
    }
    let joined = if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else {
        manifest_dir.join(raw_path)
    };
    let joined_comps: Vec<Component<'_>> = joined.components().collect();
    if let Some(last_parent_idx) = joined_comps
        .iter()
        .rposition(|c| matches!(c, Component::ParentDir))
    {
        let mut prefix = PathBuf::new();
        for comp in &joined_comps[..last_parent_idx] {
            prefix.push(comp.as_os_str());
            if matches!(comp, Component::Normal(_))
                && fs::symlink_metadata(&prefix).is_ok_and(|m| m.file_type().is_symlink())
            {
                return false;
            }
        }
    }
    let lexical_resolved = lexical_normalize(&joined);
    if lexical_resolved
        .components()
        .any(|c| matches!(c, Component::Normal(s) if s == ".git"))
    {
        return false;
    }

    let in_lexical_or_canon_root = lexical_resolved.starts_with(manifest_lex)
        || manifest_canon.is_some_and(|c| lexical_resolved.starts_with(c))
        || lexical_resolved.starts_with(out_lex)
        || out_canon.is_some_and(|c| lexical_resolved.starts_with(c));
    if in_lexical_or_canon_root {
        return match fs::symlink_metadata(&lexical_resolved) {
            Ok(_) => {
                let Ok(canon) = canonicalize_clean(&lexical_resolved) else {
                    return false; // Dangling symlink or canonicalize failure
                };
                let in_manifest = manifest_canon.is_some_and(|mc| canon.starts_with(mc));
                let in_out = out_canon.is_some_and(|oc| canon.starts_with(oc));
                in_manifest || in_out
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let mut cur = lexical_resolved.parent();
                while let Some(anc) = cur {
                    match fs::symlink_metadata(anc) {
                        Ok(_) => {
                            let Ok(canon) = canonicalize_clean(anc) else {
                                return false;
                            };
                            let in_manifest =
                                manifest_canon.is_some_and(|mc| canon.starts_with(mc));
                            let in_out = out_canon.is_some_and(|oc| canon.starts_with(oc));
                            return in_manifest || in_out;
                        }
                        Err(err) if err.kind() == io::ErrorKind::NotFound => {
                            cur = anc.parent();
                        }
                        Err(_) => return false,
                    }
                }
                false
            }
            Err(_) => false,
        };
    }

    if observed_external_deps.is_empty() {
        return false;
    }

    let Some(canon_resolved) = canonicalize_with_nonexistent_tail(&lexical_resolved) else {
        return false;
    };
    if canon_resolved
        .components()
        .any(|c| matches!(c, Component::Normal(s) if s == ".git"))
    {
        return false;
    }

    let mut tracked_paths: HashSet<PathBuf> = HashSet::new();
    let mut insert_tracked = |p: &Path| {
        let lex = lexical_normalize(p);
        if let Some(canon) = canonicalize_with_nonexistent_tail(&lex) {
            tracked_paths.insert(canon);
        }
        tracked_paths.insert(lex);
    };

    for dep in observed_external_deps {
        use crate::proto::build_script_external_dep::Kind;
        let maybe_path = match dep.kind.as_ref() {
            Some(Kind::FileExists(fe)) => fe
                .path_spec
                .as_ref()
                .filter(|s| validate_path_spec_proto(s))
                .and_then(|s| resolve_dep_path(s, env)),
            Some(Kind::DirExists(spec)) => Some(spec)
                .filter(|s| validate_path_spec_proto(s))
                .and_then(|s| resolve_dep_path(s, env)),
            Some(Kind::PathMissing(pm)) => pm
                .path_spec
                .as_ref()
                .filter(|s| validate_path_spec_proto(s))
                .and_then(|s| resolve_dep_path(s, env)),
            Some(Kind::SymlinkTarget(st)) => st
                .path_spec
                .as_ref()
                .filter(|s| validate_path_spec_proto(s))
                .and_then(|s| resolve_dep_path(s, env)),
            Some(Kind::DirListing(dl)) => dl
                .path_spec
                .as_ref()
                .filter(|s| validate_path_spec_proto(s))
                .and_then(|s| resolve_dep_path(s, env)),
            Some(Kind::PathExecutable(pe)) => pe.resolved_path.as_deref().map(PathBuf::from),
            None => None,
        };
        if let Some(p) = maybe_path {
            insert_tracked(&p);
        }
    }

    tracked_paths.contains(&lexical_resolved) || tracked_paths.contains(&canon_resolved)
}

/// Captures, canonicalizes, leak-scans, and zstd-packs a Tier 1 or Tier 2 `OUT_DIR` + stdio run.
/// Returns `Ok(CaptureBuildScriptOutcome::Disqualified(code))` (fail-closed, do not cache) on
/// invalid tier, `cargo::error=`, cap overflow, disallowed native artifacts in `OUT_DIR`,
/// escaping symlinks, residual UTF-8/stdio path leaks, non-UTF-8 raw byte path leaks, or
/// `<private_dir>` leaks.
#[allow(clippy::too_many_arguments)]
pub fn capture_build_script_result(
    out_dir: &Path,
    manifest_dir: &Path,
    private_tmp_dir: &Path,
    private_tmp_dir_canonical: Option<&Path>,
    stdout: &[u8],
    stderr: &[u8],
    env: &HashMap<String, String>,
    meta: &BuildScriptStubMetadata,
    tier: crate::proto::BuildScriptTier,
    observed_external_deps: &[crate::proto::BuildScriptExternalDep],
    allow_native_artifacts: bool,
) -> anyhow::Result<CaptureBuildScriptOutcome> {
    if tier == crate::proto::BuildScriptTier::Unspecified {
        return Ok(CaptureBuildScriptOutcome::Disqualified("invalid_tier"));
    }
    let allow_native =
        allow_native_artifacts && tier == crate::proto::BuildScriptTier::Tier2Observed;
    if stdout.len() > MAX_BUILD_SCRIPT_STDOUT_BYTES || stderr.len() > MAX_BUILD_SCRIPT_STDERR_BYTES {
        return Ok(CaptureBuildScriptOutcome::Disqualified("stdio_too_large"));
    }

    let manifest_lex = lexical_normalize(manifest_dir);
    let manifest_canon = canonicalize_clean(manifest_dir).ok();
    let out_lex = lexical_normalize(out_dir);
    let out_canon = canonicalize_clean(out_dir).ok();

    let mut watched_env_set: BTreeSet<String> = BTreeSet::new();
    for raw_line in stdout.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.starts_with(b"cargo::error=") {
            return Ok(CaptureBuildScriptOutcome::Disqualified("cargo_error_directive"));
        }
        if let Some(rest) = line
            .strip_prefix(b"cargo::rerun-if-env-changed=")
            .or_else(|| line.strip_prefix(b"cargo:rerun-if-env-changed="))
        {
            let Ok(var) = std::str::from_utf8(rest) else {
                return Ok(CaptureBuildScriptOutcome::Disqualified(
                    "invalid_rerun_if_env_changed",
                ));
            };
            if var.is_empty() || var.len() > 256 || var.contains('=') || var.contains('\0') {
                return Ok(CaptureBuildScriptOutcome::Disqualified(
                    "invalid_rerun_if_env_changed",
                ));
            }
            let covered = match tier {
                crate::proto::BuildScriptTier::Tier1Portable => {
                    is_covered_by_tier1_manifest_key(var, meta, env)
                }
                crate::proto::BuildScriptTier::Tier2Observed => {
                    is_covered_by_tier2_manifest_key(var, meta, env)
                }
                crate::proto::BuildScriptTier::Unspecified => unreachable!(),
            };
            if !covered {
                watched_env_set.insert(var.to_string());
            }
        } else if let Some(rest) = line
            .strip_prefix(b"cargo::rerun-if-changed=")
            .or_else(|| line.strip_prefix(b"cargo:rerun-if-changed="))
        {
            let Ok(path_str) = std::str::from_utf8(rest) else {
                return Ok(CaptureBuildScriptOutcome::Disqualified(
                    "invalid_rerun_if_changed",
                ));
            };
            if !validate_rerun_if_changed_path(
                path_str,
                manifest_dir,
                &manifest_lex,
                manifest_canon.as_deref(),
                &out_lex,
                out_canon.as_deref(),
                observed_external_deps,
                env,
            ) {
                return Ok(CaptureBuildScriptOutcome::Disqualified(
                    "invalid_rerun_if_changed",
                ));
            }
        }
    }

    if watched_env_set.len() > MAX_BUILD_SCRIPT_WATCHED_ENV_VARS {
        return Ok(CaptureBuildScriptOutcome::Disqualified(
            "too_many_watched_env_vars",
        ));
    }
    let watched_env_vars: Vec<String> = watched_env_set.into_iter().collect();

    // Build replacement table (OUT_DIR, CARGO_MANIFEST_DIR, relocatable DEP_*) + 4 needle groups.
    let mut rules: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut seen_rules: HashSet<(Vec<u8>, Vec<u8>)> = HashSet::new();
    let mut out_needles: Vec<Vec<u8>> = Vec::new();
    let mut seen_out_needles: HashSet<Vec<u8>> = HashSet::new();
    let mut src_needles: Vec<Vec<u8>> = Vec::new();
    let mut seen_src_needles: HashSet<Vec<u8>> = HashSet::new();

    push_replacement_rule(&mut rules, &mut seen_rules, out_dir, "/__shardc__/out");
    push_replacement_rule(&mut rules, &mut seen_rules, manifest_dir, "/__shardc__/src");
    push_unique_path_needle(&mut out_needles, &mut seen_out_needles, out_dir);
    push_unique_path_needle(&mut src_needles, &mut seen_src_needles, manifest_dir);

    for (k, v) in env {
        if parse_relocatable_dep_root(k, v).is_some() {
            let dep_path = Path::new(v);
            push_replacement_rule(
                &mut rules,
                &mut seen_rules,
                dep_path,
                &format!("/__shardc__/dep/{k}"),
            );
            push_unique_path_needle(&mut src_needles, &mut seen_src_needles, dep_path);
        }
    }

    push_unique_path_needle(&mut src_needles, &mut seen_src_needles, private_tmp_dir);
    if let Some(canon_priv) = private_tmp_dir_canonical {
        push_unique_path_needle(&mut src_needles, &mut seen_src_needles, canon_priv);
    }

    let mut needles: Vec<Vec<u8>> = Vec::with_capacity(out_needles.len() + src_needles.len());
    let mut seen_needles: HashSet<Vec<u8>> = HashSet::new();
    for n in out_needles.iter().chain(src_needles.iter()) {
        if seen_needles.insert(n.clone()) {
            needles.push(n.clone());
        }
    }
    #[cfg(unix)]
    let binary_needles = crate::path_leak::PathLeakNeedles {
        src_needles,
        out_needles,
    };
    #[cfg(not(unix))]
    {
        drop(src_needles);
        drop(out_needles);
    }

    rules.sort_by(|a, b| (Reverse(a.0.len()), &a.1).cmp(&(Reverse(b.0.len()), &b.1)));
    let rule_refs: Vec<(&[u8], &[u8])> = rules
        .iter()
        .map(|(f, t)| (f.as_slice(), t.as_slice()))
        .collect();

    let mut out_dir_rules = rules.clone();
    let mut seen_out_dir_rules = seen_rules.clone();
    push_replacement_rule(
        &mut out_dir_rules,
        &mut seen_out_dir_rules,
        private_tmp_dir,
        TMP_PLACEHOLDER,
    );
    if let Some(canon_priv) = private_tmp_dir_canonical {
        push_replacement_rule(
            &mut out_dir_rules,
            &mut seen_out_dir_rules,
            canon_priv,
            TMP_PLACEHOLDER,
        );
    }
    out_dir_rules.sort_by(|a, b| (Reverse(a.0.len()), &a.1).cmp(&(Reverse(b.0.len()), &b.1)));
    let out_dir_rule_refs: Vec<(&[u8], &[u8])> = out_dir_rules
        .iter()
        .map(|(f, t)| (f.as_slice(), t.as_slice()))
        .collect();

    let canonical_stdout = rewrite_prefixes_with_attached_flags(stdout, &rule_refs);
    let canonical_stderr = rewrite_prefixes_with_attached_flags(stderr, &rule_refs);
    if canonical_stdout.len() > MAX_BUILD_SCRIPT_STDOUT_BYTES
        || canonical_stderr.len() > MAX_BUILD_SCRIPT_STDERR_BYTES
    {
        return Ok(CaptureBuildScriptOutcome::Disqualified("stdio_too_large"));
    }
    if contains_any_needle(&canonical_stdout, &needles)
        || contains_any_needle(&canonical_stderr, &needles)
    {
        return Ok(CaptureBuildScriptOutcome::Disqualified("stdio_path_leak"));
    }

    let out_meta = fs::symlink_metadata(out_dir)?;
    if !out_meta.file_type().is_dir() {
        return Ok(CaptureBuildScriptOutcome::Disqualified("out_dir_not_dir"));
    }

    let mut entries: Vec<TreeEntry> = Vec::new();
    let mut empty_dirs: Vec<String> = Vec::new();
    let mut rewrite_rel_paths: Vec<String> = Vec::new();
    let mut total_uncompressed: u64 = 0;

    for entry_res in WalkDir::new(out_dir)
        .follow_links(false)
        .sort_by_file_name()
    {
        let entry = entry_res?;
        if entry.depth() == 0 {
            continue;
        }
        let rel = entry
            .path()
            .strip_prefix(out_dir)
            .context("WalkDir entry outside out_dir")?;
        let Some(rel_path) = path_to_forward_slash_string(rel) else {
            return Ok(CaptureBuildScriptOutcome::Disqualified("invalid_out_dir_path"));
        };
        if validate_bundle_rel_path(&rel_path).is_err() {
            return Ok(CaptureBuildScriptOutcome::Disqualified("invalid_out_dir_path"));
        }

        let ft = entry.file_type();
        if ft.is_dir() {
            if fs::read_dir(entry.path())?.next().is_none() {
                empty_dirs.push(rel_path);
                if empty_dirs.len() > MAX_BUILD_SCRIPT_EMPTY_DIRS {
                    return Ok(CaptureBuildScriptOutcome::Disqualified("too_many_empty_dirs"));
                }
            }
            continue;
        }

        if ft.is_symlink() {
            let raw_target = fs::read_link(entry.path())?;
            if raw_target.is_absolute() {
                return Ok(CaptureBuildScriptOutcome::Disqualified("out_dir_symlink_escape"));
            }
            let Some(target) = normalize_relative_symlink_target(Path::new(&rel_path), &raw_target)
            else {
                return Ok(CaptureBuildScriptOutcome::Disqualified("out_dir_symlink_escape"));
            };
            entries.push(TreeEntry {
                rel_path,
                kind: TreeEntryKind::Symlink { target },
            });
            if entries.len() > MAX_TREE_BUNDLE_ENTRIES as usize {
                return Ok(CaptureBuildScriptOutcome::Disqualified(
                    "too_many_out_dir_entries",
                ));
            }
            continue;
        }

        if !ft.is_file() {
            // Reject FIFOs, sockets, device nodes.
            return Ok(CaptureBuildScriptOutcome::Disqualified("out_dir_special_file"));
        }

        let file_name = entry.file_name().to_str().unwrap_or("");
        let is_native = is_disallowed_tier1_native_artifact(entry.path(), file_name);
        if is_native && !allow_native {
            return Ok(CaptureBuildScriptOutcome::Disqualified(
                "native_artifact_in_tier1",
            ));
        }

        let mut opts = fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        let file = opts.open(entry.path())?;
        let file_meta = file.metadata()?;
        if !file_meta.is_file() {
            return Ok(CaptureBuildScriptOutcome::Disqualified("out_dir_special_file"));
        }
        let is_executable = metadata_is_unix_executable(&file_meta);

        let remaining = MAX_BUILD_SCRIPT_OUT_DIR_BYTES.saturating_sub(total_uncompressed);
        if file_meta.len() > remaining {
            return Ok(CaptureBuildScriptOutcome::Disqualified("out_dir_too_large"));
        }

        let final_data = if is_native {
            debug_assert!(allow_native);
            #[cfg(unix)]
            {
                let mut raw_bytes = Vec::with_capacity((file_meta.len() as usize).min(1024 * 1024));
                file.take(remaining.saturating_add(1))
                    .read_to_end(&mut raw_bytes)?;
                if raw_bytes.len() as u64 > remaining {
                    return Ok(CaptureBuildScriptOutcome::Disqualified("out_dir_too_large"));
                }
                if raw_bytes.len() as u64 != file_meta.len() {
                    return Ok(CaptureBuildScriptOutcome::Disqualified(
                        "out_dir_toctou_size_mismatch",
                    ));
                }
                let scan = crate::path_leak::scan_bytes_for_canonical_path_leaks_with_raw_fallback(
                    &raw_bytes,
                    &binary_needles,
                );
                if scan.leaks.any() {
                    return Ok(CaptureBuildScriptOutcome::Disqualified(
                        "native_artifact_path_leak",
                    ));
                }
                raw_bytes
            }
            #[cfg(not(unix))]
            {
                return Ok(CaptureBuildScriptOutcome::Disqualified(
                    "native_artifact_unsupported_platform",
                ));
            }
        } else {
            let mut raw_bytes = Vec::with_capacity((file_meta.len() as usize).min(1024 * 1024));
            file.take(remaining.saturating_add(1))
                .read_to_end(&mut raw_bytes)?;
            if raw_bytes.len() as u64 > remaining {
                return Ok(CaptureBuildScriptOutcome::Disqualified("out_dir_too_large"));
            }

            if std::str::from_utf8(&raw_bytes).is_ok() {
                let rewritten = rewrite_prefixes_with_attached_flags(&raw_bytes, &out_dir_rule_refs);
                if contains_any_needle(&rewritten, &needles) {
                    return Ok(CaptureBuildScriptOutcome::Disqualified("out_dir_path_leak"));
                }
                if rewritten != raw_bytes {
                    rewrite_rel_paths.push(rel_path.clone());
                    if rewrite_rel_paths.len() > MAX_BUILD_SCRIPT_REWRITE_REL_PATHS {
                        return Ok(CaptureBuildScriptOutcome::Disqualified("too_many_rewrite_paths"));
                    }
                }
                rewritten
            } else {
                if contains_any_needle_streaming(io::Cursor::new(&raw_bytes), &needles)? {
                    return Ok(CaptureBuildScriptOutcome::Disqualified("out_dir_path_leak"));
                }
                raw_bytes
            }
        };

        total_uncompressed = match total_uncompressed.checked_add(final_data.len() as u64) {
            Some(v) if v <= MAX_BUILD_SCRIPT_OUT_DIR_BYTES => v,
            _ => return Ok(CaptureBuildScriptOutcome::Disqualified("out_dir_too_large")),
        };

        entries.push(TreeEntry {
            rel_path,
            kind: TreeEntryKind::Regular {
                is_executable,
                data: final_data,
            },
        });
        if entries.len() > MAX_TREE_BUNDLE_ENTRIES as usize {
            return Ok(CaptureBuildScriptOutcome::Disqualified(
                "too_many_out_dir_entries",
            ));
        }
    }

    empty_dirs.sort();
    rewrite_rel_paths.sort();

    let uncompressed = encode_tree_bundle(&mut entries)?;
    let uncompressed_len = uncompressed.len() as u64;
    if uncompressed_len < MIN_MRTB0001_BYTES || uncompressed_len > MAX_BUILD_SCRIPT_OUT_DIR_BYTES {
        return Ok(CaptureBuildScriptOutcome::Disqualified("out_dir_too_large"));
    }

    let zstd_bytes = compress_build_script_tree_zstd(&uncompressed)?;
    let zstd_len = zstd_bytes.len() as u64;
    if zstd_len == 0 || zstd_len > MAX_BUILD_SCRIPT_OUT_DIR_BYTES {
        return Ok(CaptureBuildScriptOutcome::Disqualified("out_dir_too_large"));
    }
    let out_dir_tree_digest = hash_build_script_tree_blob(&zstd_bytes);

    let result = crate::proto::BuildScriptResult {
        exit_code: 0,
        canonical_stdout,
        canonical_stderr,
        out_dir_tree_digest,
        out_dir_tree_size_bytes: zstd_len,
        out_dir_uncompressed_bytes: uncompressed_len,
        empty_dirs,
        rewrite_rel_paths,
        tier: tier as i32,
    };

    if result.encoded_len() > MAX_BUILD_SCRIPT_RESULT_BYTES {
        return Ok(CaptureBuildScriptOutcome::Disqualified("result_proto_too_large"));
    }

    Ok(CaptureBuildScriptOutcome::Captured {
        result,
        zstd_tree_bytes: zstd_bytes,
        watched_env_vars,
    })
}

/// Thin Tier 1 wrapper around [`capture_build_script_result`] kept for existing callers/tests.
#[allow(clippy::too_many_arguments)]
pub fn capture_tier1_build_script_result(
    out_dir: &Path,
    manifest_dir: &Path,
    private_tmp_dir: &Path,
    private_tmp_dir_canonical: Option<&Path>,
    stdout: &[u8],
    stderr: &[u8],
    env: &HashMap<String, String>,
    meta: &BuildScriptStubMetadata,
) -> anyhow::Result<CaptureBuildScriptOutcome> {
    capture_build_script_result(
        out_dir,
        manifest_dir,
        private_tmp_dir,
        private_tmp_dir_canonical,
        stdout,
        stderr,
        env,
        meta,
        crate::proto::BuildScriptTier::Tier1Portable,
        &[],
        false,
    )
}

fn validate_dep_placeholders_in_bytes(
    bytes: &[u8],
    env: &HashMap<String, String>,
) -> anyhow::Result<()> {
    let mut i = 0usize;
    while i + DEP_PLACEHOLDER_PREFIX.len() <= bytes.len() {
        let Some(rel) = bytes[i..]
            .windows(DEP_PLACEHOLDER_PREFIX.len())
            .position(|w| w == DEP_PLACEHOLDER_PREFIX)
        else {
            break;
        };
        let key_start = i + rel + DEP_PLACEHOLDER_PREFIX.len();
        let rest = &bytes[key_start..];
        let key_len = rest
            .iter()
            .take_while(|&&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            .count();
        anyhow::ensure!(key_len > 0, "empty /__shardc__/dep/ placeholder key");
        let key = std::str::from_utf8(&rest[..key_len])
            .context("invalid UTF-8 in /__shardc__/dep/ placeholder")?;
        let val = env.get(key).ok_or_else(|| {
            anyhow::anyhow!("missing relocatable DEP_* env var {key} required for replay")
        })?;
        anyhow::ensure!(
            parse_relocatable_dep_root(key, val).is_some(),
            "env var {key} is not a valid relocatable DEP_* root"
        );
        i = key_start + key_len;
    }
    Ok(())
}

fn clear_out_dir_children(out_dir: &Path) -> anyhow::Result<()> {
    match fs::symlink_metadata(out_dir) {
        Ok(meta) => {
            anyhow::ensure!(
                meta.file_type().is_dir(),
                "OUT_DIR {} exists and is not a directory",
                out_dir.display()
            );
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(out_dir)?;
            return Ok(());
        }
        Err(e) => return Err(e.into()),
    }

    for entry_res in WalkDir::new(out_dir)
        .follow_links(false)
        .contents_first(false)
    {
        let entry = entry_res?;
        if entry.file_type().is_dir() {
            set_unix_mode(entry.path(), 0o700).with_context(|| {
                format!("failed to chmod 0o700 {}", entry.path().display())
            })?;
        }
    }

    for entry_res in fs::read_dir(out_dir)? {
        let entry = entry_res?;
        let ft = entry.file_type()?;
        if ft.is_dir() {
            fs::remove_dir_all(entry.path())?;
        } else {
            fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

/// Atomically validates & replays a cached `proto::BuildScriptResult` + zstd-at-rest blob:
/// 1. Bounded zstd-decompress (`<= out_dir_uncompressed_bytes <= MAX_BUILD_SCRIPT_OUT_DIR_BYTES`)
///    and `decode_tree_bundle`,
/// 2. Validate every `empty_dirs` & `rewrite_rel_paths` entry (`validate_bundle_rel_path`),
///    verify `empty_dirs` do not collide with any decoded file/symlink,
/// 3. Verify every `/__shardc__/dep/<ENV_KEY>` placeholder across `canonical_stdout`,
///    `canonical_stderr`, and `rewrite_rel_paths` exists in `env` as a relocatable `DEP_*` root,
/// 4. ONLY AFTER 1–3 succeed: chmod `0o700` on `out_dir` & read-only subdirs, clear `out_dir`,
///    call `unpack_entries_to_writable_dir`, create `empty_dirs`, rewrite `rewrite_rel_paths`
///    (opening with `O_NOFOLLOW`), and return rewritten `(stdout, stderr)`.
pub fn replay_build_script_result_atomic(
    result: &crate::proto::BuildScriptResult,
    zstd_tree_blob: &[u8],
    out_dir: &Path,
    manifest_dir: &Path,
    env: &HashMap<String, String>,
) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
    anyhow::ensure!(
        result.exit_code == 0,
        "cannot replay non-zero build script result (exit_code={})",
        result.exit_code
    );
    anyhow::ensure!(
        result.tier == crate::proto::BuildScriptTier::Tier1Portable as i32
            || result.tier == crate::proto::BuildScriptTier::Tier2Observed as i32,
        "cannot replay build script result with unsupported tier {}",
        result.tier
    );
    anyhow::ensure!(
        result.canonical_stdout.len() <= MAX_BUILD_SCRIPT_STDOUT_BYTES,
        "cached canonical_stdout exceeds cap"
    );
    anyhow::ensure!(
        result.canonical_stderr.len() <= MAX_BUILD_SCRIPT_STDERR_BYTES,
        "cached canonical_stderr exceeds cap"
    );
    for raw_line in result.canonical_stdout.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        anyhow::ensure!(
            !line.starts_with(b"cargo::error="),
            "cannot replay build script result containing cargo::error= directive"
        );
    }
    anyhow::ensure!(
        result.out_dir_uncompressed_bytes >= MIN_MRTB0001_BYTES
            && result.out_dir_uncompressed_bytes <= MAX_BUILD_SCRIPT_OUT_DIR_BYTES,
        "invalid out_dir_uncompressed_bytes: {}",
        result.out_dir_uncompressed_bytes
    );
    anyhow::ensure!(
        !zstd_tree_blob.is_empty()
            && zstd_tree_blob.len() as u64 <= MAX_BUILD_SCRIPT_OUT_DIR_BYTES
            && zstd_tree_blob.len() as u64 == result.out_dir_tree_size_bytes,
        "zstd blob size {} does not match metadata {}",
        zstd_tree_blob.len(),
        result.out_dir_tree_size_bytes
    );
    let actual_digest = blake3::hash(zstd_tree_blob).to_hex().to_string();
    anyhow::ensure!(
        actual_digest == result.out_dir_tree_digest,
        "zstd blob digest mismatch: expected {}, got {}",
        result.out_dir_tree_digest,
        actual_digest
    );

    let mut decoder = zstd::stream::read::Decoder::new(zstd_tree_blob)
        .context("failed to initialize bounded zstd decoder")?;
    decoder
        .window_log_max(22)
        .context("failed to set zstd window_log_max(22)")?;
    let mut uncompressed = Vec::with_capacity(
        usize::try_from(result.out_dir_uncompressed_bytes)
            .unwrap_or(0)
            .min(1024 * 1024),
    );
    (&mut decoder)
        .take(result.out_dir_uncompressed_bytes + 1)
        .read_to_end(&mut uncompressed)
        .context("failed during bounded zstd decompression")?;
    anyhow::ensure!(
        uncompressed.len() as u64 == result.out_dir_uncompressed_bytes,
        "decompressed MRTB0001 size {} != expected {}",
        uncompressed.len(),
        result.out_dir_uncompressed_bytes
    );

    let entries = decode_tree_bundle(&uncompressed, MAX_BUILD_SCRIPT_OUT_DIR_BYTES)?;

    anyhow::ensure!(
        result.empty_dirs.len() <= MAX_BUILD_SCRIPT_EMPTY_DIRS,
        "empty_dirs count {} exceeds cap {}",
        result.empty_dirs.len(),
        MAX_BUILD_SCRIPT_EMPTY_DIRS
    );
    anyhow::ensure!(
        result.rewrite_rel_paths.len() <= MAX_BUILD_SCRIPT_REWRITE_REL_PATHS,
        "rewrite_rel_paths count {} exceeds cap {}",
        result.rewrite_rel_paths.len(),
        MAX_BUILD_SCRIPT_REWRITE_REL_PATHS
    );

    let mut all_entry_paths: HashSet<&str> = HashSet::with_capacity(entries.len());
    let mut regular_entry_data: HashMap<&str, &[u8]> = HashMap::with_capacity(entries.len());
    let mut entry_ancestors: HashSet<&str> = HashSet::new();
    for entry in &entries {
        all_entry_paths.insert(entry.rel_path.as_str());
        if let TreeEntryKind::Regular { data, .. } = &entry.kind {
            regular_entry_data.insert(entry.rel_path.as_str(), data.as_slice());
        }
        for (idx, b) in entry.rel_path.bytes().enumerate() {
            if b == b'/' {
                entry_ancestors.insert(&entry.rel_path[..idx]);
            }
        }
    }

    for empty_dir in &result.empty_dirs {
        validate_bundle_rel_path(empty_dir)?;
        anyhow::ensure!(
            !all_entry_paths.contains(empty_dir.as_str()),
            "empty_dir {:?} collides with tree entry",
            empty_dir
        );
        anyhow::ensure!(
            !entry_ancestors.contains(empty_dir.as_str()),
            "empty_dir {:?} is a non-empty ancestor of a tree entry",
            empty_dir
        );
        for (idx, b) in empty_dir.bytes().enumerate() {
            if b == b'/' {
                let anc = &empty_dir[..idx];
                anyhow::ensure!(
                    !all_entry_paths.contains(anc),
                    "empty_dir {:?} has ancestor {:?} colliding with tree entry",
                    empty_dir,
                    anc
                );
            }
        }
    }

    validate_dep_placeholders_in_bytes(&result.canonical_stdout, env)?;
    validate_dep_placeholders_in_bytes(&result.canonical_stderr, env)?;
    for rel_path in &result.rewrite_rel_paths {
        validate_bundle_rel_path(rel_path)?;
        let data = regular_entry_data.get(rel_path.as_str()).ok_or_else(|| {
            anyhow::anyhow!(
                "rewrite_rel_path {:?} missing or not a regular file in bundle",
                rel_path
            )
        })?;
        validate_dep_placeholders_in_bytes(data, env)?;
    }

    // All pre-clear validations succeeded; mutate out_dir now.
    clear_out_dir_children(out_dir)?;
    unpack_entries_to_writable_dir(&entries, out_dir, MAX_BUILD_SCRIPT_OUT_DIR_BYTES)?;
    for empty_dir in &result.empty_dirs {
        let dir_path = out_dir.join(empty_dir);
        fs::create_dir_all(&dir_path)?;
        set_unix_mode(&dir_path, 0o755)?;
    }

    let mut rev_rules: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let out_norm = lexical_normalize(out_dir);
    let manifest_norm = lexical_normalize(manifest_dir);
    rev_rules.push((
        b"/__shardc__/out".to_vec(),
        out_norm.as_os_str().as_encoded_bytes().to_vec(),
    ));
    rev_rules.push((
        b"/__shardc__/src".to_vec(),
        manifest_norm.as_os_str().as_encoded_bytes().to_vec(),
    ));
    for (k, v) in env {
        if parse_relocatable_dep_root(k, v).is_some() {
            let dep_norm = lexical_normalize(Path::new(v));
            rev_rules.push((
                format!("/__shardc__/dep/{k}").into_bytes(),
                dep_norm.as_os_str().as_encoded_bytes().to_vec(),
            ));
        }
    }
    rev_rules.sort_by(|a, b| (Reverse(a.0.len()), &a.1).cmp(&(Reverse(b.0.len()), &b.1)));
    let rev_refs: Vec<(&[u8], &[u8])> = rev_rules
        .iter()
        .map(|(f, t)| (f.as_slice(), t.as_slice()))
        .collect();

    let mut rev_out_dir_rules = rev_rules.clone();
    let tmp_norm = lexical_normalize(&std::env::temp_dir());
    rev_out_dir_rules.push((
        TMP_PLACEHOLDER.as_bytes().to_vec(),
        tmp_norm.as_os_str().as_encoded_bytes().to_vec(),
    ));
    rev_out_dir_rules.sort_by(|a, b| (Reverse(a.0.len()), &a.1).cmp(&(Reverse(b.0.len()), &b.1)));
    let rev_out_dir_refs: Vec<(&[u8], &[u8])> = rev_out_dir_rules
        .iter()
        .map(|(f, t)| (f.as_slice(), t.as_slice()))
        .collect();

    for rel_path in &result.rewrite_rel_paths {
        let file_path = out_dir.join(rel_path);
        let mut opts = fs::OpenOptions::new();
        opts.read(true).write(true);
        #[cfg(unix)]
        opts.custom_flags(libc::O_NOFOLLOW);
        let mut file = opts
            .open(&file_path)
            .with_context(|| format!("failed to open {} for replay rewrite", file_path.display()))?;
        anyhow::ensure!(
            file.metadata()?.is_file(),
            "replay rewrite target {} is not a regular file",
            file_path.display()
        );
        let mut orig = Vec::new();
        file.read_to_end(&mut orig)?;
        let rewritten = rewrite_prefixes_with_attached_flags(&orig, &rev_out_dir_refs);
        file.seek(SeekFrom::Start(0))?;
        file.set_len(0)?;
        file.write_all(&rewritten)?;
        file.flush()?;
    }

    let rewritten_stdout = rewrite_prefixes_with_attached_flags(&result.canonical_stdout, &rev_refs);
    let rewritten_stderr = rewrite_prefixes_with_attached_flags(&result.canonical_stderr, &rev_refs);
    Ok((rewritten_stdout, rewritten_stderr))
}

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
fn run_direct_passthrough(
    real_binary_path: &Path,
    invoked_path: &Path,
    user_args: &[OsString],
    cwd: &Path,
    raw_env: &[(OsString, OsString)],
) -> anyhow::Result<i32> {
    let mut cmd = std::process::Command::new(real_binary_path);
    cmd.arg0(invoked_path);
    cmd.args(user_args);
    cmd.current_dir(cwd);
    cmd.env_clear();
    cmd.envs(raw_env.iter().map(|(k, v)| (k.as_os_str(), v.as_os_str())));
    let status = cmd.status().with_context(|| {
        format!(
            "failed to execute direct build-script passthrough {}",
            real_binary_path.display()
        )
    })?;
    Ok(exit_code_from_status(&status))
}

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
async fn run_direct_passthrough_async(
    real_binary_path: &Path,
    invoked_path: &Path,
    user_args: &[OsString],
    cwd: &Path,
    raw_env: &[(OsString, OsString)],
) -> anyhow::Result<i32> {
    let real_binary_path = real_binary_path.to_path_buf();
    let invoked_path = invoked_path.to_path_buf();
    let user_args = user_args.to_vec();
    let cwd = cwd.to_path_buf();
    let raw_env = raw_env.to_vec();
    tokio::task::spawn_blocking(move || {
        run_direct_passthrough(&real_binary_path, &invoked_path, &user_args, &cwd, &raw_env)
    })
    .await
    .context("passthrough task panicked")?
}

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
fn write_and_flush_stdio(stdout_bytes: &[u8], stderr_bytes: &[u8]) -> anyhow::Result<()> {
    if !stderr_bytes.is_empty() {
        let mut stderr = io::stderr().lock();
        stderr.write_all(stderr_bytes)?;
        stderr.flush()?;
    }
    if !stdout_bytes.is_empty() {
        let mut stdout = io::stdout().lock();
        stdout.write_all(stdout_bytes)?;
        stdout.flush()?;
    }
    Ok(())
}

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
fn maybe_log_build_script_disqualification(
    meta: &BuildScriptStubMetadata,
    code: &str,
    detail: &str,
) {
    tracing::debug!(
        crate_name = %meta.crate_name,
        crate_version = %meta.crate_version,
        code,
        detail,
        "build-script disqualified"
    );
    if let Some(log_path) = std::env::var_os("SHARDC_BUILD_SCRIPT_DEBUG_LOG")
        .filter(|v| !v.is_empty())
        && let Ok(mut f) = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(log_path)
    {
        let line = serde_json::json!({
            "crate": meta.crate_name,
            "version": meta.crate_version,
            "code": code,
            "detail": detail,
        });
        let _ = writeln!(f, "{line}");
    }
}

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
fn build_script_event_meta(
    meta: &BuildScriptStubMetadata,
    tier: crate::proto::BuildScriptTier,
    started_at: std::time::Instant,
) -> crate::client::daemon::BuildScriptEventMeta {
    crate::client::daemon::BuildScriptEventMeta {
        crate_name: meta.crate_name.clone(),
        crate_version: meta.crate_version.clone(),
        tier: tier as i32,
        duration_ms: u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX),
    }
}

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CapturePublishOutcome {
    Done,
    PromoteToTier2,
}

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
#[allow(clippy::too_many_arguments)]
async fn capture_and_publish_build_script_run(
    backend: &dyn BuildScriptCacheBackend,
    cache_epoch: &str,
    manifest_key: &str,
    proto_tier: crate::proto::BuildScriptTier,
    finalized_deps: Vec<crate::proto::BuildScriptExternalDep>,
    out_dir: &Path,
    manifest_dir: &Path,
    run: &crate::client::build_script_observer::ObservedRun,
    env: &HashMap<String, String>,
    raw_env: &[(OsString, OsString)],
    meta: &BuildScriptStubMetadata,
    self_exe: &Path,
    data_dir: &Path,
    allow_native_artifacts: bool,
    started_at: std::time::Instant,
    can_promote_to_tier2: bool,
) -> CapturePublishOutcome {
    use crate::client::daemon::BuildScriptTelemetryEvent;

    match capture_build_script_result(
        out_dir,
        manifest_dir,
        &run.private_tmp_dir,
        run.private_tmp_dir_canonical.as_deref(),
        &run.stdout,
        &run.stderr,
        env,
        meta,
        proto_tier,
        &finalized_deps,
        allow_native_artifacts,
    ) {
        Err(err) => {
            tracing::debug!(error = %err, "build-script capture failed");
            backend
                .record_event_with_meta(
                    BuildScriptTelemetryEvent::Disqualified {
                        reason: "capture_io_error".to_string(),
                    },
                    Some(build_script_event_meta(meta, proto_tier, started_at)),
                )
                .await;
        }
        Ok(CaptureBuildScriptOutcome::Disqualified(code)) => {
            if code == "native_artifact_in_tier1" && can_promote_to_tier2 {
                return CapturePublishOutcome::PromoteToTier2;
            }
            maybe_log_build_script_disqualification(meta, code, &format!("capture({proto_tier:?})"));
            backend
                .record_event_with_meta(
                    BuildScriptTelemetryEvent::Disqualified {
                        reason: code.to_string(),
                    },
                    Some(build_script_event_meta(meta, proto_tier, started_at)),
                )
                .await;
        }
        Ok(CaptureBuildScriptOutcome::Captured {
            result,
            zstd_tree_bytes,
            watched_env_vars,
        }) => {
            if has_non_utf8_watched_env(&watched_env_vars, raw_env) {
                backend
                    .record_event_with_meta(
                        BuildScriptTelemetryEvent::Disqualified {
                            reason: "non_utf8_watched_env".to_string(),
                        },
                        Some(build_script_event_meta(meta, proto_tier, started_at)),
                    )
                    .await;
                return CapturePublishOutcome::Done;
            }
            if result.encoded_len() > MAX_BUILD_SCRIPT_RESULT_BYTES {
                backend
                    .record_event_with_meta(
                        BuildScriptTelemetryEvent::Disqualified {
                            reason: "result_proto_too_large".to_string(),
                        },
                        Some(build_script_event_meta(meta, proto_tier, started_at)),
                    )
                    .await;
                return CapturePublishOutcome::Done;
            }
            let concrete_key = compute_concrete_key(
                manifest_key,
                &finalized_deps,
                &watched_env_vars,
                env,
                self_exe,
                data_dir,
            );
            let variant_concrete_key = if proto_tier == crate::proto::BuildScriptTier::Tier1Portable
                && watched_env_vars.is_empty()
                && finalized_deps.is_empty()
            {
                concrete_key.clone()
            } else {
                String::new()
            };
            let variant = crate::proto::BuildScriptManifestVariant {
                tier: proto_tier as i32,
                concrete_key: variant_concrete_key,
                watched_env_vars,
                observed_external_deps: finalized_deps,
            };
            match encode_manifest_variant_zstd(&variant) {
                Err(err) => {
                    tracing::debug!(error = %err, "build-script variant encode failed");
                    backend
                        .record_event_with_meta(
                            BuildScriptTelemetryEvent::Disqualified {
                                reason: "variant_encode_error".to_string(),
                            },
                            Some(build_script_event_meta(meta, proto_tier, started_at)),
                        )
                        .await;
                }
                Ok(variant_zstd) => {
                    let published = match backend
                        .publish(
                            cache_epoch,
                            manifest_key,
                            variant_zstd,
                            &concrete_key,
                            result,
                            zstd_tree_bytes,
                        )
                        .await
                    {
                        Ok((local_stored, remote_stored)) => local_stored || remote_stored,
                        Err(err) => {
                            tracing::debug!(error = %err, "build-script publish failed");
                            false
                        }
                    };
                    if published {
                        backend
                            .record_event_with_meta(BuildScriptTelemetryEvent::Miss, None)
                            .await;
                        backend
                            .record_event_with_meta(
                                BuildScriptTelemetryEvent::Published,
                                Some(build_script_event_meta(meta, proto_tier, started_at)),
                            )
                            .await;
                    } else {
                        backend
                            .record_event_with_meta(
                                BuildScriptTelemetryEvent::Miss,
                                Some(build_script_event_meta(meta, proto_tier, started_at)),
                            )
                            .await;
                    }
                }
            }
        }
    }
    CapturePublishOutcome::Done
}

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
fn allow_failed_git_probe_for_manifest(
    manifest_dir: &Path,
    env: &HashMap<String, String>,
    max_source_bytes: u64,
) -> bool {
    let has_ambient_git_env = ["GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR"]
        .iter()
        .any(|k| env.get(*k).is_some_and(|v| !v.is_empty()));
    !has_ambient_git_env
        && crate::client::collect::detect_crates_io_package_sha256(
            manifest_dir,
            env,
            max_source_bytes,
        )
        .is_some()
}

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
fn build_internal_run_observed_request(
    observer_cfg: &crate::client::build_script_observer::ObserverConfig,
    obs_cmd: &crate::client::build_script_observer::ObservedCommand,
    publish: Option<crate::client::build_script_speculative::InternalRunObservedPublishContext>,
) -> Option<crate::client::build_script_speculative::InternalRunObservedRequest> {
    let args: Option<Vec<String>> = obs_cmd
        .args
        .iter()
        .map(|a| a.to_str().map(str::to_owned))
        .collect();
    let env: Option<Vec<(String, String)>> = obs_cmd
        .env
        .iter()
        .map(|(k, v)| Some((k.to_str()?.to_owned(), v.to_str()?.to_owned())))
        .collect();
    Some(
        crate::client::build_script_speculative::InternalRunObservedRequest {
            manifest_dir: observer_cfg.manifest_dir.clone(),
            out_dir: observer_cfg.out_dir.clone(),
            private_tmp_parent: observer_cfg.private_tmp_parent.clone(),
            real_binary_path: observer_cfg.real_binary_path.clone(),
            rustc_sysroot: observer_cfg.rustc_sysroot.clone(),
            cargo_host_target_lib_dirs: observer_cfg.cargo_host_target_lib_dirs.clone(),
            relocatable_dep_roots: observer_cfg.relocatable_dep_roots.clone(),
            shardc_readonly_paths: observer_cfg.shardc_readonly_paths.clone(),
            shardc_rw_dirs: observer_cfg.shardc_rw_dirs.clone(),
            shardc_staging_dir: observer_cfg.shardc_staging_dir.clone(),
            daemon_socket_path: observer_cfg.daemon_socket_path.clone(),
            daemon_socket_parent_dir: observer_cfg.daemon_socket_parent_dir.clone(),
            outer_path_entries: observer_cfg.outer_path_entries.clone(),
            allow_tier2: observer_cfg.allow_tier2,
            allow_failed_git_probe: observer_cfg.allow_failed_git_probe,
            private_jobserver_tokens: observer_cfg.private_jobserver_tokens.unwrap_or(1).max(1),
            program: obs_cmd.program.clone(),
            args: args?,
            current_dir: obs_cmd.current_dir.clone(),
            env: env?,
            publish,
        },
    )
}

/// Executes the full dual-manifest Tier 1 + Tier 2 lookup (local or connected remote with
/// 1-RTT Tier 1 inline fast path) -> miss (non-empty `OUT_DIR` guard -> M1a `run_observed`
/// via `tokio::task::spawn_blocking` with `allow_tier2 = tier2_key.is_some()`) -> stdio
/// forward -> capture -> strict-ordered publish & telemetry flow.
#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
#[allow(clippy::too_many_arguments)]
pub async fn run_build_script_trampoline_with_backend(
    backend: &dyn BuildScriptCacheBackend,
    meta: &BuildScriptStubMetadata,
    real_binary_path: &Path,
    invoked_path: &Path,
    user_args: &[OsString],
    cwd: &Path,
    out_dir: &Path,
    manifest_dir: &Path,
    env: &HashMap<String, String>,
    raw_env: &[(OsString, OsString)],
    self_exe: &Path,
    data_dir: &Path,
    cargo_host_target_lib_dirs: &[PathBuf],
    mut observer_cfg: crate::client::build_script_observer::ObserverConfig,
    host_fingerprint: Option<&HostToolchainFingerprint>,
    client_bin_dir: &Path,
) -> anyhow::Result<i32> {
    use crate::client::build_script_observer::{
        ObservedCommand, ObserverSupportStatus, probe_observer_support, run_observed,
    };
    use crate::client::daemon::{BuildScriptHitSource, BuildScriptTelemetryEvent};

    let started_at = std::time::Instant::now();

    // 1. Pre-lookup bypass checks (strictly before lookup_manifest; do NOT check
    //    out_dir_is_empty before lookup so cache hits replay atomically into a
    //    pre-populated OUT_DIR).
    if has_non_utf8_critical_env(raw_env, meta) {
        let res = run_direct_passthrough_async(
            real_binary_path,
            invoked_path,
            user_args,
            cwd,
            raw_env,
        )
        .await;
        backend
            .record_event_with_meta(
                BuildScriptTelemetryEvent::Bypass {
                    reason: "non_utf8_critical_env".to_string(),
                },
                Some(build_script_event_meta(
                    meta,
                    crate::proto::BuildScriptTier::Unspecified,
                    started_at,
                )),
            )
            .await;
        return res;
    }

    let tier1_key = compute_tier1_manifest_key(meta, env, cargo_host_target_lib_dirs);
    let tier2_key = if has_non_utf8_tier2_env(raw_env, meta) {
        None
    } else {
        host_fingerprint.and_then(|fp| {
            compute_tier2_manifest_key(
                meta,
                env,
                cargo_host_target_lib_dirs,
                fp,
                client_bin_dir,
                self_exe,
            )
        })
    };

    if tier1_key.is_none() && tier2_key.is_none() {
        let res = run_direct_passthrough_async(
            real_binary_path,
            invoked_path,
            user_args,
            cwd,
            raw_env,
        )
        .await;
        backend
            .record_event_with_meta(
                BuildScriptTelemetryEvent::Bypass {
                    reason: "manifest_keys_unavailable".to_string(),
                },
                Some(build_script_event_meta(
                    meta,
                    crate::proto::BuildScriptTier::Unspecified,
                    started_at,
                )),
            )
            .await;
        return res;
    }

    // 2. 1-RTT Dual-Manifest Lookup (Tier 1 first, then Tier 2)
    let lookup = match backend
        .lookup_manifest(tier1_key.as_deref(), tier2_key.as_deref())
        .await
    {
        Ok(v) => v,
        Err(err) => {
            tracing::debug!(error = %err, "build-script lookup_manifest failed; treating as miss");
            ManifestLookupResult::default()
        }
    };

    if let Some(t1_key) = tier1_key.as_deref() {
        for variant_bytes in &lookup.tier1_variants_zstd {
            let Ok(variant) = decode_manifest_variant_zstd(variant_bytes) else {
                continue;
            };
            if variant.tier != crate::proto::BuildScriptTier::Tier1Portable as i32
                || !variant.observed_external_deps.is_empty()
            {
                continue;
            }
            if variant.watched_env_vars.len() > MAX_BUILD_SCRIPT_WATCHED_ENV_VARS {
                continue;
            }
            if has_non_utf8_watched_env(&variant.watched_env_vars, raw_env) {
                continue;
            }
            let concrete_key =
                compute_tier1_concrete_key(t1_key, &variant.watched_env_vars, env, self_exe, data_dir);

            if let Some((ref fp_concrete_key, ref fp_res, ref fp_blob)) = lookup.inline_fast_path
                && fp_concrete_key == &concrete_key
            {
                if fp_res.tier != crate::proto::BuildScriptTier::Tier1Portable as i32 {
                    tracing::debug!(
                        tier = fp_res.tier,
                        "build-script 1-RTT inline fast path tier mismatch; skipping variant"
                    );
                    continue;
                }
                match replay_build_script_result_atomic(fp_res, fp_blob, out_dir, manifest_dir, env) {
                    Ok((rewritten_stdout, rewritten_stderr)) => {
                        write_and_flush_stdio(&rewritten_stdout, &rewritten_stderr)?;
                        backend
                            .record_event_with_meta(
                                BuildScriptTelemetryEvent::RemoteHit {
                                    inline_fast_path: true,
                                },
                                Some(build_script_event_meta(
                                    meta,
                                    crate::proto::BuildScriptTier::Tier1Portable,
                                    started_at,
                                )),
                            )
                            .await;
                        return Ok(0);
                    }
                    Err(err) => {
                        tracing::debug!(
                            error = %err,
                            "build-script 1-RTT inline fast path replay failed; continuing"
                        );
                    }
                }
            } else {
                match backend
                    .fetch_result(&lookup.cache_epoch, &concrete_key)
                    .await
                {
                    Ok(Some((res, zstd_blob, source))) => {
                        if res.tier != crate::proto::BuildScriptTier::Tier1Portable as i32 {
                            tracing::debug!(
                                tier = res.tier,
                                "build-script Tier 1 result tier mismatch; skipping variant"
                            );
                            continue;
                        }
                        match replay_build_script_result_atomic(
                            &res,
                            &zstd_blob,
                            out_dir,
                            manifest_dir,
                            env,
                        ) {
                            Ok((rewritten_stdout, rewritten_stderr)) => {
                                write_and_flush_stdio(&rewritten_stdout, &rewritten_stderr)?;
                                let event = match source {
                                    BuildScriptHitSource::Local => BuildScriptTelemetryEvent::LocalHit,
                                    BuildScriptHitSource::Remote => {
                                        BuildScriptTelemetryEvent::RemoteHit {
                                            inline_fast_path: false,
                                        }
                                    }
                                };
                                backend
                                    .record_event_with_meta(
                                        event,
                                        Some(build_script_event_meta(
                                            meta,
                                            crate::proto::BuildScriptTier::Tier1Portable,
                                            started_at,
                                        )),
                                    )
                                    .await;
                                return Ok(0);
                            }
                            Err(err) => {
                                tracing::debug!(
                                    error = %err,
                                    "build-script cache replay failed; continuing"
                                );
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(err) => {
                        tracing::debug!(error = %err, "build-script fetch_result failed; continuing");
                    }
                }
            }
        }
    }

    if let Some(t2_key) = tier2_key.as_deref() {
        let outer_path_entries: Vec<PathBuf> = env
            .get("PATH")
            .filter(|s| !s.is_empty())
            .map(|s| std::env::split_paths(s).collect())
            .unwrap_or_default();
        let mut hash_memo: HashMap<PathBuf, Option<[u8; 32]>> = HashMap::new();

        for variant_bytes in &lookup.tier2_variants_zstd {
            let Ok(variant) = decode_manifest_variant_zstd(variant_bytes) else {
                continue;
            };
            if variant.tier != crate::proto::BuildScriptTier::Tier2Observed as i32 {
                continue;
            }
            if variant.watched_env_vars.len() > MAX_BUILD_SCRIPT_WATCHED_ENV_VARS {
                continue;
            }
            if has_non_utf8_watched_env(&variant.watched_env_vars, raw_env) {
                continue;
            }
            match verify_observed_external_deps(
                &variant.observed_external_deps,
                env,
                &outer_path_entries,
                backend,
                &mut hash_memo,
            )
            .await
            {
                Ok(true) => {}
                Ok(false) => continue,
                Err(err) => {
                    tracing::debug!(
                        error = %err,
                        "build-script external dep verification failed; skipping variant"
                    );
                    continue;
                }
            }

            let concrete_key = compute_concrete_key(
                t2_key,
                &variant.observed_external_deps,
                &variant.watched_env_vars,
                env,
                self_exe,
                data_dir,
            );
            match backend
                .fetch_result(&lookup.cache_epoch, &concrete_key)
                .await
            {
                Ok(Some((res, zstd_blob, source))) => {
                    if res.tier != crate::proto::BuildScriptTier::Tier2Observed as i32 {
                        tracing::debug!(
                            tier = res.tier,
                            "build-script Tier 2 result tier mismatch; skipping variant"
                        );
                        continue;
                    }
                    match replay_build_script_result_atomic(
                        &res,
                        &zstd_blob,
                        out_dir,
                        manifest_dir,
                        env,
                    ) {
                        Ok((rewritten_stdout, rewritten_stderr)) => {
                            write_and_flush_stdio(&rewritten_stdout, &rewritten_stderr)?;
                            let event = match source {
                                BuildScriptHitSource::Local => BuildScriptTelemetryEvent::LocalHit,
                                BuildScriptHitSource::Remote => {
                                    BuildScriptTelemetryEvent::RemoteHit {
                                        inline_fast_path: false,
                                    }
                                }
                            };
                            backend
                                .record_event_with_meta(
                                    event,
                                    Some(build_script_event_meta(
                                        meta,
                                        crate::proto::BuildScriptTier::Tier2Observed,
                                        started_at,
                                    )),
                                )
                                .await;
                            return Ok(0);
                        }
                        Err(err) => {
                            tracing::debug!(
                                error = %err,
                                "build-script Tier 2 cache replay failed; continuing"
                            );
                        }
                    }
                }
                Ok(None) => {}
                Err(err) => {
                    tracing::debug!(error = %err, "build-script Tier 2 fetch_result failed; continuing");
                }
            }
        }
    }

    // 3. Miss
    let out_dir_is_empty = fs::read_dir(out_dir)
        .ok()
        .is_some_and(|mut rd| rd.next().is_none());
    if !out_dir_is_empty {
        let res = run_direct_passthrough_async(
            real_binary_path,
            invoked_path,
            user_args,
            cwd,
            raw_env,
        )
        .await;
        backend
            .record_event_with_meta(
                BuildScriptTelemetryEvent::Bypass {
                    reason: "non_empty_out_dir".to_string(),
                },
                Some(build_script_event_meta(
                    meta,
                    crate::proto::BuildScriptTier::Unspecified,
                    started_at,
                )),
            )
            .await;
        return res;
    }
    if probe_observer_support() != ObserverSupportStatus::Supported {
        let res = run_direct_passthrough_async(
            real_binary_path,
            invoked_path,
            user_args,
            cwd,
            raw_env,
        )
        .await;
        backend
            .record_event_with_meta(
                BuildScriptTelemetryEvent::Bypass {
                    reason: "observer_unavailable".to_string(),
                },
                Some(build_script_event_meta(
                    meta,
                    crate::proto::BuildScriptTier::Unspecified,
                    started_at,
                )),
            )
            .await;
        return res;
    }

    observer_cfg.allow_tier2 = tier2_key.is_some();
    let obs_cmd = ObservedCommand {
        program: real_binary_path.to_path_buf(),
        args: user_args.to_vec(),
        current_dir: cwd.to_path_buf(),
        env: raw_env.to_vec(),
    };
    if let Some(build_id) = env.get("SHARDC_BUILD_ID").filter(|v| !v.is_empty())
        && env
            .get("SHARDC_SPECULATIVE_BUILD_SCRIPTS")
            .map(String::as_str)
            == Some("1")
    {
        let hint_key = crate::client::build_script_hints::compute_hint_key(meta, env);
        let stored_hint = backend.lookup_hint(&hint_key).await;
        let hint = match stored_hint {
            Some(h) => Some(h),
            None => crate::client::build_script_hints::day0_tikv_jemalloc_sys_seed(
                &meta.crate_name,
                &meta.crate_version,
                env,
            ),
        };
        if let Some(hint) = hint
            && !hint.poisoned
            && !hint.has_rs_files_in_out_dir
            && hint.observed_duration_ms
                >= crate::client::build_script_hints::SPECULATIVE_HINT_MIN_DURATION_MS
            && let Some(materialized) =
                crate::client::build_script_hints::materialize_cargo_directives(
                    &hint.canonical_directives,
                    out_dir,
                    manifest_dir,
                    env,
                )
            && let Some(req) = build_internal_run_observed_request(
                &observer_cfg,
                &obs_cmd,
                backend.speculative_publish_target().map(
                    |(coordinator_url, staging_dir, async_publish, local_ac_enabled)| {
                        crate::client::build_script_speculative::InternalRunObservedPublishContext {
                            cache_epoch: lookup.cache_epoch.clone(),
                            tier1_key: tier1_key.clone(),
                            tier2_key: tier2_key.clone(),
                            meta: meta.clone(),
                            self_exe: self_exe.to_path_buf(),
                            data_dir: data_dir.to_path_buf(),
                            coordinator_url,
                            staging_dir,
                            async_publish,
                            local_ac_enabled,
                        }
                    },
                ),
            )
        {
            let canonical_out_dir =
                canonicalize_clean(out_dir).unwrap_or_else(|_| out_dir.to_path_buf());
            match backend
                .start_speculative(
                    build_id.to_string(),
                    canonical_out_dir,
                    hint_key,
                    hint.canonical_directives,
                    req,
                )
                .await
            {
                Ok(true) => {
                    let out_bytes = if materialized.is_empty() {
                        Vec::new()
                    } else {
                        format!("{}\n", materialized.join("\n")).into_bytes()
                    };
                    write_and_flush_stdio(&out_bytes, b"")?;
                    return Ok(0);
                }
                Ok(false) => {}
                Err(err) => {
                    tracing::debug!(
                        error = %err,
                        "start_speculative failed; falling back to synchronous build.rs"
                    );
                }
            }
        }
    }
    let observed_res = tokio::task::spawn_blocking(move || run_observed(&observer_cfg, &obs_cmd))
        .await
        .context("build-script observer task panicked");
    let run = match observed_res {
        Ok(Ok(run)) => run,
        Ok(Err(err)) => {
            tracing::debug!(
                error = %err,
                "build-script observer failed; falling back to direct passthrough"
            );
            let res = run_direct_passthrough_async(
                real_binary_path,
                invoked_path,
                user_args,
                cwd,
                raw_env,
            )
            .await;
            backend
                .record_event_with_meta(
                    BuildScriptTelemetryEvent::Bypass {
                        reason: "observer_spawn_error".to_string(),
                    },
                    Some(build_script_event_meta(
                        meta,
                        crate::proto::BuildScriptTier::Unspecified,
                        started_at,
                    )),
                )
                .await;
            return res;
        }
        Err(err) => {
            tracing::debug!(
                error = %err,
                "build-script observer spawn_blocking failed; falling back to direct passthrough"
            );
            let res = run_direct_passthrough_async(
                real_binary_path,
                invoked_path,
                user_args,
                cwd,
                raw_env,
            )
            .await;
            backend
                .record_event_with_meta(
                    BuildScriptTelemetryEvent::Bypass {
                        reason: "observer_spawn_error".to_string(),
                    },
                    Some(build_script_event_meta(
                        meta,
                        crate::proto::BuildScriptTier::Unspecified,
                        started_at,
                    )),
                )
                .await;
            return res;
        }
    };

    write_and_flush_stdio(&run.stdout, &run.stderr)?;

    if run.exit_code == 0 {
        if let crate::client::build_script_hints::DirectiveParseOutcome::Ok(directives) =
            crate::client::build_script_hints::parse_cargo_directives(&run.stdout)
        {
            let canonical_directives =
                crate::client::build_script_hints::canonicalize_cargo_directives(
                    &directives,
                    out_dir,
                    manifest_dir,
                    env,
                );
            let hint_key = crate::client::build_script_hints::compute_hint_key(meta, env);
            let observed_duration_ms = started_at.elapsed().as_millis() as u64;
            let has_rs_files_in_out_dir =
                crate::client::build_script_hints::out_dir_contains_rs_files(out_dir);
            backend
                .record_hint(
                    hint_key,
                    crate::client::build_script_hints::BuildScriptHintRecord {
                        canonical_directives,
                        observed_duration_ms,
                        has_rs_files_in_out_dir,
                        poisoned: false,
                    },
                )
                .await;
        }
    }

    publish_observed_build_script_run(
        backend,
        &lookup.cache_epoch,
        tier1_key.as_deref(),
        tier2_key.as_deref(),
        out_dir,
        manifest_dir,
        &run,
        env,
        raw_env,
        meta,
        self_exe,
        data_dir,
        started_at,
    )
    .await;

    Ok(run.exit_code)
}

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn publish_observed_build_script_run(
    backend: &dyn BuildScriptCacheBackend,
    cache_epoch: &str,
    tier1_key: Option<&str>,
    tier2_key: Option<&str>,
    out_dir: &Path,
    manifest_dir: &Path,
    run: &crate::client::build_script_observer::ObservedRun,
    env: &HashMap<String, String>,
    raw_env: &[(OsString, OsString)],
    meta: &BuildScriptStubMetadata,
    self_exe: &Path,
    data_dir: &Path,
    started_at: std::time::Instant,
) {
    use crate::client::build_script_observer::{ObservedOutcome, ObservedTier};
    use crate::client::daemon::BuildScriptTelemetryEvent;

    match &run.outcome {
        ObservedOutcome::Disqualified(reason) => {
            let code = observer_disqualification_code(reason);
            maybe_log_build_script_disqualification(meta, code, &format!("{reason:?}"));
            backend
                .record_event_with_meta(
                    BuildScriptTelemetryEvent::Disqualified {
                        reason: code.to_string(),
                    },
                    Some(build_script_event_meta(
                        meta,
                        crate::proto::BuildScriptTier::Unspecified,
                        started_at,
                    )),
                )
                .await;
        }
        ObservedOutcome::Qualified {
            tier,
            external_deps,
        } => {
            if run.exit_code != 0 {
                let proto_tier = match tier {
                    ObservedTier::Tier1Portable => crate::proto::BuildScriptTier::Tier1Portable,
                    ObservedTier::Tier2Observed => crate::proto::BuildScriptTier::Tier2Observed,
                };
                backend
                    .record_event_with_meta(
                        BuildScriptTelemetryEvent::Disqualified {
                            reason: "non_zero_exit".to_string(),
                        },
                        Some(build_script_event_meta(meta, proto_tier, started_at)),
                    )
                    .await;
            } else if *tier == ObservedTier::Tier1Portable
                && external_deps.is_empty()
                && let Some(t1_key) = tier1_key
            {
                // Case A: Tier 1 publish (promote zero-dep native artifacts to Tier 2 when keyed)
                let outcome = capture_and_publish_build_script_run(
                    backend,
                    cache_epoch,
                    t1_key,
                    crate::proto::BuildScriptTier::Tier1Portable,
                    Vec::new(),
                    out_dir,
                    manifest_dir,
                    run,
                    env,
                    raw_env,
                    meta,
                    self_exe,
                    data_dir,
                    false,
                    started_at,
                    tier2_key.is_some(),
                )
                .await;
                if outcome == CapturePublishOutcome::PromoteToTier2
                    && let Some(t2_key) = tier2_key
                {
                    let _ = capture_and_publish_build_script_run(
                        backend,
                        cache_epoch,
                        t2_key,
                        crate::proto::BuildScriptTier::Tier2Observed,
                        Vec::new(),
                        out_dir,
                        manifest_dir,
                        run,
                        env,
                        raw_env,
                        meta,
                        self_exe,
                        data_dir,
                        true,
                        started_at,
                        false,
                    )
                    .await;
                }
            } else if let Some(t2_key) = tier2_key {
                // Case B: Tier 2 publish (covers both Tier2Observed and pure Tier1Portable
                // runs when tier1_key is None due to user LD_LIBRARY_PATH).
                match finalize_observed_external_deps(external_deps, backend).await {
                    Ok(Some(finalized_deps)) => {
                        let _ = capture_and_publish_build_script_run(
                            backend,
                            cache_epoch,
                            t2_key,
                            crate::proto::BuildScriptTier::Tier2Observed,
                            finalized_deps,
                            out_dir,
                            manifest_dir,
                            run,
                            env,
                            raw_env,
                            meta,
                            self_exe,
                            data_dir,
                            true,
                            started_at,
                            false,
                        )
                        .await;
                    }
                    Ok(None) => {
                        backend
                            .record_event_with_meta(
                                BuildScriptTelemetryEvent::Disqualified {
                                    reason: "external_deps_finalize_failed".to_string(),
                                },
                                Some(build_script_event_meta(
                                    meta,
                                    crate::proto::BuildScriptTier::Tier2Observed,
                                    started_at,
                                )),
                            )
                            .await;
                    }
                    Err(err) => {
                        tracing::debug!(error = %err, "finalize_observed_external_deps failed");
                        backend
                            .record_event_with_meta(
                                BuildScriptTelemetryEvent::Disqualified {
                                    reason: "external_deps_finalize_failed".to_string(),
                                },
                                Some(build_script_event_meta(
                                    meta,
                                    crate::proto::BuildScriptTier::Tier2Observed,
                                    started_at,
                                )),
                            )
                            .await;
                    }
                }
            } else {
                backend
                    .record_event_with_meta(
                        BuildScriptTelemetryEvent::Disqualified {
                            reason: "external_dep_tier1_only".to_string(),
                        },
                        Some(build_script_event_meta(
                            meta,
                            crate::proto::BuildScriptTier::Unspecified,
                            started_at,
                        )),
                    )
                    .await;
            }
        }
    }
}

#[cfg(unix)]
fn verify_real_binary_candidate(path: &Path, expected_digest: &str) -> anyhow::Result<bool> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err.into()),
    };
    if !meta.file_type().is_file() {
        anyhow::bail!(
            "build-script real binary candidate {} is not a regular file",
            path.display()
        );
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut file = opts
        .open(path)
        .with_context(|| format!("failed to open real binary {}", path.display()))?;
    let open_meta = file.metadata()?;
    if !open_meta.is_file() {
        anyhow::bail!(
            "build-script real binary {} is not a regular file",
            path.display()
        );
    }
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err.into()),
        }
    }
    let actual_digest = hasher.finalize().to_hex().to_string();
    if actual_digest != expected_digest {
        anyhow::bail!(
            "build-script real binary {} digest mismatch (expected {}, got {})",
            path.display(),
            expected_digest,
            actual_digest
        );
    }
    Ok(true)
}

#[cfg(unix)]
fn resolve_and_verify_real_binary(
    stub_path: &Path,
    meta: &BuildScriptStubMetadata,
) -> anyhow::Result<PathBuf> {
    let sibling_path = stub_path.with_file_name(&meta.real_sibling_filename);
    if verify_real_binary_candidate(&sibling_path, &meta.real_binary_digest)? {
        return Ok(sibling_path);
    }
    let original_path = Path::new(&meta.original_real_abs_path);
    if original_path != sibling_path
        && verify_real_binary_candidate(original_path, &meta.real_binary_digest)?
    {
        return Ok(original_path.to_path_buf());
    }
    anyhow::bail!(
        "build-script real binary missing (checked {} and {})",
        sibling_path.display(),
        original_path.display()
    );
}

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
async fn read_pinned_cas_blob_bounded(
    pinned: crate::client::daemon::PinnedLocalCasBlob,
) -> anyhow::Result<Vec<u8>> {
    anyhow::ensure!(
        pinned.size_bytes > 0 && pinned.size_bytes <= MAX_BUILD_SCRIPT_OUT_DIR_BYTES,
        "pinned CAS blob {} size {} out of bounds 1..={MAX_BUILD_SCRIPT_OUT_DIR_BYTES}",
        pinned.path.display(),
        pinned.size_bytes
    );
    tokio::task::spawn_blocking(move || {
        let _guard = pinned.uds_claim_guard;
        let file = fs::File::open(&pinned.path)?;
        let mut buf = Vec::with_capacity(
            usize::try_from(pinned.size_bytes)
                .unwrap_or(0)
                .min(1024 * 1024),
        );
        file.take(pinned.size_bytes + 1).read_to_end(&mut buf)?;
        if buf.len() as u64 != pinned.size_bytes {
            anyhow::bail!(
                "pinned CAS blob {} length {} != expected {}",
                pinned.path.display(),
                buf.len(),
                pinned.size_bytes
            );
        }
        Ok(buf)
    })
    .await
    .context("pinned CAS blob read task panicked")?
}

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
pub struct DaemonBuildScriptBackend<'a> {
    dc: &'a crate::client::daemon::DaemonClient,
    coordinator_url: String,
    staging_dir: PathBuf,
    async_publish: bool,
}

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
impl<'a> DaemonBuildScriptBackend<'a> {
    pub fn new(
        dc: &'a crate::client::daemon::DaemonClient,
        coordinator_url: String,
        staging_dir: PathBuf,
    ) -> Self {
        Self {
            dc,
            coordinator_url,
            staging_dir,
            async_publish: false,
        }
    }

    pub fn with_async_publish(mut self, enabled: bool) -> Self {
        self.async_publish = enabled;
        self
    }
}

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
#[async_trait::async_trait]
impl BuildScriptCacheBackend for DaemonBuildScriptBackend<'_> {
    async fn lookup_manifest(
        &self,
        tier1_manifest_key: Option<&str>,
        tier2_manifest_key: Option<&str>,
    ) -> anyhow::Result<ManifestLookupResult> {
        let outcome = self
            .dc
            .lookup_build_script_manifest(
                &self.coordinator_url,
                tier1_manifest_key.unwrap_or(""),
                tier2_manifest_key.unwrap_or(""),
            )
            .await?;

        let inline_fast_path = match (
            outcome.inline_fast_path_concrete_key,
            outcome.inline_fast_path_result_proto,
            outcome.inline_fast_path_blob,
        ) {
            (Some(concrete_key), Some(result_proto), Some(pinned_blob))
                if !concrete_key.is_empty()
                    && result_proto.len() <= MAX_BUILD_SCRIPT_RESULT_BYTES =>
            {
                match crate::proto::BuildScriptResult::decode(result_proto.as_slice()) {
                    Ok(result) => match read_pinned_cas_blob_bounded(pinned_blob).await {
                        Ok(blob_bytes) => Some((concrete_key, result, blob_bytes)),
                        Err(err) => {
                            tracing::debug!(
                                error = %err,
                                "build-script inline fast path blob read failed; falling back"
                            );
                            None
                        }
                    },
                    Err(err) => {
                        tracing::debug!(
                            error = %err,
                            "build-script inline fast path result decode failed; falling back"
                        );
                        None
                    }
                }
            }
            _ => None,
        };

        Ok(ManifestLookupResult {
            tier1_variants_zstd: outcome.tier1_variants_zstd,
            tier2_variants_zstd: outcome.tier2_variants_zstd,
            cache_epoch: outcome.cache_epoch,
            inline_fast_path,
        })
    }

    async fn fetch_result(
        &self,
        cache_epoch: &str,
        concrete_key: &str,
    ) -> anyhow::Result<
        Option<(
            crate::proto::BuildScriptResult,
            Vec<u8>,
            crate::client::daemon::BuildScriptHitSource,
        )>,
    > {
        let Some(outcome) = self
            .dc
            .fetch_build_script_result(&self.coordinator_url, cache_epoch, concrete_key)
            .await?
        else {
            return Ok(None);
        };
        anyhow::ensure!(
            outcome.result_proto.len() <= MAX_BUILD_SCRIPT_RESULT_BYTES,
            "BuildScriptResult proto length {} exceeds MAX_BUILD_SCRIPT_RESULT_BYTES ({MAX_BUILD_SCRIPT_RESULT_BYTES})",
            outcome.result_proto.len()
        );
        let result = crate::proto::BuildScriptResult::decode(outcome.result_proto.as_slice())
            .context("failed to decode BuildScriptResult proto")?;
        let blob_bytes = read_pinned_cas_blob_bounded(outcome.blob).await?;
        Ok(Some((result, blob_bytes, outcome.source)))
    }

    async fn publish(
        &self,
        cache_epoch: &str,
        manifest_key: &str,
        variant_zstd: Vec<u8>,
        concrete_key: &str,
        result: crate::proto::BuildScriptResult,
        zstd_tree_bytes: Vec<u8>,
    ) -> anyhow::Result<(bool, bool)> {
        let result_proto = result.encode_to_vec();
        anyhow::ensure!(
            result_proto.len() <= MAX_BUILD_SCRIPT_RESULT_BYTES,
            "BuildScriptResult encoded size {} exceeds MAX_BUILD_SCRIPT_RESULT_BYTES ({MAX_BUILD_SCRIPT_RESULT_BYTES})",
            result_proto.len()
        );
        let out_dir_tree_digest = result.out_dir_tree_digest;
        let out_dir_tree_size_bytes = result.out_dir_tree_size_bytes;

        let staging_dir = self.staging_dir.clone();
        let tmp = tokio::task::spawn_blocking(move || -> anyhow::Result<tempfile::NamedTempFile> {
            fs::create_dir_all(&staging_dir)?;
            let mut tmp = tempfile::NamedTempFile::new_in(&staging_dir)?;
            tmp.write_all(&zstd_tree_bytes)?;
            tmp.as_file_mut().flush()?;
            Ok(tmp)
        })
        .await
        .context("build-script publish staging task panicked")??;

        self.dc
            .publish_build_script_with_mode(
                &self.coordinator_url,
                cache_epoch,
                manifest_key,
                variant_zstd,
                concrete_key,
                result_proto,
                &out_dir_tree_digest,
                out_dir_tree_size_bytes,
                tmp.path(),
                self.async_publish,
            )
            .await
    }

    async fn record_event(&self, event: crate::client::daemon::BuildScriptTelemetryEvent) {
        let _ = self.dc.record_build_script_event(event).await;
    }

    async fn record_event_with_meta(
        &self,
        event: crate::client::daemon::BuildScriptTelemetryEvent,
        meta: Option<crate::client::daemon::BuildScriptEventMeta>,
    ) {
        let _ = self.dc.record_build_script_event_with_meta(event, meta).await;
    }

    async fn record_hint(
        &self,
        hint_key: String,
        hint: crate::client::build_script_hints::BuildScriptHintRecord,
    ) {
        if let Err(err) = self.dc.record_build_script_hint(hint_key, hint).await {
            tracing::debug!(error = %err, "record_build_script_hint failed");
        }
    }

    async fn lookup_hint(
        &self,
        hint_key: &str,
    ) -> Option<crate::client::build_script_hints::BuildScriptHintRecord> {
        match self.dc.lookup_build_script_hint(hint_key.to_string()).await {
            Ok(hint) => hint,
            Err(err) => {
                tracing::debug!(error = %err, "lookup_build_script_hint failed");
                None
            }
        }
    }

    async fn start_speculative(
        &self,
        build_id: String,
        canonical_out_dir: PathBuf,
        hint_key: String,
        predicted_canonical_directives: Vec<String>,
        req: crate::client::build_script_speculative::InternalRunObservedRequest,
    ) -> anyhow::Result<bool> {
        self.dc
            .start_speculative_build_script(
                build_id,
                canonical_out_dir,
                hint_key,
                predicted_canonical_directives,
                req,
            )
            .await
            .map(|()| true)
    }

    async fn hash_files(&self, paths: &[PathBuf]) -> anyhow::Result<Vec<Option<String>>> {
        self.dc.hash_files(paths).await
    }

    async fn get_host_glibc(&self) -> anyhow::Result<Option<(u32, u32)>> {
        self.dc.get_host_glibc().await
    }

    fn speculative_publish_target(&self) -> Option<(String, PathBuf, bool, bool)> {
        Some((
            self.coordinator_url.clone(),
            self.staging_dir.clone(),
            self.async_publish,
            self.dc.local_ac_enabled(),
        ))
    }
}

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
fn env_flag_enabled(name: &str) -> bool {
    let Some(raw) = std::env::var_os(name) else {
        return false;
    };
    let Ok(s) = raw.into_string() else {
        return false;
    };
    matches!(
        s.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

pub fn has_non_utf8_critical_env(
    raw_env: &[(OsString, OsString)],
    meta: &BuildScriptStubMetadata,
) -> bool {
    let crate_prefix = (!meta.crate_name.is_empty())
        .then(|| format!("{}_", meta.crate_name.replace('-', "_").to_ascii_uppercase()));
    let links_prefix = raw_env
        .iter()
        .find(|(k, _)| k.as_encoded_bytes() == b"CARGO_MANIFEST_LINKS")
        .and_then(|(_, v)| v.to_str())
        .filter(|s| !s.is_empty())
        .map(|s| format!("{}_", s.replace('-', "_").to_ascii_uppercase()));

    raw_env.iter().any(|(k, v)| {
        let kb = k.as_encoded_bytes();
        let is_critical_key = matches!(
            kb,
            b"TARGET"
                | b"HOST"
                | b"PROFILE"
                | b"OPT_LEVEL"
                | b"DEBUG"
                | b"CARGO_MANIFEST_LINKS"
                | b"RUSTC_BOOTSTRAP"
                | b"DOCS_RS"
                | b"SOURCE_DATE_EPOCH"
                | b"ZERO_AR_DATE"
                | b"RUSTC_WRAPPER"
                | b"LD_LIBRARY_PATH"
                | b"CARGO_ENCODED_RUSTFLAGS"
                | b"OUT_DIR"
                | b"CARGO_MANIFEST_DIR"
        ) || kb.starts_with(b"CARGO_PKG_")
            || kb.starts_with(b"CARGO_FEATURE_")
            || kb.starts_with(b"CARGO_CFG_")
            || kb.starts_with(b"DEP_")
            || crate_prefix
                .as_deref()
                .is_some_and(|p| kb.starts_with(p.as_bytes()))
            || links_prefix
                .as_deref()
                .is_some_and(|p| kb.starts_with(p.as_bytes()));
        is_critical_key && (k.to_str().is_none() || v.to_str().is_none())
    })
}

/// Returns `true` if `raw_env` contains any non-UTF-8 env key or value matching the
/// Tier 2 native toolchain env set, `LD_LIBRARY_PATH`, or `PATH` (disabling Tier 2
/// cleanly without affecting Tier 1).
pub fn has_non_utf8_tier2_env(
    raw_env: &[(OsString, OsString)],
    meta: &BuildScriptStubMetadata,
) -> bool {
    const NON_UTF8_KEY_PREFIXES: &[&[u8]] = &[
        b"CC",
        b"CXX",
        b"AR",
        b"LD",
        b"RANLIB",
        b"HOST_",
        b"TARGET_",
        b"CFLAGS",
        b"CXXFLAGS",
        b"CPPFLAGS",
        b"LDFLAGS",
        b"CRATE_CC_NO_DEFAULTS",
        b"CMAKE_",
        b"PKG_CONFIG",
        b"BINDGEN_",
        b"LIBCLANG_",
        b"PROTOC",
        b"RUSTC_LINKER",
        b"CROSS_COMPILE",
        b"VCPKG_",
        b"LD_LIBRARY_PATH",
        b"PATH",
    ];
    let host_env = raw_env
        .iter()
        .find(|(k, _)| k.as_encoded_bytes() == b"HOST")
        .and_then(|(_, v)| v.to_str());
    let target_env = raw_env
        .iter()
        .find(|(k, _)| k.as_encoded_bytes() == b"TARGET")
        .and_then(|(_, v)| v.to_str());
    let suffixes = tier2_triple_suffixes_from_opts(&meta.host_triple, host_env, target_env);

    raw_env.iter().any(|(k, v)| match k.to_str() {
        Some(ks) => {
            (ks == "LD_LIBRARY_PATH"
                || ks == "PATH"
                || is_tier2_native_env_key_with_suffixes(ks, &suffixes))
                && v.to_str().is_none()
        }
        None => {
            let kb = k.as_encoded_bytes();
            NON_UTF8_KEY_PREFIXES.iter().any(|p| kb.starts_with(p))
        }
    })
}

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
fn has_non_utf8_watched_env(watched: &[String], raw_env: &[(OsString, OsString)]) -> bool {
    watched.iter().any(|name| {
        let target = OsStr::new(name);
        raw_env
            .iter()
            .any(|(k, v)| k.as_os_str() == target && v.to_str().is_none())
    })
}

#[cfg(any(
    test,
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))
))]
fn collect_dep_env_paths(raw_env: &[(OsString, OsString)]) -> Vec<PathBuf> {
    let mut seen = HashSet::new();
    let mut paths = Vec::new();
    for (k, v) in raw_env {
        if k.to_str().is_some_and(|s| s.starts_with("DEP_"))
            && !v.is_empty()
            && Path::new(v).is_absolute()
        {
            let path = PathBuf::from(v);
            if seen.insert(path.clone()) {
                paths.push(path);
            }
        }
    }
    paths
}

#[cfg(unix)]
pub fn run_build_script_trampoline_cli<F>(
    stub_path: &Path,
    invoked_path: &Path,
    user_args: &[OsString],
    meta: &BuildScriptStubMetadata,
    load_config: F,
) -> anyhow::Result<i32>
where
    F: FnOnce() -> anyhow::Result<crate::config::Config>,
{
    #[cfg(not(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))))]
    {
        let _ = load_config;
        let real_binary_path = match resolve_and_verify_real_binary(stub_path, meta) {
            Ok(p) => p,
            Err(err) => {
                eprintln!(
                    "shardc-exec-stub: refusing to execute build-script stub {}: {err}",
                    stub_path.display()
                );
                return Ok(1);
            }
        };
        crate::client::exec_stub::exec_replacing_process(&real_binary_path, invoked_path, user_args)
    }

    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let real_binary_path = match resolve_and_verify_real_binary(stub_path, meta) {
            Ok(p) => p,
            Err(err) => {
                eprintln!(
                    "shardc-exec-stub: refusing to execute build-script stub {}: {err}",
                    stub_path.display()
                );
                return Ok(1);
            }
        };

        let raw_env: Vec<(OsString, OsString)> = std::env::vars_os().collect();
        let mut load_config = Some(load_config);
        let mut loaded_config: Option<anyhow::Result<crate::config::Config>> = None;

        if std::env::var_os("SHARDC_BUILD_ID").is_some_and(|v| !v.is_empty()) {
            let dep_paths = collect_dep_env_paths(&raw_env);
            if !dep_paths.is_empty() {
                let cfg_res = loaded_config.get_or_insert_with(|| {
                    load_config.take().expect("load_config called once")()
                });
                if let Ok(cfg) = cfg_res
                    && let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                {
                    if let Ok(dc) = rt.block_on(
                        crate::client::daemon::DaemonClient::connect_existing_readonly(cfg),
                    ) {
                        let _ = rt.block_on(dc.wait_speculative_build_script_dep(dep_paths));
                    }
                    drop(rt);
                }
            }
        }

        if meta.barrier_only {
            return crate::client::exec_stub::exec_replacing_process(
                &real_binary_path,
                invoked_path,
                user_args,
            );
        }

        let ld_preload_nonempty = std::env::var_os("LD_PRELOAD").is_some_and(|v| !v.is_empty());
        let ld_audit_nonempty = std::env::var_os("LD_AUDIT").is_some_and(|v| !v.is_empty());

        let bypass_before_config = env_flag_enabled(
            crate::client::build_script_observer::ENV_IN_BUILD_SCRIPT_OBSERVER,
        ) || env_flag_enabled("SHARDC_DISABLE")
            || env_flag_enabled("SHARDC_NO_CACHE")
            || env_flag_enabled("SHARDC_DISABLE_BUILD_SCRIPT_CACHE")
            || ld_preload_nonempty
            || ld_audit_nonempty
            || has_non_utf8_critical_env(&raw_env, meta);

        if bypass_before_config {
            return crate::client::exec_stub::exec_replacing_process(
                &real_binary_path,
                invoked_path,
                user_args,
            );
        }

        let Ok(cwd) = std::env::current_dir() else {
            return crate::client::exec_stub::exec_replacing_process(
                &real_binary_path,
                invoked_path,
                user_args,
            );
        };

        let env: HashMap<String, String> = raw_env
            .iter()
            .filter_map(|(k, v)| Some((k.to_str()?.to_string(), v.to_str()?.to_string())))
            .collect();

        let Some(out_dir) = env
            .get("OUT_DIR")
            .filter(|s| !s.is_empty())
            .map(|s| lexical_normalize(&cwd.join(s)))
            .filter(|p| p.is_dir())
        else {
            return crate::client::exec_stub::exec_replacing_process(
                &real_binary_path,
                invoked_path,
                user_args,
            );
        };

        let Some(manifest_dir) = env
            .get("CARGO_MANIFEST_DIR")
            .filter(|s| !s.is_empty())
            .map(|s| lexical_normalize(&cwd.join(s)))
            .filter(|p| p.is_dir())
        else {
            return crate::client::exec_stub::exec_replacing_process(
                &real_binary_path,
                invoked_path,
                user_args,
            );
        };

        let config = match loaded_config
            .unwrap_or_else(|| load_config.take().expect("load_config called once")())
        {
            Ok(cfg) => cfg,
            Err(err) => {
                tracing::debug!(
                    error = %err,
                    "failed to load config in build-script trampoline; executing real binary"
                );
                return crate::client::exec_stub::exec_replacing_process(
                    &real_binary_path,
                    invoked_path,
                    user_args,
                );
            }
        };

        if !config.client.cache_build_scripts || config.client.no_cache || config.client.disable {
            return crate::client::exec_stub::exec_replacing_process(
                &real_binary_path,
                invoked_path,
                user_args,
            );
        }

        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(err) => {
                tracing::debug!(
                    error = %err,
                    "failed to initialize tokio runtime in build-script trampoline; executing real binary"
                );
                return crate::client::exec_stub::exec_replacing_process(
                    &real_binary_path,
                    invoked_path,
                    user_args,
                );
            }
        };

        let dc = match rt.block_on(crate::client::daemon::DaemonClient::connect_or_spawn(
            &config,
        )) {
            Ok(dc) => dc,
            Err(err) => {
                tracing::debug!(
                    error = %err,
                    "daemon unavailable in build-script trampoline; executing real binary"
                );
                drop(rt);
                return crate::client::exec_stub::exec_replacing_process(
                    &real_binary_path,
                    invoked_path,
                    user_args,
                );
            }
        };

        let host_profile_dir = PathBuf::from(&meta.host_target_profile_dir);
        let cargo_host_target_lib_dirs = vec![host_profile_dir.join("deps"), host_profile_dir];

        let mut relocatable_dep_roots: Vec<(String, PathBuf)> = env
            .iter()
            .filter(|(k, v)| parse_relocatable_dep_root(k, v).is_some())
            .map(|(k, v)| (k.clone(), PathBuf::from(v)))
            .collect();
        relocatable_dep_roots.sort_by(|a, b| a.0.cmp(&b.0));

        let self_exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("shardc"));
        let mut shardc_readonly_paths = Vec::new();
        if let Ok(exe) = std::env::current_exe() {
            shardc_readonly_paths.push(exe);
        }
        if let Some(cfg_path) = env.get("SHARDC_CONFIG").filter(|s| !s.is_empty()) {
            shardc_readonly_paths.push(lexical_normalize(&cwd.join(cfg_path)));
        }
        if let Some(cfg_dir) =
            crate::config::Config::resolved_config_dir_with_env(&|k| env.get(k).cloned())
        {
            shardc_readonly_paths.push(cfg_dir);
        }
        if let Some(ref p) = config.client.auth_token_file {
            shardc_readonly_paths.push(lexical_normalize(&cwd.join(p)));
        }
        if let Some(ref p) = config.client.tls_ca_cert {
            shardc_readonly_paths.push(lexical_normalize(&cwd.join(p)));
        }
        let client_bin_dir = config.client_bin_dir();
        shardc_readonly_paths.push(client_bin_dir.clone());

        let data_dir = config.resolved_data_dir();
        let daemon_socket_path = config.daemon_socket_path_readonly().ok().map(|(p, _)| p);
        let daemon_socket_parent_dir = daemon_socket_path
            .as_deref()
            .and_then(Path::parent)
            .map(Path::to_path_buf);
        let outer_path_entries: Vec<PathBuf> = std::env::var_os("PATH")
            .filter(|p| !p.is_empty())
            .map(|p| std::env::split_paths(&p).collect())
            .unwrap_or_default();

        let observer_cfg = crate::client::build_script_observer::ObserverConfig {
            manifest_dir: manifest_dir.clone(),
            out_dir: out_dir.clone(),
            private_tmp_parent: resolve_observer_private_tmp_parent(&data_dir),
            real_binary_path: real_binary_path.clone(),
            rustc_sysroot: meta.rustc_sysroot.as_deref().map(PathBuf::from),
            cargo_host_target_lib_dirs: cargo_host_target_lib_dirs.clone(),
            relocatable_dep_roots,
            shardc_readonly_paths,
            shardc_rw_dirs: vec![data_dir.clone()],
            shardc_staging_dir: Some(config.client_staging_dir()),
            daemon_socket_path,
            daemon_socket_parent_dir,
            outer_path_entries,
            allow_tier2: false,
            allow_failed_git_probe: allow_failed_git_probe_for_manifest(
                &manifest_dir,
                &env,
                config.client.max_source_bytes,
            ),
            private_jobserver_tokens: Some(private_build_script_jobserver_tokens(
                config.client.remote_c_compiles,
            )),
        };

        let backend = DaemonBuildScriptBackend::new(
            &dc,
            config.client.coordinator_url.clone(),
            config.client_staging_dir(),
        )
        .with_async_publish(
            config.client.async_c_cache_puts
                && env.get("SHARDC_BUILD_ID").is_some_and(|v| !v.is_empty()),
        );

        rt.block_on(async {
            let host_fingerprint = if has_non_utf8_tier2_env(&raw_env, meta) {
                None
            } else {
                Some(
                    probe_host_toolchain_fingerprint(
                        &config,
                        meta,
                        &env,
                        &cwd,
                        &backend,
                        &client_bin_dir,
                        &self_exe,
                    )
                    .await,
                )
            };

            run_build_script_trampoline_with_backend(
                &backend,
                meta,
                &real_binary_path,
                invoked_path,
                user_args,
                &cwd,
                &out_dir,
                &manifest_dir,
                &env,
                &raw_env,
                &self_exe,
                &data_dir,
                &cargo_host_target_lib_dirs,
                observer_cfg,
                host_fingerprint.as_ref(),
                &client_bin_dir,
            )
            .await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use crate::client::dag::{DepEntry, NativeLibKind, NativeLibSpec};
    use tempfile::TempDir;

    fn sample_stub_meta(crate_name: &str, compile_digest: &str) -> BuildScriptStubMetadata {
        BuildScriptStubMetadata {
            barrier_only: false,
            real_sibling_filename: "build_script_build-abc123.shardc-real".to_string(),
            original_real_abs_path: "/tmp/target/debug/build/demo-abc123/build_script_build-abc123.shardc-real".to_string(),
            real_binary_digest: "11".repeat(32),
            build_script_compile_digest: compile_digest.to_string(),
            package_sha256: "22".repeat(32),
            crate_name: crate_name.to_string(),
            crate_version: "1.0.0".to_string(),
            rustc_release: "1.86.0".to_string(),
            rustc_commit_hash: "05f9846f893b09a1be1fc8560e33fc3c815cfecb".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            host_target_profile_dir: "/tmp/target/debug".to_string(),
            rustc_sysroot: Some("/tmp/sysroot".to_string()),
        }
    }

    #[cfg(unix)]
    #[test]
    fn build_script_compile_digest_strict_allowlist_and_transitive_rmeta_filtering() {
        let tmp = TempDir::new().unwrap();
        let manifest_dir = tmp.path().join("crate");
        fs::create_dir_all(manifest_dir.join("src")).unwrap();
        fs::write(manifest_dir.join("Cargo.toml"), "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n").unwrap();
        fs::write(manifest_dir.join("build.rs"), "fn main() {}\n").unwrap();
        fs::write(manifest_dir.join("src/helper.rs"), "// helper\n").unwrap();

        let outside_file = tmp.path().join("outside.txt");
        fs::write(&outside_file, "secret").unwrap();

        let out_dir = tmp.path().join("target/debug/build/demo-0123456789abcdef");
        fs::create_dir_all(&out_dir).unwrap();
        let deps_a = tmp.path().join("target/debug/deps_a");
        let deps_b = tmp.path().join("target/debug/deps_b");
        fs::create_dir_all(&deps_a).unwrap();
        fs::create_dir_all(&deps_b).unwrap();

        let lib_b_a = deps_a.join("libb.rlib");
        let lib_a_a = deps_a.join("liba.rlib");
        let lib_b_rmeta_a = deps_a.join("libb.rmeta");
        fs::write(&lib_b_a, b"rlib-b-bytes").unwrap();
        fs::write(&lib_a_a, b"rlib-a-bytes").unwrap();
        fs::write(&lib_b_rmeta_a, b"rmeta-b-bytes").unwrap();

        let lib_b_b = deps_b.join("libb.rlib");
        let lib_a_b = deps_b.join("liba.rlib");
        fs::write(&lib_b_b, b"rlib-b-bytes").unwrap();
        fs::write(&lib_a_b, b"rlib-a-bytes").unwrap();

        let digest_a = DagStore::hash_file(&lib_a_a).unwrap();
        let digest_b = DagStore::hash_file(&lib_b_a).unwrap();
        let digest_b_rmeta = DagStore::hash_file(&lib_b_rmeta_a).unwrap();

        let dag = DagStore::new(tmp.path().join("dag"));
        dag.record(
            &digest_a,
            &[DepEntry {
                filename: "libb.rlib".to_string(),
                digest: digest_b.clone(),
                artifact_kind: ArtifactKind::Rlib,
            }],
        )
        .unwrap();
        dag.record(&digest_b, &[]).unwrap();
        dag.record_rmeta_pair(&digest_b, "libb.rmeta", &digest_b_rmeta)
            .unwrap();
        dag.record_rlib_pair(&digest_b_rmeta, "libb.rlib", &digest_b)
            .unwrap();

        let extra = "-1234567890abcdef";
        let bin_path = out_dir.join(format!("build_script_build{extra}"));
        let d_path = out_dir.join(format!("build_script_build{extra}.d"));
        fs::write(&bin_path, b"dummy").unwrap();
        let valid_d = format!(
            "{}: {} {}\n{}: {}\n{}:\n{}:\n# env-dep:CARGO_PKG_NAME=demo\n# env-dep:CARGO_MANIFEST_LINKS\n# env-dep:CARGO_MANIFEST_DIR={}\n# env-dep:CARGO_MANIFEST_PATH={}\n",
            bin_path.display(),
            manifest_dir.join("build.rs").display(),
            manifest_dir.join("src/helper.rs").display(),
            d_path.display(),
            manifest_dir.join("build.rs").display(),
            manifest_dir.join("build.rs").display(),
            manifest_dir.join("src/helper.rs").display(),
            manifest_dir.display(),
            manifest_dir.join("Cargo.toml").display(),
        );
        fs::write(&d_path, valid_d.as_bytes()).unwrap();

        let pkg_sha = "ab".repeat(32);
        let base_args = vec![
            "--crate-name".to_string(),
            "build_script_build".to_string(),
            "--edition=2021".to_string(),
            "--crate-type".to_string(),
            "bin".to_string(),
            "--emit=dep-info,link".to_string(),
            "-C".to_string(),
            "embed-bitcode=no".to_string(),
            "-Cstrip=debuginfo".to_string(),
            "-C".to_string(),
            "metadata=deadbeef".to_string(),
            "-C".to_string(),
            format!("extra-filename={extra}"),
            "--out-dir".to_string(),
            out_dir.to_string_lossy().into_owned(),
            "-L".to_string(),
            format!("dependency={}", deps_a.display()),
            "--extern".to_string(),
            format!("a={}", lib_a_a.display()),
            "build.rs".to_string(),
        ];

        let res1 = analyze_eligible_build_script_compile(
            &base_args,
            &manifest_dir,
            &manifest_dir,
            &pkg_sha,
            "1.86.0",
            "05f9846f",
            "x86_64-unknown-linux-gnu",
            &dag,
        )
        .expect("eligible compile should succeed");
        assert_eq!(res1.build_script_crate_name, "build_script_build");
        assert_eq!(res1.binary_path, bin_path);
        assert_eq!(res1.dep_info_path, d_path);
        assert_eq!(res1.host_target_profile_dir, tmp.path().join("target/debug"));

        // Stripping metadata/linker/remap/diagnostic flags and shifting deps dir index
        // or omitting companion .rmeta must produce the EXACT same compile digest.
        let mut alt_args = vec![
            "--crate-name=build_script_build".to_string(),
            "--edition".to_string(),
            "2021".to_string(),
            "--crate-type=bin".to_string(),
            "--emit".to_string(),
            "dep-info,link".to_string(),
            "-Cembed-bitcode=no".to_string(),
            "-C".to_string(),
            "strip=debuginfo".to_string(),
            "-Cmetadata=99999999".to_string(),
            format!("-Cextra-filename={extra}"),
            "-Clinker=/usr/bin/clang".to_string(),
            "-Clink-arg=-fuse-ld=lld".to_string(),
            "--error-format=json".to_string(),
            "--remap-path-prefix=/a=/b".to_string(),
            format!("--out-dir={}", out_dir.display()),
            "-Ldependency=/nonexistent/first".to_string(),
            format!("-Ldependency={}", deps_b.display()),
            format!("--extern=a={}", lib_a_b.display()),
            "build.rs".to_string(),
        ];
        let res2 = analyze_eligible_build_script_compile(
            &alt_args,
            &manifest_dir,
            &manifest_dir,
            &pkg_sha,
            "1.86.0",
            "05f9846f",
            "x86_64-unknown-linux-gnu",
            &dag,
        )
        .expect("alt args with deps_b (no .rmeta companion) should match");
        assert_eq!(res1.build_script_compile_digest, res2.build_script_compile_digest);

        // Changing -C strip value must change digest.
        alt_args[8] = "strip=symbols".to_string();
        let res_diff = analyze_eligible_build_script_compile(
            &alt_args,
            &manifest_dir,
            &manifest_dir,
            &pkg_sha,
            "1.86.0",
            "05f9846f",
            "x86_64-unknown-linux-gnu",
            &dag,
        )
        .unwrap();
        assert_ne!(
            res1.build_script_compile_digest,
            res_diff.build_script_compile_digest
        );

        // Reject --force-warn=help
        let mut bad_fw = base_args.clone();
        bad_fw.push("--force-warn=help".to_string());
        assert!(
            analyze_eligible_build_script_compile(
                &bad_fw,
                &manifest_dir,
                &manifest_dir,
                &pkg_sha,
                "1.86.0",
                "05f9846f",
                "x86_64-unknown-linux-gnu",
                &dag,
            )
            .is_none()
        );

        // Cargo 1.100+ layout (`--force-warn=unused_crate_dependencies`, `.../build/<pkg>/<hash>/out`,
        // no `-C extra-filename`) must be accepted and produce matching digest across `=` vs space form.
        let out_dir_1100 = tmp
            .path()
            .join("target/release/build/demo/5a08fde3c442482d/out");
        fs::create_dir_all(&out_dir_1100).unwrap();
        let bin_1100 = out_dir_1100.join("build_script_build");
        let dep_1100 = out_dir_1100.join("build_script_build.d");
        fs::write(&bin_1100, b"fake-elf").unwrap();
        fs::write(
            &dep_1100,
            format!(
                "{}: {}\n",
                bin_1100.display(),
                manifest_dir.join("build.rs").display()
            ),
        )
        .unwrap();
        let make_1100_args = |split_fw: bool| {
            let mut a = vec![
                "--crate-name".to_string(),
                "build_script_build".to_string(),
                "--edition=2024".to_string(),
                "build.rs".to_string(),
                "--error-format=json".to_string(),
                "--json=diagnostic-rendered-ansi,artifacts,future-incompat,unused-externs-silent"
                    .to_string(),
                "--crate-type".to_string(),
                "bin".to_string(),
                "--emit=dep-info,link".to_string(),
                "-C".to_string(),
                "embed-bitcode=no".to_string(),
                "-C".to_string(),
                "debug-assertions=off".to_string(),
                "--check-cfg".to_string(),
                "cfg(docsrs,test)".to_string(),
                "-C".to_string(),
                "metadata=0d293a1ff3bb736c".to_string(),
                "--out-dir".to_string(),
                out_dir_1100.to_string_lossy().into_owned(),
                "-C".to_string(),
                "strip=debuginfo".to_string(),
            ];
            if split_fw {
                a.push("--force-warn".to_string());
                a.push("unused_crate_dependencies".to_string());
            } else {
                a.push("--force-warn=unused_crate_dependencies".to_string());
            }
            a
        };
        let res_1100_eq = analyze_eligible_build_script_compile(
            &make_1100_args(false),
            &manifest_dir,
            &manifest_dir,
            &pkg_sha,
            "1.100.1",
            "3acc79c0c",
            "x86_64-unknown-linux-gnu",
            &dag,
        )
        .expect("Cargo 1.100 --force-warn=unused_crate_dependencies must be accepted");
        let res_1100_sp = analyze_eligible_build_script_compile(
            &make_1100_args(true),
            &manifest_dir,
            &manifest_dir,
            &pkg_sha,
            "1.100.1",
            "3acc79c0c",
            "x86_64-unknown-linux-gnu",
            &dag,
        )
        .expect("Cargo 1.100 --force-warn <lint> must be accepted");
        assert_eq!(
            res_1100_eq.build_script_compile_digest,
            res_1100_sp.build_script_compile_digest
        );
        assert_eq!(res_1100_eq.binary_path, bin_1100);
        assert_eq!(
            res_1100_eq.host_target_profile_dir,
            tmp.path().join("target/release")
        );

        // Reject -C target-cpu=native
        let mut bad_cpu = base_args.clone();
        bad_cpu.push("-Ctarget-cpu=native".to_string());
        assert!(
            analyze_eligible_build_script_compile(
                &bad_cpu,
                &manifest_dir,
                &manifest_dir,
                &pkg_sha,
                "1.86.0",
                "05f9846f",
                "x86_64-unknown-linux-gnu",
                &dag,
            )
            .is_none()
        );

        // Reject -L native=
        let mut bad_l = base_args.clone();
        bad_l.push("-L".to_string());
        bad_l.push("native=/usr/lib".to_string());
        assert!(
            analyze_eligible_build_script_compile(
                &bad_l,
                &manifest_dir,
                &manifest_dir,
                &pkg_sha,
                "1.86.0",
                "05f9846f",
                "x86_64-unknown-linux-gnu",
                &dag,
            )
            .is_none()
        );

        // Reject non-empty native_libs in transitive closure
        dag.record_native_libs(
            &digest_b,
            &[NativeLibSpec {
                kind: NativeLibKind::Dylib,
                name: "z".to_string(),
                verbatim: false,
                bundle: false,
            }],
        )
        .unwrap();
        assert!(
            analyze_eligible_build_script_compile(
                &base_args,
                &manifest_dir,
                &manifest_dir,
                &pkg_sha,
                "1.86.0",
                "05f9846f",
                "x86_64-unknown-linux-gnu",
                &dag,
            )
            .is_none()
        );
        dag.record_native_libs(&digest_b, &[]).unwrap();

        // Reject .d referencing external include_str!
        let bad_d_ext = format!(
            "{}: {} {}\n",
            bin_path.display(),
            manifest_dir.join("build.rs").display(),
            outside_file.display()
        );
        fs::write(&d_path, bad_d_ext.as_bytes()).unwrap();
        assert!(
            analyze_eligible_build_script_compile(
                &base_args,
                &manifest_dir,
                &manifest_dir,
                &pkg_sha,
                "1.86.0",
                "05f9846f",
                "x86_64-unknown-linux-gnu",
                &dag,
            )
            .is_none()
        );

        // Reject .d referencing non-allowlisted # env-dep:CARGO_HOME
        let bad_d_env = format!(
            "{}: {}\n# env-dep:CARGO_HOME=/tmp/cargo\n",
            bin_path.display(),
            manifest_dir.join("build.rs").display()
        );
        fs::write(&d_path, bad_d_env.as_bytes()).unwrap();
        assert!(
            analyze_eligible_build_script_compile(
                &base_args,
                &manifest_dir,
                &manifest_dir,
                &pkg_sha,
                "1.86.0",
                "05f9846f",
                "x86_64-unknown-linux-gnu",
                &dag,
            )
            .is_none()
        );
    }

    #[cfg(unix)]
    #[test]
    fn tier1_manifest_key_dep_tail_preservation_and_ld_library_path_separation() {
        // Relocatable DEP_* classification checks
        assert_eq!(
            parse_relocatable_dep_root(
                "DEP_Z_INCLUDE",
                "/home/u/build/repo-12345678/target/debug/build/libz-sys-deadbeef12/out/include"
            ),
            Some(("build:libz-sys".to_string(), "out/include".to_string()))
        );
        assert_eq!(
            parse_relocatable_dep_root(
                "DEP_Z_INCLUDE",
                "/work/target/release/build/libz-sys/0123456789abcdef/out/include"
            ),
            Some(("build:libz-sys".to_string(), "out/include".to_string()))
        );
        assert_eq!(
            parse_relocatable_dep_root(
                "DEP_ZSTD_INCLUDE",
                "/home/u/.cargo/registry/src/index.crates.io-6f17d22bba15001f/zstd-sys-2.0.0/zstd/lib"
            ),
            Some((
                "registry:zstd-sys-2.0.0".to_string(),
                "zstd/lib".to_string()
            ))
        );
        assert_eq!(
            parse_relocatable_dep_root(
                "DEP_FOO_INCLUDE",
                "/home/u/.cargo/registry/src/index.crates.io-abc/foo-sys-1.0.0-alpha.1/inc"
            ),
            Some((
                "registry:foo-sys-1.0.0-alpha.1".to_string(),
                "inc".to_string()
            ))
        );
        assert_eq!(
            parse_relocatable_dep_root("DEP_FOO_INCLUDE", "/usr/include"),
            None
        );
        assert_eq!(
            parse_relocatable_dep_root("DEP_FOO_INCLUDE", "/opt/build/foo"),
            None
        );
        assert_eq!(
            parse_relocatable_dep_root("DEP_FOO_INCLUDE", "/build/foo-0123456789abcdef"),
            None
        );
        assert_eq!(
            parse_relocatable_dep_root("DEP_FOO_INCLUDE", "/a/registry/src/idx/foo-bar"),
            None
        );
        assert_eq!(parse_relocatable_dep_root("DEP_FOO_STATIC", "1"), None);
        assert_eq!(
            parse_relocatable_dep_root("DEP_FOO_INCLUDE", "target/debug/build/foo-01234567/out"),
            None
        );

        let tmp = TempDir::new().unwrap();
        let profile_dir = tmp.path().join("target/debug");
        let deps_dir = profile_dir.join("deps");
        let sysroot = tmp.path().join("sysroot");
        let sysroot_rustlib = sysroot.join("lib/rustlib/x86_64-unknown-linux-gnu/lib");
        let sysroot_lib = sysroot.join("lib");
        fs::create_dir_all(&deps_dir).unwrap();
        fs::create_dir_all(&sysroot_rustlib).unwrap();
        fs::create_dir_all(&sysroot_lib).unwrap();

        let mut meta = sample_stub_meta("demo", &"cc".repeat(32));
        meta.host_target_profile_dir = profile_dir.to_string_lossy().into_owned();
        meta.rustc_sysroot = Some(sysroot.to_string_lossy().into_owned());
        let cargo_lib_dirs = vec![deps_dir.clone(), profile_dir.clone()];

        let mut env_a = HashMap::new();
        env_a.insert("CARGO_PKG_NAME".to_string(), "demo".to_string());
        env_a.insert(
            "DEP_Z_INCLUDE".to_string(),
            "/ws1/target/debug/build/libz-sys-11111111/out/include".to_string(),
        );
        let key_a1 = compute_tier1_manifest_key(&meta, &env_a, &cargo_lib_dirs).unwrap();

        // Same crate_id + tail from a different checkout hash produces identical key.
        let mut env_a2 = env_a.clone();
        env_a2.insert(
            "DEP_Z_INCLUDE".to_string(),
            "/ws2/target/debug/build/libz-sys-22222222/out/include".to_string(),
        );
        let key_a2 = compute_tier1_manifest_key(&meta, &env_a2, &cargo_lib_dirs).unwrap();
        assert_eq!(key_a1, key_a2);

        // libz-sys vs libz-ng-sys produce distinct keys.
        let mut env_ng = env_a.clone();
        env_ng.insert(
            "DEP_Z_INCLUDE".to_string(),
            "/ws1/target/debug/build/libz-ng-sys-11111111/out/include".to_string(),
        );
        let key_ng = compute_tier1_manifest_key(&meta, &env_ng, &cargo_lib_dirs).unwrap();
        assert_ne!(key_a1, key_ng);

        // Differing DEP_* tails produce distinct keys.
        let mut env_tail = env_a.clone();
        env_tail.insert(
            "DEP_Z_INCLUDE".to_string(),
            "/ws1/target/debug/build/libz-sys-11111111/out/include2".to_string(),
        );
        let key_tail = compute_tier1_manifest_key(&meta, &env_tail, &cargo_lib_dirs).unwrap();
        assert_ne!(key_a1, key_tail);

        // Cargo-injected LD_LIBRARY_PATH is ignored.
        let mut env_cargo_ld = env_a.clone();
        env_cargo_ld.insert(
            "LD_LIBRARY_PATH".to_string(),
            format!(
                "{}:{}:{}:{}",
                deps_dir.display(),
                profile_dir.display(),
                sysroot_rustlib.display(),
                sysroot_lib.display()
            ),
        );
        assert_eq!(
            compute_tier1_manifest_key(&meta, &env_cargo_ld, &cargo_lib_dirs).as_deref(),
            Some(key_a1.as_str())
        );

        // User-supplied LD_LIBRARY_PATH returns None (including empty segment `:/...`).
        let mut env_user_ld = env_a.clone();
        env_user_ld.insert("LD_LIBRARY_PATH".to_string(), "/opt/custom/lib".to_string());
        assert!(compute_tier1_manifest_key(&meta, &env_user_ld, &cargo_lib_dirs).is_none());

        env_user_ld.insert(
            "LD_LIBRARY_PATH".to_string(),
            format!(":{}", deps_dir.display()),
        );
        assert!(compute_tier1_manifest_key(&meta, &env_user_ld, &cargo_lib_dirs).is_none());

        // -C target-cpu=native in CARGO_ENCODED_RUSTFLAGS returns None.
        let mut env_bad_rf = env_a.clone();
        env_bad_rf.insert(
            "CARGO_ENCODED_RUSTFLAGS".to_string(),
            "-C\x1ftarget-cpu=native".to_string(),
        );
        assert!(compute_tier1_manifest_key(&meta, &env_bad_rf, &cargo_lib_dirs).is_none());
    }

    #[test]
    fn watched_env_vars_exact_filter_and_rustc_wrapper_normalization() {
        let tmp = TempDir::new().unwrap();
        let out_dir = tmp.path().join("out");
        let manifest_dir = tmp.path().join("src");
        let priv_dir = tmp.path().join("priv");
        let data_dir = tmp.path().join("data");
        fs::create_dir_all(&out_dir).unwrap();
        fs::create_dir_all(&manifest_dir).unwrap();
        fs::create_dir_all(&priv_dir).unwrap();
        let self_exe = tmp.path().join("bin/shardc");

        let meta = sample_stub_meta("my-crate", &"dd".repeat(32));
        let mut env = HashMap::new();
        env.insert("RUSTC".to_string(), "/usr/bin/rustc".to_string());
        env.insert("NUM_JOBS".to_string(), "16".to_string());
        env.insert("MY_CRATE_FOO".to_string(), "1".to_string());
        env.insert("CXXSTDLIB".to_string(), "stdc++".to_string());
        env.insert("CUSTOM_VAR".to_string(), "alpha".to_string());
        env.insert(
            "RUSTC_WRAPPER".to_string(),
            self_exe.to_string_lossy().into_owned(),
        );

        let stdout = b"cargo::rerun-if-env-changed=RUSTC\n\
            cargo:rerun-if-env-changed=NUM_JOBS\n\
            cargo::rerun-if-env-changed=CARGO_MAKEFLAGS\n\
            cargo::rerun-if-env-changed=CMAKE_BUILD_PARALLEL_LEVEL\n\
            cargo::rerun-if-env-changed=MY_CRATE_FOO\n\
            cargo::rerun-if-env-changed=CXXSTDLIB\n\
            cargo::rerun-if-env-changed=CUSTOM_VAR\n\
            cargo:rerun-if-env-changed=CUSTOM_VAR\n\
            cargo::rerun-if-env-changed=RUSTC_WRAPPER\n";

        let CaptureBuildScriptOutcome::Captured {
            watched_env_vars: watched,
            ..
        } = capture_tier1_build_script_result(
            &out_dir,
            &manifest_dir,
            &priv_dir,
            None,
            stdout,
            b"",
            &env,
            &meta,
        )
        .unwrap()
        else {
            panic!("capture should succeed");
        };

        assert_eq!(
            watched,
            vec![
                "CUSTOM_VAR".to_string(),
                "CXXSTDLIB".to_string(),
                "RUSTC_WRAPPER".to_string()
            ]
        );

        let t1_key = "ee".repeat(32);
        let k_with_self = compute_tier1_concrete_key(&t1_key, &watched, &env, &self_exe, &data_dir);

        let mut env_unset_wrapper = env.clone();
        env_unset_wrapper.remove("RUSTC_WRAPPER");
        let k_unset =
            compute_tier1_concrete_key(&t1_key, &watched, &env_unset_wrapper, &self_exe, &data_dir);
        assert_eq!(k_with_self, k_unset);

        let mut env_other_wrapper = env.clone();
        env_other_wrapper.insert("RUSTC_WRAPPER".to_string(), "/usr/bin/sccache".to_string());
        let k_other =
            compute_tier1_concrete_key(&t1_key, &watched, &env_other_wrapper, &self_exe, &data_dir);
        assert_ne!(k_with_self, k_other);

        let mut env_custom_changed = env.clone();
        env_custom_changed.insert("CUSTOM_VAR".to_string(), "beta".to_string());
        let k_custom =
            compute_tier1_concrete_key(&t1_key, &watched, &env_custom_changed, &self_exe, &data_dir);
        assert_ne!(k_with_self, k_custom);

        // 70 duplicate lines collapsing to 1 unique env var must succeed,
        // while 65 distinct env vars must fail closed.
        let dup_stdout = "cargo::rerun-if-env-changed=CUSTOM_VAR\n".repeat(70);
        assert!(matches!(
            capture_tier1_build_script_result(
                &out_dir,
                &manifest_dir,
                &priv_dir,
                None,
                dup_stdout.as_bytes(),
                b"",
                &env,
                &meta,
            )
            .unwrap(),
            CaptureBuildScriptOutcome::Captured { .. }
        ));
        let too_many_stdout: String = (0..65)
            .map(|i| format!("cargo::rerun-if-env-changed=VAR_{i}\n"))
            .collect();
        assert!(matches!(
            capture_tier1_build_script_result(
                &out_dir,
                &manifest_dir,
                &priv_dir,
                None,
                too_many_stdout.as_bytes(),
                b"",
                &env,
                &meta,
            )
            .unwrap(),
            CaptureBuildScriptOutcome::Disqualified("too_many_watched_env_vars")
        ));
    }

    #[cfg(unix)]
    #[test]
    fn capture_rejects_cargo_error_native_artifacts_residual_leaks_and_non_utf8_leaks() {
        let tmp = TempDir::new().unwrap();
        let real_ws = tmp.path().join("real_ws");
        let manifest_dir = real_ws.join("crate");
        let out_dir = real_ws.join("target/debug/build/demo-01234567/out");
        let priv_dir = tmp.path().join("priv_tmp/run1");
        fs::create_dir_all(&manifest_dir).unwrap();
        fs::create_dir_all(&out_dir).unwrap();
        fs::create_dir_all(&priv_dir).unwrap();
        fs::write(manifest_dir.join("build.rs"), "fn main() {}\n").unwrap();

        let meta = sample_stub_meta("demo", &"ff".repeat(32));
        let mut env = HashMap::new();
        let dep_out = real_ws.join("target/debug/build/foo-89abcdef/out");
        env.insert(
            "DEP_FOO_OUT".to_string(),
            dep_out.to_string_lossy().into_owned(),
        );

        // 1. cargo::error= rejected
        assert!(matches!(
            capture_tier1_build_script_result(
                &out_dir,
                &manifest_dir,
                &priv_dir,
                None,
                b"cargo::error=fatal\n",
                b"",
                &env,
                &meta,
            )
            .unwrap(),
            CaptureBuildScriptOutcome::Disqualified("cargo_error_directive")
        ));

        // 2. Native artifacts (.a, .so.1.2, ELF binary) rejected
        fs::write(out_dir.join("libfoo.a"), b"!<arch>\n").unwrap();
        assert!(matches!(
            capture_tier1_build_script_result(
                &out_dir,
                &manifest_dir,
                &priv_dir,
                None,
                b"",
                b"",
                &env,
                &meta,
            )
            .unwrap(),
            CaptureBuildScriptOutcome::Disqualified("native_artifact_in_tier1")
        ));
        fs::remove_file(out_dir.join("libfoo.a")).unwrap();

        fs::write(out_dir.join("tool"), b"\x7fELF\x02\x01\x01\x00").unwrap();
        assert!(matches!(
            capture_tier1_build_script_result(
                &out_dir,
                &manifest_dir,
                &priv_dir,
                None,
                b"",
                b"",
                &env,
                &meta,
            )
            .unwrap(),
            CaptureBuildScriptOutcome::Disqualified("native_artifact_in_tier1")
        ));
        fs::remove_file(out_dir.join("tool")).unwrap();

        // 3. Residual unrewritten UTF-8 leak (no left boundary) rejected
        fs::write(
            out_dir.join("leak.rs"),
            format!("const S: &str = \"prefix{}\";\n", out_dir.display()),
        )
        .unwrap();
        assert!(matches!(
            capture_tier1_build_script_result(
                &out_dir,
                &manifest_dir,
                &priv_dir,
                None,
                b"",
                b"",
                &env,
                &meta,
            )
            .unwrap(),
            CaptureBuildScriptOutcome::Disqualified("out_dir_path_leak")
        ));
        fs::remove_file(out_dir.join("leak.rs")).unwrap();

        // 4. <private_dir> leak in stderr rejected
        assert!(matches!(
            capture_tier1_build_script_result(
                &out_dir,
                &manifest_dir,
                &priv_dir,
                None,
                b"",
                format!("tmp={}\n", priv_dir.display()).as_bytes(),
                &env,
                &meta,
            )
            .unwrap(),
            CaptureBuildScriptOutcome::Disqualified("stdio_path_leak")
        ));

        // 5. Non-UTF-8 .bin path leak (crossing 64 KiB boundary) rejected
        let mut non_utf8 = vec![0xffu8; 64 * 1024 - 5];
        non_utf8.extend_from_slice(out_dir.to_string_lossy().as_bytes());
        non_utf8.push(0xfe);
        fs::write(out_dir.join("data.bin"), &non_utf8).unwrap();
        assert!(matches!(
            capture_tier1_build_script_result(
                &out_dir,
                &manifest_dir,
                &priv_dir,
                None,
                b"",
                b"",
                &env,
                &meta,
            )
            .unwrap(),
            CaptureBuildScriptOutcome::Disqualified("out_dir_path_leak")
        ));
        fs::remove_file(out_dir.join("data.bin")).unwrap();

        // 6. Clean capture with -I<OUT_DIR>/include + symlinked manifest root rerun-if-changed
        #[cfg(unix)]
        let linked_manifest_dir = {
            let link_ws = tmp.path().join("link_ws");
            std::os::unix::fs::symlink(&real_ws, &link_ws).unwrap();
            link_ws.join("crate")
        };
        #[cfg(not(unix))]
        let linked_manifest_dir = manifest_dir.clone();

        fs::create_dir_all(out_dir.join("include")).unwrap();
        fs::create_dir_all(out_dir.join("empty_sub")).unwrap();
        fs::write(
            out_dir.join("include/flags.txt"),
            format!("-I{}/include -L{}/lib\n", out_dir.display(), dep_out.display()),
        )
        .unwrap();
        fs::write(out_dir.join("static.txt"), "no paths here\n").unwrap();

        let stdout = format!(
            "cargo::rerun-if-changed={}/build.rs\ncargo::rustc-env=INC=-I{}/include\n",
            manifest_dir.display(),
            out_dir.display()
        );
        let CaptureBuildScriptOutcome::Captured {
            result,
            zstd_tree_bytes: zstd_blob,
            ..
        } = capture_tier1_build_script_result(
            &out_dir,
            &linked_manifest_dir,
            &priv_dir,
            None,
            stdout.as_bytes(),
            b"",
            &env,
            &meta,
        )
        .unwrap()
        else {
            panic!("clean capture should succeed");
        };

        assert!(!zstd_blob.is_empty());
        assert_eq!(result.empty_dirs, vec!["empty_sub".to_string()]);
        assert_eq!(result.rewrite_rel_paths, vec!["include/flags.txt".to_string()]);
        assert!(
            String::from_utf8_lossy(&result.canonical_stdout)
                .contains("cargo::rustc-env=INC=-I/__shardc__/out/include")
        );

        // Dangling symlink in rerun-if-changed must fail closed.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/nonexistent/target", manifest_dir.join("dangling"))
                .unwrap();
            assert!(matches!(
                capture_tier1_build_script_result(
                    &out_dir,
                    &linked_manifest_dir,
                    &priv_dir,
                    None,
                    b"cargo::rerun-if-changed=dangling\n",
                    b"",
                    &env,
                    &meta,
                )
                .unwrap(),
                CaptureBuildScriptOutcome::Disqualified("invalid_rerun_if_changed")
            ));

            // Missing path under an escaping symlink ancestor (`sub_link/missing` where `sub_link -> outside`)
            // and `sub_link/../secret.txt` (`sub_link -> outside/nested`) must also fail closed.
            let outside_dir = tmp.path().join("outside_dir");
            let outside_nested = outside_dir.join("nested");
            fs::create_dir_all(&outside_nested).unwrap();
            fs::write(outside_dir.join("secret.txt"), b"secret").unwrap();
            std::os::unix::fs::symlink(&outside_nested, manifest_dir.join("sub_link")).unwrap();
            for rel in ["sub_link/missing.txt", "sub_link/../secret.txt"] {
                let stdout = format!("cargo::rerun-if-changed={rel}\n");
                assert!(
                    matches!(
                        capture_tier1_build_script_result(
                            &out_dir,
                            &linked_manifest_dir,
                            &priv_dir,
                            None,
                            stdout.as_bytes(),
                            b"",
                            &env,
                            &meta,
                        )
                        .unwrap(),
                        CaptureBuildScriptOutcome::Disqualified("invalid_rerun_if_changed")
                    ),
                    "expected {rel} to fail closed"
                );
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn replay_atomic_validates_before_clearing_and_preserves_empty_dirs_and_rewrites() {
        let tmp = TempDir::new().unwrap();
        let src_manifest = tmp.path().join("src1/crate");
        let src_out = tmp.path().join("src1/target/debug/build/demo-11111111/out");
        let priv_dir = tmp.path().join("priv");
        fs::create_dir_all(&src_manifest).unwrap();
        fs::create_dir_all(src_out.join("empty_keep")).unwrap();
        fs::create_dir_all(&priv_dir).unwrap();
        fs::write(
            src_out.join("gen.rs"),
            format!(
                "pub const INC: &str = \"-I{}/inc\";\npub const DEP: &str = \"{}/lib\";\n",
                src_out.display(),
                tmp.path().join("src1/target/debug/build/foo-22222222/out").display()
            ),
        )
        .unwrap();

        let meta = sample_stub_meta("demo", &"aa".repeat(32));
        let mut env1 = HashMap::new();
        env1.insert(
            "DEP_FOO_OUT".to_string(),
            tmp.path()
                .join("src1/target/debug/build/foo-22222222/out")
                .to_string_lossy()
                .into_owned(),
        );
        let stdout1 = format!("cargo::rustc-env=OUT_GEN={}/gen.rs\n", src_out.display());
        let CaptureBuildScriptOutcome::Captured {
            result,
            zstd_tree_bytes: zstd_blob,
            ..
        } = capture_tier1_build_script_result(
            &src_out,
            &src_manifest,
            &priv_dir,
            None,
            stdout1.as_bytes(),
            b"",
            &env1,
            &meta,
        )
        .unwrap()
        else {
            panic!("capture should succeed");
        };

        // Replay target pre-populated with sentinel file in a read-only subdir.
        let dst_manifest = tmp.path().join("src2/crate");
        let dst_out = tmp.path().join("src2/target/debug/build/demo-33333333/out");
        let ro_sub = dst_out.join("ro_sub");
        fs::create_dir_all(&dst_manifest).unwrap();
        fs::create_dir_all(&ro_sub).unwrap();
        fs::write(ro_sub.join("keep.txt"), b"sentinel").unwrap();
        set_unix_mode(&ro_sub, 0o555).unwrap();

        // Missing DEP_FOO_OUT fails BEFORE clearing dst_out!
        let env_missing = HashMap::new();
        assert!(
            replay_build_script_result_atomic(
                &result,
                &zstd_blob,
                &dst_out,
                &dst_manifest,
                &env_missing,
            )
            .is_err()
        );
        assert_eq!(fs::read(ro_sub.join("keep.txt")).unwrap(), b"sentinel");

        // Collision in empty_dirs fails BEFORE clearing dst_out!
        let mut bad_empty = result.clone();
        bad_empty.empty_dirs.push("gen.rs".to_string());
        let mut env2 = HashMap::new();
        let dep_out2 = tmp.path().join("src2/target/debug/build/foo-44444444/out");
        env2.insert(
            "DEP_FOO_OUT".to_string(),
            dep_out2.to_string_lossy().into_owned(),
        );
        assert!(
            replay_build_script_result_atomic(&bad_empty, &zstd_blob, &dst_out, &dst_manifest, &env2)
                .is_err()
        );
        assert_eq!(fs::read(ro_sub.join("keep.txt")).unwrap(), b"sentinel");

        // Valid replay clears read-only ro_sub, unpacks writable files, recreates empty_keep,
        // and rewrites paths in gen.rs and stdout.
        let (rep_stdout, _) = replay_build_script_result_atomic(
            &result,
            &zstd_blob,
            &dst_out,
            &dst_manifest,
            &env2,
        )
        .expect("valid replay should succeed");

        assert!(!ro_sub.exists());
        assert!(dst_out.join("empty_keep").is_dir());
        let gen_text = fs::read_to_string(dst_out.join("gen.rs")).unwrap();
        assert!(gen_text.contains(&format!("-I{}/inc", dst_out.display())));
        assert!(gen_text.contains(&format!("{}/lib", dep_out2.display())));
        assert_eq!(
            String::from_utf8(rep_stdout).unwrap(),
            format!("cargo::rustc-env=OUT_GEN={}/gen.rs\n", dst_out.display())
        );

        // Unpacked files/dirs must be writable.
        #[cfg(unix)]
        {
            let mode = fs::metadata(dst_out.join("gen.rs")).unwrap().permissions().mode();
            assert_ne!(mode & 0o200, 0);
        }
    }

    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
    #[tokio::test]
    async fn trampoline_with_backend_cache_hit_and_non_empty_out_dir_passthrough() {
        use crate::client::daemon::{BuildScriptHitSource, BuildScriptTelemetryEvent};
        use std::sync::Mutex;

        #[derive(Default)]
        struct MockBackend {
            manifests: Mutex<HashMap<String, Vec<Vec<u8>>>>,
            results: Mutex<HashMap<String, crate::proto::BuildScriptResult>>,
            cas: Mutex<HashMap<String, Vec<u8>>>,
            deleted_results: Mutex<Vec<String>>,
            events: Mutex<Vec<BuildScriptTelemetryEvent>>,
        }

        #[async_trait::async_trait]
        impl BuildScriptCacheBackend for MockBackend {
            async fn lookup_manifest(
                &self,
                tier1_manifest_key: Option<&str>,
                tier2_manifest_key: Option<&str>,
            ) -> anyhow::Result<ManifestLookupResult> {
                let manifests = self.manifests.lock().unwrap();
                Ok(ManifestLookupResult {
                    tier1_variants_zstd: tier1_manifest_key
                        .and_then(|k| manifests.get(k).cloned())
                        .unwrap_or_default(),
                    tier2_variants_zstd: tier2_manifest_key
                        .and_then(|k| manifests.get(k).cloned())
                        .unwrap_or_default(),
                    cache_epoch: String::new(),
                    inline_fast_path: None,
                })
            }
            async fn fetch_result(
                &self,
                _cache_epoch: &str,
                key: &str,
            ) -> anyhow::Result<
                Option<(
                    crate::proto::BuildScriptResult,
                    Vec<u8>,
                    BuildScriptHitSource,
                )>,
            > {
                let Some(res) = self.results.lock().unwrap().get(key).cloned() else {
                    return Ok(None);
                };
                let Some(blob) = self.cas.lock().unwrap().get(&res.out_dir_tree_digest).cloned()
                else {
                    self.results.lock().unwrap().remove(key);
                    self.deleted_results.lock().unwrap().push(key.to_string());
                    return Ok(None);
                };
                Ok(Some((res, blob, BuildScriptHitSource::Local)))
            }
            async fn publish(
                &self,
                _cache_epoch: &str,
                manifest_key: &str,
                variant_zstd: Vec<u8>,
                concrete_key: &str,
                result: crate::proto::BuildScriptResult,
                zstd_tree_bytes: Vec<u8>,
            ) -> anyhow::Result<(bool, bool)> {
                self.cas
                    .lock()
                    .unwrap()
                    .insert(result.out_dir_tree_digest.clone(), zstd_tree_bytes);
                self.results
                    .lock()
                    .unwrap()
                    .insert(concrete_key.to_string(), result);
                self.manifests
                    .lock()
                    .unwrap()
                    .entry(manifest_key.to_string())
                    .or_default()
                    .push(variant_zstd);
                Ok((true, false))
            }
            async fn record_event(&self, event: BuildScriptTelemetryEvent) {
                self.events.lock().unwrap().push(event);
            }
            async fn hash_files(&self, paths: &[PathBuf]) -> anyhow::Result<Vec<Option<String>>> {
                Ok(paths
                    .iter()
                    .map(|p| {
                        fs::read(p)
                            .ok()
                            .map(|b| blake3::hash(&b).to_hex().to_string())
                    })
                    .collect())
            }
            async fn get_host_glibc(&self) -> anyhow::Result<Option<(u32, u32)>> {
                Ok(None)
            }
        }

        let tmp = TempDir::new().unwrap();
        let src_out = tmp.path().join("src_out");
        let dst_out = tmp.path().join("dst_out");
        let manifest_dir = tmp.path().join("crate");
        let priv_dir = tmp.path().join("priv");
        fs::create_dir_all(&src_out).unwrap();
        fs::create_dir_all(&dst_out).unwrap();
        fs::create_dir_all(&manifest_dir).unwrap();
        fs::create_dir_all(&priv_dir).unwrap();
        fs::write(src_out.join("hello.txt"), b"cached-content").unwrap();

        let meta = sample_stub_meta("demo", &"77".repeat(32));
        let env: HashMap<String, String> = HashMap::new();
        let CaptureBuildScriptOutcome::Captured {
            result,
            zstd_tree_bytes: zstd_blob,
            watched_env_vars: watched,
        } = capture_tier1_build_script_result(
            &src_out,
            &manifest_dir,
            &priv_dir,
            None,
            b"",
            b"",
            &env,
            &meta,
        )
        .unwrap()
        else {
            panic!("capture should succeed");
        };

        let t1_key = compute_tier1_manifest_key(&meta, &env, &[]).unwrap();
        let self_exe = tmp.path().join("shardc");
        let data_dir = tmp.path().join("data");
        let concrete_key = compute_tier1_concrete_key(&t1_key, &watched, &env, &self_exe, &data_dir);

        let backend = MockBackend::default();
        backend
            .cas
            .lock()
            .unwrap()
            .insert(result.out_dir_tree_digest.clone(), zstd_blob);
        backend
            .results
            .lock()
            .unwrap()
            .insert(concrete_key.clone(), result);
        let variant = crate::proto::BuildScriptManifestVariant {
            tier: crate::proto::BuildScriptTier::Tier1Portable as i32,
            watched_env_vars: watched,
            observed_external_deps: Vec::new(),
            concrete_key: concrete_key.clone(),
        };
        backend
            .manifests
            .lock()
            .unwrap()
            .insert(t1_key.clone(), vec![encode_manifest_variant_zstd(&variant).unwrap()]);

        let obs_cfg = crate::client::build_script_observer::ObserverConfig {
            manifest_dir: manifest_dir.clone(),
            out_dir: dst_out.clone(),
            private_tmp_parent: priv_dir.clone(),
            real_binary_path: PathBuf::from("/bin/false"),
            rustc_sysroot: None,
            cargo_host_target_lib_dirs: Vec::new(),
            relocatable_dep_roots: Vec::new(),
            shardc_readonly_paths: Vec::new(),
            shardc_rw_dirs: Vec::new(),
            shardc_staging_dir: None,
            daemon_socket_path: None,
            daemon_socket_parent_dir: None,
            outer_path_entries: Vec::new(),
            allow_tier2: false,
            allow_failed_git_probe: false,
            private_jobserver_tokens: None,
        };

        let client_bin_dir = tmp.path().join("bin");
        // Cache hit replays hello.txt without invoking /bin/false!
        let code = run_build_script_trampoline_with_backend(
            &backend,
            &meta,
            Path::new("/bin/false"),
            Path::new("/bin/false"),
            &[],
            &manifest_dir,
            &dst_out,
            &manifest_dir,
            &env,
            &[],
            &self_exe,
            &data_dir,
            &[],
            obs_cfg.clone(),
            None,
            &client_bin_dir,
        )
        .await
        .unwrap();
        assert_eq!(code, 0);
        assert_eq!(fs::read(dst_out.join("hello.txt")).unwrap(), b"cached-content");

        // Evict CAS blob -> self-heals stale result and falls back to /bin/true passthrough on non-empty dst_out.
        backend.cas.lock().unwrap().clear();
        let code2 = run_build_script_trampoline_with_backend(
            &backend,
            &meta,
            Path::new("/bin/true"),
            Path::new("/bin/true"),
            &[],
            &manifest_dir,
            &dst_out,
            &manifest_dir,
            &env,
            &[],
            &self_exe,
            &data_dir,
            &[],
            obs_cfg,
            None,
            &client_bin_dir,
        )
        .await
        .unwrap();
        assert_eq!(code2, 0);
        assert_eq!(
            backend.deleted_results.lock().unwrap().as_slice(),
            &[concrete_key]
        );
        assert_eq!(
            backend.events.lock().unwrap().as_slice(),
            &[
                BuildScriptTelemetryEvent::LocalHit,
                BuildScriptTelemetryEvent::Bypass {
                    reason: "non_empty_out_dir".to_string(),
                },
            ]
        );
    }

    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
    #[tokio::test]
    async fn trampoline_uses_1rtt_inline_fast_path_only_when_winning_concrete_key_matches() {
        use crate::client::daemon::{BuildScriptHitSource, BuildScriptTelemetryEvent};
        use std::sync::Mutex;

        struct FastPathMockBackend {
            variants: Mutex<Vec<Vec<u8>>>,
            inline_fast_path: Mutex<Option<(String, crate::proto::BuildScriptResult, Vec<u8>)>>,
            results: Mutex<HashMap<String, (crate::proto::BuildScriptResult, Vec<u8>)>>,
            fetch_calls: Mutex<usize>,
            events: Mutex<Vec<BuildScriptTelemetryEvent>>,
        }

        #[async_trait::async_trait]
        impl BuildScriptCacheBackend for FastPathMockBackend {
            async fn lookup_manifest(
                &self,
                _tier1_manifest_key: Option<&str>,
                _tier2_manifest_key: Option<&str>,
            ) -> anyhow::Result<ManifestLookupResult> {
                Ok(ManifestLookupResult {
                    tier1_variants_zstd: self.variants.lock().unwrap().clone(),
                    tier2_variants_zstd: Vec::new(),
                    cache_epoch: "epoch-1".to_string(),
                    inline_fast_path: self.inline_fast_path.lock().unwrap().clone(),
                })
            }
            async fn fetch_result(
                &self,
                _cache_epoch: &str,
                concrete_key: &str,
            ) -> anyhow::Result<
                Option<(
                    crate::proto::BuildScriptResult,
                    Vec<u8>,
                    BuildScriptHitSource,
                )>,
            > {
                *self.fetch_calls.lock().unwrap() += 1;
                Ok(self
                    .results
                    .lock()
                    .unwrap()
                    .get(concrete_key)
                    .cloned()
                    .map(|(res, blob)| (res, blob, BuildScriptHitSource::Remote)))
            }
            async fn publish(
                &self,
                _cache_epoch: &str,
                _manifest_key: &str,
                _variant_zstd: Vec<u8>,
                _concrete_key: &str,
                _result: crate::proto::BuildScriptResult,
                _zstd_tree_bytes: Vec<u8>,
            ) -> anyhow::Result<(bool, bool)> {
                Ok((false, false))
            }
            async fn record_event(&self, event: BuildScriptTelemetryEvent) {
                self.events.lock().unwrap().push(event);
            }
            async fn hash_files(&self, paths: &[PathBuf]) -> anyhow::Result<Vec<Option<String>>> {
                Ok(paths
                    .iter()
                    .map(|p| {
                        fs::read(p)
                            .ok()
                            .map(|b| blake3::hash(&b).to_hex().to_string())
                    })
                    .collect())
            }
            async fn get_host_glibc(&self) -> anyhow::Result<Option<(u32, u32)>> {
                Ok(None)
            }
        }

        let tmp = TempDir::new().unwrap();
        let src_a = tmp.path().join("src_a");
        let src_b = tmp.path().join("src_b");
        let dst_1 = tmp.path().join("dst_1");
        let dst_2 = tmp.path().join("dst_2");
        let manifest_dir = tmp.path().join("crate");
        let priv_dir = tmp.path().join("priv");
        for d in [&src_a, &src_b, &dst_1, &dst_2, &manifest_dir, &priv_dir] {
            fs::create_dir_all(d).unwrap();
        }
        fs::write(src_a.join("out.txt"), b"from-unwatched-a").unwrap();
        fs::write(src_b.join("out.txt"), b"from-watched-b").unwrap();

        let meta = sample_stub_meta("demo_fp", &"77".repeat(32));
        let mut env = HashMap::new();
        env.insert("MY_WATCH".to_string(), "val".to_string());
        let raw_env = vec![(OsString::from("MY_WATCH"), OsString::from("val"))];

        let CaptureBuildScriptOutcome::Captured {
            result: res_a,
            zstd_tree_bytes: blob_a,
            watched_env_vars: watched_a,
        } = capture_tier1_build_script_result(
            &src_a,
            &manifest_dir,
            &priv_dir,
            None,
            b"",
            b"",
            &env,
            &meta,
        )
        .unwrap()
        else {
            panic!("capture a should succeed");
        };
        assert!(watched_a.is_empty());

        let CaptureBuildScriptOutcome::Captured {
            result: res_b,
            zstd_tree_bytes: blob_b,
            watched_env_vars: watched_b,
        } = capture_tier1_build_script_result(
            &src_b,
            &manifest_dir,
            &priv_dir,
            None,
            b"cargo::rerun-if-env-changed=MY_WATCH\n",
            b"",
            &env,
            &meta,
        )
        .unwrap()
        else {
            panic!("capture b should succeed");
        };
        assert_eq!(watched_b, vec!["MY_WATCH".to_string()]);

        let t1_key = compute_tier1_manifest_key(&meta, &env, &[]).unwrap();
        let self_exe = tmp.path().join("shardc");
        let data_dir = tmp.path().join("data");
        let concrete_a = compute_tier1_concrete_key(&t1_key, &watched_a, &env, &self_exe, &data_dir);
        let concrete_b = compute_tier1_concrete_key(&t1_key, &watched_b, &env, &self_exe, &data_dir);
        assert_ne!(concrete_a, concrete_b);

        let variant_a_zstd = encode_manifest_variant_zstd(&crate::proto::BuildScriptManifestVariant {
            tier: crate::proto::BuildScriptTier::Tier1Portable as i32,
            watched_env_vars: watched_a,
            observed_external_deps: Vec::new(),
            concrete_key: concrete_a.clone(),
        })
        .unwrap();
        let variant_b_zstd = encode_manifest_variant_zstd(&crate::proto::BuildScriptManifestVariant {
            tier: crate::proto::BuildScriptTier::Tier1Portable as i32,
            watched_env_vars: watched_b,
            observed_external_deps: Vec::new(),
            concrete_key: String::new(),
        })
        .unwrap();

        let obs_cfg = crate::client::build_script_observer::ObserverConfig {
            manifest_dir: manifest_dir.clone(),
            out_dir: dst_1.clone(),
            private_tmp_parent: priv_dir,
            real_binary_path: PathBuf::from("/bin/false"),
            rustc_sysroot: None,
            cargo_host_target_lib_dirs: Vec::new(),
            relocatable_dep_roots: Vec::new(),
            shardc_readonly_paths: Vec::new(),
            shardc_rw_dirs: Vec::new(),
            shardc_staging_dir: None,
            daemon_socket_path: None,
            daemon_socket_parent_dir: None,
            outer_path_entries: Vec::new(),
            allow_tier2: false,
            allow_failed_git_probe: false,
            private_jobserver_tokens: None,
        };

        let mut results = HashMap::new();
        results.insert(concrete_b.clone(), (res_b, blob_b));
        let backend = FastPathMockBackend {
            variants: Mutex::new(vec![variant_a_zstd.clone(), variant_b_zstd.clone()]),
            inline_fast_path: Mutex::new(Some((concrete_a, res_a, blob_a))),
            results: Mutex::new(results),
            fetch_calls: Mutex::new(0),
            events: Mutex::new(Vec::new()),
        };

        let client_bin_dir = tmp.path().join("bin");
        // 1. Winning #0 variant matches inline_fast_path_concrete_key -> 0 fetch_result calls.
        let code1 = run_build_script_trampoline_with_backend(
            &backend,
            &meta,
            Path::new("/bin/false"),
            Path::new("/bin/false"),
            &[],
            &manifest_dir,
            &dst_1,
            &manifest_dir,
            &env,
            &raw_env,
            &self_exe,
            &data_dir,
            &[],
            obs_cfg.clone(),
            None,
            &client_bin_dir,
        )
        .await
        .unwrap();
        assert_eq!(code1, 0);
        assert_eq!(fs::read(dst_1.join("out.txt")).unwrap(), b"from-unwatched-a");
        assert_eq!(*backend.fetch_calls.lock().unwrap(), 0);
        assert_eq!(
            backend.events.lock().unwrap().as_slice(),
            &[BuildScriptTelemetryEvent::RemoteHit {
                inline_fast_path: true,
            }]
        );

        // 2. #0 is a watched-env variant whose concrete_key differs from inline_fast_path_concrete_key
        //    -> must NOT take inline_fast_path; falls back to fetch_result!
        *backend.variants.lock().unwrap() = vec![variant_b_zstd, variant_a_zstd];
        backend.events.lock().unwrap().clear();
        let code2 = run_build_script_trampoline_with_backend(
            &backend,
            &meta,
            Path::new("/bin/false"),
            Path::new("/bin/false"),
            &[],
            &manifest_dir,
            &dst_2,
            &manifest_dir,
            &env,
            &raw_env,
            &self_exe,
            &data_dir,
            &[],
            obs_cfg,
            None,
            &client_bin_dir,
        )
        .await
        .unwrap();
        assert_eq!(code2, 0);
        assert_eq!(fs::read(dst_2.join("out.txt")).unwrap(), b"from-watched-b");
        assert_eq!(*backend.fetch_calls.lock().unwrap(), 1);
        assert_eq!(
            backend.events.lock().unwrap().as_slice(),
            &[BuildScriptTelemetryEvent::RemoteHit {
                inline_fast_path: false,
            }]
        );
    }

    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
    #[test]
    fn e2e_trampoline_child_dispatch() {
        let Some(stub_path) = std::env::var_os("SHARDC_E2E_STUB_PATH") else {
            return;
        };
        if std::env::var_os("SHARDC_E2E_ORIG_STDOUT_FD").as_deref()
            == Some(std::ffi::OsStr::new("3"))
        {
            // Restore original stdout saved by the test shebang wrapper after silencing libtest's header.
            unsafe {
                libc::dup2(3, 1);
                libc::close(3);
            }
        }
        let code = crate::client::exec_stub::run_exec_stub_cli(&[
            OsString::from("shardc-exec-stub"),
            stub_path,
        ])
        .unwrap_or_else(|err| {
            eprintln!("e2e_trampoline_child_dispatch error: {err:#}");
            1
        });
        std::process::exit(code);
    }

    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
    struct E2eBuildScriptHarness {
        tmp: TempDir,
        config_path: PathBuf,
        manifest_dir: PathBuf,
        stub_path: PathBuf,
        real_path: PathBuf,
        meta: BuildScriptStubMetadata,
        crate_name: String,
        daemon_client: crate::client::daemon::DaemonClient,
        shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
        daemon_task: Option<tokio::task::JoinHandle<()>>,
    }

    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
    impl E2eBuildScriptHarness {
        async fn setup(
            crate_name: &str,
            build_rs_source: &str,
            use_daemon_in_wrap: bool,
        ) -> Self {
            let tmp = TempDir::new().unwrap();
            let data_dir = tmp.path().join("data");
            let sock_path = tmp.path().join("daemon.sock");
            let config_path = tmp.path().join("config.toml");

            let toml_text = format!(
                "data_dir = {}\n[client]\ncoordinator_url = \"\"\ndaemon_socket = {}\ncache_build_scripts = true\n",
                serde_json::to_string(&data_dir.to_string_lossy()).unwrap(),
                serde_json::to_string(&sock_path.to_string_lossy()).unwrap(),
            );
            fs::write(&config_path, toml_text).unwrap();

            let mut config = crate::config::Config::default();
            config.data_dir = Some(data_dir.clone());
            config.client.coordinator_url = String::new();
            config.client.daemon_socket = Some(sock_path.clone());
            config.client.cache_build_scripts = true;

            let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
            let daemon_cfg = config.clone();
            let daemon_sock = sock_path.clone();
            let daemon_task = tokio::spawn(async move {
                let _ = crate::client::daemon::run_daemon_with_shutdown(
                    &daemon_cfg,
                    daemon_sock,
                    std::time::Duration::from_secs(60),
                    shutdown_rx,
                )
                .await;
            });

            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
            let daemon_client = loop {
                match crate::client::daemon::DaemonClient::connect_existing_readonly(&config).await {
                    Ok(dc) => break dc,
                    Err(err) => {
                        assert!(
                            tokio::time::Instant::now() < deadline,
                            "timed out waiting for test daemon at {}: {err}",
                            sock_path.display()
                        );
                        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                    }
                }
            };

            let reg_name = "index.crates.io-0123456789abcdef";
            let pkg_dir_name = format!("{crate_name}-1.0.0");
            let manifest_dir = tmp
                .path()
                .join("registry")
                .join("src")
                .join(reg_name)
                .join(&pkg_dir_name);
            let cache_dir = tmp.path().join("registry").join("cache").join(reg_name);
            fs::create_dir_all(&manifest_dir).unwrap();
            fs::create_dir_all(&cache_dir).unwrap();
            fs::write(manifest_dir.join(".cargo-ok"), b"{}").unwrap();
            fs::write(
                manifest_dir.join("Cargo.toml"),
                format!("[package]\nname = \"{crate_name}\"\nversion = \"1.0.0\"\n"),
            )
            .unwrap();
            fs::write(manifest_dir.join("build.rs"), build_rs_source).unwrap();
            fs::write(
                cache_dir.join(format!("{pkg_dir_name}.crate")),
                b"dummy-crate-archive",
            )
            .unwrap();

            let compile_out_dir = tmp
                .path()
                .join("target")
                .join("debug")
                .join("build")
                .join(format!("{crate_name}-0123456789abcdef"));
            fs::create_dir_all(&compile_out_dir).unwrap();

            let mut wrap_env: HashMap<String, String> = HashMap::new();
            wrap_env.insert(
                "CARGO_MANIFEST_DIR".to_string(),
                manifest_dir.to_string_lossy().into_owned(),
            );
            wrap_env.insert("CARGO_PKG_NAME".to_string(), crate_name.to_string());
            wrap_env.insert("CARGO_PKG_VERSION".to_string(), "1.0.0".to_string());
            for key in [
                "PATH",
                "HOME",
                "RUSTUP_HOME",
                "CARGO_HOME",
                "RUSTUP_TOOLCHAIN",
                "TMPDIR",
            ] {
                if let Ok(val) = std::env::var(key) {
                    wrap_env.insert(key.to_string(), val);
                }
            }

            let args = vec![
                "--crate-name".to_string(),
                "build_script_build".to_string(),
                "--edition=2021".to_string(),
                manifest_dir.join("build.rs").to_string_lossy().into_owned(),
                "--crate-type".to_string(),
                "bin".to_string(),
                "--emit=dep-info,link".to_string(),
                "-C".to_string(),
                "extra-filename=-0123456789abcdef".to_string(),
                "--out-dir".to_string(),
                compile_out_dir.to_string_lossy().into_owned(),
            ];

            let wrap_out = crate::client::wrap::run_wrap_with_daemon(
                &config,
                Path::new("rustc"),
                &args,
                &manifest_dir,
                &wrap_env,
                if use_daemon_in_wrap {
                    Some(&daemon_client)
                } else {
                    None
                },
            )
            .await
            .unwrap();
            assert_eq!(
                wrap_out.exit_code,
                0,
                "build.rs compile failed: {}",
                String::from_utf8_lossy(&wrap_out.stderr)
            );

            let stub_path = compile_out_dir.join("build_script_build-0123456789abcdef");
            let real_path = compile_out_dir.join("build_script_build-0123456789abcdef.shardc-real");
            assert!(real_path.is_file(), "expected .shardc-real at {}", real_path.display());
            let meta = crate::stub::read_build_script_stub_file(&stub_path)
                .unwrap()
                .expect("expected SHARDC_BUILD_SCRIPT_STUB_V1 at stub_path");
            assert!(meta.rustc_sysroot.is_some());

            // Replace `<data_dir>/client/bin/shardc-exec-stub` symlink with a tiny POSIX sh
            // dispatcher that routes the kernel shebang invocation to `e2e_trampoline_child_dispatch`
            // without polluting stdout with libtest's startup banner.
            let shebang_path = config
                .client_bin_dir()
                .join(crate::client::cargo_cmd::EXEC_STUB_BIN_NAME);
            let test_exe = std::env::current_exe().unwrap();
            let quoted_exe = format!(
                "'{}'",
                test_exe.to_string_lossy().replace('\'', "'\\''")
            );
            let shim_script = format!(
                "#!/bin/sh\nexport SHARDC_E2E_STUB_PATH=\"$1\"\nexport SHARDC_E2E_ORIG_STDOUT_FD=3\nexec 3>&1 1>/dev/null\nexec {quoted_exe} --exact client::build_script_cache::tests::e2e_trampoline_child_dispatch --nocapture\n"
            );
            let _ = fs::remove_file(&shebang_path);
            fs::write(&shebang_path, shim_script).unwrap();
            fs::set_permissions(&shebang_path, fs::Permissions::from_mode(0o755)).unwrap();

            Self {
                tmp,
                config_path,
                manifest_dir,
                stub_path,
                real_path,
                meta,
                crate_name: crate_name.to_string(),
                daemon_client,
                shutdown_tx: Some(shutdown_tx),
                daemon_task: Some(daemon_task),
            }
        }

        fn base_exec_env(&self, out_dir: &Path) -> HashMap<String, String> {
            let mut env = HashMap::new();
            env.insert(
                "OUT_DIR".to_string(),
                out_dir.to_string_lossy().into_owned(),
            );
            env.insert(
                "CARGO_MANIFEST_DIR".to_string(),
                self.manifest_dir.to_string_lossy().into_owned(),
            );
            env.insert("CARGO_PKG_NAME".to_string(), self.crate_name.clone());
            env.insert("CARGO_PKG_VERSION".to_string(), "1.0.0".to_string());
            env.insert("TARGET".to_string(), self.meta.host_triple.clone());
            env.insert("HOST".to_string(), self.meta.host_triple.clone());
            env.insert("PROFILE".to_string(), "debug".to_string());
            env.insert("OPT_LEVEL".to_string(), "0".to_string());
            env.insert("DEBUG".to_string(), "true".to_string());
            env
        }

        async fn run_stub(
            &self,
            out_dir: &Path,
            extra_env: &[(&str, &str)],
        ) -> std::process::Output {
            let mut cmd = std::process::Command::new(&self.stub_path);
            cmd.current_dir(&self.manifest_dir)
                .env("SHARDC_CONFIG", &self.config_path)
                .env_remove("SHARDC_DISABLE")
                .env_remove("SHARDC_NO_CACHE")
                .env_remove("SHARDC_DISABLE_BUILD_SCRIPT_CACHE")
                .env_remove("SHARDC_IN_BUILD_SCRIPT_OBSERVER")
                .env_remove("LD_LIBRARY_PATH")
                .env_remove("LD_PRELOAD")
                .env_remove("LD_AUDIT")
                .env_remove("XDG_CONFIG_HOME");
            for (k, v) in self.base_exec_env(out_dir) {
                cmd.env(k, v);
            }
            for (k, v) in extra_env {
                cmd.env(k, v);
            }
            tokio::task::spawn_blocking(move || cmd.output().unwrap())
                .await
                .unwrap()
        }

        fn tier1_manifest_key(&self, out_dir: &Path) -> String {
            let host_profile = PathBuf::from(&self.meta.host_target_profile_dir);
            let lib_dirs = vec![host_profile.join("deps"), host_profile];
            compute_tier1_manifest_key(&self.meta, &self.base_exec_env(out_dir), &lib_dirs)
                .unwrap()
        }

        async fn shutdown(mut self) {
            if let Some(tx) = self.shutdown_tx.take() {
                let _ = tx.send(());
            }
            if let Some(handle) = self.daemon_task.take() {
                let _ = handle.await;
            }
        }
    }

    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
    #[tokio::test]
    async fn e2e_local_tier1_nondeterministic_build_script_hits_cache_with_bit_identical_out_dir() {
        let build_rs = r#"
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn main() {
    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let gen_path = out_dir.join("gen.rs");
    fs::write(
        &gen_path,
        format!("pub const NONCE: u128 = {nonce};\n// out_file={}\n", gen_path.display()),
    )
    .unwrap();
    println!("cargo::rustc-cfg=foo");
    println!("cargo::rustc-env=OUT_FILE={}", gen_path.display());
}
"#;
        let harness = E2eBuildScriptHarness::setup("nondet_e2e", build_rs, true).await;

        let out_dir_1 = harness.tmp.path().join("out_1");
        let out_dir_2 = harness.tmp.path().join("out_2");
        fs::create_dir_all(&out_dir_1).unwrap();
        fs::create_dir_all(&out_dir_2).unwrap();

        let out1 = harness.run_stub(&out_dir_1, &[]).await;
        assert!(
            out1.status.success(),
            "run 1 failed: {}",
            String::from_utf8_lossy(&out1.stderr)
        );
        let stdout1 = String::from_utf8(out1.stdout).unwrap();
        let gen1 = fs::read_to_string(out_dir_1.join("gen.rs")).unwrap();
        assert!(stdout1.contains("cargo::rustc-cfg=foo\n"));
        assert!(stdout1.contains(&format!("cargo::rustc-env=OUT_FILE={}/gen.rs\n", out_dir_1.display())));

        std::thread::sleep(std::time::Duration::from_millis(5));

        // Remove `.shardc-real`? No — keep it, and prove replay hits cache by verifying
        // `gen.rs` in `out_dir_2` has the exact same NONCE from run 1 with rewritten path!
        // Also verify cache manifest exists.
        let t1_key = harness.tier1_manifest_key(&out_dir_1);
        let variants = harness
            .daemon_client
            .get_local_build_script_manifest(
                crate::client::local_ac::LOCAL_ONLY_BUILD_SCRIPT_COORDINATOR,
                crate::client::local_ac::LOCAL_ONLY_BUILD_SCRIPT_TENANT,
                &t1_key,
            )
            .await
            .unwrap();
        assert_eq!(variants.len(), 1, "expected 1 cached Tier 1 variant after run 1");

        let out2 = harness.run_stub(&out_dir_2, &[]).await;
        assert!(
            out2.status.success(),
            "run 2 failed: {}",
            String::from_utf8_lossy(&out2.stderr)
        );
        let stdout2 = String::from_utf8(out2.stdout).unwrap();
        let gen2 = fs::read_to_string(out_dir_2.join("gen.rs")).unwrap();

        let o1 = out_dir_1.display().to_string();
        let o2 = out_dir_2.display().to_string();
        assert_eq!(gen2, gen1.replace(&o1, &o2));
        assert_eq!(stdout2, stdout1.replace(&o1, &o2));

        harness.shutdown().await;
    }

    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
    #[tokio::test]
    async fn e2e_local_tier1_non_empty_out_dir_fails_closed_and_runtime_bypass_execs_real() {
        let build_rs = r#"
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn main() {
    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    fs::write(out_dir.join("nonce.txt"), format!("{nonce}\n")).unwrap();
    println!("cargo::rustc-cfg=ran_real");
}
"#;
        // Also exercises `daemon: None` (`rustc --print sysroot` fallback) in `wrap.rs`.
        let harness = E2eBuildScriptHarness::setup("bypass_e2e", build_rs, false).await;

        // 1. Pre-populated OUT_DIR fails closed: runs real binary, preserves existing file, does NOT cache.
        let out_pre = harness.tmp.path().join("out_pre");
        fs::create_dir_all(&out_pre).unwrap();
        fs::write(out_pre.join("existing.txt"), b"keep").unwrap();

        let res_pre = harness.run_stub(&out_pre, &[]).await;
        assert!(
            res_pre.status.success(),
            "non-empty OUT_DIR run failed: {}",
            String::from_utf8_lossy(&res_pre.stderr)
        );
        assert_eq!(fs::read(out_pre.join("existing.txt")).unwrap(), b"keep");
        assert!(out_pre.join("nonce.txt").is_file());
        assert_eq!(
            String::from_utf8_lossy(&res_pre.stdout),
            "cargo::rustc-cfg=ran_real\n"
        );

        let t1_key = harness.tier1_manifest_key(&out_pre);
        assert!(
            harness
                .daemon_client
                .get_local_build_script_manifest(
                    crate::client::local_ac::LOCAL_ONLY_BUILD_SCRIPT_COORDINATOR,
                    crate::client::local_ac::LOCAL_ONLY_BUILD_SCRIPT_TENANT,
                    &t1_key,
                )
                .await
                .unwrap()
                .is_empty(),
            "non-empty OUT_DIR run must not populate cache"
        );

        // 2. SHARDC_DISABLE_BUILD_SCRIPT_CACHE=1 bypasses observer & cache cleanly.
        let out_dis = harness.tmp.path().join("out_dis");
        fs::create_dir_all(&out_dis).unwrap();
        let res_dis = harness.run_stub(&out_dis, &[("SHARDC_DISABLE_BUILD_SCRIPT_CACHE", "1")]).await;
        assert!(res_dis.status.success());
        assert!(out_dis.join("nonce.txt").is_file());
        assert_eq!(
            String::from_utf8_lossy(&res_dis.stdout),
            "cargo::rustc-cfg=ran_real\n"
        );
        assert!(
            harness
                .daemon_client
                .get_local_build_script_manifest(
                    crate::client::local_ac::LOCAL_ONLY_BUILD_SCRIPT_COORDINATOR,
                    crate::client::local_ac::LOCAL_ONLY_BUILD_SCRIPT_TENANT,
                    &t1_key,
                )
                .await
                .unwrap()
                .is_empty(),
            "SHARDC_DISABLE_BUILD_SCRIPT_CACHE=1 must not populate cache"
        );

        // 3. LD_PRELOAD=/nonexistent bypasses observer & cache cleanly.
        let out_ldp = harness.tmp.path().join("out_ldp");
        fs::create_dir_all(&out_ldp).unwrap();
        let res_ldp = harness.run_stub(&out_ldp, &[("LD_PRELOAD", "/nonexistent")]).await;
        assert!(res_ldp.status.success());
        assert!(out_ldp.join("nonce.txt").is_file());
        assert_eq!(
            String::from_utf8_lossy(&res_ldp.stdout),
            "cargo::rustc-cfg=ran_real\n"
        );
        assert!(
            harness
                .daemon_client
                .get_local_build_script_manifest(
                    crate::client::local_ac::LOCAL_ONLY_BUILD_SCRIPT_COORDINATOR,
                    crate::client::local_ac::LOCAL_ONLY_BUILD_SCRIPT_TENANT,
                    &t1_key,
                )
                .await
                .unwrap()
                .is_empty(),
            "LD_PRELOAD must not populate cache"
        );
        let _ = &harness.real_path;

        harness.shutdown().await;
    }

    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
    #[tokio::test]
    async fn e2e_local_tier1_jay_style_git_and_external_write_fail_closed() {
        let build_rs_git = r#"
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    let ok = Command::new("git").arg("--version").output().is_ok();
    fs::write(out_dir.join("git_ran.txt"), format!("ok={ok}\n")).unwrap();
    println!("cargo::warning=git_invoked={ok}");
    println!("cargo::rustc-cfg=from_git");
}
"#;
        let h_git = E2eBuildScriptHarness::setup("jay_git_e2e", build_rs_git, true).await;
        let out_git = h_git.tmp.path().join("out_git");
        fs::create_dir_all(&out_git).unwrap();
        let res_git = h_git.run_stub(&out_git, &[]).await;
        assert!(
            res_git.status.success(),
            "git build.rs failed: {}",
            String::from_utf8_lossy(&res_git.stderr)
        );
        let stdout_git = String::from_utf8_lossy(&res_git.stdout);
        assert!(stdout_git.contains("cargo::warning=git_invoked="));
        assert!(stdout_git.contains("cargo::rustc-cfg=from_git"));
        assert!(out_git.join("git_ran.txt").is_file());

        let git_t1_key = h_git.tier1_manifest_key(&out_git);
        assert!(
            h_git
                .daemon_client
                .get_local_build_script_manifest(
                    crate::client::local_ac::LOCAL_ONLY_BUILD_SCRIPT_COORDINATOR,
                    crate::client::local_ac::LOCAL_ONLY_BUILD_SCRIPT_TENANT,
                    &git_t1_key,
                )
                .await
                .unwrap()
                .is_empty(),
            "git-invoking build.rs must NOT populate cache"
        );
        h_git.shutdown().await;

        let build_rs_ext = r#"
use std::fs;
use std::path::PathBuf;

fn main() {
    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    let outside = PathBuf::from(std::env::var_os("E2E_OUTSIDE_FILE").unwrap());
    fs::write(&outside, b"mutated-outside").unwrap();
    fs::write(out_dir.join("ext_ran.txt"), b"ok").unwrap();
    println!("cargo::warning=mutated_outside");
}
"#;
        let h_ext = E2eBuildScriptHarness::setup("jay_ext_e2e", build_rs_ext, true).await;
        let out_ext = h_ext.tmp.path().join("out_ext");
        let outside_file = h_ext.tmp.path().join("outside_target.txt");
        fs::create_dir_all(&out_ext).unwrap();
        let outside_str = outside_file.to_string_lossy().into_owned();
        let res_ext = h_ext.run_stub(&out_ext, &[("E2E_OUTSIDE_FILE", &outside_str)]).await;
        assert!(
            res_ext.status.success(),
            "external-write build.rs failed: {}",
            String::from_utf8_lossy(&res_ext.stderr)
        );
        assert_eq!(fs::read(&outside_file).unwrap(), b"mutated-outside");
        assert_eq!(
            String::from_utf8_lossy(&res_ext.stdout),
            "cargo::warning=mutated_outside\n"
        );
        assert!(out_ext.join("ext_ran.txt").is_file());

        let ext_t1_key = h_ext.tier1_manifest_key(&out_ext);
        assert!(
            h_ext
                .daemon_client
                .get_local_build_script_manifest(
                    crate::client::local_ac::LOCAL_ONLY_BUILD_SCRIPT_COORDINATOR,
                    crate::client::local_ac::LOCAL_ONLY_BUILD_SCRIPT_TENANT,
                    &ext_t1_key,
                )
                .await
                .unwrap()
                .is_empty(),
            "external-mutating build.rs must NOT populate cache"
        );
        h_ext.shutdown().await;
    }

    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
    #[test]
    fn non_utf8_manifest_keyed_and_watched_env_vars_fail_closed() {
        use std::os::unix::ffi::OsStringExt;

        let meta = sample_stub_meta("my-crate", &"77".repeat(32));
        let non_utf8 = OsString::from_vec(vec![0xff]);

        // Unrelated non-UTF-8 env var does not trigger critical-env bypass.
        assert!(!has_non_utf8_critical_env(
            &[(OsString::from("UNRELATED_ENV"), non_utf8.clone())],
            &meta,
        ));

        // All manifest-keyed exact keys & prefixes fail closed on non-UTF-8 value.
        for key in [
            "TARGET",
            "HOST",
            "PROFILE",
            "OPT_LEVEL",
            "DEBUG",
            "CARGO_MANIFEST_LINKS",
            "RUSTC_BOOTSTRAP",
            "DOCS_RS",
            "SOURCE_DATE_EPOCH",
            "ZERO_AR_DATE",
            "RUSTC_WRAPPER",
            "LD_LIBRARY_PATH",
            "CARGO_ENCODED_RUSTFLAGS",
            "OUT_DIR",
            "CARGO_MANIFEST_DIR",
            "CARGO_PKG_DESCRIPTION",
            "CARGO_FEATURE_DEFAULT",
            "CARGO_CFG_UNIX",
            "DEP_Z_INCLUDE",
            "MY_CRATE_STATIC",
        ] {
            assert!(
                has_non_utf8_critical_env(&[(OsString::from(key), non_utf8.clone())], &meta),
                "expected non-UTF-8 value on {key} to fail closed"
            );
        }

        // Crate-scoped CARGO_MANIFEST_LINKS prefix also fails closed.
        assert!(has_non_utf8_critical_env(
            &[
                (
                    OsString::from("CARGO_MANIFEST_LINKS"),
                    OsString::from("z-sys"),
                ),
                (OsString::from("Z_SYS_NO_VENDOR"), non_utf8.clone()),
            ],
            &meta,
        ));

        // Non-UTF-8 keys starting with critical prefixes (`b"DEP_"`, `b"CARGO_CFG_"`) fail closed.
        assert!(has_non_utf8_critical_env(
            &[(OsString::from_vec(b"DEP_\xff".to_vec()), OsString::from("1"))],
            &meta,
        ));
        assert!(has_non_utf8_critical_env(
            &[(
                OsString::from_vec(b"CARGO_CFG_\xff".to_vec()),
                OsString::from("1"),
            )],
            &meta,
        ));

        // Watched env var check catches non-UTF-8 values on watched vars only.
        let watched = vec!["CUSTOM_WATCH".to_string()];
        assert!(!has_non_utf8_watched_env(
            &watched,
            &[(OsString::from("OTHER_VAR"), non_utf8.clone())],
        ));
        assert!(has_non_utf8_watched_env(
            &watched,
            &[(OsString::from("CUSTOM_WATCH"), non_utf8)],
        ));
    }

    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
    #[tokio::test]
    async fn trampoline_skips_lookup_and_publish_on_non_utf8_watched_env_var() {
        use crate::client::daemon::{BuildScriptHitSource, BuildScriptTelemetryEvent};
        use std::os::unix::ffi::OsStringExt;
        use std::sync::Mutex;

        #[derive(Default)]
        struct GuardMockBackend {
            manifests: Mutex<HashMap<String, Vec<Vec<u8>>>>,
            results: Mutex<HashMap<String, crate::proto::BuildScriptResult>>,
            cas: Mutex<HashMap<String, Vec<u8>>>,
            publish_calls: Mutex<usize>,
            events: Mutex<Vec<BuildScriptTelemetryEvent>>,
        }

        #[async_trait::async_trait]
        impl BuildScriptCacheBackend for GuardMockBackend {
            async fn lookup_manifest(
                &self,
                tier1_manifest_key: Option<&str>,
                tier2_manifest_key: Option<&str>,
            ) -> anyhow::Result<ManifestLookupResult> {
                let manifests = self.manifests.lock().unwrap();
                Ok(ManifestLookupResult {
                    tier1_variants_zstd: tier1_manifest_key
                        .and_then(|k| manifests.get(k).cloned())
                        .unwrap_or_default(),
                    tier2_variants_zstd: tier2_manifest_key
                        .and_then(|k| manifests.get(k).cloned())
                        .unwrap_or_default(),
                    cache_epoch: String::new(),
                    inline_fast_path: None,
                })
            }
            async fn fetch_result(
                &self,
                _cache_epoch: &str,
                key: &str,
            ) -> anyhow::Result<
                Option<(
                    crate::proto::BuildScriptResult,
                    Vec<u8>,
                    BuildScriptHitSource,
                )>,
            > {
                let Some(res) = self.results.lock().unwrap().get(key).cloned() else {
                    return Ok(None);
                };
                let Some(blob) = self.cas.lock().unwrap().get(&res.out_dir_tree_digest).cloned()
                else {
                    return Ok(None);
                };
                Ok(Some((res, blob, BuildScriptHitSource::Local)))
            }
            async fn publish(
                &self,
                _cache_epoch: &str,
                manifest_key: &str,
                variant_zstd: Vec<u8>,
                concrete_key: &str,
                result: crate::proto::BuildScriptResult,
                zstd_tree_bytes: Vec<u8>,
            ) -> anyhow::Result<(bool, bool)> {
                *self.publish_calls.lock().unwrap() += 1;
                self.cas
                    .lock()
                    .unwrap()
                    .insert(result.out_dir_tree_digest.clone(), zstd_tree_bytes);
                self.results
                    .lock()
                    .unwrap()
                    .insert(concrete_key.to_string(), result);
                self.manifests
                    .lock()
                    .unwrap()
                    .entry(manifest_key.to_string())
                    .or_default()
                    .push(variant_zstd);
                Ok((true, false))
            }
            async fn record_event(&self, event: BuildScriptTelemetryEvent) {
                self.events.lock().unwrap().push(event);
            }
            async fn hash_files(&self, paths: &[PathBuf]) -> anyhow::Result<Vec<Option<String>>> {
                Ok(paths
                    .iter()
                    .map(|p| {
                        fs::read(p)
                            .ok()
                            .map(|b| blake3::hash(&b).to_hex().to_string())
                    })
                    .collect())
            }
            async fn get_host_glibc(&self) -> anyhow::Result<Option<(u32, u32)>> {
                Ok(None)
            }
        }

        let tmp = TempDir::new().unwrap();
        let src_out = tmp.path().join("src_out");
        let dst_out_ok = tmp.path().join("dst_out_ok");
        let dst_out_bad = tmp.path().join("dst_out_bad");
        let manifest_dir = tmp.path().join("crate");
        let priv_dir = tmp.path().join("priv");
        fs::create_dir_all(&src_out).unwrap();
        fs::create_dir_all(&dst_out_ok).unwrap();
        fs::create_dir_all(&dst_out_bad).unwrap();
        fs::create_dir_all(&manifest_dir).unwrap();
        fs::create_dir_all(&priv_dir).unwrap();
        fs::write(src_out.join("poison.txt"), b"from-none-entry").unwrap();

        // Compile a tiny standalone Rust binary instead of invoking `/bin/sh`.
        let watch_rs = tmp.path().join("watch_bin.rs");
        let watch_bin = tmp.path().join("watch_bin");
        fs::write(
            &watch_rs,
            "fn main() {\n    println!(\"cargo::rerun-if-env-changed=CUSTOM_WATCH\");\n}\n",
        )
        .unwrap();
        let rustc_out = std::process::Command::new("rustc")
            .arg(&watch_rs)
            .arg("-o")
            .arg(&watch_bin)
            .output()
            .unwrap();
        assert!(
            rustc_out.status.success(),
            "failed to compile watch_bin: {}",
            String::from_utf8_lossy(&rustc_out.stderr)
        );

        let meta = sample_stub_meta("demo", &"77".repeat(32));
        let empty_env: HashMap<String, String> = HashMap::new();
        let CaptureBuildScriptOutcome::Captured {
            result,
            zstd_tree_bytes: zstd_blob,
            watched_env_vars: watched,
        } = capture_tier1_build_script_result(
            &src_out,
            &manifest_dir,
            &priv_dir,
            None,
            b"cargo::rerun-if-env-changed=CUSTOM_WATCH\n",
            b"",
            &empty_env,
            &meta,
        )
        .unwrap()
        else {
            panic!("capture should succeed");
        };
        assert_eq!(watched, vec!["CUSTOM_WATCH".to_string()]);

        let t1_key = compute_tier1_manifest_key(&meta, &empty_env, &[]).unwrap();
        let self_exe = tmp.path().join("shardc");
        let data_dir = tmp.path().join("data");
        // Seed a cached entry keyed with CUSTOM_WATCH = None.
        let none_concrete_key =
            compute_tier1_concrete_key(&t1_key, &watched, &empty_env, &self_exe, &data_dir);

        let backend = GuardMockBackend::default();
        backend
            .cas
            .lock()
            .unwrap()
            .insert(result.out_dir_tree_digest.clone(), zstd_blob);
        backend
            .results
            .lock()
            .unwrap()
            .insert(none_concrete_key, result);
        let variant = crate::proto::BuildScriptManifestVariant {
            tier: crate::proto::BuildScriptTier::Tier1Portable as i32,
            watched_env_vars: watched,
            observed_external_deps: Vec::new(),
            concrete_key: String::new(),
        };
        backend
            .manifests
            .lock()
            .unwrap()
            .insert(t1_key, vec![encode_manifest_variant_zstd(&variant).unwrap()]);

        let obs_cfg_ok = crate::client::build_script_observer::ObserverConfig {
            manifest_dir: manifest_dir.clone(),
            out_dir: dst_out_ok.clone(),
            private_tmp_parent: priv_dir.clone(),
            real_binary_path: watch_bin.clone(),
            rustc_sysroot: None,
            cargo_host_target_lib_dirs: Vec::new(),
            relocatable_dep_roots: Vec::new(),
            shardc_readonly_paths: Vec::new(),
            shardc_rw_dirs: Vec::new(),
            shardc_staging_dir: None,
            daemon_socket_path: None,
            daemon_socket_parent_dir: None,
            outer_path_entries: Vec::new(),
            allow_tier2: false,
            allow_failed_git_probe: false,
            private_jobserver_tokens: None,
        };

        let client_bin_dir = tmp.path().join("bin");
        // Positive control: UTF-8 CUSTOM_WATCH value misses `None` entry and publishes once.
        let mut utf8_env = HashMap::new();
        utf8_env.insert("CUSTOM_WATCH".to_string(), "utf8_val".to_string());
        let raw_env_ok = vec![(
            OsString::from("CUSTOM_WATCH"),
            OsString::from("utf8_val"),
        )];
        let code_ok = run_build_script_trampoline_with_backend(
            &backend,
            &meta,
            &watch_bin,
            &watch_bin,
            &[],
            &manifest_dir,
            &dst_out_ok,
            &manifest_dir,
            &utf8_env,
            &raw_env_ok,
            &self_exe,
            &data_dir,
            &[],
            obs_cfg_ok,
            None,
            &client_bin_dir,
        )
        .await
        .unwrap();
        assert_eq!(code_ok, 0);
        assert!(!dst_out_ok.join("poison.txt").exists());
        assert_eq!(*backend.publish_calls.lock().unwrap(), 1);
        assert_eq!(
            backend.events.lock().unwrap().as_slice(),
            &[
                BuildScriptTelemetryEvent::Miss,
                BuildScriptTelemetryEvent::Published,
            ]
        );

        // Non-UTF-8 CUSTOM_WATCH value skips lookup (no `None` collision) AND skips publish.
        let raw_env_bad = vec![(
            OsString::from("CUSTOM_WATCH"),
            OsString::from_vec(vec![0xff]),
        )];
        let obs_cfg_bad = crate::client::build_script_observer::ObserverConfig {
            manifest_dir: manifest_dir.clone(),
            out_dir: dst_out_bad.clone(),
            private_tmp_parent: priv_dir,
            real_binary_path: watch_bin.clone(),
            rustc_sysroot: None,
            cargo_host_target_lib_dirs: Vec::new(),
            relocatable_dep_roots: Vec::new(),
            shardc_readonly_paths: Vec::new(),
            shardc_rw_dirs: Vec::new(),
            shardc_staging_dir: None,
            daemon_socket_path: None,
            daemon_socket_parent_dir: None,
            outer_path_entries: Vec::new(),
            allow_tier2: false,
            allow_failed_git_probe: false,
            private_jobserver_tokens: None,
        };

        let code_bad = run_build_script_trampoline_with_backend(
            &backend,
            &meta,
            &watch_bin,
            &watch_bin,
            &[],
            &manifest_dir,
            &dst_out_bad,
            &manifest_dir,
            &empty_env,
            &raw_env_bad,
            &self_exe,
            &data_dir,
            &[],
            obs_cfg_bad,
            None,
            &client_bin_dir,
        )
        .await
        .unwrap();
        assert_eq!(code_bad, 0);
        assert!(!dst_out_bad.join("poison.txt").exists());
        assert_eq!(*backend.publish_calls.lock().unwrap(), 1);
        assert_eq!(
            backend.events.lock().unwrap().as_slice(),
            &[
                BuildScriptTelemetryEvent::Miss,
                BuildScriptTelemetryEvent::Published,
                BuildScriptTelemetryEvent::Disqualified {
                    reason: "non_utf8_watched_env".to_string(),
                },
            ]
        );
    }

    #[test]
    fn proto_zstd_manifest_variant_and_large_stdout_result_roundtrip() {
        // 1. encode_manifest_variant_zstd / decode_manifest_variant_zstd roundtrip & bounds.
        let variant = crate::proto::BuildScriptManifestVariant {
            tier: crate::proto::BuildScriptTier::Tier1Portable as i32,
            watched_env_vars: vec!["FOO_BAR".to_string()],
            observed_external_deps: Vec::new(),
            concrete_key: String::new(),
        };
        let encoded = encode_manifest_variant_zstd(&variant).unwrap();
        assert!(!encoded.is_empty());
        assert!(encoded.len() <= MAX_BUILD_SCRIPT_VARIANT_COMPRESSED_BYTES);
        let decoded = decode_manifest_variant_zstd(&encoded).unwrap();
        assert_eq!(decoded, variant);

        assert!(decode_manifest_variant_zstd(&[]).is_err());
        let oversize_compressed = vec![0u8; MAX_BUILD_SCRIPT_VARIANT_COMPRESSED_BYTES + 1];
        assert!(decode_manifest_variant_zstd(&oversize_compressed).is_err());

        // Decompression bomb > MAX_BUILD_SCRIPT_VARIANT_UNCOMPRESSED_BYTES (2 MiB) is rejected.
        let bomb_raw = vec![b'A'; MAX_BUILD_SCRIPT_VARIANT_UNCOMPRESSED_BYTES + 4096];
        let bomb_zstd = zstd::encode_all(bomb_raw.as_slice(), 19).unwrap();
        assert!(bomb_zstd.len() <= MAX_BUILD_SCRIPT_VARIANT_COMPRESSED_BYTES);
        assert!(decode_manifest_variant_zstd(&bomb_zstd).is_err());

        // 2. 900 KiB canonical_stdout fits cleanly under MAX_BUILD_SCRIPT_RESULT_BYTES (2 MiB)
        //    without JSON Vec<u8> bloat (~3.5x).
        let tmp = TempDir::new().unwrap();
        let out_dir = tmp.path().join("out");
        let manifest_dir = tmp.path().join("crate");
        let priv_dir = tmp.path().join("priv");
        fs::create_dir_all(&out_dir).unwrap();
        fs::create_dir_all(&manifest_dir).unwrap();
        fs::create_dir_all(&priv_dir).unwrap();
        let meta = sample_stub_meta("large_stdout", &"88".repeat(32));
        let env = HashMap::new();

        let big_stdout = format!("cargo::rustc-cfg=big=\"{}\"\n", "x".repeat(900 * 1024));
        assert!(big_stdout.len() > 900 * 1024);
        assert!(big_stdout.len() <= MAX_BUILD_SCRIPT_STDOUT_BYTES);

        let CaptureBuildScriptOutcome::Captured {
            result,
            zstd_tree_bytes,
            watched_env_vars,
        } = capture_tier1_build_script_result(
            &out_dir,
            &manifest_dir,
            &priv_dir,
            None,
            big_stdout.as_bytes(),
            b"",
            &env,
            &meta,
        )
        .unwrap()
        else {
            panic!("900 KiB stdout capture should succeed");
        };
        assert!(watched_env_vars.is_empty());
        assert_eq!(
            result.tier,
            crate::proto::BuildScriptTier::Tier1Portable as i32
        );
        let result_bytes = result.encode_to_vec();
        assert!(
            result_bytes.len() < 1_000_000,
            "prost BuildScriptResult should be ~900 KiB, got {}",
            result_bytes.len()
        );
        assert!(result_bytes.len() <= MAX_BUILD_SCRIPT_RESULT_BYTES);
        let decoded_res = crate::proto::BuildScriptResult::decode(result_bytes.as_slice()).unwrap();
        assert_eq!(decoded_res, result);

        // Replay validates tier and cargo::error= before clearing out_dir.
        let mut bad_tier = result.clone();
        bad_tier.tier = crate::proto::BuildScriptTier::Unspecified as i32;
        assert!(
            replay_build_script_result_atomic(
                &bad_tier,
                &zstd_tree_bytes,
                &out_dir,
                &manifest_dir,
                &env
            )
            .is_err()
        );
        let mut bad_err = result.clone();
        bad_err.canonical_stdout = b"ok\r\ncargo::error=boom\r\n".to_vec();
        assert!(
            replay_build_script_result_atomic(
                &bad_err,
                &zstd_tree_bytes,
                &out_dir,
                &manifest_dir,
                &env
            )
            .is_err()
        );

        let (replayed_stdout, _) =
            replay_build_script_result_atomic(&result, &zstd_tree_bytes, &out_dir, &manifest_dir, &env)
                .unwrap();
        assert_eq!(replayed_stdout, big_stdout.as_bytes());

        // 3. Invalid >256-char rerun-if-env-changed returns typed code.
        let long_env = format!("cargo::rerun-if-env-changed={}\n", "A".repeat(257));
        assert!(matches!(
            capture_tier1_build_script_result(
                &out_dir,
                &manifest_dir,
                &priv_dir,
                None,
                long_env.as_bytes(),
                b"",
                &env,
                &meta,
            )
            .unwrap(),
            CaptureBuildScriptOutcome::Disqualified("invalid_rerun_if_env_changed")
        ));

        #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            use crate::client::build_script_observer::DisqualificationReason;
            assert_eq!(
                observer_disqualification_code(&DisqualificationReason::BackgroundProcessLeaked),
                "background_process_leaked"
            );
            assert_eq!(
                observer_disqualification_code(
                    &DisqualificationReason::ExternalDependencyInTier1Only("x".to_string())
                ),
                "external_dep_tier1_only"
            );
        }
    }

    #[test]
    fn tier2_manifest_key_normalizes_shardc_shims_preserves_competing_wrappers_and_keys_user_ld_library_path()
    {
        let tmp = TempDir::new().unwrap();
        let data_dir = tmp.path().join("data");
        let bin_dir = data_dir.join("client").join("bin");
        let cc_wrap_dir = bin_dir.join("cc-wrap");
        let deps_dir = tmp.path().join("target/debug/deps");
        let profile_dir = tmp.path().join("target/debug");
        let sysroot = tmp.path().join("sysroot");
        let sysroot_rustlib = sysroot.join("lib/rustlib/x86_64-unknown-linux-gnu/lib");
        let sysroot_lib = sysroot.join("lib");
        for d in [&cc_wrap_dir, &deps_dir, &profile_dir, &sysroot_rustlib, &sysroot_lib] {
            fs::create_dir_all(d).unwrap();
        }
        let self_exe = tmp.path().join("shardc");
        fs::write(&self_exe, b"binary").unwrap();
        let wrap_cc = cc_wrap_dir.join("cc");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&self_exe, &wrap_cc).unwrap();
        #[cfg(not(unix))]
        fs::write(&wrap_cc, b"binary").unwrap();

        let mut meta = sample_stub_meta("demo", &"aa".repeat(32));
        meta.host_target_profile_dir = profile_dir.to_string_lossy().into_owned();
        meta.rustc_sysroot = Some(sysroot.to_string_lossy().into_owned());
        let cargo_lib_dirs = vec![deps_dir.clone(), profile_dir.clone()];

        let fp = HostToolchainFingerprint {
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            glibc: Some((2, 39)),
            cc_identity: Some(crate::client::cc_wrap::CompilerIdentity {
                version_banner: "gcc 13.2.0".to_string(),
                target_triple: "x86_64-linux-gnu".to_string(),
                default_defines_digest: "11".repeat(32),
                supports_debug_prefix_map: true,
                supports_macro_prefix_map: true,
            }),
            cxx_identity: None,
            ar_fingerprint: Some(("/usr/bin/ar".to_string(), "22".repeat(32))),
        };

        let mut base_env = HashMap::new();
        base_env.insert("CARGO_PKG_NAME".to_string(), "demo".to_string());
        base_env.insert("TARGET".to_string(), "x86_64-unknown-linux-gnu".to_string());

        let base_key = compute_tier2_manifest_key(
            &meta,
            &base_env,
            &cargo_lib_dirs,
            &fp,
            &bin_dir,
            &self_exe,
        )
        .unwrap();

        // HOST_CC=<bin_dir>/cc-wrap/cc produces the EXACT same tier2_manifest_key as unset HOST_CC.
        let mut env_with_shim = base_env.clone();
        env_with_shim.insert("HOST_CC".to_string(), wrap_cc.to_string_lossy().into_owned());
        assert_eq!(
            compute_tier2_manifest_key(
                &meta,
                &env_with_shim,
                &cargo_lib_dirs,
                &fp,
                &bin_dir,
                &self_exe,
            )
            .as_deref(),
            Some(base_key.as_str())
        );

        // CC=/usr/bin/sccache produces a DIFFERENT tier2_manifest_key from unset CC.
        let mut env_with_sccache = base_env.clone();
        env_with_sccache.insert("CC".to_string(), "/usr/bin/sccache".to_string());
        let sccache_key = compute_tier2_manifest_key(
            &meta,
            &env_with_sccache,
            &cargo_lib_dirs,
            &fp,
            &bin_dir,
            &self_exe,
        )
        .unwrap();
        assert_ne!(sccache_key, base_key);

        // CMAKE_BUILD_PARALLEL_LEVEL=16 is ignored in tier2_manifest_key.
        let mut env_cmake_par = base_env.clone();
        env_cmake_par.insert("CMAKE_BUILD_PARALLEL_LEVEL".to_string(), "16".to_string());
        assert_eq!(
            compute_tier2_manifest_key(
                &meta,
                &env_cmake_par,
                &cargo_lib_dirs,
                &fp,
                &bin_dir,
                &self_exe,
            )
            .as_deref(),
            Some(base_key.as_str())
        );

        // CXXSTDLIB is NOT covered; LD_LIBRARY_PATH and native toolchain vars ARE covered.
        assert!(!is_covered_by_tier2_manifest_key("CXXSTDLIB", &meta, &base_env));
        assert!(is_covered_by_tier2_manifest_key(
            "LD_LIBRARY_PATH",
            &meta,
            &base_env
        ));
        assert!(is_covered_by_tier2_manifest_key(
            "CC_x86_64_unknown_linux_gnu",
            &meta,
            &base_env
        ));
        assert!(is_covered_by_tier2_manifest_key(
            "PKG_CONFIG_PATH",
            &meta,
            &base_env
        ));

        // extract_user_ld_library_path edge cases:
        assert!(extract_user_ld_library_path(&meta, &base_env, &cargo_lib_dirs).is_empty());

        let mut env_ld_empty = base_env.clone();
        env_ld_empty.insert("LD_LIBRARY_PATH".to_string(), String::new());
        assert!(extract_user_ld_library_path(&meta, &env_ld_empty, &cargo_lib_dirs).is_empty());

        let sep = if cfg!(windows) { ';' } else { ':' };
        let mut env_ld_sep = base_env.clone();
        env_ld_sep.insert("LD_LIBRARY_PATH".to_string(), sep.to_string());
        assert_eq!(
            extract_user_ld_library_path(&meta, &env_ld_sep, &cargo_lib_dirs),
            vec![String::new(), String::new()]
        );

        let mut env_ld_cargo = base_env.clone();
        env_ld_cargo.insert(
            "LD_LIBRARY_PATH".to_string(),
            format!(
                "{}{sep}{}{sep}{}{sep}{}",
                deps_dir.display(),
                profile_dir.display(),
                sysroot_rustlib.display(),
                sysroot_lib.display()
            ),
        );
        assert!(extract_user_ld_library_path(&meta, &env_ld_cargo, &cargo_lib_dirs).is_empty());

        let mut env_ld_mixed = base_env.clone();
        env_ld_mixed.insert(
            "LD_LIBRARY_PATH".to_string(),
            format!(
                "rel/lib{sep}{}{sep}/opt/custom/lib",
                deps_dir.display()
            ),
        );
        assert_eq!(
            extract_user_ld_library_path(&meta, &env_ld_mixed, &cargo_lib_dirs),
            vec!["rel/lib".to_string(), "/opt/custom/lib".to_string()]
        );
        let ld_key = compute_tier2_manifest_key(
            &meta,
            &env_ld_mixed,
            &cargo_lib_dirs,
            &fp,
            &bin_dir,
            &self_exe,
        )
        .unwrap();
        assert_ne!(ld_key, base_key);

        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let non_utf8 = OsString::from_vec(vec![0xff]);
            for key in ["CFLAGS", "CMAKE_FOO", "PATH"] {
                let raw = vec![(OsString::from(key), non_utf8.clone())];
                assert!(
                    has_non_utf8_tier2_env(&raw, &meta),
                    "expected has_non_utf8_tier2_env true for {key}"
                );
                assert!(
                    !has_non_utf8_critical_env(&raw, &meta),
                    "expected has_non_utf8_critical_env false for {key}"
                );
            }
            assert!(!has_non_utf8_tier2_env(
                &[(OsString::from("CMAKE_BUILD_PARALLEL_LEVEL"), non_utf8)],
                &meta,
            ));
        }
    }

    #[test]
    fn compute_concrete_key_bit_identical_to_tier1_when_deps_empty_and_sensitive_to_all_6_dep_kinds()
    {
        use crate::proto::{
            BuildScriptDepRootPath, BuildScriptDirListing, BuildScriptExternalDep,
            BuildScriptFileExists, BuildScriptPathExecutable, BuildScriptPathMissing,
            BuildScriptPathSpec, BuildScriptSymlinkTarget, build_script_external_dep::Kind,
            build_script_path_spec::Kind as PathSpecKind,
        };

        let tmp = TempDir::new().unwrap();
        let data_dir = tmp.path().join("data");
        let self_exe = tmp.path().join("shardc");
        let cc_wrap_cc = data_dir.join("client").join("bin").join("cc-wrap").join("cc");
        let t1_key = "ab".repeat(32);

        let mut env = HashMap::new();
        env.insert("CUSTOM_WATCH".to_string(), "val".to_string());
        env.insert("RUSTC_WRAPPER".to_string(), self_exe.to_string_lossy().into_owned());
        env.insert("CC".to_string(), cc_wrap_cc.to_string_lossy().into_owned());
        let watched = vec![
            "CUSTOM_WATCH".to_string(),
            "RUSTC_WRAPPER".to_string(),
            "CC".to_string(),
        ];

        assert_eq!(
            compute_concrete_key(&t1_key, &[], &watched, &env, &self_exe, &data_dir),
            compute_tier1_concrete_key(&t1_key, &watched, &env, &self_exe, &data_dir)
        );
        // cc-wrap/cc in watched CC normalizes identically to unset CC.
        let mut env_unset_cc = env.clone();
        env_unset_cc.remove("CC");
        assert_eq!(
            compute_concrete_key(&t1_key, &[], &watched, &env, &self_exe, &data_dir),
            compute_concrete_key(&t1_key, &[], &watched, &env_unset_cc, &self_exe, &data_dir)
        );

        let abs_spec = |p: &str| BuildScriptPathSpec {
            kind: Some(PathSpecKind::AbsolutePath(p.to_string())),
        };
        let dep_spec = |env_key: &str, rel_path: &str| BuildScriptPathSpec {
            kind: Some(PathSpecKind::DepRoot(BuildScriptDepRootPath {
                env_key: env_key.to_string(),
                rel_path: rel_path.to_string(),
            })),
        };

        let dep_file = BuildScriptExternalDep {
            kind: Some(Kind::FileExists(BuildScriptFileExists {
                path_spec: Some(abs_spec("/usr/include/foo.h")),
                blake3_digest: vec![0x11; 32],
            })),
        };
        let dep_dir = BuildScriptExternalDep {
            kind: Some(Kind::DirExists(dep_spec("DEP_FOO_INCLUDE", ""))),
        };
        let dep_missing = BuildScriptExternalDep {
            kind: Some(Kind::PathMissing(BuildScriptPathMissing {
                path_spec: Some(abs_spec("/usr/include/missing.h")),
                follow_symlinks: true,
            })),
        };
        let dep_symlink = BuildScriptExternalDep {
            kind: Some(Kind::SymlinkTarget(BuildScriptSymlinkTarget {
                path_spec: Some(abs_spec("/usr/lib/libfoo.so")),
                target: "libfoo.so.1".to_string(),
            })),
        };
        let dep_exec = BuildScriptExternalDep {
            kind: Some(Kind::PathExecutable(BuildScriptPathExecutable {
                name: "pkg-config".to_string(),
                resolved_path: Some("/usr/bin/pkg-config".to_string()),
                blake3_digest: Some(vec![0x22; 32]),
            })),
        };
        let dep_listing = BuildScriptExternalDep {
            kind: Some(Kind::DirListing(BuildScriptDirListing {
                path_spec: Some(abs_spec("/usr/share/wayland-protocols")),
                sorted_names_blake3: vec![0x33; 32],
            })),
        };

        let all_six = vec![
            dep_file.clone(),
            dep_dir.clone(),
            dep_missing.clone(),
            dep_symlink.clone(),
            dep_exec.clone(),
            dep_listing.clone(),
        ];
        // Order-independence and deduplication via canonical_sort_external_deps.
        let mut shuffled_with_dups = vec![
            dep_listing.clone(),
            dep_exec.clone(),
            dep_symlink.clone(),
            dep_file.clone(),
            dep_missing.clone(),
            dep_dir.clone(),
            dep_file.clone(),
        ];
        assert_eq!(
            compute_concrete_key(&t1_key, &all_six, &watched, &env, &self_exe, &data_dir),
            compute_concrete_key(
                &t1_key,
                &shuffled_with_dups,
                &watched,
                &env,
                &self_exe,
                &data_dir
            )
        );
        let mut canonical_a = all_six.clone();
        canonical_sort_external_deps(&mut canonical_a);
        canonical_sort_external_deps(&mut shuffled_with_dups);
        assert_eq!(canonical_a, shuffled_with_dups);
        assert_eq!(canonical_a.len(), 6);

        // Every single variant produces a distinct key when passed alone, and empty differs too.
        let mut keys = HashSet::new();
        keys.insert(compute_concrete_key(
            &t1_key,
            &[],
            &watched,
            &env,
            &self_exe,
            &data_dir,
        ));
        for dep in &all_six {
            keys.insert(compute_concrete_key(
                &t1_key,
                std::slice::from_ref(dep),
                &watched,
                &env,
                &self_exe,
                &data_dir,
            ));
        }
        assert_eq!(keys.len(), 7);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn external_deps_finalize_and_verify_all_6_kinds_and_dep_root_empty_rel_path() {
        use crate::client::build_script_observer::{
            MAX_EXTERNAL_DIR_LISTINGS, MAX_EXTERNAL_DIR_LISTING_ENTRIES, ObservedPathSpec,
            RawExternalObs,
        };
        use crate::client::daemon::{BuildScriptHitSource, BuildScriptTelemetryEvent};
        use crate::proto::{
            BuildScriptDepRootPath, BuildScriptExternalDep, BuildScriptPathMissing,
            BuildScriptPathSpec, build_script_external_dep::Kind,
            build_script_path_spec::Kind as PathSpecKind,
        };
        use std::sync::Mutex;

        struct HashCountingBackend {
            calls: Mutex<Vec<Vec<PathBuf>>>,
        }

        impl HashCountingBackend {
            fn new() -> Self {
                Self {
                    calls: Mutex::new(Vec::new()),
                }
            }
            fn take_calls(&self) -> Vec<Vec<PathBuf>> {
                std::mem::take(&mut *self.calls.lock().unwrap())
            }
        }

        #[async_trait::async_trait]
        impl BuildScriptCacheBackend for HashCountingBackend {
            async fn lookup_manifest(
                &self,
                _tier1_manifest_key: Option<&str>,
                _tier2_manifest_key: Option<&str>,
            ) -> anyhow::Result<ManifestLookupResult> {
                unreachable!()
            }
            async fn fetch_result(
                &self,
                _cache_epoch: &str,
                _concrete_key: &str,
            ) -> anyhow::Result<
                Option<(
                    crate::proto::BuildScriptResult,
                    Vec<u8>,
                    BuildScriptHitSource,
                )>,
            > {
                unreachable!()
            }
            async fn publish(
                &self,
                _cache_epoch: &str,
                _manifest_key: &str,
                _variant_zstd: Vec<u8>,
                _concrete_key: &str,
                _result: crate::proto::BuildScriptResult,
                _zstd_tree_bytes: Vec<u8>,
            ) -> anyhow::Result<(bool, bool)> {
                unreachable!()
            }
            async fn record_event(&self, _event: BuildScriptTelemetryEvent) {}
            async fn hash_files(&self, paths: &[PathBuf]) -> anyhow::Result<Vec<Option<String>>> {
                self.calls.lock().unwrap().push(paths.to_vec());
                Ok(paths
                    .iter()
                    .map(|p| {
                        fs::read(p)
                            .ok()
                            .map(|b| blake3::hash(&b).to_hex().to_string())
                    })
                    .collect())
            }
            async fn get_host_glibc(&self) -> anyhow::Result<Option<(u32, u32)>> {
                Ok(None)
            }
        }

        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        let ext_dir = root.join("ext");
        let list_dir = root.join("list_dir");
        let path_dir1 = root.join("bin1");
        let path_dir2 = root.join("bin2");
        fs::create_dir_all(&ext_dir).unwrap();
        fs::create_dir_all(&list_dir).unwrap();
        fs::create_dir_all(&path_dir1).unwrap();
        fs::create_dir_all(&path_dir2).unwrap();

        let ext_header = ext_dir.join("foo.h");
        fs::write(&ext_header, b"#define FOO 1\n").unwrap();
        fs::write(list_dir.join("a.xml"), b"<a/>").unwrap();
        fs::write(list_dir.join("b.xml"), b"<b/>").unwrap();

        let sym_rel = ext_dir.join("sym_rel");
        let sym_abs = ext_dir.join("sym_abs");
        let sym_dangling = ext_dir.join("sym_dangling");
        std::os::unix::fs::symlink("foo.h", &sym_rel).unwrap();
        std::os::unix::fs::symlink(&ext_header, &sym_abs).unwrap();
        std::os::unix::fs::symlink(ext_dir.join("does_not_exist"), &sym_dangling).unwrap();

        let tool_bin = path_dir2.join("my-tool");
        fs::write(&tool_bin, b"#!/bin/sh\necho ok\n").unwrap();
        fs::set_permissions(&tool_bin, fs::Permissions::from_mode(0o755)).unwrap();

        // DEP_* roots across Cargo build/ and registry/src/
        let dep_build_v1 = root.join("target/debug/build/libfoo-0123456789abcdef/out/include");
        fs::create_dir_all(&dep_build_v1).unwrap();
        let dep_header_v1 = dep_build_v1.join("bar.h");
        fs::write(&dep_header_v1, b"#define BAR 1\n").unwrap();

        // DEP_* root itself as a symlink (rel_path == "")
        let dep_sym_root_v1 = root.join("target/debug/build/libsym-0123456789abcdef/out/sym_root");
        fs::create_dir_all(dep_sym_root_v1.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&dep_build_v1, &dep_sym_root_v1).unwrap();

        let missing_path = ext_dir.join("missing.h");

        let mut raw_obs = BTreeSet::new();
        raw_obs.insert(RawExternalObs::FileExists {
            spec: ObservedPathSpec::Absolute(ext_header.clone()),
            local_path: ext_header.clone(),
        });
        raw_obs.insert(RawExternalObs::FileExists {
            spec: ObservedPathSpec::DepRoot {
                env_key: "DEP_FOO_INCLUDE".to_string(),
                rel_path: "bar.h".to_string(),
            },
            local_path: dep_header_v1.clone(),
        });
        raw_obs.insert(RawExternalObs::DirExists {
            spec: ObservedPathSpec::DepRoot {
                env_key: "DEP_FOO_INCLUDE".to_string(),
                rel_path: String::new(),
            },
        });
        raw_obs.insert(RawExternalObs::SymlinkTarget {
            spec: ObservedPathSpec::DepRoot {
                env_key: "DEP_SYM_ROOT".to_string(),
                rel_path: String::new(),
            },
            target: dep_build_v1.clone(),
        });
        raw_obs.insert(RawExternalObs::PathMissing {
            spec: ObservedPathSpec::Absolute(missing_path.clone()),
            follow_symlinks: false,
        });
        raw_obs.insert(RawExternalObs::PathMissing {
            spec: ObservedPathSpec::Absolute(sym_dangling.clone()),
            follow_symlinks: true,
        });
        raw_obs.insert(RawExternalObs::SymlinkTarget {
            spec: ObservedPathSpec::Absolute(sym_rel.clone()),
            target: PathBuf::from("foo.h"),
        });
        raw_obs.insert(RawExternalObs::SymlinkTarget {
            spec: ObservedPathSpec::Absolute(sym_abs.clone()),
            target: ext_header.clone(),
        });
        raw_obs.insert(RawExternalObs::PathExecutable {
            name: "my-tool".to_string(),
            resolved_path: Some(tool_bin.clone()),
        });
        raw_obs.insert(RawExternalObs::PathExecutable {
            name: "absent-tool".to_string(),
            resolved_path: None,
        });
        raw_obs.insert(RawExternalObs::DirListing {
            spec: ObservedPathSpec::Absolute(list_dir.clone()),
            local_path: list_dir.clone(),
        });

        let backend = HashCountingBackend::new();
        let finalized = finalize_observed_external_deps(&raw_obs, &backend)
            .await
            .unwrap()
            .expect("all observations should finalize");
        // ONE batched hash_files call for the 3 unique existing files.
        let calls = backend.take_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].len(), 3);

        let mut env = HashMap::new();
        env.insert(
            "DEP_FOO_INCLUDE".to_string(),
            dep_build_v1.to_string_lossy().into_owned(),
        );
        // Trailing slash on DEP_* with rel_path == "" must still normalize for read_link & memo.
        env.insert(
            "DEP_SYM_ROOT".to_string(),
            format!("{}/", dep_sym_root_v1.display()),
        );
        let outer_path = vec![path_dir1.clone(), path_dir2.clone()];
        let mut memo = HashMap::new();

        assert!(
            verify_observed_external_deps(&finalized, &env, &outer_path, &backend, &mut memo)
                .await
                .unwrap()
        );
        assert_eq!(backend.take_calls().len(), 1);

        // Second verify with populated hash_memo performs 0 hash_files RPCs!
        assert!(
            verify_observed_external_deps(&finalized, &env, &outer_path, &backend, &mut memo)
                .await
                .unwrap()
        );
        assert_eq!(backend.take_calls().len(), 0);

        // Relocate DEP_FOO_INCLUDE to both a new build/ hash and a registry/src/ tree!
        let dep_build_v2 = root.join("target/debug/build/libfoo-fedcba9876543210/out/include");
        fs::create_dir_all(&dep_build_v2).unwrap();
        fs::write(dep_build_v2.join("bar.h"), b"#define BAR 1\n").unwrap();
        let mut env_relocated = env.clone();
        env_relocated.insert(
            "DEP_FOO_INCLUDE".to_string(),
            dep_build_v2.to_string_lossy().into_owned(),
        );
        assert!(
            verify_observed_external_deps(
                &finalized,
                &env_relocated,
                &outer_path,
                &backend,
                &mut memo
            )
            .await
            .unwrap()
        );

        let dep_reg = root.join("cargo_home/registry/src/index.crates.io-1234/libfoo-1.2.3/include");
        fs::create_dir_all(&dep_reg).unwrap();
        fs::write(dep_reg.join("bar.h"), b"#define BAR 1\n").unwrap();
        env_relocated.insert(
            "DEP_FOO_INCLUDE".to_string(),
            dep_reg.to_string_lossy().into_owned(),
        );
        assert!(
            verify_observed_external_deps(
                &finalized,
                &env_relocated,
                &outer_path,
                &backend,
                &mut memo
            )
            .await
            .unwrap()
        );

        // PathMissing follow_symlinks = false on dangling symlink must NOT match!
        let dangling_nofollow = vec![BuildScriptExternalDep {
            kind: Some(Kind::PathMissing(BuildScriptPathMissing {
                path_spec: Some(BuildScriptPathSpec {
                    kind: Some(PathSpecKind::AbsolutePath(
                        sym_dangling.to_string_lossy().into_owned(),
                    )),
                }),
                follow_symlinks: false,
            })),
        }];
        assert!(
            !verify_observed_external_deps(
                &dangling_nofollow,
                &env,
                &outer_path,
                &backend,
                &mut memo
            )
            .await
            .unwrap()
        );

        // FileExists content change causes miss.
        fs::write(&ext_header, b"#define FOO 2\n").unwrap();
        memo.clear();
        assert!(
            !verify_observed_external_deps(&finalized, &env, &outer_path, &backend, &mut memo)
                .await
                .unwrap()
        );
        fs::write(&ext_header, b"#define FOO 1\n").unwrap();
        memo.clear();
        assert!(
            verify_observed_external_deps(&finalized, &env, &outer_path, &backend, &mut memo)
                .await
                .unwrap()
        );

        // DirExists fails when directory is missing.
        let temp_dir_obs = root.join("temp_dir_obs");
        fs::create_dir_all(&temp_dir_obs).unwrap();
        let dir_only_dep = vec![BuildScriptExternalDep {
            kind: Some(Kind::DirExists(BuildScriptPathSpec {
                kind: Some(PathSpecKind::AbsolutePath(
                    temp_dir_obs.to_string_lossy().into_owned(),
                )),
            })),
        }];
        assert!(
            verify_observed_external_deps(&dir_only_dep, &env, &outer_path, &backend, &mut memo)
                .await
                .unwrap()
        );
        fs::remove_dir(&temp_dir_obs).unwrap();
        assert!(
            !verify_observed_external_deps(&dir_only_dep, &env, &outer_path, &backend, &mut memo)
                .await
                .unwrap()
        );

        // PathMissing misses when missing path is created.
        fs::write(&missing_path, b"created").unwrap();
        assert!(
            !verify_observed_external_deps(&finalized, &env, &outer_path, &backend, &mut memo)
                .await
                .unwrap()
        );
        fs::remove_file(&missing_path).unwrap();

        // SymlinkTarget retargeting causes miss.
        fs::remove_file(&sym_rel).unwrap();
        std::os::unix::fs::symlink("other.h", &sym_rel).unwrap();
        assert!(
            !verify_observed_external_deps(&finalized, &env, &outer_path, &backend, &mut memo)
                .await
                .unwrap()
        );
        fs::remove_file(&sym_rel).unwrap();
        std::os::unix::fs::symlink("foo.h", &sym_rel).unwrap();

        // DirListing file added causes miss; missing dir causes miss.
        fs::write(list_dir.join("c.xml"), b"<c/>").unwrap();
        assert!(
            !verify_observed_external_deps(&finalized, &env, &outer_path, &backend, &mut memo)
                .await
                .unwrap()
        );
        fs::remove_file(list_dir.join("c.xml")).unwrap();
        assert!(
            verify_observed_external_deps(&finalized, &env, &outer_path, &backend, &mut memo)
                .await
                .unwrap()
        );

        // PathExecutable shadowing by earlier $PATH dir, appearing negative tool, empty/relative $PATH.
        let shadow_tool = path_dir1.join("my-tool");
        fs::write(&shadow_tool, b"#!/bin/sh\necho shadow\n").unwrap();
        fs::set_permissions(&shadow_tool, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            !verify_observed_external_deps(&finalized, &env, &outer_path, &backend, &mut memo)
                .await
                .unwrap()
        );
        fs::remove_file(&shadow_tool).unwrap();

        let appeared_tool = path_dir1.join("absent-tool");
        fs::write(&appeared_tool, b"#!/bin/sh\n").unwrap();
        fs::set_permissions(&appeared_tool, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            !verify_observed_external_deps(&finalized, &env, &outer_path, &backend, &mut memo)
                .await
                .unwrap()
        );
        fs::remove_file(&appeared_tool).unwrap();

        assert!(
            !verify_observed_external_deps(&finalized, &env, &[], &backend, &mut memo)
                .await
                .unwrap()
        );
        assert!(
            !verify_observed_external_deps(
                &finalized,
                &env,
                &[PathBuf::from("relative_bin"), path_dir2.clone()],
                &backend,
                &mut memo,
            )
            .await
            .unwrap()
        );
        assert!(
            !verify_observed_external_deps(
                &finalized,
                &env,
                &[path_dir1.clone(), path_dir2.clone(), PathBuf::new()],
                &backend,
                &mut memo,
            )
            .await
            .unwrap()
        );

        // Memoization of None for missing file in FileExists.
        let vanished = ext_dir.join("vanished.h");
        let missing_file_dep = vec![BuildScriptExternalDep {
            kind: Some(Kind::FileExists(crate::proto::BuildScriptFileExists {
                path_spec: Some(BuildScriptPathSpec {
                    kind: Some(PathSpecKind::AbsolutePath(
                        vanished.to_string_lossy().into_owned(),
                    )),
                }),
                blake3_digest: vec![0xaa; 32],
            })),
        }];
        backend.take_calls();
        assert!(
            !verify_observed_external_deps(&missing_file_dep, &env, &outer_path, &backend, &mut memo)
                .await
                .unwrap()
        );
        assert_eq!(backend.take_calls().len(), 1);
        assert!(
            !verify_observed_external_deps(&missing_file_dep, &env, &outer_path, &backend, &mut memo)
                .await
                .unwrap()
        );
        assert_eq!(backend.take_calls().len(), 0);

        // Finalize fail-closed when observed file vanished before post-exit hashing.
        let mut vanished_obs = BTreeSet::new();
        vanished_obs.insert(RawExternalObs::FileExists {
            spec: ObservedPathSpec::Absolute(vanished.clone()),
            local_path: vanished,
        });
        assert!(
            finalize_observed_external_deps(&vanished_obs, &backend)
                .await
                .unwrap()
                .is_none()
        );

        // DirListing > 4_096 entries fails closed in both compute_dir_listing_digest and finalize.
        let big_dir = root.join("big_dir");
        fs::create_dir_all(&big_dir).unwrap();
        for i in 0..=MAX_EXTERNAL_DIR_LISTING_ENTRIES {
            fs::write(big_dir.join(format!("f_{i:04}")), b"").unwrap();
        }
        assert!(compute_dir_listing_digest(&big_dir).unwrap().is_none());
        let mut big_dir_obs = BTreeSet::new();
        big_dir_obs.insert(RawExternalObs::DirListing {
            spec: ObservedPathSpec::Absolute(big_dir.clone()),
            local_path: big_dir,
        });
        assert!(
            finalize_observed_external_deps(&big_dir_obs, &backend)
                .await
                .unwrap()
                .is_none()
        );
        // Missing dir returns Ok(None) in compute_dir_listing_digest and Ok(false) in verify.
        let missing_dir = root.join("no_such_dir");
        assert!(compute_dir_listing_digest(&missing_dir).unwrap().is_none());
        let missing_dir_listing = vec![BuildScriptExternalDep {
            kind: Some(Kind::DirListing(crate::proto::BuildScriptDirListing {
                path_spec: Some(BuildScriptPathSpec {
                    kind: Some(PathSpecKind::AbsolutePath(
                        missing_dir.to_string_lossy().into_owned(),
                    )),
                }),
                sorted_names_blake3: vec![0x11; 32],
            })),
        }];
        assert!(
            !verify_observed_external_deps(
                &missing_dir_listing,
                &env,
                &outer_path,
                &backend,
                &mut memo
            )
            .await
            .unwrap()
        );

        // > 128 DirListing cap fails closed in finalize and verify.
        let mut over_cap_obs = BTreeSet::new();
        let mut over_cap_proto = Vec::new();
        for i in 0..=MAX_EXTERNAL_DIR_LISTINGS {
            let sub = root.join(format!("cap_dir_{i}"));
            fs::create_dir_all(&sub).unwrap();
            over_cap_obs.insert(RawExternalObs::DirListing {
                spec: ObservedPathSpec::Absolute(sub.clone()),
                local_path: sub.clone(),
            });
            over_cap_proto.push(BuildScriptExternalDep {
                kind: Some(Kind::DirListing(crate::proto::BuildScriptDirListing {
                    path_spec: Some(BuildScriptPathSpec {
                        kind: Some(PathSpecKind::AbsolutePath(
                            sub.to_string_lossy().into_owned(),
                        )),
                    }),
                    sorted_names_blake3: vec![0x22; 32],
                })),
            });
        }
        assert!(
            finalize_observed_external_deps(&over_cap_obs, &backend)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            !verify_observed_external_deps(&over_cap_proto, &env, &outer_path, &backend, &mut memo)
                .await
                .unwrap()
        );

        // Untrusted proto injection: DepRoot { rel_path: "/etc/passwd" } or "../secret" -> Ok(false).
        for bad_rel in ["/etc/passwd", "../secret"] {
            let injected = vec![BuildScriptExternalDep {
                kind: Some(Kind::DirExists(BuildScriptPathSpec {
                    kind: Some(PathSpecKind::DepRoot(BuildScriptDepRootPath {
                        env_key: "DEP_FOO_INCLUDE".to_string(),
                        rel_path: bad_rel.to_string(),
                    })),
                })),
            }];
            assert!(
                !verify_observed_external_deps(&injected, &env, &outer_path, &backend, &mut memo)
                    .await
                    .unwrap(),
                "expected untrusted rel_path {bad_rel:?} to be rejected"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn rerun_if_changed_tier2_accepts_tracked_external_and_symlinked_dep_root_and_rejects_untracked_or_git()
    {
        use crate::proto::{
            BuildScriptDepRootPath, BuildScriptExternalDep, BuildScriptFileExists,
            BuildScriptPathExecutable, BuildScriptPathMissing, BuildScriptPathSpec,
            build_script_external_dep::Kind, build_script_path_spec::Kind as PathSpecKind,
        };

        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        let manifest_dir = root.join("crate");
        let out_dir = root.join("out");
        fs::create_dir_all(&manifest_dir).unwrap();
        fs::create_dir_all(&out_dir).unwrap();
        fs::write(manifest_dir.join("build.rs"), "fn main() {}\n").unwrap();

        let real_ext = root.join("real_ext");
        let sym_ext = root.join("sym_ext");
        fs::create_dir_all(&real_ext).unwrap();
        std::os::unix::fs::symlink(&real_ext, &sym_ext).unwrap();
        let ext_header_real = real_ext.join("header.h");
        let ext_header_sym = sym_ext.join("header.h");
        let untracked_header = real_ext.join("untracked.h");
        fs::write(&ext_header_real, b"// h").unwrap();
        fs::write(&untracked_header, b"// u").unwrap();

        let tool_path = root.join("usr_bin/pkg-config");
        fs::create_dir_all(tool_path.parent().unwrap()).unwrap();
        fs::write(&tool_path, b"#!/bin/sh\n").unwrap();

        // Symlinked DEP_* root: sym_dep/.../build/foo-01234567/include -> real_dep/...
        let real_dep_inc = root.join("real_dep/build/foo-01234567/include");
        let sym_dep_parent = root.join("sym_dep/build/foo-01234567");
        let sym_dep_inc = sym_dep_parent.join("include");
        fs::create_dir_all(&real_dep_inc).unwrap();
        fs::create_dir_all(&sym_dep_parent).unwrap();
        std::os::unix::fs::symlink(&real_dep_inc, &sym_dep_inc).unwrap();
        fs::write(real_dep_inc.join("a.h"), b"// a").unwrap();

        // Symlink outside .git pointing to .git/HEAD
        let git_dir = root.join("repo/.git");
        fs::create_dir_all(&git_dir).unwrap();
        fs::write(git_dir.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
        let link_to_git = real_ext.join("sneaky_head");
        std::os::unix::fs::symlink(git_dir.join("HEAD"), &link_to_git).unwrap();

        let missing_sym_path = sym_ext.join("absent/sub.h");
        let missing_real_path = real_ext.join("absent/sub.h");

        let mut env = HashMap::new();
        env.insert(
            "DEP_FOO_INCLUDE".to_string(),
            format!("{}/", sym_dep_inc.display()),
        );

        let deps = vec![
            BuildScriptExternalDep {
                kind: Some(Kind::FileExists(BuildScriptFileExists {
                    path_spec: Some(BuildScriptPathSpec {
                        kind: Some(PathSpecKind::AbsolutePath(
                            ext_header_sym.to_string_lossy().into_owned(),
                        )),
                    }),
                    blake3_digest: vec![0x11; 32],
                })),
            },
            BuildScriptExternalDep {
                kind: Some(Kind::PathExecutable(BuildScriptPathExecutable {
                    name: "pkg-config".to_string(),
                    resolved_path: Some(tool_path.to_string_lossy().into_owned()),
                    blake3_digest: Some(vec![0x22; 32]),
                })),
            },
            BuildScriptExternalDep {
                kind: Some(Kind::FileExists(BuildScriptFileExists {
                    path_spec: Some(BuildScriptPathSpec {
                        kind: Some(PathSpecKind::DepRoot(BuildScriptDepRootPath {
                            env_key: "DEP_FOO_INCLUDE".to_string(),
                            rel_path: "a.h".to_string(),
                        })),
                    }),
                    blake3_digest: vec![0x33; 32],
                })),
            },
            BuildScriptExternalDep {
                kind: Some(Kind::DirExists(BuildScriptPathSpec {
                    kind: Some(PathSpecKind::DepRoot(BuildScriptDepRootPath {
                        env_key: "DEP_FOO_INCLUDE".to_string(),
                        rel_path: String::new(),
                    })),
                })),
            },
            BuildScriptExternalDep {
                kind: Some(Kind::PathMissing(BuildScriptPathMissing {
                    path_spec: Some(BuildScriptPathSpec {
                        kind: Some(PathSpecKind::AbsolutePath(
                            missing_sym_path.to_string_lossy().into_owned(),
                        )),
                    }),
                    follow_symlinks: true,
                })),
            },
            // Even if sneaky_head somehow appeared in deps, canonical .git check must reject it!
            BuildScriptExternalDep {
                kind: Some(Kind::FileExists(BuildScriptFileExists {
                    path_spec: Some(BuildScriptPathSpec {
                        kind: Some(PathSpecKind::AbsolutePath(
                            link_to_git.to_string_lossy().into_owned(),
                        )),
                    }),
                    blake3_digest: vec![0x44; 32],
                })),
            },
        ];

        let manifest_lex = lexical_normalize(&manifest_dir);
        let manifest_canon = canonicalize_clean(&manifest_dir).ok();
        let out_lex = lexical_normalize(&out_dir);
        let out_canon = canonicalize_clean(&out_dir).ok();

        let check = |raw: &str, ext: &[BuildScriptExternalDep]| {
            validate_rerun_if_changed_path(
                raw,
                &manifest_dir,
                &manifest_lex,
                manifest_canon.as_deref(),
                &out_lex,
                out_canon.as_deref(),
                ext,
                &env,
            )
        };

        // Manifest-internal path still passes when external deps are non-empty.
        assert!(check("build.rs", &deps));
        // Tracked external header accepted via BOTH lexical symlink path and canonical path.
        assert!(check(&ext_header_sym.to_string_lossy(), &deps));
        assert!(check(&ext_header_real.to_string_lossy(), &deps));
        // Rejected when observed_external_deps is empty (Tier 1).
        assert!(!check(&ext_header_sym.to_string_lossy(), &[]));
        // PathExecutable resolved_path accepted.
        assert!(check(&tool_path.to_string_lossy(), &deps));
        // Symlinked DEP_FOO_INCLUDE/a.h and DEP_FOO_INCLUDE root accepted via both lexical and canonical paths.
        assert!(check(&sym_dep_inc.join("a.h").to_string_lossy(), &deps));
        assert!(check(&real_dep_inc.join("a.h").to_string_lossy(), &deps));
        assert!(check(&sym_dep_inc.to_string_lossy(), &deps));
        assert!(check(&real_dep_inc.to_string_lossy(), &deps));
        // Tracked nonexistent external path accepted via both lexical and canonical paths.
        assert!(check(&missing_sym_path.to_string_lossy(), &deps));
        assert!(check(&missing_real_path.to_string_lossy(), &deps));
        // Untracked external path rejected.
        assert!(!check(&untracked_header.to_string_lossy(), &deps));
        // Symlink to .git/HEAD rejected.
        assert!(!check(&link_to_git.to_string_lossy(), &deps));
    }

    #[test]
    fn capture_build_script_result_rejects_unspecified_tier_and_covers_tier2_env() {
        let tmp = TempDir::new().unwrap();
        let out_dir = tmp.path().join("out");
        let manifest_dir = tmp.path().join("crate");
        let priv_dir = tmp.path().join("priv");
        fs::create_dir_all(&out_dir).unwrap();
        fs::create_dir_all(&manifest_dir).unwrap();
        fs::create_dir_all(&priv_dir).unwrap();
        fs::write(out_dir.join("gen.txt"), b"ok").unwrap();

        let meta = sample_stub_meta("demo_t2", &"77".repeat(32));
        let env = HashMap::new();

        assert!(matches!(
            capture_build_script_result(
                &out_dir,
                &manifest_dir,
                &priv_dir,
                None,
                b"",
                b"",
                &env,
                &meta,
                crate::proto::BuildScriptTier::Unspecified,
                &[],
                false,
            )
            .unwrap(),
            CaptureBuildScriptOutcome::Disqualified("invalid_tier")
        ));

        let stdout = b"cargo::rerun-if-env-changed=CC\ncargo::rerun-if-env-changed=LD_LIBRARY_PATH\ncargo::rerun-if-env-changed=CUSTOM_T2_VAR\n";
        let CaptureBuildScriptOutcome::Captured {
            result,
            watched_env_vars,
            ..
        } = capture_build_script_result(
            &out_dir,
            &manifest_dir,
            &priv_dir,
            None,
            stdout,
            b"",
            &env,
            &meta,
            crate::proto::BuildScriptTier::Tier2Observed,
            &[],
            false,
        )
        .unwrap()
        else {
            panic!("expected Tier2Observed capture to succeed");
        };
        assert_eq!(result.tier, crate::proto::BuildScriptTier::Tier2Observed as i32);
        assert_eq!(watched_env_vars, vec!["CUSTOM_T2_VAR".to_string()]);
    }

    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
    #[tokio::test]
    async fn trampoline_evaluates_tier1_before_tier2_and_memoizes_external_hashes_across_variants() {
        use crate::client::daemon::{BuildScriptHitSource, BuildScriptTelemetryEvent};
        use crate::proto::{
            BuildScriptExternalDep, BuildScriptFileExists, BuildScriptManifestVariant,
            BuildScriptPathSpec, BuildScriptTier,
            build_script_external_dep::Kind,
            build_script_path_spec::Kind as PathSpecKind,
        };
        use std::sync::Mutex;

        #[derive(Default)]
        struct DualLookupMockBackend {
            tier1_variants: Mutex<Vec<Vec<u8>>>,
            tier2_variants: Mutex<Vec<Vec<u8>>>,
            results: Mutex<HashMap<String, (crate::proto::BuildScriptResult, Vec<u8>)>>,
            hash_calls: Mutex<Vec<Vec<PathBuf>>>,
            events: Mutex<Vec<BuildScriptTelemetryEvent>>,
        }

        #[async_trait::async_trait]
        impl BuildScriptCacheBackend for DualLookupMockBackend {
            async fn lookup_manifest(
                &self,
                tier1_manifest_key: Option<&str>,
                tier2_manifest_key: Option<&str>,
            ) -> anyhow::Result<ManifestLookupResult> {
                assert!(tier1_manifest_key.is_some());
                assert!(tier2_manifest_key.is_some());
                Ok(ManifestLookupResult {
                    tier1_variants_zstd: self.tier1_variants.lock().unwrap().clone(),
                    tier2_variants_zstd: self.tier2_variants.lock().unwrap().clone(),
                    cache_epoch: "epoch-dual".to_string(),
                    inline_fast_path: None,
                })
            }
            async fn fetch_result(
                &self,
                _cache_epoch: &str,
                concrete_key: &str,
            ) -> anyhow::Result<
                Option<(
                    crate::proto::BuildScriptResult,
                    Vec<u8>,
                    BuildScriptHitSource,
                )>,
            > {
                Ok(self
                    .results
                    .lock()
                    .unwrap()
                    .get(concrete_key)
                    .cloned()
                    .map(|(res, blob)| (res, blob, BuildScriptHitSource::Local)))
            }
            async fn publish(
                &self,
                _cache_epoch: &str,
                _manifest_key: &str,
                _variant_zstd: Vec<u8>,
                _concrete_key: &str,
                _result: crate::proto::BuildScriptResult,
                _zstd_tree_bytes: Vec<u8>,
            ) -> anyhow::Result<(bool, bool)> {
                Ok((false, false))
            }
            async fn record_event(&self, event: BuildScriptTelemetryEvent) {
                self.events.lock().unwrap().push(event);
            }
            async fn hash_files(&self, paths: &[PathBuf]) -> anyhow::Result<Vec<Option<String>>> {
                self.hash_calls.lock().unwrap().push(paths.to_vec());
                Ok(paths
                    .iter()
                    .map(|p| {
                        fs::read(p)
                            .ok()
                            .map(|b| blake3::hash(&b).to_hex().to_string())
                    })
                    .collect())
            }
            async fn get_host_glibc(&self) -> anyhow::Result<Option<(u32, u32)>> {
                Ok(None)
            }
        }

        let tmp = TempDir::new().unwrap();
        let src_t1 = tmp.path().join("src_t1");
        let src_t2 = tmp.path().join("src_t2");
        let dst_t1 = tmp.path().join("dst_t1");
        let dst_t2 = tmp.path().join("dst_t2");
        let manifest_dir = tmp.path().join("crate");
        let priv_dir = tmp.path().join("priv");
        let ext_dir = tmp.path().join("ext");
        for d in [&src_t1, &src_t2, &dst_t1, &dst_t2, &manifest_dir, &priv_dir, &ext_dir] {
            fs::create_dir_all(d).unwrap();
        }
        fs::write(src_t1.join("out.txt"), b"from-tier1").unwrap();
        fs::write(src_t2.join("out.txt"), b"from-tier2").unwrap();
        let shared_ext = ext_dir.join("shared.h");
        fs::write(&shared_ext, b"#define SHARED 42\n").unwrap();
        let shared_digest = blake3::hash(b"#define SHARED 42\n").as_bytes().to_vec();

        let meta = sample_stub_meta("demo_dual", &"77".repeat(32));
        let env: HashMap<String, String> = HashMap::new();
        let self_exe = tmp.path().join("shardc");
        let data_dir = tmp.path().join("data");
        let client_bin_dir = data_dir.join("client").join("bin");
        let fp = HostToolchainFingerprint {
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            glibc: Some((2, 39)),
            cc_identity: None,
            cxx_identity: None,
            ar_fingerprint: None,
        };

        let CaptureBuildScriptOutcome::Captured {
            result: res_t1,
            zstd_tree_bytes: blob_t1,
            watched_env_vars: watched_t1,
        } = capture_build_script_result(
            &src_t1,
            &manifest_dir,
            &priv_dir,
            None,
            b"",
            b"",
            &env,
            &meta,
            BuildScriptTier::Tier1Portable,
            &[],
            false,
        )
        .unwrap()
        else {
            panic!("tier1 capture should succeed");
        };

        let dep_good = BuildScriptExternalDep {
            kind: Some(Kind::FileExists(BuildScriptFileExists {
                path_spec: Some(BuildScriptPathSpec {
                    kind: Some(PathSpecKind::AbsolutePath(
                        shared_ext.to_string_lossy().into_owned(),
                    )),
                }),
                blake3_digest: shared_digest,
            })),
        };
        let dep_stale = BuildScriptExternalDep {
            kind: Some(Kind::FileExists(BuildScriptFileExists {
                path_spec: Some(BuildScriptPathSpec {
                    kind: Some(PathSpecKind::AbsolutePath(
                        shared_ext.to_string_lossy().into_owned(),
                    )),
                }),
                blake3_digest: vec![0x99; 32],
            })),
        };
        let CaptureBuildScriptOutcome::Captured {
            result: res_t2,
            zstd_tree_bytes: blob_t2,
            watched_env_vars: watched_t2,
        } = capture_build_script_result(
            &src_t2,
            &manifest_dir,
            &priv_dir,
            None,
            b"",
            b"",
            &env,
            &meta,
            BuildScriptTier::Tier2Observed,
            std::slice::from_ref(&dep_good),
            false,
        )
        .unwrap()
        else {
            panic!("tier2 capture should succeed");
        };

        let t1_key = compute_tier1_manifest_key(&meta, &env, &[]).unwrap();
        let t2_key =
            compute_tier2_manifest_key(&meta, &env, &[], &fp, &client_bin_dir, &self_exe).unwrap();
        let t1_ck = compute_concrete_key(&t1_key, &[], &watched_t1, &env, &self_exe, &data_dir);
        let t2_ck = compute_concrete_key(
            &t2_key,
            std::slice::from_ref(&dep_good),
            &watched_t2,
            &env,
            &self_exe,
            &data_dir,
        );

        let v_t1 = encode_manifest_variant_zstd(&BuildScriptManifestVariant {
            tier: BuildScriptTier::Tier1Portable as i32,
            watched_env_vars: watched_t1,
            observed_external_deps: Vec::new(),
            concrete_key: t1_ck.clone(),
        })
        .unwrap();
        let v_t2_stale = encode_manifest_variant_zstd(&BuildScriptManifestVariant {
            tier: BuildScriptTier::Tier2Observed as i32,
            watched_env_vars: Vec::new(),
            observed_external_deps: vec![dep_stale],
            concrete_key: String::new(),
        })
        .unwrap();
        let v_t2_good = encode_manifest_variant_zstd(&BuildScriptManifestVariant {
            tier: BuildScriptTier::Tier2Observed as i32,
            watched_env_vars: watched_t2,
            observed_external_deps: vec![dep_good],
            concrete_key: String::new(),
        })
        .unwrap();

        let backend = DualLookupMockBackend::default();
        backend
            .results
            .lock()
            .unwrap()
            .insert(t1_ck, (res_t1, blob_t1));
        backend
            .results
            .lock()
            .unwrap()
            .insert(t2_ck, (res_t2, blob_t2));
        *backend.tier1_variants.lock().unwrap() = vec![v_t1];
        *backend.tier2_variants.lock().unwrap() = vec![v_t2_stale, v_t2_good];

        let obs_cfg = crate::client::build_script_observer::ObserverConfig {
            manifest_dir: manifest_dir.clone(),
            out_dir: dst_t1.clone(),
            private_tmp_parent: priv_dir.clone(),
            real_binary_path: PathBuf::from("/bin/false"),
            rustc_sysroot: None,
            cargo_host_target_lib_dirs: Vec::new(),
            relocatable_dep_roots: Vec::new(),
            shardc_readonly_paths: Vec::new(),
            shardc_rw_dirs: Vec::new(),
            shardc_staging_dir: None,
            daemon_socket_path: None,
            daemon_socket_parent_dir: None,
            outer_path_entries: Vec::new(),
            allow_tier2: false,
            allow_failed_git_probe: false,
            private_jobserver_tokens: None,
        };

        // 1. Tier 1 hits before Tier 2 is even checked (zero hash_files calls).
        let code1 = run_build_script_trampoline_with_backend(
            &backend,
            &meta,
            Path::new("/bin/false"),
            Path::new("/bin/false"),
            &[],
            &manifest_dir,
            &dst_t1,
            &manifest_dir,
            &env,
            &[],
            &self_exe,
            &data_dir,
            &[],
            obs_cfg.clone(),
            Some(&fp),
            &client_bin_dir,
        )
        .await
        .unwrap();
        assert_eq!(code1, 0);
        assert_eq!(fs::read(dst_t1.join("out.txt")).unwrap(), b"from-tier1");
        assert!(backend.hash_calls.lock().unwrap().is_empty());

        // 2. Remove Tier 1 variants -> Tier 2 evaluates stale variant then good variant,
        //    calling hash_files ONLY ONCE for shared_ext across both variants!
        backend.tier1_variants.lock().unwrap().clear();
        let code2 = run_build_script_trampoline_with_backend(
            &backend,
            &meta,
            Path::new("/bin/false"),
            Path::new("/bin/false"),
            &[],
            &manifest_dir,
            &dst_t2,
            &manifest_dir,
            &env,
            &[],
            &self_exe,
            &data_dir,
            &[],
            obs_cfg,
            Some(&fp),
            &client_bin_dir,
        )
        .await
        .unwrap();
        assert_eq!(code2, 0);
        assert_eq!(fs::read(dst_t2.join("out.txt")).unwrap(), b"from-tier2");
        let hash_calls = backend.hash_calls.lock().unwrap();
        assert_eq!(hash_calls.as_slice(), &[vec![shared_ext]]);
    }

    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
    #[tokio::test]
    async fn trampoline_promotes_pure_run_to_tier2_when_user_ld_library_path_disables_tier1() {
        use crate::client::daemon::{BuildScriptHitSource, BuildScriptTelemetryEvent};
        use crate::proto::BuildScriptTier;
        use std::sync::Mutex;

        #[derive(Default)]
        struct PromoteMockBackend {
            manifests: Mutex<HashMap<String, Vec<Vec<u8>>>>,
            results: Mutex<HashMap<String, crate::proto::BuildScriptResult>>,
            cas: Mutex<HashMap<String, Vec<u8>>>,
            lookup_args: Mutex<Vec<(Option<String>, Option<String>)>>,
            publish_keys: Mutex<Vec<String>>,
            events: Mutex<Vec<BuildScriptTelemetryEvent>>,
        }

        #[async_trait::async_trait]
        impl BuildScriptCacheBackend for PromoteMockBackend {
            async fn lookup_manifest(
                &self,
                tier1_manifest_key: Option<&str>,
                tier2_manifest_key: Option<&str>,
            ) -> anyhow::Result<ManifestLookupResult> {
                self.lookup_args.lock().unwrap().push((
                    tier1_manifest_key.map(str::to_string),
                    tier2_manifest_key.map(str::to_string),
                ));
                let manifests = self.manifests.lock().unwrap();
                Ok(ManifestLookupResult {
                    tier1_variants_zstd: tier1_manifest_key
                        .and_then(|k| manifests.get(k).cloned())
                        .unwrap_or_default(),
                    tier2_variants_zstd: tier2_manifest_key
                        .and_then(|k| manifests.get(k).cloned())
                        .unwrap_or_default(),
                    cache_epoch: String::new(),
                    inline_fast_path: None,
                })
            }
            async fn fetch_result(
                &self,
                _cache_epoch: &str,
                key: &str,
            ) -> anyhow::Result<
                Option<(
                    crate::proto::BuildScriptResult,
                    Vec<u8>,
                    BuildScriptHitSource,
                )>,
            > {
                let Some(res) = self.results.lock().unwrap().get(key).cloned() else {
                    return Ok(None);
                };
                let Some(blob) = self.cas.lock().unwrap().get(&res.out_dir_tree_digest).cloned()
                else {
                    return Ok(None);
                };
                Ok(Some((res, blob, BuildScriptHitSource::Local)))
            }
            async fn publish(
                &self,
                _cache_epoch: &str,
                manifest_key: &str,
                variant_zstd: Vec<u8>,
                concrete_key: &str,
                result: crate::proto::BuildScriptResult,
                zstd_tree_bytes: Vec<u8>,
            ) -> anyhow::Result<(bool, bool)> {
                self.publish_keys.lock().unwrap().push(manifest_key.to_string());
                self.cas
                    .lock()
                    .unwrap()
                    .insert(result.out_dir_tree_digest.clone(), zstd_tree_bytes);
                self.results
                    .lock()
                    .unwrap()
                    .insert(concrete_key.to_string(), result);
                self.manifests
                    .lock()
                    .unwrap()
                    .entry(manifest_key.to_string())
                    .or_default()
                    .push(variant_zstd);
                Ok((true, false))
            }
            async fn record_event(&self, event: BuildScriptTelemetryEvent) {
                self.events.lock().unwrap().push(event);
            }
            async fn hash_files(&self, paths: &[PathBuf]) -> anyhow::Result<Vec<Option<String>>> {
                Ok(paths
                    .iter()
                    .map(|p| {
                        fs::read(p)
                            .ok()
                            .map(|b| blake3::hash(&b).to_hex().to_string())
                    })
                    .collect())
            }
            async fn get_host_glibc(&self) -> anyhow::Result<Option<(u32, u32)>> {
                Ok(None)
            }
        }

        let tmp = TempDir::new().unwrap();
        let dst_1 = tmp.path().join("dst_1");
        let dst_2 = tmp.path().join("dst_2");
        let manifest_dir = tmp.path().join("crate");
        let priv_dir = tmp.path().join("priv");
        for d in [&dst_1, &dst_2, &manifest_dir, &priv_dir] {
            fs::create_dir_all(d).unwrap();
        }

        let bin_rs = tmp.path().join("pure_bin.rs");
        let bin_exe = tmp.path().join("pure_bin");
        fs::write(
            &bin_rs,
            "use std::{fs, path::PathBuf};\nfn main() {\n    let out = PathBuf::from(std::env::var_os(\"OUT_DIR\").unwrap());\n    fs::write(out.join(\"pure.txt\"), b\"promoted-to-tier2\").unwrap();\n    println!(\"cargo::rustc-cfg=promoted_t2\");\n}\n",
        )
        .unwrap();
        let rustc_out = std::process::Command::new("rustc")
            .arg(&bin_rs)
            .arg("-o")
            .arg(&bin_exe)
            .output()
            .unwrap();
        assert!(rustc_out.status.success());

        let meta = sample_stub_meta("demo_promote", &"77".repeat(32));
        // Use `manifest_dir` as user-supplied `LD_LIBRARY_PATH`: `compute_tier1_manifest_key`
        // treats it as non-Cargo `LD_LIBRARY_PATH` (`tier1_key == None`), while `ld.so` probes
        // inside `manifest_dir` remain internal so the observer classifies the run as
        // `ObservedTier::Tier1Portable` (empty `external_deps`), exercising Tier 2 promotion.
        let user_ld_lib = manifest_dir.to_string_lossy().into_owned();
        let mut env = HashMap::new();
        env.insert("LD_LIBRARY_PATH".to_string(), user_ld_lib.clone());
        let raw_env = vec![
            (
                OsString::from("LD_LIBRARY_PATH"),
                OsString::from(&user_ld_lib),
            ),
            (
                OsString::from("OUT_DIR"),
                OsString::from(dst_1.to_string_lossy().as_ref()),
            ),
        ];
        let self_exe = tmp.path().join("shardc");
        let data_dir = tmp.path().join("data");
        let client_bin_dir = data_dir.join("client").join("bin");
        let fp = HostToolchainFingerprint {
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            glibc: Some((2, 39)),
            cc_identity: None,
            cxx_identity: None,
            ar_fingerprint: None,
        };
        assert!(compute_tier1_manifest_key(&meta, &env, &[]).is_none());
        let expected_t2_key =
            compute_tier2_manifest_key(&meta, &env, &[], &fp, &client_bin_dir, &self_exe).unwrap();

        let backend = PromoteMockBackend::default();
        let obs_cfg_1 = crate::client::build_script_observer::ObserverConfig {
            manifest_dir: manifest_dir.clone(),
            out_dir: dst_1.clone(),
            private_tmp_parent: priv_dir.clone(),
            real_binary_path: bin_exe.clone(),
            rustc_sysroot: None,
            cargo_host_target_lib_dirs: Vec::new(),
            relocatable_dep_roots: Vec::new(),
            shardc_readonly_paths: Vec::new(),
            shardc_rw_dirs: Vec::new(),
            shardc_staging_dir: None,
            daemon_socket_path: None,
            daemon_socket_parent_dir: None,
            outer_path_entries: Vec::new(),
            allow_tier2: false,
            allow_failed_git_probe: false,
            private_jobserver_tokens: None,
        };

        let code1 = run_build_script_trampoline_with_backend(
            &backend,
            &meta,
            &bin_exe,
            &bin_exe,
            &[],
            &manifest_dir,
            &dst_1,
            &manifest_dir,
            &env,
            &raw_env,
            &self_exe,
            &data_dir,
            &[],
            obs_cfg_1,
            Some(&fp),
            &client_bin_dir,
        )
        .await
        .unwrap();
        assert_eq!(code1, 0);
        assert_eq!(fs::read(dst_1.join("pure.txt")).unwrap(), b"promoted-to-tier2");
        assert_eq!(
            backend.lookup_args.lock().unwrap().as_slice(),
            &[(None, Some(expected_t2_key.clone()))]
        );
        assert_eq!(
            backend.publish_keys.lock().unwrap().as_slice(),
            &[expected_t2_key.clone()]
        );
        let published_variant = decode_manifest_variant_zstd(
            &backend.manifests.lock().unwrap()[&expected_t2_key][0],
        )
        .unwrap();
        assert_eq!(published_variant.tier, BuildScriptTier::Tier2Observed as i32);
        assert!(published_variant.concrete_key.is_empty());
        assert!(published_variant.observed_external_deps.is_empty());
        assert_eq!(
            backend.results.lock().unwrap().values().next().unwrap().tier,
            BuildScriptTier::Tier2Observed as i32
        );
        assert_eq!(
            backend.events.lock().unwrap().as_slice(),
            &[
                BuildScriptTelemetryEvent::Miss,
                BuildScriptTelemetryEvent::Published,
            ]
        );

        // Second run with same user LD_LIBRARY_PATH hits Tier 2 without executing /bin/false!
        backend.events.lock().unwrap().clear();
        let obs_cfg_2 = crate::client::build_script_observer::ObserverConfig {
            manifest_dir: manifest_dir.clone(),
            out_dir: dst_2.clone(),
            private_tmp_parent: priv_dir,
            real_binary_path: PathBuf::from("/bin/false"),
            rustc_sysroot: None,
            cargo_host_target_lib_dirs: Vec::new(),
            relocatable_dep_roots: Vec::new(),
            shardc_readonly_paths: Vec::new(),
            shardc_rw_dirs: Vec::new(),
            shardc_staging_dir: None,
            daemon_socket_path: None,
            daemon_socket_parent_dir: None,
            outer_path_entries: Vec::new(),
            allow_tier2: false,
            allow_failed_git_probe: false,
            private_jobserver_tokens: None,
        };
        let code2 = run_build_script_trampoline_with_backend(
            &backend,
            &meta,
            Path::new("/bin/false"),
            Path::new("/bin/false"),
            &[],
            &manifest_dir,
            &dst_2,
            &manifest_dir,
            &env,
            &raw_env,
            &self_exe,
            &data_dir,
            &[],
            obs_cfg_2,
            Some(&fp),
            &client_bin_dir,
        )
        .await
        .unwrap();
        assert_eq!(code2, 0);
        assert_eq!(fs::read(dst_2.join("pure.txt")).unwrap(), b"promoted-to-tier2");
        assert_eq!(
            backend.events.lock().unwrap().as_slice(),
            &[BuildScriptTelemetryEvent::LocalHit]
        );
    }

    #[cfg(unix)]
    #[test]
    fn capture_tier2_allows_elf_and_ar_with_dwarf_paths_and_rejects_rodata_or_corrupt_archive_leaks() {
        let tmp = TempDir::new().unwrap();
        let manifest_dir = tmp.path().join("crate");
        let priv_dir = tmp.path().join("priv");
        let scratch_dir = tmp.path().join("scratch");
        let out_1 = tmp.path().join("out_1");
        let out_2 = tmp.path().join("out_2");
        let out_3 = tmp.path().join("out_3");
        let out_4 = tmp.path().join("out_4");
        let out_5 = tmp.path().join("out_5");
        for d in [
            &manifest_dir,
            &priv_dir,
            &scratch_dir,
            &out_1,
            &out_2,
            &out_3,
            &out_4,
            &out_5,
        ] {
            fs::create_dir_all(d).unwrap();
        }

        let meta = sample_stub_meta("demo_t2_native", &"77".repeat(32));
        let env = HashMap::new();

        // Sub-case 1: ELF .o and ar .a with DWARF .debug_* paths are rejected in Tier 1
        // and captured bit-identically without rewriting in Tier 2.
        let clean_c = manifest_dir.join("clean.c");
        fs::write(&clean_c, b"int clean_fn(void) { return 42; }\n").unwrap();
        let clean_o = out_1.join("clean.o");
        let libclean_a = out_1.join("libclean.a");
        let cc_clean = std::process::Command::new("cc")
            .args(["-g", "-c"])
            .arg(&clean_c)
            .arg("-o")
            .arg(&clean_o)
            .output()
            .unwrap();
        assert!(
            cc_clean.status.success(),
            "cc clean.c failed: {}",
            String::from_utf8_lossy(&cc_clean.stderr)
        );
        let ar_clean = std::process::Command::new("ar")
            .args(["rcs"])
            .arg(&libclean_a)
            .arg(&clean_o)
            .output()
            .unwrap();
        assert!(
            ar_clean.status.success(),
            "ar libclean.a failed: {}",
            String::from_utf8_lossy(&ar_clean.stderr)
        );

        let clean_o_bytes = fs::read(&clean_o).unwrap();
        let libclean_a_bytes = fs::read(&libclean_a).unwrap();
        let manifest_needle = manifest_dir.as_os_str().as_encoded_bytes();
        assert!(
            contains_subslice(&clean_o_bytes, manifest_needle),
            "expected DWARF .debug_* in clean.o to contain manifest_dir"
        );
        assert!(
            contains_subslice(&libclean_a_bytes, manifest_needle),
            "expected DWARF .debug_* in libclean.a to contain manifest_dir"
        );

        assert!(matches!(
            capture_build_script_result(
                &out_1,
                &manifest_dir,
                &priv_dir,
                None,
                b"",
                b"",
                &env,
                &meta,
                crate::proto::BuildScriptTier::Tier1Portable,
                &[],
                false,
            )
            .unwrap(),
            CaptureBuildScriptOutcome::Disqualified("native_artifact_in_tier1")
        ));

        let CaptureBuildScriptOutcome::Captured {
            result,
            zstd_tree_bytes,
            ..
        } = capture_build_script_result(
            &out_1,
            &manifest_dir,
            &priv_dir,
            None,
            b"",
            b"",
            &env,
            &meta,
            crate::proto::BuildScriptTier::Tier2Observed,
            &[],
            true,
        )
        .unwrap()
        else {
            panic!("expected Tier2Observed capture of clean.o + libclean.a to succeed");
        };
        assert!(
            !result
                .rewrite_rel_paths
                .iter()
                .any(|p| p == "clean.o" || p == "libclean.a"),
            "native binaries must never appear in rewrite_rel_paths: {:?}",
            result.rewrite_rel_paths
        );
        let uncompressed = zstd::stream::decode_all(zstd_tree_bytes.as_slice()).unwrap();
        let entries = decode_tree_bundle(&uncompressed, MAX_BUILD_SCRIPT_OUT_DIR_BYTES).unwrap();
        let mut recovered = HashMap::new();
        for entry in entries {
            if let TreeEntryKind::Regular { data, .. } = entry.kind {
                recovered.insert(entry.rel_path, data);
            }
        }
        assert_eq!(recovered.get("clean.o"), Some(&clean_o_bytes));
        assert_eq!(recovered.get("libclean.a"), Some(&libclean_a_bytes));

        // Sub-case 2: .rodata leak inside libleak.a (leak.o compiled outside out_2 so out_2 holds ONLY libleak.a).
        let leak_c = manifest_dir.join("leak.c");
        fs::write(
            &leak_c,
            format!(
                "const char *leak_path(void) {{ return \"{}/secret\"; }}\n",
                out_2.display()
            ),
        )
        .unwrap();
        let leak_o = scratch_dir.join("leak.o");
        let libleak_a = out_2.join("libleak.a");
        let cc_leak = std::process::Command::new("cc")
            .arg("-c")
            .arg(&leak_c)
            .arg("-o")
            .arg(&leak_o)
            .output()
            .unwrap();
        assert!(
            cc_leak.status.success(),
            "cc leak.c failed: {}",
            String::from_utf8_lossy(&cc_leak.stderr)
        );
        let ar_leak = std::process::Command::new("ar")
            .args(["rcs"])
            .arg(&libleak_a)
            .arg(&leak_o)
            .output()
            .unwrap();
        assert!(
            ar_leak.status.success(),
            "ar libleak.a failed: {}",
            String::from_utf8_lossy(&ar_leak.stderr)
        );
        assert!(matches!(
            capture_build_script_result(
                &out_2,
                &manifest_dir,
                &priv_dir,
                None,
                b"",
                b"",
                &env,
                &meta,
                crate::proto::BuildScriptTier::Tier2Observed,
                &[],
                true,
            )
            .unwrap(),
            CaptureBuildScriptOutcome::Disqualified("native_artifact_path_leak")
        ));

        // Sub-case 3: truncated/malformed archive falls back to raw scan and rejects leak.
        fs::write(
            out_3.join("libcorrupt.a"),
            format!("!<arch>\ntruncated-header-{}\n", manifest_dir.display()),
        )
        .unwrap();
        assert!(matches!(
            capture_build_script_result(
                &out_3,
                &manifest_dir,
                &priv_dir,
                None,
                b"",
                b"",
                &env,
                &meta,
                crate::proto::BuildScriptTier::Tier2Observed,
                &[],
                true,
            )
            .unwrap(),
            CaptureBuildScriptOutcome::Disqualified("native_artifact_path_leak")
        ));

        // Sub-case 4: UTF-8 linker script named .so must enter native path (never rewritten) and reject leak.
        fs::write(
            out_4.join("libscript.so"),
            format!("INPUT({}/libreal.so)\n", out_4.display()),
        )
        .unwrap();
        assert!(matches!(
            capture_build_script_result(
                &out_4,
                &manifest_dir,
                &priv_dir,
                None,
                b"",
                b"",
                &env,
                &meta,
                crate::proto::BuildScriptTier::Tier2Observed,
                &[],
                true,
            )
            .unwrap(),
            CaptureBuildScriptOutcome::Disqualified("native_artifact_path_leak")
        ));

        // Sub-case 5: non-standard .ar extension in isolated empty out_5 exercises is_ar_archive_magic.
        fs::copy(&libclean_a, out_5.join("libclean.ar")).unwrap();
        assert!(matches!(
            capture_build_script_result(
                &out_5,
                &manifest_dir,
                &priv_dir,
                None,
                b"",
                b"",
                &env,
                &meta,
                crate::proto::BuildScriptTier::Tier1Portable,
                &[],
                false,
            )
            .unwrap(),
            CaptureBuildScriptOutcome::Disqualified("native_artifact_in_tier1")
        ));
        assert!(matches!(
            capture_build_script_result(
                &out_5,
                &manifest_dir,
                &priv_dir,
                None,
                b"",
                b"",
                &env,
                &meta,
                crate::proto::BuildScriptTier::Tier2Observed,
                &[],
                true,
            )
            .unwrap(),
            CaptureBuildScriptOutcome::Captured { .. }
        ));
    }

    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
    #[tokio::test]
    async fn trampoline_tier2_caches_clean_native_archive_and_disqualifies_rodata_path_leak() {
        use crate::client::daemon::{BuildScriptHitSource, BuildScriptTelemetryEvent};
        use std::sync::Mutex;

        #[derive(Default)]
        struct NativeArchiveMockBackend {
            manifests: Mutex<HashMap<String, Vec<Vec<u8>>>>,
            results: Mutex<HashMap<String, crate::proto::BuildScriptResult>>,
            cas: Mutex<HashMap<String, Vec<u8>>>,
            publish_calls: Mutex<usize>,
            events: Mutex<Vec<BuildScriptTelemetryEvent>>,
        }

        #[async_trait::async_trait]
        impl BuildScriptCacheBackend for NativeArchiveMockBackend {
            async fn lookup_manifest(
                &self,
                tier1_manifest_key: Option<&str>,
                tier2_manifest_key: Option<&str>,
            ) -> anyhow::Result<ManifestLookupResult> {
                let manifests = self.manifests.lock().unwrap();
                Ok(ManifestLookupResult {
                    tier1_variants_zstd: tier1_manifest_key
                        .and_then(|k| manifests.get(k).cloned())
                        .unwrap_or_default(),
                    tier2_variants_zstd: tier2_manifest_key
                        .and_then(|k| manifests.get(k).cloned())
                        .unwrap_or_default(),
                    cache_epoch: "epoch-native".to_string(),
                    inline_fast_path: None,
                })
            }
            async fn fetch_result(
                &self,
                _cache_epoch: &str,
                key: &str,
            ) -> anyhow::Result<
                Option<(
                    crate::proto::BuildScriptResult,
                    Vec<u8>,
                    BuildScriptHitSource,
                )>,
            > {
                let Some(res) = self.results.lock().unwrap().get(key).cloned() else {
                    return Ok(None);
                };
                let Some(blob) = self.cas.lock().unwrap().get(&res.out_dir_tree_digest).cloned()
                else {
                    return Ok(None);
                };
                Ok(Some((res, blob, BuildScriptHitSource::Local)))
            }
            async fn publish(
                &self,
                _cache_epoch: &str,
                manifest_key: &str,
                variant_zstd: Vec<u8>,
                concrete_key: &str,
                result: crate::proto::BuildScriptResult,
                zstd_tree_bytes: Vec<u8>,
            ) -> anyhow::Result<(bool, bool)> {
                *self.publish_calls.lock().unwrap() += 1;
                self.cas
                    .lock()
                    .unwrap()
                    .insert(result.out_dir_tree_digest.clone(), zstd_tree_bytes);
                self.results
                    .lock()
                    .unwrap()
                    .insert(concrete_key.to_string(), result);
                self.manifests
                    .lock()
                    .unwrap()
                    .entry(manifest_key.to_string())
                    .or_default()
                    .push(variant_zstd);
                Ok((true, false))
            }
            async fn record_event(&self, event: BuildScriptTelemetryEvent) {
                self.events.lock().unwrap().push(event);
            }
            async fn hash_files(&self, paths: &[PathBuf]) -> anyhow::Result<Vec<Option<String>>> {
                Ok(paths
                    .iter()
                    .map(|p| {
                        fs::read(p)
                            .ok()
                            .map(|b| blake3::hash(&b).to_hex().to_string())
                    })
                    .collect())
            }
            async fn get_host_glibc(&self) -> anyhow::Result<Option<(u32, u32)>> {
                Ok(None)
            }
        }

        let tmp = TempDir::new().unwrap();
        let out_clean_1 = tmp.path().join("out_clean_1");
        let out_clean_2 = tmp.path().join("out_clean_2");
        let out_leak = tmp.path().join("out_leak");
        let manifest_dir = tmp.path().join("crate");
        let priv_dir = tmp.path().join("priv");
        let ext_dir = tmp.path().join("ext");
        let scratch = tmp.path().join("scratch");
        for d in [
            &out_clean_1,
            &out_clean_2,
            &out_leak,
            &manifest_dir,
            &priv_dir,
            &ext_dir,
            &scratch,
        ] {
            fs::create_dir_all(d).unwrap();
        }
        let ext_file = ext_dir.join("ext.h");
        fs::write(&ext_file, b"#define EXT 1\n").unwrap();

        // Pre-compile clean and leaking static archives inside manifest_dir/scratch.
        let clean_c = manifest_dir.join("clean.c");
        fs::write(&clean_c, b"int clean_fn(void) { return 7; }\n").unwrap();
        let clean_o = scratch.join("clean.o");
        let pre_clean_a = manifest_dir.join("pre_clean.a");
        assert!(
            std::process::Command::new("cc")
                .args(["-g", "-c"])
                .arg(&clean_c)
                .arg("-o")
                .arg(&clean_o)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            std::process::Command::new("ar")
                .args(["rcs"])
                .arg(&pre_clean_a)
                .arg(&clean_o)
                .status()
                .unwrap()
                .success()
        );
        let expected_clean_bytes = fs::read(&pre_clean_a).unwrap();

        let leak_c = manifest_dir.join("leak.c");
        fs::write(
            &leak_c,
            format!(
                "const char *leak_path(void) {{ return \"{}/secret\"; }}\n",
                out_leak.display()
            ),
        )
        .unwrap();
        let leak_o = scratch.join("leak.o");
        let pre_leak_a = manifest_dir.join("pre_leak.a");
        assert!(
            std::process::Command::new("cc")
                .arg("-c")
                .arg(&leak_c)
                .arg("-o")
                .arg(&leak_o)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            std::process::Command::new("ar")
                .args(["rcs"])
                .arg(&pre_leak_a)
                .arg(&leak_o)
                .status()
                .unwrap()
                .success()
        );

        let probe_rs = tmp.path().join("native_probe.rs");
        let probe_exe = tmp.path().join("native_probe");
        fs::write(
            &probe_rs,
            "use std::{fs, path::PathBuf};\nfn main() {\n    let ext = PathBuf::from(std::env::var_os(\"EXT_HDR\").unwrap());\n    let _ = fs::read(&ext).unwrap();\n    let src_ar = PathBuf::from(std::env::var_os(\"SRC_AR\").unwrap());\n    let dst_name = std::env::var(\"DST_NAME\").unwrap();\n    let out = PathBuf::from(std::env::var_os(\"OUT_DIR\").unwrap());\n    fs::copy(&src_ar, out.join(dst_name)).unwrap();\n}\n",
        )
        .unwrap();
        let rustc_out = std::process::Command::new("rustc")
            .arg(&probe_rs)
            .arg("-o")
            .arg(&probe_exe)
            .output()
            .unwrap();
        assert!(rustc_out.status.success());

        let self_exe = tmp.path().join("shardc");
        let data_dir = tmp.path().join("data");
        let client_bin_dir = data_dir.join("client").join("bin");
        let fp = HostToolchainFingerprint {
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            glibc: Some((2, 39)),
            cc_identity: None,
            cxx_identity: None,
            ar_fingerprint: None,
        };

        let make_obs_cfg = |out_dir: &Path, real_bin: &Path| {
            crate::client::build_script_observer::ObserverConfig {
                manifest_dir: manifest_dir.clone(),
                out_dir: out_dir.to_path_buf(),
                private_tmp_parent: priv_dir.clone(),
                real_binary_path: real_bin.to_path_buf(),
                rustc_sysroot: None,
                cargo_host_target_lib_dirs: Vec::new(),
                relocatable_dep_roots: Vec::new(),
                shardc_readonly_paths: Vec::new(),
                shardc_rw_dirs: Vec::new(),
                shardc_staging_dir: None,
                daemon_socket_path: None,
                daemon_socket_parent_dir: None,
                outer_path_entries: Vec::new(),
                allow_tier2: false,
                allow_failed_git_probe: false,
                private_jobserver_tokens: None,
            }
        };

        // Run 1 (clean Tier 2 archive): publishes cleanly.
        let meta_clean = sample_stub_meta("demo_native_clean", &"77".repeat(32));
        let mut env_clean = HashMap::new();
        env_clean.insert("EXT_HDR".to_string(), ext_file.to_string_lossy().into_owned());
        env_clean.insert("SRC_AR".to_string(), pre_clean_a.to_string_lossy().into_owned());
        env_clean.insert("DST_NAME".to_string(), "libclean.a".to_string());
        let raw_env_clean_1 = vec![
            (OsString::from("EXT_HDR"), ext_file.as_os_str().to_os_string()),
            (OsString::from("SRC_AR"), pre_clean_a.as_os_str().to_os_string()),
            (OsString::from("DST_NAME"), OsString::from("libclean.a")),
            (
                OsString::from("OUT_DIR"),
                OsString::from(out_clean_1.to_string_lossy().as_ref()),
            ),
        ];

        let backend = NativeArchiveMockBackend::default();
        let code1 = run_build_script_trampoline_with_backend(
            &backend,
            &meta_clean,
            &probe_exe,
            &probe_exe,
            &[],
            &manifest_dir,
            &out_clean_1,
            &manifest_dir,
            &env_clean,
            &raw_env_clean_1,
            &self_exe,
            &data_dir,
            &[],
            make_obs_cfg(&out_clean_1, &probe_exe),
            Some(&fp),
            &client_bin_dir,
        )
        .await
        .unwrap();
        assert_eq!(code1, 0);
        assert_eq!(*backend.publish_calls.lock().unwrap(), 1);
        assert_eq!(
            backend.events.lock().unwrap().as_slice(),
            &[
                BuildScriptTelemetryEvent::Miss,
                BuildScriptTelemetryEvent::Published,
            ]
        );

        // Run 2 (clean Tier 2 archive): hits cache without executing /bin/false!
        backend.events.lock().unwrap().clear();
        let raw_env_clean_2 = vec![
            (OsString::from("EXT_HDR"), ext_file.as_os_str().to_os_string()),
            (OsString::from("SRC_AR"), pre_clean_a.as_os_str().to_os_string()),
            (OsString::from("DST_NAME"), OsString::from("libclean.a")),
            (
                OsString::from("OUT_DIR"),
                OsString::from(out_clean_2.to_string_lossy().as_ref()),
            ),
        ];
        let code2 = run_build_script_trampoline_with_backend(
            &backend,
            &meta_clean,
            Path::new("/bin/false"),
            Path::new("/bin/false"),
            &[],
            &manifest_dir,
            &out_clean_2,
            &manifest_dir,
            &env_clean,
            &raw_env_clean_2,
            &self_exe,
            &data_dir,
            &[],
            make_obs_cfg(&out_clean_2, Path::new("/bin/false")),
            Some(&fp),
            &client_bin_dir,
        )
        .await
        .unwrap();
        assert_eq!(code2, 0);
        assert_eq!(fs::read(out_clean_2.join("libclean.a")).unwrap(), expected_clean_bytes);
        assert_eq!(
            backend.events.lock().unwrap().as_slice(),
            &[BuildScriptTelemetryEvent::LocalHit]
        );

        // Run 3 (leaking .rodata archive): fails closed with native_artifact_path_leak and does NOT publish.
        backend.events.lock().unwrap().clear();
        let meta_leak = sample_stub_meta("demo_native_leak", &"88".repeat(32));
        let mut env_leak = HashMap::new();
        env_leak.insert("EXT_HDR".to_string(), ext_file.to_string_lossy().into_owned());
        env_leak.insert("SRC_AR".to_string(), pre_leak_a.to_string_lossy().into_owned());
        env_leak.insert("DST_NAME".to_string(), "libleak.a".to_string());
        let raw_env_leak = vec![
            (OsString::from("EXT_HDR"), ext_file.as_os_str().to_os_string()),
            (OsString::from("SRC_AR"), pre_leak_a.as_os_str().to_os_string()),
            (OsString::from("DST_NAME"), OsString::from("libleak.a")),
            (
                OsString::from("OUT_DIR"),
                OsString::from(out_leak.to_string_lossy().as_ref()),
            ),
        ];
        let code3 = run_build_script_trampoline_with_backend(
            &backend,
            &meta_leak,
            &probe_exe,
            &probe_exe,
            &[],
            &manifest_dir,
            &out_leak,
            &manifest_dir,
            &env_leak,
            &raw_env_leak,
            &self_exe,
            &data_dir,
            &[],
            make_obs_cfg(&out_leak, &probe_exe),
            Some(&fp),
            &client_bin_dir,
        )
        .await
        .unwrap();
        assert_eq!(code3, 0);
        assert_eq!(*backend.publish_calls.lock().unwrap(), 1);
        assert_eq!(
            backend.events.lock().unwrap().as_slice(),
            &[BuildScriptTelemetryEvent::Disqualified {
                reason: "native_artifact_path_leak".to_string(),
            }]
        );
    }

    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
    #[tokio::test]
    async fn trampoline_records_event_meta_for_hit_miss_published_bypass_and_disqualification() {
        use crate::client::build_script_observer::{ObserverSupportStatus, probe_observer_support};
        use crate::client::daemon::{
            BuildScriptEventMeta, BuildScriptHitSource, BuildScriptTelemetryEvent,
        };
        use std::sync::Mutex;

        assert_eq!(
            probe_observer_support(),
            ObserverSupportStatus::Supported,
            "Linux SECCOMP_RET_USER_NOTIF observer must be supported"
        );

        struct MetaRecordingBackend {
            manifests: Mutex<HashMap<String, Vec<Vec<u8>>>>,
            results: Mutex<HashMap<String, crate::proto::BuildScriptResult>>,
            cas: Mutex<HashMap<String, Vec<u8>>>,
            store_on_publish: Mutex<bool>,
            recorded: Mutex<Vec<(BuildScriptTelemetryEvent, Option<BuildScriptEventMeta>)>>,
        }

        impl MetaRecordingBackend {
            fn new(store_on_publish: bool) -> Self {
                Self {
                    manifests: Mutex::new(HashMap::new()),
                    results: Mutex::new(HashMap::new()),
                    cas: Mutex::new(HashMap::new()),
                    store_on_publish: Mutex::new(store_on_publish),
                    recorded: Mutex::new(Vec::new()),
                }
            }
        }

        #[async_trait::async_trait]
        impl BuildScriptCacheBackend for MetaRecordingBackend {
            async fn lookup_manifest(
                &self,
                tier1_manifest_key: Option<&str>,
                tier2_manifest_key: Option<&str>,
            ) -> anyhow::Result<ManifestLookupResult> {
                let manifests = self.manifests.lock().unwrap();
                Ok(ManifestLookupResult {
                    tier1_variants_zstd: tier1_manifest_key
                        .and_then(|k| manifests.get(k).cloned())
                        .unwrap_or_default(),
                    tier2_variants_zstd: tier2_manifest_key
                        .and_then(|k| manifests.get(k).cloned())
                        .unwrap_or_default(),
                    cache_epoch: "epoch-meta".to_string(),
                    inline_fast_path: None,
                })
            }
            async fn fetch_result(
                &self,
                _cache_epoch: &str,
                key: &str,
            ) -> anyhow::Result<
                Option<(
                    crate::proto::BuildScriptResult,
                    Vec<u8>,
                    BuildScriptHitSource,
                )>,
            > {
                let Some(res) = self.results.lock().unwrap().get(key).cloned() else {
                    return Ok(None);
                };
                let Some(blob) = self.cas.lock().unwrap().get(&res.out_dir_tree_digest).cloned()
                else {
                    return Ok(None);
                };
                Ok(Some((res, blob, BuildScriptHitSource::Local)))
            }
            async fn publish(
                &self,
                _cache_epoch: &str,
                manifest_key: &str,
                variant_zstd: Vec<u8>,
                concrete_key: &str,
                result: crate::proto::BuildScriptResult,
                zstd_tree_bytes: Vec<u8>,
            ) -> anyhow::Result<(bool, bool)> {
                if !*self.store_on_publish.lock().unwrap() {
                    return Ok((false, false));
                }
                self.cas
                    .lock()
                    .unwrap()
                    .insert(result.out_dir_tree_digest.clone(), zstd_tree_bytes);
                self.results
                    .lock()
                    .unwrap()
                    .insert(concrete_key.to_string(), result);
                self.manifests
                    .lock()
                    .unwrap()
                    .entry(manifest_key.to_string())
                    .or_default()
                    .push(variant_zstd);
                Ok((true, false))
            }
            async fn record_event(&self, event: BuildScriptTelemetryEvent) {
                self.recorded.lock().unwrap().push((event, None));
            }
            async fn record_event_with_meta(
                &self,
                event: BuildScriptTelemetryEvent,
                meta: Option<BuildScriptEventMeta>,
            ) {
                self.recorded.lock().unwrap().push((event, meta));
            }
            async fn hash_files(&self, paths: &[PathBuf]) -> anyhow::Result<Vec<Option<String>>> {
                Ok(paths
                    .iter()
                    .map(|p| {
                        fs::read(p)
                            .ok()
                            .map(|b| blake3::hash(&b).to_hex().to_string())
                    })
                    .collect())
            }
            async fn get_host_glibc(&self) -> anyhow::Result<Option<(u32, u32)>> {
                Ok(None)
            }
        }

        let tmp = TempDir::new().unwrap();
        let manifest_dir = tmp.path().join("crate");
        let priv_dir = tmp.path().join("priv");
        let outside_dir = tmp.path().join("outside");
        let out_pub = tmp.path().join("out_pub");
        let out_hit = tmp.path().join("out_hit");
        let out_unstored = tmp.path().join("out_unstored");
        let out_bypass = tmp.path().join("out_bypass");
        let out_disq = tmp.path().join("out_disq");
        let out_nonzero = tmp.path().join("out_nonzero");
        for d in [
            &manifest_dir,
            &priv_dir,
            &outside_dir,
            &out_pub,
            &out_hit,
            &out_unstored,
            &out_bypass,
            &out_disq,
            &out_nonzero,
        ] {
            fs::create_dir_all(d).unwrap();
        }
        fs::write(out_bypass.join("existing.txt"), b"preexisting").unwrap();

        let probe_rs = tmp.path().join("meta_probe.rs");
        let probe_exe = tmp.path().join("meta_probe");
        fs::write(
            &probe_rs,
            r#"
use std::{fs, path::PathBuf, thread, time::Duration};
fn main() {
    match std::env::var("PROBE_MODE").as_deref() {
        Ok("sleep_ok") => {
            thread::sleep(Duration::from_millis(20));
            let out = PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
            fs::write(out.join("gen.txt"), b"ok").unwrap();
        }
        Ok("sleep_bypass") => {
            thread::sleep(Duration::from_millis(20));
        }
        Ok("dirty") => {
            let outside = PathBuf::from(std::env::var_os("OUTSIDE_PATH").unwrap());
            fs::write(outside, b"leak").unwrap();
        }
        Ok("fail_exit") => {
            std::process::exit(7);
        }
        Ok("cargo_err") => {
            println!("cargo::error=synthetic failure");
        }
        _ => panic!("unknown PROBE_MODE"),
    }
}
"#,
        )
        .unwrap();
        let rustc_out = std::process::Command::new("rustc")
            .arg(&probe_rs)
            .arg("-o")
            .arg(&probe_exe)
            .output()
            .unwrap();
        assert!(
            rustc_out.status.success(),
            "failed to compile meta_probe: {}",
            String::from_utf8_lossy(&rustc_out.stderr)
        );

        let self_exe = tmp.path().join("shardc");
        let data_dir = tmp.path().join("data");
        let client_bin_dir = data_dir.join("client").join("bin");

        let make_obs_cfg = |out_dir: &Path, real_bin: &Path| {
            crate::client::build_script_observer::ObserverConfig {
                manifest_dir: manifest_dir.clone(),
                out_dir: out_dir.to_path_buf(),
                private_tmp_parent: priv_dir.clone(),
                real_binary_path: real_bin.to_path_buf(),
                rustc_sysroot: None,
                cargo_host_target_lib_dirs: Vec::new(),
                relocatable_dep_roots: Vec::new(),
                shardc_readonly_paths: Vec::new(),
                shardc_rw_dirs: Vec::new(),
                shardc_staging_dir: None,
                daemon_socket_path: None,
                daemon_socket_parent_dir: None,
                outer_path_entries: Vec::new(),
                allow_tier2: false,
                allow_failed_git_probe: false,
                private_jobserver_tokens: None,
            }
        };

        let backend = MetaRecordingBackend::new(true);

        // 1. Published miss (Tier 1)
        let mut meta_pub = sample_stub_meta("alpha_pub", &"11".repeat(32));
        meta_pub.crate_version = "1.2.3".to_string();
        let mut env_pub = HashMap::new();
        env_pub.insert("PROBE_MODE".to_string(), "sleep_ok".to_string());
        let raw_pub = vec![
            (OsString::from("PROBE_MODE"), OsString::from("sleep_ok")),
            (OsString::from("OUT_DIR"), out_pub.as_os_str().to_os_string()),
        ];
        let code = run_build_script_trampoline_with_backend(
            &backend,
            &meta_pub,
            &probe_exe,
            &probe_exe,
            &[],
            &manifest_dir,
            &out_pub,
            &manifest_dir,
            &env_pub,
            &raw_pub,
            &self_exe,
            &data_dir,
            &[],
            make_obs_cfg(&out_pub, &probe_exe),
            None,
            &client_bin_dir,
        )
        .await
        .unwrap();
        assert_eq!(code, 0);
        {
            let recorded = backend.recorded.lock().unwrap();
            assert_eq!(recorded.len(), 2);
            assert_eq!(recorded[0].0, BuildScriptTelemetryEvent::Miss);
            assert_eq!(recorded[0].1, None);
            assert_eq!(recorded[1].0, BuildScriptTelemetryEvent::Published);
            let m = recorded[1].1.as_ref().expect("Published must carry meta");
            assert_eq!(m.crate_name, "alpha_pub");
            assert_eq!(m.crate_version, "1.2.3");
            assert_eq!(m.tier, crate::proto::BuildScriptTier::Tier1Portable as i32);
            assert!(m.duration_ms >= 15, "expected duration_ms >= 15, got {}", m.duration_ms);
        }

        // 2. Local hit (Tier 1)
        backend.recorded.lock().unwrap().clear();
        let raw_hit = vec![
            (OsString::from("PROBE_MODE"), OsString::from("sleep_ok")),
            (OsString::from("OUT_DIR"), out_hit.as_os_str().to_os_string()),
        ];
        let code = run_build_script_trampoline_with_backend(
            &backend,
            &meta_pub,
            Path::new("/bin/false"),
            Path::new("/bin/false"),
            &[],
            &manifest_dir,
            &out_hit,
            &manifest_dir,
            &env_pub,
            &raw_hit,
            &self_exe,
            &data_dir,
            &[],
            make_obs_cfg(&out_hit, Path::new("/bin/false")),
            None,
            &client_bin_dir,
        )
        .await
        .unwrap();
        assert_eq!(code, 0);
        {
            let recorded = backend.recorded.lock().unwrap();
            assert_eq!(recorded.len(), 1);
            assert_eq!(recorded[0].0, BuildScriptTelemetryEvent::LocalHit);
            let m = recorded[0].1.as_ref().expect("LocalHit must carry meta");
            assert_eq!(m.crate_name, "alpha_pub");
            assert_eq!(m.crate_version, "1.2.3");
            assert_eq!(m.tier, crate::proto::BuildScriptTier::Tier1Portable as i32);
        }

        // 3. Unstored miss (publish returns (false, false) -> Miss WITH meta, no Published)
        *backend.store_on_publish.lock().unwrap() = false;
        backend.recorded.lock().unwrap().clear();
        let mut meta_unstored = sample_stub_meta("unstored_crate", &"22".repeat(32));
        meta_unstored.crate_version = "0.4.5".to_string();
        let raw_unstored = vec![
            (OsString::from("PROBE_MODE"), OsString::from("sleep_ok")),
            (OsString::from("OUT_DIR"), out_unstored.as_os_str().to_os_string()),
        ];
        let code = run_build_script_trampoline_with_backend(
            &backend,
            &meta_unstored,
            &probe_exe,
            &probe_exe,
            &[],
            &manifest_dir,
            &out_unstored,
            &manifest_dir,
            &env_pub,
            &raw_unstored,
            &self_exe,
            &data_dir,
            &[],
            make_obs_cfg(&out_unstored, &probe_exe),
            None,
            &client_bin_dir,
        )
        .await
        .unwrap();
        assert_eq!(code, 0);
        {
            let recorded = backend.recorded.lock().unwrap();
            assert_eq!(recorded.len(), 1);
            assert_eq!(recorded[0].0, BuildScriptTelemetryEvent::Miss);
            let m = recorded[0].1.as_ref().expect("Unstored Miss must carry meta");
            assert_eq!(m.crate_name, "unstored_crate");
            assert_eq!(m.crate_version, "0.4.5");
            assert_eq!(m.tier, crate::proto::BuildScriptTier::Tier1Portable as i32);
        }

        // 4. Bypass (non_empty_out_dir) measures duration AFTER passthrough
        backend.recorded.lock().unwrap().clear();
        let mut meta_bypass = sample_stub_meta("bypassed_crate", &"33".repeat(32));
        meta_bypass.crate_version = "0.9.0".to_string();
        let mut env_bypass = HashMap::new();
        env_bypass.insert("PROBE_MODE".to_string(), "sleep_bypass".to_string());
        let raw_bypass = vec![
            (OsString::from("PROBE_MODE"), OsString::from("sleep_bypass")),
            (OsString::from("OUT_DIR"), out_bypass.as_os_str().to_os_string()),
        ];
        let code = run_build_script_trampoline_with_backend(
            &backend,
            &meta_bypass,
            &probe_exe,
            &probe_exe,
            &[],
            &manifest_dir,
            &out_bypass,
            &manifest_dir,
            &env_bypass,
            &raw_bypass,
            &self_exe,
            &data_dir,
            &[],
            make_obs_cfg(&out_bypass, &probe_exe),
            None,
            &client_bin_dir,
        )
        .await
        .unwrap();
        assert_eq!(code, 0);
        {
            let recorded = backend.recorded.lock().unwrap();
            assert_eq!(recorded.len(), 1);
            assert_eq!(
                recorded[0].0,
                BuildScriptTelemetryEvent::Bypass {
                    reason: "non_empty_out_dir".to_string(),
                }
            );
            let m = recorded[0].1.as_ref().expect("Bypass must carry meta");
            assert_eq!(m.crate_name, "bypassed_crate");
            assert_eq!(m.crate_version, "0.9.0");
            assert_eq!(m.tier, crate::proto::BuildScriptTier::Unspecified as i32);
            assert!(
                m.duration_ms >= 15,
                "expected passthrough bypass duration_ms >= 15, got {}",
                m.duration_ms
            );
        }

        // 5a. Observer disqualification (side_effect_outside_out_dir -> Unspecified)
        backend.recorded.lock().unwrap().clear();
        let mut meta_disq = sample_stub_meta("dirty_crate", &"44".repeat(32));
        meta_disq.crate_version = "2.0.1".to_string();
        let outside_file = outside_dir.join("leak.txt");
        let mut env_disq = HashMap::new();
        env_disq.insert("PROBE_MODE".to_string(), "dirty".to_string());
        env_disq.insert(
            "OUTSIDE_PATH".to_string(),
            outside_file.to_string_lossy().into_owned(),
        );
        let raw_disq = vec![
            (OsString::from("PROBE_MODE"), OsString::from("dirty")),
            (OsString::from("OUTSIDE_PATH"), outside_file.as_os_str().to_os_string()),
            (OsString::from("OUT_DIR"), out_disq.as_os_str().to_os_string()),
        ];
        let code = run_build_script_trampoline_with_backend(
            &backend,
            &meta_disq,
            &probe_exe,
            &probe_exe,
            &[],
            &manifest_dir,
            &out_disq,
            &manifest_dir,
            &env_disq,
            &raw_disq,
            &self_exe,
            &data_dir,
            &[],
            make_obs_cfg(&out_disq, &probe_exe),
            None,
            &client_bin_dir,
        )
        .await
        .unwrap();
        assert_eq!(code, 0);
        {
            let recorded = backend.recorded.lock().unwrap();
            assert_eq!(recorded.len(), 1);
            assert_eq!(
                recorded[0].0,
                BuildScriptTelemetryEvent::Disqualified {
                    reason: "side_effect_outside_out_dir".to_string(),
                }
            );
            let m = recorded[0].1.as_ref().expect("Disqualified must carry meta");
            assert_eq!(m.crate_name, "dirty_crate");
            assert_eq!(m.crate_version, "2.0.1");
            assert_eq!(m.tier, crate::proto::BuildScriptTier::Unspecified as i32);
        }

        // 5b. Non-zero exit disqualification (from observer -> Unspecified)
        backend.recorded.lock().unwrap().clear();
        let mut meta_nz = sample_stub_meta("failing_crate", &"55".repeat(32));
        meta_nz.crate_version = "3.1.4".to_string();
        let mut env_nz = HashMap::new();
        env_nz.insert("PROBE_MODE".to_string(), "fail_exit".to_string());
        let raw_nz = vec![
            (OsString::from("PROBE_MODE"), OsString::from("fail_exit")),
            (OsString::from("OUT_DIR"), out_nonzero.as_os_str().to_os_string()),
        ];
        let code = run_build_script_trampoline_with_backend(
            &backend,
            &meta_nz,
            &probe_exe,
            &probe_exe,
            &[],
            &manifest_dir,
            &out_nonzero,
            &manifest_dir,
            &env_nz,
            &raw_nz,
            &self_exe,
            &data_dir,
            &[],
            make_obs_cfg(&out_nonzero, &probe_exe),
            None,
            &client_bin_dir,
        )
        .await
        .unwrap();
        assert_eq!(code, 7);
        {
            let recorded = backend.recorded.lock().unwrap();
            assert_eq!(recorded.len(), 1);
            assert_eq!(
                recorded[0].0,
                BuildScriptTelemetryEvent::Disqualified {
                    reason: "non_zero_exit".to_string(),
                }
            );
            let m = recorded[0].1.as_ref().expect("non_zero_exit must carry meta");
            assert_eq!(m.crate_name, "failing_crate");
            assert_eq!(m.crate_version, "3.1.4");
            assert_eq!(m.tier, crate::proto::BuildScriptTier::Unspecified as i32);
        }

        // 5c. Capture-stage disqualification (cargo_error_directive preserves Tier 1)
        let out_cargo_err = tmp.path().join("out_cargo_err");
        fs::create_dir_all(&out_cargo_err).unwrap();
        backend.recorded.lock().unwrap().clear();
        let mut meta_cerr = sample_stub_meta("cerr_crate", &"66".repeat(32));
        meta_cerr.crate_version = "4.0.0".to_string();
        let mut env_cerr = HashMap::new();
        env_cerr.insert("PROBE_MODE".to_string(), "cargo_err".to_string());
        let raw_cerr = vec![
            (OsString::from("PROBE_MODE"), OsString::from("cargo_err")),
            (OsString::from("OUT_DIR"), out_cargo_err.as_os_str().to_os_string()),
        ];
        let code = run_build_script_trampoline_with_backend(
            &backend,
            &meta_cerr,
            &probe_exe,
            &probe_exe,
            &[],
            &manifest_dir,
            &out_cargo_err,
            &manifest_dir,
            &env_cerr,
            &raw_cerr,
            &self_exe,
            &data_dir,
            &[],
            make_obs_cfg(&out_cargo_err, &probe_exe),
            None,
            &client_bin_dir,
        )
        .await
        .unwrap();
        assert_eq!(code, 0);
        {
            let recorded = backend.recorded.lock().unwrap();
            assert_eq!(recorded.len(), 1);
            assert_eq!(
                recorded[0].0,
                BuildScriptTelemetryEvent::Disqualified {
                    reason: "cargo_error_directive".to_string(),
                }
            );
            let m = recorded[0].1.as_ref().expect("cargo_error_directive must carry meta");
            assert_eq!(m.crate_name, "cerr_crate");
            assert_eq!(m.crate_version, "4.0.0");
            assert_eq!(m.tier, crate::proto::BuildScriptTier::Tier1Portable as i32);
        }
    }

    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
    #[tokio::test]
    async fn trampoline_promotes_zero_dep_native_artifact_from_tier1_to_tier2_when_fingerprint_available() {
        use crate::client::daemon::{BuildScriptHitSource, BuildScriptTelemetryEvent};
        use std::sync::Mutex;

        #[derive(Default)]
        struct PromoteMockBackend {
            manifests: Mutex<HashMap<String, Vec<Vec<u8>>>>,
            results: Mutex<HashMap<String, crate::proto::BuildScriptResult>>,
            cas: Mutex<HashMap<String, Vec<u8>>>,
            publish_calls: Mutex<usize>,
            events: Mutex<Vec<BuildScriptTelemetryEvent>>,
        }

        #[async_trait::async_trait]
        impl BuildScriptCacheBackend for PromoteMockBackend {
            async fn lookup_manifest(
                &self,
                tier1_manifest_key: Option<&str>,
                tier2_manifest_key: Option<&str>,
            ) -> anyhow::Result<ManifestLookupResult> {
                let manifests = self.manifests.lock().unwrap();
                Ok(ManifestLookupResult {
                    tier1_variants_zstd: tier1_manifest_key
                        .and_then(|k| manifests.get(k).cloned())
                        .unwrap_or_default(),
                    tier2_variants_zstd: tier2_manifest_key
                        .and_then(|k| manifests.get(k).cloned())
                        .unwrap_or_default(),
                    cache_epoch: "epoch-promote".to_string(),
                    inline_fast_path: None,
                })
            }
            async fn fetch_result(
                &self,
                _cache_epoch: &str,
                key: &str,
            ) -> anyhow::Result<
                Option<(
                    crate::proto::BuildScriptResult,
                    Vec<u8>,
                    BuildScriptHitSource,
                )>,
            > {
                let Some(res) = self.results.lock().unwrap().get(key).cloned() else {
                    return Ok(None);
                };
                let Some(blob) = self.cas.lock().unwrap().get(&res.out_dir_tree_digest).cloned()
                else {
                    return Ok(None);
                };
                Ok(Some((res, blob, BuildScriptHitSource::Local)))
            }
            async fn publish(
                &self,
                _cache_epoch: &str,
                manifest_key: &str,
                variant_zstd: Vec<u8>,
                concrete_key: &str,
                result: crate::proto::BuildScriptResult,
                zstd_tree_bytes: Vec<u8>,
            ) -> anyhow::Result<(bool, bool)> {
                *self.publish_calls.lock().unwrap() += 1;
                self.cas
                    .lock()
                    .unwrap()
                    .insert(result.out_dir_tree_digest.clone(), zstd_tree_bytes);
                self.results
                    .lock()
                    .unwrap()
                    .insert(concrete_key.to_string(), result);
                self.manifests
                    .lock()
                    .unwrap()
                    .entry(manifest_key.to_string())
                    .or_default()
                    .push(variant_zstd);
                Ok((true, false))
            }
            async fn record_event(&self, event: BuildScriptTelemetryEvent) {
                self.events.lock().unwrap().push(event);
            }
            async fn hash_files(&self, paths: &[PathBuf]) -> anyhow::Result<Vec<Option<String>>> {
                Ok(paths
                    .iter()
                    .map(|p| {
                        fs::read(p)
                            .ok()
                            .map(|b| blake3::hash(&b).to_hex().to_string())
                    })
                    .collect())
            }
            async fn get_host_glibc(&self) -> anyhow::Result<Option<(u32, u32)>> {
                Ok(None)
            }
        }

        let tmp = TempDir::new().unwrap();
        let out_clean_1 = tmp.path().join("out_clean_1");
        let out_clean_2 = tmp.path().join("out_clean_2");
        let out_no_fp = tmp.path().join("out_no_fp");
        let out_leak = tmp.path().join("out_leak");
        let manifest_dir = tmp.path().join("crate");
        let priv_dir = tmp.path().join("priv");
        for d in [
            &out_clean_1,
            &out_clean_2,
            &out_no_fp,
            &out_leak,
            &manifest_dir,
            &priv_dir,
        ] {
            fs::create_dir_all(d).unwrap();
        }

        let probe_rs = tmp.path().join("pure_native_probe.rs");
        let probe_exe = tmp.path().join("pure_native_probe");
        fs::write(
            &probe_rs,
            r#"use std::{fs, path::PathBuf};
fn main() {
    let out = PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    if std::env::var_os("LEAK_OUT_DIR").as_deref() == Some(std::ffi::OsStr::new("1")) {
        fs::write(
            out.join("libleak.a"),
            format!("!<arch>\ntruncated-header-{}\n", out.display()),
        )
        .unwrap();
    } else {
        fs::write(out.join("libpure.a"), b"!<arch>\n").unwrap();
    }
    println!("cargo::rustc-link-lib=static=pure");
}
"#,
        )
        .unwrap();
        let rustc_out = std::process::Command::new("rustc")
            .arg(&probe_rs)
            .arg("-o")
            .arg(&probe_exe)
            .output()
            .unwrap();
        assert!(
            rustc_out.status.success(),
            "rustc pure_native_probe failed: {}",
            String::from_utf8_lossy(&rustc_out.stderr)
        );

        let self_exe = tmp.path().join("shardc");
        let data_dir = tmp.path().join("data");
        let client_bin_dir = data_dir.join("client").join("bin");
        let fp = HostToolchainFingerprint {
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            glibc: Some((2, 39)),
            cc_identity: None,
            cxx_identity: None,
            ar_fingerprint: None,
        };

        let make_obs_cfg = |out_dir: &Path, real_bin: &Path| {
            crate::client::build_script_observer::ObserverConfig {
                manifest_dir: manifest_dir.clone(),
                out_dir: out_dir.to_path_buf(),
                private_tmp_parent: priv_dir.clone(),
                real_binary_path: real_bin.to_path_buf(),
                rustc_sysroot: None,
                cargo_host_target_lib_dirs: Vec::new(),
                relocatable_dep_roots: Vec::new(),
                shardc_readonly_paths: Vec::new(),
                shardc_rw_dirs: Vec::new(),
                shardc_staging_dir: None,
                daemon_socket_path: None,
                daemon_socket_parent_dir: None,
                outer_path_entries: Vec::new(),
                allow_tier2: false,
                allow_failed_git_probe: false,
                private_jobserver_tokens: None,
            }
        };

        // 1. Clean zero-dep native artifact with host_fingerprint = Some(...) promotes to Tier 2
        //    and hits Tier 2 on Run 2 without re-executing.
        let meta_clean = sample_stub_meta("demo_pure_native", &"91".repeat(32));
        let env_clean = HashMap::new();
        let expected_t1_key = compute_tier1_manifest_key(&meta_clean, &env_clean, &[]).unwrap();
        let expected_t2_key = compute_tier2_manifest_key(
            &meta_clean,
            &env_clean,
            &[],
            &fp,
            &client_bin_dir,
            &self_exe,
        )
        .unwrap();
        assert_ne!(expected_t1_key, expected_t2_key);

        let raw_env_clean_1 = vec![(
            OsString::from("OUT_DIR"),
            out_clean_1.as_os_str().to_os_string(),
        )];
        let backend = PromoteMockBackend::default();
        let code1 = run_build_script_trampoline_with_backend(
            &backend,
            &meta_clean,
            &probe_exe,
            &probe_exe,
            &[],
            &manifest_dir,
            &out_clean_1,
            &manifest_dir,
            &env_clean,
            &raw_env_clean_1,
            &self_exe,
            &data_dir,
            &[],
            make_obs_cfg(&out_clean_1, &probe_exe),
            Some(&fp),
            &client_bin_dir,
        )
        .await
        .unwrap();
        assert_eq!(code1, 0);
        assert_eq!(*backend.publish_calls.lock().unwrap(), 1);
        assert_eq!(
            backend.events.lock().unwrap().as_slice(),
            &[
                BuildScriptTelemetryEvent::Miss,
                BuildScriptTelemetryEvent::Published,
            ]
        );
        {
            let manifests = backend.manifests.lock().unwrap();
            assert!(
                !manifests.contains_key(&expected_t1_key),
                "must NOT publish under tier1_key"
            );
            let t2_variants = manifests
                .get(&expected_t2_key)
                .expect("must publish under tier2_key");
            assert_eq!(t2_variants.len(), 1);
            let variant = decode_manifest_variant_zstd(&t2_variants[0]).unwrap();
            assert_eq!(
                variant.tier,
                crate::proto::BuildScriptTier::Tier2Observed as i32
            );
            assert!(variant.observed_external_deps.is_empty());

            let results = backend.results.lock().unwrap();
            assert_eq!(results.len(), 1);
            let res = results.values().next().unwrap();
            assert_eq!(res.tier, crate::proto::BuildScriptTier::Tier2Observed as i32);
        }

        // Run 2 hits Tier 2 without executing /bin/false.
        backend.events.lock().unwrap().clear();
        let raw_env_clean_2 = vec![(
            OsString::from("OUT_DIR"),
            out_clean_2.as_os_str().to_os_string(),
        )];
        let code2 = run_build_script_trampoline_with_backend(
            &backend,
            &meta_clean,
            Path::new("/bin/false"),
            Path::new("/bin/false"),
            &[],
            &manifest_dir,
            &out_clean_2,
            &manifest_dir,
            &env_clean,
            &raw_env_clean_2,
            &self_exe,
            &data_dir,
            &[],
            make_obs_cfg(&out_clean_2, Path::new("/bin/false")),
            Some(&fp),
            &client_bin_dir,
        )
        .await
        .unwrap();
        assert_eq!(code2, 0);
        assert_eq!(fs::read(out_clean_2.join("libpure.a")).unwrap(), b"!<arch>\n");
        assert_eq!(
            backend.events.lock().unwrap().as_slice(),
            &[BuildScriptTelemetryEvent::LocalHit]
        );

        // 2. Same pure build script with host_fingerprint = None (tier2_key == None)
        //    disqualifies with native_artifact_in_tier1 and does NOT publish.
        let backend_no_fp = PromoteMockBackend::default();
        let meta_no_fp = sample_stub_meta("demo_pure_native_nofp", &"92".repeat(32));
        let raw_env_no_fp = vec![(
            OsString::from("OUT_DIR"),
            out_no_fp.as_os_str().to_os_string(),
        )];
        let code_no_fp = run_build_script_trampoline_with_backend(
            &backend_no_fp,
            &meta_no_fp,
            &probe_exe,
            &probe_exe,
            &[],
            &manifest_dir,
            &out_no_fp,
            &manifest_dir,
            &env_clean,
            &raw_env_no_fp,
            &self_exe,
            &data_dir,
            &[],
            make_obs_cfg(&out_no_fp, &probe_exe),
            None,
            &client_bin_dir,
        )
        .await
        .unwrap();
        assert_eq!(code_no_fp, 0);
        assert_eq!(*backend_no_fp.publish_calls.lock().unwrap(), 0);
        assert_eq!(
            backend_no_fp.events.lock().unwrap().as_slice(),
            &[BuildScriptTelemetryEvent::Disqualified {
                reason: "native_artifact_in_tier1".to_string(),
            }]
        );

        // 3. Zero-dep build script writing a .a archive with OUT_DIR bytes with
        //    host_fingerprint = Some(...) promotes to Tier 2 scan and fails closed
        //    with native_artifact_path_leak and zero publishes.
        let backend_leak = PromoteMockBackend::default();
        let meta_leak = sample_stub_meta("demo_pure_native_leak", &"93".repeat(32));
        let mut env_leak = HashMap::new();
        env_leak.insert("LEAK_OUT_DIR".to_string(), "1".to_string());
        let raw_env_leak = vec![
            (OsString::from("LEAK_OUT_DIR"), OsString::from("1")),
            (
                OsString::from("OUT_DIR"),
                out_leak.as_os_str().to_os_string(),
            ),
        ];
        let code_leak = run_build_script_trampoline_with_backend(
            &backend_leak,
            &meta_leak,
            &probe_exe,
            &probe_exe,
            &[],
            &manifest_dir,
            &out_leak,
            &manifest_dir,
            &env_leak,
            &raw_env_leak,
            &self_exe,
            &data_dir,
            &[],
            make_obs_cfg(&out_leak, &probe_exe),
            Some(&fp),
            &client_bin_dir,
        )
        .await
        .unwrap();
        assert_eq!(code_leak, 0);
        assert_eq!(*backend_leak.publish_calls.lock().unwrap(), 0);
        assert_eq!(
            backend_leak.events.lock().unwrap().as_slice(),
            &[BuildScriptTelemetryEvent::Disqualified {
                reason: "native_artifact_path_leak".to_string(),
            }]
        );
    }

    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
    #[test]
    fn private_build_script_jobserver_tokens_scales_with_remote_c_compiles() {
        let remote_tokens = private_build_script_jobserver_tokens(true);
        assert!(
            (32..=64).contains(&remote_tokens),
            "expected remote_c_compiles=true tokens in 32..=64, got {remote_tokens}"
        );
        let local_tokens = private_build_script_jobserver_tokens(false);
        assert!(
            (1..=64).contains(&local_tokens),
            "expected remote_c_compiles=false tokens in 1..=64, got {local_tokens}"
        );
    }

    #[test]
    fn capture_and_replay_rewrites_private_tmp_dir_in_out_dir_text_files_while_rejecting_stdio_and_binary_leaks() {
        let tmp = TempDir::new().unwrap();
        let src_manifest = tmp.path().join("src/crate");
        let src_out = tmp.path().join("src/out");
        let dst_manifest = tmp.path().join("dst/crate");
        let dst_out = tmp.path().join("dst/out");
        let priv_dir = tmp.path().join("priv_tmp/run-1");
        for d in [&src_manifest, &src_out, &dst_manifest, &dst_out, &priv_dir] {
            fs::create_dir_all(d).unwrap();
        }
        let priv_canon = canonicalize_clean(&priv_dir).ok();
        let meta = sample_stub_meta("demo_tmp_rewrite", &"44".repeat(32));
        let env = HashMap::new();

        fs::create_dir_all(src_out.join("build")).unwrap();
        fs::write(
            src_out.join("build/config.log"),
            format!(
                "TMPDIR='{}'\nCARGO_MAKEFLAGS='-j --jobserver-auth=fifo:{}/.shardc-jobserver-fifo'\n",
                priv_dir.display(),
                priv_dir.display()
            ),
        )
        .unwrap();

        let literal_stdout = format!("cargo::rustc-env=LITERAL={TMP_PLACEHOLDER}\n");
        let CaptureBuildScriptOutcome::Captured {
            result,
            zstd_tree_bytes: zstd_blob,
            ..
        } = capture_tier1_build_script_result(
            &src_out,
            &src_manifest,
            &priv_dir,
            priv_canon.as_deref(),
            literal_stdout.as_bytes(),
            b"",
            &env,
            &meta,
        )
        .unwrap()
        else {
            panic!("capture with private_tmp_dir in OUT_DIR UTF-8 text should succeed");
        };

        assert!(
            result.rewrite_rel_paths.contains(&"build/config.log".to_string()),
            "expected build/config.log in rewrite_rel_paths, got {:?}",
            result.rewrite_rel_paths
        );

        let uncompressed = zstd::decode_all(zstd_blob.as_slice()).unwrap();
        let entries = decode_tree_bundle(&uncompressed, MAX_BUILD_SCRIPT_OUT_DIR_BYTES).unwrap();
        let config_log_data = entries
            .iter()
            .find_map(|e| match (&e.rel_path, &e.kind) {
                (p, TreeEntryKind::Regular { data, .. }) if p == "build/config.log" => Some(data),
                _ => None,
            })
            .expect("build/config.log must exist in canonical tree bundle");
        let config_log_str = std::str::from_utf8(config_log_data).unwrap();
        assert!(
            config_log_str.contains(TMP_PLACEHOLDER),
            "canonical config.log must contain {TMP_PLACEHOLDER}: {config_log_str}"
        );
        assert!(
            !config_log_str.contains(priv_dir.to_string_lossy().as_ref()),
            "canonical config.log must not contain raw priv_dir: {config_log_str}"
        );

        let (replayed_stdout, _replayed_stderr) =
            replay_build_script_result_atomic(&result, &zstd_blob, &dst_out, &dst_manifest, &env)
                .unwrap();
        assert_eq!(
            replayed_stdout,
            literal_stdout.as_bytes(),
            "literal {TMP_PLACEHOLDER} in canonical_stdout must NOT be rewritten on replay"
        );
        let replayed_log = fs::read_to_string(dst_out.join("build/config.log")).unwrap();
        let expected_tmp = lexical_normalize(&std::env::temp_dir());
        assert_eq!(
            replayed_log,
            format!(
                "TMPDIR='{}'\nCARGO_MAKEFLAGS='-j --jobserver-auth=fifo:{}/.shardc-jobserver-fifo'\n",
                expected_tmp.display(),
                expected_tmp.display()
            )
        );
        assert!(!replayed_log.contains(TMP_PLACEHOLDER));

        // 1. priv_dir leak in stderr still disqualifies with stdio_path_leak.
        assert!(matches!(
            capture_tier1_build_script_result(
                &src_out,
                &src_manifest,
                &priv_dir,
                priv_canon.as_deref(),
                b"",
                format!("tmp={}\n", priv_dir.display()).as_bytes(),
                &env,
                &meta,
            )
            .unwrap(),
            CaptureBuildScriptOutcome::Disqualified("stdio_path_leak")
        ));

        // 2. Unbounded prefix<priv_dir> in UTF-8 file still disqualifies with out_dir_path_leak.
        fs::write(
            src_out.join("leak.txt"),
            format!("prefix{}\n", priv_dir.display()),
        )
        .unwrap();
        assert!(matches!(
            capture_tier1_build_script_result(
                &src_out,
                &src_manifest,
                &priv_dir,
                priv_canon.as_deref(),
                b"",
                b"",
                &env,
                &meta,
            )
            .unwrap(),
            CaptureBuildScriptOutcome::Disqualified("out_dir_path_leak")
        ));
        fs::remove_file(src_out.join("leak.txt")).unwrap();

        // 3. priv_dir in non-UTF-8 .bin still disqualifies with out_dir_path_leak.
        let mut non_utf8 = vec![0xffu8; 64];
        non_utf8.extend_from_slice(priv_dir.as_os_str().as_encoded_bytes());
        non_utf8.push(0xfe);
        fs::write(src_out.join("data.bin"), &non_utf8).unwrap();
        assert!(matches!(
            capture_tier1_build_script_result(
                &src_out,
                &src_manifest,
                &priv_dir,
                priv_canon.as_deref(),
                b"",
                b"",
                &env,
                &meta,
            )
            .unwrap(),
            CaptureBuildScriptOutcome::Disqualified("out_dir_path_leak")
        ));
    }

    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
    #[test]
    fn private_build_script_jobserver_tokens_and_secure_tmpfs_parent() {
        assert_eq!(private_build_script_jobserver_tokens(true), 64);
        assert!(private_build_script_jobserver_tokens(false) >= 1);

        // SAFETY: `geteuid` is always safe to call and has no failure modes.
        let uid = unsafe { libc::geteuid() };

        // 1. Fresh creation produces existing dir with 0o700, and loosened permissions are repaired.
        let tmp = TempDir::new().unwrap();
        let base_ok = tmp.path().join("ok");
        fs::create_dir_all(&base_ok).unwrap();
        let created = try_prepare_secure_dir_in(&base_ok, uid).expect("fresh secure dir");
        let meta = fs::symlink_metadata(&created).unwrap();
        assert!(!meta.file_type().is_symlink() && meta.is_dir());
        assert_eq!(meta.permissions().mode() & 0o777, 0o700);

        for loose_mode in [0o755, 0o500] {
            fs::set_permissions(&created, fs::Permissions::from_mode(loose_mode)).unwrap();
            let repaired =
                try_prepare_secure_dir_in(&base_ok, uid).expect("repaired secure dir");
            assert_eq!(repaired, created);
            let recheck = fs::symlink_metadata(&repaired).unwrap();
            assert_eq!(recheck.permissions().mode() & 0o777, 0o700);
        }

        // 2. Pre-placed symlink returns None.
        let base_symlink = tmp.path().join("symlink_case");
        fs::create_dir_all(&base_symlink).unwrap();
        let symlink_target = tmp.path().join("target_dir");
        fs::create_dir_all(&symlink_target).unwrap();
        std::os::unix::fs::symlink(
            &symlink_target,
            base_symlink.join(format!("shardc-bs-tmp-{uid}")),
        )
        .unwrap();
        assert_eq!(try_prepare_secure_dir_in(&base_symlink, uid), None);

        // 3. Pre-placed regular file returns None.
        let base_file = tmp.path().join("file_case");
        fs::create_dir_all(&base_file).unwrap();
        fs::write(base_file.join(format!("shardc-bs-tmp-{uid}")), b"not-a-dir").unwrap();
        assert_eq!(try_prepare_secure_dir_in(&base_file, uid), None);

        // 4. resolve_observer_private_tmp_parent returns either data_dir/client/tmp or a
        //    non-symlink 0o700 directory under /tmp or /dev/shm.
        let tmp_data_dir = tmp.path().join("data");
        let resolved = resolve_observer_private_tmp_parent(&tmp_data_dir);
        let fallback = tmp_data_dir.join("client").join("tmp");
        if resolved != fallback {
            assert!(
                resolved.starts_with("/tmp") || resolved.starts_with("/dev/shm"),
                "expected tmpfs parent under /tmp or /dev/shm, got {}",
                resolved.display()
            );
            let rmeta = fs::symlink_metadata(&resolved).unwrap();
            assert!(!rmeta.file_type().is_symlink() && rmeta.is_dir());
            assert_eq!(rmeta.permissions().mode() & 0o777, 0o700);
        }
    }

    #[test]
    fn compress_and_hash_build_script_tree_mt_roundtrip_above_and_below_1mib() {
        let small = vec![b'a'; 4096];

        let mut large = Vec::with_capacity(1536 * 1024);
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        while large.len() < 1536 * 1024 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            large.extend_from_slice(&x.to_le_bytes());
        }

        for (idx, (input, expect_mt)) in [(&small, false), (&large, true)].into_iter().enumerate() {
            let compressed = compress_build_script_tree_zstd(input).unwrap();
            if expect_mt {
                assert!(
                    compressed.len() >= BUILD_SCRIPT_MT_ZSTD_MIN_BYTES,
                    "expected incompressible 1.5 MiB buffer to produce compressed output >= 1 MiB, got {}",
                    compressed.len()
                );
            }
            assert_eq!(
                hash_build_script_tree_blob(&compressed),
                blake3::hash(&compressed).to_hex().to_string()
            );

            let mut decoder = zstd::stream::read::Decoder::new(&compressed[..]).unwrap();
            decoder.window_log_max(22).unwrap();
            let mut decompressed = Vec::new();
            decoder.read_to_end(&mut decompressed).unwrap();
            assert_eq!(decompressed.len(), input.len());
            assert!(decompressed == *input, "roundtrip mismatch for case {idx}");
        }
    }

    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
    #[tokio::test]
    async fn trampoline_records_passive_build_script_hint_on_observed_exit_zero() {
        use std::sync::Mutex;

        use crate::client::build_script_hints::{BuildScriptHintRecord, compute_hint_key};
        use crate::client::daemon::{BuildScriptHitSource, BuildScriptTelemetryEvent};

        #[derive(Default)]
        struct HintMockBackend {
            recorded_hints: Mutex<Vec<(String, BuildScriptHintRecord)>>,
        }

        #[async_trait::async_trait]
        impl BuildScriptCacheBackend for HintMockBackend {
            async fn lookup_manifest(
                &self,
                _tier1_manifest_key: Option<&str>,
                _tier2_manifest_key: Option<&str>,
            ) -> anyhow::Result<ManifestLookupResult> {
                Ok(ManifestLookupResult {
                    tier1_variants_zstd: Vec::new(),
                    tier2_variants_zstd: Vec::new(),
                    cache_epoch: String::new(),
                    inline_fast_path: None,
                })
            }

            async fn fetch_result(
                &self,
                _cache_epoch: &str,
                _concrete_key: &str,
            ) -> anyhow::Result<
                Option<(
                    crate::proto::BuildScriptResult,
                    Vec<u8>,
                    BuildScriptHitSource,
                )>,
            > {
                Ok(None)
            }

            async fn publish(
                &self,
                _cache_epoch: &str,
                _manifest_key: &str,
                _variant_zstd: Vec<u8>,
                _concrete_key: &str,
                _result: crate::proto::BuildScriptResult,
                _zstd_tree_bytes: Vec<u8>,
            ) -> anyhow::Result<(bool, bool)> {
                Ok((false, false))
            }

            async fn record_event(&self, _event: BuildScriptTelemetryEvent) {}

            async fn record_hint(&self, hint_key: String, hint: BuildScriptHintRecord) {
                self.recorded_hints.lock().unwrap().push((hint_key, hint));
            }

            async fn hash_files(&self, paths: &[PathBuf]) -> anyhow::Result<Vec<Option<String>>> {
                Ok(vec![None; paths.len()])
            }

            async fn get_host_glibc(&self) -> anyhow::Result<Option<(u32, u32)>> {
                Ok(None)
            }
        }

        let tmp = TempDir::new().unwrap();
        let manifest_dir = tmp.path().join("crate");
        let priv_dir = tmp.path().join("priv");
        let out_ok = tmp.path().join("out_ok");
        let out_nonzero = tmp.path().join("out_nonzero");
        let out_err = tmp.path().join("out_err");
        for d in [&manifest_dir, &priv_dir, &out_ok, &out_nonzero, &out_err] {
            fs::create_dir_all(d).unwrap();
        }

        let probe_rs = tmp.path().join("hint_probe.rs");
        let probe_exe = tmp.path().join("hint_probe");
        fs::write(
            &probe_rs,
            r#"
use std::{fs, path::PathBuf, thread, time::Duration};
fn main() {
    match std::env::var("TEST_MODE").as_deref() {
        Ok("exit_zero") => {
            thread::sleep(Duration::from_millis(5));
            let out = PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
            let manifest = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap());
            fs::write(out.join("libfoo.a"), b"archive").unwrap();
            println!("cargo:rustc-cfg=demo_cfg");
            println!("cargo:rustc-link-search=native={}/lib", out.display());
            println!("cargo:include={}/include", manifest.display());
            println!("cargo:warning=ignored warning");
            println!("cargo:rerun-if-changed=build.rs");
        }
        Ok("exit_nonzero") => {
            println!("cargo:rustc-cfg=should_not_record");
            std::process::exit(1);
        }
        Ok("cargo_error") => {
            println!("cargo::rustc-cfg=before_err");
            println!("cargo::error=synthetic failure");
        }
        _ => panic!("unknown TEST_MODE"),
    }
}
"#,
        )
        .unwrap();
        let rustc_out = std::process::Command::new("rustc")
            .arg(&probe_rs)
            .arg("-o")
            .arg(&probe_exe)
            .output()
            .unwrap();
        assert!(
            rustc_out.status.success(),
            "failed to compile hint_probe: {}",
            String::from_utf8_lossy(&rustc_out.stderr)
        );

        let self_exe = tmp.path().join("shardc");
        let data_dir = tmp.path().join("data");
        let client_bin_dir = data_dir.join("client").join("bin");
        let meta = sample_stub_meta("demo_hint_crate", &"44".repeat(32));
        let backend = HintMockBackend::default();

        let make_obs_cfg = |out_dir: &Path| crate::client::build_script_observer::ObserverConfig {
            manifest_dir: manifest_dir.clone(),
            out_dir: out_dir.to_path_buf(),
            private_tmp_parent: priv_dir.clone(),
            real_binary_path: probe_exe.clone(),
            rustc_sysroot: None,
            cargo_host_target_lib_dirs: Vec::new(),
            relocatable_dep_roots: Vec::new(),
            shardc_readonly_paths: Vec::new(),
            shardc_rw_dirs: Vec::new(),
            shardc_staging_dir: None,
            daemon_socket_path: None,
            daemon_socket_parent_dir: None,
            outer_path_entries: Vec::new(),
            allow_tier2: false,
            allow_failed_git_probe: false,
            private_jobserver_tokens: None,
        };

        // 1. Exit 0 records canonicalized directives, non-zero duration, and has_rs_files_in_out_dir == false.
        let mut env_ok = HashMap::new();
        env_ok.insert("TEST_MODE".to_string(), "exit_zero".to_string());
        env_ok.insert(
            "OUT_DIR".to_string(),
            out_ok.to_string_lossy().into_owned(),
        );
        env_ok.insert(
            "CARGO_MANIFEST_DIR".to_string(),
            manifest_dir.to_string_lossy().into_owned(),
        );
        let raw_ok = vec![
            (OsString::from("TEST_MODE"), OsString::from("exit_zero")),
            (OsString::from("OUT_DIR"), out_ok.as_os_str().to_os_string()),
            (
                OsString::from("CARGO_MANIFEST_DIR"),
                manifest_dir.as_os_str().to_os_string(),
            ),
        ];
        let code_ok = run_build_script_trampoline_with_backend(
            &backend,
            &meta,
            &probe_exe,
            &probe_exe,
            &[],
            &manifest_dir,
            &out_ok,
            &manifest_dir,
            &env_ok,
            &raw_ok,
            &self_exe,
            &data_dir,
            &[],
            make_obs_cfg(&out_ok),
            None,
            &client_bin_dir,
        )
        .await
        .unwrap();
        assert_eq!(code_ok, 0);
        {
            let hints = backend.recorded_hints.lock().unwrap();
            assert_eq!(hints.len(), 1);
            let (recorded_key, hint) = &hints[0];
            assert_eq!(recorded_key, &compute_hint_key(&meta, &env_ok));
            assert_eq!(
                hint.canonical_directives,
                vec![
                    "cargo:rustc-cfg=demo_cfg".to_string(),
                    "cargo:rustc-link-search=native=/__shardc__/out/lib".to_string(),
                    "cargo:include=/__shardc__/src/include".to_string(),
                ]
            );
            assert!(!hint.has_rs_files_in_out_dir);
            assert!(!hint.poisoned);
            assert!(
                hint.observed_duration_ms > 0,
                "expected non-zero observed_duration_ms, got {}",
                hint.observed_duration_ms
            );
        }

        // 2. Non-zero exit does not record a hint.
        backend.recorded_hints.lock().unwrap().clear();
        let mut env_nz = HashMap::new();
        env_nz.insert("TEST_MODE".to_string(), "exit_nonzero".to_string());
        let raw_nz = vec![(OsString::from("TEST_MODE"), OsString::from("exit_nonzero"))];
        let code_nz = run_build_script_trampoline_with_backend(
            &backend,
            &meta,
            &probe_exe,
            &probe_exe,
            &[],
            &manifest_dir,
            &out_nonzero,
            &manifest_dir,
            &env_nz,
            &raw_nz,
            &self_exe,
            &data_dir,
            &[],
            make_obs_cfg(&out_nonzero),
            None,
            &client_bin_dir,
        )
        .await
        .unwrap();
        assert_eq!(code_nz, 1);
        assert!(backend.recorded_hints.lock().unwrap().is_empty());

        // 3. cargo::error= directive does not record a hint even on exit 0.
        let mut env_err = HashMap::new();
        env_err.insert("TEST_MODE".to_string(), "cargo_error".to_string());
        let raw_err = vec![(OsString::from("TEST_MODE"), OsString::from("cargo_error"))];
        let code_err = run_build_script_trampoline_with_backend(
            &backend,
            &meta,
            &probe_exe,
            &probe_exe,
            &[],
            &manifest_dir,
            &out_err,
            &manifest_dir,
            &env_err,
            &raw_err,
            &self_exe,
            &data_dir,
            &[],
            make_obs_cfg(&out_err),
            None,
            &client_bin_dir,
        )
        .await
        .unwrap();
        assert_eq!(code_err, 0);
        assert!(backend.recorded_hints.lock().unwrap().is_empty());
    }

    #[test]
    fn collect_dep_env_paths_extracts_absolute_dep_vars_only() {
        let raw_env = vec![
            (
                OsString::from("DEP_FOO_INCLUDE"),
                OsString::from("/tmp/target/debug/build/foo-123/out/include"),
            ),
            (
                OsString::from("DEP_FOO_ROOT"),
                OsString::from("/tmp/target/debug/build/foo-123/out"),
            ),
            // Duplicate path should be deduplicated.
            (
                OsString::from("DEP_FOO_DUP"),
                OsString::from("/tmp/target/debug/build/foo-123/out/include"),
            ),
            // Non-path or relative values must be ignored.
            (OsString::from("DEP_FOO_VERSION"), OsString::from("1.2.3")),
            (OsString::from("DEP_FOO_REL"), OsString::from("relative/path")),
            (OsString::from("DEP_FOO_EMPTY"), OsString::from("")),
            // Non-DEP_ env vars with absolute paths must be ignored.
            (
                OsString::from("OUT_DIR"),
                OsString::from("/tmp/target/debug/build/bar-456/out"),
            ),
            (
                OsString::from("CARGO_MANIFEST_DIR"),
                OsString::from("/tmp/crate"),
            ),
        ];

        assert_eq!(
            collect_dep_env_paths(&raw_env),
            vec![
                PathBuf::from("/tmp/target/debug/build/foo-123/out/include"),
                PathBuf::from("/tmp/target/debug/build/foo-123/out"),
            ]
        );
    }

    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
    #[tokio::test]
    async fn trampoline_speculative_early_return_emits_materialized_directives_and_respects_poison() {
        use std::sync::Mutex;

        use crate::client::build_script_hints::{
            BuildScriptHintRecord, SPECULATIVE_HINT_MIN_DURATION_MS, compute_hint_key,
            materialize_cargo_directives,
        };
        use crate::client::build_script_observer::{ObserverSupportStatus, probe_observer_support};
        use crate::client::build_script_speculative::InternalRunObservedRequest;
        use crate::client::daemon::{BuildScriptHitSource, BuildScriptTelemetryEvent};

        if probe_observer_support() != ObserverSupportStatus::Supported {
            return;
        }

        #[derive(Default)]
        struct SpecMockBackend {
            hints: Mutex<HashMap<String, BuildScriptHintRecord>>,
            started: Mutex<Vec<(String, PathBuf, String, Vec<String>, InternalRunObservedRequest)>>,
        }

        #[async_trait::async_trait]
        impl BuildScriptCacheBackend for SpecMockBackend {
            async fn lookup_manifest(
                &self,
                _tier1_manifest_key: Option<&str>,
                _tier2_manifest_key: Option<&str>,
            ) -> anyhow::Result<ManifestLookupResult> {
                Ok(ManifestLookupResult::default())
            }

            async fn fetch_result(
                &self,
                _cache_epoch: &str,
                _concrete_key: &str,
            ) -> anyhow::Result<
                Option<(
                    crate::proto::BuildScriptResult,
                    Vec<u8>,
                    BuildScriptHitSource,
                )>,
            > {
                Ok(None)
            }

            async fn publish(
                &self,
                _cache_epoch: &str,
                _manifest_key: &str,
                _variant_zstd: Vec<u8>,
                _concrete_key: &str,
                _result: crate::proto::BuildScriptResult,
                _zstd_tree_bytes: Vec<u8>,
            ) -> anyhow::Result<(bool, bool)> {
                Ok((false, false))
            }

            async fn record_event(&self, _event: BuildScriptTelemetryEvent) {}

            async fn lookup_hint(&self, hint_key: &str) -> Option<BuildScriptHintRecord> {
                self.hints.lock().unwrap().get(hint_key).cloned()
            }

            async fn start_speculative(
                &self,
                build_id: String,
                canonical_out_dir: PathBuf,
                hint_key: String,
                predicted_canonical_directives: Vec<String>,
                req: InternalRunObservedRequest,
            ) -> anyhow::Result<bool> {
                self.started.lock().unwrap().push((
                    build_id,
                    canonical_out_dir,
                    hint_key,
                    predicted_canonical_directives,
                    req,
                ));
                Ok(true)
            }

            async fn hash_files(&self, paths: &[PathBuf]) -> anyhow::Result<Vec<Option<String>>> {
                Ok(vec![None; paths.len()])
            }

            async fn get_host_glibc(&self) -> anyhow::Result<Option<(u32, u32)>> {
                Ok(None)
            }
        }

        let tmp = TempDir::new().unwrap();
        let manifest_dir = tmp.path().join("crate");
        let priv_dir = tmp.path().join("priv");
        let out_day0 = tmp.path().join("out_day0");
        let out_stored = tmp.path().join("out_stored");
        let out_poisoned = tmp.path().join("out_poisoned");
        let out_disabled = tmp.path().join("out_disabled");
        for d in [
            &manifest_dir,
            &priv_dir,
            &out_day0,
            &out_stored,
            &out_poisoned,
            &out_disabled,
        ] {
            fs::create_dir_all(d).unwrap();
        }

        // Real probe binary writes a marker file to OUT_DIR and exits 42 if run synchronously.
        let probe_rs = tmp.path().join("spec_probe.rs");
        let probe_exe = tmp.path().join("spec_probe");
        fs::write(
            &probe_rs,
            r#"
use std::{fs, path::PathBuf};
fn main() {
    let out = PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    fs::write(out.join("ran_sync"), b"1").unwrap();
    std::process::exit(42);
}
"#,
        )
        .unwrap();
        let rustc_out = std::process::Command::new("rustc")
            .arg(&probe_rs)
            .arg("-o")
            .arg(&probe_exe)
            .output()
            .unwrap();
        assert!(
            rustc_out.status.success(),
            "failed to compile spec_probe: {}",
            String::from_utf8_lossy(&rustc_out.stderr)
        );

        let self_exe = tmp.path().join("shardc");
        let data_dir = tmp.path().join("data");
        let client_bin_dir = data_dir.join("client").join("bin");

        let make_obs_cfg = |out_dir: &Path| crate::client::build_script_observer::ObserverConfig {
            manifest_dir: manifest_dir.clone(),
            out_dir: out_dir.to_path_buf(),
            private_tmp_parent: priv_dir.clone(),
            real_binary_path: probe_exe.clone(),
            rustc_sysroot: None,
            cargo_host_target_lib_dirs: Vec::new(),
            relocatable_dep_roots: Vec::new(),
            shardc_readonly_paths: Vec::new(),
            shardc_rw_dirs: Vec::new(),
            shardc_staging_dir: None,
            daemon_socket_path: None,
            daemon_socket_parent_dir: None,
            outer_path_entries: Vec::new(),
            allow_tier2: false,
            allow_failed_git_probe: false,
            private_jobserver_tokens: Some(4),
        };

        let make_env = |out_dir: &Path, spec_flag: &str| {
            let mut env = HashMap::new();
            env.insert("SHARDC_BUILD_ID".to_string(), "bld-spec-test".to_string());
            env.insert(
                "SHARDC_SPECULATIVE_BUILD_SCRIPTS".to_string(),
                spec_flag.to_string(),
            );
            env.insert(
                "TARGET".to_string(),
                "x86_64-unknown-linux-gnu".to_string(),
            );
            env.insert("HOST".to_string(), "x86_64-unknown-linux-gnu".to_string());
            env.insert(
                "OUT_DIR".to_string(),
                out_dir.to_string_lossy().into_owned(),
            );
            env.insert(
                "CARGO_MANIFEST_DIR".to_string(),
                manifest_dir.to_string_lossy().into_owned(),
            );
            let raw: Vec<(OsString, OsString)> = env
                .iter()
                .map(|(k, v)| (OsString::from(k), OsString::from(v)))
                .collect();
            (env, raw)
        };

        // 1. Day-0 tikv-jemalloc-sys seed triggers speculative early return (exit 0, probe never runs sync).
        let mut jemalloc_meta = sample_stub_meta("tikv-jemalloc-sys", &"55".repeat(32));
        jemalloc_meta.crate_version = "0.6.0+5.3.0-patched".to_string();
        let backend = SpecMockBackend::default();
        let (env_day0, raw_day0) = make_env(&out_day0, "1");
        let code_day0 = run_build_script_trampoline_with_backend(
            &backend,
            &jemalloc_meta,
            &probe_exe,
            &probe_exe,
            &[],
            &manifest_dir,
            &out_day0,
            &manifest_dir,
            &env_day0,
            &raw_day0,
            &self_exe,
            &data_dir,
            &[],
            make_obs_cfg(&out_day0),
            None,
            &client_bin_dir,
        )
        .await
        .unwrap();
        assert_eq!(code_day0, 0);
        assert!(!out_day0.join("ran_sync").exists());
        {
            let started = backend.started.lock().unwrap();
            assert_eq!(started.len(), 1);
            assert_eq!(started[0].0, "bld-spec-test");
            assert_eq!(started[0].1, canonicalize_clean(&out_day0).unwrap());
            assert_eq!(started[0].2, compute_hint_key(&jemalloc_meta, &env_day0));
            assert!(
                materialize_cargo_directives(&started[0].3, &out_day0, &manifest_dir, &env_day0)
                    .is_some()
            );
            assert_eq!(started[0].4.private_jobserver_tokens, 4);
        }

        // 2. Stored non-poisoned hint triggers speculative early return with materialized directives.
        backend.started.lock().unwrap().clear();
        let stored_meta = sample_stub_meta("custom-slow-sys", &"66".repeat(32));
        let (env_stored, raw_stored) = make_env(&out_stored, "1");
        let stored_key = compute_hint_key(&stored_meta, &env_stored);
        let canonical_directives = vec![
            "cargo:rustc-cfg=spec_hint_active".to_string(),
            "cargo:rustc-link-search=native=/__shardc__/out/lib".to_string(),
        ];
        backend.hints.lock().unwrap().insert(
            stored_key.clone(),
            BuildScriptHintRecord {
                canonical_directives: canonical_directives.clone(),
                observed_duration_ms: SPECULATIVE_HINT_MIN_DURATION_MS,
                has_rs_files_in_out_dir: false,
                poisoned: false,
            },
        );
        let code_stored = run_build_script_trampoline_with_backend(
            &backend,
            &stored_meta,
            &probe_exe,
            &probe_exe,
            &[],
            &manifest_dir,
            &out_stored,
            &manifest_dir,
            &env_stored,
            &raw_stored,
            &self_exe,
            &data_dir,
            &[],
            make_obs_cfg(&out_stored),
            None,
            &client_bin_dir,
        )
        .await
        .unwrap();
        assert_eq!(code_stored, 0);
        assert!(!out_stored.join("ran_sync").exists());
        {
            let started = backend.started.lock().unwrap();
            assert_eq!(started.len(), 1);
            assert_eq!(started[0].2, stored_key);
            assert_eq!(started[0].3, canonical_directives);
            assert_eq!(
                materialize_cargo_directives(&started[0].3, &out_stored, &manifest_dir, &env_stored)
                    .unwrap(),
                vec![
                    "cargo:rustc-cfg=spec_hint_active".to_string(),
                    format!("cargo:rustc-link-search=native={}/lib", out_stored.display()),
                ]
            );
        }

        // 3. Poisoned stored hint blocks Day-0 seed fallback and falls through to synchronous run_observed.
        backend.started.lock().unwrap().clear();
        let (env_poisoned, raw_poisoned) = make_env(&out_poisoned, "1");
        let poisoned_key = compute_hint_key(&jemalloc_meta, &env_poisoned);
        backend.hints.lock().unwrap().insert(
            poisoned_key,
            BuildScriptHintRecord {
                canonical_directives: vec!["cargo:rustc-cfg=stale".to_string()],
                observed_duration_ms: SPECULATIVE_HINT_MIN_DURATION_MS,
                has_rs_files_in_out_dir: false,
                poisoned: true,
            },
        );
        let code_poisoned = run_build_script_trampoline_with_backend(
            &backend,
            &jemalloc_meta,
            &probe_exe,
            &probe_exe,
            &[],
            &manifest_dir,
            &out_poisoned,
            &manifest_dir,
            &env_poisoned,
            &raw_poisoned,
            &self_exe,
            &data_dir,
            &[],
            make_obs_cfg(&out_poisoned),
            None,
            &client_bin_dir,
        )
        .await
        .unwrap();
        assert_eq!(code_poisoned, 42);
        assert!(out_poisoned.join("ran_sync").exists());
        assert!(backend.started.lock().unwrap().is_empty());

        // 4. SHARDC_SPECULATIVE_BUILD_SCRIPTS=0 skips speculation even when Day-0 seed matches.
        backend.started.lock().unwrap().clear();
        let (env_disabled, raw_disabled) = make_env(&out_disabled, "0");
        let code_disabled = run_build_script_trampoline_with_backend(
            &backend,
            &jemalloc_meta,
            &probe_exe,
            &probe_exe,
            &[],
            &manifest_dir,
            &out_disabled,
            &manifest_dir,
            &env_disabled,
            &raw_disabled,
            &self_exe,
            &data_dir,
            &[],
            make_obs_cfg(&out_disabled),
            None,
            &client_bin_dir,
        )
        .await
        .unwrap();
        assert_eq!(code_disabled, 42);
        assert!(out_disabled.join("ran_sync").exists());
        assert!(backend.started.lock().unwrap().is_empty());
    }

    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
    #[test]
    fn build_internal_run_observed_request_populates_publish_context() {
        use crate::client::build_script_observer::{ObservedCommand, ObserverConfig};
        use crate::client::build_script_speculative::InternalRunObservedPublishContext;

        let tmp = TempDir::new().unwrap();
        let observer_cfg = ObserverConfig {
            manifest_dir: tmp.path().join("manifest"),
            out_dir: tmp.path().join("out"),
            private_tmp_parent: tmp.path().join("priv"),
            real_binary_path: tmp.path().join("real_bin"),
            rustc_sysroot: Some(tmp.path().join("sysroot")),
            cargo_host_target_lib_dirs: Vec::new(),
            relocatable_dep_roots: Vec::new(),
            shardc_readonly_paths: Vec::new(),
            shardc_rw_dirs: Vec::new(),
            shardc_staging_dir: Some(tmp.path().join("staging")),
            daemon_socket_path: Some(tmp.path().join("daemon.sock")),
            daemon_socket_parent_dir: Some(tmp.path().to_path_buf()),
            outer_path_entries: Vec::new(),
            allow_tier2: true,
            allow_failed_git_probe: false,
            private_jobserver_tokens: Some(4),
        };
        let obs_cmd = ObservedCommand {
            program: observer_cfg.real_binary_path.clone(),
            args: vec![OsString::from("--flag")],
            current_dir: observer_cfg.manifest_dir.clone(),
            env: vec![(OsString::from("FOO"), OsString::from("bar"))],
        };
        let meta = sample_stub_meta("tikv-jemalloc-sys", &"ab".repeat(32));
        let pub_ctx = InternalRunObservedPublishContext {
            cache_epoch: "epoch-7".to_string(),
            tier1_key: Some("t1-abc".to_string()),
            tier2_key: Some("t2-def".to_string()),
            meta: meta.clone(),
            self_exe: tmp.path().join("shardc"),
            data_dir: tmp.path().join("data"),
            coordinator_url: "https://coord.test".to_string(),
            staging_dir: tmp.path().join("staging"),
            async_publish: true,
            local_ac_enabled: false,
        };

        let req = build_internal_run_observed_request(&observer_cfg, &obs_cmd, Some(pub_ctx))
            .expect("request should build");
        let got = req.publish.expect("publish context should be populated");
        assert_eq!(got.cache_epoch, "epoch-7");
        assert_eq!(got.tier1_key.as_deref(), Some("t1-abc"));
        assert_eq!(got.tier2_key.as_deref(), Some("t2-def"));
        assert_eq!(got.meta.crate_name, meta.crate_name);
        assert_eq!(got.coordinator_url, "https://coord.test");
        assert_eq!(got.staging_dir, tmp.path().join("staging"));
        assert!(got.async_publish);
        assert!(!got.local_ac_enabled);
    }

    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
    #[tokio::test]
    async fn speculative_internal_run_observed_publishes_on_exit_zero_and_skips_on_nonzero() {
        use std::collections::BTreeSet;
        use std::sync::Mutex;

        use crate::client::build_script_observer::{
            ObservedOutcome, ObservedRun, ObservedTier, ObserverStats,
        };
        use crate::client::daemon::{BuildScriptHitSource, BuildScriptTelemetryEvent};

        #[derive(Default)]
        struct PublishMockBackend {
            published: Mutex<Vec<(String, String, String)>>,
            events: Mutex<Vec<BuildScriptTelemetryEvent>>,
        }

        #[async_trait::async_trait]
        impl BuildScriptCacheBackend for PublishMockBackend {
            async fn lookup_manifest(
                &self,
                _tier1_manifest_key: Option<&str>,
                _tier2_manifest_key: Option<&str>,
            ) -> anyhow::Result<ManifestLookupResult> {
                Ok(ManifestLookupResult::default())
            }

            async fn fetch_result(
                &self,
                _cache_epoch: &str,
                _concrete_key: &str,
            ) -> anyhow::Result<
                Option<(
                    crate::proto::BuildScriptResult,
                    Vec<u8>,
                    BuildScriptHitSource,
                )>,
            > {
                Ok(None)
            }

            async fn publish(
                &self,
                cache_epoch: &str,
                manifest_key: &str,
                _variant_zstd: Vec<u8>,
                concrete_key: &str,
                _result: crate::proto::BuildScriptResult,
                _zstd_tree_bytes: Vec<u8>,
            ) -> anyhow::Result<(bool, bool)> {
                self.published.lock().unwrap().push((
                    cache_epoch.to_string(),
                    manifest_key.to_string(),
                    concrete_key.to_string(),
                ));
                Ok((true, true))
            }

            async fn record_event(&self, event: BuildScriptTelemetryEvent) {
                self.events.lock().unwrap().push(event);
            }

            async fn hash_files(&self, paths: &[PathBuf]) -> anyhow::Result<Vec<Option<String>>> {
                Ok(vec![None; paths.len()])
            }

            async fn get_host_glibc(&self) -> anyhow::Result<Option<(u32, u32)>> {
                Ok(None)
            }
        }

        let tmp = TempDir::new().unwrap();
        let manifest_dir = tmp.path().join("manifest");
        let out_dir = tmp.path().join("out");
        let priv_dir = tmp.path().join("priv_tmp");
        let self_exe = tmp.path().join("shardc");
        let data_dir = tmp.path().join("data");
        fs::create_dir_all(&manifest_dir).unwrap();
        fs::create_dir_all(&out_dir).unwrap();
        fs::create_dir_all(&priv_dir).unwrap();
        fs::write(out_dir.join("marker.txt"), b"ok").unwrap();

        let meta = sample_stub_meta("tikv-jemalloc-sys", &"cd".repeat(32));
        let mut env = HashMap::new();
        env.insert(
            "OUT_DIR".to_string(),
            out_dir.to_string_lossy().into_owned(),
        );
        env.insert(
            "CARGO_MANIFEST_DIR".to_string(),
            manifest_dir.to_string_lossy().into_owned(),
        );
        let raw_env: Vec<(OsString, OsString)> = env
            .iter()
            .map(|(k, v)| (OsString::from(k), OsString::from(v)))
            .collect();

        let ok_run = ObservedRun {
            exit_code: 0,
            stdout: b"cargo:rustc-cfg=spec_pub\n".to_vec(),
            stderr: Vec::new(),
            private_tmp_dir: priv_dir.clone(),
            private_tmp_dir_canonical: None,
            outcome: ObservedOutcome::Qualified {
                tier: ObservedTier::Tier1Portable,
                external_deps: BTreeSet::new(),
            },
            stats: ObserverStats::default(),
        };

        let backend_ok = PublishMockBackend::default();
        publish_observed_build_script_run(
            &backend_ok,
            "epoch-1",
            Some("tier1-key-1"),
            Some("tier2-key-1"),
            &out_dir,
            &manifest_dir,
            &ok_run,
            &env,
            &raw_env,
            &meta,
            &self_exe,
            &data_dir,
            std::time::Instant::now(),
        )
        .await;

        let published = backend_ok.published.lock().unwrap();
        assert_eq!(published.len(), 1);
        assert_eq!(published[0].0, "epoch-1");
        assert_eq!(published[0].1, "tier1-key-1");

        let fail_run = ObservedRun {
            exit_code: 1,
            stdout: Vec::new(),
            stderr: b"boom\n".to_vec(),
            private_tmp_dir: priv_dir,
            private_tmp_dir_canonical: None,
            outcome: ObservedOutcome::Qualified {
                tier: ObservedTier::Tier1Portable,
                external_deps: BTreeSet::new(),
            },
            stats: ObserverStats::default(),
        };

        let backend_fail = PublishMockBackend::default();
        publish_observed_build_script_run(
            &backend_fail,
            "epoch-1",
            Some("tier1-key-1"),
            Some("tier2-key-1"),
            &out_dir,
            &manifest_dir,
            &fail_run,
            &env,
            &raw_env,
            &meta,
            &self_exe,
            &data_dir,
            std::time::Instant::now(),
        )
        .await;

        assert!(backend_fail.published.lock().unwrap().is_empty());
        let events = backend_fail.events.lock().unwrap();
        assert!(events.iter().any(|e| matches!(
            e,
            BuildScriptTelemetryEvent::Disqualified { reason } if reason == "non_zero_exit"
        )));
    }
}
