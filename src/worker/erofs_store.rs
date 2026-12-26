use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::Context;
use tokio::sync::broadcast;

use crate::worker::toolchain::DiscoveredToolchain;

pub const STUB_EROFS_FILENAME: &str = "stub.erofs";
pub const EROFS_HASH_DOMAIN: &[u8] = b"shardc-erofs-tc-v1\0";

const MKFS_EROFS_FALLBACK_PATHS: &[&str] = &[
    "/usr/bin/mkfs.erofs",
    "/usr/sbin/mkfs.erofs",
    "/sbin/mkfs.erofs",
];
const GC_UNMOUNT_CHANNEL_CAPACITY: usize = 256;

/// Validates that `hash` is a strict 64-character lowercase hexadecimal digest.
pub fn is_valid_erofs_hash(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Returns the canonical lookup key for a discovered toolchain:
/// `rustup_toolchain_name` when present and non-empty, otherwise
/// `std::fs::canonicalize(sysroot).unwrap_or_else(|_| sysroot.to_path_buf())`
/// (falling back to `rustc_bin` if `sysroot()` is `None`).
pub fn canonical_toolchain_key(tc: &DiscoveredToolchain) -> String {
    if let Some(name) = tc.rustup_toolchain_name.as_deref()
        && !name.is_empty()
    {
        return name.to_string();
    }
    let path = tc.sysroot().unwrap_or(tc.rustc_bin.as_path());
    std::fs::canonicalize(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .into_owned()
}

fn feed_length_prefixed(hasher: &mut blake3::Hasher, value: &str) {
    hasher.update(&(value.len() as u64).to_le_bytes());
    hasher.update(value.as_bytes());
}

/// Computes the deterministic 64-hex BLAKE3 content hash for a toolchain's EROFS image.
/// Incorporates: `EROFS_HASH_DOMAIN`, `canonical_toolchain_key(tc)`, `rustc_release`,
/// `commit_hash`, `host_triple`, `llvm_version`, target count + sorted+deduped `target_triples`,
/// `cranelift_supported`, and `clippy_supported`.
pub fn compute_toolchain_erofs_hash(tc: &DiscoveredToolchain) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(EROFS_HASH_DOMAIN);

    let canonical_key = canonical_toolchain_key(tc);
    feed_length_prefixed(&mut hasher, &canonical_key);
    feed_length_prefixed(&mut hasher, &tc.info.rustc_release);
    feed_length_prefixed(&mut hasher, &tc.info.commit_hash);
    feed_length_prefixed(&mut hasher, &tc.info.host_triple);
    feed_length_prefixed(&mut hasher, &tc.info.llvm_version);

    let mut targets = tc.info.target_triples.clone();
    targets.sort();
    targets.dedup();
    hasher.update(&(targets.len() as u64).to_le_bytes());
    for target in &targets {
        feed_length_prefixed(&mut hasher, target);
    }

    hasher.update(&[u8::from(tc.info.cranelift_supported)]);
    hasher.update(&[u8::from(tc.info.clippy_supported)]);

    hasher.finalize().to_hex().to_string()
}

/// Abstraction for packing a directory into a read-only EROFS file (injectable for tests).
pub trait ErofsPacker: Send + Sync {
    fn pack_dir(&self, source_dir: &Path, output_file: &Path) -> anyhow::Result<()>;
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn find_executable_in_path_env(name: &Path, path_env: &OsStr) -> Option<PathBuf> {
    for dir in std::env::split_paths(path_env) {
        let candidate = dir.join(name);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn find_executable_in_path(name: &Path) -> Option<PathBuf> {
    let path_env = std::env::var_os("PATH")?;
    find_executable_in_path_env(name, &path_env)
}

/// Production `mkfs.erofs` packer invoking
/// `mkfs.erofs -zlz4hc -T 0 -U 00000000-0000-0000-0000-000000000000 --all-root <out> <src>`.
#[derive(Debug, Clone)]
pub struct MkfsErofsPacker {
    mkfs_bin: PathBuf,
}

impl MkfsErofsPacker {
    /// Resolves and verifies the `mkfs.erofs` binary.
    pub fn probe(explicit_path: Option<&Path>) -> anyhow::Result<Self> {
        let candidate = match explicit_path {
            Some(path) => {
                if path.as_os_str().is_empty() {
                    anyhow::bail!("mkfs_erofs_path must not be empty");
                }
                if path.components().count() == 1 && !path.is_absolute() {
                    find_executable_in_path(path).ok_or_else(|| {
                        anyhow::anyhow!(
                            "mkfs.erofs not found at {:?} on PATH; install erofs-utils or set --mkfs-erofs-path",
                            path
                        )
                    })?
                } else {
                    path.to_path_buf()
                }
            }
            None => find_executable_in_path(Path::new("mkfs.erofs"))
                .or_else(|| {
                    MKFS_EROFS_FALLBACK_PATHS
                        .iter()
                        .map(Path::new)
                        .find(|p| is_executable_file(p))
                        .map(Path::to_path_buf)
                })
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "mkfs.erofs not found; install erofs-utils or set --mkfs-erofs-path"
                    )
                })?,
        };

        let canon = std::fs::canonicalize(&candidate).with_context(|| {
            format!(
                "mkfs.erofs not found; install erofs-utils or set --mkfs-erofs-path (failed to resolve {})",
                candidate.display()
            )
        })?;
        anyhow::ensure!(
            is_executable_file(&canon),
            "mkfs.erofs not found; install erofs-utils or set --mkfs-erofs-path ({} is not an executable regular file)",
            canon.display()
        );
        Ok(Self { mkfs_bin: canon })
    }

    pub fn new(mkfs_bin: PathBuf) -> Self {
        Self { mkfs_bin }
    }

    pub fn mkfs_bin(&self) -> &Path {
        &self.mkfs_bin
    }
}

impl ErofsPacker for MkfsErofsPacker {
    fn pack_dir(&self, source_dir: &Path, output_file: &Path) -> anyhow::Result<()> {
        anyhow::ensure!(
            source_dir.is_dir(),
            "EROFS source directory does not exist or is not a directory: {}",
            source_dir.display()
        );
        let output = std::process::Command::new(&self.mkfs_bin)
            .arg("-zlz4hc")
            .arg("-T")
            .arg("0")
            .arg("-U")
            .arg("00000000-0000-0000-0000-000000000000")
            .arg("--all-root")
            .arg(output_file)
            .arg(source_dir)
            .output()
            .with_context(|| format!("failed to execute {}", self.mkfs_bin.display()))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            anyhow::bail!(
                "mkfs.erofs failed (status {:?}): stderr={}, stdout={}",
                output.status.code(),
                stderr.trim(),
                stdout.trim()
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErofsToolchainImage {
    pub canonical_name: String,
    pub hash: String,
    pub path: PathBuf,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErofsPackOutcome {
    pub image: ErofsToolchainImage,
    /// `true` if packed from sysroot now; `false` if reused from disk (0ms AMI fast path).
    pub packed: bool,
    /// Previous hash for `canonical_name` superseded by this update, if any.
    pub superseded_hash: Option<String>,
    /// GC action taken on `superseded_hash`, if it is no longer referenced by any active toolchain.
    pub superseded_gc: Option<ErofsGcAction>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErofsGcAction {
    UnlinkedImmediately { hash: String },
    PendingUnmount { hash: String, active_mounts: usize },
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ErofsReconcileReport {
    pub reused_count: usize,
    pub packed_count: usize,
    pub unlinked_orphans: usize,
    pub swept_temp_files: usize,
    pub images: Vec<ErofsToolchainImage>,
}

struct ImageEntry {
    canonical_name: String,
    path: PathBuf,
    size_bytes: u64,
    mount_refcount: usize,
    pending_gc: bool,
}

#[derive(Default)]
struct StoreState {
    active_by_name: HashMap<String, String>,
    images: HashMap<String, ImageEntry>,
}

fn remove_file_ignore_not_found(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

fn is_hash_referenced_locked(state: &StoreState, hash: &str) -> bool {
    state.active_by_name.values().any(|h| h == hash)
}

fn mark_hash_for_gc_locked(
    state: &mut StoreState,
    hash: &str,
    gc_unmount_tx: &broadcast::Sender<String>,
) -> Option<ErofsGcAction> {
    let entry = state.images.get_mut(hash)?;
    if entry.mount_refcount == 0 {
        let path = entry.path.clone();
        state.images.remove(hash);
        let _ = remove_file_ignore_not_found(&path);
        Some(ErofsGcAction::UnlinkedImmediately {
            hash: hash.to_string(),
        })
    } else {
        entry.pending_gc = true;
        let active_mounts = entry.mount_refcount;
        let _ = gc_unmount_tx.send(hash.to_string());
        Some(ErofsGcAction::PendingUnmount {
            hash: hash.to_string(),
            active_mounts,
        })
    }
}

fn restore_pending_gc_if_unreferenced(state: &mut StoreState, hash: &str) {
    if !is_hash_referenced_locked(state, hash)
        && let Some(entry) = state.images.get_mut(hash)
    {
        if entry.mount_refcount == 0 {
            if let Some(removed) = state.images.remove(hash) {
                let _ = remove_file_ignore_not_found(&removed.path);
            }
        } else {
            entry.pending_gc = true;
        }
    }
}

fn rebind_active_toolchain_locked(
    state: &mut StoreState,
    canonical_name: &str,
    new_hash: &str,
    gc_unmount_tx: &broadcast::Sender<String>,
) -> (Option<String>, Option<ErofsGcAction>) {
    let prev = state
        .active_by_name
        .insert(canonical_name.to_string(), new_hash.to_string());
    let Some(old_hash) = prev else {
        return (None, None);
    };
    if old_hash == new_hash {
        return (None, None);
    }
    let gc = if !is_hash_referenced_locked(state, &old_hash) {
        mark_hash_for_gc_locked(state, &old_hash, gc_unmount_tx)
    } else {
        None
    };
    (Some(old_hash), gc)
}

/// RAII mount refcount guard held by a microVM while a toolchain EROFS image is attached.
/// Dropping the last guard on a `pending_gc` image unlinks `<hash>.erofs` automatically.
/// Implements manual `std::fmt::Debug` (displaying `hash`, `path`, `size_bytes`).
pub struct ErofsMountGuard {
    state: Arc<Mutex<StoreState>>,
    hash: String,
    path: PathBuf,
    size_bytes: u64,
}

impl ErofsMountGuard {
    pub fn hash(&self) -> &str {
        &self.hash
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn size_bytes(&self) -> u64 {
        self.size_bytes
    }
}

impl std::fmt::Debug for ErofsMountGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ErofsMountGuard")
            .field("hash", &self.hash)
            .field("path", &self.path)
            .field("size_bytes", &self.size_bytes)
            .finish()
    }
}

impl Drop for ErofsMountGuard {
    fn drop(&mut self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let should_unlink = if let Some(entry) = state.images.get_mut(&self.hash) {
            entry.mount_refcount = entry.mount_refcount.saturating_sub(1);
            entry.mount_refcount == 0 && entry.pending_gc
        } else {
            false
        };
        if should_unlink && let Some(entry) = state.images.remove(&self.hash) {
            let _ = remove_file_ignore_not_found(&entry.path);
        }
    }
}

/// Content-addressed EROFS toolchain image store with mount refcounting and deferred GC.
/// Implements manual `std::fmt::Debug` (displaying `toolchains_dir`).
pub struct ErofsToolchainStore {
    toolchains_dir: PathBuf,
    packer: Arc<dyn ErofsPacker>,
    pack_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    state: Arc<Mutex<StoreState>>,
    gc_unmount_tx: broadcast::Sender<String>,
    temp_seq: AtomicU64,
}

impl std::fmt::Debug for ErofsToolchainStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ErofsToolchainStore")
            .field("toolchains_dir", &self.toolchains_dir)
            .finish()
    }
}

impl ErofsToolchainStore {
    /// Opens an EROFS toolchain store backed by `mkfs.erofs`.
    pub fn open(
        toolchains_dir: PathBuf,
        explicit_mkfs_erofs: Option<&Path>,
    ) -> anyhow::Result<Self> {
        let packer = MkfsErofsPacker::probe(explicit_mkfs_erofs)?;
        Self::with_packer(toolchains_dir, Arc::new(packer))
    }

    /// Opens an EROFS toolchain store with a caller-supplied `ErofsPacker`.
    pub fn with_packer(
        toolchains_dir: PathBuf,
        packer: Arc<dyn ErofsPacker>,
    ) -> anyhow::Result<Self> {
        std::fs::create_dir_all(&toolchains_dir).with_context(|| {
            format!(
                "failed to create EROFS toolchains directory {}",
                toolchains_dir.display()
            )
        })?;
        let (gc_unmount_tx, _) = broadcast::channel(GC_UNMOUNT_CHANNEL_CAPACITY);
        Ok(Self {
            toolchains_dir,
            packer,
            pack_locks: Mutex::new(HashMap::new()),
            state: Arc::new(Mutex::new(StoreState::default())),
            gc_unmount_tx,
            temp_seq: AtomicU64::new(0),
        })
    }

    pub fn toolchains_dir(&self) -> &Path {
        &self.toolchains_dir
    }

    fn pack_lock(&self, key: &str) -> Arc<Mutex<()>> {
        let mut locks = self.pack_locks.lock().unwrap_or_else(|e| e.into_inner());
        locks
            .entry(key.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    fn next_temp_erofs_path(&self) -> PathBuf {
        let seq = self.temp_seq.fetch_add(1, Ordering::Relaxed);
        self.toolchains_dir
            .join(format!(".tmp.{}.{seq}.erofs", std::process::id()))
    }

    fn pack_dir_atomic(
        &self,
        source_dir: &Path,
        tmp_path: &Path,
        final_path: &Path,
    ) -> anyhow::Result<u64> {
        let res = (|| -> anyhow::Result<u64> {
            self.packer.pack_dir(source_dir, tmp_path)?;
            let meta = std::fs::metadata(tmp_path).with_context(|| {
                format!("packed EROFS output missing at {}", tmp_path.display())
            })?;
            anyhow::ensure!(
                meta.is_file() && meta.len() > 0,
                "packed EROFS output at {} is empty or not a regular file",
                tmp_path.display()
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(tmp_path, std::fs::Permissions::from_mode(0o444))
                    .with_context(|| {
                        format!("failed to set 0444 permissions on {}", tmp_path.display())
                    })?;
            }
            std::fs::rename(tmp_path, final_path).with_context(|| {
                format!(
                    "failed to rename {} to {}",
                    tmp_path.display(),
                    final_path.display()
                )
            })?;
            Ok(meta.len())
        })();
        if res.is_err() {
            let _ = remove_file_ignore_not_found(tmp_path);
        }
        res
    }

    /// Ensures `<toolchains_dir>/stub.erofs` exists as a valid read-only empty EROFS image.
    pub fn ensure_stub_erofs(&self) -> anyhow::Result<PathBuf> {
        std::fs::create_dir_all(&self.toolchains_dir).with_context(|| {
            format!(
                "failed to create EROFS toolchains directory {}",
                self.toolchains_dir.display()
            )
        })?;
        let stub_lock = self.pack_lock("stub");
        let _pack_guard = stub_lock.lock().unwrap_or_else(|e| e.into_inner());

        let stub_path = self.toolchains_dir.join(STUB_EROFS_FILENAME);
        if let Ok(meta) = std::fs::metadata(&stub_path)
            && meta.is_file()
            && meta.len() > 0
        {
            return Ok(stub_path);
        }

        let empty_dir = tempfile::tempdir()
            .context("failed to create temporary directory for stub.erofs")?;
        let tmp_path = self.next_temp_erofs_path();
        self.pack_dir_atomic(empty_dir.path(), &tmp_path, &stub_path)?;
        Ok(stub_path)
    }

    /// Packs or reuses the content-addressed EROFS image for `tc` and updates active bindings.
    pub fn ensure_packed_toolchain(
        &self,
        tc: &DiscoveredToolchain,
    ) -> anyhow::Result<ErofsPackOutcome> {
        let canonical_name = canonical_toolchain_key(tc);
        let hash = compute_toolchain_erofs_hash(tc);
        anyhow::ensure!(
            is_valid_erofs_hash(&hash),
            "computed invalid EROFS hash {hash:?}"
        );
        let sysroot = tc.sysroot().ok_or_else(|| {
            anyhow::anyhow!(
                "toolchain {} has no sysroot derived from rustc_bin {}",
                canonical_name,
                tc.rustc_bin.display()
            )
        })?;
        anyhow::ensure!(
            sysroot.is_dir(),
            "toolchain {} sysroot {} is not a directory",
            canonical_name,
            sysroot.display()
        );

        std::fs::create_dir_all(&self.toolchains_dir).with_context(|| {
            format!(
                "failed to create EROFS toolchains directory {}",
                self.toolchains_dir.display()
            )
        })?;
        let final_path = self.toolchains_dir.join(format!("{hash}.erofs"));

        // Lock order: pack_lock(hash) strictly before state.lock().
        let hash_lock = self.pack_lock(&hash);
        let _pack_guard = hash_lock.lock().unwrap_or_else(|e| e.into_inner());

        let restore_pending_gc_on_fail = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = state.images.get_mut(&hash) {
                if let Ok(meta) = std::fs::metadata(&final_path)
                    && meta.is_file()
                    && meta.len() > 0
                {
                    let size_bytes = meta.len();
                    entry.pending_gc = false;
                    entry.canonical_name = canonical_name.clone();
                    entry.path = final_path.clone();
                    entry.size_bytes = size_bytes;
                    let (superseded_hash, superseded_gc) = rebind_active_toolchain_locked(
                        &mut state,
                        &canonical_name,
                        &hash,
                        &self.gc_unmount_tx,
                    );
                    return Ok(ErofsPackOutcome {
                        image: ErofsToolchainImage {
                            canonical_name,
                            hash,
                            path: final_path,
                            size_bytes,
                        },
                        packed: false,
                        superseded_hash,
                        superseded_gc,
                    });
                }

                // File was externally deleted on disk.
                if entry.mount_refcount == 0 {
                    state.images.remove(&hash);
                    false
                } else {
                    // Clear pending_gc while packing so a concurrent guard drop cannot unlink the
                    // freshly packed image before Step 6; restore if packing fails.
                    let was_pending = entry.pending_gc;
                    entry.pending_gc = false;
                    was_pending
                }
            } else {
                false
            }
        };

        let pack_result: anyhow::Result<bool> = (|| {
            if let Ok(meta) = std::fs::metadata(&final_path)
                && meta.is_file()
                && meta.len() > 0
            {
                return Ok(false);
            }
            let tmp_path = self.next_temp_erofs_path();
            self.pack_dir_atomic(sysroot, &tmp_path, &final_path)?;
            Ok(true)
        })();

        let packed = match pack_result {
            Ok(packed) => packed,
            Err(err) => {
                if restore_pending_gc_on_fail {
                    let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    restore_pending_gc_if_unreferenced(&mut state, &hash);
                }
                return Err(err);
            }
        };

        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let meta = match std::fs::metadata(&final_path) {
            Ok(meta) if meta.is_file() && meta.len() > 0 => meta,
            Ok(_) => {
                if restore_pending_gc_on_fail {
                    restore_pending_gc_if_unreferenced(&mut state, &hash);
                }
                anyhow::bail!(
                    "EROFS toolchain image at {} is empty or not a regular file",
                    final_path.display()
                );
            }
            Err(err) => {
                if restore_pending_gc_on_fail {
                    restore_pending_gc_if_unreferenced(&mut state, &hash);
                }
                return Err(err).with_context(|| {
                    format!(
                        "failed to stat packed EROFS toolchain image {}",
                        final_path.display()
                    )
                });
            }
        };
        let size_bytes = meta.len();

        match state.images.get_mut(&hash) {
            Some(entry) => {
                entry.canonical_name = canonical_name.clone();
                entry.path = final_path.clone();
                entry.size_bytes = size_bytes;
                entry.pending_gc = false;
            }
            None => {
                state.images.insert(
                    hash.clone(),
                    ImageEntry {
                        canonical_name: canonical_name.clone(),
                        path: final_path.clone(),
                        size_bytes,
                        mount_refcount: 0,
                        pending_gc: false,
                    },
                );
            }
        }

        let (superseded_hash, superseded_gc) = rebind_active_toolchain_locked(
            &mut state,
            &canonical_name,
            &hash,
            &self.gc_unmount_tx,
        );

        Ok(ErofsPackOutcome {
            image: ErofsToolchainImage {
                canonical_name,
                hash,
                path: final_path,
                size_bytes,
            },
            packed,
            superseded_hash,
            superseded_gc,
        })
    }

    /// Reconciles the store at worker startup against `toolchains`, sweeping stale temp files,
    /// reusing pre-packed images, packing missing ones, and removing orphan `<64-hex>.erofs` files.
    pub fn reconcile_discovered_toolchains(
        &self,
        toolchains: &[DiscoveredToolchain],
    ) -> anyhow::Result<ErofsReconcileReport> {
        std::fs::create_dir_all(&self.toolchains_dir).with_context(|| {
            format!(
                "failed to create EROFS toolchains directory {}",
                self.toolchains_dir.display()
            )
        })?;

        let mut report = ErofsReconcileReport::default();

        for entry in std::fs::read_dir(&self.toolchains_dir).with_context(|| {
            format!(
                "failed to scan EROFS toolchains directory {}",
                self.toolchains_dir.display()
            )
        })? {
            let entry = entry?;
            if let Some(name) = entry.file_name().to_str()
                && name.starts_with(".tmp.")
                && name.ends_with(".erofs")
                && entry.file_type().is_ok_and(|ft| ft.is_file())
                && std::fs::remove_file(entry.path()).is_ok()
            {
                report.swept_temp_files += 1;
            }
        }

        let mut active_names = HashSet::with_capacity(toolchains.len());
        for tc in toolchains {
            let outcome = self.ensure_packed_toolchain(tc)?;
            if outcome.packed {
                report.packed_count += 1;
            } else {
                report.reused_count += 1;
            }
            active_names.insert(outcome.image.canonical_name.clone());
            report.images.push(outcome.image);
        }

        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let stale_names: Vec<String> = state
            .active_by_name
            .keys()
            .filter(|name| !active_names.contains(*name))
            .cloned()
            .collect();
        for stale in stale_names {
            if let Some(old_hash) = state.active_by_name.remove(&stale)
                && !is_hash_referenced_locked(&state, &old_hash)
            {
                let _ = mark_hash_for_gc_locked(&mut state, &old_hash, &self.gc_unmount_tx);
            }
        }

        for entry in std::fs::read_dir(&self.toolchains_dir).with_context(|| {
            format!(
                "failed to re-scan EROFS toolchains directory {}",
                self.toolchains_dir.display()
            )
        })? {
            let entry = entry?;
            if let Some(name) = entry.file_name().to_str()
                && let Some(stem) = name.strip_suffix(".erofs")
                && is_valid_erofs_hash(stem)
                && !state.images.contains_key(stem)
                && entry.file_type().is_ok_and(|ft| ft.is_file())
                && std::fs::remove_file(entry.path()).is_ok()
            {
                report.unlinked_orphans += 1;
            }
        }

        Ok(report)
    }

    /// Marks `canonical_name` as evicted, unlinking its image immediately if unmounted or
    /// scheduling deferred GC + proactive unmount notification if still mounted.
    pub fn mark_toolchain_evicted(&self, canonical_name: &str) -> Option<ErofsGcAction> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let old_hash = state.active_by_name.remove(canonical_name)?;
        if is_hash_referenced_locked(&state, &old_hash) {
            return None;
        }
        mark_hash_for_gc_locked(&mut state, &old_hash, &self.gc_unmount_tx)
    }

    /// Acquires a mount refcount guard for `hash`, rejecting unknown, `pending_gc`, or missing images.
    pub fn acquire_mount(&self, hash: &str) -> anyhow::Result<ErofsMountGuard> {
        anyhow::ensure!(
            is_valid_erofs_hash(hash),
            "invalid EROFS toolchain hash: {hash:?}"
        );
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let entry = state
            .images
            .get_mut(hash)
            .ok_or_else(|| anyhow::anyhow!("EROFS toolchain image {hash} not found"))?;
        anyhow::ensure!(
            !entry.pending_gc,
            "EROFS toolchain image {hash} is pending GC"
        );
        anyhow::ensure!(
            entry.path.is_file(),
            "EROFS toolchain image {hash} missing on disk at {}",
            entry.path.display()
        );
        entry.mount_refcount += 1;
        Ok(ErofsMountGuard {
            state: Arc::clone(&self.state),
            hash: hash.to_string(),
            path: entry.path.clone(),
            size_bytes: entry.size_bytes,
        })
    }

    pub fn image_for_toolchain(&self, canonical_name: &str) -> Option<ErofsToolchainImage> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let hash = state.active_by_name.get(canonical_name)?;
        let entry = state.images.get(hash)?;
        Some(ErofsToolchainImage {
            canonical_name: entry.canonical_name.clone(),
            hash: hash.clone(),
            path: entry.path.clone(),
            size_bytes: entry.size_bytes,
        })
    }

    pub fn image_by_hash(&self, hash: &str) -> Option<ErofsToolchainImage> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let entry = state.images.get(hash)?;
        Some(ErofsToolchainImage {
            canonical_name: entry.canonical_name.clone(),
            hash: hash.to_string(),
            path: entry.path.clone(),
            size_bytes: entry.size_bytes,
        })
    }

    pub fn active_mount_count(&self, hash: &str) -> usize {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.images.get(hash).map_or(0, |e| e.mount_refcount)
    }

    pub fn pending_gc_hashes(&self) -> Vec<String> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut hashes: Vec<String> = state
            .images
            .iter()
            .filter(|(_, entry)| entry.pending_gc)
            .map(|(hash, _)| hash.clone())
            .collect();
        hashes.sort();
        hashes
    }

    /// Subscribes to proactive unmount notifications (emits `<64-hex>` hashes marked `pending_gc`
    /// while `active_mounts > 0`; consumed by Milestone B4b to send `UnmountToolchain` to idle VMs).
    pub fn subscribe_gc_unmounts(&self) -> broadcast::Receiver<String> {
        self.gc_unmount_tx.subscribe()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize};

    use crate::proto::ToolchainInfo;

    use super::*;

    struct MockPacker {
        calls: AtomicUsize,
        fail: AtomicBool,
        write_empty: AtomicBool,
        write_partial_before_fail: AtomicBool,
    }

    impl MockPacker {
        fn new() -> Self {
            Self {
                calls: AtomicUsize::new(0),
                fail: AtomicBool::new(false),
                write_empty: AtomicBool::new(false),
                write_partial_before_fail: AtomicBool::new(false),
            }
        }

        fn call_count(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl ErofsPacker for MockPacker {
        fn pack_dir(&self, source_dir: &Path, output_file: &Path) -> anyhow::Result<()> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.fail.load(Ordering::SeqCst) {
                if self.write_partial_before_fail.load(Ordering::SeqCst) {
                    std::fs::write(output_file, b"partial-erofs")?;
                }
                anyhow::bail!("mock packer failure");
            }
            if self.write_empty.load(Ordering::SeqCst) {
                std::fs::write(output_file, b"")?;
                return Ok(());
            }
            let payload = format!("mock-erofs:{}", source_dir.display());
            std::fs::write(output_file, payload.as_bytes())?;
            Ok(())
        }
    }

    fn make_toolchain(sysroot: &Path, rustup_name: Option<&str>) -> DiscoveredToolchain {
        let bin_dir = sysroot.join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let rustc_bin = bin_dir.join("rustc");
        if !rustc_bin.exists() {
            std::fs::write(&rustc_bin, b"#!/bin/sh\n").unwrap();
        }
        DiscoveredToolchain {
            info: ToolchainInfo {
                rustc_release: "1.99.0-nightly".to_string(),
                commit_hash: "0123456789abcdef0123456789abcdef01234567".to_string(),
                commit_date: "2026-10-01".to_string(),
                host_triple: "x86_64-unknown-linux-gnu".to_string(),
                llvm_version: "21.1.0".to_string(),
                target_triples: vec![
                    "x86_64-unknown-linux-gnu".to_string(),
                    "aarch64-unknown-linux-gnu".to_string(),
                ],
                cgu_sharding_supported: false,
                supports_sysroot_lld_linking: true,
                bitcode_sharding_supported: true,
                llvm_targets: vec!["x86-64".to_string()],
                parallel_frontend_supported: true,
                cranelift_supported: false,
                supports_darwin_lld_linking: false,
                supports_msvc_lld_linking: false,
                clippy_supported: false,
                rustdoc_supported: false,
                supports_bundled_rust_lld: false,
                supports_dtlto_leader: false,
                supports_fast_rmeta: false,
            },
            rustc_bin,
            clippy_bin: None,
            rustdoc_bin: None,
            cgu_plugin_path: None,
            lld_bin: None,
            darwin_lld_bin: None,
            msvc_lld_bin: None,
            llvm_lib_path: None,
            rustup_toolchain_name: rustup_name.map(ToString::to_string),
        }
    }

    #[test]
    fn erofs_hash_is_deterministic_and_sensitive_to_targets_cranelift_and_clippy() {
        let tmp = tempfile::tempdir().unwrap();
        let mut tc1 = make_toolchain(&tmp.path().join("tc1"), Some("nightly-2026-10-01"));
        let h1 = compute_toolchain_erofs_hash(&tc1);
        assert!(is_valid_erofs_hash(&h1), "hash must be 64-hex lowercase");
        assert_eq!(h1, compute_toolchain_erofs_hash(&tc1));

        // Target order & duplicates must not change hash.
        let mut tc_reordered = tc1.clone();
        tc_reordered.info.target_triples = vec![
            "aarch64-unknown-linux-gnu".to_string(),
            "x86_64-unknown-linux-gnu".to_string(),
            "aarch64-unknown-linux-gnu".to_string(),
        ];
        assert_eq!(compute_toolchain_erofs_hash(&tc_reordered), h1);

        // Toggling cranelift_supported changes hash.
        let mut tc_cranelift = tc1.clone();
        tc_cranelift.info.cranelift_supported = true;
        assert_ne!(compute_toolchain_erofs_hash(&tc_cranelift), h1);

        // Toggling clippy_supported changes hash.
        let mut tc_clippy = tc1.clone();
        tc_clippy.info.clippy_supported = true;
        assert_ne!(compute_toolchain_erofs_hash(&tc_clippy), h1);

        // Adding a target changes hash.
        let mut tc_target = tc1.clone();
        tc_target
            .info
            .target_triples
            .push("wasm32-unknown-unknown".to_string());
        assert_ne!(compute_toolchain_erofs_hash(&tc_target), h1);

        // Changing commit_hash changes hash.
        let mut tc_commit = tc1.clone();
        tc_commit.info.commit_hash = "fedcba9876543210fedcba9876543210fedcba98".to_string();
        assert_ne!(compute_toolchain_erofs_hash(&tc_commit), h1);

        // Changing canonical_name changes hash.
        tc1.rustup_toolchain_name = Some("nightly-2026-10-02".to_string());
        assert_ne!(compute_toolchain_erofs_hash(&tc1), h1);
    }

    #[test]
    fn reconcile_reuses_existing_images_sweeps_temps_and_unlinks_orphans_preserving_stub() {
        let tmp = tempfile::tempdir().unwrap();
        let store_dir = tmp.path().join("toolchains");
        std::fs::create_dir_all(&store_dir).unwrap();

        let tc = make_toolchain(&tmp.path().join("tc"), Some("1.90.0-x86_64-unknown-linux-gnu"));
        let expected_hash = compute_toolchain_erofs_hash(&tc);
        let prepacked_path = store_dir.join(format!("{expected_hash}.erofs"));
        std::fs::write(&prepacked_path, b"prepacked-ami-image").unwrap();

        let stale_tmp = store_dir.join(".tmp.123.1.erofs");
        std::fs::write(&stale_tmp, b"stale-temp").unwrap();

        let orphan_hash = "a".repeat(64);
        assert_ne!(orphan_hash, expected_hash);
        let orphan_path = store_dir.join(format!("{orphan_hash}.erofs"));
        std::fs::write(&orphan_path, b"orphan-image").unwrap();

        let stub_path = store_dir.join(STUB_EROFS_FILENAME);
        std::fs::write(&stub_path, b"valid-stub").unwrap();

        let notes_path = store_dir.join("README.txt");
        std::fs::write(&notes_path, b"unrelated").unwrap();

        let packer = Arc::new(MockPacker::new());
        let store = ErofsToolchainStore::with_packer(store_dir.clone(), packer.clone()).unwrap();
        let report = store.reconcile_discovered_toolchains(&[tc]).unwrap();

        assert_eq!(packer.call_count(), 0, "prepacked image should be reused");
        assert_eq!(report.reused_count, 1);
        assert_eq!(report.packed_count, 0);
        assert_eq!(report.swept_temp_files, 1);
        assert_eq!(report.unlinked_orphans, 1);
        assert_eq!(report.images.len(), 1);
        assert_eq!(report.images[0].hash, expected_hash);

        assert!(prepacked_path.is_file());
        assert!(!stale_tmp.exists());
        assert!(!orphan_path.exists());
        assert!(stub_path.is_file(), "stub.erofs must be preserved");
        assert!(notes_path.is_file(), "unrelated files must be preserved");
    }

    #[test]
    fn packed_image_is_atomic_and_read_only_0444() {
        let tmp = tempfile::tempdir().unwrap();
        let store_dir = tmp.path().join("toolchains");
        let tc = make_toolchain(&tmp.path().join("tc"), Some("stable-2026-10-01"));

        let packer = Arc::new(MockPacker::new());
        let store = ErofsToolchainStore::with_packer(store_dir.clone(), packer.clone()).unwrap();

        let outcome = store.ensure_packed_toolchain(&tc).unwrap();
        assert!(outcome.packed);
        assert_eq!(packer.call_count(), 1);
        assert!(outcome.image.path.is_file());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&outcome.image.path)
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o444);
        }

        let has_tmp = std::fs::read_dir(&store_dir)
            .unwrap()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().starts_with(".tmp."));
        assert!(!has_tmp, "no leftover .tmp.* files after success");

        // Error path: packer fails after writing partial temp file.
        let mut tc2 = make_toolchain(&tmp.path().join("tc2"), Some("beta-2026-10-01"));
        tc2.info.commit_hash = "1111111111111111111111111111111111111111".to_string();
        packer.fail.store(true, Ordering::SeqCst);
        packer
            .write_partial_before_fail
            .store(true, Ordering::SeqCst);
        assert!(store.ensure_packed_toolchain(&tc2).is_err());

        let has_tmp_after_err = std::fs::read_dir(&store_dir)
            .unwrap()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().starts_with(".tmp."));
        assert!(!has_tmp_after_err, "no leftover .tmp.* files after failure");

        // Error path: packer writes empty 0-byte file.
        packer.fail.store(false, Ordering::SeqCst);
        packer.write_empty.store(true, Ordering::SeqCst);
        assert!(store.ensure_packed_toolchain(&tc2).is_err());
        let has_tmp_after_empty = std::fs::read_dir(&store_dir)
            .unwrap()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().starts_with(".tmp."));
        assert!(
            !has_tmp_after_empty,
            "no leftover .tmp.* files after 0-byte failure"
        );
    }

    #[test]
    fn eviction_with_zero_mounts_unlinks_immediately_and_with_mounts_defers_until_drop() {
        let tmp = tempfile::tempdir().unwrap();
        let store_dir = tmp.path().join("toolchains");
        let packer = Arc::new(MockPacker::new());
        let store = ErofsToolchainStore::with_packer(store_dir, packer).unwrap();
        let mut rx = store.subscribe_gc_unmounts();

        // Zero mounts -> immediate unlink.
        let tc1 = make_toolchain(&tmp.path().join("tc1"), Some("nightly-2026-10-01"));
        let out1 = store.ensure_packed_toolchain(&tc1).unwrap();
        assert!(out1.image.path.is_file());
        let action1 = store.mark_toolchain_evicted("nightly-2026-10-01");
        assert_eq!(
            action1,
            Some(ErofsGcAction::UnlinkedImmediately {
                hash: out1.image.hash.clone(),
            })
        );
        assert!(!out1.image.path.exists());
        assert!(store.image_for_toolchain("nightly-2026-10-01").is_none());
        assert!(store.image_by_hash(&out1.image.hash).is_none());

        // Active mounts -> deferred until last guard drops.
        let tc2 = make_toolchain(&tmp.path().join("tc2"), Some("nightly-2026-10-02"));
        let out2 = store.ensure_packed_toolchain(&tc2).unwrap();
        let h2 = out2.image.hash.clone();
        let guard_a = store.acquire_mount(&h2).unwrap();
        let guard_b = store.acquire_mount(&h2).unwrap();
        assert_eq!(store.active_mount_count(&h2), 2);
        assert_eq!(guard_a.hash(), h2);
        assert_eq!(guard_a.path(), out2.image.path);
        assert_eq!(guard_a.size_bytes(), out2.image.size_bytes);

        let action2 = store.mark_toolchain_evicted("nightly-2026-10-02");
        assert_eq!(
            action2,
            Some(ErofsGcAction::PendingUnmount {
                hash: h2.clone(),
                active_mounts: 2,
            })
        );
        assert_eq!(rx.try_recv().unwrap(), h2);
        assert_eq!(store.pending_gc_hashes(), vec![h2.clone()]);
        assert!(out2.image.path.is_file());
        assert!(store.image_by_hash(&h2).is_some());
        assert!(
            store.acquire_mount(&h2).is_err(),
            "pending_gc image must reject new mounts"
        );

        drop(guard_a);
        assert_eq!(store.active_mount_count(&h2), 1);
        assert!(out2.image.path.is_file());

        drop(guard_b);
        assert_eq!(store.active_mount_count(&h2), 0);
        assert!(!out2.image.path.exists());
        assert!(store.pending_gc_hashes().is_empty());
        assert!(store.image_by_hash(&h2).is_none());
    }

    #[test]
    fn in_place_target_or_clippy_add_supersedes_old_image_and_gcs_on_unmount() {
        let tmp = tempfile::tempdir().unwrap();
        let store_dir = tmp.path().join("toolchains");
        let packer = Arc::new(MockPacker::new());
        let store = ErofsToolchainStore::with_packer(store_dir, packer).unwrap();
        let mut rx = store.subscribe_gc_unmounts();

        let mut tc = make_toolchain(&tmp.path().join("tc"), Some("nightly-2026-10-03"));
        let out1 = store.ensure_packed_toolchain(&tc).unwrap();
        let h1 = out1.image.hash.clone();
        let guard1 = store.acquire_mount(&h1).unwrap();

        tc.info
            .target_triples
            .push("wasm32-unknown-unknown".to_string());
        tc.info.clippy_supported = true;
        let out2 = store.ensure_packed_toolchain(&tc).unwrap();
        let h2 = out2.image.hash.clone();
        assert_ne!(h1, h2);
        assert!(out2.packed);
        assert_eq!(out2.superseded_hash.as_deref(), Some(h1.as_str()));
        assert_eq!(
            out2.superseded_gc,
            Some(ErofsGcAction::PendingUnmount {
                hash: h1.clone(),
                active_mounts: 1,
            })
        );
        assert_eq!(rx.try_recv().unwrap(), h1);
        assert_eq!(store.image_for_toolchain("nightly-2026-10-03").unwrap().hash, h2);
        assert!(out1.image.path.is_file());
        assert!(out2.image.path.is_file());

        drop(guard1);
        assert!(!out1.image.path.exists(), "superseded image should unlink on drop");
        assert!(out2.image.path.is_file(), "new active image must remain");
    }

    #[test]
    fn reactivating_pending_gc_hash_cancels_unlink_on_guard_drop() {
        let tmp = tempfile::tempdir().unwrap();
        let store_dir = tmp.path().join("toolchains");
        let packer = Arc::new(MockPacker::new());
        let store = ErofsToolchainStore::with_packer(store_dir, packer.clone()).unwrap();

        let tc = make_toolchain(&tmp.path().join("tc"), Some("nightly-2026-10-04"));
        let out1 = store.ensure_packed_toolchain(&tc).unwrap();
        let h1 = out1.image.hash.clone();
        let guard = store.acquire_mount(&h1).unwrap();

        assert_eq!(
            store.mark_toolchain_evicted("nightly-2026-10-04"),
            Some(ErofsGcAction::PendingUnmount {
                hash: h1.clone(),
                active_mounts: 1,
            })
        );
        assert_eq!(store.pending_gc_hashes(), vec![h1.clone()]);

        // Re-activate same toolchain hash while original mount is still active.
        let out_reactivated = store.ensure_packed_toolchain(&tc).unwrap();
        assert!(!out_reactivated.packed);
        assert_eq!(out_reactivated.image.hash, h1);
        assert_eq!(packer.call_count(), 1);
        assert!(store.pending_gc_hashes().is_empty());

        drop(guard);
        assert_eq!(store.active_mount_count(&h1), 0);
        assert!(
            out1.image.path.is_file(),
            "reactivated image must NOT be unlinked on guard drop"
        );
        let guard2 = store.acquire_mount(&h1).unwrap();
        drop(guard2);
    }

    #[test]
    fn external_deletion_with_pending_gc_restores_pending_gc_on_repack_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let store_dir = tmp.path().join("toolchains");
        let packer = Arc::new(MockPacker::new());
        let store = ErofsToolchainStore::with_packer(store_dir, packer.clone()).unwrap();

        let tc = make_toolchain(&tmp.path().join("tc"), Some("nightly-2026-10-05"));
        let out1 = store.ensure_packed_toolchain(&tc).unwrap();
        let h1 = out1.image.hash.clone();
        let guard = store.acquire_mount(&h1).unwrap();

        assert!(matches!(
            store.mark_toolchain_evicted("nightly-2026-10-05"),
            Some(ErofsGcAction::PendingUnmount { .. })
        ));

        // Simulate external deletion on disk while mounted + pending_gc.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = std::fs::set_permissions(&out1.image.path, std::fs::Permissions::from_mode(0o644));
        }
        std::fs::remove_file(&out1.image.path).unwrap();

        packer.fail.store(true, Ordering::SeqCst);
        assert!(store.ensure_packed_toolchain(&tc).is_err());
        assert_eq!(store.pending_gc_hashes(), vec![h1.clone()]);

        drop(guard);
        assert!(store.image_by_hash(&h1).is_none());
        assert!(store.pending_gc_hashes().is_empty());
    }

    #[test]
    fn ensure_stub_erofs_packs_once_and_reuses_existing() {
        let tmp = tempfile::tempdir().unwrap();
        let store_dir = tmp.path().join("toolchains");
        let packer = Arc::new(MockPacker::new());
        let store = ErofsToolchainStore::with_packer(store_dir, packer.clone()).unwrap();

        let p1 = store.ensure_stub_erofs().unwrap();
        assert!(p1.is_file());
        assert_eq!(packer.call_count(), 1);

        let p2 = store.ensure_stub_erofs().unwrap();
        assert_eq!(p1, p2);
        assert_eq!(packer.call_count(), 1);
    }

    #[test]
    fn mkfs_erofs_probe_validates_explicit_path_and_manual_debug_formats_cleanly() {
        let err = MkfsErofsPacker::probe(Some(Path::new(""))).unwrap_err();
        assert!(err.to_string().contains("must not be empty"));

        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("missing-mkfs");
        assert!(MkfsErofsPacker::probe(Some(&missing)).is_err());

        let non_exec = tmp.path().join("non-exec");
        std::fs::write(&non_exec, b"#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&non_exec, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(MkfsErofsPacker::probe(Some(&non_exec)).is_err());

            std::fs::set_permissions(&non_exec, std::fs::Permissions::from_mode(0o755)).unwrap();
            let probed = MkfsErofsPacker::probe(Some(&non_exec)).unwrap();
            assert_eq!(probed.mkfs_bin(), std::fs::canonicalize(&non_exec).unwrap());
        }

        let store_dir = tmp.path().join("toolchains");
        let store = ErofsToolchainStore::with_packer(store_dir.clone(), Arc::new(MockPacker::new()))
            .unwrap();
        let dbg = format!("{store:?}");
        assert!(dbg.contains("ErofsToolchainStore"));
        assert!(dbg.contains(&store_dir.display().to_string()));

        // Optional real mkfs.erofs smoke test if installed on the build host.
        if let Ok(real_packer) = MkfsErofsPacker::probe(None) {
            let real_store_dir = tmp.path().join("real-toolchains");
            let real_store =
                ErofsToolchainStore::with_packer(real_store_dir, Arc::new(real_packer)).unwrap();
            let stub = real_store.ensure_stub_erofs().unwrap();
            assert!(std::fs::metadata(&stub).unwrap().len() > 0);
        }
    }
}
