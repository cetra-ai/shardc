#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::ffi::CString;
use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use uuid::Uuid;
use walkdir::WalkDir;

use crate::cas::{CasBlobKey, CasKeyMode, CasStore, PinGuard};
use crate::proto::{InputFile, InputKind};
use crate::tree_bundle::{validate_bundle_rel_path, validate_bundle_symlink_target};
use crate::worker::tree_cache::{TreePinGuard, WorkerTreeCache};

#[derive(Debug)]
pub struct SandboxManager {
    pub cas: Arc<CasStore>,
    pub tree_cache: Arc<WorkerTreeCache>,
    pub rlib_unpack_cache: Arc<crate::worker::rlib_unpack::RlibUnpackCache>,
    pub rlib_prewarmer: Arc<crate::worker::rlib_unpack::ProactiveRlibPrewarmer>,
    pub thinlto_prelink_cache: Arc<crate::worker::thinlto_prelink_cache::ThinLtoPrelinkCache>,
    pub delta_base_cache: Arc<crate::worker::delta_base_cache::DeltaBaseCache>,
    pub cas_dir: PathBuf,
    pub work_dir: PathBuf,
    pub copy_mode: bool,
}

#[derive(Debug)]
pub struct MaterializedSandbox {
    pub job_dir: PathBuf,
    pub src_dir: PathBuf,
    pub emit_dir: PathBuf,
    pub tmp_dir: PathBuf,
    pub ctl_dir: PathBuf,
    _pins: Vec<PinGuard>,
    _tree_pins: Vec<TreePinGuard>,
}

impl Drop for MaterializedSandbox {
    fn drop(&mut self) {
        make_dirs_writable(&self.job_dir);
        let _ = fs::remove_dir_all(&self.job_dir);
    }
}

struct ProbeCleanup {
    paths: Vec<PathBuf>,
}

impl Drop for ProbeCleanup {
    fn drop(&mut self) {
        for p in &self.paths {
            let _ = fs::remove_file(p);
        }
    }
}

pub(crate) fn make_dirs_writable(root: &Path) {
    // Only chmod directories (never follow symlinks and never chmod hardlinked CAS files).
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

impl SandboxManager {
    /// Existing signature preserved (opens `DeltaBaseCache` disabled with `0` bytes so
    /// guest microVMs and unrelated tests do not allocate host delta base caches).
    pub fn new(
        cas_dir: PathBuf,
        work_dir: PathBuf,
        cas_max_bytes: u64,
        allow_root: bool,
    ) -> anyhow::Result<Self> {
        Self::new_with_delta_base_cache_max(cas_dir, work_dir, cas_max_bytes, allow_root, 0)
    }

    pub fn new_with_delta_base_cache_max(
        cas_dir: PathBuf,
        work_dir: PathBuf,
        cas_max_bytes: u64,
        allow_root: bool,
        delta_base_cache_max_bytes: u64,
    ) -> anyhow::Result<Self> {
        let copy_mode = if unsafe { libc::geteuid() } == 0 {
            if !allow_root {
                anyhow::bail!(
                    "refusing to run worker as UID 0 (root) without --allow-root"
                );
            }
            true
        } else {
            false
        };

        fs::create_dir_all(&cas_dir)
            .with_context(|| format!("failed to create worker cas_dir {}", cas_dir.display()))?;
        fs::create_dir_all(&work_dir)
            .with_context(|| format!("failed to create worker work_dir {}", work_dir.display()))?;
        let cas_dir = fs::canonicalize(&cas_dir).with_context(|| {
            format!("failed to canonicalize worker cas_dir {}", cas_dir.display())
        })?;
        let work_dir = fs::canonicalize(&work_dir).with_context(|| {
            format!(
                "failed to canonicalize worker work_dir {}",
                work_dir.display()
            )
        })?;

        let cas = CasStore::open(cas_dir.clone(), CasKeyMode::DigestAndExec, cas_max_bytes)
            .with_context(|| format!("failed to open worker CAS at {}", cas_dir.display()))?;
        let tree_cache = WorkerTreeCache::open(&cas_dir, cas_max_bytes).with_context(|| {
            format!("failed to open worker tree cache at {}", cas_dir.display())
        })?;
        let rlib_cache_max = (cas_max_bytes / 4)
            .min(crate::worker::rlib_unpack::DEFAULT_RLIB_UNPACK_CACHE_MAX_BYTES)
            .max(cas_max_bytes.min(256 * 1024 * 1024));
        let rlib_unpack_cache =
            crate::worker::rlib_unpack::RlibUnpackCache::open(&cas_dir, rlib_cache_max)
                .with_context(|| {
                    format!(
                        "failed to open worker rlib unpack cache at {}",
                        cas_dir.display()
                    )
                })?;
        let rlib_prewarmer =
            crate::worker::rlib_unpack::ProactiveRlibPrewarmer::new(Arc::clone(&rlib_unpack_cache));
        let thinlto_prelink_cache =
            crate::worker::thinlto_prelink_cache::ThinLtoPrelinkCache::open(&cas_dir)
                .with_context(|| {
                    format!(
                        "failed to open worker thinlto prelink cache at {}",
                        cas_dir.display()
                    )
                })?;
        let delta_base_cache = crate::worker::delta_base_cache::DeltaBaseCache::open(
            &cas_dir,
            delta_base_cache_max_bytes,
        )
        .with_context(|| {
            format!(
                "failed to open worker delta base cache at {}",
                cas_dir.display()
            )
        })?;

        // Clean stale entries in work_dir left by prior crashes.
        for entry in fs::read_dir(&work_dir)
            .with_context(|| format!("failed to read work_dir {}", work_dir.display()))?
        {
            let entry = entry?;
            let path = entry.path();
            if entry.file_type()?.is_dir() {
                make_dirs_writable(&path);
                fs::remove_dir_all(&path).with_context(|| {
                    format!("failed to clean stale sandbox dir {}", path.display())
                })?;
            } else {
                fs::remove_file(&path).with_context(|| {
                    format!("failed to clean stale work file {}", path.display())
                })?;
            }
        }

        let probe_id = Uuid::new_v4().to_string();
        if !copy_mode {
            let cas_probe = cas_dir.join("tmp").join(format!(".probe-{probe_id}"));
            let work_probe = work_dir.join(format!(".probe-{probe_id}"));
            let _cleanup = ProbeCleanup {
                paths: vec![cas_probe.clone(), work_probe.clone()],
            };
            fs::write(&cas_probe, b"probe").with_context(|| {
                format!("failed to create CAS probe file {}", cas_probe.display())
            })?;
            fs::hard_link(&cas_probe, &work_probe).with_context(|| {
                format!(
                    "worker cas_dir ({}) and work_dir ({}) do not support hardlinks (EXDEV/filesystem mismatch)",
                    cas_dir.display(),
                    work_dir.display()
                )
            })?;
        } else {
            let work_probe = work_dir.join(format!(".probe-{probe_id}"));
            let _cleanup = ProbeCleanup {
                paths: vec![work_probe.clone()],
            };
            fs::write(&work_probe, b"probe").with_context(|| {
                format!(
                    "failed to write probe file in work_dir {}",
                    work_probe.display()
                )
            })?;
        }

        verify_work_dir_not_noexec(&work_dir)?;

        Ok(Self {
            cas,
            tree_cache,
            rlib_unpack_cache,
            rlib_prewarmer,
            thinlto_prelink_cache,
            delta_base_cache,
            cas_dir,
            work_dir,
            copy_mode,
        })
    }

    pub fn materialize(
        &self,
        job_id: &str,
        manifest: &[InputFile],
    ) -> anyhow::Result<MaterializedSandbox> {
        validate_job_id(job_id)?;

        // Pre-scan manifest to validate TreeBundle prefixes and reject Regular/Symlink collisions.
        let mut tree_roots: HashSet<&str> = HashSet::new();
        let mut seen_clippy_conf = false;
        let mut seen_ws_manifest = false;
        let mut ws_extra_seen_rels: HashSet<&str> = HashSet::new();
        let mut ws_extra_ancestor_dirs: HashSet<&str> = HashSet::new();
        let mut ws_extra_count = 0usize;
        for entry in manifest {
            let kind = InputKind::try_from(entry.kind)
                .map_err(|_| anyhow::anyhow!("unknown InputKind value: {}", entry.kind))?;
            if entry.canonical_path == "clippy_conf"
                || entry.canonical_path.starts_with("clippy_conf/")
            {
                if kind != InputKind::Regular {
                    anyhow::bail!(
                        "clippy_conf entry {:?} must be InputKind::Regular",
                        entry.canonical_path
                    );
                }
                if !crate::action_key::is_valid_clippy_conf_canonical_path(&entry.canonical_path) {
                    anyhow::bail!(
                        "invalid clippy_conf canonical_path: {:?}",
                        entry.canonical_path
                    );
                }
                if entry.is_executable || !entry.symlink_target.is_empty() {
                    anyhow::bail!(
                        "clippy_conf entry {:?} must have is_executable=false and empty symlink_target",
                        entry.canonical_path
                    );
                }
                if seen_clippy_conf {
                    anyhow::bail!("duplicate clippy_conf entry in input manifest");
                }
                seen_clippy_conf = true;
            }
            if entry.canonical_path == "ws_manifest"
                || entry.canonical_path.starts_with("ws_manifest/")
            {
                if kind != InputKind::Regular {
                    anyhow::bail!(
                        "ws_manifest entry {:?} must be InputKind::Regular",
                        entry.canonical_path
                    );
                }
                if !crate::action_key::is_valid_ws_manifest_canonical_path(&entry.canonical_path) {
                    anyhow::bail!(
                        "invalid ws_manifest canonical_path: {:?}",
                        entry.canonical_path
                    );
                }
                if entry.is_executable || !entry.symlink_target.is_empty() {
                    anyhow::bail!(
                        "ws_manifest entry {:?} must have is_executable=false and empty symlink_target",
                        entry.canonical_path
                    );
                }
                if seen_ws_manifest {
                    anyhow::bail!("duplicate ws_manifest entry in input manifest");
                }
                seen_ws_manifest = true;
            }
            if entry.canonical_path == "ws_extra"
                || entry
                    .canonical_path
                    .starts_with(crate::action_key::WS_EXTRA_PREFIX)
            {
                ws_extra_count += 1;
                if ws_extra_count > crate::action_key::MAX_WS_EXTRA_FILES {
                    anyhow::bail!(
                        "ws_extra entries exceed MAX_WS_EXTRA_FILES ({})",
                        crate::action_key::MAX_WS_EXTRA_FILES
                    );
                }
                if kind != InputKind::Regular {
                    anyhow::bail!(
                        "ws_extra entry {:?} must be InputKind::Regular",
                        entry.canonical_path
                    );
                }
                if entry.is_executable || !entry.symlink_target.is_empty() {
                    anyhow::bail!(
                        "ws_extra entry {:?} must have is_executable=false and empty symlink_target",
                        entry.canonical_path
                    );
                }
                let Some(rel) = crate::action_key::parse_valid_ws_extra_rel(&entry.canonical_path)
                else {
                    anyhow::bail!("invalid ws_extra canonical_path: {:?}", entry.canonical_path);
                };
                if !ws_extra_seen_rels.insert(rel) {
                    anyhow::bail!(
                        "duplicate ws_extra entry in input manifest: {:?}",
                        entry.canonical_path
                    );
                }
                for (idx, _) in rel.match_indices('/') {
                    ws_extra_ancestor_dirs.insert(&rel[..idx]);
                }
            }
            if kind == InputKind::Symlink && entry.canonical_path == "sysroot/metadata.json" {
                anyhow::bail!("Symlink entry for \"sysroot/metadata.json\" is disallowed");
            }
            if kind == InputKind::TreeBundle {
                if !matches!(
                    entry.canonical_path.as_str(),
                    "src" | "out" | "sysroot" | "sysroot/sdk" | "sysroot/ext"
                ) {
                    anyhow::bail!(
                        "TreeBundle canonical_path must be \"src\", \"out\", \"sysroot\", \"sysroot/sdk\", or \"sysroot/ext\", got {:?}",
                        entry.canonical_path
                    );
                }
                if !entry.symlink_target.is_empty() || entry.is_executable {
                    anyhow::bail!(
                        "TreeBundle entry {:?} must have empty symlink_target and is_executable=false",
                        entry.canonical_path
                    );
                }
                if !tree_roots.insert(entry.canonical_path.as_str()) {
                    anyhow::bail!("duplicate TreeBundle entry for {:?}", entry.canonical_path);
                }
            }
        }
        for &rel in &ws_extra_seen_rels {
            if ws_extra_ancestor_dirs.contains(rel) {
                anyhow::bail!(
                    "ws_extra file/directory prefix collision at {:?}",
                    format!("{}{rel}", crate::action_key::WS_EXTRA_PREFIX)
                );
            }
        }
        if tree_roots.contains("sysroot")
            && (tree_roots.contains("sysroot/sdk") || tree_roots.contains("sysroot/ext"))
        {
            anyhow::bail!(
                "TreeBundle \"sysroot\" cannot be combined with \"sysroot/sdk\" or \"sysroot/ext\""
            );
        }
        if !tree_roots.is_empty() {
            for entry in manifest {
                let kind = InputKind::try_from(entry.kind)
                    .map_err(|_| anyhow::anyhow!("unknown InputKind value: {}", entry.kind))?;
                if matches!(kind, InputKind::Regular | InputKind::Symlink) {
                    for &root in &tree_roots {
                        if entry.canonical_path == root
                            || entry
                                .canonical_path
                                .strip_prefix(root)
                                .is_some_and(|rest| rest.starts_with('/'))
                            || root
                                .strip_prefix(entry.canonical_path.as_str())
                                .is_some_and(|rest| rest.starts_with('/'))
                        {
                            anyhow::bail!(
                                "manifest entry {:?} collides with TreeBundle prefix {:?}",
                                entry.canonical_path,
                                root
                            );
                        }
                    }
                }
            }
        }

        let job_dir_raw = self.work_dir.join(job_id);
        fs::create_dir(&job_dir_raw)
            .with_context(|| format!("failed to create job_dir {}", job_dir_raw.display()))?;
        let job_dir = fs::canonicalize(&job_dir_raw).unwrap_or(job_dir_raw);

        let src_dir = job_dir.join("src");
        let out_dir = job_dir.join("out");
        let emit_dir = job_dir.join("emit");
        let tmp_dir = job_dir.join("tmp");
        let ctl_dir = job_dir.join("ctl");

        // Construct MaterializedSandbox immediately so any error triggers Drop cleanup of job_dir.
        let mut sandbox = MaterializedSandbox {
            job_dir: job_dir.clone(),
            src_dir: src_dir.clone(),
            emit_dir: emit_dir.clone(),
            tmp_dir: tmp_dir.clone(),
            ctl_dir: ctl_dir.clone(),
            _pins: Vec::new(),
            _tree_pins: Vec::new(),
        };

        fs::create_dir(&src_dir)?;
        fs::create_dir(&out_dir)?;
        fs::create_dir(&emit_dir)?;
        fs::create_dir(&tmp_dir)?;
        fs::create_dir(&ctl_dir)?;

        for entry in manifest {
            let rel_path = validate_canonical_rel_path(&entry.canonical_path)?;
            let dest = sandbox.job_dir.join(rel_path);

            // Verify no ancestor (or existing target) between job_dir and dest is a symlink.
            let mut cur = sandbox.job_dir.clone();
            for comp in rel_path.components() {
                cur.push(comp);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            anyhow::bail!(
                                "symlink encountered along input path {}",
                                cur.display()
                            );
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                    Err(e) => return Err(e.into()),
                }
            }

            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent).with_context(|| {
                    format!("failed to create parent dirs for {}", dest.display())
                })?;
            }

            let kind = InputKind::try_from(entry.kind)
                .map_err(|_| anyhow::anyhow!("unknown InputKind value: {}", entry.kind))?;

            match kind {
                InputKind::Regular => {
                    let key = CasBlobKey::new(&entry.digest, entry.is_executable);
                    let pin = self
                        .cas
                        .pin(&key, Duration::from_secs(60))
                        .with_context(|| {
                            format!(
                                "failed to pin input blob {} (exec={}) for {}",
                                entry.digest, entry.is_executable, entry.canonical_path
                            )
                        })?;
                    sandbox._pins.push(pin);

                    let blob_path = self.cas.blob_path(&key)?;
                    if self.copy_mode {
                        if dest.exists() || fs::symlink_metadata(&dest).is_ok() {
                            anyhow::bail!("destination already exists: {}", dest.display());
                        }
                        fs::copy(&blob_path, &dest).with_context(|| {
                            format!(
                                "failed to copy CAS blob {} to {}",
                                blob_path.display(),
                                dest.display()
                            )
                        })?;
                        let mode = if entry.is_executable { 0o555 } else { 0o444 };
                        fs::set_permissions(&dest, fs::Permissions::from_mode(mode))?;
                    } else {
                        fs::hard_link(&blob_path, &dest).with_context(|| {
                            format!(
                                "failed to hardlink CAS blob {} to {}",
                                blob_path.display(),
                                dest.display()
                            )
                        })?;
                    }
                }
                InputKind::Symlink => {
                    validate_symlink_target(rel_path, &entry.symlink_target)?;
                    symlink(&entry.symlink_target, &dest).with_context(|| {
                        format!(
                            "failed to create symlink {} -> {}",
                            dest.display(),
                            entry.symlink_target
                        )
                    })?;
                }
                InputKind::TreeBundle => {
                    if !matches!(
                        entry.canonical_path.as_str(),
                        "src" | "out" | "sysroot" | "sysroot/sdk" | "sysroot/ext"
                    ) {
                        anyhow::bail!(
                            "TreeBundle canonical_path must be \"src\", \"out\", \"sysroot\", \"sysroot/sdk\", or \"sysroot/ext\", got {:?}",
                            entry.canonical_path
                        );
                    }
                    if matches!(
                        entry.canonical_path.as_str(),
                        "sysroot" | "sysroot/sdk" | "sysroot/ext"
                    ) {
                        fs::create_dir_all(&dest).with_context(|| {
                            format!("failed to create sysroot directory {}", dest.display())
                        })?;
                    }
                    let pin = self
                        .tree_cache
                        .pin(&entry.digest, Duration::from_secs(60))
                        .with_context(|| {
                            format!(
                                "failed to pin input tree bundle {} for {}",
                                entry.digest, entry.canonical_path
                            )
                        })?;
                    let cached_tree_dir = self.tree_cache.tree_path(&entry.digest)?;
                    sandbox._tree_pins.push(pin);

                    for entry_res in WalkDir::new(&cached_tree_dir).follow_links(false) {
                        let walk_entry = entry_res.map_err(std::io::Error::other)?;
                        if walk_entry.depth() == 0 {
                            continue;
                        }
                        let rel = walk_entry
                            .path()
                            .strip_prefix(&cached_tree_dir)
                            .with_context(|| {
                                format!(
                                    "failed to strip tree cache prefix {} from {}",
                                    cached_tree_dir.display(),
                                    walk_entry.path().display()
                                )
                            })?;
                        let rel_str = rel.to_str().ok_or_else(|| {
                            anyhow::anyhow!("non-UTF-8 path in cached tree: {}", rel.display())
                        })?;
                        validate_bundle_rel_path(rel_str)?;
                        let dest_path = dest.join(rel);
                        let ft = walk_entry.file_type();
                        if ft.is_dir() {
                            match fs::symlink_metadata(&dest_path) {
                                Ok(m) if !m.file_type().is_dir() => {
                                    anyhow::bail!(
                                        "destination path {} exists and is not a directory",
                                        dest_path.display()
                                    );
                                }
                                Ok(_) => {}
                                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                                    fs::create_dir_all(&dest_path).with_context(|| {
                                        format!(
                                            "failed to create tree directory {}",
                                            dest_path.display()
                                        )
                                    })?;
                                }
                                Err(e) => return Err(e.into()),
                            }
                        } else if ft.is_symlink() {
                            let target = fs::read_link(walk_entry.path()).with_context(|| {
                                format!(
                                    "failed to read cached tree symlink {}",
                                    walk_entry.path().display()
                                )
                            })?;
                            let target_str = target.to_str().ok_or_else(|| {
                                anyhow::anyhow!(
                                    "non-UTF-8 symlink target in cached tree: {}",
                                    walk_entry.path().display()
                                )
                            })?;
                            validate_bundle_symlink_target(rel_str, target_str)?;
                            if dest_path.exists() || fs::symlink_metadata(&dest_path).is_ok() {
                                anyhow::bail!(
                                    "destination already exists: {}",
                                    dest_path.display()
                                );
                            }
                            if let Some(parent) = dest_path.parent()
                                && !parent.is_dir()
                            {
                                fs::create_dir_all(parent).with_context(|| {
                                    format!(
                                        "failed to create parent dirs for {}",
                                        dest_path.display()
                                    )
                                })?;
                            }
                            symlink(target_str, &dest_path).with_context(|| {
                                format!(
                                    "failed to create symlink {} -> {}",
                                    dest_path.display(),
                                    target_str
                                )
                            })?;
                        } else if ft.is_file() {
                            if dest_path.exists() || fs::symlink_metadata(&dest_path).is_ok() {
                                anyhow::bail!(
                                    "destination already exists: {}",
                                    dest_path.display()
                                );
                            }
                            if let Some(parent) = dest_path.parent()
                                && !parent.is_dir()
                            {
                                fs::create_dir_all(parent).with_context(|| {
                                    format!(
                                        "failed to create parent dirs for {}",
                                        dest_path.display()
                                    )
                                })?;
                            }
                            if self.copy_mode {
                                fs::copy(walk_entry.path(), &dest_path).with_context(|| {
                                    format!(
                                        "failed to copy cached tree file {} to {}",
                                        walk_entry.path().display(),
                                        dest_path.display()
                                    )
                                })?;
                                let meta =
                                    walk_entry.metadata().map_err(std::io::Error::other)?;
                                let mode = if (meta.permissions().mode() & 0o111) != 0 {
                                    0o555
                                } else {
                                    0o444
                                };
                                fs::set_permissions(
                                    &dest_path,
                                    fs::Permissions::from_mode(mode),
                                )?;
                            } else {
                                fs::hard_link(walk_entry.path(), &dest_path).with_context(|| {
                                    format!(
                                        "failed to hardlink cached tree file {} to {}",
                                        walk_entry.path().display(),
                                        dest_path.display()
                                    )
                                })?;
                            }
                        } else {
                            anyhow::bail!(
                                "unexpected file type in cached tree at {}",
                                walk_entry.path().display()
                            );
                        }
                    }
                }
            }
        }

        Ok(sandbox)
    }
}

#[cfg(target_os = "linux")]
fn verify_work_dir_not_noexec(work_dir: &Path) -> anyhow::Result<()> {
    let c_work_dir = CString::new(work_dir.as_os_str().as_encoded_bytes())
        .context("worker work_dir path contains NUL byte")?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_work_dir.as_ptr(), &mut stat) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("statvfs failed for work_dir {}", work_dir.display()));
    }
    if (stat.f_flag & libc::ST_NOEXEC) != 0 {
        anyhow::bail!(
            "worker work_dir {} is mounted noexec; cannot execute proc-macros or binaries",
            work_dir.display()
        );
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn verify_work_dir_not_noexec(work_dir: &Path) -> anyhow::Result<()> {
    let c_work_dir = CString::new(work_dir.as_os_str().as_encoded_bytes())
        .context("worker work_dir path contains NUL byte")?;
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statfs(c_work_dir.as_ptr(), &mut stat) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("statfs failed for work_dir {}", work_dir.display()));
    }
    if (stat.f_flags & (libc::MNT_NOEXEC as u32)) != 0 {
        anyhow::bail!(
            "worker work_dir {} is mounted noexec; cannot execute proc-macros or binaries",
            work_dir.display()
        );
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn verify_work_dir_not_noexec(_work_dir: &Path) -> anyhow::Result<()> {
    Ok(())
}

fn validate_job_id(job_id: &str) -> anyhow::Result<()> {
    if job_id.is_empty()
        || !job_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        anyhow::bail!("invalid job_id: {job_id:?}");
    }
    Ok(())
}

fn validate_canonical_rel_path(canonical_path: &str) -> anyhow::Result<&Path> {
    if canonical_path.is_empty() || canonical_path.contains('\0') {
        anyhow::bail!("invalid canonical_path: {canonical_path:?}");
    }
    if canonical_path
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        anyhow::bail!("canonical_path contains empty segment, '.', or '..': {canonical_path:?}");
    }
    let path = Path::new(canonical_path);
    let mut first_normal: Option<&str> = None;
    for comp in path.components() {
        match comp {
            Component::Normal(s) => {
                if first_normal.is_none() {
                    first_normal = s.to_str();
                }
            }
            _ => anyhow::bail!("non-normal component in canonical_path: {canonical_path:?}"),
        }
    }
    match first_normal {
        Some("src" | "out" | "deps" | "native" | "sysroot") => Ok(path),
        Some("clippy_conf")
            if crate::action_key::is_valid_clippy_conf_canonical_path(canonical_path) =>
        {
            Ok(path)
        }
        Some("clippy_conf") => anyhow::bail!(
            "clippy_conf canonical_path must be \"clippy_conf/clippy.toml\" or \"clippy_conf/.clippy.toml\", got {canonical_path:?}"
        ),
        Some("ws_manifest")
            if crate::action_key::is_valid_ws_manifest_canonical_path(canonical_path) =>
        {
            Ok(path)
        }
        Some("ws_manifest") => anyhow::bail!(
            "ws_manifest canonical_path must be \"ws_manifest/Cargo.toml\", got {canonical_path:?}"
        ),
        Some("ws_extra")
            if crate::action_key::is_valid_ws_extra_canonical_path(canonical_path) =>
        {
            Ok(path)
        }
        Some("ws_extra") => {
            anyhow::bail!("invalid ws_extra canonical_path: {canonical_path:?}")
        }
        _ => anyhow::bail!(
            "canonical_path must start with src/, out/, deps/, native/, sysroot/, clippy_conf/, ws_manifest/, or ws_extra/: {canonical_path:?}"
        ),
    }
}

/// Walks `<job_dir>/ws_extra` (if it exists) without following symlinks and returns
/// sorted `(ws_relative_posix_path, host_abs_path)` pairs for every regular file.
/// Fails closed if any symlink/non-regular file is encountered, if count exceeds
/// `MAX_WS_EXTRA_FILES`, if any path fails `parse_valid_ws_extra_rel`, or if any
/// entry conflicts with `ws_rel` via `ws_extra_rel_conflicts_with_ws_rel`.
pub(crate) fn collect_staged_ws_extra_files(
    job_dir: &Path,
    ws_rel: &str,
) -> anyhow::Result<Vec<(String, PathBuf)>> {
    let ws_extra_root = job_dir.join("ws_extra");
    let root_meta = match fs::symlink_metadata(&ws_extra_root) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(e).with_context(|| {
                format!(
                    "failed inspecting staged ws_extra dir {}",
                    ws_extra_root.display()
                )
            });
        }
    };
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        anyhow::bail!(
            "staged ws_extra path must be a real directory: {}",
            ws_extra_root.display()
        );
    }
    if ws_rel.is_empty() {
        anyhow::bail!("ws_extra cannot be staged with empty ws_rel");
    }

    let mut out = Vec::new();
    walk_ws_extra_dir(&ws_extra_root, "", 0, ws_rel, &mut out)?;
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn walk_ws_extra_dir(
    dir: &Path,
    rel_prefix: &str,
    depth: usize,
    ws_rel: &str,
    out: &mut Vec<(String, PathBuf)>,
) -> anyhow::Result<()> {
    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    for entry_res in fs::read_dir(dir)
        .with_context(|| format!("failed reading ws_extra directory {}", dir.display()))?
    {
        let entry = entry_res.with_context(|| {
            format!("failed reading entry in ws_extra directory {}", dir.display())
        })?;
        let file_name = entry.file_name();
        let name = file_name.to_str().ok_or_else(|| {
            anyhow::anyhow!("non-UTF-8 entry name in ws_extra: {:?}", file_name)
        })?;
        entries.push((name.to_string(), entry.path()));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    for (name, path) in entries {
        let next_depth = depth + 1;
        if next_depth > crate::action_key::MAX_WS_EXTRA_PATH_DEPTH {
            anyhow::bail!(
                "staged ws_extra path exceeds MAX_WS_EXTRA_PATH_DEPTH ({})",
                crate::action_key::MAX_WS_EXTRA_PATH_DEPTH
            );
        }
        let rel = if rel_prefix.is_empty() {
            name
        } else {
            format!("{rel_prefix}/{name}")
        };
        let meta = fs::symlink_metadata(&path)
            .with_context(|| format!("failed inspecting ws_extra entry {}", path.display()))?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            anyhow::bail!("symlink not allowed in ws_extra: {}", path.display());
        }
        if ft.is_dir() {
            walk_ws_extra_dir(&path, &rel, next_depth, ws_rel, out)?;
        } else if ft.is_file() {
            if out.len() + 1 > crate::action_key::MAX_WS_EXTRA_FILES {
                anyhow::bail!(
                    "staged ws_extra files exceed MAX_WS_EXTRA_FILES ({})",
                    crate::action_key::MAX_WS_EXTRA_FILES
                );
            }
            let canonical = format!("{}{rel}", crate::action_key::WS_EXTRA_PREFIX);
            if crate::action_key::parse_valid_ws_extra_rel(&canonical).is_none() {
                anyhow::bail!("invalid staged ws_extra path: {canonical:?}");
            }
            if crate::action_key::ws_extra_rel_conflicts_with_ws_rel(&rel, ws_rel) {
                anyhow::bail!(
                    "staged ws_extra path {canonical:?} conflicts with workspace member path {ws_rel:?}"
                );
            }
            out.push((rel, path));
        } else {
            anyhow::bail!("non-regular file in ws_extra: {}", path.display());
        }
    }
    Ok(())
}

fn validate_symlink_target(dest_rel: &Path, symlink_target: &str) -> anyhow::Result<()> {
    if symlink_target.is_empty() || symlink_target.contains('\0') {
        anyhow::bail!("invalid symlink_target: {symlink_target:?}");
    }
    if symlink_target
        .split('/')
        .any(|seg| seg.is_empty() || seg == ".")
    {
        anyhow::bail!(
            "symlink_target must not contain '.' or empty segments: {symlink_target:?}"
        );
    }
    let target_path = Path::new(symlink_target);
    if !target_path.is_relative() {
        anyhow::bail!("symlink_target must be relative: {symlink_target:?}");
    }

    // Resolve lexically relative to dest.parent() inside job_dir.
    let mut stack: Vec<std::ffi::OsString> = match dest_rel.parent() {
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
                anyhow::bail!("symlink_target must not contain '.': {symlink_target:?}");
            }
            Component::ParentDir => {
                if saw_normal {
                    anyhow::bail!(
                        "symlink_target {symlink_target:?} contains '..' after normal component"
                    );
                }
                if stack.pop().is_none() {
                    anyhow::bail!(
                        "symlink_target {symlink_target:?} escapes sandbox root from {}",
                        dest_rel.display()
                    );
                }
            }
            Component::Normal(s) => {
                saw_normal = true;
                stack.push(s.to_os_string());
            }
            Component::RootDir | Component::Prefix(_) => {
                anyhow::bail!("symlink_target must be relative: {symlink_target:?}");
            }
        }
    }

    if stack.is_empty() {
        anyhow::bail!(
            "symlink_target {symlink_target:?} resolves to sandbox root rather than strictly inside it"
        );
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;
    use tempfile::TempDir;

    #[test]
    fn sandbox_rejects_path_traversal_and_escaping_symlink() {
        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            1024 * 1024,
            true,
        )
        .unwrap();

        let digest = mgr
            .cas
            .put_bytes(None, false, b"fn main() {}", Duration::from_secs(10))
            .unwrap();

        // Reject "../escape.rs"
        let err = mgr
            .materialize(
                "job-escape",
                &[InputFile {
                    canonical_path: "../escape.rs".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest: digest.clone(),
                    symlink_target: String::new(),
                }],
            )
            .unwrap_err();
        assert!(err.to_string().contains(".."));
        assert!(!mgr.work_dir.join("job-escape").exists());

        // Reject empty path
        let err_empty = mgr
            .materialize(
                "job-empty",
                &[InputFile {
                    canonical_path: String::new(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest: digest.clone(),
                    symlink_target: String::new(),
                }],
            )
            .unwrap_err();
        assert!(err_empty.to_string().contains("invalid canonical_path"));
        assert!(!mgr.work_dir.join("job-empty").exists());

        // Reject absolute path and "."
        assert!(
            mgr.materialize(
                "job-abs",
                &[InputFile {
                    canonical_path: "/etc/passwd".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest: digest.clone(),
                    symlink_target: String::new(),
                }],
            )
            .is_err()
        );
        assert!(
            mgr.materialize(
                "job-dot",
                &[InputFile {
                    canonical_path: "./lib.rs".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest: digest.clone(),
                    symlink_target: String::new(),
                }],
            )
            .is_err()
        );

        // Reject symlink escaping job_dir relative to dest.parent()
        // dest = job_dir/src/link.rs -> dest.parent() = job_dir/src -> ../../outside escapes job_dir
        let err_sym = mgr
            .materialize(
                "job-sym-escape",
                &[InputFile {
                    canonical_path: "src/link.rs".to_string(),
                    kind: InputKind::Symlink as i32,
                    is_executable: false,
                    digest: String::new(),
                    symlink_target: "../../outside".to_string(),
                }],
            )
            .unwrap_err();
        assert!(err_sym.to_string().contains("escapes sandbox root"));
        assert!(!mgr.work_dir.join("job-sym-escape").exists());

        // Also reject symlink resolving to job_dir itself ("..") from "src/link.rs"
        assert!(
            mgr.materialize(
                "job-sym-root",
                &[InputFile {
                    canonical_path: "src/link.rs".to_string(),
                    kind: InputKind::Symlink as i32,
                    is_executable: false,
                    digest: String::new(),
                    symlink_target: "..".to_string(),
                }],
            )
            .is_err()
        );

        // Valid relative symlink staying inside job_dir succeeds
        let ok_sb = mgr
            .materialize(
                "job-sym-ok",
                &[
                    InputFile {
                        canonical_path: "src/real.rs".to_string(),
                        kind: InputKind::Regular as i32,
                        is_executable: false,
                        digest,
                        symlink_target: String::new(),
                    },
                    InputFile {
                        canonical_path: "src/sub/link.rs".to_string(),
                        kind: InputKind::Symlink as i32,
                        is_executable: false,
                        digest: String::new(),
                        symlink_target: "../real.rs".to_string(),
                    },
                ],
            )
            .unwrap();
        assert_eq!(
            fs::read_link(ok_sb.job_dir.join("src/sub/link.rs")).unwrap(),
            PathBuf::from("../real.rs")
        );
    }

    #[test]
    fn sandbox_materializes_hardlinks_and_cleans_on_drop() {
        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            1024 * 1024,
            false,
        )
        .unwrap();

        let reg_data = b"pub fn hello() -> i32 { 42 }\n";
        let exec_data = b"#!/bin/sh\nexit 0\n";
        let reg_digest = mgr
            .cas
            .put_bytes(None, false, reg_data, Duration::from_secs(10))
            .unwrap();
        let exec_digest = mgr
            .cas
            .put_bytes(None, true, exec_data, Duration::from_secs(10))
            .unwrap();

        let cas_reg_path = mgr
            .cas
            .blob_path(&CasBlobKey::new(reg_digest.clone(), false))
            .unwrap();
        let cas_exec_path = mgr
            .cas
            .blob_path(&CasBlobKey::new(exec_digest.clone(), true))
            .unwrap();
        let cas_reg_ino = fs::metadata(&cas_reg_path).unwrap().ino();
        let cas_exec_ino = fs::metadata(&cas_exec_path).unwrap().ino();

        let job_dir_path;
        {
            let sb = mgr
                .materialize(
                    "job_123",
                    &[
                        InputFile {
                            canonical_path: "src/lib.rs".to_string(),
                            kind: InputKind::Regular as i32,
                            is_executable: false,
                            digest: reg_digest,
                            symlink_target: String::new(),
                        },
                        InputFile {
                            canonical_path: "deps/0/tool.sh".to_string(),
                            kind: InputKind::Regular as i32,
                            is_executable: true,
                            digest: exec_digest,
                            symlink_target: String::new(),
                        },
                    ],
                )
                .unwrap();

            job_dir_path = sb.job_dir.clone();
            assert!(job_dir_path.exists());

            let mat_reg_meta = fs::metadata(sb.src_dir.join("lib.rs")).unwrap();
            let mat_exec_meta = fs::metadata(sb.job_dir.join("deps/0/tool.sh")).unwrap();

            if !mgr.copy_mode {
                assert_eq!(mat_reg_meta.ino(), cas_reg_ino);
                assert_eq!(mat_exec_meta.ino(), cas_exec_ino);
            }
            assert_eq!(mat_reg_meta.mode() & 0o777, 0o444);
            assert_eq!(mat_exec_meta.mode() & 0o777, 0o555);
        }

        assert!(
            !job_dir_path.exists(),
            "job_dir {} must be deleted on Drop",
            job_dir_path.display()
        );
    }

    #[test]
    fn sandbox_rejects_symlink_chain_escape() {
        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            1024 * 1024,
            true,
        )
        .unwrap();

        let digest = mgr
            .cas
            .put_bytes(None, false, b"fn main() {}", Duration::from_secs(10))
            .unwrap();

        // Symlink target with `..` after a normal component can escape via symlink chains.
        let err_chain = mgr
            .materialize(
                "job-chain",
                &[InputFile {
                    canonical_path: "src/a/b/c/d/link.rs".to_string(),
                    kind: InputKind::Symlink as i32,
                    is_executable: false,
                    digest: String::new(),
                    symlink_target: "x/x/x/../../../etc/passwd".to_string(),
                }],
            )
            .unwrap_err();
        assert!(err_chain.to_string().contains(".."));
        assert!(!mgr.work_dir.join("job-chain").exists());

        // Reject canonical_path in emit/ or root (e.g. args.rsp) or with empty segments.
        let err_emit = mgr
            .materialize(
                "job-emit",
                &[InputFile {
                    canonical_path: "emit/foo".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest: digest.clone(),
                    symlink_target: String::new(),
                }],
            )
            .unwrap_err();
        assert!(err_emit.to_string().contains("must start with"));
        assert!(!mgr.work_dir.join("job-emit").exists());

        assert!(
            mgr.materialize(
                "job-rsp",
                &[InputFile {
                    canonical_path: "args.rsp".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest: digest.clone(),
                    symlink_target: String::new(),
                }],
            )
            .is_err()
        );

        assert!(
            mgr.materialize(
                "job-empty-seg",
                &[InputFile {
                    canonical_path: "src//lib.rs".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest,
                    symlink_target: String::new(),
                }],
            )
            .is_err()
        );
    }

    #[test]
    fn sandbox_materialize_tree_bundle_hardlinks_symlinks_and_copy_mode() {
        use crate::tree_bundle::{TreeEntry, TreeEntryKind, encode_tree_bundle};

        let mut src_entries = vec![
            TreeEntry {
                rel_path: "lib.rs".to_string(),
                kind: TreeEntryKind::Regular {
                    is_executable: false,
                    data: b"pub fn lib_fn() -> u32 { 7 }\n".to_vec(),
                },
            },
            TreeEntry {
                rel_path: "bin/run.sh".to_string(),
                kind: TreeEntryKind::Regular {
                    is_executable: true,
                    data: b"#!/bin/sh\nexit 0\n".to_vec(),
                },
            },
            TreeEntry {
                rel_path: "sub/link.rs".to_string(),
                kind: TreeEntryKind::Symlink {
                    target: "../lib.rs".to_string(),
                },
            },
        ];
        let src_bundle = encode_tree_bundle(&mut src_entries).unwrap();
        let src_digest = blake3::hash(&src_bundle).to_hex().to_string();

        let mut out_entries = vec![TreeEntry {
            rel_path: "generated.rs".to_string(),
            kind: TreeEntryKind::Regular {
                is_executable: false,
                data: b"pub const GEN: u32 = 99;\n".to_vec(),
            },
        }];
        let out_bundle = encode_tree_bundle(&mut out_entries).unwrap();
        let out_digest = blake3::hash(&out_bundle).to_hex().to_string();

        for copy_mode in [false, true] {
            let dir = TempDir::new().unwrap();
            let mut mgr = SandboxManager::new(
                dir.path().join("cas"),
                dir.path().join("work"),
                4 * 1024 * 1024,
                true,
            )
            .unwrap();
            mgr.copy_mode = copy_mode;

            let _p_src = mgr
                .tree_cache
                .put_bundle(&src_digest, &src_bundle, Duration::from_secs(60), &mgr.cas)
                .unwrap();
            let _p_out = mgr
                .tree_cache
                .put_bundle(&out_digest, &out_bundle, Duration::from_secs(60), &mgr.cas)
                .unwrap();

            let cached_src_lib = mgr.tree_cache.tree_path(&src_digest).unwrap().join("lib.rs");
            let cached_src_ino = fs::metadata(&cached_src_lib).unwrap().ino();

            let sb = mgr
                .materialize(
                    "job-tree-ok",
                    &[
                        InputFile {
                            canonical_path: "src".to_string(),
                            kind: InputKind::TreeBundle as i32,
                            is_executable: false,
                            digest: src_digest.clone(),
                            symlink_target: String::new(),
                        },
                        InputFile {
                            canonical_path: "out".to_string(),
                            kind: InputKind::TreeBundle as i32,
                            is_executable: false,
                            digest: out_digest.clone(),
                            symlink_target: String::new(),
                        },
                    ],
                )
                .unwrap();

            let mat_lib_meta = fs::metadata(sb.src_dir.join("lib.rs")).unwrap();
            let mat_exec_meta = fs::metadata(sb.src_dir.join("bin/run.sh")).unwrap();
            let mat_out_meta = fs::metadata(sb.job_dir.join("out/generated.rs")).unwrap();

            assert_eq!(mat_lib_meta.mode() & 0o777, 0o444);
            assert_eq!(mat_exec_meta.mode() & 0o777, 0o555);
            assert_eq!(mat_out_meta.mode() & 0o777, 0o444);
            if mgr.copy_mode {
                assert_ne!(mat_lib_meta.ino(), cached_src_ino);
            } else {
                assert_eq!(mat_lib_meta.ino(), cached_src_ino);
            }
            assert_eq!(
                fs::read_link(sb.src_dir.join("sub/link.rs")).unwrap(),
                PathBuf::from("../lib.rs")
            );
            assert_eq!(
                fs::read(sb.job_dir.join("out/generated.rs")).unwrap(),
                b"pub const GEN: u32 = 99;\n"
            );

            // Reject invalid prefix ("deps"), duplicate "src", and colliding Regular/Symlink entries.
            assert!(
                mgr.materialize(
                    "job-bad-deps",
                    &[InputFile {
                        canonical_path: "deps".to_string(),
                        kind: InputKind::TreeBundle as i32,
                        is_executable: false,
                        digest: src_digest.clone(),
                        symlink_target: String::new(),
                    }],
                )
                .is_err()
            );
            assert!(
                mgr.materialize(
                    "job-dup-src",
                    &[
                        InputFile {
                            canonical_path: "src".to_string(),
                            kind: InputKind::TreeBundle as i32,
                            is_executable: false,
                            digest: src_digest.clone(),
                            symlink_target: String::new(),
                        },
                        InputFile {
                            canonical_path: "src".to_string(),
                            kind: InputKind::TreeBundle as i32,
                            is_executable: false,
                            digest: out_digest.clone(),
                            symlink_target: String::new(),
                        },
                    ],
                )
                .is_err()
            );
            let reg_digest = mgr
                .cas
                .put_bytes(None, false, b"collide", Duration::from_secs(60))
                .unwrap();
            assert!(
                mgr.materialize(
                    "job-collide-reg",
                    &[
                        InputFile {
                            canonical_path: "src".to_string(),
                            kind: InputKind::TreeBundle as i32,
                            is_executable: false,
                            digest: src_digest.clone(),
                            symlink_target: String::new(),
                        },
                        InputFile {
                            canonical_path: "src/extra.rs".to_string(),
                            kind: InputKind::Regular as i32,
                            is_executable: false,
                            digest: reg_digest.clone(),
                            symlink_target: String::new(),
                        },
                    ],
                )
                .is_err()
            );
            assert!(
                mgr.materialize(
                    "job-collide-sym",
                    &[
                        InputFile {
                            canonical_path: "out/link".to_string(),
                            kind: InputKind::Symlink as i32,
                            is_executable: false,
                            digest: String::new(),
                            symlink_target: "generated.rs".to_string(),
                        },
                        InputFile {
                            canonical_path: "out".to_string(),
                            kind: InputKind::TreeBundle as i32,
                            is_executable: false,
                            digest: out_digest.clone(),
                            symlink_target: String::new(),
                        },
                    ],
                )
                .is_err()
            );
        }
    }

    #[test]
    fn sandbox_materializes_sysroot_tree_bundle_and_rejects_collisions() {
        use crate::tree_bundle::{TreeEntry, TreeEntryKind, encode_tree_bundle};

        let mut sysroot_entries = vec![
            TreeEntry {
                rel_path: "metadata.json".to_string(),
                kind: TreeEntryKind::Regular {
                    is_executable: false,
                    data: b"{}".to_vec(),
                },
            },
            TreeEntry {
                rel_path: "lib/libc.so".to_string(),
                kind: TreeEntryKind::Symlink {
                    target: "libc.so.6".to_string(),
                },
            },
            TreeEntry {
                rel_path: "lib/libc.so.6".to_string(),
                kind: TreeEntryKind::Regular {
                    is_executable: false,
                    data: b"elf".to_vec(),
                },
            },
        ];
        let bundle = encode_tree_bundle(&mut sysroot_entries).unwrap();
        let digest = blake3::hash(&bundle).to_hex().to_string();

        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            4 * 1024 * 1024,
            true,
        )
        .unwrap();
        let _pin = mgr
            .tree_cache
            .put_bundle(&digest, &bundle, Duration::from_secs(60), &mgr.cas)
            .unwrap();

        let sb = mgr
            .materialize(
                "job-sysroot-ok",
                &[InputFile {
                    canonical_path: "sysroot".to_string(),
                    kind: InputKind::TreeBundle as i32,
                    is_executable: false,
                    digest: digest.clone(),
                    symlink_target: String::new(),
                }],
            )
            .unwrap();
        assert_eq!(fs::read(sb.job_dir.join("sysroot/metadata.json")).unwrap(), b"{}");
        assert_eq!(
            fs::read_link(sb.job_dir.join("sysroot/lib/libc.so")).unwrap(),
            PathBuf::from("libc.so.6")
        );

        let reg_digest = mgr
            .cas
            .put_bytes(None, false, b"evil", Duration::from_secs(60))
            .unwrap();
        assert!(
            mgr.materialize(
                "job-sysroot-collide",
                &[
                    InputFile {
                        canonical_path: "sysroot".to_string(),
                        kind: InputKind::TreeBundle as i32,
                        is_executable: false,
                        digest,
                        symlink_target: String::new(),
                    },
                    InputFile {
                        canonical_path: "sysroot/metadata.json".to_string(),
                        kind: InputKind::Regular as i32,
                        is_executable: false,
                        digest: reg_digest,
                        symlink_target: String::new(),
                    },
                ],
            )
            .is_err()
        );
    }

    #[test]
    fn sandbox_materializes_darwin_two_mount_sysroot_and_rejects_prefix_collision() {
        use crate::tree_bundle::{TreeEntry, TreeEntryKind, encode_tree_bundle};

        let mut sdk_entries = vec![TreeEntry {
            rel_path: "usr/lib/libSystem.tbd".to_string(),
            kind: TreeEntryKind::Regular {
                is_executable: false,
                data: b"--- !tapi-tbd\n".to_vec(),
            },
        }];
        let sdk_bundle = encode_tree_bundle(&mut sdk_entries).unwrap();
        let sdk_digest = blake3::hash(&sdk_bundle).to_hex().to_string();

        let mut ext_entries = vec![TreeEntry {
            rel_path: "0/libfoo.tbd".to_string(),
            kind: TreeEntryKind::Regular {
                is_executable: false,
                data: b"--- !tapi-tbd\n".to_vec(),
            },
        }];
        let ext_bundle = encode_tree_bundle(&mut ext_entries).unwrap();
        let ext_digest = blake3::hash(&ext_bundle).to_hex().to_string();

        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            4 * 1024 * 1024,
            true,
        )
        .unwrap();
        let _sdk_pin = mgr
            .tree_cache
            .put_bundle(&sdk_digest, &sdk_bundle, Duration::from_secs(60), &mgr.cas)
            .unwrap();
        let _ext_pin = mgr
            .tree_cache
            .put_bundle(&ext_digest, &ext_bundle, Duration::from_secs(60), &mgr.cas)
            .unwrap();
        let meta_digest = mgr
            .cas
            .put_bytes(
                None,
                false,
                br#"{"version":1,"flavor":"darwin"}"#,
                Duration::from_secs(60),
            )
            .unwrap();

        let sb = mgr
            .materialize(
                "job-darwin-two-mount-ok",
                &[
                    InputFile {
                        canonical_path: "sysroot/sdk".to_string(),
                        kind: InputKind::TreeBundle as i32,
                        is_executable: false,
                        digest: sdk_digest.clone(),
                        symlink_target: String::new(),
                    },
                    InputFile {
                        canonical_path: "sysroot/metadata.json".to_string(),
                        kind: InputKind::Regular as i32,
                        is_executable: false,
                        digest: meta_digest.clone(),
                        symlink_target: String::new(),
                    },
                    InputFile {
                        canonical_path: "sysroot/ext".to_string(),
                        kind: InputKind::TreeBundle as i32,
                        is_executable: false,
                        digest: ext_digest.clone(),
                        symlink_target: String::new(),
                    },
                ],
            )
            .unwrap();

        assert_eq!(
            fs::read(sb.job_dir.join("sysroot/sdk/usr/lib/libSystem.tbd")).unwrap(),
            b"--- !tapi-tbd\n"
        );
        assert_eq!(
            fs::read(sb.job_dir.join("sysroot/metadata.json")).unwrap(),
            br#"{"version":1,"flavor":"darwin"}"#
        );
        assert_eq!(
            fs::read(sb.job_dir.join("sysroot/ext/0/libfoo.tbd")).unwrap(),
            b"--- !tapi-tbd\n"
        );

        // TreeBundle-vs-TreeBundle prefix collision: "sysroot" + "sysroot/sdk"
        assert!(
            mgr.materialize(
                "job-darwin-collide-tree",
                &[
                    InputFile {
                        canonical_path: "sysroot".to_string(),
                        kind: InputKind::TreeBundle as i32,
                        is_executable: false,
                        digest: sdk_digest.clone(),
                        symlink_target: String::new(),
                    },
                    InputFile {
                        canonical_path: "sysroot/sdk".to_string(),
                        kind: InputKind::TreeBundle as i32,
                        is_executable: false,
                        digest: ext_digest,
                        symlink_target: String::new(),
                    },
                ],
            )
            .is_err()
        );

        // Bidirectional collision: Regular "sysroot" + TreeBundle "sysroot/sdk"
        assert!(
            mgr.materialize(
                "job-darwin-collide-reg-parent",
                &[
                    InputFile {
                        canonical_path: "sysroot".to_string(),
                        kind: InputKind::Regular as i32,
                        is_executable: false,
                        digest: meta_digest.clone(),
                        symlink_target: String::new(),
                    },
                    InputFile {
                        canonical_path: "sysroot/sdk".to_string(),
                        kind: InputKind::TreeBundle as i32,
                        is_executable: false,
                        digest: sdk_digest.clone(),
                        symlink_target: String::new(),
                    },
                ],
            )
            .is_err()
        );

        // Bidirectional collision: Symlink "sysroot" + TreeBundle "sysroot/sdk"
        assert!(
            mgr.materialize(
                "job-darwin-collide-sym-parent",
                &[
                    InputFile {
                        canonical_path: "sysroot".to_string(),
                        kind: InputKind::Symlink as i32,
                        is_executable: false,
                        digest: String::new(),
                        symlink_target: "src".to_string(),
                    },
                    InputFile {
                        canonical_path: "sysroot/sdk".to_string(),
                        kind: InputKind::TreeBundle as i32,
                        is_executable: false,
                        digest: sdk_digest,
                        symlink_target: String::new(),
                    },
                ],
            )
            .is_err()
        );
    }

    #[test]
    fn sandbox_materializes_clippy_conf_regular_file_and_rejects_traversal_and_symlink() {
        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            1024 * 1024,
            true,
        )
        .unwrap();

        let conf_bytes = b"msrv = \"1.88.0\"\n";
        let conf_digest = mgr
            .cas
            .put_bytes(None, false, conf_bytes, Duration::from_secs(10))
            .unwrap();
        let exec_digest = mgr
            .cas
            .put_bytes(None, true, conf_bytes, Duration::from_secs(10))
            .unwrap();

        // Both clippy_conf/clippy.toml and clippy_conf/.clippy.toml materialize with mode 0o444.
        for (idx, rel) in ["clippy_conf/clippy.toml", "clippy_conf/.clippy.toml"]
            .into_iter()
            .enumerate()
        {
            let sb = mgr
                .materialize(
                    &format!("job-clippy-ok-{idx}"),
                    &[InputFile {
                        canonical_path: rel.to_string(),
                        kind: InputKind::Regular as i32,
                        is_executable: false,
                        digest: conf_digest.clone(),
                        symlink_target: String::new(),
                    }],
                )
                .unwrap();
            let path = sb.job_dir.join(rel);
            assert_eq!(fs::read(&path).unwrap(), conf_bytes);
            assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o444);
        }

        // Reject other filenames under clippy_conf/, traversal, symlinks, executable entries, and duplicates.
        assert!(
            mgr.materialize(
                "job-clippy-bad-name",
                &[InputFile {
                    canonical_path: "clippy_conf/other.toml".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest: conf_digest.clone(),
                    symlink_target: String::new(),
                }],
            )
            .is_err()
        );
        assert!(
            mgr.materialize(
                "job-clippy-traversal",
                &[InputFile {
                    canonical_path: "clippy_conf/../src/clippy.toml".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest: conf_digest.clone(),
                    symlink_target: String::new(),
                }],
            )
            .is_err()
        );
        assert!(
            mgr.materialize(
                "job-clippy-symlink",
                &[InputFile {
                    canonical_path: "clippy_conf/clippy.toml".to_string(),
                    kind: InputKind::Symlink as i32,
                    is_executable: false,
                    digest: String::new(),
                    symlink_target: "../src/clippy.toml".to_string(),
                }],
            )
            .is_err()
        );
        assert!(
            mgr.materialize(
                "job-clippy-exec",
                &[InputFile {
                    canonical_path: "clippy_conf/clippy.toml".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: true,
                    digest: exec_digest,
                    symlink_target: String::new(),
                }],
            )
            .is_err()
        );
        assert!(
            mgr.materialize(
                "job-clippy-dup",
                &[
                    InputFile {
                        canonical_path: "clippy_conf/clippy.toml".to_string(),
                        kind: InputKind::Regular as i32,
                        is_executable: false,
                        digest: conf_digest.clone(),
                        symlink_target: String::new(),
                    },
                    InputFile {
                        canonical_path: "clippy_conf/.clippy.toml".to_string(),
                        kind: InputKind::Regular as i32,
                        is_executable: false,
                        digest: conf_digest,
                        symlink_target: String::new(),
                    },
                ],
            )
            .is_err()
        );
    }

    #[test]
    fn sandbox_materializes_ws_manifest_regular_file_and_rejects_invalid_paths() {
        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            1024 * 1024,
            true,
        )
        .unwrap();

        let ws_bytes = b"[workspace]\nmembers = [\"crates/foo\"]\n";
        let ws_digest = mgr
            .cas
            .put_bytes(None, false, ws_bytes, Duration::from_secs(10))
            .unwrap();
        let exec_digest = mgr
            .cas
            .put_bytes(None, true, ws_bytes, Duration::from_secs(10))
            .unwrap();

        let sb = mgr
            .materialize(
                "job-ws-manifest-ok",
                &[InputFile {
                    canonical_path: "ws_manifest/Cargo.toml".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest: ws_digest.clone(),
                    symlink_target: String::new(),
                }],
            )
            .unwrap();
        let path = sb.job_dir.join("ws_manifest/Cargo.toml");
        assert_eq!(fs::read(&path).unwrap(), ws_bytes);
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o444);

        for (idx, bad_path) in [
            "ws_manifest",
            "ws_manifest/other.toml",
            "ws_manifest/sub/Cargo.toml",
            "ws_manifest/../src/Cargo.toml",
        ]
        .into_iter()
        .enumerate()
        {
            assert!(
                mgr.materialize(
                    &format!("job-ws-manifest-bad-{idx}"),
                    &[InputFile {
                        canonical_path: bad_path.to_string(),
                        kind: InputKind::Regular as i32,
                        is_executable: false,
                        digest: ws_digest.clone(),
                        symlink_target: String::new(),
                    }],
                )
                .is_err(),
                "expected rejection for {bad_path:?}"
            );
        }

        assert!(
            mgr.materialize(
                "job-ws-manifest-symlink",
                &[InputFile {
                    canonical_path: "ws_manifest/Cargo.toml".to_string(),
                    kind: InputKind::Symlink as i32,
                    is_executable: false,
                    digest: String::new(),
                    symlink_target: "../src/Cargo.toml".to_string(),
                }],
            )
            .is_err()
        );
        assert!(
            mgr.materialize(
                "job-ws-manifest-exec",
                &[InputFile {
                    canonical_path: "ws_manifest/Cargo.toml".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: true,
                    digest: exec_digest,
                    symlink_target: String::new(),
                }],
            )
            .is_err()
        );
        assert!(
            mgr.materialize(
                "job-ws-manifest-dup",
                &[
                    InputFile {
                        canonical_path: "ws_manifest/Cargo.toml".to_string(),
                        kind: InputKind::Regular as i32,
                        is_executable: false,
                        digest: ws_digest.clone(),
                        symlink_target: String::new(),
                    },
                    InputFile {
                        canonical_path: "ws_manifest/Cargo.toml".to_string(),
                        kind: InputKind::Regular as i32,
                        is_executable: false,
                        digest: ws_digest,
                        symlink_target: String::new(),
                    },
                ],
            )
            .is_err()
        );
    }

    #[test]
    fn materialize_accepts_ws_extra_and_rejects_invalid_and_collisions() {
        let dir = TempDir::new().unwrap();
        let mgr = SandboxManager::new(
            dir.path().join("cas"),
            dir.path().join("work"),
            1024 * 1024,
            true,
        )
        .unwrap();

        let readme_bytes = b"# Workspace README\n";
        let guide_bytes = b"guide text\n";
        let readme_digest = mgr
            .cas
            .put_bytes(None, false, readme_bytes, Duration::from_secs(10))
            .unwrap();
        let guide_digest = mgr
            .cas
            .put_bytes(None, false, guide_bytes, Duration::from_secs(10))
            .unwrap();
        let exec_digest = mgr
            .cas
            .put_bytes(None, true, readme_bytes, Duration::from_secs(10))
            .unwrap();

        let mk_reg = |canonical_path: &str, digest: &str| InputFile {
            canonical_path: canonical_path.to_string(),
            kind: InputKind::Regular as i32,
            is_executable: false,
            digest: digest.to_string(),
            symlink_target: String::new(),
        };

        let sb = mgr
            .materialize(
                "job-ws-extra-ok",
                &[
                    mk_reg("ws_extra/README.md", &readme_digest),
                    mk_reg("ws_extra/docs/guide.md", &guide_digest),
                ],
            )
            .unwrap();
        let readme_path = sb.job_dir.join("ws_extra/README.md");
        let guide_path = sb.job_dir.join("ws_extra/docs/guide.md");
        assert_eq!(fs::read(&readme_path).unwrap(), readme_bytes);
        assert_eq!(fs::metadata(&readme_path).unwrap().mode() & 0o777, 0o444);
        assert_eq!(fs::read(&guide_path).unwrap(), guide_bytes);
        assert_eq!(fs::metadata(&guide_path).unwrap().mode() & 0o777, 0o444);

        for (idx, bad_path) in [
            "ws_extra",
            "ws_extra/",
            "ws_extra/Cargo.toml",
            "ws_extra/Cargo.toml/x",
            "ws_extra/../README.md",
            "ws_extra/./README.md",
            "ws_extra/__shardc__/a",
        ]
        .into_iter()
        .enumerate()
        {
            assert!(
                mgr.materialize(
                    &format!("job-ws-extra-bad-{idx}"),
                    &[mk_reg(bad_path, &readme_digest)],
                )
                .is_err(),
                "expected rejection for {bad_path:?}"
            );
        }

        assert!(
            mgr.materialize(
                "job-ws-extra-symlink",
                &[InputFile {
                    canonical_path: "ws_extra/README.md".to_string(),
                    kind: InputKind::Symlink as i32,
                    is_executable: false,
                    digest: String::new(),
                    symlink_target: "../src/README.md".to_string(),
                }],
            )
            .is_err()
        );
        assert!(
            mgr.materialize(
                "job-ws-extra-exec",
                &[InputFile {
                    canonical_path: "ws_extra/README.md".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: true,
                    digest: exec_digest,
                    symlink_target: String::new(),
                }],
            )
            .is_err()
        );
        assert!(
            mgr.materialize(
                "job-ws-extra-dup",
                &[
                    mk_reg("ws_extra/README.md", &readme_digest),
                    mk_reg("ws_extra/README.md", &readme_digest),
                ],
            )
            .is_err()
        );

        let too_many: Vec<InputFile> = (0..=crate::action_key::MAX_WS_EXTRA_FILES)
            .map(|i| mk_reg(&format!("ws_extra/f{i}.txt"), &readme_digest))
            .collect();
        assert!(mgr.materialize("job-ws-extra-too-many", &too_many).is_err());

        assert!(
            mgr.materialize(
                "job-ws-extra-collision",
                &[
                    mk_reg("ws_extra/a", &readme_digest),
                    mk_reg("ws_extra/a/b", &guide_digest),
                ],
            )
            .is_err()
        );
    }

    #[test]
    fn collect_staged_ws_extra_files_rejects_symlink_and_ws_rel_conflict() {
        let dir = TempDir::new().unwrap();

        let job_empty = dir.path().join("job_empty");
        fs::create_dir_all(&job_empty).unwrap();
        assert!(
            collect_staged_ws_extra_files(&job_empty, "src/cmd")
                .unwrap()
                .is_empty()
        );

        let job_ok = dir.path().join("job_ok");
        fs::create_dir_all(job_ok.join("ws_extra/docs")).unwrap();
        fs::create_dir_all(job_ok.join("ws_extra/src/other")).unwrap();
        fs::write(job_ok.join("ws_extra/README.md"), b"readme").unwrap();
        fs::write(job_ok.join("ws_extra/docs/guide.md"), b"guide").unwrap();
        fs::write(job_ok.join("ws_extra/src/other/spec.txt"), b"spec").unwrap();
        let collected = collect_staged_ws_extra_files(&job_ok, "src/cmd").unwrap();
        assert_eq!(
            collected,
            vec![
                (
                    "README.md".to_string(),
                    job_ok.join("ws_extra/README.md")
                ),
                (
                    "docs/guide.md".to_string(),
                    job_ok.join("ws_extra/docs/guide.md")
                ),
                (
                    "src/other/spec.txt".to_string(),
                    job_ok.join("ws_extra/src/other/spec.txt")
                ),
            ]
        );

        // Rejects symlink inside ws_extra/
        let job_sym = dir.path().join("job_sym");
        fs::create_dir_all(job_sym.join("ws_extra")).unwrap();
        symlink("/etc/passwd", job_sym.join("ws_extra/leak.txt")).unwrap();
        assert!(collect_staged_ws_extra_files(&job_sym, "src/cmd").is_err());

        // Rejects symlink as ws_extra itself
        let job_root_sym = dir.path().join("job_root_sym");
        fs::create_dir_all(&job_root_sym).unwrap();
        symlink(job_ok.join("ws_extra"), job_root_sym.join("ws_extra")).unwrap();
        assert!(collect_staged_ws_extra_files(&job_root_sym, "src/cmd").is_err());

        // Rejects file colliding with ws_rel ("src/cmd") or its parent ("src")
        let job_conflict_member = dir.path().join("job_conflict_member");
        fs::create_dir_all(job_conflict_member.join("ws_extra/src")).unwrap();
        fs::write(job_conflict_member.join("ws_extra/src/cmd"), b"x").unwrap();
        assert!(collect_staged_ws_extra_files(&job_conflict_member, "src/cmd").is_err());

        let job_conflict_parent = dir.path().join("job_conflict_parent");
        fs::create_dir_all(job_conflict_parent.join("ws_extra")).unwrap();
        fs::write(job_conflict_parent.join("ws_extra/src"), b"x").unwrap();
        assert!(collect_staged_ws_extra_files(&job_conflict_parent, "src/cmd").is_err());

        // Rejects empty ws_rel when ws_extra exists
        assert!(collect_staged_ws_extra_files(&job_ok, "").is_err());
    }
}
