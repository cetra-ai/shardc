use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::Hash;
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use anyhow::Context;

use crate::client::classify::lexical_normalize;
use crate::proto::GlibcVersion;
use crate::toolchain::{detect_glibc_version, parse_rustc_vv};

const PROBE_CACHE_MAX_ENTRIES: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CachedToolchainProbe {
    pub release: String,
    pub commit_hash: String,
    pub commit_date: String,
    pub host_triple: String,
    pub llvm_version: String,
    pub sysroot_rustc: PathBuf,
    #[serde(default)]
    pub is_clippy: bool,
    #[serde(default)]
    pub is_rustdoc: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NativeTargetCpuResolution {
    /// Concrete LLVM CPU name parsed from `rustc --print=target-cpus` (e.g., `"znver2"`, `"apple-m3"`).
    pub cpu: String,
    /// Deterministic sorted comma-separated feature delta (e.g., `"-avx512f,-avx512vl,+sha"`),
    /// or `None` when `native` and `cpu` have identical `target_feature` sets.
    pub feature_delta: Option<String>,
}

/// Parses the concrete host CPU name from `rustc --print=target-cpus` stdout.
pub fn parse_native_target_cpu_from_target_cpus(stdout: &str) -> Option<String> {
    for line in stdout.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("native") else {
            continue;
        };
        if !rest.chars().next().is_some_and(|c| c.is_ascii_whitespace()) {
            continue;
        }
        let (_, after) = rest.split_once("(currently ")?;
        let (raw_cpu, _) = after.split_once(')')?;
        let cpu = raw_cpu.trim();
        if cpu.is_empty()
            || cpu.eq_ignore_ascii_case("native")
            || cpu.chars().any(|c| !c.is_ascii_graphic())
        {
            return None;
        }
        return Some(cpu.to_string());
    }
    None
}

fn extract_target_features(cfg_stdout: &str) -> BTreeSet<String> {
    cfg_stdout
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            let feat = trimmed
                .strip_prefix("target_feature=\"")?
                .strip_suffix('"')?;
            if feat.is_empty() {
                None
            } else {
                Some(feat.to_string())
            }
        })
        .collect()
}

/// Computes the deterministic sorted `target_feature` delta between
/// `rustc -C target-cpu=native --print=cfg` and `rustc -C target-cpu=<cpu> --print=cfg`.
pub fn compute_target_feature_delta(
    native_cfg_stdout: &str,
    cpu_cfg_stdout: &str,
) -> Option<String> {
    let native_set = extract_target_features(native_cfg_stdout);
    let cpu_set = extract_target_features(cpu_cfg_stdout);
    let mut parts = Vec::new();
    for feat in cpu_set.difference(&native_set) {
        parts.push(format!("-{feat}"));
    }
    for feat in native_set.difference(&cpu_set) {
        parts.push(format!("+{feat}"));
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(","))
    }
}

/// Probes the local `rustc` / `clippy-driver` binary for `-C target-cpu=native` resolution.
pub async fn probe_native_target_cpu_local(
    driver_path: &Path,
    cwd: &Path,
    client_env: &HashMap<String, String>,
    inherit_os_env: bool,
) -> Option<NativeTargetCpuResolution> {
    let build_cmd = || {
        let mut cmd = tokio::process::Command::new(driver_path);
        cmd.current_dir(cwd)
            .stdin(Stdio::null())
            .kill_on_drop(true);
        if !inherit_os_env {
            cmd.env_clear().envs(client_env);
        }
        cmd.env_remove("SHARDC_AUTH_TOKEN")
            .env_remove("CLIPPY_ARGS")
            .env_remove("RUSTDOCFLAGS")
            .env("RUSTUP_AUTO_INSTALL", "0");
        cmd
    };

    let target_cpus_out = build_cmd()
        .arg("--print=target-cpus")
        .output()
        .await
        .ok()?;
    if !target_cpus_out.status.success() {
        return None;
    }
    let target_cpus_stdout = String::from_utf8_lossy(&target_cpus_out.stdout);
    let cpu = parse_native_target_cpu_from_target_cpus(&target_cpus_stdout)?;

    let native_cfg_out = build_cmd()
        .args(["-C", "target-cpu=native", "--print=cfg"])
        .output()
        .await
        .ok()?;
    if !native_cfg_out.status.success() {
        return None;
    }

    let cpu_cfg_flag = format!("target-cpu={cpu}");
    let cpu_cfg_out = build_cmd()
        .args(["-C", &cpu_cfg_flag, "--print=cfg"])
        .output()
        .await
        .ok()?;
    if !cpu_cfg_out.status.success() {
        return None;
    }

    let native_cfg_stdout = String::from_utf8_lossy(&native_cfg_out.stdout);
    let cpu_cfg_stdout = String::from_utf8_lossy(&cpu_cfg_out.stdout);
    let feature_delta = compute_target_feature_delta(&native_cfg_stdout, &cpu_cfg_stdout);

    Some(NativeTargetCpuResolution { cpu, feature_delta })
}

/// Extracts the short commit hash from `clippy-driver -V` stdout (e.g.
/// `clippy 0.1.88 (6b00bc388 2025-06-23)` -> `Some("6b00bc388")`).
pub fn parse_clippy_short_commit_from_v(v_stdout: &str) -> Option<&str> {
    let trimmed = v_stdout.trim();
    if !trimmed.starts_with("clippy ") {
        return None;
    }
    let without_paren = trimmed.strip_suffix(')')?;
    let open_idx = without_paren.rfind('(')?;
    let inside = &without_paren[open_idx + 1..];
    let hash = inside.split_whitespace().next()?;
    if hash.len() >= 7 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(hash)
    } else {
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FileStatStamp {
    dev: u64,
    ino: u64,
    full_ctime_nsec: i128,
    full_mtime_nsec: i128,
    size: u64,
}

#[cfg(not(unix))]
fn system_time_to_unix_nanos(t: std::io::Result<SystemTime>) -> i128 {
    match t {
        Ok(ts) => match ts.duration_since(SystemTime::UNIX_EPOCH) {
            Ok(d) => i128::from(d.as_secs()) * 1_000_000_000 + i128::from(d.subsec_nanos()),
            Err(e) => {
                let d = e.duration();
                -(i128::from(d.as_secs()) * 1_000_000_000 + i128::from(d.subsec_nanos()))
            }
        },
        Err(_) => 0,
    }
}

impl FileStatStamp {
    fn from_path_and_metadata(path: &Path, meta: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            let _ = path;
            Self {
                dev: meta.dev(),
                ino: meta.ino(),
                full_ctime_nsec: i128::from(meta.ctime()) * 1_000_000_000
                    + i128::from(meta.ctime_nsec()),
                full_mtime_nsec: i128::from(meta.mtime()) * 1_000_000_000
                    + i128::from(meta.mtime_nsec()),
                size: meta.size(),
            }
        }
        #[cfg(not(unix))]
        {
            let (dev, ino) = crate::platform::file_identity_from_path(path)
                .map(|id| (id.dev, id.ino))
                .unwrap_or((0, 0));
            Self {
                dev,
                ino,
                full_ctime_nsec: system_time_to_unix_nanos(meta.created()),
                full_mtime_nsec: system_time_to_unix_nanos(meta.modified()),
                size: meta.len(),
            }
        }
    }

    fn from_file_and_metadata(file: &std::fs::File, meta: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            let _ = file;
            Self {
                dev: meta.dev(),
                ino: meta.ino(),
                full_ctime_nsec: i128::from(meta.ctime()) * 1_000_000_000
                    + i128::from(meta.ctime_nsec()),
                full_mtime_nsec: i128::from(meta.mtime()) * 1_000_000_000
                    + i128::from(meta.mtime_nsec()),
                size: meta.size(),
            }
        }
        #[cfg(not(unix))]
        {
            let (dev, ino) = crate::platform::file_identity_from_file(file)
                .map(|id| (id.dev, id.ino))
                .unwrap_or((0, 0));
            Self {
                dev,
                ino,
                full_ctime_nsec: system_time_to_unix_nanos(meta.created()),
                full_mtime_nsec: system_time_to_unix_nanos(meta.modified()),
                size: meta.len(),
            }
        }
    }

    fn from_regular_file(path: &Path) -> Option<Self> {
        let meta = std::fs::metadata(path).ok()?;
        if !meta.is_file() {
            return None;
        }
        Some(Self::from_path_and_metadata(path, &meta))
    }
}

struct LruMap<K, V> {
    map: HashMap<K, (V, u64)>,
    order: BTreeMap<u64, K>,
    next_seq: u64,
}

impl<K, V> LruMap<K, V>
where
    K: Eq + Hash + Clone,
{
    fn new() -> Self {
        Self {
            map: HashMap::new(),
            order: BTreeMap::new(),
            next_seq: 0,
        }
    }

    fn len(&self) -> usize {
        self.map.len()
    }

    fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        let (val, seq) = self.map.get_mut(key)?;
        self.order.remove(seq);
        self.next_seq = self.next_seq.wrapping_add(1);
        *seq = self.next_seq;
        self.order.insert(self.next_seq, key.clone());
        Some(val)
    }

    fn remove(&mut self, key: &K) -> Option<V> {
        let (val, seq) = self.map.remove(key)?;
        self.order.remove(&seq);
        Some(val)
    }

    fn insert(&mut self, key: K, val: V, max_entries: usize) {
        if max_entries == 0 {
            return;
        }
        if let Some((old_val, old_seq)) = self.map.get_mut(&key) {
            self.order.remove(old_seq);
            self.next_seq = self.next_seq.wrapping_add(1);
            *old_val = val;
            *old_seq = self.next_seq;
            self.order.insert(self.next_seq, key);
            return;
        }
        while self.map.len() >= max_entries {
            let Some((&oldest_seq, _)) = self.order.iter().next() else {
                break;
            };
            if let Some(oldest_key) = self.order.remove(&oldest_seq) {
                self.map.remove(&oldest_key);
            }
        }
        self.next_seq = self.next_seq.wrapping_add(1);
        self.order.insert(self.next_seq, key.clone());
        self.map.insert(key, (val, self.next_seq));
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DepFileInfo {
    /// BLAKE3 digest of the real artifact bytes (embedded digest when `is_stub == true`).
    pub digest: String,
    /// Uncompressed byte length of the real artifact (embedded `size_bytes` when `is_stub == true`).
    pub size_bytes: u64,
    /// `true` when the on-disk file is a valid `MRSTUB01` pointer stub.
    pub is_stub: bool,
    /// Executable permission of the real artifact (embedded `is_executable` when `is_stub == true`).
    pub is_executable: bool,
    /// Optional glibc `(major, minor)` recorded on stubbed host `.so` artifacts.
    pub linked_glibc: Option<(u32, u32)>,
}

fn stream_remaining_to_hasher(
    file: &mut std::fs::File,
    path: &Path,
    hasher: &mut blake3::Hasher,
    total_read: &mut u64,
) -> anyhow::Result<()> {
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .with_context(|| format!("failed to read {}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        *total_read += n as u64;
    }
    Ok(())
}

fn inspect_open_dep_file(
    file: &mut std::fs::File,
    before_meta: &std::fs::Metadata,
    path: &Path,
) -> anyhow::Result<DepFileInfo> {
    let mut hasher = blake3::Hasher::new();
    let mut total_read = 0u64;

    if before_meta.len() == crate::stub::STUB_FILE_LEN as u64 {
        let cap = crate::stub::STUB_FILE_LEN + 1;
        let mut buf = Vec::with_capacity(cap);
        let mut chunk = vec![0u8; cap];
        while buf.len() < cap {
            let remaining = cap - buf.len();
            let n = file
                .read(&mut chunk[..remaining])
                .with_context(|| format!("failed to read {}", path.display()))?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }

        if buf.len() == crate::stub::STUB_FILE_LEN
            && let Ok(stub) = crate::stub::decode_stub(&buf)
        {
            return Ok(DepFileInfo {
                digest: stub.digest,
                size_bytes: stub.size_bytes,
                is_stub: true,
                is_executable: stub.is_executable,
                linked_glibc: stub.linked_glibc,
            });
        }

        hasher.update(&buf);
        total_read = buf.len() as u64;
    }

    stream_remaining_to_hasher(file, path, &mut hasher, &mut total_read)?;
    Ok(DepFileInfo {
        digest: hasher.finalize().to_hex().to_string(),
        size_bytes: total_read,
        is_stub: false,
        is_executable: crate::platform::metadata_is_unix_executable(before_meta),
        linked_glibc: None,
    })
}

/// Inspects a dependency/target artifact without using a daemon cache.
/// NEVER call this on `src/`, `out/`, or `native/` files — use raw hashing for those.
pub fn inspect_dep_file_uncached(path: &Path) -> anyhow::Result<DepFileInfo> {
    let mut file = std::fs::File::open(path)
        .with_context(|| format!("failed to open {}", path.display()))?;
    let before_meta = file
        .metadata()
        .with_context(|| format!("failed to stat open file {}", path.display()))?;
    anyhow::ensure!(
        before_meta.is_file(),
        "cannot inspect non-regular file {}",
        path.display()
    );
    inspect_open_dep_file(&mut file, &before_meta, path)
}

struct FileHashCacheInner {
    entries: LruMap<FileStatStamp, String>,
    dep_entries: LruMap<FileStatStamp, DepFileInfo>,
    #[cfg(test)]
    hits: u64,
}

pub struct FileHashCache {
    inner: Mutex<FileHashCacheInner>,
    max_entries: usize,
}

impl FileHashCache {
    pub fn new(max_entries: usize) -> Self {
        Self {
            inner: Mutex::new(FileHashCacheInner {
                entries: LruMap::new(),
                dep_entries: LruMap::new(),
                #[cfg(test)]
                hits: 0,
            }),
            max_entries,
        }
    }

    pub fn hash_file(&self, path: &Path) -> anyhow::Result<String> {
        let meta = std::fs::metadata(path)
            .with_context(|| format!("failed to stat {}", path.display()))?;
        anyhow::ensure!(
            meta.is_file(),
            "cannot hash non-regular file {}",
            path.display()
        );
        let key = FileStatStamp::from_path_and_metadata(path, &meta);
        let racy = is_racy_mtime(&meta);

        if !racy {
            let mut inner = self.inner.lock().expect("file hash cache mutex poisoned");
            if let Some(digest) = inner.entries.get_mut(&key) {
                let digest = digest.clone();
                #[cfg(test)]
                {
                    inner.hits += 1;
                }
                return Ok(digest);
            }
        }

        let mut file = std::fs::File::open(path)
            .with_context(|| format!("failed to open {}", path.display()))?;
        let before_meta = file
            .metadata()
            .with_context(|| format!("failed to stat open file {}", path.display()))?;
        anyhow::ensure!(
            before_meta.is_file(),
            "cannot hash non-regular file {}",
            path.display()
        );
        let before_key = FileStatStamp::from_file_and_metadata(&file, &before_meta);

        let mut hasher = blake3::Hasher::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = file
                .read(&mut buf)
                .with_context(|| format!("failed to read {}", path.display()))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        let digest = hasher.finalize().to_hex().to_string();

        let after_meta = file
            .metadata()
            .with_context(|| format!("failed to stat open file {} after read", path.display()))?;
        let after_key = FileStatStamp::from_file_and_metadata(&file, &after_meta);

        if before_key == after_key && !is_racy_mtime(&after_meta) {
            let mut inner = self.inner.lock().expect("file hash cache mutex poisoned");
            inner
                .entries
                .insert(after_key, digest.clone(), self.max_entries);
        }
        Ok(digest)
    }

    pub fn inspect_dep_file(&self, path: &Path) -> anyhow::Result<DepFileInfo> {
        let meta = std::fs::metadata(path)
            .with_context(|| format!("failed to stat {}", path.display()))?;
        anyhow::ensure!(
            meta.is_file(),
            "cannot inspect non-regular file {}",
            path.display()
        );
        let key = FileStatStamp::from_path_and_metadata(path, &meta);
        let racy = is_racy_mtime(&meta);

        if !racy {
            let mut inner = self.inner.lock().expect("file hash cache mutex poisoned");
            if let Some(info) = inner.dep_entries.get_mut(&key) {
                let info = info.clone();
                #[cfg(test)]
                {
                    inner.hits += 1;
                }
                return Ok(info);
            }
        }

        let mut file = std::fs::File::open(path)
            .with_context(|| format!("failed to open {}", path.display()))?;
        let before_meta = file
            .metadata()
            .with_context(|| format!("failed to stat open file {}", path.display()))?;
        anyhow::ensure!(
            before_meta.is_file(),
            "cannot inspect non-regular file {}",
            path.display()
        );
        let before_key = FileStatStamp::from_file_and_metadata(&file, &before_meta);

        let info = inspect_open_dep_file(&mut file, &before_meta, path)?;

        let after_meta = file
            .metadata()
            .with_context(|| format!("failed to stat open file {} after read", path.display()))?;
        let after_key = FileStatStamp::from_file_and_metadata(&file, &after_meta);

        if before_key == after_key && !is_racy_mtime(&after_meta) {
            let mut inner = self.inner.lock().expect("file hash cache mutex poisoned");
            inner
                .dep_entries
                .insert(after_key, info.clone(), self.max_entries);
        }
        Ok(info)
    }

    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .expect("file hash cache mutex poisoned")
            .entries
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner
            .lock()
            .expect("file hash cache mutex poisoned")
            .entries
            .is_empty()
    }

    #[cfg(test)]
    pub fn hits(&self) -> u64 {
        self.inner
            .lock()
            .expect("file hash cache mutex poisoned")
            .hits
    }
}

fn is_racy_mtime(meta: &std::fs::Metadata) -> bool {
    let Ok(mtime) = meta.modified() else {
        return true;
    };
    match SystemTime::now().duration_since(mtime) {
        Ok(elapsed) => elapsed < Duration::from_secs(1),
        Err(_) => true,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ProbeDriverKind {
    Rustc,
    Clippy,
    Rustdoc,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ProbeCacheKey {
    driver_path: PathBuf,
    dev: u64,
    ino: u64,
    full_mtime_nsec: i128,
    size: u64,
    rustup_toolchain: Option<String>,
    rustup_home: Option<String>,
    home: Option<String>,
    cwd: PathBuf,
    driver_kind: ProbeDriverKind,
}

struct ProbeCacheEntry {
    result: Option<CachedToolchainProbe>,
    sysroot_rustc_stat: Option<FileStatStamp>,
    settings_toml_path: Option<PathBuf>,
    settings_toml_stat: Option<FileStatStamp>,
    toolchain_file: Option<(PathBuf, FileStatStamp)>,
    probed_at: Instant,
}

struct NativeCpuCacheEntry {
    result: Option<NativeTargetCpuResolution>,
    probed_at: Instant,
    settings_toml_path: Option<PathBuf>,
    settings_toml_stat: Option<FileStatStamp>,
    toolchain_file: Option<(PathBuf, FileStatStamp)>,
}

struct ValidatedDriverProbe {
    driver_path: PathBuf,
    canonical_path: PathBuf,
    driver_kind: ProbeDriverKind,
    is_rustup_shim: bool,
    key: ProbeCacheKey,
}

fn validate_driver_for_probe(
    rustc_path: &Path,
    cwd: &Path,
    client_env: &HashMap<String, String>,
    allow_rustdoc: bool,
) -> Option<ValidatedDriverProbe> {
    let requested_name = rustc_path.file_name().and_then(|n| n.to_str())?;
    let requested_stem = crate::platform::strip_exe_suffix(requested_name).to_ascii_lowercase();
    let driver_kind = match requested_stem.as_str() {
        "rustc" => ProbeDriverKind::Rustc,
        "clippy-driver" => ProbeDriverKind::Clippy,
        "rustdoc" if allow_rustdoc => ProbeDriverKind::Rustdoc,
        _ => return None,
    };

    let driver_path = resolve_driver_path(rustc_path, cwd, client_env)?;
    let resolved_stem = driver_path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| crate::platform::strip_exe_suffix(n).to_ascii_lowercase());
    if resolved_stem.as_deref() != Some(requested_stem.as_str()) {
        return None;
    }

    let canonical_path = crate::platform::canonicalize_clean(&driver_path).ok()?;
    let canonical_name = canonical_path.file_name().and_then(|n| n.to_str())?;
    let canonical_stem = crate::platform::strip_exe_suffix(canonical_name).to_ascii_lowercase();
    let allowed_canonical = match driver_kind {
        ProbeDriverKind::Clippy => {
            canonical_stem == "clippy-driver"
                || canonical_stem == "rustup"
                || canonical_stem.starts_with("clippy-driver-")
                || canonical_stem.starts_with("rustup")
        }
        ProbeDriverKind::Rustc => {
            canonical_stem == "rustc"
                || canonical_stem == "rustup"
                || canonical_stem.starts_with("rustc-")
                || canonical_stem.starts_with("rustup")
        }
        ProbeDriverKind::Rustdoc => {
            canonical_stem == "rustdoc"
                || canonical_stem == "rustup"
                || canonical_stem.starts_with("rustdoc-")
                || canonical_stem.starts_with("rustup")
        }
    };
    if !allowed_canonical {
        return None;
    }

    let driver_stat = FileStatStamp::from_regular_file(&driver_path)?;
    let is_rustup_shim = canonical_stem == "rustup"
        || canonical_stem.starts_with("rustup")
        || driver_path
            .parent()
            .map(|p| p.join(crate::platform::exe_name("rustup")))
            .and_then(|p| FileStatStamp::from_regular_file(&p))
            .is_some_and(|st| st.dev == driver_stat.dev && st.ino == driver_stat.ino);

    let key = ProbeCacheKey {
        driver_path: driver_path.clone(),
        dev: driver_stat.dev,
        ino: driver_stat.ino,
        full_mtime_nsec: driver_stat.full_mtime_nsec,
        size: driver_stat.size,
        rustup_toolchain: crate::client::env::get_env_case_insensitive(
            client_env,
            "RUSTUP_TOOLCHAIN",
        )
        .cloned(),
        rustup_home: crate::client::env::get_env_case_insensitive(client_env, "RUSTUP_HOME")
            .cloned(),
        home: crate::client::env::get_env_case_insensitive(client_env, "HOME")
            .filter(|s| !s.is_empty())
            .or_else(|| {
                crate::client::env::get_env_case_insensitive(client_env, "USERPROFILE")
                    .filter(|s| !s.is_empty())
            })
            .cloned(),
        cwd: cwd.to_path_buf(),
        driver_kind,
    };

    Some(ValidatedDriverProbe {
        driver_path,
        canonical_path,
        driver_kind,
        is_rustup_shim,
        key,
    })
}

fn cache_env_fresh(
    probed_at: Instant,
    ttl: Duration,
    settings_toml_path: Option<&Path>,
    settings_toml_stat: Option<FileStatStamp>,
    toolchain_file: &Option<(PathBuf, FileStatStamp)>,
    cwd: &Path,
) -> bool {
    probed_at.elapsed() < ttl
        && settings_toml_path.and_then(FileStatStamp::from_regular_file) == settings_toml_stat
        && &find_nearest_toolchain_file(cwd) == toolchain_file
}

pub struct ProbeCache {
    inner: Mutex<LruMap<ProbeCacheKey, ProbeCacheEntry>>,
    native_cpu_cache: Mutex<LruMap<ProbeCacheKey, NativeCpuCacheEntry>>,
    ttl: Duration,
    max_entries: usize,
    glibc: OnceLock<Option<GlibcVersion>>,
}

impl ProbeCache {
    pub fn new(ttl: Duration) -> Self {
        Self {
            inner: Mutex::new(LruMap::new()),
            native_cpu_cache: Mutex::new(LruMap::new()),
            ttl,
            max_entries: PROBE_CACHE_MAX_ENTRIES,
            glibc: OnceLock::new(),
        }
    }

    pub async fn probe_driver(
        &self,
        rustc_path: &Path,
        cwd: &Path,
        client_env: &HashMap<String, String>,
    ) -> Option<CachedToolchainProbe> {
        let validated = validate_driver_for_probe(rustc_path, cwd, client_env, true)?;

        {
            let mut cache = self.inner.lock().expect("probe cache mutex poisoned");
            if let Some(entry) = cache.get_mut(&validated.key) {
                let sysroot_ok = match &entry.result {
                    Some(probe) => {
                        FileStatStamp::from_regular_file(&probe.sysroot_rustc)
                            == entry.sysroot_rustc_stat
                    }
                    None => entry.sysroot_rustc_stat.is_none(),
                };
                if sysroot_ok
                    && cache_env_fresh(
                        entry.probed_at,
                        self.ttl,
                        entry.settings_toml_path.as_deref(),
                        entry.settings_toml_stat,
                        &entry.toolchain_file,
                        cwd,
                    )
                {
                    return entry.result.clone();
                }
                cache.remove(&validated.key);
            }
        }

        let settings_toml_path = resolve_settings_toml_path(cwd, client_env);
        let settings_toml_stat = settings_toml_path
            .as_deref()
            .and_then(FileStatStamp::from_regular_file);
        let toolchain_file = find_nearest_toolchain_file(cwd);
        let probed_at = Instant::now();

        let (result, sysroot_rustc_stat) = match execute_driver_probe(
            &validated.driver_path,
            &validated.canonical_path,
            cwd,
            client_env,
            validated.driver_kind,
            validated.is_rustup_shim,
        )
        .await
        {
            Some((probe, stat)) => (Some(probe), Some(stat)),
            None => (None, None),
        };

        let mut cache = self.inner.lock().expect("probe cache mutex poisoned");
        cache.insert(
            validated.key,
            ProbeCacheEntry {
                result: result.clone(),
                sysroot_rustc_stat,
                settings_toml_path,
                settings_toml_stat,
                toolchain_file,
                probed_at,
            },
            self.max_entries,
        );

        result
    }

    pub async fn probe_native_target_cpu(
        &self,
        rustc_path: &Path,
        cwd: &Path,
        client_env: &HashMap<String, String>,
    ) -> Option<NativeTargetCpuResolution> {
        let validated = validate_driver_for_probe(rustc_path, cwd, client_env, false)?;

        {
            let mut cache = self
                .native_cpu_cache
                .lock()
                .expect("native cpu cache mutex poisoned");
            if let Some(entry) = cache.get_mut(&validated.key) {
                if cache_env_fresh(
                    entry.probed_at,
                    self.ttl,
                    entry.settings_toml_path.as_deref(),
                    entry.settings_toml_stat,
                    &entry.toolchain_file,
                    cwd,
                ) {
                    return entry.result.clone();
                }
                cache.remove(&validated.key);
            }
        }

        let settings_toml_path = resolve_settings_toml_path(cwd, client_env);
        let settings_toml_stat = settings_toml_path
            .as_deref()
            .and_then(FileStatStamp::from_regular_file);
        let toolchain_file = find_nearest_toolchain_file(cwd);
        let probed_at = Instant::now();

        let result =
            probe_native_target_cpu_local(&validated.driver_path, cwd, client_env, false).await;

        let mut cache = self
            .native_cpu_cache
            .lock()
            .expect("native cpu cache mutex poisoned");
        cache.insert(
            validated.key,
            NativeCpuCacheEntry {
                result: result.clone(),
                probed_at,
                settings_toml_path,
                settings_toml_stat,
                toolchain_file,
            },
            self.max_entries,
        );

        result
    }

    pub fn cached_glibc(&self) -> Option<GlibcVersion> {
        *self.glibc.get_or_init(detect_glibc_version)
    }
}

fn has_path_separator(path: &Path) -> bool {
    let mut comps = path.components();
    !(comps.next().is_some_and(|c| matches!(c, Component::Normal(_))) && comps.next().is_none())
}

fn is_executable_file(path: &Path) -> bool {
    crate::platform::is_executable_file(path)
}

fn resolve_driver_path(
    rustc_path: &Path,
    cwd: &Path,
    client_env: &HashMap<String, String>,
) -> Option<PathBuf> {
    if !has_path_separator(rustc_path) {
        let path_var = crate::client::env::get_env_case_insensitive(client_env, "PATH")?;
        for dir in std::env::split_paths(path_var) {
            let base = if dir.as_os_str().is_empty() {
                cwd.to_path_buf()
            } else if dir.is_relative() {
                cwd.join(&dir)
            } else {
                dir
            };
            let candidate = lexical_normalize(&base.join(rustc_path));
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
            if cfg!(windows)
                && candidate
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| crate::platform::strip_exe_suffix(n).len() == n.len())
            {
                let with_exe = crate::platform::append_os_suffix(&candidate, ".exe");
                if is_executable_file(&with_exe) {
                    return Some(with_exe);
                }
            }
        }
        None
    } else {
        let candidate = if rustc_path.is_relative() {
            lexical_normalize(&cwd.join(rustc_path))
        } else {
            lexical_normalize(rustc_path)
        };
        if is_executable_file(&candidate) {
            Some(candidate)
        } else if cfg!(windows)
            && candidate
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| crate::platform::strip_exe_suffix(n).len() == n.len())
        {
            let with_exe = crate::platform::append_os_suffix(&candidate, ".exe");
            is_executable_file(&with_exe).then_some(with_exe)
        } else {
            None
        }
    }
}

fn resolve_settings_toml_path(
    cwd: &Path,
    client_env: &HashMap<String, String>,
) -> Option<PathBuf> {
    if let Some(rh) =
        crate::client::env::get_env_case_insensitive(client_env, "RUSTUP_HOME")
            .filter(|s| !s.is_empty())
    {
        let rh_path = Path::new(rh);
        let base = if rh_path.is_relative() {
            lexical_normalize(&cwd.join(rh_path))
        } else {
            rh_path.to_path_buf()
        };
        Some(base.join("settings.toml"))
    } else {
        crate::client::env::get_env_case_insensitive(client_env, "HOME")
            .filter(|s| !s.is_empty())
            .or_else(|| {
                crate::client::env::get_env_case_insensitive(client_env, "USERPROFILE")
                    .filter(|s| !s.is_empty())
            })
            .map(|h| PathBuf::from(h).join(".rustup").join("settings.toml"))
    }
}

fn find_nearest_toolchain_file(cwd: &Path) -> Option<(PathBuf, FileStatStamp)> {
    for dir in cwd.ancestors() {
        for name in ["rust-toolchain.toml", "rust-toolchain"] {
            let candidate = dir.join(name);
            if let Some(stamp) = FileStatStamp::from_regular_file(&candidate) {
                return Some((candidate, stamp));
            }
        }
    }
    None
}

fn driver_probe_command(
    program: &Path,
    cwd: &Path,
    client_env: &HashMap<String, String>,
) -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new(program);
    cmd.env_clear()
        .envs(client_env)
        .env_remove("SHARDC_AUTH_TOKEN")
        .env_remove("CLIPPY_ARGS")
        .env_remove("RUSTDOCFLAGS")
        .current_dir(cwd)
        .stdin(Stdio::null())
        .kill_on_drop(true);
    cmd
}

async fn execute_driver_probe(
    driver_path: &Path,
    canonical_path: &Path,
    cwd: &Path,
    client_env: &HashMap<String, String>,
    driver_kind: ProbeDriverKind,
    is_rustup_shim: bool,
) -> Option<(CachedToolchainProbe, FileStatStamp)> {
    let v_out = driver_probe_command(driver_path, cwd, client_env)
        .arg("-V")
        .output()
        .await
        .ok()?;
    if !v_out.status.success() {
        return None;
    }
    let v_str = String::from_utf8_lossy(&v_out.stdout);
    let clippy_short_hash = match driver_kind {
        ProbeDriverKind::Rustc => {
            if !v_str.starts_with("rustc ") {
                return None;
            }
            None
        }
        ProbeDriverKind::Clippy => Some(parse_clippy_short_commit_from_v(&v_str)?.to_string()),
        ProbeDriverKind::Rustdoc => {
            if !v_str.starts_with("rustdoc ") {
                return None;
            }
            None
        }
    };

    let vv_out = driver_probe_command(driver_path, cwd, client_env)
        .arg("-vV")
        .output()
        .await
        .ok()?;
    if !vv_out.status.success() {
        return None;
    }
    let vv_str = String::from_utf8_lossy(&vv_out.stdout);
    let (release, commit_hash, commit_date, host_triple, llvm_version) =
        parse_rustc_vv(&vv_str)?;
    if let Some(short_hash) = clippy_short_hash.as_deref()
        && !commit_hash.starts_with(short_hash)
    {
        return None;
    }

    let (sysroot_rustc, sysroot_rustc_stat) = match driver_kind {
        ProbeDriverKind::Rustc | ProbeDriverKind::Clippy => {
            let sysroot_out = driver_probe_command(driver_path, cwd, client_env)
                .args(["--print", "sysroot"])
                .output()
                .await
                .ok()?;
            if !sysroot_out.status.success() {
                return None;
            }
            let sysroot = String::from_utf8_lossy(&sysroot_out.stdout)
                .trim()
                .to_string();
            if sysroot.is_empty() {
                return None;
            }

            let bin_name = match driver_kind {
                ProbeDriverKind::Rustc => crate::platform::exe_name("rustc"),
                ProbeDriverKind::Clippy => crate::platform::exe_name("clippy-driver"),
                ProbeDriverKind::Rustdoc => unreachable!(),
            };
            let sysroot_rustc = PathBuf::from(sysroot).join("bin").join(bin_name);
            let stat = FileStatStamp::from_regular_file(&sysroot_rustc)?;
            (sysroot_rustc, stat)
        }
        ProbeDriverKind::Rustdoc => {
            let mut resolved = None;
            if is_rustup_shim
                && let Some(sibling) = driver_path
                    .parent()
                    .map(|p| p.join(crate::platform::exe_name("rustc")))
                && is_executable_file(&sibling)
                && let Ok(sysroot_out) = driver_probe_command(&sibling, cwd, client_env)
                    .args(["--print", "sysroot"])
                    .output()
                    .await
                && sysroot_out.status.success()
            {
                let sysroot = String::from_utf8_lossy(&sysroot_out.stdout)
                    .trim()
                    .to_string();
                if !sysroot.is_empty() {
                    let cand = PathBuf::from(sysroot)
                        .join("bin")
                        .join(crate::platform::exe_name("rustdoc"));
                    if let Some(stat) = FileStatStamp::from_regular_file(&cand) {
                        resolved = Some((cand, stat));
                    }
                }
            }
            match resolved {
                Some(pair) => pair,
                None => (
                    canonical_path.to_path_buf(),
                    FileStatStamp::from_regular_file(canonical_path)?,
                ),
            }
        }
    };

    Some((
        CachedToolchainProbe {
            release,
            commit_hash,
            commit_date,
            host_triple,
            llvm_version,
            sysroot_rustc,
            is_clippy: driver_kind == ProbeDriverKind::Clippy,
            is_rustdoc: driver_kind == ProbeDriverKind::Rustdoc,
        },
        sysroot_rustc_stat,
    ))
}

pub fn prune_expired_dag_files(dag_dir: &Path, max_age: Duration) -> usize {
    let now = SystemTime::now();
    let mut deleted = 0usize;

    for entry in walkdir::WalkDir::new(dag_dir)
        .into_iter()
        .filter_map(Result::ok)
    {
        if !entry.file_type().is_file() {
            continue;
        }
        if !matches!(
            entry.path().extension().and_then(|e| e.to_str()),
            Some("json" | "lock")
        ) {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let Ok(mtime) = meta.modified() else {
            continue;
        };
        if let Ok(age) = now.duration_since(mtime)
            && age > max_age
            && std::fs::remove_file(entry.path()).is_ok()
        {
            deleted += 1;
        }
    }

    deleted
}

pub const CRATE_TIME_STORE_VERSION: u32 = 2;
pub const CRATE_TIME_MAX_ENTRIES: usize = 4096;
pub const CRATE_TIME_MIN_SAMPLE_MS: u64 = 10;
pub const CRATE_TIME_MAX_SAMPLE_MS: u64 = 600_000;
pub const CRATE_TIME_MAX_UNIT_SAMPLE_MS: u64 = 12_000_000; // 600s * max worker speed 20.0
const CRATE_TIME_ALPHA: f64 = 0.35;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CrateTimeEntry {
    pub unit_ewma_ms: f64,
    pub samples: u32,
    pub last_updated_unix_secs: u64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PersistedCrateTimesV2 {
    pub version: u32,
    pub entries: BTreeMap<String, CrateTimeEntry>,
}

fn sanitize_speed_score(speed_score: f64) -> f64 {
    if speed_score.is_finite() && speed_score > 0.0 {
        speed_score
    } else {
        1.0
    }
}

struct CrateTimeInner {
    entries: BTreeMap<String, CrateTimeEntry>,
    write_gen: u64,
    flushed_gen: u64,
}

pub struct CrateTimeStore {
    path: PathBuf,
    inner: Mutex<CrateTimeInner>,
    flush_lock: Mutex<()>,
}

fn evict_oldest_crate_time_entries(
    entries: &mut BTreeMap<String, CrateTimeEntry>,
    max_entries: usize,
) {
    while entries.len() > max_entries {
        let Some(oldest_key) = entries
            .iter()
            .min_by(|(ka, va), (kb, vb)| {
                va.last_updated_unix_secs
                    .cmp(&vb.last_updated_unix_secs)
                    .then_with(|| ka.cmp(kb))
            })
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        entries.remove(&oldest_key);
    }
}

impl CrateTimeStore {
    pub fn open(path: PathBuf) -> Arc<Self> {
        let entries = match std::fs::read(&path) {
            Ok(bytes) => match serde_json::from_slice::<PersistedCrateTimesV2>(&bytes) {
                Ok(mut doc) if doc.version == CRATE_TIME_STORE_VERSION => {
                    doc.entries.retain(|k, v| {
                        !k.is_empty() && v.unit_ewma_ms.is_finite() && v.unit_ewma_ms > 0.0
                    });
                    for entry in doc.entries.values_mut() {
                        entry.unit_ewma_ms = entry
                            .unit_ewma_ms
                            .clamp(1.0, CRATE_TIME_MAX_UNIT_SAMPLE_MS as f64);
                    }
                    evict_oldest_crate_time_entries(&mut doc.entries, CRATE_TIME_MAX_ENTRIES);
                    doc.entries
                }
                Ok(doc) => {
                    tracing::debug!(
                        path = %path.display(),
                        version = doc.version,
                        expected_version = CRATE_TIME_STORE_VERSION,
                        "discarding unsupported crate_times.json version"
                    );
                    BTreeMap::new()
                }
                Err(err) => {
                    tracing::debug!(
                        path = %path.display(),
                        error = %err,
                        "ignoring legacy or corrupt crate_times.json"
                    );
                    BTreeMap::new()
                }
            },
            Err(err) => {
                if err.kind() != std::io::ErrorKind::NotFound {
                    tracing::debug!(
                        path = %path.display(),
                        error = %err,
                        "failed to read crate_times.json"
                    );
                }
                BTreeMap::new()
            }
        };

        Arc::new(Self {
            path,
            inner: Mutex::new(CrateTimeInner {
                entries,
                write_gen: 0,
                flushed_gen: 0,
            }),
            flush_lock: Mutex::new(()),
        })
    }

    pub fn estimate_unit_ms(&self, key: &str) -> Option<f64> {
        let inner = self.inner.lock().expect("crate_times inner mutex poisoned");
        let entry = inner.entries.get(key)?;
        if !entry.unit_ewma_ms.is_finite() || entry.unit_ewma_ms <= 0.0 {
            return None;
        }
        Some(
            entry
                .unit_ewma_ms
                .clamp(1.0, CRATE_TIME_MAX_UNIT_SAMPLE_MS as f64),
        )
    }

    pub fn estimate_wall_ms(&self, key: &str, worker_speed_score: f64) -> Option<u64> {
        let unit = self.estimate_unit_ms(key)?;
        let speed = sanitize_speed_score(worker_speed_score);
        Some(
            (unit / speed)
                .round()
                .clamp(1.0, CRATE_TIME_MAX_SAMPLE_MS as f64) as u64,
        )
    }

    pub fn record_normalized(&self, key: &str, wall_duration_ms: u64, speed_score: f64) {
        if key.is_empty() || wall_duration_ms < CRATE_TIME_MIN_SAMPLE_MS {
            return;
        }
        let speed = sanitize_speed_score(speed_score);
        let wall_clamped = wall_duration_ms.min(CRATE_TIME_MAX_SAMPLE_MS) as f64;
        let unit_sample =
            (wall_clamped * speed).clamp(1.0, CRATE_TIME_MAX_UNIT_SAMPLE_MS as f64);
        let now_secs = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let mut inner = self.inner.lock().expect("crate_times inner mutex poisoned");
        match inner.entries.get_mut(key) {
            Some(entry) => {
                entry.unit_ewma_ms =
                    entry.unit_ewma_ms * (1.0 - CRATE_TIME_ALPHA) + unit_sample * CRATE_TIME_ALPHA;
                entry.samples = entry.samples.saturating_add(1);
                entry.last_updated_unix_secs = now_secs;
            }
            None => {
                inner.entries.insert(
                    key.to_string(),
                    CrateTimeEntry {
                        unit_ewma_ms: unit_sample,
                        samples: 1,
                        last_updated_unix_secs: now_secs,
                    },
                );
            }
        }
        inner.write_gen = inner.write_gen.saturating_add(1);
        evict_oldest_crate_time_entries(&mut inner.entries, CRATE_TIME_MAX_ENTRIES);
    }

    pub fn flush_if_dirty(&self) -> anyhow::Result<bool> {
        let _flush_guard = self
            .flush_lock
            .lock()
            .expect("crate_times flush_lock poisoned");
        let (snapshot_gen, snapshot) = {
            let inner = self.inner.lock().expect("crate_times inner mutex poisoned");
            if inner.flushed_gen == inner.write_gen {
                return Ok(false);
            }
            (inner.write_gen, inner.entries.clone())
        };

        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent).with_context(|| {
            format!(
                "failed to create crate_times parent directory {}",
                parent.display()
            )
        })?;
        let doc = PersistedCrateTimesV2 {
            version: CRATE_TIME_STORE_VERSION,
            entries: snapshot,
        };
        let bytes = serde_json::to_vec(&doc)?;
        let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
        tmp.write_all(&bytes)?;
        tmp.as_file().flush()?;
        tmp.into_temp_path().persist(&self.path).map_err(|e| e.error)?;

        let mut inner = self.inner.lock().expect("crate_times inner mutex poisoned");
        inner.flushed_gen = inner.flushed_gen.max(snapshot_gen);
        Ok(true)
    }
}

const LEARNED_ENV_STORE_VERSION: u32 = 1;
const LEARNED_ENV_MAX_ENTRIES: usize = 4_096;
const LEARNED_ENV_MAX_KEYS_PER_CRATE: usize = 32;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct LearnedEnvEntry {
    keys: BTreeSet<String>,
    last_updated_unix_secs: u64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct PersistedLearnedEnvV1 {
    version: u32,
    entries: BTreeMap<String, LearnedEnvEntry>,
}

struct LearnedEnvInner {
    entries: BTreeMap<String, LearnedEnvEntry>,
    write_gen: u64,
    flushed_gen: u64,
}

pub struct LearnedEnvStore {
    path: PathBuf,
    inner: Mutex<LearnedEnvInner>,
    flush_lock: Mutex<()>,
}

fn evict_oldest_learned_env_entries(
    entries: &mut BTreeMap<String, LearnedEnvEntry>,
    max_entries: usize,
) {
    while entries.len() > max_entries {
        let Some(oldest_key) = entries
            .iter()
            .min_by(|(ka, va), (kb, vb)| {
                va.last_updated_unix_secs
                    .cmp(&vb.last_updated_unix_secs)
                    .then_with(|| ka.cmp(kb))
            })
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        entries.remove(&oldest_key);
    }
}

impl LearnedEnvStore {
    pub fn open(path: PathBuf) -> Arc<Self> {
        let entries = match std::fs::read(&path) {
            Ok(bytes) => match serde_json::from_slice::<PersistedLearnedEnvV1>(&bytes) {
                Ok(mut doc) if doc.version == LEARNED_ENV_STORE_VERSION => {
                    doc.entries.retain(|k, v| {
                        if k.is_empty() {
                            return false;
                        }
                        v.keys.retain(|ek| !ek.is_empty());
                        while v.keys.len() > LEARNED_ENV_MAX_KEYS_PER_CRATE {
                            v.keys.pop_last();
                        }
                        !v.keys.is_empty()
                    });
                    evict_oldest_learned_env_entries(&mut doc.entries, LEARNED_ENV_MAX_ENTRIES);
                    doc.entries
                }
                Ok(doc) => {
                    tracing::debug!(
                        path = %path.display(),
                        version = doc.version,
                        expected_version = LEARNED_ENV_STORE_VERSION,
                        "discarding unsupported learned_env.json version"
                    );
                    BTreeMap::new()
                }
                Err(err) => {
                    tracing::debug!(
                        path = %path.display(),
                        error = %err,
                        "ignoring corrupt learned_env.json"
                    );
                    BTreeMap::new()
                }
            },
            Err(err) => {
                if err.kind() != std::io::ErrorKind::NotFound {
                    tracing::debug!(
                        path = %path.display(),
                        error = %err,
                        "failed to read learned_env.json"
                    );
                }
                BTreeMap::new()
            }
        };

        Arc::new(Self {
            path,
            inner: Mutex::new(LearnedEnvInner {
                entries,
                write_gen: 0,
                flushed_gen: 0,
            }),
            flush_lock: Mutex::new(()),
        })
    }

    pub fn get_keys(&self, crate_key: &str) -> Vec<String> {
        let inner = self.inner.lock().expect("learned_env inner mutex poisoned");
        inner
            .entries
            .get(crate_key)
            .map(|entry| entry.keys.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Records new env keys for `crate_key`. Returns `false` early if `crate_key.is_empty()`
    /// or `new_keys` contains no non-empty strings. Returns `true` and bumps `write_gen`
    /// ONLY when at least one new non-empty key is actually inserted (bounded by
    /// `LEARNED_ENV_MAX_KEYS_PER_CRATE`; never inserts an empty `LearnedEnvEntry`). When
    /// inserting a new `crate_key` exceeds `LEARNED_ENV_MAX_ENTRIES`, evicts oldest
    /// `last_updated_unix_secs` (tie-broken by key) down to `LEARNED_ENV_MAX_ENTRIES`,
    /// matching `CrateTimeStore::record_normalized`.
    pub fn record_keys(&self, crate_key: &str, new_keys: &[String]) -> bool {
        if crate_key.is_empty() || !new_keys.iter().any(|k| !k.is_empty()) {
            return false;
        }
        let now_secs = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let mut inner = self.inner.lock().expect("learned_env inner mutex poisoned");
        match inner.entries.get_mut(crate_key) {
            Some(entry) => {
                let mut inserted = false;
                for k in new_keys {
                    if k.is_empty() || entry.keys.contains(k) {
                        continue;
                    }
                    if entry.keys.len() >= LEARNED_ENV_MAX_KEYS_PER_CRATE {
                        break;
                    }
                    if entry.keys.insert(k.clone()) {
                        inserted = true;
                    }
                }
                if !inserted {
                    return false;
                }
                entry.last_updated_unix_secs = now_secs;
                inner.write_gen = inner.write_gen.saturating_add(1);
                true
            }
            None => {
                let mut keys = BTreeSet::new();
                for k in new_keys {
                    if k.is_empty() {
                        continue;
                    }
                    if keys.len() >= LEARNED_ENV_MAX_KEYS_PER_CRATE {
                        break;
                    }
                    keys.insert(k.clone());
                }
                if keys.is_empty() {
                    return false;
                }
                inner.entries.insert(
                    crate_key.to_string(),
                    LearnedEnvEntry {
                        keys,
                        last_updated_unix_secs: now_secs,
                    },
                );
                inner.write_gen = inner.write_gen.saturating_add(1);
                evict_oldest_learned_env_entries(&mut inner.entries, LEARNED_ENV_MAX_ENTRIES);
                true
            }
        }
    }

    /// Atomically persists `learned_env.json` via `tempfile::NamedTempFile::new_in` + `persist`
    /// if dirty, matching `CrateTimeStore::flush_if_dirty`.
    pub fn flush_if_dirty(&self) -> anyhow::Result<bool> {
        let _flush_guard = self
            .flush_lock
            .lock()
            .expect("learned_env flush_lock poisoned");
        let (snapshot_gen, snapshot) = {
            let inner = self.inner.lock().expect("learned_env inner mutex poisoned");
            if inner.flushed_gen == inner.write_gen {
                return Ok(false);
            }
            (inner.write_gen, inner.entries.clone())
        };

        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent).with_context(|| {
            format!(
                "failed to create learned_env parent directory {}",
                parent.display()
            )
        })?;
        let doc = PersistedLearnedEnvV1 {
            version: LEARNED_ENV_STORE_VERSION,
            entries: snapshot,
        };
        let bytes = serde_json::to_vec(&doc)?;
        let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
        tmp.write_all(&bytes)?;
        tmp.as_file().flush()?;
        tmp.into_temp_path().persist(&self.path).map_err(|e| e.error)?;

        let mut inner = self.inner.lock().expect("learned_env inner mutex poisoned");
        inner.flushed_gen = inner.flushed_gen.max(snapshot_gen);
        Ok(true)
    }
}

pub const MAX_BINARY_BASE_STAT_ENTRIES: usize = 512;

/// `ctime`-free file identity immune to Cargo's post-rustc `hard_link(2)` uplift.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BinaryFileIdentity {
    pub dev: u64,        // 0 on Windows
    pub ino: u64,        // 0 on Windows
    pub mtime_sec: i64,
    pub mtime_nsec: u32,
    pub size_bytes: u64,
}

impl BinaryFileIdentity {
    fn from_metadata(meta: &std::fs::Metadata) -> Option<Self> {
        if !meta.is_file() {
            return None;
        }
        #[cfg(unix)]
        {
            Some(Self {
                dev: meta.dev(),
                ino: meta.ino(),
                mtime_sec: meta.mtime(),
                mtime_nsec: u32::try_from(meta.mtime_nsec()).unwrap_or(0),
                size_bytes: meta.len(),
            })
        }
        #[cfg(not(unix))]
        {
            let (mtime_sec, mtime_nsec) = match meta.modified() {
                Ok(ts) => match ts.duration_since(SystemTime::UNIX_EPOCH) {
                    Ok(d) => (
                        i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
                        d.subsec_nanos(),
                    ),
                    Err(e) => {
                        let d = e.duration();
                        if d.subsec_nanos() == 0 {
                            (-(d.as_secs() as i64), 0)
                        } else {
                            (-(d.as_secs() as i64) - 1, 1_000_000_000 - d.subsec_nanos())
                        }
                    }
                },
                Err(_) => (0, 0),
            };
            Some(Self {
                dev: 0,
                ino: 0,
                mtime_sec,
                mtime_nsec,
                size_bytes: meta.len(),
            })
        }
    }

    /// Captures identity from `fs::symlink_metadata` (does not follow symlinks).
    /// Returns `Ok(None)` if path does not exist (`ErrorKind::NotFound`) or is not a regular file.
    pub fn from_path_no_follow(path: &Path) -> std::io::Result<Option<Self>> {
        match std::fs::symlink_metadata(path) {
            Ok(meta) => Ok(Self::from_metadata(&meta)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// Captures identity from an already-opened `File` (`fstat`); returns `Ok(None)` if not a regular file.
    pub fn from_file(file: &std::fs::File) -> std::io::Result<Option<Self>> {
        let meta = file.metadata()?;
        Ok(Self::from_metadata(&meta))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct BinaryBaseLogicalKey {
    pub emit_dir: PathBuf,
    pub crate_name: String,
    pub crate_type: String,
    pub target_triple: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BinaryBaseStatEntry {
    pub emit_path: PathBuf,
    pub logical_key: BinaryBaseLogicalKey,
    pub identity: BinaryFileIdentity,
    pub digest: String,
    pub size_bytes: u64,
    pub mutated_by_postprocess: bool,
    pub is_executable: bool,
    #[serde(default)]
    pub last_used_seq: u64,
}

struct BinaryBaseStatInner {
    by_path: HashMap<PathBuf, BinaryBaseStatEntry>,
    by_logical: HashMap<BinaryBaseLogicalKey, PathBuf>,
    next_seq: u64,
    write_gen: u64,
    flushed_gen: u64,
}

pub struct BinaryBaseStatCache {
    path: PathBuf,
    inner: Mutex<BinaryBaseStatInner>,
    flush_lock: Mutex<()>,
}

fn repoint_logical_key(
    by_path: &HashMap<PathBuf, BinaryBaseStatEntry>,
    by_logical: &mut HashMap<BinaryBaseLogicalKey, PathBuf>,
    key: &BinaryBaseLogicalKey,
) {
    let best = by_path
        .values()
        .filter(|e| &e.logical_key == key)
        .max_by(|a, b| {
            a.last_used_seq
                .cmp(&b.last_used_seq)
                .then_with(|| a.emit_path.cmp(&b.emit_path))
        });
    match best {
        Some(entry) => {
            by_logical.insert(key.clone(), entry.emit_path.clone());
        }
        None => {
            by_logical.remove(key);
        }
    }
}

impl BinaryBaseStatCache {
    pub fn open(path: PathBuf) -> Arc<Self> {
        let mut by_path: HashMap<PathBuf, BinaryBaseStatEntry> = HashMap::new();
        match std::fs::read(&path) {
            Ok(bytes) => match serde_json::from_slice::<Vec<BinaryBaseStatEntry>>(&bytes) {
                Ok(entries) => {
                    for entry in entries {
                        if entry.emit_path.as_os_str().is_empty()
                            || crate::cas::CasStore::validate_digest(&entry.digest).is_err()
                        {
                            continue;
                        }
                        let replace = by_path
                            .get(&entry.emit_path)
                            .is_none_or(|existing| entry.last_used_seq >= existing.last_used_seq);
                        if replace {
                            by_path.insert(entry.emit_path.clone(), entry);
                        }
                    }
                }
                Err(err) => {
                    tracing::debug!(
                        path = %path.display(),
                        error = %err,
                        "ignoring corrupt binary_base_stat_v1.json"
                    );
                }
            },
            Err(err) => {
                if err.kind() != std::io::ErrorKind::NotFound {
                    tracing::debug!(
                        path = %path.display(),
                        error = %err,
                        "failed to read binary_base_stat_v1.json"
                    );
                }
            }
        }

        if by_path.len() > MAX_BINARY_BASE_STAT_ENTRIES {
            let mut entries: Vec<BinaryBaseStatEntry> = by_path.into_values().collect();
            entries.sort_by(|a, b| {
                b.last_used_seq
                    .cmp(&a.last_used_seq)
                    .then_with(|| b.emit_path.cmp(&a.emit_path))
            });
            entries.truncate(MAX_BINARY_BASE_STAT_ENTRIES);
            by_path = entries
                .into_iter()
                .map(|e| (e.emit_path.clone(), e))
                .collect();
        }

        let mut by_logical: HashMap<BinaryBaseLogicalKey, PathBuf> = HashMap::new();
        for entry in by_path.values() {
            let should_insert = match by_logical.get(&entry.logical_key) {
                None => true,
                Some(existing_path) => by_path.get(existing_path).is_none_or(|existing| {
                    (entry.last_used_seq, &entry.emit_path)
                        > (existing.last_used_seq, &existing.emit_path)
                }),
            };
            if should_insert {
                by_logical.insert(entry.logical_key.clone(), entry.emit_path.clone());
            }
        }

        let max_seq = by_path.values().map(|e| e.last_used_seq).max().unwrap_or(0);
        let next_seq = max_seq.saturating_add(1);

        Arc::new(Self {
            path,
            inner: Mutex::new(BinaryBaseStatInner {
                by_path,
                by_logical,
                next_seq,
                write_gen: 0,
                flushed_gen: 0,
            }),
            flush_lock: Mutex::new(()),
        })
    }

    /// Pure read lookup (does not mark dirty); checks exact `emit_path` first, then `logical_key`.
    pub fn lookup(
        &self,
        emit_path: &Path,
        logical_key: Option<&BinaryBaseLogicalKey>,
    ) -> Option<BinaryBaseStatEntry> {
        let inner = self
            .inner
            .lock()
            .expect("binary_base_stat inner mutex poisoned");
        if let Some(entry) = inner.by_path.get(emit_path) {
            return Some(entry.clone());
        }
        if let Some(lk) = logical_key
            && let Some(path) = inner.by_logical.get(lk)
        {
            return inner.by_path.get(path).cloned();
        }
        None
    }

    /// Rejects invalid `digest` (`CasStore::validate_digest`) or empty `emit_path`.
    /// Always assigns `entry.last_used_seq = inner.next_seq; inner.next_seq += 1` (ignoring caller value),
    /// updates `by_path` + `by_logical`, evicts oldest over `MAX_BINARY_BASE_STAT_ENTRIES` while cleaning/repointing
    /// `by_logical`, and marks dirty.
    pub fn record(&self, mut entry: BinaryBaseStatEntry) {
        if entry.emit_path.as_os_str().is_empty()
            || crate::cas::CasStore::validate_digest(&entry.digest).is_err()
        {
            return;
        }
        let mut inner_guard = self
            .inner
            .lock()
            .expect("binary_base_stat inner mutex poisoned");
        let inner = &mut *inner_guard;
        entry.last_used_seq = inner.next_seq;
        inner.next_seq = inner.next_seq.saturating_add(1);

        let emit_path = entry.emit_path.clone();
        let new_logical_key = entry.logical_key.clone();
        if let Some(old) = inner.by_path.insert(emit_path.clone(), entry)
            && old.logical_key != new_logical_key
            && inner.by_logical.get(&old.logical_key) == Some(&emit_path)
        {
            repoint_logical_key(&inner.by_path, &mut inner.by_logical, &old.logical_key);
        }
        inner.by_logical.insert(new_logical_key, emit_path);

        while inner.by_path.len() > MAX_BINARY_BASE_STAT_ENTRIES {
            let Some(oldest_path) = inner
                .by_path
                .iter()
                .min_by(|(pa, ea), (pb, eb)| {
                    ea.last_used_seq
                        .cmp(&eb.last_used_seq)
                        .then_with(|| pa.cmp(pb))
                })
                .map(|(p, _)| p.clone())
            else {
                break;
            };
            if let Some(evicted) = inner.by_path.remove(&oldest_path)
                && inner.by_logical.get(&evicted.logical_key) == Some(&evicted.emit_path)
            {
                repoint_logical_key(&inner.by_path, &mut inner.by_logical, &evicted.logical_key);
            }
        }

        inner.write_gen = inner.write_gen.saturating_add(1);
    }

    pub fn flush_if_dirty(&self) -> anyhow::Result<()> {
        let _flush_guard = self
            .flush_lock
            .lock()
            .expect("binary_base_stat flush_lock poisoned");
        let (snapshot_gen, mut snapshot) = {
            let inner = self
                .inner
                .lock()
                .expect("binary_base_stat inner mutex poisoned");
            if inner.flushed_gen == inner.write_gen {
                return Ok(());
            }
            let entries: Vec<BinaryBaseStatEntry> = inner.by_path.values().cloned().collect();
            (inner.write_gen, entries)
        };
        snapshot.sort_by(|a, b| {
            a.last_used_seq
                .cmp(&b.last_used_seq)
                .then_with(|| a.emit_path.cmp(&b.emit_path))
        });

        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent).with_context(|| {
            format!(
                "failed to create binary_base_stat parent directory {}",
                parent.display()
            )
        })?;
        let bytes = serde_json::to_vec(&snapshot)?;
        let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
        tmp.write_all(&bytes)?;
        tmp.as_file().flush()?;
        tmp.into_temp_path().persist(&self.path).map_err(|e| e.error)?;

        let mut inner = self
            .inner
            .lock()
            .expect("binary_base_stat inner mutex poisoned");
        inner.flushed_gen = inner.flushed_gen.max(snapshot_gen);
        Ok(())
    }
}

pub const MAX_OUTPUT_STAT_ENTRIES: usize = 65_536;
pub const OUTPUT_STAT_CACHE_FILE_NAME: &str = "output_stat_cache_v1.json";

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OutputStatEntry {
    pub path: PathBuf,
    pub identity: BinaryFileIdentity,
    pub digest: String,
    #[serde(default)]
    pub last_used_seq: u64,
}

struct OutputStatInner {
    by_path: HashMap<PathBuf, OutputStatEntry>,
    next_seq: u64,
    write_gen: u64,
    flushed_gen: u64,
}

pub struct OutputStatCache {
    path: PathBuf,
    inner: Mutex<OutputStatInner>,
    flush_lock: Mutex<()>,
}

impl OutputStatCache {
    pub fn open(path: PathBuf) -> Arc<Self> {
        let mut by_path: HashMap<PathBuf, OutputStatEntry> = HashMap::new();
        match std::fs::read(&path) {
            Ok(bytes) => match serde_json::from_slice::<Vec<OutputStatEntry>>(&bytes) {
                Ok(entries) => {
                    for entry in entries {
                        if entry.path.as_os_str().is_empty()
                            || crate::cas::CasStore::validate_digest(&entry.digest).is_err()
                        {
                            continue;
                        }
                        let replace = by_path
                            .get(&entry.path)
                            .is_none_or(|existing| entry.last_used_seq >= existing.last_used_seq);
                        if replace {
                            by_path.insert(entry.path.clone(), entry);
                        }
                    }
                }
                Err(err) => {
                    tracing::debug!(
                        path = %path.display(),
                        error = %err,
                        "ignoring corrupt output_stat_cache_v1.json"
                    );
                }
            },
            Err(err) => {
                if err.kind() != std::io::ErrorKind::NotFound {
                    tracing::debug!(
                        path = %path.display(),
                        error = %err,
                        "failed to read output_stat_cache_v1.json"
                    );
                }
            }
        }

        if by_path.len() > MAX_OUTPUT_STAT_ENTRIES {
            let mut entries: Vec<OutputStatEntry> = by_path.into_values().collect();
            entries.sort_by(|a, b| {
                b.last_used_seq
                    .cmp(&a.last_used_seq)
                    .then_with(|| b.path.cmp(&a.path))
            });
            entries.truncate(MAX_OUTPUT_STAT_ENTRIES);
            by_path = entries.into_iter().map(|e| (e.path.clone(), e)).collect();
        }

        let max_seq = by_path.values().map(|e| e.last_used_seq).max().unwrap_or(0);
        let next_seq = max_seq.saturating_add(1);

        Arc::new(Self {
            path,
            inner: Mutex::new(OutputStatInner {
                by_path,
                next_seq,
                write_gen: 0,
                flushed_gen: 0,
            }),
            flush_lock: Mutex::new(()),
        })
    }

    pub fn verify_digest(
        &self,
        path_key: &Path,
        current_identity: &BinaryFileIdentity,
        expected_digest: &str,
    ) -> bool {
        let mut inner_guard = self.inner.lock().expect("output_stat inner mutex poisoned");
        let inner = &mut *inner_guard;
        let seq = inner.next_seq;
        if let Some(entry) = inner.by_path.get_mut(path_key)
            && entry.identity == *current_identity
            && entry.digest == expected_digest
        {
            entry.last_used_seq = seq;
            inner.next_seq = seq.saturating_add(1);
            return true;
        }
        false
    }

    pub fn record_batch(&self, entries: &[(PathBuf, BinaryFileIdentity, String)]) {
        let valid_count = entries
            .iter()
            .filter(|(p, _, d)| !p.as_os_str().is_empty() && crate::cas::CasStore::validate_digest(d).is_ok())
            .count();
        if valid_count == 0 {
            return;
        }

        let mut inner_guard = self.inner.lock().expect("output_stat inner mutex poisoned");
        let inner = &mut *inner_guard;
        for (path, identity, digest) in entries {
            if path.as_os_str().is_empty() || crate::cas::CasStore::validate_digest(digest).is_err()
            {
                continue;
            }
            let seq = inner.next_seq;
            inner.next_seq = seq.saturating_add(1);
            inner.by_path.insert(
                path.clone(),
                OutputStatEntry {
                    path: path.clone(),
                    identity: *identity,
                    digest: digest.clone(),
                    last_used_seq: seq,
                },
            );
        }

        let excess = inner.by_path.len().saturating_sub(MAX_OUTPUT_STAT_ENTRIES);
        if excess == 1 {
            if let Some(oldest_path) = inner
                .by_path
                .iter()
                .min_by(|(pa, ea), (pb, eb)| {
                    ea.last_used_seq
                        .cmp(&eb.last_used_seq)
                        .then_with(|| pa.cmp(pb))
                })
                .map(|(p, _)| p.clone())
            {
                inner.by_path.remove(&oldest_path);
            }
        } else if excess > 1 {
            let mut ranked: Vec<(u64, PathBuf)> = inner
                .by_path
                .values()
                .map(|e| (e.last_used_seq, e.path.clone()))
                .collect();
            ranked.sort();
            for (_, path) in ranked.into_iter().take(excess) {
                inner.by_path.remove(&path);
            }
        }

        inner.write_gen = inner.write_gen.saturating_add(1);
    }

    pub fn flush_if_dirty(&self) -> std::io::Result<()> {
        let _flush_guard = self
            .flush_lock
            .lock()
            .expect("output_stat flush_lock poisoned");
        let (snapshot_gen, mut snapshot) = {
            let inner = self.inner.lock().expect("output_stat inner mutex poisoned");
            if inner.flushed_gen == inner.write_gen {
                return Ok(());
            }
            let entries: Vec<OutputStatEntry> = inner.by_path.values().cloned().collect();
            (inner.write_gen, entries)
        };
        snapshot.sort_by(|a, b| {
            a.last_used_seq
                .cmp(&b.last_used_seq)
                .then_with(|| a.path.cmp(&b.path))
        });

        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent)?;
        let bytes = serde_json::to_vec(&snapshot).map_err(std::io::Error::other)?;
        let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
        tmp.write_all(&bytes)?;
        tmp.as_file().flush()?;
        tmp.into_temp_path()
            .persist(&self.path)
            .map_err(|e| e.error)?;

        let mut inner = self.inner.lock().expect("output_stat inner mutex poisoned");
        inner.flushed_gen = inner.flushed_gen.max(snapshot_gen);
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::client::dag::DagStore;
    use std::fs::{File, OpenOptions};
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn file_hash_cache_racy_mtime_guard_and_hit() {
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("sample.rs");
        std::fs::write(&file_path, b"hello").unwrap();

        let cache = FileHashCache::new(50_000);
        assert!(cache.is_empty());

        let h1 = cache.hash_file(&file_path).unwrap();
        assert_eq!(h1, blake3::hash(b"hello").to_hex().to_string());
        assert!(cache.is_empty());
        assert_eq!(cache.hits(), 0);

        // Fresh file (<1s mtime) must re-hash even if size matches and mtime is within same second.
        std::fs::write(&file_path, b"world").unwrap();
        let h2 = cache.hash_file(&file_path).unwrap();
        assert_eq!(h2, blake3::hash(b"world").to_hex().to_string());
        assert_ne!(h1, h2);
        assert!(cache.is_empty());
        assert_eq!(cache.hits(), 0);

        // Backdate mtime to 5s ago: first call populates cache, second hits.
        let past = SystemTime::now() - Duration::from_secs(5);
        OpenOptions::new()
            .write(true)
            .open(&file_path)
            .unwrap()
            .set_modified(past)
            .unwrap();

        let h3 = cache.hash_file(&file_path).unwrap();
        assert_eq!(h3, h2);
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.hits(), 0);

        let h4 = cache.hash_file(&file_path).unwrap();
        assert_eq!(h4, h2);
        assert_eq!(cache.len(), 1);
        assert!(cache.hits() >= 1);
    }

    #[test]
    fn inspect_dep_file_reads_stubs_while_hash_file_stays_raw() {
        use crate::stub::{STUB_FILE_LEN, STUB_MAGIC, StubArtifactKind, StubMetadata, encode_stub, write_stub_atomic};

        let dir = tempfile::tempdir().unwrap();
        let stub_path = dir.path().join("libhost_pm.so");
        let real_payload = b"real compiled proc-macro shared library bytes";
        let real_digest = blake3::hash(real_payload).to_hex().to_string();
        let stub_meta = StubMetadata {
            digest: real_digest.clone(),
            size_bytes: 987_654,
            is_executable: true,
            artifact_kind: StubArtifactKind::So,
            linked_glibc: Some((2, 35)),
        };
        write_stub_atomic(&stub_path, &stub_meta).unwrap();
        let raw_stub_bytes = encode_stub(&stub_meta).unwrap();
        let raw_stub_digest = blake3::hash(&raw_stub_bytes).to_hex().to_string();

        // Backdate stub mtime so FileHashCache populates dep_entries / entries.
        let past = SystemTime::now() - Duration::from_secs(5);
        OpenOptions::new()
            .write(true)
            .open(&stub_path)
            .unwrap()
            .set_modified(past)
            .unwrap();

        let cache = FileHashCache::new(50_000);
        let info1 = cache.inspect_dep_file(&stub_path).unwrap();
        assert_eq!(
            info1,
            DepFileInfo {
                digest: real_digest.clone(),
                size_bytes: 987_654,
                is_stub: true,
                is_executable: true,
                linked_glibc: Some((2, 35)),
            }
        );
        assert_eq!(cache.hits(), 0);

        // Second inspect_dep_file hits dep_entries cache.
        let info2 = cache.inspect_dep_file(&stub_path).unwrap();
        assert_eq!(info2, info1);
        assert_eq!(cache.hits(), 1);

        // Uncached inspection matches.
        assert_eq!(inspect_dep_file_uncached(&stub_path).unwrap(), info1);

        // Raw hash_file MUST ignore MRSTUB01 and hash the 108 bytes on disk directly.
        let raw_hash = cache.hash_file(&stub_path).unwrap();
        assert_eq!(raw_hash, raw_stub_digest);
        assert_ne!(raw_hash, real_digest);

        // A 108-byte source/artifact starting with MRSTUB01 but invalid checksum is treated as raw.
        let fake_stub_path = dir.path().join("fake_108.rlib");
        let mut fake_bytes = [b'x'; STUB_FILE_LEN];
        fake_bytes[..8].copy_from_slice(STUB_MAGIC);
        std::fs::write(&fake_stub_path, fake_bytes).unwrap();
        let fake_info = cache.inspect_dep_file(&fake_stub_path).unwrap();
        assert!(!fake_info.is_stub);
        assert_eq!(fake_info.size_bytes, STUB_FILE_LEN as u64);
        assert_eq!(
            fake_info.digest,
            blake3::hash(&fake_bytes).to_hex().to_string()
        );
        assert_eq!(fake_info.linked_glibc, None);
    }

    #[tokio::test]
    async fn probe_cache_invalidates_on_rust_toolchain_toml_edit() {
        let dir = tempfile::tempdir().unwrap();
        let bin_dir = dir.path().join("bin");
        let sysroot_bin_dir = dir.path().join("sysroot").join("bin");
        let project_dir = dir.path().join("project");
        let home_dir = dir.path().join("home");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&sysroot_bin_dir).unwrap();
        std::fs::create_dir_all(&project_dir).unwrap();
        std::fs::create_dir_all(&home_dir).unwrap();

        let sysroot_rustc = sysroot_bin_dir.join("rustc");
        std::fs::write(&sysroot_rustc, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&sysroot_rustc, std::fs::Permissions::from_mode(0o755)).unwrap();

        let probe_count_file = dir.path().join("probe_count.txt");
        let fake_rustc = bin_dir.join("rustc");
        let script = format!(
            r#"#!/bin/sh
case "$*" in
  "-V")
    echo "rustc 1.88.0 (6b00bc388 2025-06-23)"
    ;;
  "-vV")
    echo "1" >> "{count_file}"
    echo "rustc 1.88.0 (6b00bc388 2025-06-23)"
    echo "binary: rustc"
    echo "commit-hash: 6b00bc3880198600130e1cf62b8f8a93494488cc"
    echo "commit-date: 2025-06-23"
    echo "host: x86_64-unknown-linux-gnu"
    echo "release: 1.88.0"
    echo "LLVM version: 20.1.5"
    ;;
  "--print sysroot")
    echo "{sysroot}"
    ;;
  *)
    exit 1
    ;;
esac
"#,
            count_file = probe_count_file.display(),
            sysroot = dir.path().join("sysroot").display(),
        );
        std::fs::write(&fake_rustc, script).unwrap();
        std::fs::set_permissions(&fake_rustc, std::fs::Permissions::from_mode(0o755)).unwrap();

        let toolchain_toml = project_dir.join("rust-toolchain.toml");
        std::fs::write(&toolchain_toml, "[toolchain]\nchannel = \"1.88.0\"\n").unwrap();

        let mut env = HashMap::new();
        env.insert("PATH".to_string(), bin_dir.to_string_lossy().into_owned());
        env.insert("HOME".to_string(), home_dir.to_string_lossy().into_owned());

        let cache = ProbeCache::new(Duration::from_secs(3));

        // 1. Cold miss -> executes probe (count = 1).
        let p1 = cache
            .probe_driver(Path::new("rustc"), &project_dir, &env)
            .await
            .expect("first probe should succeed");
        assert_eq!(p1.release, "1.88.0");
        assert_eq!(p1.sysroot_rustc, sysroot_rustc);
        let count1 = std::fs::read_to_string(&probe_count_file).unwrap();
        assert_eq!(count1.lines().count(), 1);

        // 2. Warm hit -> does NOT re-execute probe (count stays 1).
        let p2 = cache
            .probe_driver(Path::new("rustc"), &project_dir, &env)
            .await
            .expect("cached probe should succeed");
        assert_eq!(p2, p1);
        let count2 = std::fs::read_to_string(&probe_count_file).unwrap();
        assert_eq!(count2.lines().count(), 1);

        // 3. Edit rust-toolchain.toml to a different byte length -> invalidated immediately (count = 2).
        std::fs::write(
            &toolchain_toml,
            "[toolchain]\nchannel = \"nightly-2026-01-01\"\n",
        )
        .unwrap();
        let p3 = cache
            .probe_driver(Path::new("rustc"), &project_dir, &env)
            .await
            .expect("re-probe after toolchain edit should succeed");
        assert_eq!(p3, p1);
        let count3 = std::fs::read_to_string(&probe_count_file).unwrap();
        assert_eq!(count3.lines().count(), 2);
    }

    #[test]
    fn prune_expired_dag_files_removes_old_keeps_new() {
        let dir = tempfile::tempdir().unwrap();
        let dag_store = DagStore::new(dir.path().to_path_buf());

        let digest_old = blake3::hash(b"old-artifact").to_hex().to_string();
        let digest_new = blake3::hash(b"new-artifact").to_hex().to_string();

        dag_store.record(&digest_old, &[]).unwrap();
        dag_store.record(&digest_new, &[]).unwrap();

        let old_path = dir
            .path()
            .join(&digest_old[0..2])
            .join(&digest_old[2..4])
            .join(format!("{digest_old}.json"));
        let mut f = File::options().write(true).open(&old_path).unwrap();
        f.flush().unwrap();
        f.set_modified(SystemTime::now() - Duration::from_secs(120))
            .unwrap();

        let deleted = prune_expired_dag_files(dir.path(), Duration::from_secs(60));
        assert_eq!(deleted, 1);
        assert!(dag_store.load(&digest_old).unwrap().is_none());
        assert!(dag_store.load(&digest_new).unwrap().is_some());
    }

    #[test]
    fn crate_time_store_ewma_eviction_and_persistence() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("client").join("crate_times.json");

        let store = CrateTimeStore::open(path.clone());
        assert_eq!(store.estimate_wall_ms("serde|0|x86_64|build", 1.0), None);
        assert!(!store.flush_if_dirty().unwrap());

        // Ignores empty keys and sub-minimum samples.
        store.record_normalized("", 100, 1.0);
        store.record_normalized("serde|0|x86_64|build", CRATE_TIME_MIN_SAMPLE_MS - 1, 1.0);
        assert_eq!(store.estimate_wall_ms("serde|0|x86_64|build", 1.0), None);
        assert!(!store.flush_if_dirty().unwrap());

        // First sample sets EWMA directly; second sample blends with ALPHA=0.35.
        store.record_normalized("serde|0|x86_64|build", 100, 1.0);
        assert_eq!(
            store.estimate_wall_ms("serde|0|x86_64|build", 1.0),
            Some(100)
        );
        store.record_normalized("serde|0|x86_64|build", 200, 1.0);
        assert_eq!(
            store.estimate_wall_ms("serde|0|x86_64|build", 1.0),
            Some(135)
        );

        // Clamps oversized wall samples to CRATE_TIME_MAX_SAMPLE_MS.
        store.record_normalized("huge|0|x86_64|build", CRATE_TIME_MAX_SAMPLE_MS + 50_000, 1.0);
        assert_eq!(
            store.estimate_wall_ms("huge|0|x86_64|build", 1.0),
            Some(CRATE_TIME_MAX_SAMPLE_MS)
        );

        assert!(store.flush_if_dirty().unwrap());
        assert!(!store.flush_if_dirty().unwrap());

        // Reload from disk.
        let reloaded = CrateTimeStore::open(path.clone());
        assert_eq!(
            reloaded.estimate_wall_ms("serde|0|x86_64|build", 1.0),
            Some(135)
        );
        assert_eq!(
            reloaded.estimate_wall_ms("huge|0|x86_64|build", 1.0),
            Some(CRATE_TIME_MAX_SAMPLE_MS)
        );

        // Corrupt JSON is ignored cleanly.
        let corrupt_path = dir.path().join("corrupt.json");
        std::fs::write(&corrupt_path, b"{not valid json").unwrap();
        let corrupt_store = CrateTimeStore::open(corrupt_path);
        assert_eq!(
            corrupt_store.estimate_wall_ms("serde|0|x86_64|build", 1.0),
            None
        );

        // Invalid entries (non-positive / non-finite) and excess entries are evicted on open.
        let mut raw_map = BTreeMap::new();
        raw_map.insert(
            "invalid_zero".to_string(),
            CrateTimeEntry {
                unit_ewma_ms: 0.0,
                samples: 1,
                last_updated_unix_secs: 999_999,
            },
        );
        for i in 0..(CRATE_TIME_MAX_ENTRIES + 5) {
            raw_map.insert(
                format!("k{i:04}"),
                CrateTimeEntry {
                    unit_ewma_ms: 50.0,
                    samples: 1,
                    last_updated_unix_secs: i as u64,
                },
            );
        }
        let capped_path = dir.path().join("capped.json");
        let capped_doc = PersistedCrateTimesV2 {
            version: CRATE_TIME_STORE_VERSION,
            entries: raw_map,
        };
        std::fs::write(&capped_path, serde_json::to_vec(&capped_doc).unwrap()).unwrap();
        let capped = CrateTimeStore::open(capped_path);
        assert_eq!(capped.estimate_wall_ms("invalid_zero", 1.0), None);
        // Oldest 5 entries (k0000..k0004) should have been evicted; newest retained.
        for i in 0..5 {
            assert_eq!(capped.estimate_wall_ms(&format!("k{i:04}"), 1.0), None);
        }
        assert_eq!(
            capped.estimate_wall_ms(&format!("k{:04}", CRATE_TIME_MAX_ENTRIES + 4), 1.0),
            Some(50)
        );
    }

    #[test]
    fn crate_time_store_v2_unit_normalization_heavy_ceiling_and_v1_discard() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("crate_times.json");
        let store = CrateTimeStore::open(path.clone());

        // 105_000 ms at speed_score = 9.4 stores 987_000.0 unit-ms (unclamped!).
        store.record_normalized("heavy|3|x86_64|build", 105_000, 9.4);
        assert_eq!(
            store.estimate_unit_ms("heavy|3|x86_64|build"),
            Some(987_000.0)
        );
        assert_eq!(
            store.estimate_wall_ms("heavy|3|x86_64|build", 9.4),
            Some(105_000)
        );
        // (987_000.0 / 5.94).round() == 166_162
        assert_eq!(
            store.estimate_wall_ms("heavy|3|x86_64|build", 5.94),
            Some(166_162)
        );

        // Non-positive or non-finite speed_score falls back cleanly to 1.0.
        for (idx, bad_speed) in [0.0, -1.0, f64::NAN, f64::INFINITY].into_iter().enumerate() {
            let k = format!("bad_speed_{idx}");
            store.record_normalized(&k, 250, bad_speed);
            assert_eq!(store.estimate_unit_ms(&k), Some(250.0));
            assert_eq!(store.estimate_wall_ms(&k, bad_speed), Some(250));
        }

        // Clamping ceiling enforces CRATE_TIME_MAX_UNIT_SAMPLE_MS = 12_000_000.
        store.record_normalized("ceiling", CRATE_TIME_MAX_SAMPLE_MS, 30.0);
        assert_eq!(
            store.estimate_unit_ms("ceiling"),
            Some(CRATE_TIME_MAX_UNIT_SAMPLE_MS as f64)
        );
        assert!(store.flush_if_dirty().unwrap());

        // Legacy v1 bare map JSON is cleanly discarded on open.
        let v1_path = dir.path().join("v1.json");
        std::fs::write(
            &v1_path,
            br#"{"foo":{"ewma_ms":500.0,"samples":2,"last_updated_unix_secs":100}}"#,
        )
        .unwrap();
        let v1_store = CrateTimeStore::open(v1_path);
        assert_eq!(v1_store.estimate_unit_ms("foo"), None);

        // Wrong-version vN JSON is cleanly discarded on open.
        let wrong_ver_path = dir.path().join("wrong_ver.json");
        std::fs::write(
            &wrong_ver_path,
            br#"{"version":99,"entries":{"foo":{"unit_ewma_ms":500.0,"samples":2,"last_updated_unix_secs":100}}}"#,
        )
        .unwrap();
        let wrong_ver_store = CrateTimeStore::open(wrong_ver_path);
        assert_eq!(wrong_ver_store.estimate_unit_ms("foo"), None);
    }

    #[test]
    fn learned_env_store_records_persists_deduplicates_sanitizes_and_caps() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("client").join("learned_env.json");
        let store = LearnedEnvStore::open(path.clone());

        assert!(!store.flush_if_dirty().unwrap());
        assert!(!store.record_keys("", &["FOO".to_string()]));
        assert!(!store.record_keys("crate_a", &[]));
        assert!(!store.record_keys("crate_a", &[String::new()]));
        assert!(store.get_keys("crate_a").is_empty());
        assert!(!store.flush_if_dirty().unwrap());

        assert!(store.record_keys(
            "crate_a",
            &[
                "BETA".to_string(),
                String::new(),
                "ALPHA".to_string(),
                "BETA".to_string(),
            ]
        ));
        assert_eq!(
            store.get_keys("crate_a"),
            vec!["ALPHA".to_string(), "BETA".to_string()]
        );

        // Duplicate keys return false and do not mark store dirty again.
        assert!(store.flush_if_dirty().unwrap());
        assert!(!store.flush_if_dirty().unwrap());
        assert!(!store.record_keys("crate_a", &["ALPHA".to_string(), "BETA".to_string()]));
        assert!(!store.flush_if_dirty().unwrap());

        // Reload from disk preserves sorted keys.
        let reloaded = LearnedEnvStore::open(path);
        assert_eq!(
            reloaded.get_keys("crate_a"),
            vec!["ALPHA".to_string(), "BETA".to_string()]
        );

        // Per-crate key cap (32): recording beyond cap returns false and keeps existing 32.
        let cap_keys: Vec<String> = (0..(LEARNED_ENV_MAX_KEYS_PER_CRATE + 5))
            .map(|i| format!("K_{i:02}"))
            .collect();
        assert!(reloaded.record_keys("capped_crate", &cap_keys));
        assert_eq!(
            reloaded.get_keys("capped_crate").len(),
            LEARNED_ENV_MAX_KEYS_PER_CRATE
        );
        assert!(!reloaded.record_keys("capped_crate", &["K_99".to_string()]));

        // Corrupt JSON & wrong version are ignored cleanly.
        let corrupt_path = dir.path().join("corrupt_learned.json");
        std::fs::write(&corrupt_path, b"{not valid json").unwrap();
        let corrupt = LearnedEnvStore::open(corrupt_path);
        assert!(corrupt.get_keys("crate_a").is_empty());

        let wrong_ver_path = dir.path().join("wrong_ver_learned.json");
        std::fs::write(
            &wrong_ver_path,
            br#"{"version":99,"entries":{"crate_a":{"keys":["ALPHA"],"last_updated_unix_secs":100}}}"#,
        )
        .unwrap();
        let wrong_ver = LearnedEnvStore::open(wrong_ver_path);
        assert!(wrong_ver.get_keys("crate_a").is_empty());

        // Sanitization on open: drops empty crate keys, strips empty env keys, drops empty entries,
        // truncates > 32 keys keeping first 32 sorted, and evicts oldest beyond 4096 entries.
        let mut raw_entries = BTreeMap::new();
        raw_entries.insert(
            String::new(),
            LearnedEnvEntry {
                keys: BTreeSet::from(["ORPHAN".to_string()]),
                last_updated_unix_secs: 999_999,
            },
        );
        raw_entries.insert(
            "only_empty_key".to_string(),
            LearnedEnvEntry {
                keys: BTreeSet::from([String::new()]),
                last_updated_unix_secs: 999_999,
            },
        );
        raw_entries.insert(
            "too_many_keys".to_string(),
            LearnedEnvEntry {
                keys: (0..40)
                    .map(|i| format!("KEY_{i:02}"))
                    .chain(std::iter::once(String::new()))
                    .collect(),
                last_updated_unix_secs: 999_999,
            },
        );
        for i in 0..(LEARNED_ENV_MAX_ENTRIES + 4) {
            raw_entries.insert(
                format!("entry_{i:04}"),
                LearnedEnvEntry {
                    keys: BTreeSet::from(["V".to_string()]),
                    last_updated_unix_secs: i as u64,
                },
            );
        }
        let sanitized_path = dir.path().join("sanitized.json");
        std::fs::write(
            &sanitized_path,
            serde_json::to_vec(&PersistedLearnedEnvV1 {
                version: LEARNED_ENV_STORE_VERSION,
                entries: raw_entries,
            })
            .unwrap(),
        )
        .unwrap();
        let sanitized = LearnedEnvStore::open(sanitized_path);
        assert!(sanitized.get_keys("").is_empty());
        assert!(sanitized.get_keys("only_empty_key").is_empty());
        assert_eq!(
            sanitized.get_keys("too_many_keys").len(),
            LEARNED_ENV_MAX_KEYS_PER_CRATE
        );
        assert_eq!(sanitized.get_keys("too_many_keys")[0], "KEY_00");
        assert_eq!(sanitized.get_keys("too_many_keys")[31], "KEY_31");
        // Total entries had LEARNED_ENV_MAX_ENTRIES + 5 valid keys after dropping "" and "only_empty_key"
        // (too_many_keys + entry_0000..entry_4099 = 4101 -> 5 oldest entry_0000..entry_0004 evicted).
        for i in 0..5 {
            assert!(sanitized.get_keys(&format!("entry_{i:04}")).is_empty());
        }
        assert_eq!(
            sanitized.get_keys(&format!("entry_{:04}", LEARNED_ENV_MAX_ENTRIES + 3)),
            vec!["V".to_string()]
        );
    }

    #[tokio::test]
    async fn parse_clippy_short_commit_and_probe_clippy_driver_real() {
        assert_eq!(
            parse_clippy_short_commit_from_v("clippy 0.1.88 (6b00bc388 2025-06-23)\n"),
            Some("6b00bc388")
        );
        assert_eq!(
            parse_clippy_short_commit_from_v("  clippy 0.1.90-nightly (1234abcd 2026-01-01) "),
            Some("1234abcd")
        );
        assert_eq!(
            parse_clippy_short_commit_from_v("rustc 1.88.0 (6b00bc388 2025-06-23)"),
            None
        );
        assert_eq!(
            parse_clippy_short_commit_from_v("clippy 0.1.88 (123456 2025-06-23)"),
            None
        );
        assert_eq!(
            parse_clippy_short_commit_from_v("clippy 0.1.88 (nothex! 2025-06-23)"),
            None
        );

        let dir = tempfile::tempdir().unwrap();
        let bin_dir = dir.path().join("bin");
        let sysroot_bin = dir.path().join("sysroot").join("bin");
        let project_dir = dir.path().join("project");
        let home_dir = dir.path().join("home");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&sysroot_bin).unwrap();
        std::fs::create_dir_all(&project_dir).unwrap();
        std::fs::create_dir_all(&home_dir).unwrap();

        let sysroot_rustc = sysroot_bin.join("rustc");
        let sysroot_clippy = sysroot_bin.join("clippy-driver");
        std::fs::write(&sysroot_rustc, b"sysroot-rustc").unwrap();
        std::fs::write(&sysroot_clippy, b"sysroot-clippy").unwrap();

        let fake_rustc = bin_dir.join("rustc");
        let fake_clippy = bin_dir.join("clippy-driver");
        let rustc_script = format!(
            r#"#!/bin/sh
case "$*" in
  "-V") echo "rustc 1.88.0 (6b00bc388 2025-06-23)" ;;
  "-vV")
    echo "rustc 1.88.0 (6b00bc388 2025-06-23)"
    echo "binary: rustc"
    echo "commit-hash: 6b00bc3880198600130e1cf62b8f8a93494488cc"
    echo "commit-date: 2025-06-23"
    echo "host: x86_64-unknown-linux-gnu"
    echo "release: 1.88.0"
    echo "LLVM version: 20.1.5"
    ;;
  "--print sysroot") echo "{sysroot}" ;;
  *) exit 1 ;;
esac
"#,
            sysroot = dir.path().join("sysroot").display(),
        );
        let clippy_script = format!(
            r#"#!/bin/sh
if [ -n "${{CLIPPY_ARGS+x}}" ]; then
  exit 99
fi
case "$*" in
  "-V") echo "clippy 0.1.88 (6b00bc388 2025-06-23)" ;;
  "-vV")
    echo "rustc 1.88.0 (6b00bc388 2025-06-23)"
    echo "binary: rustc"
    echo "commit-hash: 6b00bc3880198600130e1cf62b8f8a93494488cc"
    echo "commit-date: 2025-06-23"
    echo "host: x86_64-unknown-linux-gnu"
    echo "release: 1.88.0"
    echo "LLVM version: 20.1.5"
    ;;
  "--print sysroot") echo "{sysroot}" ;;
  *) exit 1 ;;
esac
"#,
            sysroot = dir.path().join("sysroot").display(),
        );
        std::fs::write(&fake_rustc, rustc_script).unwrap();
        std::fs::write(&fake_clippy, clippy_script).unwrap();
        std::fs::set_permissions(&fake_rustc, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&fake_clippy, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut env = HashMap::new();
        env.insert("PATH".to_string(), bin_dir.to_string_lossy().into_owned());
        env.insert("HOME".to_string(), home_dir.to_string_lossy().into_owned());
        env.insert("CLIPPY_ARGS".to_string(), "malformed".to_string());

        let cache = ProbeCache::new(Duration::from_secs(30));
        let rustc_probe = cache
            .probe_driver(Path::new("rustc"), &project_dir, &env)
            .await
            .expect("fake rustc probe should succeed");
        assert!(!rustc_probe.is_clippy);
        assert!(!rustc_probe.is_rustdoc);
        assert_eq!(rustc_probe.sysroot_rustc, sysroot_rustc);

        let clippy_probe = cache
            .probe_driver(Path::new("clippy-driver"), &project_dir, &env)
            .await
            .expect("fake clippy-driver probe should succeed");
        assert!(clippy_probe.is_clippy);
        assert!(!clippy_probe.is_rustdoc);
        assert_eq!(clippy_probe.sysroot_rustc, sysroot_clippy);
        assert_ne!(clippy_probe, rustc_probe);

        // If a real clippy-driver is installed in the test environment, probe it too.
        if let Ok(path_env) = std::env::var("PATH") {
            let mut real_env = HashMap::new();
            real_env.insert("PATH".to_string(), path_env);
            if let Ok(home) = std::env::var("HOME") {
                real_env.insert("HOME".to_string(), home);
            }
            if let Ok(rh) = std::env::var("RUSTUP_HOME") {
                real_env.insert("RUSTUP_HOME".to_string(), rh);
            }
            if let Ok(rt) = std::env::var("RUSTUP_TOOLCHAIN") {
                real_env.insert("RUSTUP_TOOLCHAIN".to_string(), rt);
            }
            if resolve_driver_path(Path::new("clippy-driver"), &project_dir, &real_env).is_some()
                && let Some(real_probe) = cache
                    .probe_driver(Path::new("clippy-driver"), &project_dir, &real_env)
                    .await
            {
                assert!(real_probe.is_clippy);
                assert!(!real_probe.is_rustdoc);
                assert_eq!(
                    real_probe.sysroot_rustc.file_name().and_then(|n| n.to_str()),
                    Some("clippy-driver")
                );
            }
        }
    }

    #[tokio::test]
    async fn probe_driver_accepts_rustdoc_without_print_sysroot_and_isolates_cache_key() {
        let dir = tempfile::tempdir().unwrap();
        let bin_dir = dir.path().join("bin");
        let sysroot_bin = dir.path().join("sysroot").join("bin");
        let project_dir = dir.path().join("project");
        let home_dir = dir.path().join("home");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&sysroot_bin).unwrap();
        std::fs::create_dir_all(&project_dir).unwrap();
        std::fs::create_dir_all(&home_dir).unwrap();

        let sysroot_rustc = sysroot_bin.join("rustc");
        std::fs::write(&sysroot_rustc, b"sysroot-rustc").unwrap();

        let fake_rustc = bin_dir.join("rustc");
        let fake_rustdoc = bin_dir.join("rustdoc");
        let rustc_script = format!(
            r#"#!/bin/sh
case "$*" in
  "-V") echo "rustc 1.99.1 (6b00bc388 2026-01-01)" ;;
  "-vV")
    echo "rustc 1.99.1 (6b00bc388 2026-01-01)"
    echo "binary: rustc"
    echo "commit-hash: 6b00bc3880198600130e1cf62b8f8a93494488cc"
    echo "commit-date: 2026-01-01"
    echo "host: x86_64-unknown-linux-gnu"
    echo "release: 1.99.1"
    echo "LLVM version: 20.1.5"
    ;;
  "--print sysroot") echo "{sysroot}" ;;
  *) exit 1 ;;
esac
"#,
            sysroot = dir.path().join("sysroot").display(),
        );
        let rustdoc_probe_count = dir.path().join("rustdoc_probe_count.txt");
        let rustdoc_script = format!(
            r#"#!/bin/sh
if [ -n "${{RUSTDOCFLAGS+x}}" ]; then
  exit 98
fi
case "$*" in
  *--print*)
    exit 97
    ;;
  "-V")
    echo "rustdoc 1.99.1 (6b00bc388 2026-01-01)"
    ;;
  "-vV")
    echo "1" >> "{count_file}"
    echo "rustdoc 1.99.1 (6b00bc388 2026-01-01)"
    echo "binary: rustdoc"
    echo "commit-hash: 6b00bc3880198600130e1cf62b8f8a93494488cc"
    echo "commit-date: 2026-01-01"
    echo "host: x86_64-unknown-linux-gnu"
    echo "release: 1.99.1"
    echo "LLVM version: 20.1.5"
    ;;
  *)
    exit 1
    ;;
esac
"#,
            count_file = rustdoc_probe_count.display(),
        );
        std::fs::write(&fake_rustc, rustc_script).unwrap();
        std::fs::write(&fake_rustdoc, rustdoc_script).unwrap();
        std::fs::set_permissions(&fake_rustc, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&fake_rustdoc, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut env = HashMap::new();
        env.insert("PATH".to_string(), bin_dir.to_string_lossy().into_owned());
        env.insert("HOME".to_string(), home_dir.to_string_lossy().into_owned());
        env.insert("RUSTDOCFLAGS".to_string(), "-D warnings".to_string());

        let cache = ProbeCache::new(Duration::from_secs(30));

        // Probe sibling rustc first so ProbeCacheKey isolation is exercised.
        let rustc_probe = cache
            .probe_driver(Path::new("rustc"), &project_dir, &env)
            .await
            .expect("rustc probe should succeed");
        assert!(!rustc_probe.is_rustdoc);
        assert!(!rustc_probe.is_clippy);
        assert_eq!(rustc_probe.sysroot_rustc, sysroot_rustc);

        // Probe rustdoc (never calls --print sysroot, strips RUSTDOCFLAGS).
        let rustdoc_probe = cache
            .probe_driver(Path::new("rustdoc"), &project_dir, &env)
            .await
            .expect("rustdoc probe should succeed");
        assert!(rustdoc_probe.is_rustdoc);
        assert!(!rustdoc_probe.is_clippy);
        assert_eq!(rustdoc_probe.release, "1.99.1");
        assert_eq!(
            rustdoc_probe.sysroot_rustc,
            std::fs::canonicalize(&fake_rustdoc).unwrap()
        );
        assert_ne!(rustdoc_probe, rustc_probe);

        // Second probe hits cache without re-invoking fake_rustdoc.
        let rustdoc_probe_cached = cache
            .probe_driver(Path::new("rustdoc"), &project_dir, &env)
            .await
            .expect("cached rustdoc probe should succeed");
        assert_eq!(rustdoc_probe_cached, rustdoc_probe);
        assert_eq!(
            std::fs::read_to_string(&rustdoc_probe_count)
                .unwrap()
                .lines()
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn probe_driver_resolves_hardlinked_rustup_rustdoc_via_sibling_rustc() {
        let dir = tempfile::tempdir().unwrap();
        let bin_dir = dir.path().join("bin");
        let sysroot_dir = dir.path().join("sysroot");
        let sysroot_bin = sysroot_dir.join("bin");
        let project_dir = dir.path().join("project");
        let home_dir = dir.path().join("home");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&sysroot_bin).unwrap();
        std::fs::create_dir_all(&project_dir).unwrap();
        std::fs::create_dir_all(&home_dir).unwrap();

        let sysroot_rustdoc = sysroot_bin.join("rustdoc");
        std::fs::write(&sysroot_rustdoc, b"real-sysroot-rustdoc").unwrap();
        std::fs::set_permissions(&sysroot_rustdoc, std::fs::Permissions::from_mode(0o755))
            .unwrap();

        // Fake `rustup` shim hardlinked to `rustdoc` and `rustc`.
        let fake_rustup = bin_dir.join("rustup");
        let shim_script = format!(
            r#"#!/bin/sh
prog=${{0##*/}}
if [ "$prog" = "rustdoc" ]; then
  case "$*" in
    *--print*)
      exit 97
      ;;
    "-V")
      echo "rustdoc 1.99.1 (6b00bc388 2026-01-01)"
      ;;
    "-vV")
      echo "rustdoc 1.99.1 (6b00bc388 2026-01-01)"
      echo "binary: rustdoc"
      echo "commit-hash: 6b00bc3880198600130e1cf62b8f8a93494488cc"
      echo "commit-date: 2026-01-01"
      echo "host: x86_64-unknown-linux-gnu"
      echo "release: 1.99.1"
      echo "LLVM version: 20.1.5"
      ;;
    *)
      exit 1
      ;;
  esac
elif [ "$prog" = "rustc" ]; then
  case "$*" in
    "--print sysroot")
      echo "{sysroot}"
      ;;
    *)
      exit 1
      ;;
  esac
else
  exit 1
fi
"#,
            sysroot = sysroot_dir.display(),
        );
        std::fs::write(&fake_rustup, shim_script).unwrap();
        std::fs::set_permissions(&fake_rustup, std::fs::Permissions::from_mode(0o755)).unwrap();
        let fake_rustdoc = bin_dir.join("rustdoc");
        let fake_rustc = bin_dir.join("rustc");
        std::fs::hard_link(&fake_rustup, &fake_rustdoc).unwrap();
        std::fs::hard_link(&fake_rustup, &fake_rustc).unwrap();

        let mut env = HashMap::new();
        env.insert("PATH".to_string(), bin_dir.to_string_lossy().into_owned());
        env.insert("HOME".to_string(), home_dir.to_string_lossy().into_owned());

        let cache = ProbeCache::new(Duration::from_secs(30));
        let probe = cache
            .probe_driver(Path::new("rustdoc"), &project_dir, &env)
            .await
            .expect("hardlinked rustup rustdoc probe should succeed");
        assert!(probe.is_rustdoc);
        assert!(!probe.is_clippy);
        assert_eq!(probe.sysroot_rustc, sysroot_rustdoc);
    }

    #[tokio::test]
    async fn probe_driver_rejects_mismatched_rustdoc_banner() {
        let dir = tempfile::tempdir().unwrap();
        let bin_dir = dir.path().join("bin");
        let project_dir = dir.path().join("project");
        let home_dir = dir.path().join("home");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&project_dir).unwrap();
        std::fs::create_dir_all(&home_dir).unwrap();

        let fake_rustdoc = bin_dir.join("rustdoc");
        let script = r#"#!/bin/sh
case "$*" in
  "-V")
    echo "rustc 1.99.1 (6b00bc388 2026-01-01)"
    ;;
  "-vV")
    echo "rustc 1.99.1 (6b00bc388 2026-01-01)"
    echo "binary: rustc"
    echo "commit-hash: 6b00bc3880198600130e1cf62b8f8a93494488cc"
    echo "commit-date: 2026-01-01"
    echo "host: x86_64-unknown-linux-gnu"
    echo "release: 1.99.1"
    echo "LLVM version: 20.1.5"
    ;;
  *)
    exit 1
    ;;
esac
"#;
        std::fs::write(&fake_rustdoc, script).unwrap();
        std::fs::set_permissions(&fake_rustdoc, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut env = HashMap::new();
        env.insert("PATH".to_string(), bin_dir.to_string_lossy().into_owned());
        env.insert("HOME".to_string(), home_dir.to_string_lossy().into_owned());

        let cache = ProbeCache::new(Duration::from_secs(30));
        assert_eq!(
            cache
                .probe_driver(Path::new("rustdoc"), &project_dir, &env)
                .await,
            None
        );
    }

    #[test]
    fn parse_native_target_cpu_parses_standard_line_and_rejects_invalid() {
        let std_out = "\
Available CPUs for this target:
    native                  - Select the CPU of the current host (currently znver2).
    alderlake
";
        assert_eq!(
            parse_native_target_cpu_from_target_cpus(std_out),
            Some("znver2".to_string())
        );

        let apple_out = "    native\t- Select the CPU (currently  apple-m3 ).\n";
        assert_eq!(
            parse_native_target_cpu_from_target_cpus(apple_out),
            Some("apple-m3".to_string())
        );

        assert_eq!(parse_native_target_cpu_from_target_cpus(""), None);
        assert_eq!(
            parse_native_target_cpu_from_target_cpus("    native - no parens here\n"),
            None
        );
        assert_eq!(
            parse_native_target_cpu_from_target_cpus("    native - (currently   )\n"),
            None
        );
        assert_eq!(
            parse_native_target_cpu_from_target_cpus("    native - (currently native)\n"),
            None
        );
        assert_eq!(
            parse_native_target_cpu_from_target_cpus("    native - (currently NATIVE)\n"),
            None
        );
        assert_eq!(
            parse_native_target_cpu_from_target_cpus("    native - (currently bad cpu)\n"),
            None
        );
        assert_eq!(
            parse_native_target_cpu_from_target_cpus("    native - (currently café)\n"),
            None
        );
        assert_eq!(
            parse_native_target_cpu_from_target_cpus("    native - (currently znver2\x07)\n"),
            None
        );
        assert_eq!(
            parse_native_target_cpu_from_target_cpus("    native-foo - (currently znver2)\n"),
            None
        );
    }

    #[test]
    fn compute_target_feature_delta_produces_deterministic_sorted_minus_then_plus() {
        let native_same = "\
target_arch=\"x86_64\"
target_feature=\"avx2\"
target_feature=\"sse2\"
";
        let cpu_same = "\
target_feature=\"sse2\"
target_feature=\"avx2\"
unix
";
        assert_eq!(compute_target_feature_delta(native_same, cpu_same), None);

        let native_diff = "\
target_feature=\"\"
target_feature=\"sha\"
target_feature=\"avx2\"
target_feature=\"adx\"
";
        let cpu_diff = "\
target_feature=\"avx512vl\"
target_feature=\"avx2\"
target_feature=\"avx512f\"
";
        assert_eq!(
            compute_target_feature_delta(native_diff, cpu_diff),
            Some("-avx512f,-avx512vl,+adx,+sha".to_string())
        );
    }

    #[tokio::test]
    async fn probe_native_target_cpu_local_resolves_local_rustc() {
        let cwd = std::env::current_dir().unwrap();
        let empty_env = HashMap::new();
        let res = probe_native_target_cpu_local(Path::new("rustc"), &cwd, &empty_env, true)
            .await
            .expect("host rustc should resolve native target-cpu");
        assert!(!res.cpu.is_empty());
        assert!(!res.cpu.eq_ignore_ascii_case("native"));
        assert!(res.cpu.chars().all(|c| c.is_ascii_graphic()));
        if let Some(delta) = res.feature_delta {
            assert!(!delta.is_empty());
            for tok in delta.split(',') {
                assert!(tok.starts_with('-') || tok.starts_with('+'));
                assert!(tok.len() > 1);
            }
        }
    }

    #[tokio::test]
    async fn probe_cache_native_target_cpu_caches_and_rejects_rustdoc() {
        let dir = tempfile::tempdir().unwrap();
        let bin_dir = dir.path().join("bin");
        let project_dir = dir.path().join("project");
        let home_dir = dir.path().join("home");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&project_dir).unwrap();
        std::fs::create_dir_all(&home_dir).unwrap();

        let probe_count_file = dir.path().join("native_probe_count.txt");
        let fake_rustc = bin_dir.join("rustc");
        let rustc_script = format!(
            r#"#!/bin/sh
if [ "${{RUSTUP_AUTO_INSTALL:-}}" != "0" ]; then
  exit 91
fi
if [ -n "${{SHARDC_AUTH_TOKEN+x}}" ] || [ -n "${{CLIPPY_ARGS+x}}" ] || [ -n "${{RUSTDOCFLAGS+x}}" ]; then
  exit 92
fi
case "$*" in
  "--print=target-cpus")
    echo "1" >> "{count_file}"
    echo "Available CPUs for this target:"
    echo "    native                  - Select the CPU of the current host (currently znver4)."
    ;;
  "-C target-cpu=native --print=cfg")
    echo 'target_feature="avx2"'
    echo 'target_feature="sha"'
    ;;
  "-C target-cpu=znver4 --print=cfg")
    echo 'target_feature="avx2"'
    echo 'target_feature="avx512f"'
    echo 'target_feature="avx512vl"'
    ;;
  *)
    exit 1
    ;;
esac
"#,
            count_file = probe_count_file.display(),
        );
        std::fs::write(&fake_rustc, rustc_script).unwrap();
        std::fs::set_permissions(&fake_rustc, std::fs::Permissions::from_mode(0o755)).unwrap();

        let fake_rustdoc = bin_dir.join("rustdoc");
        std::fs::write(&fake_rustdoc, "#!/bin/sh\nexit 99\n").unwrap();
        std::fs::set_permissions(&fake_rustdoc, std::fs::Permissions::from_mode(0o755)).unwrap();

        let toolchain_toml = project_dir.join("rust-toolchain.toml");
        std::fs::write(&toolchain_toml, "[toolchain]\nchannel = \"1.88.0\"\n").unwrap();

        let mut env = HashMap::new();
        env.insert("PATH".to_string(), bin_dir.to_string_lossy().into_owned());
        env.insert("HOME".to_string(), home_dir.to_string_lossy().into_owned());
        env.insert("SHARDC_AUTH_TOKEN".to_string(), "secret".to_string());
        env.insert("CLIPPY_ARGS".to_string(), "bad".to_string());
        env.insert("RUSTDOCFLAGS".to_string(), "bad".to_string());

        let cache = ProbeCache::new(Duration::from_secs(30));

        // 1. Cold miss -> executes probe (count = 1).
        let r1 = cache
            .probe_native_target_cpu(Path::new("rustc"), &project_dir, &env)
            .await
            .expect("fake rustc native cpu probe should succeed");
        assert_eq!(
            r1,
            NativeTargetCpuResolution {
                cpu: "znver4".to_string(),
                feature_delta: Some("-avx512f,-avx512vl,+sha".to_string()),
            }
        );
        assert_eq!(
            std::fs::read_to_string(&probe_count_file).unwrap().lines().count(),
            1
        );

        // 2. Warm hit -> does not re-execute probe (count stays 1).
        let r2 = cache
            .probe_native_target_cpu(Path::new("rustc"), &project_dir, &env)
            .await
            .expect("cached native cpu probe should succeed");
        assert_eq!(r2, r1);
        assert_eq!(
            std::fs::read_to_string(&probe_count_file).unwrap().lines().count(),
            1
        );

        // 3. Edit rust-toolchain.toml -> invalidated and re-probed (count = 2).
        std::fs::write(&toolchain_toml, "[toolchain]\nchannel = \"nightly\"\n").unwrap();
        let r3 = cache
            .probe_native_target_cpu(Path::new("rustc"), &project_dir, &env)
            .await
            .expect("re-probe after toolchain edit should succeed");
        assert_eq!(r3, r1);
        assert_eq!(
            std::fs::read_to_string(&probe_count_file).unwrap().lines().count(),
            2
        );

        // 4. Rustdoc is rejected by ProbeCache::probe_native_target_cpu.
        assert_eq!(
            cache
                .probe_native_target_cpu(Path::new("rustdoc"), &project_dir, &env)
                .await,
            None
        );
    }

    #[test]
    fn binary_base_stat_cache_dual_index_ctime_immunity_and_persistence() {
        let dir = tempfile::tempdir().unwrap();
        let store_path = dir.path().join("client").join("binary_base_stat_v1.json");

        // Missing path -> Ok(None); symlink -> Ok(None).
        let missing = dir.path().join("does_not_exist");
        assert_eq!(BinaryFileIdentity::from_path_no_follow(&missing).unwrap(), None);

        let real_bin = dir.path().join("app-111");
        std::fs::write(&real_bin, b"elf-payload-1").unwrap();
        let sym_bin = dir.path().join("app-sym");
        std::os::unix::fs::symlink(&real_bin, &sym_bin).unwrap();
        assert_eq!(BinaryFileIdentity::from_path_no_follow(&sym_bin).unwrap(), None);

        // Hard-link uplift mutates st_ctime on Unix; BinaryFileIdentity must remain unchanged.
        let id_before = BinaryFileIdentity::from_path_no_follow(&real_bin)
            .unwrap()
            .expect("regular file identity");
        let uplifted = dir.path().join("app-uplift");
        std::fs::hard_link(&real_bin, &uplifted).unwrap();
        let id_after = BinaryFileIdentity::from_path_no_follow(&real_bin)
            .unwrap()
            .expect("regular file identity after hard_link");
        assert_eq!(id_after, id_before);
        let id_from_handle = BinaryFileIdentity::from_file(&File::open(&real_bin).unwrap())
            .unwrap()
            .expect("open file identity");
        assert_eq!(id_from_handle, id_before);

        // Corrupt persisted file starts empty cleanly.
        std::fs::create_dir_all(store_path.parent().unwrap()).unwrap();
        std::fs::write(&store_path, b"not-valid-json{{{").unwrap();
        let cache = BinaryBaseStatCache::open(store_path.clone());
        assert_eq!(cache.lookup(&real_bin, None), None);
        // Clean flush when nothing recorded is a no-op.
        cache.flush_if_dirty().unwrap();

        let digest_1 = "1".repeat(64);
        let digest_2 = "2".repeat(64);
        let logical = BinaryBaseLogicalKey {
            emit_dir: dir.path().to_path_buf(),
            crate_name: "app".to_string(),
            crate_type: "bin".to_string(),
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
        };

        // Invalid digest or empty emit_path are rejected.
        cache.record(BinaryBaseStatEntry {
            emit_path: PathBuf::new(),
            logical_key: logical.clone(),
            identity: id_before,
            digest: digest_1.clone(),
            size_bytes: 13,
            mutated_by_postprocess: false,
            is_executable: true,
            last_used_seq: 999,
        });
        cache.record(BinaryBaseStatEntry {
            emit_path: real_bin.clone(),
            logical_key: logical.clone(),
            identity: id_before,
            digest: "bad-digest".to_string(),
            size_bytes: 13,
            mutated_by_postprocess: false,
            is_executable: true,
            last_used_seq: 999,
        });
        assert_eq!(cache.lookup(&real_bin, Some(&logical)), None);

        // Exact hit + logical-key fallback across -C extra-filename change.
        cache.record(BinaryBaseStatEntry {
            emit_path: real_bin.clone(),
            logical_key: logical.clone(),
            identity: id_before,
            digest: digest_1.clone(),
            size_bytes: 13,
            mutated_by_postprocess: false,
            is_executable: true,
            last_used_seq: 999, // ignored; assigned monotonically
        });
        let hit_exact = cache.lookup(&real_bin, Some(&logical)).unwrap();
        assert_eq!(hit_exact.digest, digest_1);
        assert_eq!(hit_exact.last_used_seq, 1);

        let new_extra_bin = dir.path().join("app-222");
        let hit_logical = cache.lookup(&new_extra_bin, Some(&logical)).unwrap();
        assert_eq!(hit_logical.emit_path, real_bin);
        assert_eq!(hit_logical.digest, digest_1);

        // Recording a newer entry for the same logical key updates by_logical to app-222.
        cache.record(BinaryBaseStatEntry {
            emit_path: new_extra_bin.clone(),
            logical_key: logical.clone(),
            identity: id_before,
            digest: digest_2.clone(),
            size_bytes: 20,
            mutated_by_postprocess: false,
            is_executable: true,
            last_used_seq: 0,
        });
        let hit_latest = cache
            .lookup(&dir.path().join("app-333"), Some(&logical))
            .unwrap();
        assert_eq!(hit_latest.emit_path, new_extra_bin);
        assert_eq!(hit_latest.digest, digest_2);
        assert_eq!(hit_latest.last_used_seq, 2);

        // Flush + reload selects max last_used_seq per logical_key deterministically.
        cache.flush_if_dirty().unwrap();
        let reloaded = BinaryBaseStatCache::open(store_path.clone());
        assert_eq!(
            reloaded.lookup(&real_bin, None).unwrap().digest,
            digest_1
        );
        let reloaded_logical = reloaded
            .lookup(&dir.path().join("app-333"), Some(&logical))
            .unwrap();
        assert_eq!(reloaded_logical.emit_path, new_extra_bin);
        assert_eq!(reloaded_logical.digest, digest_2);

        // LRU cap enforcement at MAX_BINARY_BASE_STAT_ENTRIES (512):
        // Case A: oldest entry has a unique logical_key -> eviction removes by_logical too.
        let unique_lk = BinaryBaseLogicalKey {
            emit_dir: dir.path().to_path_buf(),
            crate_name: "unique_oldest".to_string(),
            crate_type: "bin".to_string(),
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
        };
        let unique_path = dir.path().join("unique_oldest");
        let shared_lk = BinaryBaseLogicalKey {
            emit_dir: dir.path().to_path_buf(),
            crate_name: "shared".to_string(),
            crate_type: "bin".to_string(),
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
        };
        let shared_old_path = dir.path().join("shared-1");
        let shared_new_path = dir.path().join("shared-2");

        let cap_cache = BinaryBaseStatCache::open(dir.path().join("cap.json"));
        cap_cache.record(BinaryBaseStatEntry {
            emit_path: unique_path.clone(),
            logical_key: unique_lk.clone(),
            identity: id_before,
            digest: digest_1.clone(),
            size_bytes: 10,
            mutated_by_postprocess: false,
            is_executable: true,
            last_used_seq: 0,
        });
        cap_cache.record(BinaryBaseStatEntry {
            emit_path: shared_old_path.clone(),
            logical_key: shared_lk.clone(),
            identity: id_before,
            digest: digest_1.clone(),
            size_bytes: 10,
            mutated_by_postprocess: false,
            is_executable: true,
            last_used_seq: 0,
        });
        cap_cache.record(BinaryBaseStatEntry {
            emit_path: shared_new_path.clone(),
            logical_key: shared_lk.clone(),
            identity: id_before,
            digest: digest_2.clone(),
            size_bytes: 10,
            mutated_by_postprocess: false,
            is_executable: true,
            last_used_seq: 0,
        });
        for i in 3..MAX_BINARY_BASE_STAT_ENTRIES {
            cap_cache.record(BinaryBaseStatEntry {
                emit_path: dir.path().join(format!("filler-{i}")),
                logical_key: BinaryBaseLogicalKey {
                    emit_dir: dir.path().to_path_buf(),
                    crate_name: format!("filler_{i}"),
                    crate_type: "bin".to_string(),
                    target_triple: "x86_64-unknown-linux-gnu".to_string(),
                },
                identity: id_before,
                digest: digest_1.clone(),
                size_bytes: 10,
                mutated_by_postprocess: false,
                is_executable: true,
                last_used_seq: 0,
            });
        }
        // Recording 513th entry evicts unique_oldest -> unique_lk must be cleaned from by_logical.
        cap_cache.record(BinaryBaseStatEntry {
            emit_path: dir.path().join("overflow-1"),
            logical_key: BinaryBaseLogicalKey {
                emit_dir: dir.path().to_path_buf(),
                crate_name: "overflow_1".to_string(),
                crate_type: "bin".to_string(),
                target_triple: "x86_64-unknown-linux-gnu".to_string(),
            },
            identity: id_before,
            digest: digest_1.clone(),
            size_bytes: 10,
            mutated_by_postprocess: false,
            is_executable: true,
            last_used_seq: 0,
        });
        assert_eq!(
            cap_cache.lookup(&dir.path().join("other"), Some(&unique_lk)),
            None
        );

        // Case B: overwrite shared_new_path with a different logical key while shared_old_path still survives
        // -> by_logical for shared_lk must repoint to shared_old_path (and if shared_old_path is also evicted, remove).
        cap_cache.record(BinaryBaseStatEntry {
            emit_path: shared_new_path.clone(),
            logical_key: BinaryBaseLogicalKey {
                emit_dir: dir.path().to_path_buf(),
                crate_name: "reassigned".to_string(),
                crate_type: "bin".to_string(),
                target_triple: "x86_64-unknown-linux-gnu".to_string(),
            },
            identity: id_before,
            digest: digest_2.clone(),
            size_bytes: 10,
            mutated_by_postprocess: false,
            is_executable: true,
            last_used_seq: 0,
        });
        let repointed = cap_cache
            .lookup(&dir.path().join("shared-miss"), Some(&shared_lk))
            .unwrap();
        assert_eq!(repointed.emit_path, shared_old_path);
        assert_eq!(repointed.digest, digest_1);

        // Evict shared_old_path by pushing one more filler -> shared_lk now has 0 surviving entries.
        cap_cache.record(BinaryBaseStatEntry {
            emit_path: dir.path().join("overflow-2"),
            logical_key: BinaryBaseLogicalKey {
                emit_dir: dir.path().to_path_buf(),
                crate_name: "overflow_2".to_string(),
                crate_type: "bin".to_string(),
                target_triple: "x86_64-unknown-linux-gnu".to_string(),
            },
            identity: id_before,
            digest: digest_1,
            size_bytes: 10,
            mutated_by_postprocess: false,
            is_executable: true,
            last_used_seq: 0,
        });
        assert_eq!(
            cap_cache.lookup(&dir.path().join("shared-miss"), Some(&shared_lk)),
            None
        );
    }

    #[test]
    fn output_stat_cache_roundtrip_lru_and_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let cache_path = dir.path().join("nested").join(OUTPUT_STAT_CACHE_FILE_NAME);
        let dwo_a = dir.path().join("a.dwo");
        let dwo_b = dir.path().join("b.dwo");
        std::fs::write(&dwo_a, b"dwo-a-v1").unwrap();
        std::fs::write(&dwo_b, b"dwo-b-v1").unwrap();

        let id_a = BinaryFileIdentity::from_path_no_follow(&dwo_a)
            .unwrap()
            .unwrap();
        let id_b = BinaryFileIdentity::from_path_no_follow(&dwo_b)
            .unwrap()
            .unwrap();
        let digest_a = blake3::hash(b"dwo-a-v1").to_hex().to_string();
        let digest_b = blake3::hash(b"dwo-b-v1").to_hex().to_string();

        let cache = OutputStatCache::open(cache_path.clone());
        assert!(!cache.verify_digest(&dwo_a, &id_a, &digest_a));

        // Corrupt/empty path and invalid digest are ignored; valid entries are recorded.
        cache.record_batch(&[
            (PathBuf::new(), id_a, digest_a.clone()),
            (dwo_a.clone(), id_a, "not-a-digest".to_string()),
            (dwo_a.clone(), id_a, digest_a.clone()),
            (dwo_b.clone(), id_b, digest_b.clone()),
        ]);
        assert!(cache.verify_digest(&dwo_a, &id_a, &digest_a));
        assert!(cache.verify_digest(&dwo_b, &id_b, &digest_b));
        assert!(!cache.verify_digest(&dwo_a, &id_a, &digest_b));

        cache.flush_if_dirty().unwrap();
        assert!(cache_path.exists());

        // Reopen from persisted JSON.
        let reopened = OutputStatCache::open(cache_path.clone());
        assert!(reopened.verify_digest(&dwo_a, &id_a, &digest_a));
        assert!(reopened.verify_digest(&dwo_b, &id_b, &digest_b));

        // Size change invalidates.
        std::fs::write(&dwo_a, b"dwo-a-v2-longer").unwrap();
        let id_a_size = BinaryFileIdentity::from_path_no_follow(&dwo_a)
            .unwrap()
            .unwrap();
        assert!(!reopened.verify_digest(&dwo_a, &id_a_size, &digest_a));

        // Mtime change (with same size) invalidates.
        let mut id_b_mtime = id_b;
        id_b_mtime.mtime_sec += 10;
        assert!(!reopened.verify_digest(&dwo_b, &id_b_mtime, &digest_b));

        // Corrupt JSON fails open to empty cache.
        std::fs::write(&cache_path, b"{not valid json").unwrap();
        let corrupt = OutputStatCache::open(cache_path);
        assert!(!corrupt.verify_digest(&dwo_b, &id_b, &digest_b));

        // LRU eviction caps at MAX_OUTPUT_STAT_ENTRIES, keeping recently verified entries.
        let lru_cache = OutputStatCache::open(dir.path().join("lru.json"));
        let mut batch = Vec::with_capacity(MAX_OUTPUT_STAT_ENTRIES);
        for i in 0..MAX_OUTPUT_STAT_ENTRIES {
            batch.push((dir.path().join(format!("f-{i}.dwo")), id_b, digest_b.clone()));
        }
        lru_cache.record_batch(&batch);
        // Touch f-0.dwo so it becomes MRU and f-1.dwo becomes LRU.
        assert!(lru_cache.verify_digest(&dir.path().join("f-0.dwo"), &id_b, &digest_b));

        lru_cache.record_batch(&[(dir.path().join("overflow.dwo"), id_b, digest_b.clone())]);
        assert!(lru_cache.verify_digest(&dir.path().join("f-0.dwo"), &id_b, &digest_b));
        assert!(!lru_cache.verify_digest(&dir.path().join("f-1.dwo"), &id_b, &digest_b));
        assert!(lru_cache.verify_digest(&dir.path().join("overflow.dwo"), &id_b, &digest_b));
    }
}
