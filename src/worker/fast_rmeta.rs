use std::collections::HashMap;
use std::io::{ErrorKind, Read};
use std::path::{Component, Path, PathBuf};
use std::sync::{OnceLock, RwLock};

use crate::worker::thin_link::{
    download_s3_object_to_path, is_valid_sha256_hex, sha256_hex_reader, validate_thin_link_s3_uri,
};

pub use crate::config::{
    DEFAULT_FAST_RMETA_MIN_SOURCE_BYTES, ENV_SHARDC_FAST_RMETA_BUNDLE_DIR,
    ENV_SHARDC_FAST_RMETA_BUNDLE_S3_URI, ENV_SHARDC_FAST_RMETA_BUNDLE_SHA256,
    ENV_SHARDC_FAST_RMETA_MIN_SOURCE_BYTES,
};

const MAX_MANIFEST_BYTES: u64 = 64 * 1024;
const MAX_BUNDLE_ENTRIES: usize = 64;
const MAX_BUNDLE_EXTRACTED_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_DECODED_TAR_STREAM_BYTES: u64 = MAX_BUNDLE_EXTRACTED_BYTES + 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub struct FastRmetaManifest {
    pub rustc_commit_hash: String,
    pub host_triple: String,
    pub metadata_version: String,
    pub cfg_version: String,
    pub virtual_rust_source_base_dir: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FastRmetaBundle {
    pub root_dir: PathBuf,
    pub rustc_bin: PathBuf,
    pub lib_dir: PathBuf,
    pub det_getrandom_so: PathBuf,
    pub jemalloc_so: Option<PathBuf>,
    pub manifest: FastRmetaManifest,
}

static FAST_RMETA_BUNDLES: OnceLock<RwLock<HashMap<(String, String), FastRmetaBundle>>> =
    OnceLock::new();

fn bundle_registry() -> &'static RwLock<HashMap<(String, String), FastRmetaBundle>> {
    FAST_RMETA_BUNDLES.get_or_init(|| RwLock::new(HashMap::new()))
}

pub fn register_fast_rmeta_bundle(bundle: FastRmetaBundle) {
    let key = (
        bundle.manifest.rustc_commit_hash.clone(),
        bundle.manifest.host_triple.clone(),
    );
    let mut guard = bundle_registry()
        .write()
        .unwrap_or_else(|e| e.into_inner());
    guard.insert(key, bundle);
}

pub fn find_fast_rmeta_bundle(commit_hash: &str, host_triple: &str) -> Option<FastRmetaBundle> {
    let guard = bundle_registry()
        .read()
        .unwrap_or_else(|e| e.into_inner());
    guard
        .get(&(commit_hash.to_string(), host_triple.to_string()))
        .cloned()
}

fn validate_manifest_field(name: &str, val: &str) -> Result<(), String> {
    if val.is_empty() {
        return Err(format!("fast-rmeta manifest field {name} is empty"));
    }
    if val.bytes().any(|b| matches!(b, b'\0' | b'\r' | b'\n')) {
        return Err(format!(
            "fast-rmeta manifest field {name} contains forbidden control character"
        ));
    }
    Ok(())
}

fn validate_manifest(m: &FastRmetaManifest) -> Result<(), String> {
    validate_manifest_field("rustc_commit_hash", &m.rustc_commit_hash)?;
    if m.rustc_commit_hash.len() != 40
        || !m
            .rustc_commit_hash
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(format!(
            "fast-rmeta manifest rustc_commit_hash must be 40 lowercase hex chars, got {:?}",
            m.rustc_commit_hash
        ));
    }
    validate_manifest_field("host_triple", &m.host_triple)?;
    validate_manifest_field("metadata_version", &m.metadata_version)?;
    validate_manifest_field("cfg_version", &m.cfg_version)?;
    validate_manifest_field(
        "virtual_rust_source_base_dir",
        &m.virtual_rust_source_base_dir,
    )?;
    Ok(())
}

fn ensure_regular_non_symlink(path: &Path, label: &str) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("missing or unreadable {label} at {}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "{label} at {} must be a regular non-symlink file",
            path.display()
        ));
    }
    Ok(())
}

fn ensure_dir_non_symlink(path: &Path, label: &str) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("missing or unreadable {label} at {}: {e}", path.display()))?;
    if !meta.file_type().is_dir() {
        return Err(format!(
            "{label} at {} must be a non-symlink directory",
            path.display()
        ));
    }
    Ok(())
}

fn set_mode_path(path: &Path, mode: u32) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mut perms = std::fs::symlink_metadata(path)
            .map_err(|e| format!("stat {} failed: {e}", path.display()))?
            .permissions();
        perms.set_mode(mode);
        std::fs::set_permissions(path, perms)
            .map_err(|e| format!("chmod {mode:#o} {} failed: {e}", path.display()))?;
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
    Ok(())
}

pub fn load_and_validate_bundle(dir: &Path) -> Result<FastRmetaBundle, String> {
    let root_dir = std::fs::canonicalize(dir)
        .map_err(|e| format!("failed canonicalizing fast-rmeta bundle dir {}: {e}", dir.display()))?;
    let root_meta = std::fs::metadata(&root_dir)
        .map_err(|e| format!("failed inspecting fast-rmeta bundle dir {}: {e}", root_dir.display()))?;
    if !root_meta.is_dir() {
        return Err(format!(
            "fast-rmeta bundle path {} is not a directory",
            root_dir.display()
        ));
    }

    let manifest_path = root_dir.join("manifest.json");
    ensure_regular_non_symlink(&manifest_path, "manifest.json")?;
    let manifest_file = std::fs::File::open(&manifest_path)
        .map_err(|e| format!("failed opening {}: {e}", manifest_path.display()))?;
    let mut manifest_bytes = Vec::new();
    manifest_file
        .take(MAX_MANIFEST_BYTES + 1)
        .read_to_end(&mut manifest_bytes)
        .map_err(|e| format!("failed reading {}: {e}", manifest_path.display()))?;
    if manifest_bytes.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(format!(
            "manifest.json at {} exceeds {MAX_MANIFEST_BYTES} bytes",
            manifest_path.display()
        ));
    }
    let manifest: FastRmetaManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| format!("failed parsing {}: {e}", manifest_path.display()))?;
    validate_manifest(&manifest)?;

    let bin_dir = root_dir.join("bin");
    ensure_dir_non_symlink(&bin_dir, "bin")?;
    let rustc_bin = bin_dir.join("rustc");
    ensure_regular_non_symlink(&rustc_bin, "bin/rustc")?;

    let lib_dir = root_dir.join("lib");
    ensure_dir_non_symlink(&lib_dir, "lib")?;
    let det_getrandom_so = lib_dir.join("libdet_getrandom.so");
    ensure_regular_non_symlink(&det_getrandom_so, "lib/libdet_getrandom.so")?;

    let mut has_driver_so = false;
    let entries = std::fs::read_dir(&lib_dir)
        .map_err(|e| format!("failed reading {}: {e}", lib_dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("failed reading entry in {}: {e}", lib_dir.display()))?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.starts_with("librustc_driver-") && name_str.ends_with(".so") {
            let entry_path = entry.path();
            let meta = std::fs::symlink_metadata(&entry_path)
                .map_err(|e| format!("failed stat {}: {e}", entry_path.display()))?;
            if meta.file_type().is_file() {
                has_driver_so = true;
                break;
            }
        }
    }
    if !has_driver_so {
        return Err(format!(
            "fast-rmeta bundle lib dir {} is missing regular librustc_driver-*.so",
            lib_dir.display()
        ));
    }

    let jemalloc_path = lib_dir.join("libjemalloc.so.2");
    let jemalloc_so = match std::fs::symlink_metadata(&jemalloc_path) {
        Ok(meta) if meta.file_type().is_file() => Some(jemalloc_path),
        Ok(_) => {
            return Err(format!(
                "lib/libjemalloc.so.2 at {} must be a regular non-symlink file",
                jemalloc_path.display()
            ));
        }
        Err(err) if err.kind() == ErrorKind::NotFound => None,
        Err(err) => {
            return Err(format!(
                "failed inspecting {}: {err}",
                jemalloc_path.display()
            ));
        }
    };

    Ok(FastRmetaBundle {
        root_dir,
        rustc_bin,
        lib_dir,
        det_getrandom_so,
        jemalloc_so,
        manifest,
    })
}

fn sanitize_archive_rel_path(raw_path: &Path) -> Result<PathBuf, String> {
    let mut clean_rel = PathBuf::new();
    for component in raw_path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => clean_rel.push(part),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "fast-rmeta archive contains disallowed path {}",
                    raw_path.display()
                ));
            }
        }
    }
    Ok(clean_rel)
}

pub fn safe_extract_tar_zst(archive_path: &Path, dest_dir: &Path) -> Result<(), String> {
    let file = std::fs::File::open(archive_path)
        .map_err(|e| format!("failed opening archive {}: {e}", archive_path.display()))?;
    let decoder = zstd::stream::read::Decoder::new(file)
        .map_err(|e| format!("failed creating zstd decoder for {}: {e}", archive_path.display()))?;
    let capped_stream = decoder.take(MAX_DECODED_TAR_STREAM_BYTES);
    let mut archive = tar::Archive::new(capped_stream);

    let entries = archive
        .entries()
        .map_err(|e| format!("failed reading tar entries from {}: {e}", archive_path.display()))?;

    let mut entry_count: usize = 0;
    let mut total_bytes: u64 = 0;

    for entry_res in entries {
        entry_count += 1;
        if entry_count > MAX_BUNDLE_ENTRIES {
            return Err(format!(
                "fast-rmeta archive exceeds maximum entry count ({MAX_BUNDLE_ENTRIES})"
            ));
        }

        let entry = entry_res
            .map_err(|e| format!("failed reading tar entry in {}: {e}", archive_path.display()))?;
        let entry_type = entry.header().entry_type();
        let raw_path = entry
            .path()
            .map_err(|e| format!("invalid path in tar entry: {e}"))?
            .into_owned();
        let clean_rel = sanitize_archive_rel_path(&raw_path)?;

        match entry_type {
            tar::EntryType::Directory => {
                if clean_rel.as_os_str().is_empty() {
                    continue;
                }
                let out_path = dest_dir.join(&clean_rel);
                std::fs::create_dir_all(&out_path)
                    .map_err(|e| format!("failed creating dir {}: {e}", out_path.display()))?;
                set_mode_path(&out_path, 0o755)?;
            }
            tar::EntryType::Regular => {
                if clean_rel.as_os_str().is_empty() {
                    return Err("fast-rmeta archive contains regular entry with empty path".into());
                }
                let out_path = dest_dir.join(&clean_rel);
                let declared_size = entry
                    .header()
                    .size()
                    .map_err(|e| format!("failed reading tar entry size for {}: {e}", out_path.display()))?;
                let remaining = MAX_BUNDLE_EXTRACTED_BYTES.saturating_sub(total_bytes);
                if declared_size > remaining {
                    return Err(format!(
                        "fast-rmeta archive extracted size exceeds limit ({MAX_BUNDLE_EXTRACTED_BYTES} bytes)"
                    ));
                }
                if let Some(parent) = out_path.parent() {
                    std::fs::create_dir_all(parent)
                        .map_err(|e| format!("failed creating parent dir {}: {e}", parent.display()))?;
                }
                let mut out = std::fs::File::create(&out_path)
                    .map_err(|e| format!("failed creating file {}: {e}", out_path.display()))?;
                let mut limited = entry.take(remaining.saturating_add(1));
                let written = std::io::copy(&mut limited, &mut out)
                    .map_err(|e| format!("failed extracting {}: {e}", out_path.display()))?;
                if written > remaining {
                    return Err(format!(
                        "fast-rmeta archive extracted size exceeds limit ({MAX_BUNDLE_EXTRACTED_BYTES} bytes)"
                    ));
                }
                total_bytes = total_bytes.saturating_add(written);
                drop(out);

                let mode = if clean_rel == Path::new("bin/rustc") {
                    0o755
                } else {
                    0o644
                };
                set_mode_path(&out_path, mode)?;
            }
            other => {
                return Err(format!(
                    "fast-rmeta archive contains unsupported entry type {other:?} at {}",
                    raw_path.display()
                ));
            }
        }
    }

    Ok(())
}

fn bootstrap_fast_rmeta_bundle_inner(
    work_dir: &Path,
    bundle_dir: Option<&Path>,
    s3_uri: Option<&str>,
    s3_sha256: Option<&str>,
    aws_bin: &Path,
    register: bool,
) -> Option<FastRmetaBundle> {
    let bundle_dir = bundle_dir.filter(|p| !p.as_os_str().is_empty());
    let s3_uri = s3_uri.filter(|s| !s.is_empty());
    let s3_sha256 = s3_sha256.filter(|s| !s.is_empty());

    if let Some(dir) = bundle_dir {
        match load_and_validate_bundle(dir) {
            Ok(bundle) => {
                if register {
                    register_fast_rmeta_bundle(bundle.clone());
                }
                return Some(bundle);
            }
            Err(err) => {
                tracing::warn!(
                    dir = %dir.display(),
                    error = %err,
                    "invalid fast-rmeta bundle_dir; skipping fast-rmeta bootstrap"
                );
                return None;
            }
        }
    }

    let (uri, expected_sha256) = match (s3_uri, s3_sha256) {
        (None, None) => return None,
        (Some(_), None) | (None, Some(_)) => {
            tracing::warn!(
                "fast-rmeta S3 bootstrap requires both {} and {}; skipping",
                ENV_SHARDC_FAST_RMETA_BUNDLE_S3_URI,
                ENV_SHARDC_FAST_RMETA_BUNDLE_SHA256
            );
            return None;
        }
        (Some(u), Some(s)) => (u, s),
    };

    if let Err(err) = validate_thin_link_s3_uri(uri) {
        tracing::warn!(
            uri = %uri,
            error = %err,
            "invalid fast-rmeta S3 URI; skipping bootstrap"
        );
        return None;
    }
    if !is_valid_sha256_hex(expected_sha256) {
        tracing::warn!(
            sha256 = %expected_sha256,
            "invalid fast-rmeta SHA-256 hex (expected 64 lowercase hex chars); skipping bootstrap"
        );
        return None;
    }

    let fast_rmeta_root = work_dir.join("fast-rmeta");
    let cached_dir = fast_rmeta_root.join(expected_sha256);

    if let Ok(bundle) = load_and_validate_bundle(&cached_dir) {
        if register {
            register_fast_rmeta_bundle(bundle.clone());
        }
        tracing::info!(
            root_dir = %bundle.root_dir.display(),
            sha256 = %expected_sha256,
            "reused cached fast-rmeta bundle"
        );
        return Some(bundle);
    }

    if let Err(err) = std::fs::create_dir_all(&fast_rmeta_root) {
        tracing::warn!(
            dir = %fast_rmeta_root.display(),
            error = %err,
            "failed creating fast-rmeta cache root dir"
        );
        return None;
    }

    let tmp_archive = match tempfile::NamedTempFile::new_in(&fast_rmeta_root) {
        Ok(f) => f,
        Err(err) => {
            tracing::warn!(
                dir = %fast_rmeta_root.display(),
                error = %err,
                "failed creating temp file for fast-rmeta S3 download"
            );
            return None;
        }
    };

    if let Err(err) = download_s3_object_to_path(uri, tmp_archive.path(), aws_bin) {
        tracing::warn!(
            uri = %uri,
            error = %err,
            "S3 download failed for fast-rmeta bundle"
        );
        return None;
    }

    let actual_sha256 = match std::fs::File::open(tmp_archive.path())
        .and_then(|mut f| sha256_hex_reader(&mut f))
    {
        Ok(sha) => sha,
        Err(err) => {
            tracing::warn!(
                path = %tmp_archive.path().display(),
                error = %err,
                "failed hashing downloaded fast-rmeta archive"
            );
            return None;
        }
    };
    if actual_sha256 != expected_sha256 {
        tracing::warn!(
            uri = %uri,
            actual_sha256 = %actual_sha256,
            expected_sha256 = %expected_sha256,
            "fast-rmeta bundle SHA-256 mismatch; rejecting download"
        );
        return None;
    }

    let tmp_dir = match tempfile::TempDir::new_in(&fast_rmeta_root) {
        Ok(d) => d,
        Err(err) => {
            tracing::warn!(
                dir = %fast_rmeta_root.display(),
                error = %err,
                "failed creating temp extraction dir for fast-rmeta bundle"
            );
            return None;
        }
    };

    if let Err(err) = safe_extract_tar_zst(tmp_archive.path(), tmp_dir.path()) {
        tracing::warn!(
            uri = %uri,
            error = %err,
            "failed extracting fast-rmeta bundle"
        );
        return None;
    }

    if let Err(err) = load_and_validate_bundle(tmp_dir.path()) {
        tracing::warn!(
            uri = %uri,
            error = %err,
            "extracted fast-rmeta bundle failed validation"
        );
        return None;
    }

    let _ = std::fs::remove_dir_all(&cached_dir);
    let kept = tmp_dir.keep();
    if let Err(err) = std::fs::rename(&kept, &cached_dir) {
        let _ = std::fs::remove_dir_all(&kept);
        tracing::warn!(
            from = %kept.display(),
            to = %cached_dir.display(),
            error = %err,
            "failed persisting fast-rmeta bundle into cache dir"
        );
        return None;
    }

    match load_and_validate_bundle(&cached_dir) {
        Ok(bundle) => {
            if register {
                register_fast_rmeta_bundle(bundle.clone());
            }
            Some(bundle)
        }
        Err(err) => {
            tracing::warn!(
                dir = %cached_dir.display(),
                error = %err,
                "persisted fast-rmeta bundle failed validation"
            );
            None
        }
    }
}

pub fn bootstrap_fast_rmeta_bundle_if_configured(
    work_dir: &Path,
    bundle_dir: Option<&Path>,
    s3_uri: Option<&str>,
    s3_sha256: Option<&str>,
) -> Option<FastRmetaBundle> {
    bootstrap_fast_rmeta_bundle_inner(
        work_dir,
        bundle_dir,
        s3_uri,
        s3_sha256,
        Path::new("aws"),
        true,
    )
}

#[derive(Debug)]
pub struct FastRmetaJobConfig {
    pub bundle: FastRmetaBundle,
    /// Fired once when Phase B (`stock`) emits its local `.rmeta` artifact line,
    /// allowing `runner.rs` (wired in M3a) to drop held permits and send `JobSlotsReleased`.
    pub phase_b_frontend_done_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

/// Extracts the effective `-C opt-level` / `-O` value from normalized rustc args before `--`
/// (last flag wins; `-O` maps to `"2"`). Returns `None` if neither flag is present.
pub fn parse_opt_level(normalized_args: &[String]) -> Option<String> {
    let mut opt: Option<String> = None;
    crate::action_key::scan_codegen_flags_until_dashdash(normalized_args, |item| match item {
        crate::action_key::ScannedArg::Flag("-O") => {
            opt = Some("2".to_string());
        }
        crate::action_key::ScannedArg::Codegen("opt-level", Some(v)) => {
            opt = Some(v.to_string());
        }
        _ => {}
    });
    opt
}

/// Returns `true` when `opt-level` is omitted (default `0`) or in `{"0", "1", "s", "z"}`.
pub fn is_fast_rmeta_eligible_opt_level(normalized_args: &[String]) -> bool {
    matches!(
        parse_opt_level(normalized_args).as_deref(),
        None | Some("0" | "1" | "s" | "z")
    )
}

/// Selects a registered `fast-rmeta` bundle if all worker eligibility gates pass.
#[allow(clippy::too_many_arguments)]
pub fn select_fast_rmeta_bundle(
    is_linux_ns: bool,
    disable_fast_rmeta: bool,
    can_pipeline_rmeta: bool,
    source_bytes: u64,
    min_source_bytes: u64,
    normalized_args: &[String],
    rustc_commit_hash: &str,
    host_triple: &str,
) -> Option<FastRmetaBundle> {
    if !is_linux_ns
        || disable_fast_rmeta
        || !can_pipeline_rmeta
        || source_bytes == 0
        || source_bytes < min_source_bytes
        || !is_fast_rmeta_eligible_opt_level(normalized_args)
    {
        return None;
    }
    find_fast_rmeta_bundle(rustc_commit_hash, host_triple)
}

/// Maximum `-Z threads=N` for Phase A (`fast-rmeta`) when running in parallel with
/// stock Phase B, preventing 32-thread L3/DRAM contention on the same socket.
const MAX_FAST_RMETA_PHASE_A_THREADS: u32 = 8;

/// Builds Phase A (`fast-rmeta`) rustc arguments, preserving original `--emit=...` flags,
/// capping `-Z threads=N` to `MAX_FAST_RMETA_PHASE_A_THREADS`, and inserting
/// `--sysroot <official_sysroot>` (if not already present before `--`) and
/// `-Z fast-rmeta-only` before `--` (or at the end).
pub fn build_fast_rmeta_phase_a_args(
    final_args: &[String],
    official_sysroot: &Path,
) -> Vec<String> {
    let mut has_sysroot = false;
    crate::action_key::scan_codegen_flags_until_dashdash(final_args, |item| {
        if let crate::action_key::ScannedArg::Flag(f) = item
            && (f == "--sysroot" || f.starts_with("--sysroot="))
        {
            has_sysroot = true;
        }
    });

    let mut extra = Vec::with_capacity(4);
    if !has_sysroot {
        extra.push("--sysroot".to_string());
        extra.push(official_sysroot.to_string_lossy().into_owned());
    }
    extra.push("-Z".to_string());
    extra.push("fast-rmeta-only".to_string());

    let split_pos = final_args
        .iter()
        .position(|a| a == "--")
        .unwrap_or(final_args.len());
    let mut out = Vec::with_capacity(final_args.len() + extra.len());
    let mut i = 0;
    while i < split_pos {
        let arg = &final_args[i];
        if arg == "-Z" && i + 1 < split_pos {
            let val = &final_args[i + 1];
            if let Some(n_str) = val.strip_prefix("threads=")
                && let Ok(n) = n_str.parse::<u32>()
                && n > MAX_FAST_RMETA_PHASE_A_THREADS
            {
                out.push("-Z".to_string());
                out.push(format!("threads={MAX_FAST_RMETA_PHASE_A_THREADS}"));
                i += 2;
                continue;
            }
        } else if let Some(n_str) = arg.strip_prefix("-Zthreads=")
            && let Ok(n) = n_str.parse::<u32>()
            && n > MAX_FAST_RMETA_PHASE_A_THREADS
        {
            out.push(format!("-Zthreads={MAX_FAST_RMETA_PHASE_A_THREADS}"));
            i += 1;
            continue;
        }
        out.push(arg.clone());
        i += 1;
    }
    out.extend(extra);
    out.extend_from_slice(&final_args[split_pos..]);
    out
}

/// Builds Phase A (`fast-rmeta`) `SHARDC_RUSTC_*` env overrides and `LD_PRELOAD` string.
pub fn build_fast_rmeta_phase_a_env(bundle: &FastRmetaBundle) -> (Vec<(String, String)>, String) {
    let extra_env_vars = vec![
        (
            "SHARDC_RUSTC_METADATA_VERSION".to_string(),
            bundle.manifest.metadata_version.clone(),
        ),
        (
            "SHARDC_RUSTC_CFG_VERSION".to_string(),
            bundle.manifest.cfg_version.clone(),
        ),
        (
            "SHARDC_RUSTC_VIRTUAL_RUST_SOURCE_BASE_DIR".to_string(),
            bundle.manifest.virtual_rust_source_base_dir.clone(),
        ),
    ];
    let ld_preload = match &bundle.jemalloc_so {
        Some(j) => format!("{}:{}", j.display(), bundle.det_getrandom_so.display()),
        None => bundle.det_getrandom_so.display().to_string(),
    };
    (extra_env_vars, ld_preload)
}

/// Builds Phase B (`stock`) `LD_PRELOAD` string containing `libdet_getrandom.so`.
pub fn build_fast_rmeta_phase_b_ld_preload(bundle: &FastRmetaBundle) -> String {
    bundle.det_getrandom_so.display().to_string()
}

/// Removes all child files, symlinks, and subdirectories inside `emit_dir` and `tmp_dir`
/// while leaving `emit_dir` and `tmp_dir` themselves intact.
pub fn clean_sandbox_emit_and_tmp(emit_dir: &Path, tmp_dir: &Path) -> std::io::Result<()> {
    for dir in [emit_dir, tmp_dir] {
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        for entry in entries {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                std::fs::remove_dir_all(entry.path())?;
            } else {
                std::fs::remove_file(entry.path())?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    fn sample_manifest() -> FastRmetaManifest {
        FastRmetaManifest {
            rustc_commit_hash: "12433c307b5a497388ffe2f4e49dbf1ab8c71fa0".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            metadata_version: "rustc 1.101.0-nightly (12433c307 2026-10-24)".to_string(),
            cfg_version: "1.101.0-nightly (12433c307 2026-10-24)".to_string(),
            virtual_rust_source_base_dir: "/rustc/12433c307b5a497388ffe2f4e49dbf1ab8c71fa0"
                .to_string(),
        }
    }

    fn write_valid_bundle_dir(root: &Path, with_jemalloc: bool) {
        fs::create_dir_all(root.join("bin")).unwrap();
        fs::create_dir_all(root.join("lib")).unwrap();
        fs::write(root.join("bin/rustc"), b"#!/bin/sh\necho rustc\n").unwrap();
        set_mode_path(&root.join("bin/rustc"), 0o755).unwrap();
        fs::write(root.join("lib/libdet_getrandom.so"), b"det").unwrap();
        fs::write(root.join("lib/librustc_driver-12433c307.so"), b"driver").unwrap();
        if with_jemalloc {
            fs::write(root.join("lib/libjemalloc.so.2"), b"jemalloc").unwrap();
        }
        let manifest_json = serde_json::to_vec_pretty(&sample_manifest()).unwrap();
        fs::write(root.join("manifest.json"), manifest_json).unwrap();
    }

    fn build_tar_zst_from_dir(src_dir: &Path, archive_path: &Path, dot_slash_prefix: bool) {
        let tar_file = fs::File::create(archive_path).unwrap();
        let encoder = zstd::stream::write::Encoder::new(tar_file, 1).unwrap();
        let mut builder = tar::Builder::new(encoder);
        if dot_slash_prefix {
            builder.append_dir_all(".", src_dir).unwrap();
        } else {
            builder.append_dir_all("", src_dir).unwrap();
        }
        let encoder = builder.into_inner().unwrap();
        encoder.finish().unwrap();
    }

    #[test]
    fn manifest_validation_rejects_bad_commit_and_empty_or_control_chars() {
        let valid = sample_manifest();
        assert!(validate_manifest(&valid).is_ok());

        let mut short_commit = valid.clone();
        short_commit.rustc_commit_hash = "12433c307".to_string();
        assert!(validate_manifest(&short_commit).is_err());

        let mut upper_commit = valid.clone();
        upper_commit.rustc_commit_hash = valid.rustc_commit_hash.to_uppercase();
        assert!(validate_manifest(&upper_commit).is_err());

        let mut non_hex = valid.clone();
        non_hex.rustc_commit_hash = format!("{}g", &valid.rustc_commit_hash[..39]);
        assert!(validate_manifest(&non_hex).is_err());

        let mut empty_triple = valid.clone();
        empty_triple.host_triple.clear();
        assert!(validate_manifest(&empty_triple).is_err());

        for bad in ["a\0b", "a\nb", "a\rb"] {
            let mut m = valid.clone();
            m.metadata_version = bad.to_string();
            assert!(validate_manifest(&m).is_err());

            let mut m2 = valid.clone();
            m2.cfg_version = bad.to_string();
            assert!(validate_manifest(&m2).is_err());

            let mut m3 = valid.clone();
            m3.virtual_rust_source_base_dir = bad.to_string();
            assert!(validate_manifest(&m3).is_err());
        }
    }

    #[test]
    fn load_and_validate_bundle_accepts_valid_bundle_with_and_without_jemalloc() {
        let tmp = tempfile::tempdir().unwrap();
        let with_j = tmp.path().join("with-jemalloc");
        write_valid_bundle_dir(&with_j, true);
        let b1 = load_and_validate_bundle(&with_j).expect("bundle with jemalloc should validate");
        assert!(b1.jemalloc_so.is_some());
        assert_eq!(b1.manifest, sample_manifest());
        assert_eq!(b1.rustc_bin, b1.root_dir.join("bin/rustc"));

        let without_j = tmp.path().join("without-jemalloc");
        write_valid_bundle_dir(&without_j, false);
        let b2 =
            load_and_validate_bundle(&without_j).expect("bundle without jemalloc should validate");
        assert_eq!(b2.jemalloc_so, None);
    }

    #[test]
    fn load_and_validate_bundle_rejects_missing_driver_or_det_getrandom_or_symlinks() {
        let tmp = tempfile::tempdir().unwrap();

        let missing_driver = tmp.path().join("missing-driver");
        write_valid_bundle_dir(&missing_driver, false);
        fs::remove_file(missing_driver.join("lib/librustc_driver-12433c307.so")).unwrap();
        assert!(load_and_validate_bundle(&missing_driver).is_err());

        let missing_det = tmp.path().join("missing-det");
        write_valid_bundle_dir(&missing_det, false);
        fs::remove_file(missing_det.join("lib/libdet_getrandom.so")).unwrap();
        assert!(load_and_validate_bundle(&missing_det).is_err());

        let sym_rustc = tmp.path().join("sym-rustc");
        write_valid_bundle_dir(&sym_rustc, false);
        fs::remove_file(sym_rustc.join("bin/rustc")).unwrap();
        fs::write(sym_rustc.join("bin/rustc-real"), b"real").unwrap();
        symlink("rustc-real", sym_rustc.join("bin/rustc")).unwrap();
        assert!(load_and_validate_bundle(&sym_rustc).is_err());

        let sym_driver = tmp.path().join("sym-driver");
        write_valid_bundle_dir(&sym_driver, false);
        fs::remove_file(sym_driver.join("lib/librustc_driver-12433c307.so")).unwrap();
        fs::write(sym_driver.join("lib/real_driver.so"), b"real").unwrap();
        symlink(
            "real_driver.so",
            sym_driver.join("lib/librustc_driver-12433c307.so"),
        )
        .unwrap();
        assert!(load_and_validate_bundle(&sym_driver).is_err());

        let sym_jemalloc = tmp.path().join("sym-jemalloc");
        write_valid_bundle_dir(&sym_jemalloc, false);
        fs::write(sym_jemalloc.join("lib/real_jemalloc.so"), b"real").unwrap();
        symlink("real_jemalloc.so", sym_jemalloc.join("lib/libjemalloc.so.2")).unwrap();
        assert!(load_and_validate_bundle(&sym_jemalloc).is_err());
    }

    #[test]
    fn safe_extract_tar_zst_round_trip_dot_slash_prefixed_bundle_and_exec_mode() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        write_valid_bundle_dir(&src, true);

        let archive = tmp.path().join("bundle.tar.zst");
        build_tar_zst_from_dir(&src, &archive, true);

        let dest = tmp.path().join("dest");
        fs::create_dir_all(&dest).unwrap();
        safe_extract_tar_zst(&archive, &dest).expect("extraction should succeed");

        let rustc_mode = fs::metadata(dest.join("bin/rustc"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(rustc_mode, 0o755);

        let det_mode = fs::metadata(dest.join("lib/libdet_getrandom.so"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(det_mode, 0o644);

        let loaded = load_and_validate_bundle(&dest).expect("extracted bundle should validate");
        assert!(loaded.jemalloc_so.is_some());
    }

    fn write_raw_tar_zst(archive_path: &Path, build_fn: impl FnOnce(&mut tar::Builder<zstd::stream::write::Encoder<'static, fs::File>>)) {
        let tar_file = fs::File::create(archive_path).unwrap();
        let encoder = zstd::stream::write::Encoder::new(tar_file, 1).unwrap();
        let mut builder = tar::Builder::new(encoder);
        build_fn(&mut builder);
        let encoder = builder.into_inner().unwrap();
        encoder.finish().unwrap();
    }

    #[test]
    fn safe_extract_tar_zst_rejects_parent_dir_absolute_path_symlink_and_oversize() {
        let tmp = tempfile::tempdir().unwrap();

        // 1. Parent dir traversal
        let parent_arc = tmp.path().join("parent.tar.zst");
        write_raw_tar_zst(&parent_arc, |b| {
            let data = b"evil";
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            let raw_name = b"../escape";
            header.as_gnu_mut().unwrap().name[..raw_name.len()].copy_from_slice(raw_name);
            header.set_cksum();
            b.append(&header, &data[..]).unwrap();
        });
        let d1 = tmp.path().join("d1");
        fs::create_dir_all(&d1).unwrap();
        assert!(safe_extract_tar_zst(&parent_arc, &d1).is_err());

        // 2. Absolute path
        let abs_arc = tmp.path().join("abs.tar.zst");
        write_raw_tar_zst(&abs_arc, |b| {
            let data = b"evil";
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            let raw_name = b"/etc/passwd";
            header.as_gnu_mut().unwrap().name[..raw_name.len()].copy_from_slice(raw_name);
            header.set_cksum();
            b.append(&header, &data[..]).unwrap();
        });
        let d2 = tmp.path().join("d2");
        fs::create_dir_all(&d2).unwrap();
        assert!(safe_extract_tar_zst(&abs_arc, &d2).is_err());

        // 3. Symlink entry
        let sym_arc = tmp.path().join("sym.tar.zst");
        write_raw_tar_zst(&sym_arc, |b| {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            header.set_mode(0o777);
            b.append_link(&mut header, "lib/foo.so", "/etc/passwd")
                .unwrap();
        });
        let d3 = tmp.path().join("d3");
        fs::create_dir_all(&d3).unwrap();
        assert!(safe_extract_tar_zst(&sym_arc, &d3).is_err());

        // 4. Oversize (> MAX_BUNDLE_ENTRIES)
        let many_arc = tmp.path().join("many.tar.zst");
        write_raw_tar_zst(&many_arc, |b| {
            for i in 0..=MAX_BUNDLE_ENTRIES {
                let data = b"x";
                let mut header = tar::Header::new_gnu();
                header.set_size(data.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                b.append_data(&mut header, format!("f_{i}"), &data[..])
                    .unwrap();
            }
        });
        let d4 = tmp.path().join("d4");
        fs::create_dir_all(&d4).unwrap();
        assert!(safe_extract_tar_zst(&many_arc, &d4).is_err());

        // 5. Oversize (> MAX_BUNDLE_EXTRACTED_BYTES via sparse/zeroes)
        let big_arc = tmp.path().join("big.tar.zst");
        write_raw_tar_zst(&big_arc, |b| {
            let size = MAX_BUNDLE_EXTRACTED_BYTES + 1;
            let mut header = tar::Header::new_gnu();
            header.set_size(size);
            header.set_mode(0o644);
            let name = b"big.bin";
            header.as_gnu_mut().unwrap().name[..name.len()].copy_from_slice(name);
            header.set_cksum();
            let zero_reader = std::io::repeat(0u8).take(size);
            b.append(&header, zero_reader).unwrap();
        });
        let d5 = tmp.path().join("d5");
        fs::create_dir_all(&d5).unwrap();
        assert!(safe_extract_tar_zst(&big_arc, &d5).is_err());
    }

    #[test]
    fn bootstrap_s3_verifies_sha256_fail_closed_renames_paths_and_reuses_cache() {
        let tmp = tempfile::tempdir().unwrap();
        let work_dir = tmp.path().join("work");
        let src = tmp.path().join("src");
        write_valid_bundle_dir(&src, false);

        let staged_archive = tmp.path().join("bundle.tar.zst");
        build_tar_zst_from_dir(&src, &staged_archive, true);
        let expected_sha =
            sha256_hex_reader(&mut fs::File::open(&staged_archive).unwrap()).unwrap();

        let mock_aws = tmp.path().join("mock-aws");
        fs::write(
            &mock_aws,
            format!(
                "#!/bin/sh\nset -eu\ndest=\"\"\nfor arg in \"$@\"; do\n  dest=\"$arg\"\ndone\ntmp_dl=\"${{dest}}.download\"\ncp {:?} \"$tmp_dl\"\nmv -f \"$tmp_dl\" \"$dest\"\n",
                staged_archive
            ),
        )
        .unwrap();
        set_mode_path(&mock_aws, 0o755).unwrap();

        let uri = "s3://shardc-cas-us-east-1-123/worker-releases/fast-rmeta-test.tar.zst";

        // 1. Fail-closed on SHA-256 mismatch.
        let wrong_sha = "f".repeat(64);
        assert_eq!(
            bootstrap_fast_rmeta_bundle_inner(
                &work_dir,
                None,
                Some(uri),
                Some(&wrong_sha),
                &mock_aws,
                false,
            ),
            None
        );
        assert!(!work_dir.join("fast-rmeta").join(&wrong_sha).exists());

        // 2. Succeeds on valid SHA-256, and returned paths live under <work_dir>/fast-rmeta/<sha>.
        let bundle = bootstrap_fast_rmeta_bundle_inner(
            &work_dir,
            None,
            Some(uri),
            Some(&expected_sha),
            &mock_aws,
            false,
        )
        .expect("bootstrap should succeed");

        let expected_root = fs::canonicalize(work_dir.join("fast-rmeta").join(&expected_sha)).unwrap();
        assert_eq!(bundle.root_dir, expected_root);
        assert!(bundle.rustc_bin.starts_with(&expected_root));
        assert!(bundle.lib_dir.starts_with(&expected_root));
        assert!(bundle.det_getrandom_so.starts_with(&expected_root));

        // 3. Cached reuse succeeds without invoking aws.
        let cached = bootstrap_fast_rmeta_bundle_inner(
            &work_dir,
            None,
            Some(uri),
            Some(&expected_sha),
            Path::new("/nonexistent/aws"),
            false,
        )
        .expect("cached bootstrap should succeed");
        assert_eq!(cached, bundle);
    }

    #[test]
    fn registry_stores_and_looks_up_by_commit_and_host() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("bundle");
        write_valid_bundle_dir(&root, false);

        // Use a unique commit hash so parallel test execution does not collide.
        let mut manifest = sample_manifest();
        manifest.rustc_commit_hash = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef".to_string();
        fs::write(
            root.join("manifest.json"),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();

        let bundle = load_and_validate_bundle(&root).unwrap();
        assert_eq!(
            find_fast_rmeta_bundle(&manifest.rustc_commit_hash, &manifest.host_triple),
            None
        );

        register_fast_rmeta_bundle(bundle.clone());
        assert_eq!(
            find_fast_rmeta_bundle(&manifest.rustc_commit_hash, &manifest.host_triple),
            Some(bundle)
        );
        assert_eq!(
            find_fast_rmeta_bundle(&manifest.rustc_commit_hash, "aarch64-unknown-linux-gnu"),
            None
        );
    }

    #[test]
    fn opt_level_eligibility_handles_default_flags_and_last_wins() {
        let s = |items: &[&str]| items.iter().map(|v| (*v).to_string()).collect::<Vec<_>>();

        // Default (no opt-level flag) -> None -> eligible
        assert_eq!(parse_opt_level(&s(&["--crate-name", "foo"])), None);
        assert!(is_fast_rmeta_eligible_opt_level(&s(&[
            "--crate-name",
            "foo"
        ])));

        // Eligible explicit opt-levels: 0, 1, s, z (including -Copt-level=, --codegen, _ normalization)
        for (args, expected) in [
            (vec!["-C", "opt-level=0"], "0"),
            (vec!["-Copt-level=1"], "1"),
            (vec!["--codegen=opt_level=s"], "s"),
            (vec!["--codegen", "opt-level=z"], "z"),
        ] {
            let v = s(&args);
            assert_eq!(parse_opt_level(&v).as_deref(), Some(expected));
            assert!(is_fast_rmeta_eligible_opt_level(&v));
        }

        // Ineligible: -O, 2, 3
        for args in [
            vec!["-O"],
            vec!["-C", "opt-level=2"],
            vec!["-Copt-level=3"],
        ] {
            let v = s(&args);
            assert!(!is_fast_rmeta_eligible_opt_level(&v));
        }

        // Last flag wins: -O overridden by -C opt-level=1 -> eligible; 1 overridden by -O -> ineligible
        let o_then_1 = s(&["-O", "-C", "opt-level=1"]);
        assert_eq!(parse_opt_level(&o_then_1).as_deref(), Some("1"));
        assert!(is_fast_rmeta_eligible_opt_level(&o_then_1));

        let one_then_o = s(&["-Copt-level=1", "-O"]);
        assert_eq!(parse_opt_level(&one_then_o).as_deref(), Some("2"));
        assert!(!is_fast_rmeta_eligible_opt_level(&one_then_o));

        // Values of two-arg flags and tokens after "--" are ignored
        let spoof_and_after_dashdash = s(&["--cfg", "-O", "--", "-Copt-level=3"]);
        assert_eq!(parse_opt_level(&spoof_and_after_dashdash), None);
        assert!(is_fast_rmeta_eligible_opt_level(&spoof_and_after_dashdash));
    }

    #[test]
    fn select_fast_rmeta_bundle_enforces_all_gates() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("bundle");
        write_valid_bundle_dir(&root, true);

        let mut manifest = sample_manifest();
        manifest.rustc_commit_hash = "cafebabecafebabecafebabecafebabecafebabe".to_string();
        fs::write(
            root.join("manifest.json"),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();
        let bundle = load_and_validate_bundle(&root).unwrap();
        register_fast_rmeta_bundle(bundle.clone());

        let ok_args = vec!["-C".to_string(), "opt-level=1".to_string()];
        let commit = &manifest.rustc_commit_hash;
        let host = &manifest.host_triple;

        // Happy path
        assert_eq!(
            select_fast_rmeta_bundle(true, false, true, 1024, 512, &ok_args, commit, host),
            Some(bundle.clone())
        );
        // Exact threshold is eligible
        assert_eq!(
            select_fast_rmeta_bundle(true, false, true, 512, 512, &ok_args, commit, host),
            Some(bundle)
        );

        // Each gate individually blocks selection
        assert_eq!(
            select_fast_rmeta_bundle(false, false, true, 1024, 512, &ok_args, commit, host),
            None
        );
        assert_eq!(
            select_fast_rmeta_bundle(true, true, true, 1024, 512, &ok_args, commit, host),
            None
        );
        assert_eq!(
            select_fast_rmeta_bundle(true, false, false, 1024, 512, &ok_args, commit, host),
            None
        );
        assert_eq!(
            select_fast_rmeta_bundle(true, false, true, 0, 0, &ok_args, commit, host),
            None
        );
        assert_eq!(
            select_fast_rmeta_bundle(true, false, true, 511, 512, &ok_args, commit, host),
            None
        );
        let opt2 = vec!["-C".to_string(), "opt-level=2".to_string()];
        assert_eq!(
            select_fast_rmeta_bundle(true, false, true, 1024, 512, &opt2, commit, host),
            None
        );
        assert_eq!(
            select_fast_rmeta_bundle(true, false, true, 1024, 512, &ok_args, "0".repeat(40).as_str(), host),
            None
        );
    }

    #[test]
    fn phase_a_args_preserve_emit_and_inject_sysroot_and_flag() {
        let s = |items: &[&str]| items.iter().map(|v| (*v).to_string()).collect::<Vec<_>>();
        let sysroot = Path::new("/official/sysroot");

        // Preserves --emit=... and injects --sysroot + -Z fast-rmeta-only at end when no "--"
        let args = s(&["--crate-name", "foo", "--emit=dep-info,metadata,link"]);
        assert_eq!(
            build_fast_rmeta_phase_a_args(&args, sysroot),
            s(&[
                "--crate-name",
                "foo",
                "--emit=dep-info,metadata,link",
                "--sysroot",
                "/official/sysroot",
                "-Z",
                "fast-rmeta-only",
            ])
        );

        // False-positive check: "--cfg --sysroot" is a cfg value, NOT a --sysroot flag;
        // also inserts before "--" separator.
        let cfg_spoof = s(&[
            "--cfg",
            "--sysroot",
            "--emit=metadata,link",
            "--",
            "src/lib.rs",
        ]);
        assert_eq!(
            build_fast_rmeta_phase_a_args(&cfg_spoof, sysroot),
            s(&[
                "--cfg",
                "--sysroot",
                "--emit=metadata,link",
                "--sysroot",
                "/official/sysroot",
                "-Z",
                "fast-rmeta-only",
                "--",
                "src/lib.rs",
            ])
        );

        // Existing "--sysroot <dir>" or "--sysroot=<dir>" before "--" suppresses injection
        let existing_two_arg = s(&["--sysroot", "/custom/sysroot", "--emit=metadata,link"]);
        assert_eq!(
            build_fast_rmeta_phase_a_args(&existing_two_arg, sysroot),
            s(&[
                "--sysroot",
                "/custom/sysroot",
                "--emit=metadata,link",
                "-Z",
                "fast-rmeta-only",
            ])
        );

        let existing_eq = s(&["--sysroot=/custom/sysroot", "--", "src/lib.rs"]);
        assert_eq!(
            build_fast_rmeta_phase_a_args(&existing_eq, sysroot),
            s(&[
                "--sysroot=/custom/sysroot",
                "-Z",
                "fast-rmeta-only",
                "--",
                "src/lib.rs",
            ])
        );
    }

    #[test]
    fn phase_a_and_b_env_with_and_without_jemalloc() {
        let tmp = tempfile::tempdir().unwrap();

        let with_j_dir = tmp.path().join("with-j");
        write_valid_bundle_dir(&with_j_dir, true);
        let b_with_j = load_and_validate_bundle(&with_j_dir).unwrap();
        let (env_j, preload_j) = build_fast_rmeta_phase_a_env(&b_with_j);
        assert_eq!(
            env_j,
            vec![
                (
                    "SHARDC_RUSTC_METADATA_VERSION".to_string(),
                    b_with_j.manifest.metadata_version.clone()
                ),
                (
                    "SHARDC_RUSTC_CFG_VERSION".to_string(),
                    b_with_j.manifest.cfg_version.clone()
                ),
                (
                    "SHARDC_RUSTC_VIRTUAL_RUST_SOURCE_BASE_DIR".to_string(),
                    b_with_j.manifest.virtual_rust_source_base_dir.clone()
                ),
            ]
        );
        assert_eq!(
            preload_j,
            format!(
                "{}:{}",
                b_with_j.jemalloc_so.as_ref().unwrap().display(),
                b_with_j.det_getrandom_so.display()
            )
        );
        assert_eq!(
            build_fast_rmeta_phase_b_ld_preload(&b_with_j),
            b_with_j.det_getrandom_so.display().to_string()
        );

        let no_j_dir = tmp.path().join("no-j");
        write_valid_bundle_dir(&no_j_dir, false);
        let b_no_j = load_and_validate_bundle(&no_j_dir).unwrap();
        let (_env_no_j, preload_no_j) = build_fast_rmeta_phase_a_env(&b_no_j);
        assert_eq!(preload_no_j, b_no_j.det_getrandom_so.display().to_string());
        assert_eq!(
            build_fast_rmeta_phase_b_ld_preload(&b_no_j),
            b_no_j.det_getrandom_so.display().to_string()
        );
    }

    #[test]
    fn clean_sandbox_emit_and_tmp_clears_contents_preserving_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let emit_dir = tmp.path().join("emit");
        let tmp_dir = tmp.path().join("tmp");
        let missing_dir = tmp.path().join("missing");

        fs::create_dir_all(emit_dir.join("nested/sub")).unwrap();
        fs::create_dir_all(tmp_dir.join("scratch")).unwrap();
        fs::write(emit_dir.join("libfoo.rmeta"), b"rmeta").unwrap();
        fs::write(emit_dir.join("nested/sub/part.o"), b"obj").unwrap();
        symlink("/nonexistent/target", emit_dir.join("dangling_link")).unwrap();
        fs::write(tmp_dir.join("rustc.tmp"), b"tmp").unwrap();
        fs::write(tmp_dir.join("scratch/inner"), b"inner").unwrap();

        clean_sandbox_emit_and_tmp(&emit_dir, &tmp_dir).unwrap();
        assert!(emit_dir.is_dir());
        assert!(tmp_dir.is_dir());
        assert_eq!(fs::read_dir(&emit_dir).unwrap().count(), 0);
        assert_eq!(fs::read_dir(&tmp_dir).unwrap().count(), 0);

        // Missing directories are tolerated cleanly
        clean_sandbox_emit_and_tmp(&missing_dir, &tmp_dir).unwrap();
    }
}
