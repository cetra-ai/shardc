use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use anyhow::Context;
use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};

#[cfg(not(unix))]
use crate::client::cargo_cmd::{
    CC_WRAP_SUBDIR, ensure_canonical_shardc_bin, ensure_cargo_shim_symlink,
    ensure_rustdoc_wrapper_symlink, install_wrapper_symlink,
};
use crate::client::daemon_cli::{StopDaemonOutcome, stop_daemon_at_socket};
use crate::config::Config;

const DEFAULT_GITHUB_REPO: &str = "cetra-ai/shardc";
const DEFAULT_GITHUB_ORIGIN: &str = "https://github.com";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_TAR_DECOMPRESSED_BYTES: u64 = 260 * 1024 * 1024;
const MAX_BINARY_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct UpdateOptions {
    pub version: Option<String>,
    pub check: bool,
    pub force: bool,
    pub json: bool,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct UpdateJsonOutput {
    pub current_version: String,
    pub target_version: String,
    pub update_available: bool,
    /// One of: "up_to_date", "update_available", "updated"
    pub status: &'static str,
    pub installed_path: Option<String>,
    pub daemon_stopped: bool,
}

struct UpdateEnv<'a> {
    current_version: &'a str,
    target_triple: &'a str,
    repo: String,
    download_base_url: Option<String>,
    github_origin: &'a str,
    target_exe: PathBuf,
    cli_config_path: Option<&'a Path>,
    stop_daemon: bool,
    refresh_shims: bool,
}

/// Maps the compile-time OS and architecture to the release tarball target triple.
pub fn resolve_target_triple() -> anyhow::Result<&'static str> {
    resolve_target_triple_for(std::env::consts::OS, std::env::consts::ARCH)
}

fn resolve_target_triple_for(os: &str, arch: &str) -> anyhow::Result<&'static str> {
    match (os, arch) {
        ("linux", "x86_64") => Ok("x86_64-unknown-linux-gnu"),
        ("linux", "aarch64") => Ok("aarch64-unknown-linux-gnu"),
        ("macos", "aarch64") => Ok("aarch64-apple-darwin"),
        ("windows", "x86_64") => Ok("x86_64-pc-windows-msvc"),
        _ => anyhow::bail!(
            "self-update is not supported on {os}/{arch}; build from source or check https://shardc.dev/install.sh"
        ),
    }
}

/// Detects whether the canonicalized `shardc` binary is managed by Nix or Homebrew.
pub fn detect_external_package_manager(canonical_exe: &Path) -> Option<&'static str> {
    let path_str = canonical_exe.to_string_lossy();
    if path_str.contains("/nix/store/") {
        return Some("Nix");
    }
    if path_str.contains("/Cellar/shardc/")
        || path_str.contains("/opt/homebrew/bin/")
        || path_str.contains("/usr/local/Cellar/")
    {
        return Some("Homebrew");
    }
    None
}

fn ensure_not_package_managed(canonical_exe: &Path) -> anyhow::Result<()> {
    match detect_external_package_manager(canonical_exe) {
        Some("Nix") => anyhow::bail!(
            "shardc is managed by Nix; update via your Nix flake/channel instead."
        ),
        Some("Homebrew") => anyhow::bail!(
            "shardc is managed by Homebrew; run 'brew upgrade shardc' instead."
        ),
        Some(other) => anyhow::bail!(
            "shardc is managed by {other}; update via your package manager instead."
        ),
        None => Ok(()),
    }
}

fn validate_repo(raw: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains("..") {
        anyhow::bail!("invalid SHARDC_REPO '{raw}' (expected owner/repo)");
    }
    let Some((owner, name)) = trimmed.split_once('/') else {
        anyhow::bail!("invalid SHARDC_REPO '{raw}' (expected owner/repo)");
    };
    let valid_part = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    };
    if !valid_part(owner) || !valid_part(name) {
        anyhow::bail!("invalid SHARDC_REPO '{raw}' (expected owner/repo)");
    }
    Ok(trimmed.to_string())
}

fn validate_release_tag(tag: &str) -> anyhow::Result<()> {
    if tag.contains('\n') || tag.contains('\r') || tag.contains("..") {
        anyhow::bail!("invalid release version '{tag}'");
    }
    if tag.len() < 2 || tag.len() > 128 || !tag.starts_with('v') {
        anyhow::bail!("invalid release version '{tag}' (expected vX.Y.Z)");
    }
    if !tag[1..]
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        anyhow::bail!("invalid release version '{tag}' (expected vX.Y.Z)");
    }
    Ok(())
}

fn normalize_requested_tag(raw: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        anyhow::bail!("--version must not be empty");
    }
    let tag = if trimmed.starts_with('v') {
        trimmed.to_string()
    } else if let Some(rest) = trimmed.strip_prefix('V') {
        format!("v{rest}")
    } else {
        format!("v{trimmed}")
    };
    validate_release_tag(&tag)?;
    if crate::version::parse_semver_tuple(&tag).is_none() {
        anyhow::bail!("invalid release version '{raw}' (expected vX.Y.Z)");
    }
    Ok(tag)
}

/// Validates a custom download base URL: requires `https://`, or `http://` strictly for loopback hosts.
pub fn validate_download_base_url(raw: &str) -> anyhow::Result<reqwest::Url> {
    if raw.is_empty() || raw.chars().any(char::is_whitespace) {
        anyhow::bail!(
            "SHARDC_DOWNLOAD_BASE_URL must be a non-empty URL without whitespace"
        );
    }
    let trimmed = raw.trim_end_matches('/');
    let url = reqwest::Url::parse(trimmed)
        .with_context(|| format!("invalid SHARDC_DOWNLOAD_BASE_URL: {raw}"))?;
    if url.cannot_be_a_base() || url.query().is_some() || url.fragment().is_some() {
        anyhow::bail!(
            "invalid SHARDC_DOWNLOAD_BASE_URL (must be a base URL without query or fragment): {raw}"
        );
    }
    if !url.username().is_empty() || url.password().is_some() {
        anyhow::bail!(
            "invalid SHARDC_DOWNLOAD_BASE_URL (userinfo is not allowed): {raw}"
        );
    }
    match url.scheme() {
        "https" => {
            if url.host_str().is_none() {
                anyhow::bail!("invalid HTTPS SHARDC_DOWNLOAD_BASE_URL (missing host): {raw}");
            }
            Ok(url)
        }
        "http" => {
            if matches!(
                url.host_str(),
                Some("127.0.0.1" | "localhost" | "[::1]")
            ) {
                Ok(url)
            } else {
                anyhow::bail!(
                    "plaintext HTTP SHARDC_DOWNLOAD_BASE_URL is only allowed for localhost (127.0.0.1, localhost, [::1]): {raw}"
                );
            }
        }
        scheme => {
            anyhow::bail!(
                "unsupported SHARDC_DOWNLOAD_BASE_URL scheme '{scheme}' (must be https:// or localhost http://)"
            );
        }
    }
}

/// Extracts and validates the 64-character SHA-256 hex digest for `filename` from `SHA256SUMS`.
pub fn parse_sha256sums_for_file(contents: &str, filename: &str) -> anyhow::Result<String> {
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let (Some(digest), Some(entry_name), None) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if entry_name == filename {
            if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
                anyhow::bail!(
                    "invalid SHA-256 digest for {filename} in SHA256SUMS"
                );
            }
            return Ok(digest.to_ascii_lowercase());
        }
    }
    anyhow::bail!("no valid SHA-256 entry found for {filename} in SHA256SUMS")
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn verify_archive_sha256(
    archive_bytes: &[u8],
    expected_sha256_hex: &str,
    archive_name: &str,
) -> anyhow::Result<()> {
    let expected = expected_sha256_hex.trim().to_ascii_lowercase();
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        anyhow::bail!("invalid expected SHA-256 digest for {archive_name}");
    }
    let actual_bytes = Sha256::digest(archive_bytes);
    let actual = encode_hex_lower(&actual_bytes);
    if actual != expected {
        anyhow::bail!(
            "SHA-256 verification failed for {archive_name}: expected {expected}, got {actual}"
        );
    }
    Ok(())
}

/// Verifies `tarball_gz` against `expected_sha256_hex` and extracts the `shardc` regular file entry.
pub fn verify_and_extract_tarball(
    tarball_gz: &[u8],
    expected_sha256_hex: &str,
    archive_name: &str,
) -> anyhow::Result<Vec<u8>> {
    verify_archive_sha256(tarball_gz, expected_sha256_hex, archive_name)?;

    let gz = GzDecoder::new(std::io::Cursor::new(tarball_gz));
    let bounded_gz = gz.take(MAX_TAR_DECOMPRESSED_BYTES + 1);
    let mut archive = tar::Archive::new(bounded_gz);
    let mut extracted: Option<Vec<u8>> = None;

    for entry_res in archive
        .entries()
        .with_context(|| format!("failed to read tar entries from {archive_name}"))?
    {
        let mut entry =
            entry_res.with_context(|| format!("corrupt tar entry in {archive_name}"))?;
        let entry_path = entry
            .path()
            .with_context(|| format!("invalid entry path in {archive_name}"))?;
        let path_str = entry_path
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("non-UTF-8 path in {archive_name}"))?;
        if path_str.contains('\0') || path_str.starts_with('/') {
            anyhow::bail!("unsafe path in {archive_name}: {path_str:?}");
        }

        let mut parts: Vec<&str> = Vec::new();
        for comp in Path::new(path_str).components() {
            match comp {
                Component::CurDir => {}
                Component::Normal(seg) => {
                    let seg_str = seg
                        .to_str()
                        .ok_or_else(|| anyhow::anyhow!("non-UTF-8 path in {archive_name}"))?;
                    if seg_str == ".." {
                        anyhow::bail!("path traversal in {archive_name}: {path_str:?}");
                    }
                    parts.push(seg_str);
                }
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    anyhow::bail!("unsafe path component in {archive_name}: {path_str:?}");
                }
            }
        }

        let entry_type = entry.header().entry_type();
        if entry_type.is_symlink() || entry_type.is_hard_link() {
            anyhow::bail!(
                "refusing link entry {path_str:?} in release archive {archive_name}"
            );
        }

        if parts.as_slice() == ["shardc"] {
            if !entry_type.is_file() {
                anyhow::bail!(
                    "archive entry 'shardc' in {archive_name} is not a regular file"
                );
            }
            if extracted.is_some() {
                anyhow::bail!("duplicate 'shardc' entry in {archive_name}");
            }
            let size = entry.header().size().unwrap_or(0);
            if size > MAX_BINARY_BYTES {
                anyhow::bail!(
                    "extracted 'shardc' binary ({size} bytes) exceeds maximum allowed size"
                );
            }
            let mut buf = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
            let mut limited = (&mut entry).take(MAX_BINARY_BYTES + 1);
            limited
                .read_to_end(&mut buf)
                .with_context(|| format!("failed to read 'shardc' from {archive_name}"))?;
            if buf.len() as u64 > MAX_BINARY_BYTES {
                anyhow::bail!(
                    "extracted 'shardc' binary exceeds maximum allowed size ({MAX_BINARY_BYTES} bytes)"
                );
            }
            if buf.is_empty() {
                anyhow::bail!("extracted 'shardc' binary in {archive_name} is empty");
            }
            extracted = Some(buf);
        }
    }

    extracted.ok_or_else(|| {
        anyhow::anyhow!("release archive {archive_name} did not contain a 'shardc' binary")
    })
}

/// Verifies `zip_bytes` against `expected_sha256_hex` and extracts the exact lowercase
/// `"shardc.exe"` regular file entry.
pub fn verify_and_extract_zip(
    zip_bytes: &[u8],
    expected_sha256_hex: &str,
    archive_name: &str,
) -> anyhow::Result<Vec<u8>> {
    verify_archive_sha256(zip_bytes, expected_sha256_hex, archive_name)?;

    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(zip_bytes))
        .with_context(|| format!("failed to read zip archive {archive_name}"))?;
    if archive.has_duplicate_names() {
        anyhow::bail!("duplicate entry in {archive_name}");
    }
    let mut extracted: Option<Vec<u8>> = None;

    for idx in 0..archive.len() {
        let mut entry = archive
            .by_index(idx)
            .with_context(|| format!("corrupt zip entry in {archive_name}"))?;
        let name = entry
            .name()
            .with_context(|| format!("invalid entry name in {archive_name}"))?
            .into_owned();

        let has_drive_prefix = name.len() >= 2
            && name.as_bytes()[0].is_ascii_alphabetic()
            && name.as_bytes()[1] == b':';
        if name.contains('\0')
            || name.contains('\\')
            || name.starts_with('/')
            || has_drive_prefix
            || name.split('/').any(|seg| seg == "..")
        {
            anyhow::bail!("unsafe path in {archive_name}: {name:?}");
        }
        if entry
            .unix_mode()
            .is_some_and(|m| (m & 0o170000) == 0o120000)
        {
            anyhow::bail!(
                "refusing symlink entry {name:?} in release archive {archive_name}"
            );
        }

        if name.eq_ignore_ascii_case("shardc.exe") {
            if name != "shardc.exe" {
                anyhow::bail!(
                    "archive entry {name:?} in {archive_name} must be exact lowercase 'shardc.exe'"
                );
            }
            if entry.is_dir() {
                anyhow::bail!(
                    "archive entry 'shardc.exe' in {archive_name} is not a regular file"
                );
            }
            if extracted.is_some() {
                anyhow::bail!("duplicate 'shardc.exe' entry in {archive_name}");
            }
            let size = entry.size();
            if size > MAX_BINARY_BYTES {
                anyhow::bail!(
                    "extracted 'shardc.exe' binary ({size} bytes) exceeds maximum allowed size"
                );
            }
            let mut buf = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
            let mut limited = (&mut entry).take(MAX_BINARY_BYTES + 1);
            limited
                .read_to_end(&mut buf)
                .with_context(|| format!("failed to read 'shardc.exe' from {archive_name}"))?;
            if buf.len() as u64 > MAX_BINARY_BYTES {
                anyhow::bail!(
                    "extracted 'shardc.exe' binary exceeds maximum allowed size ({MAX_BINARY_BYTES} bytes)"
                );
            }
            if buf.is_empty() {
                anyhow::bail!("extracted 'shardc.exe' binary in {archive_name} is empty");
            }
            extracted = Some(buf);
        }
    }

    extracted.ok_or_else(|| {
        anyhow::anyhow!("release archive {archive_name} did not contain a 'shardc.exe' binary")
    })
}

fn build_http_client(https_only: bool) -> anyhow::Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(REQUEST_TIMEOUT)
        .https_only(https_only)
        .user_agent(concat!("shardc/", env!("CARGO_PKG_VERSION")))
        .build()
        .context("failed to initialize HTTP client")
}

async fn resolve_latest_tag(
    client: &reqwest::Client,
    github_origin: &str,
    repo: &str,
) -> anyhow::Result<String> {
    let url = format!("{}/{repo}/releases/latest", github_origin.trim_end_matches('/'));
    let resp = client
        .get(&url)
        .send()
        .await
        .with_context(|| format!("failed to fetch latest release from {url}"))?;
    resp.error_for_status_ref()
        .with_context(|| format!("failed to resolve latest release from {url}"))?;

    let final_url = resp.url();
    let path = final_url.path().trim_end_matches('/');
    let tag = path
        .rsplit_once("/releases/tag/")
        .map(|(_, t)| t)
        .filter(|t| !t.is_empty() && !t.contains('/'))
        .ok_or_else(|| {
            anyhow::anyhow!(
                "could not resolve latest release tag from redirect URL: {final_url}"
            )
        })?;
    validate_release_tag(tag)?;
    if crate::version::parse_semver_tuple(tag).is_none() {
        anyhow::bail!("resolved release tag '{tag}' is not a valid semver version");
    }
    Ok(tag.to_string())
}

fn install_staged_binary(binary_bytes: &[u8], target_exe: &Path) -> anyhow::Result<()> {
    let target_dir = target_exe.parent().ok_or_else(|| {
        anyhow::anyhow!(
            "target executable {} has no parent directory",
            target_exe.display()
        )
    })?;

    let mut staged = match tempfile::Builder::new()
        .prefix(".shardc-update-")
        .suffix(if cfg!(windows) { ".exe" } else { "" })
        .tempfile_in(target_dir)
    {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            anyhow::bail!(
                "directory {} is not writable (cannot stage update for {}): {err}",
                target_dir.display(),
                target_exe.display()
            );
        }
        Err(err) => {
            return Err(anyhow::Error::new(err).context(format!(
                "failed to create staging file in {}",
                target_dir.display()
            )));
        }
    };

    staged
        .as_file_mut()
        .write_all(binary_bytes)
        .context("failed to write staged shardc binary")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        staged
            .as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o755))
            .context("failed to set executable permissions on staged binary")?;
    }
    staged
        .as_file_mut()
        .flush()
        .context("failed to flush staged binary")?;
    staged
        .as_file()
        .sync_all()
        .context("failed to sync staged binary to disk")?;

    // Close the open write descriptor before executing `--version` to avoid Linux ETXTBSY.
    let temp_path = staged.into_temp_path();
    let smoke = std::process::Command::new(&temp_path)
        .arg("--version")
        .output()
        .with_context(|| {
            format!(
                "failed to execute staged binary {} --version",
                temp_path.display()
            )
        })?;
    if !smoke.status.success() {
        let stderr = String::from_utf8_lossy(&smoke.stderr);
        anyhow::bail!(
            "staged binary failed --version smoke check (exit {}): {}",
            smoke.status,
            stderr.trim()
        );
    }

    #[cfg(unix)]
    {
        if let Err(err) = temp_path.persist(target_exe) {
            if err.error.kind() == std::io::ErrorKind::PermissionDenied {
                anyhow::bail!(
                    "directory {} is not writable (cannot replace {}): {}",
                    target_dir.display(),
                    target_exe.display(),
                    err.error
                );
            }
            return Err(anyhow::Error::new(err.error).context(format!(
                "failed to replace {} atomically",
                target_exe.display()
            )));
        }
    }
    #[cfg(not(unix))]
    {
        let kept_path = temp_path
            .keep()
            .map_err(|e| anyhow::Error::new(e.error).context("failed to keep staged binary"))?;
        if let Some(base_name) = target_exe.file_name().and_then(|n| n.to_str()) {
            crate::platform::cleanup_stale_old_files(target_dir, base_name);
        }
        if let Err(err) = crate::platform::replace_file_with_old_fallback(&kept_path, target_exe) {
            let _ = std::fs::remove_file(&kept_path);
            if err.kind() == std::io::ErrorKind::PermissionDenied {
                anyhow::bail!(
                    "directory {} is not writable (cannot replace {}): {err}",
                    target_dir.display(),
                    target_exe.display()
                );
            }
            return Err(anyhow::Error::new(err).context(format!(
                "failed to replace {} atomically",
                target_exe.display()
            )));
        }
    }
    Ok(())
}

fn refresh_windows_shims_after_update(
    cli_config_path: Option<&Path>,
    target_exe: &Path,
    json: bool,
) {
    #[cfg(unix)]
    {
        let _ = (cli_config_path, target_exe, json);
    }
    #[cfg(not(unix))]
    {
        if let Some(shim_dir) = Config::default_shim_dir() {
            let shim_cargo = shim_dir.join(crate::platform::exe_name("cargo"));
            if shim_cargo.exists()
                && crate::platform::is_likely_shardc_binary(&shim_cargo)
                && !crate::platform::files_match_by_identity_or_hash(&shim_cargo, target_exe)
                && let Err(err) = ensure_cargo_shim_symlink(&shim_dir, target_exe)
                && !json
            {
                eprintln!(
                    "warning: failed to refresh cargo shim at {}: {err:#}",
                    shim_cargo.display()
                );
            }
        }

        let bin_dir = Config::load(cli_config_path)
            .unwrap_or_default()
            .client_bin_dir();
        let rustdoc_shim = bin_dir.join(crate::platform::exe_name("shardc-rustdoc"));
        if rustdoc_shim.exists()
            && !crate::platform::files_match_by_identity_or_hash(&rustdoc_shim, target_exe)
            && let Err(err) = ensure_rustdoc_wrapper_symlink(&bin_dir, target_exe)
            && !json
        {
            eprintln!(
                "warning: failed to refresh rustdoc wrapper at {}: {err:#}",
                rustdoc_shim.display()
            );
        }

        let bin_exe = bin_dir.join(crate::platform::exe_name("shardc"));
        if bin_exe.exists()
            && crate::platform::canonicalize_clean(&bin_exe).ok()
                != crate::platform::canonicalize_clean(target_exe).ok()
            && let Err(err) = ensure_canonical_shardc_bin(&bin_dir, target_exe)
            && !json
        {
            eprintln!(
                "warning: failed to refresh canonical shardc binary at {}: {err:#}",
                bin_exe.display()
            );
        }

        let cc_wrap_dir = bin_dir.join(CC_WRAP_SUBDIR);
        for name in ["cl.exe", "clang-cl.exe"] {
            let shim_path = cc_wrap_dir.join(name);
            if shim_path.exists()
                && !crate::platform::files_match_by_identity_or_hash(&shim_path, target_exe)
                && let Err(err) = install_wrapper_symlink(&cc_wrap_dir, target_exe, name)
                && !json
            {
                eprintln!(
                    "warning: failed to refresh cc-wrap shim at {}: {err:#}",
                    shim_path.display()
                );
            }
        }
    }
}

async fn run_update_with_env(
    opts: &UpdateOptions,
    env: UpdateEnv<'_>,
) -> anyhow::Result<UpdateJsonOutput> {
    if !opts.check {
        ensure_not_package_managed(&env.target_exe)?;
    }

    let custom_base_url = match env.download_base_url.as_deref() {
        Some(raw) if !raw.trim().is_empty() => {
            if opts.version.is_none() {
                anyhow::bail!("--version is required when SHARDC_DOWNLOAD_BASE_URL is set");
            }
            Some(validate_download_base_url(raw)?)
        }
        _ => None,
    };

    let https_only = custom_base_url
        .as_ref()
        .map(|u| u.scheme() == "https")
        .unwrap_or_else(|| env.github_origin.starts_with("https://"));
    let client = build_http_client(https_only)?;

    let tag = match opts.version.as_deref() {
        Some(v) => normalize_requested_tag(v)?,
        None => resolve_latest_tag(&client, env.github_origin, &env.repo).await?,
    };

    let current = env.current_version;
    let target_stripped = tag.trim_start_matches('v').to_string();
    let update_available = crate::version::is_version_older_than(current, &target_stripped);

    if opts.check {
        let status = if update_available {
            "update_available"
        } else {
            "up_to_date"
        };
        return Ok(UpdateJsonOutput {
            current_version: current.to_string(),
            target_version: target_stripped,
            update_available,
            status,
            installed_path: None,
            daemon_stopped: false,
        });
    }

    if !opts.force {
        let already_satisfied = if opts.version.is_some() {
            current == target_stripped
        } else {
            !update_available
        };
        if already_satisfied {
            return Ok(UpdateJsonOutput {
                current_version: current.to_string(),
                target_version: target_stripped,
                update_available,
                status: "up_to_date",
                installed_path: None,
                daemon_stopped: false,
            });
        }
    }

    let base_url = match custom_base_url {
        Some(u) => u.as_str().trim_end_matches('/').to_string(),
        None => format!(
            "{}/{}/releases/download/{tag}",
            env.github_origin.trim_end_matches('/'),
            env.repo
        ),
    };

    let is_zip = env.target_triple.contains("-windows-");
    let archive_name = if is_zip {
        format!("shardc-{tag}-{}.zip", env.target_triple)
    } else {
        format!("shardc-{tag}-{}.tar.gz", env.target_triple)
    };
    let sums_url = format!("{base_url}/SHA256SUMS");
    let archive_url = format!("{base_url}/{archive_name}");

    let sums_resp = client
        .get(&sums_url)
        .send()
        .await
        .with_context(|| format!("failed to download {sums_url}"))?;
    sums_resp
        .error_for_status_ref()
        .with_context(|| format!("failed to download {sums_url}"))?;
    let sums_text = sums_resp
        .text()
        .await
        .with_context(|| format!("failed to read {sums_url}"))?;
    let expected_sha256 = parse_sha256sums_for_file(&sums_text, &archive_name)?;

    let archive_resp = client
        .get(&archive_url)
        .send()
        .await
        .with_context(|| format!("failed to download {archive_url}"))?;
    archive_resp
        .error_for_status_ref()
        .with_context(|| format!("failed to download {archive_url}"))?;
    let archive_bytes = archive_resp
        .bytes()
        .await
        .with_context(|| format!("failed to read {archive_url}"))?;

    let binary_bytes = if is_zip {
        verify_and_extract_zip(&archive_bytes, &expected_sha256, &archive_name)?
    } else {
        verify_and_extract_tarball(&archive_bytes, &expected_sha256, &archive_name)?
    };
    install_staged_binary(&binary_bytes, &env.target_exe)?;
    if env.refresh_shims {
        refresh_windows_shims_after_update(env.cli_config_path, &env.target_exe, opts.json);
    }

    let daemon_stopped = if env.stop_daemon {
        let socket_path = Config::load(env.cli_config_path)
            .ok()
            .and_then(|cfg| cfg.daemon_socket_path_readonly().ok())
            .map(|(p, _)| p);
        if let Some(socket_path) = socket_path {
            match stop_daemon_at_socket(&socket_path, false).await {
                Ok(StopDaemonOutcome::Stopped) => true,
                Ok(StopDaemonOutcome::NotRunning) => false,
                Ok(
                    StopDaemonOutcome::RefusedActiveWork { .. }
                    | StopDaemonOutcome::RefusedProtocolMismatch { .. },
                ) => {
                    if !opts.json {
                        eprintln!(
                            "Local daemon still running; run 'shardc daemon restart' after active builds finish."
                        );
                    }
                    false
                }
                Err(_) => false,
            }
        } else {
            false
        }
    } else {
        false
    };

    Ok(UpdateJsonOutput {
        current_version: current.to_string(),
        target_version: target_stripped,
        update_available,
        status: "updated",
        installed_path: Some(env.target_exe.display().to_string()),
        daemon_stopped,
    })
}

fn print_update_output(output: &UpdateJsonOutput, json: bool) -> anyhow::Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(output)?);
        return Ok(());
    }
    match output.status {
        "up_to_date" => {
            println!(
                "shardc v{} is already up to date (target: v{}).",
                output.current_version, output.target_version
            );
        }
        "update_available" => {
            println!(
                "shardc v{} is available (current: v{}). Run `shardc update` to install.",
                output.target_version, output.current_version
            );
        }
        "updated" => {
            let path = output.installed_path.as_deref().unwrap_or("shardc");
            println!(
                "Updated shardc v{} -> v{} at {path}",
                output.current_version, output.target_version
            );
            if output.daemon_stopped {
                println!(
                    "Stopped local shardc daemon; next build will start v{}.",
                    output.target_version
                );
            }
        }
        _ => {}
    }
    Ok(())
}

/// Runs `shardc update` to check for or install a new `shardc` CLI release.
pub async fn run_update(
    cli_config_path: Option<&Path>,
    opts: UpdateOptions,
) -> anyhow::Result<()> {
    let target_triple = resolve_target_triple()?;
    let raw_exe = std::env::current_exe()
        .context("failed to determine current shardc executable path")?;
    let target_exe = {
        let base = crate::platform::canonicalize_clean(&raw_exe).unwrap_or(raw_exe);
        #[cfg(windows)]
        {
            if !crate::client::cargo_cmd::is_shardc_binary_basename(&base) {
                if let Some(cand) = base
                    .parent()
                    .and_then(Path::parent)
                    .map(|r| r.join("bin").join("shardc.exe"))
                    && crate::platform::files_match_by_identity_or_hash(&cand, &base)
                {
                    crate::platform::canonicalize_clean(&cand).unwrap_or(cand)
                } else if !opts.check {
                    let bin_dir = Config::load(cli_config_path)
                        .unwrap_or_default()
                        .client_bin_dir();
                    crate::client::cargo_cmd::resolve_canonical_shardc_exe_from(&base, &bin_dir)
                        .unwrap_or(base)
                } else {
                    base
                }
            } else {
                base
            }
        }
        #[cfg(not(windows))]
        {
            base
        }
    };

    let raw_repo = std::env::var("SHARDC_REPO").ok();
    let repo = match raw_repo.as_deref() {
        Some(r) if !r.trim().is_empty() => validate_repo(r)?,
        _ => DEFAULT_GITHUB_REPO.to_string(),
    };
    let download_base_url = std::env::var("SHARDC_DOWNLOAD_BASE_URL").ok();

    let output = run_update_with_env(
        &opts,
        UpdateEnv {
            current_version: env!("CARGO_PKG_VERSION"),
            target_triple,
            repo,
            download_base_url,
            github_origin: DEFAULT_GITHUB_ORIGIN,
            target_exe,
            cli_config_path,
            stop_daemon: true,
            refresh_shims: true,
        },
    )
    .await?;

    print_update_output(&output, opts.json)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    #[cfg(unix)]
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    #[cfg(unix)]
    use tokio::net::TcpListener;

    fn build_tar_gz_bytes(entries: &[(&str, tar::EntryType, &[u8], Option<&str>)]) -> Vec<u8> {
        let encoder = GzEncoder::new(Vec::new(), Compression::default());
        let mut builder = tar::Builder::new(encoder);
        for (path, entry_type, body, link_target) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(*entry_type);
            header.set_mode(0o755);
            if let Some(target) = link_target {
                header.set_size(0);
                builder
                    .append_link(&mut header, path, target)
                    .expect("append link");
            } else {
                header.set_size(body.len() as u64);
                builder
                    .append_data(&mut header, path, *body)
                    .expect("append data");
            }
        }
        let encoder = builder.into_inner().expect("finish tar");
        encoder.finish().expect("finish gz")
    }

    #[test]
    fn parse_sha256sums_matches_exact_filename_and_rejects_bad_hex() {
        let valid_hex = "a".repeat(64);
        let upper_hex = "B".repeat(64);
        let sums = format!(
            "# comment\n{valid_hex}  shardc-v0.3.6-x86_64-unknown-linux-gnu.tar.gz\n{upper_hex}  shardc-v0.3.6-aarch64-apple-darwin.tar.gz\n"
        );
        assert_eq!(
            parse_sha256sums_for_file(&sums, "shardc-v0.3.6-x86_64-unknown-linux-gnu.tar.gz")
                .unwrap(),
            valid_hex
        );
        assert_eq!(
            parse_sha256sums_for_file(&sums, "shardc-v0.3.6-aarch64-apple-darwin.tar.gz")
                .unwrap(),
            "b".repeat(64)
        );
        // Must not match prefix/suffix filenames
        assert!(
            parse_sha256sums_for_file(&sums, "shardc-v0.3.6-x86_64-unknown-linux-gnu.tar")
                .is_err()
        );
        // Bad hex length or non-hex chars must fail
        let bad_len = format!(
            "{}  shardc-v0.3.6-x86_64-unknown-linux-gnu.tar.gz\n",
            "a".repeat(63)
        );
        assert!(
            parse_sha256sums_for_file(&bad_len, "shardc-v0.3.6-x86_64-unknown-linux-gnu.tar.gz")
                .is_err()
        );
        let non_hex = format!(
            "{}z  shardc-v0.3.6-x86_64-unknown-linux-gnu.tar.gz\n",
            "a".repeat(63)
        );
        assert!(
            parse_sha256sums_for_file(&non_hex, "shardc-v0.3.6-x86_64-unknown-linux-gnu.tar.gz")
                .is_err()
        );
    }

    #[test]
    fn validate_download_base_url_enforces_https_except_loopback() {
        assert!(validate_download_base_url("https://github.com/cetra-ai/shardc/releases/download/v0.3.6").is_ok());
        assert!(validate_download_base_url("http://127.0.0.1:8080/releases").is_ok());
        assert!(validate_download_base_url("http://localhost:9000").is_ok());
        assert!(validate_download_base_url("http://[::1]:8080/").is_ok());

        // Plaintext HTTP to non-loopback hosts must be rejected
        assert!(validate_download_base_url("http://example.com/releases").is_err());
        assert!(validate_download_base_url("http://192.168.1.10:8080").is_err());
        assert!(validate_download_base_url("http://0.0.0.0:8080").is_err());
        assert!(validate_download_base_url("http://user@localhost:8080").is_err());
        assert!(validate_download_base_url("ftp://example.com/releases").is_err());
        assert!(validate_download_base_url("https://example.com/releases?x=1").is_err());
        assert!(validate_download_base_url("https://example.com/releases with space").is_err());
    }

    #[test]
    fn detect_external_package_manager_identifies_nix_and_homebrew() {
        assert_eq!(
            detect_external_package_manager(Path::new(
                "/nix/store/12345abcde-shardc-0.3.6/bin/shardc"
            )),
            Some("Nix")
        );
        assert_eq!(
            detect_external_package_manager(Path::new(
                "/opt/homebrew/Cellar/shardc/0.3.6/bin/shardc"
            )),
            Some("Homebrew")
        );
        assert_eq!(
            detect_external_package_manager(Path::new("/opt/homebrew/bin/shardc")),
            Some("Homebrew")
        );
        assert_eq!(
            detect_external_package_manager(Path::new(
                "/usr/local/Cellar/shardc/0.3.6/bin/shardc"
            )),
            Some("Homebrew")
        );
        assert_eq!(
            detect_external_package_manager(Path::new("/home/user/.local/bin/shardc")),
            None
        );
    }

    #[test]
    fn verify_and_extract_tarball_valid_and_tampered_checksum() {
        let payload = b"#!/bin/sh\necho shardc 0.3.7\n";
        let archive_name = "shardc-v0.3.7-x86_64-unknown-linux-gnu.tar.gz";

        for entry_name in ["shardc", "./shardc"] {
            let tgz = build_tar_gz_bytes(&[(entry_name, tar::EntryType::Regular, payload, None)]);
            let digest = encode_hex_lower(&Sha256::digest(&tgz));
            let extracted = verify_and_extract_tarball(&tgz, &digest, archive_name)
                .expect("valid archive should extract");
            assert_eq!(extracted, payload);

            // Tampered digest must fail
            let bad_digest = if digest.starts_with('a') {
                format!("b{}", &digest[1..])
            } else {
                format!("a{}", &digest[1..])
            };
            assert!(verify_and_extract_tarball(&tgz, &bad_digest, archive_name).is_err());
        }

        // Symlink entry must fail
        let symlink_tgz = build_tar_gz_bytes(&[(
            "shardc",
            tar::EntryType::Symlink,
            b"",
            Some("/bin/sh"),
        )]);
        let symlink_digest = encode_hex_lower(&Sha256::digest(&symlink_tgz));
        assert!(verify_and_extract_tarball(&symlink_tgz, &symlink_digest, archive_name).is_err());

        // Path traversal entry must fail (even via raw header bytes)
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_mode(0o755);
            header.set_size(payload.len() as u64);
            // Write "../shardc" directly into header name field to bypass Builder's path check
            let name_bytes = b"../shardc";
            let raw = header.as_mut_bytes();
            raw[..name_bytes.len()].copy_from_slice(name_bytes);
            raw[name_bytes.len()] = 0;
            header.set_cksum();
            let mut builder = tar::Builder::new(&mut encoder);
            builder.append(&header, &payload[..]).expect("append raw");
            builder.finish().expect("finish builder");
        }
        let traversal_tgz = encoder.finish().expect("finish gz");
        let traversal_digest = encode_hex_lower(&Sha256::digest(&traversal_tgz));
        assert!(
            verify_and_extract_tarball(&traversal_tgz, &traversal_digest, archive_name).is_err()
        );
    }

    #[cfg(unix)]
    async fn spawn_release_http_server(
        archive_name: String,
        archive_bytes: Vec<u8>,
        sums_body: String,
    ) -> (String, String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let origin = format!("http://127.0.0.1:{}", addr.port());
        let base_url = format!("{origin}/releases");
        let expected_archive_path = format!("/releases/{archive_name}");

        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let archive_bytes = archive_bytes.clone();
                let sums_body = sums_body.clone();
                let expected_archive_path = expected_archive_path.clone();
                tokio::spawn(async move {
                    let mut req_buf = [0u8; 4096];
                    let Ok(n) = stream.read(&mut req_buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&req_buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("");

                    if path == "/cetra-ai/shardc/releases/latest" {
                        let resp = "HTTP/1.1 302 Found\r\nLocation: /cetra-ai/shardc/releases/tag/v9.9.9\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = stream.write_all(resp.as_bytes()).await;
                    } else if path == "/cetra-ai/shardc/releases/tag/v9.9.9" {
                        let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                        let _ = stream.write_all(resp.as_bytes()).await;
                    } else if path == "/releases/SHA256SUMS" {
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            sums_body.len(),
                            sums_body
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    } else if path == expected_archive_path {
                        let header = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            archive_bytes.len()
                        );
                        let _ = stream.write_all(header.as_bytes()).await;
                        let _ = stream.write_all(&archive_bytes).await;
                    } else {
                        let _ = stream
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                });
            }
        });

        (origin, base_url, handle)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn update_against_local_http_server_replaces_binary_atomically() {
        let target_triple = resolve_target_triple().expect("supported test host");
        let archive_name = format!("shardc-v9.9.9-{target_triple}.tar.gz");
        let new_script = b"#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'shardc 9.9.9'; fi\n";
        let tgz = build_tar_gz_bytes(&[("./shardc", tar::EntryType::Regular, new_script, None)]);
        let digest = encode_hex_lower(&Sha256::digest(&tgz));
        let sums = format!("{digest}  {archive_name}\n");

        let (origin, base_url, server) =
            spawn_release_http_server(archive_name, tgz, sums).await;

        let temp_dir = tempfile::tempdir().expect("tempdir");
        let target_exe = temp_dir.path().join("shardc");
        std::fs::write(&target_exe, b"#!/bin/sh\necho 'shardc 0.3.6'\n").expect("write old");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&target_exe, std::fs::Permissions::from_mode(0o755))
                .expect("chmod old");
        }

        // 0. SHARDC_DOWNLOAD_BASE_URL without --version must be rejected
        assert!(
            run_update_with_env(
                &UpdateOptions {
                    version: None,
                    check: false,
                    force: false,
                    json: false,
                },
                UpdateEnv {
                    current_version: "0.3.6",
                    target_triple,
                    repo: DEFAULT_GITHUB_REPO.to_string(),
                    download_base_url: Some(base_url.clone()),
                    github_origin: &origin,
                    target_exe: target_exe.clone(),
                    cli_config_path: None,
                    stop_daemon: false,
                    refresh_shims: false,
                },
            )
            .await
            .is_err()
        );

        // 1. --check --json reports update_available without modifying disk binary
        let check_out = run_update_with_env(
            &UpdateOptions {
                version: Some("9.9.9".to_string()),
                check: true,
                force: false,
                json: true,
            },
            UpdateEnv {
                current_version: "0.3.6",
                target_triple,
                repo: DEFAULT_GITHUB_REPO.to_string(),
                download_base_url: Some(base_url.clone()),
                github_origin: &origin,
                target_exe: target_exe.clone(),
                cli_config_path: None,
                stop_daemon: false,
                refresh_shims: false,
            },
        )
        .await
        .expect("check update");
        assert_eq!(check_out.status, "update_available");
        assert!(check_out.update_available);
        assert_eq!(check_out.target_version, "9.9.9");
        assert_eq!(check_out.installed_path, None);
        let json_str = serde_json::to_string(&check_out).expect("serialize check json");
        assert!(json_str.contains("\"status\":\"update_available\""));
        assert!(
            std::fs::read_to_string(&target_exe)
                .unwrap()
                .contains("0.3.6")
        );

        // 2. Full update verifies SHA-256, runs --version via into_temp_path() (no ETXTBSY),
        //    and atomically replaces target_exe.
        let update_out = run_update_with_env(
            &UpdateOptions {
                version: Some("v9.9.9".to_string()),
                check: false,
                force: false,
                json: true,
            },
            UpdateEnv {
                current_version: "0.3.6",
                target_triple,
                repo: DEFAULT_GITHUB_REPO.to_string(),
                download_base_url: Some(base_url.clone()),
                github_origin: &origin,
                target_exe: target_exe.clone(),
                cli_config_path: None,
                stop_daemon: false,
                refresh_shims: false,
            },
        )
        .await
        .expect("perform update");
        assert_eq!(update_out.status, "updated");
        assert!(update_out.update_available);
        assert_eq!(
            update_out.installed_path.as_deref(),
            Some(target_exe.to_string_lossy().as_ref())
        );

        let version_output = std::process::Command::new(&target_exe)
            .arg("--version")
            .output()
            .expect("run updated binary");
        assert!(version_output.status.success());
        assert_eq!(
            String::from_utf8_lossy(&version_output.stdout).trim(),
            "shardc 9.9.9"
        );

        // 3. Running plain `shardc update` (version: None) when current > latest refuses accidental downgrade
        let no_downgrade_out = run_update_with_env(
            &UpdateOptions {
                version: None,
                check: false,
                force: false,
                json: true,
            },
            UpdateEnv {
                current_version: "10.0.0",
                target_triple,
                repo: DEFAULT_GITHUB_REPO.to_string(),
                download_base_url: None,
                github_origin: &origin,
                target_exe: target_exe.clone(),
                cli_config_path: None,
                stop_daemon: false,
                refresh_shims: false,
            },
        )
        .await
        .expect("no accidental downgrade");
        assert_eq!(no_downgrade_out.status, "up_to_date");
        assert!(!no_downgrade_out.update_available);
        assert_eq!(no_downgrade_out.target_version, "9.9.9");

        // 4. Explicit --version matching current_version returns up_to_date without --force
        let up_to_date_out = run_update_with_env(
            &UpdateOptions {
                version: Some("v9.9.9".to_string()),
                check: false,
                force: false,
                json: false,
            },
            UpdateEnv {
                current_version: "9.9.9",
                target_triple,
                repo: DEFAULT_GITHUB_REPO.to_string(),
                download_base_url: Some(base_url),
                github_origin: &origin,
                target_exe,
                cli_config_path: None,
                stop_daemon: false,
                refresh_shims: false,
            },
        )
        .await
        .expect("up to date");
        assert_eq!(up_to_date_out.status, "up_to_date");

        server.abort();
    }

    fn build_zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let cursor = std::io::Cursor::new(Vec::new());
        let mut writer = zip::ZipWriter::new(cursor);
        let opts = zip::write::SimpleFileOptions::default();
        for (name, body) in entries {
            writer.start_file(*name, opts).expect("start zip entry");
            writer.write_all(body).expect("write zip entry");
        }
        writer.finish().expect("finish zip").into_inner()
    }

    #[test]
    fn resolve_target_triple_supports_windows_x86_64() {
        assert_eq!(
            resolve_target_triple_for("windows", "x86_64").unwrap(),
            "x86_64-pc-windows-msvc"
        );
        assert_eq!(
            resolve_target_triple_for("linux", "x86_64").unwrap(),
            "x86_64-unknown-linux-gnu"
        );
        assert_eq!(
            resolve_target_triple_for("linux", "aarch64").unwrap(),
            "aarch64-unknown-linux-gnu"
        );
        assert_eq!(
            resolve_target_triple_for("macos", "aarch64").unwrap(),
            "aarch64-apple-darwin"
        );
        assert!(resolve_target_triple_for("windows", "aarch64").is_err());
    }

    #[test]
    fn verify_and_extract_zip_happy_path_and_rejects_tampered_traversal_backslash_duplicate_and_missing() {
        let payload = b"MZ-fake-shardc-exe-0.3.7";
        let archive_name = "shardc-v0.3.7-x86_64-pc-windows-msvc.zip";

        // Valid zip with exact lowercase "shardc.exe" (plus unrelated file) extracts payload
        let valid_zip = build_zip_bytes(&[("README.txt", b"hello"), ("shardc.exe", payload)]);
        let digest = encode_hex_lower(&Sha256::digest(&valid_zip));
        let extracted = verify_and_extract_zip(&valid_zip, &digest, archive_name)
            .expect("valid zip should extract");
        assert_eq!(extracted, payload);

        // Tampered SHA-256 must fail
        let bad_digest = if digest.starts_with('a') {
            format!("b{}", &digest[1..])
        } else {
            format!("a{}", &digest[1..])
        };
        assert!(verify_and_extract_zip(&valid_zip, &bad_digest, archive_name).is_err());

        // Unsafe paths and wrong-case / dot-prefixed / missing / duplicate entries must fail
        for bad_entries in [
            vec![("../shardc.exe", payload.as_slice())],
            vec![("foo/../shardc.exe", payload.as_slice())],
            vec![("foo\\shardc.exe", payload.as_slice())],
            vec![(".\\shardc.exe", payload.as_slice())],
            vec![("/shardc.exe", payload.as_slice())],
            vec![("C:shardc.exe", payload.as_slice())],
            vec![("C:/shardc.exe", payload.as_slice())],
            vec![("shardc\0.exe", payload.as_slice())],
            vec![("./shardc.exe", payload.as_slice())],
            vec![("SHARDC.EXE", payload.as_slice())],
            vec![("shardc.exe", payload.as_slice()), ("SHARDC.EXE", payload.as_slice())],
            vec![("shardc.exe", b"".as_slice())],
            vec![("other.exe", payload.as_slice())],
        ] {
            let bad_zip = build_zip_bytes(&bad_entries);
            let bad_zip_digest = encode_hex_lower(&Sha256::digest(&bad_zip));
            assert!(
                verify_and_extract_zip(&bad_zip, &bad_zip_digest, archive_name).is_err(),
                "expected failure for zip entries: {:?}",
                bad_entries.iter().map(|(n, _)| *n).collect::<Vec<_>>()
            );
        }

        // Exact duplicate "shardc.exe" entries (crafted by patching central/local header names) must fail
        let mut dup_zip = build_zip_bytes(&[("shardc.exe", payload), ("shardc2exe", payload)]);
        let needle = b"shardc2exe";
        for idx in 0..=dup_zip.len().saturating_sub(needle.len()) {
            if &dup_zip[idx..idx + needle.len()] == needle {
                dup_zip[idx..idx + needle.len()].copy_from_slice(b"shardc.exe");
            }
        }
        let dup_digest = encode_hex_lower(&Sha256::digest(&dup_zip));
        let dup_err = verify_and_extract_zip(&dup_zip, &dup_digest, archive_name).unwrap_err();
        assert!(dup_err.to_string().contains("duplicate"));

        // Unix symlink entry must be rejected
        let mut sym_writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        sym_writer
            .add_symlink("shardc.exe", "other", zip::write::SimpleFileOptions::default())
            .expect("add symlink");
        let sym_zip = sym_writer.finish().expect("finish sym zip").into_inner();
        let sym_digest = encode_hex_lower(&Sha256::digest(&sym_zip));
        assert!(verify_and_extract_zip(&sym_zip, &sym_digest, archive_name).is_err());

        // Directory entry named shardc.exe must be rejected
        let mut dir_writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        dir_writer
            .add_directory("shardc.exe", zip::write::SimpleFileOptions::default())
            .expect("add dir");
        let dir_zip = dir_writer.finish().expect("finish dir zip").into_inner();
        let dir_digest = encode_hex_lower(&Sha256::digest(&dir_zip));
        assert!(verify_and_extract_zip(&dir_zip, &dir_digest, archive_name).is_err());
    }
}
