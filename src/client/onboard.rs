use std::collections::{HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::{IsTerminal, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::Context;

use crate::client::daemon::DaemonClient;
use crate::config::{ClientConfig, Config};
use crate::coordinator::admin_cli::connect_coordinator_channel;
use crate::coordinator::auth::AuthRole;
use crate::proto::cas_service_client::CasServiceClient;
use crate::proto::execution_service_client::ExecutionServiceClient;
use crate::proto::identity_service_client::IdentityServiceClient;
use crate::proto::{
    ClusterStatus, EMPTY_BLAKE3_HEX, FindMissingBlobsRequest, GetClusterStatusRequest,
    MAX_GRPC_MESSAGE_BYTES, TokenRole, ToolchainInfo, WhoAmIRequest,
};
use crate::transport::{AuthTokenSecret, is_https_url, load_auth_token_file};
use crate::worker::toolchain::{
    DiscoveredToolchain, detect_glibc_version, probe_native_linker_available, probe_rustc_binary,
    probe_rustc_binary_in_dir,
};

static ATOMIC_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

pub(crate) fn format_trial_status_line(
    active_compile_ms: u64,
    max_active_compile_ms: u64,
    expires_at_unix_secs: u64,
    limit_reached: bool,
    now_unix_secs: u64,
) -> Option<String> {
    if !limit_reached && max_active_compile_ms == 0 && expires_at_unix_secs == 0 {
        return None;
    }
    if limit_reached {
        return Some(
            "TRIAL LIMIT REACHED — upgrade at https://shardc.dev/dashboard".to_string(),
        );
    }
    let mut parts = Vec::with_capacity(2);
    if max_active_compile_ms > 0 {
        parts.push(format!(
            "{:.1} / {:.1} min used",
            active_compile_ms as f64 / 60_000.0,
            max_active_compile_ms as f64 / 60_000.0
        ));
    }
    if expires_at_unix_secs > 0 {
        if expires_at_unix_secs <= now_unix_secs {
            parts.push("expired".to_string());
        } else {
            let days = (expires_at_unix_secs - now_unix_secs).div_ceil(86_400);
            parts.push(format!("{days}d left"));
        }
    }
    Some(parts.join(" · "))
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct LoginResultJson {
    pub coordinator_url: String,
    pub role: String,
    pub token_id: Option<String>,
    pub tenant_id: Option<String>,
    pub allowed_pools: Vec<String>,
    pub multi_tenant: bool,
    pub suspended: bool,
    pub rtt_ms: u64,
    pub config_path: PathBuf,
    pub token_file: PathBuf,
    pub daemons_stopped: usize,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct InitResultJson {
    pub workspace_root: PathBuf,
    pub member_crates: Vec<String>,
    pub rustc_release: Option<String>,
    pub host_triple: Option<String>,
    pub glibc_version: Option<String>,
    pub auto_env_discovery: bool,
    pub cargo_config_path: Option<PathBuf>,
    pub cargo_config_written: bool,
    pub recommended_command: String,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
    Skip,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct DoctorCheck {
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct DoctorResultJson {
    pub ok: bool,
    pub checks: Vec<DoctorCheck>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TomlPatchValue {
    String(String),
    Bool(bool),
    Remove,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MultiStringState {
    None,
    BasicMulti,
    LiteralMulti,
}

struct LineScan {
    first_comment_idx: Option<usize>,
    first_eq_idx: Option<usize>,
}

fn scan_toml_line(
    line: &str,
    state: &mut MultiStringState,
    bracket_depth: &mut usize,
    brace_depth: &mut usize,
) -> LineScan {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut first_comment_idx = None;
    let mut first_eq_idx = None;

    while i < bytes.len() {
        match *state {
            MultiStringState::BasicMulti => {
                if bytes[i] == b'\\' {
                    i += 1;
                    if i < bytes.len() {
                        let ch_len = line[i..].chars().next().map_or(1, char::len_utf8);
                        i += ch_len;
                    }
                } else if bytes[i..].starts_with(b"\"\"\"") {
                    let mut q = 0;
                    while i + q < bytes.len() && bytes[i + q] == b'"' {
                        q += 1;
                    }
                    i += q.min(5);
                    *state = MultiStringState::None;
                } else {
                    let ch_len = line[i..].chars().next().map_or(1, char::len_utf8);
                    i += ch_len;
                }
            }
            MultiStringState::LiteralMulti => {
                if bytes[i..].starts_with(b"'''") {
                    let mut q = 0;
                    while i + q < bytes.len() && bytes[i + q] == b'\'' {
                        q += 1;
                    }
                    i += q.min(5);
                    *state = MultiStringState::None;
                } else {
                    let ch_len = line[i..].chars().next().map_or(1, char::len_utf8);
                    i += ch_len;
                }
            }
            MultiStringState::None => match bytes[i] {
                b'#' => {
                    first_comment_idx = Some(i);
                    break;
                }
                b'"' => {
                    if bytes[i..].starts_with(b"\"\"\"") {
                        *state = MultiStringState::BasicMulti;
                        i += 3;
                    } else {
                        i += 1;
                        while i < bytes.len() {
                            if bytes[i] == b'\\' {
                                i += 1;
                                if i < bytes.len() {
                                    let ch_len = line[i..].chars().next().map_or(1, char::len_utf8);
                                    i += ch_len;
                                }
                            } else if bytes[i] == b'"' {
                                i += 1;
                                break;
                            } else {
                                let ch_len = line[i..].chars().next().map_or(1, char::len_utf8);
                                i += ch_len;
                            }
                        }
                    }
                }
                b'\'' => {
                    if bytes[i..].starts_with(b"'''") {
                        *state = MultiStringState::LiteralMulti;
                        i += 3;
                    } else {
                        i += 1;
                        while i < bytes.len() {
                            if bytes[i] == b'\'' {
                                i += 1;
                                break;
                            } else {
                                let ch_len = line[i..].chars().next().map_or(1, char::len_utf8);
                                i += ch_len;
                            }
                        }
                    }
                }
                b'[' => {
                    *bracket_depth += 1;
                    i += 1;
                }
                b']' => {
                    *bracket_depth = bracket_depth.saturating_sub(1);
                    i += 1;
                }
                b'{' => {
                    *brace_depth += 1;
                    i += 1;
                }
                b'}' => {
                    *brace_depth = brace_depth.saturating_sub(1);
                    i += 1;
                }
                b'=' => {
                    if first_eq_idx.is_none() && *bracket_depth == 0 && *brace_depth == 0 {
                        first_eq_idx = Some(i);
                    }
                    i += 1;
                }
                _ => {
                    let ch_len = line[i..].chars().next().map_or(1, char::len_utf8);
                    i += ch_len;
                }
            },
        }
    }

    LineScan {
        first_comment_idx,
        first_eq_idx,
    }
}

fn parse_toml_key_path(raw: &str) -> Option<Vec<String>> {
    let bytes = raw.as_bytes();
    let mut i = 0;
    let mut segments = Vec::new();

    loop {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            return None;
        }
        let seg = if bytes[i] == b'"' {
            let start = i;
            i += 1;
            let mut closed = false;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 1;
                    if i < bytes.len() {
                        let ch_len = raw[i..].chars().next().map_or(1, char::len_utf8);
                        i += ch_len;
                    }
                } else if bytes[i] == b'"' {
                    i += 1;
                    closed = true;
                    break;
                } else {
                    let ch_len = raw[i..].chars().next().map_or(1, char::len_utf8);
                    i += ch_len;
                }
            }
            if !closed {
                return None;
            }
            let doc = format!("k = {}", &raw[start..i]);
            let parsed: toml::Value = toml::from_str(&doc).ok()?;
            parsed.get("k")?.as_str()?.to_string()
        } else if bytes[i] == b'\'' {
            i += 1;
            let start = i;
            while i < bytes.len() && bytes[i] != b'\'' {
                let ch_len = raw[i..].chars().next().map_or(1, char::len_utf8);
                i += ch_len;
            }
            if i >= bytes.len() {
                return None;
            }
            let s = raw[start..i].to_string();
            i += 1;
            s
        } else {
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'-')
            {
                i += 1;
            }
            if i == start {
                return None;
            }
            raw[start..i].to_string()
        };
        segments.push(seg);

        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            return Some(segments);
        }
        if bytes[i] == b'.' {
            i += 1;
        } else {
            return None;
        }
    }
}

fn format_toml_key(key: &str) -> String {
    if !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        key.to_string()
    } else {
        toml::Value::String(key.to_string()).to_string()
    }
}

fn format_toml_assignment(key: &str, val: &TomlPatchValue) -> Option<String> {
    let k = format_toml_key(key);
    match val {
        TomlPatchValue::String(s) => Some(format!("{k} = {}", toml::Value::String(s.clone()))),
        TomlPatchValue::Bool(b) => Some(format!("{k} = {b}")),
        TomlPatchValue::Remove => None,
    }
}

/// Comment-preservingly updates, removes, or inserts keys under `[section]` in a TOML document.
pub fn patch_toml_section_keys(
    existing: &str,
    section: &str,
    updates: &[(&str, TomlPatchValue)],
) -> anyhow::Result<String> {
    if !existing.trim().is_empty() {
        toml::from_str::<toml::Value>(existing)
            .context("existing TOML configuration is invalid")?;
    }

    // Deduplicate updates preserving order (last entry wins if repeated).
    let mut ordered_updates: Vec<(&str, &TomlPatchValue)> = Vec::new();
    for (k, v) in updates {
        if let Some(existing_entry) = ordered_updates.iter_mut().find(|(ek, _)| *ek == *k) {
            existing_entry.1 = v;
        } else {
            ordered_updates.push((*k, v));
        }
    }
    let update_map: HashMap<&str, &TomlPatchValue> = ordered_updates.iter().copied().collect();

    let lines: Vec<&str> = existing.lines().collect();
    let mut out_lines: Vec<String> = Vec::with_capacity(lines.len() + ordered_updates.len() + 2);
    let mut handled_keys: HashSet<String> = HashSet::new();

    let mut state = MultiStringState::None;
    let mut bracket_depth = 0usize;
    let mut brace_depth = 0usize;

    let mut in_root = true;
    let mut in_target_section = false;
    let mut section_found = false;
    let mut section_header_out_idx: Option<usize> = None;
    let mut section_insert_out_idx: Option<usize> = None;

    let mut idx = 0usize;
    while idx < lines.len() {
        let line = lines[idx];
        let at_top_level =
            state == MultiStringState::None && bracket_depth == 0 && brace_depth == 0;
        let scan = scan_toml_line(line, &mut state, &mut bracket_depth, &mut brace_depth);

        if at_top_level {
            let code_end = scan.first_comment_idx.unwrap_or(line.len());
            let code = line[..code_end].trim();

            if let Some(eq_idx) = scan.first_eq_idx {
                let lhs = line[..eq_idx].trim();
                let rhs = line[eq_idx + 1..code_end].trim();
                if let Some(segments) = parse_toml_key_path(lhs) {
                    if in_root
                        && segments[0] == section
                        && (segments.len() > 1 || rhs.starts_with('{'))
                    {
                        anyhow::bail!(
                            "config uses inline table or dotted key for [{section}] at line {}; convert it to a standard [{section}] table header before patching",
                            idx + 1
                        );
                    }

                    if in_target_section
                        && segments.len() == 1
                        && let Some(new_val) = update_map.get(segments[0].as_str())
                    {
                        let matched_key = segments[0].clone();
                        handled_keys.insert(matched_key.clone());

                        let span_start = idx;
                        while (state != MultiStringState::None
                            || bracket_depth > 0
                            || brace_depth > 0)
                            && idx + 1 < lines.len()
                        {
                            idx += 1;
                            scan_toml_line(
                                lines[idx],
                                &mut state,
                                &mut bracket_depth,
                                &mut brace_depth,
                            );
                        }
                        let span_end = idx;

                        if let Some(mut rendered) = format_toml_assignment(&matched_key, new_val) {
                            if span_start == span_end
                                && let Some(c_idx) = scan.first_comment_idx
                            {
                                rendered.push(' ');
                                rendered.push_str(&lines[span_start][c_idx..]);
                            }
                            out_lines.push(rendered);
                        }
                        idx += 1;
                        continue;
                    }
                }
            } else if code.starts_with('[') && code.ends_with(']') {
                in_root = false;
                let is_target_header = if code.starts_with("[[") && code.ends_with("]]") {
                    false
                } else {
                    let inner = code[1..code.len() - 1].trim();
                    parse_toml_key_path(inner)
                        .is_some_and(|segs| segs.len() == 1 && segs[0] == section)
                };

                if is_target_header {
                    in_target_section = true;
                    section_found = true;
                    section_header_out_idx = Some(out_lines.len());
                } else {
                    if in_target_section {
                        section_insert_out_idx = Some(out_lines.len());
                    }
                    in_target_section = false;
                }
            }
        }

        out_lines.push(line.to_string());
        idx += 1;
    }

    if in_target_section && section_insert_out_idx.is_none() {
        section_insert_out_idx = Some(out_lines.len());
    }

    let missing_lines: Vec<String> = ordered_updates
        .iter()
        .filter(|(k, _)| !handled_keys.contains(*k))
        .filter_map(|(k, v)| format_toml_assignment(k, v))
        .collect();

    if section_found {
        if !missing_lines.is_empty() {
            let header_idx = section_header_out_idx.unwrap_or(0);
            let mut insert_idx = section_insert_out_idx.unwrap_or(out_lines.len());
            while insert_idx > header_idx + 1 && out_lines[insert_idx - 1].trim().is_empty() {
                insert_idx -= 1;
            }
            out_lines.splice(insert_idx..insert_idx, missing_lines);
        }
    } else if missing_lines.is_empty() {
        return Ok(existing.to_string());
    } else {
        if !out_lines.is_empty() && !out_lines.last().unwrap().trim().is_empty() {
            out_lines.push(String::new());
        }
        out_lines.push(format!("[{}]", format_toml_key(section)));
        out_lines.extend(missing_lines);
    }

    let mut result = out_lines.join("\n");
    if !out_lines.is_empty() {
        result.push('\n');
    }

    toml::from_str::<toml::Value>(&result).context("patched TOML failed syntax validation")?;
    Ok(result)
}

/// Atomically writes `contents` to `path` via a temp file in the destination directory,
/// syncing and applying `mode` (e.g. `0o600`) before renaming.
pub fn atomic_write_file(
    path: &Path,
    contents: &[u8],
    mode: Option<u32>,
) -> anyhow::Result<()> {
    let parent_dir = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(parent) = parent_dir
        && !parent.exists()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create directory {}", parent.display()))?;
        #[cfg(unix)]
        if mode == Some(0o600) {
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
                .with_context(|| {
                    format!(
                        "failed to set 0700 permissions on directory {}",
                        parent.display()
                    )
                })?;
        }
    }

    let tmp_dir = parent_dir.unwrap_or_else(|| Path::new("."));
    let seq = ATOMIC_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = tmp_dir.join(format!(".shardc-tmp-{}-{seq}", std::process::id()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    if let Some(m) = mode {
        opts.mode(m);
    }

    let mut file = opts.open(&tmp_path).with_context(|| {
        format!(
            "failed to create temporary file {} for atomic write",
            tmp_path.display()
        )
    })?;

    let write_res = (|| -> anyhow::Result<()> {
        file.write_all(contents)?;
        file.sync_all()?;
        #[cfg(unix)]
        if let Some(m) = mode {
            file.set_permissions(std::fs::Permissions::from_mode(m))?;
        }
        Ok(())
    })();

    drop(file);
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err).with_context(|| {
            format!(
                "failed writing temporary file {} for {}",
                tmp_path.display(),
                path.display()
            )
        });
    }

    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err).with_context(|| {
            format!(
                "failed to atomically rename {} to {}",
                tmp_path.display(),
                path.display()
            )
        });
    }

    Ok(())
}

#[cfg(unix)]
struct TermiosEchoGuard {
    fd: libc::c_int,
    orig: libc::termios,
}

#[cfg(unix)]
impl Drop for TermiosEchoGuard {
    fn drop(&mut self) {
        unsafe {
            libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig);
        }
    }
}

const CLOUD_TOKENS_URL: &str = "https://shardc.dev/dashboard#tokens";
const CLOUD_BILLING_URL: &str = "https://shardc.dev/dashboard#billing";

struct CliStyle {
    reset: &'static str,
    bold: &'static str,
    dim: &'static str,
    orange: &'static str,
    green: &'static str,
    cyan: &'static str,
    yellow: &'static str,
}

impl CliStyle {
    fn for_tty(is_tty: bool) -> Self {
        let color = is_tty
            && std::env::var_os("NO_COLOR").is_none()
            && std::env::var("TERM").ok().as_deref() != Some("dumb");
        if color {
            Self {
                reset: "\x1b[0m",
                bold: "\x1b[1m",
                dim: "\x1b[2m",
                orange: "\x1b[38;5;208m",
                green: "\x1b[32m",
                cyan: "\x1b[36m",
                yellow: "\x1b[33m",
            }
        } else {
            Self {
                reset: "",
                bold: "",
                dim: "",
                orange: "",
                green: "",
                cyan: "",
                yellow: "",
            }
        }
    }
}

fn is_cloud_coordinator_url(url: &str) -> bool {
    let trimmed = url.trim().trim_end_matches('/');
    trimmed.eq_ignore_ascii_case(DEFAULT_CLOUD_COORDINATOR_URL)
        || trimmed.to_ascii_lowercase().contains("build.shardc.dev")
}

fn coordinator_display_host(url: &str) -> &str {
    url.trim()
        .strip_prefix("https://")
        .or_else(|| url.trim().strip_prefix("http://"))
        .unwrap_or(url.trim())
        .trim_end_matches('/')
}

fn pretty_display_path(path: &Path) -> String {
    if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
        let home_path = Path::new(&home);
        if path == home_path {
            return "~".to_string();
        }
        if let Ok(rel) = path.strip_prefix(home_path) {
            return format!("~/{}", rel.display());
        }
    }
    path.display().to_string()
}

fn format_cas_gib(bytes: u64) -> String {
    const GIB: u64 = 1024 * 1024 * 1024;
    if bytes >= GIB && bytes.is_multiple_of(GIB) {
        format!("{} GiB", bytes / GIB)
    } else if bytes >= GIB {
        format!("{:.1} GiB", bytes as f64 / GIB as f64)
    } else {
        const MIB: u64 = 1024 * 1024;
        format!("{} MiB", (bytes / MIB).max(1))
    }
}

fn format_login_cluster_summary(quotas: &crate::proto::TenantQuotasProto) -> String {
    let mut parts = Vec::new();
    if quotas.max_concurrent_jobs > 0 {
        parts.push(format!("{} cloud CPUs", quotas.max_concurrent_jobs));
    }
    if quotas.max_private_cas_bytes > 0 {
        parts.push(format!(
            "{} private CAS",
            format_cas_gib(quotas.max_private_cas_bytes)
        ));
    }
    if quotas.fair_share_weight > 1 {
        parts.push(format!("{}x priority", quotas.fair_share_weight));
    }
    parts.join(" · ")
}

fn render_login_banner(title_suffix: &str, style: &CliStyle) -> String {
    let plain_len = "shardc login - ".len() + title_suffix.len();
    let inner_width = (plain_len + 4).max(55);
    let pad = inner_width.saturating_sub(plain_len + 2);
    let rule = "─".repeat(inner_width);
    let spaces = " ".repeat(pad);
    format!(
        "{o}╭{rule}╮{r}\n{o}│{r}  {b}{o}shardc login{r} {d}· {title_suffix}{r}{spaces}{o}│{r}\n{o}╰{rule}╯{r}",
        o = style.orange,
        b = style.bold,
        d = style.dim,
        r = style.reset,
    )
}

fn read_token_from_tty(coordinator_url: &str, show_banner: bool) -> anyhow::Result<String> {
    let stdin = std::io::stdin();
    anyhow::ensure!(
        stdin.is_terminal(),
        "stdin is not a TTY; pass --token-stdin or --token-file"
    );

    let is_cloud = is_cloud_coordinator_url(coordinator_url);
    let style = CliStyle::for_tty(std::io::stderr().is_terminal());

    if show_banner {
        let suffix = if is_cloud {
            "Connect to shardc Cloud"
        } else {
            "Connect to Coordinator"
        };
        eprintln!();
        eprintln!("{}", render_login_banner(suffix, &style));
        if is_cloud {
            eprintln!(
                "  {}Create or copy an API token →{} {}{}{}",
                style.dim, style.reset, style.cyan, CLOUD_TOKENS_URL, style.reset
            );
        } else {
            eprintln!(
                "  {}Coordinator:{} {}{}{}",
                style.dim, style.reset, style.cyan, coordinator_url, style.reset
            );
        }
        eprintln!();
    }

    eprint!(
        "  {}Paste API token{} {}(hidden):{} ",
        style.bold, style.reset, style.dim, style.reset
    );
    std::io::stderr().flush()?;

    #[cfg(unix)]
    let _guard = {
        let fd = stdin.as_raw_fd();
        let mut orig = std::mem::MaybeUninit::<libc::termios>::uninit();
        if unsafe { libc::tcgetattr(fd, orig.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error())
                .context("failed to read terminal attributes for masked token input");
        }
        let orig = unsafe { orig.assume_init() };
        let mut no_echo = orig;
        no_echo.c_lflag &= !libc::ECHO;
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &no_echo) } != 0 {
            return Err(std::io::Error::last_os_error())
                .context("failed to disable terminal echo for masked token input");
        }
        TermiosEchoGuard { fd, orig }
    };

    let mut line = String::new();
    let read_res = stdin.read_line(&mut line);
    eprintln!();
    let bytes_read = read_res.context("failed to read auth token from TTY")?;
    anyhow::ensure!(bytes_read > 0, "cancelled: no token provided on TTY");

    let trimmed = line.trim_end_matches(&['\r', '\n'][..]).trim().to_string();
    if trimmed.is_empty() {
        if is_cloud {
            anyhow::bail!(
                "no API token entered — create one at {CLOUD_TOKENS_URL} and run `shardc login` again"
            );
        }
        anyhow::bail!("auth token must not be empty");
    }
    Ok(trimmed)
}

#[derive(Debug, Clone)]
pub struct EnableOptions {
    pub shim_dir: Option<PathBuf>,
    pub no_symlink: bool,
    pub json: bool,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ShimToggleResultJson {
    pub enabled: bool,
    pub config_path: PathBuf,
    pub shim_path: Option<PathBuf>,
    pub shim_on_path: Option<bool>,
}

fn resolve_onboard_config_path(cli_config_path: Option<&Path>) -> anyhow::Result<PathBuf> {
    cli_config_path
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var("SHARDC_CONFIG")
                .ok()
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
        })
        .or_else(Config::default_config_path)
        .context("could not determine default config path")
}

fn patch_cargo_shim_config(
    cli_config_path: Option<&Path>,
    enabled: bool,
) -> anyhow::Result<PathBuf> {
    let config_path = resolve_onboard_config_path(cli_config_path)?;
    let existing_raw = match std::fs::read_to_string(&config_path) {
        Ok(contents) => {
            let _: Config = toml::from_str(&contents).with_context(|| {
                format!(
                    "failed to parse existing config file {}",
                    config_path.display()
                )
            })?;
            contents
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => {
            return Err(e).with_context(|| {
                format!(
                    "failed to read existing config file {}",
                    config_path.display()
                )
            });
        }
    };
    let patched = patch_toml_section_keys(
        &existing_raw,
        "client",
        &[("cargo_shim", TomlPatchValue::Bool(enabled))],
    )?;
    let _: Config = toml::from_str(&patched).context("patched config failed validation")?;
    atomic_write_file(&config_path, patched.as_bytes(), None)?;
    Ok(config_path)
}

fn is_executable_file(path: &Path) -> bool {
    #[cfg(unix)]
    {
        std::fs::metadata(path)
            .map(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        std::fs::metadata(path).map(|m| m.is_file()).unwrap_or(false)
    }
}

fn first_executable_cargo_on_path(
    cwd: &Path,
    path_env: Option<&std::ffi::OsStr>,
) -> Option<PathBuf> {
    let pv = path_env.filter(|s| !s.is_empty())?;
    for dir in std::env::split_paths(pv) {
        let base = if dir.as_os_str().is_empty() {
            cwd.to_path_buf()
        } else if dir.is_relative() {
            cwd.join(&dir)
        } else {
            dir
        };
        let cand = crate::client::classify::lexical_normalize(&base.join("cargo"));
        if is_executable_file(&cand) {
            return Some(cand);
        }
    }
    None
}

pub fn run_enable(cli_config_path: Option<&Path>, opts: EnableOptions) -> anyhow::Result<()> {
    let config_path = patch_cargo_shim_config(cli_config_path, true)?;
    let (shim_path, shim_on_path) = if opts.no_symlink {
        (None, None)
    } else {
        let cwd = std::env::current_dir()?;
        let raw_shim_dir = opts
            .shim_dir
            .or_else(Config::default_shim_dir)
            .context("could not determine default cargo shim directory")?;
        let shim_dir = if raw_shim_dir.is_relative() {
            crate::client::classify::lexical_normalize(&cwd.join(&raw_shim_dir))
        } else {
            crate::client::classify::lexical_normalize(&raw_shim_dir)
        };
        let current_exe =
            std::env::current_exe().context("failed to locate current executable")?;
        let link_path =
            crate::client::cargo_cmd::ensure_cargo_shim_symlink(&shim_dir, &current_exe)?;
        let path_env = std::env::var_os("PATH");
        let first_cargo = first_executable_cargo_on_path(&cwd, path_env.as_deref());
        let is_on_path = first_cargo
            .and_then(|p| std::fs::canonicalize(&p).ok())
            .zip(std::fs::canonicalize(&current_exe).ok())
            .is_some_and(|(a, b)| a == b);
        (Some(link_path), Some(is_on_path))
    };

    if opts.json {
        let out = ShimToggleResultJson {
            enabled: true,
            config_path,
            shim_path,
            shim_on_path,
        };
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        println!("Cargo shim enabled (config: {})", config_path.display());
        if let Some(ref sp) = shim_path {
            println!("Shim symlink: {}", sp.display());
            if shim_on_path == Some(false)
                && let Some(dir) = sp.parent()
            {
                println!(
                    "Note: {} is not first on PATH; prepend `export PATH=\"{}:$PATH\"` to your shell profile.",
                    dir.display(),
                    dir.display()
                );
            }
        }
    }
    Ok(())
}

pub fn run_disable(cli_config_path: Option<&Path>, json: bool) -> anyhow::Result<()> {
    let config_path = patch_cargo_shim_config(cli_config_path, false)?;
    if json {
        let out = ShimToggleResultJson {
            enabled: false,
            config_path,
            shim_path: None,
            shim_on_path: None,
        };
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        println!(
            "Cargo shim disabled (config: {}; explicit `shardc cargo` still works)",
            config_path.display()
        );
    }
    Ok(())
}

pub const DEFAULT_CLOUD_COORDINATOR_URL: &str = "https://build.shardc.dev:9876";

fn resolve_login_coordinator_url(
    cli_url: Option<&str>,
    env_url: Option<&str>,
    file_url: Option<&str>,
    local_default_url: &str,
) -> String {
    if let Some(u) = cli_url.map(str::trim).filter(|s| !s.is_empty()) {
        return u.to_string();
    }
    if let Some(u) = env_url.map(str::trim).filter(|s| !s.is_empty()) {
        return u.to_string();
    }
    if let Some(u) = file_url
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != local_default_url)
    {
        return u.to_string();
    }
    DEFAULT_CLOUD_COORDINATOR_URL.to_string()
}

#[derive(Debug, Clone)]
pub struct LoginOptions {
    pub coordinator_url: Option<String>,
    pub tls_ca_cert: Option<PathBuf>,
    pub allow_insecure_http_token: bool,
    pub token_stdin: bool,
    pub token_file_in: Option<PathBuf>,
    pub token_file_out: Option<PathBuf>,
    pub json: bool,
}

pub async fn run_login(
    cli_config_path: Option<&Path>,
    opts: LoginOptions,
) -> anyhow::Result<()> {
    if opts.token_stdin && opts.token_file_in.is_some() {
        anyhow::bail!("--token-stdin and --token-file cannot be used together");
    }

    let cwd = std::env::current_dir()?;
    let config_path = cli_config_path
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var("SHARDC_CONFIG")
                .ok()
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
        })
        .or_else(Config::default_config_path)
        .context("could not determine default config path")?;

    let raw_token_out_path = match opts.token_file_out {
        Some(p) => p,
        None => Config::default_token_path().context("could not determine default token path")?,
    };
    let token_out_path = if raw_token_out_path.is_relative() {
        cwd.join(&raw_token_out_path)
    } else {
        raw_token_out_path
    };

    let (existing_raw, file_cfg): (String, Option<Config>) =
        match std::fs::read_to_string(&config_path) {
            Ok(contents) => {
                let parsed: Config = toml::from_str(&contents).with_context(|| {
                    format!(
                        "failed to parse existing config file {}",
                        config_path.display()
                    )
                })?;
                (contents, Some(parsed))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (String::new(), None),
            Err(e) => {
                return Err(e).with_context(|| {
                    format!(
                        "failed to read existing config file {}",
                        config_path.display()
                    )
                });
            }
        };
    let env_cfg: Option<Config> = Config::load(cli_config_path).ok();

    let default_url = ClientConfig::default().coordinator_url;
    let env_coordinator = std::env::var("SHARDC_COORDINATOR").ok();
    let coordinator_url = resolve_login_coordinator_url(
        opts.coordinator_url.as_deref(),
        env_coordinator.as_deref(),
        file_cfg.as_ref().map(|c| c.client.coordinator_url.as_str()),
        &default_url,
    );

    anyhow::ensure!(
        coordinator_url.starts_with("https://") || coordinator_url.starts_with("http://"),
        "invalid coordinator URL {coordinator_url:?}; must start with https:// or http://"
    );

    let same_url = file_cfg
        .as_ref()
        .is_some_and(|c| c.client.coordinator_url == coordinator_url);

    let effective_tls_ca_cert = if let Some(p) = opts.tls_ca_cert {
        Some(if p.is_relative() { cwd.join(p) } else { p })
    } else if same_url {
        file_cfg
            .as_ref()
            .and_then(|c| c.client.tls_ca_cert.clone())
    } else {
        None
    };

    let effective_allow_insecure_http_token = if is_https_url(&coordinator_url) {
        false
    } else {
        opts.allow_insecure_http_token
            || (same_url
                && file_cfg
                    .as_ref()
                    .is_some_and(|c| c.client.allow_insecure_http_token))
    };

    if !is_https_url(&coordinator_url) && !effective_allow_insecure_http_token {
        anyhow::bail!(
            "refusing to send bearer token over plaintext http://; use https:// or pass --allow-insecure-http-token"
        );
    }

    let interactive_tty = !opts.token_stdin && opts.token_file_in.is_none();
    let secret: AuthTokenSecret = if opts.token_stdin {
        let raw = tokio::task::spawn_blocking(|| -> anyhow::Result<String> {
            let mut buf = Vec::new();
            std::io::stdin()
                .take(4097)
                .read_to_end(&mut buf)
                .context("failed to read token from stdin")?;
            anyhow::ensure!(buf.len() <= 4096, "token from stdin exceeds 4096 bytes");
            let s = String::from_utf8(buf).context("token from stdin is not valid UTF-8")?;
            Ok(s.trim_end_matches(&['\r', '\n'][..]).to_string())
        })
        .await??;
        AuthTokenSecret::new(raw)?
    } else if let Some(ref src) = opts.token_file_in {
        load_auth_token_file(src)?
    } else {
        let coord_for_prompt = coordinator_url.clone();
        let show_banner = !opts.json;
        let raw = tokio::task::spawn_blocking(move || {
            read_token_from_tty(&coord_for_prompt, show_banner)
        })
        .await??;
        AuthTokenSecret::new(raw)?
    };

    if interactive_tty && !opts.json {
        let err_style = CliStyle::for_tty(std::io::stderr().is_terminal());
        eprintln!(
            "  {}Verifying token with {}...{}",
            err_style.dim,
            coordinator_display_host(&coordinator_url),
            err_style.reset
        );
    }

    let probe_cfg = ClientConfig {
        coordinator_url: coordinator_url.clone(),
        tls_ca_cert: effective_tls_ca_cert.clone(),
        allow_insecure_http_token: effective_allow_insecure_http_token,
        auth_token_env: Some(secret.clone()),
        auth_token_file: None,
        ..ClientConfig::default()
    };

    let t0 = Instant::now();
    let ch = connect_coordinator_channel(&probe_cfg).await?;
    let resp = tokio::time::timeout(
        Duration::from_secs(10),
        IdentityServiceClient::new(ch)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .who_am_i(WhoAmIRequest {}),
    )
    .await
    .context("Coordinator WhoAmI request timed out after 10s")??
    .into_inner();
    let rtt_ms = t0.elapsed().as_millis() as u64;

    let role = TokenRole::try_from(resp.role)
        .ok()
        .and_then(|r| AuthRole::from_proto(r).ok())
        .map(AuthRole::as_str)
        .unwrap_or("unknown")
        .to_string();

    let token_out_str = token_out_path.to_string_lossy().into_owned();
    let updates = [
        ("coordinator_url", TomlPatchValue::String(coordinator_url.clone())),
        ("auth_token_file", TomlPatchValue::String(token_out_str)),
        (
            "tls_ca_cert",
            match &effective_tls_ca_cert {
                Some(p) => TomlPatchValue::String(p.to_string_lossy().into_owned()),
                None => TomlPatchValue::Remove,
            },
        ),
        (
            "allow_insecure_http_token",
            if effective_allow_insecure_http_token {
                TomlPatchValue::Bool(true)
            } else {
                TomlPatchValue::Remove
            },
        ),
    ];
    let patched = patch_toml_section_keys(&existing_raw, "client", &updates)?;
    let new_cfg: Config =
        toml::from_str(&patched).context("patched config failed validation")?;

    let file_socket = file_cfg
        .as_ref()
        .and_then(|c| c.daemon_socket_path_readonly().ok())
        .map(|(p, _)| p);
    let env_socket = env_cfg
        .as_ref()
        .and_then(|c| c.daemon_socket_path_readonly().ok())
        .map(|(p, _)| p);

    atomic_write_file(
        &token_out_path,
        format!("{}\n", secret.as_str()).as_bytes(),
        Some(0o600),
    )?;
    atomic_write_file(&config_path, patched.as_bytes(), None)?;

    let post_login_socket = new_cfg
        .daemon_socket_path_readonly()
        .ok()
        .map(|(p, _)| p);

    let mut candidate_sockets: Vec<PathBuf> = Vec::new();
    for sock in [file_socket, env_socket, post_login_socket]
        .into_iter()
        .flatten()
    {
        if !candidate_sockets.contains(&sock) {
            candidate_sockets.push(sock);
        }
    }

    let mut daemons_stopped = 0usize;
    for sock in candidate_sockets {
        if std::fs::symlink_metadata(&sock).is_ok()
            && let Ok(Ok(())) = tokio::time::timeout(
                Duration::from_secs(6),
                DaemonClient::for_socket(sock.clone()).shutdown(),
            )
            .await
        {
            let deadline = Instant::now() + Duration::from_secs(2);
            while tokio::net::UnixStream::connect(&sock).await.is_ok() {
                if Instant::now() >= deadline {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            daemons_stopped += 1;
        }
    }

    let token_id = (!resp.token_id.is_empty()).then_some(resp.token_id);
    let tenant_id = (!resp.tenant_id.is_empty()).then_some(resp.tenant_id);

    if opts.json {
        let out = LoginResultJson {
            coordinator_url,
            role,
            token_id,
            tenant_id,
            allowed_pools: resp.allowed_pools,
            multi_tenant: resp.multi_tenant,
            suspended: resp.suspended,
            rtt_ms,
            config_path,
            token_file: token_out_path,
            daemons_stopped,
        };
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        let style = CliStyle::for_tty(std::io::stdout().is_terminal());
        let is_cloud = is_cloud_coordinator_url(&coordinator_url);
        if !interactive_tty {
            let suffix = if is_cloud {
                "Connect to shardc Cloud"
            } else {
                "Connect to Coordinator"
            };
            println!();
            println!("{}", render_login_banner(suffix, &style));
        } else {
            println!();
        }

        let host_display = coordinator_display_host(&coordinator_url);
        println!(
            "  {}✓{} Connected   {} {}({} ms){}",
            style.green, style.reset, host_display, style.dim, rtt_ms, style.reset
        );
        if let Some(ref quotas) = resp.quotas {
            let summary = format_login_cluster_summary(quotas);
            if !summary.is_empty() {
                println!(
                    "  {}✓{} Cluster     {}",
                    style.green, style.reset, summary
                );
            }
        }
        if resp.allowed_pools.len() > 1 {
            println!(
                "  {}✓{} Pools       {}",
                style.green,
                style.reset,
                resp.allowed_pools.join(", ")
            );
        }
        let now_unix_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if let Some(line) = format_trial_status_line(
            resp.trial_active_compile_ms,
            resp.trial_max_active_compile_ms,
            resp.trial_expires_at_unix_secs,
            resp.trial_limit_reached,
            now_unix_secs,
        ) {
            println!("  {}✓{} Trial       {}", style.green, style.reset, line);
        }
        if resp.suspended {
            println!(
                "  {}!{} Warning     {}account is suspended (check billing: {}){}",
                style.yellow, style.reset, style.yellow, CLOUD_BILLING_URL, style.reset
            );
        }
        println!(
            "  {}✓{} Config      {}",
            style.green,
            style.reset,
            pretty_display_path(&config_path)
        );
        println!(
            "  {}✓{} Token       {} {}(0600){}",
            style.green,
            style.reset,
            pretty_display_path(&token_out_path),
            style.dim,
            style.reset
        );
        if daemons_stopped > 0 {
            println!(
                "  {}✓{} Daemon      {}restarted ({daemons_stopped} stale session cleared){}",
                style.green, style.reset, style.dim, style.reset
            );
        }
        let shim_path = Config::default_shim_dir().map(|d| d.join("cargo"));
        let shim_active = shim_path.as_ref().is_some_and(|p| p.exists())
            && new_cfg.client.cargo_shim != Some(false);
        if shim_active && let Some(ref sp) = shim_path {
            println!(
                "  {}✓{} Cargo shim  active {}({}){}",
                style.green,
                style.reset,
                style.dim,
                pretty_display_path(sp),
                style.reset
            );
        }

        println!();
        if shim_active {
            println!(
                "{}Ready!{} Run {}{}cargo build --release{}{} inside any Rust workspace.",
                style.bold, style.reset, style.cyan, style.bold, style.reset, style.reset
            );
        } else {
            println!(
                "{}Ready!{} Run {}{}shardc cargo build --release{}{} inside any Rust workspace.",
                style.bold, style.reset, style.cyan, style.bold, style.reset, style.reset
            );
        }
        if let Some(ref tid) = tenant_id {
            let tok_part = token_id
                .as_deref()
                .map(|t| format!(" · token {t}"))
                .unwrap_or_default();
            println!(
                "{}Role: {role} · tenant {tid}{tok_part}{}",
                style.dim, style.reset
            );
        }
    }

    Ok(())
}

#[derive(Debug, Clone)]
pub struct InitOptions {
    pub dir: Option<PathBuf>,
    pub write_cargo_config: bool,
    pub force: bool,
    pub json: bool,
}

fn rustflags_mentions_custom_linker(val: &toml::Value) -> bool {
    match val {
        toml::Value::String(s) => s.contains("linker=") || s.contains("-fuse-ld"),
        toml::Value::Array(arr) => arr.iter().any(|item| {
            item.as_str()
                .is_some_and(|s| s.contains("linker=") || s.contains("-fuse-ld"))
        }),
        _ => false,
    }
}

pub async fn run_init(
    cli_config_path: Option<&Path>,
    opts: InitOptions,
) -> anyhow::Result<()> {
    let dir = match opts.dir {
        Some(d) => d,
        None => std::env::current_dir()?,
    };

    let cargo_bin = crate::client::cargo_cmd::resolve_real_cargo(&dir)
        .unwrap_or_else(|_| PathBuf::from("cargo"));
    let meta_out = tokio::process::Command::new(&cargo_bin)
        .args(["metadata", "--no-deps", "--format-version", "1"])
        .current_dir(&dir)
        .stdin(Stdio::null())
        .env(crate::client::cargo_cmd::CARGO_SHIM_ACTIVE_ENV, "1")
        .env("RUSTC_WRAPPER", "")
        .env("RUSTC_WORKSPACE_WRAPPER", "")
        .env_remove("SHARDC_AUTH_TOKEN")
        .output()
        .await
        .with_context(|| format!("failed to run `cargo metadata` in {}", dir.display()))?;

    if !meta_out.status.success() {
        let stderr = String::from_utf8_lossy(&meta_out.stderr);
        anyhow::bail!(
            "not inside a Cargo project (cargo metadata failed in {}): {}",
            dir.display(),
            stderr.trim()
        );
    }

    let meta_json: serde_json::Value = serde_json::from_slice(&meta_out.stdout)
        .context("failed to parse `cargo metadata` JSON output")?;
    let workspace_root = meta_json
        .get("workspace_root")
        .and_then(|v| v.as_str())
        .map(PathBuf::from)
        .context("cargo metadata output missing workspace_root")?;

    let workspace_members: HashSet<String> = meta_json
        .get("workspace_members")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    let mut member_crates: Vec<String> = meta_json
        .get("packages")
        .and_then(|v| v.as_array())
        .map(|pkgs| {
            pkgs.iter()
                .filter(|pkg| {
                    pkg.get("id")
                        .and_then(|v| v.as_str())
                        .is_some_and(|id| workspace_members.contains(id))
                })
                .filter_map(|pkg| pkg.get("name").and_then(|v| v.as_str()).map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    member_crates.sort();

    let ws_root_for_probe = workspace_root.clone();
    let (tc_res, glibc_opt) = tokio::task::spawn_blocking(move || {
        let rustc_bin = std::env::var_os("RUSTC")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("rustc"));
        (
            probe_rustc_binary_in_dir(&rustc_bin, Some(&ws_root_for_probe)),
            detect_glibc_version(),
        )
    })
    .await?;

    let mut warnings: Vec<String> = Vec::new();
    let (rustc_release, host_triple) = match tc_res {
        Ok(Some(tc)) => (Some(tc.info.rustc_release), Some(tc.info.host_triple)),
        Ok(None) => {
            warnings.push("failed to probe local rustc toolchain".to_string());
            (None, None)
        }
        Err(e) => {
            warnings.push(format!("failed to probe local rustc toolchain: {e:#}"));
            (None, None)
        }
    };
    let glibc_version = glibc_opt.map(|g| format!("{}.{}", g.major, g.minor));

    let cfg = Config::load(cli_config_path).ok();
    let auto_env_discovery = cfg
        .as_ref()
        .map(|c| c.client.auto_env_discovery)
        .unwrap_or(true);
    if !auto_env_discovery {
        warnings.push(
            "client.auto_env_discovery is disabled; crates using env!/option_env! may require explicit client.forward_env entries".to_string(),
        );
    }

    let cargo_dir = workspace_root.join(".cargo");
    let config_toml_path = cargo_dir.join("config.toml");
    let legacy_config_path = cargo_dir.join("config");
    let has_toml = config_toml_path.exists();
    let has_legacy = legacy_config_path.exists();

    let inspect_path = match (has_toml, has_legacy) {
        (true, true) => {
            warnings.push(
                "both .cargo/config.toml and legacy .cargo/config exist; Cargo ignores .cargo/config when .cargo/config.toml is present".to_string(),
            );
            Some(config_toml_path.clone())
        }
        (false, true) => {
            warnings.push(
                "legacy .cargo/config detected (prefer renaming to .cargo/config.toml)".to_string(),
            );
            Some(legacy_config_path.clone())
        }
        (true, false) => Some(config_toml_path.clone()),
        (false, false) => None,
    };

    let mut existing_rustc_wrapper: Option<String> = None;
    if let Some(ref p) = inspect_path {
        let parse_res = std::fs::read_to_string(p)
            .map_err(anyhow::Error::from)
            .and_then(|s| toml::from_str::<toml::Value>(&s).map_err(anyhow::Error::from));
        match parse_res {
            Err(err) => {
                if opts.write_cargo_config {
                    return Err(err)
                        .with_context(|| format!("failed to parse {}", p.display()));
                }
                warnings.push(format!("failed to parse {}: {err}", p.display()));
            }
            Ok(val) => {
                if let Some(build) = val.get("build").and_then(|v| v.as_table()) {
                    existing_rustc_wrapper = build
                        .get("rustc-wrapper")
                        .and_then(|v| v.as_str())
                        .map(str::to_string);
                    if let Some(ws_wrapper) =
                        build.get("rustc-workspace-wrapper").and_then(|v| v.as_str())
                        && ws_wrapper != "shardc"
                    {
                        warnings.push(format!(
                            "[build].rustc-workspace-wrapper is set to {ws_wrapper:?} in {}",
                            p.display()
                        ));
                    }
                    if let Some(rf) = build.get("rustflags")
                        && rustflags_mentions_custom_linker(rf)
                    {
                        warnings.push(format!(
                            "[build].rustflags in {} configures a custom linker (linker= or -fuse-ld); verify remote linking compatibility",
                            p.display()
                        ));
                    }
                }
                if let Some(env_tbl) = val.get("env").and_then(|v| v.as_table())
                    && !env_tbl.is_empty()
                {
                    warnings.push(format!(
                        "detected {} [env] entries in {}",
                        env_tbl.len(),
                        p.display()
                    ));
                }
                if let Some(targets) = val.get("target").and_then(|v| v.as_table()) {
                    for (target_key, target_val) in targets {
                        if let Some(tbl) = target_val.as_table() {
                            if let Some(linker) = tbl.get("linker").and_then(|v| v.as_str()) {
                                warnings.push(format!(
                                    "[target.{target_key}].linker = {linker:?} in {} configures a custom linker; verify remote linking compatibility",
                                    p.display()
                                ));
                            }
                            if let Some(rf) = tbl.get("rustflags")
                                && rustflags_mentions_custom_linker(rf)
                            {
                                warnings.push(format!(
                                    "[target.{target_key}].rustflags in {} configures a custom linker (linker= or -fuse-ld); verify remote linking compatibility",
                                    p.display()
                                ));
                            }
                        }
                    }
                }
            }
        }
    }

    let (cargo_config_path, cargo_config_written) = if opts.write_cargo_config {
        let target_path = if has_legacy && !has_toml {
            if !opts.force {
                anyhow::bail!(
                    "legacy .cargo/config exists; pass --force to patch .cargo/config in place (or rename it to .cargo/config.toml first)"
                );
            }
            legacy_config_path
        } else {
            config_toml_path
        };

        if let Some(ref other) = existing_rustc_wrapper
            && other != "shardc"
            && !opts.force
        {
            anyhow::bail!(
                "existing [build].rustc-wrapper = {:?} found in {}; pass --force to overwrite",
                other,
                target_path.display()
            );
        }

        let existing_raw = if target_path.exists() {
            std::fs::read_to_string(&target_path).with_context(|| {
                format!("failed to read {}", target_path.display())
            })?
        } else {
            String::new()
        };

        let updates = [
            (
                "rustc-wrapper",
                TomlPatchValue::String("shardc".to_string()),
            ),
            ("incremental", TomlPatchValue::Bool(false)),
        ];
        let patched = patch_toml_section_keys(&existing_raw, "build", &updates)?;
        atomic_write_file(&target_path, patched.as_bytes(), None)?;
        (Some(target_path), true)
    } else {
        (inspect_path, false)
    };

    let recommended_command = "shardc cargo build".to_string();

    if opts.json {
        let out = InitResultJson {
            workspace_root,
            member_crates,
            rustc_release,
            host_triple,
            glibc_version,
            auto_env_discovery,
            cargo_config_path,
            cargo_config_written,
            recommended_command,
            warnings,
        };
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        println!("Workspace root: {}", workspace_root.display());
        println!("Member crates: {}", member_crates.len());
        println!(
            "Toolchain: {} (host: {}, glibc: {})",
            rustc_release.as_deref().unwrap_or("unknown"),
            host_triple.as_deref().unwrap_or("unknown"),
            glibc_version.as_deref().unwrap_or("none")
        );
        println!("Auto env discovery: {auto_env_discovery}");
        if let Some(ref p) = cargo_config_path {
            if cargo_config_written {
                println!("Cargo config written: {}", p.display());
            } else {
                println!("Cargo config detected: {}", p.display());
            }
        }
        for w in &warnings {
            println!("Warning: {w}");
        }
        println!("Recommended build command: {recommended_command}");
    }

    Ok(())
}

#[derive(Debug, Clone)]
pub struct DoctorOptions {
    pub coordinator_override: Option<String>,
    pub tls_ca_cert_override: Option<PathBuf>,
    pub auth_token_file_override: Option<PathBuf>,
    pub json: bool,
}

async fn check_local_daemon(cfg: &Config) -> DoctorCheck {
    let (sock_path, needs_private_dir_check) = match cfg.daemon_socket_path_readonly() {
        Ok(v) => v,
        Err(e) => {
            return DoctorCheck {
                name: "local_daemon".to_string(),
                status: CheckStatus::Skip,
                detail: format!("cannot compute daemon socket path: {e:#}"),
            };
        }
    };

    if needs_private_dir_check {
        let parent = sock_path
            .parent()
            .expect("default daemon socket path always has a parent directory");
        match Config::inspect_private_dir_0700(parent) {
            Err(e) => {
                return DoctorCheck {
                    name: "local_daemon".to_string(),
                    status: CheckStatus::Fail,
                    detail: format!("unsafe daemon socket directory: {e:#}"),
                };
            }
            Ok(false) => {
                return DoctorCheck {
                    name: "local_daemon".to_string(),
                    status: CheckStatus::Pass,
                    detail: "no local daemon running (starts automatically on first build)"
                        .to_string(),
                };
            }
            Ok(true) => {}
        }
    }

    match std::fs::symlink_metadata(&sock_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => DoctorCheck {
            name: "local_daemon".to_string(),
            status: CheckStatus::Pass,
            detail: "no local daemon running (starts automatically on first build)".to_string(),
        },
        Err(e) => DoctorCheck {
            name: "local_daemon".to_string(),
            status: CheckStatus::Warn,
            detail: format!("cannot inspect daemon socket {}: {e}", sock_path.display()),
        },
        Ok(_) => match tokio::time::timeout(
            Duration::from_secs(1),
            tokio::net::UnixStream::connect(&sock_path),
        )
        .await
        {
            Ok(Ok(_)) => DoctorCheck {
                name: "local_daemon".to_string(),
                status: CheckStatus::Pass,
                detail: format!("local daemon reachable at {}", sock_path.display()),
            },
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => DoctorCheck {
                name: "local_daemon".to_string(),
                status: CheckStatus::Warn,
                detail: format!(
                    "stale daemon socket at {} (will be cleaned up on next build)",
                    sock_path.display()
                ),
            },
            Ok(Err(e)) => DoctorCheck {
                name: "local_daemon".to_string(),
                status: CheckStatus::Warn,
                detail: format!(
                    "daemon socket {} unresponsive: {e}",
                    sock_path.display()
                ),
            },
            Err(_) => DoctorCheck {
                name: "local_daemon".to_string(),
                status: CheckStatus::Warn,
                detail: format!(
                    "daemon socket {} unresponsive: timed out",
                    sock_path.display()
                ),
            },
        },
    }
}

fn parse_macos_sdk_major(version: &str) -> Option<u32> {
    let trimmed = version.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut parts = trimmed.split('.');
    let major = parts.next()?;
    if major.is_empty() || !major.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if parts.any(|seg| seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit())) {
        return None;
    }
    major.parse::<u32>().ok()
}

fn tc_matches_darwin(tc: &ToolchainInfo, local_commit_hash: Option<&str>) -> bool {
    tc.target_triples
        .iter()
        .any(|t| t == "aarch64-apple-darwin")
        && local_commit_hash
            .filter(|h| !h.is_empty() && *h != "unknown")
            .is_none_or(|h| tc.commit_hash == h)
}

/// Evaluates local macOS SDK path and version outputs for `shardc doctor`.
pub fn evaluate_macos_sdk_status(
    sdk_path_result: Result<String, String>,
    sdk_version_result: Result<String, String>,
) -> DoctorCheck {
    let sdk_path = match sdk_path_result {
        Err(err) => {
            return DoctorCheck {
                name: "macos_sdk".to_string(),
                status: CheckStatus::Fail,
                detail: format!(
                    "failed to locate macOS SDK: {err} (install Xcode Command Line Tools via `xcode-select --install`)"
                ),
            };
        }
        Ok(path) => {
            let trimmed = path.trim().to_string();
            if trimmed.is_empty() {
                return DoctorCheck {
                    name: "macos_sdk".to_string(),
                    status: CheckStatus::Fail,
                    detail: "xcrun returned empty macOS SDK path (install Xcode Command Line Tools via `xcode-select --install`)"
                        .to_string(),
                };
            }
            trimmed
        }
    };

    match sdk_version_result {
        Err(err) => DoctorCheck {
            name: "macos_sdk".to_string(),
            status: CheckStatus::Warn,
            detail: format!(
                "macOS SDK at {sdk_path}, but failed to query version (unable to verify macOS 13+ SDK floor): {err}"
            ),
        },
        Ok(ver) => {
            let ver = ver.trim();
            match parse_macos_sdk_major(ver) {
                None => DoctorCheck {
                    name: "macos_sdk".to_string(),
                    status: CheckStatus::Warn,
                    detail: format!(
                        "macOS SDK at {sdk_path}, but version {ver:?} is unparseable (unable to verify macOS 13+ SDK floor)"
                    ),
                },
                Some(major) if major < 13 => DoctorCheck {
                    name: "macos_sdk".to_string(),
                    status: CheckStatus::Warn,
                    detail: format!(
                        "macOS SDK {ver} at {sdk_path} is below the recommended macOS 13+ SDK floor"
                    ),
                },
                Some(_) => DoctorCheck {
                    name: "macos_sdk".to_string(),
                    status: CheckStatus::Pass,
                    detail: format!("macOS SDK {ver} at {sdk_path}"),
                },
            }
        }
    }
}

/// Evaluates local macOS Xcode/CLT tool availability (`tapi`, `codesign`, `clang`) for `shardc doctor`.
pub fn evaluate_macos_tools_status(
    tapi_ok: bool,
    codesign_ok: bool,
    clang_path: Option<&str>,
) -> DoctorCheck {
    let clang_trimmed = clang_path.map(str::trim).filter(|p| !p.is_empty());
    if tapi_ok
        && codesign_ok
        && let Some(clang) = clang_trimmed
    {
        return DoctorCheck {
            name: "macos_tools".to_string(),
            status: CheckStatus::Pass,
            detail: format!("tapi, codesign, and clang ({clang}) available"),
        };
    }

    let mut missing = Vec::new();
    if !tapi_ok {
        missing.push("tapi");
    }
    if !codesign_ok {
        missing.push("codesign");
    }
    if clang_trimmed.is_none() {
        missing.push("clang");
    }
    DoctorCheck {
        name: "macos_tools".to_string(),
        status: CheckStatus::Warn,
        detail: format!(
            "missing macOS tools: {} (install Xcode Command Line Tools via `xcode-select --install`)",
            missing.join(", ")
        ),
    }
}

/// Evaluates online worker readiness for remote `clippy-driver` (and `rustdoc --test`)
/// matching `local_target` and `local_commit_hash` (when known).
pub fn evaluate_cluster_clippy_readiness(
    status: &ClusterStatus,
    local_target: Option<&str>,
    local_commit_hash: Option<&str>,
) -> DoctorCheck {
    let target_filter = local_target.filter(|t| !t.is_empty());
    let commit_filter = local_commit_hash.filter(|h| !h.is_empty() && *h != "unknown");
    let matches = |wt: &ToolchainInfo| {
        target_filter.is_none_or(|t| wt.target_triples.iter().any(|x| x == t))
            && commit_filter.is_none_or(|c| wt.commit_hash == c)
    };

    let mut clippy_workers = 0usize;
    let mut rustdoc_workers = 0usize;
    let mut auto_install_workers = 0usize;

    for w in &status.workers {
        if w.toolchains.iter().any(|wt| matches(wt) && wt.clippy_supported) {
            clippy_workers += 1;
        }
        if w.toolchains.iter().any(|wt| matches(wt) && wt.rustdoc_supported) {
            rustdoc_workers += 1;
        }
        if w.auto_install_toolchains {
            auto_install_workers += 1;
        }
    }

    let auto_install_available = status.supports_auto_install || auto_install_workers > 0;
    let breakdown = format!(
        "clippy={clippy_workers}, rustdoc={rustdoc_workers}, auto_install={auto_install_available}"
    );
    if clippy_workers > 0 {
        DoctorCheck {
            name: "cluster_clippy".to_string(),
            status: CheckStatus::Pass,
            detail: format!("cluster clippy readiness satisfied ({breakdown})"),
        }
    } else if auto_install_available {
        DoctorCheck {
            name: "cluster_clippy".to_string(),
            status: CheckStatus::Pass,
            detail: format!(
                "0 pre-installed clippy workers, but bounded auto-install is available ({breakdown})"
            ),
        }
    } else {
        DoctorCheck {
            name: "cluster_clippy".to_string(),
            status: CheckStatus::Warn,
            detail: format!(
                "no online workers advertise clippy for local toolchain; cargo clippy will fall back locally ({breakdown})"
            ),
        }
    }
}

/// Evaluates online worker readiness for `aarch64-apple-darwin` remote builds, linking, `.dSYM`, and C/C++ compiles.
pub fn evaluate_macos_cluster_readiness(
    status: &ClusterStatus,
    local_commit_hash: Option<&str>,
) -> DoctorCheck {
    let mut darwin_stdlib = 0usize;
    let mut darwin_lld = 0usize;
    let mut darwin_dsymutil = 0usize;
    let mut darwin_clang = 0usize;

    for w in &status.workers {
        if w.toolchains
            .iter()
            .any(|tc| tc_matches_darwin(tc, local_commit_hash))
        {
            darwin_stdlib += 1;
        }
        if w.supports_tree_bundles
            && w.toolchains
                .iter()
                .any(|tc| tc_matches_darwin(tc, local_commit_hash) && tc.supports_darwin_lld_linking)
        {
            darwin_lld += 1;
        }
        if w.supports_tree_bundles
            && w.supports_darwin_dsymutil
            && w.toolchains
                .iter()
                .any(|tc| tc_matches_darwin(tc, local_commit_hash) && tc.supports_darwin_lld_linking)
        {
            darwin_dsymutil += 1;
        }
        if w.clang
            .as_ref()
            .is_some_and(|c| c.supported_targets.iter().any(|t| t == "aarch64-apple-darwin"))
        {
            darwin_clang += 1;
        }
    }

    let breakdown = format!(
        "stdlib={darwin_stdlib}, lld={darwin_lld}, dsymutil={darwin_dsymutil}, clang={darwin_clang}"
    );
    if darwin_stdlib > 0 && darwin_lld > 0 && darwin_dsymutil > 0 && darwin_clang > 0 {
        DoctorCheck {
            name: "macos_cluster_readiness".to_string(),
            status: CheckStatus::Pass,
            detail: format!("Darwin cluster readiness satisfied ({breakdown})"),
        }
    } else {
        DoctorCheck {
            name: "macos_cluster_readiness".to_string(),
            status: CheckStatus::Warn,
            detail: format!("incomplete Darwin cluster readiness: {breakdown}"),
        }
    }
}

async fn run_cmd_stdout_with_timeout(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<String, String> {
    let mut cmd = tokio::process::Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn `{program}`: {e}"))?;
    match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Err(_) => Err(format!("`{program}` timed out after {}s", timeout.as_secs())),
        Ok(Err(e)) => Err(format!("`{program}` failed: {e}")),
        Ok(Ok(out)) => {
            if out.status.success() {
                Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
            } else {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                if stderr.is_empty() {
                    Err(format!("`{program}` exited with {}", out.status))
                } else {
                    Err(format!("`{program}` exited with {}: {stderr}", out.status))
                }
            }
        }
    }
}

async fn probe_macos_sdk_check() -> DoctorCheck {
    let timeout = Duration::from_secs(5);
    let sdk_path_result = match run_cmd_stdout_with_timeout(
        "xcrun",
        &["--sdk", "macosx", "--show-sdk-path"],
        timeout,
    )
    .await
    {
        Ok(path) if path.trim().is_empty() => {
            Err("xcrun --sdk macosx --show-sdk-path returned empty path".to_string())
        }
        Ok(path) if !Path::new(path.trim()).is_dir() => Err(format!(
            "macOS SDK path {} does not exist or is not a directory",
            path.trim()
        )),
        Ok(path) => Ok(path),
        Err(e) => Err(e),
    };

    let sdk_version_result = if sdk_path_result.is_ok() {
        run_cmd_stdout_with_timeout("xcrun", &["--sdk", "macosx", "--show-sdk-version"], timeout)
            .await
    } else {
        Err("skipped because SDK path lookup failed".to_string())
    };

    evaluate_macos_sdk_status(sdk_path_result, sdk_version_result)
}

async fn probe_macos_tools_check() -> DoctorCheck {
    let timeout = Duration::from_secs(5);
    let tapi_ok = run_cmd_stdout_with_timeout("xcrun", &["tapi", "--version"], timeout)
        .await
        .is_ok()
        || run_cmd_stdout_with_timeout("tapi", &["--version"], timeout)
            .await
            .is_ok();
    let codesign_ok = Path::new("/usr/bin/codesign").is_file()
        || std::env::var_os("PATH").is_some_and(|p| {
            std::env::split_paths(&p).any(|dir| dir.join("codesign").is_file())
        });
    let clang_path = run_cmd_stdout_with_timeout("xcrun", &["--find", "clang"], timeout)
        .await
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|p| !p.is_empty() && Path::new(p).is_file());
    evaluate_macos_tools_status(tapi_ok, codesign_ok, clang_path.as_deref())
}

#[derive(Debug, Clone)]
pub struct AgentEnvFacts {
    pub config_present: bool,
    pub client_disabled: bool,
    pub cargo_shim_disabled_in_config: bool,
    pub shim_symlink_exists: bool,
    pub first_cargo_matches_self: bool,
    pub first_cargo_path: Option<String>,
    pub shim_dir_path: Option<String>,
    pub raw_rustc_wrapper_vars: Vec<(String, String)>,
}

#[derive(Debug, Clone)]
pub struct AgentEnvAssessment {
    pub cargo_shim_active: bool,
    pub cargo_shim_detail: String,
    pub rustc_wrapper_warning: Option<String>,
    pub checks: Vec<DoctorCheck>,
}

/// Pure evaluator (zero filesystem/env I/O) for unit testing and reuse by both
/// `shardc_status` and `shardc_doctor`.
pub fn evaluate_agent_env(facts: &AgentEnvFacts) -> AgentEnvAssessment {
    let cargo_shim_active = facts.first_cargo_matches_self
        && facts.config_present
        && !facts.client_disabled
        && !facts.cargo_shim_disabled_in_config;

    let cargo_shim_check = if cargo_shim_active {
        DoctorCheck {
            name: "cargo_shim".to_string(),
            status: CheckStatus::Pass,
            detail: format!(
                "cargo PATH shim is active ({})",
                facts.first_cargo_path.as_deref().unwrap_or("cargo")
            ),
        }
    } else if facts.first_cargo_matches_self && !facts.config_present {
        DoctorCheck {
            name: "cargo_shim".to_string(),
            status: CheckStatus::Warn,
            detail: "cargo shim is on PATH but inactive (passthrough) until you run shardc login or create config.toml".to_string(),
        }
    } else if facts.first_cargo_matches_self
        && (facts.client_disabled || facts.cargo_shim_disabled_in_config)
    {
        DoctorCheck {
            name: "cargo_shim".to_string(),
            status: CheckStatus::Warn,
            detail: "cargo shim is on PATH but disabled in config (client.disable or cargo_shim = false)".to_string(),
        }
    } else if facts.shim_symlink_exists && !facts.first_cargo_matches_self {
        DoctorCheck {
            name: "cargo_shim".to_string(),
            status: CheckStatus::Warn,
            detail: format!(
                "cargo shim exists at {} but another cargo ({}) precedes it on PATH; run shardc enable or use shardc cargo ...",
                facts.shim_dir_path.as_deref().unwrap_or("~/.shardc/shims"),
                facts.first_cargo_path.as_deref().unwrap_or("unknown")
            ),
        }
    } else {
        DoctorCheck {
            name: "cargo_shim".to_string(),
            status: CheckStatus::Warn,
            detail: "cargo PATH shim is not installed; invoke shardc cargo ... explicitly or run shardc enable".to_string(),
        }
    };

    let (rustc_wrapper_warning, rustc_wrapper_check) = if !facts.raw_rustc_wrapper_vars.is_empty()
    {
        let vars = facts
            .raw_rustc_wrapper_vars
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(", ");
        let warning = format!(
            "detected raw wrapper env var(s) pointing to shardc ({vars}); setting RUSTC_WRAPPER, RUSTC_WORKSPACE_WRAPPER, CARGO_BUILD_RUSTC_WRAPPER, or CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER directly bypasses shardc cargo -j scaling, BwoB, C/C++ caching, and rustdoc hydration"
        );
        (
            Some(warning.clone()),
            DoctorCheck {
                name: "rustc_wrapper".to_string(),
                status: CheckStatus::Warn,
                detail: warning,
            },
        )
    } else {
        (
            None,
            DoctorCheck {
                name: "rustc_wrapper".to_string(),
                status: CheckStatus::Pass,
                detail: "no raw RUSTC_WRAPPER env var pointing to shardc".to_string(),
            },
        )
    };

    AgentEnvAssessment {
        cargo_shim_active,
        cargo_shim_detail: cargo_shim_check.detail.clone(),
        rustc_wrapper_warning,
        checks: vec![cargo_shim_check, rustc_wrapper_check],
    }
}

pub(crate) fn inspect_agent_env(
    loaded_config: Option<&Config>,
    config_present: bool,
) -> AgentEnvAssessment {
    const WRAPPER_ENV_VARS: [&str; 4] = [
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "CARGO_BUILD_RUSTC_WRAPPER",
        "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
    ];

    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let current_exe = std::env::current_exe().ok();
    let current_exe_canon = current_exe
        .as_ref()
        .and_then(|p| std::fs::canonicalize(p).ok());

    let shim_dir = Config::resolved_shim_dir_with_env(&|k| std::env::var(k).ok()).map(|dir| {
        if dir.is_relative() {
            crate::client::classify::lexical_normalize(&cwd.join(&dir))
        } else {
            crate::client::classify::lexical_normalize(&dir)
        }
    });
    let shim_symlink_exists = shim_dir
        .as_ref()
        .is_some_and(|dir| is_executable_file(&dir.join("cargo")));
    let shim_dir_path = shim_dir.as_ref().map(|p| p.display().to_string());

    let first_cargo = first_executable_cargo_on_path(&cwd, std::env::var_os("PATH").as_deref());
    let first_cargo_matches_self = first_cargo
        .as_ref()
        .and_then(|p| std::fs::canonicalize(p).ok())
        .zip(current_exe_canon.as_ref())
        .is_some_and(|(a, b)| &a == b);
    let first_cargo_path = first_cargo.as_ref().map(|p| p.display().to_string());

    let client_disabled = loaded_config.map(|c| c.client.disable).unwrap_or_else(|| {
        std::env::var("SHARDC_DISABLE")
            .ok()
            .and_then(|v| crate::config::parse_env_bool("SHARDC_DISABLE", v.trim()).ok())
            .unwrap_or(false)
    });
    let cargo_shim_disabled_in_config = loaded_config
        .map(|c| c.client.cargo_shim == Some(false))
        .unwrap_or_else(|| {
            std::env::var("SHARDC_CARGO_SHIM")
                .ok()
                .and_then(|v| {
                    let t = v.trim();
                    if t.is_empty() {
                        None
                    } else {
                        crate::config::parse_env_bool("SHARDC_CARGO_SHIM", t).ok()
                    }
                })
                == Some(false)
        });

    let mut raw_rustc_wrapper_vars = Vec::new();
    for key in WRAPPER_ENV_VARS {
        if let Ok(raw) = std::env::var(key) {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let p = Path::new(trimmed);
            let name_matches = p
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n == "shardc" || n == "shardc.exe");
            let canon_matches = current_exe_canon.as_ref().is_some_and(|exe| {
                let resolved = if p.is_relative() {
                    cwd.join(p)
                } else {
                    p.to_path_buf()
                };
                std::fs::canonicalize(&resolved).ok().as_ref() == Some(exe)
            });
            if name_matches || canon_matches {
                raw_rustc_wrapper_vars.push((key.to_string(), trimmed.to_string()));
            }
        }
    }

    evaluate_agent_env(&AgentEnvFacts {
        config_present,
        client_disabled,
        cargo_shim_disabled_in_config,
        shim_symlink_exists,
        first_cargo_matches_self,
        first_cargo_path,
        shim_dir_path,
        raw_rustc_wrapper_vars,
    })
}

async fn collect_doctor_report_inner(
    cli_config_path: Option<&Path>,
    opts: &DoctorOptions,
) -> (DoctorResultJson, Option<Config>, bool) {
    let mut checks: Vec<DoctorCheck> = Vec::with_capacity(8);

    // 1. config
    let env_config_path = std::env::var("SHARDC_CONFIG")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let default_config_path = Config::default_config_path();
    let explicit_config = cli_config_path.is_some() || env_config_path.is_some();
    let default_exists = default_config_path.as_ref().is_some_and(|p| p.exists());
    let has_coordinator_env = std::env::var_os("SHARDC_COORDINATOR").is_some_and(|v| !v.is_empty());
    let display_config_path = cli_config_path
        .map(PathBuf::from)
        .or(env_config_path)
        .or(default_config_path);

    let loaded_cfg = match Config::load(cli_config_path) {
        Err(e) => {
            checks.push(DoctorCheck {
                name: "config".to_string(),
                status: CheckStatus::Fail,
                detail: format!("failed to load config: {e:#}"),
            });
            None
        }
        Ok(mut cfg) => {
            if let Some(ref url) = opts.coordinator_override {
                cfg.client.coordinator_url = url.clone();
            }
            if let Some(ref ca) = opts.tls_ca_cert_override {
                cfg.client.tls_ca_cert = Some(ca.clone());
            }
            if let Some(ref tf) = opts.auth_token_file_override {
                cfg.client.auth_token_file = Some(tf.clone());
                cfg.client.auth_token_env = None;
            }
            if explicit_config || default_exists {
                let path_str = display_config_path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "(unknown)".to_string());
                checks.push(DoctorCheck {
                    name: "config".to_string(),
                    status: CheckStatus::Pass,
                    detail: format!(
                        "loaded {path_str} (coordinator={})",
                        cfg.client.coordinator_url
                    ),
                });
            } else {
                checks.push(DoctorCheck {
                    name: "config".to_string(),
                    status: CheckStatus::Warn,
                    detail: "no config.toml found (using defaults; run `shardc login` to configure)".to_string(),
                });
            }
            Some(cfg)
        }
    };

    // 2. token_file
    let mut token_failed = false;
    if let Some(ref cfg) = loaded_cfg {
        if cfg.client.auth_token_env.is_some() {
            checks.push(DoctorCheck {
                name: "token_file".to_string(),
                status: CheckStatus::Pass,
                detail: "using token from SHARDC_AUTH_TOKEN env".to_string(),
            });
        } else if let Some(ref path) = cfg.client.auth_token_file {
            match (std::fs::metadata(path), load_auth_token_file(path)) {
                (Ok(meta), Ok(_)) => {
                    #[cfg(unix)]
                    {
                        let perm = meta.permissions().mode() & 0o7777;
                        if perm & 0o077 != 0 {
                            checks.push(DoctorCheck {
                                name: "token_file".to_string(),
                                status: CheckStatus::Warn,
                                detail: format!(
                                    "token file {} has permissive mode {:04o}; run `chmod 600 {}`",
                                    path.display(),
                                    perm,
                                    path.display()
                                ),
                            });
                        } else {
                            checks.push(DoctorCheck {
                                name: "token_file".to_string(),
                                status: CheckStatus::Pass,
                                detail: format!(
                                    "token file {} readable (mode {:04o})",
                                    path.display(),
                                    perm
                                ),
                            });
                        }
                    }
                    #[cfg(not(unix))]
                    {
                        let _ = meta;
                        checks.push(DoctorCheck {
                            name: "token_file".to_string(),
                            status: CheckStatus::Pass,
                            detail: format!("token file {} readable", path.display()),
                        });
                    }
                }
                (Err(e), _) => {
                    token_failed = true;
                    checks.push(DoctorCheck {
                        name: "token_file".to_string(),
                        status: CheckStatus::Fail,
                        detail: format!(
                            "token file {} invalid/unreadable: {e}",
                            path.display()
                        ),
                    });
                }
                (Ok(_), Err(e)) => {
                    token_failed = true;
                    checks.push(DoctorCheck {
                        name: "token_file".to_string(),
                        status: CheckStatus::Fail,
                        detail: format!(
                            "token file {} invalid/unreadable: {e:#}",
                            path.display()
                        ),
                    });
                }
            }
        } else {
            checks.push(DoctorCheck {
                name: "token_file".to_string(),
                status: CheckStatus::Pass,
                detail: "no auth token configured (unauthenticated LAN mode)".to_string(),
            });
        }
    } else {
        checks.push(DoctorCheck {
            name: "token_file".to_string(),
            status: CheckStatus::Skip,
            detail: "skipped because config failed to load".to_string(),
        });
    }

    // 3. local_toolchain (always runs even if config failed)
    let tc_probe = tokio::task::spawn_blocking(|| {
        let rustc_bin = std::env::var_os("RUSTC")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("rustc"));
        (
            probe_rustc_binary(&rustc_bin),
            detect_glibc_version(),
            probe_native_linker_available(),
        )
    })
    .await;

    let local_tc: Option<DiscoveredToolchain> = match tc_probe {
        Ok((Ok(Some(tc)), glibc, has_cc)) => {
            let commit_prefix = tc
                .info
                .commit_hash
                .get(..8)
                .unwrap_or(&tc.info.commit_hash);
            let glibc_str = glibc
                .map(|g| format!("{}.{}", g.major, g.minor))
                .unwrap_or_else(|| "none".to_string());
            checks.push(DoctorCheck {
                name: "local_toolchain".to_string(),
                status: CheckStatus::Pass,
                detail: format!(
                    "rustc {} ({commit_prefix}), host {}, glibc {glibc_str}, native_cc_linker={has_cc}",
                    tc.info.rustc_release, tc.info.host_triple
                ),
            });
            Some(tc)
        }
        Ok((Ok(None), _, _)) => {
            checks.push(DoctorCheck {
                name: "local_toolchain".to_string(),
                status: CheckStatus::Fail,
                detail: "failed to probe local rustc".to_string(),
            });
            None
        }
        Ok((Err(e), _, _)) => {
            checks.push(DoctorCheck {
                name: "local_toolchain".to_string(),
                status: CheckStatus::Fail,
                detail: format!("failed to probe local rustc: {e:#}"),
            });
            None
        }
        Err(e) => {
            checks.push(DoctorCheck {
                name: "local_toolchain".to_string(),
                status: CheckStatus::Fail,
                detail: format!("failed to probe local rustc: {e}"),
            });
            None
        }
    };

    // 4. coordinator_auth
    let channel_and_whoami = if let Some(ref cfg) = loaded_cfg
        && !token_failed
    {
        let t0 = Instant::now();
        match connect_coordinator_channel(&cfg.client).await {
            Err(e) => {
                checks.push(DoctorCheck {
                    name: "coordinator_auth".to_string(),
                    status: CheckStatus::Fail,
                    detail: format!("coordinator auth/TLS check failed: {e:#}"),
                });
                None
            }
            Ok(ch) => {
                let rpc_res = tokio::time::timeout(
                    Duration::from_secs(10),
                    IdentityServiceClient::new(ch.clone())
                        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                        .who_am_i(WhoAmIRequest {}),
                )
                .await;
                match rpc_res {
                    Err(_) => {
                        checks.push(DoctorCheck {
                            name: "coordinator_auth".to_string(),
                            status: CheckStatus::Fail,
                            detail: "coordinator auth/TLS check failed: WhoAmI timed out after 10s"
                                .to_string(),
                        });
                        None
                    }
                    Ok(Err(e)) => {
                        checks.push(DoctorCheck {
                            name: "coordinator_auth".to_string(),
                            status: CheckStatus::Fail,
                            detail: format!("coordinator auth/TLS check failed: {e}"),
                        });
                        None
                    }
                    Ok(Ok(resp)) => {
                        let resp = resp.into_inner();
                        let rtt_ms = t0.elapsed().as_millis() as u64;
                        let role_res = TokenRole::try_from(resp.role)
                            .map_err(|_| {
                                anyhow::anyhow!("unknown protobuf TokenRole {}", resp.role)
                            })
                            .and_then(AuthRole::from_proto);
                        match role_res {
                            Err(e) => {
                                checks.push(DoctorCheck {
                                    name: "coordinator_auth".to_string(),
                                    status: CheckStatus::Fail,
                                    detail: format!(
                                        "coordinator returned invalid role: {e:#}"
                                    ),
                                });
                                None
                            }
                            Ok(role) => {
                                let tenant = if resp.tenant_id.is_empty() {
                                    "(none)"
                                } else {
                                    resp.tenant_id.as_str()
                                };
                                if resp.suspended {
                                    checks.push(DoctorCheck {
                                        name: "coordinator_auth".to_string(),
                                        status: CheckStatus::Fail,
                                        detail: format!(
                                            "authenticated as tenant {tenant}, but account is suspended (check billing status)"
                                        ),
                                    });
                                    None
                                } else if resp.trial_limit_reached {
                                    checks.push(DoctorCheck {
                                        name: "coordinator_auth".to_string(),
                                        status: CheckStatus::Fail,
                                        detail: format!(
                                            "authenticated as tenant {tenant}, but free trial limit reached (upgrade at https://shardc.dev/dashboard)"
                                        ),
                                    });
                                    None
                                } else {
                                    let now_unix_secs = std::time::SystemTime::now()
                                        .duration_since(std::time::UNIX_EPOCH)
                                        .map(|d| d.as_secs())
                                        .unwrap_or(0);
                                    let mut detail = format!(
                                        "role={}, tenant_id={tenant}, multi_tenant={}, rtt={}ms",
                                        role.as_str(),
                                        resp.multi_tenant,
                                        rtt_ms
                                    );
                                    if let Some(trial_line) = format_trial_status_line(
                                        resp.trial_active_compile_ms,
                                        resp.trial_max_active_compile_ms,
                                        resp.trial_expires_at_unix_secs,
                                        resp.trial_limit_reached,
                                        now_unix_secs,
                                    ) {
                                        detail.push_str(&format!(", trial={trial_line}"));
                                    }
                                    checks.push(DoctorCheck {
                                        name: "coordinator_auth".to_string(),
                                        status: CheckStatus::Pass,
                                        detail,
                                    });
                                    Some((ch, role, resp))
                                }
                            }
                        }
                    }
                }
            }
        }
    } else {
        checks.push(DoctorCheck {
            name: "coordinator_auth".to_string(),
            status: CheckStatus::Skip,
            detail: if loaded_cfg.is_none() {
                "skipped because config failed to load".to_string()
            } else {
                "skipped because token_file check failed".to_string()
            },
        });
        None
    };

    // 5. cluster_workers
    let mut fetched_cluster_status: Option<ClusterStatus> = None;
    if let Some((ref ch, role, _)) = channel_and_whoami {
        if role == AuthRole::Worker {
            checks.push(DoctorCheck {
                name: "cluster_workers".to_string(),
                status: CheckStatus::Skip,
                detail: "skipped for worker role (GetClusterStatus requires client/admin role)"
                    .to_string(),
            });
        } else {
            let status_res = tokio::time::timeout(
                Duration::from_secs(10),
                ExecutionServiceClient::new(ch.clone())
                    .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                    .get_cluster_status(GetClusterStatusRequest {
                        host_triple: local_tc.as_ref().map(|t| t.info.host_triple.clone()),
                    }),
            )
            .await;
            match status_res {
                Err(_) => checks.push(DoctorCheck {
                    name: "cluster_workers".to_string(),
                    status: CheckStatus::Fail,
                    detail: "GetClusterStatus failed: timed out after 10s".to_string(),
                }),
                Ok(Err(e)) => checks.push(DoctorCheck {
                    name: "cluster_workers".to_string(),
                    status: CheckStatus::Fail,
                    detail: format!("GetClusterStatus failed: {e}"),
                }),
                Ok(Ok(resp)) => {
                    let status = resp.into_inner();
                    let total = status.workers.len();
                    if let Some(ref tc) = local_tc {
                        let matching_cores = crate::client::cargo_cmd::matching_cluster_cores(
                            &status,
                            &tc.info.host_triple,
                        );
                        let exact_commit_match = status.workers.iter().any(|w| {
                            w.toolchains.iter().any(|wt| {
                                wt.commit_hash == tc.info.commit_hash
                                    && wt
                                        .target_triples
                                        .iter()
                                        .any(|t| t == &tc.info.host_triple)
                            })
                        });
                        if total == 0 || matching_cores == 0 {
                            checks.push(DoctorCheck {
                                name: "cluster_workers".to_string(),
                                status: CheckStatus::Warn,
                                detail: format!(
                                    "0 matching workers online for {} ({total} total worker(s))",
                                    tc.info.host_triple
                                ),
                            });
                        } else if !exact_commit_match {
                            checks.push(DoctorCheck {
                                name: "cluster_workers".to_string(),
                                status: CheckStatus::Warn,
                                detail: format!(
                                    "{total} worker(s) ({matching_cores} cores) online for {}, but none advertise exact rustc commit {}",
                                    tc.info.host_triple, tc.info.commit_hash
                                ),
                            });
                        } else {
                            checks.push(DoctorCheck {
                                name: "cluster_workers".to_string(),
                                status: CheckStatus::Pass,
                                detail: format!(
                                    "{total} worker(s), {matching_cores} matching core(s) for {} (rustc {} matched)",
                                    tc.info.host_triple, tc.info.rustc_release
                                ),
                            });
                        }
                    } else if total > 0 {
                        checks.push(DoctorCheck {
                            name: "cluster_workers".to_string(),
                            status: CheckStatus::Pass,
                            detail: format!("{total} worker(s) connected"),
                        });
                    } else {
                        checks.push(DoctorCheck {
                            name: "cluster_workers".to_string(),
                            status: CheckStatus::Warn,
                            detail: "0 workers connected".to_string(),
                        });
                    }
                    fetched_cluster_status = Some(status);
                }
            }
        }
    } else {
        checks.push(DoctorCheck {
            name: "cluster_workers".to_string(),
            status: CheckStatus::Skip,
            detail: "skipped because coordinator_auth did not succeed".to_string(),
        });
    }

    // 6. cas_access
    if let Some((ref ch, role, _)) = channel_and_whoami {
        if matches!(role, AuthRole::Worker | AuthRole::Admin) {
            checks.push(DoctorCheck {
                name: "cas_access".to_string(),
                status: CheckStatus::Skip,
                detail: format!(
                    "skipped for {} role (FindMissingBlobs requires tenant/prewarmer/legacy role)",
                    role.as_str()
                ),
            });
        } else {
            let cas_res = tokio::time::timeout(
                Duration::from_secs(10),
                CasServiceClient::new(ch.clone()).find_missing_blobs(FindMissingBlobsRequest {
                    digests: vec![EMPTY_BLAKE3_HEX.to_string()],
                    crates_io_hints: vec![],
                    session_id: String::new(),
                }),
            )
            .await;
            match cas_res {
                Ok(Ok(_)) => checks.push(DoctorCheck {
                    name: "cas_access".to_string(),
                    status: CheckStatus::Pass,
                    detail: "read-only CAS probe succeeded".to_string(),
                }),
                Ok(Err(e)) => checks.push(DoctorCheck {
                    name: "cas_access".to_string(),
                    status: CheckStatus::Fail,
                    detail: format!("CAS FindMissingBlobs failed: {e}"),
                }),
                Err(_) => checks.push(DoctorCheck {
                    name: "cas_access".to_string(),
                    status: CheckStatus::Fail,
                    detail: "CAS FindMissingBlobs failed: timed out after 10s".to_string(),
                }),
            }
        }
    } else {
        checks.push(DoctorCheck {
            name: "cas_access".to_string(),
            status: CheckStatus::Skip,
            detail: "skipped because coordinator_auth did not succeed".to_string(),
        });
    }

    // 7. local_daemon (strictly read-only)
    if let Some(ref cfg) = loaded_cfg {
        checks.push(check_local_daemon(cfg).await);
    } else {
        checks.push(DoctorCheck {
            name: "local_daemon".to_string(),
            status: CheckStatus::Skip,
            detail: "skipped because config failed to load".to_string(),
        });
    }

    // 8. cluster_clippy
    match fetched_cluster_status {
        Some(ref status) => {
            let local_target = local_tc.as_ref().map(|t| t.info.host_triple.as_str());
            let local_commit = local_tc.as_ref().map(|t| t.info.commit_hash.as_str());
            checks.push(evaluate_cluster_clippy_readiness(
                status,
                local_target,
                local_commit,
            ));
        }
        None => checks.push(DoctorCheck {
            name: "cluster_clippy".to_string(),
            status: CheckStatus::Skip,
            detail: "skipped because cluster_workers status was not available".to_string(),
        }),
    }

    // 9-11. macOS readiness checks (gated at runtime so probes compile without dead_code warnings)
    if cfg!(target_os = "macos") {
        checks.push(probe_macos_sdk_check().await);
        checks.push(probe_macos_tools_check().await);
    }
    if cfg!(target_os = "macos")
        || local_tc
            .as_ref()
            .is_some_and(|t| t.info.host_triple == "aarch64-apple-darwin")
    {
        match fetched_cluster_status {
            Some(ref status) => {
                let local_commit = local_tc.as_ref().map(|t| t.info.commit_hash.as_str());
                checks.push(evaluate_macos_cluster_readiness(status, local_commit));
            }
            None => checks.push(DoctorCheck {
                name: "macos_cluster_readiness".to_string(),
                status: CheckStatus::Skip,
                detail: "skipped because cluster_workers status was not available".to_string(),
            }),
        }
    }

    let ok = checks.iter().all(|c| c.status != CheckStatus::Fail);
    let config_present = loaded_cfg.is_some()
        && (explicit_config
            || default_exists
            || opts.coordinator_override.is_some()
            || has_coordinator_env);
    (DoctorResultJson { ok, checks }, loaded_cfg, config_present)
}

/// Collects the standard `shardc doctor` diagnostic report without printing.
pub async fn collect_doctor_report(
    cli_config_path: Option<&Path>,
    opts: &DoctorOptions,
) -> DoctorResultJson {
    collect_doctor_report_inner(cli_config_path, opts).await.0
}

/// Collects `shardc doctor` checks plus agent environment checks (`cargo_shim`, `rustc_wrapper`).
pub async fn collect_doctor_report_with_agent_env(
    cli_config_path: Option<&Path>,
    opts: &DoctorOptions,
) -> DoctorResultJson {
    let (mut report, loaded_cfg, config_present) =
        collect_doctor_report_inner(cli_config_path, opts).await;
    let agent_env = inspect_agent_env(loaded_cfg.as_ref(), config_present);
    report.checks.extend(agent_env.checks);
    report.ok = report.checks.iter().all(|c| c.status != CheckStatus::Fail);
    report
}

/// Runs diagnostic checks and returns exit code `0` (zero `Fail`) or `1` (any `Fail`).
pub async fn run_doctor(
    cli_config_path: Option<&Path>,
    opts: DoctorOptions,
) -> anyhow::Result<i32> {
    let report = collect_doctor_report(cli_config_path, &opts).await;
    let ok = report.ok;

    if opts.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        for c in &report.checks {
            let tag = match c.status {
                CheckStatus::Pass => "PASS",
                CheckStatus::Warn => "WARN",
                CheckStatus::Fail => "FAIL",
                CheckStatus::Skip => "SKIP",
            };
            println!("[{tag}] {}: {}", c.name, c.detail);
        }
    }

    Ok(if ok { 0 } else { 1 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patch_toml_section_keys_preserves_comments_and_other_sections_idempotently() {
        let initial = "\
# Top-level comment
data_dir = \"/var/lib/shardc\"

[client]
# Keep this client comment
coordinator_url = \"http://old.example.com:9876\"
no_cache = false # inline comment

[worker]
coordinator_url = \"http://worker.example.com:9876\"
max_concurrent_jobs = 8
";
        let updates = [
            (
                "coordinator_url",
                TomlPatchValue::String("https://new.example.com:9876".to_string()),
            ),
            (
                "auth_token_file",
                TomlPatchValue::String("/home/user/.config/shardc/token".to_string()),
            ),
            ("no_cache", TomlPatchValue::Bool(true)),
            ("tls_ca_cert", TomlPatchValue::Remove),
        ];

        let once = patch_toml_section_keys(initial, "client", &updates).unwrap();
        assert!(once.contains("# Top-level comment"));
        assert!(once.contains("# Keep this client comment"));
        assert!(once.contains("no_cache = true # inline comment"));
        assert!(once.contains("[worker]\ncoordinator_url = \"http://worker.example.com:9876\""));
        assert!(once.contains("coordinator_url = \"https://new.example.com:9876\""));
        assert!(
            once.contains("auth_token_file = \"/home/user/.config/shardc/token\"")
        );

        let parsed: Config = toml::from_str(&once).unwrap();
        assert_eq!(parsed.client.coordinator_url, "https://new.example.com:9876");
        assert!(parsed.client.no_cache);
        assert_eq!(
            parsed.worker.coordinator_url,
            "http://worker.example.com:9876"
        );

        // Idempotency
        let twice = patch_toml_section_keys(&once, "client", &updates).unwrap();
        assert_eq!(once, twice);
    }

    #[test]
    fn patch_toml_section_keys_handles_spaced_headers_subtables_quoted_keys_and_hash_in_strings() {
        let initial = "\
[ \"client\" ] # header comment
\"coordinator_url\" = \"https://old.example.com#frag\"
'auth_token_file' = '/tmp/old#token'

[client.extra]
foo = \"bar\"
";
        let updates = [
            (
                "coordinator_url",
                TomlPatchValue::String("https://new.example.com#v2".to_string()),
            ),
            ("auth_token_file", TomlPatchValue::Remove),
            ("allow_insecure_http_token", TomlPatchValue::Bool(false)),
        ];

        let patched = patch_toml_section_keys(initial, "client", &updates).unwrap();
        assert!(patched.contains("coordinator_url = \"https://new.example.com#v2\""));
        assert!(!patched.contains("old#token"));
        assert!(patched.contains("allow_insecure_http_token = false"));
        assert!(patched.contains("[client.extra]\nfoo = \"bar\""));

        let val: toml::Value = toml::from_str(&patched).unwrap();
        let client = val.get("client").unwrap().as_table().unwrap();
        assert_eq!(
            client.get("coordinator_url").unwrap().as_str(),
            Some("https://new.example.com#v2")
        );
        assert!(client.get("auth_token_file").is_none());
        assert_eq!(
            client.get("allow_insecure_http_token").unwrap().as_bool(),
            Some(false)
        );
        assert_eq!(
            client
                .get("extra")
                .unwrap()
                .get("foo")
                .unwrap()
                .as_str(),
            Some("bar")
        );

        // Also test array-of-tables [[...]] never matches [client] and terminates [client]
        let aot = "[client]\ncoordinator_url = \"https://old\"\n\n[[client.items]]\nname = \"item1\"\n";
        let aot_patched = patch_toml_section_keys(
            aot,
            "client",
            &[("no_cache", TomlPatchValue::Bool(true))],
        )
        .unwrap();
        assert!(aot_patched.contains(
            "[client]\ncoordinator_url = \"https://old\"\nno_cache = true\n\n[[client.items]]\nname = \"item1\"\n"
        ));
    }

    #[test]
    fn patch_toml_section_keys_handles_multiline_strings_arrays_4_5_quotes_eof_newline_and_noop_remove() {
        let initial = "\
[client]
coordinator_url = \"\"\"
https://old.example.com
[not_a_section]
\"\"\"
tls_ca_cert = \"\"\"a\"\"\"\"\"
exclude_crates = [
  \"foo\",
  \"[still_in_array]\",
]
allow_insecure_http_token = '''
true\\'''

[other]
k = 1";

        let updates = [
            (
                "coordinator_url",
                TomlPatchValue::String("https://clean.example.com".to_string()),
            ),
            ("tls_ca_cert", TomlPatchValue::Remove),
            ("exclude_crates", TomlPatchValue::Remove),
            ("allow_insecure_http_token", TomlPatchValue::Remove),
        ];

        let patched = patch_toml_section_keys(initial, "client", &updates).unwrap();
        assert!(patched.contains("coordinator_url = \"https://clean.example.com\""));
        assert!(!patched.contains("[not_a_section]"));
        assert!(!patched.contains("[still_in_array]"));
        assert!(!patched.contains("tls_ca_cert"));
        assert!(!patched.contains("exclude_crates"));
        assert!(!patched.contains("allow_insecure_http_token"));
        assert!(patched.ends_with("[other]\nk = 1\n"));

        let parsed: toml::Value = toml::from_str(&patched).unwrap();
        assert_eq!(
            parsed["client"]["coordinator_url"].as_str(),
            Some("https://clean.example.com")
        );
        assert_eq!(parsed["other"]["k"].as_integer(), Some(1));

        // EOF without trailing newline when appending a new section
        let no_eof_nl = "[other]\nk = 1";
        let appended = patch_toml_section_keys(
            no_eof_nl,
            "client",
            &[(
                "coordinator_url",
                TomlPatchValue::String("https://x".to_string()),
            )],
        )
        .unwrap();
        assert_eq!(appended, "[other]\nk = 1\n\n[client]\ncoordinator_url = \"https://x\"\n");

        // No-op Remove when section does not exist returns input unchanged
        let noop = patch_toml_section_keys(
            no_eof_nl,
            "client",
            &[("tls_ca_cert", TomlPatchValue::Remove)],
        )
        .unwrap();
        assert_eq!(noop, no_eof_nl);
    }

    #[test]
    fn patch_toml_section_keys_rejects_inline_table_and_dotted_root_keys() {
        let inline_doc = "client = { coordinator_url = \"http://localhost:9876\" }\n";
        let err1 = patch_toml_section_keys(
            inline_doc,
            "client",
            &[(
                "coordinator_url",
                TomlPatchValue::String("https://new".to_string()),
            )],
        )
        .unwrap_err();
        assert!(
            err1.to_string().contains("inline table or dotted key"),
            "unexpected error: {err1:#}"
        );

        let dotted_doc = "client.coordinator_url = \"http://localhost:9876\"\n";
        let err2 = patch_toml_section_keys(
            dotted_doc,
            "client",
            &[(
                "coordinator_url",
                TomlPatchValue::String("https://new".to_string()),
            )],
        )
        .unwrap_err();
        assert!(
            err2.to_string().contains("inline table or dotted key"),
            "unexpected error: {err2:#}"
        );

        // Dotted key inside an unrelated [other] section is NOT rejected
        let other_doc = "[other]\nclient.coordinator_url = \"x\"\n";
        let ok = patch_toml_section_keys(
            other_doc,
            "client",
            &[(
                "coordinator_url",
                TomlPatchValue::String("https://new".to_string()),
            )],
        )
        .unwrap();
        assert!(ok.contains("[client]\ncoordinator_url = \"https://new\"\n"));
    }

    #[test]
    fn atomic_write_file_enforces_0600_parent_0700_and_bare_relative_filename() {
        let tmp = tempfile::tempdir().unwrap();
        let nested_dir = tmp.path().join("private");
        let token_path = nested_dir.join("token");
        atomic_write_file(&token_path, b"secret-token\n", Some(0o600)).unwrap();

        #[cfg(unix)]
        {
            let dir_mode = std::fs::metadata(&nested_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            let file_mode = std::fs::metadata(&token_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(file_mode, 0o600);
        }
        assert_eq!(std::fs::read(&token_path).unwrap(), b"secret-token\n");

        // Overwrite atomically
        atomic_write_file(&token_path, b"rotated-token\n", Some(0o600)).unwrap();
        assert_eq!(std::fs::read(&token_path).unwrap(), b"rotated-token\n");

        // Bare relative filename (no parent directory component)
        struct RemoveOnDrop(PathBuf);
        impl Drop for RemoveOnDrop {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let bare_name = format!(".shardc-atomic-bare-{}.tmp", std::process::id());
        let bare_path = PathBuf::from(&bare_name);
        let _cleanup = RemoveOnDrop(bare_path.clone());
        atomic_write_file(&bare_path, b"bare-contents", Some(0o600)).unwrap();
        assert_eq!(std::fs::read(&bare_path).unwrap(), b"bare-contents");
        #[cfg(unix)]
        {
            let bare_mode = std::fs::metadata(&bare_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(bare_mode, 0o600);
        }
    }

    #[test]
    fn enable_and_disable_patch_config_and_manage_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("config.toml");
        let token_path = tmp.path().join("token");
        let token_str = token_path.to_string_lossy().to_string();
        std::fs::write(
            &cfg_path,
            format!(
                "[client]\ncoordinator_url = \"https://coord.example:9443\"\nauth_token_file = \"{token_str}\"\n"
            ),
        )
        .unwrap();

        let nested_shim_dir = tmp.path().join("nested").join("shims");
        assert!(!nested_shim_dir.exists());

        run_enable(
            Some(&cfg_path),
            EnableOptions {
                shim_dir: Some(nested_shim_dir.clone()),
                no_symlink: false,
                json: false,
            },
        )
        .unwrap();

        let shim_link = nested_shim_dir.join("cargo");
        assert!(shim_link.symlink_metadata().unwrap().file_type().is_symlink());
        let expected_target = std::fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
        assert_eq!(std::fs::read_link(&shim_link).unwrap(), expected_target);

        let enabled_cfg: Config =
            toml::from_str(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
        assert_eq!(enabled_cfg.client.cargo_shim, Some(true));
        assert_eq!(
            enabled_cfg.client.coordinator_url,
            "https://coord.example:9443"
        );
        assert_eq!(enabled_cfg.client.auth_token_file, Some(token_path.clone()));

        run_disable(Some(&cfg_path), false).unwrap();

        let disabled_cfg: Config =
            toml::from_str(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
        assert_eq!(disabled_cfg.client.cargo_shim, Some(false));
        assert_eq!(disabled_cfg.client.coordinator_url, "https://coord.example:9443");
        assert_eq!(disabled_cfg.client.auth_token_file, Some(token_path));
    }

    #[test]
    fn doctor_macos_sdk_tools_and_cluster_readiness_checks() {
        use crate::proto::{ClangToolchainInfo, WorkerSummary};

        // 1. macos_sdk evaluator
        let sdk_pass = evaluate_macos_sdk_status(
            Ok("/Library/Developer/CommandLineTools/SDKs/MacOSX14.5.sdk".to_string()),
            Ok("14.5".to_string()),
        );
        assert_eq!(sdk_pass.name, "macos_sdk");
        assert_eq!(sdk_pass.status, CheckStatus::Pass);

        let sdk_floor_pass = evaluate_macos_sdk_status(
            Ok("/Library/Developer/SDKs/MacOSX13.0.sdk".to_string()),
            Ok("13.0".to_string()),
        );
        assert_eq!(sdk_floor_pass.status, CheckStatus::Pass);

        let sdk_old = evaluate_macos_sdk_status(
            Ok("/Library/Developer/SDKs/MacOSX12.3.sdk".to_string()),
            Ok("12.3".to_string()),
        );
        assert_eq!(sdk_old.status, CheckStatus::Warn);

        let sdk_unparseable = evaluate_macos_sdk_status(
            Ok("/Library/Developer/SDKs/MacOSX.sdk".to_string()),
            Ok("beta-unknown".to_string()),
        );
        assert_eq!(sdk_unparseable.status, CheckStatus::Warn);
        assert!(sdk_unparseable.detail.contains("macOS 13+"));

        let sdk_ver_err = evaluate_macos_sdk_status(
            Ok("/Library/Developer/SDKs/MacOSX.sdk".to_string()),
            Err("xcrun failed".to_string()),
        );
        assert_eq!(sdk_ver_err.status, CheckStatus::Warn);

        let sdk_missing = evaluate_macos_sdk_status(
            Err("xcode-select: error: no developer tools".to_string()),
            Err("skipped".to_string()),
        );
        assert_eq!(sdk_missing.status, CheckStatus::Fail);

        let sdk_empty = evaluate_macos_sdk_status(Ok("   ".to_string()), Ok("14.5".to_string()));
        assert_eq!(sdk_empty.status, CheckStatus::Fail);

        // 2. macos_tools evaluator
        let tools_pass = evaluate_macos_tools_status(true, true, Some("/usr/bin/clang"));
        assert_eq!(tools_pass.name, "macos_tools");
        assert_eq!(tools_pass.status, CheckStatus::Pass);

        let tools_missing = evaluate_macos_tools_status(false, false, Some("   "));
        assert_eq!(tools_missing.status, CheckStatus::Warn);
        assert!(tools_missing.detail.contains("tapi"));
        assert!(tools_missing.detail.contains("codesign"));
        assert!(tools_missing.detail.contains("clang"));

        // 3. macos_cluster_readiness evaluator
        let mk_tc = |commit: &str, darwin_lld: bool, has_darwin_target: bool| ToolchainInfo {
            rustc_release: "1.99.1".to_string(),
            commit_hash: commit.to_string(),
            commit_date: "2026-10-01".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "21.1.8".to_string(),
            target_triples: if has_darwin_target {
                vec![
                    "x86_64-unknown-linux-gnu".to_string(),
                    "aarch64-apple-darwin".to_string(),
                ]
            } else {
                vec!["x86_64-unknown-linux-gnu".to_string()]
            },
            cgu_sharding_supported: true,
            supports_sysroot_lld_linking: true,
            bitcode_sharding_supported: true,
            llvm_targets: vec!["x86_64".to_string(), "aarch64".to_string()],
            parallel_frontend_supported: false,
            cranelift_supported: false,
            supports_darwin_lld_linking: darwin_lld,
            clippy_supported: false,
            rustdoc_supported: false,
        };

        let mk_worker = |id: &str,
                         toolchains: Vec<ToolchainInfo>,
                         tree_bundles: bool,
                         dsymutil: bool,
                         clang_targets: Vec<&str>| WorkerSummary {
            worker_id: id.to_string(),
            cpu_cores: 8,
            max_concurrent_jobs: 8,
            active_jobs: 0,
            toolchains,
            glibc_version: None,
            speed_score: 1.0,
            auto_install_toolchains: false,
            last_heartbeat_ms_ago: 10,
            rtt_ms: 1.0,
            supports_tree_bundles: tree_bundles,
            supports_native_linking: true,
            supports_manifest_dir_mount: true,
            supports_out_dir_mount: true,
            supports_workspace_layout: true,
            clang: if clang_targets.is_empty() {
                None
            } else {
                Some(ClangToolchainInfo {
                    clang_version: "21.1.8".to_string(),
                    version_banner: "clang 21.1.8".to_string(),
                    supported_targets: clang_targets.into_iter().map(String::from).collect(),
                    supported_languages: vec!["c".to_string(), "c++".to_string()],
                })
            },
            supports_darwin_dsymutil: dsymutil,
            supports_darwin_llvm_ar: true,
            sandbox_mode: String::new(),
        };

        // Multi-toolchain worker must be counted at most once per capability.
        let full_status = ClusterStatus {
            workers: vec![mk_worker(
                "w1",
                vec![mk_tc("commit-ok", true, true), mk_tc("commit-ok", true, true)],
                true,
                true,
                vec!["x86_64-unknown-linux-gnu", "aarch64-apple-darwin"],
            )],
            ..Default::default()
        };
        let ready = evaluate_macos_cluster_readiness(&full_status, Some("commit-ok"));
        assert_eq!(ready.name, "macos_cluster_readiness");
        assert_eq!(ready.status, CheckStatus::Pass);
        assert!(
            ready
                .detail
                .contains("stdlib=1, lld=1, dsymutil=1, clang=1"),
            "detail: {}",
            ready.detail
        );

        // Mismatched commit excluded from stdlib/lld/dsymutil (clang is target-based).
        let mismatch = evaluate_macos_cluster_readiness(&full_status, Some("other-commit"));
        assert_eq!(mismatch.status, CheckStatus::Warn);
        assert!(
            mismatch
                .detail
                .contains("stdlib=0, lld=0, dsymutil=0, clang=1"),
            "detail: {}",
            mismatch.detail
        );

        // None / "unknown" commit skips commit check.
        assert_eq!(
            evaluate_macos_cluster_readiness(&full_status, Some("unknown")).status,
            CheckStatus::Pass
        );
        assert_eq!(
            evaluate_macos_cluster_readiness(&full_status, None).status,
            CheckStatus::Pass
        );

        // Partial readiness: dsymutil=0 warns with breakdown.
        let no_dsymutil = ClusterStatus {
            workers: vec![mk_worker(
                "w1",
                vec![mk_tc("commit-ok", true, true)],
                true,
                false,
                vec!["aarch64-apple-darwin"],
            )],
            ..Default::default()
        };
        let partial = evaluate_macos_cluster_readiness(&no_dsymutil, Some("commit-ok"));
        assert_eq!(partial.status, CheckStatus::Warn);
        assert!(
            partial
                .detail
                .contains("stdlib=1, lld=1, dsymutil=0, clang=1"),
            "detail: {}",
            partial.detail
        );
    }

    #[test]
    fn format_trial_status_line_handles_active_expired_and_limit_reached() {
        assert_eq!(format_trial_status_line(0, 0, 0, false, 1_000), None);

        assert_eq!(
            format_trial_status_line(3_600_000, 3_600_000, 10_000, true, 1_000).as_deref(),
            Some("TRIAL LIMIT REACHED — upgrade at https://shardc.dev/dashboard")
        );

        assert_eq!(
            format_trial_status_line(750_000, 3_600_000, 1_000 + 3 * 86_400 - 10, false, 1_000)
                .as_deref(),
            Some("12.5 / 60.0 min used · 3d left")
        );

        assert_eq!(
            format_trial_status_line(900_000, 3_600_000, 900, false, 1_000).as_deref(),
            Some("15.0 / 60.0 min used · expired")
        );

        assert_eq!(
            format_trial_status_line(300_000, 3_600_000, 0, false, 1_000).as_deref(),
            Some("5.0 / 60.0 min used")
        );

        assert_eq!(
            format_trial_status_line(0, 0, 1_000 + 86_400 + 1, false, 1_000).as_deref(),
            Some("2d left")
        );
    }

    #[test]
    fn evaluate_cluster_clippy_readiness_cases() {
        use crate::proto::WorkerSummary;

        let mk_tc = |commit: &str,
                     targets: Vec<&str>,
                     clippy_supported: bool,
                     rustdoc_supported: bool| ToolchainInfo {
            rustc_release: "1.99.1".to_string(),
            commit_hash: commit.to_string(),
            commit_date: "2026-10-01".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "21.1.8".to_string(),
            target_triples: targets.into_iter().map(String::from).collect(),
            cgu_sharding_supported: true,
            supports_sysroot_lld_linking: true,
            bitcode_sharding_supported: true,
            llvm_targets: vec!["x86_64".to_string()],
            parallel_frontend_supported: false,
            cranelift_supported: false,
            supports_darwin_lld_linking: false,
            clippy_supported,
            rustdoc_supported,
        };

        let mk_worker =
            |id: &str, toolchains: Vec<ToolchainInfo>, auto_install: bool| WorkerSummary {
                worker_id: id.to_string(),
                cpu_cores: 8,
                max_concurrent_jobs: 8,
                active_jobs: 0,
                toolchains,
                glibc_version: None,
                speed_score: 1.0,
                auto_install_toolchains: auto_install,
                last_heartbeat_ms_ago: 10,
                rtt_ms: 1.0,
                supports_tree_bundles: true,
                supports_native_linking: true,
                supports_manifest_dir_mount: true,
            supports_out_dir_mount: true,
                supports_workspace_layout: true,
                clang: None,
                supports_darwin_dsymutil: false,
                supports_darwin_llvm_ar: false,
                sandbox_mode: String::new(),
            };

        // 1. Matching worker with clippy_supported = true, rustdoc_supported = true -> Pass
        let status_ready = ClusterStatus {
            workers: vec![mk_worker(
                "w1",
                vec![mk_tc("commit-ok", vec!["x86_64-unknown-linux-gnu"], true, true)],
                false,
            )],
            ..Default::default()
        };
        let check_ready = evaluate_cluster_clippy_readiness(
            &status_ready,
            Some("x86_64-unknown-linux-gnu"),
            Some("commit-ok"),
        );
        assert_eq!(check_ready.name, "cluster_clippy");
        assert_eq!(check_ready.status, CheckStatus::Pass);
        assert!(
            check_ready.detail.contains("clippy=1, rustdoc=1"),
            "detail: {}",
            check_ready.detail
        );

        // 2. 0 clippy workers + supports_auto_install = true (or w.auto_install_toolchains = true) -> Pass
        let status_cluster_auto = ClusterStatus {
            workers: vec![mk_worker(
                "w1",
                vec![mk_tc("commit-ok", vec!["x86_64-unknown-linux-gnu"], false, true)],
                false,
            )],
            supports_auto_install: true,
            ..Default::default()
        };
        let check_cluster_auto = evaluate_cluster_clippy_readiness(
            &status_cluster_auto,
            Some("x86_64-unknown-linux-gnu"),
            Some("commit-ok"),
        );
        assert_eq!(check_cluster_auto.status, CheckStatus::Pass);
        assert!(
            check_cluster_auto.detail.contains("auto_install=true"),
            "detail: {}",
            check_cluster_auto.detail
        );

        let status_worker_auto = ClusterStatus {
            workers: vec![mk_worker(
                "w1",
                vec![mk_tc("commit-ok", vec!["x86_64-unknown-linux-gnu"], false, false)],
                true,
            )],
            supports_auto_install: false,
            ..Default::default()
        };
        let check_worker_auto = evaluate_cluster_clippy_readiness(
            &status_worker_auto,
            Some("x86_64-unknown-linux-gnu"),
            Some("commit-ok"),
        );
        assert_eq!(check_worker_auto.status, CheckStatus::Pass);
        assert!(
            check_worker_auto.detail.contains("auto_install=true"),
            "detail: {}",
            check_worker_auto.detail
        );

        // 3. 0 clippy workers + no auto-install -> Warn
        let status_no_clippy = ClusterStatus {
            workers: vec![mk_worker(
                "w1",
                vec![mk_tc("commit-ok", vec!["x86_64-unknown-linux-gnu"], false, false)],
                false,
            )],
            supports_auto_install: false,
            ..Default::default()
        };
        let check_no_clippy = evaluate_cluster_clippy_readiness(
            &status_no_clippy,
            Some("x86_64-unknown-linux-gnu"),
            Some("commit-ok"),
        );
        assert_eq!(check_no_clippy.status, CheckStatus::Warn);
        assert!(
            check_no_clippy.detail.contains("clippy=0")
                && check_no_clippy.detail.contains("auto_install=false"),
            "detail: {}",
            check_no_clippy.detail
        );

        // 4. Worker with clippy_supported = true for a different commit hash or target triple -> Warn (clippy=0)
        let check_diff_commit = evaluate_cluster_clippy_readiness(
            &status_ready,
            Some("x86_64-unknown-linux-gnu"),
            Some("other-commit"),
        );
        assert_eq!(check_diff_commit.status, CheckStatus::Warn);
        assert!(
            check_diff_commit.detail.contains("clippy=0"),
            "detail: {}",
            check_diff_commit.detail
        );

        let check_diff_target = evaluate_cluster_clippy_readiness(
            &status_ready,
            Some("aarch64-unknown-linux-gnu"),
            Some("commit-ok"),
        );
        assert_eq!(check_diff_target.status, CheckStatus::Warn);
        assert!(
            check_diff_target.detail.contains("clippy=0"),
            "detail: {}",
            check_diff_target.detail
        );

        // 5. local_commit_hash = Some("unknown") matches by target triple alone -> Pass
        let check_unknown_commit = evaluate_cluster_clippy_readiness(
            &status_ready,
            Some("x86_64-unknown-linux-gnu"),
            Some("unknown"),
        );
        assert_eq!(check_unknown_commit.status, CheckStatus::Pass);
        assert!(
            check_unknown_commit.detail.contains("clippy=1, rustdoc=1"),
            "detail: {}",
            check_unknown_commit.detail
        );
    }

    #[test]
    fn evaluate_agent_env_detects_passthrough_precedence_and_raw_rustc_wrapper() {
        let base = AgentEnvFacts {
            config_present: true,
            client_disabled: false,
            cargo_shim_disabled_in_config: false,
            shim_symlink_exists: true,
            first_cargo_matches_self: true,
            first_cargo_path: Some("/home/user/.shardc/shims/cargo".to_string()),
            shim_dir_path: Some("/home/user/.shardc/shims".to_string()),
            raw_rustc_wrapper_vars: Vec::new(),
        };

        // 1. Active shim, no raw RUSTC_WRAPPER -> both Pass
        let active = evaluate_agent_env(&base);
        assert!(active.cargo_shim_active);
        assert_eq!(active.rustc_wrapper_warning, None);
        assert_eq!(active.checks[0].name, "cargo_shim");
        assert_eq!(active.checks[0].status, CheckStatus::Pass);
        assert_eq!(active.checks[1].name, "rustc_wrapper");
        assert_eq!(active.checks[1].status, CheckStatus::Pass);

        // 2. Unconfigured passthrough -> Warn
        let passthrough = evaluate_agent_env(&AgentEnvFacts {
            config_present: false,
            ..base.clone()
        });
        assert!(!passthrough.cargo_shim_active);
        assert_eq!(passthrough.checks[0].status, CheckStatus::Warn);
        assert!(passthrough.checks[0].detail.contains("passthrough"));

        // 3. Disabled in config -> Warn
        let disabled = evaluate_agent_env(&AgentEnvFacts {
            cargo_shim_disabled_in_config: true,
            ..base.clone()
        });
        assert!(!disabled.cargo_shim_active);
        assert_eq!(disabled.checks[0].status, CheckStatus::Warn);
        assert!(disabled.checks[0].detail.contains("disabled in config"));

        let client_disabled = evaluate_agent_env(&AgentEnvFacts {
            client_disabled: true,
            ..base.clone()
        });
        assert!(!client_disabled.cargo_shim_active);
        assert_eq!(client_disabled.checks[0].status, CheckStatus::Warn);

        // 4. Shadowed PATH -> Warn
        let shadowed = evaluate_agent_env(&AgentEnvFacts {
            first_cargo_matches_self: false,
            first_cargo_path: Some("/usr/local/cargo/bin/cargo".to_string()),
            ..base.clone()
        });
        assert!(!shadowed.cargo_shim_active);
        assert_eq!(shadowed.checks[0].status, CheckStatus::Warn);
        assert!(shadowed.checks[0].detail.contains("precedes it on PATH"));

        // 5. No shim installed -> Warn
        let missing = evaluate_agent_env(&AgentEnvFacts {
            shim_symlink_exists: false,
            first_cargo_matches_self: false,
            first_cargo_path: Some("/usr/bin/cargo".to_string()),
            ..base.clone()
        });
        assert!(!missing.cargo_shim_active);
        assert_eq!(missing.checks[0].status, CheckStatus::Warn);
        assert!(missing.checks[0].detail.contains("not installed"));

        // 6. Raw RUSTC_WRAPPER / CARGO_BUILD_RUSTC_WRAPPER -> Warn
        let with_wrapper = evaluate_agent_env(&AgentEnvFacts {
            raw_rustc_wrapper_vars: vec![
                ("RUSTC_WRAPPER".to_string(), "shardc".to_string()),
                (
                    "CARGO_BUILD_RUSTC_WRAPPER".to_string(),
                    "/usr/local/bin/shardc".to_string(),
                ),
            ],
            ..base
        });
        assert!(with_wrapper.rustc_wrapper_warning.is_some());
        assert_eq!(with_wrapper.checks[1].status, CheckStatus::Warn);
        let warn_msg = with_wrapper.rustc_wrapper_warning.as_deref().unwrap();
        assert!(warn_msg.contains("RUSTC_WRAPPER=shardc"));
        assert!(warn_msg.contains("CARGO_BUILD_RUSTC_WRAPPER=/usr/local/bin/shardc"));
    }

    #[test]
    fn resolve_login_coordinator_url_defaults_to_cloud_and_respects_overrides() {
        let local_default = ClientConfig::default().coordinator_url;

        // No CLI, no env, no config -> production shardc Cloud URL without prompting
        assert_eq!(
            resolve_login_coordinator_url(None, None, None, &local_default),
            DEFAULT_CLOUD_COORDINATOR_URL
        );

        // Local default URL in config + whitespace CLI/env -> still falls back to cloud URL
        assert_eq!(
            resolve_login_coordinator_url(
                Some("   "),
                Some(""),
                Some(&local_default),
                &local_default
            ),
            DEFAULT_CLOUD_COORDINATOR_URL
        );

        // Non-default URL in config file (self-hosted) -> preserved
        assert_eq!(
            resolve_login_coordinator_url(
                None,
                None,
                Some("https://build.internal:9876"),
                &local_default
            ),
            "https://build.internal:9876"
        );

        // SHARDC_COORDINATOR env overrides config file
        assert_eq!(
            resolve_login_coordinator_url(
                None,
                Some(" https://env.example:9876 "),
                Some("https://build.internal:9876"),
                &local_default
            ),
            "https://env.example:9876"
        );

        // Explicit --coordinator overrides everything
        assert_eq!(
            resolve_login_coordinator_url(
                Some(" https://cli.example:9876 "),
                Some("https://env.example:9876"),
                Some("https://build.internal:9876"),
                &local_default
            ),
            "https://cli.example:9876"
        );
    }

    #[test]
    fn login_ui_helpers_format_banner_and_cluster_summary() {
        assert!(is_cloud_coordinator_url(DEFAULT_CLOUD_COORDINATOR_URL));
        assert!(is_cloud_coordinator_url("https://build.shardc.dev:9876/"));
        assert!(!is_cloud_coordinator_url("https://build.internal:9876"));

        assert_eq!(
            coordinator_display_host("https://build.shardc.dev:9876/"),
            "build.shardc.dev:9876"
        );

        let plain = CliStyle::for_tty(false);
        let banner = render_login_banner("Connect to shardc Cloud", &plain);
        let lines: Vec<&str> = banner.lines().collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0].chars().count(), lines[1].chars().count());
        assert_eq!(lines[0].chars().count(), lines[2].chars().count());
        assert!(lines[1].contains("shardc login · Connect to shardc Cloud"));

        let pro = crate::proto::TenantQuotasProto {
            fair_share_weight: 4,
            max_concurrent_jobs: 128,
            max_private_cas_bytes: 100 * 1024 * 1024 * 1024,
            max_session_pin_bytes: 0,
            max_active_compile_ms: None,
            trial_expires_at_unix_secs: None,
        };
        assert_eq!(
            format_login_cluster_summary(&pro),
            "128 cloud CPUs · 100 GiB private CAS · 4x priority"
        );

        let starter = crate::proto::TenantQuotasProto {
            fair_share_weight: 1,
            max_concurrent_jobs: 32,
            max_private_cas_bytes: 20 * 1024 * 1024 * 1024,
            max_session_pin_bytes: 0,
            max_active_compile_ms: None,
            trial_expires_at_unix_secs: None,
        };
        assert_eq!(
            format_login_cluster_summary(&starter),
            "32 cloud CPUs · 20 GiB private CAS"
        );
    }
}
