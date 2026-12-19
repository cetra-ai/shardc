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
use crate::proto::identity_service_client::IdentityServiceClient;
use crate::proto::{MAX_GRPC_MESSAGE_BYTES, TokenRole, WhoAmIRequest};
use crate::transport::{AuthTokenSecret, is_https_url, load_auth_token_file};
use crate::toolchain::{detect_glibc_version, probe_rustc_binary_in_dir};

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
    #[cfg(not(unix))]
    let _ = mode;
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

#[cfg(windows)]
struct ConsoleEchoGuard {
    handle: windows_sys::Win32::Foundation::HANDLE,
    orig_mode: u32,
}

#[cfg(windows)]
impl Drop for ConsoleEchoGuard {
    fn drop(&mut self) {
        // SAFETY: `self.handle` is a valid console input handle whose mode was queried on entry.
        unsafe {
            windows_sys::Win32::System::Console::SetConsoleMode(self.handle, self.orig_mode);
        }
    }
}

const CLOUD_TOKENS_URL: &str = "https://shardc.dev/dashboard#tokens";
const CLOUD_BILLING_URL: &str = "https://shardc.dev/dashboard#billing";

pub(crate) struct CliStyle {
    pub(crate) reset: &'static str,
    pub(crate) bold: &'static str,
    pub(crate) dim: &'static str,
    pub(crate) orange: &'static str,
    pub(crate) green: &'static str,
    pub(crate) cyan: &'static str,
    pub(crate) yellow: &'static str,
    pub(crate) red: &'static str,
    pub(crate) pill_ready: &'static str,
    pub(crate) pill_warn: &'static str,
    pub(crate) pill_fail: &'static str,
    pub(crate) pill_info: &'static str,
}

impl CliStyle {
    pub(crate) fn for_color(color: bool) -> Self {
        if color {
            Self {
                reset: "\x1b[0m",
                bold: "\x1b[1m",
                dim: "\x1b[2m",
                orange: "\x1b[38;5;208m",
                green: "\x1b[1;32m",
                cyan: "\x1b[36m",
                yellow: "\x1b[1;33m",
                red: "\x1b[1;31m",
                pill_ready: "\x1b[1;7;32m",
                pill_warn: "\x1b[1;7;33m",
                pill_fail: "\x1b[1;7;31m",
                pill_info: "\x1b[1;7;36m",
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
                red: "",
                pill_ready: "",
                pill_warn: "",
                pill_fail: "",
                pill_info: "",
            }
        }
    }

    pub(crate) fn for_tty(is_tty: bool) -> Self {
        let color = is_tty
            && std::env::var_os("NO_COLOR").is_none()
            && std::env::var("TERM").ok().as_deref() != Some("dumb");
        Self::for_color(color)
    }
}

pub(crate) fn is_cloud_coordinator_url(url: &str) -> bool {
    let trimmed = url.trim().trim_end_matches('/');
    trimmed.eq_ignore_ascii_case(DEFAULT_CLOUD_COORDINATOR_URL)
        || trimmed.to_ascii_lowercase().contains("build.shardc.dev")
}

pub(crate) fn coordinator_display_host(url: &str) -> &str {
    url.trim()
        .strip_prefix("https://")
        .or_else(|| url.trim().strip_prefix("http://"))
        .unwrap_or(url.trim())
        .trim_end_matches('/')
}

fn pretty_display_path(path: &Path) -> String {
    if let Some(home) = std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .or_else(|| std::env::var_os("USERPROFILE").filter(|h| !h.is_empty()))
    {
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

pub(crate) fn format_cas_gib(bytes: u64) -> String {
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

pub(crate) fn render_cli_banner(title: &str, title_suffix: &str, style: &CliStyle) -> String {
    let plain_len = title.chars().count() + " · ".chars().count() + title_suffix.chars().count();
    let inner_width = (plain_len + 4).max(55);
    let pad = inner_width.saturating_sub(plain_len + 2);
    let rule = "─".repeat(inner_width);
    let spaces = " ".repeat(pad);
    format!(
        "{o}╭{rule}╮{r}\n{o}│{r}  {b}{o}{title}{r} {d}· {title_suffix}{r}{spaces}{o}│{r}\n{o}╰{rule}╯{r}",
        o = style.orange,
        b = style.bold,
        d = style.dim,
        r = style.reset,
    )
}

/// Renders the unified rounded-orange CLI card banner shared by `shardc status` and `shardc doctor`:
/// ```text
/// ╭────────────────────────────────────────────────────────────────────────────╮
/// │  ◆ shardc doctor v0.3.5                                            1 WARN  │
/// │  rustc 1.101.0-nightly (1c3a6506) · x86_64-unknown-linux-gnu · glibc 2.43  │
/// ╰────────────────────────────────────────────────────────────────────────────╯
/// ```
pub(crate) fn render_cli_card_banner(
    title: &str,
    version: &str,
    pill_plain: &str,
    pill_styled: &str,
    subtitle: Option<&str>,
    target_width: usize,
    style: &CliStyle,
) -> String {
    let left_plain = if version.is_empty() {
        format!("◆ {title}")
    } else {
        format!("◆ {title} v{version}")
    };
    let left_styled = if version.is_empty() {
        format!(
            "{b}{o}◆ {title}{r}",
            b = style.bold,
            o = style.orange,
            r = style.reset
        )
    } else {
        format!(
            "{b}{o}◆ {title}{r} {d}v{version}{r}",
            b = style.bold,
            o = style.orange,
            d = style.dim,
            r = style.reset
        )
    };
    let line1_min_inner = 2 + left_plain.chars().count() + 2 + pill_plain.chars().count() + 2;
    let line2_min_inner = subtitle
        .filter(|s| !s.is_empty())
        .map_or(0, |s| 2 + s.chars().count() + 2);
    let inner_width = target_width
        .saturating_sub(2)
        .max(line1_min_inner)
        .max(line2_min_inner);
    let rule = "─".repeat(inner_width);
    let gap = inner_width.saturating_sub(2 + left_plain.chars().count() + pill_plain.chars().count() + 2);

    let mut out = format!(
        "{o}╭{rule}╮{r}\n{o}│{r}  {left_styled}{spaces}{pill_styled}  {o}│{r}",
        o = style.orange,
        r = style.reset,
        spaces = " ".repeat(gap),
    );
    if let Some(sub) = subtitle.filter(|s| !s.is_empty()) {
        let sub_pad = inner_width.saturating_sub(2 + sub.chars().count() + 2);
        out.push_str(&format!(
            "\n{o}│{r}  {d}{sub}{r}{sub_spaces}  {o}│{r}",
            o = style.orange,
            d = style.dim,
            r = style.reset,
            sub_spaces = " ".repeat(sub_pad),
        ));
    }
    out.push_str(&format!(
        "\n{o}╰{rule}╯{r}",
        o = style.orange,
        r = style.reset,
    ));
    out
}

fn render_login_banner(title_suffix: &str, style: &CliStyle) -> String {
    render_cli_banner("shardc login", title_suffix, style)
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

    #[cfg(windows)]
    let _echo_guard = {
        use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        use windows_sys::Win32::System::Console::{
            ENABLE_ECHO_INPUT, GetConsoleMode, GetStdHandle, STD_INPUT_HANDLE, SetConsoleMode,
        };
        // SAFETY: `GetStdHandle` queries the standard input handle for this process.
        let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
        if !handle.is_null() && handle != INVALID_HANDLE_VALUE {
            let mut orig_mode: u32 = 0;
            // SAFETY: `handle` is valid and non-null, and `orig_mode` is stack-allocated.
            if unsafe { GetConsoleMode(handle, &mut orig_mode) } != 0 {
                // SAFETY: `handle` is a valid Win32 console input handle.
                if unsafe { SetConsoleMode(handle, orig_mode & !ENABLE_ECHO_INPUT) } == 0 {
                    return Err(std::io::Error::last_os_error())
                        .context("failed to disable console echo for masked token input");
                }
                Some(ConsoleEchoGuard { handle, orig_mode })
            } else {
                None
            }
        } else {
            None
        }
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

pub(crate) fn is_executable_file(path: &Path) -> bool {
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

pub(crate) fn first_executable_cargo_on_path(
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
        let cand = crate::client::classify::lexical_normalize(
            &base.join(crate::platform::exe_name("cargo")),
        );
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
        let bin_dir = Config::load(cli_config_path)
            .map(|c| c.client_bin_dir())
            .unwrap_or_else(|_| shim_dir.clone());
        let current_exe = crate::client::cargo_cmd::resolve_canonical_shardc_exe(&bin_dir)?;
        let link_path =
            crate::client::cargo_cmd::ensure_cargo_shim_symlink(&shim_dir, &current_exe)?;
        let path_env = std::env::var_os("PATH");
        let first_cargo = first_executable_cargo_on_path(&cwd, path_env.as_deref());
        let is_on_path = first_cargo.as_deref().is_some_and(|p| {
            let canon_match = crate::platform::canonicalize_clean(p)
                .ok()
                .zip(crate::platform::canonicalize_clean(&current_exe).ok())
                .is_some_and(|(a, b)| a == b);
            canon_match
                || (cfg!(not(unix))
                    && crate::platform::files_match_by_identity_or_hash(p, &current_exe))
        });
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
                #[cfg(windows)]
                println!(
                    "Note: {} is not first on PATH; prepend it to your User Path in PowerShell: `[Environment]::SetEnvironmentVariable('Path', '{};' + [Environment]::GetEnvironmentVariable('Path', 'User'), 'User')`",
                    dir.display(),
                    dir.display()
                );
                #[cfg(not(windows))]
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
        if (crate::client::ipc::is_windows_named_pipe_path(&sock)
            || std::fs::symlink_metadata(&sock).is_ok())
            && let Ok(Ok(())) = tokio::time::timeout(
                Duration::from_secs(6),
                DaemonClient::for_socket(sock.clone()).shutdown(),
            )
            .await
        {
            let deadline = Instant::now() + Duration::from_secs(2);
            while crate::client::ipc::IpcStream::connect(&sock).await.is_ok() {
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
        let shim_path = Config::default_shim_dir().map(|d| d.join(crate::platform::exe_name("cargo")));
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

pub(crate) fn rustflags_mentions_custom_linker(val: &toml::Value) -> bool {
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
        let data_dir = tmp.path().join("data");
        let token_path = tmp.path().join("token");
        let data_dir_toml = serde_json::to_string(&data_dir.to_string_lossy().as_ref()).unwrap();
        let token_toml = serde_json::to_string(&token_path.to_string_lossy().as_ref()).unwrap();
        std::fs::write(
            &cfg_path,
            format!(
                "data_dir = {data_dir_toml}\n\n[client]\ncoordinator_url = \"https://coord.example:9443\"\nauth_token_file = {token_toml}\n"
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

        let shim_link = nested_shim_dir.join(crate::platform::exe_name("cargo"));
        let expected_target =
            crate::platform::canonicalize_clean(&std::env::current_exe().unwrap()).unwrap();
        #[cfg(unix)]
        {
            assert!(shim_link.symlink_metadata().unwrap().file_type().is_symlink());
            assert_eq!(std::fs::read_link(&shim_link).unwrap(), expected_target);
        }
        #[cfg(not(unix))]
        {
            assert!(shim_link.symlink_metadata().unwrap().file_type().is_file());
            assert!(crate::platform::files_match_by_identity_or_hash(
                &shim_link,
                &expected_target
            ));
        }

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
