use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::client::classify::lexical_normalize;
use crate::proto::{CANONICAL_PREFIX, EnvVar};

const MAX_ENV_SCAN_FILES: usize = 4096;
const MAX_ENV_SCAN_BYTES: usize = 32 * 1024 * 1024;
const MAX_CARGO_CONFIG_BYTES: u64 = 256 * 1024;
const MAX_ENV_KEY_LEN: usize = 128;
const MAX_NON_LITERAL_MACRO_SPAN_BYTES: usize = 256;

/// Looks up `key` in `env` using an O(1) exact lookup first, then an ASCII
/// case-insensitive scan. Used for known system/tool keys (`PATH`, `HOME`,
/// `USERPROFILE`, `CARGO_HOME`, `RUSTUP_HOME`, `RUSTUP_TOOLCHAIN`, `CLIPPY_CONF_DIR`).
pub fn get_env_case_insensitive<'a>(
    env: &'a HashMap<String, String>,
    key: &str,
) -> Option<&'a String> {
    env.get(key).or_else(|| {
        env.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v)
    })
}

/// Looks up `key` in `env` using Windows case-insensitive semantics when
/// `cfg!(windows)` and exact case-sensitive semantics on Unix.
pub fn get_env_for_platform<'a>(
    env: &'a HashMap<String, String>,
    key: &str,
) -> Option<&'a String> {
    if cfg!(windows) {
        get_env_case_insensitive(env, key)
    } else {
        env.get(key)
    }
}

/// Returns `true` if `key` is unconditionally excluded from remote forwarding,
/// even when listed in `client.forward_env`.
pub fn is_hard_denied_env(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CARGO_MAKEFLAGS"
            | "MAKEFLAGS"
            | "MFLAGS"
            | "LD_LIBRARY_PATH"
            | "SHARDC_AUTH_TOKEN"
            | "SHARDC_BUILD_ID"
            | "SHARDC_HYDRATION_RUN_ID"
            | "RUSTDOC"
            | "RUSTDOCFLAGS"
    ) || upper.starts_with("RUSTDOC_")
}

/// Returns `true` if `key` looks like a secret, credential, or connection string
/// that must never be automatically forwarded without explicit `client.forward_env` opt-in.
pub fn is_secret_env(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    if upper.starts_with("CARGO_BIN_EXE_")
        || upper == "CARGO_TARGET_TMPDIR"
        || is_allowlisted_cargo_env(&upper)
    {
        return false;
    }

    const PREFIXES: &[&str] = &[
        "AWS_",
        "GCP_",
        "AZURE_",
        "SSH_",
        "GPG_",
        "SECRET_",
        "SECRETS_",
        "TOKEN_",
        "TOKENS_",
        "PASSWORD_",
        "PASSWORDS_",
        "PASSWD_",
        "PRIVATE_KEY_",
        "PRIVATE_KEYS_",
        "API_KEY_",
        "API_KEYS_",
        "CREDENTIAL_",
        "CREDENTIALS_",
        "AUTH_",
    ];
    if PREFIXES.iter().any(|p| upper.starts_with(p)) {
        return true;
    }

    const EXACT: &[&str] = &[
        "GOOGLE_APPLICATION_CREDENTIALS",
        "DATABASE_URL",
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "GITLAB_TOKEN",
        "NPM_TOKEN",
        "CARGO_REGISTRY_TOKEN",
        "SECRET",
        "TOKEN",
        "PASSWORD",
        "PASSWD",
        "API_KEY",
        "PRIVATE_KEY",
        "CREDENTIAL",
        "AUTH",
    ];
    if EXACT.contains(&upper.as_str()) {
        return true;
    }

    const SUBSTRINGS: &[&str] = &[
        "_SECRET",
        "_TOKEN",
        "_PASSWORD",
        "_PASSWD",
        "_PRIVATE_KEY",
        "_API_KEY",
        "_CREDENTIAL",
        "_AUTH",
        "_DATABASE_URL",
    ];
    SUBSTRINGS.iter().any(|s| upper.contains(s))
}

/// Returns `true` if `key` is volatile host/session noise that varies across
/// client machines and must never be auto-forwarded.
pub fn is_host_noise_env(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    if upper.starts_with("CARGO_BIN_EXE_")
        || upper == "CARGO_TARGET_TMPDIR"
        || is_allowlisted_cargo_env(&upper)
    {
        return false;
    }

    if matches!(
        upper.as_str(),
        "PATH"
            | "HOME"
            | "USER"
            | "LOGNAME"
            | "SHELL"
            | "TERM"
            | "PWD"
            | "OLDPWD"
            | "SHLVL"
            | "TMPDIR"
            | "TEMP"
            | "TMP"
            | "DISPLAY"
            | "WAYLAND_DISPLAY"
            | "LANG"
            | "LS_COLORS"
            | "COLORTERM"
            | "RUSTUP_HOME"
            | "CARGO_HOME"
            | "CARGO"
            | "RUSTC"
            | "RUSTC_WRAPPER"
            | "RUSTC_WORKSPACE_WRAPPER"
            | "EDITOR"
            | "VISUAL"
            | "PAGER"
            | "HOSTNAME"
            | "MAIL"
            | "WINDOWID"
            | "USERPROFILE"
            | "APPDATA"
            | "LOCALAPPDATA"
            | "COMPUTERNAME"
            | "USERNAME"
            | "USERDOMAIN"
            | "USERDOMAIN_ROAMINGPROFILE"
            | "SESSIONNAME"
            | "LOGONSERVER"
            | "COMSPEC"
            | "PATHEXT"
            | "WINDIR"
            | "SYSTEMROOT"
            | "SYSTEMDRIVE"
            | "HOMEDRIVE"
            | "HOMEPATH"
            | "PSMODULEPATH"
            | "WT_SESSION"
            | "WT_PROFILE_ID"
            | "NUMBER_OF_PROCESSORS"
            | "OS"
            | "PROGRAMFILES"
            | "PROGRAMFILES(X86)"
            | "PROGRAMW6432"
            | "PROGRAMDATA"
            | "COMMONPROGRAMFILES"
            | "COMMONPROGRAMFILES(X86)"
            | "COMMONPROGRAMW6432"
            | "PUBLIC"
            | "ALLUSERSPROFILE"
            | "VCINSTALLDIR"
            | "VSINSTALLDIR"
            | "VCTOOLSINSTALLDIR"
            | "WINDOWSSDKDIR"
            | "WINDOWSSDKVERSION"
            | "WINDOWSSDKLIBVERSION"
            | "INCLUDE"
            | "LIB"
            | "LIBPATH"
            | "PROMPT"
            | "CHOCOLATEYINSTALL"
            | "SCOOP"
            | "MSYSTEM"
    ) {
        return true;
    }

    const PREFIXES: &[&str] = &[
        "XDG_",
        "DBUS_",
        "LC_",
        "LD_",
        "DYLD_",
        "TMUX",
        "VSCODE_",
        "KITTY_",
        "ANTIGRAVITY_",
        "TERM_",
        "SHARDC_",
        "PROCESSOR_",
        "VSCMD_",
        "VS140",
        "VS150",
        "VS160",
        "VS170",
    ];
    PREFIXES.iter().any(|p| upper.starts_with(p))
}

/// Returns `true` if `key` may be automatically forwarded when discovered by
/// M8g's 4-layer compile-time env discovery.
pub fn is_auto_forward_allowed_env(key: &str) -> bool {
    !is_hard_denied_env(key) && !is_secret_env(key) && !is_host_noise_env(key)
}

fn is_allowlisted_cargo_env(key: &str) -> bool {
    matches!(
        key,
        "CARGO_CRATE_NAME"
            | "CARGO_BIN_NAME"
            | "CARGO_MANIFEST_DIR"
            | "CARGO_MANIFEST_PATH"
            | "CARGO_MANIFEST_LINKS"
            | "CARGO_PRIMARY_PACKAGE"
            | "OUT_DIR"
            | "RUSTC_BOOTSTRAP"
    ) || key.starts_with("CARGO_PKG_")
        || key.starts_with("CARGO_FEATURE_")
        || key.starts_with("CARGO_CFG_")
}

fn is_on_demand_cargo_test_env(key: &str) -> bool {
    key == "CARGO_TARGET_TMPDIR" || key.starts_with("CARGO_BIN_EXE_")
}

fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_ident_boundary(bytes: &[u8], idx: usize) -> bool {
    idx == 0 || !is_ident_continue(bytes[idx - 1])
}

fn utf8_char_len(first: u8) -> Option<usize> {
    match first {
        0x00..=0x7f => Some(1),
        0xc2..=0xdf => Some(2),
        0xe0..=0xef => Some(3),
        0xf0..=0xf4 => Some(4),
        _ => None,
    }
}

fn decode_utf8_char(bytes: &[u8]) -> Option<char> {
    let first = *bytes.first()?;
    let len = utf8_char_len(first)?;
    let slice = bytes.get(..len)?;
    std::str::from_utf8(slice).ok()?.chars().next()
}

/// Attempts to skip a Rust character or byte-character literal starting at `quote_idx`
/// (which points at the opening `'`), without misclassifying lifetimes like `'a` or `'static`.
/// Returns the byte index immediately after the closing `'` on match.
fn try_skip_char_literal(bytes: &[u8], quote_idx: usize) -> Option<usize> {
    let next = *bytes.get(quote_idx + 1)?;
    if next == b'\\' {
        let escaped = *bytes.get(quote_idx + 2)?;
        if matches!(escaped, b'\n' | b'\r') {
            return None;
        }
        let search_end = (quote_idx + 16).min(bytes.len());
        for (offset, &b) in bytes[quote_idx + 3..search_end].iter().enumerate() {
            if matches!(b, b'\n' | b'\r') {
                return None;
            }
            if b == b'\'' {
                return Some(quote_idx + 3 + offset + 1);
            }
        }
        return None;
    }

    if matches!(next, b'\n' | b'\r' | b'\'') {
        return None;
    }
    let ch_len = utf8_char_len(next)?;
    let close_idx = quote_idx + 1 + ch_len;
    if close_idx >= bytes.len() || bytes[close_idx] != b'\'' {
        return None;
    }
    std::str::from_utf8(&bytes[quote_idx + 1..close_idx]).ok()?;
    Some(close_idx + 1)
}

/// Attempts to skip a Rust raw string literal (`r"..."`, `r#"..."#`, `br"..."`, `cr"..."`)
/// starting at `idx` (already verified at an identifier boundary).
/// Returns `Some(next_idx)` only when `n >= 0` `#` bytes are immediately followed by `"`,
/// leaving raw identifiers like `r#type` untouched.
fn try_skip_raw_string_literal(bytes: &[u8], idx: usize) -> Option<usize> {
    let prefix_len = if bytes[idx..].starts_with(b"br") || bytes[idx..].starts_with(b"cr") {
        2
    } else if bytes[idx] == b'r' {
        1
    } else {
        return None;
    };

    let mut j = idx + prefix_len;
    while j < bytes.len() && bytes[j] == b'#' {
        j += 1;
    }
    if bytes.get(j) != Some(&b'"') {
        return None;
    }
    let hashes = j - (idx + prefix_len);
    let mut k = j + 1;
    while k < bytes.len() {
        if bytes[k] == b'"' {
            let after_q = k + 1;
            if after_q + hashes <= bytes.len()
                && bytes[after_q..after_q + hashes].iter().all(|&b| b == b'#')
            {
                return Some(after_q + hashes);
            }
        }
        k += 1;
    }
    Some(bytes.len())
}

fn skip_normal_string_literal(bytes: &[u8], open_quote_idx: usize) -> usize {
    let mut k = open_quote_idx + 1;
    while k < bytes.len() {
        if bytes[k] == b'\\' {
            k += 2;
        } else if bytes[k] == b'"' {
            return k + 1;
        } else {
            k += 1;
        }
    }
    bytes.len()
}

fn parse_normal_string_literal(bytes: &[u8]) -> Option<(String, usize)> {
    if bytes.first() != Some(&b'"') {
        return None;
    }
    let mut out = String::new();
    let mut i = 1;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => return Some((out, i + 1)),
            b'\\' => {
                i += 1;
                if i >= bytes.len() {
                    return None;
                }
                match bytes[i] {
                    b'"' => {
                        out.push('"');
                        i += 1;
                    }
                    b'\\' => {
                        out.push('\\');
                        i += 1;
                    }
                    b'n' => {
                        out.push('\n');
                        i += 1;
                    }
                    b'r' => {
                        out.push('\r');
                        i += 1;
                    }
                    b't' => {
                        out.push('\t');
                        i += 1;
                    }
                    b'0' => {
                        out.push('\0');
                        i += 1;
                    }
                    b'\'' => {
                        out.push('\'');
                        i += 1;
                    }
                    b'\n' => {
                        i += 1;
                        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r') {
                            i += 1;
                        }
                    }
                    b'\r' if bytes.get(i + 1) == Some(&b'\n') => {
                        i += 2;
                        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r') {
                            i += 1;
                        }
                    }
                    b'x' => {
                        let hex = bytes.get(i + 1..i + 3)?;
                        let s = std::str::from_utf8(hex).ok()?;
                        let val = u8::from_str_radix(s, 16).ok()?;
                        if val > 0x7f {
                            return None;
                        }
                        out.push(val as char);
                        i += 3;
                    }
                    b'u' => {
                        if bytes.get(i + 1) != Some(&b'{') {
                            return None;
                        }
                        let start = i + 2;
                        let rel_end = bytes[start..].iter().position(|&b| b == b'}')?;
                        let inner = std::str::from_utf8(&bytes[start..start + rel_end]).ok()?;
                        let cleaned: String = inner.chars().filter(|&c| c != '_').collect();
                        if cleaned.is_empty() || cleaned.len() > 6 {
                            return None;
                        }
                        let code = u32::from_str_radix(&cleaned, 16).ok()?;
                        let ch = char::from_u32(code)?;
                        out.push(ch);
                        i = start + rel_end + 1;
                    }
                    _ => return None,
                }
            }
            b if b < 0x80 => {
                out.push(b as char);
                i += 1;
            }
            _ => {
                let ch = decode_utf8_char(&bytes[i..])?;
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    None
}

fn parse_raw_string_literal(bytes: &[u8]) -> Option<(String, usize)> {
    if bytes.first() != Some(&b'r') {
        return None;
    }
    let mut j = 1;
    while j < bytes.len() && bytes[j] == b'#' {
        j += 1;
    }
    if bytes.get(j) != Some(&b'"') {
        return None;
    }
    let hashes = j - 1;
    let start = j + 1;
    let mut k = start;
    while k < bytes.len() {
        if bytes[k] == b'"' {
            let after_q = k + 1;
            if after_q + hashes <= bytes.len()
                && bytes[after_q..after_q + hashes].iter().all(|&b| b == b'#')
            {
                let raw = std::str::from_utf8(&bytes[start..k]).ok()?;
                return Some((raw.to_string(), after_q + hashes));
            }
        }
        k += 1;
    }
    None
}

fn try_parse_rust_string_literal(bytes: &[u8]) -> Option<(String, usize)> {
    match bytes.first() {
        Some(&b'"') => parse_normal_string_literal(bytes),
        Some(&b'r') => parse_raw_string_literal(bytes),
        _ => None,
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn match_env_macro_delimiter(bytes: &[u8], idx: usize) -> Option<usize> {
    let rest = &bytes[idx..];
    let name_len = if rest.starts_with(b"option_env") {
        10
    } else if rest.starts_with(b"env") {
        3
    } else {
        return None;
    };

    let mut j = idx + name_len;
    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
        j += 1;
    }
    if bytes.get(j) != Some(&b'!') {
        return None;
    }
    j += 1;
    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
        j += 1;
    }
    if matches!(bytes.get(j), Some(b'(' | b'[' | b'{')) {
        Some(j)
    } else {
        None
    }
}

fn match_include_macro_delimiter(bytes: &[u8], idx: usize) -> Option<usize> {
    let rest = &bytes[idx..];
    let name_len = if rest.starts_with(b"include_bytes") {
        13
    } else if rest.starts_with(b"include_str") {
        11
    } else if rest.starts_with(b"include") {
        7
    } else {
        return None;
    };

    let mut j = idx + name_len;
    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
        j += 1;
    }
    if bytes.get(j) != Some(&b'!') {
        return None;
    }
    j += 1;
    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
        j += 1;
    }
    if matches!(bytes.get(j), Some(b'(' | b'[' | b'{')) {
        Some(j)
    } else {
        None
    }
}

/// Attempts to skip a Rust comment, character literal, raw string literal, or
/// normal string literal starting at `i`, returning `Some(next_i)`. For a `'`
/// that begins a lifetime rather than a char literal, returns `Some(i + 1)`.
fn try_skip_rust_non_code(bytes: &[u8], i: usize) -> Option<usize> {
    // 1. Line comments
    if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
        let mut next_i = i + 2;
        while next_i < bytes.len() && bytes[next_i] != b'\n' {
            next_i += 1;
        }
        return Some(next_i);
    }

    // 2. Nested block comments
    if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
        let mut depth: usize = 1;
        let mut next_i = i + 2;
        while next_i < bytes.len() && depth > 0 {
            if bytes[next_i] == b'/' && bytes.get(next_i + 1) == Some(&b'*') {
                depth += 1;
                next_i += 2;
            } else if bytes[next_i] == b'*' && bytes.get(next_i + 1) == Some(&b'/') {
                depth -= 1;
                next_i += 2;
            } else {
                next_i += 1;
            }
        }
        return Some(next_i);
    }

    // 3. Character and byte-character literals (preserving lifetimes like 'a / 'static)
    if bytes[i] == b'b'
        && bytes.get(i + 1) == Some(&b'\'')
        && is_ident_boundary(bytes, i)
        && let Some(next_i) = try_skip_char_literal(bytes, i + 1)
    {
        return Some(next_i);
    }
    if bytes[i] == b'\'' {
        return Some(try_skip_char_literal(bytes, i).unwrap_or(i + 1));
    }

    // 4. Raw string literals vs raw identifiers (r#type)
    if matches!(bytes[i], b'r' | b'b' | b'c')
        && is_ident_boundary(bytes, i)
        && let Some(next_i) = try_skip_raw_string_literal(bytes, i)
    {
        return Some(next_i);
    }

    // 5. Normal string literals ("...", b"...", c"...")
    if matches!(bytes[i], b'b' | b'c')
        && bytes.get(i + 1) == Some(&b'"')
        && is_ident_boundary(bytes, i)
    {
        return Some(skip_normal_string_literal(bytes, i + 1));
    }
    if bytes[i] == b'"' {
        return Some(skip_normal_string_literal(bytes, i));
    }

    None
}

/// Scans a bounded non-literal macro argument span (e.g. `concat!("CARGO_BIN_EXE_", "foo")`)
/// up to `MAX_NON_LITERAL_MACRO_SPAN_BYTES`, returning `Some(after_close_idx)` if balanced
/// delimiters close within the span.
fn scan_balanced_macro_span(bytes: &[u8], delim_idx: usize) -> Option<usize> {
    let limit = (delim_idx + 1 + MAX_NON_LITERAL_MACRO_SPAN_BYTES).min(bytes.len());
    let bounded = &bytes[..limit];
    let mut pos = delim_idx + 1;
    let mut depth: usize = 1;
    while pos < limit {
        if let Some(next_pos) = try_skip_rust_non_code(bounded, pos) {
            pos = next_pos;
            continue;
        }
        match bounded[pos] {
            b'(' | b'[' | b'{' => {
                depth += 1;
                pos += 1;
            }
            b')' | b']' | b'}' => {
                depth -= 1;
                pos += 1;
                if depth == 0 {
                    return Some(pos);
                }
            }
            _ => {
                pos += 1;
            }
        }
    }
    None
}

#[derive(Default)]
struct RsByteScanFlags {
    found_bin_exe_prefix: bool,
    found_tmpdir: bool,
    has_non_include_out_dir_env: bool,
    has_out_dir_bytes: bool,
    has_non_literal_env_macro: bool,
    has_include_macro: bool,
    has_path_attribute: bool,
}

fn skip_ws_and_comments(bytes: &[u8], mut idx: usize) -> usize {
    while idx < bytes.len() {
        if bytes[idx].is_ascii_whitespace() {
            idx += 1;
        } else if bytes[idx] == b'/'
            && matches!(bytes.get(idx + 1), Some(b'/' | b'*'))
            && let Some(next) = try_skip_rust_non_code(bytes, idx)
        {
            idx = next;
        } else {
            break;
        }
    }
    idx
}

fn attr_contains_path_assignment(inner: &[u8]) -> bool {
    let mut j = 0;
    while j < inner.len() {
        if let Some(next_j) = try_skip_rust_non_code(inner, j) {
            j = next_j;
            continue;
        }
        if inner[j] == b'p'
            && is_ident_boundary(inner, j)
            && inner[j..].starts_with(b"path")
            && !inner.get(j + 4).is_some_and(|&b| is_ident_continue(b))
        {
            let eq_idx = skip_ws_and_comments(inner, j + 4);
            if inner.get(eq_idx) == Some(&b'=') {
                return true;
            }
            j += 4;
            continue;
        }
        j += 1;
    }
    false
}

/// Scans Rust source bytes in a single linear pass for `env!("...")` and
/// `option_env!("...")` keys, handling line comments, nested block comments,
/// char/byte-char literals, lifetimes, raw identifiers, and raw strings.
#[cfg(test)]
fn scan_rs_bytes_for_env_macros(
    bytes: &[u8],
    scan_doc_comments: bool,
    out_keys: &mut HashSet<String>,
    found_bin_exe_prefix: &mut bool,
    found_tmpdir: &mut bool,
) {
    let mut flags = RsByteScanFlags {
        found_bin_exe_prefix: *found_bin_exe_prefix,
        found_tmpdir: *found_tmpdir,
        ..Default::default()
    };
    scan_rs_bytes_for_env_macros_inner(bytes, scan_doc_comments, false, out_keys, &mut flags);
    *found_bin_exe_prefix = flags.found_bin_exe_prefix;
    *found_tmpdir = flags.found_tmpdir;
}

fn scan_rs_bytes_for_env_macros_inner(
    bytes: &[u8],
    scan_doc_comments: bool,
    in_include_macro: bool,
    out_keys: &mut HashSet<String>,
    flags: &mut RsByteScanFlags,
) {
    if !in_include_macro && contains_subslice(bytes, b"OUT_DIR") {
        flags.has_out_dir_bytes = true;
    }
    let mut i = 0;
    while i < bytes.len() {
        if scan_doc_comments {
            // Line doc comments: outer `///` (not `////`) or inner `//!`
            if bytes[i] == b'/'
                && bytes.get(i + 1) == Some(&b'/')
                && ((bytes.get(i + 2) == Some(&b'/') && bytes.get(i + 3) != Some(&b'/'))
                    || bytes.get(i + 2) == Some(&b'!'))
            {
                let line_end = bytes[i + 3..]
                    .iter()
                    .position(|&b| b == b'\n')
                    .map_or(bytes.len(), |off| i + 3 + off);
                scan_rs_bytes_for_env_macros_inner(
                    &bytes[i + 3..line_end],
                    false,
                    in_include_macro,
                    out_keys,
                    flags,
                );
                i = line_end;
                continue;
            }
            // Block doc comments: outer `/**` (not `/***` or `/**/`) or inner `/*!`
            if bytes[i] == b'/'
                && bytes.get(i + 1) == Some(&b'*')
                && ((bytes.get(i + 2) == Some(&b'*')
                    && !matches!(bytes.get(i + 3), Some(b'*' | b'/')))
                    || bytes.get(i + 2) == Some(&b'!'))
            {
                let end_i = try_skip_rust_non_code(bytes, i).unwrap_or(bytes.len());
                if end_i >= i + 5 && &bytes[end_i - 2..end_i] == b"*/" {
                    for line in bytes[i + 3..end_i - 2].split(|&b| b == b'\n') {
                        scan_rs_bytes_for_env_macros_inner(
                            line,
                            false,
                            in_include_macro,
                            out_keys,
                            flags,
                        );
                    }
                }
                i = end_i;
                continue;
            }
        }

        if let Some(next_i) = try_skip_rust_non_code(bytes, i) {
            i = next_i;
            continue;
        }

        if bytes[i] == b'#' {
            let mut j = skip_ws_and_comments(bytes, i + 1);
            if bytes.get(j) == Some(&b'!') {
                j = skip_ws_and_comments(bytes, j + 1);
            }
            if bytes.get(j) == Some(&b'[') {
                match scan_balanced_macro_span(bytes, j) {
                    Some(after_close) => {
                        if attr_contains_path_assignment(&bytes[j + 1..after_close - 1]) {
                            flags.has_path_attribute = true;
                        }
                    }
                    None => {
                        flags.has_path_attribute = true;
                    }
                }
            }
            i += 1;
            continue;
        }

        if bytes[i] == b'i'
            && is_ident_boundary(bytes, i)
            && let Some(delim_idx) = match_include_macro_delimiter(bytes, i)
        {
            if !bytes[i..].starts_with(b"include_bytes")
                && !bytes[i..].starts_with(b"include_str")
            {
                flags.has_include_macro = true;
            }
            if let Some(after_close) = scan_balanced_macro_span(bytes, delim_idx) {
                scan_rs_bytes_for_env_macros_inner(
                    &bytes[delim_idx + 1..after_close - 1],
                    scan_doc_comments,
                    true,
                    out_keys,
                    flags,
                );
                i = after_close;
            } else {
                // Fail closed on unclosed/oversized include! span: scan remainder with in_include_macro = false.
                i = delim_idx + 1;
            }
            continue;
        }

        // 6. Macro detection at an identifier boundary
        if matches!(bytes[i], b'e' | b'o')
            && is_ident_boundary(bytes, i)
            && let Some(delim_idx) = match_env_macro_delimiter(bytes, i)
        {
            let mut arg_start = delim_idx + 1;
            while arg_start < bytes.len() && bytes[arg_start].is_ascii_whitespace() {
                arg_start += 1;
            }
            if let Some((key, consumed)) = try_parse_rust_string_literal(&bytes[arg_start..]) {
                if (1..=MAX_ENV_KEY_LEN).contains(&key.len())
                    && key.bytes().all(|b| b.is_ascii_graphic())
                {
                    if key.starts_with("CARGO_BIN_EXE_") {
                        flags.found_bin_exe_prefix = true;
                    }
                    if key == "CARGO_TARGET_TMPDIR" {
                        flags.found_tmpdir = true;
                    }
                    if key == "OUT_DIR" && !in_include_macro {
                        flags.has_non_include_out_dir_env = true;
                    }
                    out_keys.insert(key);
                }
                i = arg_start + consumed;
                continue;
            }

            flags.has_non_literal_env_macro = true;
            if let Some(after_close) = scan_balanced_macro_span(bytes, delim_idx) {
                let slice = &bytes[delim_idx + 1..after_close - 1];
                if contains_subslice(slice, b"CARGO_BIN_EXE_") {
                    flags.found_bin_exe_prefix = true;
                }
                if contains_subslice(slice, b"CARGO_TARGET_TMPDIR") {
                    flags.found_tmpdir = true;
                }
                i = after_close;
            } else {
                let limit = (delim_idx + 1 + MAX_NON_LITERAL_MACRO_SPAN_BYTES).min(bytes.len());
                let slice = &bytes[delim_idx + 1..limit];
                if contains_subslice(slice, b"CARGO_BIN_EXE_") {
                    flags.found_bin_exe_prefix = true;
                }
                if contains_subslice(slice, b"CARGO_TARGET_TMPDIR") {
                    flags.found_tmpdir = true;
                }
                i = delim_idx + 1;
            }
            continue;
        }

        i += 1;
    }
}

struct RsEnvScanState {
    collect_general_keys: bool,
    need_bin_exe: bool,
    need_tmpdir: bool,
    scan_doc_comments: bool,
    skip_cfg_test_modules: bool,
    input_rs_norm: PathBuf,
    flags: RsByteScanFlags,
    discovered_keys: HashSet<String>,
    files_scanned: usize,
    bytes_scanned: usize,
    max_files: usize,
    max_bytes: usize,
    truncated: bool,
    scan_incomplete: bool,
    seen: HashSet<PathBuf>,
}

impl RsEnvScanState {
    fn on_demand_satisfied(&self) -> bool {
        !self.collect_general_keys
            && (!self.need_bin_exe || self.flags.found_bin_exe_prefix)
            && (!self.need_tmpdir || self.flags.found_tmpdir)
    }

    fn cap_reached(&self) -> bool {
        self.files_scanned >= self.max_files || self.bytes_scanned >= self.max_bytes
    }

    fn should_stop_traversal(&self) -> bool {
        self.on_demand_satisfied() || self.truncated
    }

    fn scan_file(&mut self, path: &Path) {
        if self.should_stop_traversal() {
            return;
        }
        let norm = lexical_normalize(path);
        if !self.seen.insert(norm) {
            return;
        }
        if self.cap_reached() {
            self.truncated = true;
            return;
        }
        let Ok(meta) = fs::symlink_metadata(path) else {
            self.scan_incomplete = true;
            return;
        };
        if meta.file_type().is_symlink() {
            self.scan_incomplete = true;
            return;
        }
        let Ok(file) = fs::File::open(path) else {
            self.scan_incomplete = true;
            return;
        };
        let remaining = self.max_bytes.saturating_sub(self.bytes_scanned);
        if remaining == 0 {
            self.truncated = true;
            return;
        }
        let mut buf = Vec::new();
        if file
            .take((remaining as u64).saturating_add(1))
            .read_to_end(&mut buf)
            .is_err()
        {
            self.scan_incomplete = true;
            return;
        }
        let partial = buf.len() > remaining;
        if partial {
            buf.truncate(remaining);
        }
        self.files_scanned += 1;
        self.bytes_scanned += buf.len();
        scan_rs_bytes_for_env_macros_inner(
            &buf,
            self.scan_doc_comments,
            false,
            &mut self.discovered_keys,
            &mut self.flags,
        );
        if partial && !self.on_demand_satisfied() {
            self.truncated = true;
        }
    }

    fn cfg_test_only_submodules_for_dir(&self, dir: &Path) -> HashSet<String> {
        if !self.skip_cfg_test_modules {
            return HashSet::new();
        }
        let mod_rs = dir.join("mod.rs");
        let candidate = if fs::symlink_metadata(&mod_rs).is_ok_and(|m| m.file_type().is_file()) {
            Some(mod_rs)
        } else if self.input_rs_norm.parent() == Some(&lexical_normalize(dir))
            && fs::symlink_metadata(&self.input_rs_norm).is_ok_and(|m| m.file_type().is_file())
        {
            Some(self.input_rs_norm.clone())
        } else if let Some(stem) = dir.file_name().and_then(|n| n.to_str()) {
            let sibling_rs = dir.with_file_name(format!("{stem}.rs"));
            if fs::symlink_metadata(&sibling_rs).is_ok_and(|m| m.file_type().is_file()) {
                Some(sibling_rs)
            } else {
                None
            }
        } else {
            None
        };
        let Some(decl_path) = candidate else {
            return HashSet::new();
        };
        let Ok(file) = fs::File::open(&decl_path) else {
            return HashSet::new();
        };
        let mut bytes = Vec::new();
        if file
            .take((MAX_ENV_SCAN_BYTES as u64).saturating_add(1))
            .read_to_end(&mut bytes)
            .is_err()
            || bytes.len() > MAX_ENV_SCAN_BYTES
        {
            return HashSet::new();
        }
        find_cfg_test_only_submodules(&bytes)
    }

    fn scan_rs_dir(&mut self, dir: &Path) {
        if self.should_stop_traversal() {
            return;
        }
        let skip_mods = self.cfg_test_only_submodules_for_dir(dir);
        let Ok(read_dir) = fs::read_dir(dir) else {
            self.scan_incomplete = true;
            return;
        };
        let mut entries: Vec<fs::DirEntry> = Vec::new();
        for item in read_dir {
            match item {
                Ok(entry) => entries.push(entry),
                Err(_) => self.scan_incomplete = true,
            }
        }
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            if self.should_stop_traversal() {
                break;
            }
            let Ok(ft) = entry.file_type() else {
                self.scan_incomplete = true;
                continue;
            };
            if ft.is_symlink() {
                self.scan_incomplete = true;
                continue;
            }
            let path = entry.path();
            if !skip_mods.is_empty() && lexical_normalize(&path) != self.input_rs_norm {
                if ft.is_dir() {
                    if path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|name| skip_mods.contains(name))
                    {
                        continue;
                    }
                } else if ft.is_file()
                    && path.extension().and_then(|e| e.to_str()) == Some("rs")
                    && path
                        .file_stem()
                        .and_then(|n| n.to_str())
                        .is_some_and(|stem| skip_mods.contains(stem))
                {
                    continue;
                }
            }
            if ft.is_dir() {
                self.scan_rs_dir(&path);
            } else if ft.is_file() && path.extension().and_then(|e| e.to_str()) == Some("rs") {
                self.scan_file(&path);
            }
        }
    }
}

fn strip_rust_comments_and_literals_preserving_newlines(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    let mut block_depth = 0usize;
    while i < bytes.len() {
        if block_depth > 0 {
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                block_depth += 1;
                i += 2;
            } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                block_depth -= 1;
                i += 2;
            } else {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            block_depth = 1;
            i += 2;
            continue;
        }
        // Raw string literals: r"...", r#"..."#, br"...", br#"..."#, cr"...", cr#"..."#
        let raw_r_pos = if bytes[i] == b'r' {
            Some(i)
        } else if i + 1 < bytes.len()
            && (bytes[i] == b'b' || bytes[i] == b'c')
            && bytes[i + 1] == b'r'
        {
            Some(i + 1)
        } else {
            None
        };
        if let Some(r_pos) = raw_r_pos {
            let prev_is_ident = i > 0
                && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            if !prev_is_ident {
                let mut j = r_pos + 1;
                while j < bytes.len() && bytes[j] == b'#' {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'"' {
                    let hashes = j - (r_pos + 1);
                    j += 1;
                    out.push_str("\"\"");
                    while j < bytes.len() {
                        if bytes[j] == b'\n' {
                            out.push('\n');
                        }
                        if bytes[j] == b'"' {
                            let mut h = 0;
                            while h < hashes && j + 1 + h < bytes.len() && bytes[j + 1 + h] == b'#' {
                                h += 1;
                            }
                            if h == hashes {
                                j += 1 + hashes;
                                break;
                            }
                        }
                        j += 1;
                    }
                    i = j;
                    continue;
                }
            }
        }
        // Normal / byte / c string literals: "...", b"...", c"..."
        let str_quote_pos = if bytes[i] == b'"' {
            Some(i)
        } else if i + 1 < bytes.len()
            && (bytes[i] == b'b' || bytes[i] == b'c')
            && bytes[i + 1] == b'"'
            && !(i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            Some(i + 1)
        } else {
            None
        };
        if let Some(q_pos) = str_quote_pos {
            let mut j = q_pos + 1;
            out.push_str("\"\"");
            while j < bytes.len() {
                if bytes[j] == b'\\' {
                    if j + 1 < bytes.len() && bytes[j + 1] == b'\n' {
                        out.push('\n');
                    }
                    j = (j + 2).min(bytes.len());
                    continue;
                }
                if bytes[j] == b'\n' {
                    out.push('\n');
                }
                if bytes[j] == b'"' {
                    j += 1;
                    break;
                }
                j += 1;
            }
            i = j;
            continue;
        }
        // Char / byte char literals (avoid confusing lifetimes like `'a` or `'static`):
        let char_quote_pos = if bytes[i] == b'\'' {
            Some(i)
        } else if i + 1 < bytes.len()
            && bytes[i] == b'b'
            && bytes[i + 1] == b'\''
            && !(i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            Some(i + 1)
        } else {
            None
        };
        if let Some(q_pos) = char_quote_pos {
            if q_pos + 1 < bytes.len() && bytes[q_pos + 1] == b'\\' {
                let mut j = q_pos + 2;
                while j < bytes.len() && bytes[j] != b'\'' && bytes[j] != b'\n' {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'\'' {
                    out.push_str("''");
                    i = j + 1;
                    continue;
                }
            } else if q_pos + 1 < bytes.len() && bytes[q_pos + 1] != b'\n' {
                let ch = src[q_pos + 1..].chars().next().unwrap();
                let end = q_pos + 1 + ch.len_utf8();
                if end < bytes.len() && bytes[end] == b'\'' {
                    out.push_str("''");
                    i = end + 1;
                    continue;
                }
            }
        }
        let ch = src[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn strip_rust_visibility(mut s: &str) -> &str {
    s = s.trim_start();
    if let Some(after_pub) = s.strip_prefix("pub") {
        let rest = after_pub.trim_start();
        if let Some(after_paren) = rest.strip_prefix('(') {
            if let Some(close) = after_paren.find(')') {
                return after_paren[close + 1..].trim_start();
            }
        } else if after_pub.starts_with(char::is_whitespace) {
            return rest;
        }
    }
    s
}

/// Conservatively identifies top-level external submodule names (`mod <name>;`) that are
/// declared *only* under an immediately preceding `#[cfg(test)]` attribute in `src`.
/// Returns an empty set if `#[path = ...]` / `cfg_attr(..., path = ...)` or `include!`
/// appears anywhere in `src` (outside comments and literals).
fn find_cfg_test_only_submodules(src: &[u8]) -> HashSet<String> {
    let Ok(text) = std::str::from_utf8(src) else {
        return HashSet::new();
    };
    let cleaned = strip_rust_comments_and_literals_preserving_newlines(text);
    if cleaned.contains("include!") {
        return HashSet::new();
    }
    let mut cfg_test_mods: HashSet<String> = HashSet::new();
    let mut non_test_mods: HashSet<String> = HashSet::new();
    let mut pending_cfg_test = false;
    let mut brace_depth: usize = 0;

    for raw_line in cleaned.lines() {
        let line_start_depth = brace_depth;
        for b in raw_line.bytes() {
            match b {
                b'{' => brace_depth = brace_depth.saturating_add(1),
                b'}' => brace_depth = brace_depth.saturating_sub(1),
                _ => {}
            }
        }

        let mut rest = raw_line.trim();
        if rest.is_empty() {
            continue;
        }
        if line_start_depth > 0 {
            pending_cfg_test = false;
            continue;
        }
        while let Some(after_hash) = rest.strip_prefix("#[") {
            let Some(end) = after_hash.find(']') else {
                pending_cfg_test = false;
                rest = "";
                break;
            };
            let attr_body: String = after_hash[..end]
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            if attr_body.starts_with("path=") || attr_body.contains("path=") {
                return HashSet::new();
            }
            if attr_body == "cfg(test)" {
                pending_cfg_test = true;
            }
            rest = after_hash[end + 1..].trim_start();
        }
        if rest.is_empty() {
            continue;
        }
        let after_vis = strip_rust_visibility(rest);
        if let Some(after_mod) = after_vis.strip_prefix("mod ") {
            let after_mod = after_mod.trim_start();
            let ident_len = after_mod
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                .count();
            if ident_len > 0 {
                let ident = &after_mod[..ident_len];
                let tail = after_mod[ident_len..].trim_start();
                if tail.starts_with(';') {
                    if pending_cfg_test {
                        cfg_test_mods.insert(ident.to_string());
                    } else {
                        non_test_mods.insert(ident.to_string());
                    }
                } else {
                    non_test_mods.insert(ident.to_string());
                }
            }
        }
        pending_cfg_test = false;
    }

    cfg_test_mods
        .into_iter()
        .filter(|m| !non_test_mods.contains(m))
        .collect()
}

#[derive(Debug, Clone)]
pub struct RsScanOutcome {
    include_bin_exe: bool,
    include_target_tmpdir: bool,
    has_non_include_out_dir_env: bool,
    discovered_keys: HashSet<String>,
    truncated: bool,
    rs_scan_completed: bool,
    has_out_dir_bytes: bool,
    has_non_literal_env_macro: bool,
    has_include_macro: bool,
    has_path_attribute: bool,
}

impl RsScanOutcome {
    /// Returns the first directly referenced manifest-path env macro key
    /// (`CARGO_MANIFEST_DIR` before `CARGO_MANIFEST_PATH`), or `None`.
    pub fn direct_manifest_env_macro_key(&self) -> Option<&'static str> {
        if self.discovered_keys.contains("CARGO_MANIFEST_DIR") {
            Some("CARGO_MANIFEST_DIR")
        } else if self.discovered_keys.contains("CARGO_MANIFEST_PATH") {
            Some("CARGO_MANIFEST_PATH")
        } else {
            None
        }
    }
}

/// Scans a crate's `.rs` source files for compile-time env macro references and
/// `OUT_DIR` / `include!` / `#[path]` signals using default size/file limits.
pub fn scan_crate_rs_for_env_with_options(
    manifest_dir: Option<&Path>,
    input_rs: Option<&Path>,
    client_env: &HashMap<String, String>,
    collect_general_keys: bool,
    scan_doc_comments: bool,
    skip_cfg_test_modules: bool,
) -> RsScanOutcome {
    let has_bin_exe_env = client_env.keys().any(|k| k.starts_with("CARGO_BIN_EXE_"));
    let has_tmpdir_env = client_env.contains_key("CARGO_TARGET_TMPDIR");
    scan_crate_rs_for_env_impl(
        manifest_dir,
        input_rs,
        has_bin_exe_env,
        has_tmpdir_env,
        collect_general_keys,
        scan_doc_comments,
        skip_cfg_test_modules,
        MAX_ENV_SCAN_FILES,
        MAX_ENV_SCAN_BYTES,
    )
}

fn scan_crate_rs_for_env(
    manifest_dir: Option<&Path>,
    input_rs: Option<&Path>,
    has_bin_exe_env: bool,
    has_tmpdir_env: bool,
    collect_general_keys: bool,
    scan_doc_comments: bool,
) -> RsScanOutcome {
    scan_crate_rs_for_env_with_limits(
        manifest_dir,
        input_rs,
        has_bin_exe_env,
        has_tmpdir_env,
        collect_general_keys,
        scan_doc_comments,
        MAX_ENV_SCAN_FILES,
        MAX_ENV_SCAN_BYTES,
    )
}

#[allow(clippy::too_many_arguments)]
fn scan_crate_rs_for_env_with_limits(
    manifest_dir: Option<&Path>,
    input_rs: Option<&Path>,
    has_bin_exe_env: bool,
    has_tmpdir_env: bool,
    collect_general_keys: bool,
    scan_doc_comments: bool,
    max_files: usize,
    max_bytes: usize,
) -> RsScanOutcome {
    scan_crate_rs_for_env_impl(
        manifest_dir,
        input_rs,
        has_bin_exe_env,
        has_tmpdir_env,
        collect_general_keys,
        scan_doc_comments,
        false,
        max_files,
        max_bytes,
    )
}

#[allow(clippy::too_many_arguments)]
fn scan_crate_rs_for_env_impl(
    manifest_dir: Option<&Path>,
    input_rs: Option<&Path>,
    has_bin_exe_env: bool,
    has_tmpdir_env: bool,
    collect_general_keys: bool,
    scan_doc_comments: bool,
    skip_cfg_test_modules: bool,
    max_files: usize,
    max_bytes: usize,
) -> RsScanOutcome {
    let Some(rs_path) = input_rs else {
        return RsScanOutcome {
            include_bin_exe: has_bin_exe_env,
            include_target_tmpdir: has_tmpdir_env,
            has_non_include_out_dir_env: false,
            discovered_keys: HashSet::new(),
            truncated: false,
            rs_scan_completed: false,
            has_out_dir_bytes: false,
            has_non_literal_env_macro: false,
            has_include_macro: false,
            has_path_attribute: false,
        };
    };

    if !collect_general_keys && !has_bin_exe_env && !has_tmpdir_env {
        return RsScanOutcome {
            include_bin_exe: false,
            include_target_tmpdir: false,
            has_non_include_out_dir_env: false,
            discovered_keys: HashSet::new(),
            truncated: false,
            rs_scan_completed: false,
            has_out_dir_bytes: false,
            has_non_literal_env_macro: false,
            has_include_macro: false,
            has_path_attribute: false,
        };
    }

    let mut state = RsEnvScanState {
        collect_general_keys,
        need_bin_exe: has_bin_exe_env,
        need_tmpdir: has_tmpdir_env,
        scan_doc_comments,
        skip_cfg_test_modules,
        input_rs_norm: lexical_normalize(rs_path),
        flags: RsByteScanFlags::default(),
        discovered_keys: HashSet::new(),
        files_scanned: 0,
        bytes_scanned: 0,
        max_files,
        max_bytes,
        truncated: false,
        scan_incomplete: false,
        seen: HashSet::new(),
    };

    state.scan_file(rs_path);

    if !state.should_stop_traversal()
        && let Some(parent) = rs_path.parent()
        && parent.file_name().and_then(|n| n.to_str()) == Some("tests")
        && let Ok(read_dir) = fs::read_dir(parent)
    {
        let mut entries: Vec<fs::DirEntry> = read_dir.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            if state.should_stop_traversal() {
                break;
            }
            if entry.file_type().is_ok_and(|ft| ft.is_dir()) {
                state.scan_rs_dir(&entry.path());
            }
        }
    }

    if !state.should_stop_traversal()
        && let Some(mdir) = manifest_dir
    {
        let src_dir = mdir.join("src");
        match fs::symlink_metadata(&src_dir) {
            Ok(meta) if meta.file_type().is_symlink() => {
                state.scan_incomplete = true;
            }
            Ok(meta) if meta.is_dir() => {
                state.scan_rs_dir(&src_dir);
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {
                state.scan_incomplete = true;
            }
        }
    }

    let input_inside_manifest_src = manifest_dir.is_some_and(|mdir| {
        lexical_normalize(rs_path).starts_with(lexical_normalize(&mdir.join("src")))
    });
    let truncated = state.truncated && !state.on_demand_satisfied();
    let rs_scan_completed =
        collect_general_keys && !truncated && !state.scan_incomplete && input_inside_manifest_src;
    RsScanOutcome {
        include_bin_exe: has_bin_exe_env && state.flags.found_bin_exe_prefix,
        include_target_tmpdir: has_tmpdir_env && state.flags.found_tmpdir,
        has_non_include_out_dir_env: collect_general_keys
            && state.flags.has_non_include_out_dir_env,
        discovered_keys: if collect_general_keys {
            state.discovered_keys
        } else {
            HashSet::new()
        },
        truncated,
        rs_scan_completed,
        has_out_dir_bytes: collect_general_keys && state.flags.has_out_dir_bytes,
        has_non_literal_env_macro: collect_general_keys && state.flags.has_non_literal_env_macro,
        has_include_macro: collect_general_keys && state.flags.has_include_macro,
        has_path_attribute: collect_general_keys && state.flags.has_path_attribute,
    }
}

/// A raw relative path literal extracted from `include_str!("...")`,
/// `include_bytes!("...")`, or `include!("...")` in a `.rs` file inside a crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CrateIncludeLiteral {
    pub rs_file: PathBuf,
    pub literal: String,
}

fn scan_rs_bytes_for_parent_includes(bytes: &[u8], out: &mut Vec<String>) {
    let mut i = 0;
    while i < bytes.len() {
        if let Some(next_i) = try_skip_rust_non_code(bytes, i) {
            i = next_i;
            continue;
        }

        if bytes[i] == b'i'
            && is_ident_boundary(bytes, i)
            && let Some(delim_idx) = match_include_macro_delimiter(bytes, i)
        {
            let expected_close = match bytes[delim_idx] {
                b'(' => b')',
                b'[' => b']',
                b'{' => b'}',
                _ => unreachable!(),
            };
            let mut arg_start = delim_idx + 1;
            while arg_start < bytes.len() && bytes[arg_start].is_ascii_whitespace() {
                arg_start += 1;
            }
            if let Some((lit, consumed)) = try_parse_rust_string_literal(&bytes[arg_start..]) {
                let mut close_idx = arg_start + consumed;
                while close_idx < bytes.len() && bytes[close_idx].is_ascii_whitespace() {
                    close_idx += 1;
                }
                if bytes.get(close_idx) == Some(&b',') {
                    close_idx += 1;
                    while close_idx < bytes.len() && bytes[close_idx].is_ascii_whitespace() {
                        close_idx += 1;
                    }
                }
                if bytes.get(close_idx) == Some(&expected_close) {
                    if lit.contains("..") {
                        out.push(lit);
                    }
                    i = close_idx + 1;
                } else {
                    i = arg_start + consumed;
                }
            } else {
                i = delim_idx + 1;
            }
            continue;
        }

        i += 1;
    }
}

struct RsParentIncludeScanState {
    files_scanned: usize,
    bytes_scanned: usize,
    max_files: usize,
    max_bytes: usize,
    seen_files: HashSet<PathBuf>,
    seen_literals: HashSet<(PathBuf, String)>,
    results: Vec<CrateIncludeLiteral>,
}

impl RsParentIncludeScanState {
    fn cap_reached(&self) -> bool {
        self.files_scanned >= self.max_files || self.bytes_scanned >= self.max_bytes
    }

    fn scan_file(&mut self, path: &Path) {
        if self.cap_reached() {
            return;
        }
        let norm = lexical_normalize(path);
        let dedup_key = fs::canonicalize(&norm).unwrap_or_else(|_| norm.clone());
        if !self.seen_files.insert(dedup_key) {
            return;
        }
        let Ok(file) = fs::File::open(path) else {
            return;
        };
        let remaining = self.max_bytes.saturating_sub(self.bytes_scanned);
        if remaining == 0 {
            return;
        }
        let mut buf = Vec::new();
        if file
            .take((remaining as u64).saturating_add(1))
            .read_to_end(&mut buf)
            .is_err()
        {
            return;
        }
        if buf.len() > remaining {
            buf.truncate(remaining);
        }
        self.files_scanned += 1;
        self.bytes_scanned += buf.len();
        let mut literals = Vec::new();
        scan_rs_bytes_for_parent_includes(&buf, &mut literals);
        for literal in literals {
            if self.seen_literals.insert((norm.clone(), literal.clone())) {
                self.results.push(CrateIncludeLiteral {
                    rs_file: norm.clone(),
                    literal,
                });
            }
        }
    }

    fn scan_rs_dir(&mut self, dir: &Path) {
        if self.cap_reached() {
            return;
        }
        let Ok(read_dir) = fs::read_dir(dir) else {
            return;
        };
        let mut entries: Vec<fs::DirEntry> = read_dir.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            if self.cap_reached() {
                break;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            let path = entry.path();
            if ft.is_dir() {
                let name = entry.file_name();
                if name == "target" || name == ".git" {
                    continue;
                }
                self.scan_rs_dir(&path);
            } else if ft.is_file() && path.extension().and_then(|e| e.to_str()) == Some("rs") {
                self.scan_file(&path);
            }
        }
    }
}

/// Scans `.rs` files in `manifest_dir` (and `input_rs` if provided) using the same
/// comment/string/char-literal-aware Rust lexer and bounded file/byte limits as
/// `scan_crate_rs_for_env`, returning deduplicated `(rs_file, literal)` pairs for
/// `include_str!`, `include_bytes!`, and `include!` macros whose string literal
/// argument contains `".."`.
pub(crate) fn scan_crate_rs_for_parent_includes(
    manifest_dir: &Path,
    input_rs: Option<&Path>,
) -> Vec<CrateIncludeLiteral> {
    scan_crate_rs_for_parent_includes_with_limits(
        manifest_dir,
        input_rs,
        MAX_ENV_SCAN_FILES,
        MAX_ENV_SCAN_BYTES,
    )
}

fn scan_crate_rs_for_parent_includes_with_limits(
    manifest_dir: &Path,
    input_rs: Option<&Path>,
    max_files: usize,
    max_bytes: usize,
) -> Vec<CrateIncludeLiteral> {
    let mut state = RsParentIncludeScanState {
        files_scanned: 0,
        bytes_scanned: 0,
        max_files,
        max_bytes,
        seen_files: HashSet::new(),
        seen_literals: HashSet::new(),
        results: Vec::new(),
    };
    if let Some(rs_path) = input_rs {
        state.scan_file(rs_path);
    }
    state.scan_rs_dir(manifest_dir);
    state.results
}

/// Scans a crate's `.rs` source files (reusing `scan_crate_rs_for_env`) to detect whether
/// the crate directly invokes `env!(...)` or `option_env!(...)` for `CARGO_MANIFEST_DIR`
/// or `CARGO_MANIFEST_PATH`. Returns the first matched key (deterministic order:
/// `CARGO_MANIFEST_DIR` before `CARGO_MANIFEST_PATH`), or `None`.
pub fn detect_direct_manifest_env_macro_key(
    manifest_dir: Option<&Path>,
    input_rs: &Path,
) -> Option<&'static str> {
    detect_direct_manifest_env_macro_key_with_doc_comments(manifest_dir, input_rs, false)
}

/// Scans a crate's `.rs` source files (reusing `scan_crate_rs_for_env`) to detect whether
/// the crate directly invokes `env!(...)` or `option_env!(...)` for `CARGO_MANIFEST_DIR`
/// or `CARGO_MANIFEST_PATH`, optionally scanning doc comments when `scan_doc_comments` is `true`.
pub fn detect_direct_manifest_env_macro_key_with_doc_comments(
    manifest_dir: Option<&Path>,
    input_rs: &Path,
    scan_doc_comments: bool,
) -> Option<&'static str> {
    let outcome = scan_crate_rs_for_env(
        manifest_dir,
        Some(input_rs),
        false,
        false,
        true,
        scan_doc_comments,
    );
    outcome.direct_manifest_env_macro_key()
}

/// Layer 1: discovers `[env]` keys from project `.cargo/config.toml` (or `.cargo/config`)
/// along `manifest_dir` ancestors, skipping `$CARGO_HOME` and `$HOME/.cargo`.
/// Returns `(keys, relative_path_keys)`.
fn discover_cargo_config_env_keys(
    manifest_dir: &Path,
    client_env: &HashMap<String, String>,
) -> (HashSet<String>, HashSet<String>) {
    let mut keys = HashSet::new();
    let mut relative_path_keys = HashSet::new();

    let cargo_home = get_env_case_insensitive(client_env, "CARGO_HOME")
        .filter(|s| !s.is_empty())
        .map(|s| lexical_normalize(Path::new(s)));
    let home_dot_cargo = get_env_case_insensitive(client_env, "HOME")
        .filter(|s| !s.is_empty())
        .or_else(|| get_env_case_insensitive(client_env, "USERPROFILE").filter(|s| !s.is_empty()))
        .map(|s| lexical_normalize(&Path::new(s).join(".cargo")));

    let norm_manifest = lexical_normalize(manifest_dir);
    for dir in norm_manifest.ancestors() {
        let dot_cargo = lexical_normalize(&dir.join(".cargo"));
        if cargo_home.as_deref() == Some(dot_cargo.as_path())
            || home_dot_cargo.as_deref() == Some(dot_cargo.as_path())
        {
            continue;
        }

        let toml_path = dot_cargo.join("config.toml");
        let config_path = if toml_path.exists() {
            toml_path
        } else {
            dot_cargo.join("config")
        };

        let Ok(file) = fs::File::open(&config_path) else {
            continue;
        };
        let Ok(meta) = file.metadata() else {
            continue;
        };
        if !meta.is_file() || meta.len() > MAX_CARGO_CONFIG_BYTES {
            continue;
        }
        let mut contents = String::new();
        if file
            .take(MAX_CARGO_CONFIG_BYTES + 1)
            .read_to_string(&mut contents)
            .is_err()
            || contents.len() as u64 > MAX_CARGO_CONFIG_BYTES
        {
            continue;
        }

        let Ok(table) = toml::from_str::<toml::Value>(&contents) else {
            continue;
        };
        let Some(env_table) = table.get("env").and_then(toml::Value::as_table) else {
            continue;
        };
        for (k, v) in env_table {
            if !k.is_empty()
                && keys.insert(k.clone())
                && v.as_table()
                    .and_then(|t| t.get("relative"))
                    .and_then(toml::Value::as_bool)
                    == Some(true)
            {
                relative_path_keys.insert(k.clone());
            }
        }
    }

    (keys, relative_path_keys)
}

/// Layer 4: well-known compile-time env vars gated by the crate's direct proc-macro dependencies.
fn proc_macro_ecosystem_env_keys(direct_extern_crates: &[&str]) -> Vec<&'static str> {
    let mut out = Vec::new();
    for &name in direct_extern_crates {
        match name {
            "sqlx_macros" | "sqlx_macros_core" => {
                out.extend_from_slice(&["SQLX_OFFLINE", "SQLX_OFFLINE_DIR"]);
            }
            "askama_derive" => {
                out.push("ASKAMA_CONFIG");
            }
            "rust_embed_impl" => {
                out.push("RUST_EMBED_DEBUG_ASSERTIONS");
            }
            "diesel_derives" => {
                out.push("DIESEL_CONFIG_FILE");
            }
            "leptos_macro" => {
                out.extend_from_slice(&[
                    "LEPTOS_OUTPUT_NAME",
                    "LEPTOS_SITE_ROOT",
                    "LEPTOS_SITE_PKG_DIR",
                    "LEPTOS_SITE_ADDR",
                    "LEPTOS_ENV",
                ]);
            }
            _ => {}
        }
    }
    out
}

fn is_path_cargo_env(key: &str) -> bool {
    matches!(
        key,
        "CARGO_MANIFEST_DIR" | "CARGO_MANIFEST_PATH" | "OUT_DIR"
    )
}

pub fn parse_build_script_env_keys(output_file: &Path) -> Vec<String> {
    let Ok(bytes) = fs::read(output_file) else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut keys = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        let rest = trimmed
            .strip_prefix("cargo:rustc-env=")
            .or_else(|| trimmed.strip_prefix("cargo::rustc-env="));
        if let Some(kv) = rest
            && let Some((key, _val)) = kv.split_once('=')
            && !key.is_empty()
        {
            keys.push(key.to_string());
        }
    }
    keys
}

fn is_windows_root(root: &str) -> bool {
    root.starts_with(r"\\")
        || (root.len() >= 3
            && root.as_bytes()[0].is_ascii_alphabetic()
            && root.as_bytes()[1] == b':'
            && matches!(root.as_bytes()[2], b'\\' | b'/'))
}

fn strip_root_to_unix_rel(val: &str, root: &str) -> Option<Option<String>> {
    if cfg!(windows) || is_windows_root(root) {
        let val_norm = val.replace('\\', "/");
        let root_norm = root.replace('\\', "/");
        let root_trimmed = root_norm.trim_end_matches('/');
        if root_trimmed.is_empty() {
            return None;
        }
        if val_norm.trim_end_matches('/') == root_trimmed {
            return Some(None);
        }
        let suffix = val_norm
            .strip_prefix(root_trimmed)
            .and_then(|rest| rest.strip_prefix('/'))?;
        if suffix.is_empty() {
            Some(None)
        } else {
            Some(Some(suffix.to_string()))
        }
    } else if val == root {
        Some(None)
    } else {
        val.strip_prefix(root)
            .and_then(|rest| rest.strip_prefix('/'))
            .map(|suffix| Some(suffix.to_string()))
    }
}

fn normalize_env_path_value(
    val: &str,
    out_dir_norm: Option<&str>,
    manifest_dir_norm: Option<&str>,
    canonical_manifest_dir: Option<&str>,
    preserve_out_dir_env_path: bool,
) -> String {
    if let Some(root) = out_dir_norm
        && let Some(rel) = strip_root_to_unix_rel(val, root)
    {
        if preserve_out_dir_env_path {
            return val.to_string();
        }
        return match rel {
            None => format!("{CANONICAL_PREFIX}/out"),
            Some(suffix) => format!("{CANONICAL_PREFIX}/out/{suffix}"),
        };
    }
    if let Some(root) = manifest_dir_norm
        && let Some(rel) = strip_root_to_unix_rel(val, root)
    {
        let canon_src = canonical_manifest_dir.unwrap_or(crate::action_key::CANONICAL_SRC_DIR);
        return match rel {
            None => canon_src.to_string(),
            Some(suffix) => format!("{canon_src}/{suffix}"),
        };
    }
    val.to_string()
}

#[derive(Debug, Default)]
pub struct EnvDiscoveryOptions<'a> {
    pub input_rs: Option<&'a Path>,
    pub direct_extern_crates: &'a [&'a str],
    pub learned_keys: &'a [String],
    pub auto_discovery: bool,
    pub preserve_manifest_env_paths: bool,
    /// When `true`, `OUT_DIR` and any normalized env value under `out_dir_env` keep
    /// their real client path (never rewritten to canonical out path and never
    /// falling through to `manifest_dir` rewriting even when `OUT_DIR` is nested
    /// under `CARGO_MANIFEST_DIR`).
    pub preserve_out_dir_env_path: bool,
    /// Canonical prefix for `CARGO_MANIFEST_DIR`/`CARGO_MANIFEST_PATH` when
    /// `!preserve_manifest_env_paths` (defaults to `"/__shardc__/src"` when `None`).
    pub canonical_manifest_dir: Option<&'a str>,
    pub scan_doc_comments: bool,
    pub strip_rustc_bootstrap: bool,
    /// When `true` (non-`--test` / non-`--cfg test` compilations), skip scanning
    /// submodule files declared strictly under `#[cfg(test)] mod <name>;`.
    pub skip_cfg_test_modules: bool,
    /// Optional precomputed `.rs` scan outcome from an earlier check in the same
    /// invocation, reused to avoid walking `manifest_dir/src` multiple times.
    pub precomputed_rs_scan: Option<&'a RsScanOutcome>,
}

/// Path-safe real `CARGO_MANIFEST_DIR` bind-mount check for ANY crate (including
/// crates.io / git registry crates like `openssl-src`), used ONLY for daemon
/// `learned_manifest_env` and reactive `embeds_canonical_src_path` retry — NOT for
/// proactive `.rs` scanning or `reject_manifest_path_env_dep`.
pub fn can_use_real_manifest_dir_mount_any_crate(
    manifest_dir: Option<&Path>,
    client_env: &HashMap<String, String>,
) -> bool {
    if cfg!(windows) {
        return false;
    }
    let Some(mdir_str) = manifest_dir.and_then(Path::to_str) else {
        return false;
    };
    if client_env.get("CARGO_MANIFEST_DIR").map(String::as_str) != Some(mdir_str) {
        return false;
    }
    if crate::coordinator::validate::validate_real_manifest_dir_mount_path(mdir_str).is_err() {
        return false;
    }
    if let Some(mpath) = client_env.get("CARGO_MANIFEST_PATH")
        && (mpath.contains(['\0', '\n', '\r'])
            || !mpath
                .strip_prefix(mdir_str)
                .is_some_and(|rest| rest.starts_with('/')))
    {
        return false;
    }
    true
}

/// Returns `true` when a workspace crate can safely bind-mount its real
/// `CARGO_MANIFEST_DIR` read-only inside a `linux-ns` (`bwrap`) worker.
pub fn can_use_real_manifest_dir_mount(
    manifest_dir: Option<&Path>,
    client_env: &HashMap<String, String>,
) -> bool {
    crate::client::collect::detect_is_workspace_crate(manifest_dir, client_env)
        && can_use_real_manifest_dir_mount_any_crate(manifest_dir, client_env)
}

/// Path-safe real `OUT_DIR` bind-mount check for any crate (workspace or registry).
/// Returns `true` iff `out_dir_env` is UTF-8, matches `client_env["OUT_DIR"]`, and
/// passes `validate_real_manifest_dir_mount_path`.
pub fn can_use_real_out_dir_mount(
    out_dir_env: Option<&Path>,
    client_env: &HashMap<String, String>,
) -> bool {
    if cfg!(windows) {
        return false;
    }
    let Some(odir_str) = out_dir_env.and_then(Path::to_str) else {
        return false;
    };
    if client_env.get("OUT_DIR").map(String::as_str) != Some(odir_str) {
        return false;
    }
    crate::coordinator::validate::validate_real_manifest_dir_mount_path(odir_str).is_ok()
}

/// Returns `true` when both `manifest_dir` and `out_dir_env` are present and overlap
/// after `lexical_normalize` (equal or ancestor/descendant), meaning `bwrap` cannot
/// bind-mount both real paths simultaneously.
pub fn real_manifest_and_out_dir_mounts_overlap(
    manifest_dir: Option<&Path>,
    out_dir_env: Option<&Path>,
) -> bool {
    let (Some(mdir), Some(odir)) = (manifest_dir, out_dir_env) else {
        return false;
    };
    let mdir_norm = lexical_normalize(mdir);
    let odir_norm = lexical_normalize(odir);
    crate::coordinator::validate::mount_paths_overlap(&mdir_norm, &odir_norm)
}

#[derive(Debug, Clone, Default)]
pub struct CollectedEnvResult {
    pub env_vars: Vec<EnvVar>,
    /// Sorted, deduplicated discovered keys that are present in `client_env`,
    /// NOT hard-denied, NOT already allowlisted/from_build_script/explicitly forwarded,
    /// and blocked specifically by `is_secret_env(key)`.
    pub blocked_secret_keys: Vec<String>,
    /// Sorted, deduplicated keys from direct `.rs` `env!`/`option_env!` scanning or
    /// `options.learned_keys` that are present in `client_env`, not forwarded (not
    /// allowlisted, on-demand test env, build-script env, explicitly forwarded, or
    /// clippy env), and will not be sent remotely (either hard-denied, blocked by
    /// `!is_auto_forward_allowed_env`, or skipped because `options.auto_discovery == false`).
    /// Used to defer early `JobPipelinedMetadata` emission so `EnvDepMismatch` can
    /// trigger a clean local fallback before releasing `.rmeta` to Cargo.
    pub blocked_unforwardable_env_keys: Vec<String>,
    /// True when the crate's `.rs` files directly reference `env!`/`option_env!` for
    /// `CARGO_MANIFEST_DIR`, `CARGO_MANIFEST_PATH`, or `OUT_DIR`, OR when
    /// `direct_extern_crates` includes `rust_embed` / `rust_embed_impl`.
    /// Used on Attempt 1 (when `!preserve_manifest_env_paths`) to defer early
    /// `JobPipelinedMetadata` emission until `ActionResult` passes `.rodata` leak checks,
    /// preventing downstream `error[E0460]` SVH mismatch races on cold builds.
    pub uses_canonical_path_env_macro: bool,
    /// True when the crate's `.rs` scan hit `MAX_ENV_SCAN_FILES` or `MAX_ENV_SCAN_BYTES`
    /// before completing traversal (and on-demand scan needs were not already satisfied).
    pub env_scan_truncated: bool,
    pub rs_scan_completed: bool,
    pub out_dir_env_referenced_in_rs: bool,
    pub has_non_literal_env_macro: bool,
    pub has_include_macro: bool,
    pub has_path_attribute: bool,
    pub other_env_var_references_out_dir: bool,
    pub preserve_out_dir_env_path: bool,
}

impl CollectedEnvResult {
    /// Returns true iff the complete `.rs` scan and env collection prove the
    /// crate's own source code and forwarded env vars cannot read `OUT_DIR`.
    pub fn proves_crate_source_does_not_read_out_dir(&self) -> bool {
        self.rs_scan_completed
            && !self.env_scan_truncated
            && !self.out_dir_env_referenced_in_rs
            && !self.has_non_literal_env_macro
            && !self.has_include_macro
            && !self.has_path_attribute
            && !self.other_env_var_references_out_dir
            && !self.preserve_out_dir_env_path
    }
}

pub fn collect_normalized_env(
    client_env: &HashMap<String, String>,
    manifest_dir: Option<&Path>,
    out_dir: Option<&Path>,
    forward_env: &[String],
) -> Vec<EnvVar> {
    collect_normalized_env_with_options(
        client_env,
        manifest_dir,
        out_dir,
        forward_env,
        &EnvDiscoveryOptions {
            auto_discovery: true,
            ..Default::default()
        },
    )
    .env_vars
}

pub fn collect_normalized_env_for_crate(
    client_env: &HashMap<String, String>,
    manifest_dir: Option<&Path>,
    out_dir: Option<&Path>,
    forward_env: &[String],
    input_rs: Option<&Path>,
) -> Vec<EnvVar> {
    collect_normalized_env_with_options(
        client_env,
        manifest_dir,
        out_dir,
        forward_env,
        &EnvDiscoveryOptions {
            input_rs,
            auto_discovery: true,
            ..Default::default()
        },
    )
    .env_vars
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ClippyEnvOptions<'a> {
    pub canonical_clippy_conf_dir: Option<&'a str>,
}

fn is_clippy_env_key(key: &str) -> bool {
    key.as_bytes()
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"CLIPPY_"))
}

pub fn collect_normalized_env_with_options(
    client_env: &HashMap<String, String>,
    manifest_dir: Option<&Path>,
    out_dir: Option<&Path>,
    forward_env: &[String],
    options: &EnvDiscoveryOptions<'_>,
) -> CollectedEnvResult {
    collect_normalized_env_with_clippy_options(
        client_env,
        manifest_dir,
        out_dir,
        forward_env,
        options,
        None,
    )
}

pub fn collect_normalized_env_with_clippy_options(
    client_env: &HashMap<String, String>,
    manifest_dir: Option<&Path>,
    out_dir: Option<&Path>,
    forward_env: &[String],
    options: &EnvDiscoveryOptions<'_>,
    clippy_options: Option<ClippyEnvOptions<'_>>,
) -> CollectedEnvResult {
    let out_dir_norm = out_dir
        .map(lexical_normalize)
        .filter(|p| p != Path::new("/"));
    let manifest_dir_norm = manifest_dir
        .map(lexical_normalize)
        .filter(|p| p != Path::new("/"));

    let out_dir_str = out_dir_norm
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned());
    let manifest_dir_str = manifest_dir_norm
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned());

    let build_script_keys: HashSet<String> = out_dir_norm
        .as_deref()
        .and_then(Path::parent)
        .map(|parent| {
            // Legacy Cargo (< 1.100) writes build script stdout to `<OUT_DIR>/../output`;
            // Cargo >= 1.100 (new build-dir layout) writes it to `<OUT_DIR>/../run/stdout`.
            let mut keys = parse_build_script_env_keys(&parent.join("output"));
            keys.extend(parse_build_script_env_keys(
                &parent.join("run").join("stdout"),
            ));
            keys
        })
        .unwrap_or_default()
        .into_iter()
        .collect();

    let forward_set: HashSet<&str> = forward_env.iter().map(String::as_str).collect();

    let has_bin_exe_env = client_env.keys().any(|k| k.starts_with("CARGO_BIN_EXE_"));
    let has_tmpdir_env = client_env.contains_key("CARGO_TARGET_TMPDIR");
    let owned_rs_scan;
    let rs_scan: &RsScanOutcome = if let Some(pre) = options.precomputed_rs_scan {
        pre
    } else {
        owned_rs_scan = scan_crate_rs_for_env_impl(
            manifest_dir,
            options.input_rs,
            has_bin_exe_env,
            has_tmpdir_env,
            options.auto_discovery,
            options.scan_doc_comments,
            options.skip_cfg_test_modules,
            MAX_ENV_SCAN_FILES,
            MAX_ENV_SCAN_BYTES,
        );
        &owned_rs_scan
    };

    let uses_canonical_path_env_macro = rs_scan.discovered_keys.contains("CARGO_MANIFEST_DIR")
        || rs_scan.discovered_keys.contains("CARGO_MANIFEST_PATH")
        || rs_scan.has_non_include_out_dir_env
        || options
            .direct_extern_crates
            .iter()
            .any(|c| matches!(*c, "rust_embed" | "rust_embed_impl"));

    let mut direct_or_learned_keys: HashSet<String> =
        rs_scan.discovered_keys.iter().cloned().collect();
    direct_or_learned_keys.extend(options.learned_keys.iter().cloned());
    let matches_direct_or_learned = |k: &str| -> bool {
        if cfg!(windows) {
            direct_or_learned_keys
                .iter()
                .any(|d| d.eq_ignore_ascii_case(k))
        } else {
            direct_or_learned_keys.contains(k)
        }
    };

    let out_dir_env_referenced_in_rs =
        rs_scan.has_out_dir_bytes || rs_scan.discovered_keys.contains("OUT_DIR");

    let mut auto_discovered_keys: HashSet<String> = HashSet::new();
    let mut config_relative_keys: HashSet<String> = HashSet::new();
    if options.auto_discovery {
        if let Some(mdir) = manifest_dir {
            let (cfg_keys, cfg_rel_keys) = discover_cargo_config_env_keys(mdir, client_env);
            auto_discovered_keys.extend(cfg_keys);
            config_relative_keys = cfg_rel_keys;
        }
        auto_discovered_keys.extend(rs_scan.discovered_keys.iter().cloned());
        auto_discovered_keys.extend(options.learned_keys.iter().cloned());
        auto_discovered_keys.extend(
            proc_macro_ecosystem_env_keys(options.direct_extern_crates)
                .into_iter()
                .map(str::to_string),
        );
    }

    let canonical_out_prefix = format!("{CANONICAL_PREFIX}/out");
    let out_dir_canon_str = out_dir
        .and_then(|d| crate::platform::canonicalize_clean(d).ok())
        .filter(|p| p != Path::new("/"))
        .map(|p| p.to_string_lossy().into_owned());
    let value_references_out_dir = |s: &str| -> bool {
        s.contains(&canonical_out_prefix)
            || out_dir_str
                .as_deref()
                .is_some_and(|o| !o.is_empty() && s.contains(o))
            || out_dir_canon_str
                .as_deref()
                .is_some_and(|o| !o.is_empty() && s.contains(o))
    };

    let mut collected: BTreeMap<String, String> = BTreeMap::new();
    let mut blocked_secret_keys: BTreeSet<String> = BTreeSet::new();
    let mut blocked_unforwardable_env_keys: BTreeSet<String> = BTreeSet::new();
    let mut other_env_var_references_out_dir = false;

    for (key, val) in client_env {
        if is_hard_denied_env(key) {
            if matches_direct_or_learned(key) {
                blocked_unforwardable_env_keys.insert(key.clone());
            }
            continue;
        }
        if is_clippy_env_key(key)
            || (options.strip_rustc_bootstrap && key.eq_ignore_ascii_case("RUSTC_BOOTSTRAP"))
        {
            continue;
        }
        let allowlisted = is_allowlisted_cargo_env(key);
        let on_demand = is_on_demand_cargo_test_env(key)
            && ((rs_scan.include_bin_exe && key.starts_with("CARGO_BIN_EXE_"))
                || (rs_scan.include_target_tmpdir && key == "CARGO_TARGET_TMPDIR"));
        let from_build_script = build_script_keys.contains(key);
        let forwarded = forward_set.contains(key.as_str());
        let discovered = options.auto_discovery && auto_discovered_keys.contains(key);

        if !allowlisted && !on_demand && !from_build_script && !forwarded {
            if matches_direct_or_learned(key)
                && (!discovered || !is_auto_forward_allowed_env(key))
            {
                blocked_unforwardable_env_keys.insert(key.clone());
            }
            if !discovered {
                continue;
            }
            if !is_auto_forward_allowed_env(key) {
                if is_secret_env(key) {
                    blocked_secret_keys.insert(key.clone());
                }
                continue;
            }
        }

        let skip_manifest_path_norm = options.preserve_manifest_env_paths
            && matches!(key.as_str(), "CARGO_MANIFEST_DIR" | "CARGO_MANIFEST_PATH");
        let normalize_path = !skip_manifest_path_norm
            && (is_path_cargo_env(key)
                || from_build_script
                || (discovered && config_relative_keys.contains(key)));
        let final_val = if normalize_path {
            normalize_env_path_value(
                val,
                out_dir_str.as_deref(),
                manifest_dir_str.as_deref(),
                options.canonical_manifest_dir,
                options.preserve_out_dir_env_path,
            )
        } else {
            val.clone()
        };

        if key != "OUT_DIR" && (value_references_out_dir(val) || value_references_out_dir(&final_val))
        {
            other_env_var_references_out_dir = true;
        }

        collected.insert(key.clone(), final_val);
    }

    collected.retain(|k, _| !is_clippy_env_key(k));
    if let Some(clippy) = clippy_options {
        if let Some(args) = client_env.get("CLIPPY_ARGS")
            && crate::action_key::validate_clippy_args(args).is_ok()
        {
            if value_references_out_dir(args) {
                other_env_var_references_out_dir = true;
            }
            collected.insert("CLIPPY_ARGS".to_string(), args.clone());
        }
        if let Some(val) = client_env.get("CLIPPY_DISABLE_DOCS_LINKS")
            && crate::action_key::validate_clippy_disable_docs_links(val).is_ok()
        {
            if value_references_out_dir(val) {
                other_env_var_references_out_dir = true;
            }
            collected.insert("CLIPPY_DISABLE_DOCS_LINKS".to_string(), val.clone());
        }
        if let Some(conf_dir) = clippy.canonical_clippy_conf_dir {
            if value_references_out_dir(conf_dir) {
                other_env_var_references_out_dir = true;
            }
            collected.insert("CLIPPY_CONF_DIR".to_string(), conf_dir.to_string());
        }
    }

    CollectedEnvResult {
        env_vars: collected
            .into_iter()
            .map(|(key, value)| EnvVar { key, value })
            .collect(),
        blocked_secret_keys: blocked_secret_keys.into_iter().collect(),
        blocked_unforwardable_env_keys: blocked_unforwardable_env_keys.into_iter().collect(),
        uses_canonical_path_env_macro,
        env_scan_truncated: rs_scan.truncated,
        rs_scan_completed: rs_scan.rs_scan_completed,
        out_dir_env_referenced_in_rs,
        has_non_literal_env_macro: rs_scan.has_non_literal_env_macro,
        has_include_macro: rs_scan.has_include_macro,
        has_path_attribute: rs_scan.has_path_attribute,
        other_env_var_references_out_dir,
        preserve_out_dir_env_path: options.preserve_out_dir_env_path,
    }
}

/// Rewrites host/target-derived `CARGO_CFG_*` entries in `env_vars` to match
/// `worker_host_triple` (`x86_64-unknown-linux-gnu` or `aarch64-unknown-linux-gnu`),
/// stripping macOS/Darwin-specific cfg vars and returning a deduplicated, key-sorted
/// `Vec<crate::proto::EnvVar>` (built via `BTreeMap`).
/// Returns `None` if `worker_host_triple` is unsupported.
pub fn synthesize_linux_shadow_env(
    env_vars: &[(String, String)],
    worker_host_triple: &str,
) -> Option<Vec<crate::proto::EnvVar>> {
    let arch = match worker_host_triple {
        "x86_64-unknown-linux-gnu" => "x86_64",
        "aarch64-unknown-linux-gnu" => "aarch64",
        _ => return None,
    };

    let mut out: BTreeMap<String, String> = BTreeMap::new();
    let mut saw_any_cfg = false;

    for (k, v) in env_vars {
        if k.starts_with("CARGO_CFG_") {
            saw_any_cfg = true;
        }
        if k.starts_with("CARGO_CFG_TARGET_")
            || matches!(
                k.as_str(),
                "CARGO_CFG_UNIX"
                    | "CARGO_CFG_MACOS"
                    | "CARGO_CFG_DARWIN"
                    | "CARGO_CFG_WINDOWS"
                    | "CARGO_CFG_MSVC"
                    | "CARGO_CFG_APPLE"
            )
        {
            continue;
        }
        out.insert(k.clone(), v.clone());
    }

    if saw_any_cfg {
        out.insert("CARGO_CFG_TARGET_ARCH".to_string(), arch.to_string());
        out.insert("CARGO_CFG_TARGET_ENDIAN".to_string(), "little".to_string());
        out.insert("CARGO_CFG_TARGET_ENV".to_string(), "gnu".to_string());
        out.insert("CARGO_CFG_TARGET_FAMILY".to_string(), "unix".to_string());
        out.insert("CARGO_CFG_TARGET_OS".to_string(), "linux".to_string());
        out.insert(
            "CARGO_CFG_TARGET_POINTER_WIDTH".to_string(),
            "64".to_string(),
        );
        out.insert(
            "CARGO_CFG_TARGET_VENDOR".to_string(),
            "unknown".to_string(),
        );
        out.insert("CARGO_CFG_UNIX".to_string(), String::new());
    }

    Some(
        out.into_iter()
            .map(|(key, value)| EnvVar { key, value })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn env_allowlist_excludes_build_rs_and_shell_noise() {
        let dir = TempDir::new().unwrap();
        let manifest_dir = dir.path();

        let mut client_env = HashMap::new();
        // Should be excluded
        client_env.insert("OPT_LEVEL".into(), "3".into());
        client_env.insert("DEBUG".into(), "false".into());
        client_env.insert("HOST".into(), "x86_64-unknown-linux-gnu".into());
        client_env.insert("TARGET".into(), "x86_64-unknown-linux-gnu".into());
        client_env.insert("DEP_FOO_ROOT".into(), "/usr".into());
        client_env.insert("CARGO_MAKEFLAGS".into(), "--jobserver-auth=3,4".into());
        client_env.insert("LD_LIBRARY_PATH".into(), "/tmp/lib".into());
        client_env.insert("AWS_SECRET_ACCESS_KEY".into(), "supersecret".into());

        // Should be included
        client_env.insert("CARGO_PKG_NAME".into(), "my_crate".into());
        client_env.insert("CARGO_BIN_NAME".into(), "my_bin".into());
        client_env.insert("CARGO_FEATURE_DEFAULT".into(), "1".into());
        client_env.insert("RUSTC_BOOTSTRAP".into(), "1".into());
        client_env.insert(
            "CARGO_MANIFEST_DIR".into(),
            manifest_dir.to_string_lossy().into_owned(),
        );
        client_env.insert(
            "CARGO_MANIFEST_PATH".into(),
            manifest_dir.join("Cargo.toml").to_string_lossy().into_owned(),
        );

        let forward = vec![
            "CARGO_MAKEFLAGS".to_string(),
            "LD_LIBRARY_PATH".to_string(),
        ];
        let env = collect_normalized_env(&client_env, Some(manifest_dir), None, &forward);
        let map: HashMap<String, String> = env.into_iter().map(|e| (e.key, e.value)).collect();

        for excluded in [
            "OPT_LEVEL",
            "DEBUG",
            "HOST",
            "TARGET",
            "DEP_FOO_ROOT",
            "CARGO_MAKEFLAGS",
            "LD_LIBRARY_PATH",
            "AWS_SECRET_ACCESS_KEY",
        ] {
            assert!(!map.contains_key(excluded), "{excluded} must be excluded");
        }

        assert_eq!(map.get("CARGO_PKG_NAME").map(String::as_str), Some("my_crate"));
        assert_eq!(map.get("CARGO_BIN_NAME").map(String::as_str), Some("my_bin"));
        assert_eq!(map.get("CARGO_FEATURE_DEFAULT").map(String::as_str), Some("1"));
        assert_eq!(map.get("RUSTC_BOOTSTRAP").map(String::as_str), Some("1"));
        assert_eq!(
            map.get("CARGO_MANIFEST_DIR").map(String::as_str),
            Some("/__shardc__/src")
        );
        assert_eq!(
            map.get("CARGO_MANIFEST_PATH").map(String::as_str),
            Some("/__shardc__/src/Cargo.toml")
        );
    }

    #[test]
    fn env_build_script_rustc_env_and_nested_out_dir_precedence() {
        let dir = TempDir::new().unwrap();
        let manifest_dir = dir.path();
        let build_dir = manifest_dir.join("target/debug/build/pkg-abc");
        let out_dir = build_dir.join("out");
        fs::create_dir_all(&out_dir).unwrap();

        // <OUT_DIR>/../output declares both old `cargo:` and new `cargo::` syntax.
        // Also includes a hard-denied key to verify denylist enforcement.
        fs::write(
            build_dir.join("output"),
            format!(
                "cargo:rustc-env=GENERATED_FILE={}/gen.rs\r\n\
                 cargo::rustc-env=CUSTOM_FLAG=from_build_rs\n\
                 cargo:rustc-env=LD_LIBRARY_PATH=/bad\n\
                 cargo:rerun-if-changed=build.rs\n",
                out_dir.display()
            ),
        )
        .unwrap();

        let mut client_env = HashMap::new();
        client_env.insert(
            "CARGO_MANIFEST_DIR".into(),
            manifest_dir.to_string_lossy().into_owned(),
        );
        client_env.insert("OUT_DIR".into(), out_dir.to_string_lossy().into_owned());
        client_env.insert(
            "GENERATED_FILE".into(),
            out_dir.join("gen.rs").to_string_lossy().into_owned(),
        );
        // Live override from client_env (.cargo/config.toml [env]) takes precedence over output file value
        client_env.insert("CUSTOM_FLAG".into(), "live_override".into());
        client_env.insert("LD_LIBRARY_PATH".into(), "/bad".into());

        let env = collect_normalized_env(&client_env, Some(manifest_dir), Some(&out_dir), &[]);
        let map: HashMap<String, String> = env.into_iter().map(|e| (e.key, e.value)).collect();

        assert_eq!(map.get("OUT_DIR").map(String::as_str), Some("/__shardc__/out"));
        // Nested OUT_DIR must normalize to /__shardc__/out/..., NOT /__shardc__/src/target/...
        assert_eq!(
            map.get("GENERATED_FILE").map(String::as_str),
            Some("/__shardc__/out/gen.rs")
        );
        assert_eq!(
            map.get("CUSTOM_FLAG").map(String::as_str),
            Some("live_override")
        );
        assert!(!map.contains_key("LD_LIBRARY_PATH"));
    }

    #[test]
    fn env_build_script_rustc_env_supports_cargo_1100_run_stdout_layout() {
        let dir = TempDir::new().unwrap();
        let manifest_dir = dir.path();
        let build_dir = manifest_dir.join("target/release/build/pkg/54af73fc62869424");
        let out_dir = build_dir.join("out");
        let run_dir = build_dir.join("run");
        fs::create_dir_all(&out_dir).unwrap();
        fs::create_dir_all(&run_dir).unwrap();

        fs::write(
            run_dir.join("stdout"),
            "cargo::rustc-env=MY_BUILD_TAG=from_cargo_1100\n",
        )
        .unwrap();

        let mut client_env = HashMap::new();
        client_env.insert("OUT_DIR".into(), out_dir.to_string_lossy().into_owned());
        client_env.insert("MY_BUILD_TAG".into(), "from_cargo_1100".into());

        let env = collect_normalized_env(&client_env, Some(manifest_dir), Some(&out_dir), &[]);
        let map: HashMap<String, String> = env.into_iter().map(|e| (e.key, e.value)).collect();

        assert_eq!(
            map.get("MY_BUILD_TAG").map(String::as_str),
            Some("from_cargo_1100")
        );
    }

    #[test]
    fn allowlists_cargo_bin_exe_and_target_tmpdir_verbatim() {
        let dir = TempDir::new().unwrap();
        let manifest_dir = dir.path();
        let out_dir = manifest_dir.join("target/debug/build/pkg/out");
        let bin_shardc = manifest_dir.join("target/debug/shardc");
        let bin_app = manifest_dir.join("target/debug/app_bin");
        let target_tmpdir = manifest_dir.join("target/tmp/app-123");

        let mut client_env = HashMap::new();
        client_env.insert(
            "CARGO_MANIFEST_DIR".into(),
            manifest_dir.to_string_lossy().into_owned(),
        );
        client_env.insert("OUT_DIR".into(), out_dir.to_string_lossy().into_owned());
        client_env.insert(
            "CARGO_BIN_EXE_shardc".into(),
            bin_shardc.to_string_lossy().into_owned(),
        );
        client_env.insert(
            "CARGO_BIN_EXE_app_bin".into(),
            bin_app.to_string_lossy().into_owned(),
        );
        client_env.insert(
            "CARGO_TARGET_TMPDIR".into(),
            target_tmpdir.to_string_lossy().into_owned(),
        );

        let env = collect_normalized_env(&client_env, Some(manifest_dir), Some(&out_dir), &[]);
        let map: HashMap<String, String> = env.into_iter().map(|e| (e.key, e.value)).collect();

        assert_eq!(
            map.get("CARGO_MANIFEST_DIR").map(String::as_str),
            Some("/__shardc__/src")
        );
        assert_eq!(
            map.get("OUT_DIR").map(String::as_str),
            Some("/__shardc__/out")
        );
        assert_eq!(
            map.get("CARGO_BIN_EXE_shardc").map(String::as_str),
            Some(bin_shardc.to_string_lossy().as_ref())
        );
        assert_eq!(
            map.get("CARGO_BIN_EXE_app_bin").map(String::as_str),
            Some(bin_app.to_string_lossy().as_ref())
        );
        assert_eq!(
            map.get("CARGO_TARGET_TMPDIR").map(String::as_str),
            Some(target_tmpdir.to_string_lossy().as_ref())
        );
    }

    #[test]
    fn distinct_cargo_bin_exe_paths_produce_distinct_normalized_env() {
        let dir = TempDir::new().unwrap();
        let manifest_dir = dir.path();

        let mut env_a = HashMap::new();
        env_a.insert(
            "CARGO_MANIFEST_DIR".into(),
            manifest_dir.to_string_lossy().into_owned(),
        );
        env_a.insert(
            "CARGO_BIN_EXE_app_bin".into(),
            "/workspace-a/target/debug/app_bin".into(),
        );

        let mut env_b = HashMap::new();
        env_b.insert(
            "CARGO_MANIFEST_DIR".into(),
            manifest_dir.to_string_lossy().into_owned(),
        );
        env_b.insert(
            "CARGO_BIN_EXE_app_bin".into(),
            "/workspace-b/target/debug/app_bin".into(),
        );

        let norm_a = collect_normalized_env(&env_a, Some(manifest_dir), None, &[]);
        let norm_b = collect_normalized_env(&env_b, Some(manifest_dir), None, &[]);
        assert_ne!(norm_a, norm_b);
    }

    #[test]
    fn hard_denies_shardc_auth_token() {
        let dir = TempDir::new().unwrap();
        let manifest_dir = dir.path();

        let mut client_env = HashMap::new();
        client_env.insert("CARGO_PKG_NAME".into(), "my_crate".into());
        client_env.insert("SHARDC_AUTH_TOKEN".into(), "super-secret-cluster-token".into());

        let forward = vec!["SHARDC_AUTH_TOKEN".to_string()];
        let env = collect_normalized_env(&client_env, Some(manifest_dir), None, &forward);
        let map: HashMap<String, String> = env.into_iter().map(|e| (e.key, e.value)).collect();

        assert!(!map.contains_key("SHARDC_AUTH_TOKEN"));
        assert_eq!(map.get("CARGO_PKG_NAME").map(String::as_str), Some("my_crate"));
    }

    #[test]
    fn on_demand_cargo_bin_exe_only_included_when_referenced_by_test_source() {
        let dir = TempDir::new().unwrap();
        let manifest_dir = dir.path();
        let tests_dir = manifest_dir.join("tests");
        let common_dir = tests_dir.join("common");
        fs::create_dir_all(&common_dir).unwrap();
        fs::create_dir_all(manifest_dir.join("src")).unwrap();

        let plain_rs = tests_dir.join("plain.rs");
        let uses_bin_rs = tests_dir.join("uses_bin.rs");
        let common_mod_rs = common_dir.join("mod.rs");

        fs::write(&plain_rs, "#[test]\nfn plain() { assert_eq!(1, 1); }\n").unwrap();
        fs::write(
            &uses_bin_rs,
            "#[test]\nfn uses_bin() {\n    let _ = env!(\"CARGO_BIN_EXE_app_bin\");\n    let _ = env!(\"CARGO_TARGET_TMPDIR\");\n}\n",
        )
        .unwrap();
        fs::write(&common_mod_rs, "pub fn helper() -> usize { 42 }\n").unwrap();
        fs::write(manifest_dir.join("src/lib.rs"), "pub fn lib_fn() {}\n").unwrap();

        let mut client_env = HashMap::new();
        client_env.insert(
            "CARGO_MANIFEST_DIR".into(),
            manifest_dir.to_string_lossy().into_owned(),
        );
        client_env.insert("CARGO_PKG_NAME".into(), "test_crate".into());
        client_env.insert(
            "CARGO_BIN_EXE_app_bin".into(),
            "/tmp/target-a/debug/app_bin".into(),
        );
        client_env.insert(
            "CARGO_TARGET_TMPDIR".into(),
            "/tmp/target-a/tmp/it".into(),
        );

        let plain_env: HashMap<String, String> = collect_normalized_env_for_crate(
            &client_env,
            Some(manifest_dir),
            None,
            &[],
            Some(&plain_rs),
        )
        .into_iter()
        .map(|e| (e.key, e.value))
        .collect();
        assert!(!plain_env.contains_key("CARGO_BIN_EXE_app_bin"));
        assert!(!plain_env.contains_key("CARGO_TARGET_TMPDIR"));
        assert_eq!(
            plain_env.get("CARGO_PKG_NAME").map(String::as_str),
            Some("test_crate")
        );

        let uses_env: HashMap<String, String> = collect_normalized_env_for_crate(
            &client_env,
            Some(manifest_dir),
            None,
            &[],
            Some(&uses_bin_rs),
        )
        .into_iter()
        .map(|e| (e.key, e.value))
        .collect();
        assert_eq!(
            uses_env.get("CARGO_BIN_EXE_app_bin").map(String::as_str),
            Some("/tmp/target-a/debug/app_bin")
        );
        assert_eq!(
            uses_env.get("CARGO_TARGET_TMPDIR").map(String::as_str),
            Some("/tmp/target-a/tmp/it")
        );
    }

    #[test]
    fn secret_and_host_noise_guards_classify_correctly() {
        for secret in [
            "AWS_SECRET_ACCESS_KEY",
            "MY_API_KEY",
            "API_KEY_PROD",
            "SECRET_KEY",
            "PASSWORD_FILE",
            "TOKEN_VALUE",
            "PRIVATE_KEY_PEM",
            "AUTH_HEADER",
            "CREDENTIAL_PATH",
            "DATABASE_URL",
            "TEST_DATABASE_URL",
            "CREDENTIALS_FILE",
            "SECRETS_DIR",
            "GITHUB_TOKEN",
            "APP_PASSWORD",
        ] {
            assert!(is_secret_env(secret), "{secret} must be classified as secret");
            assert!(
                !is_auto_forward_allowed_env(secret),
                "{secret} must not be auto-forwardable"
            );
        }

        for noise in ["HOME", "USER", "PATH", "XDG_RUNTIME_DIR", "TMUX_PANE"] {
            assert!(
                is_host_noise_env(noise),
                "{noise} must be classified as host noise"
            );
            assert!(
                !is_auto_forward_allowed_env(noise),
                "{noise} must not be auto-forwardable"
            );
        }

        for allowed in [
            "GIT_SHA",
            "CI",
            "SQLX_OFFLINE",
            "BUILD_TAG",
            "CARGO_BIN_EXE_app",
            "CARGO_TARGET_TMPDIR",
        ] {
            assert!(
                is_auto_forward_allowed_env(allowed),
                "{allowed} must be auto-forwardable"
            );
        }
    }

    #[test]
    fn discovers_project_cargo_config_env_and_skips_cargo_home() {
        let dir = TempDir::new().unwrap();
        let workspace = dir.path().join("workspace");
        let crate_dir = workspace.join("crates/app");
        let cargo_home = dir.path().join("cargo_home");
        let home_dir = dir.path().join("home");
        fs::create_dir_all(workspace.join(".cargo")).unwrap();
        fs::create_dir_all(&crate_dir).unwrap();
        fs::create_dir_all(&cargo_home).unwrap();
        fs::create_dir_all(home_dir.join(".cargo")).unwrap();

        fs::write(
            workspace.join(".cargo/config.toml"),
            r#"
[env]
M8G_CFG_TAG = "from-workspace"
M8G_REL_ASSET = { value = "assets/data.bin", relative = true }
M8G_CFG_API_KEY = "cfg-secret"
"#,
        )
        .unwrap();
        fs::write(
            cargo_home.join("config.toml"),
            "[env]\nM8G_GLOBAL_DECOY = \"from-cargo-home\"\n",
        )
        .unwrap();
        fs::write(
            home_dir.join(".cargo/config.toml"),
            "[env]\nM8G_HOME_DECOY = \"from-home\"\n",
        )
        .unwrap();

        let mut client_env = HashMap::new();
        client_env.insert(
            "CARGO_HOME".into(),
            cargo_home.to_string_lossy().into_owned(),
        );
        client_env.insert("HOME".into(), home_dir.to_string_lossy().into_owned());
        client_env.insert("M8G_CFG_TAG".into(), "from-workspace".into());
        client_env.insert(
            "M8G_REL_ASSET".into(),
            crate_dir.join("assets/data.bin").to_string_lossy().into_owned(),
        );
        client_env.insert("M8G_CFG_API_KEY".into(), "cfg-secret".into());
        client_env.insert("M8G_GLOBAL_DECOY".into(), "from-cargo-home".into());
        client_env.insert("M8G_HOME_DECOY".into(), "from-home".into());

        let result = collect_normalized_env_with_options(
            &client_env,
            Some(&crate_dir),
            None,
            &[],
            &EnvDiscoveryOptions {
                auto_discovery: true,
                ..Default::default()
            },
        );
        let map: HashMap<String, String> = result
            .env_vars
            .into_iter()
            .map(|e| (e.key, e.value))
            .collect();

        assert_eq!(
            map.get("M8G_CFG_TAG").map(String::as_str),
            Some("from-workspace")
        );
        assert_eq!(
            map.get("M8G_REL_ASSET").map(String::as_str),
            Some("/__shardc__/src/assets/data.bin")
        );
        assert!(!map.contains_key("M8G_CFG_API_KEY"));
        assert!(!map.contains_key("M8G_GLOBAL_DECOY"));
        assert!(!map.contains_key("M8G_HOME_DECOY"));
        assert_eq!(
            result.blocked_secret_keys,
            vec!["M8G_CFG_API_KEY".to_string()]
        );
    }

    #[test]
    fn rs_byte_scanner_parses_env_and_option_env_with_comments_chars_raw_idents_and_nested_macros() {
        let src = br##"
// env!("COMMENTED")
/* /* nested */ env!("BLOCK") */
fn main() {
    let _ = env!("A");
    let _ = std::env!("B");
    let _ = core::option_env!(r#"C"#);
    let _ = option_env!["D"];
    let _ = "env!(\"IN_STR\")";
    let _ = my_env!("WRONG");
    let q = '"';
    let sq = '\'';
    let uq = '\u{10_FFFF}';
    let bq = b'"';
    let _ = r#type;
    let _s: &'static str = "x";
    let _ = env!("AFTER_TRAPS");
    let _ = env!(concat!("CARGO_BIN_EXE_", "foo"));
    let _ = env!(my_macro!(r#"a"b)"#, /* ) */ ')'));
    let _ = env!("AFTER_NON_LITERAL_TRAPS");
    let _ = (q, sq, uq, bq);
}
"##;

        let mut keys = HashSet::new();
        let mut found_bin_exe = false;
        let mut found_tmpdir = false;
        scan_rs_bytes_for_env_macros(
            src,
            false,
            &mut keys,
            &mut found_bin_exe,
            &mut found_tmpdir,
        );

        for expected in ["A", "B", "C", "D", "AFTER_TRAPS", "AFTER_NON_LITERAL_TRAPS"] {
            assert!(keys.contains(expected), "missing key {expected}");
        }
        for ignored in ["COMMENTED", "BLOCK", "IN_STR", "WRONG"] {
            assert!(!keys.contains(ignored), "should ignore {ignored}");
        }
        assert!(found_bin_exe);
        assert!(!found_tmpdir);
    }

    #[test]
    fn auto_discovery_false_preserves_m8f_bin_exe_and_blocks_general_scan() {
        let dir = TempDir::new().unwrap();
        let manifest_dir = dir.path();
        fs::create_dir_all(manifest_dir.join(".cargo")).unwrap();
        fs::create_dir_all(manifest_dir.join("src")).unwrap();
        fs::write(
            manifest_dir.join(".cargo/config.toml"),
            "[env]\nFROM_CFG = \"yes\"\n",
        )
        .unwrap();
        let main_rs = manifest_dir.join("src/main.rs");
        fs::write(
            &main_rs,
            r#"
fn main() {
    let _ = env!("MY_TAG");
    let _ = env!("CARGO_BIN_EXE_app");
    let _ = option_env!("SHARDC_AUTH_TOKEN");
    let _ = option_env!("OPTED_IN_TOKEN");
    let _ = option_env!("BLOCKED_API_KEY");
}
"#,
        )
        .unwrap();

        let mut client_env = HashMap::new();
        client_env.insert("CARGO_BIN_EXE_app".into(), "/tmp/app".into());
        client_env.insert("MY_TAG".into(), "tag1".into());
        client_env.insert("FROM_CFG".into(), "yes".into());
        client_env.insert("SQLX_OFFLINE".into(), "true".into());
        client_env.insert("LEARNED_KEY".into(), "learned".into());
        client_env.insert("SHARDC_AUTH_TOKEN".into(), "cluster-secret".into());
        client_env.insert("OPTED_IN_TOKEN".into(), "ok".into());
        client_env.insert("BLOCKED_API_KEY".into(), "nope".into());

        let forward = vec!["OPTED_IN_TOKEN".to_string()];
        let learned = vec!["LEARNED_KEY".to_string()];

        let disabled = collect_normalized_env_with_options(
            &client_env,
            Some(manifest_dir),
            None,
            &forward,
            &EnvDiscoveryOptions {
                input_rs: Some(&main_rs),
                direct_extern_crates: &["sqlx_macros"],
                learned_keys: &learned,
                auto_discovery: false,
                preserve_manifest_env_paths: false,
                canonical_manifest_dir: None,
                ..Default::default()
            },
        );
        let disabled_map: HashMap<String, String> = disabled
            .env_vars
            .into_iter()
            .map(|e| (e.key, e.value))
            .collect();
        assert_eq!(
            disabled_map.get("CARGO_BIN_EXE_app").map(String::as_str),
            Some("/tmp/app")
        );
        assert_eq!(
            disabled_map.get("OPTED_IN_TOKEN").map(String::as_str),
            Some("ok")
        );
        assert!(!disabled_map.contains_key("MY_TAG"));
        assert!(!disabled_map.contains_key("FROM_CFG"));
        assert!(!disabled_map.contains_key("SQLX_OFFLINE"));
        assert!(!disabled_map.contains_key("LEARNED_KEY"));
        assert!(!disabled_map.contains_key("SHARDC_AUTH_TOKEN"));
        assert!(!disabled_map.contains_key("BLOCKED_API_KEY"));
        assert!(disabled.blocked_secret_keys.is_empty());

        // With auto_discovery enabled, SHARDC_AUTH_TOKEN and explicitly forwarded
        // OPTED_IN_TOKEN still must never appear in blocked_secret_keys.
        let enabled = collect_normalized_env_with_options(
            &client_env,
            Some(manifest_dir),
            None,
            &forward,
            &EnvDiscoveryOptions {
                input_rs: Some(&main_rs),
                direct_extern_crates: &["sqlx_macros"],
                learned_keys: &learned,
                auto_discovery: true,
                preserve_manifest_env_paths: false,
                canonical_manifest_dir: None,
                ..Default::default()
            },
        );
        assert_eq!(
            enabled.blocked_secret_keys,
            vec!["BLOCKED_API_KEY".to_string()]
        );
    }

    #[test]
    fn proc_macro_ecosystem_allowlist_gates_by_direct_extern() {
        let mut client_env = HashMap::new();
        client_env.insert("SQLX_OFFLINE".into(), "true".into());
        client_env.insert("SQLX_OFFLINE_DIR".into(), ".sqlx".into());

        let with_sqlx = collect_normalized_env_with_options(
            &client_env,
            None,
            None,
            &[],
            &EnvDiscoveryOptions {
                direct_extern_crates: &["serde_derive", "sqlx_macros"],
                auto_discovery: true,
                ..Default::default()
            },
        );
        let with_map: HashMap<String, String> = with_sqlx
            .env_vars
            .into_iter()
            .map(|e| (e.key, e.value))
            .collect();
        assert_eq!(with_map.get("SQLX_OFFLINE").map(String::as_str), Some("true"));
        assert_eq!(
            with_map.get("SQLX_OFFLINE_DIR").map(String::as_str),
            Some(".sqlx")
        );

        let without_sqlx = collect_normalized_env_with_options(
            &client_env,
            None,
            None,
            &[],
            &EnvDiscoveryOptions {
                direct_extern_crates: &["serde_derive"],
                auto_discovery: true,
                ..Default::default()
            },
        );
        assert!(without_sqlx.env_vars.is_empty());
    }

    #[test]
    fn learned_keys_forwarded_and_secrets_still_blocked() {
        let mut client_env = HashMap::new();
        client_env.insert("M8G_DYN_VAR".into(), "dyn-val".into());
        client_env.insert("MY_SECRET_TOKEN".into(), "s3cr3t".into());
        client_env.insert("OPTED_SECRET".into(), "allowed-secret".into());

        let learned = vec![
            "M8G_DYN_VAR".to_string(),
            "MY_SECRET_TOKEN".to_string(),
            "OPTED_SECRET".to_string(),
            "MISSING_IN_CLIENT_ENV".to_string(),
        ];

        let res_no_opt_in = collect_normalized_env_with_options(
            &client_env,
            None,
            None,
            &[],
            &EnvDiscoveryOptions {
                learned_keys: &learned,
                auto_discovery: true,
                ..Default::default()
            },
        );
        let map_no_opt_in: HashMap<String, String> = res_no_opt_in
            .env_vars
            .into_iter()
            .map(|e| (e.key, e.value))
            .collect();
        assert_eq!(
            map_no_opt_in.get("M8G_DYN_VAR").map(String::as_str),
            Some("dyn-val")
        );
        assert!(!map_no_opt_in.contains_key("MY_SECRET_TOKEN"));
        assert!(!map_no_opt_in.contains_key("OPTED_SECRET"));
        assert_eq!(
            res_no_opt_in.blocked_secret_keys,
            vec!["MY_SECRET_TOKEN".to_string(), "OPTED_SECRET".to_string()]
        );

        let res_with_opt_in = collect_normalized_env_with_options(
            &client_env,
            None,
            None,
            &["OPTED_SECRET".to_string()],
            &EnvDiscoveryOptions {
                learned_keys: &learned,
                auto_discovery: true,
                ..Default::default()
            },
        );
        let map_with_opt_in: HashMap<String, String> = res_with_opt_in
            .env_vars
            .into_iter()
            .map(|e| (e.key, e.value))
            .collect();
        assert_eq!(
            map_with_opt_in.get("OPTED_SECRET").map(String::as_str),
            Some("allowed-secret")
        );
        assert_eq!(
            res_with_opt_in.blocked_secret_keys,
            vec!["MY_SECRET_TOKEN".to_string()]
        );
    }

    #[test]
    fn hard_denies_shardc_build_id() {
        assert!(is_hard_denied_env("SHARDC_BUILD_ID"));

        let mut client_env = HashMap::new();
        client_env.insert("SHARDC_BUILD_ID".into(), "build-123".into());
        client_env.insert("CARGO_PKG_NAME".into(), "demo".into());

        let forward = vec!["SHARDC_BUILD_ID".to_string()];
        let res = collect_normalized_env_with_options(
            &client_env,
            None,
            None,
            &forward,
            &EnvDiscoveryOptions {
                auto_discovery: true,
                ..Default::default()
            },
        );
        let forwarded: HashMap<String, String> = res
            .env_vars
            .into_iter()
            .map(|e| (e.key, e.value))
            .collect();
        assert!(!forwarded.contains_key("SHARDC_BUILD_ID"));
        assert!(res.blocked_secret_keys.is_empty());
    }

    #[test]
    fn detect_direct_manifest_env_macro_key_cases() {
        let tmp = TempDir::new().unwrap();

        // 1. Direct env!("CARGO_MANIFEST_DIR") in input_rs.
        let pkg1 = tmp.path().join("pkg1");
        fs::create_dir_all(pkg1.join("src")).unwrap();
        let pkg1_lib = pkg1.join("src/lib.rs");
        fs::write(
            &pkg1_lib,
            "#[test] fn t() { let _ = env!(\"CARGO_MANIFEST_DIR\"); }\n",
        )
        .unwrap();
        assert_eq!(
            detect_direct_manifest_env_macro_key(Some(&pkg1), &pkg1_lib),
            Some("CARGO_MANIFEST_DIR")
        );

        // 2. option_env!("CARGO_MANIFEST_PATH") in input_rs.
        let pkg2 = tmp.path().join("pkg2");
        fs::create_dir_all(pkg2.join("src")).unwrap();
        let pkg2_lib = pkg2.join("src/lib.rs");
        fs::write(
            &pkg2_lib,
            "#[test] fn t() { let _ = option_env!(\"CARGO_MANIFEST_PATH\"); }\n",
        )
        .unwrap();
        assert_eq!(
            detect_direct_manifest_env_macro_key(Some(&pkg2), &pkg2_lib),
            Some("CARGO_MANIFEST_PATH")
        );

        // 3. Deterministic priority: CARGO_MANIFEST_DIR wins over CARGO_MANIFEST_PATH.
        let pkg3 = tmp.path().join("pkg3");
        fs::create_dir_all(pkg3.join("src")).unwrap();
        let pkg3_lib = pkg3.join("src/lib.rs");
        fs::write(
            &pkg3_lib,
            "#[test] fn t() { let _ = (option_env!(\"CARGO_MANIFEST_PATH\"), env!(\"CARGO_MANIFEST_DIR\")); }\n",
        )
        .unwrap();
        assert_eq!(
            detect_direct_manifest_env_macro_key(Some(&pkg3), &pkg3_lib),
            Some("CARGO_MANIFEST_DIR")
        );

        // 4. Submodule under src/.
        let pkg4 = tmp.path().join("pkg4");
        fs::create_dir_all(pkg4.join("src/nested")).unwrap();
        let pkg4_lib = pkg4.join("src/lib.rs");
        fs::write(&pkg4_lib, "mod nested;\n").unwrap();
        fs::write(
            pkg4.join("src/nested/mod.rs"),
            "pub fn dir() -> &'static str { env!(\"CARGO_MANIFEST_DIR\") }\n",
        )
        .unwrap();
        assert_eq!(
            detect_direct_manifest_env_macro_key(Some(&pkg4), &pkg4_lib),
            Some("CARGO_MANIFEST_DIR")
        );

        // 5. Integration test under tests/ (directly in test file and in tests/common/).
        let pkg5 = tmp.path().join("pkg5");
        fs::create_dir_all(pkg5.join("src")).unwrap();
        fs::create_dir_all(pkg5.join("tests/common")).unwrap();
        fs::write(pkg5.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
        let pkg5_test = pkg5.join("tests/it.rs");
        fs::write(
            &pkg5_test,
            "#[test] fn it() { let _ = env!(\"CARGO_MANIFEST_DIR\"); }\n",
        )
        .unwrap();
        assert_eq!(
            detect_direct_manifest_env_macro_key(Some(&pkg5), &pkg5_test),
            Some("CARGO_MANIFEST_DIR")
        );
        let pkg5_test_common = pkg5.join("tests/it_common.rs");
        fs::write(&pkg5_test_common, "mod common;\n").unwrap();
        fs::write(
            pkg5.join("tests/common/mod.rs"),
            "pub fn p() -> Option<&'static str> { option_env!(\"CARGO_MANIFEST_PATH\") }\n",
        )
        .unwrap();
        assert_eq!(
            detect_direct_manifest_env_macro_key(Some(&pkg5), &pkg5_test_common),
            Some("CARGO_MANIFEST_PATH")
        );

        // 6. Clean crate returns None (ignores comments and other env! keys).
        let pkg6 = tmp.path().join("pkg6");
        fs::create_dir_all(pkg6.join("src")).unwrap();
        let pkg6_lib = pkg6.join("src/lib.rs");
        fs::write(
            &pkg6_lib,
            "// env!(\"CARGO_MANIFEST_DIR\")\n#[test] fn clean() { let _ = env!(\"CARGO_PKG_NAME\"); }\n",
        )
        .unwrap();
        assert_eq!(detect_direct_manifest_env_macro_key(Some(&pkg6), &pkg6_lib), None);
    }

    #[test]
    fn collect_normalized_env_preserves_manifest_paths_when_enabled_but_still_normalizes_out_dir() {
        let tmp = TempDir::new().unwrap();
        let manifest_dir = tmp.path().join("ws/crates/demo");
        let out_dir = tmp.path().join("ws/target/debug/build/demo-123/out");
        fs::create_dir_all(&manifest_dir).unwrap();
        fs::create_dir_all(&out_dir).unwrap();

        let mdir_str = manifest_dir.to_string_lossy().into_owned();
        let mpath_str = manifest_dir.join("Cargo.toml").to_string_lossy().into_owned();
        let odir_str = out_dir.to_string_lossy().into_owned();

        let mut client_env = HashMap::new();
        client_env.insert("CARGO_MANIFEST_DIR".into(), mdir_str.clone());
        client_env.insert("CARGO_MANIFEST_PATH".into(), mpath_str.clone());
        client_env.insert("OUT_DIR".into(), odir_str);

        let canonical = collect_normalized_env_with_options(
            &client_env,
            Some(&manifest_dir),
            Some(&out_dir),
            &[],
            &EnvDiscoveryOptions {
                preserve_manifest_env_paths: false,
                ..Default::default()
            },
        );
        let canonical_map: HashMap<String, String> = canonical
            .env_vars
            .into_iter()
            .map(|e| (e.key, e.value))
            .collect();
        assert_eq!(
            canonical_map.get("CARGO_MANIFEST_DIR").map(String::as_str),
            Some("/__shardc__/src")
        );
        assert_eq!(
            canonical_map.get("CARGO_MANIFEST_PATH").map(String::as_str),
            Some("/__shardc__/src/Cargo.toml")
        );
        assert_eq!(
            canonical_map.get("OUT_DIR").map(String::as_str),
            Some("/__shardc__/out")
        );

        let preserved = collect_normalized_env_with_options(
            &client_env,
            Some(&manifest_dir),
            Some(&out_dir),
            &[],
            &EnvDiscoveryOptions {
                preserve_manifest_env_paths: true,
                ..Default::default()
            },
        );
        let preserved_map: HashMap<String, String> = preserved
            .env_vars
            .into_iter()
            .map(|e| (e.key, e.value))
            .collect();
        assert_eq!(
            preserved_map.get("CARGO_MANIFEST_DIR").map(String::as_str),
            Some(mdir_str.as_str())
        );
        assert_eq!(
            preserved_map.get("CARGO_MANIFEST_PATH").map(String::as_str),
            Some(mpath_str.as_str())
        );

        let ws_canon = collect_normalized_env_with_options(
            &client_env,
            Some(&manifest_dir),
            Some(&out_dir),
            &[],
            &EnvDiscoveryOptions {
                preserve_manifest_env_paths: false,
                canonical_manifest_dir: Some("/__shardc__/ws/testing"),
                ..Default::default()
            },
        );
        let ws_map: HashMap<String, String> = ws_canon
            .env_vars
            .into_iter()
            .map(|e| (e.key, e.value))
            .collect();
        assert_eq!(
            ws_map.get("CARGO_MANIFEST_DIR").map(String::as_str),
            Some("/__shardc__/ws/testing")
        );
        assert_eq!(
            ws_map.get("CARGO_MANIFEST_PATH").map(String::as_str),
            Some("/__shardc__/ws/testing/Cargo.toml")
        );
        assert_eq!(
            ws_map.get("OUT_DIR").map(String::as_str),
            Some("/__shardc__/out")
        );
        assert_eq!(
            preserved_map.get("OUT_DIR").map(String::as_str),
            Some("/__shardc__/out")
        );
    }

    #[test]
    fn can_use_real_manifest_dir_mount_accepts_workspace_and_rejects_registry_mismatch_and_reserved() {
        let tmp = TempDir::new().unwrap();
        let cargo_home = tmp.path().join("cargo-home");
        let ws_crate = tmp.path().join("ws/crates/foo");
        let reg_crate = cargo_home.join("registry/src/index.crates.io/foo-1.0.0");
        fs::create_dir_all(&ws_crate).unwrap();
        fs::create_dir_all(&reg_crate).unwrap();

        let ws_str = ws_crate.to_string_lossy().into_owned();
        let mut env = HashMap::new();
        env.insert(
            "CARGO_HOME".to_string(),
            cargo_home.to_string_lossy().into_owned(),
        );
        env.insert("CARGO_MANIFEST_DIR".to_string(), ws_str.clone());
        env.insert(
            "CARGO_MANIFEST_PATH".to_string(),
            format!("{ws_str}/Cargo.toml"),
        );

        // Workspace crate with matching CARGO_MANIFEST_DIR and valid CARGO_MANIFEST_PATH.
        assert_eq!(
            can_use_real_manifest_dir_mount(Some(&ws_crate), &env),
            !cfg!(windows)
        );

        // Without CARGO_MANIFEST_PATH is also valid.
        let mut env_no_mpath = env.clone();
        env_no_mpath.remove("CARGO_MANIFEST_PATH");
        assert_eq!(
            can_use_real_manifest_dir_mount(Some(&ws_crate), &env_no_mpath),
            !cfg!(windows)
        );

        // Registry crate is rejected.
        let mut reg_env = env.clone();
        reg_env.insert(
            "CARGO_MANIFEST_DIR".to_string(),
            reg_crate.to_string_lossy().into_owned(),
        );
        reg_env.insert(
            "CARGO_MANIFEST_PATH".to_string(),
            reg_crate.join("Cargo.toml").to_string_lossy().into_owned(),
        );
        assert!(!can_use_real_manifest_dir_mount(Some(&reg_crate), &reg_env));

        // None manifest_dir is rejected.
        assert!(!can_use_real_manifest_dir_mount(None, &env));

        // Mismatched CARGO_MANIFEST_DIR is rejected.
        let mut mismatch_env = env.clone();
        mismatch_env.insert(
            "CARGO_MANIFEST_DIR".to_string(),
            tmp.path().join("other").to_string_lossy().into_owned(),
        );
        assert!(!can_use_real_manifest_dir_mount(Some(&ws_crate), &mismatch_env));

        // CARGO_MANIFEST_PATH outside manifest_dir or containing newline is rejected.
        let mut bad_mpath_env = env.clone();
        bad_mpath_env.insert(
            "CARGO_MANIFEST_PATH".to_string(),
            "/other/Cargo.toml".to_string(),
        );
        assert!(!can_use_real_manifest_dir_mount(Some(&ws_crate), &bad_mpath_env));
        bad_mpath_env.insert(
            "CARGO_MANIFEST_PATH".to_string(),
            format!("{ws_str}/Cargo.toml\n"),
        );
        assert!(!can_use_real_manifest_dir_mount(Some(&ws_crate), &bad_mpath_env));

        // Reserved paths and /tmp itself are rejected.
        for reserved in ["/etc/foo", "/usr/local/src", "/__shardc__/src", "/tmp"] {
            let mut reserved_env = HashMap::new();
            reserved_env.insert(
                "CARGO_HOME".to_string(),
                cargo_home.to_string_lossy().into_owned(),
            );
            reserved_env.insert("CARGO_MANIFEST_DIR".to_string(), reserved.to_string());
            reserved_env.insert(
                "CARGO_MANIFEST_PATH".to_string(),
                format!("{reserved}/Cargo.toml"),
            );
            assert!(
                !can_use_real_manifest_dir_mount(Some(Path::new(reserved)), &reserved_env),
                "expected {reserved} to be rejected"
            );
        }
    }

    #[test]
    fn can_use_real_manifest_dir_mount_any_crate_allows_registry_and_rejects_reserved() {
        let tmp = TempDir::new().unwrap();
        let cargo_home = tmp.path().join("cargo-home");
        let reg_crate = cargo_home.join("registry/src/index.crates.io/openssl-src-300.0.0");
        fs::create_dir_all(&reg_crate).unwrap();
        fs::write(reg_crate.join(".cargo-ok"), "{}").unwrap();

        let reg_str = reg_crate.to_string_lossy().into_owned();
        let mut reg_env = HashMap::new();
        reg_env.insert(
            "CARGO_HOME".to_string(),
            cargo_home.to_string_lossy().into_owned(),
        );
        reg_env.insert("CARGO_MANIFEST_DIR".to_string(), reg_str.clone());
        reg_env.insert(
            "CARGO_MANIFEST_PATH".to_string(),
            format!("{reg_str}/Cargo.toml"),
        );

        assert!(!can_use_real_manifest_dir_mount(Some(&reg_crate), &reg_env));
        assert_eq!(
            can_use_real_manifest_dir_mount_any_crate(Some(&reg_crate), &reg_env),
            !cfg!(windows)
        );

        let mut mismatch_env = reg_env.clone();
        mismatch_env.insert(
            "CARGO_MANIFEST_DIR".to_string(),
            tmp.path().join("other").to_string_lossy().into_owned(),
        );
        assert!(!can_use_real_manifest_dir_mount_any_crate(
            Some(&reg_crate),
            &mismatch_env
        ));

        for reserved in ["/etc/foo", "/usr/local/src", "/__shardc__/src", "/tmp"] {
            let mut reserved_env = HashMap::new();
            reserved_env.insert(
                "CARGO_HOME".to_string(),
                cargo_home.to_string_lossy().into_owned(),
            );
            reserved_env.insert("CARGO_MANIFEST_DIR".to_string(), reserved.to_string());
            reserved_env.insert(
                "CARGO_MANIFEST_PATH".to_string(),
                format!("{reserved}/Cargo.toml"),
            );
            assert!(
                !can_use_real_manifest_dir_mount_any_crate(
                    Some(Path::new(reserved)),
                    &reserved_env
                ),
                "expected {reserved} to be rejected"
            );
        }
    }

    #[test]
    fn collect_normalized_env_sets_uses_canonical_path_env_macro() {
        let tmp = TempDir::new().unwrap();
        let plain_dir = tmp.path().join("plain");
        let mdir_crate = tmp.path().join("uses_mdir");
        let mpath_crate = tmp.path().join("uses_mpath");
        let out_crate = tmp.path().join("uses_out");
        for d in [&plain_dir, &mdir_crate, &mpath_crate, &out_crate] {
            fs::create_dir_all(d.join("src")).unwrap();
        }
        let plain_rs = plain_dir.join("src/lib.rs");
        let mdir_rs = mdir_crate.join("src/lib.rs");
        let mpath_rs = mpath_crate.join("src/lib.rs");
        let out_rs = out_crate.join("src/lib.rs");
        fs::write(&plain_rs, "pub fn f() -> u32 { 42 }\n").unwrap();
        fs::write(
            &mdir_rs,
            "pub fn f() -> &'static str { env!(\"CARGO_MANIFEST_DIR\") }\n",
        )
        .unwrap();
        fs::write(
            &mpath_rs,
            "pub fn f() -> Option<&'static str> { option_env!(\"CARGO_MANIFEST_PATH\") }\n",
        )
        .unwrap();
        fs::write(
            &out_rs,
            "pub fn f() -> &'static str { env!(\"OUT_DIR\") }\n",
        )
        .unwrap();

        let client_env = HashMap::new();

        let plain = collect_normalized_env_with_options(
            &client_env,
            Some(&plain_dir),
            None,
            &[],
            &EnvDiscoveryOptions {
                input_rs: Some(&plain_rs),
                auto_discovery: true,
                ..Default::default()
            },
        );
        assert!(!plain.uses_canonical_path_env_macro);

        let with_mdir = collect_normalized_env_with_options(
            &client_env,
            Some(&mdir_crate),
            None,
            &[],
            &EnvDiscoveryOptions {
                input_rs: Some(&mdir_rs),
                auto_discovery: true,
                ..Default::default()
            },
        );
        assert!(with_mdir.uses_canonical_path_env_macro);

        let with_mpath = collect_normalized_env_with_options(
            &client_env,
            Some(&mpath_crate),
            None,
            &[],
            &EnvDiscoveryOptions {
                input_rs: Some(&mpath_rs),
                auto_discovery: true,
                ..Default::default()
            },
        );
        assert!(with_mpath.uses_canonical_path_env_macro);

        let with_out = collect_normalized_env_with_options(
            &client_env,
            Some(&out_crate),
            None,
            &[],
            &EnvDiscoveryOptions {
                input_rs: Some(&out_rs),
                auto_discovery: true,
                ..Default::default()
            },
        );
        assert!(with_out.uses_canonical_path_env_macro);

        let with_rust_embed = collect_normalized_env_with_options(
            &client_env,
            Some(&plain_dir),
            None,
            &[],
            &EnvDiscoveryOptions {
                input_rs: Some(&plain_rs),
                direct_extern_crates: &["rust_embed"],
                auto_discovery: true,
                ..Default::default()
            },
        );
        assert!(with_rust_embed.uses_canonical_path_env_macro);

        let with_rust_embed_impl = collect_normalized_env_with_options(
            &client_env,
            Some(&plain_dir),
            None,
            &[],
            &EnvDiscoveryOptions {
                input_rs: Some(&plain_rs),
                direct_extern_crates: &["rust_embed_impl"],
                auto_discovery: true,
                ..Default::default()
            },
        );
        assert!(with_rust_embed_impl.uses_canonical_path_env_macro);
    }

    #[test]
    fn include_concat_env_out_dir_does_not_set_uses_canonical_path_env_macro_while_runtime_env_does() {
        let tmp = TempDir::new().unwrap();
        let include_crate = tmp.path().join("include_only");
        let sibling_crate = tmp.path().join("include_with_sibling");
        let runtime_crate = tmp.path().join("runtime_out");
        let unclosed_crate = tmp.path().join("unclosed_include");
        for d in [&include_crate, &sibling_crate, &runtime_crate, &unclosed_crate] {
            fs::create_dir_all(d.join("src")).unwrap();
        }
        let include_rs = include_crate.join("src/lib.rs");
        let sibling_rs = sibling_crate.join("src/lib.rs");
        let runtime_rs = runtime_crate.join("src/lib.rs");
        let unclosed_rs = unclosed_crate.join("src/lib.rs");

        fs::write(
            &include_rs,
            "include!(concat!(env!(\"OUT_DIR\"), \"/foo.rs\"));\n",
        )
        .unwrap();
        fs::write(
            &sibling_rs,
            "include!(concat!(env!(\"OUT_DIR\"), \"/\", env!(\"FOO\"), \".rs\"));\n\
             include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/README.md\"));\n",
        )
        .unwrap();
        fs::write(
            &runtime_rs,
            "pub fn f() -> &'static str { let p = env!(\"OUT_DIR\"); p }\n",
        )
        .unwrap();
        fs::write(
            &unclosed_rs,
            "include!(concat!(env!(\"OUT_DIR\"), \"/foo.rs\";\n",
        )
        .unwrap();

        let mut client_env = HashMap::new();
        client_env.insert("OUT_DIR".to_string(), "/tmp/fake-out".to_string());
        client_env.insert("FOO".to_string(), "bar".to_string());
        client_env.insert("CARGO_MANIFEST_DIR".to_string(), "/tmp/fake-manifest".to_string());

        let include_scan = scan_crate_rs_for_env(
            Some(&include_crate),
            Some(&include_rs),
            false,
            false,
            true,
            false,
        );
        assert!(include_scan.discovered_keys.contains("OUT_DIR"));
        assert!(!include_scan.has_non_include_out_dir_env);

        let include_res = collect_normalized_env_with_options(
            &client_env,
            Some(&include_crate),
            Some(Path::new("/tmp/fake-out")),
            &[],
            &EnvDiscoveryOptions {
                input_rs: Some(&include_rs),
                auto_discovery: true,
                ..Default::default()
            },
        );
        assert!(!include_res.uses_canonical_path_env_macro);

        let sibling_scan = scan_crate_rs_for_env(
            Some(&sibling_crate),
            Some(&sibling_rs),
            false,
            false,
            true,
            false,
        );
        assert!(sibling_scan.discovered_keys.contains("OUT_DIR"));
        assert!(sibling_scan.discovered_keys.contains("FOO"));
        assert!(sibling_scan.discovered_keys.contains("CARGO_MANIFEST_DIR"));
        assert!(!sibling_scan.has_non_include_out_dir_env);

        let sibling_res = collect_normalized_env_with_options(
            &client_env,
            Some(&sibling_crate),
            Some(Path::new("/tmp/fake-out")),
            &[],
            &EnvDiscoveryOptions {
                input_rs: Some(&sibling_rs),
                auto_discovery: true,
                ..Default::default()
            },
        );
        assert!(sibling_res.uses_canonical_path_env_macro);

        let runtime_res = collect_normalized_env_with_options(
            &client_env,
            Some(&runtime_crate),
            Some(Path::new("/tmp/fake-out")),
            &[],
            &EnvDiscoveryOptions {
                input_rs: Some(&runtime_rs),
                auto_discovery: true,
                ..Default::default()
            },
        );
        assert!(runtime_res.uses_canonical_path_env_macro);

        let unclosed_res = collect_normalized_env_with_options(
            &client_env,
            Some(&unclosed_crate),
            Some(Path::new("/tmp/fake-out")),
            &[],
            &EnvDiscoveryOptions {
                input_rs: Some(&unclosed_rs),
                auto_discovery: true,
                ..Default::default()
            },
        );
        assert!(unclosed_res.uses_canonical_path_env_macro);
    }

    #[test]
    fn synthesize_linux_shadow_env_rewrites_macos_cfgs_dedups_and_preserves_non_target_vars() {
        let input = vec![
            ("CARGO_PKG_NAME".to_string(), "demo".to_string()),
            ("CARGO_PKG_NAME".to_string(), "demo_v2".to_string()),
            ("CARGO_CFG_PANIC".to_string(), "unwind".to_string()),
            ("CARGO_CFG_TARGET_ARCH".to_string(), "aarch64".to_string()),
            ("CARGO_CFG_TARGET_OS".to_string(), "macos".to_string()),
            ("CARGO_CFG_TARGET_VENDOR".to_string(), "apple".to_string()),
            ("CARGO_CFG_TARGET_ENV".to_string(), String::new()),
            ("CARGO_CFG_TARGET_FEATURE".to_string(), "neon".to_string()),
            ("CARGO_CFG_MACOS".to_string(), String::new()),
            ("CARGO_CFG_DARWIN".to_string(), String::new()),
            ("CARGO_CFG_APPLE".to_string(), String::new()),
            ("CARGO_CFG_WINDOWS".to_string(), String::new()),
            ("CARGO_CFG_UNIX".to_string(), "1".to_string()),
            ("SQLX_OFFLINE".to_string(), "true".to_string()),
        ];

        let x86_env = synthesize_linux_shadow_env(&input, "x86_64-unknown-linux-gnu")
            .expect("x86_64 linux triple should be supported");

        // Sorted by key and deduplicated.
        let keys: Vec<&str> = x86_env.iter().map(|e| e.key.as_str()).collect();
        let mut sorted_keys = keys.clone();
        sorted_keys.sort_unstable();
        sorted_keys.dedup();
        assert_eq!(keys, sorted_keys);

        let map: HashMap<String, String> =
            x86_env.into_iter().map(|e| (e.key, e.value)).collect();
        assert_eq!(map.get("CARGO_PKG_NAME").map(String::as_str), Some("demo_v2"));
        assert_eq!(map.get("CARGO_CFG_PANIC").map(String::as_str), Some("unwind"));
        assert_eq!(map.get("SQLX_OFFLINE").map(String::as_str), Some("true"));

        // macOS/Darwin/Windows/Target-feature keys stripped.
        assert!(!map.contains_key("CARGO_CFG_MACOS"));
        assert!(!map.contains_key("CARGO_CFG_DARWIN"));
        assert!(!map.contains_key("CARGO_CFG_APPLE"));
        assert!(!map.contains_key("CARGO_CFG_WINDOWS"));
        assert!(!map.contains_key("CARGO_CFG_TARGET_FEATURE"));

        // 8 canonical Linux keys inserted.
        assert_eq!(
            map.get("CARGO_CFG_TARGET_ARCH").map(String::as_str),
            Some("x86_64")
        );
        assert_eq!(
            map.get("CARGO_CFG_TARGET_ENDIAN").map(String::as_str),
            Some("little")
        );
        assert_eq!(
            map.get("CARGO_CFG_TARGET_ENV").map(String::as_str),
            Some("gnu")
        );
        assert_eq!(
            map.get("CARGO_CFG_TARGET_FAMILY").map(String::as_str),
            Some("unix")
        );
        assert_eq!(
            map.get("CARGO_CFG_TARGET_OS").map(String::as_str),
            Some("linux")
        );
        assert_eq!(
            map.get("CARGO_CFG_TARGET_POINTER_WIDTH").map(String::as_str),
            Some("64")
        );
        assert_eq!(
            map.get("CARGO_CFG_TARGET_VENDOR").map(String::as_str),
            Some("unknown")
        );
        assert_eq!(map.get("CARGO_CFG_UNIX").map(String::as_str), Some(""));

        // Verify aarch64 arch mapping as well.
        let arm_env = synthesize_linux_shadow_env(&input, "aarch64-unknown-linux-gnu").unwrap();
        let arm_map: HashMap<String, String> =
            arm_env.into_iter().map(|e| (e.key, e.value)).collect();
        assert_eq!(
            arm_map.get("CARGO_CFG_TARGET_ARCH").map(String::as_str),
            Some("aarch64")
        );
    }

    #[test]
    fn synthesize_linux_shadow_env_rejects_unknown_triple_and_noop_without_cfgs() {
        let input = vec![
            ("CARGO_PKG_NAME".to_string(), "demo".to_string()),
            ("OUT_DIR".to_string(), "/__shardc__/out".to_string()),
        ];

        assert!(synthesize_linux_shadow_env(&input, "aarch64-apple-darwin").is_none());
        assert!(synthesize_linux_shadow_env(&input, "x86_64-unknown-linux-musl").is_none());
        assert!(synthesize_linux_shadow_env(&input, "").is_none());

        let out = synthesize_linux_shadow_env(&input, "x86_64-unknown-linux-gnu")
            .expect("supported triple should succeed");
        assert_eq!(
            out,
            vec![
                EnvVar {
                    key: "CARGO_PKG_NAME".to_string(),
                    value: "demo".to_string(),
                },
                EnvVar {
                    key: "OUT_DIR".to_string(),
                    value: "/__shardc__/out".to_string(),
                },
            ]
        );
    }

    #[test]
    fn collect_normalized_env_clippy_isolation_and_forwarding() {
        let tmp = tempfile::tempdir().unwrap();
        let mdir = tmp.path();

        let mut client_env = HashMap::new();
        client_env.insert("CARGO_PKG_NAME".to_string(), "demo".to_string());
        client_env.insert("CLIPPY_ARGS".to_string(), "".to_string());
        client_env.insert(
            "CLIPPY_CONF_DIR".to_string(),
            "/host/secret/clippy".to_string(),
        );
        client_env.insert("CLIPPY_DISABLE_DOCS_LINKS".to_string(), "1".to_string());
        client_env.insert("clippy_custom_extra".to_string(), "leak".to_string());

        let forward = vec![
            "CLIPPY_ARGS".to_string(),
            "CLIPPY_CONF_DIR".to_string(),
            "CLIPPY_DISABLE_DOCS_LINKS".to_string(),
            "clippy_custom_extra".to_string(),
        ];

        // 1. rustc (`clippy_options = None`): strips ALL CLIPPY_* even if explicitly forwarded.
        let rustc_res = collect_normalized_env_with_clippy_options(
            &client_env,
            Some(mdir),
            None,
            &forward,
            &EnvDiscoveryOptions::default(),
            None,
        );
        assert!(
            !rustc_res
                .env_vars
                .iter()
                .any(|e| e.key.to_ascii_uppercase().starts_with("CLIPPY_")),
            "rustc env must not contain CLIPPY_*: {:?}",
            rustc_res.env_vars
        );

        // 2. clippy (`clippy_options = Some(...)`): forwards validated CLIPPY_ARGS (including ""),
        // validated CLIPPY_DISABLE_DOCS_LINKS, sets canonical CLIPPY_CONF_DIR, strips raw extras.
        let clippy_res = collect_normalized_env_with_clippy_options(
            &client_env,
            Some(mdir),
            None,
            &forward,
            &EnvDiscoveryOptions::default(),
            Some(ClippyEnvOptions {
                canonical_clippy_conf_dir: Some("/__shardc__/clippy_conf"),
            }),
        );
        let map: HashMap<String, String> = clippy_res
            .env_vars
            .iter()
            .map(|e| (e.key.clone(), e.value.clone()))
            .collect();
        assert_eq!(map.get("CLIPPY_ARGS").map(String::as_str), Some(""));
        assert_eq!(
            map.get("CLIPPY_DISABLE_DOCS_LINKS").map(String::as_str),
            Some("1")
        );
        assert_eq!(
            map.get("CLIPPY_CONF_DIR").map(String::as_str),
            Some("/__shardc__/clippy_conf")
        );
        assert!(!map.contains_key("clippy_custom_extra"));

        // Verify deterministic sorted order.
        let keys: Vec<&str> = clippy_res.env_vars.iter().map(|e| e.key.as_str()).collect();
        let mut sorted = keys.clone();
        sorted.sort();
        assert_eq!(keys, sorted);
    }

    #[test]
    fn doc_comment_env_scanning_and_rustdoc_hard_deny() {
        let tmp = tempfile::tempdir().unwrap();
        let mdir = tmp.path();
        fs::create_dir_all(mdir.join("src")).unwrap();
        let lib_rs = mdir.join("src/lib.rs");
        fs::write(
            &lib_rs,
            br#"
/// ```
/// let _ = env!("DOC_KEY");
/// let _ = env!("CARGO_BIN_EXE_mybin");
/// let _ = env!("CARGO_TARGET_TMPDIR");
/// let _ = env!("CARGO_MANIFEST_DIR");
/// ```
//! ```
//! let _ = option_env!("INNER_DOC_KEY");
//! ```
/**
 * ```
 * let _ = env!("BLOCK_DOC_KEY");
 * ```
 */
/*!
 * ```
 * let _ = env!("INNER_BLOCK_KEY");
 * ```
 */
/// See "quote
/// let _ = env!("AFTER_LINE_QUOTE");
/** See "quote
 * let _ = env!("AFTER_BLOCK_QUOTE");
 */
// let _ = env!("IGNORED");
//// let _ = env!("IGNORED_4SLASH");
/* let _ = env!("IGNORED_BLOCK"); */
/*** let _ = env!("IGNORED_3STAR"); */
/**/
pub fn dummy() {}
"#,
        )
        .unwrap();

        let mut client_env = HashMap::new();
        client_env.insert("DOC_KEY".into(), "1".into());
        client_env.insert("INNER_DOC_KEY".into(), "2".into());
        client_env.insert("BLOCK_DOC_KEY".into(), "3".into());
        client_env.insert("INNER_BLOCK_KEY".into(), "4".into());
        client_env.insert("AFTER_LINE_QUOTE".into(), "5".into());
        client_env.insert("AFTER_BLOCK_QUOTE".into(), "6".into());
        client_env.insert("IGNORED".into(), "x".into());
        client_env.insert("IGNORED_4SLASH".into(), "x".into());
        client_env.insert("IGNORED_BLOCK".into(), "x".into());
        client_env.insert("IGNORED_3STAR".into(), "x".into());
        client_env.insert("CARGO_BIN_EXE_mybin".into(), "/tmp/mybin".into());
        client_env.insert("CARGO_TARGET_TMPDIR".into(), "/tmp/tmpdir".into());
        client_env.insert(
            "CARGO_MANIFEST_DIR".into(),
            mdir.to_string_lossy().into_owned(),
        );
        client_env.insert("RUSTC_BOOTSTRAP".into(), "1".into());
        client_env.insert("RUSTDOC".into(), "/usr/bin/rustdoc".into());
        client_env.insert("RUSTDOCFLAGS".into(), "-D warnings".into());
        client_env.insert("RUSTDOC_DOCTEST_BIN_PATH".into(), "/tmp/bin".into());

        // 1. scan_doc_comments: false ignores all doc-comment env macros and on-demand keys.
        let res_off = collect_normalized_env_with_options(
            &client_env,
            Some(mdir),
            None,
            &[],
            &EnvDiscoveryOptions {
                input_rs: Some(&lib_rs),
                auto_discovery: true,
                scan_doc_comments: false,
                ..Default::default()
            },
        );
        assert!(!res_off.uses_canonical_path_env_macro);
        assert_eq!(
            detect_direct_manifest_env_macro_key_with_doc_comments(Some(mdir), &lib_rs, false),
            None
        );
        let map_off: HashMap<String, String> = res_off
            .env_vars
            .iter()
            .map(|e| (e.key.clone(), e.value.clone()))
            .collect();
        for k in [
            "DOC_KEY",
            "INNER_DOC_KEY",
            "BLOCK_DOC_KEY",
            "INNER_BLOCK_KEY",
            "AFTER_LINE_QUOTE",
            "AFTER_BLOCK_QUOTE",
            "CARGO_BIN_EXE_mybin",
            "CARGO_TARGET_TMPDIR",
        ] {
            assert!(
                !map_off.contains_key(k),
                "scan_doc_comments=false must ignore {k}"
            );
        }
        assert_eq!(map_off.get("RUSTC_BOOTSTRAP").map(String::as_str), Some("1"));

        // 2. scan_doc_comments: true discovers doc-comment keys (including across unclosed quotes)
        //    and ignores non-doc comments; strip_rustc_bootstrap strips RUSTC_BOOTSTRAP even if
        //    present in client_env and forward_env.
        let forward = vec![
            "RUSTC_BOOTSTRAP".to_string(),
            "RUSTDOC".to_string(),
            "RUSTDOCFLAGS".to_string(),
            "RUSTDOC_DOCTEST_BIN_PATH".to_string(),
        ];
        let res_on = collect_normalized_env_with_options(
            &client_env,
            Some(mdir),
            None,
            &forward,
            &EnvDiscoveryOptions {
                input_rs: Some(&lib_rs),
                auto_discovery: true,
                scan_doc_comments: true,
                strip_rustc_bootstrap: true,
                ..Default::default()
            },
        );
        assert!(res_on.uses_canonical_path_env_macro);
        assert_eq!(
            detect_direct_manifest_env_macro_key_with_doc_comments(Some(mdir), &lib_rs, true),
            Some("CARGO_MANIFEST_DIR")
        );
        let map_on: HashMap<String, String> = res_on
            .env_vars
            .iter()
            .map(|e| (e.key.clone(), e.value.clone()))
            .collect();
        for expected in [
            "DOC_KEY",
            "INNER_DOC_KEY",
            "BLOCK_DOC_KEY",
            "INNER_BLOCK_KEY",
            "AFTER_LINE_QUOTE",
            "AFTER_BLOCK_QUOTE",
            "CARGO_BIN_EXE_mybin",
            "CARGO_TARGET_TMPDIR",
        ] {
            assert!(
                map_on.contains_key(expected),
                "scan_doc_comments=true missing {expected}"
            );
        }
        for ignored in [
            "IGNORED",
            "IGNORED_4SLASH",
            "IGNORED_BLOCK",
            "IGNORED_3STAR",
            "RUSTC_BOOTSTRAP",
            "RUSTDOC",
            "RUSTDOCFLAGS",
            "RUSTDOC_DOCTEST_BIN_PATH",
        ] {
            assert!(
                !map_on.contains_key(ignored),
                "must exclude {ignored}"
            );
        }

        // 3. With auto_discovery: false, CARGO_BIN_EXE_* and CARGO_TARGET_TMPDIR in doc comments
        //    are still discovered when scan_doc_comments == true and ignored when false.
        let on_demand_on = collect_normalized_env_with_options(
            &client_env,
            Some(mdir),
            None,
            &[],
            &EnvDiscoveryOptions {
                input_rs: Some(&lib_rs),
                auto_discovery: false,
                scan_doc_comments: true,
                ..Default::default()
            },
        );
        let on_demand_on_map: HashMap<String, String> = on_demand_on
            .env_vars
            .iter()
            .map(|e| (e.key.clone(), e.value.clone()))
            .collect();
        assert!(on_demand_on_map.contains_key("CARGO_BIN_EXE_mybin"));
        assert!(on_demand_on_map.contains_key("CARGO_TARGET_TMPDIR"));
        assert!(!on_demand_on_map.contains_key("DOC_KEY"));

        let on_demand_off = collect_normalized_env_with_options(
            &client_env,
            Some(mdir),
            None,
            &[],
            &EnvDiscoveryOptions {
                input_rs: Some(&lib_rs),
                auto_discovery: false,
                scan_doc_comments: false,
                ..Default::default()
            },
        );
        let on_demand_off_map: HashMap<String, String> = on_demand_off
            .env_vars
            .iter()
            .map(|e| (e.key.clone(), e.value.clone()))
            .collect();
        assert!(!on_demand_off_map.contains_key("CARGO_BIN_EXE_mybin"));
        assert!(!on_demand_off_map.contains_key("CARGO_TARGET_TMPDIR"));

        // 4. Case-insensitive RUSTDOC* hard-deny checks.
        for denied in [
            "RUSTDOC",
            "rustdoc",
            "RUSTDOCFLAGS",
            "rustdocflags",
            "RUSTDOC_DOCTEST_BIN_PATH",
            "rustdoc_custom",
        ] {
            assert!(is_hard_denied_env(denied), "{denied} must be hard-denied");
        }
        assert!(!is_hard_denied_env("RUSTC_WRAPPER"));
        assert!(!is_hard_denied_env("CARGO_PKG_NAME"));
    }

    #[test]
    fn collect_normalized_env_preserves_out_dir_without_falling_through_to_manifest_dir() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let out_dir = ws.join("target/debug/build/foo/out");
        fs::create_dir_all(&out_dir).unwrap();
        let out_parent = out_dir.parent().unwrap();
        let ws_str = ws.to_string_lossy().into_owned();
        let out_str = out_dir.to_string_lossy().into_owned();
        let gen_file = format!("{out_str}/generated.rs");
        fs::write(
            out_parent.join("output"),
            format!("cargo:rustc-env=GEN_FILE={gen_file}\n"),
        )
        .unwrap();

        let mut client_env = HashMap::new();
        client_env.insert("CARGO_MANIFEST_DIR".to_string(), ws_str.clone());
        client_env.insert("OUT_DIR".to_string(), out_str.clone());
        client_env.insert("GEN_FILE".to_string(), gen_file.clone());

        let preserved = collect_normalized_env_with_options(
            &client_env,
            Some(&ws),
            Some(&out_dir),
            &[],
            &EnvDiscoveryOptions {
                auto_discovery: true,
                preserve_manifest_env_paths: false,
                preserve_out_dir_env_path: true,
                ..Default::default()
            },
        );
        let map: HashMap<String, String> = preserved
            .env_vars
            .into_iter()
            .map(|e| (e.key, e.value))
            .collect();
        assert_eq!(map.get("OUT_DIR").map(String::as_str), Some(out_str.as_str()));
        assert_eq!(
            map.get("GEN_FILE").map(String::as_str),
            Some(gen_file.as_str())
        );
        assert_eq!(
            map.get("CARGO_MANIFEST_DIR").map(String::as_str),
            Some("/__shardc__/src")
        );
    }

    #[test]
    fn can_use_real_out_dir_mount_and_overlap_checks() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        let nested_out = ws.join("target/debug/build/foo/out");
        let sibling_out = tmp.path().join("target/debug/build/foo/out");
        fs::create_dir_all(&nested_out).unwrap();
        fs::create_dir_all(&sibling_out).unwrap();

        let sibling_str = sibling_out.to_string_lossy().into_owned();
        let mut env = HashMap::new();
        env.insert("OUT_DIR".to_string(), sibling_str.clone());
        assert_eq!(
            can_use_real_out_dir_mount(Some(&sibling_out), &env),
            !cfg!(windows)
        );
        assert!(!can_use_real_out_dir_mount(None, &env));

        // Mismatch between out_dir_env and client_env["OUT_DIR"] is rejected.
        let mut mismatch_env = HashMap::new();
        mismatch_env.insert("OUT_DIR".to_string(), "/tmp/other/out".to_string());
        assert!(!can_use_real_out_dir_mount(
            Some(&sibling_out),
            &mismatch_env
        ));

        // Reserved and unnormalized paths (.. or trailing /) are rejected.
        for bad in [
            "/etc/out",
            "/usr/local/out",
            "/__shardc__/out",
            "/tmp",
            "/tmp/target/../out",
            "/tmp/target/out/",
        ] {
            let mut bad_env = HashMap::new();
            bad_env.insert("OUT_DIR".to_string(), bad.to_string());
            assert!(
                !can_use_real_out_dir_mount(Some(Path::new(bad)), &bad_env),
                "expected {bad} to be rejected"
            );
        }

        // Overlap checks including unnormalized paths with `..` and trailing `/`.
        assert!(real_manifest_and_out_dir_mounts_overlap(
            Some(&ws),
            Some(&nested_out)
        ));
        assert!(real_manifest_and_out_dir_mounts_overlap(
            Some(&ws),
            Some(&ws.join("crates/../target/debug/build/foo/out/"))
        ));
        assert!(real_manifest_and_out_dir_mounts_overlap(
            Some(&ws),
            Some(&ws)
        ));
        assert!(!real_manifest_and_out_dir_mounts_overlap(
            Some(&ws),
            Some(&sibling_out)
        ));
        assert!(!real_manifest_and_out_dir_mounts_overlap(
            Some(&ws),
            None
        ));
        assert!(!real_manifest_and_out_dir_mounts_overlap(
            None,
            Some(&sibling_out)
        ));
    }

    #[test]
    fn scan_crate_rs_for_env_detects_key_beyond_old_128_file_limit() {
        let tmp = TempDir::new().unwrap();
        let mdir = tmp.path();
        let src_dir = mdir.join("src");
        let mods_dir = src_dir.join("mods");
        fs::create_dir_all(&mods_dir).unwrap();

        let lib_rs = src_dir.join("lib.rs");
        fs::write(&lib_rs, "pub mod mods;\n").unwrap();

        for i in 0..139 {
            fs::write(
                mods_dir.join(format!("m{i:03}.rs")),
                format!("pub fn f_{i}() -> usize {{ {i} }}\n"),
            )
            .unwrap();
        }
        fs::write(
            mods_dir.join("m139.rs"),
            "pub const DIR: &str = env!(\"CARGO_MANIFEST_DIR\");\n",
        )
        .unwrap();

        let outcome = scan_crate_rs_for_env(Some(mdir), Some(&lib_rs), false, false, true, false);
        assert!(
            outcome.discovered_keys.contains("CARGO_MANIFEST_DIR"),
            "expected CARGO_MANIFEST_DIR to be discovered beyond 128 files"
        );
        assert!(!outcome.truncated);

        let mut client_env = HashMap::new();
        client_env.insert(
            "CARGO_MANIFEST_DIR".to_string(),
            mdir.to_string_lossy().into_owned(),
        );
        let collected = collect_normalized_env_with_options(
            &client_env,
            Some(mdir),
            None,
            &[],
            &EnvDiscoveryOptions {
                input_rs: Some(&lib_rs),
                auto_discovery: true,
                ..Default::default()
            },
        );
        assert!(collected.uses_canonical_path_env_macro);
        assert!(!collected.env_scan_truncated);
    }

    #[test]
    fn scan_crate_rs_for_env_sets_truncated_on_file_and_byte_caps() {
        // 1. Exact-fit file count (including revisiting src/lib.rs during src/ traversal) -> truncated == false.
        let tmp_exact = TempDir::new().unwrap();
        let mdir_exact = tmp_exact.path();
        fs::create_dir_all(mdir_exact.join("src")).unwrap();
        let exact_lib = mdir_exact.join("src/lib.rs");
        fs::write(&exact_lib, "pub fn a() {}\n").unwrap();
        fs::write(mdir_exact.join("src/b.rs"), "pub fn b() {}\n").unwrap();

        let exact_res = scan_crate_rs_for_env_with_limits(
            Some(mdir_exact),
            Some(&exact_lib),
            false,
            false,
            true,
            false,
            2,
            1024,
        );
        assert!(
            !exact_res.truncated,
            "exact-fit crate revisiting src/lib.rs must not report truncated"
        );

        // 2. +1 unvisited file past max_files -> truncated == true.
        fs::write(mdir_exact.join("src/c.rs"), "pub fn c() {}\n").unwrap();
        let over_res = scan_crate_rs_for_env_with_limits(
            Some(mdir_exact),
            Some(&exact_lib),
            false,
            false,
            true,
            false,
            2,
            1024,
        );
        assert!(over_res.truncated);

        // 3. Single src/lib.rs hitting max_files = 1 with a second file in src/ -> truncated == true.
        let tmp_one = TempDir::new().unwrap();
        let mdir_one = tmp_one.path();
        fs::create_dir_all(mdir_one.join("src")).unwrap();
        let one_lib = mdir_one.join("src/lib.rs");
        fs::write(&one_lib, "pub fn a() {}\n").unwrap();
        fs::write(mdir_one.join("src/extra.rs"), "pub fn extra() {}\n").unwrap();
        let one_res = scan_crate_rs_for_env_with_limits(
            Some(mdir_one),
            Some(&one_lib),
            false,
            false,
            true,
            false,
            1,
            1024,
        );
        assert!(
            one_res.truncated,
            "max_files=1 with an unscanned second file in src/ must report truncated"
        );

        // 4. Partial file exceeding max_bytes -> truncated == true.
        let tmp_bytes = TempDir::new().unwrap();
        let mdir_bytes = tmp_bytes.path();
        fs::create_dir_all(mdir_bytes.join("src")).unwrap();
        let bytes_lib = mdir_bytes.join("src/lib.rs");
        fs::write(&bytes_lib, "pub const S: &str = \"0123456789abcdef\";\n").unwrap();
        let bytes_res = scan_crate_rs_for_env_with_limits(
            Some(mdir_bytes),
            Some(&bytes_lib),
            false,
            false,
            true,
            false,
            10,
            8,
        );
        assert!(bytes_res.truncated);

        // 5. On-demand satisfied early exit keeps truncated == false even with partial/capped files.
        let tmp_ondemand = TempDir::new().unwrap();
        let mdir_od = tmp_ondemand.path();
        fs::create_dir_all(mdir_od.join("src")).unwrap();
        let od_lib = mdir_od.join("src/lib.rs");
        fs::write(
            &od_lib,
            "pub const B: &str = env!(\"CARGO_BIN_EXE_mybin\"); // padding padding padding\n",
        )
        .unwrap();
        fs::write(mdir_od.join("src/other.rs"), "pub fn other() {}\n").unwrap();
        let od_res = scan_crate_rs_for_env_with_limits(
            Some(mdir_od),
            Some(&od_lib),
            true,
            false,
            false,
            false,
            1,
            128,
        );
        assert!(od_res.include_bin_exe);
        assert!(
            !od_res.truncated,
            "on_demand_satisfied early exit must keep truncated == false"
        );

        let od_bytes_res = scan_crate_rs_for_env_with_limits(
            Some(mdir_od),
            Some(&od_lib),
            true,
            false,
            false,
            false,
            10,
            60,
        );
        assert!(od_bytes_res.include_bin_exe);
        assert!(
            !od_bytes_res.truncated,
            "byte-truncated on_demand_satisfied scan must keep truncated == false"
        );
    }

    #[test]
    fn case_insensitive_deny_secret_and_windows_noise_vars() {
        assert!(is_hard_denied_env("ld_library_path"));
        assert!(is_hard_denied_env("Shardc_Auth_Token"));
        assert!(is_hard_denied_env("rustdoc_custom"));

        assert!(!is_secret_env("cargo_bin_exe_api_key"));
        assert!(!is_secret_env("cargo_target_tmpdir"));
        assert!(!is_secret_env("cargo_pkg_description"));
        assert!(is_secret_env("aws_secret_access_key"));

        assert!(!is_host_noise_env("cargo_bin_exe_my_tool"));
        assert!(!is_host_noise_env("cargo_manifest_dir"));
        for var in [
            "userprofile",
            "AppData",
            "LOCALAPPDATA",
            "ComSpec",
            "PATHEXT",
            "SystemRoot",
            "SystemDrive",
            "PSModulePath",
            "WT_SESSION",
            "NUMBER_OF_PROCESSORS",
            "ProgramFiles(x86)",
            "VCINSTALLDIR",
            "WindowsSdkDir",
            "PROCESSOR_ARCHITECTURE",
            "VSCMD_VER",
            "VS170COMNTOOLS",
            "Path",
        ] {
            assert!(is_host_noise_env(var), "expected host noise for {var}");
        }
        assert!(is_auto_forward_allowed_env("MY_APP_FEATURE_FLAG"));
        assert!(!is_auto_forward_allowed_env("SystemRoot"));

        let mut env = HashMap::new();
        env.insert("Path".to_string(), r"C:\Windows\System32".to_string());
        env.insert("UserProfile".to_string(), r"C:\Users\alice".to_string());
        assert_eq!(
            get_env_case_insensitive(&env, "PATH").map(String::as_str),
            Some(r"C:\Windows\System32")
        );
        assert_eq!(
            get_env_case_insensitive(&env, "USERPROFILE").map(String::as_str),
            Some(r"C:\Users\alice")
        );
    }

    #[test]
    fn normalize_env_path_value_rewrites_windows_backslash_and_mixed_paths_to_canonical_unix() {
        // Drive-root exact and subpath match (no trailing slash on exact match).
        assert_eq!(
            normalize_env_path_value(r"C:\", None, Some(r"C:\"), None, false),
            "/__shardc__/src"
        );
        assert_eq!(
            normalize_env_path_value(r"C:\src\lib.rs", None, Some(r"C:\"), None, false),
            "/__shardc__/src/src/lib.rs"
        );

        // Windows directory with mixed separators and nested OUT_DIR.
        let mdir = r"C:\Users\Jane Doe\proj";
        let odir = r"C:\Users\Jane Doe\proj\target\debug\build\foo\out";
        assert_eq!(
            normalize_env_path_value(
                r"C:\Users\Jane Doe\proj\Cargo.toml",
                Some(odir),
                Some(mdir),
                None,
                false,
            ),
            "/__shardc__/src/Cargo.toml"
        );
        assert_eq!(
            normalize_env_path_value(
                r"C:\Users\Jane Doe\proj/assets\icon.png",
                Some(odir),
                Some(mdir),
                None,
                false,
            ),
            "/__shardc__/src/assets/icon.png"
        );
        assert_eq!(
            normalize_env_path_value(
                r"C:\Users\Jane Doe\proj\target\debug\build\foo\out\gen/out.rs",
                Some(odir),
                Some(mdir),
                None,
                false,
            ),
            "/__shardc__/out/gen/out.rs"
        );
        // Preserving OUT_DIR prevents falling back to manifest_dir rewrite.
        assert_eq!(
            normalize_env_path_value(
                r"C:\Users\Jane Doe\proj\target\debug\build\foo\out\gen.rs",
                Some(odir),
                Some(mdir),
                None,
                true,
            ),
            r"C:\Users\Jane Doe\proj\target\debug\build\foo\out\gen.rs"
        );
        // Sibling prefix must not falsely match.
        assert_eq!(
            normalize_env_path_value(
                r"C:\Users\Jane Doe\proj2\file.txt",
                Some(odir),
                Some(mdir),
                None,
                false,
            ),
            r"C:\Users\Jane Doe\proj2\file.txt"
        );
        // UNC root normalization.
        assert_eq!(
            normalize_env_path_value(
                r"\\server\share\proj\sub\a.txt",
                None,
                Some(r"\\server\share\proj"),
                None,
                false,
            ),
            "/__shardc__/src/sub/a.txt"
        );
    }

    #[test]
    fn synthesize_linux_shadow_env_strips_windows_msvc_cfgs() {
        let input = vec![
            ("CARGO_PKG_NAME".to_string(), "win_macro".to_string()),
            ("CARGO_CFG_TARGET_OS".to_string(), "windows".to_string()),
            ("CARGO_CFG_TARGET_ENV".to_string(), "msvc".to_string()),
            ("CARGO_CFG_TARGET_FAMILY".to_string(), "windows".to_string()),
            ("CARGO_CFG_WINDOWS".to_string(), String::new()),
            ("CARGO_CFG_MSVC".to_string(), String::new()),
            ("CARGO_CFG_PANIC".to_string(), "unwind".to_string()),
        ];

        let env = synthesize_linux_shadow_env(&input, "x86_64-unknown-linux-gnu")
            .expect("x86_64 linux triple should be supported");
        let map: HashMap<String, String> = env.into_iter().map(|e| (e.key, e.value)).collect();

        assert!(!map.contains_key("CARGO_CFG_WINDOWS"));
        assert!(!map.contains_key("CARGO_CFG_MSVC"));
        assert_eq!(map.get("CARGO_CFG_TARGET_OS").map(String::as_str), Some("linux"));
        assert_eq!(map.get("CARGO_CFG_TARGET_ENV").map(String::as_str), Some("gnu"));
        assert_eq!(
            map.get("CARGO_CFG_TARGET_FAMILY").map(String::as_str),
            Some("unix")
        );
        assert_eq!(map.get("CARGO_CFG_UNIX").map(String::as_str), Some(""));
        assert_eq!(map.get("CARGO_CFG_PANIC").map(String::as_str), Some("unwind"));
        assert_eq!(
            map.get("CARGO_PKG_NAME").map(String::as_str),
            Some("win_macro")
        );
    }

    #[test]
    fn collect_normalized_env_tracks_blocked_unforwardable_rs_and_learned_keys() {
        let tmp = TempDir::new().unwrap();
        let src_dir = tmp.path().join("src");
        fs::create_dir_all(&src_dir).unwrap();
        let lib_rs = src_dir.join("lib.rs");

        // 1. Crate with env!("CARGO") and CARGO=/usr/bin/cargo in client_env:
        // CARGO is NOT in env_vars, IS in blocked_unforwardable_env_keys.
        fs::write(&lib_rs, r#"pub const C: &str = env!("CARGO");"#).unwrap();
        let mut client_env = HashMap::new();
        client_env.insert("CARGO".to_string(), "/usr/bin/cargo".to_string());
        let res = collect_normalized_env_with_options(
            &client_env,
            Some(tmp.path()),
            None,
            &[],
            &EnvDiscoveryOptions {
                input_rs: Some(&lib_rs),
                auto_discovery: true,
                ..Default::default()
            },
        );
        assert!(!res.env_vars.iter().any(|e| e.key == "CARGO"));
        assert_eq!(res.blocked_unforwardable_env_keys, vec!["CARGO"]);

        // 2. Crate with env!("CARGO") explicitly added to forward_env:
        // CARGO IS in env_vars, NOT in blocked_unforwardable_env_keys.
        let forward_cargo = vec!["CARGO".to_string()];
        let res_fwd = collect_normalized_env_with_options(
            &client_env,
            Some(tmp.path()),
            None,
            &forward_cargo,
            &EnvDiscoveryOptions {
                input_rs: Some(&lib_rs),
                auto_discovery: true,
                ..Default::default()
            },
        );
        assert!(res_fwd.env_vars.iter().any(|e| e.key == "CARGO"));
        assert!(res_fwd.blocked_unforwardable_env_keys.is_empty());

        // 3. Crate with learned_keys = ["CARGO"] (no direct .rs match) and CARGO in client_env:
        // CARGO IS in blocked_unforwardable_env_keys.
        fs::write(&lib_rs, "pub fn f() {}").unwrap();
        let learned = vec!["CARGO".to_string()];
        let res_learned = collect_normalized_env_with_options(
            &client_env,
            Some(tmp.path()),
            None,
            &[],
            &EnvDiscoveryOptions {
                input_rs: Some(&lib_rs),
                learned_keys: &learned,
                auto_discovery: true,
                ..Default::default()
            },
        );
        assert!(!res_learned.env_vars.iter().any(|e| e.key == "CARGO"));
        assert_eq!(res_learned.blocked_unforwardable_env_keys, vec!["CARGO"]);

        // 4. Crate with env!("MY_SECRET_TOKEN") and MY_SECRET_TOKEN=xyz in client_env:
        // present in both blocked_secret_keys and blocked_unforwardable_env_keys.
        fs::write(&lib_rs, r#"pub const S: &str = env!("MY_SECRET_TOKEN");"#).unwrap();
        let mut secret_env = HashMap::new();
        secret_env.insert("MY_SECRET_TOKEN".to_string(), "xyz".to_string());
        let res_secret = collect_normalized_env_with_options(
            &secret_env,
            Some(tmp.path()),
            None,
            &[],
            &EnvDiscoveryOptions {
                input_rs: Some(&lib_rs),
                auto_discovery: true,
                ..Default::default()
            },
        );
        assert_eq!(res_secret.blocked_secret_keys, vec!["MY_SECRET_TOKEN"]);
        assert_eq!(
            res_secret.blocked_unforwardable_env_keys,
            vec!["MY_SECRET_TOKEN"]
        );

        // 5. Crate with env!("CARGO") when CARGO is NOT in client_env:
        // NOT in blocked_unforwardable_env_keys.
        fs::write(&lib_rs, r#"pub const C: &str = env!("CARGO");"#).unwrap();
        let empty_env = HashMap::new();
        let res_absent = collect_normalized_env_with_options(
            &empty_env,
            Some(tmp.path()),
            None,
            &[],
            &EnvDiscoveryOptions {
                input_rs: Some(&lib_rs),
                auto_discovery: true,
                ..Default::default()
            },
        );
        assert!(res_absent.blocked_unforwardable_env_keys.is_empty());

        // 6. Crate with auto_discovery: false, learned_keys = ["MY_BUILD_VAR"],
        // and MY_BUILD_VAR=1 in client_env (not in forward_env):
        // MY_BUILD_VAR is NOT in env_vars, IS in blocked_unforwardable_env_keys,
        // and blocked_secret_keys remains empty.
        fs::write(&lib_rs, r#"pub const S: &str = env!("MY_SECRET_TOKEN");"#).unwrap();
        let mut no_auto_env = HashMap::new();
        no_auto_env.insert("MY_BUILD_VAR".to_string(), "1".to_string());
        no_auto_env.insert("MY_SECRET_TOKEN".to_string(), "xyz".to_string());
        let learned_build = vec!["MY_BUILD_VAR".to_string()];
        let res_no_auto = collect_normalized_env_with_options(
            &no_auto_env,
            Some(tmp.path()),
            None,
            &[],
            &EnvDiscoveryOptions {
                input_rs: Some(&lib_rs),
                learned_keys: &learned_build,
                auto_discovery: false,
                ..Default::default()
            },
        );
        assert!(!res_no_auto.env_vars.iter().any(|e| e.key == "MY_BUILD_VAR"));
        assert_eq!(
            res_no_auto.blocked_unforwardable_env_keys,
            vec!["MY_BUILD_VAR"]
        );
        assert!(res_no_auto.blocked_secret_keys.is_empty());
    }

    #[test]
    fn scan_crate_rs_for_parent_includes_handles_doc_attr_raw_strings_comments_and_skips_local() {
        let tmp = tempfile::tempdir().unwrap();
        let mdir = tmp.path().join("crate");
        let bin_dir = mdir.join("src/bin");
        let sub_dir = mdir.join("src");
        let target_dir = mdir.join("target");
        let git_dir = mdir.join(".git");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&target_dir).unwrap();
        fs::create_dir_all(&git_dir).unwrap();

        let main_rs = bin_dir.join("greptime.rs");
        fs::write(
            &main_rs,
            r####"
#![doc = include_str!("../../../../README.md")]
const A: &str = include_str!("../../a.md",);
const B: &[u8] = std::include_bytes!(r"../../assets/x.bin");
core::include!("../shared.rs");
const LOCAL: &str = include_str!("local.txt");
const DYNAMIC: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../x"));
const EXTRA_ARG: &str = include_str!("../../ignored_extra.md", extra);
// include_str!("../../ignored_line_comment.md");
/* include_str!("../../ignored_block_comment.md"); */
const IN_STR: &str = "include_str!(\"../../ignored_in_string.md\")";
const UNRELATED: &str = my_include_str!("../../ignored_macro.md");
"####,
        )
        .unwrap();

        // Duplicate inclusion inside another file and target/.git files that must be skipped.
        let lib_rs = sub_dir.join("lib.rs");
        fs::write(&lib_rs, r#"const L: &str = include_str!("../shared2.md");"#).unwrap();
        fs::write(
            target_dir.join("gen.rs"),
            r#"const T: &str = include_str!("../../from_target.md");"#,
        )
        .unwrap();
        fs::write(
            git_dir.join("hook.rs"),
            r#"const G: &str = include_str!("../../from_git.md");"#,
        )
        .unwrap();

        let found = scan_crate_rs_for_parent_includes(&mdir, Some(&main_rs));
        assert_eq!(
            found,
            vec![
                CrateIncludeLiteral {
                    rs_file: main_rs.clone(),
                    literal: "../../../../README.md".to_string(),
                },
                CrateIncludeLiteral {
                    rs_file: main_rs.clone(),
                    literal: "../../a.md".to_string(),
                },
                CrateIncludeLiteral {
                    rs_file: main_rs.clone(),
                    literal: "../../assets/x.bin".to_string(),
                },
                CrateIncludeLiteral {
                    rs_file: main_rs.clone(),
                    literal: "../shared.rs".to_string(),
                },
                CrateIncludeLiteral {
                    rs_file: lib_rs.clone(),
                    literal: "../shared2.md".to_string(),
                },
            ]
        );

        // Even with max_files = 1, input_rs is scanned first and not scanned twice.
        let capped = scan_crate_rs_for_parent_includes_with_limits(&mdir, Some(&main_rs), 1, 1024 * 1024);
        assert_eq!(capped.len(), 4);
        assert!(capped.iter().all(|c| c.rs_file == main_rs));
    }

    #[test]
    fn proves_crate_source_does_not_read_out_dir_true_for_clean_sys_crate() {
        let tmp = TempDir::new().unwrap();
        let mdir = tmp.path().join("pkg");
        let out_dir = tmp.path().join("target/debug/build/sys-123/out");
        fs::create_dir_all(mdir.join("src")).unwrap();
        fs::create_dir_all(&out_dir).unwrap();
        let lib_rs = mdir.join("src/lib.rs");
        fs::write(
            &lib_rs,
            "#[doc = \"clean sys crate\"]\npub extern \"C\" fn init() {}\n",
        )
        .unwrap();
        fs::write(
            mdir.join("src/ffi.rs"),
            "include_str!(\"README_stub.txt\");\npub fn x() {}\n",
        )
        .unwrap();

        let mut client_env = HashMap::new();
        client_env.insert("OUT_DIR".to_string(), out_dir.to_string_lossy().into_owned());
        client_env.insert("CARGO_PKG_NAME".to_string(), "clean_sys".to_string());

        let res = collect_normalized_env_with_options(
            &client_env,
            Some(&mdir),
            Some(&out_dir),
            &[],
            &EnvDiscoveryOptions {
                input_rs: Some(&lib_rs),
                auto_discovery: true,
                ..Default::default()
            },
        );
        assert!(res.rs_scan_completed);
        assert!(!res.env_scan_truncated);
        assert!(!res.out_dir_env_referenced_in_rs);
        assert!(!res.has_non_literal_env_macro);
        assert!(!res.has_include_macro);
        assert!(!res.has_path_attribute);
        assert!(!res.other_env_var_references_out_dir);
        assert!(!res.preserve_out_dir_env_path);
        assert!(res.proves_crate_source_does_not_read_out_dir());
    }

    #[test]
    fn proves_crate_source_does_not_read_out_dir_false_on_include_out_dir_or_raw_include() {
        let tmp = TempDir::new().unwrap();
        let mdir = tmp.path().join("pkg");
        let out_dir = tmp.path().join("out");
        fs::create_dir_all(mdir.join("src")).unwrap();
        fs::create_dir_all(&out_dir).unwrap();
        let lib_rs = mdir.join("src/lib.rs");

        let mut client_env = HashMap::new();
        client_env.insert("OUT_DIR".to_string(), out_dir.to_string_lossy().into_owned());

        let cases = [
            r#"include!(concat!(env!("OUT_DIR"), "/bindings.rs"));"#,
            r#"include!("other.inc");"#,
            r#"const X: &str = env!(concat!("OUT", "_DIR"));"#,
            r#"use core::env as e; const Y: &str = e!("OUT_DIR");"#,
            r#"#[cfg_attr(unix, path = "../gen.rs")] mod m;"#,
        ];

        for src in cases {
            fs::write(&lib_rs, src).unwrap();
            let res = collect_normalized_env_with_options(
                &client_env,
                Some(&mdir),
                Some(&out_dir),
                &[],
                &EnvDiscoveryOptions {
                    input_rs: Some(&lib_rs),
                    auto_discovery: true,
                    ..Default::default()
                },
            );
            assert!(
                !res.proves_crate_source_does_not_read_out_dir(),
                "expected false for source: {src}"
            );
        }
    }

    #[test]
    fn proves_crate_source_does_not_read_out_dir_false_on_other_env_var_or_preserve_flag() {
        let tmp = TempDir::new().unwrap();
        let mdir = tmp.path().join("pkg");
        let out_dir = tmp.path().join("out");
        fs::create_dir_all(mdir.join("src")).unwrap();
        fs::create_dir_all(mdir.join("examples")).unwrap();
        fs::create_dir_all(&out_dir).unwrap();
        let lib_rs = mdir.join("src/lib.rs");
        fs::write(&lib_rs, "pub fn ok() {}\n").unwrap();
        let example_rs = mdir.join("examples/ex.rs");
        fs::write(&example_rs, "fn main() {}\n").unwrap();

        let mut client_env = HashMap::new();
        client_env.insert("OUT_DIR".to_string(), out_dir.to_string_lossy().into_owned());
        client_env.insert("FOO".to_string(), format!("{}/gen.rs", out_dir.display()));

        // 1. FOO=<out_dir>/gen.rs forwarded via forward_env -> normalized to /__shardc__/out/gen.rs -> false.
        let forward_foo = vec!["FOO".to_string()];
        let res_other_env = collect_normalized_env_with_options(
            &client_env,
            Some(&mdir),
            Some(&out_dir),
            &forward_foo,
            &EnvDiscoveryOptions {
                input_rs: Some(&lib_rs),
                auto_discovery: true,
                ..Default::default()
            },
        );
        assert!(res_other_env.other_env_var_references_out_dir);
        assert!(!res_other_env.proves_crate_source_does_not_read_out_dir());

        // 2. preserve_out_dir_env_path == true -> false.
        let mut clean_env = HashMap::new();
        clean_env.insert("OUT_DIR".to_string(), out_dir.to_string_lossy().into_owned());
        let res_preserve = collect_normalized_env_with_options(
            &clean_env,
            Some(&mdir),
            Some(&out_dir),
            &[],
            &EnvDiscoveryOptions {
                input_rs: Some(&lib_rs),
                auto_discovery: true,
                preserve_out_dir_env_path: true,
                ..Default::default()
            },
        );
        assert!(res_preserve.preserve_out_dir_env_path);
        assert!(!res_preserve.proves_crate_source_does_not_read_out_dir());

        // 3. input_rs outside manifest_dir/src/ -> rs_scan_completed == false -> false.
        let res_outside = collect_normalized_env_with_options(
            &clean_env,
            Some(&mdir),
            Some(&out_dir),
            &[],
            &EnvDiscoveryOptions {
                input_rs: Some(&example_rs),
                auto_discovery: true,
                ..Default::default()
            },
        );
        assert!(!res_outside.rs_scan_completed);
        assert!(!res_outside.proves_crate_source_does_not_read_out_dir());
    }

    #[test]
    fn skip_cfg_test_modules_ignores_test_only_manifest_dir_env_macro() {
        let dir = tempfile::tempdir().unwrap();
        let mdir = dir.path();
        fs::create_dir_all(mdir.join("src/query")).unwrap();
        let lib_rs = mdir.join("src/lib.rs");
        fs::write(&lib_rs, "pub mod query;\n").unwrap();
        fs::write(
            mdir.join("src/query/mod.rs"),
            "pub mod real;\n#[cfg(test)]\nmod seek_danger_tests;\n",
        )
        .unwrap();
        fs::write(mdir.join("src/query/real.rs"), "pub fn ok() -> u32 { 1 }\n").unwrap();
        fs::write(
            mdir.join("src/query/seek_danger_tests.rs"),
            "#[test]\nfn t() { let _ = env!(\"CARGO_MANIFEST_DIR\"); }\n",
        )
        .unwrap();

        let mut env = HashMap::new();
        env.insert(
            "CARGO_MANIFEST_DIR".to_string(),
            mdir.to_string_lossy().into_owned(),
        );

        let with_skip = collect_normalized_env_with_options(
            &env,
            Some(mdir),
            None,
            &[],
            &EnvDiscoveryOptions {
                input_rs: Some(&lib_rs),
                auto_discovery: true,
                skip_cfg_test_modules: true,
                ..Default::default()
            },
        );
        assert!(!with_skip.uses_canonical_path_env_macro);
        assert!(with_skip.rs_scan_completed);

        let without_skip = collect_normalized_env_with_options(
            &env,
            Some(mdir),
            None,
            &[],
            &EnvDiscoveryOptions {
                input_rs: Some(&lib_rs),
                auto_discovery: true,
                skip_cfg_test_modules: false,
                ..Default::default()
            },
        );
        assert!(without_skip.uses_canonical_path_env_macro);
    }

    #[test]
    fn skip_cfg_test_modules_keeps_dual_declared_and_real_modules() {
        let dir = tempfile::tempdir().unwrap();
        let mdir = dir.path();
        fs::create_dir_all(mdir.join("src")).unwrap();
        let lib_rs = mdir.join("src/lib.rs");
        fs::write(
            &lib_rs,
            "#[cfg(test)]\nmod dual;\n#[cfg(not(test))]\nmod dual;\nmod real;\n",
        )
        .unwrap();
        fs::write(
            mdir.join("src/dual.rs"),
            "pub const P: &str = env!(\"CARGO_MANIFEST_DIR\");\n",
        )
        .unwrap();
        fs::write(mdir.join("src/real.rs"), "pub fn ok() {}\n").unwrap();

        let env = HashMap::new();
        let res = collect_normalized_env_with_options(
            &env,
            Some(mdir),
            None,
            &[],
            &EnvDiscoveryOptions {
                input_rs: Some(&lib_rs),
                auto_discovery: true,
                skip_cfg_test_modules: true,
                ..Default::default()
            },
        );
        assert!(res.uses_canonical_path_env_macro);
    }

    #[test]
    fn precomputed_rs_scan_matches_fresh_scan_result() {
        let dir = tempfile::tempdir().unwrap();
        let mdir = dir.path();
        fs::create_dir_all(mdir.join("src")).unwrap();
        let lib_rs = mdir.join("src/lib.rs");
        fs::write(
            &lib_rs,
            "#[cfg(test)]\nmod test_only;\npub const DIR: &str = env!(\"CARGO_MANIFEST_DIR\");\npub const CUSTOM: Option<&str> = option_env!(\"CUSTOM_BUILD_FLAG\");\n",
        )
        .unwrap();
        fs::write(
            mdir.join("src/test_only.rs"),
            "pub const TEST_ONLY: Option<&str> = option_env!(\"TEST_ONLY_ENV\");\n",
        )
        .unwrap();

        let mut env = HashMap::new();
        env.insert(
            "CARGO_MANIFEST_DIR".to_string(),
            mdir.to_string_lossy().into_owned(),
        );
        env.insert("CUSTOM_BUILD_FLAG".to_string(), "enabled".to_string());
        env.insert("TEST_ONLY_ENV".to_string(), "only-in-tests".to_string());
        env.insert("CARGO_BIN_EXE_tool".to_string(), "/tmp/tool".to_string());

        for skip_cfg_test_modules in [true, false] {
            let scan = scan_crate_rs_for_env_with_options(
                Some(mdir),
                Some(&lib_rs),
                &env,
                true,
                false,
                skip_cfg_test_modules,
            );
            assert_eq!(
                scan.direct_manifest_env_macro_key(),
                Some("CARGO_MANIFEST_DIR")
            );

            let fresh = collect_normalized_env_with_options(
                &env,
                Some(mdir),
                None,
                &[],
                &EnvDiscoveryOptions {
                    input_rs: Some(&lib_rs),
                    auto_discovery: true,
                    skip_cfg_test_modules,
                    ..Default::default()
                },
            );
            let reused = collect_normalized_env_with_options(
                &env,
                Some(mdir),
                None,
                &[],
                &EnvDiscoveryOptions {
                    input_rs: Some(&lib_rs),
                    auto_discovery: true,
                    skip_cfg_test_modules,
                    precomputed_rs_scan: Some(&scan),
                    ..Default::default()
                },
            );

            assert_eq!(reused.env_vars, fresh.env_vars);
            assert_eq!(
                reused.uses_canonical_path_env_macro,
                fresh.uses_canonical_path_env_macro
            );
            assert_eq!(reused.rs_scan_completed, fresh.rs_scan_completed);
        }
    }

    #[test]
    fn find_cfg_test_only_submodules_handles_literals_braces_and_bailouts() {
        // String literal with "/*" must not swallow subsequent `mod foo;`.
        let src_glob = br#"
            #[cfg(test)]
            mod foo;
            const MIME: &str = "text/*";
            #[cfg(not(test))]
            mod foo;
            #[cfg(test)]
            #[allow(dead_code)]
            mod only_test;
        "#;
        let mods = find_cfg_test_only_submodules(src_glob);
        assert!(!mods.contains("foo"));
        assert!(mods.contains("only_test"));

        // Inline `mod inner { #[cfg(test)] mod util; }` must not skip sibling `util`.
        let src_inline = br#"
            mod inner {
                #[cfg(test)]
                mod util;
            }
            #[cfg(test)]
            mod top_test;
        "#;
        let mods = find_cfg_test_only_submodules(src_inline);
        assert!(!mods.contains("util"));
        assert!(mods.contains("top_test"));

        // `include!{...}` and `#[cfg_attr(..., path = "...")]` bail out conservatively.
        let src_inc = br#"
            #[cfg(test)]
            mod a;
            include! { "extra.rs" }
        "#;
        assert!(find_cfg_test_only_submodules(src_inc).is_empty());

        let src_cfg_path = br#"
            #[cfg(test)]
            mod a;
            #[cfg_attr(unix, path = "other.rs")]
            mod b;
        "#;
        assert!(find_cfg_test_only_submodules(src_cfg_path).is_empty());

        // `#[cfg(any(test, feature = "x"))]` is NOT test-only.
        let src_any = br#"
            #[cfg(any(test, feature = "x"))]
            mod maybe_prod;
        "#;
        assert!(!find_cfg_test_only_submodules(src_any).contains("maybe_prod"));
    }
}
