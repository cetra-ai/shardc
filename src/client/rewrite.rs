use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use crate::client::classify::lexical_normalize;
use crate::proto::CANONICAL_PREFIX;

#[derive(Debug, Clone)]
pub struct PathMapping {
    pub src_root: PathBuf,
    pub out_dir_root: Option<PathBuf>,
    pub emit_root: PathBuf,
    pub dep_dirs: Vec<(usize, PathBuf)>,
    pub native_dirs: Vec<(usize, PathBuf)>,
    /// Optional canonical workspace manifest dir (e.g. `"/__shardc__/ws"` or
    /// `"/__shardc__/ws/testing"`), mapped back to `src_root`.
    pub canonical_manifest_dir: Option<String>,
    /// Optional client workspace root (`cwd`) for `"/__shardc__/ws"` when
    /// `canonical_manifest_dir` is a member path `"/__shardc__/ws/<rel>"`.
    pub canonical_ws_root: Option<PathBuf>,
    /// Optional client path to the staged ancestor workspace root `Cargo.toml`
    /// when `ws_manifest/Cargo.toml` is mounted at `"/__shardc__/ws/Cargo.toml"`.
    pub ws_manifest_host_path: Option<PathBuf>,
    /// Optional client directory backing `"/__shardc__/clippy_conf"` when a
    /// `clippy.toml`/`.clippy.toml` was staged outside `CARGO_MANIFEST_DIR`.
    pub clippy_conf_root: Option<PathBuf>,
    /// Synthetic `CLIPPY_CONF_DIR` injected into remote `clippy-driver` env
    /// (`"/__shardc__/src"` or `"/__shardc__/clippy_conf"`).
    pub synthetic_clippy_conf_dir: Option<String>,
    /// Exact filename renames under `/__shardc__/emit/` when `-C extra-filename`
    /// was normalized away on `RemoteEligible` crates: `(remote_rel, client_rel)`.
    pub emit_renames: Vec<(String, String)>,
}

/// Builds `(remote_rel, client_rel)` filename pairs for remapping normalized
/// non-linking crate outputs back to the client's `-C extra-filename` suffix.
pub fn build_extra_filename_emit_renames(
    crate_name: Option<&str>,
    extra_filename: Option<&str>,
) -> Vec<(String, String)> {
    let (Some(cname), Some(ef)) = (crate_name, extra_filename) else {
        return Vec::new();
    };
    if cname.is_empty() || ef.is_empty() {
        return Vec::new();
    }
    vec![
        (format!("lib{cname}.rlib"), format!("lib{cname}{ef}.rlib")),
        (format!("lib{cname}.rmeta"), format!("lib{cname}{ef}.rmeta")),
        (format!("{cname}.d"), format!("{cname}{ef}.d")),
    ]
}

impl PathMapping {
    /// Remaps an emitted relative path under `/__shardc__/emit/` back to the
    /// client's expected `-C extra-filename` filename when configured.
    pub fn remap_emit_rel_path(&self, rel_path: &Path) -> PathBuf {
        if let Some(name) = rel_path.to_str()
            && let Some((_, to_rel)) = self
                .emit_renames
                .iter()
                .find(|(from_rel, _)| from_rel == name)
        {
            return PathBuf::from(to_rel);
        }
        rel_path.to_path_buf()
    }

    /// Builds canonical prefix replacement pairs sorted longest-prefix-first
    /// so `deps/10` is always matched before `deps/1` and `/__shardc__/ws/testing`
    /// is always matched before `/__shardc__/ws`.
    pub fn replacement_pairs(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut pairs = Vec::with_capacity(
            2 + usize::from(self.out_dir_root.is_some())
                + usize::from(self.canonical_manifest_dir.is_some())
                + usize::from(self.canonical_ws_root.is_some())
                + usize::from(self.ws_manifest_host_path.is_some())
                + usize::from(self.clippy_conf_root.is_some())
                + self.dep_dirs.len()
                + self.native_dirs.len()
                + self.emit_renames.len(),
        );
        pairs.push((
            format!("{CANONICAL_PREFIX}/src").into_bytes(),
            self.src_root.as_os_str().as_encoded_bytes().to_vec(),
        ));
        if let Some(canon_mdir) = &self.canonical_manifest_dir
            && canon_mdir != crate::action_key::CANONICAL_SRC_DIR
        {
            pairs.push((
                canon_mdir.as_bytes().to_vec(),
                self.src_root.as_os_str().as_encoded_bytes().to_vec(),
            ));
        }
        if let Some(ws_root) = &self.canonical_ws_root
            && self.canonical_manifest_dir.as_deref() != Some(crate::action_key::CANONICAL_WS_DIR)
        {
            pairs.push((
                crate::action_key::CANONICAL_WS_DIR.as_bytes().to_vec(),
                ws_root.as_os_str().as_encoded_bytes().to_vec(),
            ));
        }
        if let Some(ws_manifest_path) = &self.ws_manifest_host_path {
            pairs.push((
                format!("{}/Cargo.toml", crate::action_key::CANONICAL_WS_DIR).into_bytes(),
                ws_manifest_path.as_os_str().as_encoded_bytes().to_vec(),
            ));
        }
        if let Some(conf_root) = &self.clippy_conf_root {
            pairs.push((
                format!("{CANONICAL_PREFIX}/clippy_conf").into_bytes(),
                conf_root.as_os_str().as_encoded_bytes().to_vec(),
            ));
        }
        if let Some(out_root) = &self.out_dir_root {
            pairs.push((
                format!("{CANONICAL_PREFIX}/out").into_bytes(),
                out_root.as_os_str().as_encoded_bytes().to_vec(),
            ));
        }
        pairs.push((
            format!("{CANONICAL_PREFIX}/emit").into_bytes(),
            self.emit_root.as_os_str().as_encoded_bytes().to_vec(),
        ));
        for (from_rel, to_rel) in &self.emit_renames {
            pairs.push((
                format!("{CANONICAL_PREFIX}/emit/{from_rel}").into_bytes(),
                self.emit_root
                    .join(to_rel)
                    .as_os_str()
                    .as_encoded_bytes()
                    .to_vec(),
            ));
        }
        for (idx, dir) in &self.dep_dirs {
            pairs.push((
                format!("{CANONICAL_PREFIX}/deps/{idx}").into_bytes(),
                dir.as_os_str().as_encoded_bytes().to_vec(),
            ));
        }
        for (idx, dir) in &self.native_dirs {
            pairs.push((
                format!("{CANONICAL_PREFIX}/native/{idx}").into_bytes(),
                dir.as_os_str().as_encoded_bytes().to_vec(),
            ));
        }
        pairs.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
        pairs
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvDepMismatch {
    pub key: String,
    pub expected_local: Option<String>,
    pub observed_remote: Option<String>,
}

fn is_path_segment_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
}

fn ends_with_ansi_csi(bytes: &[u8]) -> bool {
    let Some((&final_byte, rest)) = bytes.split_last() else {
        return false;
    };
    if !(0x40..=0x7e).contains(&final_byte) {
        return false;
    }
    let mut idx = rest.len();
    while idx > 0 && (0x20..=0x2f).contains(&rest[idx - 1]) {
        idx -= 1;
    }
    while idx > 0 && (0x30..=0x3f).contains(&rest[idx - 1]) {
        idx -= 1;
    }
    idx >= 2 && rest[idx - 2] == 0x1b && rest[idx - 1] == b'['
}

fn has_valid_left_boundary(prefix_bytes: &[u8]) -> bool {
    let Some(&prev) = prefix_bytes.last() else {
        return true;
    };
    !is_path_segment_char(prev) || ends_with_ansi_csi(prefix_bytes)
}

fn has_attached_flag_boundary(prefix_bytes: &[u8]) -> bool {
    const ATTACHED_FLAGS: &[&[u8]] = &[b"-I", b"-L", b"-F", b"-isystem"];
    ATTACHED_FLAGS.iter().any(|flag| {
        prefix_bytes
            .strip_suffix(*flag)
            .is_some_and(has_valid_left_boundary)
    })
}

fn rewrite_prefixes_inner(
    input: &[u8],
    replacements: &[(&[u8], &[u8])],
    allow_attached_flags: bool,
) -> Vec<u8> {
    let mut sorted: Vec<(&[u8], &[u8])> = replacements.to_vec();
    sorted.sort_by_key(|a| std::cmp::Reverse(a.0.len()));

    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let normal_before_ok = has_valid_left_boundary(&input[..i]);
        let attached_before_ok =
            allow_attached_flags && !normal_before_ok && has_attached_flag_boundary(&input[..i]);
        let mut matched = None;
        if normal_before_ok || attached_before_ok {
            for &(prefix, replacement) in &sorted {
                if prefix.is_empty() || !input[i..].starts_with(prefix) {
                    continue;
                }
                if !normal_before_ok
                    && !(prefix.starts_with(b"/") || prefix.starts_with(b"\\"))
                {
                    continue;
                }
                let after = i + prefix.len();
                let after_ok = after == input.len() || !is_path_segment_char(input[after]);
                if after_ok {
                    matched = Some((prefix.len(), replacement, after));
                    break;
                }
            }
        }
        if let Some((plen, replacement, after)) = matched {
            if !(replacement == b"/" && input.get(after) == Some(&b'/')) {
                out.extend_from_slice(replacement);
            }
            i += plen;
        } else {
            out.push(input[i]);
            i += 1;
        }
    }
    out
}

/// Rewrites canonical path prefixes on path-segment boundaries, recognizing
/// ANSI CSI sequences (e.g. `\x1b[0m`) as valid left boundaries.
pub fn rewrite_prefixes_boundary_safe(input: &[u8], replacements: &[(&[u8], &[u8])]) -> Vec<u8> {
    rewrite_prefixes_inner(input, replacements, false)
}

/// Like `rewrite_prefixes_boundary_safe`, and ALSO permits a match immediately preceded by
/// an attached compiler/linker flag (`-I`, `-L`, `-F`, `-isystem`) that is itself preceded
/// by a valid left boundary (only when the matched `prefix` starts with `/` or `\\`).
pub fn rewrite_prefixes_with_attached_flags(
    input: &[u8],
    replacements: &[(&[u8], &[u8])],
) -> Vec<u8> {
    rewrite_prefixes_inner(input, replacements, true)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WinSepTailMode {
    /// Non-comment `.d` Makefile lines: convert `/` -> `\`, preserve `\ `, stop at unescaped ASCII whitespace or `:`.
    MakefileEscaped,
    /// General `# ...` comments: convert `/` -> `\`, stop at ASCII whitespace, `"`, `'`, `\0`.
    CommentLine,
    /// `# env-dep:` values (may contain spaces in Windows paths like `C:\Users\Jane Doe\proj\sub dir\Cargo.toml`!):
    /// convert `/` -> `\`, stop ONLY at `\0`, `\r`, `\n`, `"`, `'`, `;` (NOT spaces; `;` allows semicolon-delimited multi-path values!).
    EnvValue,
}

fn is_windows_path_replacement(rep: &[u8]) -> bool {
    rep.starts_with(b"\\\\")
        || (rep.len() >= 3 && rep[0].is_ascii_alphabetic() && rep[1] == b':' && rep[2] == b'\\')
}

fn rewrite_prefixes_with_win_sep(
    input: &[u8],
    replacements: &[(&[u8], &[u8])],
    mode: WinSepTailMode,
) -> Vec<u8> {
    rewrite_prefixes_with_win_sep_tracked(input, replacements, mode).0
}

fn rewrite_prefixes_with_win_sep_tracked(
    input: &[u8],
    replacements: &[(&[u8], &[u8])],
    mode: WinSepTailMode,
) -> (Vec<u8>, bool) {
    let mut sorted: Vec<(&[u8], &[u8])> = replacements.to_vec();
    sorted.sort_by_key(|a| std::cmp::Reverse(a.0.len()));

    let mut out = Vec::with_capacity(input.len());
    let mut matched_win_replacement = false;
    let mut i = 0;
    while i < input.len() {
        let before_ok =
            i == 0 || !is_path_segment_char(input[i - 1]) || ends_with_ansi_csi(&input[..i]);
        let mut matched = None;
        if before_ok {
            for &(prefix, replacement) in &sorted {
                if prefix.is_empty() || !input[i..].starts_with(prefix) {
                    continue;
                }
                let after = i + prefix.len();
                let after_ok = after == input.len() || !is_path_segment_char(input[after]);
                if after_ok {
                    matched = Some((prefix.len(), replacement, after));
                    break;
                }
            }
        }
        if let Some((plen, replacement, after)) = matched {
            if is_windows_path_replacement(replacement) {
                matched_win_replacement = true;
                out.extend_from_slice(replacement);
                let mut j = after;
                if replacement.ends_with(b"\\") && input.get(j) == Some(&b'/') {
                    j += 1;
                }
                match mode {
                    WinSepTailMode::MakefileEscaped => {
                        while j < input.len() {
                            let b = input[j];
                            if b == b'\\' && input.get(j + 1) == Some(&b' ') {
                                out.extend_from_slice(b"\\ ");
                                j += 2;
                            } else if b.is_ascii_whitespace() || b == b':' || b == b'\0' {
                                break;
                            } else if b == b'/' {
                                out.push(b'\\');
                                j += 1;
                            } else {
                                out.push(b);
                                j += 1;
                            }
                        }
                    }
                    WinSepTailMode::CommentLine => {
                        while j < input.len() {
                            let b = input[j];
                            if b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b'\0') {
                                break;
                            } else if b == b'/' {
                                out.push(b'\\');
                                j += 1;
                            } else {
                                out.push(b);
                                j += 1;
                            }
                        }
                    }
                    WinSepTailMode::EnvValue => {
                        while j < input.len() {
                            let b = input[j];
                            if matches!(b, b'\0' | b'\r' | b'\n' | b'"' | b'\'' | b';') {
                                break;
                            } else if b == b'/' {
                                out.push(b'\\');
                                j += 1;
                            } else {
                                out.push(b);
                                j += 1;
                            }
                        }
                    }
                }
                i = j;
            } else {
                if !(replacement == b"/" && input.get(after) == Some(&b'/')) {
                    out.extend_from_slice(replacement);
                }
                i += plen;
            }
        } else {
            out.push(input[i]);
            i += 1;
        }
    }
    (out, matched_win_replacement)
}

fn split_line_and_ending(line: &[u8]) -> (&[u8], &[u8]) {
    if let Some(without_lf) = line.strip_suffix(b"\n") {
        if let Some(without_crlf) = without_lf.strip_suffix(b"\r") {
            (without_crlf, b"\r\n")
        } else {
            (without_lf, b"\n")
        }
    } else {
        (line, b"")
    }
}

fn rewrite_json_value(val: &mut serde_json::Value, rules: &[(&[u8], &[u8])]) {
    match val {
        serde_json::Value::String(s) => {
            let rewritten = rewrite_prefixes_boundary_safe(s.as_bytes(), rules);
            *s = String::from_utf8_lossy(&rewritten).into_owned();
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                rewrite_json_value(item, rules);
            }
        }
        serde_json::Value::Object(map) => {
            for v in map.values_mut() {
                rewrite_json_value(v, rules);
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
}

/// Rewrites `stderr` (plain text and JSON diagnostic/artifact lines) using arbitrary
/// `(from, to)` byte-prefix replacement pairs on path-segment boundaries.
pub fn rewrite_stderr_with_rules(stderr: &[u8], rules: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut out = Vec::with_capacity(stderr.len());
    for line in stderr.split_inclusive(|&b| b == b'\n') {
        let (body, ending) = split_line_and_ending(line);
        let trimmed = body.trim_ascii();
        if trimmed.starts_with(b"{")
            && let Ok(mut val) = serde_json::from_slice::<serde_json::Value>(trimmed)
        {
            rewrite_json_value(&mut val, rules);
            if let Ok(serialized) = serde_json::to_vec(&val) {
                out.extend_from_slice(&serialized);
                out.extend_from_slice(ending);
                continue;
            }
        }
        let rewritten = rewrite_prefixes_boundary_safe(body, rules);
        out.extend_from_slice(&rewritten);
        out.extend_from_slice(ending);
    }
    out
}

/// Rewrites `stderr` line-by-line (preserving exact line endings), recursively
/// rewriting every `Value::String` leaf in JSON diagnostic lines and falling
/// back to boundary-safe plain-text rewriting otherwise.
pub fn rewrite_stderr(stderr: &[u8], mapping: &PathMapping) -> Vec<u8> {
    let owned_pairs = mapping.replacement_pairs();
    let rules: Vec<(&[u8], &[u8])> = owned_pairs
        .iter()
        .map(|(k, v)| (k.as_slice(), v.as_slice()))
        .collect();
    rewrite_stderr_with_rules(stderr, &rules)
}

/// Rewrites a `.d` dep-info file using arbitrary `(from, to)` byte-prefix replacement pairs:
/// - On non-comment lines, BOTH `from` and `to` are Makefile-space-escaped (`escape_makefile_spaces`)
///   so staging paths inside directories containing spaces match `rustc`'s escaped `.d` output.
/// - On `#` comment lines (including `# env-dep:`), unescaped `(from, to)` rules are applied.
pub fn rewrite_dep_info_paths(dep_info: &[u8], rules: &[(&[u8], &[u8])]) -> Vec<u8> {
    let escaped_pairs: Vec<(Vec<u8>, Vec<u8>)> = rules
        .iter()
        .map(|(from, to)| (escape_makefile_spaces(from), escape_makefile_spaces(to)))
        .collect();
    let escaped_rules: Vec<(&[u8], &[u8])> = escaped_pairs
        .iter()
        .map(|(from, to)| (from.as_slice(), to.as_slice()))
        .collect();

    let mut out = Vec::with_capacity(dep_info.len());
    for line in dep_info.split_inclusive(|&b| b == b'\n') {
        let (body, ending) = split_line_and_ending(line);
        if body.starts_with(b"#") {
            let rewritten =
                rewrite_prefixes_with_win_sep(body, rules, WinSepTailMode::CommentLine);
            out.extend_from_slice(&rewritten);
            out.extend_from_slice(ending);
        } else {
            let rewritten = rewrite_prefixes_with_win_sep(
                body,
                &escaped_rules,
                WinSepTailMode::MakefileEscaped,
            );
            out.extend_from_slice(&rewritten);
            out.extend_from_slice(ending);
        }
    }
    out
}

fn escape_makefile_spaces(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    for &b in bytes {
        if b == b' ' {
            out.extend_from_slice(b"\\ ");
        } else {
            out.push(b);
        }
    }
    out
}

fn unescape_env_dep_strict(raw: &str) -> anyhow::Result<String> {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some(other) => {
                    anyhow::bail!("unknown escape sequence \\{other} in # env-dep: value")
                }
                None => anyhow::bail!("trailing bare backslash in # env-dep: value"),
            }
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

/// Parses a single `.d` `# env-dep:` line body (without trailing `\r`/`\n`):
/// - Returns `None` iff `body` does NOT start with `b"# env-dep:"`.
/// - Returns `Some(Ok((key, Some(unescaped_val))))` for `# env-dep:K=V`,
///   `Some(Ok((key, None)))` for `# env-dep:K` (unset `option_env!()`),
/// - Valid escapes in `V` are strictly `\\` -> `\`, `\n` -> `\n`, and `\r` -> `\r`
///   (matching `rustc`'s `escape_dep_env` / `rewrite.rs:460-462`).
/// - Returns `Some(Err(...))` on any malformed `# env-dep:` line (non-UTF-8,
///   empty key, NUL byte, trailing bare `\`, or any unknown `\x` escape) so callers
///   NEVER silently skip a malformed `# env-dep:` line!
pub fn parse_env_dep_line(body: &[u8]) -> Option<anyhow::Result<(String, Option<String>)>> {
    let rest = body.strip_prefix(b"# env-dep:")?;
    let rest_str = match std::str::from_utf8(rest) {
        Ok(s) => s,
        Err(err) => return Some(Err(anyhow::anyhow!("non-UTF-8 # env-dep: line: {err}"))),
    };
    if rest_str.contains('\0') {
        return Some(Err(anyhow::anyhow!("NUL byte in # env-dep: line")));
    }
    match rest_str.split_once('=') {
        Some((key, raw_val)) => {
            if key.is_empty() {
                return Some(Err(anyhow::anyhow!("empty key in # env-dep: line")));
            }
            Some(unescape_env_dep_strict(raw_val).map(|v| (key.to_string(), Some(v))))
        }
        None => {
            if rest_str.is_empty() {
                return Some(Err(anyhow::anyhow!("empty key in # env-dep: line")));
            }
            Some(Ok((rest_str.to_string(), None)))
        }
    }
}

fn unescape_env_dep(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn escape_env_dep(val: &str) -> String {
    let mut out = String::with_capacity(val.len());
    for c in val.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(c),
        }
    }
    out
}

fn verify_and_rewrite_env_dep_rest(
    rest: &[u8],
    unescaped_rules: &[(&[u8], &[u8])],
    client_env: &HashMap<String, String>,
    synthetic_clippy_conf_dir: Option<&str>,
) -> Result<(String, Option<String>), EnvDepMismatch> {
    let rest_str = String::from_utf8_lossy(rest);
    let (key, remote_val) = match rest_str.split_once('=') {
        Some((k, raw_val)) => (k, Some(unescape_env_dep(raw_val))),
        None => (rest_str.as_ref(), None),
    };
    if key == "CLIPPY_CONF_DIR"
        && let Some(expected_synthetic) = synthetic_clippy_conf_dir
    {
        if remote_val.as_deref() == Some(expected_synthetic) {
            return Ok((
                key.to_string(),
                crate::client::env::get_env_case_insensitive(client_env, "CLIPPY_CONF_DIR")
                    .cloned(),
            ));
        }
        return Err(EnvDepMismatch {
            key: key.to_string(),
            expected_local: Some(expected_synthetic.to_string()),
            observed_remote: remote_val,
        });
    }
    let (rewritten_remote_val, rewrote_win_path) = match remote_val {
        Some(v) => {
            let (rewritten, matched_win) = rewrite_prefixes_with_win_sep_tracked(
                v.as_bytes(),
                unescaped_rules,
                WinSepTailMode::EnvValue,
            );
            (Some(String::from_utf8_lossy(&rewritten).into_owned()), matched_win)
        }
        None => (None, false),
    };

    let expected_local = crate::client::env::get_env_for_platform(client_env, key);
    let matched_val = match (
        expected_local.map(String::as_str),
        rewritten_remote_val.as_deref(),
    ) {
        (Some(exp), Some(rew)) if exp == rew => Some(rew.to_string()),
        (Some(exp), Some(rew)) if rewrote_win_path => {
            // Cargo 1.100+ on Windows emits mixed `/` and `\` in `OUT_DIR` (e.g.
            // `target\shardc\debug\build\pkg/hash\out`), and build scripts often
            // format `format!("{OUT_DIR}/gen.rs")`. Compare separator-normalized
            // values (mirroring `env::strip_root_to_unix_rel`, which trims trailing
            // separators only when matching root dirs) and preserve the exact
            // `client_env` spelling in the rewritten `.d` file so Cargo's own
            // `# env-dep:` fingerprint matches byte-for-byte.
            let exp_norm = exp.replace('\\', "/");
            let rew_norm = rew.replace('\\', "/");
            let same = if exp_norm == rew_norm {
                true
            } else if key.eq_ignore_ascii_case("OUT_DIR")
                || key.eq_ignore_ascii_case("CARGO_MANIFEST_DIR")
            {
                exp_norm.trim_end_matches('/') == rew_norm.trim_end_matches('/')
            } else {
                false
            };
            if same {
                Some(exp.to_string())
            } else {
                return Err(EnvDepMismatch {
                    key: key.to_string(),
                    expected_local: expected_local.cloned(),
                    observed_remote: rewritten_remote_val,
                });
            }
        }
        (None, None) => None,
        _ => {
            return Err(EnvDepMismatch {
                key: key.to_string(),
                expected_local: expected_local.cloned(),
                observed_remote: rewritten_remote_val,
            });
        }
    };

    Ok((key.to_string(), matched_val))
}

/// Verifies normalized `# env-dep:...` lines (already stripped of trailing `\r`/`\n`)
/// returned by a remote shard against `client_env`, rewriting canonical path
/// prefixes via `mapping`.
pub fn verify_env_dep_lines(
    lines: &[String],
    mapping: &PathMapping,
    client_env: &HashMap<String, String>,
) -> Result<(), EnvDepMismatch> {
    let unescaped_pairs = mapping.replacement_pairs();
    let unescaped_rules: Vec<(&[u8], &[u8])> = unescaped_pairs
        .iter()
        .map(|(k, v)| (k.as_slice(), v.as_slice()))
        .collect();

    for line in lines {
        let Some(rest) = line.as_bytes().strip_prefix(b"# env-dep:") else {
            return Err(EnvDepMismatch {
                key: "<malformed>".into(),
                expected_local: None,
                observed_remote: Some(line.clone()),
            });
        };
        verify_and_rewrite_env_dep_rest(
            rest,
            &unescaped_rules,
            client_env,
            mapping.synthetic_clippy_conf_dir.as_deref(),
        )?;
    }

    Ok(())
}

fn match_manifest_path_env_dep_body(body: &[u8]) -> Option<&'static str> {
    let rest = body.strip_prefix(b"# env-dep:")?;
    let key = match rest.iter().position(|&b| b == b'=') {
        Some(idx) => &rest[..idx],
        None => rest,
    };
    if key == b"CARGO_MANIFEST_DIR" {
        Some("CARGO_MANIFEST_DIR")
    } else if key == b"CARGO_MANIFEST_PATH" {
        Some("CARGO_MANIFEST_PATH")
    } else {
        None
    }
}

/// Checks whether a `.d` dep-info payload contains a `# env-dep:` line for
/// `CARGO_MANIFEST_DIR` or `CARGO_MANIFEST_PATH` (including macro-expanded occurrences
/// such as `insta`). Returns `"CARGO_MANIFEST_DIR"` or `"CARGO_MANIFEST_PATH"`, or `None`.
pub fn find_manifest_path_env_dep(dep_info: &[u8]) -> Option<&'static str> {
    for line in dep_info.split_inclusive(|&b| b == b'\n') {
        let (body, _) = split_line_and_ending(line);
        if let Some(key) = match_manifest_path_env_dep_body(body) {
            return Some(key);
        }
    }
    None
}

/// Same check over already-parsed `# env-dep:...` lines returned by CGU shard events
/// (`ClientShardsEvent::ShardObjects.event.env_dep_lines`).
pub fn find_manifest_path_env_dep_in_lines(lines: &[String]) -> Option<&'static str> {
    for line in lines {
        let (body, _) = split_line_and_ending(line.as_bytes());
        if let Some(key) = match_manifest_path_env_dep_body(body) {
            return Some(key);
        }
    }
    None
}

/// Rewrites `.d` dep-info files line-by-line (applying Makefile `\ ` escaping
/// on non-comment lines and unescaped replacements on `#` comments) and guards
/// against silent `option_env!` miscompiles by verifying every `# env-dep:` line
/// against `client_env`.
pub fn rewrite_dep_info_and_verify_env(
    dep_info: &[u8],
    mapping: &PathMapping,
    client_env: &HashMap<String, String>,
) -> Result<Vec<u8>, EnvDepMismatch> {
    rewrite_dep_info_and_verify_env_collecting_mismatches(dep_info, mapping, client_env, false)
        .map(|(out, _)| out)
}

/// Like `rewrite_dep_info_and_verify_env`, but when `allow_mismatch` is `true`
/// (used only when pipelined `.rmeta` was already emitted to Cargo and falling back
/// locally would corrupt the crate's SVH), records every `EnvDepMismatch` into the
/// returned `Vec<EnvDepMismatch>` while keeping the rewritten remote `# env-dep:`
/// value in the `.d` file so Cargo detects the mismatch and rebuilds cleanly next time.
pub fn rewrite_dep_info_and_verify_env_collecting_mismatches(
    dep_info: &[u8],
    mapping: &PathMapping,
    client_env: &HashMap<String, String>,
    allow_mismatch: bool,
) -> Result<(Vec<u8>, Vec<EnvDepMismatch>), EnvDepMismatch> {
    let unescaped_pairs = mapping.replacement_pairs();
    let escaped_pairs: Vec<(Vec<u8>, Vec<u8>)> = unescaped_pairs
        .iter()
        .map(|(k, v)| (escape_makefile_spaces(k), escape_makefile_spaces(v)))
        .collect();

    let unescaped_rules: Vec<(&[u8], &[u8])> = unescaped_pairs
        .iter()
        .map(|(k, v)| (k.as_slice(), v.as_slice()))
        .collect();
    let escaped_rules: Vec<(&[u8], &[u8])> = escaped_pairs
        .iter()
        .map(|(k, v)| (k.as_slice(), v.as_slice()))
        .collect();

    let mut out = Vec::with_capacity(dep_info.len());
    let mut mismatches = Vec::new();
    for line in dep_info.split_inclusive(|&b| b == b'\n') {
        let (body, ending) = split_line_and_ending(line);

        if let Some(rest) = body.strip_prefix(b"# env-dep:") {
            match verify_and_rewrite_env_dep_rest(
                rest,
                &unescaped_rules,
                client_env,
                mapping.synthetic_clippy_conf_dir.as_deref(),
            ) {
                Ok((key, rewritten_remote_val)) => {
                    out.extend_from_slice(b"# env-dep:");
                    out.extend_from_slice(key.as_bytes());
                    if let Some(val) = rewritten_remote_val {
                        out.push(b'=');
                        out.extend_from_slice(escape_env_dep(&val).as_bytes());
                    }
                    out.extend_from_slice(ending);
                }
                Err(mismatch) => {
                    if !allow_mismatch {
                        return Err(mismatch);
                    }
                    out.extend_from_slice(b"# env-dep:");
                    out.extend_from_slice(mismatch.key.as_bytes());
                    if let Some(val) = &mismatch.observed_remote {
                        out.push(b'=');
                        out.extend_from_slice(escape_env_dep(val).as_bytes());
                    }
                    out.extend_from_slice(ending);
                    mismatches.push(mismatch);
                }
            }
        } else if body.starts_with(b"#") {
            let rewritten =
                rewrite_prefixes_with_win_sep(body, &unescaped_rules, WinSepTailMode::CommentLine);
            out.extend_from_slice(&rewritten);
            out.extend_from_slice(ending);
        } else {
            let rewritten = rewrite_prefixes_with_win_sep(
                body,
                &escaped_rules,
                WinSepTailMode::MakefileEscaped,
            );
            out.extend_from_slice(&rewritten);
            out.extend_from_slice(ending);
        }
    }

    Ok((out, mismatches))
}

fn strip_ansi_csi(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b && bytes.get(i + 1) == Some(&b'[') {
            let mut j = i + 2;
            while j < bytes.len() && (0x30..=0x3f).contains(&bytes[j]) {
                j += 1;
            }
            while j < bytes.len() && (0x20..=0x2f).contains(&bytes[j]) {
                j += 1;
            }
            if j < bytes.len() && (0x40..=0x7e).contains(&bytes[j]) {
                i = j + 1;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn collect_diagnostic_texts_from_json(val: &serde_json::Value, out: &mut Vec<String>) {
    let Some(obj) = val.as_object() else {
        return;
    };
    if let Some(serde_json::Value::String(msg)) = obj.get("message") {
        out.push(strip_ansi_csi(msg));
    }
    if let Some(serde_json::Value::String(rendered)) = obj.get("rendered") {
        out.push(strip_ansi_csi(rendered));
    }
    if let Some(serde_json::Value::Array(children)) = obj.get("children") {
        for child in children {
            collect_diagnostic_texts_from_json(child, out);
        }
    }
}

fn extract_diagnostic_texts(rewritten_stderr: &[u8]) -> Vec<String> {
    let mut texts = Vec::new();
    for line in rewritten_stderr.split_inclusive(|&b| b == b'\n') {
        let (body, _) = split_line_and_ending(line);
        let trimmed = body.trim_ascii();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with(b"{")
            && let Ok(val) = serde_json::from_slice::<serde_json::Value>(trimmed)
        {
            collect_diagnostic_texts_from_json(&val, &mut texts);
            continue;
        }
        texts.push(strip_ansi_csi(&String::from_utf8_lossy(body)));
    }
    texts
}

fn clean_extracted_path(s: &str) -> &str {
    let mut s = s.trim();
    s = s.trim_end_matches(':');
    if (s.starts_with('`') && s.ends_with('`') && s.len() >= 2)
        || (s.starts_with('"') && s.ends_with('"') && s.len() >= 2)
        || (s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2)
    {
        s = &s[1..s.len() - 1];
    }
    s.trim_end_matches(':')
}

fn extract_one_path_token(s: &str) -> Option<(&str, &str)> {
    let trimmed = s.trim_start();
    let first = trimmed.chars().next()?;
    if matches!(first, '`' | '"' | '\'') {
        let rest = &trimmed[first.len_utf8()..];
        let close = rest.find(first)?;
        let path = &rest[..close];
        let after = &rest[close + first.len_utf8()..];
        Some((clean_extracted_path(path), after))
    } else {
        let end = trimmed
            .find(char::is_whitespace)
            .unwrap_or(trimmed.len());
        let token = &trimmed[..end];
        let after = &trimmed[end..];
        Some((clean_extracted_path(token), after))
    }
}

fn is_source_snippet_or_span_line(trimmed_line: &str) -> bool {
    if trimmed_line.starts_with("-->") || trimmed_line.starts_with('|') {
        return true;
    }
    if let Some((num_part, _)) = trimmed_line.split_once(" | ") {
        return !num_part.is_empty() && num_part.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

fn extract_missing_file_candidates(text: &str) -> Vec<String> {
    let mut candidates = Vec::new();

    // 1. `couldn't read <path>` and `couldn't find file <path>` (e.g. `#[path = "..."] mod ...;`)
    for needle in ["couldn't read ", "couldn't find file "] {
        let mut offset = 0;
        while let Some(pos) = text[offset..].find(needle) {
            let start = offset + pos + needle.len();
            if let Some((path, _)) = extract_one_path_token(&text[start..])
                && !path.is_empty()
            {
                candidates.push(path.to_string());
            }
            offset = start;
        }
    }

    // 2. `create file "<path>"` (optionally `or "<path2>"`)
    let mut offset = 0;
    let create_needle = "create file ";
    while let Some(pos) = text[offset..].find(create_needle) {
        let start = offset + pos + create_needle.len();
        if let Some((path1, after1)) = extract_one_path_token(&text[start..]) {
            if !path1.is_empty() {
                candidates.push(path1.to_string());
            }
            if let Some(after_or) = after1.trim_start().strip_prefix("or ")
                && let Some((path2, _)) = extract_one_path_token(after_or)
                && !path2.is_empty()
            {
                candidates.push(path2.to_string());
            }
        }
        offset = start;
    }

    // 3. Generic lines containing `No such file or directory` or `does not exist`
    for line in text.lines() {
        let trimmed = line.trim_start();
        if is_source_snippet_or_span_line(trimmed) {
            continue;
        }
        let scan_slice = if line.contains("No such file or directory") {
            line
        } else if let Some((before, _)) = line.split_once("does not exist") {
            // Only scan the prefix before `does not exist` so trailing context
            // like `cwd: '<manifest_dir>'` (e.g. from `rust-embed`) cannot
            // falsely trigger fallback when the missing path itself is a typo.
            before
        } else {
            continue;
        };
        let mut offset = 0;
        while let Some(rel_idx) = scan_slice[offset..].find(['`', '"', '\'']) {
            let q_idx = offset + rel_idx;
            let q = scan_slice[q_idx..].chars().next().unwrap();
            let after_q = q_idx + q.len_utf8();
            if q == '\''
                && q_idx > 0
                && scan_slice.as_bytes()[q_idx - 1].is_ascii_alphanumeric()
            {
                offset = after_q;
                continue;
            }
            if let Some(close) = scan_slice[after_q..].find(q) {
                let inner = clean_extracted_path(&scan_slice[after_q..after_q + close]);
                if !inner.is_empty()
                    && (inner.contains('/') || inner.contains('\\') || inner.contains('.'))
                {
                    candidates.push(inner.to_string());
                }
                offset = after_q + close + q.len_utf8();
            } else {
                offset = after_q;
            }
        }
        for tok in scan_slice.split_whitespace() {
            let cleaned = clean_extracted_path(tok);
            if cleaned.contains('/') || cleaned.contains('\\') {
                candidates.push(cleaned.to_string());
            }
        }
    }

    candidates
}

fn path_triggers_fallback(
    raw_path: &str,
    manifest_dir_norm: Option<&Path>,
    client_cwd_norm: &Path,
) -> bool {
    let cleaned = clean_extracted_path(raw_path);
    if cleaned.is_empty() {
        return false;
    }
    let p = Path::new(cleaned);
    if p.is_absolute() {
        let resolved = lexical_normalize(p);
        if resolved.exists() {
            return true;
        }
        if let Some(mdir) = manifest_dir_norm
            && !resolved.starts_with(mdir)
        {
            return true;
        }
        false
    } else if let Some(mdir) = manifest_dir_norm {
        let resolved_mdir = lexical_normalize(&mdir.join(p));
        if resolved_mdir.exists() {
            return true;
        }
        let resolved_cwd = lexical_normalize(&client_cwd_norm.join(p));
        if resolved_cwd.exists() {
            return true;
        }
        !resolved_mdir.starts_with(mdir)
    } else {
        let resolved_cwd = lexical_normalize(&client_cwd_norm.join(p));
        resolved_cwd.exists()
    }
}

/// Proc macros that read files above the crate (`wasmtime::component::bindgen!`,
/// locale loaders) fail remotely in their own words, because the worker only has
/// the crate under `/__shardc__/src`. Treat a macro error as one of those when it
/// names an absolute path and none of the paths it names is missing from inside
/// the crate, since that would be a real error the worker saw correctly.
fn macro_error_names_outside_path(texts: &[String], manifest_dir_norm: Option<&Path>) -> bool {
    let Some(mdir) = manifest_dir_norm else {
        return false;
    };
    let mut names_path = false;
    for line in texts.iter().flat_map(|t| t.lines()) {
        if is_source_snippet_or_span_line(line.trim_start()) {
            continue;
        }
        for tok in line.split(|c: char| c.is_whitespace() || "[]()`'\",;".contains(c)) {
            let p = Path::new(clean_extracted_path(tok));
            if !p.is_absolute() {
                continue;
            }
            let resolved = lexical_normalize(p);
            if resolved.starts_with(mdir) && !resolved.exists() {
                return false;
            }
            names_path = true;
        }
    }
    names_path
}

fn extract_missing_compile_env_keys_from_texts(
    texts: &[String],
    client_env: &HashMap<String, String>,
) -> Vec<String> {
    let mut keys = Vec::new();
    let mut seen = HashSet::new();
    const NEEDLES: &[&str] = &[
        " not defined",
        " env variable not set",
        " environment variable not set",
        " env var not set",
        " is not set",
    ];

    for text in texts {
        for needle in NEEDLES {
            let mut search_from = 0;
            while let Some(rel_pos) = text[search_from..].find(needle) {
                let nd_idx = search_from + rel_pos;
                if let Some(without_close) = text[..nd_idx].strip_suffix('`')
                    && let Some(open_idx) = without_close.rfind('`')
                {
                    let key = &without_close[open_idx + 1..];
                    if !key.is_empty()
                        && !key.contains(char::is_whitespace)
                        && crate::client::env::get_env_for_platform(client_env, key).is_some()
                        && seen.insert(key.to_string())
                    {
                        keys.push(key.to_string());
                    }
                }
                search_from = nd_idx + needle.len();
            }
        }
    }

    keys
}

/// Extracts environment variable names reported as `` `<KEY>` not defined `` in
/// rewritten `rustc` stderr diagnostics that are present in `client_env`.
pub fn extract_missing_compile_env_keys(
    rewritten_stderr: &[u8],
    client_env: &HashMap<String, String>,
) -> Vec<String> {
    let texts = extract_diagnostic_texts(rewritten_stderr);
    extract_missing_compile_env_keys_from_texts(&texts, client_env)
}

/// Extracts environment variable names reported as missing across both
/// rewritten `stdout` and `stderr` diagnostics that are present in `client_env`.
pub fn extract_missing_compile_env_keys_streams(
    rewritten_stdout: &[u8],
    rewritten_stderr: &[u8],
    client_env: &HashMap<String, String>,
) -> Vec<String> {
    let mut texts = extract_diagnostic_texts(rewritten_stdout);
    texts.extend(extract_diagnostic_texts(rewritten_stderr));
    extract_missing_compile_env_keys_from_texts(&texts, client_env)
}

fn should_fallback_on_diagnostic_texts(
    texts: &[String],
    manifest_dir: Option<&Path>,
    client_cwd: &Path,
    client_env: &HashMap<String, String>,
) -> bool {
    let client_cwd_norm = lexical_normalize(client_cwd);
    let manifest_dir_norm = manifest_dir.map(|m| lexical_normalize(&client_cwd_norm.join(m)));

    if !extract_missing_compile_env_keys_from_texts(texts, client_env).is_empty() {
        return true;
    }

    let mut has_missing_file_indicator = false;

    for text in texts {
        // 1. Loader / ABI / linker errors
        if text.contains("dlopen")
            || text.contains("GLIBC_")
            || text.contains("GLIBCXX_")
            || text.contains("cannot open shared object file")
            || text
                .lines()
                .any(|line| line.contains("version ") && line.contains(" not found"))
            || text
                .lines()
                .any(|line| line.contains("linking with ") && line.contains("failed"))
        {
            return true;
        }

        // 2. Missing static library
        if text.contains("could not find native static library") {
            return true;
        }

        if text.contains("couldn't read ")
            || text.contains("couldn't find file ")
            || text.contains("file not found for module")
            || text.contains("E0583")
            || text.contains("No such file or directory")
            || text.contains("does not exist")
        {
            has_missing_file_indicator = true;
        }
    }

    // 3. A macro error that names client paths outside the crate
    if texts
        .iter()
        .any(|t| t.contains("this error originates in the "))
        && macro_error_names_outside_path(texts, manifest_dir_norm.as_deref())
    {
        return true;
    }

    // 4. Missing out-of-tree or locally-existing file
    if has_missing_file_indicator {
        for text in texts {
            for candidate in extract_missing_file_candidates(text) {
                if path_triggers_fallback(
                    &candidate,
                    manifest_dir_norm.as_deref(),
                    &client_cwd_norm,
                ) {
                    return true;
                }
            }
        }
    }

    false
}

/// Inspects rewritten `stderr` diagnostics to decide whether a non-zero remote
/// compilation failure warrants transparent local `rustc` fallback.
pub fn should_fallback_on_compile_error(
    rewritten_stderr: &[u8],
    manifest_dir: Option<&Path>,
    client_cwd: &Path,
    client_env: &HashMap<String, String>,
) -> bool {
    let texts = extract_diagnostic_texts(rewritten_stderr);
    should_fallback_on_diagnostic_texts(&texts, manifest_dir, client_cwd, client_env)
}

/// Inspects both rewritten `stdout` and `stderr` diagnostics to decide whether a
/// non-zero remote compilation failure warrants transparent local fallback.
pub fn should_fallback_on_compile_error_streams(
    rewritten_stdout: &[u8],
    rewritten_stderr: &[u8],
    manifest_dir: Option<&Path>,
    client_cwd: &Path,
    client_env: &HashMap<String, String>,
) -> bool {
    let mut texts = extract_diagnostic_texts(rewritten_stdout);
    texts.extend(extract_diagnostic_texts(rewritten_stderr));
    should_fallback_on_diagnostic_texts(&texts, manifest_dir, client_cwd, client_env)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_mapping() -> PathMapping {
        PathMapping {
            src_root: PathBuf::from("/client/my proj"),
            out_dir_root: Some(PathBuf::from("/client/my proj/target/debug/build/foo-1/out")),
            emit_root: PathBuf::from("/client/my proj/target/debug/deps"),
            dep_dirs: vec![
                (1, PathBuf::from("/client/deps/one")),
                (10, PathBuf::from("/client/deps/ten")),
            ],
            native_dirs: vec![(0, PathBuf::from("/client/native/zero"))],
            canonical_manifest_dir: None,
            canonical_ws_root: None,
            ws_manifest_host_path: None,
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
            emit_renames: Vec::new(),
        }
    }

    #[test]
    fn rewrite_stderr_recursive_json_and_ansi_plain_text() {
        let mapping = sample_mapping();

        let json_line = serde_json::json!({
            "$message_type": "diagnostic",
            "message": "mismatched types in /__shardc__/src/src/lib.rs",
            "artifact": "/__shardc__/emit/libfoo.rlib",
            "spans": [
                {"file_name": "/__shardc__/src/src/lib.rs", "line_start": 4}
            ],
            "expansion": {
                "span": {"file_name": "/__shardc__/out/generated.rs"}
            },
            "children": [
                {
                    "message": "check /__shardc__/deps/10/libbar.rlib and /__shardc__/deps/1/libbaz.rlib",
                    "spans": [
                        {"file_name": "/__shardc__/deps/10/libbar.rlib"}
                    ]
                }
            ],
            "rendered": "error: /__shardc__/src/src/lib.rs:4\n  note: /__shardc__/deps/10/libbar.rlib /__shardc__/deps/1/libbaz.rlib /__shardc__/src2/keep.rs\n"
        });
        let json_bytes = serde_json::to_vec(&json_line).unwrap();

        let mut stderr_in = Vec::new();
        stderr_in.extend_from_slice(&json_bytes);
        stderr_in.extend_from_slice(b"\r\n");
        stderr_in.extend_from_slice(
            b"\x1b[0m/__shardc__/deps/10/liba.rlib and \x1b[31m/__shardc__/deps/1/libb.rlib\n",
        );
        stderr_in.extend_from_slice(b"tail /__shardc__/native/0/libn.a");

        let out = rewrite_stderr(&stderr_in, &mapping);
        let out_str = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = out_str.split_inclusive('\n').collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].ends_with("\r\n"), "must preserve CRLF");
        assert!(lines[1].ends_with('\n') && !lines[1].ends_with("\r\n"));
        assert!(!lines[2].ends_with('\n'), "must preserve missing trailing LF");

        let parsed: serde_json::Value = serde_json::from_str(lines[0].trim_end()).unwrap();
        assert_eq!(
            parsed["spans"][0]["file_name"].as_str(),
            Some("/client/my proj/src/lib.rs")
        );
        assert_eq!(
            parsed["artifact"].as_str(),
            Some("/client/my proj/target/debug/deps/libfoo.rlib")
        );
        assert_eq!(
            parsed["expansion"]["span"]["file_name"].as_str(),
            Some("/client/my proj/target/debug/build/foo-1/out/generated.rs")
        );
        assert_eq!(
            parsed["children"][0]["spans"][0]["file_name"].as_str(),
            Some("/client/deps/ten/libbar.rlib")
        );
        let rendered = parsed["rendered"].as_str().unwrap();
        assert!(rendered.contains("/client/my proj/src/lib.rs:4"));
        assert!(rendered.contains("/client/deps/ten/libbar.rlib"));
        assert!(rendered.contains("/client/deps/one/libbaz.rlib"));
        assert!(rendered.contains("/__shardc__/src2/keep.rs"));

        assert_eq!(
            lines[1],
            "\x1b[0m/client/deps/ten/liba.rlib and \x1b[31m/client/deps/one/libb.rlib\n"
        );
        assert_eq!(lines[2], "tail /client/native/zero/libn.a");
    }

    #[test]
    fn rewrite_dep_info_verifies_env_dep_and_detects_option_env_mismatch() {
        let mapping = sample_mapping();
        let mut env = HashMap::new();
        env.insert(
            "CARGO_MANIFEST_DIR".to_string(),
            "/client/my proj".to_string(),
        );
        env.insert(
            "OUT_DIR".to_string(),
            "/client/my proj/target/debug/build/foo-1/out".to_string(),
        );
        // Literal `\n` in value (two chars: `\` + `n`) plus an actual newline and CR.
        env.insert(
            "COMPLEX_VAR".to_string(),
            "a\\nb\nc\rd".to_string(),
        );

        let dep_ok = b"/__shardc__/emit/libfoo.rlib: /__shardc__/src/src/lib.rs /__shardc__/out/gen.rs\r\n# comment /__shardc__/src/src/lib.rs\n# env-dep:CARGO_MANIFEST_DIR=/__shardc__/src\n# env-dep:OUT_DIR=/__shardc__/out\r\n# env-dep:COMPLEX_VAR=a\\\\nb\\nc\\rd\n# env-dep:UNSET_VAR\n";
        let rewritten = rewrite_dep_info_and_verify_env(dep_ok, &mapping, &env)
            .expect("matching env-deps must pass");
        let rewritten_str = String::from_utf8(rewritten).unwrap();

        assert!(rewritten_str.contains(
            "/client/my\\ proj/target/debug/deps/libfoo.rlib: /client/my\\ proj/src/lib.rs /client/my\\ proj/target/debug/build/foo-1/out/gen.rs\r\n"
        ));
        assert!(rewritten_str.contains("# comment /client/my proj/src/lib.rs\n"));
        assert!(rewritten_str.contains("# env-dep:CARGO_MANIFEST_DIR=/client/my proj\n"));
        assert!(
            rewritten_str
                .contains("# env-dep:OUT_DIR=/client/my proj/target/debug/build/foo-1/out\r\n")
        );
        assert!(rewritten_str.contains("# env-dep:COMPLEX_VAR=a\\\\nb\\nc\\rd\n"));
        assert!(rewritten_str.contains("# env-dep:UNSET_VAR\n"));

        // Mismatch when remote saw `# env-dep:MY_FLAG` (unset) while client_env has MY_FLAG=1
        env.insert("MY_FLAG".to_string(), "1".to_string());
        let dep_mismatch = b"/__shardc__/emit/libfoo.rlib: /__shardc__/src/lib.rs\n# env-dep:MY_FLAG\n";
        let err = rewrite_dep_info_and_verify_env(dep_mismatch, &mapping, &env)
            .expect_err("unset remote env-dep with local MY_FLAG=1 must fail");
        assert_eq!(
            err,
            EnvDepMismatch {
                key: "MY_FLAG".to_string(),
                expected_local: Some("1".to_string()),
                observed_remote: None,
            }
        );

        // Ensure `\\n` does NOT falsely match an actual newline in client_env
        let mut env_nl = HashMap::new();
        env_nl.insert("K".to_string(), "a\nb".to_string());
        let dep_escaped_bs = b"# env-dep:K=a\\\\nb\n";
        assert!(rewrite_dep_info_and_verify_env(dep_escaped_bs, &mapping, &env_nl).is_err());
    }

    #[test]
    fn rewrite_verify_env_dep_lines_matches_and_detects_mismatch_and_canonical_paths() {
        let mapping = sample_mapping();
        let mut env = HashMap::new();
        env.insert(
            "OUT_DIR".to_string(),
            "/client/my proj/target/debug/build/foo-1/out".to_string(),
        );
        env.insert(
            "GENERATED_ASSET".to_string(),
            "/client/my proj/target/debug/build/foo-1/out/assets/table.bin".to_string(),
        );
        env.insert("COMPLEX".to_string(), "a\\nb\nc\rd".to_string());

        let ok_lines = vec![
            "# env-dep:OUT_DIR=/__shardc__/out".to_string(),
            "# env-dep:GENERATED_ASSET=/__shardc__/out/assets/table.bin".to_string(),
            "# env-dep:COMPLEX=a\\\\nb\\nc\\rd".to_string(),
            "# env-dep:ABSENT_VAR".to_string(),
        ];
        verify_env_dep_lines(&ok_lines, &mapping, &env)
            .expect("matching present/absent env-deps and canonical /__shardc__/out paths must pass");

        // Mismatch: present locally, absent remotely.
        env.insert("LOCAL_ONLY".to_string(), "yes".to_string());
        let err_local_only = verify_env_dep_lines(
            &["# env-dep:LOCAL_ONLY".to_string()],
            &mapping,
            &env,
        )
        .expect_err("unset remote env-dep when set locally must fail");
        assert_eq!(
            err_local_only,
            EnvDepMismatch {
                key: "LOCAL_ONLY".to_string(),
                expected_local: Some("yes".to_string()),
                observed_remote: None,
            }
        );

        // Mismatch: absent locally, present remotely.
        let err_remote_only = verify_env_dep_lines(
            &["# env-dep:REMOTE_ONLY=1".to_string()],
            &mapping,
            &env,
        )
        .expect_err("set remote env-dep when unset locally must fail");
        assert_eq!(
            err_remote_only,
            EnvDepMismatch {
                key: "REMOTE_ONLY".to_string(),
                expected_local: None,
                observed_remote: Some("1".to_string()),
            }
        );

        // Malformed non-`# env-dep:` line rejected.
        let err_malformed = verify_env_dep_lines(
            &["# not-an-env-dep:FOO=1".to_string()],
            &mapping,
            &env,
        )
        .expect_err("malformed line must be rejected");
        assert_eq!(
            err_malformed,
            EnvDepMismatch {
                key: "<malformed>".to_string(),
                expected_local: None,
                observed_remote: Some("# not-an-env-dep:FOO=1".to_string()),
            }
        );
    }

    #[test]
    fn fallback_error_detection_triggers_on_env_loader_and_out_of_tree_only() {
        let tmp = tempfile::TempDir::new().unwrap();
        let workspace_dir = tmp.path();
        let readme = workspace_dir.join("README.md");
        std::fs::write(&readme, "hello\n").unwrap();

        let crate_dir = workspace_dir.join("crates/sub");
        let src_dir = crate_dir.join("src");
        std::fs::create_dir_all(&src_dir).unwrap();
        let lib_rs = src_dir.join("lib.rs");
        std::fs::write(&lib_rs, "// existing source file\n").unwrap();

        let mut env = HashMap::new();
        env.insert("FOO".to_string(), "bar".to_string());

        // 1. Loader / ABI error
        assert!(should_fallback_on_compile_error(
            b"error: /lib/x86_64-linux-gnu/libc.so.6: version `GLIBC_2.38' not found",
            Some(&crate_dir),
            workspace_dir,
            &env,
        ));
        assert!(should_fallback_on_compile_error(
            b"error: cannot open shared object file: No such file or directory",
            Some(&crate_dir),
            workspace_dir,
            &env,
        ));

        // 2. Missing static library
        assert!(should_fallback_on_compile_error(
            b"error: could not find native static library `foo`, perhaps an -L flag is missing?",
            Some(&crate_dir),
            workspace_dir,
            &env,
        ));

        // 3. Missing compile-time env var set locally vs unset locally
        assert!(should_fallback_on_compile_error(
            b"error: environment variable `FOO` not defined at compile time",
            Some(&crate_dir),
            workspace_dir,
            &env,
        ));
        assert!(!should_fallback_on_compile_error(
            b"error: environment variable `MISSING_EVERYWHERE` not defined at compile time",
            Some(&crate_dir),
            workspace_dir,
            &env,
        ));

        // 4. Out-of-tree existing file (`include_str!("../../README.md")`) -> true
        let out_of_tree_json = serde_json::json!({
            "message": format!("couldn't read `{}/src/../../README.md`: No such file or directory (os error 2)", crate_dir.display()),
            "rendered": format!(
                "error: couldn't read `{}/src/../../README.md`: No such file or directory (os error 2)\n --> {}:1:1\n",
                crate_dir.display(),
                lib_rs.display()
            )
        });
        assert!(should_fallback_on_compile_error(
            &serde_json::to_vec(&out_of_tree_json).unwrap(),
            Some(&crate_dir),
            workspace_dir,
            &env,
        ));

        // 5. Genuine typo inside manifest_dir (`include_str!("src/nope.rs")`) -> false
        //    (even though `rendered` mentions existing `src/lib.rs` in the ` --> ` span!)
        let typo_json = serde_json::json!({
            "message": format!("couldn't read `{}/src/nope.rs`: No such file or directory (os error 2)", crate_dir.display()),
            "rendered": format!(
                "error: couldn't read `{}/src/nope.rs`: No such file or directory (os error 2)\n --> {}:1:20\n  |\n1 | const S: &str = include_str!(\"nope.rs\");\n  |                 ^^^^^^^^^^^^^^^^^^^^^^^\n",
                crate_dir.display(),
                lib_rs.display()
            )
        });
        assert!(!should_fallback_on_compile_error(
            &serde_json::to_vec(&typo_json).unwrap(),
            Some(&crate_dir),
            workspace_dir,
            &env,
        ));

        // 6. E0583 (`file not found for module` + `create file`)
        let e0583_typo = serde_json::json!({
            "message": "file not found for module `missing_mod`",
            "children": [{
                "message": format!(
                    "to create the module `missing_mod`, create file \"{}/src/missing_mod.rs\" or \"{}/src/missing_mod/mod.rs\"",
                    crate_dir.display(),
                    crate_dir.display()
                )
            }]
        });
        assert!(!should_fallback_on_compile_error(
            &serde_json::to_vec(&e0583_typo).unwrap(),
            Some(&crate_dir),
            workspace_dir,
            &env,
        ));
        let e0583_outside = serde_json::json!({
            "message": "file not found for module `readme`",
            "children": [{
                "message": format!("create file \"{}/README.md\"", workspace_dir.display())
            }]
        });
        assert!(should_fallback_on_compile_error(
            &serde_json::to_vec(&e0583_outside).unwrap(),
            Some(&crate_dir),
            workspace_dir,
            &env,
        ));

        // 7. `manifest_dir == None` (standalone): triggers only when file exists locally
        assert!(should_fallback_on_compile_error(
            format!("error: couldn't read `{}`: No such file or directory", readme.display()).as_bytes(),
            None,
            workspace_dir,
            &env,
        ));
        assert!(!should_fallback_on_compile_error(
            b"error: couldn't read `does_not_exist.txt`: No such file or directory",
            None,
            workspace_dir,
            &env,
        ));

        // 8. Genuine syntax / type error -> false
        let type_err_json = serde_json::json!({
            "message": "mismatched types",
            "rendered": format!("error[E0308]: mismatched types\n --> {}:1:1\n", lib_rs.display()),
            "children": [{"message": "expected `i32`, found `&str`"}]
        });
        assert!(!should_fallback_on_compile_error(
            &serde_json::to_vec(&type_err_json).unwrap(),
            Some(&crate_dir),
            workspace_dir,
            &env,
        ));

        // 9. Proc-macro message with contraction + quoted path, and stray backtick before `MY_ENV` not defined
        let data_txt = workspace_dir.join("data.txt");
        std::fs::write(&data_txt, "hello\n").unwrap();
        assert_eq!(
            extract_missing_file_candidates(
                r#"error: proc-macro panicked: can't open "data.txt": No such file or directory"#,
            ),
            vec!["data.txt".to_string()]
        );
        assert!(should_fallback_on_compile_error(
            br#"error: proc-macro panicked: can't open "data.txt": No such file or directory"#,
            Some(&crate_dir),
            workspace_dir,
            &env,
        ));
        assert!(should_fallback_on_compile_error(
            br#"error: proc-macro panicked: `unclosed; can't open "data.txt": No such file or directory"#,
            Some(&crate_dir),
            workspace_dir,
            &env,
        ));

        env.insert("MY_ENV".to_string(), "value".to_string());
        assert!(should_fallback_on_compile_error(
            b"note: stray ` backtick; error: environment variable `MY_ENV` not defined at compile time",
            Some(&crate_dir),
            workspace_dir,
            &env,
        ));
        assert!(!should_fallback_on_compile_error(
            b"note: stray ` backtick; error: environment variable `OTHER_UNSET` not defined at compile time",
            Some(&crate_dir),
            workspace_dir,
            &env,
        ));
    }

    #[test]
    fn compile_error_fallback_matches_linking_with_failed() {
        let dir = tempfile::tempdir().unwrap();
        let workspace_dir = dir.path();
        let env = HashMap::new();

        // Plain stderr linker failure
        assert!(should_fallback_on_compile_error(
            b"error: linking with `cc` failed: exit status: 1\n  |\n  = note: /usr/bin/ld: cannot find -lfoo\n",
            Some(workspace_dir),
            workspace_dir,
            &env,
        ));

        // JSON rendered stderr linker failure
        let linker_json = serde_json::json!({
            "$message_type": "diagnostic",
            "message": "linking with `cc` failed: exit status: 1",
            "rendered": "error: linking with `cc` failed: exit status: 1\n  |\n  = note: ld error\n",
        });
        assert!(should_fallback_on_compile_error(
            &serde_json::to_vec(&linker_json).unwrap(),
            Some(workspace_dir),
            workspace_dir,
            &env,
        ));

        // Cross-line unrelated text must NOT match
        assert!(!should_fallback_on_compile_error(
            b"note: linking with care\nerror: something else failed\n",
            Some(workspace_dir),
            workspace_dir,
            &env,
        ));

        // Normal Rust type error must NOT match
        let type_err_json = serde_json::json!({
            "$message_type": "diagnostic",
            "message": "mismatched types",
            "rendered": "error[E0308]: mismatched types\n --> src/lib.rs:1:1\n",
        });
        assert!(!should_fallback_on_compile_error(
            &serde_json::to_vec(&type_err_json).unwrap(),
            Some(workspace_dir),
            workspace_dir,
            &env,
        ));
    }

    #[test]
    fn rewrite_dep_info_paths_and_stderr_rules_handle_spaces_and_json() {
        let staging = "/client/my proj/target/debug/deps/.shardc-hedge-abc123";
        let emit_root = "/client/my proj/target/debug/deps";
        let rules = [(staging.as_bytes(), emit_root.as_bytes())];

        let dep_in = concat!(
            "/client/my\\ proj/target/debug/deps/.shardc-hedge-abc123/libfoo.rlib: ",
            "/client/my\\ proj/src/lib.rs ",
            "/client/my\\ proj/target/debug/deps/.shardc-hedge-abc1234/other.rlib\r\n",
            "# comment /client/my proj/target/debug/deps/.shardc-hedge-abc123/extra.rs\n",
            "# env-dep:OUT=/client/my proj/target/debug/deps/.shardc-hedge-abc123/sub",
        );
        let dep_out = rewrite_dep_info_paths(dep_in.as_bytes(), &rules);
        let dep_str = String::from_utf8(dep_out).unwrap();
        let dep_lines: Vec<&str> = dep_str.split_inclusive('\n').collect();
        assert_eq!(dep_lines.len(), 3);
        assert_eq!(
            dep_lines[0],
            "/client/my\\ proj/target/debug/deps/libfoo.rlib: /client/my\\ proj/src/lib.rs /client/my\\ proj/target/debug/deps/.shardc-hedge-abc1234/other.rlib\r\n"
        );
        assert_eq!(
            dep_lines[1],
            "# comment /client/my proj/target/debug/deps/extra.rs\n"
        );
        assert_eq!(
            dep_lines[2],
            "# env-dep:OUT=/client/my proj/target/debug/deps/sub"
        );

        let json_line = serde_json::json!({
            "$message_type": "artifact",
            "artifact": format!("{staging}/libfoo.rlib"),
            "children": [
                {"spans": [{"file_name": format!("{staging}/gen.rs")}]}
            ],
            "rendered": format!("note: {staging}/libfoo.rlib and {staging}9/keep.rlib")
        });
        let mut stderr_in = serde_json::to_vec(&json_line).unwrap();
        stderr_in.extend_from_slice(b"\n");
        stderr_in.extend_from_slice(
            format!("\x1b[0m{staging}/libfoo.rmeta\r\n").as_bytes(),
        );
        stderr_in.extend_from_slice(format!("tail {staging}/out.d").as_bytes());

        let stderr_out = rewrite_stderr_with_rules(&stderr_in, &rules);
        let stderr_str = String::from_utf8(stderr_out).unwrap();
        let err_lines: Vec<&str> = stderr_str.split_inclusive('\n').collect();
        assert_eq!(err_lines.len(), 3);
        let parsed: serde_json::Value = serde_json::from_str(err_lines[0].trim_end()).unwrap();
        assert_eq!(
            parsed["artifact"].as_str(),
            Some("/client/my proj/target/debug/deps/libfoo.rlib")
        );
        assert_eq!(
            parsed["children"][0]["spans"][0]["file_name"].as_str(),
            Some("/client/my proj/target/debug/deps/gen.rs")
        );
        let rendered = parsed["rendered"].as_str().unwrap();
        assert!(rendered.contains("/client/my proj/target/debug/deps/libfoo.rlib"));
        assert!(rendered.contains(&format!("{staging}9/keep.rlib")));
        assert_eq!(
            err_lines[1],
            "\x1b[0m/client/my proj/target/debug/deps/libfoo.rmeta\r\n"
        );
        assert_eq!(err_lines[2], "tail /client/my proj/target/debug/deps/out.d");
    }

    #[test]
    fn extract_missing_compile_env_keys_parses_plain_and_json_stderr() {
        let mut client_env = HashMap::new();
        client_env.insert("M8G_FIRST".to_string(), "1".to_string());
        client_env.insert("M8G_SECOND".to_string(), "2".to_string());

        let plain_stderr = concat!(
            "error: environment variable `M8G_FIRST` not defined at compile time\n",
            "error: environment variable `UNSET_VAR` not defined at compile time\n",
            "error: environment variable `M8G_SECOND` not defined at compile time\n",
            "error: environment variable `M8G_FIRST` not defined at compile time\n",
        );
        assert_eq!(
            extract_missing_compile_env_keys(plain_stderr.as_bytes(), &client_env),
            vec!["M8G_FIRST".to_string(), "M8G_SECOND".to_string()]
        );

        let json_1 = serde_json::json!({
            "$message_type": "diagnostic",
            "message": "environment variable `M8G_SECOND` not defined at compile time",
            "rendered": "error: environment variable `M8G_SECOND` not defined at compile time\n",
        });
        let json_2 = serde_json::json!({
            "$message_type": "diagnostic",
            "message": "environment variable `UNSET_VAR` not defined at compile time",
            "children": [
                {
                    "message": "note: also `M8G_FIRST` not defined here",
                    "rendered": "note: `M8G_FIRST` not defined\n",
                }
            ],
            "rendered": "error: environment variable `UNSET_VAR` not defined at compile time\n",
        });
        let mut json_stderr = serde_json::to_vec(&json_1).unwrap();
        json_stderr.push(b'\n');
        json_stderr.extend_from_slice(&serde_json::to_vec(&json_2).unwrap());
        json_stderr.push(b'\n');

        assert_eq!(
            extract_missing_compile_env_keys(&json_stderr, &client_env),
            vec!["M8G_SECOND".to_string(), "M8G_FIRST".to_string()]
        );
    }

    #[test]
    fn find_manifest_path_env_dep_detects_dir_and_path_in_dep_info_and_lines() {
        let dir_dep = b"/__shardc__/emit/t: /__shardc__/src/lib.rs\r\n# env-dep:FOO=bar\r\n# env-dep:CARGO_MANIFEST_DIR=/__shardc__/src\r\n";
        assert_eq!(
            find_manifest_path_env_dep(dir_dep),
            Some("CARGO_MANIFEST_DIR")
        );

        let path_dep = b"/__shardc__/emit/t: /__shardc__/src/lib.rs\n# env-dep:CARGO_MANIFEST_PATH=/__shardc__/src/Cargo.toml";
        assert_eq!(
            find_manifest_path_env_dep(path_dep),
            Some("CARGO_MANIFEST_PATH")
        );

        let bare_dir_dep = b"# env-dep:CARGO_MANIFEST_DIR\n";
        assert_eq!(
            find_manifest_path_env_dep(bare_dir_dep),
            Some("CARGO_MANIFEST_DIR")
        );

        let clean_dep = b"/__shardc__/emit/t: /__shardc__/src/lib.rs\n# env-dep:CARGO_PKG_NAME=demo\n# env-dep:CARGO_MANIFEST_DIR_EXTRA=1\n";
        assert_eq!(find_manifest_path_env_dep(clean_dep), None);

        assert_eq!(
            find_manifest_path_env_dep_in_lines(&[
                "# env-dep:FOO=1".to_string(),
                "# env-dep:CARGO_MANIFEST_DIR=/__shardc__/src".to_string(),
            ]),
            Some("CARGO_MANIFEST_DIR")
        );
        assert_eq!(
            find_manifest_path_env_dep_in_lines(&[
                "# env-dep:CARGO_MANIFEST_PATH=/__shardc__/src/Cargo.toml".to_string(),
            ]),
            Some("CARGO_MANIFEST_PATH")
        );
        assert_eq!(
            find_manifest_path_env_dep_in_lines(&["# env-dep:CARGO_MANIFEST_PATH".to_string()]),
            Some("CARGO_MANIFEST_PATH")
        );
        assert_eq!(
            find_manifest_path_env_dep_in_lines(&[
                "# env-dep:CARGO_PKG_NAME=demo".to_string(),
                "# env-dep:OTHER=CARGO_MANIFEST_DIR".to_string(),
            ]),
            None
        );
    }

    #[cfg(unix)]
    #[test]
    fn should_fallback_on_couldnt_find_file_path_attr_only_when_local_or_outside() {
        let dir = tempfile::tempdir().unwrap();
        let ws_root = dir.path();
        let crate_dir = ws_root.join("serde_derive_internals");
        let sibling_dir = ws_root.join("serde_derive/src/internals");
        std::fs::create_dir_all(&crate_dir).unwrap();
        std::fs::create_dir_all(&sibling_dir).unwrap();
        std::fs::write(sibling_dir.join("mod.rs"), "// internals\n").unwrap();
        std::os::unix::fs::symlink("../serde_derive/src/internals", crate_dir.join("src")).unwrap();

        let existing_via_symlink = crate_dir.join("src/mod.rs");
        let stderr_symlink = format!(
            "error: couldn't find file `{}`\n  --> serde_derive_internals/lib.rs:52:1\n",
            existing_via_symlink.display()
        );
        let env = HashMap::new();
        assert!(should_fallback_on_compile_error(
            stderr_symlink.as_bytes(),
            Some(&crate_dir),
            ws_root,
            &env,
        ));

        let missing_typo = crate_dir.join("src_nonexistent/missing.rs");
        let stderr_typo = format!(
            "error: couldn't find file `{}`\n  --> serde_derive_internals/lib.rs:52:1\n",
            missing_typo.display()
        );
        assert!(!should_fallback_on_compile_error(
            stderr_typo.as_bytes(),
            Some(&crate_dir),
            ws_root,
            &env,
        ));
    }

    #[test]
    fn should_fallback_on_proc_macro_missing_env_variable_not_set() {
        let mut client_env = HashMap::new();
        client_env.insert("CARGO".to_string(), "/usr/bin/cargo".to_string());
        let rstest_stderr = "error: proc-macro panicked\n  = help: message: rstest is present in `Cargo.toml` qed: `CARGO` env variable not set.\n";
        assert_eq!(
            extract_missing_compile_env_keys(rstest_stderr.as_bytes(), &client_env),
            vec!["CARGO".to_string()]
        );
        assert!(should_fallback_on_compile_error(
            rstest_stderr.as_bytes(),
            None,
            Path::new("/ws"),
            &client_env,
        ));

        let empty_env = HashMap::new();
        assert!(!should_fallback_on_compile_error(
            rstest_stderr.as_bytes(),
            None,
            Path::new("/ws"),
            &empty_env,
        ));
    }

    #[test]
    fn should_fallback_on_proc_macro_folder_does_not_exist_only_for_target_path() {
        let dir = tempfile::tempdir().unwrap();
        let ws_root = dir.path();
        let crate_dir = ws_root.join("git-cliff-core");
        let config_dir = ws_root.join("config");
        std::fs::create_dir_all(&crate_dir).unwrap();
        std::fs::create_dir_all(&config_dir).unwrap();

        let env = HashMap::new();

        // Out-of-tree relative folder like `#[derive(RustEmbed)] #[folder = "../config/"]`
        let stderr_escape = format!(
            "error: #[derive(RustEmbed)] folder '{}/../config/' does not exist. cwd: '{}'\n",
            crate_dir.display(),
            crate_dir.display(),
        );
        assert!(should_fallback_on_compile_error(
            stderr_escape.as_bytes(),
            Some(&crate_dir),
            ws_root,
            &env,
        ));

        // Genuine user typo inside manifest_dir must NOT trigger fallback even though
        // trailing `cwd: '<manifest_dir>'` exists on disk.
        let stderr_typo = format!(
            "error: #[derive(RustEmbed)] folder '{}/nonexistent/' does not exist. cwd: '{}'\n",
            crate_dir.display(),
            crate_dir.display(),
        );
        assert!(!should_fallback_on_compile_error(
            stderr_typo.as_bytes(),
            Some(&crate_dir),
            ws_root,
            &env,
        ));

        // Unrelated `does not exist` compiler error must NOT trigger fallback.
        let stderr_unrelated = "error: field 'foo' does not exist on type `Bar`\n";
        assert!(!should_fallback_on_compile_error(
            stderr_unrelated.as_bytes(),
            Some(&crate_dir),
            ws_root,
            &env,
        ));
    }

    #[test]
    fn should_fallback_on_macro_error_naming_paths_outside_crate() {
        let dir = tempfile::tempdir().unwrap();
        let ws_root = dir.path();
        let crate_dir = ws_root.join("crates/plugin");
        std::fs::create_dir_all(crate_dir.join("src")).unwrap();
        std::fs::create_dir_all(ws_root.join("wit")).unwrap();
        let env = HashMap::new();
        let note = "  = note: this error originates in the macro `bindgen` (in Nightly builds, run with -Z macro-backtrace for more info)\n";
        let fallback = |stderr: String| {
            should_fallback_on_compile_error(stderr.as_bytes(), Some(&crate_dir), ws_root, &env)
        };

        // `bindgen!` reading `../../wit`, reported through an anyhow chain.
        assert!(fallback(format!(
            "error: failed to read path for WIT [{}/../../wit/world.wit]\n\n           Caused by:\n               No such file or directory (os error 2)\n --> src/lib.rs:1:1\n{note}",
            crate_dir.display()
        )));

        // A locale macro that searched the folders above the crate.
        assert!(fallback(format!(
            "error: msg!: no assets/locales/en.json in {} or the 8 folders above it\n --> src/lib.rs:1:1\n{note}",
            crate_dir.display()
        )));

        // A file missing from inside the crate is a real error.
        assert!(!fallback(format!(
            "error: folder '{}/nonexistent/' does not exist. cwd: '{}'\n{note}",
            crate_dir.display(),
            crate_dir.display()
        )));

        // The same wording outside a macro keeps the old behavior.
        assert!(!fallback(format!(
            "error: msg!: no assets/locales/en.json in {} or the 8 folders above it\n",
            crate_dir.display()
        )));
    }

    #[test]
    fn path_mapping_rewrites_canonical_ws_manifest_dir_and_ws_root_longest_first() {
        let mapping = PathMapping {
            src_root: PathBuf::from("/home/u/ws/testing"),
            out_dir_root: None,
            emit_root: PathBuf::from("/home/u/ws/target/debug/deps"),
            dep_dirs: Vec::new(),
            native_dirs: Vec::new(),
            canonical_manifest_dir: Some("/__shardc__/ws/testing".to_string()),
            canonical_ws_root: Some(PathBuf::from("/home/u/ws")),
            ws_manifest_host_path: None,
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
            emit_renames: Vec::new(),
        };

        let stderr_in = b"error: in /__shardc__/ws/testing/Cargo.toml and /__shardc__/ws/foo\n";
        let stderr_out = rewrite_stderr(stderr_in, &mapping);
        assert_eq!(
            String::from_utf8(stderr_out).unwrap(),
            "error: in /home/u/ws/testing/Cargo.toml and /home/u/ws/foo\n"
        );

        let dep_in = b"/__shardc__/emit/libt.rlib: /__shardc__/ws/testing/src/lib.rs /__shardc__/ws/other.rs\n";
        let dep_out = rewrite_dep_info_and_verify_env(dep_in, &mapping, &HashMap::new()).unwrap();
        assert_eq!(
            String::from_utf8(dep_out).unwrap(),
            "/home/u/ws/target/debug/deps/libt.rlib: /home/u/ws/testing/src/lib.rs /home/u/ws/other.rs\n"
        );
    }

    #[test]
    fn path_mapping_rewrites_ws_manifest_host_path_even_when_cwd_differs_from_ws_root() {
        let mapping = PathMapping {
            src_root: PathBuf::from("/home/u/ws/crates/member"),
            out_dir_root: None,
            emit_root: PathBuf::from("/home/u/ws/target/debug/deps"),
            dep_dirs: Vec::new(),
            native_dirs: Vec::new(),
            canonical_manifest_dir: Some("/__shardc__/ws/crates/member".to_string()),
            canonical_ws_root: Some(PathBuf::from("/home/u/ws/crates")),
            ws_manifest_host_path: Some(PathBuf::from("/home/u/ws/Cargo.toml")),
            clippy_conf_root: None,
            synthetic_clippy_conf_dir: None,
            emit_renames: Vec::new(),
        };

        let stderr_in = b"error: reading /__shardc__/ws/Cargo.toml from /__shardc__/ws/crates/member/src/lib.rs (cwd /__shardc__/ws/other)\n";
        let stderr_out = rewrite_stderr(stderr_in, &mapping);
        assert_eq!(
            String::from_utf8(stderr_out).unwrap(),
            "error: reading /home/u/ws/Cargo.toml from /home/u/ws/crates/member/src/lib.rs (cwd /home/u/ws/crates/other)\n"
        );

        let dep_in = b"/__shardc__/emit/libm.rlib: /__shardc__/ws/crates/member/src/lib.rs /__shardc__/ws/Cargo.toml\n";
        let dep_out = rewrite_dep_info_and_verify_env(dep_in, &mapping, &HashMap::new()).unwrap();
        assert_eq!(
            String::from_utf8(dep_out).unwrap(),
            "/home/u/ws/target/debug/deps/libm.rlib: /home/u/ws/crates/member/src/lib.rs /home/u/ws/Cargo.toml\n"
        );
    }

    #[test]
    fn path_mapping_rewrites_clippy_conf_root_and_handles_synthetic_clippy_conf_dir() {
        let mapping = PathMapping {
            src_root: PathBuf::from("/home/u/ws/crate_a"),
            out_dir_root: None,
            emit_root: PathBuf::from("/home/u/ws/target/debug/deps"),
            dep_dirs: Vec::new(),
            native_dirs: Vec::new(),
            canonical_manifest_dir: None,
            canonical_ws_root: None,
            ws_manifest_host_path: None,
            clippy_conf_root: Some(PathBuf::from("/home/u/ws")),
            synthetic_clippy_conf_dir: Some("/__shardc__/clippy_conf".to_string()),
            emit_renames: Vec::new(),
        };

        // 1. Rewrites /__shardc__/clippy_conf in stderr and .d file deps; accepts synthetic
        //    CLIPPY_CONF_DIR when local CLIPPY_CONF_DIR is unset (emitted verbatim as unset).
        let stderr_in = b"error: invalid config in /__shardc__/clippy_conf/clippy.toml\n";
        assert_eq!(
            String::from_utf8(rewrite_stderr(stderr_in, &mapping)).unwrap(),
            "error: invalid config in /home/u/ws/clippy.toml\n"
        );
        let dep_in = b"/__shardc__/emit/liba.rmeta: /__shardc__/src/src/lib.rs /__shardc__/clippy_conf/clippy.toml\n# env-dep:CLIPPY_CONF_DIR=/__shardc__/clippy_conf\n";
        let dep_out_unset =
            rewrite_dep_info_and_verify_env(dep_in, &mapping, &HashMap::new()).unwrap();
        assert_eq!(
            String::from_utf8(dep_out_unset).unwrap(),
            "/home/u/ws/target/debug/deps/liba.rmeta: /home/u/ws/crate_a/src/lib.rs /home/u/ws/clippy.toml\n# env-dep:CLIPPY_CONF_DIR\n"
        );

        // 2. When local CLIPPY_CONF_DIR is relative, emits it verbatim in .d and passes verify_env_dep_lines.
        let mut rel_env = HashMap::new();
        rel_env.insert("CLIPPY_CONF_DIR".to_string(), "../conf".to_string());
        let dep_out_rel = rewrite_dep_info_and_verify_env(dep_in, &mapping, &rel_env).unwrap();
        assert_eq!(
            String::from_utf8(dep_out_rel).unwrap(),
            "/home/u/ws/target/debug/deps/liba.rmeta: /home/u/ws/crate_a/src/lib.rs /home/u/ws/clippy.toml\n# env-dep:CLIPPY_CONF_DIR=../conf\n"
        );
        verify_env_dep_lines(
            &["# env-dep:CLIPPY_CONF_DIR=/__shardc__/clippy_conf".to_string()],
            &mapping,
            &rel_env,
        )
        .unwrap();

        // 3. Rejects unexpected remote CLIPPY_CONF_DIR with EnvDepMismatch.
        let unexpected = b"# env-dep:CLIPPY_CONF_DIR=/__shardc__/src\n";
        let err = rewrite_dep_info_and_verify_env(unexpected, &mapping, &HashMap::new())
            .expect_err("unexpected remote CLIPPY_CONF_DIR must fail");
        assert_eq!(
            err,
            EnvDepMismatch {
                key: "CLIPPY_CONF_DIR".to_string(),
                expected_local: Some("/__shardc__/clippy_conf".to_string()),
                observed_remote: Some("/__shardc__/src".to_string()),
            }
        );
        let unset_err = verify_env_dep_lines(
            &["# env-dep:CLIPPY_CONF_DIR".to_string()],
            &mapping,
            &HashMap::new(),
        )
        .expect_err("missing remote CLIPPY_CONF_DIR must fail");
        assert_eq!(
            unset_err,
            EnvDepMismatch {
                key: "CLIPPY_CONF_DIR".to_string(),
                expected_local: Some("/__shardc__/clippy_conf".to_string()),
                observed_remote: None,
            }
        );
    }

    #[test]
    fn compile_error_streams_inspects_stdout_and_stderr() {
        let mdir = Path::new("/ws/crates/my_crate");
        let empty_env = HashMap::new();

        // 1. Out-of-tree include_str!("../../README.md") in stdout (empty stderr) triggers fallback.
        let out_of_tree_stdout =
            b"error: couldn't read ../../README.md: No such file or directory (os error 2)\n";
        assert!(should_fallback_on_compile_error_streams(
            out_of_tree_stdout,
            b"",
            Some(mdir),
            mdir,
            &empty_env,
        ));

        // 2. Missing env var in stdout is extracted and triggers fallback.
        let mut client_env = HashMap::new();
        client_env.insert("MY_DOC_VAR".to_string(), "doc_val".to_string());
        let env_stdout = b"error: environment variable `MY_DOC_VAR` not defined at compile time\n";
        assert_eq!(
            extract_missing_compile_env_keys_streams(env_stdout, b"", &client_env),
            vec!["MY_DOC_VAR".to_string()]
        );
        assert!(should_fallback_on_compile_error_streams(
            env_stdout,
            b"",
            Some(mdir),
            mdir,
            &client_env,
        ));

        // 3. Ordinary Rust type error in stdout does NOT trigger fallback.
        let type_err_stdout = b"error[E0308]: mismatched types\n  --> src/lib.rs:3:5\n";
        assert!(!should_fallback_on_compile_error_streams(
            type_err_stdout,
            b"",
            Some(mdir),
            mdir,
            &client_env,
        ));
    }

    #[test]
    fn path_mapping_emit_renames_rewrites_dep_info_json_artifacts_and_rel_paths() {
        let mut mapping = sample_mapping();
        mapping.emit_root = PathBuf::from("/client/proj/target/debug/deps");
        mapping.emit_renames =
            build_extra_filename_emit_renames(Some("foo"), Some("-abc123"));

        assert_eq!(
            mapping.remap_emit_rel_path(Path::new("libfoo.rlib")),
            PathBuf::from("libfoo-abc123.rlib")
        );
        assert_eq!(
            mapping.remap_emit_rel_path(Path::new("libfoo.rmeta")),
            PathBuf::from("libfoo-abc123.rmeta")
        );
        assert_eq!(
            mapping.remap_emit_rel_path(Path::new("foo.d")),
            PathBuf::from("foo-abc123.d")
        );
        assert_eq!(
            mapping.remap_emit_rel_path(Path::new("other.txt")),
            PathBuf::from("other.txt")
        );

        let expected_rlib = mapping.emit_root.join("libfoo-abc123.rlib");
        let expected_d = mapping.emit_root.join("foo-abc123.d");
        let expected_rmeta = mapping.emit_root.join("libfoo-abc123.rmeta");
        let dep_in = b"/__shardc__/emit/libfoo.rlib: /__shardc__/src/src/lib.rs\n/__shardc__/emit/foo.d: /__shardc__/src/src/lib.rs\n";
        let dep_out = rewrite_dep_info_and_verify_env(dep_in, &mapping, &HashMap::new()).unwrap();
        assert_eq!(
            String::from_utf8(dep_out).unwrap(),
            format!(
                "{}: /client/my\\ proj/src/lib.rs\n{}: /client/my\\ proj/src/lib.rs\n",
                expected_rlib.display(),
                expected_d.display()
            )
        );

        let json_stderr = b"{\"$message_type\":\"artifact\",\"artifact\":\"/__shardc__/emit/libfoo.rmeta\",\"emit\":\"metadata\"}\n";
        let stderr_out = rewrite_stderr(json_stderr, &mapping);
        let val: serde_json::Value =
            serde_json::from_slice(stderr_out.trim_ascii()).unwrap();
        assert_eq!(val["artifact"].as_str(), expected_rmeta.to_str());

        assert!(build_extra_filename_emit_renames(None, Some("-abc")).is_empty());
        assert!(build_extra_filename_emit_renames(Some("foo"), None).is_empty());
        assert!(build_extra_filename_emit_renames(Some("foo"), Some("")).is_empty());
    }

    #[test]
    fn rewrite_dep_info_and_env_dep_converts_slashes_for_windows_host_paths_including_spaces_without_breaking_unix_escaped_spaces() {
        let mut win_mapping = sample_mapping();
        win_mapping.src_root = PathBuf::from(r"C:\Users\Jane Doe\proj");
        win_mapping.out_dir_root = Some(PathBuf::from(r"C:\Users\Jane Doe\proj\target\out"));
        win_mapping.emit_root = PathBuf::from(r"C:\Users\Jane Doe\proj\target\deps");

        let mut env = HashMap::new();
        env.insert(
            "CARGO_MANIFEST_PATH".to_string(),
            r"C:\Users\Jane Doe\proj\sub dir\Cargo.toml".to_string(),
        );
        env.insert(
            "MULTI_PATHS".to_string(),
            r"C:\Users\Jane Doe\proj\a b\one.txt;C:\Users\Jane Doe\proj\c\two.txt".to_string(),
        );

        let dep_in = concat!(
            "/__shardc__/emit/libfoo.rlib: /__shardc__/src/src/lib.rs /__shardc__/src/sub\\ dir/mod.rs\n",
            "# comment /__shardc__/src/src/lib.rs \"/__shardc__/out/gen.rs\"\n",
            "# env-dep:CARGO_MANIFEST_PATH=/__shardc__/src/sub dir/Cargo.toml\n",
            "# env-dep:MULTI_PATHS=/__shardc__/src/a b/one.txt;/__shardc__/src/c/two.txt\n",
        );

        let dep_out =
            rewrite_dep_info_and_verify_env(dep_in.as_bytes(), &win_mapping, &env).unwrap();
        let dep_out_str = String::from_utf8(dep_out).unwrap();
        assert_eq!(
            dep_out_str,
            concat!(
                r"C:\Users\Jane\ Doe\proj\target\deps\libfoo.rlib: C:\Users\Jane\ Doe\proj\src\lib.rs C:\Users\Jane\ Doe\proj\sub\ dir\mod.rs",
                "\n",
                r#"# comment C:\Users\Jane Doe\proj\src\lib.rs "C:\Users\Jane Doe\proj\target\out\gen.rs""#,
                "\n",
                r"# env-dep:CARGO_MANIFEST_PATH=C:\\Users\\Jane Doe\\proj\\sub dir\\Cargo.toml",
                "\n",
                r"# env-dep:MULTI_PATHS=C:\\Users\\Jane Doe\\proj\\a b\\one.txt;C:\\Users\\Jane Doe\\proj\\c\\two.txt",
                "\n",
            )
        );

        // Drive-root replacement must not emit double backslash (`C:\\foo`).
        let drive_rules: &[(&[u8], &[u8])] = &[(b"/__shardc__/src", b"C:\\")];
        let drive_dep = rewrite_dep_info_paths(
            b"/__shardc__/src/src/main.rs: /__shardc__/src/lib.rs\n",
            drive_rules,
        );
        assert_eq!(
            String::from_utf8(drive_dep).unwrap(),
            "C:\\src\\main.rs: C:\\lib.rs\n"
        );

        // Unix host path containing `\ ` must NOT trigger Windows backslash conversion!
        let unix_mapping = sample_mapping(); // src_root = "/client/my proj"
        let unix_dep_in = b"/__shardc__/emit/libfoo.rlib: /__shardc__/src/sub\\ dir/lib.rs\n";
        let unix_dep_out =
            rewrite_dep_info_and_verify_env(unix_dep_in, &unix_mapping, &HashMap::new()).unwrap();
        assert_eq!(
            String::from_utf8(unix_dep_out).unwrap(),
            "/client/my\\ proj/target/debug/deps/libfoo.rlib: /client/my\\ proj/sub\\ dir/lib.rs\n"
        );
    }

    #[test]
    fn verify_env_dep_accepts_cargo_1100_windows_mixed_separators_and_preserves_client_spelling() {
        let mut win_mapping = sample_mapping();
        win_mapping.src_root = PathBuf::from(r"C:\Users\dev\ws\tricky");
        // `lexical_normalize` on Windows converts `/` in Cargo 1.100+'s build-dir
        // layout (`tricky-win32/b8dfbcf6daaceb9e\out`) into backslashes.
        win_mapping.out_dir_root = Some(PathBuf::from(
            r"C:\Users\dev\ws\target\shardc\debug\build\tricky-win32\b8dfbcf6daaceb9e\out",
        ));
        win_mapping.emit_root = PathBuf::from(r"C:\Users\dev\ws\target\shardc\debug\deps");

        let mut env = HashMap::new();
        env.insert(
            "OUT_DIR".to_string(),
            r"C:\Users\dev\ws\target\shardc\debug\build\tricky-win32/b8dfbcf6daaceb9e\out"
                .to_string(),
        );
        env.insert(
            "GEN_FILE".to_string(),
            r"C:\Users\dev\ws\target\shardc\debug\build\tricky-win32/b8dfbcf6daaceb9e\out/gen.rs"
                .to_string(),
        );
        env.insert("LITERAL_SLASH".to_string(), r"foo\bar".to_string());

        let dep_in = concat!(
            "# env-dep:OUT_DIR=/__shardc__/out\n",
            "# env-dep:GEN_FILE=/__shardc__/out/gen.rs\n",
        );
        let dep_out =
            rewrite_dep_info_and_verify_env(dep_in.as_bytes(), &win_mapping, &env).unwrap();
        let dep_out_str = String::from_utf8(dep_out).unwrap();
        // Exact client_env spelling (with `/` preserved) must be written so Cargo's
        // own `# env-dep:` fingerprint stays clean on incremental rebuilds.
        assert_eq!(
            dep_out_str,
            concat!(
                r"# env-dep:OUT_DIR=C:\\Users\\dev\\ws\\target\\shardc\\debug\\build\\tricky-win32/b8dfbcf6daaceb9e\\out",
                "\n",
                r"# env-dep:GEN_FILE=C:\\Users\\dev\\ws\\target\\shardc\\debug\\build\\tricky-win32/b8dfbcf6daaceb9e\\out/gen.rs",
                "\n",
            )
        );

        // Actual content mismatch under `/__shardc__/out` must still fail.
        let bad_path = b"# env-dep:GEN_FILE=/__shardc__/out/other.rs\n";
        assert!(rewrite_dep_info_and_verify_env(bad_path, &win_mapping, &env).is_err());

        // Non-root subpath trailing-slash mismatch must still fail.
        let bad_subpath_slash = b"# env-dep:GEN_FILE=/__shardc__/out/gen.rs/\n";
        assert!(rewrite_dep_info_and_verify_env(bad_subpath_slash, &win_mapping, &env).is_err());

        // Non-rewritten literal env values must NOT relax `/` vs `\`.
        let bad_literal = b"# env-dep:LITERAL_SLASH=foo/bar\n";
        assert!(rewrite_dep_info_and_verify_env(bad_literal, &win_mapping, &env).is_err());

        // Root OUT_DIR with trailing `\` or `/` matches `/__shardc__/out` and preserves spelling.
        let mut trailing_env = HashMap::new();
        trailing_env.insert(
            "OUT_DIR".to_string(),
            r"C:\Users\dev\ws\target\shardc\debug\build\tricky-win32/b8dfbcf6daaceb9e\out\"
                .to_string(),
        );
        let trailing_out = rewrite_dep_info_and_verify_env(
            b"# env-dep:OUT_DIR=/__shardc__/out\n",
            &win_mapping,
            &trailing_env,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(trailing_out).unwrap(),
            r"# env-dep:OUT_DIR=C:\\Users\\dev\\ws\\target\\shardc\\debug\\build\\tricky-win32/b8dfbcf6daaceb9e\\out\\"
                .to_string()
                + "\n"
        );

        // `verify_env_dep_lines` accepts mixed separators via the same path.
        verify_env_dep_lines(
            &[
                "# env-dep:OUT_DIR=/__shardc__/out".to_string(),
                "# env-dep:GEN_FILE=/__shardc__/out/gen.rs".to_string(),
            ],
            &win_mapping,
            &env,
        )
        .unwrap();

        // Embedded Windows replacement after a non-Windows prefix (e.g. `prefix;/__shardc__/out/...`)
        // still detects Windows replacement cleanly.
        let mut embedded_env = HashMap::new();
        embedded_env.insert(
            "EMBED".to_string(),
            r"foo;C:\Users\dev\ws\target\shardc\debug\build\tricky-win32/b8dfbcf6daaceb9e\out/a.txt"
                .to_string(),
        );
        verify_env_dep_lines(
            &["# env-dep:EMBED=foo;/__shardc__/out/a.txt".to_string()],
            &win_mapping,
            &embedded_env,
        )
        .unwrap();

        // UNC Windows root works identically.
        let mut unc_mapping = sample_mapping();
        unc_mapping.out_dir_root = Some(PathBuf::from(r"\\server\share\build\pkg\out"));
        let mut unc_env = HashMap::new();
        unc_env.insert(
            "OUT_DIR".to_string(),
            r"\\server\share\build/pkg\out".to_string(),
        );
        verify_env_dep_lines(
            &["# env-dep:OUT_DIR=/__shardc__/out".to_string()],
            &unc_mapping,
            &unc_env,
        )
        .unwrap();

        // Unix PathMapping must NOT relax `/` vs `\` even if a value starts with `C:\`.
        let unix_mapping = sample_mapping(); // src_root = "/client/my proj"
        let mut unix_env = HashMap::new();
        unix_env.insert(
            "MIXED".to_string(),
            r"C:\lit:/client/my proj/sub\file".to_string(),
        );
        assert!(
            verify_env_dep_lines(
                &[r"# env-dep:MIXED=C:\lit:/__shardc__/src/sub/file".to_string()],
                &unix_mapping,
                &unix_env,
            )
            .is_err()
        );
    }

    #[test]
    fn rewrite_dep_info_collecting_mismatches_preserves_remote_val_when_allowed_and_errors_when_strict()
     {
        let mapping = sample_mapping();
        let mut client_env = HashMap::new();
        client_env.insert("CARGO".to_string(), "/usr/bin/cargo".to_string());
        client_env.insert("UNSET_REMOTE".to_string(), "val".to_string());

        let dep_cargo = b"/__shardc__/emit/libfoo.rlib: /__shardc__/src/lib.rs\n# env-dep:CARGO=/__shardc__/bin/shardc-cargo-locate\n";

        let err = rewrite_dep_info_and_verify_env_collecting_mismatches(
            dep_cargo,
            &mapping,
            &client_env,
            false,
        )
        .expect_err("strict mode must fail on CARGO mismatch");
        assert_eq!(err.key, "CARGO");

        let (rewritten, mismatches) = rewrite_dep_info_and_verify_env_collecting_mismatches(
            dep_cargo,
            &mapping,
            &client_env,
            true,
        )
        .expect("allow_mismatch=true must succeed");
        assert_eq!(mismatches.len(), 1);
        assert_eq!(mismatches[0].key, "CARGO");
        let rewritten_str = String::from_utf8(rewritten).unwrap();
        assert!(rewritten_str.contains("# env-dep:CARGO=/__shardc__/bin/shardc-cargo-locate\n"));
        assert!(!rewritten_str.contains("/usr/bin/cargo"));

        let dep_unset = b"# env-dep:UNSET_REMOTE\n";
        let (rewritten_unset, unset_mismatches) =
            rewrite_dep_info_and_verify_env_collecting_mismatches(
                dep_unset,
                &mapping,
                &client_env,
                true,
            )
            .expect("allow_mismatch=true must preserve unset remote env-dep");
        assert_eq!(unset_mismatches.len(), 1);
        assert_eq!(unset_mismatches[0].key, "UNSET_REMOTE");
        assert_eq!(
            String::from_utf8(rewritten_unset).unwrap(),
            "# env-dep:UNSET_REMOTE\n"
        );
    }

    #[test]
    fn parse_env_dep_line_set_unset_escaped_and_malformed() {
        assert!(parse_env_dep_line(b"/path/lib.rlib: /path/src/lib.rs").is_none());
        assert!(parse_env_dep_line(b"# other comment").is_none());

        assert_eq!(
            parse_env_dep_line(b"# env-dep:FOO=bar")
                .unwrap()
                .unwrap(),
            ("FOO".to_string(), Some("bar".to_string()))
        );
        assert_eq!(
            parse_env_dep_line(b"# env-dep:EMPTY=").unwrap().unwrap(),
            ("EMPTY".to_string(), Some(String::new()))
        );
        assert_eq!(
            parse_env_dep_line(b"# env-dep:UNSET_VAR")
                .unwrap()
                .unwrap(),
            ("UNSET_VAR".to_string(), None)
        );
        assert_eq!(
            parse_env_dep_line(br"# env-dep:MULTI=a\nb\rc\\d")
                .unwrap()
                .unwrap(),
            ("MULTI".to_string(), Some("a\nb\rc\\d".to_string()))
        );

        // Malformed cases must return Some(Err(...))
        assert!(parse_env_dep_line(b"# env-dep:\xff=val").unwrap().is_err());
        assert!(parse_env_dep_line(b"# env-dep:").unwrap().is_err());
        assert!(parse_env_dep_line(b"# env-dep:=val").unwrap().is_err());
        assert!(parse_env_dep_line(b"# env-dep:K=v\0x").unwrap().is_err());
        assert!(parse_env_dep_line(b"# env-dep:K=trailing\\").unwrap().is_err());
        assert!(parse_env_dep_line(b"# env-dep:K=bad\\t").unwrap().is_err());
    }

    #[test]
    fn rewrite_prefixes_with_attached_flags_handles_i_l_f_isystem() {
        let rules: &[(&[u8], &[u8])] = &[(b"/out", b"/__shardc__/out")];

        let input = b"-I/out/inc -L/out/lib -F/out/fw -isystem/out/sys Cflags: -I/out/inc foo-I/out bar/out";
        let got = rewrite_prefixes_with_attached_flags(input, rules);
        assert_eq!(
            String::from_utf8(got).unwrap(),
            "-I/__shardc__/out/inc -L/__shardc__/out/lib -F/__shardc__/out/fw -isystem/__shardc__/out/sys Cflags: -I/__shardc__/out/inc foo-I/out bar/out"
        );

        // Also works after ANSI CSI sequence before attached flag, and rejects non-slash prefixes after attached flags.
        let csi_input = b"\x1b[32m-I/out/inc\x1b[0m";
        assert_eq!(
            String::from_utf8(rewrite_prefixes_with_attached_flags(csi_input, rules)).unwrap(),
            "\x1b[32m-I/__shardc__/out/inc\x1b[0m"
        );
        let rel_rules: &[(&[u8], &[u8])] = &[(b"out", b"__shardc__")];
        assert_eq!(
            String::from_utf8(rewrite_prefixes_with_attached_flags(b"-Iout/inc", rel_rules))
                .unwrap(),
            "-Iout/inc"
        );
    }
}
