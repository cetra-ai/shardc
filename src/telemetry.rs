//! Shared client & server build telemetry sanitization, secret scrubbing, and
//! conservative local-build-time estimation utilities.

pub const MAX_TELEMETRY_GRPC_DECODE_BYTES: usize = 512 * 1024;
pub const MAX_BUILD_SPANS: usize = 512;
pub const MAX_BUILD_SCRIPT_EVENTS: usize = 512;
pub const MAX_STDERR_SNIPPET_BYTES: usize = 4 * 1024;
pub const MAX_METADATA_STR_BYTES: usize = 256;
pub const MAX_CRATE_VERSION_BYTES: usize = 64;
pub const MAX_COMMAND_STR_BYTES: usize = 256;
pub const MAX_REASON_STR_BYTES: usize = 256;
pub const MAX_BUILDS_PER_TENANT: usize = 500;
pub const BUILD_RETENTION_SECS: u64 = 30 * 24 * 3600;

const TOKEN_PREFIXES: &[&str] = &[
    "sc_live_",
    "sc_wrk_",
    "sc_pw_",
    "sc_adm_",
    "ghp_",
    "gho_",
    "ghs_",
    "github_pat_",
    "sk_live_",
    "sk_test_",
    "rk_live_",
    "whsec_",
    "AKIA",
];

const ALLOWED_CARGO_SUBCOMMANDS: &[&str] = &[
    "build", "test", "check", "clippy", "run", "bench", "doc", "rustc",
];

const SAFE_BOOL_CARGO_FLAGS: &[&str] = &[
    "--release",
    "--workspace",
    "--all-targets",
    "--all-features",
    "--no-default-features",
    "--lib",
    "--bins",
    "--tests",
    "--examples",
    "--locked",
    "--offline",
    "--frozen",
    "--no-run",
    "--doc",
];

const SAFE_VALUE_CARGO_FLAGS: &[&str] = &[
    "-p",
    "--package",
    "--bin",
    "--example",
    "--test",
    "--target",
    "--profile",
    "--features",
];

const SAFE_EQUALS_CARGO_FLAG_PREFIXES: &[&str] = &[
    "--package=",
    "--bin=",
    "--example=",
    "--test=",
    "--target=",
    "--profile=",
    "--features=",
];

const SENSITIVE_VALUE_CARGO_FLAGS: &[&str] = &["--config", "--manifest-path", "--target-dir", "-C"];

const SENSITIVE_EQUALS_CARGO_FLAG_PREFIXES: &[&str] =
    &["--config=", "--manifest-path=", "--target-dir="];

/// Strips ANSI CSI (`\x1b[...` ending in `0x40..=0x7e`) and OSC (`\x1b]...` ending
/// in BEL or ST) escape sequences from `input` while preserving UTF-8 boundaries.
pub fn strip_ansi_escape_codes(input: &str) -> String {
    if !input.contains('\x1b') {
        return input.to_string();
    }

    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut pos = 0;

    while pos < bytes.len() {
        let Some(offset) = bytes[pos..].iter().position(|&b| b == 0x1b) else {
            out.push_str(&input[pos..]);
            break;
        };

        out.push_str(&input[pos..pos + offset]);
        let esc = pos + offset;

        match bytes.get(esc + 1).copied() {
            Some(b'[') => {
                let mut j = esc + 2;
                while j < bytes.len() && (0x20..=0x3f).contains(&bytes[j]) {
                    j += 1;
                }
                if j < bytes.len() && (0x40..=0x7e).contains(&bytes[j]) {
                    j += 1;
                }
                pos = j;
            }
            Some(b']') => {
                let mut j = esc + 2;
                while j < bytes.len() {
                    if bytes[j] == 0x07 {
                        j += 1;
                        break;
                    }
                    if bytes[j] == 0x1b && bytes.get(j + 1) == Some(&b'\\') {
                        j += 2;
                        break;
                    }
                    if bytes[j] == b'\n' {
                        break;
                    }
                    j += 1;
                }
                pos = j;
            }
            Some(next) if (0x40..=0x7e).contains(&next) => {
                pos = esc + 2;
            }
            _ => {
                pos = esc + 1;
            }
        }
    }

    out
}

/// Extracts human-readable compiler diagnostics from raw rustc/cargo stderr bytes.
///
/// JSON lines with `$message_type == "artifact"` are skipped; diagnostic JSON lines
/// emit their `rendered` (or `message`) text with a guaranteed trailing `\n`, and
/// non-JSON lines are preserved verbatim with `\n`.
pub fn extract_diagnostic_stderr(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    let mut out = String::new();
    for line in text.lines() {
        if line.starts_with('{') {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(line) {
                if val.get("$message_type").and_then(|v| v.as_str()) == Some("artifact") {
                    continue;
                }
                if let Some(rendered) = val.get("rendered").and_then(|v| v.as_str()) {
                    out.push_str(rendered);
                    if !rendered.ends_with('\n') {
                        out.push('\n');
                    }
                } else if let Some(msg) = val.get("message").and_then(|v| v.as_str()) {
                    out.push_str(msg);
                    out.push('\n');
                }
                continue;
            }
            if line.starts_with("{\"$message_type\":")
                || line.starts_with("{\"rendered\":")
                || line.starts_with("{\"message\":")
            {
                continue;
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn is_token_body_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn match_basic_auth_url(rest_from_scheme: &str, scheme_len: usize) -> Option<usize> {
    let after_scheme = &rest_from_scheme[scheme_len..];
    let bytes = after_scheme.as_bytes();
    let mut has_colon = false;
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'@' {
            return has_colon.then_some(scheme_len + idx + 1);
        }
        if b.is_ascii_whitespace() || matches!(b, b'/' | b'?' | b'#') {
            return None;
        }
        if b == b':' {
            has_colon = true;
        }
    }
    None
}

fn match_bearer_token(s: &str, idx: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    if idx > 0 && bytes[idx - 1].is_ascii_alphanumeric() {
        return None;
    }
    let after = bytes.get(idx..idx + 6)?;
    if !after.eq_ignore_ascii_case(b"bearer") {
        return None;
    }
    let mut j = idx + 6;
    let mut saw_space = false;
    while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
        saw_space = true;
        j += 1;
    }
    if !saw_space || j >= bytes.len() {
        return None;
    }
    let token_start = j;
    for (offset, ch) in s[token_start..].char_indices() {
        if ch.is_whitespace() {
            j = token_start + offset;
            break;
        }
        j = token_start + offset + ch.len_utf8();
    }
    (j > token_start).then_some(j)
}

fn match_prefixed_token(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    for prefix in TOKEN_PREFIXES {
        if s.starts_with(prefix) {
            let mut j = prefix.len();
            while j < bytes.len() && is_token_body_byte(bytes[j]) {
                j += 1;
            }
            if j > prefix.len() {
                return Some(j);
            }
        }
    }
    None
}

fn truncate_utf8(s: &mut String, max_bytes: usize) {
    if s.len() <= max_bytes {
        return;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
}

/// Strips ANSI escapes and control characters (keeping `\n` and `\t`), replaces
/// non-trivial path prefixes (`len > 1`, longest first), redacts secrets/tokens/URLs
/// with `[REDACTED]`, and truncates safely at a UTF-8 boundary to `<= max_bytes`.
pub fn scrub_secrets_and_paths(
    input: &str,
    strip_prefixes: &[(&str, &str)],
    max_bytes: usize,
) -> String {
    let no_ansi = strip_ansi_escape_codes(input);
    let mut sanitized: String = no_ansi
        .chars()
        .filter(|&c| !c.is_control() || c == '\n' || c == '\t')
        .collect();

    let mut prefixes: Vec<(&str, &str)> = strip_prefixes
        .iter()
        .map(|&(p, ph)| (p.trim_end_matches('/'), ph))
        .filter(|(p, _)| p.len() > 1)
        .collect();
    prefixes.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
    for (prefix, placeholder) in prefixes {
        if sanitized.contains(prefix) {
            sanitized = sanitized.replace(prefix, placeholder);
        }
    }

    let mut out = String::with_capacity(sanitized.len());
    let mut i = 0;
    while i < sanitized.len() {
        let rest = &sanitized[i..];

        let scheme_len = if rest
            .as_bytes()
            .get(..7)
            .is_some_and(|b| b.eq_ignore_ascii_case(b"http://"))
        {
            Some(7)
        } else if rest
            .as_bytes()
            .get(..8)
            .is_some_and(|b| b.eq_ignore_ascii_case(b"https://"))
        {
            Some(8)
        } else {
            None
        };

        if let Some(slen) = scheme_len
            && let Some(consumed) = match_basic_auth_url(rest, slen)
        {
            out.push_str(&rest[..slen]);
            out.push_str("[REDACTED]@");
            i += consumed;
            continue;
        }

        if let Some(end_idx) = match_bearer_token(&sanitized, i) {
            out.push_str("Bearer [REDACTED]");
            i = end_idx;
            continue;
        }

        if let Some(consumed) = match_prefixed_token(rest) {
            out.push_str("[REDACTED]");
            i += consumed;
            continue;
        }

        let ch = rest.chars().next().expect("non-empty UTF-8 slice");
        out.push(ch);
        i += ch.len_utf8();
    }

    truncate_utf8(&mut out, max_bytes);
    out
}

fn is_valid_toolchain_selector(arg: &str) -> bool {
    arg.starts_with('+')
        && arg.len() > 1
        && arg[1..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Produces a safe, allowlisted Cargo command summary bounded to `MAX_COMMAND_STR_BYTES`.
pub fn sanitize_cargo_command(cargo_args: &[String]) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut i = 0;

    if let Some(first) = cargo_args.first()
        && is_valid_toolchain_selector(first)
    {
        parts.push(first.clone());
        i = 1;
    }

    let mut seen_subcommand = false;
    while i < cargo_args.len() {
        let arg = cargo_args[i].as_str();
        if arg == "--" {
            break;
        }

        if !seen_subcommand && ALLOWED_CARGO_SUBCOMMANDS.contains(&arg) {
            parts.push(arg.to_string());
            seen_subcommand = true;
            i += 1;
            continue;
        }

        if SENSITIVE_VALUE_CARGO_FLAGS.contains(&arg) {
            if cargo_args.get(i + 1).is_some_and(|next| next != "--") {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }

        if SENSITIVE_EQUALS_CARGO_FLAG_PREFIXES
            .iter()
            .any(|p| arg.starts_with(p))
        {
            i += 1;
            continue;
        }

        if SAFE_BOOL_CARGO_FLAGS.contains(&arg)
            || SAFE_EQUALS_CARGO_FLAG_PREFIXES
                .iter()
                .any(|p| arg.starts_with(p))
        {
            parts.push(arg.to_string());
            i += 1;
            continue;
        }

        if SAFE_VALUE_CARGO_FLAGS.contains(&arg) {
            if let Some(val) = cargo_args.get(i + 1)
                && val != "--"
            {
                parts.push(arg.to_string());
                parts.push(val.clone());
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }

        i += 1;
    }

    let raw = if parts.is_empty() {
        "cargo".to_string()
    } else {
        format!("cargo {}", parts.join(" "))
    };
    scrub_secrets_and_paths(&raw, &[], MAX_COMMAND_STR_BYTES)
}

/// Computes the calibrated estimated local compile time (in ms) for a single crate.
pub fn compute_crate_estimated_local_ms(
    orig_compile_ms: u64,
    orig_worker_speed_score: f64,
    local_speed_score: f64,
    fallback_duration_ms: u64,
) -> u64 {
    if orig_compile_ms == 0 {
        return fallback_duration_ms.max(1);
    }
    let r = if orig_worker_speed_score.is_finite()
        && orig_worker_speed_score > 0.0
        && local_speed_score.is_finite()
        && local_speed_score > 0.0
    {
        (orig_worker_speed_score / local_speed_score).clamp(0.25, 4.0)
    } else {
        1.0
    };
    ((orig_compile_ms as f64) * r)
        .round()
        .clamp(1.0, 86_400_000.0) as u64
}

/// Computes the conservative calibrated estimated local build wall time:
/// `max(max_i t_i, sum(t_i) / local_cores)`, falling back to `wall_ms.max(1)`.
pub fn compute_build_estimated_local_ms(
    crate_estimates: &[u64],
    local_cores: u32,
    wall_ms: u64,
) -> u64 {
    let sum: u64 = crate_estimates
        .iter()
        .copied()
        .fold(0u64, u64::saturating_add);
    let max_one: u64 = crate_estimates.iter().copied().max().unwrap_or(0);
    let cores = u64::from(local_cores.max(1));
    let est = max_one.max(sum / cores);
    if est == 0 { wall_ms.max(1) } else { est }
}

/// Priority-selects up to `max_spans` indices from `items`:
/// - Returns `Vec::new()` if `max_spans == 0` or `items.is_empty()`.
/// - If `items.len() <= max_spans`, returns `(0..items.len()).collect()` preserving input order
///   (zero churn for small builds and existing unit tests such as `daemon.rs:22618-22713`).
/// - If `items.len() > max_spans`, selects `max_spans` indices using the priority tiers below,
///   then returns the selected original indices sorted by `(start_ms(item), original_index)` ascending.
///
/// Priority tiers when `items.len() > max_spans`:
///   1. `is_error == true` (ordered by `(start_ms asc, original_index asc)` — earliest errors first)
///   2. `is_primary_target == true` (`CrateKindProto::CrateKindBin | CrateKindProto::CrateKindTest`,
///      ordered by `(duration_ms desc, start_ms desc, original_index asc)`)
///   3. Remaining spans ordered by `(duration_ms desc, start_ms desc, original_index asc)`
pub fn select_priority_span_indices<T>(
    items: &[T],
    max_spans: usize,
    is_error: impl Fn(&T) -> bool,
    is_primary_target: impl Fn(&T) -> bool,
    duration_ms: impl Fn(&T) -> u64,
    start_ms: impl Fn(&T) -> u64,
) -> Vec<usize> {
    if max_spans == 0 || items.is_empty() {
        return Vec::new();
    }
    if items.len() <= max_spans {
        return (0..items.len()).collect();
    }

    #[derive(Clone, Copy)]
    struct SpanMeta {
        idx: usize,
        duration: u64,
        start: u64,
    }

    let mut errors = Vec::new();
    let mut primary = Vec::new();
    let mut rest = Vec::new();

    for (idx, item) in items.iter().enumerate() {
        let meta = SpanMeta {
            idx,
            duration: duration_ms(item),
            start: start_ms(item),
        };
        if is_error(item) {
            errors.push(meta);
        } else if is_primary_target(item) {
            primary.push(meta);
        } else {
            rest.push(meta);
        }
    }

    errors.sort_unstable_by(|a, b| a.start.cmp(&b.start).then_with(|| a.idx.cmp(&b.idx)));

    let by_slowest = |a: &SpanMeta, b: &SpanMeta| {
        b.duration
            .cmp(&a.duration)
            .then_with(|| b.start.cmp(&a.start))
            .then_with(|| a.idx.cmp(&b.idx))
    };
    primary.sort_unstable_by(by_slowest);
    rest.sort_unstable_by(by_slowest);

    let mut selected = Vec::with_capacity(max_spans);
    for group in [&errors, &primary, &rest] {
        let remaining = max_spans - selected.len();
        if remaining == 0 {
            break;
        }
        selected.extend(group.iter().take(remaining).copied());
    }

    selected.sort_unstable_by(|a, b| a.start.cmp(&b.start).then_with(|| a.idx.cmp(&b.idx)));
    selected.into_iter().map(|m| m.idx).collect()
}

/// Selects up to `limit` indices from `events` prioritizing:
/// 1. Disqualified / Bypass (priority bucket 0)
/// 2. Miss / Published (priority bucket 1)
/// 3. LocalHit / RemoteHit / Unspecified (priority bucket 2)
///
/// Always returns `Vec::new()` when `limit == 0 || events.is_empty()`.
/// Otherwise sorts ALL indices deterministically by:
/// `(bucket asc, duration_ms desc, crate_name asc, original_index asc)`
/// and truncates to `limit` (no input-order short-circuit when `events.len() <= limit`,
/// so stored and UI-displayed events are always priority-ordered).
pub fn select_priority_build_script_event_indices<T, FOutcome, FDuration, FName>(
    events: &[T],
    limit: usize,
    outcome_of: FOutcome,
    duration_of: FDuration,
    name_of: FName,
) -> Vec<usize>
where
    FOutcome: Fn(&T) -> i32,
    FDuration: Fn(&T) -> u64,
    FName: Fn(&T) -> &str,
{
    if limit == 0 || events.is_empty() {
        return Vec::new();
    }

    let bucket_of = |raw: i32| -> u8 {
        match crate::proto::BuildScriptOutcomeProto::try_from(raw) {
            Ok(
                crate::proto::BuildScriptOutcomeProto::BuildScriptOutcomeDisqualified
                | crate::proto::BuildScriptOutcomeProto::BuildScriptOutcomeBypass,
            ) => 0,
            Ok(
                crate::proto::BuildScriptOutcomeProto::BuildScriptOutcomeMiss
                | crate::proto::BuildScriptOutcomeProto::BuildScriptOutcomePublished,
            ) => 1,
            _ => 2,
        }
    };

    let mut indices: Vec<usize> = (0..events.len()).collect();
    indices.sort_by(|&a, &b| {
        let ba = bucket_of(outcome_of(&events[a]));
        let bb = bucket_of(outcome_of(&events[b]));
        ba.cmp(&bb)
            .then_with(|| duration_of(&events[b]).cmp(&duration_of(&events[a])))
            .then_with(|| name_of(&events[a]).cmp(name_of(&events[b])))
            .then_with(|| a.cmp(&b))
    });
    indices.truncate(limit);
    indices
}

/// Returns `true` when any standard CI environment variable is set to a truthy value
/// (non-empty and not `"0"` / `"false"`).
pub fn is_ci_env<F, S>(mut get: F) -> bool
where
    F: FnMut(&str) -> Option<S>,
    S: AsRef<str>,
{
    const CI_VARS: &[&str] = &[
        "GITHUB_ACTIONS",
        "CI",
        "GITLAB_CI",
        "BUILDKITE",
        "CIRCLECI",
        "JENKINS_URL",
    ];
    CI_VARS.iter().any(|name| {
        get(name).is_some_and(|val| {
            let trimmed = val.as_ref().trim();
            !trimmed.is_empty() && trimmed != "0" && !trimmed.eq_ignore_ascii_case("false")
        })
    })
}

/// Maps environment variables to the proto `BuildSourceProto` wire integer:
/// `BuildSourceGithubActions` (shown as "CI") when running in CI, otherwise `BuildSourceLaptop` ("Local").
pub fn detect_build_source_from_env<F, S>(get: F) -> i32
where
    F: FnMut(&str) -> Option<S>,
    S: AsRef<str>,
{
    if is_ci_env(get) {
        crate::proto::BuildSourceProto::BuildSourceGithubActions as i32
    } else {
        crate::proto::BuildSourceProto::BuildSourceLaptop as i32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrub_secrets_paths_ansi_and_sanitize_cargo_command() {
        // Longest-prefix-first replacement, trailing `/` trimming, and trivial single-char "/" prefix skipping.
        let prefixes = [
            ("/", "<root>"),
            ("///", "<root>"),
            ("", "<empty>"),
            ("/home/alice/", "<home>"),
            ("/home/alice/repo/", "<workspace>"),
        ];
        let path_input = "error in /home/alice/repo/src/lib.rs and /home/alice/.cargo/config";
        let scrubbed_paths = scrub_secrets_and_paths(path_input, &prefixes, 1024);
        assert_eq!(
            scrubbed_paths,
            "error in <workspace>/src/lib.rs and <home>/.cargo/config"
        );

        // ANSI CSI, OSC (BEL & ST), and control characters (keeping \n and \t).
        let ansi_input = "\x1b[31merror\x1b[0m\x1b]8;;https://doc.rust-lang.org\x07[E0425]\x1b]8;;\x1b\\\x00\x07\tline1\r\nline2";
        assert_eq!(
            scrub_secrets_and_paths(ansi_input, &[], 1024),
            "error[E0425]\tline1\nline2"
        );

        // All 13 token prefixes.
        let tokens = [
            "sc_live_abc123",
            "sc_wrk_xyz-99",
            "sc_pw_prewarm_1",
            "sc_adm_admin00",
            "ghp_1234567890abcdef",
            "gho_oauth999",
            "ghs_server888",
            "github_pat_11ABCDEF",
            "sk_live_51N999",
            "sk_test_51N111",
            "rk_live_999abc",
            "whsec_signingSecret",
            "AKIAIOSFODNN7EXAMPLE",
        ];
        for tok in tokens {
            let line = format!("secret={tok} ok");
            assert_eq!(
                scrub_secrets_and_paths(&line, &[], 1024),
                "secret=[REDACTED] ok",
                "failed to redact token {tok}"
            );
        }

        // Case-insensitive Bearer redaction (does not cross newlines or partial words).
        assert_eq!(
            scrub_secrets_and_paths("Auth: bearer  my_secret_jwt_123 done", &[], 1024),
            "Auth: Bearer [REDACTED] done"
        );
        assert_eq!(
            scrub_secrets_and_paths("Bearer\nnot_a_token", &[], 1024),
            "Bearer\nnot_a_token"
        );
        assert_eq!(
            scrub_secrets_and_paths("unbearer secret", &[], 1024),
            "unbearer secret"
        );

        // Guarded basic-auth URL redaction.
        assert_eq!(
            scrub_secrets_and_paths("fetch https://alice:s3cr3t@git.example.com/repo.git", &[], 1024),
            "fetch https://[REDACTED]@git.example.com/repo.git"
        );
        assert_eq!(
            scrub_secrets_and_paths("fetch http://:pw@internal.local/x", &[], 1024),
            "fetch http://[REDACTED]@internal.local/x"
        );
        // Unrelated URL + email on the same line must NOT over-redact.
        let safe_line = "see https://example.com/docs or mail alice@example.com";
        assert_eq!(scrub_secrets_and_paths(safe_line, &[], 1024), safe_line);
        let safe_user_only = "ssh https://alice@git.example.com/repo.git";
        assert_eq!(
            scrub_secrets_and_paths(safe_user_only, &[], 1024),
            safe_user_only
        );

        // UTF-8 safe byte truncation (4-byte emoji on boundary).
        let emoji_str = "ab🦀cd";
        let trunc = scrub_secrets_and_paths(emoji_str, &[], 4);
        assert_eq!(trunc, "ab");
        assert!(trunc.len() <= 4);

        // extract_diagnostic_stderr skips artifact JSON, ensures trailing \n, unescapes rendered,
        // and drops truncated rustc JSON objects while preserving plain lines starting with `{`.
        let raw_stderr = concat!(
            "{\"$message_type\":\"artifact\",\"artifact\":\"/tmp/libfoo.rlib\",\"emit\":\"link\"}\n",
            "{\"$message_type\":\"diagnostic\",\"rendered\":\"\\u001b[31merror[E0425]\\u001b[0m: nope\"}\n",
            "{\"$message_type\":\"diagnostic\",\"message\":\"fallback msg\"}\n",
            "{\"$message_type\":\"diagnostic\",\"rendered\":\"truncated\n",
            "{\"rendered\":\"truncated\n",
            "{\"message\":\"truncated\n",
            "{ plain brace line\n",
            "plain compiler note\n"
        );
        let extracted = extract_diagnostic_stderr(raw_stderr.as_bytes());
        assert!(!extracted.contains("artifact"));
        assert!(!extracted.contains("truncated"));
        assert_eq!(
            scrub_secrets_and_paths(&extracted, &[], 1024),
            "error[E0425]: nope\nfallback msg\n{ plain brace line\nplain compiler note\n"
        );

        // sanitize_cargo_command allowlist, sensitive flags, `--` cutoff, and 256-byte cap.
        let args: Vec<String> = [
            "+nightly",
            "test",
            "--workspace",
            "--config",
            "net.git-fetch-with-cli=true",
            "--manifest-path=/home/alice/Cargo.toml",
            "--target-dir",
            "/tmp/target",
            "-p",
            "my_crate",
            "--features=foo,bar",
            "--release",
            "--",
            "--nocapture",
            "sc_live_secret_arg",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        assert_eq!(
            sanitize_cargo_command(&args),
            "cargo +nightly test --workspace -p my_crate --features=foo,bar --release"
        );

        let secret_pkg: Vec<String> = ["build", "--package=sc_live_12345"]
            .into_iter()
            .map(String::from)
            .collect();
        assert_eq!(
            sanitize_cargo_command(&secret_pkg),
            "cargo build --package=[REDACTED]"
        );

        // Prefixing "cargo " before truncation guarantees total bytes <= MAX_COMMAND_STR_BYTES.
        let long_feat = "a".repeat(400);
        let long_args = vec![
            "build".to_string(),
            "--features".to_string(),
            long_feat,
        ];
        let sanitized_long = sanitize_cargo_command(&long_args);
        assert!(sanitized_long.starts_with("cargo build --features "));
        assert!(sanitized_long.len() <= MAX_COMMAND_STR_BYTES);
    }

    #[test]
    fn estimated_local_ms_calibration_clamping_and_formula() {
        // orig_compile_ms == 0 never scales by worker speed ratio; uses fallback_duration_ms.max(1).
        assert_eq!(compute_crate_estimated_local_ms(0, 10.0, 1.0, 250), 250);
        assert_eq!(compute_crate_estimated_local_ms(0, 10.0, 1.0, 0), 1);

        // Normal speed scaling: 1000ms on a 2x faster worker -> 2000ms locally.
        assert_eq!(compute_crate_estimated_local_ms(1000, 2.0, 1.0, 50), 2000);

        // Ratio clamped to [0.25, 4.0].
        assert_eq!(compute_crate_estimated_local_ms(1000, 100.0, 1.0, 50), 4000);
        assert_eq!(compute_crate_estimated_local_ms(1000, 0.01, 1.0, 50), 250);

        // Non-finite or non-positive speed scores default to ratio 1.0.
        assert_eq!(compute_crate_estimated_local_ms(1000, f64::NAN, 1.0, 50), 1000);
        assert_eq!(compute_crate_estimated_local_ms(1000, 2.0, 0.0, 50), 1000);
        assert_eq!(compute_crate_estimated_local_ms(1000, -1.0, 2.0, 50), 1000);

        // Upper clamp at 86_400_000 ms (24h).
        assert_eq!(
            compute_crate_estimated_local_ms(50_000_000, 4.0, 1.0, 50),
            86_400_000
        );

        // Build formula: max(max_i t_i, sum(t_i) / local_cores).
        // Parallel bottleneck: sum=4000 / 4 = 1000, max_one = 1500 -> 1500.
        assert_eq!(
            compute_build_estimated_local_ms(&[1500, 1000, 1000, 500], 4, 200),
            1500
        );
        // Throughput bound: sum=8000 / 4 = 2000, max_one = 1000 -> 2000.
        assert_eq!(
            compute_build_estimated_local_ms(&[1000; 8], 4, 200),
            2000
        );
        // Empty estimates fall back to wall_ms.max(1); 0 cores treated as 1.
        assert_eq!(compute_build_estimated_local_ms(&[], 0, 0), 1);
        assert_eq!(compute_build_estimated_local_ms(&[], 0, 345), 345);
        assert_eq!(compute_build_estimated_local_ms(&[500, 500], 0, 100), 1000);
    }

    #[test]
    fn select_priority_span_indices_keeps_errors_bins_and_slowest_sorted_by_start() {
        #[derive(Clone, Copy)]
        struct Item {
            err: bool,
            primary: bool,
            dur: u64,
            start: u64,
        }

        let pick = |items: &[Item], max_spans: usize| {
            select_priority_span_indices(
                items,
                max_spans,
                |x| x.err,
                |x| x.primary,
                |x| x.dur,
                |x| x.start,
            )
        };

        // Empty or zero-cap returns empty.
        assert!(pick(&[], 10).is_empty());
        let two = [
            Item { err: false, primary: false, dur: 10, start: 200 },
            Item { err: false, primary: false, dur: 20, start: 100 },
        ];
        assert!(pick(&two, 0).is_empty());

        // When len <= max_spans, input order is preserved verbatim (no re-sort by start_ms).
        assert_eq!(pick(&two, 2), vec![0, 1]);
        assert_eq!(pick(&two, 5), vec![0, 1]);

        // When len > max_spans, tiers are:
        // 1) errors (earliest start_ms asc, original_index asc)
        // 2) primary targets (duration desc, start_ms desc, original_index asc)
        // 3) remaining (duration desc, start_ms desc, original_index asc)
        // Final result is sorted by (start_ms asc, original_index asc).
        let items = vec![
            Item { err: false, primary: false, dur: 50, start: 10 },    // [0] dropped fast lib
            Item { err: false, primary: false, dur: 200, start: 50 },   // [1] slow lib tie (earlier start)
            Item { err: false, primary: false, dur: 200, start: 120 },  // [2] slow lib tie (later start -> wins!)
            Item { err: false, primary: true, dur: 5, start: 300 },     // [3] primary fast (kept)
            Item { err: true, primary: true, dur: 1, start: 250 },      // [4] error + primary (kept once in tier 1)
            Item { err: false, primary: false, dur: 500, start: 20 },   // [5] slowest lib (kept)
            Item { err: true, primary: false, dur: 2, start: 40 },      // [6] error (kept)
            Item { err: false, primary: true, dur: 100, start: 90 },    // [7] primary slower (kept)
        ];

        // Cap = 5: both errors (4, 6), both primaries (3, 7), and 1 slowest lib (5).
        let selected_5 = pick(&items, 5);
        assert_eq!(selected_5, vec![5, 6, 7, 4, 3]);

        // Cap = 6: adds the tie-winner slowest lib (idx 2, dur=200, start=120 > idx 1's start=50).
        let selected_6 = pick(&items, 6);
        assert_eq!(selected_6, vec![5, 6, 7, 2, 4, 3]);

        // When errors alone exceed max_spans, earliest errors by (start_ms asc, original_index asc) win.
        let many_errors = vec![
            Item { err: true, primary: false, dur: 999, start: 300 },
            Item { err: true, primary: false, dur: 10, start: 100 },
            Item { err: true, primary: false, dur: 1, start: 100 },
            Item { err: true, primary: false, dur: 50, start: 200 },
        ];
        assert_eq!(pick(&many_errors, 3), vec![1, 2, 3]);
    }

    #[test]
    fn sanitize_cargo_command_preserves_doc_flag() {
        let args: Vec<String> = ["test", "--doc", "--release"]
            .into_iter()
            .map(String::from)
            .collect();
        assert_eq!(sanitize_cargo_command(&args), "cargo test --doc --release");
    }

    #[test]
    fn detect_build_source_recognizes_standard_ci_envs() {
        use crate::proto::BuildSourceProto;
        use std::collections::HashMap;

        let local = HashMap::<&str, &str>::new();
        assert_eq!(
            detect_build_source_from_env(|k| local.get(k).copied()),
            BuildSourceProto::BuildSourceLaptop as i32
        );

        let falsy = HashMap::from([("CI", "false"), ("GITHUB_ACTIONS", "0"), ("GITLAB_CI", "")]);
        assert_eq!(
            detect_build_source_from_env(|k| falsy.get(k).copied()),
            BuildSourceProto::BuildSourceLaptop as i32
        );

        for (k, v) in [
            ("GITHUB_ACTIONS", "true"),
            ("CI", "true"),
            ("CI", "1"),
            ("GITLAB_CI", "true"),
            ("BUILDKITE", "true"),
            ("CIRCLECI", "true"),
            ("JENKINS_URL", "https://ci.example.com/"),
        ] {
            let env = HashMap::from([(k, v)]);
            assert_eq!(
                detect_build_source_from_env(|name| env.get(name).copied()),
                BuildSourceProto::BuildSourceGithubActions as i32,
                "expected CI for {k}={v}"
            );
        }
    }

    #[test]
    fn select_priority_build_script_event_indices_prioritizes_disqualified_and_bypass_over_misses_and_hits() {
        use crate::proto::BuildScriptOutcomeProto;

        #[derive(Clone)]
        struct Ev {
            name: &'static str,
            outcome: i32,
            dur: u64,
        }

        let pick = |items: &[Ev], limit: usize| {
            select_priority_build_script_event_indices(
                items,
                limit,
                |e| e.outcome,
                |e| e.dur,
                |e| e.name,
            )
        };

        assert!(pick(&[], 10).is_empty());
        let one = [Ev {
            name: "a",
            outcome: BuildScriptOutcomeProto::BuildScriptOutcomeLocalHit as i32,
            dur: 5,
        }];
        assert!(pick(&one, 0).is_empty());

        // Even when len <= limit, results are sorted by (bucket asc, duration desc, name asc, idx asc).
        let small = [
            Ev {
                name: "hit_crate",
                outcome: BuildScriptOutcomeProto::BuildScriptOutcomeLocalHit as i32,
                dur: 500,
            },
            Ev {
                name: "miss_crate",
                outcome: BuildScriptOutcomeProto::BuildScriptOutcomeMiss as i32,
                dur: 10,
            },
            Ev {
                name: "disq_crate",
                outcome: BuildScriptOutcomeProto::BuildScriptOutcomeDisqualified as i32,
                dur: 1,
            },
        ];
        assert_eq!(pick(&small, 10), vec![2, 1, 0]);

        // Bucket priority, duration desc, crate_name asc, original_index asc, and cap at limit.
        let events = [
            Ev {
                name: "hit_slow",
                outcome: BuildScriptOutcomeProto::BuildScriptOutcomeRemoteHit as i32,
                dur: 9_000,
            }, // [0] bucket 2
            Ev {
                name: "pub_mid",
                outcome: BuildScriptOutcomeProto::BuildScriptOutcomePublished as i32,
                dur: 300,
            }, // [1] bucket 1
            Ev {
                name: "bypass_fast",
                outcome: BuildScriptOutcomeProto::BuildScriptOutcomeBypass as i32,
                dur: 50,
            }, // [2] bucket 0, dur 50
            Ev {
                name: "disq_slow",
                outcome: BuildScriptOutcomeProto::BuildScriptOutcomeDisqualified as i32,
                dur: 200,
            }, // [3] bucket 0, dur 200
            Ev {
                name: "miss_tie_b",
                outcome: BuildScriptOutcomeProto::BuildScriptOutcomeMiss as i32,
                dur: 300,
            }, // [4] bucket 1, dur 300, "miss_tie_b"
            Ev {
                name: "miss_tie_a",
                outcome: BuildScriptOutcomeProto::BuildScriptOutcomeMiss as i32,
                dur: 300,
            }, // [5] bucket 1, dur 300, "miss_tie_a"
            Ev {
                name: "unknown_outcome",
                outcome: 999,
                dur: 5_000,
            }, // [6] bucket 2 (unknown -> bucket 2)
            Ev {
                name: "bypass_tie_z",
                outcome: BuildScriptOutcomeProto::BuildScriptOutcomeBypass as i32,
                dur: 50,
            }, // [7] bucket 0, dur 50, "bypass_tie_z"
            Ev {
                name: "bypass_fast",
                outcome: BuildScriptOutcomeProto::BuildScriptOutcomeBypass as i32,
                dur: 50,
            }, // [8] bucket 0, dur 50, "bypass_fast" (higher idx than 2)
        ];

        // Expected full order:
        // bucket 0: [3] (200), [2] (50, "bypass_fast", idx 2), [8] (50, "bypass_fast", idx 8), [7] (50, "bypass_tie_z")
        // bucket 1: [5] (300, "miss_tie_a"), [4] (300, "miss_tie_b"), [1] (300, "pub_mid")
        // bucket 2: [0] (9000), [6] (5000)
        assert_eq!(pick(&events, 9), vec![3, 2, 8, 7, 5, 4, 1, 0, 6]);
        assert_eq!(pick(&events, 5), vec![3, 2, 8, 7, 5]);
    }
}
