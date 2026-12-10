//! Shared client & server build telemetry sanitization, secret scrubbing, and
//! conservative local-build-time estimation utilities.

pub const MAX_TELEMETRY_GRPC_DECODE_BYTES: usize = 512 * 1024;
pub const MAX_BUILD_SPANS: usize = 512;
pub const MAX_STDERR_SNIPPET_BYTES: usize = 4 * 1024;
pub const MAX_METADATA_STR_BYTES: usize = 256;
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
}
