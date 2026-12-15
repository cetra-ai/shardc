pub const CLIENT_VERSION_HEADER: &str = "x-shardc-client-version";

fn strip_optional_v(raw: &str) -> &str {
    raw.strip_prefix('v')
        .or_else(|| raw.strip_prefix('V'))
        .unwrap_or(raw)
}

fn parse_numeric_component(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>().ok()
}

/// Parses the leading `major[.minor[.patch]]` numeric tuple from a version string,
/// stripping an optional leading `v`/`V` and ignoring any `-prerelease` or `+build` suffix.
pub fn parse_semver_tuple(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = strip_optional_v(raw.trim());
    let core = trimmed.split(['-', '+']).next()?;
    if core.is_empty() {
        return None;
    }
    let mut parts = core.split('.');
    let major = parse_numeric_component(parts.next()?)?;
    let minor = match parts.next() {
        Some(s) => parse_numeric_component(s)?,
        None => 0,
    };
    let patch = match parts.next() {
        Some(s) => parse_numeric_component(s)?,
        None => 0,
    };
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// Returns `true` when `current` parses to a strictly smaller `(major, minor, patch)`
/// tuple than `target`. Returns `false` if either fails to parse.
pub fn is_version_older_than(current: &str, target: &str) -> bool {
    match (parse_semver_tuple(current), parse_semver_tuple(target)) {
        (Some(c), Some(t)) => c < t,
        _ => false,
    }
}

/// Validates a non-empty version string (must parse with `parse_semver_tuple`, length <= 64,
/// ASCII graphic chars only). Returns trimmed string without leading `v`/`V`.
pub fn normalize_version_string(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return None;
    }
    if !trimmed.bytes().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    let normalized = strip_optional_v(trimmed);
    if normalized.is_empty() {
        return None;
    }
    parse_semver_tuple(normalized)?;
    Some(normalized.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_compare_semver() {
        assert_eq!(parse_semver_tuple("0.3.6"), Some((0, 3, 6)));
        assert_eq!(parse_semver_tuple("v0.3.6"), Some((0, 3, 6)));
        assert_eq!(parse_semver_tuple("V1.2.3"), Some((1, 2, 3)));
        assert_eq!(parse_semver_tuple("0.3.6-rc1"), Some((0, 3, 6)));
        assert_eq!(parse_semver_tuple("0.3.6+build.42"), Some((0, 3, 6)));
        assert_eq!(parse_semver_tuple("0.4"), Some((0, 4, 0)));
        assert_eq!(parse_semver_tuple("2"), Some((2, 0, 0)));

        assert_eq!(parse_semver_tuple(""), None);
        assert_eq!(parse_semver_tuple("abc"), None);
        assert_eq!(parse_semver_tuple("v"), None);
        assert_eq!(parse_semver_tuple("1.2."), None);
        assert_eq!(parse_semver_tuple("1.2.3.4"), None);
        assert_eq!(parse_semver_tuple("+1.2.3"), None);

        assert!(is_version_older_than("0.3.5", "0.3.6"));
        assert!(is_version_older_than("v0.3.5-rc1", "0.3.6"));
        assert!(is_version_older_than("0.3.6", "0.4"));
        assert!(!is_version_older_than("0.3.6", "0.3.6"));
        assert!(!is_version_older_than("v0.3.6-rc1", "0.3.6"));
        assert!(!is_version_older_than("0.3.7", "0.3.6"));
        assert!(!is_version_older_than("abc", "0.3.6"));
        assert!(!is_version_older_than("0.3.5", ""));

        assert_eq!(
            normalize_version_string("  v0.3.6-rc1  "),
            Some("0.3.6-rc1".to_string())
        );
        assert_eq!(normalize_version_string("V0.4"), Some("0.4".to_string()));
        assert_eq!(normalize_version_string(""), None);
        assert_eq!(normalize_version_string("0.3.6 beta"), None);
        assert_eq!(
            normalize_version_string(&format!("0.3.6-{}", "a".repeat(60))),
            None
        );
    }
}
