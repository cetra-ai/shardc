use std::io::Write;
use std::path::Path;

pub const UPDATE_NUDGE_INTERVAL_SECS: u64 = 24 * 60 * 60;
const UPDATE_CHECK_FILE: &str = "update-check.json";

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct UpdateNudgeState {
    last_notified_version: String,
    last_notified_unix_secs: u64,
}

fn is_ci_truthy(env_ci: Option<&str>) -> bool {
    env_ci.is_some_and(|v| {
        let trimmed = v.trim();
        !trimmed.is_empty() && trimmed != "0" && !trimmed.eq_ignore_ascii_case("false")
    })
}

fn is_update_check_disabled(env_no_update_check: Option<&str>) -> bool {
    env_no_update_check.is_some_and(|v| {
        let trimmed = v.trim();
        trimmed == "1" || trimmed.eq_ignore_ascii_case("true")
    })
}

fn read_nudge_state(path: &Path) -> Option<UpdateNudgeState> {
    let raw = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn write_nudge_state_best_effort(path: &Path, state: &UpdateNudgeState) {
    let Some(parent) = path.parent() else {
        return;
    };
    if std::fs::create_dir_all(parent).is_err() {
        return;
    }
    let Ok(bytes) = serde_json::to_vec(state) else {
        return;
    };
    let Ok(mut tmp) = tempfile::NamedTempFile::new_in(parent) else {
        return;
    };
    if tmp.write_all(&bytes).is_err() || tmp.flush().is_err() {
        return;
    }
    let _ = tmp.into_temp_path().persist(path);
}

/// Evaluates whether a 1-line stderr update notice should be printed and, if so,
/// updates `<data_dir>/update-check.json` and returns:
/// `shardc v{latest} available (you have v{current}) — run: shardc update`
pub fn maybe_format_update_nudge(
    data_dir: &Path,
    current_version: &str,
    latest_version: Option<&str>,
    now_unix_secs: u64,
    is_tty: bool,
    env_ci: Option<&str>,
    env_no_update_check: Option<&str>,
) -> Option<String> {
    if !is_tty || is_ci_truthy(env_ci) || is_update_check_disabled(env_no_update_check) {
        return None;
    }
    let latest_raw = latest_version?.trim();
    let latest = crate::version::normalize_version_string(latest_raw)?;
    if !crate::version::is_version_older_than(current_version, &latest) {
        return None;
    }
    let current = crate::version::normalize_version_string(current_version).unwrap_or_else(|| {
        current_version
            .trim()
            .trim_start_matches(['v', 'V'])
            .to_string()
    });

    let state_path = data_dir.join(UPDATE_CHECK_FILE);
    if let Some(prev) = read_nudge_state(&state_path)
        && prev.last_notified_version == latest
        && now_unix_secs.saturating_sub(prev.last_notified_unix_secs) < UPDATE_NUDGE_INTERVAL_SECS
    {
        return None;
    }

    let next_state = UpdateNudgeState {
        last_notified_version: latest.clone(),
        last_notified_unix_secs: now_unix_secs,
    };
    write_nudge_state_best_effort(&state_path, &next_state);

    Some(format!(
        "shardc v{latest} available (you have v{current}) — run: shardc update"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suppresses_in_ci_non_tty_and_opt_out() {
        let tmp = tempfile::tempdir().unwrap();

        // Non-TTY suppresses.
        assert_eq!(
            maybe_format_update_nudge(tmp.path(), "0.3.6", Some("0.3.7"), 1_000, false, None, None),
            None
        );

        // Truthy CI suppresses.
        for ci_val in ["1", "true", "TRUE", "github"] {
            assert_eq!(
                maybe_format_update_nudge(
                    tmp.path(),
                    "0.3.6",
                    Some("0.3.7"),
                    1_000,
                    true,
                    Some(ci_val),
                    None
                ),
                None,
                "expected CI={ci_val} to suppress"
            );
        }

        // Opt-out suppresses.
        for opt_val in ["1", "true", "TRUE"] {
            assert_eq!(
                maybe_format_update_nudge(
                    tmp.path(),
                    "0.3.6",
                    Some("0.3.7"),
                    1_000,
                    true,
                    None,
                    Some(opt_val)
                ),
                None,
                "expected SHARDC_NO_UPDATE_CHECK={opt_val} to suppress"
            );
        }

        // No state file was written while suppressed.
        assert!(!tmp.path().join(UPDATE_CHECK_FILE).exists());

        // Non-truthy CI ("0", "false", "") and SHARDC_NO_UPDATE_CHECK="0" do NOT suppress.
        let msg = maybe_format_update_nudge(
            tmp.path(),
            "0.3.6",
            Some("0.3.7"),
            1_000,
            true,
            Some("false"),
            Some("0"),
        );
        assert_eq!(
            msg.as_deref(),
            Some("shardc v0.3.7 available (you have v0.3.6) — run: shardc update")
        );

        // Current >= latest or None returns None.
        let tmp2 = tempfile::tempdir().unwrap();
        assert_eq!(
            maybe_format_update_nudge(tmp2.path(), "0.3.7", Some("0.3.7"), 1_000, true, None, None),
            None
        );
        assert_eq!(
            maybe_format_update_nudge(tmp2.path(), "0.3.8", Some("0.3.7"), 1_000, true, None, None),
            None
        );
        assert_eq!(
            maybe_format_update_nudge(tmp2.path(), "0.3.6", None, 1_000, true, None, None),
            None
        );
    }

    #[test]
    fn throttles_24h_per_version_and_renotifies_on_newer_version() {
        let tmp = tempfile::tempdir().unwrap();
        let t0 = 1_700_000_000;

        // First notification for 0.3.7 fires.
        let first = maybe_format_update_nudge(
            tmp.path(),
            "0.3.6",
            Some("v0.3.7"),
            t0,
            true,
            Some("0"),
            None,
        );
        assert_eq!(
            first.as_deref(),
            Some("shardc v0.3.7 available (you have v0.3.6) — run: shardc update")
        );

        // Within 24h for the same version -> suppressed.
        assert_eq!(
            maybe_format_update_nudge(
                tmp.path(),
                "0.3.6",
                Some("0.3.7"),
                t0 + UPDATE_NUDGE_INTERVAL_SECS - 1,
                true,
                None,
                None,
            ),
            None
        );

        // Newer version 0.3.8 within 24h -> re-notifies immediately.
        let newer = maybe_format_update_nudge(
            tmp.path(),
            "0.3.6",
            Some("0.3.8"),
            t0 + 60,
            true,
            None,
            None,
        );
        assert_eq!(
            newer.as_deref(),
            Some("shardc v0.3.8 available (you have v0.3.6) — run: shardc update")
        );

        // 0.3.8 is suppressed before +24h from (t0 + 60).
        assert_eq!(
            maybe_format_update_nudge(
                tmp.path(),
                "0.3.6",
                Some("0.3.8"),
                t0 + 60 + UPDATE_NUDGE_INTERVAL_SECS - 1,
                true,
                None,
                None,
            ),
            None
        );

        // At +24h -> fires again.
        let after_24h = maybe_format_update_nudge(
            tmp.path(),
            "0.3.6",
            Some("0.3.8"),
            t0 + 60 + UPDATE_NUDGE_INTERVAL_SECS,
            true,
            None,
            None,
        );
        assert_eq!(
            after_24h.as_deref(),
            Some("shardc v0.3.8 available (you have v0.3.6) — run: shardc update")
        );
    }

    #[test]
    fn ignores_unwritable_data_dir_gracefully() {
        let tmp = tempfile::tempdir().unwrap();
        // Use a regular file as data_dir so create_dir_all / file writes fail even if running as root.
        let file_as_dir = tmp.path().join("not-a-dir");
        std::fs::write(&file_as_dir, b"occupied").unwrap();

        let msg = maybe_format_update_nudge(
            &file_as_dir,
            "0.3.6",
            Some("0.3.7"),
            1_000,
            true,
            None,
            None,
        );
        assert_eq!(
            msg.as_deref(),
            Some("shardc v0.3.7 available (you have v0.3.6) — run: shardc update")
        );
    }
}
