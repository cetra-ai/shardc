use std::path::{Path, PathBuf};

pub const DOCTOR_SCHEMA_VERSION: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
    Skip,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorOverallStatus {
    Ready,
    Degraded,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HostInfo {
    pub rustc_release: Option<String>,
    pub commit_hash: Option<String>,
    pub host_triple: Option<String>,
    pub os: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub glibc_version: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CheckCounts {
    pub passed: usize,
    pub warned: usize,
    pub failed: usize,
    pub skipped: usize,
}

impl CheckCounts {
    /// Tallies pass, warn, fail, and skip counts across all report sections.
    pub fn from_sections(sections: &[DoctorSection]) -> Self {
        let mut counts = Self::default();
        for section in sections {
            for check in &section.checks {
                match check.status {
                    CheckStatus::Pass => counts.passed += 1,
                    CheckStatus::Warn => counts.warned += 1,
                    CheckStatus::Fail => counts.failed += 1,
                    CheckStatus::Skip => counts.skipped += 1,
                }
            }
        }
        counts
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DoctorCheckV2 {
    pub id: String,
    pub label: String,
    pub status: CheckStatus,
    pub primary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub meta: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CollapsedSkips {
    pub count: usize,
    pub labels: Vec<String>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DoctorSection {
    pub id: String,
    pub title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subtitle: Option<String>,
    pub status: CheckStatus,
    pub checks: Vec<DoctorCheckV2>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub collapsed_skips: Option<CollapsedSkips>,
}

impl DoctorSection {
    /// Computes the aggregate section status with severity precedence `Fail > Warn > Pass > Skip`.
    pub fn compute_status(checks: &[DoctorCheckV2]) -> CheckStatus {
        let mut has_warn = false;
        let mut has_pass = false;
        for check in checks {
            match check.status {
                CheckStatus::Fail => return CheckStatus::Fail,
                CheckStatus::Warn => has_warn = true,
                CheckStatus::Pass => has_pass = true,
                CheckStatus::Skip => {}
            }
        }
        if has_warn {
            CheckStatus::Warn
        } else if has_pass {
            CheckStatus::Pass
        } else {
            CheckStatus::Skip
        }
    }

    /// Constructs a section and derives its status from `checks`.
    pub fn new(
        id: impl Into<String>,
        title: impl Into<String>,
        subtitle: Option<String>,
        checks: Vec<DoctorCheckV2>,
        collapsed_skips: Option<CollapsedSkips>,
    ) -> Self {
        let status = Self::compute_status(&checks);
        Self {
            id: id.into(),
            title: title.into(),
            subtitle,
            status,
            checks,
            collapsed_skips,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Remediation {
    pub id: String,
    pub priority: u8,
    pub auto_fixable: bool,
    pub command: String,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FixResult {
    pub fix_id: String,
    pub applied: bool,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DoctorReportV2 {
    pub schema_version: u32,
    pub ok: bool,
    pub status: DoctorOverallStatus,
    pub elapsed_ms: u64,
    pub cli_version: String,
    pub host: HostInfo,
    pub summary: CheckCounts,
    pub sections: Vec<DoctorSection>,
    pub remediations: Vec<Remediation>,
    pub fixes_applied: Vec<FixResult>,
}

impl DoctorReportV2 {
    /// Recomputes `schema_version`, `summary`, `ok`, and `status` from `sections`.
    pub fn finalize(&mut self) {
        self.schema_version = DOCTOR_SCHEMA_VERSION;
        self.summary = CheckCounts::from_sections(&self.sections);
        self.ok = self.summary.failed == 0;
        self.status = if self.summary.failed > 0 {
            DoctorOverallStatus::Error
        } else if self.summary.warned > 0 {
            DoctorOverallStatus::Degraded
        } else {
            DoctorOverallStatus::Ready
        };
    }
}

#[derive(Debug, Clone, Default)]
pub struct DoctorOptions {
    pub coordinator_override: Option<String>,
    pub tls_ca_cert_override: Option<PathBuf>,
    pub auth_token_file_override: Option<PathBuf>,
    pub json: bool,
    pub dir: Option<PathBuf>,
    pub dir_is_explicit: bool,
    pub fix: bool,
    pub verbose: bool,
    pub color: super::render::ColorMode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirProbeResult {
    pub checked_path: PathBuf,
    pub writable: bool,
    pub free_bytes: Option<u64>,
    pub error: Option<String>,
}

/// Returns `true` when `key` holds a secret value that must be redacted in diagnostics.
pub fn should_redact_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    if upper == "SHARDC_ALLOW_INSECURE_HTTP_TOKEN"
        || upper.ends_with("_TOKEN_FILE")
        || upper.ends_with("_TOKEN_SSM_PARAM")
    {
        return false;
    }
    upper.contains("SECRET")
        || upper.contains("PASSWORD")
        || upper.contains("TOKEN")
        || upper.contains("PASS")
        || upper.contains("CRED")
        || upper.contains("ACCESS_KEY")
}

/// Redacts `value` to `"<redacted>"` when `should_redact_env_key(key)` is true.
pub fn redact_env_value(key: &str, value: &str) -> String {
    if should_redact_env_key(key) {
        "<redacted>".to_string()
    } else {
        value.to_string()
    }
}

/// Collects and sorts all `SHARDC_*` variables from an arbitrary iterator, redacting secrets.
pub fn collect_redacted_shardc_env_overrides_from(
    vars: impl Iterator<Item = (String, String)>,
) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = vars
        .filter(|(k, _)| k.starts_with("SHARDC_"))
        .map(|(k, v)| {
            let redacted = redact_env_value(&k, &v);
            (k, redacted)
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// Collects all `SHARDC_*` process environment variables sorted by name with secrets redacted.
pub fn collect_redacted_shardc_env_overrides() -> Vec<(String, String)> {
    collect_redacted_shardc_env_overrides_from(std::env::vars())
}

/// Returns `true` when `cli_ver` parses to a strictly smaller `(major, minor, patch)` tuple
/// than `coord_ver`. Returns `false` if either version cannot be parsed.
pub fn is_cli_older_than(cli_ver: &str, coord_ver: &str) -> bool {
    crate::version::is_version_older_than(cli_ver, coord_ver)
}

/// Strictly read-only writability and free-space probe for `path`.
///
/// Never creates directories or files. If `path` does not exist yet, walks up `.parent()`
/// to the nearest existing ancestor directory and queries `libc::access` + `libc::statvfs`.
pub fn probe_dir_writable_and_free_bytes(path: &Path) -> DirProbeResult {
    let abs_path = if path.is_relative() {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    } else {
        path.to_path_buf()
    };

    // If the target path itself exists and is NOT a directory, fail immediately.
    if let Ok(meta) = std::fs::metadata(&abs_path)
        && !meta.is_dir()
    {
        return DirProbeResult {
            checked_path: abs_path,
            writable: false,
            free_bytes: None,
            error: Some("path exists and is not a directory".to_string()),
        };
    }

    let mut cur: Option<&Path> = Some(abs_path.as_path());
    let target_dir = loop {
        match cur {
            Some(candidate) => {
                if std::fs::metadata(candidate).is_ok_and(|m| m.is_dir()) {
                    break candidate.to_path_buf();
                }
                cur = candidate.parent();
            }
            None => {
                return DirProbeResult {
                    checked_path: abs_path,
                    writable: false,
                    free_bytes: None,
                    error: Some("no existing ancestor directory found".to_string()),
                };
            }
        }
    };

    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let Ok(c_path) = CString::new(target_dir.as_os_str().as_bytes()) else {
            return DirProbeResult {
                checked_path: target_dir,
                writable: false,
                free_bytes: None,
                error: Some("directory path contains interior NUL byte".to_string()),
            };
        };

        let writable = unsafe { libc::access(c_path.as_ptr(), libc::W_OK | libc::X_OK) == 0 };
        let mut err_msg = if writable {
            None
        } else {
            Some(format!(
                "directory is not writable: {}",
                std::io::Error::last_os_error()
            ))
        };

        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        #[allow(clippy::useless_conversion)]
        let free_bytes = if unsafe { libc::statvfs(c_path.as_ptr(), &mut st) } == 0 {
            Some(u64::from(st.f_bavail).saturating_mul(u64::from(st.f_frsize)))
        } else {
            let stat_err = std::io::Error::last_os_error();
            if err_msg.is_none() {
                err_msg = Some(format!("statvfs failed: {stat_err}"));
            }
            None
        };

        DirProbeResult {
            checked_path: target_dir,
            writable,
            free_bytes,
            error: err_msg,
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, FILE_ADD_FILE, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE,
            FILE_SHARE_READ, FILE_SHARE_WRITE, GetDiskFreeSpaceExW, OPEN_EXISTING,
        };

        let mut wide: Vec<u16> = target_dir.as_os_str().encode_wide().collect();
        if wide.contains(&0) {
            return DirProbeResult {
                checked_path: target_dir,
                writable: false,
                free_bytes: None,
                error: Some("directory path contains interior NUL byte".to_string()),
            };
        }
        wide.push(0);

        // SAFETY: `wide` is a NUL-terminated UTF-16 path; `CreateFileW` opens an existing
        // directory handle with `FILE_ADD_FILE` access (read-only probe, creates zero files).
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_ADD_FILE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                std::ptr::null_mut(),
            )
        };
        let (writable, mut err_msg) = if !handle.is_null() && handle != INVALID_HANDLE_VALUE {
            // SAFETY: `handle` is a valid Win32 handle returned by `CreateFileW`.
            unsafe {
                CloseHandle(handle);
            }
            (true, None)
        } else {
            (
                false,
                Some(format!(
                    "directory is not writable: {}",
                    std::io::Error::last_os_error()
                )),
            )
        };

        let mut free_bytes_avail: u64 = 0;
        // SAFETY: `wide` is a NUL-terminated UTF-16 path and `free_bytes_avail` is stack-allocated.
        let free_bytes = if unsafe {
            GetDiskFreeSpaceExW(
                wide.as_ptr(),
                &mut free_bytes_avail,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        } != 0
        {
            Some(free_bytes_avail)
        } else {
            let space_err = std::io::Error::last_os_error();
            if err_msg.is_none() {
                err_msg = Some(format!("GetDiskFreeSpaceExW failed: {space_err}"));
            }
            None
        };

        DirProbeResult {
            checked_path: target_dir,
            writable,
            free_bytes,
            error: err_msg,
        }
    }

    #[cfg(not(any(unix, windows)))]
    {
        DirProbeResult {
            checked_path: target_dir,
            writable: false,
            free_bytes: None,
            error: Some("directory probe is only implemented on unix and windows".to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_secret_shardc_env_vars_and_keeps_safe_flags() {
        let input = vec![
            (
                "SHARDC_AUTH_TOKEN".to_string(),
                "sc_live_super_secret".to_string(),
            ),
            (
                "SHARDC_COORDINATOR_S3_SECRET_ACCESS_KEY".to_string(),
                "aws-secret".to_string(),
            ),
            (
                "SHARDC_WORKER_ACCESS_KEY_ID".to_string(),
                "AKIA12345".to_string(),
            ),
            ("SHARDC_PROXY_PASSWORD".to_string(), "hunter2".to_string()),
            ("SHARDC_DB_PASS".to_string(), "p@ss".to_string()),
            ("SHARDC_CLOUD_CRED".to_string(), "cred".to_string()),
            (
                "SHARDC_AUTH_TOKEN_FILE".to_string(),
                "/home/user/.config/shardc/token".to_string(),
            ),
            (
                "SHARDC_WORKER_AUTH_TOKEN_SSM_PARAM".to_string(),
                "/shardc/worker/token".to_string(),
            ),
            (
                "SHARDC_ALLOW_INSECURE_HTTP_TOKEN".to_string(),
                "1".to_string(),
            ),
            (
                "SHARDC_COORDINATOR".to_string(),
                "https://coord.example:9876".to_string(),
            ),
            ("SHARDC_DISABLE".to_string(), "1".to_string()),
            ("RUSTC_WRAPPER".to_string(), "shardc".to_string()),
        ];

        let collected = collect_redacted_shardc_env_overrides_from(input.into_iter());
        let map: std::collections::BTreeMap<String, String> = collected.into_iter().collect();

        assert!(!map.contains_key("RUSTC_WRAPPER"));
        assert_eq!(
            map.get("SHARDC_AUTH_TOKEN").map(String::as_str),
            Some("<redacted>")
        );
        assert_eq!(
            map.get("SHARDC_COORDINATOR_S3_SECRET_ACCESS_KEY")
                .map(String::as_str),
            Some("<redacted>")
        );
        assert_eq!(
            map.get("SHARDC_WORKER_ACCESS_KEY_ID").map(String::as_str),
            Some("<redacted>")
        );
        assert_eq!(
            map.get("SHARDC_PROXY_PASSWORD").map(String::as_str),
            Some("<redacted>")
        );
        assert_eq!(
            map.get("SHARDC_DB_PASS").map(String::as_str),
            Some("<redacted>")
        );
        assert_eq!(
            map.get("SHARDC_CLOUD_CRED").map(String::as_str),
            Some("<redacted>")
        );

        assert_eq!(
            map.get("SHARDC_AUTH_TOKEN_FILE").map(String::as_str),
            Some("/home/user/.config/shardc/token")
        );
        assert_eq!(
            map.get("SHARDC_WORKER_AUTH_TOKEN_SSM_PARAM")
                .map(String::as_str),
            Some("/shardc/worker/token")
        );
        assert_eq!(
            map.get("SHARDC_ALLOW_INSECURE_HTTP_TOKEN")
                .map(String::as_str),
            Some("1")
        );
        assert_eq!(
            map.get("SHARDC_COORDINATOR").map(String::as_str),
            Some("https://coord.example:9876")
        );
        assert_eq!(map.get("SHARDC_DISABLE").map(String::as_str), Some("1"));
    }

    #[test]
    fn probe_dir_writable_and_free_bytes_walks_to_ancestor() {
        let tmp = tempfile::tempdir().unwrap();
        let nested_missing = tmp.path().join("does").join("not").join("exist");
        assert!(!tmp.path().join("does").exists());

        let res = probe_dir_writable_and_free_bytes(&nested_missing);
        assert_eq!(res.checked_path, tmp.path());
        assert!(res.writable, "expected writable ancestor: {res:?}");
        assert!(res.free_bytes.is_some(), "expected free_bytes: {res:?}");
        assert!(res.error.is_none(), "expected no error: {res:?}");
        // Must remain strictly read-only.
        assert!(!tmp.path().join("does").exists());

        // Non-directory path must fail without walking past the file.
        let file_path = tmp.path().join("not-a-dir");
        std::fs::write(&file_path, b"hi").unwrap();
        let file_res = probe_dir_writable_and_free_bytes(&file_path);
        assert!(!file_res.writable);
        assert!(file_res.error.is_some());
    }

    #[test]
    fn probe_dir_writable_and_free_bytes_reports_writable_tempdir_and_free_bytes() {
        let tmp = tempfile::tempdir().unwrap();
        let res = probe_dir_writable_and_free_bytes(tmp.path());
        assert_eq!(res.checked_path, tmp.path());
        assert!(res.writable, "expected writable tempdir: {res:?}");
        assert!(
            res.free_bytes.is_some_and(|b| b > 0),
            "expected positive free_bytes: {res:?}"
        );
        assert!(res.error.is_none(), "expected no error: {res:?}");
    }

    #[test]
    fn is_cli_older_than_compares_semver_tuples() {
        assert!(is_cli_older_than("0.1.0", "0.2.0"));
        assert!(is_cli_older_than("0.1.0", "0.1.1"));
        assert!(is_cli_older_than("v0.1.0-rc1", "0.2.0"));
        assert!(!is_cli_older_than("0.2.0", "0.2.0"));
        assert!(!is_cli_older_than("0.3.0", "0.2.0"));
        assert!(!is_cli_older_than("bad", "0.2.0"));
        assert!(!is_cli_older_than("0.1.0", "bad"));
    }

    #[test]
    fn section_status_and_report_finalize_follow_precedence() {
        let mk_check = |id: &str, status: CheckStatus| DoctorCheckV2 {
            id: id.to_string(),
            label: id.to_string(),
            status,
            primary: "ok".to_string(),
            meta: None,
            detail: None,
            fix_id: None,
        };
        assert_eq!(DoctorSection::compute_status(&[]), CheckStatus::Skip);
        assert_eq!(
            DoctorSection::compute_status(&[mk_check("a", CheckStatus::Skip)]),
            CheckStatus::Skip
        );
        assert_eq!(
            DoctorSection::compute_status(&[
                mk_check("a", CheckStatus::Skip),
                mk_check("b", CheckStatus::Pass)
            ]),
            CheckStatus::Pass
        );
        assert_eq!(
            DoctorSection::compute_status(&[
                mk_check("a", CheckStatus::Pass),
                mk_check("b", CheckStatus::Warn)
            ]),
            CheckStatus::Warn
        );
        assert_eq!(
            DoctorSection::compute_status(&[
                mk_check("a", CheckStatus::Warn),
                mk_check("b", CheckStatus::Fail)
            ]),
            CheckStatus::Fail
        );

        let sec = DoctorSection::new(
            "setup",
            "Setup",
            None,
            vec![
                mk_check("setup.a", CheckStatus::Pass),
                mk_check("setup.b", CheckStatus::Warn),
            ],
            None,
        );
        let mut report = DoctorReportV2 {
            schema_version: 0,
            ok: false,
            status: DoctorOverallStatus::Ready,
            elapsed_ms: 5,
            cli_version: "0.1.0".to_string(),
            host: HostInfo {
                rustc_release: None,
                commit_hash: None,
                host_triple: None,
                os: "linux".to_string(),
                glibc_version: None,
            },
            summary: CheckCounts::default(),
            sections: vec![sec],
            remediations: Vec::new(),
            fixes_applied: Vec::new(),
        };
        report.finalize();
        assert_eq!(report.schema_version, DOCTOR_SCHEMA_VERSION);
        assert!(report.ok);
        assert_eq!(report.status, DoctorOverallStatus::Degraded);
        assert_eq!(report.summary.passed, 1);
        assert_eq!(report.summary.warned, 1);
        assert_eq!(report.summary.failed, 0);
    }
}
