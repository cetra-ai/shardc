use std::collections::HashSet;

pub const DOCTEST_MANIFEST_SCHEMA_VERSION: u32 = 1;
pub const DOCTEST_MANIFEST_FILENAME: &str = "doctest-manifest.json";
pub const DOCTEST_OUTPUT_SUBDIR: &str = "doctests";
pub const DOCTEST_CAPTURE_BIN_NAME: &str = "shardc-doctest-capture";
pub const ENV_DOCTEST_CAPTURE_DIR: &str = "SHARDC_DOCTEST_CAPTURE_DIR";
pub const MAX_CAPTURED_DOCTEST_BINS: usize = 512;
pub const MAX_CAPTURED_DOCTEST_BIN_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_CAPTURED_DOCTEST_TOTAL_BYTES: u64 = 1024 * 1024 * 1024;
pub const UNMERGED_SHOULD_PANIC_FALLBACK_REASON: &str = "unmerged_should_panic_doctest";

/// Arg-free manifest written by the host worker into `emit/doctest-manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DoctestManifest {
    pub schema_version: u32,
    pub executables: Vec<DoctestExecutableEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DoctestExecutableEntry {
    /// Strict canonical relative path: `doctests/<index>/rust_out`.
    pub rel_path: String,
    /// `true` for rustdoc merged `libtest` runner binaries; `false` for standalone binaries.
    pub is_merged: bool,
    /// Lowercase 64-hex-char BLAKE3 digest of the executable bytes.
    pub digest: String,
}

/// Validates a `DoctestManifest`:
/// - `schema_version == DOCTEST_MANIFEST_SCHEMA_VERSION`
/// - `executables.len() <= MAX_CAPTURED_DOCTEST_BINS`
/// - Every `rel_path` strictly matches `doctests/<decimal_index>/rust_out` (with no leading zeros
///   except `"0"`, unique across entries)
/// - Every `digest` passes `crate::cas::CasStore::validate_digest(&entry.digest)` (strict 64-char
///   lowercase hex).
pub fn validate_doctest_manifest(manifest: &DoctestManifest) -> Result<(), String> {
    if manifest.schema_version != DOCTEST_MANIFEST_SCHEMA_VERSION {
        return Err(format!(
            "unsupported doctest manifest schema_version: {} (expected {})",
            manifest.schema_version, DOCTEST_MANIFEST_SCHEMA_VERSION
        ));
    }
    if manifest.executables.len() > MAX_CAPTURED_DOCTEST_BINS {
        return Err(format!(
            "doctest manifest executable count {} exceeds max {}",
            manifest.executables.len(),
            MAX_CAPTURED_DOCTEST_BINS
        ));
    }
    let mut seen_paths = HashSet::with_capacity(manifest.executables.len());
    for entry in &manifest.executables {
        let Some(rest) = entry
            .rel_path
            .strip_prefix("doctests/")
            .and_then(|s| s.strip_suffix("/rust_out"))
        else {
            return Err(format!("invalid doctest rel_path: {:?}", entry.rel_path));
        };
        if rest.is_empty()
            || !rest.bytes().all(|b| b.is_ascii_digit())
            || (rest.len() > 1 && rest.starts_with('0'))
            || rest.parse::<u32>().is_err()
        {
            return Err(format!("invalid doctest rel_path: {:?}", entry.rel_path));
        }
        if !seen_paths.insert(entry.rel_path.as_str()) {
            return Err(format!("duplicate doctest rel_path: {:?}", entry.rel_path));
        }
        crate::cas::CasStore::validate_digest(&entry.digest)
            .map_err(|e| format!("invalid doctest digest for {:?}: {e}", entry.rel_path))?;
    }
    Ok(())
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// Host-side detection of whether a validated ELF/Mach-O doctest executable is a rustdoc
/// merged `libtest` runner by checking for both hardcoded runner string markers in `.rodata`
/// (`RUSTDOC_DOCTEST_BIN_PATH` and `No rustdoc doctest environment variable provided`).
/// Empirically verified across Rust 1.88–1.100 even under `-C strip=symbols`.
pub fn binary_bytes_indicate_merged_doctest(bytes: &[u8]) -> bool {
    contains_subslice(bytes, b"RUSTDOC_DOCTEST_BIN_PATH")
        && contains_subslice(bytes, b"No rustdoc doctest environment variable provided")
}

fn stream_indicates_unmerged_should_panic(s: &str) -> bool {
    s.contains("Test executable succeeded, but it's marked") && s.contains("should_panic")
}

/// Returns `true` if `stdout` or `stderr` contains rustdoc's unmerged `should_panic` failure marker
/// (`Test executable succeeded, but it's marked` + `should_panic`).
pub fn output_indicates_unmerged_should_panic(stdout: &[u8], stderr: &[u8]) -> bool {
    let stdout_str = String::from_utf8_lossy(stdout);
    let stderr_str = String::from_utf8_lossy(stderr);
    stream_indicates_unmerged_should_panic(&stdout_str)
        || stream_indicates_unmerged_should_panic(&stderr_str)
}

fn stream_indicates_merge_doctests_error(s: &str) -> bool {
    s.contains("Unrecognized option: 'merge-doctests'")
        || s.contains("could not merge")
        || s.contains("cannot be merged")
        || s.contains("failed to merge doctests")
}

/// Returns `true` if `stdout` or `stderr` indicates `--merge-doctests=yes` failed due to
/// an unmergeable doctest or an older rustdoc (< 1.95) not recognizing `--merge-doctests`.
pub fn output_indicates_merge_doctests_error(stdout: &[u8], stderr: &[u8]) -> bool {
    let stdout_str = String::from_utf8_lossy(stdout);
    let stderr_str = String::from_utf8_lossy(stderr);
    stream_indicates_merge_doctests_error(&stdout_str)
        || stream_indicates_merge_doctests_error(&stderr_str)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_digest(fill: char) -> String {
        std::iter::repeat_n(fill, 64).collect()
    }

    #[test]
    fn manifest_validation_binary_marker_and_error_detectors() {
        let zero_exe = DoctestManifest {
            schema_version: DOCTEST_MANIFEST_SCHEMA_VERSION,
            executables: Vec::new(),
        };
        assert!(validate_doctest_manifest(&zero_exe).is_ok());

        let n_exe = DoctestManifest {
            schema_version: DOCTEST_MANIFEST_SCHEMA_VERSION,
            executables: vec![
                DoctestExecutableEntry {
                    rel_path: "doctests/0/rust_out".to_string(),
                    is_merged: true,
                    digest: valid_digest('a'),
                },
                DoctestExecutableEntry {
                    rel_path: "doctests/1/rust_out".to_string(),
                    is_merged: false,
                    digest: valid_digest('0'),
                },
                DoctestExecutableEntry {
                    rel_path: "doctests/12/rust_out".to_string(),
                    is_merged: false,
                    digest: valid_digest('f'),
                },
            ],
        };
        assert!(validate_doctest_manifest(&n_exe).is_ok());

        // Bad schema version.
        let mut bad_schema = zero_exe.clone();
        bad_schema.schema_version = 2;
        assert!(validate_doctest_manifest(&bad_schema).is_err());

        // Over-cap executables.
        let over_cap = DoctestManifest {
            schema_version: DOCTEST_MANIFEST_SCHEMA_VERSION,
            executables: (0..=MAX_CAPTURED_DOCTEST_BINS)
                .map(|i| DoctestExecutableEntry {
                    rel_path: format!("doctests/{i}/rust_out"),
                    is_merged: false,
                    digest: valid_digest('b'),
                })
                .collect(),
        };
        assert!(validate_doctest_manifest(&over_cap).is_err());

        // Traversal, bad paths, leading zero, plus sign, non-digit.
        for bad_path in [
            "../doctests/0/rust_out",
            "doctests/../rust_out",
            "doctests/01/rust_out",
            "doctests/+1/rust_out",
            "doctests/abc/rust_out",
            "doctests//rust_out",
            "doctests/0/other",
            "other/0/rust_out",
            "doctests/0/rust_out/extra",
        ] {
            let m = DoctestManifest {
                schema_version: DOCTEST_MANIFEST_SCHEMA_VERSION,
                executables: vec![DoctestExecutableEntry {
                    rel_path: bad_path.to_string(),
                    is_merged: false,
                    digest: valid_digest('a'),
                }],
            };
            assert!(
                validate_doctest_manifest(&m).is_err(),
                "expected bad path {bad_path:?} to be rejected"
            );
        }

        // Duplicate rel_path.
        let dup = DoctestManifest {
            schema_version: DOCTEST_MANIFEST_SCHEMA_VERSION,
            executables: vec![
                DoctestExecutableEntry {
                    rel_path: "doctests/0/rust_out".to_string(),
                    is_merged: false,
                    digest: valid_digest('a'),
                },
                DoctestExecutableEntry {
                    rel_path: "doctests/0/rust_out".to_string(),
                    is_merged: true,
                    digest: valid_digest('b'),
                },
            ],
        };
        assert!(validate_doctest_manifest(&dup).is_err());

        // Uppercase hex digest rejected.
        let upper_digest = DoctestManifest {
            schema_version: DOCTEST_MANIFEST_SCHEMA_VERSION,
            executables: vec![DoctestExecutableEntry {
                rel_path: "doctests/0/rust_out".to_string(),
                is_merged: false,
                digest: valid_digest('A'),
            }],
        };
        assert!(validate_doctest_manifest(&upper_digest).is_err());

        // Binary marker detection requires BOTH markers.
        assert!(!binary_bytes_indicate_merged_doctest(b""));
        assert!(!binary_bytes_indicate_merged_doctest(
            b"...RUSTDOC_DOCTEST_BIN_PATH..."
        ));
        assert!(!binary_bytes_indicate_merged_doctest(
            b"...No rustdoc doctest environment variable provided..."
        ));
        assert!(binary_bytes_indicate_merged_doctest(
            b"\x7fELF...RUSTDOC_DOCTEST_BIN_PATH...\0...No rustdoc doctest environment variable provided..."
        ));

        // Unmerged should_panic detection.
        assert!(!output_indicates_unmerged_should_panic(
            b"Test executable succeeded, but it's marked",
            b"normal failure",
        ));
        assert!(output_indicates_unmerged_should_panic(
            b"Test executable succeeded, but it's marked `should_panic`",
            b"",
        ));
        assert!(output_indicates_unmerged_should_panic(
            b"",
            b"error: Test executable succeeded, but it's marked `should_panic`\n",
        ));

        // Merge doctests error detection.
        assert!(!output_indicates_merge_doctests_error(
            b"test result: ok",
            b"warning: unused variable",
        ));
        assert!(output_indicates_merge_doctests_error(
            b"",
            b"error: Unrecognized option: 'merge-doctests'",
        ));
        assert!(output_indicates_merge_doctests_error(
            b"warning: doctest could not merge due to edition",
            b"",
        ));
        assert!(output_indicates_merge_doctests_error(
            b"",
            b"doctests cannot be merged",
        ));
        assert!(output_indicates_merge_doctests_error(
            b"failed to merge doctests",
            b"",
        ));
    }
}
