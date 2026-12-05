use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::Context;

use crate::proto::{GlibcVersion, ToolchainInfo};

#[derive(Debug, Clone)]
pub struct DiscoveredToolchain {
    pub info: ToolchainInfo,
    pub rustc_bin: PathBuf,
}

/// Parses `rustc -vV` output into
/// `(release, commit_hash, commit_date, host_triple, llvm_version)`.
/// Returns `None` if any required field is missing/empty or `commit_hash == "unknown"`.
pub fn parse_rustc_vv(output: &str) -> Option<(String, String, String, String, String)> {
    let mut release = None;
    let mut commit_hash = None;
    let mut commit_date = None;
    let mut host_triple = None;
    let mut llvm_version = None;

    for line in output.lines() {
        let Some((key, val)) = line.trim().split_once(':') else {
            continue;
        };
        let key = key.trim();
        let val = val.trim();
        if val.is_empty() {
            continue;
        }
        match key {
            "release" => release = Some(val.to_string()),
            "commit-hash" => commit_hash = Some(val.to_string()),
            "commit-date" => commit_date = Some(val.to_string()),
            "host" => host_triple = Some(val.to_string()),
            "LLVM version" => llvm_version = Some(val.to_string()),
            _ => {}
        }
    }

    let commit_hash = commit_hash?;
    if commit_hash == "unknown" {
        return None;
    }

    Some((
        release?,
        commit_hash,
        commit_date?,
        host_triple?,
        llvm_version?,
    ))
}

/// Probes a `rustc` binary with `-vV` and `--print sysroot` to resolve its direct
/// `<sysroot>/bin/rustc` binary, setting `target_triples = vec![host_triple]`.
pub fn probe_rustc_binary(rustc_bin: &Path) -> anyhow::Result<Option<DiscoveredToolchain>> {
    let vv_out = Command::new(rustc_bin)
        .arg("-vV")
        .output()
        .with_context(|| format!("failed to execute {} -vV", rustc_bin.display()))?;
    if !vv_out.status.success() {
        return Ok(None);
    }
    let vv_str = String::from_utf8_lossy(&vv_out.stdout);
    let Some((rustc_release, commit_hash, commit_date, host_triple, llvm_version)) =
        parse_rustc_vv(&vv_str)
    else {
        return Ok(None);
    };

    let sysroot_out = Command::new(rustc_bin)
        .args(["--print", "sysroot"])
        .output()
        .with_context(|| {
            format!(
                "failed to execute {} --print sysroot",
                rustc_bin.display()
            )
        })?;

    let direct_bin = if sysroot_out.status.success() {
        let sysroot = String::from_utf8_lossy(&sysroot_out.stdout)
            .trim()
            .to_string();
        if !sysroot.is_empty() {
            let candidate = PathBuf::from(&sysroot).join("bin").join("rustc");
            if candidate.is_file() {
                candidate
            } else {
                rustc_bin.to_path_buf()
            }
        } else {
            rustc_bin.to_path_buf()
        }
    } else {
        rustc_bin.to_path_buf()
    };

    Ok(Some(DiscoveredToolchain {
        info: ToolchainInfo {
            rustc_release,
            commit_hash,
            commit_date,
            host_triple: host_triple.clone(),
            llvm_version,
            target_triples: vec![host_triple],
        },
        rustc_bin: direct_bin,
    }))
}

type ToolchainDedupKey = (String, String, String, String);

fn merge_discovered_toolchain(
    list: &mut Vec<DiscoveredToolchain>,
    index: &mut HashMap<ToolchainDedupKey, usize>,
    tc: DiscoveredToolchain,
) {
    let key = (
        tc.info.rustc_release.clone(),
        tc.info.commit_hash.clone(),
        tc.info.host_triple.clone(),
        tc.info.llvm_version.clone(),
    );
    if let Some(&idx) = index.get(&key) {
        let existing = &mut list[idx].info.target_triples;
        for triple in tc.info.target_triples {
            if !existing.contains(&triple) {
                existing.push(triple);
            }
        }
    } else {
        let idx = list.len();
        index.insert(key, idx);
        list.push(tc);
    }
}

/// Discovers installed `rustup` toolchains (direct `<sysroot>/bin/rustc`, never the rustup proxy)
/// plus `rustc` on `PATH`, deduplicating by `(rustc_release, commit_hash, host_triple, llvm_version)`.
pub fn discover_toolchains() -> Vec<DiscoveredToolchain> {
    let mut toolchains = Vec::new();
    let mut index = HashMap::new();

    if let Ok(list_out) = Command::new("rustup").args(["toolchain", "list"]).output()
        && list_out.status.success()
    {
        let stdout = String::from_utf8_lossy(&list_out.stdout);
        for line in stdout.lines() {
            if line.contains("no installed toolchains") {
                continue;
            }
            let Some(tc_name) = line.split_whitespace().next() else {
                continue;
            };
            let Ok(which_out) = Command::new("rustup")
                .args(["which", "--toolchain", tc_name, "rustc"])
                .output()
            else {
                continue;
            };
            if !which_out.status.success() {
                continue;
            }
            let bin_path_str = String::from_utf8_lossy(&which_out.stdout).trim().to_string();
            if bin_path_str.is_empty() {
                continue;
            }
            let Ok(Some(mut tc)) = probe_rustc_binary(Path::new(&bin_path_str)) else {
                continue;
            };
            if let Ok(targets_out) = Command::new("rustup")
                .args(["target", "list", "--installed", "--toolchain", tc_name])
                .output()
                && targets_out.status.success()
            {
                let installed: Vec<String> = String::from_utf8_lossy(&targets_out.stdout)
                    .lines()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .collect();
                if !installed.is_empty() {
                    tc.info.target_triples = installed;
                    if !tc.info.target_triples.contains(&tc.info.host_triple) {
                        tc.info.target_triples.push(tc.info.host_triple.clone());
                    }
                }
            }
            merge_discovered_toolchain(&mut toolchains, &mut index, tc);
        }
    }

    if let Ok(Some(tc)) = probe_rustc_binary(Path::new("rustc")) {
        merge_discovered_toolchain(&mut toolchains, &mut index, tc);
    }

    toolchains
}

fn parse_major_minor(token: &str) -> Option<GlibcVersion> {
    let (maj_str, rest) = token.split_once('.')?;
    if maj_str.is_empty() || !maj_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let min_str = rest.split('.').next()?;
    if min_str.is_empty() || !min_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let major = maj_str.parse::<u32>().ok()?;
    let minor = min_str.parse::<u32>().ok()?;
    Some(GlibcVersion { major, minor })
}

fn parse_getconf_glibc(output: &str) -> Option<GlibcVersion> {
    let mut parts = output.split_whitespace();
    let label = parts.next()?;
    if !label.eq_ignore_ascii_case("glibc") {
        return None;
    }
    let version = parts.next()?;
    parse_major_minor(version)
}

fn parse_ldd_glibc(output: &str) -> Option<GlibcVersion> {
    let line1 = output.lines().next()?.trim();
    let lower = line1.to_ascii_lowercase();
    if !lower.contains("gnu libc") && !lower.contains("glibc") {
        return None;
    }
    line1.split_whitespace().rev().find_map(parse_major_minor)
}

/// Probes host runtime glibc version via `getconf GNU_LIBC_VERSION` with `ldd --version`
/// fallback (only when line 1 explicitly identifies GNU libc / glibc; returns `None` on musl).
pub fn detect_glibc_version() -> Option<GlibcVersion> {
    if let Ok(out) = Command::new("getconf").arg("GNU_LIBC_VERSION").output()
        && out.status.success()
        && let Some(v) = parse_getconf_glibc(&String::from_utf8_lossy(&out.stdout))
    {
        return Some(v);
    }

    if let Ok(out) = Command::new("ldd").arg("--version").output() {
        let combined = if out.stdout.is_empty() {
            String::from_utf8_lossy(&out.stderr)
        } else {
            String::from_utf8_lossy(&out.stdout)
        };
        if let Some(v) = parse_ldd_glibc(&combined) {
            return Some(v);
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toolchain_parse_rustc_vv_stable_and_nightly() {
        let stable = "\
rustc 1.88.0 (6b00bc388 2025-06-23)
binary: rustc
commit-hash: 6b00bc3880198600130e1cf62b8f8a93494488cc
commit-date: 2025-06-23
host: x86_64-unknown-linux-gnu
release: 1.88.0
LLVM version: 20.1.5
";
        let parsed_stable = parse_rustc_vv(stable).expect("stable should parse");
        assert_eq!(
            parsed_stable,
            (
                "1.88.0".to_string(),
                "6b00bc3880198600130e1cf62b8f8a93494488cc".to_string(),
                "2025-06-23".to_string(),
                "x86_64-unknown-linux-gnu".to_string(),
                "20.1.5".to_string(),
            )
        );

        let nightly = "\
rustc 1.101.0-nightly (1c3a65069 2026-11-02)
binary: rustc
commit-hash: 1c3a6506966e21845b31de0b075d2527660db132
commit-date: 2026-11-02
host: x86_64-unknown-linux-gnu
release: 1.101.0-nightly
LLVM version: 23.1.5
";
        let parsed_nightly = parse_rustc_vv(nightly).expect("nightly should parse");
        assert_eq!(parsed_nightly.0, "1.101.0-nightly");
        assert_eq!(parsed_nightly.4, "23.1.5");

        let unknown_commit = nightly.replace(
            "1c3a6506966e21845b31de0b075d2527660db132",
            "unknown",
        );
        assert!(parse_rustc_vv(&unknown_commit).is_none());

        let missing_llvm = "\
rustc 1.88.0 (6b00bc388 2025-06-23)
binary: rustc
commit-hash: 6b00bc3880198600130e1cf62b8f8a93494488cc
commit-date: 2025-06-23
host: x86_64-unknown-linux-gnu
release: 1.88.0
";
        assert!(parse_rustc_vv(missing_llvm).is_none());

        // Verify glibc parsers including musl rejection.
        assert_eq!(
            parse_getconf_glibc("glibc 2.43\n"),
            Some(GlibcVersion {
                major: 2,
                minor: 43
            })
        );
        assert_eq!(
            parse_ldd_glibc("ldd (GNU libc) 2.43\nCopyright...\n"),
            Some(GlibcVersion {
                major: 2,
                minor: 43
            })
        );
        assert_eq!(
            parse_ldd_glibc("ldd (Ubuntu GLIBC 2.39-0ubuntu8.3) 2.39\n"),
            Some(GlibcVersion {
                major: 2,
                minor: 39
            })
        );
        assert_eq!(
            parse_ldd_glibc("musl libc (x86_64)\nVersion 1.2.5\n"),
            None
        );
    }

    #[test]
    fn toolchain_discover_finds_local_rustc() {
        let toolchains = discover_toolchains();
        assert!(
            !toolchains.is_empty(),
            "expected at least one local rustc toolchain"
        );
        for tc in &toolchains {
            assert!(
                tc.rustc_bin.is_file(),
                "rustc_bin {} must exist",
                tc.rustc_bin.display()
            );
            assert!(
                !tc.rustc_bin.to_string_lossy().contains(".cargo/bin/rustc"),
                "rustc_bin {} must be direct sysroot binary, not .cargo/bin/rustc",
                tc.rustc_bin.display()
            );
            assert_ne!(tc.info.commit_hash, "unknown");
            assert!(!tc.info.target_triples.is_empty());
        }

        let glibc = detect_glibc_version();
        assert!(
            glibc.is_some(),
            "expected glibc detection on Linux glibc host"
        );
    }
}
