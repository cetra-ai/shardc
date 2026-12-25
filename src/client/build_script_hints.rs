use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::path::Path;

use crate::client::build_script_cache::parse_relocatable_dep_root;
use crate::client::classify::lexical_normalize;
use crate::client::rewrite::rewrite_prefixes_with_attached_flags;
use crate::platform::canonicalize_clean;
use crate::stub::BuildScriptStubMetadata;

pub const SPECULATIVE_HINT_MIN_DURATION_MS: u64 = 2_000;
pub const MAX_LOCAL_BS_HINT_BYTES: usize = 256 * 1024;
pub const MAX_LOCAL_BS_HINTS_ROWS: u64 = 4_096;
pub const MAX_OUT_DIR_SCAN_ENTRIES: usize = 65_536;

/// Persisted directive hint for speculative `build.rs` overlap.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BuildScriptHintRecord {
    pub canonical_directives: Vec<String>,
    pub observed_duration_ms: u64,
    pub has_rs_files_in_out_dir: bool,
    pub poisoned: bool,
}

/// Result of parsing `build.rs` stdout for Cargo directives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirectiveParseOutcome {
    /// Ordered Cargo compilation/link/metadata directive lines (with `\r` stripped, original `cargo:` / `cargo::` prefix preserved; excludes `warning`, `rerun-if-changed`, `rerun-if-env-changed`).
    Ok(Vec<String>),
    /// Encountered `cargo::error=` or `cargo:error=`, malformed `cargo::` without `=`, or non-UTF-8 directive line.
    Disqualified(&'static str),
}

/// Parses raw `build.rs` stdout into ordered Cargo directives, disqualifying errors,
/// malformed `cargo::` lines, and non-UTF-8 directive lines.
pub fn parse_cargo_directives(stdout: &[u8]) -> DirectiveParseOutcome {
    let mut directives = Vec::new();
    for raw_line in stdout.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if !line.starts_with(b"cargo:") {
            continue;
        }
        let Ok(s) = std::str::from_utf8(line) else {
            return DirectiveParseOutcome::Disqualified("non_utf8_directive");
        };
        let key = if let Some(rest) = s.strip_prefix("cargo::") {
            let Some((k, _val)) = rest.split_once('=') else {
                return DirectiveParseOutcome::Disqualified("malformed_cargo_v2_directive");
            };
            k
        } else {
            let rest = s.strip_prefix("cargo:").expect("checked cargo: prefix");
            let Some((k, _val)) = rest.split_once('=') else {
                continue;
            };
            k
        };
        if key == "error" {
            return DirectiveParseOutcome::Disqualified("cargo_error_directive");
        }
        if matches!(key, "warning" | "rerun-if-changed" | "rerun-if-env-changed") {
            continue;
        }
        directives.push(s.to_string());
    }
    DirectiveParseOutcome::Ok(directives)
}

fn push_replacement_rule(
    rules: &mut Vec<(Vec<u8>, Vec<u8>)>,
    seen: &mut HashSet<(Vec<u8>, Vec<u8>)>,
    from: &Path,
    to: &str,
) {
    let from_lex = lexical_normalize(from);
    let to_bytes = to.as_bytes().to_vec();
    for cand in [
        from.as_os_str().as_encoded_bytes(),
        from_lex.as_os_str().as_encoded_bytes(),
    ] {
        if !cand.is_empty() && cand != b"/" {
            let pair = (cand.to_vec(), to_bytes.clone());
            if seen.insert(pair.clone()) {
                rules.push(pair);
            }
        }
    }
    if let Ok(canon) = canonicalize_clean(from) {
        let canon_bytes = canon.as_os_str().as_encoded_bytes();
        if !canon_bytes.is_empty() && canon_bytes != b"/" {
            let pair = (canon_bytes.to_vec(), to_bytes);
            if seen.insert(pair.clone()) {
                rules.push(pair);
            }
        }
    }
}

/// Canonicalizes `OUT_DIR`, `CARGO_MANIFEST_DIR`, and relocatable `DEP_*` roots inside
/// parsed Cargo directive lines to `/__shardc__/...` placeholders.
pub fn canonicalize_cargo_directives(
    directives: &[String],
    out_dir: &Path,
    manifest_dir: &Path,
    env: &HashMap<String, String>,
) -> Vec<String> {
    let mut rules: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut seen: HashSet<(Vec<u8>, Vec<u8>)> = HashSet::new();

    push_replacement_rule(&mut rules, &mut seen, out_dir, "/__shardc__/out");
    push_replacement_rule(&mut rules, &mut seen, manifest_dir, "/__shardc__/src");
    for (k, v) in env {
        if parse_relocatable_dep_root(k, v).is_some() {
            push_replacement_rule(
                &mut rules,
                &mut seen,
                Path::new(v),
                &format!("/__shardc__/dep/{k}"),
            );
        }
    }
    rules.sort_by(|a, b| (Reverse(a.0.len()), &a.1).cmp(&(Reverse(b.0.len()), &b.1)));
    let rule_refs: Vec<(&[u8], &[u8])> = rules
        .iter()
        .map(|(from, to)| (from.as_slice(), to.as_slice()))
        .collect();

    directives
        .iter()
        .map(|line| {
            let rewritten = rewrite_prefixes_with_attached_flags(line.as_bytes(), &rule_refs);
            String::from_utf8(rewritten)
                .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
        })
        .collect()
}

/// Materializes canonical `/__shardc__/...` placeholders in directive lines back to local
/// `out_dir`, `manifest_dir`, and `DEP_*` roots; returns `None` if any placeholder remains
/// or paths are non-UTF-8.
pub fn materialize_cargo_directives(
    canonical_directives: &[String],
    out_dir: &Path,
    manifest_dir: &Path,
    env: &HashMap<String, String>,
) -> Option<Vec<String>> {
    let out_dir_str = out_dir.to_str()?;
    let manifest_dir_str = manifest_dir.to_str()?;

    let mut rules: Vec<(Vec<u8>, Vec<u8>)> = vec![
        (b"/__shardc__/out".to_vec(), out_dir_str.as_bytes().to_vec()),
        (
            b"/__shardc__/src".to_vec(),
            manifest_dir_str.as_bytes().to_vec(),
        ),
    ];
    for (k, v) in env {
        if parse_relocatable_dep_root(k, v).is_some() {
            rules.push((
                format!("/__shardc__/dep/{k}").into_bytes(),
                v.as_bytes().to_vec(),
            ));
        }
    }
    rules.sort_by(|a, b| (Reverse(a.0.len()), &a.1).cmp(&(Reverse(b.0.len()), &b.1)));
    let rule_refs: Vec<(&[u8], &[u8])> = rules
        .iter()
        .map(|(from, to)| (from.as_slice(), to.as_slice()))
        .collect();

    let mut materialized = Vec::with_capacity(canonical_directives.len());
    for line in canonical_directives {
        let rewritten = rewrite_prefixes_with_attached_flags(line.as_bytes(), &rule_refs);
        let s = String::from_utf8(rewritten).ok()?;
        if s.contains("/__shardc__/") {
            return None;
        }
        materialized.push(s);
    }
    Some(materialized)
}

/// Returns `true` iff predicted and actual canonical directive lists match verbatim in order.
pub fn directives_match_verbatim(
    predicted_canonical: &[String],
    actual_canonical: &[String],
) -> bool {
    predicted_canonical == actual_canonical
}

fn write_u32(h: &mut blake3::Hasher, v: u32) {
    h.update(&v.to_le_bytes());
}

fn write_str_u32(h: &mut blake3::Hasher, s: &str) {
    let len = u32::try_from(s.len()).unwrap_or(u32::MAX);
    write_u32(h, len);
    h.update(s.as_bytes());
}

fn is_base_build_affecting_env_key(key: &str) -> bool {
    key == "JEMALLOC_OVERRIDE"
        || key.starts_with("JEMALLOC_SYS_WITH_")
        || key == "LDFLAGS"
        || key == "CPPFLAGS"
}

fn is_build_affecting_env_key(key: &str, target_prefix: Option<&str>) -> bool {
    if is_base_build_affecting_env_key(key) {
        return true;
    }
    if let Some(prefix) = target_prefix
        && let Some(rest) = key.strip_prefix(prefix)
    {
        return is_base_build_affecting_env_key(rest);
    }
    false
}

/// Computes the domain-separated BLAKE3 hint lookup key for a build script invocation.
pub fn compute_hint_key(meta: &BuildScriptStubMetadata, env: &HashMap<String, String>) -> String {
    let mut hasher = blake3::Hasher::new();
    write_str_u32(&mut hasher, "shardc-bs-hint-v1");
    write_str_u32(&mut hasher, &meta.crate_name);
    write_str_u32(&mut hasher, &meta.crate_version);
    write_str_u32(&mut hasher, &meta.build_script_compile_digest);
    write_str_u32(&mut hasher, &meta.package_sha256);
    write_str_u32(&mut hasher, &meta.host_triple);

    let target = env.get("TARGET").map(String::as_str).unwrap_or("");
    write_str_u32(&mut hasher, target);
    write_str_u32(
        &mut hasher,
        env.get("PROFILE").map(String::as_str).unwrap_or(""),
    );
    write_str_u32(
        &mut hasher,
        env.get("OPT_LEVEL").map(String::as_str).unwrap_or(""),
    );

    let mut features: Vec<&str> = env
        .keys()
        .filter(|k| k.starts_with("CARGO_FEATURE_"))
        .map(String::as_str)
        .collect();
    features.sort_unstable();
    write_u32(&mut hasher, u32::try_from(features.len()).unwrap_or(u32::MAX));
    for feat in features {
        write_str_u32(&mut hasher, feat);
    }

    let target_prefix =
        (!target.is_empty()).then(|| format!("{}_", target.to_uppercase().replace('-', "_")));
    let mut build_env: Vec<(&str, &str)> = env
        .iter()
        .filter(|(k, _)| is_build_affecting_env_key(k, target_prefix.as_deref()))
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    build_env.sort_unstable();
    write_u32(
        &mut hasher,
        u32::try_from(build_env.len()).unwrap_or(u32::MAX),
    );
    for (k, v) in build_env {
        write_str_u32(&mut hasher, k);
        write_str_u32(&mut hasher, v);
    }

    hasher.finalize().to_hex().to_string()
}

/// Conservatively scans `out_dir` (without following symlinks, bounded by
/// `MAX_OUT_DIR_SCAN_ENTRIES`) and returns `true` if any `.rs` file is present or if the
/// scan hits the cap or an I/O error.
pub fn out_dir_contains_rs_files(out_dir: &Path) -> bool {
    let mut stack = vec![out_dir.to_path_buf()];
    let mut seen = 0usize;
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            return true;
        };
        for entry_res in rd {
            let Ok(entry) = entry_res else {
                return true;
            };
            seen += 1;
            if seen > MAX_OUT_DIR_SCAN_ENTRIES {
                return true;
            }
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                return true;
            };
            let ft = meta.file_type();
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file()
                && path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("rs"))
            {
                return true;
            }
        }
    }
    false
}

/// Returns a strict version/target/feature-whitelisted Day-0 speculative directive seed
/// for `tikv-jemalloc-sys` `0.6.*` / `0.7.*` on Linux `x86_64` / `aarch64`, or `None` if
/// any unrecognized feature, target, or override env var is present.
pub fn day0_tikv_jemalloc_sys_seed(
    crate_name: &str,
    crate_version: &str,
    env: &HashMap<String, String>,
) -> Option<BuildScriptHintRecord> {
    if crate_name != "tikv-jemalloc-sys" && crate_name != "tikv_jemalloc_sys" {
        return None;
    }
    let target = env.get("TARGET")?.as_str();
    if !matches!(
        target,
        "x86_64-unknown-linux-gnu"
            | "aarch64-unknown-linux-gnu"
            | "x86_64-unknown-linux-musl"
            | "aarch64-unknown-linux-musl"
    ) {
        return None;
    }

    let is_0_6 = crate_version.starts_with("0.6.");
    let is_0_7 = crate_version.starts_with("0.7.");
    if !is_0_6 && !is_0_7 {
        return None;
    }

    for key in env.keys() {
        if let Some(feat) = key.strip_prefix("CARGO_FEATURE_") {
            let allowed = matches!(
                feat,
                "BACKGROUND_THREADS"
                    | "BACKGROUND_THREADS_RUNTIME_SUPPORT"
                    | "DEBUG"
                    | "DEFAULT"
                    | "DISABLE_CACHE_OBLIVIOUS"
                    | "DISABLE_INITIAL_EXEC_TLS"
                    | "OVERRIDE_ALLOCATOR_ON_SUPPORTED_PLATFORMS"
                    | "PROFILING"
                    | "STATS"
                    | "UNPREFIXED_MALLOC_ON_SUPPORTED_PLATFORMS"
            ) || (is_0_7 && feat == "PROFILING_LIBUNWIND");
            if !allowed {
                return None;
            }
        }
    }

    let target_prefix = format!("{}_", target.to_uppercase().replace('-', "_"));
    // Only JEMALLOC_OVERRIDE alters emitted cargo:rustc-* directives (JEMALLOC_SYS_WITH_*,
    // LDFLAGS, and CPPFLAGS only pass flags to ./configure and emit rerun-if-env-changed,
    // which is rewritten from real stdout on verification success).
    if env.contains_key("JEMALLOC_OVERRIDE")
        || env.contains_key(&format!("{target_prefix}JEMALLOC_OVERRIDE"))
    {
        return None;
    }

    let mut canonical_directives = Vec::new();
    if !env.contains_key("CARGO_FEATURE_UNPREFIXED_MALLOC_ON_SUPPORTED_PLATFORMS") {
        canonical_directives.push("cargo:rustc-cfg=prefixed".to_string());
    }
    if is_0_7 && env.contains_key("CARGO_FEATURE_PROFILING_LIBUNWIND") {
        canonical_directives.push("cargo:rustc-link-lib=unwind".to_string());
    }
    canonical_directives.push("cargo:root=/__shardc__/out".to_string());
    canonical_directives.push("cargo:rustc-link-lib=static=jemalloc_pic".to_string());
    if is_0_6 {
        canonical_directives.push("cargo:rustc-link-search=native=/__shardc__/out/build/lib".to_string());
    } else {
        canonical_directives.push("cargo:rustc-link-search=native=/__shardc__/out/lib".to_string());
    }
    canonical_directives.push("cargo:rustc-link-arg=-pthread".to_string());

    Some(BuildScriptHintRecord {
        canonical_directives,
        observed_duration_ms: 30_000,
        has_rs_files_in_out_dir: false,
        poisoned: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_meta() -> BuildScriptStubMetadata {
        BuildScriptStubMetadata {
            barrier_only: false,
            real_sibling_filename: "build-script-build.real".to_string(),
            original_real_abs_path: "/tmp/target/debug/build/tikv-jemalloc-sys-abc/build-script-build".to_string(),
            real_binary_digest: "bin-digest-1".to_string(),
            build_script_compile_digest: "compile-digest-1".to_string(),
            package_sha256: "pkg-sha-1".to_string(),
            crate_name: "tikv-jemalloc-sys".to_string(),
            crate_version: "0.6.0+5.3.0-patched".to_string(),
            rustc_release: "1.88.0".to_string(),
            rustc_commit_hash: "abcdef".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            host_target_profile_dir: "debug".to_string(),
            rustc_sysroot: Some("/usr/lib/rust".to_string()),
        }
    }

    #[test]
    fn parse_cargo_directives_handles_v1_v2_warnings_errors_and_non_utf8() {
        let valid_stdout = concat!(
            "plain stdout noise\r\n",
            "cargo:warning=ignored v1 warning\r\n",
            "cargo::warning=ignored v2 warning\n",
            "cargo:rerun-if-changed=build.rs\n",
            "cargo::rerun-if-env-changed=FOO\n",
            "cargo:ignored_v1_without_eq\n",
            "cargo:rustc-cfg=prefixed\r\n",
            "cargo::rustc-check-cfg=cfg(prefixed)\n",
            "cargo:rustc-link-lib=static=jemalloc_pic\n",
            "cargo::metadata=root=/tmp/out\n",
            "cargo:custom_key=custom_val\n",
        );
        assert_eq!(
            parse_cargo_directives(valid_stdout.as_bytes()),
            DirectiveParseOutcome::Ok(vec![
                "cargo:rustc-cfg=prefixed".to_string(),
                "cargo::rustc-check-cfg=cfg(prefixed)".to_string(),
                "cargo:rustc-link-lib=static=jemalloc_pic".to_string(),
                "cargo::metadata=root=/tmp/out".to_string(),
                "cargo:custom_key=custom_val".to_string(),
            ])
        );

        // Non-UTF-8 in non-directive stdout is ignored; non-UTF-8 in directive line disqualifies.
        let non_utf8_noise = b"non-directive \xff\xfe noise\ncargo:rustc-cfg=ok\n";
        assert_eq!(
            parse_cargo_directives(non_utf8_noise),
            DirectiveParseOutcome::Ok(vec!["cargo:rustc-cfg=ok".to_string()])
        );
        let non_utf8_directive = b"cargo:rustc-env=BAD=\xff\xfe\n";
        assert_eq!(
            parse_cargo_directives(non_utf8_directive),
            DirectiveParseOutcome::Disqualified("non_utf8_directive")
        );

        // Malformed cargo:: without = disqualifies.
        assert_eq!(
            parse_cargo_directives(b"cargo::rustc-cfg\n"),
            DirectiveParseOutcome::Disqualified("malformed_cargo_v2_directive")
        );

        // cargo:error= and cargo::error= disqualify.
        assert_eq!(
            parse_cargo_directives(b"cargo:rustc-cfg=ok\ncargo:error=boom\n"),
            DirectiveParseOutcome::Disqualified("cargo_error_directive")
        );
        assert_eq!(
            parse_cargo_directives(b"cargo::error=boom v2\n"),
            DirectiveParseOutcome::Disqualified("cargo_error_directive")
        );
    }

    #[test]
    fn canonicalize_and_materialize_roundtrips_out_src_and_dep_paths() {
        let dir = tempfile::tempdir().unwrap();
        let out_a = dir.path().join("ws_a/target/debug/build/foo-11111111/out");
        let src_a = dir.path().join("ws_a/src_crate");
        let dep_a = dir.path().join("ws_a/target/debug/build/openssl-sys-deadbeef/out/include");
        std::fs::create_dir_all(&out_a).unwrap();
        std::fs::create_dir_all(&src_a).unwrap();
        std::fs::create_dir_all(&dep_a).unwrap();

        let mut env_a = HashMap::new();
        env_a.insert(
            "DEP_OPENSSL_INCLUDE".to_string(),
            dep_a.to_str().unwrap().to_string(),
        );

        let raw_directives = vec![
            format!("cargo:rustc-link-search=native={}/build/lib", out_a.display()),
            format!("cargo:rustc-env=SRC_ROOT={}", src_a.display()),
            format!("cargo:rustc-flags=-I{}", dep_a.display()),
            format!("cargo:include={}", dep_a.display()),
        ];

        let canonical = canonicalize_cargo_directives(&raw_directives, &out_a, &src_a, &env_a);
        assert_eq!(
            canonical,
            vec![
                "cargo:rustc-link-search=native=/__shardc__/out/build/lib".to_string(),
                "cargo:rustc-env=SRC_ROOT=/__shardc__/src".to_string(),
                "cargo:rustc-flags=-I/__shardc__/dep/DEP_OPENSSL_INCLUDE".to_string(),
                "cargo:include=/__shardc__/dep/DEP_OPENSSL_INCLUDE".to_string(),
            ]
        );
        assert!(directives_match_verbatim(&canonical, &canonical));
        assert!(!directives_match_verbatim(&canonical, &raw_directives));

        let out_b = dir.path().join("ws_b/target/debug/build/foo-22222222/out");
        let src_b = dir.path().join("ws_b/src_crate");
        let dep_b = dir.path().join("ws_b/target/debug/build/openssl-sys-cafebabe/out/include");
        let mut env_b = HashMap::new();
        env_b.insert(
            "DEP_OPENSSL_INCLUDE".to_string(),
            dep_b.to_str().unwrap().to_string(),
        );

        let materialized =
            materialize_cargo_directives(&canonical, &out_b, &src_b, &env_b).unwrap();
        assert_eq!(
            materialized,
            vec![
                format!("cargo:rustc-link-search=native={}/build/lib", out_b.display()),
                format!("cargo:rustc-env=SRC_ROOT={}", src_b.display()),
                format!("cargo:rustc-flags=-I{}", dep_b.display()),
                format!("cargo:include={}", dep_b.display()),
            ]
        );

        // Missing DEP_* env var leaves /__shardc__/dep/... unmaterialized and returns None.
        let empty_env = HashMap::new();
        assert_eq!(
            materialize_cargo_directives(&canonical, &out_b, &src_b, &empty_env),
            None
        );
    }

    #[test]
    fn day0_tikv_jemalloc_sys_seed_matches_06_and_07_and_rejects_overrides() {
        let mut env = HashMap::new();
        env.insert(
            "TARGET".to_string(),
            "x86_64-unknown-linux-gnu".to_string(),
        );
        env.insert("CARGO_FEATURE_DEFAULT".to_string(), "1".to_string());
        env.insert(
            "CARGO_FEATURE_BACKGROUND_THREADS".to_string(),
            "1".to_string(),
        );

        let seed_06 =
            day0_tikv_jemalloc_sys_seed("tikv-jemalloc-sys", "0.6.0+5.3.0-patched", &env).unwrap();
        assert_eq!(
            seed_06.canonical_directives,
            vec![
                "cargo:rustc-cfg=prefixed",
                "cargo:root=/__shardc__/out",
                "cargo:rustc-link-lib=static=jemalloc_pic",
                "cargo:rustc-link-search=native=/__shardc__/out/build/lib",
                "cargo:rustc-link-arg=-pthread",
            ]
        );
        assert_eq!(seed_06.observed_duration_ms, 30_000);
        assert!(!seed_06.has_rs_files_in_out_dir);
        assert!(!seed_06.poisoned);

        // 0.6.* rejects PROFILING_LIBUNWIND, while 0.7.* emits unwind.
        let mut env_07 = env.clone();
        env_07.insert(
            "CARGO_FEATURE_PROFILING_LIBUNWIND".to_string(),
            "1".to_string(),
        );
        assert!(day0_tikv_jemalloc_sys_seed("tikv-jemalloc-sys", "0.6.1", &env_07).is_none());

        env_07.insert(
            "CARGO_FEATURE_UNPREFIXED_MALLOC_ON_SUPPORTED_PLATFORMS".to_string(),
            "1".to_string(),
        );
        let seed_07 = day0_tikv_jemalloc_sys_seed("tikv_jemalloc_sys", "0.7.0", &env_07).unwrap();
        assert_eq!(
            seed_07.canonical_directives,
            vec![
                "cargo:rustc-link-lib=unwind",
                "cargo:root=/__shardc__/out",
                "cargo:rustc-link-lib=static=jemalloc_pic",
                "cargo:rustc-link-search=native=/__shardc__/out/lib",
                "cargo:rustc-link-arg=-pthread",
            ]
        );

        // Unrecognized feature rejected.
        let mut bad_feat = env.clone();
        bad_feat.insert("CARGO_FEATURE_UNKNOWN".to_string(), "1".to_string());
        assert!(day0_tikv_jemalloc_sys_seed("tikv-jemalloc-sys", "0.6.0", &bad_feat).is_none());

        // Override and target-prefixed override rejected.
        let mut with_override = env.clone();
        with_override.insert("JEMALLOC_OVERRIDE".to_string(), "/opt/libjemalloc.a".to_string());
        assert!(
            day0_tikv_jemalloc_sys_seed("tikv-jemalloc-sys", "0.6.0", &with_override).is_none()
        );

        let mut with_target_override = env.clone();
        with_target_override.insert(
            "X86_64_UNKNOWN_LINUX_GNU_JEMALLOC_OVERRIDE".to_string(),
            "/opt/libjemalloc.a".to_string(),
        );
        assert!(
            day0_tikv_jemalloc_sys_seed("tikv-jemalloc-sys", "0.6.0", &with_target_override)
                .is_none()
        );

        // Configure-only tuning vars (e.g. Databend's JEMALLOC_SYS_WITH_MALLOC_CONF) do NOT
        // change cargo:rustc-* directives and remain eligible for Day-0 speculation.
        let mut with_malloc_conf = env.clone();
        with_malloc_conf.insert(
            "JEMALLOC_SYS_WITH_MALLOC_CONF".to_string(),
            "percpu_arena:percpu,background_thread:true".to_string(),
        );
        assert_eq!(
            day0_tikv_jemalloc_sys_seed("tikv-jemalloc-sys", "0.6.0+5.3.0-patched", &with_malloc_conf),
            Some(seed_06)
        );

        // Unsupported version / target / crate rejected.
        assert!(day0_tikv_jemalloc_sys_seed("tikv-jemalloc-sys", "0.5.4", &env).is_none());
        assert!(day0_tikv_jemalloc_sys_seed("other-crate", "0.6.0", &env).is_none());
        let mut mac_env = env;
        mac_env.insert("TARGET".to_string(), "aarch64-apple-darwin".to_string());
        assert!(day0_tikv_jemalloc_sys_seed("tikv-jemalloc-sys", "0.6.0", &mac_env).is_none());
    }

    #[test]
    fn out_dir_contains_rs_files_distinguishes_rs_from_c_build_trees() {
        let dir = tempfile::tempdir().unwrap();
        let c_tree = dir.path().join("c_out");
        std::fs::create_dir_all(c_tree.join("build/lib")).unwrap();
        std::fs::write(c_tree.join("build/lib/libjemalloc_pic.a"), b"ar").unwrap();
        std::fs::write(c_tree.join("build/include/jemalloc.h").parent().unwrap().join("config.status"), b"ok")
            .ok();
        std::fs::create_dir_all(c_tree.join("build/include")).unwrap();
        std::fs::write(c_tree.join("build/include/jemalloc.h"), b"/* h */").unwrap();
        assert!(!out_dir_contains_rs_files(&c_tree));

        let rs_tree = dir.path().join("rs_out");
        std::fs::create_dir_all(rs_tree.join("nested")).unwrap();
        std::fs::write(rs_tree.join("nested/bindings.RS"), b"pub fn f() {}").unwrap();
        assert!(out_dir_contains_rs_files(&rs_tree));

        // Non-existent path fails conservatively (returns true).
        assert!(out_dir_contains_rs_files(&dir.path().join("missing")));
    }

    #[test]
    fn compute_hint_key_changes_on_compile_digest_feature_or_env_change() {
        let meta = sample_meta();
        let mut env = HashMap::new();
        env.insert("TARGET".to_string(), "x86_64-unknown-linux-gnu".to_string());
        env.insert("PROFILE".to_string(), "release".to_string());
        env.insert("OPT_LEVEL".to_string(), "3".to_string());
        env.insert("CARGO_FEATURE_DEFAULT".to_string(), "1".to_string());
        env.insert("UNRELATED_ENV".to_string(), "abc".to_string());

        let base_key = compute_hint_key(&meta, &env);

        // Unrelated env var does not change hint key.
        let mut env_unrelated = env.clone();
        env_unrelated.insert("UNRELATED_ENV".to_string(), "xyz".to_string());
        assert_eq!(compute_hint_key(&meta, &env_unrelated), base_key);

        // Compile digest change changes key.
        let mut meta_digest = meta.clone();
        meta_digest.build_script_compile_digest = "compile-digest-2".to_string();
        assert_ne!(compute_hint_key(&meta_digest, &env), base_key);

        // Feature change changes key.
        let mut env_feat = env.clone();
        env_feat.insert("CARGO_FEATURE_STATS".to_string(), "1".to_string());
        assert_ne!(compute_hint_key(&meta, &env_feat), base_key);

        // Build-affecting env var (plain and target-prefixed) changes key.
        let mut env_ldflags = env.clone();
        env_ldflags.insert("LDFLAGS".to_string(), "-Wl,-z,now".to_string());
        let ldflags_key = compute_hint_key(&meta, &env_ldflags);
        assert_ne!(ldflags_key, base_key);

        let mut env_target_jemalloc = env;
        env_target_jemalloc.insert(
            "X86_64_UNKNOWN_LINUX_GNU_JEMALLOC_SYS_WITH_LG_PAGE".to_string(),
            "16".to_string(),
        );
        let target_key = compute_hint_key(&meta, &env_target_jemalloc);
        assert_ne!(target_key, base_key);
        assert_ne!(target_key, ldflags_key);
    }
}
