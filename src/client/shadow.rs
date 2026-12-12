use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

use crate::client::dag::{
    BUILD_RECIPE_VERSION, BuildRecipe, ResolvedDeps, ShadowArtifactEntry,
};
use crate::proto::{CANONICAL_PREFIX, WorkerSummary};

pub const SUPPORTED_SHADOW_WORKER_TRIPLES: &[&str] = &[
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowHostSelection {
    pub worker_host_triple: String,
    pub min_native_linking_glibc: (u32, u32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowSubstitutionEntry {
    pub macos_digest: String,
    pub shadow_so_digest: String,
    pub local_path: PathBuf,
}

/// Selects a Linux worker host triple and minimum glibc version capable of shadow-compiling
/// proc-macros for `rustc_release`/`commit_hash`/`llvm_version` and cross-compiling for
/// `target_triple`. Prefers `x86_64-unknown-linux-gnu` over `aarch64-unknown-linux-gnu`.
pub fn select_shadow_worker_host(
    workers: &[WorkerSummary],
    rustc_release: &str,
    commit_hash: &str,
    llvm_version: &str,
    target_triple: &str,
) -> Option<ShadowHostSelection> {
    if commit_hash.is_empty() || commit_hash == "unknown" {
        return None;
    }

    let mut min_by_triple: HashMap<&str, (u32, u32)> = HashMap::new();

    for w in workers {
        if w.max_concurrent_jobs == 0 || !w.supports_tree_bundles || !w.supports_native_linking {
            continue;
        }
        let Some(ref glibc) = w.glibc_version else {
            continue;
        };
        let worker_glibc = (glibc.major, glibc.minor);

        for tc in &w.toolchains {
            if tc.commit_hash == "unknown"
                || tc.rustc_release != rustc_release
                || tc.commit_hash != commit_hash
                || tc.llvm_version != llvm_version
            {
                continue;
            }
            let Some(&supported_triple) = SUPPORTED_SHADOW_WORKER_TRIPLES
                .iter()
                .find(|&&t| t == tc.host_triple)
            else {
                continue;
            };
            if !tc.target_triples.iter().any(|t| t == &tc.host_triple) {
                continue;
            }
            if !tc.target_triples.iter().any(|t| t == target_triple) {
                continue;
            }
            min_by_triple
                .entry(supported_triple)
                .and_modify(|cur| *cur = (*cur).min(worker_glibc))
                .or_insert(worker_glibc);
        }
    }

    for &preferred in SUPPORTED_SHADOW_WORKER_TRIPLES {
        if let Some(&min_native_linking_glibc) = min_by_triple.get(preferred) {
            return Some(ShadowHostSelection {
                worker_host_triple: preferred.to_string(),
                min_native_linking_glibc,
            });
        }
    }

    None
}

fn has_darwin_cfg_token(val: &str) -> bool {
    val.to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|tok| {
            matches!(
                tok,
                "macos" | "darwin" | "apple" | "ios" | "objc" | "cocoa" | "framework"
            )
        })
}

fn is_link_arg_codegen_val(val: &str) -> bool {
    val.starts_with("link-arg=")
        || val.starts_with("link-args=")
        || val.starts_with("link_arg=")
        || val.starts_with("link_args=")
}

/// Checks whether a persisted `BuildRecipe` is eligible for Linux shadow compilation.
pub fn check_recipe_shadow_eligibility(recipe: &BuildRecipe) -> Result<(), &'static str> {
    if recipe.version != BUILD_RECIPE_VERSION {
        return Err("unsupported_recipe_version");
    }
    if recipe.has_untracked_externs {
        return Err("untracked_externs");
    }
    if recipe.has_native_search_dirs {
        return Err("native_search_dirs");
    }
    if !recipe.cli_native_libs.is_empty() {
        return Err("native_libs");
    }

    let args = &recipe.normalized_args;
    for (i, arg) in args.iter().enumerate() {
        if arg == "--cfg" {
            if let Some(val) = args.get(i + 1)
                && has_darwin_cfg_token(val)
            {
                return Err("darwin_specific_cfg_or_link_arg");
            }
        } else if let Some(val) = arg.strip_prefix("--cfg=") {
            if has_darwin_cfg_token(val) {
                return Err("darwin_specific_cfg_or_link_arg");
            }
        } else if arg == "-C" || arg == "--codegen" {
            if let Some(val) = args.get(i + 1)
                && is_link_arg_codegen_val(val)
            {
                return Err("darwin_specific_cfg_or_link_arg");
            }
        } else if let Some(val) = arg.strip_prefix("-C") {
            if is_link_arg_codegen_val(val) {
                return Err("darwin_specific_cfg_or_link_arg");
            }
        } else if let Some(val) = arg.strip_prefix("--codegen=") {
            if is_link_arg_codegen_val(val) {
                return Err("darwin_specific_cfg_or_link_arg");
            }
        } else if arg == "-l" || arg.starts_with("-l") {
            return Err("darwin_specific_cfg_or_link_arg");
        }
    }

    if !recipe.input_rs_abs.is_file()
        || recipe.manifest_dir.as_ref().is_some_and(|d| !d.is_dir())
    {
        return Err("missing_local_source");
    }
    if recipe.out_dir_env.as_ref().is_some_and(|d| !d.is_dir()) {
        return Err("missing_local_out_dir");
    }

    Ok(())
}

pub fn dylib_filename_to_so(filename: &str) -> Option<String> {
    filename.strip_suffix(".dylib").map(|stem| format!("{stem}.so"))
}

/// Rewrites any `-C split-debuginfo=...`, `-Csplit-debuginfo=...`, `--codegen=split-debuginfo=...`,
/// `--codegen split-debuginfo=...`, or underscore `split_debuginfo` spellings in `args` in-place
/// to `split-debuginfo=off` (preserving all argument indices).
pub fn normalize_shadow_split_debuginfo_in_place(args: &mut [String]) {
    for i in 0..args.len() {
        if (args[i] == "-C" || args[i] == "--codegen") && i + 1 < args.len() {
            let next = &args[i + 1];
            if next.starts_with("split-debuginfo=") || next.starts_with("split_debuginfo=") {
                args[i + 1] = "split-debuginfo=off".to_string();
            }
        } else if args[i].starts_with("-Csplit-debuginfo=")
            || args[i].starts_with("-Csplit_debuginfo=")
        {
            args[i] = "-Csplit-debuginfo=off".to_string();
        } else if args[i].starts_with("--codegen=split-debuginfo=")
            || args[i].starts_with("--codegen=split_debuginfo=")
        {
            args[i] = "--codegen=split-debuginfo=off".to_string();
        }
    }
}

/// Rewrites `resolved_deps` in place: replaces every `.dylib` entry in `resolved_deps.files`
/// with its Linux shadow `.so` (`is_so = true`, `is_stub = true`, `is_executable = true`,
/// `linked_glibc = Some(g)`), rewrites matching `CANONICAL_PREFIX`-prefixed values in
/// `resolved_deps.direct_extern_canonical`, clears `has_dylib_inputs`, sets `has_so_inputs = true`,
/// and returns `Vec<ShadowSubstitutionEntry>` preserving `macos_digest -> shadow_so_digest`.
pub fn apply_shadow_substitutions_to_resolved_deps(
    resolved_deps: &mut ResolvedDeps,
    substitutions: &HashMap<String, (ShadowArtifactEntry, (u32, u32))>,
) -> Result<Vec<ShadowSubstitutionEntry>, &'static str> {
    for f in &resolved_deps.files {
        if f.canonical_path.ends_with(".dylib") {
            if !substitutions.contains_key(&f.digest) {
                return Err("missing_shadow_mapping");
            }
            if dylib_filename_to_so(&f.canonical_path).is_none() {
                return Err("invalid_dylib_canonical_path");
            }
        }
    }

    let mut entries = Vec::new();
    for f in &mut resolved_deps.files {
        if !f.canonical_path.ends_with(".dylib") {
            continue;
        }
        let macos_digest = f.digest.clone();
        let old_canonical = f.canonical_path.clone();
        let (shadow_so, linked_glibc) = substitutions
            .get(&macos_digest)
            .ok_or("missing_shadow_mapping")?;
        let new_canonical =
            dylib_filename_to_so(&old_canonical).ok_or("invalid_dylib_canonical_path")?;

        let old_extern_val = format!("{CANONICAL_PREFIX}/{old_canonical}");
        let new_extern_val = format!("{CANONICAL_PREFIX}/{new_canonical}");
        for val in resolved_deps.direct_extern_canonical.values_mut() {
            if *val == old_extern_val {
                *val = new_extern_val.clone();
            }
        }

        f.canonical_path = new_canonical;
        f.digest = shadow_so.digest.clone();
        f.size_bytes = shadow_so.size_bytes;
        f.is_executable = true;
        f.is_so = true;
        f.is_stub = true;
        f.linked_glibc = Some(*linked_glibc);

        entries.push(ShadowSubstitutionEntry {
            macos_digest,
            shadow_so_digest: shadow_so.digest.clone(),
            local_path: f.local_path.clone(),
        });
    }

    resolved_deps.has_dylib_inputs = false;
    if !entries.is_empty() {
        resolved_deps.has_so_inputs = true;
    }

    Ok(entries)
}

pub struct ShadowFileLock {
    _file: File,
}

impl ShadowFileLock {
    /// Creates parent directories if needed, opens/creates `lock_path`, and acquires
    /// an exclusive advisory `flock` (retrying `EINTR`). Released on `Drop`.
    pub fn acquire(lock_path: &Path) -> anyhow::Result<Self> {
        if let Some(parent) = lock_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(lock_path)?;
        let fd = file.as_raw_fd();
        loop {
            let rc = unsafe { libc::flock(fd, libc::LOCK_EX) };
            if rc == 0 {
                break;
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err.into());
        }
        Ok(Self { _file: file })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use std::time::Duration;
    use tempfile::TempDir;

    use crate::client::dag::{ArtifactKind, NativeLibKind, NativeLibSpec, ResolvedDepFile};
    use crate::proto::{GlibcVersion, ToolchainInfo};

    fn make_toolchain(
        host_triple: &str,
        target_triples: &[&str],
        rustc_release: &str,
        commit_hash: &str,
        llvm_version: &str,
    ) -> ToolchainInfo {
        ToolchainInfo {
            rustc_release: rustc_release.to_string(),
            commit_hash: commit_hash.to_string(),
            commit_date: "2026-10-01".to_string(),
            host_triple: host_triple.to_string(),
            llvm_version: llvm_version.to_string(),
            target_triples: target_triples.iter().map(|s| (*s).to_string()).collect(),
            cgu_sharding_supported: false,
            supports_sysroot_lld_linking: false,
            bitcode_sharding_supported: false,
            llvm_targets: Vec::new(),
            parallel_frontend_supported: false,
            cranelift_supported: false,
        }
    }

    fn make_worker(
        id: &str,
        max_jobs: u32,
        supports_tree_bundles: bool,
        supports_native_linking: bool,
        glibc: Option<(u32, u32)>,
        toolchains: Vec<ToolchainInfo>,
    ) -> WorkerSummary {
        WorkerSummary {
            worker_id: id.to_string(),
            cpu_cores: max_jobs,
            max_concurrent_jobs: max_jobs,
            active_jobs: 0,
            toolchains,
            glibc_version: glibc.map(|(major, minor)| GlibcVersion { major, minor }),
            speed_score: 1.0,
            auto_install_toolchains: false,
            last_heartbeat_ms_ago: 0,
            rtt_ms: 1.0,
            supports_tree_bundles,
            supports_native_linking,
            supports_manifest_dir_mount: false,
            supports_workspace_layout: false,
        }
    }

    fn base_recipe(input_rs: &Path, manifest_dir: Option<&Path>, out_dir: Option<&Path>) -> BuildRecipe {
        BuildRecipe {
            version: BUILD_RECIPE_VERSION,
            crate_name: "demo_macro".to_string(),
            is_proc_macro: true,
            host_triple: "aarch64-apple-darwin".to_string(),
            target_triple: "aarch64-apple-darwin".to_string(),
            rustc_release: "1.99.0".to_string(),
            rustc_commit_hash: "abc123".to_string(),
            rustc_commit_date: "2026-10-01".to_string(),
            llvm_version: "22.1".to_string(),
            normalized_args: vec![
                "--crate-name".to_string(),
                "demo_macro".to_string(),
                "--crate-type".to_string(),
                "proc-macro".to_string(),
                "/__shardc__/src/lib.rs".to_string(),
            ],
            input_rs_abs: input_rs.to_path_buf(),
            input_rs_arg_idx: 4,
            input_rs_is_relative: false,
            manifest_dir: manifest_dir.map(Path::to_path_buf),
            cwd: PathBuf::from("/ws"),
            out_dir_env: out_dir.map(Path::to_path_buf),
            normalized_env: Vec::new(),
            direct_externs: Vec::new(),
            cli_native_libs: Vec::new(),
            has_untracked_externs: false,
            has_native_search_dirs: false,
        }
    }

    #[test]
    fn select_shadow_worker_host_prefers_x86_64_requires_self_and_downstream_target_and_computes_min_glibc() {
        let workers = vec![
            // Ineligible: missing self-target
            make_worker(
                "w-no-self",
                8,
                true,
                true,
                Some((2, 31)),
                vec![make_toolchain(
                    "x86_64-unknown-linux-gnu",
                    &["aarch64-apple-darwin"],
                    "1.99.0",
                    "abc123",
                    "22.1",
                )],
            ),
            // Ineligible: missing downstream target
            make_worker(
                "w-no-downstream",
                8,
                true,
                true,
                Some((2, 31)),
                vec![make_toolchain(
                    "x86_64-unknown-linux-gnu",
                    &["x86_64-unknown-linux-gnu"],
                    "1.99.0",
                    "abc123",
                    "22.1",
                )],
            ),
            // Ineligible: supports_native_linking = false
            make_worker(
                "w-no-native",
                8,
                true,
                false,
                Some((2, 28)),
                vec![make_toolchain(
                    "x86_64-unknown-linux-gnu",
                    &["x86_64-unknown-linux-gnu", "aarch64-apple-darwin"],
                    "1.99.0",
                    "abc123",
                    "22.1",
                )],
            ),
            // Eligible aarch64 linux (older glibc, but x86_64 should be preferred)
            make_worker(
                "w-arm-linux",
                8,
                true,
                true,
                Some((2, 31)),
                vec![make_toolchain(
                    "aarch64-unknown-linux-gnu",
                    &["aarch64-unknown-linux-gnu", "aarch64-apple-darwin"],
                    "1.99.0",
                    "abc123",
                    "22.1",
                )],
            ),
            // Eligible x86_64 linux workers with glibc 2.38 and 2.35 -> min is 2.35
            make_worker(
                "w-x86-new",
                8,
                true,
                true,
                Some((2, 38)),
                vec![make_toolchain(
                    "x86_64-unknown-linux-gnu",
                    &["x86_64-unknown-linux-gnu", "aarch64-apple-darwin"],
                    "1.99.0",
                    "abc123",
                    "22.1",
                )],
            ),
            make_worker(
                "w-x86-old",
                8,
                true,
                true,
                Some((2, 35)),
                vec![make_toolchain(
                    "x86_64-unknown-linux-gnu",
                    &["x86_64-unknown-linux-gnu", "aarch64-apple-darwin"],
                    "1.99.0",
                    "abc123",
                    "22.1",
                )],
            ),
        ];

        assert_eq!(
            select_shadow_worker_host(&workers, "1.99.0", "abc123", "22.1", "aarch64-apple-darwin"),
            Some(ShadowHostSelection {
                worker_host_triple: "x86_64-unknown-linux-gnu".to_string(),
                min_native_linking_glibc: (2, 35),
            })
        );

        // Fallback to aarch64-unknown-linux-gnu when only arm workers match.
        let arm_only = vec![workers[3].clone()];
        assert_eq!(
            select_shadow_worker_host(
                &arm_only,
                "1.99.0",
                "abc123",
                "22.1",
                "aarch64-apple-darwin"
            ),
            Some(ShadowHostSelection {
                worker_host_triple: "aarch64-unknown-linux-gnu".to_string(),
                min_native_linking_glibc: (2, 31),
            })
        );

        // Unknown / empty commit hash always returns None.
        assert_eq!(
            select_shadow_worker_host(&workers, "1.99.0", "unknown", "22.1", "aarch64-apple-darwin"),
            None
        );
        assert_eq!(
            select_shadow_worker_host(&workers, "1.99.0", "", "22.1", "aarch64-apple-darwin"),
            None
        );
    }

    #[test]
    fn check_recipe_shadow_eligibility_accepts_bios_and_check_cfg_and_rejects_darwin_cfg_link_arg_native_libs() {
        let tmp = TempDir::new().unwrap();
        let mdir = tmp.path().join("crate");
        let odir = tmp.path().join("out");
        fs::create_dir_all(mdir.join("src")).unwrap();
        fs::create_dir_all(&odir).unwrap();
        let lib_rs = mdir.join("src/lib.rs");
        fs::write(&lib_rs, "pub fn ok() {}").unwrap();

        // Accepts feature="bios", "scenarios", "various" and --check-cfg mentioning macos/darwin.
        let mut ok_recipe = base_recipe(&lib_rs, Some(&mdir), Some(&odir));
        ok_recipe.normalized_args.extend([
            "--cfg".to_string(),
            r#"feature="bios""#.to_string(),
            "--cfg=feature=\"scenarios\"".to_string(),
            "--cfg=feature=\"various\"".to_string(),
            "--check-cfg".to_string(),
            r#"cfg(target_os, values("macos", "darwin", "ios"))"#.to_string(),
            "--check-cfg=cfg(apple)".to_string(),
        ]);
        assert_eq!(check_recipe_shadow_eligibility(&ok_recipe), Ok(()));

        // Rejects darwin tokens in --cfg and --cfg=.
        for bad_cfg in [
            vec!["--cfg".to_string(), r#"target_os="macos""#.to_string()],
            vec![r#"--cfg=target_vendor="apple""#.to_string()],
            vec!["--cfg".to_string(), "darwin".to_string()],
            vec!["--cfg=ios".to_string()],
            vec!["--cfg".to_string(), "objc".to_string()],
            vec!["--cfg=cocoa".to_string()],
            vec!["--cfg".to_string(), "framework".to_string()],
        ] {
            let mut r = ok_recipe.clone();
            r.normalized_args.extend(bad_cfg);
            assert_eq!(
                check_recipe_shadow_eligibility(&r),
                Err("darwin_specific_cfg_or_link_arg")
            );
        }

        // Rejects all link-arg / -l spellings.
        for bad_link in [
            vec!["-C".to_string(), "link-arg=-Wl,-dead_strip".to_string()],
            vec!["-C".to_string(), "link_args=-framework Cocoa".to_string()],
            vec!["-Clink-arg=-foo".to_string()],
            vec!["-Clink_args=-bar".to_string()],
            vec!["--codegen".to_string(), "link-args=-baz".to_string()],
            vec!["--codegen=link_arg=-qux".to_string()],
            vec!["-l".to_string(), "framework=Security".to_string()],
            vec!["-lssl".to_string()],
        ] {
            let mut r = ok_recipe.clone();
            r.normalized_args.extend(bad_link);
            assert_eq!(
                check_recipe_shadow_eligibility(&r),
                Err("darwin_specific_cfg_or_link_arg")
            );
        }

        // Rejects native libs, untracked externs, native search dirs, version mismatch, missing paths.
        let mut r = ok_recipe.clone();
        r.cli_native_libs.push(NativeLibSpec {
            kind: NativeLibKind::Dylib,
            name: "z".to_string(),
            verbatim: false,
            bundle: false,
        });
        assert_eq!(check_recipe_shadow_eligibility(&r), Err("native_libs"));

        let mut r = ok_recipe.clone();
        r.has_untracked_externs = true;
        assert_eq!(check_recipe_shadow_eligibility(&r), Err("untracked_externs"));

        let mut r = ok_recipe.clone();
        r.has_native_search_dirs = true;
        assert_eq!(
            check_recipe_shadow_eligibility(&r),
            Err("native_search_dirs")
        );

        let mut r = ok_recipe.clone();
        r.version = BUILD_RECIPE_VERSION + 1;
        assert_eq!(
            check_recipe_shadow_eligibility(&r),
            Err("unsupported_recipe_version")
        );

        let mut r = ok_recipe.clone();
        r.input_rs_abs = tmp.path().join("missing.rs");
        assert_eq!(
            check_recipe_shadow_eligibility(&r),
            Err("missing_local_source")
        );

        let mut r = ok_recipe;
        r.out_dir_env = Some(tmp.path().join("missing_out"));
        assert_eq!(
            check_recipe_shadow_eligibility(&r),
            Err("missing_local_out_dir")
        );
    }

    #[test]
    fn normalize_shadow_split_debuginfo_in_place_handles_all_spellings_without_shifting_indices() {
        let mut args = vec![
            "--crate-name".to_string(),
            "pm".to_string(),
            "-C".to_string(),
            "split-debuginfo=unpacked".to_string(),
            "-Csplit-debuginfo=packed".to_string(),
            "--codegen".to_string(),
            "split_debuginfo=unpacked".to_string(),
            "--codegen=split-debuginfo=packed".to_string(),
            "-Csplit_debuginfo=unpacked".to_string(),
            "--codegen=split_debuginfo=unpacked".to_string(),
            "/__shardc__/src/lib.rs".to_string(),
        ];
        let orig_len = args.len();

        normalize_shadow_split_debuginfo_in_place(&mut args);

        assert_eq!(args.len(), orig_len);
        assert_eq!(
            args,
            vec![
                "--crate-name",
                "pm",
                "-C",
                "split-debuginfo=off",
                "-Csplit-debuginfo=off",
                "--codegen",
                "split-debuginfo=off",
                "--codegen=split-debuginfo=off",
                "-Csplit-debuginfo=off",
                "--codegen=split-debuginfo=off",
                "/__shardc__/src/lib.rs",
            ]
        );
    }

    #[test]
    fn apply_shadow_substitutions_rewrites_canonical_prefix_externs_sets_glibc_and_preserves_macos_digest() {
        let macos_pm_digest = blake3::hash(b"macos-pm-dylib").to_hex().to_string();
        let shadow_so_digest = blake3::hash(b"linux-pm-so").to_hex().to_string();
        let rlib_digest = blake3::hash(b"normal-rlib").to_hex().to_string();

        let dylib_local = PathBuf::from("/ws/target/debug/deps/libmy_macro-111.dylib");
        let rlib_local = PathBuf::from("/ws/target/debug/deps/libdep-222.rlib");

        let mut direct_extern_canonical = HashMap::new();
        direct_extern_canonical.insert(
            dylib_local.clone(),
            format!("{CANONICAL_PREFIX}/deps/0/libmy_macro-111.dylib"),
        );
        direct_extern_canonical.insert(
            rlib_local.clone(),
            format!("{CANONICAL_PREFIX}/deps/0/libdep-222.rlib"),
        );

        let mut resolved_deps = ResolvedDeps {
            files: vec![
                ResolvedDepFile {
                    local_path: dylib_local.clone(),
                    canonical_path: "deps/0/libmy_macro-111.dylib".to_string(),
                    digest: macos_pm_digest.clone(),
                    size_bytes: 1000,
                    is_executable: true,
                    is_so: false,
                    is_stub: false,
                    linked_glibc: None,
                },
                ResolvedDepFile {
                    local_path: rlib_local.clone(),
                    canonical_path: "deps/0/libdep-222.rlib".to_string(),
                    digest: rlib_digest.clone(),
                    size_bytes: 2000,
                    is_executable: false,
                    is_so: false,
                    is_stub: false,
                    linked_glibc: None,
                },
            ],
            direct_dep_entries: Vec::new(),
            direct_extern_canonical,
            extra_dep_dirs: Vec::new(),
            has_so_inputs: false,
            has_dylib_inputs: true,
            stub_bytes_to_hydrate: 0,
            native_libs: Vec::new(),
        };

        // Missing substitution returns Err and leaves resolved_deps intact.
        let empty_subs = HashMap::new();
        assert_eq!(
            apply_shadow_substitutions_to_resolved_deps(&mut resolved_deps, &empty_subs),
            Err("missing_shadow_mapping")
        );
        assert!(resolved_deps.has_dylib_inputs);

        let mut subs = HashMap::new();
        subs.insert(
            macos_pm_digest.clone(),
            (
                ShadowArtifactEntry {
                    filename: "libmy_macro-111.so".to_string(),
                    digest: shadow_so_digest.clone(),
                    size_bytes: 4096,
                    is_executable: true,
                    artifact_kind: ArtifactKind::So,
                    source_macos_digest: macos_pm_digest.clone(),
                },
                (2, 35),
            ),
        );

        let entries = apply_shadow_substitutions_to_resolved_deps(&mut resolved_deps, &subs)
            .expect("substitution should succeed");

        assert_eq!(
            entries,
            vec![ShadowSubstitutionEntry {
                macos_digest: macos_pm_digest,
                shadow_so_digest: shadow_so_digest.clone(),
                local_path: dylib_local.clone(),
            }]
        );
        assert!(!resolved_deps.has_dylib_inputs);
        assert!(resolved_deps.has_so_inputs);
        assert_eq!(
            resolved_deps
                .direct_extern_canonical
                .get(&dylib_local)
                .map(String::as_str),
            Some(format!("{CANONICAL_PREFIX}/deps/0/libmy_macro-111.so").as_str())
        );
        assert_eq!(
            resolved_deps
                .direct_extern_canonical
                .get(&rlib_local)
                .map(String::as_str),
            Some(format!("{CANONICAL_PREFIX}/deps/0/libdep-222.rlib").as_str())
        );

        let pm = &resolved_deps.files[0];
        assert_eq!(pm.canonical_path, "deps/0/libmy_macro-111.so");
        assert_eq!(pm.digest, shadow_so_digest);
        assert_eq!(pm.size_bytes, 4096);
        assert!(pm.is_executable);
        assert!(pm.is_so);
        assert!(pm.is_stub);
        assert_eq!(pm.linked_glibc, Some((2, 35)));

        let rlib = &resolved_deps.files[1];
        assert_eq!(rlib.digest, rlib_digest);
        assert!(!rlib.is_so);
    }

    #[test]
    fn shadow_file_lock_serializes_concurrent_threads() {
        let tmp = TempDir::new().unwrap();
        let lock_path = tmp.path().join("sub/dir/test.lock");

        let active = Arc::new(AtomicUsize::new(0));
        let max_active = Arc::new(AtomicUsize::new(0));
        let completed = Arc::new(AtomicUsize::new(0));

        let mut handles = Vec::new();
        for _ in 0..4 {
            let p = lock_path.clone();
            let active = Arc::clone(&active);
            let max_active = Arc::clone(&max_active);
            let completed = Arc::clone(&completed);
            handles.push(std::thread::spawn(move || {
                for _ in 0..3 {
                    let _guard = ShadowFileLock::acquire(&p).unwrap();
                    let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
                    max_active.fetch_max(cur, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(10));
                    active.fetch_sub(1, Ordering::SeqCst);
                    completed.fetch_add(1, Ordering::SeqCst);
                }
            }));
        }

        for h in handles {
            h.join().unwrap();
        }

        assert_eq!(completed.load(Ordering::SeqCst), 12);
        assert_eq!(max_active.load(Ordering::SeqCst), 1);
    }
}
