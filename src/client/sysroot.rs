//! Client Base Sysroot `TreeBundle` builder and worker-side `metadata.json` validator.

use std::fs;
use std::path::{Component, Path};

use anyhow::Context;

pub const SYSROOT_METADATA_REL_PATH: &str = "metadata.json";
pub const SYSROOT_METADATA_VERSION: u32 = 1;
pub const MAX_SYSROOT_METADATA_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SysrootMetadata {
    pub version: u32,
    pub target_triple: String,
    pub client_glibc: (u32, u32),
    pub pt_interp: String,
    pub has_pie_crt: bool,
    pub has_non_pie_crt: bool,
}

#[derive(Debug, Clone)]
pub struct BaseSysrootBundle {
    pub digest: String,
    pub bytes: Vec<u8>,
    /// Exact encoded `TreeBundle` length (`bytes.len() as u64`).
    pub byte_len: u64,
    pub metadata: SysrootMetadata,
}

fn validate_pt_interp(pt_interp: &str) -> anyhow::Result<()> {
    anyhow::ensure!(!pt_interp.is_empty(), "pt_interp must not be empty");
    anyhow::ensure!(
        pt_interp.len() <= 256,
        "pt_interp exceeds 256 bytes ({} bytes)",
        pt_interp.len()
    );
    anyhow::ensure!(
        pt_interp.starts_with('/'),
        "pt_interp must be an absolute path: {pt_interp:?}"
    );
    anyhow::ensure!(
        !pt_interp.contains('\0'),
        "pt_interp must not contain NUL bytes"
    );
    anyhow::ensure!(
        !pt_interp.bytes().any(|b| b.is_ascii_whitespace()),
        "pt_interp must not contain ASCII whitespace: {pt_interp:?}"
    );
    anyhow::ensure!(
        !pt_interp.chars().any(char::is_control),
        "pt_interp must not contain control characters"
    );
    anyhow::ensure!(
        !pt_interp.split('/').any(|seg| seg == "..")
            && !Path::new(pt_interp)
                .components()
                .any(|c| matches!(c, Component::ParentDir)),
        "pt_interp must not contain '..' path components: {pt_interp:?}"
    );
    Ok(())
}

fn validate_sysroot_metadata(meta: &SysrootMetadata) -> anyhow::Result<()> {
    anyhow::ensure!(
        meta.version == SYSROOT_METADATA_VERSION,
        "unsupported sysroot metadata version {} (expected {SYSROOT_METADATA_VERSION})",
        meta.version
    );
    anyhow::ensure!(
        crate::worker::toolchain::validate_toolchain_spec(&meta.target_triple),
        "invalid sysroot target_triple: {:?}",
        meta.target_triple
    );
    anyhow::ensure!(
        meta.client_glibc.0 >= 2,
        "invalid sysroot client_glibc major version: {}.{}",
        meta.client_glibc.0,
        meta.client_glibc.1
    );
    validate_pt_interp(&meta.pt_interp)?;
    anyhow::ensure!(
        meta.has_pie_crt,
        "sysroot metadata must provide PIE CRT objects (has_pie_crt == true)"
    );
    Ok(())
}

/// Parses and strictly validates `SysrootMetadata` from `<sandbox>/sysroot/metadata.json`.
pub fn load_sysroot_metadata(sysroot_dir: &Path) -> anyhow::Result<SysrootMetadata> {
    let path = sysroot_dir.join(SYSROOT_METADATA_REL_PATH);
    let fs_meta = fs::symlink_metadata(&path)
        .with_context(|| format!("failed to stat sysroot metadata {}", path.display()))?;
    anyhow::ensure!(
        !fs_meta.file_type().is_symlink(),
        "sysroot metadata {} must not be a symlink",
        path.display()
    );
    anyhow::ensure!(
        fs_meta.file_type().is_file(),
        "sysroot metadata {} must be a regular file",
        path.display()
    );
    anyhow::ensure!(
        fs_meta.len() <= MAX_SYSROOT_METADATA_BYTES as u64,
        "sysroot metadata {} exceeds {} bytes ({} bytes)",
        path.display(),
        MAX_SYSROOT_METADATA_BYTES,
        fs_meta.len()
    );

    let bytes = fs::read(&path)
        .with_context(|| format!("failed to read sysroot metadata {}", path.display()))?;
    anyhow::ensure!(
        bytes.len() <= MAX_SYSROOT_METADATA_BYTES,
        "sysroot metadata {} exceeds {} bytes ({} bytes)",
        path.display(),
        MAX_SYSROOT_METADATA_BYTES,
        bytes.len()
    );

    let meta: SysrootMetadata = serde_json::from_slice(&bytes)
        .with_context(|| format!("failed to parse sysroot metadata {}", path.display()))?;
    validate_sysroot_metadata(&meta)?;
    Ok(meta)
}

/// Probes the local Linux glibc host and synthesizes a deterministic, job-path-independent
/// Client Base Sysroot `TreeBundle`.
#[cfg(not(target_os = "linux"))]
pub fn build_client_base_sysroot(target_triple: &str) -> anyhow::Result<BaseSysrootBundle> {
    anyhow::ensure!(
        crate::worker::toolchain::validate_toolchain_spec(target_triple),
        "invalid target_triple: {target_triple:?}"
    );
    Err(anyhow::anyhow!(
        "client virtual sysroot is only supported on Linux glibc hosts"
    ))
}

/// Probes the local Linux glibc host and synthesizes a deterministic, job-path-independent
/// Client Base Sysroot `TreeBundle`.
#[cfg(target_os = "linux")]
pub fn build_client_base_sysroot(target_triple: &str) -> anyhow::Result<BaseSysrootBundle> {
    linux::build_client_base_sysroot_impl(target_triple)
}

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::{HashMap, HashSet};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};

    use anyhow::Context;

    use super::{
        BaseSysrootBundle, MAX_SYSROOT_METADATA_BYTES, SYSROOT_METADATA_REL_PATH,
        SYSROOT_METADATA_VERSION, SysrootMetadata, validate_pt_interp,
    };
    use crate::client::linker_script::{
        looks_like_gnu_linker_script, parse_gnu_linker_script, rewrite_gnu_linker_script,
    };
    use crate::elf::is_elf_bytes;
    use crate::elf_stub::{parse_elf64_pt_interp, synthesize_elf64_stub};
    use crate::tree_bundle::{TreeEntry, TreeEntryKind, encode_tree_bundle};
    use crate::worker::toolchain::{detect_glibc_version, validate_toolchain_spec};

    const MAX_CAPTURE_DEPTH: usize = 8;
    const REQUIRED_PIE_CRTS: &[&str] =
        &["Scrt1.o", "crti.o", "crtn.o", "crtbeginS.o", "crtendS.o"];
    const OPTIONAL_NON_PIE_CRTS: &[&str] = &["crt1.o", "crtbegin.o", "crtend.o"];
    const COMPILER_RUNTIME_ARCHIVES: &[&str] = &["libgcc.a", "libgcc_eh.a", "libc_nonshared.a"];
    const STANDARD_RUNTIME_LIBS: &[&str] = &["c", "m", "pthread", "dl", "rt", "util", "gcc_s"];

    pub(super) fn validate_single_filename(name: &str, label: &str) -> anyhow::Result<()> {
        anyhow::ensure!(
            !name.is_empty()
                && name != "."
                && name != ".."
                && !name.contains('/')
                && !name.contains('\0')
                && !name.contains('"')
                && !name.chars().any(char::is_control),
            "invalid {label} filename: {name:?}"
        );
        Ok(())
    }

    pub(super) fn validate_static_archive(bytes: &[u8], path: &Path) -> anyhow::Result<()> {
        if bytes.starts_with(b"!<thin>\n") {
            anyhow::bail!(
                "thin static archive {} is unsupported in virtual sysroot (would leak host paths)",
                path.display()
            );
        }
        anyhow::ensure!(
            bytes.starts_with(b"!<arch>\n"),
            "expected standard static archive magic in {}",
            path.display()
        );
        Ok(())
    }

    fn query_cc_search_lib_dirs() -> anyhow::Result<Vec<PathBuf>> {
        let out = Command::new("cc")
            .arg("-print-search-dirs")
            .env("LC_ALL", "C")
            .env("LANG", "C")
            .stdin(Stdio::null())
            .output()
            .context("failed to execute `cc -print-search-dirs`")?;
        anyhow::ensure!(
            out.status.success(),
            "`cc -print-search-dirs` failed with status {}",
            out.status
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines() {
            let trimmed = line.trim_start();
            if let Some(rest) = trimmed.strip_prefix("libraries:") {
                let raw_list = rest.trim().strip_prefix('=').unwrap_or(rest.trim());
                let dirs = raw_list
                    .split(':')
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from)
                    .filter(|p| p.is_dir())
                    .collect();
                return Ok(dirs);
            }
        }
        anyhow::bail!("`cc -print-search-dirs` output missing `libraries:` line");
    }

    fn cc_print_file_name(name: &str) -> Option<PathBuf> {
        let out = Command::new("cc")
            .arg(format!("-print-file-name={name}"))
            .env("LC_ALL", "C")
            .env("LANG", "C")
            .stdin(Stdio::null())
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let trimmed = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if trimmed.is_empty() || trimmed == name {
            return None;
        }
        let path = PathBuf::from(&trimmed);
        if path.is_absolute() && path.is_file() {
            Some(path)
        } else {
            None
        }
    }

    fn resolve_lib_file(
        raw: &str,
        script_dir: Option<&Path>,
        cc_lib_dirs: &[PathBuf],
    ) -> Option<PathBuf> {
        let raw = raw.strip_prefix('=').unwrap_or(raw);
        if raw.is_empty() {
            return None;
        }
        let p = Path::new(raw);
        if p.is_absolute() {
            return p.is_file().then(|| p.to_path_buf());
        }
        if let Some(dir) = script_dir {
            let candidate = dir.join(p);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        if let Some(found) = cc_print_file_name(raw) {
            return Some(found);
        }
        for dir in cc_lib_dirs {
            let candidate = dir.join(p);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        None
    }

    fn capture_library_file(
        path: &Path,
        entry_basename: &str,
        depth: usize,
        cc_lib_dirs: &[PathBuf],
        visited: &mut HashSet<(PathBuf, String)>,
        entries: &mut Vec<TreeEntry>,
    ) -> anyhow::Result<()> {
        validate_single_filename(entry_basename, "library entry")?;
        let canonical = fs::canonicalize(path)
            .with_context(|| format!("failed to canonicalize library path {}", path.display()))?;
        let visit_key = (canonical, entry_basename.to_string());
        if visited.contains(&visit_key) {
            return Ok(());
        }
        if depth > MAX_CAPTURE_DEPTH {
            anyhow::bail!(
                "library capture recursion depth exceeded {MAX_CAPTURE_DEPTH} at {}",
                path.display()
            );
        }
        visited.insert(visit_key);

        let bytes = fs::read(path)
            .with_context(|| format!("failed to read library file {}", path.display()))?;

        if looks_like_gnu_linker_script(&bytes) {
            let parsed = parse_gnu_linker_script(&bytes).with_context(|| {
                format!("failed to parse GNU linker script {}", path.display())
            })?;
            let script_dir = path.parent();
            let rewritten = rewrite_gnu_linker_script(
                &parsed,
                |ref_path| -> anyhow::Result<String> {
                    let resolved = resolve_lib_file(ref_path, script_dir, cc_lib_dirs)
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "failed to resolve linker script reference {ref_path:?} from {}",
                                path.display()
                            )
                        })?;
                    let ref_base = resolved
                        .file_name()
                        .and_then(|n| n.to_str())
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "resolved linker script reference {} has non-UTF-8 or missing filename",
                                resolved.display()
                            )
                        })?;
                    validate_single_filename(ref_base, "referenced library")?;
                    capture_library_file(
                        &resolved,
                        ref_base,
                        depth + 1,
                        cc_lib_dirs,
                        visited,
                        entries,
                    )?;
                    Ok(format!("=/lib/{ref_base}"))
                },
                |flag| Ok(flag.to_string()),
            )?;
            entries.push(TreeEntry {
                rel_path: format!("lib/{entry_basename}"),
                kind: TreeEntryKind::Regular {
                    is_executable: false,
                    data: rewritten.into_bytes(),
                },
            });
            return Ok(());
        }

        if is_elf_bytes(&bytes) {
            let stub = synthesize_elf64_stub(&bytes, entry_basename).with_context(|| {
                format!("failed to synthesize ELF64 stub for {}", path.display())
            })?;
            validate_single_filename(&stub.soname, "DT_SONAME")?;
            let soname = stub.soname;
            entries.push(TreeEntry {
                rel_path: format!("lib/{soname}"),
                kind: TreeEntryKind::Regular {
                    is_executable: false,
                    data: stub.bytes,
                },
            });
            if entry_basename != soname {
                entries.push(TreeEntry {
                    rel_path: format!("lib/{entry_basename}"),
                    kind: TreeEntryKind::Symlink { target: soname },
                });
            }
            return Ok(());
        }

        if bytes.starts_with(b"!<arch>\n") || bytes.starts_with(b"!<thin>\n") {
            validate_static_archive(&bytes, path)?;
            entries.push(TreeEntry {
                rel_path: format!("lib/{entry_basename}"),
                kind: TreeEntryKind::Regular {
                    is_executable: false,
                    data: bytes,
                },
            });
            return Ok(());
        }

        anyhow::bail!(
            "unsupported library format at {} (expected GNU linker script, ELF64 .so, or static archive)",
            path.display()
        )
    }

    fn deduplicate_entries(entries: Vec<TreeEntry>) -> anyhow::Result<Vec<TreeEntry>> {
        let mut deduped: Vec<TreeEntry> = Vec::with_capacity(entries.len());
        let mut index_by_path: HashMap<String, usize> = HashMap::with_capacity(entries.len());

        for entry in entries {
            if let Some(&idx) = index_by_path.get(&entry.rel_path) {
                anyhow::ensure!(
                    deduped[idx].kind == entry.kind,
                    "conflicting sysroot entry contents for {:?}",
                    entry.rel_path
                );
            } else {
                let idx = deduped.len();
                index_by_path.insert(entry.rel_path.clone(), idx);
                deduped.push(entry);
            }
        }
        Ok(deduped)
    }

    pub(super) fn build_client_base_sysroot_impl(
        target_triple: &str,
    ) -> anyhow::Result<BaseSysrootBundle> {
        anyhow::ensure!(
            validate_toolchain_spec(target_triple),
            "invalid target_triple: {target_triple:?}"
        );

        let glibc = detect_glibc_version()
            .ok_or_else(|| anyhow::anyhow!("client glibc version unavailable"))?;
        anyhow::ensure!(
            glibc.major >= 2,
            "unsupported glibc version {}.{}",
            glibc.major,
            glibc.minor
        );

        let exe_path = std::env::current_exe().context("failed to locate current_exe")?;
        let exe_bytes = fs::read(&exe_path)
            .with_context(|| format!("failed to read current_exe {}", exe_path.display()))?;
        let pt_interp = parse_elf64_pt_interp(&exe_bytes)
            .context("failed to parse PT_INTERP from current_exe")?;
        validate_pt_interp(&pt_interp)?;

        let cc_lib_dirs = query_cc_search_lib_dirs()?;

        let mut entries: Vec<TreeEntry> = Vec::new();
        let mut visited: HashSet<(PathBuf, String)> = HashSet::new();

        // 1. Required PIE CRT objects.
        for name in REQUIRED_PIE_CRTS {
            let path = cc_print_file_name(name).ok_or_else(|| {
                anyhow::anyhow!("missing required PIE CRT object {name} via `cc -print-file-name`")
            })?;
            let data = fs::read(&path)
                .with_context(|| format!("failed to read CRT object {}", path.display()))?;
            entries.push(TreeEntry {
                rel_path: format!("crt/{name}"),
                kind: TreeEntryKind::Regular {
                    is_executable: false,
                    data,
                },
            });
        }

        // 2. Optional non-PIE CRT objects (included iff all 3 are present).
        let non_pie_paths: Option<Vec<(&str, PathBuf)>> = OPTIONAL_NON_PIE_CRTS
            .iter()
            .map(|&name| cc_print_file_name(name).map(|p| (name, p)))
            .collect();
        let has_non_pie_crt = if let Some(paths) = non_pie_paths {
            for (name, path) in paths {
                let data = fs::read(&path).with_context(|| {
                    format!("failed to read non-PIE CRT object {}", path.display())
                })?;
                entries.push(TreeEntry {
                    rel_path: format!("crt/{name}"),
                    kind: TreeEntryKind::Regular {
                        is_executable: false,
                        data,
                    },
                });
            }
            true
        } else {
            false
        };

        // 3. Compiler runtime archives (`libgcc.a`, `libgcc_eh.a`, `libc_nonshared.a`).
        for name in COMPILER_RUNTIME_ARCHIVES {
            if let Some(path) = cc_print_file_name(name) {
                let canonical = fs::canonicalize(&path).with_context(|| {
                    format!("failed to canonicalize archive path {}", path.display())
                })?;
                let bytes = fs::read(&path)
                    .with_context(|| format!("failed to read archive {}", path.display()))?;
                validate_static_archive(&bytes, &path)?;
                visited.insert((canonical, (*name).to_string()));
                entries.push(TreeEntry {
                    rel_path: format!("lib/{name}"),
                    kind: TreeEntryKind::Regular {
                        is_executable: false,
                        data: bytes,
                    },
                });
            }
        }

        // 4. Standard C runtime libraries.
        for lib in STANDARD_RUNTIME_LIBS {
            let so_name = format!("lib{lib}.so");
            if let Some(path) = cc_print_file_name(&so_name) {
                capture_library_file(
                    &path,
                    &so_name,
                    0,
                    &cc_lib_dirs,
                    &mut visited,
                    &mut entries,
                )?;
            } else if *lib == "c" {
                anyhow::bail!("missing required libc.so via `cc -print-file-name=libc.so`");
            } else {
                let a_name = format!("lib{lib}.a");
                if let Some(path) = cc_print_file_name(&a_name) {
                    capture_library_file(
                        &path,
                        &a_name,
                        0,
                        &cc_lib_dirs,
                        &mut visited,
                        &mut entries,
                    )?;
                }
            }
        }

        // 5. Manifest & deterministic packing.
        let metadata = SysrootMetadata {
            version: SYSROOT_METADATA_VERSION,
            target_triple: target_triple.to_string(),
            client_glibc: (glibc.major, glibc.minor),
            pt_interp,
            has_pie_crt: true,
            has_non_pie_crt,
        };
        let meta_bytes =
            serde_json::to_vec_pretty(&metadata).context("failed to serialize SysrootMetadata")?;
        anyhow::ensure!(
            meta_bytes.len() <= MAX_SYSROOT_METADATA_BYTES,
            "serialized SysrootMetadata exceeds {MAX_SYSROOT_METADATA_BYTES} bytes"
        );
        entries.push(TreeEntry {
            rel_path: SYSROOT_METADATA_REL_PATH.to_string(),
            kind: TreeEntryKind::Regular {
                is_executable: false,
                data: meta_bytes,
            },
        });

        let mut deduped = deduplicate_entries(entries)?;
        let bytes = encode_tree_bundle(&mut deduped)?;
        let byte_len = bytes.len() as u64;
        let digest = blake3::hash(&bytes).to_hex().to_string();

        Ok(BaseSysrootBundle {
            digest,
            bytes,
            byte_len,
            metadata,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    fn valid_sample_metadata() -> SysrootMetadata {
        SysrootMetadata {
            version: SYSROOT_METADATA_VERSION,
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            client_glibc: (2, 39),
            pt_interp: "/lib64/ld-linux-x86-64.so.2".to_string(),
            has_pie_crt: true,
            has_non_pie_crt: true,
        }
    }

    #[test]
    fn load_sysroot_metadata_validates_fields_and_rejects_malformed() {
        let dir = TempDir::new().unwrap();
        let meta_path = dir.path().join(SYSROOT_METADATA_REL_PATH);

        // Missing file -> Err
        assert!(load_sysroot_metadata(dir.path()).is_err());

        // Valid roundtrip
        let valid = valid_sample_metadata();
        fs::write(&meta_path, serde_json::to_vec_pretty(&valid).unwrap()).unwrap();
        assert_eq!(load_sysroot_metadata(dir.path()).unwrap(), valid);

        // Malformed JSON -> Err
        fs::write(&meta_path, b"{not valid json").unwrap();
        assert!(load_sysroot_metadata(dir.path()).is_err());

        // Symlink metadata.json -> Err
        let target_file = dir.path().join("other.json");
        fs::write(&target_file, serde_json::to_vec_pretty(&valid).unwrap()).unwrap();
        fs::remove_file(&meta_path).unwrap();
        symlink(&target_file, &meta_path).unwrap();
        assert!(load_sysroot_metadata(dir.path()).is_err());
        fs::remove_file(&meta_path).unwrap();

        // Directory named metadata.json -> Err
        fs::create_dir(&meta_path).unwrap();
        assert!(load_sysroot_metadata(dir.path()).is_err());
        fs::remove_dir(&meta_path).unwrap();

        // Oversized (> 64 KiB) -> Err
        let mut oversized = valid.clone();
        oversized.target_triple = "a".repeat(MAX_SYSROOT_METADATA_BYTES + 1);
        let oversized_bytes = serde_json::to_vec(&oversized).unwrap();
        assert!(oversized_bytes.len() > MAX_SYSROOT_METADATA_BYTES);
        fs::write(&meta_path, &oversized_bytes).unwrap();
        assert!(load_sysroot_metadata(dir.path()).is_err());

        // Field validation rejections
        let mut bad_cases: Vec<SysrootMetadata> = Vec::new();
        let mut m = valid.clone();
        m.version = 2;
        bad_cases.push(m);

        for bad_triple in ["", "-bad", "a/b", "x86_64..gnu"] {
            let mut m = valid.clone();
            m.target_triple = bad_triple.to_string();
            bad_cases.push(m);
        }

        let mut m = valid.clone();
        m.client_glibc = (1, 99);
        bad_cases.push(m);

        for bad_interp in [
            "".to_string(),
            "lib64/ld-linux-x86-64.so.2".to_string(),
            "/lib64/ld linux.so.2".to_string(),
            "/lib64/ld\nlinux.so.2".to_string(),
            "/lib64/../etc/ld.so".to_string(),
            format!("/{}", "a".repeat(256)),
        ] {
            let mut m = valid.clone();
            m.pt_interp = bad_interp;
            bad_cases.push(m);
        }

        let mut m = valid;
        m.has_pie_crt = false;
        bad_cases.push(m);

        for case in bad_cases {
            fs::write(&meta_path, serde_json::to_vec_pretty(&case).unwrap()).unwrap();
            assert!(
                load_sysroot_metadata(dir.path()).is_err(),
                "expected rejection for metadata: {case:?}"
            );
        }
    }

    #[test]
    fn build_client_base_sysroot_rejects_invalid_target_triple() {
        assert!(build_client_base_sysroot("../bad").is_err());
        assert!(build_client_base_sysroot("").is_err());
        assert!(build_client_base_sysroot("x86_64/unknown-linux-gnu").is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_validates_static_archives_and_filenames() {
        assert!(
            linux::validate_static_archive(b"!<thin>\n/bad/path\n", Path::new("libthin.a")).is_err()
        );
        assert!(linux::validate_static_archive(b"not-an-archive", Path::new("libbad.a")).is_err());
        assert!(linux::validate_static_archive(b"!<arch>\n", Path::new("libgood.a")).is_ok());

        for bad in ["", ".", "..", "a/b", "a\0b", "bad\"name.so", "bad\nname.so", "bad\x1b.so"] {
            assert!(
                linux::validate_single_filename(bad, "soname").is_err(),
                "expected rejection for {bad:?}"
            );
        }
        assert!(linux::validate_single_filename("libc.so.6", "soname").is_ok());
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    fn make_dirs_writable_top_down(root: &Path) {
        use std::os::unix::fs::PermissionsExt;
        if !root.exists() {
            return;
        }
        for entry in walkdir::WalkDir::new(root)
            .follow_links(false)
            .contents_first(false)
            .into_iter()
            .flatten()
        {
            if entry.file_type().is_dir()
                && let Ok(meta) = entry.metadata()
            {
                let mode = meta.permissions().mode();
                if (mode & 0o700) != 0o700 {
                    let _ = fs::set_permissions(
                        entry.path(),
                        fs::Permissions::from_mode(mode | 0o700),
                    );
                }
            }
        }
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    fn find_host_triple_and_lld() -> (String, std::path::PathBuf, bool) {
        let vv = std::process::Command::new("rustc")
            .arg("-vV")
            .output()
            .expect("rustc -vV");
        assert!(vv.status.success());
        let (_, _, _, host_triple, _) =
            crate::worker::toolchain::parse_rustc_vv(&String::from_utf8_lossy(&vv.stdout))
                .expect("parse rustc -vV");

        if let Ok(sr) = std::process::Command::new("rustc")
            .args(["--print", "sysroot"])
            .output()
            && sr.status.success()
        {
            let sysroot = String::from_utf8_lossy(&sr.stdout).trim().to_string();
            let rust_lld = std::path::PathBuf::from(&sysroot)
                .join("lib")
                .join("rustlib")
                .join(&host_triple)
                .join("bin")
                .join("rust-lld");
            if rust_lld.is_file() {
                return (host_triple, rust_lld, true);
            }
            let gcc_ld_lld = std::path::PathBuf::from(&sysroot)
                .join("lib")
                .join("rustlib")
                .join(&host_triple)
                .join("bin")
                .join("gcc-ld")
                .join("ld.lld");
            if gcc_ld_lld.is_file() {
                return (host_triple, gcc_ld_lld, false);
            }
        }
        (host_triple, std::path::PathBuf::from("ld.lld"), false)
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[test]
    fn build_base_sysroot_is_deterministic_valid_and_links_runnable_binary_with_lld() {
        let (host_triple, lld_bin, needs_flavor_gnu) = find_host_triple_and_lld();

        let bundle_a = build_client_base_sysroot(&host_triple).expect("build sysroot A");
        let bundle_b = build_client_base_sysroot(&host_triple).expect("build sysroot B");
        assert_eq!(bundle_a.digest, bundle_b.digest);
        assert_eq!(bundle_a.bytes, bundle_b.bytes);
        assert_eq!(bundle_a.byte_len, bundle_a.bytes.len() as u64);

        // Declare tempdir BEFORE the RAII drop guard so reverse drop order restores 0o700
        // before TempDir::drop invokes remove_dir_all.
        let tempdir = TempDir::new().expect("tempdir");
        let unpacked = tempdir.path().join("sysroot");
        struct RestoreWritableGuard(std::path::PathBuf);
        impl Drop for RestoreWritableGuard {
            fn drop(&mut self) {
                make_dirs_writable_top_down(&self.0);
            }
        }
        let _restore_guard = RestoreWritableGuard(unpacked.clone());

        crate::tree_bundle::unpack_to_readonly_dir(
            &bundle_a.bytes,
            &unpacked,
            crate::tree_bundle::MAX_TREE_BUNDLE_EXTRACT_BYTES,
        )
        .expect("unpack sysroot read-only");

        let meta = load_sysroot_metadata(&unpacked).expect("load_sysroot_metadata");
        let host_glibc =
            crate::worker::toolchain::detect_glibc_version().expect("host glibc version");
        assert_eq!(meta.client_glibc, (host_glibc.major, host_glibc.minor));
        assert!(!meta.pt_interp.is_empty());
        assert!(meta.has_pie_crt);

        assert!(unpacked.join("crt/Scrt1.o").is_file());
        let libc_so_path = unpacked.join("lib/libc.so");
        assert!(libc_so_path.exists(), "missing lib/libc.so");
        let libc_so_text = fs::read_to_string(&libc_so_path).expect("read lib/libc.so");
        assert!(
            libc_so_text.contains("=/lib/"),
            "expected sysroot-rooted =/lib/ in lib/libc.so, got: {libc_so_text}"
        );
        assert!(
            !libc_so_text.contains("/usr/") && !libc_so_text.contains("/lib64/"),
            "unexpected host path leaked in lib/libc.so: {libc_so_text}"
        );

        let libc_so_6 = fs::read(unpacked.join("lib/libc.so.6")).expect("read lib/libc.so.6");
        assert!(
            crate::elf::parse_dt_needed(&libc_so_6)
                .expect("parse_dt_needed on libc.so.6 stub")
                .is_empty()
        );
        assert!(unpacked.join("lib/libm.so").exists(), "missing lib/libm.so");

        // Compile & link real PIE binary using ONLY the unpacked virtual sysroot.
        let work_dir = tempdir.path().join("work");
        fs::create_dir_all(&work_dir).unwrap();
        let c_path = work_dir.join("sysroot_test.c");
        fs::write(
            &c_path,
            r#"
#include <math.h>
#include <pthread.h>
#include <stdio.h>
extern char **environ;
int main(void) {
    volatile double x = 9.0;
    double r = sqrt(x);
    pthread_t self = pthread_self();
    printf("sysroot-ok:%d:%d:%d\n", (int)r, environ != NULL ? 1 : 0, self != 0 ? 1 : 0);
    return 0;
}
"#,
        )
        .unwrap();

        let pie_obj = work_dir.join("test_pie.o");
        let cc_pie = std::process::Command::new("cc")
            .args(["-c", "-fPIE", "-O2"])
            .arg(&c_path)
            .arg("-o")
            .arg(&pie_obj)
            .status()
            .expect("cc -c -fPIE");
        assert!(cc_pie.success());

        let pie_bin = work_dir.join("app_pie");
        let mut lld_cmd = std::process::Command::new(&lld_bin);
        if needs_flavor_gnu {
            lld_cmd.args(["-flavor", "gnu"]);
        }
        lld_cmd
            .arg(format!("--sysroot={}", unpacked.display()))
            .arg("-pie")
            .arg(format!("--dynamic-linker={}", meta.pt_interp))
            .arg("-L")
            .arg(unpacked.join("lib"))
            .arg(unpacked.join("crt/Scrt1.o"))
            .arg(unpacked.join("crt/crti.o"))
            .arg(unpacked.join("crt/crtbeginS.o"))
            .arg(&pie_obj)
            .args(["-lc", "-lm", "-lpthread", "-lgcc_s"])
            .arg(unpacked.join("crt/crtendS.o"))
            .arg(unpacked.join("crt/crtn.o"))
            .arg("-o")
            .arg(&pie_bin);
        let lld_out = lld_cmd.output().expect("run lld PIE");
        assert!(
            lld_out.status.success(),
            "lld PIE link failed: {}",
            String::from_utf8_lossy(&lld_out.stderr)
        );

        let run_pie = std::process::Command::new(&pie_bin)
            .output()
            .expect("run pie_bin");
        assert!(run_pie.status.success());
        assert_eq!(String::from_utf8_lossy(&run_pie.stdout), "sysroot-ok:3:1:1\n");

        if meta.has_non_pie_crt {
            let nopie_obj = work_dir.join("test_nopie.o");
            let cc_nopie = std::process::Command::new("cc")
                .args(["-c", "-fno-pie", "-O2"])
                .arg(&c_path)
                .arg("-o")
                .arg(&nopie_obj)
                .status()
                .expect("cc -c -fno-pie");
            assert!(cc_nopie.success());

            let nopie_bin = work_dir.join("app_nopie");
            let mut lld_cmd = std::process::Command::new(&lld_bin);
            if needs_flavor_gnu {
                lld_cmd.args(["-flavor", "gnu"]);
            }
            lld_cmd
                .arg(format!("--sysroot={}", unpacked.display()))
                .arg(format!("--dynamic-linker={}", meta.pt_interp))
                .arg("-L")
                .arg(unpacked.join("lib"))
                .arg(unpacked.join("crt/crt1.o"))
                .arg(unpacked.join("crt/crti.o"))
                .arg(unpacked.join("crt/crtbegin.o"))
                .arg(&nopie_obj)
                .args(["-lc", "-lm", "-lpthread", "-lgcc_s"])
                .arg(unpacked.join("crt/crtend.o"))
                .arg(unpacked.join("crt/crtn.o"))
                .arg("-o")
                .arg(&nopie_bin);
            let lld_out = lld_cmd.output().expect("run lld non-PIE");
            assert!(
                lld_out.status.success(),
                "lld non-PIE link failed: {}",
                String::from_utf8_lossy(&lld_out.stderr)
            );

            let run_nopie = std::process::Command::new(&nopie_bin)
                .output()
                .expect("run nopie_bin");
            assert!(run_nopie.status.success());
            assert_eq!(
                String::from_utf8_lossy(&run_nopie.stdout),
                "sysroot-ok:3:1:1\n"
            );
        }
    }
}
