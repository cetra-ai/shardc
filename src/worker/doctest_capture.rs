use std::fs::OpenOptions;
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::Context as _;

use crate::doctest::{
    DOCTEST_CAPTURE_BIN_NAME, DOCTEST_MANIFEST_FILENAME, DOCTEST_MANIFEST_SCHEMA_VERSION,
    DOCTEST_OUTPUT_SUBDIR, DoctestExecutableEntry, DoctestManifest, ENV_DOCTEST_CAPTURE_DIR,
    MAX_CAPTURED_DOCTEST_BIN_BYTES, MAX_CAPTURED_DOCTEST_BINS, MAX_CAPTURED_DOCTEST_TOTAL_BYTES,
    binary_bytes_indicate_merged_doctest, validate_doctest_manifest,
};
use crate::worker::safe_fs;

static CAPTURE_SEQ: AtomicU64 = AtomicU64::new(0);

fn next_capture_suffix() -> String {
    let pid = std::process::id();
    let seq = CAPTURE_SEQ.fetch_add(1, Ordering::Relaxed);
    let id = uuid::Uuid::new_v4();
    format!("{pid}-{seq}-{id}")
}

/// Atomically creates or updates `<canonical_bin_dir>/shardc-doctest-capture` pointing to
/// absolutized `self_exe` (unique temp symlink + rename, mirroring `ensure_lld_driver_symlink`).
pub fn ensure_doctest_capture_symlink(bin_dir: &Path, self_exe: &Path) -> anyhow::Result<PathBuf> {
    std::fs::create_dir_all(bin_dir).with_context(|| {
        format!(
            "failed to create worker bin directory {}",
            bin_dir.display()
        )
    })?;
    let canonical_bin_dir = std::fs::canonicalize(bin_dir).with_context(|| {
        format!(
            "failed to canonicalize worker bin directory {}",
            bin_dir.display()
        )
    })?;
    let abs_self_exe = if self_exe.is_relative() {
        std::env::current_dir()
            .context("failed to read current_dir for doctest capture symlink")?
            .join(self_exe)
    } else {
        self_exe.to_path_buf()
    };

    let link_path = canonical_bin_dir.join(DOCTEST_CAPTURE_BIN_NAME);
    if std::fs::read_link(&link_path).ok().as_deref() == Some(abs_self_exe.as_path()) {
        return Ok(link_path);
    }

    let tmp_path = canonical_bin_dir.join(format!(
        ".{DOCTEST_CAPTURE_BIN_NAME}.tmp.{}.{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::os::unix::fs::symlink(&abs_self_exe, &tmp_path).with_context(|| {
        format!(
            "failed to create temporary doctest capture symlink {} -> {}",
            tmp_path.display(),
            abs_self_exe.display()
        )
    })?;
    if let Err(err) = std::fs::rename(&tmp_path, &link_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err).with_context(|| {
            format!(
                "failed to install doctest capture symlink {} -> {}",
                link_path.display(),
                abs_self_exe.display()
            )
        });
    }
    Ok(link_path)
}

fn is_hard_link_unsupported(err: &std::io::Error) -> bool {
    err.raw_os_error().is_some_and(|code| {
        code == libc::EPERM
            || code == libc::EXDEV
            || code == libc::ENOTSUP
            || code == libc::EOPNOTSUPP
    })
}

/// Race-free inner capture entrypoint (called by `run_doctest_capture_from_env` and directly by
/// parallel unit tests without mutating process env under Edition 2024!).
/// Lock-free and concurrency-safe across parallel unmerged rustdoc threads & processes:
/// 1. Requires `args.first()` (`<rust_out>`).
/// 2. Generates unique suffix using `pid`, `AtomicU64` sequence counter, and `uuid::Uuid::new_v4()`.
/// 3. Creates `<capture_dir>/.tmp-<suffix>` with `OpenOptions::new().write(true).create_new(true).mode(0o755)`,
///    copies `<rust_out>` bytes into it, flushes & closes, then atomically publishes to
///    `dst = capture_dir.join(format!("bin-{suffix}"))` via `std::fs::hard_link(&tmp, &dst)`
///    (retrying with a new suffix on `ErrorKind::AlreadyExists`, never clobbering an existing file!)
///    followed by `std::fs::remove_file(&tmp)` (falling back to `std::fs::rename` only on
///    `EPERM`/`EXDEV`/`ENOTSUP`/`EOPNOTSUPP` where hard-links are unsupported; unlinking `&tmp` on any error).
/// 4. Writes NO untrusted metadata or argv; returns exit code `0` on success, non-zero on error.
pub fn run_doctest_capture_to_dir(capture_dir: &Path, args: &[String]) -> i32 {
    let Some(src_arg) = args.first().filter(|s| !s.is_empty()) else {
        eprintln!("{DOCTEST_CAPTURE_BIN_NAME}: missing binary path argument");
        return 1;
    };

    let mut src_file = match std::fs::File::open(src_arg) {
        Ok(f) => f,
        Err(err) => {
            eprintln!("{DOCTEST_CAPTURE_BIN_NAME}: failed opening {src_arg}: {err}");
            return 1;
        }
    };

    let mut tmp_path = None;
    let mut tmp_file = None;
    for _ in 0..16 {
        let suffix = next_capture_suffix();
        let candidate = capture_dir.join(format!(".tmp-{suffix}"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o755)
            .open(&candidate)
        {
            Ok(f) => {
                tmp_path = Some(candidate);
                tmp_file = Some(f);
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                eprintln!(
                    "{DOCTEST_CAPTURE_BIN_NAME}: failed creating temp file {}: {err}",
                    candidate.display()
                );
                return 1;
            }
        }
    }
    let (Some(tmp), Some(mut out)) = (tmp_path, tmp_file) else {
        eprintln!("{DOCTEST_CAPTURE_BIN_NAME}: exhausted temp file suffix retries");
        return 1;
    };

    if let Err(err) = std::io::copy(&mut src_file, &mut out).and_then(|_| out.flush()) {
        drop(out);
        let _ = std::fs::remove_file(&tmp);
        eprintln!("{DOCTEST_CAPTURE_BIN_NAME}: failed copying {src_arg}: {err}");
        return 1;
    }
    drop(out);

    for _ in 0..16 {
        let suffix = next_capture_suffix();
        let dst = capture_dir.join(format!("bin-{suffix}"));
        match std::fs::hard_link(&tmp, &dst) {
            Ok(()) => {
                let _ = std::fs::remove_file(&tmp);
                return 0;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) if is_hard_link_unsupported(&err) => {
                if let Err(rename_err) = std::fs::rename(&tmp, &dst) {
                    let _ = std::fs::remove_file(&tmp);
                    eprintln!(
                        "{DOCTEST_CAPTURE_BIN_NAME}: failed publishing {}: {rename_err}",
                        dst.display()
                    );
                    return 1;
                }
                return 0;
            }
            Err(err) => {
                let _ = std::fs::remove_file(&tmp);
                eprintln!(
                    "{DOCTEST_CAPTURE_BIN_NAME}: failed linking {}: {err}",
                    dst.display()
                );
                return 1;
            }
        }
    }

    let _ = std::fs::remove_file(&tmp);
    eprintln!("{DOCTEST_CAPTURE_BIN_NAME}: exhausted destination suffix retries");
    1
}

/// Reads `ENV_DOCTEST_CAPTURE_DIR` and delegates to `run_doctest_capture_to_dir`.
pub fn run_doctest_capture_from_env(args: &[String]) -> i32 {
    let Some(capture_dir) = std::env::var_os(ENV_DOCTEST_CAPTURE_DIR).filter(|s| !s.is_empty())
    else {
        eprintln!("{DOCTEST_CAPTURE_BIN_NAME}: {ENV_DOCTEST_CAPTURE_DIR} is not set");
        return 1;
    };
    run_doctest_capture_to_dir(Path::new(&capture_dir), args)
}

fn wipe_and_create_dir(dir: &Path) -> anyhow::Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            std::fs::remove_file(dir)
                .with_context(|| format!("failed removing non-dir {}", dir.display()))?;
        } else {
            std::fs::remove_dir_all(dir)
                .with_context(|| format!("failed removing dir {}", dir.display()))?;
        }
    }
    std::fs::create_dir_all(dir)
        .with_context(|| format!("failed creating dir {}", dir.display()))?;
    Ok(())
}

struct CapturedBinary {
    is_merged: bool,
    digest: String,
    bytes: Vec<u8>,
}

/// Host-side post-exit consolidation (runs ONLY on the host worker after `rustdoc` exits 0):
/// 1. Wipes & recreates `emit_dir` cleanly (defense-in-depth against non-ns writes to `emit/`).
/// 2. Scans `capture_dir`:
///    - Rejects ANY symlink, subdirectory, or non-regular entry via `fs::symlink_metadata`.
///    - Ignores `.tmp-*` incomplete temp files; rejects any unexpected regular filename NOT
///      starting with `"bin-"` or `".tmp-"`.
///    - Enforces `bin_entries.len() <= MAX_CAPTURED_DOCTEST_BINS` BEFORE reading files.
/// 3. Opens each `"bin-*"` file via `safe_fs::open_confined_regular_file(capture_dir, Path::new(&name))`,
///    enforces `MAX_CAPTURED_DOCTEST_BIN_BYTES` and running `MAX_CAPTURED_DOCTEST_TOTAL_BYTES`.
/// 4. Hashes each binary with BLAKE3, verifies binary header magic dispatched on
///    `crate::worker::toolchain::is_darwin_target(target_triple)` (Mach-O 64-bit magic
///    `[0xcf, 0xfa, 0xed, 0xfe]` vs `crate::elf::is_elf_bytes(&bytes)`), and computes
///    `is_merged = binary_bytes_indicate_merged_doctest(&bytes)` host-side.
/// 5. Sorts entries deterministically by `(!is_merged, digest)` (merged runners first, then digest).
/// 6. Writes each binary to `<emit_dir>/doctests/<idx>/rust_out` (`0o755`) and writes canonical
///    `<emit_dir>/doctest-manifest.json` (`DoctestManifest { schema_version: 1, executables }`),
///    ALWAYS emitting `doctest-manifest.json` even when `executables` is empty!
pub fn consolidate_captured_doctests(
    capture_dir: &Path,
    emit_dir: &Path,
    target_triple: &str,
) -> anyhow::Result<DoctestManifest> {
    wipe_and_create_dir(emit_dir)?;

    let mut bin_names = Vec::new();
    let read_dir = std::fs::read_dir(capture_dir).with_context(|| {
        format!(
            "failed reading doctest capture directory {}",
            capture_dir.display()
        )
    })?;
    for entry_res in read_dir {
        let entry = entry_res.with_context(|| {
            format!(
                "failed iterating doctest capture directory {}",
                capture_dir.display()
            )
        })?;
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path).with_context(|| {
            format!(
                "failed reading symlink_metadata for captured entry {}",
                path.display()
            )
        })?;
        if !meta.file_type().is_file() {
            anyhow::bail!(
                "rejected non-regular entry in doctest capture directory: {}",
                path.display()
            );
        }
        let name = entry.file_name().into_string().map_err(|raw| {
            anyhow::anyhow!(
                "rejected non-UTF-8 filename in doctest capture directory: {:?}",
                raw
            )
        })?;
        if name.starts_with(".tmp-") {
            continue;
        }
        if !name.starts_with("bin-") {
            anyhow::bail!("rejected unexpected file in doctest capture directory: {name:?}");
        }
        bin_names.push(name);
    }

    if bin_names.len() > MAX_CAPTURED_DOCTEST_BINS {
        anyhow::bail!(
            "captured doctest binary count {} exceeds max {}",
            bin_names.len(),
            MAX_CAPTURED_DOCTEST_BINS
        );
    }

    let is_darwin = crate::worker::toolchain::is_darwin_target(target_triple);
    let mut total_bytes = 0u64;
    let mut captured = Vec::with_capacity(bin_names.len());
    for name in bin_names {
        let mut file = safe_fs::open_confined_regular_file(capture_dir, Path::new(&name))
            .with_context(|| format!("failed opening captured doctest binary {name:?}"))?;
        let remaining_total = MAX_CAPTURED_DOCTEST_TOTAL_BYTES.saturating_sub(total_bytes);
        let max_for_file = MAX_CAPTURED_DOCTEST_BIN_BYTES.min(remaining_total);
        let max_usize = usize::try_from(max_for_file).unwrap_or(usize::MAX);
        let bytes = safe_fs::read_opened_file_bounded(&mut file, max_usize).with_context(|| {
            format!("captured doctest binary {name:?} exceeded byte limit or read failed")
        })?;
        total_bytes = total_bytes.saturating_add(bytes.len() as u64);

        let valid_magic = if is_darwin {
            bytes.starts_with(&[0xcf, 0xfa, 0xed, 0xfe])
        } else {
            crate::elf::is_elf_bytes(&bytes)
        };
        if !valid_magic {
            anyhow::bail!(
                "captured doctest binary {name:?} has invalid executable magic for target {target_triple}"
            );
        }

        let digest = blake3::hash(&bytes).to_hex().to_string();
        let is_merged = binary_bytes_indicate_merged_doctest(&bytes);
        captured.push(CapturedBinary {
            is_merged,
            digest,
            bytes,
        });
    }

    captured.sort_by(|a, b| (!a.is_merged, &a.digest).cmp(&(!b.is_merged, &b.digest)));

    let mut executables = Vec::with_capacity(captured.len());
    for (idx, item) in captured.into_iter().enumerate() {
        let rel_path = format!("{DOCTEST_OUTPUT_SUBDIR}/{idx}/rust_out");
        let dst_path = emit_dir.join(&rel_path);
        let parent = dst_path
            .parent()
            .expect("doctests/<idx>/rust_out has parent");
        std::fs::create_dir_all(parent).with_context(|| {
            format!(
                "failed creating doctest output directory {}",
                parent.display()
            )
        })?;
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o755)
            .open(&dst_path)
            .with_context(|| format!("failed creating doctest output {}", dst_path.display()))?;
        out.write_all(&item.bytes)
            .and_then(|_| out.flush())
            .with_context(|| format!("failed writing doctest output {}", dst_path.display()))?;
        std::fs::set_permissions(&dst_path, std::fs::Permissions::from_mode(0o755))
            .with_context(|| format!("failed setting mode 0755 on {}", dst_path.display()))?;
        executables.push(DoctestExecutableEntry {
            rel_path,
            is_merged: item.is_merged,
            digest: item.digest,
        });
    }

    let manifest = DoctestManifest {
        schema_version: DOCTEST_MANIFEST_SCHEMA_VERSION,
        executables,
    };
    validate_doctest_manifest(&manifest).map_err(|e| anyhow::anyhow!("{e}"))?;

    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .context("failed serializing doctest-manifest.json")?;
    let manifest_path = emit_dir.join(DOCTEST_MANIFEST_FILENAME);
    std::fs::write(&manifest_path, manifest_bytes).with_context(|| {
        format!(
            "failed writing doctest manifest {}",
            manifest_path.display()
        )
    })?;

    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_elf_with_markers(merged: bool, tag: &str) -> Vec<u8> {
        let mut bytes = b"\x7fELF\x02\x01\x01\x00".to_vec();
        bytes.extend_from_slice(tag.as_bytes());
        if merged {
            bytes.extend_from_slice(b"\0RUSTDOC_DOCTEST_BIN_PATH\0");
            bytes.extend_from_slice(b"No rustdoc doctest environment variable provided\0");
        }
        bytes
    }

    #[test]
    fn capture_concurrent_and_consolidate_validates_bounds_symlinks_and_zero_exe() {
        let tmp = tempfile::tempdir().unwrap();

        // 1. Concurrent capture across parallel threads produces unique non-clobbered files.
        let capture_dir = tmp.path().join("cap_concurrent");
        std::fs::create_dir_all(&capture_dir).unwrap();
        let src_dir = tmp.path().join("src_bins");
        std::fs::create_dir_all(&src_dir).unwrap();

        let standalone_bytes = fake_elf_with_markers(false, "standalone-a");
        let merged_bytes = fake_elf_with_markers(true, "merged-b");
        let standalone_src = src_dir.join("standalone_rust_out");
        let merged_src = src_dir.join("merged_rust_out");
        std::fs::write(&standalone_src, &standalone_bytes).unwrap();
        std::fs::write(&merged_src, &merged_bytes).unwrap();
        // Pre-populate an incomplete temp file that consolidation must ignore.
        std::fs::write(capture_dir.join(".tmp-stale-incomplete"), b"partial").unwrap();

        std::thread::scope(|scope| {
            for idx in 0..8 {
                let cap_c = capture_dir.clone();
                let bin_path = if idx % 2 == 0 {
                    standalone_src.clone()
                } else {
                    merged_src.clone()
                };
                scope.spawn(move || {
                    let rc = run_doctest_capture_to_dir(
                        &cap_c,
                        &[
                            bin_path.to_string_lossy().into_owned(),
                            "--ignored-arg".to_string(),
                        ],
                    );
                    assert_eq!(rc, 0);
                });
            }
        });

        let emit_dir = tmp.path().join("emit_ok");
        // Pre-populate stale file in emit_dir to verify wipe & recreate defense-in-depth.
        std::fs::create_dir_all(&emit_dir).unwrap();
        std::fs::write(emit_dir.join("stale.txt"), b"should-be-wiped").unwrap();

        let manifest =
            consolidate_captured_doctests(&capture_dir, &emit_dir, "x86_64-unknown-linux-gnu")
                .unwrap();
        assert!(!emit_dir.join("stale.txt").exists());
        assert_eq!(manifest.schema_version, DOCTEST_MANIFEST_SCHEMA_VERSION);
        assert_eq!(manifest.executables.len(), 8);
        // Merged runners sorted first (`!is_merged`), then standalone.
        assert!(manifest.executables[0..4].iter().all(|e| e.is_merged));
        assert!(manifest.executables[4..8].iter().all(|e| !e.is_merged));
        let merged_digest = blake3::hash(&merged_bytes).to_hex().to_string();
        let standalone_digest = blake3::hash(&standalone_bytes).to_hex().to_string();
        assert!(manifest.executables[0..4].iter().all(|e| e.digest == merged_digest));
        assert!(manifest.executables[4..8].iter().all(|e| e.digest == standalone_digest));
        for (idx, entry) in manifest.executables.iter().enumerate() {
            assert_eq!(entry.rel_path, format!("doctests/{idx}/rust_out"));
            let out_bin = emit_dir.join(&entry.rel_path);
            assert!(out_bin.is_file());
            let mode = std::fs::metadata(&out_bin).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755);
        }
        let disk_manifest: DoctestManifest =
            serde_json::from_slice(&std::fs::read(emit_dir.join(DOCTEST_MANIFEST_FILENAME)).unwrap())
                .unwrap();
        assert_eq!(disk_manifest, manifest);

        // 2. Empty capture dir (0-executable crate) still writes valid empty doctest-manifest.json.
        let empty_cap = tmp.path().join("cap_empty");
        std::fs::create_dir_all(&empty_cap).unwrap();
        let empty_emit = tmp.path().join("emit_empty");
        let empty_manifest =
            consolidate_captured_doctests(&empty_cap, &empty_emit, "x86_64-unknown-linux-gnu")
                .unwrap();
        assert!(empty_manifest.executables.is_empty());
        assert!(empty_emit.join(DOCTEST_MANIFEST_FILENAME).is_file());

        // 3. Symlink in capture dir rejected.
        let sym_cap = tmp.path().join("cap_symlink");
        std::fs::create_dir_all(&sym_cap).unwrap();
        std::os::unix::fs::symlink(&merged_src, sym_cap.join("bin-evil")).unwrap();
        let err = consolidate_captured_doctests(
            &sym_cap,
            &tmp.path().join("emit_sym"),
            "x86_64-unknown-linux-gnu",
        )
        .unwrap_err();
        assert!(err.to_string().contains("non-regular"), "unexpected err: {err}");

        // 4. Subdirectory in capture dir rejected.
        let dir_cap = tmp.path().join("cap_subdir");
        std::fs::create_dir_all(dir_cap.join("bin-dir")).unwrap();
        let err = consolidate_captured_doctests(
            &dir_cap,
            &tmp.path().join("emit_dir"),
            "x86_64-unknown-linux-gnu",
        )
        .unwrap_err();
        assert!(err.to_string().contains("non-regular"), "unexpected err: {err}");

        // 5. Unexpected filename rejected.
        let bad_name_cap = tmp.path().join("cap_bad_name");
        std::fs::create_dir_all(&bad_name_cap).unwrap();
        std::fs::write(bad_name_cap.join("rogue.txt"), &merged_bytes).unwrap();
        let err = consolidate_captured_doctests(
            &bad_name_cap,
            &tmp.path().join("emit_bad_name"),
            "x86_64-unknown-linux-gnu",
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("unexpected file"),
            "unexpected err: {err}"
        );

        // 6. Count cap enforced before reading files.
        let over_cap = tmp.path().join("cap_over_count");
        std::fs::create_dir_all(&over_cap).unwrap();
        for i in 0..=MAX_CAPTURED_DOCTEST_BINS {
            std::fs::write(over_cap.join(format!("bin-{i}")), b"not-even-elf").unwrap();
        }
        let err = consolidate_captured_doctests(
            &over_cap,
            &tmp.path().join("emit_over"),
            "x86_64-unknown-linux-gnu",
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("exceeds max"),
            "unexpected err: {err}"
        );

        // 7. Invalid binary magic rejected (ELF vs Darwin Mach-O).
        let bad_magic_cap = tmp.path().join("cap_bad_magic");
        std::fs::create_dir_all(&bad_magic_cap).unwrap();
        std::fs::write(bad_magic_cap.join("bin-bad"), b"#!/bin/sh\necho hi\n").unwrap();
        let err = consolidate_captured_doctests(
            &bad_magic_cap,
            &tmp.path().join("emit_bad_magic"),
            "x86_64-unknown-linux-gnu",
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("invalid executable magic"),
            "unexpected err: {err}"
        );

        let darwin_cap = tmp.path().join("cap_darwin");
        std::fs::create_dir_all(&darwin_cap).unwrap();
        let mut macho = vec![0xcf, 0xfa, 0xed, 0xfe, 0x0c, 0x00, 0x00, 0x01];
        macho.extend_from_slice(b"\0RUSTDOC_DOCTEST_BIN_PATH\0No rustdoc doctest environment variable provided\0");
        std::fs::write(darwin_cap.join("bin-macho"), &macho).unwrap();
        let darwin_manifest = consolidate_captured_doctests(
            &darwin_cap,
            &tmp.path().join("emit_darwin"),
            "aarch64-apple-darwin",
        )
        .unwrap();
        assert_eq!(darwin_manifest.executables.len(), 1);
        assert!(darwin_manifest.executables[0].is_merged);

        // Missing arg returns non-zero.
        assert_ne!(run_doctest_capture_to_dir(&capture_dir, &[]), 0);
    }
}
