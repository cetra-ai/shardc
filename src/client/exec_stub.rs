#[cfg(unix)]
mod unix_impl {
    use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::Context;

use crate::client::cargo_cmd::EXEC_STUB_BIN_NAME;
use crate::client::daemon::{CasBlobRequest, DaemonClient, HydrateOutcome, HydrateTarget};
use crate::config::Config;
use crate::stub::{
    ExecStubMetadata, MAX_EXEC_STUB_BYTES, StubArtifactKind, StubMetadata,
    has_build_script_stub_header, hydrate_exec_stub_from_file, read_build_script_stub_file,
    read_exec_stub_file,
};
use crate::transport::CoordinatorClientTransport;

/// Multi-call entry point when `argv[0]` basename is `shardc-exec-stub`.
/// Accepts raw `OsString` args from `std::env::args_os()` to preserve non-UTF-8 arguments.
pub fn run_exec_stub_cli(raw_os_args: &[OsString]) -> anyhow::Result<i32> {
    run_exec_stub_cli_with_config_loader(raw_os_args, || Config::load(None))
}

fn run_exec_stub_cli_with_config_loader<F>(
    raw_os_args: &[OsString],
    load_config: F,
) -> anyhow::Result<i32>
where
    F: FnOnce() -> anyhow::Result<Config>,
{
    if raw_os_args.len() < 2 {
        eprintln!("usage: shardc-exec-stub <stub-path> [args...]");
        return Ok(1);
    }

    let invoked_path = PathBuf::from(&raw_os_args[1]);
    let user_args = &raw_os_args[2..];
    let target_path = fs::canonicalize(&invoked_path)
        .with_context(|| format!("failed to resolve stub path {}", invoked_path.display()))?;

    if let Some(bs_meta) = read_build_script_stub_file(&target_path)? {
        return crate::client::build_script_cache::run_build_script_trampoline_cli(
            &target_path,
            &invoked_path,
            user_args,
            &bs_meta,
            load_config,
        );
    }
    if has_build_script_stub_header(&target_path) {
        eprintln!(
            "shardc-exec-stub: refusing to execute corrupted or tampered SHARDC_BUILD_SCRIPT_STUB_V1 stub {}; rebuild to regenerate it",
            target_path.display()
        );
        return Ok(1);
    }

    let Some(meta) = read_exec_stub_file(&target_path)? else {
        if has_exec_stub_shebang(&target_path) {
            eprintln!(
                "shardc-exec-stub: refusing to execute corrupted or tampered stub {} (invalid SHARDC_EXEC_STUB_V1 header or checksum); rebuild to regenerate it",
                target_path.display()
            );
            return Ok(1);
        }
        return exec_replacing_process(&target_path, &invoked_path, user_args);
    };

    let config = load_config()?;
    let stub_coord = meta.coordinator_url.trim_end_matches('/');
    let cfg_coord = config.client.coordinator_url.trim_end_matches('/');
    if stub_coord != cfg_coord {
        eprintln!(
            "shardc-exec-stub: stub {} was built against coordinator {} which differs from configured coordinator {}; refusing to redirect credentials (run with matching config or rebuild)",
            target_path.display(),
            stub_coord,
            cfg_coord
        );
        return Ok(1);
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("failed to initialize tokio runtime for shardc-exec-stub")?;
    let exec_path = match rt.block_on(hydrate_exec_stub_target(&config, &target_path, &meta))? {
        Some(path) => path,
        None => return Ok(1),
    };
    drop(rt);

    if read_exec_stub_file(&exec_path)?.is_some() || has_exec_stub_shebang(&exec_path) {
        eprintln!(
            "shardc-exec-stub: refusing to exec {} because it is still an unhydrated or tampered SHARDC_EXEC_STUB_V1 stub",
            exec_path.display()
        );
        return Ok(1);
    }

    exec_replacing_process(&exec_path, &invoked_path, user_args)
}

fn has_exec_stub_shebang(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.file_type().is_file() {
        return false;
    }
    let Ok(file) = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    else {
        return false;
    };
    let mut buf = Vec::with_capacity(MAX_EXEC_STUB_BYTES);
    if file
        .take(MAX_EXEC_STUB_BYTES as u64)
        .read_to_end(&mut buf)
        .is_err()
    {
        return false;
    }
    has_exec_stub_shebang_bytes(&buf)
}

fn has_exec_stub_shebang_bytes(buf: &[u8]) -> bool {
    if !buf.starts_with(b"#!") {
        return false;
    }
    let first_line = buf.split(|&b| b == b'\n').next().unwrap_or(buf);
    let first_line = first_line.strip_suffix(b"\r").unwrap_or(first_line);
    let after_shebang = &first_line[2..];
    let trimmed_start = after_shebang
        .iter()
        .position(|&b| b != b' ' && b != b'\t')
        .map(|idx| &after_shebang[idx..])
        .unwrap_or(&[]);
    let interp_end = trimmed_start
        .iter()
        .position(|b| b.is_ascii_whitespace())
        .unwrap_or(trimmed_start.len());
    let interp_bytes = &trimmed_start[..interp_end];
    if interp_bytes.is_empty() {
        return false;
    }
    let interp = OsStr::from_bytes(interp_bytes);
    if Path::new(interp).file_name() == Some(OsStr::new(EXEC_STUB_BIN_NAME)) {
        return true;
    }
    match (
        fs::canonicalize(interp).ok(),
        std::env::current_exe()
            .ok()
            .and_then(|p| fs::canonicalize(p).ok()),
    ) {
        (Some(interp_canon), Some(exe_canon)) => interp_canon == exe_canon,
        _ => false,
    }
}

async fn hydrate_exec_stub_target(
    config: &Config,
    target_path: &Path,
    meta: &ExecStubMetadata,
) -> anyhow::Result<Option<PathBuf>> {
    // Path A: Daemon (CAS pin + local reflink/copy, or UDS HydrateStubs when CAS is disabled).
    match DaemonClient::connect_or_spawn(config).await {
        Ok(dc) => {
            let req = vec![CasBlobRequest {
                digest: meta.digest.clone(),
                size_bytes: meta.size_bytes,
                is_executable: true,
            }];
            match dc
                .ensure_cas_blobs(&config.client.coordinator_url, req)
                .await
            {
                Ok(outcome) if !outcome.missing_digests.is_empty() => {
                    print_missing_blob_error(target_path, &meta.digest);
                    return Ok(None);
                }
                Ok(outcome) => {
                    if outcome.cas_enabled {
                        if let Some(pinned) = outcome.pinned.first() {
                            let exec_path = match hydrate_exec_stub_from_file(
                                target_path,
                                meta,
                                &pinned.path,
                                &pinned.digest,
                            ) {
                                Ok(_) => target_path.to_path_buf(),
                                Err(err) if is_readonly_fs_err(&err) => {
                                    let staging_dir = config.client_staging_dir();
                                    fs::create_dir_all(&staging_dir)?;
                                    let ro_path = staging_dir.join(format!(
                                        ".exec-ro-{}-{}",
                                        std::process::id(),
                                        uuid::Uuid::new_v4()
                                    ));
                                    crate::client::materialize::reflink_or_copy_to_dest_atomic(
                                        &pinned.path,
                                        &ro_path,
                                        true,
                                        None,
                                    )?;
                                    ro_path
                                }
                                Err(err) => return Err(err),
                            };
                            drop(outcome.uds_claim_guard);
                            return Ok(Some(exec_path));
                        }
                    }
                    drop(outcome.uds_claim_guard);
                    match hydrate_with_dest(
                        config,
                        target_path,
                        meta,
                        HydrateBackend::Daemon(&dc),
                    )
                    .await
                    {
                        Ok(res) => return Ok(res),
                        Err(err) => {
                            tracing::debug!(error = %err, "daemon hydrate_stubs failed; falling back to direct gRPC");
                        }
                    }
                }
                Err(err) => {
                    tracing::debug!(error = %err, "ensure_cas_blobs failed; falling back to direct gRPC");
                }
            }
        }
        Err(err) => {
            tracing::debug!(error = %err, "daemon unavailable; falling back to direct gRPC");
        }
    }

    // Path B: Direct gRPC fallback (never calls CasStore::open()).
    let transport = CoordinatorClientTransport::from_client_config(&config.client)?;
    hydrate_with_dest(
        config,
        target_path,
        meta,
        HydrateBackend::Direct(&transport),
    )
    .await
}

enum HydrateBackend<'a> {
    Daemon(&'a DaemonClient),
    Direct(&'a CoordinatorClientTransport),
}

async fn hydrate_with_dest(
    config: &Config,
    target_path: &Path,
    meta: &ExecStubMetadata,
    backend: HydrateBackend<'_>,
) -> anyhow::Result<Option<PathBuf>> {
    let (hydrate_dest, staged_ro) = if parent_dir_is_writable(target_path) {
        (target_path.to_path_buf(), false)
    } else {
        (
            stage_exec_stub_copy_for_readonly(&config.client_staging_dir(), target_path)?,
            true,
        )
    };
    let targets = [HydrateTarget {
        path: hydrate_dest.clone(),
        stub: StubMetadata {
            digest: meta.digest.clone(),
            size_bytes: meta.size_bytes,
            is_executable: true,
            artifact_kind: StubArtifactKind::Other,
            linked_glibc: None,
        },
    }];
    let res = match backend {
        HydrateBackend::Daemon(dc) => {
            dc.hydrate_stubs(&config.client.coordinator_url, &targets)
                .await
        }
        HydrateBackend::Direct(transport) => {
            DaemonClient::hydrate_stubs_direct_with_transport(
                &config.client.coordinator_url,
                &targets,
                transport,
            )
            .await
        }
    };
    match res {
        Ok(HydrateOutcome::Ok { .. }) => Ok(Some(hydrate_dest)),
        Ok(HydrateOutcome::MissingBlobs { .. }) => {
            if staged_ro {
                let _ = fs::remove_file(&hydrate_dest);
            }
            print_missing_blob_error(target_path, &meta.digest);
            Ok(None)
        }
        Err(err) => {
            if staged_ro {
                let _ = fs::remove_file(&hydrate_dest);
            }
            Err(err)
        }
    }
}

fn print_missing_blob_error(target_path: &Path, digest: &str) {
    eprintln!(
        "shardc-exec-stub: binary {} (digest {}) is no longer in coordinator CAS; re-run your build to rebuild it",
        target_path.display(),
        digest
    );
}

fn parent_dir_is_writable(target_path: &Path) -> bool {
    let parent = target_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    tempfile::NamedTempFile::new_in(parent).is_ok()
}

fn is_readonly_fs_err(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause.downcast_ref::<std::io::Error>().is_some_and(|io_err| {
            io_err.kind() == std::io::ErrorKind::PermissionDenied
                || matches!(
                    io_err.raw_os_error(),
                    Some(libc::EROFS | libc::EACCES | libc::EPERM)
                )
        })
    })
}

fn stage_exec_stub_copy_for_readonly(
    staging_dir: &Path,
    target_path: &Path,
) -> anyhow::Result<PathBuf> {
    fs::create_dir_all(staging_dir).with_context(|| {
        format!(
            "failed to create staging directory {}",
            staging_dir.display()
        )
    })?;
    let staged_path = staging_dir.join(format!(
        ".exec-ro-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    fs::copy(target_path, &staged_path).with_context(|| {
        format!(
            "failed to copy read-only stub {} to {}",
            target_path.display(),
            staged_path.display()
        )
    })?;
    fs::set_permissions(&staged_path, fs::Permissions::from_mode(0o755))?;
    Ok(staged_path)
}

pub(crate) fn exec_replacing_process(
    exec_path: &Path,
    invoked_path: &Path,
    user_args: &[OsString],
) -> anyhow::Result<i32> {
    use std::os::unix::process::CommandExt;
    let err = std::process::Command::new(exec_path)
        .arg0(invoked_path)
        .args(user_args)
        .exec();
    eprintln!(
        "shardc-exec-stub: failed to exec {}: {err}",
        exec_path.display()
    );
    Ok(if err.kind() == std::io::ErrorKind::NotFound {
        127
    } else {
        126
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stub::write_exec_stub_atomic;
    use tempfile::TempDir;

    #[test]
    fn tampered_exec_stub_is_rejected_without_exec_loop() {
        let tmp = TempDir::new().unwrap();
        let stub_path = tmp.path().join("tampered_bin");
        let content = format!(
            "#!/usr/local/bin/{EXEC_STUB_BIN_NAME}\n# SHARDC_EXEC_STUB_V1\n# digest={}\n# size=42\n# coordinator=http://127.0.0.1:19999\n# config=tampered\n# checksum={}\n",
            "a".repeat(64),
            "0".repeat(32),
        );
        fs::write(&stub_path, content).unwrap();
        fs::set_permissions(&stub_path, fs::Permissions::from_mode(0o755)).unwrap();

        let code = run_exec_stub_cli(&[
            OsString::from(EXEC_STUB_BIN_NAME),
            stub_path.into_os_string(),
        ])
        .unwrap();
        assert_eq!(code, 1);
    }

    #[test]
    fn oversized_exec_stub_with_shebang_is_rejected_without_exec_loop() {
        let tmp = TempDir::new().unwrap();
        let stub_path = tmp.path().join("oversized_bin");
        let mut content = format!(
            "#! /usr/local/bin/{EXEC_STUB_BIN_NAME} --extra\r\n# SHARDC_EXEC_STUB_V1\n"
        );
        content.push_str(&"# padding\n".repeat(100));
        assert!(content.len() > MAX_EXEC_STUB_BYTES);
        fs::write(&stub_path, content).unwrap();
        fs::set_permissions(&stub_path, fs::Permissions::from_mode(0o755)).unwrap();

        let code = run_exec_stub_cli(&[
            OsString::from(EXEC_STUB_BIN_NAME),
            stub_path.into_os_string(),
        ])
        .unwrap();
        assert_eq!(code, 1);
    }

    #[test]
    fn coordinator_url_mismatch_is_rejected_without_redirecting() {
        let tmp = TempDir::new().unwrap();
        let stub_path = tmp.path().join("valid_stub_bin");
        let shebang_path = PathBuf::from(format!("/tmp/{EXEC_STUB_BIN_NAME}"));
        let meta = ExecStubMetadata {
            digest: "b".repeat(64),
            size_bytes: 123,
            coordinator_url: "http://127.0.0.1:19999".to_string(),
        };
        write_exec_stub_atomic(&stub_path, &shebang_path, &meta).unwrap();

        let mut config = Config::default();
        config.client.coordinator_url = "http://127.0.0.1:18888".to_string();

        let code = run_exec_stub_cli_with_config_loader(
            &[
                OsString::from(EXEC_STUB_BIN_NAME),
                stub_path.into_os_string(),
            ],
            || Ok(config),
        )
        .unwrap();
        assert_eq!(code, 1);
    }

    #[test]
    fn has_exec_stub_shebang_handles_non_stub_and_whitespace() {
        assert!(has_exec_stub_shebang_bytes(
            b"#!/tmp/bin/shardc-exec-stub\n# SHARDC_EXEC_STUB_V1\n"
        ));
        assert!(has_exec_stub_shebang_bytes(
            b"#! \t /tmp/bin/shardc-exec-stub --flag\r\n"
        ));
        assert!(!has_exec_stub_shebang_bytes(b"#!/bin/sh\necho hi\n"));
        assert!(!has_exec_stub_shebang_bytes(b"\x7fELF\x02\x01\x01"));
        assert!(!has_exec_stub_shebang_bytes(b"#!   \n"));
        assert!(!has_exec_stub_shebang_bytes(b""));
    }

    #[test]
    fn corrupted_and_oversized_build_script_stub_is_rejected_without_exec_loop() {
        let tmp = TempDir::new().unwrap();
        let corrupt_path = tmp.path().join("corrupt_bs_stub");
        let corrupt_content = format!(
            "#!/usr/local/bin/{EXEC_STUB_BIN_NAME}\n{}\n# payload={{\"tampered\":true}}\n# checksum={}\n",
            crate::stub::BUILD_SCRIPT_STUB_HEADER,
            "0".repeat(32),
        );
        fs::write(&corrupt_path, corrupt_content).unwrap();
        fs::set_permissions(&corrupt_path, fs::Permissions::from_mode(0o755)).unwrap();

        let code = run_exec_stub_cli_with_config_loader(
            &[
                OsString::from(EXEC_STUB_BIN_NAME),
                corrupt_path.into_os_string(),
            ],
            || panic!("load_config must not be called for corrupted build-script stub"),
        )
        .unwrap();
        assert_eq!(code, 1);

        let oversized_path = tmp.path().join("oversized_bs_stub");
        let mut oversized_content = format!(
            "#!/usr/local/bin/{EXEC_STUB_BIN_NAME}\n{}\n# payload={{\"pad\":\"",
            crate::stub::BUILD_SCRIPT_STUB_HEADER,
        );
        oversized_content.push_str(&"a".repeat(crate::stub::MAX_BUILD_SCRIPT_STUB_BYTES + 128));
        oversized_content.push_str("\"}\n");
        fs::write(&oversized_path, oversized_content).unwrap();
        fs::set_permissions(&oversized_path, fs::Permissions::from_mode(0o755)).unwrap();

        let code2 = run_exec_stub_cli_with_config_loader(
            &[
                OsString::from(EXEC_STUB_BIN_NAME),
                oversized_path.into_os_string(),
            ],
            || panic!("load_config must not be called for oversized build-script stub"),
        )
        .unwrap();
        assert_eq!(code2, 1);
    }

    #[test]
    fn valid_build_script_stub_with_missing_or_corrupted_real_binary_returns_one() {
        let tmp = TempDir::new().unwrap();
        let stub_path = tmp.path().join("build_script_build-123");
        let shebang_path = PathBuf::from(format!("/tmp/{EXEC_STUB_BIN_NAME}"));
        let real_path = tmp.path().join("build_script_build-123.shardc-real");
        let real_digest = blake3::hash(b"expected-real-binary").to_hex().to_string();
        let meta = crate::stub::BuildScriptStubMetadata {
            barrier_only: false,
            real_sibling_filename: "build_script_build-123.shardc-real".to_string(),
            original_real_abs_path: real_path.to_string_lossy().into_owned(),
            real_binary_digest: real_digest,
            build_script_compile_digest: "a".repeat(64),
            package_sha256: "b".repeat(64),
            crate_name: "demo".to_string(),
            crate_version: "1.0.0".to_string(),
            rustc_release: "1.86.0".to_string(),
            rustc_commit_hash: "05f9846f893b09a1be1fc8560e33fc3c815cfecb".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            host_target_profile_dir: tmp.path().to_string_lossy().into_owned(),
            rustc_sysroot: Some("/tmp/sysroot".to_string()),
        };
        crate::stub::write_build_script_stub_atomic(&stub_path, &shebang_path, &meta).unwrap();

        // Missing `.shardc-real` -> Ok(1)
        let code_missing = run_exec_stub_cli_with_config_loader(
            &[
                OsString::from(EXEC_STUB_BIN_NAME),
                stub_path.clone().into_os_string(),
            ],
            || panic!("load_config must not be called when .shardc-real is missing"),
        )
        .unwrap();
        assert_eq!(code_missing, 1);

        // Corrupted `.shardc-real` -> Ok(1)
        fs::write(&real_path, b"tampered-binary-bytes").unwrap();
        fs::set_permissions(&real_path, fs::Permissions::from_mode(0o755)).unwrap();
        let code_corrupt = run_exec_stub_cli_with_config_loader(
            &[
                OsString::from(EXEC_STUB_BIN_NAME),
                stub_path.into_os_string(),
            ],
            || panic!("load_config must not be called when .shardc-real digest mismatches"),
        )
        .unwrap();
        assert_eq!(code_corrupt, 1);
    }
}
}

#[cfg(unix)]
pub(crate) use unix_impl::exec_replacing_process;
#[cfg(unix)]
pub use unix_impl::run_exec_stub_cli;

#[cfg(any(windows, test))]
use std::ffi::{OsStr, OsString};
#[cfg(any(windows, test))]
use std::fs;
#[cfg(any(windows, test))]
use std::io::{ErrorKind, Read, Write};
#[cfg(any(windows, test))]
use std::path::{Path, PathBuf};

#[cfg(any(windows, test))]
use anyhow::Context;

#[cfg(any(windows, test))]
use crate::config::Config;

#[cfg(any(windows, test))]
pub(crate) const MAX_EXEC_STUB_RECURSION_DEPTH: u32 = 8;

#[cfg(any(windows, test))]
pub(crate) fn parse_internal_exec_stub_args(
    raw_os_args: &[OsString],
) -> Option<(&OsStr, &[OsString])> {
    if raw_os_args.len() < 2 {
        return None;
    }
    let user_args = if raw_os_args.get(2) == Some(&OsString::from("--")) {
        &raw_os_args[3..]
    } else {
        &raw_os_args[2..]
    };
    Some((raw_os_args[1].as_os_str(), user_args))
}

#[cfg(any(windows, test))]
pub(crate) fn check_exec_stub_recursion_guard(
    canonical_target: &Path,
    cur_depth_env: Option<&str>,
    last_path_env: Option<&str>,
) -> Result<u32, String> {
    let cur_depth: u32 = match cur_depth_env {
        None | Some("") => 0,
        Some(s) => s.parse::<u32>().map_err(|_| {
            format!(
                "refusing to execute stub {}: invalid recursion depth {s:?}",
                canonical_target.display()
            )
        })?,
    };
    if cur_depth >= MAX_EXEC_STUB_RECURSION_DEPTH {
        return Err(format!(
            "refusing to execute stub {}: recursion depth {} reached limit {}",
            canonical_target.display(),
            cur_depth,
            MAX_EXEC_STUB_RECURSION_DEPTH
        ));
    }
    let target_str = canonical_target.to_string_lossy();
    if let Some(last) = last_path_env.filter(|s| !s.is_empty()) {
        let is_same = if cfg!(windows) {
            last.eq_ignore_ascii_case(&target_str)
        } else {
            last == target_str.as_ref()
        };
        if is_same {
            return Err(format!(
                "refusing to execute stub {}: detected self-recursion ({})",
                canonical_target.display(),
                last
            ));
        }
    }
    Ok(cur_depth + 1)
}

#[cfg(any(windows, test))]
pub(crate) fn prepend_dir_to_path_env(
    dir: &Path,
    existing_path: Option<&OsStr>,
) -> anyhow::Result<OsString> {
    let mut existing_iter = existing_path
        .filter(|p| !p.is_empty())
        .map(std::env::split_paths)
        .into_iter()
        .flatten()
        .peekable();
    let already_first = existing_iter.peek().is_some_and(|first| {
        if cfg!(windows) {
            first
                .to_string_lossy()
                .eq_ignore_ascii_case(&dir.to_string_lossy())
        } else {
            first == dir
        }
    });
    if already_first {
        Ok(std::env::join_paths(existing_iter)?)
    } else {
        Ok(std::env::join_paths(
            std::iter::once(dir.to_path_buf()).chain(existing_iter),
        )?)
    }
}

#[cfg(any(windows, test))]
pub(crate) fn exec_cache_binary_path(config: &Config, digest: &str) -> PathBuf {
    config
        .resolved_data_dir()
        .join("client")
        .join("exec-cache")
        .join(format!("{digest}.exe"))
}

#[cfg(any(windows, test))]
pub(crate) fn verify_file_digest_and_size(
    path: &Path,
    expected_digest: &str,
    expected_size: u64,
) -> anyhow::Result<bool> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    if !meta.file_type().is_file() || meta.len() != expected_size {
        return Ok(false);
    }
    let mut file = match fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    let mut hasher = blake3::Hasher::new();
    let mut bytes_read: u64 = 0;
    let mut buf = [0u8; 64 * 1024];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
                bytes_read = match bytes_read.checked_add(n as u64) {
                    Some(v) => v,
                    None => return Ok(false),
                };
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(bytes_read == expected_size && hasher.finalize().to_hex().as_str() == expected_digest)
}

#[cfg(any(windows, test))]
pub(crate) fn ensure_cached_exe_from_staged(
    staged_path: &Path,
    cached_exe: &Path,
    expected_digest: &str,
    expected_size: u64,
) -> anyhow::Result<PathBuf> {
    if cached_exe.is_file()
        && verify_file_digest_and_size(cached_exe, expected_digest, expected_size)?
    {
        return Ok(cached_exe.to_path_buf());
    }

    let parent = cached_exe
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .with_context(|| format!("failed to create exec-cache directory {}", parent.display()))?;

    let mut src = fs::File::open(staged_path)
        .with_context(|| format!("failed to open staged binary {}", staged_path.display()))?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent).with_context(|| {
        format!(
            "failed to create temporary file in exec-cache {}",
            parent.display()
        )
    })?;
    let mut hasher = blake3::Hasher::new();
    let mut bytes_copied: u64 = 0;
    let mut buf = [0u8; 64 * 1024];
    loop {
        match src.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
                bytes_copied = bytes_copied
                    .checked_add(n as u64)
                    .ok_or_else(|| anyhow::anyhow!("byte count overflow copying staged binary"))?;
                tmp.write_all(&buf[..n])?;
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
    let actual_digest = hasher.finalize();
    anyhow::ensure!(
        bytes_copied == expected_size && actual_digest.to_hex().as_str() == expected_digest,
        "staged binary {} failed integrity check (expected {} bytes / {}, got {} bytes / {})",
        staged_path.display(),
        expected_size,
        expected_digest,
        bytes_copied,
        actual_digest.to_hex(),
    );
    tmp.as_file_mut().flush()?;
    crate::platform::set_file_unix_mode(tmp.as_file(), 0o755)?;
    let tmp_path = tmp.into_temp_path();

    match tmp_path.persist_noclobber(cached_exe) {
        Ok(_) => Ok(cached_exe.to_path_buf()),
        Err(tempfile::PathPersistError {
            error,
            path: temp_path,
        }) if error.kind() == ErrorKind::AlreadyExists => {
            if verify_file_digest_and_size(cached_exe, expected_digest, expected_size)? {
                return Ok(cached_exe.to_path_buf());
            }
            match temp_path.persist(cached_exe) {
                Ok(_) => {
                    anyhow::ensure!(
                        verify_file_digest_and_size(cached_exe, expected_digest, expected_size)?,
                        "cached executable {} failed verification after persist",
                        cached_exe.display()
                    );
                    Ok(cached_exe.to_path_buf())
                }
                Err(err2) => {
                    if let Err(replace_err) =
                        crate::platform::replace_file_with_old_fallback(&err2.path, cached_exe)
                    {
                        if verify_file_digest_and_size(cached_exe, expected_digest, expected_size)
                            .unwrap_or(false)
                        {
                            return Ok(cached_exe.to_path_buf());
                        }
                        return Err(replace_err).with_context(|| {
                            format!(
                                "failed to replace cached executable {} (persist error: {})",
                                cached_exe.display(),
                                err2.error
                            )
                        });
                    }
                    anyhow::ensure!(
                        verify_file_digest_and_size(cached_exe, expected_digest, expected_size)?,
                        "cached executable {} failed verification after replacement",
                        cached_exe.display()
                    );
                    Ok(cached_exe.to_path_buf())
                }
            }
        }
        Err(tempfile::PathPersistError { error, .. }) => Err(error.into()),
    }
}

#[cfg(windows)]
mod windows_impl {
    use std::ffi::OsString;
    use std::fs;
    use std::io::ErrorKind;
    use std::os::windows::io::AsRawHandle;
    use std::path::{Path, PathBuf};
    use std::process::Stdio;

    use anyhow::Context;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    };

    use super::{
        check_exec_stub_recursion_guard, ensure_cached_exe_from_staged, exec_cache_binary_path,
        parse_internal_exec_stub_args, prepend_dir_to_path_env, verify_file_digest_and_size,
    };
    use crate::client::daemon::{CasBlobRequest, DaemonClient, HydrateOutcome, HydrateTarget};
    use crate::config::Config;
    use crate::stub::{
        ExecStubMetadata, PE_EXEC_STUB_INTERNAL_SUBCOMMAND, StubArtifactKind, StubMetadata,
        has_pe_exec_stub_magic_file, read_exec_stub_file, write_stub_atomic,
    };
    use crate::transport::CoordinatorClientTransport;

    const EXEC_STUB_DEPTH_ENV: &str = "SHARDC_EXEC_STUB_DEPTH";
    const EXEC_STUB_LAST_PATH_ENV: &str = "SHARDC_EXEC_STUB_LAST_PATH";

    struct JobHandleGuard(HANDLE);

    impl Drop for JobHandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is an owned Job Object handle from `CreateJobObjectW`.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    fn create_kill_on_close_job() -> Option<JobHandleGuard> {
        // SAFETY: Win32 CreateJobObjectW + SetInformationJobObject with zeroed stack struct.
        unsafe {
            let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if job.is_null() {
                tracing::debug!(
                    error = %std::io::Error::last_os_error(),
                    "CreateJobObjectW failed; spawning child without Job Object"
                );
                return None;
            }
            let guard = JobHandleGuard(job);
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                (&raw const info).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if ok == 0 {
                tracing::debug!(
                    error = %std::io::Error::last_os_error(),
                    "SetInformationJobObject(JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) failed; spawning child without Job Object"
                );
                return None;
            }
            Some(guard)
        }
    }

    enum HydrateBackend<'a> {
        Daemon(&'a DaemonClient),
        Direct(&'a CoordinatorClientTransport),
    }

    fn print_missing_blob_error(target_path: &Path, digest: &str) {
        eprintln!(
            "shardc-exec-stub: binary {} (digest {}) is no longer in coordinator CAS; re-run your build to rebuild it",
            target_path.display(),
            digest
        );
    }

    async fn hydrate_into_exec_cache_via_stub(
        config: &Config,
        target_path: &Path,
        cached_exe: &Path,
        meta: &ExecStubMetadata,
        backend: HydrateBackend<'_>,
    ) -> anyhow::Result<Option<PathBuf>> {
        struct StageCleanupGuard(PathBuf);
        impl Drop for StageCleanupGuard {
            fn drop(&mut self) {
                let _ = fs::remove_file(&self.0);
            }
        }

        let cache_dir = cached_exe
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(cache_dir)?;

        let stage_path = cache_dir.join(format!(
            ".hydrate-stage-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let _stage_guard = StageCleanupGuard(stage_path.clone());

        let stub_meta = StubMetadata {
            digest: meta.digest.clone(),
            size_bytes: meta.size_bytes,
            is_executable: true,
            artifact_kind: StubArtifactKind::Other,
            linked_glibc: None,
        };
        write_stub_atomic(&stage_path, &stub_meta)?;

        let targets = [HydrateTarget {
            path: stage_path.clone(),
            stub: stub_meta,
        }];
        let res = match backend {
            HydrateBackend::Daemon(dc) => {
                dc.hydrate_stubs(&config.client.coordinator_url, &targets)
                    .await
            }
            HydrateBackend::Direct(transport) => {
                DaemonClient::hydrate_stubs_direct_with_transport(
                    &config.client.coordinator_url,
                    &targets,
                    transport,
                )
                .await
            }
        };
        match res? {
            HydrateOutcome::Ok { .. } => {
                let path = ensure_cached_exe_from_staged(
                    &stage_path,
                    cached_exe,
                    &meta.digest,
                    meta.size_bytes,
                )?;
                Ok(Some(path))
            }
            HydrateOutcome::MissingBlobs { .. } => {
                print_missing_blob_error(target_path, &meta.digest);
                Ok(None)
            }
        }
    }

    async fn hydrate_pe_exec_stub_to_cache(
        config: &Config,
        target_path: &Path,
        cached_exe: &Path,
        meta: &ExecStubMetadata,
    ) -> anyhow::Result<Option<PathBuf>> {
        // Path A: Daemon (CAS pin + exec-cache copy, or HydrateStubs staging when CAS is disabled).
        match DaemonClient::connect_or_spawn(config).await {
            Ok(dc) => {
                let req = vec![CasBlobRequest {
                    digest: meta.digest.clone(),
                    size_bytes: meta.size_bytes,
                    is_executable: true,
                }];
                match dc
                    .ensure_cas_blobs(&config.client.coordinator_url, req)
                    .await
                {
                    Ok(outcome) if !outcome.missing_digests.is_empty() => {
                        print_missing_blob_error(target_path, &meta.digest);
                        return Ok(None);
                    }
                    Ok(outcome) => {
                        if outcome.cas_enabled
                            && let Some(pinned) = outcome.pinned.first()
                        {
                            let path = ensure_cached_exe_from_staged(
                                &pinned.path,
                                cached_exe,
                                &meta.digest,
                                meta.size_bytes,
                            )?;
                            drop(outcome.uds_claim_guard);
                            return Ok(Some(path));
                        }
                        drop(outcome.uds_claim_guard);
                        match hydrate_into_exec_cache_via_stub(
                            config,
                            target_path,
                            cached_exe,
                            meta,
                            HydrateBackend::Daemon(&dc),
                        )
                        .await
                        {
                            Ok(res) => return Ok(res),
                            Err(err) => {
                                tracing::debug!(
                                    error = %err,
                                    "daemon hydrate_stubs failed; falling back to direct gRPC"
                                );
                            }
                        }
                    }
                    Err(err) => {
                        tracing::debug!(
                            error = %err,
                            "ensure_cas_blobs failed; falling back to direct gRPC"
                        );
                    }
                }
            }
            Err(err) => {
                tracing::debug!(error = %err, "daemon unavailable; falling back to direct gRPC");
            }
        }

        // Path B: Direct gRPC fallback (never calls CasStore::open()).
        let transport = CoordinatorClientTransport::from_client_config(&config.client)?;
        hydrate_into_exec_cache_via_stub(
            config,
            target_path,
            cached_exe,
            meta,
            HydrateBackend::Direct(&transport),
        )
        .await
    }

    pub fn run_exec_stub_cli(raw_os_args: &[OsString]) -> anyhow::Result<i32> {
        let Some((stub_arg, user_args)) = parse_internal_exec_stub_args(raw_os_args) else {
            eprintln!(
                "usage: shardc {PE_EXEC_STUB_INTERNAL_SUBCOMMAND} <stub-path> [--] [args...]"
            );
            return Ok(1);
        };

        let invoked_path = PathBuf::from(stub_arg);
        let target_path = crate::platform::canonicalize_clean(&invoked_path)
            .with_context(|| format!("failed to resolve stub path {}", invoked_path.display()))?;

        let cur_depth_env = std::env::var(EXEC_STUB_DEPTH_ENV).ok();
        let last_path_env = std::env::var(EXEC_STUB_LAST_PATH_ENV).ok();
        let next_depth = match check_exec_stub_recursion_guard(
            &target_path,
            cur_depth_env.as_deref(),
            last_path_env.as_deref(),
        ) {
            Ok(d) => d,
            Err(msg) => {
                eprintln!("shardc-exec-stub: {msg}");
                return Ok(1);
            }
        };

        let exec_path = match read_exec_stub_file(&target_path)? {
            None => {
                if has_pe_exec_stub_magic_file(&target_path) {
                    eprintln!(
                        "shardc-exec-stub: refusing to execute corrupted or tampered stub {} (invalid SHARDC_PE_STUB_V1 trailer or checksum); rebuild to regenerate it",
                        target_path.display()
                    );
                    return Ok(1);
                }
                target_path.clone()
            }
            Some(meta) => {
                let config = Config::load(None)?;
                let stub_coord = meta.coordinator_url.trim_end_matches('/');
                let cfg_coord = config.client.coordinator_url.trim_end_matches('/');
                if stub_coord != cfg_coord {
                    eprintln!(
                        "shardc-exec-stub: stub {} was built against coordinator {} which differs from configured coordinator {}; refusing to redirect credentials (run with matching config or rebuild)",
                        target_path.display(),
                        stub_coord,
                        cfg_coord
                    );
                    return Ok(1);
                }

                let cached_exe = exec_cache_binary_path(&config, &meta.digest);
                if cached_exe.is_file()
                    && verify_file_digest_and_size(&cached_exe, &meta.digest, meta.size_bytes)?
                {
                    cached_exe
                } else {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .context("failed to initialize tokio runtime for shardc-exec-stub")?;
                    let hydrated = rt.block_on(hydrate_pe_exec_stub_to_cache(
                        &config,
                        &target_path,
                        &cached_exe,
                        &meta,
                    ))?;
                    drop(rt);
                    match hydrated {
                        Some(path) => path,
                        None => return Ok(1),
                    }
                }
            }
        };

        if has_pe_exec_stub_magic_file(&exec_path) || read_exec_stub_file(&exec_path)?.is_some() {
            eprintln!(
                "shardc-exec-stub: refusing to execute {} because it is still an unhydrated or tampered SHARDC_PE_STUB_V1 stub",
                exec_path.display()
            );
            return Ok(1);
        }

        let mut cmd = std::process::Command::new(&exec_path);
        cmd.args(user_args)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .env(EXEC_STUB_DEPTH_ENV, next_depth.to_string())
            .env(EXEC_STUB_LAST_PATH_ENV, target_path.as_os_str());
        if let Some(stub_dir) = target_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            let existing_path = std::env::var_os("PATH");
            let new_path = prepend_dir_to_path_env(stub_dir, existing_path.as_deref())?;
            cmd.env("PATH", new_path);
        }

        let _job_guard = create_kill_on_close_job();
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(err) => {
                eprintln!(
                    "shardc-exec-stub: failed to spawn {}: {err}",
                    exec_path.display()
                );
                return Ok(if err.kind() == ErrorKind::NotFound {
                    127
                } else {
                    126
                });
            }
        };

        if let Some(ref job_guard) = _job_guard {
            // SAFETY: `job_guard.0` is a valid Job Object handle and `child.as_raw_handle()`
            // remains valid until `child.wait()` finishes and `child` is dropped.
            let ok = unsafe {
                AssignProcessToJobObject(job_guard.0, child.as_raw_handle() as HANDLE)
            };
            if ok == 0 {
                tracing::debug!(
                    error = %std::io::Error::last_os_error(),
                    "AssignProcessToJobObject failed; continuing without Job assignment"
                );
            }
        }

        let status = child.wait().with_context(|| {
            format!(
                "failed to wait for child executable {}",
                exec_path.display()
            )
        })?;
        Ok(status.code().unwrap_or(1))
    }
}

#[cfg(windows)]
pub use windows_impl::run_exec_stub_cli;

#[cfg(not(any(unix, windows)))]
pub fn run_exec_stub_cli(_raw_os_args: &[std::ffi::OsString]) -> anyhow::Result<i32> {
    anyhow::bail!("shardc-exec-stub is not supported on this platform")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn parse_internal_exec_stub_args_handles_double_dash_and_raw_args() {
        assert!(parse_internal_exec_stub_args(&[]).is_none());
        assert!(parse_internal_exec_stub_args(&[OsString::from("__internal-exec-stub")]).is_none());

        let with_dd = vec![
            OsString::from("__internal-exec-stub"),
            OsString::from("target/debug/app.exe"),
            OsString::from("--"),
            OsString::from("--nocapture"),
            OsString::from("test_name"),
        ];
        let (stub, user) = parse_internal_exec_stub_args(&with_dd).unwrap();
        assert_eq!(stub, OsStr::new("target/debug/app.exe"));
        assert_eq!(
            user,
            &[OsString::from("--nocapture"), OsString::from("test_name")]
        );

        let with_dd_no_args = vec![
            OsString::from("__internal-exec-stub"),
            OsString::from("target/debug/app.exe"),
            OsString::from("--"),
        ];
        let (stub, user) = parse_internal_exec_stub_args(&with_dd_no_args).unwrap();
        assert_eq!(stub, OsStr::new("target/debug/app.exe"));
        assert!(user.is_empty());

        let without_dd = vec![
            OsString::from("__internal-exec-stub"),
            OsString::from("target/debug/app.exe"),
            OsString::from("--flag"),
        ];
        let (stub, user) = parse_internal_exec_stub_args(&without_dd).unwrap();
        assert_eq!(stub, OsStr::new("target/debug/app.exe"));
        assert_eq!(user, &[OsString::from("--flag")]);

        let two_args = vec![
            OsString::from("__internal-exec-stub"),
            OsString::from("target/debug/app.exe"),
        ];
        let (stub, user) = parse_internal_exec_stub_args(&two_args).unwrap();
        assert_eq!(stub, OsStr::new("target/debug/app.exe"));
        assert!(user.is_empty());

        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let raw_arg = OsStr::from_bytes(b"non-utf8-\xff-arg").to_os_string();
            let raw_args = vec![
                OsString::from("__internal-exec-stub"),
                OsString::from("app.exe"),
                OsString::from("--"),
                raw_arg.clone(),
            ];
            let (_, parsed_user) = parse_internal_exec_stub_args(&raw_args).unwrap();
            assert_eq!(parsed_user, &[raw_arg]);
        }
    }

    #[test]
    fn check_exec_stub_recursion_guard_blocks_self_and_max_depth_and_allows_nested_bin() {
        let target = Path::new("/tmp/target/debug/test_runner.exe");
        assert_eq!(
            check_exec_stub_recursion_guard(target, None, None).unwrap(),
            1
        );
        assert_eq!(
            check_exec_stub_recursion_guard(target, Some(""), Some("")).unwrap(),
            1
        );
        assert_eq!(
            check_exec_stub_recursion_guard(
                target,
                Some("3"),
                Some("/tmp/target/debug/other_bin.exe"),
            )
            .unwrap(),
            4
        );

        // Max depth and invalid numeric values must fail closed.
        assert!(
            check_exec_stub_recursion_guard(
                target,
                Some(&MAX_EXEC_STUB_RECURSION_DEPTH.to_string()),
                None,
            )
            .is_err()
        );
        assert!(check_exec_stub_recursion_guard(target, Some("99"), None).is_err());
        assert!(check_exec_stub_recursion_guard(target, Some("not-a-num"), None).is_err());

        // Direct self-recursion must fail closed.
        assert!(
            check_exec_stub_recursion_guard(
                target,
                Some("1"),
                Some("/tmp/target/debug/test_runner.exe"),
            )
            .is_err()
        );

        #[cfg(windows)]
        {
            let win_target = Path::new(r"C:\Target\Debug\App.EXE");
            assert!(
                check_exec_stub_recursion_guard(
                    win_target,
                    Some("1"),
                    Some(r"c:\target\debug\app.exe"),
                )
                .is_err()
            );
        }
    }

    #[test]
    fn prepend_dir_to_path_env_prepends_sibling_dll_dir_without_duplicating() {
        let tmp = TempDir::new().unwrap();
        let deps_dir = tmp.path().join("deps");
        let other_dir = tmp.path().join("other");

        let from_none = prepend_dir_to_path_env(&deps_dir, None).unwrap();
        let parsed_none: Vec<PathBuf> = std::env::split_paths(&from_none).collect();
        assert_eq!(parsed_none, vec![deps_dir.clone()]);

        let from_empty = prepend_dir_to_path_env(&deps_dir, Some(OsStr::new(""))).unwrap();
        let parsed_empty: Vec<PathBuf> = std::env::split_paths(&from_empty).collect();
        assert_eq!(parsed_empty, vec![deps_dir.clone()]);

        let existing = std::env::join_paths([&other_dir]).unwrap();
        let prepended = prepend_dir_to_path_env(&deps_dir, Some(&existing)).unwrap();
        let parsed_prepended: Vec<PathBuf> = std::env::split_paths(&prepended).collect();
        assert_eq!(parsed_prepended, vec![deps_dir.clone(), other_dir.clone()]);

        // Calling again with `deps_dir` already leading must not duplicate it.
        let deduped = prepend_dir_to_path_env(&deps_dir, Some(&prepended)).unwrap();
        let parsed_deduped: Vec<PathBuf> = std::env::split_paths(&deduped).collect();
        assert_eq!(parsed_deduped, vec![deps_dir, other_dir]);
    }

    #[test]
    fn ensure_cached_exe_from_staged_verifies_digest_and_handles_concurrent_already_exists() {
        let tmp = TempDir::new().unwrap();
        let mut config = Config::default();
        config.data_dir = Some(tmp.path().to_path_buf());

        let payload = b"MZ\x90\x00simulated-real-pe-binary-bytes-1234567890";
        let digest = blake3::hash(payload).to_hex().to_string();
        let size = payload.len() as u64;

        let cached_exe = exec_cache_binary_path(&config, &digest);
        assert!(cached_exe.ends_with(format!("{digest}.exe")));
        assert!(!verify_file_digest_and_size(&cached_exe, &digest, size).unwrap());

        let staged_path = tmp.path().join("staged.bin");
        fs::write(&staged_path, payload).unwrap();

        // Initial population into exec-cache.
        let out = ensure_cached_exe_from_staged(&staged_path, &cached_exe, &digest, size).unwrap();
        assert_eq!(out, cached_exe);
        assert!(verify_file_digest_and_size(&cached_exe, &digest, size).unwrap());
        assert_eq!(fs::read(&cached_exe).unwrap(), payload);

        // Fast path succeeds even if staged file is removed once cached_exe is valid.
        fs::remove_file(&staged_path).unwrap();
        let out_fast =
            ensure_cached_exe_from_staged(&staged_path, &cached_exe, &digest, size).unwrap();
        assert_eq!(out_fast, cached_exe);

        // Existing corrupted cached_exe triggers persist_noclobber AlreadyExists -> fallback replace.
        fs::write(&staged_path, payload).unwrap();
        fs::write(&cached_exe, b"corrupted").unwrap();
        assert!(!verify_file_digest_and_size(&cached_exe, &digest, size).unwrap());
        let out_repaired =
            ensure_cached_exe_from_staged(&staged_path, &cached_exe, &digest, size).unwrap();
        assert_eq!(out_repaired, cached_exe);
        assert!(verify_file_digest_and_size(&cached_exe, &digest, size).unwrap());
        assert_eq!(fs::read(&cached_exe).unwrap(), payload);

        // Tampered staged file must be rejected without touching an absent cached_exe.
        let missing_cached = exec_cache_binary_path(&config, &"f".repeat(64));
        let tampered_staged = tmp.path().join("tampered.bin");
        fs::write(&tampered_staged, b"wrong-content").unwrap();
        assert!(
            ensure_cached_exe_from_staged(&tampered_staged, &missing_cached, &digest, size)
                .is_err()
        );
        assert!(!missing_cached.exists());
    }
}
