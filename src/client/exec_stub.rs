use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use anyhow::Context;

use crate::client::daemon::{CasBlobRequest, DaemonClient, HydrateOutcome, HydrateTarget};
use crate::config::Config;
use crate::stub::{
    ExecStubMetadata, StubArtifactKind, StubMetadata, hydrate_exec_stub_from_file,
    read_exec_stub_file,
};
use crate::transport::CoordinatorClientTransport;

/// Multi-call entry point when `argv[0]` basename is `shardc-exec-stub`.
/// Accepts raw `OsString` args from `std::env::args_os()` to preserve non-UTF-8 arguments.
pub fn run_exec_stub_cli(raw_os_args: &[OsString]) -> anyhow::Result<i32> {
    if raw_os_args.len() < 2 {
        eprintln!("usage: shardc-exec-stub <stub-path> [args...]");
        return Ok(1);
    }

    let invoked_path = PathBuf::from(&raw_os_args[1]);
    let user_args = &raw_os_args[2..];
    let target_path = fs::canonicalize(&invoked_path)
        .with_context(|| format!("failed to resolve stub path {}", invoked_path.display()))?;

    let Some(meta) = read_exec_stub_file(&target_path)? else {
        return exec_replacing_process(&target_path, &invoked_path, user_args);
    };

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

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("failed to initialize tokio runtime for shardc-exec-stub")?;
    let exec_path = match rt.block_on(hydrate_exec_stub_target(&config, &target_path, &meta))? {
        Some(path) => path,
        None => return Ok(1),
    };
    drop(rt);

    if read_exec_stub_file(&exec_path)?.is_some() {
        anyhow::bail!(
            "refusing to exec {} because it is still an unhydrated SHARDC_EXEC_STUB_V1 stub",
            exec_path.display()
        );
    }

    exec_replacing_process(&exec_path, &invoked_path, user_args)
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

fn exec_replacing_process(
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
