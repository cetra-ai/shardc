#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;

use crate::client::cargo_cmd::ensure_cargo_shim_symlink;
use crate::client::daemon_cli::{StopDaemonOutcome, restart_daemon};
use crate::config::{Config, parse_env_bool};

use super::model::{DoctorReportV2, FixResult};
use super::remediate::{
    FIX_CARGO_SHIM_REPAIR, FIX_DAEMON_RESTART, FIX_DAEMON_SOCKET_DIR, FIX_TOKEN_PERMISSIONS,
};

pub struct FixContext<'a> {
    pub config: Option<&'a Config>,
    pub dedicated_config_dir: Option<PathBuf>,
    pub xdg_runtime_dir: Option<PathBuf>,
    pub shim_dir: Option<PathBuf>,
    pub self_exe: Option<PathBuf>,
}

/// Apply all safe auto-fixable remediations referenced by `report.remediations`.
/// Never runs remote installers, never edits shell rc or project files, never clobbers
/// regular non-symlink files, never tightens non-shardc parent dirs, and never interrupts
/// active daemon builds/connections.
pub async fn apply_safe_fixes(report: &DoctorReportV2, ctx: &FixContext<'_>) -> Vec<FixResult> {
    apply_safe_fixes_with_env(report, ctx, &|k| std::env::var(k).ok()).await
}

pub(crate) async fn apply_safe_fixes_with_env(
    report: &DoctorReportV2,
    ctx: &FixContext<'_>,
    env: &dyn Fn(&str) -> Option<String>,
) -> Vec<FixResult> {
    let mut results = Vec::new();
    for rem in &report.remediations {
        if !rem.auto_fixable {
            continue;
        }
        let res = match rem.id.as_str() {
            FIX_TOKEN_PERMISSIONS => fix_token_permissions(ctx),
            FIX_DAEMON_SOCKET_DIR => fix_daemon_socket_dir(ctx, env),
            FIX_CARGO_SHIM_REPAIR => fix_cargo_shim_repair(ctx, env),
            FIX_DAEMON_RESTART => fix_daemon_restart(ctx).await,
            _ => FixResult {
                fix_id: rem.id.clone(),
                applied: false,
                summary: "skipped (no safe local handler)".to_string(),
            },
        };
        results.push(res);
    }
    results
}

#[cfg(unix)]
fn paths_match(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

fn fix_token_permissions(ctx: &FixContext<'_>) -> FixResult {
    let Some(token_path) = ctx.config.and_then(|c| c.client.auth_token_file.as_ref()) else {
        return FixResult {
            fix_id: FIX_TOKEN_PERMISSIONS.to_string(),
            applied: false,
            summary: "skipped (auth_token_file not configured)".to_string(),
        };
    };

    #[cfg(not(unix))]
    {
        let _ = token_path;
        FixResult {
            fix_id: FIX_TOKEN_PERMISSIONS.to_string(),
            applied: false,
            summary: "skipped (POSIX permissions not supported on this platform)".to_string(),
        }
    }

    #[cfg(unix)]
    {
        let euid = unsafe { libc::geteuid() };
        let Ok(meta) = std::fs::symlink_metadata(token_path) else {
            return FixResult {
                fix_id: FIX_TOKEN_PERMISSIONS.to_string(),
                applied: false,
                summary: "skipped (not a regular file owned by current user)".to_string(),
            };
        };
        if !meta.file_type().is_file() || meta.file_type().is_symlink() || meta.uid() != euid {
            return FixResult {
                fix_id: FIX_TOKEN_PERMISSIONS.to_string(),
                applied: false,
                summary: "skipped (not a regular file owned by current user)".to_string(),
            };
        }

        if let Err(e) = std::fs::set_permissions(token_path, std::fs::Permissions::from_mode(0o600))
        {
            return FixResult {
                fix_id: FIX_TOKEN_PERMISSIONS.to_string(),
                applied: false,
                summary: format!("failed to chmod 0600 {}: {e}", token_path.display()),
            };
        }

        let mut parent_tightened = false;
        if let (Some(parent), Some(dedicated)) =
            (token_path.parent(), ctx.dedicated_config_dir.as_deref())
            && std::fs::symlink_metadata(dedicated).is_ok_and(|m| {
                m.file_type().is_dir() && !m.file_type().is_symlink() && m.uid() == euid
            })
            && paths_match(parent, dedicated)
            && let Ok(p_meta) = std::fs::symlink_metadata(parent)
            && p_meta.file_type().is_dir()
            && !p_meta.file_type().is_symlink()
            && p_meta.uid() == euid
            && (p_meta.mode() & 0o077) != 0
        {
            if let Err(e) = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
            {
                return FixResult {
                    fix_id: FIX_TOKEN_PERMISSIONS.to_string(),
                    applied: false,
                    summary: format!(
                        "set {} to 0600, but failed to chmod 0700 {}: {e}",
                        token_path.display(),
                        parent.display()
                    ),
                };
            }
            parent_tightened = true;
        }

        let summary = if parent_tightened {
            format!(
                "set {} to 0600 and config dir to 0700",
                token_path.display()
            )
        } else {
            format!("set {} to 0600", token_path.display())
        };
        FixResult {
            fix_id: FIX_TOKEN_PERMISSIONS.to_string(),
            applied: true,
            summary,
        }
    }
}

#[cfg(unix)]
fn default_private_runtime_dir(xdg_runtime_dir: Option<&Path>, euid: u32) -> PathBuf {
    if let Some(dir) = xdg_runtime_dir
        && !dir.as_os_str().is_empty()
        && dir.is_dir()
    {
        dir.join("shardc")
    } else {
        PathBuf::from(format!("/tmp/shardc-{euid}"))
    }
}

fn fix_daemon_socket_dir(ctx: &FixContext<'_>, env: &dyn Fn(&str) -> Option<String>) -> FixResult {
    let has_explicit_socket = ctx.config.is_some_and(|c| c.client.daemon_socket.is_some())
        || (ctx.config.is_none()
            && env("SHARDC_DAEMON_SOCKET").is_some_and(|v| !v.trim().is_empty()));
    if has_explicit_socket {
        return FixResult {
            fix_id: FIX_DAEMON_SOCKET_DIR.to_string(),
            applied: false,
            summary: "skipped (explicit custom socket path)".to_string(),
        };
    }

    #[cfg(not(unix))]
    {
        let _ = (ctx, env);
        FixResult {
            fix_id: FIX_DAEMON_SOCKET_DIR.to_string(),
            applied: false,
            summary: "skipped (POSIX permissions not supported on this platform)".to_string(),
        }
    }

    #[cfg(unix)]
    {
        let euid = unsafe { libc::geteuid() };
        let parent_dir = match ctx.config.and_then(|cfg| {
            cfg.daemon_socket_path_readonly_with_env(
                ctx.xdg_runtime_dir.as_deref(),
                Path::new("/tmp"),
            )
            .ok()
        }) {
            Some((sock_path, true)) => sock_path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| default_private_runtime_dir(ctx.xdg_runtime_dir.as_deref(), euid)),
            _ => default_private_runtime_dir(ctx.xdg_runtime_dir.as_deref(), euid),
        };

        let Ok(meta) = std::fs::symlink_metadata(&parent_dir) else {
            return FixResult {
                fix_id: FIX_DAEMON_SOCKET_DIR.to_string(),
                applied: false,
                summary: format!("skipped ({} cannot be inspected)", parent_dir.display()),
            };
        };
        if !meta.file_type().is_dir() || meta.file_type().is_symlink() || meta.uid() != euid {
            return FixResult {
                fix_id: FIX_DAEMON_SOCKET_DIR.to_string(),
                applied: false,
                summary: format!(
                    "skipped ({} is not a real directory owned by current user)",
                    parent_dir.display()
                ),
            };
        }

        match std::fs::set_permissions(&parent_dir, std::fs::Permissions::from_mode(0o700)) {
            Ok(()) => FixResult {
                fix_id: FIX_DAEMON_SOCKET_DIR.to_string(),
                applied: true,
                summary: format!("set {} to 0700", parent_dir.display()),
            },
            Err(e) => FixResult {
                fix_id: FIX_DAEMON_SOCKET_DIR.to_string(),
                applied: false,
                summary: format!("failed to chmod 0700 {}: {e}", parent_dir.display()),
            },
        }
    }
}

fn fix_cargo_shim_repair(ctx: &FixContext<'_>, env: &dyn Fn(&str) -> Option<String>) -> FixResult {
    let config_disabled = ctx
        .config
        .is_some_and(|c| c.client.disable || c.client.cargo_shim == Some(false));
    let env_disabled = env("SHARDC_DISABLE")
        .and_then(|v| parse_env_bool("SHARDC_DISABLE", v.trim()).ok())
        == Some(true);
    let env_shim_disabled = env("SHARDC_CARGO_SHIM")
        .map(|v| v.trim().to_string())
        .filter(|t| !t.is_empty())
        .and_then(|t| parse_env_bool("SHARDC_CARGO_SHIM", &t).ok())
        == Some(false);

    if config_disabled || env_disabled || env_shim_disabled {
        return FixResult {
            fix_id: FIX_CARGO_SHIM_REPAIR.to_string(),
            applied: false,
            summary: "skipped (cargo shim or client is disabled)".to_string(),
        };
    }

    let Some(shim_dir) = ctx.shim_dir.as_deref() else {
        return FixResult {
            fix_id: FIX_CARGO_SHIM_REPAIR.to_string(),
            applied: false,
            summary: "skipped (shim directory unavailable)".to_string(),
        };
    };
    let Some(self_exe) = ctx.self_exe.as_deref() else {
        return FixResult {
            fix_id: FIX_CARGO_SHIM_REPAIR.to_string(),
            applied: false,
            summary: "skipped (current executable path unavailable)".to_string(),
        };
    };

    let link_path = shim_dir.join(crate::platform::exe_name("cargo"));
    match std::fs::symlink_metadata(&link_path) {
        Ok(meta) => {
            let can_repair = meta.file_type().is_symlink()
                || (cfg!(not(unix))
                    && meta.file_type().is_file()
                    && crate::platform::is_likely_shardc_binary(&link_path));
            if !can_repair {
                return FixResult {
                    fix_id: FIX_CARGO_SHIM_REPAIR.to_string(),
                    applied: false,
                    summary: if cfg!(unix) {
                        format!(
                            "skipped ({} is a regular file/dir, not a symlink)",
                            link_path.display()
                        )
                    } else {
                        format!(
                            "skipped ({} is a regular file/dir, not a verified shardc shim)",
                            link_path.display()
                        )
                    },
                };
            }
        }
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return FixResult {
                fix_id: FIX_CARGO_SHIM_REPAIR.to_string(),
                applied: false,
                summary: format!("skipped (failed to inspect {}: {e})", link_path.display()),
            };
        }
        Err(_) => {}
    }

    let bin_dir = ctx
        .config
        .map(|c| c.client_bin_dir())
        .unwrap_or_else(|| crate::config::Config::default().client_bin_dir());
    let target_exe = crate::client::cargo_cmd::resolve_canonical_shardc_exe_from(self_exe, &bin_dir)
        .unwrap_or_else(|_| self_exe.to_path_buf());

    match ensure_cargo_shim_symlink(shim_dir, &target_exe) {
        Ok(installed) => FixResult {
            fix_id: FIX_CARGO_SHIM_REPAIR.to_string(),
            applied: true,
            summary: if cfg!(unix) {
                format!("repaired symlink {}", installed.display())
            } else {
                format!("repaired shim {}", installed.display())
            },
        },
        Err(e) => FixResult {
            fix_id: FIX_CARGO_SHIM_REPAIR.to_string(),
            applied: false,
            summary: format!("failed: {e}"),
        },
    }
}

async fn fix_daemon_restart(ctx: &FixContext<'_>) -> FixResult {
    let Some(cfg) = ctx.config else {
        return FixResult {
            fix_id: FIX_DAEMON_RESTART.to_string(),
            applied: false,
            summary: "skipped (config not loaded)".to_string(),
        };
    };

    match restart_daemon(cfg, false).await {
        Ok((StopDaemonOutcome::Stopped, Some(info))) => FixResult {
            fix_id: FIX_DAEMON_RESTART.to_string(),
            applied: true,
            summary: format!("restarted local daemon (pid {}, v{})", info.pid, info.version),
        },
        Ok((StopDaemonOutcome::NotRunning, Some(info))) => FixResult {
            fix_id: FIX_DAEMON_RESTART.to_string(),
            applied: true,
            summary: format!("started local daemon (pid {}, v{})", info.pid, info.version),
        },
        Ok((StopDaemonOutcome::Stopped | StopDaemonOutcome::NotRunning, None)) => FixResult {
            fix_id: FIX_DAEMON_RESTART.to_string(),
            applied: false,
            summary: "daemon stopped but new daemon info unavailable".to_string(),
        },
        Ok((
            StopDaemonOutcome::RefusedActiveWork {
                active_builds,
                active_conns,
            },
            _,
        )) => FixResult {
            fix_id: FIX_DAEMON_RESTART.to_string(),
            applied: false,
            summary: format!(
                "skipped ({active_builds} active build(s), {active_conns} active connection(s); wait or run `shardc daemon restart --force`)"
            ),
        },
        Ok((StopDaemonOutcome::RefusedProtocolMismatch { .. }, _)) => FixResult {
            fix_id: FIX_DAEMON_RESTART.to_string(),
            applied: false,
            summary: "skipped (older daemon protocol; verify no active builds and run `shardc daemon restart --force`)".to_string(),
        },
        Err(e) => FixResult {
            fix_id: FIX_DAEMON_RESTART.to_string(),
            applied: false,
            summary: format!("failed: {e}"),
        },
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::client::daemon::{DaemonInfo, DaemonRequest, DaemonResponse};
    use crate::client::doctor::model::{
        CheckCounts, DoctorOverallStatus, HostInfo, Remediation,
    };
    use crate::config::ClientConfig;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixListener;

    fn report_with_auto_fix(fix_id: &str) -> DoctorReportV2 {
        DoctorReportV2 {
            schema_version: 2,
            ok: false,
            status: DoctorOverallStatus::Degraded,
            elapsed_ms: 1,
            cli_version: env!("CARGO_PKG_VERSION").to_string(),
            host: HostInfo {
                rustc_release: None,
                commit_hash: None,
                host_triple: None,
                os: std::env::consts::OS.to_string(),
                glibc_version: None,
            },
            summary: CheckCounts::default(),
            sections: Vec::new(),
            remediations: vec![Remediation {
                id: fix_id.to_string(),
                priority: 20,
                auto_fixable: true,
                command: "test".to_string(),
                description: "test".to_string(),
            }],
            fixes_applied: Vec::new(),
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn fix_token_permissions_hardens_0600_and_never_touches_non_shardc_parent_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let dedicated_dir = tmp.path().join("shardc");
        std::fs::create_dir_all(&dedicated_dir).unwrap();
        std::fs::set_permissions(&dedicated_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let token_in_dedicated = dedicated_dir.join("token");
        std::fs::write(&token_in_dedicated, "secret-token\n").unwrap();
        std::fs::set_permissions(&token_in_dedicated, std::fs::Permissions::from_mode(0o644))
            .unwrap();

        let cfg_a = Config {
            client: ClientConfig {
                auth_token_file: Some(token_in_dedicated.clone()),
                ..Default::default()
            },
            ..Default::default()
        };
        let ctx_a = FixContext {
            config: Some(&cfg_a),
            dedicated_config_dir: Some(dedicated_dir.clone()),
            xdg_runtime_dir: None,
            shim_dir: None,
            self_exe: None,
        };
        let res_a = apply_safe_fixes_with_env(
            &report_with_auto_fix(FIX_TOKEN_PERMISSIONS),
            &ctx_a,
            &|_| None,
        )
        .await;
        assert_eq!(res_a.len(), 1);
        assert!(res_a[0].applied, "expected applied=true, got {:?}", res_a);
        assert_eq!(
            std::fs::metadata(&token_in_dedicated)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&dedicated_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );

        // (b) Token in non-shardc parent dir: token tightened to 0600, custom_parent left at 0755.
        let custom_parent = tmp.path().join("custom_parent");
        std::fs::create_dir_all(&custom_parent).unwrap();
        std::fs::set_permissions(&custom_parent, std::fs::Permissions::from_mode(0o755)).unwrap();
        let token_in_custom = custom_parent.join("token");
        std::fs::write(&token_in_custom, "secret-token\n").unwrap();
        std::fs::set_permissions(&token_in_custom, std::fs::Permissions::from_mode(0o644))
            .unwrap();

        let cfg_b = Config {
            client: ClientConfig {
                auth_token_file: Some(token_in_custom.clone()),
                ..Default::default()
            },
            ..Default::default()
        };
        let ctx_b = FixContext {
            config: Some(&cfg_b),
            dedicated_config_dir: Some(dedicated_dir.clone()),
            xdg_runtime_dir: None,
            shim_dir: None,
            self_exe: None,
        };
        let res_b = apply_safe_fixes_with_env(
            &report_with_auto_fix(FIX_TOKEN_PERMISSIONS),
            &ctx_b,
            &|_| None,
        )
        .await;
        assert_eq!(res_b.len(), 1);
        assert!(res_b[0].applied);
        assert_eq!(
            std::fs::metadata(&token_in_custom)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&custom_parent)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );

        // (c) Symlink token is refused.
        let real_target = tmp.path().join("real_token");
        std::fs::write(&real_target, "secret\n").unwrap();
        std::fs::set_permissions(&real_target, std::fs::Permissions::from_mode(0o644)).unwrap();
        let symlink_token = dedicated_dir.join("token_link");
        std::os::unix::fs::symlink(&real_target, &symlink_token).unwrap();

        let cfg_c = Config {
            client: ClientConfig {
                auth_token_file: Some(symlink_token.clone()),
                ..Default::default()
            },
            ..Default::default()
        };
        let ctx_c = FixContext {
            config: Some(&cfg_c),
            dedicated_config_dir: Some(dedicated_dir),
            xdg_runtime_dir: None,
            shim_dir: None,
            self_exe: None,
        };
        let res_c = apply_safe_fixes_with_env(
            &report_with_auto_fix(FIX_TOKEN_PERMISSIONS),
            &ctx_c,
            &|_| None,
        )
        .await;
        assert_eq!(res_c.len(), 1);
        assert!(!res_c[0].applied);
        assert_eq!(
            std::fs::metadata(&real_target)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn fix_token_permissions_refuses_symlinked_dedicated_config_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let custom_parent = tmp.path().join("custom_parent");
        std::fs::create_dir_all(&custom_parent).unwrap();
        std::fs::set_permissions(&custom_parent, std::fs::Permissions::from_mode(0o755)).unwrap();
        let token_path = custom_parent.join("token");
        std::fs::write(&token_path, "secret-token\n").unwrap();
        std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o644)).unwrap();

        let dedicated_symlink = tmp.path().join("dedicated_link");
        std::os::unix::fs::symlink(&custom_parent, &dedicated_symlink).unwrap();

        let cfg = Config {
            client: ClientConfig {
                auth_token_file: Some(token_path.clone()),
                ..Default::default()
            },
            ..Default::default()
        };
        let ctx = FixContext {
            config: Some(&cfg),
            dedicated_config_dir: Some(dedicated_symlink),
            xdg_runtime_dir: None,
            shim_dir: None,
            self_exe: None,
        };
        let res = apply_safe_fixes_with_env(
            &report_with_auto_fix(FIX_TOKEN_PERMISSIONS),
            &ctx,
            &|_| None,
        )
        .await;
        assert_eq!(res.len(), 1);
        assert!(res[0].applied, "expected applied=true, got {:?}", res);
        assert_eq!(
            std::fs::metadata(&token_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        // Symlinked dedicated_config_dir must NEVER tighten custom_parent!
        assert_eq!(
            std::fs::metadata(&custom_parent)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn fix_cargo_shim_creates_symlink_and_refuses_to_overwrite_regular_file() {
        let tmp = tempfile::tempdir().unwrap();
        let shim_dir = tmp.path().join("shims");
        std::fs::create_dir_all(&shim_dir).unwrap();
        let fake_exe = tmp.path().join("shardc");
        std::fs::write(&fake_exe, "#!/bin/sh\nexit 0\n").unwrap();
        let fake_exe_canon = std::fs::canonicalize(&fake_exe).unwrap();

        // (a) + (e) Missing symlink, works when ctx.config is None.
        let ctx_missing = FixContext {
            config: None,
            dedicated_config_dir: None,
            xdg_runtime_dir: None,
            shim_dir: Some(shim_dir.clone()),
            self_exe: Some(fake_exe.clone()),
        };
        let res_a = apply_safe_fixes_with_env(
            &report_with_auto_fix(FIX_CARGO_SHIM_REPAIR),
            &ctx_missing,
            &|k| match k {
                // Empty string must NOT be treated as disabled.
                "SHARDC_CARGO_SHIM" => Some("".to_string()),
                _ => None,
            },
        )
        .await;
        assert_eq!(res_a.len(), 1);
        assert!(res_a[0].applied, "expected applied=true, got {:?}", res_a);
        let cargo_link = shim_dir.join("cargo");
        assert_eq!(std::fs::read_link(&cargo_link).unwrap(), fake_exe_canon);

        // (b) Broken/stale symlink -> repaired.
        std::fs::remove_file(&cargo_link).unwrap();
        std::os::unix::fs::symlink(tmp.path().join("nonexistent-old-shardc"), &cargo_link).unwrap();
        let res_b = apply_safe_fixes_with_env(
            &report_with_auto_fix(FIX_CARGO_SHIM_REPAIR),
            &ctx_missing,
            &|_| None,
        )
        .await;
        assert_eq!(res_b.len(), 1);
        assert!(res_b[0].applied);
        assert_eq!(std::fs::read_link(&cargo_link).unwrap(), fake_exe_canon);

        // (c) Regular non-symlink file -> refused and content preserved.
        std::fs::remove_file(&cargo_link).unwrap();
        let custom_content = "#!/bin/sh\necho custom\n";
        std::fs::write(&cargo_link, custom_content).unwrap();
        let res_c = apply_safe_fixes_with_env(
            &report_with_auto_fix(FIX_CARGO_SHIM_REPAIR),
            &ctx_missing,
            &|_| None,
        )
        .await;
        assert_eq!(res_c.len(), 1);
        assert!(!res_c[0].applied);
        assert!(
            !std::fs::symlink_metadata(&cargo_link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            std::fs::read_to_string(&cargo_link).unwrap(),
            custom_content
        );

        // (d) cargo_shim = Some(false) -> skipped (even if symlink is missing).
        std::fs::remove_file(&cargo_link).unwrap();
        let cfg_disabled = Config {
            client: ClientConfig {
                cargo_shim: Some(false),
                ..Default::default()
            },
            ..Default::default()
        };
        let ctx_disabled = FixContext {
            config: Some(&cfg_disabled),
            dedicated_config_dir: None,
            xdg_runtime_dir: None,
            shim_dir: Some(shim_dir),
            self_exe: Some(fake_exe),
        };
        let res_d = apply_safe_fixes_with_env(
            &report_with_auto_fix(FIX_CARGO_SHIM_REPAIR),
            &ctx_disabled,
            &|_| None,
        )
        .await;
        assert_eq!(res_d.len(), 1);
        assert!(!res_d[0].applied);
        assert!(!cargo_link.exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn fix_daemon_socket_dir_hardens_private_dir_and_skips_explicit_socket() {
        let tmp = tempfile::tempdir().unwrap();
        let runtime_dir = tmp.path().join("shardc");
        std::fs::create_dir_all(&runtime_dir).unwrap();

        // With config = Some(...)
        std::fs::set_permissions(&runtime_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let cfg = Config::default();
        let ctx_some = FixContext {
            config: Some(&cfg),
            dedicated_config_dir: None,
            xdg_runtime_dir: Some(tmp.path().to_path_buf()),
            shim_dir: None,
            self_exe: None,
        };
        let res_some = apply_safe_fixes_with_env(
            &report_with_auto_fix(FIX_DAEMON_SOCKET_DIR),
            &ctx_some,
            &|_| None,
        )
        .await;
        assert_eq!(res_some.len(), 1);
        assert!(res_some[0].applied, "got {:?}", res_some);
        assert_eq!(
            std::fs::metadata(&runtime_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );

        // With config = None
        std::fs::set_permissions(&runtime_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let ctx_none = FixContext {
            config: None,
            dedicated_config_dir: None,
            xdg_runtime_dir: Some(tmp.path().to_path_buf()),
            shim_dir: None,
            self_exe: None,
        };
        let res_none = apply_safe_fixes_with_env(
            &report_with_auto_fix(FIX_DAEMON_SOCKET_DIR),
            &ctx_none,
            &|_| None,
        )
        .await;
        assert_eq!(res_none.len(), 1);
        assert!(res_none[0].applied, "got {:?}", res_none);
        assert_eq!(
            std::fs::metadata(&runtime_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );

        // With explicit client.daemon_socket = Some(...) -> skipped, dir permissions untouched.
        std::fs::set_permissions(&runtime_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let cfg_explicit = Config {
            client: ClientConfig {
                daemon_socket: Some(tmp.path().join("custom/my.sock")),
                ..Default::default()
            },
            ..Default::default()
        };
        let ctx_explicit = FixContext {
            config: Some(&cfg_explicit),
            dedicated_config_dir: None,
            xdg_runtime_dir: Some(tmp.path().to_path_buf()),
            shim_dir: None,
            self_exe: None,
        };
        let res_explicit = apply_safe_fixes_with_env(
            &report_with_auto_fix(FIX_DAEMON_SOCKET_DIR),
            &ctx_explicit,
            &|_| None,
        )
        .await;
        assert_eq!(res_explicit.len(), 1);
        assert!(!res_explicit[0].applied);
        assert!(res_explicit[0].summary.contains("skipped"));
        assert_eq!(
            std::fs::metadata(&runtime_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
    }

    async fn read_test_frame<R: tokio::io::AsyncRead + Unpin, T: serde::de::DeserializeOwned>(
        reader: &mut R,
    ) -> anyhow::Result<Option<T>> {
        let mut len_buf = [0u8; 4];
        let mut read_so_far = 0usize;
        while read_so_far < 4 {
            let n = reader.read(&mut len_buf[read_so_far..]).await?;
            if n == 0 {
                if read_so_far == 0 {
                    return Ok(None);
                }
                anyhow::bail!("truncated frame length");
            }
            read_so_far += n;
        }
        let len = u32::from_be_bytes(len_buf) as usize;
        let mut payload = vec![0u8; len];
        reader.read_exact(&mut payload).await?;
        Ok(Some(serde_json::from_slice(&payload)?))
    }

    async fn write_test_frame<W: tokio::io::AsyncWrite + Unpin, T: serde::Serialize>(
        writer: &mut W,
        msg: &T,
    ) -> anyhow::Result<()> {
        let payload = serde_json::to_vec(msg)?;
        let len = u32::try_from(payload.len())?;
        writer.write_all(&len.to_be_bytes()).await?;
        writer.write_all(&payload).await?;
        writer.flush().await?;
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn fix_daemon_restart_refuses_active_work_and_older_protocol() {
        let tmp = tempfile::tempdir().unwrap();

        // 1. Mock daemon reporting active_builds: 1
        let active_sock = tmp.path().join("active.sock");
        let active_listener = UnixListener::bind(&active_sock).unwrap();
        let active_shutdown_sent = Arc::new(AtomicBool::new(false));
        let active_shutdown_flag = Arc::clone(&active_shutdown_sent);
        let active_sock_clone = active_sock.clone();
        let active_data_dir = tmp.path().to_path_buf();

        let active_task = tokio::spawn(async move {
            let (mut stream, _) = active_listener.accept().await.unwrap();
            let req: Option<DaemonRequest> = read_test_frame(&mut stream).await.unwrap();
            match req {
                Some(DaemonRequest::GetInfo) => {
                    let info = DaemonInfo {
                        pid: std::process::id(),
                        version: "0.0.1-old".to_string(),
                        exe_path: None,
                        exe_blake3: None,
                        started_at_unix_secs: 0,
                        uptime_secs: 1,
                        idle_secs: 0,
                        idle_timeout_secs: 600,
                        active_builds: 1,
                        active_conns: 0,
                        bg_c_puts_in_flight: 0,
                        bg_telemetry_in_flight: 0,
                        connected_coordinators: Vec::new(),
                        in_memory_cache_entries: 0,
                        in_memory_cache_bytes: 0,
                        data_dir: active_data_dir,
                        socket_path: active_sock_clone,
                        transport_fingerprint: "test".to_string(),
                        client_cas_key: String::new(),
                        client_cas_dir: None,
                        overlays_dir: PathBuf::new(),
                        client_cas_blobs: 0,
                        client_cas_bytes: 0,
                        build_script_stats: Default::default(),
                    };
                    write_test_frame(&mut stream, &DaemonResponse::Info(info))
                        .await
                        .unwrap();
                }
                Some(DaemonRequest::Shutdown) => {
                    active_shutdown_flag.store(true, Ordering::SeqCst);
                }
                other => panic!("unexpected request: {other:?}"),
            }
        });

        let cfg_active = Config {
            client: ClientConfig {
                daemon_socket: Some(active_sock),
                ..Default::default()
            },
            ..Default::default()
        };
        let ctx_active = FixContext {
            config: Some(&cfg_active),
            dedicated_config_dir: None,
            xdg_runtime_dir: None,
            shim_dir: None,
            self_exe: None,
        };
        let res_active = apply_safe_fixes_with_env(
            &report_with_auto_fix(FIX_DAEMON_RESTART),
            &ctx_active,
            &|_| None,
        )
        .await;
        assert_eq!(res_active.len(), 1);
        assert!(!res_active[0].applied);
        assert!(
            res_active[0].summary.contains("skipped"),
            "got {:?}",
            res_active[0]
        );
        assert!(!active_shutdown_sent.load(Ordering::SeqCst));
        tokio::time::timeout(std::time::Duration::from_secs(2), active_task)
            .await
            .unwrap()
            .unwrap();

        // 2. Mock daemon closing immediately on GetInfo (older protocol mismatch)
        let mismatch_sock = tmp.path().join("mismatch.sock");
        let mismatch_listener = UnixListener::bind(&mismatch_sock).unwrap();
        let mismatch_shutdown_sent = Arc::new(AtomicBool::new(false));
        let mismatch_shutdown_flag = Arc::clone(&mismatch_shutdown_sent);

        let mismatch_task = tokio::spawn(async move {
            let (mut stream, _) = mismatch_listener.accept().await.unwrap();
            let req: Option<DaemonRequest> = read_test_frame(&mut stream).await.unwrap();
            match req {
                Some(DaemonRequest::GetInfo) => {
                    drop(stream);
                }
                Some(DaemonRequest::Shutdown) => {
                    mismatch_shutdown_flag.store(true, Ordering::SeqCst);
                }
                other => panic!("unexpected request: {other:?}"),
            }
        });

        let cfg_mismatch = Config {
            client: ClientConfig {
                daemon_socket: Some(mismatch_sock),
                ..Default::default()
            },
            ..Default::default()
        };
        let ctx_mismatch = FixContext {
            config: Some(&cfg_mismatch),
            dedicated_config_dir: None,
            xdg_runtime_dir: None,
            shim_dir: None,
            self_exe: None,
        };
        let res_mismatch = apply_safe_fixes_with_env(
            &report_with_auto_fix(FIX_DAEMON_RESTART),
            &ctx_mismatch,
            &|_| None,
        )
        .await;
        assert_eq!(res_mismatch.len(), 1);
        assert!(!res_mismatch[0].applied);
        assert!(
            res_mismatch[0].summary.contains("skipped"),
            "got {:?}",
            res_mismatch[0]
        );
        assert!(!mismatch_shutdown_sent.load(Ordering::SeqCst));
        tokio::time::timeout(std::time::Duration::from_secs(2), mismatch_task)
            .await
            .unwrap()
            .unwrap();
    }
}
