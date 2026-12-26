pub mod fix;
pub mod model;
pub mod remediate;
pub mod render;
pub mod workspace;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use crate::client::daemon::{
    DaemonClient, DaemonCoordinatorChannelInfo, DaemonGetInfoError,
    compute_current_exe_fingerprint,
};
use crate::client::daemon_cli::DAEMON_INFO_TIMEOUT;
use crate::client::onboard::{
    first_executable_cargo_on_path, format_trial_status_line, is_executable_file,
};
use crate::config::Config;
use crate::coordinator::admin_cli::connect_coordinator_channel;
use crate::coordinator::auth::AuthRole;
use crate::proto::cas_service_client::CasServiceClient;
use crate::proto::execution_service_client::ExecutionServiceClient;
use crate::proto::identity_service_client::IdentityServiceClient;
use crate::proto::usage_service_client::UsageServiceClient;
use crate::proto::{
    ClusterStatus, EMPTY_BLAKE3_HEX, FindMissingBlobsRequest, GetClusterStatusRequest,
    GetUsageRequest, MAX_GRPC_MESSAGE_BYTES, TokenRole, ToolchainInfo, WhoAmIRequest,
};
use crate::transport::{is_https_url, load_auth_token_file};
use crate::toolchain::{detect_glibc_version, probe_native_linker_available};

pub use model::*;
use remediate::{
    FIX_CARGO_SHIM_REPAIR, FIX_CHECK_COORDINATOR, FIX_CONFIG, FIX_DAEMON_RESTART,
    FIX_DAEMON_RESTART_FORCE, FIX_DAEMON_SOCKET_DIR, FIX_GLOBAL_CARGO_CONFIG,
    FIX_INSTALL_OR_REINSTALL, FIX_LOGIN_OR_CONFIGURE, FIX_REAUTH_LOGIN,
    FIX_SELF_HOST_COORDINATOR, FIX_UNSET_DISABLE, FIX_UNSET_RUSTC_WRAPPER,
    FIX_UPGRADE_ACCOUNT, RemediationCollector, RemediationContext,
};
#[cfg(unix)]
use remediate::FIX_TOKEN_PERMISSIONS;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShimEntryKind {
    Missing,
    HealthySymlink,
    BrokenSymlink,
    StaleSymlink,
    RegularFile,
}

#[derive(Debug, Clone)]
pub struct AgentEnvFacts {
    pub config_present: bool,
    pub client_disabled: bool,
    pub cargo_shim_disabled_in_config: bool,
    pub shim_entry_kind: ShimEntryKind,
    pub shim_dir_on_path: bool,
    pub first_cargo_matches_self: bool,
    pub first_cargo_path: Option<String>,
    pub shim_dir_path: Option<String>,
    pub raw_rustc_wrapper_vars: Vec<(String, String)>,
    pub third_party_wrapper_vars: Vec<(String, String)>,
}

#[derive(Debug, Clone)]
pub struct AgentEnvAssessment {
    pub cargo_shim_active: bool,
    pub cargo_shim_detail: String,
    pub rustc_wrapper_warning: Option<String>,
    pub wrapper_env_vars: Vec<String>,
    pub checks: Vec<DoctorCheckV2>,
}

fn first_command_token(value: &str) -> Option<&str> {
    let tok = value.split_whitespace().next()?;
    let tok = tok
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| tok.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
        .unwrap_or(tok)
        .trim();
    if tok.is_empty() { None } else { Some(tok) }
}

fn path_is_kache_shim(path: &Path) -> bool {
    if path.starts_with("/usr/lib/kache") {
        return true;
    }
    let mut prev: Option<&str> = None;
    for comp in path.components() {
        if let std::path::Component::Normal(seg) = comp {
            let Some(seg_str) = seg.to_str() else {
                prev = None;
                continue;
            };
            if prev == Some("kache") && (seg_str == "shims" || seg_str.starts_with("shims-")) {
                return true;
            }
            prev = Some(seg_str);
        } else {
            prev = None;
        }
    }
    false
}

fn value_mentions_competing_wrapper(value: &str) -> bool {
    let Some(tok) = first_command_token(value) else {
        return false;
    };
    let p = Path::new(tok);
    let name_matches = p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
        let stem = crate::platform::strip_exe_suffix(n);
        stem.eq_ignore_ascii_case("kache") || stem.eq_ignore_ascii_case("sccache")
    });
    name_matches || path_is_kache_shim(p)
}

fn is_shardc_wrapper_value(val: &str) -> bool {
    Path::new(val.trim())
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| crate::platform::strip_exe_suffix(n).eq_ignore_ascii_case("shardc"))
}

/// Pure evaluator (zero filesystem/env I/O) for unit testing and reuse by both
/// `shardc_status` and `shardc_doctor`.
pub fn evaluate_agent_env(facts: &AgentEnvFacts) -> AgentEnvAssessment {
    let shim_display = facts.shim_dir_path.as_deref().unwrap_or("~/.shardc/shims");

    let (cargo_shim_active, cargo_shim_check) = if facts.client_disabled
        || facts.cargo_shim_disabled_in_config
    {
        (
            false,
            DoctorCheckV2 {
                id: "setup.cargo_shim".to_string(),
                label: "Cargo shim".to_string(),
                status: CheckStatus::Warn,
                primary: "disabled in config".to_string(),
                meta: Some("client.disable or cargo_shim = false".to_string()),
                detail: Some(
                    "cargo shim is disabled in config (client.disable or cargo_shim = false)"
                        .to_string(),
                ),
                fix_id: None,
            },
        )
    } else if facts.shim_entry_kind == ShimEntryKind::RegularFile {
        (
            false,
            DoctorCheckV2 {
                id: "setup.cargo_shim".to_string(),
                label: "Cargo shim".to_string(),
                status: CheckStatus::Warn,
                primary: "non-symlink file at shim path".to_string(),
                meta: Some(format!("{shim_display}/cargo")),
                detail: Some(format!(
                    "{shim_display}/cargo is a regular file rather than a symlink to shardc; will not be overwritten automatically"
                )),
                fix_id: Some(FIX_INSTALL_OR_REINSTALL.to_string()),
            },
        )
    } else if matches!(
        facts.shim_entry_kind,
        ShimEntryKind::Missing | ShimEntryKind::BrokenSymlink | ShimEntryKind::StaleSymlink
    ) {
        let (primary, detail) = match facts.shim_entry_kind {
            ShimEntryKind::Missing => (
                "not installed".to_string(),
                "cargo PATH shim is not installed; invoke shardc cargo ... explicitly or run shardc enable".to_string(),
            ),
            ShimEntryKind::BrokenSymlink => (
                "broken symlink".to_string(),
                format!(
                    "cargo shim symlink at {shim_display}/cargo has a missing or non-executable target; run shardc enable"
                ),
            ),
            ShimEntryKind::StaleSymlink => (
                "stale symlink".to_string(),
                format!(
                    "cargo shim symlink at {shim_display}/cargo points to a different shardc binary; run shardc enable"
                ),
            ),
            _ => unreachable!(),
        };
        (
            false,
            DoctorCheckV2 {
                id: "setup.cargo_shim".to_string(),
                label: "Cargo shim".to_string(),
                status: CheckStatus::Warn,
                primary,
                meta: Some("run shardc enable".to_string()),
                detail: Some(detail),
                fix_id: Some(FIX_CARGO_SHIM_REPAIR.to_string()),
            },
        )
    } else if facts.shim_entry_kind == ShimEntryKind::HealthySymlink && !facts.shim_dir_on_path {
        (
            false,
            DoctorCheckV2 {
                id: "setup.cargo_shim".to_string(),
                label: "Cargo shim".to_string(),
                status: CheckStatus::Warn,
                primary: "shim directory not on PATH".to_string(),
                meta: Some(shim_display.to_string()),
                detail: Some(format!(
                    "cargo shim symlink exists at {shim_display}/cargo, but {shim_display} is not on PATH"
                )),
                fix_id: Some(FIX_INSTALL_OR_REINSTALL.to_string()),
            },
        )
    } else if facts.shim_entry_kind == ShimEntryKind::HealthySymlink
        && !facts.first_cargo_matches_self
    {
        let other = facts.first_cargo_path.as_deref().unwrap_or("unknown");
        let meta = if facts
            .first_cargo_path
            .as_deref()
            .is_some_and(|p| path_is_kache_shim(Path::new(p)))
        {
            format!("shadowed by kache shim at {other}")
        } else {
            format!("{other} precedes shim")
        };
        (
            false,
            DoctorCheckV2 {
                id: "setup.cargo_shim".to_string(),
                label: "Cargo shim".to_string(),
                status: CheckStatus::Warn,
                primary: "shadowed on PATH".to_string(),
                meta: Some(meta),
                detail: Some(format!(
                    "cargo shim exists at {shim_display} but another cargo ({other}) precedes it on PATH; run shardc enable or use shardc cargo ..."
                )),
                fix_id: Some(FIX_INSTALL_OR_REINSTALL.to_string()),
            },
        )
    } else if !facts.config_present {
        (
            false,
            DoctorCheckV2 {
                id: "setup.cargo_shim".to_string(),
                label: "Cargo shim".to_string(),
                status: CheckStatus::Warn,
                primary: "passthrough (unconfigured)".to_string(),
                meta: Some("run shardc login or create config.toml".to_string()),
                detail: Some(
                    "cargo shim is on PATH but inactive (passthrough) until you run shardc login or create config.toml".to_string(),
                ),
                fix_id: None,
            },
        )
    } else {
        let cargo_path = facts.first_cargo_path.as_deref().unwrap_or("cargo");
        (
            true,
            DoctorCheckV2 {
                id: "setup.cargo_shim".to_string(),
                label: "Cargo shim".to_string(),
                status: CheckStatus::Pass,
                primary: "active".to_string(),
                meta: Some(cargo_path.to_string()),
                detail: Some(format!("cargo PATH shim is active ({cargo_path})")),
                fix_id: None,
            },
        )
    };

    let mut wrapper_env_vars: Vec<String> = Vec::new();
    for (k, _) in facts
        .third_party_wrapper_vars
        .iter()
        .chain(facts.raw_rustc_wrapper_vars.iter())
    {
        if !wrapper_env_vars.contains(k) {
            wrapper_env_vars.push(k.clone());
        }
    }

    let format_kv = |pairs: &[(String, String)]| -> String {
        pairs
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(", ")
    };

    let (rustc_wrapper_warning, rustc_wrapper_check) = if !facts
        .third_party_wrapper_vars
        .is_empty()
        && !facts.raw_rustc_wrapper_vars.is_empty()
    {
        let tp_vars = format_kv(&facts.third_party_wrapper_vars);
        let raw_vars = format_kv(&facts.raw_rustc_wrapper_vars);
        let warning = format!(
            "detected competing third-party wrapper env var(s) ({tp_vars}) and raw wrapper env var(s) pointing to shardc ({raw_vars}); these conflict with or bypass the shardc cargo shim"
        );
        (
            Some(warning.clone()),
            DoctorCheckV2 {
                id: "setup.rustc_wrapper".to_string(),
                label: "Wrapper env".to_string(),
                status: CheckStatus::Warn,
                primary: format!("conflicting wrapper env: {}", wrapper_env_vars.join(", ")),
                meta: Some("competing third-party and manual shardc wrapper env vars set".to_string()),
                detail: Some(warning),
                fix_id: Some(FIX_UNSET_RUSTC_WRAPPER.to_string()),
            },
        )
    } else if !facts.third_party_wrapper_vars.is_empty() {
        let vars = format_kv(&facts.third_party_wrapper_vars);
        let names: Vec<&str> = facts
            .third_party_wrapper_vars
            .iter()
            .map(|(k, _)| k.as_str())
            .collect();
        let warning = format!(
            "detected competing wrapper env var(s) ({vars}); these may conflict with shardc"
        );
        (
            Some(warning.clone()),
            DoctorCheckV2 {
                id: "setup.rustc_wrapper".to_string(),
                label: "Wrapper env".to_string(),
                status: CheckStatus::Warn,
                primary: format!("conflicting wrapper env: {}", names.join(", ")),
                meta: Some("may conflict with shardc".to_string()),
                detail: Some(warning),
                fix_id: Some(FIX_UNSET_RUSTC_WRAPPER.to_string()),
            },
        )
    } else if !facts.raw_rustc_wrapper_vars.is_empty() {
        let vars = format_kv(&facts.raw_rustc_wrapper_vars);
        let keys = facts
            .raw_rustc_wrapper_vars
            .iter()
            .map(|(k, _)| k.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        let warning = format!(
            "detected raw wrapper env var(s) pointing to shardc ({vars}); setting RUSTC_WRAPPER, RUSTC_WORKSPACE_WRAPPER, CARGO_BUILD_RUSTC_WRAPPER, or CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER directly bypasses shardc cargo -j scaling, thin ./target, C/C++ caching, and rustdoc hydration"
        );
        (
            Some(warning.clone()),
            DoctorCheckV2 {
                id: "setup.rustc_wrapper".to_string(),
                label: "Wrapper env".to_string(),
                status: CheckStatus::Warn,
                primary: format!("{keys} set"),
                meta: Some("bypasses cargo shim scaling & thin ./target".to_string()),
                detail: Some(warning),
                fix_id: Some(FIX_UNSET_RUSTC_WRAPPER.to_string()),
            },
        )
    } else {
        (
            None,
            DoctorCheckV2 {
                id: "setup.rustc_wrapper".to_string(),
                label: "Wrapper env".to_string(),
                status: CheckStatus::Pass,
                primary: "clean".to_string(),
                meta: None,
                detail: Some("no raw RUSTC_WRAPPER env var pointing to shardc".to_string()),
                fix_id: None,
            },
        )
    };

    let cargo_shim_detail = cargo_shim_check
        .detail
        .clone()
        .unwrap_or_else(|| cargo_shim_check.primary.clone());

    AgentEnvAssessment {
        cargo_shim_active,
        cargo_shim_detail,
        rustc_wrapper_warning,
        wrapper_env_vars,
        checks: vec![cargo_shim_check, rustc_wrapper_check],
    }
}

fn paths_equal_for_platform(a: &Path, b: &Path) -> bool {
    if cfg!(windows) {
        a.to_string_lossy()
            .eq_ignore_ascii_case(&b.to_string_lossy())
    } else {
        a == b
    }
}

fn classify_shim_entry(shim_dir: Option<&Path>, current_exe_canon: Option<&Path>) -> ShimEntryKind {
    let Some(dir) = shim_dir else {
        return ShimEntryKind::Missing;
    };
    let shim_path = dir.join(crate::platform::exe_name("cargo"));
    match std::fs::symlink_metadata(&shim_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => ShimEntryKind::Missing,
        Err(_) => ShimEntryKind::BrokenSymlink,
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                if std::fs::metadata(&shim_path).is_err() || !is_executable_file(&shim_path) {
                    return ShimEntryKind::BrokenSymlink;
                }
                let target_canon = crate::platform::canonicalize_clean(&shim_path).ok();
                let matches_canon =
                    current_exe_canon.is_some() && target_canon.as_deref() == current_exe_canon;
                #[cfg(unix)]
                {
                    if matches_canon {
                        ShimEntryKind::HealthySymlink
                    } else {
                        ShimEntryKind::StaleSymlink
                    }
                }
                #[cfg(not(unix))]
                {
                    if matches_canon
                        || current_exe_canon.is_some_and(|exe| {
                            crate::platform::files_match_by_identity_or_hash(&shim_path, exe)
                        })
                    {
                        ShimEntryKind::HealthySymlink
                    } else {
                        ShimEntryKind::StaleSymlink
                    }
                }
            } else {
                #[cfg(unix)]
                {
                    ShimEntryKind::RegularFile
                }
                #[cfg(not(unix))]
                {
                    if meta.file_type().is_file() {
                        if current_exe_canon.is_some_and(|exe| {
                            crate::platform::files_match_by_identity_or_hash(&shim_path, exe)
                        }) {
                            ShimEntryKind::HealthySymlink
                        } else if crate::platform::is_likely_shardc_binary(&shim_path) {
                            ShimEntryKind::StaleSymlink
                        } else {
                            ShimEntryKind::RegularFile
                        }
                    } else {
                        ShimEntryKind::RegularFile
                    }
                }
            }
        }
    }
}

fn path_contains_dir(cwd: &Path, path_env: Option<&std::ffi::OsStr>, target_dir: &Path) -> bool {
    let Some(pv) = path_env.filter(|s| !s.is_empty()) else {
        return false;
    };
    let target_lex = crate::client::classify::lexical_normalize(target_dir);
    let target_canon = crate::platform::canonicalize_clean(target_dir).ok();
    for dir in std::env::split_paths(pv) {
        let abs = if dir.as_os_str().is_empty() {
            cwd.to_path_buf()
        } else if dir.is_relative() {
            cwd.join(&dir)
        } else {
            dir
        };
        let lex = crate::client::classify::lexical_normalize(&abs);
        if paths_equal_for_platform(&lex, &target_lex) {
            return true;
        }
        if let (Some(tc), Some(ec)) = (
            target_canon.as_ref(),
            crate::platform::canonicalize_clean(&abs).ok(),
        ) && paths_equal_for_platform(tc, &ec)
        {
            return true;
        }
    }
    false
}

pub(crate) fn inspect_agent_env(
    loaded_config: Option<&Config>,
    config_present: bool,
) -> AgentEnvAssessment {
    const WRAPPER_ENV_VARS: [&str; 4] = [
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "CARGO_BUILD_RUSTC_WRAPPER",
        "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
    ];

    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let current_exe = std::env::current_exe().ok();
    let current_exe_canon = current_exe
        .as_ref()
        .and_then(|p| crate::platform::canonicalize_clean(p).ok());

    let shim_dir = Config::resolved_shim_dir_with_env(&|k| std::env::var(k).ok()).map(|dir| {
        if dir.is_relative() {
            crate::client::classify::lexical_normalize(&cwd.join(&dir))
        } else {
            crate::client::classify::lexical_normalize(&dir)
        }
    });
    let shim_entry_kind = classify_shim_entry(shim_dir.as_deref(), current_exe_canon.as_deref());
    let path_env = std::env::var_os("PATH");
    let shim_dir_on_path = shim_dir
        .as_deref()
        .is_some_and(|dir| path_contains_dir(&cwd, path_env.as_deref(), dir));
    let shim_dir_path = shim_dir.as_ref().map(|p| p.display().to_string());

    let first_cargo = first_executable_cargo_on_path(&cwd, path_env.as_deref());
    let first_cargo_matches_self = first_cargo.as_deref().is_some_and(|p| {
        let canon_match = crate::platform::canonicalize_clean(p)
            .ok()
            .zip(current_exe_canon.as_deref())
            .is_some_and(|(a, b)| a == b);
        canon_match
            || (cfg!(not(unix))
                && current_exe_canon.as_deref().is_some_and(|exe| {
                    crate::platform::files_match_by_identity_or_hash(p, exe)
                }))
    });
    let first_cargo_path = first_cargo.as_ref().map(|p| p.display().to_string());

    let client_disabled = loaded_config.map(|c| c.client.disable).unwrap_or_else(|| {
        std::env::var("SHARDC_DISABLE")
            .ok()
            .and_then(|v| crate::config::parse_env_bool("SHARDC_DISABLE", v.trim()).ok())
            .unwrap_or(false)
    });
    let cargo_shim_disabled_in_config = loaded_config
        .map(|c| c.client.cargo_shim == Some(false))
        .unwrap_or_else(|| {
            std::env::var("SHARDC_CARGO_SHIM")
                .ok()
                .and_then(|v| {
                    let t = v.trim();
                    if t.is_empty() {
                        None
                    } else {
                        crate::config::parse_env_bool("SHARDC_CARGO_SHIM", t).ok()
                    }
                })
                == Some(false)
        });

    let mut raw_rustc_wrapper_vars = Vec::new();
    let mut third_party_wrapper_vars = Vec::new();
    for key in WRAPPER_ENV_VARS {
        if let Ok(raw) = std::env::var(key) {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let p = Path::new(trimmed);
            let name_matches = p
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| {
                    crate::platform::strip_exe_suffix(n).eq_ignore_ascii_case("shardc")
                });
            let canon_matches = current_exe_canon.as_deref().is_some_and(|exe| {
                let resolved = if p.is_relative() {
                    cwd.join(p)
                } else {
                    p.to_path_buf()
                };
                crate::platform::canonicalize_clean(&resolved).ok().as_deref() == Some(exe)
                    || (cfg!(not(unix))
                        && crate::platform::files_match_by_identity_or_hash(&resolved, exe))
            });
            if name_matches || canon_matches {
                raw_rustc_wrapper_vars.push((key.to_string(), trimmed.to_string()));
            } else {
                third_party_wrapper_vars.push((key.to_string(), trimmed.to_string()));
            }
        }
    }

    let mut competing_runners: Vec<(String, String)> = std::env::vars()
        .filter(|(k, v)| {
            k.starts_with("CARGO_TARGET_")
                && k.ends_with("_RUNNER")
                && value_mentions_competing_wrapper(v.trim())
        })
        .map(|(k, v)| (k, v.trim().to_string()))
        .collect();
    competing_runners.sort_by(|a, b| a.0.cmp(&b.0));
    third_party_wrapper_vars.extend(competing_runners);

    evaluate_agent_env(&AgentEnvFacts {
        config_present,
        client_disabled,
        cargo_shim_disabled_in_config,
        shim_entry_kind,
        shim_dir_on_path,
        first_cargo_matches_self,
        first_cargo_path,
        shim_dir_path,
        raw_rustc_wrapper_vars,
        third_party_wrapper_vars,
    })
}

pub(crate) fn inspect_global_cargo_config_with_env(
    env: &dyn Fn(&str) -> Option<String>,
) -> (DoctorCheckV2, Option<PathBuf>) {
    let cargo_home = env("CARGO_HOME")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            env("HOME")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    env("USERPROFILE")
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                })
                .map(|h| PathBuf::from(h).join(".cargo"))
        });

    let cfg_path = cargo_home.and_then(|home| {
        let config_toml = home.join("config.toml");
        if config_toml.exists() {
            Some(config_toml)
        } else {
            let legacy = home.join("config");
            if legacy.exists() { Some(legacy) } else { None }
        }
    });

    let Some(cfg_path) = cfg_path else {
        return (
            DoctorCheckV2 {
                id: "setup.global_cargo_config".to_string(),
                label: "Global cargo".to_string(),
                status: CheckStatus::Pass,
                primary: "clean".to_string(),
                meta: Some("no global Cargo config".to_string()),
                detail: None,
                fix_id: None,
            },
            None,
        );
    };

    let raw = match std::fs::read_to_string(&cfg_path) {
        Ok(s) => s,
        Err(e) => {
            return (
                DoctorCheckV2 {
                    id: "setup.global_cargo_config".to_string(),
                    label: "Global cargo".to_string(),
                    status: CheckStatus::Warn,
                    primary: "invalid global Cargo config".to_string(),
                    meta: Some(cfg_path.display().to_string()),
                    detail: Some(format!("failed to read {}: {e}", cfg_path.display())),
                    fix_id: Some(FIX_GLOBAL_CARGO_CONFIG.to_string()),
                },
                Some(cfg_path),
            );
        }
    };

    let val: toml::Value = match toml::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            return (
                DoctorCheckV2 {
                    id: "setup.global_cargo_config".to_string(),
                    label: "Global cargo".to_string(),
                    status: CheckStatus::Warn,
                    primary: "invalid global Cargo config".to_string(),
                    meta: Some(cfg_path.display().to_string()),
                    detail: Some(format!("failed to parse {}: {e}", cfg_path.display())),
                    fix_id: Some(FIX_GLOBAL_CARGO_CONFIG.to_string()),
                },
                Some(cfg_path),
            );
        }
    };

    let mut matched_keys: Vec<String> = Vec::new();
    let mut matched_details: Vec<String> = Vec::new();

    if let Some(build) = val.get("build").and_then(|v| v.as_table()) {
        for key in ["rustc-wrapper", "rustc-workspace-wrapper"] {
            if let Some(v) = build
                .get(key)
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                && !is_shardc_wrapper_value(v)
            {
                matched_keys.push(format!("build.{key}"));
                matched_details.push(format!("build.{key}={v}"));
            }
        }
        if let Some(v) = build
            .get("rustdoc")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && value_mentions_competing_wrapper(v)
        {
            matched_keys.push("build.rustdoc".to_string());
            matched_details.push(format!("build.rustdoc={v}"));
        }
    }

    if let Some(env_tbl) = val.get("env").and_then(|v| v.as_table()) {
        for key in ["HOST_CC", "HOST_CXX", "CC_KNOWN_WRAPPER_CUSTOM"] {
            if let Some(entry) = env_tbl.get(key)
                && let Some(s) = entry
                    .as_str()
                    .or_else(|| entry.as_table().and_then(|t| t.get("value")).and_then(|v| v.as_str()))
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                && value_mentions_competing_wrapper(s)
            {
                matched_keys.push(format!("env.{key}"));
                matched_details.push(format!("env.{key}={s}"));
            }
        }
    }

    if !matched_keys.is_empty() {
        let display_path = cfg_path.display().to_string();
        return (
            DoctorCheckV2 {
                id: "setup.global_cargo_config".to_string(),
                label: "Global cargo".to_string(),
                status: CheckStatus::Warn,
                primary: format!("competing wrapper in {display_path}"),
                meta: Some(matched_keys.join(", ")),
                detail: Some(format!(
                    "{display_path} sets competing wrapper key(s): {}",
                    matched_details.join(", ")
                )),
                fix_id: Some(FIX_GLOBAL_CARGO_CONFIG.to_string()),
            },
            Some(cfg_path),
        );
    }

    (
        DoctorCheckV2 {
            id: "setup.global_cargo_config".to_string(),
            label: "Global cargo".to_string(),
            status: CheckStatus::Pass,
            primary: "clean".to_string(),
            meta: Some("no competing global wrappers".to_string()),
            detail: None,
            fix_id: None,
        },
        None,
    )
}

fn first_executable_on_path(
    cwd: &Path,
    path_env: Option<&std::ffi::OsStr>,
    bin_name: &str,
) -> Option<PathBuf> {
    let pv = path_env.filter(|s| !s.is_empty())?;
    let file_name = if crate::platform::strip_exe_suffix(bin_name).len() == bin_name.len() {
        crate::platform::exe_name(bin_name)
    } else {
        bin_name.to_string()
    };
    for dir in std::env::split_paths(pv) {
        let base = if dir.as_os_str().is_empty() {
            cwd.to_path_buf()
        } else if dir.is_relative() {
            cwd.join(&dir)
        } else {
            dir
        };
        let cand = crate::client::classify::lexical_normalize(&base.join(&file_name));
        if is_executable_file(&cand) {
            return Some(cand);
        }
    }
    None
}

fn parse_macos_sdk_major(version: &str) -> Option<u32> {
    let trimmed = version.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut parts = trimmed.split('.');
    let major = parts.next()?;
    if major.is_empty() || !major.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if parts.any(|seg| seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit())) {
        return None;
    }
    major.parse::<u32>().ok()
}

fn tc_matches_darwin(tc: &ToolchainInfo, local_commit_hash: Option<&str>) -> bool {
    tc.target_triples
        .iter()
        .any(|t| t == "aarch64-apple-darwin")
        && local_commit_hash
            .filter(|h| !h.is_empty() && *h != "unknown")
            .is_none_or(|h| tc.commit_hash == h)
}

/// Evaluates local macOS SDK path and version outputs for `shardc doctor`.
pub fn evaluate_macos_sdk_status(
    sdk_path_result: Result<String, String>,
    sdk_version_result: Result<String, String>,
) -> DoctorCheckV2 {
    let sdk_path = match sdk_path_result {
        Err(err) => {
            return DoctorCheckV2 {
                id: "setup.macos_sdk".to_string(),
                label: "macOS SDK".to_string(),
                status: CheckStatus::Fail,
                primary: "missing macOS SDK".to_string(),
                meta: Some("run xcode-select --install".to_string()),
                detail: Some(format!(
                    "failed to locate macOS SDK: {err} (install Xcode Command Line Tools via `xcode-select --install`)"
                )),
                fix_id: None,
            };
        }
        Ok(path) => {
            let trimmed = path.trim().to_string();
            if trimmed.is_empty() {
                return DoctorCheckV2 {
                    id: "setup.macos_sdk".to_string(),
                    label: "macOS SDK".to_string(),
                    status: CheckStatus::Fail,
                    primary: "empty macOS SDK path".to_string(),
                    meta: Some("run xcode-select --install".to_string()),
                    detail: Some(
                        "xcrun returned empty macOS SDK path (install Xcode Command Line Tools via `xcode-select --install`)"
                            .to_string(),
                    ),
                    fix_id: None,
                };
            }
            trimmed
        }
    };

    match sdk_version_result {
        Err(err) => DoctorCheckV2 {
            id: "setup.macos_sdk".to_string(),
            label: "macOS SDK".to_string(),
            status: CheckStatus::Warn,
            primary: sdk_path.clone(),
            meta: Some("version lookup failed (unable to verify macOS 13+ floor)".to_string()),
            detail: Some(format!(
                "macOS SDK at {sdk_path}, but failed to query version (unable to verify macOS 13+ SDK floor): {err}"
            )),
            fix_id: None,
        },
        Ok(ver) => {
            let ver = ver.trim();
            match parse_macos_sdk_major(ver) {
                None => DoctorCheckV2 {
                    id: "setup.macos_sdk".to_string(),
                    label: "macOS SDK".to_string(),
                    status: CheckStatus::Warn,
                    primary: format!("macOS SDK {ver:?}"),
                    meta: Some("unparseable version (unable to verify macOS 13+ floor)".to_string()),
                    detail: Some(format!(
                        "macOS SDK at {sdk_path}, but version {ver:?} is unparseable (unable to verify macOS 13+ SDK floor)"
                    )),
                    fix_id: None,
                },
                Some(major) if major < 13 => DoctorCheckV2 {
                    id: "setup.macos_sdk".to_string(),
                    label: "macOS SDK".to_string(),
                    status: CheckStatus::Warn,
                    primary: format!("macOS SDK {ver}"),
                    meta: Some("below recommended macOS 13+ SDK floor".to_string()),
                    detail: Some(format!(
                        "macOS SDK {ver} at {sdk_path} is below the recommended macOS 13+ SDK floor"
                    )),
                    fix_id: None,
                },
                Some(_) => DoctorCheckV2 {
                    id: "setup.macos_sdk".to_string(),
                    label: "macOS SDK".to_string(),
                    status: CheckStatus::Pass,
                    primary: format!("macOS SDK {ver}"),
                    meta: Some(sdk_path),
                    detail: None,
                    fix_id: None,
                },
            }
        }
    }
}

/// Evaluates local macOS Xcode/CLT tool availability (`tapi`, `codesign`, `clang`) for `shardc doctor`.
pub fn evaluate_macos_tools_status(
    tapi_ok: bool,
    codesign_ok: bool,
    clang_path: Option<&str>,
) -> DoctorCheckV2 {
    let clang_trimmed = clang_path.map(str::trim).filter(|p| !p.is_empty());
    if tapi_ok
        && codesign_ok
        && let Some(clang) = clang_trimmed
    {
        return DoctorCheckV2 {
            id: "setup.macos_tools".to_string(),
            label: "macOS tools".to_string(),
            status: CheckStatus::Pass,
            primary: "tapi, codesign, clang".to_string(),
            meta: Some(clang.to_string()),
            detail: None,
            fix_id: None,
        };
    }

    let mut missing = Vec::new();
    if !tapi_ok {
        missing.push("tapi");
    }
    if !codesign_ok {
        missing.push("codesign");
    }
    if clang_trimmed.is_none() {
        missing.push("clang");
    }
    let joined = missing.join(", ");
    DoctorCheckV2 {
        id: "setup.macos_tools".to_string(),
        label: "macOS tools".to_string(),
        status: CheckStatus::Warn,
        primary: format!("missing {joined}"),
        meta: Some("run xcode-select --install".to_string()),
        detail: Some(format!(
            "missing macOS tools: {joined} (install Xcode Command Line Tools via `xcode-select --install`)"
        )),
        fix_id: None,
    }
}

/// Evaluates online worker readiness for remote `clippy-driver` (and `rustdoc --test`)
/// matching `local_target` and `local_commit_hash` (when known).
pub fn evaluate_cluster_clippy_readiness(
    status: &ClusterStatus,
    local_target: Option<&str>,
    local_commit_hash: Option<&str>,
) -> DoctorCheckV2 {
    let target_filter = local_target.filter(|t| !t.is_empty());
    let commit_filter = local_commit_hash.filter(|h| !h.is_empty() && *h != "unknown");
    let matches = |wt: &ToolchainInfo| {
        target_filter.is_none_or(|t| wt.target_triples.iter().any(|x| x == t))
            && commit_filter.is_none_or(|c| wt.commit_hash == c)
    };

    let mut clippy_workers = 0usize;
    let mut rustdoc_workers = 0usize;
    let mut auto_install_workers = 0usize;

    for w in &status.workers {
        if w.toolchains.iter().any(|wt| matches(wt) && wt.clippy_supported) {
            clippy_workers += 1;
        }
        if w.toolchains.iter().any(|wt| matches(wt) && wt.rustdoc_supported) {
            rustdoc_workers += 1;
        }
        if w.auto_install_toolchains {
            auto_install_workers += 1;
        }
    }

    let auto_install_available = status.supports_auto_install || auto_install_workers > 0;
    let breakdown = format!(
        "clippy={clippy_workers}, rustdoc={rustdoc_workers}, auto_install={auto_install_available}"
    );
    if clippy_workers > 0 {
        DoctorCheckV2 {
            id: "cluster.clippy".to_string(),
            label: "Clippy".to_string(),
            status: CheckStatus::Pass,
            primary: "clippy ready".to_string(),
            meta: Some(breakdown),
            detail: None,
            fix_id: None,
        }
    } else if auto_install_available {
        DoctorCheckV2 {
            id: "cluster.clippy".to_string(),
            label: "Clippy".to_string(),
            status: CheckStatus::Pass,
            primary: "clippy via auto-install".to_string(),
            meta: Some(breakdown),
            detail: Some(
                "0 pre-installed clippy workers, but bounded auto-install is available".to_string(),
            ),
            fix_id: None,
        }
    } else {
        DoctorCheckV2 {
            id: "cluster.clippy".to_string(),
            label: "Clippy".to_string(),
            status: CheckStatus::Warn,
            primary: "clippy unavailable".to_string(),
            meta: Some(breakdown),
            detail: Some(
                "no online workers advertise clippy for local toolchain; cargo clippy will fall back locally"
                    .to_string(),
            ),
            fix_id: None,
        }
    }
}

/// Evaluates online worker readiness for `aarch64-apple-darwin` remote builds, linking, `.dSYM`, and C/C++ compiles.
pub fn evaluate_macos_cluster_readiness(
    status: &ClusterStatus,
    local_commit_hash: Option<&str>,
) -> DoctorCheckV2 {
    let mut darwin_stdlib = 0usize;
    let mut darwin_lld = 0usize;
    let mut darwin_dsymutil = 0usize;
    let mut darwin_clang = 0usize;

    for w in &status.workers {
        if w.toolchains
            .iter()
            .any(|tc| tc_matches_darwin(tc, local_commit_hash))
        {
            darwin_stdlib += 1;
        }
        if w.supports_tree_bundles
            && w.toolchains
                .iter()
                .any(|tc| tc_matches_darwin(tc, local_commit_hash) && tc.supports_darwin_lld_linking)
        {
            darwin_lld += 1;
        }
        if w.supports_tree_bundles
            && w.supports_darwin_dsymutil
            && w.toolchains
                .iter()
                .any(|tc| tc_matches_darwin(tc, local_commit_hash) && tc.supports_darwin_lld_linking)
        {
            darwin_dsymutil += 1;
        }
        if w.clang
            .as_ref()
            .is_some_and(|c| c.supported_targets.iter().any(|t| t == "aarch64-apple-darwin"))
        {
            darwin_clang += 1;
        }
    }

    let breakdown = format!(
        "stdlib={darwin_stdlib}, lld={darwin_lld}, dsymutil={darwin_dsymutil}, clang={darwin_clang}"
    );
    if darwin_stdlib > 0 && darwin_lld > 0 && darwin_dsymutil > 0 && darwin_clang > 0 {
        DoctorCheckV2 {
            id: "cluster.macos_readiness".to_string(),
            label: "macOS cluster".to_string(),
            status: CheckStatus::Pass,
            primary: "macOS cross-compile ready".to_string(),
            meta: Some(breakdown),
            detail: None,
            fix_id: None,
        }
    } else {
        DoctorCheckV2 {
            id: "cluster.macos_readiness".to_string(),
            label: "macOS cluster".to_string(),
            status: CheckStatus::Warn,
            primary: "macOS cross-compile incomplete".to_string(),
            meta: Some(breakdown),
            detail: Some(
                "one or more Darwin cross-compilation capabilities missing across online workers"
                    .to_string(),
            ),
            fix_id: None,
        }
    }
}

async fn run_cmd_stdout_with_timeout(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<String, String> {
    let mut cmd = tokio::process::Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn `{program}`: {e}"))?;
    match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Err(_) => Err(format!("`{program}` timed out after {}s", timeout.as_secs())),
        Ok(Err(e)) => Err(format!("`{program}` failed: {e}")),
        Ok(Ok(out)) => {
            if out.status.success() {
                Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
            } else {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                if stderr.is_empty() {
                    Err(format!("`{program}` exited with {}", out.status))
                } else {
                    Err(format!("`{program}` exited with {}: {stderr}", out.status))
                }
            }
        }
    }
}

async fn probe_macos_sdk_check() -> DoctorCheckV2 {
    let timeout = Duration::from_secs(5);
    let sdk_path_result = match run_cmd_stdout_with_timeout(
        "xcrun",
        &["--sdk", "macosx", "--show-sdk-path"],
        timeout,
    )
    .await
    {
        Ok(path) if path.trim().is_empty() => {
            Err("xcrun --sdk macosx --show-sdk-path returned empty path".to_string())
        }
        Ok(path) if !Path::new(path.trim()).is_dir() => Err(format!(
            "macOS SDK path {} does not exist or is not a directory",
            path.trim()
        )),
        Ok(path) => Ok(path),
        Err(e) => Err(e),
    };

    let sdk_version_result = if sdk_path_result.is_ok() {
        run_cmd_stdout_with_timeout("xcrun", &["--sdk", "macosx", "--show-sdk-version"], timeout)
            .await
    } else {
        Err("skipped because SDK path lookup failed".to_string())
    };

    evaluate_macos_sdk_status(sdk_path_result, sdk_version_result)
}

async fn probe_macos_tools_check() -> DoctorCheckV2 {
    let timeout = Duration::from_secs(5);
    let tapi_ok = run_cmd_stdout_with_timeout("xcrun", &["tapi", "--version"], timeout)
        .await
        .is_ok()
        || run_cmd_stdout_with_timeout("tapi", &["--version"], timeout)
            .await
            .is_ok();
    let codesign_ok = Path::new("/usr/bin/codesign").is_file()
        || std::env::var_os("PATH").is_some_and(|p| {
            std::env::split_paths(&p).any(|dir| dir.join("codesign").is_file())
        });
    let clang_path = run_cmd_stdout_with_timeout("xcrun", &["--find", "clang"], timeout)
        .await
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|p| !p.is_empty() && Path::new(p).is_file());
    evaluate_macos_tools_status(tapi_ok, codesign_ok, clang_path.as_deref())
}

fn default_daemon_runtime_dir() -> PathBuf {
    #[cfg(unix)]
    let uid = unsafe { libc::geteuid() };
    #[cfg(not(unix))]
    let uid = 0u32;

    if let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from)
        && !dir.as_os_str().is_empty()
        && dir.is_dir()
    {
        dir.join("shardc")
    } else {
        PathBuf::from("/tmp").join(format!("shardc-{uid}"))
    }
}

fn list_other_daemon_sockets(runtime_dir: &Path, active_sock: &Path) -> Vec<String> {
    let active_name = active_sock.file_name();
    let Ok(entries) = std::fs::read_dir(runtime_dir) else {
        return Vec::new();
    };
    let mut others = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        if Some(name.as_os_str()) == active_name {
            continue;
        }
        let s = name.to_string_lossy();
        if s.starts_with("daemon") && s.ends_with(".sock") {
            others.push(entry.path().display().to_string());
        }
    }
    others.sort();
    others
}

fn format_daemon_socket_detail(
    channels: &[DaemonCoordinatorChannelInfo],
    other_socks: &[String],
) -> Option<String> {
    let mut parts = Vec::new();
    if !channels.is_empty() {
        let ch_list: Vec<String> = channels
            .iter()
            .map(|c| match c.last_rtt_ms {
                Some(rtt) => format!("{} ({rtt:.1}ms)", c.coordinator_url),
                None => c.coordinator_url.clone(),
            })
            .collect();
        parts.push(format!("warm channels: {}", ch_list.join(", ")));
    }
    if !other_socks.is_empty() {
        parts.push(format!("other daemon sockets: {}", other_socks.join(", ")));
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("\n"))
    }
}

fn format_bytes_compact(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.1} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn concise_error_message(err: &anyhow::Error) -> String {
    let root = err.root_cause().to_string();
    let first_line = root.lines().next().unwrap_or(&root).trim();
    if first_line.chars().count() > 120 {
        format!("{}...", first_line.chars().take(117).collect::<String>())
    } else {
        first_line.to_string()
    }
}

fn skip_check(id: &str, label: &str, reason: &str) -> DoctorCheckV2 {
    DoctorCheckV2 {
        id: id.to_string(),
        label: label.to_string(),
        status: CheckStatus::Skip,
        primary: "skipped".to_string(),
        meta: Some(reason.to_string()),
        detail: None,
        fix_id: None,
    }
}

fn push_remaining_cluster_skips(
    checks: &mut Vec<DoctorCheckV2>,
    include_account: bool,
    include_macos_cluster: bool,
    reason: &str,
) -> CollapsedSkips {
    let mut skipped_labels = Vec::new();
    if include_account {
        checks.push(skip_check("cluster.account", "Account", reason));
        skipped_labels.push("Account".to_string());
    }
    let rest = [
        ("cluster.fleet", "Fleet"),
        ("cluster.cache", "Remote CAS"),
        ("cluster.capabilities", "Capabilities"),
        ("cluster.clippy", "Clippy"),
    ];
    for (id, label) in rest {
        checks.push(skip_check(id, label, reason));
        skipped_labels.push(label.to_string());
    }
    if include_macos_cluster {
        checks.push(skip_check("cluster.macos_readiness", "macOS cluster", reason));
        skipped_labels.push("macOS cluster".to_string());
    }
    CollapsedSkips {
        count: skipped_labels.len(),
        labels: skipped_labels,
        reason: reason.to_string(),
    }
}

struct SetupConfigEval {
    check: DoctorCheckV2,
    loaded_cfg: Option<Config>,
    config_present: bool,
    extra_fix_ids: Vec<&'static str>,
}

fn evaluate_setup_config(
    cli_config_path: Option<&Path>,
    opts: &DoctorOptions,
    env: &dyn Fn(&str) -> Option<String>,
) -> SetupConfigEval {
    let env_config_path = env("SHARDC_CONFIG")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let default_config_path =
        Config::resolved_config_dir_with_env(env).map(|d| d.join("config.toml"));
    let explicit_config = cli_config_path.is_some() || env_config_path.is_some();
    let default_exists = default_config_path.as_ref().is_some_and(|p| p.exists());
    let has_coordinator_env = env("SHARDC_COORDINATOR").is_some_and(|v| !v.is_empty());
    let has_coordinator_override = opts.coordinator_override.is_some() || has_coordinator_env;
    let display_config_path = cli_config_path
        .map(PathBuf::from)
        .or(env_config_path)
        .or(default_config_path);
    let shardc_disable_env = env("SHARDC_DISABLE")
        .and_then(|v| crate::config::parse_env_bool("SHARDC_DISABLE", v.trim()).ok())
        .unwrap_or(false);

    match Config::load_with_env(cli_config_path, env) {
        Err(e) => SetupConfigEval {
            check: DoctorCheckV2 {
                id: "setup.config".to_string(),
                label: "Config".to_string(),
                status: CheckStatus::Fail,
                primary: "failed to load config.toml".to_string(),
                meta: display_config_path.map(|p| p.display().to_string()),
                detail: Some(format!("{e:#}")),
                fix_id: Some(FIX_CONFIG.to_string()),
            },
            loaded_cfg: None,
            config_present: false,
            extra_fix_ids: Vec::new(),
        },
        Ok(mut cfg) => {
            if let Some(ref url) = opts.coordinator_override {
                cfg.client.coordinator_url = url.clone();
            }
            if let Some(ref ca) = opts.tls_ca_cert_override {
                cfg.client.tls_ca_cert = Some(ca.clone());
            }
            if let Some(ref tf) = opts.auth_token_file_override {
                cfg.client.auth_token_file = Some(tf.clone());
                cfg.client.auth_token_env = None;
            }

            let config_present = explicit_config || default_exists || has_coordinator_override;
            if explicit_config || default_exists {
                let path_str = display_config_path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "(unknown)".to_string());
                let check = if cfg.client.disable && !shardc_disable_env {
                    DoctorCheckV2 {
                        id: "setup.config".to_string(),
                        label: "Config".to_string(),
                        status: CheckStatus::Warn,
                        primary: "remote builds disabled in config.toml".to_string(),
                        meta: Some(path_str),
                        detail: Some(format!("coordinator={}", cfg.client.coordinator_url)),
                        fix_id: Some(FIX_CONFIG.to_string()),
                    }
                } else {
                    DoctorCheckV2 {
                        id: "setup.config".to_string(),
                        label: "Config".to_string(),
                        status: CheckStatus::Pass,
                        primary: path_str,
                        meta: Some(format!("coordinator={}", cfg.client.coordinator_url)),
                        detail: None,
                        fix_id: None,
                    }
                };
                SetupConfigEval {
                    check,
                    loaded_cfg: Some(cfg),
                    config_present,
                    extra_fix_ids: Vec::new(),
                }
            } else if has_coordinator_override {
                SetupConfigEval {
                    check: DoctorCheckV2 {
                        id: "setup.config".to_string(),
                        label: "Config".to_string(),
                        status: CheckStatus::Pass,
                        primary: "configured via environment".to_string(),
                        meta: Some(format!("coordinator={}", cfg.client.coordinator_url)),
                        detail: None,
                        fix_id: None,
                    },
                    loaded_cfg: Some(cfg),
                    config_present,
                    extra_fix_ids: Vec::new(),
                }
            } else {
                SetupConfigEval {
                    check: DoctorCheckV2 {
                        id: "setup.config".to_string(),
                        label: "Config".to_string(),
                        status: CheckStatus::Warn,
                        primary: "no config.toml found".to_string(),
                        meta: Some("using defaults".to_string()),
                        detail: Some(
                            "no config.toml found (using defaults; run `shardc login` or set SHARDC_COORDINATOR)"
                                .to_string(),
                        ),
                        fix_id: Some(FIX_LOGIN_OR_CONFIGURE.to_string()),
                    },
                    loaded_cfg: Some(cfg),
                    config_present,
                    extra_fix_ids: vec![FIX_SELF_HOST_COORDINATOR],
                }
            }
        }
    }
}

async fn inspect_daemon_section(loaded_cfg: Option<&Config>) -> (DoctorSection, Option<PathBuf>) {
    let mut checks = Vec::with_capacity(3);
    let mut socket_dir_for_rem: Option<PathBuf> = None;

    let sock_info = loaded_cfg.map(|c| c.daemon_socket_path_readonly());
    match sock_info {
        None => {
            let runtime_dir = default_daemon_runtime_dir();
            let socket_check = match Config::inspect_private_dir_0700(&runtime_dir) {
                Err(e) => {
                    socket_dir_for_rem = Some(runtime_dir.clone());
                    DoctorCheckV2 {
                        id: "daemon.socket".to_string(),
                        label: "Socket".to_string(),
                        status: CheckStatus::Fail,
                        primary: "unsafe runtime directory permissions".to_string(),
                        meta: Some(runtime_dir.display().to_string()),
                        detail: Some(format!("{e:#}")),
                        fix_id: Some(FIX_DAEMON_SOCKET_DIR.to_string()),
                    }
                }
                Ok(_) => skip_check("daemon.socket", "Socket", "config failed to load"),
            };
            checks.push(skip_check(
                "daemon.process",
                "Daemon process",
                "config failed to load",
            ));
            checks.push(socket_check);
        }
        Some(Err(sock_err)) => {
            let runtime_dir = default_daemon_runtime_dir();
            let reason = format!("cannot compute socket path: {sock_err:#}");
            let socket_check = match Config::inspect_private_dir_0700(&runtime_dir) {
                Err(e) => {
                    socket_dir_for_rem = Some(runtime_dir.clone());
                    DoctorCheckV2 {
                        id: "daemon.socket".to_string(),
                        label: "Socket".to_string(),
                        status: CheckStatus::Fail,
                        primary: "unsafe runtime directory permissions".to_string(),
                        meta: Some(runtime_dir.display().to_string()),
                        detail: Some(format!("{e:#}")),
                        fix_id: Some(FIX_DAEMON_SOCKET_DIR.to_string()),
                    }
                }
                Ok(_) => skip_check("daemon.socket", "Socket", &reason),
            };
            checks.push(skip_check("daemon.process", "Daemon process", &reason));
            checks.push(socket_check);
        }
        Some(Ok((sock_path, needs_private_dir_check))) => {
            let parent_dir = sock_path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(default_daemon_runtime_dir);
            let dir_check = if needs_private_dir_check {
                Config::inspect_private_dir_0700(&parent_dir)
            } else {
                Ok(parent_dir.exists())
            };

            match dir_check {
                Err(e) => {
                    // MUST NOT connect to a socket inside an unsafe runtime directory.
                    socket_dir_for_rem = Some(parent_dir.clone());
                    checks.push(skip_check(
                        "daemon.process",
                        "Daemon process",
                        "unsafe runtime directory",
                    ));
                    checks.push(DoctorCheckV2 {
                        id: "daemon.socket".to_string(),
                        label: "Socket".to_string(),
                        status: CheckStatus::Fail,
                        primary: "unsafe runtime directory permissions".to_string(),
                        meta: Some(parent_dir.display().to_string()),
                        detail: Some(format!("{e:#}")),
                        fix_id: Some(FIX_DAEMON_SOCKET_DIR.to_string()),
                    });
                }
                Ok(dir_exists) => {
                    let other_socks = if dir_exists {
                        list_other_daemon_sockets(&parent_dir, &sock_path)
                    } else {
                        Vec::new()
                    };

                    // Strictly read-only GetInfo RPC (NEVER call ping()).
                    let t0 = Instant::now();
                    let info_res = DaemonClient::for_socket(&sock_path)
                        .get_info(DAEMON_INFO_TIMEOUT)
                        .await;
                    let ipc_rtt_ms = t0.elapsed().as_secs_f64() * 1000.0;

                    match info_res {
                        Ok(info) => {
                            let (_local_exe, local_blake3) =
                                tokio::task::spawn_blocking(compute_current_exe_fingerprint)
                                    .await
                                    .unwrap_or((None, None));
                            let version_mismatch = info.version != env!("CARGO_PKG_VERSION");
                            let hash_mismatch = info.exe_blake3.is_some()
                                && local_blake3.is_some()
                                && info.exe_blake3 != local_blake3;

                            let proc_check = if version_mismatch || hash_mismatch {
                                if info.active_builds > 0 || info.active_conns > 0 {
                                    DoctorCheckV2 {
                                        id: "daemon.process".to_string(),
                                        label: "Daemon process".to_string(),
                                        status: CheckStatus::Warn,
                                        primary: format!(
                                            "running mismatched binary (pid {} · v{}, active work)",
                                            info.pid, info.version
                                        ),
                                        meta: Some(format!(
                                            "CLI is v{} · {} build(s), {} conn(s)",
                                            env!("CARGO_PKG_VERSION"),
                                            info.active_builds,
                                            info.active_conns
                                        )),
                                        detail: None,
                                        fix_id: Some(FIX_DAEMON_RESTART_FORCE.to_string()),
                                    }
                                } else {
                                    DoctorCheckV2 {
                                        id: "daemon.process".to_string(),
                                        label: "Daemon process".to_string(),
                                        status: CheckStatus::Warn,
                                        primary: format!(
                                            "running mismatched binary (pid {} · v{})",
                                            info.pid, info.version
                                        ),
                                        meta: Some(format!("CLI is v{}", env!("CARGO_PKG_VERSION"))),
                                        detail: None,
                                        fix_id: Some(FIX_DAEMON_RESTART.to_string()),
                                    }
                                }
                            } else {
                                DoctorCheckV2 {
                                    id: "daemon.process".to_string(),
                                    label: "Daemon process".to_string(),
                                    status: CheckStatus::Pass,
                                    primary: format!(
                                        "running (pid {} · v{})",
                                        info.pid, info.version
                                    ),
                                    meta: Some(format!(
                                        "matches CLI · idle {}s · {} active",
                                        info.idle_secs, info.active_builds
                                    )),
                                    detail: None,
                                    fix_id: None,
                                }
                            };
                            checks.push(proc_check);
                            checks.push(DoctorCheckV2 {
                                id: "daemon.socket".to_string(),
                                label: "Socket".to_string(),
                                status: CheckStatus::Pass,
                                primary: sock_path.display().to_string(),
                                meta: Some(format!(
                                    "IPC {ipc_rtt_ms:.1}ms · {} warm channel(s)",
                                    info.connected_coordinators.len()
                                )),
                                detail: format_daemon_socket_detail(
                                    &info.connected_coordinators,
                                    &other_socks,
                                ),
                                fix_id: None,
                            });
                        }
                        Err(DaemonGetInfoError::NotRunning(_)) => {
                            let proc_check = if std::fs::symlink_metadata(&sock_path).is_ok() {
                                DoctorCheckV2 {
                                    id: "daemon.process".to_string(),
                                    label: "Daemon process".to_string(),
                                    status: CheckStatus::Warn,
                                    primary: "stale socket file".to_string(),
                                    meta: Some(
                                        "cleaned up automatically on next build".to_string(),
                                    ),
                                    detail: None,
                                    fix_id: None,
                                }
                            } else {
                                DoctorCheckV2 {
                                    id: "daemon.process".to_string(),
                                    label: "Daemon process".to_string(),
                                    status: CheckStatus::Pass,
                                    primary: "not running".to_string(),
                                    meta: Some("auto-starts on first build".to_string()),
                                    detail: None,
                                    fix_id: None,
                                }
                            };
                            checks.push(proc_check);
                            let sock_meta = if needs_private_dir_check {
                                if dir_exists {
                                    Some("runtime dir 0700 ok".to_string())
                                } else {
                                    Some("not created yet".to_string())
                                }
                            } else {
                                None
                            };
                            checks.push(DoctorCheckV2 {
                                id: "daemon.socket".to_string(),
                                label: "Socket".to_string(),
                                status: CheckStatus::Pass,
                                primary: sock_path.display().to_string(),
                                meta: sock_meta,
                                detail: format_daemon_socket_detail(&[], &other_socks),
                                fix_id: None,
                            });
                        }
                        Err(DaemonGetInfoError::ProtocolMismatch(detail)) => {
                            checks.push(DoctorCheckV2 {
                                id: "daemon.process".to_string(),
                                label: "Daemon process".to_string(),
                                status: CheckStatus::Warn,
                                primary: "running older daemon protocol".to_string(),
                                meta: Some("active builds cannot be verified".to_string()),
                                detail: Some(detail),
                                fix_id: Some(FIX_DAEMON_RESTART_FORCE.to_string()),
                            });
                            checks.push(DoctorCheckV2 {
                                id: "daemon.socket".to_string(),
                                label: "Socket".to_string(),
                                status: CheckStatus::Pass,
                                primary: sock_path.display().to_string(),
                                meta: None,
                                detail: format_daemon_socket_detail(&[], &other_socks),
                                fix_id: None,
                            });
                        }
                        Err(DaemonGetInfoError::Io(detail)) => {
                            checks.push(DoctorCheckV2 {
                                id: "daemon.process".to_string(),
                                label: "Daemon process".to_string(),
                                status: CheckStatus::Warn,
                                primary: "daemon IPC error".to_string(),
                                meta: None,
                                detail: Some(detail.clone()),
                                fix_id: None,
                            });
                            checks.push(DoctorCheckV2 {
                                id: "daemon.socket".to_string(),
                                label: "Socket".to_string(),
                                status: CheckStatus::Warn,
                                primary: sock_path.display().to_string(),
                                meta: Some("IPC error".to_string()),
                                detail: Some(detail),
                                fix_id: None,
                            });
                        }
                    }
                }
            }
        }
    }

    // daemon.cache_dir
    let cache_dir = loaded_cfg
        .map(Config::resolved_data_dir)
        .unwrap_or_else(|| Config::default().resolved_data_dir());
    let probe_path = cache_dir.clone();
    let probe = tokio::task::spawn_blocking(move || probe_dir_writable_and_free_bytes(&probe_path))
        .await
        .unwrap_or_else(|e| DirProbeResult {
            checked_path: cache_dir.clone(),
            writable: false,
            free_bytes: None,
            error: Some(format!("probe task failed: {e}")),
        });
    let cache_check = if probe.writable {
        let free_meta = probe
            .free_bytes
            .map(|b| format!("{:.1} GiB free", b as f64 / 1_073_741_824.0));
        DoctorCheckV2 {
            id: "daemon.cache_dir".to_string(),
            label: "Cache dir".to_string(),
            status: CheckStatus::Pass,
            primary: cache_dir.display().to_string(),
            meta: free_meta,
            detail: if probe.checked_path != cache_dir {
                Some(format!("checked ancestor {}", probe.checked_path.display()))
            } else {
                None
            },
            fix_id: None,
        }
    } else {
        DoctorCheckV2 {
            id: "daemon.cache_dir".to_string(),
            label: "Cache dir".to_string(),
            status: CheckStatus::Fail,
            primary: format!("unwritable: {}", cache_dir.display()),
            meta: Some(format!("checked {}", probe.checked_path.display())),
            detail: probe.error,
            fix_id: None,
        }
    };
    checks.push(cache_check);

    (
        DoctorSection::new("daemon", "Local Daemon", None, checks, None),
        socket_dir_for_rem,
    )
}

fn evaluate_cluster_endpoint_check(
    coord_url: String,
    proto_scheme: &str,
    rtt_ms: f64,
    cli_ver: &str,
    latest_client_version: Option<&str>,
    coordinator_version: Option<&str>,
) -> DoctorCheckV2 {
    fn strip_v(s: &str) -> &str {
        s.trim().trim_start_matches(['v', 'V'])
    }
    let target_ver = latest_client_version
        .map(strip_v)
        .filter(|s| !s.is_empty())
        .or_else(|| coordinator_version.map(strip_v).filter(|s| !s.is_empty()));
    let coord_tag = coordinator_version
        .map(strip_v)
        .filter(|s| !s.is_empty())
        .map(|cv| format!(" · coordinator v{cv}"))
        .unwrap_or_default();
    let cli_display = strip_v(cli_ver);
    match target_ver {
        Some(tv) if is_cli_older_than(cli_ver, tv) => DoctorCheckV2 {
            id: "cluster.endpoint".to_string(),
            label: "Endpoint".to_string(),
            status: CheckStatus::Warn,
            primary: coord_url,
            meta: Some(format!(
                "{proto_scheme} · {rtt_ms:.1}ms RTT · CLI v{cli_display} < v{tv} (run 'shardc update')"
            )),
            detail: Some(format!(
                "latest CLI v{tv} available (current v{cli_display}{coord_tag}); run 'shardc update'"
            )),
            fix_id: Some(FIX_INSTALL_OR_REINSTALL.to_string()),
        },
        _ => DoctorCheckV2 {
            id: "cluster.endpoint".to_string(),
            label: "Endpoint".to_string(),
            status: CheckStatus::Pass,
            primary: coord_url,
            meta: Some(format!("{proto_scheme} · {rtt_ms:.1}ms RTT{coord_tag}")),
            detail: None,
            fix_id: None,
        },
    }
}

fn format_fleet_primary(
    multi_tenant: bool,
    plan_cap: u32,
    advertised_burst_cores: u32,
    total_workers: usize,
    matching_cores: Option<u32>,
) -> String {
    if multi_tenant {
        let burst_cap = match (plan_cap, advertised_burst_cores) {
            (p, b) if p > 0 && b > 0 => p.min(b),
            (p, _) if p > 0 => p,
            (_, b) if b > 0 => b,
            _ => 0,
        };
        if burst_cap > 0 {
            format!("ready · autoscales up to {burst_cap} CPUs")
        } else {
            "ready".to_string()
        }
    } else if let Some(cores) = matching_cores {
        format!("{total_workers} worker(s), {cores} core(s)")
    } else {
        format!("{total_workers} worker(s) connected")
    }
}

async fn inspect_cluster_section(
    loaded_cfg: Option<&Config>,
    token_failed: bool,
    local_tc: Option<&workspace::LocalToolchainSummary>,
) -> (DoctorSection, Option<ClusterStatus>) {
    let include_macos_cluster = cfg!(target_os = "macos")
        || local_tc.is_some_and(|t| t.host_triple == "aarch64-apple-darwin");
    let mut checks = Vec::new();

    if loaded_cfg.is_none() || token_failed {
        let reason = "config or auth token check failed";
        checks.push(skip_check("cluster.endpoint", "Endpoint", reason));
        let mut collapsed = push_remaining_cluster_skips(
            &mut checks,
            true,
            include_macos_cluster,
            reason,
        );
        collapsed.count += 1;
        collapsed.labels.insert(0, "Endpoint".to_string());
        return (
            DoctorSection::new("cluster", "Cluster", None, checks, Some(collapsed)),
            None,
        );
    }

    let cfg = loaded_cfg.expect("checked Some above");
    let coord_url = cfg.client.coordinator_url.clone();
    let proto_scheme = if is_https_url(&coord_url) {
        "TLS"
    } else {
        "HTTP"
    };

    let ch = match connect_coordinator_channel(&cfg.client).await {
        Ok(ch) => ch,
        Err(e) => {
            checks.push(DoctorCheckV2 {
                id: "cluster.endpoint".to_string(),
                label: "Endpoint".to_string(),
                status: CheckStatus::Fail,
                primary: format!("unreachable at {coord_url}"),
                meta: Some(concise_error_message(&e)),
                detail: Some(format!("{e:#}")),
                fix_id: Some(FIX_CHECK_COORDINATOR.to_string()),
            });
            let collapsed = push_remaining_cluster_skips(
                &mut checks,
                true,
                include_macos_cluster,
                "coordinator unreachable",
            );
            return (
                DoctorSection::new("cluster", "Cluster", None, checks, Some(collapsed)),
                None,
            );
        }
    };

    let rpc_t0 = Instant::now();
    let whoami_res = tokio::time::timeout(
        Duration::from_secs(10),
        IdentityServiceClient::new(ch.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .who_am_i(WhoAmIRequest {}),
    )
    .await;
    let rtt_ms = rpc_t0.elapsed().as_secs_f64() * 1000.0;

    let resp = match whoami_res {
        Err(_) => {
            checks.push(DoctorCheckV2 {
                id: "cluster.endpoint".to_string(),
                label: "Endpoint".to_string(),
                status: CheckStatus::Fail,
                primary: format!("unreachable at {coord_url}"),
                meta: Some("WhoAmI timed out after 10s".to_string()),
                detail: Some("WhoAmI timed out after 10s".to_string()),
                fix_id: Some(FIX_CHECK_COORDINATOR.to_string()),
            });
            let collapsed = push_remaining_cluster_skips(
                &mut checks,
                true,
                include_macos_cluster,
                "coordinator unreachable",
            );
            return (
                DoctorSection::new("cluster", "Cluster", None, checks, Some(collapsed)),
                None,
            );
        }
        Ok(Err(status))
            if matches!(
                status.code(),
                tonic::Code::Unauthenticated | tonic::Code::PermissionDenied
            ) =>
        {
            checks.push(DoctorCheckV2 {
                id: "cluster.endpoint".to_string(),
                label: "Endpoint".to_string(),
                status: CheckStatus::Pass,
                primary: coord_url,
                meta: Some(format!("{proto_scheme} · {rtt_ms:.1}ms RTT")),
                detail: None,
                fix_id: None,
            });
            checks.push(DoctorCheckV2 {
                id: "cluster.account".to_string(),
                label: "Account".to_string(),
                status: CheckStatus::Fail,
                primary: "authentication rejected".to_string(),
                meta: Some(status.message().to_string()),
                detail: Some(format!("{status}")),
                fix_id: Some(FIX_REAUTH_LOGIN.to_string()),
            });
            let collapsed = push_remaining_cluster_skips(
                &mut checks,
                false,
                include_macos_cluster,
                "authentication failed",
            );
            return (
                DoctorSection::new("cluster", "Cluster", None, checks, Some(collapsed)),
                None,
            );
        }
        Ok(Err(status)) => {
            checks.push(DoctorCheckV2 {
                id: "cluster.endpoint".to_string(),
                label: "Endpoint".to_string(),
                status: CheckStatus::Fail,
                primary: format!("unreachable at {coord_url}"),
                meta: Some(status.message().to_string()),
                detail: Some(format!("{status}")),
                fix_id: Some(FIX_CHECK_COORDINATOR.to_string()),
            });
            let collapsed = push_remaining_cluster_skips(
                &mut checks,
                true,
                include_macos_cluster,
                "coordinator unreachable",
            );
            return (
                DoctorSection::new("cluster", "Cluster", None, checks, Some(collapsed)),
                None,
            );
        }
        Ok(Ok(r)) => r.into_inner(),
    };

    // cluster.endpoint (WhoAmI succeeded)
    let cli_ver = env!("CARGO_PKG_VERSION");
    let endpoint_check = evaluate_cluster_endpoint_check(
        coord_url,
        proto_scheme,
        rtt_ms,
        cli_ver,
        resp.latest_client_version.as_deref(),
        resp.coordinator_version.as_deref(),
    );
    checks.push(endpoint_check);

    // cluster.account
    let role_res = TokenRole::try_from(resp.role)
        .map_err(|_| anyhow::anyhow!("unknown protobuf TokenRole {}", resp.role))
        .and_then(AuthRole::from_proto);
    let role = match role_res {
        Err(e) => {
            checks.push(DoctorCheckV2 {
                id: "cluster.account".to_string(),
                label: "Account".to_string(),
                status: CheckStatus::Fail,
                primary: "coordinator returned invalid role".to_string(),
                meta: Some(format!("{e:#}")),
                detail: None,
                fix_id: None,
            });
            let collapsed = push_remaining_cluster_skips(
                &mut checks,
                false,
                include_macos_cluster,
                "invalid account role",
            );
            return (
                DoctorSection::new("cluster", "Cluster", None, checks, Some(collapsed)),
                None,
            );
        }
        Ok(r) => r,
    };

    let tenant = if resp.tenant_id.is_empty() {
        "(none)"
    } else {
        resp.tenant_id.as_str()
    };

    if resp.suspended {
        checks.push(DoctorCheckV2 {
            id: "cluster.account".to_string(),
            label: "Account".to_string(),
            status: CheckStatus::Fail,
            primary: format!("account suspended (tenant {tenant})"),
            meta: Some("check billing at https://shardc.dev/dashboard".to_string()),
            detail: None,
            fix_id: Some(FIX_UPGRADE_ACCOUNT.to_string()),
        });
        let collapsed = push_remaining_cluster_skips(
            &mut checks,
            false,
            include_macos_cluster,
            "account suspended",
        );
        return (
            DoctorSection::new("cluster", "Cluster", None, checks, Some(collapsed)),
            None,
        );
    }

    if resp.trial_limit_reached {
        checks.push(DoctorCheckV2 {
            id: "cluster.account".to_string(),
            label: "Account".to_string(),
            status: CheckStatus::Fail,
            primary: format!("free trial limit reached (tenant {tenant})"),
            meta: Some("upgrade at https://shardc.dev/dashboard".to_string()),
            detail: None,
            fix_id: Some(FIX_UPGRADE_ACCOUNT.to_string()),
        });
        let collapsed = push_remaining_cluster_skips(
            &mut checks,
            false,
            include_macos_cluster,
            "free trial limit reached",
        );
        return (
            DoctorSection::new("cluster", "Cluster", None, checks, Some(collapsed)),
            None,
        );
    }

    let now_unix_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let account_primary = if role == AuthRole::Legacy && resp.tenant_id.is_empty() {
        "unauthenticated LAN".to_string()
    } else if !resp.tenant_id.is_empty() {
        format!("{} ({})", role.as_str(), resp.tenant_id)
    } else {
        role.as_str().to_string()
    };
    let mut account_meta_parts = Vec::new();
    if let Some(ref q) = resp.quotas {
        account_meta_parts.push(format!("{} max jobs", q.max_concurrent_jobs));
        let cas_gib = q.max_private_cas_bytes as f64 / 1_073_741_824.0;
        account_meta_parts.push(format!("{cas_gib:.1} GiB CAS"));
    }
    if let Some(trial_line) = format_trial_status_line(
        resp.trial_active_compile_ms,
        resp.trial_max_active_compile_ms,
        resp.trial_expires_at_unix_secs,
        resp.trial_limit_reached,
        now_unix_secs,
    ) {
        account_meta_parts.push(format!("trial={trial_line}"));
    }
    let account_meta = if account_meta_parts.is_empty() {
        None
    } else {
        Some(account_meta_parts.join(" · "))
    };
    checks.push(DoctorCheckV2 {
        id: "cluster.account".to_string(),
        label: "Account".to_string(),
        status: CheckStatus::Pass,
        primary: account_primary,
        meta: account_meta,
        detail: Some(format!(
            "role={}, tenant_id={tenant}, multi_tenant={}",
            role.as_str(),
            resp.multi_tenant
        )),
        fix_id: None,
    });

    // Query GetUsage (Tenant only, soft 3s timeout), GetClusterStatus, and FindMissingBlobs concurrently.
    let usage_fut = async {
        if role == AuthRole::Tenant {
            tokio::time::timeout(
                Duration::from_secs(3),
                UsageServiceClient::new(ch.clone())
                    .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                    .get_usage(GetUsageRequest {
                        tenant_id: None,
                        from_unix_secs: None,
                        to_unix_secs: None,
                        limit_buckets: 0,
                    }),
            )
            .await
            .ok()
            .and_then(|r| r.ok())
            .map(|r| r.into_inner())
        } else {
            None
        }
    };

    let cluster_status_fut = async {
        if role == AuthRole::Worker {
            None
        } else {
            Some(
                tokio::time::timeout(
                    Duration::from_secs(10),
                    ExecutionServiceClient::new(ch.clone())
                        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                        .get_cluster_status(GetClusterStatusRequest {
                            host_triple: local_tc.map(|t| t.host_triple.clone()),
                        }),
                )
                .await,
            )
        }
    };

    let cas_fut = async {
        if matches!(role, AuthRole::Worker | AuthRole::Admin) {
            None
        } else {
            Some(
                tokio::time::timeout(
                    Duration::from_secs(10),
                    CasServiceClient::new(ch.clone()).find_missing_blobs(
                        FindMissingBlobsRequest {
                            digests: vec![EMPTY_BLAKE3_HEX.to_string()],
                            crates_io_hints: vec![],
                            session_id: String::new(),
                        },
                    ),
                )
                .await,
            )
        }
    };

    let (usage_opt, status_res_opt, cas_res_opt) = tokio::join!(usage_fut, cluster_status_fut, cas_fut);

    // cluster.fleet
    let mut fetched_cluster_status: Option<ClusterStatus> = None;
    match status_res_opt {
        None => {
            checks.push(skip_check(
                "cluster.fleet",
                "Fleet",
                "skipped for worker role (GetClusterStatus requires client/admin role)",
            ));
        }
        Some(Err(_)) => {
            checks.push(DoctorCheckV2 {
                id: "cluster.fleet".to_string(),
                label: "Fleet".to_string(),
                status: CheckStatus::Fail,
                primary: "GetClusterStatus timed out".to_string(),
                meta: Some("timed out after 10s".to_string()),
                detail: None,
                fix_id: None,
            });
        }
        Some(Ok(Err(e))) => {
            checks.push(DoctorCheckV2 {
                id: "cluster.fleet".to_string(),
                label: "Fleet".to_string(),
                status: CheckStatus::Fail,
                primary: "GetClusterStatus failed".to_string(),
                meta: Some(e.message().to_string()),
                detail: Some(format!("{e}")),
                fix_id: None,
            });
        }
        Some(Ok(Ok(status_resp))) => {
            let status = status_resp.into_inner();
            let total = status.workers.len();
            let active_jobs = usage_opt
                .as_ref()
                .map(|u| u.current_active_jobs)
                .unwrap_or(status.total_active_jobs);
            let plan_cap = resp
                .quotas
                .as_ref()
                .map(|q| q.max_concurrent_jobs)
                .unwrap_or(0);

            let mut meta_parts = Vec::new();
            if let Some(tc) = local_tc {
                let matching_cores = crate::client::cargo_cmd::matching_cluster_cores(
                    &status,
                    &tc.host_triple,
                );
                let exact_commit_match = status.workers.iter().any(|w| {
                    w.toolchains.iter().any(|wt| {
                        wt.commit_hash == tc.commit_hash
                            && wt
                                .target_triples
                                .iter()
                                .any(|t| t == &tc.host_triple)
                    })
                });
                let auto_install_available = status.supports_auto_install
                    || status.workers.iter().any(|w| w.auto_install_toolchains);
                meta_parts.push(tc.host_triple.clone());
                if !resp.multi_tenant && !status.isolation_mode.is_empty() {
                    meta_parts.push(format!("isolation={}", status.isolation_mode));
                }
                meta_parts.push(format!("{active_jobs} active"));

                if total == 0 || matching_cores == 0 {
                    let primary = if resp.multi_tenant {
                        "scaling from zero".to_string()
                    } else {
                        format!("0 matching workers ({total} total)")
                    };
                    checks.push(DoctorCheckV2 {
                        id: "cluster.fleet".to_string(),
                        label: "Fleet".to_string(),
                        status: CheckStatus::Warn,
                        primary,
                        meta: Some(meta_parts.join(" · ")),
                        detail: None,
                        fix_id: None,
                    });
                } else if !exact_commit_match && !auto_install_available {
                    let short_commit = tc
                        .commit_hash
                        .get(..8)
                        .unwrap_or(&tc.commit_hash);
                    meta_parts.push(format!("no exact rustc commit {short_commit}"));
                    checks.push(DoctorCheckV2 {
                        id: "cluster.fleet".to_string(),
                        label: "Fleet".to_string(),
                        status: CheckStatus::Warn,
                        primary: format_fleet_primary(
                            resp.multi_tenant,
                            plan_cap,
                            status.advertised_burst_cores,
                            total,
                            Some(matching_cores),
                        ),
                        meta: Some(meta_parts.join(" · ")),
                        detail: None,
                        fix_id: None,
                    });
                } else {
                    if exact_commit_match {
                        meta_parts.push(format!("rustc {} matched", tc.rustc_release));
                    } else {
                        meta_parts.push("auto-install available".to_string());
                    }
                    checks.push(DoctorCheckV2 {
                        id: "cluster.fleet".to_string(),
                        label: "Fleet".to_string(),
                        status: CheckStatus::Pass,
                        primary: format_fleet_primary(
                            resp.multi_tenant,
                            plan_cap,
                            status.advertised_burst_cores,
                            total,
                            Some(matching_cores),
                        ),
                        meta: Some(meta_parts.join(" · ")),
                        detail: None,
                        fix_id: None,
                    });
                }
            } else {
                if !resp.multi_tenant && !status.isolation_mode.is_empty() {
                    meta_parts.push(format!("isolation={}", status.isolation_mode));
                }
                meta_parts.push(format!("{active_jobs} active"));
                let (st, primary) = if total > 0 {
                    (
                        CheckStatus::Pass,
                        format_fleet_primary(
                            resp.multi_tenant,
                            plan_cap,
                            status.advertised_burst_cores,
                            total,
                            None,
                        ),
                    )
                } else if resp.multi_tenant {
                    (CheckStatus::Warn, "scaling from zero".to_string())
                } else {
                    (CheckStatus::Warn, "0 workers connected".to_string())
                };
                checks.push(DoctorCheckV2 {
                    id: "cluster.fleet".to_string(),
                    label: "Fleet".to_string(),
                    status: st,
                    primary,
                    meta: Some(meta_parts.join(" · ")),
                    detail: None,
                    fix_id: None,
                });
            }

            fetched_cluster_status = Some(status);
        }
    }

    // cluster.cache
    match cas_res_opt {
        None => {
            checks.push(skip_check(
                "cluster.cache",
                "Remote CAS",
                &format!(
                    "skipped for {} role (FindMissingBlobs requires tenant/prewarmer/legacy role)",
                    role.as_str()
                ),
            ));
        }
        Some(Ok(Ok(_))) => {
            let used_bytes = if role == AuthRole::Tenant {
                usage_opt
                    .as_ref()
                    .map(|u| u.current_private_cas_bytes)
                    .or_else(|| fetched_cluster_status.as_ref().map(|s| s.cas_total_bytes))
            } else {
                fetched_cluster_status.as_ref().map(|s| s.cas_total_bytes)
            };
            let limit_bytes = if role == AuthRole::Tenant {
                resp.quotas
                    .as_ref()
                    .map(|q| q.max_private_cas_bytes)
                    .filter(|&b| b > 0)
            } else {
                fetched_cluster_status.as_ref().and_then(|s| s.cas_max_bytes)
            };

            let mut meta_parts = Vec::new();
            match (used_bytes, limit_bytes) {
                (Some(used), Some(limit)) => {
                    meta_parts.push(format!(
                        "{} / {} used",
                        format_bytes_compact(used),
                        format_bytes_compact(limit)
                    ));
                }
                (Some(used), None) => {
                    meta_parts.push(format!("{} used", format_bytes_compact(used)));
                }
                _ => {}
            }
            if let Some(ref st) = fetched_cluster_status {
                let total_ac = st.action_cache_hits.saturating_add(st.action_cache_misses);
                if total_ac > 0 {
                    let rate = (st.action_cache_hits as f64 / total_ac as f64) * 100.0;
                    meta_parts.push(format!("{rate:.1}% AC hit rate"));
                }
            }
            checks.push(DoctorCheckV2 {
                id: "cluster.cache".to_string(),
                label: "Remote CAS".to_string(),
                status: CheckStatus::Pass,
                primary: "reachable".to_string(),
                meta: if meta_parts.is_empty() {
                    None
                } else {
                    Some(meta_parts.join(" · "))
                },
                detail: Some("read-only CAS probe succeeded".to_string()),
                fix_id: None,
            });
        }
        Some(Ok(Err(e))) => {
            checks.push(DoctorCheckV2 {
                id: "cluster.cache".to_string(),
                label: "Remote CAS".to_string(),
                status: CheckStatus::Fail,
                primary: "CAS probe failed".to_string(),
                meta: Some(e.message().to_string()),
                detail: Some(format!("CAS FindMissingBlobs failed: {e}")),
                fix_id: None,
            });
        }
        Some(Err(_)) => {
            checks.push(DoctorCheckV2 {
                id: "cluster.cache".to_string(),
                label: "Remote CAS".to_string(),
                status: CheckStatus::Fail,
                primary: "CAS probe timed out".to_string(),
                meta: Some("timed out after 10s".to_string()),
                detail: Some("CAS FindMissingBlobs failed: timed out after 10s".to_string()),
                fix_id: None,
            });
        }
    }

    // cluster.capabilities
    match fetched_cluster_status {
        None => {
            checks.push(skip_check(
                "cluster.capabilities",
                "Capabilities",
                "cluster status unavailable",
            ));
        }
        Some(ref status) if status.workers.is_empty() => {
            checks.push(DoctorCheckV2 {
                id: "cluster.capabilities".to_string(),
                label: "Capabilities".to_string(),
                status: CheckStatus::Warn,
                primary: "no online workers".to_string(),
                meta: None,
                detail: None,
                fix_id: None,
            });
        }
        Some(ref status) => {
            let clippy_cnt = status
                .workers
                .iter()
                .filter(|w| w.toolchains.iter().any(|t| t.clippy_supported))
                .count();
            let rustdoc_cnt = status
                .workers
                .iter()
                .filter(|w| w.toolchains.iter().any(|t| t.rustdoc_supported))
                .count();
            let clang_cnt = status.workers.iter().filter(|w| w.clang.is_some()).count();
            let link_cnt = status
                .workers
                .iter()
                .filter(|w| w.supports_native_linking)
                .count();
            let auto_install_available = status.supports_auto_install
                || status.workers.iter().any(|w| w.auto_install_toolchains);
            let mut caps = Vec::new();
            if clippy_cnt > 0 || auto_install_available {
                caps.push("clippy");
            }
            if rustdoc_cnt > 0 || auto_install_available {
                caps.push("rustdoc");
            }
            if clang_cnt > 0 {
                caps.push("C/C++");
            }
            if link_cnt > 0 {
                caps.push("remote-link");
            }
            if status.supports_crates_io_fetch {
                caps.push("crates.io-fetch");
            }
            let primary = if caps.is_empty() {
                "basic rustc".to_string()
            } else {
                caps.join(", ")
            };
            let meta = format!(
                "clippy={clippy_cnt}, rustdoc={rustdoc_cnt}, clang={clang_cnt}, link={link_cnt}, crates_io_fetch={}",
                status.supports_crates_io_fetch
            );
            checks.push(DoctorCheckV2 {
                id: "cluster.capabilities".to_string(),
                label: "Capabilities".to_string(),
                status: CheckStatus::Pass,
                primary,
                meta: Some(meta),
                detail: None,
                fix_id: None,
            });
        }
    }

    // cluster.clippy
    match fetched_cluster_status {
        Some(ref status) => {
            let local_target = local_tc.map(|t| t.host_triple.as_str());
            let local_commit = local_tc.map(|t| t.commit_hash.as_str());
            checks.push(evaluate_cluster_clippy_readiness(
                status,
                local_target,
                local_commit,
            ));
        }
        None => {
            checks.push(skip_check(
                "cluster.clippy",
                "Clippy",
                "cluster status unavailable",
            ));
        }
    }

    // cluster.macos_readiness (only on macOS or aarch64-apple-darwin host)
    if include_macos_cluster {
        match fetched_cluster_status {
            Some(ref status) => {
                let local_commit = local_tc.map(|t| t.commit_hash.as_str());
                checks.push(evaluate_macos_cluster_readiness(status, local_commit));
            }
            None => {
                checks.push(skip_check(
                    "cluster.macos_readiness",
                    "macOS cluster",
                    "cluster status unavailable",
                ));
            }
        }
    }

    (
        DoctorSection::new("cluster", "Cluster", None, checks, None),
        fetched_cluster_status,
    )
}

async fn collect_doctor_report_with_env(
    cli_config_path: Option<&Path>,
    opts: &DoctorOptions,
    env: &dyn Fn(&str) -> Option<String>,
) -> DoctorReportV2 {
    let report_t0 = Instant::now();
    let mut remediations = RemediationCollector::new();
    let mut rem_ctx = RemediationContext {
        is_fish_shell: env("SHELL")
            .as_deref()
            .is_some_and(|s| s == "fish" || s.ends_with("/fish")),
        ..RemediationContext::default()
    };

    // 1. Setup config + agent env + binary + env overrides + token
    let cfg_eval = evaluate_setup_config(cli_config_path, opts, env);
    let env_config_path = env("SHARDC_CONFIG")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    rem_ctx.config_path = cli_config_path
        .map(PathBuf::from)
        .or(env_config_path)
        .or_else(|| Config::resolved_config_dir_with_env(env).map(|d| d.join("config.toml")));

    remediations.register_check(&cfg_eval.check, &rem_ctx);
    for extra in &cfg_eval.extra_fix_ids {
        remediations.register_fix_id(extra, &rem_ctx);
    }

    let loaded_cfg = cfg_eval.loaded_cfg;
    let agent_env = inspect_agent_env(loaded_cfg.as_ref(), cfg_eval.config_present);
    rem_ctx.wrapper_env_vars = agent_env.wrapper_env_vars.clone();
    for c in &agent_env.checks {
        remediations.register_check(c, &rem_ctx);
    }
    let (global_cargo_check, global_cfg_path) = inspect_global_cargo_config_with_env(env);
    rem_ctx.global_cargo_config_path = global_cfg_path;
    remediations.register_check(&global_cargo_check, &rem_ctx);

    // setup.binary
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let path_env = std::env::var_os("PATH");
    let binary_check = match std::env::current_exe() {
        Err(e) => DoctorCheckV2 {
            id: "setup.binary".to_string(),
            label: "Binary".to_string(),
            status: CheckStatus::Warn,
            primary: "unknown executable path".to_string(),
            meta: Some(e.to_string()),
            detail: None,
            fix_id: None,
        },
        Ok(exe) => {
            let exe_canon = crate::platform::canonicalize_clean(&exe).unwrap_or(exe);
            let exe_display = exe_canon.display().to_string();
            match first_executable_on_path(&cwd, path_env.as_deref(), "shardc") {
                None => DoctorCheckV2 {
                    id: "setup.binary".to_string(),
                    label: "Binary".to_string(),
                    status: CheckStatus::Pass,
                    primary: exe_display,
                    meta: Some("not on PATH".to_string()),
                    detail: None,
                    fix_id: None,
                },
                Some(first) => {
                    let first_canon = crate::platform::canonicalize_clean(&first)
                        .unwrap_or_else(|_| first.clone());
                    let matches_self = first_canon == exe_canon
                        || (cfg!(not(unix))
                            && crate::platform::files_match_by_identity_or_hash(
                                &first, &exe_canon,
                            ));
                    if matches_self {
                        DoctorCheckV2 {
                            id: "setup.binary".to_string(),
                            label: "Binary".to_string(),
                            status: CheckStatus::Pass,
                            primary: exe_display,
                            meta: Some("first on PATH".to_string()),
                            detail: None,
                            fix_id: None,
                        }
                    } else {
                        remediations.register_fix_id(FIX_INSTALL_OR_REINSTALL, &rem_ctx);
                        DoctorCheckV2 {
                            id: "setup.binary".to_string(),
                            label: "Binary".to_string(),
                            status: CheckStatus::Warn,
                            primary: exe_display,
                            meta: Some(format!("shadowed by {} on PATH", first.display())),
                            detail: None,
                            fix_id: Some(FIX_INSTALL_OR_REINSTALL.to_string()),
                        }
                    }
                }
            }
        }
    };

    // setup.env
    let overrides = collect_redacted_shardc_env_overrides();
    let env_detail = if overrides.is_empty() {
        None
    } else {
        Some(
            overrides
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("\n"),
        )
    };
    let disable_env_active = env("SHARDC_DISABLE")
        .and_then(|v| crate::config::parse_env_bool("SHARDC_DISABLE", v.trim()).ok())
        .unwrap_or(false);
    let env_check = if disable_env_active {
        remediations.register_fix_id(FIX_UNSET_DISABLE, &rem_ctx);
        DoctorCheckV2 {
            id: "setup.env".to_string(),
            label: "Env overrides".to_string(),
            status: CheckStatus::Warn,
            primary: "SHARDC_DISABLE is set (remote builds bypassed)".to_string(),
            meta: Some(format!("{} override(s)", overrides.len())),
            detail: env_detail,
            fix_id: Some(FIX_UNSET_DISABLE.to_string()),
        }
    } else {
        DoctorCheckV2 {
            id: "setup.env".to_string(),
            label: "Env overrides".to_string(),
            status: CheckStatus::Pass,
            primary: if overrides.is_empty() {
                "none".to_string()
            } else {
                format!("{} override(s)", overrides.len())
            },
            meta: None,
            detail: env_detail,
            fix_id: None,
        }
    };

    // setup.token
    let mut token_failed = false;
    let token_check = if let Some(ref cfg) = loaded_cfg {
        if cfg.client.auth_token_env.is_some() {
            DoctorCheckV2 {
                id: "setup.token".to_string(),
                label: "Auth token".to_string(),
                status: CheckStatus::Pass,
                primary: "SHARDC_AUTH_TOKEN env (redacted)".to_string(),
                meta: None,
                detail: None,
                fix_id: None,
            }
        } else if let Some(ref path) = cfg.client.auth_token_file {
            rem_ctx.token_path = Some(path.clone());
            match (std::fs::metadata(path), load_auth_token_file(path)) {
                (Ok(meta), Ok(_)) => {
                    #[cfg(unix)]
                    {
                        let perm = meta.permissions().mode() & 0o7777;
                        if perm & 0o077 != 0 {
                            remediations.register_fix_id(FIX_TOKEN_PERMISSIONS, &rem_ctx);
                            DoctorCheckV2 {
                                id: "setup.token".to_string(),
                                label: "Auth token".to_string(),
                                status: CheckStatus::Warn,
                                primary: format!("{} (mode {:04o})", path.display(), perm),
                                meta: Some("permissive mode; should be 0600".to_string()),
                                detail: Some(format!(
                                    "token file {} has permissive mode {:04o}; run `chmod 600 {}`",
                                    path.display(),
                                    perm,
                                    path.display()
                                )),
                                fix_id: Some(FIX_TOKEN_PERMISSIONS.to_string()),
                            }
                        } else {
                            DoctorCheckV2 {
                                id: "setup.token".to_string(),
                                label: "Auth token".to_string(),
                                status: CheckStatus::Pass,
                                primary: path.display().to_string(),
                                meta: Some(format!("mode {:04o}", perm)),
                                detail: None,
                                fix_id: None,
                            }
                        }
                    }
                    #[cfg(not(unix))]
                    {
                        let _ = meta;
                        DoctorCheckV2 {
                            id: "setup.token".to_string(),
                            label: "Auth token".to_string(),
                            status: CheckStatus::Pass,
                            primary: path.display().to_string(),
                            meta: Some("readable".to_string()),
                            detail: None,
                            fix_id: None,
                        }
                    }
                }
                (Err(e), _) => {
                    token_failed = true;
                    remediations.register_fix_id(FIX_REAUTH_LOGIN, &rem_ctx);
                    DoctorCheckV2 {
                        id: "setup.token".to_string(),
                        label: "Auth token".to_string(),
                        status: CheckStatus::Fail,
                        primary: format!("invalid/unreadable ({})", path.display()),
                        meta: Some(e.to_string()),
                        detail: Some(format!("token file {} invalid/unreadable: {e}", path.display())),
                        fix_id: Some(FIX_REAUTH_LOGIN.to_string()),
                    }
                }
                (Ok(_), Err(e)) => {
                    token_failed = true;
                    remediations.register_fix_id(FIX_REAUTH_LOGIN, &rem_ctx);
                    DoctorCheckV2 {
                        id: "setup.token".to_string(),
                        label: "Auth token".to_string(),
                        status: CheckStatus::Fail,
                        primary: format!("invalid token ({})", path.display()),
                        meta: Some(concise_error_message(&e)),
                        detail: Some(format!("token file {} invalid/unreadable: {e:#}", path.display())),
                        fix_id: Some(FIX_REAUTH_LOGIN.to_string()),
                    }
                }
            }
        } else {
            DoctorCheckV2 {
                id: "setup.token".to_string(),
                label: "Auth token".to_string(),
                status: CheckStatus::Pass,
                primary: "not configured".to_string(),
                meta: Some("unauthenticated LAN mode".to_string()),
                detail: None,
                fix_id: None,
            }
        }
    } else {
        skip_check("setup.token", "Auth token", "config failed to load")
    };

    // 2. Concurrent local toolchain, glibc, linker, and macOS probes
    let effective_probe_dir = opts.dir.as_deref().filter(|d| d.is_dir()).unwrap_or(&cwd);
    let tc_probe_fut = workspace::probe_rustc_vv_bounded(Some(effective_probe_dir));
    let glibc_fut = tokio::task::spawn_blocking(detect_glibc_version);

    let linker_fut = async {
        if cfg!(target_os = "macos") {
            run_cmd_stdout_with_timeout("xcrun", &["--find", "cc"], Duration::from_secs(2))
                .await
                .is_ok()
        } else {
            tokio::task::spawn_blocking(probe_native_linker_available)
                .await
                .unwrap_or(false)
        }
    };

    let macos_probes_fut = async {
        if cfg!(target_os = "macos") {
            let (sdk, tools) = tokio::join!(probe_macos_sdk_check(), probe_macos_tools_check());
            Some((sdk, tools))
        } else {
            None
        }
    };

    let (tc_probe, glibc_res, linker_ok, macos_checks) =
        tokio::join!(tc_probe_fut, glibc_fut, linker_fut, macos_probes_fut);

    let glibc_str_opt = if cfg!(target_os = "linux") {
        glibc_res
            .ok()
            .flatten()
            .map(|g| format!("{}.{}", g.major, g.minor))
    } else {
        None
    };

    let (local_tc, toolchain_check) = if let (
        Some(release),
        Some(commit_hash),
        Some(host_triple),
    ) = (
        tc_probe.rustc_release.clone(),
        tc_probe.commit_hash.clone(),
        tc_probe.host_triple.clone(),
    ) {
        let commit_prefix = commit_hash.get(..8).unwrap_or(&commit_hash);
        let mut meta_parts = vec![commit_prefix.to_string(), host_triple.clone()];
        if let Some(ref g) = glibc_str_opt {
            meta_parts.push(format!("glibc {g}"));
        }
        let check = DoctorCheckV2 {
            id: "setup.toolchain".to_string(),
            label: "Toolchain".to_string(),
            status: CheckStatus::Pass,
            primary: format!("rustc {release}"),
            meta: Some(meta_parts.join(" · ")),
            detail: None,
            fix_id: None,
        };
        let summary = workspace::LocalToolchainSummary {
            rustc_release: release,
            commit_hash,
            host_triple,
        };
        (Some(summary), check)
    } else if tc_probe.timed_out {
        (
            None,
            DoctorCheckV2 {
                id: "setup.toolchain".to_string(),
                label: "Toolchain".to_string(),
                status: CheckStatus::Warn,
                primary: "rustc -vV probe timed out".to_string(),
                meta: tc_probe
                    .toolchain_channel
                    .as_ref()
                    .map(|ch| format!("rust-toolchain {ch} may not be installed")),
                detail: tc_probe.error.clone(),
                fix_id: None,
            },
        )
    } else {
        (
            None,
            DoctorCheckV2 {
                id: "setup.toolchain".to_string(),
                label: "Toolchain".to_string(),
                status: CheckStatus::Fail,
                primary: "failed to probe local rustc".to_string(),
                meta: tc_probe.error.clone(),
                detail: tc_probe.error.clone(),
                fix_id: None,
            },
        )
    };

    let linker_check = if linker_ok {
        DoctorCheckV2 {
            id: "setup.linker".to_string(),
            label: "Native linker".to_string(),
            status: CheckStatus::Pass,
            primary: "cc available".to_string(),
            meta: None,
            detail: None,
            fix_id: None,
        }
    } else {
        DoctorCheckV2 {
            id: "setup.linker".to_string(),
            label: "Native linker".to_string(),
            status: CheckStatus::Warn,
            primary: "native cc linker unavailable".to_string(),
            meta: Some(if cfg!(target_os = "macos") {
                "install Xcode Command Line Tools".to_string()
            } else {
                "local linking fallback may fail".to_string()
            }),
            detail: None,
            fix_id: None,
        }
    };

    let mut setup_checks = Vec::with_capacity(11);
    setup_checks.push(binary_check);
    setup_checks.extend(agent_env.checks);
    setup_checks.push(global_cargo_check);
    setup_checks.push(cfg_eval.check);
    setup_checks.push(env_check);
    setup_checks.push(token_check);
    setup_checks.push(toolchain_check);
    setup_checks.push(linker_check);
    if let Some((sdk_check, tools_check)) = macos_checks {
        setup_checks.push(sdk_check);
        setup_checks.push(tools_check);
    }
    let setup_section = DoctorSection::new("setup", "Setup", None, setup_checks, None);

    // 3. Daemon, Cluster, and Workspace sections (concurrent)
    let ws_dir = opts.dir.clone().unwrap_or_else(|| cwd.clone());
    let ((daemon_section, daemon_socket_dir), (cluster_section, fetched_cluster_status), ws_local) =
        tokio::join!(
            inspect_daemon_section(loaded_cfg.as_ref()),
            inspect_cluster_section(loaded_cfg.as_ref(), token_failed, local_tc.as_ref()),
            workspace::collect_workspace_local_inspection(
                ws_dir,
                opts.dir_is_explicit,
                agent_env.cargo_shim_active,
                Some((effective_probe_dir, &tc_probe)),
            ),
        );

    if let Some(dir) = daemon_socket_dir {
        rem_ctx.socket_dir = Some(dir);
    }
    for check in &daemon_section.checks {
        remediations.register_check(check, &rem_ctx);
    }
    for check in &cluster_section.checks {
        remediations.register_check(check, &rem_ctx);
    }
    let workspace_section = workspace::finalize_workspace_section(
        ws_local,
        fetched_cluster_status.as_ref(),
        &mut remediations,
        &mut rem_ctx,
    );

    let host = HostInfo {
        rustc_release: local_tc.as_ref().map(|t| t.rustc_release.clone()),
        commit_hash: local_tc.as_ref().map(|t| t.commit_hash.clone()),
        host_triple: local_tc.as_ref().map(|t| t.host_triple.clone()),
        os: std::env::consts::OS.to_string(),
        glibc_version: glibc_str_opt,
    };

    let mut report = DoctorReportV2 {
        schema_version: DOCTOR_SCHEMA_VERSION,
        ok: true,
        status: DoctorOverallStatus::Ready,
        elapsed_ms: report_t0.elapsed().as_millis() as u64,
        cli_version: env!("CARGO_PKG_VERSION").to_string(),
        host,
        summary: CheckCounts::default(),
        sections: vec![
            cluster_section,
            workspace_section,
            daemon_section,
            setup_section,
        ],
        remediations: remediations.into_sorted(),
        fixes_applied: Vec::new(),
    };
    report.finalize();
    report
}

/// Collects the unified `shardc doctor` v2 diagnostic report (shared by CLI and MCP).
pub async fn collect_doctor_report(
    cli_config_path: Option<&Path>,
    opts: &DoctorOptions,
) -> DoctorReportV2 {
    collect_doctor_report_with_env(cli_config_path, opts, &|k| std::env::var(k).ok()).await
}

/// Runs diagnostic checks and returns exit code `0` (zero `Fail`) or `1` (any `Fail`).
pub async fn run_doctor(
    cli_config_path: Option<&Path>,
    opts: DoctorOptions,
) -> anyhow::Result<i32> {
    let mut report = collect_doctor_report(cli_config_path, &opts).await;

    if opts.fix && report.remediations.iter().any(|r| r.auto_fixable) {
        let env_fn = |k: &str| std::env::var(k).ok();
        let loaded_cfg = evaluate_setup_config(cli_config_path, &opts, &env_fn).loaded_cfg;
        let ctx = fix::FixContext {
            config: loaded_cfg.as_ref(),
            dedicated_config_dir: Config::resolved_config_dir_with_env(&env_fn),
            xdg_runtime_dir: std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
            shim_dir: Config::default_shim_dir(),
            self_exe: std::env::current_exe()
                .ok()
                .map(|p| crate::platform::canonicalize_clean(&p).unwrap_or(p)),
        };
        let fixes = fix::apply_safe_fixes(&report, &ctx).await;
        report = collect_doctor_report(cli_config_path, &opts).await;
        report.fixes_applied = fixes;
    }

    if opts.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        let color = render::resolve_color_enabled(opts.color);
        print!(
            "{}",
            render::render_doctor_report(
                &report,
                render::RenderOptions {
                    color,
                    verbose: opts.verbose,
                    width: 78,
                },
            )
        );
    }

    Ok(if report.ok { 0 } else { 1 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_only_ci_config_does_not_warn_or_suggest_login() {
        let tmp = tempfile::tempdir().unwrap();
        let xdg_dir = tmp.path().join("empty-xdg");
        std::fs::create_dir_all(&xdg_dir).unwrap();
        let xdg_str = xdg_dir.to_string_lossy().to_string();

        let opts = DoctorOptions {
            json: true,
            ..Default::default()
        };

        let env_ci = move |k: &str| match k {
            "XDG_CONFIG_HOME" => Some(xdg_str.clone()),
            "SHARDC_COORDINATOR" => Some("https://ci-coord.example:9443".to_string()),
            _ => None,
        };
        let eval_ci = evaluate_setup_config(None, &opts, &env_ci);
        assert_eq!(eval_ci.check.id, "setup.config");
        assert_eq!(eval_ci.check.status, CheckStatus::Pass);
        assert_eq!(eval_ci.check.primary, "configured via environment");
        assert!(
            eval_ci
                .check
                .meta
                .as_deref()
                .is_some_and(|m| m.contains("https://ci-coord.example:9443"))
        );
        assert_eq!(eval_ci.check.fix_id, None);
        assert!(eval_ci.extra_fix_ids.is_empty());
        assert!(eval_ci.config_present);

        // Contrast with unconfigured defaults (no config.toml and no SHARDC_COORDINATOR):
        let xdg_str2 = tmp.path().join("empty-xdg").to_string_lossy().to_string();
        let env_none = move |k: &str| match k {
            "XDG_CONFIG_HOME" => Some(xdg_str2.clone()),
            _ => None,
        };
        let eval_none = evaluate_setup_config(None, &opts, &env_none);
        assert_eq!(eval_none.check.status, CheckStatus::Warn);
        assert_eq!(eval_none.check.fix_id.as_deref(), Some(FIX_LOGIN_OR_CONFIGURE));
        assert_eq!(eval_none.extra_fix_ids, vec![FIX_SELF_HOST_COORDINATOR]);
    }

    #[test]
    fn evaluate_agent_env_classifies_all_five_shim_states() {
        let base = AgentEnvFacts {
            config_present: true,
            client_disabled: false,
            cargo_shim_disabled_in_config: false,
            shim_entry_kind: ShimEntryKind::HealthySymlink,
            shim_dir_on_path: true,
            first_cargo_matches_self: true,
            first_cargo_path: Some("/home/user/.shardc/shims/cargo".to_string()),
            shim_dir_path: Some("/home/user/.shardc/shims".to_string()),
            raw_rustc_wrapper_vars: Vec::new(),
            third_party_wrapper_vars: Vec::new(),
        };

        // Active healthy symlink on PATH with config -> Pass, fix_id=None
        let active = evaluate_agent_env(&base);
        assert!(active.cargo_shim_active);
        assert_eq!(active.rustc_wrapper_warning, None);
        assert_eq!(active.checks[0].id, "setup.cargo_shim");
        assert_eq!(active.checks[0].status, CheckStatus::Pass);
        assert_eq!(active.checks[0].fix_id, None);
        assert_eq!(active.checks[1].id, "setup.rustc_wrapper");
        assert_eq!(active.checks[1].status, CheckStatus::Pass);
        assert_eq!(active.checks[1].fix_id, None);

        // 1. Missing -> Warn + cargo_shim_repair
        let missing = evaluate_agent_env(&AgentEnvFacts {
            shim_entry_kind: ShimEntryKind::Missing,
            first_cargo_matches_self: false,
            first_cargo_path: Some("/usr/bin/cargo".to_string()),
            ..base.clone()
        });
        assert!(!missing.cargo_shim_active);
        assert_eq!(missing.checks[0].status, CheckStatus::Warn);
        assert_eq!(missing.checks[0].primary, "not installed");
        assert_eq!(missing.checks[0].fix_id.as_deref(), Some(FIX_CARGO_SHIM_REPAIR));

        // 2. BrokenSymlink -> Warn + cargo_shim_repair
        let broken = evaluate_agent_env(&AgentEnvFacts {
            shim_entry_kind: ShimEntryKind::BrokenSymlink,
            first_cargo_matches_self: false,
            ..base.clone()
        });
        assert!(!broken.cargo_shim_active);
        assert_eq!(broken.checks[0].status, CheckStatus::Warn);
        assert_eq!(broken.checks[0].primary, "broken symlink");
        assert_eq!(broken.checks[0].fix_id.as_deref(), Some(FIX_CARGO_SHIM_REPAIR));

        // 3. StaleSymlink -> Warn + cargo_shim_repair
        let stale = evaluate_agent_env(&AgentEnvFacts {
            shim_entry_kind: ShimEntryKind::StaleSymlink,
            first_cargo_matches_self: false,
            ..base.clone()
        });
        assert!(!stale.cargo_shim_active);
        assert_eq!(stale.checks[0].status, CheckStatus::Warn);
        assert_eq!(stale.checks[0].primary, "stale symlink");
        assert_eq!(stale.checks[0].fix_id.as_deref(), Some(FIX_CARGO_SHIM_REPAIR));

        // 4. RegularFile -> Warn + install_or_reinstall (never overwritten by --fix)
        let regular = evaluate_agent_env(&AgentEnvFacts {
            shim_entry_kind: ShimEntryKind::RegularFile,
            first_cargo_matches_self: false,
            ..base.clone()
        });
        assert!(!regular.cargo_shim_active);
        assert_eq!(regular.checks[0].status, CheckStatus::Warn);
        assert_eq!(
            regular.checks[0].fix_id.as_deref(),
            Some(FIX_INSTALL_OR_REINSTALL)
        );

        // 5a. HealthySymlink but shim_dir_on_path = false -> Warn + install_or_reinstall
        let not_on_path = evaluate_agent_env(&AgentEnvFacts {
            shim_dir_on_path: false,
            first_cargo_matches_self: false,
            ..base.clone()
        });
        assert!(!not_on_path.cargo_shim_active);
        assert_eq!(not_on_path.checks[0].status, CheckStatus::Warn);
        assert_eq!(
            not_on_path.checks[0].fix_id.as_deref(),
            Some(FIX_INSTALL_OR_REINSTALL)
        );

        // 5b. HealthySymlink on PATH, shadowed by earlier cargo -> Warn + install_or_reinstall
        let shadowed = evaluate_agent_env(&AgentEnvFacts {
            first_cargo_matches_self: false,
            first_cargo_path: Some("/usr/local/cargo/bin/cargo".to_string()),
            ..base.clone()
        });
        assert!(!shadowed.cargo_shim_active);
        assert_eq!(shadowed.checks[0].status, CheckStatus::Warn);
        assert_eq!(
            shadowed.checks[0].fix_id.as_deref(),
            Some(FIX_INSTALL_OR_REINSTALL)
        );

        // Disabled in config -> Warn + fix_id=None
        let disabled = evaluate_agent_env(&AgentEnvFacts {
            cargo_shim_disabled_in_config: true,
            ..base.clone()
        });
        assert!(!disabled.cargo_shim_active);
        assert_eq!(disabled.checks[0].status, CheckStatus::Warn);
        assert_eq!(disabled.checks[0].fix_id, None);

        // Unconfigured passthrough -> Warn + fix_id=None
        let passthrough = evaluate_agent_env(&AgentEnvFacts {
            config_present: false,
            ..base.clone()
        });
        assert!(!passthrough.cargo_shim_active);
        assert_eq!(passthrough.checks[0].status, CheckStatus::Warn);
        assert_eq!(passthrough.checks[0].fix_id, None);

        // Raw RUSTC_WRAPPER -> Warn + unset_rustc_wrapper
        let with_wrapper = evaluate_agent_env(&AgentEnvFacts {
            raw_rustc_wrapper_vars: vec![
                ("RUSTC_WRAPPER".to_string(), "shardc".to_string()),
                (
                    "CARGO_BUILD_RUSTC_WRAPPER".to_string(),
                    "/usr/local/bin/shardc".to_string(),
                ),
            ],
            ..base
        });
        assert!(with_wrapper.rustc_wrapper_warning.is_some());
        assert_eq!(with_wrapper.checks[1].status, CheckStatus::Warn);
        assert_eq!(
            with_wrapper.checks[1].fix_id.as_deref(),
            Some(FIX_UNSET_RUSTC_WRAPPER)
        );
        assert_eq!(
            with_wrapper.wrapper_env_vars,
            vec![
                "RUSTC_WRAPPER".to_string(),
                "CARGO_BUILD_RUSTC_WRAPPER".to_string()
            ]
        );
    }

    #[test]
    fn evaluate_agent_env_warns_on_third_party_rustc_wrapper_and_kache_test_runner() {
        let base = AgentEnvFacts {
            config_present: true,
            client_disabled: false,
            cargo_shim_disabled_in_config: false,
            shim_entry_kind: ShimEntryKind::HealthySymlink,
            shim_dir_on_path: true,
            first_cargo_matches_self: true,
            first_cargo_path: Some("/home/user/.shardc/shims/cargo".to_string()),
            shim_dir_path: Some("/home/user/.shardc/shims".to_string()),
            raw_rustc_wrapper_vars: Vec::new(),
            third_party_wrapper_vars: Vec::new(),
        };

        // 1. Third-party wrapper env + kache test runner only
        let third_party = evaluate_agent_env(&AgentEnvFacts {
            third_party_wrapper_vars: vec![
                ("RUSTC_WRAPPER".to_string(), "sccache".to_string()),
                (
                    "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER".to_string(),
                    "/home/user/.cargo/bin/kache test-runner".to_string(),
                ),
            ],
            ..base.clone()
        });
        assert!(third_party.rustc_wrapper_warning.is_some());
        assert_eq!(third_party.checks[1].id, "setup.rustc_wrapper");
        assert_eq!(third_party.checks[1].status, CheckStatus::Warn);
        assert_eq!(
            third_party.checks[1].primary,
            "conflicting wrapper env: RUSTC_WRAPPER, CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER"
        );
        assert_eq!(
            third_party.checks[1].meta.as_deref(),
            Some("may conflict with shardc")
        );
        assert_eq!(
            third_party.checks[1].fix_id.as_deref(),
            Some(FIX_UNSET_RUSTC_WRAPPER)
        );
        assert_eq!(
            third_party.wrapper_env_vars,
            vec![
                "RUSTC_WRAPPER".to_string(),
                "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER".to_string(),
            ]
        );

        // 2. Dual conflict (both third-party and raw shardc wrapper vars set)
        let dual = evaluate_agent_env(&AgentEnvFacts {
            third_party_wrapper_vars: vec![("RUSTC_WRAPPER".to_string(), "kache".to_string())],
            raw_rustc_wrapper_vars: vec![
                ("RUSTC_WRAPPER".to_string(), "shardc".to_string()),
                (
                    "RUSTC_WORKSPACE_WRAPPER".to_string(),
                    "/usr/local/bin/shardc".to_string(),
                ),
            ],
            ..base.clone()
        });
        assert!(dual.rustc_wrapper_warning.is_some());
        assert_eq!(dual.checks[1].status, CheckStatus::Warn);
        assert_eq!(
            dual.checks[1].primary,
            "conflicting wrapper env: RUSTC_WRAPPER, RUSTC_WORKSPACE_WRAPPER"
        );
        assert_eq!(
            dual.checks[1].meta.as_deref(),
            Some("competing third-party and manual shardc wrapper env vars set")
        );
        assert_eq!(
            dual.checks[1].fix_id.as_deref(),
            Some(FIX_UNSET_RUSTC_WRAPPER)
        );
        // Deduplicated and deterministically ordered
        assert_eq!(
            dual.wrapper_env_vars,
            vec![
                "RUSTC_WRAPPER".to_string(),
                "RUSTC_WORKSPACE_WRAPPER".to_string(),
            ]
        );

        // 3. Kache shim shadowing detection vs /home/kache/.cargo/bin/cargo non-false-positive
        let shadowed_kache = evaluate_agent_env(&AgentEnvFacts {
            first_cargo_matches_self: false,
            first_cargo_path: Some("/home/user/.local/lib/kache/shims/cargo".to_string()),
            ..base.clone()
        });
        assert_eq!(shadowed_kache.checks[0].status, CheckStatus::Warn);
        assert_eq!(
            shadowed_kache.checks[0].meta.as_deref(),
            Some("shadowed by kache shim at /home/user/.local/lib/kache/shims/cargo")
        );

        assert!(!path_is_kache_shim(Path::new("/home/kache/.cargo/bin/cargo")));
        assert!(path_is_kache_shim(Path::new(
            "/home/user/.local/lib/kache/shims/cargo"
        )));
        assert!(path_is_kache_shim(Path::new(
            "/home/user/.local/lib/kache/shims-host/cc"
        )));
        assert!(path_is_kache_shim(Path::new("/usr/lib/kache/rustc")));

        assert!(value_mentions_competing_wrapper(
            "/home/user/.cargo/bin/kache test-runner"
        ));
        assert!(value_mentions_competing_wrapper("kache test-runner"));
        assert!(value_mentions_competing_wrapper("'kache' test-runner"));
        assert!(value_mentions_competing_wrapper("sccache"));
        assert!(value_mentions_competing_wrapper(
            "/home/user/.local/lib/kache/shims/cargo"
        ));
        assert!(!value_mentions_competing_wrapper("kache-my-runner"));
        assert!(!value_mentions_competing_wrapper("qemu-aarch64"));
        assert!(!value_mentions_competing_wrapper("   "));
    }

    #[test]
    fn inspect_global_cargo_config_detects_kache_inline_tables_and_sccache() {
        let tmp = tempfile::tempdir().unwrap();
        let cargo_home = tmp.path().join("cargo_home");
        std::fs::create_dir_all(&cargo_home).unwrap();
        let ch_str = cargo_home.to_string_lossy().to_string();

        let env_with_ch = |ch: &str| {
            let owned = ch.to_string();
            move |k: &str| match k {
                "CARGO_HOME" => Some(owned.clone()),
                _ => None,
            }
        };

        // 1. No global Cargo config -> Pass, None
        let (clean_empty, path_empty) = inspect_global_cargo_config_with_env(&env_with_ch(&ch_str));
        assert_eq!(clean_empty.id, "setup.global_cargo_config");
        assert_eq!(clean_empty.status, CheckStatus::Pass);
        assert_eq!(clean_empty.primary, "clean");
        assert_eq!(
            clean_empty.meta.as_deref(),
            Some("no global Cargo config")
        );
        assert_eq!(path_empty, None);

        // 2. Legacy `config` with invalid TOML -> Warn + returns actual path
        let legacy_path = cargo_home.join("config");
        std::fs::write(&legacy_path, "[build\nbroken = true\n").unwrap();
        let (invalid_check, invalid_path) =
            inspect_global_cargo_config_with_env(&env_with_ch(&ch_str));
        assert_eq!(invalid_check.status, CheckStatus::Warn);
        assert_eq!(invalid_check.primary, "invalid global Cargo config");
        assert_eq!(
            invalid_check.fix_id.as_deref(),
            Some(FIX_GLOBAL_CARGO_CONFIG)
        );
        assert_eq!(invalid_path.as_deref(), Some(legacy_path.as_path()));

        // 3. `config.toml` takes precedence over legacy `config`, detects kache inline tables & shims
        let toml_path = cargo_home.join("config.toml");
        std::fs::write(
            &toml_path,
            r#"
[build]
rustc-wrapper = "kache"
rustdoc = "/home/user/.local/lib/kache/shims/rustdoc"

[env]
HOST_CC = "kache cc"
HOST_CXX = { value = "kache c++", force = false }
CC_KNOWN_WRAPPER_CUSTOM = "kache"
"#,
        )
        .unwrap();
        let (kache_check, kache_path) = inspect_global_cargo_config_with_env(&env_with_ch(&ch_str));
        assert_eq!(kache_check.status, CheckStatus::Warn);
        assert_eq!(
            kache_check.fix_id.as_deref(),
            Some(FIX_GLOBAL_CARGO_CONFIG)
        );
        assert_eq!(kache_path.as_deref(), Some(toml_path.as_path()));
        let meta = kache_check.meta.as_deref().unwrap();
        for expected_key in [
            "build.rustc-wrapper",
            "build.rustdoc",
            "env.HOST_CC",
            "env.HOST_CXX",
            "env.CC_KNOWN_WRAPPER_CUSTOM",
        ] {
            assert!(meta.contains(expected_key), "missing {expected_key} in {meta}");
        }

        // 4. `sccache` in rustc-workspace-wrapper -> Warn
        std::fs::write(
            &toml_path,
            r#"
[build]
rustc-workspace-wrapper = "/usr/bin/sccache"
"#,
        )
        .unwrap();
        let (sccache_check, sccache_path) =
            inspect_global_cargo_config_with_env(&env_with_ch(&ch_str));
        assert_eq!(sccache_check.status, CheckStatus::Warn);
        assert_eq!(
            sccache_check.meta.as_deref(),
            Some("build.rustc-workspace-wrapper")
        );
        assert_eq!(sccache_path.as_deref(), Some(toml_path.as_path()));

        // 5. Clean shardc / non-competing settings -> Pass
        std::fs::write(
            &toml_path,
            r#"
[build]
rustc-wrapper = "shardc"

[env]
HOST_CC = "musl-gcc"
"#,
        )
        .unwrap();
        let (clean_cfg, clean_path) = inspect_global_cargo_config_with_env(&env_with_ch(&ch_str));
        assert_eq!(clean_cfg.status, CheckStatus::Pass);
        assert_eq!(clean_cfg.primary, "clean");
        assert_eq!(
            clean_cfg.meta.as_deref(),
            Some("no competing global wrappers")
        );
        assert_eq!(clean_path, None);
    }

    #[test]
    fn doctor_macos_sdk_tools_and_cluster_readiness_checks() {
        use crate::proto::{ClangToolchainInfo, WorkerSummary};

        // 1. macos_sdk evaluator
        let sdk_pass = evaluate_macos_sdk_status(
            Ok("/Library/Developer/CommandLineTools/SDKs/MacOSX14.5.sdk".to_string()),
            Ok("14.5".to_string()),
        );
        assert_eq!(sdk_pass.id, "setup.macos_sdk");
        assert_eq!(sdk_pass.status, CheckStatus::Pass);

        let sdk_floor_pass = evaluate_macos_sdk_status(
            Ok("/Library/Developer/SDKs/MacOSX13.0.sdk".to_string()),
            Ok("13.0".to_string()),
        );
        assert_eq!(sdk_floor_pass.status, CheckStatus::Pass);

        let sdk_old = evaluate_macos_sdk_status(
            Ok("/Library/Developer/SDKs/MacOSX12.3.sdk".to_string()),
            Ok("12.3".to_string()),
        );
        assert_eq!(sdk_old.status, CheckStatus::Warn);

        let sdk_unparseable = evaluate_macos_sdk_status(
            Ok("/Library/Developer/SDKs/MacOSX.sdk".to_string()),
            Ok("beta-unknown".to_string()),
        );
        assert_eq!(sdk_unparseable.status, CheckStatus::Warn);
        assert!(
            sdk_unparseable
                .detail
                .as_deref()
                .unwrap_or("")
                .contains("macOS 13+")
        );

        let sdk_ver_err = evaluate_macos_sdk_status(
            Ok("/Library/Developer/SDKs/MacOSX.sdk".to_string()),
            Err("xcrun failed".to_string()),
        );
        assert_eq!(sdk_ver_err.status, CheckStatus::Warn);

        let sdk_missing = evaluate_macos_sdk_status(
            Err("xcode-select: error: no developer tools".to_string()),
            Err("skipped".to_string()),
        );
        assert_eq!(sdk_missing.status, CheckStatus::Fail);

        let sdk_empty = evaluate_macos_sdk_status(Ok("   ".to_string()), Ok("14.5".to_string()));
        assert_eq!(sdk_empty.status, CheckStatus::Fail);

        // 2. macos_tools evaluator
        let tools_pass = evaluate_macos_tools_status(true, true, Some("/usr/bin/clang"));
        assert_eq!(tools_pass.id, "setup.macos_tools");
        assert_eq!(tools_pass.status, CheckStatus::Pass);

        let tools_missing = evaluate_macos_tools_status(false, false, Some("   "));
        assert_eq!(tools_missing.status, CheckStatus::Warn);
        assert!(tools_missing.primary.contains("tapi"));
        assert!(tools_missing.primary.contains("codesign"));
        assert!(tools_missing.primary.contains("clang"));

        // 3. macos_cluster_readiness evaluator
        let mk_tc = |commit: &str, darwin_lld: bool, has_darwin_target: bool| ToolchainInfo {
            rustc_release: "1.99.1".to_string(),
            commit_hash: commit.to_string(),
            commit_date: "2026-10-01".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "21.1.8".to_string(),
            target_triples: if has_darwin_target {
                vec![
                    "x86_64-unknown-linux-gnu".to_string(),
                    "aarch64-apple-darwin".to_string(),
                ]
            } else {
                vec!["x86_64-unknown-linux-gnu".to_string()]
            },
            cgu_sharding_supported: true,
            supports_sysroot_lld_linking: true,
            bitcode_sharding_supported: true,
            llvm_targets: vec!["x86_64".to_string(), "aarch64".to_string()],
            parallel_frontend_supported: false,
            cranelift_supported: false,
            supports_darwin_lld_linking: darwin_lld,
            supports_msvc_lld_linking: false,
            clippy_supported: false,
            rustdoc_supported: false,
            supports_bundled_rust_lld: false,
            supports_dtlto_leader: false,
            supports_fast_rmeta: false,
        };

        let mk_worker = |id: &str,
                         toolchains: Vec<ToolchainInfo>,
                         tree_bundles: bool,
                         dsymutil: bool,
                         clang_targets: Vec<&str>| WorkerSummary {
            worker_id: id.to_string(),
            cpu_cores: 8,
            max_concurrent_jobs: 8,
            active_jobs: 0,
            toolchains,
            glibc_version: None,
            speed_score: 1.0,
            auto_install_toolchains: false,
            last_heartbeat_ms_ago: 10,
            rtt_ms: 1.0,
            supports_tree_bundles: tree_bundles,
            supports_native_linking: true,
            supports_manifest_dir_mount: true,
            supports_out_dir_mount: true,
            supports_workspace_layout: true,
            supports_ws_manifest: false,
            supports_real_ws_manifest: false,
            supports_self_contained_linking: false,
            supports_ws_extra_files: false,
            clang: if clang_targets.is_empty() {
                None
            } else {
                Some(ClangToolchainInfo {
                    clang_version: "21.1.8".to_string(),
                    version_banner: "clang 21.1.8".to_string(),
                    supported_targets: clang_targets.into_iter().map(String::from).collect(),
                    supported_languages: vec!["c".to_string(), "c++".to_string()],
                    target_capabilities: Vec::new(),
                })
            },
            supports_darwin_dsymutil: dsymutil,
            supports_darwin_llvm_ar: true,
            sandbox_mode: String::new(),
            dtlto_clang_backends: Vec::new(),
            supports_binary_delta: false,
        };

        let full_status = ClusterStatus {
            workers: vec![mk_worker(
                "w1",
                vec![mk_tc("commit-ok", true, true), mk_tc("commit-ok", true, true)],
                true,
                true,
                vec!["x86_64-unknown-linux-gnu", "aarch64-apple-darwin"],
            )],
            ..Default::default()
        };
        let ready = evaluate_macos_cluster_readiness(&full_status, Some("commit-ok"));
        assert_eq!(ready.id, "cluster.macos_readiness");
        assert_eq!(ready.status, CheckStatus::Pass);
        assert!(
            ready
                .meta
                .as_deref()
                .unwrap_or("")
                .contains("stdlib=1, lld=1, dsymutil=1, clang=1"),
            "meta: {:?}",
            ready.meta
        );

        let mismatch = evaluate_macos_cluster_readiness(&full_status, Some("other-commit"));
        assert_eq!(mismatch.status, CheckStatus::Warn);
        assert!(
            mismatch
                .meta
                .as_deref()
                .unwrap_or("")
                .contains("stdlib=0, lld=0, dsymutil=0, clang=1"),
            "meta: {:?}",
            mismatch.meta
        );

        assert_eq!(
            evaluate_macos_cluster_readiness(&full_status, Some("unknown")).status,
            CheckStatus::Pass
        );
        assert_eq!(
            evaluate_macos_cluster_readiness(&full_status, None).status,
            CheckStatus::Pass
        );

        let no_dsymutil = ClusterStatus {
            workers: vec![mk_worker(
                "w1",
                vec![mk_tc("commit-ok", true, true)],
                true,
                false,
                vec!["aarch64-apple-darwin"],
            )],
            ..Default::default()
        };
        let partial = evaluate_macos_cluster_readiness(&no_dsymutil, Some("commit-ok"));
        assert_eq!(partial.status, CheckStatus::Warn);
        assert!(
            partial
                .meta
                .as_deref()
                .unwrap_or("")
                .contains("stdlib=1, lld=1, dsymutil=0, clang=1"),
            "meta: {:?}",
            partial.meta
        );
    }

    #[test]
    fn evaluate_cluster_clippy_readiness_cases() {
        use crate::proto::WorkerSummary;

        let mk_tc = |commit: &str,
                     targets: Vec<&str>,
                     clippy_supported: bool,
                     rustdoc_supported: bool| ToolchainInfo {
            rustc_release: "1.99.1".to_string(),
            commit_hash: commit.to_string(),
            commit_date: "2026-10-01".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "21.1.8".to_string(),
            target_triples: targets.into_iter().map(String::from).collect(),
            cgu_sharding_supported: true,
            supports_sysroot_lld_linking: true,
            bitcode_sharding_supported: true,
            llvm_targets: vec!["x86_64".to_string()],
            parallel_frontend_supported: false,
            cranelift_supported: false,
            supports_darwin_lld_linking: false,
            supports_msvc_lld_linking: false,
            clippy_supported,
            rustdoc_supported,
            supports_bundled_rust_lld: false,
            supports_dtlto_leader: false,
            supports_fast_rmeta: false,
        };

        let mk_worker =
            |id: &str, toolchains: Vec<ToolchainInfo>, auto_install: bool| WorkerSummary {
                worker_id: id.to_string(),
                cpu_cores: 8,
                max_concurrent_jobs: 8,
                active_jobs: 0,
                toolchains,
                glibc_version: None,
                speed_score: 1.0,
                auto_install_toolchains: auto_install,
                last_heartbeat_ms_ago: 10,
                rtt_ms: 1.0,
                supports_tree_bundles: true,
                supports_native_linking: true,
                supports_manifest_dir_mount: true,
                supports_out_dir_mount: true,
                supports_workspace_layout: true,
            supports_ws_manifest: false,
            supports_real_ws_manifest: false,
            supports_self_contained_linking: false,
            supports_ws_extra_files: false,
                clang: None,
                supports_darwin_dsymutil: false,
                supports_darwin_llvm_ar: false,
                sandbox_mode: String::new(),
                dtlto_clang_backends: Vec::new(),
                supports_binary_delta: false,
            };

        let status_ready = ClusterStatus {
            workers: vec![mk_worker(
                "w1",
                vec![mk_tc("commit-ok", vec!["x86_64-unknown-linux-gnu"], true, true)],
                false,
            )],
            ..Default::default()
        };
        let check_ready = evaluate_cluster_clippy_readiness(
            &status_ready,
            Some("x86_64-unknown-linux-gnu"),
            Some("commit-ok"),
        );
        assert_eq!(check_ready.id, "cluster.clippy");
        assert_eq!(check_ready.status, CheckStatus::Pass);
        assert_eq!(check_ready.primary, "clippy ready");
        assert!(
            check_ready
                .meta
                .as_deref()
                .unwrap_or("")
                .contains("clippy=1, rustdoc=1"),
            "meta: {:?}",
            check_ready.meta
        );

        let status_cluster_auto = ClusterStatus {
            workers: vec![mk_worker(
                "w1",
                vec![mk_tc("commit-ok", vec!["x86_64-unknown-linux-gnu"], false, true)],
                false,
            )],
            supports_auto_install: true,
            ..Default::default()
        };
        let check_cluster_auto = evaluate_cluster_clippy_readiness(
            &status_cluster_auto,
            Some("x86_64-unknown-linux-gnu"),
            Some("commit-ok"),
        );
        assert_eq!(check_cluster_auto.status, CheckStatus::Pass);
        assert_eq!(check_cluster_auto.primary, "clippy via auto-install");
        assert!(
            check_cluster_auto
                .meta
                .as_deref()
                .unwrap_or("")
                .contains("auto_install=true"),
            "meta: {:?}",
            check_cluster_auto.meta
        );

        let status_worker_auto = ClusterStatus {
            workers: vec![mk_worker(
                "w1",
                vec![mk_tc("commit-ok", vec!["x86_64-unknown-linux-gnu"], false, false)],
                true,
            )],
            supports_auto_install: false,
            ..Default::default()
        };
        let check_worker_auto = evaluate_cluster_clippy_readiness(
            &status_worker_auto,
            Some("x86_64-unknown-linux-gnu"),
            Some("commit-ok"),
        );
        assert_eq!(check_worker_auto.status, CheckStatus::Pass);
        assert!(
            check_worker_auto
                .meta
                .as_deref()
                .unwrap_or("")
                .contains("auto_install=true"),
            "meta: {:?}",
            check_worker_auto.meta
        );

        let status_no_clippy = ClusterStatus {
            workers: vec![mk_worker(
                "w1",
                vec![mk_tc("commit-ok", vec!["x86_64-unknown-linux-gnu"], false, false)],
                false,
            )],
            supports_auto_install: false,
            ..Default::default()
        };
        let check_no_clippy = evaluate_cluster_clippy_readiness(
            &status_no_clippy,
            Some("x86_64-unknown-linux-gnu"),
            Some("commit-ok"),
        );
        assert_eq!(check_no_clippy.status, CheckStatus::Warn);
        assert_eq!(check_no_clippy.primary, "clippy unavailable");
        let meta_no = check_no_clippy.meta.as_deref().unwrap_or("");
        assert!(
            meta_no.contains("clippy=0") && meta_no.contains("auto_install=false"),
            "meta: {meta_no}"
        );

        let check_diff_commit = evaluate_cluster_clippy_readiness(
            &status_ready,
            Some("x86_64-unknown-linux-gnu"),
            Some("other-commit"),
        );
        assert_eq!(check_diff_commit.status, CheckStatus::Warn);
        assert!(
            check_diff_commit
                .meta
                .as_deref()
                .unwrap_or("")
                .contains("clippy=0")
        );

        let check_diff_target = evaluate_cluster_clippy_readiness(
            &status_ready,
            Some("aarch64-unknown-linux-gnu"),
            Some("commit-ok"),
        );
        assert_eq!(check_diff_target.status, CheckStatus::Warn);
        assert!(
            check_diff_target
                .meta
                .as_deref()
                .unwrap_or("")
                .contains("clippy=0")
        );

        let check_unknown_commit = evaluate_cluster_clippy_readiness(
            &status_ready,
            Some("x86_64-unknown-linux-gnu"),
            Some("unknown"),
        );
        assert_eq!(check_unknown_commit.status, CheckStatus::Pass);
        assert!(
            check_unknown_commit
                .meta
                .as_deref()
                .unwrap_or("")
                .contains("clippy=1, rustdoc=1")
        );
    }

    #[test]
    fn concise_error_message_truncates_multibyte_utf8_safely() {
        // 50 4-byte emoji = 200 bytes, 50 chars -> not truncated.
        let fifty_emojis = "🦀".repeat(50);
        assert!(fifty_emojis.len() > 120);
        let msg_short = concise_error_message(&anyhow::anyhow!("{fifty_emojis}"));
        assert_eq!(msg_short, fifty_emojis);

        // 130 4-byte emoji = 520 bytes, 130 chars -> truncated at 117 chars + "...".
        let many_emojis = "🦀".repeat(130);
        let msg_long = concise_error_message(&anyhow::anyhow!("{many_emojis}\nsecond line"));
        assert_eq!(msg_long.chars().count(), 120);
        assert!(msg_long.ends_with("..."));
        assert_eq!(msg_long, format!("{}...", "🦀".repeat(117)));

        // Mixed ASCII + multi-byte right across byte index 117.
        let mixed = format!("{}{}", "a".repeat(115), "é".repeat(10));
        assert!(mixed.len() > 120);
        assert_eq!(mixed.chars().count(), 125);
        let msg_mixed = concise_error_message(&anyhow::anyhow!("{mixed}"));
        assert_eq!(msg_mixed, format!("{}{}...", "a".repeat(115), "éé"));
    }

    #[test]
    fn warns_when_latest_client_version_newer_than_cli() {
        // Prefers latest_client_version over coordinator_version when newer than CLI.
        let warn_from_latest = evaluate_cluster_endpoint_check(
            "https://coord.example:9876".to_string(),
            "TLS",
            12.3,
            "0.3.6",
            Some("0.3.8"),
            Some("0.3.6"),
        );
        assert_eq!(warn_from_latest.id, "cluster.endpoint");
        assert_eq!(warn_from_latest.status, CheckStatus::Warn);
        assert_eq!(
            warn_from_latest.fix_id.as_deref(),
            Some(FIX_INSTALL_OR_REINSTALL)
        );
        let meta = warn_from_latest.meta.as_deref().unwrap_or("");
        assert!(meta.contains("v0.3.8"), "meta: {meta}");
        assert!(meta.contains("run 'shardc update'"), "meta: {meta}");

        // Prefers latest_client_version even when coordinator_version is newer than CLI.
        let pass_when_latest_matches = evaluate_cluster_endpoint_check(
            "https://coord.example:9876".to_string(),
            "TLS",
            10.0,
            "0.3.6",
            Some("0.3.6"),
            Some("0.3.9"),
        );
        assert_eq!(pass_when_latest_matches.status, CheckStatus::Pass);
        assert_eq!(pass_when_latest_matches.fix_id, None);

        // Falls back to coordinator_version when latest_client_version is None.
        let warn_from_fallback = evaluate_cluster_endpoint_check(
            "http://127.0.0.1:9876".to_string(),
            "HTTP",
            1.5,
            "0.3.6",
            None,
            Some("0.3.7"),
        );
        assert_eq!(warn_from_fallback.status, CheckStatus::Warn);
        assert!(
            warn_from_fallback
                .meta
                .as_deref()
                .unwrap_or("")
                .contains("run 'shardc update'")
        );

        // Passes when both are None.
        let pass_none = evaluate_cluster_endpoint_check(
            "http://127.0.0.1:9876".to_string(),
            "HTTP",
            1.5,
            "0.3.6",
            None,
            None,
        );
        assert_eq!(pass_none.status, CheckStatus::Pass);
        assert_eq!(pass_none.meta.as_deref(), Some("HTTP · 1.5ms RTT"));
    }

    #[test]
    fn format_fleet_primary_cloud_vs_self_hosted() {
        assert_eq!(
            format_fleet_primary(true, 128, 512, 2, Some(128)),
            "ready · autoscales up to 128 CPUs"
        );
        assert_eq!(
            format_fleet_primary(true, 0, 512, 2, Some(52)),
            "ready · autoscales up to 512 CPUs"
        );
        assert_eq!(
            format_fleet_primary(true, 32, 0, 2, Some(32)),
            "ready · autoscales up to 32 CPUs"
        );
        assert_eq!(format_fleet_primary(true, 0, 0, 2, Some(4)), "ready");

        assert_eq!(
            format_fleet_primary(false, 128, 512, 2, Some(52)),
            "2 worker(s), 52 core(s)"
        );
        assert_eq!(
            format_fleet_primary(false, 128, 512, 2, None),
            "2 worker(s) connected"
        );
    }
}
