#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use crate::client::onboard::{
    first_executable_cargo_on_path, format_trial_status_line, is_executable_file,
};
use crate::config::Config;
use crate::coordinator::admin_cli::connect_coordinator_channel;
use crate::coordinator::auth::AuthRole;
use crate::proto::cas_service_client::CasServiceClient;
use crate::proto::execution_service_client::ExecutionServiceClient;
use crate::proto::identity_service_client::IdentityServiceClient;
use crate::proto::{
    ClusterStatus, EMPTY_BLAKE3_HEX, FindMissingBlobsRequest, GetClusterStatusRequest,
    MAX_GRPC_MESSAGE_BYTES, TokenRole, ToolchainInfo, WhoAmIRequest,
};
use crate::transport::load_auth_token_file;
use crate::worker::toolchain::{
    DiscoveredToolchain, detect_glibc_version, probe_native_linker_available,
    probe_rustc_binary,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
    Skip,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct DoctorCheck {
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct DoctorResultJson {
    pub ok: bool,
    pub checks: Vec<DoctorCheck>,
}

#[derive(Debug, Clone)]
pub struct DoctorOptions {
    pub coordinator_override: Option<String>,
    pub tls_ca_cert_override: Option<PathBuf>,
    pub auth_token_file_override: Option<PathBuf>,
    pub json: bool,
}

async fn check_local_daemon(cfg: &Config) -> DoctorCheck {
    let (sock_path, needs_private_dir_check) = match cfg.daemon_socket_path_readonly() {
        Ok(v) => v,
        Err(e) => {
            return DoctorCheck {
                name: "local_daemon".to_string(),
                status: CheckStatus::Skip,
                detail: format!("cannot compute daemon socket path: {e:#}"),
            };
        }
    };

    if needs_private_dir_check {
        let parent = sock_path
            .parent()
            .expect("default daemon socket path always has a parent directory");
        match Config::inspect_private_dir_0700(parent) {
            Err(e) => {
                return DoctorCheck {
                    name: "local_daemon".to_string(),
                    status: CheckStatus::Fail,
                    detail: format!("unsafe daemon socket directory: {e:#}"),
                };
            }
            Ok(false) => {
                return DoctorCheck {
                    name: "local_daemon".to_string(),
                    status: CheckStatus::Pass,
                    detail: "no local daemon running (starts automatically on first build)"
                        .to_string(),
                };
            }
            Ok(true) => {}
        }
    }

    match std::fs::symlink_metadata(&sock_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => DoctorCheck {
            name: "local_daemon".to_string(),
            status: CheckStatus::Pass,
            detail: "no local daemon running (starts automatically on first build)".to_string(),
        },
        Err(e) => DoctorCheck {
            name: "local_daemon".to_string(),
            status: CheckStatus::Warn,
            detail: format!("cannot inspect daemon socket {}: {e}", sock_path.display()),
        },
        Ok(_) => match tokio::time::timeout(
            Duration::from_secs(1),
            tokio::net::UnixStream::connect(&sock_path),
        )
        .await
        {
            Ok(Ok(_)) => DoctorCheck {
                name: "local_daemon".to_string(),
                status: CheckStatus::Pass,
                detail: format!("local daemon reachable at {}", sock_path.display()),
            },
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => DoctorCheck {
                name: "local_daemon".to_string(),
                status: CheckStatus::Warn,
                detail: format!(
                    "stale daemon socket at {} (will be cleaned up on next build)",
                    sock_path.display()
                ),
            },
            Ok(Err(e)) => DoctorCheck {
                name: "local_daemon".to_string(),
                status: CheckStatus::Warn,
                detail: format!(
                    "daemon socket {} unresponsive: {e}",
                    sock_path.display()
                ),
            },
            Err(_) => DoctorCheck {
                name: "local_daemon".to_string(),
                status: CheckStatus::Warn,
                detail: format!(
                    "daemon socket {} unresponsive: timed out",
                    sock_path.display()
                ),
            },
        },
    }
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
) -> DoctorCheck {
    let sdk_path = match sdk_path_result {
        Err(err) => {
            return DoctorCheck {
                name: "macos_sdk".to_string(),
                status: CheckStatus::Fail,
                detail: format!(
                    "failed to locate macOS SDK: {err} (install Xcode Command Line Tools via `xcode-select --install`)"
                ),
            };
        }
        Ok(path) => {
            let trimmed = path.trim().to_string();
            if trimmed.is_empty() {
                return DoctorCheck {
                    name: "macos_sdk".to_string(),
                    status: CheckStatus::Fail,
                    detail: "xcrun returned empty macOS SDK path (install Xcode Command Line Tools via `xcode-select --install`)"
                        .to_string(),
                };
            }
            trimmed
        }
    };

    match sdk_version_result {
        Err(err) => DoctorCheck {
            name: "macos_sdk".to_string(),
            status: CheckStatus::Warn,
            detail: format!(
                "macOS SDK at {sdk_path}, but failed to query version (unable to verify macOS 13+ SDK floor): {err}"
            ),
        },
        Ok(ver) => {
            let ver = ver.trim();
            match parse_macos_sdk_major(ver) {
                None => DoctorCheck {
                    name: "macos_sdk".to_string(),
                    status: CheckStatus::Warn,
                    detail: format!(
                        "macOS SDK at {sdk_path}, but version {ver:?} is unparseable (unable to verify macOS 13+ SDK floor)"
                    ),
                },
                Some(major) if major < 13 => DoctorCheck {
                    name: "macos_sdk".to_string(),
                    status: CheckStatus::Warn,
                    detail: format!(
                        "macOS SDK {ver} at {sdk_path} is below the recommended macOS 13+ SDK floor"
                    ),
                },
                Some(_) => DoctorCheck {
                    name: "macos_sdk".to_string(),
                    status: CheckStatus::Pass,
                    detail: format!("macOS SDK {ver} at {sdk_path}"),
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
) -> DoctorCheck {
    let clang_trimmed = clang_path.map(str::trim).filter(|p| !p.is_empty());
    if tapi_ok
        && codesign_ok
        && let Some(clang) = clang_trimmed
    {
        return DoctorCheck {
            name: "macos_tools".to_string(),
            status: CheckStatus::Pass,
            detail: format!("tapi, codesign, and clang ({clang}) available"),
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
    DoctorCheck {
        name: "macos_tools".to_string(),
        status: CheckStatus::Warn,
        detail: format!(
            "missing macOS tools: {} (install Xcode Command Line Tools via `xcode-select --install`)",
            missing.join(", ")
        ),
    }
}

/// Evaluates online worker readiness for remote `clippy-driver` (and `rustdoc --test`)
/// matching `local_target` and `local_commit_hash` (when known).
pub fn evaluate_cluster_clippy_readiness(
    status: &ClusterStatus,
    local_target: Option<&str>,
    local_commit_hash: Option<&str>,
) -> DoctorCheck {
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
        DoctorCheck {
            name: "cluster_clippy".to_string(),
            status: CheckStatus::Pass,
            detail: format!("cluster clippy readiness satisfied ({breakdown})"),
        }
    } else if auto_install_available {
        DoctorCheck {
            name: "cluster_clippy".to_string(),
            status: CheckStatus::Pass,
            detail: format!(
                "0 pre-installed clippy workers, but bounded auto-install is available ({breakdown})"
            ),
        }
    } else {
        DoctorCheck {
            name: "cluster_clippy".to_string(),
            status: CheckStatus::Warn,
            detail: format!(
                "no online workers advertise clippy for local toolchain; cargo clippy will fall back locally ({breakdown})"
            ),
        }
    }
}

/// Evaluates online worker readiness for `aarch64-apple-darwin` remote builds, linking, `.dSYM`, and C/C++ compiles.
pub fn evaluate_macos_cluster_readiness(
    status: &ClusterStatus,
    local_commit_hash: Option<&str>,
) -> DoctorCheck {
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
        DoctorCheck {
            name: "macos_cluster_readiness".to_string(),
            status: CheckStatus::Pass,
            detail: format!("Darwin cluster readiness satisfied ({breakdown})"),
        }
    } else {
        DoctorCheck {
            name: "macos_cluster_readiness".to_string(),
            status: CheckStatus::Warn,
            detail: format!("incomplete Darwin cluster readiness: {breakdown}"),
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

async fn probe_macos_sdk_check() -> DoctorCheck {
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

async fn probe_macos_tools_check() -> DoctorCheck {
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

#[derive(Debug, Clone)]
pub struct AgentEnvFacts {
    pub config_present: bool,
    pub client_disabled: bool,
    pub cargo_shim_disabled_in_config: bool,
    pub shim_symlink_exists: bool,
    pub first_cargo_matches_self: bool,
    pub first_cargo_path: Option<String>,
    pub shim_dir_path: Option<String>,
    pub raw_rustc_wrapper_vars: Vec<(String, String)>,
}

#[derive(Debug, Clone)]
pub struct AgentEnvAssessment {
    pub cargo_shim_active: bool,
    pub cargo_shim_detail: String,
    pub rustc_wrapper_warning: Option<String>,
    pub checks: Vec<DoctorCheck>,
}

/// Pure evaluator (zero filesystem/env I/O) for unit testing and reuse by both
/// `shardc_status` and `shardc_doctor`.
pub fn evaluate_agent_env(facts: &AgentEnvFacts) -> AgentEnvAssessment {
    let cargo_shim_active = facts.first_cargo_matches_self
        && facts.config_present
        && !facts.client_disabled
        && !facts.cargo_shim_disabled_in_config;

    let cargo_shim_check = if cargo_shim_active {
        DoctorCheck {
            name: "cargo_shim".to_string(),
            status: CheckStatus::Pass,
            detail: format!(
                "cargo PATH shim is active ({})",
                facts.first_cargo_path.as_deref().unwrap_or("cargo")
            ),
        }
    } else if facts.first_cargo_matches_self && !facts.config_present {
        DoctorCheck {
            name: "cargo_shim".to_string(),
            status: CheckStatus::Warn,
            detail: "cargo shim is on PATH but inactive (passthrough) until you run shardc login or create config.toml".to_string(),
        }
    } else if facts.first_cargo_matches_self
        && (facts.client_disabled || facts.cargo_shim_disabled_in_config)
    {
        DoctorCheck {
            name: "cargo_shim".to_string(),
            status: CheckStatus::Warn,
            detail: "cargo shim is on PATH but disabled in config (client.disable or cargo_shim = false)".to_string(),
        }
    } else if facts.shim_symlink_exists && !facts.first_cargo_matches_self {
        DoctorCheck {
            name: "cargo_shim".to_string(),
            status: CheckStatus::Warn,
            detail: format!(
                "cargo shim exists at {} but another cargo ({}) precedes it on PATH; run shardc enable or use shardc cargo ...",
                facts.shim_dir_path.as_deref().unwrap_or("~/.shardc/shims"),
                facts.first_cargo_path.as_deref().unwrap_or("unknown")
            ),
        }
    } else {
        DoctorCheck {
            name: "cargo_shim".to_string(),
            status: CheckStatus::Warn,
            detail: "cargo PATH shim is not installed; invoke shardc cargo ... explicitly or run shardc enable".to_string(),
        }
    };

    let (rustc_wrapper_warning, rustc_wrapper_check) = if !facts.raw_rustc_wrapper_vars.is_empty()
    {
        let vars = facts
            .raw_rustc_wrapper_vars
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(", ");
        let warning = format!(
            "detected raw wrapper env var(s) pointing to shardc ({vars}); setting RUSTC_WRAPPER, RUSTC_WORKSPACE_WRAPPER, CARGO_BUILD_RUSTC_WRAPPER, or CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER directly bypasses shardc cargo -j scaling, BwoB, C/C++ caching, and rustdoc hydration"
        );
        (
            Some(warning.clone()),
            DoctorCheck {
                name: "rustc_wrapper".to_string(),
                status: CheckStatus::Warn,
                detail: warning,
            },
        )
    } else {
        (
            None,
            DoctorCheck {
                name: "rustc_wrapper".to_string(),
                status: CheckStatus::Pass,
                detail: "no raw RUSTC_WRAPPER env var pointing to shardc".to_string(),
            },
        )
    };

    AgentEnvAssessment {
        cargo_shim_active,
        cargo_shim_detail: cargo_shim_check.detail.clone(),
        rustc_wrapper_warning,
        checks: vec![cargo_shim_check, rustc_wrapper_check],
    }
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
        .and_then(|p| std::fs::canonicalize(p).ok());

    let shim_dir = Config::resolved_shim_dir_with_env(&|k| std::env::var(k).ok()).map(|dir| {
        if dir.is_relative() {
            crate::client::classify::lexical_normalize(&cwd.join(&dir))
        } else {
            crate::client::classify::lexical_normalize(&dir)
        }
    });
    let shim_symlink_exists = shim_dir
        .as_ref()
        .is_some_and(|dir| is_executable_file(&dir.join("cargo")));
    let shim_dir_path = shim_dir.as_ref().map(|p| p.display().to_string());

    let first_cargo = first_executable_cargo_on_path(&cwd, std::env::var_os("PATH").as_deref());
    let first_cargo_matches_self = first_cargo
        .as_ref()
        .and_then(|p| std::fs::canonicalize(p).ok())
        .zip(current_exe_canon.as_ref())
        .is_some_and(|(a, b)| &a == b);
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
                .is_some_and(|n| n == "shardc" || n == "shardc.exe");
            let canon_matches = current_exe_canon.as_ref().is_some_and(|exe| {
                let resolved = if p.is_relative() {
                    cwd.join(p)
                } else {
                    p.to_path_buf()
                };
                std::fs::canonicalize(&resolved).ok().as_ref() == Some(exe)
            });
            if name_matches || canon_matches {
                raw_rustc_wrapper_vars.push((key.to_string(), trimmed.to_string()));
            }
        }
    }

    evaluate_agent_env(&AgentEnvFacts {
        config_present,
        client_disabled,
        cargo_shim_disabled_in_config,
        shim_symlink_exists,
        first_cargo_matches_self,
        first_cargo_path,
        shim_dir_path,
        raw_rustc_wrapper_vars,
    })
}

async fn collect_doctor_report_inner(
    cli_config_path: Option<&Path>,
    opts: &DoctorOptions,
) -> (DoctorResultJson, Option<Config>, bool) {
    let mut checks: Vec<DoctorCheck> = Vec::with_capacity(8);

    // 1. config
    let env_config_path = std::env::var("SHARDC_CONFIG")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let default_config_path = Config::default_config_path();
    let explicit_config = cli_config_path.is_some() || env_config_path.is_some();
    let default_exists = default_config_path.as_ref().is_some_and(|p| p.exists());
    let has_coordinator_env = std::env::var_os("SHARDC_COORDINATOR").is_some_and(|v| !v.is_empty());
    let display_config_path = cli_config_path
        .map(PathBuf::from)
        .or(env_config_path)
        .or(default_config_path);

    let loaded_cfg = match Config::load(cli_config_path) {
        Err(e) => {
            checks.push(DoctorCheck {
                name: "config".to_string(),
                status: CheckStatus::Fail,
                detail: format!("failed to load config: {e:#}"),
            });
            None
        }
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
            if explicit_config || default_exists {
                let path_str = display_config_path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "(unknown)".to_string());
                checks.push(DoctorCheck {
                    name: "config".to_string(),
                    status: CheckStatus::Pass,
                    detail: format!(
                        "loaded {path_str} (coordinator={})",
                        cfg.client.coordinator_url
                    ),
                });
            } else {
                checks.push(DoctorCheck {
                    name: "config".to_string(),
                    status: CheckStatus::Warn,
                    detail: "no config.toml found (using defaults; run `shardc login` to configure)".to_string(),
                });
            }
            Some(cfg)
        }
    };

    // 2. token_file
    let mut token_failed = false;
    if let Some(ref cfg) = loaded_cfg {
        if cfg.client.auth_token_env.is_some() {
            checks.push(DoctorCheck {
                name: "token_file".to_string(),
                status: CheckStatus::Pass,
                detail: "using token from SHARDC_AUTH_TOKEN env".to_string(),
            });
        } else if let Some(ref path) = cfg.client.auth_token_file {
            match (std::fs::metadata(path), load_auth_token_file(path)) {
                (Ok(meta), Ok(_)) => {
                    #[cfg(unix)]
                    {
                        let perm = meta.permissions().mode() & 0o7777;
                        if perm & 0o077 != 0 {
                            checks.push(DoctorCheck {
                                name: "token_file".to_string(),
                                status: CheckStatus::Warn,
                                detail: format!(
                                    "token file {} has permissive mode {:04o}; run `chmod 600 {}`",
                                    path.display(),
                                    perm,
                                    path.display()
                                ),
                            });
                        } else {
                            checks.push(DoctorCheck {
                                name: "token_file".to_string(),
                                status: CheckStatus::Pass,
                                detail: format!(
                                    "token file {} readable (mode {:04o})",
                                    path.display(),
                                    perm
                                ),
                            });
                        }
                    }
                    #[cfg(not(unix))]
                    {
                        let _ = meta;
                        checks.push(DoctorCheck {
                            name: "token_file".to_string(),
                            status: CheckStatus::Pass,
                            detail: format!("token file {} readable", path.display()),
                        });
                    }
                }
                (Err(e), _) => {
                    token_failed = true;
                    checks.push(DoctorCheck {
                        name: "token_file".to_string(),
                        status: CheckStatus::Fail,
                        detail: format!(
                            "token file {} invalid/unreadable: {e}",
                            path.display()
                        ),
                    });
                }
                (Ok(_), Err(e)) => {
                    token_failed = true;
                    checks.push(DoctorCheck {
                        name: "token_file".to_string(),
                        status: CheckStatus::Fail,
                        detail: format!(
                            "token file {} invalid/unreadable: {e:#}",
                            path.display()
                        ),
                    });
                }
            }
        } else {
            checks.push(DoctorCheck {
                name: "token_file".to_string(),
                status: CheckStatus::Pass,
                detail: "no auth token configured (unauthenticated LAN mode)".to_string(),
            });
        }
    } else {
        checks.push(DoctorCheck {
            name: "token_file".to_string(),
            status: CheckStatus::Skip,
            detail: "skipped because config failed to load".to_string(),
        });
    }

    // 3. local_toolchain (always runs even if config failed)
    let tc_probe = tokio::task::spawn_blocking(|| {
        let rustc_bin = std::env::var_os("RUSTC")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("rustc"));
        (
            probe_rustc_binary(&rustc_bin),
            detect_glibc_version(),
            probe_native_linker_available(),
        )
    })
    .await;

    let local_tc: Option<DiscoveredToolchain> = match tc_probe {
        Ok((Ok(Some(tc)), glibc, has_cc)) => {
            let commit_prefix = tc
                .info
                .commit_hash
                .get(..8)
                .unwrap_or(&tc.info.commit_hash);
            let glibc_str = glibc
                .map(|g| format!("{}.{}", g.major, g.minor))
                .unwrap_or_else(|| "none".to_string());
            checks.push(DoctorCheck {
                name: "local_toolchain".to_string(),
                status: CheckStatus::Pass,
                detail: format!(
                    "rustc {} ({commit_prefix}), host {}, glibc {glibc_str}, native_cc_linker={has_cc}",
                    tc.info.rustc_release, tc.info.host_triple
                ),
            });
            Some(tc)
        }
        Ok((Ok(None), _, _)) => {
            checks.push(DoctorCheck {
                name: "local_toolchain".to_string(),
                status: CheckStatus::Fail,
                detail: "failed to probe local rustc".to_string(),
            });
            None
        }
        Ok((Err(e), _, _)) => {
            checks.push(DoctorCheck {
                name: "local_toolchain".to_string(),
                status: CheckStatus::Fail,
                detail: format!("failed to probe local rustc: {e:#}"),
            });
            None
        }
        Err(e) => {
            checks.push(DoctorCheck {
                name: "local_toolchain".to_string(),
                status: CheckStatus::Fail,
                detail: format!("failed to probe local rustc: {e}"),
            });
            None
        }
    };

    // 4. coordinator_auth
    let channel_and_whoami = if let Some(ref cfg) = loaded_cfg
        && !token_failed
    {
        let t0 = Instant::now();
        match connect_coordinator_channel(&cfg.client).await {
            Err(e) => {
                checks.push(DoctorCheck {
                    name: "coordinator_auth".to_string(),
                    status: CheckStatus::Fail,
                    detail: format!("coordinator auth/TLS check failed: {e:#}"),
                });
                None
            }
            Ok(ch) => {
                let rpc_res = tokio::time::timeout(
                    Duration::from_secs(10),
                    IdentityServiceClient::new(ch.clone())
                        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                        .who_am_i(WhoAmIRequest {}),
                )
                .await;
                match rpc_res {
                    Err(_) => {
                        checks.push(DoctorCheck {
                            name: "coordinator_auth".to_string(),
                            status: CheckStatus::Fail,
                            detail: "coordinator auth/TLS check failed: WhoAmI timed out after 10s"
                                .to_string(),
                        });
                        None
                    }
                    Ok(Err(e)) => {
                        checks.push(DoctorCheck {
                            name: "coordinator_auth".to_string(),
                            status: CheckStatus::Fail,
                            detail: format!("coordinator auth/TLS check failed: {e}"),
                        });
                        None
                    }
                    Ok(Ok(resp)) => {
                        let resp = resp.into_inner();
                        let rtt_ms = t0.elapsed().as_millis() as u64;
                        let role_res = TokenRole::try_from(resp.role)
                            .map_err(|_| {
                                anyhow::anyhow!("unknown protobuf TokenRole {}", resp.role)
                            })
                            .and_then(AuthRole::from_proto);
                        match role_res {
                            Err(e) => {
                                checks.push(DoctorCheck {
                                    name: "coordinator_auth".to_string(),
                                    status: CheckStatus::Fail,
                                    detail: format!(
                                        "coordinator returned invalid role: {e:#}"
                                    ),
                                });
                                None
                            }
                            Ok(role) => {
                                let tenant = if resp.tenant_id.is_empty() {
                                    "(none)"
                                } else {
                                    resp.tenant_id.as_str()
                                };
                                if resp.suspended {
                                    checks.push(DoctorCheck {
                                        name: "coordinator_auth".to_string(),
                                        status: CheckStatus::Fail,
                                        detail: format!(
                                            "authenticated as tenant {tenant}, but account is suspended (check billing status)"
                                        ),
                                    });
                                    None
                                } else if resp.trial_limit_reached {
                                    checks.push(DoctorCheck {
                                        name: "coordinator_auth".to_string(),
                                        status: CheckStatus::Fail,
                                        detail: format!(
                                            "authenticated as tenant {tenant}, but free trial limit reached (upgrade at https://shardc.dev/dashboard)"
                                        ),
                                    });
                                    None
                                } else {
                                    let now_unix_secs = std::time::SystemTime::now()
                                        .duration_since(std::time::UNIX_EPOCH)
                                        .map(|d| d.as_secs())
                                        .unwrap_or(0);
                                    let mut detail = format!(
                                        "role={}, tenant_id={tenant}, multi_tenant={}, rtt={}ms",
                                        role.as_str(),
                                        resp.multi_tenant,
                                        rtt_ms
                                    );
                                    if let Some(trial_line) = format_trial_status_line(
                                        resp.trial_active_compile_ms,
                                        resp.trial_max_active_compile_ms,
                                        resp.trial_expires_at_unix_secs,
                                        resp.trial_limit_reached,
                                        now_unix_secs,
                                    ) {
                                        detail.push_str(&format!(", trial={trial_line}"));
                                    }
                                    checks.push(DoctorCheck {
                                        name: "coordinator_auth".to_string(),
                                        status: CheckStatus::Pass,
                                        detail,
                                    });
                                    Some((ch, role, resp))
                                }
                            }
                        }
                    }
                }
            }
        }
    } else {
        checks.push(DoctorCheck {
            name: "coordinator_auth".to_string(),
            status: CheckStatus::Skip,
            detail: if loaded_cfg.is_none() {
                "skipped because config failed to load".to_string()
            } else {
                "skipped because token_file check failed".to_string()
            },
        });
        None
    };

    // 5. cluster_workers
    let mut fetched_cluster_status: Option<ClusterStatus> = None;
    if let Some((ref ch, role, _)) = channel_and_whoami {
        if role == AuthRole::Worker {
            checks.push(DoctorCheck {
                name: "cluster_workers".to_string(),
                status: CheckStatus::Skip,
                detail: "skipped for worker role (GetClusterStatus requires client/admin role)"
                    .to_string(),
            });
        } else {
            let status_res = tokio::time::timeout(
                Duration::from_secs(10),
                ExecutionServiceClient::new(ch.clone())
                    .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
                    .get_cluster_status(GetClusterStatusRequest {
                        host_triple: local_tc.as_ref().map(|t| t.info.host_triple.clone()),
                    }),
            )
            .await;
            match status_res {
                Err(_) => checks.push(DoctorCheck {
                    name: "cluster_workers".to_string(),
                    status: CheckStatus::Fail,
                    detail: "GetClusterStatus failed: timed out after 10s".to_string(),
                }),
                Ok(Err(e)) => checks.push(DoctorCheck {
                    name: "cluster_workers".to_string(),
                    status: CheckStatus::Fail,
                    detail: format!("GetClusterStatus failed: {e}"),
                }),
                Ok(Ok(resp)) => {
                    let status = resp.into_inner();
                    let total = status.workers.len();
                    if let Some(ref tc) = local_tc {
                        let matching_cores = crate::client::cargo_cmd::matching_cluster_cores(
                            &status,
                            &tc.info.host_triple,
                        );
                        let exact_commit_match = status.workers.iter().any(|w| {
                            w.toolchains.iter().any(|wt| {
                                wt.commit_hash == tc.info.commit_hash
                                    && wt
                                        .target_triples
                                        .iter()
                                        .any(|t| t == &tc.info.host_triple)
                            })
                        });
                        if total == 0 || matching_cores == 0 {
                            checks.push(DoctorCheck {
                                name: "cluster_workers".to_string(),
                                status: CheckStatus::Warn,
                                detail: format!(
                                    "0 matching workers online for {} ({total} total worker(s))",
                                    tc.info.host_triple
                                ),
                            });
                        } else if !exact_commit_match {
                            checks.push(DoctorCheck {
                                name: "cluster_workers".to_string(),
                                status: CheckStatus::Warn,
                                detail: format!(
                                    "{total} worker(s) ({matching_cores} cores) online for {}, but none advertise exact rustc commit {}",
                                    tc.info.host_triple, tc.info.commit_hash
                                ),
                            });
                        } else {
                            checks.push(DoctorCheck {
                                name: "cluster_workers".to_string(),
                                status: CheckStatus::Pass,
                                detail: format!(
                                    "{total} worker(s), {matching_cores} matching core(s) for {} (rustc {} matched)",
                                    tc.info.host_triple, tc.info.rustc_release
                                ),
                            });
                        }
                    } else if total > 0 {
                        checks.push(DoctorCheck {
                            name: "cluster_workers".to_string(),
                            status: CheckStatus::Pass,
                            detail: format!("{total} worker(s) connected"),
                        });
                    } else {
                        checks.push(DoctorCheck {
                            name: "cluster_workers".to_string(),
                            status: CheckStatus::Warn,
                            detail: "0 workers connected".to_string(),
                        });
                    }
                    fetched_cluster_status = Some(status);
                }
            }
        }
    } else {
        checks.push(DoctorCheck {
            name: "cluster_workers".to_string(),
            status: CheckStatus::Skip,
            detail: "skipped because coordinator_auth did not succeed".to_string(),
        });
    }

    // 6. cas_access
    if let Some((ref ch, role, _)) = channel_and_whoami {
        if matches!(role, AuthRole::Worker | AuthRole::Admin) {
            checks.push(DoctorCheck {
                name: "cas_access".to_string(),
                status: CheckStatus::Skip,
                detail: format!(
                    "skipped for {} role (FindMissingBlobs requires tenant/prewarmer/legacy role)",
                    role.as_str()
                ),
            });
        } else {
            let cas_res = tokio::time::timeout(
                Duration::from_secs(10),
                CasServiceClient::new(ch.clone()).find_missing_blobs(FindMissingBlobsRequest {
                    digests: vec![EMPTY_BLAKE3_HEX.to_string()],
                    crates_io_hints: vec![],
                    session_id: String::new(),
                }),
            )
            .await;
            match cas_res {
                Ok(Ok(_)) => checks.push(DoctorCheck {
                    name: "cas_access".to_string(),
                    status: CheckStatus::Pass,
                    detail: "read-only CAS probe succeeded".to_string(),
                }),
                Ok(Err(e)) => checks.push(DoctorCheck {
                    name: "cas_access".to_string(),
                    status: CheckStatus::Fail,
                    detail: format!("CAS FindMissingBlobs failed: {e}"),
                }),
                Err(_) => checks.push(DoctorCheck {
                    name: "cas_access".to_string(),
                    status: CheckStatus::Fail,
                    detail: "CAS FindMissingBlobs failed: timed out after 10s".to_string(),
                }),
            }
        }
    } else {
        checks.push(DoctorCheck {
            name: "cas_access".to_string(),
            status: CheckStatus::Skip,
            detail: "skipped because coordinator_auth did not succeed".to_string(),
        });
    }

    // 7. local_daemon (strictly read-only)
    if let Some(ref cfg) = loaded_cfg {
        checks.push(check_local_daemon(cfg).await);
    } else {
        checks.push(DoctorCheck {
            name: "local_daemon".to_string(),
            status: CheckStatus::Skip,
            detail: "skipped because config failed to load".to_string(),
        });
    }

    // 8. cluster_clippy
    match fetched_cluster_status {
        Some(ref status) => {
            let local_target = local_tc.as_ref().map(|t| t.info.host_triple.as_str());
            let local_commit = local_tc.as_ref().map(|t| t.info.commit_hash.as_str());
            checks.push(evaluate_cluster_clippy_readiness(
                status,
                local_target,
                local_commit,
            ));
        }
        None => checks.push(DoctorCheck {
            name: "cluster_clippy".to_string(),
            status: CheckStatus::Skip,
            detail: "skipped because cluster_workers status was not available".to_string(),
        }),
    }

    // 9-11. macOS readiness checks (gated at runtime so probes compile without dead_code warnings)
    if cfg!(target_os = "macos") {
        checks.push(probe_macos_sdk_check().await);
        checks.push(probe_macos_tools_check().await);
    }
    if cfg!(target_os = "macos")
        || local_tc
            .as_ref()
            .is_some_and(|t| t.info.host_triple == "aarch64-apple-darwin")
    {
        match fetched_cluster_status {
            Some(ref status) => {
                let local_commit = local_tc.as_ref().map(|t| t.info.commit_hash.as_str());
                checks.push(evaluate_macos_cluster_readiness(status, local_commit));
            }
            None => checks.push(DoctorCheck {
                name: "macos_cluster_readiness".to_string(),
                status: CheckStatus::Skip,
                detail: "skipped because cluster_workers status was not available".to_string(),
            }),
        }
    }

    let ok = checks.iter().all(|c| c.status != CheckStatus::Fail);
    let config_present = loaded_cfg.is_some()
        && (explicit_config
            || default_exists
            || opts.coordinator_override.is_some()
            || has_coordinator_env);
    (DoctorResultJson { ok, checks }, loaded_cfg, config_present)
}

/// Collects the standard `shardc doctor` diagnostic report without printing.
pub async fn collect_doctor_report(
    cli_config_path: Option<&Path>,
    opts: &DoctorOptions,
) -> DoctorResultJson {
    collect_doctor_report_inner(cli_config_path, opts).await.0
}

/// Collects `shardc doctor` checks plus agent environment checks (`cargo_shim`, `rustc_wrapper`).
pub async fn collect_doctor_report_with_agent_env(
    cli_config_path: Option<&Path>,
    opts: &DoctorOptions,
) -> DoctorResultJson {
    let (mut report, loaded_cfg, config_present) =
        collect_doctor_report_inner(cli_config_path, opts).await;
    let agent_env = inspect_agent_env(loaded_cfg.as_ref(), config_present);
    report.checks.extend(agent_env.checks);
    report.ok = report.checks.iter().all(|c| c.status != CheckStatus::Fail);
    report
}

/// Runs diagnostic checks and returns exit code `0` (zero `Fail`) or `1` (any `Fail`).
pub async fn run_doctor(
    cli_config_path: Option<&Path>,
    opts: DoctorOptions,
) -> anyhow::Result<i32> {
    let report = collect_doctor_report(cli_config_path, &opts).await;
    let ok = report.ok;

    if opts.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        for c in &report.checks {
            let tag = match c.status {
                CheckStatus::Pass => "PASS",
                CheckStatus::Warn => "WARN",
                CheckStatus::Fail => "FAIL",
                CheckStatus::Skip => "SKIP",
            };
            println!("[{tag}] {}: {}", c.name, c.detail);
        }
    }

    Ok(if ok { 0 } else { 1 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doctor_macos_sdk_tools_and_cluster_readiness_checks() {
        use crate::proto::{ClangToolchainInfo, WorkerSummary};

        // 1. macos_sdk evaluator
        let sdk_pass = evaluate_macos_sdk_status(
            Ok("/Library/Developer/CommandLineTools/SDKs/MacOSX14.5.sdk".to_string()),
            Ok("14.5".to_string()),
        );
        assert_eq!(sdk_pass.name, "macos_sdk");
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
        assert!(sdk_unparseable.detail.contains("macOS 13+"));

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
        assert_eq!(tools_pass.name, "macos_tools");
        assert_eq!(tools_pass.status, CheckStatus::Pass);

        let tools_missing = evaluate_macos_tools_status(false, false, Some("   "));
        assert_eq!(tools_missing.status, CheckStatus::Warn);
        assert!(tools_missing.detail.contains("tapi"));
        assert!(tools_missing.detail.contains("codesign"));
        assert!(tools_missing.detail.contains("clang"));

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
            clippy_supported: false,
            rustdoc_supported: false,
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
            clang: if clang_targets.is_empty() {
                None
            } else {
                Some(ClangToolchainInfo {
                    clang_version: "21.1.8".to_string(),
                    version_banner: "clang 21.1.8".to_string(),
                    supported_targets: clang_targets.into_iter().map(String::from).collect(),
                    supported_languages: vec!["c".to_string(), "c++".to_string()],
                })
            },
            supports_darwin_dsymutil: dsymutil,
            supports_darwin_llvm_ar: true,
            sandbox_mode: String::new(),
        };

        // Multi-toolchain worker must be counted at most once per capability.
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
        assert_eq!(ready.name, "macos_cluster_readiness");
        assert_eq!(ready.status, CheckStatus::Pass);
        assert!(
            ready
                .detail
                .contains("stdlib=1, lld=1, dsymutil=1, clang=1"),
            "detail: {}",
            ready.detail
        );

        // Mismatched commit excluded from stdlib/lld/dsymutil (clang is target-based).
        let mismatch = evaluate_macos_cluster_readiness(&full_status, Some("other-commit"));
        assert_eq!(mismatch.status, CheckStatus::Warn);
        assert!(
            mismatch
                .detail
                .contains("stdlib=0, lld=0, dsymutil=0, clang=1"),
            "detail: {}",
            mismatch.detail
        );

        // None / "unknown" commit skips commit check.
        assert_eq!(
            evaluate_macos_cluster_readiness(&full_status, Some("unknown")).status,
            CheckStatus::Pass
        );
        assert_eq!(
            evaluate_macos_cluster_readiness(&full_status, None).status,
            CheckStatus::Pass
        );

        // Partial readiness: dsymutil=0 warns with breakdown.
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
                .detail
                .contains("stdlib=1, lld=1, dsymutil=0, clang=1"),
            "detail: {}",
            partial.detail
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
            clippy_supported,
            rustdoc_supported,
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
                clang: None,
                supports_darwin_dsymutil: false,
                supports_darwin_llvm_ar: false,
                sandbox_mode: String::new(),
            };

        // 1. Matching worker with clippy_supported = true, rustdoc_supported = true -> Pass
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
        assert_eq!(check_ready.name, "cluster_clippy");
        assert_eq!(check_ready.status, CheckStatus::Pass);
        assert!(
            check_ready.detail.contains("clippy=1, rustdoc=1"),
            "detail: {}",
            check_ready.detail
        );

        // 2. 0 clippy workers + supports_auto_install = true (or w.auto_install_toolchains = true) -> Pass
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
        assert!(
            check_cluster_auto.detail.contains("auto_install=true"),
            "detail: {}",
            check_cluster_auto.detail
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
            check_worker_auto.detail.contains("auto_install=true"),
            "detail: {}",
            check_worker_auto.detail
        );

        // 3. 0 clippy workers + no auto-install -> Warn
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
        assert!(
            check_no_clippy.detail.contains("clippy=0")
                && check_no_clippy.detail.contains("auto_install=false"),
            "detail: {}",
            check_no_clippy.detail
        );

        // 4. Worker with clippy_supported = true for a different commit hash or target triple -> Warn (clippy=0)
        let check_diff_commit = evaluate_cluster_clippy_readiness(
            &status_ready,
            Some("x86_64-unknown-linux-gnu"),
            Some("other-commit"),
        );
        assert_eq!(check_diff_commit.status, CheckStatus::Warn);
        assert!(
            check_diff_commit.detail.contains("clippy=0"),
            "detail: {}",
            check_diff_commit.detail
        );

        let check_diff_target = evaluate_cluster_clippy_readiness(
            &status_ready,
            Some("aarch64-unknown-linux-gnu"),
            Some("commit-ok"),
        );
        assert_eq!(check_diff_target.status, CheckStatus::Warn);
        assert!(
            check_diff_target.detail.contains("clippy=0"),
            "detail: {}",
            check_diff_target.detail
        );

        // 5. local_commit_hash = Some("unknown") matches by target triple alone -> Pass
        let check_unknown_commit = evaluate_cluster_clippy_readiness(
            &status_ready,
            Some("x86_64-unknown-linux-gnu"),
            Some("unknown"),
        );
        assert_eq!(check_unknown_commit.status, CheckStatus::Pass);
        assert!(
            check_unknown_commit.detail.contains("clippy=1, rustdoc=1"),
            "detail: {}",
            check_unknown_commit.detail
        );
    }

    #[test]
    fn evaluate_agent_env_detects_passthrough_precedence_and_raw_rustc_wrapper() {
        let base = AgentEnvFacts {
            config_present: true,
            client_disabled: false,
            cargo_shim_disabled_in_config: false,
            shim_symlink_exists: true,
            first_cargo_matches_self: true,
            first_cargo_path: Some("/home/user/.shardc/shims/cargo".to_string()),
            shim_dir_path: Some("/home/user/.shardc/shims".to_string()),
            raw_rustc_wrapper_vars: Vec::new(),
        };

        // 1. Active shim, no raw RUSTC_WRAPPER -> both Pass
        let active = evaluate_agent_env(&base);
        assert!(active.cargo_shim_active);
        assert_eq!(active.rustc_wrapper_warning, None);
        assert_eq!(active.checks[0].name, "cargo_shim");
        assert_eq!(active.checks[0].status, CheckStatus::Pass);
        assert_eq!(active.checks[1].name, "rustc_wrapper");
        assert_eq!(active.checks[1].status, CheckStatus::Pass);

        // 2. Unconfigured passthrough -> Warn
        let passthrough = evaluate_agent_env(&AgentEnvFacts {
            config_present: false,
            ..base.clone()
        });
        assert!(!passthrough.cargo_shim_active);
        assert_eq!(passthrough.checks[0].status, CheckStatus::Warn);
        assert!(passthrough.checks[0].detail.contains("passthrough"));

        // 3. Disabled in config -> Warn
        let disabled = evaluate_agent_env(&AgentEnvFacts {
            cargo_shim_disabled_in_config: true,
            ..base.clone()
        });
        assert!(!disabled.cargo_shim_active);
        assert_eq!(disabled.checks[0].status, CheckStatus::Warn);
        assert!(disabled.checks[0].detail.contains("disabled in config"));

        let client_disabled = evaluate_agent_env(&AgentEnvFacts {
            client_disabled: true,
            ..base.clone()
        });
        assert!(!client_disabled.cargo_shim_active);
        assert_eq!(client_disabled.checks[0].status, CheckStatus::Warn);

        // 4. Shadowed PATH -> Warn
        let shadowed = evaluate_agent_env(&AgentEnvFacts {
            first_cargo_matches_self: false,
            first_cargo_path: Some("/usr/local/cargo/bin/cargo".to_string()),
            ..base.clone()
        });
        assert!(!shadowed.cargo_shim_active);
        assert_eq!(shadowed.checks[0].status, CheckStatus::Warn);
        assert!(shadowed.checks[0].detail.contains("precedes it on PATH"));

        // 5. No shim installed -> Warn
        let missing = evaluate_agent_env(&AgentEnvFacts {
            shim_symlink_exists: false,
            first_cargo_matches_self: false,
            first_cargo_path: Some("/usr/bin/cargo".to_string()),
            ..base.clone()
        });
        assert!(!missing.cargo_shim_active);
        assert_eq!(missing.checks[0].status, CheckStatus::Warn);
        assert!(missing.checks[0].detail.contains("not installed"));

        // 6. Raw RUSTC_WRAPPER / CARGO_BUILD_RUSTC_WRAPPER -> Warn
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
        let warn_msg = with_wrapper.rustc_wrapper_warning.as_deref().unwrap();
        assert!(warn_msg.contains("RUSTC_WRAPPER=shardc"));
        assert!(warn_msg.contains("CARGO_BUILD_RUSTC_WRAPPER=/usr/local/bin/shardc"));
    }
}
