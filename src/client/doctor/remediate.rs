use std::collections::HashMap;
use std::path::{Path, PathBuf};

use super::model::{DoctorCheckV2, Remediation};

pub const FIX_LOGIN_OR_CONFIGURE: &str = "login_or_configure";
pub const FIX_SELF_HOST_COORDINATOR: &str = "self_host_coordinator";
pub const FIX_CONFIG: &str = "fix_config";
pub const FIX_CHECK_COORDINATOR: &str = "check_coordinator";
pub const FIX_REAUTH_LOGIN: &str = "reauth_login";
pub const FIX_UPGRADE_ACCOUNT: &str = "upgrade_account";
pub const FIX_TOKEN_PERMISSIONS: &str = "token_permissions";
pub const FIX_DAEMON_SOCKET_DIR: &str = "daemon_socket_dir";
pub const FIX_DAEMON_RESTART: &str = "daemon_restart";
pub const FIX_DAEMON_RESTART_FORCE: &str = "daemon_restart_force";
pub const FIX_CARGO_SHIM_REPAIR: &str = "cargo_shim_repair";
pub const FIX_INSTALL_OR_REINSTALL: &str = "install_or_reinstall";
pub const FIX_UNSET_RUSTC_WRAPPER: &str = "unset_rustc_wrapper";
pub const FIX_UNSET_DISABLE: &str = "unset_disable";
pub const FIX_WORKSPACE_CARGO_CONFIG: &str = "fix_workspace_cargo_config";
pub const FIX_GLOBAL_CARGO_CONFIG: &str = "fix_global_cargo_config";

#[derive(Debug, Clone, Default)]
pub struct RemediationContext {
    pub config_path: Option<PathBuf>,
    pub token_path: Option<PathBuf>,
    pub socket_dir: Option<PathBuf>,
    pub workspace_cargo_config_path: Option<PathBuf>,
    pub global_cargo_config_path: Option<PathBuf>,
    pub wrapper_env_vars: Vec<String>,
    pub is_fish_shell: bool,
}

#[derive(Debug, Clone, Default)]
pub struct RemediationCollector {
    by_id: HashMap<String, Remediation>,
}

impl RemediationCollector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, remediation: Remediation) {
        self.by_id
            .entry(remediation.id.clone())
            .or_insert(remediation);
    }

    /// Registers the remediation corresponding to a known `fix_id`.
    pub fn register_fix_id(&mut self, fix_id: &str, ctx: &RemediationContext) {
        if let Some(rem) = build_remediation(fix_id, ctx) {
            self.insert(rem);
        }
    }

    /// Registers any `fix_id` attached to `check`.
    pub fn register_check(&mut self, check: &DoctorCheckV2, ctx: &RemediationContext) {
        if let Some(ref fix_id) = check.fix_id {
            self.register_fix_id(fix_id, ctx);
        }
    }

    /// Returns deduplicated remediations sorted by `(priority, id)`.
    pub fn into_sorted(self) -> Vec<Remediation> {
        let mut items: Vec<Remediation> = self.by_id.into_values().collect();
        items.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
        items
    }
}

fn shell_quote_path(p: &Path) -> String {
    let s = p.display().to_string();
    if !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'/' | b'.' | b'_' | b'-' | b'+' | b':' | b'@')
        })
    {
        s
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

pub fn build_remediation(fix_id: &str, ctx: &RemediationContext) -> Option<Remediation> {
    let rem = match fix_id {
        FIX_LOGIN_OR_CONFIGURE => Remediation {
            id: FIX_LOGIN_OR_CONFIGURE.to_string(),
            priority: 10,
            auto_fixable: false,
            command: "shardc login".to_string(),
            description: "Sign in to shardc Cloud (or set SHARDC_COORDINATOR for self-host)"
                .to_string(),
        },
        FIX_SELF_HOST_COORDINATOR => Remediation {
            id: FIX_SELF_HOST_COORDINATOR.to_string(),
            priority: 11,
            auto_fixable: false,
            command: "export SHARDC_COORDINATOR=http://<host>:9876".to_string(),
            description: "Or point to your self-hosted coordinator".to_string(),
        },
        FIX_CONFIG => {
            let cfg_str = ctx
                .config_path
                .as_deref()
                .map(shell_quote_path)
                .unwrap_or_else(|| "<config_path>".to_string());
            Remediation {
                id: FIX_CONFIG.to_string(),
                priority: 12,
                auto_fixable: false,
                command: format!("$EDITOR {cfg_str}"),
                description: "Fix config.toml syntax or client.disable setting".to_string(),
            }
        }
        FIX_CHECK_COORDINATOR => Remediation {
            id: FIX_CHECK_COORDINATOR.to_string(),
            priority: 15,
            auto_fixable: false,
            command: "shardc status".to_string(),
            description: "Verify coordinator address and network reachability".to_string(),
        },
        FIX_REAUTH_LOGIN => Remediation {
            id: FIX_REAUTH_LOGIN.to_string(),
            priority: 15,
            auto_fixable: false,
            command: "shardc login".to_string(),
            description: "Re-authenticate with a valid token".to_string(),
        },
        FIX_UPGRADE_ACCOUNT => Remediation {
            id: FIX_UPGRADE_ACCOUNT.to_string(),
            priority: 15,
            auto_fixable: false,
            command: "open https://shardc.dev/dashboard".to_string(),
            description: "Check billing or upgrade plan on shardc dashboard".to_string(),
        },
        FIX_TOKEN_PERMISSIONS => {
            let tok_str = ctx
                .token_path
                .as_deref()
                .map(shell_quote_path)
                .unwrap_or_else(|| "<token_path>".to_string());
            Remediation {
                id: FIX_TOKEN_PERMISSIONS.to_string(),
                priority: 20,
                auto_fixable: true,
                command: format!("chmod 600 {tok_str}"),
                description: "Restrict auth token file permissions to owner-only".to_string(),
            }
        }
        FIX_DAEMON_SOCKET_DIR => {
            let dir_str = ctx
                .socket_dir
                .as_deref()
                .map(shell_quote_path)
                .unwrap_or_else(|| "<socket_dir>".to_string());
            Remediation {
                id: FIX_DAEMON_SOCKET_DIR.to_string(),
                priority: 22,
                auto_fixable: true,
                command: format!("chmod 700 {dir_str}"),
                description: "Restrict daemon runtime directory permissions to 0700".to_string(),
            }
        }
        FIX_DAEMON_RESTART => Remediation {
            id: FIX_DAEMON_RESTART.to_string(),
            priority: 25,
            auto_fixable: true,
            command: "shardc daemon restart".to_string(),
            description: "Restart local daemon to match current shardc binary".to_string(),
        },
        FIX_DAEMON_RESTART_FORCE => Remediation {
            id: FIX_DAEMON_RESTART_FORCE.to_string(),
            priority: 26,
            auto_fixable: false,
            command: "shardc daemon restart --force".to_string(),
            description:
                "Restart daemon once active builds finish (or older protocol daemon)".to_string(),
        },
        FIX_CARGO_SHIM_REPAIR => Remediation {
            id: FIX_CARGO_SHIM_REPAIR.to_string(),
            priority: 30,
            auto_fixable: true,
            command: "shardc enable".to_string(),
            description: if cfg!(windows) {
                "Create or repair the cargo shim"
            } else {
                "Create or repair the cargo shim symlink"
            }
            .to_string(),
        },
        FIX_INSTALL_OR_REINSTALL => Remediation {
            id: FIX_INSTALL_OR_REINSTALL.to_string(),
            priority: 35,
            auto_fixable: false,
            command: if cfg!(windows) {
                "irm https://shardc.dev/install.ps1 | iex"
            } else {
                "curl -fsSL https://shardc.dev/install.sh | sh"
            }
            .to_string(),
            description: "Install/update shardc CLI and configure PATH shim".to_string(),
        },
        FIX_UNSET_RUSTC_WRAPPER => {
            let unset_verb = if ctx.is_fish_shell { "set -e" } else { "unset" };
            let command = if ctx.wrapper_env_vars.is_empty() {
                format!("{unset_verb} RUSTC_WRAPPER")
            } else {
                format!("{unset_verb} {}", ctx.wrapper_env_vars.join(" "))
            };
            Remediation {
                id: FIX_UNSET_RUSTC_WRAPPER.to_string(),
                priority: 40,
                auto_fixable: false,
                command,
                description: "Remove conflicting wrapper environment variable(s)".to_string(),
            }
        }
        FIX_UNSET_DISABLE => {
            let unset_verb = if ctx.is_fish_shell { "set -e" } else { "unset" };
            Remediation {
                id: FIX_UNSET_DISABLE.to_string(),
                priority: 42,
                auto_fixable: false,
                command: format!("{unset_verb} SHARDC_DISABLE"),
                description: "Re-enable remote compilation".to_string(),
            }
        }
        FIX_GLOBAL_CARGO_CONFIG => {
            let cfg_str = ctx
                .global_cargo_config_path
                .as_deref()
                .map(shell_quote_path)
                .unwrap_or_else(|| "~/.cargo/config.toml".to_string());
            Remediation {
                id: FIX_GLOBAL_CARGO_CONFIG.to_string(),
                priority: 32,
                auto_fixable: false,
                command: format!("$EDITOR {cfg_str}"),
                description: if cfg!(windows) {
                    "Remove competing wrapper (kache/sccache) from global Cargo config, or re-run install.ps1 --disable-other-wrappers"
                } else {
                    "Remove competing wrapper (kache/sccache) from global Cargo config, or re-run install.sh --disable-other-wrappers"
                }
                .to_string(),
            }
        }
        FIX_WORKSPACE_CARGO_CONFIG => {
            let cfg_str = ctx
                .workspace_cargo_config_path
                .as_deref()
                .map(shell_quote_path)
                .unwrap_or_else(|| ".cargo/config.toml".to_string());
            Remediation {
                id: FIX_WORKSPACE_CARGO_CONFIG.to_string(),
                priority: 38,
                auto_fixable: false,
                command: format!("$EDITOR {cfg_str}"),
                description:
                    "Remove conflicting or redundant rustc-wrapper in workspace .cargo/config.toml"
                        .to_string(),
            }
        }
        _ => return None,
    };
    Some(rem)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remediation_planner_deduplicates_and_sorts_by_priority_then_id() {
        let ctx = RemediationContext {
            config_path: Some(PathBuf::from("/tmp/cfg/config.toml")),
            token_path: Some(PathBuf::from("/tmp/cfg/token")),
            socket_dir: Some(PathBuf::from("/tmp/shardc-1000")),
            workspace_cargo_config_path: None,
            global_cargo_config_path: None,
            wrapper_env_vars: Vec::new(),
            is_fish_shell: false,
        };
        let mut collector = RemediationCollector::new();
        collector.register_fix_id(FIX_UNSET_DISABLE, &ctx);
        collector.register_fix_id(FIX_UPGRADE_ACCOUNT, &ctx);
        collector.register_fix_id(FIX_CHECK_COORDINATOR, &ctx);
        collector.register_fix_id(FIX_LOGIN_OR_CONFIGURE, &ctx);
        collector.register_fix_id(FIX_LOGIN_OR_CONFIGURE, &ctx);
        collector.register_fix_id(FIX_DAEMON_RESTART, &ctx);

        let list = collector.into_sorted();
        let ids: Vec<&str> = list.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "login_or_configure",
                "check_coordinator",
                "upgrade_account",
                "daemon_restart",
                "unset_disable",
            ]
        );
    }

    #[test]
    fn remediation_planner_emits_install_sh_only_for_install_and_version_issues() {
        let ctx = RemediationContext::default();

        // Non-install/non-version issues must NEVER emit install.sh
        let non_install_ids = [
            FIX_LOGIN_OR_CONFIGURE,
            FIX_SELF_HOST_COORDINATOR,
            FIX_CONFIG,
            FIX_CHECK_COORDINATOR,
            FIX_REAUTH_LOGIN,
            FIX_UPGRADE_ACCOUNT,
            FIX_TOKEN_PERMISSIONS,
            FIX_DAEMON_SOCKET_DIR,
            FIX_DAEMON_RESTART,
            FIX_DAEMON_RESTART_FORCE,
            FIX_CARGO_SHIM_REPAIR,
            FIX_UNSET_RUSTC_WRAPPER,
            FIX_UNSET_DISABLE,
            FIX_WORKSPACE_CARGO_CONFIG,
            FIX_GLOBAL_CARGO_CONFIG,
        ];
        let mut non_install_collector = RemediationCollector::new();
        for id in non_install_ids {
            non_install_collector.register_fix_id(id, &ctx);
        }
        let non_install_rems = non_install_collector.into_sorted();
        assert!(
            non_install_rems.iter().all(|r| !r.command.contains("install.sh")
                && !r.command.contains("install.ps1")
                && r.id != FIX_INSTALL_OR_REINSTALL),
            "install script must not appear for login/network/self-host/daemon/config issues: {non_install_rems:?}"
        );

        // Install/version issue emits install_or_reinstall
        let mut install_collector = RemediationCollector::new();
        install_collector.register_fix_id(FIX_INSTALL_OR_REINSTALL, &ctx);
        let install_rems = install_collector.into_sorted();
        assert_eq!(install_rems.len(), 1);
        assert_eq!(install_rems[0].id, FIX_INSTALL_OR_REINSTALL);
        assert!(!install_rems[0].auto_fixable);
        #[cfg(windows)]
        assert!(install_rems[0].command.contains("https://shardc.dev/install.ps1"));
        #[cfg(not(windows))]
        assert!(install_rems[0].command.contains("https://shardc.dev/install.sh"));
    }

    #[test]
    fn shell_quotes_paths_with_spaces_for_remediation_commands() {
        let ctx_spaces = RemediationContext {
            config_path: Some(PathBuf::from(
                "/Users/alice/Library/Application Support/shardc/config.toml",
            )),
            token_path: Some(PathBuf::from(
                "/Users/alice/Library/Application Support/shardc/token",
            )),
            socket_dir: Some(PathBuf::from("/tmp/shardc dir/run")),
            workspace_cargo_config_path: Some(PathBuf::from(
                "/Users/alice/My Projects/app/.cargo/config.toml",
            )),
            global_cargo_config_path: Some(PathBuf::from(
                "/Users/alice/My Cargo/config.toml",
            )),
            wrapper_env_vars: vec![
                "RUSTC_WRAPPER".to_string(),
                "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER".to_string(),
            ],
            is_fish_shell: false,
        };

        assert_eq!(
            build_remediation(FIX_CONFIG, &ctx_spaces).unwrap().command,
            "$EDITOR '/Users/alice/Library/Application Support/shardc/config.toml'"
        );
        assert_eq!(
            build_remediation(FIX_TOKEN_PERMISSIONS, &ctx_spaces)
                .unwrap()
                .command,
            "chmod 600 '/Users/alice/Library/Application Support/shardc/token'"
        );
        assert_eq!(
            build_remediation(FIX_DAEMON_SOCKET_DIR, &ctx_spaces)
                .unwrap()
                .command,
            "chmod 700 '/tmp/shardc dir/run'"
        );
        assert_eq!(
            build_remediation(FIX_WORKSPACE_CARGO_CONFIG, &ctx_spaces)
                .unwrap()
                .command,
            "$EDITOR '/Users/alice/My Projects/app/.cargo/config.toml'"
        );
        assert_eq!(
            build_remediation(FIX_GLOBAL_CARGO_CONFIG, &ctx_spaces)
                .unwrap()
                .command,
            "$EDITOR '/Users/alice/My Cargo/config.toml'"
        );
        assert_eq!(
            build_remediation(FIX_UNSET_RUSTC_WRAPPER, &ctx_spaces)
                .unwrap()
                .command,
            "unset RUSTC_WRAPPER CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER"
        );

        // Clean paths stay unquoted.
        let ctx_clean = RemediationContext {
            config_path: Some(PathBuf::from("/home/alice/.config/shardc/config.toml")),
            token_path: Some(PathBuf::from("/home/alice/.config/shardc/token")),
            socket_dir: Some(PathBuf::from("/run/user/1000/shardc")),
            workspace_cargo_config_path: Some(PathBuf::from("/src/app/.cargo/config.toml")),
            global_cargo_config_path: Some(PathBuf::from("/home/alice/.cargo/config.toml")),
            wrapper_env_vars: Vec::new(),
            is_fish_shell: false,
        };
        assert_eq!(
            build_remediation(FIX_TOKEN_PERMISSIONS, &ctx_clean)
                .unwrap()
                .command,
            "chmod 600 /home/alice/.config/shardc/token"
        );
        assert_eq!(
            build_remediation(FIX_GLOBAL_CARGO_CONFIG, &ctx_clean)
                .unwrap()
                .command,
            "$EDITOR /home/alice/.cargo/config.toml"
        );
        assert_eq!(
            build_remediation(FIX_UNSET_RUSTC_WRAPPER, &ctx_clean)
                .unwrap()
                .command,
            "unset RUSTC_WRAPPER"
        );

        let ctx_fish = RemediationContext {
            wrapper_env_vars: vec!["CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER".to_string()],
            is_fish_shell: true,
            ..Default::default()
        };
        assert_eq!(
            build_remediation(FIX_UNSET_RUSTC_WRAPPER, &ctx_fish)
                .unwrap()
                .command,
            "set -e CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER"
        );
        assert_eq!(
            build_remediation(FIX_UNSET_DISABLE, &ctx_fish)
                .unwrap()
                .command,
            "set -e SHARDC_DISABLE"
        );
    }
}
